#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""Every crate root of every workspace member denies `unsafe_code` (rule 45).

The deny is set once, in `rust/Cargo.toml`'s `[workspace.lints.rust]`, and
cargo applies it to every target of a member that inherits the workspace's
lints: the library, each binary, each integration test, bench and example,
and the build script. Two things undo it without a compile error, and this
gate refuses both:

* a member whose manifest neither inherits the workspace's lints
  (`[lints] workspace = true`) nor carries the entry itself
  (`[lints.rust] unsafe_code = "deny"` or `"forbid"`). Its roots would
  take no lint at all;
* a crate root that relaxes the lint for the whole crate: an inner
  `#![allow(unsafe_code)]`, `expect` or `warn` before the root's first
  item. Rule 145 names the two crates that may: `randomx-v2-sys` and
  `shekyl-randomx-differential`. Everywhere else the allow sits on the item
  or module that calls the operating system or a C library, with a
  `// SAFETY:` comment, as rule 45 says.

A crate root is what cargo builds a target from: the manifest's explicit
`path` for a `[lib]`, `[[bin]]`, `[[test]]`, `[[bench]]` or `[[example]]`,
the build script, and the files cargo discovers on its own (`src/lib.rs`,
`src/main.rs`, `src/bin/`, `tests/`, `benches/`, `examples/`). A file is
read as a root even when the manifest turns discovery off: reading one
file too many can only refuse an allow nobody needs.

Members come from `rust/Cargo.toml` (no cargo needed). The gate asserts its
subject: a workspace with no members, or no root read, is a failure.
"""

from __future__ import annotations

import contextlib
import io
import re
import sys
import tempfile
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

# Rule 145: the crates that bind and drive the vendored RandomX C reference
# for the differential harness, outside every shipped binary.
ROOT_ALLOW_PERMITTED = frozenset({"randomx-v2-sys", "shekyl-randomx-differential"})

# A member's own entry may be at least as strict as the workspace's.
OWN_LEVELS = frozenset({"deny", "forbid"})

TARGET_TABLES = ("lib", "bin", "test", "bench", "example")
DISCOVERED = (
    "src/lib.rs",
    "src/main.rs",
    "src/bin/*.rs",
    "src/bin/*/main.rs",
    "tests/*.rs",
    "tests/*/main.rs",
    "benches/*.rs",
    "benches/*/main.rs",
    "examples/*.rs",
    "examples/*/main.rs",
)

_RELAXING = re.compile(r"#!\[\s*(allow|expect|warn)\s*\((?:[^()]*[\s,(])?unsafe_code\s*[,)]")


def _level(entry: object) -> str | None:
    """A lint entry's level, whether written `"deny"` or `{ level = "deny" }`."""
    if isinstance(entry, str):
        return entry
    if isinstance(entry, dict) and isinstance(entry.get("level"), str):
        return entry["level"]
    return None


def leading_attrs(src: str) -> list[str]:
    """The inner attributes before a root's first item, comments skipped."""
    attrs: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        if src[i].isspace():
            i += 1
        elif src.startswith("//", i):
            end = src.find("\n", i)
            i = n if end == -1 else end + 1
        elif src.startswith("/*", i):
            depth = 0
            while i < n:
                if src.startswith("/*", i):
                    depth += 1
                    i += 2
                elif src.startswith("*/", i):
                    depth -= 1
                    i += 2
                    if depth == 0:
                        break
                else:
                    i += 1
        elif src.startswith("#!", i) and not src.startswith("#![", i) and i == 0:
            # A shebang line, which cargo allows at the top of a root.
            end = src.find("\n", i)
            i = n if end == -1 else end + 1
        elif src.startswith("#!", i):
            j = src.find("[", i)
            depth = 0
            k = j
            while k < n:
                if src[k] == "[":
                    depth += 1
                elif src[k] == "]":
                    depth -= 1
                    if depth == 0:
                        break
                elif src[k] == '"':
                    k += 1
                    while k < n and src[k] != '"':
                        k += 2 if src[k] == "\\" else 1
                k += 1
            attrs.append(re.sub(r"\s+", " ", src[i : k + 1]))
            i = k + 1
        else:
            break
    return attrs


def relaxes(src: str) -> str | None:
    """The leading attribute that relaxes `unsafe_code` for the crate, if any."""
    for attr in leading_attrs(src):
        if _RELAXING.search(attr):
            return attr
    return None


def roots(crate_dir: Path, manifest: dict) -> list[Path]:
    found: set[Path] = set()
    for pattern in DISCOVERED:
        found.update(p for p in crate_dir.glob(pattern) if p.is_file())
    for table in TARGET_TABLES:
        entries = manifest.get(table, [])
        for entry in entries if isinstance(entries, list) else [entries]:
            if isinstance(entry, dict) and isinstance(entry.get("path"), str):
                found.add(crate_dir / entry["path"])
    build = manifest.get("package", {}).get("build")
    if isinstance(build, str):
        found.add(crate_dir / build)
    elif build is not False and (crate_dir / "build.rs").is_file():
        found.add(crate_dir / "build.rs")
    return sorted(p for p in found if p.is_file())


def check(root: Path) -> int:
    rust = root / "rust"
    workspace = tomllib.loads((rust / "Cargo.toml").read_text(encoding="utf-8"))
    failures: list[str] = []

    entry = workspace.get("workspace", {}).get("lints", {}).get("rust", {}).get("unsafe_code")
    if _level(entry) != "deny":
        failures.append(
            f"rust/Cargo.toml: [workspace.lints.rust] unsafe_code is {entry!r}, not \"deny\" (rule 45)"
        )

    members = workspace.get("workspace", {}).get("members", [])
    if not members:
        print("::error::unsafe_code lint: rust/Cargo.toml lists no workspace members; nothing was judged")
        return 1

    read = 0
    for member in members:
        crate_dir = rust / member
        manifest_path = crate_dir / "Cargo.toml"
        where = manifest_path.relative_to(root)
        if not manifest_path.is_file():
            failures.append(f"{where}: the member's manifest is missing")
            continue
        manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        name = manifest.get("package", {}).get("name", member)
        lints = manifest.get("lints")
        inherits = isinstance(lints, dict) and lints.get("workspace") is True
        own = _level(lints.get("rust", {}).get("unsafe_code")) if isinstance(lints, dict) else None
        if not inherits and own not in OWN_LEVELS:
            failures.append(
                f"{where}: {name} neither inherits the workspace's lints ([lints] workspace = true) "
                f"nor sets [lints.rust] unsafe_code = \"deny\"; its crate roots take no unsafe_code lint"
            )
        for path in roots(crate_dir, manifest):
            read += 1
            attr = relaxes(path.read_text(encoding="utf-8"))
            if attr is not None and name not in ROOT_ALLOW_PERMITTED:
                failures.append(
                    f"{path.relative_to(root)}: `{attr}` relaxes unsafe_code for the whole crate; "
                    f"allow it on the item or module that needs it, with a // SAFETY: comment "
                    f"(rule 45; rule 145 names the only crate-level exceptions)"
                )

    if read == 0:
        print("::error::unsafe_code lint: no crate root was read; the scan saw nothing")
        return 1
    for failure in failures:
        print(f"::error::unsafe_code lint: {failure}")
    if failures:
        return 1
    print(f"unsafe_code lint: {len(members)} members, {read} crate roots; every root denies unsafe_code")
    return 0


SCAN_CASES: dict[str, tuple[str, bool]] = {
    "a root that denies": ("#![deny(unsafe_code)]\nfn main() {}\n", False),
    "a root that allows": ("#![allow(unsafe_code)]\nfn main() {}\n", True),
    "an allow in a list": ("#![allow(clippy::pedantic, unsafe_code)]\nfn main() {}\n", True),
    "an expect": ("#![expect(unsafe_code)]\nfn main() {}\n", True),
    "a warn": ("#![warn(unsafe_code)]\nfn main() {}\n", True),
    "an allow after the doc and a cfg": (
        "//! Doc.\n/* block\n /* nested */ */\n#![cfg(windows)]\n#![allow(\n    unsafe_code,\n)]\n",
        True,
    ),
    "an allow after a shebang": ("#!/usr/bin/env run-cargo-script\n#![allow(unsafe_code)]\n", True),
    "a module's allow below the first item": (
        "use std::io;\nmod os {\n    #![allow(unsafe_code)]\n}\n",
        False,
    ),
    "an allow in a comment": ("// #![allow(unsafe_code)]\nfn main() {}\n", False),
    "a lint whose name only contains it": ("#![allow(unsafe_code_extra)]\nfn main() {}\n", False),
    "an item allow": ("#[allow(unsafe_code)]\nfn f() {}\n", False),
}


def selftest() -> int:
    failed = 0
    for label, (source, want) in SCAN_CASES.items():
        got = relaxes(source) is not None
        if got != want:
            print(f"selftest FAIL: {label}: relaxes={got}, want {want}")
            failed = 1

    inherit = '[package]\nname = "{name}"\n\n[lints]\nworkspace = true\n'
    own = '[package]\nname = "{name}"\n\n[lints.rust]\nunsafe_code = "deny"\n'
    bare = '[package]\nname = "{name}"\n'
    ws_deny = '[workspace]\nmembers = {members}\n\n[workspace.lints.rust]\nunsafe_code = "deny"\n'
    ws_none = '[workspace]\nmembers = {members}\n'
    cases = [
        # label, workspace manifest, {member: (manifest, {root: source})}, want
        ("a clean tree", ws_deny, {"a": (inherit, {"src/lib.rs": "#![deny(unsafe_code)]\n"})}, 0),
        ("a member with its own entry", ws_deny, {"a": (own, {"src/main.rs": "fn main() {}\n"})}, 0),
        ("a member that takes no lint", ws_deny, {"a": (bare, {"src/lib.rs": ""})}, 1),
        ("a workspace without the entry", ws_none, {"a": (inherit, {"src/lib.rs": ""})}, 1),
        ("an integration test that allows", ws_deny, {"a": (inherit, {"src/lib.rs": "", "tests/t.rs": "#![allow(unsafe_code)]\n"})}, 1),
        ("a build script that allows", ws_deny, {"a": (inherit, {"src/lib.rs": "", "build.rs": "#![allow(unsafe_code)]\n"})}, 1),
        (
            "an explicit bin path that allows",
            ws_deny,
            {"a": (inherit + '\n[[bin]]\nname = "x"\npath = "bins/x.rs"\n', {"bins/x.rs": "#![allow(unsafe_code)]\n"})},
            1,
        ),
        ("a rule-145 crate's root allow", ws_deny, {"randomx-v2-sys": (inherit, {"src/lib.rs": "#![allow(unsafe_code)]\n"})}, 0),
        ("a module allow in a source file", ws_deny, {"a": (inherit, {"src/lib.rs": "", "src/os.rs": "#![allow(unsafe_code)]\n"})}, 0),
        ("a missing member manifest", ws_deny, {"a": (None, {})}, 1),
        ("a workspace with no members", ws_deny, {}, 1),
    ]
    for label, ws, crates, want in cases:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "rust").mkdir()
            names = "[" + ", ".join(f'"{m}"' for m in crates) + "]"
            (root / "rust" / "Cargo.toml").write_text(ws.format(members=names), encoding="utf-8")
            for member, (manifest, files) in crates.items():
                crate_dir = root / "rust" / member
                crate_dir.mkdir()
                if manifest is not None:
                    (crate_dir / "Cargo.toml").write_text(manifest.format(name=member), encoding="utf-8")
                for rel, source in files.items():
                    (crate_dir / rel).parent.mkdir(parents=True, exist_ok=True)
                    (crate_dir / rel).write_text(source, encoding="utf-8")
            # The planted failures' `::error` lines are captured: printed,
            # they would annotate a green job as red.
            said = io.StringIO()
            with contextlib.redirect_stdout(said):
                got = check(root)
            if got != want:
                print(f"selftest FAIL: {label}: gate exited {got}, want {want}\n{said.getvalue()}")
                failed = 1
    if not failed:
        print(f"selftest: {len(SCAN_CASES)} scan cases, {len(cases)} gate cases")
    return failed


def main(argv: list[str]) -> int:
    if "--selftest" in argv:
        return selftest()
    return check(REPO)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
