#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""Every crate root in the workspace denies `unsafe_code`.

# The rule

Rule 125: `#![deny(unsafe_code)]` at the crate level; an exception is a
reviewed, scoped `#[allow(unsafe_code)]` on the item or module that needs
it, with a `SAFETY` comment on each block. Rule 145 names the only two
packages that may lift the deny at their root, the RandomX C-reference
crates: `randomx-v2-sys` and `shekyl-randomx-differential`.

Nothing held this. On 2026-12-05 thirteen library roots and twenty-six
binary roots carried no deny, four of them with `unsafe` in them, and a
review found the gap one PR at a time.

# What is held

For every workspace package, every library and binary target's root file
(`cargo metadata` says which files those are) carries `#![deny(unsafe_code)]`
or `#![forbid(unsafe_code)]` among the inner attributes that open it. A
`cfg_attr` deny does not count: it denies on some platforms only. No root
outside the two packages weakens the lint again: no `allow`, `warn` or
`expect` of `unsafe_code`, bare or under a `cfg_attr`. A later level
overrides the deny, and a platform's `cfg_attr` does so where a Linux clippy
run never looks.

Tests, benches, examples and build scripts are out of scope: none ships, and
none carries the deny anywhere in the workspace.

# Rule 47

The gate asserts its subject: `cargo metadata` named workspace packages, the
scan read library and binary roots from them, and both packages rule 145
names are workspace members (an exemption for a package that is gone is a
stale exemption). `--selftest` plants each violation in a scratch tree and
proves it is reported, and proves the passing shapes pass.

Exit status is the verdict (rule 46): 0 held, 1 a violation or a refusal.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

# Rule 145: the only packages that may lift the deny at their root.
ROOT_ALLOWED = ("randomx-v2-sys", "shekyl-randomx-differential")

# The target kinds whose root is a crate that can ship or be depended on.
ROOT_KINDS = frozenset({"lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro", "bin"})

_LINT = re.compile(r"^#!\[\s*(deny|forbid|allow|warn|expect)\s*\((.*)\)\s*\]$", re.S)
# A lint level anywhere in an attribute, as `cfg_attr` carries it after its predicate.
_ANY_LEVEL = re.compile(r"\b(deny|forbid|allow|warn|expect)\s*\(([^()]*)\)")
WEAKER = frozenset({"allow", "warn", "expect"})


def inner_attributes(text: str) -> list[str]:
    """The inner attributes (`#![...]`) that open a source file, whitespace collapsed. Comments
    (`//`, `//!`, `/* */`) and blank lines between them are skipped; the first other token ends
    the list."""
    attrs = []
    i, n = 0, len(text)
    while i < n:
        if text[i].isspace():
            i += 1
        elif text.startswith("//", i):
            nl = text.find("\n", i)
            i = n if nl < 0 else nl + 1
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                break
            i = end + 2
        elif text.startswith("#![", i):
            depth, j = 0, i + 2
            while j < n:
                if text[j] == "[":
                    depth += 1
                elif text[j] == "]":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            attrs.append(" ".join(text[i : j + 1].split()))
            i = j + 1
        else:
            break
    return attrs


def lint_levels(attrs: list[str]) -> tuple[set[str], set[str]]:
    """The levels the attributes set for `unsafe_code`: those set on every build (a bare
    `#![deny(...)]`), and those set on some builds only (inside a `#![cfg_attr(...)]`)."""
    always, conditional = set(), set()
    for a in attrs:
        m = _LINT.match(a)
        if m:
            if "unsafe_code" in {name.strip() for name in m.group(2).split(",")}:
                always.add(m.group(1))
        elif a.startswith("#![cfg_attr"):
            for level, names in _ANY_LEVEL.findall(a):
                if "unsafe_code" in {name.strip() for name in names.split(",")}:
                    conditional.add(level)
    return always, conditional


def check(metadata: dict) -> tuple[list[str], int]:
    """The violations, and how many roots were read."""
    members = set(metadata["workspace_members"])
    packages = [p for p in metadata["packages"] if p["id"] in members]
    names = {p["name"] for p in packages}
    failures = [
        f"rule 145 names {name}, which is not a workspace member: drop it from ROOT_ALLOWED"
        for name in ROOT_ALLOWED
        if name not in names
    ]
    read = 0
    for p in sorted(packages, key=lambda p: p["name"]):
        for t in p["targets"]:
            if not ROOT_KINDS.intersection(t["kind"]):
                continue
            path = t["src_path"]
            with open(path, encoding="utf-8") as fh:
                always, conditional = lint_levels(inner_attributes(fh.read()))
            read += 1
            where = os.path.relpath(path, ROOT)
            if p["name"] in ROOT_ALLOWED:
                if not always & {"deny", "forbid", "allow"}:
                    failures.append(f"{where}: neither denies nor (rule 145) allows `unsafe_code` at its root")
                continue
            # A later or conditional level overrides the deny (on some builds only, for a
            # `cfg_attr`, which a Linux clippy run never sees), so any weaker level is refused.
            weakened = sorted((always | conditional) & WEAKER)
            if weakened:
                failures.append(
                    f"{where}: `{'`, `'.join(weakened)}(unsafe_code)` at a crate root"
                    f"{' under a cfg_attr' if conditional & WEAKER else ''}; only "
                    f"{', '.join(ROOT_ALLOWED)} may lift the deny there (rule 145). Scope the allow to "
                    "the item or module that needs it"
                )
            elif not always & {"deny", "forbid"}:
                failures.append(f"{where}: no `#![deny(unsafe_code)]` at the crate root (rule 125)")
    return failures, read


def metadata(manifest_dir: str) -> dict:
    out = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        cwd=manifest_dir,
        capture_output=True,
        text=True,
    )
    if out.returncode != 0:
        raise RuntimeError(f"cargo metadata failed:\n{out.stderr}")
    return json.loads(out.stdout)


def gate() -> int:
    try:
        meta = metadata(os.path.join(ROOT, "rust"))
    except RuntimeError as err:
        print(f"unsafe_code deny: REFUSED: {err}", file=sys.stderr)
        return 1
    failures, read = check(meta)
    if read == 0:
        print("unsafe_code deny: REFUSED: cargo metadata named no library or binary root", file=sys.stderr)
        return 1
    if failures:
        print(f"unsafe_code deny: {len(failures)} violation(s) in {read} crate roots:")
        for f in failures:
            print(f"  {f}")
        return 1
    print(f"unsafe_code deny: all {read} library and binary roots deny `unsafe_code`")
    return 0


def selftest() -> int:
    """Each violation reported; each passing shape passing; a stale exemption refused."""
    wrong = 0

    def expect(name: str, ok: bool) -> None:
        nonlocal wrong
        print(f"selftest: {name}: {'as required' if ok else 'WRONG'}")
        wrong += 0 if ok else 1

    with tempfile.TemporaryDirectory() as tmp:

        def meta(roots: dict[str, tuple[str, str, str]], allowed_present: bool = True) -> dict:
            """roots: file name -> (package, kind, source text)."""
            pkgs: dict[str, list[dict]] = {}
            if allowed_present:
                for name in ROOT_ALLOWED:
                    path = os.path.join(tmp, f"{name}.rs")
                    with open(path, "w") as fh:
                        fh.write("// The C reference's bindings.\n#![allow(unsafe_code)]\n")
                    pkgs.setdefault(name, []).append({"kind": ["lib"], "src_path": path})
            for fname, (pkg, kind, text) in roots.items():
                path = os.path.join(tmp, fname)
                with open(path, "w") as fh:
                    fh.write(text)
                pkgs.setdefault(pkg, []).append({"kind": [kind], "src_path": path})
            packages = [{"id": f"{n} 0.1", "name": n, "targets": ts} for n, ts in pkgs.items()]
            return {"workspace_members": [p["id"] for p in packages], "packages": packages}

        def violations(roots: dict[str, tuple[str, str, str]], allowed_present: bool = True) -> list[str]:
            return check(meta(roots, allowed_present))[0]

        header = "// Copyright\n//! Docs.\n/* block\n comment */\n"
        expect("a denying library root passes",
               violations({"a.rs": ("a", "lib", header + "#![deny(unsafe_code)]\nfn f() {}\n")}) == [])
        expect("a forbidding root passes",
               violations({"a.rs": ("a", "lib", "#![forbid(unsafe_code)]\n")}) == [])
        expect("a deny inside a list across lines passes",
               violations({"a.rs": ("a", "bin", "#![deny(\n    missing_docs,\n    unsafe_code,\n)]\n")}) == [])
        expect("a root without the deny is reported",
               len(violations({"a.rs": ("a", "lib", header + "#![deny(missing_docs)]\n")})) == 1)
        expect("a binary root without the deny is reported",
               len(violations({"m.rs": ("a", "bin", "fn main() {}\n")})) == 1)
        expect("a deny after the first item is not the root's",
               len(violations({"a.rs": ("a", "lib", "use x;\n#![deny(unsafe_code)]\n")})) == 1)
        expect("a deny in a comment is not one",
               len(violations({"a.rs": ("a", "lib", "// #![deny(unsafe_code)]\n")})) == 1)
        expect("a cfg_attr deny is not one",
               len(violations({"a.rs": ("a", "lib", "#![cfg_attr(unix, deny(unsafe_code))]\n")})) == 1)
        expect("a lint whose name contains unsafe_code is not it",
               len(violations({"a.rs": ("a", "lib", "#![deny(unsafe_code_extra)]\n")})) == 1)
        expect("a root allow outside rule 145 is reported",
               len(violations({"a.rs": ("a", "lib", "#![allow(unsafe_code)]\n")})) == 1)
        expect("a deny followed by an expect is reported",
               len(violations({"a.rs": ("a", "lib", "#![deny(unsafe_code)]\n#![expect(unsafe_code)]\n")})) == 1)
        expect("a deny followed by a warn is reported",
               len(violations({"a.rs": ("a", "lib", "#![deny(unsafe_code)]\n#![warn(unsafe_code)]\n")})) == 1)
        expect("a deny followed by a platform's cfg_attr allow is reported",
               len(violations({"a.rs": ("a", "lib",
                                        "#![deny(unsafe_code)]\n#![cfg_attr(windows, allow(unsafe_code))]\n")})) == 1)
        expect("a cfg_attr allow before the deny, in a list with a nested predicate, is reported",
               len(violations({"a.rs": ("a", "bin", "#![cfg_attr(all(windows, feature = \"x\"), "
                                                     "allow(dead_code, unsafe_code))]\n#![deny(unsafe_code)]\n")})) == 1)
        expect("a cfg_attr allowing another lint beside the deny passes",
               violations({"a.rs": ("a", "lib",
                                    "#![deny(unsafe_code)]\n#![cfg_attr(not(windows), allow(unused))]\n")}) == [])
        expect("a test, bench, example or build script is out of scope",
               violations({f"{k}.rs": ("a", k, "fn main() {}\n")
                           for k in ("test", "bench", "example", "custom-build")}) == [])
        expect("a rule-145 package with no level at its root is reported",
               len(violations({"r.rs": ("randomx-v2-sys", "bin", "fn main() {}\n")})) == 1)
        expect("a rule-145 package that denies passes",
               violations({"r.rs": ("randomx-v2-sys", "bin", "#![deny(unsafe_code)]\n")}) == [])
        expect("a rule-145 package that is gone is a stale exemption",
               len(violations({"a.rs": ("a", "lib", "#![deny(unsafe_code)]\n")}, allowed_present=False))
               == len(ROOT_ALLOWED))

    print(f"selftest: {'ok' if not wrong else f'FAILED ({wrong} wrong)'}")
    return 1 if wrong else 0


def main(argv: list[str]) -> int:
    if argv == ["--selftest"]:
        return selftest()
    if argv:
        print("usage: check_unsafe_code_denied.py [--selftest]", file=sys.stderr)
        return 1
    return gate()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
