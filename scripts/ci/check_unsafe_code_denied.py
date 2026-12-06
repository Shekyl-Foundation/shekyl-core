#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""Every crate root denies `unsafe_code`, and nothing lifts the deny.

# The rule

Rule 125: `#![deny(unsafe_code)]` at the crate level; an exception is a
reviewed, scoped `#[allow(unsafe_code)]` on the item or module that needs
it, with a `SAFETY` comment on each block. No crate lifts the deny at its
root (rule 45; shekyl-core's part, rule 145): the RandomX C-reference
crates, which call C, allow it on the module that makes the calls.

Nothing held this. On 2026-12-05 thirteen library roots and twenty-six
binary roots carried no deny, four of them with `unsafe` in them, and a
review found the gap one PR at a time.

# What is held

Three things, over the workspace and over every Rust package outside it (the
fuzz crates and the constant-time probes under `docs/formal/checkct/`):

1. **Every package takes the lint from its manifest.** `rust/Cargo.toml`
   sets `[workspace.lints.rust] unsafe_code = "deny"`, which the compiler
   applies to every target of a member: library, binaries, integration
   tests, benches, examples and build script. Each member inherits it
   (`[lints] workspace = true`) or sets `[lints.rust] unsafe_code` to
   `deny` or `forbid` itself. A package outside the workspace sets it
   itself.
2. **No root of any target kind weakens it:** no `allow`, `warn` or
   `expect` of `unsafe_code` among the inner attributes that open a root,
   bare or under a `cfg_attr`. A later level overrides the deny, and a
   platform's `cfg_attr` does so where a Linux clippy run never looks.
3. **Every library and binary root of a workspace member carries
   `#![deny(unsafe_code)]`** (or `forbid`) among the inner attributes that
   open it, as rule 45 words the rule. A `cfg_attr` deny does not count: it
   denies on some platforms only.

`cargo metadata` says which files are roots. Packages outside the workspace
are found by walking the tree for `Cargo.toml` files (build output and hidden
directories pruned), and each is read with its own `cargo metadata`.

The attributes are read as token trees, not matched as text: string and
char literals are read past, so a parenthesis or bracket in a
`reason = "..."` is no delimiter, a lint is named by a bare identifier
argument only, and a `cfg_attr` nested in another is read at any depth. An
attribute that does not close is a failure, not a skip.

# Rule 47

The gate asserts its subject: `cargo metadata` named workspace packages, the
scan read library and binary roots from them, and the walk found packages
outside the workspace. `--selftest` plants each violation in a scratch tree
and proves it is reported, and proves the passing shapes pass.

Exit status is the verdict (rule 46): 0 held, 1 a violation or a refusal.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import tomllib

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

# The target kinds whose root is a crate that can ship or be depended on: each
# carries the deny itself (rule 45). Every other kind (test, bench, example,
# custom-build) takes it from the manifest, and is held only to not weaken it.
ROOT_KINDS = frozenset({"lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro", "bin"})

# A package's own `[lints.rust] unsafe_code` may be at least as strict as the
# workspace's.
OWN_LEVELS = frozenset({"deny", "forbid"})

# Directories the walk for packages outside the workspace does not enter:
# build output and dependency caches, never a tracked package.
PRUNED_DIRS = frozenset({"target", "node_modules", "build"})

LEVELS = frozenset({"deny", "forbid", "allow", "warn", "expect"})
WEAKER = frozenset({"allow", "warn", "expect"})
_CLOSE = {"(": ")", "[": "]", "{": "}"}


class Unreadable(ValueError):
    """An attribute the reader cannot take apart (an unclosed delimiter or literal)."""


def _skip_trivia(text: str, i: int) -> int:
    """The index past whitespace and comments (`//`, nested `/* */`) from `i`."""
    n = len(text)
    while i < n:
        if text[i].isspace():
            i += 1
        elif text.startswith("//", i):
            nl = text.find("\n", i)
            i = n if nl < 0 else nl + 1
        elif text.startswith("/*", i):
            depth, i = 1, i + 2
            while depth:
                if i >= n:
                    raise Unreadable("an unclosed block comment")
                if text.startswith("/*", i):
                    depth, i = depth + 1, i + 2
                elif text.startswith("*/", i):
                    depth, i = depth - 1, i + 2
                else:
                    i += 1
        else:
            return i
    return i


def _string_end(text: str, i: int, raw: bool) -> int:
    """The index past the string literal whose opening `"` (or, raw, its first `#`) is at `i`."""
    n = len(text)
    if raw:
        hashes = 0
        while i < n and text[i] == "#":
            hashes, i = hashes + 1, i + 1
        if i >= n or text[i] != '"':
            raise Unreadable("a raw string without its quote")
        end = text.find('"' + "#" * hashes, i + 1)
        if end < 0:
            raise Unreadable("an unclosed raw string")
        return end + 1 + hashes
    i += 1
    while i < n:
        if text[i] == "\\":
            i += 2
        elif text[i] == '"':
            return i + 1
        else:
            i += 1
    raise Unreadable("an unclosed string")


def _tree(text: str, i: int, close: str) -> tuple[list, int]:
    """The token trees from `i` up to the delimiter `close`, and the index past it. A token is
    `("ident", name)`, `("punct", char)`, `("lit", "")` (a string or char literal, whose contents
    are never read) or `("group", open, tokens)`."""
    out: list = []
    n = len(text)
    while True:
        i = _skip_trivia(text, i)
        if i >= n:
            raise Unreadable(f"no closing {close!r}")
        c = text[i]
        if c == close:
            return out, i + 1
        if c in _CLOSE:
            inner, i = _tree(text, i + 1, _CLOSE[c])
            out.append(("group", c, inner))
        elif c in ")]}":
            raise Unreadable(f"a stray {c!r}")
        elif c == '"':
            i = _string_end(text, i, raw=False)
            out.append(("lit", ""))
        elif c == "'":
            # A char literal ('x', '\n', '\u{..}'); otherwise a lifetime's tick.
            if text.startswith("\\", i + 1):
                end = text.find("'", i + 3)
                if end < 0:
                    raise Unreadable("an unclosed char literal")
                i = end + 1
                out.append(("lit", ""))
            elif i + 2 < n and text[i + 2] == "'":
                i += 3
                out.append(("lit", ""))
            else:
                i += 1
                out.append(("punct", "'"))
        elif c.isalnum() or c == "_":
            j = i
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            word = text[i:j]
            if word in ("r", "br", "cr") and j < n and text[j] in '#"':
                i = _string_end(text, j, raw=True)
                out.append(("lit", ""))
            elif word in ("b", "c") and j < n and text[j] == '"':
                i = _string_end(text, j, raw=False)
                out.append(("lit", ""))
            else:
                i = j
                out.append(("ident", word))
        else:
            i += 1
            out.append(("punct", c))


def _source_start(text: str) -> int:
    """Where a source file's tokens start, as rustc reads it: past a UTF-8 byte-order mark, then
    past a shebang line. `#!` opens a shebang unless the first token after it, past whitespace and
    comments, is `[`, which makes it an inner attribute (rustc_lexer's `strip_shebang`; an
    unclosed block comment is still a comment there, so it leaves a shebang)."""
    i = 1 if text.startswith("﻿") else 0
    if text.startswith("#!", i):
        try:
            j = _skip_trivia(text, i + 2)
        except Unreadable:
            j = len(text)
        if not text.startswith("[", j):
            nl = text.find("\n", i)
            return len(text) if nl < 0 else nl
    return i


def inner_attributes(text: str) -> list[list]:
    """The inner attributes (`#![...]`) that open a source file, each as the token trees inside its
    brackets. A byte-order mark and a shebang line are passed first; comments and whitespace
    between attributes are skipped; the first other token ends the list. String and char literals
    are read past, so a bracket or parenthesis inside one is not a delimiter."""
    attrs = []
    i = _source_start(text)
    while True:
        i = _skip_trivia(text, i)
        if not text.startswith("#!", i):
            return attrs
        j = _skip_trivia(text, i + 2)
        if not text.startswith("[", j):
            return attrs
        tokens, i = _tree(text, j + 1, "]")
        attrs.append(tokens)


def _split_commas(tokens: list) -> list[list]:
    parts: list[list] = [[]]
    for t in tokens:
        if t == ("punct", ","):
            parts.append([])
        else:
            parts[-1].append(t)
    return [p for p in parts if p]


def _levels_in(meta: list, conditional: bool, always: set[str], some: set[str]) -> None:
    """Record the levels a meta item (`deny(...)`, `cfg_attr(pred, ...)`) sets for `unsafe_code`."""
    if len(meta) < 2 or meta[0][0] != "ident" or meta[1][:2] != ("group", "("):
        return
    name, args = meta[0][1], _split_commas(meta[1][2])
    if name in LEVELS:
        if [("ident", "unsafe_code")] in args:
            (some if conditional else always).add(name)
    elif name == "cfg_attr":
        for attr in args[1:]:
            _levels_in(attr, True, always, some)


def lint_levels(attrs: list[list]) -> tuple[set[str], set[str]]:
    """The levels the attributes set for `unsafe_code`: those set on every build (a bare
    `#![deny(...)]`), and those set on some builds only (inside a `#![cfg_attr(...)]`, at any
    depth). A lint is named by a bare identifier argument; a `reason = "..."` string is not read."""
    always: set[str] = set()
    some: set[str] = set()
    for a in attrs:
        _levels_in(a, False, always, some)
    return always, some


def _level(entry: object) -> str | None:
    """A lint entry's level, written `"deny"` or `{ level = "deny", ... }`."""
    if isinstance(entry, str):
        return entry
    if isinstance(entry, dict) and isinstance(entry.get("level"), str):
        return entry["level"]
    return None


def manifest_failure(manifest: dict, where: str, in_workspace: bool) -> str | None:
    """Why the manifest gives its package no `unsafe_code` deny, or None if it does."""
    lints = manifest.get("lints")
    lints = lints if isinstance(lints, dict) else {}
    if in_workspace and lints.get("workspace") is True:
        return None
    rust = lints.get("rust")
    if isinstance(rust, dict) and _level(rust.get("unsafe_code")) in OWN_LEVELS:
        return None
    if in_workspace:
        return (
            f"{where}: neither inherits the workspace's lints (`[lints] workspace = true`) nor sets "
            '`[lints.rust] unsafe_code = "deny"`; none of its targets takes the lint (rule 145)'
        )
    return (
        f'{where}: a package outside the workspace without `[lints.rust] unsafe_code = "deny"`; '
        "none of its targets takes the lint (rule 145)"
    )


def _read_toml(path: str, where: str, failures: list[str]) -> dict | None:
    try:
        with open(path, "rb") as fh:
            return tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError) as err:
        failures.append(f"{where}: the manifest does not read ({err})")
        return None


def _check_package(p: dict, in_workspace: bool, failures: list[str]) -> int:
    """Hold one package's manifest and roots; the number of library and binary roots read."""
    where = os.path.relpath(p["manifest_path"], ROOT)
    manifest = _read_toml(p["manifest_path"], where, failures)
    if manifest is not None:
        failure = manifest_failure(manifest, where, in_workspace)
        if failure:
            failures.append(failure)
    read = 0
    for t in p["targets"]:
        shipped = bool(ROOT_KINDS.intersection(t["kind"]))
        read += shipped
        path = t["src_path"]
        where = os.path.relpath(path, ROOT)
        with open(path, encoding="utf-8") as fh:
            try:
                always, conditional = lint_levels(inner_attributes(fh.read()))
            except Unreadable as err:
                failures.append(f"{where}: its inner attributes do not read ({err})")
                continue
        # A later or conditional level overrides the deny (on some builds only, for a
        # `cfg_attr`, which a Linux clippy run never sees), so any weaker level is refused,
        # at the root of every target kind.
        weakened = sorted((always | conditional) & WEAKER)
        if weakened:
            failures.append(
                f"{where}: `{'`, `'.join(weakened)}(unsafe_code)` at a crate root"
                f"{' under a cfg_attr' if conditional & WEAKER else ''}; no crate lifts the deny "
                "at its root (rule 145). Scope the allow to the item or module that needs it"
            )
        elif in_workspace and shipped and not always & {"deny", "forbid"}:
            failures.append(f"{where}: no `#![deny(unsafe_code)]` at the crate root (rule 125)")
    return read


def check(metadata: dict, outside: list[dict] = ()) -> tuple[list[str], int, int]:
    """The violations, how many workspace library and binary roots were read, and how many
    packages outside the workspace were examined.

    `metadata` is the workspace's `cargo metadata`; `outside` holds one per manifest found
    outside it. A package two of those name (a member of a nested workspace, found both as
    itself and through its workspace) is examined once."""
    failures: list[str] = []
    workspace_manifest = os.path.join(metadata["workspace_root"], "Cargo.toml")
    where = os.path.relpath(workspace_manifest, ROOT)
    ws = _read_toml(workspace_manifest, where, failures)
    if ws is not None:
        entry = ws.get("workspace", {}).get("lints", {}).get("rust", {}).get("unsafe_code")
        if _level(entry) != "deny":
            failures.append(f'{where}: `[workspace.lints.rust] unsafe_code` is {entry!r}, not "deny" (rule 145)')
    members = set(metadata["workspace_members"])
    packages = [p for p in metadata["packages"] if p["id"] in members]
    read = 0
    for p in sorted(packages, key=lambda p: p["name"]):
        read += _check_package(p, True, failures)
    examined: set[str] = set()
    for meta in outside:
        for p in meta["packages"]:
            key = os.path.realpath(p["manifest_path"])
            if key not in examined:
                examined.add(key)
                _check_package(p, False, failures)
    return failures, read, len(examined)


def refusal(read: int, examined: int) -> str | None:
    """Why the gate's subject is absent, if it is (rule 47): no workspace root read, or no
    package outside the workspace examined. A manifest outside it that names no package (an
    empty virtual workspace) is no subject."""
    if read == 0:
        return "cargo metadata named no library or binary root"
    if examined == 0:
        return ("no package outside the workspace was examined "
                "(the fuzz crates and the checkct probes are this gate's subject too)")
    return None


def outside_manifests(root: str, workspace_manifests: set[str]) -> list[str]:
    """Every `Cargo.toml` under `root` that is neither a workspace member's nor the workspace's."""
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in PRUNED_DIRS and not d.startswith("."))
        if "Cargo.toml" in filenames:
            path = os.path.join(dirpath, "Cargo.toml")
            if os.path.realpath(path) not in workspace_manifests:
                found.append(path)
    return found


def metadata(manifest_path: str) -> dict:
    out = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1", "--manifest-path", manifest_path],
        capture_output=True,
        text=True,
    )
    if out.returncode != 0:
        raise RuntimeError(f"cargo metadata failed for {os.path.relpath(manifest_path, ROOT)}:\n{out.stderr}")
    return json.loads(out.stdout)


def gate() -> int:
    try:
        meta = metadata(os.path.join(ROOT, "rust", "Cargo.toml"))
        known = {os.path.realpath(p["manifest_path"]) for p in meta["packages"]}
        known.add(os.path.realpath(os.path.join(meta["workspace_root"], "Cargo.toml")))
        others = [metadata(m) for m in outside_manifests(ROOT, known)]
    except RuntimeError as err:
        print(f"unsafe_code deny: REFUSED: {err}", file=sys.stderr)
        return 1
    failures, read, examined = check(meta, others)
    why = refusal(read, examined)
    if why:
        print(f"unsafe_code deny: REFUSED: {why}", file=sys.stderr)
        return 1
    members = len(meta["workspace_members"])
    if failures:
        print(f"unsafe_code deny: {len(failures)} violation(s):")
        for f in failures:
            print(f"  {f}")
        return 1
    print(f"unsafe_code deny: {members} workspace members and {examined} packages outside it take the "
          f"lint from their manifests; no root weakens it; all {read} library and binary roots deny it")
    return 0


def selftest() -> int:
    """Each violation reported; each passing shape passing."""
    wrong = 0

    def expect(name: str, ok: bool) -> None:
        nonlocal wrong
        print(f"selftest: {name}: {'as required' if ok else 'WRONG'}")
        wrong += 0 if ok else 1

    inherit = '[package]\nname = "p"\n\n[lints]\nworkspace = true\n'
    ws_deny = '[workspace]\n\n[workspace.lints.rust]\nunsafe_code = "deny"\n'

    with tempfile.TemporaryDirectory() as tmp:

        def write(path: str, text: str) -> str:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(text)
            return path

        def packages(base: str, roots: dict[str, tuple[str, str, str]], manifests: dict[str, str]) -> list[dict]:
            """roots: file name -> (package, kind, source text); manifests: package -> manifest text."""
            pkgs: dict[str, list[dict]] = {}
            for fname, (pkg, kind, text) in roots.items():
                path = write(os.path.join(base, pkg, fname), text)
                pkgs.setdefault(pkg, []).append({"kind": [kind], "src_path": path})
            for pkg in manifests:
                pkgs.setdefault(pkg, [])
            out = []
            for n, ts in pkgs.items():
                manifest = write(os.path.join(base, n, "Cargo.toml"), manifests.get(n, inherit))
                out.append({"id": f"{n} 0.1", "name": n, "targets": ts, "manifest_path": manifest})
            return out

        def meta(roots: dict[str, tuple[str, str, str]], manifests: dict[str, str] | None = None,
                 ws: str = ws_deny) -> dict:
            base = os.path.join(tmp, "ws")
            write(os.path.join(base, "Cargo.toml"), ws)
            pkgs = packages(base, roots, manifests or {})
            return {"workspace_root": base, "workspace_members": [p["id"] for p in pkgs], "packages": pkgs}

        def violations(roots: dict[str, tuple[str, str, str]], manifests: dict[str, str] | None = None,
                       ws: str = ws_deny, outside: dict | None = None) -> list[str]:
            """outside: package -> (manifest text, {file name: (kind, source text)})."""
            others = [
                {"packages": packages(os.path.join(tmp, "out"),
                                      {f: (pkg, k, t) for f, (k, t) in files.items()}, {pkg: text})}
                for pkg, (text, files) in (outside or {}).items()
            ]
            return check(meta(roots, manifests, ws), others)[0]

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
        expect("a root allow is reported",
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
        expect("a cfg_attr allow whose reason holds parentheses is reported",
               len(violations({"a.rs": ("a", "lib", "#![deny(unsafe_code)]\n#![cfg_attr(windows, allow("
                                        "unsafe_code, reason = \"Windows FFI (reviewed)\"))]\n")})) == 1)
        expect("a cfg_attr allow under a nested cfg_attr, with a raw-string reason, is reported",
               len(violations({"a.rs": ("a", "lib", "#![deny(unsafe_code)]\n#![cfg_attr(unix, cfg_attr("
                                        "feature = \"x\", allow(unsafe_code, reason = r#\"a \"(b)\" ]\"#)))]\n")})) == 1)
        expect("a deny whose reason holds a bracket and parentheses passes",
               violations({"a.rs": ("a", "lib", "#![deny(unsafe_code, reason = \"no FFI (see ] rule 125)\")]\n"
                                    "#![deny(missing_docs)]\n")}) == [])
        expect("unsafe_code named only inside a reason string is not the lint",
               len(violations({"a.rs": ("a", "lib", "#![deny(missing_docs, reason = \"unsafe_code\")]\n")})) == 1)
        expect("an attribute that does not close is reported, not skipped",
               len(violations({"a.rs": ("a", "lib", "#![deny(unsafe_code, reason = \"open)]\n")})) == 1)
        expect("a cfg_attr allowing another lint beside the deny passes",
               violations({"a.rs": ("a", "lib",
                                    "#![deny(unsafe_code)]\n#![cfg_attr(not(windows), allow(unused))]\n")}) == [])
        expect("a test, bench, example or build script need not carry the deny itself",
               violations({f"{k}.rs": ("a", k, "fn main() {}\n")
                           for k in ("test", "bench", "example", "custom-build")}) == [])
        expect("a root allow in a crate that calls C is reported like any other",
               len(violations({"r.rs": ("randomx-v2-sys", "lib",
                                        "// The C reference's bindings.\n#![allow(unsafe_code)]\n")})) == 1)

        # Every root of every target kind: none weakens the lint.
        for kind in ("test", "bench", "example", "custom-build"):
            expect(f"a {kind} root allow is reported",
                   len(violations({"t.rs": ("a", kind, "#![allow(unsafe_code)]\n")})) == 1)
        expect("a test root's cfg_attr allow is reported",
               len(violations({"t.rs": ("a", "test", "#![cfg_attr(unix, allow(unsafe_code))]\nfn t() {}\n")})) == 1)
        expect("a build script's cfg_attr allow is reported",
               len(violations({"build.rs": ("a", "custom-build",
                                            "#![cfg_attr(windows, allow(unsafe_code))]\nfn main() {}\n")})) == 1)
        expect("a bench root's expect is reported",
               len(violations({"b.rs": ("a", "bench", "#![expect(unsafe_code)]\n")})) == 1)
        expect("an example root's warn is reported",
               len(violations({"e.rs": ("a", "example", "#![warn(unsafe_code)]\n")})) == 1)
        expect("an item allow in a test passes",
               violations({"t.rs": ("a", "test", "#[allow(unsafe_code)]\nfn t() {}\n")}) == [])

        # What rustc passes before a file's first token: a byte-order mark, a shebang line.
        bom, shebang = "﻿", "#!/usr/bin/env -S cargo +nightly -Zscript\n"
        for name, prefix in (("a byte-order mark", bom), ("a shebang", shebang), ("both", bom + shebang)):
            expect(f"a test root's allow after {name} is reported",
                   len(violations({"t.rs": ("a", "test", prefix + "#![allow(unsafe_code)]\nfn t() {}\n")})) == 1)
            expect(f"a build script's cfg_attr allow after {name} is reported",
                   len(violations({"build.rs": ("a", "custom-build", prefix +
                                                "#![cfg_attr(unix, allow(unsafe_code))]\nfn main() {}\n")})) == 1)
            expect(f"a library root's deny after {name} passes",
                   violations({"a.rs": ("a", "lib", prefix + "#![deny(unsafe_code)]\n")}) == [])
        expect("`#!` then `[` past whitespace and a comment is an attribute, not a shebang",
               len(violations({"t.rs": ("a", "test", "#! /* c */\n[allow(unsafe_code)]\n")})) == 1)
        expect("a shebang alone leaves a library root without the deny",
               len(violations({"a.rs": ("a", "lib", shebang + "fn f() {}\n")})) == 1)

        # Every package takes the lint from its manifest.
        lib = {"a.rs": ("a", "lib", "#![deny(unsafe_code)]\n")}
        own = '[package]\nname = "a"\n\n[lints.rust]\nunsafe_code = "{}"\n'
        expect("a member that inherits the workspace's lints passes", violations(lib) == [])
        expect("a member with its own deny passes", violations(lib, {"a": own.format("deny")}) == [])
        expect("a member with its own forbid passes", violations(lib, {"a": own.format("forbid")}) == [])
        expect("a member with its own deny as a table passes",
               violations(lib, {"a": '[package]\nname = "a"\n\n[lints.rust]\n'
                                     'unsafe_code = { level = "deny", priority = 1 }\n'}) == [])
        expect("a member that takes no lint is reported",
               len(violations(lib, {"a": '[package]\nname = "a"\n'})) == 1)
        expect("a member whose own entry warns is reported",
               len(violations(lib, {"a": own.format("warn")})) == 1)
        expect("a member that inherits nothing but other lints is reported",
               len(violations(lib, {"a": '[package]\nname = "a"\n\n[lints.clippy]\npedantic = "warn"\n'})) == 1)
        expect("a workspace without the entry is reported", len(violations(lib, ws="[workspace]\n")) == 1)
        expect("a workspace whose entry warns is reported",
               len(violations(lib, ws='[workspace]\n\n[workspace.lints.rust]\nunsafe_code = "warn"\n')) == 1)
        expect("a manifest that does not parse is reported",
               len(violations(lib, {"a": "[package\n"})) == 1)

        # Packages outside the workspace: their own entry, and no root weakens it.
        out_own = '[package]\nname = "f"\n\n[workspace]\n\n[lints.rust]\nunsafe_code = "deny"\n'
        fuzz = {"fuzz_targets/t.rs": ("bin", "#![no_main]\nfn t() {}\n")}
        expect("an outside package with its own deny passes, its bin root without one",
               violations(lib, outside={"f": (out_own, fuzz)}) == [])
        expect("an outside package without the entry is reported",
               len(violations(lib, outside={"f": ('[package]\nname = "f"\n\n[workspace]\n', fuzz)})) == 1)
        expect("an outside package that only inherits its own empty workspace is reported",
               len(violations(lib, outside={"f": ('[package]\nname = "f"\n\n[workspace]\n\n[lints]\n'
                                                  'workspace = true\n', fuzz)})) == 1)
        expect("an outside package's root allow is reported",
               len(violations(lib, outside={"f": (out_own, {"m.rs": ("bin", "#![allow(unsafe_code)]\n")})})) == 1)
        expect("an outside package's build script cfg_attr allow is reported",
               len(violations(lib, outside={"f": (out_own, {"build.rs": (
                   "custom-build", "#![cfg_attr(unix, allow(unsafe_code))]\n")})})) == 1)

        # The gate's subject (rule 47): packages examined, not manifests found.
        _, read, examined = check(meta(lib), [{"packages": []}])
        expect("an outside manifest naming no package (an empty virtual workspace) examines none, and is refused",
               examined == 0 and refusal(read, examined) is not None)
        twice = packages(os.path.join(tmp, "out"), {"m.rs": ("f", "bin", "fn main() {}\n")}, {"f": out_own})
        _, read, examined = check(meta(lib), [{"packages": twice}, {"packages": twice}])
        expect("a package two outside manifests name is examined once, and the gate holds",
               examined == 1 and refusal(read, examined) is None)
        expect("a workspace with no root read is refused", refusal(0, 1) is not None)

        # The walk for packages outside the workspace.
        tree = os.path.join(tmp, "tree")
        member = write(os.path.join(tree, "rust", "a", "Cargo.toml"), "")
        ws_toml = write(os.path.join(tree, "rust", "Cargo.toml"), "")
        fuzz_toml = write(os.path.join(tree, "rust", "a", "fuzz", "Cargo.toml"), "")
        probe_toml = write(os.path.join(tree, "docs", "probe", "Cargo.toml"), "")
        write(os.path.join(tree, "rust", "target", "x", "Cargo.toml"), "")
        write(os.path.join(tree, ".git", "y", "Cargo.toml"), "")
        found = outside_manifests(tree, {os.path.realpath(member), os.path.realpath(ws_toml)})
        expect("the walk finds the packages outside the workspace and nothing else",
               sorted(found) == sorted([fuzz_toml, probe_toml]))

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
