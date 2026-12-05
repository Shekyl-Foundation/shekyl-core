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

The attributes are read as token trees, not matched as text: string and
char literals are read past, so a parenthesis or bracket in a
`reason = "..."` is no delimiter, a lint is named by a bare identifier
argument only, and a `cfg_attr` nested in another is read at any depth. An
attribute that does not close is a failure, not a skip.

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
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

# Rule 145: the only packages that may lift the deny at their root.
ROOT_ALLOWED = ("randomx-v2-sys", "shekyl-randomx-differential")

# The target kinds whose root is a crate that can ship or be depended on.
ROOT_KINDS = frozenset({"lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro", "bin"})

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


def inner_attributes(text: str) -> list[list]:
    """The inner attributes (`#![...]`) that open a source file, each as the token trees inside its
    brackets. Comments and whitespace between them are skipped; the first other token ends the
    list. String and char literals are read past, so a bracket or parenthesis inside one is not a
    delimiter."""
    attrs = []
    i = 0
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
            read += 1
            where = os.path.relpath(path, ROOT)
            with open(path, encoding="utf-8") as fh:
                try:
                    always, conditional = lint_levels(inner_attributes(fh.read()))
                except Unreadable as err:
                    failures.append(f"{where}: its inner attributes do not read ({err})")
                    continue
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
