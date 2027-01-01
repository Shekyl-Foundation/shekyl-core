#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
# All rights reserved.
# BSD-3-Clause
"""Every shipped binary hardens its process first (rule 135, first bullet).

Rule 135 names no binary (Rick, 2026-12-29): every binary in the release
matrix calls `shekyl_process::start` as the first statement of its `main`,
or of the library `main` its `main` hands its arguments to, and refuses to
start if it fails. This gate reads the matrix and holds every binary to it,
so a binary is covered the day it enters the matrix.

The subject, read with no toolchain:
  * the matrix: every `binaries` list in `rust/xtask/matrix.toml`, every
    host's, as one set;
  * each binary's source: the `[[bin]]` of that name in a tracked
    `rust/*/Cargo.toml`, or a package of that name with `src/main.rs`;
  * its `main`: the first statement of every top-level `fn main`'s body
    (a file may hold one per `#[cfg]`), comments skipped.

A first statement passes when it calls `shekyl_process::start` (`if let
Err(..) = shekyl_process::start(..)`, `match shekyl_process::start(..)`, or
the call alone) and carries no `cfg` attribute, which would remove it on
some platform. A `main` that only hands its arguments on passes when every
statement before the hand-off binds `std::env::args_os()` (collected at
most), the hand-off statement is `<crate>::main(<a bound name>)` and
nothing else (alone, inside `std::process::exit(..)`, returned or bound),
no `cfg` sits on any of them, and every `pub fn main` of that workspace
library passes as above. One hand-off is followed, no more.

Rule 47: the matrix must name at least one binary, and each must resolve
to one source. `--selftest` plants each passing and failing shape.
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

MATRIX = "rust/xtask/matrix.toml"
START = re.compile(
    r"^(?:if\s+let\s+Err\s*\([^)]*\)\s*=\s*|match\s+|let\s+\w+\s*=\s*)?"
    r"shekyl_process::start\s*\("
)
ARGS_BINDING = re.compile(
    r"^let\s+(?:mut\s+)?(\w+)\s*(?::[^=]+)?=\s*std::env::args_os\(\)"
    r"(?:\s*\.\s*collect(?:::<[^>]*>)?\(\))?\s*;$",
    re.S,
)
# The hand-off is the whole statement: `<crate>::main(<args>)`, alone, as
# `std::process::exit(..)`'s argument, returned, or bound by `let`. Its one
# argument is a name a binding before it took from `args_os()`, so nothing
# runs before the library's main does.
HAND_OFF = re.compile(
    r"^(?P<exit>std::process::exit\s*\(\s*)?(?:return\s+|let\s+(?:mut\s+)?\w+\s*(?::[^=]+)?=\s*)?"
    r"(?P<crate>[a-z][a-z0-9_]*)::main\s*\(\s*&?\s*(?P<arg>\w+)\s*\)"
    r"(?P<close>\s*\))?\s*;?$"
)
CFG = re.compile(r"#!?\[\s*cfg(?:_attr)?\b")


def matrix_binaries(root: Path) -> list[str]:
    data = tomllib.loads((root / MATRIX).read_text())
    found: set[str] = set()

    def walk(node: object) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "binaries" and isinstance(value, list):
                    found.update(str(v) for v in value)
                else:
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(data)
    return sorted(found)


def manifests(root: Path) -> list[Path]:
    try:
        out = subprocess.run(
            ["git", "ls-files", "-z", "--", "rust/*/Cargo.toml"],
            cwd=root,
            check=True,
            capture_output=True,
        ).stdout
        listed = [root / p for p in out.decode().split("\0") if p]
    except (subprocess.CalledProcessError, FileNotFoundError):
        listed = []
    return listed or sorted(root.glob("rust/*/Cargo.toml"))


def workspace(root: Path) -> tuple[dict[str, list[Path]], dict[str, Path]]:
    """Binary name -> main sources; library crate name -> lib.rs."""
    bins: dict[str, list[Path]] = {}
    libs: dict[str, Path] = {}
    for manifest in manifests(root):
        crate = manifest.parent
        data = tomllib.loads(manifest.read_text())
        package = data.get("package", {}).get("name")
        declared = data.get("bin", [])
        for entry in declared:
            name = entry.get("name")
            path = entry.get("path", "src/main.rs")
            if name:
                bins.setdefault(name, []).append(crate / path)
        if package and not declared and (crate / "src/main.rs").is_file():
            bins.setdefault(package, []).append(crate / "src/main.rs")
        lib = crate / data.get("lib", {}).get("path", "src/lib.rs")
        if package and lib.is_file():
            libs[package.replace("-", "_")] = lib
    return bins, libs


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def bodies_of_main(source: str, public: bool) -> list[str | None]:
    """The body of every top-level `fn main` in `source`, in order.

    A file may hold more than one, each under its own `#[cfg]`; every one
    is a `main` some platform builds, so every one is checked. An entry is
    None when its body cannot be read.
    """
    pattern = re.compile(
        r"^pub\s+fn\s+main\s*\(" if public else r"^(?:async\s+)?fn\s+main\s*\(", re.M
    )
    text = strip_comments(source)
    found: list[str | None] = []
    for match in pattern.finditer(text):
        open_at = text.find("{", match.end())
        body = None
        if open_at >= 0:
            depth = 0
            for index in range(open_at, len(text)):
                if text[index] == "{":
                    depth += 1
                elif text[index] == "}":
                    depth -= 1
                    if depth == 0:
                        body = text[open_at + 1 : index]
                        break
        found.append(body)
    return found


def statements(body: str) -> list[tuple[str, str]]:
    """Top-level statements in order, each as (its attributes, its text)."""
    out: list[str] = []
    depth = 0
    current = ""
    for char in body:
        current += char
        if char in "({[":
            depth += 1
        elif char in ")}]":
            depth -= 1
            if char == "}" and depth == 0:
                out.append(current.strip())
                current = ""
        elif char == ";" and depth == 0:
            out.append(current.strip())
            current = ""
    if current.strip():
        out.append(current.strip())
    cleaned = []
    pending = ""
    for statement in out:
        attrs = re.match(r"^(?:#!?\[[^\]]*\]\s*)*", statement).group(0)
        text = statement[len(attrs):].strip()
        pending += attrs
        if text:
            cleaned.append((pending, text))
            pending = ""
    return cleaned


def first_is_start(body: str) -> bool:
    """The first statement calls start, and no `cfg` can remove it."""
    found = statements(body)
    return bool(found) and START.match(found[0][1]) is not None and not CFG.search(found[0][0])


def check_binary(name: str, sources: list[Path], libs: dict[str, Path], root: Path) -> str | None:
    """None when `name` hardens first, else why not."""

    def rel(path: Path) -> str:
        try:
            return str(path.relative_to(root))
        except ValueError:
            return str(path)

    if len(sources) != 1:
        return f"{name}: {len(sources)} sources in the workspace, not one"
    source = sources[0]
    if not source.is_file():
        return f"{name}: {rel(source)} does not exist"
    bodies = bodies_of_main(source.read_text(), public=False)
    if not bodies:
        return f"{name}: no `fn main` in {rel(source)}"
    for body in bodies:
        if body is None:
            return f"{name}: a `fn main` in {rel(source)} has no body this gate can read"
        error = check_main(name, rel(source), body, libs, rel)
        if error:
            return error
    return None


def check_main(name: str, where: str, body: str, libs: dict[str, Path], rel) -> str | None:
    """None when this `main` starts first, directly or by one hand-off."""
    if first_is_start(body):
        return None
    bound: set[str] = set()
    for attrs, statement in statements(body):
        if CFG.search(attrs):
            break
        binding = ARGS_BINDING.match(statement)
        if binding:
            bound.add(binding.group(1))
            continue
        hand_off = HAND_OFF.match(statement)
        if hand_off is None or hand_off.group("arg") not in bound:
            break
        if bool(hand_off.group("exit")) != bool(hand_off.group("close")):
            break
        crate = hand_off.group("crate")
        lib = libs.get(crate)
        if lib is None:
            return f"{name}: {where}'s main hands off to {crate}::main, which is not a workspace library"
        lib_bodies = bodies_of_main(lib.read_text(), public=True)
        if not lib_bodies:
            return f"{name}: {crate} has no `pub fn main` in {rel(lib)}"
        if all(b is not None and first_is_start(b) for b in lib_bodies):
            return None
        return f"{name}: a {crate}::main ({rel(lib)})'s first statement is not shekyl_process::start"
    return (
        f"{name}: the first statement of a main in {where} is not shekyl_process::start "
        "(or a cfg can remove it)"
    )


def check(root: Path) -> list[str]:
    binaries = matrix_binaries(root)
    if not binaries:
        return [f"{MATRIX} names no binary: a gate over nothing passes for the wrong reason"]
    bins, libs = workspace(root)
    errors = [e for b in binaries if (e := check_binary(b, bins.get(b, []), libs, root))]
    if not errors:
        print(
            f"binaries start first: {len(binaries)} binaries in the release matrix "
            f"({', '.join(binaries)}), each calls shekyl_process::start first"
        )
    return errors


def plant(root: Path, files: dict[str, str]) -> None:
    for path, text in files.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)


def selftest() -> int:
    good_direct = (
        "fn main() -> ExitCode {\n"
        "    // The first statement is start.\n"
        "    if let Err(e) = shekyl_process::start(PROGRAM) {\n"
        "        return ExitCode::FAILURE;\n    }\n    run()\n}\n"
    )
    good_hand_off = (
        "#![deny(unsafe_code)]\nfn main() {\n"
        "    let args: Vec<_> = std::env::args_os().collect();\n"
        "    std::process::exit(daemon_lib::main(&args));\n}\n"
    )
    lib_good = (
        "pub fn main(args: &[OsString]) -> i32 {\n"
        "    if let Err(e) = shekyl_process::start(PROGRAM) {\n        return 1;\n    }\n"
        "    0\n}\n"
    )
    lib_late = (
        "pub fn main(args: &[OsString]) -> i32 {\n    let x = read_config(args);\n"
        "    if let Err(e) = shekyl_process::start(PROGRAM) {\n        return 1;\n    }\n"
        "    x\n}\n"
    )
    late = (
        "fn main() {\n    let config = load();\n"
        "    if let Err(e) = shekyl_process::start(PROGRAM) {\n        return;\n    }\n}\n"
    )
    cfg_start = (
        "fn main() {\n    #[cfg(unix)]\n"
        "    if let Err(e) = shekyl_process::start(PROGRAM) {\n        return;\n    }\n}\n"
    )
    start = "    if let Err(e) = shekyl_process::start(PROGRAM) {\n        return;\n    }\n"
    two_mains_good = f"#[cfg(unix)]\nfn main() {{\n{start}}}\n#[cfg(windows)]\nfn main() {{\n{start}}}\n"
    second_main_late = f"#[cfg(unix)]\nfn main() {{\n{start}}}\n#[cfg(windows)]\nfn main() {{\n    run();\n{start}}}\n"
    hand_off_work = (
        "fn main() {\n    let args: Vec<_> = std::env::args_os().collect();\n"
        "    std::process::exit(daemon_lib::main(&prepare(args)));\n}\n"
    )
    hand_off_in_string = (
        "fn main() {\n    let args: Vec<_> = std::env::args_os().collect();\n"
        "    let s = format!(\"daemon_lib::main(args)\"); daemon_lib::main(&args);\n}\n"
    )
    matrix = '[[host]]\nbinaries = ["one", "two"]\n[[host]]\nbinaries = ["two"]\n'
    one = '[package]\nname = "one"\n[[bin]]\nname = "one"\npath = "src/main.rs"\n'
    two = '[package]\nname = "two"\n'
    lib = '[package]\nname = "daemon-lib"\n'
    cases = [
        ("both shapes pass", {"rust/one/src/main.rs": good_direct, "rust/two/src/main.rs": good_hand_off, "rust/daemon-lib/src/lib.rs": lib_good}, True),
        ("start as a later statement fails", {"rust/one/src/main.rs": late, "rust/two/src/main.rs": good_hand_off, "rust/daemon-lib/src/lib.rs": lib_good}, False),
        ("a library main that starts late fails", {"rust/one/src/main.rs": good_direct, "rust/two/src/main.rs": good_hand_off, "rust/daemon-lib/src/lib.rs": lib_late}, False),
        ("two cfg mains that both start pass", {"rust/one/src/main.rs": two_mains_good, "rust/two/src/main.rs": good_hand_off, "rust/daemon-lib/src/lib.rs": lib_good}, True),
        ("a cfg on the start statement fails", {"rust/one/src/main.rs": cfg_start, "rust/two/src/main.rs": good_hand_off, "rust/daemon-lib/src/lib.rs": lib_good}, False),
        ("a second main that starts late fails", {"rust/one/src/main.rs": second_main_late, "rust/two/src/main.rs": good_hand_off, "rust/daemon-lib/src/lib.rs": lib_good}, False),
        ("a hand-off that runs work first fails", {"rust/one/src/main.rs": good_direct, "rust/two/src/main.rs": hand_off_work, "rust/daemon-lib/src/lib.rs": lib_good}, False),
        ("a hand-off named in a string fails", {"rust/one/src/main.rs": good_direct, "rust/two/src/main.rs": hand_off_in_string, "rust/daemon-lib/src/lib.rs": lib_good}, False),
        ("a matrix binary with no source fails", {"rust/one/src/main.rs": good_direct, "rust/daemon-lib/src/lib.rs": lib_good}, False),
    ]
    failures = 0
    for label, sources, expect_pass in cases:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plant(root, {MATRIX: matrix, "rust/one/Cargo.toml": one, "rust/two/Cargo.toml": two, "rust/daemon-lib/Cargo.toml": lib, **sources})
            if "rust/two/src/main.rs" not in sources:
                (root / "rust/two/Cargo.toml").write_text('[package]\nname = "two"\n[[bin]]\nname = "two"\npath = "src/gone.rs"\n')
            errors = check(root)
            if (not errors) != expect_pass:
                failures += 1
                print(f"FAIL (selftest): {label}: {errors or 'passed'}", file=sys.stderr)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        plant(root, {MATRIX: "[[host]]\nbinaries = []\n"})
        if not check(root):
            failures += 1
            print("FAIL (selftest): an empty matrix passed", file=sys.stderr)
    if failures:
        return 1
    print(f"binaries start first: selftest, {len(cases) + 1} planted cases read right")
    return 0


def main() -> int:
    if sys.argv[1:] == ["--selftest"]:
        return selftest()
    root = Path(
        subprocess.run(
            ["git", "rev-parse", "--show-toplevel"], check=True, capture_output=True, text=True
        ).stdout.strip()
    )
    errors = check(root)
    for error in errors:
        print(f"FAIL: {error}", file=sys.stderr)
    if errors:
        print(
            "  Rule 135: every binary in the release matrix calls shekyl_process::start as the\n"
            "  first statement of main, or of the library main its main hands its arguments to.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
