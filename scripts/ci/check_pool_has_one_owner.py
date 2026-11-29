#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
#
# The pool has one owner (docs/completed/POOL_OWNER_ROUND.md RV-1, RV-9).
#
# One thread in shekyl-mempool holds the transaction pool and every other
# part of the node sends it messages. A lock around the pool would let a
# second holder reach in and run the pool's steps itself, which is what the
# round removed: six holders behind `Arc<Mutex<Pool>>`, each running proofs
# where it stood. This gate refuses a `Mutex` or `RwLock` whose type
# argument is the mempool's `Pool`, in any Rust file that is not a test.
#
# A test file is one under a `tests/` directory, or named `tests.rs`,
# `*_tests.rs` or `test_support.rs`. Code inside a `#[cfg(test)]` module of
# a production file is NOT exempt: the gate reads text, not cfg, and a
# false red there is fixed by moving the test, never by widening this.
#
# Instance of 47-gate-subject-assertion.mdc: the gate asserts the owner it
# protects exists (`pub struct OwnerThread` in the mempool's owner) and
# that it read Rust files at all, so a moved tree cannot pass in silence.
#
# Usage: check_pool_has_one_owner.py [--selftest] [ROOT]

from __future__ import annotations

import re
import sys
import tempfile
from pathlib import Path

LOCK = re.compile(r"\b(?:Mutex|RwLock)\s*<\s*(?:\w+\s*::\s*)*Pool\s*>")
OWNER = Path("rust/shekyl-mempool/src/owner/core.rs")
OWNER_TYPE = "pub struct OwnerThread"


def is_test_file(path: Path) -> bool:
    name = path.name
    return (
        "tests" in path.parts[:-1]
        or name == "tests.rs"
        or name.endswith("_tests.rs")
        or name == "test_support.rs"
    )


def scan(root: Path) -> tuple[int, list[str]]:
    """Rust files read, and every refused line as `path:line: text`."""
    read = 0
    refused = []
    rust = root / "rust"
    for path in sorted(rust.rglob("*.rs")):
        rel = path.relative_to(root)
        if "target" in rel.parts:
            continue
        read += 1
        if is_test_file(rel):
            continue
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            code = line.split("//", 1)[0]
            if LOCK.search(code):
                refused.append(f"{rel}:{n}: {line.strip()}")
    return read, refused


def check(root: Path) -> int:
    owner = root / OWNER
    if not owner.is_file() or OWNER_TYPE not in owner.read_text(encoding="utf-8"):
        print(f"pool owner gate: {OWNER} has no `{OWNER_TYPE}`: the subject is gone")
        return 2
    read, refused = scan(root)
    if read == 0:
        print("pool owner gate: no Rust file read under rust/: the subject is gone")
        return 2
    if refused:
        print("pool owner gate: a lock around the pool, outside a test:")
        for hit in refused:
            print(f"  {hit}")
        print("The pool has one owner (POOL_OWNER_ROUND.md RV-1): send it a message.")
        return 1
    print(f"pool owner gate: {read} Rust files, no lock around the pool outside tests")
    return 0


def selftest() -> int:
    """A planted lock is refused, a test file's is allowed, a comment is not code."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        owner = root / OWNER
        owner.parent.mkdir(parents=True)
        owner.write_text(f"{OWNER_TYPE} {{}}\n", encoding="utf-8")
        tests = root / "rust/shekyl-node/tests/pool.rs"
        tests.parent.mkdir(parents=True)
        tests.write_text("let p: Arc<Mutex<Pool>> = todo!();\n", encoding="utf-8")
        lib = root / "rust/shekyl-node/src/lib.rs"
        lib.parent.mkdir(parents=True)
        lib.write_text("// the old Arc<Mutex<Pool>> is gone\nstruct S;\n", encoding="utf-8")
        if check(root) != 0:
            print("selftest: a test file's lock or a comment was refused")
            return 1
        lib.write_text("struct S { p: Arc<RwLock<shekyl_mempool::Pool>> }\n", encoding="utf-8")
        if check(root) != 1:
            print("selftest: a planted lock in production code was not refused")
            return 1
        owner.write_text("struct Moved;\n", encoding="utf-8")
        if check(root) != 2:
            print("selftest: a missing owner did not fail the gate")
            return 1
    print("pool owner gate selftest: planted lock refused, tests and comments allowed")
    return 0


def main(argv: list[str]) -> int:
    args = [a for a in argv if a != "--selftest"]
    if "--selftest" in argv and selftest() != 0:
        return 1
    root = Path(args[0]) if args else Path(__file__).resolve().parents[2]
    return check(root)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
