#!/usr/bin/env python3
# Copyright (c) 2025-2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""P2P-3 slice 1's falsifier 2: the observed type's constructor reachability.

`P2P_3_SLICE_1_PEERLIST_BRIEF.md` SS5 names two falsifiers that check
different things. The membership oracle is a *runtime* check and it passes
over a permissive type right up until a lane writes the unearned promotion.
This gate is the other one, and it is a property of the SOURCE:

  - `Observed` has exactly one public constructor, and it takes `Reached`.
  - `Reached` has no public constructor at all; `complete_dial` makes them.
  - Neither type carries a `verified`-style boolean, which is the brief's own
    stated falsifier for "one type with a flag".
  - `Observed` has no deserialization path, because a persisted entry has no
    dial behind it.

Rule 47: the gate asserts its own subject exists. If the crate, the types or
the constructor are missing, that is a FAILURE and not a pass over nothing --
absence of signal is first evidence the subject is absent.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
ENTRY = REPO / "rust" / "shekyl-peerlist" / "src" / "entry.rs"

OBSERVED = "Observed"
REACHED = "Reached"
SOLE_CTOR = "from_dial"
MAKER = "complete_dial"


def _impl_block(src: str, type_name: str) -> str | None:
    """Return the body of `impl <type_name> { ... }`, brace-matched."""
    m = re.search(rf"^impl\s+{re.escape(type_name)}\s*\{{", src, re.M)
    if not m:
        return None
    depth = 0
    start = m.end() - 1
    for i in range(start, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[start + 1 : i]
    return None


def _public_fns(block: str) -> list[str]:
    return re.findall(r"^\s*pub fn\s+([A-Za-z0-9_]+)", block, re.M)


def check(src: str) -> list[str]:
    """Return a list of failures; empty means green."""
    failures: list[str] = []

    # --- subject assertion (rule 47) ------------------------------------
    for needed in (f"pub struct {OBSERVED}", f"pub struct {REACHED}", f"pub fn {MAKER}"):
        if needed not in src:
            failures.append(f"SUBJECT ABSENT: expected `{needed}` and found none")
    if failures:
        return failures

    observed = _impl_block(src, OBSERVED)
    if observed is None:
        return [f"SUBJECT ABSENT: no `impl {OBSERVED}` block to check"]

    # --- the contract ----------------------------------------------------
    ctors = [f for f in _public_fns(observed) if _returns_self(observed, f)]
    if ctors != [SOLE_CTOR]:
        failures.append(
            f"{OBSERVED} must have exactly one public constructor, `{SOLE_CTOR}`; "
            f"found {ctors or 'none'}"
        )

    if not re.search(rf"pub fn\s+{SOLE_CTOR}\s*\(\s*[A-Za-z0-9_]+\s*:\s*{REACHED}\s*\)", observed):
        failures.append(
            f"{OBSERVED}::{SOLE_CTOR} must take a `{REACHED}` by value -- promotion "
            f"evidence is consumed, so one dial promotes once"
        )

    reached = _impl_block(src, REACHED)
    if reached is not None:
        bad = [f for f in _public_fns(reached) if _returns_self(reached, f)]
        if bad:
            failures.append(
                f"{REACHED} must have no public constructor; `{MAKER}` is the only "
                f"source of promotion evidence. Found {bad}"
            )

    # --- the brief's stated falsifier ------------------------------------
    for flag in re.findall(r"^\s*(?:pub\s+)?([A-Za-z0-9_]*verified[A-Za-z0-9_]*)\s*:\s*bool", src, re.M | re.I):
        failures.append(
            f"a `{flag}: bool` field is the brief's own falsifier: gray and white "
            f"are different TYPES, not one type with a flag"
        )

    # --- no way in through a file ----------------------------------------
    if re.search(rf"impl\s+[A-Za-z:]*Deserialize[A-Za-z:<>'_ ]*\s+for\s+{OBSERVED}\b", src):
        failures.append(
            f"{OBSERVED} must have no deserialization path: a persisted entry has "
            f"no dial behind it, so the store round-trips the hypothesis type only"
        )

    return failures


def _returns_self(block: str, fn: str) -> bool:
    m = re.search(rf"pub fn\s+{re.escape(fn)}\s*\([^)]*\)\s*->\s*([^{{;]+)", block, re.S)
    if not m:
        return False
    ret = m.group(1).strip()
    return ret in {"Self", OBSERVED, REACHED}


SELFTEST_CASES = [
    ("a second public constructor", "pub fn new(a: u8) -> Self { todo!() }", True),
    ("a verified flag", "    pub verified: bool,", True),
    ("an untouched source", "", False),
]


def selftest() -> int:
    """Every check must be able to fail. Mutate the real source and confirm."""
    base = ENTRY.read_text(encoding="utf-8")
    if check(base):
        print("SELFTEST FAIL: the unmutated source is not green", file=sys.stderr)
        return 1
    rc = 0
    for name, injection, expect_failure in SELFTEST_CASES:
        if not injection:
            continue
        if injection.strip().startswith("pub fn"):
            mutated = base.replace(f"impl {OBSERVED} {{", f"impl {OBSERVED} {{\n    {injection}", 1)
        else:
            mutated = base.replace(f"pub struct {OBSERVED} {{", f"pub struct {OBSERVED} {{\n{injection}", 1)
        if mutated == base:
            print(f"SELFTEST FAIL: could not inject {name}", file=sys.stderr)
            rc = 1
            continue
        got = bool(check(mutated))
        if got != expect_failure:
            print(f"SELFTEST FAIL: {name} -> expected failure={expect_failure}, got {got}", file=sys.stderr)
            rc = 1
        else:
            print(f"  selftest ok: {name} is caught")
    # A control on the unmutated input, so a gate that always fails is visible.
    print("  selftest ok: the unmutated source stays green")
    return rc


def main() -> int:
    if "--selftest" in sys.argv:
        return selftest()
    if not ENTRY.is_file():
        print(f"FAIL: {ENTRY.relative_to(REPO)} does not exist -- the gate has no subject", file=sys.stderr)
        return 1
    failures = check(ENTRY.read_text(encoding="utf-8"))
    if failures:
        print(f"FAIL: {ENTRY.relative_to(REPO)} breaks slice 1's promotion contract:", file=sys.stderr)
        for f in failures:
            print(f"  - {f}", file=sys.stderr)
        return 1
    print(f"OK: {OBSERVED} is constructible only from a completed dial result")
    return 0


if __name__ == "__main__":
    sys.exit(main())
