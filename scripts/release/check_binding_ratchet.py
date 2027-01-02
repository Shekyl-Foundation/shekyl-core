#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""The domain-binding ratchet gate for a release cut (`docs/RELEASE_PROMOTION.md` §4).

`docs/design/DOMAIN_BINDING_RATCHET.tsv` lists the registry rows the binding
gate cannot yet hold to their binding (the signing envelope §2.5;
`NETWORK_IDENTITY.md` §2.4.1): an input site that takes raw bytes, an id or
name row not declared as a domain constant, a row with no ruled binding. The
list only shrinks (its counts are pinned in
`rust/shekyl-crypto-pq/tests/domain_binding.rs`), and it must be empty at the
genesis release, v3.1.0 (Rick, 2026-11-05): a cut at or past it with any row
left is refused. A row leaves when its site is fixed; this gate takes no
exemption on its command line.

It reads the file, not a build, and an unreadable file or an unknown section
is a failure, not a skip (rule 47: the gate asserts its own subject).

Releases compare by SemVer as `docs/VERSIONING.md` defines them:
`3.1.0-alpha.1 < 3.1.0-beta.1 < 3.1.0-rc.1 < 3.1.0`.

Usage:
  check_binding_ratchet.py <candidate-tag> [--root DIR]
  check_binding_ratchet.py --selftest

Exit status: 0 = the cut is before v3.1.0, or the ratchet is empty;
1 = rows remain at or past v3.1.0, or the file could not be read; 2 = usage.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RATCHET = Path("docs/design/DOMAIN_BINDING_RATCHET.tsv")
GENESIS_RELEASE = "v3.1.0"
SECTIONS = ("input-raw", "unframed", "pending")

# The one release-tag grammar, verbatim from rust/xtask/src/version.rs
# (scripts/ci/check_release_tag_grammar.py holds the copies to it).
RELEASE_TAG_GRAMMAR = r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.]+)?$"
_TAG = re.compile(RELEASE_TAG_GRAMMAR)


def release_key(tag: str) -> tuple:
    """SemVer precedence: the core, then a release above any pre-release,
    then the pre-release's dot-separated identifiers (numbers numerically,
    below words; words by ASCII)."""
    m = _TAG.fullmatch(tag)
    if not m:
        raise ValueError(f"{tag!r} is not a release identifier (vMAJOR.MINOR.PATCH[-pre])")
    core = tuple(int(x) for x in m.group(1, 2, 3))
    suffix = m.group(4)
    if suffix is None:
        return core + ((1,),)
    pre = suffix[1:]
    ids = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
    return core + ((0,) + ids,)


def ratchet_rows(text: str) -> list[tuple[str, str]]:
    """(section, literal) for every row of the ratchet."""
    rows = []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split("\t")
        if len(fields) != 3 or not fields[1]:
            raise ValueError(f"line {n}: expected section, literal, note")
        if fields[0] not in SECTIONS:
            raise ValueError(f"line {n}: unknown section {fields[0]!r}")
        rows.append((fields[0], fields[1]))
    if "# section\tliteral\tnote" not in text:
        raise ValueError("no column header: this is not the ratchet")
    return rows


def check(candidate: str, text: str) -> list[str]:
    cut = release_key(candidate)
    rows = ratchet_rows(text)
    if cut < release_key(GENESIS_RELEASE):
        return []
    return [
        f"{literal} is still in the binding ratchet ({section}) at {candidate}: "
        f"the ratchet must be empty at {GENESIS_RELEASE}"
        for section, literal in rows
    ]


_HEADER = "# the ratchet\n# section\tliteral\tnote\n"
_SAMPLE = _HEADER + "input-raw\tshekyl/a-v1\tno type yet\npending\tshekyl/b-v1\tno ruling\n"


def selftest() -> int:
    order = ["v3.1.0-alpha.2", "v3.1.0-alpha.11", "v3.1.0-beta.1", "v3.1.0-rc.1", "v3.1.0", "v3.1.1", "v3.2.0-alpha.1"]
    keys = [release_key(t) for t in order]
    assert keys == sorted(keys) and len(set(keys)) == len(keys), "SemVer precedence"
    for bad in ("3.1", "v3.1.0-", "next", "3.1.0-alpha.1", "V3.1.0-alpha.1", "v03.1.0"):
        try:
            release_key(bad)
        except ValueError:
            continue
        raise AssertionError(f"{bad!r} parsed as a release")
    assert check("v3.1.0-rc.1", _SAMPLE) == [], "before genesis, rows may remain"
    refused = check("v3.1.0", _SAMPLE)
    assert len(refused) == 2 and "shekyl/a-v1" in refused[0], refused
    assert len(check("v3.2.0", _SAMPLE)) == 2, "past genesis"
    assert check("v3.1.0", _HEADER) == [], "an empty ratchet passes the cut"
    for broken in (
        _SAMPLE.replace("input-raw", "inputraw"),
        _SAMPLE.replace("\tno ruling", ""),
        _SAMPLE.replace("# section\tliteral\tnote\n", ""),
    ):
        try:
            check("v3.0.0", broken)
        except ValueError:
            continue
        raise AssertionError("a ratchet the gate cannot read must fail, not pass")
    print("binding-ratchet gate selftest: ok")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("candidate", nargs="?")
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--selftest", action="store_true")
    args = parser.parse_args()
    if args.selftest:
        return selftest()
    if not args.candidate:
        parser.print_usage(sys.stderr)
        return 2
    try:
        refusals = check(args.candidate, (args.root / RATCHET).read_text())
    except (OSError, ValueError) as e:
        print(f"binding ratchet: {e}", file=sys.stderr)
        return 1
    for r in refusals:
        print(f"refused: {r}", file=sys.stderr)
    if refusals:
        return 1
    print(f"binding ratchet: nothing refuses the cut at {args.candidate}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
