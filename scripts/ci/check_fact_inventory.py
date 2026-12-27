#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""Every persisted block the schema snapshots pin has one inventory row.

Rule 48 (one owner per fact) says every persisted field is one of five kinds
and has one owner. Core rule 148 holds shekyl-core's inventory: a row for each
persisted block, table and cell, with its kind. This gate holds that
inventory to the schema snapshots of rule 142, in both directions.

The subjects, read from the snapshot files themselves:

  engine-state/<stem>      each rust/shekyl-engine-state/schemas/<stem>.snap
  chain-store/table/<name> each row under [tables] in the chain store's tables.snap
  chain-store/cell/<key>   each row under [cells] in the chain store's properties.snap
  peerlist/<stem>          each rust/shekyl-peerlist/schemas/<stem>.snap
  crypto-pq/<stem>         each rust/shekyl-crypto-pq/schemas/<stem>.snap

It fails when:

  - a subject has no inventory row, or has two;
  - an inventory row names a subject no snapshot holds;
  - a row's kind is not one of the rule's five, `mixed`, `foreign` or
    `unclassified`;
  - a `record` row has no loss statement, or a `cache` row does not say what
    fetching it again costs;
  - a `foreign` row does not say whether a secret of ours is in it;
  - a `mixed` or `unclassified` row names no lane that owns it;
  - a snapshot directory or catalogue is missing, a catalogue's stated count
    is not its row count, or a tree yields fewer subjects than its floor: an
    inventory held to nothing is not held (rule 47).

A persisted file that no snapshot pins (a keys file, a redb the wallet keeps
beside its ledger, a channel key) is listed in rule 148 by hand, in rows whose
subject starts with `file/`. This gate does not find those and says so when it
passes.

Usage:
  check_fact_inventory.py             check this checkout
  check_fact_inventory.py --selftest  plant each defect and require a failure
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
INVENTORY = ".cursor/rules/148-one-owner-per-fact-core.mdc"
ENGINE_STATE = "rust/shekyl-engine-state/schemas"
CHAIN_STORE = "rust/shekyl-chain-store/schemas"
PEERLIST = "rust/shekyl-peerlist/schemas"
KEYSTORE = "rust/shekyl-crypto-pq/schemas"

# Fewer subjects than this in a tree, and a green gate would mean the tree was
# not read (rule 47). Each floor is below the count at the commit that added
# the gate (14, 47, 8, 1) and is not a pin: adding a block never trips it.
FLOORS = {"engine-state": 10, "chain-store/table": 40, "chain-store/cell": 6, "peerlist": 1, "crypto-pq": 3}

KINDS = ("chain", "view", "record", "secret", "cache", "mixed", "foreign", "unclassified")

# What a row of these kinds must say in its fourth column, by the words that
# open the sentence. A bare non-empty cell would pass a cache row that
# describes the data and never says what its loss costs.
CACHE_COST = "Fetching it again:"
FOREIGN_SECRET = "Secrets of ours:"
GATED_PREFIXES = tuple(FLOORS)
ROW_RE = re.compile(r"^\|\s*`([a-z0-9_./-]+)`\s*\|(.*)\|\s*$")


class GateError(Exception):
    """The gate could not ask its question (exit 2)."""


def snap_stems(root: str, rel: str) -> list[str]:
    path = os.path.join(root, rel)
    if not os.path.isdir(path):
        raise GateError(f"{rel}: no such directory; the gate has no subject there")
    return sorted(f[:-5] for f in os.listdir(path) if f.endswith(".snap"))


def catalogue(root: str, rel: str, section: str) -> list[str]:
    """The row names of one `[section]` catalogue, held to its stated count."""
    path = os.path.join(root, rel)
    if not os.path.isfile(path):
        raise GateError(f"{rel}: no such file; the gate has no subject there")
    stated = None
    names: list[str] = []
    inside = False
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line == f"[{section}]":
                inside = True
                continue
            if line.startswith("["):
                inside = False
                continue
            name, sep, value = line.partition("=")
            if not sep:
                raise GateError(f"{rel}: a line that is not `name = value`: {line!r}")
            if inside:
                names.append(name.strip())
            elif name.strip() == section:
                stated = int(value.strip())
    if stated is None:
        raise GateError(f"{rel}: no `{section} = <count>` line")
    if stated != len(names):
        raise GateError(f"{rel}: states {stated} {section}, lists {len(names)}")
    return names


def subjects(root: str) -> dict[str, list[str]]:
    found = {
        "engine-state": snap_stems(root, ENGINE_STATE),
        "chain-store/table": catalogue(root, f"{CHAIN_STORE}/tables.snap", "tables"),
        "chain-store/cell": catalogue(root, f"{CHAIN_STORE}/properties.snap", "cells"),
        "peerlist": snap_stems(root, PEERLIST),
        "crypto-pq": snap_stems(root, KEYSTORE),
    }
    for tree, names in found.items():
        if len(names) < FLOORS[tree]:
            raise GateError(
                f"{tree}: {len(names)} subject(s), below the floor of {FLOORS[tree]}; "
                "the snapshots were not read"
            )
    return found


def inventory_rows(root: str) -> list[tuple[str, list[str]]]:
    path = os.path.join(root, INVENTORY)
    if not os.path.isfile(path):
        raise GateError(f"{INVENTORY}: no such file; there is no inventory to hold")
    rows = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            match = ROW_RE.match(line.rstrip("\n"))
            if match:
                cells = [cell.strip() for cell in match.group(2).split("|")]
                rows.append((match.group(1), cells))
    return rows


def check(root: str) -> tuple[list[str], int, int]:
    """Failures, the number of gated subjects, the number of `file/` rows."""
    found = subjects(root)
    expected = {f"{tree}/{name}" for tree, names in found.items() for name in names}
    rows = inventory_rows(root)
    fails: list[str] = []
    seen: dict[str, int] = {}
    by_hand = 0
    for subject, cells in rows:
        seen[subject] = seen.get(subject, 0) + 1
        gated = subject.startswith(GATED_PREFIXES)
        if not gated and not subject.startswith("file/"):
            fails.append(f"{subject}: a row whose subject is neither a snapshot's nor `file/…`")
            continue
        by_hand += 0 if gated else 1
        # Columns after the subject: kind, owner, stamp or loss statement,
        # breach and its lane.
        if len(cells) != 4:
            fails.append(f"{subject}: {len(cells)} cell(s) after the subject, expected 4")
            continue
        kind, owner, statement, lane = cells
        if kind not in KINDS:
            fails.append(f"{subject}: kind {kind!r} is none of {', '.join(KINDS)}")
        if not owner:
            fails.append(f"{subject}: no owner")
        if kind == "record" and not statement:
            fails.append(f"{subject}: a record with no loss statement")
        if kind == "cache" and CACHE_COST not in statement:
            fails.append(f"{subject}: a cache that does not say `{CACHE_COST}` and the cost")
        if kind == "foreign" and FOREIGN_SECRET not in statement:
            fails.append(f"{subject}: a foreign store that does not say `{FOREIGN_SECRET}` and which")
        if kind in ("mixed", "unclassified") and not lane:
            fails.append(f"{subject}: {kind}, and no lane owns it")
        if gated and subject not in expected:
            fails.append(f"{subject}: an inventory row for a block no snapshot holds")
    for subject, count in sorted(seen.items()):
        if count > 1:
            fails.append(f"{subject}: {count} inventory rows")
    for subject in sorted(expected - set(seen)):
        fails.append(f"{subject}: persisted, and no inventory row says what kind it is")
    return fails, len(expected), by_hand


def selftest() -> int:
    """Plant each defect in a copy and require the gate to name it."""
    base_fails, _, _ = check(ROOT)
    if base_fails:
        print("fact inventory selftest: the tree itself is red; fix that first", file=sys.stderr)
        return 1
    rels = [INVENTORY, ENGINE_STATE, CHAIN_STORE, PEERLIST, KEYSTORE]

    def planted(mutate, expect: str, label: str) -> bool:
        with tempfile.TemporaryDirectory() as tmp:
            for rel in rels:
                src, dst = os.path.join(ROOT, rel), os.path.join(tmp, rel)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                if os.path.isdir(src):
                    shutil.copytree(src, dst)
                else:
                    shutil.copy(src, dst)
            mutate(tmp)
            try:
                fails, _, _ = check(tmp)
            except GateError as err:
                fails = [str(err)]
            if not any(expect in fail for fail in fails):
                print(f"fact inventory selftest: {label}: not caught", file=sys.stderr)
                return False
            return True

    def edit_inventory(transform):
        def mutate(tmp):
            path = os.path.join(tmp, INVENTORY)
            with open(path, encoding="utf-8") as handle:
                lines = handle.readlines()
            with open(path, "w", encoding="utf-8") as handle:
                handle.writelines(transform(lines))
        return mutate

    def drop_row(subject):
        return lambda lines: [l for l in lines if not l.startswith(f"| `{subject}`")]

    def add_line(line):
        return lambda lines: lines + [line + "\n"]

    def new_snap(tmp):
        open(os.path.join(tmp, ENGINE_STATE, "planted_block.snap"), "w").close()

    def new_table(tmp):
        path = os.path.join(tmp, CHAIN_STORE, "tables.snap")
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        count = len(catalogue(tmp, f"{CHAIN_STORE}/tables.snap", "tables"))
        text = text.replace(f"tables = {count}", f"tables = {count + 1}")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text + "planted_table = #99 map<u64, u64>\n")

    def no_dir(tmp):
        shutil.rmtree(os.path.join(tmp, PEERLIST))

    def empty_dir(tmp):
        for name in os.listdir(os.path.join(tmp, ENGINE_STATE)):
            os.remove(os.path.join(tmp, ENGINE_STATE, name))

    cases = [
        (edit_inventory(drop_row("engine-state/ledger_block")), "no inventory row", "a block with no row"),
        (edit_inventory(drop_row("chain-store/cell/total_burned")), "no inventory row", "a cell with no row"),
        (new_snap, "engine-state/planted_block: persisted", "a new block"),
        (new_table, "chain-store/table/planted_table: persisted", "a new table"),
        (edit_inventory(add_line("| `engine-state/no_such_block` | view | wallet | tip | |")),
         "no snapshot holds", "a row with no block"),
        (edit_inventory(add_line("| `file/planted` | copy | wallet | | |")), "kind 'copy'", "an unknown kind"),
        (edit_inventory(add_line("| `file/planted` | cache | wallet | Chain bodies | |")),
         "a cache that does not say", "a cache with no fetch cost"),
        (edit_inventory(add_line("| `file/planted` | foreign | tor | Lost: new guards | |")),
         "a foreign store that does not say", "a foreign store with no secret statement"),
        (edit_inventory(add_line("| `file/planted` | unclassified | wallet | x | |")),
         "no lane owns it", "an unclassified row nobody decides"),
        (edit_inventory(add_line("| `file/planted` | record | wallet | | |")),
         "no loss statement", "a record with no loss statement"),
        (edit_inventory(add_line("| `file/planted` | mixed | wallet | x | |")),
         "no lane owns it", "a breach with no lane"),
        (edit_inventory(add_line("| `engine-state/ledger_block` | view | wallet | tip | |")),
         "2 inventory rows", "a block with two rows"),
        (no_dir, "no such directory", "a missing snapshot directory"),
        (empty_dir, "below the floor", "an empty snapshot directory"),
    ]
    ok = all([planted(*case) for case in cases])
    if ok:
        print(f"fact inventory selftest: {len(cases)} planted defects, each caught")
    return 0 if ok else 1


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--selftest", action="store_true")
    args = parser.parse_args()
    try:
        if args.selftest:
            return selftest()
        fails, gated, by_hand = check(ROOT)
    except GateError as err:
        print(f"fact inventory: {err}", file=sys.stderr)
        return 2
    if fails:
        print("FAIL: the persisted-fact inventory (rule 148) and the schema snapshots disagree:",
              file=sys.stderr)
        for fail in fails:
            print(f"  {fail}", file=sys.stderr)
        return 1
    print(
        f"fact inventory: {gated} snapshot subject(s), each with one row; "
        f"{by_hand} `file/` row(s) are listed by hand and not found by this gate"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
