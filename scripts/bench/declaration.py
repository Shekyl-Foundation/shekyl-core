#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
#
# What one capture makes of a Bench-Move or a Bench-Retire.
#
# `declared_changes.py` reads the trailers and writes one JSON file: each
# trailer in commit order, not yet combined. This module loads that file,
# resolves a crate move to one row, and gives every declaration exactly
# one outcome. `compare.py` applies the outcome. It does not decide the cases.
#
# A move and a retirement are different types. A move carries the two
# counts the trailer named. A retirement does not: absence of those counts
# is the retirement, and a zero is never used in their place.

from __future__ import annotations

import json
import re
from dataclasses import dataclass, replace
from typing import Any, Callable

SCHEMA = "shekyl_bench_declarations_v1"

# One sentence each. The comment and the log name the same fact.
ZERO_BASELINE = "the baseline reads 0, so no move can be judged"
UNROUTED = "an unrouted row cannot be declared"
STILL_PRESENT = "retired, but the row is still in this capture"
NEW_ROW = "declared a move, but the row is new in this capture: nothing to move from"
GONE_MOVE = "declared a move, but the row is gone: a removed row is retired"
NO_ROW = "names no row in either capture"


class FileError(Exception):
    """The declarations file is not the schema this module reads."""


# A row of the capture script's `BENCHES` or `NIGHTLY_BENCHES` array:
# `"<crate>:<criterion-target>:<gungraun-target>[:<features>]"`, the
# criterion field empty for a count-only row.
_BENCH_ROW = re.compile(r'\s*"([a-z0-9-]+):[a-z0-9_]*:([a-z0-9_]+)(?::[^"]*)?"\s*')
_BENCH_SET = re.compile(r"^(?:NIGHTLY_)?BENCHES=\(\n(.*?)^\)", re.M | re.S)


def bench_set_rows(text: str) -> frozenset[str]:
    """Every row of every bench set, as `<crate>::<gungraun-target>`.

    `text` is `capture_rust_baseline.sh`. The pull-request set and the
    nightly set are separate captures, so a row of one is never in the
    other's envelope. FileError when the script holds no row: the question
    which capture a row belongs to is then unaskable (rule 47).
    """
    rows = frozenset(
        f"{entry.group(1)}::{entry.group(2)}"
        for block in _BENCH_SET.findall(text)
        for line in block.splitlines()
        if (entry := _BENCH_ROW.fullmatch(line))
    )
    if not rows:
        raise FileError("the capture script's BENCHES arrays hold no row")
    return rows


def row_target(full_id: str) -> str:
    """The bench row a measurement id belongs to: `<crate>::<gungraun-target>`,
    the first two parts of `<crate>/<target>/<group>/<function>/<run>`."""
    crate, _, rest = full_id.partition("/")
    return f"{crate}::{rest.partition('/')[0]}"


@dataclass(frozen=True)
class Move:
    """A `Bench-Move` trailer, or several combined into one prediction.

    `declared_from` is the earliest move's count. `declared_to` is the
    latest move's. Both are instruction counts of at least 1.
    """

    full_id: str
    declared_from: int
    declared_to: int
    reason: str
    commits: tuple[str, ...]


@dataclass(frozen=True)
class Retire:
    """A `Bench-Retire` trailer. The row is gone; there is no count to check."""

    full_id: str
    reason: str
    commits: tuple[str, ...]


Declaration = Move | Retire


@dataclass(frozen=True)
class Fault:
    """A declaration the gate refuses. `full_id` or `commit` says where."""

    why: str
    full_id: str | None = None
    commit: str | None = None
    line: str | None = None

    def as_dict(self) -> dict[str, str]:
        out = {"why": self.why}
        if self.full_id is not None:
            out["full_id"] = self.full_id
        if self.commit is not None:
            out["commit"] = self.commit
        if self.line is not None:
            out["line"] = self.line
        return out


@dataclass(frozen=True)
class Loaded:
    """The file: trailers in commit order, and the trailers the grammar refused."""

    trailers: tuple[Declaration, ...]
    faults: tuple[Fault, ...]


@dataclass(frozen=True)
class MoveCheck:
    """A move whose row is in both captures and whose baseline count is not 0.

    `refused` is None when the row reads `declared`.
    """

    full_id: str
    declared_from: int
    declared_to: int
    reason: str
    commits: tuple[str, ...]
    refused: str | None
    frozen: int | None
    since_frozen: float | None


@dataclass(frozen=True)
class Retired:
    """A retirement of a row this capture ran, and the row is gone."""

    full_id: str
    reason: str
    commits: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {"full_id": self.full_id, "reason": self.reason, "commits": list(self.commits)}


@dataclass(frozen=True)
class Unmeasured:
    """A declaration of a row this capture did not run. Not judged."""

    kind: str
    full_id: str
    reason: str
    commits: tuple[str, ...]
    declared_from: int | None = None
    declared_to: int | None = None

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "kind": self.kind,
            "full_id": self.full_id,
            "reason": self.reason,
            "commits": list(self.commits),
        }
        if self.declared_from is not None and self.declared_to is not None:
            out["from"] = self.declared_from
            out["to"] = self.declared_to
        return out


@dataclass(frozen=True)
class Classified:
    """The outcomes. `consumed_absent` are baseline rows the measurement
    loop must not also call missing. `unmeasured_ids` is the subset this
    capture did not run, which the loop still lists as out of scope.
    """

    checks: dict[str, MoveCheck]
    retired: tuple[Retired, ...]
    unmeasured: tuple[Unmeasured, ...]
    faults: tuple[Fault, ...]
    consumed_absent: frozenset[str]
    unmeasured_ids: frozenset[str]


def _require_text(value: Any, what: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise FileError(f"a declaration's {what} is missing")
    return value


def _require_count(value: Any, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise FileError(f"a declaration's {what} is a whole number of at least 1")
    return value


def _commits_of(obj: dict[str, Any]) -> tuple[str, ...]:
    if "commit" in obj and "commits" not in obj:
        return (_require_text(obj["commit"], "commit"),)
    commits = obj.get("commits")
    if not isinstance(commits, list) or not commits:
        raise FileError("a declaration names the commit it came from")
    return tuple(_require_text(item, "commit") for item in commits)


def _one(obj: Any) -> Declaration:
    if not isinstance(obj, dict):
        raise FileError("a declaration is an object")
    kind = obj.get("kind")
    full_id = _require_text(obj.get("full_id"), "row")
    reason = _require_text(obj.get("reason"), "reason")
    commits = _commits_of(obj)
    if kind == "retire":
        return Retire(full_id, reason, commits)
    if kind == "move":
        start = _require_count(obj.get("from"), "from")
        end = _require_count(obj.get("to"), "to")
        if start == end:
            raise FileError("a move's from and to are different counts")
        return Move(full_id, start, end, reason, commits)
    raise FileError("a declaration is a move or a retirement")


def _fault(obj: Any) -> Fault:
    if not isinstance(obj, dict) or not isinstance(obj.get("why"), str) or not obj["why"]:
        raise FileError("a declaration error names why")
    full_id = obj.get("full_id")
    commit = obj.get("commit")
    line = obj.get("line")
    if full_id is not None and not isinstance(full_id, str):
        raise FileError("a declaration error's row is text")
    if commit is not None and not isinstance(commit, str):
        raise FileError("a declaration error's commit is text")
    if line is not None and not isinstance(line, str):
        raise FileError("a declaration error's line is text")
    return Fault(obj["why"], full_id, commit, line)


def load(doc: Any) -> Loaded:
    """The declarations file as trailers, in the order the file lists them."""
    if not isinstance(doc, dict):
        raise FileError("the declarations file is an object")
    if doc.get("schema_version") != SCHEMA:
        raise FileError(
            f"expected schema_version={SCHEMA!r}, got {doc.get('schema_version')!r}"
        )
    raw = doc.get("declarations")
    errors = doc.get("errors")
    if not isinstance(raw, list) or not isinstance(errors, list):
        raise FileError("the declarations file has a declarations list and an errors list")
    return Loaded(tuple(_one(item) for item in raw), tuple(_fault(item) for item in errors))


def load_path(path: str) -> Loaded:
    with open(path, "r", encoding="utf-8") as handle:
        return load(json.load(handle))


def combine(trailers: tuple[Declaration, ...] | list[Declaration]) -> list[Declaration]:
    """One declaration per row. The input is commit order.

    The last declaration's kind decides. A move's `declared_from` is the
    first move's in the whole run, and its `declared_to` is the last
    move's. A retirement between two moves does not replace that from.
    """
    by_row: dict[str, list[Declaration]] = {}
    for trailer in trailers:
        by_row.setdefault(trailer.full_id, []).append(trailer)
    out: list[Declaration] = []
    for full_id in sorted(by_row):
        run = by_row[full_id]
        last = run[-1]
        commits = tuple(commit for trailer in run for commit in trailer.commits)
        if isinstance(last, Retire):
            out.append(Retire(full_id, last.reason, commits))
            continue
        moves = [trailer for trailer in run if isinstance(trailer, Move)]
        out.append(
            Move(
                full_id,
                moves[0].declared_from,
                moves[-1].declared_to,
                last.reason,
                commits,
            )
        )
    return out


def _sign(value: int) -> int:
    return (value > 0) - (value < 0)


def judge_move(
    *,
    class_name: str,
    baseline: int,
    measured: int,
    moved: float,
    declared_from: int,
    declared_to: int,
    tolerance: float | None,
    format_pct: Callable[[float], str],
) -> str | None:
    """Why a declared move fails, or None when the row reads `declared`.

    The caller has refused a zero baseline. `baseline` is at least 1.
    The from-band is a fraction of the baseline count: the same band an
    undeclared row may drift and still read ok. The to-band is a fraction
    of the declared count, which is where the row was predicted to land.
    """
    if tolerance is None:
        return UNROUTED
    if abs(moved) < tolerance:
        return (
            f"the row did not move: {format_pct(moved)} is inside its "
            f"class's ±{tolerance:.0%} tolerance"
        )
    stale = (baseline - declared_from) / baseline
    if abs(stale) > tolerance:
        return (
            f"the declared from {declared_from:,} is {format_pct(stale)} off the "
            f"baseline's {baseline:,}: re-declare against the current baseline"
        )
    if _sign(measured - baseline) != _sign(declared_to - declared_from):
        went = "up" if measured > baseline else "down"
        said = "up" if declared_to > declared_from else "down"
        return f"the count went {went}; the declaration says {said}"
    off = (measured - declared_to) / declared_to
    if abs(off) > tolerance:
        return (
            f"the count {measured:,} is {format_pct(off)} from the declared "
            f"{declared_to:,}; a {class_name} row lands within {format_pct(tolerance)} of it"
        )
    return None


def _unmeasured(declaration: Declaration) -> Unmeasured:
    if isinstance(declaration, Move):
        return Unmeasured(
            "move",
            declaration.full_id,
            declaration.reason,
            declaration.commits,
            declaration.declared_from,
            declaration.declared_to,
        )
    return Unmeasured("retire", declaration.full_id, declaration.reason, declaration.commits)


def classify_declarations(
    loaded: Loaded,
    *,
    base_by_id: dict[str, dict[str, Any]],
    pr_by_id: dict[str, dict[str, Any]],
    crate_moves: dict[str, str],
    target_in_scope: Callable[[str], bool],
    bench_rows: frozenset[str],
    class_of: Callable[[str], str],
    tolerance_of: Callable[[str], float | None],
    frozen: dict[str, int],
    metric: str,
    format_pct: Callable[[float], str],
) -> Classified:
    """One outcome per declaration, after a crate move resolves to one row.

    `crate_moves` maps a baseline id to the id this capture uses. Trailers
    are combined in the file's order, which is commit order, so the earliest
    `from` and the latest `to` survive a rename that used both ids.

    `target_in_scope` says whether this capture ran a bench row
    (`<crate>::<gungraun-target>`). `bench_rows` is every row of every bench
    set: a declaration whose row is in neither capture because its bench row
    is another set's (a pull-request row in the nightly capture, or the
    reverse) is not this capture's to judge. One whose bench row is in no
    set names no row.
    """
    resolved = [
        replace(trailer, full_id=crate_moves.get(trailer.full_id, trailer.full_id))
        for trailer in loaded.trailers
    ]
    moved_to = {new: old for old, new in crate_moves.items()}
    checks: dict[str, MoveCheck] = {}
    retired: list[Retired] = []
    unmeasured: list[Unmeasured] = []
    faults: list[Fault] = list(loaded.faults)
    consumed: set[str] = set()
    unmeasured_ids: set[str] = set()

    for declaration in combine(resolved):
        full_id = declaration.full_id
        base_id = moved_to.get(full_id, full_id)
        base_entry = base_by_id.get(base_id)
        pr_entry = pr_by_id.get(full_id)
        if (
            base_entry is not None
            and pr_entry is None
            and not target_in_scope(row_target(base_id))
        ):
            unmeasured.append(_unmeasured(declaration))
            unmeasured_ids.add(full_id)
            consumed.add(full_id)
            continue
        if base_entry is not None and pr_entry is None and isinstance(declaration, Retire):
            retired.append(Retired(full_id, declaration.reason, declaration.commits))
            consumed.add(full_id)
            continue
        if base_entry is not None and pr_entry is None:
            faults.append(Fault(GONE_MOVE, full_id))
            consumed.add(full_id)
            continue
        if base_entry is None and pr_entry is not None and isinstance(declaration, Retire):
            faults.append(Fault(STILL_PRESENT, full_id))
            continue
        if base_entry is None and pr_entry is not None:
            faults.append(Fault(NEW_ROW, full_id))
            continue
        if base_entry is None and pr_entry is None:
            target = row_target(full_id)
            if not target_in_scope(target) and target in bench_rows:
                unmeasured.append(_unmeasured(declaration))
                continue
            faults.append(Fault(NO_ROW, full_id))
            continue
        if isinstance(declaration, Retire):
            faults.append(Fault(STILL_PRESENT, full_id))
            continue
        baseline = base_entry["metrics"][metric]
        measured = pr_entry["metrics"][metric]
        if baseline == 0:
            faults.append(Fault(ZERO_BASELINE, full_id))
            continue
        moved = (measured - baseline) / baseline
        class_name = class_of(base_entry["function"])
        refused = judge_move(
            class_name=class_name,
            baseline=baseline,
            measured=measured,
            moved=moved,
            declared_from=declaration.declared_from,
            declared_to=declaration.declared_to,
            tolerance=tolerance_of(class_name),
            format_pct=format_pct,
        )
        figure = frozen.get(base_entry["function"])
        frozen_count = figure if figure else None
        since = (measured - figure) / figure if figure else None
        checks[full_id] = MoveCheck(
            full_id,
            declaration.declared_from,
            declaration.declared_to,
            declaration.reason,
            declaration.commits,
            refused,
            frozen_count,
            since,
        )

    return Classified(
        checks,
        tuple(retired),
        tuple(unmeasured),
        tuple(faults),
        frozenset(consumed),
        frozenset(unmeasured_ids),
    )
