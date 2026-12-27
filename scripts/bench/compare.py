#!/usr/bin/env python3
# Copyright (c) 2025-2026, The Shekyl Foundation
#
# All rights reserved.
#
# Compare two `shekyl_rust_v0` envelopes (PR vs baseline) and route
# each iai-callgrind entry through the threshold table from
# `docs/MID_REWIRE_HARDENING.md` §3.3 / `docs/benchmarks/README.md`.
#
# Output on stdout is a JSON report with the shape:
#
#     {
#       "schema_version": "shekyl_rust_v0_compare_v1",
#       "baseline_git_rev": "...",
#       "pr_git_rev": "...",
#       "entries": [
#         {
#           "full_id": "<crate>/<bench_target>/<group>/<function>/<run_id>",
#           "class": "crypto_bench" | "hot_path_bench" | "unrouted",
#           "metric": "instructions",
#           "baseline": 12064698,
#           "pr": 12064698,
#           "delta_pct": 0.0,
#           "verdict": "ok" | "warn" | "fail" | "declared",
#           "moved_from": "<baseline id>"   (only on a crate move)
#           "declared": {...}               (only on a declared move)
#           "refused": "<why>"              (a declared move that failed)
#         },
#         ...
#       ],
#       "criterion_entries": [...],
#       "summary": {
#         "total": 15,
#         "gated_total": 15,
#         "ok": 15, "warn": 0, "fail": 0,
#         "has_fail": false,
#         "has_warn": false,
#         "unrouted": [],
#         "baseline_zero": [],
#         "moved": [{"from": "<baseline id>", "to": "<PR id>"}],
#         "declared": 1,
#         "retired": [{"full_id": "...", "reason": "...", "commits": [...]}],
#         "declared_unmeasured": [{"full_id": "...", ...}],
#         "declaration_errors": [{"full_id" | "commit": "...", "why": "..."}]
#       }
#     }
#
# `total` and `gated_total` semantics:
#   - `gated_total` is the explicit name: number of iai entries that
#     produced a gate verdict (ok + warn + fail). This is what the
#     headline phrase "X gated entries" in `post_comment.py` reflects.
#   - `total` retains the same numeric value as `gated_total` for
#     back-compat with consumers written before `baseline_zero`
#     existed. The intent is "entries that fed the gate," not "gross
#     entries compared on both sides." When `baseline_zero` is
#     non-empty, gross-entries-compared = `gated_total +
#     len(baseline_zero)`; consumers needing that figure should
#     compute it explicitly rather than reading it from `total`.
#   - Both fields are kept in sync. Future schema evolution may
#     deprecate `total` in favor of `gated_total` once consumers
#     migrate; the deprecation is a v2 concern, not a v1 amendment.
#
# Declared changes (`--declarations`, written by `declared_changes.py`
# from the Bench-Move and Bench-Retire commit trailers of the range between
# the two captures; `docs/benchmarks/README.md` "Declared changes"):
#   - A declared move is a prediction, and it is checked. The row reads
#     `declared` only if, without the declaration, it would warn or fail;
#     its count moved in the declared direction; it landed within its
#     class's warn tolerance of the declared `to`, either side; and where
#     the row has a frozen baseline, neither `to` nor the count passes the
#     frozen figure's threshold-of-concern fail line. Otherwise the row
#     fails, and `refused` says why.
#   - A declared retirement takes a baseline row this capture does not hold
#     out of `missing_in_pr` / `out_of_scope` into `retired`.
#   - A declaration naming no row, a move of a row that is gone or new, a
#     retirement of a row still present, and a trailer the grammar refused
#     are `declaration_errors`, and they fail.
#   - A move of a row this scoped capture did not run is
#     `declared_unmeasured`: not judged here, and not counted as declared.
#
# Exit code:
#   0 — no fails. warn entries are reported but do not exit nonzero.
#   1 — at least one fail, or a bench present on the baseline and
#       absent from an in-scope capture. CI uses this as the gate.
#   2 — input error (bad JSON, missing file, schema mismatch).
#
# The log (`render_log`) is the count line, then every row. A missing
# bench is named there; it is not an entry. `--alarm-label` and
# `--alarm-against` add one `::error::` line naming those rows. When
# `--out` is a file the log and that line go to stdout, which is the
# stream a workflow command is read from. When `--out` is stdout the
# JSON owns that stream and the log goes to stderr. The percentage is
# `format_delta_pct` (the fraction times 100, two decimal places, sign
# included). `post_comment.py` uses that function.
#
# The script is deliberately self-contained (only stdlib) so the CI
# workflow can `python3 scripts/bench/compare.py ...` without an
# install step.
#
# Scope per §3.3 implementation notes: **iai-callgrind only**.
# Criterion wall-clock entries are passed through as informational
# rows (no threshold, verdict always "info") so the PR comment can
# still show them, but they do not trip the gate. The Tier-2 upgrade
# that moves criterion onto a dedicated runner and enables it as a
# gate is tracked in §6.1.

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
from typing import Any, NamedTuple


SCHEMA_VERSION_IN = "shekyl_rust_v0"
SCHEMA_VERSION_OUT = "shekyl_rust_v0_compare_v1"

# Schema-evolution policy for `SCHEMA_VERSION_OUT`:
#
#   - **Additive** changes (new keys in `summary`, new bucket lists,
#     new diagnostic fields on existing buckets) are made *without*
#     bumping the version string. Consumers — `post_comment.py` and
#     any future tooling — are expected to tolerate unknown keys.
#     Adding the `baseline_zero` summary bucket (2026-05) is the
#     canonical example.
#   - **Breaking** changes (renamed keys, changed semantics for
#     existing keys, removed fields) bump `_v1` to `_v2` and force
#     all consumers to update their version pin in lockstep.
#
# Consumers MUST treat unknown keys as informational and not fail on
# them. The strict version check in `post_comment.py` is for catching
# accidentally-passed *non-compare* JSON, not for gating additive
# evolution.

# Threshold table — see `docs/MID_REWIRE_HARDENING.md` §3.3, §4.1, and
# `docs/design/STAGE_0_HARNESS.md` §4.3 (engine_trait_bench_*). The
# thresholds are intentionally round-numbered and percentage-of-
# baseline (not raw instruction counts) so the rule is the same across
# benches with wildly different absolute counts.
#
# `crypto_bench_*`        : bidirectional  (±5% warn, ±15% fail).
#                           Speed-ups are suspicious too: a curve25519
#                           short-circuit, an ML-DSA-65 rejection-loop
#                           shortcut, or an Argon2id parameter drop all
#                           manifest as large negative deltas on a
#                           `crypto_bench_*` line.
# `hot_path_bench_*`      : slowdown-only (+5% warn, +15% fail).
#                           Faster is unambiguously better for postcard
#                           serde, balance compute, scanner bookkeeping.
# `engine_trait_bench_*`  : bidirectional  (±10% warn, ±25% fail).
#                           Trait-extraction read paths from the V3
#                           engine trait spec §3.3.1. Bidirectional
#                           because a -50% speed-up against the
#                           monolithic engine likely indicates the
#                           bench fixture broke or measured the wrong
#                           thing rather than a real optimization.
#                           Looser thresholds than `crypto_bench_*`
#                           because trait-dispatch overhead is allowed
#                           more headroom than crypto control flow.
CRYPTO_WARN = 0.05
CRYPTO_FAIL = 0.15
HOT_PATH_WARN = 0.05
HOT_PATH_FAIL = 0.15
ENGINE_TRAIT_WARN = 0.10
ENGINE_TRAIT_FAIL = 0.25

# The iai-callgrind metric the gate runs on. "instructions" is the
# most stable Tier-1 counter across kernel versions / valgrind patch
# releases; the other counters are kept in the envelope for human
# triage of a tripped gate but are not themselves gated.
GATE_METRIC = "instructions"

# A declared move lands within its class's warn tolerance of the declared
# count, on either side of it: the same band an undeclared row may drift
# and still read ok.
DECLARED_TOLERANCE = {
    "crypto_bench": CRYPTO_WARN,
    "hot_path_bench": HOT_PATH_WARN,
    "engine_trait_bench": ENGINE_TRAIT_WARN,
}
# Without its declaration, a row that would read one of these moved. A
# declaration of a row that reads ok without it names a row that did not
# move, and fails.
MOVED_VERDICTS = frozenset({"warn", "fail"})

# A row with a frozen baseline (`docs/PERFORMANCE_BASELINE.md`, one
# `## Bench:` section per bench, its `instructions` row) keeps the §3.3.1
# threshold-of-concern fail line above that figure: a cumulative rise past
# it is "not acceptable as-is". The line is upper only; a row below its
# frozen figure is not held there. A declaration does not lift it.
THRESHOLD_OF_CONCERN_FAIL = 0.25
FROZEN_BASELINE_DOC = "docs/PERFORMANCE_BASELINE.md"
DECLARATIONS_SCHEMA = "shekyl_bench_declarations_v1"

# `delta_pct` is a fraction of the earlier value: 0.051 is a 5.1% move.
# The log and the pull-request comment share one rendering of it.
PERCENT_PER_FRACTION = 100
DELTA_DISPLAY_DECIMALS = 2

# Compared rows are listed in this order, then by absolute delta
# descending inside a verdict. `missing` is not a verdict: a deleted
# bench is absent from `entries` and is still a gating failure.
VERDICT_ORDER = ("fail", "warn", "declared", "unrouted", "ok")
GATING_LOG_KINDS = frozenset({"missing", "fail", "declaration"})
_LOG_KINDS = ("declaration", "missing") + VERDICT_ORDER + (
    "retired",
    "unmeasured",
    "added",
    "baseline-zero",
)
_KIND_WIDTH = max(len(kind) for kind in _LOG_KINDS)


def classify(function_name: str) -> str:
    """Route a bench function name to its threshold class.

    The naming convention is enforced at bench-commit time (see the
    Rust manifest sections — `docs/benchmarks/shekyl_rust_v0.manifest.md`
    for the existing `crypto_bench_*` / `hot_path_bench_*` benches and
    the `engine_trait_bench_*` section added by Stage 0 PR-2): every
    iai bench function starts with exactly one of `crypto_bench_`,
    `hot_path_bench_`, or `engine_trait_bench_`. Anything else is an
    un-routed bench and lands in the `unrouted` list for human review.
    """
    if function_name.startswith("crypto_bench_"):
        return "crypto_bench"
    if function_name.startswith("hot_path_bench_"):
        return "hot_path_bench"
    if function_name.startswith("engine_trait_bench_"):
        return "engine_trait_bench"
    return "unrouted"


def verdict_for(cls: str, delta_pct: float) -> str:
    if cls == "crypto_bench":
        abs_d = abs(delta_pct)
        if abs_d >= CRYPTO_FAIL:
            return "fail"
        if abs_d >= CRYPTO_WARN:
            return "warn"
        return "ok"
    if cls == "hot_path_bench":
        # Slowdown-only: speed-ups are always OK.
        if delta_pct >= HOT_PATH_FAIL:
            return "fail"
        if delta_pct >= HOT_PATH_WARN:
            return "warn"
        return "ok"
    if cls == "engine_trait_bench":
        # Bidirectional: a large negative delta against the
        # monolithic-engine baseline likely indicates the bench
        # fixture broke or measured the wrong call path, not a real
        # speed-up on a read-path that's already a few field
        # accesses. Mirror the crypto_bench bidirectional shape with
        # the looser engine_trait thresholds.
        abs_d = abs(delta_pct)
        if abs_d >= ENGINE_TRAIT_FAIL:
            return "fail"
        if abs_d >= ENGINE_TRAIT_WARN:
            return "warn"
        return "ok"
    return "unrouted"


def _iai_full_id(entry: dict[str, Any]) -> str:
    # A single iai-callgrind library_benchmark can produce multiple
    # entries (one per `#[bench]` attribute / `args(...)` row), so
    # the `run_id` + `function` + `group` + `bench_target` + `crate`
    # tuple is what uniquely identifies a measurement across runs.
    return "/".join(
        [
            entry["crate"],
            entry["bench_target"],
            entry["group"],
            entry["function"],
            entry["run_id"],
        ]
    )


def _moves(base_ids: set[str], pr_ids: set[str]) -> dict[str, str]:
    """Benches that moved crate: baseline id -> PR id.

    A bench whose crate changes changes its full id, and the old id
    reads as missing, which fails the gate because a deleted bench is
    the most dangerous regression. A move is not a deletion: the same
    bench target, group, function and run id under another crate. It is
    paired only when that match is unique in both directions, and a
    paired move is then COMPARED under the normal thresholds, so a move
    that also changed the workload still fails. An ambiguous match is
    not paired, and the old id stays missing.
    """
    def rest(full_id: str) -> str:
        return full_id.split("/", 1)[1]

    missing = sorted(base_ids - pr_ids)
    added = sorted(pr_ids - base_ids)
    by_rest_missing: dict[str, list[str]] = {}
    by_rest_added: dict[str, list[str]] = {}
    for fid in missing:
        by_rest_missing.setdefault(rest(fid), []).append(fid)
    for fid in added:
        by_rest_added.setdefault(rest(fid), []).append(fid)
    return {
        olds[0]: by_rest_added[key][0]
        for key, olds in by_rest_missing.items()
        if len(olds) == 1 and len(by_rest_added.get(key, [])) == 1
    }


def _criterion_full_id(entry: dict[str, Any]) -> str:
    return entry["full_id"]


def load_envelope(path: str) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        env = json.load(f)
    if env.get("schema_version") != SCHEMA_VERSION_IN:
        raise SystemExit(
            f"[compare] {path}: expected schema_version={SCHEMA_VERSION_IN!r}, "
            f"got {env.get('schema_version')!r}"
        )
    return env

_BENCH_SECTION = re.compile(r"^## Bench: `(?P<name>[A-Za-z0-9_]+)`")
_FROZEN_INSTRUCTIONS = re.compile(r"^\| `instructions` \| `(?P<count>\d+)` \|\s*$")


def frozen_ceilings(text: str) -> dict[str, int]:
    """Each bench function's frozen `instructions` figure.

    `docs/PERFORMANCE_BASELINE.md` owns the figures: a `## Bench:` section
    per bench, whose first `instructions` row is its frozen gate metric. A
    section with no such row (a criterion-only bench) has no figure.
    """
    out: dict[str, int] = {}
    section: str | None = None
    for line in text.splitlines():
        heading = _BENCH_SECTION.match(line)
        if heading:
            section = heading["name"]
            continue
        if line.startswith("## "):
            section = None
            continue
        row = _FROZEN_INSTRUCTIONS.match(line)
        if row and section is not None and section not in out:
            out[section] = int(row["count"])
    return out


def frozen_line(frozen: int) -> float:
    """The highest count a row with this frozen figure may reach."""
    return frozen * (1 + THRESHOLD_OF_CONCERN_FAIL)


def load_declarations(path: str) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        doc = json.load(f)
    if doc.get("schema_version") != DECLARATIONS_SCHEMA:
        raise SystemExit(
            f"[compare] {path}: expected schema_version={DECLARATIONS_SCHEMA!r}, "
            f"got {doc.get('schema_version')!r}"
        )
    return doc


def _sign(x: int) -> int:
    return (x > 0) - (x < 0)


def judge_move(
    cls: str,
    function: str,
    base_val: int,
    pr_val: int,
    undeclared: str,
    declaration: dict[str, Any],
    frozen: dict[str, int],
) -> str | None:
    """Why a declared move fails, or None when the row reads `declared`."""
    if cls not in DECLARED_TOLERANCE:
        return "an unrouted row cannot be declared"
    if undeclared not in MOVED_VERDICTS:
        return "the row did not move: it reads ok without the declaration"
    start, end = declaration["from"], declaration["to"]
    if _sign(pr_val - base_val) != _sign(end - start):
        went = "up" if pr_val > base_val else "down"
        said = "up" if end > start else "down"
        return f"the count went {went}; the declaration says {said}"
    tolerance = DECLARED_TOLERANCE[cls]
    off = (pr_val - end) / end
    if abs(off) > tolerance:
        return (
            f"the count {pr_val:,} is {format_delta_pct(off)} from the declared "
            f"{end:,}; a {cls} row lands within {format_delta_pct(tolerance)} of it"
        )
    if function in frozen:
        line = frozen_line(frozen[function])
        for what, count in (("the declared count", end), ("the count", pr_val)):
            if count > line:
                return (
                    f"{what} {count:,} passes the frozen baseline's fail line "
                    f"({frozen[function]:,} + {THRESHOLD_OF_CONCERN_FAIL:.0%})"
                )
    return None


def compare(
    baseline: dict[str, Any],
    pr: dict[str, Any],
    declarations: dict[str, Any] | None = None,
    frozen: dict[str, int] | None = None,
) -> dict[str, Any]:
    """`declarations` is `declared_changes.py`'s file; `frozen` is
    `frozen_ceilings` of the frozen-baseline document. Both default empty."""
    frozen = frozen or {}
    declared_list = (declarations or {}).get("declarations", [])
    declaration_errors: list[dict[str, Any]] = [
        {"commit": e["commit"], "line": e["line"], "why": e["why"]}
        for e in (declarations or {}).get("errors", [])
    ]
    base_iai = {_iai_full_id(e): e for e in baseline.get("iai_callgrind", [])}
    pr_iai = {_iai_full_id(e): e for e in pr.get("iai_callgrind", [])}

    base_crit = {_criterion_full_id(e): e for e in baseline.get("criterion", [])}
    pr_crit = {_criterion_full_id(e): e for e in pr.get("criterion", [])}

    iai_entries: list[dict[str, Any]] = []
    unrouted: list[str] = []
    missing_in_pr: list[str] = []
    added_in_pr: list[str] = []
    # `captured_rows` is the rows this capture selected: a list of
    # `<crate>::<gungraun-target>`, including a full run of the current
    # set. A baseline entry of a row that list does not name is out of
    # scope (retired from the set, or outside a scoped run): counted
    # here, not gated, and never "missing". An entry of a row the
    # capture did run that is absent is still missing, and still fails.
    # The token `all`, and an envelope with no key, are the captures
    # written before a full run named its rows: both still mean every
    # baseline row was attempted.
    out_of_scope: list[str] = []
    captured = pr.get("captured_rows", "all")
    if captured != "all" and not (
        isinstance(captured, list) and all(isinstance(row, str) for row in captured)
    ):
        raise SystemExit(
            f"[compare] the PR envelope's captured_rows is neither 'all' nor a "
            f"list of row names: {captured!r}"
        )

    def in_scope(entry: dict[str, Any]) -> bool:
        return captured == "all" or f"{entry['crate']}::{entry['bench_target']}" in captured
    # `baseline_zero` carries `{full_id, class, pr}` (not just full_id)
    # so the renderer can surface the PR-side measurement alongside
    # the anomaly notice. The other buckets above are
    # `list[str]`-shaped because the missing side has no value to
    # carry; here the PR side has a real number.
    baseline_zero: list[dict[str, Any]] = []
    moves = _moves(set(base_iai), set(pr_iai))
    moved: list[dict[str, str]] = [{"from": old, "to": new} for old, new in moves.items()]
    moved_to = {new: old for old, new in moves.items()}
    # A declaration names the row as this capture does; the baseline id of
    # a row that moved crate reads as its new one.
    declared_moves: dict[str, dict[str, Any]] = {}
    declared_retires: dict[str, dict[str, Any]] = {}
    for declaration in declared_list:
        fid = moves.get(declaration["full_id"], declaration["full_id"])
        target = declared_moves if declaration["kind"] == "move" else declared_retires
        target[fid] = declaration
    judged: set[str] = set()
    retired: list[dict[str, Any]] = []
    declared_unmeasured: list[dict[str, Any]] = []

    for full_id in sorted(set(base_iai) | set(pr_iai)):
        if full_id in moves:
            # Compared under its PR id, below.
            continue
        b = base_iai.get(moved_to.get(full_id, full_id))
        p = pr_iai.get(full_id)
        if b is None:
            added_in_pr.append(full_id)
            continue
        if p is None:
            if full_id in declared_retires:
                judged.add(full_id)
                d = declared_retires[full_id]
                retired.append(
                    {"full_id": full_id, "reason": d["reason"], "commits": d["commits"]}
                )
            elif full_id in declared_moves and not in_scope(b):
                judged.add(full_id)
                declared_unmeasured.append(dict(declared_moves[full_id]))
                out_of_scope.append(full_id)
            elif in_scope(b):
                missing_in_pr.append(full_id)
            else:
                out_of_scope.append(full_id)
            continue

        func = b["function"]
        cls = classify(func)
        if cls == "unrouted":
            unrouted.append(full_id)

        base_val = b["metrics"][GATE_METRIC]
        pr_val = p["metrics"][GATE_METRIC]
        # `(base = 0, pr > 0)` is a baseline-side capture anomaly:
        # not gateable (division by zero), not a real "added in PR"
        # (the entry exists on both sides). Routes to a distinct
        # `baseline_zero` bucket — informational, not gating, with
        # the PR-side value preserved for diagnosis. See
        # `docs/investigation/2026-05-09-bench-baseline-flake.md`
        # for the originating incident, root-cause status, and the
        # producer-side guard in `capture_rust_baseline.sh` that
        # prevents new bad captures from being committed.
        #
        # `(base = 0, pr = 0)` is preserved as a 0% delta `ok` —
        # informationally a no-op, matches prior behavior.
        if base_val == 0 and pr_val != 0:
            if full_id in declared_moves:
                judged.add(full_id)
                declaration_errors.append(
                    {"full_id": full_id, "why": "the baseline reads 0, so no move can be judged"}
                )
            baseline_zero.append(
                {"full_id": full_id, "class": cls, "pr": pr_val}
            )
            continue
        if base_val == 0:
            delta_pct = 0.0
        else:
            delta_pct = (pr_val - base_val) / base_val

        entry = {
            "full_id": full_id,
            "class": cls,
            "metric": GATE_METRIC,
            "baseline": base_val,
            "pr": pr_val,
            "delta_pct": delta_pct,
            "verdict": verdict_for(cls, delta_pct),
        }
        if full_id in moved_to:
            entry["moved_from"] = moved_to[full_id]
        if full_id in declared_moves:
            judged.add(full_id)
            d = declared_moves[full_id]
            entry["declared"] = {
                "from": d["from"],
                "to": d["to"],
                "reason": d["reason"],
                "commits": d["commits"],
            }
            refused = judge_move(
                cls, func, base_val, pr_val, entry["verdict"], d, frozen
            )
            if refused is None:
                entry["verdict"] = "declared"
            else:
                entry["verdict"] = "fail"
                entry["refused"] = refused
        iai_entries.append(entry)

    for fid in sorted((set(declared_moves) | set(declared_retires)) - judged):
        if fid in declared_retires and fid in pr_iai:
            why = "retired, but the row is still in this capture"
        elif fid in declared_moves and fid in pr_iai:
            why = "declared a move, but the row is new in this capture: nothing to move from"
        elif fid in declared_moves and fid in base_iai:
            why = "declared a move, but the row is gone: a removed row is retired"
        else:
            why = "names no row in either capture"
        declaration_errors.append({"full_id": fid, "why": why})

    # Criterion passthrough — informational only, no threshold. The
    # median_ns swing is what humans read; mean_ns is included for
    # completeness. Entries that exist in only one side are flagged
    # with a `missing` verdict so the PR comment can surface them.
    criterion_entries: list[dict[str, Any]] = []
    for full_id in sorted(set(base_crit) | set(pr_crit)):
        b = base_crit.get(full_id)
        p = pr_crit.get(full_id)
        if b is None:
            criterion_entries.append(
                {
                    "full_id": full_id,
                    "verdict": "added",
                    "pr_median_ns": p["median_ns"],
                    "pr_mean_ns": p["mean_ns"],
                }
            )
            continue
        if p is None:
            criterion_entries.append(
                {
                    "full_id": full_id,
                    "verdict": "missing",
                    "baseline_median_ns": b["median_ns"],
                    "baseline_mean_ns": b["mean_ns"],
                }
            )
            continue
        base_med = b["median_ns"]
        pr_med = p["median_ns"]
        delta = (pr_med - base_med) / base_med if base_med else 0.0
        criterion_entries.append(
            {
                "full_id": full_id,
                "verdict": "info",
                "baseline_median_ns": base_med,
                "pr_median_ns": pr_med,
                "delta_pct": delta,
            }
        )

    # `gated_total` is the explicit name for "entries that produced a
    # gate verdict." `total` keeps the same value for back-compat per
    # the schema-evolution policy above; new renderers / consumers
    # should prefer `gated_total`. When `baseline_zero` is non-empty,
    # gross-entries-compared = `gated_total + len(baseline_zero)`;
    # consumers needing that figure compute it explicitly.
    gated_total = len(iai_entries)
    counts = {
        "total": gated_total,
        "gated_total": gated_total,
        "ok": sum(1 for e in iai_entries if e["verdict"] == "ok"),
        "warn": sum(1 for e in iai_entries if e["verdict"] == "warn"),
        "fail": sum(1 for e in iai_entries if e["verdict"] == "fail"),
        "unrouted": unrouted,
        "missing_in_pr": missing_in_pr,
        "added_in_pr": added_in_pr,
        "out_of_scope": out_of_scope,
        "captured_rows": captured,
        "baseline_zero": baseline_zero,
        "moved": moved,
        "declared": sum(1 for e in iai_entries if e["verdict"] == "declared"),
        "retired": retired,
        "declared_unmeasured": declared_unmeasured,
        "declaration_errors": declaration_errors,
    }
    counts["has_fail"] = (
        counts["fail"] > 0 or bool(missing_in_pr) or bool(declaration_errors)
    )
    counts["has_warn"] = counts["warn"] > 0

    return {
        "schema_version": SCHEMA_VERSION_OUT,
        "baseline_git_rev": baseline["captured_on"]["git_rev"],
        "baseline_git_dirty": baseline["captured_on"].get("git_dirty", "unknown"),
        "pr_git_rev": pr["captured_on"]["git_rev"],
        "pr_git_dirty": pr["captured_on"].get("git_dirty", "unknown"),
        "baseline_host": {
            "cpu_model": baseline["captured_on"].get("cpu_model"),
            "kernel": baseline["captured_on"].get("kernel"),
            "rustc_version": baseline["captured_on"].get("rustc_version"),
        },
        "pr_host": {
            "cpu_model": pr["captured_on"].get("cpu_model"),
            "kernel": pr["captured_on"].get("kernel"),
            "rustc_version": pr["captured_on"].get("rustc_version"),
        },
        "entries": iai_entries,
        "criterion_entries": criterion_entries,
        "summary": counts,
    }


def format_delta_pct(delta_pct: float) -> str:
    """A fractional delta as a signed percentage.

    The sign is part of the reading: `+0.00%` and a bare `0.00%` do
    not say the same thing on a delta column. A negative fraction
    already carries its sign through the format.
    """
    sign = "+" if delta_pct >= 0 else ""
    scaled = delta_pct * PERCENT_PER_FRACTION
    return f"{sign}{scaled:.{DELTA_DISPLAY_DECIMALS}f}%"


# A one-fold change renders as `+100.00%`. Wider deltas still print
# in full; this is only the column width the common case aligns to.
_DELTA_CELL_WIDTH = len(format_delta_pct(1))


class LogRow(NamedTuple):
    """One line of the drift log.

    `kind` is a verdict, or `missing` / `added` / `baseline-zero` for
    a row that has no compared delta. `delta_pct` is the fraction
    `compare` stored, or None when the row has no later or earlier value.
    """

    kind: str
    full_id: str
    delta_pct: float | None = None
    note: str | None = None


def _declared_note(declared: dict[str, Any]) -> str:
    return f"declared {declared['from']:,} -> {declared['to']:,} ({declared['reason']})"


def _entry_note(entry: dict[str, Any]) -> str | None:
    if "declared" not in entry:
        return None
    note = _declared_note(entry["declared"])
    if "refused" in entry:
        note += f"; refused: {entry['refused']}"
    return note


def _quoted_line(line: str) -> str:
    """A refused trailer line as the log prints it: printable ASCII, and no
    `::` that a workflow could read as a command."""
    printable = "".join(c if " " <= c <= "~" else "?" for c in line)
    return printable.replace("::", ": :")[:200]


def _error_note(error: dict[str, Any]) -> str:
    if "line" in error:
        return f"{error['why']}: {_quoted_line(error['line'])}"
    return error["why"]


def log_rows(report: dict[str, Any]) -> list[LogRow]:
    """Every row a person reads, gating failures first.

    A missing bench is not an entry. Listing `entries` alone drops
    the row that makes a deleted bench exit 1.
    """
    summary = report["summary"]
    rank = {name: index for index, name in enumerate(VERDICT_ORDER)}
    entries = sorted(
        report["entries"],
        key=lambda entry: (
            rank.get(entry["verdict"], len(VERDICT_ORDER)),
            -abs(entry["delta_pct"]),
        ),
    )
    rows = [
        LogRow("declaration", e.get("full_id") or e["commit"][:12], None, _error_note(e))
        for e in summary.get("declaration_errors", [])
    ]
    rows.extend(LogRow("missing", full_id) for full_id in summary["missing_in_pr"])
    rows.extend(
        LogRow(entry["verdict"], entry["full_id"], entry["delta_pct"], _entry_note(entry))
        for entry in entries
    )
    rows.extend(
        LogRow("retired", r["full_id"], None, r["reason"])
        for r in summary.get("retired", [])
    )
    rows.extend(
        LogRow("unmeasured", d["full_id"], None, _declared_note(d))
        for d in summary.get("declared_unmeasured", [])
    )
    rows.extend(LogRow("added", full_id) for full_id in summary["added_in_pr"])
    rows.extend(
        LogRow("baseline-zero", entry["full_id"])
        for entry in summary.get("baseline_zero", [])
    )
    return rows


def format_log_row(
    kind: str, full_id: str, delta_pct: float | None, note: str | None = None
) -> str:
    cell = (
        format_delta_pct(delta_pct)
        if delta_pct is not None
        else " " * _DELTA_CELL_WIDTH
    )
    line = f"{kind:<{_KIND_WIDTH}} {cell:>{_DELTA_CELL_WIDTH}}  {full_id}"
    return f"{line}  [{note}]" if note else line


def summary_line(report: dict[str, Any]) -> str:
    """The one-line count. The row names are `render_log`'s, not this line's."""
    summary = report["summary"]
    line = (
        f"[compare] {summary['gated_total']} gated iai entries: "
        f"{summary['ok']} ok, {summary['warn']} warn, {summary['fail']} fail"
    )
    if summary["unrouted"]:
        line += f", {len(summary['unrouted'])} unrouted"
    if summary["missing_in_pr"]:
        line += f", {len(summary['missing_in_pr'])} missing in PR"
    if summary["added_in_pr"]:
        line += f", {len(summary['added_in_pr'])} added in PR"
    if summary["out_of_scope"]:
        line += f", {len(summary['out_of_scope'])} out of this capture's scope"
    if summary["baseline_zero"]:
        line += f", {len(summary['baseline_zero'])} baseline-zero anomaly"
    if summary.get("declared"):
        line += f", {summary['declared']} declared"
    if summary.get("retired"):
        line += f", {len(summary['retired'])} retired"
    if summary.get("declared_unmeasured"):
        line += f", {len(summary['declared_unmeasured'])} declared but not run"
    if summary.get("declaration_errors"):
        line += f", {len(summary['declaration_errors'])} declaration error(s)"
    return line


def render_log(report: dict[str, Any]) -> str:
    """The log the drift alarm and the compare step print.

    Gating failures come first, each named. The percentage is
    `format_delta_pct`, the same function the pull-request comment uses.
    """
    lines = [
        summary_line(report),
        (
            f"earlier {report['baseline_git_rev']} -> "
            f"later {report['pr_git_rev']}"
        ),
    ]
    lines.extend(
        format_log_row(row.kind, row.full_id, row.delta_pct, row.note)
        for row in log_rows(report)
    )
    return "\n".join(lines)


def alarm_annotation(report: dict[str, Any], label: str, against: str) -> str | None:
    """The `::error::` line for a comparison that exits 1, or None.

    A fail with no named gating row is a broken report, not a quiet red.
    """
    if not report["summary"]["has_fail"]:
        return None
    clauses: list[str] = []
    for row in log_rows(report):
        if row.kind not in GATING_LOG_KINDS:
            continue
        if row.kind == "declaration":
            clauses.append(f"{row.kind} {row.full_id} ({row.note})")
        elif row.delta_pct is None:
            clauses.append(f"{row.kind} {row.full_id}")
        else:
            clauses.append(
                f"{row.kind} {row.full_id} ({format_delta_pct(row.delta_pct)})"
            )
    if not clauses:
        raise SystemExit(
            "[compare] the report fails the gate and names no gating row"
        )
    return f"::error::{label}: {'; '.join(clauses)}, against {against}"


def main() -> int:
    ap = argparse.ArgumentParser(
        description=(
            "Compare two shekyl_rust_v0 envelopes and route each "
            "iai-callgrind entry through the §3.3 threshold table."
        ),
    )
    ap.add_argument(
        "--baseline",
        required=True,
        help="Path to the baseline shekyl_rust_v0.json (bench-baseline/baseline.json in CI).",
    )
    ap.add_argument(
        "--pr",
        required=True,
        help="Path to the PR-side shekyl_rust_v0.json (captured on the same runner).",
    )
    ap.add_argument(
        "--out",
        default="-",
        help='Write the JSON report here. "-" (default) writes to stdout.',
    )
    ap.add_argument(
        "--declarations",
        default=None,
        help="declared_changes.py's file for the range between the two captures.",
    )
    ap.add_argument(
        "--frozen",
        default=None,
        help=(
            "The frozen-baseline document (default: "
            f"{FROZEN_BASELINE_DOC} beside this script's repository). "
            "Read only when a move is declared."
        ),
    )
    ap.add_argument(
        "--alarm-label",
        default=None,
        help="With --alarm-against, name this comparison on the ::error:: line.",
    )
    ap.add_argument(
        "--alarm-against",
        default=None,
        help="What the earlier capture is, printed on the ::error:: line.",
    )
    args = ap.parse_args()
    if (args.alarm_label is None) != (args.alarm_against is None):
        ap.error("--alarm-label and --alarm-against are one pair")
    if args.alarm_label is not None and (
        args.alarm_label == "" or args.alarm_against == ""
    ):
        ap.error("--alarm-label and --alarm-against are one pair")

    try:
        baseline = load_envelope(args.baseline)
        pr = load_envelope(args.pr)
        declarations = (
            load_declarations(args.declarations) if args.declarations else None
        )
        frozen: dict[str, int] = {}
        if declarations and any(
            d["kind"] == "move" for d in declarations.get("declarations", [])
        ):
            doc = pathlib.Path(
                args.frozen
                or pathlib.Path(__file__).resolve().parents[2] / FROZEN_BASELINE_DOC
            )
            frozen = frozen_ceilings(doc.read_text(encoding="utf-8"))
            if not frozen:
                print(
                    f"[compare] {doc} names no frozen figure: a `## Bench:` "
                    "section's `instructions` row is what the ceiling reads",
                    file=sys.stderr,
                )
                return 2
    except FileNotFoundError as e:
        print(f"[compare] missing input: {e}", file=sys.stderr)
        return 2
    except json.JSONDecodeError as e:
        print(f"[compare] invalid JSON: {e}", file=sys.stderr)
        return 2

    report = compare(baseline, pr, declarations, frozen)
    out_text = json.dumps(report, indent=2, sort_keys=False)
    if args.out == "-":
        print(out_text)
    else:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(out_text + "\n")

    # `--out -` writes the JSON to stdout, so the log cannot share
    # that stream. A file out leaves stdout for the workflow command.
    log_stream = sys.stderr if args.out == "-" else sys.stdout
    print(render_log(report), file=log_stream)
    if args.alarm_label is not None:
        annotation = alarm_annotation(report, args.alarm_label, args.alarm_against)
        if annotation is not None:
            print(annotation, file=log_stream)

    return 1 if report["summary"]["has_fail"] else 0


if __name__ == "__main__":
    sys.exit(main())
