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
# Declared changes (`--declarations`, written by `declared_changes.py`;
# judged by `declaration.py`; `docs/benchmarks/README.md` "Declared changes"):
#   - Each declaration has one outcome. A move whose row is in both captures
#     is checked: the row reads `declared` only when its count moved by at
#     least its class's warn tolerance, in either direction; its `from` is
#     within that tolerance of the baseline count (the gap is a fraction of
#     the baseline); it moved in the declared direction; and it landed within
#     that tolerance of `to`. Otherwise the row fails, and `refused` says why.
#     A zero baseline is one fault, for `(0, 0)` and `(0, n)` alike, and the
#     measurement keeps the bucket it has without a declaration.
#   - A declared row with a frozen baseline in `PERFORMANCE_BASELINE.md`
#     carries its cumulative change against that figure (`since_frozen`),
#     shown beside the declared move and not gated.
#   - A retirement passes only when this capture ran the row and the row is
#     gone. It then leaves `missing_in_pr`. A declaration of a row this
#     capture did not run, move or retirement, is `declared_unmeasured`:
#     listed, not judged, and not a retirement. So is a declaration of a
#     row the other bench set runs (`--bench-script`'s `BENCHES` and
#     `NIGHTLY_BENCHES`): the pull-request capture and the nightly capture
#     never hold each other's rows, so neither names that row, and the
#     capture that runs it judges it.
#   - A declaration naming no row of this capture's scope or of any bench
#     set, a move of a row that is gone or new, a
#     retirement of a row still present, and a trailer the grammar refused
#     are `declaration_errors`, and they fail. A gone move is that error
#     alone: it is not also `missing_in_pr`.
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

from declaration import (
    Classified,
    FileError,
    Loaded,
    Move,
    bench_set_rows,
    classify_declarations,
    load_path,
)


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

# The band a declared `from` may sit off the baseline, and the band a
# declared `to` may sit off the measured count. A declared row moved when
# its count changed by at least this, in either direction: a slowdown-only
# class reads a speed-up ok without a declaration, and a declared one is
# checked like any other.
DECLARED_TOLERANCE = {
    "crypto_bench": CRYPTO_WARN,
    "hot_path_bench": HOT_PATH_WARN,
    "engine_trait_bench": ENGINE_TRAIT_WARN,
}

# The frozen baselines (one `## Bench:` section per bench, its
# `instructions` row). A declared row's change since its frozen figure is
# shown, so declarations cannot ratchet a row upward unseen; it is not a
# second gate.
FROZEN_BASELINE_DOC = "docs/PERFORMANCE_BASELINE.md"
# The capture script, beside this one: its `BENCHES` and `NIGHTLY_BENCHES`
# arrays are the two bench sets, each its own capture.
CAPTURE_SCRIPT = "capture_rust_baseline.sh"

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


def frozen_figures(text: str) -> dict[str, int]:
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


def _apply_check(entry: dict[str, Any], check: Any) -> None:
    """Attach one checked move. The measurement loop does not decide it."""
    declared = {
        "from": check.declared_from,
        "to": check.declared_to,
        "reason": check.reason,
        "commits": list(check.commits),
    }
    if check.frozen is not None:
        declared["frozen"] = check.frozen
        declared["since_frozen"] = check.since_frozen
    entry["declared"] = declared
    if check.refused is None:
        entry["verdict"] = "declared"
    else:
        entry["verdict"] = "fail"
        entry["refused"] = check.refused


def compare(
    baseline: dict[str, Any],
    pr: dict[str, Any],
    loaded: Loaded | None = None,
    frozen: dict[str, int] | None = None,
    bench_rows: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """`loaded` is `declaration.load` of the trailer file. `frozen` is
    `frozen_figures` of the frozen-baseline document. `bench_rows` is
    `declaration.bench_set_rows` of the capture script: with none, a
    declaration whose row is in neither capture names no row. All default
    empty."""
    frozen = frozen or {}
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

    def target_in_scope(target: str) -> bool:
        return captured == "all" or target in captured

    def in_scope(entry: dict[str, Any]) -> bool:
        return target_in_scope(f"{entry['crate']}::{entry['bench_target']}")
    # `baseline_zero` carries `{full_id, class, pr}` (not just full_id)
    # so the renderer can surface the PR-side measurement alongside
    # the anomaly notice. The other buckets above are
    # `list[str]`-shaped because the missing side has no value to
    # carry; here the PR side has a real number.
    baseline_zero: list[dict[str, Any]] = []
    moves = _moves(set(base_iai), set(pr_iai))
    moved: list[dict[str, str]] = [{"from": old, "to": new} for old, new in moves.items()]
    moved_to = {new: old for old, new in moves.items()}
    # Declarations are classified once, before the measurement loop.
    # A crate move's old id and new id are one row, combined in commit order.
    effects: Classified = classify_declarations(
        loaded or Loaded((), ()),
        base_by_id=base_iai,
        pr_by_id=pr_iai,
        crate_moves=moves,
        target_in_scope=target_in_scope,
        bench_rows=bench_rows,
        class_of=classify,
        tolerance_of=DECLARED_TOLERANCE.get,
        frozen=frozen,
        metric=GATE_METRIC,
        format_pct=format_delta_pct,
    )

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
            # A declaration already accounted for this absence: a retirement
            # this capture ran, a row this capture did not run, or a move of
            # a row that is gone. The last is a fault only, not also missing.
            if full_id in effects.consumed_absent:
                if full_id in effects.unmeasured_ids:
                    out_of_scope.append(full_id)
                continue
            if in_scope(b):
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
        check = effects.checks.get(full_id)
        if check is not None:
            _apply_check(entry, check)
        iai_entries.append(entry)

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
        "retired": [row.as_dict() for row in effects.retired],
        "declared_unmeasured": [row.as_dict() for row in effects.unmeasured],
        "declaration_errors": [fault.as_dict() for fault in effects.faults],
    }
    counts["has_fail"] = (
        counts["fail"] > 0 or bool(missing_in_pr) or bool(effects.faults)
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
    if "from" in declared:
        note = f"declared {declared['from']:,} -> {declared['to']:,} ({declared['reason']})"
    else:
        note = f"retire ({declared['reason']})"
    if "since_frozen" in declared:
        note += (
            f"; {format_delta_pct(declared['since_frozen'])} since its frozen "
            f"{declared['frozen']:,}"
        )
    return note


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
        "--bench-script",
        default=None,
        help=(
            f"The capture script whose bench sets say which capture runs a row "
            f"(default: {CAPTURE_SCRIPT} beside this script). Read only when a "
            "declaration is given."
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
        loaded = load_path(args.declarations) if args.declarations else None
        frozen: dict[str, int] = {}
        if loaded is not None and any(isinstance(trailer, Move) for trailer in loaded.trailers):
            doc = pathlib.Path(
                args.frozen
                or pathlib.Path(__file__).resolve().parents[2] / FROZEN_BASELINE_DOC
            )
            frozen = frozen_figures(doc.read_text(encoding="utf-8"))
        bench_rows: frozenset[str] = frozenset()
        if loaded is not None and loaded.trailers:
            script = pathlib.Path(args.bench_script or pathlib.Path(__file__).resolve().parent / CAPTURE_SCRIPT)
            bench_rows = bench_set_rows(script.read_text(encoding="utf-8"))
    except FileNotFoundError as e:
        print(f"[compare] missing input: {e}", file=sys.stderr)
        return 2
    except json.JSONDecodeError as e:
        print(f"[compare] invalid JSON: {e}", file=sys.stderr)
        return 2
    except FileError as e:
        print(f"[compare] {e}", file=sys.stderr)
        return 2

    report = compare(baseline, pr, loaded, frozen, bench_rows)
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
