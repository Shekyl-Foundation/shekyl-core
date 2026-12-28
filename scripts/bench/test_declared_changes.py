#!/usr/bin/env python3
# Copyright (c) 2025-2026, The Shekyl Foundation
#
# All rights reserved.
#
# The benchmark gate's declared changes: the trailer grammar, the commit
# range, and the one outcome a move or a retirement has against a capture.
#
# Run: `python3 scripts/bench/test_declared_changes.py`

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from typing import Any

from declaration import Move, combine, load
from test_compare import SCRIPT_PATH, _envelope, _iai, _import_compare

DECLARED_PATH = pathlib.Path(__file__).resolve().parent / "declared_changes.py"
HOT = ("shekyl-engine-state", "balance_iai", "balance", "hot_path_bench_balance_compute", "with_setup_2")
HOT_ID = "/".join(HOT)
TRAIT = (
    "shekyl-engine-core",
    "engine_trait_bench_ledger_balance_iai",
    "engine_trait_bench_ledger_balance_group",
    "engine_trait_bench_ledger_balance",
    "balance",
)
TRAIT_ID = "/".join(TRAIT)
KEEP = ("shekyl-crypto-pq", "t", "g", "crypto_bench_keep", "r")
KEEP_ID = "/".join(KEEP)
GONE = ("shekyl-crypto-pq", "t", "g", "crypto_bench_gone", "r")
GONE_ID = "/".join(GONE)


def _declarations(*declarations: dict[str, Any], errors: list[dict[str, str]] | None = None) -> dict[str, Any]:
    return {
        "schema_version": "shekyl_bench_declarations_v1",
        "base": "a" * 40,
        "head": "b" * 40,
        "commits": 1,
        "declarations": list(declarations),
        "errors": errors or [],
    }


def _move(full_id: str, start: int, end: int, reason: str = "ruling 2026-12-26, #2078") -> dict[str, Any]:
    return {"kind": "move", "full_id": full_id, "from": start, "to": end, "reason": reason, "commits": ["c" * 40]}


def _retire(full_id: str, reason: str = "gated now by x") -> dict[str, Any]:
    return {"kind": "retire", "full_id": full_id, "reason": reason, "commits": ["c" * 40]}


FROZEN_DOC = """# Performance baseline

## Bench: `engine_trait_bench_ledger_balance`

| Metric | Value |
|---|---|
| `instructions` | `20580` |

## Bench: `engine_trait_bench_criterion_only`

| `median_ns` | `12.0` |

## Capture environments
"""


def _run_declared(
    baseline: dict[str, Any],
    pr: dict[str, Any],
    declarations: dict[str, Any],
    frozen_doc: str = FROZEN_DOC,
) -> tuple[int, dict[str, Any], str]:
    with tempfile.TemporaryDirectory() as d:
        directory = pathlib.Path(d)
        paths = {}
        for name, body in (("baseline", baseline), ("pr", pr), ("declarations", declarations)):
            paths[name] = directory / f"{name}.json"
            paths[name].write_text(json.dumps(body), encoding="utf-8")
        frozen = directory / "PERFORMANCE_BASELINE.md"
        frozen.write_text(frozen_doc, encoding="utf-8")
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT_PATH),
                "--baseline", str(paths["baseline"]),
                "--pr", str(paths["pr"]),
                "--declarations", str(paths["declarations"]),
                "--frozen", str(frozen),
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        report = json.loads(proc.stdout) if proc.stdout else {}
        return proc.returncode, report, proc.stderr


def _entry(report: dict[str, Any], full_id: str) -> dict[str, Any]:
    return next(e for e in report["entries"] if e["full_id"] == full_id)


class DeclaredMoveTest(unittest.TestCase):
    """A declared move is a prediction, and the gate checks it."""

    def test_a_declared_move_within_tolerance_passes(self) -> None:
        rc, report, _ = _run_declared(
            _envelope([_iai(*HOT, 168_537)]),
            _envelope([_iai(*HOT, 264_764)]),
            _declarations(_move(HOT_ID, 168_537, 260_000)),
        )
        self.assertEqual(rc, 0, report)
        self.assertEqual(_entry(report, HOT_ID)["verdict"], "declared")
        self.assertEqual(report["summary"]["declared"], 1)
        self.assertFalse(report["summary"]["has_fail"])

    def test_a_declared_move_outside_tolerance_fails(self) -> None:
        # +18 % declared; +57 % landed: the #2078 case.
        rc, report, _ = _run_declared(
            _envelope([_iai(*HOT, 168_537)]),
            _envelope([_iai(*HOT, 264_764)]),
            _declarations(_move(HOT_ID, 168_537, 203_571)),
        )
        self.assertEqual(rc, 1)
        entry = _entry(report, HOT_ID)
        self.assertEqual(entry["verdict"], "fail")
        self.assertIn("from the declared", entry["refused"])

    def test_a_move_that_undershoots_fails_too(self) -> None:
        rc, report, _ = _run_declared(
            _envelope([_iai(*HOT, 100_000)]),
            _envelope([_iai(*HOT, 120_000)]),
            _declarations(_move(HOT_ID, 100_000, 200_000)),
        )
        self.assertEqual(rc, 1)
        self.assertIn("from the declared", _entry(report, HOT_ID)["refused"])

    def test_a_declared_move_in_the_wrong_direction_fails(self) -> None:
        rc, report, _ = _run_declared(
            _envelope([_iai(*KEEP, 1_000)]),
            _envelope([_iai(*KEEP, 1_300)]),
            _declarations(_move(KEEP_ID, 1_000, 700)),
        )
        self.assertEqual(rc, 1)
        self.assertIn("the count went up; the declaration says down", _entry(report, KEEP_ID)["refused"])

    def test_an_undeclared_move_still_fails(self) -> None:
        rc, report, _ = _run_declared(
            _envelope([_iai(*HOT, 1_000), _iai(*KEEP, 1_000)]),
            _envelope([_iai(*HOT, 1_300), _iai(*KEEP, 1_300)]),
            _declarations(_move(HOT_ID, 1_000, 1_300)),
        )
        self.assertEqual(rc, 1)
        self.assertEqual(_entry(report, HOT_ID)["verdict"], "declared")
        self.assertEqual(_entry(report, KEEP_ID)["verdict"], "fail")
        self.assertNotIn("declared", _entry(report, KEEP_ID))

    def test_a_declaration_for_a_row_that_did_not_move_fails(self) -> None:
        rc, report, _ = _run_declared(
            _envelope([_iai(*HOT, 1_000)]),
            _envelope([_iai(*HOT, 1_010)]),
            _declarations(_move(HOT_ID, 1_000, 1_010)),
        )
        self.assertEqual(rc, 1)
        self.assertIn("did not move", _entry(report, HOT_ID)["refused"])

    def test_a_declared_speed_up_of_a_slowdown_only_row_is_checked(self) -> None:
        # A hot-path speed-up reads ok undeclared; declared, it is the
        # balance walk's fix, and the gate checks the prediction.
        rc, report, _ = _run_declared(
            _envelope([_iai(*HOT, 264_764)]),
            _envelope([_iai(*HOT, 170_000)]),
            _declarations(_move(HOT_ID, 264_764, 172_000)),
        )
        self.assertEqual(rc, 0, report)
        self.assertEqual(_entry(report, HOT_ID)["verdict"], "declared")
        rc, report, _ = _run_declared(
            _envelope([_iai(*HOT, 264_764)]),
            _envelope([_iai(*HOT, 170_000)]),
            _declarations(_move(HOT_ID, 264_764, 230_000)),
        )
        self.assertEqual(rc, 1)
        self.assertIn("from the declared", _entry(report, HOT_ID)["refused"])
        rc, report, _ = _run_declared(
            _envelope([_iai(*HOT, 264_764)]),
            _envelope([_iai(*HOT, 170_000)]),
            _declarations(),
        )
        self.assertEqual(rc, 0, report)
        self.assertEqual(_entry(report, HOT_ID)["verdict"], "ok")

    def test_a_zero_baseline_is_one_refusal_whatever_the_new_count(self) -> None:
        why = "the baseline reads 0, so no move can be judged"
        for measured in (0, 2_000):
            with self.subTest(measured=measured):
                rc, report, _ = _run_declared(
                    _envelope([_iai(*HOT, 0)]),
                    _envelope([_iai(*HOT, measured)]),
                    _declarations(_move(HOT_ID, 1_000, 2_000)),
                )
                self.assertEqual(rc, 1)
                self.assertEqual(report["summary"]["declaration_errors"], [{"full_id": HOT_ID, "why": why}])
        stayed = _run_declared(
            _envelope([_iai(*HOT, 0)]),
            _envelope([_iai(*HOT, 0)]),
            _declarations(_move(HOT_ID, 1_000, 2_000)),
        )[1]
        self.assertEqual(_entry(stayed, HOT_ID)["verdict"], "ok")
        self.assertNotIn("declared", _entry(stayed, HOT_ID))
        rose = _run_declared(
            _envelope([_iai(*HOT, 0)]),
            _envelope([_iai(*HOT, 2_000)]),
            _declarations(_move(HOT_ID, 1_000, 2_000)),
        )[1]
        self.assertEqual(rose["summary"]["baseline_zero"][0]["full_id"], HOT_ID)
        self.assertNotIn(HOT_ID, [entry["full_id"] for entry in rose["entries"]])

    def test_the_from_band_is_a_fraction_of_the_baseline(self) -> None:
        # 105,200 is 4.94% off itself and 5.2% off the baseline of 100,000.
        # Dividing by the declared count would accept it.
        rc, report, _ = _run_declared(
            _envelope([_iai(*HOT, 100_000)]),
            _envelope([_iai(*HOT, 120_000)]),
            _declarations(_move(HOT_ID, 105_200, 120_000)),
        )
        self.assertEqual(rc, 1)
        self.assertIn("re-declare against the current baseline", _entry(report, HOT_ID)["refused"])

    def test_a_declaration_against_another_baseline_is_re_declared(self) -> None:
        # Written against 168,537; the baseline now reads 203,571.
        rc, report, _ = _run_declared(
            _envelope([_iai(*HOT, 203_571)]),
            _envelope([_iai(*HOT, 264_764)]),
            _declarations(_move(HOT_ID, 168_537, 264_764)),
        )
        self.assertEqual(rc, 1)
        self.assertIn("re-declare against the current baseline", _entry(report, HOT_ID)["refused"])

    def test_a_row_past_its_frozen_figure_is_shown_not_gated(self) -> None:
        # Frozen 20,580; the declared move lands at 26,000: +26.34 % since
        # frozen, shown beside the move, and the row reads declared.
        rc, report, _ = _run_declared(
            _envelope([_iai(*TRAIT, 20_000)]),
            _envelope([_iai(*TRAIT, 26_000)]),
            _declarations(_move(TRAIT_ID, 20_000, 26_000)),
        )
        self.assertEqual(rc, 0, report)
        entry = _entry(report, TRAIT_ID)
        self.assertEqual(entry["verdict"], "declared")
        self.assertEqual(entry["declared"]["frozen"], 20_580)
        self.assertAlmostEqual(entry["declared"]["since_frozen"], 26_000 / 20_580 - 1)

    def test_the_real_frozen_document_names_the_ledger_balance_figure(self) -> None:
        compare = _import_compare()
        doc = pathlib.Path(__file__).resolve().parents[2] / compare.FROZEN_BASELINE_DOC
        frozen = compare.frozen_figures(doc.read_text(encoding="utf-8"))
        self.assertEqual(frozen.get("engine_trait_bench_ledger_balance"), 20_580)

    def test_a_crate_moved_row_is_declared_by_its_new_id(self) -> None:
        old = ("shekyl-old", *HOT[1:])
        rc, report, _ = _run_declared(
            _envelope([_iai(*old, 1_000)]),
            _envelope([_iai(*HOT, 1_300)]),
            _declarations(_move("/".join(old), 1_000, 1_300)),
        )
        self.assertEqual(rc, 0, report)
        self.assertEqual(_entry(report, HOT_ID)["verdict"], "declared")

    def test_two_names_of_a_crate_move_combine_in_commit_order(self) -> None:
        # Name order would keep shekyl-old's `to` of 1,200, and 1,500 would miss it.
        old = ("shekyl-old", *HOT[1:])
        rc, report, _ = _run_declared(
            _envelope([_iai(*old, 1_000)]),
            _envelope([_iai(*HOT, 1_500)]),
            _declarations(
                _move("/".join(old), 1_000, 1_200, "first"),
                _move(HOT_ID, 1_200, 1_500, "second"),
            ),
        )
        self.assertEqual(rc, 0, report)
        entry = _entry(report, HOT_ID)
        self.assertEqual(entry["verdict"], "declared")
        self.assertEqual((entry["declared"]["from"], entry["declared"]["to"]), (1_000, 1_500))


class DeclaredRetireTest(unittest.TestCase):
    def test_a_declared_retirement_passes(self) -> None:
        rc, report, _ = _run_declared(
            _envelope([_iai(*KEEP, 1_000), _iai(*GONE, 1_000)]),
            _envelope([_iai(*KEEP, 1_000)]),
            _declarations(_retire(GONE_ID, "gated now by the new block-path row")),
        )
        self.assertEqual(rc, 0, report)
        self.assertEqual([r["full_id"] for r in report["summary"]["retired"]], [GONE_ID])
        self.assertEqual(report["summary"]["missing_in_pr"], [])

    def test_an_undeclared_missing_row_still_fails(self) -> None:
        rc, report, _ = _run_declared(
            _envelope([_iai(*KEEP, 1_000), _iai(*GONE, 1_000)]),
            _envelope([_iai(*KEEP, 1_000)]),
            _declarations(_move(HOT_ID, 1, 2)),
        )
        self.assertEqual(rc, 1)
        self.assertEqual(report["summary"]["missing_in_pr"], [GONE_ID])

    def test_a_retirement_naming_a_row_still_present_fails(self) -> None:
        rc, report, _ = _run_declared(
            _envelope([_iai(*KEEP, 1_000)]),
            _envelope([_iai(*KEEP, 1_000)]),
            _declarations(_retire(KEEP_ID)),
        )
        self.assertEqual(rc, 1)
        self.assertEqual(
            report["summary"]["declaration_errors"],
            [{"full_id": KEEP_ID, "why": "retired, but the row is still in this capture"}],
        )

    def test_a_declaration_naming_no_row_fails(self) -> None:
        rc, report, _ = _run_declared(
            _envelope([_iai(*KEEP, 1_000)]),
            _envelope([_iai(*KEEP, 1_000)]),
            _declarations(_move("a/b/c/d/e", 1, 2)),
        )
        self.assertEqual(rc, 1)
        self.assertEqual(report["summary"]["declaration_errors"][0]["why"], "names no row in either capture")

    def test_a_declaration_of_the_other_bench_set_s_row_is_not_judged(self) -> None:
        # The nightly capture holds only its own set's rows, so a move of a
        # pull-request row is in neither of its captures. The pull-request
        # capture judges it; the night lists it (the 2026-12-28 nightly red).
        night = ("shekyl-chain-ingest", "block_path_full_iai", "g", "crypto_bench_block_connect_full", "r")
        baseline = _envelope([_iai(*night, 1_000)])
        pr = _envelope([_iai(*night, 1_000)])
        baseline["captured_rows"] = pr["captured_rows"] = [
            "shekyl-chain-ingest::block_path_full_iai",
            "shekyl-chain-ingest::emission_claim_iai",
        ]
        rc, report, _ = _run_declared(
            baseline,
            pr,
            _declarations(_move(TRAIT_ID, 20_580, 25_000), _move(HOT_ID, 1_000, 1_300)),
        )
        self.assertEqual(rc, 0, report)
        self.assertEqual(report["summary"]["declaration_errors"], [])
        self.assertEqual(
            sorted(d["full_id"] for d in report["summary"]["declared_unmeasured"]),
            sorted([HOT_ID, TRAIT_ID]),
        )

    def test_a_declaration_of_a_row_in_no_bench_set_still_names_no_row(self) -> None:
        # Out of this capture's scope, and no set runs it: a typo, refused.
        pr = _envelope([_iai(*KEEP, 1_000)])
        pr["captured_rows"] = ["shekyl-crypto-pq::t"]
        rc, report, _ = _run_declared(
            _envelope([_iai(*KEEP, 1_000)]),
            pr,
            _declarations(_move("shekyl-engine-state/balance_iia/balance/f/r", 1, 2)),
        )
        self.assertEqual(rc, 1)
        self.assertEqual(report["summary"]["declared_unmeasured"], [])
        self.assertEqual(report["summary"]["declaration_errors"][0]["why"], "names no row in either capture")

    def test_a_move_of_a_row_the_scoped_capture_did_not_run_is_not_judged(self) -> None:
        pr = _envelope([_iai(*KEEP, 1_000)])
        pr["captured_rows"] = ["shekyl-crypto-pq::t"]
        rc, report, _ = _run_declared(
            _envelope([_iai(*KEEP, 1_000), _iai(*HOT, 1_000)]),
            pr,
            _declarations(_move(HOT_ID, 1_000, 1_300)),
        )
        self.assertEqual(rc, 0, report)
        self.assertEqual(report["summary"]["declared"], 0)
        self.assertEqual(report["summary"]["retired"], [])
        self.assertEqual([d["full_id"] for d in report["summary"]["declared_unmeasured"]], [HOT_ID])

    def test_a_retirement_of_a_row_the_scoped_capture_did_not_run_is_not_retired(self) -> None:
        pr = _envelope([_iai(*KEEP, 1_000)])
        pr["captured_rows"] = ["shekyl-crypto-pq::t"]
        rc, report, _ = _run_declared(
            _envelope([_iai(*KEEP, 1_000), _iai(*HOT, 1_000)]),
            pr,
            _declarations(_retire(HOT_ID, "gated now by y")),
        )
        self.assertEqual(rc, 0, report)
        self.assertEqual(report["summary"]["retired"], [])
        self.assertEqual(report["summary"]["declaration_errors"], [])
        (row,) = report["summary"]["declared_unmeasured"]
        self.assertEqual(row["kind"], "retire")
        self.assertEqual(row["full_id"], HOT_ID)
        self.assertNotIn("from", row)
        self.assertIn(HOT_ID, report["summary"]["out_of_scope"])

    def test_a_move_of_a_gone_row_is_one_fault(self) -> None:
        rc, report, _ = _run_declared(
            _envelope([_iai(*KEEP, 1_000), _iai(*HOT, 1_000)]),
            _envelope([_iai(*KEEP, 1_000)]),
            _declarations(_move(HOT_ID, 1_000, 1_300)),
        )
        self.assertEqual(rc, 1)
        self.assertEqual(report["summary"]["missing_in_pr"], [])
        self.assertEqual(
            report["summary"]["declaration_errors"],
            [{
                "full_id": HOT_ID,
                "why": "declared a move, but the row is gone: a removed row is retired",
            }],
        )

    def test_a_refused_trailer_fails_and_the_log_names_it(self) -> None:
        rc, report, stderr = _run_declared(
            _envelope([_iai(*KEEP, 1_000)]),
            _envelope([_iai(*KEEP, 1_000)]),
            _declarations(errors=[{"commit": "d" * 40, "line": "Bench-Move: ::set-output x", "why": "not the grammar"}]),
        )
        self.assertEqual(rc, 1)
        named = [line for line in stderr.splitlines() if line.startswith("declaration ")]
        self.assertEqual(len(named), 1, stderr)
        self.assertIn("dddddddddddd  [not the grammar", named[0])
        self.assertNotIn("::set-output", stderr)

    def test_a_declarations_file_without_counts_is_an_input_error(self) -> None:
        rc, _, err = _run_declared(
            _envelope([_iai(*HOT, 1_000)]),
            _envelope([_iai(*HOT, 1_300)]),
            {
                "schema_version": "shekyl_bench_declarations_v1",
                "declarations": [{"kind": "move", "full_id": HOT_ID, "reason": "x", "commit": "c" * 40}],
                "errors": [],
            },
        )
        self.assertEqual(rc, 2)
        self.assertIn("from", err)


def _git(repo: pathlib.Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _commit(repo: pathlib.Path, message: str) -> str:
    _git(repo, "commit", "-q", "--allow-empty", "-m", message)
    return _git(repo, "rev-parse", "HEAD")


def _read(repo: pathlib.Path, base: str, head: str) -> tuple[int, dict[str, Any], str]:
    with tempfile.TemporaryDirectory() as d:
        out = pathlib.Path(d) / "declarations.json"
        proc = subprocess.run(
            [sys.executable, str(DECLARED_PATH), "--repo", str(repo), "--base", base, "--head", head, "--out", str(out)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        doc = json.loads(out.read_text(encoding="utf-8")) if out.exists() else {}
        return proc.returncode, doc, proc.stdout + proc.stderr


class DeclaredTrailerTest(unittest.TestCase):
    """`declared_changes.py`: the grammar, and the range it reads."""

    def setUp(self) -> None:
        self._dir = tempfile.TemporaryDirectory()
        self.repo = pathlib.Path(self._dir.name) / "repo"
        subprocess.run(["git", "init", "-q", "-b", "dev", str(self.repo)], check=True)
        self.base = _commit(self.repo, "base")

    def tearDown(self) -> None:
        self._dir.cleanup()

    def _merge_branch(self, name: str, *messages: str) -> str:
        _git(self.repo, "checkout", "-q", "-b", name, "dev")
        for message in messages:
            _commit(self.repo, message)
        _git(self.repo, "checkout", "-q", "dev")
        _git(self.repo, "merge", "-q", "--no-ff", "-m", f"Merge {name}", name)
        return _git(self.repo, "rev-parse", "HEAD")

    def test_the_grammar_reads_a_move_and_a_retirement(self) -> None:
        head = _commit(
            self.repo,
            "bench: a move\n\nWhy.\n\n"
            f"Bench-Move: {HOT_ID} 168,537 -> 264,764 (ruling 2026-12-26, #2078)\n"
            f"Bench-Retire: {GONE_ID} (gated now by crypto_bench_keep)",
        )
        rc, doc, out = _read(self.repo, self.base, head)
        self.assertEqual(rc, 0, out)
        self.assertEqual(doc["errors"], [])
        move, retire = sorted(doc["declarations"], key=lambda d: d["kind"])
        self.assertEqual((move["from"], move["to"]), (168_537, 264_764))
        self.assertEqual(retire["reason"], "gated now by crypto_bench_keep")

    def test_a_refused_reason_is_an_error_not_a_declaration(self) -> None:
        for reason in ("see @someone", "a | b", "::warning::x", "<!-- x -->", "`x`", ""):
            with self.subTest(reason=reason):
                before = _git(self.repo, "rev-parse", "HEAD")
                head = _commit(self.repo, f"bench\n\nBench-Move: {HOT_ID} 1 -> 2 ({reason})")
                rc, doc, out = _read(self.repo, before, head)
                self.assertEqual(rc, 0, out)
                self.assertEqual(doc["declarations"], [])
                self.assertEqual(len(doc["errors"]), 1, doc)

    def test_a_bench_line_outside_the_trailer_block_is_an_error(self) -> None:
        head = _commit(
            self.repo,
            f"bench\n\nBench-Move: {HOT_ID} 1 -> 2 (in the body)\n\nThe last paragraph is prose, not trailers.",
        )
        rc, doc, _ = _read(self.repo, self.base, head)
        self.assertEqual(rc, 0)
        self.assertEqual(doc["declarations"], [])
        self.assertIn("not in the message's trailer block", doc["errors"][0]["why"])

    def test_a_misspelt_key_is_an_error(self) -> None:
        head = _commit(self.repo, f"bench\n\nbench-move: {HOT_ID} 1 -> 2 (x)")
        _, doc, _ = _read(self.repo, self.base, head)
        self.assertEqual(doc["declarations"], [])
        self.assertIn("spelled", doc["errors"][0]["why"])

    def test_two_declarations_of_one_row_take_the_first_from_and_the_last_to(self) -> None:
        self._merge_branch("first", f"one\n\nBench-Move: {HOT_ID} 100 -> 120 (first)")
        head = self._merge_branch("second", f"two\n\nBench-Move: {HOT_ID} 120 -> 150 (second)")
        _, doc, _ = _read(self.repo, self.base, head)
        self.assertEqual(len(doc["declarations"]), 2)
        (move,) = combine(load(doc).trailers)
        self.assertIsInstance(move, Move)
        self.assertEqual((move.declared_from, move.declared_to, move.reason), (100, 150, "second"))
        self.assertEqual(len(move.commits), 2)

    def test_a_retirement_between_moves_keeps_the_earliest_from(self) -> None:
        self._merge_branch("first", f"one\n\nBench-Move: {HOT_ID} 100 -> 120 (first)")
        self._merge_branch("mid", f"two\n\nBench-Retire: {HOT_ID} (between)")
        head = self._merge_branch("third", f"three\n\nBench-Move: {HOT_ID} 120 -> 150 (third)")
        _, doc, _ = _read(self.repo, self.base, head)
        (move,) = combine(load(doc).trailers)
        self.assertIsInstance(move, Move)
        self.assertEqual((move.declared_from, move.declared_to, move.reason), (100, 150, "third"))

    def test_a_commit_the_earlier_capture_holds_is_consumed(self) -> None:
        held = self._merge_branch("first", f"one\n\nBench-Move: {HOT_ID} 100 -> 120 (first)")
        head = _commit(self.repo, "later, no trailer")
        _, doc, _ = _read(self.repo, held, head)
        self.assertEqual(doc["declarations"], [])

    def test_commits_that_do_not_share_history_are_an_input_error(self) -> None:
        other = self._merge_branch("x", "x")
        _git(self.repo, "checkout", "-q", "--orphan", "elsewhere")
        stray = _commit(self.repo, "unrelated")
        rc, _, out = _read(self.repo, stray, other)
        self.assertEqual(rc, 2)
        self.assertIn("do not share history", out)

    def test_a_sibling_baseline_still_reads_the_capture(self) -> None:
        _git(self.repo, "checkout", "-q", "-b", "capture", "dev")
        head = _commit(self.repo, f"bench\n\nBench-Move: {HOT_ID} 100 -> 130 (on the capture)")
        _git(self.repo, "checkout", "-q", "dev")
        baseline = _commit(self.repo, "baseline advanced")
        rc, doc, out = _read(self.repo, baseline, head)
        self.assertEqual(rc, 0, out)
        self.assertEqual(doc["declarations"][0]["from"], 100)
        self.assertEqual(doc["declarations"][0]["commit"], head)

    def test_a_body_line_that_prefixes_a_trailer_is_an_error(self) -> None:
        head = _commit(
            self.repo,
            f"bench\n\nBench-Move: {HOT_ID} 1 -> 2 (short)\n\n"
            f"Bench-Move: {HOT_ID} 1 -> 2 (short and the real reason)\n",
        )
        _, doc, _ = _read(self.repo, self.base, head)
        self.assertEqual(len(doc["declarations"]), 1)
        self.assertTrue(any("trailer block" in error["why"] for error in doc["errors"]), doc)

    def test_a_folded_trailer_is_one_declaration(self) -> None:
        head = _commit(
            self.repo,
            f"bench\n\nBench-Move: {HOT_ID} 1 -> 2 (reason\n continued)\n",
        )
        _, doc, _ = _read(self.repo, self.base, head)
        self.assertEqual(doc["errors"], [], doc)
        self.assertEqual(doc["declarations"][0]["reason"], "reason continued")

    def test_the_dev_update_reads_the_pushed_range_and_a_declared_merge_is_green(self) -> None:
        # Two merges between baselines, as #2108's range held #2103 and
        # #2078: the first declares the move, the second is docs only. A
        # range of the last push alone would miss the declaration.
        earlier_rev = self.base
        self._merge_branch(
            "feat",
            "wallet: the balance waits once\n\nWhy.",
            f"ledger: the declared cost\n\nBench-Move: {HOT_ID} 168,537 -> 264,764 (ruling 2026-12-26, #2078)",
        )
        later_rev = self._merge_branch("docs", "docs: a record")
        earlier = _envelope([_iai(*HOT, 168_537), _iai(*KEEP, 1_000)])
        earlier["captured_on"]["git_rev"] = earlier_rev
        later = _envelope([_iai(*HOT, 264_764), _iai(*KEEP, 1_000)])
        later["captured_on"]["git_rev"] = later_rev
        script = pathlib.Path(__file__).resolve().parent / "drift_report.sh"
        with tempfile.TemporaryDirectory() as d:
            directory = pathlib.Path(d)
            (directory / "earlier.json").write_text(json.dumps(earlier), encoding="utf-8")
            (directory / "later.json").write_text(json.dumps(later), encoding="utf-8")
            declarations = directory / "declarations.json"
            rc = subprocess.run(
                [sys.executable, str(DECLARED_PATH), "--repo", str(self.repo),
                 "--base", earlier_rev, "--head", later_rev, "--out", str(declarations)],
                capture_output=True, text=True, timeout=30,
            ).returncode
            self.assertEqual(rc, 0)
            proc = subprocess.run(
                [str(script), "dev baseline", str(directory / "earlier.json"),
                 str(directory / "later.json"), "the baseline this push replaced", str(declarations)],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertNotIn("::error::", proc.stdout)
            self.assertIn("1 declared", proc.stdout)
            # Without the declarations, the same push is the red #2108 was.
            bare = subprocess.run(
                [str(script), "dev baseline", str(directory / "earlier.json"),
                 str(directory / "later.json"), "the baseline this push replaced"],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(bare.returncode, 1)
            self.assertIn("::error::dev baseline:", bare.stdout)


class DeclaredCommentTest(unittest.TestCase):
    def test_the_comment_shows_a_declared_move_and_a_retirement(self) -> None:
        sys.path.insert(0, str(SCRIPT_PATH.parent))
        try:
            import post_comment  # noqa: PLC0415
        finally:
            sys.path.pop(0)
        _, report, _ = _run_declared(
            _envelope([_iai(*HOT, 1_000), _iai(*GONE, 1_000)]),
            _envelope([_iai(*HOT, 1_300)]),
            _declarations(_move(HOT_ID, 1_000, 1_300, "ruling 2026-12-26"), _retire(GONE_ID, "gated now by y")),
        )
        body = post_comment.render(report, None)
        self.assertIn("### Declared moves (`Bench-Move`)", body)
        self.assertIn("| declared | `" + HOT_ID + "` | 1,000 | 1,300 | 1,300 | — | ruling 2026-12-26 |", body)
        self.assertIn("### Retired rows (`Bench-Retire`)", body)
        self.assertIn("gated now by y", body)
        self.assertIn("1 declared", body)
        self.assertIn("| Since frozen |", body)

    def test_an_unmeasured_retirement_has_no_counts(self) -> None:
        sys.path.insert(0, str(SCRIPT_PATH.parent))
        try:
            import post_comment  # noqa: PLC0415
        finally:
            sys.path.pop(0)
        pr = _envelope([_iai(*KEEP, 1_000)])
        pr["captured_rows"] = ["shekyl-crypto-pq::t"]
        _, report, _ = _run_declared(
            _envelope([_iai(*KEEP, 1_000), _iai(*HOT, 1_000)]),
            pr,
            _declarations(_retire(HOT_ID, "gated now by y")),
        )
        body = post_comment.render(report, None)
        self.assertIn("| retire | `" + HOT_ID + "` | — | — | gated now by y |", body)
        self.assertNotIn("### Retired rows", body)


class NightlyDeclaredTest(unittest.TestCase):
    """nightly_drift.sh reads the trailers between the two nights' captures."""

    def test_a_declared_full_block_move_is_not_a_red_night(self) -> None:
        here = pathlib.Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            repo = root / "repo"
            subprocess.run(["git", "init", "-q", "-b", "dev", str(repo)], check=True)
            bench = repo / "scripts" / "bench"
            bench.mkdir(parents=True)
            for name in (
                "capture_rust_baseline.sh",
                "compare.py",
                "declaration.py",
                "declared_changes.py",
                "drift_report.sh",
                "nightly_drift.sh",
            ):
                shutil.copy2(here / name, bench / name)
            (repo / "docs").mkdir()
            (repo / "docs" / "PERFORMANCE_BASELINE.md").write_text(FROZEN_DOC, encoding="utf-8")
            last_night = _commit(repo, "last night")
            full = ("shekyl-chain-ingest", "block_path_full_iai", "g", "crypto_bench_block_connect_full", "r")
            tonight = _commit(
                repo,
                "ingest: the full block's cost\n\n"
                f"Bench-Move: {'/'.join(full)} 1,000,000 -> 1,300,000 (ruling 2026-12-27)\n"
                # A pull-request row: in neither nightly capture, so listed,
                # and judged by the pull-request capture.
                f"Bench-Move: {TRAIT_ID} 20,580 -> 25,000 (ruling 2026-12-27)",
            )
            nightly_rows = ["shekyl-chain-ingest::block_path_full_iai", "shekyl-chain-ingest::emission_claim_iai"]
            earlier = _envelope([_iai(*full, 1_000_000)])
            earlier["captured_on"]["git_rev"] = last_night
            earlier["captured_rows"] = nightly_rows
            later = _envelope([_iai(*full, 1_300_000)])
            later["captured_on"]["git_rev"] = tonight
            later["captured_rows"] = nightly_rows
            previous = root / "previous"
            previous.mkdir()
            (previous / "shekyl_rust_v0.json").write_text(json.dumps(earlier), encoding="utf-8")
            shutil.make_archive(str(root / "previous"), "zip", previous)
            current = root / "tonight.json"
            current.write_text(json.dumps(later), encoding="utf-8")
            stub = root / "bin"
            stub.mkdir()
            listing = {"artifacts": [{"id": 7, "expired": False, "created_at": "2026-12-26T03:00:00Z", "workflow_run": {"id": 1}}]}
            (stub / "gh").write_text(
                "#!/usr/bin/env bash\n"
                'case "$2" in\n'
                f"  *zip) cat {root / 'previous.zip'} ;;\n"
                f"  *) printf '%s' '{json.dumps(listing)}' ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            (stub / "gh").chmod(0o755)
            env = dict(os.environ, PATH=f"{stub}:{os.environ['PATH']}", GH_TOKEN="x", GITHUB_REPOSITORY="o/r", GITHUB_RUN_ID="2")
            run = lambda: subprocess.run(  # noqa: E731
                ["bash", str(bench / "nightly_drift.sh"), "bench-full-dev", str(current)],
                capture_output=True, text=True, timeout=60, env=env, cwd=str(repo),
            )
            proc = run()
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("1 declared", proc.stdout)
            self.assertIn("1 declared but not run", proc.stdout)
            self.assertNotIn("::error::", proc.stdout)
            # The same night with no trailer between the captures is red.
            _git(repo, "commit", "-q", "--amend", "--allow-empty", "-m", "ingest: no declaration")
            later["captured_on"]["git_rev"] = _git(repo, "rev-parse", "HEAD")
            current.write_text(json.dumps(later), encoding="utf-8")
            proc = run()
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("::error::bench-full-dev:", proc.stdout)

if __name__ == "__main__":
    unittest.main(verbosity=2)
