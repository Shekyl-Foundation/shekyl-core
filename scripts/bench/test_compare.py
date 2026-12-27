#!/usr/bin/env python3
# Copyright (c) 2025-2026, The Shekyl Foundation
#
# All rights reserved.
#
# Regression tests for `scripts/bench/compare.py`.
#
# Scope: lock down the iai-callgrind comparator's verdict routing
# against the corruption shapes the bench-baseline branch can ship,
# so future edits to the threshold logic don't accidentally
# re-introduce the +inf% / divide-by-zero failure modes, and so the
# `baseline_zero` anomaly bucket stays distinct from the legitimate
# "new in PR" / "missing in PR" buckets.
#
# Run: `python3 scripts/bench/test_compare.py` (no test runner needed;
# stdlib unittest invoked directly).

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

# Git exports GIT_DIR and its kin into hooks. A throwaway repository built
# here must not inherit them, or `git init --bare` and `git config` act on the
# caller's real repository (a pre-push hook's run once made it bare and gave
# it a test author, 2026-11-15). Git finds a repository from the working
# directory without them.
for _name in [_k for _k in os.environ if _k.startswith("GIT_")]:
    del os.environ[_name]


SCRIPT_PATH = pathlib.Path(__file__).resolve().parent / "compare.py"


def _envelope(iai_entries: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "schema_version": "shekyl_rust_v0",
        "captured_on": {
            "git_rev": "abc123def456",
            "git_dirty": "clean",
            "cpu_model": "test",
            "kernel": "test",
            "rustc_version": "test",
        },
        "iai_callgrind": iai_entries,
        "criterion": [],
    }


def _iai(
    crate: str,
    bench: str,
    group: str,
    fn: str,
    run: str,
    instructions: int,
) -> dict[str, Any]:
    return {
        "crate": crate,
        "bench_target": bench,
        "group": group,
        "function": fn,
        "run_id": run,
        "metrics": {
            "instructions": instructions,
            "estimated_cycles": instructions,
        },
    }


def _run_compare(baseline: dict[str, Any], pr: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    with tempfile.TemporaryDirectory() as d:
        bp = pathlib.Path(d) / "baseline.json"
        pp = pathlib.Path(d) / "pr.json"
        # Explicit utf-8: pathlib defaults to locale encoding, which
        # surprises on Windows runners and on minimal C-locale CI
        # images.
        bp.write_text(json.dumps(baseline), encoding="utf-8")
        pp.write_text(json.dumps(pr), encoding="utf-8")
        # Hard timeout so a future bug in `compare.py` (e.g., a
        # change that accidentally reads from stdin) cannot stall
        # the test job indefinitely. 30s is generous — a cold
        # Python startup plus this comparator's purely-in-memory
        # routing has historically completed in <100ms.
        try:
            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--baseline", str(bp), "--pr", str(pp)],
                capture_output=True,
                text=True,
                timeout=30,
            )
        except subprocess.TimeoutExpired as exc:
            raise AssertionError(
                f"compare.py exceeded 30s timeout: {exc}. "
                "If a legitimate change makes the comparator slower, "
                "raise the timeout deliberately rather than removing it."
            ) from exc
        report = json.loads(proc.stdout) if proc.stdout else {}
        return proc.returncode, report


class CompareTest(unittest.TestCase):
    def test_baseline_zero_routes_to_baseline_zero_bucket(self) -> None:
        # The actual failure shape observed on PR #34: the
        # bench-baseline branch's `baseline.iai.snapshot` recorded
        # `instructions=0` for six `hot_path_bench_ledger_postcard_*`
        # entries that the prior nine baselines had measured at ~4.4M
        # / 44M / 444M instructions. Cause is unknown (under
        # investigation on
        # `chore/investigate-bench-baseline-flake-2026-05-09`); what
        # the comparator must guarantee is that the entries route to
        # the distinct `baseline_zero` bucket — informational, not
        # gating, with the PR-side value preserved for diagnosis —
        # rather than emitting `+inf% fail` (the pre-fix behavior)
        # OR being silently absorbed into `added_in_pr` (which would
        # mislabel the anomaly as "new in PR" and hide the signal
        # from reviewers).
        base = _envelope(
            [
                _iai(
                    "shekyl-engine-state",
                    "ledger_iai",
                    "ledger",
                    "hot_path_bench_ledger_postcard_serialize",
                    "with_setup_0",
                    0,
                ),
                _iai(
                    "shekyl-engine-state",
                    "ledger_iai",
                    "ledger",
                    "hot_path_bench_ledger_postcard_serialize",
                    "with_setup_1",
                    0,
                ),
                _iai(
                    "shekyl-engine-state",
                    "balance_iai",
                    "balance",
                    "hot_path_bench_balance_compute",
                    "with_setup_0",
                    57_531,
                ),
            ]
        )
        pr = _envelope(
            [
                _iai(
                    "shekyl-engine-state",
                    "ledger_iai",
                    "ledger",
                    "hot_path_bench_ledger_postcard_serialize",
                    "with_setup_0",
                    4_453_844,
                ),
                _iai(
                    "shekyl-engine-state",
                    "ledger_iai",
                    "ledger",
                    "hot_path_bench_ledger_postcard_serialize",
                    "with_setup_1",
                    44_641_084,
                ),
                _iai(
                    "shekyl-engine-state",
                    "balance_iai",
                    "balance",
                    "hot_path_bench_balance_compute",
                    "with_setup_0",
                    57_931,
                ),
            ]
        )

        rc, report = _run_compare(base, pr)
        self.assertEqual(rc, 0)
        s = report["summary"]
        self.assertEqual(s["fail"], 0)
        self.assertFalse(s["has_fail"])

        # The two baseline=0 entries route to the distinct bucket.
        self.assertEqual(len(s["baseline_zero"]), 2)
        # The bucket carries diagnostic info (full_id + class + pr
        # value) so the renderer can surface the anomaly with the
        # PR-side measurement, not just the ID.
        ids = {e["full_id"] for e in s["baseline_zero"]}
        self.assertIn(
            "shekyl-engine-state/ledger_iai/ledger/"
            "hot_path_bench_ledger_postcard_serialize/with_setup_0",
            ids,
        )
        for entry in s["baseline_zero"]:
            self.assertEqual(entry["class"], "hot_path_bench")
            self.assertGreater(entry["pr"], 0)

        # The baseline=0 entries are NOT in `added_in_pr` — that
        # bucket is reserved for entries genuinely new on the PR
        # side. Mislabeling baseline anomalies as "new" would hide
        # the signal from reviewers, which is the failure mode the
        # distinct bucket exists to prevent.
        self.assertEqual(len(s["added_in_pr"]), 0)

        # The valid-baseline entry still gates normally as `ok`.
        self.assertEqual(len(report["entries"]), 1)
        self.assertEqual(report["entries"][0]["verdict"], "ok")

        # `total` and `gated_total` reflect "entries that produced a
        # gate verdict" (= ok + warn + fail), NOT "gross entries
        # compared." When `baseline_zero` is non-empty, this means
        # `total < len(baseline) entries` — that's the intended
        # semantics and the headline phrase "X gated entries" in
        # `post_comment.py` reflects it. Pin the relationship so a
        # future renderer change can't silently confuse the two.
        self.assertEqual(s["total"], 1)
        self.assertEqual(s["gated_total"], 1)
        self.assertEqual(s["gated_total"], s["ok"] + s["warn"] + s["fail"])

    def test_real_regression_still_fails(self) -> None:
        # Regression guard: the baseline-anomaly accommodation must
        # not silence real regressions. A hot_path entry with valid
        # baseline and PR > +15% must still trip `fail`.
        base = _envelope(
            [
                _iai(
                    "shekyl-engine-state",
                    "balance_iai",
                    "balance",
                    "hot_path_bench_balance_compute",
                    "with_setup_0",
                    57_531,
                ),
            ]
        )
        pr = _envelope(
            [
                _iai(
                    "shekyl-engine-state",
                    "balance_iai",
                    "balance",
                    "hot_path_bench_balance_compute",
                    "with_setup_0",
                    80_000,  # +39%
                ),
            ]
        )

        rc, report = _run_compare(base, pr)
        self.assertEqual(rc, 1)
        s = report["summary"]
        self.assertEqual(s["fail"], 1)
        self.assertTrue(s["has_fail"])
        self.assertEqual(report["entries"][0]["verdict"], "fail")

    def test_both_zero_stays_ok(self) -> None:
        # Preserve prior behavior for the `pr_val == 0` branch: if
        # both sides report zero, the entry resolves to a 0% delta
        # `ok` rather than getting routed to baseline_zero (no real
        # measurement on either side, but no spurious flag either).
        # Distinct from the baseline-anomaly case where pr > 0 — a
        # both-zero observation is informationally a no-op rather
        # than a measurement-of-something-against-no-baseline.
        base = _envelope(
            [
                _iai(
                    "shekyl-engine-state",
                    "balance_iai",
                    "balance",
                    "hot_path_bench_balance_compute",
                    "with_setup_0",
                    0,
                ),
            ]
        )
        pr = _envelope(
            [
                _iai(
                    "shekyl-engine-state",
                    "balance_iai",
                    "balance",
                    "hot_path_bench_balance_compute",
                    "with_setup_0",
                    0,
                ),
            ]
        )

        rc, report = _run_compare(base, pr)
        self.assertEqual(rc, 0)
        self.assertEqual(report["summary"]["fail"], 0)
        self.assertEqual(len(report["summary"]["baseline_zero"]), 0)
        self.assertEqual(len(report["entries"]), 1)
        self.assertEqual(report["entries"][0]["verdict"], "ok")
        self.assertEqual(report["entries"][0]["delta_pct"], 0.0)

    def test_added_in_pr_distinct_from_baseline_zero(self) -> None:
        # An entry that exists only on the PR side (genuinely new
        # bench) routes to `added_in_pr`, NOT `baseline_zero`. The
        # distinction matters: `added_in_pr` says "this bench did
        # not exist on dev"; `baseline_zero` says "this bench
        # existed on dev but the captured measurement is anomalous."
        # Conflating them buries diagnostic signal.
        base = _envelope([])  # no baseline entries at all
        pr = _envelope(
            [
                _iai(
                    "shekyl-engine-state",
                    "balance_iai",
                    "balance",
                    "hot_path_bench_balance_compute",
                    "with_setup_0",
                    57_931,
                ),
            ]
        )

        rc, report = _run_compare(base, pr)
        self.assertEqual(rc, 0)
        s = report["summary"]
        self.assertEqual(len(s["added_in_pr"]), 1)
        self.assertEqual(len(s["baseline_zero"]), 0)


    def _relay(self, crate: str, instructions: int) -> dict[str, Any]:
        return _iai(
            crate,
            "relay_admission_verify_iai",
            "relay_admission_verify_group",
            "crypto_bench_relay_admission_verify",
            "modal",
            instructions,
        )

    def test_a_crate_move_is_compared_not_missing(self) -> None:
        # The same bench under another crate is a move: compared under
        # the normal thresholds, neither missing nor added.
        base = _envelope([self._relay("shekyl-ffi", 358_680_540)])
        pr = _envelope([self._relay("shekyl-chain-rules", 358_987_738)])

        rc, report = _run_compare(base, pr)
        self.assertEqual(rc, 0)
        s = report["summary"]
        self.assertEqual(s["missing_in_pr"], [])
        self.assertEqual(s["added_in_pr"], [])
        self.assertEqual(len(s["moved"]), 1)
        self.assertTrue(s["moved"][0]["from"].startswith("shekyl-ffi/"))
        self.assertTrue(s["moved"][0]["to"].startswith("shekyl-chain-rules/"))
        entry = report["entries"][0]
        self.assertEqual(entry["verdict"], "ok")
        self.assertEqual(entry["moved_from"], s["moved"][0]["from"])

    def test_a_move_that_changes_the_workload_still_fails(self) -> None:
        base = _envelope([self._relay("shekyl-ffi", 358_680_540)])
        pr = _envelope([self._relay("shekyl-chain-rules", 200_000_000)])

        rc, report = _run_compare(base, pr)
        self.assertEqual(rc, 1)
        self.assertEqual(report["entries"][0]["verdict"], "fail")

    def test_a_deleted_bench_with_no_successor_is_still_missing(self) -> None:
        base = _envelope([self._relay("shekyl-ffi", 358_680_540)])
        pr = _envelope([])

        rc, report = _run_compare(base, pr)
        self.assertEqual(rc, 1)
        self.assertEqual(len(report["summary"]["missing_in_pr"]), 1)
        self.assertEqual(report["summary"]["moved"], [])

    def test_an_ambiguous_move_is_not_paired(self) -> None:
        # Two candidates for one missing bench: no pairing, so the old
        # id stays missing and both new ids stay added.
        base = _envelope([self._relay("shekyl-ffi", 358_680_540)])
        pr = _envelope(
            [
                self._relay("shekyl-chain-rules", 358_987_738),
                self._relay("shekyl-mempool", 358_987_738),
            ]
        )

        rc, report = _run_compare(base, pr)
        self.assertEqual(rc, 1)
        s = report["summary"]
        self.assertEqual(len(s["missing_in_pr"]), 1)
        self.assertEqual(len(s["added_in_pr"]), 2)
        self.assertEqual(s["moved"], [])



class ScopedCaptureTests(unittest.TestCase):
    """A capture scoped to the rows a change can reach (`captured_rows`)."""

    def _row(self, crate: str, bench: str, instructions: int) -> dict[str, Any]:
        return _iai(crate, bench, f"{bench}_group", "crypto_bench_x", "cell", instructions)

    def _scoped(self, entries: list[dict[str, Any]], rows: Any) -> dict[str, Any]:
        envelope = _envelope(entries)
        envelope["captured_rows"] = rows
        return envelope

    def test_a_row_the_capture_did_not_run_is_out_of_scope_not_missing(self) -> None:
        base = _envelope(
            [self._row("crate-a", "a_iai", 1_000), self._row("crate-b", "b_iai", 2_000)]
        )
        pr = self._scoped([self._row("crate-a", "a_iai", 1_000)], ["crate-a::a_iai"])

        rc, report = _run_compare(base, pr)
        self.assertEqual(rc, 0)
        s = report["summary"]
        self.assertEqual(s["missing_in_pr"], [])
        self.assertEqual(len(s["out_of_scope"]), 1)
        self.assertTrue(s["out_of_scope"][0].startswith("crate-b/b_iai/"))
        self.assertEqual(s["captured_rows"], ["crate-a::a_iai"])
        self.assertEqual(s["gated_total"], 1)

    def test_a_function_missing_from_a_row_the_capture_ran_still_fails(self) -> None:
        # The row was captured and one of its functions is gone: a deleted
        # bench, in scope.
        base = _envelope(
            [
                self._row("crate-a", "a_iai", 1_000),
                _iai("crate-a", "a_iai", "a_iai_group", "crypto_bench_y", "cell", 5_000),
            ]
        )
        pr = self._scoped([self._row("crate-a", "a_iai", 1_000)], ["crate-a::a_iai"])

        rc, report = _run_compare(base, pr)
        self.assertEqual(rc, 1)
        self.assertEqual(len(report["summary"]["missing_in_pr"]), 1)
        self.assertEqual(report["summary"]["out_of_scope"], [])

    def test_a_scoped_capture_still_gates_the_rows_it_ran(self) -> None:
        base = _envelope(
            [self._row("crate-a", "a_iai", 1_000), self._row("crate-b", "b_iai", 2_000)]
        )
        pr = self._scoped([self._row("crate-a", "a_iai", 2_000)], ["crate-a::a_iai"])

        rc, report = _run_compare(base, pr)
        self.assertEqual(rc, 1)
        self.assertEqual(report["summary"]["fail"], 1)

    def test_an_unscoped_capture_reads_every_absent_row_as_missing(self) -> None:
        # No `captured_rows` key is an envelope from before scoping. The
        # token `all` is an envelope from before a full run named its rows.
        # Both still mean every baseline row was attempted. A full run now
        # writes the list, and a row absent from that list is out of scope.
        base = _envelope(
            [self._row("crate-a", "a_iai", 1_000), self._row("crate-b", "b_iai", 2_000)]
        )
        for pr in (
            _envelope([self._row("crate-a", "a_iai", 1_000)]),
            self._scoped([self._row("crate-a", "a_iai", 1_000)], "all"),
        ):
            rc, report = _run_compare(base, pr)
            self.assertEqual(rc, 1)
            self.assertEqual(len(report["summary"]["missing_in_pr"]), 1)
            self.assertEqual(report["summary"]["out_of_scope"], [])

    def test_a_malformed_scope_is_an_input_error(self) -> None:
        base = _envelope([self._row("crate-a", "a_iai", 1_000)])
        pr = self._scoped([self._row("crate-a", "a_iai", 1_000)], "crate-a::a_iai")
        # In process: the subprocess helper reads a report, and an input
        # error writes none.
        sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
        import compare  # noqa: PLC0415

        with self.assertRaises(SystemExit):
            compare.compare(base, pr)


def _import_compare():
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
    import compare  # noqa: PLC0415

    return compare


class DriftLogTest(unittest.TestCase):
    """The log names the row that makes the run red.

    A deleted bench is not an entry. A renderer that walks `entries`
    alone stays green on this test the moment the missing id leaves
    the log.
    """

    def test_format_delta_pct_is_a_signed_percentage(self) -> None:
        compare = _import_compare()
        self.assertEqual(compare.format_delta_pct(0.051), "+5.10%")
        self.assertEqual(compare.format_delta_pct(-0.051), "-5.10%")
        self.assertEqual(compare.format_delta_pct(0), "+0.00%")
        self.assertEqual(compare.format_delta_pct(1 / 3), "+33.33%")

    def test_the_pull_request_comment_uses_that_percentage(self) -> None:
        compare = _import_compare()
        import post_comment  # noqa: PLC0415

        self.assertIs(post_comment.format_delta_pct, compare.format_delta_pct)

    def test_the_log_names_a_missing_row_ahead_of_an_ok_row(self) -> None:
        compare = _import_compare()
        base = _envelope(
            [
                _iai("shekyl-crypto-pq", "t", "g", "crypto_bench_keep", "r", 1000),
                _iai("shekyl-crypto-pq", "t", "g", "crypto_bench_quiet", "r", 1000),
                _iai("shekyl-crypto-pq", "t", "g", "crypto_bench_gone", "r", 1000),
            ]
        )
        pr = _envelope(
            [
                _iai("shekyl-crypto-pq", "t", "g", "crypto_bench_keep", "r", 1200),
                _iai("shekyl-crypto-pq", "t", "g", "crypto_bench_quiet", "r", 1000),
            ]
        )
        report = compare.compare(base, pr)
        log = compare.render_log(report)
        gone = report["summary"]["missing_in_pr"][0]
        by_verdict = {entry["verdict"]: entry["full_id"] for entry in report["entries"]}
        self.assertLess(log.index(gone), log.index(by_verdict["fail"]))
        self.assertLess(log.index(by_verdict["fail"]), log.index(by_verdict["ok"]))
        self.assertIn("+20.00%", log)
        annotation = compare.alarm_annotation(report, "dev baseline", "the earlier capture")
        self.assertIsNotNone(annotation)
        assert annotation is not None
        self.assertIn(gone, annotation)
        self.assertIn(by_verdict["fail"], annotation)
        self.assertNotIn(by_verdict["ok"], annotation)
        self.assertIn("dev baseline", annotation)
        self.assertIn("the earlier capture", annotation)

    def test_a_warn_names_no_error(self) -> None:
        compare = _import_compare()
        base = _envelope(
            [_iai("shekyl-crypto-pq", "t", "g", "crypto_bench_keep", "r", 1000)]
        )
        pr = _envelope(
            [_iai("shekyl-crypto-pq", "t", "g", "crypto_bench_keep", "r", 1060)]
        )
        report = compare.compare(base, pr)
        self.assertEqual(report["entries"][0]["verdict"], "warn")
        self.assertIsNone(
            compare.alarm_annotation(report, "dev baseline", "the earlier capture")
        )

    def test_a_fail_that_names_nothing_is_an_error(self) -> None:
        compare = _import_compare()
        report = {
            "summary": {
                "has_fail": True,
                "missing_in_pr": [],
                "added_in_pr": [],
                "baseline_zero": [],
            },
            "entries": [],
        }
        with self.assertRaises(SystemExit):
            compare.alarm_annotation(report, "dev baseline", "the earlier capture")


class DriftReportScriptTest(unittest.TestCase):
    def _run(self, baseline: dict[str, Any], pr: dict[str, Any]) -> subprocess.CompletedProcess[str]:
        script = pathlib.Path(__file__).resolve().parent / "drift_report.sh"
        self.assertTrue(os.access(script, os.X_OK), f"{script} is not executable")
        with tempfile.TemporaryDirectory() as d:
            directory = pathlib.Path(d)
            earlier = directory / "earlier.json"
            later = directory / "later.json"
            earlier.write_text(json.dumps(baseline), encoding="utf-8")
            later.write_text(json.dumps(pr), encoding="utf-8")
            return subprocess.run(
                [str(script), "dev baseline", str(earlier), str(later), "the earlier capture"],
                capture_output=True,
                text=True,
                timeout=30,
            )

    def test_a_removed_row_is_named_and_red(self) -> None:
        base = _envelope(
            [
                _iai("shekyl-crypto-pq", "t", "g", "crypto_bench_keep", "r", 1000),
                _iai("shekyl-crypto-pq", "t", "g", "crypto_bench_gone", "r", 1000),
            ]
        )
        pr = _envelope(
            [_iai("shekyl-crypto-pq", "t", "g", "crypto_bench_keep", "r", 1000)]
        )
        proc = self._run(base, pr)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("crypto_bench_gone", proc.stdout)
        self.assertIn("::error::dev baseline:", proc.stdout)
        self.assertIn("missing ", proc.stdout)
        self.assertIn("the earlier capture", proc.stdout)

    def test_an_added_row_is_clean(self) -> None:
        base = _envelope(
            [_iai("shekyl-crypto-pq", "t", "g", "crypto_bench_keep", "r", 1000)]
        )
        pr = _envelope(
            [
                _iai("shekyl-crypto-pq", "t", "g", "crypto_bench_keep", "r", 1000),
                _iai("shekyl-crypto-pq", "t", "g", "crypto_bench_new", "r", 1000),
            ]
        )
        proc = self._run(base, pr)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertNotIn("::error::", proc.stdout)
        self.assertIn("crypto_bench_new", proc.stdout)

    def test_a_missing_envelope_is_an_input_error(self) -> None:
        script = pathlib.Path(__file__).resolve().parent / "drift_report.sh"
        proc = subprocess.run(
            [str(script), "dev baseline", "/tmp/does-not-exist-drift.json", "/tmp/neither-does-this.json", "earlier"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("::error::", proc.stdout)


class OriginBranchTest(unittest.TestCase):
    """Exit 2 from ls-remote is absence. Any other failure is not."""

    def _script(self) -> pathlib.Path:
        script = pathlib.Path(__file__).resolve().parent / "origin_branch.sh"
        self.assertTrue(os.access(script, os.X_OK), f"{script} is not executable")
        return script

    def test_no_branch_is_absent_and_a_branch_is_present(self) -> None:
        script = self._script()
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            bare = root / "origin.git"
            work = root / "work"
            subprocess.run(["git", "init", "-q", "--bare", str(bare)], check=True)
            subprocess.run(["git", "init", "-q", "-b", "main", str(work)], check=True)
            subprocess.run(
                ["git", "-C", str(work), "config", "user.email", "test@example.com"],
                check=True,
            )
            subprocess.run(
                ["git", "-C", str(work), "config", "user.name", "origin-branch test"],
                check=True,
            )
            subprocess.run(
                ["git", "-C", str(work), "remote", "add", "origin", str(bare)],
                check=True,
            )
            absent = subprocess.run(
                [str(script), str(work), "bench-baseline"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(absent.returncode, 0, absent.stderr)
            self.assertEqual(absent.stdout, "absent\n")

            subprocess.run(
                ["git", "-C", str(work), "commit", "--allow-empty", "-m", "seed"],
                check=True,
                capture_output=True,
                text=True,
            )
            subprocess.run(
                ["git", "-C", str(work), "push", "origin", "HEAD:bench-baseline"],
                check=True,
                capture_output=True,
                text=True,
            )
            present = subprocess.run(
                [str(script), str(work), "bench-baseline"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(present.returncode, 0, present.stderr)
            self.assertEqual(present.stdout, "present\n")

    def test_a_failed_lookup_is_not_absent(self) -> None:
        script = self._script()
        with tempfile.TemporaryDirectory() as d:
            work = pathlib.Path(d) / "work"
            subprocess.run(["git", "init", "-q", "-b", "main", str(work)], check=True)
            proc = subprocess.run(
                [str(script), str(work), "bench-baseline"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertNotIn("absent", proc.stdout)
            self.assertIn("::error::", proc.stderr)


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

    def test_a_declaration_for_a_row_at_zero_did_not_move(self) -> None:
        rc, report, _ = _run_declared(
            _envelope([_iai(*HOT, 0)]),
            _envelope([_iai(*HOT, 0)]),
            _declarations(_move(HOT_ID, 1_000, 2_000)),
        )
        self.assertEqual(rc, 1)
        self.assertIn("did not move", _entry(report, HOT_ID)["refused"])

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
        self.assertEqual([d["full_id"] for d in report["summary"]["declared_unmeasured"]], [HOT_ID])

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
        (move,) = doc["declarations"]
        self.assertEqual((move["from"], move["to"], move["reason"]), (100, 150, "second"))
        self.assertEqual(len(move["commits"]), 2)

    def test_a_commit_the_earlier_capture_holds_is_consumed(self) -> None:
        held = self._merge_branch("first", f"one\n\nBench-Move: {HOT_ID} 100 -> 120 (first)")
        head = _commit(self.repo, "later, no trailer")
        _, doc, _ = _read(self.repo, held, head)
        self.assertEqual(doc["declarations"], [])

    def test_a_base_that_is_not_an_ancestor_is_an_input_error(self) -> None:
        other = self._merge_branch("x", "x")
        _git(self.repo, "checkout", "-q", "--orphan", "elsewhere")
        stray = _commit(self.repo, "unrelated")
        rc, _, out = _read(self.repo, stray, other)
        self.assertEqual(rc, 2)
        self.assertIn("is not an ancestor", out)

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
            for name in ("compare.py", "declared_changes.py", "drift_report.sh", "nightly_drift.sh"):
                shutil.copy2(here / name, bench / name)
            (repo / "docs").mkdir()
            (repo / "docs" / "PERFORMANCE_BASELINE.md").write_text(FROZEN_DOC, encoding="utf-8")
            last_night = _commit(repo, "last night")
            full = ("shekyl-chain-ingest", "block_path_full_iai", "g", "crypto_bench_block_connect_full", "r")
            tonight = _commit(
                repo,
                "ingest: the full block's cost\n\n"
                f"Bench-Move: {'/'.join(full)} 1,000,000 -> 1,300,000 (ruling 2026-12-27)",
            )
            earlier = _envelope([_iai(*full, 1_000_000)])
            earlier["captured_on"]["git_rev"] = last_night
            later = _envelope([_iai(*full, 1_300_000)])
            later["captured_on"]["git_rev"] = tonight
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
