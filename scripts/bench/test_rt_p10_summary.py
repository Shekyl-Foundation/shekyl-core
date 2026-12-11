#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
#
# Tests for scripts/bench/rt_p10_summary.py. The control is a complete run
# whose lines all pass and whose figures the test computes itself; each gate
# is shown voiding a run that breaks it, and each line failing on a run that
# breaks it. The dry run's shape has its own control and failures.

import contextlib
import io
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rt_p10_summary as s  # noqa: E402

NS = s.NS_PER_S
MS = 1_000_000
# Each step starts this far after the last, on the epoch.
STEP_GAP_S = 100
EXCHANGE_MS = 5
HANDSHAKE_P99_NS = 2_200_000
ROUND_TRIP_NS = 400_000
# The fixture's knee for both arms: 20/s serves 15/s.
KNEE = 20
REG = s.REGISTERED
# The floor sampler's CPU ticks rise by one a second at 100 ticks a second.
DAEMON_PERMILLE = 10
TUNNEL_PERMILLE = (120, 130)


class Fixture:
    def __init__(self, root, shape=REG, dirs=("S", "L", "S2", "L2", "churn", "burst",
                                               "strangers")):
        self.root = root
        self.shape = shape
        self.clock = 1_000_000 * NS
        self.floor_seconds = set()
        self.two_tunnel_seconds = set()
        self.unread = set()
        self.throttled = set()
        self.alarm_unread = set()
        self.tunnel_missing = set()
        self.busy = 300
        self.opens = {0: [], 1: []}
        # The last churn burst's last answer, on the epoch.
        self.churn_end = None
        for name in dirs:
            os.makedirs(os.path.join(root, name), exist_ok=True)
        # The first fill: four sessions on tunnel 0, two on tunnel 1.
        for i in range(4):
            self.opens[0].append(self.clock + i * MS)
        for i in range(2):
            self.opens[1].append(self.clock + i * MS)

    def next_start(self):
        self.clock += STEP_GAP_S * NS
        return self.clock

    def load(self, directory, rate, tunnels=1, served=None):
        start = self.next_start()
        served = rate if served is None else served
        warmup, read = self.shape.warmup_s, self.shape.read_s
        rows = []
        seq = 0
        for second in range(warmup + read):
            for i in range(rate):
                phase = "warmup" if second < warmup else "read"
                call = second * NS + i * (NS // rate)
                ok = phase == "warmup" or i < served
                last = call + EXCHANGE_MS * MS if ok else (warmup + read + 40) * NS
                outcome = "ok"
                rows.append((seq, phase, seq % tunnels, call, call, last, outcome))
                seq += 1
        self.write_requests(os.path.join(self.root, directory, f"{rate}.tsv"), start, rows)
        self.cover(start, warmup + read)
        if tunnels == 2:
            self.two_tunnel_seconds.update(start // NS + i for i in range(warmup + read + 1))

    def write_requests(self, path, start, rows):
        with open(path, "w", encoding="utf-8") as f:
            f.write(f"# start\t{start}\n# header\n")
            for seq, phase, tunnel, sched, call, last, outcome in rows:
                f.write(f"{seq}\t{phase}\t{tunnel}\t{sched}\t{call}\t{call + 1}\t{call + 2}\t"
                        f"{last - 1}\t{last}\t{outcome}\t\n")

    def burst(self, pool, n, k, outcome="ok"):
        start = self.next_start()
        rows = [(i, "burst", 0, 0, 0, EXCHANGE_MS * MS, outcome if i == 0 else "ok")
                for i in range(n)]
        self.write_requests(os.path.join(self.root, "burst", f"{pool}_{n}_{k}.tsv"),
                            start, rows)

    def churn(self, gap, k, opened=0, late_ms=0):
        """One cycle, `gap` seconds and `late_ms` after the last burst's last
        answer (the series' first cycle starts on its own)."""
        start = (self.next_start() if self.churn_end is None
                 else self.churn_end + gap * NS + late_ms * MS)
        rows = [(i, "read", 0, i * NS, i * NS, i * NS + EXCHANGE_MS * MS, "ok")
                for i in range(s.CHURN_BURST_S)]
        self.write_requests(os.path.join(self.root, "churn", f"gap{gap}_{k}.tsv"), start, rows)
        for i in range(opened):
            self.opens[0].append(start + i * MS)
        self.churn_end = start + (s.CHURN_BURST_S - 1) * NS + EXCHANGE_MS * MS
        self.clock = max(self.clock, self.churn_end)

    def strangers(self, cap, n, seconds=60):
        start = self.next_start()
        with open(os.path.join(self.root, "strangers", f"{cap}_{n}.tsv"), "w",
                  encoding="utf-8") as f:
            f.write(f"# start\t{start}\n# header\n")
            for second in range(seconds):
                f.write(f"{second}\t{n}\t{second}\t0\tok\t{EXCHANGE_MS * MS}\t\n")
        self.cover(start, seconds)

    def cover(self, start, length):
        for second in range(length + 1):
            self.floor_seconds.add(start // NS + second)

    def finish(self):
        if not self.shape.dry:
            with open(os.path.join(self.root, "handshake_p99_ns"), "w") as f:
                f.write(f"{HANDSHAKE_P99_NS}\n")
        with open(os.path.join(self.root, "clk_tck"), "w") as f:
            f.write("100\n")
        with open(os.path.join(self.root, "floor.tsv"), "w") as f:
            for i, second in enumerate(sorted(self.floor_seconds)):
                fds = "unread" if second in self.unread else "40"
                throttled = ("unread" if second in self.alarm_unread
                             else "0x1" if second in self.throttled else "0x0")
                f.write(f"{second * NS}\t{i}\t50000\t{fds}\t{throttled}\n")
        with open(os.path.join(self.root, "client.tsv"), "w") as f:
            for second in sorted(self.floor_seconds):
                t0 = "-" if (second, 0) in self.tunnel_missing else TUNNEL_PERMILLE[0]
                t1 = ("-" if second not in self.two_tunnel_seconds
                      or (second, 1) in self.tunnel_missing else TUNNEL_PERMILLE[1])
                f.write(f"{second * NS}\t{self.busy}\t{t0}\t{t1}\n")
        for tunnel, opens in self.opens.items():
            if self.shape.dry and tunnel == 1:
                continue
            with open(os.path.join(self.root, f"forward_{tunnel}.tsv"), "w") as f:
                f.write("# event\tconnection\tepoch_ns\tupstream_connect_ns\n")
                for i, at in enumerate(opens):
                    f.write(f"open\t{i}\t{at}\t{ROUND_TRIP_NS}\n")


def dry(root, burst_outcome="ok"):
    """The dry run's control: arm S at 1 and 2/s, one idle burst of 5, the
    strangers at N = 25 under the default cap."""
    fx = Fixture(root, shape=s.DRY, dirs=("S", "burst", "strangers"))
    for rate in s.DRY_RATES:
        fx.load("S", rate)
    fx.burst("idle", s.DRY_BURST, 1, burst_outcome)
    fx.strangers("default", s.DRY_STRANGERS, seconds=s.DRY.read_s)
    return fx


def complete(root, knee_served=15, two_key_served=None, churn_opens=None,
             burst_outcome="ok", churn_late_ms=None):
    """The control: both arms stepped to two past the knee, the half-knee
    step, the two-key arm at the knee and below, the churn series, the
    bursts, and the strangers."""
    fx = Fixture(root)
    for arm in s.ARMS:
        for rate in (1, 2, 5, 10, KNEE, 50, 100):
            served = knee_served if rate == KNEE else (rate * 0.8 if rate > KNEE else None)
            fx.load(arm, rate, served=None if served is None else int(served))
        fx.load(arm, KNEE // 2)
        fx.load(f"{arm}2", KNEE // 2, tunnels=2)
        fx.load(f"{arm}2", KNEE, tunnels=2,
                served=knee_served if two_key_served is None else two_key_served)
    for gap in (10, 20, 29, 31, 45, 60):
        for k in (1, 2, 3):
            opened = (churn_opens or {}).get(gap, 2 if gap > 30 else 0)
            fx.churn(gap, k, opened, (churn_late_ms or {}).get(gap, 0))
    for pool in ("idle", "warm"):
        for n in (5, 8, 16):
            for k in (1, 2, 3):
                fx.burst(pool, n, k, burst_outcome if (pool, n, k) == ("warm", 8, 2) else "ok")
    for cap, n in (("raised", 25), ("raised", 200), ("default", 25)):
        fx.strangers(cap, n)
    return fx


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def judged(self):
        run = s.load(self.root)
        return s.judge(run)

    def verdicts(self):
        void, lines, _ = self.judged()
        self.assertEqual(void, [])
        return {(n, arm): verdict for n, arm, verdict, _ in lines}


class Control(Base):
    def test_every_line_passes(self):
        complete(self.root).finish()
        verdicts = self.verdicts()
        self.assertEqual(set(verdicts.values()), {"PASS"}, verdicts)
        self.assertEqual(len(verdicts), 11)

    def test_the_knee_and_one_session_open(self):
        complete(self.root).finish()
        _, _, figures = self.judged()
        self.assertEqual(figures["knees"], {"S": KNEE, "L": KNEE})
        self.assertEqual(figures["open_ns"], HANDSHAKE_P99_NS + 2 * ROUND_TRIP_NS)

    def test_the_daemon_and_tunnel_cpu_per_step(self):
        complete(self.root).finish()
        run = s.load(self.root)
        self.assertEqual(s.daemon_permille(run, run.arms["S"][10]), DAEMON_PERMILLE)
        self.assertEqual(s.tunnel_permille(run, run.arms["S"][10]), [TUNNEL_PERMILLE[0]])
        self.assertEqual(s.tunnel_permille(run, run.two_key["S"][KNEE]), list(TUNNEL_PERMILLE))

    def test_a_churn_cycle_is_judged_by_the_idle_it_ran(self):
        complete(self.root).finish()
        run = s.load(self.root)
        idles = s.churn_idle(run)
        self.assertEqual([g for g, _, _ in run.churn][:4], [10, 10, 10, 20])
        self.assertEqual(idles[0], 10 * NS)
        self.assertEqual(idles[1:4], [10 * NS, 10 * NS, 20 * NS])

    def test_the_summary_says_no_void(self):
        complete(self.root).finish()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(s.main(["x", self.root]), 0)
        self.assertIn("## Pass lines", out.getvalue())
        self.assertNotIn("VOID", out.getvalue())


class Gates(Base):
    def void_of(self, fx):
        fx.finish()
        void, lines, _ = self.judged()
        self.assertEqual(lines, [])
        return void

    def first_read_second(self):
        run = s.load(self.root)
        step = run.arms["S"][10]
        return step.window()[0] // NS

    def test_an_unread_descriptor_count_voids_the_step(self):
        fx = complete(self.root)
        fx.finish()
        fx.unread.add(self.first_read_second())
        self.assertTrue(any("unread" in why for why in self.void_of(fx)))

    def test_the_under_voltage_alarm_voids_the_step(self):
        fx = complete(self.root)
        fx.finish()
        fx.throttled.add(self.first_read_second())
        self.assertTrue(any("under-voltage" in why for why in self.void_of(fx)))

    def test_an_unread_under_voltage_alarm_voids_the_step(self):
        fx = complete(self.root)
        fx.finish()
        fx.alarm_unread.add(self.first_read_second())
        self.assertTrue(any("alarm was unread" in why for why in self.void_of(fx)))

    def test_a_failure_at_one_per_second_voids_the_step(self):
        fx = complete(self.root)
        path = os.path.join(self.root, "S", "1.tsv")
        with open(path, encoding="utf-8") as f:
            text = f.read().replace("\tok\t\n", "\ttimeout\t\n", 1 + REG.warmup_s)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        self.assertTrue(any("1/s" in why for why in self.void_of(fx)))

    def test_a_missing_tunnel_cpu_second_voids_the_step(self):
        fx = complete(self.root)
        fx.finish()
        run = s.load(self.root)
        second = run.two_key["S"][KNEE].window()[0] // NS
        fx.tunnel_missing.add((second, 1))
        self.assertTrue(any("tunnel 1's CPU" in why for why in self.void_of(fx)))

    def test_the_driver_out_of_descriptors_voids_the_run(self):
        fx = complete(self.root)
        path = os.path.join(self.root, "burst", "warm_16_3.tsv")
        with open(path, encoding="utf-8") as f:
            text = f.read().replace("\tok\t\n",
                                    "\tconnect_failed\tToo many open files (os error 24)\n", 1)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        self.assertTrue(any("descriptors" in why for why in self.void_of(fx)))

    def test_a_tunnel_that_bypassed_its_forwarder_voids_the_step(self):
        fx = complete(self.root)
        fx.opens[1] = []
        self.assertTrue(any("forwarder" in why for why in self.void_of(fx)))

    def test_a_void_run_exits_three_and_reads_no_line(self):
        fx = complete(self.root)
        fx.opens[1] = []
        fx.finish()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(s.main(["x", self.root]), 3)
        self.assertIn("## VOID", out.getvalue())
        self.assertNotIn("## Pass lines", out.getvalue())


class Lines(Base):
    def test_line_1_fails_when_two_keys_serve_more_than_ten_percent_more(self):
        complete(self.root, two_key_served=17).finish()
        self.assertEqual(self.verdicts()[(1, "S")], "FAIL")

    def test_line_1_is_not_counted_on_a_saturated_client(self):
        fx = complete(self.root, two_key_served=17)
        fx.busy = s.SATURATION_PERMILLE
        fx.finish()
        self.assertEqual(self.verdicts()[(1, "S")], "NOT COUNTED")

    def test_line_3_fails_when_a_short_gap_reopens(self):
        complete(self.root, churn_opens={29: 1}).finish()
        self.assertEqual(self.verdicts()[(3, "churn")], "FAIL")

    def test_line_3_lets_a_short_gap_that_ran_long_reopen(self):
        # A 29 s gap that ran 1.5 s late idled past EXTRA_SESSION_IDLE.
        complete(self.root, churn_opens={29: 1}, churn_late_ms={29: 1_500}).finish()
        self.assertEqual(self.verdicts()[(3, "churn")], "PASS")

    def test_line_3_fails_when_a_long_gap_costs_over_one_percent(self):
        # 2.2 ms per open over a 90 s cycle: 1% is about 409 opens.
        complete(self.root, churn_opens={60: 500}).finish()
        self.assertEqual(self.verdicts()[(3, "churn")], "FAIL")

    def test_line_4_fails_on_one_session_cap_anywhere(self):
        complete(self.root, burst_outcome="session_cap").finish()
        self.assertEqual(self.verdicts()[(4, "any")], "FAIL")

    def test_line_5_fails_on_one_reset_in_a_burst(self):
        complete(self.root, burst_outcome="reset").finish()
        self.assertEqual(self.verdicts()[(5, "bursts")], "FAIL")


class Dry(Base):
    def summary(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = s.main(["x", "--dry", self.root])
        return code, out.getvalue()

    def test_the_dry_run_reads_its_gates_and_line_5(self):
        dry(self.root).finish()
        code, text = self.summary()
        self.assertEqual(code, 0)
        self.assertIn("## Dry run", text)
        self.assertIn("| 5 | bursts | PASS |", text)
        self.assertNotIn("## Pass lines", text)

    def test_a_reset_in_the_dry_burst_fails_line_5(self):
        dry(self.root, burst_outcome="reset").finish()
        _, text = self.summary()
        self.assertIn("| 5 | bursts | FAIL |", text)

    def test_a_dry_run_with_an_unread_second_is_void(self):
        fx = dry(self.root)
        fx.finish()
        run = s.load(self.root, s.DRY)
        fx.unread.add(run.arms["S"][2].window()[0] // NS)
        fx.finish()
        code, text = self.summary()
        self.assertEqual(code, 3)
        self.assertIn("## VOID", text)

    def test_the_dry_run_refuses_another_shape(self):
        fx = dry(self.root)
        fx.load("S", 5)
        fx.finish()
        with self.assertRaises(SystemExit):
            s.load(self.root, s.DRY)


class Shape(Base):
    def test_an_unregistered_outcome_is_refused(self):
        complete(self.root).finish()
        path = os.path.join(self.root, "S", "2.tsv")
        with open(path, encoding="utf-8") as f:
            text = f.read().replace("\tok\t\n", "\tfine\t\n", 1)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        with self.assertRaises(SystemExit):
            s.load(self.root)

    def test_an_unregistered_file_name_is_refused(self):
        complete(self.root).finish()
        open(os.path.join(self.root, "S", "notes.txt"), "w").close()
        with self.assertRaises(SystemExit):
            s.load(self.root)

    def test_a_failed_upstream_connect_is_refused(self):
        complete(self.root).finish()
        with open(os.path.join(self.root, "forward_0.tsv"), "a") as f:
            f.write(f"failed\t99\t{NS}\t{ROUND_TRIP_NS}\n")
        with self.assertRaises(SystemExit):
            s.load(self.root)


if __name__ == "__main__":
    unittest.main()
