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
# A correct pool closes an extra this long after its last byte: past
# EXTRA_SESSION_IDLE, within the sweep.
EXTRA_CLOSE_MS = 30_500
# The fixture's knee for both arms: 20/s serves 15/s.
KNEE = 20
REG = s.REGISTERED
# The floor sampler's CPU ticks rise by one a second at 100 ticks a second.
DAEMON_PERMILLE = 10
# The daemon's memory, and its memory while strangers are held.
RSS_KB = 50_000
STRANGER_RSS_KB = 60_000
# The stranger step's ramp, registered and dry.
RAMP_S = 10
DRY_RAMP_S = 5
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
        self.stranger_seconds = set()
        self.busy = 300
        # Each tunnel's sessions as its forwarder saw them: connection i
        # opened at opens[t][i]; closes[t][i] = (closing, last byte before);
        # silences[t] = (connection, from, to) for each `idle` row.
        self.opens = {0: [], 1: []}
        self.closes = {0: {}, 1: {}}
        self.silences = {0: [], 1: []}
        # Tunnel 0's open sessions beside the kept one (connection 0), which a
        # gap longer than an extra's own idle closes.
        self.extras = []
        # The last churn burst's last answer, on the epoch.
        self.churn_end = None
        self.settled = False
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
        """A step at `rate`; the read window's first `served` requests a
        second end in it, the rest after it. Returns its start."""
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
        return start

    def write_requests(self, path, start, rows):
        """Each row's `last` is its last byte, or `None` for no answer."""
        with open(path, "w", encoding="utf-8") as f:
            f.write(f"# start\t{start}\n# header\n")
            for seq, phase, tunnel, sched, call, last, outcome in rows:
                first, last = ("-", "-") if last is None else (last - 1, last)
                f.write(f"{seq}\t{phase}\t{tunnel}\t{sched}\t{call}\t{call + 1}\t{call + 2}\t"
                        f"{first}\t{last}\t{outcome}\t\n")

    def idle_close(self, conn, since, after_ms=EXTRA_CLOSE_MS):
        """Close tunnel 0's `conn`, idle from `since`, `after_ms` later."""
        self.closes[0][conn] = (since + after_ms * MS, since)

    def open_extra(self, at):
        self.opens[0].append(at)
        return len(self.opens[0]) - 1

    def settle(self, start):
        """Before the first burst after the churn series: the last cycle's
        extras close, and the kept session idles until `start`."""
        if self.churn_end is None or self.settled:
            return
        for conn in self.extras:
            self.idle_close(conn, self.churn_end)
        self.extras = []
        self.silences[0].append((0, self.churn_end, start))
        # The samplers run on to the first burst, where the series' window ends.
        self.cover_span(self.churn_end, start)
        self.settled = True

    def burst(self, pool, n, k, outcome="ok"):
        start = self.next_start()
        self.settle(start)
        self.cover_span(start, start + EXCHANGE_MS * MS)
        rows = [(i, "burst", 0, 0, 0, EXCHANGE_MS * MS, outcome if i == 0 else "ok")
                for i in range(n)]
        self.write_requests(os.path.join(self.root, "burst", f"{pool}_{n}_{k}.tsv"),
                            start, rows)

    def churn(self, gap, k, rate, opened=0, late_ms=0, extras_close=True):
        """One cycle, `gap` seconds and `late_ms` after the last burst's last
        answer (the series' first cycle starts on its own). The pool is a
        correct one: a gap longer than an extra's own idle at its close
        closes every extra, and the kept session's silence through a gap of
        EXTRA_SESSION_IDLE or more is an `idle` row."""
        if self.churn_end is None:
            start = self.next_start()
            # The sessions before the series beside the kept one close
            # before its window.
            for conn in range(1, len(self.opens[0])):
                self.idle_close(conn, start - (gap + 32) * NS)
            self.cover_span(start - gap * NS, start)
        else:
            start = self.churn_end + gap * NS + late_ms * MS
            if extras_close and start - self.churn_end > EXTRA_CLOSE_MS * MS:
                for conn in self.extras:
                    self.idle_close(conn, self.churn_end)
                self.extras = []
            if start - self.churn_end >= s.EXTRA_SESSION_IDLE_S * NS:
                self.silences[0].append((0, self.churn_end, start))
        calls = [i * (NS // rate) for i in range(rate * s.CHURN_BURST_S)]
        rows = [(i, "read", 0, call, call, call + EXCHANGE_MS * MS, "ok")
                for i, call in enumerate(calls)]
        self.write_requests(os.path.join(self.root, "churn", f"gap{gap}_{k}.tsv"), start, rows)
        self.extras += [self.open_extra(start + i * MS) for i in range(opened)]
        if self.churn_end is not None:
            self.cover_span(self.churn_end, start)
        self.churn_end = start + calls[-1] + EXCHANGE_MS * MS
        self.cover_span(start, self.churn_end)
        self.clock = max(self.clock, self.churn_end)
        return start

    def strangers(self, cap, n, seconds=60, ramp_s=RAMP_S):
        start = self.next_start()
        ramp = start - ramp_s * NS
        self.settle(start)
        with open(os.path.join(self.root, "strangers", f"{cap}_{n}.tsv"), "w",
                  encoding="utf-8") as f:
            f.write(f"# ramp\t{ramp}\n# start\t{start}\n# header\n")
            for second in range(seconds):
                f.write(f"{second}\t{n}\t{second}\t0\tok\t{EXCHANGE_MS * MS}\t\n")
        # The floor sampler runs between steps too: the second before the
        # ramp is read, without the strangers' memory.
        self.cover_span(ramp - NS, start + seconds * NS)
        self.stranger_seconds.update(range(ramp // NS, start // NS + seconds + 1))

    def cover(self, start, length):
        for second in range(length + 1):
            self.floor_seconds.add(start // NS + second)

    def cover_span(self, first, last):
        self.floor_seconds.update(range(first // NS, last // NS + 1))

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
                rss = STRANGER_RSS_KB if second in self.stranger_seconds else RSS_KB
                f.write(f"{second * NS}\t{i}\t{rss}\t{fds}\t{throttled}\n")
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
                f.write("# event\tconnection\tepoch_ns\tupstream_connect_ns\tfrom_ns\n")
                for i, at in enumerate(opens):
                    f.write(f"open\t{i}\t{at}\t{ROUND_TRIP_NS}\t\n")
                for conn, since, to in self.silences[tunnel]:
                    f.write(f"idle\t{conn}\t{to}\t\t{since}\n")
                for conn, (closing, since) in self.closes[tunnel].items():
                    f.write(f"close\t{conn}\t{closing}\t\t{since}\n")


def dry(root, burst_outcome="ok", extra_after_ms=EXTRA_CLOSE_MS):
    """The dry run's control: arm S at 1 and 2/s, one idle burst of 5, its
    three extras closing `extra_after_ms` after their last byte, and the
    strangers at N = 25 under the default cap."""
    fx = Fixture(root, shape=s.DRY, dirs=("S", "burst", "strangers"))
    for rate in s.DRY_RATES:
        fx.load("S", rate)
    fx.burst("idle", s.DRY_BURST, 1, burst_outcome)
    burst_end = fx.clock + EXCHANGE_MS * MS
    for conn in (1, 2, 3):
        fx.idle_close(conn, burst_end, extra_after_ms)
    # The wait in which the extras close, sampled up to the strangers.
    fx.cover_span(burst_end, fx.clock + STEP_GAP_S * NS)
    fx.strangers("default", s.DRY_STRANGERS, seconds=s.DRY.read_s, ramp_s=DRY_RAMP_S)
    return fx


def complete(root, knee_served=None, two_key_served=None, churn_opens=None,
             burst_outcome="ok", churn_late_ms=None, cycle=None, knee=KNEE):
    """The control: both arms stepped to two past the knee, the half-knee
    step, the two-key arm at the knee and below, the churn series at the
    half-knee rate, the bursts, and the strangers. `cycle` maps (gap, k) to
    a function called with the fixture before that cycle, given the cycle's
    start. The knee step serves `knee_served` a second, by default 3/4 of
    its rate. With `knee=None` every step serves its rate, and the series
    reads NO_KNEE as its knee."""
    fx = Fixture(root)
    at = s.read_knee(knee)
    if knee is None:
        rates = s.RATES
    else:
        knee_served = knee * 3 // 4 if knee_served is None else knee_served
        rates = s.RATES[:s.RATES.index(knee) + s.PAST_KNEE + 1]
    below = s.RATES[s.RATES.index(at) - 1]
    fx.starts = {}
    for arm in s.ARMS:
        for rate in rates:
            served = (None if knee is None or rate < knee
                      else knee_served if rate == knee else int(rate * 0.8))
            fx.starts[(arm, rate)] = fx.load(arm, rate, served=served)
        fx.starts[(arm, at // 2)] = fx.load(arm, at // 2)
        fx.starts[(f"{arm}2", below)] = fx.load(f"{arm}2", below, tunnels=2)
        fx.starts[(f"{arm}2", at)] = fx.load(
            f"{arm}2", at, tunnels=2,
            served=knee_served if two_key_served is None else two_key_served)
    for gap in s.CHURN_GAPS:
        for k in s.CYCLES:
            opened = (churn_opens or {}).get(gap, 2 if gap > 30 else 0)
            late = (churn_late_ms or {}).get(gap, 0)
            if (gap, k) in (cycle or {}):
                cycle[(gap, k)](fx, fx.churn_end + gap * NS + late * MS)
            fx.churn(gap, k, at // 2, opened, late)
    for pool in s.BURST_POOLS:
        for n in s.BURST_SIZES:
            for k in s.CYCLES:
                fx.burst(pool, n, k, burst_outcome if (pool, n, k) == ("warm", 8, 2) else "ok")
    for cap, n in s.STRANGER_CELLS:
        fx.strangers(cap, n)
    return fx


def delay_read_connect(path, behind_ms):
    """The first `read` row of `path` calls `connect` `behind_ms` after it
    was scheduled. The columns are [`rt_p10_summary.REQUEST_COLUMNS`]."""
    scheduled = s.REQUEST_COLUMNS.index("scheduled_ns")
    connect = s.REQUEST_COLUMNS.index("connect_call_ns")
    with open(path, encoding="utf-8") as f:
        lines = f.read().splitlines()
    for index, line in enumerate(lines):
        cells = line.split("\t")
        if line.startswith("#") or cells[s.REQUEST_COLUMNS.index("phase")] != "read":
            continue
        cells[connect] = str(int(cells[scheduled]) + behind_ms * MS)
        lines[index] = "\t".join(cells)
        break
    else:
        raise AssertionError(f"{path}: no read row")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def time_out(path, phase, count=None):
    """The first `count` of `phase`'s requests in the step file at `path`
    (all of them by default) time out, with no byte of an answer."""
    with open(path, encoding="utf-8") as f:
        lines = f.read().splitlines()
    left = count
    with open(path, "w", encoding="utf-8") as f:
        for line in lines:
            cells = line.split("\t")
            if not line.startswith("#") and cells[1] == phase and left != 0:
                cells[7:10] = ["-", "-", "timeout"]
                left = None if left is None else left - 1
            f.write("\t".join(cells) + "\n")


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
        self.assertEqual(len(verdicts), 13)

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

    def test_the_strangers_table_reads_the_memory_before_each_n(self):
        """The memory before is the second before the first stranger dials,
        not the second before the step's `# start`, which follows the ramp.
        Red edit: in `stranger_rows`, read the second before `start`."""
        complete(self.root).finish()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            s.main(["x", self.root])
        self.assertIn(f"| raised | 200 | 200 | 200 | {RSS_KB} | {STRANGER_RSS_KB} |",
                      out.getvalue())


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

    def test_a_driver_behind_its_schedule_voids_the_step(self):
        """One request of a read window called `connect` 21 ms after its
        scheduled time; 20 ms is not late. Red edit: compare with `>=` in
        `driver_behind_schedule`."""
        for behind_ms, void in ((20, False), (21, True)):
            with self.subTest(behind_ms=behind_ms):
                fx = complete(self.root)
                delay_read_connect(os.path.join(self.root, "S", "50.tsv"), behind_ms)
                fx.finish()
                found, _, _ = self.judged()
                self.assertEqual(any("behind their schedule" in why for why in found), void)

    def test_a_step_above_the_stand_in_knee_is_not_that_gate(self):
        """A step above `NO_KNEE` is past every steady reading. Red edit:
        drop the rate check in `driver_behind_schedule`."""
        late = s.Request("read", 0, 0, s.LATE_NS + 1, s.LATE_NS, "ok", "")
        above = s.Step("above", s.NO_KNEE + 1, 0, [late], 1, s.REGISTERED)
        self.assertIsNone(s.driver_behind_schedule(above))
        at = s.Step("at the stand-in knee", s.NO_KNEE, 0, [late], 1, s.REGISTERED)
        reason = s.driver_behind_schedule(at)
        self.assertIsNotNone(reason)
        self.assertIn("behind their schedule", reason)

    def test_the_drivers_knee_check_counts_the_offered_step(self):
        """`client.sh` loads the step with `rate_counts` and reads
        `below_knee_share`. Red edit: call `load_step` without `counts`."""
        complete(self.root)
        for rate, missed in ((10, False), (20, True)):
            with self.subTest(rate=rate):
                step = s.load_step(
                    os.path.join(self.root, "S", f"{rate}.tsv"),
                    "step", rate, 1, s.REGISTERED, s.rate_counts(rate, s.REGISTERED))
                self.assertEqual(s.below_knee_share(step), missed)

    def test_a_churn_slip_past_the_steady_bound_does_not_void_the_run(self):
        """Churn is a load after a sleep, and line 3 reads the sessions it
        opens. The steady-step bound is not that reading. Red edit: in
        `judge`, void a churn step from `driver_behind_schedule`."""
        fx = complete(self.root)
        delay_read_connect(os.path.join(self.root, "churn", "gap10_1.tsv"), 21)
        fx.finish()
        void, lines, _ = self.judged()
        self.assertFalse(any("behind their schedule" in why for why in void))
        self.assertTrue(lines)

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

    def test_an_unread_second_in_the_churn_series_voids_the_run(self):
        """Red edit: in `judge`, drop the churn series' sampler gate."""
        fx = complete(self.root)
        fx.finish()
        run = s.load(self.root)
        # A second inside a gap, where no step's own window reaches.
        fx.unread.add((run.churn[3][2].first_connect() - 5 * NS) // NS)
        self.assertTrue(any(why.startswith("churn series: ") for why in self.void_of(fx)))

    def test_the_under_voltage_alarm_in_a_burst_voids_the_run(self):
        """Red edit: in `burst_and_stranger_gates`, drop the bursts' sampler
        gates."""
        fx = complete(self.root)
        fx.finish()
        run = s.load(self.root)
        burst = next(b[3] for b in run.bursts if b[:3] == ("warm", 16, 3))
        fx.throttled.add(burst.first_connect() // NS)
        self.assertTrue(any(why.startswith("burst warm 16 #3: ") and "under-voltage" in why
                            for why in self.void_of(fx)))

    def test_an_unread_second_in_a_stranger_ramp_voids_the_run(self):
        """Red edit: in `burst_and_stranger_gates`, drop the strangers'
        sampler gates."""
        fx = complete(self.root)
        fx.finish()
        run = s.load(self.root)
        _, _, ramp, _, _ = next(c for c in run.strangers if c[:2] == ("raised", 100))
        fx.unread.add(ramp // NS + 1)
        self.assertTrue(any(why.startswith("strangers raised 100: ")
                            for why in self.void_of(fx)))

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
    def test_line_2_fails_when_no_half_knee_request_ended_ok(self):
        """A knee of 50/s puts the half-knee step at 25/s, off the stepped
        rates, so its failures leave the knee where it is. Red edit: in
        `judge`, drop the empty-sample branch, and `percentile` raises."""
        complete(self.root, knee=50).finish()
        time_out(os.path.join(self.root, "S", "25.tsv"), "read")
        verdicts = self.verdicts()
        self.assertEqual(verdicts[(2, "S")], "FAIL")
        self.assertEqual(verdicts[(4, "S")], "FAIL")

    def test_line_1_fails_when_two_keys_serve_more_than_ten_percent_more(self):
        complete(self.root, two_key_served=17).finish()
        self.assertEqual(self.verdicts()[(1, "S")], "FAIL")

    def test_line_1_is_not_counted_on_a_saturated_client(self):
        fx = complete(self.root, two_key_served=17)
        fx.busy = s.SATURATION_PERMILLE
        fx.finish()
        self.assertEqual(self.verdicts()[(1, "S")], "NOT COUNTED")

    @staticmethod
    def closes_in_the_gap(lead_ms, after_ms):
        """Before the cycle: an extra whose last byte came `lead_ms` before
        the previous burst's last answer closes `after_ms` after that answer,
        inside the gap, and the burst opens one again."""
        def cycle(fx, start):
            conn = fx.open_extra(fx.churn_end - 20 * NS)
            fx.idle_close(conn, fx.churn_end - lead_ms * MS, lead_ms + after_ms)
            fx.extras.append(fx.open_extra(start))
        return cycle

    def test_line_3a_passes_a_close_in_a_short_gap_after_its_own_idle(self):
        """The case the replaced bullet misread (the floor-shaped rehearsal,
        2026-12-11): 28.3 s into a 29 s gap, a close after 30.3 s of its own
        idle, and the burst opening one again. Red edit: in
        `extra_session_lines`, set `floor` to `limit`, so a close must wait
        out the sweep as well."""
        complete(self.root, cycle={(29, 2): self.closes_in_the_gap(2_000, 28_300)}).finish()
        verdicts = self.verdicts()
        self.assertEqual(verdicts[(3, "churn a")], "PASS")
        self.assertEqual(verdicts[(3, "churn b")], "PASS")

    def test_line_3a_fails_a_close_before_its_own_idle_reaches_30_s(self):
        """Red edit: in `extra_session_lines`, leave `early` empty."""
        complete(self.root, cycle={(29, 2): self.closes_in_the_gap(0, 28_300)}).finish()
        self.assertEqual(self.verdicts()[(3, "churn a")], "FAIL")

    def test_line_3b_fails_a_close_after_the_idle_and_one_sweep(self):
        """An extra closes 33 s after its last byte, 1 s into the burst after
        a 29 s gap, while the kept session is lent: no other session is
        silent beside it and no gap is long enough to count the open ones.
        Red edit: in `extra_session_lines`, leave `late` empty."""
        complete(self.root, cycle={(29, 2): self.closes_in_the_gap(3_000, 30_000)}).finish()
        verdicts = self.verdicts()
        self.assertEqual(verdicts[(3, "churn a")], "PASS")
        self.assertEqual(verdicts[(3, "churn b")], "FAIL")

    def test_line_3b_fails_an_extra_that_never_closes(self):
        """An extra opened in a burst stays open through the long gaps, with
        no close and no `idle` row. Red edit: in `extra_session_lines`, drop
        the open count at the checks."""
        def leak(fx, start):
            fx.open_extra(start)
        complete(self.root, cycle={(31, 3): leak}).finish()
        self.assertEqual(self.verdicts()[(3, "churn b")], "FAIL")

    def test_line_3b_fails_two_sessions_silent_past_the_limit_at_once(self):
        """After a 29 s gap the kept session and an extra are both lent only
        well into the burst, each silent past the limit, at once; the extra
        closes later on time. Red edit: in `extra_session_lines`, drop the
        `at_once` count."""
        def both(fx, start):
            conn = fx.open_extra(fx.churn_end - 25 * NS)
            fx.silences[0].append((0, fx.churn_end - 20 * NS, start + 15 * NS))
            fx.silences[0].append((conn, fx.churn_end - 5 * NS, start + 10 * NS))
            fx.extras.append(conn)
        complete(self.root, cycle={(29, 3): both}).finish()
        verdicts = self.verdicts()
        self.assertEqual(verdicts[(3, "churn a")], "PASS")
        self.assertEqual(verdicts[(3, "churn b")], "FAIL")

    def test_line_3_is_not_counted_when_no_extra_closed(self):
        """A series that never opened an extra has nothing for either half to
        judge. Red edit: in `extra_session_lines`, read a window with no close
        as PASS."""
        complete(self.root, churn_opens={g: 0 for g in (10, 20, 29, 31, 45, 60)}).finish()
        verdicts = self.verdicts()
        self.assertEqual(verdicts[(3, "churn a")], "NOT COUNTED")
        self.assertEqual(verdicts[(3, "churn b")], "NOT COUNTED")

    def test_line_3_fails_when_a_long_gap_costs_over_one_percent(self):
        # 2.2 ms per open over a 90 s cycle: 1% is about 409 opens.
        complete(self.root, churn_opens={60: 500}).finish()
        self.assertEqual(self.verdicts()[(3, "churn cost")], "FAIL")

    def test_lines_3_and_4_read_the_two_key_steps_below_the_knee(self):
        """A session the two-key step below the knee opens in its read
        window, and one of its requests timed out. Red edit: in `judge`,
        build `steady` from the one-key steps alone."""
        fx = complete(self.root)
        below = s.RATES[s.RATES.index(KNEE) - 1]
        fx.opens[1].append(fx.starts[("S2", below)] + (REG.warmup_s + 5) * NS)
        time_out(os.path.join(self.root, "S2", f"{below}.tsv"), "read", 1)
        fx.finish()
        verdicts = self.verdicts()
        self.assertEqual(verdicts[(3, "S")], "FAIL")
        self.assertEqual(verdicts[(4, "S")], "FAIL")

    def test_with_no_knee_lines_3_and_4_read_up_to_500(self):
        """No step reaches a knee, so the series reads 500/s as its knee:
        a session opened and a request timed out at 1000/s are above it.
        Red edit: in `judge`, read the steady steps up to the top rate."""
        fx = complete(self.root, knee=None)
        opened = fx.starts[("S", 1000)] + (REG.warmup_s + 5) * NS
        fx.opens[0].append(opened)
        fx.idle_close(len(fx.opens[0]) - 1, opened)
        time_out(os.path.join(self.root, "S", "1000.tsv"), "read", 1)
        fx.finish()
        verdicts = self.verdicts()
        self.assertEqual(set(verdicts.values()), {"PASS"}, verdicts)

    def test_line_4_reads_the_churn_series(self):
        """The churn series runs arm S at half the knee rate, below the
        knee. Red edit: in `judge`, leave the churn bursts out of `below`."""
        complete(self.root).finish()
        time_out(os.path.join(self.root, "churn", "gap45_2.tsv"), "read", 1)
        verdicts = self.verdicts()
        self.assertEqual(verdicts[(4, "S")], "FAIL")
        self.assertEqual(verdicts[(4, "L")], "PASS")

    def test_a_churn_burst_with_no_answer_has_no_gap_after_it(self):
        """Every request of a churn burst timed out, so the next cycle's gap
        as run cannot be read from the capture: it is not measured from
        before the burst, and the cost line reads NOT COUNTED. Red edit: in
        `Step.last_answer`, take the step's start when no request answered."""
        complete(self.root).finish()
        time_out(os.path.join(self.root, "churn", "gap20_2.tsv"), "read")
        run = s.load(self.root)
        index = [(g, k) for g, k, _ in run.churn].index((20, 3))
        self.assertIsNone(s.churn_idle(run)[index])
        verdicts = self.verdicts()
        self.assertEqual(verdicts[(3, "churn cost")], "NOT COUNTED")
        self.assertEqual(verdicts[(4, "S")], "FAIL")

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
        self.assertIn("| 3 | extras a | PASS | 3 closes, own idle 30.500 to 30.500 s", text)
        self.assertIn("| 3 | extras b | PASS |", text)
        self.assertNotIn("## Pass lines", text)

    def test_a_dry_extra_closed_early_fails_its_first_half(self):
        dry(self.root, extra_after_ms=29_000).finish()
        _, text = self.summary()
        self.assertIn("| 3 | extras a | FAIL |", text)

    def test_a_reset_in_the_dry_burst_fails_line_5(self):
        dry(self.root, burst_outcome="reset").finish()
        _, text = self.summary()
        self.assertIn("| 5 | bursts | FAIL |", text)

    def test_an_unread_second_in_the_dry_wait_is_void(self):
        """The wait in which the burst's extras close is read too. Red edit:
        in `judge_dry`, drop the wait's sampler gate."""
        fx = dry(self.root)
        fx.finish()
        run = s.load(self.root, s.DRY)
        fx.unread.add(run.bursts[0][3].end() // NS + 30)
        fx.finish()
        code, text = self.summary()
        self.assertEqual(code, 3)
        self.assertIn("the wait after the burst", text)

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

    def test_a_silence_that_ends_before_it_starts_is_refused(self):
        fx = complete(self.root)
        fx.silences[0].append((0, 2 * NS, NS))
        fx.finish()
        with self.assertRaises(SystemExit):
            s.load(self.root)

    def assert_refused(self, fragment):
        with self.assertRaises(SystemExit) as refused:
            s.load(self.root)
        self.assertIn(fragment, str(refused.exception))

    def test_a_missing_churn_cycle_is_refused(self):
        complete(self.root).finish()
        os.remove(os.path.join(self.root, "churn", "gap31_2.tsv"))
        self.assert_refused("churn: cycles")

    def test_a_missing_stranger_cell_is_refused(self):
        complete(self.root).finish()
        os.remove(os.path.join(self.root, "strangers", "raised_50.tsv"))
        self.assert_refused("strangers")

    def test_a_missing_burst_is_refused(self):
        complete(self.root).finish()
        os.remove(os.path.join(self.root, "burst", "idle_8_3.tsv"))
        self.assert_refused("bursts")

    def test_a_series_stopped_before_two_past_the_knee_is_refused(self):
        complete(self.root).finish()
        os.remove(os.path.join(self.root, "L", "100.tsv"))
        self.assert_refused("L: rates")

    def test_a_missing_two_key_step_is_refused(self):
        complete(self.root).finish()
        os.remove(os.path.join(self.root, "S2", f"{KNEE}.tsv"))
        self.assert_refused("S2: rates")

    def test_a_step_short_of_its_requests_is_refused(self):
        complete(self.root).finish()
        path = os.path.join(self.root, "S", "5.tsv")
        with open(path, encoding="utf-8") as f:
            lines = f.readlines()
        with open(path, "w", encoding="utf-8") as f:
            f.writelines(lines[:-1])
        self.assert_refused("requests by phase")

    def test_a_stranger_step_without_its_ramp_is_refused(self):
        complete(self.root).finish()
        path = os.path.join(self.root, "strangers", "default_25.tsv")
        with open(path, encoding="utf-8") as f:
            lines = f.readlines()
        with open(path, "w", encoding="utf-8") as f:
            f.writelines(lines[1:])
        self.assert_refused("no `# ramp` line")

    def test_an_ok_request_without_a_last_byte_is_refused(self):
        complete(self.root).finish()
        path = os.path.join(self.root, "S", "2.tsv")
        with open(path, encoding="utf-8") as f:
            head, header, first, *rest = f.readlines()
        cells = first.rstrip("\n").split("\t")
        cells[8] = "-"
        with open(path, "w", encoding="utf-8") as f:
            f.writelines([head, header, "\t".join(cells) + "\n", *rest])
        self.assert_refused("no last byte")

    def test_a_failed_upstream_connect_is_refused(self):
        complete(self.root).finish()
        with open(os.path.join(self.root, "forward_0.tsv"), "a") as f:
            f.write(f"failed\t99\t{NS}\t{ROUND_TRIP_NS}\tConnection refused\n")
        with self.assertRaises(SystemExit):
            s.load(self.root)


if __name__ == "__main__":
    unittest.main()
