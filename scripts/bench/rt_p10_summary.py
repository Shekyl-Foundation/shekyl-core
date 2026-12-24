#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
#
# RT-P10: summarise a run of the tunnel's pool under load
# (rust/shekyl-rpc-tunnel/examples/rt_p10_tunnel_load.rs), check its
# registered gates, and read its five pass lines.
#
#   rt_p10_summary.py RUN_DIR          the registered run, Markdown on stdout
#   rt_p10_summary.py --dry RUN_DIR    the dry run
#
# The registered shape, gates and lines are
# docs/benchmarks/rt_p10_tunnel_pool_load_20261211.md ("The capture's
# layout"; the dry run's shape is "Dry run, then the registered run"). A
# file that is not that shape is refused before any table is written. A
# run with a void step is reported, says VOID, reads no line and exits 3. A
# run whose lines are read exits 0, whatever they say.

import math
import os
import re
import sys
from dataclasses import dataclass, field

NS_PER_S = 1_000_000_000
# The registered rates, in order. The half-knee step is any other rate.
RATES = (1, 2, 5, 10, 20, 50, 100, 200, 500, 1000)
# A step whose served rate is below this share of its offered rate is the knee.
KNEE_SHARE = 0.95
# Line 1: the two-key arm may serve at most this much more at the knee.
CAPACITY_MARGIN = 0.10
# Line 1 counts only below this busy share of the client host, per second.
SATURATION_PERMILLE = 800
# A steady step is void when one read-window `connect` is later than this
# (`driver_behind_schedule`). A driver that has fallen behind sends what it
# owes together, and the pool then meets a burst the step did not offer.
LATE_NS = 20_000_000
# Line 3: a churn cycle's reopen cost, as a share of one daemon core.
CHURN_COST_SHARE = 0.01
# The rate a series reads as its knee when no step reaches one: the two-key
# arm runs at it, the half-knee step and the churn series at half of it, and
# lines 3 and 4 read the steps at or below it.
NO_KNEE = 500
# Steps after the knee before the series stops.
PAST_KNEE = 2
# The registered consumer's timeout, from the call to `connect`.
CONSUMER_TIMEOUT_S = 30
# The churn series' gaps, three cycles of each.
CHURN_GAPS = (10, 20, 29, 31, 45, 60)
CYCLES = (1, 2, 3)
# The burst step's sizes, three of each, on an idle and on a warm pool.
BURST_SIZES = (5, 8, 16)
BURST_POOLS = ("idle", "warm")
# The stranger step's cells: every N on the raised cap, two on the default.
STRANGER_CELLS = tuple(("raised", n) for n in (25, 50, 100, 200)) + tuple(
    ("default", n) for n in (25, 50))
# Line 3: the pool closes an extra session idle this long
# (`shekyl_rpc_transport::channel::EXTRA_SESSION_IDLE`), at its upkeep's
# next round, which comes every sweep (the pool's `KEEPER_TICK`).
EXTRA_SESSION_IDLE_S = 30
SWEEP_S = 1
CHURN_BURST_S = 30
# Line 5: bursts of at least this many connections show no reset or eof.
BURST_FLOOR = 5
# The floor device's under-voltage bit, now, in `vcgencmd get_throttled`.
UNDER_VOLTAGE = 0x1

# What a driver's `connect` says when the driver has run out of
# descriptors: the instrument failed, not the tunnel.
DRIVER_OUT_OF_DESCRIPTORS = "os error 24"

ARMS = ("S", "L")
OUTCOMES = (
    "ok", "pool_full", "session_cap", "other_502", "other_status",
    "reset", "eof", "timeout", "connect_failed",
)
REQUEST_COLUMNS = (
    "seq", "phase", "tunnel", "scheduled_ns", "connect_call_ns",
    "connect_done_ns", "written_ns", "first_byte_ns", "last_byte_ns",
    "outcome", "detail",
)
STRANGER_COLUMNS = (
    "second", "held", "redials", "refused", "probe_outcome", "probe_ns", "detail",
)


@dataclass(frozen=True)
class Shape:
    """A run's step windows, and whether it is the dry run."""
    warmup_s: int
    read_s: int
    dry: bool


REGISTERED = Shape(warmup_s=15, read_s=60, dry=False)
DRY = Shape(warmup_s=5, read_s=15, dry=True)
# The dry run's steps: arm S at these rates, one idle burst of this size,
# and the strangers at this N under the default cap.
DRY_RATES = (1, 2)
DRY_BURST = 5
DRY_STRANGERS = 25


def refuse(message):
    raise SystemExit(message)


def percentile(sorted_values, p):
    """Nearest-rank percentile of an ascending list, p in (0, 100]."""
    if not sorted_values:
        raise ValueError("no samples")
    rank = max(1, math.ceil(p / 100 * len(sorted_values)))
    return sorted_values[rank - 1]


def stats(values):
    ordered = sorted(values)
    return {
        "median": percentile(ordered, 50),
        "p90": percentile(ordered, 90),
        "p99": percentile(ordered, 99),
        "max": ordered[-1],
    }


def ms(ns):
    return f"{ns / 1_000_000:,.3f}"


def parse_int(text, where):
    if not re.fullmatch(r"-?\d+", text):
        refuse(f"{where}: {text!r} is not a whole number")
    return int(text)


def read_tsv(path, columns, stamps=("start",)):
    """The rows of `path` after its `#` lines, each as a dict of `columns`;
    and the epoch of each of its `# <stamp>` lines, every one of `stamps`
    required."""
    if not os.path.isfile(path):
        refuse(f"{path}: missing")
    found = {}
    rows = []
    with open(path, encoding="utf-8") as f:
        for number, line in enumerate(f, 1):
            line = line.rstrip("\n")
            where = f"{path}:{number}"
            name = line[2:].split("\t", 1)[0] if line.startswith("# ") else None
            if name in stamps and "\t" in line:
                found[name] = parse_int(line.split("\t", 1)[1], where)
                continue
            if line.startswith("#") or not line:
                continue
            cells = line.split("\t")
            if len(cells) != len(columns):
                refuse(f"{where}: {len(cells)} cells, the shape has {len(columns)}")
            rows.append(dict(zip(columns, cells)))
    for name in stamps:
        if name not in found:
            refuse(f"{path}: no `# {name}` line")
    return found, rows


@dataclass
class Request:
    phase: str
    tunnel: int
    scheduled: int
    connect_call: int
    last_byte: int | None  # None when no byte of an answer came
    outcome: str
    detail: str


def load_requests(path, counts):
    """The request rows of `path` and its `# start` epoch. `counts` is the
    registered number of requests in each phase; any other is refused."""
    stamps, rows = read_tsv(path, REQUEST_COLUMNS)
    requests = []
    for number, row in enumerate(rows, 1):
        where = f"{path}: row {number}"
        if row["outcome"] not in OUTCOMES:
            refuse(f"{where}: outcome {row['outcome']!r} is not a registered class")
        last = row["last_byte_ns"]
        request = Request(
            phase=row["phase"],
            tunnel=parse_int(row["tunnel"], where),
            scheduled=parse_int(row["scheduled_ns"], where),
            connect_call=parse_int(row["connect_call_ns"], where),
            last_byte=None if last == "-" else parse_int(last, where),
            outcome=row["outcome"],
            detail=row["detail"],
        )
        if request.outcome == "ok" and request.last_byte is None:
            refuse(f"{where}: an ok request has no last byte")
        requests.append(request)
    found = {}
    for request in requests:
        found[request.phase] = found.get(request.phase, 0) + 1
    if found != counts:
        refuse(f"{path}: requests by phase {found}, the shape has {counts}")
    return stamps["start"], requests


@dataclass
class Sampler:
    """One sampler's rows, keyed by whole second on the epoch."""
    seconds: dict = field(default_factory=dict)

    def window(self, start_ns, length_s):
        first = start_ns // NS_PER_S
        return [self.seconds.get(first + s) for s in range(length_s)]

    def span(self, first_ns, last_ns):
        """Every second from the one holding `first_ns` to the one holding
        `last_ns`."""
        return self.window(first_ns, last_ns // NS_PER_S - first_ns // NS_PER_S + 1)


def load_floor(path):
    _, rows = read_tsv(path, ("epoch_ns", "cpu_ticks", "rss_kb", "fds", "throttled"),
                       stamps=())
    sampler = Sampler()
    for number, row in enumerate(rows, 1):
        where = f"{path}: row {number}"
        sampler.seconds[parse_int(row["epoch_ns"], where) // NS_PER_S] = {
            "cpu_ticks": parse_int(row["cpu_ticks"], where),
            "rss_kb": parse_int(row["rss_kb"], where),
            "fds": None if row["fds"] == "unread" else parse_int(row["fds"], where),
            "throttled": None if row["throttled"] == "unread" else int(row["throttled"], 16),
        }
    return sampler


def load_client(path):
    """Each second: the host's busy share, and each tunnel's CPU (`None`
    while that tunnel is not running), all in thousandths."""
    _, rows = read_tsv(path, ("epoch_ns", "busy_permille", "tunnel0_permille",
                              "tunnel1_permille"), stamps=())
    sampler = Sampler()
    for number, row in enumerate(rows, 1):
        where = f"{path}: row {number}"
        sampler.seconds[parse_int(row["epoch_ns"], where) // NS_PER_S] = {
            "busy": parse_int(row["busy_permille"], where),
            "tunnels": [None if row[c] == "-" else parse_int(row[c], where)
                        for c in ("tunnel0_permille", "tunnel1_permille")],
        }
    return sampler


FORWARD_COLUMNS = ("event", "connection", "epoch_ns", "upstream_connect_ns", "from_ns")


@dataclass
class Forwarder:
    """One forwarder's rows. Each connection is one session its tunnel
    opened; every time is on the epoch."""
    opens: list = field(default_factory=list)  # (epoch_ns, upstream connect ns)
    opened: dict = field(default_factory=dict)  # connection -> its open
    closes: list = field(default_factory=list)  # (connection, closing, last byte before)
    # (connection, from, to): each `idle` row's silence, and each close's own idle.
    silences: list = field(default_factory=list)

    def closed_at(self):
        return {connection: closing for connection, closing, _ in self.closes}


def load_forward(path):
    _, rows = read_tsv(path, FORWARD_COLUMNS, stamps=())
    forwarder = Forwarder()
    for number, row in enumerate(rows, 1):
        where = f"{path}: row {number}"
        event = row["event"]
        if event not in ("open", "idle", "close"):
            refuse(f"{where}: event {event!r} (a failed upstream connect voids the run)")
        connection = parse_int(row["connection"], where)
        at = parse_int(row["epoch_ns"], where)
        if event == "open":
            if row["from_ns"]:
                refuse(f"{where}: an open has no from_ns")
            forwarder.opens.append((at, parse_int(row["upstream_connect_ns"], where)))
            forwarder.opened[connection] = at
            continue
        if row["upstream_connect_ns"]:
            refuse(f"{where}: an {event} has no upstream_connect_ns")
        since = parse_int(row["from_ns"], where)
        if since > at:
            refuse(f"{where}: from_ns is after epoch_ns")
        if event == "close":
            forwarder.closes.append((connection, at, since))
        forwarder.silences.append((connection, since, at))
    return forwarder


@dataclass
class Step:
    name: str
    rate: int
    start: int
    requests: list
    tunnels: int
    shape: Shape
    void: list = field(default_factory=list)

    def read(self):
        return [r for r in self.requests if r.phase == "read"]

    def served(self):
        end = (self.shape.warmup_s + self.shape.read_s) * NS_PER_S
        return sum(1 for r in self.read() if r.outcome == "ok" and r.last_byte <= end)

    def served_rate(self):
        return self.served() / self.shape.read_s

    def window(self):
        return self.start + self.shape.warmup_s * NS_PER_S, self.shape.read_s

    def first_connect(self):
        """The first request's call to `connect`, on the epoch."""
        return self.start + min(r.connect_call for r in self.requests)

    def last_answer(self):
        """The last answer's last byte, on the epoch; `None` when no request
        had a byte of an answer."""
        answered = [r.last_byte for r in self.requests if r.last_byte is not None]
        return self.start + max(answered) if answered else None

    def end(self):
        """When the step was over, on the epoch: its last answer, or for a
        request with none, its consumer's timeout."""
        return self.start + max(
            r.connect_call + CONSUMER_TIMEOUT_S * NS_PER_S if r.last_byte is None
            else r.last_byte for r in self.requests)


@dataclass
class Run:
    shape: Shape
    handshake_p99_ns: int  # None in the dry run, which has no handshake cell
    clk_tck: int
    floor: Sampler
    client: Sampler
    forwarders: list  # Forwarder per tunnel
    arms: dict  # arm -> {rate: Step}, the one-key series
    two_key: dict  # arm -> {rate: Step}
    churn: list  # (gap_s, k, Step)
    bursts: list  # (pool, n, k, Step)
    strangers: list  # (pass, n, ramp, start, rows)


def opens_between(opens, first_ns, last_ns):
    return sum(1 for at, _ in opens if first_ns <= at < last_ns)


def load_step(path, name, rate, tunnels, shape, counts):
    start, requests = load_requests(path, counts)
    return Step(name=name, rate=rate, start=start, requests=requests, tunnels=tunnels,
                shape=shape)


def rate_counts(rate, shape):
    return {"warmup": rate * shape.warmup_s, "read": rate * shape.read_s}


def registered_rates(knee_rate):
    """An arm's one-key rates: stepped to two past the knee, and the
    half-knee step."""
    stepped = RATES if knee_rate is None else RATES[:RATES.index(knee_rate) + PAST_KNEE + 1]
    return set(stepped) | {half_knee(knee_rate)}


def read_knee(knee_rate):
    """The rate a series reads as its knee: its knee, or `NO_KNEE`."""
    return NO_KNEE if knee_rate is None else knee_rate


def half_knee(knee_rate):
    return read_knee(knee_rate) // 2


def two_key_rates(knee_rate):
    """The two-key arm's rates: the knee and the step below it."""
    at = read_knee(knee_rate)
    return set(RATES[max(0, RATES.index(at) - 1):RATES.index(at) + 1])


def numbered(directory, pattern):
    """The files in `directory` whose names match `pattern`, with its groups."""
    if not os.path.isdir(directory):
        refuse(f"{directory}: missing")
    found = []
    for entry in sorted(os.listdir(directory)):
        match = re.fullmatch(pattern, entry)
        if not match:
            refuse(f"{directory}/{entry}: not a registered file name")
        found.append((tuple(int(g) if g.isdigit() else g for g in match.groups()),
                      os.path.join(directory, entry)))
    return found


def read_one(path):
    with open(path, encoding="utf-8") as f:
        return parse_int(f.read().strip(), path)


def load(run_dir, shape=REGISTERED):
    dry = shape.dry
    run = Run(
        shape=shape,
        handshake_p99_ns=None if dry else read_one(os.path.join(run_dir, "handshake_p99_ns")),
        clk_tck=read_one(os.path.join(run_dir, "clk_tck")),
        floor=load_floor(os.path.join(run_dir, "floor.tsv")),
        client=load_client(os.path.join(run_dir, "client.tsv")),
        forwarders=[load_forward(os.path.join(run_dir, "forward_0.tsv")),
                    Forwarder() if dry else load_forward(os.path.join(run_dir, "forward_1.tsv"))],
        arms={}, two_key={}, churn=[], bursts=[], strangers=[],
    )
    for arm in ("S",) if dry else ARMS:
        run.arms[arm] = {
            rate: load_step(path, f"{arm} {rate}/s", rate, 1, shape, rate_counts(rate, shape))
            for (rate,), path in numbered(os.path.join(run_dir, arm), r"(\d+)\.tsv")
        }
        expected = set(DRY_RATES) if dry else registered_rates(knee(run.arms[arm]))
        if set(run.arms[arm]) != expected:
            refuse(f"{run_dir}/{arm}: rates {sorted(run.arms[arm])}, the shape has "
                   f"{sorted(expected)}")
        if dry:
            continue
        run.two_key[arm] = {
            rate: load_step(path, f"{arm} two keys {rate}/s", rate, 2, shape,
                            rate_counts(rate, shape))
            for (rate,), path in numbered(os.path.join(run_dir, f"{arm}2"), r"(\d+)\.tsv")
        }
        expected = two_key_rates(knee(run.arms[arm]))
        if set(run.two_key[arm]) != expected:
            refuse(f"{run_dir}/{arm}2: rates {sorted(run.two_key[arm])}, the shape has "
                   f"{sorted(expected)}")
    if not dry:
        churn_rate = half_knee(knee(run.arms["S"]))
        for (gap, k), path in numbered(os.path.join(run_dir, "churn"),
                                      r"gap(\d+)_(\d+)\.tsv"):
            run.churn.append((gap, k, load_step(path, f"churn gap {gap} s #{k}", churn_rate, 1,
                                                shape, {"read": churn_rate * CHURN_BURST_S})))
        run.churn.sort(key=lambda cycle: (cycle[0], cycle[1]))
        cells = [(g, k) for g, k, _ in run.churn]
        if cells != [(g, k) for g in CHURN_GAPS for k in CYCLES]:
            refuse(f"{run_dir}/churn: cycles {cells}, the shape has each of {CHURN_GAPS} "
                   f"{len(CYCLES)} times")
    for (pool, n, k), path in numbered(os.path.join(run_dir, "burst"),
                                      r"(idle|warm)_(\d+)_(\d+)\.tsv"):
        run.bursts.append((pool, n, k, load_step(path, f"burst {pool} {n} #{k}", 0, 1, shape,
                                                 {"burst": n})))
    for (cap, n), path in numbered(os.path.join(run_dir, "strangers"),
                                  r"(raised|default)_(\d+)\.tsv"):
        stamps, rows = read_tsv(path, STRANGER_COLUMNS, stamps=("ramp", "start"))
        if stamps["ramp"] > stamps["start"]:
            refuse(f"{path}: the ramp starts after the step")
        if [r["second"] for r in rows] != [str(i) for i in range(shape.read_s)]:
            refuse(f"{path}: the rows are not seconds 0 to {shape.read_s - 1}")
        run.strangers.append((cap, n, stamps["ramp"], stamps["start"], rows))
    bursts = sorted((p, n, k) for p, n, k, _ in run.bursts)
    strangers = sorted((c, n) for c, n, _, _, _ in run.strangers)
    if dry:
        expected_bursts, expected_strangers = [("idle", DRY_BURST, 1)], [("default", DRY_STRANGERS)]
    else:
        expected_bursts = sorted((p, n, k) for p in BURST_POOLS for n in BURST_SIZES
                                 for k in CYCLES)
        expected_strangers = sorted(STRANGER_CELLS)
    if bursts != expected_bursts or strangers != expected_strangers:
        refuse(f"{run_dir}: bursts {bursts} and strangers {strangers}, the shape has "
               f"{expected_bursts} and {expected_strangers}")
    return run


def step_opens(run, step):
    first, length = step.window()
    return sum(opens_between(run.forwarders[i].opens, first, first + length * NS_PER_S)
               for i in range(step.tunnels))


def out_of_descriptors(step):
    """Whether the driver's own descriptor limit refused a `connect`."""
    return any(r.outcome == "connect_failed" and DRIVER_OUT_OF_DESCRIPTORS in r.detail
               for r in step.requests)


def sampler_gates(run, first_ns, last_ns):
    """The samplers' gates over the seconds from the one holding `first_ns`
    to the one holding `last_ns`, for a step that reports no tunnel's CPU:
    the churn, burst and stranger steps, and the dry run's wait."""
    return seconds_gates(run.floor.span(first_ns, last_ns),
                         run.client.span(first_ns, last_ns), 0)


def seconds_gates(floor, client, tunnels):
    """The samplers' gates over these seconds; the reasons they void a step.
    Each of the first `tunnels` tunnels' CPU is gated where a step reports
    it."""
    void = []
    if any(s is None or s["fds"] is None for s in floor):
        void.append("a floor sampler second is missing or unread")
    if any(s is not None and s["throttled"] is None for s in floor):
        void.append("the under-voltage alarm was unread")
    if any(s is not None and s["throttled"] is not None and s["throttled"] & UNDER_VOLTAGE
           for s in floor):
        void.append("the under-voltage alarm was raised")
    if any(s is None for s in client):
        void.append("a client sampler second is missing")
    for tunnel in range(tunnels):
        if any(s is not None and s["tunnels"][tunnel] is None for s in client):
            void.append(f"tunnel {tunnel}'s CPU is missing from a client second")
    return void


def gate(run, step):
    """The registered gates of one load step; the reasons it is void."""
    first, length = step.window()
    void = seconds_gates(run.floor.window(first, length), run.client.window(first, length),
                         step.tunnels)
    if out_of_descriptors(step):
        void.append("the driver ran out of descriptors")
    if step.rate == 1 and any(r.outcome != "ok" for r in step.read()):
        void.append("a request at 1/s did not end ok")
    late = driver_behind_schedule(step)
    if late is not None:
        void.append(late)
    end = step.start + (step.shape.warmup_s + step.shape.read_s) * NS_PER_S
    for tunnel in sorted({r.tunnel for r in step.requests if r.outcome == "ok"}):
        if not opens_between(run.forwarders[tunnel].opens, 0, end):
            void.append(f"tunnel {tunnel}'s forwarder saw no connection where its "
                        "requests ended ok")
    return void


def below_knee_share(step):
    """Whether `step` served less than [`KNEE_SHARE`] of the rate it offered.

    The capture's knee check (`client.sh`) and [`knee`] both read this.
    """
    return step.served_rate() < KNEE_SHARE * step.rate


def knee(steps):
    for rate in sorted(r for r in steps if r in RATES):
        if below_knee_share(steps[rate]):
            return rate
    return None


def driver_behind_schedule(step):
    """Why `step` is void for a driver behind its schedule, or `None`.

    An open-loop step at or below the stand-in knee ([`NO_KNEE`]), the
    highest rate a line reads. One request of its read window later than
    [`LATE_NS`] is enough: on those steps a driver that has fallen behind
    sends a batch past the bound. A step above [`NO_KNEE`] is past every
    steady reading.

    Churn is not this check. It is a load after a sleep, and line 3 reads
    the sessions it opens rather than a steady rate. The bound was drawn
    for the steady steps; a churn window crosses it without being that batch.
    """
    if step.rate > NO_KNEE:
        return None
    late = [r.connect_call - r.scheduled for r in step.read()
            if r.connect_call - r.scheduled > LATE_NS]
    if not late:
        return None
    return (f"the driver sent {len(late)} of its read window's requests more "
            f"than {ms(LATE_NS)} ms behind their schedule, the most "
            f"{ms(max(late))} ms")


def exchange_ns(request):
    return request.last_byte - request.connect_call


def busy_max(run, step):
    first, length = step.window()
    return max(s["busy"] for s in run.client.window(first, length))


def daemon_permille(run, step):
    """The daemon's CPU over the read window, in thousandths of one core."""
    first, length = step.window()
    ends = run.floor.window(first, length + 1)
    if ends[0] is None or ends[-1] is None:
        return None
    ticks = ends[-1]["cpu_ticks"] - ends[0]["cpu_ticks"]
    return round(ticks * 1000 / (run.clk_tck * length))


def tunnel_permille(run, step):
    """Each of the step's tunnels' mean CPU over the read window, in
    thousandths of one core."""
    seconds = run.client.window(*step.window())
    if any(s is None for s in seconds):
        return None
    out = []
    for tunnel in range(step.tunnels):
        values = [s["tunnels"][tunnel] for s in seconds]
        if any(v is None for v in values):
            return None
        out.append(round(sum(values) / len(values)))
    return out


def churn_idle(run):
    """Each churn cycle's gap as run: from the previous burst's last answer
    to this burst's first connect, or the registered gap for the series'
    first cycle, which follows the unread fill. `None` after a burst with no
    answer, whose gap the capture cannot show."""
    idles, previous = [], None
    for gap, k, step in run.churn:
        if previous is None:
            idles.append(gap * NS_PER_S)
        else:
            answered = previous.last_answer()
            idles.append(None if answered is None else step.first_connect() - answered)
        previous = step
    return idles


def idle_limit(slack_ns):
    """Line 3 (b)'s limit on an extra session's own idle: EXTRA_SESSION_IDLE,
    one sweep, and `slack_ns`. The forwarder's last byte comes before the
    pool parks the session, and a round of the upkeep that opens the kept
    session is bounded by one session open."""
    return (EXTRA_SESSION_IDLE_S + SWEEP_S) * NS_PER_S + slack_ns


def churn_window(run):
    """The churn series on forwarder 0: from the fill's last answer (the first
    cycle's first `connect` less its registered gap) to the first idle
    burst's first `connect`, which follows the last cycle."""
    gap, _, step = run.churn[0]
    last = run.churn[-1][2].end()
    after = [b[3].first_connect() for b in run.bursts
             if b[0] == "idle" and b[3].first_connect() > last]
    if not after:
        refuse("no idle burst follows the churn series")
    return step.first_connect() - gap * NS_PER_S, min(after)


def most_at_once(intervals):
    """The most of `intervals`, each [start, end), that cover one instant."""
    events = sorted([(end, -1) for _, end in intervals] + [(start, 1) for start, _ in intervals])
    most = count = 0
    for _, step in events:
        count += step
        most = max(most, count)
    return most


def extra_session_lines(forwarder, first, last, checks, limit, name):
    """Line 3's two halves on one forwarder over [first, last). The kept
    session never closes for idle and the role moves, so the kept session is
    excluded by what the rows can show:

    (a) every close in the window came after at least EXTRA_SESSION_IDLE of
        its own idle, from its last byte;
    (b) no close came after more than `limit` of its own idle; at no instant
        were two sessions silent past `limit`; and at each of `checks`, an
        instant after a gap longer than `limit`, at most one session was open.

    A window in which no session closed has no extra to judge: both halves
    are NOT COUNTED unless (b) fails."""
    floor = EXTRA_SESSION_IDLE_S * NS_PER_S
    closes = [(c, closing, since) for c, closing, since in forwarder.closes
              if first <= closing < last]
    idles = sorted(closing - since for _, closing, since in closes)
    early = [i for i in idles if i < floor]
    late = [i for i in idles if i > limit]
    past = [(max(since + limit, first), min(to, last)) for _, since, to in forwarder.silences
            if since + limit < to]
    at_once = most_at_once([(start, end) for start, end in past if start < end])
    closed_at = forwarder.closed_at()
    open_at = [sum(1 for c, opened in forwarder.opened.items()
                   if opened < at and closed_at.get(c, math.inf) > at) for at in checks]
    judged = (f"{len(closes)} closes, own idle "
              + (f"{idles[0] / NS_PER_S:.3f} to {idles[-1] / NS_PER_S:.3f} s" if idles else "-"))
    a_bad = bool(early)
    b_bad = bool(late) or at_once > 1 or any(n > 1 for n in open_at)
    return [
        (3, f"{name} a", "FAIL" if a_bad else "PASS" if closes else "NOT COUNTED",
         f"{judged}; {len(early)} under {EXTRA_SESSION_IDLE_S} s"),
        (3, f"{name} b", "FAIL" if b_bad else "PASS" if closes else "NOT COUNTED",
         f"{judged}; {len(late)} over {limit / NS_PER_S:.3f} s; at most {at_once} silent "
         f"past it at once; open at the {len(checks)} checks: "
         + ", ".join(str(n) for n in open_at)),
    ]


def burst_and_stranger_gates(run):
    """The burst and stranger steps' gates: the samplers over each one's
    window, and the driver's descriptors in each burst."""
    void = []
    for _, _, _, step in run.bursts:
        if out_of_descriptors(step):
            void.append(f"{step.name}: the driver ran out of descriptors")
        void += [f"{step.name}: {why}"
                 for why in sampler_gates(run, step.first_connect(), step.end())]
    for cap, n, ramp, start, rows in run.strangers:
        # The daemon's memory is read from the second before the ramp.
        void += [f"strangers {cap} {n}: {why}"
                 for why in sampler_gates(run, ramp - NS_PER_S, start + len(rows) * NS_PER_S)]
    return void


def judge(run):
    """(void reasons, line verdicts, tables)."""
    void = []
    every_step = [s for arm in ARMS for s in run.arms[arm].values()] + [
        s for arm in ARMS for s in run.two_key[arm].values()]
    for step in every_step:
        step.void = gate(run, step)
        void += [f"{step.name}: {why}" for why in step.void]
    first, last = churn_window(run)
    void += [f"churn series: {why}" for why in sampler_gates(run, first, last)]
    void += [f"{step.name}: the driver ran out of descriptors"
             for _, _, step in run.churn if out_of_descriptors(step)]
    void += burst_and_stranger_gates(run)
    if void:
        return void, [], {}
    lines = []
    knees = {arm: knee(run.arms[arm]) for arm in ARMS}
    round_trip = percentile(sorted(c for f in run.forwarders for _, c in f.opens), 50)
    open_ns = run.handshake_p99_ns + 2 * round_trip
    for arm in ARMS:
        steps, at = run.arms[arm], read_knee(knees[arm])
        one, two = steps.get(at), run.two_key[arm].get(at)
        if one is None or two is None:
            lines.append((1, arm, "FAIL", f"no one-key or two-key step at {at}/s"))
        else:
            saturated = max(busy_max(run, one), busy_max(run, two)) >= SATURATION_PERMILLE
            ok = two.served_rate() <= (1 + CAPACITY_MARGIN) * one.served_rate()
            verdict = "NOT COUNTED" if saturated else ("PASS" if ok else "FAIL")
            lines.append((1, arm, verdict,
                          f"at {at}/s two keys serve {two.served_rate():.2f}/s, one key "
                          f"{one.served_rate():.2f}/s; client busy max "
                          f"{max(busy_max(run, one), busy_max(run, two))}‰"))
        base = percentile(sorted(exchange_ns(r) for r in steps[1].read()), 50)
        half = at // 2
        if half not in steps:
            lines.append((2, arm, "FAIL", f"no half-knee step at {half}/s"))
        else:
            waits = sorted(exchange_ns(r) - base for r in steps[half].read()
                           if r.outcome == "ok")
            if waits:
                p99 = percentile(waits, 99)
                lines.append((2, arm, "PASS" if p99 < open_ns else "FAIL",
                              f"at {half}/s the wait's p99 is {ms(p99)} ms against one "
                              f"session open, {ms(open_ns)} ms"))
            else:
                lines.append((2, arm, "FAIL", f"at {half}/s no request ended ok"))
        # The steady steps: one key and two, at or below the knee.
        steady = [s for table in (steps, run.two_key[arm])
                  for r, s in sorted(table.items()) if r <= at]
        opened = {s.name: step_opens(run, s) for s in steady}
        lines.append((3, arm, "PASS" if not any(opened.values()) else "FAIL",
                      "sessions opened in the steady steps' read windows: "
                      + ", ".join(f"{n} {c}" for n, c in opened.items())))
        # Line 4 reads every request below the knee: the churn series runs
        # arm S at half the knee rate.
        below = steady + ([c[2] for c in run.churn] if arm == "S" else [])
        failed = {s.name: sum(1 for r in s.read() if r.outcome != "ok") for s in below}
        lines.append((4, arm, "PASS" if not any(failed.values()) else "FAIL",
                      "requests not ok at or below the knee: "
                      + ", ".join(f"{n} {c}" for n, c in failed.items())))
    limit = idle_limit(open_ns)
    first, last = churn_window(run)
    checks = [step.first_connect() for (_, _, step), idle in zip(run.churn, churn_idle(run))
              if idle is not None and idle > limit] + [last]
    lines += extra_session_lines(run.forwarders[0], first, last, checks, limit, "churn")
    cost_ok, unread, cost_notes = True, False, []
    for (gap, k, step), idle in zip(run.churn, churn_idle(run)):
        burst_end = step.start + CHURN_BURST_S * NS_PER_S
        opened = sum(opens_between(f.opens, step.start, burst_end) for f in run.forwarders)
        if idle is None:
            unread = True
            cost_notes.append(f"gap {gap} s #{k}: no answer in the burst before, so no gap "
                              f"as run; {opened} opened")
            continue
        cost = opened * run.handshake_p99_ns / (CHURN_BURST_S * NS_PER_S + idle)
        cost_ok &= cost <= CHURN_COST_SHARE
        cost_notes.append(f"gap {gap} s #{k}: idle {idle / NS_PER_S:.3f} s, {opened} "
                          f"opened, {cost:.4%} of a core")
    verdict = "FAIL" if not cost_ok else "NOT COUNTED" if unread else "PASS"
    lines.append((3, "churn cost", verdict, "; ".join(cost_notes)))
    lines += caps_and_resets(run, every_step)
    return void, lines, {"knees": knees, "open_ns": open_ns, "round_trip": round_trip}


def caps_and_resets(run, every_step):
    """Line 4's `session_cap` at any rate, and line 5."""
    caps = sum(1 for s in every_step + [c[2] for c in run.churn] + [b[3] for b in run.bursts]
               for r in s.requests if r.outcome == "session_cap")
    broken = [(pool, n, k, sum(1 for r in s.requests if r.outcome in ("reset", "eof")))
              for pool, n, k, s in run.bursts if n >= BURST_FLOOR]
    return [(4, "any", "FAIL" if caps else "PASS", f"{caps} session_cap at any rate"),
            (5, "bursts", "FAIL" if any(b[3] for b in broken) else "PASS",
             "; ".join(f"{p} {n} #{k}: {c} reset or eof" for p, n, k, c in broken))]


def judge_dry(run):
    """The dry run: its steps' gates, a `session_cap` anywhere, and line 5.
    No other line is read from it."""
    steps = list(run.arms["S"].values())
    void = []
    for step in steps:
        step.void = gate(run, step)
        void += [f"{step.name}: {why}" for why in step.void]
    burst = run.bursts[0][3]
    _, _, ramp, strangers, _ = run.strangers[0]
    # The wait in which the burst's extras close, up to the strangers' ramp.
    void += [f"the wait after the burst: {why}"
             for why in sampler_gates(run, burst.end(), ramp)]
    void += burst_and_stranger_gates(run)
    if void:
        return void, [], {}
    lines = caps_and_resets(run, steps)
    # The idle burst's extras close in the wait before the strangers. The dry
    # run has no handshake cell: its slack is two round trips.
    round_trip = percentile(sorted(c for _, c in run.forwarders[0].opens), 50)
    limit = idle_limit(2 * round_trip)
    answered = burst.last_answer()
    checks = [strangers] if answered is not None and strangers - answered > limit else []
    lines += extra_session_lines(run.forwarders[0], burst.first_connect(), strangers,
                                 checks, limit, "extras")
    return void, lines, {}


def stranger_rows(run):
    out = []
    for cap, n, ramp, start, rows in run.strangers:
        floor = [s for s in run.floor.window(start, len(rows)) if s is not None]
        rss = [s["rss_kb"] for s in floor]
        fds = [s["fds"] for s in floor if s["fds"] is not None]
        held = sorted(parse_int(r["held"], "held") for r in rows)
        served = sum(1 for r in rows if r["probe_outcome"] == "ok")
        # The daemon's memory in the second before the first stranger dials.
        before = run.floor.seconds.get(ramp // NS_PER_S - 1)
        out.append(f"| {cap} | {n} | {held[0]} | {percentile(held, 50)} | "
                   f"{before['rss_kb'] if before else '-'} | "
                   f"{max(rss) if rss else '-'} | {max(fds) if fds else '-'} | "
                   f"{len(fds)} of {len(rows)} | {served} of {len(rows)} |")
    return out


def render(run, void, lines, figures):
    out = ["# RT-P10 dry run summary" if run.shape.dry else "# RT-P10 summary", ""]
    out += ["| Step | Offered /s | Served /s | Outcomes not ok | Exchange p99 ms | "
            "Opens in read | Daemon CPU ‰ | Tunnel CPU ‰ | Client busy max ‰ |",
            "|---|---:|---:|---|---:|---:|---:|---:|---:|"]
    for table in (run.arms, run.two_key):
        for arm in table:
            for rate in sorted(table[arm]):
                s = table[arm][rate]
                bad = {o: sum(1 for r in s.read() if r.outcome == o) for o in OUTCOMES[1:]}
                exchanges = [exchange_ns(r) for r in s.read() if r.outcome == "ok"]
                p99 = ms(stats(exchanges)["p99"]) if exchanges else "-"
                busy = busy_max(run, s) if all(
                    x is not None for x in run.client.window(*s.window())) else "-"
                daemon = daemon_permille(run, s)
                tunnels = tunnel_permille(run, s)
                out.append(f"| {s.name} | {rate} | {s.served_rate():.2f} | "
                           + (", ".join(f"{o} {c}" for o, c in bad.items() if c) or "none")
                           + f" | {p99} | {step_opens(run, s)} | "
                           f"{'-' if daemon is None else daemon} | "
                           f"{'-' if tunnels is None else ' / '.join(map(str, tunnels))} | "
                           f"{busy} |")
    out += ["", "## Strangers", "",
            "| Cap | N | Held min | Held median | RSS before kB | RSS max kB | "
            "Descriptors max | Descriptors read | Probe ok |",
            "|---|---:|---:|---:|---:|---:|---:|---|---|"]
    out += stranger_rows(run)
    out.append("")
    if void:
        out += ["## VOID", ""] + [f"- {why}" for why in void]
        return "\n".join(out) + "\n"
    if run.shape.dry:
        out += ["## Dry run", "", "| Line | Arm | Verdict | Reading |", "|---|---|---|---|"]
        out += [f"| {n} | {arm} | {verdict} | {reading} |" for n, arm, verdict, reading in lines]
        return "\n".join(out) + "\n"
    out += ["## Pass lines", "",
            f"Knees: S {figures['knees']['S']}, L {figures['knees']['L']}. One session "
            f"open: {ms(figures['open_ns'])} ms (the handshake's daemon p99 plus two "
            f"round trips of {ms(figures['round_trip'])} ms).", "",
            "| Line | Arm | Verdict | Reading |", "|---|---|---|---|"]
    out += [f"| {n} | {arm} | {verdict} | {reading} |" for n, arm, verdict, reading in lines]
    return "\n".join(out) + "\n"


def summarise(run_dir, shape=REGISTERED):
    run = load(run_dir, shape)
    void, lines, figures = judge_dry(run) if shape.dry else judge(run)
    return render(run, void, lines, figures), bool(void)


def main(argv):
    if len(argv) == 2:
        shape, run_dir = REGISTERED, argv[1]
    elif len(argv) == 3 and argv[1] == "--dry":
        shape, run_dir = DRY, argv[2]
    else:
        refuse("usage: rt_p10_summary.py [--dry] RUN_DIR")
    text, void = summarise(run_dir, shape)
    sys.stdout.write(text)
    return 3 if void else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
