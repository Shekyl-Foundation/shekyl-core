# How long an honest circuit pauses (BA-T65). Run of 2026-12-28

**State of this record: run 2026-12-28, 02:15Z to 03:31Z; both rates
stood.** It measures the pause part of `SH-15`, the proposed rule that
cuts a requester that is not progressing
([`SERVE_TARGET_SOCKET.md`](../design/SERVE_TARGET_SOCKET.md) §5.5). It
was registered before it ran, as BA-T65 in
[`BENCHMARK_ALIGNMENT.md`](../design/BENCHMARK_ALIGNMENT.md).

## What was asked

Rick, 2026-12-27:

> Measure P first: the probe's holder with the pause rule off, links at
> 7,000 and 10,000 bytes a second through a shallow queue that drops, at
> least 24 fetches each on the Unix socket at 16,384. Record each
> completed fetch's longest pause. P is the longest honest pause plus a
> stated margin. Bring the figures and the proposed P and allowance to
> me before building.

## Method

- **The holder.** `shekyl-p-loopback`'s ignored test
  `socket_holder::serve_pace_socket_holder`, which runs the endpoint's
  connection handler (`serve_accepted`) on the Unix socket and records
  every `write` and how long it waited for room. Here it ran with
  `SERVE_PACE_STALL_BOUND=off`: the 30 s stall bound off, the 600 s
  whole-response bound in force. Its send buffer was 16,384 bytes
  effective (8,192 asked, read back as 16,384 on every connection). One
  process, its own pinned Tor, the serving host's `ADD_ONION` line.
- **A pause** is one write's wait for room: the time the holder's socket
  accepted no bytes. A fetch's longest pause is its longest such wait.
- **The requester.** `serve_pace_requester`, the reader unthrottled, with
  `SERVE_PACE_CLIENT_STALL=off`: the client's 30 s gap bound raised to
  the whole body's, so a pause is not cut at either end. Each fetch also
  records the longest gap in what the client received.
- **The links.** Six network namespaces on a second VM, each with its
  own pinned Tor, one fetch at a time in each. ns1 to ns3 at 7,000 bytes
  a second, ns4 to ns6 at 10,000. Each veth pair is limited on both ends
  by a token bucket, burst 3,000 bytes, whose queue holds the burst and
  one second of the link, 10,000 bytes at 7,000 and 13,000 at 10,000,
  and drops the rest. The queues of BA-T63 and BA-T64 held 10 MB and
  dropped nothing. Each link's counters were sampled every second.
- **Count.** Each namespace fetched until its rate had 24 whole, at most
  12 fetches. ns1 and ns3 each began a ninth fetch before the 24th
  finished, so each rate has 26.
- **The join.** Each fetch is joined to its holder connection by the
  exact bytes, then by start and end time, as in BA-T64. All 52 joined,
  once each.

## Environment

- **Holder.** A build VM: Debian 13, Linux 6.12, 16 processors.
- **Requester.** A second build VM, the same system.
- **Tor.** Every Tor was the pinned tor 0.4.9.18, checked against
  `config/tor_pins.json`.
- **Build.** Both hosts at `186ccc1ba9`.
- **Clocks.** Holder host minus requester host: −3 ms, by five ssh
  round trips (`clock_offsets.txt`).

## The shaper's checks

The bar, BA-T64's: each link moves a 3,000,000-byte plain transfer from
its host side at its rate, within 10 %, with no gap of 5 s. The Tors were
stopped for the checks and started before the first fetch.

- **7,000 through a 10,000-byte queue,** ns1 to ns3: 6,688 bytes a
  second each, longest gap 2.38 s, 185 to 186 packets dropped.
- **10,000 through a 13,000-byte queue,** ns4 to ns6: 9,546 bytes a
  second each, longest gap 1.98 s, 234 to 252 dropped.

## Results

The holder's totals over the run: 52 connections, 52 served whole, no
stall cut (the bound was off), no whole-response cut, no requester gone,
no connection refused.

| Rate | Fetches | Whole | Longest pause: median | 90th percentile | Longest | Pauses of 15 / 20 / 25 / 30 s or more |
| --- | --- | --- | --- | --- | --- | --- |
| 7,000 | 26 | 26 | 6.40 s | 24.82 s | 81.57 s | 4 / 4 / 3 / 1 |
| 10,000 | 26 | 26 | 4.97 s | 6.49 s | 78.85 s | 1 / 1 / 1 / 1 |

Each fetch's longest pause, in seconds:

- **7,000:** 5.27, 5.44, 5.53, 5.95, 5.99, 6.02, 6.06, 6.17, 6.26, 6.28,
  6.30, 6.36, 6.38, 6.42, 6.68, 6.71, 6.72, 6.95, 7.26, 7.48, 8.18,
  14.44, 24.33, 25.32, 26.61, 81.57.
- **10,000:** 4.32, 4.55, 4.58, 4.60, 4.61, 4.62, 4.69, 4.73, 4.79, 4.84,
  4.85, 4.89, 4.92, 5.03, 5.05, 5.08, 5.12, 5.26, 5.33, 5.44, 5.58,
  5.87, 5.93, 7.06, 8.32, 78.85.

Fetch times: at 7,000, median 492.5 s (485.3 to 549.8); at 10,000,
median 343.8 s (337.9 to 440.2).

**Three groups.**

- **46 of 52** had no pause over 8.32 s.
- **Four, all at 7,000,** paused 14 to 27 s: conns 18 (26.61 s), 26
  (25.32 s), 47 (24.33 s) and 25 (14.44 s), at different times.
- **One event, seen by two fetches.** Conn 40 (7,000, ns2) paused 81.57 s,
  03:01:45Z to 03:03:06Z. Conn 42 (10,000, ns6) paused 15.77 s from the
  same second, 03:01:45Z, wrote briefly, then paused 78.85 s, 03:02:08Z
  to 03:03:27Z. Both fetches then finished whole. The six other
  connections open in that window kept writing, their longest waits 3.5
  to 6.7 s.

**Where the event was.** ns2's and ns6's links carried next to nothing
through it: from about 03:02:10Z and 03:02:20Z, each queue was empty,
nothing was dropped, and a minute passed with at most a few hundred bytes
(`link_samples_event.txt`). ns1's link ran at its rate throughout. So
the pause was upstream of the test links, in the Tor network, and hit
two of the eight circuits open at the time. Neither the holder's Tor nor the two
requester Tors logged anything in that window, and the two requester
Tors' guard sets share no primary guard. The run recorded no circuit
paths, so which relay held the circuits is not known.

**The client's gap is a separate figure.** The longest gaps the clients
saw were 63.5 s (conn 40) and 36.9 s (conn 42). The shipped client gives
up after 30 s with nothing received (`Timeouts::body_stall`), so it
would have cut both whole fetches. Two other fetches had client gaps of
25.1 s and 24.0 s while their holder's longest pause was under 6 s: Tor
buffers a circuit's bytes, so the requester can wait while the holder's
socket still takes bytes.

**Against `SH-15`.** Replayed over all 52 connections' writes
(`pace_line.txt`), with the pace line checked at the end of every wait
against the bytes accepted before it:

| Allowance `A` and pause bound `P` | Pace cuts | Pause cuts | Closest to the line |
| --- | --- | --- | --- |
| 82 s | none | none | conn 40, 282,214 bytes ahead, at 355.7 s |
| 90 s | none | none | conn 40, 304,404 bytes ahead |
| 120 s | none | none | conn 40, 394,204 bytes ahead |

With no allowance, conn 40's long pause ended 88,884 bytes ahead of the
line, about 18 s of the line's pace. The same pause in a fetch's first
minutes would have put it behind the line. A pause of up to `A` at any
point is safe for a fetch that would be whole by 600 s, pause included,
so the allowance must be at least `P`.

## The deep-queue question

Ruling 3 asked whether the deep queue of BA-T63 and BA-T64 caused the
pauses. Through a shallow queue that drops, pauses of 14 to 27 s still
came in four of 26 fetches at 7,000, and the longest of the run came
from the Tor network with the link idle. No deep-queue arm ran in the
same session, so the two queues are not compared here.

## What it does not show

- **The tail beyond 52 fetches.** The longest pause comes from one event
  seen by two fetches. How often such events come, and how long they
  can be, is not measured.
- **Other transports.** The Unix socket on Linux only. Over TCP on
  Windows the kernel accepts bytes far past the size asked, so the
  holder sees fewer pauses than the requester (BA-T66).
- **A requester that stops reading with its circuit up.** Not run.

## Captures

[`serve_pace_pause_20261228_captures/`](serve_pace_pause_20261228_captures/):

- `rows.tsv`: every fetch's row (the probe's columns, `requester.rs`).
- `conns.tsv`: every holder connection (the `CONN` columns,
  `socket_holder.rs`).
- `holder-info.txt`: the holder's target, send buffer and stall rule.
- `counters-before.txt`, `counters-after.txt`: the holder's totals
  around the run.
- `fetches.txt`: each fetch's class, relay bytes, time, client gap, its
  connection, the longest pause, the waits of 15/20/25/30 s, the
  smallest allowance that keeps it ahead of the line, and its stream's
  close.
- `summary.txt`: the per-rate summary.
- `pauses_5s.tsv`: every wait of 5 s or more, by connection, in UTC.
- `pace_line.txt`: `SH-15` replayed over the run, and the cut times.
- `shaper_checks.txt`: the checks, with each link's queue statistics.
- `link_samples_10s.txt`: each link's counters every 10 s;
  `link_samples_event.txt`: every second from 03:01Z to 03:04Z.
- `clock_offsets.txt`: the hosts' clocks.
