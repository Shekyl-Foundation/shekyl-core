# The Unix-socket cutover's acceptance run (BA-T67). Run of 2026-12-28

**State of this record: run 2026-12-28, 16:47Z to 19:22Z, every arm
stood.** It is the acceptance run of the cutover to a Unix serve
socket at a 16,384-byte send buffer
([`SERVE_TARGET_SOCKET.md`](../design/SERVE_TARGET_SOCKET.md) §10
item 3). It was registered before it ran, as BA-T67 in
[`BENCHMARK_ALIGNMENT.md`](../design/BENCHMARK_ALIGNMENT.md), at
`946b9d5323`. The cutover's build was `63a8e0491a`, and today's
holder was built at `dev` `0de9c2be3e`.

**Against the bar:**

- **Unshaped:** every fetch was whole on both holders. The production
  holder's median was 7.69 s against today's 12.17 s, which meets its
  line. The socket holder's median was 23.78 s, which misses it.
- **7,000:** met on both holders. No stall cut counts: the socket
  holder's two stall cuts both came above `SH-15`'s pace line.
- **5,000:** missed on both holders, by one stall cut each.

**Ruled (Rick, 2026-12-28):** the cutover is accepted on this run's
5,000 result, and that arm is not run again, for two reasons:

- no fetch at 5,000 finishes: every one ends at a 600 s rule or
  earlier, on either holder;
- the 30 s stall rule that made both cuts is replaced by `SH-15`'s rule
  before alpha.14.

The unshaped arm is run again alone, on a quiet holder host, before the
cutover leaves draft, with the holder VM's load and each holder Tor's
CPU recorded beside it.

## What was asked

Rick, 2026-12-27 and 2026-12-28. The bar is read on both cutover
holders:

- **Unshaped:** every fetch whole, and each holder's median no worse than
  today's holder's median in the same interleaved minutes.
- **7,000 bytes a second:** no stall cut that counts. A stall cut counts
  when the response bytes the requester had received were below
  `SH-15`'s pace line at the cut: `3,000,000 × (t − 120) / 480` bytes at
  `t` seconds, counted from the first response byte the requester
  received.
- **5,000 bytes a second:** no stall cut.

Also asked: record every stall cut with its replay, and record the socket
holder's waits for room beside BA-T64's at 16,384. Nothing per request is
added to the production holder; the timeline is the requester's.

## Method

BA-T64's harness
([`serve_pace_unix_sndbuf_20261227.md`](serve_pace_unix_sndbuf_20261227.md)),
with the holders BA-T67 names.

- **The production holder:** `serve_pace_holder`, which is
  `PersonaServingHost::start` at the cutover's build. Its socket was in
  the account's session directory, and its Tor was the managed launch's.
  It listened on no TCP port, and its socket had mode 0600.
- **The socket holder:** `serve_pace_socket_holder`, with
  `SERVE_PACE_TARGET=unix` and `SERVE_PACE_SEND_BUFFER=16384`. It runs
  the endpoint's connection handler with the stall rule as shipped, and
  records every write and its wait for room. Every connection read back
  16,384 bytes.
- **Today's holder:** `serve_pace_holder` built at `dev` before the
  cutover, its onion on a TCP loopback port at 65,536 bytes. It served
  the unshaped arm only.
- **The requester:** `serve_pace_requester` with the reader unthrottled,
  in six network namespaces, each with its own pinned Tor (16.0.4, the
  hash in `config/tor_pins.json`), one fetch at a time in each.
  - Each veth pair is limited on both ends by a token bucket: burst
    3,000 bytes, a 10,000,000-byte queue.
  - `SERVE_PACE_TIMELINE` has each fetch's relay write the response's
    arrival, read by read, then its end.
- **The arms:**
  - Unshaped: each of the six namespaces fetched from the three holders
    in turn, twice, in an order rotated by namespace.
  - 7,000, then 5,000: the production holder on namespaces 1 to 3 and the
    socket holder on 4 to 6, at the same time, five fetches a namespace.
    A fetch not reached was run again.
- **Each holder's totals:** each holder was one process for the whole
  run. Its totals were read before each arm and at least 35 s after the
  arm's last fetch.
- **Linger:** linger was on for the holder VM's account, so the
  production holder's session directory outlived a logout.

## Environment

The holders ran on one build VM and the requester on a second. Both are
shared with other lanes. What else ran on them:

| VM | At 16:47Z | At 19:22Z |
| --- | --- | --- |
| Holders | load 13.0: two regtest daemons with two engine-core end-to-end tests, a chain-store test, an engine-core test run and a chain forge | load 2.1: two chain forges |
| Requester | load 10.0: a chain forge at 353 % CPU | load 0.5: nothing but this run |

Both VMs read the same clock to within about 25 ms, each about 100 ms
from the driver's, measured five times across the run over a round trip
of about 210 ms.

## The shaper's checks

Before each shaped rate, each link moved a 3,000,000-byte plain transfer
from its host side, with that namespace's Tor stopped. Each Tor was then
started and bootstrapped again, unshaped.

| Rate | Links | Achieved | Longest gap |
| --- | --- | --- | --- |
| 7,000 | all six | 6,674 to 6,687 B/s | 1.08 s |
| 5,000 | five | 4,767 to 4,773 B/s | 1.51 s |
| 5,000 | namespace 2, first check | 4,772 B/s | **5.88 s**, over the 5 s line |
| 5,000 | namespace 2, run again alone | 4,769 B/s | 1.51 s |

All are within 10 % of the rate. Namespace 2's first check had one gap
over 5 s, so it was run again alone before the arm, and passed.

## Results

| Holder | Link | Fetched | Counted | Whole | Cut at the holder: stall / 600 s | Ended by the requester's bound | Ended in transit (not counted) | Not reached (not counted) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| today's | unshaped | 12 | 12 | 12 | 0 / 0 | 0 | 0 | 0 |
| production | unshaped | 12 | 12 | 12 | 0 / 0 | 0 | 0 | 0 |
| socket | unshaped | 12 | 12 | 12 | 0 / 0 | 0 | 0 | 0 |
| production | 7,000 | 15 | 13 | 12 | 0 / 0 | 1 | 2 | 0 |
| socket | 7,000 | 15 | 15 | 13 | 2 / 0 | 0 | 0 | 0 |
| production | 5,000 | 16 | 15 | 0 | 1 / 14 | 0 | 0 | 1 |
| socket | 5,000 | 15 | 15 | 0 | 1 / 14 | 0 | 0 | 0 |

A fetch is counted when it was whole, cut at the holder, or ended by the
requester's bound. As registered, a fetch ended in transit or not
reached is not counted, and is run again until 12 are counted. Each
cutover holder had at least 12 counted in every arm, so none was run
again for that reason.

A class is read from the holder's totals and, for the socket holder, its
record of each connection:

- **Cut at the holder:** the holder counted the cut.
- **Ended in transit:** the requester saw the stream end short and the
  holder counted no cut.
- **Ended by the requester's bound:** one of the requester's own bounds
  ended the fetch and the holder counted no cut.

**The production holder's three fetches at 7,000 that were not whole:**

| Fetch | Received of 3,002,859 | Last byte at | Ended at | Longest gap between reads | What ended it |
| --- | --- | --- | --- | --- | --- |
| ns2 #2 | 1,572,864 | 283.65 s | 283.88 s | 18.9 s | in transit: the circuit was torn down |
| ns3 #0 | 2,224,404 | 378.18 s | 378.18 s | 12.7 s | in transit: the circuit was torn down |
| ns3 #1 | 1,317,292 | 262.66 s | 292.67 s | 22.1 s | the requester's 30 s gap limit |

Times are from the fetch's start.

- **ns2 #2 and ns3 #0:** each stream ended while bytes were still
  arriving. The requester's Tor closed it with reason `DESTROY`, which
  means its circuit was torn down. The holder's totals moved by no cut of
  either kind. The run did not record the holder Tor's events, so which
  hop tore the circuit down is not known. The requester's Tor gave the
  same reason after two of this run's four holder stall cuts
  (production at 5,000, ns2 #4; socket holder at 7,000, ns4 #1), so the
  reason alone does not say which end closed the stream. The holder's
  totals say it was not the holder's rules.
- **ns3 #1:** no byte arrived for 30.0 s after the last at 262.66 s, and
  the requester's 30 s gap limit ended the fetch. That limit is the
  fetch client's `body_stall`. The longest gap before it was 22.1 s.

**Whether the requester's 30 s gap limit ended any fetch:** it ended
two:

- the production holder's ns3 #1 at 7,000, above;
- the socket holder's ns6 #2 at 7,000. The holder's stall rule cut that
  connection first, 38.3 s after it was accepted. The requester read
  nothing after its last byte at 24.46 s from the fetch's start, and its
  gap limit ended the fetch 30.0 s later, at 54.46 s: 50.33 s from its
  first response byte, the time the replay reads.

It ended no fetch at 5,000. Each 600 s fetch there ended at the
requester's 600 s whole-body bound, as the holder's 600 s rule cut it.
Both stall cuts at 5,000 reached the requester before its gap limit ran
out: the production holder's as `DESTROY`, and the socket holder's as a
stream the far side ended cleanly (`END`, remote reason `DONE`).

The production holder's totals moved by served +12 and no cut at 7,000,
and by served 0, stall +1 and whole-response +14 at 5,000. The socket
holder's moved by served +13 and stall +2 at 7,000, and by stall +1 and
whole-response +14 at 5,000. The 600 s fetches reached the requester's
own 600 s body bound at the same moment.

### Each stall cut, replayed

`t` is counted from the first response byte the requester received; the
cut is the relay's end. The line is 0 before 120 s.

| Holder | Link | Fetch | Cut at | Received | Line | Below the line |
| --- | --- | --- | --- | --- | --- | --- |
| socket | 7,000 | ns4 #1 | 291.67 s | 1,719,458 | 1,072,938 | no |
| socket | 7,000 | ns6 #2 | 50.33 s | 121,200 | 0 | no |
| socket | 5,000 | ns6 #1 | 474.43 s | 1,883,860 | 2,215,188 | yes |
| production | 5,000 | ns2 #4 | 108.17 s | 481,068 | 0 | no |

- At 7,000, neither cut counts against the bar.
- At 5,000, the bar has no replay clause, so both cuts count.
- The socket holder's 5,000 cut was below the line, so `SH-15`'s rule
  would have ended that fetch too. At 5,000 bytes a second every fetch
  falls below a line of 6,250 bytes a second.
- The production holder's 5,000 cut came at 108 s, inside the start
  allowance.

Each socket-holder cut followed a 30 s wait for room on the socket. The
requester's longest time without a byte in those fetches was 17.6 s
(ns4 #1 at 7,000), 30.0 s (ns6 #2 at 7,000: its silence after the last
byte, which its gap limit ended) and 11.7 s (ns6 #1 at 5,000). In two of
the three, the requester went on receiving
while the holder waited, so the 30 s the holder waited was not a 30 s
pause in what the requester received.

### The socket holder's waits for room, beside BA-T64's at 16,384

| Run | Link | Longest | Connections with a wait ≥ 15 / 20 / 25 / 30 s |
| --- | --- | --- | --- |
| BA-T64 | unshaped | 0.7 s | 0 / 0 / 0 / 0 of 12 |
| BA-T67 | unshaped | 13.1 s | 0 / 0 / 0 / 0 of 12 |
| BA-T64 | 7,000 | 24.8 s | 8 / 2 / 0 / 0 of 11 |
| BA-T67 | 7,000 | 30.0 s | 10 / 3 / 2 / 2 of 15 |
| BA-T64 | 5,000 | 28.0 s | 9 / 3 / 2 / 0 of 11 |
| BA-T67 | 5,000 | 30.0 s | 12 / 11 / 3 / 1 of 15 |

The waits are recorded and are not part of the bar.

### Unshaped fetch times

| Holder | Median | Min | Max | Each, in seconds |
| --- | --- | --- | --- | --- |
| today's | 12.17 s | 7.23 | 35.23 | 7.23 7.85 7.88 8.13 9.88 11.87 12.46 17.70 18.25 28.79 29.47 35.23 |
| production | 7.69 s | 6.75 | 37.73 | 6.75 6.87 7.03 7.15 7.55 7.66 7.71 8.48 9.53 11.73 14.41 37.73 |
| socket | 23.78 s | 6.81 | 143.67 | 6.81 7.06 8.22 8.26 8.69 11.70 35.87 112.68 122.89 135.24 138.46 143.67 |

The socket holder's five slowest fetches overlapped in the arm's first
two minutes. Each took 110 to 145 s. On each of those connections the
holder waited for room for most of the fetch, up to 13.1 s at a time,
while the requester's gaps between reads stayed under 6 s. The holder's
own Tor read its socket slowly, on a holder VM at load 13. The other
two holders served in the same interleaved minutes with no fetch over
38 s.

## Against the bar

| Bar | Production holder | Socket holder |
| --- | --- | --- |
| Unshaped: every fetch whole | met | met |
| Unshaped: median no worse than today's 12.17 s | met: 7.69 s | missed: 23.78 s |
| 7,000: no stall cut that counts | met: no stall cut | met: two stall cuts, both above the line |
| 5,000: no stall cut | missed: one, at 108 s; accepted (Rick, 2026-12-28) | missed: one, at 474 s, below the line; accepted (Rick, 2026-12-28) |

## What it does not show

- **What made the socket holder slow unshaped.** This run cannot
  separate the holder VM's load from the socket holder's own Tor. It is
  one process and one Tor, measured once.
- **Whether the 5,000 cuts are the circuit or the buffer.** BA-T64 at
  the same size had no stall cut at 5,000 in 11 counted fetches. This
  run had one in 15 on each holder.
- **`SH-15`'s rule.** It is not built yet. The replay reads its line
  against this run's timelines, and `SH-15` gets its own acceptance run
  with the rule live.

## Captures

[`serve_target_acceptance_20261228_captures/`](serve_target_acceptance_20261228_captures/),
with `SHA256SUMS`:

- `rows.tsv`: every fetch's row, its columns named in the first line;
- `conns-socket-holder.tsv`: the socket holder's record of each
  connection (accepted, ended, outcome, bytes written, longest wait for
  room in ms, waits of at least 15, 20 and 25 s, send buffer);
- `counters-before-*` and `counters-after-*`: each holder's totals around
  each arm;
- `stall_cut_replay.tsv`, `waits_summary.tsv`, `unshaped_times.tsv`;
- `shaper_checks.txt`.

The holders' and requesters' raw outputs, each fetch's timeline, the link
samples and the scripts are kept with the estate's run data.
