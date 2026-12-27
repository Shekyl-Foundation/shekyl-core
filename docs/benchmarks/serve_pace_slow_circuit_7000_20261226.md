# The slow circuit at 7,000 bytes a second (BA-T62). Run of 2026-12-26

**State of this record: run 2026-12-26, 22:52Z to 23:30Z, both arms
stood.** It is the last item of the requester-progress round's
pre-flight read for the stall rule
([`REQUESTER_PROGRESS.md`](../design/REQUESTER_PROGRESS.md) §8 item 1),
after BA-T60
([`serve_pace_windows_20261226.md`](serve_pace_windows_20261226.md)) and
BA-T61
([`serve_pace_linux_slow_circuit_20261226.md`](serve_pace_linux_slow_circuit_20261226.md)).
It was registered before it ran, as BA-T62 in
[`BENCHMARK_ALIGNMENT.md`](../design/BENCHMARK_ALIGNMENT.md).

## What was asked

Rick, 2026-12-26: run one more arm, the link at 7,000 bytes a second,
the reader unthrottled, both holders, 12 fetches each. Record whether
fetches that could finish inside 600 s are cut, and state the stall
rule's working floor through Tor from it.

## Method

BA-T61's part (b), at one more rate; its record has the harness in
full.

- **The probe.** `shekyl-p-loopback`'s ignored tests
  `holder::serve_pace_holder` and `requester::serve_pace_requester`, all
  three programs built at #2095 `2f119b515e`. The reader is unthrottled
  (`SERVE_PACE_RATE=none`).
- **The link.** Three network namespaces for each holder on the
  requester's host, each with its own pinned Tor, one fetch at a time in
  each, so three fetches ran at once for each holder. Each namespace's
  veth pair was limited on both ends' egress to 7,000 bytes a second: a
  token bucket, burst 3,000 bytes, with a 10,000,000-byte queue that
  drops nothing. The two holders ran at the same time, each on its own
  three namespaces.
- **Arms.** On each holder an unshaped control of 12 fetches, then 12 at
  7,000 bytes a second (four in each namespace).
- **The shaper's check.** Each link moved a 3,000,000-byte plain
  transfer from its host side at 7,000 bytes a second, to pass within
  10 % with no gap of 5 s. The first check, minutes after the six Tors
  bootstrapped, moved 6,289 to 6,410 bytes a second with gaps up to
  2.30 s: one link missed the bar by 11 bytes a second while its queue
  counted 3,342,305 bytes sent in 477.1 s, 7,007 a second on the wire.
  Each link also carries its own Tor's traffic, 120 to 200 bytes a
  second when idle (measured), and the packet headers. Run again once
  the Tors' directory caches were complete, every link passed: 6,300 to
  6,408 bytes a second, gaps up to 2.11 s, each queue 3,290,161 to
  3,336,375 bytes sent, nothing dropped.
- **Added to BA-T61's harness.** Each link's byte counters, sampled
  every 10 s, so the bytes a link carried over any fetch are read
  (`link_samples.txt`).
- **Holds.** Each requester Tor recorded the XOFF and XON it sent
  (control-port `STREAM` events, and its edge info log).
- **Totals.** Each holder was one process for its whole run, its totals
  read before each arm and at least 35 s after the arm's last fetch.
- **Classes, as registered.** **Whole**, **cut at the holder**,
  **ended by the requester's own bound**, **ended in transit** (the
  requester's Tor closed the stream with `REASON=DESTROY`; run again, not
  counted) and **not reached** (no body byte; run again, not counted).
  An arm stands when at least ten of its fetches are counted.
- **Could finish inside 600 s**, decided for each fetch from its own
  row: the response's 3,002,957 bytes at the payload rate the fetch
  realised (its relay bytes over the time from its first body byte to
  its last) take less than 600 s less its time to its first body byte.
  The relay's own first byte is the SOCKS reply, so the first body byte
  is taken at the client's dial and head times.

## Environment

- **Linux holder.** A build VM: Debian 13, Linux 6.12, 16 processors.
- **Windows holder.** The estate's Windows host, its testnet node
  running and untouched.
- **Requester.** A second build VM: Debian 13, Linux 6.12, 16
  processors.
- **Tor.** Every Tor the pinned tor 0.4.9.18 (Expert Bundle 16.0.4 on
  Windows), checked against `config/tor_pins.json`.
- **Clocks.** Holder minus requester: −4 ms (±7 ms) for the Linux
  holder, +257 ms (±0.34 s) for the Windows holder.

## Results

| Link | Holder | Fetches counted | Whole | Cut at the holder: stall / whole response | Requester's bound | Ended in transit | Not reached |
|---|---|---|---|---|---|---|---|
| unshaped (control) | Linux | 12 | 12 | 0 / 0 | 0 | 0 | 0 |
| 7,000 | Linux | 12 | 10 | 2 / 0 | 0 | 0 | 0 |
| unshaped (control) | Windows | 12 | 12 | 0 / 0 | 0 | 0 | 0 |
| 7,000 | Windows | 12 | 10 | 2 / 0 | 0 | 0 | 0 |

- **Both arms stood**, every fetch counted. Nothing was run again.
- **The holders' totals reconcile.** In each arm `served` and
  `stall_cuts` moved by 12 between them, `whole_response_cuts` stayed at
  zero, and nothing else moved. Each holder's final totals, written as
  it stopped and dropped its onion, are served 22 and `stall_cuts` 2,
  the sum of its arms.
- **No requester Tor sent an XOFF or an XON**, and no circuit was
  destroyed: the control-port records and the edge logs hold none.
- **The whole fetches.** The twenty whole fetches realised 5,568 to
  6,266 bytes a second of payload and ended 491.9 to 545.9 s in. The
  longest silence the reader saw on one was 29.0 s, on the Windows
  holder, against the client's 30 s bound.
- **The cuts join uniquely.** Each holder's two stall cuts lie in one
  non-whole fetch's span each, and the two spans do not overlap, so
  unlike BA-T61's this join has one answer (`cut_join.txt`).

The four fetches cut:

| Holder | Cut at | Read by the requester | End seen by the requester | Payload realised | Link carried | Could finish inside 600 s |
|---|---|---|---|---|---|---|
| Linux | 299.7 s | 1,732,834 bytes | 343.4 s, the holder's side ended the stream | 5,469 B/s | 6,982 B/s | yes (575.5 s) |
| Linux | 417.6 s | 2,338,562 bytes, the last at 413.4 s | 443.4 s, the client's 30 s without a byte | 5,688 B/s | 6,971 B/s | yes (530.2 s) |
| Windows | 91.4 s | 852,066 bytes | 150.3 s, the holder's side ended the stream | 5,841 B/s | 6,459 B/s | yes (518.6 s) |
| Windows | 85.7 s | 786,530 bytes | 162.2 s, the holder's side ended the stream | 4,961 B/s | 5,558 B/s | no (608.9 s) |

- **Two cuts are plain.** On one fetch on each holder the circuit stayed
  up, its link carried 92 % (Windows) and 99.7 % (Linux) of 7,000 bytes
  a second, the fetch would have been whole 518.6 and 575.5 s in, and
  the stall rule cut it; the requester went on reading what Tor held and
  saw the holder's side end the stream.
- **The second Linux cut met both 30 s rules.** On the interface the
  link carried 6,965 to 7,011 bytes a second through the sample at
  412 s, and the next sample is the quiet one. The reader's last byte
  came at 413.4 s, 25.8 s into the holder's 30 s without room (that
  window opens at 387.6 s) and 4.2 s before the holder's cut, and the
  holder's end of the stream never reached it. The client's own bound,
  30 s without a byte, closed it at 443.4 s. By the registered rule it
  is a stall cut on a fetch that could finish; its circuit also stopped
  delivering before the cut. The floor does not rest on it.
- **The fourth is not counted against the floor.** Its circuit moved
  4,961 bytes a second of payload, which would take 608.9 s, 9 s over
  the bound, and its link carried 5,558 bytes a second, 79 % of the
  rate.
- **The two Windows cuts came early**, 85.7 and 91.4 s in. The requester
  went on reading what Tor held and saw the holder's side end the
  stream a minute later. The Linux cuts came at 299.7 and 417.6 s.

## What this decides

**The stall rule's working floor through Tor is above 7,000 bytes a
second of link, on both holders.** The floor stands on one stall cut on
each holder of a fetch that stayed up, on a link carrying 99.7 %
(Linux, 6,982 bytes a second) or 92 % (Windows, 6,459) of the rate, and
that could have finished inside 600 s (575.5 s and 518.6 s). None was
held by an XOFF. The second Linux cut is a stall cut by the join, and
it could have finished (530.2 s), but the circuit stopped delivering
4.2 s before the cut and the client's own bound closed it; the floor
does not rest on it. The fourth cut could not finish inside 600 s. At
10,000, as Rick read BA-T61, no circuit that stayed up on a full link
was cut. So the floor lies between 7,000 and 10,000 bytes a second of
link, about 6,000 bytes a second of payload at the lower edge.

The record does not say what held these holders. BA-T61's one sampled
fetch at 5,000 found the hold on the loopback socket between the holder
and its own Tor; no socket was sampled here.

## Not counted

- The shaper's first check, whose one link missed the bar by 11 bytes a
  second (Method).

## Not run

- Sampling the holders' sockets, as BA-T61's diagnostic fetch did.
  Registered for the Unix-socket cutover's pre-flight instead, over the
  Unix socket (`SERVE_TARGET_SOCKET.md` §10 item 2).

## Captures

[`serve_pace_slow_circuit_7000_20261226_captures/`](serve_pace_slow_circuit_7000_20261226_captures/):

- `rows.tsv`: every fetch's row (the probe's columns, `requester.rs`).
- `counters-before-*.txt`, `counters-after-*.txt`: each holder's totals
  around each arm; `stopped-linux.txt`, `stopped-windows.txt`: the final
  totals.
- `cut_join.txt`: each fetch's class, the holder's cut time and the
  requester Tor's close, per arm, with the per-arm check against the
  totals.
- `could_finish.txt`: the registered test for each 7,000 fetch.
- `link_rates.txt`: each link's carried rate over each fetch;
  `link_samples.txt`: the counters every 10 s.
- `shaper_checks.txt`: both checks, with each link's queue statistics.
- `holds.txt`: the XOFF, XON and `REASON=DESTROY` counts.
- `SHA256SUMS`.
