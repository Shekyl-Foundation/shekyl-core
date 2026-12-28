# The Unix socket at 32 KiB and 16 KiB send buffers (BA-T64). Run of 2026-12-27

**State of this record: run 2026-12-27, 19:05Z to 21:31Z, every arm
stood.** It is the cutover's choice of send buffer: BA-T63's arms over
the Unix socket again, at smaller buffers, run before the cutover's first
production commit
([`SERVE_TARGET_SOCKET.md`](../design/SERVE_TARGET_SOCKET.md) §10 item
2). It was registered before it ran, as BA-T64 in
[`BENCHMARK_ALIGNMENT.md`](../design/BENCHMARK_ALIGNMENT.md).

## What was asked

Rick, 2026-12-27, on BA-T63's result: before the cutover's first
production commit, run BA-T63's arms again over the Unix socket at send
buffers of 32 KiB and 16 KiB (unshaped, 7,000 and 5,000; 12 fetches
each). Record the longest wait for room, the cuts by each rule, and the
unshaped fetch times against 64 KiB. The cutover's acceptance bar, on the
buffer that run selects:

- at 7,000: no stall cut and no wait for room over 15 s;
- at 5,000: no stall cut, every fetch ended by the 600 s rule;
- unshaped: all whole, median time no worse than today's.

## Method

- **The holder.** `shekyl-p-loopback`'s ignored test
  `socket_holder::serve_pace_socket_holder`, as Rick's `38c8e1e7b9` left
  it. It accepts the Unix socket and runs the endpoint's own connection
  handler on it (`serve_accepted`): the head read, the response under the
  30 s stall bound and the 600 s whole-response bound, and the drain. It
  records every `write` the handler attempts and how long it waited.
- **The send buffer.** `SERVE_PACE_SEND_BUFFER` names the effective
  size. The size asked is derived from it by the endpoint's own ratio of
  effective to asked, half on Linux. It is set on each accepted socket
  before the first write and read back. Every connection read back the
  size named: 65,536, 32,768 or 16,384.
- **Three holders.** Each is its own process with its own pinned Tor, its
  onion on a Unix socket, with the serving host's `ADD_ONION` line
  (`Flags=MaxStreamsCloseCircuit,DiscardPK`, `MaxStreams=8`,
  `PoWDefensesEnabled=1`). The 65,536 holder serves the unshaped arm only,
  as the baseline.
- **The requester and the link.** BA-T63's harness
  ([`serve_pace_unix_socket_20261227.md`](serve_pace_unix_socket_20261227.md)):
  - `serve_pace_requester` with the reader unthrottled;
  - six network namespaces, each with its own pinned Tor, one fetch at a
    time in each;
  - each veth pair limited on both ends to the rate: a token bucket,
    burst 3,000 bytes, a 10,000,000-byte queue that drops nothing;
  - each link's counters sampled every 10 s;
  - each requester Tor's `STREAM` events recorded.
- **Arms.**
  - **Unshaped,** interleaved: each of the six namespaces fetched from the
    three holders in turn, twice, in an order rotated by namespace. Each
    size's 12 fetches share the same minutes of Tor.
  - **7,000, then 5,000:** the 32 KiB holder on three namespaces and the
    16 KiB holder on the other three, at the same time, 12 fetches each,
    three at a time.

  Each holder was one process for its whole run. Its totals were read
  before each arm, and at least 35 s after the arm's last fetch.
- **Classes, as registered.** BA-T62's: **whole**; **cut at the holder**
  (by the stall bound or by the 600 s whole-response bound); **ended by
  the requester's own bound**; **ended in transit** (the requester's Tor
  closed the stream with `REASON=DESTROY`; run again, not counted); **not
  reached** (no body byte; run again, not counted). An arm stands when at
  least ten of its fetches are counted.
- **The join.** Each fetch is joined to the holder connection it opened.
  A fetch that read to the holder's end is joined to a connection that
  wrote exactly its bytes. The rest are joined by the nearest start and
  end together: the dial's end against the accept, and the fetch's end
  against the connection's end. In each arm every holder connection is
  joined to exactly one fetch, and the arm's connections' outcomes equal
  the moves in the holder's totals (`fetches.txt`). A first pass joined by
  start time alone and gave one fetch ended in transit another fetch's
  connection; that pass would have left a connection unjoined.

## Environment

- **Holders.** A build VM: Debian 13, Linux 6.12, 16 processors. All
  three holders ran there.
- **Requester.** A second build VM, the same system.
- **Tor.** Every Tor was the pinned tor 0.4.9.18, checked against
  `config/tor_pins.json`.
- **Build.** Every program was built at `aba70e8f57`.
- **Clocks.** Holder host minus requester host: about 0 ms.

## The shaper's checks

The bar: each link moves a 3,000,000-byte plain transfer from its host
side at the rate, within 10 %, with no gap of 5 s (`shaper_checks.txt`).

- **At 7,000, with each Tor running.** Five links passed, at 6,321 to
  6,379 bytes a second, gaps up to 2.12 s. ns1 missed, at 6,280.
- **At 7,000, ns1 again, its Tor stopped for the check.** It passed, at
  6,681, gap 1.08 s. Its Tor was then started again and bootstrapped, and
  its recorder was started again.
- **At 5,000, every Tor stopped for the check,** as the registration set
  after BA-T63. All six passed, at 4,766 to 4,772, gaps up to 1.70 s.
  The Tors were then started again unshaped, bootstrapped, and their
  recorders started again.

## Results

| Buffer | Link | Counted | Whole | Cut: stall / 600 s | Ended in transit | Not reached (run again) |
|---|---|---|---|---|---|---|
| 65,536 | unshaped | 12 | 12 | 0 / 0 | 0 | 2 |
| 32,768 | unshaped | 12 | 12 | 0 / 0 | 0 | 2 |
| 16,384 | unshaped | 12 | 12 | 0 / 0 | 0 | 2 |
| 32,768 | 7,000 | 12 | 9 | 3 / 0 | 0 | 1 |
| 16,384 | 7,000 | 11 | 11 | 0 / 0 | 1 (a stall cut at the holder) | 0 |
| 32,768 | 5,000 | 12 | 0 | 2 / 10 | 0 | 1 |
| 16,384 | 5,000 | 11 | 0 | 0 / 11 | 1 | 2 |

The two fetches ended in transit were not run again; each arm stands
with 11 counted. The 16,384 holder's totals count one stall cut at 7,000:
the connection of the fetch ended in transit (below).

**Waits for room, counted fetches** (`waits_summary.txt`; a wait of 1 s
or more is a long wait):

| Buffer | Link | Longest | Fetches with a wait ≥ 15 / 20 / 25 s | Long waits: median, p90 | Bytes between long waits (median) |
|---|---|---|---|---|---|
| 65,536 | unshaped | 10.4 s | 0 / 0 / 0 | 4.3 s, 7.9 s | 65,536 |
| 32,768 | unshaped | 1.2 s | 0 / 0 / 0 | one long wait | — |
| 16,384 | unshaped | 0.7 s | 0 / 0 / 0 | none | — |
| 32,768 | 7,000 | 30.0 s | 12 / 11 / 5 of 12 | 5.8 s, 11.2 s | 65,280 |
| 16,384 | 7,000 | 24.8 s | 8 / 2 / 0 of 11 | 4.8 s, 7.6 s | 32,512 |
| 32,768 | 5,000 | 30.0 s | 12 / 11 / 7 of 12 | 7.9 s, 15.7 s | 65,280 |
| 16,384 | 5,000 | 28.0 s | 9 / 3 / 2 of 11 | 6.1 s, 10.5 s | 32,512 |

Over every connection, the fetch ended in transit included, the 16,384
holder's longest wait at 7,000 was 30.0 s, and 9 of 12 connections had a
wait of 15 s or more.

BA-T63's 65,536 arms over the Unix socket, for reference, were made by
the probe's earlier writer at another hour: at 7,000, 12 whole, no cut,
longest wait 28.9 s, a wait of 15 s or more on all 12, long waits median
10.3 s; at 5,000, 6 stall cuts and 6 at 600 s.

**Unshaped fetch times, whole fetches** (`unshaped_times.txt`, seconds
from the dial to the end):

| Buffer | Median | Min | Max | Each |
|---|---|---|---|---|
| 65,536 | 10.2 | 6.5 | 231.9 | 6.5 6.7 7.0 8.1 8.1 8.3 12.2 12.6 13.3 15.7 20.0 231.9 |
| 32,768 | 9.6 | 6.4 | 19.6 | 6.4 7.1 7.3 8.3 8.8 9.2 9.9 10.0 11.5 12.6 17.7 19.6 |
| 16,384 | 9.7 | 6.4 | 51.3 | 6.4 6.8 7.2 7.9 8.2 9.7 9.8 9.8 10.5 10.8 14.3 51.3 |

- The 231.9 s fetch was whole on a slow circuit, at 13,169 bytes a
  second of payload. The 65,536 holder's 10.4 s wait was on it.
- Two of each size's fetches were run again in ns3 after not being
  reached there, three at a time, one per holder. The registration has
  one fetch at a time in each namespace. Without those six, the medians
  are 8.2 s (65,536), 9.55 s (32,768) and 9.75 s (16,384), over ten
  fetches each.

**Holds.** No requester Tor sent an XOFF or an XON on the 92 streams.
Two streams closed with `REASON=DESTROY`: the two fetches ended in
transit.

**The two fetches ended in transit.**

- **16,384 at 7,000 (ns6).** The holder's write waited 30 s from 316.6 s
  and the holder cut it at 346.6 s, after 2,031,188 bytes. The requester
  read until 333.7 s, 2,029,788 bytes of body, and its Tor closed the
  stream with `REASON=DESTROY` at 350.4 s, 3.8 s after the cut. These
  logs do not say whether the circuit's failure made the pause or
  followed it.
- **16,384 at 5,000 (ns6).** The requester's Tor closed the stream with
  `REASON=DESTROY` at 303.1 s. The holder's connection ended at the same
  time, `peer-gone`, after 1,343,316 bytes.

**How the waits came.** The median run of bytes from one long wait to
the next was two fills of the socket: 65,280 bytes at 32,768, 32,512 at
16,384. Two skbs of half the buffer less 64 bytes fill it, and room is reported only
when a quarter of it or less is still unread (BA-T63). The median long
wait shrank with the buffer: at 7,000, 5.8 s at 32,768 and 4.8 s at
16,384 (BA-T63 measured 10.3 s at 65,536, with the earlier writer, at
another hour). The longest did not: at both sizes the holder found no
room for 30 s. In the 16,384 holder's stall cut, that connection's other
62 long waits had a median of 5.0 s, and the longest were 11.2, 13.0 and
13.5 s.

**The stall cuts, from both ends** (`fetches.txt`; times from the
fetch's start):

| Buffer, link, fetch | Holder's cut | Requester's last byte | Written, not delivered |
|---|---|---|---|
| 32,768, 7,000, ns1 #3 | 110.9 s | 100.9 s, 10.0 s before | 11,724 bytes |
| 32,768, 7,000, ns3 #2 | 440.6 s | 418.3 s, 22.3 s before | 111,152 bytes |
| 16,384, 7,000, ns6 #3 (ended in transit) | 346.6 s | 333.7 s, 12.9 s before | 1,400 bytes |
| 32,768, 7,000, ns1 #0 | 323.3 s | 335.3 s, 12.0 s after | none |
| 32,768, 5,000, ns1 #0 | 232.2 s | 246.4 s, 14.2 s after | none |
| 32,768, 5,000, ns1 #3 | 124.0 s | 130.6 s, 6.6 s after | none |

Two kinds. In three of the four cuts at 7,000, delivery to the requester
had stopped 10 to 22 s before the holder's cut, with bytes written that
never arrived. In the fourth, and in both cuts at 5,000, the requester
went on receiving after the cut and had every byte written.

## Against the acceptance bar

| Bar | 32,768 | 16,384 |
|---|---|---|
| 7,000: no stall cut | missed: 3 stall cuts | missed: 1 stall cut at the holder (the fetch ended in transit) |
| 7,000: no wait for room over 15 s | missed: every fetch | missed: 9 of 12 connections |
| 5,000: no stall cut | missed: 2 | met |
| 5,000: every fetch ended by the 600 s rule | missed: 10 of 12 | met: 11 of 11 counted |
| unshaped: all whole | met | met |
| unshaped: median no worse than 65,536's | 9.6 s against 10.2 s; without the six ns3 reruns, 9.55 s against 8.2 s | 9.7 s against 10.2 s; without them, 9.75 s against 8.2 s |

No size meets the 7,000 bar. 16,384 meets the 5,000 bar and 32,768 does
not. On the unshaped arm the order turns with two fetches, so twelve
fetches through Tor do not separate the three sizes. The run selects no
size against the bar as written.

## What it does not show

- **No same-hour 65,536 under a shaped link.** The 64 KiB arms at 7,000
  and 5,000 are BA-T63's, by the earlier writer, at another hour. That 32
  KiB had 3 stall cuts at 7,000 where 64 KiB had none is not a comparison
  made here.
- **A margin at 5,000.** 16,384 met the 5,000 bar with a longest wait of
  28.0 s, 2 s under the stall bound.
- **What the pauses are.** At both smaller sizes the holder found no
  room for up to 30 s. This run did not sample the holder's socket, its
  Tor or its circuits, so it does not say where the bytes waited.
- **Other systems.** Linux only. The skb size and the writability
  threshold are Linux's.

## Not counted

- The six not reached in the unshaped arm (ns3's Tor could not fetch the
  onions' descriptors until it was restarted on a fresh data directory),
  one at 32,768 and 7,000, one at 32,768 and 5,000, and two at 16,384 and
  5,000. Each was run again.
- The two fetches ended in transit, not run again.
- ns1's first check at 7,000.

## Captures

[`serve_pace_unix_sndbuf_20261227_captures/`](serve_pace_unix_sndbuf_20261227_captures/):

- `rows.tsv`: every fetch's row (the probe's columns, `requester.rs`).
- `conns-s64.tsv`, `conns-s32.tsv`, `conns-s16.tsv`: every holder
  connection (the socket holder's `CONN` columns, `socket_holder.rs`).
- `counters-before-*.txt`, `counters-after-*.txt`: each holder's totals
  around each arm; `stopped-*.txt` hold the final totals.
- `fetches.txt`: each fetch's class, its holder connection, the holder's
  cut time, the requester Tor's close, and the link and payload rates,
  per arm, with each arm's check against the totals and of the join.
- `waits_summary.txt`: the waits per holder and arm, over the counted
  fetches and over every connection. Its count of long waits "ended by
  the write that finished its piece" assumes 65,536-byte pieces of the
  buffer and is not used here.
- `waits_15s.tsv`: every wait of 15 s or more.
- `unshaped_times.txt`: each unshaped fetch's time.
- `holds.txt`: the XOFF, XON and `REASON=DESTROY` counts.
- `shaper_checks.txt`: every check, with each link's queue statistics.
- `link_samples.txt`: each link's counters every 10 s.
