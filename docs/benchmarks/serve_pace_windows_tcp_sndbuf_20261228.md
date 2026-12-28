# Windows over TCP at 16,384 and 65,536 (BA-T66). Run of 2026-12-28

**State of this record: run 2026-12-28, 03:31Z to 05:09Z; every arm
stood.** It measures the serving host on Windows, which stays on TCP
loopback (`SH-5`), at the send buffer the cutover takes, 16,384 bytes,
and at today's 65,536
([`SERVE_TARGET_SOCKET.md`](../design/SERVE_TARGET_SOCKET.md) §10 item
2). It was registered before it ran, as BA-T66 in
[`BENCHMARK_ALIGNMENT.md`](../design/BENCHMARK_ALIGNMENT.md).

## What was asked

Rick, 2026-12-27: "Start the Windows-over-TCP measurement now, as you
proposed, at 16,384 and 65,536: the waits for room, the cuts, and how
many bytes the kernel accepts past the ask."

## Method

- **The holders.** `shekyl-p-loopback`'s ignored test
  `socket_holder::serve_pace_socket_holder`, built for Windows: it
  accepts TCP on loopback and runs the endpoint's connection handler
  (`serve_accepted`) with the stall rule as shipped (30 s) and the 600 s
  whole-response rule. It records every `write`, how long it waited for
  room, and the bytes it accepted. Two holders, each its own process
  with its own pinned Tor (control on a loopback port, cookie
  authentication), at 16,384 and at 65,536 bytes effective. Each sets
  the size on every accepted socket with `EffectiveSendBuffer::apply` and
  reads it back; Windows keeps the size asked, and every connection read
  back the size named.
- **The requesters and links.** BA-T65's: `serve_pace_requester` with
  the reader unthrottled and the client's own bounds as shipped (30 s
  gap, 600 s body); six network namespaces on a build VM, each with its
  own pinned Tor; each veth pair limited on both ends by a token bucket,
  burst 3,000 bytes, a queue of the burst and one second of the link
  that drops the rest; each link's counters sampled every second.
- **Arms.**
  - **Unshaped,** interleaved: each namespace fetched from the two
    holders in turn, twice, the order alternating by namespace, so each
    size's 12 fetches share the same minutes of Tor.
  - **7,000 (queue 10,000), then 5,000 (queue 8,000):** the 16,384
    holder on ns1 to ns3, the 65,536 holder on ns4 to ns6, at the same
    time, four fetches in each namespace, one at a time.
- **Refills.** A wait for room is a `write` that waited 100 ms or more.
  The first fill is the bytes accepted before the first such wait; a
  refill is the bytes accepted from one such wait to the next. Each is
  reported less the size asked.
- **The join.** Exact bytes first, then the dial end against the
  accept, with a 120 s cap. On Windows a connection the holder counts
  whole can be a fetch the client did not get whole, so whole is not
  required on both sides.

## Environment

- **Holders.** The estate's Windows host, Windows Server 2025. It was mining
  throughout, with its own node and Tor running; neither was touched.
- **Requester.** A build VM: Debian 13, Linux 6.12.
- **Tor.** Every Tor was the pinned tor 0.4.9.18; the Windows `tor.exe`
  checked against `config/tor_pins.json` before the build.
- **Build.** The holders at `c57ac570e1`; the requester at `186ccc1ba9`
  (the requester did not change between them).
- **Clocks.** Holder host minus requester host: −250 ms, the median of
  the accepts against the dial ends of the whole fetches.

## The shaper's checks

BA-T64's bar, each link within 10 % of its rate with no gap of 5 s, the
Tors stopped for the checks:

- **7,000 through 10,000:** all six at 6,688 to 6,689 bytes a second,
  longest gap 2.38 s.
- **5,000 through 8,000:** all six at 4,777 to 4,778, longest gap 2.12 s.

## Results

| Size | Arm | Fetches | Whole | Stall cuts | Whole-response cuts | Longest wait | Waits of 15 / 20 / 25 / 30 s |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 16,384 | unshaped | 12 | 12 | 0 | 0 | 1.01 s | 0 / 0 / 0 / 0 |
| 65,536 | unshaped | 12 | 12 | 0 | 0 | 0.89 s | 0 / 0 / 0 / 0 |
| 16,384 | 7,000 | 12 | 12 | 0 | 0 | 16.23 s | 1 / 0 / 0 / 0 |
| 65,536 | 7,000 | 12 | 11 | 0 | 0 | 14.78 s | 0 / 0 / 0 / 0 |
| 16,384 | 5,000 | 12 | 0 | 0 | 0 | 22.53 s | 139 / 6 / 0 / 0 |
| 65,536 | 5,000 | 12 | 0 | 0 | 2 | 23.09 s | 169 / 6 / 0 / 0 |

- **Unshaped fetch times:** median 10.5 s at 16,384 (5.8 to 13.2) and
  9.6 s at 65,536 (7.9 to 13.0).
- **At 7,000:** fetch times median 480.9 s at 16,384 and 481.5 s at
  65,536. The 65,536 fetch not whole ended in transit: its circuit was
  destroyed (`REASON=DESTROY`) after 340,632 bytes. It was not run
  again, and the arm stands with 11 counted.
- **At 5,000:** every fetch ended at the client's own 600 s body bound,
  2.65 to 2.68 MB received. Every connection had waits of 15 s or more;
  at 16,384, 6 connections reached 20 s, and at 65,536, 4. No wait
  reached 25 s.
  - **The 16,384 holder finished writing every response,** in 575.8 to
    590.3 s, and counts all 12 whole.
  - **The 65,536 holder** finished 10 and cut 2 at 600 s, 2,883,668
    and 2,949,204 bytes written.
  - **Written and not delivered** at each 5,000 fetch's end: 315,153 to
    347,025 bytes at 16,384, and 326,607 to 502,964 at 65,536. These
    bytes sat between the holder and the requester: in the holder's
    send buffer, Tor's socket and Tor's circuit.
- **Every fetch dialled joined its connection, once.** One fetch at
  65,536 and 5,000 did not reach the holder (its dial timed out) and
  was run again.

**Bytes accepted past the size asked:**

| Size | Arm | First fill less the ask | Refills less the ask: median | Largest |
| --- | --- | --- | --- | --- |
| 16,384 | unshaped | 114,772 | 49,152 | 835,584 |
| 16,384 | 7,000 | 114,772 | 49,152 | 114,688 |
| 16,384 | 5,000 | 114,772 | 49,152 | 114,688 |
| 65,536 | unshaped | 65,620 | 0 | 589,824 |
| 65,536 | 7,000 | 65,620 | 0 | 65,536 |
| 65,536 | 5,000 | 65,620 | 0 | 65,536 |

The first fill is the same on every connection: the head and two
65,536-byte pieces of the response (131,156 bytes) went before the first
wait. On a shaped link, a refill was one piece, 65,536 bytes, and never
more than two. "Accepted" counts what left the holder's `write`: on
loopback that includes what Tor read off its socket, not only the
kernel's buffer.

## Against §4.2

§4.2 measured TCP loopback on Windows against a lab peer reading 5,000
bytes a second: refills of 2,097,152 and 2,359,296 bytes past 65,536,
and a wait of 213.8 s. Through Tor, at 5,000 bytes a second of link,
the largest refill was 65,536 bytes past 65,536 and the longest wait
23.09 s. The lab peer is not what Tor does on Windows.

## Against the cutover's bar

The bar is the cutover's, on the Unix socket (§10 item 3). On Windows,
at 16,384: at 7,000 no stall cut, and every fetch whole; at 5,000 no
stall cut; unshaped all whole, median 10.5 s against 9.6 s at 65,536.
Twelve unshaped fetches through Tor do not separate the two sizes.

## What it does not show

- **The ask's own effect on room.** Through Tor the room the holder
  found followed the circuit, not the buffer: the waits and refills were
  close at the two sizes.
- **Other Windows machines.** One host, mining.
- **The bytes inside Windows.** The holder sees what its `write`
  accepted; how much the kernel held and how much Tor had read is not
  separated.

## Not counted

- The 65,536 fetch at 7,000 that ended in transit.
- The fetch at 65,536 and 5,000 whose dial timed out; it was run again.

## Captures

[`serve_pace_windows_tcp_sndbuf_20261228_captures/`](serve_pace_windows_tcp_sndbuf_20261228_captures/):

- `rows.tsv`: every fetch's row (`requester.rs`'s columns).
- `conns-16384.tsv`, `conns-65536.tsv`: every connection (the `CONN`
  columns, `socket_holder.rs`).
- `holder-info-*.txt`: each holder's target, send buffer and stall rule.
- `counters-<size>-before-<arm>.txt`, `counters-<size>-after-<arm>.txt`:
  each holder's totals around each arm; `stopped-*.txt` the final ones.
- `fetches.txt`: each fetch's class, bytes, time, client gap, its
  connection, the bytes written and not delivered, and its longest wait.
- `summary.txt`: per size and arm, the classes, the holder's totals,
  the join, the waits, the times, the fills and refills, and each fetch
  not whole.
- `fills.tsv`: each connection's first fill and refills, less the ask.
- `waits_15s.tsv`: every wait of 15 s or more (times in the holder's
  clock, ms).
- `shaper_checks.txt`: the checks, with each link's queue statistics.
- `link_samples_10s.txt`: each link's counters every 10 s.
