# The holder's waits for room over a Unix socket (BA-T63). Run of 2026-12-27

**State of this record: run 2026-12-27, 14:47Z to 17:04Z, every arm
stood.** It is the Unix-socket cutover's diagnostic: BA-T61's diagnostic
fetch, repeated over a Unix socket, run before the cutover's first
production commit
([`SERVE_TARGET_SOCKET.md`](../design/SERVE_TARGET_SOCKET.md) §10 item
2). It was registered before it ran, as BA-T63 in
[`BENCHMARK_ALIGNMENT.md`](../design/BENCHMARK_ALIGNMENT.md).

## What was asked

Rick, 2026-12-27: the Unix-socket diagnostic runs first, on a test-only
Unix listener in the probe, before the cutover's first production
commit. Record the holder's longest wait for room and whether any wait
approaches 30 s at 5,000 and 7,000 bytes a second of link. The cutover
pull request then repeats the 7,000 arm on its build as acceptance.

## Method

This is the writer that produced the run of 2026-12-27. The holder in the
tree now runs the endpoint's connection handler
(`SERVE_TARGET_SOCKET.md` §10 item 2).

- **The holder.** `shekyl-p-loopback`'s ignored test
  `socket_holder::serve_pace_socket_holder`. The endpoint cannot bind a
  Unix socket before the cutover, so this holder writes the response
  itself:
  - The bytes are production's, from `serve_one_in_memory`.
  - The rule is the endpoint's own constants (`shekyl_p_serve::serve::stall_rule`):
    - the head is read within 30 s;
    - the response is written as the head, then 65,536-byte pieces;
    - each `write` is cut after 30 s without room;
    - the whole is cut after 600 s;
    - the drain runs after a whole response.
  - The send buffer is `SH-Q4`'s: 65,536 bytes effective, half of it
    asked on Linux. It is set on each accepted socket before the first
    write and read back.
  - The holder records every `write` with how long it waited.
- **Its Tor.** The pinned binary, run as the holder's child, with the
  serving host's `ADD_ONION` line (`Flags=MaxStreamsCloseCircuit,DiscardPK`,
  `MaxStreams=8`, `PoWDefensesEnabled=1`). The onion's target is the Unix
  socket `unix:<dir>/s.sock`.
- **The control.** The same holder, as a second process with its own
  Tor, its onion on a TCP loopback port. The writer and buffer are the
  same, so only the socket differs.
- **The requester and the link.** BA-T62's harness
  ([`serve_pace_slow_circuit_7000_20261226.md`](serve_pace_slow_circuit_7000_20261226.md)):
  - `serve_pace_requester` with the reader unthrottled.
  - Three network namespaces for each holder, each with its own pinned
    Tor, one fetch at a time in each.
  - Each veth pair limited on both ends to the rate: a token bucket,
    burst 3,000 bytes, a 10,000,000-byte queue that drops nothing.
  - Each link's counters sampled every 10 s.
  - Each requester Tor's `STREAM` events recorded, XOFF and XON among
    them.
- **Arms.** On each holder, one after another:
  - an unshaped control of 12 fetches;
  - 12 fetches at 7,000 bytes a second;
  - 12 fetches at 5,000 bytes a second.

  Fetches ran three at a time. Each holder was one process for its whole
  run. Its totals were read before each arm, and at least 35 s after the
  arm's last fetch.
- **Classes, as registered.** These are BA-T62's:
  - **whole**;
  - **cut at the holder** (stall, or the whole response);
  - **ended by the requester's own bound**;
  - **ended in transit**: the requester's Tor closed the stream with
    `REASON=DESTROY`. Run again, not counted.
  - **not reached**: no body byte. Run again, not counted.

  An arm stands when at least ten of its fetches are counted.
- **The join.** Each fetch is joined to the holder connection it opened.
  A fetch that read to the holder's end (whole, or truncated where the
  holder's end reached it) is joined to the connection that wrote exactly
  its bytes; that is 63 of the 76 fetches. Every other fetch is joined by
  the nearest dial time. Each arm's joined outcomes equal the moves in
  the holder's totals (`fetches.txt`).
- **What is reported.** For each arm on each holder:
  - the longest wait for room;
  - how many waits were 15, 20 and 25 s or more;
  - the stall cuts;
  - the fetches whole.

  No bar was set for "approaches 30 s". The waits are the result, stated
  against the stall bound.

## Environment

- **Holders.** A build VM: Debian 13, Linux 6.12, 16 processors. Both
  holders ran there, each with its own Tor.
- **Requester.** A second build VM, the same system.
- **Tor.** Every Tor was the pinned tor 0.4.9.18, checked against
  `config/tor_pins.json`.
- **Build.** Every program was built at `4280bbdcea`.
- **Clocks.** Holder host minus requester host: about +15 ms.

## The shaper's checks

The bar: each link moves a 3,000,000-byte plain transfer from its host
side at the rate, within 10 %, with no gap of 5 s (`shaper_checks.txt`).

- **At 7,000.** All six links passed before the arms: 6,344 to 6,388
  bytes a second, gaps up to 2.24 s.
- **At 5,000, first check** (before the arms). All six links missed the
  4,500 bar, at 4,455 to 4,485 bytes a second, while each queue carried
  about 5,000 bytes a second on the wire.
  - A link carries more than the transfer: its packet headers (the
    transfer counted 3.29 to 3.31 MB on each queue at 7,000), and its
    own Tor's traffic.
  - At 5,000 that leaves the 10 % bar about 45 bytes a second of room.
- **At 5,000, second check** (after the 7,000 arms). Five links passed,
  at 4,544 to 4,626 bytes a second, with gaps up to 3.47 s. ns3 missed,
  at 4,404, its queue counting 3,408,937 bytes in 681.2 s (5,004 bytes a
  second on the wire). The extra 100 KB or so over the other links was
  its Tor's traffic.
- **At 5,000, third check.** ns3 alone, its Tor still running, missed
  again at 4,473.
- **At 5,000, fourth check.** ns3 alone, with its Tor stopped for the
  check, passed: 4,770 bytes a second, longest gap 1.51 s.
  - Its Tor was then started again unshaped and bootstrapped, and its
    recorder was started again. The link was shaped for the arm.
  - ns3 is the only link that passed with its Tor stopped. The other
    five passed with their Tors running.

The registration has both holders run at the same time. The controls and
the 7,000 arms did: both began at 14:47:38Z, and the TCP holder's
finished at 15:23Z, the Unix holder's at 15:33Z. The 5,000 arms ran one
after the other. The TCP holder's ran 15:54Z to 16:06Z, on the three
links that had passed. The Unix holder's ran 16:17Z to 17:04Z, after
ns3's fourth check. The holders are separate processes, and their
fetches share no link.

## Results

| Link | Holder | Fetches counted | Whole | Cut at the holder: stall / whole response | Ended in transit (run again) | Not reached (run again) |
|---|---|---|---|---|---|---|
| unshaped (control) | Unix | 12 | 12 | 0 / 0 | 0 | 1 |
| unshaped (control) | TCP | 12 | 12 | 0 / 0 | 0 | 0 |
| 7,000 | Unix | 12 | 12 | 0 / 0 | 1 | 1 |
| 7,000 | TCP | 12 | 7 | 5 / 0 | 0 | 0 |
| 5,000 | Unix | 12 | 0 | 6 / 6 | 0 | 1 |
| 5,000 | TCP | 12 | 0 | 12 / 0 | 0 | 0 |

No fetch fell in the class "ended by the requester's own bound".

**The waits for room**, over the counted fetches' connections
(`waits_summary.txt`; every wait of 15 s or more is in `waits_15s.tsv`):

| Link | Holder | Longest wait | Waits ≥ 15 / 20 / 25 s | Fetches with such a wait | Median and 90th percentile of the waits ≥ 1 s |
|---|---|---|---|---|---|
| unshaped | Unix | 0.8 s | 0 / 0 / 0 | 0 / 0 / 0 | none ≥ 1 s |
| unshaped | TCP | 1.1 s | 0 / 0 / 0 | 0 / 0 / 0 | 3 waits, 1.1 s |
| 7,000 | Unix | 28.9 s | 82 / 24 / 2 | 12 / 10 / 2 | 10.3 s, 16.8 s (531 waits) |
| 7,000 | TCP | 30.0 s (cut) | 186 / 124 / 31 | 12 / 12 / 11 | 20.3 s, 25.5 s (236 waits) |
| 5,000 | Unix | 30.0 s (cut) | 167 / 82 / 25 | 12 / 11 / 11 | 13.9 s, 22.4 s (411 waits) |
| 5,000 | TCP | 30.0 s (cut) | 48 / 32 / 20 | 12 / 12 / 12 | 21.0 s, 30.0 s (54 waits) |

- **Every arm stood**, with 12 fetches counted on each holder at each
  rate. These were run again:
  - At 7,000 on the Unix holder, one fetch was ended in transit. The
    requester's Tor closed it with `REASON=DESTROY` 197.4 s in. The
    holder had written 1,179,604 bytes, and it saw the peer go 174.5 s
    in. The fetch run in its place was whole, with a longest wait of
    26.5 s.
  - Three fetches were not reached, one in each Unix arm, and each run
    again whole or counted:
    - In the control, the holder accepted a connection, but no head came
      within 30 s, and the requester's dial bound ended it at 60 s.
    - At 7,000, the dial bound ended a fetch with no holder connection.
    - At 5,000, the holder accepted a connection, but no head came
      within 30 s.
- **The holders' totals reconcile.** In every arm, the outcomes of the
  arm's connections equal the moves in the holder's totals.

  | Holder | Connections | Served | `stall_cuts` | `whole_response_cuts` | Peer gone | No head |
  |---|---|---|---|---|---|---|
  | Unix | 39 | 24 | 6 | 6 | 1 | 2 |
  | TCP | 36 | 19 | 17 | 0 | 0 | 0 |

  The holders wrote these totals as they stopped.
- **Every connection's send buffer read back 65,536 bytes.**
- **No requester Tor sent an XOFF or an XON** on any of the 76 streams
  to the two onions (`holds.txt`). Apart from the one fetch ended in
  transit, no circuit was destroyed.
- **The whole fetches at 7,000.**

  | Holder | Payload realised | Link carried | Ended |
  |---|---|---|---|
  | Unix | 5,806 to 6,152 B/s | 6,808 to 7,001 B/s | 490.1 to 520.0 s in |
  | TCP | 5,982 to 6,229 B/s | 6,909 to 6,998 B/s | 486.4 to 519.1 s in |
- **At 5,000, no fetch could be whole.** The registration expected this:
  3,002,957 bytes cannot reach the reader inside 600 s at the payload
  the Unix holder's links realised, 4,131 to 4,430 bytes a second
  (3,957 to 4,490 on the TCP holder's).
  - On the Unix holder, six fetches reached the holder's 600 s bound.
    It had written 2,752,468 to 2,818,004 bytes, and the reader had
    taken 2,576,420 to 2,656,896.
  - The other six were stall cuts, 157 to 613 s in, after 720,852 to
    2,555,860 bytes.
  - On the TCP holder, all twelve were stall cuts, 89 to 177 s in,
    after 589,908 to 983,124 bytes.
- **Three TCP cuts reached the requester as its own 30 s bound.** All
  three were on one requester namespace:

  | Fetch | Reader's last byte | Holder's cut | Requester's end |
  |---|---|---|---|
  | 7,000, the first | 272.8 s | 293.4 s | 302.8 s |
  | 7,000, the third | 340.0 s | 361.6 s | 370.0 s |
  | 5,000, the second | 137.0 s | 120.6 s | 167.0 s |

  - In each, the requester's end was its client's 30 s without a byte.
  - The holder had written 145 to 262 KB more than the reader received,
    and the holder's end of the stream never reached the reader.
  - By the registered rule each is a stall cut, as BA-T62's second Linux
    cut was. The counts stand.

## How the Unix socket made room

Every long wait on the Unix holder spanned one 65,536-byte piece:
- Each piece went in as 65,408 bytes at once. Its last 128 bytes waited.
- When room came, those 128 bytes went in. The next piece's 65,408 bytes
  followed within about 0.07 ms.
- So room came back all at once, when the reader had taken nearly the
  whole piece.
- At 7,000, all 531 waits of 1 s or more ended this way, and the bytes
  accepted from one long wait to the next had a median of 65,536.
- At 5,000, 399 of 411 ended this way. The other 12 were the six stall
  cuts and the six waits cut by the 600 s bound.

Linux's Unix stream socket accounts for this (net/unix/af_unix.c at
v6.12, read 2026-12-27):
- `unix_stream_sendmsg` caps each skb at half the send buffer less 64
  bytes, 32,704. A piece goes in as two skbs, 65,408 bytes.
- `unix_writable` reports room only when the write memory charged is at
  most a quarter of the send buffer.
- An skb's charge is released only when the reader has consumed all of
  it.

So the holder hears of room only when its Tor has read both skbs.

This reading is the source's. No socket was sampled in this run.

The median wait is close to the time one piece takes at the payload
these fetches realised:
- 7,000: 10.3 s, against 65,408 bytes at about 6,000 bytes a second,
  10.9 s.
- 5,000: 13.9 s, against 65,408 bytes at about 4,370, 15.0 s.

The longer waits, to 28.9 s and 30 s, are pieces the holder's Tor took
longer to read.

Over TCP loopback the cycle is 131,072 bytes (the median accepted between
long waits). Room is found at the holder's next probe of a closed window,
as BA-T61 found.

## What this decides

**Over the Unix socket, waits approach 30 s at both rates.**

- **At 7,000 bytes a second of link:**
  - The longest wait was 28.9 s, under the 30 s bound by 1.1 s, and no
    fetch was cut.
  - Two fetches each had one wait of 25 s or more, and ten had one of
    20 s or more.
- **At 5,000:**
  - Waits reached 30 s, and six fetches were stall cuts.
  - Eleven fetches had a wait of 25 s or more.

**What the expectation got wrong.** The registered expectation was that
over the Unix socket the longest wait would follow the longest gap in
Tor's reads, which BA-T61 put at up to 15 s. It was not met. Each wait is
the time Tor takes to read a whole piece at circuit pace (above), plus
the gaps in those reads.

**The window-probe hold is gone.** Over the Unix socket, no fetch was cut
at 7,000. On the TCP loopback control, at the same rate, at the same
time, five of twelve were.

**What it does not show:**
- **No floor.** It shows no floor at 7,000: twelve fetches, and a longest
  wait 1.1 s under the bound.
- **No comparison with BA-T62's cuts.** The control's 5 of 12 cuts at
  7,000 cannot be set beside BA-T62's 2 of 12 on the Linux holder. That
  endpoint asked 64 KiB on the listener, 131,072 bytes effective. This
  control has 65,536, the size `SH-Q4` ruled.

## Not counted

- The fetch ended in transit and the three not reached (Results). Each
  was run again.
- The shaper's failed checks at 5,000 (The shaper's checks).

## Not run

- Sampling the holder's socket. The account of how room came back rests
  on the waits and the kernel source, not on a socket sample.
- A Unix-socket holder on macOS or FreeBSD. This run is Linux only. The
  skb size and the writability threshold above are Linux's.

## Captures

[`serve_pace_unix_socket_20261227_captures/`](serve_pace_unix_socket_20261227_captures/):

- `rows.tsv`: every fetch's row (the probe's columns, `requester.rs`).
- `conns-unix.tsv`, `conns-tcp.tsv`: every holder connection (the
  socket holder's `CONN` columns, `socket_holder.rs`).
- `counters-before-*.txt`, `counters-after-*.txt`: each holder's totals
  around each arm (`7000t` is the rerun of the fetch ended in transit).
  `stopped-unix.txt` and `stopped-tcp.txt` hold the final totals.
- `fetches.txt`: each fetch's class, its holder connection, the holder's
  cut time, the requester Tor's close, and the link and payload rates,
  per arm, with each arm's check against the totals.
- `waits_summary.txt`: the waits per holder and rate, over the counted
  fetches and over every connection.
- `waits_15s.tsv`: every wait of 15 s or more.
- `holds.txt`: the XOFF, XON and `REASON=DESTROY` counts.
- `shaper_checks.txt`: every check, with each link's queue statistics.
- `link_samples.txt`: each link's counters every 10 s.
- `SHA256SUMS`.
