# `SH-15`'s acceptance run (BA-T68). Run of 2027-01-01

**State of this record: run 2027-01-01 22:41Z to 2027-01-02 00:45Z.
Accepted, with no rerun; its alpha.14 gate is closed (Rick,
2027-01-01).** It is the acceptance run of `SH-15`, the holder's pace
line and pause limit
([`SERVE_TARGET_SOCKET.md`](../design/SERVE_TARGET_SOCKET.md) §5.5 and
§10 item 5), on `dev` at `950d1c88fb`, the merge of the pull request that
built it. The run took the next number in
[`BENCHMARK_ALIGNMENT.md`](../design/BENCHMARK_ALIGNMENT.md) after it
ran: no number was registered before it.

**Against the bar:**

- **Unshaped:** met on both holders. Every fetch that reached its holder
  was whole, with no cut.
- **Stopped reader:** met on both holders. Each of the eight fetches was
  one pause cut, 120.001 to 120.010 s after the holder's last accepted
  byte.
- **7,000:** met on Windows. **Missed on Linux, and accepted as missed,
  not as met:** one fetch of twelve was cut slow while its circuit
  stayed up.
- **5,000:** met on Linux, with no pause cut and every cut slow. Windows
  is recorded, not judged.

**Ruled (Rick, 2027-01-01):** the run is accepted with no rerun. The
Linux 7,000 line is recorded as missed and accepted, for these reasons:

- The cut fetch's requester received 4,686 bytes a second of response.
  That is below the 5,000 a whole shard in 600 s needs, so no rule could
  have let it finish.
- The longest wait for room on that connection was 9.2 s, so the cut is
  no evidence on `P`.

**The 7,000 line for later runs** (Rick, 2027-01-01): no pause cut, and
no slow cut of a fetch whose requester was receiving at least 5,000
bytes a second of response.

## What was asked

Rick, 2027-01-01 (`SERVE_TARGET_SOCKET.md` §10 item 5). The run includes
Windows, runs on the merged head, and gates alpha.14, not the merge.

- **Unshaped and at 7,000 bytes a second of link:** every fetch that
  reaches the holder is whole, with no pause or slow cut while its
  circuit stays up. Any such cut at 7,000 goes to Rick with its
  timeline, as evidence on `P`. A fetch the client's own 120 s gap limit
  ends counts as a pause.
- **At 5,000 bytes a second of link:** no pause cut, and every cut
  counted as slow or overrun. Windows is recorded, not judged.
- **A stopped reader:** unshaped, a requester that stops reading after
  262,144 bytes and keeps the connection open, four fetches per holder.
  Each is counted as one pause cut, 120 s after the holder's last
  accepted byte, give or take 2 s, and the bytes the holder had accepted
  by then are recorded.
- **At least 12 fetches** in each of the other arms, on each holder,
  with the host's load recorded.

## Method

BA-T65's harness
([`serve_pace_pause_20261228.md`](serve_pace_pause_20261228.md)), with
`SH-15` live on both holders.

- **The Linux holder:** `serve_pace_socket_holder` built `--release
  --locked` at `950d1c88fb`, with `SERVE_PACE_TARGET=unix` and
  `SERVE_PACE_SEND_BUFFER=16384`. It runs the endpoint's own connection
  handler and records every write and its wait for room.
- **The Windows holder:** the same test built on the estate's Windows
  host, with `SERVE_PACE_TARGET=tcp` (TCP loopback) and
  `SERVE_PACE_SEND_BUFFER=16384`, run as a scheduled task. The host's own
  node and its Tor ran throughout and were not touched.
- **No production node served these fetches.** Both holders are the
  socket holder.
- **The requester:** `serve_pace_requester` built at the same commit,
  with the client's bounds as shipped and `SERVE_PACE_TIMELINE` on. It
  ran in six network namespaces, each with its own pinned Tor (16.0.4,
  the hash in `config/tor_pins.json`), one fetch at a time in each. Each
  Tor's stream events were recorded.
- **The shaper:** a token bucket on both ends of each veth pair, with a
  burst of 3,000 bytes and a **shallow queue** that drops what does not
  fit: 10,000 bytes at 7,000 bytes a second, 8,000 at 5,000. These are
  BA-T65's and BA-T66's settings, not BA-T67's 10 MB queue. Each link's
  counters were sampled through the run.
- **The shaper's checks:** before each shaped arm, each link moved a
  3,000,000-byte plain transfer with its Tor stopped. At 7,000 the links
  measured 6,688 to 6,689 B/s; at 5,000, 4,776 to 4,778 B/s.
- **The arms:**
  - Unshaped: fetches alternated between the two holders across the six
    namespaces, 12 per holder.
  - Stopped reader: links unshaped, the client with
    `SERVE_PACE_STOP_AFTER=262144`; namespaces 1 and 2 fetched from the
    Linux holder and 4 and 5 from Windows, two fetches each. The relay
    held the stream for 300 s, then drained it for at most 60 s.
  - 7,000, then 5,000: namespaces 1 to 3 fetched from the Linux holder
    and 4 to 6 from Windows, four fetches each, 12 per holder.
- **A fetch that never reached its holder** (no head, a dial timeout)
  was run again, up to four times, and is not judged. Two were: one
  unshaped on Windows and one at 5,000 on Linux.
- **Joining:** each counted fetch is joined to the holder connection
  accepted nearest its start plus its dial time, within 10 s. A client
  `Stall(BodyTimeout)` counts as a pause (the client's 120 s gap limit)
  only when its last byte came at least 115 s before it ended;
  otherwise it is the client's 600 s whole-body bound.
- **Clocks:** the holder VM and the requester VM read the same clock to
  within about 15 ms. The stopped-reader times are the holder's own
  clock only.
- **Each holder's totals** were read before and after each arm, and
  match the table below.

## Environment

The Linux holder ran on a build VM and the requesters on a second. Both
are shared with other lanes. The Windows host was mining throughout.
One-minute load averages, and the Windows host's CPU:

| When | Linux holder's VM | Requesters' VM | Windows host, CPU |
| --- | --- | --- | --- |
| before unshaped | 0.16 | 4.58 | 79 % |
| after unshaped | 0.01 | 4.66 | 77 % |
| before stopped reader | 0.09 | 4.68 | 77 % |
| after stopped reader | 6.64 | 4.08 | 65 % |
| before 7,000 | 10.63 | 4.54 | 57 % |
| after 7,000 | 1.60 | 4.38 | 70 % |
| before 5,000 | 12.01 | 4.83 | 87 % |
| after 5,000 | 16.01 | 4.42 | 86 % |

The holder's VM also ran another lane's regtest end-to-end test under
that lane's claim, and the requesters' VM ran four economics
simulations.

## Results

| Holder | Arm | Fetched | Not reached | Whole at the client | Cuts at the holder |
| --- | --- | --- | --- | --- | --- |
| Linux (Unix socket) | unshaped | 12 | 0 | 12 (median 9.1 s, 5.8 to 18.5) | none |
| Windows (TCP) | unshaped | 13 | 1 | 12 (median 10.4 s, 6.4 to 16.7) | none |
| Linux | stopped reader | 4 | 0 | 0 | 4 pause |
| Windows | stopped reader | 4 | 0 | 0 | 4 pause |
| Linux | 7,000 | 12 | 0 | 11 (median 499.2 s, 492.3 to 585.7) | **1 slow, 599.0 s after accept** |
| Windows | 7,000 | 12 | 0 | 12 (median 489.7 s, 485.0 to 545.5) | none |
| Linux | 5,000 | 13 | 1 | 0 | 12 slow, 333.6 to 497.4 s after accept |
| Windows | 5,000 (recorded, not judged) | 12 | 0 | 0 | 2 slow (562.9, 595.0 s), 1 overrun (600.7 s); 9 whole at the holder (577.6 to 601.0 s) |

- No arm had a pause cut except the stopped reader.
- At 5,000 every Linux client read `Truncated`, with 1,327,060 to
  2,342,612 bytes accepted at the holder. The replay of BA-T64 put the
  Unix slow cuts at 366.4 to 463.4 s (§5.5); these came at 333.6 to
  497.4 s.
- At 5,000 every Windows client ended at its 600 s bound, 607 to 648 s
  after its start, while the holder had written nine of the twelve
  whole: the lead of §5.5, "The lead".

### The stopped reader

Each requester read 262,144 bytes of response and then nothing, with
its connection open.

| Holder | Fetch | Cut after the last accepted byte | Bytes accepted |
| --- | --- | --- | --- |
| Linux | ns1, 1 | 120.001 s | 2,768,852 |
| Linux | ns1, 2 | 120.001 s | 2,801,364 |
| Linux | ns2, 1 | 120.002 s | 2,441,172 |
| Linux | ns2, 2 | 120.002 s | 2,522,964 |
| Windows | ns4, 1 | 120.010 s | 2,883,668 |
| Windows | ns4, 2 | 120.005 s | 2,883,668 |
| Windows | ns5, 1 | 120.003 s | 2,949,204 |
| Windows | ns5, 2 | 120.002 s | 2,818,132 |

- **The holder had handed off 2.44 to 2.95 MB** of the 3,002,943-byte
  response (an 84-byte head and the body) when the requester had read
  262,144 bytes, on an unshaped link. The Windows holder that accepted
  2,949,204 was 53,739 bytes short of writing the whole response. So `served_count`, which moves
  when a response has been written whole, can count a shard whose
  requester read only part of it. This lead is far larger than the
  315,153 to 347,025 bytes BA-T66 measured at 5,000 bytes a second.
  Where the unread bytes sat, in which Tor or which buffer, was not
  measured (`SERVE_TARGET_SOCKET.md` §5.5, "The lead").
- Each cut's two times are the holder's own clock: its last write call
  against the last one that accepted more than 0 bytes.
- Every client ended by its own 120 s gap limit, 123 to 147 s after its
  start.
- The Linux relays drained every accepted byte. The Windows relays were
  still reading, at about 42 KB/s, when their 60 s drain ran out,
  178,256 to 196,176 bytes short. The drain's 60 s is the probe's limit;
  it says nothing about where those bytes were.

### The 7,000 slow cut

Linux, namespace 2, its second fetch (holder connection 22):

- **The cut.** The holder cut it slow 598.96 s after accept, with
  2,981,716 of the response's 3,002,943 bytes accepted.
- **Its margin over the line.** The line is `3,000,000 × (t − 120) /
  480` bytes, `t` counted from the first write. The fetch stayed above
  it until the last seconds, the margin shrinking: 755 KB at 125 s, 231
  KB at 450 s, 104 KB at 544 s, 44 KB at 574 s, and 9 bytes below at
  597.08 s, where it was cut. The last two writes waited 3.4 s and
  3.1 s.
- **Its longest wait for room was 9.2 s** (9,238 ms, about 360 KB in).
- **The client.** The relay received 2,828,106 bytes. The client ended
  at its 600 s whole-body bound, 603.5 s after its start. Its longest gap
  was 4.9 s, so the circuit stayed up and this was not the gap limit.
- **It could not have finished.** The response came at 4,686 bytes a
  second, so the whole of it needed about 640 s. Without the line, the
  600 s bound would have ended it about 3 s later.
- **The link.** Namespace 2 carried 3,726,299 bytes at 6,193 B/s on
  average. Its queue sat at its limit and dropped 2,967 packets, where
  a typical fetch at 7,000 dropped 200 to 300. The next fetch on the
  same link dropped 1,754 and was whole at 585.7 s. Each fetch's
  response rate follows its loss (`link-7000.tsv`). This is evidence on
  the slow line and on the shallow queue's loss, not on `P`.

## Disclosures

- **Socket holders only.** No production node served these fetches.
- **The shallow queue.** The shaped arms dropped what did not fit, as in
  BA-T65 and BA-T66; the 7,000 loss above comes with that choice.
- **Numbered after the run.** BA-T68 was registered when the run was
  written up, not before it ran.
- **Retried fetches.** The two fetches that never reached a holder were
  run again, and the retries are counted.
- **Smoke fetches, not counted:** one ad hoc fetch on Linux and one
  driver smoke per holder, each a pause cut 120.001 to 120.005 s after
  the last accepted byte.

## Evidence

The raw records (every requester log and timeline, both holders' write
logs and connection tables, each link's samples, the driver's log and
scripts) are in the estate record. The files this record's figures come
from are in
[`serve_sh15_acceptance_20270101_captures/`](serve_sh15_acceptance_20270101_captures/):

- `report.txt` and `fetches.tsv`: each fetch, its holder connection and
  both ends' outcomes, as the analysis wrote them.
- `link-7000.tsv` and `link-5000.tsv`: each shaped fetch's response
  rate, its link's rate and the link's drops.
- `waits-22.tsv`: the cut 7,000 fetch's writes at the holder, one a
  line: UTC in milliseconds, the wait for room in milliseconds, the
  bytes the write accepted, the response bytes accepted so far.
- `timeline-l16-7000-ns2-f2-t1-0.tsv`: its arrival at the requester's
  relay: milliseconds since the first response byte, the response bytes
  received so far.
- `slowcut-ns2-tc.txt`: its link's samples: UTC in milliseconds, bytes
  sent, packets dropped, the queue's backlog.
