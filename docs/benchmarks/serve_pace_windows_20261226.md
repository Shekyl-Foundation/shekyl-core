# The Windows holder's slow fetches (BA-T60). Run of 2026-12-26

**State of this record: run 2026-12-26, 14:42Z to 15:59Z, every arm
stood.** It is item 1 of the requester-progress round's pre-flight
([`REQUESTER_PROGRESS.md`](../design/REQUESTER_PROGRESS.md) §8), the
first of its two runs, and the gate for `RQP-Q3` (Rick, 2026-12-26). It
was registered before it ran, as BA-T60 in
[`BENCHMARK_ALIGNMENT.md`](../design/BENCHMARK_ALIGNMENT.md).

## What was asked

Is a fetch from a Windows holder cut when the requester reads slowly
through real Tor, and when? At paces of 5,000, 10,000, 20,000 and
70,000 bytes a second and unthrottled, at least ten fetches each: the
holder's `stall_cuts` and `whole_response_cuts` before and after each
pace, and what the requester saw (whole or cut, at what byte and time).

## Method

- **Holder.** `shekyl-p-loopback`'s ignored test `serve_pace_holder`
  (shekyl-core #2087 at `bf14fa3b6d`, release). It runs production's
  `PersonaServingHost`. The host binds the endpoint on its own serving
  runtime and launches the persona's Tor from the pinned Windows
  `tor.exe`, which the pin checks before the launch. It serves one shard
  of 300 transactions with exactly `W` = 3,000,000 bytes of good from a
  real body store. The frame is 3,001,503 bytes, and the response body
  with its 1,356-byte envelope is 3,002,859. Three things are the
  probe's own: the ephemeral test receipt key, a one-shard serve-set,
  and a daemon tip stamped at a fixed height (no node is read). The
  holder said it was ready only once its own instance confirmed that the
  directories held the onion's descriptor, 100 s after start. It read
  the endpoint's nine totals on demand, and it logged the time of every
  move of a total.
- **Requester.** `serve_pace_requester`, same commit, release.
  - The client is production's `PFetchClient` at `Timeouts::DEFAULT`,
    with dial 60 s, head 30 s, body stall 30 s and body total 600 s.
    It verifies every segment against the shard's rows and the
    countersignature against the holder's key.
  - Each fetch dials a relay of its own on loopback. The relay passes
    the SOCKS conversation to the requester's pinned Tor untouched, so
    each fetch takes its own circuit.
  - The relay handed the client Tor's bytes on a cumulative deadline
    from its own start: byte `sent` was due at `sent / rate`, read in
    steps of a tenth of a second's bytes, from a socket to Tor with a
    16,384-byte receive buffer. A silence was spent later as a burst of
    about `dial × rate` bytes.
  - The relay's counts are what the requester saw: bytes handed over,
    first and last byte, the end, and the longest gap between reads.
    On these rows that gap is the dial. The probe now waits one step
    after each response write and does not bank a silence, and its
    `longest_gap` starts at the first response byte, after the SOCKS
    replies. The Linux run uses that pace. These rows are this clock.
- **Arms.** The arms ran one after another, the control first. Each was
  12 fetches, three at a time. The holder's totals were read before an
  arm and 35 s after its last fetch ended. The holder was one process
  for the whole run.
- **Joining the cuts to fetches.** The endpoint keeps no per-request
  record of a cut (invariant 5), so each move of `stall_cuts` in the
  holder's log is joined to the cut fetch whose span holds it. Where two
  cut fetches overlap, the one that started first takes it. This
  attribution is the record's, not the endpoint's. The per-arm totals
  need no join.

## Environment

- **Holder.** The estate's Windows host: Windows Server 2025 Datacenter
  (10.0.26100), a virtual machine with 8 logical processors and 15.9 GB.
  Its testnet node ran beside the probe throughout, mining (79 % CPU
  load), and was not touched. Its process and its own Tor were the same
  before and after. The probe's directory was under the running
  account's profile: the persona's Tor refuses a root another account
  can write.
- **Requester.** A build VM: Debian 13, Linux 6.12, 16 processors.
- **Tor.** Both ends ran the pinned Expert Bundle 16.0.4, tor 0.4.9.18.
  The tarballs and binaries matched `config/tor_pins.json`.
- **Clocks.** The two hosts' clocks agreed within the bound the check
  could give (±1.5 s on the holder). Every interval below is taken on
  one host's clock, apart from the cut join, which this bound does not
  move between fetches.

## Results

| Pace (bytes a second) | Fetches | Whole | Cut at the holder (`stall_cuts`) | `whole_response_cuts` | Lost in transit |
|---|---|---|---|---|---|
| unthrottled (control) | 12 | 12 | 0 | 0 | 0 |
| 70,000 | 12 | 12 | 0 | 0 | 0 |
| 20,000 | 12 | 10 | 2 | 0 | 0 |
| 10,000 | 12 | 5 | 7 | 0 | 0 |
| 5,000 | 12 | 2 | 10 | 0 | 0 |

- **Every arm reconciles.** In each, the holder's `served` and
  `stall_cuts` moved by 12 between them. Nothing else moved: `refused`,
  `not_held`, the lookup, sign and accept failures, and
  `whole_response_cuts` stayed at zero. The run ended at served 41,
  stall cuts 19, whole-response cuts 0. The control was all whole with
  neither total moving, so the throttled arms ran.
- **Whole fetches took the pace's time.** At 70,000, 20,000 and 10,000
  bytes a second, a whole fetch took exactly the pace's arithmetic for
  the response: 42.9 s, 150.1 s and 300.3 s. The control took 8.7 to
  35.5 s.

### When the holder cut, and what the requester saw

Every cut came early at the holder and late at the requester.

- **At the holder.** It wrote about 2.9 MB into Tor in the first 20 s
  or so of a fetch. Its next write then found no room for 30 s, and the
  stall rule ended the connection 37 to 62 s into the fetch.
- **At the requester.** It kept reading what Tor already held, and saw
  the end minutes later, at 295 to 300 s at 10,000 bytes a second and
  564 to 600 s at 5,000. The relay's gap on those rows is the dial,
  4.5 s at most: no row's gap exceeds its dial, and a shorter pause in
  the body is not in the column. By then it had received 2.26 to 2.78 MB
  after the holder's cut.
  It lost only the tail: the last 64 KiB writes the holder never made
  (it ended at 2,818,048, 2,883,584, 2,925,848 or 2,949,120 bytes of
  the body), or only the 1,356-byte envelope (it ended at 3,001,503
  bytes, the whole frame). Either way the client refused the shard: a
  body without its countersignature is not a pass.
- **`whole_response_cuts` never moved, even at 5,000 bytes a second.**
  There a whole response takes 600.6 s at the requester, longer than
  the holder's 600 s bound. The two fetches that were whole at that pace
  ended at the requester after 600.6 s and were counted `served`. The
  holder's bound runs on the holder's writes, and Tor took the whole
  response within the first minute. The client's own 600 s body bound
  did not end them either, but only just: it times the body from the
  head, and their bodies took 596.4 s and 598.3 s, because this run's
  deadline had been running since the relay started, dial included.

One cut at 20,000 bytes a second (fetch 7) is not the pace's. Tor stopped
delivering to that requester 75 s in, after 1,053,866 bytes, while the
relay was ready to read. The holder's cut came at 43 s. The requester's
own 30 s body stall ended it at 105 s. The rest of what the holder had
written never arrived. A circuit that stopped moving is outside the
throttle's reach, and the registered rule counts it as cut at the
holder, as it counts the others.

## What this decides

This is the first of the records the gate for `RQP-Q3` reads. The Linux
holder's run with the same probe and paces and a slow-circuit run on both
holders follow, with the pinned Tor's stop and resume thresholds; the
gate is read after them, not on this record alone. What it shows on this
path:

- **What the cut follows.** On a Windows holder behind the pinned Tor,
  today's rule (30 s without room) cuts on how long Tor holds the stream
  closed to the holder, not on the requester's pace. Tor took about
  2.9 MB before it closed the stream; the holder's next write waited for
  room Tor gives back only as that queue drains. A requester that drains
  it too slowly for that write to find room within 30 s loses its pass.
- **How often.** That happened to none of 12 fetches at 70,000 bytes a
  second, 1 of 11 paced fetches at 20,000 (2 of 12 with the stalled
  circuit), 7 of 12 at 10,000 and 10 of 12 at 5,000.
- **The other bound does not bind.** The whole-response bound never
  ended a connection at any pace, because Tor took the response long
  before 600 s.
- **What a cut costs.** It costs the requester the shard, not the
  holder's bytes: every requester the pace cut had received all but the
  last 184,811 bytes at most.

## Not run

- **A Linux holder over the same path.** Nothing here says the cut is
  Windows' own. The early cut and the 2.9 MB Tor accepted come from
  Tor's flow control, which this run did not read on another system.
  It follows, with the same probe and paces.
- **A slow circuit with a reader that reads.** Here the pace was the
  reader's own. An honest requester whose link is slow reads as fast as
  its circuit delivers; that run, the reader unthrottled and the
  requester's link shaped to about 5, 10 and 20 KB/s on both holders,
  follows.
- **The staked persona on alpha.14's testnet**, read through
  `staking_info`. It is the item's second run (§8 item 1), and it
  follows this one.
- **More than one holder, one requester host, and one day.**

## Captures

[`serve_pace_windows_20261226_captures/`](serve_pace_windows_20261226_captures/):

- `rows.tsv`: one requester row per fetch, in the columns the probe's
  header names.
- `counters-before-*.txt` and `counters-after-*.txt`: the holder's
  totals around each arm.
- `cut_join.txt`: each holder cut joined to its fetch.
- `stopped.txt`: the holder's end. The onion was dropped.
- `SHA256SUMS`.
