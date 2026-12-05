# `CBS-E1` link texture: what does a node's link look like to a watcher, and does a transaction stand out on it? Registration, 2026-11-20

**State of this record: RESULTS 2026-12-05.** Registered 2026-11-20; the
run's 72 hours were 2026-11-21T17:11:29Z to 2026-11-24T17:11:29Z on
`v3.1.0-alpha.12`. The reduced tables are beside this record. Rick
confirmed them on 2026-12-05 as giving the link layer's piece size and
floor rate, and the speed-up curve to a quarter of the design load; K is
derived from the protocol (`WSZ-8`, amended 2026-12-05). The raw captures
were deleted the same day (Amendment 1). The guard reading is not here
yet; Amendment 1 registers it.
Everything under "Registered before the run" is fixed from the
moment this record is pushed. A change after that is a dated amendment
that says what had been read by then. Results are added below.

The ruling this serves is `CBS-E1` of the cover-by-shape round
(`docs/design/COVER_BY_SHAPE.md`, #1480; Rick, 2026-11-20): the texture of
a link is read the way a watcher reads it, as bytes on each connection
over time, captured on the host, with no daemon change. The reading
before it is
[`trc1_guard_connection_20261112.md`](trc1_guard_connection_20261112.md),
whose instrument and rules this one follows where it can.

## The question

Cover by shape proposes that a transaction leave as pieces of ordinary
size at an ordinary pace. "Ordinary" is not a known number. This reading
answers two questions, per connector:

1. What does a link carry: how many bytes per window, in what bursts, with
   what gaps between them?
2. Before any change, how well does a watcher of those bytes separate the
   windows that hold one of the node's own sends from the others? This is
   the "before" reading for the round's pass mark (`CBS-E5`).

It does not decide piece size, pace, or any of `CBS-E2`–`CBS-E7`.

## What had been read before this registration

- All of TRC-1's guard-connection record: its results are the reason for
  this reading. On one relay-carrying node, a window holding one of the
  node's own sends was above the other windows' 99th percentile 82.6 % of
  the time at 0.1 s, 3.2 % at 1 s and 6.2 % at 10 s, with a ranking figure
  (AUC) of 0.93, 0.93 and 0.82.
- No capture of the kind registered here has been taken on any node. The
  capture has not run on a fleet host at all. The reducer has run only on
  fixtures built by its own test.
- Nothing is known yet of the sizes of this network's messages by type or
  of a link's texture; `COVER_BY_SHAPE.md` §3 lists what was read.

## Registered before the run

**Subject.** Four `v3.1.0-alpha.12` release nodes of the test fleet, none
running a Tor relay during the run:

- one clearnet only, under the record layer;
- one Tor only;
- one on both connectors. Its Tor relay is stopped for the run and stays
  stopped until Rick says otherwise;
- one floor device (a Raspberry Pi 4), a measured transactor: it runs a
  send loop of its own and is captured like the others. **It is reported
  on its own line and is not pooled with the other three.**

The hosts' identities stay in `shekyl-dev`. The build is the release
build: no measurement feature. Other fleet hosts supply load and are not
captured.

**Instrument.** `shekyl-dev` `infrastructure/texture/capture.py`.

- **What it captures.** `tcpdump`'s one-line summaries of every TCP packet
  on the host except remote administration: the packet's time, its two
  endpoints and its TCP payload length. No packet content is read or
  stored.
- **Which connections are the daemon's.** Once a second it lists the
  host's established TCP sockets and classifies them by port:
  - `clearnet`: not loopback, with the daemon's P2P port at either end;
  - `tor_out`: a loopback socket to the local Tor client's SOCKS port;
  - `tor_in`: a loopback socket from the onion service's target port.
  - An outbound session to a peer that listens on another port is not
    seen. The hourly note (below) is the check.
- **Tor, after Tor.** On the Tor nodes, TRC-1's guard sampler
  (`infrastructure/trc1/guard_sample.py`) runs for the same hours.
- **Hourly notes.** Host load, `tcpdump`'s received and dropped packet
  counts, the count of classified sockets by kind, and the daemon's own
  peer count (`peer_inbound_count` and `peer_outbound_count` of its status
  reply).
- **Preflight.** Before the run, on each host, the capture sends a known
  number of bytes over a loopback connection of its own and checks that
  the captured lines add up to that number, once. A host that fails does
  not run.
- **No contact with the daemon.** Nothing connects to it beyond the
  hourly status read, signals it or changes its configuration.

**The run.** The captures and the guard sampler start as early in the
resync after the deploy as possible, and the record notes when the fleet
reports synced. **The 72 hours count from the first accepted logged
send.** What is captured before that is the `resync` segment.

**The sends.** TRC-1's wallet send loop
(`infrastructure/trc1/send_loop.py`) on the two measured transactors,
logging each send's times. The record states which nodes ran a loop.

- **Gap.** Each loop waits a uniform 240 to 360 seconds between sends,
  TRC-1's range, on both hosts, through every segment. The floor device
  keeps the same range: if one of its sends takes longer than its gap,
  the next starts late, and the record reports the gaps it achieved.
- **Earliest start.** Mined coins unlock after 60 blocks and an ordinary
  output after 10, so the loops begin some hours after mining starts.

**The load (Rick, 2026-11-20).** The stressnet transaction generator
(`shekyl-dev` `stressnet/`, `config/cbs_e1_load.yaml`), one instance on
each load host, against that host's own daemon. The
measuring hosts do not run it; the measured transactors keep TRC-1's send
loop. Of the generator's exercisers only the one that sends transactions
runs, with the mix below, stakes included. The exercisers that partition
hosts, degrade links or submit tampered transactions are not enabled on
any host.

- **The cycle.** Eight hours, nine times in the 72, starting at the first
  accepted logged send. Every load host changes segment at the same moment:

  | Segment | Length | Planned rate |
  | --- | --- | --- |
  | `idle` | 120 min | none: only the measured transactors send |
  | `low` | 120 min | 6 transactions an hour per load host |
  | `typical` | 120 min | 30 an hour per load host |
  | `high` | 120 min | 716 an hour from the load hosts together, shared between them |

- **`idle` is captured on purpose:** the quiet network is the hardest case
  for the design.
- **The rates in the table are the generator's alone.** The two measured
  transactors send in every segment as well, about 12 an hour each at
  their registered gap. So the planned rate over the whole network is
  about 24 an hour in `idle`, and the table's rate plus about 24 in the
  others.
- **`high` is set at the design load,** `DESIGN_NETWORK_MILLI_TX_PER_SEC`
  = 199, or 716 an hour, for the generator: with the transactors the
  network's planned rate in `high` is about 740 an hour, 3 % over it.
- The low and typical rates and the 120-minute length are confirmed
  (Rick, 2026-11-20).
- **Stakes** are 1 SKL each.
- **Funding.** Each load host is funded at the start with about twice the
  fees its sends are expected to cost, and topped up daily from the mining
  wallet. A send skipped for want of funds is logged by the generator and
  counted in the achieved rate's table.
- **Arrivals.** A Poisson process at the segment's rate.
- **Mix.** 70 % payments, 15 % multi-output (3 to 8 recipients), 10 %
  consolidations, 5 % stakes.
- **If the pool keeps growing in the first `high` segment,** the blocks
  cannot carry the rate: the step is lowered, and the record says when and
  to what.

**The reduction.** `shekyl-dev` `scripts/texture/reduce.py`, run on each
host. Its definitions:

- **Bytes.** TCP payload bytes. A host capture sees frames before the
  network card splits them, so a captured packet's size is not a size on
  the wire. **Every figure is bytes over time; no packet size is
  reported.** On clearnet these are the record layer's bytes, and on Tor
  they are the bytes handed to the local Tor client.
- **Sent.** From the daemon's end of a connection to the peer's.
- **Connector.** `clearnet`, or `tor` for `tor_out` and `tor_in` together.
- **Slot.** 0.1 s, aligned to the capture's first packet. Times are whole
  microseconds from the capture's stamps.
- **Window.** 0.1 s, 1 s and 10 s. A link's windows are those inside its
  open-to-close span. The connector's sum is over the whole run.
- **Attribution.** A packet belongs to a link when its two endpoints are
  the link's and its time is within 2 s of the link's logged span.
- **Coverage.** Payload bytes on the daemon's ports that match no logged
  link are counted and reported. **Validity line:** a node whose
  unattributed share is above 1 % is reported as such, and its tables are
  not pooled with the others.
- **Burst.** On one link, sent direction: a maximal run of payload
  packets in which each follows the one before by less than the gap
  threshold. Its size is the sum of their payload bytes. The gap between
  bursts is the next burst's first packet time minus this burst's last.
  Reported at thresholds of **0.1 s and 1 s**.
- **Segments.** Named from what was happening, fixed before reading:
  - `resync`: from the capture's start until the first accepted logged
    send;
  - `idle`, `low`, `typical` and `high`: the generator's four, each
    pooled over the nine cycles. Every boundary is computed from the
    generator's config, the shared epoch and the cycle. The load hosts'
    segment logs only confirm it; a logged change that is not on a
    computed boundary is reported.
  A window belongs to the segment its first slot is in.
- **Median split (secondary).** A clock hour is busy when its sent bytes
  on that connector are at or above the median hour's, else quiet. The
  first and last hours of the run are partial and are in neither.
- **Matching a send (TRC-1's rule, its Amendment 1 item 3).** For each
  accepted send, on one series of sent bytes: the first run of consecutive
  non-empty slots that starts within 10 s of the send's submit and whose
  total reaches the transaction's serialized size. Matched on each link's
  own series, and on the connector's summed series.
- **Candidate runs.** For each matched send, the count of runs in the
  10 s after its submit that reach its size. In the loaded hours sends are
  close together and one run can be a candidate for several. Reported per
  segment: the share of matched sends with exactly one candidate, and the
  median, 90th percentile and maximum count.
- **Send groups (TRC-1's).** Matched; not seen (accepted, no run reached
  its size); rejected by the daemon; failed before submit.
- **The watcher's test.** Send windows against other windows, scored by
  bytes sent in the window: the share of send windows above the other
  windows' 99th percentile, and the Mann-Whitney AUC with ties counted
  half. A send window is the window holding a matched send's first slot.
  The 10 s after every submit that reached the daemon are left out of the
  other windows, except the send window itself.

**What is reported.** Per node, connector and segment:

1. Coverage, the socket counts against the daemon's peer counts, dropped
   packets and load.
2. Bytes sent per window at 0.1 s, 1 s and 10 s: the share of empty
   windows, the median, 90th and 99th percentiles and the maximum, for
   each link and for the connector's sum.
3. Burst sizes and gaps at both thresholds.
4. The send groups, and the candidate runs per matched send.
5. For each segment: the number of load hosts; the generator's planned
   rate and its achieved one, from its own record of attempts (submitted,
   failed, skipped for want of funds); the measured transactors' accepted
   sends an hour, from their send logs; and the whole network's achieved
   rate, the two together.
6. The watcher's test at 0.1 s, 1 s and 10 s, in the layout of TRC-1's
   table, pooled over links and on the connector's sum. On the Tor nodes,
   TRC-1's own test on the guard connections for the same hours, beside
   it.

**What this cannot say.**

- A test network is thinner than a live one: the texture read here is a
  lower bound on how busy a link is.
- On Tor, the loopback sockets are before Tor. What a watcher of the
  node's line sees is the guard connections, which the guard sampler
  reads.
- The capture stamps a packet when the host's stack handles it, not when
  it leaves the host.
- Sends are matched by size. A send whose bytes are interleaved with a
  larger burst still matches; one sent as several runs with empty slots
  between them is "not seen". The groups table shows how often.

**Data.** The raw capture and the socket log hold peer addresses. They
stay on the capture host, are never copied off and never committed, and
are deleted once Rick accepts this record. The reduced tables name a
connection by a local index only, and are added beside this record.

## Results (2026-12-05)

The reduction ran on each host over the registered 72 hours only,
2026-11-21T17:11:29Z (the first accepted logged send) to
2026-11-24T17:11:29Z. Nothing after the end was read. The run was stopped
late, on 2026-11-27, and the hours after the end are outside it. The
reducer is `shekyl-dev` `scripts/texture/reduce.py`, and item 1 is
`scripts/texture/notes_summary.py`. The nodes are named by their role in
the registration: `clearnet`, `tor`, `both` (both connectors, a measured
transactor) and `floor` (the floor device, a measured transactor,
reported on its own line). The load hosts are A, B, C and D.

### What did not go as registered

- **The load fell far short of plan.** The wallets refuse a send that
  needs more than 8 inputs. The generator draws a payment of up to an
  eighth of the balance and a consolidation of nine tenths of it. As the
  funded outputs were spent and came back smaller, most draws needed more
  inputs than that, and failed (item 5). No send was skipped for want of
  funds, so the registered daily top-up never triggered, and none was
  made. `high` achieved 161 an hour from the generator against 716
  planned.
- **Load host D's record is not read.** D was silent for five hours on
  2026-11-21 after a reboot outside this lane, then unreachable from
  2026-11-23 to the end. Its generator record has not been read. The
  rates below are A, B and C's, and D's sends in the hours it ran are
  traffic the nodes saw but the load table does not count.
- **A storage stall under the VM cluster on 2026-11-23** put the `tor`
  node at up to 54 % IO pressure. Across the run each capture dropped 0
  to 275 packets, out of 1.4 to 14.5 million (item 1). Nothing is
  excluded.
- **The relay on `both` stayed stopped**, as registered. None of the four
  nodes ran a Tor relay.

### Item 1: coverage, sessions, drops and load

| Node | Capture lines | Attributed share | Bytes on daemon ports matching no link | Classified sockets, middle hour | Daemon's peers, middle hour | Peers minus sockets: min / middle / max | Dropped by the kernel | Load, middle / max |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `clearnet` | 1,389,367 | 0.999978 | 31,660 | 6 (6 clearnet) | 6 | 0 / 0 / 0 | 0 of 1,368,526 | 0.18 / 0.84 |
| `tor` | 10,047,725 | 0.99997 | 167,702 | 27 (12 out, 15 in) | 27 | -1 / 0 / 0 | 224 of 13,180,073 | 0.80 / 2.78 |
| `both` | 11,263,626 | 0.99999 | 63,259 | 33 (6 clearnet, 12 out, 15 in) | 33 | -1 / 0 / 0 | 275 of 14,536,758 | 0.41 / 2.55 |
| `floor` | 11,157,363 | 0.999984 | 99,130 | 30 (6 clearnet, 12 out, 12 in) | 30 | -1 / 0 / 0 | 43 of 14,034,077 | 0.77 / 2.89 |

Every node is under the 1 % validity line. In every one of the 72 hourly
notes on each node, the socket log classified every session the daemon
counted, give or take one opening or closing between the two reads. No
session went unseen.

### Item 5: the load

The same on every node.

| Segment | Hours | Load hosts read | Generator, planned / achieved per hour | Submitted | Failed | Skipped for funds | Transactors' accepted sends per hour | Network, achieved per hour |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `idle` | 18 | 3 | 0 / 0.2 | 4 | 0 | 0 | 23.9 | 24.2 |
| `low` | 18 | 3 | 24 / 10.1 | 181 | 174 | 0 | 23.9 | 33.9 |
| `typical` | 18 | 3 | 120 / 44.7 | 804 | 867 | 0 | 23.7 | 68.4 |
| `high` | 18 | 3 | 716 / 160.8 | 2,895 | 6,048 | 0 | 23.9 | 184.8 |

So the four segments are four load points, at 24, 34, 68 and 185
transactions an hour on the network. The highest is a quarter of the
design load. The segment logs agree with the computed boundaries
throughout (`log_check.tsv`); the three disagreements are the provisional
epoch's lines before the reset, which were already recorded.

### Item 4: the sends

| Node | Connector | Matched | Not seen | Rejected | Matched with exactly one candidate run: `idle` / `high` | Candidate runs, 90th percentile: `idle` / `high` |
| --- | --- | --- | --- | --- | --- | --- |
| `both` | Tor | 863 | 0 | 1 | 0.85 / 0.52 | 2 / 17 |
| `both` | clearnet | 130 | 733 | 1 | 0.11 / 0.24 | 6 / 8 |
| `floor` | Tor | 855 | 1 | 1 | 0.84 / 0.49 | 2 / 16 |
| `floor` | clearnet | 152 | 704 | 1 | 0.25 / 0.12 | 6 / 9 |

The counts are on the connector's summed series; on each link's own
series they are the same. A send reached its size within 10 s on the Tor
connector almost every time. On clearnet it did about one time in six.
`both` kept 864 sends and `floor` 857; on `floor` the daemon returned no
size for one accepted send.

The send loop ran on `both` and `floor`, the two measured transactors.
`clearnet` and `tor` sent nothing, so they have no send groups, candidate
runs or watcher's test: their `send_groups.tsv`, `candidates.tsv` and
`test.tsv` hold the header alone.

### Item 2: bytes per window

The connector's sum, in `idle` and in `high`, per 10 s window, in kB
(1,000 bytes):

| Node | Connector | `idle`: empty share / middle / 90th / 99th | `high`: empty share / middle / 90th / 99th |
| --- | --- | --- | --- |
| `clearnet` | clearnet | 0.09 / 0.4 / 11.1 / 70.4 | 0.06 / 1.0 / 189.1 / 460.8 |
| `tor` | Tor | 0.0003 / 2.4 / 54.2 / 336.4 | 0.001 / 42.7 / 854.6 / 2,116 |
| `both` | clearnet | 0.10 / 0.5 / 10.1 / 79.9 | 0.06 / 0.9 / 181.7 / 480.4 |
| `both` | Tor | 0 / 2.4 / 47.2 / 315.3 | 0 / 29.6 / 799.1 / 2,008 |
| `floor` | clearnet | 0.10 / 0.5 / 10.0 / 78.5 | 0.06 / 0.9 / 192.1 / 487.1 |
| `floor` | Tor | 0.0006 / 2.1 / 41.2 / 288.9 | 0.0003 / 29.0 / 793.3 / 1,869 |

One link alone is mostly silent. Taking each link open for at least an
hour, the middle link's figures over the whole run are:
- **1 s windows:** about 95 % are empty.
- **10 s windows:** 57 % to 62 % are empty. The 90th percentile is
  1.2 kB to 7.0 kB, and the 99th 2.9 kB to 59 kB.

The `windows.tsv` tables carry every link's own row, and the 0.1 s and
1 s windows of every segment.

### Item 3: bursts

On one link, sent direction, at the 0.1 s gap threshold:

| Node | Connector | Bursts | Size: middle / 90th / 99th / max | Gap: middle / 90th / 99th |
| --- | --- | --- | --- | --- |
| `clearnet` | clearnet | 101,574 | 221 / 14,480 / 52,266 / 341,286 | 10.9 / 39.3 / 57.4 s |
| `tor` | Tor | 420,002 | 187 / 20,440 / 68,073 / 728,926 | 12.9 / 40.9 / 58.5 s |
| `both` | clearnet | 98,517 | 221 / 14,480 / 49,120 / 298,225 | 11.8 / 41.1 / 58.6 s |
| `both` | Tor | 413,040 | 187 / 20,440 / 63,905 / 639,626 | 13.4 / 42.1 / 59.0 s |
| `floor` | clearnet | 100,131 | 488 / 14,480 / 46,778 / 392,049 | 11.4 / 40.5 / 58.4 s |
| `floor` | Tor | 374,270 | 187 / 20,440 / 65,853 / 610,679 | 13.1 / 41.8 / 59.1 s |

The 1 s threshold is in `bursts.tsv`. It merges 6 % to 17 % of the
bursts and raises the 99th size by 2 kB to 14 kB.

### Item 6: the watcher's test

Pooled over the run's segments: the share of send windows above the other
windows' 99th percentile, and the AUC. `idle` and `high` give the AUC
alone. "Links" scores each send on the link its bytes rode; "sum" scores
it on the connector's total.

| Node | Connector | Scope | 0.1 s | 1 s | 10 s | 10 s AUC, `idle` / `high` |
| --- | --- | --- | --- | --- | --- | --- |
| `both` | Tor | links | 1.00, 0.999 | 0.67, 0.994 | 0.07, 0.943 | 0.987 / 0.868 |
| `both` | Tor | sum | 0.03, 0.980 | 0.01, 0.901 | 0.01, 0.757 | 0.870 / 0.603 |
| `both` | clearnet | links | 1.00, 0.999 | 0.54, 0.993 | 0.08, 0.948 | 0.985 / 0.875 |
| `both` | clearnet | sum | 0.98, 0.995 | 0.15, 0.975 | 0.05, 0.926 | 0.975 / 0.819 |
| `floor` | Tor | links | 1.00, 1.000 | 1.00, 0.997 | 0.12, 0.971 | 0.994 / 0.933 |
| `floor` | Tor | sum | 0.04, 0.981 | 0.01, 0.903 | 0.01, 0.764 | 0.868 / 0.604 |
| `floor` | clearnet | links | 1.00, 1.000 | 1.00, 0.996 | 0.17, 0.972 | 0.993 / 0.933 |
| `floor` | clearnet | sum | 0.96, 0.995 | 0.16, 0.973 | 0.06, 0.921 | 0.978 / 0.817 |

- **On the link that carries it, a send stands out at every window, on
  both connectors and at every load.** The AUC is at least 0.99 at 1 s
  and below, and 0.87 to 0.99 at 10 s.
- **The connector's sum hides it only on Tor, at 10 s, under load**
  (AUC 0.60 in `high`). There the node's other links carry as much in a
  window as the send does.
- **The floor device reads as `both` does.** Its per-link figures are a
  little higher.
- **Beside TRC-1.** The guard connection there read AUC 0.93, 0.93 and
  0.82 at the same three windows. On Tor, this record's links read
  higher.

This is the "before" reading for `CBS-E5`.

### What the link layer can read here

These are the registered tables, read for the figures `LINK_LAYER_LAYOUT.md`
§8 leaves unset. The registration decides none of them (`CBS-E1`, "not in
scope"). Whether they are enough is Rick's reading.

- **Piece size.** The sizes a piece must sit among: a link's bursts are
  187 to 488 bytes in the middle, 14.5 kB to 20.4 kB at the 90th
  percentile and 47 kB to 68 kB at the 99th (item 3). A link's 10 s
  windows hold 1.2 kB to 7.0 kB at the 90th percentile (item 2).
- **Floor rate.** What a link already carries when nothing is sent. The
  connector's sum in `idle` is 0.4 kB to 0.5 kB on clearnet and 2.1 kB to
  2.4 kB on Tor per 10 s, in the middle window. A single link is empty in about 60 % of its 10 s
  windows (item 2).
- **The speed-up curve.** How a link's bytes rise with the network's
  load, at four points: 24, 34, 68 and 185 transactions an hour (item 5).
  On Tor, the connector's middle 10 s window rises from 2.1 kB to 2.4 kB
  in `idle` to 29 kB to 43 kB in `high`, and its 90th percentile from
  41 kB to 54 kB up to 793 kB to 855 kB. Every segment is in `windows.tsv`. The
  curve stops at a quarter of the design load (item 5's shortfall).
- **K, the messages a session keeps open at once.** Not here. The capture
  sees bytes and connections, never messages, and the registered tables
  hold nothing that counts messages in flight.

### Not here

- The guard reading, registered by Amendment 1 before any guard figure
  is read.
- Load host D's generator record. The host is still unreachable.

### The tables

[`cbs_e1_link_texture_20261120_captures/`](cbs_e1_link_texture_20261120_captures/).
Each node's directory (`clearnet/`, `tor/`, `both/`, `floor/`) holds:

| File | Item |
| --- | --- |
| `coverage.tsv`, `notes.tsv` | 1: attribution, and the hourly notes: sessions, drops and load |
| `windows.tsv` | 2: bytes per window, every link and the connector's sum, by segment |
| `bursts.tsv` | 3: burst sizes and gaps at 0.1 s and 1 s |
| `send_groups.tsv`, `candidates.tsv` | 4: the send groups and candidate runs |
| `test.tsv` | 6: the watcher's test, by window, segment and scope |
| `links.tsv` | each link by its local index: connector, kind, span and bytes. The span's `open_s` and `close_s` are seconds from the capture's first packet; a link the socket log saw open before that packet has a negative `open_s`, and one still open at the end closes at the last packet |
| `segments.tsv` | the segment boundaries the reducer read |

The load tables are the same for every node, so they are kept once:
`load_rates.tsv` (item 5) and `log_check.tsv` (each segment-log line
against the computed boundaries, by load host). The tables name a
connection by its local index only. They hold no host and no peer
address.

## Amendment 1, 2026-12-05: the guard reading, and the raw captures deleted

*Written 2026-12-05, before any of this run's guard-connection figures was
read. What had been read by then: the results above, and on each host the
names and sizes of the run's files, for the deletion below. The guard
sampler's files were listed, not opened.*

1. **What the guard reading is.** Item 6's "TRC-1's own test on the guard
   connections for the same hours", on the three nodes that run Tor (the
   Tor node, the node with both connectors, and the floor device), reported
   per segment and pooled, in the layout of TRC-1's table and beside this
   record's item 6. TRC-1's definitions hold (its Part 7, and its
   Amendment 1's guard coverage, sample validity and matching rule) with
   the changes below. The sampler is the version this run ran (version 3,
   `shekyl-dev` `infrastructure/trc1/guard_sample.py`).
2. **The horizon.** The registered 72 hours, 2026-11-21T17:11:29Z to
   2026-11-24T17:11:29Z, the hours of the tables above. It replaces TRC-1's
   48. No sampler row outside it goes into a figure.
3. **The 30-minute drop.** TRC-1's Part 7 line 1, applied to Tor's
   process: each Tor process that runs inside the horizon starts a new
   series, and its first 30 minutes are dropped. A process already running
   at the horizon's start is dropped for whatever of its first 30 minutes
   falls inside the horizon.
4. **What it reads.** The sampler's rows, state and log; each node's own
   send log; and each accepted send's serialized size. The daemon's side
   of the delay is the sampler's own loopback columns, as in TRC-1's item
   3. The send test runs on the two nodes with a send loop of their own
   (the node with both connectors and the floor device). The Tor node sends
   nothing of its own, so it reports volume and delay only.
5. **Not reported.** TRC-1's item 2 share, the guards' share of a relay's
   carried bytes: it reads a relay's own counters, and no node here ran a
   relay.
6. **The raw captures, deleted.** On Rick's ruling of 2026-12-05, every
   packet capture and socket log of the run was deleted from the four
   measuring hosts that day, the copies made for the reduction with them.
   None is left on any of them. The guard reading needs nothing from them:
   items 1 to 5 read the sampler's files and the send records only. Those
   stay on their hosts, which the run's peer addresses never left, until
   the guard reading is recorded here. A load host holds no capture; one
   of them was still unreachable on the day.
