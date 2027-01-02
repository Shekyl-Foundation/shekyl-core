# `BA-T69` the stem carrier on clearnet, with Tor off: can a watcher of every link tell a node's own sends, with the carrier off and on? Registration, 2027-01-02

**State of this record: REGISTERED 2027-01-02, not run. Nothing here runs,
and no host is claimed, until Rick's go.** Everything under "Registered
before the run" is fixed from the moment this record is pushed. A change
after that is a dated amendment that says what had been read by then.
Results are added below, in this record.

The brief is Rick's cover rulings of 2027-01-02, Part D, and their
addendum of the same day. It follows `BA-T58`
(`ba_t58_cover_reading_20261228.md` (#2128)),
which read the send pace with the stem carrier off in both builds and so
did not judge the carrier.

## Why this run

When Tor is unavailable for any reason (off, blocked, or the network
down), clearnet is the fallback, and it must have real protection (Rick,
2027-01-02). The stem carrier is that protection: it sends a node's stems
to its two stem successors one window at a time, at a cadence that does not
depend on whether a stem waits, and sends a dummy window when none does
([`DAEMON_RELAY_PRIVACY.md`](../design/DAEMON_RELAY_PRIVACY.md) §42,
[`COVER_BY_SHAPE.md`](../design/COVER_BY_SHAPE.md) `CBS-E5`). The ruling
replaces `CBS-E5`'s "if it passes without the carrier, the carrier goes":
if the carrier fails this test, a replacement is owed before mainnet, and
it is never deleted without one. It gates mainnet, not alpha.14.

Every node runs the carrier once it passes (addendum): if only Tor-off
nodes ran it, their stem peers could tell, and would know a stem from such
an address may be its own. It is then on by default on every node with
clearnet connections, mainnet included, with no switch to turn it off,
best effort under the operator's upload limit (`CBS-R6`). It stays off in
alpha.14.

## Registered before the run

### The question (D1)

On a node with Tor off, can someone who sees every link of that node tell
when it sends its own transaction, with the carrier off and with it on?

### The build and the arms (D2; addendum item 5)

- **One build**: `dev` after #2179 (the send pace removed, the carrier
  kept), as the measurement build (`cargo xtask build
  --measurement-spans`) on the measuring hosts and a normal build on the
  load hosts. The carrier is switched by its setting, `dev-relay-cover`,
  on a test network; no other setting differs between the arms.
- **Four measuring nodes with Tor off** (`tor = off`): `outside`,
  `inside-1`, `inside-2`, and the floor device on its own line. Each
  measuring node's own sends leave on clearnet, so this is the reading
  `BA-T58` did not take.
- **48 hours, two arms**: two measuring nodes run the carrier on and two
  off, and all four swap at 24 hours, so each host is compared with
  itself. `outside` and the floor device start with the carrier on, and
  `inside-1` and `inside-2` with it off. The swap follows `BA-T58`'s
  rules: each host's send loop stops at least 2 minutes before its node
  stops, starts again once the new node reports itself synced, and the
  sends due in the last 60 s of each half are left out and counted.
- **Only the measured nodes change between arms.** Every load host runs
  the carrier on throughout, as a normal build. The network a measured
  node's stems cross therefore looks the same in both arms; only the
  measured node's own links differ.
- **Load**: `BA-T58`'s stressnet harness and cycle (`idle`, `low`,
  `typical` and `high`, 120 minutes each, three cycles a day, from a
  shared epoch), with stakes off as there.

### The sends (D3)

At least 2,000 real own sends in each arm. `BA-T58` had about 1,900 a
build, so each measuring host's send rate is raised to 1.3 times its
`BA-T58` rate, for about 2,500 an arm. An arm that ends under 2,000 after
the swap's exclusions is reported as short, and its figures are given
without a verdict.

### The labels (D4)

- **The carrier's own record** of which windows were real, in the
  measurement build only: for each window, its emission time, its link (by
  the session's socket id, which the size tap also names), and whether it
  carried a stem notice's window or was a dummy, and for a real window the
  transaction it carried. A default build never logs it (the
  `measurement-spans` rule, `scripts/ci/check_measurement_spans.py`).
- **Owed before the run: this record is not built.** `shekyl-relay`'s
  carrier (`noise_queue`) logs no window today. Adding it is a small
  change of its own, with a test that names its red edit, in the
  measurement feature only. It is built after Rick's go, not before.
- **Own against relayed.** A real window carrying this node's own
  transaction is `own`; one carrying a relayed stem is `relayed`. The
  node's send loop names its own transactions, as in `BA-T58`.
- **The wire.** Each link's bytes and timing come from the size tap on
  the measuring host (`rust/shekyl-capped-stream/src/sizes.rs`), as in
  `BA-T58`, and from a packet capture on the host's interface. Raw
  captures, tap lines and send logs stay on the host that wrote them, and
  are never committed. Reducers run on the host. Only reduced tables
  leave, naming links by a local index.

### The pass mark (D5)

The cover lane's `R7` test, as `DAEMON_RELAY_PRIVACY.md` §96 item 4
states it (ruled 2026-11-15; Rick's brief of 2027-01-02 dates it
2026-11-18), taken per stem-peer connection on clearnet, as that item says
clearnet takes it. Fixed now:

- **Real against dummy windows**, in 100 ms bins, each window scored from
  its emission time: it passes when the AUC's upper 95 % bound is at most
  **0.55**, and the share of real windows above the dummy windows' 99th
  percentile has an upper 95 % bound of at most **2 %**.
- **The timing test, to the same AUC bound**: the interval before a real
  window against the interval before a dummy one.
- **The same cell count**: real and dummy windows produce the same number
  of cells and bytes on the wire.
- **Valid only if the instrument can see**: with the carrier off, under
  the same load, transaction-carrying windows against all others give an
  AUC of at least **0.80**. Own and relayed sends are reported separately
  there. A run that fails this is void, not a pass.
- **Reported against the same thresholds, not deciding**: 1 s and 10 s
  bins, each stem link alone and both together, the receiving side, and
  each load step.

### The strongest watcher (D6)

`BA-T58`'s strongest watcher on clearnet was `order_any`: a relayed
transaction arrives on some link before it leaves, and an own send follows
no arrival on any link within 30 s (`BA-T58`, "The watcher's scores"). It is judged
here beside the pass mark:

- **The figure**: own sends caught at one false alarm an hour, carrier
  off against carrier on, per host and pooled, with `BA-T58`'s five
  scores (`size`, `spacing`, `order`, `order_any`, `combined`). The best
  watcher for each host and arm is chosen on the other cycles, and
  applied to the cycle held out, so no watcher or threshold is fitted on
  the sends it judges. A burst here is a window run: the windows, real or
  dummy, that carry one message, or one dummy window.
- **Proposed pass mark, for Rick to rule at registration**: with the
  carrier on, the upper 95 % bound of own sends caught at one false alarm
  an hour is at most **2 %**, the same share `R7` allows above the
  dummies' 99th percentile. With the carrier off, `order_any` is expected
  to catch nearly all, as in `BA-T58`; if it does not, the figure is
  reported without a verdict and the reason read.

### The cost (D7)

Reported for each arm and host:

- bytes a day each way, per link and in all, from the tap;
- the added delay per own send, from its first "transactions queued for
  fluff" line to the first peer's receipt of the fluff, against the other
  arm;
- own sends whose embargo fired early (the zone's embargo fire before the
  transaction came back fluffed), counted from the node's lines;
- sessions closed, by close kind, against the other arm.

## Derived on paper before the run

### The embargo with the carrier's wait as a term of the hop (D8; addendum item 4)

**Agreed with the RV-Q1 lane (2027-01-02).** The hop a clearnet embargo is
derived from becomes verification by shape + lane wait + transit + the
carrier's wait for a window. The carrier's term is one scalar,
`verify_cost::CARRIER_WINDOW_WAIT`, fed through `HopCarrier::{Off, On}`,
and taken only for a covered clearnet successor; it is zero while the
carrier is off, so alpha.14 does not change and RV-Q1's build does not
wait for this. One hop value feeds the draw mean, the floor and the
overdue budget. Rick ruled to that lane that the figure is decided with the
carrier's test; its placeholder is the carrier's mean cadence,
`MEAN_CADENCE_MS` (5,000 ms), marked as awaiting this run.

**The wait.** A window leaves every U(3,333, 6,667) ms
(`params::carrier`). A stem arriving at a random time waits the residual
of that renewal: mean E[X²] / (2 E[X]) = 2,593 ms, at most 6,667 ms. A
notice of F windows waits F − 1 whole intervals more, 5,000 ms each on
average. The stem notice's windows, from the transaction size model and
the link's cutting rule (`shekyl_tx_weight::predict_size_and_weight`,
`shekyl_link::windows_for`, two outputs):

| Shape | Message bytes | Windows |
|---|---:|---:|
| modal (1 input, depth 2) | 13,249 | 1 |
| 8 inputs, depth 2 | 58,835 | 3 |
| 22 inputs, depth 2 | 142,580 | 8 |
| 20 inputs, depth 7 (the costliest cell) | 143,252 | 8 |

**The embargo's mean deadline**, clearnet, from the production derivation
(`derive_embargo` and `EmbargoTimer::adopted`), against the 30-minute
limit (1,800 s):

| Shape | Carrier off (hop) | Wait 2,593 ms, the residual mean (hop) | Wait 5,000 ms, the placeholder (hop) |
|---|---:|---:|---:|
| modal | 232 s (202 ms) | 782 s (2,795 ms) | 1,288 s (5,202 ms) |
| 8 inputs | 290 s (486 ms) | 841 s (3,079 ms) | 1,345 s (5,486 ms) |
| 22 inputs | 475 s (1,337 ms) | 1,020 s (3,930 ms) | 1,528 s (6,337 ms) |
| costliest | 699 s (2,404 ms) | 1,239 s (4,997 ms) | 1,751 s (7,404 ms) |

Every cell is within the limit at either scalar; the costliest at
5,000 ms is within it by 49 s. Rick's estimate of 780 s at the modal
shape is the residual-mean column: 782 s.

**Early fires.** A stem of length L, geometric with a fluff chance of
20 %, leaves the origin; each stem node draws its deadline from the
production timer; the fluff reaches node k after the true hops still to go
plus the return (`fluff_return_ms`, 3,250 ms). A true clearnet hop is the
model hop plus the residual wait, plus F − 1 intervals. An early fire is
any stem node whose deadline falls before its fluff. One million stems a
cell:

| Shape | Timer today | Scalar term at the residual mean (2,593 ms) | Scalar term at the placeholder (5,000 ms) | The shape's term (2,593 + 5,000 (F − 1) ms) |
|---|---:|---:|---:|---:|
| modal (1 window) | 1.65 % | 0.043 % | 0.002 % | 0.043 % |
| 8 inputs (3 windows) | 23.5 % | 7.27 % | 3.09 % | 0.32 % |
| 22 inputs (8 windows) | 41.9 % | 24.7 % | 16.8 % | 0.47 % |
| costliest (8 windows) | 33.8 % | 21.4 % | 14.8 % | 0.47 % |

Rick's estimate at the clearnet modal hop, 1.6 % today and 0.04 % with the
term, is the first row. **These early-fire figures are this lane's model
alone:** the RV-Q1 lane's calculator evaluates the timer's closed forms and
has no stem or fluff-return model, so it did not reproduce them. The modal
row's agreement with Rick's estimate is their only outside check. Every
deadline figure above was reproduced by that lane's calculator.

**What this finds.** The scalar term protects a one-window stem; a
several-window stem still fires early in 3 % to 25 % of cases, by the
scalar's value, because it
waits a whole interval for each window after its first. A term that
counts the shape's windows brings that to under 0.5 %, but the embargo
then leaves the limit: 2,943 s for the 8-input shape and 8,376 s for the
22-input shape (the hop becomes 13.1 s and 38.9 s). The carrier as built
cannot carry a several-window stem inside the 30-minute embargo without
early fires. This is read on paper, before any run. Options, for Rick, with
no deletion among them:

1. **Keep the scalar**, and accept early fires on several-window stems:
   a fire early on such a stem fluffs it nearer its origin. How many sends
   have several windows is read in the run (D7), by shape.
2. **Send a several-window notice's later windows at a faster cadence**,
   only while a notice is in flight. This breaks the carrier's rule that
   the cadence carries no information about pending traffic
   (`DAEMON_RELAY_PRIVACY.md` §20.2): a
   watcher would see the faster windows. It is listed to be ruled out on
   the record.
3. **A larger window** that carries the largest notice in one (about
   150 KB): the carrier's bytes grow in proportion, to about 5.2 GB a day
   each way per node at today's cadence. Listed for its cost.
4. **Raise the embargo limit for clearnet stems** only, to what the
   shape's term needs. This trades the limit's bound on an unrelayed
   transaction's wait.
5. **Stem several-window transactions over Tor only**, where Tor is up,
   and fluff them at once when it is not. That leaves the case this run is
   for, Tor unavailable, without cover for them.

The run measures the modal and the several-window sends apart, so each
option is judged on read figures.

### Every node running the carrier: the cost (D9; addendum item 3)

Who runs it is settled: every node with clearnet connections.

- **Bytes a day each way per node.** Two lanes (one per stem successor),
  each one window of 20,480 bytes at a 5,000 ms mean cadence: 8,192 bytes a
  second, **708 MB a day sent**, before the link's cell headers and the
  clearnet transport's records. A node receives its stem predecessors'
  windows, two on average in a graph where every node has two stems, so
  about the same received. It does not depend on the hardware: the floor
  device pays the same 708 MB a day, which is what a Raspberry Pi 4 on a
  home line must carry. Beside `BA-T58`'s ordinary traffic, per measuring
  host over its 48 hours: about 0.43 GB a day each way on clearnet and
  about 1.0 GB a day each way on the Tor guard link. With Tor off, every
  link is clearnet, and the carrier adds about half again to what a node
  of `BA-T58` moved in all.
- **The added time from a send to its broadcast**, with a wait at every
  clearnet hop, from the stem model above (the same million stems):

  | Shape | Mean | Median | 99th percentile |
  |---|---:|---:|---:|
  | modal | 13.0 s | 9.3 s | 56.6 s |
  | 8 inputs | 63.0 s | 45.9 s | 267 s |
  | 22 inputs | 188 s | 143 s | 797 s |

- **A node at its upload limit.** The carrier's cadence does not look at
  the link: at each tick a lane offers one window to its session, and a
  window the link does not take is not sent. The tick is spent either way,
  and the same message is offered at the next (`noise_queue`,
  `Lane::window`). A node whose upload limit (`p2p-upload-max`) is below
  what its traffic and its windows need sends fewer windows, real and
  dummy alike, because the room a window waits in is full whichever it
  is. So a real window is not told from a dummy by being skipped. But the
  node's window rate is lower and follows its other traffic, so a watcher
  can tell a capped node from others, and a stem waits longer at it. Its
  sends are not marked by that alone, because the skips follow blocks and
  relayed traffic, which the node's own send does not add to at its
  origin (it leaves as one window). This is on paper. The run has no
  capped node, so it does not test it.

### If it fails (D10)

The record reads why: which watcher, which bins, which shapes, and whether
the several-window stems carry the failure. It brings options. It does not
propose deletion.

## What is owed before the go, and after it

Before the go: Rick's rulings on the proposed pass mark for `order_any`
(D6) and on the options for several-window stems (D8). After the go, each
as its own change, each new test naming its red edit and run red:

- the carrier's window record, in the measurement build only (D4);
- the reducers: the window labels joined to the tap, `R7`'s test and its
  validity check, and `BA-T58`'s watcher on window runs, each with a
  fixture that must fail on a known-bad input;
- the run scripts: `BA-T58`'s, with Tor off, the carrier setting per arm,
  and the send rate raised.

The derivation tools for D8 and D9 are scratch tests over
`shekyl-relay-privacy`, `shekyl-tx-weight`, `shekyl-levin` and
`shekyl-link` at `dev` with #2179's revert, not committed. They print
their inputs and a control line each (the modal clearnet cell at zero wait:
hop 192 ms, floor 36.25 s, deadline 230 s; the residual mean 2,591 ms
against 2,593 ms exact), and the RV-Q1 lane checks this record's figures
against its own.
