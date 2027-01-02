# `BA-T69` the stem carrier on clearnet, with Tor off: can a watcher of every link tell a node's own sends, with the carrier off and on? Registration, 2027-01-02

**State of this record: REGISTERED 2027-01-02, amended the same day by
Rick's rulings on it ("Amendments of 2027-01-02, before the go", below),
not run. Nothing here runs, and no host is claimed, until Rick's go.** Everything under "Registered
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
  **Amended 2027-01-02 (A6):** the build also holds #2205 and RV-Q1, with
  RV-Q1's carrier term at zero.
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
without a verdict. **Amended 2027-01-02 (A5):** at least 200 of them in
each arm have two or more windows.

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

**Amended 2027-01-02 (A1, A2, A3):** the pass mark, the burst and a
second watcher are as ruled below. The two items above are as registered.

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

**Amended 2027-01-02 (A4):** option 1 is ruled, with its figure left
open and zero in the run. The harm described under "What this finds" and
the early-fire model are corrected below. The text of this section is as
registered.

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

## Amendments of 2027-01-02, before the go

Rick's rulings on this record, 2027-01-02. C1 is from his answers on
#2201, and C2 to C7 from "#2201, amendments from C2 on". **What had been
read when they were made:** nothing of the run. No host is claimed and
nothing has run. The figures under A1 and A4 are derived on paper.

### A1 (C1): the pass mark for the strongest watcher

- **Two marks, with the carrier on.** Own sends caught, pooled over the
  four measuring hosts, with a one-sided 95 % upper bound
  (Clopper-Pearson): at most **0.5 %** at one false alarm an hour, and at
  most **6 %** at one false alarm a minute. This replaces D6's proposed
  2 %.
- **Thresholds are set on the other cycles**, as D6 registers.
- **Each host's figures are given**, beside the pooled figure.
- **The chance level** comes from the run's real burst count. A watcher
  that flags bursts at random, at F false alarms an hour among the N
  bursts an hour that hold no own window, catches a send held in b bursts
  with chance 1 − (1 − F/N)^b. At the carrier's 1,440 windows an hour
  (two lanes, one window every 5,000 ms on average), a one-window send's
  chance is about 0.07 % at one false alarm an hour and 4.2 % at one a
  minute. The run gives N for each host and arm.
- **Checked at 2,500 sends:** the marks allow at most 6 and 130 sends
  caught. 6 gives an upper bound of 0.473 %, and 7 gives 0.525 %. 130
  gives 5.990 %, and 131 gives 6.033 %. At 2,000 sends, the arm's floor
  (D3), they allow 4 and 102.
- **A miss is read and fixed.** Deletion is not proposed (D10).
- With the carrier off, the figure is reported without a verdict, as
  registered.

### A2 (C2): bursts are built from the wire alone

D6's registered burst ("the windows that carry one message") used the
labels, and a watcher cannot see which windows belong together.

- **A burst** is built as in `BA-T58`: on each outside link's sent
  series, packets with less than 1 s between them. It is reported at
  0.1 s as well, not deciding. No label decides where a burst starts or
  ends.
- **Labels only score the result.** A window is in the burst whose span
  holds its cells on the size tap, as `BA-T58` joins a tap message to a
  burst. With the carrier off, a stem notice's cells take the window's
  place.
- **A send is caught** if any burst holding one of its windows is
  flagged.
- **Own and non-own bursts.** A burst holding any window of an own send
  is `own`, whatever else it holds: there is no `mixed` group here. An
  own burst is never a false alarm and sets no threshold. Every other
  burst is non-own and sets the thresholds, less those that start within
  30 s after an own send's "transactions queued for fluff" line
  (`BA-T58`'s rule).
- **Learning.** `size` and `combined` learn from the own bursts of the
  other cycles, as in `BA-T58`. Labels train on the other cycles and
  score the cycle held out, and never form a burst.

### A3 (C3): a watcher for the relay defect

The defect #2205 fixes: a transaction-sized broadcast arrives, and
nothing of that size leaves for the other peers.

- **What it scores.** Each received burst that can hold a transaction
  (at least 13,198 bytes, `BA-T58`'s bound) and is not one carrier
  window. Its score is the time from its end to the first sent burst of
  at least 13,198 bytes on any other outside link that is not a carrier
  link, capped at 30 s. A higher score is more suspect.
- **Carrier links are told from the wire.** Every window is of
  transaction size, so a link that carries the carrier would always
  answer. The watcher knows such a link because most of its sent bursts
  are one window's wire size, at the carrier's cadence, and leaves it
  out.
- **Why 30 s.** The relay sends a broadcast to each peer after a
  memoryless delay, with a mean of 2.5 s on an outbound connection and
  5 s on an inbound one (`FLUFF_AVERAGE_OUT_QUARTER_SECS`,
  `FLUFF_AVERAGE_IN_SECS`). With one outbound peer besides the source,
  the node stays silent for 30 s with chance e^−12. With inbound peers
  only, the chance is e^−6 (0.25 %).
- **Labels.** An own send's return is the received `tx_relay` message
  whose declared length is that send's broadcast notice, the first after
  the send's span. The send is caught if a received burst holding its
  return is flagged. Thresholds are set on received bursts holding no
  own send's return, on the other cycles.
- **Judged by A1's marks.** With #2205 in the build (A6), it should
  catch at chance. Its reducer's fixture must fail on a known-bad input:
  an own send's return after which nothing leaves.

### A4 (C4): one carrier term for every shape (D8)

- **Option 1 is ruled:** one carrier-wait term, the same for every
  shape. Its figure is not fixed. **The run uses zero**, today's timer,
  and Rick picks the figure after the run.
- **Options 2 to 5 are rejected on the record.**
  - Option 2, faster later windows, lets a watcher see pending traffic
    in the cadence (`DAEMON_RELAY_PRIVACY.md` §20.2).
  - Option 3, one large window, costs about 5.2 GB a day each way per
    node.
  - Option 4, a longer clearnet embargo, gives up the limit's bound on an
    unrelayed transaction's wait.
  - Option 5, several-window stems over Tor only, leaves this run's case,
    Tor unavailable, without cover for them.
- **The harm is corrected.** D8 registered that "a fire early on such a
  stem fluffs it nearer its origin". That is wrong. An embargo's first
  fire re-stems to the second stem, the source's alternate. Only the
  second fire broadcasts, or a first fire with no live alternate
  (`shekyl-relay` `graph/embargo.rs`, "On fire, reshape", and
  `Relay::fire`).
- **The early-fire model is corrected.**
  - The registered model drew each stem node's deadline when the stem
    reached it, so the node's own carrier wait counted against its
    embargo. The relay draws it when the node's notice's last cell
    leaves (`Relay::commit_stem`), and sets the timer aside while the
    notice is in flight (`Relay::lane_took`).
  - Drawn that way, with no drop, the share of stems with an early fire
    anywhere is 1.35 %, 18.9 % and 33.6 % at one, three and eight windows
    with today's timer. The registered figures were 1.65 %, 23.5 % and
    41.9 %. At the residual mean, 2,593 ms, it is 0.040 %, 5.85 % and
    19.8 %, against 0.043 %, 7.27 % and 24.7 % registered.
  - The new model, run with the registered clock, gives 1.68 %, 23.5 %
    and 41.8 %, and 0.047 %, 7.26 % and 24.7 %, which ties it to the
    registered figures. An early fire is a re-stem, not a broadcast:
    what reaches the network early is the early broadcasts below.
- **The model.**
  - One stem leaves its sender through a network of fresh nodes.
  - Every relay forwards it, or broadcasts it with a chance of 20 %. Each
    hop is lost silently with the drop rate's chance.
  - Each node's deadline is drawn from the production timer, whose hop
    is the model hop plus the term, from when its notice's last cell
    leaves.
  - A true hop is the model hop plus the carrier's wait: the renewal's
    residual, plus F − 1 whole intervals for an F-window notice.
  - A node's first fire, before a broadcast reaches it, re-stems on a
    new path of its own under the same rules, and it draws a second
    deadline. Its second fire broadcasts.
  - A broadcast at time T reaches every node at T plus the return,
    3,250 ms.
  - Read: T from the sender's send; the sender's early fires (its first
    fire before a broadcast reached it); and the sender's early
    broadcasts (its second).
  - 2,000,000 stems a cell. Counts are given where a share rests on
    few stems.
- **What the model leaves out.** It assumes that every node has a live
  alternate, and that the network is large enough that no stem loops
  (#2205 sends loops on). Every hop is a covered clearnet hop. The sender
  always stems, and the drop rate is the same at every hop, independent
  of the rest.
- **"Of which a copy was still alive"** splits the sender's early
  broadcasts. It counts those made while some copy of the transaction
  was still travelling or waiting to be broadcast. The rest came after
  every path had been lost, where the fire's broadcast is the recovery.
  Only an early broadcast with a copy alive is early in the sense the
  term can prevent.

**The table.** The term is added to the hop. The drop is the chance
that a hop is lost. The time to broadcast is from the sender's send, and
the counts are out of 2,000,000 stems.

**One window (modal: 1 input, depth 2; hop 202 ms).**

| Term | Drop | Time to broadcast, 99th percentile | Over 10 min | Over 30 min | Sender's early broadcasts | of which a copy was still alive | Sender's early fires |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 ms | 0.5 % | 110 s | 0.032 % (634) | 0.0001 % (1) | 0.011 % | 0.0036 % | 1.53 % |
| 0 ms | 2 % | 266 s | 0.14 % (2,788) | 0.0001 % (3) | 0.14 % | 0.021 % | 4.88 % |
| 0 ms | 10 % | 602 s | 1.01 % (20,282) | 0.0026 % (51) | 3.06 % | 0.22 % | 21.21 % |
| 600 ms | 0.5 % | 149 s | 0.11 % (2,247) | 0.0021 % (42) | 0.010 % | 0.0019 % | 1.24 % |
| 600 ms | 2 % | 405 s | 0.47 % (9,352) | 0.0091 % (181) | 0.13 % | 0.011 % | 4.47 % |
| 600 ms | 10 % | 945 s | 3.06 % (61,179) | 0.072 % (1,449) | 2.94 % | 0.14 % | 20.42 % |
| 1,300 ms | 0.5 % | 200 s | 0.23 % (4,506) | 0.014 % (280) | 0.0081 % | 0.0009 % | 1.14 % |
| 1,300 ms | 2 % | 574 s | 0.93 % (18,555) | 0.056 % (1,119) | 0.13 % | 0.0080 % | 4.32 % |
| 1,300 ms | 10 % | 1,348 s | 5.78 % (115,577) | 0.38 % (7,614) | 2.87 % | 0.100 % | 20.10 % |
| 2,593 ms | 0.5 % | 278 s | 0.40 % (8,088) | 0.050 % (1,008) | 0.0075 % | 0.0003 % | 1.06 % |
| 2,593 ms | 2 % | 858 s | 1.70 % (34,005) | 0.21 % (4,297) | 0.12 % | 0.0040 % | 4.19 % |
| 2,593 ms | 10 % | 2,068 s | 10.18 % (203,667) | 1.45 % (29,068) | 2.83 % | 0.064 % | 19.84 % |

**Three windows (8 inputs, depth 2; hop 486 ms).**

| Term | Drop | Time to broadcast, 99th percentile | Over 10 min | Over 30 min | Sender's early broadcasts | of which a copy was still alive | Sender's early fires |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 ms | 0.5 % | 224 s | 0.084 % (1,678) | 0.0006 % (11) | 0.19 % | 0.17 % | 9.19 % |
| 0 ms | 2 % | 389 s | 0.35 % (7,042) | 0.0029 % (59) | 0.53 % | 0.40 % | 12.09 % |
| 0 ms | 10 % | 799 s | 2.28 % (45,592) | 0.021 % (427) | 4.24 % | 1.42 % | 26.41 % |
| 600 ms | 0.5 % | 262 s | 0.19 % (3,718) | 0.0055 % (110) | 0.093 % | 0.083 % | 6.27 % |
| 600 ms | 2 % | 531 s | 0.79 % (15,702) | 0.026 % (519) | 0.35 % | 0.23 % | 9.24 % |
| 600 ms | 10 % | 1,151 s | 4.86 % (97,182) | 0.19 % (3,707) | 3.76 % | 0.91 % | 24.11 % |
| 1,300 ms | 0.5 % | 301 s | 0.30 % (6,089) | 0.021 % (425) | 0.050 % | 0.042 % | 4.44 % |
| 1,300 ms | 2 % | 690 s | 1.28 % (25,626) | 0.085 % (1,704) | 0.26 % | 0.14 % | 7.53 % |
| 1,300 ms | 10 % | 1,544 s | 7.74 % (154,812) | 0.61 % (12,248) | 3.44 % | 0.62 % | 22.70 % |
| 2,593 ms | 0.5 % | 379 s | 0.52 % (10,401) | 0.068 % (1,354) | 0.028 % | 0.019 % | 2.86 % |
| 2,593 ms | 2 % | 976 s | 2.15 % (42,891) | 0.28 % (5,634) | 0.19 % | 0.073 % | 5.95 % |
| 2,593 ms | 10 % | 2,256 s | 12.40 % (248,045) | 1.83 % (36,596) | 3.17 % | 0.37 % | 21.43 % |

**Eight windows (22 inputs, depth 2; hop 1,337 ms).**

| Term | Drop | Time to broadcast, 99th percentile | Over 10 min | Over 30 min | Sender's early broadcasts | of which a copy was still alive | Sender's early fires |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 ms | 0.5 % | 506 s | 0.41 % (8,309) | 0.013 % (267) | 0.99 % | 0.98 % | 18.48 % |
| 0 ms | 2 % | 718 s | 1.58 % (31,686) | 0.058 % (1,159) | 1.57 % | 1.45 % | 20.81 % |
| 0 ms | 10 % | 1,384 s | 8.71 % (174,295) | 0.38 % (7,584) | 6.14 % | 3.41 % | 32.85 % |
| 600 ms | 0.5 % | 551 s | 0.65 % (13,076) | 0.032 % (647) | 0.63 % | 0.62 % | 15.06 % |
| 600 ms | 2 % | 853 s | 2.32 % (46,347) | 0.13 % (2,694) | 1.13 % | 1.01 % | 17.61 % |
| 600 ms | 10 % | 1,719 s | 11.93 % (238,687) | 0.86 % (17,183) | 5.40 % | 2.65 % | 30.27 % |
| 1,300 ms | 0.5 % | 601 s | 1.00 % (20,091) | 0.059 % (1,171) | 0.41 % | 0.40 % | 12.23 % |
| 1,300 ms | 2 % | 1,023 s | 3.21 % (64,197) | 0.26 % (5,228) | 0.84 % | 0.72 % | 14.89 % |
| 1,300 ms | 10 % | 2,125 s | 15.20 % (304,029) | 1.62 % (32,327) | 4.80 % | 2.04 % | 28.10 % |
| 2,593 ms | 0.5 % | 683 s | 1.68 % (33,666) | 0.12 % (2,432) | 0.21 % | 0.21 % | 8.91 % |
| 2,593 ms | 2 % | 1,321 s | 4.65 % (92,997) | 0.52 % (10,441) | 0.54 % | 0.43 % | 11.74 % |
| 2,593 ms | 10 % | 2,845 s | 19.88 % (397,678) | 3.24 % (64,751) | 4.16 % | 1.37 % | 25.62 % |

**With no drop**, where only a short timer fires:

| Term | Early broadcasts, 1 window | 3 windows | 8 windows | Stems with any fire, 1 / 3 / 8 windows |
|---:|---:|---:|---:|---:|
| 0 ms | 0 | 0.099 % | 0.82 % | 1.35 % / 18.92 % / 33.64 % |
| 600 ms | 0 | 0.037 % | 0.50 % | 0.53 % / 13.70 % / 29.53 % |
| 1,300 ms | 0 | 0.012 % | 0.30 % | 0.20 % / 9.93 % / 25.48 % |
| 2,593 ms | 0 | 0.0027 % | 0.13 % | 0.040 % / 5.85 % / 19.85 % |

**What this finds.**
- **At one window, the term barely moves the sender's early
  broadcasts**, at any drop rate: from 0.011 % to 0.0075 % at 0.5 %, from
  0.14 % to 0.12 % at 2 %, and from 3.06 % to 2.83 % at 10 %. Nearly all
  of them come after every copy was lost. With no drop there are none at
  any term: 0 of 2,000,000 stems.
- **At several windows, the term cuts the early broadcasts made while a
  copy was alive.** At eight windows and a 0.5 % drop they fall from
  0.98 % to 0.21 %, and with no drop from 0.82 % to 0.13 %.
- **The term's cost is the time to broadcast when a hop is lost.** At one
  window and a 2 % drop, the share over 30 minutes rises from 3 stems in
  2,000,000 at zero to 0.21 % at 2,593 ms. At 10 % it rises from 0.0026 %
  to 1.45 %. At eight windows and a 10 % drop, the 99th percentile passes
  30 minutes from 1,300 ms on.
- **`BA-T58`'s fire rates are not a drop rate.** Most of its fires are
  probably loops (Rick, 2027-01-02): a relay that stops a looped stem
  loses 53 % of stems at 8 nodes (#2205's `DAEMON_RELAY_PRIVACY.md`
  §103.3), and #2205 sends them on. The run's fires per stem (A6) give the drop
  rate at which this table is read.

### A5 (C5): several-window sends

- **At least 200 own sends of two or more windows in each arm**, at
  least 50 of them of eight windows.
  - The send loop makes about 6 % of its sends with 8 inputs (three
    windows) and 4 % with 22 inputs (eight windows): about 150 and 100
    an arm at 2,500 sends.
  - The send loop's wallets must hold enough inputs for these sends.
    That is part of the run scripts.
- **Read apart from one-window sends**, per arm, with early fires and
  early broadcasts counted. An early fire is a re-stem: this node's
  second "a stem was sent" line for one transaction, before the
  transaction came back broadcast. A looped stem sent on logs no such
  line. An early broadcast is a fire's broadcast (A6's line) before the
  transaction came back.
- **The marks judge all own sends, pooled.** The several-window group is
  read against them, with its own bound, and is not judged. At 200 sends,
  no count meets the 0.5 % mark: none caught gives an upper bound of
  1.49 %. It takes 598 sends with none caught to meet it.

### A6 (C6): the build, and silent drops

- **The build** is `dev` holding #2179, #2205 with both of Rick's
  additions, and RV-Q1 (#2207) with its carrier term at zero. Every host
  runs it, the load hosts as a normal build.
- **The zero is one committed line**, on a run branch of this test's
  own, `run/ba-t69`. The branch is cut from `dev` after RV-Q1 merges and
  after Rick's go, pushed, and never merged. The line sets
  `verify_cost::CARRIER_WINDOW_WAIT` to `DerivationMs::assumption(0)` and
  leaves `params::carrier::MEAN_STEM_WINDOW_WAIT_MS` (2,593 ms) alone.
  It is not on this record's branch, which merges into `dev`. At zero,
  RV-Q1's `the_carrier_lengthens_the_embargo_of_the_stems_it_takes` is
  vacuous and fails, and that commit says so.
- **Silent drops are measured as embargo fires per stem.** On each
  measuring host and arm, the count is this node's re-stems plus its
  fires' broadcasts, over the stems it sent, own and relayed. Loops no
  longer cause fires, so what remains is a lost hop or a short timer.
  A4's table is read at the rate found.
- **A line for each fire that broadcasts**, in the measurement build only
  (`measurement-spans`). That means a second fire, or a first fire with
  no live alternate. The line names the transaction and which fire it
  was. A default build never logs it. It is built after the go, with a
  test that names its red edit.

### A7 (C7): `CBS-E6`

`CBS-E2` and `CBS-E3` stay closed. `CBS-E6` is reopened for one
question, large transactions on the carrier, which this run answers
through A5. The text is in #2179's `COVER_BY_SHAPE.md`.

## What is owed before the go, and after it

Rick has ruled the pass mark (A1) and the several-window stems (A4).
After the go, each item below is its own change, each new test naming
its red edit and run red:

- the carrier's window record, in the measurement build only (D4);
- the line for each fire that broadcasts, in the measurement build only
  (A6);
- the reducers: the window labels joined to the tap; `R7`'s test and its
  validity check; `BA-T58`'s watcher on bursts from the wire (A2); the
  relay-defect watcher (A3); and fires per stem (A6). Each has a
  fixture that must fail on a known-bad input;
- the run scripts: `BA-T58`'s, with Tor off, the carrier setting per arm,
  the send rate raised, and the several-window sends (A5);
- the run branch `run/ba-t69`, with the zero term (A6), once RV-Q1 has
  merged.

The derivation tools for D8, D9 and A4 are scratch tests over
`shekyl-relay-privacy`, `shekyl-tx-weight`, `shekyl-levin` and
`shekyl-link` at `dev` with #2179's revert, not committed. They print
their inputs and a control line each (the modal clearnet cell at zero wait:
hop 192 ms, floor 36.25 s, deadline 230 s; the residual mean 2,591 ms
against 2,593 ms exact). A4's model also reproduces D8's registered
early fires, under the registered clock. The RV-Q1 lane checks this
record's figures against its own.
