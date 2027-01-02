# TSR-W3 Round 0: the persona host on the shared Tor supervisor

**Status:** RULED, Round 0 (rule 126). Rick ruled `TSR-Q24` and `TSR-Q25`
on 2026-12-10, and on 2026-12-11 ruled `TSR-Q29` and approved `TSR-Q26`,
`TSR-Q27`, `TSR-Q28` and `TSR-Q30` as written with one change (§7: the
endpoint-outlives-its-Tor test runs on a real Tor). The wallet lane
answered `TSR-F30` on #1790 (§6.2). The build can start. Bound, not reopened:
[`TOR_SUPERVISOR_LIFT_ROUND.md`](TOR_SUPERVISOR_LIFT_ROUND.md) §0.2 and
§0.3.

**Decision authority:** this document proposes; Rick rules. The wallet
lane reads §1 before either lane builds on it, and reviews the build.

**Pinned sha:** `641f32d66b12794394d3bf100e1465a606693c09` (`dev` tip,
2026-12-10). Every `path:N–M` below was read at this sha. Paths are
relative to `rust/`. The single-stake round is read at its pull request's
head, `c17aa6bbcf` (#1790, a draft, not on `dev`).

**Order (Rick, 2026-12-10):** the wake PR first, on its own (#1791). This
PR merges before the single-stake PR. No `Found` check is added to the old
supervisor by anyone. Tests run on real Tor, with no stand-in for
behaviour under test (§9).

---

## 0. How to read this

### 0.1 Identifiers

Decisions continue the `TSR-Q` family at `TSR-Q24`. Findings continue
`TSR-F` at `TSR-F28`. Both families are registered, so this document adds
no prefix. `SV-Q` and `BD-Q` are the wallet lane's and are cited, never
minted here.

| Id | What | Section |
| --- | --- | --- |
| `TSR-Q24` | What `OnionConfirmed` is minted on | §1.1 |
| `TSR-Q25` | What `OnionDropped` is minted on | §1.2 |
| `TSR-Q26` | The persona's six host bodies | §2 |
| `TSR-Q27` | The persona's `Start` values | §3 |
| `TSR-Q28` | The alarm producer, and what re-reads a verdict's age | §4 |
| `TSR-Q29` | One timeline for a persona's first publish | §6 |
| `TSR-Q30` | The deletion list and the teardown order | §7, §8 |
| `TSR-F28` | `Reachable` alone is not the brief's "confirmed" | §1.1 |
| `TSR-F29` | Nothing sends `DEL_ONION` at a stop, in either supervisor | §1.2 |
| `TSR-F30` | "The persona's challenge window" is the producer's read schedule; the standoff fits it | §6.2 |
| `TSR-F31` | A shared shutdown links what a spread boot does not | §6.4 |

### 0.2 What was read and found empty

- **A persona-side probe table.** `shekyl-p-serve` has no `Recognised`
  type, no slot table and no constant-time compare. Its connection task
  goes from `read_head` to `resolve` with no step between
  (`shekyl-p-serve/src/serve.rs:506–530`). The lift round's §4 is design
  only.
- **A producer for the onion row.** Nothing arms, raises or clears
  `AlarmCondition::OnionReachability` outside tests
  (`shekyl-operator-alarm/src/lib.rs:127–136`).
- **A stop notice from the instance.** The shared crate has no "ended"
  callback and no remove-onion ask. A host stops an instance through
  `InstanceOwner::stop` and learns it has ended when `Instance::run`
  returns (`shekyl-tor-supervisor/src/driver/inbox/mod.rs:154–178`).
- **`VERDICT_FRESH`, `unchecked`.** In no `.rs` file.

---

## 1. The seam with the single-stake round

The persona host exposes two witness types. Each has a private field and
one minting site, and neither is `Clone` or `Copy`. The wallet lane's
branch already carries the second under another name: `OnionDown`, minted
by `PersonaServingHost::shutdown` and taken by `start`, with
`StartFailed { error, predecessor }` handing it back
(`shekyl-p-host/src/host.rs` at `c17aa6bbcf`). The ruled names are used
here. `OnionDown` becomes `OnionDropped` when that branch rebases onto
this one, and two things about it change with the name (§1.2): a shutdown
can fail to mint one, and `start` no longer reads "no token" as "first
persona".

### 1.1 `OnionConfirmed` (`TSR-Q24`, RULED 2026-12-10)

**`TSR-F28`: the core's `Reachable` is wider than "confirmed".** The brief
says confirmed means "the node's own probe arrived and its directory check
agrees". The core sets `Inbound::Reachable` when the probe arrived and the
directory verdict is `Held` **or `Unmatched`**, and its own comment says of
the second: "The probe alone (`Unmatched`) is answered from Tor's own
cached descriptor, so it is no fact about the path"
(`shekyl-tor-control-client/src/supervisor/core/probe.rs:697–705`). So
"the last verdict was `Reachable`" would mint a confirmation the
directories did not agree with. SV-Q4's `Found` needs the directories.

A persona's host can tell the two apart without a new signature: in the
fold that settles a check, the driver says `Said::DirectoriesUnmatched`
before it calls `inbound`
(`shekyl-tor-supervisor/src/driver/mod.rs:635–651`). That makes a bond
gate depend on the order of two log lines, which is not a contract.

**Ruled (Rick, 2026-12-10): the field, as a rule 126 A1 reopening
entry.**

- **The frozen surface:** `InstanceHost::inbound`'s input, `Inbound`. A1
  freezes dispatch inputs with the signature, so a field on a variant is
  a change to what L2 landed.
- **The evidence:** `TSR-F28`. The frozen shape cannot carry the fact the
  bond gate is ruled to wait for.
- **The amended contract:** `Inbound::Reachable` carries how the
  directories answered, `directories: Held | Unmatched`. No method of
  `InstanceHost` or `Beside` changes.
- **The daemon reads it too.** Its restricted status says which of the
  two stands, so a `reachable` that rests on the probe alone is told
  apart from one the directories agreed with. That is a change to
  `daemon_status`'s `tor.onion` on the wire: it takes the next RPC minor
  when it is written, and its words come to `INPUT_GRAMMAR.md` with it.
  The build proposes the wire's shape and names; this round does not.
- **Refused:** the persona's host keeping the last
  `Said::DirectoriesUnmatched` it was told and reading it at `inbound`.
  It edits nothing, and it rests the bond gate on the order of two calls
  in the driver.

**The shape.**

```rust
/// This persona's onion was reachable by this instance's own evidence
/// when this was minted: its probe came back through the onion, and the
/// directories it asked held the descriptor it published.
#[must_use]
pub struct OnionConfirmed {
    slot: PSlot,
    _minted_by_the_host: (),
}

/// The host's hand to whoever gates on a confirmation. It shares the
/// host's verdict and clock, and holds no witness.
#[derive(Clone)]
pub struct Confirmations { /* private */ }

impl Confirmations {
    /// `None` unless every condition below holds at the call.
    pub fn confirmed(&self) -> Option<OnionConfirmed>;
}

impl<P: ServeSetPinner> PersonaServingHost<P> {
    pub fn confirmations(&self) -> Confirmations;
}
```

`PSlot` is `shekyl-types`'s, which `shekyl-p-host` already depends on;
the host is given its slot at `start`.

**How it crosses to the gate.** On #1790 the gate's lane reads the host's
posture watch and matches `TorPosture::Ready`
(`stake_engine/serving/lane.rs:147` at `c17aa6bbcf`). `Confirmations`
takes that watch's place in the lane: a handle the serving task hands
over at start, as it hands the posture receiver today. The witness is
minted by the handle's one method at the moment the lane asks, and once
the host has stopped the handle mints nothing, because the route is
down.

It is minted only when all of these hold, read at the call:

1. the last verdict the instance gave is `Reachable` with `Held`;
2. it was given on the route that is up now (the `RouteMark` of the last
   `route_up`, with no `route_down` since);
3. its evidence, aged on the wake PR's clock (awake time plus the sleep
   since), is younger than `VERDICT_FRESH` (§4).

The bond-post gate takes it by value, for the persona whose slot it
names, immediately before the post. It is not stored: a confirmation held
for an hour says nothing about now. The witness carries the slot so that
A's confirmation cannot admit B's post.

**What the staker can rely on, in one sentence (brief §4 item 4):** when
the post goes out, this node's own probe had come back through the
persona's onion and the directories it asked held the persona's
descriptor, no longer ago than `VERDICT_FRESH`. It is the node's own
evidence (the island rule, lift round §0.2 item 4). The floor-device run
on #1615 showed a stranger on a bad link can still fail for minutes after
it. That limit is stated in the persona's words and is not engineered
around.

### 1.2 `OnionDropped` (`TSR-Q25`, RULED 2026-12-10)

**`TSR-F29`: no `DEL_ONION` is sent at a stop.** An owned Tor ends with
its control connection, so it is sent nothing
(`shekyl-tor-control-client/src/control/actor.rs:1087–1098`), and a
persona's Tor is always launched by its instance. The shared driver sends
`DEL_ONION` only as the first half of a republish. The onion stops
answering when Tor exits. This round does not add a `DEL_ONION` at the
stop: an exited Tor is the stronger fact, and Tor's specification gives a
service no way to withdraw a descriptor from the directories either way
(§6.3).

**The shape.**

```rust
/// This persona's Tor has exited, so its onion answers nobody.
#[must_use]
pub struct OnionDropped {
    _minted_by_shutdown: (),
}

/// Nothing proves this persona's Tor has exited.
pub struct StillUp { /* private */ }

/// What admits a start: the first persona this process serves, or the
/// one before it gone.
pub enum Predecessor {
    First(FirstInProcess),
    Dropped(OnionDropped),
}

impl<P: ServeSetPinner> PersonaServingHost<P> {
    pub async fn shutdown(self) -> Result<OnionDropped, StillUp>;
    // start(.., predecessor: Predecessor) -> Result<Self, StartFailed>
}
```

`FirstInProcess` has a private field and one minting site, a function
that returns it once per process and `None` after. On #1790, `start`
takes `Option<OnionDown>` and `None` means a first persona; a caller left
with nothing after a failed shutdown would hold the same `None`. With
`Predecessor`, that caller holds neither a `FirstInProcess` nor an
`OnionDropped`, so no start compiles into a path that reaches it.
`StartFailed` hands the `Predecessor` back, as it hands the token back
today.

It is minted only when `Instance::run` has returned, `Ok` or with an
`InstanceEnd`. On every path out of its loop the driver awaits the
control actor's shutdown, which reaps the child inside its grace and kills
it past that (`shekyl-tor-supervisor/src/driver/mod.rs:457–493`). An
instance that never launched a Tor returns the same way, and its onion
was never up.

**What the witness does not say.** A's descriptor outlives A's Tor: the
directories hold it for up to three hours after the exit (§6.3), and a
caller in that time gets no introduction. B waits on the exit of A's Tor,
never on the descriptor's expiry. `OnionDropped` says the onion answers
nobody; it does not say the directories have forgotten it.

**When none can be minted (rule 82).** If the instance's task panicked or
was cancelled, `run` did not return and nothing proves the Tor is gone.
`shutdown` returns `StillUp`. No persona can start in this process again,
the wallet raises the operator alarm SV-Q4 already defines for "serves
neither", and the remedy it names is to restart the wallet. A wallet's
exit closes the owning control connection, which ends the Tor, and the
new process mints its own `FirstInProcess`.

---

## 2. The persona's host bodies (`TSR-Q26`, RULED 2026-12-11)

One type in `shekyl-p-host`, `PersonaHost`, implements `InstanceHost` and
is started with `Alone`. No signature L2 landed is edited.

| Method | Body |
| --- | --- |
| `route_up(socks)` | Records `socks` and returns a `RouteMark` from the host's own counter. Publishes the transport as ready on the host's posture watch, which the alarm board's transport rows read. |
| `route_down(mark, cause)` | Clears the route if `mark` is the current one. Publishes restarting, or stopped for `RouteDown::Stopped`. Clears any confirmation (§1.1 condition 2). |
| `probe_route(pair)` | `Proxy::authenticated_shared(socks, pair)` over the recorded route; `None` with no route. |
| `mint_probe()` | Draws a 32-byte nonce, puts it in the serving endpoint's probe table, and returns the request bytes the lift round's §4.1 fixes. `Held` is the table's slot guard: dropping it empties the slot. `None` when every slot is taken. |
| `inbound(mark, onion, verdict)` | Ignores a verdict for a route that is not the current one. Keeps the verdict for `confirmed()` and the alarm producer (§4). `onion` is read by nothing and written nowhere. |
| `say(said)` | Renders the persona's table: each variant's kind at a fixed level, never an error's `Display` (lift round §3.5), no `TorLog` line, and `Posture` and `Progress` dropped (the wallet's surface is the alarm board). `WSS-20` covers the crate. |

**Recognition** is the lift round's §4, built as ruled: after the cap, the
connection task's first step after `read_head`, a fixed array of slots
compared in constant time over all 32 bytes, and
`Recognised::Probe | Request(Head)` so that `resolve` and the signer take
only a `Head`. On a match the endpoint posts the arrival to the instance
with the tick and the sleep total read there (the wake PR's
`ProbeArrival::asleep`).

**The table's size** is the number of probes one instance can have in
flight, which the core holds at one, plus the nonce of a probe whose
`Held` has not dropped yet. The build states the bound it proves and sizes
the array from it; this round does not pick the literal.

---

## 3. The persona's `Start` values (`TSR-Q27`, RULED 2026-12-11)

As the lift round's §3.2 lists them, with nothing added:

| Value | Persona |
| --- | --- |
| `root` | `<wallet>.tor`, the directory the old supervisor uses (`shekyl-engine-file/src/paths.rs:192`) |
| `dirs` | `DataDirs::Durable`, which leaves STAGED here |
| `onion` | `OnionSource::Persistent`, the identity derived from the seed for the slot; never written to disk |
| guards | managed, which the driver sets for any persistent onion |
| `pin` | `PinSource::Discover` with the wallet's `tor-file` |
| `ports` | `SERVING_VIRTUAL_PORT` and `SERVING_MAX_STREAMS` |
| `socks_timeout` | `SocksTimeout::TorDefault`: the persona's probe dial has the core's bound and no dialer deadline of its own |
| `engine` | an `EngineService` the serving task starts for its host and drops after the host's shutdown; a wallet process has no other. Every `MonotonicClock` in a process reads one origin, so its stamps and the endpoint's are on one timeline |
| `draws` | the persona's own, from the operating system's random source |
| `free_space` | the serving store's probe |
| `policy` | `Policy::provisional()`, the daemon's |

**One thing to check in the build, named now.** The old supervisor keeps
Tor's files directly in `<wallet>.tor`; `Durable` keeps them in
`tor-data` under the root. An existing wallet's guard state is therefore
not found at the first start on the new driver, and its guards are drawn
again once. Before genesis that is acceptable, as the daemon's root move
was (lift round §0.3 item 3). The PR body and a `changelog.d` entry name
it (Rick, 2026-12-11).

---

## 4. The alarm producer (`TSR-Q28`, RULED 2026-12-11)

The record is the lift round's §7, agreed with the wallet lane. What this
round adds is how it is driven.

- **The row** is `AlarmCondition::OnionReachability`. Its alarm is
  `AlarmLifetime::WhileWatched`: an episode that also ends whenever the row
  is disarmed (lift round §7 item 6), so the disarm reason, not a finding
  whose age no longer moves, is what the row says while the check cannot
  look. The producer holds its `check_guard` for the instance's life, and
  the serving task's not-serving report takes the row too.
- **The bound.** `VERDICT_FRESH = DESCRIPTOR_LIFETIME + WAKE_FLOOR +
  CHECK_LONGEST + REPLY_BOUND`, a `const` built from the core's constants
  and never a literal: 3 h 8 min 2 s as they stand
  (`shekyl-tor-control-client/src/supervisor/core/mod.rs`). After a wake
  the overdue check waits `WAKE_FLOOR` for Tor's own round; then one whole
  check, its first attempt held by the young round and its second with a
  delay of its own, and the refetch between them.
- **What re-reads the age.** `inbound` is called only when the verdict
  changes, so a verdict that goes stale produces no call, and a deadline
  on the timing engine counts awake time, so it would fire late by any
  sleep. The late-wait rule the driver exports (`slept`) reads the same
  awake clock and cannot see a suspend, which is what the wake PR found.
  So the producer keeps no deadline of its own. It re-reads the age at
  three moments, each with the clock's sleep total read then:
  - when the verdict changes;
  - when the instance says `Said::Resumed` through `say`. With the wake
    PR the driver sees a suspend by the sleep total and says so in the
    pass that folds the wake, before the wake's own probe is scheduled.
    So a persona that slept past the bound raises `unchecked` at the
    wake, ahead of the next arrival;
  - at every tick of the health probe the serving task already runs
    (`config.refresh_cadence`, 60 s of awake time in production,
    `shekyl-engine-core/src/engine/stake_engine/serving/task.rs:481–486`),
    as the backstop for a verdict that goes stale with no wake.

  Under `Alone` the persona never hears `Woke`, and does not need to.
- **The age** is the verdict's evidence on the wake PR's clock: awake
  time plus the sleep since. An anchor (the route's rise, or a finding
  giving way) reads the sleep total first and the tick second. A reading
  of the age does the opposite. A suspend between the two reads is then
  in the age either way. The persona reads the process clock's sleep
  total at each read, where the node's status uses the total its core has
  folded. Between a wake and the fold that counts it the persona's age is
  therefore the older of the two, which can only withhold a confirmation. A persona that slept past the bound raises
  `unchecked` at the wake and clears it when the next probe comes back.
- **The states**, as the lift round's §7 item 8 lists them: clean only for
  `Reachable` with `Held` younger than the bound; live for `Unreachable`
  at any age; disarmed as "the first check is pending" for a young
  stretch with no finding on the route (no verdict yet, `NotOffered`, or
  `Publishing`), aged from the route's rise or from the moment a finding
  gave way, sleep counted — the core's `Publishing.since` is not that
  instant, it is a bare tick with no sleep total — and a live alarm with
  the `unchecked` cause past the bound. `Reachable` with `Unmatched`
  (§1.1) is not clean: it is
  `unchecked` once older than the bound and pending before it.
- **`refused`** joins `ServeHealth` as its own cause, read from the serve
  counters the health probe already samples. The persona's words for
  `probe-missed` point at it when it is live.
- **The words** never say the onion is unreachable for `unchecked`, and
  carry no address, service id or clock time on any surface.
- **Wire.** `unchecked` is one new cause on `shekyl-tor-status`'s wire
  type, and the pending reason one new disarm reason: a minor bump of the
  wallet RPC, with their names brought to `INPUT_GRAMMAR.md` Part M.

---

## 5. What "confirmed" means

§1.1 states it. It is repeated in the staker's documentation in those
words, with the limit beside it
([`STAKER_OPERATOR_GUIDE.md`](../STAKER_OPERATOR_GUIDE.md), "What
'Reachable by challengers' tells you").

**The limit: an outage is seen at Tor's report or at the persona's own
check on silence, whichever comes first (Rick, 2026-12-12; it replaces
2026-12-11's "no timer, no probe of its own" for the persona).** Tor
handles Tor. While the instance's Tor says it cannot reach its network, or
that no directory answers, the core's verdict is `Unreachable` with the
cause `network-down` (`TOR_SUPERVISOR.md` §4.5), so no `OnionConfirmed`
mints and the row is a live alarm with that cause. When Tor says it reaches
its network again the verdict is `Publishing`, a check is scheduled at
`probe_after_min`, and the row is clean again only when that check returns
`Reachable` with `Held`.

Tor does not always say it. On the floor device, with the link taken down
under a running Tor, the manager's cause changed 61 s after the link went
in one run and Tor's log first spoke 991 s after it in another
(2026-12-11). In two more runs of the same outage it never spoke, in
1,801 s and in 7,200 s, and the row read `confirmed` throughout: the
instance checks after Tor's own upload rounds, and with no network Tor
completes none (legs 5 and 6, shekyl-dev
`data/tsr-acceptance/2026-12-11-w3-falsifier/` and
`data/tsr-acceptance/2026-12-12-w3-leg6/`).

So the persona's host asks for a check of its own on silence
(`shekyl-p-host`, `tor::silence`). While the row reads `confirmed`, when
nothing has come in through the onion for `CHECK_SPACING` (15 minutes), it
sends the instance `CheckWanted`. What comes in is anything the serving
endpoint reads a head of: the instance's own probe, or any request, served
or refused. An arrival restarts the wait and does nothing else: it mints no
confirmation and moves no verdict. The want is the one the daemon's node
layer sends, and the check it starts is the one a round schedules, under
the same gates and spacing. The manager is unchanged, and it still never
reads a single circuit's failure (`TSR-Q14`).

**The bound.** With the link dead and Tor silent, the row leaves
`confirmed` within `LEAVES_CONFIRMED_WITHIN`, 1,350 s after the link
went. That is the spacing after the last arrival, which is no later than
the link's loss, and then one check whose probes never arrive:
`MISSED_CHECK_LONGEST`, 450 s, two probes each held by a young round
(`HELD_PROBE_LONGEST`, 180 s each) and three `REPLY_BOUND`s (30 s each):
the refetch, and each probe's directory fetches accepted late. The spacing
never holds the ask back. A check begun inside it either brought its
probe back, which is an arrival and moved the ask later, or is missing on
the dead link and reaches its own verdict sooner. It is not a hard bound,
for the reason `CHECK_LONGEST` is not one: a directory fetch waits its
turn behind the control queue. Its error shows `confirmed` longer, and
alpha.13 is where it is measured (below). An outage shorter than the bound is seen only if
Tor reports it. Once the link returns, the `Impaired` verdict's republish
and its round's check bring the row back, and it is clean only when that
check returns `Reachable` with `Held`.

**What the floor device showed (Rick, 2026-12-13).** With this change,
the link taken down under a running Tor for 2,400 s, the row left
`confirmed` 72 s after the link went, stayed out while it was down, and
came back 234 s after the link returned, after a check made on the
returned link (leg 7, shekyl-dev `data/tsr-acceptance/2026-12-13-w3-leg7/`).
It left on Tor's report: Tor said its network was down before the
persona's check on silence was due, so in that run the check did not take
the row out. The run did show the ask itself on the floor device, with the
link up: one check per spacing of silence, each asked 900 s after the last
check's probe came back, and none while the row was not `confirmed`. That
run closes the FOLLOWUPS row. The check on silence on a dead link is
covered by its tests, which keep Tor silent (§9), and alpha.13 is its real
test. What to watch for there: a persona's row leaving `confirmed` on a
real outage with no network-down report from Tor, so its cause is a missed
probe and not `network-down`. That is the check on silence working. A row
that stays `confirmed` through an outage longer than
`LEAVES_CONFIRMED_WITHIN` is its failure.

**The cost.** At most one check per spacing of silence: the probe's
introduction and rendezvous circuits and one circuit per directory, as
`CHECK_SPACING` states, and no directory asked more often than Tor's own
client asks it. A persona that challengers dial asks for none.

---

## 6. One timeline for a persona's first publish (`TSR-Q29`, RULED 2026-12-11)

### 6.1 The anchors, on their own clocks

| Anchor | What it is | Clock | Counts a sleep |
| --- | --- | --- | --- |
| BD-Q2's due | `max(a + 1 + s, request)`; `s ~ U[0, W]` drawn once and persisted (`ARCHIVAL_BOND_POST_DELAY.md` BD-Q2, ruled) | the daemon's claimed block count | yes: the chain moves while the machine sleeps |
| SV-Q7's gap | the drop of A's onion, plus a fresh `U[0, W]`; `W` is `DEFAULT_ENTRY_GAP_WINDOW`, 600 blocks (`SINGLE_STAKE_ENTRY.md` SV-Q7, ruled 2027-01-01) | block count | yes |
| The launch standoff | `U[0, 10 min]` before the host starts, at every start (`shekyl-engine-core/src/engine/stake_timing.rs:165–215`, "UNDERIVED, and deliberately named as such") | a tokio sleep: awake time | no |
| `TSR-F27`'s delay | on each instance's first publish after a boot (lift round §10) | none added: §6.2 item 3 | |

Two axes, blocks and awake seconds. They are not added.

### 6.2 The proposal

1. **The persona's `TSR-F27` delay is the launch standoff it already
   has.** It sits before `PersonaServingHost::start`, so before the
   instance exists and before any publish; it is drawn per start from the
   persona's own source; and it is already independent of the daemon. No
   second delay is added inside the instance. The instance publishes as
   soon as its Tor is ready.
2. **B's first publish goes at the latest of its anchors.** The serving
   task starts the launch standoff only when the block count has reached
   both BD-Q2's due and the end of SV-Q7's gap. The gap's start is the
   block count read when `OnionDropped` is minted. The standoff then runs
   in awake time. So the order is: both block anchors reached, then the
   standoff, then start.
3. **The daemon waits for nothing.** Its Tor starts at once and its onion
   publishes when Tor is ready. No delay is added to the daemon's start
   and no value is added to `Start`.
4. **`TSR-F27` and `TSR-F31` are one stated limit, not a mechanism: a
   persona and a node on one host share uptime.** They start after the
   same boot and stop at the same shutdown or link loss. The persona's
   standoff spreads its start from the daemon's by a draw; nothing
   spreads the stop. What an observer can do with that is small:
   - A crawler cannot time an onion's drop to minutes. In the
     floor-device run on #1615 our own answer key, dialing a node on a
     48 kbit link whose onion was up, reached it on 28 of 62 dials before
     the node's verdict. A failed dial is therefore weak evidence that an
     onion has gone, so only long outages correlate between two
     addresses, and slowly.
   - The exact time of a publish is visible only to a directory that
     holds both descriptors.

   **Reopening criterion:** evidence that an onion's liveness can be
   polled reliably at minute resolution.

**`TSR-F30`: "the persona's challenge window", answered by the wallet
lane (2026-12-11, on #1790).** The lift round sizes the persona's share
against it and says "the persona cannot afford minutes". No document
defines a window by that name. What exists is the honest producer's read
schedule (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §5.3 and §9.2 to §9.4;
`shekyl-bundle-producer/src/plan.rs`, `read.rs`):

- **A challenger retries.** A draw plans up to `CHALLENGE_READS` (3) reads
  at heights at least `READ_SPACING` (30 blocks) apart, and the next read
  runs only when the one before ended stall-class, which an unreachable
  persona is. Against a silent persona one read is two dials; the read
  is bounded by `READ_CEILING_BLOCKS` (20, with `SF-D14`'s descriptor
  fetch).
- **The protocol sets no bound tighter than W₂.** Only the read count is
  consensus; the spacing and the margin are the producer's own and
  provisional. Under that schedule an outage on its own loses a draw only
  if it spans `2 × READ_SPACING − READ_CEILING_BLOCKS` blocks, 41 as the
  constants stand. The bound is the expression, not the number.
- **A completed exchange is final.** A persona that is reachable and
  answers with anything other than a good read loses that draw on that
  read. So what a restart has to meet is "unreachable, or serving"; how
  long the outage lasts comes second.
- **The ten-minute standoff fits** at the target block interval: at most 5
  blocks of the 41. On a chain running far above its target rate the
  conversion from minutes to blocks fails and nothing is claimed.
- **Not covered:** the rest of a restart's outage, which is Tor's
  bootstrap and the descriptor's publish and propagation. Neither has a
  measured figure.

The challenge schedule gives no reason to shorten the ten minutes, so
they stay, and the standoff's own reopening criterion still governs it.

### 6.3 The wargame

The observer polls A's public onion, runs directories, and learns B's
address when B's bond post lands on chain. Facts from Tor's specification
(rend-spec, sections named):

- A descriptor is indexed by a blinded key that changes each time period,
  and directories "do not have access to the public key of the service"
  ([SUBCRED]). The blinded key is `A' = h A` with
  `h = SHA3_256(BLIND_STRING | A | s | B | N)`, where `N` carries the
  period's number and length and `s` is "an optional secret"
  ([KEYBLIND]): "Given only the public key and the nonce, there is a
  function that gives pk_n." The appendix does not say whether services
  use `s`. This round assumes the worse case for us, that they do not: a
  directory that later learns an address can then recompute its blinded
  keys for past periods and look for them in what it logged.
- A service sets its descriptor's lifetime to 180 minutes and a directory
  "SHOULD expire" it then ([DESC-OUTER], [EXPIRE-DESC]). The
  specification states no way to withdraw one.
- A descriptor is stored at two replicas of four directories each by
  default ([WHERE-HSDESC]).

| The observer wants | What it sees | What stands in the way |
| --- | --- | --- |
| To pair A's drop with B's appearance | A stops answering when its Tor exits, within seconds, to anyone polling. B's first upload is seen by B's directories, which can date it once B's address is public. | SV-Q7's gap and BD-Q2's due: B appears at the later of two draws over hundreds of blocks from A's drop. The pairing signal is one sample from that spread per succession. |
| To pair B's appearance with B's bond post | The post is gated on `OnionConfirmed`, so it follows B's first publish by at least one check. | Nothing hides the order: publish, then post. It is forced, as principal sync before the onion is. What is blurred is the interval, by the check's own drawn delays. The staker's documentation says the post follows the onion. |
| To pair a daemon's onion with a persona's on one host | Both appear after a boot and both stop answering at a shutdown or a link loss. | Not prevented: the stated limit of §6.2 item 4. The persona's standoff spreads the two first uploads by one draw, and the uploads go to different directories. A failed dial does not date a drop to minutes, so the pairing needs long outages and many of them. |

**`TSR-F31`: a shared shutdown links what a spread boot does not.** The
daemon's onion and the persona's stop answering at the same moment when
the host stops or loses its link, whatever spread the boot had. The lift
round states shared fate as a residual for link loss, resume and a clock
step; a stop belongs in the same list. It is recorded with `TSR-F27` as
the one limit of §6.2 item 4. The answer to shared fate is separate
hosts, which the operator chooses.

---

## 7. The deletion list (`TSR-Q30`, RULED 2026-12-11)

**Deleted with this PR:**

- `shekyl-tor-control-wallet` as a crate: `service.rs` (1,610 lines: the
  supervisor loop, the 300 s bootstrap kill, the backoff and
  `SupervisorPolicy`, the per-spawn pin re-check, `WalletTorControl`,
  `WalletTorControlConfig`, `TorBinarySource`, `ServingPosture`),
  and `onion_service.rs` (401 lines).
- Every `WalletTorControl` use: all are in `shekyl-p-host/src/host.rs`
  (the field, `start`, `posture`, `shutdown`).
- `tor_service_config` and its uses in
  `stake_engine/serving/{tor_config,task}.rs`, replaced by the `Start`
  values of §3.

**What survives, and where:**

- `tests/circuit_isolation.rs` (763 lines) is not the supervisor's test.
  It is the per-persona circuit-isolation measurement of the persona's
  own dials (DQ-T0.4), and it imports `shekyl-p-transport` and
  `shekyl-tor-control-client`, nothing of the wallet supervisor's. It
  moves whole to `shekyl-p-transport`'s tests, which owns `PTorClient`.
- The old supervisor's stand-in in two test files, `churning_tor` (a
  config whose binary cannot pass the pin, so a host starts with no real
  Tor): `shekyl-p-host/tests/composition.rs` and
  `stake_engine/serving/task_lifecycle.rs`. The tests whose subject is
  not Tor (the serving task's lifecycle; the composition tests that only
  need a host to exist) keep it on an instance started with an unpinnable
  `PinSource`, which the shared driver reports and retries the same way.
  Nine of `composition.rs`'s 29 tests start a host through it.
- **One test does not stay on it** (Rick, 2026-12-11):
  `the_serving_endpoint_outlives_tor_incarnations`. Its subject is the
  endpoint outliving its Tor, so it moves into the live two-process test
  of §9 (`stake_engine/serving/task_live_tor.rs`): the real Tor is
  killed, the endpoint stays up, and the onion returns. It does not run
  against a Tor that never starts.

- `OnionIdentity`, `ServiceId` and `OnionPow` are
  `shekyl-tor-control-client`'s already; their re-export goes.
- `OnionServiceSpec`'s one check that is not the driver's, a loopback
  target, is the forward listener's own: the endpoint binds loopback and
  posts its address through `InstanceOwner::forward`.
- The posture the alarm board's transport rows read (`TorPosture`,
  `ServiceFailure`, `ServiceWarning`) moves to `shekyl-p-host` as the
  persona host's own type, fed from `route_up`, `route_down` and the
  instance's status, and `shekyl-operator-alarm`'s translator follows it.
  `Degraded` and its failure list shrink to what the shared driver can
  report; the build lists each state that goes and what the operator sees
  instead.
- The two wrong comments about `DEL_ONION` (`TSR-F29`) go with their
  files.

---

## 8. Teardown order (`TSR-Q30`, RULED 2026-12-11)

Today: the Tor is stopped and reaped, then the endpoint and its runtime
(`shekyl-p-host/src/host.rs:662–667`). The purpose is that nothing reaches
a closed port through a live onion.

W3 keeps that order, and the shared driver gives it this way:

1. `InstanceOwner::stop`.
2. Await the instance's task. When `run` returns, the Tor has exited or
   been killed (§1.2), so no circuit can reach the port.
3. Mint `OnionDropped`.
4. Stop the endpoint, then its runtime.

The descriptor stays at the directories until it expires, as it does
today. A caller in that time gets no introduction, not a closed port.

---

## 9. Tests

On real Tor, as the brief's section 5 sets them.

**Scope (Rick, 2026-12-11).** W3's tests cover the persona's new code
only: the host bodies, probe recognition, the alarm producer and the
witnesses. Beside them run one two-process test with the daemon and the
floor-device falsifier from the FOLLOWUPS row. The shared supervisor's
own test matrix is not run again for the persona: the driver and the core
are the daemon's, already tested there.


- **Isolation as production runs it:** a daemon and a wallet with a
  persona, two processes, each with its own Tor and root; each probe
  recognised only by its own instance; killing either Tor leaves the
  other's root and onion untouched; both onions asserted published
  (rule 47). In the same test, the persona's serving endpoint outlives
  its Tor: the real Tor is killed, the endpoint keeps its port, and the
  onion comes back on the next incarnation (§7). The test is
  `a_persona_and_a_daemon_each_keep_their_own_tor` in
  `stake_engine/serving/task_live_tor.rs`. It runs in `tor-pin-verify`'s
  Linux and macOS entries, which are dispatched at each release's frozen
  SHA and for any pull request that touches the persona's Tor code, not
  on every pull request (Rick, 2026-12-12).
- **The FOLLOWUPS falsifier, on the floor device:** a persona whose own
  answer agrees with one of our other nodes dialing its onion
  (`a_persona_prints_its_reachability_for_an_outside_dialer`, same file).
- **The witnesses**, each with a red edit: `OnionConfirmed` cannot be
  minted while the verdict is `Publishing`, `Unreachable`, `Reachable`
  with `Unmatched`, stale, or on a route that has fallen; `OnionDropped`
  cannot be minted while the instance's task has not returned.
- **The alarm:** `unchecked` raises after a sleep longer than the bound
  and clears on the next arrival; its words never say unreachable.
- **The check on silence (§5; Rick, 2026-12-12)**, each with a red edit:
  silence asks one check per spacing
  (`silence_asks_one_check_per_spacing`); a real request restarts the
  wait (`a_real_request_restarts_the_wait`); no check is wanted while the
  row is not confirmed
  (`no_check_is_wanted_while_the_row_is_not_confirmed`); an arrival moves
  no verdict (`an_arrival_restarts_the_wait_and_moves_no_verdict`); every
  head the endpoint reads is heard once (`every_head_read_is_heard_once`);
  and the manager's own path, a want on a dead link with Tor silent ending
  `Impaired` within `MISSED_CHECK_LONGEST`
  (`a_want_on_a_dead_link_with_tor_silent_is_impaired_within_the_missed_check`).
  The falsifier for it ran on the floor device (§5, leg 7): the row left
  `confirmed` within `LEAVES_CONFIRMED_WITHIN` and returned after the
  check that followed the link's return, but it left on Tor's report. So
  on a dead link with Tor silent the check rests on these tests and on
  alpha.13 (Rick, 2026-12-13).
- **Windows and Linux** full passes before the PR leaves draft.

---

## 10. Closes

[`FOLLOWUPS.md`](../FOLLOWUPS.md)'s row on the persona's Tor;
`DataDirs::Durable` leaves STAGED; ruling 8's reversion clause on
`InstanceHost` and `Beside` is discharged by the second implementer.

---

## 11. Surfaces examined that yielded nothing

- The lift round's §3.1 persona column against today's code: each of the
  six bodies can be filled from types that exist or that this round
  names; none needs something only the daemon has.
- `shekyl-wallet-rpc` and `shekyl-cli`: they read the alarm board and the
  serve counters, never the old supervisor's types outside one test
  import.
- #1790's `OnionDown`: one minting site and one consumer, as here. What
  differs is §1.2's two changes.
