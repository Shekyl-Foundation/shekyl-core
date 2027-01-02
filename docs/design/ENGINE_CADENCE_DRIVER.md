# Engine cadence driver

**Status: LIVING CONTRACT — implemented 2026-09-07 (legs 1 and 2 live);
leg 4 retired 2026-12-21 (§3); leg 5, pending outcomes, live in #1109;
one alarm board per open wallet and its reader, 2026-11-28; legs 3 (the
per-epoch claim) and 6 (a stopped persona's exit) retired 2027-01-02: the
stake lifecycle's owner makes every claim, release and drain
([`STAKE_LIFECYCLE.md`](STAKE_LIFECYCLE.md)), and their sections below are
the record of the policy the owner keeps; leg 7, sync, ruled 2026-12-15
and 2026-12-16; last verified 2027-01-02.**

Ruling of record: `.cursor/plans/wallet_rewrite_audit_cbf7c720.plan.md`
§"Engine cadence driver" (2026-09-07). This document is the contract of
record for the driver's leg semantics (rule 05: specification first) —
code comments cite its §3/§4 by section. Index row:
`IMPLEMENTATION_INDEX.md` §5. Implementation:
`rust/shekyl-engine-core/src/engine/cadence/` (scheduler in `mod.rs`; legs in `submit.rs` / `serving.rs` /
`outcomes.rs` / `exit_drain.rs` / `body_store.rs` / `sync.rs`).

---

## 0. The problem and the ruling

Nothing in production drives anything on a wallet-wide cadence. The
surfaces that need one are built and idle:

- `Engine::run_submit_lifecycle_tick` (`engine/mod.rs`) — the §5.3
  submit watchdog tick. Zero production callers; its own doc says
  "cadence is the embedding runtime's."
- `Engine::submit_emission_claim` (`claim_dispatch.rs`) —
  `#[allow(dead_code)]`; four comments defer scheduling to "the GF-4
  seam," a seam that will never be a caller.
- Serving first-publish (`serving/start.rs` / `task.rs`) — one attempt,
  deliberately; a failed start ends the serving lifecycle for the
  session and the remedy is a wallet reopen.
- Offering a sent claim, drain or exit again, and ending it — the P-scan's
  dispatch tick does both, not this driver (§3 leg 4).

A per-leg scheduler (one timer per concern) is the wrong shape: four
timers with four ownership stories, four close paths, and four chances
for an embedder to forget one.

**Ruling (2026-09-07): one engine-owned driver.** The **Engine starts
it** — an embedder that must remember to start it fails by omission
and never announces. This overturns the standing "cadence is the
embedding runtime's, not the Engine's" policy; see §1 for why that
premise is refuted rather than superseded.

`claim` / `claim_rewards` stay REJECTED in the wallet-RPC contract
(rule 23): the cadence driver's claim leg **is** the production
caller. `USER_GUIDE.md` "Rewards arrive automatically" becomes true
when the implementation PR lands.

## 1. Why engine-owned (premise refuted, not preference changed)

The rejected-background-sync policy (`engine/mod.rs` §"No wallet-internal
background sync", WI-1 embedder-held handles) was written when the only
cadenced work was **principal refresh** — an interactive, user-visible
catch-up whose progress the embedder must own and render. That premise
does not extend to the legs above:

1. None of them is interactive. They are correctness/liveness
   maintenance: a held transaction that is never re-relayed expires; a
   settled epoch that is never claimed forfeits; a serving obligation
   that is never published breaches the bond contract.
2. All of them fail **silently** when unstarted. A missing refresh is
   visible (stale balance); a missing submit-watchdog tick is invisible
   until funds are stuck. The failure asymmetry is the design driver:
   per rule 16's inheritance corollary, a defence that cannot fail —
   here, a leg that exists but is never scheduled — consumes the
   attention that would have found the gap.
3. The embedder-held pattern already produced exactly this outcome
   once: `run_submit_lifecycle_tick` landed 2026-08 with a doc comment
   naming its natural call site ("after each completed refresh cycle"),
   and no embedder ever called it.

Refresh was the one exception, kept embedder-driven on that premise
until the alpha.13 testnet refuted it too (§3 leg 7): a wallet server
that nothing refreshed never scanned, and a one-shot send counted its
wait from a height twenty blocks in the past. Refresh is now leg 7, and
the leg is the only thing that scans. The driver does not subsume pscan
or the serving task.

### Why a spawned task, not a tick method (the shape is forced)

The first question a reviewer of the overturned policy asks is why
the engine now owns a *task* instead of exposing a tick the embedder
calls — so the answer is recorded. Exposing a tick **is** the refuted
premise restated: `run_submit_lifecycle_tick` is exactly that shape,
and it has zero callers. The other non-task shape — a pure `advance()`
hung off an existing host loop — has no host: there is no push tip
signal (the tip is polled), and pscan runs only for stakers while leg 1
must run for every wallet. No production
loop exists that every wallet already runs, so the driver brings its
own: a spawned task, `Weak` upgrade per tick, `CadenceHandle` per
§"Ownership and close". The conclusion is forced by the survey
findings, not preferred.

### Ownership and close

WI-1's embedder-held-handles rule exists so `Arc::try_unwrap → close`
works. The driver preserves that property structurally:

- The driver task holds a **`Weak<RwLock<Engine>>`**. Every tick
  upgrades; a failed upgrade means the engine is closing, and the task
  exits. The driver can never keep the engine alive.
- The spawn returns a `CadenceHandle` (cancel-on-drop
  `CancellationToken` + `JoinHandle`, the `PScanHandle` shape) that the
  wrap point parks alongside `OpenTasks { pscan, serving }`. Shutdown
  order: serving → pscan → cadence.

### The structural start guarantee

"The Engine starts it" cannot mean "at construction" — constructors
are sync and pre-`Arc`, and the driver needs the shared handle. The
guarantee is placed at the **wrap point** instead: `shekyl-engine-core`
gains the canonical wrap-and-start entry

```rust
impl Engine {
    /// The only public way to obtain a shared engine. Spawns the
    /// cadence driver; the handle joins the embedder's task set.
    pub fn into_shared(self) -> (SharedEngine, CadenceHandle);
}
```

and the bare `Arc::new(RwLock::new(engine))` wrap in embedders is
replaced by it. Skipping the driver is then a **compile-time** failure
(no other path yields `SharedEngine`), which satisfies "fails by
omission and announces." In-tree adopters: `shekyl-wallet-rpc`'s
`wrap_and_start_tasks` (Shape A, and Shape B via `spawn_in_process`,
which covers the CLI). The GUI's `EngineSession` (separate repo)
adopts on its next engine-core bump; until then it compiles against
the old crate version, not a silent no-driver build.

**Runtime context (decided here, not discovered in commit review):**
`into_shared` is sync and spawns, so it requires an ambient tokio
runtime. That is not a new constraint — `Engine` construction already
spawns the key-engine and curve-tree actors, so every call site that
holds an `Engine` to wrap is already inside a runtime. The
implementation still asserts it by name:
`tokio::runtime::Handle::try_current()` with an `expect` message that
names `into_shared` and the requirement, so a non-runtime embedder
fails with the named reason instead of a bare `tokio::spawn` panic.
Rejected shapes: `async fn` (nothing is awaited; it would infect sync
wrap sites for no benefit) and a `runtime::Handle` parameter
(pre-provisioning; ambient context is the crate-wide convention).

If making `into_shared` the *only* Arc mint proves too invasive for
one PR (test embedders construct raw Arcs pervasively), the fallback
is `into_shared` + a `#[cfg(not(test))]`-deprecated raw path — but the
default disposition is the structural version; the fallback needs the
implementation PR to name why (rule 21 shape).

## 2. Tick architecture: chain-progress base, wall-clock watchdog

The driver has two clocks and must not pick a side arbitrarily.

**Chain progress is the tick base.** The loop polls the daemon tip on
a fixed wall-clock interval (60 s, `FixedRateSchedule` /
`MissedTickBehavior::Skip`, the pscan pattern) but **fires legs only
when the observed tip height advanced** past the chain length the
driver has accepted. A shorter synchronized poll replaces that length
(below), so the blocks after a shrink are advances. A wall-clock
tick that fires regardless keeps evaluating against a stale
view when the daemon stalls or the node is eclipsed; an eclipsed
staker auto-claiming against an attacker's chain view is the failure
mode designed out here.

**Absence of ticks must be observable.** A chain-progress tick goes
silent when the chain does, so the loop carries a wall-clock watchdog
*on the tick*: if no height advance is observed for
`CHAIN_STALL_ALARM_SECONDS` (provisioned at 30 minutes = 15 blocks at
the 120 s target; rationale and bounds in the constant's doc per rule
175), the driver raises the `ChainProgress` operator alarm and keeps
polling. The alarm clears on the next observed advance. Legs do not
fire while stalled — firing against a known-stale view is the thing
the tick base exists to prevent.

**A poll that does not advance reaches the sync leg alone.** The
poll reads the count, the top hash and the `synchronized` flag from one
reply. The daemon's chain can change without growing past what the
driver saw: fork choice is by cumulative work, so a heavier branch can
have the same number of blocks or fewer, and an operator can pop blocks
on a node that syncs from no peer (a node with peers on a longer chain
reports itself behind after a pop and syncs back). The ledger is a view
stamped with the top it followed (rule 48), and it rewinds while the
stamp does not match. So every synchronized poll whose count did not
rise hands the top to the legs that follow it
(`CadenceLeg::follow_top`), which is the sync leg and no other. The leg
compares the top with the ledger's stamp in memory and asks for a pass
only while they differ: the ledger ahead of the daemon, or on another
block at its count. A shorter synchronized count replaces the length
the driver has accepted, so the next taller poll is an advance and
every leg runs on it; the wallet does not wait for the chain to grow
back past the count it rewound from. An unsynchronized shorter count
does not replace the length. The comparison is a level, not a change
between two polls, so a check the pass declined (the daemon stopped
being synchronized for a moment, or moved between its reply and the
block read) is asked again at the next poll. A ledger on the top costs
the poll one in-memory read. This is not an advance: the stall clock
runs on, and no other leg evaluates anything at a count it has already
seen.
An unsynchronized poll reaches no leg, and the pass reads the daemon's
top again from a synchronized reply only, so a syncing daemon below the
wallet takes nothing back.

**Horizons are evaluated against observation.**
The submit leg asks for relay state on the tick. An origin the daemon
has judged overdue, and a pool row with no origin, alarm on the next
tick that sees that state. The wallet does not time them. A published
transaction's lookback is blocks since publication was first observed.
The proof-life ceiling (`WatchdogConfig::production`,
`DISPATCHED_PROOF_LIFE` minus one block) is when an in-chain
observation is asked again. A consequence worth stating
before a reviewer flags it: **the submit watchdog goes quiet exactly
when the chain does.** That is correct, not the watchdog sleeping
through its own failure mode — its block questions are
progress-denominated, so nothing accrues against a published or
in-chain transaction while nothing advances, and the stall itself is
surfaced by the `ChainProgress` alarm rather than by legs firing
against a stale view.

**Tip source.** The driver reads the daemon the engine holds
(`self.daemon`). The tick base is principal-side liveness, and every
query it makes (tip height) is one the principal wallet already makes
on refresh. A leg that reads for a persona (the claim-source fetch
inside the claim leg) uses that same daemon, re-bounded for the read
(`DaemonEngine::bounded`, `EMISSION_CLAIM_BUILDER.md` §7.4). The
persona-isolated transport that leg used to take is refuted (RT-W12).

**Merge write-lock constraint (kept).** The tick issues daemon
round-trips; it must not run under a merge write-lock
(`engine/mod.rs:1300–1310`). The driver upgrades its `Weak`, takes
read locks per leg, and never holds an engine lock across a leg await.

## 3. The legs

Registered at driver construction. **Order within a tick is fixed:
retire before assemble** — leg 1 (which releases reservations and
bumps the pending-block `generation`) runs before leg 3 (which
snapshots `reserved_gindexes` for assembly), so a tick's claim
assembly sees the freshest funding set. PR #572's
reservation-release generation stays as the backstop for concurrent
assemblies; **ordering is the discipline, the generation check is the
gate that can fail** (rule 47) — the implementation keeps the
`SealAdmission::Stale` path testable, not vestigial.

**User work always wins; the claim leg yields.** The generation gate
answers only one direction of the race — the leg's assembly going
stale. The other direction is worse: leg 3's snapshot-await-seal span
racing a user-initiated pending-post operation (drain, unstake,
collect-unstaked, first-stake — the operations that share the persona
funding pool),
where a background claim that seals first fails the foreground
operation with an `InputRaced` the user did nothing to cause — a
user-visible failure mode that does not exist today and must not be
introduced by a maintenance driver. *(Ordinary transfers are
structurally outside this race: `build_pending_tx` funds from the
wallet ledger under `output_locks`, a pool disjoint from the persona
funding gindexes claims reserve — there is nothing for a claim to
take from a send.)*

The delivered mechanism (amended in-PR from the try-lock probe first
drafted here, which could only observe another writer's brief seal
window, never an assembly): user-initiated pending-post operations
register on the engine gate's **foreground gauge**
(`ForegroundSession::enter(UserPendingPost, …)`, RAII; the closed
set `UserPendingPost` is the yield-rule's user-intent surface) for
their whole assemble→seal span. The leg reads the gauge twice — a cheap
pre-assembly skip, and the authoritative check **inside** its seal's
critical section (`EmissionClaimRequestError::ForegroundHold`,
classified as a yield). Because every snapshot read and every seal
serializes on the same pending write lock, the in-seal check totally
orders against foreground registrations: a user operation begun
before the leg seals forces the leg to yield; one begun after reads
the post-seal reservation set and selects around it. Either way the
user never sees `InputRaced` from a background claim, and
`SealAdmission::Stale` stays a normal outcome only on the leg's
side. A background action never fails a foreground one. The WI-3
bond dispatch driver is deliberately **not** on this gauge: its send
schedule is decorrelation-pinned, and letting wallet activity move a
send would let foreground behavior modulate the decorrelation offset
(privacy over convenience, rule 00 priority 2). Tested in §7 as the
mirror of the generation test.

**Leg isolation: shared tick, not shared failure state.** A leg in
backoff, or one that returns an error, or one that panics
(`catch_unwind` at the leg boundary, panic → that leg parks with an
operator alarm), must not stop the other legs. No leg's error aborts
the loop; the loop exits only on cancellation or failed `Weak`
upgrade.

### Leg 1 — submit lifecycle (every tick)

Calls `run_submit_lifecycle_tick` (F40 targeted re-scan + escape
ladder over every held tx, resubmit-same-bytes, release on
confirmed-absent). Runs for **every wallet**, staker or not — this is
why the driver cannot ride pscan's end-of-sweep (pscan starts only
for stakers). No leg acts on a mempool eviction: one pool's eviction
ends no send, and `signal_mempool_evicted` is REJECTED (§6).

### Leg 2 — serving liveness (predicate, every tick)

For staker wallets, the leg's predicate is **"a serving obligation
exists AND the serving task is not live,"** evaluated every tick; when
it holds, the leg makes one `start_serving_if_staker` attempt. The
predicate is self-arming — no unregister, no session state — and one
condition covers both the start that failed and the serving that
started and later **died** (Tor drops, the task panics, the host loses
its descriptor). An earlier draft had the leg retry until first
success and then unregister for the session; that recovers only the
failed start and reintroduces fire-once one level up — after a single
success the leg is gone, and a died-later serving is back to
wallet-reopen as the remedy, the exact failure this driver replaces.
The predicate shape also makes the leg identical in kind to the
others (evaluate every tick, may no-op), which keeps the registry
uniform.

The predicate is also evaluated on every change of the persona the
wallet serves, without waiting for a tick (`SINGLE_STAKE_ENTRY.md`
SV-Q4, §4.2; added 2026-12-10). A persona begins serving at its due
block, and its post is sent only once its onion is Ready. If the host
waited for the next chain advance, every post would land at least one
block later than the reference its sign gave it. The stake actor
publishes the slot it serves on a watch channel, and the leg keeps one
task that reconciles on each change, taking turns with the tick
through one lock. Teardown cancels that task and awaits it before
stopping the host, so a start in flight cannot leave an onion running.
A *failed* start is still retried only on a tick.

Liveness is read from the serving task's posture channel
(`ServingHandle::posture`): a dropped sender is a dead task. Restart
makes the driver the natural owner of the *current* handle, so the
`ServingHandle` parks with the driver rather than in
`OpenTasks`; embedder shutdown order becomes cadence (which tears
down any serving it holds, awaited, before exiting) → pscan,
preserving today's serving-before-pscan property. wallet-rpc's
fail-closed open is untouched: a staker whose serving path will not
configure at open still does not open; the leg is the recovery for
post-open death, not a relaxation of the open gate.

One attempt per chain-progress tick gives natural backoff (≥ block
cadence) with no retry storm against a broken Tor config; repeated
failure alarms via the existing serving alarm surface. The
one-attempt ruling inside `task.rs` (§"One attempt, deliberately") is
**amended, not deleted**: one attempt per start call stays; the
driver owns retry across calls.

### Where the two lifetimes meet: one board

The driver and the serving task live for different spans — the driver for
the wallet's open, each serving task for one start — and both report to
the operator alarm board. They report to **one** board, the engine's
(`Engine::operator_alarms`), which lives for the open span. The driver
reads it when it starts (`start_cadence` under a brief read guard;
`into_shared` before wrapping), and every `start_serving_if_staker` passes
it into the task it spawns. Two boards, one per span, would break the
board's own contract in two ways: each mints its incidents from 1, so an
acknowledgment naming an incident could not say which board it meant; and
a restarted host would start an empty board, losing a latched fault before
anyone read it.

Each row has one `CheckGuard`, and which rows that is is
`AlarmCondition::watch`: one condition names one watch, and a guard is one
`CheckOwner` (the driver loop, the serving task, each probe, the persona's
tor translator). A caller does not pass a list of rows, so a second guard
cannot be named for a row. A panic or an abort drops the guard and the row
reads `CheckStopped`. A clean exit writes its reason and defuses the guard,
so the drop does not relabel it. The probes and the translator are awaited,
not aborted: on the serving task's cancel they disarm `NotServing`
themselves, and after they have been awaited the task repeats that for every
row `covered_when_host_down` names — the serving rows, not the driver's.
The driver's armed rows read `Unreported` when it stops, and a parked leg
keeps `DriverLegParked`. A leg parks the rows its `CadencePark` names — the
claim leg parks the backlog and the forfeit floor — so a panic cannot leave
the second row looking checked.

The reader is the wallet RPC's `wallet_alarm` (and the CLI's
`wallet alarm`); see §5.

### Leg 3 — per-epoch claim — RETIRED 2027-01-02

The number is not reused. The claim is the stake lifecycle owner's claim
round ([`STAKE_LIFECYCLE.md`](STAKE_LIFECYCLE.md) `C8`), fed by the
persona scan's tick; the cadence has no claim leg. What follows, and §4,
is the claim policy as this document ruled it, which the owner's round
keeps.

Fires on settlement close, uniform across all wallets, **no jitter** —
see §4. Reads epoch geometry as **data** (rule 171): the leg computes
"newly settled epoch" from the tip height and
`effective_settlement_epoch_blocks()`; there is no nettype control
flow and no driver-local "regtest ticks fast" skip. The test
affordance is the existing **armed** override
`SHEKYL_SETTLEMENT_EPOCH_BLOCKS` (PR-C's composed-arc walk uses
`= 2`, with `SHEKYL_ARCHIVAL_REORG_DEPTH_BLOCKS = 1` beside it — the
epoch must be strictly above the reorg cap, S-PRUNE SPR-9), which the
driver inherits by calling the same helper.

**The settled epochs are asked first.** A claimant whose record shows no
settled epoch it can claim is idle: the evaluation completes and the
board reads current. Only with such an epoch does the leg look for an
output to back the claim and pay its fee, and only then is the lack of
one a fault (`claim_orchestrator.rs`, `anchor_claim`). A bond that has
just posted is the case that decides the order. Its persona has no
output until the bond's change is spendable, and no epoch either.

**Amendment (in-PR): emission claims currently require a loopback
daemon.** The leg's claim-source fetch is persona-attributable, so it
rides a `PersonaIsolatedTransport`; the only production
implementation is `LocalNodeRpc` (the ① `Local` posture), which
refuses non-loopback addresses by construction. Consequence: a wallet
configured against a remote daemon **does not auto-claim** — the leg
warns with the named requirement and the fault streak raises the
`EpochUnclaimed` alarm; rewards hold (they are not forfeited unless
the claim window expires unclaimed, per §4). This is a posture gap,
not a threat ruling: a remote daemon inside the operator's own
network perimeter is an acceptable posture — what the transport
discipline defends against is a daemon *controlled by someone else* —
but the per-`P` remote posture (`OwnRemote` → `PTorClient`) is STAGED
behind the 2d-2 remote/untrusted-daemon reopen, and this leg must not
grow its own second transport ahead of that reopen. The claim leg is
recorded as a named consumer on the `P` transport row in
`IMPLEMENTATION_INDEX.md`: whoever lands remote-daemon support moves
this leg with it. `USER_GUIDE.md` carries the operator-facing
qualifier.

### Leg 4 — RETIRED 2026-12-21

The number is not reused. A sealed bond post, claim, drain or exit is
offered again, and ended, by one owner: the stake lifecycle's, on the
persona scan's tick ([`STAKE_LIFECYCLE.md`](STAKE_LIFECYCLE.md);
[`ARCHIVAL_BOND_WI3_DISPATCH.md`](ARCHIVAL_BOND_WI3_DISPATCH.md) §3.4). A
second loop here would have offered the same records on another clock, and
the bond post's schedule (one a tick, after its dispersal draw, while its
onion is up) is pinned to that tick.

### Leg 5 — pending outcomes (every tick; reads one seal) — live in #1109

Re-derives the `PendingFundsIntegrity` operator alarm
(`ReservationSpentElsewhere`, lifetime `LatchedRederived`) from the
durable `spent-elsewhere` outcomes in the sealed pending block
(`engine/cadence/outcomes.rs`). The outcome is the system of record; the
stake lifecycle's owner writes it when a record reaches its end date with part of
its reservation spent by another transaction, which nothing outside the
wallet can do (`WALLET_RPC_STAKING_OUTCOMES.md` WR-Q3). Re-deriving on
every fire raises the alarm again after a restart and drops it once the
outcome is acknowledged or replaced. The leg only reads, so it sits
outside retire-before-assemble; it is registered after leg 2 and before
leg 3.

### Leg 6 — a stopped persona's exit — RETIRED 2027-01-02

The number is not reused. A stopped persona's `Release`, and the drain of
one with no release, are the stake lifecycle owner's
([`STAKE_LIFECYCLE.md`](STAKE_LIFECYCLE.md) `C9`, `C10`); the cadence has
no release leg. What follows is the exit's policy as this document ruled
it.

`unstake` on a live bond saves a stop and takes the persona's onion down
(`SINGLE_STAKE_ENTRY.md` SV-Q5); nothing more is asked of the user. Leg 6
(`engine/cadence/release.rs`, `stopped-release`) posts each stopped
persona's `Release` through `Engine::submit_release` once consensus admits
it. When it looks again is read off the seam's own refusal:

- the CEN-J16 cooldown not elapsed: the next settlement close, since the
  cooldown counts settled epochs. When every owed exit waits on its
  cooldown the leg stays quiet through the settled epoch, and only while
  the set of stops is unchanged, so a new stop is read on the next tick;
- a slash through the last-served epoch still settling, a confirming bond
  post, a syncing daemon, or a raced record: the next advance;
- the stop's last passes not yet recorded (`LastPassesInFlight`), or no tip
  saved for where its serving ended (`ServingEndNotRecorded`): the next
  advance. Before it reads readiness the leg saves that tip for each stop
  whose host is down, from a synchronized node, once
  (`SINGLE_STAKE_ENTRY.md` §4.3);
- a user pending-post operation in flight: the leg yields, checked inside
  the seal's critical section (`ReleaseRequestError::ForegroundHold`), as
  leg 3 does;
- any other refusal is a fault: logged at warn the first time per persona
  and rendering, at debug after, and tried again on the next advance. No
  alarm is raised for a repeating fault.

A persona that can still be owed a claim waits for it: the claim, the
release and the exit drain spend the same two coins, so the order is the
remaining claims, then the release, then the drain
([`MARKET_STAKE_ENTRY.md`](MARKET_STAKE_ENTRY.md) SL-D13, condition 1). The
claim leg records that a persona is owed no claim
(`PendingPostGate::record_no_claim_owed`), and both the exit and the drain
ask for that evidence. A claim that keeps faulting holds the exit back, and
the claim leg's own alarm names it.

A persona whose exit is already sealed or confirmed is not a candidate. The
leg is registered after leg 5 and before leg 3: it seals a pending record,
as leg 3 does, so it runs before the claim's assembly reads the
reservations.

### Leg 7 — sync: the wallet's only scanner (every tick) — ruled 2026-12-15, 2026-12-16

The wallet follows the chain without being asked (Rick, 2026-12-15, on
the RPC lane's design; the shape ruled 2026-12-16). Found on the
alpha.13 testnet: a send refused "spendable in about 3 blocks" once a
minute for 29 minutes while twenty blocks went by, because nothing
scanned unless something called `refresh`, and an unattended wallet
server never scanned at all.

**One scanner.** Leg 7 (`engine/cadence/sync.rs`, `sync`) is the only
thing that scans. Every other route to a scan is a request to it:

- **The chain advanced:** the driver's fire hands the leg the new tip.
  The first observation after open counts as an advance (§2), so a
  wallet closed for months starts catching up on its first tick.
- **The ledger is off a synchronized daemon's top without an advance:**
  the driver hands this leg the top at every such poll (§2), and the leg
  asks for a pass while the ledger's stamp differs from it. A shorter
  synchronized count replaces the length the driver has accepted, so a
  block that arrives after the shrink is an advance. With no block above the ledger's tip to check a parent
  against, the producer compares the ledger's stamp with the top of a
  synchronized daemon; when they differ it walks down to the fork, within
  the finality depth, and the scan rewinds there and scans to the
  daemon's count. A daemon shorter than the ledger takes the ledger, and
  the curve tree, back to its own top.
- **A client `refresh`** returns once the wallet reaches the node's tip
  as it stood when the request arrived. That tip is read as the gate
  reads it (below), so a refresh against a syncing node refuses at once
  as node-syncing and one against an unreachable node as `-29201`; it
  never waits for a tip it cannot name. It never refuses because a scan
  is running: `-29200 REFRESH_IN_PROGRESS` is retired, because it was
  the second scanner's refusal and there is no second scanner.
- **`rescan_blockchain`** asks the leg to stop at its next chunk
  boundary; the leg then resets the scan-derived ledger and scans from
  the start, and the request returns when the rescan reaches the tip:
  the node's tip when the rescan was asked for, read with the request,
  and not only the last tip the driver saw.
  The pre-reset refusals stand and gain the node-syncing one (node
  unreachable, node syncing, in-flight sends a replay cannot rebuild),
  all raised before anything is reset.
- **A chain-state call within the bound** (below) waits on the leg.

**First in the order.** Leg 7 is registered ahead of leg 1, so each tick
hands its runner the new tip before any other leg fires.

**Its own runner.** The scan runs on a task of the leg's own, as the
body-store leg's passes do: `fire` hands the runner the tip and returns,
so a wallet opened months behind never holds the other legs behind its
catch-up. Advances that arrive during a pass fold into one pass at the
latest tip. The legs that fire while the wallet is still behind already
read it as behind: an assembly against a ledger short of the chain waits
as `PlanWait::WalletBehind` and is tried again on a later advance, so no
leg is gated on the sync.

**Chunks.** A pass scans in chunks and merges and saves the wallet after
each, so a pass that stops keeps every finished chunk, and the wallet's
saved height moves as it goes: that is the progress a client sees. A
chunk is `SCAN_CHUNK_BLOCKS` (100) blocks. The save rewrites the whole
state file, so its cost was measured on the floor device
(`docs/benchmarks/wallet_sync_chunk_pi4_rust_20261216T212725Z.txt`): a full
chunk takes 2.0 to 3.3 s, and the save is 2.4 % of the pass for a wallet
of 3 000 transfers. It does not dominate, so a block count serves and
there is no time budget. The save's share grows with the wallet's
transfers; a wallet of tens of thousands would reopen the choice. A close
during a long catch-up keeps every finished chunk.

The leg seals a chunk under the engine's read lock and writes it after
letting go, so a send does not wait on the disk behind a scan. A send's
record can then be saved between a chunk's seal and its write. The wallet
file numbers its seals and refuses one older than the one on disk
(`SealedStateFile::write`), so the record a broadcast rests on is never
replaced by the state before it.

**Close.** The leg's teardown stops the runner at the next checkpoint and
waits until it has dropped the engine, so `CadenceHandle::shutdown` then
`Arc::try_unwrap → close` still works, and a close during a long
catch-up keeps every finished chunk.

**Catch up before answering.** A call that answers from chain state
(balance, transfers, send, staking and proofs, and any "spendable in N
blocks") first meets the gate, which the engine owns and every front end
reaches through the same call:

1. The node's tip comes only from `SyncedChainFacts` (`WSS-Q14`), never
   from a height a syncing node reports. A syncing node refuses the call
   as node-syncing; an unreachable one as `-29201 DAEMON_UNREACHABLE`.
2. A wallet at the tip answers.
3. A wallet behind by no more than the bound waits on the leg to reach
   the tip, then answers, so every wait count it reports is measured
   from the caught-up height.
4. A wallet further behind, and gaining, refuses with a typed "syncing: N
   blocks behind", carrying its own height, the node's and N. The leg is
   already catching up; a client that wants to wait polls the wallet's
   height (`get_height`) and asks again, or sends `refresh`, which waits
   on the leg. The one-shot CLI catches up through `refresh`, showing the
   count, and stops cleanly on an interrupt.
5. A wallet further behind whose leg is failing answers the failure, with
   the code `refresh` gives it: "behind" promises that waiting helps, and
   here it does not (Rick, 2026-12-17). The leg is failing from a failed
   pass until a chunk merges, and a retry in flight does not change that, so
   the answer does not alternate. A merged chunk ends it, not the pass's
   end: a long catch-up is one pass, and a node that failed once and came
   back would otherwise read as failing for hours while the wallet gained.

The call answers from the wallet the gate checked, not from whatever the
server holds open by the time it reads, and checks the pass again under
the engine guard it reads with (`TipPass::check`). A
rescan's reset takes the engine's write guard, so it lands before that
check or after the read, never between: a reset since the gate refuses
the call as behind until the rescan is back at the gate's tip. A call's
own parameters, a recipient or a proof's address among them, are checked
before the gate, so a bad request is refused for itself in any state.

**A new wallet starts near the node's tip.** Nothing can be paid to an
address before it exists, so a created wallet's restore height is the
node's height at the creation less the finality window `W`
(`FINALITY_DEPTH_BLOCKS`), and genesis below that (`creation_floor`; Rick,
2026-12-17). `W` covers a reorg that mines an early payment again lower
down, and costs at most `W` blocks of scanning. The height is a lower bound
and never the tip, so a syncing node serves and `WSS-Q14` is not engaged; a
node that does not answer gives genesis. Every path that creates a wallet
calls the one function, and a restore never does.

This trusts the wallet's own node for one height. A node that names one far
above the chain leaves a floor the wallet keeps, and every payment mined
below it is skipped. The wallet counts the floor in its height, so it reads
as synced, and a rescan starts from the same floor. The way out is to restore
from the seed with a lower height. The create reply reports the floor, so a
height far above the chain's can be seen there.

**The wallet's height is one number.** The gate counts the blocks the
wallet has scanned, or its birthday floor while that is higher: the blocks
below the floor hold nothing the wallet owns. Every height the wallet
reports is that number (`Engine::wallet_position`): `get_height`,
`get_wallet_info`, `refresh` and `rescan_blockchain`, and `-29228`'s
data. A wallet restored at the node's tip is at the tip everywhere, the
moment it opens.

**A status read that does not wait.** `Engine::tip_position` is the
gate's arithmetic without the wait, for an embedder's status line that
polls: the wallet's height, the node's and the gap, and the leg's failure
when its newest pass failed and no pass has started since. A wallet whose
passes fail is then told apart from one catching up. The operator's log
says when the leg starts failing and when it recovers, once each.

**Progress is the wallet's height.** `get_height` reads the saved height
and the node's without waiting on anything the leg holds during a chunk,
so it answers while a pass runs; it never meets the gate, because it is
the progress read.

**On the wire** (`wallet_rpc.yaml`, a minor bump):

- `-29228 WALLET_BEHIND`, "syncing: N blocks behind", with `data`
  `{wallet_height, daemon_height, blocks_behind}`, each a chain count,
  the unit and the names `get_height` reports. The wallet RPC names the
  node `daemon` (`DAEMON_UNREACHABLE`, `daemon_height`), and one thing has
  one name (`INPUT_GRAMMAR.md` IG-5, §16.7).
- `-29229 DAEMON_SYNCING`: the daemon says it is not synchronized, so the
  wallet cannot name the tip. No `data`: a syncing daemon's height is not
  a value the wallet acts on. `-29305 PROOF_DAEMON_SYNCING` stays its
  methods' own: it answers a later read inside them, which the gate does
  not replace.
- `-29200 REFRESH_IN_PROGRESS` stays in the catalogue as RETIRED, with
  its reason, and is never reused.

The gated methods, each listing both refusals and `-29201` among its
errors: `get_balance`, `get_transfers`, `get_transfer_by_id`,
`build_pending_tx`, `stake`, `get_staked_balance`, `get_staked_outputs`,
`staking_info`, `unstake`,
`collect_unstaked`, `get_tx_proof` and `get_reserve_proof`. Every other
method is ungated, and the server's dispatch classifies each method
exhaustively, so a new method cannot go unclassified. Among the ungated:
`get_height` and `get_wallet_info` (status reads), `refresh` and
`rescan_blockchain` (requests to the leg, which meet the node's refusals
themselves), `submit_pending_tx`, `tx_resend` and `abandon_tx` (they act
on a send already built), the wallet-less checks, which read the node
directly, and `estimate_tx_size_and_weight`, which estimates from counts.

**The CLI.** Progress goes to stderr, so stdout keeps one result, and one
envelope in `--json` mode.

- A gated command refused as `WALLET_BEHIND` shows the count going down,
  polling `get_height`, and asks again once the wallet is within the
  bound. A refusal of another kind while it waits (node unreachable,
  node syncing) ends the wait with that refusal; it does not poll on.
- `wallet refresh` and `wallet rescan` send the request with no fixed
  read timeout, because the scan is bounded by the chain, not a hang,
  and show the same progress by polling `get_height` on a second
  connection until the request returns.
- An interrupt during the wait is the hosted server's first stop. A
  request waiting on the leg (`refresh`, `rescan_blockchain`, a gated
  call within the bound) ends on the stop with `-29204
  REFRESH_CANCELLED` rather than holding the server's graceful shutdown
  open; the wallet then closes with every finished chunk saved, the
  server says so, and the process exits with the stop status (130). A
  second interrupt exits at once, as before.

**The bound** is computed, not chosen: the leg's poll period over the
block target (`daa_target_seconds`) is the expected number of blocks a
healthy server falls behind between two polls, and the bound is the
smallest count whose Poisson tail beyond it is under the stated miss
rate, the share of calls on a healthy server that may meet the refusal,
stated as one in a thousand. The calculation is pinned in a test; at a
60 s poll and a 120 s target it is 4 (more than 4 blocks in half a
target: about 1.7 in 10,000).

## 4. Claim leg policy

### Un-GF-4

Four comments defer claim scheduling to "the GF-4 seam"
(`claim_dispatch.rs:15–17`, `claim_orchestrator.rs:45`,
`stake_engine/claim.rs:56`, `stake_engine/handle.rs:319–320`; banner
echo at `engine/mod.rs:216`). GF-4's grading concern (cadence graded
jointly with amount and holdings stratum) resolved to **uniform,
no-jitter, per-epoch** — stated precisely, because the claim has two
layers that must not be conflated. The **schedule** is uniform: every
wallet evaluates at every settlement close, and "no jitter" means no
deliberate randomized delay, not synchronized submission — actual
submission spreads across each wallet's 60 s poll phase plus
propagation, which is acceptable and mildly helpful. The **inclusion
decision** is value-conditional and therefore weakly observable; that
is the stated concession below, not part of the uniformity claim.
The comments are rewritten to
name this driver as the scheduler (rule 16's
comment-that-outlived-its-architecture: the mechanism they defer to is
now built, so reasoning *from* its absence is invalidated).

### Shape: value-defer, sibling of `size_deferred`

`AssembledClaims.size_deferred` already defers youngest epochs past
the byte budget. The value axis is its sibling: **hold epoch E until
Σreward across held epochs covers the claim fee.** The cadence still
fires every close; the fire may no-op (nothing settled, nothing above
water).

**Shape amendment (implementation, commit 6).** The doc originally
specified a `value_deferred: Vec<u64>` field alongside `size_deferred`.
Implementation showed that shape is wrong for this axis: the hold is
**all-or-nothing** by construction — one claim tx carries every held
epoch, so the floor gates the set's Σreward, never a per-epoch cut —
which means a successful assembly's `value_deferred` field would be
empty always (an all-deferred assembly has no vin to build; an empty
claims leg is unrepresentable on the wire). The gate therefore
surfaces as a typed refusal, `EmissionClaimError::ValueDeferred
{ value_deferred: Vec<(epoch, reward)>, total_reward, fee }`,
raised by `hold_below_own_fee` **after** the size loop (`size_claims`)
and the pricing, over the epochs the size bound keeps: the fee is the
fee of the claim that carries them (ruled 2026-11-28). The rewards
ride the refusal because they are recomputed inside derivation and
are no longer derivable once the window expires an epoch — the leg
needs them to price a forfeit honestly. The stake engine prices the
fee itself, from the fee snapshot `AssembleEmissionClaim` carries
(`estimates`), so the gate reads the claim's own fee and nothing a
caller chose.

### The floor and the window

- **Value gate:** the claim's reward exceeds **its own fee at the current
  rate** (ruled 2026-11-28; strict since SL-D13, whose claim pays the fee
  from the mint, so a reward equal to the fee would leave a zero public
  output, which `CEN-H22` refuses). The fee is the standard rate on the
  claim's own weight, priced from the claim's shape before anything is
  proved, so each claim is proved once (Rick, 2026-11-28). The
  orchestrator sizes the kept epochs, reads the emission input they
  complete into, designates the persona's pair (its two spends,
  `MARKET_STAKE_ENTRY.md` SL-D13), and prices the claim's shape
  (`PLaneShape` over `PLaneLeg::Claim`, two spends and two outputs) before
  any membership path is assembled. The stake engine pays that fee from
  the mint. After building, the
  priced shape confirms the claim weighs what its fee paid for and
  refuses by name if it does not (`WeightMispredicted`). The drain, the
  bond post and the exit carry the same priced shape to their builds.
  The exit is the same contract: one price at the eligible count, one
  proof, and a weight that is not the prediction is refused rather than
  rebuilt. A claim at the gate
  nets more than zero. The live fee is chain state, so every wallet reaches
  the same decision — anti-fingerprint: a per-wallet knob or a config
  value partitions the anonymity set by fee policy. Not a per-wallet
  setting (rule 00 §2: privacy is never a setting).
  - **The fixed hold is deleted** (2026-11-28, reversing the "floored by
    the hold" half of ruling 9, 2026-10-24). It was 1.398 SKL, the fee of
    a 51 200-weight allowance at the genesis Economy rung. At genesis
    stakers share about 1.5 million SKL an epoch (1 024 SKL a block ×
    15 % × 10 000 blocks), so the hold never bound early; fixed in SKL at
    the genesis rate while the reward shrinks, it would late in the
    chain's life force forfeits at the window floor while the real fee
    was a small fraction of it. Ruling 9's record gives it no purpose the
    live fee does not serve.
  - **Dependency:** the claim's fee stays a small share of its reward only
    while the fee floor follows the block reward. When the floor is
    decoupled (EUP-5 G), this rule is re-checked (`FOLLOWUPS.md`).
- **At the window floor: evaluate-and-forfeit, never force.** The
  claim window is bounded by the existing prune horizon
  (`prune_below_epoch_at_height`). When held epochs reach the window
  floor (~26 epochs), the leg evaluates once more: claim if the
  accumulated set now clears the fee; otherwise **let it expire and
  alarm**. Still underwater after 26 epochs means the persona earned
  less than one sweep fee in ~12 months — forcing the claim converts
  a zero into a negative. Forfeiture raises the epoch-unclaimed
  operator alarm with the forfeited amount, so the operator's record
  is honest.
- **Stated concession:** skip/batch behavior is observable —
  `reward_P(E)` is public, so an observer can see that a persona
  claimed epochs {E..E+k} in one transaction. This is a weak signal
  (it reveals fee-policy bucketing, which is uniform by construction)
  and is accepted; recorded here so it is a decision, not an
  oversight. One more expected behavior, stated so it is not read as
  a violation of uniform-on-close: a wallet closed for months claims
  its whole backlog on the first post-open tick that observes settled
  epochs, not retroactively at each close. Harmless — a serving
  persona's liveness is already public.

### Failure surfacing (rule 82)

- **Pre-seal** failures (assembly, transport, daemon refusal before
  the pending record seals): leg-local backoff + OA-1-style operator
  alarm; retry next tick. Nothing user-visible is pending yet, so
  retry is safe.
- **Post-seal** failures follow the sealed record's lifecycle (WI-3
  settles it, and the dispatch tick offers its bytes again until the
  daemon has judged them). A claim the daemon has only queued leaves its
  persona due, so one that ends with no verdict is claimed again at once,
  not at the next close. The driver's own observability duty is the aggregate: **"epoch E unclaimed after
  N ticks"** raises the epoch-unclaimed alarm.

## 5. Alarms

Named here per rule 05 (landed as implementation commit 1, so this
section and the crate cannot drift). `shekyl-operator-alarm` gains:

- `AlarmCondition::ChainProgress` —
  `OperatorAlarm::ChainProgressStalled { last_height,
  stalled_for_secs }`; clears on the next observed advance. The alarm
  cannot distinguish "the chain stalled" from "this wallet's daemon is
  unreachable or behind," and the second is the more likely cause —
  the variant doc instructs renderers to name **both** and the
  daemon-side remedy first (rule 82: say what the operator can act
  on).
- `AlarmCondition::EpochClaim` — `OperatorAlarm::EpochUnclaimed
  { oldest_epoch, outstanding_epochs }`; faults only — value-deferred
  epochs are policy, not backlog, and do not raise it. Nor does a
  claimant with no settled epoch to claim (§3 leg 3).
- `AlarmCondition::ClaimForfeiture` — `OperatorAlarm::ClaimForfeited
  { epoch, forfeited_atomic }`; its own condition so the forfeit
  record coexists with a live claim backlog. `Episode` lifetime; its
  non-durability across restart is a named FOLLOWUPS row
  ("Forfeited-claim record does not survive a wallet restart",
  pre-genesis).
- `DisarmedReason::DriverLegParked` — §3's panic-parking rendering.

None of these maps onto an existing condition — `ServeSetIntegrity` /
`ServingDiskHeadroom` / `TransportLiveness` / `VanguardIntegrity` are
all serving-side.

The board holds a row for every condition from its construction, disarmed
as `DisarmedReason::Unreported` until the condition's producer first
reports, so a non-staker's serving rows and the persona onion's
`OnionReachability` row (armed by `TSR-W3`) read "not checked", never as a
missing row. `DisarmedReason::CheckStopped` is the guard's reading for a
producer that ended without saying so (§3, "one board"). `ClaimForfeiture`
is armed when a completed evaluation sweeps the forfeit floor, including
a sweep that finds nothing to forfeit. A faulted fire arms `EpochClaim`
only: it did not sweep, and the forfeit row stays unreported until one does.

**The reader** (OA-1; Rick's brief 2026-11-28). `wallet_alarm` returns
every row and the acknowledgment queue; `wallet_alarm_acknowledge
{incident}` clears a waiting fault by the incident the board showed
(`wallet_rpc.yaml` 0.68.0; names ruled in `INPUT_GRAMMAR.md` Part M,
Rick, 2026-12-29).
The read is pull-only and side-effect free, with one fixed shape, so its
timing is the caller's and never the board's: the covert-channel rule the
crate states for emission holds for the reader too. A caller needs the
wallet RPC's credential, and nothing on the board names the persona's
onion, its shards or a clock. WI-3's stall alarms (today `tracing::error` only)
are out of scope here; a FOLLOWUPS row already tracks promoting them.

## 6. What this driver does not do

- **A second scanner.** Leg 7 is the only thing that scans (§3 leg 7).
  A client refresh, a rescan and the catch-up gate are requests to it;
  no embedder runs a refresh of its own.
- **Pscan.** The persona scan loop keeps its own 60 s schedule and its
  WI-3 dispatch tick (bond-post due-check, reservation settle). The
  cadence driver does not duplicate WI-3's legs; they compose through
  the shared pending file + `pending_write_lock`, same as today.
- **Mempool monitoring.** REJECTED (2026-12-07). The driver does not
  poll the mempool, and nothing else does: `signal_mempool_evicted` and
  its `MempoolMonitorActor` consumer are deleted. One pool evicting a
  transaction says nothing of another pool or a miner holding the
  bytes, so an eviction cannot end a send; a dispatched send ends at
  its end date (`V3_WALLET_DECISION_LOG.md`, "Mempool eviction ends no
  send", which carries the reopening criterion).
- **Release scheduling.** `release_dispatch` is a request path
  (immediate submit) and stays one.

## 7. Test plan

- Driver-loop unit tests with an injectable schedule + scripted tip
  source: fires only on height advance, and a synchronized poll without
  one reaches only the legs that follow the top, at every such poll (the
  sync leg alone, asserted against the production registry); a shorter
  synchronized poll replaces the accepted count, so the next taller
  count fires every leg, and an unsynchronized shorter poll does not;
  the sync
  leg asks for a pass only while the ledger is off the top, and asks
  again after a pass that declined; watchdog alarm on stall +
  clear on resume; leg order (retire before assemble) asserted via
  recording legs; leg isolation (a panicking leg parks, others fire).
- Leg-4 slot: registered **and invoked** each tick (recording legs
  prove invocation). An empty leg that no-ops is otherwise
  indistinguishable from a leg never registered — the failure class
  this workstream exists to close — so the body must land into proven
  wiring.
- Claim-leg policy tests on the armed `SHEKYL_SETTLEMENT_EPOCH_BLOCKS
  = 2` override: no-op tick, value-defer accumulation across closes,
  clear-the-floor fire, evaluate-and-forfeit at the window floor
  (forfeit alarm carries the amount), and **policy determinism**: a
  given tip + held set yields the same inclusion decision on every
  wallet — the uniformity §4 actually claims. Timing is deliberately
  not asserted; production spreads submission across poll phase, so a
  "no-jitter timing" test would pin a property production does not
  have.
- Generation backstop: a test that retires a reservation between a
  claim leg's snapshot and seal and asserts `SealAdmission::Stale` —
  the gate must be able to fail (rule 47).
- Its mirror (§3 "user work always wins"): a foreground registration
  held across a claim-leg tick — assert the leg **skipped** and
  recorded neither an evaluation nor a fault
  (`claim_leg_yields_while_user_work_is_in_flight`), plus the
  in-seal ordering pin (the dispatch seam's tripwire: the
  foreground-gauge check precedes `seal_claim` inside the locked
  mutation) and `ForegroundHold` → yield via
  `EmissionClaimRequestError::tick_outcome`. A
  background claim must never fail a foreground staking operation.
- Wrap-point test: `into_shared` spawns the driver; dropping the
  handle cancels the task; engine close is not blocked by the driver
  (`Weak` upgrade failure exits the loop).
- Leg 7, against a real engine and a test daemon that can hold a block
  fetch at a chosen height (`cadence/sync_leg_tests.rs`), each with its
  red edit:
  `a_syncing_daemon_refuses_every_chain_state_call_as_syncing` (red: the
  tip taken from the reported height);
  `the_bound_waits_at_four_behind_and_refuses_at_five` — at the bound the
  call catches up and answers, one past it refuses with both heights and
  N (red: the bound off by one either way);
  `a_refresh_during_a_pass_returns_at_the_tip` (red: a second refresher
  restored), whose summary counts the pass it waited through as well as
  the one that answered it (`a_request_during_a_pass_reports_both_passes`;
  red: the answering pass's summary alone); `a_close_mid_pass_keeps_every_finished_chunk` (red: the
  per-chunk save dropped); `the_progress_read_answers_during_a_pass`;
  `a_wallet_restored_at_the_tip_answers_before_any_pass` (red: only the
  scanned blocks counted);
  `a_failing_leg_shows_in_the_status_read_until_a_pass_runs` (red: the
  failure reported while a pass runs);
  `a_failing_leg_past_the_bound_answers_its_failure_through_a_retry` (red:
  "behind" whatever the leg's state, or the status read's failure, which a
  retry hides); and `a_leg_that_merges_a_chunk_after_a_failure_is_behind_again`
  (red: the failure kept until a whole pass succeeds).
  Over HTTP against the service (`shekyl-wallet-rpc`
  `tests/http_catch_up_gate.rs`): a service held behind refuses the gated
  methods with `-29228` and its data while `get_height` answers, a
  wallet restored at the tip reports the tip in `get_height` before any
  pass (`http_get_version.rs`; red: the scanned count reported), a service
  whose scans fail answers `refresh`'s own code (red: "behind" whatever the
  leg's state), a created wallet starts the window below the daemon and
  says so (red: a restore height of 0), and a syncing daemon refuses them,
  `refresh` and `rescan_blockchain` with `-29229`. Live on regtest (`regtest_e2e_wallet_follow.rs`): a service
  for a wallet that has not staked follows two new tips after reaching
  the first, with no client call (red: the leg unregistered); and a
  one-shot `send` on a wallet two chunks and more behind meets
  `-29228`, catches up and sends (red: the CLI's retry after the
  catch-up removed). On Chain L (`regtest_e2e_genesis.rs`): a wallet
  created past the window finds the next block's payment (red: created at
  the node's height plus one). In the Tor lane, the walk of a stake's due
  asks for no refresh from the due until the post goes out (red: the leg
  scans only when asked).
- The other legs' live-daemon rows land in the phase6-ci workstream, not here.

## 8. Implementation checklist (one PR, ordered commits)

All seven commits landed 2026-09-07. One spec amendment surfaced during
commit 6 and was folded back into §4: the value hold is all-or-nothing,
so the `value_deferred` *field* named in item 6 below (a sibling of
`size_deferred` on a successful assembly) would always have been empty;
the landed shape is the typed refusal `EmissionClaimError::ValueDeferred`.
Item 6's text is retained as written for the record.

1. `shekyl-operator-alarm`: chain-progress + epoch-claim conditions
   (§5's named surface).
2. Driver skeleton in `engine/cadence/`: loop, tip poll, watchdog,
   leg registry, isolation, `CadenceHandle`; the §7
   registered-and-invoked test.
3. `Engine::into_shared`; wallet-rpc `wrap_and_start_tasks` adopts;
   `OpenTasks` gains the cadence handle; shutdown order. Ordered
   directly after the skeleton so every subsequent leg commit lands
   into a driver production already starts — legs land observable,
   not into wiring nothing exercises.
4. Leg 1 wiring (`run_submit_lifecycle_tick`); delete the
   "cadence is the embedding runtime's" doc claim (premise refuted).
5. Leg 2 predicate; amend the one-shot ruling text in `task.rs`;
   `ServingHandle` ownership moves `OpenTasks` → driver.
6. Value floor constant in `shekyl-economics`; value-defer in
   assembly (`value_deferred` sibling); leg 3 + evaluate-and-forfeit
   + user-work-yield; un-GF-4 the four comments.
7. Docs: this banner → implemented; index row; FOLLOWUPS (repair the
   truncated "Emission-claim retire/resubmit driver legs" title while
   editing); `USER_GUIDE.md` rewards sentence; CHANGELOG (user-visible:
   rewards claim automatically; stuck-tx watchdog runs unattended).

Rule 91's doc task is commit 7; rule 90 scope-per-commit holds within
the PR.
