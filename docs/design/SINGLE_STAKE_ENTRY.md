# Single stake entry: one verb funds, plans and serves a persona

**Status:** RULED 2026-12-09 (Rick) — **SV-Q1…SV-Q6 ruled; SV-Q7
RULED 2027-01-01 (Rick)**
([`126-sub-pr-design-discipline`](../../.cursor/rules/126-sub-pr-design-discipline.mdc)).
§3 poses two questions the rulings left open: SV-Q5's verb surface,
ruled 2026-12-25 (§3.3), and the GF-7 residual's disposition; the build
does not wait for them.
The build lands on the same pull request as this document
(`feat/single-stake-entry`); §7 says where each part landed.

**Ground:** `shekyl-core` `dev` at `75182c5152` (the #1725 merge). Every
`file:line` below was read at that commit. Paths under `engine/` are in
`rust/shekyl-engine-core/src/engine/`.

**Identifier family:** `SV-Q1…SV-Q7` (the rulings), registered in
[`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md) §2 at birth. The
prefix `SV-Q` is distinct from the shard view's `SV-D` under the index
grammar (the `SP-`/`SP-T` precedent).

**Closes:** stressnet finding a12-18, *no production path makes a persona
active* (the alpha.12 issue set, held in `shekyl-dev`). alpha.13 waits on
this document's build.

## 1. The defect

At the ground, staking is two verbs and a step neither of them takes.

- `stake_in { amount }` (`engine/principal_stake.rs:166`) funds **the
  active persona**: it reads `active_persona_payment_destination()` and
  refuses `NoActivePersona` when there is none.
- `stake` (`first_stake`, `engine/bond_orchestrator.rs:874`) plans a bond
  for the persona at the cursor slot and refuses unless that persona
  already holds funding (its preflight sweep, `bond_orchestrator.rs`
  around `sweep_bond_funding`, `:699`).
- The only thing that sets the active persona is `ActivatePersona`
  (`engine/stake_engine/persona.rs:60`), reached through
  `StakeEngineHandle::activate_persona` (`stake_engine/handle.rs:216`),
  whose callers are tests only (`engine/test_support.rs:1200`,
  `regtest_e2e.rs`). Open spawns the actor with `active = None`
  (`lifecycle/assemble.rs`, `spawn_prepared_stake_engine`).

So a fresh wallet cannot fund (no active persona), cannot plan (no
funding), and nothing in production activates a persona. The seeds that
bonded on the alpha.12 stressnet did so through state made by hand.

Activating on intent (the superseded 2026-12-09 brief in `shekyl-dev`)
would have papered over the deadlock with a second mutable "active"
pointer. The rulings below remove the pointer's job instead: one verb
funds and plans the persona at the cursor, and which persona serves is
derived at open from the record, not set.

## 2. The rulings (Rick, 2026-12-09)

### SV-Q1 — one verb — RULED

`stake { amount, posture, acknowledge_non_earning_unbounded, password }`
does the whole entry: a credentialed open with intent at the cursor slot
`S` (`StakingBlock::monotone_current_slot_from_record`,
`shekyl-engine-state/src/staking_block.rs:327`). Before anything is
durable it runs every gate:

- the amount (`stake_in_requirement` at the ground, `engine/p_lane_fee.rs:370`,
  renamed `stake_requirement` by the build;
  `-29546 STAKE_AMOUNT_CANNOT_BOND`);
- the posture (`-29506`), and for a market stake the shards it names or
  draws (`-29534`, `-29548`, `-29550`; `MARKET_STAKE_ENTRY.md` `SL-D9`,
  `SL-D16`);
- an owed drain (`-29545 STAKE_FUNDS_RETURNING`);
- a plan already in flight (`-29501`);
- the fill at request (`WALLET_SIDE_STORE.md` WSS-Q4).

It builds the funding as **one structured output to `S`**, amount plus
cover (`ARCHIVAL_GF4B_BACKING_LINEAGE.md` GF4b-2; the cover is
`draw_cover_amount`, `shekyl-standoff/src/cover.rs:68`). It persists
`bonded_slots[S]` and the plan (BD-Q2's draw `s` and the posture), saves
the funding's bytes durably, then submits the funding. The plan waits for
the scan to find the funding, as `plan_due` (`engine/bond_plan.rs:76`)
already does; the due is BD-Q2's, from the funding, unchanged.

This order, fill then fund inside the request, is alpha.13's. For
alpha.14 `SL-D11` ([`MARKET_STAKE_ENTRY.md`](MARKET_STAKE_ENTRY.md) §4,
ruled 2026-12-13) amends it for both postures: the request
saves a plan with nothing funded, the shards are gathered, and the
funding is sent once every shard is held.

`stake_in` is deleted as an RPC method, a CLI verb and an engine entry.
It becomes **REJECTED** in `docs/api/wallet_rpc.yaml`'s method registry
(rule 23), **reopening never**: a persona is funded once, and the funding
is inside `stake`. `INPUT_GRAMMAR.md` Part B (the CLI) and Part C (the
wire) change with it, and the wallet-RPC contract version bumps.

### SV-Q2 — order and crash windows — RULED

No funds move to `S` before `S` is persisted.

- **W1, before the save.** Nothing is durable. The built funding is
  discarded and its inputs released.
- **W2, saved, not submitted.** The saved bytes are resubmitted at the
  next open. Any open re-derives `S` from `bonded_slots`, so the resume
  needs no seed. This replaces the seed-gated W2 resume of
  [`ARCHIVAL_STAKE_ACTIVATION_PLAN.md`](ARCHIVAL_STAKE_ACTIVATION_PLAN.md)
  §5.7.
- **W3, sent.** The plan waits for the funding.
- **The new ending, unfunded.** If the funding send ends unconfirmed, the
  plan ends with nothing to drain and `S` retires. "Unconfirmed" is
  #1721's rule: the send's end date (`SendEndRule`,
  `shekyl-engine-state/src/send_journal_block.rs:504`) is final plus
  `max_reorg_depth`, with its key images unspent.
- The plan and the send's bytes live in different files (the pending-post
  store and the wallet ledger's send journal). The plan is saved first; a
  plan with no saved send ends unfunded at open.
- **The plan names the id that is sent.** The plan names its funding by
  transaction id, and a submit-time re-anchor re-proves the funding under
  a new one. The submit is bound to the plan's id
  (`Engine::submit_pending_tx_bound`): a re-anchor sends nothing, the plan
  follows the new id with a confirmed save, and the submit is made again
  bound to it (`shekyl-engine-core/src/engine/bond_funding_send.rs`). A
  crash anywhere leaves the plan on the id that was sent, or on one nothing
  was sent under, so W3 never waits on an id the network never saw. After
  `FUNDING_REBINDS` follows the stake sends nothing and ends unfunded,
  which `staking_info` shows.
- SA-R1-b's preflight sweep goes. The amount gate and the plan's maximum
  wait (one draw window, BD §3.6) cover what it covered.

### SV-Q3 — privacy — RULED

BD-Q2 is unchanged. Its reopening condition narrows: the stake request now
coincides with the funding broadcast, and no separate stake request comes
some 730 blocks later. GF4b-2 holds by construction: the funding is one
structured output, and the bond spends it.

### SV-Q4 — one onion key live across the wallet's personas — RULED

At any moment at most one persona's onion key is published, across all
of the wallet's personas.

- Funding goes to `S` inside the operation: mint a handle for `S` and read
  its payment keys. No active slot is involved.
- **The serving persona at open** is the one bonded persona with no
  matched Release and no persisted stop. If two qualify the wallet serves
  neither and raises an operator alarm.
- **"Start serving" consumes a token** that only the predecessor's
  `PersonaServingHost::shutdown` mints when it returns: `OnionDropped`,
  carried to the next start as `Predecessor::Dropped`
  (`shekyl-p-host/src/host.rs`). The first start in a process takes
  `Predecessor::First`.
- Which persona serves has one copy, the stake lifecycle owner's
  (`Lifecycle::serving`; Rick, 2027-01-01). The stake engine keeps no
  field of its own: it reads the hosted owner's answer in its own turn and
  publishes it to the serving host's owner. `ActivatePersona`'s
  replace-and-wipe goes.
- The dispatch driver sends a JoinMarket post (which carries the onion
  key, `shekyl-wire/src/transaction.rs:122`) only with the host's
  confirmation that the onion is reachable and the directories hold its
  descriptor (§3.1).
- A persona's onion comes up at its due, not at its funding.

### SV-Q5 — unstake starts the exit — RULED

`unstake` runs, in order:

1. persist the stop;
2. `PersonaServingHost::shutdown`;
3. the wait for the last passes (Rick, 2026-12-23): no Release until
   `L + W₂` blocks past the tip the persona's node reported once its host
   was down (`last_passes_recorded`, the same file as the cooldown). A pass
   is recorded up to `W₂` blocks after its draw, and J16 reads recorded
   passes only, so a Release sent sooner can connect ahead of a pass and
   that pass then settles nothing;
4. the cooldown: CEN-J16's `RELEASE_COOLDOWN_EPOCHS` since the last-served
   epoch, with slashes settled
   (`shekyl-archival-retention/src/release_cooldown.rs`);
5. the Release, posted automatically when both hold;
6. the drain, automatic.

Amended by the staking service round (Rick, 2026-12-23;
[`STAKING_SERVICE.md`](STAKING_SERVICE.md) STS-Q12): the service posts
the Release to exit keys the bond post registered, and the drain is the
wallet's, from those keys, at an attended open. The service makes
every owed claim before the Release (its STS-Q14). Not built.

The persisted stop comes before the shutdown. `unstake` still withdraws an
unsigned plan (BD §3.6) and still answers `-29515` for a signed post.
`-29517 UNSTAKE_NOT_READY` goes: the wallet waits instead of refusing.
Built with it, beyond the ruling's text: `-29518` through `-29522` retire too,
because each answered an exit `unstake` assembled and sent, and `unstake` now
sends nothing. A
stopped persona's claims, Release and drain name that persona explicitly.

This amends `COMPLETETREE_ACTIVATION.md` Q-5 ("serving follows the bond";
no serve-time off-switch) and its §4 invariant 4: a persisted stop ends
serving before the bond's Release.

### SV-Q6 — overlap — RULED

Persona B may be staked while A is in cooldown. The invariant is the
onion (SV-Q4), not the funding. An owed drain still blocks a new stake
(`-29545`).

### SV-Q7 — the gap after A's onion drops — RULED 2027-01-01 (Rick)

When B's due arrives while A's onion is up, B waits for that onion to be
proven down, then for a fresh draw `U[0, W]` from the drop, where `W` is
`DEFAULT_ENTRY_GAP_WINDOW` (600 blocks; the bond-post window's constant,
BD-Q4, `shekyl-standoff/src/draw.rs:80`). If A's onion was already down
at B's due, nothing is added. It is a second, independent anchor: B goes
at the later of its due and the gap's end.

The lane is also down at open, before the persona serving at open has
begun its host. That is not a drop: the stake lifecycle owner gives a
drawn gap to no plan while a persona serves by its own state
(`STAKE_LIFECYCLE.md`, `E1`).

## 3. Findings at the ground, and the two open questions

### 3.1 `Ready` does not include `Found` — the gate is `OnionConfirmed`

`TorPosture::Ready` says Tor took the onion; it says nothing about whether
the descriptor reached the hidden-service directories. So under SV-Q4 the
post's gate is reachability **and** the directories' `Found`.

The persona host runs on `shekyl-tor-supervisor`'s `Instance`
(`TSR-W3`), which mints an `OnionConfirmed` only when its own probe came
back through the onion, the directories it asked held the descriptor, on
the route that is up now, with evidence younger than `VERDICT_FRESH`
(`shekyl-p-host/src/tor/verdict.rs`). That is the gate: the dispatch tick
asks for one at selection and again immediately before the send, and a
confirmation is not stored.

**Where `Found` comes from — RULED 2026-12-10 (Rick): `TSR-W3` first.**
The daemon does not drive the check itself; it runs it inside
`shekyl-tor-supervisor`'s `Instance`. `TSR-W3` (`TOR_SUPERVISOR_LIFT_ROUND.md`,
index row `TSR-W1…TSR-WN`) puts the persona host on that driver and
deletes the wallet's own supervisor. A narrow check built here would be a
second home for the same job until `TSR-W3` deleted it, so `TSR-W3` lands
first, as its own round and pull requests, and this build's gate takes
`Found` from it.

### 3.2 The funding send's resubmit at open is a named exception

`DAEMON_SUBMIT_VERDICT.md` §5.3 says a held send's bytes are resent after
a restart only on the user's decision (`tx_resend`). SV-Q2's W2 resubmits
the funding's saved bytes at the next open without one. That is ruled
here, for the funding send of a live plan only: offering the same bytes
again is a status query over a record already on disk, and the plan is
the user's decision to send them. §5.3 gains a line naming the exception.

### 3.3 RULED 2026-12-25: `collect_unstaked` under an automatic drain

SV-Q5 makes the exit's drain automatic. Whether `collect_unstaked` stays
beside it is ruled in `INPUT_GRAMMAR.md` IG-Q135 (Rick, 2026-12-25): the
verb stays, and runs on request the drain the wallet sends by itself at
an attended open. A release pays the slot's exit keys
(`STAKING_SERVICE.md` §7), so that drain is the exit-key drain
(`engine/cadence/exit_drain.rs`), and `collect_unstaked`
(`engine/unstake_facade.rs`) runs it for one slot.

### 3.4 Open: the GF-7 change-co-presence residual

FOLLOWUPS' GF-7 row records that `stake_in`'s funding transfer carries the
principal's change beside the persona's output, shipped with a warning.
`stake`'s funding is the same shape, so the residual moves to `stake`
unchanged. The row is renamed, not closed; whether the funding should
leave change-free is a question for the GF-7 owner.

### 3.5 Moved to its own round (2026-12-10): nothing reopens a staking wallet

Moving the Foundation posture off the startup option (SV-Q1) showed that
the option had only hidden a gap: it staked again at each launch, and
nothing reopens a staking wallet after a reboot or a wallet-server crash.
Rick gave the gap its own round, which this build does not wait for:
[`STAKING_WALLET_RESTART.md`](STAKING_WALLET_RESTART.md) (OPEN), with one
FOLLOWUPS row.

## 4. The build

### 4.1 One entry (SV-Q1, SV-Q2)

- `StakeFacade::stake` (body `Engine::stake_entry`) is the one entry. Its gates gain the amount gate
  (moved from `stake_in`) and lose the preflight sweep.
- The funding request is built for the handle at `S`: a payment
  destination read from the held bundle at `S`, not from `active`. It is
  one recipient, `TxDestination::OwnPersona`, amount plus cover.
- The plan is sealed before the send with no funding yet
  (`funding_gindexes` empty) and the funding's txid recorded. The scan
  that finds the funding fills the gindexes; until then the plan waits.
- The funding goes through the plain send's saved-before-sent path
  (`engine/dispatch_durability.rs`, `commit_dispatch`), after the plan's
  seal confirmed.
- At open: a live plan whose funding row holds saved bytes resubmits them
  (W2); a live plan with no saved funding row ends unfunded; a plan whose
  funding send ended under `SendEndRule` with its inputs unspent ends
  unfunded. `PlanEnding` gains `Unfunded`, which owes no drain, and the
  pending-post schema version bumps (rule 142).
- `stake_in`, `StakeInError`, `refuse_unbondable` and `stake_in_request`
  are deleted with their facade, RPC handler, CLI verb and tests.

### 4.2 Serving (SV-Q4, SV-Q7)

- The stake lifecycle's owner computes the serving slot in each of its
  loads, from that load's own facts and snapshot (§2 SV-Q4;
  `stake_lifecycle/serving.rs`), and holds the one copy of it; the stake
  engine reads the owner's answer and keeps none, and the open computes
  nothing. While no owner is hosted (its load failed, or the wallet has
  verified no block) no persona's host is started, and the persona scan
  loads the owner again at each sweep. That is as built; whether a load
  that keeps failing should fail the open instead is proposed and not yet
  ruled. Two candidates: serve neither, and the stake engine
  raises the alarm as it hosts the owner. A persona whose exit the pending
  file holds slashed is no candidate: the owner ended its serving when the
  slash was judged, and no Release will end its bond in the scan.
- `ActivatePersona`, `activate_persona` and
  `active_persona_payment_destination` are deleted.
- The token is the process's `Admission` (`serving/admission.rs`): a
  host starts on the `Predecessor` the last one's shutdown settled, and a
  host whose Tor could not be proven gone leaves none, so nothing serves
  again until the wallet program restarts.
- The serving lane (`serving/lane.rs`) is the wallet's side: one serving
  task at a time, and whether its last host's Tor was proven gone. A host
  not proven gone keeps the lane from reading down, so no SV-Q7 gap is
  drawn from it and `unstake` does not report its onion dropped.
- A persona's host starts at its due, behind the SV-Q7 anchor; the post
  waits for an `OnionConfirmed` (§3.1).
- The host's task keeps the host's confirmations on the lane when it
  starts (`ServingLane::onion_confirmed`), and the dispatch tick selects a
  post only when its persona's onion is confirmed there, then asks again
  after the send's dispersal delay. A resubmit waits the same way. A host
  that has stopped confirms nothing. The one exemption is the sealing run
  under `gf7-hooks` in a test build, whose seeded posts name personas no
  host serves; no production build carries it.

### 4.3 The exit (SV-Q5, SV-Q6)

- `unstake` on a live bond writes a persisted stop, then shuts the host
  down, and returns. The cadence posts the Release when J16 admits it and
  drains after it.
- `-29517` through `-29522` are retired in the contract (never reused):
  `unstake` sends nothing, so it meets no readiness, funding, transport or
  fate refusal. Its reply is `stopped {onion_down}` or `withdrawn`.
- The cadence's `stopped-release` leg (`cadence/release.rs`) sends the
  Release once J16 admits it: a cooldown not elapsed waits for the next
  close, a slash still settling or a transient fault waits for the next
  advance, and it yields to a foreground send.
- The leg first records where each stop's serving ended: once the
  persona's host is down and the node reports itself synchronized, it
  saves the node's tip beside the stop, once. The exit-readiness check
  (`ensure_exit_ready`) posts nothing for a stop with no such tip
  (`ServingEndNotRecorded`), and nothing until the record it read is
  `L + W₂` blocks past it (`LastPassesInFlight`). The tip is read after
  the host is down because a persona signs passes until then. A lagging
  node is bounded by the persona's own pre-sign gate (SF-D5): a node more
  than `L` behind signs nothing an honest requester asks.
- Claims, Release and drain take the persona they act for. The claim leg
  claims for the serving persona and for every stopped persona whose exit
  the scan has not yet observed, each by its own slot, so a stopped
  persona's served epochs are still claimed through its cooldown. Epochs
  held by a persona that has left the claimants are forfeited at the
  window floor.

### 4.4 The tip gate (Rick, 2026-12-11)

The persona's host answers a read against the daemon's tip
(`shekyl-p-host` `DaemonTipCache`). A host started before the daemon
follows the chain has no tip to answer against, and a tip from before a
crash or a sleep is the wrong one.

- **Every start waits for the tip.** The serving task holds a start until
  the cache has a synced stamp: at open and after a crash. The producer
  reads the daemon at once on a start, not one polling interval later.
- **The hold says why.** While held, the `serve-start` row carries
  `serve-held {cause}`: the daemon is offline, degraded, behind, without
  peers, or could not be read. It clears at the first synced reading and
  when the start is cancelled.
- **Order.** Hold for the tip, then the launch standoff, then ask the tip
  again, then claim the process's `Admission`. The standoff comes after
  the hold so the onion does not appear at the moment the daemon syncs,
  which an observer of both could link. The standoff's origin is that
  moment, "the daemon reports synced", which a peer of a same-machine
  daemon can observe; its window is `DEFAULT_SERVING_LAUNCH_WINDOW`,
  underived, with its reopening criterion at the constant. The claim
  comes last so a wallet closed while held costs the process nothing.
- **Once the host is up, an old or not-following tip never takes the
  onion down.** Reads get 503 until the next stamp.
- **A wake is a start for the tip, not for the onion.** The cache ages a
  stamp on the sleep-counting clock (`shekyl-timing-engine` `Asleep`), so
  the read itself refuses a stamp from before a sleep: older than
  `max_age` with the sleep counted, or with more than the supervisor's
  wake threshold slept since. The instance's resumed line is the trigger
  to clear the cache and read the daemon at once. The shared supervisor
  republishes and re-checks the onion. A read between the wake and the
  stamp gets 503, never a 400 against the stale tip.
- **A restart of the persona's Tor does nothing to the tip** (Rick,
  2026-12-12). The tip is read over the wallet's own daemon channel (this
  computer's node, or `daemon-endpoint`, through `daemon-socks` when that
  is set), which is built from the wallet's options at start. The
  persona's Tor instance opens a SOCKS port only for its own probe of the
  onion, keeps the address to itself, and gives it to nothing else, so no
  daemon read rides it. Its restart carries no fact about the daemon or
  the chain: a stamp taken before it answers reads through it and after
  it, and the daemon is not read for it.
- **A wake under a persona that owes reads tells the operator.** The
  `serve-awake` row raises `serve-slept {epoch}`: "This machine slept
  while serving. Reads during the sleep and just after it are missed, and
  missed reads can cost an epoch's reward." `epoch` is null until the
  first synced reading after the wake names it, and the claim cadence
  clears the alarm once that epoch has settled. A persona owes reads when
  its pinned serve set is not empty. The alarm lives in the process: a
  wallet program restarted before the epoch settles does not show it
  again.
- **Other ages.** The claim cadence's chain-stall age counts the sleep
  too. Every other age in the wallet and the persona host is a wait on
  this machine's own work, or has no reader yet and says so in place.

## 5. Tests

- **The tip gate.** A held start and a cancelled one under the serving
  task (`task_lifecycle`); the wake, the alarm and its epoch
  (`tip_gate`); 503 and not 400 after a sleep past `max_age`
  (`shekyl-p-host` composition); the stall that counts a sleep
  (`cadence_tests`). On real hosts: a bonded persona's host restarts with
  the daemon unsynced, the onion stays down and the alarm shows, and the
  onion comes up only once the daemon syncs; and a persona's Tor is
  killed and started again under a fresh stamp, the stamp stands and the
  daemon is not read. Each names its red edit.
- W1, W2, W3, unfunded, the two-candidates alarm, and a crash between a
  persisted stop and its shutdown: each with a red edit named in the test.
- **The walk** (Rick, 2026-12-12). Real hosts through `shekyl-wallet-rpc`
  on the production schedule, with no persona state made by hand: the
  wallet server on the pinned Tor, its daemon with one peer, and a second
  Tor the wallet does not own. The personas are complete trees, the one
  posture `stake` posts today. It is
  `regtest_e2e_sv_walk.rs`, in the acceptance lane of
  `scripts/ci/run_live_daemon_gates.sh`.
  - **The serving walk is the alpha.13 gate**
    (`a_stake_serves_and_a_second_waits_its_turn`). Shard 0 is closed with
    ordinary sends and listed final. `stake` once; the funding is mined
    and found; the due arrives; A's onion comes up; the post goes out; the
    scan matches it. A serves: shard 0 is fetched from the onion A's bond
    record names, through the second Tor, by the daemon's own fetch
    client, which checks the body against the chain's rows and the receipt
    against the record's key. `stake` B while A serves; B's due passes and
    B waits, and `staking_info` gives the reason; A still serves and B's
    onion does not answer. `unstake` A: its onion is down at the reply and
    does not answer. B's gap (SV-Q7) is read from the server's log; B's
    post does not go out below the stop's height plus the gap; then B's
    onion comes up and serves shard 0. The red edit is named in the test.
  - **The claim leg is an evaluation that finds nothing.** A complete
    tree is outside the reward market, so the walk asserts that the leg
    evaluated the bonded persona (its two alarm rows read checked, with no
    fault), that no claim is in flight, and that no reward was received.
    A paid claim is the emission walk's
    (`e2e_emission_claim_accepted_and_applied`).
  - **One onion is held by type.** The host token admits one serving host
    (§4.2) and has its unit tests. The walk does not count onions inside
    the wallet: it reads each persona's onion from outside at each step,
    which is what the release is meant to show.
  - **The tail runs on the alpha.13 testnet** (Rick, 2026-12-14):
    unstake, the cooldown, the Release, the drain, on the network itself
    and not on a rig. There block producers read the persona and it
    serves, so the CEN-J16 cooldown runs from a served epoch. The run
    checks that the wallet waits and posts the Release itself once J16
    admits it: never before the cooldown's end, and within one dispatch
    tick after it. Then the exit keys are drained back to the wallet and
    `collect_unstaked` answers that nothing is left. It runs through `shekyl-wallet-rpc`
    and through the desktop wallet, whose cadence driver posts the same
    Release. The serving walk's rig cannot show the wait: no producer
    reads its persona, so the persona has no served epoch and its cooldown
    is already run at the stop. A stake that serves the new chain's first
    epoch is released from block 20 000, about 28 days after genesis at
    the 120 s target, so the result comes after the deploy and does not
    hold the alpha.13 cut; its row is in [`FOLLOWUPS.md`](../FOLLOWUPS.md).

## 6. Documents swept with the build

`ARCHIVAL_STAKE_ACTIVATION_PLAN.md` §5.7–§5.8, `PRINCIPAL_STAKE_LIFECYCLE.md`
§2, `ARCHIVAL_BOND_POST_DELAY.md` §3.7, `ARCHIVAL_BOND_CONSTRUCTION.md`
§10.2, `ARCHIVAL_GF4B_BACKING_LINEAGE.md` §3.5, `COMPLETETREE_ACTIVATION.md`
Q-5 and §4 invariant 4, `DAEMON_SUBMIT_VERDICT.md` §5.3,
`INPUT_GRAMMAR.md` Parts B and C, `docs/api/wallet_rpc.yaml`, the index
rows, and FOLLOWUPS (the `stake_in` must-refuse-bonded row closes: `stake`
funds a fresh persona every time).

## 7. Where each part landed

Filled as the build commits land on this pull request.

| Part | Commit |
| --- | --- |
| SV-Q1, SV-Q2: `stake` funds, plans and sends; W1–W3 and unfunded at open | `7d1e1817f2`, `a80801bd99` |
| SV-Q1: `stake_in` deleted; `stake add` the one command | `3c4cdfc28b` |
| SV-Q4: shutdown token and the serving lane | `f4206923b7` |
| SV-Q4: the two-candidates alarm row; the serving slot at open | `c95191d7b7`, `ece115fd12` |
| SV-Q4: one serving persona, begun at its due | `67a9542184`, `6ff7d31a0c` |
| SV-Q7: a fresh gap after another persona's stop (pending-post v18) | `eeb7b512b5` |
| SV-Q4: the post waits for `Ready`; the ref-age walk moves to the `tor` lane | `14ef9c6c3b` |
| SV-Q4: the post waits for `OnionConfirmed`; the lane on `TSR-W3`'s admission | the merge of `dev` after `TSR-W3` |
| SV-Q5: `unstake` saves the stop and takes the onion down | `a9cdbf4cc6` |
| SV-Q5: the cadence sends a stopped persona's Release; `-29517..-29522` retired | `2d59b9db16` |
| SV-Q5, SV-Q6: a stopped persona's funds drain once its exit is observed | `5b646f2b55` |
| SV-Q5, SV-Q6: the epoch claim per persona, a stopped one until its exit is observed | `6b18bb0d10` |
| SV-Q2 W1: a stake refused after its funding is built releases the funding, on a live daemon | `2ba5f8901e` |
