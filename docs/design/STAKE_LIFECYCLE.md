# The stake lifecycle owner: Round 0 (`SLO-`)

**Status:** RULED 2026-12-27. Round 0 posed 2026-12-27 by the wallet lane;
Rick ruled every cell of §7 and every question of §8 the same day, and
replaced `SLO-Q2`'s answer (§1). The tables are the shape that implements
those rulings: one admission of each world event, one owner of the plan
once it is saved, one file save in flight, and spawn as one `L1` payload.
`SLO-C12` rules the split with the staking service. The cells it leaves
open are that lane's, and they are not events of `step`. PR B builds from
this document.

**Read at:** dev `fc0170b122`. Every `path:N` is at that commit, relative to
`rust/shekyl-engine-core/src/engine/` unless it names another root.

**Identifiers:** `SLO-F*` findings, `SLO-1` to `SLO-6` the owner's shape,
`SLO-C*` the cells that are not the code's, `SLO-Q*` the questions, each
with Rick's ruling.
Registered in [`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md) §2.
The per-state cells are
[`STAKE_LIFECYCLE_TABLES.md`](STAKE_LIFECYCLE_TABLES.md) (§6.1–§6.6).

**Decision authority:** this document records proposals and, once ruled,
rulings; Rick rules.

**What it builds on, and does not restate.** How a plan ends and why a
persona sees one funding and one drain:
[`ARCHIVAL_BOND_POST_DELAY.md`](ARCHIVAL_BOND_POST_DELAY.md) §3.6. The
persona's four consensus states (`AdmissionPending`, `Bonded`, `Slashed`,
`Exited`): [`PHASE_2B_FSM_RETOOL.md`](PHASE_2B_FSM_RETOOL.md) P2B-4. The
principal's surface: [`PRINCIPAL_STAKE_LIFECYCLE.md`](PRINCIPAL_STAKE_LIFECYCLE.md).
Gather-then-fund: [`MARKET_STAKE_ENTRY.md`](MARKET_STAKE_ENTRY.md) `SL-D11`.
The staking service: [`STAKING_SERVICE.md`](STAKING_SERVICE.md). The
ownership round and its rules `OW-R2` (reads are messages), `OW-R4` (bounded
inboxes, no wait cycle) and `OW-R6` (saves leave the handler):
[`OWNERSHIP_ROUND.md`](OWNERSHIP_ROUND.md). This document is the wallet's
side of those: which task holds each fact, and what happens to every
stake on every event.

## 1. What is ruled (Rick, 2026-12-26)

- The stake's lifecycle gets one owner, built to the actor design, "so that
  we aren't creating another shared handle to pass around and go stale".
- One actor owns every stake's lifecycle: the whole state of
  `.wallet.pending`, the four disciplines `PendingPostGate` carries (the
  write lock, the foreground gauge, the claims-first evidence, the offer
  book), the rounds in flight (fundings, proofs) and the held personas.
- The only thing other code holds is the owner's address. Nothing else
  crosses the owner's boundary as authority: no shared state, no store, no
  gate, no lock, no token, no generation counter, no snapshot handed back. An
  answer is an owned value describing the state when the owner answered; the
  owner re-decides every event on its own state.
- The lifecycle is a total transition function, `step(state, event) ->
  (state, effects)`, pure, with no wildcard arm; an effect that acts on the
  world (a submit, an offer) is emitted only on the saved event of the record
  that describes it (rule 48).
- In-flight stages are never persisted. After a restart a record resumes
  from its last saved stage.
- Two PRs. PR A (this document): every cell decided, the non-obvious ones
  listed for Rick. PR B: the owner, `step`, every writer converted and the
  gate deleted, in one PR (rule 119).
- **Order (ruled 2026-12-26, late):** PR A goes alongside CVP's build; PR B
  follows CVP's build PR.

**Ruled 2026-12-27 (Rick), on this document:**

- Every cell of §7 and question of §8, as each states.
- **The state lives in the owner, not in a public type.** The question was
  whether the design is "just passing a state handle around an actor". At
  run time it is not: only the stake engine holds the state. But the type
  layout first proposed here (`step` and the state's mutators public in
  `shekyl-engine-state`, held back by a grep gate) is the shared handle in
  type form: the compiler would let a second holder exist, and only a
  script would say no. So:
  1. `shekyl-engine-state` keeps only the persisted record: plain data with
     its version constant and schema snapshot (rules 118, 142). It has no
     mutators and no `step`. Its only producer is decoding the file's bytes;
     its only consumer is encoding them.
  2. The lifecycle's state, its mutators and `step` live in
     `shekyl-engine-core`'s `stake_lifecycle` module, private to it. The
     owner decodes the record into its private state once, at spawn, and
     encodes it when it seals. Rust's privacy holds the boundary.
  3. The gate asks one question: who decodes or encodes the pending file.
     Only the owner may. A `compile_fail` test shows an outside module
     cannot name the private state.
  4. `step` stays pure and table-tested in that module, without a runtime.

  This replaces `SLO-Q2`'s first answer and Q2 of the Round 0 brief.

**The tables, corrected against those rulings:**

- A world event is admitted once (§6.0). `T1` expands into the evidence
  events in §5.4's order, and each delivery names one machine. A machine
  matches only the events in its alphabet. `S1` runs a save's commit and
  `S2` runs its undo; the states that were only that wait are the save
  slot's labels.
- The open stake ends when the plan's save commits. That commit submits
  the funding, the open stake returns to `O0`, and the persona is `P1`.
  `F3` and `F4` are `P1`'s. No second machine writes the plan.
- `L1` carries the pending file, the outcomes, the ledger's bonded slots
  and stops, and the scan's pending releases. `step` reconstructs every
  machine from that payload, then applies the snapshots as one tick. The
  handler does not ask.
- The exit-key sweep is not a machine of this owner. STS-Q12 puts the
  returned coins on the exit keys. #2126, stacked on #2097, makes
  `collect_unstaked` and the background sweep one ordinary send, and the
  send journal is its record. A released persona starts no drain. The
  persona drain that remains is the background drain of an ended plan and
  of a slash to zero, which #2126 still mints, until the service sends
  those coins to the exit keys.

## 2. The code today

Five tasks write the stake's records today, through one store built fresh
on every call, and a sixth set of modules reads the file with no lock.

- **The store.** `PendingPostStore` (`pscan/pending_store.rs:117`) loads,
  changes and saves `.wallet.pending` under the gate's write lock, per call:
  `read` (`:137`), `mutate` (`:152`), `mutate_reporting` (`:167`),
  `mutate_covering` (`:188`), `cover_at_open` (`:214`), `seal_reporting`
  (`:272`). Every load raises the block's generation to the gate's
  (`:226-234`).
- **The gate.** `PendingPostGate` (`pending_post_gate.rs:131`), one per
  wallet: the write lock (`:134`), the foreground gauge (`:137`), the
  no-claim-owed evidence (`:141`) and the offer book (`:145`;
  `pscan/offer.rs:172`).
- **The writers.**
  - The stake engine's services: `save_unfunded`, `approve`,
    `end_unfunded`, `record_funding` (`fund`/`unfund`), `end_unpaid`,
    `withdraw_plan` (`stake_services.rs:366-672`).
  - The persona scan's dispatch tick (`pscan/dispatch.rs:385-724`):
    `remove_confirmed`, `remove_settled`, `release_ended`, the plan pass
    (`pscan/plan_tick.rs:361`), the due signing (`bond_due.rs:247`) and
    `mark_offered`.
  - The three seams: `claim_dispatch.rs:299`, `drain_dispatch.rs:267`,
    `release_dispatch.rs:425`, each sealing its record and settling the
    node's answer (`pscan/offer.rs:271`).
  - The release leg's slashed-exit note (`cadence/release.rs:772`), the
    funding rebind (`bond_funding_send.rs:50`), and the acknowledgement
    (`staking_outcomes.rs:887`).
- **The readers that hold the lock for one call:** `bond_orchestrator.rs:657`,
  `pscan/seal_basis.rs:146`, `bond_due.rs:260`, `:505`, `stake_services.rs:357`,
  `:507`, the seams' fast-fails.
- **The readers with no lock** (`open_pending_records`,
  `pscan/pending_file.rs:47`): `staking_read.rs:381`, `:458` (the RPC's
  staking reads and the cadence's release and outcome legs),
  `ownership.rs:407` (expected outputs for the curve tree),
  `lifecycle/assemble.rs:836` (the open's reconcile),
  `unstake_facade.rs:992` (exit evidence).
- **What is held across an await, or handed back:** the generation and the
  reserved set (`SealBasis`, held across a proof and checked at the seal);
  the `Covered` witness (held across the dispersal sleep to the send,
  `pscan/dispatch.rs:602-715`); a `ForegroundSession` (held across the
  user's whole operation); `NoClaimOwed` (a typed witness the release and
  the drain consume); and three unlocked snapshots held across daemon calls
  (`sealed_staking_records`, `ExitEvidence`, the stopped records' clone).

### Findings

- **SLO-F1. A withdrawal ends the post's proof round; two documents say it
  does not.** `withdraw` calls `end_persona` (`stake_engine/stake_funding.rs:511-513`),
  which ends every round of the slot (`stake_engine/actor.rs:400`;
  `stake_engine/proving.rs:254-258`, rounds keyed by slot). The post's
  assembly then answers `RoundEnded`, which the due signing maps to `Raced`
  (`bond_due.rs:436`). `stake_engine/proving.rs:41-46` and `OW-R5` package
  3 (Rick, 2026-12-26) say the round runs on and its answer is wasted. The
  code has ended it since 2026-12-19. `SLO-C1`.
- **SLO-F2. "Package 12" names two things.** `OW-R5` package 3's text and
  `stake_engine/proving.rs:45` call this owner package 12; the list's item 12
  is the node's session owner (#2088). `SLO-Q6`.
- **SLO-F3. The drain's seal has no foreground check; the claim's and the
  release's do.** `drain_dispatch.rs:416-437` against `claim_dispatch.rs:429`
  and `release_dispatch.rs:699`. A user's `collect_unstaked` and a
  background drain of the same persona meet only at `PersonaLive`. `SLO-C5`.
- **SLO-F4. A first send the node refuses as another persona's removes a
  release, and keeps a claim or a drain until its end date.**
  `release_dispatch.rs:364-373`, `:770-781` (Rick, 2026-11-19) against
  `pscan/offer.rs:271-293`. `SLO-C6`.
- **SLO-F5. `seal_post` and `remove_post` have no production caller.** The
  bond path signs through `sign_plan` and `resign_post`; `seal_post`'s
  callers are tests (`bond_assembly.rs:396` in a `#[cfg(test)]` module,
  `gf7_sealing_run.rs` under `test` and `gf7-hooks`, `staking_read.rs` and
  `cadence/outcomes.rs` tests). PR B deletes both with the store.
- **SLO-F6. A slashed exit is not a stage.** `StakeStage`
  (`shekyl-engine-core/src/engine/stake_stage.rs:28`) has five arms;
  a `SlashedExit` is a list beside them, so `in_flight_refusal` does not see
  it. A new stake is still refused through `returning_funds`. Here it is a
  state (§5.2).
- **SLO-F7. Wallet activity reaches the bond schedule through four
  channels**, though the gauge is not read: any writer's unconfirmed save
  uncovers the seal, which blocks the post's selection and its send
  (`pscan/dispatch.rs:406`, `:610`, `:660`); the dispatch waits on the gate
  lock and the engine's read lock; a tip that moves while the post is proved
  makes the attempt `Raced` (`bond_due.rs:443-449`); and the funding's
  pricing fixes `planned_at` (`stake_services.rs:477`). The first two are
  wallet activity; the last two are the chain's and the request's own.
  `SLO-C7`.
- **SLO-F8. The brief's reader list is not the readers.** Of the eight files
  it names, `rescan.rs`, `transfer/engine.rs`, `local_ledger_ops/abandon_tx.rs`,
  `local_ledger_ops/set_tx_note.rs`, `stake_engine/body_store_actor.rs` and
  `stake_engine/serve_set_source.rs` never touch the block;
  `dispatch_durability.rs` takes the `Covered` chain, and
  `ownership_expected.rs` is test code. The readers are §2's list.
- **SLO-F9. The brief's user events are not the user's verbs.** There is no
  user pause, resume or wipe: pause is the close hook
  (`stake_facade.rs:200`), resume the open hook (`:173`), and the only key
  wipe is a persona's retirement (`stake_engine/retire.rs:63`). The user has
  `unstake` (which withdraws or stops), `collect_unstaked` and `stake_quote`,
  which the brief does not list. §5.4 maps both.
- **SLO-F10. A rescan clears the synced height**, so `stake cancel` and a
  withdrawal refuse `NotSynced` until the scan returns
  (`stake_engine/open_stake.rs:781`, `rescan.rs:289-305`).
- **SLO-F11. The pending-post block is not the whole lifecycle.** The
  ledger's staking block holds the bonded slots, the stop, the serving ends
  and the retirement (`stake_persist.rs:90`, `:164`, `:196`;
  `ledger_messages.rs:620`); the persona scan's seal holds the funding
  records, the confirmed posts, the pending releases and the persona's own
  coins; the send journal holds the funding's bytes. Each has an owner
  already (the ledger owner; the persona scan's task). `SLO-Q4`.
- **SLO-F12. The staking service is designed and not built.** Its six
  messages (enrolment, the shard list, which slots it holds, the challenge,
  the handoff and the stop, and the status read) have no code in the wallet
  or a service binary; the bond watch's adoption (`bond_watch.rs:330`)
  exists and writes the ledger, not the block. Under the ruled design the
  service owns the plan from the request on, and its custody half runs the
  output scan, makes the post, claims, releases, and sends a no-bond plan's
  coins and a fully slashed persona's pair to the exit keys; the wallet
  stores no staking state and reads it under the status grant. The wallet
  keeps the slot mark, the record of the funding it sent, each handoff
  record (slot and service fingerprint), the signed stop or cancel it sends,
  and the drain of the exit keys
  ([`STAKING_SERVICE.md`](STAKING_SERVICE.md) `STS-Q8`, `STS-Q9`,
  `STS-Q10`, `STS-Q15`, `STS-Q16`). `SLO-C12`.

## 3. The owner

### SLO-1. The stake engine is the owner (ruled)

`StakeEngine` (`stake_engine/actor.rs:41`) already holds the held personas,
the active persona, the funding in flight and the proof rounds. A separate
pending-post actor would split the stage from its rounds again, the defect
this package removes. Its handler steps stay short: saves are handed to a
task (`OW-R6`), proofs run on the prover (`OW-R5` package 3), and the
funding is built in a task of its own. The seal of the file is in no step:
a step that saves copies the owner's state into the record, and the save's
task encodes, seals and writes it. The longest step is therefore `step`
over the whole state, which it copies once for each event it delivers and
once more for a save it starts. Its cost follows what the wallet has saved:
the personas with records in flight, their saved transactions and the
endings kept. Two tests time it on the machine that runs them
(`stake_engine/owner_step_time_tests.rs`): a read's wait behind the
heaviest tick, and the file's seal, which an ask that needs its save
confirmed waits for. Their figures on a Pi 4 are the stake engine's to
state in its rustdoc (`OW-R2`), against the receipt's 30 s and the inbox's
64.

### SLO-2. `step` lives in the owner's module (ruled 2026-12-27)

In `shekyl-engine-core`'s `stake_lifecycle` module, beside the private state
it transforms. It is pure, so the table test runs with no runtime.
`step(state, event) -> (state, effects)` is the only way the state changes.
`shekyl-engine-state` keeps the persisted record alone, as plain data.

### SLO-3. The boundary, and how it is enforced (ruled 2026-12-27)

Rust's privacy, not a script:

- `shekyl-engine-state`'s pending-post block is the persisted record only:
  plain data, its version constant and its schema snapshot. Its mutators
  (`fund`, `withdraw_plan`, `seal_post`, `remove_post` and the rest) leave
  it, and so does every method that decides a stage. Decoding the file's
  bytes produces it; encoding consumes it.
- The lifecycle's state, `step`, its mutators, the event and effect types
  are private to `shekyl-engine-core`'s `stake_lifecycle` module. The owner
  decodes the record into that state once, at spawn, and encodes it when it
  seals. The owned answers it sends out are the module's only public types.
- One gate (`scripts/ci/check_pending_post_write_path.sh`): only the owner
  decodes or encodes the pending file. Any other caller of the decode or
  the encode, in any crate, fails it. The gate pins every caller of the
  file's open, of the decode and of the store by file and count.
  - The file is decoded once, by the owner's module, in the wallet's open
    (Rick, 2027-01-02; `stake_lifecycle/opened.rs`). The open's order
    forces the read before any owner can be hosted: what the file holds
    decides whether the wallet has a stake engine and which slots the open
    derives keys for, and the owner's world needs the engine the open has
    not built yet. So the owner's module reads the file and checks what the
    file alone shows, and that one value answers the open's four questions
    (another version's stakes refused, the slots the phantom reconcile
    keeps, an unfunded stake's intent, and the records the curve tree's
    load reads), then moves into the hosting: the stake engine publishes it
    from its spawn, and the owner's load reads it there. There is no second
    read, and the gate pins the one decode site with no list of exempt
    readers. The saves still read `.wallet.outcomes`, the endings' file, to
    decide whether to rewrite it.
- A `compile_fail` test (on `Lifecycle`) shows another crate cannot name
  the private state. A doctest is another crate, so for a module inside
  `shekyl-engine-core` the same gate pins the state's visibility: `State`
  is declared visible to `stake_lifecycle` only, in a private submodule.
- Deleted: `PendingPostGate`, `PendingPostStore`,
  `NoClaimOwed`, `NoExitOwed`, `Covered`, `ReadSeal`, `LoadedSeal`,
  `SealAdmission`, `SealBasis`, `generation`, `raise_generation`,
  `snapshot_generation`, `ForegroundSession`. Retirement has one decider,
  the owner (Rick, 2027-01-01), so these go too: the persona scan task's
  three retire paths (`pscan/task.rs`: ended plans, slashed exits, released
  personas), `RetireBondedPersona`, `RetirementWitness`, the `FundedSlots`
  gate and `retired_this_session`.

### SLO-4. Records before acts

An effect that acts on the world is emitted only by the step that takes the
`saved` event of the record describing it: a submit (the funding, a post, a
claim, a drain, a release) and an offer again. A step that changes a record
and wants to act emits `save` and moves the record to a saving stage; the
act comes on `saved`. A `save failed` undoes the change in the same step and
emits no act. This replaces `seal_reporting`'s undo and the `Covered`
witness.

### SLO-5. Persistence

The owner seals its state in the handler and hands the write to a task, as
the ledger owner does (`OW-R6`); from package 2 the persistence owner takes
the write. `saved(n)` and `save failed(n)` come back as events, `n` the
sequence of the save; a failed save is answered with its own cause, which
the owner holds while it runs that undo. One file save is in flight (§6.0). A save that finds
no live entry removes the file (`PendingPostBlock::has_live_entry`).
Nothing else writes `.wallet.pending` or `.wallet.outcomes`, and the
wallet's open reads them once (`SLO-3`). The spawn task puts what the
stake engine publishes of them (the open's read, then each record the
owner wrote), plus the ledger's bonded slots and stops and the scan's
pending releases, into the handler's first event, `L1`, and the handler
does not ask for them. The open's one save (§6.3) comes before
any offer.

### SLO-6. What other owners are asked, and how their answers come back

The owner never waits on another owner in a handler (`OW-R4`). It asks, and
the answer is an event: the ledger owner's `saved`/`refused` for a bond
record, a stop, a serving end and a retirement (`D1`, `D2`); the funding
fates (`D3`); the reference block a proof is anchored to (`D4`, which
replaces the `block_hash_at` closures, `OW-R5` package 6). The persona scan
sends its tick; the key owner and the prover answer rounds.

## 4. The state

The state is not one enum. It is a product, and each part has its own
machine:

- **The open stake** (`O`, at most one per wallet): the stake being
  gathered and funded, before its plan exists.
- **A persona's stake** (`P`, one per persona from its plan to its
  retirement): its plan, its post, its bond, its stop, its exit and its
  drain.
- **A persona's records** (`R`, one machine per kind per persona: the claim,
  the drain, the release): each spends the persona's outputs and is sealed
  before it is sent.
- **The wallet's own facts** (`W`): the active persona, the outcomes list,
  the session's offer answers. They are data the cells read and write, not
  machines.

Four predicates span machines. Each is computed by `step` from the state,
never carried as a token:

- **Claims first.** A persona's release, or a drain of a stopped persona,
  waits while a claim is owed: an epoch settled and unclaimed, or a claim
  record live (today `NoClaimOwed`, `pending_post_gate.rs:162-238`).
  It does not count an epoch the persona served that has not settled,
  because none exists when the release or the drain can start. The
  derivation follows (shown 2026-12-28, at Rick's request).
  - *The constants.* The slash grace `k` = 1 epoch, the release cooldown
    `c` = 2 epochs, `SEB` = 10,000 blocks, `W₂ = SEB / 20` = 500 blocks, the
    pass-anchor lag `L` = 4 blocks (`config/consensus_constants.json`).
    `ArchivalParams::validate` refuses `c ≤ k` (`CooldownNotPastGrace`) and
    `c − 1 > k` (`CooldownPastReadableWindow`), so `c = k + 1` on every
    schedule it admits.
  - *When an epoch is claimable.* CEN-J23 admits a claim of `E` once
    `Σwork(E)` exists. `E`'s fold writes it, in the block
    `slash_deadline_height(E) = last_block(E + k)`. So `E` is claimable from
    the block at `(E + k + 1)·SEB`.
  - *When a release can connect.* CEN-J16 admits a release in the block at
    `h` only if `epoch(h) ≥ A + c`, `A` the last served epoch the record
    shows. The first such block is at `(A + c)·SEB = (A + k + 1)·SEB`: the
    block `A` becomes claimable. There is no slack.
  - *`A` is the last epoch the persona earned in.* A pass can be recorded up
    to `L + W₂` blocks after the persona's host stops, and consensus admits a
    release that outruns it; that pass then settles nothing. The wallet
    waits those blocks before the release (`last_passes_recorded`). A pass
    drawn at `last_block(A)` is recorded by `last_block(A) + L + W₂`, before
    `A`'s fold (`L + W₂ ≤ k·SEB`), so `Σwork(A)` counts it. The epochs after
    `A` are unserved: the host is down.
  - *The drains.* An ended stake (`P12`) never bonded, so it never served.
    A persona slashed to zero (`P13`) has no cooldown, but a slash for `E`
    appends the bad interval `[E, ∞)` (`apply_slash`), and the claim
    verify credits nothing to an epoch the persona is not a member of
    (`credited_work_milli`). So it earns nothing from its first slashed
    epoch `E₁` on. Every epoch before `E₁` settled at
    `last_block(E₁)`, before the fold that slashed it.
  - *The one condition on the wallet.* Claims first is judged in the epoch
    the release connects in. The evidence names the epoch of the chain state
    the claim read (the claim source's own settled epoch). The release takes
    it only when that epoch is at least the release record's own
    (`ReleaseNotReady::ClaimsReadInAnEarlierEpoch`). Evidence read earlier
    was read before `A`'s fold, and at the tip `last_block(A + 1)` the
    record already reads ready.
  - *One epoch, typed.* The cadence fires each leg with the daemon's
    `ChainCount`, and the claim leg, the release leg, the claim source and
    the release record all take the connecting epoch: the epoch of the next
    block, `SettlementSchedule::connecting_epoch` of the count
    (`ChainCount::next_height`), defined once. On a chain whose tip is
    `last_block(A + 1)` that epoch is `A + 2`, so the leg's cursor advances
    on the block a release first connects in, and the claim leg reads the
    fold there before the release leg, which runs after it in the tick.
    The finding's own epoch still matters: the release record reads the
    chain itself, after the cadence's poll, so a block connected between
    the two can put the record one epoch past the leg's reading.
  - *Tests.* `every_served_epoch_is_claimable_by_the_first_block_a_release_can_join`
    (every stop height in `A`, on the shipped schedule, both ends of the
    `W₂` band and levered regtest epochs);
    `an_exit_takes_only_claims_read_in_the_epoch_it_connects_in`;
    `a_finding_names_the_epoch_its_chain_was_read_in`;
    `the_leg_evaluates_in_the_epoch_of_the_next_block`;
    `connecting_epoch_is_the_epoch_of_the_next_block`.
- **One live record per kind per persona** (today `SealAdmission::PersonaLive`).
- **Disjoint reservations.** No output is reserved by two records (today
  `SealAdmission::InputRaced`). A record's reservation is taken in the step
  that starts its round, so a second round cannot select the same output,
  and released in the step that ends it. The load checks it of the file:
  one in which two reservations hold one output is refused.
- **One serving persona** (today `StakeEngine::active`).

A world event is admitted once (§6.0), into deliveries. `step` then runs
one delivery at a time: `(the machine's state, the machine's event) ->
(state, effects)`, and the next delivery sees the state the previous one
returned. Each machine's event type is the set §5.6 delivers to it, so an
event that never arrives is not an arm. Each machine's `match` on that
type has no wildcard arm. The rules between machines live in admission,
each its own exhaustive `match` over the states it reads, and each is a
row of §6.6. Adding a state or an event does not compile until each
machine it reaches, and each rule that gates it, decides it (`SLO-Q3`).

## 5. States and events

### 5.1 The open stake (`O`)

| State | What it is | Saved? |
| --- | --- | --- |
| `O0` | No open stake. | — |
| `O1 Gathering{approved}` | The unfunded stake is saved; its gather round runs. `approved` is the owner's agreement this session (`SL-D19`; not saved). | stake saved |
| `O2 Building{approved}` | The gather found its shards held; the funding round builds and proves the funding. | stake saved |

The plan's save is the file-save slot (§6.0), not a further open state.
Its commit submits the funding, returns the open stake to `O0`, and the
persona is `P1` from that commit. `F3` and `F4` are `P1`'s. The bond
record's wait is the ledger park on `O2`, same section.

### 5.2 A persona's stake (`P`)

| State | What it is | Saved? | Today |
| --- | --- | --- | --- |
| `P1 Unresolved` | The plan is saved; the scan has not found its funding's output. | yes | `Plan`, empty `funding_gindexes` |
| `P2 Planned` | The plan reserves its funding and waits for its due. Its wait reason, entry gap and admission wait are data, not states. | yes | `Plan` |
| `P3 Proving` | The post's round runs (prove at due). | no (resumes as `P2`) | in `bond_due.rs` |
| `P4 Signing` | The file-save slot's label while the signed post replaces the plan. Not its own stage. | saving | inside `mutate` |
| `P5 Unsent` | The post is signed and saved; no submit attempted. | yes | `Unsent` |
| `P6 Resigning` | An unsent post's reference aged; the new post's round runs. | no (resumes as `P5`) | in `bond_due.rs` |
| `P7 Sent` | A submit was attempted; the bytes never change (BD-Q3 Rule 1). | yes | `Sent` |
| `P8 Bonded` | The scan confirmed the post; the persona may serve. | ledger | ledger `bonded_slots` |
| `P9 Stopping` | The owner asked to stop; the ledger owner is saving the stop. | ledger saving | inside `stop_persona` |
| `P10 Stopped` | The stop is saved; claims are owed, then the release. | ledger | ledger stop |
| `P11 Exited` | The release confirmed and paid the exit keys. The persona holds none of its coins, and no persona drain starts. | pscan | pscan `pending_releases` |
| `P12 Ended` | The stake ended without a bond (`PlanEnding`); its drain is owed. | yes | `Ended` |
| `P13 Slashed` | The bond was slashed to zero, final; the drain of the pair is owed. | yes | `SlashedExit` (`SLO-F6`) |
| `P14 Drained` | The persona holds none of its coins; its retirement is owed. | — | the scan's drained set |
| `P15 Retiring` | The ledger owner is retiring the slot and the key owner wiping its keys. | ledger saving | `retire_bonded_slot`, `RetireBondedPersona` |

A retired persona leaves the state. `P8` to `P11` are the consensus states
`Bonded` and `Exited` of P2B-4; `P13` is its `Slashed`.

### 5.3 A persona's records (`R`, per kind)

| State | What it is | Saved? |
| --- | --- | --- |
| `R0` | No record of this kind for this persona. | — |
| `R1 Proving` | The round runs; its inputs are reserved in the state. | no (resumes as `R0`) |
| `R3 Offered` | Saved and submitted; no answer yet, or a retryable one. | yes (`Dispatched`) |
| `R4 Admitted` | The node took it; no resend. | yes |
| `R5 Refused` | The node refused it with a terminal cause, recorded; held to its end date. | yes (`terminal`) |

Sealing a proved record, and marking a re-offer, are the file-save slot's
labels (§6.0), not stages of this enum. The claim, the drain and the
release share the machine. The drain starts for an ended plan and a slash
to zero only. A release's coins are on the exit keys, and the sweep of
those keys is not this machine. The three kinds differ only where §6.3
says.

### 5.4 Events

**User** (each is an ask; the owner answers it exactly once):

| Id | Event | Today |
| --- | --- | --- |
| `U1` | `stake` (a market or complete-tree request) | `RequestStake` |
| `U2` | `stake confirm` (the amount, the opening the user saw) | `ConfirmStake` |
| `U3` | `stake cancel` | `CancelStake` |
| `U4` | `unstake`: the owner resolves it from the persona's state, a withdrawal of a plan not yet signed or a stop of a bonded persona, as the facade does today (`unstake_facade.rs:416-505`) | `WithdrawPlan`, `StopPersona` |
| `U5` | `collect_unstaked` | the exit-key sweep, an ordinary send (§6.0). Not a persona record |
| `U6` | `stake acknowledge` (a kind, through a height) | `acknowledge_outcomes` |

The brief's pause and resume are `L2` and `L1`; its wipe is a persona's
retirement (`P14` to `P15`). `SLO-C8`, `SLO-C9`.

**Lifecycle:** `L1` open (the owner spawns with the loaded file), `L2` close
(today `PauseGather`), `L3` shutdown (the actor stops).

**The persona scan's tick** (`T1`): one event a sweep, carrying the tip and
the scanned height, and the evidence in the order today's Phase 1 reads it
(`pscan/dispatch.rs:404-500`):

| Id | Evidence in the tick | Today |
| --- | --- | --- |
| `C1` | posts the scan confirmed | `remove_confirmed` |
| `C2` | records whose reserved inputs are all spent | `remove_settled` |
| `C3` | records the end-date judge ends: the scan has reached the end date (`pscan::end_date`, Rick 2026-12-31) | `release_ended(judge)` |
| `C4` | a plan's funding output found | `resolve_funding` |
| `C5` | a waiting row's funding spent elsewhere | `end_spent_elsewhere` |
| `C6` | the scan's retired records: retirements the owner ordered, read back to finish one a crash interrupted. Not chain evidence | `drop_retired_plans`, `drop_retired_slashed_exits` |
| `C7` | personas whose drain is done (no coins left) | `drained_plans`, `drained_slashed_exits` |
| `C8` | settled epochs a bonded persona has not claimed | the claim leg |
| `C9` | a stopped persona still bonded and not exited, whose last not-ready answer's wait has lifted | `release_candidates` |
| `C10` | an exited or slashed persona holding coins | `drain_owed` |
| `C11` | the ledger's window, against which the owner judges a bonded or stopped persona's kept zero reading final, and the scan's last verified block final before a retirement (`C6`, `C7`) | `note_if_final` |
| `C12` | the slots whose serving host the serving lane shows down and gone, and the serving ends the ledger records: a stopped persona whose host is down and whose end is unrecorded has it recorded at the tip | `record_serving_ends` |
| `C13` | the slots the ledger's staking block holds a stop for: a bonded persona among them is stopped and serves no more. The owner hears a stop it asked for from the ledger's answer; this reads one the ledger holds that the owner did not hear saved | the stopped arm of `start_serving_if_staker` |

**The tick carries observations, not conclusions** (Rick, 2027-01-01): the
daemon tip; the scan's evidence (`pscan::end_date::StakeScan`: its frontier as a height and a block hash,
every unspent coin with its paying transaction and heights, the stakes it
confirmed, the releases it matched); the scan's retired records, which are
the owner's own retirements read back, not chain evidence (`C6`); the ledger's
verified height and its reorg window's hashes; the slots whose persona's onion the serving lane confirms,
one reading per slot, since a post leaves only once its persona can be
reached over Tor (`SINGLE_STAKE_ENTRY.md` SV-Q4); the slots whose serving
host the lane shows down and gone, and the serving ends and the stops the
ledger's staking block records; and the dispersal draw.
Every lifecycle judgment is made in the owner from these. `C4` is the
scan's coins that the plan's funding transaction paid its slot. A plan's
due, entry gap, maximum wait and an unsent post's age are judged from the
live plan and the tip (`bond_plan::plan_due`, `is_due`, `past_max_wait`,
`canonical_reference`), with the session's reorg depth the owner takes at
load. A claim round and a release round answer with the persona's bond
record as they read it, and the block the reading rests on
(`emission_source::BondReading`: bonded total, last served, settled epoch,
interval count, registered exit hash); the owner keeps the latest, in
memory only, and the first claim round after a load reads it again. A zero
reading is kept from the earliest block it was read at until a non-zero
reading replaces it; `C11` judges it final once the ledger's window shows
that block with the session's reorg depth on top of it, and drops it when a
reorg replaced the block (`stake_lifecycle::zero`). A stopped persona with a
kept zero starts no release. Release has no readiness fact: claims first
gates the round, and the round runs `ensure_exit_ready` on the record it
read. A not-ready answer carries its cause (`ReleaseWait`), and no release
round starts until it lifts (`rules::release_wait_over`). For a cooldown,
that is the epoch it elapses in (`release_cooldown_elapsed`). For the last
passes, it is the block by which they are recorded (`last_passes_recorded`).
An unrecorded serving end lifts once the tick carries the persona's
serving end, which `C12` has the ledger owner record once the host is down
and gone. It is the only writer of that end, and a fresh reading does not
lift it. Any other cause no block lifts holds the release until a fresh
reading; that rule is proposed and not yet ruled. A test walks the crate and refuses a
lifecycle judgment computed outside `stake_lifecycle`
(`judgment_gate_tests.rs`). A scan that
halts on an exhaustiveness failure sends no tick (`pscan/task.rs:826-838`);
the owner answers asks from its last state.

A claim round also answers what it read of the persona's epochs: the
epochs its claim carries, the epochs it holds below the claim's own fee
with each one's reward, or none. The host keeps the operator's two claim
alarms from those answers, in memory only (`stake_engine/owner_claims.rs`).
A round that failed at a fault counts toward the claims row. An epoch still
held when the claim window drops it is recorded on the expired-rewards row
at the reward it was held at: by the persona's next round that read the
chain, or by the tick once the persona gets no more claim rounds. Both rows
read checked only from a round that read the chain while no persona's round
is faulting. These are the operator's readings of the rounds; no event of
`step` is judged from them.

**Rounds:**

| Id | Event | Today |
| --- | --- | --- |
| `G1` | gathered: the shards are held, with the funding's terms | `StakeGathered(Held)` |
| `G2` | gathered: a shard has no holder | `StakeGathered(Unheld)` |
| `F1` | funding built | `FundingBuilt` |
| `F2` | funding short: the balance cannot fund it | `FundingBuilt` with `InsufficientFunds` |
| `F3` | funding settled: sent, in flight, not sent, or not followed | `FundingSettled` |
| `F4` | funding re-anchored before its submit | `rebind_funding_tx` |
| `F5` | funding failed for a reason that lifts: the node, the wallet's sync or storage, or a balance not yet spendable; a closed set, never a string | `FundingBuilt` with another error (`wait_on_error`) |
| `K1` | a round proved | `Proved` |
| `K2` | a round failed | `Proved(Err)` |

**The node's answer to a submit** (`pscan/offer.rs:98-117`): `N1` admitted
(broadcast, or already in the chain), `N2` unjudged (queued, retryable,
ambiguous), `N3` refused with a terminal cause, `N4` refused as another
persona's, `N5` not sent (the transport refused before the wire, or a
post's onion was not confirmed at its send).

**Persistence:** `S1` saved (n), `S2` save failed (n).

**Other owners' answers** (`SLO-6`): `D1` the ledger owner saved (a bond
record, a stop, a retirement), `D2` the ledger owner refused or failed,
`D3` the funding fates, `D4` the reference block, `D5` the persona scan's
answer to a retirement the owner ordered (its record sealed, or nothing
recorded). `E1` the serving lane is down (the predecessor stopped
serving). A serving end `C12` asks for has no answer: the next tick reads
the ledger's record of it. `D2` for a stop says the write was not confirmed;
when the ledger holds the stop all the same, the next tick carries it
(`C13`).

`K1`'s result is a closed set: signed, wait, unbondable. The entry gap
after a predecessor's stop comes in `E1`, drawn when the lane is down, not
from a round. The lane is down at open too, before the persona serving at
open has begun its host, so `step` gives `E1`'s gap to no plan while a
persona serves by the owner's state (`SINGLE_STAKE_ENTRY.md` SV-Q7; Rick,
2027-01-01). `F3`'s
result is a closed set: sent, in flight, not sent, not followed. The arms
in §6 match those variants. Neither id is one event with a prose tag.

The staking service's exchanges are not events of this `step` (§5.7).

### 5.5 Questions (no transition)

Each is answered from the state at once, as an owned value: the stake's
progress and quote (`stake_quote`), `staking_info`, `get_staked_balance`,
`get_staked_outputs`, the balance's staked leg, the outputs the curve tree
expects (`ownership.rs:407`), the open's reconcile facts
(`lifecycle/assemble.rs:836`), the exit evidence `unstake` resolves
from (`unstake_facade.rs:992`), and which persona serves
(`Lifecycle::serving`). None changes the state; none is handed back.

Which persona serves has this one copy (Rick, 2027-01-01). The stake engine
keeps none: it hosts the owner and reads the answer in its own turn
(`ActivePersona`), and after each turn of the owner it publishes the answer
to the serving host's owner, which brings a persona's onion up or takes it
down. While a save that began a persona's serving is in flight, the answer
is who served before it. With no owner hosted the engine answers that it
does not know (`ServingNow::NotKnown`), which is not the answer "none": no
host starts on it, and a live host is not taken down on it. That is as
built; whether an owner whose load keeps failing should fail the open
instead is proposed and not yet ruled.

### 5.6 What each event reaches

`admit` (§6.0) delivers each row to that one place. `T1` is not itself a
delivery: it expands into the `C*` rows, in the order §5.4 lists, and then
one due delivery per plan that `C5` did not end.

| Event | Reaches |
| --- | --- |
| `U1`–`U3`, `G1`, `G2`, `F1`, `F2`, `F5` | `O` |
| `F3` | the persona at `P1`. No such persona: dropped (`SLO-C4`) |
| `F4` | its persona, at any stage. One no longer at `P1` when the delivery runs, or parked, does not follow: its submit is told so at once (`RebindSaved` not saved) and sends nothing under the new id, rather than waiting for a save no one makes |
| `U4`, `E1`, `C4`, `C5`, `C6`, `C7`, `C9`, `C11`, `D3` | the named persona's `P`. `U4` for a persona that does not exist yet reaches `O` |
| `U5` | no machine. The exit-key sweep (§6.0) |
| `C12` | the named persona's `P`, at `P10` only. Its cell at any other stage is a defect |
| `C13` | the named persona's `P`, at `P8` only and not parked. Its cell at any other stage is a defect |
| `C8` | the persona's claim `R`, when §6.6 lets it start or the record is already live |
| `C10` | the persona's drain `R` when the persona is `P12` or `P13`; `P` when the persona is `P10` and the release has confirmed (`P11`) |
| `C1` | the post's `P` |
| `C2`, `C3` | the record's `R`, or the post's `P`, whichever holds it |
| `K1`, `K2`, `D4` | the machine whose round it names. A round no machine holds is dropped (`SLO-C4`) |
| `N1`–`N5` | the record or post it answers. An answer for something no longer offered is dropped |
| `S1`, `S2` | the file-save slot |
| `D1`, `D2` | the ledger park they answer |
| `D5` | the persona parked for the scan's record of its retirement. One not parked for it drops the answer |
| `U6` | `W` |
| `L1` | the reconstruction in §6.0, then one tick |
| `due`, `aged`, `select`, `fates` | the plan, the post, or the `P1` persona §6.2 names. `admit` mints these from `T1` |
| `poke` | the open stake, when it is `O1` |
| `L2`, `L3` | every machine that holds a round |

### 5.7 What leaves this owner when the service is built

Not deliveries of `step`. [`STAKING_SERVICE.md`](STAKING_SERVICE.md) is
the contract (`STS-Q8`, `STS-Q9`, `STS-Q10`, `STS-Q12`, `STS-Q14`,
`STS-Q15`, `STS-Q16`). When that service is built, `P1` through `P13` and
the claim and release records move to it. This owner keeps the slot mark,
the record of the funding it sent, each handoff record (slot and service
fingerprint), and the signed stop or cancel. The exit-key sweep stays the
send path's (§6.0).

Cited here so this document does not grow a second transition table:

- The handoff comes before the funding, and a cancel before the funding is
  a signed message (`STS-Q9`, `STS-Q16`).
- Which slots the service holds is asked before a handoff. A handoff whose
  record names another service's fingerprint is refused from the wallet's
  own record (`STS-Q10`). After a restore, the service's list fills handoff
  records the file lost (`STAKING_SERVICE.md` §4.9).
- A stop the service accepts saves nothing here. A stop it refuses stays
  open (`STS-Q8`, `STS-Q16`).
- A posted exit-outputs hash that disagrees with the wallet's own
  derivation is the alarm (`STS-F26`).

The cells still open are `SLO-C12`. They are not arms of this match.

## 6. Admission

The per-state cells, §6.1 through §6.6, are
[`STAKE_LIFECYCLE_TABLES.md`](STAKE_LIFECYCLE_TABLES.md).
A citation of those numbers is a heading there.


### 6.0 Admission, the two parks, and spawn

`step` sees one delivery. `admit` turns one world event into an ordered
list of deliveries, and `step` runs that list against the state each
delivery returned.

`T1` expands in §5.4's order, `C1` through `C13`. After `C5` and before
`C8`, a plan or a post that `C5` did not end receives at most one of
`due`, `aged` or `select` (§6.2). A persona at `P1` also receives
`fates`, which asks the funding fates. Each evidence item is delivered
only to the machine §5.6 names, and only when the §6.6 rule that gates it
allows the delivery. The machine does not test that rule again.

`U5` produces no delivery. The handler asks the pending-tx owner to sweep
that slot's exit keys on the ordinary send path
(`PendingTxEngine::build_sweep` of `KeySet::ExitSlot`, the one function
#2126 uses for `collect_unstaked` and for the cadence's sweep). This owner
does not save, does not reserve a persona output, and does not start a
record. The send journal is the sweep's only record. A second collect
while that journal holds the sweep is the send path's answer.

#### The file-save slot

One file save is in flight. The slot holds the sequence `n`, the commit
and the undo. `S1(n)` runs the commit. `S2(n)` runs the undo and emits no
act (`SLO-4`). A cell that says "on `S1`" is naming this commit, and
`S2` beside it is the undo. A delivery that would start a second save while the slot
is full is held by `admit` until the slot is empty. So is a delivery to a
machine the save's undo would put back (the open stake, the persona, the
record): run at once, its change would be overwritten by the undo, and
what it started would be left running. The next tick sees the committed
state or the undone state. A close (`L2`, `L3`) drops the work queued
behind the slot and runs its own deliveries first; an ask still queued is
dropped unanswered, as one that arrives after the close is.

| What is being saved | Commit | Undo | While the slot is full |
| --- | --- | --- | --- |
| the plan, over the unfunded stake | Submit the funding. Open stake `O0`. Persona `P1`. | The stake is unfunded again. Discard the built funding. `O1{approved}`. The ledger's bond record stays (`SLO-C10`). | `U1` refuses `BondInFlight`. `U2`, `U3`, `U4` refuse `Stage`. |
| the signed post, over the plan | `P5`. The send waits for a later tick to select it. | The plan is back, its reservation unchanged. `P2`. | `U4` refuses `BondConfirming`. |
| a proved record's seal | Submit it. The record is `R3`. | Undo the seal and release the reservation. `R0`. | The record counts as live for §6.6. |
| a re-offer mark | Submit it. The record is `R3`. | No send this tick. The record stays `R3`. | The record counts as live. |

`L2` or `L3` while a funding was built and not yet submitted discards
that funding. Whichever save completed is what the next `L1` finds. A
plan whose send was never saved ends `Unfunded` by its fate
(`FundingFate::of`, `judge_missing`).

A write that applied with its durability unconfirmed may still be lost,
and the file then holds the state before it. A save needs a confirmed
write exactly when losing it would let something act that should not: a
send whose record a lost write would drop, or a user's withdrawal a lost
write would revert. Each case is read from the record's loss statement in
rule 148 (`engine-state/pending_post_block`, and
`engine-state/staking_block` for the stop), not kept as a list here
(`Subject::needs_confirmed`). An unconfirmed write is `S2` for a save that
needs a confirmed one, and `S1` for any other. After that `S2` the undone
state is written back in the slot, so the file holds what the owner does.
The write-back changes nothing and decides nothing for the user, so it
needs no confirmed write, and its outcome, whatever it is, ends there.

| Save | Lost, the file holds | Unconfirmed write |
| --- | --- | --- |
| the plan, whose commit submits the funding | no plan, after the funding was sent: the wallet no longer holds what it sent (`plans`) | `S2` |
| the funding's re-anchored transaction (`F4`), whose commit lets the submit send | the old funding, after the new one was sent (`plans`) | `S2` |
| the post's select, whose commit submits the post | the post unsent, after it was sent (`posts`) | `S2` |
| a proved record's seal, or a re-offer mark, whose commit submits it | no record of the send, so a second of that kind can be built and sent (`claims`, `drains`, `releases`) | `S2` |
| the user's withdrawal of a waiting stake | the plan, which posts at its due by itself, against the user (`plans`) | `S2` |
| the user's stake | no stake, and nothing was funded (`unfunded`) | `S1` |
| the user's agreement to an amount | the earlier terms, which need the user's agreement again (`unfunded`) | `S1` |
| the user's cancel of an unfunded stake | the stake, which needs the user's agreement again, so it funds nothing by itself (`unfunded`): harmless | `S1` |
| the user's acknowledgment of endings | the endings, which show again (`outcomes`) | `S1` |
| an ending the tick judged from the chain: waited out, unbondable, spent elsewhere, unfunded, slashed, drained | the plan or the persona as it was, which the chain judges the same way again (`plans`, `ended_plans`, `slashed_exits`) | `S1` |
| a record's answer or end: refused, not sent, settled, or past its end date | the record as it was, never offered again after a load; its end date removes it (`claims`, `drains`, `releases`) | `S1` |
| the funding found, or the signed post over the plan | the plan, which the scan finds funded again, or which is proved again at its due (`plans`) | `S1` |
| the write-back | the state before the undone save, which the owner already holds | `S1`, and it ends there |
| the stop (the ledger owner's save of `stopped_slots`, not this slot's) | no stop: the persona serves again at the next open, against the user's unstake (`staking_block`) | The ledger owner answers it done only on a confirmed write. An unconfirmed one answers the failure (`D2`), and the ledger holds the stop all the same: the serving host goes down on it, the next tick carries it and the owner's persona is stopped (`C13`), and each later save of the ledger writes it again |

#### The hold

A volume that never confirms a write would otherwise build the same
funding or proof again at every tick, to undo it at every write. So after
`S2` on an unconfirmed write the owner holds (Rick, 2026-12-28):

- It raises one alarm (`HoldRaised`): staking cannot go on until the
  wallet's storage confirms writes, and a due bond post may be missed.
  Another unconfirmed write of a save that needs a confirmed one, while it
  holds, raises nothing more.
- Nothing starts a funding or a proof (`StartFunding`, `StartRound`,
  `ResendFunding`; `Effect::starts_work`), and no tick starts a save that
  needs a confirmed write. A step held back runs not at all, so its machine
  stays where it was. A step that answers a user's ask always runs: its
  own write is tried, and the user is answered by its outcome.
- Each tick ends with a probe when no save is in flight: the write-back,
  the state as it is, which needs no confirmed write and no proof.
- Any confirmed write ends the hold, the probe's or another save's: the
  alarm clears (`HoldCleared`), the last tick the hold saw runs again, and
  an open stake that is gathering is poked. What the hold kept from
  starting is built then, and its save is written and, confirmed, sent.

The hold is the session's, not the file's: a load starts with none, and
its first unconfirmed write of a save that needs a confirmed one raises it
again. The tests are `a_hold_raises_its_alarm_once`,
`a_hold_builds_no_funding_and_no_proof` and
`the_first_confirmed_probe_clears_the_hold_and_builds_again`.

#### The ledger park

A ledger ask is not a file save. `D1` runs its commit. `D2` runs its undo.
`P9` and `P15` are the names of a parked persona, so a reader of the
earlier tables can find them. They are not a second copy of the stage.

| Ask | From | Commit (`D1`) | Undo (`D2`) | While parked |
| --- | --- | --- | --- | --- |
| record the bond | `O2` on `F1` | Start the plan's file save (the row above). | Discard the built funding. `O1{approved}`. | `U1` refuses `BondInFlight`. `U2`, `U3`, `U4` refuse `Stage`. |
| record the stop | `P8` on `U4` | End serving. The persona never serves again this session. Answer the stop. `P10`. Claim rounds run on (`SLO-C2`). | Answer the failure. `P8`. A stop the ledger holds all the same is read by the next tick (`C13`). | The persona shows `P9`. `U4` refuses `ExitInProgress`. A tick is admitted as `P8`. |
| retire the slot | `P14` on `D5` (the scan sealed its record), or on `C6` (a crash came after the scan's seal) | Wipe the slot's keys. Drop the ended plan or the slashed exit, as that file save's commit, and the persona leaves the state. | `P14`. Asked again on the next tick. | The persona shows `P15`. |

#### Retirement

Retirement has one decider, the owner (Rick, 2027-01-01). At `P14` the
owner judges the persona retirable (`admit::retirable`: not serving, no
coin of its own live, no ask in flight, and the scan's last verified block
final) and orders it.

Retirement waits for finality, for every kind (Rick, 2027-01-02). It wipes
the persona's keys, and the evidence that the persona holds nothing stands
on the scan's last verified block, which the tick carries as a height and
the block's hash. The owner retires a drained persona, and `C6` finishes an
interrupted retirement, only when the wallet's own chain holds that block
with the session's reorg depth on top of it: the judgment `C11` makes of a
zero reading (`zero::slash_depth`), against the ledger's verified height
and reorg window.

- A block the wallet's chain has not reached, or has not buried that deep,
  is a wait. Nothing is retired and nothing is raised.
- Another block at that height retires nothing, and the owner raises the
  beyond-finality alarm (`Effect::BeyondFinality`, naming the scan's
  block): the scan and the ledger disagree below the reorg depth, which no
  reorg the wallet follows explains. It is raised once, again for another
  block, and cleared (`Effect::BeyondFinalityCleared`) once the two agree
  or no persona waits to retire. The stake engine logs both.
- The scan trails the tip by the archival reorg depth, so a wallet that has
  caught up holds the scan's last block exactly that deep. Where that depth
  is at least the session's reorg depth the wait ends as soon as the ledger
  reaches the tip. A session whose reorg depth is raised above it retires
  no persona.

Each step is durable before the next:

1. The owner parks the persona and orders the persona scan to record the
   retirement (`Effect::RecordRetirement`). Nothing is written.
2. The scan prunes the persona's rows (its bond-post matches, its funding
   rows and its pending release) and seals its `RetiredPersonaRecord`, in
   one write, between sweeps (`pscan::retire_order`). It refuses an order
   its own rows contradict, a persona still holding a coin of its own. Its
   answer is `D5`; a refusal, a failed seal or a stopped scan un-parks the
   persona, and the next tick judges it again.
3. On `D5`, the owner asks the ledger to retire the slot
   (`LedgerAsk::Retire`), a confirmed save (`stake_persist::retire_bonded_slot_in`):
   the cursor burns past it, and it leaves the bonded slots, the sightings
   and the stops.
4. On `D1`, the stake engine wipes the slot's keys (`wipe_retired`).
5. The file save drops the pending record, and the persona leaves the
   state.

The scan's retired records come back to the owner on the tick and at
`L1`. They are the owner's retirements read back, not chain evidence:
`C6` finishes one a crash interrupted, by asking the ledger (step 3) for a
persona the scan holds a record of.

| The crash comes | What is durable | The next open |
| --- | --- | --- |
| before the scan's seal (step 2) | Nothing changed. | The persona loads where the file and the ledger put it, reaches `P14` again, and the owner orders the retirement again. |
| after the scan's seal, before the ledger's save (step 3) | The scan's retired record and its prune, which took the persona's pending release. | The open's reconcile drops the slot from the ledger as it reads the retired record (SP-R0 arm #2), so the stake engine derives no keys for it. `L1` reads `retired` before the stops and the pending releases: an ended plan or a slashed exit still in the file loads at `P14`, and a bonded persona the ledger still lists loads at `P14` too, never at `P10`. The first tick's `C6` asks the ledger (step 3). |
| after the ledger's save, before the wipe (step 4) | The scan's record and the ledger's retirement. | The ledger lists no bonded slot for it, so no keys are derived. An ended plan or a slashed exit still in the file loads at `P14`, and `C6` asks the ledger again; its answer drops the record. |
| after the wipe, before the file save (step 5) | As the row above; the wipe held nothing durable. | As the row above. |
| after the file save | Every step. | Nothing of the persona loads. Its exit keys are still derived from the probe-id cache, so what its release paid them is still collected: by the wallet's own drain, and by `collect_unstaked`, which answers from the exit rows when the retirement left the wallet with no stake engine. |

#### Spawn

The handler's first event is `L1`. The task that spawns the owner asks
the ledger owner for its bonded slots and stops, and the persona scan for
its pending releases and its retired records, and puts those answers into
`L1` before any user message is queued. The handler does not ask (`OW-R4`).

The pending records in `L1` are the ones the wallet's open read
(`SLO-3`), or the last the owner wrote in this session. A pending file
that did not read, or that is not one the owner wrote, leaves the wallet
open with no records, and a load the facts refuse leaves it with no owner.
Either way the stake engine keeps the cause, and stake, the open stake's
quote, agreement and cancel, unstake, the acknowledgement and the staking
reads are refused with it (`-29559`, `unreadable` or `conflicting`) until
a load holds, never as a wallet that is not synced (Rick, 2027-01-02). The
balance is answered with its staking fields absent, and `collect_unstaked`
reads no record and is not refused. A file that did not read is read
again only by the next open. `step` then:

1. Decodes the pending file and the outcomes into the saved stages of
   §5.2. An in-flight stage resumes as the saved stage that row names.
   The file's drained lists are `P14`. The serving persona is read here,
   from this load's facts and snapshot (`serving.rs`): the one bonded
   persona whose bond the scan matched with no Release since, that the
   ledger does not hold stopped, and that the file does not hold ended or
   slashed. Two such personas: neither serves, and the load reports it
   for the serve-persona alarm. With none, it is
   the persona whose signed post the file holds (`P5`, `P7`), unless the
   ledger holds its stop or its release: that persona began serving at
   its due and serves until its post confirms or ends, and the chain
   names it only once the post is found. The owner holds that answer
   (§5.5), and the stake engine publishes it when it hosts the owner, so
   the persona's onion comes up and the post can leave (SV-Q4), and a
   stake due after it waits for it (SV-Q7).
2. Reconciles the ledger snapshot with `reconcile_phantom_bonded_slots`.
   A slot the sweep drops is not a persona (`SLO-C10`).
3. Applies the snapshots as one tick, through the same `admit` order as
   `T1`. A confirmed post moves `P7` to `P8`. A saved stop moves a bonded
   persona to `P10`. A pending release moves it to `P11`. A final zero
   moves a bonded or stopped persona to `P13`.

A user ask is admitted only after that pass. Restart has no transition
table of its own.

The spawn runs when the wallet's staking starts, before any sweep
(`pscan/owner_feed.rs`, `load_at_start`). It asks the node nothing: the
snapshot is the saved scan's evidence and the ledger's own reading, and its
tip is the count of blocks the wallet has verified itself, the later of
the ledger's and the saved scan's. So a wallet whose node cannot be reached
still answers its asks, and a plan is withdrawn with no dial (Rick,
2026-12-10). A post still leaves only once its persona's onion is up, and
every round reads the chain at its own reference, so nothing is sent on the
saved tip alone. Nor is a stopped persona's serving end recorded on it: that
end is the tip a synchronized node gave once the host was down (Rick,
2026-12-23), so the spawn's snapshot shows no host as down and the first
sweep records the end (`C12`). A wallet that has verified no block has no height to write
an ending at: it is not loaded at the start, its asks are refused as not
synced, and its first sweep loads it at that sweep's tip. An owner that
closed, or whose load failed, is loaded again at the next sweep.


## 7. The cells that are not the code's (`SLO-C*`)

Each is a cell whose decision is not the code's, or where the code is
surprising. All ruled by Rick on 2026-12-27.

- **SLO-C1. Withdrawal while the post is proved: the round ends. RULED.**
  This is the code's behaviour (`SLO-F1`). The 2026-12-26 text ("ship it,
  the proof is wasted") was an interim before the owner existed; ending the
  round frees the prover. The prover skips a proof not started, and a late
  answer is dropped (`SLO-C4`). PR B corrects the text in
  `stake_engine/proving.rs`; `OW-R5` package 3 is corrected here.
- **SLO-C2. A stop does not end the persona's claim rounds. RULED.** A stop
  ends serving; the claim rounds run on, since the stopped persona still
  owes them and claims go first. Today `end_persona` ends every round of
  the slot, so the claim is proved again next tick.
- **SLO-C3. A background claim against a user request on the same
  persona cannot arise, and user proofs go first at the prover. RULED.** No claim comes
  from a user request: claims and releases are the background legs'. Today
  both refuse to seal while any `stake`, `unstake` or `collect_unstaked` is
  between assembly and seal, on any persona (`cadence/claim.rs:546`,
  `ForegroundHold` at `claim_dispatch.rs:464` and
  `release_dispatch.rs:727`), so that a background seal never surfaces
  `InputRaced` to the user (`ENGINE_CADENCE_DRIVER.md` §3). Only the same
  persona's coins can collide, and that cell cannot arise (§6.6): a claim
  is owed only from `P8` on, where `U4` is the stop and spends no input
  (`SLO-C2`) or refuses `ExitInProgress`, and `U1` to `U3` and `U6` never
  reserve a persona output. `U5` is the exit-key sweep and is not delivered
  here, so it cannot reserve one either. In PR B a delivery that would
  reserve a persona input for that ask raises an internal-fault alarm, a
  refusal and not a panic, and implements no yield. A user's proof is
  queued ahead of background claim proofs not yet started, and a running
  proof is not interrupted. Without that order a 22-input claim proof
  (83.6 s on a Pi 4) delays another persona's user request. The foreground
  gauge and both `ForegroundHold` refusals go with the gate.
- **SLO-C4. A late result is dropped. RULED.** A round's result for a round
  no machine holds is dropped; a built funding is discarded; the prover
  skips requests whose asker is gone. As today.
- **SLO-C5. The user's collect and a background persona drain do not share
  a seal. RULED.** The 2026-12-27 decision was that `collect_unstaked`
  takes the place of a background drain that is not yet sealed, and a
  sealed one answers `PassInFlight`, because today the two meet at
  `PersonaLive` (`SLO-F3`). The seal they shared is persona outputs in
  `.wallet.pending`. STS-Q12, already ruled, puts the returned coins on
  the exit keys, and #2126 makes `collect_unstaked` and the background
  sweep one ordinary send whose only record is the send journal. This
  owner starts no round for that sweep, so the race has no seal to meet
  on. The gauge still goes. A released persona (`P11`) starts no persona
  drain. The persona drains that remain are the background drains of an
  ended plan and of a slash to zero, which #2126 still mints, until the
  service sends those coins to the exit keys.
- **SLO-C6. A first send refused as another persona's, or never sent,
  removes the record for all three kinds. RULED.** Today only the release
  does (`SLO-F4`). Nothing was admitted, so nothing can land; keeping a
  claim or a drain to its end date holds its persona's coins for up to 100
  blocks for nothing. §6.3's `N4` and `N5` are this ruling. The post is
  not one of the three kinds: `P7`'s `N4` holds the post to its end date,
  and `P7`'s `N5` may be selected again.
- **SLO-C7. The bond schedule waits only on its own record's save. RULED.**
  Privacy, mission priority 2. A failed save of another record does not
  delay the post, and there is no lock to wait on (`SLO-F7`). What still
  moves the schedule is the chain's (the tip moving while the post is
  proved) and the request's own (`planned_at`). A test pins that wallet
  activity on other records leaves the post's send block unchanged.
- **SLO-C8. Pause and resume are the close and the open, not user verbs.
  RULED.** A user pause would add a state for nothing the close does not
  do. New verbs are the input grammar round's.
- **SLO-C9. "Wipe" is a persona's retirement. RULED, with its test.** The
  only key wipe is the stake engine's `wipe_retired`, in the carry of the
  ledger's answer to the retirement the owner ordered at `P14` (`D1`), after
  the drain, so "wipe while a drain proves" cannot arise; the test shows it.
  A wallet wipe does not exist.
- **SLO-C10. A bond record the ledger saved survives a plan save that
  failed. RULED.** As today. The persona is held, not funded; the next stake
  uses a new persona. The open's phantom sweep drops the record
  (`reconcile_phantom_bonded_slots`, `stake_persist.rs:279`).
- **SLO-C11. A bonded persona slashed to zero while serving is stopped and
  its pair drained. RULED.** Today the zero total is read only for a stopped
  persona (`cadence/release.rs:722`), so one slashed while serving keeps
  serving and earns nothing. The tick checks every bonded persona, and a
  final zero moves `P8` to `P13` (stop serving, note the slashed exit, drain
  the pair), as `STAKING_SERVICE.md` `STS-Q15` has the service do.
- **SLO-C12. The service split. RULED: the split confirmed. Four cells
  stay OPEN for the staking service lane**, which poses them in
  `STAKING_SERVICE.md` and `INPUT_GRAMMAR.md` Part O. OPEN: the handoff's
  and the stop's wire messages and their refusals (`IG-Q130`, `IG-Q135`);
  a handoff or stop left half done; a slot the service holds that the
  wallet does not know, outside a restore; and, the wallet's own open
  cell, what a bond-watch sighting does to the wallet's records (the hash
  check itself is ruled, `STS-F26`). None of these is an event of `step`
  (§5.7, §6.4). Once the service is built, `P1` to `P13` and the claim and
  release records move to it, and the wallet keeps the slot mark, the
  funding record, the handoff records and the signed stop or cancel. The
  exit-key sweep stays the send path's. Until that build, the tables in
  this document are the wallet's.

## 8. Questions (`SLO-Q*`)

- **SLO-Q1. Which actor owns it. RULED: the stake engine** (`SLO-1`). The
  longest step is measured on a Pi 4 in PR B and stated in the rustdoc,
  against the receipt's 30 s.
- **SLO-Q2. The boundary. RULED 2026-12-27, replacing the first answer.**
  The state lives in the owner, not in a public type (§1, `SLO-2`,
  `SLO-3`): `shekyl-engine-state` keeps the persisted record as plain data;
  the state, its mutators and `step` are private to `shekyl-engine-core`'s
  `stake_lifecycle` module; the gate asks only who decodes or encodes the
  pending file; a `compile_fail` test.
- **SLO-Q3. One match per machine, plus admission. RULED, with a
  condition.** The collisions (`SLO-C3`, claims first, one persona one
  stage) are the cases between machines, so they cannot fall in the gaps:
  each rule lives in `admit` as its own exhaustive `match` over the states
  it reads, listed as a row (§6.6). A machine matches only the events
  §5.6 delivers to it. The property test covers the invariants across
  machines. `SLO-C5` is the absence of a delivery, not a second match.
- **SLO-Q4. The stop and the bond record stay with the ledger owner.
  RULED.** Rule 48, one owner per fact. `L1` carries the ledger snapshot
  the spawn task asked for. Later changes arrive as `D1` and `D2`. The
  stake owner does not store a second copy as authority.
- **SLO-Q5. The file. RULED.** In-flight states are not saved and the
  generation counter goes, so `.wallet.pending` changes once:
  `PENDING_POST_VERSION` 27, its snapshot, no migration code. A slashed
  exit keeps its list; no new stage needs a field. 27 was the next number
  free on `dev` when PR B took it.
- **SLO-Q6. The package's number. RULED: 14**, in the wallet's order 1, 3,
  14, 2, 4, 5, 6 (`OW-R5`, corrected here).
- **SLO-Q7. When the owner starts. RULED: always.** The stake engine
  starts with every wallet; its empty state answers "no stakes" because it
  has none, not because it is not running. Whether to run the persona scan
  is the owner's own decision, from its own state and the ledger's bonded
  slots. `start_pscan_if_staker` (`stake_facade.rs:173`), the start
  condition outside the owner, goes. Cost: one idle actor, and loading
  `.wallet.pending` when it exists.

## 9. Tests (PR B)

- A table test walks every delivery of §6, one at a time, against the
  decided outcome. `T1` is not a row the machine matches. The file-save
  slot's commit and undo are rows of §6.0.
- A property test runs random event sequences and holds the invariants: no
  input reserved twice; no submit or offer without its record saved first;
  every ask answered exactly once; no persona in two stages; one file save
  in flight; a stopped, ended or retired persona has nothing in flight but
  its claims and, for `P12` and `P13`, its drain.
- The races are cells with tests: withdrawal while proving (`P3`, `U4`;
  `SLO-C1`), cancel while a funding builds (`O2`, `U3`), stop with rounds
  in flight (`P8`, `U4`; `SLO-C2`), the claim against a user ask
  (`SLO-C3`), `F3` sent leaving a persona that `C4` already moved to `P2`
  where it is, a late proof after its round ended (`SLO-C4`), and the
  retirement against a drain (`SLO-C9`, unreachable).
- `SLO-C5`: `U5` delivers nothing to a persona or a record, and `C10` on
  `P11` starts no drain. Red edit: deliver `U5` as a persona-drain start.
  `admit` has no such delivery.
- `SLO-C6`: `N4` and `N5` remove a claim, a drain and a release alike.
  Red edit: leave the claim in `R3` on `N4`. The post's `N4` still holds
  it to its end date.
- Admission order: in one tick, `C5` is delivered before `due`. A second
  file save is not started while the slot is full. `L1`'s snapshot pass
  uses the same `admit` order as a tick.
- Each rule of §6.6 has its own test. The prover's order: a user's proof
  asked while a background claim proof waits is made first; one asked
  while it runs waits for it.
- The same-persona cell (`SLO-C3`): on a persona with a claim owed, in each
  of `P8` to `P13`, each user verb that `admit` delivers is refused before
  any input is reserved, or (the stop at `P8`) reserves none. Red edit:
  let that ask reserve an input. The test fails, and the arm raises the
  internal-fault alarm.
- Claims first on the release's own epoch (§4): at the tip
  `last_block(A + c − 1)`, `A` the persona's last served epoch, a claim
  evaluation from earlier in that epoch does not start the release; one
  read in the epoch the release connects in does. Red edit: compare the
  evidence with the tip's epoch, or compute the connecting epoch from the
  tip (`ChainCount::tip`) instead of the next block. The release starts
  with `A`'s claim owed, or the leg evaluates a block late.
- The boundary: the `compile_fail` test, and the gate's own red edit (a
  second decoder of the pending file).
- The schedule: wallet events on other records leave the post's send block
  unchanged (`SLO-C7`).
- Each test has a red edit. The owner's longest step on a Pi 4 is stated in
  its rustdoc (`OW-R2`).

## 10. Also changing

- [`OWNERSHIP_ROUND.md`](OWNERSHIP_ROUND.md) §3.2's row for the pending-post
  gate names this document; package 6's sentence on the gate is removed
  (this PR).
- `OW-R5` gains package 14, this owner, in the wallet's order 1, 3, 14,
  2, 4, 5, 6, and package 3's sentence on the withdrawal follows `SLO-C1`
  (this PR). `stake_engine/proving.rs`'s text follows both (PR B).
- [`STAKING_SERVICE.md`](STAKING_SERVICE.md) is not changed here. §5.7
  cites it. §6.4 is the statement that those constraints are not rows of
  this match. #2126 and #2097 are in flight and change the drain this
  owner does not model: the exit-key sweep is the send path's.

## 11. Not read

The persona scan's schedule (`pscan/schedule`), so whether the sweep's own
cadence depends on wallet activity is not settled here; the GUI wallet,
which reaches none of this beyond the words of a refusal.
