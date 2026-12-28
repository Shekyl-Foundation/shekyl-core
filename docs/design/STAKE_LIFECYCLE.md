# The stake lifecycle owner: Round 0 (`SLO-`)

**Status:** RULED 2026-12-27. Round 0 posed 2026-12-27 by the wallet lane;
Rick ruled every cell of §7 and every question of §8 the same day, and
replaced `SLO-Q2`'s answer (§1). The staking service lane reviewed §5.7 and
the service rows of §6, and poses the three service cells of `SLO-C12`
itself. PR B builds from this document.

**Read at:** dev `fc0170b122`. Every `path:N` is at that commit, relative to
`rust/shekyl-engine-core/src/engine/` unless it names another root.

**Identifiers:** `SLO-F*` findings, `SLO-1` to `SLO-6` the owner's shape,
`SLO-C*` the cells that are not the code's, `SLO-Q*` the questions, each
with Rick's ruling.
Registered in [`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md) §2.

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
  (`shekyl-engine-state/src/pending_post_block/plan.rs:411`) has five arms;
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
funding is built in a task of its own. The longest step is `step` itself
plus a seal of the block: PR B measures it on a Pi 4 and states it in the
rustdoc (`OW-R2`), against the receipt's 30 s and the inbox's 64.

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
- One gate (`scripts/ci/`): only the owner decodes or encodes the pending
  file. Any other caller of the decode or the encode, in any crate, fails
  it.
- A `compile_fail` test shows a module outside `stake_lifecycle` cannot
  name the private state.
- Deleted: `PendingPostGate`, `PendingPostStore`,
  `NoClaimOwed`, `NoExitOwed`, `Covered`, `ReadSeal`, `LoadedSeal`,
  `SealAdmission`, `SealBasis`, `generation`, `raise_generation`,
  `snapshot_generation`, `ForegroundSession`.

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
sequence of the save. A save that finds no live entry removes the file
(`PendingPostBlock::has_live_entry`). Nothing else reads or writes
`.wallet.pending` or `.wallet.outcomes`; the owner loads both once, at
spawn, and saves once there before it offers anything (§6.3, at `L1`).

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
- **One live record per kind per persona** (today `SealAdmission::PersonaLive`).
- **Disjoint reservations.** No output is reserved by two records (today
  `SealAdmission::InputRaced`). A record's reservation is taken in the step
  that starts its round, so a second round cannot select the same output,
  and released in the step that ends it.
- **One serving persona** (today `StakeEngine::active`).

`step` dispatches on the event once: the routing table (§5.6) names the
machine or machines it reaches, and each machine's `match` on (its state,
the event) has no wildcard arm. The rules between machines (these four, and
the prover's order and the user's drain of `SLO-C3` and `SLO-C5`) live in
the routing layer, each its own exhaustive `match` over the machine states
it reads, and each is a row of §6.6. Adding a state or an event does not
compile until each machine and each rule it reaches decides it (`SLO-Q3`).

## 5. States and events

### 5.1 The open stake (`O`)

| State | What it is | Saved? |
| --- | --- | --- |
| `O0` | No open stake. | — |
| `O1 Gathering{approved}` | The unfunded stake is saved; its gather round runs. `approved` is the owner's agreement this session (`SL-D19`; not saved). | stake saved |
| `O2 Building{approved}` | The gather found its shards held; the funding round builds and proves the funding. | stake saved |
| `O3 Recording` | The funding is built; the plan replacing the unfunded stake is being saved (today `record_funding`). | saving |
| `O4 Sending` | The plan is saved; the funding is submitted (records before acts). | plan saved |

`O4` hands the persona to `P1` on the funding's settled answer, and the
open stake returns to `O0`.

### 5.2 A persona's stake (`P`)

| State | What it is | Saved? | Today |
| --- | --- | --- | --- |
| `P1 Unresolved` | The plan is saved; the scan has not found its funding's output. | yes | `Plan`, empty `funding_gindexes` |
| `P2 Planned` | The plan reserves its funding and waits for its due. Its wait reason, entry gap and admission wait are data, not states. | yes | `Plan` |
| `P3 Proving` | The post's round runs (prove at due). | no (resumes as `P2`) | in `bond_due.rs` |
| `P4 Signing` | The signed post replaces the plan; the save runs. | saving | inside `mutate` |
| `P5 Unsent` | The post is signed and saved; no submit attempted. | yes | `Unsent` |
| `P6 Resigning` | An unsent post's reference aged; the new post's round runs. | no (resumes as `P5`) | in `bond_due.rs` |
| `P7 Sent` | A submit was attempted; the bytes never change (BD-Q3 Rule 1). | yes | `Sent` |
| `P8 Bonded` | The scan confirmed the post; the persona may serve. | ledger | ledger `bonded_slots` |
| `P9 Stopping` | The owner asked to stop; the ledger owner is saving the stop. | ledger saving | inside `stop_persona` |
| `P10 Stopped` | The stop is saved; claims are owed, then the release. | ledger | ledger stop |
| `P11 Exited` | The release confirmed; the drain is owed while the persona holds coins. | pscan | pscan `pending_releases` |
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
| `R2 Sealing` | The proved record is being saved (today `seal_*` under `seal_reporting`). | saving |
| `R3 Offered` | Saved and submitted; no answer yet, or a retryable one. | yes (`Dispatched`) |
| `R4 Admitted` | The node took it; no resend. | yes |
| `R5 Refused` | The node refused it with a terminal cause, recorded; held to its end date. | yes (`terminal`) |
| `R6 Marking` | A re-offer is being saved (`mark_offered`) before it is sent. | saving |

The claim, the drain and the release share this machine. The kinds differ
only where §6.3 says.

### 5.4 Events

**User** (each is an ask; the owner answers it exactly once):

| Id | Event | Today |
| --- | --- | --- |
| `U1` | `stake` (a market or complete-tree request) | `RequestStake` |
| `U2` | `stake confirm` (the amount, the opening the user saw) | `ConfirmStake` |
| `U3` | `stake cancel` | `CancelStake` |
| `U4` | `unstake`: the owner resolves it from the persona's state, a withdrawal of a plan not yet signed or a stop of a bonded persona, as the facade does today (`unstake_facade.rs:416-505`) | `WithdrawPlan`, `StopPersona` |
| `U5` | `collect_unstaked` (the user's drain) | `submit_drain` from `unstake_facade.rs:929` |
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
| `C3` | records whose end date the scan has passed | `release_ended` |
| `C4` | a plan's funding output found | `resolve_funding` |
| `C5` | a waiting row's funding spent elsewhere | `end_spent_elsewhere` |
| `C6` | personas the scan retired | `drop_retired_plans`, `drop_retired_slashed_exits` |
| `C7` | personas whose drain is done (no coins left) | `drained_plans`, `drained_slashed_exits` |
| `C8` | settled epochs a bonded persona has not claimed | the claim leg |
| `C9` | a stopped persona still bonded and not exited | `release_candidates` |
| `C10` | an exited or slashed persona holding coins | `drain_owed` |
| `C11` | the bonded total of a stopped persona read zero, final | `note_if_final` |

The tick also carries the time conditions each plan's cell reads: its due,
its entry gap and its maximum wait (`bond_plan.rs:107-140`). A scan that
halts on an exhaustiveness failure sends no tick (`pscan/task.rs:826-838`);
the owner answers asks from its last state.

**Rounds:**

| Id | Event | Today |
| --- | --- | --- |
| `G1` | gathered: the shards are held, with the funding's terms | `StakeGathered(Held)` |
| `G2` | gathered: a shard has no holder | `StakeGathered(Unheld)` |
| `F1` | funding built | `FundingBuilt` |
| `F2` | funding short: the balance cannot fund it | `FundingBuilt` with `InsufficientFunds` |
| `F3` | funding settled: sent, in flight, not sent, or not followed | `FundingSettled` |
| `F4` | funding re-anchored before its submit | `rebind_funding_tx` |
| `K1` | a round proved | `Proved` |
| `K2` | a round failed | `Proved(Err)` |

**The node's answer to a submit** (`pscan/offer.rs:98-117`): `N1` admitted
(broadcast, or already in the chain), `N2` unjudged (queued, retryable,
ambiguous), `N3` refused with a terminal cause, `N4` refused as another
persona's, `N5` not sent (the transport refused before the wire).

**Persistence:** `S1` saved (n), `S2` save failed (n).

**Other owners' answers** (`SLO-6`): `D1` the ledger owner saved (a bond
record, a stop, a serving end, a retirement), `D2` the ledger owner
refused or failed, `D3` the funding fates, `D4` the reference block. `E1`
the serving lane is down (the predecessor stopped serving).

**The staking service** (not built; `SLO-F12`): `V1` handoff accepted,
`V2` handoff refused, `V3` stop accepted, `V4` stop refused, `V5` the
service did not answer, `V6` the service's slot list, `V7` the bond watch
sighted a persona's post.

### 5.5 Questions (no transition)

Each is answered from the state at once, as an owned value: the stake's
progress and quote (`stake_quote`), `staking_info`, `get_staked_balance`,
`get_staked_outputs`, the balance's staked leg, the outputs the curve tree
expects (`ownership.rs:407`), the open's reconcile facts
(`lifecycle/assemble.rs:836`), and the exit evidence `unstake` resolves
from (`unstake_facade.rs:992`). None changes the state; none is handed back.

### 5.6 Routing

| Event | Reaches |
| --- | --- |
| `U1`–`U3`, `G1`, `G2`, `F1`–`F4` | `O` |
| `U4`, `E1`, `C4`, `C5`, `C6`, `C7`, `C9`, `C11`, `D1`, `D2`, `D3` | the named persona's `P`; `U4` for the open stake's persona reaches `O` |
| `U5` | the persona's `P`, which starts its drain `R` |
| `C8` | the persona's claim `R` |
| `C10` | the persona's drain `R` |
| `C1` | the post's `P` |
| `C2`, `C3` | the record's `R`, or the post's `P` |
| `K1`, `K2`, `D4` | the machine whose round it names; a round no machine holds is dropped (`SLO-C4`) |
| `N1`–`N5` | the record or post it answers; an answer for a record no longer offered is dropped |
| `S1`, `S2` | every machine in a saving state at that sequence |
| `U6` | `W` (the outcomes) |
| `L1`–`L3`, `T1` | every machine, `T1` in the evidence's order |
| `V1`–`V7` | the stake request (`O1`), or the stop or handoff it answers (§6.4) |

### 5.7 The staking service's events

The ruled design ([`STAKING_SERVICE.md`](STAKING_SERVICE.md) `STS-Q8`,
`STS-Q9`, `STS-Q10`, `STS-Q15`, `STS-Q16`) gives the wallet four exchanges
with the custody half: which slots it holds, the handoff (with a
challenge), the stop or cancel (with a challenge) and the status read. The
service owns the plan from the request on (`STS-Q9`); the output scan, the
post, the claims, the release, the no-bond transfer and the fully slashed
persona's stop are its own acts. The wallet stores no staking state and
reads it under the status grant (`STS-Q8`). So when the service is built,
`P1` to `P13` and the claim and release records move to it, and the wallet
keeps only: the slot mark; the record of the funding it sent; each handoff
record, slot and service fingerprint (`STS-Q10`); the signed stop or cancel
it sends (`STS-Q16`); and the drain of the exit keys. The handoff comes
before the funding: the service holds the plan from the request on, and a
`cancel` before the funding is a signed message to it (`STS-Q9`,
`STS-Q16`; `STAKING_SERVICE.md` §3). §6.4 decides only the cells the ruled
items fix; the rest are `SLO-C12`.

## 6. The tables

Each cell is the next state, the effects, and the answer. "Refuse X" answers
the ask with refusal X and changes nothing. "Drop" ignores the event and
logs it once. "Cannot arise" names the invariant that keeps the event away;
`step` treats it as a defect: it changes nothing, raises an alarm, and the
table test asserts it is unreachable.

`step` draws nothing. Every random draw a cell needs (a plan's delay
`draw`, an admission draw, an entry gap, a send's dispersal delay) arrives
in the event that needs it, drawn by the actor from the OS (`T1`, `E1`,
`F1`), so the table test replays a cell exactly.

### 6.1 The open stake (`O`)

The `U1` refusals read every persona's state: a persona in `P1` to `P7`
refuses `BondInFlight`; one in `P11` to `P13` with coins, or `P14`, refuses
`EndedStakeReturning` (today `in_flight_refusal`, `bond_orchestrator.rs:229-237`,
and `returning_funds`). The other `U1` refusals (`WrongSlot`,
`AmountCannotBond`, `NotSynced`, the fee and shard refusals) are the
request's own checks and do not depend on the state.

**`O0`, no open stake**

| Event | Decision |
| --- | --- |
| `U1` | Refuse as above, or save the unfunded stake; on `S1` start the gather round, answer, `O1{approved}`. `S2`: refuse `Persist`, `O0`. |
| `U2`, `U3` | Refuse `Stage` (no stake to confirm or cancel). |
| `L1` | The file holds an unfunded stake: start its gather round, `O1{approved: false}` (approval is not saved, `SL-D19`). Otherwise stay. |
| `L2`, `L3`, `T1` | Stay. |
| `G1`, `G2`, `F3`, `F4` | Drop: a late result of an ended opening (`SLO-C4`). |
| `F1`, `F2` | Discard the built funding (its inputs go back to the pending-tx owner) and drop. |
| `S1`, `S2` | Cannot arise: `O0` saves nothing. |

**`O1 Gathering{approved}`**

| Event | Decision |
| --- | --- |
| `U1` | Refuse `BondInFlight`. |
| `U2` | Another opening than the one shown: refuse `Superseded`. An amount below the need: refuse `AmountCannotBond`. Otherwise save the agreed amount; on `S1` set `approved`, poke the gather, answer. `S2`: refuse `Persist`. |
| `U3` | No synced height: refuse `NotSynced` (`SLO-F10`). Otherwise end the gather round, save the ending (`Cancelled`, its outcome written); on `S1` answer, `O0`. `S2`: refuse `Persist`, start the gather again, stay. |
| `U4` | Refuse `Stage`: a stake not funded is ended by `stake cancel`. |
| `L1` | Cannot arise (open is the owner's first event). |
| `L2`, `L3` | End the gather round; the stake stays saved; `O0` until the next open resumes it. |
| `T1` | Poke the gather (today `ScanSwept`). |
| `G1` | Not approved, or the need rose above the agreed amount: clear `approved`, show the new quote, gather again. Earlier stakes still returning funds: wait (`FundsReturning`). Otherwise start the funding round, `O2{approved}`. |
| `G2` | Save the ending (`Unheld`); on `S1` `O0`. |
| A `G*` or `F*` of another opening | Drop (`SLO-C4`); a built funding is discarded. |
| `S1`, `S2` | As the cells above that saved. |

**`O2 Building{approved}`**

| Event | Decision |
| --- | --- |
| `U1` | Refuse `BondInFlight`. |
| `U2` | As `O1`, and end the funding round: the funding was built for the old terms, and the gather prices it again (today `end_funding(.., Again)`). `O1{approved: true}` on `S1`. |
| `U3` | End the funding round (the built funding is discarded when it arrives), then as `O1`. This is the race "cancel while a funding builds". |
| `U4` | Refuse `Stage`. |
| `L2`, `L3` | End the funding round; `O0`. |
| `T1` | Stay. |
| `G1`, `G2` | Cannot arise for this opening: its gather waits for the funding's answer. |
| `F1` | Ask the ledger owner to record the bond (`record_bond`), take the plan's draws from the event, `O3`. |
| `F2` | Save the ending (`BalanceShort`); on `S1` `O0`. |
| `F3`, `F4` | Cannot arise before the funding is recorded. |

**`O3 Recording`** (the ledger owner records the bond, then the plan is saved)

| Event | Decision |
| --- | --- |
| `U1` | Refuse `BondInFlight`. |
| `U2`, `U3`, `U4` | Refuse `Stage`: the funding is being recorded. `U4` succeeds once the plan is saved. |
| `D1` | Save the plan in place of the unfunded stake (today `fund`). |
| `D2` | Discard the built funding; gather again, `O1{approved}`. The ledger refused, so no bond record exists. |
| `S1` | Submit the funding (records before acts); `O4`. The persona is `P1` from here. |
| `S2` | Undo the plan (the stake is unfunded again), discard the built funding, `O1{approved}`. The ledger's bond record stays, as today (`SLO-C10`). |
| `L2`, `L3` | Discard the built funding. Whichever save completed is what the next open finds; a plan whose send was never saved ends `Unfunded` by its fate (`FundingFate::of`, `judge_missing`). |
| `T1` | Stay. |

**`O4 Sending`** (the plan is saved, the funding submitted)

| Event | Decision |
| --- | --- |
| `U1` | Refuse `BondInFlight`. |
| `U2`, `U3` | Refuse `Stage`. |
| `U4` | End the funding round (a submit under way is the send journal's to settle), then `P1`'s `U4` cell. The withdrawal never lands between the record and the send. |
| `F4` | Save the plan's new funding transaction (`rebind_funding_tx`); the submit waits for `S1`. `S2`: the funding is not sent, `F3` not sent follows. |
| `F3` | Sent, or in flight: answer the gather, `O0`; the plan is `P1`. Not sent, or not followed: end the plan `Unfunded` (save, outcome written), `O0`. |
| `L2`, `L3` | End the funding round; `O0`. The plan resolves by its fate. |
| `T1` | Stay; the plan's own cells read the tick. |

### 6.2 A persona's stake (`P`)

Cells not listed for a state are these, for every `P` state: `G*`, `F1`,
`F2` cannot arise (`O`'s); `U6` is `W`'s; `L1` loads the saved stage (an
in-flight state resumes as the saved stage named in §5.2); `L2`, `L3` end
the persona's rounds and the state falls back to its saved stage; `S1`,
`S2` with no save pending cannot arise; `V*` are §6.4's.

**`P1 Unresolved`**

| Event | Decision |
| --- | --- |
| `U4` | Withdraw: end the plan `Withdrawn`, keeping its funding transaction as `awaiting_funding`; save; on `S1` answer, `P12`. |
| `U5` | Refuse `NoExitToCollect`. |
| `T1` | Ask the funding fates (`D3`). `C4`: reserve the output the funding paid (`resolve_funding`), save, `P2`. |
| `D3` | Pending: resend the saved funding once a session (`resend_funding`; its bytes are the journal's). Landed: stay; the scan finds it. Unfunded: end the plan `Unfunded`, save, `P12`. |
| `C5`, `C6`, `C7`, `C9`, `C11`, `E1` | Stay: none can name a persona with no reserved funding. |
| `K*`, `N*`, `D1`, `D2`, `D4` | Cannot arise: no round, no post, no ledger ask. |

**`P2 Planned`**

| Event | Decision |
| --- | --- |
| `U4` | Withdraw: end the plan `Withdrawn`, save, `P12` on `S1`. The funding is drained next. |
| `U5` | Refuse `NoExitToCollect`. |
| `T1` | In order: `C5` (funding spent, once scanned past `funded_through`): end `SpentElsewhere`, `P12`. A limited wait past the maximum: end `WaitedOut`, `P12`. Not due: stay. Due, and another persona serves: set the wait `PredecessorServing` and the entry gap `AwaitingDrop`, save, stay. Due, entry gap reached, and no other persona serves: begin serving this persona, ask the reference block (`D4`), start the post's round, `P3`. |
| `E1` | The entry gap is `AwaitingDrop`: set it to `Until(tip + gap)`, the gap drawn in the event; save; stay. Otherwise stay. |
| `D3` | Stay (the funding is found). |
| `C6`, `C7`, `C9`, `C11` | Cannot arise: the persona is not bonded, stopped, drained or retired. |
| `K*`, `N*`, `D1`, `D2` | Cannot arise. |

**`P3 Proving`** (the due round: the shard fill, the fee, the post's assembly and its proof)

| Event | Decision |
| --- | --- |
| `U4` | End the round, end the plan `Withdrawn`, save, `P12` on `S1`. The prover skips the proof if it has not started; a late answer is dropped (`SLO-C1`, `SLO-C4`). |
| `U5` | Refuse `NoExitToCollect`. |
| `K1` signed | The tip moved since the round started: drop the post, `P2`, signed again next tick (today `Raced`, `bond_due.rs:443-449`). Otherwise the post takes the plan's place and keeps its reservation; save; `P4`. |
| `K1` wait | Set the wait (and `AwaitingDrop` for `PredecessorServing`); a limited wait past the maximum ends `WaitedOut`; save; `P2` or `P12`. |
| `K1` gap | Set the entry gap `Until(tip + gap)`; save; `P2`. |
| `K1` unbondable | End `Unbondable`, save, `P12`. |
| `K2` | Set the wait `AssemblyFailed`, save, `P2`. |
| `D4` | Hand the reference to the round. |
| `T1` | `C5`: end the round, end `SpentElsewhere`, `P12`. Otherwise stay: the round's own tip decides. |
| `E1`, `D3` | Stay. |

**`P4 Signing`**

| Event | Decision |
| --- | --- |
| `S1` | `P5`. The post is sent when the dispatch selects it, not now (§6.2 `P5` `T1`). |
| `S2` | Undo: the plan is back, its reservation unchanged; `P2`. |
| `U4` | Refuse `BondConfirming`: the post is signed (BD §3.6, ending 3). |
| `T1` | Stay; the next tick reads the evidence again from `P5` or `P2`. |

**`P5 Unsent`**

| Event | Decision |
| --- | --- |
| `U4` | Refuse `BondConfirming`. |
| `U5` | Refuse `NoExitToCollect`. |
| `T1` | In order: `C5`: end `SpentElsewhere`, `P12`. `C3` (its end date passed unsent): end `NeverLanded` (expired), `P12`. Its reference aged: ask `D4`, start the re-sign round, `P6`. Selected for this tick's one send (the lowest reference, then the persona, `pscan/dispatch_select.rs:49-67`): mark it offered, save; on `S1` submit after the dispersal delay drawn in the tick, `P7`. `S2`: no send this tick, stay. |
| `K*`, `N*` | Cannot arise. |

**`P6 Resigning`**

| Event | Decision |
| --- | --- |
| `K1` signed | Replace the unsent post's bytes (`resign_post`), save, `P5` on `S1`. The tip moved since the round started: drop, `P5`. |
| `K1` wait, `K2` | Set the wait on the post, save, `P5`; a limited wait past the maximum ends `WaitedOut`, `P12`. |
| `U4` | Refuse `BondConfirming`. |
| `T1` | `C5`: end the round, end `SpentElsewhere`, `P12`. Otherwise stay. |

**`P7 Sent`**

| Event | Decision |
| --- | --- |
| `U4` | Refuse `BondConfirming`. |
| `U5` | Refuse `NoExitToCollect`. |
| `N1` | Note it admitted (session): no resend. |
| `N2`, `N5` | Unjudged: the dispatch may select it again (attempts + 1, save, then submit). |
| `N3` | Record the terminal cause, save; the post is held to its end date. |
| `N4` | Nothing recorded; held to its end date (`SLO-C6`). |
| `T1` | `C1`: remove the post, save; on `S1` `P8`, begin serving unless the persona is stopped. `C3`, by the end-date disposition (`end_date_disposition`): every input spent, hold (the scan has not matched the block yet); some spent, end `SpentElsewhere`; otherwise end `NeverLanded`, expired or rejected; save; `P12`. Selected again (unjudged): as `P5`. |

**`P8 Bonded`**

| Event | Decision |
| --- | --- |
| `U4` | Stop: ask the ledger owner to record the stop, `P9`. Rounds run on until `D1`. |
| `U5` | Refuse `NoExitToCollect`. |
| `T1` | `C8`: start the claim `R` (§6.3). `C11` on a persona not stopped: `SLO-C11`. Otherwise stay. |
| `E1` | Stay. |

**`P9 Stopping`**

| Event | Decision |
| --- | --- |
| `D1` | End serving; the persona never serves again this session; answer the stop; `P10`. Claim rounds run on (`SLO-C2`). |
| `D2` | Answer the stop with the failure; `P8`. |
| `U4` | Refuse `ExitInProgress`. |
| `U5` | Refuse `NoExitToCollect`. |
| `T1` | As `P8`. |

**`P10 Stopped`**

| Event | Decision |
| --- | --- |
| `U4` | Refuse `ExitInProgress`. |
| `U5` | A claim owed: refuse `ClaimsOwed`. Otherwise refuse `NoExitToCollect`. |
| `T1` | `C8`: the claim `R`. `C9` with no claim owed and no release record: start the release `R`. `C11`: note the slashed exit (`note_slashed_exit`), save, `P13`. `C10` (the release confirmed, coins held): `P11`. |

**`P11 Exited`**, **`P12 Ended`**, **`P13 Slashed`** (a drain is owed)

| Event | Decision |
| --- | --- |
| `U1` (through `O`) | Refuse `EndedStakeReturning`. |
| `U4` | Refuse `ExitInProgress`. |
| `U5` | A claim owed (`P11`, `P13` of a stopped persona): refuse `ClaimsOwed`. A drain record live and offered: refuse `PassInFlight`, worded so the user knows the drain is already on its way. Otherwise the user's drain: a background drain round of this persona ends, the user's starts (`SLO-C5`). |
| `T1` | `P12` only: `C4` resolves `awaiting_funding`; `D3` unfunded clears it. `C10` and no drain record: start the background drain `R`. `C7` (no coin of its own left, nothing awaited): `P14`. |

**`P14 Drained`**

| Event | Decision |
| --- | --- |
| `T1` | The persona is not active and holds no funding: ask the ledger owner to retire the slot, wipe the persona's keys, `P15`. |
| `U4` | Refuse `ExitInProgress`. |
| `U5` | Refuse `NoExitToCollect`. |

**`P15 Retiring`**

| Event | Decision |
| --- | --- |
| `D1` | Drop the persona's ended plan or slashed exit, save; the persona leaves the state. |
| `D2` | `P14`; asked again next tick. |
| `T1` | `C6`: as `D1` if `D1` has come; otherwise stay. |

### 6.3 A persona's records (`R`: claim, drain, release)

The rules between machines (§6.6) gate every start: one live record per
kind, disjoint reservations, claims first for a release and for a stopped
persona's drain. A background claim never meets a user request on the same
persona's inputs: that cell cannot arise (`SLO-C3`).

**`R0`**

| Event | Decision |
| --- | --- |
| `C8` (claim), `C9` (release), `C10` (drain), and `U5` (drain) | Ask the reference (`D4`), reserve the inputs, start the round, `R1`. |
| Anything else naming this record | Cannot arise. |

**`R1 Proving`**

| Event | Decision |
| --- | --- |
| `K1` | Seal the record (`Pending`), keeping its reservation; save; `R2`. |
| `K2` | Release the reservation; `R0`; started again on the next tick that owes it. |
| `U5` on a background drain | End the round, release, start the user's (`SLO-C5`). |
| `U4` (the stop) | The round runs on (`SLO-C2`). |
| `L2`, `L3` | End the round, release; `R0`. |
| `T1` | Stay. |

**`R2 Sealing`**

| Event | Decision |
| --- | --- |
| `S1` | Submit (the first offer); `R3`. |
| `S2` | Undo the seal, release the reservation; `R0`. |

**`R3 Offered`**

| Event | Decision |
| --- | --- |
| `N1` | `R4`. |
| `N2` | Stay; the next tick offers it again (`R6`). |
| `N3` | Record the terminal cause, save, `R5`. |
| `N4`, `N5` | The release: remove the record, release its inputs, save; `R0` (Rick, 2026-11-19). The claim and the drain: stay to the end date (`SLO-C6`). |
| `T1` | `C2`: remove the record (settled); save; `R0`. `C3`: by the disposition, remove with its outcome (expired, rejected, spent elsewhere, ended unconfirmed); save; `R0`. Unjudged and offered this session, and still able to land: mark it offered again, save, `R6`. Offered in an earlier session: never again; its end date settles it. |

**`R4 Admitted`**, **`R5 Refused`**

| Event | Decision |
| --- | --- |
| `T1` | `C2`: remove, save, `R0`. `C3`: remove with its outcome (`R5`: rejected), save, `R0`. Otherwise stay. |
| `N*` | Drop: the record is no longer offered. |

**`R6 Marking`**

| Event | Decision |
| --- | --- |
| `S1` | Submit; `R3`. |
| `S2` | No send this tick; `R3`. |

**At `L1`** every loaded `R3` or `R4` is held to its end date and never
offered again (today `pscan/offer.rs:22-26`): the session's answers are
gone, and the open's one save (§3, `SLO-5`) comes before any offer.

### 6.4 The staking service's rows

| State | Event | Decision | Rests on |
| --- | --- | --- | --- |
| `O1` | the stake request, before the funding | The handoff comes first: the service holds the plan from the request on, and a `cancel` before the funding is a signed message to it. | `STS-Q9`, `STS-Q16` (ruled); `STAKING_SERVICE.md` §3 |
| `O1` | before a handoff | Ask which slots the service holds (`V6`). | `STS-Q10` (ruled) |
| `O1` | a handoff of a slot whose live handoff record names another service's fingerprint, without the person's word that it is gone | Refuse the handoff. The refusal comes from the wallet's own handoff record, not from `V6`: a service answers only for itself. | `STS-Q10` (ruled); the flag, `stake handoff` and the refusal's words naming the fingerprint are `IG-Q135` (proposed) |
| after a restore of the wallet's files | `V6` | Take the service's answer for the lost handoff records. | `STS-Q10` (ruled); `STAKING_SERVICE.md` §4.9 |
| any | `V5` | Answer that the wallet cannot reach the service; a stopped service is the service manager's to show. | `STS-Q8` (ruled); the words, with the endpoint dialed, are `IG-Q135` (proposed) |
| a stop or cancel sent | `V3` | Answer the person; no saved state moves. The stop is read back under the status grant. The stop carries the slot's control key's signature over the service's challenge. | `STS-Q8`, `STS-Q16` (ruled) |
| a stop or cancel sent | `V4` | The stop stays open. | `STS-Q16` (ruled) |
| any | `V7` | Check the posted exit-outputs hash against the wallet's own derivation; a mismatch is the alarm. | `STS-F26` (ruled, `STAKING_SERVICE.md` §3) |
| any | `V7`, what the sighting does to the wallet's records (today the ledger adopts the persona and the stake engine holds it at the next open, `StakeError::RecoveredPendingReopen`) | Open: `SLO-C12`, the wallet's. | — |
| any | `V1`, `V2`, `V4`'s wire message; a handoff or stop left half done; a slot the service holds and the wallet does not know outside a restore | Open: `SLO-C12`, for the staking service lane. | `IG-Q130`, `IG-Q135` (proposed) |

### 6.5 The wallet's own facts (`W`)

| Event | Decision |
| --- | --- |
| `U6` | Clear the outcomes of that kind through that height (`spent_elsewhere` included), save; on `S1` answer the count. Idempotent; any state. |
| An ending in any machine | Write its outcome in the same save as the ending (today `write_ending`). |

### 6.6 The rules between machines

Each is its own exhaustive `match` in the routing layer over the machine
states it reads (`SLO-Q3`), and each has a test.

| Rule | Reads | Decision |
| --- | --- | --- |
| Claims first | the persona's `P`, its claim `R`, the settled epoch | A release, or a stopped persona's drain, does not start while an epoch is settled and unclaimed or a claim record is live; `U5` there is refused `ClaimsOwed`. |
| One live record per kind per persona | the persona's `R` of that kind | A second round of the kind does not start. |
| Disjoint reservations | every `R`, `P2` to `P5`, `O3` | A round takes its inputs in the step that starts it, from outputs no record holds, and releases them in the step that ends it. |
| A background claim's inputs against a user request on the same persona | the persona's `P` and `R`, the user ask | Cannot arise (`SLO-C3`). A claim is owed only from `P8` on, and there each user verb is refused before it reserves anything, or reserves nothing: `U1`, `U2`, `U3` act on the open stake (`O`), never on a persona that exists; `U4` at `P8` is the stop, a ledger record that spends no input (the claim runs on, `SLO-C2`), and at `P9` to `P13` is refused `ExitInProgress`; `U5` at `P8` and `P9` is refused `NoExitToCollect`, and at `P10` to `P13` with a claim owed is refused `ClaimsOwed`; `U6` acts on the outcomes (`W`). In PR B this arm raises an internal-fault alarm, a refusal and not a panic; it implements no yield. |
| The prover's order | every round waiting on the prover | A user's proof is queued ahead of background claim proofs not yet started; a running proof is not interrupted (`SLO-C3`). |
| The user's drain | the persona's drain `R`, `U5` | `U5` ends a background drain round and takes its place; a drain sealed and offered answers `PassInFlight` (`SLO-C5`). |
| One serving persona | every `P8` | At most one persona serves. |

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
  persona's coins can collide, and that cell cannot arise (§6.6, which
  names for each user verb the refusal or rule that prevents it): a claim
  is owed only from `P8` on, where each verb is refused before it reserves
  anything (`ExitInProgress`, `NoExitToCollect`, `ClaimsOwed`) or is the
  stop, which spends no input (`SLO-C2`). In PR B that arm raises an
  internal-fault alarm, a refusal and not a panic, and implements no
  yield. "User work wins" also covers the
  prover: a user's proof is queued ahead of background claim proofs not yet
  started, and a running proof is not interrupted. Without it a 22-input
  claim proof (83.6 s on a Pi 4) delays another persona's user request.
  The foreground gauge and both `ForegroundHold` refusals go with the gate.
- **SLO-C4. A late result is dropped. RULED.** A round's result for a round
  no machine holds is dropped; a built funding is discarded; the prover
  skips requests whose asker is gone. As today.
- **SLO-C5. The user's drain wins over the background drain of the same
  persona. RULED.** The user's `collect_unstaked` ends the background round
  and takes its place; a background drain already sealed and offered
  answers `PassInFlight`, worded so the user knows the drain is already on
  its way. Today the drain's seal has no foreground check (`SLO-F3`), and
  the two meet at `PersonaLive`.
- **SLO-C6. A first send refused as another persona's, or never sent,
  removes the record for all three kinds. RULED.** Today only the release
  does (`SLO-F4`). Nothing was admitted, so nothing can land; keeping a
  claim or a drain to its end date holds its persona's coins for up to 100
  blocks for nothing.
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
  only key wipe is `RetireBondedPersona`, which runs at `P14`, after the
  drain, so "wipe while a drain proves" cannot arise; the test shows it. A
  wallet wipe does not exist.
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
- **SLO-C12. The service rows. RULED: the split confirmed.** Three cells of §6.4 rest on proposed
  items and are for the staking service lane, which poses them in
  `STAKING_SERVICE.md` and `INPUT_GRAMMAR.md` Part O: the handoff's and the
  stop's wire messages and their refusals (`V1`, `V2`, `V4`; `IG-Q130`,
  `IG-Q135`); a handoff or stop left half done; and a slot the service
  holds that the wallet does not know, outside a restore. One is the
  wallet's: what the bond watch's sighting (`V7`) does to the wallet's
  records; its hash check is ruled (`STS-F26`). Once the service is built,
  `P1` to `P13` and the claim and release records move to it, and the
  wallet keeps the slot mark, the funding record, the handoff records, the
  signed stop or cancel and the exit-key drain (§5.7); these tables are the
  wallet's until then.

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
- **SLO-Q3. One match per machine, plus the routing match. RULED, with a
  condition.** The collisions (`SLO-C3`, `SLO-C5`, claims first, one
  persona one stage) are the cases between machines, so they cannot fall
  in the gaps: each rule between machines lives in the routing layer as its
  own exhaustive `match` over the machine states it reads, listed as a row
  (§6.6). The property test covers the invariants across machines.
- **SLO-Q4. The stop and the bond record stay with the ledger owner.
  RULED.** Rule 48, one owner per fact. The stake owner learns them as
  events (`D1`, `D2`) or answers.
- **SLO-Q5. The file. RULED.** In-flight states are not saved and the
  generation counter goes, so `.wallet.pending` changes once:
  `PENDING_POST_VERSION` 26, its snapshot, no migration code. A slashed
  exit keeps its list; no new stage needs a field. PR B checks `dev` for
  the number when it takes it.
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

- A table test walks every (state, event) cell of §6 against its decided
  outcome, from the table's own rows.
- A property test runs random event sequences and holds the invariants: no
  input reserved twice; no submit or offer without its record saved first;
  every ask answered exactly once; no persona in two stages; a stopped,
  ended or retired persona has nothing in flight but its claims and its
  drain.
- The races patched so far are cells with tests: withdrawal while proving
  (`P3`, `U4`; `SLO-C1`), cancel while a funding builds (`O2`, `U3`), stop
  with rounds in flight (`P8`, `U4`; `SLO-C2`), the claim against a user
  send (`SLO-C3`), the user's drain against a background drain
  (`SLO-C5`), a late proof after its round ended (`SLO-C4`), and the
  retirement against a drain (`SLO-C9`, unreachable).
- Each rule of §6.6 has its own test. The prover's order: a user's proof
  asked while a background claim proof waits is made first; one asked
  while it runs waits for it.
- The same-persona cell (`SLO-C3`): on a persona with a claim owed, in each
  of `P8` to `P13`, each user verb is refused before any input is reserved,
  or (the stop at `P8`) reserves none. Red edit: let `U5` at `P10` with a
  claim owed start the drain; the test fails, and the arm raises the
  internal-fault alarm.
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
- [`STAKING_SERVICE.md`](STAKING_SERVICE.md) is not changed here; §6.4 cites
  it.

## 11. Not read

The persona scan's schedule (`pscan/schedule`), so whether the sweep's own
cadence depends on wallet activity is not settled here; the GUI wallet,
which reaches none of this beyond the words of a refusal.
