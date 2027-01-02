# The pool as an owner: Round 0 (`RV-`)

**Status:** RULED. Rick ruled `RV-1` to
`RV-9` on 2026-11-23, then A1 to A7 (§5a) and the Step 0 points A to D (§5b)
the same day. On 2026-11-28 he ruled that the pool has no file and ruled the
refill's wire (§5c, §5d); `RV-3`'s reason is amended there, and its rule
stands. On 2026-11-29 he ruled `RV-Q1` (§5e) and F41: one rule for a
duplicate and a conflict a caller may not know of (§5f). Built in #1581. On
2026-12-01 he ruled the four points after the first floor session (§5g), and
on 2026-12-05 the three floor findings F-A, F-B and F-C (§5h), and the same
day F-B's design round (§5i): `RV-Q2` to `RV-Q4` as recommended. Every `path`
below is cited at the commit its section was read at.

**Decision authority:** this document records rulings; Rick rules. The `RV-`
row of [`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md) is the work item's
index row. The submit contract it changes is
[`DAEMON_SUBMIT_VERDICT.md`](DAEMON_SUBMIT_VERDICT.md).

**Read at:** dev `6e46f31cc7` (§1 to §9), `a277bed759` (§5a, §5b) and
`376bc993e1` (§5c, §5d). Every `path:N` below is at that commit, relative to
`rust/` unless it says otherwise.

This replaces revision 1 ("Relay verification"), which proposed a shared cap on verification. Rick, 2026-11-23: "Is that the best design? I again see an opportunity for an Actor model... We ARE NOT PATCHING, we are designing and building." The design agent withdrew that proposal as a relocated semaphore.

## 1. Direction (Rick, 2026-11-23)

**The pool becomes an actor that owns transaction admission, verification included. Every door sends it offers.** Rick: "yes, carefully review the code to ensure we have this right."

This is the design round `ICD-R4` ordered (`docs/design/CEN_I4_INPUT_CAP_DERIVATION.md:855`). It is also the first concrete case for the ownership report queued after the rules series, and should be read with it.

## 2. What the review of the code found

### 2.1 Who holds the pool today

The pool is a state machine behind `Arc<Mutex<Pool>>`. Six holders reach in, and each runs the pool's steps itself.

| Holder | What it does | Where |
| --- | --- | --- |
| Relay door | Parse, duplicate check, proofs, admit; mark shown; pool complement for a peer | `shekyl-node/src/pool_door.rs` at `6e46f31cc7` (lines 113-200) |
| RPC submit | Proofs, admit, gather facts for its reply; mark shown | `shekyl-daemon-rpc/src/submit/rust_pool_shim.rs` at `6e46f31cc7` (lines 277-296), `:674-702` |
| Tip attendant | Reconcile at each tip; stage proofs; build the template | `shekyl-chain-ingest/src/follower/mod.rs` at `6e46f31cc7` (lines 553-612), `:768` |
| Span | Offer bodies a block returned; read shown bodies to assemble a compact block | `shekyl-chain-ingest/src/span.rs` at `6e46f31cc7` (line 278), `:312`, `:1059` |
| Sync owner | Read the pool's hashes | `shekyl-node/src/sync_owner.rs` at `6e46f31cc7` (lines 101-103) |
| Node reads and flush | RPC pool listings; flush on request | `shekyl-node/src/facts.rs` at `6e46f31cc7` (lines 196-245), `:579-637`, `:595-626` |

### 2.2 Seven findings

1. **The chain's half already has an owner in practice.** The tip attendant is one task that, per tip, reconciles the pool and then builds the template (`follower/mod.rs:1-25`). It judges proofs outside the lock on blocking tasks and stages the results (`pool.rs:500-526`). The actor completes a shape the code already has on one side.
2. **Proof placement is each caller's choice.** The relay door runs proofs on the session's task (`pool_door.rs:157`). The RPC runs them on the blocking pool behind its own semaphore (`submit/gate.rs`). The attendant uses blocking tasks. That is how proofs reached the two-worker transport runtime.
3. **A submission from this node's own RPC is verified twice.** The engine's Phase C verifies it; the commit then runs the door's proofs again and ignores the certificate (`rust_pool_shim.rs:664`, `:674-692`). The file records this as a known cost the store-flip round was to retire (`:27-33`).
4. **Departures reach the relay from three callers,** each of which must remember to send them: the relay door (`pool_door.rs:165`), the attendant (`service.rs:758-770`) and the flush (`facts.rs:621-623`). One missed wake of this kind is already recorded as a fixed defect (`span.rs:1068-1074`).
5. **Today's inline verification leaks whether this node already held a transaction.** A duplicate is answered before its proofs (`pool_door.rs:141-150`), and the session is unread while a batch is judged (`shekyl-relay/src/owner/port.rs` at `6e46f31cc7` (line 398)). So a peer that sends a transaction and then times this node's next answer on that session learns whether the node held it. Holding an unpublished transaction means being on its stem. This is an inference from those two facts, not a measurement.
6. **The pool's writes are synchronous and durable.** Every admission writes the pool file (`pool.rs:268-280`). The owner cannot be a task on a shared async worker. *(Overtaken 2026-11-28: the pool has no file, §5c. RV-3's rule stands on a new reason.)*
7. **The two doors have different duplicate rules, on purpose.** A peer's duplicate is answered before its proofs. The RPC's is not: "every submit pays it... so a concealed answer costs what a fresh accept does" (`rust_pool_shim.rs:674-678`). The actor must keep both.

### 2.3 The hard part

The RPC submit contract classifies its reply from facts read at one instant: the pool and the chain under one lock scope (`rust_pool_shim.rs:16-26`, `:702-740`). An actor's verdict for an own offer therefore has to carry those facts, gathered when the verdict is applied. This is the largest piece of the change and the one most likely to hide a defect.

## 3. The design

**One owner.** A dedicated thread owns the pool's state and file. It alone admits, reconciles, flushes and marks shown. A small set of worker threads runs proofs for it.

**Offers.** A door sends the bytes, who asked, and where to send the verdict. Who asked is a local fact: the chain, the operator, or an outsider (a peer's session or a foreign RPC caller).

**Verdicts.** The owner sends the verdict back when it has one. For a peer's offer it goes to the relay task, which is already an actor (`shekyl-relay/src/owner/actor.rs` at `6e46f31cc7` (lines 1-10)): admitted means decide stem or broadcast, malformed means close the session. For an own offer it carries the facts the reply needs (§2.3).

**The tip.** The attendant tells the owner when the tip moves and waits for the reconcile before it builds the template. The template's selection is asked of the owner and answered only if the pool was judged at that tip, which is today's rule (`pool.rs:207-210`). A rewind (a pop, or a switch) forgets the tip the pool was judged at (`Pool::note_committed`). The bodies it returns are judged at the tip it left, which is lighter than a popped block, so without that a template still on the popped block would be answered there, refuse a returned body whose image that block spent, and evict a body valid at the chain's tip (`a_spend_a_pop_returns_is_kept_from_a_template_still_on_the_popped_block`).

**Departures.** The owner emits them. No caller has to remember. Each
carries why it left (`shekyl_mempool::Departure`: mined, a consensus row,
a policy row, refused against the template's parent, over the pool's
weight, made room, or flushed). The node's `Departures` counts what was
dropped from that one event, at `info`. A reference past CEN-I11's window
is said "expired by reference age", an input a block spent (CEN-I7) "an
input spent by a block", and a fee under the floor (CEN-M3) "below the
fee floor". Every other row is said by its id. A mined transaction is
not counted. The node logs no transaction hashes, at any level
(`RPC_CHANNEL.md` §6.4, RT-O27): a log that named them would be a record
of which transactions this node held, those in their stem phase included,
and when each left. A send's fate is read from the wallet's send journal.
The pool keeps no record of what it dropped, and the RPC says nothing
more of a transaction it no longer holds: a send whose reference is too
old is ended by the wallet itself (WR-Q3) (Rick, 2026-12-23; shekyl-dev #46).

**Reads.** The pool's state is internal to the owner. A read is a message on the asker's lane, answered with shared immutable data. There is no published copy (RV-5).

**What goes.** Every `Mutex<Pool>` outside tests; the slot type `Arc<Mutex<Option<Arc<Mutex<Pool>>>>>` (`pool_door.rs:77`); the RPC's verification gate and its second verification; the relay's hold for batches that arrive while the node is behind (`port.rs:171-250`), which becomes offers waiting in the owner.

**What stays.** `shekyl-mempool` holds no rule (`E5-Q2`, `shekyl-mempool/src/lib.rs` at `6e46f31cc7` (lines 8-19)). Every judgement is still `shekyl-chain-rules`.

## 4. What it settles from revision 1

- A session is always read while its transaction is judged, because the relay only sends a message. Finding 5's leak closes with it.
- No session is ever "verified". Every session has the same standing.
- Stems and broadcasts are treated alike.
- Nothing is keyed to a connector.

## 5. Decisions

### RV-1. The pool as an actor — **ruled, 2026-11-23** (§1).

- The pool becomes an actor that owns transaction admission, verification included, and every door sends it offers.

### RV-2. Where the owner lives — **ruled, 2026-11-23: (a).** "I believe the pool we are talking about IS the mempool, so I agree with (a)." The pool and the mempool are one thing; the owner is `shekyl-mempool`'s.
- **Options.** (a) In `shekyl-mempool`, as that crate's owner; the tip attendant asks it. (b) The tip attendant grows into it. (c) In `shekyl-node`.
- **Recommendation.** (a). The attendant keeps its own job, the seed window and the template's sequencing. Under (b) one task has three jobs.

### RV-3. Its threads — **ruled, 2026-11-23: (a).** "This is the one place where an outside element could directly stop or lock up the daemon, so we need to protect that." Taken as the test for RV-4: work a peer causes may never occupy all of the owner's capacity.
- **Options.** (a) One dedicated thread for the owner, plus proof workers it alone feeds. (b) An async task that uses the shared blocking pool.
- **Recommendation.** (a), by finding 6. The worker count is measured on the floor device.
- **Amended 2026-11-28 (§5c): the rule stands, its reason changes.** The owner's thread never runs a proof because it is the one thread every door waits on, not because of file writes: there is no file.

### RV-4. The lanes — **ruled, 2026-11-23: (a).**
- **Superseded in part by A1 (ruled 2026-11-23, §5a).** As built: two lanes (the chain; everything that will be relayed), the operator one source among the others with no priority, a bound per source and no shared figure that refuses, the reserved worker for the chain only. The text below is the record of what was ruled first.
- Three lanes by who asked: the chain, this node's own offers, peers. Each is bounded. Served in that order.
- **The guarantee:** peer offers may never hold every proof worker. At least one worker is never given to the peer lane.
- Inside the peer lane, sessions take turns, one transaction each. When the lane is full the newest offer is refused and its session stays open.
- Rejected: order alone (the chain could wait a whole proof behind peers), and one queue.
- Not closed: many sessions, one transaction each. The attacker's share of peer capacity is its share of sessions; the session ceiling is the bound.
- **Corrected 2026-11-23.** The lanes divide by whether the asker is inside this node's control, not by door. The submit engine already tells the owner from a foreign caller (`shekyl-daemon-rpc/src/submit/engine.rs` at `6e46f31cc7` (lines 201-208)). So: the chain; the operator (the RPC's owner caller); outside (peers and foreign RPC callers). The outside lane takes turns across sources, a peer session or an RPC connection being one each. The reserved worker is for the chain and the operator. Rick's note: a public RPC "is NOT a recommended configuration for the faint of heart"; the only likely users are exchanges, who if they are smart filter requests through a firewall before the daemon's RPC. Accepted by Rick: "in short, yes on RV-4." It reuses a distinction the code already makes and adds no mechanism.

### RV-5. Reads — **ruled, 2026-11-23.**
Rick: "why a snapshot and not state maintained internal to the Actor? It is essentially the same thing, but doesn't go stale"; and of the restated design, "that's better, and I don't think it really creates any more latency than a snapshot would."

- The pool's state is internal to the owner. There is no published copy.
- A read is a message on the asker's lane: the chain's first, then this node's own, then outsiders'.
- The owner answers by handing back shared immutable data. Copying and serialising happen on the asker's task.
- **The lane decides the view.** A read on the outside lane can only be answered with transactions this node has shown. No caller chooses.
- **Actors are told, they do not ask.** An actor that needs pool facts continuously gets them as events. The relay's question at an embargo fire (`shekyl-relay/src/owner/actor.rs` at `6e46f31cc7` (line 711)) goes: it knows from admissions and departures.
- Withdrawn: the published snapshot in two views, which held the same data twice and could be behind.
- To measure on the floor device: how long the chain's read waits behind one write of the pool file.

### RV-6. The RPC submit engine — **ruled, 2026-11-23: (a).** "This actually fixes one of our leftover C++ conversion elements, so it needs to be done anyway."
- The engine's four phases were shaped around a C++ pool behind locks (`docs/design/DAEMON_SUBMIT_VERDICT.md` §3). Its planned reversion kept them (§11), and with them the second verification.
- **The engine keeps** parsing at the door and classifying the outcome into the wire's verdicts, including what a foreign caller may be told.
- **The owner does** the facts, the proofs and the commit as its handling of one offer, and returns the outcome with the facts read when it applied them.
- The seam shrinks from three calls to one. The certificate goes; only the owner inserts, and only after a worker's pass. The relay nudge goes; the owner tells the relay of every admission and who asked.
- **Guard:** every row of the contract's parity matrix (§8) and every test obligation (§10) runs unchanged against the new path. A row that cannot be expressed is a finding for Rick. §8 and §10 are not yet read by the design agent.
- Rejected: the owner implementing the three calls (two verifications, or a second validator against `E5-Q2`).

### RV-7. Duplicates — **ruled, 2026-11-23: (a).**
- The rule is keyed to whether the asker gets an answer.
- A peer gets no reply and, once its session is never held, cannot time one. Its duplicate is answered before the proofs.
- An RPC caller gets a verdict, and how long it takes is information. Every RPC offer pays for its proofs, the operator's included.
- Not opened: letting the operator's own duplicates skip the proofs (`docs/design/DAEMON_SUBMIT_VERDICT.md` §11, the verification-cache row). One rule for the RPC.
- Rejected: every offer pays (a peer buys a proof per resend); no duplicate pays (a foreign RPC caller could time whether this node holds an unpublished transaction).

### RV-8. Resends of a refused transaction — **ruled, 2026-11-23: (b).**
- The owner keeps the **proof result**, not the refusal, for a transaction whose proofs passed and which was then refused for state or policy.
- A peer's resend skips the proofs and is judged again against the pool and chain as they are now. The answer is always current.
- Kept results are cleared when the tip moves and are bounded in size. When full, new results are not kept.
- Peers only. Every RPC offer still pays (RV-7).
- Safe by id: the id commits to the prefix, the base, the post-quantum signatures and the proofs (`shekyl-wire/src/transaction/txid.rs` at `6e46f31cc7` (lines 160-172)), and the door refuses non-canonical bytes (`shekyl-node/src/pool_door.rs` at `6e46f31cc7` (lines 207-209)).
- This extends the pool's own rule for what it holds (`shekyl-mempool/src/door.rs` at `6e46f31cc7` (lines 14-17)).
- Withdrawn: remembering the refusal (the design agent's first draft). "The pool is full" can stop being true before the tip moves, and a remembered refusal answers from memory instead of from the state.

### RV-9. How it is built — **ruled, 2026-11-23: one PR, defined by its end state.**

Rick: "a commit doesn't have to be buildable, a PR does. We don't merge commits into dev, and only dev must build"; "we aren't held to a release schedule... let's not be silly with the way we cut these PRs"; multiple small PRs take longer because of runner congestion; "We have never once bisected a PR. It takes more time to find WHO BROKE WHAT than to just fix what is broken... We don't need to fix blame, we just need to fix the problems."

- **One PR.** The pool gets its owner and the submit engine is reduced with it.
- **It is specified by where dev ends up, not by its commits.** How the builder orders its commits is the builder's business. No commit order is prescribed, none has to build but the last, and nothing is arranged for bisecting.
- **End state:** one owner in `shekyl-mempool`; every holder in §2.1 sends it messages; the relay's hold is gone; the submit engine keeps parsing and classification only; no `Mutex<Pool>` outside tests, no slot type, no RPC verification gate; a gate refuses a new lock on the pool.
- **Proofs:** every existing pool scenario test passes; a test holds a worker and shows the session is still read; a flood on the floor device with handshakes and timed syncs still answered; the submit contract's parity matrix (§8) and test obligations (§10) pass unchanged.
- **If a matrix row cannot be expressed,** it comes to Rick and is fixed. No fallback split is planned.
- **When:** the design goes into the repo now. The build starts once the CMake PR has landed, since that PR changes how CI builds everything.
- Withdrawn: four PRs cut by caller (they created a mixed state that needed a temporary rule), then two PRs (the first needed a throwaway adapter for the engine), then a prescribed commit order with an escape hatch.

**Read before the brief, 2026-11-23:** the submit contract's §5.2, §7.3 and §10; the producer's two locks on the pool across a template build (`shekyl-chain-ingest/src/template.rs` at `6e46f31cc7` (lines 321-371)); the dev levers (test-only callers); the order of checks in the proof step (form, then signatures, then proofs: cheapest first, `shekyl-chain-rules/src/validate.rs` at `6e46f31cc7` (lines 313-322)). Found on the way: the submit engine has its own 1,280-line verifier that composes the proof crates a second time (`shekyl-daemon-rpc/src/submit/verifier.rs`). The brief makes a row-by-row table against the contract's §8 the builder's first step, brought to Rick before the submit code is written. §8 itself is not read row by row by the design agent.

## 5a. The relay lane's review (2026-11-23) and the amendments it calls for

The relay lane read an earlier state of this note against dev `6e46f31cc7`. Its points were checked at dev `a277bed759`.

**Ruled by Rick, 2026-11-23: "Agree on A1."** A2 to A7 were put to him as accepted unless he objected to one, and he did not; they stand as accepted and are written into the build brief (`claude/POOL_OWNER_BUILD_BRIEF_2026-11-23.md`).

**The builder (Rick, 2026-11-23):** "The relay lane is building it - that's why I keep handing it to the relay lane (which is also the cover lane, since those are essentially the same task)."

**Timing, amending RV-9 (Rick, 2026-11-23):** the lane had sat idle for twelve hours. The build starts now and does not wait for the CMake PR; whichever lands second rebases.

**Step 0 rulings (Rick, 2026-11-23: "agree with A - D"),** in §5b. They amend RV-7: not every RPC offer pays for its proofs. A duplicate skips them when the answer is one the caller may already know (in chain, shown, or the operator's own); only a concealed duplicate pays. RV-7's text below was ruled on a wrong statement of the code.

### The objection, accepted and taken further
RV-4 as ruled serves the operator's offers ahead of peers and never sheds them, while the peer lane refuses when full. An attacker who floods a node's peer lane and is also one of its stem successors then sees relayed stems stop and the node's own stems continue. A stem from that node during the flood is probably its own. §7's claim that such an attacker "learns nothing about who originated them" was wrong.

The relay lane's remedy is a bound per session, never one shared figure, so no honest session's offer is refused because of another's. That is right and is what the hold does today (`shekyl-relay/src/owner/port.rs` at `a277bed759` (lines 74-80)). It is not enough alone: with the operator still served first, relayed stems are late and own stems are prompt, and under a heavy flood a late stem has often gone public before this node forwards it. The category of difference remains.

- **A1 (amends RV-4).** The operator is one source among the others, with no priority. Two lanes: the chain, and everything that will be relayed. Each source (a peer session, an RPC client key, the operator) has its own bound of one message's worth; a source over its own bound has its newest offer ignored; no shared figure refuses anyone. Sources take turns. The reserved worker is for the chain only. Cost: under a flood the operator's own transaction waits like everyone's.

### The marker timing, accepted
A peer with two sessions can send a transaction, then a fresh marker behind it, and time the marker's onward relay. A duplicate ahead of the marker costs nothing and a new transaction costs a proof, so finding 5's leak is narrowed, not closed.

- **A2 (amends RV-7).** An outsider's duplicate skips the proofs only if the transaction is already shown. A duplicate of one this node holds unpublished pays in full. This is the RPC's own rule for a foreign caller (`shekyl-daemon-rpc/src/submit/engine.rs` at `a277bed759` (lines 201-208)), now one rule for both doors.
- **A3 (amends RV-8).** A proof result is kept only for a refused transaction that arrived as a broadcast. One that arrived as a stem pays again on a resend, since a free resend would show this node had seen it.

### What the note dropped from today's relay, all three accepted
- **A4. "Behind" is not "the tip moved".** A node is unsynchronised from the moment it hears of a block until it connects it (`shekyl-relay/src/owner/port.rs` at `8d44a89028` (lines 17-24)). **Amended 2026-12-31 (Rick), #2141:** hearing of the next block no longer makes the node unsynchronised. It is `Arriving`, and the owner, told the node's position (`set_position`), judges there as when synchronised (`SyncStance::Synchronised`); only a catch-up, a fill, or no view, parks relayed offers (`P2P_3_CHAIN_SYNC_BRIEF.md` CS-Q2 step 8). The owner is told the node's sync state as an event and parks relayed offers while it is behind, as the hold does today. What waits is the judgement, not the parse: the door parses each blob as it arrives, and the parse reads no chain, so a malformed blob severs its session while the node is behind as it would once synchronised (the relay's hold kept raw blobs and severed at the turn; the verdict is the same, sooner). Gate: `session_black_box::a_malformed_transaction_severs_its_session_behind_or_synchronised`. **A caller's offer is answered `queued` (Rick, 2026-12-20).** A caller's offer the owner cannot judge at once, while the node is behind or while no worker is free for it, still waits in its turn, and the owner tells it so as it goes idle: the call answers `queued` and holds no session for the wait ([`DAEMON_SUBMIT_VERDICT.md`](DAEMON_SUBMIT_VERDICT.md) §2.4, §4.2). A peer's offer waits as above. Gates: `owner::core::tests::a_callers_offer_is_told_it_waits_while_behind_and_a_peers_is_not`, `a_callers_offer_is_told_it_waits_while_the_workers_are_busy`.
- **A5. A closed session takes its waiting offers.** The relay tells the owner when a session closes. On a malformed verdict the owner drops that source's remaining offers itself (`shekyl-relay/src/owner/port.rs` at `8d44a89028` (lines 39-41)). **An RPC caller is its client key, not its session (Rick, 2026-12-21).** Its source closes when the key is removed or the node stops, never with a session, so a queued offer waits on for the client to come back for its verdict. One whose reference block ages out while it waits ends there (`Answer::AgedOut`), since no later block can hold it. Gates: `channel::tests::submit_behind::a_queued_send_outlives_its_session_and_a_reconnect_collects_its_verdict`, `a_reconnected_wallet_is_still_at_its_bound_and_another_wallet_is_not`, `pool_submit_tests::a_queued_offer_ends_when_its_reference_ages_out`.
- **A6. The embargo floor counts no queue wait.** The wait in the lane at design load, measured on the floor device, enters the floor's verification term when the floor is re-derived. Under a flood the wait exceeds any floor; the embargo firing is then the designed failsafe, and §7 says so.

### Also accepted
- **A7.** The brief carries a thread table for the floor device: the transport runtime's two workers and one blocking thread, the hash budget, the owner's thread and its workers.

### Overtaken by later rulings
- Snapshot ordering: RV-5 removed the snapshot; the relay is told by events and no longer asks.
- A bridge for unconverted doors in a first PR: RV-9 is one PR.
- A size limit on RV-8's memory: RV-8 as ruled is bounded.

### The same fault in the link layer
WSZ-4 as first ruled refused new peer-started messages when a shared pool was full, while this node's own sends continued: the same skew. **Settled 2026-11-28 (Rick): "drop the shared pool."** Each session's share is its own bound and no figure shared across sessions refuses anyone, as A1 is for the pool's lanes (`WIRE_SIZE_SYSTEM.md` `WSZ-4`, amended, #1580).

## 5b. Step 0: the review of the lane's six points (2026-11-23)

**For:** the relay lane. **Read at:** dev `a277bed759`.
**Read:** the row table in full ([`POOL_OWNER_STEP0_ROWS.md`](../completed/POOL_OWNER_STEP0_ROWS.md)), after the six points were first reviewed without it.
**Status:** **Ruled by Rick, 2026-11-23: "agree with A - D."** The review's six points stand with A to D.

### Reinstate, as the code has it

- It is implemented in consensus. The block path judges it (`rust/shekyl-chain-rules/src/validate.rs` at `a277bed759` (lines 899-905), `archival/inputs.rs:50`, `:177-228`) and connects it (`rust/shekyl-archival-retention/src/bond_connect.rs` at `a277bed759` (lines 242-271)).
- It is what Rick said: a slashed P closing its one open bad interval, holdings unchanged. Reinstatement, not re-entry.
- No wallet builds one (`rust/shekyl-engine-core/src/engine/bond_assembly.rs` at `a277bed759` (lines 467-474)), and the submit engine refuses it for that reason (`rust/shekyl-daemon-rpc/src/submit/verifier.rs` at `a277bed759` (lines 62-70), `:253-263`).
- **The pool door does not refuse it.** A Reinstate arriving from a peer is judged by the chain rules and admitted today. The refusal is the RPC's alone, so it protects nothing; it only says "no wallet path is specified yet".

### The six points

**1. Reinstate refused in the parsing step. Yes.**
- Put it where bond posts are classified (`phase_a.rs:150`, `:290-309`): a bond post is JoinMarket or Release, anything else is `Malformed`.
- Carry the reopening criterion (a wallet producer) with it, and say in the comment that peers' Reinstates are admitted, so nobody reads the refusal as a safety rule.

**2. The engine names the cause. Yes, with one condition.**
- The door's refusal comes first; facts only split it. The mapping is `(refusal, facts) → cause`: match on the door's refusal, and read facts only where one refusal covers several causes.
- It must not walk the facts in today's order and ignore which rule the door refused on. That would be a second judge.
- If the door refused and the facts do not explain it, that is a fault, never a guessed cause.
- The facts are the ones the owner read when it applied the verdict.

**3 and 5 are one change. Yes to both, done once, for every source.**
- Point 5's flaw is not the RPC's alone. The door runs proofs, then the chain-bound step, then policy (`rust/shekyl-mempool/src/door.rs` at `a277bed759` (lines 9-22)), so a peer's low-fee transaction with a garbage proof buys a full verification today.
- The policy step reads only the transaction and the relay floor window (`rust/shekyl-chain-rules/src/policy.rs` at `a277bed759` (lines 135-143)). It can run first with no rule moved.
- So: when the owner takes any offer, from any source, it reads the facts once and runs the policy step. Only then does a worker get the proofs. When it applies the result it reads again. That first reading is point 3's first reading. No path is special to the RPC.
- **What may run before the proofs:** only checks that read the transaction and public chain facts. Nothing that reads the pool. A key-image or duplicate check before the proofs would tell a foreign caller, by timing, what this node holds unpublished (`rust_pool_shim.rs:668-672`, B2). So the chain-bound step stays after the proofs.
- **Known change for peers:** a transaction wrong on fee and on proof is now refused for fee, and the session stays open, where today it is malformed and the session closes. Accepted: the node spent almost nothing, and the per-source bound still holds. Add a test that names it.
- Not done here: refusing a too-old reference before the proofs. It also reads only public facts, but it lives inside the chain-bound step. Record it as a finding.

**4. Mismatched embedded depth becomes `Malformed`. Yes.**
- It is fixed garbage; no rebuild repairs it, so `Malformed` is the truer cause.
- A depth that is out of range because the tree has grown stays `StaleRoot`. Show that case as its own row and test.

**6. Former internal faults get `Malformed`. Yes, each written out.**
- Proof-step refusal: `Malformed`, which is what the engine's verifier returns for a bad proof today (`verify.rs:38-44`).
- Oversized extra (CEN-M4) and non-zero unlock time (CEN-M5): `Malformed`.
- Each is its own arm in the exhaustive match. No arm that catches "any other refusal".

**The RPC gate goes.** Agreed. What bounds an RPC caller is its own per-source bound, not the connection limit.

### The lane's reply: A, B and C (2026-11-23), checked at dev `a277bed759`

The lane is right on all three. The review's "policy first" was wrong as written, and its and the brief's "every RPC offer pays in full" was wrong against the code. All ruled; see the status line.

**A. Identity before the fee check. Accept.**
- The engine answers "in chain", then "in pool" where the caller may know, before any fee check (`rust/shekyl-daemon-rpc/src/submit/engine.rs` at `a277bed759` (lines 381-399)).
- The wallet treats `FeeTooLow` as terminal (`rust/shekyl-engine-core/src/engine/transaction_submitter.rs` at `a277bed759` (line 273)). A mined transaction re-offered after the floor rose would be refused for fee and its inputs released.
- **Order for every offer:** in chain; in pool, if the caller may know; policy; proofs; apply.
- Nothing leaks: "in chain" and "shown" are public, the operator is entitled to its own, and a concealed duplicate falls through and pays.

**B. A stale reference outranks a low fee. Accept, as a named arm.**
- The engine checks reference age before fee today (`engine.rs` `phase_c`: reference, age window, depth, then fee).
- The fee refusal's arm reads the reference facts and names `FeeTooLow` only when the reference is in window; otherwise `StaleRoot` or `ReferenceTooRecent`, as today.
- This is the one place facts name a cause that belongs to a different rule than the one the door refused on. Write the reason beside it (it decides whether the wallet keeps its locks) and give it a test.

**C. Who pays for proofs. Accept. This amends RV-7, which Rick ruled on a wrong statement of the code.**
- RV-7 and the brief said every RPC offer pays, the operator's included. The code does not: in-chain, shown and operator duplicates return before the proofs, and only a concealed duplicate pays (`engine.rs:381-399`, `:201-208`).
- The engine's rule stands, and it is A2's: a duplicate skips the proofs only when the answer is one the caller may already know.
- Cost of the wrong rule: a full verification per watchdog probe of every held transaction at every chain advance.

**Depth row.** Agreed: the facts read depth at the reference height, so a tree that grew is told apart from a mismatched proof.

**D. Added by the design agent after reading the table: the first reading must not scan.**
- The engine checks a Release's signatures before it gathers any facts, because the Release gather can run a scan of the record's serving history, and without the check anyone could "copy the key off the chain, sign with garbage, buy the scan" (`engine.rs:318-337`; the scan at `rust_pool_shim.rs:370-384`).
- A and point 3 have the owner read facts when it takes an offer, before any signature is checked. If that reading is today's whole gather, an unauthenticated caller buys the scan on the owner's thread, the one thread that must never stall.
- **So the first reading is keyed lookups only:** in chain, in pool, key images, the reference, the floors, and whether a bond record or claim exists. Nothing that scans.
- The scan runs where the door runs it today: in step 2, after step 1 has verified the signatures (table row UB0).
- The three tests that prove this keep their meaning against the owner: a forged debit signature, a malleated funding signature and a vin the statics doom never cause the scan (`submit_verifier.rs:2042`, `:2198`, `:2237`).
- Measure with the PR: the longest step 2 on the floor device, a valid Release with a full history being the candidate.

**Taken from the lane's reply and the table.**
- The rule for what may run before the proofs, in the lane's wording: nothing whose answer or cost depends on what this node holds unpublished.
- The floors are read once per tip, not once per offer.
- The mapping's safe direction: a cause that releases the wallet's locks (`FeeTooLow`, `Malformed`, `DoubleSpendConflict`) is named only when the facts support it. Anything unexplained is a fault, which releases nothing.
- The race suite (§10 item 2) is re-expressed as facts that move between the first reading and the second.
- The constant-work obligation (§10 item 9a) is counted on the proof workers: a concealed duplicate and a fresh offer run the same number of proofs.
- Table row B4 leaves `validate()`'s arm-by-arm parity with the census rows undetermined. Nothing is lost by it, because parsing and `validate()` stay.

### Change to the build brief

§4's "workers run step 1, the owner applies steps 2 and 3" becomes: when the owner takes an offer it reads the facts, answers identity (in chain; in pool if the caller may know), then runs the policy step; workers run step 1; the owner applies step 2 and re-checks policy against the facts it reads then.

§6's "Every RPC offer pays in full" is struck and replaced by C above.

## 5c. The pool has no file: ruling and brief (2026-11-28)

**For:** the relay lane, in #1581.
**Ruled by Rick, 2026-11-28:** "Drop the pool file. It's also one less attack surface."
**Read at:** dev `376bc993e1`. Re-read every anchor at your base.

### Why

- **It saves no work.** The file stores no proof result, so every entry gets the full proof check at start (`rust/shekyl-mempool/src/reconcile.rs` at `376bc993e1` (lines 87-124)).
- **It is the crash loop.** The daemon aborts on a panic. A filed entry that panics the check ends every start until someone deletes the file.
- **It is a record on disk** of what this node held unpublished, and when.
- **Nothing needs it.** A shown transaction is on every other node. A stem this node drops is re-sent when its sender's embargo fires. The node's own unbroadcast sends are in the wallet's saved journal, and the wallet offers them again (`rust/shekyl-engine-core/src/engine/held_sends.rs` at `376bc993e1` (lines 15-19)).
- **Rejected: a file of the node's own unbroadcast transactions only.** That is a list on disk of what Dandelion hides.

### End state

- The pool is memory only. A daemon starts with an empty pool.
- `rust/shekyl-chain-store/src/pool/` (about 2,000 lines with its tests) is deleted, with `Pool::open`, `PoolOpen`, the load and the start-up reconcile over filed entries.
- The owner has no retired state: no `Retired` answer, no `PoolFault::Store`, no retire hook in ingest (`rust/shekyl-chain-ingest/src/service.rs` at `376bc993e1` (lines 787-792)). A chain-read fault remains and is handled as it is now.
- The node no longer takes a pool path (`rust/shekyl-node/src/lib.rs` at `376bc993e1` (line 326), `:343`, `:1089`).
- **A pool file left by an older binary is removed at start,** once, and the removal is logged. It is not read.
- The relay no longer takes unpublished entries at open (`rust/shekyl-mempool/src/relay.rs` at `376bc993e1` (lines 22-26)); there are none.
- RV-3's reason changes and its rule stays: the owner's thread never runs a proof, now because it is the one thread every door waits on, not because of file writes. Note it in the Round 0's amendment.

### Required with it: the refill arrives as public

On dev a node that turns synchronised asks one peer for the pool transactions it lacks (`rust/shekyl-chain-sync/src/model.rs` at `376bc993e1` (lines 698-707)). The reply is sent flagged as a stem (`rust/shekyl-relay/src/owner/port.rs` at `376bc993e1` (lines 409-417)), and the receiver acts on the flag (`port.rs:258`). So transactions that are already public are held unshown and stemmed onward until their embargo fires, and are in no template until then. Without a file that would follow every restart.

- A transaction received as a pool refill is public on the sender by construction (the sender answers from shown entries only). The receiver admits it shown, at once.
- It is not relayed again. Every peer that could want it can ask for its own refill.
- **Wargame, to answer in the PR:** a peer can push transactions in a refill reply that nobody asked for, to get them shown without a stem phase or to learn what this node then does with them. Bind the reply to this node's own request: a refill is accepted only from the session it was asked of, once per request. Anything else flagged as refill is a stem like any other, or closes the session. Say which, and why.
- Bring the mechanism to Rick before building it if it needs a wire change. The link layer's request ids (WSZ-2) are the long-term answer; say what serves until then.

## 5d. The refill's wire change — ruled by Rick, 2026-11-28 ("yes")

Read at dev `376bc993e1` and #1581 `df1be20948`.

- **A distinct reply command answers 2010,** until WSZ-2's request ids replace it. A new command id and a handler at both ends.
- **One request gets exactly one reply batch,** with a flag saying whether more remain. The node sends its next request only when the owner has finished the previous batch.
  - Reason: a source's bound is one message's worth and an offer past it is ignored (`owner/lanes.rs`, `SourceBound::charge`). A streamed reply outruns the proofs, so later batches would be dropped and never asked for again.
- **An open request has a deadline, fixed when it is sent,** from local facts only (as WSZ-5).
- **A reply that is unasked, from another session, a second reply to one request, or late, closes the session.** It is never treated as a stem.
- **Each transaction in a reply is admitted shown and is not relayed again.**
- The sender answers from shown entries only (`rust/shekyl-node/src/pool_door.rs` at `376bc993e1` (lines 196-204), `rust/shekyl-mempool/src/relay.rs` at `376bc993e1` (lines 208-213)); the request's hashes are shown entries only (`rust/shekyl-node/src/sync_owner.rs` at `376bc993e1` (lines 101-105)).
- **Accepted, and recorded in the PR's wargame:** a malicious peer we ask can put an unpublished transaction in its reply. We then show it without relaying it, so for a while only this node shows it. A peer can already make this node show something early by broadcasting it (`rust/shekyl-relay/src/owner/actor.rs` at `376bc993e1` (lines 519-538)); the difference is that a refill entry does not spread.
- Rejected: binding by session state (the asked session's real stems would be shown at once); sending the refill flagged as a broadcast (indistinguishable from any broadcast, and relayed again).

### Proofs

1. A daemon restarted with transactions in its pool starts with none, and holds its peer's shown pool, shown, after one refill.
2. The wallet's send that was held unbroadcast in the stopped daemon is offered again by the wallet and stemmed. Trace it end to end; the design agent has not.
3. A refill reply nobody asked for is not shown.
4. A leftover pool file is removed at start and never parsed.
5. Measured on the floor device: from start to a template that carries the refilled pool.

### As built (#1581)

- The reply is `NOTIFY_RESPONSE_TXPOOL_COMPLEMENT` (2018), `{txs, more}`, capped at an answer of one `MAX_TX_SIZE` transaction (1,000,027 bytes, within one 2002's worth) and filled by exact encoded size (`shekyl-levin` `ResponseTxpoolComplementSize`). The relay owner holds the one open request (`shekyl-relay/src/owner/actor/refill.rs`): drawn uniformly from the sessions and matched to its reply by the session and the request's id. The owner keeps no deadline of its own; a reply that does not come closes the session by the link layer's reply deadline.
- **Changed 2026-12-27:** the pool hands the relay what the asker lacks as serialized bytes, one transaction at a time (`shekyl-relay` `ComplementTxs`). The relay stops at the first transaction another answer could carry, which is `more`, and does not reach the rest. A request that names little makes this node serialize one reply's worth of its pool and the transaction that closed the reply, not the whole pool.
- A reply nobody asked for, or a second one, is a reply to no open request: the link layer refuses it and the session closes with `SessionRefused`. A reply to a request the owner has given up is taken by its id and dropped, and nobody is closed. Close kind 24 (`RefillUnasked`) is retired (2026-12-22, link layer slice 3) and its number is not reused.
- The pool admits a refill entry shown (`Arrival::Refill`) and the relay does not relay it again. A refill never makes an entry this node holds unshown public; only a block's carriage does.
- A daemon starts with an empty pool. A `pool.db` an earlier release left is removed at start, unread, and the removal is logged.

## 5e. Questions this round owns

### RV-Q1. Whether the embargo timer follows the transaction's shape — **RULED (a), 2026-11-29**

Put to the round by the CEN-I4 lane on Rick's word (2026-11-27; `CEN_I4_INPUT_CAP_DERIVATION.md` §8.1 and §9, in #1543). A named question, not a waiting row; #1543 is not held for it.

- **What is shipped.** Every embargo timer is priced at the 1-input genesis shape.
- **What the derived cap does to it.** At #1543's cap the floor-session table prices the largest legal spend's embargo at about twice the modal one: 428, 434 and 443 s at 25, 50 and 100 ms of transit for 22 inputs, against 190, 194 and 200 s modal. One modal timer leaves about 240 s of the legal shapes uncovered, against the ~56 s `DAEMON_RELAY_PRIVACY.md` §80.2 read at a cap of 8. The table prices every hop at the floor device, so the real gap is smaller.
- **The cost.** On a slow stem a large spend's timer fires early more often than the designed 1 in 10. The early node broadcasts it and the stem is shorter, and the cost falls on large consolidations.
- **What it would reveal.** Nothing new: the input count and the tree depth are on the transaction, so a node holding it already knows its shape.
- **Why it is this round's.** The hop time the embargo is built from now includes the wait in the owner's relayed lane and the proof on its workers (A6), not verification on the transport runtime.
- **Options.** (a) The timer follows the shape: each hop prices its embargo from the transaction's inputs and depth, from the per-shape verification table (`shekyl-relay-privacy`'s params and `verify_cost` tables, #1543). (b) One timer priced at the largest legal shape: no early fires from shape, and every stem is held longer. (c) Keep the modal timer and accept the shape-dependent early fires.
- **Recommendation.** (a), landed with the embargo floor's re-derivation that A6 already owes (the lane wait at design load enters the floor's verification term). That re-derivation is outside #1581 (the build brief's §11), so the shape term and the wait term are derived once, together, from one floor-device session.
- **Design review (2026-11-28), agreeing with (a).** The figures check against #1543 (`rust/shekyl-relay-privacy/src/params.rs` at `8e61770cce` (lines 485-496): every timer priced at 1 input on the genesis tree). One timer gives large consolidations shorter stems than everyone else: a class of transaction with weaker privacy, decided by its size. A timer at the largest shape is uniform but more than doubles how long every stalled stem waits. The cost accepted with (a): a large spend whose stem is black-holed waits about 434 s on average before its broadcast, against 194 s, which follows from its verification time. Two conditions:
  - **Everything derived from the embargo moves with it.** The daemon's overdue judgment above all, which the wallet's watchdog asks for: priced at the usual shape, it calls a large spend overdue while its embargo is still running.
  - **One derivation, after #1581 is built.** The lane-wait term (A6) is measured on the built owner.
- **Ruling (Rick, 2026-11-29).** (a), with the review's two conditions as part of the ruling: everything derived from the embargo moves with it, the wallet's failed-send wait first; and the shape term and the lane-wait term (A6) are derived once, together, from one floor-device session on the built owner. The derivation is outside #1581 and has its row in `docs/FOLLOWUPS.md`.
- **As built (Rick's rulings 2027-01-01 and 2027-01-02; [`rv_q1_floor_pi4_20270101.md`](../benchmarks/rv_q1_floor_pi4_20270101.md)).** A hop is the shape's verification (`SPEC_VERIFY_COST`), plus the relayed lane's wait at design-rate arrivals (`ADOPTED_LANE_WAIT`, 10 ms, read on the floor device), plus the connector's transit, plus the carrier's wait for a window when the carrier takes that hop (`CARRIER_WINDOW_WAIT`, 2,593 ms: a stem's mean wait for the next window, derived from the carrier's cadence, an assumption until the carrier's test). One hop value feeds the embargo draw's mean, its floor and the overdue budget. The node reads each transaction's shape at its pool door (`shekyl-node` `pool_door::embargo_shape`: key inputs under an FCMP++ proof and solo hybrid authorization, priced by input count, proof layers and outputs); a shape the table did not measure takes the costliest cell, approved for alpha.14; only an impossible shape (an invalid wire depth, a depth or input count outside the table) raises the alarm `relay_embargo_shape_unpriced`, and the kinds the table did not measure log nothing. The relay keeps a small cache of timers keyed by hop. The daemon's overdue budget is priced from each transaction's own shape. `ADOPTED_PROPAGATION_TIMEOUT_SECS` is deleted: nothing in the wallet read it, because the wallet's watchdog asks the daemon.

## 5f. F41: one rule for a duplicate and a conflict — RULED 2026-11-29

A foreign caller resubmitting a transaction this node holds unshown is told what a fresh submission would be told (`DAEMON_SUBMIT_VERDICT.md` §3.1), and so is a caller offering a spend that conflicts with one. The proofs were counted equal. After them, the answer must come no sooner, and say no more, than it would if this node held nothing unshown.

- **The first ruling (Rick, 2026-11-29, on the design review's read).** A concealed duplicate runs step 2 against the pool's key images **without the entry's own**, and both room checks. Step 2 checks key images first (I7), and the duplicate's own are in the pool, so a plain re-run would stop at I7 and never reach the Release scan. The concealed answer is a type that only that run can build.
- **The second ruling (Rick, 2026-11-29): one rule for both.** For any offer from a caller who may not know what this node holds unshown, step 2 runs against the caller's view: the chain and the shown entries, without the key images of anything held unshown. After the walk, one final check against the entries held unshown: an offer that is one of them, or conflicts with one, gets the concealed answer, built from the work just done, and nothing is held. Otherwise it is admitted. A conflict with a shown entry is public and stays an open `DoubleSpendConflict`. The duplicate is one case of the rule, so the seal has one path.
- **The claim slots, checked as the ruling asked.** The pool's view carries no held entry's bond-post or emission claim slot into step 2. `PoolView` adds key images and nothing else (`shekyl-mempool/src/view.rs`); one emission claim per `(P, E)` and one bond post per persona (CEN-G9, G10) are asked at template selection (`shekyl-mempool/src/template.rs`); and the engine's slot facts read the chain's bond record (`ChainFacts::bond` for `KeyedChain`, `shekyl-daemon-rpc/src/submit/facts.rs`). There is nothing more to leave out.
- **Not fixed, recorded in §6.** A fresh submission is stemmed out afterwards and a concealed offer sends nothing.
- **As built in #1581.** What a caller may know is `ReadScope`: the operator knows everything the pool holds, a peer or a foreign caller what it shows. The pool keeps the shown entries' key images in a second map beside the whole one, written by every hold, show, drop and reconcile, so step 2 reads either in one lookup. `Pool::duplicate` answers an entry held unshown as no duplicate to a caller who may not know it, and makes the chain's read a fresh offer makes. `Pool::walk_fresh` (`rust/shekyl-mempool/src/pool/fresh.rs`) runs the room check, step 1's refusal, step 2 under the scope and the room check again; only a walk that found room builds a `FreshWork`, whose field is private to that module (a compile-fail case pins it). `Pool::admit_from` then runs the final check (`Pool::hides`: every lookup runs whatever the earlier ones found) and returns `Admission::Concealed(FreshWork)` for a hidden offer. A walk that refused is the answer as for fresh bytes. The engine tells a concealed foreign caller `Accepted`, what an admission is told; a concealed answer to the owner, an unsealed duplicate it would have to conceal, and a CEN-I7 told to a foreign caller on a stem spender alone are faults. A block's carriage is judged against everything held.

## 5g. After the floor session: four rulings — RULED 2026-12-01

The floor session (`BA-T48`, `docs/benchmarks/pool_owner_floor_pi4_20261130.md`) left four questions after #1581 merged. Rick ruled all four on 2026-12-01; this section records them and what was built.

- **The proof workers: three, a constant.** `PROOF_WORKERS` is 3, one of them the chain's alone. At the design load three halve the relayed lane's wait against two (2.6 s against 5.2 s on the floor device). It is not scaled by the cores: the embargo is derived from the relayed lane's wait on the floor device (`RV-Q1`), and a constant keeps that derivation true on every node. The contention with block validation is small: while the node is behind, relayed offers wait and are not judged, so the owner's workers are idle through a sync and compete only at the tip, one block at a time.
- **Malformed before fee.** The owner runs `tx_form` (the transaction's form, no signatures or proofs; `shekyl-chain-rules/src/validate.rs`) before the fee step, so a transaction both malformed and underpaying is refused as malformed. No rule moves: `tx_form` is the first thing the proof step runs. The reason that binds is the peer: with the fee first, a peer sending malformed transactions kept its session open by also underpaying. `tx_form` decompresses some points; that is not a proof and it is bounded, but it now runs on the owner's thread, so its worst case is measured on the floor device.
- **The per-source bound counts serialized bytes.** Bytes are exact and the same at every door. What a waiting offer holds in memory is bounded by a multiple of those bytes, and the multiple is an upper bound derived from the largest shape the door's parse and the message cap allow, not a measured average, with a test that fails if a parsed transaction exceeds it.
- **The flood proof's live half runs.** The door parses every transaction a session offers, on the session's own task, before the relay or the owner sees it (`shekyl-relay/src/owner/port.rs`, `NodeIntake::take` in `shekyl-node/src/pool_door.rs`): deserialise, re-serialise to compare, validate. That runs on the transport runtime that also answers handshakes and timed syncs (two workers, `shekyl-p2p/src/network.rs`). Holding a proof worker loads none of it; a flood loads it. The live half runs on the floor device in the same session as the measurements.

- **As built.** `PROOF_WORKERS` is 3 (`shekyl-mempool/src/owner/lanes.rs`). The owner's offer order is: the first reading, the duplicate answers, `tx_form`, the fee, the proofs, the second reading (`shekyl-mempool/src/owner/relayed.rs`, `take_offer`; `DAEMON_SUBMIT_VERDICT.md` §3). A form refusal is `Judged::Stateless`, step 1's verdict, so a peer's waiting offers go with it (A5). Because a form or fee refusal holds no worker, a pass of the relayed lane is bounded by `OFFERS_PER_SERVE` offers, after which the owner reads its inbox, chain first; that bound is seven, sized on the floor device from `tx_form`'s worst case against one relayed proof (22.45 ms against 174.4 ms; ledger row `pool_owner_offers_per_serve`). The tests that counted on one relayed proof at a time now fill every relayed worker first. The memory a waiting offer's parsed transaction holds is at most `PARSED_HELD_PER_CHARGED_BYTE` (4) times its charge (`shekyl-mempool/src/owner/lanes.rs`), derived over every shape the door's parse admits. The worst is a proof-less bond post at the holdings cap: 10,141 bytes holding 35,484 (3.50). A balanced post at that cap is 2.52, and every spend up to 22 inputs by 16 outputs is at most 1.31. Inside one varint width the ratio moves in one direction, so the cap is the top of the two-byte band. The wire reads a holdings list at exactly its count; grown by pushes, the proof-less post one past half the cap holds about 5.9 times. `shekyl-node/src/pool_door_tests.rs` walks every spend from one input to the input cap by two outputs to the output cap, an emission claim, and both bond-post shapes at the counts that can move the ratio — none, the largest list of one-byte shard ids, one past half the cap, and the cap — as the door parses them.

## 5h. After the floor findings: three rulings — RULED 2026-12-05

The floor session after the rulings above (`BA-T48`, `docs/benchmarks/pool_owner_floor_pi4_20261204.md`) left three findings. Rick ruled on 2026-12-05, read at dev `fe153f6243`: fix all three, in this order, in the relay lane.

- **F-C. The chain's messages queue behind offers.** Every door fed one inbox, read 64 messages at a time (`MESSAGES_PER_SERVE`), so a message from the chain waited behind every offer queued ahead of it: the first reconcile after a flood waited 565 ms on the floor device. The chain was served first only once its message had been read, which is not RV-4. Ruled: the node's own door gets a separate inbox, drained before the outside one every turn.
- **F-A. A flood while the node is behind starves new connections.** Under a 20-peer flood while behind, one new session in ten was not established within 30 s. The session's door parses each blob before the sender's per-source bound is charged (`shekyl-node/src/pool_door.rs`, then the charge in the owner's door), and while behind the relay gives the read permit straight back, so every blob is parsed as fast as it arrives, on the two transport threads that answer handshakes. A node that is behind is the one looking for new peers, so a flood that blocks its handshakes helps an attacker surround it. Ruled: charge the bound on the blob's length before parsing and drop anything over it unparsed; while behind nothing is judged, so a source's bound fills with its first message and every later blob costs only its read. The proof is the live flood again on the floor device, with every handshake answered while behind.
- **F-B. The per-block re-check grows with the whole pool.** About 6.6 ms per held entry on the floor device, every block; a pool at its genesis limit (about 2,800 design-load spends) would take about 19 s of the owner's thread per block. Every held entry goes through step 2 and the fee policy again (`shekyl-mempool/src/reconcile.rs`). Ruled: when a block extends the tip, re-check by lookup (drop what the block mined, what conflicts with its key images, and what has aged out of the reference window; re-run the fee policy only if the floor moved; bond posts and emissions in full every block); on a reorg, everything as now. **A design round first, in this record:** it lists every chain fact step 2 reads, by transaction kind, because a missed dependency would put an invalid transaction into this node's own template; the PR then proves, over the chain-forge chains, that the lookup re-check and the full one leave the same pool at every block.

- **As built, F-C.** The owner has two inboxes (`shekyl-mempool/src/owner/core.rs`, `Inboxes`; `doors.rs`). The node's door and the proof workers send to the node's; the outside doors and the operator's to the outside one. Before every message it takes, the owner polls the node's first, and it waits on both with the node's preferred (`crossbeam-channel`'s `select_biased!`, the channel `std::sync::mpsc` has been built on since Rust 1.67). A message from the node waits behind at most the one outside message being handled when it arrived. Each inbox has its own message type (`NodeMsg`, `OutsideMsg`), so an offer can only arrive through the outside inbox and the stop only through the node's. The owner ends when it is stopped, or when nothing can send to the node's inbox; an outside inbox with no sender left is read no more and the node is still served. What a message owes is paid when it drops: an offer's reply and its charge are owed together (`OwedReply`), the charge given back as the verdict is given, never after, so a caller that offers again on its verdict finds its bound free, and an offer dropped unanswered, in the lane, at a worker or left in the outside inbox when the owner stops, gives its charge back and is answered as a fault, and an outside door's one read in flight (`ReadLatch`) is released once the owner has built the read, before the answer is sent, or when the read drops unread, so a door that reads again on its answer, or after a stop, is never told its last read is still waiting.
- **As built, F-A.** A session's intake charges a blob's length to the session's bound before it parses it, on the session's own task (`shekyl-node/src/pool_door.rs`, `NodeIntake::take`; `Intake::reserve`, `Reserved` and `Charged` in `shekyl-mempool/src/owner/doors.rs`). A blob past the bound is ignored unparsed; a blob the parse refuses gives its charge back; a parsed one is offered under the charge already taken, which is its canonical length, since the parse requires its bytes to re-serialize to the blob. The charge is owned and reaches the owner only through the session's door (`OutsideDoor::offer_charged`), which the relay task holds; the parsed transaction holds the door weakly, so one whose door closed first is dropped and its bytes go back to the bound (#2113). The RPC's submit still parses first: its caller waits for each verdict on the RPC's own threads, so it does not load the transport's. The proof is the live flood on the floor device (`FLOOR_RUN_SHEET.md` §10): on 2026-12-05 every handshake and timed sync was answered while behind, the slowest handshake 239 ms against 1.8 s and one in ten unanswered before (`docs/benchmarks/pool_owner_floor_pi4_20261205.md`). F-C's first reconcile after a fee-refused flood took 18.7 ms there, against 272 ms.

## 5i. F-B: the re-check by lookup — design round, RULED 2026-12-05

F-B (§5h) asks for this round before anything is built. Every `path:N` here is read at `9142e32ed2` (#1634's head, on dev `fe153f6243`). `c` is the connecting height, the tip's plus one; a block that extends the tip moves it to `c + 1`.

### What a reconcile reads today

`Pool::reconcile` (`shekyl-mempool/src/reconcile.rs:66-131`) walks every held entry in the order the pool received it. An entry the chain holds leaves (`has_transaction`, :86). Every other entry goes through the whole door (`door::judge`, `door.rs:153-212`): step 1 with its prior pass, then `tx_against` at `TxSlot::Lone` over a `PoolView`, then `policy_form`. The `PoolView` answers one read differently from the chain: `has_key_image` answers the pool's map first (`view.rs:135-140`). That map is rebuilt during the walk, starting empty and gaining an entry's key images once the entry is admitted (`reconcile.rs:84`, :124). Before the reconcile, the owner asks every entry whether its step-1 pass still holds (`Pool::needing_step1`, `pool.rs:531-553`) and runs step 1 again for those whose pass does not.

Per entry, each reconcile makes these reads, by transaction kind. The pool holds three kinds (`TxClass`, `shekyl-chain-rules/src/rules/tx.rs:68-95`); a coinbase cannot reach it (H5 at `TxSlot::Lone`).

**Every kind.**

| Read | Key | Moves when a block extends the tip | Where |
| --- | --- | --- | --- |
| `has_transaction` | txid | true if the block mined it | `reconcile.rs:86` |
| the rule set, `rules(c)` | `c` | only at a schedule step; a change voids every step-1 pass (`holds_under`, `validate.rs:405-421`) | `owner/open.rs:37` |
| step 1's claim: `header_at(h)` for each `h` in `[c − 100, c − 5]`, matched by hash in memory | `c` | the claim is gone once the reference leaves the window | `door.rs:137` → `block.rs:597-622`; again in the pre-pass, `pool.rs:542-545` |
| the relay floors: `F(h)` for `h` in `[c − 5, c]`. `F(c)` reads `weights_window(c, 100,000)`, the tx volume (`block_at(c − 1)`, `block_at(c − 721)`), the parent's coins and `total_burned`; the other five read per-height records | `c` | `F(c + 1)` is new; the other five are the old window shifted by one | `door.rs:193` → `relay_floor.rs:52-100`, `rules/block_weight.rs:269-291` |

**A spend.** I7, then `judge_reference` with the spend's rows (`validate.rs:897-936`).

| Row | Read | Key | When a block extends the tip | On a reorg | Where |
| --- | --- | --- | --- | --- | --- |
| I7 | `has_key_image`: the pool's map, then the chain | each `ToKey` key image | true for the key images the block spends | either way | `rules/tx_against.rs:115-119` |
| I10 | `height_of` | the reference's hash | unchanged: an extension removes no block | none if the reference is disconnected | `tx_against.rs:256-264` |
| I11 | none; arithmetic on `(c, ref_height)` | — | "too old" once `c > ref_height + 100`, so the entry's last tip is fixed when it is admitted; "too recent" cannot newly fail, since the newest admissible reference only rises | a lower `c` can make it too recent | `tx_against.rs:319-342` |
| I12 | `root_at` | `ref_height` | unchanged while the reference stands (CEN-B5) | with I10 | `tx_against.rs:389-400` |
| I13 | `depth_at`, from `leaf_count_at` | `ref_height` | unchanged while the reference stands | with I10 | `tx_against.rs:440-451` |
| the claim's comparison | none; the pass's proven reference against I12's root | — | — | a mismatch is `Fault::Stale`, which fails the whole reconcile, not the entry (`tx_against.rs:876-899`; the pre-pass is what keeps it from arising) | |
| I14, I15, I16 | none in step 2: I14 and I16 run in `tx_form`, I15 in step 1 against the claim | — | — | — | `tx_inputs.rs:241`, :279; `proofs.rs` |
| M3 | the floors above | `c` | when the window's minimum rises | either way | `policy.rs:91-99` |

**A bond post.** I7 on its funding inputs, then `judge_bond_post` (`tx_bond.rs:270`), then J27, whose reads are a spend's I10-I13.

| Row (arm) | Read | Key | When a block extends the tip | Where |
| --- | --- | --- | --- | --- |
| J14 (Join) | `bond_record` | the persona | a mined join for the persona | `tx_bond.rs:331-335` |
| J15 (Join, compact set) | `last_settled_slash_epoch`, `final_close_height` (a `block_at` search), `r_market`, the age at the parent | the shard, the parent, the global watermark | the parent moves every block; the watermark at a slash pass | `tx_bond.rs:383-409` |
| J13 (Release) | `bond_record` → its spend key | the persona | a change to the record | `tx_bond.rs:424-438` |
| J16 (Release) | `bond_record`, `issued_draws` or `support_issued` over the cooldown's epochs, each read whole and filtered by persona | the persona, the epochs | a draw, an epoch boundary | `tx_bond.rs:491-623` |
| J18 (Reinstate) | `bond_record` | the persona | a change to the record | `tx_bond.rs:463-465` |

**An emission claim.** I7 on its fee inputs, then J21 (a spend's I10-I13), then `judge_emission_claim` (`tx_emission_against.rs:613-652`).

| Row | Read | Key | When a block extends the tip | Where |
| --- | --- | --- | --- | --- |
| J25's window | none; the claimable floor at `c` | the cited epochs | at an epoch boundary | `tx_emission_against.rs:453-468` |
| J23 | `bond_records` (the whole table), `budget`, `sigma_work`, `served_at` for every persona in the table, the closed shards and each one's close height | the cited epochs; nothing from the transaction for the table | when any record changes | `:141-241`; `close.rs:582-628` |
| J25 | `bond_record` → its claimed epochs; the claim check at `c` | the persona, `c` | another claim by the persona; every block | `:507`, :547-552 |
| J25 | the backing membership proof and the auth signature, **verified inside `tx_against`** | the reference's anchor, the bytes | not at all; they are re-verified on every reconcile, outside the step-1 pass | `:555-565` |

A bond post's and an emission's reads are not all keyed by the transaction: the global watermark, the whole bond table, whole-epoch draw lists and the shard-close searches move without the transaction being named. A block-level slash pass can change a persona's record with no transaction naming it. This is why §5h keeps them in full every block, and the round keeps that.

### Two findings before the design

**The cost the floor device measured is mostly reads that depend only on the tip.** Each entry re-reads, per reconcile, the 96 headers of the reference window, twice (once in the pre-pass, once in the door), and the six relay floors. `F(c)`'s median reads up to 100,000 `block_info` rows (`weights_window`), the same rows for every entry. The 6.6 ms per entry (§5h) was measured on a short regtest chain, so on a chain past 100,000 blocks the per-entry cost would be larger than §5h's projection, not smaller: a reading of the reads, not a measurement. The Step 0 rulings already say "the floors are read once per tip, not once per offer" (§5b); the relayed lane's first reading keeps that (`owner/relayed.rs:50-64`, `floors_at`), and `door::judge` does not, for the reconcile, the fresh walk (`pool/fresh.rs:112`) or an admission's second reading.

**An emission re-verifies two proofs every block.** J25's backing proof and auth signature run inside `tx_against`, so the step-1 pass does not cover them, and §5h's "emissions in full every block" re-verifies them for every held claim at every block. Their operands are the reference's anchor and the transaction's bytes, which do not change while the reference stands.

### The design

**1. Read per tip once.** `door::judge` takes what depends on the tip alone from its caller instead of reading it: the connecting height, the floors, and the reference window's headers as a map from hash to height and root. The reconcile, the fresh walk and the admission read them once per tip, as the relayed lane does. Step 1's claim for an entry becomes a lookup of its reference's hash in that map (`ReferenceClaims` built from the window once, then selected per transaction); the pre-pass uses the same map. This changes no verdict: the same reads at the same tip, made once. It applies to the full re-check too, so a reorg and the bond posts and emissions get it.

**2. The re-check by lookup, when a block extends the tip.** The follower knows what it committed. `NodeDoor::tip_moved` carries it: `Extended { parent, blocks }`, each block its txids and the key images its transactions spend, or `Other` for a pop or a switch. The connector has every one of these in hand at the commit; the owner reads nothing for them.

The owner takes the lookup path when all of these hold, and the full re-check otherwise:
- the message is `Extended`, and `parent` is the tip the pool was last judged at (`Pool::judged_at`, `pool.rs:504`);
- the rule set at the new `c` is the rule set at the old one (`rules(c)`; a schedule step re-runs step 1 for every entry, so it goes in full);
- every spend held has a step-1 pass (an entry planted without the door has none).

The lookup path, for the spends:
- **Mined.** Every txid in the blocks that the pool holds leaves, as `Removed::Mined`.
- **Spent by the blocks.** Every key image the blocks spend is looked up in the pool's map (`KeyImages::spender`, `view.rs:39`); its spender leaves, as a refusal under I7. The map holds one spender per key image (`view.rs:28-31`), so removing entries never exposes a conflict between two held spends.
- **Aged out.** A new index, by reference height, keyed at admission (the height I10 read). Every entry whose reference is below `c − 100` at the new `c` leaves, as a refusal under I11, without step 1 being run again. Today the pre-pass re-verifies the signatures and range proof of an aged-out entry before I11 refuses it (`pool.rs:542-545`, then step 1 without a claim).
- **The fee.** The floors at the new `c` are read once. If the minimum moved, `policy_form` runs for every held spend: it reads nothing but the floors and the transaction, so it costs arithmetic per entry. If the minimum fell, nothing is refused, since M3 compares the fee with `quantize(weight × min(floors))` and that rises with the floor (`shekyl-economics/src/relay_policy.rs:128-136`); the run is kept for the equivalence, not skipped.
- **Unchanged, and why.** I10, I12 and I13 read records at `ref_height`, which an extension cannot remove. I11 "too recent" cannot newly fail. Step 1's pass holds: its rule set is unchanged and its claim, the reference's hash, height and root, is unchanged while the reference stands in the window. M4 and M5 read only the transaction.

Bond posts and emission claims go through the full re-check every block, as §5h rules, with design point 1's reads.

The lookup keeps the order the full re-check has: entries leave, none is admitted, and the key-image map loses exactly the leavers' images.

**3. Reorgs.** A pop or a switch sends `Other`, and the owner runs the full re-check, as now. The switch's returned spends are offered again as today.

### The proof

The PR proves, over Chain L (`CHAIN_FORGE.md` §4: 5,179 blocks, 836 transactions, five alternative branches, a join, a reinstate, a release and emission claims), that the lookup path and the full re-check leave the same pool at every block. One test replays L block by block into a store. Before each block it offers the pool the transactions of the next blocks and of the alternative branches, so that each block mines some held entries and conflicts with others. At every block it runs both re-checks on two copies of the pool and asserts the same held set, the same key-image map, the same reference-height index and the same removals with the same reasons.

The test asserts its subject (rule 47): over the replay, each removal cause happens at least once (mined, spent by a block, aged out, refused for the fee after the floor rose), as do the full path's triggers (a switch, a schedule step if L has one, a bond post and an emission held across a block). A cause L does not produce is added by the test's own spender. For example, a respend of a held entry's key image mined by another transaction gives an unmined conflict. A red edit shows the test bites: the lookup path left without the aged-out sweep fails at the first reference that ages out.

The floor device measures the reconcile after the change at the design load, as §5h measured it before.

### Rulings

Rick ruled all three as recommended on 2026-12-05.

- **RV-Q2. Read per tip once (design point 1), in this PR — RULED: yes.** It is the larger part of the measured cost, it changes no verdict, and it fixes the second reading's departure from §5b. Ruled: in the F-B PR, as its first commit.
- **RV-Q3. The connector tells the owner what it committed — RULED: the message.** `tip_moved` carries `Extended { parent, blocks }`. The other way is a new chain read of a block's txids and key images, which the owner would make for every block. Ruled: the message, since the connector holds the block already and the read would be one more surface on the store.
- **RV-Q4. An emission's two proofs — RULED: keep the result.** Keep J25's backing proof and auth signature re-verified every block, as §5h's "in full" does today; or keep their result with the entry while the reference's anchor stands, as step 1's pass is kept. Ruled: keep the result, keyed by the anchor, in the F-B PR; the full path then re-reads the archival facts every block but verifies no proof again.

### As built (F-B, #1636)

**RV-Q2, design point 1.** `door::AtTip` is the tip's facts, read once per tip from one view: the tip, `c`, the rule set, the claim of every header in CEN-I11's window (`ReferenceClaims::in_window`) and the relay floors. `door::judge` takes it and refuses one read at another tip (`DoorFault::TipMoved`). The owner keeps one `AtTip` until the tip moves, and the reconcile, the fresh walk, the carried bodies and the relayed lane all judge against it. The pre-pass (`Pool::needing_step1`) reads the same claims and makes no chain read.

**RV-Q3, design point 2.** It is built differently from the text above in four ways:

- **The message is the connector's.** The follower does not know what was committed; the connector holds each block when its write commits. So `TipChange` is its own message, sent before the tip is published (`NodeDoor::committed`), not a field of `tip_moved`. `Extended` lists each block's tip, its parent and the key images its transactions spend; `Rewound` covers a pop or a switch. `Connector::tip_moved` takes the change, so each of its four call sites names which one it is.
- **The pool keeps a ledger.** `committed.rs` holds the blocks told since the last *finished* reconcile, not `judged_at`, which admissions move. A reconcile looks up only when all of these hold:
  - every block from that reconcile's tip to its own tip was told, parent to child;
  - every admission since was at a tip on that path;
  - no `Rewound` came;
  - the ledger is within CEN-I11's span (95 blocks), past which no spend judged at its base still stands.

  A block the pool was not told of, a pop, or an admission off the path sends every entry to the door until a reconcile finishes.
- **The door rejudges each held entry.** `door::rejudge` is the one admission. A held spend whose kept pass stands on the extension is kept, as the entry's own `Kept`, with only the policy run at the new floors (`StatelessPass::stands_on_extension`: an ordinary spend whose standing pass still carries the reference it was verified against) and no block on the way spent one of its key images. A step 1 planted for this round is not that question: an entry planted with no pass has nothing that stands and takes the three steps, and a planted result does not override a pass that stands at this tip. Every other entry is the door's three steps, so every refusal is the door's own: a mined spend (its key images were spent), a double spend (I7), an aged-out spend (I11). There is no txid set; a block that mines a spend spends its key images. A schedule step needs no separate check, because no pass holds under another rule set. Bond posts and emission claims go through the three steps every time.
- **No reference-height index.** An aged-out spend no longer stands, so it goes to the door, which refuses it at I11. Its step 1 is not run again on the way (*Aged out*, below).

`Reconciled::recheck` says which path ran (`Recheck::Door`, or `Lookup` with the count that stood). The follower logs it.

**The proof, as built so far.** `pool_lookup_tests` runs over real spends with the production wiring: the connector tells the owner, and the owner reconciles. One block mines a spend and a rival of another, and pushes a third's reference out of the window. The owner's lookup and a pool never told of the block, judged at the door, decide the same entries for the same reasons (Mined, I7, I11, and one kept by lookup) and hold the same entries and key images. An untold block and a pop each send every entry to the door. A told block after a door reconcile is looked up again. `committed_tests` pins the ledger's conditions one by one. Each condition, the spent-image check, and the connector's send have a red edit that fails.

**A fee refusal after the floor rises.** No regtest chain raises its relay floor, so neither the scenario nor Chain L can produce this cause. A probe mining 400 empty blocks moved the floor once, from 23,210 to 23,209. Listing eight spends in one block left it at 23,210 for the next twelve. The reason is in the floor's correction `C = (1−σ)·M_r/(1−b)`: the release multiplier `M_r` is clamped below at `release_min` until the volume window averages 0.8 of the 50-a-block baseline, and Chain L's 836 transactions over 5,179 blocks are a small fraction of that. So the floor only falls, with the base reward. The lookup's policy arm is bitten through a test seam instead (`owner-test-seams`: `AtTip::with_floors`, and `CommittedBlock::listing`, which tells a pool the test drives of a block without the connector). Two real spends are held, one paying the floor and one paying twice it. One block listing neither is told, and both pools reconcile at twice the recorded floors. The lookup judges both (`Lookup { stood: 2 }`) and its policy refuses the first at CEN-M3, as the door does. The red edit, a rejudge that skips the policy, keeps the refused spend and fails.

**Over Chain L.** `pool_lookup_chain_l_tests` replays L's corpus through the ingest service, its connector, fork choice and switches, with two pools: one told of every block the chain connected, one never told. Both are reconciled at every tip the chain moves to and must hold the same entries and key images and remove the same entries for the same reasons. Each pool is offered what a node's pool is: a block's listed transactions before it arrives, and after a switch or a pop the bodies the demoted blocks listed. A census of the corpus showed why the proof's plan to offer the next blocks' transactions early could not work: each of L's transactions references the newest block CEN-I11 admits for the block that lists it, so none is admissible a block earlier, and no two of them spend one key image. So L itself produces mined entries, a switch's returned body standing on the lookup across 91 told blocks, and that body's reference ageing out (CEN-I11). The test is its own spender for CEN-I7: a rival of the first coinbase spend L lists after the pools open, built by the regtest harness wallet that mined L's coinbases and held before the block that lists the spend it rivals. Over the whole corpus (5,179 blocks, five switches) the pools agreed at 5,173 lookup reconciles and six door reconciles, with 830 mined, one I7 and one I11. The proof-of-work is the harness's free longhash, its clock at each arriving block's time: L is forged at difficulty one and the pools never read a hash. Under the production hasher, one arrival at a time, the replay took 76 minutes on a build VM; under the free longhash it takes two and a half on a workstation. The red edit, a lookup that ignores the key images the told blocks spent, keeps a mined spend and fails at the first block that mines a held entry. The replay's figures are compared only at `Lookup` reconciles against a pool that reported `Door`, and none is compared against a reference-height index, which the build does not have.

**Aged out.** Before this, the pre-pass ran step 1 again for an entry whose reference had left the window: its signatures and range proof on a worker, about 194 ms each on the floor device, before the door refused it at I11. A spend that references the oldest block the window admits ages out about five blocks after it is admitted and is never mined, so its sender never pays its fee. Filling the pool with such spends doubled the proof work each one cost, for nothing. Step 1 verifies a proof only against a claim, and every other row it runs reads the transaction alone. So with no claim for the reference, step 1's verdict is the kept pass's, without its reference and without the proof's row. The validator says so: `StatelessPass::standing_under` returns the kept pass while it holds, that pass without its reference when the reference has no claim now, and `None` when step 1 must run (a moved claim, another rule set). `judge_lone_stateless`, the pre-pass (`Pool::needing_step1`) and the relayed lane's second reading (`Owner::apply`) all use it. The refusal is `door::rejudge`, in its order: mined, then CEN-I7, then I10 or I11 from `tx_against`. This holds on every path, a lookup, a door reconcile, a pop or a switch, with no arithmetic on heights in the pool. `pool_lookup_tests` holds the kept pass's reading equal to a fresh step 1 without the claim, and counts no step 1 run on the owner's workers for the aged-out spend. The red edit, the pre-pass back on `holds_under`, runs one and fails.

**RV-Q4, an emission's two proofs.** J25 mints a fact, `EmissionProofs`, once its backing proof and its auths have verified. The fact is keyed by everything the two read: the transaction's hash, the rule set, the network, the reference's anchor (CEN-I12's record) and the declared depth CEN-I13 admitted. The door's step 2 is `judge_lone_against`, which is `tx_against` at `Lone` handed what the pool kept. It returns the rows and how J25 stood (`ClaimProofs::Verified` or `Kept`). The pool keeps the fact beside the entry (`door::Kept`, its step-1 pass and the fact). At every later judgement J25 still runs its window, CEN-J23's gathers, the claimant's record and its claim check, and it skips the two verifications only when the kept fact is the one it would mint. A schedule step changes the rule set, so the fact is void, as step 1's pass is. Template selection hands J25 the same fact. `validate` and `tx_against` pass none, so a block's claims are verified in its own judgement. `Reconciled::claims_kept` counts the claims judged on a kept fact, and the follower logs it. The test is in `scenario_emission_tests` (`#[ignore]`d, minutes of proofs, nightly). On a real claim at its connecting tip, the first judgement verifies, and the second, handed the fact, keeps it. A second claim for the same terms, handed the first claim's fact, is verified. The claim judged on another network, handed its own fact, is refused at J25. A pool admits the claim and reconciles it twice, and each reconcile keeps its proofs. The red edits are J25 ignoring the kept fact, the key without the transaction's hash, and the key without the network (step 2 then admits the claim on the other network). On one chain the anchor and depth follow from the hash: the reference and the depth are in the transaction's bytes. They are in the key because they are what the proof reads.

**On the floor device** (`docs/benchmarks/pool_owner_floor_pi4_20261205_fb.md`, 2026-12-05 at `0c6edb39e9`). A reconcile at a told tip costs about 0.37 ms for each held spend it looks up, against §5h's 6.6 ms an entry at the door: with the design load's 28 held, 10.6 ms against 186 ms, and, scaled from those 28 rather than measured, a pool at its genesis limit (about 2,800 such spends) about 1 s of the owner's thread a block against about 19 s. A pop or a switch still sends every entry to the door; that cost was not read in the session, and it is below §5h's 6.6 ms an entry by the tip's reads the door now makes once per tip. The relayed lane's last spend waits 2.49 s at three workers with the pipeline idle and 2.50 s busy, against 2.67 s and 2.70 s.

## 6. Wargame

| Risk | Answer |
| --- | --- |
| Garbage proofs from many addresses | Each closes its session at the first one. The peer lane sheds; sessions, the chain and own offers are untouched. |
| Many sessions, each taking its turn | The attacker's share of proof work is its share of sessions. The session ceiling is the bound. Not closed. |
| A tip change waits behind peer offers | The chain's lane is served first. |
| A proof finishes after the tip moved | The owner re-checks the claim when it applies the result and re-runs the proof only if the claim moved, as today (`shekyl-mempool/src/door.rs` at `6e46f31cc7` (lines 23-27)). |
| Reads flood the owner | A read costs the owner a hand-off of shared data, and an outsider's reads take turns in the outside lane. The chain's reads are served first. |
| The pool file faults | There is no file (§5c): nothing to fault, nothing to retire. A chain-read fault is handled as before. |
| Probing what this node holds by timing | Closed for peers by §4. For the RPC, kept closed by RV-7, and after the proofs by §5f: an offer that is, or conflicts with, an entry held unshown is judged against what its caller may know and walks as a fresh offer does. |
| Probing through a conflict: a spend over a key image this node's stem entry spends | Closed by §5f: a caller who may not know is judged without the stem entry and told what an admission is told; the operator is told the conflict. |
| Probing by what follows a submission: an RPC caller that is also this node's peer | **Not fixed** (§5f). A fresh submission is stemmed out afterwards and a concealed offer sends nothing, so an adversary that is both may notice the difference. |
| The owner's thread dies | A defect. The daemon aborts on a panic (`panic = "abort"`), so nothing outlives it. |

## 7. The privacy cost, stated

A stem refused at a full peer lane is not relayed onward by this node. The sender's embargo fires and it re-stems or broadcasts, so that stem is shorter. An attacker who keeps a node's peer lane full shortens stems through it. **The claim that followed here, that it learns nothing about who originated them, was wrong** (the relay lane, §5a): with operator priority and a shared lane that refuses, the node's own stems are the ones that keep flowing. A1 removes both. Under A1 a source over its own bound loses only its own newest offer, and the operator's offers take turns with the rest. Serving stems ahead of broadcasts would reduce this and is not proposed: it is a category of difference in how a node behaves.

## 8. Against the link layer

When the link layer lands, a delivered message owns its charge until its owner drops it (WSZ-3). An offer waiting in the peer lane is that. The lane's bound and the session's share (WSZ-4) become one figure. This round builds on the current wire and does not wait.

## 9. Not yet read

- `DAEMON_SUBMIT_VERDICT.md` §5 to §10, against RV-6. §3 and §11 are read.
- Resolved: the span's proof step (`shekyl-chain-ingest/src/span.rs` at `6e46f31cc7` (lines 1095-1134)) prepares bodies a block returned to the pool. It is pool work and becomes offers on the chain's lane.
- For the ownership report, not this round: block forming runs inside the hash budget, sized to the cores (`shekyl-node/src/lib.rs` at `6e46f31cc7` (lines 304-308)); the owner's proof workers are in addition. One processor budget across owners is that report's question.
- `select_admitting` and the producer's use of the pool across a template build (`follower/mod.rs:768`).
- The dev levers that reach the pool through its lock (`pool.rs:580`, `:650`).
- The order of checks inside `stateless`, and whether the cheapest run first.
- Floor-device figures: they wait for the CEN-I4 lane's 128 cells.
