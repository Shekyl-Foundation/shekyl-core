# One owner for each piece of shared state: the ownership round, Round 0 (`OW-`)

**Status:** RULED. The direction is ruled: "the structure and ownership
report" is the structural lane's last act (Rick, 2026-12-11). On 2026-12-12
Rick ruled `OW-R1` to `OW-R6` (§5), changing five of the six proposals, and
then `OW-R7`, one processor budget across owners, which makes `OW-R3`
final. The three defects in §4 are fixed in #1813.

**Read at:** dev `d156609ba5` (2026-12-11) for §1 to §4 and §6; dev
`e90786780e` (2026-12-12) for §5, `OW-F3`'s permit and the thread table;
dev `54d358b8d1` for `OW-R7`'s ruling.
Every `path:N` is at the commit of the section it is in, relative to
`rust/` unless it names another root.

**Scope, as read.** Every piece of mutable state that more than one task or
thread reaches, in the node (`shekyld` and the 92 first-party crates it links)
and in the wallet (`shekyl-cli`, `shekyl-wallet-rpc`, the `shekyl-engine-*`
crates, and the GUI wallet as an embedder of the same engine). For each: who
holds it today, whether it has one owner, and where its owner runs. The
round's product is a build order, one package at a time. Tests,
benches and harness files are out of scope. If "structure" was meant to cover
more than where each owner runs and how it stops, the scope line is the
place to say so.

**Identifiers:** `OW-F*` findings, `OW-Q*` the decisions put to Rick, `OW-R*`
his rulings when they come. Registered in
[`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md) §2.

**Decision authority:** this document records rulings; Rick rules.

## 1. What is already ruled

The round does not start from nothing. Five records already say what an
owner is, and this round applies them; it does not re-pose them.

| Record | What it rules |
| --- | --- |
| `V3_WALLET_DECISION_LOG.md`, 2026-04-27, *Engine architecture: actor model with staged migration from composition* | The engine is actors with private state reached by typed messages. Stage 2 (`KeyEngine`) and Stage 3 (`StakeEngine`) are built. Stage 4 migrates `LedgerEngine`, `RefreshEngine`, `PendingTxEngine`, `DaemonEngine` and `PersistenceEngine`, one at a time. `KeyEngine` "never reveals raw keys outside its own task". |
| The same log, 2026-04-27, *Engine binary boundary: pure message-passing over shared handle* (Path B) | Stage 4 removes the `Arc<RwLock<Engine>>` at the RPC boundary: per-engine concurrency is the mailbox, with no shared lock around the engine. Mailboxes are bounded, and each actor's rustdoc states its bound. |
| [`CURVE_TREE_CLIENT.md`](CURVE_TREE_CLIENT.md), the one-owner rule | "A resource whose release matters has exactly one owning actor; others reach it by message, never by a shared handle; and the owner's stop is awaited." |
| [`POOL_OWNER_ROUND.md`](POOL_OWNER_ROUND.md) `RV-5` | Reads are messages answered with shared immutable data. A published copy of the state was refused: "essentially the same thing, but doesn't go stale". |
| [`P2P_3_REMNANT_CUTOVER_BRIEF.md`](P2P_3_REMNANT_CUTOVER_BRIEF.md) rule 4 | One writer per state in the p2p layer: the board, the session layer; gray and white, `Peerlist::apply`; the sync state, the sync owner; relay state, the relay zone; the pool, the mempool. |

A sixth record admits a second shape. [`RANDOMX_CACHE_ACTOR.md`](RANDOMX_CACHE_ACTOR.md)
§5 rules the hasher as a pure state machine (`core.rs`, no clock, threads or
I/O) that the crate's shell "runs under one lock". Its callers block on their
own threads for a lease (`shekyl-hasher/src/lib.rs:390`). That is an owner
by every test above except "reached by message". `OW-R1` admits it, on the
condition that its core returns every wake as a command.

## 2. The node

### 2.1 Owners in place

| Owner | Owns | Inbox | Runs on |
| --- | --- | --- | --- |
| Connector (kameo) | The chain store's writer and the tip watches | unbounded (`shekyl-chain-ingest/src/service.rs:1257`) | The node runtime |
| Pool owner | The pool, its lanes and jobs | two unbounded inboxes (`shekyl-mempool/src/owner/core.rs:675-676`). Outside transaction offers are charged per source in bytes; the node's messages and the operator's reads and flushes are not (`shekyl-mempool/src/owner/doors.rs:335-439`) | Its own thread, plus proof workers it alone feeds |
| Sync owner | The one sync `Model` | unbounded (`shekyl-chain-sync-runtime/src/port.rs:68`); each peer message holds its session's permit (`OW-F3`) | Its own one-worker runtime |
| Relay owner | Zone, sessions and their pool doors, the batches with the pool, refill | one unbounded inbox, each kind bounded where it is sent: a batch carries its session's permit, so a session has at most one in the inbox (package 8); reads on a channel of their own, bounded at 64, where a reader past that waits on its own task | The transport runtime |
| Session (one per peer session; added 2026-12-26, package 12) | The session's link state: the receive side and its request table, the send scheduler, the ids it gives, and the places it mints | bounded, `SESSION_INBOX` (31), counted from the tokens that can be out at once; a full inbox closes the session as this node's fault (`InboxOverrun`, close kind 28) ([`SESSION_OWNER_ROUND.md`](SESSION_OWNER_ROUND.md), `LO-3`) | The transport runtime, one task a session |
| Timing engine | The timer `Engine` | unbounded (`shekyl-timing-engine/src/service/mod.rs:431`) | Its own thread |
| Hasher | Every RandomX cache | none: a monitor over the pure core (§1) | A builder thread; callers wait on their own |
| Tor supervisor, node Tor layer | Managed Tor's state; the node layer's facts | an unbounded queue and cells | The signals runtime, one worker |
| Tor control client (kameo) | The control socket | bounded, 64 | The supervisor's runtime |
| Log writers | One sink each | bounded; drops when full | A thread per sink |

### 2.2 State that more than one task writes

| State | Declared | Writers | Owner named |
| --- | --- | --- | --- |
| The dialer's `Shared`: lists, attempts, in-flight table, tallies | `shekyl-dialer/src/owner/mod.rs:211` | The per-connector owner threads, session-layer hooks on session tasks, attempt tasks, the ban-feed drain and `store_addresses`: about 30 sites in five kinds of task | The module calls itself "the owner"; the state is shared all the same, against `RC-Q` rule 4 |
| The relay's `Held` and `Doors` | `shekyl-relay/src/owner/port.rs` at `8d44a89028` (lines 53, 57) | The port on session tasks; the relay actor; a batch is locked from the pool owner's callback | The relay task alone, with no lock: package 8, built in #2113 |
| The session's link state (added 2026-12-26) | `shekyl-p2p-session/src/link.rs:147-153` at dev `5f4c56be14` | The session's task, every `SessionHandle` caller (the relay actor, chain sync's owner, the pool owner's thread, spawned tasks) and the harness probe, under one `Mutex` (`LO-F1`) | The session's task alone, with no lock: package 12, built in #2088 |
| The socket table | `shekyl-transport-layer/src/admission.rs:462` | Accept tasks, dial paths, the session layer, RPC ban verbs, ban expiry | "The socket table" |
| The link budget | `shekyl-capped-stream/src/gate.rs`, a process-wide `LazyLock` | Every reader and writer task; the network's start; the RPC's `option set` | "One node's budget" |
| The ingest's postings, fault and admission bound | `shekyl-chain-ingest/src/follower/mod.rs:308`, `service.rs:625`, `:837` | The follower, the sink thread, the door, any service task that faults | "The service owns the map" (postings only) |
| The RPC channel's session index | `shekyl-rpc-channel-server/src/sessions.rs:38` | Connection tasks on drop; enrollment | none |
| The node's slots (facts, pool, door) | `shekyl-node/src/lib.rs:258-261` | RPC handlers clone out; the node's stop clears | The comment: the guard covers only the swap |

The miner's job board, its found-block mailbox and the drain gate are
monitors of the hasher's kind, each with one documented job
(`shekyl-miner/src/job.rs`, `found.rs`, `drain.rs`).

### 2.3 Findings

- **OW-F1. A store read and an enrollment write run under shared locks.**
  - `Admission::bound` reads the store under its lock on a cache miss (`shekyl-chain-ingest/src/window.rs:171-185`). Several tasks reach it through `Door::reserve`.
  - Enrollment store get, put and remove run under the RPC channel's session index (`shekyl-daemon-rpc/src/channel/mod.rs:316`). A closing connection's `Session::drop` waits behind them (`shekyl-rpc-channel-server/src/sessions.rs:139`).
- **OW-F2. The connector commits to redb inside an async handler** on the node runtime (`shekyl-chain-ingest/src/connector.rs:697`). The pool owner's own thread (`RV-3`) is the shape that avoids this.
- **OW-F3. Eight of the node's inboxes are unbounded channels, and only some of what fills them has a bound** (§2.1). The eight: the pool's two, and those of the connector, the sync owner, the relay owner, the timing engine, the Tor supervisor and the node's Tor layer. Path B rules "bounded mailboxes with backpressure, sized per-actor". Two upstream bounds exist. The pool states its charge at its outside door; the session permit is stated in the session layer, not at the inboxes it holds:
  - **The session permit.** A session hands owners one message, and reads its next frame only when the owner drops that message's permit (`SESSION_QUEUE_DEPTH = 1`, `shekyl-p2p-session/src/layer.rs:43`; `Taken` at `owners.rs:38`). Every peer message to the sync owner carries one: claims and sync messages (`shekyl-chain-sync-runtime/src/port.rs:81`, `:96`). So do the relay owner's refill answers (`shekyl-relay/src/owner/port.rs:293`). A transaction batch keeps its permit until the pool has answered every blob in it (`shekyl-relay/src/owner/port.rs:220-275`). A complement request is answered on the session's own task while its permit is held (`shekyl-relay/src/owner/port.rs:277-291`): it asks the pool owner what it shows, a read on the pool's node inbox (`shekyl-node/src/pool_door.rs:89-90`, `shekyl-mempool/src/owner/doors.rs:368-370`), and waits for the answer, so one session has at most one such read in the pool's inbox. **Changed 2026-12-26 (package 12, `LO-4`):** the read is a question the pool answers later, and the answer goes to the session through its inbox; the session no longer waits. One session still has at most one such read, since it has one 2010 to answer at a time. **Changed 2026-12-27 (package 8):** a batch's permit travels with it to the relay task, which keeps it until the pool has answered the batch while the node is synchronised, and gives it back in the step that takes the batch while the node is behind; a refill answer's goes back at once.
  - **The pool's byte charge.** Outside transaction offers are charged per source in bytes and refused past the source's budget (`shekyl-mempool/src/owner/doors.rs:202-206`, `:244-307`). While the node is behind, the relay gives a batch's permit back at once (`shekyl-relay/src/owner/port.rs:258`), because the block the node waits for may be that session's next frame; each transaction still passes the pool's door and its charge.

  What no bound holds:
  - **Session open and close.** Each posts one small message to the sync owner and the relay owner, with no permit (`shekyl-chain-sync-runtime/src/port.rs:104`, `:108`; `shekyl-relay/src/owner/port.rs` at `8d44a89028` (lines 301, 307)). A peer pays a full handshake for each, so the exposure is rated low.
  - **What is not from peers.** The pool's node messages and the operator's reads and flushes have no bound stated, and neither do the relay owner's sends from the pool and the node. The connector's inbox (the ingest's follower and door), the timing engine's (every owner that arms a timer) and the Tor supervisor's and node Tor layer's (internal events) are not traced. Package 9 traces each (`OW-R4`).
- **OW-F4. One wake is left to a caller; the dialer's bell is left to each of its methods.**
  - The node's sync forwarder must pass every sync change to `pool.set_behind` (`shekyl-node/src/open_network.rs:196-204`). Nothing else tells the pool.
  - The dialer rings its bell inside every method that changes `Shared`: five sites (`shekyl-dialer/src/owner/judging.rs:73`, `flight.rs:591`, `mod.rs:342`, `:648`, and the closure at `judging.rs:198`). A new method that forgets it leaves the owner loops asleep. That is the shared-state shape package 7 removes.
  - Already inside one method each, so no caller can forget: the ingest's stop sets its flags and wakes the hasher (`Shared::request_stop`, `shekyl-chain-ingest/src/service.rs:673-677`); the executor's stop does the same (`shekyl-chain-sync-runtime/src/executor.rs:121-124`); and `ranked_now` asks for a ranking and waits for it (`service.rs:684-694`).

  What is left is the class `RANDOMX_CACHE_ACTOR.md` §1 names: correctness that rests on someone remembering.
- **OW-F5. One request per RPC connection holds a tokio mutex across a blocking submit** (`shekyl-daemon-rpc/src/submit/mod.rs:146-147`). It is documented ("one at a time"). It is listed because under `RV-` the submit is already a message to the pool owner.

## 3. The wallet

### 3.1 Owners in place

| Owner | Owns | Inbox | Runs on |
| --- | --- | --- | --- |
| `KeyActor` (kameo) | The keys blob | bounded, 64 | The ambient runtime (`shekyl-engine-core/src/engine/key_actor.rs:465`) |
| `CurveTreeActor` (kameo) | The curve-tree client; the one writer of spend readiness | bounded, 64 | The ambient runtime (`curve_tree_actor.rs:889`) |
| `StakeEngine` (kameo) | Persona bundles, the active slot, the key-image watch cache | bounded, 64 | The ambient runtime |
| `BodyStoreActor` (kameo) | The body store | bounded, 64 | Its own runtime (`stake_engine/body_store_actor.rs:73`) |
| Tor control client and its supervisor | The control connection and the Tor child | bounded, 64 | The ambient runtime |
| Tasks: refresh producer, P-scan, cadence, body-store runner, serving | One attempt's result; the P-scan cursor; leg slots; reconcile state; p-host and Tor | cancellation tokens, watches | `tokio::spawn`; the refresh and P-scan tasks hold a strong engine `Arc` |

The bond, stake, unstake, claim, release, drain and holdings facades own
nothing: they are functions over the shared engine.

### 3.2 State that more than one task writes

| State | Declared | Writers |
| --- | --- | --- |
| The whole `Engine`, in `Arc<tokio::sync::RwLock<_>>` | `shekyl-wallet-rpc/src/tenant.rs:36`; the GUI's own copy of the type, `shekyl-gui-wallet` `src-tauri/src/engine_session/mod.rs:45` | About 70 sites. The lock is "the caller's responsibility" (`shekyl-engine-core/src/engine/mod.rs:588-595`) |
| `LedgerState`, a std `RwLock`, shared by `Arc` between the engine and the pending-tx engine | `local_ledger.rs:178`; `transfer/engine.rs:156` | The refresh merge (`merge.rs:233`), the scan floor (`scan_floor.rs:219`), RPC handlers (abandon, note, payment requests, first stake), the cadence submit tick (`transfer/trait_impl.rs:183`), the P-scan task's slot retirement (`bond_due.rs:609`) |
| `PendingTxState`, a std `Mutex` | `transfer/engine.rs:176` | RPC build, submit, discard and resend; the cadence watchdog |
| The wallet file's cached bytes and lock | `shekyl-engine-file/src/handle.rs:251` | Every save, from every task |
| The submit driver | `mod.rs:755` | The cadence tick and an RPC resend (`held_sends.rs:295`) |
| The serving slot | `cadence/mod.rs:170` | Adoption, the liveness leg and teardown (`cadence/serving.rs:89`, `:132`) |
| The tenant slot, the shard alarms | `shekyl-wallet-rpc/src/server.rs:153`; `body_reconcile.rs:129` | Several RPC handlers and engine tasks each. No design doc names either |
| The pending-post gate and the store behind it | `pending_post_gate.rs:82`; `pscan/pending_store.rs:117` | The stake engine's services, the persona scan's dispatch tick, the claim, drain and release seams, the release leg and the acknowledgement. Its owner is the stake lifecycle owner ([`STAKE_LIFECYCLE.md`](STAKE_LIFECYCLE.md), `SLO-`) |

`LocalLedger`'s own doc already says Stage 4 retires it
(`local_ledger.rs:174-176`).

### 3.3 Findings

- **OW-F6. The claim reroute through the key owner has no production caller.** **Closed** (2026-12-24, `OW-R5` package 1).
  - The finding: `try_claim_output` was reached only by tests and a bench, and the merge derived its handles itself, from a construction-time copy of the view secret the engine held, because it could not wait on a key-owner message under the ledger's std write guard.
  - How it closed: the ledger has an owner, so the engine asks `KeyActor` for a scan batch's handles before it sends the merge (`Engine::detection_residue`, `merge.rs`). `try_claim_output`, its actor message and the engine's copy of the view secret are deleted.
- **OW-F7. The account's spend secret lives outside `KeyActor`.** **Closed** (`OW-R5` package 3).
  - The finding: `ViewMaterial` carried the spend secret beside the X25519 secret and the ML-KEM decapsulation key, because the scanner computed key images in its per-output match. The refresh held it, and every refresh task cloned it: a secret with three holders.
  - How it closed: `KeyActor` holds the wallet's scanner and scans each block it is sent, one transaction a step (`ScanTransaction`, `key_actor.rs`). The refresh is a worker that holds no secret: it fetches blocks and asks (`LocalRefresh`, `local_refresh.rs`). `ViewMaterial` is deleted. A recovered output keeps no derived secret, and a ledger row keeps no key offset.
- **OW-F8. The engine's read guard is held across daemon round-trips.**
  - The sites: build, submit and resend (`shekyl-wallet-rpc/src/send.rs:111`, `:136`), and the cadence submit tick (`cadence/submit.rs:74`, then `mod.rs:1315`).
  - Tokio's `RwLock` is write-preferring. So a writer that queues meanwhile blocks every new reader, the refresh merge included, until the round-trip ends. The writers are a rescan, a password change and a payment request (`rescan.rs:215-246`, `shekyl-wallet-rpc/src/lifecycle.rs:531`, `receiving.rs:71`).
  - This is derived from the two facts and not measured.
- **OW-F9. Seal and fsync run with the std ledger lock held.**
  - The sites: abandon, note, the bond record and the dispatch commits (`local_ledger_ops/abandon_tx.rs:123`, `stake_persist.rs:162`, `transfer/trait_impl.rs:183`).
  - Each saves through `save_state` (`shekyl-engine-file/src/handle.rs:563`) with the ledger's write guard held, so every reader of the ledger, the RPC's and the refresh's, waits for the seal and the fsync.
  - The executor is handled: each save runs through `drive_persistence`, which uses `block_in_place` on a multi-threaded runtime (`lifecycle/support.rs:110-132`). The contention is the ledger lock's, not the runtime's.
- **OW-F10. A refresh's merge is never saved by itself.**
  - `apply_scan_result` changes the tip, transfers, bond adoptions and the send journal, and then returns (`merge.rs:216` onward; `refresh/task.rs:440`). The RPC's refresh does not save either.
  - The ledger reaches the file at the next unrelated save, or at close and shutdown (`lifecycle/session.rs:84`, `:117`).
  - Nothing in the design records says a refresh saves. The send record's crash argument rests on each save being atomic, not on a save per merge (`WALLET_SEND_RECORD.md`, *Crash ordering*).
  - So a crash costs a re-scan from the last save. Whether a merge records anything a re-scan cannot rebuild is not read (§6).
- **OW-F11. `KeyActor` signs, FCMP++ proving included, inline on the ambient runtime.** `KeyActor`'s half is **closed** (`OW-R5` package 3): it runs on a one-worker runtime of its own (`OwnerHome`, thread `sk-keys`), and makes only a spend's secret step; the membership proof is the prover's (`prover_owner.rs`). `CurveTreeActor` still runs its redb work on the shared runtime (package 4). Only `BodyStoreActor` had a runtime of its own when this was found.

## 4. Defects that need no ruling

Three defects need no ruling. They are listed so they are not lost in the decisions. All three are fixed in #1813:

- **OW-F12. The node's stop joins threads while holding the slot's lock.**
  - `Node::stop` takes each owner out of its slot inside an `if let` and stops it in the body. Under edition 2021 the guard lives to the end of the body, so the sync owner, ingest service, pool owner and hasher are each joined with their slot's lock held (`shekyl-node/src/lib.rs:743` onward).
  - The one other taker, `request_sync_stop`, runs on the same thread, so the defect is latent.
  - The fix: take into a local, then stop. #1813 also makes the crate deny `clippy::significant_drop_in_scrutinee`, so the shape cannot come back.
- **OW-F13. `shekyl-daemon-rpc`'s `handles::LIVE` is written and never read.** The write is at `run.rs:316` and the static at `handles.rs:76`. `live_handles` and `live_chain` have no callers. It goes.
- **OW-F14. The relay's snapshot readers panic on a poisoned lock, which its writer skips** (`shekyl-relay/src/owner/actor/mod.rs` at `8d44a89028`, lines 202 and 216 against 512). The rule for both sides: take the value from a poisoned lock. The guarded value is an `Arc` replaced in one assignment, so no panic leaves it half-written, and shipped builds abort on panic, so only a test can poison it. Skipping the write would freeze every reader on a stale snapshot; panicking on the read turns one panic into another. Package 8 retires the snapshot (`OW-R2`), and the rule with it: in #2113 both reads are questions to the relay task, and nothing they read is behind a lock.

## 5. Decisions

Rick ruled `OW-Q1` to `OW-Q6` on 2026-12-12 as `OW-R1` to `OW-R6`. Five of
the six carry a change from what was proposed, and each is written here as
ruled. He added `OW-Q7` the same day and ruled it as `OW-R7`.

### OW-R1. A monitor is an owner only if its core returns the wake as a command — **ruled, 2026-12-12**

- **The two shapes.** The records rule the mailbox actor (Path B, the pool, the curve tree) and the pure core under one lock (the hasher).
- **The rule.** A monitor is admitted where callers must block on their own thread for a grant, as the hasher's leases do, and only where:
  - nothing runs under the lock but the pure core: no I/O, no `.await`, no call into foreign code;
  - the core is the state's only writer;
  - the core returns every wake as a command, as the hasher's does (`shekyl-hasher/src/core.rs:10`). A waiter wakes on a condition, not a message, so a wake left to the shell is a wake someone must remember (`OW-F4`).
- **Everything else is a mailbox.** The hasher stays as it is. The dialer's `Shared`, the socket table and the link budget are put to the test (§2.2).
- **The miner's job board fails it as it stands.** `claim_and_deliver` runs its callback under the board's lock (`shekyl-miner/src/job.rs:197-220`), and the miner's callback locks the found-block mailbox (`miner.rs:347-351`). That order is what stops a block being delivered after stop, so moving the callback out is not the fix. The board and the mailbox become one core that holds the generation, the stop and the found queue, and the hand-off is inside it (package 10).

### OW-R2. Reads are messages in both binaries — **ruled, 2026-12-12**

- **The rule.** `RV-5` applies to both binaries. The two published copies left become questions to their owners, answered with shared immutable data:
  - the relay's snapshot and origins, read by the RPC and the node (package 8);
  - the wallet's published spend readiness, written by the curve-tree actor (package 4).
- **An owner checks its own state when a message arrives** (Rick, 2026-12-25). No message carries a token minted by an earlier one to prove that state: the handler reads the state as the message arrives, and nothing can come between the check and the use. An owner that hands work to a task keeps that work as its own state, and the handler of a message that changes what the work is for ends it in the same step. Each remaining package's review checks for the token shape.
- **An owner that answers reads states its longest step, measured on the floor device** (the stated minimum device, [`176-device-provisioning-floor`](../../.cursor/rules/176-device-provisioning-floor.mdc)). A reader waits behind the owner's queue, so the owner's longest step is how long a read can wait. The rustdoc of each such owner gives the step and the figure.

### OW-R3. A heavy owner runs on a thread of its own — **ruled, 2026-12-12; final with `OW-R7`**

- **The rule.** An owner that does CPU-bound or blocking work runs on a thread or runtime of its own, as the pool owner (`RV-3`) and `BodyStoreActor` already do. Today `CurveTreeActor` writes redb on the shared runtime (`OW-F11`), and the connector commits on the node runtime (`OW-F2`).
- **What the thread costs.** Its work that keeps a core busy takes a permit from the one processor budget (`OW-R7`), so the owner's own thread is coordination, and it adds no load to the processor.

### OW-R4. Every inbox states its bound, what a full inbox does, and no wait cycle — **ruled, 2026-12-12**

- **The bound.** Each inbox, and each kind of message on it, is bounded, or its rustdoc names the upstream bound that holds it. The two that exist are the session permit and the pool's byte charge (`OW-F3`). Unbounded with nothing named is not allowed.
- **When it is full.** Each inbox also states what a sender does when it is full.
- **No wait cycle.** No owner waits on a send to an owner that can wait on it.
- **The wallet's wait graph.** One owner waits on another inside a handler: `KeyActor` on `LedgerActor`, when the transaction-key operation reads the send's stored key (`GenerateOutboundProof`, `key_actor.rs`; Rick, 2026-12-26). `LedgerActor` holds no handle to any other owner, so the edge closes no cycle, and the key owner's other work waits at most the ledger owner's longest step behind it. The edge is interim: the crypto lane's derivation round derives the key in `KeyActor` and removes it (`docs/FOLLOWUPS.md`). Every other wallet owner asks the next on the caller's task.
- **Gate.** A gate is proposed in the package that converts the last inbox, not before.

### OW-R5. The order of build — **ruled, 2026-12-12; the wallet's order and its place before the alpha.14 cut, 2026-12-19**

Each package leaves fewer shared locks than it found, and is one PR with its
own tests. The wallet's packages follow Stage 4's ruled list.

**The wallet:**

1. **The ledger owner.**
   - `LedgerState` moves into an actor, and the engine and the pending-tx engine hold its handle.
   - The merge becomes a message. Its handles come from `KeyActor`, one message for a scan's whole batch. This is the prepared-scan-batches package the FOLLOWUPS row names, and it closes `OW-F6`.
   - Saves leave the std guard (`OW-F9`), and the owner saves as `OW-R6` rules.
   - **Built.** `LedgerActor` (`shekyl-engine-core/src/engine/ledger_owner.rs`) on a one-worker runtime of its own (`OW-R3`), reached through `LedgerHandle` by the engine, the pending-tx engine, the stake services, the serving closure and the refresh task. Every read is a question with an owned answer (`OW-R2`), and the rustdoc gives the owner's longest step on the floor device. A change that must reach the disk is one step: change, save, and undo on a failed save. The inbox holds 64, and a sender past that waits; the owner waits on no other owner (`OW-R4`). The merge is one message, and it seals every time (`OW-R6`, below). The pending-tx engine asks the owner only outside its own lock and names outputs by global index, output key and commitment (`ledger_spend.rs`). A closed wallet answers `LedgerStopped`, which the wallet RPC maps to `WALLET_SESSION_ENDED`.
   - **The handles through `KeyActor`.** Ruled (Rick, 2026-12-23): one `KeyActor` message for a scan's whole batch; the batch is bounded, and its longest step is measured on the floor device and stated; `try_claim_output` is deleted, and the engine's copy of the view secret goes with it (`35-secure-memory`, `36-secret-locality`). **Built** (closes `OW-F6`): the engine asks `KeyActor` for the handles of the outputs a scan batch found (`DeriveOutputHandles`, `key_actor.rs`) and puts them into the merge message, so the ledger owner holds no secret and waits on no owner (`OW-R4`). The engine holds no copy of the view secret, and `try_claim_output` is deleted. The bound is in the message's type: `OutputPositions` holds at most `MAX_OUTPUT_POSITIONS` (4,096) positions and is made only by cutting a batch's positions into parts. A scan batch that found no more than that is one message, which is every batch but one built to exceed it; one that found more is asked in parts, in order, and the key owner's other work waits behind one part at most. On the floor device one full part takes a median of 13.3 ms and 15.6 ms at the most in 600 rounds (a Raspberry Pi 4, a release build, 2026-12-24; the rustdoc of `MAX_OUTPUT_POSITIONS` names the test). A stopped key owner answers `KeyOwnerStopped`, nothing is merged, and the wallet RPC maps it to `WALLET_SESSION_ENDED`. The scanner still holds the view and spend secrets in `ViewMaterial` until package 3 (`OW-F7`).
2. **The persistence owner.** The wallet file's state and the state-wrap key move into one owner, and every save is a message to it.
3. **Keys stay in `KeyActor`, on its own thread; proofs run on a prover; no owner waits on a proof** (Rick, 2026-12-23).
   - The scanner's key-image and view-key steps become `KeyActor` operations, and `ViewMaterial` loses its secrets (`OW-F7`).
   - The refresh producer becomes a worker that owns no secret.
   - `KeyActor`'s signing moves off the shared runtime (`OW-R3`, `OW-F11`). Of a spend's proof it makes only the secret step: the SAL proof per input, against the signable hash. No long-term secret leaves it.
   - A prover owner, on its own thread, makes the membership proof from the SAL pairs, the rerandomizations and the paths, one proof at a time, with a bounded inbox (`OW-R4`). It holds no long-term key. The rerandomization blinds are privacy secrets: zeroized, inside the crypto crates, never logged. `prove_with_sal` is the one membership path, no longer only the multisig flow's, and `prove` with the spend key in its input stops being the production path.
   - Every send takes that path. An owner that needs a proof asks for it and keeps answering, and the proof comes back as a message. A rebind is a new SAL proof and a new membership proof, the same way.
   - Why: the stake funding at the input cap took 81 s on the floor device, almost all of it the proof (`BENCHMARK_ALIGNMENT.md` BA-G13), on the stake engine's mailbox, while a requester's shard fetch gives up after 30 s. On `KeyActor`'s thread the same proof would stop scanning and every send instead. A cap on the funding's inputs only shortens the stall.
   - Tests: a persona answers a receipt within its deadline while another stake's funding at the input cap proves (red edit: prove in the stake engine's handler); the floor device's time for that proof.
   - Scan cost and signing time are measured on the floor device before and after.
   - **Built** (#2078). `KeyActor` runs on a runtime of its own and scans each block (`OW-F7` closed). Of a spend it makes the SAL proof per input and the request; the prover (`ProverActor`, `prover_owner.rs`, thread `sk-prover`, inbox `PROVER_INBOX`, 8) makes the membership proof from the request, which carries no long-term key. `prove_with_sal` is the one membership path: the tx-builder splits a spend's proofs into the key owner's half and the prover's half, and the seeded split makes the same bytes as the seeded whole. Every send is proved on the prover; no production send proves on the caller's thread. The stake engine proves nothing in a handler. A stake's funding runs in a task of its own, and the drain, the bond post, the release and the emission claim hand their requests to a task that asks the prover and brings the proofs back as a message (`stake_engine/proving.rs`). A panic in either task stops the stake engine. The stake engine ends those tasks itself (`OW-R2`): each message that uses a persona's keys names its slot and is checked as it arrives; a retire, a serving change, a persona ended or the stake engine's stop ends the slot's proof rounds and answers them with the reason, and a cancel, a new agreement, a pause, a withdrawal or a persona's stop ends the funding. No message carries a persona handle or a bond ticket: the bond's plan and its post read the persona's own bonded tag, set on the ledger owner's answer to the record's save. Tests: a persona signs a receipt within the requester's 30 s while a drain waits on a held prover, and while another stake's funding is built; a wipe, a serving change and a stop each answer a round being proved at once; a cancel, an agreement, a pause, a withdrawal and a stop each end the funding. Every use of a send's transaction key is one `KeyActor` operation, an outbound tx proof, which takes the send's journal row (`KeyEngineHandle::generate_outbound_proof`, `key_actor.rs`; Rick, 2026-12-25): the engine asks the ledger owner for the row, and with no row there is no proof; the key owner's handler asks the ledger owner for the stored key, finds the outputs and signs, so the key goes from the ledger owner to the key owner and reaches no other task. That wait is the one edge in the wallet's wait graph (`OW-R4`), interim until the derivation round. The ledger owner's one read of a stored key answers only that operation. The key stays where the ledger stored it, and no format changes: the crypto lane's derivation round, a label with its vectors and a spec, derives the key from the key owner's own secret and the row, and removes the stored key. Spend readiness is the later of the tree's 17 blocks and the session's reorg depth (`SpendHorizon`; Rick, 2026-12-26): a session that raised its depth past 17 selects, and its balance counts as spendable, only outputs that deep, and the reference block does not move. Every persona spend waits the same way (`PFundingOutputRecord::ready`): the bond post's funding, and the pair a claim, a release and a drain spend. The prover does not start a request whose asker has gone (Rick, 2026-12-26): each request carries a token the asking future holds, and an owner that ends a round by aborting its task leaves a request the prover drops unproved; a proof already started runs to its end. Nothing else selects a bond post's input while it is proved (Rick asked, 2026-12-26): the plan reserves it until the signed post takes the plan's place in one mutation, and the drain, the claim and the release select only unreserved outputs; an owner who withdraws the plan frees it, and the post is then dropped unsent. The withdrawal ends the post's round: the prover skips the proof if it has not started, and a late answer is dropped (package 14, [`STAKE_LIFECYCLE.md`](STAKE_LIFECYCLE.md) `SLO-C1`). No ledger row, scan reply or wallet file holds an output's commitment mask (Rick, 2026-12-25): the scan keeps the commitment's point and amount (`OutputCommitment`), and a spend derives the mask in the key owner from the output's secrets (`LEDGER_BLOCK_VERSION` 19). A daemon reply that grows with what it asks for is read under a bound, checked as the reply is read (Rick, 2026-12-26; `daemon/reply_bounds.rs`): a `tx_list` asks for at most as many transactions as fit one maximum block at the largest transaction's size, 4, and its reply is read no further than that many entries at their largest; a `chain_spent` reply is read under one keyword per key image asked, and a `shard_show` reply under the shard's frame ceiling, which the wallet knows from its own scan of the shard's members; a longer reply is refused as a daemon breaking the protocol (`RpcError::ReplyPastBound`), and the channel drops the session that carried it. A `shard_coverage` reply names at most the shards the wallet's own scans allow (Rick, 2026-12-26): the shard the persona scan's checked archival length is in and those before it, and for each block the ledger holds past the scan, and one more, the most shards a maximum block can close, 3. A reply naming more, or longer than that many entries at their largest, is the node ahead of the wallet: the stake refuses with the not-synced answer, and the user lets the wallet sync first. A scan's `block_show` leaves the section out (IG-Q136), so its reply follows the block's weight alone: the header, the block's own bytes (its header, its coinbase and one id for each of at most `MAX_BLOCK_TXS` transactions), and the transactions, whose bytes together are at most a maximum block's, each with its fields, 6,837,517 bytes at the provisional maximum block weight. Each fixed reply the wallet reads is read under the bound its schema states (Rick, 2026-12-26; the maximums are #2099's, and `shekyl-rpc-client`'s `reply_width` reads them): `version`, `chain_height`, `fee`, `block_header_show`, `tx_submit`, `daemon_status` and `shard_fetch` are read no further than their largest reply, and every bound, built from the request or fixed, holds the largest refusal the daemon writes. A test builds each fixed read's largest reply from its shape, reads it, and refuses one byte more. The channel's own `version` call is read under the same bound, and an answer past it drops the session. A source scan holds the engine to no read without a bound but `archival_claim_show`, the one named exception until the DRS lane's reshape (`docs/FOLLOWUPS.md`); the engine's one plain post is the transport's forwarder, which that read comes through. A reply whose body is shorter than its `Content-Length` is refused on each of the three ways the wallet reaches its daemon (Rick, 2026-12-26): the owner's leg holds a body to its stated length, and refuses two lengths that disagree or a length beside a chunked body; the channel's reader refuses a body that ends before its length; the door that becomes this computer's service does both, as its leg is. The key owner scans a block one transaction a step (`ScanTransaction`; Rick, 2026-12-26), in block order, and asks no further step once the scan is cancelled, so a signing asked during a scan waits for one transaction, never a block. A transaction holds at most 16 outputs, so the longest step is one of 16 outputs that all pay the wallet: on the floor device it takes a median of 79.6 ms and 81.7 ms at the most, and 5.7 ms when no output pays the wallet (a Raspberry Pi 4, a release build, 2026-12-26; `one_transaction_s_scan_on_this_machine`). The most a block can hold, at the provisional maximum block weight, is 1,840 outputs, 115 one-input spends of 16; its 115 steps take a median of 9.16 s and 9.32 s at the most when every output pays the wallet, and 662 ms when none does (same device; `a_maximum_block_s_scan_on_this_machine`). A test holds a signing asked while a maximum block is scanned to one step (`a_signing_asked_while_a_maximum_block_is_scanned_waits_one_transaction`). On the floor device the package costs the sync and the funding step nothing that matters (a Raspberry Pi 4, release builds, the same tests before, at `dev` `374f0a3ef0`, and after): a 3,001-block sync with no transfers catches up in 71.8 s (69.8 s before), one with 2,999 transfers in 94.2 s (94.2 s), and a stake's funding step takes 4.15 s at one input (4.13 s) and 82.0 s at the 22-input cap (83.6 s). The RPC client's other users are the RPC lane's round (`docs/FOLLOWUPS.md`).
4. **The curve tree on its own thread.** `CurveTreeActor`'s redb work leaves the shared runtime (`OW-R3`). Spend readiness becomes a question to it, not a published copy (`OW-R2`).
5. **The pending-tx owner and the submit driver.** `PendingTxState` and the driver move into one actor, and its resend and tick are messages (`OW-F8`, the driver's second holder).
6. **The engine lock goes.**
   - The registry holds actor handles (Path B) in `shekyl-wallet-rpc`. The GUI wallet converts in a paired PR, because it holds the same type.
   - The tenant slot, serving slot and shard alarms each get the owner the change gives them.
   - The orchestrators that still run under the engine lock (`orchestrate_drain`, the bond path) stop taking `block_hash_at` closures over a ledger snapshot: those reads become questions to the ledger owner (`OW-R2`), in this package (Rick, 2026-12-25).

**The node:**

7. **The dialer's `Shared` gets its writer** (`RC-Q` rule 4). The session hooks and attempt tasks send messages, and the owner rings its own bell (`OW-F4`).
8. **The relay's state is all the relay actor's.** `Held` and `Doors` move into it. Its snapshot and origins become questions to it (`OW-R2`), which retires `OW-F14`'s rule. **Built** in #2113, with Rick's 2026-12-27 rules: the pool and the relay never wait on each other, and the relay's task parses nothing a peer sent.
   - **Where the work runs.** A session's intake charges each blob's length to the session's bound at the pool, then parses it, on the session's own task (`NodeIntake::take`, `shekyl-node/src/pool_door.rs`); the relay task receives the parsed transaction under its charge and hands it to the pool through the session's door, which it alone holds. That holds for a 2002, a 2019 and a 2018 alike. The refill's read of what the pool shows comes back to the relay task as a message (`PoolDoor::shown_then`, `Cmd::RefillRead`); `PoolDoor::shown_ids` is gone. A submit asks the relay what it holds of a transaction from the call's own task, and only when the pool holds it and has not shown it; the pool's thread posts to the relay's inbox and asks it nothing.
   - **What reaches the relay task, and what bounds each** (`OW-R4`). One command inbox, which takes every send, so a full inbox never exists and no sender waits on it: a session's batch, at most one a session, since its permit travels with it; a 2018, at most one a session, since one 2010 is open at a time; a pool answer, one for each transaction the pool holds charged; a refill read, at most one for each session a refill round drew; a returned place, at most the places the relay holds on the session; a session's start and end, once each; a local origin, under the operator's bound at the pool; a departure, naming at most what the pool held; an origin question that found no row, asked again behind every command posted before it, so a local origin still in the inbox is read as held, at most 64, since the task takes no question while 64 wait there. Reads, the snapshot and an origin, come on a channel of their own, bounded at 64: a reader past that waits on its own task, and no thread blocks. A stopped relay answers neither, and says so as its own case (`RelayStopped`): `relay_stats` reads it as not ready and a submit as the relay-stopped fault.
   - **The loop's order.** A turn of the node's sync state, then a question, then a command, then the zone's wake. The relay keeps a batch's permit only while the node is synchronised, decided in the step that takes the batch; falling behind gives back every permit it keeps. `hold_unless_behind` and its test are gone. No permit is kept while behind: `a_batch_while_behind_reaches_the_pool_and_the_session_reads_on`, `falling_behind_gives_back_a_waiting_batchs_permit` and `a_busy_inbox_does_not_delay_the_permits_when_the_node_falls_behind` (`shekyl-relay/tests/owner.rs`). A submit during a refill completes with each owner held in turn (`a_submit_during_a_refill_with_the_relay_held_has_its_verdict`, `a_submit_during_a_refill_with_the_pool_held_completes_and_the_relay_goes_on`, `shekyl-node/src/pool_door_owners_tests.rs`).
   - **The one lock left.** The embargo timer tables (`EmbargoTables`, `shekyl-relay/src/graph/mod.rs`) are a process-wide memo of a pure function of the transit cell: a cache (rule 48), which every task may fill and none owns.
   - **On the floor device** (Raspberry Pi 4, 2026-12-27; ten in-process sessions, peers sending full 2002 batches of 188 transactions and answering the relay's refill with full 2018s, 90 s a run, three runs a tree). The relay's longest step was a refill answer's before, 138.1 to 139.2 ms, its 188 transactions parsed on the relay's task, and the step that records the pool's verdicts on it and makes the next request, its blocking read of the pool included, took up to 25.9 ms; after, the refill answer's step is at most 0.37 ms, the read's answer 0.17 ms, and the longest step is one pool answer, 1.8 to 3.3 ms; a batch's step is at most 1.4 ms. Of the 37 or 38 ticks a run, the carrier's ran at most 0.46 to 8.2 ms late before and at most 0.16 to 0.30 ms late after, a median of 0.12 ms; the before figures are what those ticks met, and a tick that met a refill answer's step would have waited up to its 139 ms. The load was the same in both: the pool's admission sets the pace on this device.
9. **The connector's commit leaves the async worker** (`OW-R3`). Package 9 names, at each inbox, the upstream bound that holds each kind of message (`OW-R4`). The session permit and the pool's byte charge are the two that exist. A kind with no bound is reported to Rick.
10. **The miner's job board and found-block mailbox become one core** (`OW-R1`).
11. **The I/O under shared locks leaves them** (`OW-F1`), and the sync forwarder's wake moves into the pool's handle (`OW-F4`).
12. **The session owns its link state** (added 2026-12-26; [`SESSION_OWNER_ROUND.md`](SESSION_OWNER_ROUND.md), `LO-1` to `LO-9`). The session's task alone holds the receive side, the send scheduler and the ids, with no lock. Owners send with places the session mints and hands them, typed by command, and are told what comes back: a notice's place at its last cell, a request's with its answer and the owner's key, a stem's verdict, the window token. Every send reaches the task through its bounded inbox (`OW-R4`), and the session never waits on an owner: the pool's complement is a question the pool answers later. **Built** in #2088. The relay's `Held` and `Doors` locks, which its port took on the session's task, were package 8's, built in #2113.
13. **The link budget and the socket table get their owners** (added 2026-12-26). Registered, not built (Rick, 2026-12-26): both are written by many tasks today (§2.2).
14. **The stake engine owns every stake's lifecycle** (added 2026-12-26, numbered 2026-12-27; [`STAKE_LIFECYCLE.md`](STAKE_LIFECYCLE.md), `SLO-`). The whole of `.wallet.pending`, the rounds in flight and the held personas are the stake engine's alone, as a pure `step` private to its `stake_lifecycle` module. A world event is admitted once, the plan's save submits the funding and returns the open stake to idle, and one file save is in flight. `shekyl-engine-state` keeps the persisted record as plain data, and only the owner decodes or encodes it. The pending-post gate and its store are deleted. The exit-key sweep is the send path's record, not a second machine here.

**The order:**

1. The §4 defects (#1813).
2. The wallet's packages, one pull request each, in this order: 1, 3,
   14, 2, 4, 5, 6. They follow gather-then-fund (`SL-D11`), which is built as
   `StakeEngine`'s own from the start. Package 6 precedes the alpha.14
   cut, and any GUI rewrite (Rick, 2026-12-19;
   [`ALPHA_14_STAKING_PLAN.md`](ALPHA_14_STAKING_PLAN.md), the owners
   gate). Its pull request brings the CI gate that refuses a lock around
   the engine, in both repositories.
3. The node's packages ride with each lane's next work in that code.

Every ruling lands in a package: `OW-R1` in 10, `OW-R2` in 4 and 8, `OW-R3`
in 3, 4 and 9, `OW-R4` in 9, `OW-R6` in 1. `OW-R7` is built apart, by the
structural lane.

**Who builds.** The wallet packages are the wallet lane's. Packages 7 to 13
are the p2p, relay, ingest and mining owners' lanes'. Rick names them.

### OW-R6. The ledger owner saves on every merge or on a derived block count — **ruled, 2026-12-12**

- **The rule.** The ledger owner saves on every merge, or on a block count that is derived, not chosen. A save never depends on whether the merge found anything of the wallet's.
- **Why.** File write times would otherwise mark receipts: anyone who can see when the wallet file changes would learn when the wallet was paid. Privacy is the product (`00-mission`), so the save's timing carries nothing of the wallet's.
- **Every merge** (Rick, 2026-12-23). The save's timing follows the tip, never the wallet's activity. If the bytes a save writes cost the floor device's card too much, the remedy is to stop rewriting the whole file, not to save less often.
- **The figure.** On the floor device (a Raspberry Pi 4, the wallet file on its microSD card, 2026-12-23; shekyl-engine-file's `save_state_timing`, 30 saves at each size), a whole save takes a median of 38.7 ms at 100 transfers, 310.2 ms at 3,000 and 871.2 ms at 10,000; its seal alone 14.7, 144.2 and 384.1 ms. Package 1 seals on every merge, on the owner's thread, and the refresh task writes the seal off it; a seal older than one already on disk is not written. The owner is held for the seal, not the write.
- **The bytes.** Every save rewrites the whole file. In that run the file is 340,896 bytes at 100 transfers, 4,180,497 at 3,000 and 13,448,497 at 10,000, each with 50 held sends of 4,096 bytes. A wallet open all day and following the tip saves once a block, 720 times a day at the 120-second target: 245 MB, 3.0 GB and 9.7 GB written a day.
- **A durable edit holds the owner for the whole save** (Rick, 2026-12-23). A note, an abandon, a payment request, a bond record or a stop record is one step: change, save, and undo if the save fails. A read behind it waits for the whole save, 871.2 ms at 10,000 transfers on the floor device. Sealing on the owner and writing off it, as a merge does, would leave the change visible to reads, and possibly folded into a later merge's write, before its own write failed; the undo would then be wrong. These edits are rare user actions.
- **What it closes.** Today a crash costs a re-scan from the last save (`OW-F10`).

### OW-R7. One processor budget across owners — **ruled, 2026-12-12**

- **Where it comes from.** The pool round handed it to this report ([`POOL_OWNER_ROUND.md`](POOL_OWNER_ROUND.md) §9): "block forming runs inside the hash budget, sized to the cores …; the owner's proof workers are in addition. One processor budget across owners is that report's question." It was put as `OW-Q7`: one figure bounds the CPU-bound threads across owners on the floor device, so what is that figure, and how does each owner draw on it? `OW-R3` adds a thread per heavy owner, so it waited on this.

**Every thread the daemon starts, by owner.** `P` is
`available_parallelism()`, read once (`shekyl-node/src/lib.rs:347`); the
floor device has `P = 4`. Read with the default configuration: clearnet on,
managed Tor, a log file.

| Owner | Threads | Count | Lives | Work |
| --- | --- | --- | --- | --- |
| The process | `main` (`shekyl-daemon/src/run.rs:562`) | 1 | process | waits |
| Log writers | `log-stderr`, `log-file` (`shekyl-logging/src/queue.rs:302`) | 2 | process | blocking I/O |
| Stop and signals | `shekyl-stops` (`shekyl-process/src/stop.rs:378`) | 1 | process | waits |
| Owning-connection watch | `shekyld-owning` (`shekyl-daemon/src/run.rs:747`) | 0, or 1 with `--owning-connection` | process | blocking I/O |
| RPC runtime | `daemon-rpc` (`shekyl-daemon-rpc/src/run.rs:42-47`) | 2 workers; 1 blocking, shared by every RPC blocking call, `calc_pow` included | process | I/O; CPU for `calc_pow` |
| Hasher | `shekyl-hasher-build` (`shekyl-hasher/src/lib.rs:615`) | 1 | process | CPU while it builds a cache, under a permit |
| Pool owner | `pool-owner` (`shekyl-mempool/src/owner/core.rs:721`) | 1 | process | coordination |
| Pool proof workers | `pool-proof-0..2` (`shekyl-mempool/src/owner/core.rs`, `spawn_judged`) | `PROOF_WORKERS = 3`, a constant never scaled by the cores; 2 on a budget of fewer than four permits (`owner/lanes.rs`, `proof_workers`) | process | CPU under a `PoolChain` or `PoolRelayed` permit; the relayed lane idle while the node is behind |
| Node runtime: ingest, follower, spans | `shekyl-node` (`shekyl-node/src/lib.rs:425-431`) | `P` workers; blocking up to `P` + window + 1 (`lib.rs:143-145`): 69 on the floor device, with `P = 4` and window 64 | process; blocking threads on demand | I/O; blocking threads CPU (forms, claims, the template) |
| Switch lanes | scoped (`shekyl-chain-ingest/src/plan_form.rs`, `form_all`) | `P` per switch, outside every runtime's cap | per switch | CPU, a `Chain` permit for each block's whole form |
| Found-block sink | `shekyl-found` (`shekyl-chain-ingest/src/follower/sink.rs:57`) | 1 | process | waits |
| Sync owner | `chain-sync` (`shekyl-chain-sync-runtime/src/owner.rs:251-260`) | 1 worker; blocking up to `P` | process | waits; blocking threads prove and serve |
| Prove lanes | scoped (`executor.rs:176-186`) | `min(P, items)` per prove job, outside every runtime's cap | per job | CPU, a permit per hash |
| Transport runtime | `p2p-transport` (`shekyl-p2p/src/network.rs:233`) | 2 workers, 1 blocking (`shekyl-transport-layer/src/spans.rs:83-85`, "the structural floor") | process | I/O; the blocking thread runs clearnet handshakes (CPU) |
| Timing engine | `shekyl-timing` (`shekyl-timing-engine/src/service/mod.rs:448`) | 1 | process | timers |
| Dialer owners | `p2p-dial-clearnet`, `p2p-dial-tor` (`shekyl-p2p/src/peers.rs:69`) | one per connector, 2 by default | process | waits |
| Supervision runtime: Tor supervisor, notify, stop latch | `shekyld-signals` (`shekyl-daemon/src/run.rs:431-436`) | 1 worker, 1 blocking | process | waits; Tor runs as a child process |
| Miner | `sk-miner` (`shekyl-miner/src/miner.rs:237`) | `P` by default, refused above it (`shekyl-node/src/mining.rs:339-341`) | while mining | CPU, a permit per hash, at nice 19 |

**On the floor device.** Synced and not mining: 23 standing threads, 22
without Tor. Mining adds 4, but only 3 hash at once: the miner needs two free
permits, so one stays for the chain (`shekyl-processor-budget/src/lib.rs:92-99`).
Syncing adds blocking threads on demand, up to 69 on the node runtime and 4
on the sync owner's, plus up to 4 prove lanes per prove job and 4 per switch.
These are caps from the code, not counts from a run.

**The budgets that exist.**

- **The hash budget**: `P` permits, one hasher (`shekyl-node/src/lib.rs:347-352`). It covers every RandomX hash and cache build, and the whole of a hashed form, the block's signature and proof checks included.
- **The pool's proof workers**: a fixed 3, or 2 on a budget of fewer than four permits, one kept for the chain, each proof under a permit of the processor budget (`lanes.rs`, `PROOF_WORKERS`, `proof_workers`; item 2 below).
- **Each runtime's caps** on workers and blocking threads. Only the node's and the sync owner's follow `P`. The RPC's, the transport's and the supervision runtime's are structural floors, "not a measured budget" (`shekyl-daemon-rpc/src/run.rs:39-41`).
- **Rate buckets**, which bound work per second, not threads: the RPC's hash budget and its handshake budget.

Nothing counts CPU-bound threads across owners. The thread ledger records
rows, and only a test reads them (`shekyl-runtime/src/lib.rs:195-201`); and the owners that start a
thread with `std::thread::Builder` or a scope are not in it.

- **OW-F15. A judged form runs outside every processor budget.**
  - A form whose proof the sync owner already paid for "asks for no job" (`shekyl-chain-ingest/src/span.rs:398-418`). It still judges every slot's signatures and proofs (`shekyl-chain-rules/src/validate.rs:238-262`, through `judge_slot_stateless` at `:338-352`). A hashed form does the same work inside its job, under a permit held for the whole job (`span.rs:359-396`, `shekyl-hasher/src/lib.rs:636-638`).
  - The span sends it with no grant to wait on (`span.rs:465-468`), so the launcher's pacing (`:527-531`) does not hold it. A span starts every judged form in its run at once.
  - What holds them is the arrival window. Each arrival holds its seat until it is answered (`shekyl-chain-ingest/src/service.rs:381-397`), and a sync span may take every seat but the one reserved for a mined block (`room.rs:42-49`). So during a sync up to 63 signature-and-proof checks can run on the node runtime's blocking threads at once, on four cores, beside the hasher's permits. That is the cap from the code; how many are in flight in a real sync is not traced (§6).
  - The node's sizing doc says a span "sends its next form only once the previous one's job was granted, so it has one of these at a time" (`shekyl-node/src/lib.rs:36-52`). That is true of hashed forms only. So is the pool round's "block forming runs inside the hash budget".

**The ruling** (`OW-R7`, Rick, 2026-12-12). Read at dev `54d358b8d1`. No new
mechanism: the hash budget already does the job. It has `P` permits, from
`available_parallelism()`; it grants them by class, strictly by priority;
the miner never takes the last free permit; and the RPC's `calc_pow` is
already one of its classes (`shekyl-processor-budget/src/lib.rs:61-99`). It is
called a hash budget only because it was written for RandomX first. Its own
reason, "more hashers than cores thrash rather than hash", holds for any
work that keeps a core busy. Past `P`, judged forms sync no faster; they add
latency and memory, because each one in flight holds its block.

1. **The hash budget is the processor budget.**
   - A judged form takes a `Chain` permit on its blocking thread and sends the same "granted" signal a hashed form sends. The launcher already waits on that signal before it sends the next form, so it paces judged forms too: at most `P` judged checks run at once, not 63. This closes `OW-F15`.
   - Each span is back to one form waiting for a permit at a time, so the node's sizing note (`shekyl-node/src/lib.rs:36-52`) and its blocking-thread count, permits + window + 1, hold again.
   - Sync is no slower: four cores run four checks at a time whatever is in flight.
   - The crate is renamed for what it counts.
2. **The pool's proof workers draw from it.**
   - The pool's work is two classes, one above every class of the chain's own and one below them (Rick, 2026-12-12 and 2026-12-13). The order is `PoolChain`, `Chain`, `HeaderPow`, `Unsolicited`, `CalcPow`, `Evidence`, `PoolRelayed`, `Miner`.
   - **The pool's chain lane is the highest class, and needs one free permit.** A block's arrival waits on it: the bodies an alternative block carried, and the bodies a due switch returned, go to the pool before the arrival is answered (`shekyl-chain-ingest/src/span.rs`, `offer_carried`, at `:879` and `:1020`). A class below `Chain` gets nothing while a form waits, and a due switch awaits the chain lane's answer (`span.rs:879`). Its work exists only after a block with valid proof of work is stored, so no peer can make it at will.
   - **The pool's relayed lane sits below `Evidence` and above `Miner`.** Pool work offered for relay is generated by peers at will, and priority is strict, so a class below it can be held off for as long as peers keep sending. Only the miner sits there. It needs two free permits to take one, or one on a one-permit budget. So where there is more than one permit it never takes the last, and a one-permit host still checks relayed proofs. The miner's rule is unchanged: two free, on every budget.
   - **The workers are the pool round's** ([`POOL_OWNER_ROUND.md`](POOL_OWNER_ROUND.md) §5g, Rick, 2026-12-01; restated 2026-12-13): `PROOF_WORKERS`, three, one of them the chain's alone, or two on a budget of fewer than four permits (`proof_workers`, `shekyl-mempool/src/owner/lanes.rs`). The permits still limit what runs: on two cores the relayed lane checks one proof at a time, and only while nothing else holds a permit. The pool's split between its lanes is unchanged: the relayed lane never holds the chain's worker.
3. **The fixed-size runtimes stay outside the budget.** The transport's clearnet handshake and the RPC each run on one blocking thread, so their thread count already bounds them. Their work is short, and it must answer quickly. Made to wait for a permit during a sync, handshakes would time out and peers would drop, which slows the sync. Any RandomX hash they do already takes a permit (`CalcPow`).
   - **The connector stays outside it too** (Rick, 2026-12-12), for a reason of its own. It is the chain's single writer, and it checks bundle witness signatures and receipts while it connects. It is the serial stage every form drains through: it handles one message at a time, so it keeps at most one core busy and a permit would not bound it, and a connector waiting on a permit would hold up every form behind it. A sync therefore runs up to `P` + 1 busy threads: the permits' holders and the connector. The node's sizing note says so (`shekyl-node/src/lib.rs`, *Blocking threads*).
4. **Build first, then measure.** `P` comes from the machine, not a chosen constant, so nothing waits on a figure. The floor device then measures, before and after the build:
   - judged forms in flight during a sync;
   - sync speed, in blocks per second;
   - handshake latency during a sync;
   - how late the timing engine's timers fire during a sync. This one is privacy: with the processor saturated, relay timing starts to track what the node itself is doing;
   - a pool batch timed while a block is being formed, and a pool batch timed while the miner runs;
   - the connector thread's share of a core during a sync. If it keeps a core busy for most of the sync, the connector question reopens, with the connector as a class above `Chain`.

   The embargo's derivation from the relayed lane's wait is still owed (`RV-Q1`, A6): every embargo is priced at the one-input genesis shape today. Its lane-wait term is the worst of the pool timings above. The derivation keeps its shape term and everything that moves with the embargo, the wallet's failed-send wait first. alpha.13 ships the budget change without it (Rick, 2026-12-15); it is due before the alpha.14 cut, and until it is done it blocks that cut ([`FOLLOWUPS.md`](../FOLLOWUPS.md), the row "The embargo follows the transaction's shape").

**No thread that holds a permit asks for another.** The hasher's docs state
the rule today and say the crate cannot see it, because a permit belongs to
no thread (`shekyl-hasher/src/lib.rs:51-54`). The budget asserts it, with a
test that fails on a planted nested acquire. The same check runs where a
hasher job asks for its cache: `run` and `lend` take the cache's lease
before any permit (`shekyl-hasher/src/lib.rs:658-659`, `:692`), and a cold
cache waits for a build that takes a permit. So a thread holding the only
permit can deadlock without ever reaching a second acquire, and a second
test plants exactly that, on a one-permit budget with a cold cache.

**What a permit covers** (Rick, 2026-12-12). Pure computation, on a worker
thread. No owner takes a permit on its own thread, and no thread sends a
message and waits for its answer while it holds one. A new class is added
only by ruling. The pool's workers take their permit for the check alone and
give it back before they send the result; the judged forms, the switch's
blocks and the hasher's jobs, loans and builds hold theirs for computation
only (`shekyl-processor-budget`, *What a permit covers*).

**It closes `OW-R3`.** An owner that does heavy work may have a thread of its
own for coordination, but any work that keeps a core busy takes a permit, so
an owner's own thread adds no load to the processor. The prove lanes take a
permit per hash, and the switch lanes hold one for each block's whole form.
The build checks every row of the
thread table above against the same rule: anything that keeps a core busy
holds a permit while it runs, except the fixed-size runtimes (item 3) and
the connector, each for its named reason.

**Who builds.** The structural lane. The rename lands first, as its own PR
with no change in behaviour; then the budget's change: judged forms, the
pool's two classes, and the assertion.

## 6. Not read

- Whether a merge records anything a re-scan cannot rebuild (`OW-F10`).
- The tasks behind the node's archival view and its witness ring's claim and seed.
- The full list of timing-engine handle holders.
- Each of the socket table's 15 sites past the ban path.
- The GUI wallet's own use of the engine lock, beyond its holding the type.
- The persona host's move onto the shared Tor supervisor (#1793, merged after §3 was read). It changes the wallet's Tor owners, and §3.1 describes them before it.
- Floor-device figures for every cost above: none is taken.
- For `OW-R7`: how many judged forms are in flight in a real sync (`OW-F15` gives the cap); how many switches run at once, each adding `P` lanes; which runtime the bundle fetch's signature checks run on; and the threads Windows starts for a console handler and I/O completion.
