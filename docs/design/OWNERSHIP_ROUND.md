# One owner for each piece of shared state: the ownership round, Round 0 (`OW-`)

**Status:** OPEN — Round 0, for Rick's rulings. The direction is ruled:
"the structure and ownership report" is the structural lane's last act
(Rick, 2026-12-11). Nothing marked **PROPOSED** below is ruled.

**Read at:** dev `d156609ba5` (2026-12-11). Every `path:N` is at that
commit, relative to `rust/` unless it names another root.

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
by every test above except "reached by message". `OW-Q1` asks whether the
round admits it.

## 2. The node

### 2.1 Owners in place

| Owner | Owns | Inbox | Runs on |
| --- | --- | --- | --- |
| Connector (kameo) | The chain store's writer and the tip watches | unbounded (`shekyl-chain-ingest/src/service.rs:1257`) | The node runtime |
| Pool owner | The pool, its lanes and jobs | two unbounded inboxes (`shekyl-mempool/src/owner/core.rs:675-676`). Outside transaction offers are charged per source in bytes; the node's messages and the operator's reads and flushes are not (`shekyl-mempool/src/owner/doors.rs:335-439`) | Its own thread, plus proof workers it alone feeds |
| Sync owner | The one sync `Model` | unbounded (`shekyl-chain-sync-runtime/src/port.rs:68`) | Its own one-worker runtime |
| Relay owner | Zone, sessions, refill | unbounded | The transport runtime |
| Timing engine | The timer `Engine` | unbounded (`shekyl-timing-engine/src/service/mod.rs:431`) | Its own thread |
| Hasher | Every RandomX cache | none: a monitor over the pure core (§1) | A builder thread; callers wait on their own |
| Tor supervisor, node Tor layer | Managed Tor's state; the node layer's facts | an unbounded queue and cells | The signals runtime, one worker |
| Tor control client (kameo) | The control socket | bounded, 64 | The supervisor's runtime |
| Log writers | One sink each | bounded; drops when full | A thread per sink |

### 2.2 State that more than one task writes

| State | Declared | Writers | Owner named |
| --- | --- | --- | --- |
| The dialer's `Shared`: lists, attempts, in-flight table, tallies | `shekyl-dialer/src/owner/mod.rs:211` | The per-connector owner threads, session-layer hooks on session tasks, attempt tasks, the ban-feed drain and `store_addresses`: about 30 sites in five kinds of task | The module calls itself "the owner"; the state is shared all the same, against `RC-Q` rule 4 |
| The relay's `Held` and `Doors` | `shekyl-relay/src/owner/port.rs:53`, `:57` | The port on session tasks; the relay actor; a batch is locked from the pool owner's callback | "The task owns every piece of relay state" (the module's doc); these two are shared with the port |
| The socket table | `shekyl-transport-layer/src/admission.rs:462` | Accept tasks, dial paths, the session layer, RPC ban verbs, ban expiry | "The socket table" |
| The link budget | `shekyl-capped-stream/src/gate.rs`, a process-wide `LazyLock` | Every reader and writer task; the network's start; the RPC's `option set` | "One node's budget" |
| The ingest's postings, fault and admission bound | `shekyl-chain-ingest/src/follower/mod.rs:308`, `service.rs:625`, `:837` | The follower, the sink thread, the door, any service task that faults | "The service owns the map" (postings only) |
| The RPC channel's session index | `shekyl-daemon-rpc/src/channel/sessions.rs:39` | Connection tasks on drop; enrollment | none |
| The node's slots (facts, pool, door) | `shekyl-node/src/lib.rs:258-261` | RPC handlers clone out; the node's stop clears | The comment: the guard covers only the swap |

The miner's job board, its found-block mailbox and the drain gate are
monitors of the hasher's kind, each with one documented job
(`shekyl-miner/src/job.rs`, `found.rs`, `drain.rs`).

### 2.3 Findings

- **OW-F1. A store read and an enrollment write run under shared locks.**
  - `Admission::bound` reads the store under its lock on a cache miss (`shekyl-chain-ingest/src/window.rs:171-185`). Several tasks reach it through `Door::reserve`.
  - Enrollment store get, put and remove run under the RPC channel's session index (`shekyl-daemon-rpc/src/channel/mod.rs:313`). A closing connection's `Session::drop` waits behind them (`sessions.rs:141`).
- **OW-F2. The connector commits to redb inside an async handler** on the node runtime (`shekyl-chain-ingest/src/connector.rs:697`). The pool owner's own thread (`RV-3`) is the shape that avoids this.
- **OW-F3. Eight of the node's inboxes are unbounded** (§2.1): the pool's two, and those of the connector, the sync owner, the relay owner, the timing engine, the Tor supervisor and the node's Tor layer. That is against Path B's "bounded mailboxes with backpressure, sized per-actor". Only one path has a stated bound: the pool's outside transaction offers, charged per source in bytes. The pool's node messages and the operator's reads and flushes have none stated, and neither do the other six.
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
| The tenant slot, the pending-post gate, the shard alarms | `shekyl-wallet-rpc/src/server.rs:153`; `pending_post_gate.rs:82`; `body_reconcile.rs:129` | Several RPC handlers and engine tasks each. No design doc names any of the three |

`LocalLedger`'s own doc already says Stage 4 retires it
(`local_ledger.rs:174-176`).

### 3.3 Findings

- **OW-F6. The claim reroute through the key owner has no production caller.**
  - `try_claim_output` (`key_actor.rs:548`) is reached only by tests and a bench.
  - The merge derives handles itself, from a construction-time copy of the view secret (`mod.rs:684-695`), inside the ledger's write guard (`merge.rs:233`, `:261`).
  - The code says why it cannot ask the actor: it would wait on a message under a std write guard, which waits for a ledger owner (`key_actor.rs:335-343`).
  - This is the FOLLOWUPS row whose owner is this round's prepared-scan-batches package. It goes in `OW-Q5`'s first wallet package.
- **OW-F7. The account's spend secret lives outside `KeyActor`.**
  - `ViewMaterial` carries it (`view_material.rs:170`), beside the X25519 secret and the ML-KEM decapsulation key.
  - `LocalRefresh` holds the `ViewMaterial` (`local_refresh.rs:278`). The engine holds that as `Arc<R>` (`mod.rs:871`), and every refresh task clones the `Arc` (`refresh/task.rs:251`).
  - The ruled end state has `KeyEngine` "never reveal raw keys outside its own task". This is the first commitment of `00-mission`, security: a secret with three holders has three places its lifetime must be right.
  - The field's doc gives the reason it is there: key images are computed in the scanner's per-output match.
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
- **OW-F11. `KeyActor` signs, FCMP++ proving included, inline on the ambient runtime.** The sites are `key_actor.rs:238` and `sign_bridge.rs:338`. `CurveTreeActor` runs its redb work there too. Only `BodyStoreActor` has a runtime of its own.

## 4. Defects that need no ruling

Three defects need no ruling. They are listed so they are not lost in the decisions:

- **OW-F12. The node's stop joins threads while holding the slot's lock.**
  - `Node::stop` takes each owner out of its slot inside an `if let` and stops it in the body. Under edition 2021 the guard lives to the end of the body, so the sync owner, ingest service, pool owner and hasher are each joined with their slot's lock held (`shekyl-node/src/lib.rs:743` onward).
  - The one other taker, `request_sync_stop`, runs on the same thread, so the defect is latent.
  - The fix: take into a local, then stop.
- **OW-F13. `shekyl-daemon-rpc`'s `handles::LIVE` is written and never read.** The write is at `run.rs:316` and the static at `handles.rs:76`. `live_handles` and `live_chain` have no callers. It goes.
- **OW-F14. The relay's snapshot readers panic on a poisoned lock, which its writer skips** (`shekyl-relay/src/owner/actor/mod.rs:202`, `:216` against `:512`). One rule for both sides. If `OW-Q2` retires the snapshot, the question goes with it.

## 5. Decisions

### OW-Q1. Does the round admit a monitor as an owner? — PROPOSED: yes, narrowly

- **The choice.** The records rule two shapes:
  - the mailbox actor (Path B, the pool, the curve tree);
  - the pure core under one lock (the hasher).
- **Recommendation.** Admit the monitor where callers must block on their own thread for a grant, as the hasher's leases do, and only where:
  - nothing runs under the lock but the pure core: no I/O, no `.await`, no call into foreign code;
  - the core is the state's only writer.
- **Everything else is a mailbox.** This keeps the hasher as it is. It puts the dialer's `Shared`, the socket table and the link budget to the test (§2.2).
- **The miner's job board fails the test as it stands.** `claim_and_deliver` runs its callback under the board's lock (`shekyl-miner/src/job.rs:197-220`), and the miner's callback locks the found-block mailbox (`miner.rs:347-351`). The order is the point: it is what stops a block being delivered after stop. So moving the callback out is not the fix. The board and the mailbox become one core that holds the generation, the stop and the found queue, so the hand-off is inside one core (package 10).
- **Cost.** A monitor's waiters wake by condition, not by message, so its "must remember to wake" sites (`OW-F4`) stay unless the core returns the wake as a command, as the hasher's does.

### OW-Q2. Reads are messages everywhere — PROPOSED: apply `RV-5` to both binaries

- **The choice.** `RV-5` refused a published copy for the pool. Two copies remain:
  - the relay's snapshot and origins, read by the RPC and the node (`shekyl-relay/src/owner/actor/mod.rs:202`, `:216`);
  - the wallet's published spend readiness, written by the curve-tree actor.
- **Recommendation.** Each becomes a question to its owner, answered with shared immutable data.
- **Cost.** A reader waits behind the owner's queue. `RV-5`'s answer was that this adds no latency a snapshot would not, and the floor reading of the pool owner since then has not contradicted it.

### OW-Q3. Where a heavy owner runs — PROPOSED: its own thread, as `RV-3`

- **The choice.** `KeyActor` proves and `CurveTreeActor` writes redb on the shared runtime (`OW-F11`), and the connector commits on the node runtime (`OW-F2`).
- **Recommendation.** An owner that does CPU-bound or blocking work runs on a thread or runtime of its own, as the pool owner and `BodyStoreActor` already do.
- **Cost.** One thread each. The floor device (rule 176) has four cores, so the count is measured there before a constant is set.

### OW-Q4. Every inbox states its bound — PROPOSED: bounded, or the upstream bound named

- **The choice.** Path B already rules bounded mailboxes for the wallet. The node has six unbounded ones (`OW-F3`).
- **Recommendation.** Each inbox, and each kind of message on it, is either bounded, or its rustdoc names the upstream bound that holds it (the pool's per-source byte charge on outside offers is the model). Unbounded with nothing named is not allowed.
- **Gate.** A gate is proposed in the package that converts the last inbox, not before.

### OW-Q5. The order of build — PROPOSED

Each package leaves fewer shared locks than it found, and is one PR with its
own tests. The wallet's packages follow Stage 4's ruled list. Its first
package is the one that unblocks the most.

**The wallet:**

1. **The ledger owner.**
   - `LedgerState` moves into an actor, and the engine and the pending-tx engine hold its handle.
   - The merge becomes a message. It derives handles through `KeyActor`'s `try_claim_output`. This is the prepared-scan-batches package the FOLLOWUPS row names, and it closes `OW-F6`.
   - Saves leave the std guard (`OW-F9`).
   - `OW-Q6` rules whether it saves each merge.
2. **The persistence owner.** The wallet file's state and the state-wrap key move into one owner, and every save is a message to it.
3. **Keys stay in `KeyActor`, on its own thread.**
   - The scanner's key-image and view-key steps become `KeyActor` operations, and `ViewMaterial` loses its secrets (`OW-F7`).
   - The refresh producer becomes a worker that owns no secret.
   - `KeyActor`'s signing and proving move off the shared runtime (`OW-Q3`, `OW-F11`).
   - Scan cost and signing time are measured on the floor device before and after.
4. **The curve tree on its own thread.** `CurveTreeActor`'s redb work leaves the shared runtime (`OW-Q3`). Spend readiness becomes a question to it, not a published copy (`OW-Q2`).
5. **The pending-tx owner and the submit driver.** `PendingTxState` and the driver move into one actor, and its resend and tick are messages (`OW-F8`, the driver's second holder).
6. **The engine lock goes.**
   - The registry holds actor handles (Path B) in `shekyl-wallet-rpc`. The GUI wallet converts in a paired PR, because it holds the same type.
   - The tenant slot, serving slot, pending-post gate and shard alarms each get the owner the change gives them.

**The node:**

7. **The dialer's `Shared` gets its writer** (`RC-Q` rule 4). The session hooks and attempt tasks send messages, and the owner rings its own bell (`OW-F4`).
8. **The relay's state is all the relay actor's.** `Held` and `Doors` move into it. Its snapshot and origins become questions to it (`OW-Q2`), which retires `OW-F14`.
9. **The connector's commit leaves the async worker** (`OW-Q3`). Every inbox states its bound, the pool's node inbox and operator reads included (`OW-Q4`).
10. **The miner's job board and found-block mailbox become one core** (`OW-Q1`).
11. **The I/O under shared locks leaves them** (`OW-F1`), and the sync forwarder's wake moves into the pool's handle (`OW-F4`).

Packages 1, 2 and 6 are in that order, with 3, 4 and 5 after 1 and before 6. Packages 7 to 11 are independent of each other and of the wallet's. Every proposed decision lands in a package: `OW-Q2` in 4 and 8, `OW-Q3` in 3, 4 and 9, `OW-Q4` in 9, `OW-Q1` in 10. The three defects in §4 are one small PR, first, needing no ruling.

**Who builds.** The wallet packages are the wallet lane's. Packages 7 to 11
are the p2p, relay, ingest and mining owners' lanes'. Rick names them.

### OW-Q6. Does the ledger owner save each merge? — PROPOSED: yes, if the floor allows

- **The choice.** Today a crash costs a re-scan from the last save (`OW-F10`).
- **Recommendation.** The ledger owner saves when a merge changes the ledger.
- **Cost.** A seal and an fsync per refresh that finds anything. They are measured on the floor device before the ruling is final. If the cost is too high there, the alternative is a save on a block count, stated and derived, not chosen.

## 6. Not read

- Whether a merge records anything a re-scan cannot rebuild (`OW-F10`).
- The tasks behind the node's archival view and its witness ring's claim and seed.
- The full list of timing-engine handle holders.
- Each of the socket table's 15 sites past the ban path.
- The GUI wallet's own use of the engine lock, beyond its holding the type.
- The persona host's move onto the shared Tor supervisor (#1793, in flight). It changes the wallet's Tor owners, and §3.1 describes them before it.
- Floor-device figures for every cost above: none is taken.
