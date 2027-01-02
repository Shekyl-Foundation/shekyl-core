# Shard view — the view hash of a `W`-byte shard and the fetch that produces it

**Status:** OPEN — Round 0 opened 2026-10-08. `SV-D1`, `SV-D2`, `SV-D3`,
`SV-D9` **RULED** (Rick, 2026-10-08, in review of the shard-view plan);
`SV-D4`…`SV-D8` **PROPOSED** with defaults, built as proposed and reopened on
review. `SV-D10` **PROPOSED 2026-10-10** (byte-derived texture layer; default
not now). `SV-D11` **REJECTED 2026-12-21** (one deadline for a whole fetch
attempt). `SV-D12` **REJECTED 2026-12-21** (a rate floor on a fetch's body).
`SV-D9` is **LIFTED 2026-11-12** (#1344): every node with a Tor
serves the view through its fetch scheduler; a node with Tor off refuses it.
Landing order §4: steps 1, 2a, 2b, 3 and 4 **landed** (2026-10-08/09).
2c's serve read landed 2026-10-10: `StoreShardProvider` over a
`BodyStoreReader`, the writer owned by `StakeEngine` (`WSS-Q1`(a)).
Fill (`WSS-Q4`) remains open. Erase (`WSS-Q8`) runs when the pin-release gate clears a shard. The reader
decrypted, so `WSS-Q13` was not met, until 2026-11-02 (#1261): the provider
now reads through a body-store actor that owns the store and its key, one
chunk copy per message (`CURVE_TREE_CLIENT.md` §11.1). The round stays OPEN on `SV-D4`…`SV-D8`'s
review and `SV-D10`. Visualization continuation
(entropy audit, CVD gate, candidate.v2 criteria) is in
[`../V3_SHARD_VISUALIZATION.md`](../V3_SHARD_VISUALIZATION.md) *SV-D
continuation*.
Identifier family `SV-D` (index row `SV-D1…SV-Dn`, registered at birth per
rule 194 §1). Decision authority: Rick. Companion to
[`../V3_SHARD_VISUALIZATION.md`](../V3_SHARD_VISUALIZATION.md) (what a
rendering is), [`ARCHIVAL_SHARD_FETCH.md`](ARCHIVAL_SHARD_FETCH.md) (the
client that fetches a shard), and
[`ARCHIVAL_SHARD_SELECTION_LIST.md`](ARCHIVAL_SHARD_SELECTION_LIST.md) §14
item 2 (the operator RPC this document re-grounds).

**One sentence.** Any wallet, and shekyl-web, draws any archival shard from a
seven-field aggregate the daemon produces by **fetching the shard body from an
archivist and hashing the archival bytes it verified** — never from skeleton
rows alone — so that a view is ordinary shard traffic and the picture is a
function of the bytes an archivist actually holds.

---

## 1. What was found (the premises this round corrects)

Recorded as findings, not as a plan, because each refutes a sentence some
live document still carried on 2026-10-08.

1. **The wire's `shard_hash` was the retired geometry's root.** The
   `request_archival_shard` response copied the frozen curve-tree sub-root
   `R_k` (`FrozenSegmentRecord.r_k`; the leaf-segment partition `PDM-Q12`
   retired) into `shard_hash`. A `W`-byte shard (`SHT-Q2`,
   `shekyl_types::shard_of`) has no stored hash and, until this round, no
   definition. The visualization's seed was therefore undefined for every
   shard that exists.
2. **The fetch never needed a shard-level hash.** Sub-PR 2 of the fetch
   round verifies **per transaction** against the two retained digests
   (`txs_prunable_hash`, `txs_pqc_auth_hash`). A shard-level hash is the
   visualization's identifier, not the challenge's, and the two must not be
   confused (`SV-D1`).
3. **The five counts are skeleton-derivable; the hash must not be.** Block,
   transaction, output, coinbase-output counts and the timestamp span are
   permanent skeleton rows every node keeps after pruning. A view hash that
   were also skeleton-derivable would make the fetch pointless — exactly the
   wrong shape, since the fetch *is* the point (`SV-D2`).
4. **Nothing in the view path was buildable.** `shekyl-p-fetch` ships the
   leaf unit (`ServedFrameHeader`, `R_k` recompute — the frame deleted
   2026-10-08, `R_k` leaves with the client commit); the tx-range body is
   fetch Sub-PR 2, unbuilt at round open; the C++ shim's
   `shekyl_daemon_operator_shard_fetch` was a typed miss (deleted with
   `SV-D3`, step 3); the serve side for `W`-shard bodies is the wallet
   lane's store rebuild (`WSS-`, behind `WSS-Q1`); and the daemon's store
   can answer none of the scheduler's facts (`SV-D9`). The ordering in §4
   follows from this.
5. **The method is admin-only and must stay so while it fetches** (`SV-D6`; SUPERSEDED 2026-11-10 by IG-Q91: it is in `chain`, bounded by IG-Q90).

---

## 2. Rulings

### `SV-D1` — RULED 2026-10-08: the view hash requires the pruned components

The visualization's `shard_hash` is a digest **over the shard's archival
bytes** — each in-domain transaction's prunable region and `pqc_auths`, the
`SHT-Q2` archival good — in storage order. It is **not** derivable from
skeleton rows: a node that discarded the body cannot compute it, and a node
that holds only the per-transaction verification digests cannot either.

```text
view_hash(k) = cSHAKE256(
    customization = "shekyl/archival-shard-view-hash-v1",
    input = shard_id_le[8]
          ‖ for each tx_id in [b_k, b_{k+1}) in storage order:
                txid[32]
              ‖ prunable_len_le[8]  ‖ prunable_bytes
              ‖ pqc_auths_len_le[8] ‖ pqc_auths_bytes
)[..32]
```

- **Distinct from the verification digests.** `txs_prunable_hash` and
  `txs_pqc_auth_hash` are per-transaction, retained on every node, folded
  into the txid, and are what a challenge's per-tx verify checks. The view
  hash is per-shard, never a skeleton row, never consensus, and never on the
  wire from `P` — a value supplied by the archivist would be a claim about
  the body, and the picture is a function of the body.
- **The input is the bytes, not their digests.** Folding the two retained
  digests would reproduce finding 3. The function takes byte slices; a call
  site that passes a digest is the review's catch, and the gate is `rg` for
  the function's name finding no caller that passes `txs_prunable_hash` or
  `txs_pqc_auth_hash`.
- **Length-framed and txid-bound.** The per-tx `txid` binds order and
  identity; the two length prefixes keep the concatenation injective.
- **Domain separation** per rule 30: a new cSHAKE256 customization string,
  registered in `shekyl-crypto-pq`'s domain registry with the other
  `shekyl/…-v1` strings.
- **One home** (rules 05 and 118): the word `ShardViewHash` is a
  `shekyl-types` newtype beside the other 32-byte names; the computation
  is `shekyl_archival_retention::ShardViewHasher`, a streaming fold
  (`begin(ShardId)`, `fold_tx(ArchivalTx { txid, prunable, pqc_auths })`,
  `finish() -> ShardViewHash`) in the crate that owns the other archival
  cSHAKE labels, with `shard_view_hash(..)` as that hasher run once. The
  fetch client folds it in the same pass that verifies (`SV-D8`); a local
  holder folds it over its own store; the Python fake chain in
  `shekyl-dev/visualization` mirrors the same fold over its synthetic
  component bytes so recipe pins stay shared. The known answer
  (`known_answer_v1`, shard 7, two transactions) is pinned on both sides.
- **Falsifiers.** A store with the archival bytes discarded returns a typed
  refusal, never a hash; the KAT vector pins the fold over a two-transaction
  fixture; flipping one archival byte that leaves every skeleton row intact
  is impossible by construction (the txid moves), so the avalanche check is
  the visualization's existing one over the resulting hash.

### `SV-D2` — RULED 2026-10-08: the aggregate is the product of a real fetch

A view request is a **fourth scheduler** of the same `fetch()` challenge and
organic reads use (`SF-D1`, `SL-D8` §10.2), and its answer is built from the
body that fetch verified: `shard_hash` by `SV-D1`'s fold, `tx_count` and
`output_count` by counting what streamed past, with `block_count`,
`coinbase_output_count` and `time_range_seconds` read from skeleton rows for
the shard's block span (`SV-D4`). The fetch is the point — a view adds
ordinary shard traffic an archivist cannot distinguish from a read — and a
skeleton-only answer is **REJECTED** for the view. Answering from bytes this
node already holds (a staker's own set, or a prior view-cache) is still this
scheduler, as `SF-D1` already allows.

### `SV-D3` — RULED 2026-10-08: nothing of this is written in C++

The daemon's part is served natively in `shekyl-daemon-rpc` behind a `RK-D7`
facts trait. `src/rpc/archival_shard_fetch.{h,cpp}`,
`core_rpc_server::on_request_archival_shard` and
`COMMAND_RPC_REQUEST_ARCHIVAL_SHARD` are deleted, not kept as a shim, and the
`shekyl_daemon_operator_shard_fetch` FFI goes with its last C++ caller. The
scheduler, the verifier, the hash and the cache are Rust
(`RULE_20_RUST_VS_CPP.md`: parses untrusted input, defines a contract other
code consumes).

*Landed 2026-10-08 (step 3).* `shekyl_daemon_rpc::shard_view` holds the
trait (`ShardViewFacts`), the method and its refusal mapping; the wire types
are `shekyl_rpc_types::archival` (`CORE_RPC_VERSION` 3.43; 3.42 was taken by `get_info.already_generated_coins` on merge); every C++ site
named above, `src/shekyl/shekyl_daemon_fetch.h`, the C ABI struct and the
`core_rpc_ffi.cpp` dispatch row are deleted. The C++ error-code header keeps
the three slots (-22, -24, -25) as a note so they are not re-minted there.
The facts trait's one shipped implementation is `SV-D9`'s.

### `SV-D4` — PROPOSED: aggregate semantics for a `W`-byte shard

A shard is a `tx_id` range `[b_k, b_{k+1})` (`PDM-Q-F32`, `SHT-Q2`); its
boundaries fall mid-block. Default semantics, one definition per field:

| Field | Definition | Source |
|---|---|---|
| `tx_count` | in-domain transactions in `[b_k, b_{k+1})` | the verified stream |
| `output_count` | outputs of those transactions **plus** coinbase outputs of the block span | stream + skeleton |
| `coinbase_output_count` | coinbase outputs of every block in `[h_first, h_last]`, where `h_first` holds `b_k` and `h_last` holds `b_{k+1} − 1` | skeleton |
| `block_count` | `h_last − h_first + 1` | skeleton |
| `time_range_seconds` | `timestamp(h_last) − timestamp(h_first)` | skeleton |
| `shard_hash` | `SV-D1` | the verified stream |

A block that holds a boundary is counted in **both** adjacent shards; this is
stated rather than hidden because `coinbase_ratio` reads it. Shards are
non-empty by the static relation `max archival length < W`, so the span is
never empty. `coinbase_ratio` stays a derived feature
(`coinbase_output_count / output_count`, ruling A).

### `SV-D5` — PROPOSED: closed shards only; cache keyed on the close

The open tip shard is refused with a typed error, never rendered: its
picture would change every block and the integrity signal
(`V3_SHARD_VISUALIZATION.md` property 1) would false-alarm. A closed shard's
aggregate is immutable below the reorg window, so it is cached keyed on
`(shard_id, close_height, hash_of(close_height))` and invalidated when the
block at `close_height` changes. The response carries `close_height` so the
rendering-spec version can be pinned to chain data (the *Spec version is
chain data* ruling).

*As built (2b, 3).* The scheduler's `ViewRefusal::Open { shard_id,
open_shard, remaining_to_close }` carries how many archival bytes the open
shard still needs when that is the shard asked for (`None` for an id past
it); the RPC answers it as `RefusedByMethod`, `shard.open`.
A closed shard is refused in one of three states, each `RefusedByMethod` on
its own code (Rick, 2026-12-17; `ShardRefusal` in
`rust/shekyl-rpc-types/src/shard_refusal.rs` is the one spelling of all of
them, and `SL-D18`'s handoff takes the same codes):

| Code | State | Parameters |
|---|---|---|
| `shard.unfinal` | closed, and the chain can still undo the block that closed it, so no holder owes the body. Answered from the skeleton before the permit, the lane slot and the dial | `id`, `closing_height`, `final_height`, `height` (the tip) |
| `shard.unheld` | final, and no bonded persona holds it. Nobody is dialled | `id` |
| `shard.unavailable` | final, holders were tried, none served it | `id`, `holders`, `attempts`, `outcomes` |

`final_height` is the closing height plus the reorg cap in force, the
operand CEN-J15 admits a join by. `holders` is how many holders were tried
and `attempts` how many attempts that took: a redial is another attempt on
the same holder. `outcomes` is one word for each attempt, in dial order,
joined by commas: `timeout`, `unreachable`, `cut-short`, `tor-down` (this
node's own, lost while the fetch ran), `missing` (404), `refused` (400),
`faulted` (503), `unsigned`, `malformed`, `bad-countersignature`, `mismatch` (the body is not the `R_k` the chain
records). The message says the same in plain words, each way an attempt
ended once, with how many it ended.

**A holder left on a failed dial** (`timeout` or `unreachable`) has its
descriptor asked for by this node's managed Tor, and the view does not wait
for the ask: the refusal comes when it would have, and the next view of
that holder dials a current descriptor (Rick, 2027-01-01;
[`SF-D14`](ARCHIVAL_SHARD_FETCH.md), "A view read after a failed dial").

**This node's own Tor down is no state of the shard** (Rick, 2026-12-20).
A fetch that finds it down before any dial refuses `shard.tor-down`, with no
parameters, and no attempt is recorded against a holder: not on the wire,
not in the attempts' log lines. Tor lost while the fetch runs ends it with
one `tor-down`, the last outcome of its `shard.unavailable`. Neither goes on
to another holder, whose dial the same Tor would carry. The client reads it
two ways, the managed Tor having no address or Tor's address taking no
connection (`Stall::NoRoute`). A holder the proxy answered for and could not
reach is `unreachable`. `shard.tor-off` is a node configured to run no Tor.

**Nor is this node being behind the chain.** A request is anchored at this
node's tip less the anchor depth, and a holder admits an anchor within the
anchor lag `L` of the one its own tip gives (`SF-D5`,
`PASS_ANCHOR_LAG_BLOCKS`). A node more than `L` blocks behind the best chain
it has verified is refused by every holder at that chain's tip, with a 400,
and its own tip is too old to say which shards are closed, final or held. So
it refuses `shard.behind` first, with `height` (its tip) and `target` (the
best verified chain's), before the skeleton is read, the permit taken or
anybody dialled (`DeskViewFacts::caught_up`,
`rust/shekyl-node/src/shard_view.rs`). A node is a block or two behind
for a moment at every block; that is inside `L`, and it asks as usual. The
four-node run under `SV-D11` is where this was seen: 103 of its 152 failed
attempts were one node at block 3,096 asking while it synchronized, each
counted `refused` against a holder. The wallet answers `-29229`
`DAEMON_SYNCING` for a view and for a stake's handoff, which takes the
view's codes. The plan waits as `NodeSyncing`.

A challenge read takes the same check and waits instead of failing (Rick,
2026-12-21). The bundle producer starts no read at a wake where the node is
outside `L` (`holds_reads`, `rust/shekyl-chain-ingest/src/bundle_producer.rs`):
the read has not started, so it spends no attempt of its draw, and it runs
at the first wake inside `L` if its block's window is still open. Mining
already refuses while the node synchronizes, which covers new blocks; this
covers the reads already due. One function states the rule for both,
`requester_within_lag` (`rust/shekyl-archival-retention/src/pass_anchor.rs`).

**Identities stay in the daemon's log (`SF-D12`); outcomes go on the wire.**
The persona's id, its onion address and an attempt's times never cross,
because the caller has no use for them: it acts on the state and the
outcomes, and minimal disclosure keeps the rest in the log.
Each attempt writes one log line as it ends, the one that serves included:
the shard, the caller's lane when it is a view or a handoff, the persona, the
error if it failed, and how long it took in milliseconds. `dial_ms` is the
proxy and the rendezvous, `head_ms` the request and the answer's head,
`body_ms` the rest of the answer, and `total_ms` all of it with the receipt's
check. A step the attempt never reached has no field, and the wait for a
fetch slot is in none of them. The bundle producer's reads write the same
line with no lane. An attempt whose caller has gone writes none.
The line is at `info` under the `archival` subsystem, and the base level is
`warn`, so an operator turns it on with
`log-category = { archival = "info" }`, without a restart.
When a shard has a single holder, the bond records say who that is, so an
outcome for that shard is an outcome for that persona. That is accepted and
nothing is built for it (Rick, 2026-12-17): the records also publish the
persona's endpoint, so an outcome tells its reader nothing a direct dial
would not.

The cache key is the close block's hash alone —
`close_height` is a function of the shard under one chain, so the pair adds
nothing the hash does not already distinguish. **A viewer's key is
`(shard_id, shard_hash)`** (amended 2026-10-09 on review): the close block's
hash is not on the wire, and `close_height` alone would keep a stale picture
across a reorg that replaces the closing block at the same height; the view
hash moves with the body, which is what a cached picture is a function of.

### `SV-D6` — SUPERSEDED 2026-11-10 by `INPUT_GRAMMAR.md` IG-Q90 and IG-Q91: the method is in `chain`, under a bound

SUPERSEDED: `shard_fetch` is in the `chain` grant (IG-Q91), so a wallet on
the view listener reads a closed shard's view. The cost this section kept
the method restricted for — a call spends an archivist's Tor bandwidth on a
3 MB body — is bounded instead (IG-Q90, `RPC_CHANNEL.md` §6.3): bounded
callers share one flight, which ends when the last of them has left
(ruled 2026-12-19), a cached view and a joined flight are free, a
refused caller is `bound.shard` and is not queued, and the bundle
producer's reads hold slots no view takes. Built 2026-11-12 (#1344).

### `SV-D7` — PROPOSED: ruling A's criterion re-keyed to the `SHT-Q2` unit

Ruling A's admissibility criterion says *"data any holder of the shard can
read from the shard's serialized blocks"*. A holder under `SHT-Q2` holds the
**archival good** (prunable regions and `pqc_auths`), not blocks; block
headers, coinbases and timestamps are skeleton rows every node holds. The
criterion's intent is unchanged — a rendering publishes nothing that holding
the shard does not — and its wording is re-keyed: *held archival bytes plus
the skeleton every node holds*. The four admitted features remain admitted
under the re-keyed text; the hash input is the archival good only (`SV-D1`).

### `SV-D8` — PROPOSED: the hash is folded by the verifying pass

Sub-PR 2's client verifies **as it reads**, one transaction resident
(`PDM-Q6` item 5). The view hash is one 32-byte running state folded by that
same pass after each transaction verifies; a refused transaction aborts the
fold and the fetch. No body is buffered to be hashed afterwards, so `SF-D7`'s
memory leg (`N` times one transaction's peak) is unchanged by the view.

### `SV-D9` — RULED 2026-10-08, LIFTED 2026-11-12 (#1344): the daemon had no facts source for the view until the store cutover

**Finding.** The scheduler (step 2b) reads two things no shipped daemon can
answer. `ShardFacts::shard(k)` needs a `W`-shard skeleton: the shard's
`ExpectedShard` (the per-transaction `TxidParts` rows of its tx-id range and
the cumulative archival length ahead of it) and the block span the range
falls in. `HolderSource::holders_of(k)` needs the shard's bonded holders
with their serving endpoints and hybrid verifying keys. The daemon runs on the C++ LMDB
(`DAEMON_REDB_STORE.md`: *the daemon still opens LMDB only*), and the LMDB
has **no `txs_archival_len` row** — that column is born Rust-only in
`shekyl-chain-store` (`codec/schema_version.rs`) — so it cannot place a
`SHT-Q2` boundary at all; its shard surfaces (`archival_shard_coverage.cpp`,
`get_archival_emission_claim_source`) are keyed on the retired leaf-segment
partition. Its bond-record read reaches Rust only as a per-id presence probe
(`get_archival_bond_hybrid_pubkey` behind `SubmitFactsFfi::bond_record_exists`),
not as holders-per-shard with endpoints. `shekyl-chain-store` has the
per-transaction length and the bond records, but no shard-range or
cumulative-archival-length index either; that read is owed with the cutover.

**Ruling** (Rick, in review of the shard-view plan: *"That is definitely a
blocker. We do need to wait on that, or that becomes the plan."*). No C++ is
written to close the gap (`SV-D3`), and no Rust adapter is faked over the
LMDB. Step 3 landed the RPC over its `RK-D7` trait with one interim
implementation that refused every request with its own code, a statement
about the daemon (*this daemon holds no archival skeleton and serves no
shard view*), so a viewer showed that state and never mistook it for a miss
(`23-disposition-visibility`). The scheduler was linked into the daemon
image with no production caller: **STAGED**, consumer named below. That
interim implementation, its refusal and the wallet's cause for it are
deleted (Rick, 2026-11-12): once the lift below landed, no daemon wrote it.

**Lifted (as built at `34255a8945`, #1344).** The store flip (`DRS-X`)
made `shekyl-chain-store` the daemon's live store, with the shard-range read,
the block span for a tx-id range and the bond records joined to serving
endpoints (`shekyl_chain_ingest::shard_facts`). A node with a Tor builds
one fetch scheduler over those facts (`rust/shekyl-node/src/producer.rs`),
shared with the bundle producer when it mines, and hands the RPC
`DeskViewFacts`, the `ViewDesk` adapter (`rust/shekyl-node/src/shard_view.rs`),
through the node's handles. `shekyl-node` is where the store and the
scheduler meet; the RPC crates stay out of the fetch client
(`check_p_fetch_dep_cut.py`). A node with Tor off has no client to read
through and hands the RPC `TorOff`, which refuses `shard.tor-off`
(IG-Q90). The falsifier's line exists: `impl ShardViewFacts for
DeskViewFacts` in `rust/shekyl-node/src/shard_view.rs`, over
`shekyl-chain-store` rows. A daemon with no node answers `NotReady` like
every other absent handle.

**`PDM-Q9` note.** The view cache is an in-memory map of a public aggregate,
held by the RESTRICTED listener's process and keyed on the close block's hash.
It is episodic — gone at restart, re-derived from a fetch — and correlates
with nothing about this node's own holdings, so it is not the persistent,
posture-correlated serving state `PDM-Q9` forbids in the daemon. If a future
change proposes persisting it, that is a `PDM-Q9` question, not a cache
tuning.

### `SV-D10` — PROPOSED 2026-10-10: a byte-derived texture is a new wire field, not a v1 layer

**The question.** Should `shard_fetch` / `get_shard_view` grow a
small, deterministic sketch of the shard's archival bytes — a 64×64
local-entropy map or a byte-class histogram on a Hilbert-curve layout —
so a later compositor can paint a texture that *is* the shard, not only
a hash of it?

**Why it is a round question.** The renderer today sees the aggregate
(`SV-D1` hash + `SV-D4` counts). Folding a sketch into the view is a
wire change and a new renderer input, so it cannot land as a
`RENDER_REVISION` bump inside `candidate.v1` (*Spec version is chain
data*; `V3_SHARD_VISUALIZATION.md` *candidate.v2 criteria*). The
verifying pass (`SV-D8`) already touches every byte; the sketch is
nearly free *to compute*. It is not free *to specify*.

**Admissibility.** The sketch is a deterministic function of
holder-readable archival bytes (ruling A, re-keyed `SV-D7`). It
publishes nothing holding the shard does not. Closed-world: it is chain
data, not a locale or a wallet setting.

**Default (rule 21): not now.** candidate.v1 stays hash-seeded. No field
is reserved on the wire (a reserved field is a `RESERVED` contract
entry, not a code symbol — `23-disposition-visibility`).

**Reopening criterion.** The perceptible-bit audit in
`V3_SHARD_VISUALIZATION.md` is ruled **and** a named viewer (CLI, GUI
Shards page, or shekyl-web) can state a job the hash picture cannot do
that the texture would. Re-evaluation shape: design-round 1 of this
question, decided by Rick; a `candidate.v2` is minted in the same change
that admits the field.

**Falsifier of a silent land.** `rg 'texture|byte_sketch|binvis|hilbert'
rust/shekyl-rpc-types rust/shekyl-wallet-contract rust/shekyl-shard-visual`
returns a production field or renderer input before this question is
RULED admit.

### `SV-D11` — REJECTED 2026-12-21: one 240 s deadline for a whole fetch attempt

**The proposal** (#1922, 2026-12-19). An attempt would end 240 s after its
dial began, with an outcome word of its own, `too-slow`. For the largest shard
that is a floor of 13.1 KB/s on the holder's rate. Its purpose was a holder
that drips: any byte restarts the 30 s stall bound, so one byte every 29 s
holds an attempt for the whole 600 s body bound (`Timeouts::DEFAULT`,
`rust/shekyl-p-fetch/src/client.rs`).

**Why it is rejected** (Rick).

- **It would cut honest holders the serving end is built for.** #1928 sized
  serving for a reader at 5,000 B/s, the pace that takes a whole shard to the
  600 s bound. Through an onion whose Tor was held to 10 KB/s, it measured
  whole shards served in 412 s and 423 s. A 240 s deadline cuts both.
- **The 600 s body total already bounds a holder that drips.**
- **A dripping holder in a view does not take the handoff's slot.** #1935
  reserves one of the view desk's two slots for a handoff, so the host's own
  handoff runs beside it. Bounded callers also share one permit between them
  (`BOUNDED_FLIGHTS`, `rust/shekyl-archival-fetch-sched/src/view.rs`), so a
  bounded caller's handoff is still refused as busy while a bounded view
  drips, until that view's fetch ends.

**The measurements,** kept because any later bound starts from them.

*The testnet, 2026-12-20.* One node fetched every closed shard three times,
restarting between passes: 142 attempts that reached a holder's body. 123
served. The other 19 were cut by the holder, whose send buffer hid a slow
reader's progress (#1928). They are counted here at the time the whole shard
would have taken at their own pace:

| | Attempts | Over 120 s | Over 150 s | Over 180 s | Over 240 s | Over 300 s | Slowest |
|---|---:|---:|---:|---:|---:|---:|---:|
| Served | 123 | 8 | 5 | 2 | 1 | 0 | 292 s |
| Cut, at their own pace | 19 | 14 | 8 | 3 | 0 | 0 | 206 s |
| **Both** | **142** | **22** | **13** | **5** | **1** | **0** | |

The typical fetch took 11 s. The slow ones came together: the first pass had
21 of the 22 over 120 s. One node's Tor was slow for an hour, across all six
holders, and the next two passes were not.

*The record behind `W`.* Its five runs fetched a 3,326,976-byte object, larger
than any shard:

| Run | Finished | Over 90 s | Over 120 s | Over 150 s | Over 180 s | Slowest |
|---|---:|---:|---:|---:|---:|---:|
| 2026-09-30, the worst day | 397 | 14 | 6 | 1 | 1 | 196 s |
| 2026-10-01, proof of work off | 303 | 6 | 2 | 1 | 0 | 152 s |
| 2026-10-01, proof of work on | 307 | 2 | 1 | 0 | 0 | 130 s |
| 2026-10-02, floor device serving | 608 | 8 | 4 | 2 | 2 | 210 s |
| 2026-10-02, its control | 621 | 6 | 1 | 0 | 0 | 147 s |
| **All** | **2,236** | **36** | **14** | **4** | **3** | |

A 240 s deadline would have cut 1 of the testnet run's 142 and none of the
record's 2,236.

*Four nodes, 2026-12-20T16:04Z to 2026-12-21T04:35Z.* Two build machines, a
seed host and a miner host, each running a node of its own at `dev`
`3d97e39fa3`, fetched every closed shard (0 to 60, 2.89 to 3.11 MB) in thirteen
passes about an hour apart: 3,307 attempts at six holders, 3,155 served. Of
those served, 21 took over 60 s, 7 over 120 s and 2 over 240 s: 313 s at
9.7 KB/s and 336 s at 8.9 KB/s. The tables by host and by holder, the parser
and the logs are in shekyl-dev, `claude/shard-rate-1922-20261221/` at
`64658f65`.

| Served attempts | p50 | p90 | p99 | Extreme |
|---|---|---|---|---|
| Total time | 10.5 s | 19.2 s | 52.3 s | 335.8 s |
| Dial | 2.1 s | | 17.8 s | 58.2 s |

| Served attempts | p50 | p10 | p1 | Slowest |
|---|---|---|---|---|
| Rate over the body | 409 KB/s | 199 | 73 | 8.9 |

Slowness was the circuit's more than the holder's: five of the six holders each
served at least one shard below 30 KB/s, and every holder's median was 366 KB/s
or more. Of the 152 attempts that failed, 103 were one node asking while it was
behind the chain, 18 were answered 503, 17 were dials that timed out at 60 s,
ten were truncated bodies and four stalled. Five of the truncated bodies were
slow, the cut #1928 fixes, which these nodes and holders ran without. The other
five were quick. Two of them, from one holder at about 50 KB/s, ended at
2,621,440 and 2,654,208 bytes, whole multiples of 32 KiB, and the second is
the count #1928's cut left on the slow ones: the same cut. Three ended in the
middle of a body, at 260,454, 1,839,646 and 2,227,372 bytes after 8 to 22 s,
at three holders and three hours: a connection lost under way. All five were
served by a second dial of the same holder, 5 to 24 s long.

**Reopening criterion.** Either attempt times from several nodes show that
honest fetches finish well inside a lower bound, or a holder that drips is seen
on the testnet. The four-node run does not meet the first: two honest fetches
took over 300 s. Decided by Rick.

**Falsifier of a silent land.** `rg 'too-slow|TooSlow' rust/shekyl-p-fetch
rust/shekyl-archival-fetch-sched` returns a production outcome before this
entry is reopened.

### `SV-D12` — REJECTED 2026-12-21: a rate floor on a fetch's body

**The proposal** (Rick's direction for #1922, 2026-12-20). In place of
`SV-D11`'s one deadline, an attempt would end once its body, after a grace
period, came in slower than a floor, and the attempt limit would be derived
from that floor.

**Why it is rejected** (Rick), on the four-node measurement under `SV-D11`
(its tables, parser and logs: shekyl-dev `claude/shard-rate-1922-20261221/`
at `64658f65`).

- **There is no room for one.** The slowest honest fetch came in at
  8.9 KB/s, and the 600 s body bound already floors a shard at 5 KB/s.
- **It buys little.** A floor that spares honest holders shortens the time one
  that drips can hold an attempt from 10 minutes to about 6.
- **It could not stop at views.** The floor would have to apply to challenges
  too, or a holder could tell a view from a challenge by it. On a challenge
  it puts an honest slow holder at risk of a slash.
- **Slow-holder griefing is accepted.** It is contained by the handoff's own
  slot (#1935), the random holder draw and the wallet asking again.

**Reopening criterion.** A holder that drips is seen on the testnet and the
three containments above do not hold it: a handoff or a view fails for it
after the wallet has asked again. The evidence is the attempt log of #1921
on the testnet: an attempt near the 5 KB/s floor for most of its body,
followed by a failed retry. Decided by Rick, as a challenge change first.

**Falsifier of a silent land.** `rg -i 'rate_floor|RateFloor|min_rate|MinRate'
rust/shekyl-p-fetch rust/shekyl-archival-fetch-sched` returns a production
symbol before this entry is reopened.

---

## 3. What the view does not add

No archivist HTTP path beyond `RF-R1`'s `/shard/{id}`. No body on any wallet
RPC or web response. No browser port of the compositor. No caller tag: the
archivist sees a read. No pass record: only the challenge caller files one
(`SF-D8`), so a view cannot be farmed for serve credit.

---

## 4. Dependencies and landing order

Each PR lands on `dev` inside rule 06's window; this is a sequence, not a
branch.

| Step | What | Owner | Blocked on |
|---|---|---|---|
| 1 | `SV-D1`'s fold in `shekyl-types`, its KAT, the domain-registry entry; the Python mirror and re-pinned fixtures | this round | — |
| 2a | fetch Sub-PR 2 client: tx-range frame, streaming per-tx `ContentVerify`, range-derived response ceiling, `ServedFrameHeader` / `recompute_segment_r_k` out of the client path | `SF-` (FOLLOWUPS row) | — |
| 2b | the scheduler: `shekyl-archival-fetch-sched` as a real `fetch()` scheduler (holder draw `SF-D10`, `MAX_INFLIGHT = 8`, `SF-D6` outcomes), the view caller folding `SV-D1`/`SV-D4`, the `SV-D5` cache | this round | 2a |
| 2c | the serve read: `StoreShardProvider` over a `BodyStoreReader` streams the tx-range frame. The writer is `StakeEngine`'s (`WSS-Q1`(a)). Fill (`WSS-Q4`) is not written, so an empty store answers 404 until fill. Erase (`WSS-Q8`) runs when the pin-release gate clears a shard. The reader decrypted (`WSS-Q13` unmet) until 2026-11-02, when the reads moved to the store's owning actor (#1261) | the wallet lane (`WSS-`) | fill `WSS-Q4`, erase `WSS-Q8` |
| 3 | the method natively in `shekyl-daemon-rpc` (`shard_fetch` since 4.0); C++ deleted (`SV-D3`); `close_height` on the wire — **landed 2026-10-08** over the interim refusing facts (deleted 2026-11-12); the `ViewDesk` adapter in `rust/shekyl-node` — **landed 2026-11-12** (#1344, `SV-D9` lifted) | this round | 2b |
| 4 | wallet RPC method (contract registry), CLI and GUI local render, shekyl-web server PNG route — **landed 2026-10-09**: `get_shard_view` SPECIFIED (`wallet_rpc.yaml` 0.11.0; codes `-29534` `SHARD_STILL_OPEN`, `-29535` `SHARD_UNAVAILABLE`, `-29536` `SHARD_VIEW_NOT_OFFERED` with `data.cause` `restricted` \| `skeleton_absent`; 0.17.0 adds the cause `tor_off` and `-29537` `SHARD_VIEW_BUSY` for `bound.shard`; 0.42.0 adds `-29548` `SHARD_NOT_FINAL` for `shard.unfinal` and `-29549` `SHARD_NO_HOLDER` for `shard.unheld`, and `-29535` carries the holders, the attempts and the outcomes; 0.45.0 adds `-29558` `SHARD_NODE_TOR_DOWN` for `shard.tor-down`; 0.53.0 answers `-29229` `DAEMON_SYNCING` for `shard.behind`), the daemon call and refusal mapping once in `shekyl-wallet-contract::shard_view::fetch_shard_view`, served by `shekyl-wallet-rpc`; CLI `shard fetch <id> [--png <path>] [--size <n>]`; GUI `get_shard_view` contract adapter drawing locally; `shekyl-shard-render` (`shekyl-shard-visual`, feature `cli`) for shekyl-web, whose `/api/shards/{id}/view[/png]` routes call the site daemon's unrestricted listener; the `ArchivalShardSource` stub deleted | this round | 3 |

**What a viewer shows today.** A daemon with a Tor fetches the view, so a
viewer shows the picture or one of the states below. A daemon with Tor off
answers `shard.tor-off`, and the viewer shows *not offered by this
daemon*. One whose Tor is on and not running answers `shard.tor-down`
(`-29558`), to retry once it is. One too far behind the chain answers
`shard.behind` (`-29229`), to retry once it has synchronized. A bounded caller turned away while another's flight is out sees
`-29537`, a transient state to retry.

A fetch against the serve reads the tx-range frame from `P`'s body store
(`StoreShardProvider`). Fill (`WSS-Q4`) is not written, so a store that
holds no shard answers 404 and the viewer shows *"this archive could not
be retrieved"*, a visible state, never an empty picture (rule 82). That
404 is an empty store, not evidence against the holder (`SF-D8`
amendment, 2026-10-08). Erase at the second absent epoch (`WSS-Q8`)
asks the stake actor to drop that shard's body row when the pin-release
gate clears it. The reader decrypted, so `WSS-Q13` was not met, until
2026-11-02 (#1261, `CURVE_TREE_CLIENT.md` §11.1).

---

## 5. Reopening

- `SV-D1` reopens only if the archival good's definition moves (`SHT-Q2`
  re-keyed); the customization string then bumps to `-v2` and the spec
  version activates at a height (*Spec version is chain data*).
- `SV-D2` reopens if a storage-only path is shown to exercise the serve
  endpoint end to end without a fetch client (the same clause as `SF-D1`).
- `SV-D4`…`SV-D8` are defaults; the review that lands step 2b rules them.
- `SV-D9` is lifted (2026-11-12). A proposal to answer the view from
  anything but the chain store's rows, or from C++, reopens `SV-D3`.
- `SV-D10` reopens only on the criterion above (ruled audit + named
  viewer job). A drive-by texture on `candidate.v1` is a defect, not a
  landing.
