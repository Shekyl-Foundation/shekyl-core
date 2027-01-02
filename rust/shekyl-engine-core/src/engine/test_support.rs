// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Test scaffolding for the wallet refresh / scan-loop pipeline.
//!
//! Lives under `#[cfg(test)]` and is `pub(crate)` only — never
//! re-exported. Exists so the producer (`produce_scan_result`),
//! `Engine::refresh`, the `RefreshHandle` integration tests, and
//! the Stage 1 hybrid tests (`Engine<SoloSigner, TestDaemon>`) all
//! build their synthetic chains and inject failures through one
//! audited site rather than each rolling its own.
//!
//! What this module ships:
//!
//! - [`TestDaemon`]: deterministic in-memory implementor of both
//!   [`shekyl_rpc_client::Rpc`] (chain serving — height / block fetch
//!   with reorg simulation, failure injection per height) **and**
//!   the crate-internal `DaemonEngine` Stage 1 trait (transaction
//!   submission with daemon-faithful tx-hash dedup per the §5.2
//!   retry contract; configurable fee estimates per §2.5). One
//!   value drives both the producer-only refresh tests
//!   (consumed as `&TestDaemon: Rpc` by `produce_scan_result`)
//!   and the hybrid `Engine<SoloSigner, TestDaemon>` tests
//!   (consumed as the engine's `D: DaemonEngine` slot).
//! - [`make_synthetic_block`]: minimal-valid `ScannableBlock`
//!   constructor (v3 miner transaction with `Input::Gen`, no
//!   regular outputs, no non-miner transactions). Tests that need
//!   a recoverable owned output build their own
//!   `ScannableBlock` rather than extending this helper, because
//!   real recovery requires real keys and a `ViewPair`-aligned
//!   shared secret — the helper would either lie about that or
//!   replicate the scanner's own test fixtures.
//!
//! # Determinism contract
//!
//! Per `docs/V3_ENGINE_TRAIT_BOUNDARIES.md` §6.2, every seeded
//! test-substrate component (here, [`TestDaemon`]) takes an explicit
//! 32-byte seed which initializes a `ChaCha20Rng` internal to that
//! component. Tests that don't exercise RNG-driven behavior (e.g.
//! producer-only chain serving) pass [`DEFAULT_TEST_SEED`]; tests that
//! do (future fee-jitter, synthetic-fork randomization) pass a recorded
//! literal seed and embed it in the test name so reproduction
//! across CI runs is unambiguous.
//!
//! What this module does *not* ship:
//!
//! - End-to-end "wallet recovers a transfer" fixtures. Those live
//!   alongside the `produce_scan_result` test suite, built either
//!   on the existing `shekyl-scanner` `test-utils` path (which
//!   constructs `RecoveredWalletOutput`s directly, bypassing
//!   `Scanner::scan`) or on a small `ViewPair`-backed block
//!   builder. The choice is the producer's test suite to make; the
//!   `TestDaemon` only needs to deliver whatever `ScannableBlock`
//!   the test author hands it.
//! - Branched chains as first-class state. The reorg simulation
//!   model is "the daemon's canonical chain shifts": the wallet
//!   refresh test snapshots, the test calls `replace_chain_from`
//!   while the snapshot is still active, then the merge runs.
//!   Modelling parallel branches as named state would let tests
//!   express "fork to branch X, sync, fork back," which no
//!   producer or refresh test currently needs. Adding that is
//!   reversible if a future test requires it; YAGNI for now.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use hkdf::Hkdf;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sha2::Sha256;

use shekyl_engine_state::pscan_state::{MintLineageOutput, PFundingOutputRecord};
use shekyl_rpc_client::{FeeRate, Rpc, RpcError};
use shekyl_scanner::ScannableBlock;
use shekyl_types::{BlockHash, ChainCount, SectionRoot};
use shekyl_wire::{Block, BlockHeader, Ct, CtBase, Input, Transaction, TxPrefix};

use crate::engine::pending::TxHash;
use crate::engine::traits::{
    DaemonEngine, DaemonHealth, FeeEstimates, ShardCoverage, TxSubmitOutcome,
};

/// Default 32-byte seed for tests that don't exercise the
/// `ChaCha20Rng`-driven paths of [`TestDaemon`].
///
/// Producer-only refresh tests (which use `TestDaemon` purely as
/// an `Rpc` chain server) pass this constant rather than a bespoke
/// literal so the §6.2 "every constructor takes a seed" contract
/// is honored without ceremony at every call site. Tests that do
/// exercise RNG-driven behavior pass a recorded literal seed
/// instead and embed the seed in their test name (e.g.
/// `_seed_0xdeadbeef`) for cross-run reproducibility.
pub(crate) const DEFAULT_TEST_SEED: [u8; 32] = [0u8; 32];

// ---- Role-tag registry for §6.2 master-seed derivation -------------------
//
// Each seeded test-substrate component in a hybrid composition gets a
// stable byte string that names its role. Hybrid tests pass
// `(master_seed, ROLE_X)` to [`derive_seed`] to produce the per-component
// seed that goes into that component's `with_seed(...)` constructor. The
// registry pins the role-tag-to-component mapping in one audited site so
// reviewers can confirm hybrid tests don't re-bind a tag to a different
// component slot.
//
// `ROLE_DAEMON` (for [`TestDaemon`]) is the only role tag, and Stage 1
// kept it that way: the no-Mock substrate discipline (PR 3 §2.1.2)
// settled that the other engines compose from their production
// implementors (`LedgerHandle`, `LocalKeys`, …) plus `FaultInjecting*`
// wrappers rather than seeded `Mock*` components, so no further role tags
// were needed. Production `LedgerHandle` is deterministic by construction
// (no per-role seed); and as of the FOLLOWUPS P1 async-post-pass fix the
// `LedgerEngine` trait is read-only, so there is no ledger-side
// failure-injection wrapper at all — merge-race injection is driven
// producer-side (a stale `ScanResult` the real merge rejects).

/// Role tag for the [`TestDaemon`] slot in §6.2 master-seed derivation.
pub(crate) const ROLE_DAEMON: &[u8] = b"role/daemon";

/// The count of a chain whose tip is `tip`, built as production builds it
/// from the daemon's reported tip ([`ChainCount::with_tip`],
/// `health_from_daemon_status`). What a cadence leg is fired with.
pub(crate) fn chain_with_tip(tip: u64) -> ChainCount {
    ChainCount::with_tip(shekyl_types::BlockHeight::from_raw(tip))
        .expect("a tip below the last height")
}

/// Derive a per-component 32-byte seed from a master seed and a role
/// tag via HKDF-SHA256, per `docs/V3_ENGINE_TRAIT_BOUNDARIES.md` §6.2's
/// master-seed-derivation contract.
///
/// Hybrid tests own a single literal `master_seed` (recorded in the
/// test name or CI logs); each seeded component they construct gets its
/// `with_seed` argument from `derive_seed(&master, ROLE_X)`. This
/// keeps cross-run reproducibility a function of the master seed
/// alone — changing the master re-derives every component
/// consistently; per-component edits are unnecessary.
///
/// Construction: HKDF-SHA256 with `salt = None` (defaults to a
/// hash-block-length zero salt per RFC 5869), `ikm = master_seed`,
/// `info = role`, `OKM = 32 bytes`. The 32-byte output is well
/// within HKDF-SHA256's `255 * HashLen = 8160` byte OKM limit, so
/// the expand step is infallible.
pub(crate) fn derive_seed(master: &[u8; 32], role: &[u8]) -> [u8; 32] {
    let hkdf = Hkdf::<Sha256>::new(None, master);
    let mut output = [0u8; 32];
    hkdf.expand(role, &mut output)
        .expect("32-byte OKM is well within HKDF-SHA256's 255 * HashLen limit");
    output
}

/// Serialize a whole transaction to its wire bytes — the shared helper the
/// wire-shape byte-diff tests compare over.
pub(crate) fn whole_tx_wire_bytes(tx: &shekyl_wire::Transaction) -> Vec<u8> {
    let mut buf = Vec::new();
    tx.write(&mut buf).expect("serialize whole tx");
    buf
}

/// Zero every value-bearing / randomized / independently-priced leaf while
/// preserving all counts, lengths, and structural tags, so two txs compare
/// equal iff their wire SKELETON — the shape an observer classifies on — is
/// identical. A genuine structural divergence (an extra output, a different
/// proof arity, a surviving Monero-era field) survives as a length/count delta
/// and still fails the diff; only the hidden/committed/priced interior is
/// flattened.
///
/// The single source of truth for the FCMP wire-leaf enumeration, read by the
/// `regtest_e2e` transfer-vs-drain diff (T-DS-6 ∧ T-DS-7). The **public `fee`
/// varint** is flattened too (to `0`, a 1-byte varint, so the length stays
/// equal): the two may price at rates the daemon quoted at different blocks.
pub(crate) fn normalize_fcmp_wire_shape(tx: &mut shekyl_wire::Transaction) {
    use shekyl_wire::{Ct, Input};
    for input in &mut tx.prefix.inputs {
        if let Input::ToKey { key_image, .. } = input {
            *key_image = [0u8; 32];
        }
    }
    for out in &mut tx.prefix.outputs {
        out.key = [0u8; 32];
        out.view_tag = 0;
    }
    // tx_extra: tx pubkey(s) + KEM blobs + pqc leaf hashes — random / value
    // interior at a fixed length for a given output arity. Zeroing the content
    // in place keeps the length, so a field that appears in one regime but not
    // the other still diverges.
    for b in &mut tx.prefix.extra {
        *b = 0;
    }
    if let Ct::Fcmp {
        fee,
        reference_block,
        base,
        pqc_auths,
        prunable,
        ..
    } = &mut tx.ct
    {
        *fee = 0;
        *reference_block = BlockHash::NULL;
        for c in &mut base.commitments {
            *c = [0u8; 32];
        }
        for e in &mut base.enc_amounts {
            *e = [0u8; 9];
        }
        for e in &mut base.enc_labels {
            *e = [0u8; 9];
        }
        for auth in pqc_auths.iter_mut() {
            auth.hybrid_public_key.iter_mut().for_each(|b| *b = 0);
            auth.hybrid_signature.iter_mut().for_each(|b| *b = 0);
        }
        if let Some(p) = prunable {
            for bp in &mut p.bulletproofs {
                bp.a = [0u8; 32];
                bp.a1 = [0u8; 32];
                bp.b = [0u8; 32];
                bp.r1 = [0u8; 32];
                bp.s1 = [0u8; 32];
                bp.d1 = [0u8; 32];
                bp.l.iter_mut().for_each(|x| *x = [0u8; 32]);
                bp.r.iter_mut().for_each(|x| *x = [0u8; 32]);
            }
            p.fcmp_proof.iter_mut().for_each(|b| *b = 0);
            for po in &mut p.pseudo_outs {
                *po = [0u8; 32];
            }
        }
    }
}

/// In-memory implementor of [`shekyl_rpc_client::Rpc`] **and** the
/// crate-internal `DaemonEngine` trait for refresh / scan-loop /
/// hybrid tests.
///
/// Cheaply cloneable (`Arc<Mutex<…>>` internally) so producer
/// futures can hold an owned copy while the test driver continues
/// to mutate the canonical chain or queue failures. Cloning shares
/// state with the original handle by design: a reorg injected on
/// one clone is observed by all clones, and a transaction
/// submitted via one clone is observed as `AlreadyInPool` by every
/// other.
///
/// Locking is `std::sync::Mutex` rather than `tokio::sync::Mutex`
/// because every guarded critical section is non-`await` (the
/// state transitions in `get_height`,
/// `fetch_scannable_block`, `submit_transaction`, and
/// `get_fee_estimates` are pure data lookups that drop the guard
/// before returning the future's result). Holding a
/// `std::sync::Mutex` across an `await` point would be a defect;
/// the implementation below does not.
///
/// # Contract fidelity (§6.1, Round 4b — Item 3)
///
/// `TestDaemon` honors the *contract* of `DaemonEngine`, not just
/// the syntactic surface:
///
/// - `submit_transaction` dedupes by tx hash exactly as the real
///   daemon does (first submission → `Submitted { hash }`; every
///   subsequent submission of the same `tx_bytes` →
///   `AlreadyInPool { hash }`). The hash is derived
///   deterministically via `shekyl_crypto_hash::keccak256` over
///   the submitted bytes — the real daemon hashes the tx prefix
///   plus signatures, but for `TestDaemon` the byte-keyed dedup
///   provides the §5.2 retry-safety semantics tests need without
///   parsing transaction structure (Phase 2a refines this once
///   the production stub parses `tx_bytes`).
/// - Failure injection (`inject_submit_failure`,
///   `inject_fee_failure`) preserves `RpcError` typed shape so
///   hybrid tests exercise real `Engine`-orchestration retry
///   logic against realistic error variants.
#[derive(Clone)]
pub(crate) struct TestDaemon {
    state: Arc<Mutex<State>>,
}

struct State {
    /// Canonical chain in real-daemon convention: `chain[h]` is the
    /// block at height `h`, with `chain[0]` being the genesis block.
    /// `chain.len()` is the count of blocks the daemon serves;
    /// matches `get_height`'s "count of blocks (one past tip-block
    /// index)" contract that [`super::refresh::start_refresh`] and
    /// [`super::Engine::refresh`] rely on for range derivation.
    ///
    /// Tests that need to exercise an end-to-end refresh build their
    /// chain so [`make_synthetic_block`]`(0, _)` is at index 0
    /// (genesis); tests that drive [`super::refresh::produce_scan_result`]
    /// directly with an explicit `height_range` are equivalently
    /// served by either ordering — the height numbers in the explicit
    /// range select chain entries by index, so chain[h] = block at
    /// height h is the only convention that keeps producer-side
    /// height labels and chain indices in agreement.
    chain: Vec<ScannableBlock>,
    /// When `Some`, caps the height returned by `get_height` at
    /// `min(chain.len(), cap)`. Models a daemon whose reported
    /// height contracts mid-loop (e.g. the daemon was asked about
    /// a chain it has since pruned or rolled back).
    daemon_height_cap: Option<u64>,
    /// Errors queued for upcoming `get_height` calls (FIFO). Once
    /// drained, subsequent calls return the canonical height.
    height_errors: VecDeque<RpcError>,
    /// When set, `daemon_status` answers as an UNSYNCHRONIZED daemon
    /// (`WSS-Q14`). Drives the refusal bites on every consumer of
    /// `daemon_claimed_tip`.
    daemon_syncing: bool,
    /// When `Some`, the top hash `daemon_status` names in place of the
    /// served chain's: a daemon whose top moved between that reply and a
    /// block fetch.
    status_top_hash: Option<BlockHash>,
    /// What `archival_claim_show` answers, for a test that drives a claim.
    /// Unset, that call is refused as any other method without an override.
    claim_source: Option<serde_json::Value>,
    /// Per-height error queues for `fetch_scannable_block`.
    /// FIFO; once a height's queue is drained, subsequent fetches
    /// at that height return the canonical block.
    block_errors: HashMap<u64, VecDeque<RpcError>>,
    /// Heights for which every fetch returns a malformed-block
    /// error. Models persistent-failure scenarios distinct from
    /// transient retry-and-recover ones.
    malformed_at: HashSet<u64>,
    /// FIFO queue of scripted reorgs `(trigger_height, fork_height,
    /// new_blocks)`: the **front** entry fires immediately after
    /// `fetch_scannable_block(trigger_height)` serves its block,
    /// replacing the chain at-and-above `fork_height` (same contract
    /// as [`TestDaemon::replace_chain_from`]) and popping. Models
    /// reorgs landing *between* two consecutive single-height fetches
    /// — the intra-attempt straddle the producer's running prev-hash
    /// linkage check must detect (SP-T2 sequence-coherence keystone).
    /// A queue (not a single slot) so a test can script a *sequence*
    /// of reorgs within one attempt, each firing when its trigger
    /// height is (re-)served, exercising multi-reorg-per-attempt
    /// detection.
    reorgs_after_fetch: VecDeque<(u64, u64, Vec<ScannableBlock>)>,
    /// A fetch parked until the test releases it ([`FetchHold`]): the
    /// height it parks at, and the hold.
    fetch_hold: Option<(u64, FetchHold)>,

    /// Tx-hash set keyed by the byte-derived hash. `submit_transaction`
    /// inserts on first sight (returning `Submitted`) and observes
    /// the existing entry on retry (returning `AlreadyInPool`). The
    /// real daemon's mempool serves the same role; modelling it as
    /// a `HashSet` preserves the §5.2 idempotency guarantee tests
    /// rely on without modeling mempool eviction.
    submitted_hashes: HashSet<TxHash>,
    /// Errors queued for upcoming `submit_transaction` calls (FIFO).
    /// Drained before the dedup check, so a queued error preempts
    /// the dedup outcome — letting tests assert that the engine's
    /// retry contract handles a daemon that errors *before* having
    /// observed the tx.
    submit_errors: VecDeque<RpcError>,
    /// Verdicts queued for upcoming `submit_transaction` calls (FIFO),
    /// answered after any queued error and before the dedup check: a
    /// daemon that refuses the bytes.
    submit_verdicts: VecDeque<TxSubmitOutcome>,
    /// Every `submit_transaction` call, whatever it answered.
    submit_calls: usize,

    /// Snapshot returned by `get_fee_estimates` when no error is
    /// queued. Defaults to a monotonically-increasing
    /// economy / standard / priority triple so tests can observe
    /// distinct values per priority without configuring fees
    /// explicitly. Override via `set_fee_estimates`.
    fee_estimates: FeeEstimates,
    /// Errors queued for upcoming `get_fee_estimates` calls (FIFO).
    /// Models a daemon that transiently refuses to serve fee
    /// estimates (e.g. mid-startup, during fee-pool rotation).
    fee_errors: VecDeque<RpcError>,

    /// Health snapshot returned by `get_health`. Fixed to a healthy,
    /// fully-synced daemon (peers present, `synchronized`) so the
    /// `DaemonEngine` impl is complete for tests that don't exercise the
    /// health gate. Watchdog health-gating and health-failure paths are
    /// driven through the hermetic `StubDaemon` in the `submit_lifecycle`
    /// test module, which controls both health facts and submit outcomes.
    health: DaemonHealth,

    /// Deterministic RNG seeded from the constructor seed. Held
    /// for §6.2 compliance and reserved for future RNG-driven
    /// affordances (fee jitter, synthetic-fork randomization);
    /// the current Stage 1 PR 1 contract surface does not consume
    /// it. Wrapped in `Mutex` via `state` so the borrow rule is
    /// the same as every other field.
    #[allow(dead_code)]
    rng: ChaCha20Rng,
}

impl State {
    fn new(seed: [u8; 32]) -> Self {
        Self {
            chain: Vec::new(),
            daemon_height_cap: None,
            height_errors: VecDeque::new(),
            daemon_syncing: false,
            status_top_hash: None,
            claim_source: None,
            block_errors: HashMap::new(),
            malformed_at: HashSet::new(),
            reorgs_after_fetch: VecDeque::new(),
            fetch_hold: None,
            submitted_hashes: HashSet::new(),
            submit_errors: VecDeque::new(),
            submit_verdicts: VecDeque::new(),
            submit_calls: 0,
            fee_estimates: default_fee_estimates(),
            fee_errors: VecDeque::new(),
            health: default_health(),
            rng: ChaCha20Rng::from_seed(seed),
        }
    }
}

/// A block fetch parked by [`TestDaemon::hold_block_fetch_at`].
#[derive(Clone)]
pub(crate) struct FetchHold {
    /// Signalled when a fetch reaches the hold; kept until awaited.
    reached: Arc<tokio::sync::Notify>,
    /// Closed when the hold is released, so every parked and later fetch
    /// passes.
    released: Arc<tokio::sync::Semaphore>,
}

impl FetchHold {
    /// Wait until a fetch has parked at the hold.
    pub(crate) async fn reached(&self) {
        self.reached.notified().await;
    }

    /// Let every parked and later fetch through.
    pub(crate) fn release(&self) {
        self.released.close();
    }

    async fn park(&self) {
        self.reached.notify_one();
        // Closing is the release: an acquire on a closed semaphore returns
        // at once, for this fetch and every later one.
        let _released = self.released.acquire().await;
    }
}

/// Construct the default [`FeeEstimates`] that fresh `TestDaemon`s
/// return from `get_fee_estimates`. The three priorities scale
/// monotonically (economy < standard < priority) so tests that
/// observe per-priority resolution see distinct values without
/// configuring fees explicitly. Mask is `1` everywhere — the
/// rounding mask carries no signal in tests that don't exercise
/// fee-rounding code paths. Distinct, monotonic, under the
/// absolute cap so fixtures model a well-formed daemon —
/// ceiling tests build their own violating snapshots explicitly.
fn default_fee_estimates() -> FeeEstimates {
    FeeEstimates {
        economy: FeeRate::new(5).expect("economy fee rate is non-zero"),
        standard: FeeRate::new(10).expect("standard fee rate is non-zero"),
        high: FeeRate::new(40).expect("high fee rate is non-zero"),
    }
}

/// Construct the default [`DaemonHealth`] that every `TestDaemon`
/// returns from `get_health`: a healthy, fully-synced daemon (peers
/// present, `synchronized`). `TestDaemon` health is fixed to this
/// value — the watchdog health-gate and health-failure paths are driven
/// by the hermetic `StubDaemon` in the `submit_lifecycle` test module,
/// which controls both health facts and submit outcomes.
/// The hash of the block at `height` on every test fixture's chain.
///
/// One derivation, deliberately: `daemon_status`'s `hash` and
/// `get_block_hash(height)` must agree on an unbroken chain, and the ledger's
/// continuity check is exactly the comparison between them. Four fixtures
/// with four derivations would make that agreement a coincidence to
/// maintain. A fork fixture answers something else on purpose.
pub fn test_block_hash_at(height: u64) -> BlockHash {
    let mut h = [0xB1u8; 32];
    h[..8].copy_from_slice(&height.to_le_bytes());
    BlockHash::from_bytes(h)
}

/// The hash a [`TestDaemon`] reports for `height`: the block it serves
/// there, so `daemon_status`, `get_block_hash` and the blocks it hands out
/// name one chain; [`test_block_hash_at`] above the served chain, for the
/// fixtures that answer heights without serving blocks.
fn served_hash_at(chain: &[ScannableBlock], height: u64) -> BlockHash {
    usize::try_from(height)
        .ok()
        .and_then(|at| chain.get(at))
        .map_or_else(|| test_block_hash_at(height), |block| block.block.hash())
}

/// The test chain's block at `height` as the curve tree ingests it: its
/// [`test_block_hash_at`] hash, naming the block below as its parent.
pub(crate) fn test_block_link(
    height: shekyl_types::BlockHeight,
) -> crate::engine::curve_tree_actor::BlockLink {
    crate::engine::curve_tree_actor::BlockLink {
        height,
        hash: test_block_hash_at(height.to_raw()),
        previous: height
            .checked_sub_count(shekyl_types::BlockCount::ONE)
            .map(|below| test_block_hash_at(below.to_raw())),
    }
}

/// `txs` as the test chain's block at `height`, for a test that drives a
/// [`shekyl_curve_tree::CurveTreeClient`] directly.
pub(crate) fn test_block_leaves<'a>(
    height: shekyl_types::BlockHeight,
    txs: &'a [shekyl_curve_tree::TxLeafInputs<'a>],
) -> shekyl_curve_tree::BlockLeaves<'a> {
    let link = test_block_link(height);
    shekyl_curve_tree::BlockLeaves {
        height,
        hash: link.hash,
        previous: link.previous,
        txs,
    }
}

/// How far above its chain count a syncing test daemon places
/// `target_height`, so the reply looks like a real syncing daemon's. No
/// reader decides on it; the flag is what makes the double "syncing". It is
/// not a protocol constant.
const SYNCING_TARGET_LEAD: u64 = 10_000;

/// `daemon_status` for [`TestDaemon`] and any other double that should
/// answer as this daemon does.
///
/// `syncing` clears the flag, which is the whole predicate, and places the
/// target [`SYNCING_TARGET_LEAD`] above the count. A synchronized double
/// reports no target.
pub(crate) fn daemon_status(chain_count: u64, syncing: bool) -> serde_json::Value {
    daemon_status_at(
        chain_count,
        syncing,
        test_block_hash_at(chain_count.saturating_sub(1)),
    )
}

/// [`daemon_status`] naming `top_hash` as the newest block's hash: a double
/// that serves blocks reports the hash of the block it serves at its tip.
pub(crate) fn daemon_status_at(
    chain_count: u64,
    syncing: bool,
    top_hash: BlockHash,
) -> serde_json::Value {
    let target_height = syncing.then(|| chain_count.saturating_add(SYNCING_TARGET_LEAD));
    super::daemon::synced_chain_facts::DaemonStatusDocument {
        chain_count: ChainCount::from_raw(chain_count),
        target_height,
        synchronized: !syncing,
        top_hash,
        peered: true,
    }
    .to_value()
}

/// The method a JSON-RPC request body names, for a double's `post`.
pub(crate) fn requested_method(body: &[u8]) -> String {
    let request: serde_json::Value =
        serde_json::from_slice(body).expect("a double reads the request it was sent");
    request["method"]
        .as_str()
        .expect("every request names its method")
        .to_owned()
}

/// The parameters a JSON-RPC request body carries, for a double's `post`.
pub(crate) fn requested_params(body: &[u8]) -> serde_json::Value {
    let mut request: serde_json::Value =
        serde_json::from_slice(body).expect("a double reads the request it was sent");
    request["params"].take()
}

/// A JSON-RPC 2.0 reply carrying `result`, as a double answers.
pub(crate) fn result_envelope(result: &serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"jsonrpc": "2.0", "id": 0, "result": result}))
        .expect("an envelope serializes")
}

/// The name a method's type gives it on the wire.
pub(crate) fn method_name<M: shekyl_rpc_client::RpcMethod>() -> &'static str {
    M::NAME
}

fn default_health() -> DaemonHealth {
    DaemonHealth {
        p2p: crate::engine::traits::daemon::DaemonP2p::Running { has_peers: true },
        count: shekyl_types::ChainCount::from_raw(0),
        synchronized: true,
        top_hash: shekyl_types::BlockHash::from_bytes([0x11; 32]),
    }
}

impl TestDaemon {
    /// Construct a `TestDaemon` with an empty chain and the given
    /// 32-byte seed. The seed initializes the internal
    /// `ChaCha20Rng` per `docs/V3_ENGINE_TRAIT_BOUNDARIES.md` §6.2.
    /// Tests that don't care about RNG-driven affordances pass
    /// [`DEFAULT_TEST_SEED`].
    pub(crate) fn with_seed(seed: [u8; 32]) -> Self {
        Self {
            state: Arc::new(Mutex::new(State::new(seed))),
        }
    }

    /// Construct a `TestDaemon` with a pre-filled canonical chain
    /// and the given seed. Equivalent to [`Self::with_seed`]
    /// followed by repeated `push_block` calls; provided as a
    /// constructor so common cases stay one-line.
    pub(crate) fn with_seed_and_chain(seed: [u8; 32], chain: Vec<ScannableBlock>) -> Self {
        let mut state = State::new(seed);
        state.chain = chain;
        Self {
            state: Arc::new(Mutex::new(state)),
        }
    }

    /// Append a block to the canonical chain. With the real-daemon
    /// convention `chain[h] = block at height h`, the appended block
    /// is served from height `chain.len()` *prior* to the push (i.e.
    /// the height that becomes valid once it lands). The first
    /// `push_block` against an empty chain should be a genesis-style
    /// block at height 0 if the test downstream calls
    /// `fetch_scannable_block(0)`.
    pub(crate) fn push_block(&self, block: ScannableBlock) {
        self.state
            .lock()
            .expect("TestDaemon state poisoned")
            .chain
            .push(block);
    }

    /// Replace the canonical chain at and above `fork_height` with
    /// `new_blocks`. Models a daemon reorg from the test driver's
    /// view. With the real-daemon convention `chain[h] = block at
    /// height h`, `fork_height` is the first height that diverges:
    /// blocks at heights `0..fork_height` survive; heights
    /// `fork_height..` are replaced by `new_blocks` (whose first
    /// entry should be a block at height `fork_height`).
    ///
    /// `fork_height = 0` discards the entire chain (genesis included);
    /// the test then has to install a fresh genesis as `new_blocks[0]`.
    ///
    /// Subsequent `fetch_scannable_block(h)` for
    /// `h >= fork_height` returns the corresponding entry of
    /// `new_blocks`; `h < fork_height` is unaffected. The reported
    /// daemon height (via `get_height`) becomes
    /// `fork_height + new_blocks.len()`, modulo `daemon_height_cap`.
    ///
    /// # Panics
    ///
    /// Panics if `fork_height > chain.len()` (the truncation point
    /// lies past the chain end).
    pub(crate) fn replace_chain_from(&self, fork_height: u64, new_blocks: Vec<ScannableBlock>) {
        let mut state = self.state.lock().expect("TestDaemon state poisoned");
        let keep = usize::try_from(fork_height)
            .expect("TestDaemon::replace_chain_from: fork_height fits in usize");
        assert!(
            keep <= state.chain.len(),
            "TestDaemon::replace_chain_from: fork_height {fork_height} exceeds chain length {}",
            state.chain.len()
        );
        state.chain.truncate(keep);
        state.chain.extend(new_blocks);
    }

    /// Schedule a one-shot chain replacement that fires immediately
    /// after `fetch_scannable_block(trigger_height)` serves its
    /// block: the canonical chain is replaced at-and-above
    /// `fork_height` with `new_blocks` (same contract as
    /// [`Self::replace_chain_from`]). The trigger fetch itself still
    /// serves the *pre-replacement* block, so the very next fetch
    /// observes the post-reorg chain — a deterministic reorg landing
    /// *between* two consecutive single-height fetches (the
    /// intra-attempt straddle; SP-T2 sequence-coherence keystone).
    ///
    /// Calls **queue** in FIFO order: arm two (or more) to script a
    /// sequence of reorgs within a single attempt, the front firing
    /// when its `trigger_height` is served, then the next. This drives
    /// the multi-reorg-per-attempt detection path.
    pub(crate) fn replace_chain_after_fetch(
        &self,
        trigger_height: u64,
        fork_height: u64,
        new_blocks: Vec<ScannableBlock>,
    ) {
        self.state
            .lock()
            .expect("TestDaemon state poisoned")
            .reorgs_after_fetch
            .push_back((trigger_height, fork_height, new_blocks));
    }

    /// Cap the height that `get_height` reports at `cap`. Useful
    /// for testing the daemon-height-shrinks-mid-loop path: build
    /// a chain of length N, then mid-test set the cap below N to
    /// simulate the daemon reporting a smaller height.
    pub(crate) fn set_daemon_height(&self, cap: u64) {
        self.state
            .lock()
            .expect("TestDaemon state poisoned")
            .daemon_height_cap = Some(cap);
    }

    /// Park every fetch of the block at `height` until the returned hold is
    /// released: a scan in flight that a test can see has started and
    /// holds as long as it needs. The test releases the hold before the
    /// scan's end is awaited, or the scan never ends.
    pub(crate) fn hold_block_fetch_at(&self, height: u64) -> FetchHold {
        let hold = FetchHold {
            reached: Arc::new(tokio::sync::Notify::new()),
            released: Arc::new(tokio::sync::Semaphore::new(0)),
        };
        self.state
            .lock()
            .expect("TestDaemon state poisoned")
            .fetch_hold = Some((height, hold.clone()));
        hold
    }

    /// Answer `daemon_status` as a daemon that is still synchronizing.
    ///
    /// The lever every `WSS-Q14` refusal bite pulls: with this set, the
    /// daemon has no tip to claim, so `daemon_claimed_tip` and every
    /// consumer of it must decline rather than stamp a post.
    pub fn set_daemon_syncing(&self, syncing: bool) {
        self.state
            .lock()
            .expect("TestDaemon state poisoned")
            .daemon_syncing = syncing;
    }

    /// Name `hash` as the top in every `daemon_status` reply, whatever the
    /// served chain's top is: the reply and the block fetches then describe
    /// two chains, as when the daemon moves between the two reads.
    pub fn set_status_top_hash(&self, hash: BlockHash) {
        self.state
            .lock()
            .expect("TestDaemon state poisoned")
            .status_top_hash = Some(hash);
    }

    /// Queue `n` errors to be returned by the next `n`
    /// `get_height` calls (oldest first). After the queue drains,
    /// `get_height` returns the canonical height. Models
    /// transient daemon flakiness.
    pub(crate) fn set_height_error_for_next_n_calls(&self, n: u32, kind: &RpcError) {
        let mut state = self.state.lock().expect("TestDaemon state poisoned");
        for _ in 0..n {
            state.height_errors.push_back(kind.clone());
        }
    }

    /// Inject a one-shot error for the next
    /// `fetch_scannable_block(height)` call. Multiple
    /// invocations queue multiple errors at the same height (FIFO).
    /// Once the height's queue drains, subsequent fetches at that
    /// height return the canonical block.
    pub(crate) fn inject_block_fetch_failure(&self, height: u64, kind: RpcError) {
        self.state
            .lock()
            .expect("TestDaemon state poisoned")
            .block_errors
            .entry(height)
            .or_default()
            .push_back(kind);
    }

    /// Mark a height such that *every* fetch returns
    /// `RpcError::InvalidNode`. Models a persistently bad block
    /// from the daemon — the producer must surface this as a
    /// terminal error, not retry indefinitely.
    pub(crate) fn set_block_returns_malformed(&self, height: u64) {
        self.state
            .lock()
            .expect("TestDaemon state poisoned")
            .malformed_at
            .insert(height);
    }

    /// Serve the block at `height` again, after
    /// [`Self::set_block_returns_malformed`].
    pub(crate) fn heal_block(&self, height: u64) {
        self.state
            .lock()
            .expect("TestDaemon state poisoned")
            .malformed_at
            .remove(&height);
    }

    /// Number of blocks in the canonical chain. With the real-daemon
    /// convention `chain[h] = block at height h`, this equals the
    /// `get_height` count: tip-block height + 1.
    pub(crate) fn chain_len(&self) -> u64 {
        self.state
            .lock()
            .expect("TestDaemon state poisoned")
            .chain
            .len() as u64
    }

    /// Override the [`FeeEstimates`] returned by future
    /// `get_fee_estimates` calls. Persists across subsequent
    /// queries until called again.
    pub(crate) fn set_fee_estimates(&self, fees: FeeEstimates) {
        self.state
            .lock()
            .expect("TestDaemon state poisoned")
            .fee_estimates = fees;
    }

    /// Queue a one-shot error for the next `submit_transaction`
    /// call. The error is returned *before* the dedup check, so
    /// tests can model "daemon errored mid-submit; engine retries;
    /// daemon now succeeds" without first having to admit the tx
    /// to the dedup set. Multiple invocations queue multiple
    /// errors (FIFO).
    pub(crate) fn inject_submit_failure(&self, err: RpcError) {
        self.state
            .lock()
            .expect("TestDaemon state poisoned")
            .submit_errors
            .push_back(err);
    }

    /// Queue a one-shot verdict for the next `submit_transaction` call,
    /// answered in place of the dedup outcome (FIFO).
    pub(crate) fn queue_submit_verdict(&self, verdict: TxSubmitOutcome) {
        self.state
            .lock()
            .expect("TestDaemon state poisoned")
            .submit_verdicts
            .push_back(verdict);
    }

    /// Queue a one-shot error for the next `get_fee_estimates`
    /// call. Multiple invocations queue multiple errors (FIFO).
    /// Once the queue drains, subsequent calls return the
    /// configured [`FeeEstimates`].
    pub(crate) fn inject_fee_failure(&self, err: RpcError) {
        self.state
            .lock()
            .expect("TestDaemon state poisoned")
            .fee_errors
            .push_back(err);
    }

    /// Number of distinct transactions that have entered the
    /// `submit_transaction` dedup set. Each call to
    /// `submit_transaction(bytes)` with previously-unseen `bytes`
    /// increments this; retries of the same `bytes` do not. Tests
    /// assert against this to confirm `Engine::submit_pending_tx`'s
    /// retry path re-submits the same bytes (dedup absorbs it)
    /// rather than constructing a different transaction (which
    /// would double-spend).
    /// Every `submit_transaction` call so far, refused, failed or taken.
    pub(crate) fn submit_calls(&self) -> usize {
        self.state
            .lock()
            .expect("TestDaemon state poisoned")
            .submit_calls
    }

    pub(crate) fn submitted_count(&self) -> usize {
        self.state
            .lock()
            .expect("TestDaemon state poisoned")
            .submitted_hashes
            .len()
    }
}

impl Rpc for TestDaemon {
    /// `daemon_status`, answered as a **synchronized** daemon at this
    /// double's height, and `archival_claim_show` where a test set its answer
    /// ([`TestDaemon::set_claim_source`]); every other method is overridden at the trait's
    /// high-level methods, and reaching `post` for one of them is a double
    /// that lacks its override.
    ///
    /// `daemon_claimed_tip` reads sync state and height from one
    /// `daemon_status` (`WSS-Q14`), so the double has to answer it or every
    /// dispatch path panics. Synchronized is the right default: every
    /// existing scenario was written against a daemon whose tip is
    /// authoritative, and answering otherwise would silently disable the
    /// release/post paths under test. The unsynchronized timeline has its
    /// own fixtures (`serve_set_source.rs`'s `ResyncingDaemon`).
    ///
    /// `height` honours [`Self::set_daemon_height_cap`] so both clocks agree.
    /// It deliberately does **not** drain `height_errors`: that queue's
    /// contract is `get_height`'s, pinned FIFO by
    /// `height_errors_drain_in_fifo_then_recover`, and draining it from two
    /// methods would make the order depend on which clock a test happened to
    /// read first.
    fn post(
        &self,
        body: Vec<u8>,
    ) -> impl Send + std::future::Future<Output = Result<Vec<u8>, RpcError>> {
        let state = self.state.clone();
        async move {
            let method = requested_method(&body);
            if method == method_name::<shekyl_rpc_client::wire::ArchivalClaimShow>() {
                let state = state.lock().expect("TestDaemon state poisoned");
                if let Some(source) = &state.claim_source {
                    return Ok(result_envelope(source));
                }
            }
            assert_eq!(
                method,
                method_name::<shekyl_rpc_client::wire::DaemonStatus>(),
                "TestDaemon answers only daemon_status, and a claim source a test set, by \
                 post: override the Rpc method instead"
            );
            let (height, syncing, top_hash) = {
                let state = state.lock().expect("TestDaemon state poisoned");
                let chain_len = state.chain.len() as u64;
                let h = state
                    .daemon_height_cap
                    .map(|cap| cap.min(chain_len))
                    .unwrap_or(chain_len);
                let top = h.saturating_sub(1);
                let top_hash = state
                    .status_top_hash
                    .unwrap_or_else(|| served_hash_at(&state.chain, top));
                (h, state.daemon_syncing, top_hash)
            };
            Ok(result_envelope(&daemon_status_at(
                height, syncing, top_hash,
            )))
        }
    }

    /// The block at `number`, on the same chain `daemon_status` describes — so a
    /// ledger that re-reads its anchor finds it unchanged unless a test says
    /// otherwise.
    fn get_block_hash(
        &self,
        number: usize,
    ) -> impl Send + std::future::Future<Output = Result<shekyl_types::BlockHash, RpcError>> {
        let state = self.state.clone();
        async move {
            let state = state.lock().expect("TestDaemon state poisoned");
            Ok(served_hash_at(&state.chain, number as u64))
        }
    }

    fn get_height(&self) -> impl Send + std::future::Future<Output = Result<ChainCount, RpcError>> {
        let state = self.state.clone();
        async move {
            let mut state = state.lock().expect("TestDaemon state poisoned");
            if let Some(err) = state.height_errors.pop_front() {
                return Err(err);
            }
            let chain_len = state.chain.len() as u64;
            let height = state
                .daemon_height_cap
                .map(|cap| cap.min(chain_len))
                .unwrap_or(chain_len);
            Ok(ChainCount::from_raw(height))
        }
    }
}

impl crate::engine::prpc::WalletChainReader for TestDaemon {}

impl DaemonEngine for TestDaemon {
    type Error = RpcError;

    fn bounded(&self, _within: std::time::Duration) -> Self {
        self.clone()
    }

    /// Serve the in-memory chain directly, overriding the single fetch
    /// override point (the [`block_fetch`](super::block_fetch) default
    /// would drive the real RPC transport `TestDaemon::post` panics on).
    /// The synthetic chain's bodies are whole and already bound
    /// (`BoundTx::whole`); the scripted error/reorg queues fire here.
    fn fetch_scannable_block(
        &self,
        number: usize,
    ) -> impl Send + std::future::Future<Output = Result<ScannableBlock, RpcError>> {
        let state = self.state.clone();
        async move {
            let height = number as u64;
            let hold = state
                .lock()
                .expect("TestDaemon state poisoned")
                .fetch_hold
                .as_ref()
                .filter(|(at, _)| *at == height)
                .map(|(_, hold)| hold.clone());
            if let Some(hold) = hold {
                hold.park().await;
            }
            let mut state = state.lock().expect("TestDaemon state poisoned");

            if state.malformed_at.contains(&height) {
                return Err(RpcError::InvalidNode(format!(
                    "TestDaemon: malformed block at height {height}"
                )));
            }

            if let Some(queue) = state.block_errors.get_mut(&height) {
                if let Some(err) = queue.pop_front() {
                    return Err(err);
                }
            }

            // chain[h] = block at height h (real-daemon convention).
            // Out-of-range heights surface as `InvalidNode` to mirror
            // the real daemon's "no block at this height yet"
            // response — the producer's `fetch_block_with_retry`
            // classifier treats this as transient-retryable, which
            // is what the daemon-chain-too-short tests assert.
            let idx = usize::try_from(height).map_err(|_| {
                RpcError::InvalidNode("TestDaemon: height did not fit in usize".to_string())
            })?;

            let block = state.chain.get(idx).cloned().ok_or_else(|| {
                RpcError::InvalidNode(format!("TestDaemon: no block at height {height}"))
            })?;

            // Scripted reorg queue: the FRONT entry fires after its
            // trigger block is served, so the *next* fetch observes the
            // post-reorg chain, then it pops and the following entry
            // arms (see `replace_chain_after_fetch`). Front-only so a
            // scripted sequence fires in strict FIFO order.
            if state
                .reorgs_after_fetch
                .front()
                .is_some_and(|(trigger, _, _)| *trigger == height)
            {
                let (_, fork_height, new_blocks) = state
                    .reorgs_after_fetch
                    .pop_front()
                    .expect("checked front is_some above");
                let keep = usize::try_from(fork_height)
                    .expect("TestDaemon::reorgs_after_fetch: fork_height fits in usize");
                assert!(
                    keep <= state.chain.len(),
                    "TestDaemon::reorgs_after_fetch: fork_height {fork_height} exceeds chain \
                     length {}",
                    state.chain.len()
                );
                state.chain.truncate(keep);
                state.chain.extend(new_blocks);
            }

            Ok(block)
        }
    }

    fn get_fee_estimates(
        &self,
    ) -> impl Send + std::future::Future<Output = Result<FeeEstimates, Self::Error>> {
        let state = self.state.clone();
        async move {
            let mut state = state.lock().expect("TestDaemon state poisoned");
            if let Some(err) = state.fee_errors.pop_front() {
                return Err(err);
            }
            Ok(state.fee_estimates)
        }
    }

    fn submit_transaction(
        &self,
        tx_bytes: Vec<u8>,
    ) -> impl Send + std::future::Future<Output = Result<TxSubmitOutcome, Self::Error>> {
        let state = self.state.clone();
        async move {
            // A real daemon only ever sees canonical wire txs, for which this yields the
            // §11 tx id. The flat-hash fallback is for the dedup/error-draining plumbing
            // tests below, which submit arbitrary (non-wire) bytes — those exercise the
            // id-keyed dedup, which is format-agnostic, not the tx format.
            let hash = crate::engine::transaction_submitter::canonical_tx_id_opt(&tx_bytes)
                .unwrap_or_else(|| TxHash::from_bytes(shekyl_crypto_hash::keccak256(&tx_bytes)));
            let mut state = state.lock().expect("TestDaemon state poisoned");
            state.submit_calls += 1;
            if let Some(err) = state.submit_errors.pop_front() {
                return Err(err);
            }
            if let Some(verdict) = state.submit_verdicts.pop_front() {
                return Ok(verdict);
            }
            if state.submitted_hashes.insert(hash) {
                Ok(TxSubmitOutcome::Submitted { hash })
            } else {
                Ok(TxSubmitOutcome::AlreadyInPool {
                    hash,
                    relay: shekyl_rpc_client::Publication::Public,
                })
            }
        }
    }

    fn get_health(
        &self,
    ) -> impl Send + std::future::Future<Output = Result<DaemonHealth, Self::Error>> {
        let state = self.state.clone();
        async move {
            let state = state.lock().expect("TestDaemon state poisoned");
            Ok(state.health)
        }
    }

    /// A chain with no closed shard. What a stake chooses from a fuller one is
    /// `market_stake`'s own tests, over a table each writes.
    async fn get_shard_coverage(&self, _shards: u64) -> Result<ShardCoverage, RpcError> {
        Ok(ShardCoverage::default())
    }
}

/// A recovered output for ledger fixtures: its key is derived from `seed`
/// and `global_index`, its commitment opens to `amount`.
pub(crate) fn recovered_output(
    seed: u8,
    global_index: u64,
    amount: u64,
) -> shekyl_scanner::RecoveredWalletOutput {
    use curve25519_dalek::{constants::ED25519_BASEPOINT_TABLE, Scalar};

    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&global_index.to_le_bytes());
    bytes[8] = seed;
    let scalar = Scalar::from_bytes_mod_order(bytes);
    let key = &scalar * ED25519_BASEPOINT_TABLE;
    let base = shekyl_scanner::WalletOutput::new_for_test(
        shekyl_types::TxHash::from_bytes([seed; 32]),
        0,
        global_index,
        key,
        &shekyl_curve_primitives::Commitment {
            mask: Scalar::ONE,
            amount,
        },
    );
    shekyl_scanner::RecoveredWalletOutput::new_for_test(base, amount)
}

/// Build a minimal-valid `ScannableBlock` for `height` with the
/// chosen `parent_hash`. The produced block has:
///
/// - v3 miner transaction with `Input::Gen(height)` (passes
///   [`Block::new`]'s coinbase check).
/// - No outputs in the miner transaction.
/// - No non-miner transactions.
///
/// `Scanner::scan` against this block returns zero recovered
/// outputs and `Block::hash` is well-defined. Tests that exercise
/// the producer's structural behaviour (linear scan, reorg
/// detection by parent-hash compare, retries) build their chains
/// from this helper. Tests that need owned-output recovery construct
/// their own `ScannableBlock` (see module docs).
pub(crate) fn make_synthetic_block(height: u64, parent_hash: BlockHash) -> ScannableBlock {
    let header = BlockHeader {
        major_version: 1,
        minor_version: 0,
        timestamp: height,
        previous: parent_hash,
        nonce: 0,
        // This synthetic block carries no outputs (miner tx, `outputs: vec![]`),
        // so it contributes zero curve-tree leaves and the tree's reconstructed
        // root stays the empty-tree sentinel at every height. CT-5b's §3.3
        // ingest verify compares the reconstructed root against this header
        // field, so it must be the sentinel (not `[0u8; 32]`) for the verify to
        // pass on the synthetic-block test paths.
        curve_tree_root: shekyl_types::CurveTreeRoot::from_bytes(
            shekyl_fcmp::tree::selene_hash_init(),
        ),
        // Same lesson as curve_tree_root: the valid empty is the empty-set
        // root (ARCHIVAL_CREDIT_WIRE.md §3), never `[0u8; 32]` (null_hash).
        section_root: SectionRoot::from_bytes(shekyl_archival_retention::empty_section_root()),
    };

    // A coinbase carrying no outputs: the sole `Gen` input and a `Null` ct whose
    // committed base is empty (one entry per output, zero outputs → empty vecs).
    // `Scanner::scan` recovers nothing; `Block::hash` is well-defined.
    let miner_transaction = Transaction {
        prefix: TxPrefix {
            unlock_time: TxPrefix::NO_UNLOCK_TIME,
            inputs: vec![Input::Gen(height)],
            outputs: vec![],
            extra: vec![],
        },
        ct: Ct::Null(CtBase {
            enc_amounts: vec![],
            enc_labels: vec![],
            commitments: vec![],
        }),
    };

    ScannableBlock {
        block: Block {
            header,
            miner_transaction,
            transaction_hashes: vec![],
        },
        transactions: vec![],
        first_output_index: None,
        archival_cumulative: shekyl_types::ArchivalLength::ZERO,
    }
}

/// Canonical wire bytes of a synthetic transaction, for a test that needs
/// bytes with a transaction id.
pub(crate) fn wire_tx_bytes() -> Vec<u8> {
    let mut tx_bytes = Vec::new();
    make_synthetic_block(0, shekyl_types::BlockHash::NULL)
        .block
        .miner_transaction
        .write(&mut tx_bytes)
        .expect("serialize synthetic coinbase to canonical wire");
    tx_bytes
}

/// Canonical [`PFundingOutputRecord`] test fixture — delegates to the
/// feature-gated `__test_helpers` builder, which owns the full field list
/// The horizon of a persona spend that anchors at its own tip under the
/// default reorg depth: the fixture shape where a record's readiness is
/// its maturity alone (the default depth is below the 17 blocks the tree
/// takes). A test of the depth builds its own [`SpendHorizon::anchored`].
///
/// [`SpendHorizon::anchored`]: shekyl_engine_state::SpendHorizon::anchored
pub(crate) fn horizon_at(tip: u64) -> shekyl_engine_state::SpendHorizon {
    let tip = shekyl_types::BlockHeight::from_raw(tip);
    shekyl_engine_state::SpendHorizon::anchored(tip, tip, shekyl_engine_state::MIN_REORG_DEPTH)
}

/// Whether `td` is spendable at a tip where maturity is not the question.
/// For a test of what the in-flight locks exclude, where every output is
/// past its maturity.
pub(crate) fn spendable_at_far_tip(
    td: &shekyl_engine_state::TransferDetails,
    locks: &shekyl_engine_state::InFlightSpendLocks,
) -> bool {
    shekyl_engine_state::with_spend_rule!(
        shekyl_engine_state::SpendHorizon::at_tip(
            shekyl_types::BlockHeight::from_raw(u64::MAX),
            shekyl_engine_state::MIN_REORG_DEPTH,
        ),
        |rule| td.is_spendable(rule, locks)
    )
}

/// (one owner: a field added to the record is applied there once, and the
/// in-crate suites and the `test-helpers` downstream consumers share it).
/// `spendable_height` is derived through the same shared X5 maturity math the
/// production paths use (`transfer::eligible_height`, plain no-timelock
/// maturity); tests exercising the immature-exclusion case override the field
/// on the returned record.
pub(crate) fn funding_record(
    p_slot: u32,
    gindex: u64,
    height: u64,
    amount: u64,
    lineage: MintLineageOutput,
) -> PFundingOutputRecord {
    crate::__test_helpers::funding_record_for_test(p_slot, gindex, height, amount, lineage)
}

// ---- Seeded curve-tree leaves ---------------------------------------------

/// Which of a seeded leaf's three published points a preimage names.
#[derive(Clone, Copy)]
enum SeededPoint {
    OutputKey = 1,
    Commitment = 2,
    LeafCommitment = 3,
}

/// A valid Ed25519 point, byte-distinct per `(chain, height, index, which)`.
/// `key_image_generator` is a hash-to-point, so any preimage gives one.
fn seeded_point(chain: u8, height: u64, index: u64, which: SeededPoint) -> [u8; 32] {
    let mut preimage = [0u8; 32];
    preimage[0] = chain;
    preimage[1] = which as u8;
    preimage[2..10].copy_from_slice(&height.to_le_bytes());
    preimage[10..18].copy_from_slice(&index.to_le_bytes());
    shekyl_fcmp::tree::key_image_generator(&preimage)
}

/// The output key [`seeded_tx_leaves`] gives output `index` of the block at
/// `height` on `chain`.
pub(crate) fn seeded_output_key(chain: u8, height: u64, index: u64) -> [u8; 32] {
    seeded_point(chain, height, index, SeededPoint::OutputKey)
}

/// The commitment [`seeded_tx_leaves`] gives that same output.
pub(crate) fn seeded_commitment(chain: u8, height: u64, index: u64) -> [u8; 32] {
    seeded_point(chain, height, index, SeededPoint::Commitment)
}

/// The hash [`seeded_tx_leaves`] gives the one transaction of the block at
/// `height` on `chain`.
pub(crate) fn seeded_tx_hash(chain: u8, height: u64) -> shekyl_types::TxHash {
    let mut bytes = [0u8; 32];
    bytes[0] = chain;
    bytes[1] = 0xee;
    bytes[2..10].copy_from_slice(&height.to_le_bytes());
    shekyl_types::TxHash::from_bytes(bytes)
}

/// One block's leaves for the curve-tree actor: a single non-coinbase
/// transaction of `n` outputs, so its leaves drain one lock window after
/// `height`.
///
/// Every output's `O`, `C` and leaf commitment is distinct from every other
/// point in the fixture — a chain of identical leaves cannot show a path
/// built over the wrong ones. `chain` is the fork: two chains give the same
/// heights and the same gindexes to different outputs, which is what a
/// reorg does to a gindex.
pub(crate) fn seeded_tx_leaves(
    chain: u8,
    height: u64,
    n: u64,
) -> Arc<Vec<crate::scan::OwnedTxLeaves>> {
    use shekyl_curve_tree::{CommitmentBytes, OneTimePubkey, RawOutput, TargetKind};

    if n == 0 {
        return Arc::new(Vec::new());
    }
    let mut outputs = Vec::new();
    let mut blob = Vec::new();
    for index in 0..n {
        outputs.push(RawOutput {
            output_key: OneTimePubkey::from_bytes(seeded_output_key(chain, height, index)),
            commitment: Some(CommitmentBytes::from_bytes(seeded_commitment(
                chain, height, index,
            ))),
            target: TargetKind::TaggedKey,
        });
        let mut entry = [0x07u8; 64];
        entry[..32].copy_from_slice(&seeded_point(
            chain,
            height,
            index,
            SeededPoint::LeafCommitment,
        ));
        blob.extend_from_slice(&entry);
    }
    Arc::new(vec![crate::scan::OwnedTxLeaves {
        is_miner: false,
        tx_hash: seeded_tx_hash(chain, height),
        leaf_entry_blob: Some(blob),
        outputs,
    }])
}

// ---- Shared wallet fixtures (WI-RPC-5 hoist) -----------------------------
//
// One home for the never-connecting daemon / deterministic-seed / staker
// wallet family that the staking suites (`principal_stake`, `stake_persist`,
// …) each carried a private copy of. The
// bodies were byte-identical per copy (the seed multiplier aside, which is
// the one legitimate per-suite degree of freedom — distinct multipliers keep
// suites on distinct wallets), so the copies were pure drift surface.

use crate::engine::{
    Credentials, DaemonClient, Engine, EngineCreateParams, OpenedEngine, SoloSigner,
};
use shekyl_crypto_pq::account::SEED_BYTES;
use shekyl_engine_file::SafetyOverrides;
use shekyl_types::PSlot;
use tempfile::TempDir;

/// A `DaemonClient` that never connects: paths under test short-circuit
/// before any network I/O, and constructing the client attempts none.
pub(crate) fn dummy_daemon() -> DaemonClient {
    DaemonClient::new(
        shekyl_rpc_transport::fake_owner::FakeOwner::absent(shekyl_network::Network::Regtest)
            .transport(),
    )
}

/// Deterministic wallet seed; `multiplier` keeps distinct suites on
/// distinct wallets (each former private copy had its own).
pub(crate) fn fixed_seed(multiplier: u8) -> [u8; SEED_BYTES] {
    let mut s = [0u8; SEED_BYTES];
    for (i, b) in s.iter_mut().enumerate() {
        *b = u8::try_from(i & 0xff).unwrap_or(0).wrapping_mul(multiplier);
    }
    s
}

/// The staking suites' shared credentials.
pub(crate) fn test_creds() -> Credentials<'static> {
    Credentials::password_only(b"correct horse battery staple")
}

/// Serving options for a test's engine: discovery for Tor, and the serving
/// socket in an owner-only fixture directory of the test's own under the
/// account's home, as the host asserts (`SERVE_TARGET_SOCKET.md` §4.3). Two
/// tests that serve the same fixture persona do not meet at one name, and
/// the path fits the port line on every system (a temporary directory on
/// macOS does not leave room for the name). Hold it for as long as the
/// engine serves; the directory is removed when it drops. A restart takes
/// [`Self::options`] again and binds where the first start did.
pub(crate) struct TestServing {
    #[cfg(unix)]
    dir: shekyl_os_account::test_fixture::FixtureDir,
}

impl TestServing {
    pub(crate) fn new() -> Self {
        Self {
            #[cfg(unix)]
            dir: shekyl_os_account::test_fixture::tempdir().expect("the socket directory"),
        }
    }

    /// Where the serving socket goes: this test's own directory, named as an
    /// operator names one, so a start never leans on a session directory the
    /// account running the test may not have (a CI container has none).
    // On Windows there is no directory to hold, and the place is fixed.
    #[cfg_attr(windows, allow(clippy::unused_self))]
    pub(crate) fn place(&self) -> crate::ServeSocketPlace {
        #[cfg(unix)]
        let place = crate::ServeSocketPlace::Named(self.dir.path().to_owned());
        #[cfg(windows)]
        let place = crate::ServeSocketPlace::Session;
        place
    }

    pub(crate) fn options(&self) -> crate::ServingOptions {
        crate::ServingOptions::new(crate::TorFile::discover(), self.place())
    }
}

/// A fresh **non-staker** full engine (no bond record → `stake_handle()` is
/// `None`), on its own tempdir.
pub(crate) fn non_staker_engine(seed_multiplier: u8) -> (TempDir, Engine<SoloSigner>) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base = tmp.path().join("wallet");
    let (creds, seed) = (test_creds(), fixed_seed(seed_multiplier));
    let params = EngineCreateParams::for_test_full(&base, &creds, &seed);
    let engine = Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create non-staker");
    (tmp, engine)
}

/// A **staker** engine (persists a bond record for `slot` →
/// `staking_enabled`, then reopens so the `StakeEngine` spawns). Idle — the
/// caller begins serving a persona if it needs one
/// ([`serve_persona`]).
pub(crate) async fn staker_engine(slot: u32, seed_multiplier: u8) -> (TempDir, Engine<SoloSigner>) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base = tmp.path().join("wallet");
    let (creds, seed) = (test_creds(), fixed_seed(seed_multiplier));
    let params = EngineCreateParams::for_test_full(&base, &creds, &seed);
    let network = params.network;
    let engine = Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create");
    engine
        .persist_bond_record(PSlot::from_raw(slot))
        .await
        .expect("persist bond record → staking_enabled");
    engine.close(&creds).await.expect("close created wallet");
    let opened = Engine::<SoloSigner>::open_full(
        &base,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect("reopen staker wallet");
    let engine = match opened {
        OpenedEngine::Loaded(w) => w,
        OpenedEngine::Restored { wallet, .. } => wallet,
    };
    assert!(
        engine.stake_handle().is_some(),
        "a staker reopen spawns the StakeEngine"
    );
    (tmp, engine)
}

/// Close `engine` and open its wallet at `base` again, as the next session
/// does. `between` is given the closed wallet's pending file, to leave it
/// as a fault of the disk or of another program would.
pub(crate) async fn reopen_after(
    engine: Engine<SoloSigner>,
    base: &std::path::Path,
    between: impl FnOnce(&std::path::Path),
) -> Engine<SoloSigner> {
    let network = engine.network();
    let pending = engine.persistence.pending_path().to_path_buf();
    let creds = test_creds();
    engine.close(&creds).await.expect("the wallet closes");
    between(&pending);
    Engine::<SoloSigner>::open_full(
        base,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect("the wallet opens again")
    .into_wallet()
}

/// Record the wallet's ledger as having verified through `height`: the
/// state a refresh leaves, written in memory.
pub(crate) fn ledger_verified_through(engine: &Engine<SoloSigner>, height: u64) {
    engine.ledger.with_state(move |state| {
        state.ledger.ledger.tip = Some(shekyl_engine_state::BlockchainTip::new(
            shekyl_types::BlockHeight::from_raw(height),
            BlockHash::from_bytes([0x5A; 32]),
        ));
    });
}

/// Start `engine`'s staking the way the wallet's binaries do once a wallet
/// is open ([`Engine::start_pscan`]). The persona scan starts, and the
/// stake lifecycle's owner is loaded from the wallet's files when the
/// wallet has verified a block; a fixture writes those files before it
/// calls this, because the owner is their one writer after. Over
/// [`dummy_daemon`] the scan reaches no node and sweeps nothing. The scan
/// runs until the handle is shut down or dropped.
pub(crate) async fn start_staking(
    engine: &Arc<tokio::sync::RwLock<Engine<SoloSigner>>>,
) -> crate::PScanHandle {
    Engine::<SoloSigner>::start_pscan(Arc::clone(engine))
        .await
        .expect("the wallet's staking starts")
}

/// The persona scan's sealed state, read through the store the scan task
/// seals it with. `None` before the first seal.
pub(crate) async fn sealed_scan(
    engine: Arc<tokio::sync::RwLock<Engine<SoloSigner>>>,
) -> Result<
    Option<shekyl_engine_state::pscan_state::PScanState>,
    crate::engine::pscan::start::WalletFilePScanStoreError,
> {
    let files = engine.read().await.sealed_files();
    crate::engine::pscan::start::load_pscan_state(files).await
}

/// A fixture's hold on the wallet's saved staking records: the pending
/// file with its endings, read as the wallet's open reads it
/// ([`PendingAtOpen::read`](crate::engine::stake_lifecycle::PendingAtOpen))
/// and written through the store the stake lifecycle's owner writes with
/// ([`WalletFilePendingSealStore`](crate::engine::pscan::pending_file::WalletFilePendingSealStore)).
///
/// A session reads the file once, at its open. A fixture that writes it
/// on an open wallet is an earlier session's file put in place late, so
/// [`Self::mutate`] then gives the wallet's stake engine what a reopen
/// would read. A fixture writes before the wallet's staking starts: the
/// owner is the file's one writer after, and a stake engine that hosts an
/// open owner keeps the owner's records.
pub(crate) struct PendingFixture {
    file: Arc<shekyl_engine_file::WalletFile>,
    key: Arc<crate::engine::sealing_keys::StateWrapKey>,
    store: crate::engine::pscan::pending_file::WalletFilePendingSealStore,
    stake: Option<crate::engine::stake_engine::StakeEngineHandle>,
}

impl PendingFixture {
    /// The records of `engine`'s wallet.
    pub(crate) fn of(engine: &Engine<SoloSigner>) -> Self {
        Self {
            file: Arc::clone(&engine.persistence),
            key: Arc::clone(&engine.state_wrap_key),
            store: crate::engine::pscan::pending_file::WalletFilePendingSealStore::new(
                engine.sealed_files(),
            ),
            stake: engine.stake_handle(),
        }
    }

    /// The file as a wallet's open reads it now.
    fn on_disk(&self) -> crate::engine::stake_lifecycle::PendingAtOpen {
        crate::engine::stake_lifecycle::PendingAtOpen::read(&self.file, self.key.as_bytes())
            .expect("the pending file is this version's")
    }

    /// What the file reads as. An absent file reads as the empty block.
    pub(crate) fn read<T>(
        &self,
        read: impl FnOnce(&shekyl_engine_state::PendingPostBlock) -> T,
    ) -> Result<T, crate::engine::StakeRecordsFault> {
        self.on_disk().published().map(|block| read(&block))
    }

    /// Read the file, apply `edit`, and save it when `edit` answers `true`
    /// beside its result. The file only: the session holds what it held.
    pub(crate) async fn mutate_file<T>(
        &self,
        edit: impl FnOnce(&mut shekyl_engine_state::PendingPostBlock) -> (bool, T),
    ) -> T {
        use crate::engine::pscan::pending_store::PendingSealStore as _;

        let mut block = self
            .on_disk()
            .published()
            .map(|block| shekyl_engine_state::PendingPostBlock::clone(&block))
            .expect("the pending file reads");
        let (changed, out) = edit(&mut block);
        if changed {
            self.store
                .save(&block)
                .await
                .expect("the pending file saves");
        }
        out
    }

    /// [`Self::mutate_file`], and the wallet's stake engine then holds the
    /// file as a reopen would read it (type docs). A wallet with no stake
    /// engine keeps the records its open read: reopen it to read the file.
    pub(crate) async fn mutate<T>(
        &self,
        edit: impl FnOnce(&mut shekyl_engine_state::PendingPostBlock) -> (bool, T),
    ) -> T {
        let out = self.mutate_file(edit).await;
        if let Some(stake) = &self.stake {
            stake.reopened(self.on_disk()).await;
        }
        out
    }
}

/// A fixture's writes of a pending block, through its parts
/// ([`PendingPostParts`](shekyl_engine_state::pending_post_block::PendingPostParts)):
/// the file as an earlier session left it. A fixture decides nothing. It
/// puts each record where the stake lifecycle's owner would have left it,
/// and the owner is the only writer that admits, refuses or ends one.
pub(crate) trait PendingFixtureBlock {
    /// Edit the block's parts.
    fn parts<T>(
        &mut self,
        edit: impl FnOnce(&mut shekyl_engine_state::pending_post_block::PendingPostParts) -> T,
    ) -> T;

    /// A stake not yet funded.
    fn put_unfunded(&mut self, stake: shekyl_engine_state::UnfundedStake) {
        self.parts(|parts| parts.unfunded = Some(stake));
    }

    /// A signed post, in the state it is given in.
    fn put_post(&mut self, post: shekyl_engine_state::PendingBondPost) {
        self.parts(|parts| parts.posts.push(post));
    }

    /// A claim sent once, at `at`.
    fn put_claim(
        &mut self,
        mut claim: shekyl_engine_state::PendingEmissionClaim,
        at: shekyl_types::ChainCount,
    ) {
        claim.state = sent_once(at);
        self.parts(|parts| parts.claims.push(claim));
    }

    /// A drain sent once, at `at`.
    fn put_drain(
        &mut self,
        mut drain: shekyl_engine_state::PendingDrain,
        at: shekyl_types::ChainCount,
    ) {
        drain.state = sent_once(at);
        self.parts(|parts| parts.drains.push(drain));
    }

    /// A release sent once, at `at`.
    fn put_release(
        &mut self,
        mut release: shekyl_engine_state::PendingRelease,
        at: shekyl_types::ChainCount,
    ) {
        release.state = sent_once(at);
        self.parts(|parts| parts.releases.push(release));
    }

    /// The finding that a persona was slashed to zero.
    fn put_slashed_exit(&mut self, exit: shekyl_engine_state::SlashedExit) {
        self.parts(|parts| parts.slashed_exits.push(exit));
    }

    /// The node's final refusal of `persona`'s record of `kind`, as the
    /// owner writes it on the record. The record stays.
    fn put_refusal(
        &mut self,
        kind: shekyl_engine_state::pending_post_block::RecordKind,
        persona: &shekyl_types::PCanonicalId,
        cause: shekyl_engine_state::pending_post_block::TerminalCause,
    ) {
        use shekyl_engine_state::pending_post_block::RecordKind;
        self.parts(|parts| {
            let terminal = match kind {
                RecordKind::Post => parts
                    .posts
                    .iter_mut()
                    .find(|record| &record.persona == persona)
                    .map(|record| &mut record.terminal),
                RecordKind::Claim => parts
                    .claims
                    .iter_mut()
                    .find(|record| &record.persona == persona)
                    .map(|record| &mut record.terminal),
                RecordKind::Drain => parts
                    .drains
                    .iter_mut()
                    .find(|record| &record.persona == persona)
                    .map(|record| &mut record.terminal),
                RecordKind::Release => parts
                    .releases
                    .iter_mut()
                    .find(|record| &record.persona == persona)
                    .map(|record| &mut record.terminal),
            };
            *terminal.expect("the fixture's record is in the block") = Some(cause);
        });
    }

    /// How a record ended, as the owner wrote it.
    fn put_ending(&mut self, ending: shekyl_engine_state::pending_post_block::StakingOutcome) {
        self.parts(|parts| parts.outcomes.push(ending));
    }

    /// One more offer of `persona`'s post to the node at `at`: a post never
    /// sent becomes sent once, and a sent one counts an attempt more and
    /// keeps the count it first left at. Panics when the block holds no
    /// such post.
    fn offer_post(&mut self, persona: &shekyl_types::PCanonicalId, at: shekyl_types::ChainCount) {
        use shekyl_engine_state::PendingPostState;
        self.parts(|parts| {
            let post = parts
                .posts
                .iter_mut()
                .find(|post| &post.persona == persona)
                .expect("the fixture holds the post it offers");
            post.state = match post.state {
                PendingPostState::Pending => sent_once(at),
                PendingPostState::Dispatched { at, attempts } => PendingPostState::Dispatched {
                    at,
                    attempts: attempts.saturating_add(1),
                },
            };
        });
    }

    /// What `persona`'s plan, or its post, waits for. Panics when the block
    /// holds neither.
    fn put_wait(
        &mut self,
        persona: &shekyl_types::PCanonicalId,
        wait: Option<shekyl_engine_state::PlanWait>,
    ) {
        self.parts(|parts| {
            if let Some(plan) = parts.plans.iter_mut().find(|plan| &plan.persona == persona) {
                plan.wait = wait;
            } else {
                parts
                    .posts
                    .iter_mut()
                    .find(|post| &post.persona == persona)
                    .expect("the fixture holds the stake whose wait it sets")
                    .wait = wait;
            }
        });
    }
}

/// A record sent once, at `at`.
fn sent_once(at: shekyl_types::ChainCount) -> shekyl_engine_state::PendingPostState {
    shekyl_engine_state::PendingPostState::Dispatched { at, attempts: 1 }
}

impl PendingFixtureBlock for shekyl_engine_state::PendingPostBlock {
    fn parts<T>(
        &mut self,
        edit: impl FnOnce(&mut shekyl_engine_state::pending_post_block::PendingPostParts) -> T,
    ) -> T {
        let mut parts = std::mem::take(self).into_parts();
        let out = edit(&mut parts);
        *self = Self::from_parts(parts);
        out
    }
}

/// [`PendingFixture::mutate`] for an edit that always saves.
pub(crate) async fn edit_pending<T>(
    engine: &Engine<SoloSigner>,
    edit: impl FnOnce(&mut shekyl_engine_state::PendingPostBlock) -> T,
) -> T {
    PendingFixture::of(engine)
        .mutate(|block| (true, edit(block)))
        .await
}

/// [`PendingFixture::mutate_file`] for an edit that always saves: the file
/// changes under a session that does not read it again.
pub(crate) async fn edit_pending_file<T>(
    engine: &Engine<SoloSigner>,
    edit: impl FnOnce(&mut shekyl_engine_state::PendingPostBlock) -> T,
) -> T {
    PendingFixture::of(engine)
        .mutate_file(|block| (true, edit(block)))
        .await
}

/// [`PendingFixture::read`], for a file that reads.
#[allow(clippy::unused_async)] // its callers await it beside the fixture's writes
pub(crate) async fn read_pending<T>(
    engine: &Engine<SoloSigner>,
    read: impl FnOnce(&shekyl_engine_state::PendingPostBlock) -> T,
) -> T {
    PendingFixture::of(engine)
        .read(read)
        .expect("the pending file loads")
}

/// Put `plan` on `block` as a funded stake. `false`, with nothing put, when
/// the block already holds a stake of this persona.
pub(crate) fn plan_stake(
    block: &mut shekyl_engine_state::PendingPostBlock,
    plan: shekyl_engine_state::PendingBondPlan,
) -> bool {
    block.parts(|parts| {
        let held = parts.plans.iter().any(|held| held.persona == plan.persona)
            || parts.posts.iter().any(|held| held.persona == plan.persona)
            || parts.unfunded.is_some();
        if !held {
            parts.plans.push(plan);
        }
        !held
    })
}

/// Have persona `slot` serve on a staker engine: host an owner in its
/// stake engine whose load reads that persona as the one serving
/// (`owner_test_world::serve`). Which persona serves is the owner's to say.
pub(crate) async fn serve_persona(engine: &Engine<SoloSigner>, slot: u32) {
    let stake = engine.stake_handle().expect("staker has a StakeEngine");
    crate::engine::stake_engine::owner_test_world::serve(&stake, PSlot::from_raw(slot)).await;
}

#[cfg(test)]
/// The `tx_extra` a transaction with `n` outputs must carry (CEN-I19,
/// `GENESIS_TX_WIRE_FORMAT.md` §9.6a): exactly one `0x06` of `1120·n` bytes and
/// one `0x07` of `32·n`, and neither when `n == 0`. Payloads are filler — the
/// shape rule reads counts and lengths only. A fixture must be a *valid*
/// transaction in every respect but the one under test; before this rule these
/// built transactions with outputs and an empty `extra`, a shape no builder has
/// ever produced.
pub(crate) fn conforming_pqc_extra(n_outputs: usize) -> Vec<u8> {
    if n_outputs == 0 {
        return Vec::new();
    }
    shekyl_wire::tx_extra::serialize(&[
        shekyl_wire::tx_extra::TxExtraField::PqcKemCiphertext(vec![
            0x6a;
            shekyl_wire::tx_extra::HYBRID_KEM_CT_BYTES
                * n_outputs
        ]),
        shekyl_wire::tx_extra::TxExtraField::PqcLeafEntries(
            shekyl_wire::tx_extra::conforming_pqc_leaf_blob(n_outputs),
        ),
    ])
    .expect("conforming PQC tx_extra serializes")
}

#[cfg(test)]
/// The `tx_extra` a coinbase with `n` outputs must carry (CEN-I20,
/// `GENESIS_TX_WIRE_FORMAT.md` §9.6b): exactly `[0x01 pubkey, 0x02 nonce(8),
/// 0x0C commitment(32), 0x06 KEM(1120·n), 0x07 leaf(64·n)]` in that order, the
/// PQC pair absent when
/// `n == 0`. A coinbase fixture carrying only the I19 pair fails the wire
/// validator on the grammar before it reaches the property under test.
pub(crate) fn conforming_coinbase_extra(n_outputs: usize) -> Vec<u8> {
    use shekyl_wire::tx_extra::{
        self, COINBASE_NONCE_BYTES, CONFORMING_DRAW_COMMITMENT, HYBRID_KEM_CT_BYTES,
        TX_EXTRA_PUBKEY_LEN,
    };
    let kem = vec![0x6au8; HYBRID_KEM_CT_BYTES * n_outputs];
    let leaf = if n_outputs == 0 {
        Vec::new()
    } else {
        tx_extra::conforming_pqc_leaf_blob(n_outputs)
    };
    tx_extra::build_coinbase_extra(
        [0x11; TX_EXTRA_PUBKEY_LEN],
        &[0; COINBASE_NONCE_BYTES],
        CONFORMING_DRAW_COMMITMENT,
        n_outputs,
        &kem,
        &leaf,
    )
    .expect("conforming coinbase tx_extra builds")
}

mod tests {
    use super::*;

    /// Build a linear chain of `n` synthetic blocks at heights
    /// `0..n`, with `chain[0]` as the genesis-style block parented
    /// from `[0u8; 32]`. Real-daemon convention: `chain[h] = block at
    /// height h`. `linear_chain(n).len() == n`, so
    /// `TestDaemon::with_seed_and_chain(_, linear_chain(n)).get_height()`
    /// returns `ChainCount::from_raw(n)`.
    fn linear_chain(n: u64) -> Vec<ScannableBlock> {
        let mut chain =
            Vec::with_capacity(usize::try_from(n).expect("test linear_chain length fits in usize"));
        let mut parent = BlockHash::NULL;
        for h in 0..n {
            let block = make_synthetic_block(h, parent);
            parent = block.block.hash();
            chain.push(block);
        }
        chain
    }

    #[tokio::test]
    async fn empty_chain_reports_zero_height() {
        let rpc = TestDaemon::with_seed(DEFAULT_TEST_SEED);
        assert_eq!(rpc.get_height().await.unwrap(), ChainCount::ZERO);
    }

    #[tokio::test]
    async fn linear_chain_reports_canonical_height() {
        let rpc = TestDaemon::with_seed_and_chain(DEFAULT_TEST_SEED, linear_chain(5));
        assert_eq!(rpc.get_height().await.unwrap(), ChainCount::from_raw(5));
    }

    #[tokio::test]
    async fn block_fetch_returns_correct_height() {
        // chain[h] = block at height h (real-daemon convention).
        let chain = linear_chain(3);
        let expected_h2 = chain[2].block.hash();
        let rpc = TestDaemon::with_seed_and_chain(DEFAULT_TEST_SEED, chain);

        let block = rpc.fetch_scannable_block(2).await.unwrap();
        assert_eq!(block.block.hash(), expected_h2);
    }

    #[tokio::test]
    async fn parent_hash_chains_correctly() {
        // 3-block chain has heights 0, 1, 2; verify h=2 parents from h=1.
        let rpc = TestDaemon::with_seed_and_chain(DEFAULT_TEST_SEED, linear_chain(3));
        let h1 = rpc.fetch_scannable_block(1).await.unwrap();
        let h2 = rpc.fetch_scannable_block(2).await.unwrap();
        assert_eq!(h2.block.header.previous, h1.block.hash());
    }

    #[tokio::test]
    async fn replace_chain_from_truncates_and_extends() {
        let rpc = TestDaemon::with_seed_and_chain(DEFAULT_TEST_SEED, linear_chain(5));
        // Fork at height 3: chain heights 0, 1, 2 survive; replace 3+.
        let parent_h2 = rpc.fetch_scannable_block(2).await.unwrap().block.hash();

        let mut alt = Vec::new();
        let mut p = parent_h2;
        for h in 3..=4 {
            let mut blk = make_synthetic_block(h, p);
            // Disambiguate from the original chain by perturbing the timestamp.
            blk.block.header.timestamp = 9_000 + h;
            p = blk.block.hash();
            alt.push(blk);
        }
        rpc.replace_chain_from(3, alt);

        assert_eq!(rpc.chain_len(), 5, "keep 3 + 2 new blocks => len 5");
        let h3 = rpc.fetch_scannable_block(3).await.unwrap();
        assert_eq!(h3.block.header.previous, parent_h2);
        assert_eq!(h3.block.header.timestamp, 9_003);
    }

    #[tokio::test]
    async fn daemon_height_cap_below_chain_len() {
        let rpc = TestDaemon::with_seed_and_chain(DEFAULT_TEST_SEED, linear_chain(10));
        rpc.set_daemon_height(4);
        assert_eq!(rpc.get_height().await.unwrap(), ChainCount::from_raw(4));
    }

    #[tokio::test]
    async fn height_errors_drain_in_fifo_then_recover() {
        let rpc = TestDaemon::with_seed_and_chain(DEFAULT_TEST_SEED, linear_chain(2));
        rpc.set_height_error_for_next_n_calls(2, &RpcError::ConnectionError("transient".into()));

        assert!(rpc.get_height().await.is_err());
        assert!(rpc.get_height().await.is_err());
        assert_eq!(rpc.get_height().await.unwrap(), ChainCount::from_raw(2));
    }

    #[tokio::test]
    async fn block_fetch_failure_is_one_shot() {
        let rpc = TestDaemon::with_seed_and_chain(DEFAULT_TEST_SEED, linear_chain(3));
        rpc.inject_block_fetch_failure(2, RpcError::ConnectionError("flaky".into()));

        assert!(rpc.fetch_scannable_block(2).await.is_err());
        assert!(rpc.fetch_scannable_block(2).await.is_ok());
    }

    #[tokio::test]
    async fn malformed_block_errors_persistently() {
        // 4-block chain (heights 0..=3); mark height 1 malformed and
        // verify other heights still serve normally.
        let rpc = TestDaemon::with_seed_and_chain(DEFAULT_TEST_SEED, linear_chain(4));
        rpc.set_block_returns_malformed(1);

        for _ in 0..3 {
            let err = rpc.fetch_scannable_block(1).await.unwrap_err();
            assert!(matches!(err, RpcError::InvalidNode(_)));
        }
        assert!(rpc.fetch_scannable_block(0).await.is_ok());
        assert!(rpc.fetch_scannable_block(2).await.is_ok());
        assert!(rpc.fetch_scannable_block(3).await.is_ok());
    }

    #[tokio::test]
    async fn clones_share_state() {
        let rpc = TestDaemon::with_seed(DEFAULT_TEST_SEED);
        let clone = rpc.clone();
        // Push genesis at height 0; clone observes get_height=1.
        rpc.push_block(make_synthetic_block(0, BlockHash::NULL));
        assert_eq!(clone.get_height().await.unwrap(), ChainCount::from_raw(1));
    }

    #[tokio::test]
    async fn fetching_genesis_returns_chain_index_zero() {
        // Real-daemon convention: chain[0] is genesis at height 0.
        // The pre-fix TestDaemon refused height-0 fetches; that
        // refusal was the artifact of a 1-indexed chain layout that
        // didn't match the daemon protocol. With the fix in place,
        // height 0 is a first-class fetch.
        let chain = linear_chain(1);
        let expected = chain[0].block.hash();
        let rpc = TestDaemon::with_seed_and_chain(DEFAULT_TEST_SEED, chain);
        let h0 = rpc.fetch_scannable_block(0).await.unwrap();
        assert_eq!(h0.block.hash(), expected);
    }

    #[tokio::test]
    async fn fetching_past_chain_end_is_an_error() {
        // 2-block chain has heights 0, 1; height 2 is past the tip.
        let rpc = TestDaemon::with_seed_and_chain(DEFAULT_TEST_SEED, linear_chain(2));
        let err = rpc.fetch_scannable_block(2).await.unwrap_err();
        assert!(matches!(err, RpcError::InvalidNode(_)));
    }

    // ---- DaemonEngine surface (§2.5 + §5.2 + §6.1 contract) ----

    #[tokio::test]
    async fn fee_estimates_default_is_monotonic_economy_standard_priority() {
        let daemon = TestDaemon::with_seed(DEFAULT_TEST_SEED);
        let fees = daemon.get_fee_estimates().await.unwrap();
        // FeeRate exposes no public per_weight accessor; verify
        // shape by round-tripping through equality against the
        // documented default constants.
        assert_eq!(fees.economy, FeeRate::new(5).unwrap());
        assert_eq!(fees.standard, FeeRate::new(10).unwrap());
        assert_eq!(fees.high, FeeRate::new(40).unwrap());
    }

    #[tokio::test]
    async fn fee_estimates_override_persists_across_calls() {
        let daemon = TestDaemon::with_seed(DEFAULT_TEST_SEED);
        let custom = FeeEstimates {
            economy: FeeRate::new(7).unwrap(),
            standard: FeeRate::new(70).unwrap(),
            high: FeeRate::new(700).unwrap(),
        };
        daemon.set_fee_estimates(custom);
        for _ in 0..3 {
            assert_eq!(daemon.get_fee_estimates().await.unwrap(), custom);
        }
    }

    #[tokio::test]
    async fn fee_failure_is_one_shot_then_recovers() {
        let daemon = TestDaemon::with_seed(DEFAULT_TEST_SEED);
        daemon.inject_fee_failure(RpcError::ConnectionError("fee-pool rotating".into()));
        assert!(daemon.get_fee_estimates().await.is_err());
        assert!(daemon.get_fee_estimates().await.is_ok());
    }

    #[tokio::test]
    async fn submit_transaction_first_sight_returns_submitted() {
        let daemon = TestDaemon::with_seed(DEFAULT_TEST_SEED);
        let bytes = b"tx-alpha".to_vec();
        let outcome = daemon.submit_transaction(bytes.clone()).await.unwrap();
        match outcome {
            TxSubmitOutcome::Submitted { hash } => {
                assert_eq!(
                    hash,
                    TxHash::from_bytes(shekyl_crypto_hash::keccak256(&bytes))
                );
            }
            other => panic!("expected Submitted, got {other:?}"),
        }
        assert_eq!(daemon.submitted_count(), 1);
    }

    #[tokio::test]
    async fn submit_transaction_dedupes_retry_returns_already_in_pool() {
        // Models the §5.2 retry contract: engine submits, network
        // glitches between submit and ack, engine retries with the
        // same tx_bytes; the daemon (and TestDaemon) reports
        // AlreadyInPool rather than admitting a duplicate. Same hash
        // both times — caller correlates the two outcomes.
        let daemon = TestDaemon::with_seed(DEFAULT_TEST_SEED);
        let bytes = b"tx-beta".to_vec();
        let first = daemon.submit_transaction(bytes.clone()).await.unwrap();
        let second = daemon.submit_transaction(bytes.clone()).await.unwrap();
        let third = daemon.submit_transaction(bytes.clone()).await.unwrap();

        let expected = TxHash::from_bytes(shekyl_crypto_hash::keccak256(&bytes));
        assert!(matches!(first, TxSubmitOutcome::Submitted { hash } if hash == expected));
        assert!(matches!(second, TxSubmitOutcome::AlreadyInPool { hash, .. } if hash == expected));
        assert!(matches!(third, TxSubmitOutcome::AlreadyInPool { hash, .. } if hash == expected));
        assert_eq!(daemon.submitted_count(), 1, "dedup keeps the set size at 1");
    }

    #[tokio::test]
    async fn submit_transaction_distinct_bytes_get_distinct_hashes() {
        let daemon = TestDaemon::with_seed(DEFAULT_TEST_SEED);
        let alpha = daemon.submit_transaction(b"alpha".to_vec()).await.unwrap();
        let beta = daemon.submit_transaction(b"beta".to_vec()).await.unwrap();
        let alpha_hash = match alpha {
            TxSubmitOutcome::Submitted { hash } => hash,
            other => panic!("expected Submitted for alpha, got {other:?}"),
        };
        let beta_hash = match beta {
            TxSubmitOutcome::Submitted { hash } => hash,
            other => panic!("expected Submitted for beta, got {other:?}"),
        };
        assert_ne!(alpha_hash, beta_hash);
        assert_eq!(daemon.submitted_count(), 2);
    }

    #[tokio::test]
    async fn submit_failure_preempts_dedup_then_drains() {
        // The error queue drains *before* the dedup check so a
        // queued error returns even on first sight of the tx.
        // After the queue empties, the same tx_bytes admit
        // normally — exercising the engine's "retry after
        // transient error; dedup handles second-trip-after-success"
        // path.
        let daemon = TestDaemon::with_seed(DEFAULT_TEST_SEED);
        let bytes = b"tx-gamma".to_vec();

        daemon.inject_submit_failure(RpcError::ConnectionError("flaky".into()));
        assert!(daemon.submit_transaction(bytes.clone()).await.is_err());
        assert_eq!(
            daemon.submitted_count(),
            0,
            "errored submit did not enter dedup set"
        );

        let outcome = daemon.submit_transaction(bytes.clone()).await.unwrap();
        assert!(matches!(outcome, TxSubmitOutcome::Submitted { .. }));
        assert_eq!(daemon.submitted_count(), 1);
    }

    #[tokio::test]
    async fn submit_dedup_state_is_shared_across_clones() {
        let daemon = TestDaemon::with_seed(DEFAULT_TEST_SEED);
        let clone = daemon.clone();
        let bytes = b"tx-delta".to_vec();
        let first = daemon.submit_transaction(bytes.clone()).await.unwrap();
        let second_via_clone = clone.submit_transaction(bytes.clone()).await.unwrap();
        let expected = TxHash::from_bytes(shekyl_crypto_hash::keccak256(&bytes));
        assert!(matches!(first, TxSubmitOutcome::Submitted { hash } if hash == expected));
        assert!(
            matches!(second_via_clone, TxSubmitOutcome::AlreadyInPool { hash, .. } if hash == expected)
        );
    }

    // ---- §6.2 derive_seed contract ----

    /// Master seed used in derive_seed contract tests. Recorded as a
    /// literal so a future failure can reproduce the exact derivation.
    const TEST_MASTER_SEED: [u8; 32] = [
        0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
        0x17, 0x18,
    ];

    #[test]
    fn derive_seed_is_deterministic() {
        let seed_a = derive_seed(&TEST_MASTER_SEED, ROLE_DAEMON);
        let seed_b = derive_seed(&TEST_MASTER_SEED, ROLE_DAEMON);
        assert_eq!(
            seed_a, seed_b,
            "same (master, role) must derive the same seed across calls"
        );
    }

    #[test]
    fn derive_seed_distinct_roles_yield_distinct_seeds() {
        // The whole point of §6.2's role-tag separation: per-component
        // seeds are independent so a failure in one component's RNG
        // path can't masquerade as another's.
        let daemon_seed = derive_seed(&TEST_MASTER_SEED, ROLE_DAEMON);
        let probe_seed = derive_seed(&TEST_MASTER_SEED, b"role/probe-not-yet-bound");
        assert_ne!(
            daemon_seed, probe_seed,
            "distinct role tags must derive distinct seeds"
        );
    }

    #[test]
    fn derive_seed_distinct_masters_yield_distinct_seeds() {
        let alt_master = [0x42u8; 32];
        let from_test = derive_seed(&TEST_MASTER_SEED, ROLE_DAEMON);
        let from_alt = derive_seed(&alt_master, ROLE_DAEMON);
        assert_ne!(
            from_test, from_alt,
            "distinct master seeds must derive distinct per-role seeds"
        );
    }

    #[test]
    fn derive_seed_pinned_fixture_for_role_daemon() {
        // Defense against upstream `hkdf` / `sha2` library drift or
        // an accidental change to `ROLE_DAEMON`'s byte string. If
        // this fixture changes, hybrid-test reproducibility for
        // recorded master seeds breaks silently — the literal here
        // catches that at the helper boundary, before any hybrid
        // test sees the new derived seed.
        //
        // Computed on first run with the stable inputs above; a
        // future deliberate change to either the role tag or the
        // derivation primitive must update this fixture in the same
        // commit so the substitution is visible in review.
        let seed = derive_seed(&TEST_MASTER_SEED, ROLE_DAEMON);
        let expected: [u8; 32] = [
            0xc9, 0xf2, 0xb0, 0xa6, 0xa4, 0x1c, 0xf4, 0x8c, 0x43, 0x13, 0xdd, 0x74, 0x68, 0x3a,
            0xe0, 0x4c, 0xc2, 0x19, 0xcc, 0x67, 0xd3, 0x29, 0x41, 0x2b, 0x61, 0x90, 0x3b, 0x19,
            0x14, 0xda, 0x6b, 0x36,
        ];
        assert_eq!(
            seed, expected,
            "derive_seed(TEST_MASTER_SEED, ROLE_DAEMON) drifted from pinned fixture"
        );
    }
}

/// Makes every save of the wallet whose state file is `state` fail, for any
/// user, root included, until dropped.
///
/// A non-empty directory stands where the state file was, so the save's
/// last step — `rename(2)` of the staged file onto the state path — is
/// refused (`EISDIR`). A mode on the wallet directory would stop an
/// ordinary user and not root, and CI runs these tests as root; the rename
/// fails for both. [`Self::block`] proves the refusal before returning
/// (rule 47: a probe file renamed onto the state path must fail), so a test
/// built on it cannot pass on a save that never failed. Dropping it puts
/// the state file back, also on a panic.
pub(crate) struct BlockedStateSave {
    state: std::path::PathBuf,
    aside: std::path::PathBuf,
}

impl BlockedStateSave {
    // CLIPPY: disallowed_methods — test support.
    #[allow(
        clippy::disallowed_methods,
        reason = "test support: moves the state file aside and proves a rename onto the blocked path fails"
    )]
    pub(crate) fn block(state: &std::path::Path) -> Self {
        let aside = state.with_extension("blocked-aside");
        std::fs::rename(state, &aside).expect("move the state file aside");
        std::fs::create_dir(state).expect("a directory where the state file was");
        std::fs::write(state.join("occupied"), b"").expect("make the directory non-empty");
        let probe = state.with_extension("blocked-probe");
        std::fs::write(&probe, b"").expect("write the probe");
        let renamed = std::fs::rename(&probe, state);
        std::fs::remove_file(&probe).expect("remove the probe");
        assert!(
            renamed.is_err(),
            "a rename onto the blocked state path must fail, or the save would not"
        );
        Self {
            state: state.to_path_buf(),
            aside,
        }
    }
}

impl Drop for BlockedStateSave {
    // CLIPPY: disallowed_methods — test support.
    #[allow(
        clippy::disallowed_methods,
        reason = "test support: puts the state file moved aside back"
    )]
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.state).expect("remove the blocking directory");
        std::fs::rename(&self.aside, &self.state).expect("put the state file back");
    }
}
