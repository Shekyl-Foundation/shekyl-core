// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! End-to-end tests for [`Engine::start_refresh`] that drive the
//! real producer task against a real [`Engine<SoloSigner>`].
//!
//! Two flavours of fixture cover the surface:
//!
//! - **Unreachable-daemon scenarios** wire a [`DaemonClient`]
//!   pointed at an unreachable URL; the producer's `get_height`
//!   fails fast with [`IoError::Daemon`] and the failure
//!   surfaces through `join().await`. These tests pin handle-
//!   layer behaviour (`AlreadyRunning` on concurrent claim,
//!   slot-release after the producer task winds down,
//!   completion delivery on RPC failure) without modelling
//!   any chain state.
//! - **Hybrid scenarios** wire a [`TestDaemon`] in place of the
//!   real `DaemonClient` via
//!   [`Engine::replace_daemon`](crate::engine::Engine::replace_daemon),
//!   per `docs/V3_ENGINE_TRAIT_BOUNDARIES.md` §6.3 hybrid-
//!   construction discipline. These tests exercise
//!   `start_refresh` end-to-end against synthetic chain state;
//!   the trait abstractions from Stage 1 PR 1 (the
//!   `DaemonEngine` surface, the `TestDaemon: Rpc + DaemonEngine`
//!   impl, the `derive_seed` master-seed helper) are what makes
//!   this coverage possible — Stage 0 had no path for a synthetic
//!   chain to drive `start_refresh` because `DaemonClient`
//!   wrapped a concrete `HttpRpc`.
//!
//! Hybrid fixtures use the §6.2 master-seed-derivation contract:
//! each test owns a single literal `master_seed` recorded in the
//! test name; the daemon's seed is derived via
//! `derive_seed(&master, ROLE_DAEMON)`. Reproducibility hinges on
//! the master seed alone — changing the master re-derives the
//! daemon seed consistently. (The wallet-side `Engine::create`
//! master-seed input is independent of the daemon seed by
//! design; mixing them would model a non-existent leak channel.)
//!
//! Wired as a `#[path]` child of `engine/refresh/mod.rs`, so `use super::*`
//! and `super::` paths resolve into the refresh module and private items
//! stay testable; the sibling file exists so the decomposition ratchet
//! counts the workflow file, not its test suite (the
//! `local_refresh_tests.rs` pattern).
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use shekyl_crypto_pq::account::{account_from_seed, Network, SEED_BYTES};
use tempfile::TempDir;
use tokio::sync::{watch, RwLock};
use tokio_util::sync::CancellationToken;

use super::{LedgerSnapshot, RefreshProgress};
use crate::engine::diagnostics::DiagnosticSink;
use crate::engine::fault_injecting_refresh::FaultInjecting as FaultInjectingRefresh;
use crate::engine::lifecycle::EngineCreateParams;
use crate::engine::local_refresh::LocalRefresh;
use crate::engine::test_support::{derive_seed, test_block_hash_at, TestDaemon, ROLE_DAEMON};
use crate::engine::traits::{DaemonEngine, RefreshEngine};
use crate::engine::view_material::ViewMaterial;
use crate::engine::{
    Credentials, CurveTreeIngestFault, DaemonClient, Engine, IoError, RefreshError, RefreshOptions,
    SoloSigner,
};
use crate::scan::ScanResult;
use shekyl_types::{BlockHash, CurveTreeRoot};

/// Build a `DaemonClient` for a node that is not running: the owner's leg
/// of an empty place, so a call fails as [`shekyl_rpc_client::DaemonFault::Unreachable`].
fn unreachable_daemon() -> DaemonClient {
    let rpc = shekyl_rpc_transport::fake_owner::FakeOwner::absent(shekyl_network::Network::Regtest)
        .transport();
    DaemonClient::new(rpc)
}

/// Build a fresh `Engine<SoloSigner>` wrapped in
/// `Arc<RwLock<…>>` so the shape matches
/// `Engine::start_refresh`'s receiver. Returns the `TempDir`
/// alongside so the caller keeps the wallet file alive for the
/// test's scope.
fn make_engine_arc() -> (Arc<RwLock<Engine<SoloSigner>>>, TempDir) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base_path = tmp.path().join("wallet");
    let creds = Credentials::password_only(b"start-refresh integration tests");
    let mut seed = [0u8; SEED_BYTES];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = u8::try_from(i & 0xff).unwrap_or(0).wrapping_mul(13);
    }
    let params = EngineCreateParams::for_test_full(&base_path, &creds, &seed);
    let daemon = unreachable_daemon();
    let wallet = Engine::<SoloSigner>::create(params, daemon)
        .expect("create FULL wallet for start_refresh integration tests");
    (Arc::new(RwLock::new(wallet)), tmp)
}

/// `start_refresh` against the unreachable dummy daemon
/// produces a runnable handle; the producer's `get_height`
/// call fails fast, and the failure surfaces through
/// `join().await` as `RefreshError::Io(IoError::Daemon)`.
/// The slot is released once the producer task exits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn start_refresh_propagates_daemon_io_error_via_join() {
    let (arc, _tmp) = make_engine_arc();

    let handle = Engine::start_refresh(arc.clone(), RefreshOptions::default())
        .await
        .expect("first start_refresh claims the slot");

    let result = handle.join().await;
    match result {
        Err(RefreshError::Io(IoError::Daemon { fault, detail })) => {
            assert_eq!(fault, shekyl_rpc_client::DaemonFault::Unreachable);
            assert!(
                !detail.is_empty(),
                "Daemon error carries a non-empty detail string"
            );
        }
        other => panic!("expected Io(Daemon), got {other:?}"),
    }

    // The completion oneshot resolves before the producer
    // task's `_slot_guard` drops (sender is fired inside the
    // task, slot guard drops as the function returns). Poll
    // briefly for slot release; bounded so a regression does
    // not hang the suite.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        tokio::task::yield_now().await;
        let g = arc.read().await;
        if !g.scanner.is_claimed() {
            break;
        }
        drop(g);
        if Instant::now() > deadline {
            panic!("slot still claimed 5s after join() resolved");
        }
    }
}

/// A second `start_refresh` while the first handle is alive
/// returns `RefreshError::AlreadyRunning`. Uses the
/// `current_thread` flavour so the first producer task does
/// not run until we explicitly await — guaranteeing the slot
/// is still claimed at the time of the second call without
/// relying on RPC timing.
#[tokio::test(flavor = "current_thread")]
async fn concurrent_start_refresh_returns_already_running() {
    let (arc, _tmp) = make_engine_arc();

    let h1 = Engine::start_refresh(arc.clone(), RefreshOptions::default())
        .await
        .expect("first claim succeeds");
    // Producer for h1 is queued but not yet polled (single-
    // threaded runtime, no intervening yield).
    let h2 = Engine::start_refresh(arc.clone(), RefreshOptions::default()).await;
    assert!(
        matches!(h2, Err(RefreshError::AlreadyRunning)),
        "second claim returns AlreadyRunning, got {h2:?}"
    );

    // Cleanup: drop h1 so the producer wakes on cancel and
    // releases the slot before the test ends.
    drop(h1);
    // Yield until the producer task has actually run and exited;
    // bounded so a regression doesn't hang the suite.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        tokio::task::yield_now().await;
        let g = arc.read().await;
        if !g.scanner.is_claimed() {
            break;
        }
        drop(g);
        if Instant::now() > deadline {
            panic!("producer task did not exit within 5s of handle drop");
        }
    }
}

/// Dropping the handle fires the cancel token; the producer
/// task winds down and releases the slot. After the slot is
/// observably free, a fresh `start_refresh` succeeds — i.e.
/// the slot really is reusable, not merely "not held by *this*
/// reference".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drop_releases_slot_for_subsequent_start_refresh() {
    let (arc, _tmp) = make_engine_arc();

    let h1 = Engine::start_refresh(arc.clone(), RefreshOptions::default())
        .await
        .expect("first claim succeeds");
    drop(h1);

    // Spin briefly until the slot is released. Bounded so a
    // regression does not hang the suite.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        tokio::task::yield_now().await;
        let g = arc.read().await;
        if !g.scanner.is_claimed() {
            break;
        }
        drop(g);
        if Instant::now() > deadline {
            panic!("slot still claimed 5s after handle drop");
        }
    }

    // Slot is free; a second `start_refresh` reclaims it.
    let h2 = Engine::start_refresh(arc.clone(), RefreshOptions::default())
        .await
        .expect("slot is reusable after producer wind-down");
    // Drain the second handle to keep the suite clean.
    _ = h2.join().await;
}

// ── Hybrid scenarios: real Engine<SoloSigner> + TestDaemon ──────────
//
// The construction discipline (§6.3):
//
// 1. Build a real `Engine<SoloSigner>` via `Engine::create` using
//    an unreachable `DaemonClient`. Pays for the file-handle,
//    keys, ledger, refresh-slot, and preferences setup once.
// 2. Swap the daemon component for a `TestDaemon` via
//    `Engine::replace_daemon`. The result is
//    `Engine<SoloSigner, TestDaemon>`; the dummy daemon is
//    dropped.
// 3. Wrap in `Arc<RwLock<…>>` and call `Engine::start_refresh`.

/// Deterministic wallet seed shared by every hybrid engine built
/// via [`make_hybrid_engine_arc`]. Pulled out as a constant (Stage 2)
/// so tests can re-derive the wallet's [`ViewMaterial`] without an
/// `Engine::keys()` accessor — that accessor was removed when the
/// key blob moved into the `KeyActor` (`STAGE_2_KEY_ENGINE_ACTOR.md`
/// §6). `seed[i] = (i & 0xff) * 17`, matching the prior inline loop.
const HYBRID_WALLET_SEED: [u8; SEED_BYTES] = {
    let mut seed = [0u8; SEED_BYTES];
    let mut i = 0usize;
    while i < SEED_BYTES {
        // `i & 0xff` is masked to 0..=255, so the `as u8` cast is
        // exact, never truncating. `u8::try_from` (the runtime form
        // this const replaced) is not const-stable, so the masked
        // cast is the const-compatible equivalent.
        #[allow(clippy::cast_possible_truncation)]
        let byte = (i & 0xff) as u8;
        seed[i] = byte.wrapping_mul(17);
        i += 1;
    }
    seed
};

/// Re-derive the hybrid wallet's [`ViewMaterial`] from
/// [`HYBRID_WALLET_SEED`] through the **same** derivation `Engine::create`
/// runs ([`account_from_seed`] on the network
/// [`EngineCreateParams::for_test_full`] pins, `Network::Stagenet`). This is
/// the Stage-2 replacement for `ViewMaterial::try_from_keys(engine.keys())`:
/// the orchestrator no longer exposes its keys (they live in the
/// `KeyActor`), so the test re-derives the byte-identical view
/// material from the known seed instead.
fn hybrid_engine_view_material() -> ViewMaterial {
    let (_master, blob) = account_from_seed(&HYBRID_WALLET_SEED, Network::Stagenet)
        .expect("account_from_seed for the hybrid wallet seed (stagenet)");
    ViewMaterial::try_from_keys(&blob)
        .expect("ViewMaterial::try_from_keys against re-derived hybrid blob")
}

/// Build an `Engine<SoloSigner, TestDaemon>` ready for hybrid
/// `start_refresh` tests. Returns the `TempDir` alongside so the
/// caller keeps the wallet file alive for the lifetime of the engine.
fn make_hybrid_engine_arc(
    mock: TestDaemon,
) -> (Arc<RwLock<Engine<SoloSigner, TestDaemon>>>, TempDir) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base_path = tmp.path().join("wallet");
    let creds = Credentials::password_only(b"start-refresh hybrid integration tests");
    let wallet_seed = HYBRID_WALLET_SEED;
    let params = EngineCreateParams::for_test_full(&base_path, &creds, &wallet_seed);

    let dummy_rpc =
        shekyl_rpc_transport::fake_owner::FakeOwner::absent(shekyl_network::Network::Regtest)
            .transport();
    let dummy_daemon = DaemonClient::new(dummy_rpc);

    let real = Engine::<SoloSigner>::create(params, dummy_daemon)
        .expect("create FULL wallet for hybrid start_refresh test");
    let hybrid = real.replace_daemon(mock);
    (Arc::new(RwLock::new(hybrid)), tmp)
}

/// Build a linear chain of `n` synthetic blocks at heights
/// `0..n`, with `chain[0]` as the genesis-style block
/// (parented from `[0u8; 32]`). Real-daemon convention:
/// `chain[h] = block at height h`. Mirrors the helper in
/// [`super::test_support`] but is duplicated here rather than
/// promoted to `pub(crate)` because the two modules' test
/// surfaces are otherwise independent.
fn linear_chain(n: u64) -> Vec<shekyl_scanner::ScannableBlock> {
    use crate::engine::test_support::make_synthetic_block;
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

/// `base` below `fork_h`, then blocks `fork_h..len` built on it with a
/// different nonce, so every hash from `fork_h` up differs from `base`'s.
fn forked_chain(
    base: &[shekyl_scanner::ScannableBlock],
    fork_h: u64,
    len: u64,
) -> Vec<shekyl_scanner::ScannableBlock> {
    use crate::engine::test_support::make_synthetic_block;
    let kept = usize::try_from(fork_h).expect("test fork height fits in usize");
    let mut chain = base[..kept].to_vec();
    for h in fork_h..len {
        let parent = chain.last().expect("a fork keeps genesis").block.hash();
        let mut block = make_synthetic_block(h, parent);
        block.block.header.nonce = 1;
        chain.push(block);
    }
    chain
}

/// Stamp `result` with the chain claim a producer reading `chain` makes:
/// the hash of the block below its range (none from genesis) and the hash
/// of every block in it.
fn claim_chain(result: &mut ScanResult, chain: &[shekyl_scanner::ScannableBlock]) {
    let hash_at = |h: u64| {
        chain[usize::try_from(h).expect("test height fits in usize")]
            .block
            .hash()
    };
    let (start, end) = (
        result.processed_height_range.start.to_raw(),
        result.processed_height_range.end.to_raw(),
    );
    result.parent_hash = start.checked_sub(1).map(hash_at);
    result.block_hashes = (start..end)
        .map(|h| (shekyl_types::BlockHeight::from_raw(h), hash_at(h)))
        .collect();
}

/// The parent a stale result names. The merge refuses the result on its
/// start height before it reads the parent, so any hash serves.
const STALE_PARENT: BlockHash = BlockHash::from_bytes([0x5a; 32]);

/// Test-only [`RefreshEngine`] wrapper that forces exactly one
/// merge-time [`RefreshError::ConcurrentMutation`] retry, then
/// delegates to the wrapped production producer.
///
/// On the first `produce_scan_result` call it returns a
/// deliberately stale [`ScanResult`] — an empty range anchored two
/// heights past the snapshot's `synced_height`, so
/// `start != synced + 1`. The real
/// [`Engine::apply_scan_result`](super::super::Engine::apply_scan_result)
/// merge rejects that with [`RefreshError::ConcurrentMutation`],
/// exactly as a genuine snapshot race would; the orchestrator
/// retries with a fresh snapshot. On the second (and later) call
/// the wrapper delegates to the inner producer, whose real scan
/// merges to the chain tip.
///
/// This drives the §5.2 retry contract through the **real merge
/// entry point**. It replaces the prior ledger-side
/// `FaultInjecting<LedgerHandle>` injection, which was removed with
/// the `LedgerEngine::apply_scan_result` trait method (FOLLOWUPS
/// P1): the async merge no longer crosses a `LedgerEngine` seam,
/// so the retry signal must originate where it does in production
/// — `Engine::apply_scan_result`'s start-height invariant.
///
/// **Not a Mock-X** (PR 3 §2.1.5): a one-method behavioural
/// perturbation over a real inner producer, `#[cfg(test)]`-only,
/// no parallel implementation and no clone / actor-mesh shape. The
/// stale-then-real toggle is the only deviation it introduces.
struct StaleThenRealRefresh<R: RefreshEngine> {
    inner: R,
    calls: AtomicUsize,
}

impl<R: RefreshEngine> StaleThenRealRefresh<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            calls: AtomicUsize::new(0),
        }
    }
}

impl<R> crate::engine::scan_floor::ScanStartFloorProvider for StaleThenRealRefresh<R>
where
    R: RefreshEngine + crate::engine::scan_floor::ScanStartFloorProvider,
{
    fn scan_start_floor(&self) -> shekyl_types::BlockHeight {
        self.inner.scan_start_floor()
    }
}

impl<R: RefreshEngine> RefreshEngine for StaleThenRealRefresh<R> {
    type Error = RefreshError;

    #[allow(clippy::manual_async_fn)]
    fn produce_scan_result<D: DaemonEngine>(
        &self,
        snapshot: LedgerSnapshot,
        daemon: &D,
        opts: RefreshOptions,
        cancel: CancellationToken,
        progress: watch::Sender<RefreshProgress>,
        diagnostics: &dyn DiagnosticSink,
    ) -> impl std::future::Future<Output = Result<ScanResult, Self::Error>> + Send {
        // First call: emit a stale empty result so the real merge
        // rejects it with `ConcurrentMutation` (the start-height
        // invariant fails: the start is one past the next scan height).
        // The Mutex-free `AtomicUsize` toggle is popped before the
        // future is constructed, so nothing is held across the
        // `.await`.
        let stale = (self.calls.fetch_add(1, Ordering::SeqCst) == 0).then(|| {
            ScanResult::empty_at(
                snapshot
                    .next_scan_height()
                    .expect("a test ledger's tip is below the last height")
                    .saturating_add(shekyl_types::BlockCount::ONE),
                Some(STALE_PARENT),
            )
        });
        async move {
            if let Some(stale) = stale {
                return Ok(stale);
            }
            self.inner
                .produce_scan_result(snapshot, daemon, opts, cancel, progress, diagnostics)
                .await
                .map_err(Into::into)
        }
    }
}

/// Linear-scan baseline for the hybrid surface. With a 6-block
/// `TestDaemon` chain (heights 0..=5; `chain[0]` is genesis,
/// `chain[1..=5]` are post-genesis) and a fresh wallet at
/// `synced_height = 0`, `start_refresh` runs producer → merge
/// to completion: the producer derives the range
/// `synced_height + 1 .. get_height = 1..6`, scans the 5
/// post-genesis heights, and the merge advances the wallet's
/// `synced_height` to 5. The producer task releases the
/// refresh slot once it winds down.
///
/// What this pins (Stage 1 PR 1):
///
/// - `Engine<SoloSigner, TestDaemon>` is a real, callable shape —
///   the `D: DaemonEngine` parameterization isn't a phantom type;
///   `TestDaemon` actually drives the producer.
/// - `TestDaemon`'s `DaemonEngine` impl (`get_height`,
///   `fetch_scannable_block`) is wired through every
///   layer that the real `start_refresh` traverses (handle →
///   producer task → scanner → merge), so scenario coverage can be
///   added by composing the production implementors and
///   `FaultInjecting*` wrappers without re-validating the wiring
///   itself.
/// - `replace_daemon` preserves engine state across the swap:
///   ledger, indexes, reservations, refresh slot, and capability
///   come through the move-rebuild unchanged. Successful
///   slot-release after a *successful* refresh (as opposed to
///   the unreachable-daemon failure path's release) is observed
///   only here — the unreachable-daemon tests never reach the
///   merge.
///
/// Master seed (`MASTER_SEED` below) is recorded as a literal
/// in the test body per §6.2; the daemon seed is
/// `derive_seed(&master, ROLE_DAEMON)`. §6.2's "embed the seed
/// in the test name" guidance applies only to tests that
/// exercise RNG-driven mock behaviour (fee jitter, synthetic-
/// fork randomization). This test doesn't — it wires
/// `TestDaemon`'s pure chain-serving surface, so the master
/// seed lives in the body alone and the test name stays
/// descriptive.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_linear_scan_6_blocks_advances_synced_height() {
    const MASTER_SEED: [u8; 32] = [
        0x5a, 0x1e, 0x71, 0x70, 0x71, 0x01, 0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0x00,
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11,
    ];

    let daemon_seed = derive_seed(&MASTER_SEED, ROLE_DAEMON);
    // 6 blocks at heights 0..=5: chain[0] = genesis; chain[1..=5]
    // are the 5 post-genesis blocks the producer scans.
    let mock = TestDaemon::with_seed_and_chain(daemon_seed, linear_chain(6));
    let (arc, _tmp) = make_hybrid_engine_arc(mock);

    // Sanity-check the pre-refresh invariant: the wallet starts
    // with nothing scanned; if it didn't, the post-refresh assertion
    // below would carry a confounded claim.
    {
        let g = arc.read().await;
        assert_eq!(
            g.synced_height().await.expect("the ledger owner runs"),
            None,
            "fresh hybrid engine starts with nothing scanned"
        );
    }

    let handle = Engine::start_refresh(arc.clone(), RefreshOptions::default())
        .await
        .expect("start_refresh claims the slot on the hybrid engine");

    let summary = handle
        .join()
        .await
        .expect("hybrid refresh against a 6-block TestDaemon chain joins successfully");
    assert_eq!(
        summary.processed_height_range,
        shekyl_types::BlockHeight::ZERO..shekyl_types::BlockHeight::from_raw(6)
    );
    assert_eq!(summary.blocks_processed, 6);

    // Merge has run by the time `join().await` returned; the
    // engine's persisted view of the chain matches the daemon.
    {
        let g = arc.read().await;
        assert_eq!(
            g.synced_height().await.expect("the ledger owner runs"),
            Some(shekyl_types::BlockHeight::from_raw(5)),
            "post-refresh synced_height matches the producer's range upper bound"
        );
    }

    // The producer task signals completion *before* its
    // `_slot_guard` is dropped (sender fires inside the task,
    // slot guard drops as the function returns). Poll briefly
    // for slot release; bounded so a regression does not hang
    // the suite.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        tokio::task::yield_now().await;
        let g = arc.read().await;
        if !g.scanner.is_claimed() {
            break;
        }
        drop(g);
        if Instant::now() > deadline {
            panic!("slot still claimed 5s after hybrid refresh joined");
        }
    }
}

/// CT-5a §3.2 (R1-Q2) forward-path KAT: a hybrid refresh feeds the
/// curve tree the full genesis-anchored range ahead of the ledger
/// merge (ack-before-commit, O2). Where
/// [`hybrid_linear_scan_6_blocks_advances_synced_height`] asserts the
/// *ledger* tip, this asserts the *tree* cursor: a fresh wallet whose
/// producer range is `1..6` must leave the tree's
/// [`CurveTreeHandle::ingested_tip_height`] at `Some(BlockHeight::from_raw(5))`
/// — height `0` came from the genesis/birthday backfill (daemon-
/// fetched + decoded by the ingest pre-pass, since the producer's
/// floored range never includes it), heights `1..6` from the
/// producer's `block_leaves`. The two-source feed is the §3.2.1 R3-Q1
/// shape; this proves it runs through the live `run_refresh_task`
/// wiring, not just the unit helper.
///
/// The reorg resume-from-cursor KAT (D4) and the non-coinbase
/// sub-birthday-sibling completeness KAT (Tier-B-gated, CT-5c) are
/// the named follow-ons; this fixture is coinbase-only/empty-leaf, so
/// it proves the cursor advances over the full range but not the
/// membership-path correctness of non-coinbase siblings.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_refresh_feeds_curve_tree_from_genesis() {
    const MASTER_SEED: [u8; 32] = [
        0xc7, 0x5e, 0xed, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a,
        0x1b, 0x1c,
    ];

    let daemon_seed = derive_seed(&MASTER_SEED, ROLE_DAEMON);
    // 6 blocks at heights 0..=5: chain[0] = genesis; the producer
    // scans 1..=5 from synced_height 0, and the ingest pre-pass
    // backfills height 0 from the daemon.
    let mock = TestDaemon::with_seed_and_chain(daemon_seed, linear_chain(6));
    let (arc, _tmp) = make_hybrid_engine_arc(mock);

    // Pre-refresh: a fresh tree has no ingested tip.
    {
        let g = arc.read().await;
        let tip = g
            .curve_tree
            .ingested_tip_height()
            .await
            .expect("cursor read on the live actor");
        assert_eq!(tip, None, "a fresh wallet's curve tree has no ingested tip");
    }

    let handle = Engine::start_refresh(arc.clone(), RefreshOptions::default())
        .await
        .expect("start_refresh claims the slot on the hybrid engine");
    let summary = handle
        .join()
        .await
        .expect("hybrid refresh against a 6-block TestDaemon chain joins successfully");
    assert_eq!(
        summary.processed_height_range,
        shekyl_types::BlockHeight::ZERO..shekyl_types::BlockHeight::from_raw(6)
    );

    // Post-refresh: the tree cursor covers genesis-through-tip. The
    // merge advanced the ledger only after this ingest acked
    // (ack-before-commit), so the tree tip is never behind the ledger.
    {
        let g = arc.read().await;
        assert_eq!(
            g.synced_height().await.expect("the ledger owner runs"),
            Some(shekyl_types::BlockHeight::from_raw(5)),
            "post-refresh ledger tip matches the producer range upper bound"
        );
        let tip = g
            .curve_tree
            .ingested_tip_height()
            .await
            .expect("cursor read on the live actor");
        assert_eq!(
            tip,
            Some(shekyl_curve_tree::BlockHeight::from_raw(5)),
            "tree cursor covers genesis (backfilled) through the producer range tip"
        );
    }

    // Bounded poll for slot release so a regression cannot hang the
    // suite (mirrors the sibling hybrid tests).
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        tokio::task::yield_now().await;
        let g = arc.read().await;
        if !g.scanner.is_claimed() {
            break;
        }
        drop(g);
        if Instant::now() > deadline {
            panic!("slot still claimed 5s after hybrid refresh joined");
        }
    }
}

/// CT-5 §3.2.1 D3 pure-logic KAT for the `rebuilding_membership`
/// predicate that drives the [`RefreshProgress`] display flag. The
/// flag is "ledger ahead of a lagging tree," which is exactly the
/// adopting / tree-wiped wallet; the forward-from-genesis common case
/// (`ledger_synced == 0`, fresh tree) must never read as rebuilding.
#[test]
fn membership_rebuilding_predicate() {
    use super::membership_rebuilding;
    use shekyl_curve_tree::BlockHeight;

    // Fresh wallet from genesis: tree fresh, nothing scanned —
    // nothing to rebuild.
    assert!(
        !membership_rebuilding(None, None),
        "a fresh-from-genesis wallet is not rebuilding"
    );
    // Genesis scanned and ingested together: tree and ledger at 0.
    assert!(
        !membership_rebuilding(
            Some(BlockHeight::ZERO),
            Some(shekyl_types::BlockHeight::ZERO)
        ),
        "a wallet whose tree ingested genesis with its ledger is not rebuilding"
    );
    // A ledger that scanned genesis with a tree that ingested nothing
    // holds a block the tree has not: the rebuild window.
    assert!(
        membership_rebuilding(None, Some(shekyl_types::BlockHeight::ZERO)),
        "a scanned genesis with a fresh tree is rebuilding"
    );
    // Adopting wallet: ledger loaded at 5, tree freshly wiped — the
    // backfill is the rebuild window.
    assert!(
        membership_rebuilding(None, Some(shekyl_types::BlockHeight::from_raw(5))),
        "an adopting wallet with a fresh tree and a non-zero ledger is rebuilding"
    );
    // Partially-rebuilt tree still behind the ledger.
    assert!(
        membership_rebuilding(
            Some(BlockHeight::from_raw(3)),
            Some(shekyl_types::BlockHeight::from_raw(5)),
        ),
        "a tree cursor below the ledger tip is rebuilding"
    );
    // Caught up: tree cursor equals the ledger tip.
    assert!(
        !membership_rebuilding(
            Some(BlockHeight::from_raw(5)),
            Some(shekyl_types::BlockHeight::from_raw(5)),
        ),
        "a tree caught up to the ledger is not rebuilding"
    );
    // Tree ahead of the ledger (does not occur under ack-before-
    // commit, but the predicate must not flag it).
    assert!(
        !membership_rebuilding(
            Some(BlockHeight::from_raw(7)),
            Some(shekyl_types::BlockHeight::from_raw(5)),
        ),
        "a tree ahead of the ledger is not rebuilding"
    );
}

/// CT-5 §3.2.1 D3 wiring KAT: a forward-from-genesis hybrid refresh
/// surfaces the pending-incoming display fields on the progress
/// channel, and the common case is *not* flagged as rebuilding. The
/// fixture is coinbase-only/empty-leaf (no wallet-addressed outputs),
/// so the detected count is `0`; the load-bearing assertion is that
/// the terminal frame carries `rebuilding_membership == false`
/// (tree and ledger advanced in lockstep, no backfill gap). The
/// `rebuilding == true` path and a non-zero pending-incoming amount
/// require a divergent adopting state and a wallet-addressed
/// (non-coinbase) fixture respectively — both Tier-B-gated to CT-5c,
/// same as the sibling completeness KATs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_refresh_from_genesis_surfaces_not_rebuilding() {
    const MASTER_SEED: [u8; 32] = [
        0x4b, 0x2d, 0x9a, 0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb,
        0xdc, 0xed, 0xfe, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4,
        0xc3, 0xd2,
    ];

    let daemon_seed = derive_seed(&MASTER_SEED, ROLE_DAEMON);
    let mock = TestDaemon::with_seed_and_chain(daemon_seed, linear_chain(6));
    let (arc, _tmp) = make_hybrid_engine_arc(mock);

    let handle = Engine::start_refresh(arc.clone(), RefreshOptions::default())
        .await
        .expect("start_refresh claims the slot on the hybrid engine");
    // Hold a progress receiver across the join so the watch channel
    // retains its terminal frame for inspection afterwards.
    let progress = handle.progress();
    handle
        .join()
        .await
        .expect("hybrid refresh against a 6-block TestDaemon chain joins successfully");

    let terminal = *progress.borrow();
    assert!(
        !terminal.rebuilding_membership,
        "a forward-from-genesis refresh advances tree and ledger in lockstep, \
         so the terminal frame is not flagged as rebuilding"
    );
    assert_eq!(
        terminal.pending_incoming_count, 0,
        "a coinbase-only fixture has no wallet-addressed outputs to detect"
    );
    assert_eq!(
        terminal.pending_incoming_atomic_units, 0,
        "no detected outputs means a zero pending-incoming amount"
    );

    // Bounded poll for slot release so a regression cannot hang the
    // suite (mirrors the sibling hybrid tests).
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        tokio::task::yield_now().await;
        let g = arc.read().await;
        if !g.scanner.is_claimed() {
            break;
        }
        drop(g);
        if Instant::now() > deadline {
            panic!("slot still claimed 5s after hybrid refresh joined");
        }
    }
}

/// CT-5a §3.2 (R3-Q6 / D4) reorg KAT for the ingest pre-pass's
/// rollback path: a reorg result must roll the tree back to keep
/// `fork_height - 1` (the last common height) and then resume from the
/// tree's own cursor onto the new fork — never from a driver-local
/// frontier (counter drift is unrepresentable because the driver holds
/// no frontier).
///
/// The witness is a deliberately **shorter** fork. A forward feed
/// takes the tree to tip `5`. A reorg at `fork_height = 3` carries a
/// new range `3..5` (heights `3, 4` only). The pre-pass must drop the
/// orphaned suffix (old heights `3, 4, 5`), re-ingest `3, 4`, and land
/// at tip `4`. Tip `4 != 5` is unambiguous: without the rollback the
/// tree would still report `5`; reaching `4` proves the suffix was
/// dropped and the cursor (not a stale counter) drove the resume.
///
/// Drives [`Engine::ingest_scan_result_into_curve_tree`] directly with
/// hand-built [`ScanResult`]s — the pre-pass reads `reorg_rewind` /
/// `processed_height_range` / `block_leaves`, the chain claim
/// ([`claim_chain`]: `parent_hash` / `block_hashes`) and the daemon for the
/// genesis backfill. Leaves are empty (synthetic blocks are
/// empty-leaf); the non-coinbase sub-birthday-sibling completeness KAT
/// remains Tier-B-gated to CT-5c.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ingest_pre_pass_reorg_rolls_back_and_resumes_from_cursor() {
    const MASTER_SEED: [u8; 32] = [
        0x3e, 0x07, 0x6b, 0xac, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa,
        0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xf0, 0xe1,
        0xd2, 0xc3,
    ];
    let daemon_seed = derive_seed(&MASTER_SEED, ROLE_DAEMON);
    // chain[0] = genesis, backfilled by the pre-pass; chain[1..=5] are
    // the producer-range heights of the forward feed.
    let chain = linear_chain(6);
    let mock = TestDaemon::with_seed_and_chain(daemon_seed, chain.clone());
    let (arc, _tmp) = make_hybrid_engine_arc(mock);

    // Forward feed: range 1..6, empty leaves; genesis backfilled from
    // the daemon. Tree tip -> 5.
    let mut forward = ScanResult::empty_at(shekyl_types::BlockHeight::from_raw(1), None);
    forward.processed_height_range =
        shekyl_types::BlockHeight::from_raw(1)..shekyl_types::BlockHeight::from_raw(6);
    forward.block_leaves = (1..6)
        .map(|h| (shekyl_types::BlockHeight::from_raw(h), Vec::new()))
        .collect();
    // CT-5b §3.3: empty-leaf blocks reconstruct to the empty-tree sentinel
    // at every height, so the producer's header roots are the sentinel.
    forward.block_curve_tree_roots = (1..6)
        .map(|h| {
            (
                shekyl_types::BlockHeight::from_raw(h),
                CurveTreeRoot::from_bytes(shekyl_fcmp::tree::selene_hash_init()),
            )
        })
        .collect();
    claim_chain(&mut forward, &chain);
    {
        let g = arc.read().await;
        g.ingest_scan_result_into_curve_tree(&mut forward)
            .await
            .expect("forward feed ingests genesis-through-tip");
        assert_eq!(
            g.curve_tree
                .ingested_tip_height()
                .await
                .expect("cursor read"),
            Some(shekyl_curve_tree::BlockHeight::from_raw(5)),
            "forward feed leaves the tree at tip 5",
        );
    }

    // Reorg at fork_height = 3 onto a shorter fork (range 3..5).
    let mut reorg = ScanResult::empty_at(shekyl_types::BlockHeight::from_raw(3), None);
    reorg.processed_height_range =
        shekyl_types::BlockHeight::from_raw(3)..shekyl_types::BlockHeight::from_raw(5);
    reorg.reorg_rewind = Some(crate::scan::ReorgRewind {
        fork_height: shekyl_types::BlockHeight::from_raw(3),
    });
    reorg.block_leaves = (3..5)
        .map(|h| (shekyl_types::BlockHeight::from_raw(h), Vec::new()))
        .collect();
    reorg.block_curve_tree_roots = (3..5)
        .map(|h| {
            (
                shekyl_types::BlockHeight::from_raw(h),
                CurveTreeRoot::from_bytes(shekyl_fcmp::tree::selene_hash_init()),
            )
        })
        .collect();
    claim_chain(&mut reorg, &forked_chain(&chain, 3, 5));
    {
        let g = arc.read().await;
        g.ingest_scan_result_into_curve_tree(&mut reorg)
            .await
            .expect("reorg feed rolls back and resumes");
        assert_eq!(
            g.curve_tree
                .ingested_tip_height()
                .await
                .expect("cursor read"),
            Some(shekyl_curve_tree::BlockHeight::from_raw(4)),
            "tree rolled back to keep fork_height-1 (=2) then resumed on \
             the shorter fork to tip 4, dropping the orphaned height 5",
        );
    }
}

/// CT-5a §3.3 (O3) recovery happy-path KAT through the engine ingest entry
/// point. A poisoned curve-tree client is healed by
/// [`Engine::ingest_scan_result_with_recovery`]: the first attempt sees the
/// poison (classified `recoverable_by_rebuild`), the actor rebuilds the
/// client in place over the store it owns (cursor resumes from the persisted
/// store tip, no genesis replay), and the retry ingests the new range. The
/// witness that the rebuild-and-retry actually progressed is the post-heal
/// tip advancing past the pre-poison tip.
///
/// The bounded-retry-then-surface escalation for a deterministically-corrupt
/// store (O3-sub) is CT-5d, not exercised here (this fixture's store is
/// clean, so one rebuild heals it). Leaves are empty (the merge-path empty-
/// leaf shape); behavioral leaf/root correctness is the CT-2-oracle KAT
/// (commit 6) / Tier-B completeness (CT-5c).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ingest_pre_pass_rebuilds_a_poisoned_client_in_place() {
    const MASTER_SEED: [u8; 32] = [
        0x9d, 0x42, 0x1f, 0x88, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0,
        0xc0, 0xd0, 0xe0, 0xf0, 0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f, 0x6a, 0x7b, 0x8c, 0x9d, 0xae,
        0xbf, 0xc0,
    ];
    let daemon_seed = derive_seed(&MASTER_SEED, ROLE_DAEMON);
    // chain[0] = genesis (backfilled by the pre-pass); chain[1..=5] are the
    // first forward feed's producer-range heights. The daemon serves those
    // six; chain[6..=7] are the second feed's, supplied as leaves.
    let chain = linear_chain(8);
    let mock = TestDaemon::with_seed_and_chain(daemon_seed, chain[..6].to_vec());
    let (arc, _tmp) = make_hybrid_engine_arc(mock);

    // First forward feed: range 1..6, empty leaves; genesis backfilled.
    // Tree tip -> 5.
    let mut forward = ScanResult::empty_at(shekyl_types::BlockHeight::from_raw(1), None);
    forward.processed_height_range =
        shekyl_types::BlockHeight::from_raw(1)..shekyl_types::BlockHeight::from_raw(6);
    forward.block_leaves = (1..6)
        .map(|h| (shekyl_types::BlockHeight::from_raw(h), Vec::new()))
        .collect();
    // CT-5b §3.3: empty-leaf blocks reconstruct to the empty-tree sentinel
    // at every height, so the producer's header roots are the sentinel.
    forward.block_curve_tree_roots = (1..6)
        .map(|h| {
            (
                shekyl_types::BlockHeight::from_raw(h),
                CurveTreeRoot::from_bytes(shekyl_fcmp::tree::selene_hash_init()),
            )
        })
        .collect();
    claim_chain(&mut forward, &chain);
    {
        let g = arc.read().await;
        g.ingest_scan_result_with_recovery(&mut forward)
            .await
            .expect("forward feed ingests genesis-through-tip");
        assert_eq!(
            g.curve_tree
                .ingested_tip_height()
                .await
                .expect("cursor read"),
            Some(shekyl_curve_tree::BlockHeight::from_raw(5)),
            "forward feed leaves the tree at tip 5",
        );
    }

    // Poison the client, as a post-commit rollback failure would: the bare
    // ingest path classifies it as recoverable by an in-place rebuild.
    {
        let g = arc.read().await;
        g.curve_tree.poison_for_test().await;
        let err = g
            .ingest_scan_result_into_curve_tree(&mut forward)
            .await
            .expect_err("a poisoned client fails the bare (no-recovery) ingest");
        assert!(
            matches!(
                err,
                RefreshError::CurveTreeIngest { fault } if fault.recoverable_by_rebuild()
            ),
            "a poisoned client is classified recoverable by rebuild, got {err:?}",
        );
    }

    // Second forward feed: range 6..8 (heights 6, 7), supplied as leaves so
    // no daemon backfill is needed. Through the recovering wrapper, the first
    // attempt hits the poisoned client, the actor rebuilds it in place
    // (cursor resumes from the persisted tip 5), and the retry ingests 6, 7
    // to tip 7.
    let mut forward2 = ScanResult::empty_at(shekyl_types::BlockHeight::from_raw(6), None);
    forward2.processed_height_range =
        shekyl_types::BlockHeight::from_raw(6)..shekyl_types::BlockHeight::from_raw(8);
    forward2.block_leaves = (6..8)
        .map(|h| (shekyl_types::BlockHeight::from_raw(h), Vec::new()))
        .collect();
    forward2.block_curve_tree_roots = (6..8)
        .map(|h| {
            (
                shekyl_types::BlockHeight::from_raw(h),
                CurveTreeRoot::from_bytes(shekyl_fcmp::tree::selene_hash_init()),
            )
        })
        .collect();
    claim_chain(&mut forward2, &chain);
    {
        let g = arc.read().await;
        g.ingest_scan_result_with_recovery(&mut forward2)
            .await
            .expect("rebuild-and-retry heals the poison and ingests the new range");
        assert_eq!(
            g.curve_tree
                .ingested_tip_height()
                .await
                .expect("cursor read"),
            Some(shekyl_curve_tree::BlockHeight::from_raw(7)),
            "post-rebuild the tree resumed from persisted tip 5 and ingested \
             6, 7 to tip 7 — the heal progressed, it did not merely reopen",
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ingest_rejects_inverted_processed_height_range() {
    // O5/O2: an inverted `processed_height_range` (end < start) is a
    // malformed `ScanResult`. The ingest pre-pass must reject it loudly
    // *before* touching the curve tree — the ledger merge's own
    // `end >= start` guard runs only after ingest, so without this the
    // tree would advance (via daemon backfill of `next < range_start`)
    // on a result the merge later rejects, leaving tree ahead of ledger.
    let daemon_seed = derive_seed(&[0x5b; 32], ROLE_DAEMON);
    let mock = TestDaemon::with_seed_and_chain(daemon_seed, linear_chain(6));
    let (arc, _tmp) = make_hybrid_engine_arc(mock);

    let mut bad = ScanResult::empty_at(shekyl_types::BlockHeight::from_raw(5), None);
    // Built from bindings, not a `5..3` literal, to dodge
    // `clippy::reversed_empty_ranges` — the inversion is the point.
    let (start, end) = (5u64, 3u64);
    bad.processed_height_range =
        shekyl_types::BlockHeight::from_raw(start)..shekyl_types::BlockHeight::from_raw(end);

    let g = arc.read().await;
    let err = g
        .ingest_scan_result_into_curve_tree(&mut bad)
        .await
        .expect_err("an inverted processed_height_range must be rejected");
    assert!(
        matches!(
            err,
            RefreshError::MalformedScanResult { reason }
                if reason.contains("end precedes start")
        ),
        "expected an end-precedes-start MalformedScanResult, got {err:?}",
    );
    // O2: the tree must not have advanced on the rejected malformed range.
    assert_eq!(
        g.curve_tree
            .ingested_tip_height()
            .await
            .expect("cursor read"),
        None,
        "the curve tree must not advance on a rejected malformed range",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ingest_rejects_header_root_mismatch() {
    // §3.3 / O5 (the lying-daemon defense, CT-5b's load-bearing KAT). A
    // daemon serving leaves that do not reconstruct to the consensus
    // header-committed root it claims is the inconsistent liar. The
    // ingest-time verify must reject it *terminally* — a rebuild re-derives
    // the same root, so it is not recoverable — and the refresh pre-pass
    // returning `Err` means the ledger merge never runs (O2: the ledger
    // never advances past tree state the wallet cannot reproduce).
    let daemon_seed = derive_seed(&[0x3c; 32], ROLE_DAEMON);
    let chain = linear_chain(6);
    let mock = TestDaemon::with_seed_and_chain(daemon_seed, chain.clone());
    let (arc, _tmp) = make_hybrid_engine_arc(mock);

    // Genesis (height 0) backfills from the TestDaemon (honest sentinel
    // root, passes); height 1 carries empty leaves — which reconstruct to
    // the sentinel — but the producer claims a *different* header root.
    let mut bad = ScanResult::empty_at(shekyl_types::BlockHeight::from_raw(1), None);
    bad.processed_height_range =
        shekyl_types::BlockHeight::from_raw(1)..shekyl_types::BlockHeight::from_raw(2);
    bad.block_leaves = vec![(shekyl_types::BlockHeight::from_raw(1), Vec::new())];
    bad.block_curve_tree_roots = vec![(
        shekyl_types::BlockHeight::from_raw(1),
        CurveTreeRoot::from_bytes([0xAB; 32]),
    )];
    claim_chain(&mut bad, &chain);

    let g = arc.read().await;
    let err = g
        .ingest_scan_result_into_curve_tree(&mut bad)
        .await
        .expect_err("a header-root mismatch must fail ingest");
    assert!(
        matches!(
            err,
            RefreshError::CurveTreeIngest {
                fault: CurveTreeIngestFault::RootMismatch,
            }
        ),
        "expected a terminal root-mismatch CurveTreeIngest, got {err:?}",
    );
}

/// Exercise the §5.2 retry contract end-to-end. Composition: a
/// 6-block [`TestDaemon`] chain (heights 0..=5) drives the producer
/// from `synced_height = 0`. The producer slot is a
/// [`StaleThenRealRefresh`] wrapping the production
/// [`LocalRefresh`]: its first `produce_scan_result` returns a
/// stale empty result, so the real merge
/// ([`Engine::apply_scan_result`](super::super::Engine::apply_scan_result))
/// rejects attempt 1 with [`RefreshError::ConcurrentMutation`]; the
/// orchestrator retries with a fresh snapshot and the second
/// attempt runs the canonical merge body against the inner
/// production [`LedgerHandle`], advancing `synced_height` to 5.
///
/// What this pins (Stage 1 PR 2 + the FOLLOWUPS P1 async post-pass
/// fix):
///
/// - The §5.2 retry contract is exercised through the *real*
///   refresh path (`Engine::start_refresh` → `run_refresh_task`
///   producer/merge loop), not a unit test of `apply_scan_result`
///   in isolation. Crucially, the retry signal now originates from
///   the **real merge entry point** (`Engine::apply_scan_result`'s
///   start-height invariant) rather than a ledger-trait seam: the
///   async merge no longer crosses a `LedgerEngine` method, so the
///   prior `FaultInjecting<LedgerHandle>` injection is replaced by a
///   producer that emits a genuinely-stale result.
/// - On the success path (attempt 2) the merge runs the *real*
///   production body
///   ([`apply_scan_result_to_state`](super::merge::apply_scan_result_to_state))
///   **and** the M3b engine post-pass under one write guard, not a
///   parallel-implementation stand-in.
/// - Bounded retry: one stale result produces exactly one retry
///   (`merge_attempts == 2`).
/// - `replace_refresh` preserves engine state across the swap,
///   composing cleanly with `replace_daemon`: keys, ledger,
///   reservations, refresh slot, and capability all flow through
///   the move-rebuild unchanged, and the produced engine is
///   `Send + Sync` (required for `Arc<RwLock<…>>` +
///   `tokio::spawn`).
///
/// Master seed is recorded as a literal in the test body per
/// §6.2; the daemon seed is `derive_seed(&master, ROLE_DAEMON)`
/// for `TestDaemon`. The `derive_seed_pinned_fixture_*` tests in
/// `test_support` lock down that derivation against upstream
/// library drift. The producer wrapper does not consume a seed —
/// the inner [`LocalRefresh`] / [`LedgerHandle`] are deterministic
/// by construction, and the stale-then-real toggle is the only
/// behavioural deviation the test introduces.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_apply_scan_result_retries_on_concurrent_mutation() {
    const MASTER_SEED: [u8; 32] = [
        0xa5, 0xa5, 0x5a, 0x5a, 0xfe, 0xed, 0xfa, 0xce, 0xc0, 0x01, 0xd0, 0x0d, 0xba, 0xad, 0xf0,
        0x0d, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0,
        0xf0, 0x00,
    ];

    let daemon_seed = derive_seed(&MASTER_SEED, ROLE_DAEMON);

    // 6-block linear chain; producer scans heights 1..=5 starting
    // from a fresh `LedgerHandle` at `synced_height = 0`.
    let mock_daemon = TestDaemon::with_seed_and_chain(daemon_seed, linear_chain(6));
    let (arc, _tmp) = make_hybrid_engine_arc(mock_daemon);

    // Swap the producer slot for the stale-then-real wrapper. The
    // consume-and-rebuild `replace_refresh` needs an owned engine,
    // so unwrap the single-strong-reference arc, re-derive
    // `ViewMaterial` from the known hybrid seed (the engine no longer
    // exposes its keys — they live in the `KeyActor`, §6), wrap it,
    // and re-wrap the arc.
    let arc = {
        let engine = std::sync::Arc::into_inner(arc)
            .expect("arc has one strong reference at this point")
            .into_inner();
        let vm = hybrid_engine_view_material();
        let refresh = StaleThenRealRefresh::new(LocalRefresh::new(
            vm,
            shekyl_types::BlockHeight::from_raw(0),
        ));
        let hybrid = engine.replace_refresh(refresh);
        Arc::new(RwLock::new(hybrid))
    };

    // Sanity-check the pre-refresh invariant on the ledger surface.
    {
        let g = arc.read().await;
        assert_eq!(
            g.ledger
                .synced_height()
                .await
                .expect("the ledger owner runs"),
            None,
            "fresh hybrid engine starts with nothing scanned in LedgerHandle"
        );
    }

    let handle = Engine::start_refresh(arc.clone(), RefreshOptions::default())
        .await
        .expect("start_refresh claims the slot on the hybrid engine");

    let summary = handle
        .join()
        .await
        .expect("hybrid retry refresh against a 6-block TestDaemon chain joins after one retry");
    assert_eq!(
        summary.merge_attempts, 2,
        "attempt 1's stale result is rejected with ConcurrentMutation; attempt 2 succeeds"
    );
    assert_eq!(
        summary.processed_height_range,
        shekyl_types::BlockHeight::ZERO..shekyl_types::BlockHeight::from_raw(6)
    );
    assert_eq!(summary.blocks_processed, 6);

    // Post-merge state is authoritative: the canonical merge body
    // ran on attempt 2 and advanced the inner `LedgerHandle`'s
    // `synced_height` to the chain tip.
    {
        let g = arc.read().await;
        assert_eq!(
            g.synced_height().await.expect("the ledger owner runs"),
            Some(shekyl_types::BlockHeight::from_raw(5)),
            "post-retry LedgerHandle synced_height matches the producer's range upper bound"
        );
    }

    // Slot release: same shape as the linear-scan hybrid test.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        tokio::task::yield_now().await;
        let g = arc.read().await;
        if !g.scanner.is_claimed() {
            break;
        }
        drop(g);
        if Instant::now() > deadline {
            panic!("slot still claimed 5s after hybrid retry refresh joined");
        }
    }
}

/// **Hybrid retry test pinning the §6 trait/orchestrator
/// cancellation-checkpoint split end-to-end against a fully-
/// composed four-slot engine
/// `Engine<SoloSigner, TestDaemon, LedgerHandle,
/// StaleThenRealRefresh<FaultInjectingRefresh<LocalRefresh>>>`.**
///
/// Composition:
///
/// - Daemon slot: [`TestDaemon`] driving a 6-block linear chain
///   (heights 0..=5).
/// - Ledger slot: the production [`LedgerHandle`] (no wrapper). The
///   ledger-side `FaultInjecting<LedgerHandle>` injection was
///   removed with the `LedgerEngine::apply_scan_result` trait
///   method (FOLLOWUPS P1); the merge no longer crosses a
///   `LedgerEngine` seam, so the retry is driven from the producer
///   instead (see the ledger slot's replacement below).
/// - Refresh slot: a [`StaleThenRealRefresh`] wrapping a
///   [`FaultInjectingRefresh<LocalRefresh>`](FaultInjectingRefresh).
///   The inner `FaultInjectingRefresh` carries no queued failures
///   (it delegates to [`LocalRefresh`] every call), exercising its
///   delegation path and keeping the full
///   `Engine<S, D, L, E, R, P, F>` shape with a real `RefreshEngine`
///   wrapper in the `R` position. The outer `StaleThenRealRefresh`
///   emits one stale result so the real merge rejects attempt 1
///   with [`RefreshError::ConcurrentMutation`] and the orchestrator
///   retries. The `LocalRefresh` is constructed from the engine's
///   own keys via [`ViewMaterial::try_from_keys`] — the same path
///   [`super::lifecycle`] uses at [`Engine::create`] time.
///
/// What this pins:
///
/// - **Four-slot composition.** Every engine slot (daemon,
///   ledger, refresh, plus the implicit signer) is parameterised
///   through the trait surface; `replace_daemon` then
///   `replace_refresh` rebuild the engine, each moving a type
///   parameter from its default to the swapped-in implementor.
///   The nested-wrapper `R` position proves the `R: RefreshEngine`
///   parameter composes with `D: DaemonEngine` (PR 1) and the
///   `LedgerHandle` `L` slot at the orchestrator call sites in
///   [`run_refresh_task`].
/// - **Cancellation-checkpoint split exercised end-to-end.** The
///   orchestrator runs through checkpoint 1 (top-of-attempt) and
///   checkpoint 4 (pre-merge) on each of the two attempts. The
///   producer trait body runs through checkpoints 2/3 (top-of-loop
///   + per-block) across the 5 block iterations on attempt 2. No
///   cancel-token is fired, so each checkpoint observes
///   `is_cancelled() == false` and proceeds — pinning the
///   not-cancelled path; cancellation-path coverage is the
///   shared-token tests in the producer-side suite. The split's
///   load-bearing property is that the two checkpoint sets live on
///   opposite sides of the trait boundary; running the full retry
///   pipeline exercises both sides against the wrapper-composed
///   engine.
/// - **Retry path through the real merge.** Attempt 1's stale
///   producer result is rejected by `Engine::apply_scan_result`'s
///   start-height invariant with `ConcurrentMutation`; the
///   orchestrator's retry branch re-runs the producer (which on
///   the second call delegates through `FaultInjectingRefresh` to
///   `LocalRefresh`), and the second attempt's merge runs the
///   canonical [`apply_scan_result_to_state`](super::merge::apply_scan_result_to_state)
///   body plus the M3b post-pass against the inner `LedgerHandle`.
///   `summary.merge_attempts == 2`.
/// - **Wrapper drain contract.** The inner `FaultInjectingRefresh`
///   queue is empty throughout, so its [`Drop`] `debug_assert!`
///   passes at teardown (the F-Mock-2 drain contract).
///
/// Master seed is recorded as a literal in the test body per
/// §6.2; the daemon seed is `derive_seed(&master, ROLE_DAEMON)`.
/// The wallet-side master seed is independent of the daemon seed
/// by design (per the §6.2 contract); both wrappers are
/// deterministic by construction (the stale-then-real toggle is
/// the only behavioural deviation introduced).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_refresh_engine_orchestrator_cancellation_retries() {
    const MASTER_SEED: [u8; 32] = [
        0xc7, 0xc7, 0x7c, 0x7c, 0xfa, 0xce, 0xb0, 0x0b, 0xd0, 0x0d, 0xfe, 0xed, 0x42, 0x42, 0x13,
        0x37, 0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18, 0x29, 0x3a, 0x4b, 0x5c, 0x6d, 0x7e,
        0x8f, 0x90,
    ];

    let daemon_seed = derive_seed(&MASTER_SEED, ROLE_DAEMON);

    // 6-block linear chain (heights 0..=5); the producer scans
    // heights 1..=5 from a fresh `LedgerHandle` at
    // `synced_height = 0`. The wallet's own master seed (driven by
    // `make_hybrid_engine_arc`'s internal deterministic-seed loop)
    // is independent of `MASTER_SEED` here, which only seeds the
    // daemon side — the wallet seed is regenerated per fixture and
    // the keys derived from it are what the refresh wrapper
    // consumes via `ViewMaterial::try_from_keys` below.
    let mock_daemon = TestDaemon::with_seed_and_chain(daemon_seed, linear_chain(6));

    // Build the daemon-swapped engine, then chain `replace_refresh`
    // to land the four-slot composition. The keys accessor is
    // `pub(crate)`, so the `ViewMaterial` construction happens at
    // the test site.
    let (arc, _tmp) = make_hybrid_engine_arc(mock_daemon);
    let arc = {
        // Pull the engine out of the `Arc<RwLock<…>>` to consume it
        // for `replace_refresh`, then re-wrap. `make_hybrid_engine_arc`
        // is the only `Arc` reference holder; the consume-and-
        // rebuild shape of `replace_refresh` requires owned
        // `Engine`, not a borrow.
        let engine = std::sync::Arc::into_inner(arc)
            .expect("arc has one strong reference at this point")
            .into_inner();
        // Re-derive ViewMaterial from the known hybrid seed — the
        // engine no longer exposes its keys (they live in the
        // `KeyActor`, §6). Wrap it in the (no-failure)
        // `FaultInjectingRefresh` for four-slot composition, then in
        // `StaleThenRealRefresh` to drive the one-shot retry.
        let vm = hybrid_engine_view_material();
        let refresh = StaleThenRealRefresh::new(FaultInjectingRefresh::new(LocalRefresh::new(
            vm,
            shekyl_types::BlockHeight::from_raw(0),
        )));
        let hybrid = engine.replace_refresh(refresh);
        Arc::new(RwLock::new(hybrid))
    };

    // Sanity-check the pre-refresh invariant on the ledger surface.
    {
        let g = arc.read().await;
        assert_eq!(
            g.ledger
                .synced_height()
                .await
                .expect("the ledger owner runs"),
            None,
            "fresh hybrid engine starts with nothing scanned in LedgerHandle"
        );
    }

    let handle = Engine::start_refresh(arc.clone(), RefreshOptions::default())
        .await
        .expect("start_refresh claims the slot on the four-slot hybrid engine");

    let summary = handle
        .join()
        .await
        .expect("hybrid retry refresh against four-slot composition joins after one retry");

    assert_eq!(
        summary.merge_attempts, 2,
        "attempt 1's stale producer result is rejected with ConcurrentMutation; \
         attempt 2's merge succeeds against the inner LedgerHandle"
    );
    assert_eq!(
        summary.processed_height_range,
        shekyl_types::BlockHeight::ZERO..shekyl_types::BlockHeight::from_raw(6)
    );
    assert_eq!(summary.blocks_processed, 6);

    // Post-merge state is authoritative: the inner `LedgerHandle`
    // synced_height matches the producer's range upper bound after
    // the canonical merge ran on attempt 2.
    {
        let g = arc.read().await;
        assert_eq!(
            g.synced_height().await.expect("the ledger owner runs"),
            Some(shekyl_types::BlockHeight::from_raw(5)),
            "post-retry LedgerHandle synced_height matches the producer's range upper bound"
        );
    }

    // Slot release: same shape as the hybrid retry test.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        tokio::task::yield_now().await;
        let g = arc.read().await;
        if !g.scanner.is_claimed() {
            break;
        }
        drop(g);
        if Instant::now() > deadline {
            panic!("slot still claimed 5s after four-slot hybrid retry refresh joined");
        }
    }
}

// ── CT-5a commit 6: CT-2 Tier-A oracle match through the engine ─────
//
// The DoD's core obligation (CT5_ENGINE_WIRING.md §, "CT-5a"): the engine
// refresh's curve-tree ingest reproduces the consensus header root through
// the full engine → handle → actor → client wiring, forward and across a
// reorg, byte-equal to the CT-2 oracle at every height.
//
// This closes the last link in a three-KAT chain that cannot drift (all
// three consume the *same* `ct2_tier_a.json`, sourced cross-crate):
//   1. `curve_tree_decode::decode_reproduces_ct2_tier_a_leaf_inputs` —
//      `ScannableBlock` → `OwnedTxLeaves` matches the oracle rows.
//   2. `shekyl-curve-tree`'s `recon_kat::client_reconstructs_consensus_
//      root_at_every_height` — those rows reconstruct the oracle root
//      through the `CurveTreeClient`.
//   3. *here* — the engine's `ingest_scan_result_into_curve_tree` carries
//      those rows to the oracle root at every height through the actor.
//
// The leaves are built directly from the oracle rows (the proven output of
// #1), so no full-block/proofs/scanner machinery is needed: the producer
// range covers genesis-to-tip (`processed_height_range.start == 0`), so the
// cursor-driven merge takes every height from `block_leaves` with no daemon
// backfill. Reading the reconstructed root back uses the test-only
// `CurveTreeHandle::root_at` (the production §3.3 verify / send-time
// re-derivation is CT-5b).

/// The cross-crate Tier-A reconstruct-root oracle — the *same* fixture
/// `shekyl-curve-tree`'s `recon_kat` and the engine-path decode KAT
/// (`curve_tree_decode`) consume, sourced here so the three KATs cannot
/// drift.
const CT2_TIER_A_FIXTURE: &str =
    include_str!("../../../../shekyl-curve-tree/tests/fixtures/ct2_tier_a.json");

fn ct2_hex_vec(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn ct2_hex32(s: &str) -> [u8; 32] {
    let v = ct2_hex_vec(s);
    assert_eq!(v.len(), 32, "expected 32 bytes, got {}", v.len());
    let mut a = [0u8; 32];
    a.copy_from_slice(&v);
    a
}

/// One decoded fixture block for the engine ingest path: its height, the
/// recorded consensus header root, and the coinbase [`OwnedTxLeaves`]
/// exactly as [`curve_tree_decode::decode_block_leaves`] would produce them
/// — `output_key` / `commitment` / `target` verbatim, `h_pqc` left for the
/// client to resolve from the `0x07` blob at ingest.
struct Ct2FixtureBlock {
    height: u64,
    root: CurveTreeRoot,
    leaves: Vec<crate::scan::OwnedTxLeaves>,
}

/// Decode one named chain from the Tier-A fixture into per-height blocks
/// carrying the coinbase leaf set in `OwnedTxLeaves` form.
fn ct2_tier_a_chain(name: &str) -> Vec<Ct2FixtureBlock> {
    use shekyl_curve_tree::{RawOutput, TargetKind};

    let f: serde_json::Value =
        serde_json::from_str(CT2_TIER_A_FIXTURE).expect("Tier-A fixture parses");
    let chain = f["chains"]
        .as_array()
        .expect("chains array")
        .iter()
        .find(|c| c["name"].as_str() == Some(name))
        .unwrap_or_else(|| panic!("chain {name} not in fixture"));

    chain["blocks"]
        .as_array()
        .expect("blocks array")
        .iter()
        .map(|b| {
            let mt = &b["miner_tx"];
            let blob = ct2_hex_vec(mt["pqc_leaf_hashes"].as_str().expect("0x07 blob hex"));
            let outputs = mt["outputs"]
                .as_array()
                .expect("outputs array")
                .iter()
                .map(|o| RawOutput {
                    output_key: shekyl_curve_tree::OneTimePubkey::from_bytes(ct2_hex32(
                        o["output_key"].as_str().expect("O hex"),
                    )),
                    commitment: o["commitment"]
                        .as_str()
                        .map(ct2_hex32)
                        .map(shekyl_curve_tree::CommitmentBytes::from_bytes),
                    target: match o["target"].as_str().expect("target") {
                        "tagged_key" => TargetKind::TaggedKey,
                        "key" => TargetKind::Key,
                        other => panic!("unexpected Tier-A target kind: {other}"),
                    },
                })
                .collect();
            Ct2FixtureBlock {
                height: b["height"].as_u64().expect("height"),
                root: CurveTreeRoot::from_bytes(ct2_hex32(
                    b["curve_tree_root"].as_str().expect("root hex"),
                )),
                // The coinbase is the only leaf-bearing tx in a Tier-A block
                // (coinbase-only regtest fixture). `is_miner` drives the +60
                // maturity offset in the client's drain order.
                leaves: vec![crate::scan::OwnedTxLeaves {
                    tx_hash: shekyl_types::TxHash::from_bytes([0xc2; 32]),
                    is_miner: true,
                    leaf_entry_blob: Some(blob),
                    outputs,
                }],
            }
        })
        .collect()
}

/// Read a top-level `u64` field (e.g. `main_tip`) from the Tier-A fixture.
fn ct2_tier_a_u64(key: &str) -> u64 {
    let f: serde_json::Value =
        serde_json::from_str(CT2_TIER_A_FIXTURE).expect("Tier-A fixture parses");
    f[key]
        .as_u64()
        .unwrap_or_else(|| panic!("fixture key {key} missing or non-u64"))
}

/// Build a `ScanResult` that drives a genesis-anchored forward ingest of
/// `blocks`: producer range `0..tip+1`, every height's leaves materialized
/// so the cursor-driven merge never falls to the daemon backfill. Only the
/// fields `ingest_scan_result_into_curve_tree` reads are set: the range, the
/// leaves, the header roots and the chain claim. The fixture carries no
/// block hashes, so each height takes the test chain's
/// [`test_block_hash_at`]; it starts at genesis, so it names no parent.
fn ct2_forward_scan_result(blocks: &[Ct2FixtureBlock]) -> ScanResult {
    let end = blocks.last().expect("non-empty chain").height + 1;
    let mut r = ScanResult::empty_at(shekyl_types::BlockHeight::from_raw(0), None);
    r.processed_height_range =
        shekyl_types::BlockHeight::from_raw(0)..shekyl_types::BlockHeight::from_raw(end);
    r.block_leaves = blocks
        .iter()
        .map(|b| {
            (
                shekyl_types::BlockHeight::from_raw(b.height),
                b.leaves.clone(),
            )
        })
        .collect();
    // CT-5b §3.3: carry the Tier-A oracle's consensus header root per
    // height so the ingest-time verify passes the honest path (the same
    // roots the `root_at` assertions below check against).
    r.block_curve_tree_roots = blocks
        .iter()
        .map(|b| (shekyl_types::BlockHeight::from_raw(b.height), b.root))
        .collect();
    r.block_hashes = blocks
        .iter()
        .map(|b| {
            (
                shekyl_types::BlockHeight::from_raw(b.height),
                test_block_hash_at(b.height),
            )
        })
        .collect();
    r
}

/// A `reorg_deep` block's hash above the fork: the test chain's hash at
/// that height with its last byte flipped, so it names a different block.
fn ct2_reorg_hash(height: u64) -> BlockHash {
    let mut bytes = test_block_hash_at(height).to_bytes();
    if let Some(last) = bytes.last_mut() {
        *last ^= 0xff;
    }
    BlockHash::from_bytes(bytes)
}

/// CT-5a commit-6 DoD (forward): the engine ingest path reconstructs the
/// CT-2 Tier-A consensus header root at **every** height of the `main`
/// chain, driven through the real `Engine → CurveTreeHandle → CurveTreeActor
/// → CurveTreeClient` wiring (not the bare `recon` / client APIs the
/// cross-crate KATs cover). The `main` chain spans heights 0..=210, so this
/// crosses the empty-window → first-drain boundary at height 61 (the S2 pin)
/// through the engine.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn engine_ingest_reconstructs_ct2_tier_a_root_at_every_height() {
    use shekyl_curve_tree::BlockHeight;

    const MASTER_SEED: [u8; 32] = [
        0x6c, 0x21, 0x9a, 0x3f, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa,
        0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x12,
        0x23, 0x34,
    ];
    let daemon_seed = derive_seed(&MASTER_SEED, ROLE_DAEMON);
    // No backfill: the producer range starts at genesis and every height's
    // leaves are materialized, so the daemon is never queried — a 1-block
    // stub satisfies `make_hybrid_engine_arc`.
    let mock = TestDaemon::with_seed_and_chain(daemon_seed, linear_chain(1));
    let (arc, _tmp) = make_hybrid_engine_arc(mock);

    let blocks = ct2_tier_a_chain("main");
    let mut forward = ct2_forward_scan_result(&blocks);

    let g = arc.read().await;
    g.ingest_scan_result_into_curve_tree(&mut forward)
        .await
        .expect("genesis-anchored ingest of the full Tier-A main chain");
    assert_eq!(
        g.curve_tree
            .ingested_tip_height()
            .await
            .expect("cursor read"),
        Some(BlockHeight::from_raw(blocks.last().unwrap().height)),
        "the cursor advanced to the chain tip",
    );

    let mut mismatches = Vec::new();
    for b in &blocks {
        let (got, _depth) = g
            .curve_tree
            .reference_root_and_depth(BlockHeight::from_raw(b.height))
            .await
            .expect("root read");
        // `reference_root_and_depth` still returns bytes — its typing is the
        // curve-tree handle's, not this PR's (RTN-7 §3.2).
        if CurveTreeRoot::from_bytes(got) != b.root {
            mismatches.push(b.height);
        }
    }
    assert!(
        mismatches.is_empty(),
        "engine ingest root != CT-2 oracle at heights {:?} (first {} shown)",
        &mismatches[..mismatches.len().min(10)],
        mismatches.len().min(10),
    );
}

/// CT-5a commit-6 DoD (reorg): after ingesting `main`, a reorg feed with
/// `reorg_rewind` set drives the engine through `CurveTreeHandle::
/// rollback_to_fork` and a cursor-driven re-ingest of the `reorg_deep`
/// suffix. The reconstructed root then matches the `reorg_deep` oracle at
/// **every** height — the kept shared prefix (proving the rollback kept
/// exactly `fork_height - 1`) and the re-mined suffix alike.
///
/// **Tier-B scope boundary (E6a).** The full DoD also asserts *pending-table
/// equality* post-reorg, not only root equality — class-(b) pending
/// migration (the CT-3c green-positive-for-broken-migration lesson). A
/// coinbase-only fixture cannot create the non-coinbase pending rows that
/// migration touches, so that half inherits the Tier-B non-coinbase fixture
/// dependency and is proven at CT-5c, not here. This KAT proves the
/// engine-path rollback + re-ingest *root* correctness, which the coinbase
/// fixture can express.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn engine_ingest_reorg_matches_ct2_tier_a_oracle_at_every_height() {
    use shekyl_curve_tree::BlockHeight;

    const MASTER_SEED: [u8; 32] = [
        0xa7, 0x5e, 0x14, 0x82, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0,
        0xc0, 0xd0, 0xe0, 0xf0, 0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f, 0x6a, 0x7b, 0x8c, 0x9d, 0xae,
        0xbf, 0xd1,
    ];
    let daemon_seed = derive_seed(&MASTER_SEED, ROLE_DAEMON);
    let mock = TestDaemon::with_seed_and_chain(daemon_seed, linear_chain(1));
    let (arc, _tmp) = make_hybrid_engine_arc(mock);

    let main = ct2_tier_a_chain("main");
    let deep = ct2_tier_a_chain("reorg_deep");
    // `fork` is the last height shared by the two chains (the fork point);
    // heights above it diverge. The merge's `reorg_rewind.fork_height` is
    // the first *divergent* height (`fork + 1`), and it keeps
    // `fork_height - 1 == fork`.
    let fork = ct2_tier_a_u64("main_tip") - ct2_tier_a_u64("deep_pop");
    assert_eq!(
        main[usize::try_from(fork).unwrap()].height,
        fork,
        "fixture indexing: chain[h] is height h",
    );

    let g = arc.read().await;

    // 1. Forward-ingest the full main chain.
    let mut forward_scan = ct2_forward_scan_result(&main);
    g.ingest_scan_result_into_curve_tree(&mut forward_scan)
        .await
        .expect("forward ingest of the main chain");
    assert_eq!(
        g.curve_tree
            .ingested_tip_height()
            .await
            .expect("cursor read"),
        Some(BlockHeight::from_raw(main.last().unwrap().height)),
        "main forward feed leaves the tree at the main tip",
    );

    // 2. Reorg onto reorg_deep: roll back to keep `fork`, re-ingest the
    //    divergent suffix `fork+1 ..= deep_tip` from the reorg leaves. No
    //    backfill (range start == fork+1 == cursor+1 after rollback).
    let deep_end = deep.last().unwrap().height + 1;
    let mut reorg = ScanResult::empty_at(
        shekyl_types::BlockHeight::from_raw(fork + 1),
        Some(test_block_hash_at(fork)),
    );
    reorg.processed_height_range = shekyl_types::BlockHeight::from_raw(fork + 1)
        ..shekyl_types::BlockHeight::from_raw(deep_end);
    reorg.reorg_rewind = Some(crate::scan::ReorgRewind {
        fork_height: shekyl_types::BlockHeight::from_raw(fork + 1),
    });
    reorg.block_leaves = deep
        .iter()
        .filter(|b| b.height > fork)
        .map(|b| {
            (
                shekyl_types::BlockHeight::from_raw(b.height),
                b.leaves.clone(),
            )
        })
        .collect();
    reorg.block_curve_tree_roots = deep
        .iter()
        .filter(|b| b.height > fork)
        .map(|b| (shekyl_types::BlockHeight::from_raw(b.height), b.root))
        .collect();
    reorg.block_hashes = deep
        .iter()
        .filter(|b| b.height > fork)
        .map(|b| {
            (
                shekyl_types::BlockHeight::from_raw(b.height),
                ct2_reorg_hash(b.height),
            )
        })
        .collect();
    g.ingest_scan_result_into_curve_tree(&mut reorg)
        .await
        .expect("reorg feed rolls back to the fork and re-ingests the deep suffix");
    assert_eq!(
        g.curve_tree
            .ingested_tip_height()
            .await
            .expect("cursor read"),
        Some(BlockHeight::from_raw(deep.last().unwrap().height)),
        "post-reorg the cursor advanced to the reorg_deep tip",
    );

    // 3. Every height now matches the reorg_deep oracle: the kept prefix
    //    (0..=fork, byte-identical to main's leaves and so to the deep
    //    oracle on the shared prefix) and the re-mined suffix alike.
    let mut mismatches = Vec::new();
    for b in &deep {
        let (got, _depth) = g
            .curve_tree
            .reference_root_and_depth(BlockHeight::from_raw(b.height))
            .await
            .expect("root read");
        // `reference_root_and_depth` still returns bytes — its typing is the
        // curve-tree handle's, not this PR's (RTN-7 §3.2).
        if CurveTreeRoot::from_bytes(got) != b.root {
            mismatches.push(b.height);
        }
    }
    assert!(
        mismatches.is_empty(),
        "post-reorg engine root != reorg_deep oracle at heights {:?} (first {} shown)",
        &mismatches[..mismatches.len().min(10)],
        mismatches.len().min(10),
    );
}

// ---------------------------------------------------------------------------
// The registrant through the production refresh (CT-6 §11.12)
// ---------------------------------------------------------------------------

/// A transaction paying `amount` to the hybrid wallet, as a block would
/// carry it: the output constructed with the wallet's own view material, the
/// KEM ciphertext and the `0x07` leaf entry in `extra`, the encrypted amount
/// and label in the committed base — everything the scanner recovers from.
fn transaction_paying_the_hybrid_wallet(amount: u64) -> shekyl_wire::Transaction {
    use shekyl_crypto_pq::output::construct_output;
    use shekyl_scanner::Extra;
    use shekyl_wire::{Ct, CtBase, Input, Output, Transaction, TxPrefix};

    let (_master, blob) = account_from_seed(&HYBRID_WALLET_SEED, Network::Stagenet)
        .expect("account_from_seed for the hybrid wallet seed (stagenet)");
    let tx_key = shekyl_crypto_pq::TxKey::seeded([0x2du8; 32]);
    let constructed = construct_output(
        tx_key.output_positions(1).at(0).unwrap(),
        &blob.x25519_pk,
        &blob.ml_kem_ek,
        blob.spend_pk.as_canonical_bytes(),
        amount,
    )
    .expect("construct an output to the hybrid wallet");

    let mut kem = Vec::with_capacity(32 + constructed.kem_ciphertext_ml_kem.len());
    kem.extend_from_slice(&constructed.kem_ciphertext_x25519);
    kem.extend_from_slice(&constructed.kem_ciphertext_ml_kem);
    let mut extra = Extra::for_hybrid_transfer(tx_key.public(), [kem]);
    extra.push_pqc_leaf_entries(constructed.pqc_leaf.entry_bytes().to_vec());

    Transaction {
        prefix: TxPrefix {
            unlock_time: TxPrefix::NO_UNLOCK_TIME,
            inputs: vec![Input::Gen(0)],
            outputs: vec![Output {
                amount: 0,
                key: constructed.output_key,
                view_tag: constructed.view_tag_prefilter,
            }],
            extra: extra.serialize(),
        },
        ct: Ct::Null(CtBase {
            enc_amounts: vec![constructed.enc_amount_wire().to_bytes()],
            enc_labels: vec![constructed.enc_label_wire().to_bytes()],
            commitments: vec![constructed.commitment],
        }),
    }
}

/// A chain of `n` blocks whose block `paying_at` carries one transaction
/// paying the hybrid wallet, with every header's `curve_tree_root` the root
/// a tree fed these blocks reconstructs (CT-5b §3.3 verifies each height),
/// and `first_output_index` kept as the daemon keeps it.
fn chain_paying_the_hybrid_wallet(
    n: u64,
    paying_at: u64,
    amount: u64,
) -> (Vec<shekyl_scanner::ScannableBlock>, u64) {
    let (chain, first) = chain_carrying(
        n,
        paying_at,
        &[transaction_paying_the_hybrid_wallet(amount)],
    );
    (chain, first[0])
}

/// A chain of `n` blocks whose block `carrying_at` carries `transactions` in
/// order, built as [`chain_paying_the_hybrid_wallet`] describes, with the
/// chain-wide index of each transaction's first output.
fn chain_carrying(
    n: u64,
    carrying_at: u64,
    transactions: &[shekyl_wire::Transaction],
) -> (Vec<shekyl_scanner::ScannableBlock>, Vec<u64>) {
    use crate::engine::curve_tree_decode::decode_block_leaves;
    use crate::engine::test_support::make_synthetic_block;
    use shekyl_curve_tree::{CurveTreeClient, TxLeafInputs};

    let mut shadow = CurveTreeClient::new();
    let mut chain = Vec::with_capacity(usize::try_from(n).expect("small"));
    let mut parent = BlockHash::NULL;
    let mut next_output = 0u64;
    let mut first_gindexes = Vec::new();
    for h in 0..n {
        let mut block = make_synthetic_block(h, parent);
        block.first_output_index = Some(next_output);
        if h == carrying_at {
            // The coinbase has no outputs, so the first transaction's
            // first output is the block's first.
            let mut at = next_output;
            for tx in transactions {
                first_gindexes.push(at);
                at += tx.prefix.outputs.len() as u64;
                block.block.transaction_hashes.push(tx.hash());
                block
                    .transactions
                    .push(shekyl_wire::BoundTx::whole(tx.clone()));
            }
        }
        // Feed the shadow tree what the engine's decoder will feed the
        // real one, and read back the root this height's header commits.
        let leaves = decode_block_leaves(&block).expect("the block decodes");
        let inputs: Vec<TxLeafInputs<'_>> = leaves
            .iter()
            .map(|tx| TxLeafInputs {
                is_miner: tx.is_miner,
                tx_hash: Some(tx.tx_hash),
                leaf_entry_blob: tx.leaf_entry_blob.as_deref(),
                outputs: tx.outputs.as_slice(),
            })
            .collect();
        shadow
            .ingest_block(crate::engine::test_support::test_block_leaves(
                shekyl_curve_tree::BlockHeight::from_raw(h),
                &inputs,
            ))
            .expect("the shadow tree ingests");
        block.block.header.curve_tree_root = shadow
            .root_at(shekyl_curve_tree::BlockHeight::from_raw(h))
            .expect("the shadow tree answers at its tip");
        next_output += leaves.iter().map(|tx| tx.outputs.len() as u64).sum::<u64>();
        parent = block.block.hash();
        chain.push(block);
    }
    assert!(
        !first_gindexes.is_empty(),
        "the carrying height is in the chain"
    );
    (chain, first_gindexes)
}

/// The production refresh registers what its scan finds before the fold
/// reaches it. One refresh over a chain that pays the wallet at height 2
/// and runs on past the lock window — so the payment is found, drained and
/// its chunk closed inside one scan result — leaves the output held with
/// nothing owed: the task offered the result's own detections to the tree
/// between the ingest's rollback and its first fold.
///
/// This is the test the engine-level passes in `ownership::tests` cannot
/// stand in for: they drive `ingest_scan_result_into_curve_tree`, which
/// builds its own set, while `run_refresh_task` builds the set itself and
/// hands it to the ingest. With the task handing over an empty set
/// instead, the probe below is the output's first registration and reads
/// `after_drain == 1`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refresh_registers_a_found_output_before_the_fold_reaches_it() {
    const MASTER_SEED: [u8; 32] = [
        0x71, 0x3b, 0x2c, 0x9e, 0x44, 0x0d, 0x5f, 0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18,
        0x29, 0x3a, 0x4b, 0x5c, 0x6d, 0x7e, 0x8f, 0x90, 0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07,
        0x18, 0x29,
    ];
    let daemon_seed = derive_seed(&MASTER_SEED, ROLE_DAEMON);
    // Paid at height 2; the lock window is 10 blocks; 30 blocks is past
    // the drain by a margin and the whole span is one scan result.
    let (chain, paid_gindex) = chain_paying_the_hybrid_wallet(30, 2, 1_000_000);
    let paid_key = chain[2].transactions[0].tx().prefix.outputs[0].key;
    let mock = TestDaemon::with_seed_and_chain(daemon_seed, chain);
    let (arc, _tmp) = make_hybrid_engine_arc(mock);

    let handle = Engine::start_refresh(arc.clone(), RefreshOptions::default())
        .await
        .expect("start_refresh claims the slot");
    let summary = handle.join().await.expect("the refresh joins");
    assert_eq!(
        summary.transfers_detected, 1,
        "the scan found the payment; the fixture is live"
    );

    let g = arc.read().await;
    assert_eq!(
        g.ledger.state_copy().ledger.ledger.transfers().len(),
        1,
        "and the merge kept it"
    );
    let pair = (
        shekyl_curve_tree::Gindex::from_raw(paid_gindex),
        shekyl_curve_tree::OneTimePubkey::from_bytes(paid_key),
    );
    let probe = g
        .curve_tree
        .sync_owned(vec![pair])
        .await
        .expect("sync on the live actor");
    assert_eq!(
        probe.already_held, 1,
        "registered by the refresh before its leaf folded"
    );
    assert_eq!(
        probe.reconciliation, None,
        "and captured by the fold, so the spend-time sync owes nothing"
    );
}

/// Rule 48, the wallet's ledger as a view: delete it, start again, and reach
/// the same state.
///
/// The chain pays the wallet at height 2, so the view under test holds a
/// real owned output and not an empty list. The view is deleted by the
/// production reset, `Engine::reset_for_rescan`: the ledger block lives in
/// one file with the wallet's records (rule 148's inventory lists that as a
/// breach), so the reset is what removes the view and keeps the records.
/// After it the ledger block is the empty one. A second refresh over the
/// same chain then leaves the whole wallet state byte for byte what the
/// first left: the rebuilt view, and every record beside it.
///
/// Red edit: have `reset_scan_derived_state` leave the ledger block as it
/// is. The check that the view is gone then fails: a rescan that deletes
/// nothing would compare a state with itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_ledger_view_rebuilds_from_the_chain() {
    const MASTER_SEED: [u8; 32] = [0x48; 32];
    let daemon_seed = derive_seed(&MASTER_SEED, ROLE_DAEMON);
    let (chain, _paid_gindex) = chain_paying_the_hybrid_wallet(30, 2, 1_000_000);
    let mock = TestDaemon::with_seed_and_chain(daemon_seed, chain);
    let (arc, _tmp) = make_hybrid_engine_arc(mock);

    // A refresh to the tip. The slot frees a moment after the join, so a
    // refused start is tried again.
    async fn refresh_to_tip(arc: &Arc<RwLock<Engine<SoloSigner, TestDaemon>>>) {
        let deadline = Instant::now() + Duration::from_secs(30);
        let handle = loop {
            match Engine::start_refresh(arc.clone(), RefreshOptions::default()).await {
                Ok(handle) => break handle,
                Err(crate::engine::error::RefreshError::AlreadyRunning) => {
                    assert!(Instant::now() < deadline, "the refresh slot never freed");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(other) => panic!("the refresh did not start: {other:?}"),
            }
        };
        handle.join().await.expect("the refresh joins");
    }
    let wallet_bytes = |copy: &crate::engine::ledger_owner::StateCopy| {
        copy.ledger
            .to_postcard_bytes()
            .expect("the wallet state encodes")
    };

    refresh_to_tip(&arc).await;
    let kept = arc.read().await.ledger.state_copy();
    assert_eq!(
        kept.ledger.ledger.transfers().len(),
        1,
        "the first scan found the payment; the view under test is not empty"
    );

    // Delete the view.
    Engine::reset_for_rescan(&arc)
        .await
        .expect("the reset is not refused");
    let emptied = arc.read().await.ledger.state_copy();
    assert_eq!(
        emptied.ledger.ledger.to_postcard_bytes().expect("encodes"),
        shekyl_engine_state::LedgerBlock::empty()
            .to_postcard_bytes()
            .expect("encodes"),
        "the reset left the empty ledger block: the view is gone"
    );

    // Start again.
    refresh_to_tip(&arc).await;
    let rebuilt = arc.read().await.ledger.state_copy();
    assert_eq!(
        wallet_bytes(&rebuilt),
        wallet_bytes(&kept),
        "the view was rebuilt from the chain and the keys, and no record moved"
    );
}

/// A release of slot `SLOT`'s bond whose two outputs pay that slot's exit
/// keys, as a block would carry it: the bond input the wallet knows a
/// release by, and outputs the exit keys recover. Nothing here is proved or
/// signed; the wallet's scan reads no proof.
fn release_paying_the_exit_keys(
    master_seed: &[u8; shekyl_crypto_pq::account::MASTER_SEED_BYTES],
    slot: u32,
    amounts: [u64; 2],
) -> shekyl_wire::Transaction {
    use shekyl_crypto_pq::archival_p::{derive_archival_p_keys, derive_exit_keys};
    use shekyl_crypto_pq::output::construct_output;
    use shekyl_scanner::Extra;
    use shekyl_wire::{Ct, CtBase, Output, Transaction, TxPrefix};

    let persona =
        derive_archival_p_keys(master_seed, Network::Stagenet, slot).expect("the persona's keys");
    let vin = shekyl_archival_bond_builder::build_release_vin(persona.bond_post_keys(), 1_000)
        .expect("the release input");
    let bond_input = crate::engine::bond_assembly::wire_bond_post_input(vin.vin())
        .expect("the release input encodes");

    let exit = derive_exit_keys(master_seed, Network::Stagenet, slot)
        .expect("the exit keys")
        .destination();
    let tx_key = shekyl_crypto_pq::TxKey::seeded([0x3eu8; 32]);
    let positions = tx_key.output_positions(amounts.len());
    let mut outputs = Vec::new();
    let mut kems = Vec::new();
    let mut leaf_entries = Vec::new();
    let mut base = CtBase {
        enc_amounts: Vec::new(),
        enc_labels: Vec::new(),
        commitments: Vec::new(),
    };
    for (place, amount) in amounts.into_iter().enumerate() {
        let constructed = construct_output(
            positions
                .at(u64::try_from(place).expect("a small index"))
                .expect("the position exists"),
            exit.x25519_pk(),
            exit.ml_kem_ek(),
            exit.spend_pk().as_canonical_bytes(),
            amount,
        )
        .expect("construct an output to the exit keys");
        let mut kem = Vec::new();
        kem.extend_from_slice(&constructed.kem_ciphertext_x25519);
        kem.extend_from_slice(&constructed.kem_ciphertext_ml_kem);
        kems.push(kem);
        leaf_entries.extend_from_slice(&constructed.pqc_leaf.entry_bytes());
        base.enc_amounts
            .push(constructed.enc_amount_wire().to_bytes());
        base.enc_labels
            .push(constructed.enc_label_wire().to_bytes());
        base.commitments.push(constructed.commitment);
        outputs.push(Output {
            amount: 0,
            key: constructed.output_key,
            view_tag: constructed.view_tag_prefilter,
        });
    }
    let mut extra = Extra::for_hybrid_transfer(tx_key.public(), kems);
    extra.push_pqc_leaf_entries(leaf_entries);
    Transaction {
        prefix: TxPrefix {
            unlock_time: TxPrefix::NO_UNLOCK_TIME,
            inputs: vec![bond_input],
            outputs,
            extra: extra.serialize(),
        },
        ct: Ct::Null(base),
    }
}

/// Rule 48, the exit rows as part of the ledger view: a rescan rebuilds
/// them from the chain.
///
/// Block 2 carries a payment to the wallet's own keys and then a release of
/// slot 0's bond that pays slot 0's exit keys. The first scan holds the
/// release's two outputs as exit rows, at the chain-wide indexes after the
/// payment's output in the same block. The production reset empties the
/// view, and a second scan over the same chain leaves the whole wallet
/// state byte for byte what the first left.
///
/// Red edit: leave `exit_releases` empty in `LocalRefresh`'s scan result.
/// No exit row is held, on the first scan or the second.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rescan_rebuilds_the_exit_rows_from_the_chain() {
    const MASTER_SEED: [u8; 32] = [0x49; 32];
    const SLOT: u32 = 0;
    const AMOUNTS: [u64; 2] = [600_000, 400_000];
    let (wallet_master, _blob) = account_from_seed(&HYBRID_WALLET_SEED, Network::Stagenet)
        .expect("the hybrid wallet's account");
    let daemon_seed = derive_seed(&MASTER_SEED, ROLE_DAEMON);
    let (chain, first_gindexes) = chain_carrying(
        30,
        2,
        &[
            transaction_paying_the_hybrid_wallet(1_000_000),
            release_paying_the_exit_keys(&wallet_master, SLOT, AMOUNTS),
        ],
    );
    let release_first = first_gindexes[1];
    assert_eq!(
        release_first,
        first_gindexes[0] + 1,
        "the release's outputs follow the payment's in the block"
    );
    let mock = TestDaemon::with_seed_and_chain(daemon_seed, chain);
    let (arc, _tmp) = make_hybrid_engine_arc(mock);

    async fn refresh_to_tip(arc: &Arc<RwLock<Engine<SoloSigner, TestDaemon>>>) {
        let deadline = Instant::now() + Duration::from_secs(30);
        let handle = loop {
            match Engine::start_refresh(arc.clone(), RefreshOptions::default()).await {
                Ok(handle) => break handle,
                Err(crate::engine::error::RefreshError::AlreadyRunning) => {
                    assert!(Instant::now() < deadline, "the refresh slot never freed");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(other) => panic!("the refresh did not start: {other:?}"),
            }
        };
        handle.join().await.expect("the refresh joins");
    }
    let wallet_bytes = |copy: &crate::engine::ledger_owner::StateCopy| {
        copy.ledger
            .to_postcard_bytes()
            .expect("the wallet state encodes")
    };

    refresh_to_tip(&arc).await;
    let kept = arc.read().await.ledger.state_copy();
    let held: Vec<(u32, u64, u64)> = kept
        .ledger
        .ledger
        .exit_transfers()
        .iter()
        .map(|row| {
            (
                row.slot,
                row.details.global_output_index.to_raw(),
                row.details.amount().to_raw(),
            )
        })
        .collect();
    assert_eq!(
        held,
        [
            (SLOT, release_first, AMOUNTS[0]),
            (SLOT, release_first + 1, AMOUNTS[1])
        ],
        "the first scan holds the release's two outputs under the slot, at their indexes"
    );
    assert_eq!(
        kept.ledger.ledger.transfers().len(),
        1,
        "the wallet's own list holds its payment and nothing of the release"
    );

    Engine::reset_for_rescan(&arc)
        .await
        .expect("the reset is not refused");
    assert!(
        arc.read()
            .await
            .ledger
            .state_copy()
            .ledger
            .ledger
            .exit_transfers()
            .is_empty(),
        "the reset emptied the exit rows with the view"
    );

    refresh_to_tip(&arc).await;
    let rebuilt = arc.read().await.ledger.state_copy();
    assert_eq!(
        wallet_bytes(&rebuilt),
        wallet_bytes(&kept),
        "the exit rows were rebuilt from the chain and the keys, and no record moved"
    );
}

/// A rescan after a reorg that forked below the birthday walks the daemon's
/// blocks down to the fork.
///
/// The wallet's birthday is block 10, so its first refresh backfills blocks
/// 0..=9 into the tree from the daemon and scans 10..=15. The chain then
/// reorganizes from block 6 and the wallet rescans. The rescan anchors at
/// the new chain's block 9 and scans from 10, so the scan's hashes disagree
/// with the tree at every height it names, its parent at 9 included. The
/// reconcile continues below the scan through the daemon's blocks 9, 8, 7
/// and 6, each hashing to the parent the block above named, finds the tree
/// agreeing at 5 and rolls it back there; the backfill then supplies 6..=9
/// from the new chain, and the merge succeeds.
///
/// Red edit: the reconcile's walk stops at the scan's parent instead of
/// fetching the daemon's blocks below it, and the rescan fails with
/// `ReorgDeeperThanFinality` though the fork is 10 blocks deep.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rescan_after_a_reorg_below_the_birthday_walks_the_daemon_to_the_fork() {
    const BIRTHDAY: u64 = 10;
    const TIP: u64 = 15;
    const FORK: u64 = 6;

    let chain_a = linear_chain(TIP + 1);
    let mock =
        TestDaemon::with_seed_and_chain(derive_seed(&[0x7c; 32], ROLE_DAEMON), chain_a.clone());
    let (arc, _tmp) = make_hybrid_engine_arc(mock);
    let arc = {
        let engine = Arc::into_inner(arc)
            .expect("arc has one strong reference at this point")
            .into_inner();
        let refresh = LocalRefresh::new(
            hybrid_engine_view_material(),
            shekyl_types::BlockHeight::from_raw(BIRTHDAY),
        );
        Arc::new(RwLock::new(engine.replace_refresh(refresh)))
    };
    let tree_hash = |arc: &Arc<RwLock<Engine<SoloSigner, TestDaemon>>>, height: u64| {
        let arc = arc.clone();
        async move {
            arc.read()
                .await
                .curve_tree
                .block_hash_at(shekyl_curve_tree::BlockHeight::from_raw(height))
                .await
                .expect("the tree records the hash of a block inside W")
        }
    };

    Engine::start_refresh(arc.clone(), RefreshOptions::default())
        .await
        .expect("the first refresh starts")
        .join()
        .await
        .expect("the first refresh backfills below the birthday and scans to the tip");
    assert_eq!(
        arc.read()
            .await
            .curve_tree
            .ingested_tip_height()
            .await
            .expect("cursor read"),
        Some(shekyl_curve_tree::BlockHeight::from_raw(TIP)),
    );
    assert_eq!(tree_hash(&arc, FORK).await, chain_a[6].block.hash());

    // Chain B is one block longer, so the daemon adopts it.
    let chain_b = forked_chain(&chain_a, FORK, TIP + 2);
    let fork_index = usize::try_from(FORK).expect("test height fits in usize");
    arc.read()
        .await
        .daemon()
        .replace_chain_from(FORK, chain_b[fork_index..].to_vec());

    Engine::start_rescan(arc.clone(), RefreshOptions::default())
        .await
        .expect("the rescan starts")
        .join()
        .await
        .expect("the tree rolls back to the fork's parent and the rescan merges");

    assert_eq!(
        tree_hash(&arc, FORK - 1).await,
        chain_a[fork_index - 1].block.hash(),
        "the tree kept block 5, the last block the chains share"
    );
    for height in FORK..=TIP + 1 {
        let index = usize::try_from(height).expect("test height fits in usize");
        assert_eq!(
            tree_hash(&arc, height).await,
            chain_b[index].block.hash(),
            "the tree holds chain B's block {height}, the backfill's below the birthday"
        );
    }
    let g = arc.read().await;
    assert_eq!(
        g.ledger
            .synced_height()
            .await
            .expect("the ledger owner runs"),
        Some(shekyl_types::BlockHeight::from_raw(TIP + 1)),
        "the merge followed chain B to its tip"
    );
}

// Copies the tree's file while the wallet holds it open, which Windows'
// file lock refuses. Nothing in the rule under test depends on the platform.
#[cfg(unix)]
#[path = "tree_durability_tests.rs"]
mod tree_durability;
