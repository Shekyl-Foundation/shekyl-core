// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! SP-5 (PR-B) — `Engine::start_pscan`: wire the driving [`run_pscan_task`] to the
//! `Engine`'s real dependencies.
//!
//! Seam choice **(b)**: `start_pscan` is defined only for the file-backed engine
//! (`F = WalletFile`). The `.wallet.pscan` seal is a concrete `WalletFile` concern
//! — it shares the `.wallet.keys` `file_kek`, its swap-refusal is defined relative
//! to `.wallet`, it is `PayloadKind::PScanStatePostcard` in that one sealed-file
//! family — so the entire family stays owned by one type, and the seal stays
//! single-sourced in [`WalletFile::save_pscan_state`]. The general extensibility a
//! `PersistenceEngine` method would buy already exists one layer down: the task is
//! generic over [`PScanStore`], so a future non-file backend implements that trait
//! and wires its own start path (rule 21 reopen criterion: a real second backend
//! appears — not "this might be less abstract").
//!
//! Mirrors [`Engine::spawn_refresh_producer`]'s self-arc spawn shape: the task outlives any
//! borrow taken at the call site, clones the daemon + stake handle under a brief
//! read lock, then runs unattended until the returned [`PScanHandle`] is cancelled
//! or dropped.
//!
//! # Lifecycle (WI-1)
//!
//! The embedder-facing surface is two `pub` entry points:
//!
//! - [`Engine::start_pscan_if_staker`] — the **auto-start** lifecycle call. The
//!   canonical post-open step: after wrapping the opened engine in its
//!   `Arc<RwLock<_>>`, an embedder calls this once; a staker wallet
//!   (`stake.is_some()`) gets its firewalled `P`-scan started, a non-staker gets
//!   `Ok(None)` and pays nothing. Auto-start is the recommended default
//!   (`ARCHIVAL_BOND_2D1_PSCAN_PLAN.md` SP-5): the `P`-scan is load-bearing for
//!   funding discovery and release/retire reconcile, so a staker wallet that never
//!   scans silently accrues nothing and never retires.
//! - [`Engine::start_pscan`] — the **on-demand** entry mirroring
//!   [`Engine::spawn_refresh_producer`]'s shape, for embedders that manage the start
//!   moment themselves. Refuses with [`PScanStartError::NoStakeEngine`] for a
//!   non-staker.
//!
//! Both run [`PScanConfig::production`] at [`DEFAULT_PSCAN_CADENCE`] — no public
//! tuning knobs (per `81-no-protocol-knowledge.mdc`, an embedder should not need
//! to know what a finality horizon is). The config-injectable seam stays
//! `pub(crate)` as [`Engine::start_pscan_with`] for tests.
//!
//! # The handle is embedder-held, not engine-held
//!
//! The returned [`PScanHandle`] is owned by the caller (the `RefreshHandle`
//! discipline), **not** stored on the `Engine`. Storing it on the engine would
//! make the pair immortal: the running task's store holds a strong
//! `Arc<RwLock<Engine>>`, so an engine that owned the task's handle could never
//! be dropped (task keeps engine alive; only the engine's drop would cancel the
//! task). Embedder-held inverts that into the correct shutdown order
//! structurally: [`Engine::close`] consumes `self`, which the embedder can only
//! obtain via `Arc::try_unwrap` — impossible while the scan task still holds its
//! clone — so the handle **must** be cancelled/shut down before close can
//! proceed. "Close stops the task" is enforced by ownership, not by convention.
//! Reopen engine-held storage only if the store moves to a `Weak` upgrade-per-
//! sweep shape (a design round of its own, not a lifecycle patch).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use shekyl_engine_file::{WalletFile, WalletFileError};
use shekyl_engine_state::pscan_state::{PScanState, PSCAN_STATE_BLOCK};
use shekyl_engine_state::WalletLedgerError;
use tokio::sync::RwLock;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::block_source::DaemonBlockSource;
use super::cadence::FixedRateSchedule;
use super::dispatch::PendingPostStore;
#[cfg(all(test, feature = "gf7-hooks"))]
use super::dispatch::{DispatchConfig, DispatchDriver};
use super::offer::SealedBroadcast;
use super::owner_feed::{MakeWorld, OwnerFeed};
use super::pending_file::WalletFilePendingSealStore;
use super::task::{run_pscan_task, PScanConfig, PScanStore};
use crate::engine::drain_assembly::DrainDestination;
use crate::engine::ledger_owner::LedgerHandle;
use crate::engine::owner_world::engine::EngineOwnerWorld;
use crate::engine::owner_world::OwnerWorld;
use crate::engine::pending_post_gate::PendingPostGate;
use crate::engine::sealing_keys::StateWrapKey;
use crate::engine::signer::EngineSignerKind;
use crate::engine::traits::{
    DaemonEngine, EconomicsEngine, LedgerEngine, PendingTxEngine, RefreshEngine,
};
use crate::engine::transaction_submitter::{
    BroadcastSubmitError, BroadcastSubmitter, SubmitSuccess,
};
use crate::engine::Engine;

/// Default wall-clock interval between P-scan sweeps (rule 175: rationale + bounds).
///
/// **Rationale.** The P-scan is a catch-up loop over *final* blocks — its sweep
/// ceiling trails the tip by [`ARCHIVAL_REORG_DEPTH_BLOCKS`] (720 blocks ≈ 24 h at
/// the 120 s block target), so per-block reactivity buys nothing: a new block
/// becomes scannable only ~24 h after it is mined, and only ~0.5 blocks cross the
/// finality horizon per minute. Each sweep catches up to the horizon fully
/// (batched internally), so a 60 s tick keeps the steady-state frontier within one
/// block-target of the horizon while the idle-path cost stays negligible (one
/// `tip_height` RPC per tick). The cadence is **fixed-rate and size-independent**
/// (DQ8): ticks fire on schedule regardless of how much work the previous sweep
/// did, so retirement activity stays invisible on the timing axis.
///
/// **Bounds.** Anything in [10 s, 600 s] is safe: below that only wastes RPC on
/// no-op sweeps (nothing new finalizes that fast); above it the scan still keeps
/// up trivially (each sweep clears the whole backlog) but funding-output discovery
/// and release/retire reconcile latency degrade for no benefit. The value is not
/// embedder-tunable (per `81-no-protocol-knowledge.mdc`); tests inject their own
/// cadence through [`Engine::start_pscan_with`].
///
/// [`ARCHIVAL_REORG_DEPTH_BLOCKS`]: shekyl_archival_retention::ARCHIVAL_REORG_DEPTH_BLOCKS
pub const DEFAULT_PSCAN_CADENCE: Duration = Duration::from_secs(60);

/// Why a P-scan task could not be started. Distinct from [`PScanTaskError`] (the
/// per-sweep, recoverable failures the running loop logs): this is the one-time
/// wiring precondition checked before the spawn.
///
/// [`PScanTaskError`]: super::task::PScanTaskError
#[derive(Debug, thiserror::Error)]
pub enum PScanStartError {
    /// No archival-bond [`StakeEngine`] is running, so there is no persona to scan
    /// as. The stake engine is the `view_sk` vault the scan-step offloads to; with
    /// no vault there is nothing for the P-scan to do.
    ///
    /// [`StakeEngine`]: crate::engine::stake_engine::StakeEngine
    #[error("no archival-bond stake engine is running; nothing to scan as P")]
    NoStakeEngine,
    /// The bond watch recovered a staked slot this session; the persona is
    /// derivable only at open (Model D), so the staking scan can start only
    /// after the wallet is closed and reopened.
    #[error(
        "staking recovered this session: close and reopen the wallet, then the staking scan starts"
    )]
    RecoveredPendingReopen,
    /// A `P`-scan task is already running for this wallet — the single-flight slot
    /// ([`PScanSlot`](super::task::PScanSlot)) is held. Two tasks would race the
    /// read-modify-seal of the same `.wallet.pscan`.
    #[error("a P-scan task is already running for this wallet")]
    AlreadyRunning,
    /// A sealed state could not be loaded. That is a corrupt `.wallet.pscan`
    /// or `.wallet.pending` body, or a nested cursor version inside a seal
    /// whose outer word this build accepts. A `.wallet.pending` of another
    /// version refuses the open itself
    /// ([`OpenError::PendingStakeVersionUnsupported`](crate::engine::error::OpenError::PendingStakeVersionUnsupported)),
    /// so it reaches here only when the file changed under an open wallet. The outer `.wallet.pscan` schema word is
    /// [`StateFileVersionUnsupported`](Self::StateFileVersionUnsupported),
    /// not this variant. Surfaced before the spawn rather than as a silent
    /// task death: the caller learns the firewall scan / dispatch did not
    /// start, instead of a pending post that never dispatches while every
    /// sweep logs a generic retry.
    #[error("loading a sealed P-scan / pending-post state failed: {0}")]
    LoadFailed(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// The `.wallet.pscan` seal's own schema word ([`PSCAN_STATE_BLOCK`]) is
    /// not the one this build reads. The server log prints this error, so
    /// `path` is the seal. The wallet-facing remedy — move that one file
    /// aside and open the wallet again — is the RPC mapping of this variant,
    /// not this text. A nested cursor mismatch stays
    /// [`LoadFailed`](Self::LoadFailed).
    #[error("{path} carries P-scan state version {found}; this build reads version {expected}")]
    StateFileVersionUnsupported {
        /// The scan-state seal's path.
        path: PathBuf,
        /// The version word the file carries.
        found: u32,
        /// `PSCAN_STATE_VERSION` of this build.
        expected: u32,
    },
    /// The wallet is closing: its ledger answers no more questions, so the
    /// scan did not start.
    #[error(transparent)]
    LedgerStopped(crate::engine::ledger_owner::LedgerStopped),
}

/// A running P-scan task: the cancel token plus the spawned task's join handle.
///
/// Unlike `RefreshHandle` there is no completion channel — the P-scan is a
/// perpetual catch-up loop with no terminal summary; it ends only on cancel. The
/// token fires on both [`cancel`](Self::cancel) and `Drop`, so a dropped handle
/// winds the task down rather than leaking it (the `CancellationToken` is `Arc`'d
/// internally, so the task observes the fire even after the handle's clone drops).
pub struct PScanHandle {
    cancel_token: CancellationToken,
    // `Option` so [`shutdown`](Self::shutdown) can take the join handle out for
    // `.await` without moving a field out of a `Drop` type.
    join: Option<JoinHandle<()>>,
}

impl PScanHandle {
    /// Fire the cancel token. Idempotent. The task observes it at the next cadence
    /// tick (or mid-`select!`) and exits after its in-flight sweep.
    pub fn cancel(&self) {
        self.cancel_token.cancel();
    }

    /// Cancel and await the task's exit. Shutdown wind-down: deterministically
    /// observes that the loop has stopped (and released its clone of the engine
    /// arc) before returning — the step that makes a subsequent `Arc::try_unwrap`
    /// → [`Engine::close`](crate::engine::Engine) possible.
    pub async fn shutdown(mut self) {
        self.cancel_token.cancel();
        if let Some(join) = self.join.take() {
            // A `JoinError` here means the task panicked; on shutdown there is
            // nothing to recover, so we observe the result only to retire it.
            let _outcome = join.await;
        }
    }
}

impl Drop for PScanHandle {
    fn drop(&mut self) {
        self.cancel_token.cancel();
    }
}

/// GF-7 sealing-run injection (`ARCHIVAL_BOND_WI4_MEASUREMENT.md` §19.8.1):
/// the recording observer that stamps receipt instants, the seeder that adds
/// the run's synthetic posts at the tip each tick reads, plus — for the
/// §19.8.3 **positive control only** — a [`DispatchConfig`] override
/// (`dispersal_bound = 0`). Every graded row runs with
/// `dispatch_config: None`, i.e. the untouched production config.
///
/// Gated `test` *and* `gf7-hooks` — one layer stronger than the layer-3
/// requirement (production control flow byte-identical with the feature
/// off): even a feature-on **non-test** build carries no sealing seam.
#[cfg(all(test, feature = "gf7-hooks"))]
pub(crate) struct SealingRunOverrides {
    /// The harness-local recording observer (§19.8.1: harness-owned
    /// timestamping, sim-owned judgment).
    pub(crate) observer: Box<dyn shekyl_standoff::gf7::BroadcastTimelineObserver>,
    /// §19.8.3 control 1 only: `Some(config with dispersal_bound = 0)`.
    /// `None` on every graded row — the §19.1 "non-production config does
    /// not satisfy" clause binds the graded rows.
    pub(crate) dispatch_config: Option<DispatchConfig>,
    /// The harness's seeder, called inside each tick's select seal
    /// ([`super::dispatch::SealingSeeder`]).
    pub(crate) seeder: Box<dyn super::dispatch::SealingSeeder>,
}

/// The wallet file and its region-2 key: what sealing and opening the two
/// staking files needs, and all it needs. A holder reads and saves them
/// without the engine's lock.
///
/// The file stays locked to this process while any clone lives, so every
/// holder ends before [`Engine::release`] returns: the scan and cadence tasks
/// before the close takes the engine, the stake actor inside the release.
#[derive(Clone)]
pub(crate) struct SealedFiles {
    file: Arc<WalletFile>,
    key: Arc<StateWrapKey>,
}

impl SealedFiles {
    /// The wallet file and its region-2 key, for the ledger owner's store.
    pub(crate) fn new(file: Arc<WalletFile>, key: Arc<StateWrapKey>) -> Self {
        Self { file, key }
    }

    /// The wallet file.
    pub(crate) fn file(&self) -> &WalletFile {
        &self.file
    }

    /// The region-2 key the state file is sealed under.
    pub(crate) fn key(&self) -> &StateWrapKey {
        &self.key
    }

    /// The pending-post block behind the wallet's one write `gate`. Each call
    /// builds its own stateless store over the same file; the shared gate is
    /// what serializes the writers.
    pub(crate) fn pending_store(
        &self,
        gate: Arc<PendingPostGate>,
    ) -> PendingPostStore<WalletFilePendingSealStore> {
        PendingPostStore::new(WalletFilePendingSealStore::new(self.clone()), gate)
    }

    /// Run `f`, synchronous file work, over the file and its key.
    pub(super) fn run<T>(&self, f: impl FnOnce(&WalletFile, &[u8; 32]) -> T) -> T {
        run_blocking_io(|| f(&self.file, self.key.as_bytes()))
    }
}

/// The production [`PScanStore`], over [`WalletFile::save_pscan_state`] and
/// [`WalletFile::open_pscan_state`] (one owner, one definition).
struct WalletFilePScanStore(SealedFiles);

/// Run a synchronous file-I/O closure off the async executor's critical path.
///
/// [`tokio::task::block_in_place`] yields the worker for the blocking call, but it
/// **panics** on a `current_thread` runtime — and this crate builds those (e.g.
/// [`drive_persistence`](crate::engine::lifecycle), via `Builder::new_current_thread`).
/// So gate on the flavor: yield the worker on a multi-threaded runtime, and call
/// directly on `current_thread` (where there is no sibling worker to free anyway).
/// The P-scan seal/open is small, infrequent file I/O, so the direct-call block on
/// a single-threaded runtime is acceptable; the point is to never *panic*.
fn run_blocking_io<T>(f: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::current().runtime_flavor() {
        tokio::runtime::RuntimeFlavor::MultiThread => tokio::task::block_in_place(f),
        _ => f(),
    }
}

/// Failures of the file-backed store: either the `WalletFile` seal/open layer, or
/// postcard (de)serialization of the [`PScanState`] body.
#[derive(Debug, thiserror::Error)]
pub(crate) enum WalletFilePScanStoreError {
    /// The `.wallet.pscan` seal/open (envelope, atomic write, swap-refusal, I/O).
    #[error("P-scan file: {0}")]
    File(#[from] WalletFileError),
    /// (De)serializing the `PScanState` body across the seal boundary.
    #[error("P-scan state codec: {0}")]
    Codec(WalletLedgerError),
}

/// Map a pscan-store load failure to the start error.
///
/// Only the outer schema word ([`PSCAN_STATE_BLOCK`]) is the stale-file
/// refusal. `path` stays on that error so the server log, which prints the
/// engine error, names the seal. A nested cursor version uses the same
/// [`WalletLedgerError::UnsupportedBlockVersion`] shape with a different
/// block name and stays [`PScanStartError::LoadFailed`], as does a corrupt
/// body or a seal-open failure.
fn pscan_load_failure(err: WalletFilePScanStoreError, path: PathBuf) -> PScanStartError {
    if let WalletFilePScanStoreError::Codec(WalletLedgerError::UnsupportedBlockVersion {
        block,
        file: found,
        binary: expected,
    }) = &err
    {
        if *block == PSCAN_STATE_BLOCK {
            return PScanStartError::StateFileVersionUnsupported {
                path,
                found: *found,
                expected: *expected,
            };
        }
    }
    PScanStartError::LoadFailed(Box::new(err))
}

impl PScanStore for WalletFilePScanStore {
    type Error = WalletFilePScanStoreError;

    fn load(
        &self,
    ) -> impl std::future::Future<Output = Result<Option<PScanState>, Self::Error>> + Send {
        let files = self.0.clone();
        async move {
            let body = files.run(WalletFile::open_pscan_state)?;
            match body {
                Some(b) => Ok(Some(
                    PScanState::from_postcard_bytes(&b)
                        .map_err(WalletFilePScanStoreError::Codec)?,
                )),
                None => Ok(None),
            }
        }
    }

    fn save(
        &self,
        state: &PScanState,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        let files = self.0.clone();
        let body = state.to_postcard_bytes();
        async move {
            let body = body.map_err(WalletFilePScanStoreError::Codec)?;
            files.run(|wf, key| wf.save_pscan_state(key, &body))?;
            Ok(())
        }
    }
}

/// Load the sealed [`PScanState`] for assemble (funding records), reusing the
/// same file-backed store as the pscan task. Fail-closed on corrupt / version
/// mismatch — assemble must not invent an empty funding set over a bad seal.
#[allow(clippy::type_complexity)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "legacy staking: the owner replaced it")
)]
pub(crate) async fn load_pscan_state_for_engine<S, D, L, E, R, P>(
    engine: Arc<RwLock<Engine<S, D, L, E, R, P, WalletFile>>>,
) -> Result<Option<PScanState>, WalletFilePScanStoreError>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    Engine<S, D, L, E, R, P, WalletFile>: Send + Sync,
{
    let files = engine.read().await.sealed_files();
    load_pscan_state(files).await
}

/// [`load_pscan_state_for_engine`] for a holder of the file and its key.
pub(crate) async fn load_pscan_state(
    files: SealedFiles,
) -> Result<Option<PScanState>, WalletFilePScanStoreError> {
    WalletFilePScanStore(files).load().await
}

/// Dispatch a persisted bond transaction through this wallet's operator-owned daemon.
#[cfg_attr(
    not(all(test, feature = "gf7-hooks")),
    expect(
        dead_code,
        reason = "legacy staking: only the gf7 sealing run reaches it"
    )
)]
struct LocalSealedBroadcast<D> {
    daemon: Arc<D>,
}

impl<D: DaemonEngine> SealedBroadcast for LocalSealedBroadcast<D> {
    fn submit_bound(
        &self,
        handoff: crate::engine::transaction_submitter::BoundForSend,
    ) -> impl std::future::Future<Output = Result<SubmitSuccess, BroadcastSubmitError>> + Send {
        let daemon = self.daemon.clone();
        async move {
            let persona = *handoff.persona();
            BroadcastSubmitter::for_wallet(persona, daemon)
                .submit_bound(handoff)
                .await
        }
    }
}

// `private_bounds`: the engine traits are deliberately `pub(crate)` behind the
// `pub` `Engine` (see the `#[allow(private_bounds)]` on the struct itself); every
// engine impl that restates them carries the same allow.
#[allow(private_bounds)]
impl<S, D, L, E, R, P> Engine<S, D, L, E, R, P, WalletFile>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    Self: Send + Sync,
{
    /// The wallet file and its key, for a holder that seals the staking files
    /// without this engine's lock.
    pub(crate) fn sealed_files(&self) -> SealedFiles {
        SealedFiles::new(self.persistence.clone(), self.state_wrap_key.clone())
    }

    /// The pending-post block behind the wallet's one write gate. Each call
    /// builds its own stateless store over the same file; the shared gate is
    /// what serializes the writers.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    pub(crate) fn pending_store(&self) -> PendingPostStore<WalletFilePendingSealStore> {
        self.sealed_files().pending_store(self.pending_gate.clone())
    }
}

// `private_bounds`: as above.
#[allow(private_bounds)]
impl<S, D, E, R, P> Engine<S, D, LedgerHandle, E, R, P, WalletFile>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    Self: Send + Sync,
{
    /// Start the firewalled P-scan **iff this wallet is a staker** — the lifecycle
    /// auto-start call (WI-1, closing 2d-1 SP-5).
    ///
    /// The canonical post-open step: an embedder wraps the opened engine in its
    /// `Arc<RwLock<_>>` and calls this once. A staker wallet (a running
    /// [`StakeEngine`](crate::engine::stake_engine::StakeEngine), i.e. the open
    /// path found `staking_enabled`) gets its P-scan spawned at production
    /// settings; a non-staker gets `Ok(None)` and pays nothing — the "if staker"
    /// gate is this method's job, so the embedder never branches on staking state
    /// itself (per `81-no-protocol-knowledge.mdc`).
    ///
    /// The returned [`PScanHandle`] is embedder-held (see the module docs): call
    /// [`PScanHandle::shutdown`] before `Arc::try_unwrap` →
    /// [`close`](Self::close).
    ///
    /// # Errors
    ///
    /// Everything except the non-staker case propagates from
    /// [`start_pscan`](Self::start_pscan): [`PScanStartError::AlreadyRunning`],
    /// [`PScanStartError::LoadFailed`],
    /// [`PScanStartError::StateFileVersionUnsupported`]. A non-staker is
    /// `Ok(None)`, not an error —
    /// for this call the absent stake engine is the expected quiet path, not a
    /// wiring failure.
    pub async fn start_pscan_if_staker(
        self_arc: Arc<RwLock<Self>>,
    ) -> Result<Option<PScanHandle>, PScanStartError> {
        if self_arc.read().await.stake_handle().is_none() {
            return Ok(None);
        }
        // Benign TOCTOU: the stake engine is set at open and never unset during a
        // session, so a re-check inside `start_pscan` can only agree.
        Self::start_pscan(self_arc).await.map(Some)
    }

    /// Spawn the driving P-scan task at production settings and return a
    /// [`PScanHandle`] to control it — the on-demand entry, mirroring
    /// [`spawn_refresh_producer`](Self::spawn_refresh_producer)'s shape.
    ///
    /// Runs [`PScanConfig::production`] at [`DEFAULT_PSCAN_CADENCE`]; there are no
    /// public tuning knobs (the finality horizon is a consensus constant and the
    /// cadence has a documented default + bounds — nothing an embedder should
    /// choose). Unlike [`start_pscan_if_staker`](Self::start_pscan_if_staker),
    /// calling this on a non-staker is an error
    /// ([`PScanStartError::NoStakeEngine`]): the caller asked for a scan that
    /// cannot exist.
    ///
    /// # Errors
    ///
    /// - [`PScanStartError::NoStakeEngine`] if no stake engine is running.
    /// - [`PScanStartError::AlreadyRunning`] if a P-scan task already holds the
    ///   single-flight slot for this wallet.
    /// - [`PScanStartError::LoadFailed`] if a sealed state cannot be loaded.
    /// - [`PScanStartError::StateFileVersionUnsupported`] if the `.wallet.pscan`
    ///   seal's own schema word is not this build's.
    pub async fn start_pscan(self_arc: Arc<RwLock<Self>>) -> Result<PScanHandle, PScanStartError> {
        Self::start_pscan_with(self_arc, PScanConfig::production(), DEFAULT_PSCAN_CADENCE).await
    }

    /// Spawn the driving P-scan task with explicit `config` + `cadence` — the
    /// injectable seam behind [`start_pscan`](Self::start_pscan), crate-visible
    /// for tests that need a tight cadence or a shallow horizon.
    ///
    /// Wires the verified layer to the live engine: a [`DaemonBlockSource`] over a
    /// clone of the engine's daemon, the
    /// [`StakeEngineHandle`](crate::engine::stake_engine::StakeEngineHandle)
    /// (`view_sk` vault) for the offloaded scan-step, a [`WalletFilePScanStore`]
    /// over the engine's
    /// `WalletFile` + region-2 wrap key, and a [`FixedRateSchedule`] at `cadence`.
    /// The fixed-rate cadence is deliberate (DQ8): a size-independent tick keeps
    /// retirement invisible on the timing axis.
    ///
    /// # Shape
    ///
    /// Takes `Arc<RwLock<Self>>` (a self-arc) rather than `&self`, mirroring
    /// [`spawn_refresh_producer`](Self::spawn_refresh_producer): the spawned task outlives any borrow
    /// at the call site and reaches the live `WalletFile` through the same arc for
    /// each seal.
    ///
    /// # No network I/O in this method
    ///
    /// No network I/O. The scan's saved state is read, and the stake
    /// lifecycle's owner is loaded from the wallet's own files and hosted
    /// (`owner_feed.rs`), so a staking ask made once this returns finds its
    /// owner. The first network call (the tip fetch) happens inside the
    /// spawned task, so an unreachable daemon does not stall the caller's
    /// `start_pscan.await`.
    ///
    /// # Errors
    ///
    /// - [`PScanStartError::NoStakeEngine`] if no stake engine is running.
    /// - [`PScanStartError::AlreadyRunning`] if a P-scan task already holds the
    ///   single-flight slot for this wallet.
    /// - [`PScanStartError::LoadFailed`] if a sealed state cannot be loaded.
    /// - [`PScanStartError::StateFileVersionUnsupported`] if the `.wallet.pscan`
    ///   seal's own schema word is not this build's.
    ///
    /// All per-sweep failures are recoverable and logged by the loop, not here.
    pub(crate) async fn start_pscan_with(
        self_arc: Arc<RwLock<Self>>,
        config: PScanConfig,
        cadence: Duration,
    ) -> Result<PScanHandle, PScanStartError> {
        Self::spawn_pscan(
            self_arc,
            config,
            cadence,
            #[cfg(all(test, feature = "gf7-hooks"))]
            None,
        )
        .await
    }

    /// Spawn the P-scan task pinned to the **production posture**
    /// ([`PScanConfig::production`] + [`DEFAULT_PSCAN_CADENCE`]) with the
    /// GF-7 sealing-run injection applied — the `ARCHIVAL_BOND_WI4_MEASUREMENT.md`
    /// §19.8.1 seam. Deliberately takes **no** `config`/`cadence`: the §19.1
    /// disposition binds the sealing form to the production code path at
    /// production cadence (a harness that injects ticks or a non-production
    /// cadence does not satisfy it), so the posture is unmisusable by
    /// construction here; the only permitted deviation rides
    /// [`SealingRunOverrides::dispatch_config`] (positive control, §19.8.3).
    ///
    /// # Errors
    ///
    /// Same as [`start_pscan_with`](Self::start_pscan_with).
    #[cfg(all(test, feature = "gf7-hooks"))]
    pub(crate) async fn start_pscan_sealing_run(
        self_arc: Arc<RwLock<Self>>,
        overrides: SealingRunOverrides,
    ) -> Result<PScanHandle, PScanStartError> {
        Self::spawn_pscan(
            self_arc,
            PScanConfig::production(),
            DEFAULT_PSCAN_CADENCE,
            Some(overrides),
        )
        .await
    }

    /// The shared spawn body behind [`start_pscan_with`](Self::start_pscan_with)
    /// and the sealing-run entry: all wiring lives here once, so the sealing
    /// form exercises byte-for-byte the production construction (the §19.8.1
    /// requirement) rather than a parallel copy that could drift.
    async fn spawn_pscan(
        self_arc: Arc<RwLock<Self>>,
        config: PScanConfig,
        cadence: Duration,
        #[cfg(all(test, feature = "gf7-hooks"))] sealing: Option<SealingRunOverrides>,
    ) -> Result<PScanHandle, PScanStartError> {
        // Brief read borrow: clone the spawn inputs + claim the single-flight slot.
        // Stake is checked first so a non-staker never claims-then-releases; the
        // slot guard is RAII, so any error below releases it on the early return.
        let (daemon, stake, files, pending_gate, slot_guard, pscan_path, serving_lane) = {
            let g = self_arc.read().await;
            let stake = match g.stake_handle() {
                Some(stake) => stake,
                // `staking_enabled` with no resident actor = the mid-session
                // bond-watch recovery state (rule 82: name the reopen remedy,
                // not a generic "not a staker" over a wallet that just
                // recovered its staking history).
                None if g
                    .ledger
                    .staking_enabled()
                    .await
                    .map_err(PScanStartError::LedgerStopped)? =>
                {
                    return Err(PScanStartError::RecoveredPendingReopen);
                }
                None => return Err(PScanStartError::NoStakeEngine),
            };
            let slot_guard = g
                .open_slots
                .pscan
                .try_claim()
                .ok_or(PScanStartError::AlreadyRunning)?;
            // The per-wallet pending-seal write lock (§3.3): the dispatch driver
            // and the WI-2 assemble path share this one mutex (see the engine
            // field docs), so their two write cadences cannot race.
            // The seal path travels with an outer-version failure so the server
            // log can name the seal. The client name is derived at the RPC
            // boundary.
            let pscan_path = g.persistence().pscan_path().to_path_buf();
            (
                g.daemon().clone(),
                stake,
                g.sealed_files(),
                g.pending_gate.clone(),
                slot_guard,
                pscan_path,
                g.open_slots.serving.clone(),
            )
        };

        let block_source = DaemonBlockSource::new(daemon.clone());
        let store = WalletFilePScanStore(files.clone());

        // Load the scan's seal up front so a corrupt or version-mismatched
        // seal surfaces **here**, loudly: the outer pscan schema word as
        // [`PScanStartError::StateFileVersionUnsupported`], everything else as
        // [`PScanStartError::LoadFailed`], never as a silent per-sweep retry.
        // `slot_guard` drops on any early return here, releasing the slot.
        let initial = store
            .load()
            .await
            .map_err(|e| pscan_load_failure(e, pscan_path))?;

        let schedule = FixedRateSchedule::new(cadence);
        let cancel_token = CancellationToken::new();

        // The GF-7 sealing run measures the dispatch driver it was written
        // against (`ARCHIVAL_BOND_WI4_MEASUREMENT.md` §19.8.1).
        #[cfg(all(test, feature = "gf7-hooks"))]
        if let Some(sealing) = sealing {
            let dispatch = sealing_driver(
                &self_arc,
                daemon,
                files,
                pending_gate,
                serving_lane,
                config,
                cadence,
                sealing,
            );
            let join = tokio::spawn(run_pscan_task(
                block_source,
                stake,
                store,
                schedule,
                config,
                initial,
                dispatch,
                cancel_token.clone(),
                slot_guard,
            ));
            return Ok(PScanHandle {
                cancel_token,
                join: Some(join),
            });
        }
        #[cfg(not(all(test, feature = "gf7-hooks")))]
        let _ = pending_gate;

        // The stake lifecycle's owner is loaded here, from the saved files,
        // and fed at the end of every sweep (`owner_feed.rs`).
        let make_world = {
            let engine = Arc::downgrade(&self_arc);
            let g = self_arc.read().await;
            let services = g.stake_services(&stake);
            let alarms = g.operator_alarms();
            let scan = g.open_slots.pscan.clone();
            let dest = DrainDestination::of_address(&g.primary_address()).map_err(|_| {
                PScanStartError::LoadFailed(
                    "the principal view key does not map to a valid X25519 point".into(),
                )
            })?;
            let make: MakeWorld = Box::new(move || {
                Arc::new(EngineOwnerWorld::new(
                    Arc::clone(&services),
                    Arc::clone(&alarms),
                    dest.clone(),
                    engine.clone(),
                    scan.clone(),
                )) as Arc<dyn OwnerWorld>
            });
            make
        };
        let reorg_depth = self_arc.read().await.file().effective_max_reorg_depth();
        let mut feed = OwnerFeed::new(
            stake.clone(),
            self_arc.read().await.ledger.clone(),
            serving_lane,
            files,
            make_world,
            reorg_depth,
            cadence,
        );
        feed.publish_pending().await;
        feed.load_at_start(initial.as_ref()).await;

        let join = tokio::spawn(run_pscan_task(
            block_source,
            stake,
            store,
            schedule,
            config,
            initial,
            feed,
            cancel_token.clone(),
            slot_guard,
        ));

        Ok(PScanHandle {
            cancel_token,
            join: Some(join),
        })
    }
}

/// The engine the GF-7 sealing run drives.
#[cfg(all(test, feature = "gf7-hooks"))]
type SealingEngine<S, D, E, R, P> = Arc<RwLock<Engine<S, D, LedgerHandle, E, R, P, WalletFile>>>;

/// The GF-7 sealing run's legacy dispatch driver.
#[cfg(all(test, feature = "gf7-hooks"))]
type SealingDriver<S, D, E, R, P> = DispatchDriver<
    WalletFilePendingSealStore,
    LocalSealedBroadcast<D>,
    crate::engine::bond_due::LocalBondSigner<S, D, LedgerHandle, E, R, P>,
>;

/// The GF-7 sealing run's dispatch driver, with its overrides applied
/// (`ARCHIVAL_BOND_WI4_MEASUREMENT.md` §19.8.1): the config (positive control
/// only) and the recording observer and seeder.
#[cfg(all(test, feature = "gf7-hooks"))]
#[allow(clippy::too_many_arguments, private_bounds)] // the driver's parts, as the start held them
fn sealing_driver<S, D, E, R, P>(
    self_arc: &SealingEngine<S, D, E, R, P>,
    daemon: D,
    files: SealedFiles,
    pending_gate: Arc<PendingPostGate>,
    serving_lane: crate::engine::stake_engine::serving::lane::ServingLane,
    config: PScanConfig,
    cadence: Duration,
    sealing: SealingRunOverrides,
) -> SealingDriver<S, D, E, R, P>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    Engine<S, D, LedgerHandle, E, R, P, WalletFile>: Send + Sync,
{
    let broadcast = LocalSealedBroadcast {
        daemon: Arc::new(daemon),
    };
    let dispatch_config = DispatchConfig {
        reorg_depth: config.reorg_depth,
        ..DispatchConfig::production(cadence)
    };
    let dispatch_config = sealing.dispatch_config.unwrap_or(dispatch_config);
    let signer = crate::engine::bond_due::LocalBondSigner::new(self_arc.clone(), serving_lane);
    let mut dispatch = DispatchDriver::new(
        WalletFilePendingSealStore::new(files),
        broadcast,
        signer,
        dispatch_config,
        pending_gate,
    );
    dispatch.set_observer(sealing.observer);
    dispatch.set_seeder(sealing.seeder);
    dispatch
}

#[cfg(test)]
#[path = "start_tests.rs"]
mod tests;
