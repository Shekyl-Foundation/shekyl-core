// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Sync and async [`Engine`] refresh entry points.
//!
//! One `impl` — `start_refresh` / `spawn_refresh_producer` take the
//! `LocalLedger` specialization (the M3b merge post-pass needs
//! `view_secret`; FOLLOWUPS P1). The synchronous `refresh` /
//! `refresh_with` are test-only, in `sync_driver.rs`.

use std::sync::Arc;

use tokio_util::sync::CancellationToken;

use super::{RefreshHandle, RefreshOptions, RefreshPhase, RefreshProgress, SlotGuard};
#[cfg(test)]
use crate::engine::error::RefreshError;
use crate::engine::local_ledger::LocalLedger;
use crate::engine::signer::EngineSignerKind;
#[cfg(test)]
use crate::engine::traits::LedgerEngine;
use crate::engine::traits::{DaemonEngine, RefreshEngine};
use crate::engine::Engine;

// `D: DaemonEngine` private-bound: see the rationale on the
// `pub struct Engine` definition in `engine/mod.rs`.
// Specialized to `LocalLedger` because both the async producer
// ([`super::task::run_refresh_task`]) and the sync
// [`Engine::apply_scan_result`] merge need the M3b engine post-pass
// under the merge guard (FOLLOWUPS P1). The snapshot read still
// dispatches through [`crate::engine::traits::LedgerEngine`]; the merge cannot — the trait
// implementor has no `view_secret`.
#[allow(private_bounds)]
impl<
        S: EngineSignerKind,
        D: DaemonEngine,
        E: crate::engine::traits::EconomicsEngine,
        R: RefreshEngine + crate::engine::scan_floor::ScanStartFloorProvider,
        P: crate::engine::traits::PendingTxEngine,
    > Engine<S, D, LocalLedger, E, R, P>
{
    /// Spawn an async refresh task and return a [`RefreshHandle`]
    /// for observing and controlling it.
    ///
    /// One produce to the node's tip, for tests that scan without the sync
    /// leg. Production scans through the leg, which claims the slot for the
    /// whole pass and calls [`Self::spawn_refresh_producer`] once a chunk.
    ///
    /// The handle exposes a [`tokio::sync::watch`] receiver for
    /// progress updates, an `async fn join` future for the terminal
    /// `Result<RefreshSummary, RefreshError>`, an explicit
    /// [`RefreshHandle::cancel`] hook, and cancel-on-drop semantics.
    /// Single-flight is enforced by the engine's `RefreshSlot`:
    /// concurrent calls return [`RefreshError::AlreadyRunning`].
    ///
    /// # Shape
    ///
    /// Takes `Arc<RwLock<Self>>` (a "self-arc") rather than `&self`
    /// or `&mut self` because the spawned producer task needs to
    /// outlive any borrow of `Engine<S>` taken at the call site —
    /// the task acquires the read lock per-attempt for snapshot,
    /// drops it across the network-bound scan, then takes the write
    /// lock briefly for the merge. The shared-handle parameter shape
    /// is transitional infrastructure; at Stage 4 it becomes
    /// `actor.ask(StartRefresh { opts }).send().await?`. See the
    /// `Path B engine binary boundary as pure message-passing`
    /// decision-log entry (2026-04-27).
    ///
    /// # No I/O in this method
    ///
    /// `start_refresh` does not call the daemon, does not scan, and
    /// does not lock for longer than the slot-claim. The first
    /// network call (`daemon.get_height` for tip) happens inside the
    /// spawned producer task, so a slow or unreachable daemon does
    /// not stall slot claim or the caller's `start_refresh.await`.
    ///
    /// # Errors
    ///
    /// - [`RefreshError::AlreadyRunning`] if another refresh is
    ///   already in flight (slot was already claimed). All other
    ///   `RefreshError` variants are surfaced via
    ///   [`RefreshHandle::join`], not from this method.
    ///
    /// # Trait bounds
    ///
    /// `Engine<S>: Send + Sync` (and `S: Send + Sync + 'static`) is
    /// required for the `Arc<RwLock<Engine<S>>>` to cross the
    /// `tokio::spawn` boundary into the producer task. The bound is
    /// surfaced here at the API rather than at the spawn site so
    /// violations show up at a callable signature.
    #[cfg(test)]
    pub(crate) async fn start_refresh(
        self_arc: std::sync::Arc<tokio::sync::RwLock<Self>>,
        opts: RefreshOptions,
    ) -> Result<RefreshHandle, RefreshError>
    where
        S: EngineSignerKind + Send + Sync + 'static,
        Self: Send + Sync,
    {
        // Brief shared read borrow to clone the slot **and** capture
        // the wallet's current `synced_height`. The slot is its own
        // `Arc<AtomicBool>`, independent of the engine's RwLock, so
        // the read borrow only lives long enough to copy out the
        // values needed to seed the refresh task. CAS happens after
        // the borrow drops.
        //
        // `synced_height` is captured here (rather than re-read
        // inside the producer's first attempt) so the watch
        // channel's seed value matches the wallet baseline that the
        // contract on `RefreshProgress::height` promises: "on
        // initial publish this is `synced_height` itself." A caller
        // that does `progress().borrow()` before the producer
        // emits its first per-attempt `Scanning` update sees an
        // accurate baseline rather than a misleading `height: 0`.
        let (slot, synced_height) = {
            let engine = self_arc.read().await;
            (engine.scanner.slot(), engine.ledger.synced_height())
        };
        let slot_guard = slot.try_claim().ok_or(RefreshError::AlreadyRunning)?;

        Ok(Self::spawn_refresh_producer(
            self_arc,
            opts,
            Arc::new(slot_guard),
            synced_height,
        ))
    }

    /// Spawn the refresh producer task and assemble its [`RefreshHandle`].
    ///
    /// The sync leg calls it once a chunk; the test-only `start_refresh` and
    /// `start_rescan` call it too. All run the **same** producer over the
    /// **same** single-flight slot, so they are one implementation rather
    /// than three that drift. Only the state each hands the producer differs
    /// — rescan empties the scan-derived ledger first (see
    /// `engine/rescan.rs`).
    ///
    /// Takes the already-claimed [`SlotGuard`], shared: the task holds it until
    /// it winds down, and the slot is free when the last holder drops it. The
    /// sync leg keeps its own clone for the whole pass, so nothing else scans
    /// between two chunks.
    ///
    /// `synced_height` seeds the progress watch channel with the wallet
    /// baseline that [`RefreshProgress::height`]'s contract promises ("on
    /// initial publish this is `synced_height` itself"), so a caller that
    /// reads `progress().borrow()` before the producer's first per-attempt
    /// update sees a real baseline (`None` for a wallet with nothing
    /// scanned).
    pub(crate) fn spawn_refresh_producer(
        self_arc: std::sync::Arc<tokio::sync::RwLock<Self>>,
        opts: RefreshOptions,
        slot_guard: Arc<SlotGuard>,
        synced_height: Option<shekyl_types::BlockHeight>,
    ) -> RefreshHandle
    where
        S: EngineSignerKind + Send + Sync + 'static,
        Self: Send + Sync,
    {
        // Channels:
        // - `progress`: watch (latest-only); seeded with the
        //   wallet's current `synced_height` so the first
        //   `progress().borrow()` returns a usable baseline before
        //   the producer publishes its first per-attempt update.
        //   `blocks_processed` and `blocks_total` are zero because
        //   no work has been done on this attempt yet; the producer
        //   re-bases `blocks_total` against `daemon_tip` before any
        //   per-block emission begins.
        // - `completion`: oneshot for the terminal
        //   `RefreshSummary` / `RefreshError`. `RefreshHandle::join`
        //   awaits this.
        let (progress_tx, progress_rx) = tokio::sync::watch::channel(RefreshProgress::phase_only(
            synced_height,
            0,
            0,
            RefreshPhase::Scanning,
        ));
        let (completion_tx, completion_rx) = tokio::sync::oneshot::channel();
        let cancel_token = CancellationToken::new();

        let task_cancel = cancel_token.clone();
        // `self_arc` and `progress_tx` both move into the task. The producer
        // is the sole progress `Sender`; the handle keeps only a `Receiver`,
        // so when the task exits its `Sender` drops and downstream
        // `Receiver::changed().await` returns `Err(_)` to signal "no more
        // progress." Taking the arc by value (rather than cloning a borrow)
        // makes the handoff explicit: after this call the caller has no
        // engine reference left to accidentally use.
        let producer_join = tokio::spawn(super::task::run_refresh_task(
            self_arc,
            opts.clone(),
            task_cancel,
            progress_tx,
            completion_tx,
            slot_guard,
        ));

        RefreshHandle::from_parts(
            completion_rx,
            cancel_token,
            progress_rx,
            producer_join,
            opts,
        )
    }
}
