// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Leg 2 (`ENGINE_CADENCE_DRIVER.md` §3): serving liveness.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Weak};

use shekyl_engine_file::WalletFile;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::super::signer::EngineSignerKind;
use super::super::stake_engine::serving::ServingStartError;
use super::super::stake_engine::{PSlot, ServingNow};
use super::super::traits::{
    DaemonEngine, EconomicsEngine, LedgerEngine, PendingTxEngine, RefreshEngine,
};
use super::super::Engine;
use shekyl_types::ChainCount;

use super::{CadenceLeg, ServingSlot, WeakEngine};

/// Predicate — **"a serving obligation exists AND the serving task is not
/// live"** — evaluated every fire, and on every change of the slot the
/// wallet serves; when it holds, one [`Engine::start_serving_if_staker`]
/// attempt. A live task whose persona no longer serves is stopped first
/// (`SINGLE_STAKE_ENTRY.md` SV-Q4). A persona's onion comes up when it
/// begins serving, at its due: the change wakes the leg's watcher, which
/// does not wait for a chain advance, so the post that waits on the onion
/// keeps the reference its sign gave it.
/// Self-arming: no unregister, no session state, so one condition covers
/// both the start that failed and the serving that started and later died
/// (a Tor drop, a task panic, a lost descriptor). A failed start is retried
/// on the next chain advance (≥ block cadence), so a broken Tor config gets
/// no retry storm.
///
/// The *obligation* half of the predicate lives inside
/// `start_serving_if_staker` itself — a non-staker and an idle staker
/// return `Ok(None)` without claiming the serving slot — so the leg's own
/// check is *liveness* and *whose*: a parked handle whose task still runs
/// ([`super::super::stake_engine::serving::ServingHandle::is_live`]) for the
/// persona that serves is a no-op fire.
///
/// [`ServingStartError::AlreadyRunning`] is a no-op, not a failure. The
/// engine's serving slot guard is the single-flight arbiter between this
/// leg and the embedder's own start (open, restore); the production
/// schedule's first tick is immediate, so the race is real: losing it means
/// the other starter won or is mid-start, and its handle reaches this
/// driver via [`super::CadenceHandle::adopt_serving`].
pub(super) struct ServingLivenessLeg<S, D, L, E, R, P>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
{
    pub(super) engine: WeakEngine<S, D, L, E, R, P, WalletFile>,
    /// The serving host's options, threaded from the embedder at
    /// driver start (`into_shared` / `start_cadence`).
    pub(super) options: crate::ServingOptions,
    pub(super) slot: ServingSlot,
    /// One reconcile at a time, between a fire and the watcher: two starts
    /// racing would each read the slot empty.
    pub(super) turn: Arc<tokio::sync::Mutex<()>>,
    /// The task that reconciles on each change of the serving slot, for the
    /// stake engine it subscribed to. A fire subscribes again once it has
    /// ended (the wallet reopened, or none was resident).
    pub(super) watcher: Arc<std::sync::Mutex<Option<ServingWatcher>>>,
}

/// The serving-slot watcher a fire spawned, and the token that stops it
/// between reconciles.
pub(super) struct ServingWatcher {
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl<S, D, L, E, R, P> CadenceLeg for ServingLivenessLeg<S, D, L, E, R, P>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    Engine<S, D, L, E, R, P, WalletFile>: Send + Sync + 'static,
{
    fn name(&self) -> &'static str {
        "serving-liveness"
    }

    fn park_conditions(&self) -> shekyl_operator_alarm::WatchedRows {
        // The serving rows are the serving task's to report, on the
        // engine's board, under the task's own guard and its probes'; this
        // leg only restarts the task, so it watches no row to park.
        shekyl_operator_alarm::WatchedRows::NONE
    }

    fn fire(&mut self, _count: ChainCount) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        let weak = Weak::clone(&self.engine);
        let options = self.options.clone();
        let slot = Arc::clone(&self.slot);
        let turn = Arc::clone(&self.turn);
        let watcher = Arc::clone(&self.watcher);
        Box::pin(async move {
            // Subscribed before the reconcile, so a change made while it
            // runs reaches the watcher rather than waiting for a block.
            let changes = subscribe_unless_watching(&weak, &watcher).await;
            {
                let _turn = turn.lock().await;
                reconcile(&weak, &options, &slot).await;
            }
            if let Some(changes) = changes {
                let cancel = CancellationToken::new();
                let task = tokio::spawn(watch_serving(
                    changes,
                    cancel.clone(),
                    weak,
                    options,
                    slot,
                    turn,
                ));
                *watcher.lock().expect("serving watcher lock") =
                    Some(ServingWatcher { cancel, task });
            }
        })
    }

    fn teardown(self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        Box::pin(async move {
            // The watcher stops first, and is awaited: a start it has in
            // flight finishes and parks its handle, which the stop below
            // then takes. Aborting it would leave that host running.
            let watching = self.watcher.lock().expect("serving watcher lock").take();
            if let Some(watching) = watching {
                watching.cancel.cancel();
                if let Err(e) = watching.task.await {
                    tracing::warn!(error = %e, "serving-liveness leg: the serving-slot watcher failed");
                }
            }
            let handle = self.slot.lock().expect("serving slot lock").take();
            if let Some(handle) = handle {
                // Awaited: the host stops tor before its listener, and this
                // completing is what lets the embedder's shutdown sequence
                // stop the P-scan only after the advertisement is gone.
                handle.shutdown().await;
            }
        })
    }
}

/// A receiver of the serving slot's changes, unless a watcher still runs or
/// no stake engine is resident.
async fn subscribe_unless_watching<S, D, L, E, R, P>(
    weak: &WeakEngine<S, D, L, E, R, P, WalletFile>,
    watcher: &std::sync::Mutex<Option<ServingWatcher>>,
) -> Option<tokio::sync::watch::Receiver<Option<PSlot>>>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    Engine<S, D, L, E, R, P, WalletFile>: Send + Sync + 'static,
{
    let watching = watcher
        .lock()
        .expect("serving watcher lock")
        .as_ref()
        .is_some_and(|w| !w.task.is_finished());
    if watching {
        return None;
    }
    let engine = weak.upgrade()?;
    let stake = { engine.read().await.stake_handle() }?;
    stake.serving_changes().await.ok()
}

/// Reconcile on each change of the serving slot until cancelled or the
/// stake engine stops.
async fn watch_serving<S, D, L, E, R, P>(
    mut changes: tokio::sync::watch::Receiver<Option<PSlot>>,
    cancel: CancellationToken,
    weak: WeakEngine<S, D, L, E, R, P, WalletFile>,
    options: crate::ServingOptions,
    slot: ServingSlot,
    turn: Arc<tokio::sync::Mutex<()>>,
) where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    Engine<S, D, L, E, R, P, WalletFile>: Send + Sync + 'static,
{
    loop {
        tokio::select! {
            () = cancel.cancelled() => return,
            changed = changes.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
        let _turn = turn.lock().await;
        reconcile(&weak, &options, &slot).await;
    }
}

/// One evaluation of the predicate: reap a dead host, stop one whose persona
/// no longer serves, and start the one that serves now, if any.
async fn reconcile<S, D, L, E, R, P>(
    weak: &WeakEngine<S, D, L, E, R, P, WalletFile>,
    options: &crate::ServingOptions,
    slot: &ServingSlot,
) where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    Engine<S, D, L, E, R, P, WalletFile>: Send + Sync + 'static,
{
    // Liveness under a brief lock: a live task is checked against
    // the serving persona below; a dead one is taken out for
    // reaping. The `.await`s below run with the guard released.
    let (dead, live_slot) = {
        let mut held = slot.lock().expect("serving slot lock");
        match held.as_ref() {
            Some(handle) if handle.is_live() => (None, Some(handle.p_slot())),
            Some(_) => (held.take(), None),
            None => (None, None),
        }
    };
    if let Some(dead) = dead {
        // The task has already exited; this observes the exit (and
        // with it the engine slot guard's release) deterministically
        // before the restart below re-claims it.
        dead.shutdown().await;
    }
    let Some(engine) = weak.upgrade() else {
        return;
    };
    if let Some(live_slot) = live_slot {
        // At most one persona serves (`SINGLE_STAKE_ENTRY.md` SV-Q4):
        // a live host whose persona no longer serves (its plan
        // ended, or it was withdrawn) is stopped, and the start below
        // brings up the one that serves now, if any. A stake engine
        // that cannot answer keeps the host: stopping it on a failed
        // read would drop a persona that still owes its service.
        //
        // A saved stop is read first, and alone: a stopped persona's host
        // goes down whether or not the stake engine answers, because the
        // stop is durable and `unstake` has promised the shutdown (SV-Q5).
        let (stake, ledger) = {
            let guard = engine.read().await;
            (guard.stake_handle(), guard.ledger.clone())
        };
        // A closing wallet takes its host down with it.
        let Ok(stopped) = ledger.stopped_slots().await else {
            return;
        };
        let stopped = stopped.contains(&live_slot.index());
        if !stopped {
            let Some(stake) = stake else {
                return;
            };
            // With no owner hosted, who serves is not known, and that is
            // no reason to stop a host either: the owner's loading wakes
            // this leg again.
            let serving = match stake.active_persona().await {
                Ok(ServingNow::Persona(identity)) => Some(identity.p_slot),
                Ok(ServingNow::NoPersona) => None,
                Ok(ServingNow::NotKnown) | Err(_) => return,
            };
            if serving == Some(live_slot) {
                return;
            }
        }
        let stopped = {
            let mut held = slot.lock().expect("serving slot lock");
            if held.as_ref().is_some_and(|h| h.p_slot() == live_slot) {
                held.take()
            } else {
                None
            }
        };
        let Some(stopped) = stopped else {
            return;
        };
        stopped.shutdown().await;
    }
    match Engine::start_serving_if_staker(engine, options).await {
        Ok(Some(handle)) => {
            *slot.lock().expect("serving slot lock") = Some(handle);
        }
        // `Ok(None)`: no obligation — a non-staker, or a staker with
        // no serving persona; the predicate simply does not hold this
        // tick. `AlreadyRunning`: the embedder's own start is in
        // flight or won; its handle arrives via `adopt_serving`.
        Ok(None) | Err(ServingStartError::AlreadyRunning) => {}
        Err(e) => {
            // Named rather than silent (rule 82); the leg retries on
            // the next chain advance. Until a task starts, the
            // serving rows on the engine's board stay as they were
            // last reported, never armed: a task that never started
            // never armed them.
            tracing::warn!(
                error = %e,
                "serving-liveness leg: start attempt failed; \
                 retrying on the next chain advance"
            );
        }
    }
}

#[cfg(test)]
#[path = "serving_liveness_tests.rs"]
mod serving_liveness_tests;
