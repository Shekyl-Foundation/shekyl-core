// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Leg 7, sync: the wallet's only scanner (`ENGINE_CADENCE_DRIVER.md` §3
//! leg 7).
//!
//! The scan runs on a task of the leg's own, its runner, as the body-store
//! leg's passes do: a wallet opened months behind must not hold the other
//! legs behind its catch-up, and the driver awaits each leg's fire in turn.
//! `fire` hands the runner the new tip through the engine's
//! [`SyncPort`] and returns.
//!
//! The runner wakes for a chain advance, a client's refresh or the gate's
//! wait (a pass to a tip), or a rescan. A pass scans chunk by chunk, each
//! merged and saved before the next (`refresh/task.rs`); requests that
//! arrive while it runs fold into the next pass. A rescan asked for during
//! a pass stops it at its next chunk boundary, keeping what it scanned,
//! and runs next: the reset, then a pass from the wallet's floor.
//!
//! Closing stops the runner: the leg's teardown cancels the pass in flight
//! and waits until the runner has dropped the engine, so the embedder's
//! `Arc::try_unwrap → close` never meets a pass, and the chunks the pass
//! finished are saved. A runner that panics is this crate's bug: the next
//! advance re-raises its panic from `fire`, so the driver parks the leg as
//! it parks any leg whose fire panics, and every request waiting on it ends
//! as stopped rather than waiting for a pass that will not come.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use shekyl_engine_file::WalletFile;
use shekyl_operator_alarm::WatchedRows;
use shekyl_types::ChainCount;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::{CadenceLeg, WeakEngine};
use crate::engine::error::RefreshError;
use crate::engine::refresh::{RefreshOptions, RefreshSummary};
use crate::engine::scan_floor::ScanStartFloorProvider;
use crate::engine::signer::EngineSignerKind;
use crate::engine::sync::{PassReport, RescanFailure, RescanReport, SyncPort, Work};
use crate::engine::traits::{DaemonEngine, EconomicsEngine, PendingTxEngine, RefreshEngine};
use crate::engine::{Engine, LocalLedger};

/// The sync leg: the port it serves, and its runner.
pub(crate) struct SyncLeg {
    port: SyncPort,
    stop: CancellationToken,
    /// `None` once a finished runner has been taken by `fire`.
    runner: Option<JoinHandle<()>>,
}

impl SyncLeg {
    /// The production leg over `engine`, serving `port` (the engine's own).
    pub(crate) fn new<S, D, E, R, P>(
        engine: WeakEngine<S, D, LocalLedger, E, R, P, WalletFile>,
        port: SyncPort,
    ) -> Self
    where
        S: EngineSignerKind + Send + Sync + 'static,
        D: DaemonEngine,
        E: EconomicsEngine,
        R: RefreshEngine + ScanStartFloorProvider,
        P: PendingTxEngine,
        Engine<S, D, LocalLedger, E, R, P, WalletFile>: Send + Sync + 'static,
    {
        port.attach();
        let stop = CancellationToken::new();
        let runner = tokio::spawn(run(engine, port.clone(), stop.clone()));
        Self {
            port,
            stop,
            runner: Some(runner),
        }
    }
}

impl CadenceLeg for SyncLeg {
    fn name(&self) -> &'static str {
        "sync"
    }

    fn park_conditions(&self) -> WatchedRows {
        WatchedRows::NONE
    }

    fn fire(&mut self, tip: u64) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        // The tip the driver polled is the daemon's block count
        // (`DaemonHealth::height`), the unit the port's targets are in.
        self.port.advance(ChainCount::from_raw(tip));
        let finished = self
            .runner
            .as_ref()
            .is_some_and(JoinHandle::is_finished)
            .then(|| self.runner.take())
            .flatten();
        Box::pin(async move {
            if let Some(runner) = finished {
                if let Err(e) = runner.await {
                    if e.is_panic() {
                        std::panic::resume_unwind(e.into_panic());
                    }
                }
            }
        })
    }

    fn teardown(self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        let Self { port, stop, runner } = *self;
        Box::pin(async move {
            stop.cancel();
            if let Some(runner) = runner {
                // The runner's exit is all that is waited for; a panic was
                // already reported on the advance that found it finished.
                let _exited = runner.await;
            }
            port.detach();
        })
    }
}

/// Marks the port stopped however the runner ends, a panic included, so no
/// request waits on a runner that is gone.
struct DetachOnExit(SyncPort);

impl Drop for DetachOnExit {
    fn drop(&mut self) {
        self.0.detach();
    }
}

/// How one pass ended, as the runner needs to know it.
enum PassEnd {
    /// The pass ran to its end, or failed.
    Done(Result<RefreshSummary, Arc<RefreshError>>),
    /// A rescan is waiting; the pass stopped at a chunk boundary.
    Interrupted(RefreshSummary),
    /// The leg is stopping, or the wallet has closed.
    Stopped,
}

async fn run<S, D, E, R, P>(
    engine: WeakEngine<S, D, LocalLedger, E, R, P, WalletFile>,
    port: SyncPort,
    stop: CancellationToken,
) where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    E: EconomicsEngine,
    R: RefreshEngine + ScanStartFloorProvider,
    P: PendingTxEngine,
    Engine<S, D, LocalLedger, E, R, P, WalletFile>: Send + Sync + 'static,
{
    let _detach = DetachOnExit(port.clone());
    // A pass interrupted for a rescan leaves work waiting: take it at once.
    let mut ready = false;
    loop {
        if !ready {
            tokio::select! {
                biased;
                () = stop.cancelled() => return,
                () = port.woken() => {}
            }
        }
        ready = false;
        let work = port.take_work();
        if work.rescan {
            if !rescan(&engine, &port, &stop, work).await {
                return;
            }
            continue;
        }
        // A wake with no tip to reach: a request raced a pass that already
        // took it.
        if work.target.is_none() {
            continue;
        }
        match pass(&engine, &port, &stop, work.target, true).await {
            PassEnd::Done(outcome) => port.publish_pass(PassReport {
                covers: work.covers,
                outcome,
            }),
            // The requests this pass took are served by the rescan's pass,
            // whose report covers every request issued before it starts.
            PassEnd::Interrupted(_) => ready = true,
            PassEnd::Stopped => return,
        }
    }
}

/// One pass to `target` (the node's height when the pass starts, for
/// `None`). `interruptible`: a rescan asked for during the pass stops it at
/// its next chunk boundary. A rescan's own pass is not interruptible; a
/// second rescan asked for during it runs after it.
async fn pass<S, D, E, R, P>(
    engine: &WeakEngine<S, D, LocalLedger, E, R, P, WalletFile>,
    port: &SyncPort,
    stop: &CancellationToken,
    target: Option<ChainCount>,
    interruptible: bool,
) -> PassEnd
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    E: EconomicsEngine,
    R: RefreshEngine + ScanStartFloorProvider,
    P: PendingTxEngine,
    Engine<S, D, LocalLedger, E, R, P, WalletFile>: Send + Sync + 'static,
{
    let Some(shared) = engine.upgrade() else {
        return PassEnd::Stopped;
    };
    port.pass_started();
    let opts = RefreshOptions {
        target,
        ..RefreshOptions::default()
    };
    let handle = match Engine::start_refresh(shared, opts).await {
        Ok(handle) => handle,
        Err(e) => return PassEnd::Done(Err(Arc::new(e))),
    };
    let cancel = handle.canceller();
    let boundary = handle.boundary_stop();
    let join = handle.join();
    tokio::pin!(join);
    let rescan_asked = port.rescan_waiting();
    tokio::pin!(rescan_asked);
    let mut watching_rescan = interruptible;
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => {
                cancel.cancel();
                // The pass ends at its next checkpoint; the chunks it
                // finished are already saved.
                let _ended = (&mut join).await;
                return PassEnd::Stopped;
            }
            outcome = &mut join => {
                return match outcome {
                    Ok(summary) if boundary.is_cancelled() => PassEnd::Interrupted(summary),
                    Err(RefreshError::Cancelled) if stop.is_cancelled() => PassEnd::Stopped,
                    other => PassEnd::Done(other.map_err(Arc::new)),
                };
            }
            () = &mut rescan_asked, if watching_rescan => {
                boundary.cancel();
                watching_rescan = false;
            }
        }
    }
}

/// Run a rescan: the reset with its refusals, then a pass from the floor.
/// Returns `false` when the leg is stopping.
async fn rescan<S, D, E, R, P>(
    engine: &WeakEngine<S, D, LocalLedger, E, R, P, WalletFile>,
    port: &SyncPort,
    stop: &CancellationToken,
    work: Work,
) -> bool
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    E: EconomicsEngine,
    R: RefreshEngine + ScanStartFloorProvider,
    P: PendingTxEngine,
    Engine<S, D, LocalLedger, E, R, P, WalletFile>: Send + Sync + 'static,
{
    let Some(shared) = engine.upgrade() else {
        return false;
    };
    let reset = Engine::reset_for_rescan(&shared).await;
    drop(shared);
    if let Err(e) = reset {
        // Nothing was reset. The rescan's waiters hear why; the pass
        // requests this work took still need their pass.
        port.publish_rescan(RescanReport {
            covers: work.covers,
            outcome: Err(RescanFailure::RefusedAtReset(Arc::new(e))),
        });
        return match pass(engine, port, stop, work.target, true).await {
            PassEnd::Done(outcome) => {
                port.publish_pass(PassReport {
                    covers: work.covers,
                    outcome,
                });
                true
            }
            PassEnd::Interrupted(_) => {
                // Another rescan is waiting; the next loop runs it, and its
                // pass serves these requests.
                port.wake_runner();
                true
            }
            PassEnd::Stopped => false,
        };
    }
    match pass(engine, port, stop, work.target, false).await {
        PassEnd::Done(outcome) => {
            port.publish_rescan(RescanReport {
                covers: work.covers,
                outcome: outcome.clone().map_err(RescanFailure::AfterReset),
            });
            port.publish_pass(PassReport {
                covers: work.covers,
                outcome,
            });
            true
        }
        PassEnd::Interrupted(summary) => {
            // Unreachable: the rescan's pass does not watch for a rescan.
            // Report what it did rather than leave its waiters hanging.
            port.publish_rescan(RescanReport {
                covers: work.covers,
                outcome: Ok(summary.clone()),
            });
            port.publish_pass(PassReport {
                covers: work.covers,
                outcome: Ok(summary),
            });
            true
        }
        PassEnd::Stopped => {
            // The reset is durable and the scan after it did not finish:
            // say so, so the wallet's emptied history is not reported as
            // untouched.
            port.publish_rescan(RescanReport {
                covers: work.covers,
                outcome: Err(RescanFailure::AfterReset(Arc::new(RefreshError::Cancelled))),
            });
            false
        }
    }
}

#[cfg(test)]
#[path = "sync_leg_tests.rs"]
mod tests;
