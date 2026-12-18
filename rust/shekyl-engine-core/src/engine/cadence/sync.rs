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
//! wait (a pass to a tip), or a rescan. A pass scans chunk by chunk. Each
//! chunk is one produce and one merge (`refresh/task.rs`); this leg saves
//! it before the next. Requests that arrive while it runs fold into the
//! next pass. A rescan asked for during a pass stops it before the next
//! chunk, keeping what it scanned, and runs next: the reset, then a pass
//! from the wallet's floor.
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
use std::time::Instant;

use shekyl_engine_file::{StateWrite, WalletFile};
use shekyl_operator_alarm::WatchedRows;
use shekyl_types::ChainCount;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::{CadenceLeg, WeakEngine};
use crate::engine::error::RefreshError;
use crate::engine::refresh::{RefreshOptions, RefreshSummary, ScannedChunk};
use crate::engine::scan_floor::ScanStartFloorProvider;
use crate::engine::signer::EngineSignerKind;
use crate::engine::sync::{
    scanned_count, PassReport, RescanFailure, RescanReport, SyncPort, Work, SCAN_CHUNK_BLOCKS,
};
use crate::engine::traits::ledger::LedgerEngine;
use crate::engine::traits::{DaemonEngine, EconomicsEngine, PendingTxEngine, RefreshEngine};
use crate::engine::{Engine, LocalLedger};

/// The engine the sync leg follows, shared the way a pass holds it.
type SharedPass<S, D, E, R, P> =
    Arc<tokio::sync::RwLock<Engine<S, D, LocalLedger, E, R, P, WalletFile>>>;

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
/// `None`). `interruptible`: a rescan asked for during the pass stops it
/// before the next chunk. A rescan's own pass is not interruptible; a
/// second rescan asked for during it runs after it.
///
/// Each chunk is one [`Engine::spawn_refresh_producer`] held under the pass's single
/// claim of the scan slot. The chunk merges, then this saves it, and only
/// then does the next chunk start. A stop or a rescan does not cut a chunk
/// that has already merged: that chunk is saved.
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
    let slot = {
        let engine = shared.read().await;
        engine.scanner.slot().try_claim()
    };
    let Some(slot) = slot else {
        return PassEnd::Done(Err(Arc::new(RefreshError::AlreadyRunning)));
    };
    // One claim for the whole pass. Each chunk's task holds a clone, and
    // this one outlives the last chunk, so nothing else scans between them.
    let slot = Arc::new(slot);
    port.pass_started();
    let target = match target {
        Some(target) => target,
        None => {
            let daemon = shared.read().await.daemon.clone();
            match daemon.get_height().await {
                Ok(count) => count,
                Err(e) => return PassEnd::Done(Err(Arc::new(RefreshError::Io(e.into())))),
            }
        }
    };
    let opts = RefreshOptions {
        chunk: Some(SCAN_CHUNK_BLOCKS),
        ..RefreshOptions::default()
    };
    let mut so_far: Option<RefreshSummary> = None;
    loop {
        if stop.is_cancelled() {
            return PassEnd::Stopped;
        }
        let synced_height = shared.read().await.ledger.synced_height();
        let handle = Engine::spawn_refresh_producer(
            Arc::clone(&shared),
            opts.clone(),
            Arc::clone(&slot),
            synced_height,
        );
        let cancel = handle.canceller();
        let join = handle.finish();
        tokio::pin!(join);
        let (outcome, stopping) = tokio::select! {
            biased;
            () = stop.cancelled() => {
                cancel.cancel();
                ((&mut join).await, true)
            }
            outcome = &mut join => (outcome, stop.is_cancelled()),
        };
        // A stop ends the pass. A chunk that already merged is saved first:
        // the merge is durable in memory, and the close keeps it.
        if stopping {
            if let Ok(chunk) = outcome {
                commit_chunk(&shared, port, chunk).await;
            }
            return PassEnd::Stopped;
        }
        let chunk = match outcome {
            Ok(chunk) => chunk,
            Err(error) => return PassEnd::Done(Err(Arc::new(error))),
        };
        let (summary, advanced) = commit_chunk(&shared, port, chunk).await;
        let summary = match so_far.take() {
            Some(mut earlier) => {
                earlier.absorb(summary);
                earlier
            }
            None => summary,
        };
        // A rescan asked for during this chunk wins over reaching the tip:
        // the rescan's own pass is what serves the requests this one took.
        if interruptible && port.rescan_asked() {
            return PassEnd::Interrupted(summary);
        }
        let reached = {
            let engine = shared.read().await;
            scanned_count(engine.ledger.synced_height()) >= target
        };
        // A chunk that scanned nothing and rewound nothing ends the pass
        // short of its target: the node's chain is shorter than the target
        // now, and another chunk would scan nothing again.
        if reached || !advanced {
            return PassEnd::Done(Ok(summary));
        }
        so_far = Some(summary);
    }
}

/// Save a merged chunk and tell the port when it moved the wallet.
async fn commit_chunk<S, D, E, R, P>(
    shared: &SharedPass<S, D, E, R, P>,
    port: &SyncPort,
    chunk: ScannedChunk,
) -> (RefreshSummary, bool)
where
    S: EngineSignerKind,
    D: DaemonEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
{
    let saved = save_scanned_chunk(shared).await;
    log_chunk(&chunk, &saved);
    let advanced = chunk.summary.blocks_processed > 0 || chunk.summary.reorg.is_some();
    if advanced {
        port.chunk_merged();
    }
    (chunk.summary, advanced)
}

/// What became of a merged chunk's save.
enum ChunkSave {
    /// This save wrote it, in this long.
    Written(std::time::Duration),
    /// A save made after this one was sealed is already on disk, and holds
    /// the chunk with whatever that save added.
    Superseded,
    /// Not on disk, for this reason. What a chunk adds is re-derivable from
    /// the chain, so it stays in memory and the next save (the next chunk's,
    /// or the close's, which reports its own failure) writes it.
    Failed(String),
}

/// Save the chunk that just merged, without holding the engine lock across
/// the disk write. The seal reads the ledger and the keys-file cache; the
/// write borrows neither, so a send may save its record while this one is
/// on its way to the disk. The wallet file keeps the later of the two
/// ([`StateWrite::Superseded`]).
async fn save_scanned_chunk<S, D, E, R, P>(shared: &SharedPass<S, D, E, R, P>) -> ChunkSave
where
    S: EngineSignerKind,
    D: DaemonEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
{
    let sealed = {
        let engine = shared.read().await;
        let ledger = engine.ledger.read();
        engine
            .persistence
            .seal_ledger(engine.state_wrap_key().as_bytes(), &ledger.ledger)
    };
    let sealed = match sealed {
        Ok(sealed) => sealed,
        Err(error) => return ChunkSave::Failed(error.to_string()),
    };
    let started = Instant::now();
    match tokio::task::spawn_blocking(move || sealed.write()).await {
        Ok(Ok(StateWrite::Written(_))) => ChunkSave::Written(started.elapsed()),
        Ok(Ok(StateWrite::Superseded)) => ChunkSave::Superseded,
        Ok(Err(error)) => ChunkSave::Failed(error.to_string()),
        Err(error) => ChunkSave::Failed(error.to_string()),
    }
}

/// One line a chunk, with its stage times. The floor measurement reads
/// "a scanned chunk is saved", so only a chunk this leg wrote says that and
/// carries a save time.
fn log_chunk(chunk: &ScannedChunk, save: &ChunkSave) {
    let blocks = chunk.summary.blocks_processed;
    let transfers = chunk.summary.transfers_detected;
    let scan_ms = chunk.scan.as_millis();
    let ingest_ms = chunk.ingest.as_millis();
    let merge_ms = chunk.merge.as_millis();
    match save {
        ChunkSave::Written(took) => tracing::info!(
            blocks,
            transfers,
            scan_ms,
            ingest_ms,
            merge_ms,
            save_ms = took.as_millis(),
            "a scanned chunk is saved",
        ),
        ChunkSave::Superseded => tracing::info!(
            blocks,
            transfers,
            scan_ms,
            ingest_ms,
            merge_ms,
            "a scanned chunk is on disk in a later save",
        ),
        ChunkSave::Failed(error) => tracing::warn!(
            blocks,
            transfers,
            scan_ms,
            ingest_ms,
            merge_ms,
            %error,
            "a scanned chunk was not saved; it stays in memory and the next save writes it",
        ),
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
