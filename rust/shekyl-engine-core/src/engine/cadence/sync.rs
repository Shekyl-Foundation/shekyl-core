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
use std::sync::{Arc, Weak};

use shekyl_engine_file::WalletFile;
use shekyl_operator_alarm::WatchedRows;
use shekyl_types::{BlockHash, ChainCount};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::{CadenceLeg, ObservedTop, WeakEngine};
use crate::engine::error::RefreshError;
use crate::engine::refresh::{ChunkSave, RefreshOptions, RefreshSummary, ScannedChunk};
use crate::engine::scan_floor::ScanStartFloorProvider;
use crate::engine::signer::EngineSignerKind;
use crate::engine::sync::{
    scanned_count, PassReport, RescanFailure, RescanReport, SyncPort, Work, SCAN_CHUNK_BLOCKS,
};
use crate::engine::traits::{DaemonEngine, EconomicsEngine, PendingTxEngine, RefreshEngine};
use crate::engine::{Engine, LedgerHandle};

/// The ledger's stamp: the count of blocks it has scanned and the hash it
/// recorded for the last of them.
type LedgerStamp = (ChainCount, Option<BlockHash>);

/// Reads the ledger's stamp, or `None` when the wallet has closed or has
/// scanned nothing.
type StampRead =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Option<LedgerStamp>> + Send>> + Send + Sync>;

/// The sync leg: the port it serves, its runner, and the read of the
/// ledger's stamp it checks a synchronized daemon's top against.
pub(crate) struct SyncLeg {
    port: SyncPort,
    stop: CancellationToken,
    /// `None` once a finished runner has been taken by `fire`.
    runner: Option<JoinHandle<()>>,
    stamp: StampRead,
}

/// Whether a ledger stamped `stamp` is off a synchronized daemon's `top`
/// (rule 48): ahead of it, or at its count with another block at the top.
///
/// A ledger behind the top is not off it. The driver replaces its accepted
/// count when a synchronized poll is shorter (`step_accepted_count`), so
/// the next taller count is an advance and that advance scans the rest.
/// A ledger with nothing scanned has no stamp, and a daemon with no blocks
/// has no top to follow.
pub(crate) fn ledger_off_the_top(stamp: Option<LedgerStamp>, top: ObservedTop) -> bool {
    let Some((count, hash)) = stamp else {
        return false;
    };
    let daemon = ChainCount::from_raw(top.count);
    if daemon == ChainCount::ZERO {
        return false;
    }
    count > daemon || (count == daemon && hash != Some(top.top_hash))
}

impl SyncLeg {
    /// The production leg over `engine`, serving `port` (the engine's own).
    pub(crate) fn new<S, D, E, R, P>(
        engine: WeakEngine<S, D, LedgerHandle, E, R, P, WalletFile>,
        port: SyncPort,
    ) -> Self
    where
        S: EngineSignerKind + Send + Sync + 'static,
        D: DaemonEngine,
        E: EconomicsEngine,
        R: RefreshEngine + ScanStartFloorProvider,
        P: PendingTxEngine,
        Engine<S, D, LedgerHandle, E, R, P, WalletFile>: Send + Sync + 'static,
    {
        port.attach();
        let stop = CancellationToken::new();
        let reader = Weak::clone(&engine);
        let stamp: StampRead = Arc::new(move || {
            let engine = Weak::clone(&reader);
            Box::pin(async move {
                // The engine is let go before the ledger owner is asked:
                // nothing holds the engine across an await.
                let ledger = engine.upgrade()?.read().await.ledger.clone();
                let snapshot = ledger.snapshot().await.ok()?;
                let synced = snapshot.synced_height?;
                Some((scanned_count(Some(synced)), snapshot.block_hash_at(synced)))
            })
        });
        let runner = tokio::spawn(run(engine, port.clone(), stop.clone()));
        Self {
            port,
            stop,
            runner: Some(runner),
            stamp,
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

    /// The ledger's stamp is read at every such poll, in memory, and a pass
    /// is asked for only while the ledger is off the top
    /// ([`ledger_off_the_top`]). The pass reads the daemon's top again, from
    /// a synchronized reply, and rewinds to the fork. A pass that declines
    /// (the daemon stopped being synchronized, or moved between its reply
    /// and the block read) leaves the ledger off the top, so the next poll
    /// asks again.
    fn follow_top(
        &mut self,
        top: ObservedTop,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + Send + 'static>>> {
        let stamp = Arc::clone(&self.stamp);
        let port = self.port.clone();
        Some(Box::pin(async move {
            if ledger_off_the_top(stamp().await, top) {
                port.advance(ChainCount::from_raw(top.count));
            }
        }))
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
        let Self {
            port, stop, runner, ..
        } = *self;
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
    engine: WeakEngine<S, D, LedgerHandle, E, R, P, WalletFile>,
    port: SyncPort,
    stop: CancellationToken,
) where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    E: EconomicsEngine,
    R: RefreshEngine + ScanStartFloorProvider,
    P: PendingTxEngine,
    Engine<S, D, LedgerHandle, E, R, P, WalletFile>: Send + Sync + 'static,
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
    engine: &WeakEngine<S, D, LedgerHandle, E, R, P, WalletFile>,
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
    Engine<S, D, LedgerHandle, E, R, P, WalletFile>: Send + Sync + 'static,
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
        let ledger = shared.read().await.ledger.clone();
        let Ok(synced_height) = ledger.synced_height().await else {
            return PassEnd::Stopped;
        };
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
                commit_chunk(port, chunk);
            }
            return PassEnd::Stopped;
        }
        let chunk = match outcome {
            Ok(chunk) => chunk,
            Err(error) => return PassEnd::Done(Err(Arc::new(error))),
        };
        let (summary, advanced) = commit_chunk(port, chunk);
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
        let Ok(synced) = ledger.synced_height().await else {
            return PassEnd::Stopped;
        };
        let reached = scanned_count(synced) >= target;
        // A chunk that scanned nothing and rewound nothing ends the pass
        // short of its target: the node's chain is shorter than the target
        // now, and another chunk would scan nothing again.
        if reached || !advanced {
            return PassEnd::Done(Ok(summary));
        }
        so_far = Some(summary);
    }
}

/// Log a merged chunk with its save (the refresh task wrote it,
/// [`ChunkSave::write`]) and tell the port when it moved the wallet.
fn commit_chunk(port: &SyncPort, chunk: ScannedChunk) -> (RefreshSummary, bool) {
    log_chunk(&chunk);
    let advanced = chunk.summary.blocks_processed > 0 || chunk.summary.reorg.is_some();
    if advanced {
        port.chunk_merged();
    }
    (chunk.summary, advanced)
}

/// One line a chunk, with its stage times. The floor measurement reads
/// "a scanned chunk is saved", so only a chunk this leg wrote says that and
/// carries a save time.
fn log_chunk(chunk: &ScannedChunk) {
    let blocks = chunk.summary.blocks_processed;
    let transfers = chunk.summary.transfers_detected;
    let scan_ms = chunk.scan.as_millis();
    let ingest_ms = chunk.ingest.as_millis();
    let merge_ms = chunk.merge.as_millis();
    match &chunk.save {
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
    engine: &WeakEngine<S, D, LedgerHandle, E, R, P, WalletFile>,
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
    Engine<S, D, LedgerHandle, E, R, P, WalletFile>: Send + Sync + 'static,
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
