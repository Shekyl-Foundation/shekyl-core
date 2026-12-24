// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The synchronous refresh, `Engine::refresh` / `refresh_with`: test-only.
//!
//! The cadence driver's sync leg is the wallet's only scanner
//! (`ENGINE_CADENCE_DRIVER.md` §3 leg 7), and this entry point claims no
//! slot, so a production caller would be a second scanner. It stays to
//! drive the merge-retry orchestration its tests pin
//! (`refresh_driver_tests.rs`).

use tokio_util::sync::CancellationToken;
use tracing::debug;

use super::{
    summarize, LedgerSnapshot, MergeRetry, RefreshOptions, RefreshPhase, RefreshProgress,
    RefreshSummary,
};
use crate::engine::error::RefreshError;
use crate::engine::ledger_owner::{LedgerHandle, MergeSeal, SealedLedger};
use crate::engine::signer::EngineSignerKind;
use crate::engine::traits::{DaemonEngine, RefreshEngine};
use crate::engine::Engine;
use crate::scan::ScanResult;

// Specialized to `LedgerHandle`, as `start_refresh` is (`driver.rs`): the
// merge needs the M3b engine post-pass under the merge guard.
#[allow(private_bounds)]
impl<
        S: EngineSignerKind,
        D: DaemonEngine,
        E: crate::engine::traits::EconomicsEngine,
        R: RefreshEngine + crate::engine::scan_floor::ScanStartFloorProvider,
        P: crate::engine::traits::PendingTxEngine,
    > Engine<S, D, LedgerHandle, E, R, P>
{
    /// Drive a refresh against the configured daemon: pull a snapshot
    /// of the wallet's ledger, ask the producer to scan
    /// `synced_height + 1 .. daemon_tip + 1`, and merge the result
    /// back under `&mut self`. Retries on snapshot-race
    /// (`RefreshError::ConcurrentMutation`) up to `opts.max_retries`
    /// times before surfacing the last race. `MalformedScanResult` is
    /// terminal — re-running the scan would re-encounter the same
    /// producer-contract violation, so the caller is informed
    /// immediately.
    ///
    /// Test-only: the cadence driver's sync leg is the wallet's only
    /// scanner (`ENGINE_CADENCE_DRIVER.md` §3 leg 7), and this entry point
    /// claims no slot, so a production caller would be a second scanner.
    /// It stays to drive the merge-retry orchestration its tests pin.
    ///
    /// # Why synchronous, why a runtime handle
    ///
    /// `Engine::refresh` takes `&self`: the wallet state lives in its
    /// ledger owner ([`LedgerHandle`]), and the merge is a message to it,
    /// so the merge needs no exclusive borrow on the outer engine. The
    /// signature
    /// stays synchronous: an `async fn refresh(&self, …)` would mean
    /// callers could `await` other futures across a refresh in
    /// progress, complicating cancellation and cooperative scheduling
    /// without a corresponding design win for the sync entry point.
    ///
    /// Instead, the synchronous entry point takes a
    /// [`tokio::runtime::Handle`] and runs the producer's async work via
    /// [`Handle::block_on`](tokio::runtime::Handle::block_on). This means
    /// **`refresh` must not be called from inside an async context on the
    /// same runtime** — `block_on` panics in that case. Async callers
    /// (`tokio::spawn_blocking`, dedicated worker thread, branch-2's
    /// `RefreshHandle`) drive `refresh` from a sync context; the JSON-RPC
    /// server's RPC handler is the typical example via `spawn_blocking`.
    ///
    /// Branch 2 lands `RefreshHandle`, which spawns a producer-driven
    /// loop on the caller's runtime and exposes cancellation +
    /// progress channels. `Engine::refresh` (this method) remains the
    /// underlying primitive.
    ///
    /// # Errors
    ///
    /// - [`RefreshError::ConcurrentMutation`] — `opts.max_retries`
    ///   exhausted on snapshot races.
    /// - [`RefreshError::MalformedScanResult`] — producer-contract
    ///   violation; not retried.
    /// - [`RefreshError::Cancelled`] — surfaced when the producer is
    ///   driven through [`Engine::start_refresh`]'s cancel-on-drop
    ///   [`RefreshHandle`]. The synchronous [`Engine::refresh`]
    ///   signature itself never returns this variant in V3.0+: by
    ///   design, the sync path uses an internal token that never
    ///   fires. Cooperative cancellation is the async surface's
    ///   responsibility, not the sync surface's. See the
    ///   *Cancellation contract* section below.
    /// - [`RefreshError::Io`] — daemon RPC budget exhausted, or
    ///   scanner rejected a block as structurally invalid.
    ///
    /// # Cancellation contract (long-term, not transitional)
    ///
    /// The synchronous signature does **not** take a cancellation
    /// token, and the split between the sync and async surfaces is
    /// pinned for the lifetime of `Engine`:
    ///
    /// - **Sync path ([`Engine::refresh`], this method):**
    ///   cancel-internal. The token is created fresh per call and
    ///   never fires. Callers driving this from a sync context (CLI,
    ///   JSON-RPC handler running under `spawn_blocking`) accept that
    ///   they wait for the producer to settle naturally — typically
    ///   at the next scanner block boundary in the underlying loop.
    /// - **Async path ([`Engine::start_refresh`] returning
    ///   [`RefreshHandle`]):** the cancellation surface. The handle's
    ///   `cancel()` method and cancel-on-drop `Drop` impl fire the
    ///   shared [`CancellationToken`] that the producer observes at
    ///   every await point and at the four documented checkpoints in
    ///   `run_refresh_task`.
    ///
    /// This is a deliberate split, not a TBD. Threading a token
    /// argument into the sync signature would push cancellation
    /// plumbing into every caller for no design win — the async
    /// surface already exists for any caller that needs cooperative
    /// shutdown. The two surfaces compose: the async handle drives
    /// the producer directly, and the sync method drives the same
    /// producer behind an inert internal token. Both share one
    /// implementation; they differ only in who owns the token.
    pub(crate) fn refresh(
        &self,
        opts: &RefreshOptions,
        runtime: &tokio::runtime::Handle,
    ) -> Result<RefreshSummary, RefreshError> {
        let floor = self.refresh.scan_start_floor();
        runtime.block_on(crate::engine::scan_floor::prepare_refresh(
            &self.ledger,
            &self.daemon,
            floor,
        ))?;
        // Producer dispatch via the [`RefreshEngine`] trait surface
        // (`R: RefreshEngine`, default `LocalRefresh`). The trait
        // implementor owns scanner construction, daemon-tip read,
        // per-block fetch + retry, per-block progress emission, and
        // the producer-side cancellation checkpoints; the sync
        // `Engine::refresh` surface only drives the
        // snapshot-merge-with-retry orchestration around it.
        //
        // The sync path's cancellation token is created fresh per
        // call and never fires — see the function rustdoc's
        // "Cancellation contract" section: the async surface
        // ([`Engine::start_refresh`]) is the cancellation surface,
        // not this one.
        //
        // Producer observability: the sync path does not expose a
        // [`DiagnosticSink`] to its callers, so the producer's
        // diagnostic stream is discarded via [`NoopDiagnosticSink`].
        // Callers that want producer-side observability use the async
        // path, which routes through [`TracingDiagnosticSink`] in
        // `run_refresh_task`.
        let cancel = CancellationToken::new();
        let sink = crate::engine::diagnostics::NoopDiagnosticSink::new();

        // Throwaway progress channel: the sync path has no
        // subscriber, but the trait surface requires a
        // `watch::Sender<RefreshProgress>` to emit per-block updates
        // into. Constructed once per call and dropped at the end of
        // the closure scope; the receiver immediately drops as well,
        // so the producer's `progress.send(...)` calls are no-ops
        // (best-effort sends to a no-subscriber watch channel
        // silently succeed by replacing the buffered latest value).
        let (progress_tx, _progress_rx) = tokio::sync::watch::channel(RefreshProgress::phase_only(
            None,
            0,
            0,
            RefreshPhase::Scanning,
        ));

        self.refresh_with(opts, |_attempt, snapshot| {
            let mut result = runtime
                .block_on(self.refresh.produce_scan_result(
                    snapshot.clone(),
                    &self.daemon,
                    opts.clone(),
                    cancel.clone(),
                    progress_tx.clone(),
                    &sink,
                ))
                .map_err(Into::<RefreshError>::into)?;
            // CT-5a §3.2 (R1-Q2): feed the curve tree this result's range
            // before `refresh_with` merges it (ack-before-commit, O2).
            // Cursor-driven + idempotent, so re-running it on a retried
            // attempt is safe. Mirrors the async `run_refresh_task` path,
            // including the in-place rebuild and retry on a poisoned client.
            runtime.block_on(self.ingest_scan_result_with_recovery(&mut result))?;
            Ok(result)
        })
    }

    /// Snapshot-merge-with-retry driver, generic over the producer.
    ///
    /// Factored out of [`Engine::refresh`] so integration tests can
    /// exercise the loop's retry / classification behaviour without
    /// standing up a real RPC fixture: the scripted producer just
    /// returns canned `ScanResult` / `RefreshError` values per
    /// attempt. Production callers go through [`Engine::refresh`],
    /// which builds the live producer closure (daemon RPC + scanner)
    /// and forwards into here.
    ///
    /// The closure receives `(attempt, &snapshot)`. `attempt` is
    /// 1-indexed and matches the value the loop will record into
    /// [`RefreshSummary::merge_attempts`] if the merge that follows
    /// succeeds. `snapshot` is freshly captured each attempt — the
    /// retry loop's contract is that every attempt produces against
    /// a snapshot that was current at the start of that attempt.
    ///
    /// # Error semantics
    ///
    /// - Producer returns `Err(_)` → propagate immediately. The
    ///   producer's only `ConcurrentMutation` source is the merge,
    ///   which runs inside this loop, so producer-side `Err` values
    ///   are by construction non-race terminal failures.
    /// - Merge returns `Err(ConcurrentMutation { … })` → retry up to
    ///   `opts.max_retries` more times; on exhaustion, surface the
    ///   last observed `ConcurrentMutation`.
    /// - Merge returns `Err(MalformedScanResult { … })` or any other
    ///   `RefreshError` → propagate immediately.
    pub(crate) fn refresh_with<F>(
        &self,
        opts: &RefreshOptions,
        mut produce: F,
    ) -> Result<RefreshSummary, RefreshError>
    where
        F: FnMut(u32, &LedgerSnapshot) -> Result<ScanResult, RefreshError>,
    {
        let mut retry = MergeRetry::new(opts);

        // The first attempt always runs. After a snapshot race,
        // `MergeRetry::after_race` is `Some(next)` while extra
        // retries remain and `None` when this race exhausted the
        // budget — so exhaustion always has a race in hand.
        loop {
            let attempt = retry.attempt();
            // The snapshot is a question to the ledger owner, asked on the
            // owner's own runtime (this entry point is synchronous).
            let snapshot = self.ledger.snapshot_now();
            let result = produce(attempt, &snapshot)?;
            let summary = summarize(&result, retry.attempt_nz());

            match merge_blocking(self.apply_scan_result(result)) {
                Ok(seal) => {
                    // The chunk's save, as the sync leg makes it
                    // (`ChunkSave::write`): a failed save leaves the merge
                    // in memory for the next save.
                    if let Err(error) = seal.and_then(SealedLedger::write) {
                        debug!(%error, "Engine::refresh: the merged chunk was not saved");
                    }
                    return Ok(summary);
                }
                Err(RefreshError::ConcurrentMutation { expected, result }) => {
                    debug!(
                        attempt,
                        max_retries = opts.max_retries,
                        expected = expected.to_raw(),
                        result = result.to_raw(),
                        "Engine::refresh: snapshot race, retrying with fresh snapshot",
                    );
                    match retry.after_race() {
                        Some(next) => {
                            retry = next;
                            continue;
                        }
                        None => {
                            return Err(RefreshError::ConcurrentMutation { expected, result });
                        }
                    }
                }
                Err(other) => return Err(other),
            }
        }
    }
}

/// Drive the merge message to its answer from this synchronous entry point.
/// The owner answers on its own runtime, so a throwaway current-thread
/// runtime only has to wait for the reply. Callers are plain `#[test]`
/// threads (or `Engine::refresh`'s, which holds no runtime context).
fn merge_blocking(
    merge: impl std::future::Future<Output = Result<MergeSeal, RefreshError>>,
) -> Result<MergeSeal, RefreshError> {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a current-thread runtime builds")
        .block_on(merge)
}
