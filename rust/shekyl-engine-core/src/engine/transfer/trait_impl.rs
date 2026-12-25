// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! [`PendingTxEngine`] and [`WatchdogHost`] implementations.

use std::collections::HashSet;
use std::future::Future;
use std::num::NonZeroUsize;

use shekyl_curve_tree::{BlockHash, BlockHeight, CurveTreeRoot, ReferenceBlock};

use super::super::curve_tree_actor::CurveTreeHandleError;

use super::super::diagnostics::{
    emit_pending_tx_diagnostic, DiscardReason, PendingTxDiagnostic, WatchdogAlarmReason,
};
use super::super::error::{PendingTxError, SendError, SignerError, SubmitError};
use super::super::fee_estimator::FeeEstimator;
use super::super::fee_snapshot::FeeSnapshotSource;
use super::super::held_sends::UnheldSend;
use super::super::output_selector::OutputSelector;
use super::super::pending::{
    OutstandingReservations, PendingTx, ReservationId, SubmitReceipt, TxHash, TxRequest,
};
use super::super::signer::{Signer, TransferSigningContext};
use super::super::signing_assembly::assemble_tx_to_sign;
use super::super::spend_readiness::{unserved, Unserved};
use super::super::submit_lifecycle::{HeldSendFact, HostAnswer, ReleasePersistence, WatchdogHost};
use super::super::submit_watchdog::HeldSubmit;
use super::super::traits::{PendingTxEngine, WipeMark};
use super::super::transaction_submitter::TransactionSubmitter;
use super::engine::{BuildSelected, LocalPendingTx};
use super::reservation_cleanup::BuildReservationCleanup;
use super::support::{
    build_error_kind, emit_build_failed, fail_build_after_attempted,
    map_curve_tree_handle_error_for_send, map_fee_estimator_error, map_signer_error, sign_fault_of,
    TreeSpendGate,
};
use super::types::{HeldInput, RescanRequest};

// ============================================================================
// PendingTxEngine impl
// ============================================================================

/// The §5.3 submit-lifecycle driver reaches the wallet through this
/// narrow object-safe surface rather than the five-parameter
/// `LocalPendingTx` generic (`DAEMON_SUBMIT_VERDICT.md` §5.3). The ledger
/// reads and the release are questions to the ledger owner
/// ([`super::super::ledger_spend`]); the session's sets live under this
/// engine's lock; `emit` routes through the diagnostic sink.
#[allow(private_bounds)]
impl<S, O, F, FS, TS> WatchdogHost for LocalPendingTx<S, O, F, FS, TS>
where
    S: Signer,
    O: OutputSelector,
    F: FeeEstimator,
    FS: FeeSnapshotSource,
    TS: TransactionSubmitter,
{
    fn held_submits(&self) -> HostAnswer<'_, Vec<HeldSubmit>> {
        Box::pin(self.ledger.held_submits())
    }

    fn synced_height(&self) -> HostAnswer<'_, Option<BlockHeight>> {
        Box::pin(self.ledger.synced_height())
    }

    fn block_hash_at(&self, height: BlockHeight) -> HostAnswer<'_, Option<BlockHash>> {
        Box::pin(async move { Ok(self.ledger.snapshot().await?.block_hash_at(height)) })
    }

    fn held_bytes_for(&self, tx_hash: &TxHash) -> HostAnswer<'_, Option<Vec<u8>>> {
        Box::pin(self.ledger.held_bytes(*tx_hash))
    }

    fn unheld_send(&self, tx_hash: &TxHash) -> HostAnswer<'_, UnheldSend> {
        Box::pin(self.ledger.unheld_send(*tx_hash))
    }

    fn stop_resubmits(&self, tx_hash: TxHash) -> bool {
        self.state
            .lock()
            .expect("pending-tx state lock poisoned")
            .resubmits_stopped
            .insert(tx_hash)
    }

    fn resubmits_stopped(&self, tx_hash: &TxHash) -> bool {
        self.state
            .lock()
            .expect("pending-tx state lock poisoned")
            .resubmits_stopped
            .contains(tx_hash)
    }

    fn prune_settled_send_bytes(&self) -> HostAnswer<'_, ()> {
        Box::pin(self.ledger.prune_settled_send_bytes())
    }

    fn dispatched_this_session(&self, tx_hash: &TxHash) -> bool {
        LocalPendingTx::dispatched_this_session(self, tx_hash)
    }

    fn latch_alarm(&self, tx_hash: TxHash, reason: WatchdogAlarmReason) -> bool {
        let mut state = self.state.lock().expect("pending-tx state lock poisoned");
        match state.raised_alarms.entry(tx_hash) {
            std::collections::hash_map::Entry::Occupied(_) => false,
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(reason);
                true
            }
        }
    }

    fn release_alarms(&self, live: &HashSet<TxHash>) {
        let mut state = self.state.lock().expect("pending-tx state lock poisoned");
        state
            .raised_alarms
            .retain(|tx_hash, _| live.contains(tx_hash));
        state
            .resubmits_stopped
            .retain(|tx_hash| live.contains(tx_hash));
    }

    fn clear_alarm(&self, tx_hash: &TxHash) {
        self.state
            .lock()
            .expect("pending-tx state lock poisoned")
            .raised_alarms
            .remove(tx_hash);
    }

    fn drain_rescan_queue(&self) -> Vec<RescanRequest> {
        LocalPendingTx::drain_rescan_queue(self)
    }

    fn release_awaiting_confirmation(
        &self,
        tx_hashes: &HashSet<TxHash>,
    ) -> HostAnswer<'_, ReleasePersistence> {
        // The confirmed-absent verdict releases the F14 locks ONLY. It
        // deliberately does NOT touch the WI-RPC-3 retention record:
        // the release trigger — a terminal reject when the held bytes
        // are re-offered to the wallet's own daemon — is a *local
        // relay verdict* (fee policy, an unmapped reject cause), not a
        // proof of network-wide absence. Remote pools can still carry
        // and mine the tx, and a deleted secret would permanently
        // disable the OUTBOUND proof for a payment that late-settles.
        // The record stays on its `pending_tx_hashes` reference:
        // re-confirmation retires it through the reconciler like any
        // pending tx, and a truly-dead tx leaves a bounded
        // safe-direction residue — the retention policy's deliberate
        // trade (`docs/api/wallet_rpc.yaml` OUTBOUND PREREQUISITE
        // death rule).
        //
        // The release frees inputs a new send can select, so the owner
        // saves it in the same step. [`commit_release`] restores the whole
        // row when the rename does not land.
        Box::pin(self.ledger.release_awaiting(tx_hashes.clone()))
    }

    fn held_send_facts(&self) -> HostAnswer<'_, Vec<HeldSendFact>> {
        Box::pin(async move {
            // The journal's rows from the owner, then this session's half
            // under this engine's lock: no lock is held across the question.
            let rows = self.ledger.held_rows().await?;
            let state = self.state.lock().expect("pending-tx state lock poisoned");
            Ok(rows
                .into_iter()
                .map(|row| HeldSendFact {
                    tx_hash: row.tx_hash,
                    sent_height: row.sent_height,
                    has_bytes: row.has_bytes,
                    dispatched_this_session: state.dispatched_this_session.contains(&row.tx_hash),
                    resubmits_stopped: state.resubmits_stopped.contains(&row.tx_hash),
                    latched: state.raised_alarms.get(&row.tx_hash).copied(),
                })
                .collect())
        })
    }

    fn adopt_into_session(&self, tx_hash: TxHash) {
        LocalPendingTx::adopt_into_session(self, tx_hash);
        self.clear_alarm(&tx_hash);
        self.state
            .lock()
            .expect("pending-tx state lock poisoned")
            .resubmits_stopped
            .remove(&tx_hash);
    }

    fn emit(&self, event: PendingTxDiagnostic) {
        emit_pending_tx_diagnostic(self.sink.as_ref(), event);
    }
}

impl<S, O, F, FS, TS> PendingTxEngine for LocalPendingTx<S, O, F, FS, TS>
where
    S: Signer,
    O: OutputSelector,
    F: FeeEstimator,
    FS: FeeSnapshotSource,
    TS: TransactionSubmitter,
{
    async fn build(&self, request: TxRequest) -> Result<PendingTx, SendError> {
        // A payment spends the wallet's own outputs.
        let source = shekyl_engine_state::KeySet::Principal;
        // Refusals that need the wallet's network but no daemon and no
        // permit run first. An empty list, an address that cannot be
        // paid, or an unechoable rid is a malformed request
        // (`TxRequest::check_recipients`), and a tripped
        // F28/F37 loop breaker exists precisely to refuse *fast*
        // (§2.5 — the alarm was raised at trip time and only operator
        // acknowledgment re-enables building). Queueing either behind a
        // concurrent build's `AssembleTx` round-trip would make the
        // breaker cost a full build's latency per refused attempt, and
        // would make the sync `Engine::build_pending_tx` wrapper report
        // permit contention (`BuildInvariant`) instead of the real error.
        if let Err(err) = request.check_recipients(self.network) {
            emit_pending_tx_diagnostic(
                self.sink.as_ref(),
                PendingTxDiagnostic::BuildFailed {
                    kind: build_error_kind(&err),
                },
            );
            return Err(err);
        }

        {
            let tripped = self
                .state
                .lock()
                .map_err(|_| SendError::BuildInvariant {
                    reason: "pending-tx state lock poisoned",
                })?
                .loop_breaker
                .tripped();
            if let Some(kind) = tripped {
                let err = SendError::SubmitLoopBreakerTripped { kind };
                emit_build_failed(self.sink.as_ref(), &err);
                return Err(err);
            }
        }

        // W-B step 1: serialize the rest of the build on the
        // engine-owned permit — held from here through selection, the
        // `AssembleTx` round-trip, and the `consumer_held` commit that
        // finishes this method, then released when this future returns
        // (or on drop if it is cancelled after acquiring; a cancel while
        // still parked on `acquire` holds nothing to release). The
        // permit does **not** span any post-return caller work on the
        // returned `PendingTx` handle; that is the consumer's
        // reservation lifecycle (`submit` / `discard`), which takes the
        // same permit at its own `AssembleTx` site
        // (`reanchor_consumer_held`). One membership round-trip at a
        // time regardless of how many shared borrows the embedder hands
        // out, so relaxing the Engine surface to `&self` changed no
        // network observable.
        //
        // The permit is never closed (no `Semaphore::close` call site);
        // a closed permit is an invariant break, not a domain error.
        let _build_permit = self
            .build_permit
            .acquire()
            .await
            .expect("build permit is never closed");

        let fee_snapshot = self.fee_snapshot_source.fetch().await.map_err(|err| {
            fail_build_after_attempted(self.sink.as_ref(), map_fee_estimator_error(&err))
        })?;
        // CT-5 §3.2.1 D1/D3, `CA-7`: read what the curve tree can serve,
        // the heights its ring anchors and the outputs it holds resolved, in one actor
        // round-trip *before* the synchronous selection. This is the only
        // `.await` the gate needs — `build_assemble_sync` then runs entirely
        // under the state lock with the snapshot in hand. A failed read is the
        // hard-failure path (`CurveTreeUnavailable`), distinct from the benign
        // "tree behind" lag the gate itself surfaces
        // (`SpendUnavailableRebuilding`). The spend path neither registers nor
        // rebuilds, so an output the refresh has not registered and resolved
        // is left out of the selection and counted with the rebuild's money.
        let tree_gate = match &self.curve_tree {
            None => TreeSpendGate::Unenforced,
            Some(handle) => {
                let fail = |err: &CurveTreeHandleError| {
                    fail_build_after_attempted(
                        self.sink.as_ref(),
                        map_curve_tree_handle_error_for_send(err),
                    )
                };
                let readiness = handle.spend_readiness().await.map_err(|e| fail(&e))?;
                TreeSpendGate::Enforced(readiness)
            }
        };
        // CT-5b §3.2 / CT-5c: bind the reference block the proof anchors to and
        // read the tree depth there. The reference root is never persisted
        // (derive>hold, R1-Q6) — read `(root, depth)` from the actor at
        // `reference_height = tip − REF_ANCHOR_AGE` in one snapshot
        // (`reference_root_and_depth`, Q1). Only when a tree is enforced, the
        // chain is old enough, and the tree has reached the reference height (so
        // the root is reconstructable); otherwise leave it unresolved and the
        // synchronous selection classifies the condition (`WalletTooYoungToSpend`
        // / `SpendUnavailableRebuilding`) or, with no tree, the assembly step
        // below refuses (a spend requires the curve tree — no synthetic
        // fallback). The depth sizes the input limit. Unresolved, and a tree
        // with nothing to spend, are `None`: selection uses the count cap and
        // does not invent a spend depth.
        // One horizon for the build (A17): the reference it binds and the
        // classifier that picks its candidates both come from this tip.
        // Nothing scanned holds nothing to spend: the build is refused
        // before it binds a reference.
        //
        // A rescan's wipe under way is waited out first. The owner then
        // classifies at its own tip and returns that horizon with the
        // outputs, in one question, before this engine's lock is taken.
        // The selection checks that no wipe started in between.
        let wipe_epoch = self
            .wait_out_wipe()
            .await
            .map_err(|err| fail_build_after_attempted(self.sink.as_ref(), err))?;
        let view = self
            .ledger
            .spend_view(source, tree_gate.clone())
            .await
            .map_err(|stopped| fail_build_after_attempted(self.sink.as_ref(), stopped.into()))?
            .ok_or_else(|| fail_build_after_attempted(self.sink.as_ref(), SendError::NotSynced))?;
        let horizon = view.horizon;
        let (reference, layers) = match &self.curve_tree {
            Some(handle) => match horizon.reference() {
                Some(rh) if tree_gate.covers(rh) => {
                    let (curve_tree_root, depth) =
                        handle.reference_root_and_depth(rh).await.map_err(|err| {
                            fail_build_after_attempted(
                                self.sink.as_ref(),
                                map_curve_tree_handle_error_for_send(&err),
                            )
                        })?;
                    let block_hash = view.snapshot.block_hash_at(rh).ok_or_else(|| {
                        fail_build_after_attempted(
                            self.sink.as_ref(),
                            SendError::BuildInvariant {
                                reason: "reference-height block hash missing from ledger",
                            },
                        )
                    })?;
                    (
                        Some(ReferenceBlock {
                            height: rh,
                            curve_tree_root: CurveTreeRoot::from_bytes(curve_tree_root),
                            block_hash,
                        }),
                        shekyl_tx_weight::SpendLayers::new(depth),
                    )
                }
                _ => (None, None),
            },
            None => (None, None),
        };
        let BuildSelected {
            picks,
            fee_directive,
            meta,
            funds,
        } = self.build_select_sync(
            &request,
            fee_snapshot,
            &tree_gate,
            &view,
            reference,
            layers,
            wipe_epoch,
        )?;
        let mut reservation_cleanup = BuildReservationCleanup::new(self, meta.reservation_id);

        // Reserved, then re-checked: the owner answers whether each pick is
        // still the output the selection counted, spendable at the horizon,
        // on the chain the selection read, and gives each one's identity for
        // its path. A refusal drops the cleanup, which releases the locks.
        let assemble_inputs = self
            .ledger
            .hold_inputs(source, picks.clone(), horizon, tree_gate, meta.tip_hash)
            .await
            .map_err(|stopped| fail_build_after_attempted(self.sink.as_ref(), stopped.into()))?
            .map_err(|err| fail_build_after_attempted(self.sink.as_ref(), err))?;
        let held_inputs: Vec<HeldInput> = assemble_inputs
            .iter()
            .zip(&picks)
            .map(|(input, (_, amount))| HeldInput {
                input: *input,
                amount: *amount,
            })
            .collect();

        // CT-5c: assemble the real FCMP++ membership paths for the whole tx in
        // one actor round-trip (`AssembleTx`, T3), then fold them into the
        // signing context. A spend requires the curve tree and a resolved
        // reference; both hold whenever the C2 gate admitted a candidate, so
        // their absence here is a not-yet-spendable / no-tree condition the gate
        // already classified — a defensive refusal, not a user-facing path. The
        // reservation cleanup (armed above) releases the output locks if any of
        // these steps fail.
        let handle = self.curve_tree.as_ref().ok_or_else(|| {
            fail_build_after_attempted(
                self.sink.as_ref(),
                SendError::BuildInvariant {
                    reason: "curve tree required to assemble a membership proof",
                },
            )
        })?;
        let reference = reference.ok_or_else(|| {
            fail_build_after_attempted(
                self.sink.as_ref(),
                SendError::BuildInvariant {
                    reason: "no reference block resolved for membership assembly",
                },
            )
        })?;
        // The tree refusing what it cannot serve, an input or the reference,
        // is the backstop to the selection's readiness (`CA-7`): not ready to
        // spend yet, still syncing, never a tree fault.
        let paths = handle
            .assemble_tx(reference, assemble_inputs.clone())
            .await
            .map_err(|err| {
                let mapped = match unserved(&err) {
                    Some(Unserved::Input(gindex)) => funds.not_ready(gindex),
                    Some(Unserved::Reference) => funds.none_ready(),
                    None => map_curve_tree_handle_error_for_send(&err),
                };
                fail_build_after_attempted(self.sink.as_ref(), mapped)
            })?;
        // Q1: the assembled depth must equal the depth the fee was sized against.
        // Both are read at the one reference height, so a divergence means the
        // tree moved under the reference — refuse rather than sign a proof whose
        // weight the fee did not cover. Holds as a tautology under a valid
        // reference; never fires benignly. The batch is to one tree by
        // construction (R-26), so its depth is every path's.
        let priced_depth = layers.map(shekyl_tx_weight::SpendLayers::get).unwrap_or(1);
        if paths.tree().tree_depth != priced_depth {
            return Err(fail_build_after_attempted(
                self.sink.as_ref(),
                SendError::BuildInvariant {
                    reason: "assembled tree depth diverged from the fee estimate",
                },
            ));
        }
        // Fold the real paths into the signing context. The owner reads each
        // input's facts by the identity its path was assembled for, so an
        // input a reorg took or changed during the assemble round-trip is
        // refused, not mis-signed; the paths never enter the question.
        let spend_inputs = self
            .ledger
            .spend_inputs(source, assemble_inputs)
            .await
            .map_err(|stopped| fail_build_after_attempted(self.sink.as_ref(), stopped.into()))?
            .map_err(|err| fail_build_after_attempted(self.sink.as_ref(), err))?;
        let tx_to_sign = assemble_tx_to_sign(
            self.network,
            &request,
            source,
            spend_inputs,
            &paths,
            fee_directive,
        )
        .map_err(|err| fail_build_after_attempted(self.sink.as_ref(), err))?;
        let signed = self
            .signer
            .sign_transfer(TransferSigningContext::from_tx(tx_to_sign))
            .await
            .map_err(|err| {
                let signer_err: SignerError = err.into();
                let send_err = super::super::signing_assembly::map_path_fault(
                    map_signer_error(&signer_err),
                    sign_fault_of(&signer_err),
                    &paths,
                    |fault| {
                        map_curve_tree_handle_error_for_send(&CurveTreeHandleError::Client(fault))
                    },
                );
                fail_build_after_attempted(self.sink.as_ref(), send_err)
            })?;
        let pending = self
            .commit_built(&request, &meta, held_inputs, reference, signed)
            .await?;
        reservation_cleanup.disarm();
        Ok(pending)
    }

    fn submit(
        &self,
        id: ReservationId,
        seen_gen: u64,
    ) -> impl Future<Output = Result<SubmitReceipt, SubmitError>> + Send {
        self.submit_async(id, seen_gen, None)
    }

    fn submit_bound(
        &self,
        id: ReservationId,
        seen_gen: u64,
        bound: TxHash,
    ) -> impl Future<Output = Result<SubmitReceipt, SubmitError>> + Send {
        self.submit_async(id, seen_gen, Some(bound))
    }

    fn discard(&self, id: ReservationId, reason: DiscardReason) -> Result<(), PendingTxError> {
        self.discard_sync(id, reason)
    }

    fn watchdog_host(&self) -> Option<&dyn WatchdogHost> {
        Some(self)
    }

    fn outstanding_reservations(&self) -> OutstandingReservations {
        let state = self.state.lock().expect("pending-tx state lock poisoned");
        let mut unsubmitted: Vec<ReservationId> = state.consumer_held.keys().copied().collect();
        unsubmitted.sort_unstable();
        OutstandingReservations {
            unsubmitted,
            submitting: state.in_flight.len(),
        }
    }

    fn wipe_mark(&self) -> Result<WipeMark<'_>, NonZeroUsize> {
        let mut state = self.state.lock().expect("pending-tx state lock poisoned");
        if let Some(reservations) = NonZeroUsize::new(state.reservations()) {
            return Err(reservations);
        }
        state.wiping = true;
        // Only inequality is read, so the count may wrap.
        state.wipe_epoch = state.wipe_epoch.wrapping_add(1);
        drop(state);
        Ok(WipeMark::new(move || {
            // A poisoned lock still wakes the builds: they then fail on the
            // lock themselves, instead of waiting for ever.
            if let Ok(mut state) = self.state.lock() {
                state.wiping = false;
            }
            self.wipe_done.notify_waiters();
        }))
    }

    #[cfg(test)]
    fn test_hold_reservation(&self) {
        use std::time::Instant;

        use shekyl_curve_tree::{BlockHeight, ReferenceBlock};
        use shekyl_units::AtomicUnits;

        use super::super::pending::SnapshotId;
        use super::types::{ConsumerHeldEntry, ContentFingerprint};

        let mut state = self.state.lock().expect("pending-tx state lock poisoned");
        let id = ReservationId::new(state.next_id);
        state.next_id += 1;
        state.consumer_held.insert(
            id,
            ConsumerHeldEntry {
                created_at: Instant::now(),
                snapshot_id: SnapshotId([0u8; 16]),
                built_at_height: shekyl_types::BlockHeight::ZERO,
                built_at_tip_hash: BlockHash::from_bytes([0u8; 32]),
                tx_bytes: Vec::new(),
                request: TxRequest {
                    recipients: Vec::new(),
                    priority: super::super::pending::FeePriority::Standard,
                },
                reference: ReferenceBlock {
                    height: BlockHeight::from_raw(0),
                    curve_tree_root: CurveTreeRoot::from_bytes([0u8; 32]),
                    block_hash: BlockHash::NULL,
                },
                content_gen: 0,
                fingerprint: ContentFingerprint::from_build(
                    AtomicUnits::ZERO,
                    &[],
                    AtomicUnits::ZERO,
                )
                .expect("empty fingerprint is constructible"),
                tx_key: shekyl_crypto_pq::TxKey::random().expect("the OS draws a key"),
                inputs: Vec::new(),
                source: shekyl_engine_state::KeySet::Principal,
            },
        );
    }
}
