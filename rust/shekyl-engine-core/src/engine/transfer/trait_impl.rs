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
use shekyl_engine_state::LedgerBlock;

use super::super::diagnostics::{
    emit_pending_tx_diagnostic, DiscardReason, PendingTxDiagnostic, WatchdogAlarmReason,
};
use super::super::dispatch_durability::{commit_release, LedgerCommit};
use super::super::error::{PendingTxError, SendError, SignerError, SubmitError};
use super::super::fee_estimator::FeeEstimator;
use super::super::fee_snapshot::FeeSnapshotSource;
use super::super::held_sends::{carried_inputs_free, unheld_standing, UnheldSend};
use super::super::output_selector::OutputSelector;
use super::super::pending::{
    OutstandingReservations, PendingTx, ReservationId, SubmitReceipt, TxHash, TxRequest,
};
use super::super::signer::{Signer, TransferSigningContext};
use super::super::signing_assembly::assemble_tx_to_sign;
use super::super::spend_readiness::{unserved, Unserved};
use super::super::submit_lifecycle::{HeldSendFact, ReleasePersistence, WatchdogHost};
use super::super::submit_watchdog::{self, HeldSubmit};
use super::super::traits::{LedgerEngine, PendingTxEngine};
use super::super::transaction_submitter::TransactionSubmitter;
use super::engine::{BuildSelected, LocalPendingTx};
use super::reservation_cleanup::BuildReservationCleanup;
use super::support::{
    build_error_kind, emit_build_failed, fail_build_after_attempted,
    map_curve_tree_handle_error_for_send, map_fee_estimator_error, map_signer_error, sign_fault_of,
    TreeSpendGate,
};
use super::types::{RescanRequest, Stage1LedgerSpendableAccess};

// ============================================================================
// PendingTxEngine impl
// ============================================================================

/// The §5.3 submit-lifecycle driver reaches the wallet through this
/// narrow object-safe surface rather than the six-parameter
/// `LocalPendingTx` generic (`DAEMON_SUBMIT_VERDICT.md` §5.3). The ledger
/// reads bridge the driver's `synced_height` / `block_hash_at` /
/// `held_submits` / `release_awaiting_confirmation` to the guarded
/// [`WalletLedger`](shekyl_engine_state::WalletLedger) via the same
/// [`Stage1LedgerSpendableAccess`] path the build path uses; the byte /
/// queue accessors delegate to the inherent methods; `emit` routes
/// through the diagnostic sink.
///
/// `#[allow(private_bounds)]`: [`Stage1LedgerSpendableAccess`] is a
/// private trait (crate-internal ledger-access seam); the public
/// `WatchdogHost` impl carries it as a where-bound exactly as the
/// inherent impl and the `PendingTxEngine` impl do.
#[allow(private_bounds)]
impl<S, O, F, FS, TS, L> WatchdogHost for LocalPendingTx<S, O, F, FS, TS, L>
where
    S: Signer,
    O: OutputSelector,
    F: FeeEstimator,
    FS: FeeSnapshotSource,
    TS: TransactionSubmitter,
    L: LedgerEngine + Stage1LedgerSpendableAccess,
{
    fn held_submits(&self) -> Vec<HeldSubmit> {
        self.ledger
            .with_wallet_ledger(submit_watchdog::held_submits)
    }

    fn synced_height(&self) -> Option<BlockHeight> {
        self.ledger.with_ledger_block(LedgerBlock::height)
    }

    fn block_hash_at(&self, height: BlockHeight) -> Option<BlockHash> {
        self.ledger
            .with_ledger_block(|ledger| ledger.block_hash_at(height).copied())
    }

    fn held_bytes_for(&self, tx_hash: &TxHash) -> Option<Vec<u8>> {
        LocalPendingTx::held_bytes_for(self, tx_hash)
    }

    fn unheld_send(&self, tx_hash: &TxHash) -> UnheldSend {
        self.ledger.with_wallet_ledger(|wallet| {
            match wallet.send_journal.rows.get(&tx_hash.to_bytes()) {
                None => UnheldSend::Unknown,
                Some(row) => unheld_standing(
                    row.state,
                    carried_inputs_free(row, &wallet.ledger.transfers),
                ),
            }
        })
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

    fn prune_settled_send_bytes(&self) {
        LocalPendingTx::prune_settled_send_bytes(self);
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
        commit: &dyn LedgerCommit,
    ) -> ReleasePersistence {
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
        // The release frees inputs a new send can select, so it is saved
        // under the same guard. [`commit_release`] restores the whole row
        // when the rename does not land.
        self.ledger
            .with_wallet_ledger_mut(|wallet| commit_release(wallet, commit, tx_hashes))
    }

    fn held_send_facts(&self) -> Vec<HeldSendFact> {
        // State first, then the ledger. A build holds the state lock
        // across a ledger read, so the reverse order deadlocks behind a
        // writer waiting on that read.
        let (session, alarms, stopped) = {
            let state = self.state.lock().expect("pending-tx state lock poisoned");
            (
                state.dispatched_this_session.clone(),
                state.raised_alarms.clone(),
                state.resubmits_stopped.clone(),
            )
        };
        self.ledger.with_wallet_ledger(|wallet| {
            wallet
                .send_journal
                .rows
                .iter()
                .filter(|(_, row)| row.lock_baseline.is_some() && row.state.locks_carried_inputs())
                .map(|(txid, row)| {
                    let tx_hash = TxHash::from_bytes(*txid);
                    HeldSendFact {
                        tx_hash,
                        sent_height: row.dispatched_at_height,
                        has_bytes: row.tx_bytes.is_some(),
                        dispatched_this_session: session.contains(&tx_hash),
                        resubmits_stopped: stopped.contains(&tx_hash),
                        latched: alarms.get(&tx_hash).copied(),
                    }
                })
                .collect()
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

impl<S, O, F, FS, TS, L> PendingTxEngine for LocalPendingTx<S, O, F, FS, TS, L>
where
    S: Signer,
    O: OutputSelector,
    F: FeeEstimator,
    FS: FeeSnapshotSource,
    TS: TransactionSubmitter,
    L: LedgerEngine + Stage1LedgerSpendableAccess,
{
    async fn build(&self, request: TxRequest) -> Result<PendingTx, SendError> {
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
        let horizon = shekyl_engine_state::SpendHorizon::at_tip(
            self.ledger
                .with_ledger_block(LedgerBlock::height)
                .ok_or_else(|| {
                    fail_build_after_attempted(self.sink.as_ref(), SendError::NotSynced)
                })?,
        );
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
                    let block_hash = self
                        .ledger
                        .with_ledger_block(|ledger| ledger.block_hash_at(rh).copied())
                        .ok_or_else(|| {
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
            assemble_inputs,
            fee_directive,
            meta,
            funds,
        } = self.build_select_sync(
            &request,
            fee_snapshot,
            &tree_gate,
            horizon,
            reference,
            layers,
        )?;
        let mut reservation_cleanup = BuildReservationCleanup::new(self, meta.reservation_id);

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
        // Fold the real paths into the signing context, re-reading the selected
        // transfers by index for their secret-pathway fields (`TransferDetails`
        // is not `Clone`). `assemble_tx_to_sign` guards each re-read with a
        // `gindex` check against the input each path was assembled for, so an
        // index shift under a reorg during the assemble round-trip is refused,
        // not mis-signed.
        let tx_to_sign = self.ledger.with_ledger_block(|ledger| {
            assemble_tx_to_sign(
                self.network,
                &request,
                meta.selected.indices.as_slice(),
                ledger.transfers(),
                &paths,
                fee_directive,
            )
        })?;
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
        let pending =
            self.commit_built_sync(&request, &meta, &assemble_inputs, reference, signed)?;
        reservation_cleanup.disarm();
        Ok(pending)
    }

    fn submit<C: LedgerCommit>(
        &self,
        id: ReservationId,
        seen_gen: u64,
        commit: &C,
    ) -> impl Future<Output = Result<SubmitReceipt, SubmitError>> + Send {
        let this = self;
        async move { this.submit_async(id, seen_gen, None, commit).await }
    }

    fn submit_bound<C: LedgerCommit>(
        &self,
        id: ReservationId,
        seen_gen: u64,
        bound: TxHash,
        commit: &C,
    ) -> impl Future<Output = Result<SubmitReceipt, SubmitError>> + Send {
        let this = self;
        async move { this.submit_async(id, seen_gen, Some(bound), commit).await }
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

    fn when_idle<T>(&self, act: impl FnOnce() -> T) -> Result<T, NonZeroUsize> {
        let state = self.state.lock().expect("pending-tx state lock poisoned");
        if let Some(reservations) = NonZeroUsize::new(state.reservations()) {
            return Err(reservations);
        }
        let done = act();
        drop(state);
        Ok(done)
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
            },
        );
    }
}
