// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! [`PendingTxEngine`] and [`WatchdogHost`] implementations.

use std::collections::HashSet;
use std::future::Future;
use std::num::NonZeroUsize;

use shekyl_curve_tree::{BlockHash, BlockHeight};

use super::super::diagnostics::{
    emit_pending_tx_diagnostic, DiscardReason, PendingTxDiagnostic, WatchdogAlarmReason,
};
use super::super::error::{PendingTxError, SendError, SubmitError};
use super::super::fee_estimator::FeeEstimator;
use super::super::fee_snapshot::FeeSnapshotSource;
use super::super::held_sends::UnheldSend;
use super::super::output_selector::OutputSelector;
use super::super::pending::{
    OutstandingReservations, PendingTx, ReservationId, SubmitReceipt, TxHash, TxRequest,
};
use super::super::signer::Signer;
use super::super::submit_lifecycle::{HeldSendFact, HostAnswer, ReleasePersistence, WatchdogHost};
use super::super::submit_watchdog::HeldSubmit;
use super::super::traits::{PendingTxEngine, WipeMark};
use super::super::transaction_submitter::TransactionSubmitter;
use super::engine::LocalPendingTx;
use super::sweep::BuildPlan;
use super::sweep::BuiltSweep;
use super::types::RescanRequest;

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
        self.build_planned(BuildPlan::Payment(request))
            .await
            .map(|planned| planned.pending)
    }

    async fn build_sweep(
        &self,
        source: shekyl_engine_state::KeySet,
        to: super::super::pending::TxDestination,
        priority: super::super::pending::FeePriority,
    ) -> Result<BuiltSweep, SendError> {
        self.build_planned(BuildPlan::Sweep {
            source,
            to,
            priority,
        })
        .await
        .map(|planned| BuiltSweep {
            pending: planned.pending,
            candidates_left: planned.candidates_left,
        })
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

        use shekyl_curve_tree::BlockHeight;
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
                reference: shekyl_curve_tree::ReferenceBlock {
                    height: BlockHeight::from_raw(0),
                    curve_tree_root: shekyl_curve_tree::CurveTreeRoot::from_bytes([0u8; 32]),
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
