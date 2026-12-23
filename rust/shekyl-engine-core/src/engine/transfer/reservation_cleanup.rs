// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The reservation guards. The build's: a built transfer's output locks are
//! released on drop unless the build reached `consumer_held` and disarmed it.
//! The submit's: a dispatched send whose verdict was never named is handed
//! to the journal's lock on drop, as a lost answer is.

use super::super::fee_estimator::FeeEstimator;
use super::super::fee_snapshot::FeeSnapshotSource;
use super::super::output_selector::OutputSelector;
use super::super::pending::{ReservationId, TxHash};
use super::super::signer::Signer;
use super::super::transaction_submitter::TransactionSubmitter;
use super::engine::LocalPendingTx;
use super::submit_finalize::hand_over_to_journal_in;

/// Releases [`BuiltPendingMeta::reservation_id`](super::engine::BuiltPendingMeta::reservation_id)
/// output locks unless disarmed.
pub(super) struct BuildReservationCleanup<'a, S, O, F, FS, TS>
where
    S: Signer,
    O: OutputSelector,
    F: FeeEstimator,
    FS: FeeSnapshotSource,
    TS: TransactionSubmitter,
{
    engine: &'a LocalPendingTx<S, O, F, FS, TS>,
    reservation_id: ReservationId,
    committed: bool,
}

impl<'a, S, O, F, FS, TS> BuildReservationCleanup<'a, S, O, F, FS, TS>
where
    S: Signer,
    O: OutputSelector,
    F: FeeEstimator,
    FS: FeeSnapshotSource,
    TS: TransactionSubmitter,
{
    pub(super) fn new(
        engine: &'a LocalPendingTx<S, O, F, FS, TS>,
        reservation_id: ReservationId,
    ) -> Self {
        Self {
            engine,
            reservation_id,
            committed: false,
        }
    }

    pub(super) fn disarm(&mut self) {
        self.committed = true;
    }
}

impl<S, O, F, FS, TS> Drop for BuildReservationCleanup<'_, S, O, F, FS, TS>
where
    S: Signer,
    O: OutputSelector,
    F: FeeEstimator,
    FS: FeeSnapshotSource,
    TS: TransactionSubmitter,
{
    fn drop(&mut self) {
        if !self.committed {
            self.engine.release_build_reservation(self.reservation_id);
        }
    }
}

/// Holds a dispatched send whose verdict is not named yet. Dropped armed —
/// the submit's future dropped at the daemon round trip, or the submit
/// ending early with the bytes possibly out — it treats the send as a lost
/// answer: it locks the inputs at the row's dispatch height in memory and
/// hands the reservation over to the journal
/// ([`LocalPendingTx::hand_over_to_journal`]), so the watchdog re-offers the
/// same bytes. The lock rides the next save; a crash before it is the open
/// sweep's (`lock_unverdicted_dispatches`). Without it the reservation stayed
/// in flight for the session, with nothing that could resolve it.
pub(super) struct UnverdictedDispatchGuard<'a, S, O, F, FS, TS>
where
    S: Signer,
    O: OutputSelector,
    F: FeeEstimator,
    FS: FeeSnapshotSource,
    TS: TransactionSubmitter,
{
    engine: &'a LocalPendingTx<S, O, F, FS, TS>,
    reservation_id: ReservationId,
    txid: TxHash,
    armed: bool,
}

impl<'a, S, O, F, FS, TS> UnverdictedDispatchGuard<'a, S, O, F, FS, TS>
where
    S: Signer,
    O: OutputSelector,
    F: FeeEstimator,
    FS: FeeSnapshotSource,
    TS: TransactionSubmitter,
{
    pub(super) fn new(
        engine: &'a LocalPendingTx<S, O, F, FS, TS>,
        reservation_id: ReservationId,
        txid: TxHash,
    ) -> Self {
        Self {
            engine,
            reservation_id,
            txid,
            armed: true,
        }
    }

    /// A verdict is named; its own edit settles the send.
    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl<S, O, F, FS, TS> Drop for UnverdictedDispatchGuard<'_, S, O, F, FS, TS>
where
    S: Signer,
    O: OutputSelector,
    F: FeeEstimator,
    FS: FeeSnapshotSource,
    TS: TransactionSubmitter,
{
    fn drop(&mut self) {
        if self.armed {
            // A `Drop` cannot wait for the owner, so a task on the owner's
            // runtime asks it to lock the send, and only once the lock is in
            // place lets the reservation release the inputs: no build can
            // select them in between. A wallet that closed first leaves the
            // row to the next open, which locks every unverdicted dispatch.
            let ledger = self.engine.ledger.clone();
            let state = std::sync::Arc::clone(&self.engine.state);
            let (txid, id) = (self.txid, self.reservation_id);
            self.engine.ledger.spawn_detached(async move {
                if ledger.lock_unverdicted(txid).await.is_ok() {
                    hand_over_to_journal_in(&state, id);
                }
            });
        }
    }
}
