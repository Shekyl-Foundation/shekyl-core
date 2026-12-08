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
use super::super::traits::LedgerEngine;
use super::super::transaction_submitter::TransactionSubmitter;
use super::engine::LocalPendingTx;
use super::types::Stage1LedgerSpendableAccess;

/// Releases [`BuiltPendingMeta::reservation_id`](super::engine::BuiltPendingMeta::reservation_id)
/// output locks unless disarmed.
pub(super) struct BuildReservationCleanup<'a, S, O, F, FS, TS, L>
where
    S: Signer,
    O: OutputSelector,
    F: FeeEstimator,
    FS: FeeSnapshotSource,
    TS: TransactionSubmitter,
    L: LedgerEngine + Stage1LedgerSpendableAccess,
{
    engine: &'a LocalPendingTx<S, O, F, FS, TS, L>,
    reservation_id: ReservationId,
    committed: bool,
}

impl<'a, S, O, F, FS, TS, L> BuildReservationCleanup<'a, S, O, F, FS, TS, L>
where
    S: Signer,
    O: OutputSelector,
    F: FeeEstimator,
    FS: FeeSnapshotSource,
    TS: TransactionSubmitter,
    L: LedgerEngine + Stage1LedgerSpendableAccess,
{
    pub(super) fn new(
        engine: &'a LocalPendingTx<S, O, F, FS, TS, L>,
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

impl<S, O, F, FS, TS, L> Drop for BuildReservationCleanup<'_, S, O, F, FS, TS, L>
where
    S: Signer,
    O: OutputSelector,
    F: FeeEstimator,
    FS: FeeSnapshotSource,
    TS: TransactionSubmitter,
    L: LedgerEngine + Stage1LedgerSpendableAccess,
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
pub(super) struct UnverdictedDispatchGuard<'a, S, O, F, FS, TS, L>
where
    S: Signer,
    O: OutputSelector,
    F: FeeEstimator,
    FS: FeeSnapshotSource,
    TS: TransactionSubmitter,
    L: LedgerEngine + Stage1LedgerSpendableAccess,
{
    engine: &'a LocalPendingTx<S, O, F, FS, TS, L>,
    reservation_id: ReservationId,
    txid: TxHash,
    armed: bool,
}

impl<'a, S, O, F, FS, TS, L> UnverdictedDispatchGuard<'a, S, O, F, FS, TS, L>
where
    S: Signer,
    O: OutputSelector,
    F: FeeEstimator,
    FS: FeeSnapshotSource,
    TS: TransactionSubmitter,
    L: LedgerEngine + Stage1LedgerSpendableAccess,
{
    pub(super) fn new(
        engine: &'a LocalPendingTx<S, O, F, FS, TS, L>,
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

impl<S, O, F, FS, TS, L> Drop for UnverdictedDispatchGuard<'_, S, O, F, FS, TS, L>
where
    S: Signer,
    O: OutputSelector,
    F: FeeEstimator,
    FS: FeeSnapshotSource,
    TS: TransactionSubmitter,
    L: LedgerEngine + Stage1LedgerSpendableAccess,
{
    fn drop(&mut self) {
        if self.armed {
            self.engine.lock_unverdicted_in_memory(&self.txid);
            self.engine.hand_over_to_journal(self.reservation_id);
        }
    }
}
