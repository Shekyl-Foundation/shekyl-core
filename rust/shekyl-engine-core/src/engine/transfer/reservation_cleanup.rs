// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The build's reservation guard: a built transfer's output locks are
//! released on drop unless the build reached `consumer_held` and disarmed it.

use super::super::fee_estimator::FeeEstimator;
use super::super::fee_snapshot::FeeSnapshotSource;
use super::super::output_selector::OutputSelector;
use super::super::pending::ReservationId;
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
