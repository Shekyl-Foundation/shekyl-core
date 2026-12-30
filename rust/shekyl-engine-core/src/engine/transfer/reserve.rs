// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The reservation of a priced selection: the one place a build's inputs
//! are locked.
//!
//! A payment's selection and a sweep's ([`super::sweep`]) both arrive here
//! with their inputs, amounts and fee settled, and leave with the same
//! reservation. The build that follows does not know which selection
//! produced it.

use std::collections::HashSet;
use std::sync::MutexGuard;

use shekyl_units::AtomicUnits;

use super::super::diagnostics::{emit_pending_tx_diagnostic, BuildErrorKind, PendingTxDiagnostic};
use super::super::error::SendError;
use super::super::fee_estimator::FeeEstimator;
use super::super::fee_snapshot::FeeSnapshotSource;
use super::super::ledger_spend::SpendView;
use super::super::output_selector::{OutputSelector, SelectedOutputs};
use super::super::pending::{ReservationId, TxRequest};
use super::super::signer::Signer;
use super::super::traits::key::FeeDirective;
use super::super::transaction_submitter::TransactionSubmitter;
use super::candidates::{CandidatePartition, SelectionFunds};
use super::engine::{BuildSelected, BuiltPendingMeta, LocalPendingTx};
use super::support::selector_subset_violation;
use super::types::PendingTxState;

/// A selection with its amounts and its fee, ready to reserve.
///
/// A payment and a sweep reach this the same way from here: the inputs
/// are locked, and the build that follows does not know which selection
/// produced them.
pub(super) struct PricedSelection {
    /// The request as it will be signed. A sweep's payments already carry
    /// the amounts the selection set.
    pub(super) request: TxRequest,
    /// The inputs, as indexes into the spend view.
    pub(super) selection: SelectedOutputs,
    /// The fee those inputs were priced at.
    pub(super) fee: AtomicUnits,
    /// What a later refusal names if the tree cannot serve the spend. A
    /// payment's is its target; a sweep's is what the inputs hold.
    pub(super) needed: u64,
    /// The fee directive sized against the real tree depth.
    pub(super) fee_directive: FeeDirective,
    /// Candidates a sweep did not take. A payment leaves none.
    pub(super) candidates_left: usize,
}

#[allow(private_bounds)]
impl<S, O, F, FS, TS> LocalPendingTx<S, O, F, FS, TS>
where
    S: Signer,
    O: OutputSelector,
    F: FeeEstimator,
    FS: FeeSnapshotSource,
    TS: TransactionSubmitter,
{
    /// Lock `priced`'s inputs and hand the build the reservation.
    ///
    /// A candidate's index is its place in `view.outputs`. An index outside
    /// the candidate set is a selector-contract violation, for a payment's
    /// selector and for a sweep's own selection alike.
    pub(super) fn reserve_selected(
        &self,
        priced: PricedSelection,
        view: &SpendView,
        partition: &CandidatePartition,
        mut state: MutexGuard<'_, PendingTxState>,
        synced: shekyl_types::BlockHeight,
        tip_hash: shekyl_types::BlockHash,
    ) -> Result<BuildSelected, SendError> {
        let PricedSelection {
            request,
            selection,
            fee,
            needed,
            fee_directive,
            candidates_left,
        } = priced;
        let candidate_indices: HashSet<usize> = partition
            .candidates
            .iter()
            .map(|candidate| candidate.index)
            .collect();
        let mut picks = Vec::with_capacity(selection.indices.len());
        for &index in &selection.indices {
            let fact = view
                .outputs
                .get(index)
                .filter(|_| candidate_indices.contains(&index));
            let Some(fact) = fact else {
                let err = selector_subset_violation();
                emit_pending_tx_diagnostic(
                    self.sink.as_ref(),
                    PendingTxDiagnostic::BuildFailed {
                        kind: BuildErrorKind::SelectorContractViolation,
                    },
                );
                return Err(err);
            };
            picks.push((fact.gindex, fact.amount));
        }
        let selected_amounts = picks
            .iter()
            .map(|(gindex, amount)| (*gindex, amount.to_raw()))
            .collect();
        let funds = SelectionFunds {
            needed,
            spendable_now: partition.spendable_now,
            pending_rebuild: partition.pending_rebuild,
            selected: selected_amounts,
        };

        let reservation_id = ReservationId::new(state.next_id);
        state.next_id = state
            .next_id
            .checked_add(1)
            .expect("ReservationId u64 counter overflowed within a single engine handle");
        for (gindex, _) in &picks {
            state.output_locks.insert(*gindex, reservation_id);
        }
        drop(state);

        Ok(BuildSelected {
            request,
            picks,
            fee_directive,
            meta: BuiltPendingMeta {
                fee,
                selected: selection,
                synced,
                tip_hash,
                reservation_id,
                source: view.source,
            },
            funds,
            candidates_left,
        })
    }
}
