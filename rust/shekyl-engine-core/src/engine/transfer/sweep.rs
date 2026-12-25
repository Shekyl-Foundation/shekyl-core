// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A sweep: a build that spends every output a key set holds and pays all
//! of it, less the fee, to one destination.
//!
//! It is the drain from a staking slot's exit keys
//! (`STAKING_SERVICE.md` §7): a release pays the slot's exit keys, and the
//! wallet moves what it finds there to its own address. A sweep is a build
//! like any other from the selection on. What differs is the selection,
//! which is here: it takes the candidates instead of choosing among them,
//! and it sets the payments' amounts instead of being given them.
//!
//! **Two payments and no change.** Consensus requires two outputs, and a
//! sweep has nothing to return, so what it moves is split into two nonzero
//! payments to the destination
//! ([`split_across_minimum_outputs`]). The payments
//! then leave exactly the fee for the payments alone, which is the case in
//! which the signer builds no change output
//! (`fee_variant::fee_and_change`).

use shekyl_engine_state::KeySet;
use shekyl_tx_weight::MIN_NON_COINBASE_OUTPUTS;
use shekyl_units::AtomicUnits;

use std::sync::MutexGuard;

use super::super::diagnostics::{emit_pending_tx_diagnostic, PendingTxDiagnostic};
use super::super::error::SendError;
use super::super::fee_estimator::FeeEstimator;
use super::super::fee_snapshot::FeeSnapshotSource;
use super::super::ledger_spend::SpendView;
use super::super::output_selector::{
    OutputCandidate, OutputSelector, SelectedInputs, SelectedOutputs,
};
use super::super::pending::{FeePriority, ReservationId, TxDestination, TxRecipient, TxRequest};
use super::super::signer::Signer;
use super::super::stake_engine::split_across_minimum_outputs;
use super::super::traits::key::FeeDirective;
use super::super::transaction_submitter::TransactionSubmitter;
use super::candidates::{CandidatePartition, SelectionFunds};
use super::engine::{BuildSelected, BuiltPendingMeta, LocalPendingTx};
use super::support::build_error_kind;
use super::types::PendingTxState;

/// What a build is asked to do.
pub(crate) enum BuildPlan {
    /// Pay the request's recipients from the wallet's own outputs.
    Payment(TxRequest),
    /// Move everything `source` holds to `to` ([`self`](super::sweep)).
    Sweep {
        /// The key set whose outputs are swept.
        source: KeySet,
        /// Where they go.
        to: TxDestination,
        /// The fee tier.
        priority: FeePriority,
    },
}

impl BuildPlan {
    /// The key set whose outputs the build spends.
    pub(super) fn source(&self) -> KeySet {
        match self {
            Self::Payment(_) => KeySet::Principal,
            Self::Sweep { source, .. } => *source,
        }
    }

    /// Whether the selection takes every candidate ([`sweep`]).
    pub(super) fn is_sweep(&self) -> bool {
        matches!(self, Self::Sweep { .. })
    }

    /// The request the build starts from. A sweep's payments carry no
    /// amount yet: the selection sets them ([`Swept::payments`]).
    pub(super) fn into_request(self) -> TxRequest {
        match self {
            Self::Payment(request) => request,
            Self::Sweep { to, priority, .. } => TxRequest {
                recipients: (0..MIN_NON_COINBASE_OUTPUTS)
                    .map(|_| TxRecipient {
                        destination: to.clone(),
                        amount_atomic_units: AtomicUnits::ZERO,
                        rid: None,
                    })
                    .collect(),
                priority,
            },
        }
    }
}

/// Why nothing was swept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum NothingSwept {
    /// No candidate: the key set holds nothing a build can spend now.
    NoCandidate,
    /// The fee does not fit in `u64`.
    FeeOverflow,
    /// What the candidates hold does not reach the fee and one atomic unit
    /// for each payment. `needed` is that sum.
    BelowFee {
        /// The fee and the payments' minimum.
        needed: u64,
    },
}

/// A sweep's selection.
#[derive(Debug)]
pub(super) struct Swept {
    /// The inputs: every candidate, or the limit's count of the largest.
    pub(super) selection: SelectedOutputs,
    /// The fee for the payments alone.
    pub(super) fee: AtomicUnits,
    /// The payments' amounts, in request order. They and the fee sum to
    /// what the inputs hold.
    pub(super) payments: [u64; MIN_NON_COINBASE_OUTPUTS],
}

/// Take `candidates`, the `max_inputs` that hold the most when there are
/// more, and split what they hold past the fee into the payments.
///
/// `fee_for` is the fee for the payments alone at an input count. More
/// candidates than one transaction spends leave the rest for the next
/// sweep: the caller looks again while the key set holds anything.
/// Largest first, so that small outputs ahead of a large one never hold
/// the large one back: when this selection is below the fee, no other
/// selection of the candidates reaches it.
///
/// # Errors
///
/// [`NothingSwept`], naming which of its three cases.
pub(super) fn sweep(
    candidates: &[OutputCandidate],
    max_inputs: usize,
    fee_for: impl FnOnce(usize) -> Option<u64>,
) -> Result<Swept, NothingSwept> {
    // The largest, then back in the candidates' order. Both sorts are
    // stable, so equal amounts keep that order too.
    let mut ranked: Vec<(usize, &OutputCandidate)> = candidates.iter().enumerate().collect();
    ranked.sort_by_key(|(_, c)| std::cmp::Reverse(c.amount.to_raw()));
    ranked.truncate(max_inputs);
    ranked.sort_by_key(|(at, _)| *at);
    let taken: Vec<&OutputCandidate> = ranked.into_iter().map(|(_, c)| c).collect();
    if taken.is_empty() {
        return Err(NothingSwept::NoCandidate);
    }
    // A wallet's money fits `u64` (the supply cap), so the sum saturating
    // is unreachable; a saturated sum would only fail the balance check
    // the signer makes.
    let total = taken
        .iter()
        .fold(0u64, |sum, c| sum.saturating_add(c.amount.to_raw()));
    let fee = fee_for(taken.len()).ok_or(NothingSwept::FeeOverflow)?;
    let needed = fee.saturating_add(MIN_NON_COINBASE_OUTPUTS as u64);
    let payments = total
        .checked_sub(fee)
        .and_then(split_across_minimum_outputs)
        .ok_or(NothingSwept::BelowFee { needed })?;
    let indices = SelectedInputs::within_limit(taken.iter().map(|c| c.index).collect(), max_inputs)
        .expect("`take(max_inputs)` bounds the count");
    Ok(Swept {
        selection: SelectedOutputs {
            indices,
            total_covered: AtomicUnits::from_raw(total),
        },
        fee: AtomicUnits::from_raw(fee),
        payments,
    })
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
    /// The selection of a sweep, in place of the selector's
    /// (`build_select_sync` gives the checks that ran before it, under the
    /// same lock). It takes the candidates ([`sweep`]), sets the payments'
    /// amounts on a copy of `request`, and reserves the inputs as a
    /// payment's selection does.
    #[allow(clippy::too_many_arguments)] // one selection's facts, each read before the lock.
    pub(super) fn sweep_selected(
        &self,
        request: &TxRequest,
        view: &SpendView,
        partition: &CandidatePartition,
        max_inputs: usize,
        mut state: MutexGuard<'_, PendingTxState>,
        (synced, tip_hash): (shekyl_types::BlockHeight, shekyl_types::BlockHash),
        directive_for: impl Fn(usize) -> Option<FeeDirective>,
    ) -> Result<BuildSelected, SendError> {
        let refuse = |err: SendError| {
            emit_pending_tx_diagnostic(
                self.sink.as_ref(),
                PendingTxDiagnostic::BuildFailed {
                    kind: build_error_kind(&err),
                },
            );
            err
        };
        let no_fee = || SendError::BuildInvariant {
            reason: "the fee does not fit in u64",
        };
        let Swept {
            selection,
            fee,
            payments,
        } = sweep(&partition.candidates, max_inputs, |inputs| {
            directive_for(inputs).map(|directive| directive.fee_no_change)
        })
        .map_err(|nothing| {
            refuse(match nothing {
                // Nothing to spend now: the refusal says whether waiting
                // brings it (an output not yet spendable, the tree behind).
                NothingSwept::NoCandidate => partition.refusal(1, view.horizon),
                NothingSwept::BelowFee { needed } => partition.refusal(needed, view.horizon),
                NothingSwept::FeeOverflow => no_fee(),
            })
        })?;
        let fee_directive = directive_for(selection.indices.len()).ok_or_else(no_fee)?;

        let mut request = request.clone();
        for (recipient, amount) in request.recipients.iter_mut().zip(payments) {
            recipient.amount_atomic_units = AtomicUnits::from_raw(amount);
        }

        // A candidate's index is its place in `view.outputs`.
        let mut picks = Vec::with_capacity(selection.indices.len());
        for &index in selection.indices.as_slice() {
            let fact = view.outputs.get(index).ok_or(SendError::BuildInvariant {
                reason: "a swept candidate is not in the view it came from",
            })?;
            picks.push((fact.gindex, fact.amount));
        }
        let funds = SelectionFunds {
            needed: selection.total_covered.to_raw(),
            spendable_now: partition.spendable_now,
            pending_rebuild: partition.pending_rebuild,
            selected: picks
                .iter()
                .map(|(gindex, amount)| (*gindex, amount.to_raw()))
                .collect(),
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
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidates(amounts: &[u64]) -> Vec<OutputCandidate> {
        amounts
            .iter()
            .enumerate()
            .map(|(index, amount)| OutputCandidate {
                index,
                amount: AtomicUnits::from_raw(*amount),
            })
            .collect()
    }

    /// The payments and the fee sum to what the inputs hold: nothing is
    /// left for a change output. Red edit: split `total` instead of
    /// `total - fee`.
    #[test]
    fn a_sweep_pays_everything_past_the_fee() {
        let swept = sweep(&candidates(&[700, 301]), 8, |inputs| {
            assert_eq!(inputs, 2);
            Some(100)
        })
        .expect("the candidates cover the fee");
        assert_eq!(swept.selection.indices.as_slice(), &[0, 1]);
        assert_eq!(swept.selection.total_covered.to_raw(), 1_001);
        assert_eq!(swept.fee.to_raw(), 100);
        assert_eq!(swept.payments, [450, 451]);
        assert_eq!(swept.payments.iter().sum::<u64>() + 100, 1_001);
    }

    /// More candidates than one transaction spends: the sweep takes the
    /// limit's count of the largest and prices that count. Red edit: drop
    /// the `truncate`.
    #[test]
    fn a_sweep_takes_no_more_inputs_than_one_transaction_spends() {
        let swept = sweep(&candidates(&[10, 20, 30]), 2, |inputs| {
            assert_eq!(inputs, 2);
            Some(4)
        })
        .expect("two inputs cover the fee");
        assert_eq!(swept.selection.indices.as_slice(), &[1, 2]);
        assert_eq!(swept.payments, [23, 23]);
    }

    /// Small outputs ahead of a large one do not hold it back: a sweep
    /// that took the first of them would be below the fee at every look,
    /// and the large output would never leave. Red edit: take the first
    /// `max_inputs` candidates.
    #[test]
    fn small_outputs_ahead_of_a_large_one_do_not_strand_it() {
        let swept = sweep(&candidates(&[1, 1, 1_000, 1]), 2, |inputs| {
            assert_eq!(inputs, 2);
            Some(100)
        })
        .expect("the largest two cover the fee");
        assert_eq!(swept.selection.indices.as_slice(), &[0, 2]);
        assert_eq!(swept.selection.total_covered.to_raw(), 1_001);
        assert_eq!(swept.payments, [450, 451]);
    }

    /// Each refusal names its case.
    #[test]
    fn a_sweep_of_nothing_or_of_less_than_the_fee_is_refused() {
        assert_eq!(
            sweep(&[], 8, |_| Some(1)).unwrap_err(),
            NothingSwept::NoCandidate
        );
        assert_eq!(
            sweep(&candidates(&[5]), 8, |_| None).unwrap_err(),
            NothingSwept::FeeOverflow
        );
        // The fee and one unit for each payment is the least a sweep moves.
        assert_eq!(
            sweep(&candidates(&[101]), 8, |_| Some(100)).unwrap_err(),
            NothingSwept::BelowFee { needed: 102 }
        );
        assert!(sweep(&candidates(&[102]), 8, |_| Some(100)).is_ok());
    }
}
