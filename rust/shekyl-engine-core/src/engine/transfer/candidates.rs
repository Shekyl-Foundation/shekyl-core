// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The build's view of the wallet's outputs: which a selector may pick, and,
//! when they do not cover the send, which refusal names what is in the way.
//!
//! Each output is classified once by the one classifier
//! ([`shekyl_engine_state::TransferDetails::state`], A17) at the build's
//! horizon, the same horizon its reference block was bound from. The tree
//! gate is applied after the classifier: an output spendable by the rule is
//! a candidate when the wallet's tree has reached the reference and can
//! serve that output's path, and money waiting on the rebuild otherwise. Outputs reserved by other built,
//! unsubmitted sends are skipped: they are spendable money already promised.

use std::collections::HashSet;

use shekyl_engine_state::{OutputState, SpendHorizon, WalletLedger};
use shekyl_types::BlockHeight;

use super::super::error::SendError;
use super::super::output_selector::OutputCandidate;
use super::support::TreeSpendGate;
use super::types::OutputId;

/// The wallet's outputs at one horizon, as a build sees them. Amounts are
/// raw atomic units; every total saturates (a wallet's money fits `u64`).
#[derive(Debug, Default)]
pub(super) struct CandidatePartition {
    /// Spendable and covered by the wallet's tree: what a selector may pick.
    pub candidates: Vec<OutputCandidate>,
    /// Σ of the candidates.
    pub spendable_now: u64,
    /// Spendable by the rule while the wallet's tree has not reached the
    /// reference block, or cannot serve the output's path yet: the
    /// rebuild's money, which the balance shows as still syncing.
    pub pending_rebuild: u64,
    /// Received and not yet spendable, `(eligible_height, amount)` each.
    pub incoming: Vec<(BlockHeight, u64)>,
    /// Σ of [`Self::incoming`].
    pub incoming_total: u64,
}

impl CandidatePartition {
    /// Classify `wallet`'s outputs at `horizon`, skipping those `reserved`
    /// by other builds, with the tree gate applied to the spendable ones.
    pub fn of(
        wallet: &WalletLedger,
        horizon: SpendHorizon,
        tree_gate: &TreeSpendGate,
        reserved: &HashSet<OutputId>,
    ) -> Self {
        let locks = wallet.spend_locks();
        let mut partition = Self::default();
        for (index, td) in wallet.ledger.transfers().iter().enumerate() {
            if reserved.contains(&index) {
                continue;
            }
            let amount = td.amount();
            let raw = amount.to_raw();
            match td.state(horizon, &locks) {
                OutputState::Spendable => {
                    // The gate asks whether the wallet's tree has reached
                    // the horizon's reference, and whether it holds this
                    // output's path: the balance's predicate.
                    let covered = tree_gate.serves(horizon, td);
                    if covered {
                        partition.spendable_now = partition.spendable_now.saturating_add(raw);
                        partition.candidates.push(OutputCandidate { index, amount });
                    } else {
                        partition.pending_rebuild = partition.pending_rebuild.saturating_add(raw);
                    }
                }
                OutputState::Incoming => {
                    partition.incoming_total = partition.incoming_total.saturating_add(raw);
                    partition.incoming.push((td.eligible_height, raw));
                }
                OutputState::Spent | OutputState::Unspendable | OutputState::InFlight => {}
            }
        }
        partition
    }

    /// Why the candidates do not cover `needed`, preferring the
    /// soonest-healing explanation (CT-5 §3.2.1 D3, C2):
    ///
    /// 1. **The rebuild** — the tree is still reaching the reference, and
    ///    the money waiting on it closes the gap: it heals as the tree
    ///    advances ([`SendError::SpendUnavailableRebuilding`]).
    /// 2. **Incoming money** — received outputs not yet spendable close the
    ///    gap: it heals as the tip advances, and the refusal names the
    ///    wait until enough of them are spendable
    ///    ([`SendError::OutputNotYetSpendable`]).
    /// 3. Otherwise the wallet is short ([`SendError::InsufficientFunds`]):
    ///    `available` is its spendable money (the rebuild's included) plus
    ///    its incoming outputs, less what other built sends reserve. It
    ///    leaves out the change of in-flight sends, which is not an output
    ///    yet.
    ///
    /// Arm 2 is reached only when `horizon` anchors a reference, since
    /// incoming outputs exist only relative to one. The wait is
    /// [`SpendHorizon::wait`] at the eligible height that closes the gap.
    pub fn refusal(&self, needed: u64, horizon: SpendHorizon) -> SendError {
        let with_rebuild = self.spendable_now.saturating_add(self.pending_rebuild);
        let available = with_rebuild.saturating_add(self.incoming_total);
        if self.pending_rebuild > 0 && self.spendable_now < needed && with_rebuild >= needed {
            return SendError::SpendUnavailableRebuilding {
                needed,
                spendable_now: self.spendable_now,
                pending_rebuild: self.pending_rebuild,
            };
        }
        if let Some(reference_block_height) = horizon.reference() {
            if self.incoming_total > 0 && with_rebuild < needed && available >= needed {
                // Report the height by which *enough* incoming outputs are
                // spendable — accumulate soonest first until the shortfall is
                // covered, not just the soonest (which alone may not suffice).
                let shortfall = needed.saturating_sub(with_rebuild);
                let mut by_eligible = self.incoming.clone();
                by_eligible.sort_unstable_by_key(|&(eligible, _)| eligible);
                let mut covered: u64 = 0;
                let mut eligible_height = reference_block_height;
                for (eligible, amount) in by_eligible {
                    eligible_height = eligible;
                    covered = covered.saturating_add(amount);
                    if covered >= shortfall {
                        break;
                    }
                }
                return SendError::OutputNotYetSpendable {
                    eligible_height,
                    reference_block_height,
                    wait_blocks: horizon.wait(eligible_height),
                };
            }
        }
        SendError::InsufficientFunds { needed, available }
    }
}

/// What the selection counted, kept for the one refusal that can follow it:
/// the curve tree unable to serve what the selection read as ready, a
/// selected input the refresh has not registered and resolved, or the
/// reference after an ingest dropped it from the snapshot ring (`CA-7`,
/// [`super::super::spend_readiness::Unserved`]). The selection read the
/// tree's readiness first, so this is a race with a refresh, and the
/// actor's refusal is the backstop.
pub(super) struct SelectionFunds {
    /// Payments, fee and the change floor the selection covered.
    pub(super) needed: u64,
    /// The candidates' total.
    pub(super) spendable_now: u64,
    /// The rebuild's money at selection.
    pub(super) pending_rebuild: u64,
    /// Each selected input's amount, by its gindex.
    pub(super) selected: Vec<(shekyl_curve_tree::Gindex, u64)>,
}

impl SelectionFunds {
    /// [`SendError::SpendUnavailableRebuilding`] with the declined input
    /// moved from spendable to waiting: not ready to spend yet, still
    /// syncing. The other inputs may be in the same state; the next build
    /// reads the tree again.
    pub(super) fn not_ready(&self, declined: shekyl_curve_tree::Gindex) -> SendError {
        self.waiting(
            self.selected
                .iter()
                .find(|(gindex, _)| *gindex == declined)
                .map_or(0, |(_, amount)| *amount),
        )
    }

    /// [`SendError::SpendUnavailableRebuilding`] with every selected input
    /// moved from spendable to waiting: the tree can serve none of them at
    /// the build's reference, which has left its snapshot ring.
    pub(super) fn none_ready(&self) -> SendError {
        self.waiting(
            self.selected
                .iter()
                .fold(0u64, |total, (_, amount)| total.saturating_add(*amount)),
        )
    }

    /// The refusal with `amount` moved from spendable to waiting.
    fn waiting(&self, amount: u64) -> SendError {
        SendError::SpendUnavailableRebuilding {
            needed: self.needed,
            spendable_now: self.spendable_now.saturating_sub(amount),
            pending_rebuild: self.pending_rebuild.saturating_add(amount),
        }
    }
}
