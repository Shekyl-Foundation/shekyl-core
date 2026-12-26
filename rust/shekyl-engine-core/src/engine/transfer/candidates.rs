// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The build's view of the wallet's outputs: which a selector may pick, and,
//! when they do not cover the send, which refusal names what is in the way.
//!
//! Each output is classified once by the one classifier
//! ([`shekyl_engine_state::TransferDetails::state`], A17) at the build's
//! horizon, the same horizon its reference block was bound from, by the
//! ledger owner ([`super::super::ledger_spend`]). The tree gate is applied
//! after the classifier: an output spendable by the rule is a candidate when
//! the wallet's tree has reached the reference and can serve that output's
//! path, and money waiting on the rebuild otherwise. Outputs reserved by
//! other built, unsubmitted sends are skipped here, under the pending-tx
//! lock: they are spendable money already promised.

use std::collections::HashSet;

use shekyl_engine_state::SpendHorizon;
use shekyl_types::{BlockCount, BlockHeight};

use super::super::error::SendError;
use super::super::ledger_spend::{SpendClass, SpendFact};
use super::super::output_selector::OutputCandidate;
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
    /// Received and not yet spendable, `(wait, eligible_height, amount)`
    /// each: the blocks until it is spendable ([`SpendHorizon::wait`]),
    /// and its eligible height.
    pub incoming: Vec<(BlockCount, BlockHeight, u64)>,
    /// Σ of [`Self::incoming`].
    pub incoming_total: u64,
}

impl CandidatePartition {
    /// Partition the outputs the ledger owner classified at the build's
    /// horizon ([`spend_facts_of`](super::super::ledger_spend::spend_facts_of)),
    /// skipping those `reserved` by other builds. A candidate's index is its
    /// place in `outputs`: the selector picks places in this one answer,
    /// and the build names its picks by global index before it reserves
    /// them.
    pub fn of(outputs: &[SpendFact], reserved: &HashSet<OutputId>) -> Self {
        let mut partition = Self::default();
        for (index, fact) in outputs.iter().enumerate() {
            if reserved.contains(&fact.gindex) {
                continue;
            }
            let raw = fact.amount.to_raw();
            match fact.class {
                SpendClass::Ready => {
                    partition.spendable_now = partition.spendable_now.saturating_add(raw);
                    partition.candidates.push(OutputCandidate {
                        index,
                        amount: fact.amount,
                    });
                }
                SpendClass::Rebuilding => {
                    partition.pending_rebuild = partition.pending_rebuild.saturating_add(raw);
                }
                SpendClass::Incoming { eligible, wait } => {
                    partition.incoming_total = partition.incoming_total.saturating_add(raw);
                    partition.incoming.push((wait, eligible, raw));
                }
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
    /// incoming outputs exist only relative to one. The wait is the
    /// [`SpendHorizon::wait`] of the output that closes the gap, the
    /// incoming outputs counted soonest first.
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
                // Report the wait until *enough* incoming outputs are
                // spendable — accumulate soonest first until the shortfall is
                // covered, not just the soonest (which alone may not suffice).
                let shortfall = needed.saturating_sub(with_rebuild);
                let mut by_wait = self.incoming.clone();
                by_wait.sort_unstable_by_key(|&(wait, eligible, _)| (wait, eligible));
                let mut covered: u64 = 0;
                let (mut wait_blocks, mut eligible_height) =
                    (BlockCount::ZERO, reference_block_height);
                for (wait, eligible, amount) in by_wait {
                    (wait_blocks, eligible_height) = (wait, eligible);
                    covered = covered.saturating_add(amount);
                    if covered >= shortfall {
                        break;
                    }
                }
                return SendError::OutputNotYetSpendable {
                    eligible_height,
                    reference_block_height,
                    wait_blocks,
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

    /// [`SendError::SpendUnavailableRebuilding`] with every candidate moved
    /// from spendable to waiting: the build's reference has left the tree's
    /// snapshot ring, and every candidate was admitted at that one
    /// reference, so the tree can serve none of them, selected or not.
    pub(super) fn none_ready(&self) -> SendError {
        self.waiting(self.spendable_now)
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
