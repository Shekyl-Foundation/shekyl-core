// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A stake before it is funded (`MARKET_STAKE_ENTRY.md` SL-D11, SL-D19): the
//! request saves it, the wallet gathers its shards, and only then is its
//! funding priced and sent.
//!
//! The record holds what must outlive a session: which persona, which
//! shards, and the amount the owner approved. How many shards are held is
//! the body store's to say, and whether this session may send the funding is
//! the session's, so neither is saved here to go stale.

use serde::{Deserialize, Serialize};
use shekyl_types::{BlockHeight, ChainCount, PCanonicalId, PSlot};
use shekyl_units::AtomicUnits;

use super::{OutcomeKind, PendingBondPlan, PlannedPosture, RecordKind, StakingOutcome};

/// A stake whose funding has not been signed. The wallet holds at most one.
/// Nothing is on the chain for its persona, no output is reserved for it, and
/// its slot is still the next one: an unfunded stake that ends retires
/// nothing and drains nothing.
///
/// `P`-side behavioral history, like [`PendingBondPlan`]: redacted `Debug`.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub struct UnfundedStake {
    /// The slot of the persona the stake is for.
    pub p_slot: PSlot,
    /// The persona the stake is for.
    pub persona: PCanonicalId,
    /// The obligation the bond takes on, chosen at the request and never
    /// swapped.
    pub posture: PlannedPosture,
    /// What the owner approved: the bond and its fees, before the privacy
    /// cover. A stake that has come to need more is not funded until the
    /// owner agrees to the new amount.
    pub amount: AtomicUnits,
    /// The first count at which the join is admissible, when a named shard
    /// was final and not yet priced at the request (SL-D17).
    pub admissible_from: Option<ChainCount>,
}

impl std::fmt::Debug for UnfundedStake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UnfundedStake(<redacted unfunded-stake>)")
    }
}

/// How a stake ended before it was funded. Nothing was set aside for it, so
/// nothing returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnfundedEnding {
    /// The owner cancelled it.
    Cancelled,
    /// Nobody serves a shard it names, and the wallet's node has discarded
    /// it, so the bond could never be kept.
    Ungathered,
    /// Every shard was held, and the wallet's balance no longer covered the
    /// bond and its fees.
    BalanceShort,
}

impl From<UnfundedEnding> for OutcomeKind {
    fn from(ending: UnfundedEnding) -> Self {
        match ending {
            UnfundedEnding::Cancelled => Self::Cancelled,
            UnfundedEnding::Ungathered => Self::Ungathered,
            UnfundedEnding::BalanceShort => Self::BalanceShort,
        }
    }
}

impl super::PendingPostBlock {
    /// The stake being gathered, or held and waiting to be funded.
    #[must_use]
    pub fn unfunded(&self) -> Option<&UnfundedStake> {
        self.unfunded.as_ref()
    }

    /// Save a stake at the request. Refused (`false`) while another is
    /// unfunded, or while its persona has a stake of any stage.
    #[must_use]
    pub fn save_unfunded(&mut self, stake: UnfundedStake) -> bool {
        if self.unfunded.is_some() || self.has_live_post_for(&stake.persona) {
            return false;
        }
        self.replace_outcome(RecordKind::Post, &stake.persona);
        self.unfunded = Some(stake);
        true
    }

    /// Record the signed funding: the unfunded stake becomes `plan` in one
    /// mutation, and from here only `unstake` withdraws it. Returns the stake
    /// the plan replaced, which undoes the change
    /// ([`Self::unfund`]). `None`, and nothing changed, when `plan`'s persona
    /// has no unfunded stake: the owner cancelled it while its funding was
    /// being built, and that funding is discarded unsent.
    #[must_use]
    pub fn fund(&mut self, plan: PendingBondPlan) -> Option<UnfundedStake> {
        let stake = self
            .unfunded
            .take_if(|stake| stake.persona == plan.persona)?;
        self.plans.push(plan);
        Some(stake)
    }

    /// Undo [`Self::fund`]: the plan of `stake`'s persona goes and `stake`
    /// is unfunded again. For a save that was not confirmed, so a plan a
    /// power loss could take is never sent for. `None` when the persona has
    /// no plan.
    #[must_use]
    pub fn unfund(&mut self, stake: UnfundedStake) -> Option<PendingBondPlan> {
        let idx = self.plans.iter().position(|p| p.persona == stake.persona)?;
        let plan = self.plans.remove(idx);
        self.generation += 1;
        self.unfunded = Some(stake);
        Some(plan)
    }

    /// Change the amount of `persona`'s unfunded stake to what its owner has
    /// now approved. Returns whether the record changed.
    #[must_use]
    pub fn approve_amount(&mut self, persona: &PCanonicalId, amount: AtomicUnits) -> bool {
        match &mut self.unfunded {
            Some(stake) if stake.persona == *persona && stake.amount != amount => {
                stake.amount = amount;
                true
            }
            _ => false,
        }
    }

    /// End `persona`'s unfunded stake and write its outcome, in one mutation.
    /// `None` when the persona has no unfunded stake: it was funded or ended
    /// first.
    #[must_use]
    pub fn end_unfunded(
        &mut self,
        persona: &PCanonicalId,
        ending: UnfundedEnding,
        at_height: BlockHeight,
    ) -> Option<UnfundedStake> {
        let stake = self.unfunded.take_if(|stake| stake.persona == *persona)?;
        self.replace_outcome(RecordKind::Post, persona);
        self.outcomes.push(StakingOutcome {
            kind: RecordKind::Post,
            persona: *persona,
            outcome: OutcomeKind::from(ending),
            at_height,
            sent: false,
        });
        Some(stake)
    }
}

#[cfg(test)]
#[path = "unfunded_tests.rs"]
mod tests;
