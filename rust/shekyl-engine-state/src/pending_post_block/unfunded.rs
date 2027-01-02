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
use shekyl_types::{ChainCount, PCanonicalId, PSlot};
use shekyl_units::AtomicUnits;

use super::{OutcomeKind, PlannedPosture};

/// A stake whose funding has not been signed. The wallet holds at most one.
/// Nothing is on the chain for its persona, no output is reserved for it, and
/// its slot is still the next one: an unfunded stake that ends retires
/// nothing and drains nothing.
///
/// `P`-side behavioral history, like
/// [`PendingBondPlan`](super::PendingBondPlan): redacted `Debug`.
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
    Unheld,
    /// Every shard was held, and the wallet's balance no longer covered the
    /// bond and its fees.
    BalanceShort,
}

impl From<UnfundedEnding> for OutcomeKind {
    fn from(ending: UnfundedEnding) -> Self {
        match ending {
            UnfundedEnding::Cancelled => Self::Cancelled,
            UnfundedEnding::Unheld => Self::Unheld,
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
}

#[cfg(test)]
#[path = "unfunded_tests.rs"]
mod tests;
