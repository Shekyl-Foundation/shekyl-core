// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A persona whose whole bond was slashed (`MARKET_STAKE_ENTRY.md` SL-D13,
//! "A fully slashed persona exits with no release"): it owes no exit, so its
//! drain returns its two coins to the principal with no release before it.
//!
//! The record is the wallet's own finding, saved once it is final. The node's
//! bond record said the bonded total was zero at a block, and that block was
//! still in the wallet's chain `max_reorg_depth` blocks later, so no reorg
//! the wallet tolerates can bring the bond back. Nothing on the chain marks
//! such an exit, so this record is what tells every later reader that the
//! persona has left: the drain's witness, the dispatch seam, the exit leg's
//! sorting, the claim leg and the next stake's wait.
//!
//! It lives the way an [`EndedPlan`](super::EndedPlan) does: from the finding
//! until the persona's own coins are drained and its slot is retired, then
//! the retired set drops it.

use serde::{Deserialize, Serialize};
use shekyl_types::{BlockHeight, PCanonicalId, PSlot};

/// A stopped persona whose bond is slashed to zero, as a finding at the
/// wallet's reorg depth.
///
/// `P`-side behavioral history, like [`EndedPlan`](super::EndedPlan):
/// redacted `Debug`.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub struct SlashedExit {
    /// The persona's slot ordinal, kept derivable until its drain is done.
    pub p_slot: PSlot,
    /// The persona whose bond was slashed to zero.
    pub persona: PCanonicalId,
    /// The wallet's tip when the finding was saved. The persona's slot counts
    /// as drained only once the sealed scan has covered this block: before
    /// that, a coin missing from the scan may be one it has not reached.
    pub noted_at: BlockHeight,
}

impl std::fmt::Debug for SlashedExit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlashedExit")
            .field("p_slot", &"<redacted>")
            .field("persona", &"<redacted>")
            .field("noted_at", &self.noted_at)
            .finish()
    }
}

impl super::PendingPostBlock {
    /// Whether `persona` was found slashed to zero: it owes no exit, and its
    /// drain empties it.
    #[must_use]
    pub fn has_slashed_exit_for(&self, persona: &PCanonicalId) -> bool {
        self.slashed_exits.iter().any(|e| &e.persona == persona)
    }
}

#[cfg(test)]
#[path = "slashed_exit_tests.rs"]
mod tests;
