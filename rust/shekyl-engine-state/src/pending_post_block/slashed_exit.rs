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

use std::collections::BTreeSet;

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

/// A slashed exit whose drain is done. Constructible only by
/// [`PendingPostBlock::drained_slashed_exits`](super::PendingPostBlock::drained_slashed_exits),
/// so holding one is the predicate: the sealed scan covers the block the
/// finding was saved at, the slot holds none of the persona's own coins, and
/// no drain is in flight.
///
/// Not persisted. The actor's funded gate still refuses a slot that gained a
/// coin of its own after the read that produced this value.
#[derive(Clone, PartialEq, Eq)]
pub struct DrainedSlashedExit {
    exit: SlashedExit,
}

impl DrainedSlashedExit {
    /// The persona whose bond was slashed to zero.
    #[must_use]
    pub fn persona(&self) -> PCanonicalId {
        self.exit.persona
    }

    /// The slot the retirement wipes.
    #[must_use]
    pub fn p_slot(&self) -> PSlot {
        self.exit.p_slot
    }
}

impl std::fmt::Debug for DrainedSlashedExit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("DrainedSlashedExit")
            .field(&self.exit)
            .finish()
    }
}

impl super::PendingPostBlock {
    /// The personas found slashed to zero whose slots are not yet retired.
    #[must_use]
    pub fn slashed_exits(&self) -> &[SlashedExit] {
        &self.slashed_exits
    }

    /// Whether `persona` was found slashed to zero: it owes no exit, and its
    /// drain empties it.
    #[must_use]
    pub fn has_slashed_exit_for(&self, persona: &PCanonicalId) -> bool {
        self.slashed_exits.iter().any(|e| &e.persona == persona)
    }

    /// Save the finding that `exit`'s persona was slashed to zero. A persona
    /// is found once: a second finding for it changes nothing. Returns whether
    /// the block changed. A slashed exit reserves nothing, so the generation
    /// does not move.
    pub fn note_slashed_exit(&mut self, exit: SlashedExit) -> bool {
        if self.has_slashed_exit_for(&exit.persona) {
            return false;
        }
        self.slashed_exits.push(exit);
        true
    }

    /// Slashed exits whose persona holds none of its own coins and has no
    /// live drain, judged only once the sealed scan has covered the block the
    /// finding was saved at. `own_coin_slots` is the sealed scan's set of
    /// slots that still hold a coin of their persona's own; a coin anyone else
    /// sent there holds no slot (`MARKET_STAKE_ENTRY.md` SL-D13, condition
    /// 3). The caller retires the persona durably, then
    /// [`Self::drop_retired_slashed_exits`] removes the record.
    pub fn drained_slashed_exits<'a>(
        &'a self,
        own_coin_slots: &'a BTreeSet<PSlot>,
        scanned_through: Option<BlockHeight>,
    ) -> impl Iterator<Item = DrainedSlashedExit> + 'a {
        self.slashed_exits
            .iter()
            .filter(move |exit| {
                scanned_through.is_some_and(|s| s >= exit.noted_at)
                    && !own_coin_slots.contains(&exit.p_slot)
                    && !self.has_live_drain_for(&exit.persona)
            })
            .cloned()
            .map(|exit| DrainedSlashedExit { exit })
    }

    /// Remove every slashed exit whose persona is durably retired. Retire
    /// first, remove second, so a crash between the two leaves a record that
    /// re-fires the retirement, never an unretired persona with no record.
    #[must_use]
    pub fn drop_retired_slashed_exits(
        &mut self,
        retired: &BTreeSet<PCanonicalId>,
    ) -> Vec<SlashedExit> {
        let mut out = Vec::new();
        self.slashed_exits.retain(|exit| {
            if retired.contains(&exit.persona) {
                out.push(exit.clone());
                false
            } else {
                true
            }
        });
        out
    }
}

#[cfg(test)]
#[path = "slashed_exit_tests.rs"]
mod tests;
