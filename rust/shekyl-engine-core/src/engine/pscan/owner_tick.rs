// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The parts of the stake lifecycle owner's tick that the sweep reads off
//! its own scan and the pending file's record (`STAKE_LIFECYCLE.md` §6.0,
//! "The tick").
//!
//! The record is the one the owner published: what the pending file holds
//! as of its last applied write. A plan the owner saved after it is read at
//! the next tick. Each function is the same reading the dispatch tick makes
//! today, so the owner judges by the same clock and the same coins
//! (`bond_plan.rs`).

#![expect(
    dead_code,
    reason = "the sweep builds the owner's tick once the stake engine hosts the owner"
)]

use std::collections::BTreeMap;

use shekyl_engine_state::pending_post_block::{EntryGap, WaitingStake};
use shekyl_engine_state::{PendingPostBlock, PlanWait};
use shekyl_types::{BlockCount, ChainCount, GlobalOutputIndex, PSlot};

use super::super::bond_plan::{
    canonical_reference, is_due, past_max_wait, plan_due, FundingPlace, LandedFunding,
};
use super::super::stake_lifecycle::{FundingFound, PlanTime};

/// `C4`: the funding each plan still waiting for it, and each ended plan
/// still waiting for its send, found among the scan's live coins: the
/// outputs its funding transaction paid the persona's slot, and the highest
/// block they are in.
pub(crate) fn funding_found(
    block: &PendingPostBlock,
    landed: &LandedFunding,
) -> BTreeMap<PSlot, FundingFound> {
    let found = |slot: PSlot, tx| {
        let outputs = landed.get(&(slot, tx))?;
        let funded_through = outputs.iter().map(|(_, height)| *height).max()?;
        let gindexes = outputs.iter().map(|(gindex, _)| *gindex).collect();
        Some((
            slot,
            FundingFound {
                gindexes,
                funded_through,
            },
        ))
    };
    let plans = block
        .plans()
        .iter()
        .filter(|plan| plan.funding_gindexes.is_empty())
        .filter_map(|plan| found(plan.p_slot, plan.funding_tx));
    let ended = block
        .ended_plans()
        .iter()
        .filter_map(|row| found(row.p_slot, row.awaiting_funding?));
    plans.chain(ended).collect()
}

/// The time conditions each plan and each post never sent reads at `tip`,
/// by slot.
///
/// - A plan's due is [`plan_due`] over its reserved funding; a plan whose
///   funding has no live coin has none, and no entry (`C5` ends it).
/// - Its entry gap is reached once no gap is pending: a gap that waits for
///   another persona's stop is not, and a gap with its end is folded into
///   the due.
/// - It has waited out once its saved wait counts toward the maximum and
///   the maximum has passed since its due.
/// - A post never sent has aged when it is due and its reference is no
///   longer the canonical one for `tip` (BD-Q3 Rule 1).
pub(crate) fn plan_times(
    block: &PendingPostBlock,
    funding: &BTreeMap<GlobalOutputIndex, FundingPlace>,
    reorg_depth: BlockCount,
    tip: ChainCount,
) -> BTreeMap<PSlot, PlanTime> {
    let plans = block.plans().iter().filter_map(|plan| {
        let due_at = plan_due(plan, funding, reorg_depth)?;
        let time = PlanTime {
            due_at,
            due: is_due(due_at, tip),
            gap_reached: match plan.entry_gap {
                Some(EntryGap::AwaitingDrop) => false,
                Some(EntryGap::Until(_)) | None => true,
            },
            waited_out: plan.wait.is_some_and(PlanWait::is_limited) && past_max_wait(due_at, tip),
            aged: false,
        };
        Some((plan.p_slot, time))
    });
    let canonical = canonical_reference(tip);
    let posts = block
        .waiting_stakes()
        .filter_map(|waiting| match waiting {
            WaitingStake::Unsent(post) => Some(post),
            WaitingStake::Plan(_) => None,
        })
        .map(|post| {
            let due = is_due(post.due, tip);
            let time = PlanTime {
                due_at: post.due,
                due,
                gap_reached: true,
                waited_out: false,
                aged: due && canonical.is_some_and(|reference| reference != post.reference_height),
            };
            (post.p_slot, time)
        });
    plans.chain(posts).collect()
}
