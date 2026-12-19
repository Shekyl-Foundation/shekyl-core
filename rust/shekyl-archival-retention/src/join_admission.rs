// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! When a closed shard can first be joined by a compact bond.
//!
//! CEN-J15 reads two things at the join's parent `P`:
//!
//! - **final:** `close + reorg_cap <= P`;
//! - **priced:** `r_market(shard, w)` exists for `w`, the slash watermark as
//!   of `P`. The rows of epoch `w` are written by its slash pass, over the
//!   shards final as of that pass's parent.
//!
//! The priced operand lifts last: a pass that prices the shard already saw it
//! final. So the first admissible join is the block after the first pass that
//! prices it, and every later pass prices it too.
//!
//! The wallet plans a stake with this and the chain's scenarios place their
//! joins with it, so the two cannot disagree about the block.

use shekyl_types::{BlockCount, BlockHeight, SettlementEpoch};

use crate::constants::SLASH_GRACE_EPOCHS;
use crate::SettlementSchedule;

/// The first settlement epoch whose slash pass prices a shard that closed at
/// `closed_at`: the first `w` with
/// `closed_at + reorg_cap + 1 <= slash_deadline_height(w)`.
///
/// The pass for `w` is the last block of epoch `w + SLASH_GRACE_EPOCHS`, so
/// the first one at or after a height is in that height's own epoch.
/// Saturates at the top of the height range, where no chain reaches.
#[must_use]
pub const fn first_pricing_epoch(
    schedule: SettlementSchedule,
    reorg_cap: BlockCount,
    closed_at: BlockHeight,
) -> SettlementEpoch {
    let final_for_a_pass_at = closed_at
        .to_raw()
        .saturating_add(reorg_cap.to_raw())
        .saturating_add(1);
    SettlementEpoch::from_raw(
        schedule
            .epoch_at_height(final_for_a_pass_at)
            .saturating_sub(SLASH_GRACE_EPOCHS),
    )
}

/// The first height at which a compact join onto a shard that closed at
/// `closed_at` connects: the block after the pass that first prices it
/// ([`first_pricing_epoch`]). One block earlier CEN-J15 refuses it.
#[must_use]
pub const fn first_admissible_join(
    schedule: SettlementSchedule,
    reorg_cap: BlockCount,
    closed_at: BlockHeight,
) -> BlockHeight {
    let epoch = first_pricing_epoch(schedule, reorg_cap, closed_at);
    BlockHeight::from_raw(
        schedule
            .slash_deadline_height(epoch.to_raw())
            .saturating_add(1),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SettlementEpochBlocks;

    fn schedule(blocks: u64) -> SettlementSchedule {
        SettlementSchedule::new(SettlementEpochBlocks::new(blocks).expect("not zero"))
    }

    /// The closed form is the definition: the first epoch whose pass is at or
    /// after `closed_at + reorg_cap + 1`, found here by search. Red edit:
    /// drop the `+ 1` (a shard final exactly at the pass is then priced one
    /// epoch early).
    #[test]
    fn the_pricing_epoch_is_the_first_whose_pass_sees_the_shard_final() {
        for blocks in [2, 3, 7, 20] {
            let schedule = schedule(blocks);
            for cap in 0..12 {
                for close in 0..70 {
                    let searched = (0u64..)
                        .find(|&w| schedule.slash_deadline_height(w) > close + cap)
                        .expect("a pass follows every height");
                    assert_eq!(
                        first_pricing_epoch(
                            schedule,
                            BlockCount::from_raw(cap),
                            BlockHeight::from_raw(close)
                        ),
                        SettlementEpoch::from_raw(searched),
                        "epoch {blocks}, cap {cap}, close {close}"
                    );
                }
            }
        }
    }

    /// The join is the block after the pass, on the shipped schedule: a shard
    /// that closes in the chain's first blocks is priced by the pass at the
    /// end of epoch 1.
    #[test]
    fn the_join_follows_the_pass_that_prices_the_shard() {
        let join = first_admissible_join(
            SettlementSchedule::GENESIS,
            BlockCount::from_raw(crate::ARCHIVAL_REORG_DEPTH_BLOCKS),
            BlockHeight::from_raw(100),
        );
        assert_eq!(
            join.to_raw(),
            SettlementSchedule::GENESIS.slash_deadline_height(0) + 1
        );
        assert_eq!(join.to_raw(), 2 * crate::SETTLEMENT_EPOCH_BLOCKS);
    }

    /// The top of the range saturates instead of wrapping.
    #[test]
    fn the_top_of_the_height_range_does_not_wrap() {
        let top = BlockHeight::from_raw(u64::MAX);
        let join = first_admissible_join(
            SettlementSchedule::GENESIS,
            BlockCount::from_raw(u64::MAX),
            top,
        );
        assert!(join.to_raw() > u64::MAX - 2 * crate::SETTLEMENT_EPOCH_BLOCKS);
    }
}
