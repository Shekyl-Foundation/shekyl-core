// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Frozen facts and emission terms for one member at one epoch (CVP-D1).

use core::num::NonZeroU64;

use shekyl_types::archival::{RMarket, SettlementEpochBlocks, SigmaWorkMilli};
use shekyl_types::{BlockHeight, SettlementEpoch, ShardId};
use shekyl_units::AtomicUnits;

use super::{SettlementSchedule, ShardClose};
use crate::reward_arithmetic::work_milli_from_micro;
use crate::{
    reward_share_floor, scarcity_micro, ParamSet, ShardWorkEntry, Shipped, ValidArchivalParams,
};

/// An epoch's pricing height, settlement horizon and validated price parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochClock {
    epoch: SettlementEpoch,
    close_height: BlockHeight,
    settling_height: BlockHeight,
    blocks: SettlementEpochBlocks,
    age_weight_milli: u64,
}

impl EpochClock {
    /// Price this epoch under the active settlement schedule and shipped archival parameters.
    pub fn for_schedule(epoch: SettlementEpoch, schedule: SettlementSchedule) -> Option<Self> {
        Self::new(epoch, schedule, Shipped::SET)
    }

    /// Construct the pricing clock, or return `None` if the epoch cannot close.
    pub fn new(
        epoch: SettlementEpoch,
        schedule: SettlementSchedule,
        params: ValidArchivalParams,
    ) -> Option<Self> {
        Some(Self {
            epoch,
            close_height: BlockHeight::from_raw(schedule.close_height(epoch.to_raw())?),
            settling_height: BlockHeight::from_raw(schedule.slash_deadline_height(epoch.to_raw())),
            blocks: schedule.blocks(),
            age_weight_milli: params.params().reward_age_weight_milli,
        })
    }

    pub(crate) fn uses(self, schedule: SettlementSchedule) -> bool {
        self.blocks == schedule.blocks()
    }

    /// The epoch being priced.
    pub const fn epoch(self) -> SettlementEpoch {
        self.epoch
    }
    /// The budget close at which age is priced.
    pub const fn close_height(self) -> BlockHeight {
        self.close_height
    }
    /// The slash pass at which membership is frozen.
    pub const fn settling_height(self) -> BlockHeight {
        self.settling_height
    }

    /// The wire term of a positively priced served shard. A validated age
    /// weight bounds the undivided term to u32 even at maximum age and a
    /// market of one (`ArchivalParams::validate`).
    pub fn shard_micro(self, shard: &PersonaShard) -> u32 {
        let age = shard.close.age_milli(self.close_height, self.blocks.get());
        let micro = scarcity_micro(shard.holders.get(), age, self.age_weight_milli);
        u32::try_from(micro).expect("validated age weight bounds every scarcity term")
    }

    /// Sum per-shard micro-units and floor the member's work once.
    pub fn work<'a>(self, shards: impl IntoIterator<Item = &'a PersonaShard>) -> WorkMilli {
        WorkMilli::from_terms(shards.into_iter().map(|shard| self.shard_micro(shard)))
    }
}

/// One served shard with its positive market size and branch-local placement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersonaShard {
    shard: ShardId,
    holders: NonZeroU64,
    close: ShardClose,
}

impl PersonaShard {
    /// Refuse a served shard whose recorded market omits its own claimant.
    pub fn new(
        shard: ShardId,
        r_market: RMarket,
        close: ShardClose,
    ) -> Result<Self, EpochViewError> {
        let holders =
            NonZeroU64::new(r_market.to_raw()).ok_or(EpochViewError::EmptyMarket { shard })?;
        Ok(Self::from_count(shard, holders, close))
    }
    /// The settling fold already holds a positive count.
    pub const fn from_count(shard: ShardId, holders: NonZeroU64, close: ShardClose) -> Self {
        Self {
            shard,
            holders,
            close,
        }
    }
    /// The shard the persona served.
    pub const fn shard(self) -> ShardId {
        self.shard
    }
    /// The frozen number of holders who served.
    pub const fn r_market(self) -> RMarket {
        RMarket::from_raw(self.holders.get())
    }
    /// The closing block, or the shard's open state at settlement.
    pub const fn close(self) -> ShardClose {
        self.close
    }
}

/// A member's work, floored once to milli-units.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkMilli(u64);

/// A member's work sum fits a `u64` (CVP-D1). Both callers of
/// [`WorkMilli::from_terms`] hold a member to at most
/// [`MAX_HOLDINGS_SHARDS`](crate::MAX_HOLDINGS_SHARDS) shards
/// (`ServedCount` in the settling pass, `TooManyShards` in the view), and
/// each term is a `u32` ([`EpochClock::shard_micro`]). The largest sum is
/// 4,096 × (2³² − 1) = 17,592,186,040,320 micro-units, about a millionth of
/// `u64::MAX`, so the sum never saturates.
const _: () = assert!((crate::MAX_HOLDINGS_SHARDS as u64)
    .checked_mul(u32::MAX as u64)
    .is_some());

impl WorkMilli {
    fn from_terms(terms: impl Iterator<Item = u32>) -> Self {
        Self(work_milli_from_micro(
            terms.map(u64::from).fold(0, u64::saturating_add),
        ))
    }
    /// The count in milli-units.
    pub const fn to_raw(self) -> u64 {
        self.0
    }
}

/// Why recorded facts cannot form a member view.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EpochViewError {
    /// An eligible member must have served at least one shard.
    #[error("member has no served shards")]
    EmptyShards,
    /// The member claims more shards than a holdings descriptor can hold.
    #[error("member has {count} served shards, past the holdings bound")]
    TooManyShards { count: usize },
    /// A shard repeats or precedes the previous id.
    #[error("served shards are out of order at {shard}")]
    ShardOrder { shard: ShardId },
    /// Membership entails a positive market on each served shard.
    #[error("served shard {shard} has an empty market")]
    EmptyMarket { shard: ShardId },
    /// A claimed close lies beyond the snapshot which froze the epoch.
    #[error("shard {shard} closed at {close}, after settlement at {settling}")]
    CloseAfterSettlement {
        shard: ShardId,
        close: BlockHeight,
        settling: BlockHeight,
    },
    /// A member's contribution cannot exceed the sum of all contributions.
    #[error("member work {work:?} exceeds stored total {total:?}")]
    WorkAboveTotal {
        work: WorkMilli,
        total: SigmaWorkMilli,
    },
}

/// The wire entries, work and payable reward from the same frozen view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochTerms {
    entries: Vec<ShardWorkEntry>,
    work: WorkMilli,
    reward: AtomicUnits,
}
impl EpochTerms {
    /// Canonical, credited wire entries.
    pub fn entries(&self) -> &[ShardWorkEntry] {
        &self.entries
    }
    /// The member's contribution to the denominator.
    pub const fn work(&self) -> WorkMilli {
        self.work
    }
    /// The reward over the stored denominator and budget.
    pub const fn reward(&self) -> AtomicUnits {
        self.reward
    }
}

/// The validated, ordered, priced member view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonaEpochView {
    clock: EpochClock,
    sigma_work: SigmaWorkMilli,
    budget: AtomicUnits,
    shards: Vec<PersonaShard>,
    terms: EpochTerms,
}

impl PersonaEpochView {
    /// Validate the frozen facts and bind the member's share to them.
    pub fn new(
        clock: EpochClock,
        sigma_work: SigmaWorkMilli,
        budget: AtomicUnits,
        shards: Vec<PersonaShard>,
    ) -> Result<Self, EpochViewError> {
        if shards.is_empty() {
            return Err(EpochViewError::EmptyShards);
        }
        if shards.len() > crate::MAX_HOLDINGS_SHARDS {
            return Err(EpochViewError::TooManyShards {
                count: shards.len(),
            });
        }
        let mut previous = None;
        let mut entries = Vec::with_capacity(shards.len());
        for shard in &shards {
            if previous.is_some_and(|id| shard.shard <= id) {
                return Err(EpochViewError::ShardOrder { shard: shard.shard });
            }
            if let ShardClose::ClosedAt(close) = shard.close {
                if close > clock.settling_height {
                    return Err(EpochViewError::CloseAfterSettlement {
                        shard: shard.shard,
                        close,
                        settling: clock.settling_height,
                    });
                }
            }
            entries.push(ShardWorkEntry {
                shard_id: shard.shard.to_raw(),
                scarcity_micro: clock.shard_micro(shard),
            });
            previous = Some(shard.shard);
        }
        let work = WorkMilli::from_terms(entries.iter().map(|entry| entry.scarcity_micro));
        if work.to_raw() > sigma_work.to_raw() {
            return Err(EpochViewError::WorkAboveTotal {
                work,
                total: sigma_work,
            });
        }
        let reward = AtomicUnits::from_raw(reward_share_floor(
            budget.to_raw(),
            work.to_raw(),
            sigma_work.to_raw(),
        ));
        Ok(Self {
            clock,
            sigma_work,
            budget,
            shards,
            terms: EpochTerms {
                entries,
                work,
                reward,
            },
        })
    }

    /// The schedule and parameters used to price this view.
    pub const fn clock(&self) -> EpochClock {
        self.clock
    }
    /// The epoch the member served.
    pub const fn epoch(&self) -> SettlementEpoch {
        self.clock.epoch
    }
    /// The epoch's budget-close height.
    pub const fn close_height(&self) -> BlockHeight {
        self.clock.close_height
    }
    /// The frozen denominator.
    pub const fn sigma_work(&self) -> SigmaWorkMilli {
        self.sigma_work
    }
    /// The frozen reward budget.
    pub const fn budget(&self) -> AtomicUnits {
        self.budget
    }
    /// The member's served shards, in ascending ID order.
    pub fn shards(&self) -> &[PersonaShard] {
        &self.shards
    }
    /// The claim terms priced at construction.
    pub const fn terms(&self) -> &EpochTerms {
        &self.terms
    }
}

#[cfg(test)]
#[path = "persona_served_work_tests.rs"]
mod tests;

#[cfg(test)]
mod member_view_tests {
    use super::*;
    use shekyl_types::BlockCount;

    fn clock() -> EpochClock {
        EpochClock::new(
            SettlementEpoch::from_raw(1),
            SettlementSchedule::GENESIS,
            ValidArchivalParams::SHIPPED,
        )
        .unwrap()
    }
    fn shard(id: u64, count: u64, close: ShardClose) -> PersonaShard {
        PersonaShard::new(ShardId::from_raw(id), RMarket::from_raw(count), close).unwrap()
    }
    fn view(
        clock: EpochClock,
        shards: Vec<PersonaShard>,
        total: u64,
    ) -> Result<PersonaEpochView, EpochViewError> {
        PersonaEpochView::new(
            clock,
            SigmaWorkMilli::from_raw(total),
            AtomicUnits::from_raw(1_000),
            shards,
        )
    }

    /// CVP-D1: a member's largest work sum, every one of its
    /// `MAX_HOLDINGS_SHARDS` terms at `u32::MAX`, is summed exactly.
    #[test]
    fn a_members_largest_work_sum_fits_a_u64() {
        assert_eq!(crate::MAX_HOLDINGS_SHARDS, 4_096);
        let largest = 4_096 * u64::from(u32::MAX);
        assert_eq!(largest, 17_592_186_040_320);
        let work =
            WorkMilli::from_terms(core::iter::repeat_n(u32::MAX, crate::MAX_HOLDINGS_SHARDS));
        assert_eq!(work.to_raw(), largest / 1_000);
        assert_eq!(work.to_raw(), 17_592_186_040);
    }

    #[test]
    fn the_work_floors_once_over_the_summed_terms() {
        let clock = clock();
        // Two sevenths of one full open-shard term. Each has 857
        // micro-units left after its own floor. Together they carry one milli.
        let shards = vec![shard(1, 7, ShardClose::Open), shard(2, 7, ShardClose::Open)];
        assert_eq!(clock.shard_micro(&shards[0]), 142_857);
        assert_eq!(clock.work(&shards).to_raw(), 285);
        let priced = view(clock, shards, 285).unwrap();
        assert_eq!(priced.terms().work().to_raw(), 285);
        assert_eq!(priced.terms().reward(), priced.budget());
    }

    #[test]
    fn the_slash_pass_bounds_close_placement_and_the_budget_close_prices_age() {
        let clock = clock();
        assert!(clock.settling_height() > clock.close_height());
        let at_settlement = shard(1, 1, ShardClose::ClosedAt(clock.settling_height()));
        assert_eq!(
            clock.shard_micro(&at_settlement),
            clock.shard_micro(&shard(1, 1, ShardClose::Open))
        );
        assert!(view(clock, vec![at_settlement], u64::MAX).is_ok());
        let late = clock.settling_height() + BlockCount::ONE;
        assert_eq!(
            view(
                clock,
                vec![shard(1, 1, ShardClose::ClosedAt(late))],
                u64::MAX
            ),
            Err(EpochViewError::CloseAfterSettlement {
                shard: ShardId::from_raw(1),
                close: late,
                settling: clock.settling_height()
            })
        );
    }

    #[test]
    fn the_member_requires_unique_ordered_positive_market_shards_and_sufficient_total() {
        let clock = clock();
        let a = shard(1, 1, ShardClose::Open);
        let b = shard(2, 1, ShardClose::Open);
        assert_eq!(
            PersonaShard::new(a.shard(), RMarket::from_raw(0), a.close()),
            Err(EpochViewError::EmptyMarket { shard: a.shard() })
        );
        assert_eq!(view(clock, vec![], 0), Err(EpochViewError::EmptyShards));
        for ill_ordered in [vec![a, a], vec![b, a]] {
            assert_eq!(
                view(clock, ill_ordered, u64::MAX),
                Err(EpochViewError::ShardOrder { shard: a.shard() })
            );
        }
        let work = clock.work(&[a, b]);
        let below = work.to_raw() - 1;
        assert_eq!(
            view(clock, vec![a, b], below),
            Err(EpochViewError::WorkAboveTotal {
                work,
                total: SigmaWorkMilli::from_raw(below)
            })
        );
    }
}
