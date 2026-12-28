// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One persona's work at one epoch, over its own view
//! (`CLAIM_VERIFY_PERSONA_VIEW.md` CVP-D1).
//!
//! The work and the reward are two functions, in the order the data has:
//! at the settling block `Σwork(E)` is the sum of the members' work, so the
//! function that computes a member's work cannot take the total.
//! [`persona_served_work`] is the work; [`crate::reward_share_floor`] is
//! the reward, called once `Σwork(E)` exists. The slash pass, the verify
//! (CEN-J25), the wallet's claim builder and the chain forge each call
//! this one function over the same inputs.

use shekyl_types::archival::{RMarket, SettlementEpochBlocks};
use shekyl_types::{BlockHeight, ShardId};

use super::{shard_work_micro, ShardClose};
use crate::reward_arithmetic::work_milli_from_micro;

/// One shard a persona was Served on at the epoch, with the two stored
/// facts its term reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersonaShard {
    /// The shard.
    pub shard: ShardId,
    /// `archival_r_market[(shard, E)]`: the epoch's member count on it,
    /// this persona among them.
    pub r_market: RMarket,
    /// The shard's close: `archival_shard_close[shard]` when the shard is
    /// below the epoch's closed-shard count, [`ShardClose::Open`]
    /// otherwise (CVP-D4).
    pub close: ShardClose,
}

/// What [`persona_served_work`] reads.
#[derive(Debug, Clone, Copy)]
pub struct PersonaServedInputs<'a> {
    /// The epoch's close height: the height a shard's age is read at.
    pub close_block_height: BlockHeight,
    /// The schedule's epoch length (`SettlementSchedule::blocks`).
    pub settlement_epoch_blocks: SettlementEpochBlocks,
    /// The age weight, thousandths (`ArchivalParams::reward_age_weight_milli`).
    pub age_weight_milli: u64,
    /// The persona's Served shards. The caller has established each as
    /// Served; this function takes no credit bit and no membership flag.
    pub shards: &'a [PersonaShard],
}

/// A persona's work at an epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonaServedWork {
    /// Each shard's term, micro-units, in input order: what a claim's entry
    /// states as its scarcity.
    pub shard_micro: Vec<u64>,
    /// The terms' sum, micro-units.
    pub work_micro: u64,
    /// The sum floored to milli-units once: the persona's term of
    /// `Σwork(E)`.
    pub work_milli: u64,
}

/// The persona's work at the epoch: [`shard_work_micro`] per shard, summed
/// in micro-units and floored to milli-units once.
#[must_use]
pub fn persona_served_work(inputs: &PersonaServedInputs<'_>) -> PersonaServedWork {
    let shard_micro: Vec<u64> = inputs
        .shards
        .iter()
        .map(|shard| {
            let age_milli = shard.close.age_milli(
                inputs.close_block_height,
                inputs.settlement_epoch_blocks.get(),
            );
            shard_work_micro(
                shard.r_market.to_raw(),
                age_milli,
                inputs.age_weight_milli,
                true,
            )
        })
        .collect();
    let work_micro = shard_micro.iter().copied().fold(0u64, u64::saturating_add);
    PersonaServedWork {
        shard_micro,
        work_micro,
        work_milli: work_milli_from_micro(work_micro),
    }
}

#[cfg(test)]
#[path = "persona_served_work_tests.rs"]
mod tests;
