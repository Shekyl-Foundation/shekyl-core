// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The annual handoff to the staking simulator. Keep the actual epoch
//! boundaries so a market never seats a holder on a shard still being pruned.
use crate::{
    chain_cursor::PricedBlock,
    engine::SimParams,
    stage2::{BlockSeen, FoldProbe},
};
use serde::Serialize;
use shekyl_archival_retention::SettlementSchedule;

/// The archive freezes at the last block of the year. Its first payout can
/// take place only at a settlement close. A year ending on a close uses it.
pub(crate) fn reward_close(snapshot: u64, schedule: SettlementSchedule) -> u64 {
    let epoch = schedule
        .close_due_at_height(snapshot)
        .unwrap_or_else(|| schedule.epoch_at_height(snapshot));
    schedule
        .close_height(epoch)
        .expect("the simulation horizon fits in a block height")
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct MarketYear {
    pub year: u64,
    blocks_per_year: u64,
    epoch_blocks: u64,
    bond_floor_atomic: u64,
    pub purse_atomic: u128,
    emission_skl_per_epoch: f64,
    fee_pool_skl_per_epoch: f64,
    penalty_skl_per_epoch: f64,
    closed_shards: u64,
    closed_shards_by_age: [u64; 3],
    closures_per_epoch: f64,
    pub circulating_atomic: u64,
    standard_rate_atomic: u64,
    spend_layers: u8,
    reward_close_height: u64,
    pub closed_at_least_epochs_ago: Vec<u64>,
}

pub(crate) struct History<'a> {
    params: &'a SimParams,
    closed: Vec<u64>,
    annual: [u128; 3],
    pub years: Vec<MarketYear>,
}

impl<'a> History<'a> {
    pub fn new(params: &'a SimParams) -> Self {
        Self {
            params,
            closed: Vec::new(),
            annual: [0; 3],
            years: Vec::new(),
        }
    }

    pub fn observe(
        &mut self,
        block: u64,
        p: &PricedBlock<'_>,
        closed: u64,
        generated: u128,
        burned: u128,
    ) {
        // A flat fee on ordinary sends gives no Standard-tier quote for a persona.
        if self.params.fee.flat_per_tx_atomic().is_some() {
            return;
        }
        self.annual[0] += u128::from(p.paid.split.staker_emission);
        self.annual[1] += u128::from(p.paid.fee_burn.staker_pool_amount);
        self.annual[2] += u128::from(p.penalty_minted);
        let schedule = self.params.archival().schedule();
        let blocks_per_year = self.params.blocks_per_year();
        let year_end = (block + 1).is_multiple_of(blocks_per_year);
        if year_end {
            let at = &p.fee_point;
            let depth = crate::calibration::tree_depth_for_leaves(at.chain_leaves);
            let close = reward_close(block, schedule);
            let epoch_blocks = schedule.blocks().get();
            let mut counts = vec![closed];
            counts.extend(self.closed.iter().rev());
            assert_eq!(counts.len() as u64, close / epoch_blocks + 1);
            let annual = std::mem::take(&mut self.annual);
            let per_epoch = epoch_blocks as f64 / blocks_per_year as f64;
            let [emission_skl_per_epoch, fee_pool_skl_per_epoch, penalty_skl_per_epoch] =
                annual.map(|v| v as f64 / crate::burden::COIN as f64 * per_epoch);
            let prior = |age: u64| {
                self.years
                    .len()
                    .checked_sub(age as usize)
                    .map_or(0, |i| self.years[i].closed_shards)
            };
            let [middle, old] = crate::whole_economy::AGE_BAND_EDGES.map(prior);
            self.years.push(MarketYear {
                year: (block + 1) / blocks_per_year,
                blocks_per_year,
                epoch_blocks,
                bond_floor_atomic: self.params.archival().bond_floor_atomic,
                purse_atomic: annual.iter().sum(),
                emission_skl_per_epoch,
                fee_pool_skl_per_epoch,
                penalty_skl_per_epoch,
                closed_shards: closed,
                closed_shards_by_age: [closed - middle, middle - old, old],
                closures_per_epoch: (closed - prior(1)) as f64 * per_epoch,
                circulating_atomic: crate::engine::net_supply(generated, burned).to_raw(),
                standard_rate_atomic: self.params.fee.standard_rate(at),
                spend_layers: crate::calibration::spend_layers(depth).as_proof().get(),
                reward_close_height: close,
                closed_at_least_epochs_ago: counts,
            });
        }
        if block == 0 || schedule.close_due_at_height(block).is_some() {
            self.closed.push(closed);
        }
    }
}
impl FoldProbe for History<'_> {
    fn seen(&mut self, seen: &BlockSeen<'_, '_>) {
        self.observe(
            seen.block,
            seen.priced,
            seen.closed_shards,
            seen.already_generated,
            seen.burned,
        );
    }
}
