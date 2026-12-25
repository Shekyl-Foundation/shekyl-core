// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Summarize each selected draw while its portfolios are in memory.
//! Keep the archive attack instruments on their existing inputs.
use super::*;
use crate::population::{honest_sigma_work_milli, Credit, DQ2H_TAIL};
use shekyl_staking_sim::placement::{MarketObservation, Role};

/// Counts by exact value. Do not blend sizes, seeds or ages.
type Histogram = BTreeMap<u64, u64>;

#[derive(Serialize)]
pub(super) struct Summary {
    basis: &'static str,
    year: u64,
    role: Role,
    size: usize,
    seed: u64,
    personas: u64,
    eligible_shards: u64,
    pairs: u64,
    holder_counts_by_age_epochs: BTreeMap<u64, Histogram>,
    persona_work_milli: Histogram,
    credited_milli: u64,
    pooled_milli: u64,
    rounding_loss_milli: u64,
    rounding_bound_milli: u64,
    historical_age_zero_milli: u64,
}

impl Summary {
    pub(super) fn read(market: &MarketObservation, params: &SimParams) -> Self {
        let mut holder_counts_by_age_epochs = BTreeMap::new();
        for shard in &market.shards {
            let histogram = holder_counts_by_age_epochs
                .entry(shard.epochs)
                .or_insert_with(Histogram::new);
            *histogram.entry(shard.holders).or_default() += 1;
        }
        let mut persona_work_milli = Histogram::new();
        let mut pairs = 0;
        for (portfolio, work) in market.personas() {
            pairs += portfolio.len() as u64;
            *persona_work_milli.entry(work).or_default() += 1;
        }
        let eligible_shards = market.shards.len() as u64;
        Self {
            basis: "fresh_yearly_placement_one_size_zero_operating_cost_staggered_wallet_all_market_holders_serve",
            year: market.year,
            role: market.role,
            size: market.size,
            seed: market.seed,
            personas: market.personas().len() as u64,
            eligible_shards,
            pairs,
            holder_counts_by_age_epochs,
            persona_work_milli,
            credited_milli: market.credited_milli,
            pooled_milli: market.pooled_milli,
            rounding_loss_milli: market.pooled_milli - market.credited_milli,
            rounding_bound_milli: market.rounding_bound_milli,
            historical_age_zero_milli: honest_sigma_work_milli(
                eligible_shards, DQ2H_TAIL, market.size as u64, Credit::Linear, params,
            ),
        }
    }
}
