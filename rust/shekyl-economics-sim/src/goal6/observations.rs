// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Summarize each selected draw while its portfolios are in memory.
//! A3 and A4 read the same exact histogram. Stage 2 retains its controls.
mod regrouping;
mod stuffing;
pub(super) use stuffing::Site;
mod stranding;
use super::*;
use crate::population::{honest_sigma_work_milli, Credit, DQ2H_TAIL};
use crate::stranding::StrandingOutcome;
use shekyl_staking_sim::placement::{MarketObservation, Role};

/// Counts by exact value. Do not blend sizes, seeds or ages.
type Histogram = BTreeMap<u64, u64>;

/// The same population band, flat-25 budget and proxy send as Stage 2,
/// evaluated on the selected history's years rather than its three picks.
#[derive(Serialize)]
pub(super) struct Historical {
    basis: &'static str,
    epoch_budget_atomic: u64,
    ordinary_send_skl: f64,
    window_epochs: u64,
    by_archivers: BTreeMap<u64, Control>,
}

#[derive(Serialize)]
struct Control {
    every_epoch: StrandingOutcome,
    window: StrandingOutcome,
}

impl Historical {
    pub(super) fn read(a: &A1YearAgg, params: &SimParams) -> Self {
        use crate::stage2::{historical_a3_terms, A3_ARCHIVER_BAND};
        use crate::stranding::{measure, rational_claim_cadence_epochs, Scoring};
        let (budget, cost) = historical_a3_terms(a, params);
        let window_epochs = rational_claim_cadence_epochs(params);
        let by_archivers = A3_ARCHIVER_BAND
            .into_iter()
            .map(|n| {
                let run = |epochs| {
                    measure(
                        budget,
                        a.n,
                        n,
                        cost,
                        epochs,
                        (Scoring::PostD1, Credit::Linear),
                        params,
                    )
                };
                (
                    n,
                    Control {
                        every_epoch: run(1),
                        window: run(window_epochs),
                    },
                )
            })
            .collect();
        Self {
            basis: "historical_mixed_sizes_mean_replication_age_zero_post_d1_linear_flat_25",
            epoch_budget_atomic: budget,
            ordinary_send_skl: cost as f64 / crate::burden::COIN as f64,
            window_epochs,
            by_archivers,
        }
    }
}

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
    a3: stranding::Market,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    regrouping: Vec<regrouping::Regrouping>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    a4: Vec<stuffing::Campaign>,
}

impl Summary {
    pub(super) fn read(
        market: &MarketObservation,
        input: &crate::market_year::MarketYear,
        params: &SimParams,
    ) -> Result<Self, String> {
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
        let a3 = stranding::Market::read(market, input, &persona_work_milli)?;
        Ok(Self {
            regrouping: regrouping::read(market, input, a3.epoch_budget_atomic),
            a3,
            a4: Vec::new(),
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
        })
    }
}

fn fee_point(input: &crate::market_year::MarketYear) -> shekyl_staking_sim::FeePoint {
    let y = &input.snapshot;
    shekyl_staking_sim::FeePoint {
        standard_rate_atomic: y.standard_rate_atomic,
        spend_layers: y.spend_layers,
        epoch: shekyl_archival_retention::archival_params()
            .schedule()
            .epoch_at_height(y.reward_close_height),
        shards: y.closed_at_least_epochs_ago[2],
    }
}
