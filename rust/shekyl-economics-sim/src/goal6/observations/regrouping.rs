// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Split each observed portfolio in pick order, without pooling owners,
//! changing holder counts, or feeding the resulting fees back into entry.
use super::{fee_point, stuffing::YEARS, Histogram, MarketObservation};
use crate::grouping::credit;
use serde::Serialize;
use shekyl_archival_retention::reward_share_floor;
use shekyl_staking_sim::{BondQuote, MarketYear};

const SIZES: [usize; 4] = [1, 2, 5, 10];

#[derive(Serialize)]
pub(super) struct Regrouping {
    basis: &'static str,
    shards_per_bond: usize,
    bonds: u64,
    zero_credit_bonds: u64,
    credited_milli: u64,
    loss_milli: u64,
    lost_fraction: Option<f64>,
    median_window_reward_atomic: Option<u64>,
    median_fees: Option<BondQuote>,
}

pub(super) fn read(market: &MarketObservation, input: &MarketYear, budget: u64) -> Vec<Regrouping> {
    if market.size != 10 || !YEARS.contains(&market.year) {
        return Vec::new();
    }
    let unit = |id: &u32| market.shards[*id as usize].work_micro_per_holder;
    SIZES
        .into_iter()
        .map(|size| {
            let mut hist = Histogram::new();
            let mut pooled = 0;
            for (portfolio, original) in market.personas() {
                let mut sum = 0;
                for group in portfolio.chunks_exact(size) {
                    let micro = group.iter().map(unit).sum();
                    pooled += micro;
                    let work = credit(micro);
                    sum += work;
                    *hist.entry(work).or_default() += 1;
                }
                assert!(sum <= original);
                if size == market.size {
                    assert_eq!(sum, original);
                }
            }
            let bonds = hist.values().sum();
            assert_eq!(
                bonds * size as u64,
                (market.personas().len() * market.size) as u64
            );
            assert_eq!(credit(pooled), market.pooled_milli);
            let credited_milli = hist.iter().map(|(&w, &n)| w * n).sum();
            let loss_milli = market.pooled_milli - credited_milli;
            let median = crate::stranding::percentiles(hist.iter().map(|(&w, &n)| (w, n)), bonds);
            let window = median.map(|[_, w, _]| {
                let reward = reward_share_floor(budget, w, credited_milli);
                // Ties use the first such group, for its encoded work widths.
                let group = market
                    .personas()
                    .flat_map(|(p, _)| p.chunks_exact(size))
                    .find(|g| credit(g.iter().map(unit).sum()) == w)
                    .expect("observed median");
                let work = group.iter().map(unit).collect::<Vec<_>>();
                let fees = fee_point(input).quote(&work, reward);
                (fees.window_epochs * reward, fees)
            });
            Regrouping {
                basis: "regrouping_of_fresh_yearly_placement_no_repricing",
                shards_per_bond: size,
                bonds,
                zero_credit_bonds: hist.get(&0).copied().unwrap_or_default(),
                credited_milli,
                loss_milli,
                lost_fraction: (market.pooled_milli > 0)
                    .then(|| loss_milli as f64 / market.pooled_milli as f64),
                median_window_reward_atomic: window.map(|w| w.0),
                median_fees: window.map(|w| w.1),
            }
        })
        .collect()
}
