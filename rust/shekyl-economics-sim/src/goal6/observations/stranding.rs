// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A3 on one fresh, single-size yearly placement. Zero operating cost,
//! all market bonds serving. Keep the historical mixed population separate.
use super::{Histogram, MarketObservation};
use serde::Serialize;
use shekyl_archival_retention::reward_share_floor;
use shekyl_staking_sim::{ClaimBatch, ClaimSchedule, MarketYear};

#[derive(Serialize)]
pub(super) struct Market {
    pub(super) epoch_budget_atomic: u64,
    zero_credit_personas: u64,
    epoch_reward_p10_p50_p90_skl: Option<[f64; 3]>,
    free_entry: Option<ClaimSchedule>,
    every_epoch: Reading,
    window: Reading,
    one_transaction_per_window: Reading,
}

#[derive(Serialize)]
struct Reading {
    epochs: u64,
    claim_costs_skl: Vec<f64>,
    minted_atomic: u128,
    unclaimed_atomic: u128,
    floor_remainder_atomic: u128,
    stranded_fraction: Option<f64>,
    unclaimed_fraction: Option<f64>,
    floor_remainder_fraction: Option<f64>,
    non_claiming_personas: u64,
    non_claiming_fraction: Option<f64>,
}

fn skl(atomic: u64) -> f64 {
    atomic as f64 / crate::burden::COIN as f64
}

/// Count every complete covered prefix, stopping at the first refusal.
/// Sharing a batch between unequal rewards would blend different personas.
fn measure(
    hist: &Histogram,
    budget: u64,
    sigma: u64,
    epochs: u64,
    quotes: &[ClaimBatch],
) -> Reading {
    assert!(quotes.iter().all(|q| q.epochs > 0));
    assert!(quotes.iter().map(|q| q.epochs).sum::<u64>() <= epochs);
    let mut minted = 0;
    let mut unclaimed = 0;
    let mut non_claiming = 0;
    let mut personas = 0;
    for (&work, &n) in hist {
        let reward = u128::from(reward_share_floor(budget, work, sigma));
        let paid: u64 = quotes
            .iter()
            .take_while(|q| reward > 0 && reward * u128::from(q.epochs) >= u128::from(q.fee_atomic))
            .map(|q| q.epochs)
            .sum();
        minted += reward * u128::from(n) * u128::from(paid);
        unclaimed += reward * u128::from(n) * u128::from(epochs - paid);
        if paid == 0 {
            non_claiming += n;
        }
        personas += n;
    }
    let total = u128::from(budget) * u128::from(epochs);
    let remainder = total
        .checked_sub(minted + unclaimed)
        .expect("shares fit the cadence budget");
    let fraction = |value: u128| (total != 0).then(|| value as f64 / total as f64);
    Reading {
        epochs,
        claim_costs_skl: quotes.iter().map(|q| skl(q.fee_atomic)).collect(),
        minted_atomic: minted,
        unclaimed_atomic: unclaimed,
        floor_remainder_atomic: remainder,
        stranded_fraction: fraction(unclaimed + remainder),
        unclaimed_fraction: fraction(unclaimed),
        floor_remainder_fraction: fraction(remainder),
        non_claiming_personas: non_claiming,
        non_claiming_fraction: (personas != 0).then(|| non_claiming as f64 / personas as f64),
    }
}

impl Market {
    pub(super) fn read(
        market: &MarketObservation,
        input: &MarketYear,
        hist: &Histogram,
    ) -> Result<Self, String> {
        let budget = shekyl_staking_sim::reward::purse_atomic(input.snapshot.purse());
        let sigma = market.credited_milli;
        let count = market.personas().len() as u64;
        let schedule = input.claim_schedule(market)?;
        let window = shekyl_archival_retention::archival_params().max_claim_age_w;
        let (single, batches): (&[ClaimBatch], &[ClaimBatch]) = match &schedule {
            Some(s) => (std::slice::from_ref(&s.every_epoch), &s.window),
            None => (&[], &[]),
        };
        let read = |epochs, quotes: &[ClaimBatch]| {
            let reading = measure(hist, budget, sigma, epochs, quotes);
            // Independent walk over H's borrowed vector, with no expanded
            // histogram or retained portfolio state.
            let mut allocated = 0u128;
            let mut minted = 0u128;
            let mut refused = 0;
            for (_, work) in market.personas() {
                let reward = reward_share_floor(budget, work, sigma);
                allocated += u128::from(reward) * u128::from(epochs);
                let mut paid = 0;
                for q in quotes {
                    if reward == 0 || reward < q.fee_atomic.div_ceil(q.epochs) {
                        break;
                    }
                    paid += q.epochs;
                }
                minted += u128::from(reward) * u128::from(paid);
                refused += u64::from(paid == 0);
            }
            assert_eq!(reading.minted_atomic, minted);
            assert_eq!(reading.non_claiming_personas, refused);
            assert_eq!(reading.unclaimed_atomic, allocated - minted);
            assert_eq!(
                allocated + reading.floor_remainder_atomic,
                u128::from(budget) * u128::from(epochs)
            );
            reading
        };
        Ok(Self {
            epoch_budget_atomic: budget,
            zero_credit_personas: hist.get(&0).copied().unwrap_or_default(),
            epoch_reward_p10_p50_p90_skl: crate::stranding::reward_percentiles_skl(
                hist.iter().map(|(&w, &n)| (w, n)),
                count,
                budget,
                sigma,
            ),
            every_epoch: read(1, single),
            window: read(window, batches),
            one_transaction_per_window: read(window, &batches[..batches.len().min(1)]),
            free_entry: schedule,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewards_just_under_at_and_over_the_fee_reconcile() {
        // 31 atomic split in the ratio 9:10:11. One atomic is left by
        // flooring. The person with 9 declines and 10 exactly covers.
        let hist = Histogram::from([(9, 1), (10, 1), (11, 1)]);
        let row = measure(
            &hist,
            31,
            30,
            1,
            &[ClaimBatch {
                epochs: 1,
                fee_atomic: 10,
            }],
        );
        assert_eq!(row.minted_atomic, 21);
        assert_eq!(row.unclaimed_atomic, 9);
        assert_eq!(row.floor_remainder_atomic, 1);
        assert_eq!(row.stranded_fraction, Some(10. / 31.));
        assert_eq!(row.unclaimed_fraction, Some(9. / 31.));
        assert_eq!(row.floor_remainder_fraction, Some(1. / 31.));
        assert_eq!(row.non_claiming_personas, 1);
        assert_eq!(row.non_claiming_fraction, Some(1. / 3.));
        assert_eq!(row.claim_costs_skl, [skl(10)]);
    }

    #[test]
    fn partial_window_and_zero_credit_keep_their_population_weights() {
        let hist = Histogram::from([(0, 1), (5, 2), (6, 1)]);
        let quotes = [
            ClaimBatch {
                epochs: 2,
                fee_atomic: 11,
            },
            ClaimBatch {
                epochs: 1,
                fee_atomic: 7,
            },
        ];
        let row = measure(&hist, 17, 16, 3, &quotes);
        // 5 twice cannot pay 11. Only 6 covers the first batch and
        // even that persona cannot pay 7 on the final epoch.
        assert_eq!(row.non_claiming_personas, 3);
        assert_eq!(row.minted_atomic, 12);
        assert_eq!(row.unclaimed_atomic, 36);
        assert_eq!(row.floor_remainder_atomic, 3);
        let ranks = crate::stranding::reward_percentiles_skl(hist.into_iter(), 4, 17, 16);
        assert_eq!(ranks, Some([0., skl(5), skl(6)]));
    }
}
