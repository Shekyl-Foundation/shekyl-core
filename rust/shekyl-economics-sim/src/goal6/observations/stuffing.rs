// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A4 on H's observed work, after placement. Price the campaign once at
//! s, then take separate annual rates against each selected market at t.
use super::{Histogram, Summary};
use crate::engine::SimParams;
use crate::goal6::{PlacementScope, Year};
use crate::miner_stuffer::{envelope_at, shard_capacity, MinerShard, SHARES_PCT};
use crate::stage2::{A1YearAgg, A4_ATTACKER_HOLDINGS, A4_DELTA_SWEEP};
use serde::Serialize;
use shekyl_archival_retention::{
    credited_work_milli, reward_share_floor, scarcity_micro, shard_age_milli, work_milli_from_micro,
};
use shekyl_types::BlockHeight;

const YEARS: [u64; 3] = [1, 10, 30];

#[derive(Clone, Copy, Serialize)]
pub(in crate::goal6) struct Site {
    stuffing_year: u64,
    price_height: u64,
    honest_closures: u64,
    relay_atomic: u128,
    miner_unenforced: MinerShard,
    miner_enforced: MinerShard,
}

impl Site {
    pub(in crate::goal6) fn price(
        a: &A1YearAgg,
        previous_shards: u64,
        params: &SimParams,
        scope: &PlacementScope,
    ) -> Option<Self> {
        if !YEARS.contains(&a.year)
            || !YEARS.iter().any(|&t| t >= a.year && scope.includes_year(t))
            || params.fee.flat_per_tx_atomic().is_some()
        {
            return None;
        }
        let (relay_atomic, miner_unenforced, miner_enforced) =
            envelope_at(&a.last_block, params).stuffing_costs();
        Some(Self {
            stuffing_year: a.year,
            price_height: a.last_block.chain_height,
            honest_closures: a.n - previous_shards,
            relay_atomic,
            miner_unenforced,
            miner_enforced,
        })
    }
}

#[derive(Serialize)]
pub(super) struct Campaign {
    limits: &'static str,
    #[serde(flatten)]
    site: Site,
    reading_year: u64,
    closed_shards: u64,
    delta: u64,
    shards_per_bond: u64,
    fresh: Income,
    held: Income,
}

#[derive(Serialize)]
struct Income {
    age_milli: u64,
    attacker_work_milli: u64,
    attacker_epoch_atomic: u64,
    honest_epoch_atomic: u64,
    rounding_epoch_atomic: u64,
    annual_skl_per_shard: f64,
    relay: Comparison,
    miner_unenforced: Comparison,
    miner_enforced: Comparison,
}

#[derive(Serialize)]
struct Comparison {
    income_over_cost: Option<f64>,
    first_holder_count_below_cost: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    miner_reach: Vec<Reach>,
}

#[derive(Serialize)]
struct Reach {
    hashrate_pct: u64,
    shards_per_year: u64,
    reachable_in_one_year: bool,
}

/// Every additional holder mirrors the attacker's four-shard bonds.
/// A single bond is credited before multiplying by the number of bonds.
struct Split {
    bond_milli: u64,
    bonds: u64,
    sigma: u64,
    attacker: u64,
}

struct Market<'a> {
    histogram: &'a Histogram,
    honest: u64,
    budget: u64,
    blocks: u64,
    epoch_blocks: u64,
    age_weight: u64,
}

impl Market<'_> {
    fn split(&self, delta: u64, age: u64, holders: u64) -> Split {
        assert!(delta > 0 && delta.is_multiple_of(A4_ATTACKER_HOLDINGS));
        let bonds = delta / A4_ATTACKER_HOLDINGS;
        let micro = scarcity_micro(holders, age, self.age_weight) * A4_ATTACKER_HOLDINGS;
        let bond_milli = credited_work_milli(work_milli_from_micro(micro), true);
        let sigma = self.honest + holders * bonds * bond_milli;
        let attacker = bonds * reward_share_floor(self.budget, bond_milli, sigma);
        Split {
            bond_milli,
            bonds,
            sigma,
            attacker,
        }
    }

    fn income(&self, site: Site, delta: u64, age: u64) -> Income {
        let sole = self.split(delta, age, 1);
        // Reconcile from individual reward remainders, independently
        // of subtracting the two paid totals from the purse.
        let sigma = u128::from(sole.sigma);
        let remainder = |w| (u128::from(self.budget) * u128::from(w)) % sigma;
        let mut dust = remainder(sole.bond_milli) * u128::from(sole.bonds);
        let mut honest = 0;
        for (&work, &n) in self.histogram {
            honest += n * reward_share_floor(self.budget, work, sole.sigma);
            dust += remainder(work) * u128::from(n);
        }
        assert_eq!(dust % sigma, 0);
        let rounding = u64::try_from(dust / sigma).expect("bounded by the purse");
        assert_eq!(honest + sole.attacker + rounding, self.budget);

        // Annualize the epoch payout without truncating fractional epochs.
        // Only display ratios use floating point. Equality covers the cost.
        let annual = |reward| u128::from(reward) * u128::from(self.blocks);
        let divisor = u128::from(self.epoch_blocks) * u128::from(delta);
        let compare = |cost: u128, miner: Option<MinerShard>| {
            let bill = cost * divisor;
            let first_holder_count_below_cost = (cost > 0).then(|| {
                // For positive cost this terminates at the latest when
                // micro work rounds to zero. Check every preceding count.
                (1..)
                    .find(|&h| annual(self.split(delta, age, h).attacker) < bill)
                    .expect("finite positive-cost crossing")
            });
            let miner_reach = miner
                .into_iter()
                .flat_map(|packing| {
                    SHARES_PCT.map(|hashrate_pct| {
                        let shards_per_year =
                            shard_capacity(self.blocks, hashrate_pct, packing.blocks);
                        Reach {
                            hashrate_pct,
                            shards_per_year,
                            reachable_in_one_year: delta <= shards_per_year,
                        }
                    })
                })
                .collect();
            Comparison {
                income_over_cost: (cost > 0).then(|| annual(sole.attacker) as f64 / bill as f64),
                first_holder_count_below_cost,
                miner_reach,
            }
        };
        Income {
            age_milli: age,
            attacker_work_milli: sole.bond_milli * sole.bonds,
            attacker_epoch_atomic: sole.attacker,
            honest_epoch_atomic: honest,
            rounding_epoch_atomic: rounding,
            annual_skl_per_shard: annual(sole.attacker) as f64
                / divisor as f64
                / crate::burden::COIN as f64,
            relay: compare(site.relay_atomic, None),
            miner_unenforced: compare(
                site.miner_unenforced.cost_atomic,
                Some(site.miner_unenforced),
            ),
            miner_enforced: compare(site.miner_enforced.cost_atomic, Some(site.miner_enforced)),
        }
    }
}

impl Summary {
    pub(in crate::goal6) fn read_stuffing(&mut self, years: &[Year], params: &SimParams) {
        if !YEARS.contains(&self.year) {
            return;
        }
        let input = &years
            .iter()
            .find(|y| y.year == self.year)
            .and_then(|y| y.market.as_ref())
            .expect("observed market")
            .input;
        let market = Market {
            histogram: &self.persona_work_milli,
            honest: self.credited_milli,
            budget: self.a3.epoch_budget_atomic,
            blocks: input.blocks_per_year,
            epoch_blocks: input.epoch_blocks,
            age_weight: params.archival().reward_age_weight_milli,
        };
        for site in years
            .iter()
            .take_while(|y| y.year <= self.year)
            .filter_map(|y| y.stuffing_site)
        {
            // H's snapshot heights are relative to the scenario start.
            let age = shard_age_milli(
                BlockHeight::from_raw(input.snapshot.reward_close_height),
                BlockHeight::from_raw(site.stuffing_year * market.blocks - 1),
                market.epoch_blocks,
            );
            for delta in A4_DELTA_SWEEP {
                self.a4.push(Campaign {
                    limits: "pending review, fresh yearly placement, one honest size, zero operating cost, all serve. Sole attacker except holder sensitivity. Gross before bond, claim and release fees. Last-block cost without median or fee feedback. Intervening income unknown, do not sum years.",
                    site,
                    reading_year: self.year,
                    closed_shards: input.snapshot.closed_shards,
                    delta,
                    shards_per_bond: A4_ATTACKER_HOLDINGS,
                    fresh: market.income(site, delta, 0),
                    held: market.income(site, delta, age),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::miner_stuffer::Placement;

    #[test]
    fn two_bonds_share_the_purse_and_equality_still_covers_cost() {
        // Two honest bonds at 2,000 and two attacker bonds at 4,000
        // divide 25 into 4 + 4 + 8 + 8, leaving one atomic unit.
        let market = Market {
            histogram: &Histogram::from([(2_000, 2)]),
            honest: 4_000,
            budget: 25,
            blocks: 80,
            epoch_blocks: 40,
            age_weight: 2_000,
        };
        let packing = MinerShard {
            cost_atomic: 0,
            blocks: 1,
            placement: Placement::FreeRoom,
            dropped: 0,
            stuffed: 1,
            archival_bytes_per_block: shekyl_types::SHARD_LENGTH.to_raw().into(),
        };
        let site = Site {
            stuffing_year: 1,
            price_height: 79,
            honest_closures: 8,
            relay_atomic: 4,
            miner_unenforced: packing,
            miner_enforced: MinerShard {
                cost_atomic: 2,
                blocks: 2,
                ..packing
            },
        };
        let fresh = market.income(site, 8, 0);
        assert_eq!(fresh.attacker_epoch_atomic, 16);
        assert_eq!(fresh.honest_epoch_atomic, 8);
        assert_eq!(fresh.rounding_epoch_atomic, 1);
        assert_eq!(fresh.relay.income_over_cost, Some(1.));
        assert_eq!(fresh.relay.first_holder_count_below_cost, Some(2));
        assert_eq!(fresh.miner_unenforced.income_over_cost, None);
        assert_eq!(fresh.miner_unenforced.first_holder_count_below_cost, None);
        assert!(fresh.miner_unenforced.miner_reach[0].reachable_in_one_year);
        assert!(!fresh.miner_enforced.miner_reach[0].reachable_in_one_year);
        assert_eq!(fresh.miner_enforced.miner_reach[1].shards_per_year, 13);

        // At two holders both groups receive 8 per epoch. Three
        // holders credit 1,333 per bond, giving 4 per group. Omitting
        // the additional honest work would still give the attacker 8.
        assert_eq!(market.split(8, 0, 2).attacker, 8);
        assert_eq!(market.split(8, 0, 3).attacker, 4);
        assert_eq!(fresh.miner_enforced.first_holder_count_below_cost, Some(3));
        let aged = market.income(site, 8, 500);
        assert_eq!(aged.attacker_work_milli, 16_000);
        assert_eq!(aged.attacker_epoch_atomic, 20);
    }
}
