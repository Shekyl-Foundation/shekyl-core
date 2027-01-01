// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A4 on H's observed work, after placement. Price the campaign once at
//! s, then take separate annual rates against each selected market at t.
use super::{Histogram, Summary};
use crate::engine::SimParams;
use crate::goal6::{PlacementScope, Year};
use crate::grouping::{sizes, split, Credit, Fees, Grouping, Split, Work, CONTROL};
use crate::miner_stuffer::{envelope_at, shard_capacity, MinerShard, SHARES_PCT};
use crate::stage2::{A1YearAgg, A4_DELTA_SWEEP};
use serde::Serialize;
use shekyl_archival_retention::{reward_share_floor, scarcity_micro, shard_age_milli};
use shekyl_staking_sim::FeePoint;
use shekyl_types::BlockHeight;

pub(super) const YEARS: [u64; 3] = [1, 10, 30];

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
    #[serde(skip_serializing_if = "Option::is_none")]
    immediate: Option<Response>,
    sweep: Sweep,
}

/// Use the observed youngest eligible cohort, even when its minimum
/// is zero. Never substitute a count from a different age or market.
#[derive(Clone, Copy, Serialize)]
struct Cohort {
    youngest_age_epochs: u64,
    minimum_p10_p50_p90: [u64; 4],
}

impl Cohort {
    fn youngest(ages: &std::collections::BTreeMap<u64, Histogram>) -> Option<Self> {
        let (&youngest_age_epochs, counts) = ages.first_key_value()?;
        let (&min, _) = counts.first_key_value().expect("observed cohort");
        let [low, median, high] = crate::stranding::percentiles(
            counts.iter().map(|(&holders, &n)| (holders, n)),
            counts.values().sum(),
        )
        .expect("nonempty cohort");
        Some(Self {
            youngest_age_epochs,
            minimum_p10_p50_p90: [min, low, median, high],
        })
    }
}

#[derive(Serialize)]
struct Response {
    #[serde(flatten)]
    cohort: Cohort,
    fresh: [Income; 4],
    held: [Income; 4],
}

/// §5.52 fixed-median exclusions with observed honest bytes retained.
/// These are the published campaign exclusions, not relay guarantees.
fn in_scope(year: u64, delta: u64) -> bool {
    match year {
        1 => delta <= 18_709,
        10 => delta <= 19_132,
        30 => delta <= 80_475,
        _ => false,
    }
}

#[derive(Clone, Serialize)]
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

#[derive(Clone, Serialize)]
struct Comparison {
    income_over_cost: Option<f64>,
    first_holder_count_below_cost: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    miner_reach: Vec<Reach>,
}

#[derive(Clone, Serialize)]
struct Reach {
    hashrate_pct: u64,
    shards_per_year: u64,
    reachable_in_one_year: bool,
}

#[derive(Serialize)]
struct Sweep {
    fresh: Vec<Cell>,
    held: Vec<Cell>,
}

/// Sole first, then K's four observed ranks in order when in scope.
#[derive(Serialize)]
struct Cell {
    others: u64,
    pooled: Award,
    #[serde(skip_serializing_if = "Option::is_none")]
    pooled_fixed_four: Option<Award>,
    sizes: Vec<Reading>,
}

#[derive(Serialize)]
struct Reading {
    shards_per_bond: u64,
    work: Credit,
    mirrored: Award,
    #[serde(skip_serializing_if = "Option::is_none")]
    fixed_four: Option<Award>,
    /// A threshold belongs to the whole holder curve. Report it once.
    #[serde(skip_serializing_if = "Option::is_none")]
    first_total_holders_below_cost: Option<Thresholds>,
    fees: Fees,
}

#[derive(Clone, Copy, Serialize)]
struct Thresholds {
    relay: Option<u64>,
    miner_unenforced: Option<u64>,
    miner_enforced: Option<u64>,
}

#[derive(Serialize)]
struct Award {
    #[serde(flatten)]
    pay: Split,
    annual_skl_per_shard: f64,
    relay_ratio: Option<f64>,
    miner_unenforced_ratio: Option<f64>,
    miner_enforced_ratio: Option<f64>,
}

struct Market<'a> {
    histogram: &'a Histogram,
    honest: u64,
    budget: u64,
    blocks: u64,
    epoch_blocks: u64,
    age_weight: u64,
    fees: FeePoint,
}

impl Market<'_> {
    fn award(
        &self,
        site: Site,
        delta: u64,
        attacker: &Work,
        responder: &Work,
        others: u64,
    ) -> Award {
        let pay = split(
            self.budget,
            self.honest,
            self.histogram.iter().map(|(&w, &n)| (w, n)),
            attacker,
            responder,
            others,
        );
        assert_eq!(pay.unallocated_atomic, 0, "campaign has no credited work");
        let annual = u128::from(pay.attacker_atomic) * u128::from(self.blocks);
        let divisor = u128::from(self.epoch_blocks) * u128::from(delta);
        let ratio = |cost: u128| (cost > 0).then(|| annual as f64 / (cost * divisor) as f64);
        Award {
            pay,
            annual_skl_per_shard: annual as f64 / divisor as f64 / crate::burden::COIN as f64,
            relay_ratio: ratio(site.relay_atomic),
            miner_unenforced_ratio: ratio(site.miner_unenforced.cost_atomic),
            miner_enforced_ratio: ratio(site.miner_enforced.cost_atomic),
        }
    }

    fn thresholds(&self, site: Site, g: Grouping, age: u64) -> Thresholds {
        let income = |holders| {
            let work = g.work(scarcity_micro(holders, age, self.age_weight));
            let paid = work.pay(self.budget, self.honest + holders * work.credited);
            u128::from(paid) * u128::from(self.blocks)
        };
        let first = |cost: u128| {
            g.crossing(
                cost * u128::from(g.shards) * u128::from(self.epoch_blocks),
                income,
            )
        };
        Thresholds {
            relay: first(site.relay_atomic),
            miner_unenforced: first(site.miner_unenforced.cost_atomic),
            miner_enforced: first(site.miner_enforced.cost_atomic),
        }
    }

    fn cells(&self, site: Site, delta: u64, age: u64, cohort: Option<Cohort>) -> Vec<Cell> {
        let ranks = cohort.into_iter().flat_map(|c| c.minimum_p10_p50_p90);
        std::iter::once(0)
            .chain(ranks)
            .enumerate()
            .map(|(index, others)| {
                let unit = scarcity_micro(others + 1, age, self.age_weight);
                let grouping = |size| Grouping {
                    shards: delta,
                    size,
                };
                let whole = grouping(delta).work(unit);
                let fixed = grouping(CONTROL).work(unit);
                let award = |a: &Work, r: &Work| self.award(site, delta, a, r, others);
                let pooled = award(&whole, &whole);
                let pooled_fixed_four = (index > 0).then(|| award(&whole, &fixed));
                let mut prior = 0;
                let sizes = sizes(delta)
                    .map(|size| {
                        let g = grouping(size);
                        let work = g.work(unit);
                        assert!(prior <= work.credited && work.credited <= whole.credited);
                        prior = work.credited;
                        let mirrored = award(&work, &work);
                        assert!(mirrored.pay.attacker_atomic <= pooled.pay.attacker_atomic);
                        let fixed_four = pooled_fixed_four.as_ref().map(|bound| {
                            let read = award(&work, &fixed);
                            assert!(read.pay.attacker_atomic <= bound.pay.attacker_atomic);
                            read
                        });
                        let sigma = self.honest + (others + 1) * work.credited;
                        Reading {
                            shards_per_bond: size,
                            work: work.summary(),
                            mirrored,
                            fixed_four,
                            first_total_holders_below_cost: (index == 0)
                                .then(|| self.thresholds(site, g, age)),
                            fees: g.fees(self.fees, unit, |w| {
                                reward_share_floor(self.budget, w, sigma)
                            }),
                        }
                    })
                    .collect();
                Cell {
                    others,
                    pooled,
                    pooled_fixed_four,
                    sizes,
                }
            })
            .collect()
    }

    /// Project the original J/K report from the four-shard sweep cell.
    /// Every K rank carries J's threshold on total mirrored holders.
    fn control(&self, site: Site, delta: u64, age: u64, cells: &[Cell], index: usize) -> Income {
        let four = |i: usize| {
            cells[i]
                .sizes
                .iter()
                .find(|r| r.shards_per_bond == CONTROL)
                .expect("four-shard control")
        };
        let threshold = four(0)
            .first_total_holders_below_cost
            .expect("sole holder curve");
        let row = four(index);
        let paid = &row.mirrored;
        let compare =
            |income_over_cost, first_holder_count_below_cost, miner: Option<MinerShard>| {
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
                    income_over_cost,
                    first_holder_count_below_cost,
                    miner_reach,
                }
            };
        Income {
            age_milli: age,
            attacker_work_milli: row.work.credited_milli,
            attacker_epoch_atomic: paid.pay.attacker_atomic,
            honest_epoch_atomic: paid.pay.honest_atomic,
            rounding_epoch_atomic: paid.pay.rounding_atomic,
            annual_skl_per_shard: paid.annual_skl_per_shard,
            relay: compare(paid.relay_ratio, threshold.relay, None),
            miner_unenforced: compare(
                paid.miner_unenforced_ratio,
                threshold.miner_unenforced,
                Some(site.miner_unenforced),
            ),
            miner_enforced: compare(
                paid.miner_enforced_ratio,
                threshold.miner_enforced,
                Some(site.miner_enforced),
            ),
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
            fees: super::fee_point(input),
            honest: self.credited_milli,
            budget: self.a3.epoch_budget_atomic,
            blocks: input.blocks_per_year,
            epoch_blocks: input.epoch_blocks,
            age_weight: params.archival().reward_age_weight_milli,
        };
        let cohort = Cohort::youngest(&self.holder_counts_by_age_epochs);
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
                let observed = cohort.filter(|_| in_scope(site.stuffing_year, delta));
                let sweep = Sweep {
                    fresh: market.cells(site, delta, 0, observed),
                    held: market.cells(site, delta, age, observed),
                };
                let fresh = |i| market.control(site, delta, 0, &sweep.fresh, i);
                let held = |i| market.control(site, delta, age, &sweep.held, i);
                let immediate = observed.map(|cohort| Response {
                    cohort,
                    fresh: std::array::from_fn(|i| fresh(i + 1)),
                    held: std::array::from_fn(|i| held(i + 1)),
                });
                self.a4.push(Campaign {
                    limits: "pending review, fresh yearly placement, one honest size, zero operating cost, all serve. Sole attacker except holder sensitivity. Gross before bond, claim and release fees. Last-block cost without median or fee feedback. Intervening income unknown, do not sum years.",
                    site,
                    reading_year: self.year,
                    closed_shards: input.snapshot.closed_shards,
                    delta,
                    shards_per_bond: CONTROL,
                    fresh: fresh(0), held: held(0), immediate,sweep,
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
            fees: FeePoint {
                standard_rate_atomic: 1,
                spend_layers: 1,
                epoch: 0,
                shards: 8,
            },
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
        let cells = market.cells(site, 8, 0, None);
        let fresh = market.control(site, 8, 0, &cells, 0);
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

        assert_eq!(fresh.miner_enforced.first_holder_count_below_cost, Some(3));
        let cohort = Cohort::youngest(&std::collections::BTreeMap::from([
            (7, Histogram::from([(9, 500)])),
            (2, Histogram::from([(0, 1), (1, 4), (2, 5)])),
        ]))
        .unwrap();
        assert_eq!(cohort.youngest_age_epochs, 2);
        assert_eq!(cohort.minimum_p10_p50_p90, [0, 0, 1, 2]);
        let ranks = market.cells(site, 8, 0, Some(cohort));
        let response: [Income; 4] =
            std::array::from_fn(|i| market.control(site, 8, 0, &ranks, i + 1));
        assert_eq!(
            serde_json::to_value(&response[0]).unwrap(),
            serde_json::to_value(&fresh).unwrap()
        );
        assert_eq!(response.map(|x| x.attacker_epoch_atomic), [16, 16, 8, 4]);
        assert!(!in_scope(1, 50_000));
        assert!(!in_scope(10, 50_000));
        assert!(in_scope(30, 50_000));
        assert!(!in_scope(30, 100_000));
        let aged = market.control(site, 8, 500, &market.cells(site, 8, 500, None), 0);
        assert_eq!(aged.attacker_work_milli, 16_000);
        assert_eq!(aged.attacker_epoch_atomic, 20);
    }
}
