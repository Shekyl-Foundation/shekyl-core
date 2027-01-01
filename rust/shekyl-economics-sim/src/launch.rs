// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! K, §5.53. Replay production settlement boundaries on the honest
//! block path. No placement, cross-year interpolation or price feedback.
mod rewards;
mod sweep;

use crate::engine::SimParams;
use crate::grouping::{sizes, Grouping, CONTROL};
use crate::market_year::History;
use crate::miner_stuffer::{envelope_at, shard_capacity, MinerShard, RelayPacking, SHARES_PCT};
use crate::scenarios::{scenario_1_baseline, SCENARIO_9_TAIL_TX_PER_BLOCK};
use crate::stage2::{a1_year_aggs_probed, BlockSeen, FoldProbe, LastBlock};
use rewards::{Bond, Campaign, Shard};
use serde::Serialize;
use shekyl_archival_retention::{g_age_milli, SettlementSchedule};
use shekyl_staking_sim::FeePoint;
use std::collections::BTreeMap;

const LIMITS: &str = "Pending review. Fixed traffic from genesis, standard baseline or steady sensitivity, no forecast. No median, volume signal, emission or fee feedback. All eligible honest shards served without work rounding (minimum attacker income). Sole attacker on stuffed shards except holder sensitivity. Gross before bond, claim and release fees. A sole holder of a matching honest shard avoids stuffing cost.";

#[derive(Serialize)]
struct Prices {
    price_height: u64,
    relay_atomic: u128,
    relay_packing: RelayPacking,
    miner_unenforced: MinerShard,
    miner_enforced: MinerShard,
}

impl Prices {
    fn at(last: &LastBlock, params: &SimParams) -> Self {
        let envelope = envelope_at(last, params);
        let (relay_atomic, miner_unenforced, miner_enforced) = envelope.stuffing_costs();
        Self {
            price_height: last.chain_height,
            relay_atomic,
            relay_packing: envelope.relay_packing(last, params),
            miner_unenforced,
            miner_enforced,
        }
    }
}

#[derive(Serialize)]
struct Settlement {
    close_height: u64,
    eligible_by_age_milli: BTreeMap<u64, u64>,
    honest_work_milli: u64,
}

#[derive(Serialize)]
struct Period {
    epoch: u64,
    blocks: u64,
    honest_closures: u64,
    cumulative_honest: u64,
    purse_atomic: u64,
    prices: Prices,
    #[serde(skip)]
    fee_point: FeePoint,
    // None on the open tail. Count its funding and costs, never pay it early.
    settlement: Option<Settlement>,
}

impl Period {
    fn capacity(&self, pct: u64, enforced: bool) -> (u64, u128) {
        let price = if enforced {
            self.prices.miner_enforced
        } else {
            self.prices.miner_unenforced
        };
        (
            shard_capacity(self.blocks, pct, price.blocks),
            price.cost_atomic,
        )
    }
}

struct Launch<'a> {
    params: &'a SimParams,
    history: History<'a>,
    shards: Vec<Shard>,
    periods: Vec<Period>,
    accrued: u64,
}

impl FoldProbe for Launch<'_> {
    fn seen(&mut self, seen: &BlockSeen<'_, '_>) {
        self.history.seen(seen);
        let schedule = self.params.archival().schedule();
        let block = seen.block;
        let p = seen.priced;
        self.accrued +=
            p.paid.split.staker_emission + p.paid.fee_burn.staker_pool_amount + p.penalty_minted;
        for _ in self.shards.len() as u64..seen.closed_shards {
            self.shards.push(Shard::new(block, schedule));
        }
        let end = block + 1;
        let due = schedule.close_due_at_height(end);
        if due.is_none() && end != self.params.blocks_per_year() {
            return;
        }
        let epoch = schedule.epoch_at_height(block);
        let settlement = due.map(|closed| {
            assert_eq!(closed, epoch);
            let mut ages = BTreeMap::new();
            for shard in &self.shards {
                if let Some(age) = shard.age(epoch, end, schedule) {
                    *ages.entry(age).or_default() += 1;
                }
            }
            let weight = self.params.archival().reward_age_weight_milli;
            let honest_work_milli = ages
                .iter()
                .map(|(&age, &n)| n * g_age_milli(age, weight))
                .sum();
            Settlement {
                close_height: end,
                eligible_by_age_milli: ages,
                honest_work_milli,
            }
        });
        let previous = self.periods.last().map_or(0, |p| p.cumulative_honest);
        self.periods.push(Period {
            epoch,
            blocks: end - schedule.open_height(epoch),
            honest_closures: seen.closed_shards - previous,
            cumulative_honest: seen.closed_shards,
            purse_atomic: std::mem::take(&mut self.accrued),
            prices: Prices::at(&seen.last_block(), self.params),
            fee_point: FeePoint {
                epoch,
                standard_rate_atomic: self.params.fee.standard_rate(&p.fee_point),
                spend_layers: crate::calibration::spend_layers(
                    crate::calibration::tree_depth_for_leaves(p.fee_point.chain_leaves),
                )
                .as_proof()
                .get(),
                shards: seen.closed_shards,
            },
            settlement,
        });
    }
}

#[derive(Serialize)]
pub(crate) struct Report {
    limits: &'static str,
    traffic: &'static str,
    offered_per_block: u64,
    year_purse_atomic: u64,
    honest_closures: u64,
    first_earning_epoch: Option<u64>,
    shards_per_bond: u64,
    periods: Vec<Period>,
    one_bond: Vec<Bond>,
    continuous: Vec<Campaign>,
    sweep: Vec<sweep::Size>,
}

struct Rules {
    schedule: SettlementSchedule,
    age_weight: u64,
}

fn path(params: &SimParams, steady: Option<u64>, groups: impl Iterator<Item = u64>) -> Report {
    let mut scenario = scenario_1_baseline(params);
    scenario.sim_years = 1;
    if let Some(load) = steady {
        scenario.volume.get_volume = Box::new(move |_, _| load);
    }
    let mut probe = Launch {
        params,
        history: History::new(params),
        shards: vec![],
        periods: vec![],
        accrued: 0,
    };
    let years = a1_year_aggs_probed(params, &scenario, &mut probe);
    let periods = probe.periods;
    let annual = &probe.history.years[0];
    let last = periods.last().expect("one year");
    assert_eq!(last.cumulative_honest, annual.snapshot.closed_shards);
    assert_eq!(
        periods.iter().map(|p| p.honest_closures).sum::<u64>(),
        years[0].n
    );
    assert_eq!(
        periods.iter().map(|p| p.purse_atomic).sum::<u64>(),
        annual.purse_atomic
    );
    assert_eq!(
        periods.iter().map(|p| p.blocks).sum::<u64>(),
        params.blocks_per_year()
    );
    assert_eq!(last.prices.price_height, years[0].last_block.chain_height);
    let rules = Rules {
        schedule: params.archival().schedule(),
        age_weight: params.archival().reward_age_weight_milli,
    };
    let one_bond = periods
        .iter()
        .map(|p| {
            Bond::read(
                p,
                &periods,
                &rules,
                Grouping {
                    shards: CONTROL,
                    size: CONTROL,
                },
            )
        })
        .collect();
    let mut continuous = Vec::new();
    for pct in SHARES_PCT {
        for enforced in [false, true] {
            continuous.push(Campaign::read(
                &periods, &rules, annual, pct, enforced, CONTROL,
            ));
        }
    }
    Report {
        limits: LIMITS,
        traffic: if steady.is_some() {
            "steady_sensitivity"
        } else {
            "standard_baseline"
        },
        offered_per_block: (scenario.volume.get_volume)(0, params.blocks_per_year()),
        year_purse_atomic: annual.purse_atomic,
        honest_closures: annual.snapshot.closed_shards,
        first_earning_epoch: periods
            .iter()
            .find(|p| {
                p.settlement
                    .as_ref()
                    .is_some_and(|s| s.honest_work_milli > 0)
            })
            .map(|p| p.epoch),
        shards_per_bond: CONTROL,
        sweep: sweep::read(&periods, &rules, annual, groups),
        periods,
        one_bond,
        continuous,
    }
}

pub(crate) fn run(params: &SimParams) -> Vec<Report> {
    let groups = || sizes(shekyl_types::MAX_HOLDINGS_SHARDS as u64);
    let mut reports = vec![path(params, None, groups())];
    let steady = params.clone().on_steady();
    for load in [SCENARIO_9_TAIL_TX_PER_BLOCK, 5, 1] {
        reports.push(path(&steady, Some(load), groups()));
    }
    reports
}
