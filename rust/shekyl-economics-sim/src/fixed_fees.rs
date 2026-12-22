// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Fixed release, direct allocation and matched one-year shocks.
//! See FIXED_RELEASE_FEES.md. No change to the gross template's incentives
//! is assumed: a different fee recipient cannot alter what that rule lists.

#![cfg(test)]

use super::*;
use crate::burden::{ordinary_tx_fee, HonestFold, HonestOutputs};
use crate::calibration::PerByteRate;
use crate::chain_cursor::{ChainCursor, ChainStep, PricedBlock};
use crate::fee_model::Floor;
use crate::window_stuffer::holds;
use serde_json::json;
use shekyl_archival_retention::{
    credited_work_milli, reward_share_floor, shard_age_milli, shard_work_micro,
    work_milli_from_micro,
};
use shekyl_economics::split_block_emission;
use shekyl_types::BlockHeight;

const HOLDERS: u64 = 3;
const SNAPSHOTS: [u64; 7] = [1, 5, 10, 20, 30, 60, 135];
const EVENTS: [u64; 3] = [2, 10, 30];
const OWNERS: [u64; 3] = [1, 10, 30];
const DIRECT: [u64; 6] = [0, 25, 50, 75, 90, 100];
// Slot zero keeps the production allocation on the production-burn path.
const WIDTH: usize = DIRECT.len() + 1;
type Purses = [u64; WIDTH];

fn flat_rate(params: &SimParams) -> u64 {
    let mut outputs = HonestOutputs::default();
    outputs.accrue(params.blocks_per_year() * params.economic().tx_volume_baseline);
    let quote = |rate| {
        let standard = rate * params.relay().standard_over_economy;
        ordinary_tx_fee(
            outputs.leaves(),
            PerByteRate::lattice(standard, params.relay()),
        )
        .unwrap()
    };
    let target = 40_000_000;
    let rate = (1..).find(|&rate| quote(rate) >= target).unwrap();
    if rate > 1 && target - quote(rate - 1) <= quote(rate) - target {
        rate - 1
    } else {
        rate
    }
}

#[derive(Clone, Copy, Debug)]
enum TrafficCase {
    Honest,
    Public,
    Private(u64, OwnFee),
    Step,
    Boom,
    Bust,
}

impl TrafficCase {
    fn demand(self, baseline: u64) -> u64 {
        match self {
            Self::Step => 4 * baseline,
            Self::Boom => 3 * baseline,
            Self::Bust => 3 * baseline / 10,
            _ => baseline,
        }
    }

    fn own(self, height: u64) -> Option<OwnFee> {
        match self {
            Self::Private(share, fee) if holds(height, share) => Some(fee),
            _ => None,
        }
    }
}

// Fees are divided once per block, at the same granularity as production.
// Only destruction affects the next block's supply under the gross rule.
fn allocate(fees: u64, destroyed: u64, shipped: u64) -> Purses {
    let left = fees - destroyed;
    let mut pool = [0; WIDTH];
    pool[0] = shipped;
    for (slot, share) in pool[1..].iter_mut().zip(DIRECT) {
        *slot = u64::try_from(u128::from(left) * u128::from(share) / 100).unwrap();
    }
    pool
}

#[derive(Default, Serialize)]
struct Receipts {
    miner_emission: u64,
    fees: u64,
    destroyed: u64,
    pool: Purses,
}

impl Receipts {
    fn add(&mut self, miner: u64, fees: u64, destroyed: u64, pool: Purses) {
        self.miner_emission += miner;
        self.fees += fees;
        self.destroyed += destroyed;
        for (dst, amount) in self.pool.iter_mut().zip(pool) {
            *dst += amount;
        }
    }
}

#[derive(Default, Serialize)]
struct Year {
    all: Receipts,
    owners: [Receipts; OWNERS.len()],
    emission: u64,
    quotes: u64,
    users: u64,
    extra: u64,
    cost: u64,
    beyond: u64,
    old: Purses,
    closes: u64,
}

#[derive(Clone, Default)]
struct History {
    cursor: ChainCursor,
    fold: HonestFold,
    generated: u64,
    burned: u64,
    // One cohort per close, in order. At least two whole epochs old
    // matches the market snapshot in the zone comparison.
    cohorts: Vec<u64>,
    epoch: Purses,
}

impl History {
    // The last block funds a close judged at the next height. For H
    // divisible by SEB, all shards closed in (H - SEB, H] have identical
    // integer age at every subsequent close. Include H in that bucket.
    fn settle(&mut self, h: u64, params: &SimParams, year: &mut Year) {
        let schedule = params.archival().schedule();
        if h.is_multiple_of(schedule.blocks().get()) {
            self.cohorts.push(self.fold.closed_shard_count());
        }
        let count = h + 1;
        if schedule.close_due_at_height(count).is_none() {
            return;
        }
        let budget = std::mem::take(&mut self.epoch);
        if matches!(h / params.blocks_per_year() + 1, 10 | 30) {
            let (credit, sigma) = self.old_work(count, params);
            year.closes += 1;
            for (amount, purse) in year.old.iter_mut().zip(budget) {
                *amount += HOLDERS * reward_share_floor(purse, credit, sigma);
            }
        }
    }

    // Three one-shard personas per eligible shard, all served. Measure
    // the first non-genesis cohort and sum work over the same market.
    fn old_work(&self, count: u64, params: &SimParams) -> (u64, u64) {
        let schedule = params.archival().schedule();
        let width = schedule.blocks().get();
        assert_eq!(count, u64::try_from(self.cohorts.len()).unwrap() * width);
        let credit = |index| {
            let age = shard_age_milli(
                BlockHeight::from_raw(count),
                BlockHeight::from_raw(schedule.open_height(index)),
                width,
            );
            credited_work_milli(
                work_milli_from_micro(shard_work_micro(
                    HOLDERS,
                    age,
                    params.archival().reward_age_weight_milli,
                    true,
                )),
                true,
            )
        };
        let mut sigma = 0;
        let mut start = 0;
        // At least two complete epochs old at count, as in the zone book.
        for (i, &end) in self.cohorts.iter().take(self.cohorts.len() - 1).enumerate() {
            sigma += (end - start) * HOLDERS * credit(u64::try_from(i).unwrap());
            start = end;
        }
        assert!(self.cohorts[1] > self.cohorts[0] && sigma > 0);
        (credit(1), sigma)
    }

    fn advance<'a>(
        &mut self,
        h: u64,
        run: &'a Run,
        case: TrafficCase,
        year: &mut Year,
    ) -> PricedBlock<'a> {
        let params = &run.params;
        let e = params.economic();
        let step = ChainStep {
            chain_height: h,
            demand: case.demand(e.tx_volume_baseline),
            leaves: self.fold.leaves(),
            already_generated: self.generated.into(),
            total_burned: self.burned.into(),
            closed_shards: ClosedShardCount::new(self.fold.closed_shard_count()),
        };
        let public = if matches!(case, TrafficCase::Public) {
            17
        } else {
            0
        };
        let p = self
            .cursor
            .price_with_extras(step, case.own(h), public, params, e);
        let fees = p.filled.fees_atomic();
        let split = p.paid.fee_burn;
        let destroyed = if run.destroy {
            split.actually_destroyed
        } else {
            0
        };
        let pool = allocate(fees, destroyed, split.staker_pool_amount);
        let miner = p.paid.split.miner_emission;
        let emission = p.paid.split.staker_emission;
        assert_eq!(p.minted(), miner + emission);
        self.generated += p.minted();
        self.burned += destroyed;
        self.fold.add_block(p.filled.carried_txs());
        year.all.add(miner, fees, destroyed, pool);
        for (owner, share) in year.owners.iter_mut().zip(OWNERS) {
            if holds(h, share) {
                owner.add(miner, fees, destroyed, pool);
            }
        }
        for (budget, amount) in self.epoch.iter_mut().zip(pool) {
            *budget += emission + amount;
        }
        self.settle(h, params, year);
        year.emission += emission;
        year.quotes += p.tx.fee_atomic;
        year.beyond += p.filled.past_free.bodies;
        let bids = p.filled.rungs[FeePriority::Economy];
        assert_eq!(bids.demand_txs, public);
        year.users += p.filled.rungs[FeePriority::Standard].carried_txs;
        year.extra += bids.carried_txs + p.filled.own.txs;
        year.cost += bids.fees_atomic + p.filled.own.fees_atomic;
        p
    }
}

// Price the last full, penalty-free template of ordinary spends, then
// offer one more. Keep the template vote separate from after-split income.
fn margin(p: &PricedBlock<'_>) -> serde_json::Value {
    let at = &p.fee_point;
    let mut fill =
        crate::block_space::empty_fill(p.medians, at.already_generated, p.volume, at.params);
    let tx = p.tx;
    let count = fill.penalty_free_bodies() / tx.weight;
    assert_eq!(
        fill.admit_up_to(tx.weight, tx.fee_atomic, count).taken,
        count
    );
    let miner = |r| split_block_emission(r, p.emission_share).0;
    let before = miner(fill.reward());
    let bodies = fill.bodies_weight();
    let past = fill
        .reward_at(bodies + tx.weight)
        .ok()
        .map(|r| before - miner(r));
    let listed = fill.admit(tx.weight, tx.fee_atomic);
    let split = |n| {
        shekyl_economics::burn::compute_fee_burn(
            n * tx.fee_atomic,
            p.volume,
            p.supply,
            ClosedShardCount::new(0),
            at.params,
        )
    };
    // D2 is flat under the shipped parameters.
    assert_eq!(
        at.params.staker_pool_share,
        at.params.escalation_asymptote_share
    );
    let full = split(count);
    let plus = split(count + 1);
    json!({"bodies":bodies,"count":count,"reward":before,"tx":tx.fee_atomic,
           "full":[full.actually_destroyed,full.staker_pool_amount],
           "plus":[plus.actually_destroyed,plus.staker_pool_amount],
           "past":past,"listed":listed})
}

struct Run {
    params: SimParams,
    destroy: bool,
    index: usize,
}

impl Run {
    fn year(&self, state: &mut History, y: u64, case: TrafficCase) {
        let bpy = self.params.blocks_per_year();
        let start = (y - 1) * bpy;
        let mut sums = Year::default();
        let before = state.fold.archival_bytes();
        let end = start + bpy - 1;
        for h in start..end {
            state.advance(h, self, case, &mut sums);
        }
        let p = state.advance(end, self, case, &mut sums);
        let edge =
            (matches!(case, TrafficCase::Honest) && SNAPSHOTS.contains(&y)).then(|| margin(&p));
        state.cursor.take_ages();
        let bytes = state.fold.archival_bytes();
        let record = json!({"index":self.index,"year":y,"case":format!("{case:?}"),
            "generated":state.generated,"burned":state.burned,"bytes":bytes,
            "added":bytes-before,"sums":sums,"edge":edge});
        println!("FLOW {record}");
    }

    fn fold(&self, floor: Floor) {
        let mut honest = History::default();
        honest.cursor.floor = floor;
        for y in 1..=HORIZON_YEARS {
            if SNAPSHOTS.contains(&y) {
                self.year(&mut honest.clone(), y, TrafficCase::Public);
                for share in OWNERS {
                    for mode in [OwnFee::None, OwnFee::RelayFloor] {
                        self.year(&mut honest.clone(), y, TrafficCase::Private(share, mode));
                    }
                }
            }
            if EVENTS.contains(&y) {
                self.year(&mut honest.clone(), y, TrafficCase::Step);
                let mut cycle = honest.clone();
                self.year(&mut cycle, y, TrafficCase::Boom);
                self.year(&mut cycle, y + 1, TrafficCase::Bust);
            }
            self.year(&mut honest, y, TrafficCase::Honest);
        }
    }
}

#[test]
#[ignore = "fixed-release decision table, one matched history per FEE_CELL"]
fn fee_path() {
    let index: usize = std::env::var("FEE_CELL").unwrap().parse().unwrap();
    let base = SimParams::default();
    let places = volume::places_for_j(&base);
    let seed = HONEST_SEEDS[index % HONEST_SEEDS.len()];
    let slot = index / HONEST_SEEDS.len();
    let (place, variant) = if slot == 0 {
        (&places[0].0, 0)
    } else {
        (&places[2 + (slot - 1) / 6].0, (slot - 1) % 6)
    };
    let params = Economy::Decoupled.params(&at_place(&base, place, seed), TemplateRule::Gross);
    let destroy = variant.is_multiple_of(2);
    let floor = [
        Floor::Current,
        Floor::Unity,
        Floor::Flat(flat_rate(&params)),
    ][variant / 2];
    let header = json!({"index":index,"zone":place.zone_bytes,"ref":place.w_ref,"seed":seed,
        "floor":format!("{floor:?}"),"destroy":destroy,"bpy":params.blocks_per_year(),
        "shares":DIRECT,"owners":OWNERS,"epoch":params.archival().schedule().blocks().get(),
        "window":params.archival().max_claim_age_w,"spacing":params.economic().daa_target_seconds});
    println!("FEE {header}");
    Run {
        params,
        destroy,
        index,
    }
    .fold(floor);
}

#[test]
fn direct_allocation_preserves_destruction_and_rounds_per_block() {
    assert_eq!(allocate(105, 4, 1), [1, 0, 25, 50, 75, 90, 101]);
    assert_eq!(allocate(105, 0, 1), [1, 0, 26, 52, 78, 94, 105]);
}

#[test]
fn age_cohorts_include_the_boundary_and_exclude_younger_shards() {
    let params = SimParams::default();
    let width = params.archival().schedule().blocks().get();
    let mut state = History::default();
    let mut year = Year::default();
    state.settle(0, &params, &mut year);
    for h in 1..4 * width {
        if [width, width + 1, 2 * width, 2 * width + 1].contains(&h) {
            state.fold.add_block(300);
        }
        state.settle(h, &params, &mut year);
    }
    // Four batches with identical size. Only the first three qualify.
    assert_eq!(state.cohorts, [0, 1, 3, 4]);
    let work = |h| {
        let age = shard_age_milli(
            BlockHeight::from_raw(4 * width),
            BlockHeight::from_raw(h),
            width,
        );
        work_milli_from_micro(shard_work_micro(
            3,
            age,
            params.archival().reward_age_weight_milli,
            true,
        ))
    };
    assert_eq!(
        state.old_work(4 * width, &params),
        (
            work(width),
            3 * (work(width) + work(width + 1) + work(2 * width))
        )
    );
}
