// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Launch holdings in closure order. Each full bond joins as soon as
//! its last shard permits. Each epoch pays only after the join boundary.
use super::*;
use crate::market_year::MarketYear;
use shekyl_archival_retention::{
    credited_work_milli, first_admissible_join, reward_share_floor, scarcity_micro,
    shard_age_milli, work_milli_from_micro, ARCHIVAL_REORG_DEPTH_BLOCKS,
};
use shekyl_types::{BlockCount, BlockHeight};

#[derive(Clone, Copy)]
pub(super) struct Shard {
    closed: BlockHeight,
    join: u64,
}

impl Shard {
    pub(super) fn new(height: u64, schedule: SettlementSchedule) -> Self {
        let closed = BlockHeight::from_raw(height);
        let first = first_admissible_join(
            schedule,
            BlockCount::from_raw(ARCHIVAL_REORG_DEPTH_BLOCKS),
            closed,
        );
        Self {
            closed,
            join: schedule.epoch_at(first).to_raw(),
        }
    }

    pub(super) fn age(self, epoch: u64, close: u64, schedule: SettlementSchedule) -> Option<u64> {
        (shekyl_archival_retention::good_through(self.join, epoch, &[])).then(|| {
            shard_age_milli(
                BlockHeight::from_raw(close),
                self.closed,
                schedule.blocks().get(),
            )
        })
    }
}

#[derive(Serialize, Default)]
struct Payment {
    epoch: u64,
    honest_closures: u64,
    attacker_atomic: u64,
    honest_atomic: u64,
    rounding_atomic: u64,
    unallocated_atomic: u64,
}

/// One honest aggregate without work rounding. Replicas in the one-bond
/// sensitivity mirror J: each earns the same rounded award as the attacker.
fn settle(p: &Period, shards: &[Shard], holders: u64, rules: &Rules) -> Option<Payment> {
    let s = p.settlement.as_ref()?;
    let mut work = Vec::new();
    for group in shards.chunks_exact(A4_ATTACKER_HOLDINGS as usize) {
        let micro: Option<u64> = group
            .iter()
            .map(|shard| {
                let age = shard.age(p.epoch, s.close_height, rules.schedule)?;
                Some(scarcity_micro(holders, age, rules.age_weight))
            })
            .sum();
        if let Some(total) = micro {
            work.push(credited_work_milli(work_milli_from_micro(total), true));
        }
    }
    let sigma = s.honest_work_milli + holders * work.iter().sum::<u64>();
    let budget = p.purse_atomic;
    let mut pay = Payment {
        epoch: p.epoch,
        honest_closures: p.honest_closures,
        ..Payment::default()
    };
    if sigma == 0 {
        pay.unallocated_atomic = budget;
    } else {
        let share = |w| reward_share_floor(budget, w, sigma);
        pay.attacker_atomic = work.iter().copied().map(share).sum();
        pay.honest_atomic = share(s.honest_work_milli) + (holders - 1) * pay.attacker_atomic;
        let denominator = u128::from(sigma);
        let remainder = |w| u128::from(budget) * u128::from(w) % denominator;
        let dust = remainder(s.honest_work_milli)
            + u128::from(holders) * work.into_iter().map(remainder).sum::<u128>();
        assert_eq!(dust % denominator, 0);
        pay.rounding_atomic = u64::try_from(dust / denominator).expect("bounded by budget");
    }
    assert_eq!(
        pay.attacker_atomic + pay.honest_atomic + pay.rounding_atomic + pay.unallocated_atomic,
        budget
    );
    Some(pay)
}

#[derive(Serialize)]
struct Cost {
    per_shard_atomic: u128,
    income_over_cost: Option<f64>,
    first_total_holders_below_cost: Option<u64>,
}

#[derive(Serialize)]
pub(super) struct Bond {
    stuffed_epoch: u64,
    honest_closures: u64,
    join_epoch: u64,
    first_paid_epoch: Option<u64>,
    income_per_shard_skl: f64,
    relay: Cost,
    miner_unenforced: Cost,
    miner_enforced: Cost,
    payments: Vec<Payment>,
}

impl Bond {
    pub(super) fn read(start: &Period, periods: &[Period], rules: &Rules) -> Self {
        let shard = Shard::new(start.prices.price_height, rules.schedule);
        let shards = [shard; A4_ATTACKER_HOLDINGS as usize];
        let payments_at = |holders| {
            periods
                .iter()
                .filter(|p| p.epoch >= start.epoch)
                .filter_map(move |p| settle(p, &shards, holders, rules))
        };
        let payments: Vec<_> = payments_at(1).collect();
        let gross = payments
            .iter()
            .map(|p| u128::from(p.attacker_atomic))
            .sum::<u128>();
        let size = u128::from(A4_ATTACKER_HOLDINGS);
        let compare = |per_shard_atomic: u128| {
            let bill = per_shard_atomic * size;
            // First failure including one. Zero cost has no crossing.
            let first_total_holders_below_cost = (bill > 0).then(|| {
                (1..)
                    .find(|&n| {
                        payments_at(n)
                            .map(|p| u128::from(p.attacker_atomic))
                            .sum::<u128>()
                            < bill
                    })
                    .expect("finite credit rounds to zero")
            });
            Cost {
                per_shard_atomic,
                income_over_cost: (bill > 0).then(|| gross as f64 / bill as f64),
                first_total_holders_below_cost,
            }
        };
        Self {
            stuffed_epoch: start.epoch,
            honest_closures: start.honest_closures,
            join_epoch: shard.join,
            first_paid_epoch: payments
                .iter()
                .find(|p| p.attacker_atomic > 0)
                .map(|p| p.epoch),
            income_per_shard_skl: gross as f64 / size as f64 / crate::burden::COIN as f64,
            relay: compare(start.prices.relay_atomic),
            miner_unenforced: compare(start.prices.miner_unenforced.cost_atomic),
            miner_enforced: compare(start.prices.miner_enforced.cost_atomic),
            payments,
        }
    }
}

#[derive(Serialize)]
struct Mining {
    epoch: u64,
    honest_closures: u64,
    capacity: u64,
    cost_atomic: u128,
    payment: Option<Payment>,
}

#[derive(Serialize)]
pub(super) struct Campaign {
    hashrate_pct: u64,
    enforced: bool,
    stuffed_shards: u64,
    honest_closures: u64,
    fraction_of_all_closures: f64,
    income_atomic: u64,
    fraction_of_year_purse: f64,
    cost_atomic: u128,
    income_over_cost: Option<f64>,
    trace: Vec<Mining>,
}

impl Campaign {
    pub(super) fn read(
        periods: &[Period],
        rules: &Rules,
        annual: &MarketYear,
        pct: u64,
        enforced: bool,
    ) -> Self {
        let mut shards = Vec::new();
        let mut trace = Vec::new();
        for p in periods {
            let (capacity, price) = p.capacity(pct, enforced);
            // All whole shards cost money immediately. Any incomplete
            // four-shard group waits for more closures before joining.
            let shard = Shard::new(p.prices.price_height, rules.schedule);
            shards.extend(std::iter::repeat_n(
                shard,
                usize::try_from(capacity).expect("one period"),
            ));
            trace.push(Mining {
                epoch: p.epoch,
                honest_closures: p.honest_closures,
                capacity,
                cost_atomic: u128::from(capacity) * price,
                payment: settle(p, &shards, 1, rules),
            });
        }
        let stuffed_shards = shards.len() as u64;
        let honest_closures = annual.snapshot.closed_shards;
        let income_atomic = trace
            .iter()
            .filter_map(|p| p.payment.as_ref())
            .map(|p| p.attacker_atomic)
            .sum::<u64>();
        let cost_atomic = trace.iter().map(|p| p.cost_atomic).sum::<u128>();
        assert!(annual.purse_atomic > 0 && honest_closures + stuffed_shards > 0);
        Self {
            hashrate_pct: pct,
            enforced,
            stuffed_shards,
            honest_closures,
            fraction_of_all_closures: stuffed_shards as f64
                / (honest_closures + stuffed_shards) as f64,
            income_atomic,
            fraction_of_year_purse: income_atomic as f64 / annual.purse_atomic as f64,
            cost_atomic,
            income_over_cost: (cost_atomic > 0).then(|| income_atomic as f64 / cost_atomic as f64),
            trace,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::baseline::Override;

    #[test]
    fn year_tail_uses_the_same_listing_without_earning() {
        // One real close followed by a short, still open period.
        let params = SimParams::with_overrides(vec![
            Override::parse("economic.daa_target_seconds=7200").unwrap(),
            Override::parse("archival.settlement_epoch_blocks=4000").unwrap(),
        ])
        .unwrap();
        let mut scenario = scenario_1_baseline(&params);
        scenario.sim_years = 1;
        let annual = crate::stage2::a1_year_aggs(&params, &scenario);
        let last = &annual[0].last_block;
        let report = path(&params, None);
        assert_eq!(report.periods.len(), 2);
        let first = &report.periods[0];
        assert_eq!(first.prices.price_height, 3999);
        assert_eq!(first.settlement.as_ref().unwrap().close_height, 4000);
        let p = &report.periods[1];
        assert_eq!(p.blocks, 380);
        assert_eq!(first.honest_closures + p.honest_closures, annual[0].n);
        assert!(p.purse_atomic > 0);
        assert_eq!(report.first_earning_epoch, None);
        assert!(p.settlement.is_none());
        assert_eq!(report.one_bond[0].payments.len(), 1);
        assert_eq!(
            report.one_bond[0].payments[0].unallocated_atomic,
            first.purse_atomic
        );
        assert!(report.one_bond[1].payments.is_empty());
        assert!(report.continuous.iter().all(|c| c.income_atomic == 0));
        assert_eq!(p.prices.price_height, last.chain_height);
        assert_eq!(
            (
                p.prices.relay_atomic,
                p.prices.miner_unenforced,
                p.prices.miner_enforced
            ),
            envelope_at(last, &params).stuffing_costs()
        );
    }
    #[test]
    fn joined_group_waits_for_its_last_shard_and_reconciles_the_purse() {
        let params = SimParams::default();
        let schedule = params.archival().schedule();
        let rules = Rules {
            schedule,
            age_weight: params.archival().reward_age_weight_milli,
        };
        let early = Shard::new(schedule.last_block(0), schedule);
        let later = Shard::new(schedule.last_block(1), schedule);
        assert_eq!(early.join, 2);
        assert_eq!(early.age(2, schedule.open_height(3), schedule), None);
        assert_eq!(early.age(3, schedule.open_height(4), schedule), Some(750));
        // At close 40,000 each of four shards contributes 2,500.
        // Against 10,000 honest work, 25 splits into 12 + 12 + 1.
        let short =
            SimParams::with_overrides(vec![
                Override::parse("economic.daa_target_seconds=86400").unwrap()
            ])
            .unwrap();
        let mut p = path(&short, None).periods.remove(0);
        p.epoch = 3;
        p.purse_atomic = 25;
        p.settlement = Some(Settlement {
            close_height: schedule.open_height(4),
            eligible_by_age_milli: BTreeMap::from([(750, 4)]),
            honest_work_milli: 10_000,
        });
        let pay = settle(&p, &[early; 4], 1, &rules).unwrap();
        assert_eq!(
            (pay.attacker_atomic, pay.honest_atomic, pay.rounding_atomic),
            (12, 12, 1)
        );
        let shared = settle(&p, &[early; 4], 2, &rules).unwrap();
        assert_eq!(
            (
                shared.attacker_atomic,
                shared.honest_atomic,
                shared.rounding_atomic
            ),
            (6, 18, 1)
        );
        for pending in [&[early; 3][..], &[early, early, early, later][..]] {
            assert_eq!(settle(&p, pending, 1, &rules).unwrap().attacker_atomic, 0);
        }
        p.settlement.as_mut().unwrap().honest_work_milli = 0;
        assert_eq!(settle(&p, &[], 1, &rules).unwrap().unallocated_atomic, 25);
    }
}
