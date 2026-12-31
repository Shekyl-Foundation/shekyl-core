// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Launch holdings in closure order. Each full bond joins as soon as
//! its last shard permits. Each epoch pays only after the join boundary.
use super::*;
use crate::grouping::{credit, split, Credit, Split, Work};
use crate::market_year::MarketYear;
use shekyl_archival_retention::{
    epoch_is_before_join, first_admissible_join, scarcity_micro, shard_age_milli,
    ARCHIVAL_REORG_DEPTH_BLOCKS,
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
        (!epoch_is_before_join(epoch, self.join)).then(|| {
            shard_age_milli(
                BlockHeight::from_raw(close),
                self.closed,
                schedule.blocks().get(),
            )
        })
    }
}

#[derive(Serialize)]
struct Payment {
    epoch: u64,
    honest_closures: u64,
    #[serde(flatten)]
    pay: Split,
    work: Credit,
}

fn payment(p: &Period, s: &Settlement, work: &Work, holders: u64) -> Payment {
    let honest = s.honest_work_milli;
    let pay = split(
        p.purse_atomic,
        honest,
        [(honest, 1)],
        work,
        work,
        holders - 1,
    );
    Payment {
        epoch: p.epoch,
        honest_closures: p.honest_closures,
        pay,
        work: work.summary(),
    }
}

/// The last shard sets the admission time, but each member retains its
/// own age. Joining two admitted halves cannot lose credited work.
fn settle(p: &Period, shards: &[Shard], size: usize, rules: &Rules) -> Option<Payment> {
    let s = p.settlement.as_ref()?;
    let mut work = Work::default();
    for group in shards.chunks_exact(size) {
        let micro = |shard: &Shard| {
            let age = shard.age(p.epoch, s.close_height, rules.schedule)?;
            Some(scarcity_micro(1, age, rules.age_weight))
        };
        let (left, right) = group.split_at(size / 2);
        let half = |g: &[Shard]| g.iter().map(micro).sum::<Option<u64>>();
        if let (Some(a), Some(b)) = (half(left), half(right)) {
            assert!(credit(a) + credit(b) <= credit(a + b));
            work.add(a + b, 1);
        }
    }
    Some(payment(p, s, &work, 1))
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
    pub(super) fn read(start: &Period, periods: &[Period], rules: &Rules, g: Grouping) -> Self {
        let shard = Shard::new(start.prices.price_height, rules.schedule);
        // All purchased shards close together. Price one bond length
        // per epoch, including during the mirrored crossing search.
        assert!(g.shards.is_multiple_of(g.size));
        let epochs = periods
            .iter()
            .filter(|p| p.epoch >= start.epoch)
            .filter_map(|p| {
                let s = p.settlement.as_ref()?;
                Some((p, s, shard.age(p.epoch, s.close_height, rules.schedule)))
            })
            .collect::<Vec<_>>();
        let work = |age: Option<u64>, h| {
            age.map(|a| g.work(scarcity_micro(h, a, rules.age_weight)))
                .unwrap_or_default()
        };
        let payments: Vec<_> = epochs
            .iter()
            .map(|&(p, s, age)| {
                let w = work(age, 1);
                payment(p, s, &w, 1)
            })
            .collect();
        let income = |holders| {
            epochs
                .iter()
                .map(|&(p, s, age)| {
                    let w = work(age, holders);
                    u128::from(w.pay(p.purse_atomic, s.honest_work_milli + holders * w.credited))
                })
                .sum::<u128>()
        };
        let gross = income(1);
        assert_eq!(
            gross,
            payments
                .iter()
                .map(|p| u128::from(p.pay.attacker_atomic))
                .sum::<u128>()
        );
        let size = u128::from(g.shards);
        let compare = |per_shard_atomic: u128| {
            let bill = per_shard_atomic * size;
            let first_total_holders_below_cost = g.crossing(bill, income);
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
                .find(|p| p.pay.attacker_atomic > 0)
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
    pub(super) stuffed_shards: u64,
    honest_closures: u64,
    fraction_of_all_closures: f64,
    income_atomic: u64,
    fraction_of_year_purse: f64,
    cost_atomic: u128,
    income_over_cost: Option<f64>,
    trace: Vec<Mining>,
}

impl Campaign {
    pub(super) fn earning_bonds(&self) -> u64 {
        self.trace
            .iter()
            .rev()
            .find_map(|m| m.payment.as_ref())
            .map_or(0, |p| p.work.bonds)
    }
    pub(super) fn read(
        periods: &[Period],
        rules: &Rules,
        annual: &MarketYear,
        pct: u64,
        enforced: bool,
        size: u64,
    ) -> Self {
        let mut shards = Vec::new();
        let mut trace = Vec::new();
        for p in periods {
            let (capacity, price) = p.capacity(pct, enforced);
            // All whole shards cost money immediately. Any incomplete
            // group waits for more closures before joining.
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
                payment: settle(p, &shards, size as usize, rules),
            });
        }
        let stuffed_shards = shards.len() as u64;
        let honest_closures = annual.snapshot.closed_shards;
        let income_atomic = trace
            .iter()
            .filter_map(|p| p.payment.as_ref())
            .map(|p| p.pay.attacker_atomic)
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
        let report = path(&params, None, sizes(CONTROL));
        assert_eq!(report.periods.len(), 2);
        let sweep = serde_json::to_value(&report.sweep).unwrap();
        let four = &sweep[2];
        assert_eq!(four["shards_per_bond"], 4);
        for (i, c) in report.continuous.iter().enumerate() {
            let row = &four["continuous"][i];
            assert_eq!(row["income_atomic"], c.income_atomic);
            assert_eq!(row["waiting_for_completion"], c.stuffed_shards % 4);
            assert_eq!(row["full_but_unpaid_shards"], c.stuffed_shards / 4 * 4);
        }
        let offers = &four["periods"][0];
        assert_eq!(offers["purchases"][0]["shards"], 4);
        assert_eq!(offers["purchases"][1]["shards"], 64);
        assert_eq!(offers["purchases"][2]["reachable_33pct_enforced"], false);
        let fees = &offers["single_bond_fees"]["quotes"][0];
        assert_eq!(fees["claims"], 2);
        assert_eq!(fees["window"], "multiple_claims");
        assert_eq!(fees["max_batch_epochs"], 15);
        assert!(fees["window_fee_atomic"].as_u64().unwrap() > 0);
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
            report.one_bond[0].payments[0].pay.unallocated_atomic,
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
        let mut p = path(&short, None, std::iter::empty()).periods.remove(0);
        p.epoch = 3;
        p.purse_atomic = 25;
        p.settlement = Some(Settlement {
            close_height: schedule.open_height(4),
            eligible_by_age_milli: BTreeMap::from([(750, 4)]),
            honest_work_milli: 10_000,
        });
        let pay = settle(&p, &[early; 4], 4, &rules).unwrap().pay;
        assert_eq!(
            (pay.attacker_atomic, pay.honest_atomic, pay.rounding_atomic),
            (12, 12, 1)
        );
        let work = Grouping { shards: 4, size: 4 }.work(scarcity_micro(2, 750, rules.age_weight));
        let shared = payment(&p, p.settlement.as_ref().unwrap(), &work, 2).pay;
        assert_eq!(
            (
                shared.attacker_atomic,
                shared.honest_atomic,
                shared.rounding_atomic
            ),
            (6, 18, 1)
        );
        for pending in [&[early; 3][..], &[early, early, early, later][..]] {
            assert_eq!(
                settle(&p, pending, 4, &rules).unwrap().pay.attacker_atomic,
                0
            );
        }
        p.settlement.as_mut().unwrap().honest_work_milli = 0;
        assert_eq!(
            settle(&p, &[], 4, &rules).unwrap().pay.unallocated_atomic,
            25
        );
    }
}
