// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

use super::*;
use claims::Policy;
use shekyl_archival_retention::{emission_wire::ShardWorkEntry, HoldingsKind, ShardSet};

fn reference() -> &'static Snapshot {
    &table().series[0].snapshots[0]
}

fn online(policy: Policy) -> Arm {
    Arm {
        policy,
        window: archival_params().max_claim_age_w as usize,
        offline_pct: 0,
    }
}

pub(super) fn steady(n: usize, amount: u64) -> Persona {
    Persona {
        key: 2,
        size: 1,
        cover: 1,
        holdings: HoldingsDescriptor {
            kind: HoldingsKind::ShardSetCompact,
            shard_ids: ShardSet::new(vec![1]).unwrap(),
        },
        offline_draws: vec![0.5; n],
        operating: vec![0.; n],
        earned: (0..n)
            .map(|index| Earned {
                index,
                amount,
                work: WorkEpochClaim {
                    epoch: index as u64,
                    shard_entries: vec![ShardWorkEntry {
                        shard_id: 1,
                        serve_credit_bit: true,
                        scarcity_micro: 1_000_000,
                    }],
                },
            })
            .collect(),
    }
}

#[test]
fn the_oldest_row_can_pay_on_its_last_close_and_a_miss_costs_exactly_one_row() {
    assert_eq!(claims::lag(), 2);
    let mut p = steady(26, 1);
    p.offline_draws[24] = 0.;
    let mut a = Account::new(&p, price::Prices::new(reference(), 0));
    let mut arm = online(Policy::Window { margin: 0 });
    let paid = a.simulate(arm, 25);
    assert_eq!((paid.claimed, paid.pending(), paid.expired), (15, 10, 0));
    assert_eq!(paid.delayed, 25);
    arm.offline_pct = 2;
    let missed = a.simulate(arm, 26);
    assert_eq!(
        (missed.claimed, missed.pending(), missed.expired),
        (15, 10, 1)
    );
    arm.policy = Policy::Window { margin: 2 };
    assert_eq!(a.simulate(arm, 26).expired, 0);
    arm.window = 52;
    assert_eq!(a.simulate(arm, 26).pending(), 26);
}

#[test]
fn a_full_window_of_dust_does_not_lift_the_batch_cap() {
    let p = steady(60, 1);
    let mut a = Account::new(&p, price::Prices::new(reference(), 1));
    for window in [26, 52] {
        assert!(!a.ever_covered(window, 60));
        let out = a.simulate(
            Arm {
                window,
                ..online(Policy::Covered)
            },
            60,
        );
        assert_eq!(out.expired, 61 - window as u64);
        assert_eq!(out.claimed, 0);
        assert_eq!(out.fees, 0);
    }
}

#[test]
fn zero_fees_recover_every_positive_reward_once() {
    let mut p = steady(30, 100);
    p.earned.remove(4);
    let mut a = Account::new(&p, price::Prices::new(reference(), 0));
    let ledger = a.simulate(online(Policy::Covered), 30);
    assert_eq!(ledger.submissions.len(), 29);
    assert_eq!(
        (
            ledger.claimed,
            ledger.fees,
            ledger.delayed,
            ledger.expired,
            ledger.pending()
        ),
        (2900, 0, 0, 0, 0)
    );
    assert_eq!(
        a.post.fee + a.drain.fee + a.release.fee + a.slashed_drain.fee,
        0
    );
    assert!(matches!(a.exit(0,false),Exit::Returned(n) if n==p.bond()+p.cover));
}

#[test]
fn scheduled_uses_the_key_and_does_not_catch_up_before_the_next_slot() {
    let mut p = steady(26, 1);
    p.offline_draws[12] = 0.;
    let mut a = Account::new(&p, price::Prices::new(reference(), 0));
    let out = a.simulate(
        Arm {
            offline_pct: 10,
            ..online(Policy::Scheduled { period: 12 })
        },
        26,
    );
    assert_eq!(
        out.submissions.iter().map(|s| s.0).collect::<Vec<_>>(),
        [0, 24]
    );
    assert_eq!(out.claimed, 16);
}

#[test]
fn the_three_thresholds_pay_only_when_their_own_fee_fits() {
    let p = steady(26, 100_000);
    let mut a = Account::new(&p, price::Prices::new(reference(), 2));
    let mut last = None;
    for (rule, d) in [
        (Policy::Covered, 1),
        (Policy::Share25, 4),
        (Policy::Share10, 10),
    ] {
        let out = a.simulate(online(rule), 26);
        let (i, tx) = out.submissions[0];
        assert!(last.is_none_or(|prev| prev < i));
        assert!(tx.fee * d <= (i as u64 + 1) * 100_000);
        last = Some(i);
    }
}

#[test]
fn fixed_point_prices_change_with_the_post_list_work_rows_and_spend_count() {
    let prices = price::Prices::new(reference(), 12345);
    let p = steady(2, ATOMIC_UNITS_PER_SKL);
    let a = Account::new(&p, prices);
    let mut larger = p.holdings.clone();
    larger.shard_ids = ShardSet::new(vec![1, 2, 3]).unwrap();
    assert!(prices.post(&larger, 3 * p.bond()).weight > a.post.weight);
    let one = prices
        .claim(&p.holdings, &[&p.earned[0]], p.earned[0].amount)
        .unwrap();
    let two = prices
        .claim(
            &p.holdings,
            &[&p.earned[0], &p.earned[1]],
            2 * p.earned[0].amount,
        )
        .unwrap();
    assert!(two.weight > one.weight);
    assert!(a.drain.weight > a.slashed_drain.weight);
    for tx in [one, two, a.post, a.drain, a.release, a.slashed_drain] {
        assert_eq!(
            shekyl_economics::quantized_fee(tx.weight, prices.rate),
            Some(tx.fee)
        );
    }
}

#[test]
fn release_cannot_consume_rewards_and_slash_has_no_release() {
    let p = steady(1, 1);
    let mut a = Account::new(&p, price::Prices::new(reference(), 1));
    a.release.fee = p.bond();
    assert!(matches!(a.exit(p.bond(), false), Exit::ReleaseBlocked));
    assert!(matches!(a.exit(0, true), Exit::DrainBlocked));
    assert!(matches!(a.exit(a.slashed_drain.fee,true),Exit::Returned(n) if n==p.cover));
    a.release.fee = p.bond() - 1;
    assert!(matches!(a.exit(0, false), Exit::DrainBlocked));
    assert!(matches!(a.exit(a.drain.fee,false),Exit::Returned(n) if n==1+p.cover));
}

#[test]
fn first_recovery_includes_exit_and_is_censored_at_each_lifetime() {
    let p = steady(3, 100_000_000);
    let mut a = Account::new(&p, price::Prices::new(reference(), 0));
    a.post.fee = 120_000_000;
    let mut demand = Demand::new(3);
    let arm = online(Policy::Covered);
    let short = measure(
        std::slice::from_mut(&mut a),
        arm,
        1,
        &mut demand,
        CapitalCarry::default(),
    );
    assert!(matches!(
        short.native.median_break_even_epochs,
        Recovery::Never("never")
    ));
    let full = measure(&mut [a], arm, 3, &mut demand, CapitalCarry::default());
    assert!(matches!(
        full.native.median_break_even_epochs,
        Recovery::Epochs(4)
    ));
    assert_eq!(full.native.never, 0);
}

#[test]
fn carry_prices_bond_and_cover_through_release_without_changing_cash_flows() {
    let mut p = steady(3, 1);
    p.cover = p.bond() / 2;
    p.operating.fill(1.);
    let read = |carry| {
        let a = Account::new(&p, price::Prices::new(reference(), 0));
        measure(
            &mut [a],
            online(Policy::Covered),
            3,
            &mut Demand::new(3),
            carry,
        )
    };
    let free = read(CapitalCarry::default());
    let old = read(CapitalCarry::Baseline);
    assert_eq!(
        serde_json::to_value(&free.amounts).unwrap(),
        serde_json::to_value(&old.amounts).unwrap()
    );
    assert_eq!(free.native.never, 0);
    assert_eq!(old.native.never, 1);
    let charge = skl(p.bond() + p.cover) * 0.015 * 5.;
    assert!((free.native.mean_net_skl - skl(3)).abs() < 1e-12);
    for (a, b) in std::iter::once((&free.native, &old.native))
        .chain(free.with_operations.iter().zip(&old.with_operations))
    {
        assert!((a.mean_net_skl - b.mean_net_skl - charge).abs() < 1e-12);
        assert_eq!(a.mean_operating_skl, 3. * a.operating_fraction);
    }
}

#[test]
fn capped_batches_can_cover_the_fee_but_never_reach_a_share_threshold() {
    let p = steady(36, 10_000);
    let mut a = Account::new(&p, price::Prices::new(reference(), 2));
    let ledger = a.simulate(online(Policy::Share10), 36);
    assert!(a.ever_covered(26, 36));
    assert!(ledger.refused_at_cap && ledger.expired > 0 && ledger.submissions.is_empty());
}

#[test]
fn matched_cohort_preserves_the_purse_and_rekeys_only_the_arrivals() {
    let y = reference();
    let people = cohort::sample(y, 3, CapitalCarry::default());
    let prices = price::Prices::new(y, 0);
    let mut demand = Demand::new(3);
    let mut earned = 0;
    for p in &people {
        let mut a = Account::new(p, prices);
        let ledger = a.simulate(online(Policy::Covered), 3);
        assert_eq!(ledger.earned, ledger.claimed);
        earned += ledger.earned;
        demand.record(&a, &ledger, &a.exit(ledger.claimed, false));
    }
    let target = y.purse() * 3.;
    let projected = skl(earned) * cohort::project(y);
    // Each exact share leaves strictly less than one atomic unit of dust.
    assert!(
        (target - projected).abs()
            <= skl((people.len() + SEEDS.len()) as u64 * 3) * cohort::project(y)
    );
    let traffic =
        serde_json::to_value(demand.project(y, table().series[0].zone_bytes, people.len()))
            .unwrap();
    let hist = traffic["keyed_blocks_by_claim_count"].as_object().unwrap();
    let claims = hist
        .iter()
        .map(|(n, b)| n.parse::<u64>().unwrap() * b.as_u64().unwrap())
        .sum::<u64>();
    assert_eq!(
        hist.values().map(|b| b.as_u64().unwrap()).sum::<u64>(),
        table().epoch_blocks
    );
    assert_eq!(traffic["claims_at_close"], claims);
    assert!(
        traffic["keyed_peak_weight"].as_u64().unwrap()
            < traffic["close_peak_weight"].as_u64().unwrap()
    );
}
