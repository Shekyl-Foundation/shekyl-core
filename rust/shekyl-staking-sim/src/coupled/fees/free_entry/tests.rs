// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

use super::super::tests::steady;
use super::*;
use shekyl_wire::transaction::TX_WEIGHT_LIMIT;

fn market() -> Experiment<'static> {
    let y = &table().series[0].snapshots[0];
    Experiment {
        y,
        shards: y.closed_at_least_epochs_ago[2],
        seed: SEEDS[0],
        shape: Shape::default(),
        arm: Arm {
            policy: Policy::Covered,
            window: archival_params().max_claim_age_w as usize,
            offline_pct: 0,
        },
        terms: Terms::default(),
        life: epochs(1),
        carry: CapitalCarry::Off,
        reservation: 0.,
        exact_minimum: false,
    }
}

#[test]
fn entry_boundary_prices_the_next_persona_and_preserves_the_floor_probe() {
    let exp = market();
    let mut m = Market::new(exp, SMALL);
    let cost = 1. / 16.;
    let (n, cap) = m.bracket(cost);
    assert!(n > 0 && n < cap);
    assert!(m.supports(n, cost));
    assert!(!m.supports(n + 1, cost));
    let goal = m.target();
    assert_eq!(goal["book"]["min"], HOLDER_FLOOR);
    assert_eq!(
        goal["book"]["coverage_basis"],
        "balanced_placement_upper_bound_on_minimum_and_margin"
    );
    let ceiling = goal["cost_ceiling_skl_per_seat_epoch"].as_f64().unwrap();
    let n = goal["book"]["personas"].as_u64().unwrap();
    let point = m.point(n);
    let fraction = ceiling / point.cost(exp.y, 1.);
    assert!(m.supports(n, fraction * 0.9999));
    assert!(!m.supports(n, fraction * 1.0001));
}

#[test]
fn missed_and_expired_reward_cannot_pay_for_exit() {
    let exp = market();
    let p = steady(exp.arm.window + 6, 10_000_000_000);
    let simulate = |no_claims| {
        lifetime::simulate(
            &p,
            exp.y,
            exp.shape,
            exp.arm,
            Terms {
                no_claims,
                ..exp.terms
            },
            exp.carry,
        )
        .unwrap()
    };
    let a = simulate(true);
    assert_eq!(a.claims, 0);
    assert!(a.expired > 0 && a.pending > 0);
    assert_eq!(a.expired + a.pending, a.gross);
    let b = simulate(false);
    assert_eq!(b.paid, b.gross);
    assert_eq!(b.first_self_funded_exit, Some(1));
    assert!(b.exit.blocked.is_none());
    assert!(a.exit.missing > b.exit.missing);
}

#[test]
fn full_portfolio_pays_for_each_encoded_submission() {
    let exp = market();
    let m = Market::new(exp, MAX_HOLDINGS_SHARDS);
    let book = m.book(1);
    let sigma = m.basket.classes(exp.shards, book).sigma;
    let p = m
        .basket
        .trace(
            exp.y,
            book,
            sigma,
            MAX_HOLDINGS_SHARDS as u64,
            exp.seed,
            exp.life,
        )
        .unwrap();
    let prices = Prices::new(exp.y, exp.y.standard_rate_atomic);
    let batch = p.earned[..12].iter().collect::<Vec<_>>();
    let larger = prices.with_claim_limit(TX_WEIGHT_LIMIT * 4);
    let quoted = larger
        .zone_quote(&p.holdings, &p.earned[..12], false)
        .unwrap();
    assert!(quoted.weight > TX_WEIGHT_LIMIT as u64);
    assert_eq!(
        larger.wallet_claim(
            Shape::SlD13,
            &p.holdings,
            &batch,
            shekyl_archival_retention::persona_shape::PERSONA_SPENDS
        ),
        Some(quoted)
    );
    assert!(
        larger.claim_fit(Shape::SlD13, &p.holdings, &p.earned)["reserved_epochs"]
            .as_u64()
            .unwrap()
            >= 12
    );
    for shape in [Shape::SeparateBacking, Shape::SlD13] {
        let spends = position::Position::new(shape, p.bond(), 0).spends();
        assert!(prices
            .wallet_claim(shape, &p.holdings, &batch, spends)
            .is_none());
        let tx = prices
            .wallet_claim(shape, &p.holdings, &batch[..1], spends)
            .unwrap();
        assert!(tx.weight <= TX_WEIGHT_LIMIT as u64);
        let fit = prices.claim_fit(shape, &p.holdings, &p.earned);
        let reserved = fit["reserved_epochs"].as_u64().unwrap() as usize;
        let actual = fit["depth_sized_epochs"].as_u64().unwrap() as usize;
        assert!((1..actual).contains(&reserved));
        assert!(actual < 12);
        assert!(prices
            .wallet_claim(shape, &p.holdings, &batch[..reserved], spends)
            .is_some());
        assert!(prices
            .wallet_claim(shape, &p.holdings, &batch[..=reserved], spends)
            .is_none());
        let prefixes = fit["prefixes"].as_array().unwrap();
        let room = fit["framed_input_room"].as_u64().unwrap();
        assert!(prefixes[actual - 1]["actual_input"].as_u64().unwrap() <= room);
        assert!(
            prefixes[actual]["actual_input"].as_u64().unwrap() > room
                || prefixes[actual]["tx"]["weight"].as_u64().unwrap() > TX_WEIGHT_LIMIT as u64
        );
        assert!(
            fit["actual_proof_bytes"].as_u64().unwrap() < fit["max_proof_bytes"].as_u64().unwrap()
        );
    }
    let arm = Arm {
        policy: Policy::Scheduled { period: 12 },
        ..exp.arm
    };
    let simulate = |split| {
        lifetime::simulate(
            &p,
            exp.y,
            exp.shape,
            arm,
            Terms { split, ..exp.terms },
            exp.carry,
        )
        .unwrap()
    };
    let single = simulate(false);
    let split = simulate(true);
    assert!(single.largest_batch < 12 && single.pending > 0);
    assert!(split.claims > single.claims && split.claim_fees > single.claim_fees);
    assert!(split.paid > single.paid);
}

#[test]
fn separate_backing_leaves_more_inputs_than_the_next_sweep_can_take() {
    let prices = Prices::at_depth(3, 92_804);
    let p = steady(2, 10_000_000_000);
    let shape = Shape::SeparateBacking;
    let mut pos = position::Position::new(shape, p.bond(), 20_000_000_000);
    let limit = prices.fee_spend_limit(shape);
    let mut results = Vec::new();
    for row in &p.earned {
        let tx = prices
            .wallet_claim(shape, &p.holdings, &[row], pos.spends())
            .unwrap();
        results.push(pos.claim(row.amount, tx, limit));
    }
    assert_eq!(results, [Ok(()), Err(position::Refusal::FeeInputs)]);
}

#[test]
fn per_pair_and_per_block_totals_share_one_section_stream() {
    let d = market_load(324_000).unwrap();
    let epoch = table().epoch_blocks as f64;
    assert!((d.bytes_per_pair * d.pairs as f64 - d.bytes_per_block * epoch).abs() < 1e-5);
    assert!(d.peak_bytes as f64 > d.bytes_per_block && d.bytes_per_block > 0.);
    assert!(d.issued_per_pair > 3. && d.short_fraction > 0.);
    assert_eq!(market_load(0).unwrap().peak_bytes, 0);
}

#[test]
fn minimum_funding_at_the_live_rate_cannot_start_a_separate_fee_claim() {
    let exp = market();
    let prices = Prices::at_depth(3, 92_804);
    let floor = archival_params().bond_floor_atomic;
    for n in [1, SMALL] {
        let basket = Basket::new(exp.y, exp.shards, n);
        let book = Book::new(exp.shards, n, 1);
        let sigma = basket.classes(exp.shards, book).sigma;
        let p = basket
            .trace(exp.y, book, sigma, n as u64, exp.seed, 1)
            .unwrap();
        let shape = Shape::SeparateBacking;
        let tx = prices
            .wallet_claim(shape, &basket.holdings, &[&p.earned[0]], 1)
            .unwrap();
        let reserve = prices.wallet_release(2, p.bond()).fee;
        // Even the larger half of maximal cover plus both fee reserves
        // cannot cover one claim. Output ordering cannot rescue it.
        let cash = reserve + floor - 1 + prices.ordinary(2).fee;
        assert!(cash.div_ceil(2) < tx.fee);
        assert!(tx.fee < p.earned[0].amount);
    }
}

#[test]
fn incomplete_layer_preserves_people_pairs_and_the_purse() {
    let exp = market();
    let basket = Basket::new(exp.y, exp.shards, SMALL);
    let book = Book::new(exp.shards, SMALL, exp.shards / SMALL as u64 + 3);
    let classes = basket.classes(exp.shards, book);
    let (mut count, mut extra, mut paid) = (0, 0, 0);
    for (n, k) in classes.groups {
        if n > 0 {
            let t = basket
                .trace(exp.y, book, classes.sigma, k, exp.seed, 1)
                .unwrap();
            count += n;
            extra += n * k;
            paid += n * t.earned[0].amount;
        }
    }
    assert_eq!(count, book.personas);
    assert_eq!(extra, book.extra * (book.min + 1));
    let purse = crate::reward::purse_atomic(exp.y.purse());
    assert!(paid <= purse && purse - paid < book.personas);
}

#[test]
fn goal_traffic_uses_the_schedule_and_rejects_an_absent_ceiling() {
    let mut exp = market();
    let covered = Market::new(exp, SMALL).target();
    exp.arm.policy = KEYED;
    let scheduled = Market::new(exp, SMALL).target();
    assert_eq!(scheduled["book"], covered["book"]);
    assert_eq!(scheduled["issued_service"], covered["issued_service"]);
    let tx = scheduled["offered_tx_per_block"].as_f64().unwrap();
    assert!(tx > 0. && tx < covered["offered_tx_per_block"].as_f64().unwrap());
    assert!(
        scheduled["offered_weight_per_block"].as_f64().unwrap()
            < covered["offered_weight_per_block"].as_f64().unwrap()
    );
    assert!(
        scheduled["ten_floor_net_skl_at_ceiling"]
            .as_f64()
            .unwrap()
            .abs()
            < 1e-6
    );
    exp.terms.no_claims = true;
    let lost = Market::new(exp, SMALL).target();
    assert!(lost["zero_cost_margin_skl"].as_f64().unwrap() < 0.);
    assert!(lost["cost_ceiling_skl_per_seat_epoch"].is_null());
    assert!(lost["ten_floor_net_skl_at_ceiling"].is_null());
}

#[test]
fn default_claim_uses_the_ruled_design_and_names_both_shapes() {
    assert_eq!(Shape::default(), Shape::SlD13);
    assert_eq!(json!(Shape::SlD13), "sl_d13");
    assert_eq!(json!(Shape::SeparateBacking), "separate_backing");
}

/// Same reference case as the engine cross-check in ABS §13. Exercise
/// the free-entry pricer, including the framed claim and spend budget.
#[test]
fn sl_d13_matches_the_landed_engine_at_the_alpha13_quote() {
    use shekyl_archival_retention::persona_shape::PERSONA_SPENDS;

    let prices = Prices::at_depth(3, 92_804);
    let p = steady(1, 10_000_000_000);
    let shape = Shape::default();
    let fit = prices.claim_fit(shape, &p.holdings, &p.earned);
    assert_eq!(fit["framed_input_room"], 119_185);
    let claim = prices
        .wallet_claim(shape, &p.holdings, &[&p.earned[0]], PERSONA_SPENDS)
        .unwrap();
    let legs = [
        prices.post(&p.holdings, p.bond()),
        claim,
        prices.wallet_release(PERSONA_SPENDS, p.bond()),
        prices.ordinary(PERSONA_SPENDS),
    ];
    assert_eq!(
        legs.map(|tx| (tx.weight, tx.fee)),
        [
            // The post carries the registered exit-outputs hash since
            // 2026-12-26 (REO-D1): 32 bytes over the alpha.13 quote's 24,923.
            (24_955, 2_315_924_000),
            (41_213, 3_824_732_000),
            (27_817, 2_581_529_000),
            (20_387, 1_891_996_000),
        ]
    );
}

#[test]
fn after_fees_prices_realized_claims_and_every_fixed_transaction_per_held_gb_year() {
    let exp = market();
    let mut m = Market::new(exp, SMALL);
    let book = m.book(1);
    let empty = m.book(0);
    let point = m.point(1);
    let t = point.outcome.as_ref().unwrap();
    let gb = book.pairs as f64 * shekyl_types::SHARD_LENGTH.to_raw() as f64 / 1e9;
    let years = exp.life as f64 * table().epoch_blocks as f64 / table().blocks_per_year as f64;
    let expected = skl(t.paid - t.claim_fees) - skl(t.fixed_fees);
    assert!((point.after_fees(book, exp.life).unwrap() * gb * years - expected).abs() < 1e-8);
    assert!(point.after_fees(empty, exp.life).is_none());
}
