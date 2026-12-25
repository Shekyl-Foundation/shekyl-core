// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Price the honest zone snapshots at the three-holder floor.

use super::*;
#[cfg(test)]
use shekyl_archival_retention::MAX_SETTLEMENT_EPOCHS_PER_EMISSION as CAP;
#[cfg(test)]
use shekyl_wire::transaction::{COINBASE_RESERVE, TX_WEIGHT_LIMIT};

fn quote(exp: Experiment<'_>, size: usize, n: usize, actual: bool) -> Option<(Tx, u64)> {
    let m = Market::new(exp, size);
    let b = m.floor_probe();
    let sigma = m.basket.classes(exp.shards, b).sigma;
    let p = m
        .basket
        .trace(exp.y, b, sigma, b.extra.min(size as u64), exp.seed, n)
        .ok()?;
    let prices = Prices::new(exp.y, exp.y.standard_rate_atomic);
    #[cfg(test)]
    let prices = exp
        .terms
        .claim_limit
        .map_or(prices, |limit| prices.with_claim_limit(limit));
    let tx = prices.zone_quote(&p.holdings, &p.earned, actual)?;
    Some((tx, p.earned[0].amount * n as u64))
}

// The size is bounded by both the claim framing and the holdings list.
// Price the actual midpoint basket again at each candidate size.
pub(super) fn capacity(exp: Experiment<'_>, n: usize, actual: bool) -> Option<usize> {
    let fits = |size| quote(exp, size, n, actual).is_some();
    let maximum = exp.shards.min(MAX_HOLDINGS_SHARDS as u64) as usize;
    if maximum == 0 {
        return None;
    }
    if fits(maximum) {
        return Some(maximum);
    }
    let (mut low, mut high) = (0, maximum);
    while high - low > 1 {
        let mid = low + (high - low) / 2;
        if fits(mid) {
            low = mid;
        } else {
            high = mid;
        }
    }
    if low == 0 {
        return None;
    }
    assert!(fits(low));
    assert!(!fits(low + 1));
    Some(low)
}

#[test]
#[ignore = "reads the honest decision-table handoff from ZONE_PURSE"]
fn decision_book() {
    books("ZONE_PURSE", 48);
}

#[test]
#[ignore = "reads five honest volume-decision paths at three years"]
fn volume_book() {
    books("J_PURSE", 15);
}

#[cfg(test)]
fn books(input: &str, expected: usize) {
    let path = std::env::var(input).unwrap();
    let rows = std::fs::read_to_string(path).unwrap();
    assert_eq!(rows.lines().count(), expected);
    for line in rows.lines() {
        let data: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(data["arm"], "honest");
        let y: Snapshot = serde_json::from_value(data["purse"].clone()).unwrap();
        let zone = data["zone"].as_u64().unwrap();
        let linked = usize::try_from(zone).unwrap() / 2 - COINBASE_RESERVE;
        assert!(linked >= TX_WEIGHT_LIMIT);
        for limit in [TX_WEIGHT_LIMIT, linked] {
            let mut exp = Experiment {
                y: &y,
                shards: y.closed_at_least_epochs_ago[2],
                seed: SEEDS[0],
                shape: Shape::SlD13,
                arm: Arm {
                    policy: KEYED,
                    window: archival_params().max_claim_age_w as usize,
                    offline_pct: 0,
                },
                terms: Terms {
                    claim_limit: Some(limit),
                    ..Terms::default()
                },
                life: epochs(1),
                carry: CapitalCarry::Off,
                reservation: 0.,
                exact_minimum: false,
            };
            let Policy::Scheduled { period } = KEYED else {
                unreachable!()
            };
            let large = capacity(exp, period, false).unwrap();
            let sizes = [
                large,
                capacity(exp, period, true).unwrap(),
                capacity(exp, CAP, false).unwrap(),
                capacity(exp, CAP, true).unwrap(),
            ];
            // An extra epoch repeats the work but shares one holdings list.
            // Check the best product over all legal credit spans.
            for (actual, top) in [(false, sizes[2]), (true, sizes[3])] {
                if top < MAX_HOLDINGS_SHARDS {
                    assert!((1..CAP).all(|n| n * capacity(exp, n, actual).unwrap() <= CAP * top));
                }
            }
            for size in [1, SMALL, large] {
                let (tx, gross) = quote(exp, size, period, false).unwrap();
                for seed in SEEDS {
                    exp.seed = seed;
                    let row = json!({"life":exp.life,"zone":zone,"w_ref":data["w_ref"],"year":y.year,
                        "limit":limit,"sizes":sizes,"size":size,"seed":seed,
                        "quote":tx,"gross":gross,"target":Market::new(exp,size).target()});
                    println!("BOOK {row}");
                }
            }
            if linked == TX_WEIGHT_LIMIT {
                break;
            }
        }
    }
}
