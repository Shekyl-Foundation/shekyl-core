// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

use super::*;
use crate::market_entry::streams;
use shekyl_standoff::bounded_uniform;

// Slow reference for small books. Re-read the whole publication log on
// every request and walk the candidates in shard order. Share only the
// uniform proposals, the production weights and the request schedule.
fn direct(ages: &[u64], p: &Price, timing: Timing) -> (Vec<u64>, Vec<u32>) {
    let (mut draw, mut gap) = streams(p.seed);
    let mut posts = Vec::new();
    let mut held = vec![0; ages.len()];
    let people = p.book.personas as usize;
    for actor in 0..people {
        let (request, due) = timing.blocks(actor, people, &mut gap);
        let mut counts = vec![0; ages.len()];
        for &(at, id) in &posts {
            if at <= request {
                counts[id] += 1;
            }
        }
        let ceiling = join(*counts.iter().min().unwrap(), *ages.iter().max().unwrap());
        let mut weights: Vec<_> = ages
            .iter()
            .zip(counts)
            .map(|(&age, n)| join_scarcity_micro(n, age, archival_params()))
            .collect();
        for _ in 0..p.size {
            loop {
                let mut ticket = bounded_uniform(&mut draw, ceiling * ages.len() as u64 - 1);
                let mut pick = None;
                for (i, &weight) in weights.iter().enumerate() {
                    if ticket < ceiling {
                        if ticket < weight {
                            pick = Some(i);
                        }
                        break;
                    }
                    ticket -= ceiling;
                }
                if let Some(id) = pick {
                    weights[id] = 0;
                    posts.push((due, id));
                    held[id] += 1;
                    break;
                }
            }
        }
    }
    (held, posts.into_iter().map(|(_, id)| id as u32).collect())
}

#[test]
fn exact_book_matches_replaying_all_publications_for_every_timing() {
    let mut y = table().series[0].snapshots[0].clone();
    y.closed_at_least_epochs_ago.fill(0);
    // Nine at both three and four epochs means no closures aged three.
    y.closed_at_least_epochs_ago[..7].copy_from_slice(&[21, 18, 13, 9, 9, 7, 2]);
    y.closed_shards = 21;
    let ages = cohorts(&y).unwrap();
    assert_eq!(
        ages.iter()
            .map(|a| (a.epochs, a.end - a.start))
            .collect::<Vec<_>>(),
        [(6, 2), (5, 5), (4, 2), (2, 4)]
    );
    let age: Vec<_> = (0..13)
        .map(|i| y.ordinal_age(i, table().epoch_blocks))
        .collect();
    for seed in SEEDS {
        for size in [1, SMALL, 13] {
            let book = Book::new(13, size, 29);
            let price = Price {
                seed,
                size,
                cost_fraction: 0.,
                eligible_pruned: 13,
                book,
                market_holders_per_shard: book.pairs as f64 / 13.,
                supply_ceiling: false,
                nonmonotone_sample: false,
                after_fees_skl_per_held_gb_year: None,
            };
            for timing in [Timing::Concurrent, Timing::Staggered, Timing::Sequential] {
                let (expected, portfolios) = direct(&age, &price, timing);
                let mut picks = Vec::new();
                let placed =
                    draw::place(&ages, &price, EntryPolicy::Wallet, timing, Some(&mut picks))
                        .unwrap();
                assert_eq!(placed, expected);
                assert_eq!(picks, portfolios);
                let market =
                    MarketObservation::new(&y, Role::Accessibility, &price, &ages, &placed, picks)
                        .unwrap();
                for (ids, _) in market.personas() {
                    for &id in ids {
                        let shard = &market.shards[id as usize];
                        let boundaries = y
                            .closed_at_least_epochs_ago
                            .iter()
                            .filter(|&&count| count > id as u64)
                            .count();
                        assert_eq!(shard.epochs, boundaries as u64 - 1);
                        assert_eq!(shard.holders, expected[id as usize]);
                    }
                }
                let c = measure(&ages, &price, EntryPolicy::Wallet, timing, false, None).unwrap();
                assert_eq!(c.minimum, *expected.iter().min().unwrap());
                assert_eq!(
                    c.backstop_reliance_shards,
                    expected.iter().filter(|&&v| v < HOLDER_FLOOR).count() as u64
                );
                for band in c.by_increasing_age {
                    let mut ids = ages
                        .iter()
                        .filter(|a| {
                            a.epochs >= band.youngest_epochs && a.epochs <= band.oldest_epochs
                        })
                        .flat_map(|a| a.start..a.end);
                    assert_eq!(
                        band.minimum,
                        ids.clone().map(|i| expected[i]).min().unwrap()
                    );
                    assert_eq!(band.pairs, ids.clone().map(|i| expected[i]).sum::<u64>());
                    assert_eq!(band.shards, ids.by_ref().count() as u64);
                }
            }
        }
    }
}

#[test]
fn idle_bond_changes_the_next_ticket_only_while_counted() {
    let ages = [Cohort {
        start: 0,
        end: 2,
        epochs: 2,
        milli: 500,
        band: 0,
    }];
    for policy in [
        EntryPolicy::Wallet,
        EntryPolicy::ServedPlusNew,
        EntryPolicy::ShortfallFirst,
    ] {
        let r = mask(&ages, &[1, 1], 0, policy);
        assert_eq!(r.next_pick_probability, 0.5);
        let (left, right) = if policy == EntryPolicy::ShortfallFirst {
            (1, 2)
        } else {
            (join(2, 500), join(1, 500))
        };
        assert_eq!(r.before_close, left as f64 / (left + right) as f64);
        assert_eq!(
            r.after_close,
            if policy == EntryPolicy::Wallet {
                r.before_close
            } else {
                0.5
            }
        );
    }
}

#[test]
fn scheduled_capacity_fits_with_the_reserve_and_stops_at_the_next_holding() {
    let y = &table().series[0].snapshots[0];
    let exp = experiment(y, y.closed_at_least_epochs_ago[2], SEEDS[0]);
    let Policy::Scheduled { period } = KEYED else {
        unreachable!()
    };
    let size = zone::capacity(exp, period, false).unwrap();
    assert!(size > SMALL && size < MAX_HOLDINGS_SHARDS);
    // Exercise the wallet's own prefix check at the search boundary.
    let prices = Prices::new(y, y.standard_rate_atomic);
    let fits = |size| {
        let market = Market::new(exp, size);
        let b = market.floor_probe();
        let sigma = market.basket.classes(exp.shards, b).sigma;
        let p = market
            .basket
            .trace(y, b, sigma, b.extra.min(size as u64), exp.seed, period)
            .unwrap();
        let batch = p.earned.iter().collect::<Vec<_>>();
        prices
            .wallet_claim(
                exp.shape,
                &p.holdings,
                &batch,
                shekyl_archival_retention::persona_shape::PERSONA_SPENDS,
            )
            .is_some()
    };
    assert!(fits(size));
    assert!(!fits(size + 1));
}

#[test]
fn portfolios_use_final_counts_and_floor_once_per_persona() {
    let mut y = table().series[0].snapshots[0].clone();
    y.reward_close_height = 10 * table().epoch_blocks;
    y.closed_shards = 7;
    y.closed_at_least_epochs_ago = vec![7, 7, 7, 4, 3, 2, 0, 0, 0, 0, 0];
    let price = Price {
        seed: SEEDS[0],
        size: 4,
        cost_fraction: 0.,
        eligible_pruned: 7,
        book: Book::new(7, 4, 3),
        market_holders_per_shard: 12. / 7.,
        supply_ceiling: false,
        nonmonotone_sample: false,
        after_fees_skl_per_held_gb_year: None,
    };
    let mut ages = cohorts(&y).unwrap();
    let picks = vec![0, 3, 4, 5, 1, 3, 4, 5, 2, 3, 4, 5];
    let held = [1, 1, 1, 3, 3, 3, 0];
    let read = |ages: &[Cohort], held: &[u64], picks| {
        MarketObservation::new(&y, Role::ClaimCapacity, &price, ages, held, picks)
    };
    let market = read(&ages, &held, picks.clone()).unwrap();
    // At depth 10 the common shards give 533333 + 466666 + 466666
    // micro. Each persona also has one private shard. Pooling the
    // three remainders would add one milli. Shard 6 is unheld.
    let work: Vec<_> = market.personas().collect();
    assert_eq!(
        work,
        [
            (&picks[..4], 3466),
            (&picks[4..8], 3466),
            (&picks[8..], 3266)
        ]
    );
    assert_eq!(market.credited_milli, 10_198);
    assert_eq!(market.pooled_milli, 10_199);
    assert_eq!(market.rounding_bound_milli, 2);
    let shards: Vec<_> = market
        .shards
        .iter()
        .map(|s| (s.epochs, s.holders, s.work_micro_per_holder))
        .collect();
    assert_eq!(
        shards,
        [
            (5, 1, 2_000_000),
            (5, 1, 2_000_000),
            (4, 1, 1_800_000),
            (3, 3, 533_333),
            (2, 3, 466_666),
            (2, 3, 466_666),
            (2, 0, 0),
        ]
    );
    // Preserve the pair sum but move a holder to the wrong ordinal.
    assert!(read(&ages, &[0, 2, 1, 3, 3, 3, 0], picks.clone()).is_err());
    assert!(read(&ages, &held, picks[1..].to_vec()).is_err());
    ages[0].epochs -= 1;
    assert!(read(&ages, &held, picks).is_err());
}
