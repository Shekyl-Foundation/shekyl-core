// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Market entry in the coupled population (SL-D9, SL-D10, SL-D17).
//! SL-D11 fixes the list at request time. Only published posts can steer
//! later requests. Admission always reads the last close.

use crate::agent::AgentParams;
use crate::model::{World, BOND_FLOOR};
use crate::rng::SplitMix64;
use serde::Serialize;
use shekyl_archival_retention::{
    archival_params, check_admission_of, join_scarcity_micro, AdmissionShard, HoldingsKind,
    ParentStateHoldings, MAX_HOLDINGS_SHARDS,
};
use shekyl_standoff::{draw_entry_gap, DEFAULT_ENTRY_GAP_WINDOW};
use shekyl_units::ATOMIC_UNITS_PER_SKL;
use std::cmp::Reverse;
use std::collections::BinaryHeap;

#[derive(Clone, Copy, Default, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EntryPolicy {
    #[default]
    ValueRanked,
    NamedList,
    Wallet,
    WalletSquared,
    ServedPlusNew,
    ShortfallFirst,
    TopBand,
}

#[derive(Clone, Copy, Default, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Timing {
    #[default]
    Sequential,
    Concurrent,
    Staggered,
}

impl Timing {
    // All requests and publications fit inside one pricing epoch. In the
    // staggered experiment requests span one entry window. Funding is ready
    // at request time and a post is visible on the next tip after its due.
    pub(crate) fn blocks(self, i: usize, n: usize, rng: &mut SplitMix64) -> (u64, u64) {
        const WINDOW: u64 = DEFAULT_ENTRY_GAP_WINDOW;
        const { assert!(2 * WINDOW + 1 < shekyl_archival_retention::SETTLEMENT_EPOCH_BLOCKS) };
        let request = match self {
            Self::Sequential => return (i as u64, i as u64 + 1),
            Self::Concurrent => 0,
            Self::Staggered => WINDOW * i as u64 / (n - 1).max(1) as u64,
        };
        (request, request + draw_entry_gap(WINDOW, rng) + 1)
    }
}

#[derive(Clone)]
pub(crate) struct Wallet {
    /// None until a final shard has a pricing row. Some(0) is a real row.
    pub(crate) served: Vec<Option<usize>>,
    /// Accepted posts since the start of the observation run.
    pub(crate) new_posts: usize,
    policy: EntryPolicy,
    timing: Timing,
    draw_rng: SplitMix64,
    delay_rng: SplitMix64,
}

pub(crate) fn streams(seed: u64) -> (SplitMix64, SplitMix64) {
    // Neither portfolio sizes nor the actor shuffle change the delays.
    (
        SplitMix64::new(seed ^ u64::from_le_bytes(*b"SL-D9sim")),
        SplitMix64::new(seed ^ u64::from_le_bytes(*b"BD-Q2sim")),
    )
}

impl Wallet {
    pub(crate) fn new(
        served: Vec<Option<usize>>,
        policy: EntryPolicy,
        timing: Timing,
        seed: u64,
    ) -> Self {
        assert!(policy != EntryPolicy::ValueRanked);
        let (draw_rng, delay_rng) = streams(seed);
        Self {
            served,
            new_posts: 0,
            policy,
            timing,
            draw_rng,
            delay_rng,
        }
    }
}

struct Candidate {
    shard: usize,
    weight: u64,
    shortfall: usize,
    price_atomic: u64,
    admission: AdmissionShard,
}

// The coupled model accounts in SKL, but an affordable set is decided at
// the same atomic precision as the individual posting quotes.
fn atomic(skl: f64) -> u64 {
    (skl * ATOMIC_UNITS_PER_SKL as f64).round() as u64
}

fn weighted_index(
    rows: &[Candidate],
    rng: &mut SplitMix64,
    weight: impl Fn(&Candidate) -> u64,
) -> usize {
    let total = rows
        .iter()
        .try_fold(0u64, |sum, row| sum.checked_add(weight(row)))
        .expect("sampled wallet weights fit the ticket range");
    // Reject the incomplete interval before reducing the draw modulo total.
    let threshold = total.wrapping_neg() % total;
    let mut draw = rng.next_u64();
    while draw < threshold {
        draw = rng.next_u64();
    }
    let mut ticket = draw % total;
    for (i, row) in rows.iter().enumerate() {
        if ticket < weight(row) {
            return i;
        }
        ticket -= weight(row);
    }
    unreachable!("a ticket below total weight belongs to a row")
}

fn pick(rows: &[Candidate], policy: EntryPolicy, rng: &mut SplitMix64) -> usize {
    match policy {
        EntryPolicy::ShortfallFirst if rows.iter().any(|r| r.shortfall > 0) => {
            weighted_index(rows, rng, |r| r.shortfall as u64)
        }
        EntryPolicy::TopBand => {
            // Draw a rank, then break ties uniformly across *all* rows at
            // that weight. Sorting candidates in place would break the reserve.
            let width = rows.len().div_ceil(5);
            let rank = shekyl_standoff::bounded_uniform(rng, (width - 1) as u64) as usize;
            let mut weights: Vec<_> = rows.iter().map(|r| Reverse(r.weight)).collect();
            let (_, &mut Reverse(chosen), _) = weights.select_nth_unstable(rank);
            weighted_index(rows, rng, |r| u64::from(r.weight == chosen))
        }
        _ => weighted_index(rows, rng, |r| r.weight),
    }
}

fn draw(
    mut rows: Vec<Candidate>,
    storage: usize,
    mut budget: u64,
    policy: EntryPolicy,
    rng: &mut SplitMix64,
) -> Vec<Candidate> {
    rows.sort_by_key(|row| row.price_atomic);
    let mut remaining = budget;
    let mut count = 0;
    for row in rows.iter().take(storage) {
        if row.price_atomic > remaining {
            break;
        }
        remaining -= row.price_atomic;
        count += 1;
    }

    let mut picks = Vec::with_capacity(count);
    for slots in (1..=count).rev() {
        // A draw must leave room for the cheapest remaining slots. Each
        // of those cheap rows is itself eligible because all slots fit.
        let reserve: u64 = rows[..slots - 1].iter().map(|row| row.price_atomic).sum();
        let eligible = rows.partition_point(|row| row.price_atomic <= budget - reserve);
        let index = pick(&rows[..eligible], policy, rng);
        let picked = rows.remove(index);
        budget -= picked.price_atomic;
        picks.push(picked);
    }
    picks
}

/// An operator names a list by the same positive marginal value as
/// best_response. The list is fixed at entry, just like the wallet draw.
fn named_list(
    mut rows: Vec<Candidate>,
    storage: usize,
    mut budget: u64,
    price: f64,
    ap: &AgentParams,
) -> Vec<Candidate> {
    let net = |row: &Candidate| {
        let bond = row.price_atomic as f64 / ATOMIC_UNITS_PER_SKL as f64;
        let cost = ap.storage_unit_cost + ap.carry.per_shard(true, bond);
        crate::reward::value_from_micro(price, row.weight) - cost
    };
    rows.sort_by(|a, b| net(b).total_cmp(&net(a)));
    let mut picks = Vec::new();
    for row in rows {
        if picks.len() == storage || net(&row) <= 0. {
            break;
        }
        if row.price_atomic <= budget {
            budget -= row.price_atomic;
            picks.push(row);
        }
    }
    picks
}

/// A market post fixes the list. Only actors without a live portfolio
/// draw again. The ordinary participation loop decides whole-record exits.
pub(crate) fn post_wallet_bonds(
    world: &mut World,
    order: &[usize],
    price: f64,
    ap: &AgentParams,
) -> usize {
    let wallet = world.wallet.as_ref().expect("wallet policy selected");
    let mut visible = if matches!(
        wallet.policy,
        EntryPolicy::ServedPlusNew | EntryPolicy::ShortfallFirst | EntryPolicy::TopBand
    ) {
        // Unpriced rows are filtered before lookup. The count already includes
        // last epoch's successful entrants. Only this epoch's posts are new.
        wallet.served.clone()
    } else {
        world.replication().into_iter().map(Some).collect()
    };
    let entrants: Vec<_> = order
        .iter()
        .copied()
        .filter(|&a| !world.holdings[a].contains(&true))
        .collect();
    let mut pending = BinaryHeap::<Reverse<(u64, usize)>>::new();
    let mut changes = 0;
    let params = archival_params();
    for (i, &actor) in entrants.iter().enumerate() {
        let wallet = world.wallet.as_mut().expect("wallet policy selected");
        let (request, publish) = wallet
            .timing
            .blocks(i, entrants.len(), &mut wallet.delay_rng);
        while let Some(&Reverse((at, shard))) = pending.peek() {
            if at > request {
                break;
            }
            pending.pop();
            *visible[shard]
                .as_mut()
                .expect("only priced shards can post") += 1;
        }
        let available = world.actors[actor].capital
            - world.frozen_capital(actor)
            - world.released_capital(actor);
        if available <= 0. {
            continue;
        }
        let wallet = world.wallet.as_mut().expect("wallet policy selected");
        let candidates = wallet
            .served
            .iter()
            .enumerate()
            .filter_map(|(s, &served)| {
                let r_market = served? as u64;
                let bond = match &world.indexed_bonds {
                    Some(bonds) => bonds.quote(s)?,
                    None => BOND_FLOOR,
                };
                let age_milli = world.shards[s].reward_age_milli();
                let count = visible[s]?;
                let join = join_scarcity_micro(count as u64, age_milli, params);
                let weight = if wallet.policy == EntryPolicy::WalletSquared {
                    join.checked_mul(join)
                        .expect("squared scarcity fits a ticket weight")
                } else {
                    join
                };
                (weight > 0).then_some(Candidate {
                    shard: s,
                    shortfall: crate::model::r_target(
                        world.shards[s].age,
                        ap.r_target_hot,
                        ap.r_target_deep,
                    )
                    .saturating_sub(count),
                    price_atomic: atomic(bond),
                    weight,
                    admission: AdmissionShard {
                        r_market,
                        age_milli,
                    },
                })
            })
            .collect();
        let storage = world.actors[actor]
            .storage_capacity
            .min(MAX_HOLDINGS_SHARDS);
        let budget = atomic(available);
        let picks = if wallet.policy == EntryPolicy::NamedList {
            named_list(candidates, storage, budget, price, ap)
        } else {
            draw(
                candidates,
                storage,
                budget,
                wallet.policy,
                &mut wallet.draw_rng,
            )
        };
        if picks.is_empty() {
            continue;
        }
        let rows: Vec<_> = picks.iter().map(|row| row.admission).collect();
        let parent = ParentStateHoldings::with_consensus_age_weight(&rows, params);
        if check_admission_of(HoldingsKind::ShardSetCompact, picks.len(), &parent).is_err() {
            continue;
        }
        wallet.new_posts += 1;
        changes += picks.len();
        for pick in picks {
            let s = pick.shard;
            world.holdings[actor][s] = true;
            // Holdings are end-of-epoch state. Only the visibility queue
            // can expose them to another request in this cohort.
            pending.push(Reverse((publish, s)));
            if let Some(bonds) = &mut world.indexed_bonds {
                bonds.posted[actor][s] = pick.price_atomic as f64 / ATOMIC_UNITS_PER_SKL as f64;
            }
        }
    }
    changes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::market_bond::{IndexedBonds, MarketBond};
    use crate::model::{Actor, Shard};

    fn entrant(served: Vec<Option<usize>>, capital: f64) -> World {
        let n = served.len();
        let actor = Actor {
            storage_capacity: n,
            capital,
            reservation: 0.,
            is_whale: false,
        };
        let mut w = World::new(vec![Shard::new(0.); n], vec![actor]);
        w.wallet = Some(Wallet::new(
            served,
            EntryPolicy::Wallet,
            Timing::Sequential,
            42,
        ));
        w
    }

    fn post(w: &mut World) -> usize {
        post_wallet_bonds(w, &[0], 10., &crate::scenarios::baseline().agent_params())
    }

    #[test]
    fn shortfall_respects_the_model_target_then_falls_back_to_scarcity() {
        let mut w = entrant(vec![Some(3), Some(3), Some(6)], 2. * BOND_FLOOR);
        w.shards[1].age = 1.;
        w.wallet.as_mut().unwrap().policy = EntryPolicy::ShortfallFirst;
        assert_eq!(post(&mut w), 2);
        assert!(w.holdings[0][1]);
        let mut ap = crate::scenarios::baseline().agent_params();
        ap.r_target_hot = 4.;
        ap.r_target_deep = 2.;
        w.holdings[0].fill(false);
        w.actors[0].storage_capacity = 1;
        assert_eq!(post_wallet_bonds(&mut w, &[0], 1., &ap), 1);
        assert_eq!(w.holdings[0], [true, false, false]);
    }

    #[test]
    fn top_fifth_splits_the_boundary_tie_and_preserves_affordability() {
        let mut w = entrant(
            vec![Some(0), Some(1), Some(1), Some(2), Some(2), Some(2)],
            BOND_FLOOR,
        );
        w.wallet.as_mut().unwrap().policy = EntryPolicy::TopBand;
        let mut hits = [0; 6];
        for _ in 0..4000 {
            assert_eq!(post(&mut w), 1);
            hits[w.holdings[0].iter().position(|&h| h).unwrap()] += 1;
            w.holdings[0].fill(false);
        }
        assert_eq!(&hits[3..], &[0; 3]);
        assert!((1850..2150).contains(&hits[0]));
        assert!((850..1150).contains(&hits[1]) && (850..1150).contains(&hits[2]));
        let mut bonds =
            IndexedBonds::from_incumbents(MarketBond::Indexed { epochs: 1. }, &w.holdings, 6);
        bonds.payout_atomic = vec![2, 1, 1, 0, 0, 0]
            .into_iter()
            .map(|v| v * ATOMIC_UNITS_PER_SKL)
            .collect();
        w.indexed_bonds = Some(bonds);
        w.actors[0].capital = 2.;
        for p in [EntryPolicy::TopBand, EntryPolicy::ShortfallFirst] {
            w.wallet.as_mut().unwrap().policy = p;
            w.holdings[0].fill(false);
            assert_eq!(post(&mut w), 2);
            assert_eq!(w.holdings[0], [false, true, true, false, false, false]);
        }
    }

    #[test]
    fn requests_see_only_published_choices() {
        let ap = crate::scenarios::baseline().agent_params();
        let actor = Actor {
            storage_capacity: 1,
            capital: BOND_FLOOR,
            reservation: 0.,
            is_whale: false,
        };
        let mut w = World::new(vec![Shard::new(0.); 2], vec![actor; 2]);
        for (timing, expected) in [(Timing::Sequential, [1, 1]), (Timing::Concurrent, [2, 0])] {
            w.holdings.iter_mut().for_each(|row| row.fill(false));
            w.wallet = Some(Wallet::new(
                vec![Some(0); 2],
                EntryPolicy::NamedList,
                timing,
                17,
            ));
            assert_eq!(post_wallet_bonds(&mut w, &[0, 1], 10., &ap), 2);
            assert_eq!(w.replication(), expected);
        }
        // The final request can see the first publication iff it is due
        // before that request. A post on the same block is still invisible.
        let mut rng = SplitMix64::new(17);
        let mut replay = rng.clone();
        for i in 0..80 {
            let (request, publish) = Timing::Staggered.blocks(i, 80, &mut rng);
            assert_eq!(request, DEFAULT_ENTRY_GAP_WINDOW * i as u64 / 79);
            assert_eq!(
                publish - request,
                1 + draw_entry_gap(DEFAULT_ENTRY_GAP_WINDOW, &mut replay)
            );
        }
    }

    #[test]
    fn idle_bond_stops_steering_served_plus_new_only_after_the_close() {
        // Each trial starts with one serving holder of each shard. The
        // first entrant chooses a shard but never serves it. Count how
        // often an honest one-seat applicant follows it before/after close.
        let ap = crate::scenarios::baseline().agent_params();
        let actor = Actor {
            storage_capacity: 1,
            capital: BOND_FLOOR,
            reservation: 0.,
            is_whale: false,
        };
        const TRIALS: usize = 20_000;
        let rewards = crate::reward::RewardParams {
            budget: 1.,
            cap: 8.,
            pseudonym_cost: 0.,
            age_weight: crate::model::AGE_WEIGHT,
            arm: crate::reward::RewardArm::Production,
            curve_impl: crate::reward::CurveImpl::Integer,
        };
        for (policy, label, expected) in [
            (EntryPolicy::Wallet, "wallet", [0.4, 0.4]),
            (EntryPolicy::ServedPlusNew, "served-plus-new", [0.4, 0.5]),
            (
                EntryPolicy::ShortfallFirst,
                "shortfall-first",
                [1. / 3., 0.5],
            ),
            (EntryPolicy::TopBand, "top-band", [0., 0.5]),
            (
                EntryPolicy::WalletSquared,
                "wallet-squared",
                [4. / 13., 4. / 13.],
            ),
        ] {
            let mut w = World::new(vec![Shard::new(0.); 2], vec![actor.clone(); 4]);
            w.holdings[0][0] = true;
            w.holdings[1][1] = true;
            w.wallet = Some(Wallet::new(
                vec![Some(1); 2],
                policy,
                Timing::Sequential,
                17,
            ));
            let mut same = [0usize; 2];
            for _ in 0..TRIALS {
                assert_eq!(post_wallet_bonds(&mut w, &[2, 3], 10., &ap), 2);
                let masked = usize::from(w.holdings[2][1]);
                same[0] += usize::from(w.holdings[3][masked]);
                // Replay the follower against the next close, without
                // carrying the first trial's follower into its own baseline.
                w.holdings[3].fill(false);
                w.inflight[2][masked] = 1;
                crate::reward::evaluate(&w, &rewards, 1.).close_market_prices(&mut w);
                assert_eq!(w.wallet.as_ref().unwrap().served, [Some(1), Some(1)]);
                assert_eq!(post_wallet_bonds(&mut w, &[3], 10., &ap), 1);
                same[1] += usize::from(w.holdings[3][masked]);
                w.inflight[2][masked] = 0;
                w.holdings[2].fill(false);
                w.holdings[3].fill(false);
            }
            eprintln!("{label} same shard before/after close {same:?} of {TRIALS}");
            for (observed, target) in same.into_iter().zip(expected) {
                assert!((observed as f64 / TRIALS as f64 - target).abs() < 0.015);
            }
        }
    }

    #[test]
    fn named_list_ranks_by_net_value_and_keeps_the_original_selection() {
        let mut w = entrant(vec![Some(0); 2], BOND_FLOOR);
        w.wallet.as_mut().unwrap().policy = EntryPolicy::NamedList;
        w.shards[1].age = 0.9;
        assert_eq!(post(&mut w), 1);
        assert_eq!(w.holdings[0], [false, true]);
        w.shards.swap(0, 1);
        assert_eq!(post(&mut w), 0);
        assert_eq!(w.holdings[0], [false, true]);
    }

    #[test]
    fn pricing_and_funding_are_separate_and_a_live_list_stays_fixed() {
        let mut w = entrant(vec![None, Some(0), Some(0)], 2. * BOND_FLOOR);
        w.releasing[0].push((BOND_FLOOR, 1));
        assert_eq!(post(&mut w), 1);
        assert!(!w.holdings[0][0]);
        let posted = w.holdings.clone();
        w.tick_releases();
        w.wallet.as_mut().unwrap().served[0] = Some(0);
        assert_eq!(post(&mut w), 0);
        assert_eq!(w.holdings, posted);
        w.advance_epoch(1.);
        assert_eq!(w.wallet.unwrap().served, [None; 3]);
    }

    #[test]
    fn admission_uses_the_last_served_counts_and_floors_the_set_once() {
        // Each shard contributes 500 micro at age zero. One alone fails.
        let mut w = entrant(vec![Some(1999); 2], 2. * BOND_FLOOR);
        w.actors[0].storage_capacity = 1;
        assert_eq!(post(&mut w), 0);
        assert_eq!(w.replication(), [0, 0]);
        w.actors[0].storage_capacity = 2;
        assert_eq!(post(&mut w), 2);
        assert_eq!(w.replication(), [1, 1]);
    }

    #[test]
    fn indexed_draw_preserves_the_largest_affordable_count_and_posting_basis() {
        let mut w = entrant(vec![Some(0); 4], 2.);
        let mut bonds =
            IndexedBonds::from_incumbents(MarketBond::Indexed { epochs: 1. }, &w.holdings, 4);
        let unit = ATOMIC_UNITS_PER_SKL;
        bonds.payout_atomic = vec![2 * unit, unit, 0, unit];
        w.indexed_bonds = Some(bonds);
        assert_eq!(post(&mut w), 2);
        assert_eq!(w.holdings[0], [false, true, false, true]);
        w.indexed_bonds
            .as_mut()
            .unwrap()
            .payout_atomic
            .fill(3 * unit);
        assert_eq!(post(&mut w), 0);
        assert_eq!(w.indexed_bonds.unwrap().posted[0], [0., 1., 0., 1.]);
    }
}
