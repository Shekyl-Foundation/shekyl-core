// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Market entry in the coupled population (SL-D9, SL-D10, SL-D17).
//! The wallet sees live bonds. Admission reads the last close, even
//! after another persona has joined or exited in the meantime.

use crate::agent::AgentParams;
use crate::model::{World, BOND_FLOOR};
use crate::rng::SplitMix64;
use serde::Serialize;
use shekyl_archival_retention::{
    archival_params, check_admission_of, join_scarcity_micro, AdmissionShard, HoldingsKind,
    ParentStateHoldings, MAX_HOLDINGS_SHARDS,
};
use shekyl_units::ATOMIC_UNITS_PER_SKL;

#[derive(Clone, Copy, Default, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EntryPolicy {
    #[default]
    ValueRanked,
    NamedList,
    Wallet,
}

#[derive(Clone)]
pub(crate) struct Wallet {
    /// None until a final shard has a pricing row. Some(0) is a real row.
    pub(crate) served: Vec<Option<usize>>,
    /// Accepted new records over the full run, excluding synthetic incumbents.
    pub(crate) new_posts: usize,
    /// An operator naming a list makes no wallet draw.
    draw_rng: Option<SplitMix64>,
}

impl Wallet {
    pub(crate) fn new(served: Vec<Option<usize>>, draw_seed: Option<u64>) -> Self {
        Self {
            served,
            new_posts: 0,
            // Keep the epoch's actor shuffle independent of portfolio sizes.
            draw_rng: draw_seed
                .map(|seed| SplitMix64::new(seed ^ u64::from_le_bytes(*b"SL-D9sim"))),
        }
    }
}

struct Candidate {
    shard: usize,
    weight: u64,
    price_atomic: u64,
    admission: AdmissionShard,
}

// The coupled model accounts in SKL, but an affordable set is decided at
// the same atomic precision as the individual posting quotes.
fn atomic(skl: f64) -> u64 {
    (skl * ATOMIC_UNITS_PER_SKL as f64).round() as u64
}

fn weighted_index(rows: &[Candidate], rng: &mut SplitMix64) -> usize {
    let total: u64 = rows.iter().map(|row| row.weight).sum();
    // Reject the incomplete interval before reducing the draw modulo total.
    let threshold = total.wrapping_neg() % total;
    let mut draw = rng.next_u64();
    while draw < threshold {
        draw = rng.next_u64();
    }
    let mut ticket = draw % total;
    for (i, row) in rows.iter().enumerate() {
        if ticket < row.weight {
            return i;
        }
        ticket -= row.weight;
    }
    unreachable!("a ticket below total weight belongs to a row")
}

fn draw(
    mut rows: Vec<Candidate>,
    storage: usize,
    mut budget: u64,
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
        let index = weighted_index(&rows[..eligible], rng);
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
    let mut bonded = world.replication();
    let mut changes = 0;
    let params = archival_params();
    for &actor in order {
        if world.holdings[actor].contains(&true) {
            continue;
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
                let weight = join_scarcity_micro(bonded[s] as u64, age_milli, params);
                (weight > 0).then_some(Candidate {
                    shard: s,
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
        let picks = match &mut wallet.draw_rng {
            Some(rng) => draw(candidates, storage, budget, rng),
            None => named_list(candidates, storage, budget, price, ap),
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
            bonded[s] += 1;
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
        w.wallet = Some(Wallet::new(served, Some(42)));
        w
    }

    fn post(w: &mut World) -> usize {
        post_wallet_bonds(w, &[0], 10., &crate::scenarios::baseline().agent_params())
    }

    #[test]
    fn named_list_ranks_by_net_value_and_keeps_the_original_selection() {
        let mut w = entrant(vec![Some(0); 2], BOND_FLOOR);
        w.wallet.as_mut().unwrap().draw_rng = None;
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
