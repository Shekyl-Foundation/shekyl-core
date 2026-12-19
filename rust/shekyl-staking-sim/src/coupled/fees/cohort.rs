// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Matched lifetime traces. A policy never gets a fresh, luckier set of
//! holdings, challenge issues or offline epochs than its control.
use super::{table, Earned, Persona, Snapshot, CAPITAL, SEEDS};
use crate::{
    coupled::serving::{Mode, Prices, Service},
    market_entry::{post_wallet_bonds, EntryPolicy, Timing, Wallet},
    model::{Actor, Shard, World, BOND_FLOOR},
    reward::{age_weight_milli, purse_atomic, RewardParams},
    rng::SplitMix64,
    scenarios::{baseline, CapitalCarry},
};
use shekyl_archival_retention::{
    archival_params,
    emission_wire::{ShardWorkEntry, WorkEpochClaim},
    scarcity_micro, HoldingsDescriptor, HoldingsKind, ShardSet,
};

/// Each sample represents the same fraction of the physical archive.
pub(super) fn project(y: &Snapshot) -> f64 {
    y.closed_shards as f64 / (baseline().n_shard * SEEDS.len()) as f64
}

pub(super) fn sample(y: &Snapshot, epochs: usize, carry: CapitalCarry) -> Vec<Persona> {
    let mut cfg = baseline();
    cfg.capital_carry = carry;
    let mut people = vec![];
    for (rotation, seed) in SEEDS.into_iter().enumerate() {
        let mut rng = SplitMix64::new(seed);
        let offset = rng.unit();
        let shards = (0..cfg.n_shard)
            .map(|s| {
                let depth = (s as f64 + offset) / cfg.n_shard as f64;
                let mut shard = Shard::new(depth);
                shard.consensus_age_milli = Some(y.reward_age(depth, table().epoch_blocks));
                shard
            })
            .collect();
        let actors = (0..cfg.n_actors)
            .map(|i| {
                let size = CAPITAL[(i + rotation) % CAPITAL.len()];
                Actor {
                    storage_capacity: size,
                    capital: BOND_FLOOR * size as f64,
                    is_whale: false,
                    reservation: 0.,
                }
            })
            .collect();
        let mut world = World::new(shards, actors);
        let ids: Vec<_> = world.shards.iter().map(|s| y.ordinal(s.age)).collect();
        let priced = y.priced_shards(y.year * table().blocks_per_year - 1);
        world.wallet = Some(Wallet::new(
            ids.iter().map(|&s| (s < priced).then_some(0)).collect(),
            EntryPolicy::Wallet,
            Timing::Staggered,
            seed,
        ));
        let mut order: Vec<_> = (0..cfg.n_actors).collect();
        rng.shuffle(&mut order);
        let mut ap = cfg.agent_params();
        post_wallet_bonds(&mut world, &order, 1., &ap);
        let rp = RewardParams {
            budget: y.per_shard() * cfg.n_shard as f64,
            cap: cfg.cap,
            pseudonym_cost: cfg.pseudonym_cost,
            age_weight: cfg.age_weight,
            curve_impl: cfg.curve_impl,
            arm: cfg.reward_arm,
        };
        // Storage and reads at grid point one. Multiplication by a grid
        // fraction is linear on a fixed book with no discretionary exits.
        let prices = Prices::new(y.per_shard());
        let mut service = Service::new(
            Mode::Issued,
            0,
            prices,
            y.closed_shards as f64 / cfg.n_shard as f64,
            seed,
        );
        let mut sample = Vec::new();
        for (a, row) in world.holdings.iter().enumerate() {
            let mut held: Vec<_> = ids
                .iter()
                .zip(row)
                .filter_map(|(&id, &has)| has.then_some(id))
                .collect();
            held.sort_unstable();
            let size = world.actors[a].storage_capacity;
            // A rejected post is not a permanently unpaid persona.
            assert_eq!(
                held.len(),
                size,
                "lifetime experiment requires a funded post"
            );
            let key = rng.next_u64();
            let mut availability = SplitMix64::new(key ^ u64::from_le_bytes(*b"claimOFF"));
            sample.push(Persona {
                holdings: HoldingsDescriptor {
                    kind: HoldingsKind::ShardSetCompact,
                    shard_ids: ShardSet::new(held).unwrap(),
                },
                key,
                size,
                cover: shekyl_standoff::draw_cover_amount(
                    &mut rng,
                    archival_params().bond_floor_atomic,
                ),
                offline_draws: (0..epochs).map(|_| availability.unit()).collect(),
                earned: vec![],
                operating: vec![],
            });
        }
        let first = archival_params()
            .schedule()
            .epoch_at_height(y.reward_close_height);
        for index in 0..epochs {
            let epoch = first + index as u64;
            let mut rows = Vec::new();
            let eval = service.settle_with(&world, &rp, &mut ap, false, |observed| {
                let served = world.seated_counts(observed);
                for credited in observed {
                    let mut shard_entries: Vec<_> = credited
                        .iter()
                        .enumerate()
                        .filter(|(_, ok)| **ok)
                        .map(|(s, _)| ShardWorkEntry {
                            shard_id: ids[s],
                            serve_credit_bit: true,
                            scarcity_micro: u32::try_from(scarcity_micro(
                                served[s] as u64,
                                world.shards[s].reward_age_milli(),
                                age_weight_milli(rp.age_weight),
                            ))
                            .unwrap(),
                        })
                        .collect();
                    shard_entries.sort_by_key(|e| e.shard_id);
                    rows.push(WorkEpochClaim {
                        epoch,
                        shard_entries,
                    });
                }
            });
            for (a, work) in rows.into_iter().enumerate() {
                let p = &mut sample[a];
                let amount = purse_atomic(eval.rewards[a]);
                if amount > 0 {
                    p.earned.push(Earned {
                        index,
                        amount,
                        work,
                    });
                }
                p.operating.push(
                    p.size as f64 * prices.storage() + eval.egress_by_actor.as_ref().unwrap()[a],
                );
            }
        }
        people.extend(sample);
    }
    people
}
