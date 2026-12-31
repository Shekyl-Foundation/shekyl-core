// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    reward_share_floor, scarcity_micro, settle_epoch, work_milli_from_micro, EpochClock,
    PersonaEpochView, PersonaShard, SettlementSchedule, ShardClose, ValidArchivalParams,
};
use shekyl_types::{BlockHeight, PCanonicalId, SettlementEpoch, ShardId};
use shekyl_units::AtomicUnits;

/// An independent small-graph oracle: count holders in columns, price each
/// row from those counts, floor once per persona, then compare to both the
/// settling pass and the terms an emission spends.
#[test]
fn all_small_credit_graphs_conserve_work_and_budget() {
    let epoch = SettlementEpoch::from_raw(5);
    let schedule = SettlementSchedule::GENESIS;
    let params = ValidArchivalParams::SHIPPED;
    let clock = EpochClock::new(epoch, schedule, params).unwrap();
    let closes = [
        ShardClose::ClosedAt(BlockHeight::from_raw(5_000)),
        ShardClose::ClosedAt(BlockHeight::from_raw(31_337)),
        ShardClose::Open,
    ];
    let personas = [1, 2, 3].map(|byte| PCanonicalId::from_bytes([byte; 32]));
    let shards = [10, 17, 400].map(ShardId::from_raw);
    let budget = AtomicUnits::from_raw(10_001);
    for disqualified in [None, Some(personas[1])] {
        for mask in 0..(1 << (shards.len() * personas.len())) {
            let mut counts = [0u64; 3];
            let mut served = BTreeMap::new();
            for (p, &persona) in personas.iter().enumerate() {
                if Some(persona) == disqualified {
                    continue;
                }
                let mut row = BTreeSet::new();
                for (s, &shard) in shards.iter().enumerate() {
                    if mask & (1 << (p * shards.len() + s)) != 0 {
                        row.insert(shard);
                        counts[s] += 1;
                    }
                }
                served.insert(persona, row);
            }
            let placements: BTreeMap<_, _> = shards.into_iter().zip(closes).collect();
            let outcome =
                settle_epoch(clock, &served, |shard| Ok::<_, ()>(placements[&shard])).unwrap();
            let mut total = 0;
            let mut paid = 0;
            for (persona, row) in &served {
                if row.is_empty() {
                    assert!(!outcome.members.contains_key(persona));
                    continue;
                }
                assert_eq!(usize::from(outcome.members[persona].get()), row.len());
                let mut terms = Vec::new();
                let mut micros = Vec::new();
                for (i, shard) in shards.iter().enumerate().filter(|(_, s)| row.contains(s)) {
                    let age = closes[i].age_milli(clock.close_height(), schedule.blocks().get());
                    micros.push(scarcity_micro(
                        counts[i],
                        age,
                        params.params().reward_age_weight_milli,
                    ));
                    let price = outcome.prices[shard];
                    assert_eq!(price.to_raw(), counts[i]);
                    terms.push(PersonaShard::new(*shard, price, closes[i]).unwrap());
                }
                let member =
                    PersonaEpochView::new(clock, outcome.sigma_work, budget, terms).unwrap();
                let work = work_milli_from_micro(micros.iter().sum());
                total += work;
                assert_eq!(member.terms().work().to_raw(), work);
                assert!(member
                    .terms()
                    .entries()
                    .iter()
                    .map(|entry| u64::from(entry.scarcity_micro))
                    .eq(micros));
                let reward = reward_share_floor(budget.to_raw(), work, outcome.sigma_work.to_raw());
                assert_eq!(member.terms().reward().to_raw(), reward);
                paid += reward;
            }
            assert_eq!(total, outcome.sigma_work.to_raw());
            assert!(paid <= budget.to_raw());
        }
    }
}
