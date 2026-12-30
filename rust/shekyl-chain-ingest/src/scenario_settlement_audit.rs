// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Check the committed member rows whenever a scenario or forge block settles an epoch.

use std::collections::{BTreeMap, BTreeSet};

use shekyl_archival_retention::{good_through, persona_served_work, reward_share_floor};
use shekyl_chain_rules::{persona_epoch_views, ArchivalDelta, ChainView, EpochFloor, RuleSet};
use shekyl_chain_store::store::{ReadSnapshot, SnapshotView};
use shekyl_types::{BlockCount, BlockHeight};

pub(super) fn check(
    snapshot: &ReadSnapshot<'_>,
    rules: &RuleSet,
    height: BlockHeight,
    delta: &ArchivalDelta,
) {
    let view = SnapshotView::new(snapshot);
    let schedule = rules.settlement_schedule();
    let floor = EpochFloor::under(height + BlockCount::ONE, schedule);
    let records = view.bond_records().expect("read committed bonds");
    for gather in delta.gathers() {
        let epoch = gather.epoch();
        let epochs = BTreeSet::from([epoch]);
        let sigma = view
            .sigma_work(epoch, floor)
            .unwrap()
            .expect("settled total");
        let budget = view.budget(epoch, floor).unwrap().expect("closed budget");
        let mut total = 0u128;
        let mut paid = 0u128;
        let mut members = BTreeMap::new();
        let mut market = BTreeMap::new();
        for (persona, record) in &records {
            let served = view
                .served_at(persona, &epochs, floor)
                .unwrap()
                .remove(&epoch)
                .unwrap_or_default();
            let eligible = !served.is_empty()
                && good_through(
                    record.join_settlement_epoch.to_raw(),
                    epoch.to_raw(),
                    &record.bad_intervals,
                );
            let row = view.market_member(persona, epoch, floor).unwrap();
            assert_eq!(
                row.is_some(),
                eligible,
                "membership for {persona} at {epoch}"
            );
            let Some(count) = row else { continue };
            assert_eq!(usize::from(count.get()), served.len());
            members.insert(*persona, count);
            for &shard in &served {
                *market.entry(shard).or_insert(0u64) += 1;
            }
            let facts = persona_epoch_views(&view, rules, persona, &epochs, floor).unwrap();
            let [facts] = facts.as_slice() else {
                panic!("expected one member epoch")
            };
            assert!(facts.shards.iter().map(|s| s.shard).eq(served.into_iter()));
            let work = persona_served_work(&facts.work_inputs(schedule)).work_milli;
            total += u128::from(work);
            paid += u128::from(reward_share_floor(budget.to_raw(), work, sigma.to_raw()));
        }
        assert_eq!(snapshot.epoch_members(epoch, floor).unwrap(), members);
        assert_eq!(members.into_iter().collect::<Vec<_>>(), gather.members());
        for (shard, price) in gather.r_market() {
            assert_eq!(price.to_raw(), market.remove(shard).unwrap_or(0));
            assert_eq!(view.r_market(*shard, epoch, floor).unwrap(), Some(*price));
        }
        assert!(market.is_empty(), "every member shard was priced");
        assert_eq!(total, u128::from(sigma.to_raw()), "stored work at {epoch}");
        assert!(
            paid <= u128::from(budget.to_raw()),
            "reward budget at {epoch}"
        );
    }
}
