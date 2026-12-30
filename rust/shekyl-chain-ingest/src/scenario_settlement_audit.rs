// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Check the committed member rows whenever a scenario or forge block settles an epoch.

use std::collections::{BTreeMap, BTreeSet};

use shekyl_archival_retention::{good_through, reward_share_floor};
use shekyl_chain_rules::{
    member_epoch_view, ArchivalDelta, AtHeight, ChainView, EpochFloor, RuleSet,
};
use shekyl_chain_store::store::{ReadSnapshot, SnapshotView};
use shekyl_types::{shards_closed_by, ArchivalLength, BlockCount, BlockHash, BlockHeight, ShardId};

/// The independent fold from genesis through the last audited block. Reuse a
/// prefix only while the same block hash still anchors it on this branch.
#[derive(Default)]
pub(super) struct ShardCloseWalk {
    last: Option<(BlockHeight, BlockHash)>,
    closes: Vec<(ShardId, BlockHeight)>,
}

impl ShardCloseWalk {
    pub(super) fn check(&mut self, snapshot: &ReadSnapshot<'_>, height: BlockHeight) {
        let prefix = self.last.and_then(|(at, hash)| {
            match snapshot.block_info(at).expect("read audited block") {
                AtHeight::Recorded(info) if info.hash == hash => {
                    Some((at + BlockCount::ONE, info.cumulative_archival_len))
                }
                _ => None,
            }
        });
        let (start, mut before) = prefix.unwrap_or_else(|| {
            self.closes.clear();
            (BlockHeight::ZERO, ArchivalLength::ZERO)
        });
        if start <= height {
            let AtHeight::Recorded(infos) = snapshot
                .block_infos(start..height + BlockCount::ONE)
                .expect("read settling branch")
            else {
                panic!("settling block is recorded")
            };
            for row in infos {
                let (at, info) = row.expect("read block_info");
                let through = info.cumulative_archival_len;
                self.closes.extend(
                    shards_closed_by(before, through)
                        .expect("archival length grows")
                        .iter()
                        .map(|shard| (shard, at)),
                );
                self.last = Some((at, info.hash));
                before = through;
            }
        }
        assert_eq!(
            snapshot.shard_close_rows().expect("read shard placements"),
            self.closes,
            "stored shard placements through {height}"
        );
    }
}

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
            let facts = member_epoch_view(&view, rules, persona, epoch, floor)
                .unwrap()
                .expect("stored member view");
            assert!(facts
                .shards()
                .iter()
                .map(|shard| shard.shard())
                .eq(served.into_iter()));
            let work = facts.terms().work().to_raw();
            let micro: u128 = facts
                .terms()
                .entries()
                .iter()
                .map(|entry| u128::from(entry.scarcity_micro))
                .sum();
            assert_eq!(
                u128::from(work),
                micro / u128::from(shekyl_archival_retention::WORK_MICRO_PER_MILLI),
                "member work floors once at {epoch}"
            );
            total += u128::from(work);
            let share = reward_share_floor(budget.to_raw(), work, sigma.to_raw());
            assert_eq!(
                facts.terms().reward().to_raw(),
                share,
                "member share at {epoch}"
            );
            paid += u128::from(share);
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
