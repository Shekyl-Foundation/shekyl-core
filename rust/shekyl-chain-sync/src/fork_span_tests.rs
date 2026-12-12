// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A heavier fork's body span names the header tree's fork (`SO-D12u` §18.4).

use std::time::Instant;

use shekyl_chain_rules::harness::fixture::{candidate_on, chain_of};
use shekyl_chain_rules::{AtHeight, HeaderView, IncludingBlocks, Trust};
use shekyl_types::BlockHeight;

use super::{adopt_formed, cap, formed_on, NoDraw};
use crate::model::{Event, Sync};
use crate::{Command, SpanOn};

/// A header whose parent is below the tip, on a hash the locator names,
/// is judged on that branch. When the branch outweighs the tip and the
/// fork is inside the cap, it enters `T` and becomes `H*`. The bodies are
/// asked for as that branch's: the fork is the tree's placement of `H*`,
/// not a second subtraction from the branch base.
///
/// Red edit: label every span `LocalChain`, or report a fork other than
/// the tree's placement.
#[test]
fn a_fork_below_the_tip_enters_when_it_is_heavier() {
    let rules = cap(64);
    let main = chain_of(21);
    let fork = chain_of(11);
    let mut block = candidate_on(&fork, Vec::new()).block;
    let mut sync = Sync::new(Trust::UNPINNED, move |_| rules);
    main.with_view(|view| {
        let tip = view.tip().expect("main answers").expect("a tip");
        let mut out = Vec::new();
        sync.handle(
            Event::Tip { tip },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .expect("main answers");
        let fork_hash =
            fork.with_view(|fork_view| fork_view.tip().expect("fork answers").expect("a tip").hash);
        let on_main = match view
            .header_at(BlockHeight::from_raw(10))
            .expect("main answers")
        {
            AtHeight::Recorded(record) => record.hash,
            AtHeight::AboveTip => panic!("height 10 is on main"),
        };
        assert_eq!(fork_hash, on_main);
        let mut parent = fork_hash;
        let mut timestamp = fork.with_view(|fork_view| {
            match fork_view
                .header_at(BlockHeight::from_raw(10))
                .expect("fork answers")
            {
                AtHeight::Recorded(record) => record.header.timestamp,
                AtHeight::AboveTip => panic!("the fork tip"),
            }
        });
        let mut last = parent;
        for step in 0..15u64 {
            timestamp += 120;
            let formed = if sync.contains_header(parent) || parent == tip.hash {
                let branch = sync.branch_of(&view, parent).expect("the parent is known");
                formed_on(&branch, &rules, &mut block, parent, timestamp)
            } else {
                fork.with_view(|fork_view| {
                    formed_on(&fork_view, &rules, &mut block, parent, timestamp)
                })
            };
            last = formed.hash();
            adopt_formed(&mut sync, &view, block.pow_blob(), u128::MAX, step + 1 < 15);
            parent = last;
        }
        assert!(sync.contains_header(last), "count {}", sync.header_count());
        assert_eq!(sync.selected().hash, last);
        assert!(sync.header_count() >= 15);

        let mut out = Vec::new();
        sync.handle(
            Event::Room { seats: 4 },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .expect("main answers");
        let on = out
            .iter()
            .find_map(|command| match command {
                Command::RequestBodies { on, .. } => Some(*on),
                _ => None,
            })
            .expect("the branch's bodies are wanted");
        let placed = sync
            .tree
            .placement(last)
            .expect("the selected header is in the tree");
        let blocks = IncludingBlocks::new(BlockHeight::from_raw(11), BlockHeight::from_raw(14))
            .expect("the span walks upward");
        assert_eq!(
            on,
            SpanOn::Branch {
                fork: placed.fork,
                blocks,
            }
        );
        assert_eq!(placed.fork, BlockHeight::from_raw(10));
        assert_eq!(on.blocks(), blocks);
    });
}
