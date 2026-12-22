// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A heavier fork's body span names the header tree's fork (`SO-D12u` §18.4).

use std::time::Instant;

use shekyl_chain_rules::harness::fixture::{candidate_on, chain_of};
use shekyl_chain_rules::{
    AtHeight, CappedEpoch, HeaderView, IncludingBlocks, RuleSet, SettlementEpochBlocks, Trust,
};
use shekyl_types::{BlockCount, BlockHash, BlockHeight};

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
                held: None,
                blocks,
            }
        );
        assert_eq!(placed.fork, BlockHeight::from_raw(10));
        assert_eq!(on.blocks(), blocks);
    });
}

/// The rules of the branch-clip tests: a seven-block epoch, so 21 and 28
/// open epochs, and a reorg cap of four.
fn seven_block_epochs() -> RuleSet {
    let epoch = SettlementEpochBlocks::new(7).expect("7");
    let schedule = CappedEpoch::new(epoch, BlockCount::from_raw(4)).expect("cap inside the epoch");
    RuleSet::GENESIS.with_levers(None, schedule)
}

/// The body span the model plans for a heavier branch off height 17 of a
/// chain whose tip is 20, running to 29, when the entry has already taken
/// the branch blocks from 18 through `17 + taken`, with `seats` free.
fn branch_span(taken: u64, seats: usize) -> (SpanOn, Vec<BlockHash>) {
    let rules = seven_block_epochs();
    let main = chain_of(21);
    let fork = chain_of(18);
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
        let (mut parent, mut timestamp) = fork.with_view(|fork_view| {
            match fork_view
                .header_at(BlockHeight::from_raw(17))
                .expect("fork answers")
            {
                AtHeight::Recorded(record) => (record.hash, record.header.timestamp),
                AtHeight::AboveTip => panic!("the fork tip"),
            }
        });
        let steps = 12u64;
        for step in 0..steps {
            timestamp += 120;
            let formed = if sync.contains_header(parent) || parent == tip.hash {
                let branch = sync.branch_of(&view, parent).expect("the parent is known");
                formed_on(&branch, &rules, &mut block, parent, timestamp)
            } else {
                fork.with_view(|fork_view| {
                    formed_on(&fork_view, &rules, &mut block, parent, timestamp)
                })
            };
            parent = formed.hash();
            adopt_formed(
                &mut sync,
                &view,
                block.pow_blob(),
                u128::MAX,
                step + 1 < steps,
            );
        }
        assert_eq!(sync.selected().hash, parent, "the branch is H*");
        let branch: Vec<BlockHash> = (18..=29)
            .map(|height| {
                sync.tree
                    .ancestor_at(parent, BlockHeight::from_raw(height))
                    .expect("the branch is in the tree")
            })
            .collect();
        for hash in branch.iter().take(usize::try_from(taken).expect("small")) {
            sync.accepted.insert(*hash);
        }
        let mut out = Vec::new();
        sync.handle(
            Event::Room { seats },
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
        (on, branch)
    })
}

/// **A span extending the local chain stops at the next epoch opening**
/// (`SO-D12u` §18.4). The local tip is 20 and the epoch is 7 blocks, so 21
/// opens an epoch. Two headers, 21 and 22, are on `H*`, and four seats are
/// free. 21's section names only blocks below it, and 21 is asked for.
/// 22's names 21, whose epoch the local chain has not opened, so it is not
/// asked for until 21 connects.
///
/// Red edit: drop the clip from `clip_extending`; both bodies are asked for.
#[test]
fn a_span_extending_the_local_chain_stops_at_the_next_epoch_opening() {
    let rules = seven_block_epochs();
    let main = chain_of(21);
    let mut block = candidate_on(&main, Vec::new()).block;
    let mut sync = Sync::new(Trust::UNPINNED, move |_| rules);
    main.with_view(|view| {
        let tip = view.tip().expect("main answers").expect("a tip");
        assert_eq!(tip.height, BlockHeight::from_raw(20));
        assert_eq!(
            rules.settlement_schedule().open_height(3),
            21,
            "21 opens an epoch"
        );
        let mut out = Vec::new();
        sync.handle(
            Event::Tip { tip },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .expect("main answers");
        let mut parent = tip.hash;
        let mut timestamp = match view.header_at(tip.height).expect("main answers") {
            AtHeight::Recorded(record) => record.header.timestamp,
            AtHeight::AboveTip => panic!("the tip"),
        };
        let mut opening = None;
        for step in 0..2u64 {
            timestamp += 120;
            let branch = sync.branch_of(&view, parent).expect("the parent is known");
            let formed = formed_on(&branch, &rules, &mut block, parent, timestamp);
            if opening.is_none() {
                opening = Some(formed.hash());
            }
            parent = formed.hash();
            adopt_formed(&mut sync, &view, block.pow_blob(), u128::MAX, step + 1 < 2);
        }
        let opening = opening.expect("the opening was formed");
        assert_eq!(sync.selected().hash, parent, "22 is H*");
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
                Command::RequestBodies { request, on, .. } => {
                    assert_eq!(request.hashes, vec![*opening.as_bytes()]);
                    Some(*on)
                }
                _ => None,
            })
            .expect("the opening's body is wanted");
        assert_eq!(
            on,
            SpanOn::LocalChain {
                blocks: IncludingBlocks::one(BlockHeight::from_raw(21)),
            }
        );
    });
}

/// **A branch span stops at the opening it cannot yet size** (`SO-D12u`
/// §18.4). The branch leaves the local chain at 17 and opens an epoch at
/// 21. Nothing of it is taken, so a section of a block above 21 names an
/// epoch whose estimate needs the branch blocks 18 to 20, which the node
/// does not hold. The span runs from 18 to the opening, 21, and no
/// further, though eight seats are free.
///
/// Red edit: drop the branch clip from `plan_bodies`; the span runs to 25.
#[test]
fn a_branch_span_stops_at_an_opening_above_untaken_blocks() {
    let (on, _) = branch_span(0, 8);
    assert_eq!(
        on,
        SpanOn::Branch {
            fork: BlockHeight::from_raw(17),
            held: None,
            blocks: IncludingBlocks::new(BlockHeight::from_raw(18), BlockHeight::from_raw(21))
                .expect("upward"),
        }
    );
}

/// **A branch span runs past an opening once the blocks below it are
/// taken** (`SO-D12u` §18.4). The entry has taken the branch blocks 18 to
/// 20, every block below the opening at 21, so that epoch's estimate
/// reads and the span runs on to the next opening, 28, not to the branch's
/// head at 29. It names 20 as the highest block taken, for the session
/// reader to read the claims back from.
///
/// Red edits: clip at the first opening at or above the first untaken
/// block (the span stops at 21), or drop the clip (it runs to 29).
#[test]
fn a_branch_span_runs_to_the_next_opening_once_the_blocks_below_are_taken() {
    let (on, branch) = branch_span(3, 10);
    assert_eq!(
        on,
        SpanOn::Branch {
            fork: BlockHeight::from_raw(17),
            held: Some(branch[2]),
            blocks: IncludingBlocks::new(BlockHeight::from_raw(21), BlockHeight::from_raw(28))
                .expect("upward"),
        }
    );
}
