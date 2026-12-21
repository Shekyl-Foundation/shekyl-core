// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Section sizes read from the slash harness's chain (`SO-D12u`).
//!
//! A child of `drawable_walk_tests`. The tip's reach-back, the block above
//! an opening, and a branch estimate whose span ends at the next opening.

use super::*;

/// **The tip's section sizes reach back by the reorg cap** (`SO-D12u`,
/// `ARCHIVAL_SETTLEMENT_WRITER.md` §18.5). Epoch 2's complete trees are its
/// support members; one is released half way through epoch 2 and one in
/// epoch 3's open block, so the roster falls at the rollover. At a tip
/// `W₂ + 1` past that open, the next block's own window names epoch 3
/// alone, but a peer may still relay a block up to the reorg cap below the
/// tip, whose window names epoch 2. The tip's sizes are epoch 2's roster;
/// the next block's own are epoch 3's. A cold memo over a read snapshot,
/// as the node reads them, rebuilds both epochs and agrees with the walk.
/// The memo, kept across both reads as the node keeps it, holds both epochs
/// after the tip's read and drops epoch 2 at the next block's, whose span
/// no longer names it.
///
/// Red edits: drop the reach-back from `tip_section_sizes` (span from
/// `tip + 1` alone); its roster is then epoch 3's. Drop the `evict` call
/// from `span_section_sizes`; the memo then still holds epoch 2.
#[test]
fn the_tip_section_sizes_reach_back_across_a_falling_roster() {
    use shekyl_archival_retention::DrawableSizes;
    use shekyl_chain_rules::{
        span_section_sizes, tip_section_sizes, AtHeight, DrawableMemo, HeaderView,
    };

    let schedule = RULES.settlement_schedule();
    let window = schedule
        .challenge_response_blocks()
        .expect("the harness schedule has a response window")
        .get();
    let reach = RULES.reorg_cap().to_raw();
    let open = h_open(shifted(3));
    let tip = open + window + 1;
    let next = tip + 1;
    assert!(next - window > open, "the next block's window is epoch 3's");
    assert!(next - reach - window < open, "the reach-back names epoch 2");
    let chain = released_chain("section-sizes", tip);
    let connecting = BlockHeight::from_raw(next);
    assert!(horizon_holds(connecting, shifted(2)));

    let sizes_of = |epoch: u64| {
        let drawable = walked(&chain.store, epoch, connecting).expect("the epoch is opened");
        let members = drawable
            .support_roster()
            .map_or(0, |roster| roster.members().len());
        DrawableSizes::new(drawable.len(), u64::try_from(members).expect("small"))
            .expect("a test chain's sizes are bondable")
    };
    let (two, three) = (sizes_of(shifted(2)), sizes_of(shifted(3)));
    assert!(
        three.support_members < two.support_members,
        "the roster falls at epoch 3's open: {two:?} then {three:?}"
    );

    let snap = chain.store.begin_read().expect("read");
    let view = SnapshotView::new(&snap);
    let held = |memo: &DrawableMemo, epoch: u64| {
        let opened = BlockHeight::from_raw(h_open(epoch));
        let AtHeight::Recorded(header) = view.header_at(opened).expect("read") else {
            panic!("epoch {epoch} is opened on the chain");
        };
        memo.get(SettlementEpoch::from_raw(epoch), &header.hash)
            .is_some()
    };
    let mut memo = DrawableMemo::new();
    let at_tip = tip_section_sizes(&view, BlockHeight::from_raw(tip), &RULES, &mut memo)
        .expect("the window's epochs rebuild from a cold memo");
    assert_eq!(
        at_tip,
        DrawableSizes {
            pairs: two.pairs.max(three.pairs),
            support_members: two.support_members,
        }
    );
    assert!(
        held(&memo, shifted(2)) && held(&memo, shifted(3)),
        "the tip's span names both epochs"
    );
    let own = span_section_sizes(
        &view,
        shekyl_chain_rules::IncludingBlocks::one(connecting),
        &RULES,
        &mut memo,
    )
    .expect("a warm memo answers");
    assert_eq!(own, three);
    assert!(
        !held(&memo, shifted(2)) && held(&memo, shifted(3)),
        "the next block's span names epoch 3 alone, and the memo keeps it alone"
    );
}

/// **The block above an epoch opening is inside the tip's sizes**
/// (`SO-D12u`, `ARCHIVAL_SETTLEMENT_WRITER.md` §18.5). The tip is the
/// opening of the first epoch whose roster has members. That block's own
/// section names only the epoch before, which has none. The next block is
/// the first whose section names the new roster. The tip's sizes are that
/// roster; the tip block's own are not.
///
/// Red edit: end `tip_section_sizes`'s span at the tip. The roster is then
/// the epoch before the open.
#[test]
fn the_tip_section_sizes_include_the_block_above_an_opening() {
    use shekyl_chain_rules::{
        span_section_sizes, tip_section_sizes, DrawableMemo, IncludingBlocks,
    };

    let tip = h_open(shifted(1));
    let chain = SlashedChain::build_with("section-sizes-opening", WITNESS_PERSONAS, tip, no_draws);
    let above = BlockHeight::from_raw(tip + 1);
    assert!(
        horizon_holds(above, shifted(0)) && horizon_holds(above, shifted(1)),
        "both epochs are inside the horizon at the block above the open"
    );
    let members_of = |epoch: u64| {
        let drawable = walked(&chain.store, epoch, above).expect("the epoch is opened");
        drawable
            .support_roster()
            .map_or(0, |roster| roster.members().len())
    };
    let before = members_of(shifted(0));
    let opened = members_of(shifted(1));
    assert!(
        opened > before,
        "the open's roster is the one the next block names: {before} then {opened}"
    );

    let snap = chain.store.begin_read().expect("read");
    let view = SnapshotView::new(&snap);
    let mut memo = DrawableMemo::new();
    let at_tip = tip_section_sizes(&view, BlockHeight::from_raw(tip), &RULES, &mut memo)
        .expect("the window's epochs rebuild from a cold memo");
    assert_eq!(
        at_tip.support_members.get(),
        u64::try_from(opened).expect("small")
    );
    let own = span_section_sizes(
        &view,
        IncludingBlocks::one(BlockHeight::from_raw(tip)),
        &RULES,
        &mut memo,
    )
    .expect("the tip block's own window");
    assert_eq!(
        own.support_members.get(),
        u64::try_from(before).expect("small"),
        "the opening's own section does not name the epoch it opens"
    );
}

/// Connect the block at the chain's next height, listing `listed`, and
/// return what its JoinMarket posts claim (`SO-D12u` §18.4).
fn connect_claiming(
    chain: &mut SlashedChain,
    listed: &[Listed],
) -> shekyl_chain_rules::ClaimedJoins {
    let txs = chain.grown.realise(listed);
    let claimed =
        shekyl_chain_rules::ClaimedJoins::of_block(&txs).expect("a valid block's claim is taken");
    let grown = &mut chain.grown;
    let out: Result<(), TestErr> = chain.store.write(|batch| {
        let view = batch.chain_view();
        let judged = grown.judge_listing(&view, &RULES, &txs)?;
        batch.connect(judged, RULES)?;
        Ok(())
    });
    out.expect("the block connects");
    claimed
}

/// **A branch's sections are bounded from the fork** (`SO-D12u`,
/// `ARCHIVAL_SETTLEMENT_WRITER.md` §18.4). Two chains share every block
/// through the fork `f`, three below `h_open(shifted(2))`. The local one
/// releases a complete tree above `f`. The branch joins a compact bond
/// and two complete trees below the open, then crosses it. A section of
/// the branch's block above the open names epoch 2 as the branch opened
/// it. The local node's estimate, from its records rewound to `f` and the
/// branch blocks' claims, holds the branch's own sizes; without the claims
/// it falls short, so they are what carries the branch's joins.
///
/// The estimate evicts the memo it is given as a local span's read does: an
/// epoch the span no longer names is dropped.
///
/// Red edits: skip the rewind in `held_at_fork` (the released tree is not
/// counted), or drop the claims from the estimate: either one falls short.
/// Drop the `evict` call from `branch_span_section_sizes`: the memo still
/// holds the epoch below the span.
#[test]
fn a_branch_section_estimate_holds_the_branch_sizes() {
    use shekyl_archival_retention::DrawableSizes;
    use shekyl_chain_rules::{
        branch_span_section_sizes, span_section_sizes, AtHeight, ClaimedJoins, DrawableMemo,
        HeaderView, IncludingBlocks,
    };

    let open = h_open(shifted(2));
    let fork = open - 3;
    let above = BlockHeight::from_raw(open + 1);
    assert!(horizon_holds(above, shifted(1)) && horizon_holds(above, shifted(2)));

    let mut local = SlashedChain::build_with("branch-local", WITNESS_PERSONAS, fork, no_draws);
    connect(
        &mut local,
        &[Listed::Release {
            slot: FIRST,
            bonded_total: TREE_BOND,
        }],
    );
    connect(&mut local, &[]);

    let mut branch = SlashedChain::build_with("branch-heavier", WITNESS_PERSONAS, fork, no_draws);
    let claims = vec![
        connect_claiming(
            &mut branch,
            &[
                Listed::JoinShards {
                    slot: COMPACT,
                    shards: vec![0],
                },
                Listed::Join { slot: 20 },
            ],
        ),
        connect_claiming(&mut branch, &[Listed::Join { slot: 21 }]),
    ];
    assert_eq!(
        claims
            .iter()
            .fold((0, 0), |(s, t), c| (s + c.shards(), t + c.trees())),
        (1, 2),
        "the claims read the branch's posts"
    );
    for _ in open..=above.to_raw() {
        connect(&mut branch, &[]);
    }

    let blocks = IncludingBlocks::one(above);
    let branch_snap = branch.store.begin_read().expect("read");
    let truth = span_section_sizes(
        &SnapshotView::new(&branch_snap),
        blocks,
        &RULES,
        &mut DrawableMemo::new(),
    )
    .expect("the branch's own sizes");

    let local_snap = local.store.begin_read().expect("read");
    let view = SnapshotView::new(&local_snap);
    let estimate = |claims: &[ClaimedJoins]| {
        branch_span_section_sizes(
            &view,
            BlockHeight::from_raw(fork),
            claims,
            blocks,
            &RULES,
            &mut DrawableMemo::new(),
        )
        .expect("the fork's state and the claims read")
    };
    let bounded = estimate(&claims);
    assert!(
        bounded.pairs >= truth.pairs && bounded.support_members >= truth.support_members,
        "the estimate {bounded:?} holds the branch's {truth:?}"
    );
    let unclaimed = estimate(&[ClaimedJoins::default(); 2]);
    assert!(
        unclaimed.pairs < truth.pairs && unclaimed.support_members < truth.support_members,
        "without the claims {unclaimed:?} falls short of {truth:?}"
    );
    assert_ne!(truth, DrawableSizes::ZERO);
    let held = |memo: &DrawableMemo, epoch: u64| {
        let opened = BlockHeight::from_raw(h_open(epoch));
        let AtHeight::Recorded(header) = view.header_at(opened).expect("read") else {
            panic!("epoch {epoch} is opened on the chain");
        };
        memo.get(SettlementEpoch::from_raw(epoch), &header.hash)
            .is_some()
    };
    // The local tip's block names epoch 1; the next opening's block names
    // epoch 2 alone, which the branch opens.
    let mut memo = DrawableMemo::new();
    span_section_sizes(
        &view,
        IncludingBlocks::one(BlockHeight::from_raw(open - 1)),
        &RULES,
        &mut memo,
    )
    .expect("the local tip's own section");
    assert!(
        held(&memo, shifted(1)),
        "the local read files the epoch it names"
    );
    branch_span_section_sizes(
        &view,
        BlockHeight::from_raw(fork),
        &claims,
        IncludingBlocks::one(BlockHeight::from_raw(h_open(shifted(3)))),
        &RULES,
        &mut memo,
    )
    .expect("the fork's state and the claims read");
    assert!(
        !held(&memo, shifted(1)),
        "the branch span names no block that reads epoch 1, and the memo drops it"
    );
    // The span a body request actually asks for runs from the opening to
    // the next one, a whole epoch above this tip. Its floors are the tip's
    // next block, so the epoch the opening's section names still rebuilds.
    // Red edit: build the size transition at the span's last block.
    let to_next = IncludingBlocks::new(
        BlockHeight::from_raw(open),
        BlockHeight::from_raw(h_open(shifted(3))),
    )
    .expect("the span walks upward");
    let across = branch_span_section_sizes(
        &view,
        BlockHeight::from_raw(fork),
        &claims,
        to_next,
        &RULES,
        &mut DrawableMemo::new(),
    )
    .expect("the tip retains the epoch the opening names");
    assert!(
        across.pairs >= truth.pairs && across.support_members >= truth.support_members,
        "the longer span {across:?} holds the block above the open {truth:?}"
    );
}

/// **A branch estimate refuses claims that stop below the opening**
/// (`SO-D12u` §18.4). The span names epoch 2, which the branch opens
/// above the fork; the caller holds a claim for one of the two blocks
/// below that open. The answer is a fault naming the open, never sizes
/// that leave the missing block's joins out.
///
/// Red edit: sum whatever claims are held in `claimed_below`.
#[test]
fn a_branch_estimate_without_every_block_below_the_open_is_refused() {
    use shekyl_chain_rules::{
        branch_span_section_sizes, BranchSizesFault, ClaimedJoins, DrawableMemo, IncludingBlocks,
    };

    let open = h_open(shifted(2));
    let fork = open - 3;
    let local = SlashedChain::build_with("branch-unheld", WITNESS_PERSONAS, fork, no_draws);
    let snap = local.store.begin_read().expect("read");
    let refused = branch_span_section_sizes(
        &SnapshotView::new(&snap),
        BlockHeight::from_raw(fork),
        &[ClaimedJoins::default()],
        IncludingBlocks::one(BlockHeight::from_raw(open + 1)),
        &RULES,
        &mut DrawableMemo::new(),
    )
    .expect_err("one claim of two");
    assert!(
        matches!(
            refused,
            BranchSizesFault::Unheld { opens, held_through }
                if opens == BlockHeight::from_raw(open)
                    && held_through == BlockHeight::from_raw(fork + 1)
        ),
        "{refused:?}"
    );
}
