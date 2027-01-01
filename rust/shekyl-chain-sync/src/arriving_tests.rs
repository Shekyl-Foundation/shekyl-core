// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The one-block line (Rick 2026-12-31): a node whose best verified header
//! is its tip's child is `Arriving`, not `Behind`. Two blocks, an opening
//! not resolved, or a run still proving above that header is a catch-up.

#![cfg(test)]

use shekyl_types::BlockHeight;

use crate::mid_sync_tests::{one, Node};
use crate::model::{Event, HEADERS_PER_PROOF_JOB};
use crate::opening_proof_tests::jobs;
use crate::{AtCheckpoint, SyncState};

/// **The next block alone is arriving; two are a catch-up.** Two headers
/// are proven above the tip: the node is `Behind`, as the best's parent is
/// not its tip. The first connects and the best's parent is the tip: the
/// node is `Arriving`. The second connects: `Synced`.
///
/// Red edits: return `Behind` for every heavier best header (the first
/// connect reads `Behind`); drop the parent test (the two headers read
/// `Arriving`).
#[test]
fn the_next_block_alone_is_arriving_and_two_are_behind() {
    let mut node = Node::synced();
    let pows = node.headers(2);
    let (job, items) = one(node.serve(1, pows.clone(), false));
    node.proven(job, &items);
    assert!(
        matches!(node.sync.state(), SyncState::Behind { .. }),
        "two blocks above the tip: {:?}",
        node.sync.state()
    );
    node.connect(&pows[..1]);
    assert_eq!(node.sync.state(), SyncState::Arriving);
    node.connect(&pows[1..]);
    assert_eq!(node.sync.state(), SyncState::Synced);
}

/// **A synced node told of its next block is arriving at once.** One
/// header is proven above the tip, as a peer's announce of a block it
/// mined is: the node goes from `Synced` to `Arriving` and back, and is
/// never `Behind`. This is the per-block flip #2141 saw on the wire.
///
/// Red edit: return `Behind` for every heavier best header.
#[test]
fn a_synced_node_told_of_its_next_block_is_arriving() {
    let mut node = Node::synced();
    let pows = node.headers(1);
    let (job, items) = one(node.serve(1, pows.clone(), false));
    assert_eq!(node.sync.state(), SyncState::Synced, "nothing proven yet");
    node.proven(job, &items);
    assert_eq!(node.sync.state(), SyncState::Arriving);
    node.connect(&pows);
    assert_eq!(node.sync.state(), SyncState::Synced);
}

/// **A run still proving above the next block is a catch-up.** A long
/// sync's first job is proven and its blocks connect but the last, in one
/// tip event: the best verified header is the tip's child, and the run's
/// next job is being proved above it. The node is `Behind`: its proof job
/// has reached only the next block, and the chain it follows is longer.
///
/// Red edits: drop the run test from the line (`Arriving`); select `H*`
/// on a tip event before the connected headers leave `T` (the 255 blocks
/// are past the reorg cap from the branch's old base, `H*` falls to the
/// tip, and the node reads `Synced`).
#[test]
fn a_run_proving_above_the_next_block_is_behind() {
    let mut node = Node::synced();
    let full = HEADERS_PER_PROOF_JOB;
    let pows = node.headers(2 * full);
    let (job, items) = one(node.serve(1, pows.clone(), false));
    assert_eq!(items.len(), full);
    let (_second, items) = one(jobs(&node.proven(job, &items)));
    assert_eq!(items.len(), full, "the second job is being proved");
    node.connect(&pows[..full - 1]);
    assert!(
        matches!(node.sync.state(), SyncState::Behind { .. }),
        "a run proving above the next block: {:?}",
        node.sync.state()
    );
}

/// **The fill's `Following` stands in front of `Arriving`.** With the
/// next block arriving and the backward fill short of its checkpoint, the
/// node reads `Following`, as it does on the best chain; at the
/// checkpoint it reads `Arriving`.
///
/// Red edit: return `Arriving` without reading the fill.
#[test]
fn the_fill_short_of_its_checkpoint_reads_following_over_arriving() {
    let mut node = Node::synced();
    let pows = node.headers(1);
    let (job, items) = one(node.serve(1, pows, false));
    node.proven(job, &items);
    node.step(Event::Fill {
        frontier: BlockHeight::from_raw(5),
    });
    assert_eq!(
        node.sync.state(),
        SyncState::Following {
            verified_to: BlockHeight::from_raw(5),
            at_checkpoint: AtCheckpoint::Arriving,
        }
    );
    node.step(Event::Fill {
        frontier: BlockHeight::ZERO,
    });
    assert_eq!(node.sync.state(), SyncState::Arriving);
}
