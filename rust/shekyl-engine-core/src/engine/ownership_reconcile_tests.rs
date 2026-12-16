// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The tree reconcile under a scan that overlaps it: a rescan that finds the
//! tree on another fork, on another chain, or on this chain and ahead. The
//! registration fixtures are [`super`]'s; the subject is the reconcile in
//! `merge_tree_ingest.rs`, read through the same engine ingest.

use super::*;

/// A rescan from genesis rebuilds a tree that still holds the chain the
/// wallet left. This is the reorg below a birthday anchor's record, where
/// the tree holds blocks the wallet never recorded hashes for: the scan names
/// every block from genesis, the reconcile walks the tree's hashes down to
/// genesis, which every chain shares, and rolls back to it; the rescan
/// re-supplies the rest. No rollback is special to a rewind to genesis.
///
/// Red edit: the reconcile compares roots instead of hashes. The two chains
/// share a root until block 1's outputs drain, so the reconcile keeps the
/// old chain's pending leaves, and the ingest fails with `RootMismatch` once
/// they drain.
#[tokio::test(flavor = "multi_thread")]
async fn a_rescan_from_genesis_rebuilds_the_tree_from_where_it_left_the_chain() {
    let (_tmp, engine) = engine_at_genesis(SEED_MULT.wrapping_add(6)).await;
    let mut old = scan_result(CHAIN, &[5]).await;
    engine
        .ingest_scan_result_into_curve_tree(&mut old)
        .await
        .expect("the old chain ingests");

    let mut rescan = rescan_from_genesis(&engine, fork_hash(OTHER_CHAIN, 0)).await;
    let tip = BlockHeight::from_raw(END - 1);
    let (_, rescan_root) = *rescan
        .block_curve_tree_roots
        .last()
        .expect("the rescan has roots");
    engine
        .ingest_scan_result_into_curve_tree(&mut rescan)
        .await
        .expect("the rescan folds the tree back and ingests the new chain");

    let (root, _) = engine
        .curve_tree
        .reference_root_and_depth(tip)
        .await
        .expect("the tree holds the tip");
    assert_eq!(
        root,
        rescan_root.to_bytes(),
        "the tree is the new chain's at the tip"
    );
}

/// [`OTHER_CHAIN`]'s blocks from genesis as a rescan names them, with
/// `genesis` as block 0's hash: block 0 is the tree's own (its leaves and
/// root), so only the hash says whose genesis it is.
async fn rescan_from_genesis(
    engine: &Engine<SoloSigner>,
    genesis: shekyl_types::BlockHash,
) -> ScanResult {
    // Read below the tip, as the fixtures read every header root.
    let (genesis_root, _) = engine
        .curve_tree
        .reference_root_and_depth(BlockHeight::ZERO)
        .await
        .expect("the tree holds genesis");
    let mut rescan = scan_result(OTHER_CHAIN, &[5]).await;
    rescan.processed_height_range.start = BlockHeight::ZERO;
    rescan.parent_hash = None;
    rescan.block_hashes.insert(0, (BlockHeight::ZERO, genesis));
    rescan
        .block_leaves
        .insert(0, (BlockHeight::ZERO, (*genesis_leaves()).clone()));
    rescan.block_curve_tree_roots.insert(
        0,
        (
            BlockHeight::ZERO,
            shekyl_types::CurveTreeRoot::from_bytes(genesis_root),
        ),
    );
    rescan.reorg_rewind = Some(crate::scan::ReorgRewind {
        fork_height: BlockHeight::ZERO,
    });
    rescan
}

/// A tree whose genesis is not the chain's was built on another chain:
/// the walk reaches genesis inside `W` with every height disagreeing, and
/// there is no block to keep. The reconcile refuses with `OtherChain`, the
/// store's failure, and leaves the tree as it was; it is not a reorg, so it
/// is not `ReorgDeeperThanFinality`.
///
/// Red edit: `overlap_disagreed` answers a disagreeing genesis inside `W`
/// with a finality stop, as before the walk below the scan, and the
/// refusal is `ReorgDeeperThanFinality`.
#[tokio::test(flavor = "multi_thread")]
async fn a_tree_whose_genesis_is_not_the_chains_is_refused_as_another_chain() {
    let (_tmp, engine) = engine_at_genesis(SEED_MULT.wrapping_add(9)).await;
    let mut old = scan_result(CHAIN, &[5]).await;
    engine
        .ingest_scan_result_into_curve_tree(&mut old)
        .await
        .expect("the tree's chain ingests");

    let mut other_genesis = fork_hash(CHAIN, 0).to_bytes();
    if let Some(last) = other_genesis.last_mut() {
        *last ^= OTHER_CHAIN;
    }
    let mut rescan =
        rescan_from_genesis(&engine, shekyl_types::BlockHash::from_bytes(other_genesis)).await;
    let err = engine
        .ingest_scan_result_into_curve_tree(&mut rescan)
        .await
        .expect_err("a tree on another chain has no block to keep");
    assert!(
        matches!(
            err,
            RefreshError::CurveTreeIngest {
                fault: CurveTreeIngestFault::OtherChain
            }
        ),
        "got {err:?}"
    );
    assert_eq!(
        engine
            .curve_tree
            .ingested_tip_height()
            .await
            .expect("cursor read"),
        Some(BlockHeight::from_raw(END - 1)),
        "the refusal leaves the tree"
    );
    assert_eq!(
        engine
            .curve_tree
            .block_hash_at(BlockHeight::ZERO)
            .await
            .expect("the tree records genesis inside W"),
        fork_hash(CHAIN, 0),
        "the tree keeps its own genesis"
    );
}

/// The tip the pending-region fixture's first chain reaches.
const PENDING_TIP: u64 = 12;
/// The first height the pending-region fixture's chain replaces. Its block
/// carries outputs, which are still pending at [`PENDING_TIP`].
const PENDING_FORK: u64 = PENDING_TIP - 3;
/// One past the rescan's last height: far enough past [`PENDING_FORK`] that
/// the replaced outputs drain inside the scan.
const PENDING_RESCAN_END: u64 = PENDING_FORK + shekyl_curve_tree::SPENDABLE_AGE_BLOCKS + 3;

/// The pending-region fixture's block at `height`: [`CHAIN`]'s below
/// `fork_from`, `fork`'s from there up. Blocks 1, 2 and [`PENDING_FORK`]
/// carry one leaf chunk each, mined by whichever chain holds the height.
fn pending_region_block(
    fork: u8,
    fork_from: u64,
    height: u64,
) -> (u8, std::sync::Arc<Vec<crate::scan::OwnedTxLeaves>>) {
    let miner = if height < fork_from { CHAIN } else { fork };
    let n = if height <= 2 || height == PENDING_FORK {
        PER_BLOCK
    } else {
        0
    };
    (miner, seeded_tx_leaves(miner, height, n))
}

/// A rescan after a reorg inside the tree's pending region. The tree holds
/// chain A to `h`; the chain is replaced from `h - 3` with different
/// outputs, which have not drained at `h`; the ledger was cleared, so the
/// rescan scans from block 1 with no rewind. The two chains' roots agree at
/// `h`, since a root commits only to drained leaves, and the hashes do not.
/// The reconcile walks the hashes down to `h - 4`, the fork's parent, and
/// rolls the tree back to it; the ingest stays green after the replaced
/// outputs drain.
///
/// Red edit: the reconcile compares roots instead of hashes. The roots agree
/// at `h`, the tree keeps chain A's pending leaves, and the ingest fails with
/// `RootMismatch` once they drain.
#[tokio::test(flavor = "multi_thread")]
async fn a_rescan_after_a_reorg_in_the_pending_region_rolls_the_tree_back_to_the_fork() {
    let (_tmp, engine) = engine_at_genesis(SEED_MULT.wrapping_add(8)).await;
    let mut first = scan_result_over(
        PENDING_TIP + 1,
        |height| pending_region_block(CHAIN, PENDING_TIP + 1, height),
        Vec::new(),
    )
    .await;
    engine
        .ingest_scan_result_into_curve_tree(&mut first)
        .await
        .expect("chain A ingests");

    let mut rescan = scan_result_over(
        PENDING_RESCAN_END,
        |height| pending_region_block(OTHER_CHAIN, PENDING_FORK, height),
        Vec::new(),
    )
    .await;
    let at_tip = |result: &ScanResult| {
        result
            .block_curve_tree_roots
            .iter()
            .find(|(height, _)| *height == BlockHeight::from_raw(PENDING_TIP))
            .map(|(_, root)| *root)
            .expect("the result reaches the first chain's tip")
    };
    assert_eq!(
        at_tip(&first),
        at_tip(&rescan),
        "the subject: the replaced outputs are pending, so the roots cannot tell the chains apart"
    );
    let (_, rescan_root) = *rescan
        .block_curve_tree_roots
        .last()
        .expect("the rescan has roots");

    engine
        .ingest_scan_result_into_curve_tree(&mut rescan)
        .await
        .expect("the tree rolls back to the fork's parent and ingests the new chain");

    let tip = BlockHeight::from_raw(PENDING_RESCAN_END - 1);
    let (root, _) = engine
        .curve_tree
        .reference_root_and_depth(tip)
        .await
        .expect("the tree holds the rescan's tip");
    assert_eq!(
        root,
        rescan_root.to_bytes(),
        "the tree is the new chain's after its outputs drained"
    );
    for (height, fork) in [(PENDING_FORK - 1, CHAIN), (PENDING_FORK, OTHER_CHAIN)] {
        assert_eq!(
            engine
                .curve_tree
                .block_hash_at(BlockHeight::from_raw(height))
                .await
                .expect("the tree records the height"),
            fork_hash(fork, height),
            "the tree's block at {height}"
        );
    }
}

/// A rescan with the tree ahead and nothing reorged keeps the tree. The
/// rescan's last block is the tree's, so the reconcile leaves the tree as it
/// is, blocks above the scan included, and the loop ingests nothing: the
/// tree's backfill is not thrown away.
///
/// Red edit: the reconcile rolls the tree back to the scan's last block
/// whenever the tree is ahead of it (the rejected alternative, a rescan
/// rolling the tree back to its start). The tree's tip is then the scan's.
#[tokio::test(flavor = "multi_thread")]
async fn a_rescan_with_the_tree_ahead_and_no_reorg_keeps_the_tree() {
    let (_tmp, engine) = engine_at_genesis(SEED_MULT.wrapping_add(9)).await;
    let mut first = scan_result(CHAIN, &[]).await;
    engine
        .ingest_scan_result_into_curve_tree(&mut first)
        .await
        .expect("the chain ingests");
    let tip = BlockHeight::from_raw(END - 1);

    let rescan_end = END / 2;
    let mut rescan = scan_result_over(
        rescan_end,
        |height| {
            let n = if height <= 2 { PER_BLOCK } else { 0 };
            (CHAIN, seeded_tx_leaves(CHAIN, height, n))
        },
        Vec::new(),
    )
    .await;
    assert!(
        BlockHeight::from_raw(rescan_end) <= tip,
        "the subject: the tree is ahead of the rescan"
    );
    engine
        .ingest_scan_result_into_curve_tree(&mut rescan)
        .await
        .expect("the rescan ingests");
    assert_eq!(
        engine
            .curve_tree
            .ingested_tip_height()
            .await
            .expect("a live actor"),
        Some(tip),
        "the tree keeps every block it held"
    );
}
