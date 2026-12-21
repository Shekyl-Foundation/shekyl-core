// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What a crash leaves of the curve tree during a refresh. The tree syncs to
//! disk once a chunk, not once a block, so these read the file as a restart
//! would find it: a copy taken while the wallet still holds it open, whose
//! unsynced blocks are in the wallet's memory and not in the copy.

use super::*;
use crate::engine::sync::SCAN_CHUNK_BLOCKS;
use shekyl_types::BlockHeight;

/// The tip of the tree a restart after a crash now would open.
fn tip_after_a_crash(wallet: &TempDir) -> Option<BlockHeight> {
    let tree = std::fs::read_dir(wallet.path())
        .expect("the wallet's directory lists")
        .map(|entry| entry.expect("an entry").path())
        .find(|path| path.extension().is_some_and(|ext| ext == "curvetree"))
        .expect("the wallet has a tree file");
    let crash = tempfile::tempdir().expect("tempdir");
    let copy = crash.path().join("tree");
    std::fs::copy(tree, &copy).expect("the file copies");
    shekyl_curve_tree::CurveTreeClient::open(copy)
        .expect("a crashed tree opens")
        .ingested_tip_height()
}

/// A scan of the one block at `height`, claiming `root` for it.
fn scan_of(
    height: u64,
    root: CurveTreeRoot,
    chain: &[shekyl_scanner::ScannableBlock],
) -> ScanResult {
    let at = BlockHeight::from_raw(height);
    let mut scan = ScanResult::empty_at(at, None);
    scan.processed_height_range = at..BlockHeight::from_raw(height + 1);
    scan.block_leaves = vec![(at, Vec::new())];
    scan.block_curve_tree_roots = vec![(at, root)];
    claim_chain(&mut scan, chain);
    scan
}

const WRONG_ROOT: CurveTreeRoot = CurveTreeRoot::from_bytes([0xAB; 32]);

/// The ledger merges after the ingest returns, so the tree is on disk by
/// then up to the scan's end. That holds for blocks an earlier refresh
/// ingested and failed after, which this one finds already in the tree and
/// does not ingest itself.
///
/// Red edit: persist after the loop only when the loop ingested a block, and
/// the crash loses both.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_tree_is_on_disk_before_the_ledger_can_merge() {
    let chain = linear_chain(2);
    let honest = chain[1].block.header.curve_tree_root;
    let mock =
        TestDaemon::with_seed_and_chain(derive_seed(&[0x3d; 32], ROLE_DAEMON), chain.clone());
    let (arc, wallet) = make_hybrid_engine_arc(mock);
    let g = arc.read().await;

    g.ingest_scan_result_into_curve_tree(&mut scan_of(1, WRONG_ROOT, &chain))
        .await
        .expect_err("a wrong root fails the ingest after its block is in");
    assert_eq!(tip_after_a_crash(&wallet), None, "nothing is on disk yet");

    g.ingest_scan_result_into_curve_tree(&mut scan_of(1, honest, &chain))
        .await
        .expect("the honest scan finds its block in the tree");
    assert_eq!(tip_after_a_crash(&wallet), Some(BlockHeight::from_raw(1)));
}

/// A long backfill keeps what it has done a chunk at a time: one that stops
/// part way, by a crash or a failure, loses less than a chunk.
///
/// Red edit: drop the persist inside the loop, and the crash loses all of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_backfill_that_stops_keeps_its_whole_chunks() {
    let chunk = SCAN_CHUNK_BLOCKS.to_raw();
    let start = 2 * chunk + chunk / 2;
    let chain = linear_chain(start + 1);
    let mock =
        TestDaemon::with_seed_and_chain(derive_seed(&[0x3e; 32], ROLE_DAEMON), chain.clone());
    let (arc, wallet) = make_hybrid_engine_arc(mock);

    arc.read()
        .await
        .ingest_scan_result_into_curve_tree(&mut scan_of(start, WRONG_ROOT, &chain))
        .await
        .expect_err("the scan's block fails after the backfill below it");
    assert_eq!(
        tip_after_a_crash(&wallet),
        Some(BlockHeight::from_raw(2 * chunk - 1))
    );
}
