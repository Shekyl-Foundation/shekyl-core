// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A rescan's replay of bond sightings the reset keeps.
//!
//! Split from `bond_orchestrator_tests.rs` when that file crossed 1000 lines.

use super::*;
use crate::engine::test_support::dummy_daemon;
use crate::engine::{Credentials, EngineCreateParams, SoloSigner};
use crate::scan::{BondSightingObserved, ScanResult};
use shekyl_curve_tree::BlockHash;
use shekyl_types::BlockHeight;

fn fixed_seed() -> [u8; shekyl_crypto_pq::account::SEED_BYTES] {
    crate::engine::test_support::fixed_seed(3)
}

fn sighting(slot: u32, raw: u64) -> BondSightingObserved {
    BondSightingObserved {
        block_height: BlockHeight::from_raw(raw),
        slot,
        exit_outputs: shekyl_types::ExitOutputsHash::from_bytes([0; 32]),
    }
}

fn scan_result(
    start: u64,
    end: u64,
    parent: Option<BlockHash>,
    blocks: &[(u64, u8)],
    sightings: Vec<BondSightingObserved>,
) -> ScanResult {
    ScanResult {
        processed_height_range: BlockHeight::from_raw(start)..BlockHeight::from_raw(end),
        parent_hash: parent,
        block_hashes: blocks
            .iter()
            .map(|&(raw, byte)| {
                (
                    BlockHeight::from_raw(raw),
                    BlockHash::from_bytes([byte; 32]),
                )
            })
            .collect(),
        new_transfers: Vec::new(),
        spent_key_images: Vec::new(),
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: sightings,
        exit_releases: Vec::new(),
    }
}

fn row(staking: &shekyl_engine_state::StakingBlock, slot: u32) -> Option<BlockHeight> {
    staking.bond_sightings.get(&slot).map(|row| row.height)
}

/// A rescan keeps the sighting rows through its reset, and its replay has no
/// fork to drop them at. The replay reads each sighted height again, so a
/// post a reorg moved while the wallet was not looking is recorded where the
/// chain now has it, and a post the chain no longer has loses its row. A row
/// left at a height the chain does not hold would let the persona scan's
/// coverage pass it and read a real bond as absent. Red edit: skip
/// `apply_scan_sightings` in the merge. Slots 1 and 2 keep height 2.
#[tokio::test(flavor = "multi_thread")]
async fn a_rescans_replay_reads_each_kept_sighting_again() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base_path = tmp.path().join("wallet");
    let creds = Credentials::password_only(b"rescan sighting reread");
    let seed = fixed_seed();
    let params = EngineCreateParams::for_test_full(&base_path, &creds, &seed);
    let engine = Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create FULL wallet");

    engine
        .apply_scan_result(scan_result(
            0,
            3,
            None,
            &[(0, 0x00), (1, 0x11), (2, 0x22)],
            vec![sighting(0, 1), sighting(1, 2), sighting(2, 2)],
        ))
        .await
        .expect("first merge")
        .expect("the merge seals")
        .write()
        .expect("the seal writes");

    engine.ledger.with_state(|state| {
        crate::engine::rescan::reset_scan_derived_state(&mut state.ledger, &mut state.indexes);
    });

    // The replay reads another block 2: slot 1's post sits at 3 now, and
    // slot 2's is on no block.
    engine
        .apply_scan_result(scan_result(
            0,
            4,
            None,
            &[(0, 0x00), (1, 0x11), (2, 0xC2), (3, 0xC3)],
            vec![sighting(0, 1), sighting(1, 3)],
        ))
        .await
        .expect("replay merge")
        .expect("the merge seals")
        .write()
        .expect("the seal writes");

    let staking = engine.ledger_copy().staking.clone();
    let at = BlockHeight::from_raw;
    assert_eq!(
        row(&staking, 0),
        Some(at(1)),
        "a post the replay finds where it was keeps its row"
    );
    assert_eq!(
        row(&staking, 1),
        Some(at(3)),
        "a moved post's row follows it"
    );
    assert_eq!(
        row(&staking, 2),
        None,
        "a post the chain no longer has loses its row"
    );
    assert_eq!(
        staking.bonded_slots,
        vec![0, 1, 2],
        "adoption is never rewound; slot 2 stays for the open-time sweep"
    );
}

/// A replay merged in chunks finds a post a reorg moved down in an earlier
/// chunk than the kept row. The scan writes that lower height over the row
/// it has not reached, and the later chunk finds no row at the old height.
/// Red edit: leave a row above the scan unchanged in `apply_scan_sightings`.
/// The first chunk cannot lower it, the second removes it, and the bond
/// ends the replay with no sighting.
#[tokio::test(flavor = "multi_thread")]
async fn a_chunked_replay_keeps_a_post_that_moved_into_an_earlier_chunk() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base_path = tmp.path().join("wallet");
    let creds = Credentials::password_only(b"chunked rescan sighting");
    let seed = fixed_seed();
    let params = EngineCreateParams::for_test_full(&base_path, &creds, &seed);
    let engine = Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create FULL wallet");

    engine
        .apply_scan_result(scan_result(
            0,
            4,
            None,
            &[(0, 0x00), (1, 0x11), (2, 0x22), (3, 0x33)],
            vec![sighting(1, 3)],
        ))
        .await
        .expect("first merge")
        .expect("the merge seals")
        .write()
        .expect("the seal writes");

    engine.ledger.with_state(|state| {
        crate::engine::rescan::reset_scan_derived_state(&mut state.ledger, &mut state.indexes);
    });

    // The replay, in two chunks, reads another chain from block 1: the post
    // sits at 1 now, in the first chunk, and block 3 holds nothing of it.
    engine
        .apply_scan_result(scan_result(
            0,
            2,
            None,
            &[(0, 0x00), (1, 0xD1)],
            vec![sighting(1, 1)],
        ))
        .await
        .expect("first chunk")
        .expect("the merge seals")
        .write()
        .expect("the seal writes");
    engine
        .apply_scan_result(scan_result(
            2,
            4,
            Some(BlockHash::from_bytes([0xD1; 32])),
            &[(2, 0xD2), (3, 0xD3)],
            Vec::new(),
        ))
        .await
        .expect("second chunk")
        .expect("the merge seals")
        .write()
        .expect("the seal writes");

    assert_eq!(
        row(&engine.ledger_copy().staking, 1),
        Some(BlockHeight::from_raw(1)),
        "the post is recorded where the replay found it"
    );
}
