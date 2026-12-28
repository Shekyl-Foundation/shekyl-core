// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Unit tests for the scan-result merge (`engine/merge.rs`).
//!
//! Wired as a `#[path]` child of `merge::tests`, so `use super::*`
//! resolves into the workflow module and private items stay testable;
//! the sibling file exists so the decomposition ratchet counts the
//! workflow file, not its test suite (the
//! `transfer/transfer_pending_tx_tests.rs` pattern).

use shekyl_scanner::{LedgerBlock, LedgerIndexes, RecoveredWalletOutput};

use crate::engine::RefreshError;
use crate::scan::{DetectedTransfer, KeyImageObserved, ReorgRewind, ScanResult};

use super::{apply_scan_result_to_state, index_block_leaves};
use crate::engine::test_support::recovered_output;

fn empty_state() -> (LedgerBlock, LedgerIndexes) {
    (LedgerBlock::empty(), LedgerIndexes::empty())
}

/// The genesis block hash the fixtures below record.
const GENESIS_HASH: BlockHash = BlockHash::from_bytes([0x0E; 32]);

/// A ledger that has scanned genesis and nothing else: the state a scan
/// continuing at block 1 merges into, its parent genesis's recorded hash.
fn genesis_scanned_state() -> (LedgerBlock, LedgerIndexes) {
    let (mut ledger, indexes) = empty_state();
    super::super::scan_floor::anchor_ledger_block(
        &mut ledger,
        super::super::scan_floor::AnchorBlock::new(
            shekyl_types::BlockHeight::ZERO,
            GENESIS_HASH,
            BlockHash::NULL,
        ),
    )
    .expect("an empty ledger anchors at genesis");
    (ledger, indexes)
}

#[test]
fn apply_scan_result_accepts_birthday_anchored_start() {
    let (mut ledger, mut indexes) = empty_state();
    let parent = BlockHash::from_bytes([0x55; 32]);
    super::super::scan_floor::anchor_ledger_block(
        &mut ledger,
        super::super::scan_floor::AnchorBlock::new(
            shekyl_types::BlockHeight::from_raw(999),
            parent,
            BlockHash::from_bytes([0x44; 32]),
        ),
    )
    .expect("anchor at birthday boundary");

    let result = ScanResult {
        processed_height_range: shekyl_types::BlockHeight::from_raw(1000)
            ..shekyl_types::BlockHeight::from_raw(1001),
        parent_hash: Some(parent),
        block_hashes: vec![(
            shekyl_types::BlockHeight::from_raw(1000),
            BlockHash::from_bytes([0x66; 32]),
        )],
        new_transfers: vec![],
        spent_key_images: vec![],
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: Vec::new(),
        exit_releases: Vec::new(),
    };
    apply_scan_result_to_state(&mut ledger, &mut indexes, result, Vec::new())
        .expect("birthday merge");
    assert_eq!(
        ledger.height(),
        Some(shekyl_types::BlockHeight::from_raw(1000))
    );
}

/// A ledger with nothing scanned continues at genesis, which has no
/// parent: an empty result there merges and leaves nothing scanned.
#[test]
fn apply_empty_at_genesis_succeeds() {
    let (mut ledger, mut indexes) = empty_state();
    let result = ScanResult::empty_at(shekyl_types::BlockHeight::ZERO, None);
    apply_scan_result_to_state(&mut ledger, &mut indexes, result, Vec::new())
        .expect("empty result merges");
    assert_eq!(ledger.height(), None);
}

/// A ledger with nothing scanned ingests genesis: the first block a
/// fresh wallet scans is block 0, and its tip is then genesis.
#[test]
fn apply_ingests_genesis_into_a_ledger_with_nothing_scanned() {
    let (mut ledger, mut indexes) = empty_state();
    let result = ScanResult {
        processed_height_range: shekyl_types::BlockHeight::ZERO
            ..shekyl_types::BlockHeight::from_raw(1),
        parent_hash: None,
        block_hashes: vec![(shekyl_types::BlockHeight::ZERO, GENESIS_HASH)],
        new_transfers: vec![DetectedTransfer {
            block_height: shekyl_types::BlockHeight::ZERO,
            output: recovered_output(1, 0, 1_000),
        }],
        spent_key_images: Vec::new(),
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: Vec::new(),
        exit_releases: Vec::new(),
    };
    apply_scan_result_to_state(&mut ledger, &mut indexes, result, Vec::new())
        .expect("genesis merges");
    assert_eq!(ledger.height(), Some(shekyl_types::BlockHeight::ZERO));
    assert_eq!(
        ledger.block_hash_at(shekyl_types::BlockHeight::ZERO),
        Some(&GENESIS_HASH)
    );
    assert_eq!(
        ledger.transfers().len(),
        1,
        "genesis's output is the wallet's"
    );
}

/// A ledger with nothing scanned refuses a result that skips genesis:
/// the start it expects is block 0, and a result at block 1 would leave
/// genesis's outputs unscanned.
#[test]
fn apply_rejects_a_result_that_skips_genesis() {
    let (mut ledger, mut indexes) = empty_state();
    let result = ScanResult::empty_at(shekyl_types::BlockHeight::from_raw(1), None);
    let err =
        apply_scan_result_to_state(&mut ledger, &mut indexes, result, Vec::new()).unwrap_err();
    match err {
        RefreshError::ConcurrentMutation { expected, result } => {
            assert_eq!(expected, shekyl_types::BlockHeight::ZERO);
            assert_eq!(result, shekyl_types::BlockHeight::from_raw(1));
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

/// A `ScanResult` reaching the LedgerBlock-scoped body with sightings
/// still attached is a caller that bypassed the engine seam (validate +
/// take + adopt) — refused loudly, tip untouched. This bites against a
/// future direct caller silently discarding chain evidence; it does NOT
/// cover the seam's own validate/adopt behavior (engine-level tests).
#[test]
fn apply_refuses_a_result_with_attached_bond_sightings() {
    let (mut ledger, mut indexes) = genesis_scanned_state();
    let mut result =
        ScanResult::empty_at(shekyl_types::BlockHeight::from_raw(1), Some(GENESIS_HASH));
    result.processed_height_range =
        shekyl_types::BlockHeight::from_raw(1)..shekyl_types::BlockHeight::from_raw(2);
    result.block_hashes = vec![(
        shekyl_types::BlockHeight::from_raw(1),
        BlockHash::from_bytes([0x11; 32]),
    )];
    result
        .bond_sightings
        .push(crate::scan::BondSightingObserved {
            block_height: shekyl_types::BlockHeight::from_raw(1),
            slot: 0,
            exit_outputs: shekyl_types::ExitOutputsHash::from_bytes([0; 32]),
        });
    let err =
        apply_scan_result_to_state(&mut ledger, &mut indexes, result, Vec::new()).unwrap_err();
    assert!(
        matches!(err, RefreshError::MalformedScanResult { .. }),
        "got {err:?}"
    );
    assert_eq!(
        ledger.height(),
        Some(shekyl_types::BlockHeight::from_raw(0)),
        "refusal must not advance the tip"
    );
}

#[test]
fn apply_rejects_wrong_start_height() {
    let (mut ledger, mut indexes) = empty_state();
    let result = ScanResult::empty_at(shekyl_types::BlockHeight::from_raw(5), None);
    let err =
        apply_scan_result_to_state(&mut ledger, &mut indexes, result, Vec::new()).unwrap_err();
    match err {
        RefreshError::ConcurrentMutation { expected, result } => {
            assert_eq!(expected, shekyl_types::BlockHeight::ZERO);
            assert_eq!(result, shekyl_types::BlockHeight::from_raw(5));
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn apply_rejects_some_parent_hash_at_genesis() {
    // Genesis has no parent, so a result starting there that names one
    // disagrees with every snapshot.
    let (mut ledger, mut indexes) = empty_state();
    let result = ScanResult::empty_at(
        shekyl_types::BlockHeight::ZERO,
        Some(BlockHash::from_bytes([0xAA; 32])),
    );
    let err =
        apply_scan_result_to_state(&mut ledger, &mut indexes, result, Vec::new()).unwrap_err();
    assert!(matches!(err, RefreshError::ConcurrentMutation { .. }));
}

#[test]
fn apply_advances_synced_height_for_blocks_without_events() {
    let (mut ledger, mut indexes) = genesis_scanned_state();
    let result = ScanResult {
        processed_height_range: shekyl_types::BlockHeight::from_raw(1)
            ..shekyl_types::BlockHeight::from_raw(4),
        parent_hash: Some(GENESIS_HASH),
        block_hashes: vec![
            (
                shekyl_types::BlockHeight::from_raw(1),
                BlockHash::from_bytes([0x11; 32]),
            ),
            (
                shekyl_types::BlockHeight::from_raw(2),
                BlockHash::from_bytes([0x22; 32]),
            ),
            (
                shekyl_types::BlockHeight::from_raw(3),
                BlockHash::from_bytes([0x33; 32]),
            ),
        ],
        new_transfers: Vec::new(),
        spent_key_images: Vec::new(),
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: Vec::new(),
        exit_releases: Vec::new(),
    };
    apply_scan_result_to_state(&mut ledger, &mut indexes, result, Vec::new()).expect("merge ok");
    assert_eq!(
        ledger.height(),
        Some(shekyl_types::BlockHeight::from_raw(3))
    );
    assert_eq!(
        ledger.block_hash_at(shekyl_types::BlockHeight::from_raw(1)),
        Some(&BlockHash::from_bytes([0x11; 32]))
    );
    assert_eq!(
        ledger.block_hash_at(shekyl_types::BlockHeight::from_raw(2)),
        Some(&BlockHash::from_bytes([0x22; 32]))
    );
    assert_eq!(
        ledger.block_hash_at(shekyl_types::BlockHeight::from_raw(3)),
        Some(&BlockHash::from_bytes([0x33; 32]))
    );
}

#[test]
fn apply_detects_parent_hash_mismatch() {
    let (mut ledger, mut indexes) = genesis_scanned_state();
    let first = ScanResult {
        processed_height_range: shekyl_types::BlockHeight::from_raw(1)
            ..shekyl_types::BlockHeight::from_raw(2),
        parent_hash: Some(GENESIS_HASH),
        block_hashes: vec![(
            shekyl_types::BlockHeight::from_raw(1),
            BlockHash::from_bytes([0x11; 32]),
        )],
        new_transfers: Vec::new(),
        spent_key_images: Vec::new(),
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: Vec::new(),
        exit_releases: Vec::new(),
    };
    apply_scan_result_to_state(&mut ledger, &mut indexes, first, Vec::new())
        .expect("first merge ok");

    // Second batch claims a different parent hash for height 1 — must be rejected.
    let second = ScanResult {
        processed_height_range: shekyl_types::BlockHeight::from_raw(2)
            ..shekyl_types::BlockHeight::from_raw(3),
        parent_hash: Some(BlockHash::from_bytes([0xFF; 32])),
        block_hashes: vec![(
            shekyl_types::BlockHeight::from_raw(2),
            BlockHash::from_bytes([0x22; 32]),
        )],
        new_transfers: Vec::new(),
        spent_key_images: Vec::new(),
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: Vec::new(),
        exit_releases: Vec::new(),
    };
    let err =
        apply_scan_result_to_state(&mut ledger, &mut indexes, second, Vec::new()).unwrap_err();
    assert!(matches!(err, RefreshError::ConcurrentMutation { .. }));
    assert_eq!(
        ledger.height(),
        Some(shekyl_types::BlockHeight::from_raw(1)),
        "ledger unchanged on rejection"
    );
}

#[test]
fn apply_accepts_matching_parent_hash() {
    let (mut ledger, mut indexes) = genesis_scanned_state();
    let first = ScanResult {
        processed_height_range: shekyl_types::BlockHeight::from_raw(1)
            ..shekyl_types::BlockHeight::from_raw(2),
        parent_hash: Some(GENESIS_HASH),
        block_hashes: vec![(
            shekyl_types::BlockHeight::from_raw(1),
            BlockHash::from_bytes([0x11; 32]),
        )],
        new_transfers: Vec::new(),
        spent_key_images: Vec::new(),
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: Vec::new(),
        exit_releases: Vec::new(),
    };
    apply_scan_result_to_state(&mut ledger, &mut indexes, first, Vec::new())
        .expect("first merge ok");

    let second = ScanResult {
        processed_height_range: shekyl_types::BlockHeight::from_raw(2)
            ..shekyl_types::BlockHeight::from_raw(3),
        parent_hash: Some(BlockHash::from_bytes([0x11; 32])),
        block_hashes: vec![(
            shekyl_types::BlockHeight::from_raw(2),
            BlockHash::from_bytes([0x22; 32]),
        )],
        new_transfers: Vec::new(),
        spent_key_images: Vec::new(),
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: Vec::new(),
        exit_releases: Vec::new(),
    };
    apply_scan_result_to_state(&mut ledger, &mut indexes, second, Vec::new())
        .expect("second merge ok");
    assert_eq!(
        ledger.height(),
        Some(shekyl_types::BlockHeight::from_raw(2))
    );
}

#[test]
fn apply_ingests_detected_transfer_and_marks_spent() {
    let (mut ledger, mut indexes) = genesis_scanned_state();
    let output = recovered_output(1, 100, 1_000);
    let result = ScanResult {
        processed_height_range: shekyl_types::BlockHeight::from_raw(1)
            ..shekyl_types::BlockHeight::from_raw(3),
        parent_hash: Some(GENESIS_HASH),
        block_hashes: vec![
            (
                shekyl_types::BlockHeight::from_raw(1),
                BlockHash::from_bytes([0x11; 32]),
            ),
            (
                shekyl_types::BlockHeight::from_raw(2),
                BlockHash::from_bytes([0x22; 32]),
            ),
        ],
        new_transfers: vec![DetectedTransfer {
            block_height: shekyl_types::BlockHeight::from_raw(1),
            output,
        }],
        spent_key_images: Vec::new(),
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: Vec::new(),
        exit_releases: Vec::new(),
    };
    apply_scan_result_to_state(&mut ledger, &mut indexes, result, Vec::new()).expect("merge ok");
    assert_eq!(ledger.transfers().len(), 1);
    assert_eq!(
        ledger.transfers()[0].block_height,
        shekyl_types::BlockHeight::from_raw(1)
    );

    // The test fixture's `RecoveredWalletOutput` carries a zeroed
    // key image (see `RecoveredWalletOutput::new_for_test`), so
    // the merge leaves `td.key_image == None`. A view-only wallet
    // would land its key image via the offline-derivation path;
    // here we use `LedgerIndexes::set_key_image` to put a known
    // value in place so we can drive `detect_spends` through the
    // `ScanResult` surface.
    let key_image = shekyl_crypto_pq::key_image::KeyImage::from_canonical_bytes([0xCC; 32]);
    indexes.set_key_image(&mut ledger, 0, key_image);

    let result = ScanResult {
        processed_height_range: shekyl_types::BlockHeight::from_raw(3)
            ..shekyl_types::BlockHeight::from_raw(4),
        parent_hash: Some(BlockHash::from_bytes([0x22; 32])),
        block_hashes: vec![(
            shekyl_types::BlockHeight::from_raw(3),
            BlockHash::from_bytes([0x33; 32]),
        )],
        new_transfers: Vec::new(),
        spent_key_images: vec![KeyImageObserved {
            block_height: shekyl_types::BlockHeight::from_raw(3),
            key_image,
            containing_tx_hash: shekyl_types::TxHash::from_bytes([0xDD; 32]),
        }],
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: Vec::new(),
        exit_releases: Vec::new(),
    };
    apply_scan_result_to_state(&mut ledger, &mut indexes, result, Vec::new())
        .expect("spend merge ok");
    assert!(ledger.transfers()[0].spent);
    assert_eq!(
        ledger.transfers()[0].spent_height,
        Some(shekyl_types::BlockHeight::from_raw(3))
    );
}

/// A detection and the ledger row the merge builds from it name one
/// `(gindex, O)`.
///
/// The curve tree is told about an output twice: from the detection, before
/// the ingest that folds it, and from the ledger row on every refresh after.
/// The registry is keyed on the pair, so if the two derivations differed the
/// second offer would read as another output — reported stale, or registered
/// beside the first. Nothing but this equality stops them drifting, since
/// one reads a `RecoveredWalletOutput` and the other a `TransferDetails`.
#[test]
fn a_detection_and_its_ledger_row_name_one_pair() {
    use crate::engine::ownership::{detected_output, owned_output};

    let (mut ledger, mut indexes) = genesis_scanned_state();
    let detected = DetectedTransfer {
        block_height: shekyl_types::BlockHeight::from_raw(1),
        output: recovered_output(7, 4_242, 1_000),
    };
    let from_detection = detected_output(&detected);
    let result = ScanResult {
        processed_height_range: shekyl_types::BlockHeight::from_raw(1)
            ..shekyl_types::BlockHeight::from_raw(2),
        parent_hash: Some(GENESIS_HASH),
        block_hashes: vec![(
            shekyl_types::BlockHeight::from_raw(1),
            BlockHash::from_bytes([0x11; 32]),
        )],
        new_transfers: vec![detected],
        spent_key_images: Vec::new(),
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: Vec::new(),
        exit_releases: Vec::new(),
    };
    let inserted = apply_scan_result_to_state(&mut ledger, &mut indexes, result, Vec::new())
        .expect("merge ok");
    assert_eq!(inserted, vec![0]);

    assert_eq!(
        from_detection.0.to_raw(),
        4_242,
        "the fixture's gindex, so the equality below is not two defaults"
    );
    assert_eq!(owned_output(&ledger.transfers()[0]), from_detection);
}

/// Cross-batch invariant pin (PERF_MERGE_INSERTION_INDICES_PREFLIGHT
/// §5.2): a multi-height `ScanResult` with k₁ + k₂ new transfers
/// produces an inserted-indices Vec of length k₁ + k₂ whose
/// entries are monotonically increasing and disjoint from any
/// prior-merge indices. The post-pass at
/// `populate_engine_handle_fields` consumes this Vec to walk only
/// the freshly-merged transfers in O(k) rather than scanning the
/// full ledger in O(n).
#[test]
fn apply_scan_result_to_state_returns_indices_of_new_transfers() {
    let (mut ledger, mut indexes) = genesis_scanned_state();

    // First merge: 3 new transfers across two heights (2 at h=1,
    // 1 at h=2). Returned Vec must be the 3 freshly appended
    // indices, monotonically increasing.
    let first = ScanResult {
        processed_height_range: shekyl_types::BlockHeight::from_raw(1)
            ..shekyl_types::BlockHeight::from_raw(3),
        parent_hash: Some(GENESIS_HASH),
        block_hashes: vec![
            (
                shekyl_types::BlockHeight::from_raw(1),
                BlockHash::from_bytes([0x11; 32]),
            ),
            (
                shekyl_types::BlockHeight::from_raw(2),
                BlockHash::from_bytes([0x22; 32]),
            ),
        ],
        new_transfers: vec![
            DetectedTransfer {
                block_height: shekyl_types::BlockHeight::from_raw(1),
                output: recovered_output(1, 100, 1_000),
            },
            DetectedTransfer {
                block_height: shekyl_types::BlockHeight::from_raw(1),
                output: recovered_output(2, 101, 1_000),
            },
            DetectedTransfer {
                block_height: shekyl_types::BlockHeight::from_raw(2),
                output: recovered_output(3, 102, 1_000),
            },
        ],
        spent_key_images: Vec::new(),
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: Vec::new(),
        exit_releases: Vec::new(),
    };
    let inserted = apply_scan_result_to_state(&mut ledger, &mut indexes, first, Vec::new())
        .expect("first merge ok");
    assert_eq!(inserted, vec![0, 1, 2]);
    assert_eq!(ledger.transfers().len(), 3);

    // Second merge: 1 transfer at h=3 over a tip claiming the
    // previous merge's hash. Returned Vec must reflect the
    // post-prior-merge offset (start at 3, not 0).
    let second = ScanResult {
        processed_height_range: shekyl_types::BlockHeight::from_raw(3)
            ..shekyl_types::BlockHeight::from_raw(4),
        parent_hash: Some(BlockHash::from_bytes([0x22; 32])),
        block_hashes: vec![(
            shekyl_types::BlockHeight::from_raw(3),
            BlockHash::from_bytes([0x33; 32]),
        )],
        new_transfers: vec![DetectedTransfer {
            block_height: shekyl_types::BlockHeight::from_raw(3),
            output: recovered_output(4, 103, 1_000),
        }],
        spent_key_images: Vec::new(),
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: Vec::new(),
        exit_releases: Vec::new(),
    };
    let inserted = apply_scan_result_to_state(&mut ledger, &mut indexes, second, Vec::new())
        .expect("second merge ok");
    assert_eq!(inserted, vec![3]);
    assert_eq!(ledger.transfers().len(), 4);

    // Third merge: no new transfers, just an empty bookkeeping
    // advance. Returned Vec is empty.
    let third = ScanResult {
        processed_height_range: shekyl_types::BlockHeight::from_raw(4)
            ..shekyl_types::BlockHeight::from_raw(5),
        parent_hash: Some(BlockHash::from_bytes([0x33; 32])),
        block_hashes: vec![(
            shekyl_types::BlockHeight::from_raw(4),
            BlockHash::from_bytes([0x44; 32]),
        )],
        new_transfers: Vec::new(),
        spent_key_images: Vec::new(),
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: Vec::new(),
        exit_releases: Vec::new(),
    };
    let inserted = apply_scan_result_to_state(&mut ledger, &mut indexes, third, Vec::new())
        .expect("third merge ok");
    assert!(inserted.is_empty());
    assert_eq!(ledger.transfers().len(), 4);
}

#[test]
fn apply_handles_reorg_rewind_before_per_height_events() {
    let (mut ledger, mut indexes) = genesis_scanned_state();
    // Build wallet up to height 5 with one output at height 3.
    let output = recovered_output(2, 200, 1_000);
    let first = ScanResult {
        processed_height_range: shekyl_types::BlockHeight::from_raw(1)
            ..shekyl_types::BlockHeight::from_raw(6),
        parent_hash: Some(GENESIS_HASH),
        block_hashes: (1u64..6)
            .map(|h| {
                (
                    shekyl_types::BlockHeight::from_raw(h),
                    BlockHash::from_bytes([u8::try_from(h).unwrap(); 32]),
                )
            })
            .collect(),
        new_transfers: vec![DetectedTransfer {
            block_height: shekyl_types::BlockHeight::from_raw(3),
            output,
        }],
        spent_key_images: Vec::new(),
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: Vec::new(),
        exit_releases: Vec::new(),
    };
    apply_scan_result_to_state(&mut ledger, &mut indexes, first, Vec::new()).expect("first ok");
    assert_eq!(
        ledger.height(),
        Some(shekyl_types::BlockHeight::from_raw(5))
    );
    assert_eq!(ledger.transfers().len(), 1);

    // Reorg rewinds to fork_height = 3 (drops the height-3 output and
    // heights ≥ 3), then re-ingests heights 3..6 with new hashes.
    let new_output = recovered_output(3, 201, 1_000);
    let second = ScanResult {
        processed_height_range: shekyl_types::BlockHeight::from_raw(3)
            ..shekyl_types::BlockHeight::from_raw(6),
        parent_hash: Some(BlockHash::from_bytes([2u8; 32])),
        block_hashes: vec![
            (
                shekyl_types::BlockHeight::from_raw(3),
                BlockHash::from_bytes([0xA3; 32]),
            ),
            (
                shekyl_types::BlockHeight::from_raw(4),
                BlockHash::from_bytes([0xA4; 32]),
            ),
            (
                shekyl_types::BlockHeight::from_raw(5),
                BlockHash::from_bytes([0xA5; 32]),
            ),
        ],
        new_transfers: vec![DetectedTransfer {
            block_height: shekyl_types::BlockHeight::from_raw(4),
            output: new_output,
        }],
        spent_key_images: Vec::new(),
        reorg_rewind: Some(ReorgRewind {
            fork_height: shekyl_types::BlockHeight::from_raw(3),
        }),
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: Vec::new(),
        exit_releases: Vec::new(),
    };
    apply_scan_result_to_state(&mut ledger, &mut indexes, second, Vec::new()).expect("reorg ok");
    assert_eq!(
        ledger.height(),
        Some(shekyl_types::BlockHeight::from_raw(5))
    );
    assert_eq!(ledger.transfers().len(), 1);
    assert_eq!(
        ledger.transfers()[0].block_height,
        shekyl_types::BlockHeight::from_raw(4)
    );
    assert_eq!(
        ledger.block_hash_at(shekyl_types::BlockHeight::from_raw(3)),
        Some(&BlockHash::from_bytes([0xA3; 32]))
    );
    assert_eq!(
        ledger.block_hash_at(shekyl_types::BlockHeight::from_raw(4)),
        Some(&BlockHash::from_bytes([0xA4; 32]))
    );
}

#[test]
fn apply_rejects_short_block_hashes_as_malformed() {
    // Range [1..3) demands two entries; only one supplied.
    let (mut ledger, mut indexes) = genesis_scanned_state();
    let result = ScanResult {
        processed_height_range: shekyl_types::BlockHeight::from_raw(1)
            ..shekyl_types::BlockHeight::from_raw(3),
        parent_hash: Some(GENESIS_HASH),
        block_hashes: vec![(
            shekyl_types::BlockHeight::from_raw(1),
            BlockHash::from_bytes([0x11; 32]),
        )],
        new_transfers: Vec::new(),
        spent_key_images: Vec::new(),
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: Vec::new(),
        exit_releases: Vec::new(),
    };
    let err =
        apply_scan_result_to_state(&mut ledger, &mut indexes, result, Vec::new()).unwrap_err();
    assert!(matches!(err, RefreshError::MalformedScanResult { .. }));
}

#[test]
fn apply_rejects_duplicate_block_hash_height() {
    // Two entries at the same height; second `BTreeMap::insert`
    // would silently overwrite without the duplicate check.
    let (mut ledger, mut indexes) = genesis_scanned_state();
    let result = ScanResult {
        processed_height_range: shekyl_types::BlockHeight::from_raw(1)
            ..shekyl_types::BlockHeight::from_raw(3),
        parent_hash: Some(GENESIS_HASH),
        block_hashes: vec![
            (
                shekyl_types::BlockHeight::from_raw(1),
                BlockHash::from_bytes([0x11; 32]),
            ),
            (
                shekyl_types::BlockHeight::from_raw(1),
                BlockHash::from_bytes([0x99; 32]),
            ),
        ],
        new_transfers: Vec::new(),
        spent_key_images: Vec::new(),
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: Vec::new(),
        exit_releases: Vec::new(),
    };
    let err =
        apply_scan_result_to_state(&mut ledger, &mut indexes, result, Vec::new()).unwrap_err();
    match err {
        RefreshError::MalformedScanResult { reason } => {
            assert!(
                reason.contains("duplicate"),
                "expected duplicate-height reason, got {reason}",
            );
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn index_block_leaves_rejects_duplicate_height() {
    // Two entries at the same height: a `collect()` into `BTreeMap` would
    // silently keep the last and feed the curve tree an unintended leaf
    // set; the explicit check surfaces it as `MalformedScanResult` (O5
    // untrusted-`ScanResult` defense, mirroring the `block_hashes` check).
    let dup = vec![
        (shekyl_types::BlockHeight::from_raw(4), Vec::new()),
        (shekyl_types::BlockHeight::from_raw(4), Vec::new()),
    ];
    let err = index_block_leaves(dup).unwrap_err();
    match err {
        RefreshError::MalformedScanResult { reason } => {
            assert!(
                reason.contains("block_leaves") && reason.contains("duplicate"),
                "expected block_leaves duplicate reason, got {reason}",
            );
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn index_block_leaves_accepts_distinct_heights() {
    let ok = vec![
        (shekyl_types::BlockHeight::from_raw(1), Vec::new()),
        (shekyl_types::BlockHeight::from_raw(2), Vec::new()),
        (shekyl_types::BlockHeight::from_raw(3), Vec::new()),
    ];
    let map = index_block_leaves(ok).expect("distinct heights index cleanly");
    assert_eq!(map.len(), 3);
}

#[test]
fn apply_rejects_out_of_range_block_hash() {
    // Range [1..3) but a block_hashes entry is at height 5.
    let (mut ledger, mut indexes) = genesis_scanned_state();
    let result = ScanResult {
        processed_height_range: shekyl_types::BlockHeight::from_raw(1)
            ..shekyl_types::BlockHeight::from_raw(3),
        parent_hash: Some(GENESIS_HASH),
        block_hashes: vec![
            (
                shekyl_types::BlockHeight::from_raw(1),
                BlockHash::from_bytes([0x11; 32]),
            ),
            (
                shekyl_types::BlockHeight::from_raw(5),
                BlockHash::from_bytes([0x55; 32]),
            ),
        ],
        new_transfers: Vec::new(),
        spent_key_images: Vec::new(),
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: Vec::new(),
        exit_releases: Vec::new(),
    };
    let err =
        apply_scan_result_to_state(&mut ledger, &mut indexes, result, Vec::new()).unwrap_err();
    assert!(matches!(err, RefreshError::MalformedScanResult { .. }));
}

#[test]
fn apply_rejects_out_of_range_transfer() {
    // Range [1..3) but a transfer claims height 7.
    let (mut ledger, mut indexes) = genesis_scanned_state();
    let output = recovered_output(4, 400, 1_000);
    let result = ScanResult {
        processed_height_range: shekyl_types::BlockHeight::from_raw(1)
            ..shekyl_types::BlockHeight::from_raw(3),
        parent_hash: Some(GENESIS_HASH),
        block_hashes: vec![
            (
                shekyl_types::BlockHeight::from_raw(1),
                BlockHash::from_bytes([0x11; 32]),
            ),
            (
                shekyl_types::BlockHeight::from_raw(2),
                BlockHash::from_bytes([0x22; 32]),
            ),
        ],
        new_transfers: vec![DetectedTransfer {
            block_height: shekyl_types::BlockHeight::from_raw(7),
            output,
        }],
        spent_key_images: Vec::new(),
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: Vec::new(),
        exit_releases: Vec::new(),
    };
    let err =
        apply_scan_result_to_state(&mut ledger, &mut indexes, result, Vec::new()).unwrap_err();
    assert!(matches!(err, RefreshError::MalformedScanResult { .. }));
}

#[test]
fn apply_rejects_out_of_range_key_image() {
    // Range [1..3) but a key image claims height 9.
    let (mut ledger, mut indexes) = genesis_scanned_state();
    let result = ScanResult {
        processed_height_range: shekyl_types::BlockHeight::from_raw(1)
            ..shekyl_types::BlockHeight::from_raw(3),
        parent_hash: Some(GENESIS_HASH),
        block_hashes: vec![
            (
                shekyl_types::BlockHeight::from_raw(1),
                BlockHash::from_bytes([0x11; 32]),
            ),
            (
                shekyl_types::BlockHeight::from_raw(2),
                BlockHash::from_bytes([0x22; 32]),
            ),
        ],
        new_transfers: Vec::new(),
        spent_key_images: vec![KeyImageObserved {
            block_height: shekyl_types::BlockHeight::from_raw(9),
            key_image: shekyl_crypto_pq::key_image::KeyImage::from_canonical_bytes([0xCC; 32]),
            containing_tx_hash: shekyl_types::TxHash::from_bytes([0xDD; 32]),
        }],
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: Vec::new(),
        exit_releases: Vec::new(),
    };
    let err =
        apply_scan_result_to_state(&mut ledger, &mut indexes, result, Vec::new()).unwrap_err();
    assert!(matches!(err, RefreshError::MalformedScanResult { .. }));
}

#[test]
fn apply_rejects_events_against_empty_range() {
    // start == end but events are present — producer contract
    // says an empty range carries no events.
    let (mut ledger, mut indexes) = genesis_scanned_state();
    let result = ScanResult {
        processed_height_range: shekyl_types::BlockHeight::from_raw(1)
            ..shekyl_types::BlockHeight::from_raw(1),
        parent_hash: Some(GENESIS_HASH),
        block_hashes: vec![(
            shekyl_types::BlockHeight::from_raw(1),
            BlockHash::from_bytes([0x11; 32]),
        )],
        new_transfers: Vec::new(),
        spent_key_images: Vec::new(),
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: Vec::new(),
        exit_releases: Vec::new(),
    };
    let err =
        apply_scan_result_to_state(&mut ledger, &mut indexes, result, Vec::new()).unwrap_err();
    assert!(matches!(err, RefreshError::MalformedScanResult { .. }));
}

// ── Engine post-pass (M3b §3 reroute) ──────────────────────────────

use std::collections::HashMap;

use shekyl_crypto_pq::{handle::derive_output_handle, kem::HybridCiphertext};

use super::{populate_engine_handle_fields, DetectedOutput, DetectionResidue};

/// The residue the caller hands the merge for these ciphertexts: each
/// output's handle derived from `view_secret`, as the key owner derives
/// it before the merge message.
fn detected_residue(
    view_secret: &[u8; 32],
    ciphertexts: &HashMap<(TxHash, shekyl_types::OutputIndexInTx), HybridCiphertext>,
) -> DetectionResidue {
    ciphertexts
        .iter()
        .map(|(&(tx_hash, index), ciphertext)| {
            (
                (tx_hash, index),
                DetectedOutput {
                    ciphertext: ciphertext.clone(),
                    handle: derive_output_handle(view_secret, &tx_hash, index.to_raw()),
                },
            )
        })
        .collect()
}
use shekyl_types::{BlockHash, TxHash};

fn ciphertext_for_seed(seed: u8) -> HybridCiphertext {
    let mut x25519 = [0u8; 32];
    x25519[0] = seed;
    x25519[31] = 0xC1;
    // The post-pass treats the ciphertext as opaque bytes — it
    // does not re-decap at M3b. Use a non-empty `ml_kem` so the
    // round-trip preserves the structural shape under postcard
    // serialization downstream.
    HybridCiphertext {
        x25519,
        ml_kem: vec![seed; 16],
    }
}

#[test]
fn populate_engine_handle_fields_sets_both_fields_on_match() {
    // Seed the ledger via a real merge, then run the post-pass
    // against a residue map that matches the merged transfer.
    let (mut ledger, mut indexes) = genesis_scanned_state();
    let output = recovered_output(0xAA, 7, 1_000);
    let tx_hash = output.wallet_output().transaction();
    let internal_idx = output.wallet_output().index_in_transaction();

    let result = ScanResult {
        processed_height_range: shekyl_types::BlockHeight::from_raw(1)
            ..shekyl_types::BlockHeight::from_raw(2),
        parent_hash: Some(GENESIS_HASH),
        block_hashes: vec![(
            shekyl_types::BlockHeight::from_raw(1),
            BlockHash::from_bytes([0x11; 32]),
        )],
        new_transfers: vec![DetectedTransfer {
            block_height: shekyl_types::BlockHeight::from_raw(1),
            output,
        }],
        spent_key_images: Vec::new(),
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: Vec::new(),
        exit_releases: Vec::new(),
    };
    let inserted = apply_scan_result_to_state(&mut ledger, &mut indexes, result, Vec::new())
        .expect("merge ok");

    // Pre-condition: the merge populated the legacy fields but
    // not the engine-derived ones.
    let td = ledger
        .transfers()
        .iter()
        .find(|t| {
            t.tx_hash == tx_hash
                && t.internal_output_index == shekyl_types::OutputIndexInTx::from_raw(internal_idx)
        })
        .expect("merged transfer present");
    assert!(td.source_ciphertext.is_none());
    assert!(td.output_handle.is_none());

    let view_secret = [0x55u8; 32];
    let ct = ciphertext_for_seed(0xAA);
    let mut residue = HashMap::new();
    residue.insert(
        (
            tx_hash,
            shekyl_types::OutputIndexInTx::from_raw(internal_idx),
        ),
        ct.clone(),
    );

    populate_engine_handle_fields(
        &mut ledger,
        &detected_residue(&view_secret, &residue),
        &inserted,
    );

    let td = ledger
        .transfers()
        .iter()
        .find(|t| {
            t.tx_hash == tx_hash
                && t.internal_output_index == shekyl_types::OutputIndexInTx::from_raw(internal_idx)
        })
        .expect("merged transfer still present");
    let stored_ct = td
        .source_ciphertext
        .as_ref()
        .expect("source_ciphertext set");
    assert_eq!(stored_ct.x25519, ct.x25519);
    assert_eq!(stored_ct.ml_kem, ct.ml_kem);

    let stored_handle = td.output_handle.as_ref().expect("output_handle set");
    let expected_handle = derive_output_handle(&view_secret, &tx_hash, internal_idx);
    assert_eq!(*stored_handle, expected_handle);
}

#[test]
fn populate_engine_handle_fields_skips_unmatched_transfers() {
    // Two merged transfers; the residue map matches only one. The
    // unmatched transfer's engine-derived fields stay `None`.
    let (mut ledger, mut indexes) = genesis_scanned_state();
    let matched = recovered_output(0x01, 1, 1_000);
    let matched_tx = matched.wallet_output().transaction();
    let matched_idx = matched.wallet_output().index_in_transaction();
    let unmatched = recovered_output(0x02, 2, 1_000);
    let unmatched_tx = unmatched.wallet_output().transaction();
    let unmatched_idx = unmatched.wallet_output().index_in_transaction();

    let result = ScanResult {
        processed_height_range: shekyl_types::BlockHeight::from_raw(1)
            ..shekyl_types::BlockHeight::from_raw(2),
        parent_hash: Some(GENESIS_HASH),
        block_hashes: vec![(
            shekyl_types::BlockHeight::from_raw(1),
            BlockHash::from_bytes([0x11; 32]),
        )],
        new_transfers: vec![
            DetectedTransfer {
                block_height: shekyl_types::BlockHeight::from_raw(1),
                output: matched,
            },
            DetectedTransfer {
                block_height: shekyl_types::BlockHeight::from_raw(1),
                output: unmatched,
            },
        ],
        spent_key_images: Vec::new(),
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: Vec::new(),
        exit_releases: Vec::new(),
    };
    let inserted = apply_scan_result_to_state(&mut ledger, &mut indexes, result, Vec::new())
        .expect("merge ok");

    let view_secret = [0x77u8; 32];
    let mut residue = HashMap::new();
    residue.insert(
        (
            matched_tx,
            shekyl_types::OutputIndexInTx::from_raw(matched_idx),
        ),
        ciphertext_for_seed(0x01),
    );
    populate_engine_handle_fields(
        &mut ledger,
        &detected_residue(&view_secret, &residue),
        &inserted,
    );

    let m = ledger
        .transfers()
        .iter()
        .find(|t| {
            t.tx_hash == matched_tx
                && t.internal_output_index == shekyl_types::OutputIndexInTx::from_raw(matched_idx)
        })
        .expect("matched transfer present");
    assert!(m.source_ciphertext.is_some());
    assert!(m.output_handle.is_some());

    let u = ledger
        .transfers()
        .iter()
        .find(|t| {
            t.tx_hash == unmatched_tx
                && t.internal_output_index == shekyl_types::OutputIndexInTx::from_raw(unmatched_idx)
        })
        .expect("unmatched transfer present");
    assert!(u.source_ciphertext.is_none());
    assert!(u.output_handle.is_none());
}

#[test]
fn populate_engine_handle_fields_is_idempotent() {
    // A second invocation against an already-populated transfer
    // does not overwrite the existing fields.
    let (mut ledger, mut indexes) = genesis_scanned_state();
    let output = recovered_output(0x33, 3, 1_000);
    let tx_hash = output.wallet_output().transaction();
    let internal_idx = output.wallet_output().index_in_transaction();
    let result = ScanResult {
        processed_height_range: shekyl_types::BlockHeight::from_raw(1)
            ..shekyl_types::BlockHeight::from_raw(2),
        parent_hash: Some(GENESIS_HASH),
        block_hashes: vec![(
            shekyl_types::BlockHeight::from_raw(1),
            BlockHash::from_bytes([0x11; 32]),
        )],
        new_transfers: vec![DetectedTransfer {
            block_height: shekyl_types::BlockHeight::from_raw(1),
            output,
        }],
        spent_key_images: Vec::new(),
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: Vec::new(),
        exit_releases: Vec::new(),
    };
    let inserted = apply_scan_result_to_state(&mut ledger, &mut indexes, result, Vec::new())
        .expect("merge ok");

    let view_secret = [0xAAu8; 32];
    let ct1 = ciphertext_for_seed(0x33);
    let mut residue = HashMap::new();
    residue.insert(
        (
            tx_hash,
            shekyl_types::OutputIndexInTx::from_raw(internal_idx),
        ),
        ct1.clone(),
    );
    populate_engine_handle_fields(
        &mut ledger,
        &detected_residue(&view_secret, &residue),
        &inserted,
    );

    // Second call with a different ciphertext for the same key
    // must not overwrite — the helper's idempotency contract is
    // per-field: each `Option` field is set only when `None`.
    // Both fields populated by call 1 ⇒ both skipped by call 2.
    let ct2 = ciphertext_for_seed(0xBB);
    let mut residue2 = HashMap::new();
    residue2.insert(
        (
            tx_hash,
            shekyl_types::OutputIndexInTx::from_raw(internal_idx),
        ),
        ct2,
    );
    populate_engine_handle_fields(
        &mut ledger,
        &detected_residue(&view_secret, &residue2),
        &inserted,
    );

    let td = ledger
        .transfers()
        .iter()
        .find(|t| {
            t.tx_hash == tx_hash
                && t.internal_output_index == shekyl_types::OutputIndexInTx::from_raw(internal_idx)
        })
        .expect("merged transfer present");
    let stored_ct = td
        .source_ciphertext
        .as_ref()
        .expect("source_ciphertext set");
    // Stable on the first ciphertext.
    assert_eq!(stored_ct.x25519, ct1.x25519);
}

#[test]
fn populate_engine_handle_fields_respects_partial_population() {
    // Per-field idempotency: each `Option` field is populated only
    // when its current value is `None`. A transfer that already
    // has `source_ciphertext` set but `output_handle` still `None`
    // must have only `output_handle` filled in by the post-pass —
    // and vice versa. This is the tighter contract that the
    // function-level docs describe ("leaves populated fields
    // untouched"); without it, a reader who pre-populated one
    // field would see the other field's write silently clobber
    // their value when the helper happens to also populate the
    // first.
    let (mut ledger, mut indexes) = genesis_scanned_state();
    let output_a = recovered_output(0x55, 5, 1_000);
    let tx_hash_a = output_a.wallet_output().transaction();
    let internal_idx_a = output_a.wallet_output().index_in_transaction();
    let output_b = recovered_output(0x66, 6, 1_000);
    let tx_hash_b = output_b.wallet_output().transaction();
    let internal_idx_b = output_b.wallet_output().index_in_transaction();
    let result = ScanResult {
        processed_height_range: shekyl_types::BlockHeight::from_raw(1)
            ..shekyl_types::BlockHeight::from_raw(2),
        parent_hash: Some(GENESIS_HASH),
        block_hashes: vec![(
            shekyl_types::BlockHeight::from_raw(1),
            BlockHash::from_bytes([0x11; 32]),
        )],
        new_transfers: vec![
            DetectedTransfer {
                block_height: shekyl_types::BlockHeight::from_raw(1),
                output: output_a,
            },
            DetectedTransfer {
                block_height: shekyl_types::BlockHeight::from_raw(1),
                output: output_b,
            },
        ],
        spent_key_images: Vec::new(),
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: Vec::new(),
        exit_releases: Vec::new(),
    };
    let inserted = apply_scan_result_to_state(&mut ledger, &mut indexes, result, Vec::new())
        .expect("merge ok");

    // Pre-populate one field on each transfer with a sentinel
    // value that the post-pass must NOT overwrite. Use distinct
    // sentinels per transfer so a misdirected overwrite is
    // visible regardless of iteration order.
    let sentinel_ct = ciphertext_for_seed(0xEE);
    let sentinel_handle = derive_output_handle(&[0xCC; 32], &TxHash::from_bytes([0xCC; 32]), 0xCC);
    for td in &mut ledger.transfers {
        if td.tx_hash == tx_hash_a
            && td.internal_output_index == shekyl_types::OutputIndexInTx::from_raw(internal_idx_a)
        {
            // Transfer A: source_ciphertext pre-populated, output_handle still None.
            td.source_ciphertext = Some(sentinel_ct.clone());
            td.output_handle = None;
        } else if td.tx_hash == tx_hash_b
            && td.internal_output_index == shekyl_types::OutputIndexInTx::from_raw(internal_idx_b)
        {
            // Transfer B: output_handle pre-populated, source_ciphertext still None.
            td.source_ciphertext = None;
            td.output_handle = Some(sentinel_handle);
        }
    }

    let view_secret = [0xAAu8; 32];
    let real_ct_a = ciphertext_for_seed(0x55);
    let real_ct_b = ciphertext_for_seed(0x66);
    let mut residue = HashMap::new();
    residue.insert(
        (
            tx_hash_a,
            shekyl_types::OutputIndexInTx::from_raw(internal_idx_a),
        ),
        real_ct_a.clone(),
    );
    residue.insert(
        (
            tx_hash_b,
            shekyl_types::OutputIndexInTx::from_raw(internal_idx_b),
        ),
        real_ct_b.clone(),
    );
    populate_engine_handle_fields(
        &mut ledger,
        &detected_residue(&view_secret, &residue),
        &inserted,
    );

    let td_a = ledger
        .transfers()
        .iter()
        .find(|t| {
            t.tx_hash == tx_hash_a
                && t.internal_output_index
                    == shekyl_types::OutputIndexInTx::from_raw(internal_idx_a)
        })
        .expect("transfer A present");
    // A: source_ciphertext kept (sentinel, not real_ct_a); output_handle filled.
    let stored_ct_a = td_a
        .source_ciphertext
        .as_ref()
        .expect("source_ciphertext stable");
    assert_eq!(
        stored_ct_a.x25519, sentinel_ct.x25519,
        "pre-populated source_ciphertext must not be overwritten"
    );
    let derived_handle_a = derive_output_handle(&view_secret, &tx_hash_a, internal_idx_a);
    assert_eq!(
        td_a.output_handle.expect("output_handle filled"),
        derived_handle_a,
        "output_handle must be derived for the previously-None field"
    );

    let td_b = ledger
        .transfers()
        .iter()
        .find(|t| {
            t.tx_hash == tx_hash_b
                && t.internal_output_index
                    == shekyl_types::OutputIndexInTx::from_raw(internal_idx_b)
        })
        .expect("transfer B present");
    // B: output_handle kept (sentinel, not derived); source_ciphertext filled.
    assert_eq!(
        td_b.output_handle.expect("output_handle stable"),
        sentinel_handle,
        "pre-populated output_handle must not be overwritten"
    );
    let stored_ct_b = td_b
        .source_ciphertext
        .as_ref()
        .expect("source_ciphertext filled");
    assert_eq!(
        stored_ct_b.x25519, real_ct_b.x25519,
        "source_ciphertext must be filled for the previously-None field"
    );
}

/// Perf-regression pin (PERF_MERGE_INSERTION_INDICES_PREFLIGHT
/// §5.3): the post-pass walks ONLY the inserted indices, not
/// the full ledger.
///
/// The test pins iteration domain by reading the prior
/// transfers' `(tx_hash, internal_output_index)` keys from
/// the ledger after the first merge, then building a residue
/// map that matches BOTH every prior AND the new transfer.
/// Under an O(n) implementation, the helper would visit
/// every transfer and the residue lookup would succeed for
/// every prior, populating their `source_ciphertext` and
/// `output_handle`. Under the O(k) implementation, the
/// helper visits only `inserted` (which is `[100]`), so the
/// prior transfers stay untouched regardless of whether the
/// residue would have matched them.
///
/// A future change that accidentally restores O(n) iteration
/// would visit the priors and populate their fields against
/// the matching residue entries, breaking this test. This is
/// the load-bearing distinction Copilot's two PR #37 reviews
/// flagged: the original residue (key only the new transfer)
/// admitted O(n) regressions silently; the second iteration
/// (single hard-coded prior key) coupled the test to
/// `recovered_output`'s internal shape; this third
/// iteration reads keys from observed ledger state, decoupling
/// the test from helper internals.
#[test]
fn populate_engine_handle_fields_visits_only_inserted_indices() {
    let (mut ledger, mut indexes) = genesis_scanned_state();

    // Pre-populate: 100 transfers across a single height. Their
    // `output_handle` fields stay `None` after the merge — the
    // residue map will be empty for the first merge so the
    // post-pass is a no-op.
    let prior_outputs: Vec<RecoveredWalletOutput> = (0..100)
        .map(|i| recovered_output(0xA0, i + 100, 1_000))
        .collect();
    let first = ScanResult {
        processed_height_range: shekyl_types::BlockHeight::from_raw(1)
            ..shekyl_types::BlockHeight::from_raw(2),
        parent_hash: Some(GENESIS_HASH),
        block_hashes: vec![(
            shekyl_types::BlockHeight::from_raw(1),
            BlockHash::from_bytes([0x11; 32]),
        )],
        new_transfers: prior_outputs
            .into_iter()
            .map(|output| DetectedTransfer {
                block_height: shekyl_types::BlockHeight::from_raw(1),
                output,
            })
            .collect(),
        spent_key_images: Vec::new(),
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: Vec::new(),
        exit_releases: Vec::new(),
    };
    let _ = apply_scan_result_to_state(&mut ledger, &mut indexes, first, Vec::new())
        .expect("first merge ok");
    assert_eq!(ledger.transfers().len(), 100);

    // Sentinel: capture the prior transfers' field state. A
    // correct O(k) post-pass must leave these untouched even
    // though the helper iterates them in the O(n) implementation.
    for td in ledger.transfers() {
        assert!(td.source_ciphertext.is_none());
        assert!(td.output_handle.is_none());
    }

    // Second merge: 1 new transfer at height 2. The returned
    // `inserted` Vec is `[100]`; the post-pass must visit only
    // index 100, not 0..100.
    let new_output = recovered_output(0xB0, 200, 1_000);
    let new_tx = new_output.wallet_output().transaction();
    let new_idx = new_output.wallet_output().index_in_transaction();
    let second = ScanResult {
        processed_height_range: shekyl_types::BlockHeight::from_raw(2)
            ..shekyl_types::BlockHeight::from_raw(3),
        parent_hash: Some(BlockHash::from_bytes([0x11; 32])),
        block_hashes: vec![(
            shekyl_types::BlockHeight::from_raw(2),
            BlockHash::from_bytes([0x22; 32]),
        )],
        new_transfers: vec![DetectedTransfer {
            block_height: shekyl_types::BlockHeight::from_raw(2),
            output: new_output,
        }],
        spent_key_images: Vec::new(),
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: Vec::new(),
        exit_releases: Vec::new(),
    };
    let inserted = apply_scan_result_to_state(&mut ledger, &mut indexes, second, Vec::new())
        .expect("second merge ok");
    assert_eq!(inserted, vec![100]);
    assert_eq!(ledger.transfers().len(), 101);

    let view_secret = [0xCCu8; 32];
    let mut residue = HashMap::new();
    residue.insert(
        (new_tx, shekyl_types::OutputIndexInTx::from_raw(new_idx)),
        ciphertext_for_seed(0xB0),
    );
    // Prior-key residue entries: read the ACTUAL prior
    // transfers' `(tx_hash, internal_output_index)` keys from
    // the ledger after the first merge, rather than relying
    // on `recovered_output`'s internal shape (Copilot
    // PR #37 review finding: the test would silently stop
    // validating O(k) if that helper changed its `tx_hash`
    // or `internal_output_index` defaults). Build the
    // residue from observed state: every prior transfer
    // gets a residue entry. Under O(n), every prior matches
    // and gets populated; under O(k), priors are never
    // visited so the residue match is unreachable.
    let prior_keys: Vec<(shekyl_types::TxHash, shekyl_types::OutputIndexInTx)> = ledger
        .transfers()
        .iter()
        .take(100)
        .map(|td| (td.tx_hash, td.internal_output_index))
        .collect();
    for (i, key) in prior_keys.iter().enumerate() {
        residue.insert(*key, ciphertext_for_seed(u8::try_from(i & 0xFF).unwrap()));
    }
    populate_engine_handle_fields(
        &mut ledger,
        &detected_residue(&view_secret, &residue),
        &inserted,
    );

    // Iteration-domain assertion: every prior transfer's
    // engine-derived fields stay `None` despite the residue
    // map carrying entries for every one of their
    // `(tx_hash, internal_output_index)` keys (built above
    // by reading observed ledger state, decoupling the test
    // from `recovered_output`'s internal shape). Under
    // an O(n) implementation, the helper would visit the
    // priors and the residue lookup would succeed for each,
    // populating their fields. Under O(k), the helper never
    // visits indices 0..100, so the residue match is
    // unreachable. This is the load-bearing distinguishing
    // assertion (Copilot PR #37 review): an O(n) regression
    // breaks here directly, without relying on
    // lookup-probe-count side effects.
    for (i, td) in ledger.transfers().iter().enumerate().take(100) {
        assert!(
            td.source_ciphertext.is_none(),
            "prior transfer {i} source_ciphertext must remain None (O(k) iteration domain)",
        );
        assert!(
            td.output_handle.is_none(),
            "prior transfer {i} output_handle must remain None (O(k) iteration domain)",
        );
    }

    // Positive-path assertion: the new transfer's fields are
    // populated as expected.
    let new = &ledger.transfers()[100];
    assert!(new.source_ciphertext.is_some());
    assert!(new.output_handle.is_some());
    assert_eq!(
        new.output_handle.expect("output_handle filled"),
        derive_output_handle(&view_secret, &new_tx, new_idx),
    );
}

#[test]
fn populate_engine_handle_fields_no_op_on_empty_residue() {
    let (mut ledger, mut indexes) = genesis_scanned_state();
    let output = recovered_output(0x44, 4, 1_000);
    let tx_hash = output.wallet_output().transaction();
    let internal_idx = output.wallet_output().index_in_transaction();
    let result = ScanResult {
        processed_height_range: shekyl_types::BlockHeight::from_raw(1)
            ..shekyl_types::BlockHeight::from_raw(2),
        parent_hash: Some(GENESIS_HASH),
        block_hashes: vec![(
            shekyl_types::BlockHeight::from_raw(1),
            BlockHash::from_bytes([0x11; 32]),
        )],
        new_transfers: vec![DetectedTransfer {
            block_height: shekyl_types::BlockHeight::from_raw(1),
            output,
        }],
        spent_key_images: Vec::new(),
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: Vec::new(),
        exit_releases: Vec::new(),
    };
    let inserted = apply_scan_result_to_state(&mut ledger, &mut indexes, result, Vec::new())
        .expect("merge ok");

    let view_secret = [0u8; 32];
    let residue: HashMap<(shekyl_types::TxHash, shekyl_types::OutputIndexInTx), HybridCiphertext> =
        HashMap::new();
    populate_engine_handle_fields(
        &mut ledger,
        &detected_residue(&view_secret, &residue),
        &inserted,
    );

    let td = ledger
        .transfers()
        .iter()
        .find(|t| {
            t.tx_hash == tx_hash
                && t.internal_output_index == shekyl_types::OutputIndexInTx::from_raw(internal_idx)
        })
        .expect("merged transfer present");
    assert!(td.source_ciphertext.is_none());
    assert!(td.output_handle.is_none());
}

// ---- the exit-key scan's rows ------------------------------------------

/// One output a release paid to slot 3's exit keys, mined at `height`.
fn exit_row(seed: u8, height: u64) -> shekyl_engine_state::ExitTransfer {
    use shekyl_scanner::TransferDetailsExt as _;

    let output = recovered_output(seed, u64::from(seed), 5_000);
    let mut details = shekyl_engine_state::TransferDetails::from_wallet_output(
        output.wallet_output(),
        shekyl_types::BlockHeight::from_raw(height),
    );
    details.key_image = Some(shekyl_crypto_pq::key_image::KeyImage::from_canonical_bytes(
        [seed; 32],
    ));
    shekyl_engine_state::ExitTransfer {
        slot: 3,
        details,
        record_differs: false,
    }
}

/// A result for blocks 1 and 2 on top of [`genesis_scanned_state`].
fn two_blocks_after_genesis() -> ScanResult {
    let mut result =
        ScanResult::empty_at(shekyl_types::BlockHeight::from_raw(1), Some(GENESIS_HASH));
    result.processed_height_range =
        shekyl_types::BlockHeight::from_raw(1)..shekyl_types::BlockHeight::from_raw(3);
    result.block_hashes = vec![
        (
            shekyl_types::BlockHeight::from_raw(1),
            BlockHash::from_bytes([0x11; 32]),
        ),
        (
            shekyl_types::BlockHeight::from_raw(2),
            BlockHash::from_bytes([0x22; 32]),
        ),
    ];
    result
}

/// What the key owner found under the exit keys joins the ledger with the
/// batch it was mined in, in its own list.
/// Red edit: drop the `ingest_exit_transfers` call from the apply.
#[test]
fn the_exit_rows_of_a_batch_join_the_ledger_with_it() {
    let (mut ledger, mut indexes) = genesis_scanned_state();
    apply_scan_result_to_state(
        &mut ledger,
        &mut indexes,
        two_blocks_after_genesis(),
        vec![exit_row(0xE1, 1), exit_row(0xE2, 1)],
    )
    .expect("the batch merges");
    assert_eq!(ledger.exit_transfers().len(), 2);
    assert!(ledger.transfers().is_empty());
    assert!(ledger.exit_transfers().iter().all(|row| row.slot == 3));
}

/// An exit row whose record differs is said at warn when it joins the
/// ledger, with its slot and its transaction, and a row whose record is
/// the slot's says nothing (`REGISTERED_EXIT_OUTPUTS.md` `REO-Q3`:
/// reported, and it stays spendable).
/// Red edit: drop the `warn!` from `ingest_exit_transfers`.
#[test]
fn an_exit_row_whose_record_differs_is_logged_with_its_slot_and_transaction() {
    let mut differing = exit_row(0xE1, 1);
    differing.record_differs = true;
    let differing_tx = hex::encode(differing.details.tx_hash);
    let plain = exit_row(0xE2, 1);
    let plain_tx = hex::encode(plain.details.tx_hash);
    assert_ne!(differing_tx, plain_tx);

    let (mut ledger, mut indexes) = genesis_scanned_state();
    let said = shekyl_test_log::logged(tracing::Level::WARN, || {
        apply_scan_result_to_state(
            &mut ledger,
            &mut indexes,
            two_blocks_after_genesis(),
            vec![differing, plain],
        )
        .expect("the batch merges");
    });
    assert!(said.contains("WARN"), "{said}");
    assert!(said.contains("slot=3"), "{said}");
    assert!(said.contains(&differing_tx), "{said}");
    assert!(!said.contains(&plain_tx), "{said}");
    // Kept and spendable: the flag changes what is said, not what is held.
    assert_eq!(ledger.exit_transfers().len(), 2);
    assert!(ledger
        .exit_transfers()
        .iter()
        .all(|row| row.details.unspendable.is_none()));
}

/// A drain mined later in the batch that carried the release marks the
/// row it spends: the rows go in before the batch's first block.
/// Red edit: move the `ingest_exit_transfers` call below the per-height
/// loop.
#[test]
fn a_drain_in_the_same_batch_marks_the_exit_row_spent() {
    let (mut ledger, mut indexes) = genesis_scanned_state();
    let row = exit_row(0xE1, 1);
    let key_image = row.details.key_image.expect("the fixture sets one");
    let mut result = two_blocks_after_genesis();
    result.spent_key_images = vec![KeyImageObserved {
        block_height: shekyl_types::BlockHeight::from_raw(2),
        key_image,
        containing_tx_hash: shekyl_types::TxHash::from_bytes([0xD7; 32]),
    }];
    apply_scan_result_to_state(&mut ledger, &mut indexes, result, vec![row])
        .expect("the batch merges");
    let held = &ledger.exit_transfers()[0].details;
    assert!(held.spent);
    assert_eq!(
        held.spent_height,
        Some(shekyl_types::BlockHeight::from_raw(2))
    );
}

/// A refused result adds no exit row: the rows go in only after every
/// check on the result has passed.
/// Red edit: move the `ingest_exit_transfers` call above the shape checks.
#[test]
fn a_refused_result_adds_no_exit_row() {
    let (mut ledger, mut indexes) = genesis_scanned_state();
    let mut result = two_blocks_after_genesis();
    // Two entries for one height: refused by the shape checks.
    result.block_hashes[1].0 = shekyl_types::BlockHeight::from_raw(1);
    let err =
        apply_scan_result_to_state(&mut ledger, &mut indexes, result, vec![exit_row(0xE1, 1)])
            .unwrap_err();
    assert!(matches!(err, RefreshError::MalformedScanResult { .. }));
    assert!(ledger.exit_transfers().is_empty());
}

/// An exit row from a block the batch does not hold refuses the result.
/// Red edit: drop the height check at the top of the apply.
#[test]
fn an_exit_row_outside_the_batch_refuses_the_result() {
    let (mut ledger, mut indexes) = genesis_scanned_state();
    let err = apply_scan_result_to_state(
        &mut ledger,
        &mut indexes,
        two_blocks_after_genesis(),
        vec![exit_row(0xE1, 9)],
    )
    .unwrap_err();
    assert!(matches!(
        err,
        RefreshError::MalformedScanResult {
            reason: "an exit output outside processed_height_range"
        }
    ));
    assert!(ledger.exit_transfers().is_empty());
    assert_eq!(
        ledger.next_scan_height(),
        Some(shekyl_types::BlockHeight::from_raw(1))
    );
}

/// A join this scan sighted whose hash is not the one the seed gives its
/// slot is said at warn with the slot, and a join with the seed's hash says
/// nothing (`STAKING_SERVICE.md` STS-F26). The row keeps the post's hash.
/// Red edit: drop the merge's `warn_differing`, and slot 0 is not said.
#[test]
fn a_sighted_join_with_another_hash_is_warned_at_the_merge() {
    let hash = |byte| shekyl_types::ExitOutputsHash::from_bytes([byte; 32]);
    let (ledger_block, indexes) = genesis_scanned_state();
    let mut state = super::super::local_ledger::LedgerState::empty_for_test();
    state.ledger.ledger = ledger_block;
    state.indexes = indexes;
    for (slot, byte) in [(0u32, 0x01u8), (1, 0x02)] {
        state
            .ledger
            .staking
            .persona_id_cache
            .insert(slot, shekyl_types::PCanonicalId::from_bytes([byte; 32]));
    }
    state.expected_exit_outputs =
        super::super::bond_watch::ExpectedExitOutputs::of_slots([(0, hash(0xA0)), (1, hash(0xB0))]);
    let mut result = two_blocks_after_genesis();
    result.bond_sightings = vec![
        crate::scan::BondSightingObserved {
            block_height: shekyl_types::BlockHeight::from_raw(1),
            slot: 0,
            exit_outputs: hash(0xEE),
        },
        crate::scan::BondSightingObserved {
            block_height: shekyl_types::BlockHeight::from_raw(2),
            slot: 1,
            exit_outputs: hash(0xB0),
        },
    ];

    let said = shekyl_test_log::logged(tracing::Level::WARN, || {
        super::merge_scan_result(&mut state, result, &DetectionResidue::default(), Vec::new())
            .expect("the batch merges");
    });
    assert!(
        said.contains("p_slot=0") && said.contains("when=\"sighting\""),
        "{said}"
    );
    assert!(!said.contains("p_slot=1"), "{said}");
    assert_eq!(
        state
            .ledger
            .staking
            .bond_sightings
            .get(&0)
            .map(|row| row.exit_outputs),
        Some(hash(0xEE))
    );
}
