// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The exit index, against the same shape of fixture as the wallet's own index.

use shekyl_types::{BlockHash, BlockHeight};

use super::super::{fixture_key_image as ki, fixture_transfer as mk_transfer};
use super::LedgerIndexes;
use crate::ledger_block::ExitTransfer;

fn exit(seed: u8, block_height: u64, slot: u32) -> ExitTransfer {
    ExitTransfer {
        slot,
        details: mk_transfer(seed, block_height, Some(ki(seed))),
        record_differs: false,
    }
}

/// A release offered twice adds its outputs once, and an exit output is
/// never a row of `transfers`, so nothing that walks that list sees it.
#[test]
fn an_exit_output_is_held_once_and_apart_from_the_transfers() {
    let mut ledger = crate::LedgerBlock::empty();
    let mut indexes = LedgerIndexes::empty();

    let added = indexes.ingest_exit_transfers(&mut ledger, vec![exit(1, 100, 7), exit(2, 100, 7)]);
    assert_eq!(added, 2);
    let again = indexes.ingest_exit_transfers(&mut ledger, vec![exit(1, 100, 7), exit(2, 100, 7)]);
    assert_eq!(again, 0, "the same release, offered again");

    assert_eq!(ledger.exit_transfers().len(), 2);
    assert!(ledger.transfers().is_empty());
    indexes
        .check_invariants(&ledger)
        .expect("the exit index agrees with the ledger");

    let rebuilt = LedgerIndexes::rebuild_from_ledger(&ledger);
    assert_eq!(rebuilt.exit_key_images, indexes.exit_key_images);
}

/// An exit output with no key image cannot be spent or seen spent, and
/// is refused.
#[test]
fn an_exit_output_with_no_key_image_is_refused() {
    let mut ledger = crate::LedgerBlock::empty();
    let mut indexes = LedgerIndexes::empty();
    let mut row = exit(1, 100, 7);
    row.details.key_image = None;
    assert_eq!(indexes.ingest_exit_transfers(&mut ledger, vec![row]), 0);
    assert!(ledger.exit_transfers().is_empty());
}

/// The drain's key image marks the exit output spent, as a send's marks
/// a transfer.
#[test]
fn a_spend_seen_on_chain_marks_the_exit_output() {
    let mut ledger = crate::LedgerBlock::empty();
    let mut indexes = LedgerIndexes::empty();
    indexes.ingest_exit_transfers(&mut ledger, vec![exit(1, 100, 7)]);
    let drain = shekyl_types::TxHash::from_bytes([0xD0; 32]);

    let marked = indexes.detect_spends(&mut ledger, BlockHeight::from_raw(180), &[(ki(1), drain)]);

    assert_eq!(marked, 1);
    let row = &ledger.exit_transfers()[0].details;
    assert!(row.spent);
    assert_eq!(row.spent_height, Some(BlockHeight::from_raw(180)));
    assert_eq!(row.spending_tx_hash, Some(drain));
}

/// The exit outputs rewind with the view: a release above the fork is
/// gone, and a drain confirmed above it is unconfirmed again.
#[test]
fn a_reorg_rewinds_the_exit_outputs_with_the_view() {
    let mut ledger = crate::LedgerBlock::empty();
    let mut indexes = LedgerIndexes::empty();
    indexes.ingest_exit_transfers(&mut ledger, vec![exit(1, 100, 7)]);
    indexes.ingest_block(
        &mut ledger,
        BlockHeight::from_raw(100),
        BlockHash::from_bytes([0xAA; 32]),
        vec![],
    );
    indexes.ingest_exit_transfers(&mut ledger, vec![exit(2, 200, 8)]);
    indexes.ingest_block(
        &mut ledger,
        BlockHeight::from_raw(200),
        BlockHash::from_bytes([0xBB; 32]),
        vec![],
    );
    assert!(indexes.mark_spent(
        &mut ledger,
        &ki(1),
        BlockHeight::from_raw(210),
        shekyl_types::TxHash::from_bytes([0xD0; 32]),
    ));

    indexes.handle_reorg(&mut ledger, BlockHeight::from_raw(150));

    assert_eq!(
        ledger.exit_transfers().len(),
        1,
        "the release at 200 is gone"
    );
    let kept = &ledger.exit_transfers()[0];
    assert_eq!(kept.slot, 7);
    assert!(!kept.details.spent, "its drain at 210 is unconfirmed again");
    assert_eq!(kept.details.spent_height, None);
    assert_eq!(kept.details.spending_tx_hash, None);
    indexes
        .check_invariants(&ledger)
        .expect("the exit index was rebuilt");
    assert!(!indexes.exit_key_images.contains_key(&ki(2)));
}
