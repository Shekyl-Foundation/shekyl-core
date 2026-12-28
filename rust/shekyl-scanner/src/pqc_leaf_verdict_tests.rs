// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `PL-D3` §6.2 scan-time verification (`FCMP_SPEND_LINKABILITY.md`) and
//! its three outcomes (`PQ_OUTPUT_KEY_CUSTODY.md` §12.5): the scanner
//! compares the transaction's published `0x07` entry (`CM ‖ record`) for
//! each owned output with the wallet's own derivation. A matching entry is
//! owned; a missing entry or another point is received-but-unspendable;
//! another record beside the derived point is owned, spendable and marked
//! to be moved. The verdict reaches the persisted row
//! (`TransferDetails::unspendable`, `TransferDetails::record_differs`),
//! which `is_spendable` and the balance projection read.
//!
//! Variants of one real, recoverable output: the honest entry (the fixture
//! writes the real `CM ‖ record`), a byte of the record flipped, another
//! point, a short entry, and no `0x07` field at all.

use shekyl_crypto_pq::claim_key::ClaimAnchor;
use shekyl_engine_state::{
    InFlightSpendLocks, LedgerBlock, LedgerIndexes, SendJournalBlock, UnspendableReason,
};
use shekyl_units::AtomicUnits;

use crate::{
    balance::BalanceSummary,
    bench_fixtures::{
        fresh_tx_key, make_bench_wallet, scannable_block_for_recipient, BenchWalletKeys,
        BENCH_CLAIM_ANCHOR,
    },
    extra::{Extra, ExtraField},
    ledger_ext::LedgerIndexesExt,
    scan::{ScannableBlock, Timelocked},
    Scanner,
};

/// One block whose sole transaction pays one output to `wallet`, with the
/// real `0x07` entry the production writer would publish.
fn honest_block(wallet: &BenchWalletKeys) -> ScannableBlock {
    let spend_pub = wallet.view_pair.spend().compress().to_bytes();
    scannable_block_for_recipient(
        1,
        &wallet.wallet_kem_pk,
        &spend_pub,
        &BENCH_CLAIM_ANCHOR,
        &fresh_tx_key(),
    )
}

/// Rewrite the transaction's `0x07` field through `f` (or drop it when `f`
/// returns `None`), re-serializing through the production writer.
fn rewrite_leaf_field(block: &mut ScannableBlock, f: impl FnOnce(Vec<u8>) -> Option<Vec<u8>>) {
    let tx = &mut block.transactions[0];
    let extra = Extra::read(&mut tx.tx().prefix.extra.as_slice()).expect("fixture extra parses");
    let mut fields = extra.0;
    let pos = fields
        .iter()
        .position(|field| matches!(field, ExtraField::PqcLeafEntries(_)))
        .expect("fixture publishes a 0x07 field");
    let ExtraField::PqcLeafEntries(blob) = fields.remove(pos) else {
        unreachable!("position found a PqcLeafEntries field")
    };
    if let Some(new_blob) = f(blob) {
        fields.insert(pos, ExtraField::PqcLeafEntries(new_blob));
    }
    tx.modify(|tx| tx.prefix.extra = Extra(fields).serialize());
}

/// Consumes the wallet: `ViewPair` is wipe-on-drop and not `Clone`, and the
/// scanner takes it by value.
fn scan(wallet: BenchWalletKeys, block: ScannableBlock) -> Timelocked {
    scan_under(wallet, block, BENCH_CLAIM_ANCHOR)
}

/// [`scan`] with a scanner that derives each record over `anchor`.
fn scan_under(wallet: BenchWalletKeys, block: ScannableBlock, anchor: ClaimAnchor) -> Timelocked {
    let BenchWalletKeys {
        view_pair,
        spend_secret,
        wallet_kem_pk: _,
    } = wallet;
    let mut scanner = Scanner::new(view_pair, spend_secret, anchor);
    scanner.scan(block).expect("scan succeeds")
}

/// The scan's verdict on one output: why it can never be spent, and
/// whether it is marked to be moved.
type Verdict = (Option<UnspendableReason>, bool);

/// Owned and spendable, not marked.
const OWNED: Verdict = (None, false);
/// Owned and spendable, marked to be moved (§12.5).
const MARKED: Verdict = (None, true);

fn scan_one(wallet: BenchWalletKeys, block: ScannableBlock) -> Verdict {
    one_verdict(scan(wallet, block))
}

fn one_verdict(scanned: Timelocked) -> Verdict {
    let outputs = scanned.into_inner();
    assert_eq!(
        outputs.len(),
        1,
        "the output is the wallet's in every variant"
    );
    (outputs[0].unspendable(), outputs[0].record_differs())
}

/// Whether `td` is spendable at a tip where maturity is not the question.
fn spendable_at_far_tip(
    td: &shekyl_engine_state::TransferDetails,
    locks: &InFlightSpendLocks,
) -> bool {
    shekyl_engine_state::with_spend_rule!(
        shekyl_engine_state::SpendHorizon::at_tip(
            shekyl_types::BlockHeight::from_raw(u64::MAX),
            shekyl_engine_state::MIN_REORG_DEPTH,
        ),
        |rule| td.is_spendable(rule, locks)
    )
}

fn no_locks() -> InFlightSpendLocks {
    SendJournalBlock::empty().spend_locks()
}

#[test]
fn honest_entry_is_spendable() {
    let wallet = make_bench_wallet();
    let block = honest_block(&wallet);
    assert_eq!(scan_one(wallet, block), OWNED);
}

/// The scanner's anchor reaches the record it derives: the honest block,
/// scanned by a scanner holding another anchor, reads as a record that
/// differs beside the same point, as a flipped record byte does.
#[test]
fn a_scanner_with_another_anchor_reads_the_record_as_differing() {
    let wallet = make_bench_wallet();
    let block = honest_block(&wallet);
    let mut other = *BENCH_CLAIM_ANCHOR.as_bytes();
    other[0] ^= 0x01;
    assert_eq!(
        one_verdict(scan_under(
            wallet,
            block,
            ClaimAnchor::from_wire_unverified(other)
        )),
        MARKED
    );
}

#[test]
fn another_record_is_owned_and_marked_to_be_moved() {
    let wallet = make_bench_wallet();
    let mut block = honest_block(&wallet);
    rewrite_leaf_field(&mut block, |mut blob| {
        // Flip one byte of the record half; the point half stays admissible
        // so consensus would still carry this transaction.
        blob[63] ^= 0x01;
        Some(blob)
    });
    assert_eq!(scan_one(wallet, block), MARKED);
}

#[test]
fn tampered_point_is_received_but_unspendable() {
    let wallet = make_bench_wallet();
    let mut block = honest_block(&wallet);
    rewrite_leaf_field(&mut block, |mut blob| {
        // A different (valid) point in the `CM` half: the basepoint.
        blob[..32].copy_from_slice(
            &curve25519_dalek::constants::ED25519_BASEPOINT_POINT
                .compress()
                .to_bytes(),
        );
        Some(blob)
    });
    assert_eq!(
        scan_one(wallet, block),
        (Some(UnspendableReason::PqcLeafMismatch), false)
    );
}

#[test]
fn absent_entry_is_received_but_unspendable() {
    let wallet = make_bench_wallet();
    let mut block = honest_block(&wallet);
    rewrite_leaf_field(&mut block, |_| None);
    assert_eq!(
        scan_one(wallet, block),
        (Some(UnspendableReason::PqcLeafEntryAbsent), false)
    );
}

#[test]
fn short_entry_is_received_but_unspendable() {
    let wallet = make_bench_wallet();
    let mut block = honest_block(&wallet);
    rewrite_leaf_field(&mut block, |blob| Some(blob[..32].to_vec()));
    assert_eq!(
        scan_one(wallet, block),
        (Some(UnspendableReason::PqcLeafEntryAbsent), false)
    );
}

/// Another point's verdict lands on the persisted row and governs
/// spendability and the balance projection: retained (in `total`, its
/// transaction named), never spendable.
#[test]
fn verdict_reaches_the_ledger_row_and_the_balance() {
    let wallet = make_bench_wallet();
    let mut block = honest_block(&wallet);
    rewrite_leaf_field(&mut block, |mut blob| {
        // A byte of the point: another record is owned (below).
        blob[..32].copy_from_slice(
            &curve25519_dalek::constants::ED25519_BASEPOINT_POINT
                .compress()
                .to_bytes(),
        );
        Some(blob)
    });
    let sender_tx_hash = block.block.transaction_hashes[0];
    let outputs = scan(wallet, block);

    let mut ledger = LedgerBlock::empty();
    let mut indexes = LedgerIndexes::default();
    indexes.process_scanned_outputs(
        &mut ledger,
        shekyl_types::BlockHeight::from_raw(7),
        shekyl_types::BlockHash::from_bytes([0x22u8; 32]),
        outputs,
    );
    assert_eq!(ledger.transfers.len(), 1);
    let td = &ledger.transfers[0];
    assert_eq!(td.unspendable(), Some(UnspendableReason::PqcLeafMismatch));
    assert_eq!(
        td.tx_hash, sender_tx_hash,
        "the row names the sender's transaction (rule 82)"
    );
    assert!(!spendable_at_far_tip(td, &no_locks()));

    let amount = td.amount();
    let summary = BalanceSummary::compute_all_served(
        &ledger.transfers,
        shekyl_engine_state::SpendHorizon::at_tip(
            shekyl_types::BlockHeight::from_raw(u64::MAX),
            shekyl_engine_state::MIN_REORG_DEPTH,
        ),
        &shekyl_engine_state::SendJournalBlock::empty(),
    );
    assert_eq!(summary.unspendable, amount, "beside the balance");
    assert_eq!(summary.balance(), AtomicUnits::ZERO, "never in it");
    assert_eq!(summary.spendable, AtomicUnits::ZERO);
}

/// Another record's mark lands on the persisted row: the output is owned,
/// spendable and in the balance, and marked to be moved (§12.5).
/// Red edit: drop the `record_differs` line from `take_leaf`.
#[test]
fn a_marked_output_reaches_the_ledger_row_spendable_and_in_the_balance() {
    let wallet = make_bench_wallet();
    let mut block = honest_block(&wallet);
    rewrite_leaf_field(&mut block, |mut blob| {
        blob[63] ^= 0x01;
        Some(blob)
    });
    let outputs = scan(wallet, block);

    let mut ledger = LedgerBlock::empty();
    let mut indexes = LedgerIndexes::default();
    indexes.process_scanned_outputs(
        &mut ledger,
        shekyl_types::BlockHeight::from_raw(7),
        shekyl_types::BlockHash::from_bytes([0x22u8; 32]),
        outputs,
    );
    assert_eq!(ledger.transfers.len(), 1);
    let td = &ledger.transfers[0];
    assert_eq!(td.unspendable(), None);
    assert!(td.record_differs());
    assert!(spendable_at_far_tip(td, &no_locks()));
    let horizon = shekyl_engine_state::SpendHorizon::at_tip(
        shekyl_types::BlockHeight::from_raw(u64::MAX),
        shekyl_engine_state::MIN_REORG_DEPTH,
    );

    let amount = td.amount();
    let summary = BalanceSummary::compute_all_served(
        &ledger.transfers,
        horizon,
        &shekyl_engine_state::SendJournalBlock::empty(),
    );
    assert_eq!(summary.unspendable, AtomicUnits::ZERO);
    assert_eq!(summary.balance(), amount, "counted (§12.5)");
}
