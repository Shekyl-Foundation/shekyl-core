// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The Option E′ receive path through the scanner (`docs/PQC_MULTISIG.md`
//! §8): a 3-of-5 group's output, built by the production constructor and
//! carried in a transaction whose `extra` passes CEN-I19, is found by every
//! member's scanner and is spendable; a solo wallet does not see it; and a
//! damaged or missing `0x0D` entry leaves it received but unspendable.

use shekyl_address::Network;
use shekyl_crypto_pq::multisig_output::{construct_multisig_output, MultisigOutputData};
use shekyl_crypto_pq::TxKey;
use shekyl_engine_state::UnspendableReason;
use shekyl_wire::tx_extra::{self, KemCiphertext, MultisigEntry};
use shekyl_wire::Ct;

use crate::bench_fixtures::{make_bench_wallet, scannable_block_for_recipient};
use crate::extra::{Extra, ExtraField};
use crate::group_fixtures::{test_group, TestGroup as Group};
use crate::scan::ScannableBlock;
use crate::Scanner;
use shekyl_crypto_pq::multisig_receive::GroupReceived;
use shekyl_engine_state::group_ledger::unspendable_reason;

const AMOUNT: u64 = 7_000_000;

fn group(n: u8, m: u8) -> Group {
    test_group(Network::Testnet, n, m)
}

fn entry(out: &MultisigOutputData) -> MultisigEntry {
    MultisigEntry::new(
        0,
        out.member_kem_ciphertexts
            .iter()
            .map(|ct| KemCiphertext::from_bytes(ct.as_slice().try_into().unwrap()))
            .collect(),
        out.enc_key_hashes.clone(),
    )
    .unwrap()
}

/// A one-output block whose output pays the group, built by the production
/// constructor and carried through the production extra writer. `edit`
/// sees the `0x0D` entry list before it is written.
fn group_block(g: &Group, edit: impl FnOnce(&mut Vec<MultisigEntry>)) -> ScannableBlock {
    let tx_key = TxKey::random().expect("the OS draws a key");
    let out = construct_multisig_output(
        tx_key.output_positions(1).at(0).unwrap(),
        &g.address,
        AMOUNT,
        &g.network_id(),
    )
    .unwrap();
    let mut entries = vec![entry(&out)];
    edit(&mut entries);

    // Start from a conforming one-output block and put the group's output
    // in its place.
    let other = make_bench_wallet();
    let spend = other.view_pair.spend().compress().to_bytes();
    let mut block = scannable_block_for_recipient(
        1,
        &other.wallet_kem_pk,
        &spend,
        &crate::bench_fixtures::BENCH_CLAIM_ANCHOR,
        &tx_key,
    );
    let mut kem = out.kem_ciphertext_x25519.to_vec();
    kem.extend_from_slice(&out.kem_ciphertext_ml_kem);
    let mut extra = Extra::for_hybrid_transfer(tx_key.public(), [kem]);
    extra.push_pqc_leaf_entries(out.pqc_leaf.entry_bytes().to_vec());
    extra.push_pqc_multisig(entries);
    let extra = extra.serialize();
    block.transactions[0].modify(|tx| {
        tx.prefix.outputs[0].key = out.output_key;
        tx.prefix.outputs[0].view_tag = out.view_tag_prefilter;
        tx.prefix.extra = extra;
        let Ct::Fcmp { base, .. } = &mut tx.ct else {
            unreachable!("the fixture is an FCMP++ spend")
        };
        base.commitments[0] = out.commitment;
        base.enc_amounts[0] = out.enc_amount_wire().to_bytes();
        base.enc_labels[0] = out.enc_label_wire().to_bytes();
    });
    block
}

/// Scan `block` as member `i`: the one output it finds, as the reason the
/// member's receive refused it, or `None` for a coin.
fn scan_one(g: &Group, i: u8, block: ScannableBlock) -> Option<UnspendableReason> {
    let found = g.member_scanner(i).scan(block).unwrap().into_inner();
    assert_eq!(found.len(), 1, "member {i} finds the group's output");
    match found[0].received() {
        GroupReceived::Coin(receipt) => {
            assert_eq!(receipt.amount(), AMOUNT);
            None
        }
        GroupReceived::Refused(refusal) => {
            assert_eq!(refusal.amount(), AMOUNT);
            Some(unspendable_reason(refusal.reason()))
        }
    }
}

/// The slice's receive gate: the extra passes CEN-I19 (with its `0x0D`
/// clause), and all five members of a 3-of-5 find the output spendable.
#[test]
fn every_member_of_a_three_of_five_finds_the_output_spendable() {
    let g = group(5, 3);
    let block = group_block(&g, |_| {});
    let tx = block.transactions[0].tx();
    let fields = tx_extra::parse(&tx.prefix.extra).unwrap();
    tx_extra::check_pqc_field_shape_of(&fields, tx.prefix.outputs.len())
        .expect("the multisig output's extra passes CEN-I19");
    for i in 0..5 {
        assert_eq!(scan_one(&g, i, block.clone()), None, "member {i}");
    }
}

/// A solo wallet does not see a group's output.
#[test]
fn a_solo_wallet_does_not_see_the_group_output() {
    let g = group(3, 2);
    let block = group_block(&g, |_| {});
    let wallet = make_bench_wallet();
    let found = Scanner::new(
        wallet.view_pair,
        wallet.spend_secret,
        crate::bench_fixtures::BENCH_CLAIM_ANCHOR,
    )
    .scan(block)
    .unwrap()
    .into_inner();
    assert!(found.is_empty());
}

/// A damaged entry or a missing one: the output is still found (the group
/// owns it and sees the amount), and it is received but unspendable.
#[test]
fn a_damaged_or_missing_entry_is_received_but_unspendable() {
    let g = group(3, 2);
    let damaged = group_block(&g, |entries| {
        let e = &entries[0];
        let mut hashes = e.enc_key_hashes().to_vec();
        hashes[0] ^= 1;
        entries[0] = MultisigEntry::new(e.out_idx(), e.member_cts().to_vec(), hashes).unwrap();
    });
    assert_eq!(
        scan_one(&g, 0, damaged),
        Some(UnspendableReason::MultisigHashesUndecryptable)
    );

    let missing = group_block(&g, Vec::clear);
    assert!(
        !tx_extra::parse(&missing.transactions[0].tx().prefix.extra)
            .unwrap()
            .iter()
            .any(|f| matches!(f, tx_extra::TxExtraField::PqcMultisig(_))),
        "an empty entry list writes no 0x0D field"
    );
    assert_eq!(
        scan_one(&g, 1, missing),
        Some(UnspendableReason::MultisigEntryAbsent)
    );
}

/// The extra view hands the scanner the entry for the right output.
#[test]
fn the_extra_view_finds_the_entry_by_output_index() {
    let g = group(2, 2);
    let block = group_block(&g, |_| {});
    let extra = Extra::read(&mut block.transactions[0].tx().prefix.extra.as_slice()).unwrap();
    assert!(extra.pqc_multisig_entry(0).is_some());
    assert!(extra.pqc_multisig_entry(1).is_none());
    assert!(extra
        .0
        .iter()
        .any(|f| matches!(f, ExtraField::PqcMultisig(e) if e.len() == 1)));
}
