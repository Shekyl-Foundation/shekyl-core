// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Whose output it is, through the scanner: a solo wallet finds an output
//! paid to its primary address, and does not find one paid to another
//! wallet's keys or to a spend point derived from its own (FA-2: V3.0
//! claims the primary address only).

use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::Scalar;
use shekyl_crypto_pq::output_claim::output_spend_offset_scalar;

use crate::bench_fixtures::{
    fresh_tx_key, make_bench_wallet, scannable_block_for_recipient, BenchWalletKeys,
    BENCH_CLAIM_ANCHOR,
};
use crate::scan::ScannableBlock;
use crate::Scanner;

/// First claim index past the primary. V3.0 claims only index 0
/// (`PRIMARY_CLAIM_INDEX_LE` in `shekyl_crypto_pq::output_claim`).
const NON_PRIMARY_CLAIM_INDEX: u32 = 1;

/// How many outputs `wallet`'s scanner finds in each block, in order.
/// Consumes the wallet: `ViewPair` is wipe-on-drop and not `Clone`, and the
/// scanner takes it by value.
fn found_in(wallet: BenchWalletKeys, blocks: Vec<ScannableBlock>) -> Vec<usize> {
    let BenchWalletKeys {
        view_pair,
        spend_secret,
        wallet_kem_pk: _,
    } = wallet;
    let mut scanner = Scanner::new(view_pair, spend_secret, BENCH_CLAIM_ANCHOR);
    blocks
        .into_iter()
        .map(|block| {
            scanner
                .scan(block)
                .expect("scan succeeds")
                .into_inner()
                .len()
        })
        .collect()
}

/// An output paid to `D + m_1·G` is not the wallet's, while one paid to
/// bare `D` in the same scan is: the wallet's own KEM key opens both, and
/// the recovered spend key decides.
#[test]
fn an_output_paid_to_a_derived_spend_point_is_not_this_wallets() {
    let wallet = make_bench_wallet();
    let primary = wallet.view_pair.spend();
    // `make_bench_wallet` fixes the view scalar at these bytes; the offset
    // is the one that scalar gives for the first non-primary claim index.
    let view_scalar = Scalar::from_bytes_mod_order([0x07u8; 32]);
    let offset = output_spend_offset_scalar(&view_scalar, &NON_PRIMARY_CLAIM_INDEX.to_le_bytes());
    let derived = (primary + (&offset * ED25519_BASEPOINT_TABLE))
        .compress()
        .to_bytes();
    assert_ne!(derived, primary.compress().to_bytes());

    let to_primary = scannable_block_for_recipient(
        1,
        &wallet.wallet_kem_pk,
        &primary.compress().to_bytes(),
        &BENCH_CLAIM_ANCHOR,
        &fresh_tx_key(),
    );
    let to_derived = scannable_block_for_recipient(
        1,
        &wallet.wallet_kem_pk,
        &derived,
        &BENCH_CLAIM_ANCHOR,
        &fresh_tx_key(),
    );

    assert_eq!(found_in(wallet, vec![to_primary, to_derived]), [1, 0]);
}

/// An output paid to another wallet's keys is not found, while the
/// wallet's own in the same scan is.
#[test]
fn an_output_paid_to_another_wallet_is_not_found() {
    let wallet = make_bench_wallet();
    let other = make_bench_wallet();
    let spend = wallet.view_pair.spend().compress().to_bytes();

    let to_wallet = scannable_block_for_recipient(
        1,
        &wallet.wallet_kem_pk,
        &spend,
        &BENCH_CLAIM_ANCHOR,
        &fresh_tx_key(),
    );
    let to_other = scannable_block_for_recipient(
        1,
        &other.wallet_kem_pk,
        &other.view_pair.spend().compress().to_bytes(),
        &BENCH_CLAIM_ANCHOR,
        &fresh_tx_key(),
    );

    assert_eq!(found_in(wallet, vec![to_wallet, to_other]), [1, 0]);
}
