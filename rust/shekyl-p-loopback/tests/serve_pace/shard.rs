// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The shard both halves of the serve-pace probe agree on.
//!
//! The holder serves [`full_shard_body`]. The requester asks for
//! [`full_shard_expectation`]. Neither sends the bytes to the other:
//! both build them from this module, so two machines agree.

use std::sync::Arc;

use shekyl_p_fetch::RECEIPT_ENVELOPE_LEN;
use shekyl_p_loopback::ExpectedShard;
use shekyl_types::{ArchivalLength, ShardId, TxHash, SHARD_LENGTH};
use shekyl_wire::shard_frame::{encode_frame, rows_of, FrameTx};
use shekyl_wire::TxidParts;

/// The shard [`full_shard_body`] fills: the first, so its range starts at
/// archival length zero.
pub(crate) const FULL_SHARD_ID: u64 = 0;

/// Transactions in [`full_shard_body`].
const FULL_SHARD_TXS: u64 = 300;
/// Bytes of each transaction's `pqc_auths` segment, as one authorization.
const FULL_SHARD_PQC_AUTHS_LEN: usize = 4_000;
/// Bytes of each transaction's prunable region.
const FULL_SHARD_PRUNABLE_LEN: usize = 6_000;

// 300 transactions of 10,000 bytes of archival good are `W`, so the range
// closes at the next shard's start.
const _: () = assert!(
    FULL_SHARD_TXS * (FULL_SHARD_PQC_AUTHS_LEN as u64 + FULL_SHARD_PRUNABLE_LEN as u64)
        == SHARD_LENGTH.to_raw()
);

/// How many distinct byte values a segment uses. The modulus keeps a
/// segment from being a run of one byte, so a swap fails its row's hash.
const SEGMENT_DISTINCT: u64 = 251;

/// Transaction `index`'s two segments. Distinct per transaction and per
/// segment.
fn segments(index: u64) -> (Vec<u8>, Vec<u8>) {
    let byte = |salt: u64, i: usize| {
        let i = u64::try_from(i).expect("an offset fits u64");
        u8::try_from((index * 7 + salt + i) % SEGMENT_DISTINCT).expect("modulus fits in a byte")
    };
    let pqc_auths = (0..FULL_SHARD_PQC_AUTHS_LEN).map(|i| byte(3, i)).collect();
    let prunable = (0..FULL_SHARD_PRUNABLE_LEN).map(|i| byte(5, i)).collect();
    (pqc_auths, prunable)
}

/// Transaction `index`'s txid: any value distinct per transaction.
fn txid(index: u64) -> TxHash {
    let mut hash = [0x3c; 32];
    hash[..8].copy_from_slice(&index.to_le_bytes());
    TxHash::from_bytes(hash)
}

fn transactions() -> Vec<(Vec<u8>, Vec<u8>)> {
    (0..FULL_SHARD_TXS).map(segments).collect()
}

fn frame_tx((pqc_auths, prunable): &(Vec<u8>, Vec<u8>)) -> FrameTx<'_> {
    FrameTx {
        pqc_auth_count: 1,
        pqc_auths,
        prunable,
    }
}

/// A shard body the size a full shard is on the chain: a `shard_frame` of
/// [`FULL_SHARD_TXS`] transactions whose archival good is exactly `W`
/// (3,000,000 bytes), at [`FULL_SHARD_ID`].
#[must_use]
pub(crate) fn full_shard_body() -> Arc<[u8]> {
    let txs = transactions();
    let frame: Vec<FrameTx<'_>> = txs.iter().map(frame_tx).collect();
    Arc::from(encode_frame(&frame))
}

/// What a requester expects of [`full_shard_body`]: its 300 rows, from
/// the shard's start, closing it.
///
/// # Panics
///
/// Never: the range is a closed shard by the assertion above.
#[must_use]
pub(crate) fn full_shard_expectation() -> ExpectedShard {
    let txs = transactions();
    let rows = txs
        .iter()
        .zip(0..)
        .map(|(tx, index)| {
            let (pqc_auth_hash, prunable_hash, archival_len) = rows_of(&frame_tx(tx));
            TxidParts {
                hash: txid(index),
                pqc_auth_hash,
                prunable_hash,
                archival_len,
            }
        })
        .collect();
    ExpectedShard::new(ShardId::from_raw(FULL_SHARD_ID), ArchivalLength::ZERO, rows)
        .expect("300 rows of 10,000 bytes close shard 0")
}

#[test]
fn the_full_shard_fills_its_shard_and_its_expectation_closes_it() {
    let expected = full_shard_expectation();
    assert_eq!(expected.shard_id().to_raw(), FULL_SHARD_ID);
    assert_eq!(expected.tx_count(), FULL_SHARD_TXS);
    assert_eq!(expected.archival_len(), SHARD_LENGTH);
    let body = full_shard_body();
    let body_len = u64::try_from(body.len()).expect("the body length fits u64");
    // The version byte, the count's two-byte varint, and per transaction
    // three varints (1, 2 and 2 bytes) ahead of its 10,000 bytes.
    assert_eq!(body_len, 3_001_503);
    assert!(
        body_len + u64::try_from(RECEIPT_ENVELOPE_LEN).expect("the envelope fits u64")
            <= expected.max_response_len()
    );
}
