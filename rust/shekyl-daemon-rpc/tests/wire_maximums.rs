// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The wire's derived maximums equal their sources (Rick, 2026-12-26:
//! derive where a source exists, and pin it). `shekyl-rpc-types` states
//! each figure without depending on the consensus crates; this crate sees
//! both, so a source that moves turns a test here red.

use shekyl_rpc_types::wire::{archival, block, tx};
use shekyl_wire::block::MAX_BLOCK_HEADER_SIZE;
use shekyl_wire::transaction::{weight::MAX_BLOCK_TXS, MAX_OUTPUTS, MAX_TX_SIZE};
use shekyl_wire::varint::varint_len;

/// The consensus rule id a rejection names is a `CenRow` (the submit
/// engine names no other kind of row), and its maximum is the longest
/// such id the census registers.
#[test]
fn the_consensus_rule_id_maximum_is_the_censuss_longest_id() {
    let longest = shekyl_chain_rules::CenRow::ALL
        .iter()
        .map(|row| row.as_str().len())
        .max()
        .expect("the census has rows");
    assert_eq!(tx::CONSENSUS_RULE_ID_MAX, longest);
}

#[test]
fn a_transactions_maximums_are_the_consensus_caps() {
    assert_eq!(tx::TX_BODY_MAX, MAX_TX_SIZE);
    assert_eq!(tx::TX_OUTPUT_MAX, MAX_OUTPUTS);
}

/// A valid block's body is its header, its coinbase (a transaction), the
/// count's varint and a hash for each other transaction.
#[test]
fn a_blocks_maximums_are_the_consensus_caps() {
    let count = varint_len(u64::try_from(MAX_BLOCK_TXS).expect("fits"));
    assert_eq!(block::BLOCK_TX_MAX, MAX_BLOCK_TXS);
    assert_eq!(block::BLOCK_HEADER_MAX, MAX_BLOCK_HEADER_SIZE);
    assert_eq!(block::BLOCK_TX_COUNT_MAX, count);
    assert_eq!(
        block::BLOCK_BODY_MAX,
        MAX_BLOCK_HEADER_SIZE + MAX_TX_SIZE + count + MAX_BLOCK_TXS * 32
    );
}

#[test]
fn a_shards_maximum_is_the_shard_length() {
    let length = usize::try_from(shekyl_types::SHARD_LENGTH.to_raw()).expect("fits");
    assert_eq!(archival::SHARD_BODY_MAX, length);
}

/// The claim source's lists take their consensus caps: the claim window's
/// epochs, a persona's holdings, and a record's claimed epochs.
#[test]
fn a_claim_sources_maximums_are_the_consensus_caps() {
    use shekyl_types::archival::{
        MAX_CLAIMED_EPOCH_ENTRIES, MAX_CLAIM_AGE_W_EPOCHS, MAX_HOLDINGS_SHARDS,
    };
    let window = usize::try_from(MAX_CLAIM_AGE_W_EPOCHS).expect("fits");
    assert_eq!(archival::CLAIM_EPOCH_MAX, window);
    assert_eq!(archival::CLAIM_SHARD_MAX, MAX_HOLDINGS_SHARDS);
    assert_eq!(archival::CLAIMED_EPOCH_MAX, MAX_CLAIMED_EPOCH_ENTRIES);
}
