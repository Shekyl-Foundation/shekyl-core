// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The chain the KAT fixtures' blocks are ingested as.
//!
//! The fixtures carry leaves and heights, not block hashes, and the tree
//! records the hash of every block it ingests and checks each block's parent
//! against it. These blocks name a synthetic chain: one hash per height,
//! each block naming the one below as its parent.

use shekyl_curve_tree::{BlockHash, BlockHeight, BlockLeaves, TxLeafInputs};
use shekyl_types::BlockCount;

/// The byte the synthetic hashes are filled with above the height, so none
/// is `BlockHash::NULL`.
const CHAIN_HASH_FILL: u8 = 0xC7;

/// The synthetic chain's hash at `height`.
fn chain_hash(height: BlockHeight) -> BlockHash {
    let mut bytes = [CHAIN_HASH_FILL; 32];
    bytes[..8].copy_from_slice(&height.to_raw().to_le_bytes());
    BlockHash::from_bytes(bytes)
}

/// `txs` as the synthetic chain's block at `height`.
pub fn chain_block<'a>(height: BlockHeight, txs: &'a [TxLeafInputs<'a>]) -> BlockLeaves<'a> {
    BlockLeaves {
        height,
        hash: chain_hash(height),
        previous: height.checked_sub_count(BlockCount::ONE).map(chain_hash),
        txs,
    }
}
