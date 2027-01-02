// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `C11`, final zero: whether a persona's zero bond reading is final in the
//! wallet's own chain (`STAKE_LIFECYCLE.md` §6.0; `SL-D13`).
//!
//! A claim round and a release round hand the owner the persona's bond
//! record as they read it, with the block the reading rests on. The owner
//! keeps the earliest zero reading its chain still holds, and the tick
//! carries the wallet ledger's verified height and reorg window. The
//! reading is final once its block has the session's reorg depth on top of
//! it; a reorg that replaced the block drops it. The tick carries no
//! conclusion about it (Rick, 2027-01-01).

use shekyl_types::BlockCount;

use super::super::daemon::synced_chain_facts::ChainAnchor;
use super::super::refresh::LedgerSnapshot;

/// Where a zero reading stands in the wallet's own chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SlashDepth {
    /// The block the zero record was read at is in the wallet's chain with
    /// the reorg depth or more on top of it: no reorg the wallet tolerates
    /// can bring the bond back.
    Final,
    /// Not that deep yet, or the wallet has not reached the block.
    Waiting,
    /// The wallet's chain holds another block at that height: a reorg
    /// replaced the block the zero was read at, so the reading is void.
    Replaced,
}

/// How deep `seen`, the block a zero bond record was read at, sits in the
/// wallet's chain, against `depth`, the session's `max_reorg_depth`.
///
/// The wallet's chain is its ledger: the tip it has ingested and the hashes
/// of its reorg window. A block below that window is older than any reorg the
/// wallet follows, so it counts as final once it is `depth` deep; a block the
/// window should hold and does not is a wait, never a finding.
pub(crate) fn slash_depth(
    seen: ChainAnchor,
    ledger: &LedgerSnapshot,
    depth: BlockCount,
) -> SlashDepth {
    let Some(tip) = ledger.synced_height else {
        return SlashDepth::Waiting;
    };
    let deep = tip
        .to_raw()
        .checked_sub(seen.height.to_raw())
        .is_some_and(|above| above >= depth.to_raw());
    match ledger.block_hash_at(seen.height) {
        Some(hash) if hash != seen.hash => SlashDepth::Replaced,
        Some(_) if deep => SlashDepth::Final,
        Some(_) => SlashDepth::Waiting,
        None => {
            let below_window = ledger
                .reorg_blocks
                .blocks
                .first()
                .is_some_and(|(lowest, _)| seen.height < *lowest);
            if deep && below_window {
                SlashDepth::Final
            } else {
                SlashDepth::Waiting
            }
        }
    }
}

/// Judge a zero reading: `kept`, the earliest zero reading kept, and `at`,
/// the latest. Says which reading to keep and where it stands. A replaced
/// kept reading gives way to the latest; a latest reading the wallet's chain
/// does not hold either, read by a node on another branch, is not kept.
pub(crate) fn judge_zero(
    kept: Option<ChainAnchor>,
    at: ChainAnchor,
    ledger: &LedgerSnapshot,
    depth: BlockCount,
) -> (Option<ChainAnchor>, SlashDepth) {
    let seen = kept.unwrap_or(at);
    let mut verdict = slash_depth(seen, ledger, depth);
    let mut keep = seen;
    if verdict == SlashDepth::Replaced && seen != at {
        keep = at;
        verdict = slash_depth(at, ledger, depth);
    }
    if verdict == SlashDepth::Replaced {
        return (None, verdict);
    }
    (Some(keep), verdict)
}

#[cfg(test)]
#[path = "zero_tests.rs"]
mod tests;
