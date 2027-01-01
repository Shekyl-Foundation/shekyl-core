// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The zero reading's depth, moved here with its judgment from the stopped
//! release leg.

use shekyl_types::{BlockCount, BlockHeight};

use super::*;

fn hash(b: u8) -> shekyl_types::BlockHash {
    shekyl_types::BlockHash::from_bytes([b; 32])
}

fn anchor(height: u64, b: u8) -> ChainAnchor {
    ChainAnchor {
        height: BlockHeight::from_raw(height),
        hash: hash(b),
    }
}

/// A wallet synced to `tip` whose reorg window holds `blocks`.
fn ledger(tip: u64, blocks: &[(u64, u8)]) -> LedgerSnapshot {
    LedgerSnapshot {
        synced_height: Some(BlockHeight::from_raw(tip)),
        reorg_blocks: shekyl_engine_state::ReorgBlocks {
            blocks: blocks
                .iter()
                .map(|&(h, b)| (BlockHeight::from_raw(h), hash(b)))
                .collect(),
        },
    }
}

/// The window of a wallet at `tip`, every block hashed `b`.
fn window(from: u64, tip: u64, b: u8) -> Vec<(u64, u8)> {
    (from..=tip).map(|h| (h, b)).collect()
}

const DEPTH: BlockCount = shekyl_engine_state::MIN_REORG_DEPTH;

/// The slash is final once the block its zero was read at has the wallet's
/// reorg depth on top of it, and not one block sooner. Red edit: compare with
/// `>` instead of `>=`, and the drain waits one block past the depth.
#[test]
fn the_slash_is_final_at_the_reorg_depth() {
    let seen = anchor(100, 1);
    let depth = DEPTH.to_raw();
    let at = |tip| slash_depth(seen, &ledger(tip, &window(90, tip, 1)), DEPTH);
    assert_eq!(at(100), SlashDepth::Waiting, "read at the tip");
    assert_eq!(at(100 + depth - 1), SlashDepth::Waiting, "one block short");
    assert_eq!(at(100 + depth), SlashDepth::Final, "at the depth");
    assert_eq!(
        slash_depth(seen, &ledger(99, &window(90, 99, 1)), DEPTH),
        SlashDepth::Waiting,
        "the wallet has not reached the block"
    );
    assert_eq!(
        slash_depth(
            seen,
            &LedgerSnapshot {
                synced_height: None,
                reorg_blocks: shekyl_engine_state::ReorgBlocks::default(),
            },
            DEPTH
        ),
        SlashDepth::Waiting,
        "a wallet that scanned nothing"
    );
}

/// A session that raised its reorg depth waits that depth: the depth is the
/// one the wallet treats transfers as final at, never the default. Red edit:
/// read `WalletSafetyConstants::DEFAULTS` in place of the session's depth,
/// and a raised wallet drains at the default's depth.
#[test]
fn a_raised_reorg_depth_is_waited_for() {
    let seen = anchor(100, 1);
    let raised = BlockCount::from_raw(DEPTH.to_raw() + 20);
    let tip = 100 + DEPTH.to_raw();
    assert_eq!(
        slash_depth(seen, &ledger(tip, &window(90, tip, 1)), raised),
        SlashDepth::Waiting
    );
    let tip = 100 + raised.to_raw();
    assert_eq!(
        slash_depth(seen, &ledger(tip, &window(90, tip, 1)), raised),
        SlashDepth::Final
    );
}

/// A block below the reorg window is older than any reorg the wallet follows,
/// so it is final once deep enough; a block the window should hold and does
/// not is a wait, never a finding. Red edit: treat a missing hash as final,
/// and a wallet whose window has a hole drains on a reading it cannot check.
#[test]
fn a_reading_the_window_cannot_check_is_final_only_below_it() {
    let seen = anchor(100, 1);
    assert_eq!(
        slash_depth(seen, &ledger(500, &window(300, 500, 1)), DEPTH),
        SlashDepth::Final,
        "below the window"
    );
    let mut holed = window(90, 200, 1);
    holed.retain(|&(h, _)| h != 100);
    assert_eq!(
        slash_depth(seen, &ledger(200, &holed), DEPTH),
        SlashDepth::Waiting,
        "a hole in the window"
    );
}

/// A reorg shallower than the depth replaces the block the zero was read at:
/// the reading is void, no finding is saved at the old depth, and the
/// persona's next reading starts the wait again. Had the reorg brought the
/// bond back, the next exit attempt would release it as usual, since the leg
/// reads the record again on every advance. Red edit: keep the first reading
/// when the hashes differ, and a slash a reorg reverted is final at its old
/// depth.
#[test]
fn a_reorg_shallower_than_the_depth_voids_the_reading() {
    let first = anchor(100, 1);
    let (kept, verdict) = judge_zero(None, first, &ledger(104, &window(90, 104, 1)), DEPTH);
    assert_eq!(verdict, SlashDepth::Waiting);
    assert_eq!(kept, Some(first));
    // Blocks 98 on were replaced (hash 2), so the zero at block 100 of the
    // old branch is not in the chain; the new branch's record reads zero at
    // its tip, 105.
    let mut replaced = window(90, 97, 1);
    replaced.extend(window(98, 100 + DEPTH.to_raw(), 2));
    let tip = 100 + DEPTH.to_raw();
    let (kept, verdict) = judge_zero(kept, anchor(105, 2), &ledger(tip, &replaced), DEPTH);
    assert_eq!(
        verdict,
        SlashDepth::Waiting,
        "the old reading would have been final here"
    );
    assert_eq!(kept, Some(anchor(105, 2)));
    // A latest reading the chain does not hold either is not kept.
    assert_eq!(
        judge_zero(Some(first), anchor(99, 3), &ledger(tip, &replaced), DEPTH),
        (None, SlashDepth::Replaced)
    );
}

/// The earliest reading the chain still holds is kept, so the wait runs from
/// the first block the zero was seen at, not from each later reading. Red
/// edit: overwrite the reading with each fire's, and the wait never ends while
/// the leg keeps reading at the tip.
#[test]
fn the_earliest_reading_is_kept() {
    let tip = 100 + DEPTH.to_raw();
    let chain = ledger(tip, &window(90, tip, 1));
    assert_eq!(
        judge_zero(None, anchor(100, 1), &chain, DEPTH),
        (Some(anchor(100, 1)), SlashDepth::Final)
    );
    assert_eq!(
        judge_zero(Some(anchor(100, 1)), anchor(tip, 1), &chain, DEPTH),
        (Some(anchor(100, 1)), SlashDepth::Final),
        "a later reading does not restart the wait"
    );
}
