// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The relay gate (`SO-D12u`, `ARCHIVAL_SETTLEMENT_WRITER.md` §18.5).
//!
//! Each test names the edit that turns it red (rule 50).

use shekyl_chain_rules::{CappedEpoch, SettlementEpochBlocks};
use shekyl_types::BlockCount;

use super::*;

fn count(blocks: u64) -> ChainCount {
    ChainCount::from_raw(blocks)
}

/// A hundred-block epoch: 100 and 200 open epochs.
fn hundred_block_epochs() -> RuleSet {
    let epoch = SettlementEpochBlocks::new(100).expect("100");
    let schedule = CappedEpoch::new(epoch, BlockCount::from_raw(50)).expect("cap inside the epoch");
    RuleSet::GENESIS.with_levers(None, schedule)
}

/// A block's 2008 reaches a peer whose tip window still holds every epoch
/// the block's section names, however far behind inside that window. A
/// claim is the count the peer last advertised, so it lags blocks mined
/// in a row. The window is the reorg cap plus the response window: here
/// 50 + 5, so a tip through 253 still names epoch 1, which block 150's
/// section names. Red edit: gate the block on the peer holding its parent
/// (`has_block(parent)`); the peer whose claim is ten blocks stale then
/// misses every block but the first of a run, and a transaction spending
/// from them is not admitted.
#[test]
fn a_block_reaches_a_peer_behind_inside_its_parents_epoch() {
    let rules = hundred_block_epochs();
    let h = BlockHeight::from_raw(150);
    for (claimed, why) in [
        (count(150), "tip 149, the parent"),
        (count(140), "tip 139, ten behind"),
        (count(101), "tip 100, the opening"),
        (
            count(254),
            "tip 253, ahead, and epoch 1 is still in the window",
        ),
    ] {
        assert!(Relayed::Block(h).reaches(Some(claimed), &rules), "{why}");
    }
}

/// A block or bundle whose section names an epoch the peer's tip window
/// has dropped is withheld. Sizes can fall at the rollover, and a tip past
/// the window (here tip 254: its oldest named height is 200, epoch 2) no
/// longer holds epoch 1. Sharing the epoch is not enough. Red edit: compare
/// epoch numbers alone; tip 254 then receives block 150.
#[test]
fn a_relay_is_withheld_once_the_peers_window_drops_its_epoch() {
    let rules = hundred_block_epochs();
    let dropped = Some(count(255));
    assert!(
        !Relayed::Block(BlockHeight::from_raw(150)).reaches(dropped, &rules),
        "block 150 names epoch 1; tip 254's window starts at epoch 2"
    );
    assert!(
        !Relayed::Bundle(BlockHeight::from_raw(150)).reaches(dropped, &rules),
        "the bundle is drawn in epoch 1, which tip 254 has dropped"
    );
}

/// A block whose section names an epoch the peer's claimed tip has not
/// opened is withheld: the peer's cap has no sizes for it. The opening
/// block itself names only the epoch before, and reaches a peer still in
/// that epoch. Red edit: drop the epoch comparison (send to every peer
/// with a claim); the block above the opening then reaches tip 99.
#[test]
fn a_block_is_withheld_from_a_peer_before_the_epoch_it_names() {
    let rules = hundred_block_epochs();
    assert!(
        !Relayed::Block(BlockHeight::from_raw(101)).reaches(Some(count(100)), &rules),
        "101 names 100, which opens epoch 1; tip 99 is in epoch 0"
    );
    assert!(
        Relayed::Block(BlockHeight::from_raw(100)).reaches(Some(count(51)), &rules),
        "the opening names only epoch 0, which tip 50 holds"
    );
}

/// A bundle's 2015 is sized from its block's epoch, so it reaches a peer
/// whose claimed tip is in that epoch or later, and not one before it.
/// Red edit: gate it on the parent's epoch, as a block; the bundle for
/// the opening then reaches tip 99, which has not opened its epoch.
#[test]
fn a_bundle_reaches_a_peer_in_its_blocks_epoch() {
    let rules = hundred_block_epochs();
    assert!(
        Relayed::Bundle(BlockHeight::from_raw(150)).reaches(Some(count(121)), &rules),
        "tip 120, the block's epoch"
    );
    assert!(
        !Relayed::Bundle(BlockHeight::from_raw(100)).reaches(Some(count(100)), &rules),
        "tip 99, before the epoch the opening's bundle names"
    );
}

/// A session with no claim yet, or a claim of no blocks, is sent nothing:
/// its tip is unknown or empty. The genesis block names no epoch, so a
/// peer that has claimed a tip is sent it. Red edit: treat no claim as
/// reaching, or withhold genesis from a claimed tip.
#[test]
fn a_session_with_no_claim_is_not_relayed_to() {
    let rules = hundred_block_epochs();
    let h = BlockHeight::from_raw(1);
    assert!(!Relayed::Block(h).reaches(None, &rules));
    assert!(!Relayed::Bundle(h).reaches(None, &rules));
    assert!(!Relayed::Block(h).reaches(Some(count(0)), &rules));
    assert!(Relayed::Block(BlockHeight::ZERO).reaches(Some(count(1)), &rules));
}

/// The count a 2008 and a 2009 state is how many blocks the chain holds:
/// none for a chain with no tip, and one more than the tip's height
/// otherwise. Zero is the empty chain's count, and a chain whose only block
/// is genesis (height zero) holds one.
///
/// Red edit: in `chain_count`, replace `Tip::connecting_height(tip)` with
/// `tip.map_or(BlockHeight::ZERO, |tip| tip.height)`. The second assertion
/// fails: a chain holding genesis states the empty chain's count.
#[test]
fn the_stated_count_is_zero_only_for_the_empty_chain() {
    assert_eq!(chain_count(None), ChainCount::ZERO);
    let tip_at = |height: u64| Tip {
        height: BlockHeight::from_raw(height),
        hash: BlockHash::from_bytes([7; 32]),
    };
    assert_eq!(chain_count(Some(&tip_at(0))), count(1));
    assert_eq!(chain_count(Some(&tip_at(41))), count(42));
}
