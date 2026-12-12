// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The relay gate (`SO-D12u`, `ARCHIVAL_SETTLEMENT_WRITER.md` §18.5).
//!
//! Each test names the edit that turns it red (rule 50).

use super::*;

fn count(blocks: u64) -> ChainCount {
    ChainCount::from_raw(blocks)
}

/// A block's 2008 reaches a peer whose tip is its parent or above: a
/// count of `h` blocks holds heights `0..h`. One block further behind, its
/// section could name an epoch the peer has not opened. Red edit: gate the
/// block on the peer holding the block itself (`has_block(height)`); the
/// peer one behind then misses every new block.
#[test]
fn a_block_reaches_a_peer_at_most_one_block_behind() {
    let h = BlockHeight::from_raw(100);
    assert!(
        Relayed::Block(h).reaches(Some(count(100))),
        "tip 99, the parent"
    );
    assert!(
        Relayed::Block(h).reaches(Some(count(101))),
        "tip 100, a holder"
    );
    assert!(
        !Relayed::Block(h).reaches(Some(count(99))),
        "tip 98, two behind"
    );
}

/// A bundle's 2015 reaches only a peer that holds its block. Red edit:
/// gate it as a block; the peer whose tip is the block's parent then
/// receives a bundle whose epoch it may not have opened.
#[test]
fn a_bundle_reaches_only_a_peer_holding_its_block() {
    let h = BlockHeight::from_raw(100);
    assert!(
        Relayed::Bundle(h).reaches(Some(count(101))),
        "tip 100, the block"
    );
    assert!(
        !Relayed::Bundle(h).reaches(Some(count(100))),
        "tip 99, the parent"
    );
}

/// A session with no claim yet is sent nothing: its tip is unknown. Red
/// edit: treat no claim as reaching.
#[test]
fn a_session_with_no_claim_is_not_relayed_to() {
    let h = BlockHeight::from_raw(1);
    assert!(!Relayed::Block(h).reaches(None));
    assert!(!Relayed::Bundle(h).reaches(None));
}
