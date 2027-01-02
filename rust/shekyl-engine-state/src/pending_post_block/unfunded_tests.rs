// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The unfunded stake as the file holds it. Its moves are the stake
//! lifecycle owner's, tested there.

use shekyl_types::{ChainCount, PCanonicalId, PSlot};
use shekyl_units::AtomicUnits;

use super::super::{PendingPostBlock, PendingPostParts, PlannedPosture};
use super::UnfundedStake;

fn stake(byte: u8) -> UnfundedStake {
    UnfundedStake {
        p_slot: PSlot::from_raw(u32::from(byte)),
        persona: PCanonicalId::from_bytes([byte; 32]),
        posture: PlannedPosture::Market {
            shard_ids: vec![3, 8],
        },
        amount: AtomicUnits::from_raw(9_000),
        admissible_from: Some(ChainCount::from_raw(1_200)),
    }
}

/// The stake survives the file it is saved in, and the file is kept for it:
/// nothing else says the wallet is gathering its shards.
/// Red edit: leave `unfunded` out of `has_live_entry`.
#[test]
fn an_unfunded_stake_keeps_the_file_and_round_trips() {
    let block = PendingPostBlock::from_parts(PendingPostParts {
        unfunded: Some(stake(0xA1)),
        ..PendingPostParts::default()
    });
    assert!(block.has_live_entry());
    assert_eq!(block.unfunded(), Some(&stake(0xA1)));
    let bytes = block.to_postcard_bytes().expect("encode");
    let back = PendingPostBlock::from_postcard_bytes(&bytes).expect("decode");
    assert_eq!(back, block);
    assert_eq!(back.unfunded(), Some(&stake(0xA1)));
}
