// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The slashed exit as the file holds it. When it is found, drained and
//! dropped is the stake lifecycle owner's, tested there.

use shekyl_types::{BlockHeight, PCanonicalId, PSlot};

use super::super::{PendingPostBlock, PendingPostParts};
use super::SlashedExit;

const NOTED_AT: BlockHeight = BlockHeight::from_raw(9_000);

fn exit(byte: u8) -> SlashedExit {
    SlashedExit {
        p_slot: PSlot::from_raw(u32::from(byte)),
        persona: PCanonicalId::from_bytes([byte; 32]),
        noted_at: NOTED_AT,
    }
}

/// The finding names its persona and no other, keeps the pending file
/// while the persona's two coins are owed, and survives the file's round
/// trip.
/// Red edit: leave `slashed_exits` out of `has_live_entry`.
#[test]
fn a_finding_names_its_persona_and_keeps_the_file() {
    assert!(!PendingPostBlock::empty().has_live_entry());
    let block = PendingPostBlock::from_parts(PendingPostParts {
        slashed_exits: vec![exit(0xA1)],
        ..PendingPostParts::default()
    });
    assert!(block.has_slashed_exit_for(&PCanonicalId::from_bytes([0xA1; 32])));
    assert!(!block.has_slashed_exit_for(&PCanonicalId::from_bytes([0xB2; 32])));
    assert!(
        block.has_live_entry(),
        "the persona's two coins are still owed"
    );

    let back = PendingPostBlock::from_postcard_bytes(&block.to_postcard_bytes().expect("encode"))
        .expect("decode");
    assert_eq!(back, block);
    assert!(back.has_slashed_exit_for(&PCanonicalId::from_bytes([0xA1; 32])));
}
