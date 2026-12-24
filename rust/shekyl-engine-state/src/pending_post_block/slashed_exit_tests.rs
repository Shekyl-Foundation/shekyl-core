// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The slashed exit's life in the block: found once, kept while its
//! persona's coins are owed or a drain is in flight, judged drained only
//! once the scan has covered the finding, and dropped once retired.

use std::collections::BTreeSet;

use shekyl_types::{BlockHeight, ChainCount, GlobalOutputIndex, PCanonicalId, PSlot};

use super::super::{PendingDrain, PendingPostBlock, PendingPostState, SealAdmission};
use super::SlashedExit;

const NOTED_AT: BlockHeight = BlockHeight::from_raw(9_000);

fn exit(byte: u8) -> SlashedExit {
    SlashedExit {
        p_slot: PSlot::from_raw(u32::from(byte)),
        persona: PCanonicalId::from_bytes([byte; 32]),
        noted_at: NOTED_AT,
    }
}

fn drain(byte: u8, gindexes: &[u64]) -> PendingDrain {
    PendingDrain {
        persona: PCanonicalId::from_bytes([byte; 32]),
        tx_bytes: vec![0xDE; 16],
        funding_gindexes: gindexes
            .iter()
            .copied()
            .map(GlobalOutputIndex::from_raw)
            .collect(),
        state: PendingPostState::Pending,
        reference_height: NOTED_AT,
        terminal: None,
    }
}

/// A persona is found once; the finding keeps the pending file, reserves
/// nothing, and survives the file's round trip.
#[test]
fn a_finding_is_saved_once_and_keeps_the_file() {
    let mut block = PendingPostBlock::empty();
    assert!(!block.has_live_entry());
    let generation = block.generation();
    assert!(block.note_slashed_exit(exit(0xA1)));
    assert!(
        !block.note_slashed_exit(exit(0xA1)),
        "a second finding changes nothing"
    );
    assert_eq!(block.slashed_exits().len(), 1);
    assert!(block.has_slashed_exit_for(&PCanonicalId::from_bytes([0xA1; 32])));
    assert!(!block.has_slashed_exit_for(&PCanonicalId::from_bytes([0xB2; 32])));
    assert!(
        block.has_live_entry(),
        "the persona's two coins are still owed"
    );
    assert_eq!(block.generation(), generation, "a finding reserves nothing");
    assert!(block.reserved_gindexes().is_empty());

    let back = PendingPostBlock::from_postcard_bytes(&block.to_postcard_bytes().expect("encode"))
        .expect("decode");
    assert_eq!(back.slashed_exits(), block.slashed_exits());
}

/// Drained only when all three hold: the scan covers the finding, the slot
/// holds none of its own coins, and no drain is in flight.
#[test]
fn drained_only_once_the_scan_covers_it_with_no_coin_and_no_drain() {
    let mut block = PendingPostBlock::empty();
    assert!(block.note_slashed_exit(exit(0xA1)));
    let slot = PSlot::from_raw(0xA1);
    let none = BTreeSet::new();
    let holding: BTreeSet<PSlot> = [slot].into();

    let drained = |b: &PendingPostBlock, coins: &BTreeSet<PSlot>, through: Option<u64>| {
        b.drained_slashed_exits(coins, through.map(BlockHeight::from_raw))
            .map(|d| (d.p_slot(), d.persona()))
            .collect::<Vec<_>>()
    };

    assert!(drained(&block, &none, None).is_empty(), "never scanned");
    assert!(
        drained(&block, &none, Some(NOTED_AT.to_raw() - 1)).is_empty(),
        "a scan short of the finding has not reached every coin"
    );
    assert!(
        drained(&block, &holding, Some(NOTED_AT.to_raw())).is_empty(),
        "its own coins are still there"
    );

    let g = block.generation();
    assert_eq!(
        block.seal_drain(drain(0xA1, &[1, 2]), ChainCount::from_raw(9_001), g),
        SealAdmission::Admit
    );
    assert!(
        drained(&block, &none, Some(NOTED_AT.to_raw())).is_empty(),
        "its drain is in flight"
    );
    assert!(block
        .remove_drain(&PCanonicalId::from_bytes([0xA1; 32]))
        .is_some());
    assert_eq!(
        drained(&block, &none, Some(NOTED_AT.to_raw())),
        vec![(slot, PCanonicalId::from_bytes([0xA1; 32]))]
    );
}

/// The retired set drops the record, and only the retired persona's.
#[test]
fn the_retired_set_drops_only_the_retired_finding() {
    let mut block = PendingPostBlock::empty();
    assert!(block.note_slashed_exit(exit(0xA1)));
    assert!(block.note_slashed_exit(exit(0xB2)));
    let retired: BTreeSet<PCanonicalId> = [PCanonicalId::from_bytes([0xA1; 32])].into();
    let dropped = block.drop_retired_slashed_exits(&retired);
    assert_eq!(dropped, vec![exit(0xA1)]);
    assert_eq!(block.slashed_exits(), &[exit(0xB2)]);
    assert!(block.drop_retired_slashed_exits(&retired).is_empty());
}
