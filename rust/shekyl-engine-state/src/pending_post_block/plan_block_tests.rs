// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The stake rows as the file holds them: their round trip, what keeps the
//! file, which saved ending a live row hides, and a funding send's fate.
//! Lives beside `plan.rs`.

use shekyl_types::{
    BlockCount, BlockHeight, ChainCount, GlobalOutputIndex, PCanonicalId, PSlot, TxHash,
};

use super::super::{
    OutcomeKind, PendingBondPost, PendingDrain, PendingPostBlock, PendingPostParts,
    PendingPostState, RecordKind, StakingOutcome, StakingOutcomes, UnfundedStake,
};
use super::{EndedPlan, EntryGap, FundingFate, PendingBondPlan, PlanEnding, PlannedPosture};
use crate::{SendDestination, SendEndRule, SendInputRef, SendRecipient, SendRecord, SendState};
use shekyl_units::AtomicUnits;

/// The reference every test post is built at.
const TEST_REFERENCE: BlockHeight = BlockHeight::from_raw(5_000);

fn post(persona_byte: u8, gindexes: &[u64]) -> PendingBondPost {
    PendingBondPost {
        wait: None,
        p_slot: PSlot::from_raw(0),
        persona: PCanonicalId::from_bytes([persona_byte; 32]),
        tx_bytes: vec![0xAB; 16],
        posture: PlannedPosture::SupportCompleteTree,
        due: ChainCount::from_raw(1_000),
        funded_through: BlockHeight::from_raw(1_000),
        funding_gindexes: gindexes
            .iter()
            .copied()
            .map(GlobalOutputIndex::from_raw)
            .collect(),
        state: PendingPostState::Pending,
        reference_height: TEST_REFERENCE,
        terminal: None,
    }
}

fn drain(persona_byte: u8, funding_gindexes: &[u64]) -> PendingDrain {
    PendingDrain {
        persona: PCanonicalId::from_bytes([persona_byte; 32]),
        tx_bytes: vec![0xDE; 16],
        funding_gindexes: funding_gindexes
            .iter()
            .copied()
            .map(GlobalOutputIndex::from_raw)
            .collect(),
        state: PendingPostState::Pending,
        reference_height: TEST_REFERENCE,
        terminal: None,
    }
}

// ---- BD-Q3: the plan, its signing, and how it ends (v15) ----

fn plan(persona_byte: u8, gindexes: &[u64]) -> PendingBondPlan {
    PendingBondPlan {
        p_slot: PSlot::from_raw(u32::from(persona_byte)),
        persona: PCanonicalId::from_bytes([persona_byte; 32]),
        posture: PlannedPosture::SupportCompleteTree,
        draw: BlockCount::from_raw(37),
        planned_at: ChainCount::from_raw(1_000),
        funding_tx: funding_tx(persona_byte),
        funding_gindexes: gindexes
            .iter()
            .copied()
            .map(GlobalOutputIndex::from_raw)
            .collect(),
        funded_through: BlockHeight::from_raw(1_000),
        wait: None,
        entry_gap: None,
        admission: None,
    }
}

fn funding_tx(persona_byte: u8) -> TxHash {
    TxHash::from_bytes([persona_byte ^ 0xFF; 32])
}

/// The stake `persona_byte` asked for, its shards still being gathered.
fn unfunded(persona_byte: u8) -> UnfundedStake {
    UnfundedStake {
        p_slot: PSlot::from_raw(u32::from(persona_byte)),
        persona: PCanonicalId::from_bytes([persona_byte; 32]),
        posture: PlannedPosture::SupportCompleteTree,
        amount: AtomicUnits::from_raw(1_000),
        admissible_from: None,
    }
}

/// `persona_byte`'s plan, withdrawn over `funding`; `awaiting` when its
/// funding send was not found before it ended.
fn withdrawn(persona_byte: u8, funding: &[u64], awaiting: bool) -> EndedPlan {
    EndedPlan {
        p_slot: PSlot::from_raw(u32::from(persona_byte)),
        persona: PCanonicalId::from_bytes([persona_byte; 32]),
        ending: PlanEnding::Withdrawn,
        funding_gindexes: funding
            .iter()
            .copied()
            .map(GlobalOutputIndex::from_raw)
            .collect(),
        funded_through: BlockHeight::from_raw(1_000),
        awaiting_funding: awaiting.then(|| funding_tx(persona_byte)),
    }
}

const AT: BlockHeight = BlockHeight::from_raw(2_000);

/// How `persona_byte`'s record of `kind` ended, as the endings file holds it.
fn ending(kind: RecordKind, persona_byte: u8, outcome: OutcomeKind) -> StakingOutcome {
    StakingOutcome {
        kind,
        persona: PCanonicalId::from_bytes([persona_byte; 32]),
        outcome,
        at_height: AT,
        sent: false,
    }
}

/// A block round-trips with an unfunded stake, a plan, a plan waiting for
/// its funding, a post, an ended plan and an ended plan still waiting for
/// its funding, and a plan's gap after another's stop.
#[test]
fn a_block_round_trips_every_stake_stage() {
    let mut gapped = plan(0xA6, &[6]);
    gapped.entry_gap = Some(EntryGap::Until(ChainCount::from_raw(1_234)));
    let mut awaiting = plan(0xA7, &[7]);
    awaiting.entry_gap = Some(EntryGap::AwaitingDrop);
    let block = PendingPostBlock::from_parts(PendingPostParts {
        unfunded: Some(unfunded(0xA8)),
        plans: vec![gapped, awaiting, plan(0xA1, &[1]), plan(0xA4, &[])],
        posts: vec![post(0xA2, &[2])],
        ended_plans: vec![withdrawn(0xA3, &[3], false), withdrawn(0xA5, &[], true)],
        outcomes: vec![
            ending(RecordKind::Post, 0xA3, OutcomeKind::Withdrawn),
            ending(RecordKind::Post, 0xA5, OutcomeKind::Withdrawn),
        ],
        ..PendingPostParts::default()
    });
    let bytes = block.to_postcard_bytes().expect("encode");
    let back = PendingPostBlock::from_postcard_bytes(&bytes)
        .expect("decode")
        .with_endings(block.endings());
    assert_eq!(back, block);
    assert_eq!(back.version(), super::super::PENDING_POST_VERSION);
    assert_eq!(back.plans().len(), 4);
    assert_eq!(back.ended_plans().len(), 2);
}

/// The pending file is kept for a stake in any stage, an ended plan whose
/// funding is still returning included.
/// Red edit: leave `ended_plans` out of `has_live_entry`.
#[test]
fn a_stake_of_any_stage_keeps_the_pending_file() {
    let kept = |parts: PendingPostParts| PendingPostBlock::from_parts(parts).has_live_entry();
    assert!(kept(PendingPostParts {
        unfunded: Some(unfunded(0xA1)),
        ..PendingPostParts::default()
    }));
    assert!(kept(PendingPostParts {
        plans: vec![plan(0xA1, &[1])],
        ..PendingPostParts::default()
    }));
    assert!(kept(PendingPostParts {
        ended_plans: vec![withdrawn(0xA1, &[1], false)],
        ..PendingPostParts::default()
    }));
}

/// The endings file is read beside the pending file. An ending whose record
/// is still in the pending file was saved just before the record was to go,
/// and that save did not land, so it is left out: a drain, a plan, an
/// unfunded stake and a post each hide their own kind's ending. An ended
/// plan's ending is what its owner is told and stays, and so do an ending
/// of another kind, one with no record, and `spent_elsewhere` always.
/// Red edit: leave the plans out of the live rows in `with_endings`.
#[test]
fn a_saved_ending_of_a_live_row_is_left_out() {
    let pending = PendingPostBlock::from_parts(PendingPostParts {
        unfunded: Some(unfunded(0x55)),
        plans: vec![plan(0x54, &[4])],
        posts: vec![post(0x56, &[6])],
        ended_plans: vec![withdrawn(0x57, &[7], false)],
        drains: vec![drain(0x51, &[1]), drain(0x52, &[2, 3])],
        ..PendingPostParts::default()
    });
    let kept = [
        ending(RecordKind::Drain, 0x52, OutcomeKind::SpentElsewhere),
        ending(RecordKind::Drain, 0x53, OutcomeKind::Expired),
        ending(RecordKind::Claim, 0x51, OutcomeKind::Expired),
        ending(RecordKind::Post, 0x57, OutcomeKind::Withdrawn),
    ];
    let left_out = [
        ending(RecordKind::Drain, 0x51, OutcomeKind::Expired),
        ending(RecordKind::Post, 0x54, OutcomeKind::Withdrawn),
        ending(RecordKind::Post, 0x55, OutcomeKind::Cancelled),
        ending(RecordKind::Post, 0x56, OutcomeKind::Expired),
    ];
    let saved = PendingPostBlock::from_parts(PendingPostParts {
        outcomes: kept.iter().chain(&left_out).copied().collect(),
        ..PendingPostParts::default()
    })
    .endings();
    let saved = StakingOutcomes::from_postcard_bytes(&saved.to_postcard_bytes().expect("encode"))
        .expect("decode");
    let read = pending.with_endings(saved);
    assert_eq!(read.outcomes(), kept);
    assert!(read.has_live_entry());
}

// ---- SV-Q1, SV-Q2: a plan sealed before its funding is sent ----

const SYNCED: BlockHeight = BlockHeight::from_raw(2_000);
const END_RULE: SendEndRule = SendEndRule {
    max_age: BlockCount::from_raw(100),
    max_reorg_depth: BlockCount::from_raw(10),
};

fn send_row(state: SendState, reference: u64) -> SendRecord {
    SendRecord {
        signer: crate::KeySet::Principal,
        dispatched_at_height: BlockHeight::from_raw(reference),
        reference_height: BlockHeight::from_raw(reference),
        fee: 700,
        recipients: vec![SendRecipient {
            destination: SendDestination::Address("shekyl1example".to_owned()),
            amount: 7_000,
            rid: None,
        }],
        change_amount: 0,
        inputs: vec![SendInputRef {
            gindex: 11,
            amount: 7_700,
        }],
        lock_baseline: None,
        state,
        tx_bytes: None,
    }
}

/// The fate of a funding send. A confirmed row landed; any other row is
/// unfunded only once its end is final; a missing row is unfunded only when
/// no first stake could still be saving it.
#[test]
fn a_funding_send_is_unfunded_only_once_it_can_no_longer_land() {
    let ends_at = END_RULE.ends_at(BlockHeight::from_raw(1_000)).to_raw();
    assert_eq!(
        FundingFate::of(
            Some(&send_row(
                SendState::Confirmed {
                    height: BlockHeight::from_raw(1_002)
                },
                1_000
            )),
            Some(BlockHeight::from_raw(ends_at + 50)),
            END_RULE,
            true,
        ),
        FundingFate::Landed {
            height: BlockHeight::from_raw(1_002)
        }
    );
    for state in [SendState::Dispatched, SendState::TerminalRejected] {
        let row = send_row(state, 1_000);
        assert_eq!(
            FundingFate::of(
                Some(&row),
                Some(BlockHeight::from_raw(ends_at - 1)),
                END_RULE,
                true
            ),
            FundingFate::Pending,
            "{state:?} before its end is final may still land"
        );
        assert_eq!(
            FundingFate::of(
                Some(&row),
                Some(BlockHeight::from_raw(ends_at)),
                END_RULE,
                true
            ),
            FundingFate::Unfunded,
            "{state:?} past its final end can no longer land"
        );
        assert_eq!(
            FundingFate::of(Some(&row), None, END_RULE, true),
            FundingFate::Pending,
            "{state:?} with nothing scanned has no final end"
        );
    }
    assert_eq!(
        FundingFate::of(None, Some(SYNCED), END_RULE, false),
        FundingFate::Pending,
        "a missing row during a first stake may still be saved"
    );
    assert_eq!(
        FundingFate::of(None, Some(SYNCED), END_RULE, true),
        FundingFate::Unfunded
    );
}
