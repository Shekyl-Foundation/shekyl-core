// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The plan record's transitions: sealing, signing, endings, and the stage
//! a persona's stake is in. Lives beside `plan.rs`.

use std::collections::{BTreeMap, BTreeSet};

use shekyl_types::{
    BlockCount, BlockHeight, ChainCount, GlobalOutputIndex, PCanonicalId, PSlot, TxHash,
};

use super::super::{
    OutcomeKind, PendingBondPost, PendingDrain, PendingPostBlock, PendingPostState, RecordKind,
    SealAdmission, UnfundedStake,
};
use super::{
    EntryGap, FundingFate, PendingBondPlan, PlanEnding, PlanWait, PlannedPosture, SignAdmission,
    StakeStage, UnsentEnding, Withdrawal,
};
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

fn planned(plans: &[PendingBondPlan]) -> PendingPostBlock {
    let mut block = PendingPostBlock::empty();
    for p in plans {
        assert!(block.save_unfunded(unfunded_of(p)));
        assert!(block.fund(p.clone()).is_some());
    }
    block
}

/// The unfunded stake `plan` is funded from.
fn unfunded_of(plan: &PendingBondPlan) -> UnfundedStake {
    UnfundedStake {
        p_slot: plan.p_slot,
        persona: plan.persona,
        posture: plan.posture.clone(),
        amount: AtomicUnits::from_raw(1_000),
        admissible_from: None,
    }
}

const AT: BlockHeight = BlockHeight::from_raw(2_000);

/// A plan reserves its funding from the request, and its persona holds a
/// stake in flight: a second plan or post for it refuses as live.
#[test]
fn a_plan_reserves_its_funding_and_is_its_personas_one_stake() {
    let mut block = planned(&[plan(0xA1, &[1, 2])]);
    assert_eq!(
        block.reserved_gindexes(),
        [1, 2]
            .into_iter()
            .map(GlobalOutputIndex::from_raw)
            .collect()
    );
    assert!(!block.plans().is_empty() || !block.posts().is_empty());
    let g = block.generation();
    assert!(!block.save_unfunded(unfunded_of(&plan(0xA1, &[3]))));
    assert_eq!(
        block.seal_post(post(0xA1, &[3]), g),
        SealAdmission::PersonaLive
    );
    assert_eq!(
        block.seal_post(post(0xA2, &[2]), g),
        SealAdmission::InputRaced
    );
}

/// Signing replaces the plan with the post in one mutation: the plan's
/// own reservation does not count against its post, and nothing is
/// released, so the generation does not move.
#[test]
fn signing_replaces_the_plan_and_moves_no_generation() {
    let mut block = planned(&[plan(0xA1, &[1, 2])]);
    let g = block.generation();
    let signed = post(0xA1, &[1, 2]);
    assert_eq!(block.sign_plan(signed.clone(), g), SignAdmission::Signed);
    assert!(block.plans().is_empty());
    assert_eq!(block.posts(), std::slice::from_ref(&signed));
    assert_eq!(block.generation(), g);
}

/// A plan withdrawn while its post was proved wins: the signed bytes are
/// refused, and the ending stands.
#[test]
fn a_withdrawal_during_signing_wins() {
    let mut block = planned(&[plan(0xA1, &[1])]);
    let g = block.generation();
    assert!(matches!(
        block.withdraw_plan(&PCanonicalId::from_bytes([0xA1; 32]), AT),
        Withdrawal::Withdrawn(_)
    ));
    assert_eq!(
        block.sign_plan(post(0xA1, &[1]), g),
        SignAdmission::PlanGone
    );
    assert!(block.posts().is_empty());
    assert_eq!(block.ended_plans().len(), 1);
}

/// A post's inputs taken by another record refuse the signing; a
/// release since the read refuses it as stale.
#[test]
fn signing_rechecks_other_reservations_and_the_generation() {
    let mut block = planned(&[plan(0xA1, &[1]), plan(0xA2, &[2])]);
    let g = block.generation();
    assert_eq!(
        block.sign_plan(post(0xA1, &[2]), g),
        SignAdmission::InputRaced
    );
    assert!(block
        .end_plan(
            &PCanonicalId::from_bytes([0xA2; 32]),
            UnsentEnding::Withdrawn,
            AT,
        )
        .is_some());
    assert_eq!(block.sign_plan(post(0xA1, &[1]), g), SignAdmission::Stale);
}

/// BD-Q3 Rule 1: a post never sent may be signed again; once a submit
/// was attempted it never is.
#[test]
fn a_sent_post_is_never_re_signed() {
    let mut block = planned(&[plan(0xA1, &[1])]);
    let g = block.generation();
    assert_eq!(block.sign_plan(post(0xA1, &[1]), g), SignAdmission::Signed);
    let fresh = PendingBondPost {
        wait: None,
        reference_height: BlockHeight::from_raw(5_010),
        ..post(0xA1, &[1])
    };
    assert_eq!(block.resign_post(fresh.clone(), g), SignAdmission::Signed);
    let persona = PCanonicalId::from_bytes([0xA1; 32]);
    assert!(block
        .mark_offered(RecordKind::Post, &persona, ChainCount::from_raw(5_020))
        .is_some());
    assert_eq!(block.resign_post(fresh, g), SignAdmission::AlreadySent);
}

/// A signed post refuses withdrawal (ruled 2026-11-26).
#[test]
fn a_signed_post_refuses_withdrawal() {
    let mut block = planned(&[plan(0xA1, &[1])]);
    let g = block.generation();
    assert_eq!(block.sign_plan(post(0xA1, &[1]), g), SignAdmission::Signed);
    assert_eq!(
        block.withdraw_plan(&PCanonicalId::from_bytes([0xA1; 32]), AT),
        Withdrawal::AlreadySigned
    );
    assert_eq!(block.posts().len(), 1, "the post stays");
}

/// Every ending of a plan writes its own outcome, releases the
/// reservation, and leaves an ended plan whose drain is owed; nothing was
/// sent. A sent post never ends here.
#[test]
fn every_plan_ending_writes_its_own_outcome_and_owes_a_drain() {
    for (unsent, outcome, label) in [
        (
            UnsentEnding::SpentElsewhere,
            OutcomeKind::SpentElsewhere,
            PlanEnding::SpentElsewhere,
        ),
        (
            UnsentEnding::Withdrawn,
            OutcomeKind::Withdrawn,
            PlanEnding::Withdrawn,
        ),
        (
            UnsentEnding::Unbondable,
            OutcomeKind::Unbondable,
            PlanEnding::Unbondable,
        ),
        (
            UnsentEnding::WaitedOut,
            OutcomeKind::WaitedOut,
            PlanEnding::WaitedOut,
        ),
    ] {
        let mut block = planned(&[plan(0xA1, &[1])]);
        let persona = PCanonicalId::from_bytes([0xA1; 32]);
        let g = block.generation();
        let ended = block.end_plan(&persona, unsent, AT).expect("the plan ends");
        assert_eq!(ended.ending, label);
        assert_eq!(unsent.parts(), (label, outcome));
        assert!(block.plans().is_empty() && block.reserved_gindexes().is_empty());
        assert!(block.has_ended_plan_for(&persona));
        assert_eq!(block.generation(), g + 1, "a released reservation moves it");
        let written = block.outcomes().last().expect("an outcome");
        assert_eq!((written.outcome, written.sent), (outcome, false));
        assert!(block.end_plan(&persona, unsent, AT).is_none(), "idempotent");
    }
    let mut block = planned(&[plan(0xA1, &[1])]);
    let persona = PCanonicalId::from_bytes([0xA1; 32]);
    let g = block.generation();
    assert_eq!(block.sign_plan(post(0xA1, &[1]), g), SignAdmission::Signed);
    assert!(block
        .mark_offered(RecordKind::Post, &persona, ChainCount::from_raw(5_020))
        .is_some());
    assert!(
        block
            .end_plan(&persona, UnsentEnding::WaitedOut, AT)
            .is_none(),
        "a sent post ends at its end date"
    );
}

/// An ended plan stays until its persona holds no live funding and no
/// live drain, then until its retirement is durable; its slot stays
/// derivable throughout.
#[test]
fn an_ended_plan_is_retired_only_after_its_drain_and_dropped_after_retirement() {
    let mut block = planned(&[plan(0xA1, &[1])]);
    let persona = PCanonicalId::from_bytes([0xA1; 32]);
    let slot = PSlot::from_raw(0xA1);
    assert!(matches!(
        block.withdraw_plan(&persona, AT),
        Withdrawal::Withdrawn(_)
    ));
    assert!(block.stake_slots().contains(&slot));
    let funded: BTreeSet<_> = [GlobalOutputIndex::from_raw(1)].into();
    let stray: BTreeSet<_> = [GlobalOutputIndex::from_raw(77)].into();
    let covered = Some(BlockHeight::from_raw(1_000));
    assert_eq!(
        block
            .drained_plans(&BTreeSet::new(), Some(BlockHeight::from_raw(999)))
            .count(),
        0,
        "absence from a scan short of the funding block is not a spend"
    );
    assert_eq!(
        block.drained_plans(&funded, covered).count(),
        0,
        "still funded"
    );
    let g = block.generation();
    assert_eq!(
        block.seal_drain(drain(0xA1, &[1]), ChainCount::from_raw(2_001), g),
        SealAdmission::Admit
    );
    assert_eq!(
        block.drained_plans(&BTreeSet::new(), covered).count(),
        0,
        "a live drain is not done"
    );
    assert!(block.remove_drain(&persona).is_some());
    assert_eq!(
        block.drained_plans(&stray, covered).count(),
        1,
        "a coin somebody else sent does not hold the slot"
    );
    assert!(block.drop_retired_plans(&BTreeSet::new()).is_empty());
    let retired: BTreeSet<PCanonicalId> = [persona].into_iter().collect();
    assert_eq!(block.drop_retired_plans(&retired).len(), 1);
    assert!(block.stake_slots().is_empty());
}

/// A blocked attempt's reason is stored on the row that is waiting, and
/// only when it changes. A sent post is not waiting.
#[test]
fn a_sign_wait_is_written_on_the_row_that_is_waiting() {
    let mut block = planned(&[plan(0xA1, &[1])]);
    let persona = PCanonicalId::from_bytes([0xA1; 32]);
    assert!(block.set_sign_wait(&persona, Some(PlanWait::FeeAboveFunding)));
    assert!(!block.set_sign_wait(&persona, Some(PlanWait::FeeAboveFunding)));
    assert_eq!(block.plans()[0].wait, Some(PlanWait::FeeAboveFunding));
    assert!(PlanWait::FeeAboveFunding.is_limited());
    assert!(!PlanWait::NodeUnreachable.is_limited());

    let g = block.generation();
    assert_eq!(block.sign_plan(post(0xA1, &[1]), g), SignAdmission::Signed);
    assert!(block.set_sign_wait(&persona, Some(PlanWait::NodeMismatch)));
    assert_eq!(block.posts()[0].wait, Some(PlanWait::NodeMismatch));
    assert!(block
        .mark_offered(RecordKind::Post, &persona, ChainCount::from_raw(5_020))
        .is_some());
    assert!(
        !block.set_sign_wait(&persona, Some(PlanWait::FeeAboveFunding)),
        "a sent post is not waiting to be signed"
    );
    assert_eq!(
        block.posts()[0].wait,
        Some(PlanWait::NodeMismatch),
        "the writer leaves a sent post unchanged"
    );
}

/// A plan that came due while another persona served awaits that one's
/// stop, and only an awaiting plan takes a gap, once: a second draw for the
/// same stop is refused, and a later wait on a new serving persona voids the
/// gap so the next stop draws its own (SV-Q7).
#[test]
fn a_plan_takes_one_gap_per_stop_it_awaited() {
    let mut block = planned(&[plan(0xA1, &[1])]);
    let persona = PCanonicalId::from_bytes([0xA1; 32]);
    let gap_end = ChainCount::from_raw(1_400);
    assert!(
        !block.start_entry_gap(&persona, gap_end),
        "a plan that awaited no stop takes no gap"
    );
    assert_eq!(block.plans()[0].entry_gap, None);

    assert!(block.await_predecessor_stop(&persona));
    assert!(!block.await_predecessor_stop(&persona));
    assert_eq!(block.plans()[0].entry_gap, Some(EntryGap::AwaitingDrop));

    assert!(block.start_entry_gap(&persona, gap_end));
    assert_eq!(block.plans()[0].entry_gap, Some(EntryGap::Until(gap_end)));
    assert!(
        !block.start_entry_gap(&persona, ChainCount::from_raw(9_000)),
        "the gap for one stop is drawn once"
    );
    assert_eq!(block.plans()[0].entry_gap, Some(EntryGap::Until(gap_end)));

    assert!(block.await_predecessor_stop(&persona));
    assert_eq!(
        block.plans()[0].entry_gap,
        Some(EntryGap::AwaitingDrop),
        "a new serving persona voids the gap; its stop draws a new one"
    );

    let g = block.generation();
    assert_eq!(block.sign_plan(post(0xA1, &[1]), g), SignAdmission::Signed);
    assert!(
        !block.await_predecessor_stop(&persona),
        "a post never sent was signed with its onion up and takes no gap"
    );
    assert!(!block.start_entry_gap(&persona, gap_end));
}

/// A block round-trips with a plan, a plan waiting for its funding, a
/// post, an ended plan and an ended plan still waiting for its funding, and
/// a plan's gap after another's stop.
#[test]
fn a_block_round_trips_every_stake_stage() {
    let mut gapped = plan(0xA6, &[6]);
    gapped.entry_gap = Some(EntryGap::Until(ChainCount::from_raw(1_234)));
    let mut awaiting = plan(0xA7, &[7]);
    awaiting.entry_gap = Some(EntryGap::AwaitingDrop);
    let mut block = planned(&[
        gapped,
        awaiting,
        plan(0xA1, &[1]),
        plan(0xA2, &[2]),
        plan(0xA3, &[3]),
        plan(0xA4, &[]),
        plan(0xA5, &[]),
    ]);
    assert!(matches!(
        block.withdraw_plan(&PCanonicalId::from_bytes([0xA5; 32]), AT),
        Withdrawal::Withdrawn(_)
    ));
    let g = block.generation();
    assert_eq!(block.sign_plan(post(0xA2, &[2]), g), SignAdmission::Signed);
    assert!(matches!(
        block.withdraw_plan(&PCanonicalId::from_bytes([0xA3; 32]), AT),
        Withdrawal::Withdrawn(_)
    ));
    let bytes = block.to_postcard_bytes().expect("encode");
    let back = PendingPostBlock::from_postcard_bytes(&bytes)
        .expect("decode")
        .with_endings(block.endings());
    assert_eq!(back, block);
    assert_eq!(back.version(), super::super::PENDING_POST_VERSION);
}

/// One scan names the stage. A plan, a post never sent, a sent post, and an
/// ended plan are four arms, and only the first two are waiting.
#[test]
fn a_persona_stake_is_one_stage() {
    let persona = PCanonicalId::from_bytes([0xA1; 32]);
    let mut block = planned(&[plan(0xA1, &[1])]);
    assert!(matches!(
        block.stake_stage(&persona),
        Some(StakeStage::Plan(_))
    ));
    assert!(matches!(
        block.waiting_stakes().next(),
        Some(super::WaitingStake::Plan(_))
    ));

    let g = block.generation();
    assert_eq!(block.sign_plan(post(0xA1, &[1]), g), SignAdmission::Signed);
    assert!(matches!(
        block.stake_stage(&persona),
        Some(StakeStage::Unsent(_))
    ));

    assert!(block
        .mark_offered(RecordKind::Post, &persona, ChainCount::from_raw(5_020))
        .is_some());
    assert!(matches!(
        block.stake_stage(&persona),
        Some(StakeStage::Sent(_))
    ));
    assert!(block.waiting_stakes().next().is_none());

    // A sent post does not end here; the ended stage is a plan's ending.
    let mut ended = planned(&[plan(0xA2, &[2])]);
    let other = PCanonicalId::from_bytes([0xA2; 32]);
    assert!(ended
        .end_plan(&other, UnsentEnding::Withdrawn, AT)
        .is_some());
    assert!(matches!(
        ended.stake_stage(&other),
        Some(StakeStage::Ended(_))
    ));
    assert!(ended.waiting_stakes().next().is_none());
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

/// A plan waits with nothing reserved and no due; when the scan finds the
/// output its send paid, it reserves it from the block it is in.
#[test]
fn a_plan_adopts_its_funding_when_the_scan_finds_it() {
    let mut block = planned(&[plan(0xA1, &[])]);
    let persona = PCanonicalId::from_bytes([0xA1; 32]);
    assert!(block.reserved_gindexes().is_empty());
    assert_eq!(
        block.awaiting_funding_txs(),
        [funding_tx(0xA1)].into_iter().collect()
    );
    let pending: BTreeMap<_, _> = [(funding_tx(0xA1), FundingFate::Pending)].into();
    let (changed, ended) = block.resolve_funding(&BTreeMap::new(), &pending, AT);
    assert!(
        !changed && ended.is_empty(),
        "a pending send leaves the plan waiting"
    );

    // A coin somebody else sent to the persona, before and beside the
    // funding: the plan does not take it up.
    let stray = (
        (PSlot::from_raw(0xA1), TxHash::from_bytes([0x57; 32])),
        vec![(GlobalOutputIndex::from_raw(4), BlockHeight::from_raw(1_400))],
    );
    let (changed, ended) = block.resolve_funding(&[stray.clone()].into(), &pending, AT);
    assert!(
        !changed && ended.is_empty(),
        "a coin its own send did not pay is not the plan's funding"
    );
    let landed: BTreeMap<_, _> = [
        stray,
        (
            (PSlot::from_raw(0xA1), funding_tx(0xA1)),
            vec![(GlobalOutputIndex::from_raw(9), BlockHeight::from_raw(1_500))],
        ),
    ]
    .into();
    let (changed, ended) = block.resolve_funding(&landed, &pending, AT);
    assert!(changed && ended.is_empty());
    let Some(StakeStage::Plan(adopted)) = block.stake_stage(&persona) else {
        panic!("the plan is still a plan");
    };
    assert_eq!(
        adopted.funding_gindexes,
        vec![GlobalOutputIndex::from_raw(9)]
    );
    assert_eq!(adopted.funded_through, BlockHeight::from_raw(1_500));
    assert!(block.awaiting_funding_txs().is_empty());
    let (changed, _) = block.resolve_funding(&landed, &pending, AT);
    assert!(!changed, "a plan with funding adopts nothing more");
}

/// A plan whose send can no longer land ends unfunded, and its slot is
/// retired with no drain: nothing reached it.
#[test]
fn a_plan_whose_send_cannot_land_ends_unfunded_with_nothing_to_drain() {
    let mut block = planned(&[plan(0xA1, &[])]);
    let fates: BTreeMap<_, _> = [(funding_tx(0xA1), FundingFate::Unfunded)].into();
    let (changed, ended) = block.resolve_funding(&BTreeMap::new(), &fates, AT);
    assert!(changed);
    assert_eq!(ended.len(), 1);
    assert_eq!(ended[0].ending, PlanEnding::Unfunded);
    assert_eq!(ended[0].awaiting_funding, None);
    assert_eq!(
        block.outcomes().last().map(|o| o.outcome),
        Some(OutcomeKind::Unfunded)
    );
    let covered = Some(BlockHeight::from_raw(1_000));
    assert_eq!(block.drained_plans(&BTreeSet::new(), covered).count(), 1);
}

/// A funding send re-proved before it went out carries a new id, and the
/// plan follows it: judged by the old id, the send has no row and the plan
/// would end unfunded while its funding lands. A plan that already holds
/// its funding is not moved.
#[test]
fn a_plan_follows_its_funding_send_to_the_id_that_was_sent() {
    let mut block = planned(&[plan(0xA1, &[]), plan(0xA2, &[7])]);
    let sent = TxHash::from_bytes([0x33; 32]);
    let a1 = PCanonicalId::from_bytes([0xA1; 32]);
    assert_ne!(sent, funding_tx(0xA1));
    assert!(block.rebind_funding_tx(&a1, sent));
    assert!(!block.rebind_funding_tx(&a1, sent), "already bound");
    assert!(block.awaiting_funding_txs().contains(&sent));
    assert!(!block.awaiting_funding_txs().contains(&funding_tx(0xA1)));
    assert!(!block.rebind_funding_tx(&PCanonicalId::from_bytes([0xA2; 32]), sent));
}

/// A plan withdrawn while it waits for its funding is not judged drained
/// until the scan finds what its send paid or the send can no longer land:
/// the persona may still receive it, and what it receives is drained.
#[test]
fn a_plan_withdrawn_before_its_funding_waits_for_the_send() {
    let mut block = planned(&[plan(0xA1, &[]), plan(0xA2, &[])]);
    let first = PCanonicalId::from_bytes([0xA1; 32]);
    let second = PCanonicalId::from_bytes([0xA2; 32]);
    for persona in [first, second] {
        let Withdrawal::Withdrawn(ended) = block.withdraw_plan(&persona, AT) else {
            panic!("a waiting plan withdraws");
        };
        assert!(ended.awaiting_funding.is_some());
    }
    let covered = Some(BlockHeight::from_raw(5_000));
    assert_eq!(
        block.drained_plans(&BTreeSet::new(), covered).count(),
        0,
        "a send that may still land is not drained"
    );
    let fates: BTreeMap<_, _> = [
        (
            funding_tx(0xA1),
            FundingFate::Landed {
                height: BlockHeight::from_raw(2_500),
            },
        ),
        (funding_tx(0xA2), FundingFate::Unfunded),
    ]
    .into();
    let (changed, ended) = block.resolve_funding(&BTreeMap::new(), &fates, AT);
    assert!(changed && ended.is_empty());
    assert_eq!(
        block.awaiting_funding_txs(),
        [funding_tx(0xA1)].into(),
        "a landed send waits for the scan to say which output it paid"
    );
    assert_eq!(
        block
            .drained_plans(&BTreeSet::new(), covered)
            .map(|d| d.persona())
            .collect::<Vec<_>>(),
        vec![second],
        "a send that cannot land leaves nothing to drain; a landed one is owed"
    );
    let paid = GlobalOutputIndex::from_raw(12);
    let landed: BTreeMap<_, _> = [(
        (PSlot::from_raw(0xA1), funding_tx(0xA1)),
        vec![(paid, BlockHeight::from_raw(2_500))],
    )]
    .into();
    let (changed, ended) = block.resolve_funding(&landed, &fates, AT);
    assert!(changed && ended.is_empty());
    assert!(block.awaiting_funding_txs().is_empty());
    let first_row = block
        .ended_plans()
        .iter()
        .find(|row| row.persona == first)
        .expect("ended");
    assert_eq!(first_row.funded_through, BlockHeight::from_raw(2_500));
    assert_eq!(first_row.funding_gindexes, vec![paid]);
    assert_eq!(
        block.drained_plans(&[paid].into(), covered).count(),
        1,
        "found and unspent, it is still owed its drain"
    );
    assert_eq!(
        block
            .drained_plans(&BTreeSet::new(), Some(BlockHeight::from_raw(2_499)))
            .map(|d| d.persona())
            .collect::<Vec<_>>(),
        vec![second],
        "absence from a scan short of its block is not a spend"
    );
    assert_eq!(block.drained_plans(&BTreeSet::new(), covered).count(), 2);
}
