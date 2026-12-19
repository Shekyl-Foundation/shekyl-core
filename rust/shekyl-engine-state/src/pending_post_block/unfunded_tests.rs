// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The unfunded stake's transitions: saved, funded, undone, cancelled and
//! ended.

use shekyl_types::{BlockCount, BlockHeight, ChainCount, PCanonicalId, PSlot, TxHash};
use shekyl_units::AtomicUnits;

use super::super::{
    OutcomeKind, PendingBondPlan, PendingPostBlock, PlanEnding, PlannedPosture, StakeStage,
    Withdrawal,
};
use super::{UnfundedEnding, UnfundedStake};

const AT: BlockHeight = BlockHeight::from_raw(2_000);

fn persona(byte: u8) -> PCanonicalId {
    PCanonicalId::from_bytes([byte; 32])
}

fn stake(byte: u8) -> UnfundedStake {
    UnfundedStake {
        p_slot: PSlot::from_raw(u32::from(byte)),
        persona: persona(byte),
        posture: PlannedPosture::Market {
            shard_ids: vec![3, 8],
        },
        amount: AtomicUnits::from_raw(9_000),
        admissible_from: Some(ChainCount::from_raw(1_200)),
    }
}

fn plan_of(stake: &UnfundedStake) -> PendingBondPlan {
    PendingBondPlan {
        p_slot: stake.p_slot,
        persona: stake.persona,
        posture: stake.posture.clone(),
        draw: BlockCount::from_raw(5),
        planned_at: ChainCount::from_raw(1_000),
        funding_tx: TxHash::from_bytes([7; 32]),
        funding_gindexes: Vec::new(),
        funded_through: BlockHeight::from_raw(999),
        wait: None,
        entry_gap: None,
        admission: None,
    }
}

fn gathering(byte: u8) -> PendingPostBlock {
    let mut block = PendingPostBlock::empty();
    assert!(block.save_unfunded(stake(byte)));
    block
}

/// An unfunded stake is its persona's one stake and keeps its slot
/// derivable, and it gives the dispatch driver nothing to sign, resolve or
/// drain: that driver ends a plan whose funding has no live send, and this
/// stake has no send by design.
///
/// Red edit: hold it as a [`PendingBondPlan`] with no funding id.
#[test]
fn an_unfunded_stake_is_in_flight_and_is_not_the_dispatch_drivers() {
    let mut block = gathering(0xA1);
    assert!(matches!(
        block.stake_stage(&persona(0xA1)),
        Some(StakeStage::Unfunded(_))
    ));
    assert_eq!(block.stake_slots(), [PSlot::from_raw(0xA1)].into());
    assert!(block.has_live_post_for(&persona(0xA1)));

    assert_eq!(block.waiting_stakes().count(), 0);
    assert!(block.awaiting_funding_txs().is_empty());
    assert!(block.reserved_gindexes().is_empty());
    let (changed, ended) = block.resolve_funding(&[].into(), &[].into(), AT);
    assert!(!changed && ended.is_empty());
    assert!(block
        .end_plan(&persona(0xA1), PlanEnding::WaitedOut, AT)
        .is_none());
    assert!(!block.set_sign_wait(&persona(0xA1), None));
    assert_eq!(block.unfunded(), Some(&stake(0xA1)));
}

/// One unfunded stake per wallet, whoever it is for.
#[test]
fn a_second_unfunded_stake_is_refused() {
    let mut block = gathering(0xA1);
    assert!(!block.save_unfunded(stake(0xA2)));
    assert!(!block.save_unfunded(stake(0xA1)));
    assert_eq!(block.unfunded(), Some(&stake(0xA1)));
}

/// Funding replaces the stake with its plan in one mutation, and the undo
/// puts back exactly what was there.
#[test]
fn funding_takes_the_stakes_place_and_undoes() {
    let mut block = gathering(0xA1);
    let was = block
        .fund(plan_of(&stake(0xA1)))
        .expect("the stake is unfunded");
    assert!(block.unfunded().is_none());
    assert_eq!(block.plans(), [plan_of(&stake(0xA1))]);

    assert!(block.unfund(was).is_some());
    assert!(block.plans().is_empty());
    assert_eq!(block.unfunded(), Some(&stake(0xA1)));
}

/// A stake cancelled while its funding was being built is not funded: the
/// built funding finds no stake, for its own persona or another's.
///
/// Red edit: push the plan whether or not a stake was there.
#[test]
fn a_cancelled_stake_is_not_funded() {
    let mut block = gathering(0xA1);
    assert!(block
        .end_unfunded(&persona(0xA1), UnfundedEnding::Cancelled, AT)
        .is_some());
    assert!(block.fund(plan_of(&stake(0xA1))).is_none());
    assert!(block.plans().is_empty());

    assert!(block.save_unfunded(stake(0xA2)));
    assert!(block.fund(plan_of(&stake(0xA1))).is_none());
    assert_eq!(block.unfunded(), Some(&stake(0xA2)));
}

/// Nothing was funded, so an ending leaves an outcome and no drain, and the
/// same persona can stake again.
///
/// Red edit: end it through `end_plan`, which records a drain owed.
#[test]
fn an_unfunded_ending_owes_no_drain_and_frees_the_persona() {
    for (ending, outcome) in [
        (UnfundedEnding::Cancelled, OutcomeKind::Cancelled),
        (UnfundedEnding::Ungathered, OutcomeKind::Ungathered),
        (UnfundedEnding::BalanceShort, OutcomeKind::BalanceShort),
    ] {
        let mut block = gathering(0xA1);
        assert_eq!(
            block.end_unfunded(&persona(0xA1), ending, AT),
            Some(stake(0xA1))
        );
        assert!(block.ended_plans().is_empty());
        assert!(block.stake_slots().is_empty());
        let written = block.outcomes();
        assert_eq!(written.len(), 1);
        assert_eq!(written[0].outcome, outcome);
        assert!(!written[0].sent);
        assert!(block.end_unfunded(&persona(0xA1), ending, AT).is_none());

        assert!(block.save_unfunded(stake(0xA1)));
        assert!(
            block.outcomes().is_empty(),
            "a new stake replaces the outcome"
        );
    }
}

/// Each verb has its stage: `unstake`'s withdrawal names an unfunded stake
/// as not funded, and once it is funded the cancel finds nothing.
#[test]
fn a_withdrawal_and_a_cancel_each_refuse_the_others_stage() {
    let mut block = gathering(0xA1);
    assert_eq!(
        block.withdraw_plan(&persona(0xA1), AT),
        Withdrawal::NotFunded
    );
    assert!(block.unfunded().is_some());
    assert!(block.fund(plan_of(&stake(0xA1))).is_some());
    assert!(block
        .end_unfunded(&persona(0xA1), UnfundedEnding::Cancelled, AT)
        .is_none());
    assert!(matches!(
        block.withdraw_plan(&persona(0xA1), AT),
        Withdrawal::Withdrawn(_)
    ));
}

/// The approved amount changes only for the stake it was approved for.
#[test]
fn an_approval_changes_its_own_stake() {
    let mut block = gathering(0xA1);
    let more = AtomicUnits::from_raw(9_500);
    assert!(!block.approve_amount(&persona(0xA2), more));
    assert!(block.approve_amount(&persona(0xA1), more));
    assert!(!block.approve_amount(&persona(0xA1), more));
    assert_eq!(block.unfunded().map(|s| s.amount), Some(more));
}

/// The stake survives the file it is saved in.
#[test]
fn an_unfunded_stake_round_trips() {
    let block = gathering(0xA1);
    let bytes = block.to_postcard_bytes().expect("encode");
    assert_eq!(
        PendingPostBlock::from_postcard_bytes(&bytes).expect("decode"),
        block
    );
}
