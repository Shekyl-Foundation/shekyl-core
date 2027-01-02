// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A plan's time, judged by the owner from its live plan and the tip (Rick,
//! 2027-01-01: the tick carries observations, not conclusions). The tick
//! carries only the scan's coins and the tip; the plan's due, its maximum
//! wait and an unsent post's age are the owner's own reading of them.

use shekyl_engine_state::pending_post_block::PlanWait;
use shekyl_types::ChainCount;

use super::event::{SaveOutcome, WorldEvent};
use super::state::Stage;
use super::tests::{
    acts, answer_save, empty, funded, plan_tick, planned, post_round, proving_post, saved_record,
    signed, DUE, SLOT,
};
use super::*;
use crate::engine::bond_plan::PLAN_MAX_WAIT;

/// A funded persona (`P1`) whose funding the tick at `tip` finds, its
/// save confirmed; returns that save's commit and what the tick's later
/// stages did.
fn found_at(tip: u64) -> (Lifecycle, Vec<Effect>) {
    let mut lifecycle = empty();
    let (_, seq) = funded(&mut lifecycle);
    lifecycle.handle(WorldEvent::Saved {
        seq,
        outcome: SaveOutcome::Confirmed,
    });
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(plan_tick(tip))));
    let after = answer_save(&mut lifecycle, &effects, true);
    (lifecycle, after)
}

/// A plan is due at exactly its due, judged from its live funding: in one
/// tick the scan's coin is matched to the plan (`C4`), and once that save
/// confirms the same tick's `due` reads the plan it left. One block early
/// nothing starts; at the due the post round starts.
///
/// Red edit: judge the due at the next block (`is_due(due_at,
/// tip.saturating_add(BlockCount::ONE))` in the `Due` cell), and the plan
/// starts one block early.
#[test]
fn a_plan_is_due_at_exactly_its_due_from_its_live_funding() {
    let (early, effects) = found_at(DUE - 1);
    assert!(post_round(&effects).is_none(), "not due one block early");
    assert!(matches!(
        early.state.personas[&SLOT].stage,
        Stage::Planned(_)
    ));

    let (due, effects) = found_at(DUE);
    assert!(
        post_round(&effects).is_some(),
        "the tick that finds the funding judges the due from the plan it left: {effects:?}"
    );
    assert!(matches!(
        due.state.personas[&SLOT].stage,
        Stage::Proving { due_at, .. } if due_at == ChainCount::from_raw(DUE)
    ));
}

/// A plan that waits for a limited reason ends at exactly its maximum wait
/// past its due, and not one block before: the block before, it is still
/// due and its round starts again.
///
/// Red edit: measure the wait from the plan's `planned_at` in place of its
/// due, and the plan ends long before its maximum.
#[test]
fn a_waiting_plan_is_waited_out_at_exactly_its_maximum() {
    let limit = DUE + PLAN_MAX_WAIT.to_raw();
    let waiting = |tip: u64| {
        let mut lifecycle = planned();
        match &mut lifecycle
            .state
            .personas
            .get_mut(&SLOT)
            .expect("persona")
            .stage
        {
            Stage::Planned(plan) => plan.wait = Some(PlanWait::FeeAboveFunding),
            other => panic!("planned: {other:?}"),
        }
        let effects = lifecycle.handle(WorldEvent::Tick(Box::new(plan_tick(tip))));
        (lifecycle, effects)
    };

    let (before, effects) = waiting(limit - 1);
    assert!(post_round(&effects).is_some(), "still due, not waited out");
    assert!(matches!(
        before.state.personas[&SLOT].stage,
        Stage::Proving { .. }
    ));

    let (mut at, effects) = waiting(limit);
    assert!(post_round(&effects).is_none(), "waited out: {effects:?}");
    answer_save(&mut at, &effects, true);
    assert!(
        matches!(at.state.personas[&SLOT].stage, Stage::Ended(_)),
        "{:?}",
        at.state.personas[&SLOT].stage
    );
}

/// An unsent post ages at exactly the tip whose canonical reference is no
/// longer its own: signed at reference 144 for a due of 150, it is still
/// current at tip 151 (reference 144) and aged at 152 (reference 145), when
/// it is signed again. The onion is down throughout, so nothing sends it.
///
/// Red edit: drop the canonical-reference test in `rules::aged`, and the
/// post is signed again at 151.
#[test]
fn an_unsent_post_ages_at_exactly_the_tip_that_moves_its_reference() {
    let (mut lifecycle, round) = proving_post();
    let effects = lifecycle.handle(WorldEvent::Proved {
        round,
        result: signed(11),
        reading: None,
    });
    answer_save(&mut lifecycle, &effects, true);
    assert!(matches!(
        lifecycle.state.personas[&SLOT].stage,
        Stage::Unsent(_)
    ));
    let down = |tip: u64| {
        let mut tick = plan_tick(tip);
        tick.onion_up.clear();
        WorldEvent::Tick(Box::new(tick))
    };

    lifecycle.handle(down(DUE + 1));
    assert!(
        matches!(lifecycle.state.personas[&SLOT].stage, Stage::Unsent(_)),
        "still at its canonical reference: {:?}",
        lifecycle.state.personas[&SLOT].stage
    );

    let effects = lifecycle.handle(down(DUE + 2));
    assert!(effects.iter().any(|e| matches!(
        e,
        Effect::StartRound {
            what: RoundKind::Resign { .. },
            ..
        }
    )));
    assert!(matches!(
        lifecycle.state.personas[&SLOT].stage,
        Stage::Resigning { .. }
    ));
}

/// A post signed at its due is not sent while the tip is below that due. A
/// reorg can put the tip back below the due of a post already signed; the
/// post then waits for its due again, as its plan did: nothing of a stake
/// leaves before its drawn delay has passed (`ARCHIVAL_BOND_POST_DELAY.md`
/// BD-Q2). Below the due it is not signed again either, since it has not
/// aged. Back at a tip where it is due and its reference is the canonical
/// one, it is sent.
///
/// Red edit: drop the `post_due` test from the unsent post's arm in
/// `admit::plans`, and the post is marked sent at the shorter tip.
#[test]
fn a_signed_post_is_not_sent_while_the_tip_is_below_its_due() {
    let (mut lifecycle, round) = proving_post();
    let effects = lifecycle.handle(WorldEvent::Proved {
        round,
        result: signed(11),
        reading: None,
    });
    answer_save(&mut lifecycle, &effects, true);
    assert!(matches!(
        lifecycle.state.personas[&SLOT].stage,
        Stage::Unsent(_)
    ));

    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(plan_tick(DUE - 1))));
    assert!(
        !effects.iter().any(|e| matches!(e, Effect::Save { .. })),
        "below its due the post is neither marked sent nor signed again: {effects:?}"
    );
    assert!(
        matches!(lifecycle.state.personas[&SLOT].stage, Stage::Unsent(_)),
        "{:?}",
        lifecycle.state.personas[&SLOT].stage
    );

    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(plan_tick(DUE + 1))));
    let sent = answer_save(&mut lifecycle, &effects, true);
    assert_eq!(acts(&sent), 1, "due again, the post is sent: {sent:?}");
    assert!(matches!(
        lifecycle.state.personas[&SLOT].stage,
        Stage::Sent(_)
    ));
}

/// A round's wait is written on the plan once. A post's round that answers
/// that the plan waits puts the plan back (`P2`) with the reason on it,
/// saved. A due plan is proved again on every tick it waits, and the same
/// answer then writes nothing: the file is not written once a sweep while a
/// stake waits. Another reason is written.
///
/// Red edit: save on every answer in `persona::bonding::plan_waits` (drop
/// the `written` return), and the second answer starts a save.
#[test]
fn a_plans_wait_is_written_once_and_again_only_when_it_changes() {
    let (mut lifecycle, round) = proving_post();
    let waits = |lifecycle: &mut Lifecycle, round, wait| {
        lifecycle.handle(WorldEvent::Proved {
            round,
            result: ProofResult::Wait(wait),
            reading: None,
        })
    };
    let proved_again = |lifecycle: &mut Lifecycle, tip: u64| {
        let effects = lifecycle.handle(WorldEvent::Tick(Box::new(plan_tick(tip))));
        post_round(&effects).expect("a waiting plan is proved again")
    };

    let effects = waits(&mut lifecycle, round, PlanWait::NodeSyncing);
    assert_eq!(
        saved_record(&effects).plans()[0].wait,
        Some(PlanWait::NodeSyncing)
    );
    answer_save(&mut lifecycle, &effects, true);
    assert!(matches!(
        lifecycle.state.personas[&SLOT].stage,
        Stage::Planned(_)
    ));

    let round = proved_again(&mut lifecycle, DUE + 1);
    let effects = waits(&mut lifecycle, round, PlanWait::NodeSyncing);
    assert!(
        !effects.iter().any(|e| matches!(e, Effect::Save { .. })),
        "the file already holds this wait: {effects:?}"
    );
    assert!(matches!(
        lifecycle.state.personas[&SLOT].stage,
        Stage::Planned(_)
    ));

    let round = proved_again(&mut lifecycle, DUE + 2);
    let effects = waits(&mut lifecycle, round, PlanWait::NodeUnreachable);
    assert_eq!(
        saved_record(&effects).plans()[0].wait,
        Some(PlanWait::NodeUnreachable)
    );
}

/// The same for a post signed again: the re-sign's wait is written on the
/// unsent post once, and the same answer to the next re-sign writes
/// nothing.
///
/// Red edit: save on every answer in `persona::bonding::post_waits`.
#[test]
fn a_re_signs_wait_is_written_once_on_the_unsent_post() {
    let (mut lifecycle, round) = proving_post();
    let effects = lifecycle.handle(WorldEvent::Proved {
        round,
        result: signed(11),
        reading: None,
    });
    answer_save(&mut lifecycle, &effects, true);
    // The onion is down, so the aged post is signed again and not sent.
    let re_sign = |lifecycle: &mut Lifecycle, tip: u64| {
        let mut tick = plan_tick(tip);
        tick.onion_up.clear();
        let effects = lifecycle.handle(WorldEvent::Tick(Box::new(tick)));
        effects
            .iter()
            .find_map(|e| match e {
                Effect::StartRound {
                    round,
                    what: RoundKind::Resign { .. },
                    ..
                } => Some(*round),
                _ => None,
            })
            .expect("an aged post is signed again")
    };
    let waits = |lifecycle: &mut Lifecycle, round| {
        lifecycle.handle(WorldEvent::Proved {
            round,
            result: ProofResult::Wait(PlanWait::NodeSyncing),
            reading: None,
        })
    };

    let round = re_sign(&mut lifecycle, DUE + 2);
    let effects = waits(&mut lifecycle, round);
    assert_eq!(
        saved_record(&effects).posts()[0].wait,
        Some(PlanWait::NodeSyncing)
    );
    answer_save(&mut lifecycle, &effects, true);

    let round = re_sign(&mut lifecycle, DUE + 3);
    let effects = waits(&mut lifecycle, round);
    assert!(
        !effects.iter().any(|e| matches!(e, Effect::Save { .. })),
        "the file already holds this wait: {effects:?}"
    );
    assert!(matches!(
        lifecycle.state.personas[&SLOT].stage,
        Stage::Unsent(_)
    ));
}
