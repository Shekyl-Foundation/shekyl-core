// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What an applied write whose durability is not confirmed does to each
//! save (`STAKE_LIFECYCLE.md` §6.0): which saves commit, which are undone
//! and written back, and that the write-back ends at its own outcome.

use super::event::{AskId, SaveOutcome, WorldEvent};
use super::state::{Open, Stage};
use super::tests::{
    acts, answer_save, answers, empty, funded, plan_tick, planned, proving_post, save_of,
    saved_record, signed, stake, SLOT,
};
use super::*;

/// An applied write whose durability is not confirmed commits a save that
/// authorizes no act: the stake's save starts its gather and is answered,
/// as `accept_applied` takes such a write today. Red edit: undo every
/// unconfirmed write in `Lifecycle::saved`.
#[test]
fn an_unconfirmed_save_that_sends_nothing_commits() {
    let mut lifecycle = empty();
    let effects = lifecycle.handle(WorldEvent::Stake {
        ask: AskId(1),
        stake: stake(1_000),
    });
    let seq = save_of(&effects);
    let effects = lifecycle.handle(WorldEvent::Saved {
        seq,
        outcome: SaveOutcome::Unconfirmed,
    });
    assert!(effects
        .iter()
        .any(|e| matches!(e, Effect::StartGather { .. })));
    assert!(matches!(
        answers(&effects)[..],
        [Answer::Done(Done::Saved { .. })]
    ));
    assert!(lifecycle.state.save.is_none(), "nothing is written back");
}

/// A save whose commit sends runs it only on a confirmed write (`SLO-4`;
/// a broadcast requires a confirmed save). On an applied, unconfirmed
/// write of the plan the funding is not sent: the undo runs, and the
/// undone state is written back, so the file holds the open stake again
/// rather than the plan. That write sends nothing, so its own outcome,
/// whatever it is, ends there. Red edit: commit every unconfirmed write in
/// `Lifecycle::saved`.
#[test]
fn an_unconfirmed_save_that_sends_is_undone_and_written_back() {
    for last in [SaveOutcome::Unconfirmed, SaveOutcome::Failed] {
        let mut lifecycle = empty();
        let (funding, seq) = funded(&mut lifecycle);
        let effects = lifecycle.handle(WorldEvent::Saved {
            seq,
            outcome: SaveOutcome::Unconfirmed,
        });
        assert_eq!(acts(&effects), 0, "nothing is sent");
        assert!(effects.contains(&Effect::EndFunding { funding }));
        assert!(matches!(lifecycle.state.open, Open::Gathering(_)));
        assert!(!lifecycle.state.personas.contains_key(&SLOT));
        let back = saved_record(&effects).into_parts();
        assert!(back.unfunded.is_some(), "the open stake is written back");
        assert!(back.plans.is_empty(), "the plan is not");

        let seq = save_of(&effects);
        let effects = lifecycle.handle(WorldEvent::Saved { seq, outcome: last });
        assert_eq!(effects, Vec::new(), "{last:?}");
        assert!(lifecycle.state.save.is_none());
        assert!(matches!(lifecycle.state.open, Open::Gathering(_)));
    }
}

/// The user's withdrawal of a waiting stake needs a confirmed write, as
/// `withdraw_plan`'s `require_confirmed` today, though its commit sends
/// nothing: a lost withdrawal would bring the plan back to post at its
/// due. On an applied, unconfirmed write the ask is refused `Persist`, the
/// plan stays, and the plan is written back. Red edit: `Stage::Planned`
/// does not act after a load (`Stage::acts_after_a_load`).
#[test]
fn an_unconfirmed_withdrawal_keeps_the_plan() {
    for outcome in [SaveOutcome::Confirmed, SaveOutcome::Unconfirmed] {
        let mut lifecycle = planned();
        let effects = lifecycle.handle(WorldEvent::Unstake {
            ask: AskId(7),
            slot: SLOT,
        });
        let seq = save_of(&effects);
        let effects = lifecycle.handle(WorldEvent::Saved { seq, outcome });
        let stage = &lifecycle.state.personas[&SLOT].stage;
        if outcome == SaveOutcome::Confirmed {
            assert_eq!(answers(&effects), vec![Answer::Done(Done::Withdrawn)]);
            assert!(matches!(stage, Stage::Ended(_)), "{stage:?}");
        } else {
            assert_eq!(answers(&effects), vec![Answer::Refused(Refusal::Persist)]);
            assert!(matches!(stage, Stage::Planned(_)), "{stage:?}");
            let back = saved_record(&effects).into_parts();
            assert_eq!(back.plans.len(), 1, "the plan is written back");
            assert!(back.ended_plans.is_empty());
        }
    }
}

/// A lifecycle with a save in flight, and the effects that started it.
type SaveStart = fn() -> (Lifecycle, Vec<Effect>);

/// The plan's save, which submits the funding.
fn plan_save() -> (Lifecycle, Vec<Effect>) {
    let mut lifecycle = empty();
    let (_, seq) = funded(&mut lifecycle);
    let started = vec![Effect::Save {
        seq,
        record: Box::new(super::record::encode(&lifecycle.state)),
    }];
    (lifecycle, started)
}

/// The bond post's select, whose save submits the post.
fn post_send_save() -> (Lifecycle, Vec<Effect>) {
    let (mut lifecycle, round) = proving_post();
    let effects = lifecycle.handle(WorldEvent::Proved {
        round,
        result: signed(11),
    });
    answer_save(&mut lifecycle, &effects, true);
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(plan_tick(151, None))));
    (lifecycle, effects)
}

/// The user's withdrawal of a waiting stake.
fn withdrawal_save() -> (Lifecycle, Vec<Effect>) {
    let mut lifecycle = planned();
    let effects = lifecycle.handle(WorldEvent::Unstake {
        ask: AskId(7),
        slot: SLOT,
    });
    (lifecycle, effects)
}

/// After an unconfirmed write of a save that needs a confirmed one, the
/// undone state is written back, and that write-back never needs a
/// confirmed write itself: whatever its outcome, it ends there, with no
/// further save, no act, and the state the undo left. Each kind of save
/// that needs a confirmed write is taken through it: the plan's (it
/// submits the funding), the post's select (it submits the post), and the
/// user's withdrawal (losing it would post the plan). Red edit:
/// `Subject::needs_confirmed` answers true for an empty commit; the
/// write-back is then undone and written back again at every unconfirmed
/// outcome, and the bound below fails it.
#[test]
fn a_write_back_never_needs_a_confirmed_write_and_ends() {
    assert!(!super::save::Subject::write_back().needs_confirmed());
    let cases: [(&str, SaveStart); 3] = [
        ("plan", plan_save),
        ("post send", post_send_save),
        ("withdrawal", withdrawal_save),
    ];
    for (name, start) in cases {
        for last in [SaveOutcome::Unconfirmed, SaveOutcome::Failed] {
            let (mut lifecycle, effects) = start();
            let slot = lifecycle.state.save.as_ref().expect("a save in flight");
            assert!(slot.subject.needs_confirmed(), "{name}: needs one");
            let seq = save_of(&effects);
            let effects = lifecycle.handle(WorldEvent::Saved {
                seq,
                outcome: SaveOutcome::Unconfirmed,
            });
            assert_eq!(acts(&effects), 0, "{name}: nothing is sent");
            let mut undone = lifecycle.state.clone();
            undone.save = None;

            // The write-back, and any write after it, up to a bound: one
            // write-back is all there is.
            let mut effects = effects;
            let mut writes = 0;
            while let Some(seq) = effects.iter().find_map(|e| match e {
                Effect::Save { seq, .. } => Some(*seq),
                _ => None,
            }) {
                writes += 1;
                assert!(writes <= 1, "{name}, {last:?}: written back again");
                effects = lifecycle.handle(WorldEvent::Saved { seq, outcome: last });
                assert_eq!(acts(&effects), 0, "{name}, {last:?}: nothing is sent");
            }
            assert_eq!(writes, 1, "{name}: the undone state is written back");
            assert_eq!(lifecycle.state, undone, "{name}, {last:?}");
        }
    }
}
