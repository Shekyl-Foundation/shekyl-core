// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What an applied write whose durability is not confirmed does to each
//! save (`STAKE_LIFECYCLE.md` §6.0): which saves commit, which are undone
//! and written back, and that the write-back ends at its own outcome.

use shekyl_types::ChainCount;

use super::event::{AskId, GatherResult, SaveOutcome, WorldEvent};
use super::state::{Open, Stage};
use super::tests::{
    acts, answer_save, answers, empty, funded, plan_tick, planned, post_round, proving_post,
    save_of, saved_record, signed, stake, DUE, SLOT,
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
        reading: None,
    });
    answer_save(&mut lifecycle, &effects, true);
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(plan_tick(151))));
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

/// How many of `effects` are `effect`.
fn count(effects: &[Effect], effect: &Effect) -> usize {
    effects.iter().filter(|e| *e == effect).count()
}

/// Answer the save in flight, if one is, with `outcome`.
fn answer_any(lifecycle: &mut Lifecycle, effects: &[Effect], outcome: SaveOutcome) -> Vec<Effect> {
    match effects.iter().find_map(|e| match e {
        Effect::Save { seq, .. } => Some(*seq),
        _ => None,
    }) {
        Some(seq) => lifecycle.handle(WorldEvent::Saved { seq, outcome }),
        None => Vec::new(),
    }
}

/// A planned stake whose withdrawal came back unconfirmed: the owner holds,
/// the plan stays, and the write-back came back unconfirmed too. The
/// effects are all the hold's so far.
fn held_plan() -> (Lifecycle, Vec<Effect>) {
    let (mut lifecycle, started) = withdrawal_save();
    let mut seen = started.clone();
    let effects = answer_any(&mut lifecycle, &started, SaveOutcome::Unconfirmed);
    seen.extend(effects.clone());
    seen.extend(answer_any(
        &mut lifecycle,
        &effects,
        SaveOutcome::Unconfirmed,
    ));
    assert!(lifecycle.hold.is_some(), "the owner holds");
    assert!(matches!(
        lifecycle.state.personas[&SLOT].stage,
        Stage::Planned(_)
    ));
    (lifecycle, seen)
}

/// The hold raises its alarm once, however many writes stay unconfirmed
/// in it: each tick's probe, and a second save that needs a confirmed
/// write (the user's withdrawal again). Red edit: raise the alarm at
/// every unconfirmed write of a save that needs a confirmed one, dropping
/// `Lifecycle::saved`'s `self.hold.is_none()`.
#[test]
fn a_hold_raises_its_alarm_once() {
    let (mut lifecycle, mut seen) = held_plan();
    for tip in 141..146 {
        let effects = lifecycle.handle(WorldEvent::Tick(Box::new(plan_tick(tip))));
        assert!(
            lifecycle
                .state
                .save
                .as_ref()
                .is_some_and(|slot| !slot.subject.needs_confirmed()),
            "each tick probes with a write that needs no confirmed one"
        );
        seen.extend(effects.clone());
        seen.extend(answer_any(
            &mut lifecycle,
            &effects,
            SaveOutcome::Unconfirmed,
        ));
    }
    let effects = lifecycle.handle(WorldEvent::Unstake {
        ask: AskId(8),
        slot: SLOT,
    });
    seen.extend(effects.clone());
    let effects = answer_any(&mut lifecycle, &effects, SaveOutcome::Unconfirmed);
    assert_eq!(answers(&effects), vec![Answer::Refused(Refusal::Persist)]);
    seen.extend(effects.clone());
    seen.extend(answer_any(
        &mut lifecycle,
        &effects,
        SaveOutcome::Unconfirmed,
    ));
    for tip in 146..149 {
        let effects = lifecycle.handle(WorldEvent::Tick(Box::new(plan_tick(tip))));
        seen.extend(effects.clone());
        seen.extend(answer_any(
            &mut lifecycle,
            &effects,
            SaveOutcome::Unconfirmed,
        ));
    }
    assert_eq!(count(&seen, &Effect::HoldRaised), 1, "{seen:?}");
    assert_eq!(count(&seen, &Effect::HoldCleared), 0);
    assert!(lifecycle.hold.is_some());
}

/// While the owner holds, nothing builds a funding or a proof, and no tick
/// starts a save that needs a confirmed write; each tick writes the state
/// as it is. The plan's save held: the gather's answer starts no funding.
/// The withdrawal held: the plan's due starts no proof. The post's select
/// held: the next ticks select it again into no save. Red edit:
/// `held_back` answers false.
#[test]
fn a_hold_builds_no_funding_and_no_proof() {
    // The plan's save held.
    let (mut lifecycle, started) = plan_save();
    let effects = answer_any(&mut lifecycle, &started, SaveOutcome::Unconfirmed);
    assert!(effects.contains(&Effect::HoldRaised));
    let mut seen = answer_any(&mut lifecycle, &effects, SaveOutcome::Unconfirmed);
    let Open::Gathering(open) = &lifecycle.state.open else {
        panic!("the plan is undone to the gathering stake");
    };
    let opening = open.opening;
    for _ in 0..3 {
        let effects = lifecycle.handle(WorldEvent::Gathered {
            opening,
            result: GatherResult::Held {
                need: shekyl_units::AtomicUnits::from_raw(1_000),
                funds_returning: false,
                claimed: ChainCount::from_raw(140),
            },
        });
        seen.extend(effects);
    }
    assert!(!seen.iter().any(Effect::starts_work), "plan: {seen:?}");
    assert!(matches!(lifecycle.state.open, Open::Gathering(_)));

    // The withdrawal held, the plan due.
    let (mut lifecycle, _) = held_plan();
    let mut seen = Vec::new();
    for tip in 150..154 {
        let effects = lifecycle.handle(WorldEvent::Tick(Box::new(plan_tick(tip))));
        seen.extend(effects.clone());
        seen.extend(answer_any(
            &mut lifecycle,
            &effects,
            SaveOutcome::Unconfirmed,
        ));
    }
    assert!(!seen.iter().any(Effect::starts_work), "due: {seen:?}");
    assert!(matches!(
        lifecycle.state.personas[&SLOT].stage,
        Stage::Planned(_)
    ));

    // The post's select held.
    let (mut lifecycle, started) = post_send_save();
    let effects = answer_any(&mut lifecycle, &started, SaveOutcome::Unconfirmed);
    assert!(effects.contains(&Effect::HoldRaised));
    let mut seen = answer_any(&mut lifecycle, &effects, SaveOutcome::Unconfirmed);
    for tip in 152..156 {
        let effects = lifecycle.handle(WorldEvent::Tick(Box::new(plan_tick(tip))));
        assert!(
            lifecycle
                .state
                .save
                .as_ref()
                .is_some_and(|slot| !slot.subject.needs_confirmed()),
            "select: tick {tip} starts only the probe"
        );
        seen.extend(effects.clone());
        seen.extend(answer_any(
            &mut lifecycle,
            &effects,
            SaveOutcome::Unconfirmed,
        ));
    }
    assert_eq!(acts(&seen), 0, "select: nothing is sent");
    assert!(!seen.iter().any(Effect::starts_work), "select: {seen:?}");
}

/// The first confirmed probe ends the hold: the alarm clears, the hold's
/// last tick runs again, and the post it kept from starting is proved,
/// saved and sent. The gather held behind the plan's save is poked, and
/// funds again. Red edit: `Lifecycle::clear_hold` runs no tick again and
/// pokes nothing.
#[test]
fn the_first_confirmed_probe_clears_the_hold_and_builds_again() {
    let (mut lifecycle, _) = held_plan();
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(plan_tick(150))));
    assert!(!effects.iter().any(Effect::starts_work));
    let effects = answer_any(&mut lifecycle, &effects, SaveOutcome::Unconfirmed);
    assert!(effects.is_empty(), "{effects:?}");
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(plan_tick(150))));
    let effects = answer_any(&mut lifecycle, &effects, SaveOutcome::Confirmed);
    assert_eq!(count(&effects, &Effect::HoldCleared), 1, "{effects:?}");
    assert!(lifecycle.hold.is_none());
    assert!(effects.contains(&Effect::BeginServing { slot: SLOT }));
    let round = post_round(&effects).expect("the post is proved again");
    let effects = lifecycle.handle(WorldEvent::Proved {
        round,
        result: signed(11),
        reading: None,
    });
    answer_save(&mut lifecycle, &effects, true);
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(plan_tick(151))));
    let effects = answer_save(&mut lifecycle, &effects, true);
    assert!(
        effects.iter().any(|e| matches!(e, Effect::Submit { .. })),
        "the post is sent: {effects:?}"
    );

    // The plan's save held, then a confirmed probe: the gather is poked.
    let (mut lifecycle, started) = plan_save();
    let effects = answer_any(&mut lifecycle, &started, SaveOutcome::Unconfirmed);
    answer_any(&mut lifecycle, &effects, SaveOutcome::Unconfirmed);
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(plan_tick(140))));
    let effects = answer_any(&mut lifecycle, &effects, SaveOutcome::Confirmed);
    assert_eq!(count(&effects, &Effect::HoldCleared), 1, "{effects:?}");
    assert!(
        effects
            .iter()
            .any(|e| matches!(e, Effect::PokeGather { .. })),
        "the gather is poked: {effects:?}"
    );
}

/// A tick that arrives while a save is in flight reads the state that
/// save leaves, not the state it proposes. A withdrawn plan's persona is
/// `Ended` only once its save commits: a tick during that save that holds
/// the persona's coins starts no drain, and if the save fails, the plan is
/// back and no drain was started or reserved. Once a save commits, the
/// waiting tick starts the drain. Red edit: drop the in-flight check on
/// `Work::Tick` in `Lifecycle::run`, and the drain starts from the
/// unsaved stage and survives the undo.
#[test]
fn a_tick_during_a_save_starts_nothing_the_undo_would_leave() {
    let drain_started = |effects: &[Effect]| {
        effects.iter().any(|e| {
            matches!(
                e,
                Effect::StartRound {
                    what: RoundKind::Record {
                        kind: Kind::Drain,
                        ..
                    },
                    ..
                }
            )
        })
    };
    for ok in [false, true] {
        let (mut lifecycle, started) = withdrawal_save();
        // Below the plan's due, so an undone withdrawal leaves the plan
        // waiting, not proving.
        let during = lifecycle.handle(WorldEvent::Tick(Box::new(plan_tick(DUE - 1))));
        assert!(
            !drain_started(&during),
            "ok = {ok}: nothing starts mid-save"
        );
        assert!(
            !lifecycle.state.records.contains_key(&(SLOT, Kind::Drain)),
            "ok = {ok}: no drain is reserved mid-save"
        );

        let seq = save_of(&started);
        let after = lifecycle.handle(WorldEvent::Saved {
            seq,
            outcome: if ok {
                SaveOutcome::Confirmed
            } else {
                SaveOutcome::Failed
            },
        });
        let stage = &lifecycle.state.personas[&SLOT].stage;
        if ok {
            assert!(matches!(stage, Stage::Ended(_)), "{stage:?}");
            assert!(
                drain_started(&after),
                "the waiting tick drains the ended persona"
            );
        } else {
            assert!(matches!(stage, Stage::Planned(_)), "{stage:?}");
            assert!(
                !drain_started(&after),
                "no drain for a persona still planned"
            );
            assert!(
                !lifecycle.state.records.contains_key(&(SLOT, Kind::Drain)),
                "no drain survives the undo"
            );
        }
    }
}
