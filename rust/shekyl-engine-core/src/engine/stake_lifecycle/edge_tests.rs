// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Edges of the cells found in review (`STAKE_LIFECYCLE.md` §6): a settled
//! funding's fate, a late answer to an admitted post, a failed save's undo
//! after a round, an ended plan's coins and funding, a post kept past the
//! ledger's stop, and what waits on the save slot or a close.

use std::collections::BTreeMap;

use shekyl_engine_state::pending_post_block::{
    PendingBondPost, PendingPostBlock, PendingPostParts, PendingPostState, PlannedPosture,
    RecordKind,
};
use shekyl_types::{BlockHeight, ChainCount, GlobalOutputIndex};
use shekyl_units::AtomicUnits;

use super::state::{Open, Stage};
use super::tests::{
    answer_save, claim_tick, empty, funded, persona, plan_tick, planned, proving_post, save_of,
    sent, stake, written, DUE, SLOT,
};
use super::*;
use crate::engine::pscan::end_date::test_scan::scanned_through;

/// `D3` after `F3`: while the funding's submit runs, a tick asks nothing;
/// once the send settles sent or in flight, the send journal holds it and
/// the next tick asks its fate. Red edit: leave the round's `funding` in
/// the stage on `F3` sent in `persona::bonding::unresolved`, and no tick of
/// the session ever asks.
#[test]
fn a_settled_funding_send_is_asked_its_fate_on_the_next_tick() {
    for fate in [event::FundingSent::Sent, event::FundingSent::InFlight] {
        let mut lifecycle = empty();
        let (_, seq) = funded(&mut lifecycle);
        lifecycle.handle(WorldEvent::Saved {
            seq,
            outcome: SaveOutcome::Confirmed,
        });
        let asks_fates = |effects: &[Effect]| {
            effects
                .iter()
                .any(|e| matches!(e, Effect::AskFates { sends } if sends.iter().any(|(s, _)| *s == SLOT)))
        };
        let effects = lifecycle.handle(WorldEvent::Tick(Box::new(claim_tick(100, &[]))));
        assert!(
            !asks_fates(&effects),
            "{fate:?}: submit in flight: {effects:?}"
        );

        lifecycle.handle(WorldEvent::FundingSettled { slot: SLOT, fate });
        let effects = lifecycle.handle(WorldEvent::Tick(Box::new(claim_tick(101, &[]))));
        assert!(asks_fates(&effects), "{fate:?}: {effects:?}");
    }
}

/// `N1` at `P7`: once the node admitted the post, a later answer is an
/// older offer's, and neither un-admits it nor records a cause, so no tick
/// offers it again. Red edit: drop the admitted guard in
/// `persona::bonding::sent_post`, and the late unjudged answer makes the
/// post offerable again.
#[test]
fn an_admitted_post_stays_admitted_after_a_late_answer() {
    for late in [
        NodeAnswer::Unjudged,
        NodeAnswer::NotSent,
        NodeAnswer::Refused(shekyl_engine_state::pending_post_block::TerminalCause::DoubleSpend),
    ] {
        let mut lifecycle = sent();
        let answered = |answer| WorldEvent::Answered {
            slot: SLOT,
            kind: RecordKind::Post,
            answer,
        };
        lifecycle.handle(answered(NodeAnswer::Admitted));
        let effects = lifecycle.handle(answered(late));
        assert!(
            !effects.iter().any(|e| matches!(e, Effect::Save { .. })),
            "{late:?}: {effects:?}"
        );
        let Stage::Sent(post) = &lifecycle.state.personas[&SLOT].stage else {
            panic!("{late:?}: the post left P7");
        };
        assert_eq!(post.heard, Some(super::state::Heard::Admitted), "{late:?}");
        assert_eq!(post.post.terminal, None, "{late:?}");
    }
}

/// A save after a post's round answered, whose write failed, puts back the
/// plan (`P2`), which the next due proves again; never `P3`, whose round is
/// gone and which no tick restarts. Red edit: drop the predecessor's
/// normalisation at the top of `persona::bonding::proving`, and the undone
/// persona is left proving.
#[test]
fn a_failed_save_after_a_round_answered_puts_back_the_plan() {
    for result in [
        ProofResult::Failed,
        ProofResult::Wait(shekyl_engine_state::pending_post_block::PlanWait::AssemblyFailed),
        ProofResult::Gap(shekyl_types::BlockCount::from_raw(3)),
    ] {
        let (mut lifecycle, round) = proving_post();
        let effects = lifecycle.handle(WorldEvent::Proved {
            round,
            result: result.clone(),
            reading: None,
        });
        let seq = save_of(&effects);
        lifecycle.handle(WorldEvent::Saved {
            seq,
            outcome: SaveOutcome::Failed,
        });
        assert!(
            matches!(lifecycle.state.personas[&SLOT].stage, Stage::Planned(_)),
            "{result:?}: {:?}",
            lifecycle.state.personas[&SLOT].stage
        );
    }
}

/// `C7` at `P12`, and the retirement at `P14`: an ended plan whose funding
/// is gone moves on past a coin anyone else sent to its persona, and no
/// drain or retirement waits on it. The stray coin is never spent (SL-D13,
/// condition 3) and never recovered. Red edit: read every coin at the slot
/// in `admit::owed_coins`, and a drain round reserves the stray coin.
#[test]
fn an_ended_plan_leaves_a_stray_coin_and_retires() {
    let mut lifecycle = planned();
    let effects = lifecycle.handle(WorldEvent::Unstake {
        ask: AskId(7),
        slot: SLOT,
    });
    answer_save(&mut lifecycle, &effects, true);
    assert!(matches!(
        lifecycle.state.personas[&SLOT].stage,
        Stage::Ended(_)
    ));
    // The funding (11) is gone; a stray coin (99) is at the slot.
    let stray = |tip: u64| Tick {
        tip: ChainCount::from_raw(tip),
        scan: scanned_through(tip - 1).coin(99, SLOT, 5).evidence(),
        ..Tick::default()
    };
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(stray(200))));
    assert!(
        !effects
            .iter()
            .any(|e| matches!(e, Effect::StartRound { .. })),
        "{effects:?}"
    );
    assert!(
        matches!(lifecycle.state.personas[&SLOT].stage, Stage::Drained(_)),
        "{:?}",
        lifecycle.state.personas[&SLOT].stage
    );
    // The owner orders the retirement; the scan records it first, and the
    // ledger's retirement follows its answer.
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(stray(201))));
    assert!(
        effects
            .iter()
            .any(|e| matches!(e, Effect::RecordRetirement { slot, .. } if *slot == SLOT)),
        "{effects:?}"
    );
    let effects = lifecycle.handle(WorldEvent::ScanRetired {
        slot: SLOT,
        recorded: true,
    });
    assert!(
        effects.iter().any(|e| matches!(
            e,
            Effect::Ledger {
                ask: LedgerAsk::Retire,
                ..
            }
        )),
        "{effects:?}"
    );
}

/// `C10` at `P12`: the drain of an ended plan reserves its own funding,
/// never a stray coin beside it. Red edit: read every coin at the slot in
/// `admit::owed_coins`, and the drain reserves both.
#[test]
fn an_ended_plans_drain_reserves_its_funding_alone() {
    let mut lifecycle = planned();
    let effects = lifecycle.handle(WorldEvent::Unstake {
        ask: AskId(7),
        slot: SLOT,
    });
    answer_save(&mut lifecycle, &effects, true);
    let tick = Tick {
        tip: ChainCount::from_raw(200),
        scan: scanned_through(199)
            .coin(11, SLOT, 1_000)
            .coin(99, SLOT, 5)
            .evidence(),
        ..Tick::default()
    };
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(tick)));
    let drained: Vec<_> = effects
        .iter()
        .filter_map(|e| match e {
            Effect::StartRound {
                what:
                    RoundKind::Record {
                        kind: super::state::Kind::Drain,
                        reserved,
                    },
                ..
            } => Some(reserved.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        drained,
        vec![vec![GlobalOutputIndex::from_raw(11)]],
        "{effects:?}"
    );
}

/// `fates` at `P12`: a plan withdrawn before its funding was found asks the
/// funding's fate each tick, and an unfunded answer clears the wait, so the
/// persona is not held as a stake whose funds are returning for ever. Red
/// edit: drop the `P12` arm from `admit::plans`, and no tick asks.
#[test]
fn an_ended_plan_awaiting_its_funding_asks_its_fate() {
    let mut lifecycle = empty();
    let (_, seq) = funded(&mut lifecycle);
    lifecycle.handle(WorldEvent::Saved {
        seq,
        outcome: SaveOutcome::Confirmed,
    });
    let effects = lifecycle.handle(WorldEvent::Unstake {
        ask: AskId(7),
        slot: SLOT,
    });
    answer_save(&mut lifecycle, &effects, true);
    let Stage::Ended(ended) = &lifecycle.state.personas[&SLOT].stage else {
        panic!("not ended: {:?}", lifecycle.state.personas[&SLOT].stage);
    };
    let tx = ended.awaiting_funding.expect("the funding is awaited");

    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(claim_tick(200, &[]))));
    assert!(
        effects.contains(&Effect::AskFates {
            sends: vec![(SLOT, tx)]
        }),
        "{effects:?}"
    );
    let effects = lifecycle.handle(WorldEvent::Fates(BTreeMap::from([(
        SLOT,
        FundingFateSeen::Unfunded,
    )])));
    answer_save(&mut lifecycle, &effects, true);
    let Stage::Ended(ended) = &lifecycle.state.personas[&SLOT].stage else {
        panic!("not ended");
    };
    assert_eq!(ended.awaiting_funding, None);
}

/// `C1` after a load: a sent post the file kept although the ledger holds
/// the persona's stop lands at `P9` when the scan confirms it, with the
/// post removed and no serving begun. Red edit: drop the `after_post` arm
/// from `persona::bonding::confirmed`, and the stopped persona serves again.
#[test]
fn a_kept_post_confirms_into_the_ledgers_stop() {
    let mut lifecycle = sent();
    lifecycle
        .state
        .wallet
        .after_post
        .insert(SLOT, super::state::AfterPost::Stopped);
    let confirm = Tick {
        tip: ChainCount::from_raw(170),
        scan: scanned_through(169).confirmed(persona(3)).evidence(),
        ..Tick::default()
    };
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(confirm)));
    let effects = answer_save(&mut lifecycle, &effects, true);
    assert!(!effects.contains(&Effect::BeginServing { slot: SLOT }));
    assert!(
        matches!(lifecycle.state.personas[&SLOT].stage, Stage::Stopped),
        "{:?}",
        lifecycle.state.personas[&SLOT].stage
    );
    assert_eq!(lifecycle.state.wallet.active, None);
}

/// The load reads the ledger's stop for a slot whose post the file kept,
/// for its confirmation to land on. Red edit: skip the slot before reading
/// its facts in `record::load`, and no stop is kept.
#[test]
fn the_load_keeps_the_ledgers_stop_for_a_kept_post() {
    let mut facts = LoadFacts::default();
    facts.bonded.insert(SLOT, persona(3));
    facts.stopped.insert(SLOT);
    let kept = PendingPostBlock::from_parts(PendingPostParts {
        posts: vec![PendingBondPost {
            p_slot: SLOT,
            persona: persona(3),
            tx_bytes: vec![9; 4],
            posture: PlannedPosture::SupportCompleteTree,
            due: ChainCount::from_raw(150),
            funded_through: BlockHeight::from_raw(90),
            funding_gindexes: vec![GlobalOutputIndex::from_raw(11)],
            state: PendingPostState::Dispatched {
                at: ChainCount::from_raw(160),
                attempts: 1,
            },
            reference_height: BlockHeight::from_raw(150),
            terminal: None,
            wait: None,
        }],
        ..PendingPostParts::default()
    });
    let (lifecycle, _) = Lifecycle::load(kept, &facts, Tick::default()).expect("load");
    assert!(matches!(
        lifecycle.state.personas[&SLOT].stage,
        Stage::Sent(_)
    ));
    assert_eq!(
        lifecycle.state.wallet.after_post.get(&SLOT),
        Some(&super::state::AfterPost::Stopped)
    );
}

/// §6.0: a gather result that arrives while the confirm's save is in flight
/// waits for the save's outcome. Run at once it would start the funding and
/// end the gather, and the confirm's undo would then put back a gathering
/// stake not agreed to, with its funding running and its gather ended. The
/// stake asks 500 and the gather holds a need of 1,000, so only the
/// confirm's commit lets it fund. Red edit: drop the undo's `covers` wait
/// in `Lifecycle::run_one`, and the funding starts before the save answers.
#[test]
fn a_delivery_to_a_machine_a_save_may_undo_waits_for_it() {
    for ok in [true, false] {
        let mut lifecycle = empty();
        let effects = lifecycle.handle(WorldEvent::Stake {
            ask: AskId(1),
            stake: stake(500),
        });
        let seq = save_of(&effects);
        let effects = lifecycle.handle(WorldEvent::Saved {
            seq,
            outcome: SaveOutcome::Confirmed,
        });
        let opening = effects
            .iter()
            .find_map(|e| match e {
                Effect::StartGather { opening, .. } => Some(*opening),
                _ => None,
            })
            .expect("the gather starts on the commit");
        let held = || WorldEvent::Gathered {
            opening,
            result: GatherResult::Held {
                need: AtomicUnits::from_raw(1_000),
                funds_returning: false,
                claimed: ChainCount::from_raw(140),
            },
        };
        lifecycle.handle(held());
        let effects = lifecycle.handle(WorldEvent::Confirm {
            ask: AskId(2),
            opening,
            amount: AtomicUnits::from_raw(1_000),
        });
        let seq = save_of(&effects);
        let effects = lifecycle.handle(held());
        assert!(
            !effects
                .iter()
                .any(|e| matches!(e, Effect::StartFunding { .. })),
            "ok = {ok}: {effects:?}"
        );
        let effects = lifecycle.handle(WorldEvent::Saved {
            seq,
            outcome: written(ok),
        });
        let funds = effects
            .iter()
            .any(|e| matches!(e, Effect::StartFunding { .. }));
        assert_eq!(funds, ok, "ok = {ok}: {effects:?}");
        assert_eq!(
            matches!(lifecycle.state.open, Open::Building { .. }),
            ok,
            "ok = {ok}"
        );
    }
}

/// A close while a tick waits behind a save drops the tick: when the save
/// answers, the closed owner starts nothing. Red edit: keep the queue on a
/// close in `Lifecycle::handle`, and the waiting tick starts the post's
/// round after the close.
#[test]
fn a_close_drops_the_work_waiting_on_a_save() {
    let mut lifecycle = planned();
    // A withdrawal's save is in flight; the due tick waits behind it.
    let effects = lifecycle.handle(WorldEvent::Unstake {
        ask: AskId(7),
        slot: SLOT,
    });
    let seq = save_of(&effects);
    lifecycle.handle(WorldEvent::Tick(Box::new(plan_tick(150))));
    lifecycle.handle(WorldEvent::Close);
    let effects = lifecycle.handle(WorldEvent::Saved {
        seq,
        outcome: SaveOutcome::Failed,
    });
    assert!(
        !effects.iter().any(|e| matches!(
            e,
            Effect::StartRound { .. } | Effect::Save { .. } | Effect::BeginServing { .. }
        )),
        "{effects:?}"
    );
}
