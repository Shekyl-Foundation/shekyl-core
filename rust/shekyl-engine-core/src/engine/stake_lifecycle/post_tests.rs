// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A stake from its plan's due to its post's end (`STAKE_LIFECYCLE_TABLES.md`
//! §6.2): the withdrawal while it is signed, what a signature writes, the
//! entry gap, a signed post's refusal of a withdrawal, and a sent post's
//! end date. Each assert reads the save the owner starts, or its answer.

use std::collections::{BTreeMap, BTreeSet};

use shekyl_engine_state::pending_post_block::{
    EntryGap, OutcomeKind, PendingPostParts, PendingPostState, PlanEnding, PlanWait, RecordKind,
    TerminalCause,
};
use shekyl_types::{BlockCount, BlockHeight, ChainCount, GlobalOutputIndex, PSlot};

use super::ending_tests::{proved, tick};
use super::tests::{
    acts, answer_save, answers, persona, plan, plan_scan, plan_tick, planned, post_round,
    proving_post, saved_record, sent, sent_block, signed, DUE, FUNDING, SLOT,
};
use super::*;
use crate::engine::pscan::end_date::test_scan::scanned_through;

fn unstake(ask: u64, slot: PSlot) -> WorldEvent {
    WorldEvent::Unstake {
        ask: AskId(ask),
        slot,
    }
}

fn saved_parts(effects: &[Effect]) -> PendingPostParts {
    saved_record(effects).into_parts()
}

fn saves(effects: &[Effect]) -> bool {
    effects.iter().any(|e| matches!(e, Effect::Save { .. }))
}

/// `U4` at `P3`: a withdrawal while the post is proved ends the round, and
/// its save holds the ended plan; the commit answers it, and the round's
/// late signature saves nothing. Red edit: drop the `EndRound` from the
/// `Unstake` arm of `persona::bonding`'s proving stage.
#[test]
fn a_withdrawal_while_the_post_is_proved_wins() {
    let (mut lifecycle, round) = proving_post();
    let effects = lifecycle.handle(unstake(7, SLOT));
    assert!(effects.contains(&Effect::EndRound { round }), "{effects:?}");
    let parts = saved_parts(&effects);
    assert!(parts.plans.is_empty() && parts.posts.is_empty());
    assert_eq!(parts.ended_plans.len(), 1);
    assert_eq!(parts.ended_plans[0].ending, PlanEnding::Withdrawn);
    let commit = answer_save(&mut lifecycle, &effects, true);
    assert_eq!(answers(&commit), vec![Answer::Done(Done::Withdrawn)]);

    let late = lifecycle.handle(WorldEvent::Proved {
        round,
        result: signed(FUNDING),
        reading: None,
    });
    assert_eq!(late, Vec::new(), "the ended round's signature is dropped");
}

/// The re-sign round a tick started.
fn resign_round(effects: &[Effect]) -> Option<RoundId> {
    effects.iter().find_map(|e| match e {
        Effect::StartRound {
            round,
            what: RoundKind::Resign { .. },
            ..
        } => Some(*round),
        _ => None,
    })
}

/// A signature clears the wait its row carried. A plan whose round answered
/// with a wait is saved with it, and the post its next round signs carries
/// none. An unsent post signed again takes the new bytes and reference and
/// drops the wait its earlier re-sign wrote. A sent post is never signed
/// again: at a tip that ages an unsent post it is offered as it is.
///
/// Red edits: carry the plan's wait onto the signed post (`wait: plan.wait`);
/// keep the wait on a post signed again (drop `post.wait = None`).
#[test]
fn a_signature_clears_the_wait_and_only_an_unsent_post_is_signed_again() {
    // The plan: its round waits, then signs.
    let (mut lifecycle, round) = proving_post();
    let effects = lifecycle.handle(WorldEvent::Proved {
        round,
        result: ProofResult::Wait(PlanWait::FeeAboveFunding),
        reading: None,
    });
    let parts = saved_parts(&effects);
    assert_eq!(parts.plans.len(), 1, "the plan stays a plan");
    assert_eq!(parts.plans[0].wait, Some(PlanWait::FeeAboveFunding));
    answer_save(&mut lifecycle, &effects, true);

    let effects = lifecycle.handle(tick(plan_tick(DUE + 1)));
    let round = post_round(&effects).expect("the waiting plan's round starts again");
    let effects = lifecycle.handle(WorldEvent::Proved {
        round,
        result: signed(FUNDING),
        reading: None,
    });
    let parts = saved_parts(&effects);
    assert!(parts.plans.is_empty(), "the post takes the plan's place");
    assert_eq!(parts.posts[0].wait, None);
    assert_eq!(parts.posts[0].state, PendingPostState::Pending);
    answer_save(&mut lifecycle, &effects, true);

    // The unsent post: the onion is down, so it is signed again once it
    // has aged, and not sent.
    let dark = |tip: u64| {
        let mut at = plan_tick(tip);
        at.onion_up.clear();
        tick(at)
    };
    let effects = lifecycle.handle(dark(DUE + 3));
    let round = resign_round(&effects).expect("an aged post is signed again");
    let effects = lifecycle.handle(WorldEvent::Proved {
        round,
        result: ProofResult::Wait(PlanWait::NodeSyncing),
        reading: None,
    });
    assert_eq!(
        saved_parts(&effects).posts[0].wait,
        Some(PlanWait::NodeSyncing)
    );
    answer_save(&mut lifecycle, &effects, true);

    let effects = lifecycle.handle(dark(DUE + 4));
    let round = resign_round(&effects).expect("the waiting post is signed again");
    let effects = lifecycle.handle(WorldEvent::Proved {
        round,
        result: ProofResult::Signed {
            tx_bytes: vec![4; 8],
            reference_height: BlockHeight::from_raw(147),
            spent: vec![GlobalOutputIndex::from_raw(FUNDING)],
        },
        reading: None,
    });
    let parts = saved_parts(&effects);
    assert_eq!(parts.posts[0].tx_bytes, vec![4; 8]);
    assert_eq!(parts.posts[0].reference_height, BlockHeight::from_raw(147));
    assert_eq!(parts.posts[0].wait, None);
    assert_eq!(parts.posts[0].state, PendingPostState::Pending);

    // The sent post, at a tip far past its reference.
    let mut lifecycle = sent();
    let effects = lifecycle.handle(tick(plan_tick(170)));
    assert!(
        !effects
            .iter()
            .any(|e| matches!(e, Effect::StartRound { .. })),
        "a sent post starts no round: {effects:?}"
    );
    assert_eq!(saved_parts(&effects).posts[0].tx_bytes, vec![9; 4]);
    let commit = answer_save(&mut lifecycle, &effects, true);
    assert_eq!(acts(&commit), 1, "it is offered as it was sent");
}

/// `U4` at `P5` and `P7`: a signed post and a sent post refuse a withdrawal,
/// save nothing and stay. Red edit: refuse `Stage` in place of
/// `BondConfirming` in the unsent post's `Unstake` arm.
#[test]
fn a_signed_or_sent_post_refuses_withdrawal() {
    let refused = vec![Effect::Answer {
        ask: AskId(7),
        answer: Answer::Refused(Refusal::BondConfirming),
    }];
    let mut unsent = proved(signed(FUNDING));
    assert_eq!(unsent.handle(unstake(7, SLOT)), refused, "a signed post");
    let mut sent = sent();
    assert_eq!(sent.handle(unstake(7, SLOT)), refused, "a sent post");
}

/// The slot of the persona that serves while the plan at [`SLOT`] comes due.
const BEFORE: PSlot = PSlot::from_raw(5);

/// A wallet whose plan at [`SLOT`] holds its funding, with the entry gap
/// `gap` in the file, beside a bonded persona at [`BEFORE`] that serves:
/// the scan holds its bond. It loads ten blocks before the plan's due.
pub(super) fn behind_a_serving_persona(gap: Option<EntryGap>) -> Lifecycle {
    let mut waiting = plan(SLOT, persona(3), &[FUNDING]);
    waiting.entry_gap = gap;
    let parts = PendingPostParts {
        plans: vec![waiting],
        ..PendingPostParts::default()
    };
    let facts = LoadFacts {
        bonded: BTreeMap::from([(BEFORE, persona(5))]),
        ..LoadFacts::default()
    };
    let snapshot = Tick {
        tip: ChainCount::from_raw(DUE - 10),
        scan: plan_scan(DUE - 10).confirmed(persona(5)).evidence(),
        ..Tick::default()
    };
    let (lifecycle, _) = Lifecycle::load(PendingPostBlock::from_parts(parts), &facts, snapshot)
        .expect("the file loads");
    assert_eq!(
        lifecycle.state.wallet.active,
        Some(BEFORE),
        "the persona whose bond the scan holds serves"
    );
    lifecycle
}

fn lane_down(gap: u64) -> WorldEvent {
    WorldEvent::ServingDown {
        gap: BlockCount::from_raw(gap),
    }
}

/// The entry gap (SV-Q7): one per stop the plan waited for. A plan due
/// while another persona serves is saved as waiting for that persona's
/// drop. The lane down gives it no gap while that persona serves. Once it
/// has stopped, the lane down gives the gap, drawn from the tip, and the
/// plan no longer says it waits for the other persona; a second lane down
/// gives no second gap. A plan holding a gap that comes due while another
/// persona serves waits for a drop again. A plan that never waited, and a
/// signed post, take none.
///
/// Red edits: end the gap at the tip alone in the `ServingDown` arm; leave
/// the plan as it is when another persona serves at its due.
#[test]
fn a_plan_takes_one_gap_per_stop_it_waited_for() {
    let mut lifecycle = behind_a_serving_persona(None);
    let effects = lifecycle.handle(tick(plan_tick(DUE)));
    assert!(post_round(&effects).is_none(), "another persona serves");
    let parts = saved_parts(&effects);
    assert_eq!(parts.plans[0].entry_gap, Some(EntryGap::AwaitingDrop));
    assert_eq!(parts.plans[0].wait, Some(PlanWait::PredecessorServing));
    answer_save(&mut lifecycle, &effects, true);

    assert_eq!(
        lifecycle.handle(lane_down(30)),
        Vec::new(),
        "the lane is down while the other persona serves: no gap"
    );

    // The other persona stops.
    lifecycle.handle(unstake(1, BEFORE));
    let effects = lifecycle.handle(WorldEvent::Ledger {
        slot: BEFORE,
        ok: true,
    });
    assert!(effects.contains(&Effect::EndServing { slot: BEFORE }));

    let effects = lifecycle.handle(lane_down(30));
    let parts = saved_parts(&effects);
    assert_eq!(
        parts.plans[0].entry_gap,
        Some(EntryGap::Until(ChainCount::from_raw(DUE + 30)))
    );
    assert_eq!(parts.plans[0].wait, None);
    answer_save(&mut lifecycle, &effects, true);
    assert_eq!(
        lifecycle.handle(lane_down(40)),
        Vec::new(),
        "one gap for the one stop"
    );

    // A gap from an earlier stop, and another persona serving at the due.
    let mut lifecycle = behind_a_serving_persona(Some(EntryGap::Until(ChainCount::from_raw(120))));
    let effects = lifecycle.handle(tick(plan_tick(DUE)));
    assert_eq!(
        saved_parts(&effects).plans[0].entry_gap,
        Some(EntryGap::AwaitingDrop)
    );

    // A plan that never waited, and a signed post.
    let mut never_waited = planned();
    assert_eq!(never_waited.handle(lane_down(30)), Vec::new());
    let mut unsent = proved(signed(FUNDING));
    assert_eq!(unsent.handle(lane_down(30)), Vec::new());
}

/// A plan waits behind a serving persona whose stop the ledger saved and
/// answered as refused. The owner holds that persona serving, so the lane
/// down gives the plan no gap. The tick that carries the ledger's stop ends
/// its serving, and the next lane down gives the gap.
///
/// Red edit: answer `Step::none()` for `PersonaEvent::StopSaved` in
/// `persona::ended::bonded`, and the plan never takes its gap.
#[test]
fn a_plan_takes_its_gap_once_the_ledgers_stop_is_read() {
    let mut lifecycle = behind_a_serving_persona(None);
    let effects = lifecycle.handle(tick(plan_tick(DUE)));
    assert_eq!(
        saved_parts(&effects).plans[0].entry_gap,
        Some(EntryGap::AwaitingDrop)
    );
    answer_save(&mut lifecycle, &effects, true);

    lifecycle.handle(unstake(1, BEFORE));
    let effects = lifecycle.handle(WorldEvent::Ledger {
        slot: BEFORE,
        ok: false,
    });
    assert!(!effects.contains(&Effect::EndServing { slot: BEFORE }));
    assert_eq!(
        lifecycle.handle(lane_down(30)),
        Vec::new(),
        "the owner holds the other persona serving: no gap"
    );

    let effects = lifecycle.handle(tick(Tick {
        stopped: BTreeSet::from([BEFORE]),
        ..plan_tick(DUE + 1)
    }));
    assert!(effects.contains(&Effect::EndServing { slot: BEFORE }));
    assert_eq!(lifecycle.state.wallet.active, None);

    let effects = lifecycle.handle(lane_down(30));
    let parts = saved_parts(&effects);
    assert_eq!(
        parts.plans[0].entry_gap,
        Some(EntryGap::Until(ChainCount::from_raw(DUE + 1 + 30)))
    );
    assert_eq!(parts.plans[0].wait, None);
}

/// A wallet whose persona's post, funded by `funding`, was sent once
/// against reference 150: its end date is 100 blocks on.
fn sent_over(funding: &[u64]) -> Lifecycle {
    let mut parts = sent_block().into_parts();
    parts.posts[0].funding_gindexes = funding
        .iter()
        .copied()
        .map(GlobalOutputIndex::from_raw)
        .collect();
    Lifecycle::load(
        PendingPostBlock::from_parts(parts),
        &LoadFacts::default(),
        Tick::default(),
    )
    .expect("the file loads")
    .0
}

/// A tick at `tip` in which `coins` of the post's funding are unspent. No
/// onion is up, so nothing is offered.
fn holding(tip: u64, coins: &[u64]) -> WorldEvent {
    tick(Tick {
        tip: ChainCount::from_raw(tip),
        scan: scanned_through(tip - 1).coins(coins, SLOT).evidence(),
        ..Tick::default()
    })
}

/// `C3` at `P7`: a sent post's end date. Before it nothing ends. At it, a
/// post whose funding is unspent never landed and ends expired, or with the
/// node's refusal when one was recorded; a post one of whose coins is gone
/// ends spent elsewhere, refused or not. Each leaves an ended plan with the
/// post's own funding and an outcome marked sent, and ends the persona's
/// serving. A post whose every coin is gone with no match seen is held: it
/// stays, before its end date and after.
///
/// Red edits: label a spent-elsewhere post's ended plan `NeverLanded` in
/// `released_post_ending`; end a held post at its end date.
#[test]
fn a_sent_post_ends_at_its_end_date_and_a_held_one_stays() {
    let refusal = TerminalCause::FeeTooLow;
    let cases = [
        (
            "unspent",
            &[11][..],
            false,
            &[11][..],
            PlanEnding::NeverLanded,
            OutcomeKind::Expired,
        ),
        (
            "unspent and refused",
            &[11][..],
            true,
            &[11][..],
            PlanEnding::NeverLanded,
            OutcomeKind::Rejected(refusal),
        ),
        (
            "one coin gone",
            &[11, 12][..],
            false,
            &[12][..],
            PlanEnding::SpentElsewhere,
            OutcomeKind::SpentElsewhere,
        ),
        (
            "one coin gone and refused",
            &[11, 12][..],
            true,
            &[12][..],
            PlanEnding::SpentElsewhere,
            OutcomeKind::SpentElsewhere,
        ),
    ];
    for (name, funding, refused, unspent, ending, outcome) in cases {
        let mut lifecycle = sent_over(funding);
        if refused {
            let effects = lifecycle.handle(WorldEvent::Answered {
                slot: SLOT,
                kind: RecordKind::Post,
                answer: NodeAnswer::Refused(refusal),
            });
            answer_save(&mut lifecycle, &effects, true);
        }
        let before = lifecycle.handle(holding(200, unspent));
        assert!(!saves(&before), "{name}: nothing ends before the end date");

        let effects = lifecycle.handle(holding(300, unspent));
        let parts = saved_parts(&effects);
        assert!(parts.posts.is_empty(), "{name}: the post leaves");
        assert_eq!(parts.ended_plans.len(), 1, "{name}");
        let ended = &parts.ended_plans[0];
        assert_eq!(ended.ending, ending, "{name}");
        assert_eq!(
            ended.funding_gindexes,
            funding
                .iter()
                .copied()
                .map(GlobalOutputIndex::from_raw)
                .collect::<Vec<_>>(),
            "{name}"
        );
        assert_eq!(ended.awaiting_funding, None, "{name}");
        assert_eq!(parts.outcomes.len(), 1, "{name}");
        let written = &parts.outcomes[0];
        assert_eq!(written.kind, RecordKind::Post, "{name}");
        assert_eq!(written.outcome, outcome, "{name}");
        assert_eq!(written.at_height, BlockHeight::from_raw(299), "{name}");
        assert!(written.sent, "{name}: its bytes left");
        assert!(
            effects.contains(&Effect::EndServing { slot: SLOT }),
            "{name}: {effects:?}"
        );
    }

    let mut held = sent_over(&[11]);
    for tip in [200, 300] {
        let effects = held.handle(holding(tip, &[]));
        assert!(
            !saves(&effects),
            "a post whose every coin is gone is held at {tip}: {effects:?}"
        );
    }
    assert_eq!(
        held.handle(unstake(7, SLOT)),
        vec![Effect::Answer {
            ask: AskId(7),
            answer: Answer::Refused(Refusal::BondConfirming),
        }],
        "the held post is still the persona's sent post"
    );
}
