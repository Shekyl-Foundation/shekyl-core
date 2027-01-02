// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Rules of the entry gap, a close and a withdrawal that no other file here pins.

use shekyl_engine_state::pending_post_block::{EntryGap, PendingPostParts, SlashedExit};
use shekyl_types::{BlockCount, BlockHeight, ChainCount, GlobalOutputIndex, PSlot};
use shekyl_units::AtomicUnits;

use super::ending_tests::tick;
use super::post_tests::behind_a_serving_persona;
use super::tests::{
    answer_save, answers, claim_tick, empty, gathering, persona, plan, plan_tick, post_round,
    proving_post, saved_record, signed, stake, DUE, FUNDING, SLOT,
};
use super::*;

/// The slot of the persona that serves in [`behind_a_serving_persona`],
/// and of the slashed persona in [`a_loaded_stake_beside_a_slashed_persona`].
const BEFORE: PSlot = PSlot::from_raw(5);

fn unstake(ask: u64, slot: PSlot) -> WorldEvent {
    WorldEvent::Unstake {
        ask: AskId(ask),
        slot,
    }
}

/// The serving lane is down, with the entry gap `gap` drawn for a plan
/// that waits for it.
fn lane_down(gap: u64) -> WorldEvent {
    WorldEvent::ServingDown {
        gap: BlockCount::from_raw(gap),
    }
}

fn saved_parts(effects: &[Effect]) -> PendingPostParts {
    saved_record(effects).into_parts()
}

/// Whether `effects` save anything, start a round or ask a round's
/// reference.
fn begins(effects: &[Effect]) -> bool {
    effects.iter().any(|e| {
        matches!(
            e,
            Effect::Save { .. } | Effect::StartRound { .. } | Effect::AskReference { .. }
        )
    })
}

/// Whether `effects` ask a funding send's fate or send one again.
fn offers_the_funding(effects: &[Effect]) -> bool {
    effects
        .iter()
        .any(|e| matches!(e, Effect::AskFates { .. } | Effect::ResendFunding { .. }))
}

/// A wallet whose plan at [`SLOT`] came due while the persona at
/// [`BEFORE`] served, and is saved as waiting for that persona's drop.
/// That persona has since stopped, by its own withdrawal, which the ledger
/// recorded. The serving lane has not been seen down since.
fn behind_a_stopped_persona() -> Lifecycle {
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
        ok: true,
    });
    assert!(
        effects.contains(&Effect::EndServing { slot: BEFORE }),
        "the other persona stops: {effects:?}"
    );
    lifecycle
}

/// A plan that waits for another persona's drop begins nothing at that
/// persona's stop. Between the stop and the serving lane being seen down,
/// the plan is past its due and no persona serves, and a tick still starts
/// no round, saves nothing and begins no persona's serving. The plan goes
/// on waiting for the drop: the lane down that follows gives it its gap,
/// counted from the tip the lane is seen down at.
///
/// Red edit: drop the `plan.entry_gap == Some(EntryGap::AwaitingDrop)`
/// return from the `Due` arm of `persona::bonding::planned`, and the first
/// tick after the stop starts the post's round with no gap.
#[test]
fn a_tick_between_a_stop_and_the_lane_down_begins_nothing() {
    let mut lifecycle = behind_a_stopped_persona();
    assert_eq!(lifecycle.serving(), None, "the other persona has stopped");

    for tip in [DUE + 1, DUE + 2] {
        let effects = lifecycle.handle(tick(plan_tick(tip)));
        assert!(
            !begins(&effects),
            "at {tip}: past its due, with no gap yet: {effects:?}"
        );
        assert_eq!(
            lifecycle.serving(),
            None,
            "at {tip}: nothing begins serving at the stop"
        );
    }

    let effects = lifecycle.handle(lane_down(30));
    assert_eq!(
        saved_parts(&effects).plans[0].entry_gap,
        Some(EntryGap::Until(ChainCount::from_raw(DUE + 2 + 30))),
        "the plan still waited for the drop"
    );
    assert!(post_round(&effects).is_none(), "the gap begins no round");
}

/// A plan that came due while another persona served is signed at the end
/// of its entry gap, and the gap is counted from the tip the serving lane
/// is seen down at after that persona's stop, not from the plan's own due
/// nor from the tip of the stop (`SINGLE_STAKE_ENTRY.md` SV-Q7). The
/// persona stops at the plan's due, and the lane is seen down five blocks
/// later, with a gap of 30 blocks. Thirty blocks after the due no round
/// starts, nor one block before the gap's end; at the gap's end the post's
/// round starts and the persona serves, and the post it signs carries the
/// gap's end as its due.
///
/// Red edit: return `due` for `Some(EntryGap::Until(_))` in
/// `bond_plan::plan_due`, and the round starts at the first tick after the
/// lane is down.
#[test]
fn a_plan_is_signed_at_the_end_of_the_gap_counted_from_the_lane_down() {
    let seen_down = DUE + 5;
    let gap_end = seen_down + 30;
    let mut lifecycle = behind_a_stopped_persona();
    lifecycle.handle(tick(plan_tick(seen_down)));
    let effects = lifecycle.handle(lane_down(30));
    assert_eq!(
        saved_parts(&effects).plans[0].entry_gap,
        Some(EntryGap::Until(ChainCount::from_raw(gap_end)))
    );
    answer_save(&mut lifecycle, &effects, true);

    for tip in [DUE + 30, gap_end - 1] {
        let effects = lifecycle.handle(tick(plan_tick(tip)));
        assert!(
            !begins(&effects),
            "at {tip}: the gap has not ended: {effects:?}"
        );
        assert_eq!(lifecycle.serving(), None, "at {tip}");
    }

    let effects = lifecycle.handle(tick(plan_tick(gap_end)));
    let round = post_round(&effects).expect("the round starts at the gap's end");
    assert_eq!(lifecycle.serving(), Some(SLOT));
    let effects = lifecycle.handle(WorldEvent::Proved {
        round,
        result: signed(FUNDING),
        reading: None,
    });
    assert_eq!(
        saved_parts(&effects).posts[0].due,
        ChainCount::from_raw(gap_end),
        "the signed post's due is the gap's end"
    );
}

/// A funding send the node reports as confirmed is not sent again. The
/// plan waits for the wallet's own scan to find the output: the answer
/// sends nothing, saves nothing and ends nothing. The tick whose scan
/// holds the output saves it on the plan, and from that tick on no fate is
/// asked and nothing is sent again. The plan's due is counted from the
/// output the scan found: one block before it no round starts, and at it
/// the post's round starts.
///
/// Red edit: move `FundingFateSeen::Landed` into the `Pending if !resent`
/// arm of `persona::bonding::unresolved`, and the confirmed send is sent
/// again.
#[test]
fn a_funding_send_that_landed_is_not_sent_again() {
    let not_found = PendingPostBlock::from_parts(PendingPostParts {
        plans: vec![plan(SLOT, persona(3), &[])],
        ..PendingPostParts::default()
    });
    let (mut lifecycle, _) =
        Lifecycle::load(not_found, &LoadFacts::default(), Tick::default()).expect("the file loads");

    let effects = lifecycle.handle(tick(claim_tick(141, &[])));
    assert!(
        effects.iter().any(|e| matches!(e, Effect::AskFates { .. })),
        "the scan has not found the funding: its fate is asked: {effects:?}"
    );
    assert_eq!(
        lifecycle.handle(WorldEvent::Fates(
            [(SLOT, FundingFateSeen::Landed)].into_iter().collect()
        )),
        Vec::new(),
        "a send that landed waits for the scan, and is not sent again"
    );

    // The scan finds the output, one block before the plan's due.
    let found = lifecycle.handle(tick(plan_tick(DUE - 1)));
    let parts = saved_parts(&found);
    assert_eq!(
        parts.plans[0].funding_gindexes,
        vec![GlobalOutputIndex::from_raw(FUNDING)],
        "the plan takes up the funding the scan found"
    );
    let after = answer_save(&mut lifecycle, &found, true);
    for (name, effects) in [("the tick that finds it", &found), ("its save", &after)] {
        assert!(!offers_the_funding(effects), "{name}: {effects:?}");
        assert!(
            post_round(effects).is_none(),
            "{name}: not before its due: {effects:?}"
        );
    }

    let effects = lifecycle.handle(tick(plan_tick(DUE)));
    assert!(!offers_the_funding(&effects), "at the due: {effects:?}");
    assert!(
        post_round(&effects).is_some(),
        "the due runs from the found funding: {effects:?}"
    );
}

/// Nobody serves after a stake is withdrawn while its post is proved. The
/// persona began serving at its due, before the proof. The withdrawal ends
/// that serving in the owner's own reading at once, while its save is
/// still in flight; the reading stays empty once the save commits, and the
/// round's late signature does not bring the persona back.
///
/// Red edit: leave `state.wallet.active` as it is in `persona::end_serving`
/// (keep only the `EndServing` effect), and the withdrawn persona is still
/// read as serving.
#[test]
fn nobody_serves_once_a_stake_is_withdrawn_while_its_post_is_proved() {
    let (mut lifecycle, round) = proving_post();
    assert_eq!(lifecycle.serving(), Some(SLOT), "it serves from its due");

    let effects = lifecycle.handle(unstake(7, SLOT));
    assert_eq!(lifecycle.serving(), None, "withdrawn, its save in flight");
    let commit = answer_save(&mut lifecycle, &effects, true);
    assert_eq!(answers(&commit), vec![Answer::Done(Done::Withdrawn)]);
    assert_eq!(lifecycle.serving(), None, "withdrawn and saved");

    lifecycle.handle(WorldEvent::Proved {
        round,
        result: signed(FUNDING),
        reading: None,
    });
    assert_eq!(
        lifecycle.serving(),
        None,
        "the ended round's signature brings nobody back"
    );
}

/// A gather's answer for `opening`: every shard is held, at a need of
/// 1,000, and `returning` says whether an earlier stake's coins are still
/// returning.
fn held(opening: OpeningId, returning: bool) -> WorldEvent {
    WorldEvent::Gathered {
        opening,
        result: GatherResult::Held {
            need: AtomicUnits::from_raw(1_000),
            funds_returning: returning,
            claimed: ChainCount::from_raw(140),
        },
    }
}

/// A session opened on a file that holds a stake not yet funded beside the
/// finding that the persona at [`BEFORE`] was slashed to zero: the state
/// in which a gather reads an earlier stake's coins as returning. The
/// stake's owner has agreed to it again in this session, and that is
/// saved. Returns the stake's opening.
fn a_loaded_stake_beside_a_slashed_persona() -> (Lifecycle, OpeningId) {
    let block = PendingPostBlock::from_parts(PendingPostParts {
        unfunded: Some(stake(1_000)),
        slashed_exits: vec![SlashedExit {
            p_slot: BEFORE,
            persona: persona(5),
            noted_at: BlockHeight::from_raw(100),
        }],
        ..PendingPostParts::default()
    });
    let (mut lifecycle, effects) =
        Lifecycle::load(block, &LoadFacts::default(), Tick::default()).expect("the file loads");
    let opening = effects
        .iter()
        .find_map(|e| match e {
            Effect::StartGather { opening, .. } => Some(*opening),
            _ => None,
        })
        .expect("the loaded stake gathers");
    let effects = lifecycle.handle(WorldEvent::Confirm {
        ask: AskId(2),
        opening,
        amount: AtomicUnits::from_raw(1_000),
    });
    let commit = answer_save(&mut lifecycle, &effects, true);
    assert_eq!(answers(&commit), vec![Answer::Done(Done::Agreed)]);
    (lifecycle, opening)
}

/// A stake that waits for an earlier stake's coins is funded once they are
/// gone, on the agreement it already holds. While a slashed persona's
/// coins are still returning, a held gather shows that the stake waits for
/// them and does nothing else. The next held gather that reads none
/// returning ends the gather and builds the funding, for the same opening
/// and the same stake; the owner is not asked to agree again.
///
/// Red edit: set `open.approved = false` in the `funds_returning` branch
/// of `open::gathered`, and the stake asks for its agreement again in
/// place of building its funding.
#[test]
fn a_stake_that_waited_for_returning_coins_is_funded_once_they_are_gone() {
    let (mut lifecycle, opening) = a_loaded_stake_beside_a_slashed_persona();

    assert_eq!(
        lifecycle.handle(held(opening, true)),
        vec![Effect::GatherShows {
            opening,
            shows: GatherShows::FundsReturning,
        }],
        "the coins still return: the stake waits and says so"
    );

    let effects = lifecycle.handle(held(opening, false));
    assert!(
        matches!(
            &effects[..],
            [
                Effect::EndGather { opening: ended },
                Effect::StartFunding {
                    opening: funded,
                    stake: built_for,
                    need,
                    ..
                },
            ] if *ended == opening
                && *funded == opening
                && *built_for == stake(1_000)
                && *need == AtomicUnits::from_raw(1_000)
        ),
        "the coins are gone: the agreed stake is funded, and nothing else: {effects:?}"
    );
}

/// A gather's answer that arrives after the wallet's close funds nothing.
/// The close ends the gather and leaves the stake as the file holds it, so
/// the stake is still open and agreed to; the closed owner takes no event
/// but a save's outcome, and the answer for the stake's own opening, with
/// every shard held, starts no funding. So for a close and for a shutdown.
///
/// Red edit: let `WorldEvent::Gathered` past the closed guard at the head
/// of `Lifecycle::handle`, as `WorldEvent::Saved` is, and the late answer
/// builds the closed wallet's funding.
#[test]
fn a_gather_answer_after_a_close_funds_nothing() {
    for (name, close) in [
        ("close", WorldEvent::Close),
        ("shutdown", WorldEvent::Shutdown),
    ] {
        let mut lifecycle = empty();
        let opening = gathering(&mut lifecycle);
        assert_eq!(
            lifecycle.handle(close),
            vec![Effect::EndGather { opening }],
            "{name}"
        );
        assert_eq!(
            lifecycle.handle(held(opening, false)),
            Vec::new(),
            "{name}: the late answer funds nothing"
        );
    }
}
