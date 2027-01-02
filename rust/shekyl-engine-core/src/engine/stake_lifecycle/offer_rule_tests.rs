// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Rules of a stake's plan, its post and its records' offers that no other file here pins.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use shekyl_engine_state::pending_post_block::{
    OutcomeKind, PendingBondPost, PendingPostParts, PendingPostState, PlanEnding, PlanWait,
    RecordKind, TerminalCause,
};
use shekyl_types::{BlockHeight, ChainCount, GlobalOutputIndex, PCanonicalId, PSlot};

use super::ending_tests::{proved, tick};
use super::record_tests::{live, proving, round_of, seal, sealed};
use super::tests::{
    acts, answer_save, claim_tick, persona, plan, plan_tick, planned, post_round, save_of,
    saved_record, sent, sent_block, signed, DUE, FUNDING, SLOT,
};
use super::*;
use crate::engine::bond_plan::PLAN_MAX_WAIT;
use crate::engine::pscan::end_date::test_scan::scanned_through;

/// The tip the records of [`proving`] and [`sealed`] are sealed at.
const TIP: u64 = 40_000;

const KINDS: [Kind; 3] = [Kind::Claim, Kind::Drain, Kind::Release];

/// A second persona's slot, above [`SLOT`].
const OTHER: PSlot = PSlot::from_raw(5);

/// The block the funding of [`planned`]'s plan is in ([`FUNDING`]).
const FUNDED_IN: u64 = 120;

fn gindex(raw: u64) -> GlobalOutputIndex {
    GlobalOutputIndex::from_raw(raw)
}

fn saves(effects: &[Effect]) -> bool {
    effects.iter().any(|e| matches!(e, Effect::Save { .. }))
}

/// Whether `effects` save, send, start a round, end a persona's serving or
/// order a retirement.
fn moves(effects: &[Effect]) -> bool {
    effects.iter().any(|e| {
        matches!(
            e,
            Effect::Save { .. }
                | Effect::Submit { .. }
                | Effect::StartRound { .. }
                | Effect::EndServing { .. }
                | Effect::RecordRetirement { .. }
        )
    })
}

fn saved_parts(effects: &[Effect]) -> PendingPostParts {
    saved_record(effects).into_parts()
}

/// A record sent first at a count of `tip` and offered `attempts` times.
fn sent_at(tip: u64, attempts: u32) -> PendingPostState {
    PendingPostState::Dispatched {
        at: ChainCount::from_raw(tip),
        attempts,
    }
}

/// The state and the reservation of the record of `kind` in the save
/// `effects` start; `None` when that save holds no such record.
fn saved_row(effects: &[Effect], kind: Kind) -> Option<(PendingPostState, Vec<GlobalOutputIndex>)> {
    let saved = saved_record(effects);
    let row = saved
        .sealed_records()
        .find(|row| row.kind == kind.record_kind())?;
    Some((row.state, row.reserved.to_vec()))
}

/// The scan's match of a persona's post lands the post and nothing else. A
/// stopped persona's bond stays matched through its cooldown: under a scan
/// that holds the persona's match, a release and a drain whose coin is
/// unspent stay, with their reservation, and are offered again. Red edit:
/// drop `record.kind == RecordKind::Post` from the match test in
/// `StakeScan`'s `judge` (`pscan/end_date.rs`), and the match lands the
/// drain and the release.
#[test]
fn a_confirmed_stake_lands_no_drain_and_no_release_of_its_persona() {
    for kind in [Kind::Drain, Kind::Release] {
        let (mut lifecycle, reserved) = sealed(kind);
        let coin = match kind {
            Kind::Drain => scanned_through(TIP).coin(11, SLOT, 1_000),
            Kind::Claim | Kind::Release => scanned_through(TIP).own_coin(7, SLOT, 1),
        };
        let matched = Tick {
            tip: ChainCount::from_raw(TIP + 1),
            scan: coin.confirmed(persona(3)).evidence(),
            ..Tick::default()
        };
        let effects = lifecycle.handle(tick(matched));
        assert_eq!(
            saved_row(&effects, kind),
            Some((sent_at(TIP, 2), reserved)),
            "{kind:?}: the record stays and its next offer is counted: {effects:?}"
        );
        let commit = answer_save(&mut lifecycle, &effects, true);
        assert_eq!(acts(&commit), 1, "{kind:?}: it is offered again");
    }
}

/// A refusal saved on a post holds it across a restart. A sent post the file
/// holds with no cause is offered again by the session that loads it; the
/// same post with the node's refusal saved on it is not, at the load or on
/// any later tick, though its onion is up and its next block could take it.
/// It stays until its end date, where it ends rejected with the cause the
/// node gave. Red edit: clear `terminal` on each post `record::decode_file`
/// loads, and the new session offers the refused post.
#[test]
fn a_post_loaded_with_its_refusal_is_not_offered_and_ends_rejected() {
    let cause = TerminalCause::FeeTooLow;
    let refused = {
        let mut earlier = sent();
        let effects = earlier.handle(WorldEvent::Answered {
            slot: SLOT,
            kind: RecordKind::Post,
            answer: NodeAnswer::Refused(cause),
        });
        saved_record(&effects)
    };
    assert_eq!(refused.posts()[0].terminal, Some(cause));

    let (_, effects) = Lifecycle::load(sent_block(), &LoadFacts::default(), plan_tick(161))
        .expect("the file loads");
    assert!(
        saves(&effects),
        "a sent post with no cause is offered again at the load: {effects:?}"
    );

    let (mut lifecycle, effects) =
        Lifecycle::load(refused, &LoadFacts::default(), plan_tick(161)).expect("the file loads");
    assert!(
        !moves(&effects),
        "the refused post is not offered at the load: {effects:?}"
    );
    for tip in [162, 163] {
        let effects = lifecycle.handle(tick(plan_tick(tip)));
        assert!(!moves(&effects), "nor at {tip}: {effects:?}");
    }

    // Its end date is block 250; its funding is unspent.
    let effects = lifecycle.handle(tick(Tick {
        tip: ChainCount::from_raw(300),
        scan: scanned_through(299).coins(&[FUNDING], SLOT).evidence(),
        ..Tick::default()
    }));
    let parts = saved_parts(&effects);
    assert!(parts.posts.is_empty(), "the post leaves at its end date");
    assert_eq!(parts.ended_plans.len(), 1);
    assert_eq!(parts.ended_plans[0].ending, PlanEnding::NeverLanded);
    let endings: Vec<_> = parts
        .outcomes
        .iter()
        .map(|o| (o.kind, o.outcome, o.sent))
        .collect();
    assert_eq!(
        endings,
        vec![(RecordKind::Post, OutcomeKind::Rejected(cause), true)]
    );
}

/// `C1`: the scan's match of a post removes the post, and with it the
/// funding it reserved, in one save, whether the file holds the post as
/// sent or as signed and not yet sent: the match is the chain's word, and
/// the mark is not weighed against it. The save holds no post, no plan, no
/// ended plan and no ending; nothing is sent, and the persona goes on
/// serving. Red edit: drop the `Stage::Unsent` arm from the `Confirmed`
/// stage of `admit::tick_stage`, and the unsent post's spent funding ends
/// it as spent elsewhere.
#[test]
fn a_confirmed_post_leaves_in_one_save_whether_it_was_sent_or_not() {
    let cases = [
        ("never marked sent", proved(signed(FUNDING))),
        ("sent", sent()),
    ];
    for (name, mut lifecycle) in cases {
        assert_eq!(lifecycle.serving(), Some(SLOT), "{name}");
        // The post spent its funding: the scan holds the match and no coin.
        let matched = Tick {
            tip: ChainCount::from_raw(DUE + 20),
            scan: scanned_through(DUE + 19).confirmed(persona(3)).evidence(),
            ..Tick::default()
        };
        let effects = lifecycle.handle(tick(matched));
        let parts = saved_parts(&effects);
        assert!(parts.posts.is_empty(), "{name}: the post leaves the file");
        assert!(parts.plans.is_empty(), "{name}");
        assert!(
            parts.ended_plans.is_empty(),
            "{name}: a confirmed post is no ending: {:?}",
            parts.ended_plans
        );
        assert!(parts.outcomes.is_empty(), "{name}: {:?}", parts.outcomes);
        assert!(
            !effects.contains(&Effect::EndServing { slot: SLOT }),
            "{name}: {effects:?}"
        );
        let commit = answer_save(&mut lifecycle, &effects, true);
        assert!(!moves(&commit), "{name}: one save, and no send: {commit:?}");
        assert_eq!(lifecycle.serving(), Some(SLOT), "{name}: it serves on");
    }
}

/// A sealed claim, drain and release is sent only on a confirmed save of
/// its seal. When that save fails, or is applied and not confirmed, nothing
/// is sent and the record is not kept: an unconfirmed write is written back
/// without it, and the owner holds until a write is confirmed. The coins it
/// reserved are free, so the next tick starts the round over them again,
/// and the record that round seals is saved as sent once, then sent. Red
/// edit: build the undo with `record: None` in `records::save`, and the
/// undone seal keeps its record and its coins.
#[test]
fn a_seal_whose_save_is_not_confirmed_sends_nothing_and_frees_its_coins() {
    for kind in KINDS {
        for outcome in [SaveOutcome::Failed, SaveOutcome::Unconfirmed] {
            let (mut lifecycle, round, reserved) = proving(kind);
            let effects = seal(&mut lifecycle, round, &reserved);
            let undone = lifecycle.handle(WorldEvent::Saved {
                seq: save_of(&effects),
                outcome,
            });
            assert_eq!(acts(&undone), 0, "{kind:?} {outcome:?}: nothing is sent");
            if outcome == SaveOutcome::Unconfirmed {
                assert!(undone.contains(&Effect::HoldRaised), "{kind:?}: {undone:?}");
                assert_eq!(
                    saved_row(&undone, kind),
                    None,
                    "{kind:?}: the file is written back without the record"
                );
                let cleared = answer_save(&mut lifecycle, &undone, true);
                assert_eq!(acts(&cleared), 0, "{kind:?}: {cleared:?}");
            } else {
                assert!(!saves(&undone), "{kind:?}: {undone:?}");
            }

            let effects = lifecycle.handle(tick(live(kind, TIP + 1)));
            let (round, again) = round_of(&effects, kind).unwrap_or_else(|| {
                panic!("{kind:?} {outcome:?}: the round starts again: {effects:?}")
            });
            assert_eq!(again, reserved, "{kind:?} {outcome:?}: over the same coins");
            let effects = seal(&mut lifecycle, round, &again);
            assert_eq!(
                saved_row(&effects, kind),
                Some((sent_at(TIP + 1, 1), reserved)),
                "{kind:?} {outcome:?}: the undone seal was not counted"
            );
            let commit = answer_save(&mut lifecycle, &effects, true);
            assert_eq!(acts(&commit), 1, "{kind:?} {outcome:?}: now it is sent");
        }
    }
}

/// Each later offer of a claim, drain and release is counted in a save
/// before its bytes leave, and leaves only once that save is confirmed.
/// When the save fails, or is applied and not confirmed, nothing is sent
/// and the offer is not counted: an unconfirmed write is written back with
/// the record as it was. The next offer, on a confirmed save, is the
/// record's second. Red edit: build the undo with `record: None` in
/// `records::save`, and the offer that never left stays counted.
#[test]
fn an_offer_whose_mark_is_not_confirmed_is_neither_sent_nor_counted() {
    for kind in KINDS {
        for outcome in [SaveOutcome::Failed, SaveOutcome::Unconfirmed] {
            let (mut lifecycle, reserved) = sealed(kind);
            let second = Some((sent_at(TIP, 2), reserved.clone()));
            let effects = lifecycle.handle(tick(live(kind, TIP + 1)));
            assert_eq!(saved_row(&effects, kind), second, "{kind:?}: {effects:?}");
            let undone = lifecycle.handle(WorldEvent::Saved {
                seq: save_of(&effects),
                outcome,
            });
            assert_eq!(acts(&undone), 0, "{kind:?} {outcome:?}: nothing is sent");
            if outcome == SaveOutcome::Unconfirmed {
                assert_eq!(
                    saved_row(&undone, kind),
                    Some((sent_at(TIP, 1), reserved.clone())),
                    "{kind:?}: the record is written back as it was"
                );
                let cleared = answer_save(&mut lifecycle, &undone, true);
                assert_eq!(acts(&cleared), 0, "{kind:?}: {cleared:?}");
            } else {
                assert!(!saves(&undone), "{kind:?}: {undone:?}");
            }

            let effects = lifecycle.handle(tick(live(kind, TIP + 2)));
            assert_eq!(
                saved_row(&effects, kind),
                second,
                "{kind:?} {outcome:?}: the offer that never left was not counted"
            );
            let commit = answer_save(&mut lifecycle, &effects, true);
            assert_eq!(acts(&commit), 1, "{kind:?} {outcome:?}: now it is sent");
        }
    }
}

/// What the ledger holds for the persona a record of `kind` belongs to in
/// [`proving`]: a serving persona's bond for a claim, a stopped one's for a
/// release, and nothing for the drain of a plan that ended unbonded.
fn ledger_of(kind: Kind) -> LoadFacts {
    match kind {
        Kind::Drain => LoadFacts::default(),
        Kind::Claim | Kind::Release => LoadFacts {
            bonded: BTreeMap::from([(SLOT, persona(3))]),
            stopped: if kind == Kind::Release {
                BTreeSet::from([SLOT])
            } else {
                BTreeSet::new()
            },
            ..LoadFacts::default()
        },
    }
}

/// A claim, a drain and a release are offered again only by the session
/// that sent them. The session that sealed one offers it again on the next
/// tick; a session that loads it from the file offers nothing, at the load
/// or after, though the record's coin is unspent and its next block could
/// take it. The record stays until its end date, where it ends expired,
/// marked as sent. Red edit: load a record as `heard: Some(Heard::Unjudged)`
/// in `record::sealed_drain` (or `sealed_claim`, `sealed_release`), and the
/// new session offers it.
#[test]
fn a_record_sent_in_an_earlier_session_is_never_offered_again() {
    for kind in KINDS {
        let (mut same_session, _) = sealed(kind);
        let effects = same_session.handle(tick(live(kind, TIP + 1)));
        assert!(
            saves(&effects),
            "{kind:?}: the session that sent it offers it again: {effects:?}"
        );

        // The file as the seal's save wrote it: the record, sent once.
        let (mut earlier, round, reserved) = proving(kind);
        let file = saved_record(&seal(&mut earlier, round, &reserved));
        assert!(
            file.sealed_records()
                .any(|row| row.kind == kind.record_kind()),
            "{kind:?}: the file holds the record"
        );

        let (mut lifecycle, effects) =
            Lifecycle::load(file, &ledger_of(kind), live(kind, TIP + 1)).expect("the file loads");
        assert!(
            !moves(&effects),
            "{kind:?}: nothing is offered at the load: {effects:?}"
        );
        for tip in [TIP + 2, TIP + 3] {
            let effects = lifecycle.handle(tick(live(kind, tip)));
            assert!(!moves(&effects), "{kind:?} at {tip}: {effects:?}");
        }

        // Its end date is 100 blocks past its reference, below this scan.
        let effects = lifecycle.handle(tick(live(kind, TIP + 200)));
        assert_eq!(
            saved_row(&effects, kind),
            None,
            "{kind:?}: the record leaves at its end date"
        );
        let endings: Vec<_> = saved_parts(&effects)
            .outcomes
            .iter()
            .map(|o| (o.kind, o.outcome, o.sent))
            .collect();
        assert_eq!(
            endings,
            vec![(kind.record_kind(), OutcomeKind::Expired, true)],
            "{kind:?}"
        );
    }
}

/// `C5` reads a missing funding coin as spent only from a scan that has
/// verified the funding's block. A scan one block short of it that holds
/// no such coin has not seen the funding yet: the plan, or the signed post
/// not yet sent, stays, nothing is saved and no serving ends. The scan
/// that covers the block without the coin ends the stake as spent
/// elsewhere. Red edit: drop `scan.covers(through)` from the
/// `SpentElsewhere` stage of `admit::tick_stage`, and the short scan ends
/// the stake.
#[test]
fn a_funding_missing_from_a_scan_short_of_its_block_is_not_a_spend() {
    // No onion is up, so the signed post is not selected either.
    let without_the_coin = |through: u64| {
        tick(Tick {
            tip: ChainCount::from_raw(DUE + 1),
            scan: scanned_through(through).evidence(),
            ..Tick::default()
        })
    };
    let cases = [
        ("a plan", planned()),
        ("a signed post", proved(signed(FUNDING))),
    ];
    for (name, mut lifecycle) in cases {
        let effects = lifecycle.handle(without_the_coin(FUNDED_IN - 1));
        assert!(
            !moves(&effects),
            "{name}: a scan short of the funding's block ends nothing: {effects:?}"
        );

        let effects = lifecycle.handle(without_the_coin(FUNDED_IN));
        let parts = saved_parts(&effects);
        assert!(
            parts.plans.is_empty() && parts.posts.is_empty(),
            "{name}: the scan that covers the block ends it"
        );
        assert_eq!(parts.ended_plans.len(), 1, "{name}");
        assert_eq!(
            parts.ended_plans[0].ending,
            PlanEnding::SpentElsewhere,
            "{name}"
        );
        assert_eq!(parts.outcomes.len(), 1, "{name}");
        assert_eq!(
            parts.outcomes[0].outcome,
            OutcomeKind::SpentElsewhere,
            "{name}"
        );
    }
}

/// Only a limited wait runs a plan's maximum wait. A plan whose round last
/// answered with a temporary reason (the node unreachable or syncing, the
/// wallet behind, the shard fetch busy) is never ended by waiting: at its
/// maximum wait past its due, and long after, nothing is saved, no serving
/// ends and its round starts again. A plan waiting for a limited reason ends
/// waited out at that same tip. Red edit: test `plan.wait.is_some()` in
/// place of `plan.wait.is_some_and(PlanWait::is_limited)` in the `Due` arm
/// of `persona::bonding::planned`, and a temporary wait ends the plan.
#[test]
fn a_plan_waiting_for_a_temporary_reason_is_never_waited_out() {
    let limit = DUE + PLAN_MAX_WAIT.to_raw();

    let mut limited = proved(ProofResult::Wait(PlanWait::FeeAboveFunding));
    let effects = limited.handle(tick(plan_tick(limit)));
    assert_eq!(
        saved_parts(&effects).ended_plans[0].ending,
        PlanEnding::WaitedOut,
        "a limited wait ends at the maximum"
    );

    for wait in [
        PlanWait::NodeUnreachable,
        PlanWait::NodeSyncing,
        PlanWait::WalletBehind,
        PlanWait::ShardFetchBusy,
    ] {
        for tip in [limit, limit + PLAN_MAX_WAIT.to_raw()] {
            let mut lifecycle = proved(ProofResult::Wait(wait));
            let effects = lifecycle.handle(tick(plan_tick(tip)));
            assert!(
                !saves(&effects),
                "{wait:?} at {tip}: the plan is not ended: {effects:?}"
            );
            assert!(
                !effects.contains(&Effect::EndServing { slot: SLOT }),
                "{wait:?} at {tip}: {effects:?}"
            );
            assert!(
                post_round(&effects).is_some(),
                "{wait:?} at {tip}: still due, its round starts again: {effects:?}"
            );
        }
    }
}

/// The pending file of a stake whose funding send was saved and whose
/// output the scan has not found: its plan holds no funding.
fn funding_not_found() -> PendingPostBlock {
    PendingPostBlock::from_parts(PendingPostParts {
        plans: vec![plan(SLOT, persona(3), &[])],
        ..PendingPostParts::default()
    })
}

/// A session opened on [`funding_not_found`], and the load's effects.
fn opened_before_the_funding() -> (Lifecycle, Vec<Effect>) {
    Lifecycle::load(funding_not_found(), &LoadFacts::default(), Tick::default())
        .expect("the file loads")
}

/// The fate of the funding send of the plan at [`SLOT`], as `D3` reads it.
fn fate(seen: FundingFateSeen) -> WorldEvent {
    WorldEvent::Fates(BTreeMap::from([(SLOT, seen)]))
}

/// How many of `effects` resend a funding.
fn resends(effects: &[Effect]) -> usize {
    effects
        .iter()
        .filter(|e| matches!(e, Effect::ResendFunding { .. }))
        .count()
}

/// `D3` pending at `P1`: while the funding send may still land and the scan
/// has not found its output, the plan waits, however late the tip. Each
/// tick asks the send's fate and does nothing else; each pending answer
/// saves nothing, starts no round, ends no serving and retires nothing.
/// The plan is still live: the tick whose scan holds the funding takes it
/// up. Red edit: in the `Fate` arm of `persona::bonding::unresolved`, move
/// the plain `FundingFateSeen::Pending` from the `Step::none()` arm to the
/// `Unfunded` arm's `end_plan`, and the second pending answer ends the
/// plan.
#[test]
fn a_plan_waits_while_its_funding_send_may_still_land() {
    let (mut lifecycle, _) = opened_before_the_funding();
    let asked = Effect::AskFates {
        sends: vec![(SLOT, plan(SLOT, persona(3), &[]).funding_tx)],
    };
    let late = 1_000_000;
    for tip in [141, DUE + PLAN_MAX_WAIT.to_raw() + 1, late] {
        let effects = lifecycle.handle(tick(claim_tick(tip, &[])));
        assert!(effects.contains(&asked), "at {tip}: {effects:?}");
        assert!(!moves(&effects), "at {tip}: {effects:?}");
        let effects = lifecycle.handle(fate(FundingFateSeen::Pending));
        assert!(
            !moves(&effects),
            "at {tip}: a pending send changes nothing: {effects:?}"
        );
    }

    let effects = lifecycle.handle(tick(plan_tick(late + 1)));
    let parts = saved_parts(&effects);
    assert_eq!(parts.plans.len(), 1, "the plan is still the plan");
    assert_eq!(parts.plans[0].funding_gindexes, vec![gindex(FUNDING)]);
    assert!(parts.ended_plans.is_empty() && parts.outcomes.is_empty());
}

/// A funding send the file holds, still pending, is sent again once in
/// each session that finds it so, and never once a tick. The first pending
/// answer of a session resends the plan's own funding transaction; every
/// later one in that session does nothing. A session opened again on the
/// same file resends once more. Red edit: leave `resent` as it was (drop
/// `resent: true`) in the `Pending if !resent` arm of
/// `persona::bonding::unresolved`, and every pending answer resends.
#[test]
fn a_pending_funding_send_is_resent_once_a_session() {
    let funding_tx = plan(SLOT, persona(3), &[]).funding_tx;
    for session in ["the first session", "the next session"] {
        let (mut lifecycle, effects) = opened_before_the_funding();
        assert_eq!(
            resends(&effects),
            0,
            "{session}: none before a fate is read"
        );

        let effects = lifecycle.handle(tick(claim_tick(141, &[])));
        assert_eq!(resends(&effects), 0, "{session}: {effects:?}");
        let effects = lifecycle.handle(fate(FundingFateSeen::Pending));
        assert_eq!(
            effects,
            vec![Effect::ResendFunding {
                slot: SLOT,
                tx: funding_tx,
            }],
            "{session}: the first pending answer resends the saved send"
        );

        for tip in [142, 143, 144] {
            let effects = lifecycle.handle(tick(claim_tick(tip, &[])));
            assert_eq!(resends(&effects), 0, "{session} at {tip}: {effects:?}");
            let effects = lifecycle.handle(fate(FundingFateSeen::Pending));
            assert_eq!(
                effects,
                Vec::new(),
                "{session} at {tip}: never a second resend"
            );
        }
    }
}

/// A sent post of `id` at `slot`, as [`sent_block`]'s is, proved against
/// `reference`, funded by `funding`, its bytes all `bytes`.
fn sent_post(
    slot: PSlot,
    id: PCanonicalId,
    reference: u64,
    funding: u64,
    bytes: u8,
) -> PendingBondPost {
    let mut post = sent_block().into_parts().posts.remove(0);
    post.p_slot = slot;
    post.persona = id;
    post.reference_height = BlockHeight::from_raw(reference);
    post.funding_gindexes = vec![gindex(funding)];
    post.tx_bytes = vec![bytes; 4];
    post
}

/// One post is selected a tick, and the choice is fixed: the post with the
/// lowest reference, then the lowest persona id, whatever slot it sits at.
/// Two sent posts wait unjudged with both onions up. The tick's save counts
/// an offer of the chosen one alone, and its commit sends that post's own
/// bytes and starts no second save. Once the node admits it, the next tick
/// takes the other, and then no tick offers either. Red edit: push a
/// `Select` for every candidate in place of `candidates.first()` in
/// `admit::plans`, and the first save's commit starts the second post's.
#[test]
fn one_post_is_selected_a_tick_lowest_reference_then_persona() {
    let first_at = ChainCount::from_raw(160);
    let offers = |parts: &PendingPostParts, slot: PSlot| {
        parts
            .posts
            .iter()
            .find(|post| post.p_slot == slot)
            .map(|post| post.state)
    };
    let submit = |slot: PSlot, bytes: u8| Effect::Submit {
        slot,
        kind: RecordKind::Post,
        tx_bytes: vec![bytes; 4],
        delay: Duration::ZERO,
    };
    let both_up = |tip: u64| {
        tick(Tick {
            tip: ChainCount::from_raw(tip),
            scan: scanned_through(tip - 1)
                .coins(&[11], SLOT)
                .coins(&[12], OTHER)
                .evidence(),
            onion_up: BTreeSet::from([SLOT, OTHER]),
            ..Tick::default()
        })
    };
    // The persona and the reference of the post at `SLOT`, then of the one
    // at `OTHER`, and the slot whose post goes first.
    let cases = [
        ("the lower reference", (3, 150), (5, 149), OTHER),
        (
            "the lower persona at the higher slot",
            (9, 150),
            (2, 150),
            OTHER,
        ),
        (
            "the lower persona at the lower slot",
            (3, 150),
            (5, 150),
            SLOT,
        ),
    ];
    for (name, (at_slot, slot_ref), (at_other, other_ref), first) in cases {
        let parts = PendingPostParts {
            posts: vec![
                sent_post(SLOT, persona(at_slot), slot_ref, 11, 3),
                sent_post(OTHER, persona(at_other), other_ref, 12, 5),
            ],
            ..PendingPostParts::default()
        };
        let (mut lifecycle, _) = Lifecycle::load(
            PendingPostBlock::from_parts(parts),
            &LoadFacts::default(),
            Tick::default(),
        )
        .expect("the file loads");
        let (second, first_bytes, second_bytes) = if first == SLOT {
            (OTHER, 3, 5)
        } else {
            (SLOT, 5, 3)
        };

        let effects = lifecycle.handle(both_up(161));
        let parts = saved_parts(&effects);
        let offered = |attempts| {
            Some(PendingPostState::Dispatched {
                at: first_at,
                attempts,
            })
        };
        assert_eq!(offers(&parts, first), offered(2), "{name}: {first:?} goes");
        assert_eq!(
            offers(&parts, second),
            offered(1),
            "{name}: the other waits"
        );
        let commit = answer_save(&mut lifecycle, &effects, true);
        assert_eq!(
            commit,
            vec![submit(first, first_bytes)],
            "{name}: one post leaves, and no second save starts"
        );

        lifecycle.handle(WorldEvent::Answered {
            slot: first,
            kind: RecordKind::Post,
            answer: NodeAnswer::Admitted,
        });
        let effects = lifecycle.handle(both_up(162));
        let parts = saved_parts(&effects);
        assert_eq!(offers(&parts, first), offered(2), "{name}: admitted");
        assert_eq!(offers(&parts, second), offered(2), "{name}: its turn");
        let commit = answer_save(&mut lifecycle, &effects, true);
        assert_eq!(commit, vec![submit(second, second_bytes)], "{name}");

        lifecycle.handle(WorldEvent::Answered {
            slot: second,
            kind: RecordKind::Post,
            answer: NodeAnswer::Admitted,
        });
        let effects = lifecycle.handle(both_up(163));
        assert!(!moves(&effects), "{name}: both admitted: {effects:?}");
    }
}
