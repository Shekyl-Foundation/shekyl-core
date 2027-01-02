// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Rules of a record's first send and of what a send carries that no other file here pins.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use shekyl_engine_state::pending_post_block::{
    OutcomeKind, PendingBondPost, PendingPostParts, PendingPostState, RecordKind, SlashedExit,
    TerminalCause,
};
use shekyl_engine_state::{EndedPlan, PlanEnding, MIN_REORG_DEPTH};
use shekyl_types::{BlockHeight, ChainCount, GlobalOutputIndex, PSlot};

use super::ending_tests::{proved, tick};
use super::record_tests::{proving, round_of};
use super::state::Stage;
use super::tests::{
    acts, answer_save, claim_round, claim_tick, loaded, persona, plan_tick, saved_record,
    sent_block, DUE, FUNDING, SLOT,
};
use super::zero_step_tests as zero_step;
use super::*;
use crate::engine::pscan::end_date::test_scan::scanned_through;

/// The count of the tick each claim, drain and release here is sealed at,
/// and of every tick of [`zero_step`].
const TIP: u64 = 40_000;

/// The block each claim, drain and release here is proved against: its end
/// date is block 40,090.
const REFERENCE: BlockHeight = BlockHeight::from_raw(39_990);

/// A second persona's slot, above [`SLOT`].
const OTHER: PSlot = PSlot::from_raw(5);

/// The bytes the round of [`signed_post`] signs.
const POST_BYTES: [u8; 3] = [1, 0xBE, 0xEF];

/// The count of the tick that selects the post of [`signed_post`]: one past
/// its due, where block 144 is the canonical reference.
const SELECT_AT: u64 = DUE + 1;

fn gindexes(raw: &[u64]) -> Vec<GlobalOutputIndex> {
    raw.iter()
        .copied()
        .map(GlobalOutputIndex::from_raw)
        .collect()
}

fn saves(effects: &[Effect]) -> bool {
    effects.iter().any(|e| matches!(e, Effect::Save { .. }))
}

/// The sends among `effects`, in order.
fn submits(effects: &[Effect]) -> Vec<Effect> {
    effects
        .iter()
        .filter(|e| matches!(e, Effect::Submit { .. }))
        .cloned()
        .collect()
}

/// The send of `tx_bytes` for the record of `kind` at `slot`, with no
/// dispersal delay.
fn submit(slot: PSlot, kind: RecordKind, tx_bytes: &[u8]) -> Effect {
    Effect::Submit {
        slot,
        kind,
        tx_bytes: tx_bytes.to_vec(),
        delay: Duration::ZERO,
    }
}

/// A round's signature over `spent`: `tx_bytes`, proved against
/// [`REFERENCE`].
fn signed_over(round: RoundId, tx_bytes: &[u8], spent: Vec<GlobalOutputIndex>) -> WorldEvent {
    WorldEvent::Proved {
        round,
        result: ProofResult::Signed {
            tx_bytes: tx_bytes.to_vec(),
            reference_height: REFERENCE,
            spent,
        },
        reading: None,
    }
}

/// A post sent once at a count of `tip`.
fn sent_once_at(tip: u64) -> PendingPostState {
    PendingPostState::Dispatched {
        at: ChainCount::from_raw(tip),
        attempts: 1,
    }
}

/// A stake whose post is signed and saved and not yet sent (`P5`). Its
/// round started at its due, a count of [`DUE`], and signed [`POST_BYTES`]
/// against block 144.
fn signed_post() -> Lifecycle {
    let lifecycle = proved(ProofResult::Signed {
        tx_bytes: POST_BYTES.to_vec(),
        reference_height: BlockHeight::from_raw(144),
        spent: gindexes(&[FUNDING]),
    });
    assert!(
        matches!(
            &lifecycle.state.personas[&SLOT].stage,
            Stage::Unsent(post) if post.state == PendingPostState::Pending
        ),
        "the post is signed and not yet sent"
    );
    lifecycle
}

/// A post's first send carries the bytes the file holds for it. The tick
/// that selects a signed post saves it with the bytes its round signed and
/// sends nothing. That save's commit is one send: those bytes, as a post,
/// for the post's own slot. Red edit: bind `tx_bytes` to `Vec::new()` in
/// place of `post.tx_bytes.clone()` in the `Select` arm of
/// `persona::bonding::unsent`.
#[test]
fn a_posts_first_send_carries_the_bytes_the_file_holds() {
    let mut lifecycle = signed_post();
    let effects = lifecycle.handle(tick(plan_tick(SELECT_AT)));
    assert_eq!(
        submits(&effects),
        Vec::new(),
        "nothing leaves before the save"
    );
    let saved = saved_record(&effects);
    let [post] = saved.posts() else {
        panic!("the save holds the one post");
    };
    assert_eq!(
        post.tx_bytes, POST_BYTES,
        "the file holds the bytes the round signed"
    );
    let commit = answer_save(&mut lifecycle, &effects, true);
    assert_eq!(
        commit,
        vec![submit(SLOT, RecordKind::Post, &post.tx_bytes)],
        "the commit sends the file's bytes, and nothing else"
    );
}

/// A post's first send is marked in the file before it leaves. The save of
/// the tick that selects a signed post holds it as sent once, at that
/// tick's count: the select's own tip, which is neither the post's due nor
/// the tip its round signed at. Red edit: write `at: post.due` in the
/// `Select` arm of `persona::bonding::unsent`.
#[test]
fn a_posts_first_send_is_marked_sent_once_at_the_selects_tip() {
    let mut lifecycle = signed_post();
    let effects = lifecycle.handle(tick(plan_tick(SELECT_AT)));
    let saved = saved_record(&effects);
    let [post] = saved.posts() else {
        panic!("the save holds the one post");
    };
    assert_eq!(post.due, ChainCount::from_raw(DUE), "the due is kept");
    assert_eq!(post.state, sent_once_at(SELECT_AT));
}

/// A post is sent only on a write of its sent mark. When that save fails
/// the post is not sent, no hold is raised and nothing is written back:
/// the file holds what it held, and the owner holds the post as it was
/// before the select, signed and not yet sent. The next tick selects it as
/// a first send: its save marks the post sent once at that tick, and its
/// commit sends the post once. Red edit: answer `SaveOutcome::Failed` with
/// `slot.commit()` in `Lifecycle::saved`.
#[test]
fn a_post_whose_sent_mark_fails_to_save_is_not_sent_and_is_selected_again() {
    let mut lifecycle = signed_post();
    let before = lifecycle.state.personas[&SLOT].clone();
    let effects = lifecycle.handle(tick(plan_tick(SELECT_AT)));
    assert!(saves(&effects), "the select saves the mark: {effects:?}");
    let undone = answer_save(&mut lifecycle, &effects, false);
    assert_eq!(
        undone,
        Vec::new(),
        "nothing is sent, no hold is raised and nothing is written back"
    );
    assert_eq!(
        lifecycle.state.personas[&SLOT], before,
        "the post is as it was before the select"
    );

    let effects = lifecycle.handle(tick(plan_tick(SELECT_AT)));
    assert_eq!(
        saved_record(&effects).posts()[0].state,
        sent_once_at(SELECT_AT),
        "the failed select counted no send"
    );
    let commit = answer_save(&mut lifecycle, &effects, true);
    assert_eq!(commit, vec![submit(SLOT, RecordKind::Post, &POST_BYTES)]);
}

/// The post [`sent_block`] holds, moved to `slot` for the persona `id`:
/// proved against block 150 and due at a count of 150, funded by the coin
/// `funding`, its bytes all `id`, saved as `state`.
fn post_at(slot: PSlot, id: u8, funding: u64, state: PendingPostState) -> PendingBondPost {
    let mut post = sent_block().into_parts().posts.remove(0);
    post.p_slot = slot;
    post.persona = persona(id);
    post.funding_gindexes = gindexes(&[funding]);
    post.tx_bytes = vec![id; 4];
    post.state = state;
    post
}

/// A session opened on a file that holds `posts`.
fn opened_on(posts: Vec<PendingBondPost>) -> Lifecycle {
    let parts = PendingPostParts {
        posts,
        ..PendingPostParts::default()
    };
    Lifecycle::load(
        PendingPostBlock::from_parts(parts),
        &LoadFacts::default(),
        Tick::default(),
    )
    .expect("the file loads")
    .0
}

/// A tick at a count of `tip` in which the funding of the posts at
/// [`SLOT`] and [`OTHER`] is unspent and the onions of `up` are confirmed.
fn two_posts_tick(tip: u64, up: &[PSlot]) -> WorldEvent {
    tick(Tick {
        tip: ChainCount::from_raw(tip),
        scan: scanned_through(tip - 1)
            .coins(&[11], SLOT)
            .coins(&[12], OTHER)
            .evidence(),
        onion_up: up.iter().copied().collect(),
        ..Tick::default()
    })
}

/// The post at `slot` in the save `effects` start.
fn saved_post(effects: &[Effect], slot: PSlot) -> PendingBondPost {
    saved_record(effects)
        .into_parts()
        .posts
        .into_iter()
        .find(|post| post.p_slot == slot)
        .expect("the save holds the post")
}

/// A post whose persona's onion is down does not take the tick's one send.
/// Two signed posts are due and not yet sent, and the one the order puts
/// first, the lower persona's, has its onion down. The tick marks the other
/// post sent, and its commit sends the other's bytes; the first stays
/// signed and unsent. With both onions up the next tick sends the first.
/// Red edit: in `admit::plans`, sort and take `candidates.first()` before
/// the onion is read, and test `tick.onion_up` on that one post in place of
/// the `retain`; the first tick then sends nothing.
#[test]
fn a_post_whose_onion_is_down_does_not_keep_another_from_leaving() {
    // Both posts are proved against block 150, the canonical reference at
    // a count of 157, so neither is signed again.
    const AT: u64 = 157;
    let unsent = PendingPostState::Pending;
    let mut lifecycle = opened_on(vec![
        post_at(SLOT, 3, 11, unsent),
        post_at(OTHER, 5, 12, unsent),
    ]);

    let effects = lifecycle.handle(two_posts_tick(AT, &[OTHER]));
    assert_eq!(
        saved_post(&effects, SLOT).state,
        unsent,
        "the post whose onion is down stays unsent"
    );
    assert_eq!(saved_post(&effects, OTHER).state, sent_once_at(AT));
    let commit = answer_save(&mut lifecycle, &effects, true);
    assert_eq!(commit, vec![submit(OTHER, RecordKind::Post, &[5; 4])]);

    let effects = lifecycle.handle(two_posts_tick(AT, &[SLOT, OTHER]));
    assert_eq!(saved_post(&effects, SLOT).state, sent_once_at(AT));
    assert_eq!(
        saved_post(&effects, OTHER).state,
        sent_once_at(AT),
        "one post a tick: the other is not offered beside it"
    );
    let commit = answer_save(&mut lifecycle, &effects, true);
    assert_eq!(
        commit,
        vec![submit(SLOT, RecordKind::Post, &[3; 4])],
        "with its onion up, the order puts this post first"
    );
}

/// A post held by the node's refusal does not take the tick's one send.
/// Two sent posts wait unanswered with both onions up, and the order puts
/// the post at [`SLOT`] first: a session with no refusal offers that one.
/// In a session that loads the file with the node's refusal saved on that
/// post, the first tick offers the other instead: its save counts the
/// other's second offer and leaves the refused post as the file held it,
/// and its commit sends the other's bytes. Red edit: drop
/// `sent.post.terminal.is_none()` from the `Stage::Sent` arm of
/// `admit::plans`; the refused post is then the tick's one candidate, its
/// select does nothing, and the other post never leaves.
#[test]
fn a_refused_post_loaded_from_the_file_does_not_keep_another_from_leaving() {
    let cause = TerminalCause::FeeTooLow;
    let sent_once = sent_once_at(160);
    let offered_twice = PendingPostState::Dispatched {
        at: ChainCount::from_raw(160),
        attempts: 2,
    };
    let posts = || {
        vec![
            post_at(SLOT, 3, 11, sent_once),
            post_at(OTHER, 5, 12, sent_once),
        ]
    };

    let mut unrefused = opened_on(posts());
    let effects = unrefused.handle(two_posts_tick(161, &[SLOT, OTHER]));
    assert_eq!(
        saved_post(&effects, SLOT).state,
        offered_twice,
        "with no refusal the order puts the post at SLOT first"
    );

    // The session that heard the refusal saved it on the post.
    let refused = {
        let mut earlier = opened_on(posts());
        let effects = earlier.handle(WorldEvent::Answered {
            slot: SLOT,
            kind: RecordKind::Post,
            answer: NodeAnswer::Refused(cause),
        });
        saved_record(&effects)
    };
    let (mut lifecycle, _) =
        Lifecycle::load(refused, &LoadFacts::default(), Tick::default()).expect("the file loads");
    let effects = lifecycle.handle(two_posts_tick(161, &[SLOT, OTHER]));
    let held = saved_post(&effects, SLOT);
    assert_eq!(
        (held.state, held.terminal),
        (sent_once, Some(cause)),
        "the refused post is not offered"
    );
    assert_eq!(saved_post(&effects, OTHER).state, offered_twice);
    let commit = answer_save(&mut lifecycle, &effects, true);
    assert_eq!(commit, vec![submit(OTHER, RecordKind::Post, &[5; 4])]);
}

/// A claim's, a drain's and a release's first send carries the bytes its
/// round signed. The seal's save holds the record under its persona with
/// those bytes and sends nothing. That save's commit is one send: those
/// bytes, as that kind, for the persona's slot, with no delay. Red edit:
/// give the commit's `Effect::Submit` `Vec::new()` for `tx_bytes` in
/// `records::proved`.
#[test]
fn a_records_first_send_carries_the_bytes_its_round_signed() {
    let cases = [
        (Kind::Claim, [0xC1; 5]),
        (Kind::Drain, [0xD2; 5]),
        (Kind::Release, [0xE3; 5]),
    ];
    for (kind, bytes) in cases {
        let record = kind.record_kind();
        let (mut lifecycle, round, reserved) = proving(kind);
        let effects = lifecycle.handle(signed_over(round, &bytes, reserved));
        assert_eq!(
            submits(&effects),
            Vec::new(),
            "{kind:?}: nothing leaves before the save"
        );
        let saved = saved_record(&effects);
        let row = saved
            .sealed_records()
            .find(|row| row.kind == record)
            .unwrap_or_else(|| panic!("{kind:?}: the save holds the record"));
        assert_eq!(
            (*row.persona, row.tx_bytes),
            (persona(3), &bytes[..]),
            "{kind:?}: the file holds the signed bytes under the persona"
        );
        let commit = answer_save(&mut lifecycle, &effects, true);
        assert_eq!(
            commit,
            vec![submit(SLOT, record, row.tx_bytes)],
            "{kind:?}: the commit sends the file's bytes, and nothing else"
        );
    }
}

/// Each record's send is for its own persona. Two personas' claim rounds
/// run at once, and the round of the persona at the later slot answers
/// first. Its seal holds its own bytes under its own persona, and its
/// commit sends those bytes for its own slot; the other persona's seal
/// waits for that save, then does the same with its own. Red edit: drop the
/// `*r == round` guard from the records' arm of `admit::holder_of`; the
/// later slot's signature then goes to the first record in its round, which
/// drops it, and nothing is sealed.
#[test]
fn each_personas_claim_is_sent_with_its_own_bytes_for_its_own_slot() {
    // The persona at `OTHER` is stopped: one persona serves, and a stopped
    // one still claims.
    let facts = LoadFacts {
        bonded: BTreeMap::from([(SLOT, persona(3)), (OTHER, persona(5))]),
        stopped: BTreeSet::from([OTHER]),
        ..LoadFacts::default()
    };
    let (mut lifecycle, _) = Lifecycle::load(PendingPostBlock::empty(), &facts, Tick::default())
        .expect("the ledger's bonds load");
    let started = lifecycle.handle(tick(Tick {
        tip: ChainCount::from_raw(TIP),
        scan: scanned_through(TIP - 1)
            .own_coins(&[7], SLOT)
            .own_coins(&[8], OTHER)
            .evidence(),
        ..Tick::default()
    }));
    let round_at = |at: PSlot| {
        started
            .iter()
            .find_map(|e| match e {
                Effect::StartRound {
                    round,
                    slot,
                    what:
                        RoundKind::Record {
                            kind: Kind::Claim,
                            reserved,
                        },
                } if *slot == at => Some((*round, reserved.clone())),
                _ => None,
            })
            .unwrap_or_else(|| panic!("the claim round at {at:?} starts: {started:?}"))
    };
    let (slot_round, slot_coins) = round_at(SLOT);
    let (other_round, other_coins) = round_at(OTHER);
    // The claims a save holds: each persona with its bytes.
    let claims = |effects: &[Effect]| -> BTreeSet<_> {
        saved_record(effects)
            .into_parts()
            .claims
            .into_iter()
            .map(|claim| (claim.persona, claim.tx_bytes))
            .collect()
    };

    let first = lifecycle.handle(signed_over(other_round, &[5; 6], other_coins));
    assert_eq!(claims(&first), BTreeSet::from([(persona(5), vec![5; 6])]));
    let waiting = lifecycle.handle(signed_over(slot_round, &[3; 6], slot_coins));
    assert_eq!(waiting, Vec::new(), "one save is in flight at a time");

    let second = answer_save(&mut lifecycle, &first, true);
    assert_eq!(
        submits(&second),
        vec![submit(OTHER, RecordKind::Claim, &[5; 6])]
    );
    assert_eq!(
        claims(&second),
        BTreeSet::from([(persona(3), vec![3; 6]), (persona(5), vec![5; 6])])
    );
    let commit = answer_save(&mut lifecycle, &second, true);
    assert_eq!(commit, vec![submit(SLOT, RecordKind::Claim, &[3; 6])]);
}

/// A session opened on a file that holds a withdrawn plan of the persona
/// at [`SLOT`], funded by `funding`: the plan's drain is owed.
fn ended_plan(funding: &[u64]) -> Lifecycle {
    let parts = PendingPostParts {
        ended_plans: vec![EndedPlan {
            p_slot: SLOT,
            persona: persona(3),
            ending: PlanEnding::Withdrawn,
            funding_gindexes: gindexes(funding),
            funded_through: BlockHeight::from_raw(90),
            awaiting_funding: None,
        }],
        ..PendingPostParts::default()
    };
    Lifecycle::load(
        PendingPostBlock::from_parts(parts),
        &LoadFacts::default(),
        Tick::default(),
    )
    .expect("the file loads")
    .0
}

/// A tick at a count of `tip` in which `coins` are unspent outputs someone
/// paid the persona at [`SLOT`].
fn paid_tick(tip: u64, coins: &[u64]) -> WorldEvent {
    tick(Tick {
        tip: ChainCount::from_raw(tip),
        scan: scanned_through(tip - 1).coins(coins, SLOT).evidence(),
        ..Tick::default()
    })
}

/// A drain with part of its inputs gone has not landed, and at its end date
/// it ends as spent elsewhere. A drain is sealed over an ended plan's two
/// funding coins. With one of them gone and the scan short of the drain's
/// end date, the drain stays in the file and is offered again. Once the
/// scan covers the end date, that coin still gone and the other unspent,
/// the drain leaves the file and the save writes one ending: a drain of
/// that persona, spent elsewhere, at the tip's height, marked as sent. The
/// plan stays ended, its drain still owed. Red edit: in
/// `end_date_disposition` (`pscan/end_date.rs`), take the `some_spent` arm
/// only when `kind != RecordKind::Drain`, and the partly spent drain ends
/// expired.
#[test]
fn a_drain_with_part_of_its_inputs_gone_ends_spent_elsewhere() {
    let mut lifecycle = ended_plan(&[11, 12]);
    let effects = lifecycle.handle(paid_tick(TIP, &[11, 12]));
    let (round, reserved) = round_of(&effects, Kind::Drain).expect("the drain's round starts");
    assert_eq!(reserved, gindexes(&[11, 12]));
    let effects = lifecycle.handle(signed_over(round, &[0xD2; 5], reserved));
    let commit = answer_save(&mut lifecycle, &effects, true);
    assert_eq!(acts(&commit), 1, "the seal's commit sends the drain");

    // Coin 11 is gone; the scan is 90 blocks short of the end date.
    let effects = lifecycle.handle(paid_tick(TIP + 1, &[12]));
    let parts = saved_record(&effects).into_parts();
    assert_eq!(parts.drains.len(), 1, "a partly spent drain has not landed");
    assert!(parts.outcomes.is_empty(), "and has not ended");
    let commit = answer_save(&mut lifecycle, &effects, true);
    assert_eq!(acts(&commit), 1, "it is offered again");

    let effects = lifecycle.handle(paid_tick(TIP + 200, &[12]));
    let parts = saved_record(&effects).into_parts();
    assert!(parts.drains.is_empty(), "the drain leaves at its end date");
    let endings: Vec<_> = parts
        .outcomes
        .iter()
        .map(|o| (o.kind, o.persona, o.outcome, o.at_height, o.sent))
        .collect();
    assert_eq!(
        endings,
        vec![(
            RecordKind::Drain,
            persona(3),
            OutcomeKind::SpentElsewhere,
            BlockHeight::from_raw(TIP + 199),
            true
        )]
    );
    assert_eq!(parts.ended_plans.len(), 1, "the plan's drain is still owed");
}

/// A drain spends only the coins its round was given. An ended plan's
/// drain is given the plan's funding and not a stray coin at the persona's
/// address. A round that signs over the funding and the stray coin is not
/// sealed and not sent: the owner raises a defect, saves nothing, and
/// frees the funding, so the next tick starts the drain over the funding
/// alone. Red edit: `any` in place of `all` in the reservation check of
/// `records::proved`, and a drain that spends one coin it was given beside
/// one it was not is sealed and sent.
#[test]
fn a_drain_signed_over_a_coin_it_was_not_given_is_not_sealed() {
    let mut lifecycle = ended_plan(&[11]);
    let effects = lifecycle.handle(paid_tick(TIP, &[11, 99]));
    let (round, reserved) = round_of(&effects, Kind::Drain).expect("the drain's round starts");
    assert_eq!(
        reserved,
        gindexes(&[11]),
        "the stray coin is not the drain's"
    );

    let effects = lifecycle.handle(signed_over(round, &[0xD2; 5], gindexes(&[11, 99])));
    assert!(
        matches!(effects[..], [Effect::Defect { .. }]),
        "a defect, and neither a save nor a send: {effects:?}"
    );

    let effects = lifecycle.handle(paid_tick(TIP + 1, &[11, 99]));
    assert_eq!(
        round_of(&effects, Kind::Drain).map(|(_, reserved)| reserved),
        Some(gindexes(&[11])),
        "the funding is free, and the drain starts over it"
    );
    assert!(!saves(&effects), "nothing was sealed: {effects:?}");
}

/// One live claim for a persona. While its claim is in its round, sealed
/// and unanswered, admitted, or refused, no tick starts a second claim
/// round for the persona and none raises a defect, though the persona
/// holds a coin no record reserves and has no claim reading of the epoch.
/// Red edit: drop the `rules::record_live` filter from the `Claims` stage
/// of `admit::tick_stage`; each tick then delivers a start to the live
/// claim, which is a defect.
#[test]
fn a_free_coin_beside_a_live_claim_starts_no_second_claim() {
    let quiet = |effects: &[Effect], when: &str| {
        assert!(
            !effects
                .iter()
                .any(|e| matches!(e, Effect::StartRound { .. } | Effect::Defect { .. })),
            "{when}: {effects:?}"
        );
    };
    // A tick in which the persona holds coins 7 and 8, with the commit of
    // the save it starts, if it starts one: the stages after a save run on
    // its answer.
    let ticked = |lifecycle: &mut Lifecycle, tip: u64| {
        let mut effects = lifecycle.handle(tick(claim_tick(tip, &[7, 8])));
        if saves(&effects) {
            let commit = answer_save(lifecycle, &effects, true);
            effects.extend(commit);
        }
        effects
    };

    let mut lifecycle = loaded(false);
    let effects = lifecycle.handle(tick(claim_tick(TIP, &[7])));
    let (round, reserved) = claim_round(&effects).expect("the claim's round starts");
    assert_eq!(reserved, gindexes(&[7]));

    // Coin 8 arrives while the round runs.
    quiet(&ticked(&mut lifecycle, TIP + 1), "in its round");

    let effects = lifecycle.handle(signed_over(round, &[0xC1; 5], reserved));
    answer_save(&mut lifecycle, &effects, true);
    let effects = ticked(&mut lifecycle, TIP + 2);
    assert_eq!(
        submits(&effects).len(),
        1,
        "the unanswered claim is offered again: {effects:?}"
    );
    quiet(&effects, "sealed and unanswered");

    let answered = |lifecycle: &mut Lifecycle, answer: NodeAnswer| {
        lifecycle.handle(WorldEvent::Answered {
            slot: SLOT,
            kind: RecordKind::Claim,
            answer,
        })
    };
    answered(&mut lifecycle, NodeAnswer::Admitted);
    quiet(&ticked(&mut lifecycle, TIP + 3), "admitted");

    let effects = answered(
        &mut lifecycle,
        NodeAnswer::Refused(TerminalCause::FeeTooLow),
    );
    answer_save(&mut lifecycle, &effects, true);
    quiet(&ticked(&mut lifecycle, TIP + 4), "refused");
}

/// A stopped persona whose bond reads zero is slashed once the block of
/// that reading has the session's reorg depth on top of it in the wallet's
/// own chain, and not before. One block short nothing is saved and the
/// persona stays stopped. At the depth its serving ends and the save holds
/// its slashed exit, noted at the tip's height; the persona is slashed. A
/// reorg that replaced the block of the reading voids it: at the same depth
/// on the other chain nothing is saved, on that tick or the next, and the
/// persona stays stopped. Red edits: answer `Step::none()` in the
/// `ZeroJudged` arm of `persona::ended::stopped`; drop `Stage::Stopped`
/// from the filter of the `FinalZero` stage in `admit::tick_stage`.
#[test]
fn a_stopped_personas_zero_reading_slashes_it_at_the_depth_and_not_across_a_reorg() {
    let depth = MIN_REORG_DEPTH.to_raw();
    // The block the zero is read at: the tip of every tick of `zero_step`.
    let read_at = TIP - 1;
    // A stopped persona whose claim round read a bond of zero at that
    // block, on the chain whose blocks hash 1.
    let zero_read = || {
        let mut lifecycle = zero_step::loaded(true);
        zero_step::claim_read(
            &mut lifecycle,
            zero_step::tick(zero_step::ledger(read_at, 1), true),
            zero_step::reading(zero_step::anchor(read_at, 1), 0),
        );
        lifecycle
    };
    // A tick in which the wallet's chain is synced to `synced`, its blocks
    // hashed `chain`.
    let synced_to =
        |synced: u64, chain: u8| tick(zero_step::tick(zero_step::ledger(synced, chain), true));
    let stage = |lifecycle: &Lifecycle| lifecycle.state.personas[&SLOT].stage.clone();

    let mut lifecycle = zero_read();
    let effects = lifecycle.handle(synced_to(read_at + depth - 1, 1));
    assert!(!saves(&effects), "one block short: {effects:?}");
    assert_eq!(stage(&lifecycle), Stage::Stopped, "one block short");

    let effects = lifecycle.handle(synced_to(read_at + depth, 1));
    assert!(
        effects.contains(&Effect::EndServing { slot: SLOT }),
        "at the depth its serving ends: {effects:?}"
    );
    assert_eq!(
        saved_record(&effects).into_parts().slashed_exits,
        vec![SlashedExit {
            p_slot: SLOT,
            persona: persona(3),
            noted_at: BlockHeight::from_raw(TIP - 1),
        }]
    );
    answer_save(&mut lifecycle, &effects, true);
    assert!(
        matches!(stage(&lifecycle), Stage::Slashed(_)),
        "at the depth: {:?}",
        stage(&lifecycle)
    );

    let mut lifecycle = zero_read();
    for pass in ["the tick that finds the reorg", "the tick after it"] {
        let effects = lifecycle.handle(synced_to(read_at + depth, 2));
        assert!(!saves(&effects), "{pass}: {effects:?}");
        assert_eq!(stage(&lifecycle), Stage::Stopped, "{pass}");
    }
}
