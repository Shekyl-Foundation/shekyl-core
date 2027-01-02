// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A sealed record from its seal to its leaving (`STAKE_LIFECYCLE_TABLES.md`
//! §6.3): the state it is first saved in, each offer's count, a refusal, and
//! a landing. Each record here is sealed in the session, by its own round,
//! and read from the save the owner starts.

use shekyl_engine_state::pending_post_block::{
    OutcomeKind, PendingPostParts, PendingPostState, RecordKind, TerminalCause,
};
use shekyl_engine_state::{EndedPlan, PlanEnding};
use shekyl_types::{BlockHeight, ChainCount, GlobalOutputIndex};

use super::state::{Kind, Record, Stage};
use super::tests::{
    acts, answer_save, claim_tick, epoch_after, loaded, persona, plan_tick, read_no_claim,
    release_tick, saved_record, sent, SLOT,
};
use super::*;
use crate::engine::pscan::end_date::test_scan::scanned_through;

/// The tip each record here is sealed at, and the reference it is proved
/// against: its end date is far off.
const TIP: u64 = 40_000;
const REFERENCE: BlockHeight = BlockHeight::from_raw(39_990);

const KINDS: [Kind; 3] = [Kind::Claim, Kind::Drain, Kind::Release];

fn tick(tick: Tick) -> WorldEvent {
    WorldEvent::Tick(Box::new(tick))
}

/// A tick at `tip` in which the coin a record of `kind` spends is unspent:
/// the persona's own coin 7 for a claim and a release, an ended plan's
/// funding, coin 11, for a drain.
pub(super) fn live(kind: Kind, tip: u64) -> Tick {
    match kind {
        Kind::Claim => claim_tick(tip, &[7]),
        Kind::Release => release_tick(tip),
        Kind::Drain => Tick {
            tip: ChainCount::from_raw(tip),
            scan: scanned_through(tip - 1).coin(11, SLOT, 1_000).evidence(),
            ..Tick::default()
        },
    }
}

/// A tick at `tip` in which the persona holds no coin: whatever a record
/// spent is gone.
fn spent(tip: u64) -> Tick {
    Tick {
        tip: ChainCount::from_raw(tip),
        scan: scanned_through(tip - 1).evidence(),
        ..Tick::default()
    }
}

/// The round of `kind` among `effects`, with its reservation.
pub(super) fn round_of(
    effects: &[Effect],
    kind: Kind,
) -> Option<(RoundId, Vec<GlobalOutputIndex>)> {
    effects.iter().find_map(|e| match e {
        Effect::StartRound {
            round,
            what:
                RoundKind::Record {
                    kind: started,
                    reserved,
                },
            ..
        } if *started == kind => Some((*round, reserved.clone())),
        _ => None,
    })
}

/// A wallet whose round of `kind` was started by a tick at [`TIP`], with
/// the round and its reservation: a serving persona's claim, a stopped
/// persona's release after its claims were read, an ended plan's drain.
pub(super) fn proving(kind: Kind) -> (Lifecycle, RoundId, Vec<GlobalOutputIndex>) {
    let mut lifecycle = match kind {
        Kind::Claim => loaded(false),
        Kind::Release => {
            let mut lifecycle = loaded(true);
            read_no_claim(&mut lifecycle, live(kind, TIP), epoch_after(TIP));
            lifecycle
        }
        Kind::Drain => {
            let parts = PendingPostParts {
                ended_plans: vec![EndedPlan {
                    p_slot: SLOT,
                    persona: persona(3),
                    ending: PlanEnding::Withdrawn,
                    funding_gindexes: vec![GlobalOutputIndex::from_raw(11)],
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
    };
    let effects = lifecycle.handle(tick(live(kind, TIP)));
    let (round, reserved) =
        round_of(&effects, kind).unwrap_or_else(|| panic!("{kind:?}: no round in {effects:?}"));
    (lifecycle, round, reserved)
}

/// The round signs over its whole reservation. Returns the effects of the
/// seal: its save, not yet answered.
pub(super) fn seal(
    lifecycle: &mut Lifecycle,
    round: RoundId,
    reserved: &[GlobalOutputIndex],
) -> Vec<Effect> {
    lifecycle.handle(WorldEvent::Proved {
        round,
        result: ProofResult::Signed {
            tx_bytes: vec![5; 3],
            reference_height: REFERENCE,
            spent: reserved.to_vec(),
        },
        reading: None,
    })
}

/// A wallet whose record of `kind` is sealed and sent once, and what the
/// record reserves.
pub(super) fn sealed(kind: Kind) -> (Lifecycle, Vec<GlobalOutputIndex>) {
    let (mut lifecycle, round, reserved) = proving(kind);
    let effects = seal(&mut lifecycle, round, &reserved);
    let sent = answer_save(&mut lifecycle, &effects, true);
    assert_eq!(acts(&sent), 1, "{kind:?}: the seal's commit sends it");
    (lifecycle, reserved)
}

/// A saved record's row, copied out of the save.
#[derive(Debug, PartialEq, Eq)]
struct Row {
    state: PendingPostState,
    terminal: Option<TerminalCause>,
    reserved: Vec<GlobalOutputIndex>,
}

/// The row of `kind` in the first save among `effects`: `None` when the
/// effects start no save, `Some(None)` when the save holds no such row.
fn saved_row(effects: &[Effect], kind: RecordKind) -> Option<Option<Row>> {
    effects.iter().find_map(|e| match e {
        Effect::Save { record, .. } => Some(record.sealed_records().find(|r| r.kind == kind).map(
            |r| Row {
                state: r.state,
                terminal: r.terminal,
                reserved: r.reserved.to_vec(),
            },
        )),
        _ => None,
    })
}

/// Run `tick` and answer the save it starts, if it starts one. Returns the
/// row of `kind` that save holds when its commit sent the record: the
/// state the record was offered in.
fn offered(lifecycle: &mut Lifecycle, at: Tick, kind: RecordKind) -> Option<Row> {
    let effects = lifecycle.handle(tick(at));
    let row = saved_row(&effects, kind)?;
    let commit = answer_save(lifecycle, &effects, true);
    (acts(&commit) == 1).then_some(row).flatten()
}

/// What the first save among `effects` holds.
fn saved_parts(effects: &[Effect]) -> PendingPostParts {
    saved_record(effects).into_parts()
}

fn sent_once_at(tip: u64, attempts: u32) -> PendingPostState {
    PendingPostState::Dispatched {
        at: ChainCount::from_raw(tip),
        attempts,
    }
}

/// A drain's round that failed, its coin still there, is a wait: the
/// round's reservation is released with nothing saved, and the next tick
/// drains the same coin again in a new round.
///
/// Red edit: keep the record in the `Failed` arm of `records::proved`, and
/// the answered round holds the coin and no drain starts again. The
/// retirements in `returning_tests.rs` that follow a failed drain go red
/// with it: that arm is the one line all three rest on.
#[test]
fn a_failed_drain_round_is_started_again_while_its_coin_is_there() {
    let (mut lifecycle, round, reserved) = proving(Kind::Drain);
    let effects = lifecycle.handle(WorldEvent::Proved {
        round,
        result: ProofResult::Failed,
        reading: None,
    });
    assert_eq!(effects, Vec::new(), "nothing is saved or sent");
    let effects = lifecycle.handle(tick(live(Kind::Drain, TIP + 1)));
    let (again, again_reserved) = round_of(&effects, Kind::Drain).expect("the drain starts again");
    assert_ne!(again, round, "a new round");
    assert_eq!(again_reserved, reserved, "over the same coin");
}

/// `K1` at `R1`: a signed claim, drain and release is saved as sent once at
/// the tip of its seal, with its reservation and no refusal, and it is sent
/// only on that save's commit. Red edit: seal with `attempts: 0` in
/// `records::proved`.
#[test]
fn a_sealed_record_is_saved_as_sent_once_at_the_seals_tip() {
    for kind in KINDS {
        let (mut lifecycle, round, reserved) = proving(kind);
        assert!(!reserved.is_empty(), "{kind:?}");
        let effects = seal(&mut lifecycle, round, &reserved);
        assert_eq!(
            acts(&effects),
            0,
            "{kind:?}: nothing is sent before the save"
        );
        assert_eq!(
            saved_row(&effects, kind.record_kind()),
            Some(Some(Row {
                state: sent_once_at(TIP, 1),
                terminal: None,
                reserved,
            })),
            "{kind:?}"
        );
        let commit = answer_save(&mut lifecycle, &effects, true);
        assert_eq!(acts(&commit), 1, "{kind:?}: the commit sends it");
    }
}

/// `select` at `R3`: each later offer of an unanswered record is counted in
/// a save before its bytes leave, and the tip of the first send is kept.
/// A record the node admitted is not offered again. The same holds for a
/// sent post. Red edit: keep `attempts` as it is in the `Select` arm of
/// `records::sealed_record`.
#[test]
fn each_offer_is_counted_and_the_first_sends_tip_is_kept() {
    for kind in KINDS {
        let record = kind.record_kind();
        let (mut lifecycle, reserved) = sealed(kind);
        for (tip, attempts) in [(TIP + 1, 2), (TIP + 2, 3)] {
            assert_eq!(
                offered(&mut lifecycle, live(kind, tip), record),
                Some(Row {
                    state: sent_once_at(TIP, attempts),
                    terminal: None,
                    reserved: reserved.clone(),
                }),
                "{kind:?} at {tip}"
            );
        }
        lifecycle.handle(WorldEvent::Answered {
            slot: SLOT,
            kind: record,
            answer: NodeAnswer::Admitted,
        });
        assert_eq!(
            offered(&mut lifecycle, live(kind, TIP + 3), record),
            None,
            "{kind:?}: an admitted record is not offered again"
        );
    }

    // The post the file holds was sent once, at a count of 160.
    let mut lifecycle = sent();
    for (tip, attempts) in [(161, 2), (162, 3)] {
        let row = offered(&mut lifecycle, plan_tick(tip), RecordKind::Post)
            .unwrap_or_else(|| panic!("the post is offered at {tip}"));
        assert_eq!(row.state, sent_once_at(160, attempts), "the post at {tip}");
    }
    lifecycle.handle(WorldEvent::Answered {
        slot: SLOT,
        kind: RecordKind::Post,
        answer: NodeAnswer::Admitted,
    });
    assert_eq!(
        offered(&mut lifecycle, plan_tick(163), RecordKind::Post),
        None,
        "an admitted post is not offered again"
    );
}

/// `select` at `R3` and at `P7`: an unanswered record is offered for the
/// last time at the tip whose next block can still take it. Past that every
/// node refuses its reference, so the bytes are not sent again and no save
/// counts an offer; the record stays, with its reservation, until the scan
/// covers its end date (`C3`). The scan here is short of the end date
/// throughout, as a scan that trails the tip is: only the tip moves. The
/// same holds for a sent post. Red edit: `rules::can_land` answers `true`.
#[test]
fn a_record_is_offered_for_the_last_time_at_the_tip_whose_next_block_can_take_it() {
    use crate::engine::pscan::end_date::REFERENCE_MAX_AGE;
    use shekyl_engine_state::pending_post_block::end_date;

    let behind = |mut at: Tick, tip: u64| {
        at.tip = ChainCount::from_raw(tip);
        at
    };
    let end = end_date(REFERENCE, REFERENCE_MAX_AGE).to_raw();
    for kind in KINDS {
        let record = kind.record_kind();
        let (mut lifecycle, reserved) = sealed(kind);
        assert_eq!(
            offered(&mut lifecycle, behind(live(kind, TIP + 1), end), record),
            Some(Row {
                state: sent_once_at(TIP, 2),
                terminal: None,
                reserved: reserved.clone(),
            }),
            "{kind:?}: the next block is its end date, which can still take it"
        );
        let effects = lifecycle.handle(tick(behind(live(kind, TIP + 1), end + 1)));
        assert_eq!(
            effects,
            [],
            "{kind:?}: past its end date nothing is saved or sent"
        );
        let Some(Record::Sealed(kept)) = lifecycle.state.records.get(&(SLOT, kind)) else {
            panic!("{kind:?}: the record stays until the scan covers its end date");
        };
        assert_eq!(kept.gindexes, reserved, "{kind:?}: with its reservation");
        assert_eq!(
            kept.state,
            sent_once_at(TIP, 2),
            "{kind:?}: no offer counted"
        );
    }

    // The post the file holds was proved against block 150 and sent once.
    let end = end_date(BlockHeight::from_raw(150), REFERENCE_MAX_AGE).to_raw();
    let mut lifecycle = sent();
    let row = offered(
        &mut lifecycle,
        behind(plan_tick(161), end),
        RecordKind::Post,
    )
    .expect("the post is offered while its next block can take it");
    assert_eq!(row.state, sent_once_at(160, 2));
    let effects = lifecycle.handle(tick(behind(plan_tick(161), end + 1)));
    assert_eq!(effects, [], "past its end date the post is not sent again");
    let Stage::Sent(kept) = &lifecycle.state.personas[&SLOT].stage else {
        panic!("the post stays until the scan covers its end date");
    };
    assert_eq!(kept.post.state, sent_once_at(160, 2), "no offer counted");
}

/// `N3`: the node's refusal is saved on the record, which stays with its
/// reservation; a second refusal changes nothing, the record is not offered
/// again, and no new round starts over the coins it holds. The same holds
/// for a sent post. Red edits: drop `!refused` from the `Answered` arm's
/// guard in `records::sealed_record`; drop the `terminal.is_some()` return
/// from the sent post's `Refused` arm.
#[test]
fn a_refusal_is_recorded_once_and_holds_the_record() {
    let refuse = |lifecycle: &mut Lifecycle, kind: RecordKind, cause: TerminalCause| {
        lifecycle.handle(WorldEvent::Answered {
            slot: SLOT,
            kind,
            answer: NodeAnswer::Refused(cause),
        })
    };

    for kind in KINDS {
        let record = kind.record_kind();
        let (mut lifecycle, reserved) = sealed(kind);
        let effects = refuse(&mut lifecycle, record, TerminalCause::FeeTooLow);
        assert_eq!(
            saved_row(&effects, record),
            Some(Some(Row {
                state: sent_once_at(TIP, 1),
                terminal: Some(TerminalCause::FeeTooLow),
                reserved,
            })),
            "{kind:?}"
        );
        let commit = answer_save(&mut lifecycle, &effects, true);
        assert_eq!(acts(&commit), 0, "{kind:?}: a refusal sends nothing");

        let again = refuse(&mut lifecycle, record, TerminalCause::DoubleSpend);
        assert_eq!(again, Vec::new(), "{kind:?}: the first refusal stands");

        let effects = lifecycle.handle(tick(live(kind, TIP + 1)));
        assert_eq!(acts(&effects), 0, "{kind:?}");
        assert_eq!(
            saved_row(&effects, record),
            None,
            "{kind:?}: a refused record is not offered again: {effects:?}"
        );
        assert_eq!(
            round_of(&effects, kind),
            None,
            "{kind:?}: the record still holds its coins"
        );
    }

    let mut lifecycle = sent();
    let effects = refuse(&mut lifecycle, RecordKind::Post, TerminalCause::FeeTooLow);
    let row = saved_row(&effects, RecordKind::Post)
        .flatten()
        .expect("the post stays in the save");
    assert_eq!(row.terminal, Some(TerminalCause::FeeTooLow));
    assert_eq!(row.state, sent_once_at(160, 1));
    assert_eq!(row.reserved, vec![GlobalOutputIndex::from_raw(11)]);
    answer_save(&mut lifecycle, &effects, true);
    let again = refuse(&mut lifecycle, RecordKind::Post, TerminalCause::DoubleSpend);
    assert_eq!(again, Vec::new(), "the post's first refusal stands");
    assert_eq!(
        offered(&mut lifecycle, plan_tick(161), RecordKind::Post),
        None,
        "a refused post is not offered again"
    );
}

/// A refusal that arrives after the node admitted the record keeps its
/// cause (Rick, 2027-01-02). An older offer's answer does not undo the
/// admission, so the record is not offered again; the cause is saved on
/// it, the first one stands, and a claim that then passes its end date
/// with its coin unspent ends rejected with that cause. The same holds
/// for a sent post. Red edits: drop the admitted-and-refused arm from
/// `records::sealed_record`; drop it from `bonding::sent_post`.
#[test]
fn a_refusal_after_the_admission_keeps_its_cause() {
    let answer = |lifecycle: &mut Lifecycle, kind: RecordKind, answer: NodeAnswer| {
        lifecycle.handle(WorldEvent::Answered {
            slot: SLOT,
            kind,
            answer,
        })
    };
    let refused = NodeAnswer::Refused(TerminalCause::DoubleSpend);

    for kind in KINDS {
        let record = kind.record_kind();
        let (mut lifecycle, reserved) = sealed(kind);
        assert_eq!(
            answer(&mut lifecycle, record, NodeAnswer::Admitted),
            Vec::new(),
            "{kind:?}: the admission saves nothing"
        );
        let effects = answer(&mut lifecycle, record, refused);
        assert_eq!(
            saved_row(&effects, record),
            Some(Some(Row {
                state: sent_once_at(TIP, 1),
                terminal: Some(TerminalCause::DoubleSpend),
                reserved,
            })),
            "{kind:?}: the cause is saved on the admitted record"
        );
        let commit = answer_save(&mut lifecycle, &effects, true);
        assert_eq!(acts(&commit), 0, "{kind:?}: a refusal sends nothing");
        let again = answer(
            &mut lifecycle,
            record,
            NodeAnswer::Refused(TerminalCause::FeeTooLow),
        );
        assert_eq!(again, Vec::new(), "{kind:?}: the first cause stands");
        assert_eq!(
            offered(&mut lifecycle, live(kind, TIP + 1), record),
            None,
            "{kind:?}: the record is not offered again"
        );
        if kind == Kind::Claim {
            let (parts, _) = end_claim(&mut lifecycle, TIP + 200, &[7]);
            let endings: Vec<_> = parts
                .outcomes
                .iter()
                .map(|o| (o.kind, o.outcome, o.sent))
                .collect();
            assert_eq!(
                endings,
                vec![(
                    RecordKind::Claim,
                    OutcomeKind::Rejected(TerminalCause::DoubleSpend),
                    true
                )],
                "the claim ends with the cause the node gave"
            );
        }
    }

    let mut lifecycle = sent();
    assert_eq!(
        answer(&mut lifecycle, RecordKind::Post, NodeAnswer::Admitted),
        Vec::new()
    );
    let effects = answer(&mut lifecycle, RecordKind::Post, refused);
    let row = saved_row(&effects, RecordKind::Post)
        .flatten()
        .expect("the post stays in the save");
    assert_eq!(row.terminal, Some(TerminalCause::DoubleSpend));
    assert_eq!(row.state, sent_once_at(160, 1));
    answer_save(&mut lifecycle, &effects, true);
    let again = answer(
        &mut lifecycle,
        RecordKind::Post,
        NodeAnswer::Refused(TerminalCause::FeeTooLow),
    );
    assert_eq!(again, Vec::new(), "the post's first cause stands");
    assert_eq!(
        offered(&mut lifecycle, plan_tick(161), RecordKind::Post),
        None,
        "the post is not offered again"
    );
}

/// `C2`: a record whose every reserved coin is gone has landed. It leaves
/// the file in a save that writes no outcome, and until then it stays.
/// Red edit: keep the record in the `Settled` arm of
/// `records::sealed_record`.
#[test]
fn a_landed_record_leaves_with_no_outcome_and_a_live_one_stays() {
    for kind in KINDS {
        let record = kind.record_kind();
        let (mut lifecycle, _) = sealed(kind);
        // Its coin unspent: it is offered again, and it stays.
        assert!(
            offered(&mut lifecycle, live(kind, TIP + 1), record).is_some(),
            "{kind:?}: a record whose coin is unspent stays"
        );

        let effects = lifecycle.handle(tick(spent(TIP + 2)));
        assert_eq!(
            saved_row(&effects, record),
            Some(None),
            "{kind:?}: the landed record leaves the file: {effects:?}"
        );
        let parts = saved_parts(&effects);
        assert!(
            parts.outcomes.is_empty(),
            "{kind:?}: a landing is no ending"
        );
        let commit = answer_save(&mut lifecycle, &effects, true);
        assert_eq!(acts(&commit), 0, "{kind:?}");
    }
}

/// The scan's match of a persona's post lands the post and nothing else: a
/// claim of that persona whose coin is unspent stays and is still offered.
/// Red edit: drop `record.kind == RecordKind::Post` from the judge's match
/// test (`pscan/end_date.rs`), and the match lands the claim.
#[test]
fn a_confirmed_stake_lands_no_claim_of_its_persona() {
    let (mut lifecycle, reserved) = sealed(Kind::Claim);
    let matched = Tick {
        tip: ChainCount::from_raw(TIP + 1),
        scan: scanned_through(TIP)
            .own_coins(&[7], SLOT)
            .confirmed(persona(3))
            .evidence(),
        ..Tick::default()
    };
    assert_eq!(
        offered(&mut lifecycle, matched, RecordKind::Claim),
        Some(Row {
            state: sent_once_at(TIP, 2),
            terminal: None,
            reserved,
        })
    );
}

/// Seal the claim round `round` over `spent`, proved against `reference`,
/// and confirm its save. Returns what the save holds.
fn seal_claim(
    lifecycle: &mut Lifecycle,
    round: RoundId,
    spent: Vec<GlobalOutputIndex>,
    reference: u64,
) -> PendingPostParts {
    let effects = lifecycle.handle(WorldEvent::Proved {
        round,
        result: ProofResult::Signed {
            tx_bytes: vec![5; 3],
            reference_height: BlockHeight::from_raw(reference),
            spent,
        },
        reading: None,
    });
    let parts = saved_parts(&effects);
    answer_save(lifecycle, &effects, true);
    parts
}

/// A tick at `tip`, past the live claim's end date, in which the persona
/// holds `coins`: the claim ends. Returns what the ending's save holds, and
/// the claim round that then starts over the coins left free.
fn end_claim(
    lifecycle: &mut Lifecycle,
    tip: u64,
    coins: &[u64],
) -> (PendingPostParts, (RoundId, Vec<GlobalOutputIndex>)) {
    let effects = lifecycle.handle(tick(claim_tick(tip, coins)));
    let parts = saved_parts(&effects);
    assert!(parts.claims.is_empty(), "the claim ends at {tip}");
    let commit = answer_save(lifecycle, &effects, true);
    let next = round_of(&effects, Kind::Claim)
        .or_else(|| round_of(&commit, Kind::Claim))
        .or_else(|| {
            let again = lifecycle.handle(tick(claim_tick(tip, coins)));
            round_of(&again, Kind::Claim)
        })
        .expect("the next claim round starts over the free coins");
    (parts, next)
}

/// How a record's ending is kept (`W`, §6.5). An ending is written when the
/// record leaves at its end date. A new seal of that kind for the persona
/// clears its last ending, except a spent-elsewhere one, which is an
/// integrity signal: it stays beside a later ending, and only another
/// spent-elsewhere ending takes its place.
///
/// Red edits: let `Wallet::replace_outcome` clear a spent-elsewhere ending;
/// drop the `retain` from `Wallet::write_ending`, and two spent-elsewhere
/// endings stand.
#[test]
fn an_ending_is_cleared_by_the_next_seal_and_a_spent_elsewhere_one_stays() {
    let gindexes = |raw: &[u64]| -> Vec<GlobalOutputIndex> {
        raw.iter()
            .copied()
            .map(GlobalOutputIndex::from_raw)
            .collect()
    };
    let endings = |parts: &PendingPostParts| -> Vec<(RecordKind, OutcomeKind, u64, bool)> {
        parts
            .outcomes
            .iter()
            .map(|o| (o.kind, o.outcome, o.at_height.to_raw(), o.sent))
            .collect()
    };
    let spent_elsewhere = |at: u64| (RecordKind::Claim, OutcomeKind::SpentElsewhere, at, true);

    let mut lifecycle = loaded(false);
    let effects = lifecycle.handle(tick(claim_tick(TIP, &[7, 8, 9])));
    let (round, reserved) = round_of(&effects, Kind::Claim).expect("the claim starts");
    assert_eq!(reserved, gindexes(&[7, 8, 9]));
    let parts = seal_claim(&mut lifecycle, round, reserved, TIP - 10);
    assert_eq!(endings(&parts), Vec::new());

    // Its end date passes with coin 7 gone and the others unspent.
    let (parts, (round, reserved)) = end_claim(&mut lifecycle, TIP + 200, &[8, 9]);
    assert_eq!(endings(&parts), vec![spent_elsewhere(TIP + 199)]);
    assert_eq!(reserved, gindexes(&[8, 9]));

    // The next claim's seal leaves that ending where it is.
    let parts = seal_claim(&mut lifecycle, round, reserved, TIP + 190);
    assert_eq!(endings(&parts), vec![spent_elsewhere(TIP + 199)]);

    // It ends with both coins unspent: expired, beside the other ending.
    let (parts, (round, reserved)) = end_claim(&mut lifecycle, TIP + 400, &[8, 9]);
    assert_eq!(
        endings(&parts),
        vec![
            spent_elsewhere(TIP + 199),
            (RecordKind::Claim, OutcomeKind::Expired, TIP + 399, true),
        ]
    );

    // The next seal clears the expired ending and keeps the other.
    let parts = seal_claim(&mut lifecycle, round, reserved, TIP + 390);
    assert_eq!(endings(&parts), vec![spent_elsewhere(TIP + 199)]);

    // It ends with coin 8 gone: the new spent-elsewhere ending takes the
    // old one's place.
    let (parts, _) = end_claim(&mut lifecycle, TIP + 600, &[9]);
    assert_eq!(endings(&parts), vec![spent_elsewhere(TIP + 599)]);
}
