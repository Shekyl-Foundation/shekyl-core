// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Unit tests for what `staking_info` reports in flight and how it ended
//! (`engine/staking_outcomes.rs`).
//!
//! Wired as a `#[path]` child of `staking_outcomes::tests`, so `use super::*`
//! resolves into the module and its private projection stays testable; the
//! sibling file exists so the decomposition ratchet counts the module rather
//! than its suite (`EXCLUDE` in `engine_decomposition_ratchet.conf`, the
//! `block_fetch_tests` pattern).

use super::*;

/// [`super::in_flight`] for tests, whose fixtures cannot overflow.
fn in_flight(
    block: &PendingPostBlock,
    ledger: BlockHeight,
    scan: &StakeScan,
) -> Vec<InFlightRecord> {
    super::in_flight(block, Some(ledger), scan, None, None, |_| true)
        .expect("a fixture's amounts fit u64")
}

/// No saved scan: no evidence.
fn unscanned() -> StakeScan {
    StakeScan::from_saved(None)
}

use crate::engine::pscan::end_date::test_scan::{scan_of, scanned_nothing, scanned_through};

use std::collections::BTreeSet;

use shekyl_engine_state::pending_post_block::SealAdmission;
use shekyl_engine_state::{
    PendingBondPost, PendingDrain, PendingEmissionClaim, PendingRelease, PlanWait,
};
use shekyl_types::{GlobalOutputIndex, PCanonicalId, PSlot};

const REFERENCE: BlockHeight = BlockHeight::from_raw(5_000);
const END: BlockHeight = BlockHeight::from_raw(5_100);

fn persona(b: u8) -> PCanonicalId {
    PCanonicalId::from_bytes([b; 32])
}

fn gindexes(g: &[u64]) -> Vec<GlobalOutputIndex> {
    g.iter().copied().map(GlobalOutputIndex::from_raw).collect()
}

fn post(b: u8, g: &[u64]) -> PendingBondPost {
    PendingBondPost {
        wait: None,
        p_slot: PSlot::from_raw(u32::from(b)),
        persona: persona(b),
        tx_bytes: vec![b],
        posture: shekyl_engine_state::PlannedPosture::SupportCompleteTree,
        due: ChainCount::from_raw(4_990),
        funded_through: shekyl_types::BlockHeight::from_raw(0),
        funding_gindexes: gindexes(g),
        state: PendingPostState::Pending,
        reference_height: REFERENCE,
        terminal: None,
    }
}

fn claim(b: u8, g: &[u64]) -> PendingEmissionClaim {
    PendingEmissionClaim {
        persona: persona(b),
        tx_bytes: vec![b],
        spent_gindexes: gindexes(g),
        state: PendingPostState::Pending,
        reference_height: REFERENCE,
        terminal: None,
    }
}

fn drain(b: u8, g: &[u64]) -> PendingDrain {
    PendingDrain {
        persona: persona(b),
        tx_bytes: vec![b],
        funding_gindexes: gindexes(g),
        state: PendingPostState::Pending,
        reference_height: REFERENCE,
        terminal: None,
    }
}

fn at(tip: u64) -> BlockHeight {
    BlockHeight::from_raw(tip)
}

/// Seal through the production admission path. A post seals `Pending`;
/// the reservation kinds seal `Dispatched` (seal-before-send).
fn seal(block: &mut PendingPostBlock, record: Record) {
    let g = block.generation();
    let sent_at = ChainCount::from_raw(5_007);
    let admitted = match record {
        Record::Post(r) => block.seal_post(r, g),
        Record::Claim(r) => block.seal_claim(r, sent_at, g),
        Record::Drain(r) => block.seal_drain(r, sent_at, g),
        Record::Release(r) => block.seal_release(r, sent_at, g),
    };
    assert_eq!(admitted, SealAdmission::Admit);
}

enum Record {
    Post(PendingBondPost),
    Claim(PendingEmissionClaim),
    Drain(PendingDrain),
    Release(PendingRelease),
}

/// The sentence a stake shows while the send would offer it and its onion
/// is down. Pinned in full: the slow lane is not the only exact copy.
const SERVE_SENTENCE: &str = "Your stake is due and signed. It is sent once this wallet can serve \
     it over Tor, which takes a few minutes after it starts; if it takes longer, the wallet's \
     alarms say why.";

/// The daemon-claimed count at which `reference` is the canonical first-send
/// reference (BD-Q3 Rule 1).
fn tip_at_reference(reference: BlockHeight) -> ChainCount {
    let height = reference
        .checked_add(shekyl_curve_tree::REF_ANCHOR_AGE)
        .expect("the fixture reference leaves room for the anchor age");
    let tip = ChainCount::with_tip(height).expect("the fixture tip names a chain");
    assert_eq!(
        crate::engine::bond_plan::canonical_reference(tip),
        Some(reference),
        "the fixture tip is the one the first send is proved at"
    );
    tip
}

/// A post the send would offer, whose persona the serving lane does not
/// confirm, reads [`InFlightState::AwaitingServe`] with its sentence. The
/// same post reads pending with no sentence when the onion is up, when the
/// node has not claimed a tip, when the stake is not yet due, and when the
/// reference has aged. A claim or a drain does not wait on an onion, a
/// blocked re-sign says why it is blocked, and a sent post reads dispatched
/// whatever the lane says.
///
/// Red edit: drop the `AwaitingServe` arm in `in_flight`, or stop asking
/// `first_send_ready`: the first assertion reads pending with no reason, or
/// the not-yet-due post reads as waiting to be served.
#[test]
fn a_post_waiting_on_its_onion_says_so() {
    let tip = tip_at_reference(REFERENCE);
    let mut block = PendingPostBlock::empty();
    seal(&mut block, Record::Post(post(1, &[1])));
    seal(&mut block, Record::Claim(claim(2, &[2])));
    seal(&mut block, Record::Drain(drain(3, &[3])));
    let read = |block: &PendingPostBlock, chain_tip, onion: fn(PSlot) -> bool| {
        super::in_flight(block, Some(at(5_010)), &unscanned(), None, chain_tip, onion)
            .expect("a fixture's amounts fit u64")
    };
    let down = |block: &PendingPostBlock| read(block, Some(tip), |_| false);
    let states: Vec<_> = down(&block).iter().map(|r| (r.kind, r.state)).collect();
    assert_eq!(
        states,
        [
            (RecordKind::Post, InFlightState::AwaitingServe),
            (RecordKind::Claim, InFlightState::Dispatched),
            (RecordKind::Drain, InFlightState::Dispatched),
        ]
    );
    assert_eq!(down(&block)[0].reason().as_deref(), Some(SERVE_SENTENCE));
    assert_eq!(
        InFlightState::AwaitingServe
            .reason(RecordKind::Post)
            .as_deref(),
        Some(SERVE_SENTENCE)
    );
    assert_eq!(InFlightState::AwaitingServe.funds_return_at(), None);

    // The lane confirms the persona's onion: pending, no reason.
    let up = read(&block, Some(tip), |slot| slot == PSlot::from_raw(1));
    assert_eq!(up[0].state, InFlightState::Pending);
    assert_eq!(up[0].reason(), None);

    // No claimed tip: the read does not call the stake due.
    let unclaimed = read(&block, None, |_| false);
    assert_eq!(unclaimed[0].state, InFlightState::Pending);
    assert_eq!(unclaimed[0].reason(), None);

    // Due is still ahead of the tip the reference was proved at.
    let mut early = PendingPostBlock::empty();
    let mut not_due = post(1, &[1]);
    not_due.due = tip
        .checked_add(shekyl_types::BlockCount::ONE)
        .expect("the fixture tip leaves room for one more block");
    seal(&mut early, Record::Post(not_due));
    assert_eq!(down(&early)[0].state, InFlightState::Pending);
    assert_eq!(down(&early)[0].reason(), None);

    // The reference aged: the next act is a re-sign, not the send.
    let aged = ChainCount::with_tip(
        REFERENCE
            .checked_add(shekyl_curve_tree::REF_ANCHOR_AGE)
            .expect("room")
            .checked_add(shekyl_types::BlockCount::ONE)
            .expect("room"),
    )
    .expect("a chain");
    assert_eq!(
        read(&block, Some(aged), |_| false)[0].state,
        InFlightState::Pending
    );

    // A re-sign that is blocked says why, not the onion.
    let mut waiting = PendingPostBlock::empty();
    seal(&mut waiting, Record::Post(post(1, &[1])));
    assert!(waiting.set_sign_wait(&persona(1), Some(PlanWait::NodeSyncing)));
    assert_eq!(
        down(&waiting)[0].state,
        InFlightState::Planned {
            wait: Some(PlanWait::NodeSyncing)
        }
    );

    // Sent: dispatched, whatever the lane says now.
    assert!(block
        .mark_offered(RecordKind::Post, &persona(1), tip)
        .is_some());
    assert_eq!(down(&block)[0].state, InFlightState::Dispatched);
}

#[test]
fn a_sealed_record_reads_pending_then_dispatched_with_its_height() {
    let mut block = PendingPostBlock::empty();
    seal(&mut block, Record::Post(post(1, &[1])));
    assert_eq!(
        in_flight(&block, at(5_010), &unscanned()),
        vec![InFlightRecord {
            kind: RecordKind::Post,
            state: InFlightState::Pending,
            sends: None,
            reserved: None,
        }]
    );

    assert!(block
        .mark_offered(RecordKind::Post, &persona(1), ChainCount::from_raw(5_011))
        .is_some());
    assert!(block
        .mark_offered(RecordKind::Post, &persona(1), ChainCount::from_raw(5_012))
        .is_some());
    let dispatched = in_flight(&block, at(5_020), &unscanned())[0];
    assert_eq!(dispatched.state, InFlightState::Dispatched);
    assert_eq!(
        dispatched.sends,
        Some(Sends {
            first_at_height: at(5_010),
            attempts: 2,
        }),
        "the first send's count, as a tip height"
    );
}

/// A post never sent records why its re-sign was blocked, and `in_flight`
/// says so. A sent post does not: the reason is not a property of a record
/// that has already gone out.
#[test]
fn an_unsent_post_shows_why_its_re_sign_is_blocked() {
    let mut block = PendingPostBlock::empty();
    seal(&mut block, Record::Post(post(1, &[1])));
    assert!(block.set_sign_wait(&persona(1), Some(PlanWait::FeeAboveFunding)));
    let waiting = in_flight(&block, at(5_010), &unscanned());
    assert_eq!(
        waiting[0].state,
        InFlightState::Planned {
            wait: Some(PlanWait::FeeAboveFunding),
        }
    );
    assert!(
        waiting[0].reason().unwrap().contains("network fees"),
        "the reason is the user's sentence"
    );

    assert!(block
        .mark_offered(RecordKind::Post, &persona(1), ChainCount::from_raw(5_011))
        .is_some());
    let sent = in_flight(&block, at(5_020), &unscanned())[0];
    assert_eq!(sent.state, InFlightState::Dispatched);
    assert_eq!(sent.reason(), None);
}

/// The ledger's boundary is the driver's no-send rule: at a ledger one
/// below the end date the next block can still include the record; at the
/// end date it cannot, and the record reads `confirming` until the scan
/// covers the end date (Rick, 2026-12-31). Then the judge ends it, and it
/// reads `expired` until the release writes its outcome.
#[test]
fn a_record_reads_confirming_from_a_ledger_at_its_end_date_until_the_scan_covers_it() {
    let mut block = PendingPostBlock::empty();
    seal(&mut block, Record::Drain(drain(2, &[2])));
    let before = BlockHeight::from_raw(END.to_raw() - 1);
    assert_eq!(
        in_flight(&block, before, &unscanned())[0].state,
        InFlightState::Dispatched
    );
    let behind = scanned_through(END.to_raw() - 1)
        .coins(&[2], PSlot::from_raw(0))
        .evidence();
    for scan in [unscanned(), behind] {
        for ledger in [END, at(END.to_raw() + 900)] {
            let confirming = in_flight(&block, ledger, &scan)[0];
            assert_eq!(
                confirming.state,
                InFlightState::Confirming {
                    funds_return_at: END,
                    cause: None,
                },
                "ledger {ledger:?}, scan {scan:?}"
            );
            assert_eq!(
                confirming.sends.map(|s| s.first_at_height),
                Some(at(5_006)),
                "a confirming record still says when it first went out"
            );
        }
    }
    let covered = scanned_through(END.to_raw())
        .coins(&[2], PSlot::from_raw(0))
        .evidence();
    assert_eq!(
        in_flight(&block, END, &covered)[0].state,
        InFlightState::Expired {
            funds_return_at: END,
            cause: None,
        }
    );
}

/// WR-Q1's falsifier as amended 2026-10-16 and 2026-12-31: a record with a
/// recorded verdict reads `Refused` with its reason and `funds_return_at`
/// below the end date, `Confirming` with the same reason while the ledger
/// is past the end date and the scan is not, and `Expired` with it once the
/// scan covers the end date, until the release writes the outcome.
#[test]
fn a_recorded_verdict_reads_refused_then_expired_with_its_reason() {
    let mut block = PendingPostBlock::empty();
    seal(&mut block, Record::Post(post(3, &[3])));
    assert!(block.record_terminal(
        RecordKind::Post,
        &persona(3),
        TerminalCause::JoinMarketUnsupported
    ));
    let cause = TerminalCause::JoinMarketUnsupported;
    let before = in_flight(&block, at(END.to_raw() - 1), &unscanned())[0].state;
    assert_eq!(
        before,
        InFlightState::Refused {
            cause,
            funds_return_at: END,
        }
    );
    let confirming = in_flight(&block, END, &unscanned())[0].state;
    assert_eq!(
        confirming,
        InFlightState::Confirming {
            funds_return_at: END,
            cause: Some(cause),
        }
    );
    let covered = scanned_through(END.to_raw())
        .coins(&[3], PSlot::from_raw(0))
        .evidence();
    let after = in_flight(&block, END, &covered)[0].state;
    assert_eq!(
        after,
        InFlightState::Expired {
            funds_return_at: END,
            cause: Some(cause),
        }
    );
    let reasons = [
        before.reason(RecordKind::Post).expect("refused"),
        confirming.reason(RecordKind::Post).expect("confirming"),
        after.reason(RecordKind::Post).expect("expired"),
    ];
    assert!(
        reasons
            .iter()
            .all(|reason| reason.starts_with(refusal(&cause).as_ref())),
        "the same reason throughout: {reasons:?}"
    );
}

/// Every kind is reported, and the release moves a record from
/// `in_flight` to `outcomes` in one step: at a frontier equal to
/// `funds_return_at` it is still held; one block further it has ended.
#[test]
fn the_release_moves_each_kind_from_in_flight_to_outcomes() {
    let mut block = PendingPostBlock::empty();
    seal(&mut block, Record::Post(post(4, &[4])));
    seal(&mut block, Record::Claim(claim(5, &[])));
    seal(&mut block, Record::Drain(drain(6, &[6])));
    seal(
        &mut block,
        Record::Release(PendingRelease {
            persona: persona(7),
            tx_bytes: vec![7],
            funding_gindexes: gindexes(&[7]),
            state: PendingPostState::Pending,
            reference_height: REFERENCE,
            terminal: None,
        }),
    );

    let mut kinds: Vec<_> = in_flight(&block, END, &unscanned())
        .iter()
        .map(|r| r.kind)
        .collect();
    kinds.sort();
    assert_eq!(
        kinds,
        vec![
            RecordKind::Post,
            RecordKind::Claim,
            RecordKind::Drain,
            RecordKind::Release
        ]
    );
    assert!(outcomes(&block).is_empty());

    let live: BTreeSet<_> = gindexes(&[4, 6, 7]).into_iter().collect();
    let none = BTreeSet::new();
    assert!(block
        .release_ended(&scan_of(END.to_raw() - 1, &live, &none), END)
        .is_empty());
    assert_eq!(
        in_flight(&block, END, &unscanned()).len(),
        4,
        "still held at the end date"
    );

    let ended = block.release_ended(&scan_of(END.to_raw(), &live, &none), at(5_900));
    assert_eq!(ended.released.len(), 4);
    assert!(in_flight(&block, at(5_900), &unscanned()).is_empty());
    let mut reported = outcomes(&block);
    reported.sort_by_key(|o| o.kind);
    assert_eq!(
        reported,
        vec![
            ReportedOutcome {
                kind: RecordKind::Post,
                outcome: OutcomeKind::Expired,
                at_height: at(5_900),
                sent: false,
            },
            ReportedOutcome {
                kind: RecordKind::Claim,
                outcome: OutcomeKind::EndedUnconfirmed(None),
                at_height: at(5_900),
                sent: true,
            },
            ReportedOutcome {
                kind: RecordKind::Drain,
                outcome: OutcomeKind::Expired,
                at_height: at(5_900),
                sent: true,
            },
            ReportedOutcome {
                kind: RecordKind::Release,
                outcome: OutcomeKind::Expired,
                at_height: at(5_900),
                sent: true,
            },
        ]
    );
}

/// The acknowledgement as ruled 2026-10-17, through the facade and the
/// seal: every persona's outcome of the kind at or below the height
/// shown, durably, with no active persona needed; a second call clears
/// nothing.
#[tokio::test(flavor = "multi_thread")]
async fn an_acknowledgement_clears_every_personas_outcome_through_the_height_shown() {
    use crate::engine::test_support::{ledger_verified_through, staker_engine, start_staking};

    // A wallet whose pending file was never written: nothing to clear.
    let (_unsealed_tmp, unsealed) = staker_engine(3, 22).await;
    ledger_verified_through(&unsealed, END.to_raw());
    let unsealed = Arc::new(RwLock::new(unsealed));
    let _unsealed_scan = start_staking(&unsealed).await;
    assert_eq!(
        StakeFacade::acknowledge_staking_outcome(unsealed.clone(), RecordKind::Claim, END)
            .await
            .expect("no seal yet"),
        0,
        "nothing sealed: nothing to clear, nothing written"
    );

    let (_tmp, engine) = staker_engine(3, 21).await;
    ledger_verified_through(&engine, END.to_raw());
    let engine = Arc::new(RwLock::new(engine));

    // Two personas' ended claims and one ended drain, written by the
    // release itself at END, and a third claim ending after the height
    // the owner was shown.
    let mut block = PendingPostBlock::empty();
    for b in [0x71, 0x72] {
        seal(&mut block, Record::Claim(claim(b, &[])));
    }
    seal(&mut block, Record::Drain(drain(0x73, &[9])));
    let live: BTreeSet<_> = gindexes(&[9]).into_iter().collect();
    assert_eq!(
        block
            .release_ended(&scan_of(END.to_raw(), &live, &BTreeSet::new()), END)
            .released
            .len(),
        3
    );
    let mut late = claim(0x74, &[]);
    late.reference_height = at(5_050);
    seal(&mut block, Record::Claim(late));
    let after = at(END.to_raw() + 1);
    assert_eq!(
        block
            .release_ended(&scan_of(5_150, &live, &BTreeSet::new()), after)
            .released
            .len(),
        1
    );
    // The file as an earlier session left it, written before the wallet's
    // staking starts: the owner reads it at its load, and is its one
    // writer after.
    engine
        .read()
        .await
        .pending_store()
        .mutate(|sealed| {
            *sealed = block;
            (true, ())
        })
        .await
        .expect("seal");
    let _scan = start_staking(&engine).await;

    let ack = |kind| StakeFacade::acknowledge_staking_outcome(engine.clone(), kind, END);
    assert_eq!(ack(RecordKind::Claim).await.expect("ack"), 2);
    assert_eq!(ack(RecordKind::Claim).await.expect("ack twice"), 0);
    assert_eq!(ack(RecordKind::Post).await.expect("no stake outcome"), 0);

    let reread = engine
        .read()
        .await
        .sealed_staking_records()
        .expect("read")
        .1
        .expect("two endings are left");
    let left: Vec<_> = reread
        .outcomes()
        .iter()
        .map(|o| (o.kind, o.persona.to_bytes()[0]))
        .collect();
    assert_eq!(
        left,
        vec![(RecordKind::Drain, 0x73), (RecordKind::Claim, 0x74)],
        "the drain, and the claim written after the height shown, stay"
    );
}

/// WR-Q6: an entry says what it still holds, the amounts of its
/// reserved inputs still in the live funding set. A partly spent
/// reservation holds what is left; a fully spent one and an empty one
/// hold zero. With no scan evidence, or a frontier still at zero, what
/// is held cannot be read, which is not zero.
#[test]
fn an_in_flight_record_reports_what_it_still_holds() {
    // Live: 10 and 11 (the first stake's), 21 (one of the second's), and
    // 99, which no record reserves.
    let slot = PSlot::from_raw(0);
    let scanned = scanned_through(5_008)
        .coin(10, slot, 300)
        .coin(11, slot, 50)
        .coin(21, slot, 7)
        .coin(99, slot, 1_000)
        .evidence();
    let held = |record: Record, scan: &StakeScan| {
        let mut block = PendingPostBlock::empty();
        seal(&mut block, record);
        let reported = in_flight(&block, at(5_010), scan);
        assert_eq!(reported.len(), 1);
        reported[0].reserved
    };
    let units = |n: u64| Some(AtomicUnits::from_raw(n));

    assert_eq!(
        held(Record::Post(post(1, &[10, 11])), &scanned),
        units(350),
        "every reserved input is live"
    );
    assert_eq!(
        held(Record::Post(post(2, &[20, 21])), &scanned),
        units(7),
        "a partly spent reservation holds what is left"
    );
    assert_eq!(
        held(Record::Drain(drain(3, &[30])), &scanned),
        units(0),
        "a fully spent reservation holds nothing"
    );
    assert_eq!(
        held(Record::Claim(claim(4, &[])), &scanned),
        units(0),
        "an empty reservation holds nothing"
    );
    assert_eq!(
        held(Record::Post(post(5, &[10, 11])), &unscanned()),
        None,
        "no scan: what is held cannot be read"
    );
    assert_eq!(
        held(
            Record::Post(post(6, &[10, 11])),
            &scanned_nothing().evidence()
        ),
        None,
        "a frontier still at zero has shown nothing"
    );

    let mut block = PendingPostBlock::empty();
    seal(&mut block, Record::Post(post(7, &[10])));
    let rendered = format!("{:?}", in_flight(&block, at(5_010), &scanned)[0]);
    assert!(
        rendered.contains("<redacted>") && !rendered.contains("300"),
        "the held amount never renders: {rendered}"
    );
}

/// A stake past its end date with every input spent and no match reads
/// `Held` once the scan covers its end date, from the two seals alone: the
/// read, the integrity alarm, and the release's held query name the same
/// stakes, on the one clock (Rick, 2026-12-31). A matched stake is landed,
/// the tick's to retire; a partly spent one ends.
#[test]
fn a_stake_with_every_input_spent_reads_held_once_the_scan_covers_its_end_date() {
    let mut block = PendingPostBlock::empty();
    seal(&mut block, Record::Post(post(0x81, &[40])));
    seal(&mut block, Record::Post(post(0x82, &[41])));
    seal(&mut block, Record::Post(post(0x83, &[42, 43])));
    let saved = |through: u64| {
        scanned_through(through)
            .coin(43, PSlot::from_raw(0), 1)
            .confirmed(persona(0x82))
    };
    let held_posts = |scan: &StakeScan| -> Vec<PCanonicalId> {
        block
            .held_spent_posts(scan)
            .map(|post| post.persona)
            .collect()
    };

    let behind = saved(END.to_raw() - 1);
    let covered = saved(END.to_raw());
    assert!(held_posts(&behind.evidence()).is_empty());
    assert_eq!(held_posts(&covered.evidence()), vec![persona(0x81)]);
    assert!(
        held_spent_stakes(&block, Some(&behind.state())).is_empty(),
        "the alarm waits for the scan to cover the end date"
    );
    assert_eq!(
        held_spent_stakes(&block, Some(&covered.state())),
        [persona(0x81)].into_iter().collect(),
        "the alarm names what the release keeps"
    );
    assert!(
        held_spent_stakes(&block, None).is_empty(),
        "no scan, nothing held"
    );
    assert!(
        held_spent_stakes(&block, Some(&scanned_nothing().state())).is_empty(),
        "a frontier still at zero has not shown a spend"
    );

    let states = |scan: &StakeScan| -> Vec<InFlightState> {
        in_flight(&block, END, scan)
            .iter()
            .map(|record| record.state)
            .collect()
    };
    let confirming = InFlightState::Confirming {
        funds_return_at: END,
        cause: None,
    };
    assert_eq!(
        states(&behind.evidence()),
        vec![confirming, InFlightState::Pending, confirming],
        "behind the end date the spent stake and the partly spent one read confirming; \
         the matched one is landed"
    );
    assert_eq!(
        states(&covered.evidence()),
        vec![
            InFlightState::Held,
            InFlightState::Pending,
            InFlightState::Expired {
                funds_return_at: END,
                cause: None,
            }
        ]
    );
    let reason = InFlightState::Held
        .reason(RecordKind::Post)
        .expect("a held stake has a reason");
    assert!(reason.contains("not lost"), "{reason}");

    let mut settled = PendingPostBlock::empty();
    seal(&mut settled, Record::Drain(drain(0x91, &[9])));
    assert_eq!(
        in_flight(&settled, END, &scanned_through(END.to_raw()).evidence())[0].state,
        InFlightState::Dispatched,
        "a fully spent drain is landed, and does not promise a return"
    );
}

const CAUSES: [TerminalCause; 5] = [
    TerminalCause::DoubleSpend,
    TerminalCause::FeeTooLow,
    TerminalCause::Malformed,
    TerminalCause::Unrecognized,
    TerminalCause::JoinMarketUnsupported,
];

/// Every reason is a user sentence (rule 81): distinct per cause, never
/// an enum name, and the linkage sentence appears exactly on an ending
/// that returned the funds of a record that was sent (WR-Q5).
#[test]
fn reasons_are_user_sentences_and_linkage_follows_the_send() {
    let mut seen = BTreeSet::new();
    for cause in CAUSES {
        let held = InFlightState::Refused {
            cause,
            funds_return_at: END,
        }
        .reason(RecordKind::Claim)
        .expect("a refused record has a reason");
        assert!(seen.insert(refusal(&cause)), "{cause:?} shares a sentence");
        assert!(held.contains("Nothing more will be sent"), "{held}");
        // A zero-fee claim reserves nothing, so the state cannot say funds
        // are held; `InFlightRecord::reserved` says what is (WR-Q6).
        assert!(!held.contains("set aside"), "{held}");
        for name in ["Refused", "TerminalCause", &format!("{cause:?}")] {
            assert!(!held.contains(name), "{name} leaked into: {held}");
        }
    }
    for state in [InFlightState::Pending, InFlightState::Dispatched] {
        assert_eq!(state.reason(RecordKind::Post), None);
    }
    let confirming = InFlightState::Confirming {
        funds_return_at: END,
        cause: None,
    }
    .reason(RecordKind::Drain)
    .expect("a confirming record says why it is still listed");
    assert!(confirming.contains("still checking"), "{confirming}");
    for name in ["Confirming", "confirming", "scan"] {
        assert!(
            !confirming.contains(name),
            "{name} leaked into: {confirming}"
        );
    }

    let ended = |kind, outcome, sent| ReportedOutcome {
        kind,
        outcome,
        at_height: END,
        sent,
    };
    for sent in [false, true] {
        for (kind, outcome, linkable) in [
            (
                RecordKind::Post,
                OutcomeKind::Rejected(TerminalCause::JoinMarketUnsupported),
                true,
            ),
            (RecordKind::Post, OutcomeKind::Expired, true),
            (
                RecordKind::Claim,
                OutcomeKind::EndedUnconfirmed(None),
                false,
            ),
            (
                RecordKind::Claim,
                OutcomeKind::EndedUnconfirmed(Some(TerminalCause::FeeTooLow)),
                false,
            ),
            (RecordKind::Release, OutcomeKind::SpentElsewhere, true),
        ] {
            let o = ended(kind, outcome, sent);
            assert_eq!(
                o.reason().contains(LINKAGE_SENTENCE),
                linkable && sent,
                "{outcome:?} sent={sent}: {}",
                o.reason()
            );
            assert_eq!(
                o.returned_funds(),
                !matches!(outcome, OutcomeKind::EndedUnconfirmed(_))
            );
        }
    }
    assert!(ended(RecordKind::Post, OutcomeKind::Expired, false)
        .reason()
        .starts_with("The stake was not accepted in time"));
    // A refused zero-fee claim held no funds: it keeps the node's
    // sentence, never says its funds came back, and carries no linkage.
    let refused_claim = ended(
        RecordKind::Claim,
        OutcomeKind::EndedUnconfirmed(Some(TerminalCause::FeeTooLow)),
        true,
    );
    let reason = refused_claim.reason();
    assert!(
        reason.starts_with(refusal(&TerminalCause::FeeTooLow).as_ref()),
        "{reason}"
    );
    assert!(reason.contains("could not be confirmed"), "{reason}");
    assert!(!reason.contains("spendable again"), "{reason}");
    assert!(!refused_claim.returned_funds());
}

/// An expired record says what happens next, and that differs by kind
/// (Rick, 2027-01-01): a stake's funds come back, a drain or a release is
/// sent again, a claim is claimed again. Read through `in_flight` with the
/// scan past the end date and every input still unspent, so each record is
/// expired, not held; one a daemon refused keeps the refusal first, as a
/// `confirming` record does. The `confirming` sentence matches the GUI's
/// "went through".
///
/// Red edit: give the claim the drain's sentence, or answer `None` for an
/// expired record without a cause: the claim's or every row's assertion
/// fails.
#[test]
fn an_expired_record_says_what_happens_next_for_its_kind() {
    let mut block = PendingPostBlock::empty();
    seal(&mut block, Record::Post(post(0xa1, &[0xa1])));
    seal(&mut block, Record::Claim(claim(0xa2, &[0xa2])));
    seal(&mut block, Record::Drain(drain(0xa3, &[0xa3])));
    seal(
        &mut block,
        Record::Release(PendingRelease {
            persona: persona(0xa4),
            tx_bytes: vec![0xa4],
            funding_gindexes: gindexes(&[0xa4]),
            state: PendingPostState::Pending,
            reference_height: REFERENCE,
            terminal: None,
        }),
    );
    let covered = scanned_through(END.to_raw())
        .coins(&[0xa1, 0xa2, 0xa3, 0xa4], PSlot::from_raw(0))
        .evidence();
    let mut read: Vec<_> = in_flight(&block, END, &covered)
        .iter()
        .map(|r| (r.kind, r.state, r.reason()))
        .collect();
    read.sort_by_key(|(kind, ..)| *kind);
    let expired = InFlightState::Expired {
        funds_return_at: END,
        cause: None,
    };
    let said = |s: &str| Some(s.to_owned());
    assert_eq!(
        read,
        vec![
            (
                RecordKind::Post,
                expired,
                said(
                    "It did not go through in time, so the stake was not made. Its funds are \
                     being returned to this wallet, and you can stake again."
                )
            ),
            (
                RecordKind::Claim,
                expired,
                said(
                    "It did not go through in time. The wallet claims the reward again on its own."
                )
            ),
            (
                RecordKind::Drain,
                expired,
                said("It did not go through in time. The wallet will send it again on its own.")
            ),
            (
                RecordKind::Release,
                expired,
                said("It did not go through in time. The wallet will send it again on its own.")
            ),
        ]
    );

    assert!(block.record_terminal(RecordKind::Drain, &persona(0xa3), TerminalCause::FeeTooLow));
    let refused = in_flight(&block, END, &covered)
        .into_iter()
        .find(|r| r.kind == RecordKind::Drain)
        .expect("the drain is still listed");
    assert_eq!(
        refused.reason(),
        Some(format!(
            "{} It did not go through in time. The wallet will send it again on its own.",
            refusal(&TerminalCause::FeeTooLow)
        ))
    );

    let mut confirming = PendingPostBlock::empty();
    seal(&mut confirming, Record::Claim(claim(0xa5, &[0xa5])));
    assert_eq!(
        in_flight(&confirming, END, &unscanned())[0].reason(),
        said(
            "Its time to go through has passed. The wallet is still checking whether it went \
             through before then."
        )
    );
}

/// The falsifier WR-Q1 names, as amended 2026-12-31: a dispatched record
/// with reference height `r` reads the same after the seal is written and
/// read back, as a restart reads it: `confirming` with `funds_return_at ==
/// r + 100` while the scan is behind the end date, `expired` once it covers
/// it.
#[test]
fn a_record_past_its_end_date_reads_the_same_after_a_reload() {
    let mut block = PendingPostBlock::empty();
    seal(&mut block, Record::Post(post(8, &[8])));
    assert!(block
        .mark_offered(RecordKind::Post, &persona(8), ChainCount::from_raw(5_011))
        .is_some());
    let reloaded =
        PendingPostBlock::from_postcard_bytes(&block.to_postcard_bytes().expect("encode"))
            .expect("decode");
    let funds_return_at = BlockHeight::from_raw(REFERENCE.to_raw() + 100);
    for (through, want) in [
        (
            5_099,
            InFlightState::Confirming {
                funds_return_at,
                cause: None,
            },
        ),
        (
            5_100,
            InFlightState::Expired {
                funds_return_at,
                cause: None,
            },
        ),
    ] {
        let scan = scanned_through(through)
            .coins(&[8], PSlot::from_raw(0))
            .evidence();
        assert_eq!(in_flight(&reloaded, at(5_101), &scan)[0].state, want);
        assert_eq!(in_flight(&block, at(5_101), &scan)[0].state, want);
    }
}

/// A stake that is not funded yet is listed first, reads its progress from
/// the stake engine, and holds nothing (SL-D11, SL-D19). Progress published
/// for another stake is not its own.
/// Red edit: drop the persona filter in [`super::in_flight`].
#[test]
fn an_unfunded_stake_shows_how_far_it_is() {
    use crate::engine::stake_engine::{GatherWait, OpenStakePhase, StakeProgress};
    use crate::engine::stake_services::ShardProgress;

    let mut block = PendingPostBlock::empty();
    assert!(block.save_unfunded(shekyl_engine_state::UnfundedStake {
        p_slot: PSlot::from_raw(1),
        persona: persona(1),
        posture: shekyl_engine_state::PlannedPosture::SupportCompleteTree,
        amount: shekyl_units::AtomicUnits::from_raw(9),
        admissible_from: None,
    }));
    let state = |open| {
        let listed = super::in_flight(&block, None, &unscanned(), open, None, |_| true)
            .expect("a fixture's amounts fit u64");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].kind, RecordKind::Post);
        assert_eq!(listed[0].reserved, Some(shekyl_units::AtomicUnits::ZERO));
        listed[0].state
    };
    let shards = Some(ShardProgress { held: 3, owed: 7 });
    let open = StakeProgress {
        persona: persona(1),
        opening: 1,
        shards,
        phase: OpenStakePhase::Gathering {
            wait: Some(GatherWait::Blocked(PlanWait::NodeUnreachable)),
        },
    };

    let unread = state(None);
    assert_eq!(
        unread,
        InFlightState::Gathering {
            shards: None,
            wait: None
        }
    );
    assert_eq!(unread.reason(RecordKind::Post), None);

    let waiting = state(Some(open))
        .reason(RecordKind::Post)
        .expect("a reason");
    assert!(waiting.starts_with("3 of 7 "), "{waiting}");
    assert!(waiting.contains("cannot be reached"), "{waiting}");

    let another = state(Some(StakeProgress {
        persona: persona(2),
        ..open
    }));
    assert_eq!(another, unread, "another stake's progress");

    let amount = shekyl_units::AtomicUnits::from_raw(12);
    let ready = state(Some(StakeProgress {
        phase: OpenStakePhase::Ready { amount },
        ..open
    }));
    assert_eq!(ready, InFlightState::Ready { amount });
    assert!(ready
        .reason(RecordKind::Post)
        .expect("a reason")
        .contains("onfirm"));
}

/// One judge, one clock (Rick, 2026-12-31). For every kind, scan frontier,
/// wallet ledger height, and what the scan shows of the record's inputs,
/// what the dispatch tick's writer does with the record and what
/// `staking_info` reads for it agree:
///
/// - the writer ends it: the read is `expired`;
/// - the writer holds it: the read is `held`;
/// - the writer retires it as landed: the read is its sealed state;
/// - the writer keeps it open: the read is `confirming` with the ledger at
///   or past the end date, and its sealed state before.
///
/// Red edit: in `project`, read an open record whose end date the ledger
/// has reached as `expired` (the ledger's clock). Every row with the scan
/// behind the end date and the ledger past it fails.
#[test]
fn the_writer_and_the_read_agree_on_every_row() {
    #[derive(Clone, Copy, Debug)]
    enum Inputs {
        Live,
        PartlySpent,
        AllSpent,
        Matched,
    }
    let kinds = [
        RecordKind::Post,
        RecordKind::Claim,
        RecordKind::Drain,
        RecordKind::Release,
    ];
    let frontiers = [
        None,
        Some(END.to_raw() - 1),
        Some(END.to_raw()),
        Some(END.to_raw() + 50),
    ];
    let ledgers = [at(END.to_raw() - 1), END, at(END.to_raw() + 700)];
    let mut rows = 0;
    for kind in kinds {
        for through in frontiers {
            for ledger in ledgers {
                for inputs in [
                    Inputs::Live,
                    Inputs::PartlySpent,
                    Inputs::AllSpent,
                    Inputs::Matched,
                ] {
                    let who = 0x60;
                    let mut block = PendingPostBlock::empty();
                    seal(
                        &mut block,
                        match kind {
                            RecordKind::Post => Record::Post(post(who, &[1, 2])),
                            RecordKind::Claim => Record::Claim(claim(who, &[1, 2])),
                            RecordKind::Drain => Record::Drain(drain(who, &[1, 2])),
                            RecordKind::Release => Record::Release(PendingRelease {
                                persona: persona(who),
                                tx_bytes: vec![who],
                                funding_gindexes: gindexes(&[1, 2]),
                                state: PendingPostState::Pending,
                                reference_height: REFERENCE,
                                terminal: None,
                            }),
                        },
                    );
                    let live: BTreeSet<_> = match inputs {
                        Inputs::Live => gindexes(&[1, 2]),
                        Inputs::PartlySpent => gindexes(&[1]),
                        Inputs::AllSpent | Inputs::Matched => Vec::new(),
                    }
                    .into_iter()
                    .collect();
                    let confirmed: BTreeSet<_> = match inputs {
                        Inputs::Matched => [persona(who)].into(),
                        Inputs::Live | Inputs::PartlySpent | Inputs::AllSpent => BTreeSet::new(),
                    };
                    let scan = match through {
                        Some(through) => scan_of(through, &live, &confirmed),
                        None => unscanned(),
                    };
                    let row = format!("{kind:?} through {through:?} ledger {ledger:?} {inputs:?}");

                    let read = in_flight(&block, ledger, &scan)[0].state;
                    let mut written = block.clone();
                    let held = written.held_spent_posts(&scan).count() == 1;
                    let done = crate::engine::pscan::dispatch::settle(&mut written, &scan, ledger);
                    let sealed_state = || {
                        block
                            .sealed_records()
                            .next()
                            .map(|record| match record.state {
                                PendingPostState::Dispatched { .. } => InFlightState::Dispatched,
                                PendingPostState::Pending => InFlightState::Pending,
                            })
                            .expect("one record")
                    };
                    let kept = written.sealed_records().count() == 1;
                    if !done.ended.is_empty() {
                        assert!(!kept, "{row}: an ended record is released");
                        assert_eq!(
                            read,
                            InFlightState::Expired {
                                funds_return_at: END,
                                cause: None,
                            },
                            "{row}: the writer ends it"
                        );
                    } else if held {
                        assert!(kept, "{row}: a held stake stays");
                        assert_eq!(read, InFlightState::Held, "{row}: the writer holds it");
                    } else if !kept {
                        assert_eq!(
                            read,
                            sealed_state(),
                            "{row}: the writer retires it as landed"
                        );
                    } else if ledger >= END {
                        assert_eq!(
                            read,
                            InFlightState::Confirming {
                                funds_return_at: END,
                                cause: None,
                            },
                            "{row}: the writer keeps it open past the ledger's end date"
                        );
                    } else {
                        assert_eq!(read, sealed_state(), "{row}: open before the end date");
                    }
                    rows += 1;
                }
            }
        }
    }
    assert_eq!(rows, 4 * 4 * 3 * 4);
}
