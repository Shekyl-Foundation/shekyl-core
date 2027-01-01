// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The one offer path, driven by the dispatch tick over every kind of record.
//! A child of `dispatch_tests.rs`, whose store, broadcast and signer doubles
//! it uses.

use super::*;
use crate::engine::error::{AmbiguousErrorKind, RetryableRejectCause, TerminalErrorKind};
use crate::engine::pscan::end_date::REFERENCE_MAX_AGE;
use crate::engine::pscan::offer::{settle_answer, OfferStanding, FIRST_OFFER};
use shekyl_engine_state::pending_post_block::{
    PendingDrain, PendingEmissionClaim, PendingRelease, RecordKind, SealAdmission,
};

/// The kinds a dispatch seam sends first and the tick only offers again.
const SENT_BY_A_SEAM: [RecordKind; 3] = [RecordKind::Claim, RecordKind::Drain, RecordKind::Release];

/// The count the records are sealed and first sent at.
const SENT_AT: u64 = 100;

fn refused_for_good() -> Verdict {
    Err(BroadcastSubmitError::Submit(
        SubmitterError::RejectedTerminal {
            kind: TerminalErrorKind::DoubleSpend,
        },
    ))
}

fn not_taken() -> Verdict {
    Err(BroadcastSubmitError::Submit(SubmitterError::Ambiguous {
        kind: AmbiguousErrorKind::NotTaken,
    }))
}

fn refused_for_now() -> Verdict {
    Err(BroadcastSubmitError::Submit(
        SubmitterError::RejectedRetryable {
            cause: RetryableRejectCause::ReferenceNotFound,
        },
    ))
}

/// A driver over one sealed record of `kind`, as its dispatch seam leaves it
/// before the first send, whose offers `answers` answer.
fn sealed(
    kind: RecordKind,
    answers: Vec<Verdict>,
    gate: Arc<crate::engine::pending_post_gate::PendingPostGate>,
) -> (
    TestDriver,
    std::sync::Arc<MemStore>,
    std::sync::Arc<ScriptedBroadcast>,
) {
    let mut block = PendingPostBlock::empty();
    let g = block.generation();
    let at = ChainCount::from_raw(SENT_AT);
    let persona = persona(1);
    let tx_bytes = vec![0xCD; 8];
    let spent = vec![shekyl_types::GlobalOutputIndex::from_raw(11)];
    let state = PendingPostState::Pending;
    let reference_height = canonical_reference(at).expect("a count past the first reference");
    let admission = match kind {
        RecordKind::Post => unreachable!("the driver sends a post itself"),
        RecordKind::Claim => block.seal_claim(
            PendingEmissionClaim {
                persona,
                tx_bytes,
                spent_gindexes: spent,
                state,
                reference_height,
                terminal: None,
            },
            at,
            g,
        ),
        RecordKind::Drain => block.seal_drain(
            PendingDrain {
                persona,
                tx_bytes,
                funding_gindexes: spent,
                state,
                reference_height,
                terminal: None,
            },
            at,
            g,
        ),
        RecordKind::Release => block.seal_release(
            PendingRelease {
                persona,
                tx_bytes,
                funding_gindexes: spent,
                state,
                reference_height,
                terminal: None,
            },
            at,
            g,
        ),
    };
    assert_eq!(admission, SealAdmission::Admit);
    let store = std::sync::Arc::new(MemStore::default());
    *store.block.lock().expect("mem store") = Some(block);
    let broadcast = std::sync::Arc::new(ScriptedBroadcast::scripted(answers));
    let driver = DispatchDriver::new(
        store.clone(),
        broadcast.clone(),
        std::sync::Arc::new(ScriptedSigner::over(store.clone())),
        test_config(),
        gate,
    );
    (driver, store, broadcast)
}

/// The first send's answer, written down as the dispatch seams do.
async fn first_answer(driver: &TestDriver, kind: RecordKind, answer: &Verdict) {
    settle_answer(driver.store(), kind, persona(1), FIRST_OFFER, answer)
        .await
        .expect("the answer is written down");
}

/// The record's recorded cause and how often it was offered.
fn record(store: &MemStore, kind: RecordKind) -> (Option<TerminalCause>, u32) {
    let block = sealed_block(store);
    let record = block
        .sealed_record(kind, &persona(1))
        .expect("the record is held");
    let PendingPostState::Dispatched { attempts, .. } = record.state else {
        panic!("a sealed {kind:?} is marked sent");
    };
    (record.terminal, attempts)
}

/// A queued claim, exit or drain reaches its verdict: every tick offers the
/// same bytes, through a node with no room, a refusal for now and a lost
/// answer, until the node admits it or refuses it for good. The verdict stops
/// the offers, and a final refusal is recorded and ends nothing. Red edits:
/// read `Queued` as an admission in `from_success`, or drop `offer_owed` from
/// the tick, and nothing is offered again.
#[tokio::test]
async fn a_queued_claim_exit_and_drain_each_reach_a_verdict() {
    for kind in SENT_BY_A_SEAM {
        for (verdict, cause) in [
            (accepted(), None),
            (refused_for_good(), Some(TerminalCause::DoubleSpend)),
        ] {
            let (mut driver, store, broadcast) = sealed(
                kind,
                vec![
                    queued(),
                    not_taken(),
                    refused_for_now(),
                    ambiguous(),
                    verdict,
                ],
                test_lock(),
            );
            first_answer(&driver, kind, &queued()).await;
            for offered in 1..=5u32 {
                tick(&mut driver, SENT_AT + u64::from(offered)).await;
                assert_eq!(
                    broadcast.sent(),
                    vec![(persona(1), vec![0xCD; 8]); usize::try_from(offered).expect("small")],
                    "{kind:?}: one offer a tick, of the sealed bytes"
                );
            }
            assert_eq!(record(&store, kind), (cause, FIRST_OFFER + 5), "{kind:?}");

            tick(&mut driver, SENT_AT + 6).await;
            assert_eq!(broadcast.sent().len(), 5, "{kind:?}: judged, so not again");
        }
    }
}

/// A record the node had no room for on its first send is offered again and
/// lands. Red edit: record `NotTaken` as settled.
#[tokio::test]
async fn a_record_the_node_would_not_take_is_offered_again() {
    for kind in SENT_BY_A_SEAM {
        let (mut driver, _store, broadcast) = sealed(kind, vec![accepted()], test_lock());
        first_answer(&driver, kind, &not_taken()).await;
        tick(&mut driver, SENT_AT + 1).await;
        tick(&mut driver, SENT_AT + 2).await;
        assert_eq!(broadcast.sent().len(), 1, "{kind:?}");
    }
}

/// A final refusal whose cause could not be saved is written on the next
/// tick, and the bytes are not sent again. The verdict is already in hand.
/// Red edit: offer the bytes again when the save fails, or leave the cause
/// owed so the record ends as expired.
#[tokio::test]
async fn a_refusal_that_could_not_be_saved_is_written_without_sending_again() {
    for kind in SENT_BY_A_SEAM {
        let (mut driver, store, broadcast) = sealed(kind, vec![refused_for_good()], test_lock());
        store.fail_saves.store(true, Ordering::Relaxed);
        let first = refused_for_good();
        let unsaved = settle_answer(driver.store(), kind, persona(1), FIRST_OFFER, &first).await;
        assert!(unsaved.is_err(), "{kind:?}: the failed save is told");
        store.fail_saves.store(false, Ordering::Relaxed);
        assert_eq!(record(&store, kind), (None, FIRST_OFFER), "{kind:?}");

        tick(&mut driver, SENT_AT + 1).await;
        assert_eq!(
            record(&store, kind),
            (Some(TerminalCause::DoubleSpend), FIRST_OFFER),
            "{kind:?}"
        );
        tick(&mut driver, SENT_AT + 2).await;
        assert!(
            broadcast.sent().is_empty(),
            "{kind:?}: the verdict was already in hand"
        );
    }

    // A bond post, which the tick sends itself: the mark is saved, the
    // cause is not.
    let (mut driver, store, broadcast) = driver_with_posts(
        vec![post(1, SENT_AT, 0, &[7])],
        vec![refused_for_good(), refused_for_good()],
    );
    store.script.lock().expect("mem store").extend([
        Ok(shekyl_engine_file::Durability::Confirmed),
        Err(InjectedSealFailure),
    ]);
    let unsaved = driver
        .on_tick(
            ChainCount::from_raw(SENT_AT),
            TickEvidence {
                scan: &crate::engine::pscan::end_date::test_scan::scan_of(
                    0,
                    &[shekyl_types::GlobalOutputIndex::from_raw(7)].into(),
                    &BTreeSet::new(),
                ),
                funding: &BTreeMap::new(),
                retired: &BTreeSet::new(),
                own_coin_slots: &std::collections::BTreeSet::new(),
            },
            &CancellationToken::new(),
        )
        .await;
    assert!(unsaved.is_err(), "the failed save is the tick's error");
    assert_eq!(record(&store, RecordKind::Post), (None, FIRST_OFFER));
    assert_eq!(broadcast.sent().len(), 1, "the post was sent once");
    tick(&mut driver, SENT_AT + 1).await;
    assert_eq!(
        record(&store, RecordKind::Post),
        (Some(TerminalCause::DoubleSpend), FIRST_OFFER)
    );
    assert_eq!(broadcast.sent().len(), 1, "the cause is written, not sent");
}

/// A first send that was judged is not offered again. Red edit: offer every
/// sealed record.
#[tokio::test]
async fn a_record_judged_on_its_first_send_is_not_offered_again() {
    for kind in SENT_BY_A_SEAM {
        for (judged, cause) in [
            (accepted(), None),
            (refused_for_good(), Some(TerminalCause::DoubleSpend)),
        ] {
            let (mut driver, store, broadcast) = sealed(kind, Vec::new(), test_lock());
            first_answer(&driver, kind, &judged).await;
            tick(&mut driver, SENT_AT + 1).await;
            assert!(broadcast.sent().is_empty(), "{kind:?}");
            assert_eq!(record(&store, kind), (cause, FIRST_OFFER), "{kind:?}");
        }
    }
}

/// The end date bounds the offers: the last goes out while the next block can
/// still take the transaction, and none after. Red edit: drop the
/// `can_still_land` filter.
#[tokio::test]
async fn a_queued_record_is_offered_until_its_end_date() {
    let reference = canonical_reference(ChainCount::from_raw(SENT_AT)).expect("a reference");
    let last = reference.to_raw() + REFERENCE_MAX_AGE.to_raw();
    for kind in SENT_BY_A_SEAM {
        let (mut driver, store, broadcast) =
            sealed(kind, vec![queued(), queued(), queued()], test_lock());
        first_answer(&driver, kind, &queued()).await;
        // A chain of `last` blocks has its next block at height `last`.
        tick(&mut driver, last).await;
        assert_eq!(broadcast.sent().len(), 1, "{kind:?}: it can still land");
        tick(&mut driver, last + 1).await;
        tick(&mut driver, last).await;
        assert_eq!(broadcast.sent().len(), 1, "{kind:?}: past its end date");
        assert_eq!(record(&store, kind).0, None, "{kind:?}: held, not refused");
    }
}

/// A record an earlier session sent is not offered: its end date settles it.
/// Red edit: fill the offer book from the sealed records at open.
#[tokio::test]
async fn a_record_from_an_earlier_session_is_left_to_its_end_date() {
    for kind in SENT_BY_A_SEAM {
        let (mut driver, store, broadcast) = sealed(kind, Vec::new(), test_lock());
        tick(&mut driver, SENT_AT + 1).await;
        assert!(broadcast.sent().is_empty(), "{kind:?}");
        assert_eq!(record(&store, kind), (None, FIRST_OFFER), "{kind:?}");
    }
}

/// An owed record waits for a covered seal and stays owed: nothing is sent or
/// counted over a gate no save has confirmed, and once a confirmed save covers
/// the file it goes out. Red edit: offer without reading the coverage.
#[tokio::test]
async fn an_owed_record_waits_for_a_covered_seal() {
    for kind in SENT_BY_A_SEAM {
        let (mut driver, store, broadcast) = sealed(
            kind,
            vec![accepted()],
            crate::engine::pending_post_gate::PendingPostGate::new(),
        );
        first_answer(&driver, kind, &queued()).await;
        tick(&mut driver, SENT_AT + 1).await;
        assert!(broadcast.sent().is_empty(), "{kind:?}: uncovered");
        assert_eq!(record(&store, kind), (None, FIRST_OFFER), "{kind:?}");

        driver
            .store()
            .mutate(|_| (true, ()))
            .await
            .expect("a confirmed save");
        tick(&mut driver, SENT_AT + 2).await;
        assert_eq!(
            broadcast.sent().len(),
            1,
            "{kind:?}: covered, and still owed"
        );
    }
}

/// A record that settled is forgotten, so the next one of its kind is not
/// taken for one already owed. Red edit: drop the `forget` of a record that is
/// gone from `offer_owed`.
#[tokio::test]
async fn a_settled_record_is_no_longer_owed() {
    for kind in SENT_BY_A_SEAM {
        let (mut driver, store, broadcast) = sealed(kind, Vec::new(), test_lock());
        first_answer(&driver, kind, &queued()).await;
        // Its output is no longer live: its own transaction spent it.
        tick_with(&mut driver, SENT_AT + 1, &[], &[], SENT_AT).await;
        assert!(
            sealed_block(&store)
                .sealed_record(kind, &persona(1))
                .is_none(),
            "{kind:?} settled"
        );
        assert!(broadcast.sent().is_empty(), "{kind:?}");

        let (_, resealed, _) = sealed(kind, Vec::new(), test_lock());
        *store.block.lock().expect("mem store") = Some(sealed_block(&resealed));
        tick(&mut driver, SENT_AT + 2).await;
        assert!(broadcast.sent().is_empty(), "{kind:?}: a new record");
    }
}

/// An answer goes with its record. When a claim, exit or drain settles, the
/// book keeps nothing of it, so the persona's next one is not read as already
/// admitted; one still held keeps its answer. Red edit: drop `keep_held` from
/// the tick, and a wallet left open claims once and never again.
#[tokio::test]
async fn an_answer_goes_with_its_settled_record() {
    for kind in SENT_BY_A_SEAM {
        let (mut driver, store, _broadcast) = sealed(kind, vec![], test_lock());
        first_answer(&driver, kind, &accepted()).await;
        tick(&mut driver, SENT_AT + 1).await;
        let standing = |driver: &TestDriver| driver.store().offers().standing(kind, &persona(1));
        assert_eq!(standing(&driver), Some(OfferStanding::Admitted), "{kind:?}");

        driver
            .on_tick(
                ChainCount::from_raw(SENT_AT + 2),
                TickEvidence {
                    scan: &crate::engine::pscan::end_date::test_scan::scan_of(
                        0,
                        &BTreeSet::new(),
                        &BTreeSet::new(),
                    ),
                    funding: &BTreeMap::new(),
                    retired: &BTreeSet::new(),
                    own_coin_slots: &std::collections::BTreeSet::new(),
                },
                &CancellationToken::new(),
            )
            .await
            .expect("tick");
        assert!(
            sealed_block(&store)
                .sealed_record(kind, &persona(1))
                .is_none(),
            "{kind:?}: its input is spent, so it settled"
        );
        assert_eq!(standing(&driver), None, "{kind:?}");
    }
}
