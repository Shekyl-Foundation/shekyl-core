// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! [`send_bound_funding`]: what is submitted under which id, and in what
//! order against the plan's follow.

use std::cell::RefCell;

use super::*;
use crate::engine::pending::{ReservationId, SubmitOutcome};

fn rid() -> ReservationId {
    ReservationId::from_raw(9)
}

fn id(byte: u8) -> TxHash {
    TxHash::from_bytes([byte; 32])
}

fn sent(txid: TxHash) -> SubmitReceipt {
    SubmitReceipt {
        outcome: SubmitOutcome::Accepted { hash: txid },
        verdict_saved: true,
    }
}

fn reanchored(txid: TxHash) -> Result<SubmitReceipt, SubmitError> {
    Err(SubmitError::BoundIdChanged {
        reservation_id: rid(),
        txid,
    })
}

/// What happened, in order: each submit with the id it was bound to, and
/// each follow with the id the plan moved to.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    Submit(TxHash),
    Follow(TxHash),
}

/// Run [`send_bound_funding`] from `sealed` against scripted submits and
/// follows, recording each step.
async fn run(
    sealed: TxHash,
    submits: Vec<Result<SubmitReceipt, SubmitError>>,
    follows: Vec<Result<(), FundingNotFollowed>>,
) -> (
    Result<(Result<SubmitReceipt, SubmitError>, TxHash), String>,
    Vec<Step>,
) {
    let steps = RefCell::new(Vec::new());
    let submits = RefCell::new(submits.into_iter());
    let follows = RefCell::new(follows.into_iter());
    let out = send_bound_funding(
        sealed,
        |bound| {
            steps.borrow_mut().push(Step::Submit(bound));
            let answer = submits.borrow_mut().next().expect("a scripted submit");
            async move { answer }
        },
        |txid| {
            steps.borrow_mut().push(Step::Follow(txid));
            let answer = follows.borrow_mut().next().expect("a scripted follow");
            async move { answer }
        },
    )
    .await;
    (out, steps.into_inner())
}

/// **A re-anchored funding is sent only after the plan has followed it.**
/// The first submit, bound to the sealed id, is refused with the new id; the
/// plan follows it; the second submit is bound to it and sends. Red edit:
/// submit the second attempt bound to `funding_tx` instead of the followed
/// id — the step list shows `Submit(sealed)` twice and this fails; or move
/// the follow after the submit — the order fails.
#[tokio::test]
async fn a_reanchored_funding_is_sent_under_the_id_the_plan_followed_to() {
    let (out, steps) = run(
        id(1),
        vec![reanchored(id(2)), Ok(sent(id(2)))],
        vec![Ok(())],
    )
    .await;
    assert_eq!(
        steps,
        vec![
            Step::Submit(id(1)),
            Step::Follow(id(2)),
            Step::Submit(id(2))
        ]
    );
    let (answer, bound) = out.expect("the plan store answered");
    assert_eq!(answer.expect("sent").hash(), id(2));
    assert_eq!(bound, id(2), "the plan names the id that was sent");
}

/// **A funding with no re-anchor is sent once, and nothing follows.**
#[tokio::test]
async fn a_funding_with_no_reanchor_is_sent_once_under_the_sealed_id() {
    let (out, steps) = run(id(1), vec![Ok(sent(id(1)))], vec![]).await;
    assert_eq!(steps, vec![Step::Submit(id(1))]);
    let (answer, bound) = out.expect("the plan store answered");
    assert!(answer.is_ok());
    assert_eq!(bound, id(1));
}

/// **A follow that was not saved sends nothing.** The answer is the unsaved
/// send, with the save's own cause, and no second submit is made. Red edit:
/// treat `NotSaved` as followed — a second submit appears and this fails.
#[tokio::test]
async fn a_follow_not_saved_sends_nothing_and_answers_with_its_cause() {
    let cause = PersistenceError::WalletFile(shekyl_engine_file::WalletFileError::ReadOnly {
        target: std::path::PathBuf::from("w.wallet"),
    });
    let (out, steps) = run(
        id(1),
        vec![reanchored(id(2))],
        vec![Err(FundingNotFollowed::NotSaved(cause))],
    )
    .await;
    assert_eq!(steps, vec![Step::Submit(id(1)), Step::Follow(id(2))]);
    let (answer, bound) = out.expect("the plan store answered");
    assert!(
        matches!(
            answer,
            Err(SubmitError::DispatchNotSaved {
                reservation_id,
                source: PersistenceError::WalletFile(_)
            }) if reservation_id == rid()
        ),
        "{answer:?}"
    );
    assert_eq!(
        bound,
        id(1),
        "nothing moved the plan's id this run knows of"
    );
}

/// **A plan store that cannot be read stops the send.**
#[tokio::test]
async fn a_plan_store_fault_stops_the_send() {
    let (out, steps) = run(
        id(1),
        vec![reanchored(id(2))],
        vec![Err(FundingNotFollowed::Store("unreadable".to_owned()))],
    )
    .await;
    assert_eq!(steps, vec![Step::Submit(id(1)), Step::Follow(id(2))]);
    assert_eq!(out.err().as_deref(), Some("unreadable"));
}

/// **The stake follows a re-anchored funding [`FUNDING_REBINDS`] times, then
/// sends nothing.** Each refusal past the last follow is the answer: the
/// reservation is still held, so the caller discards it and ends the plan.
/// Red edit: drop the bound — the scripted submits run out and this panics.
#[tokio::test]
async fn a_funding_reanchored_past_the_bound_is_not_sent() {
    let rebinds = u8::try_from(FUNDING_REBINDS).expect("a small bound");
    let submits = (2..=rebinds + 2).map(|byte| reanchored(id(byte))).collect();
    let follows = (0..rebinds).map(|_| Ok(())).collect();
    let (out, steps) = run(id(1), submits, follows).await;
    let submitted = steps
        .iter()
        .filter(|step| matches!(step, Step::Submit(_)))
        .count();
    assert_eq!(submitted, usize::from(rebinds) + 1);
    let (answer, bound) = out.expect("the plan store answered");
    assert!(
        matches!(answer, Err(SubmitError::BoundIdChanged { .. })),
        "{answer:?}"
    );
    assert_eq!(
        answer.as_ref().err().map(SubmitError::reservation_after),
        Some(crate::engine::error::ReservationAfterSubmit::Held)
    );
    assert_eq!(
        bound,
        id(rebinds + 1),
        "the plan names the last id it followed"
    );
}
