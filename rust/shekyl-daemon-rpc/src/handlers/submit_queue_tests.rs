// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `tx_submit` while the pool cannot judge at once: a queued answer, the
//! client key's bound, and a key's removal. Split out of `rpc_tests` so that
//! file stays the envelope and the method table.

use shekyl_types::SyncPosition;
use std::sync::Arc;
use std::time::Instant;

use serde_json::{json, Value};
use shekyl_rpc_types::errors::ErrorClass;
use shekyl_rpc_types::method::RpcMethod;
use shekyl_rpc_types::wire;

use super::super::{answer, Caller};
use super::{call, refusal, send, state, AppState, Authority, CLIENT, HOST, SUBMITTER};
use crate::installed_pool_tests::{provable_spend, submit_fixtures, InstalledPool};

/// How long an answer that is coming may take.
const SOON: std::time::Duration = std::time::Duration::from_secs(10);

/// The server's runtime, at the budget it is built with.
fn server() -> shekyl_runtime::Pool {
    let name = shekyl_runtime::ThreadName::new("test-rpc").expect("a name");
    shekyl_runtime::runtime(crate::run::daemon_rpc_budget(), &name).expect("runs")
}

/// `tx_submit` of a spend that pays `fee`: it parses, so it is offered.
fn submit_paying(fee: u64) -> String {
    submission_of(submit_fixtures::tx_bytes(&submit_fixtures::spend_tx(fee)))
}

/// `tx_submit` of a transaction's bytes.
fn submission_of(tx: Vec<u8>) -> String {
    call(
        wire::TxSubmit::NAME,
        json!({ "body": shekyl_rpc_types::kinds::Bytes(tx) }),
    )
    .to_string()
}

/// The place a session of `client` is given as it registers.
fn session_of(client: [u8; 32]) -> crate::submit::ClientPlace {
    crate::submit::client_place(client).expect("the pool is installed")
}

/// One submission's reply, made from `client`'s place; the host has none.
async fn submit_as(
    state: &Arc<AppState>,
    authority: Authority,
    client: Option<crate::submit::ClientPlace>,
    body: &str,
) -> super::super::JsonRpcResponse {
    let caller = Caller {
        client,
        ..Caller::default()
    };
    answer(state, authority, caller, body.as_bytes()).await
}

/// The txid the engine keys a submission of `body`'s spend by.
fn txid_paying(fee: u64) -> shekyl_types::TxHash {
    let tx = submit_fixtures::tx_bytes(&submit_fixtures::spend_tx(fee));
    crate::submit::parse_submission(&tx)
        .expect("the fixture parses")
        .txid
}

/// A reply's verdict keyword, if it is a verdict.
fn verdict_of(reply: &Value) -> Option<&str> {
    reply["result"]["verdict"].as_str()
}

/// Wait until `done` holds, or [`SOON`] passes; whether it held.
fn soon(mut done: impl FnMut() -> bool) -> bool {
    let until = Instant::now() + SOON;
    while Instant::now() < until {
        if done() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    done()
}

/// **Submissions to a node that is behind are answered at once, and a
/// status read beside them too.** The pool cannot judge them, so each is
/// queued and its call answers `queued`. More submissions arrive than the
/// server has blocking threads, so a call that held its thread would
/// starve the reads.
///
/// Red edit: drop the owner's `tell_callers_queued` as it goes idle, and
/// no submission is answered while the node is behind.
#[test]
fn submissions_to_a_node_behind_are_queued_and_a_status_read_answers() {
    let pool = InstalledPool::start();
    let node = pool.owner.as_ref().expect("running").doors().node();
    node.set_position(SyncPosition::Behind);
    let (server, state) = (server(), state());
    let submits: Vec<_> = (0..=crate::run::daemon_rpc_budget().blocking.get())
        .map(|nth| {
            let state = Arc::clone(&state);
            let client = session_of([u8::try_from(nth).expect("fits"); 32]);
            let body = submit_paying(1_000_000 + u64::try_from(nth).expect("fits"));
            server.spawn(async move { submit_as(&state, SUBMITTER, Some(client), &body).await })
        })
        .collect();
    let replies: Vec<_> = submits
        .into_iter()
        .map(|task| {
            server
                .block_on(async { tokio::time::timeout(SOON, task).await })
                .map(|reply| {
                    serde_json::to_value(reply.expect("the submission's task")).expect("json")
                })
        })
        .collect();
    let reads: Vec<_> = [wire::ChainHeight::NAME, wire::DaemonStatus::NAME]
        .into_iter()
        .map(|read| {
            let asked = Instant::now();
            let request = call(read, json!({}));
            let answered = server
                .block_on(async { tokio::time::timeout(SOON, send(&state, HOST, &request)).await });
            (read, answered.is_ok(), asked.elapsed())
        })
        .collect();
    node.set_position(SyncPosition::Synced);
    server.shutdown(SOON);

    for reply in replies {
        let reply = reply.expect("answered while the node is behind");
        assert_eq!(verdict_of(&reply), Some("queued"), "{reply}");
    }
    for (read, answered, took) in reads {
        assert!(answered, "{read} had no answer in {took:?}");
    }
}

/// **A caller whose queued offers fill its share of the pool is refused
/// with its own code, never held.** A queued offer keeps its bytes charged
/// to its source until it is judged; the bound here is one byte, so the
/// host's one queued offer fills it. The next transaction is refused
/// `bound.queued`. The same bytes as the queued one are not a
/// new offer: they answer `queued` even at the bound.
///
/// Red edits: answer `Answer::Ignored` as the pool's fault, and the second
/// is told `daemon.internal`; look the txid up after the offer, and the
/// re-offer is refused.
#[test]
fn a_caller_at_its_bound_is_refused_by_its_own_code() {
    let pool = InstalledPool::bounding(1);
    let node = pool.owner.as_ref().expect("running").doors().node();
    node.set_position(SyncPosition::Behind);
    let (server, state) = (server(), state());
    let submit = |fee| {
        let reply = server.block_on(async {
            tokio::time::timeout(SOON, submit_as(&state, HOST, None, &submit_paying(fee))).await
        });
        serde_json::to_value(reply.expect("answered at once")).expect("json")
    };
    let first = submit(1_000_000);
    let second = submit(2_000_000);
    let again = submit(1_000_000);
    node.set_position(SyncPosition::Synced);
    server.shutdown(SOON);

    assert_eq!(verdict_of(&first), Some("queued"), "{first}");
    assert_eq!(
        refusal(&second),
        Some((
            ErrorClass::OverResourceBound.code(),
            crate::methods::codes::BOUND_QUEUED.to_owned()
        )),
        "{second}"
    );
    assert_eq!(verdict_of(&again), Some("queued"), "{again}");
}

/// **Offering queued bytes again answers `queued` until they are judged,
/// then the verdict.** The node catches up, the pool judges the offer in
/// its turn, and the next offer of the same bytes is answered with what
/// the pool says of them now: never `queued` again.
///
/// Red edit: keep the txid pending after its verdict, and every offer
/// answers `queued`.
#[test]
fn a_reoffer_collects_the_verdict_once_judged() {
    let pool = InstalledPool::start();
    let node = pool.owner.as_ref().expect("running").doors().node();
    node.set_position(SyncPosition::Behind);
    let (server, state) = (server(), state());
    let submit = || {
        let reply = server.block_on(async {
            tokio::time::timeout(
                SOON,
                submit_as(
                    &state,
                    SUBMITTER,
                    Some(session_of(CLIENT)),
                    &submit_paying(1_000_000),
                ),
            )
            .await
        });
        serde_json::to_value(reply.expect("answered at once")).expect("json")
    };
    let queued = submit();
    let again = submit();
    node.set_position(SyncPosition::Synced);
    let judged = soon(|| !crate::submit::pending(&txid_paying(1_000_000)));
    let verdict = submit();
    server.shutdown(SOON);

    assert_eq!(verdict_of(&queued), Some("queued"), "{queued}");
    assert_eq!(verdict_of(&again), Some("queued"), "{again}");
    assert!(judged, "the pool judged the queued offer once caught up");
    assert!(
        verdict_of(&verdict).is_some_and(|verdict| verdict != "queued"),
        "the verdict: {verdict}"
    );
}

/// **A client key's offers share one bound, over its sessions and its
/// reconnects.** The bound here is one byte, so one queued offer fills it.
/// The session closes and the key connects again: its next transaction is
/// still refused, so a client cannot grow the queue by reconnecting while
/// the node is behind. Another key has its own share, and queues.
///
/// Red edits: give each session a place of its own, and the reconnected key
/// queues past its bound; give every key one place, and the second key is
/// refused.
#[test]
fn a_reconnected_client_is_still_at_its_bound_and_another_key_is_not() {
    const OTHER: [u8; 32] = [2; 32];
    let pool = InstalledPool::bounding(1);
    let node = pool.owner.as_ref().expect("running").doors().node();
    node.set_position(SyncPosition::Behind);
    let (server, state) = (server(), state());
    // Each call is a session of its own, closed as the call ends.
    let submit = |client, fee| {
        let session = session_of(client);
        let reply = server.block_on(async {
            tokio::time::timeout(
                SOON,
                submit_as(&state, SUBMITTER, Some(session), &submit_paying(fee)),
            )
            .await
        });
        serde_json::to_value(reply.expect("answered at once")).expect("json")
    };
    let first = submit(CLIENT, 1_000_000);
    let reconnected = submit(CLIENT, 2_000_000);
    let other = submit(OTHER, 3_000_000);
    node.set_position(SyncPosition::Synced);
    server.shutdown(SOON);

    assert_eq!(verdict_of(&first), Some("queued"), "{first}");
    assert_eq!(
        refusal(&reconnected),
        Some((
            ErrorClass::OverResourceBound.code(),
            crate::methods::codes::BOUND_QUEUED.to_owned()
        )),
        "{reconnected}"
    );
    assert_eq!(verdict_of(&other), Some("queued"), "{other}");
}

/// **A removed key's queued offers go with it**, and their txids with them:
/// the same bytes offered by another key are a fresh offer, not a lookup of
/// a ghost. They are held while the key is enrolled, its session closed or
/// not.
///
/// Red edits: keep the key's place in [`crate::submit::forget_client`], and
/// the offer waits on; keep the pending mark past the offer's drop.
#[test]
fn a_removed_keys_queued_offers_go_with_it() {
    let pool = InstalledPool::start();
    let node = pool.owner.as_ref().expect("running").doors().node();
    node.set_position(SyncPosition::Behind);
    let (server, state) = (server(), state());
    let reply = server.block_on(async {
        tokio::time::timeout(
            SOON,
            submit_as(
                &state,
                SUBMITTER,
                Some(session_of(CLIENT)),
                &submit_paying(1_000_000),
            ),
        )
        .await
    });
    let reply = serde_json::to_value(reply.expect("answered at once")).expect("json");
    let txid = txid_paying(1_000_000);
    // The session is closed. What the owner was sent before this read is
    // handled before it is answered, a door's close included.
    let read = pool.owner.as_ref().expect("running").operator().read_held();
    read.expect("running").recv_timeout(SOON).expect("answered");
    let held = crate::submit::pending(&txid);
    crate::submit::forget_client(&CLIENT);
    let gone = soon(|| !crate::submit::pending(&txid));
    node.set_position(SyncPosition::Synced);
    server.shutdown(SOON);

    assert_eq!(verdict_of(&reply), Some("queued"), "{reply}");
    assert!(held, "queued with its session closed");
    assert!(gone, "dropped with its key");
}

/// **A removed key's queued offers go at once, though one of its
/// submissions is still being judged.** The chain holds the processor, so
/// the workers hold what they took and wait, and the key's next submission
/// is queued. The key is removed: its queued offer is dropped while the
/// workers are still held. What a worker holds finishes, and its call is
/// answered.
///
/// Red edit: keep the key's place in the submission's task until the pool's
/// answer (`tx_submit`), and the queued offer waits for the workers.
#[test]
fn a_removed_keys_queued_offers_do_not_wait_for_the_one_being_judged() {
    let pool = InstalledPool::start();
    let processor = pool.processor_held();
    let judged = pool.relayed_workers();
    let (server, state) = (server(), state());
    let sends = u8::try_from(judged).expect("a few") + 1;
    let submits: Vec<_> = (1..=sends)
        .map(|nth| {
            let state = Arc::clone(&state);
            let session = session_of(CLIENT);
            let body = submission_of(submit_fixtures::tx_bytes(&provable_spend(nth)));
            server.spawn(async move { submit_as(&state, SUBMITTER, Some(session), &body).await })
        })
        .collect();
    let one_queued = soon(|| submits.iter().filter(|task| task.is_finished()).count() == 1);
    let queued = submits
        .iter()
        .zip(1..=sends)
        .find(|(task, _)| task.is_finished())
        .map(|(_, nth)| provable_spend(nth).txid_parts().hash);
    let held = queued.is_some_and(|txid| crate::submit::pending(&txid));
    crate::submit::forget_client(&CLIENT);
    let gone = soon(|| queued.is_some_and(|txid| !crate::submit::pending(&txid)));
    let still_judging = submits.iter().filter(|task| !task.is_finished()).count();
    drop(processor);
    let replies: Vec<_> = submits
        .into_iter()
        .map(|task| server.block_on(async { tokio::time::timeout(SOON, task).await }))
        .collect();
    server.shutdown(SOON);

    assert!(one_queued, "one is queued, behind the ones being judged");
    assert!(held, "queued while its key is enrolled");
    assert!(gone, "dropped with its key");
    assert_eq!(still_judging, judged, "while the workers were still held");
    let verdicts: Vec<_> = replies
        .into_iter()
        .map(|reply| {
            let reply = reply.expect("answered").expect("the submission's task");
            let reply = serde_json::to_value(reply).expect("json");
            verdict_of(&reply).map(str::to_owned)
        })
        .collect();
    let given = verdicts.iter().flatten().filter(|v| *v != "queued").count();
    assert_eq!(given, judged, "what a worker held was judged: {verdicts:?}");
}

/// **Submissions behind one being judged are queued, not held.** The
/// owner's connections all offer through the operator's one place. The
/// chain holds the processor, so the workers take what they may and wait
/// for it, and those calls wait as they are being judged. Every other call
/// is answered `queued` at once, so a wallet on this machine never has all
/// its sessions held.
///
/// Red edit: hold the place's turn until the pool's answer (`tx_submit`),
/// and no call behind the first is answered.
#[test]
fn a_submission_being_judged_does_not_hold_the_owners_next_ones() {
    let pool = InstalledPool::start();
    let processor = pool.processor_held();
    let judged = pool.relayed_workers();
    let (server, state) = (server(), state());
    let sends = u8::try_from(judged).expect("a few") + 2;
    let submits: Vec<_> = (1..=sends)
        .map(|nth| {
            let state = Arc::clone(&state);
            let tx = submit_fixtures::tx_bytes(&provable_spend(nth));
            let body = submission_of(tx);
            server.spawn(async move { submit_as(&state, HOST, None, &body).await })
        })
        .collect();
    let queued = usize::from(sends) - judged;
    let answered = || submits.iter().filter(|task| task.is_finished()).count();
    let soon_enough = soon(|| answered() >= queued);
    std::thread::sleep(std::time::Duration::from_millis(300));
    let at_once: Vec<_> = submits
        .iter()
        .map(tokio::task::JoinHandle::is_finished)
        .collect();
    drop(processor);
    let replies: Vec<_> = submits
        .into_iter()
        .map(|task| server.block_on(async { tokio::time::timeout(SOON, task).await }))
        .collect();
    server.shutdown(SOON);

    assert!(
        soon_enough,
        "answered while the processor is held: {at_once:?}"
    );
    assert_eq!(
        at_once.iter().filter(|answered| !**answered).count(),
        judged,
        "only the ones a worker holds wait"
    );
    for (reply, at_once) in replies.into_iter().zip(at_once) {
        let reply = reply.expect("answered").expect("the submission's task");
        let reply = serde_json::to_value(reply).expect("json");
        assert_eq!(verdict_of(&reply) == Some("queued"), at_once, "{reply}");
    }
}

/// **A dropped call does not cut its submission short.** A revoked
/// session's running call is dropped at once, here while it waits for its
/// client's turn, and the submission still runs to the pool: once the
/// turn is free it is offered, and the pool queues it.
///
/// Red edit: wait for the answer in the call itself, not in a task.
#[test]
fn a_submission_outlives_its_dropped_call() {
    let pool = InstalledPool::start();
    let node = pool.owner.as_ref().expect("running").doors().node();
    node.set_position(SyncPosition::Behind);
    let (server, state) = (server(), state());
    let client = session_of(CLIENT);
    let turn = client.hold_turn();
    let call = server.spawn({
        let (client, body) = (client.clone(), submit_paying(1_000_000));
        async move { submit_as(&state, SUBMITTER, Some(client), &body).await }
    });
    std::thread::sleep(std::time::Duration::from_millis(300));
    call.abort();
    let dropped = server.block_on(call).is_err_and(|e| e.is_cancelled());
    drop(turn);
    let offered = soon(|| crate::submit::pending(&txid_paying(1_000_000)));
    node.set_position(SyncPosition::Synced);
    server.shutdown(SOON);
    assert!(dropped, "the call was dropped while it waited for its turn");
    assert!(offered, "the submission went on without its call");
}

/// **The stop does not wait for a submission.** The server's stop drains
/// every running call before the pool is stopped, so a submission still
/// waiting, here for its client's turn, has to end when the
/// installation goes. Each is told there is no verdict, never given one.
///
/// Red edit: do not end the wait when the installation goes.
#[test]
fn a_waiting_submission_ends_when_the_pool_is_withdrawn() {
    let _pool = InstalledPool::start();
    let (server, state) = (server(), state());
    let client = session_of(CLIENT);
    let turn = client.hold_turn();
    let submits: Vec<_> = (1..=2)
        .map(|nth| {
            let (state, client) = (Arc::clone(&state), client.clone());
            let body = submit_paying(nth * 1_000_000);
            server.spawn(async move { submit_as(&state, SUBMITTER, Some(client), &body).await })
        })
        .collect();
    std::thread::sleep(std::time::Duration::from_millis(300));
    let waiting = submits.iter().filter(|task| !task.is_finished()).count();
    crate::submit::clear_production();
    let replies: Vec<_> = submits
        .into_iter()
        .map(|task| server.block_on(async { tokio::time::timeout(SOON, task).await }))
        .collect();
    drop(turn);
    server.shutdown(SOON);
    assert_eq!(waiting, 2, "both waited for the client's turn");
    for reply in replies {
        let reply = reply.expect("ended with the installation");
        let reply = serde_json::to_value(reply.expect("the submission's task")).expect("json");
        assert_eq!(
            refusal(&reply),
            Some((
                ErrorClass::Internal.code(),
                crate::methods::codes::DAEMON_INTERNAL.to_owned()
            )),
            "{reply}"
        );
    }
}
