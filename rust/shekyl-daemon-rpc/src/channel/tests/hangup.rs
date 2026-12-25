// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A client that cancels a call on the channel: what ends, what finishes,
//! and when the session's place is free (§6.3).

use std::time::Duration;

use serde_json::{json, Value};
use shekyl_rpc_channel::handshake::StaticKeypair;
use shekyl_rpc_grants::GrantSet;
use shekyl_rpc_types::wire::rpc::CeilingWord;

use super::pool::open_comes_to;
use super::{connect, Served};
use crate::hangup_tests::{a_shard_show, a_submission, Held, SOON};

/// One client's call, under way at the node and then cancelled: the call's
/// future and its session are dropped, as a wallet that stops waiting
/// drops them.
async fn cancelled_call(served: &Served, held: &Held, (method, params): (&str, Value)) -> [u8; 32] {
    let key = StaticKeypair::generate().unwrap();
    served.enroll(&key, &[CeilingWord::Admin]);
    let mut session = connect(served, &key, GrantSet::ALL)
        .await
        .expect("a session");
    tokio::select! {
        reply = session.call(method, params) => panic!("answered early: {reply:?}"),
        () = held.started.notified() => {}
    }
    *key.public().fingerprint().as_bytes()
}

/// **A cancelled `shard_show` ends at the node, and frees the session's
/// place.** Nothing is answered first. Red edit: in `OneMessage::poll_read`,
/// return `Pending` while the message is held, whatever the call.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_shard_show_ends_at_the_node() {
    let held = Held::new();
    let served = Served::start_serving_held(&held).await;
    let key = cancelled_call(&served, &held, a_shard_show()).await;
    tokio::time::timeout(SOON, held.left.notified())
        .await
        .expect("the cancel ends the fetch");
    assert_eq!(held.outcomes(), (0, 1));
    open_comes_to(&served.channel.server.sessions, &key, 0).await;
}

/// **A cancelled submission still completes**, and its session is counted
/// until it has. Red edit: mark `block_submit` as `Ends` in the method
/// table.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_submission_still_completes() {
    let held = Held::new();
    let served = Served::start_serving_held(&held).await;
    let key = cancelled_call(&served, &held, a_submission()).await;
    let left = tokio::time::timeout(Duration::from_millis(500), held.left.notified()).await;
    assert!(left.is_err(), "the cancel ended the offer");
    assert_eq!(
        served.channel.server.sessions.open(&key),
        1,
        "still counted"
    );

    held.release();
    tokio::time::timeout(SOON, held.left.notified())
        .await
        .expect("the offer finishes");
    assert_eq!(held.outcomes(), (1, 0));
    open_comes_to(&served.channel.server.sessions, &key, 0).await;
}

/// A call that ends with its caller is answered when the caller stays, and
/// the session then serves the next one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shard_show_that_is_not_cancelled_is_answered() {
    let held = Held::new();
    let served = Served::start_serving_held(&held).await;
    let key = StaticKeypair::generate().unwrap();
    served.enroll(&key, &[CeilingWord::Admin]);
    let mut session = connect(&served, &key, GrantSet::ALL)
        .await
        .expect("a session");
    for _ in 0..2 {
        let release = async {
            held.started.notified().await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            held.release();
        };
        let (method, params) = a_shard_show();
        let (reply, ()) = tokio::join!(session.call(method, params), release);
        let reply = reply.expect("a reply");
        assert_eq!(reply["result"]["body"], json!("Bw=="), "{reply}");
    }
    assert_eq!(held.outcomes(), (2, 0));
}
