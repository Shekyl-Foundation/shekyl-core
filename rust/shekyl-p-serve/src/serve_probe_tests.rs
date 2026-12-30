// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The persona's own probe at the endpoint
//! (`TOR_SUPERVISOR_LIFT_ROUND.md` §4.2, §4.5): recognised after the cap
//! and before everything that serves, answered with a close, and counted
//! as nothing.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use shekyl_types::BlockHeight;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{filler, FixtureProvider, PServeEndpoint, MAX_INFLIGHT, OWN_HEIGHT};
use crate::countersign::{PassSigner, TestReceiptKeySigner};
use crate::probe::{probe_request, ProbeNonce, ProbeSink, ProbeTable, Probes};
use crate::serve::{render_bad_request, PASS_NONCE_LEN};

const NONCE: ProbeNonce = [0xc3; PASS_NONCE_LEN];
const MARK: u64 = 4_242;

/// What the endpoint said: each probe's mark, and how many other requests.
#[derive(Default)]
struct Heard {
    marks: Mutex<Vec<u64>>,
    requests: AtomicUsize,
}

impl ProbeSink for Heard {
    fn arrived(&self, minted_at: u64) {
        self.marks.lock().expect("the list").push(minted_at);
    }

    fn request(&self) {
        self.requests.fetch_add(1, Ordering::SeqCst);
    }
}

impl Heard {
    fn marks(&self) -> Vec<u64> {
        self.marks.lock().expect("the list").clone()
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

/// An endpoint holding shard 0, with a probe table and a recording sink.
async fn bind_with_probes() -> (
    crate::test_support::TestEndpoint,
    Arc<ProbeTable>,
    Arc<Heard>,
) {
    let signer: Arc<dyn PassSigner> = Arc::new(TestReceiptKeySigner::ephemeral(
        BlockHeight::from_raw(OWN_HEIGHT),
    ));
    let table = ProbeTable::new();
    let heard = Arc::new(Heard::default());
    let endpoint = crate::test_support::bind_with_probes(
        FixtureProvider::new([(0, filler(128, 5))]),
        signer,
        Probes::new(Arc::clone(&table), Arc::clone(&heard) as Arc<dyn ProbeSink>),
    )
    .await;
    (endpoint, table, heard)
}

/// Write `head`, then read to the close.
async fn send(endpoint: &PServeEndpoint, head: &[u8]) -> Vec<u8> {
    let mut stream = crate::test_support::connect(endpoint.target())
        .await
        .expect("connect");
    stream.write_all(head).await.expect("write");
    let mut out = Vec::new();
    stream
        .read_to_end(&mut out)
        .await
        .expect("read to the close");
    out
}

fn every_count(endpoint: &PServeEndpoint) -> [u64; 7] {
    [
        endpoint.served_count(),
        endpoint.refused_count(),
        endpoint.not_held_count(),
        endpoint.lookup_failure_count(),
        endpoint.sign_failure_count(),
        endpoint.late_sign_failure_count(),
        endpoint.accept_error_count(),
    ]
}

/// **The endpoint takes its own probe and answers nothing.** The arrival
/// is said with the holder's mark, the connection closes with no HTTP
/// byte, and no counter moves. A replay of the same head is an ordinary
/// request: the bare 400, because its anchor is outside every gate. Fails
/// if a probe is answered, counted, said twice, or reaches the lookup.
#[tokio::test]
async fn the_endpoint_takes_its_own_probe_and_answers_nothing() {
    let (endpoint, table, heard) = bind_with_probes().await;
    let _hold = table.hold(NONCE, MARK).expect("a free slot");

    let answer = send(&endpoint, &probe_request(&NONCE)).await;
    assert!(answer.is_empty(), "{answer:?}");
    assert_eq!(heard.marks(), [MARK]);
    assert_eq!(every_count(&endpoint), [0; 7]);

    let replay = send(&endpoint, &probe_request(&NONCE)).await;
    assert_eq!(replay, render_bad_request().into_bytes());
    assert_eq!(heard.marks(), [MARK], "a replay is not a probe's arrival");
    assert_eq!(heard.requests(), 1, "a replay is a request");
    assert_eq!(every_count(&endpoint), [0; 7]);
}

/// **A head in the probe's shape with a nonce nobody holds is a request.**
/// So is the same head at an endpoint bound with no table. Both get the
/// bare 400 and nothing is said. Fails if the shape alone is recognised.
#[tokio::test]
async fn a_probe_shaped_head_with_an_unknown_nonce_is_a_request() {
    let (endpoint, table, heard) = bind_with_probes().await;
    let _hold = table.hold(NONCE, MARK).expect("a free slot");
    let other = [0x3c; PASS_NONCE_LEN];
    assert_eq!(
        send(&endpoint, &probe_request(&other)).await,
        render_bad_request().into_bytes()
    );
    assert!(heard.marks().is_empty());

    let (plain, _) = super::bind(FixtureProvider::new([(0, filler(128, 5))])).await;
    assert_eq!(
        send(&plain, &probe_request(&NONCE)).await,
        render_bad_request().into_bytes()
    );
}

/// **A probe meets the cap as any caller does** (§4.2). With every permit
/// held, the probe's connection is closed at accept: nothing is said, the
/// refusal is counted, and the nonce is still in the table. Once a permit
/// is free the same probe arrives. Fails if recognition runs before the
/// cap, which would report reachable while a challenger is refused.
#[tokio::test]
async fn a_probe_meets_the_cap_like_any_caller() {
    let (endpoint, table, heard) = bind_with_probes().await;
    let _hold = table.hold(NONCE, MARK).expect("a free slot");

    // Hold every permit: a connection that sends no head keeps one until
    // the read bound. The cap is full once a connection with no head is
    // refused.
    let mut held: Vec<crate::test_support::TestStream> = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut full = false;
    while tokio::time::Instant::now() < deadline && !full {
        while held.len() < MAX_INFLIGHT {
            held.push(
                crate::test_support::connect(endpoint.target())
                    .await
                    .expect("connect hold"),
            );
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
        let before = endpoint.refused_count();
        let mut canary = crate::test_support::connect(endpoint.target())
            .await
            .expect("connect");
        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_millis(100), canary.read_to_end(&mut out))
            .await
            .ok();
        if endpoint.refused_count() > before {
            full = true;
        } else {
            // Accepted: it holds a permit too.
            held.push(canary);
        }
    }
    assert!(full, "the cap was never reached");

    let before = endpoint.refused_count();
    let mut stream = crate::test_support::connect(endpoint.target())
        .await
        .expect("connect");
    // A refused connection may be closed before or while this is written;
    // either way nothing comes back.
    stream.write_all(&probe_request(&NONCE)).await.ok();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut out))
        .await
        .ok();
    assert!(out.is_empty(), "{out:?}");
    assert_eq!(endpoint.refused_count(), before + 1, "the probe is refused");
    assert!(
        heard.marks().is_empty(),
        "a refused probe is not an arrival"
    );

    drop(held);
    // The permits come back as the held connections' tasks see the close.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while heard.marks().is_empty() && tokio::time::Instant::now() < deadline {
        // Still refused at accept until a permit is back: such a close can
        // reset this write or read, and that is no failure here.
        let mut stream = crate::test_support::connect(endpoint.target())
            .await
            .expect("connect");
        stream.write_all(&probe_request(&NONCE)).await.ok();
        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut out))
            .await
            .ok();
        assert!(out.is_empty(), "{out:?}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(heard.marks(), [MARK], "the nonce was still held");
}

/// **Every head read is heard: the holder's probe as its arrival, anything
/// else as a request** (Rick, 2026-12-12: an arrival restarts the persona's
/// wait for its own check). A probe is not also a request. A request the
/// endpoint serves and one it refuses with the bare 400 are each one
/// request. A connection that sends no head before it closes is nothing.
/// The edits that make this red: the request arm telling nobody, telling
/// only for a request that is served, or a probe told as both.
#[tokio::test]
async fn every_head_read_is_heard_once() {
    let (endpoint, table, heard) = bind_with_probes().await;
    let _hold = table.hold(NONCE, MARK).expect("a free slot");

    assert!(send(&endpoint, &probe_request(&NONCE)).await.is_empty());
    assert_eq!(heard.marks(), [MARK]);
    assert_eq!(heard.requests(), 0, "the probe is not also a request");

    let refused = send(&endpoint, b"GET /nothing HTTP/1.1\r\n\r\n").await;
    assert_eq!(refused, render_bad_request().into_bytes());
    assert_eq!(heard.requests(), 1, "a refused request is heard");

    let served = send(&endpoint, super::good_get_shard_0().as_bytes()).await;
    assert!(served.starts_with(b"HTTP/1.1 200"), "{served:?}");
    assert_eq!(heard.requests(), 2, "a served request is heard");

    drop(
        crate::test_support::connect(endpoint.target())
            .await
            .expect("connect"),
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(heard.requests(), 2, "no head, nothing heard");
    assert_eq!(heard.marks(), [MARK]);
}
