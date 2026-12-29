// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Endpoint tests for [`crate::serve`]. Lives beside the production loop so
//! the file that answers the wire stays under a thousand lines; private
//! items remain visible via `#[path]` from `serve.rs`. The countersignature's
//! placement and the unsigned-body cases live in [`seal`], and the
//! write-stall bound lives in [`stall`], for the same reason.

use std::sync::Arc;

use super::*;
use crate::countersign::{PassKey, SignRefused, TestReceiptKeySigner, RECEIPT_ENVELOPE_LEN};
use crate::provider::{ProviderError, ShardBody};
use shekyl_archival_retention::pass_anchor::{
    pass_request_header_bytes, PASS_ANCHOR_DEPTH_BLOCKS, PASS_ANCHOR_LAG_BLOCKS,
    PASS_REQUEST_HEADER_LEN,
};
use shekyl_archival_retention::{pass_delivery_digest, verify_receipt_transcript};
use shekyl_crypto_pq::fn_dsa_hybrid::FnDsaHybridSignature;
use shekyl_curve_tree::serving_route::encode_request_header;
use shekyl_types::BlockHeight;

/// The test persona's own height, and the anchor a requester at the same
/// tip would attach (`tip − 720`), which sits at the centre of the gate.
const OWN_HEIGHT: u64 = 10_000;
const IN_GATE_ANCHOR: u64 = OWN_HEIGHT - PASS_ANCHOR_DEPTH_BLOCKS.to_raw();
const NONCE: [u8; 32] = [0x5a; 32];
const ANCHOR_HASH: [u8; 32] = [0xa5; 32];

fn header_at(anchor_height: u64) -> [u8; PASS_REQUEST_HEADER_LEN] {
    pass_request_header_bytes(
        shekyl_archival_retention::PassStream::Economy,
        &NONCE,
        BlockHeight::from_raw(anchor_height),
        &ANCHOR_HASH,
    )
}

fn good_header() -> [u8; PASS_REQUEST_HEADER_LEN] {
    header_at(IN_GATE_ANCHOR)
}

fn header_line(bytes: &[u8; PASS_REQUEST_HEADER_LEN]) -> String {
    format!(
        "{REQUEST_HEADER_NAME}: {}\r\n",
        encode_request_header(bytes)
    )
}

/// Bind with a fresh ephemeral test signer at [`OWN_HEIGHT`]; the signer is
/// returned so a test can verify the countersignature or move the height.
async fn bind(
    provider: Arc<dyn ShardProvider>,
) -> (crate::test_support::TestEndpoint, Arc<TestReceiptKeySigner>) {
    let signer = Arc::new(TestReceiptKeySigner::ephemeral(BlockHeight::from_raw(
        OWN_HEIGHT,
    )));
    let ep = crate::test_support::bind(provider, Arc::clone(&signer) as Arc<dyn PassSigner>).await;
    (ep, signer)
}

/// In-memory provider: the loop's wire behaviour, storeless.
struct FixtureProvider {
    shards: std::collections::HashMap<u64, Arc<[u8]>>,
}

impl FixtureProvider {
    /// The loop is body-agnostic (`SF-D8` amendment 2026-10-08): whatever
    /// the provider holds is what it streams and signs for, so a fixture
    /// is any byte string. The one thing the loop still refuses is a body
    /// that is not the length it was opened at, and that is the store's
    /// to get wrong, not the fixture's.
    fn new(shards: impl IntoIterator<Item = (u64, Vec<u8>)>) -> Arc<Self> {
        Arc::new(Self {
            shards: shards
                .into_iter()
                .map(|(id, bytes)| (id, Arc::from(bytes.into_boxed_slice())))
                .collect(),
        })
    }
}

impl ShardProvider for FixtureProvider {
    fn shard_bytes(&self, shard_id: u64) -> Result<Option<ShardBody>, ProviderError> {
        Ok(self.shards.get(&shard_id).cloned().map(ShardBody::flat))
    }
}

/// `n` bytes of distinguishable filler.
fn filler(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (u8::try_from(i % 251).expect("modulus is under 256")).wrapping_add(seed))
        .collect()
}

/// A 200 response, split at its seams.
struct Served {
    head: String,
    signature: FnDsaHybridSignature,
    /// The body ahead of the envelope, byte for byte. What the
    /// countersignature's delivery digest is over.
    body: Vec<u8>,
}

/// Split a 200 response into head, body, and the countersignature
/// envelope that closes it.
fn parse_served(response: &[u8]) -> Served {
    let end = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("response has a head");
    let head = String::from_utf8_lossy(&response[..end]).to_string();
    let after_head = &response[end + 4..];
    let (body, sig) = after_head.split_at(after_head.len() - RECEIPT_ENVELOPE_LEN);
    let signature =
        FnDsaHybridSignature::from_canonical_bytes(sig).expect("served body ends with a signature");
    Served {
        head,
        signature,
        body: body.to_vec(),
    }
}

/// Provider whose every lookup fails — the store-failure arm.
struct FailingProvider;

impl ShardProvider for FailingProvider {
    fn shard_bytes(&self, _shard_id: u64) -> Result<Option<ShardBody>, ProviderError> {
        Err(ProviderError::other("synthetic store failure"))
    }
}

/// `GET path` with a well-formed, in-gate request header.
async fn fetch(target: &ServeTarget, path: &str) -> Vec<u8> {
    request(target, "GET", path).await
}

/// One complete request head carrying the good header; returns the
/// response bytes.
async fn request(target: &ServeTarget, method: &str, path: &str) -> Vec<u8> {
    request_raw(
        target,
        &format!(
            "{method} {path} HTTP/1.1\r\nhost: x\r\n{}\r\n",
            header_line(&good_header())
        ),
    )
    .await
}

/// An arbitrary complete head, verbatim; returns the response bytes.
async fn request_raw(target: &ServeTarget, head: &str) -> Vec<u8> {
    let mut s = crate::test_support::connect(target).await.expect("connect");
    s.write_all(head.as_bytes()).await.expect("write request");
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.expect("read response");
    out
}

/// A head as the lookup takes it: one that recognition handed on. There is
/// no table here, so no head is a probe.
fn request_head(bytes: &[u8]) -> Head {
    match recognise(None, bytes.to_vec()) {
        Recognised::Request(head) => head,
        Recognised::Probe { .. } => unreachable!("no table holds a nonce"),
    }
}

/// The good request head for `GET /shard/0`, as bytes a test can extend.
fn good_get_shard_0() -> String {
    format!(
        "GET /shard/0 HTTP/1.1\r\nhost: x\r\n{}\r\n",
        header_line(&good_header())
    )
}

/// The `len` payload bytes a 200 response carries: the ones immediately
/// ahead of the countersignature envelope that closes it.
fn payload_tail(response: &[u8], len: usize) -> &[u8] {
    let end = response.len() - RECEIPT_ENVELOPE_LEN;
    &response[end - len..end]
}

fn head_of(response: &[u8]) -> String {
    let end = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("response has a head");
    String::from_utf8_lossy(&response[..end]).to_string()
}

fn header_names(head: &str) -> Vec<String> {
    head.lines()
        .skip(1)
        .filter(|l| !l.is_empty())
        .map(|l| l.split(':').next().unwrap_or_default().to_ascii_lowercase())
        .collect()
}

/// On a Unix system the endpoint's socket is the owner's alone: mode 0600,
/// in the directory it was given, and gone when the endpoint stops
/// (`SH-4`, `SH-8`). Red edit: drop `remove_socket` from the endpoint's
/// drop, and the last assertion fails.
#[cfg(unix)]
#[tokio::test]
async fn binds_its_socket_owner_only_and_removes_it_on_stop() {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    let place = crate::test_support::TestPlace::new();
    let signer = Arc::new(TestReceiptKeySigner::ephemeral(BlockHeight::from_raw(
        OWN_HEIGHT,
    )));
    let ep = PServeEndpoint::bind(place.place(), FixtureProvider::new([]), signer)
        .await
        .expect("bind");
    let path = ep.target().path().to_owned();
    let meta = std::fs::symlink_metadata(&path).expect("the socket is there");
    assert!(meta.file_type().is_socket());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    drop(ep);
    assert!(
        std::fs::symlink_metadata(&path).is_err(),
        "the endpoint removes its socket when it stops"
    );
}

/// An endpoint that stops removes only the socket it bound (`SH-8`). The
/// first endpoint's socket is removed under it, and a second endpoint binds
/// the same name in the same place. When the first stops, the second's
/// socket is still there and still serves. Red edit: compare only the name
/// in `shekyl_owner_socket::BoundSocket::remove` (drop its device and inode
/// check), and the second's socket is gone.
#[cfg(unix)]
#[tokio::test]
async fn a_stopping_endpoint_leaves_a_socket_another_endpoint_bound() {
    let shard: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
    let place = crate::test_support::TestPlace::new();
    let signer = || {
        Arc::new(TestReceiptKeySigner::ephemeral(BlockHeight::from_raw(
            OWN_HEIGHT,
        )))
    };
    let first = PServeEndpoint::bind(place.place(), FixtureProvider::new([]), signer())
        .await
        .expect("the first bind");
    let path = first.target().path().to_owned();
    std::fs::remove_file(&path).expect("the first socket is removed under it");
    let second = PServeEndpoint::bind(
        place.place(),
        FixtureProvider::new([(7, shard.clone())]),
        signer(),
    )
    .await
    .expect("the second bind takes the same name");
    assert_eq!(second.target().path(), path);

    drop(first);
    assert!(
        std::fs::symlink_metadata(&path).is_ok(),
        "the second endpoint's socket is still there"
    );
    let served = fetch(second.target(), "/shard/7").await;
    assert!(head_of(&served).starts_with("HTTP/1.1 200 OK"));
    assert_eq!(payload_tail(&served, shard.len()), &shard[..]);

    drop(second);
    assert!(
        std::fs::symlink_metadata(&path).is_err(),
        "the second endpoint removes its own socket when it stops"
    );
}

/// On Windows the endpoint binds loopback only. A wildcard or routable bind
/// would make it reachable without the rendezvous and attributable to the
/// host's IP.
#[cfg(windows)]
#[tokio::test]
async fn binds_loopback_only() {
    let (ep, _) = bind(FixtureProvider::new([])).await;
    assert!(ep.target().addr().ip().is_loopback());
    assert_ne!(
        ep.target().addr().port(),
        0,
        "an ephemeral port was actually bound"
    );
}

#[tokio::test]
async fn serves_each_shard_by_its_own_id() {
    // The capability the spike lacked: the id in the route selects the
    // shard. Two ids must return their own bytes, not a shared buffer.
    let a: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
    let b: Vec<u8> = (0..4096u32).map(|i| (i % 241) as u8).collect();
    let (ep, _) = bind(FixtureProvider::new([(7, a.clone()), (9, b.clone())])).await;

    let ra = fetch(ep.target(), "/shard/7").await;
    assert!(head_of(&ra).starts_with("HTTP/1.1 200 OK"));
    assert_eq!(payload_tail(&ra, a.len()), &a[..], "shard 7 serves a-bytes");

    let rb = fetch(ep.target(), "/shard/9").await;
    assert_eq!(payload_tail(&rb, b.len()), &b[..], "shard 9 serves b-bytes");

    assert_eq!(ep.served_count(), 2);
    assert_eq!(ep.lookup_failure_count(), 0);
}

#[tokio::test]
async fn two_personas_are_header_identical() {
    // Two endpoints (as two personas' loops would be), different
    // payload bytes of equal length so the assertion cannot pass
    // vacuously by serving identical bodies.
    let (a, _) = bind(FixtureProvider::new([(0, vec![0xAA; 2048])])).await;
    let (b, _) = bind(FixtureProvider::new([(1, vec![0xBB; 2048])])).await;
    let ha = head_of(&fetch(a.target(), "/shard/0").await);
    let hb = head_of(&fetch(b.target(), "/shard/1").await);
    assert_eq!(ha, hb, "two personas must be header-identical");

    // The header set is exactly the declared one — checked by name so
    // a future addition fails here instead of widening the
    // fingerprint.
    assert_eq!(header_names(&ha), RESPONSE_HEADER_NAMES);
    for banned in ["server", "date", "etag", "accept-ranges", "connection"] {
        assert!(
            !ha.to_ascii_lowercase().contains(banned),
            "{banned} must not be emitted: {ha}"
        );
    }
}

#[test]
fn the_bare_answers_use_the_declared_header_set_and_content_type() {
    // One source of truth: none of the three bare answers is a second
    // fingerprint with a divergent header list or content-type spelling,
    // and they differ from each other in the status line alone.
    for bare in [
        render_not_found(),
        render_bad_request(),
        render_unavailable(),
    ] {
        assert!(bare.contains(&format!("content-type: {CONTENT_TYPE}")));
        assert!(bare.ends_with("content-length: 0\r\n\r\n"), "empty body");
        let head = bare.split("\r\n\r\n").next().expect("status + headers");
        assert_eq!(header_names(head), RESPONSE_HEADER_NAMES);
    }
    assert_eq!(
        render_not_found()
            .split_once("\r\n")
            .expect("status line")
            .1,
        render_bad_request()
            .split_once("\r\n")
            .expect("status line")
            .1,
    );
    assert_eq!(
        render_not_found()
            .split_once("\r\n")
            .expect("status line")
            .1,
        render_unavailable()
            .split_once("\r\n")
            .expect("status line")
            .1,
    );
    assert_ne!(render_not_found(), render_bad_request());
    assert_ne!(render_not_found(), render_unavailable());
    assert_ne!(render_bad_request(), render_unavailable());
}

#[tokio::test]
async fn every_invalid_request_is_the_one_bare_400_held_or_not() {
    // An invalid request is refused from the head alone, before the shard
    // store is consulted — so it is the same response for a held shard
    // (3) and an unheld one (4), and nothing in it names the check that
    // refused. A 405, a 500 or a second 400 shape would be an
    // implementation fingerprint. It does NOT cover incomplete heads
    // (oversized / EOF / timeout): those close, like over-capacity.
    let (ep, _) = bind(FixtureProvider::new([(3, filler(128, 7))])).await;
    let mut seen: Vec<Vec<u8>> = Vec::new();
    for (method, path) in [
        ("GET", "/"),
        ("GET", "/health"),
        ("GET", "/x-spike/v0/shard/3"),
        ("GET", "/x-provisional/v0/shard/3"), // RF-R1 predecessor — not an alias
        ("GET", "/shard/"),
        ("GET", "/shard/abc"),
        // Wrong METHOD on a path GET would serve: a method-aware server
        // answers 405 or 200 here. Either is a second shape.
        ("POST", "/shard/3"),
        ("HEAD", "/shard/3"),
        ("PUT", "/shard/3"),
        ("DELETE", "/shard/3"),
        ("OPTIONS", "/shard/3"),
    ] {
        seen.push(request(ep.target(), method, path).await);
    }

    // The request header's failure modes (`SF-D5`). Names are
    // case-insensitive and OWS is trimmed (that is HTTP, not a second
    // encoding); the value is canonical or nothing.
    let good = encode_request_header(&good_header());
    let mut uppercase = good.clone();
    uppercase.make_ascii_uppercase();
    for shard in [3u64, 4] {
        for head in [
            // Missing entirely.
            format!("GET /shard/{shard} HTTP/1.1\r\nhost: x\r\n\r\n"),
            // Duplicate — even when both copies are valid.
            format!(
                "GET /shard/{shard} HTTP/1.1\r\n{}{}\r\n",
                header_line(&good_header()),
                header_line(&good_header())
            ),
            // Non-canonical hex (uppercase).
            format!("GET /shard/{shard} HTTP/1.1\r\n{REQUEST_HEADER_NAME}: {uppercase}\r\n\r\n"),
            // Wrong length: one byte short, one byte long, empty.
            format!(
                "GET /shard/{shard} HTTP/1.1\r\n{REQUEST_HEADER_NAME}: {}\r\n\r\n",
                &good[..good.len() - 2]
            ),
            format!("GET /shard/{shard} HTTP/1.1\r\n{REQUEST_HEADER_NAME}: {good}00\r\n\r\n"),
            format!("GET /shard/{shard} HTTP/1.1\r\n{REQUEST_HEADER_NAME}:\r\n\r\n"),
            // Not hex at all.
            format!(
                "GET /shard/{shard} HTTP/1.1\r\n{REQUEST_HEADER_NAME}: {}\r\n\r\n",
                "zz".repeat(PASS_REQUEST_HEADER_LEN)
            ),
            // Out of gate, both sides.
            format!(
                "GET /shard/{shard} HTTP/1.1\r\n{}\r\n",
                header_line(&header_at(
                    IN_GATE_ANCHOR - PASS_ANCHOR_LAG_BLOCKS.to_raw() - 1
                ))
            ),
            format!(
                "GET /shard/{shard} HTTP/1.1\r\n{}\r\n",
                header_line(&header_at(
                    IN_GATE_ANCHOR + PASS_ANCHOR_LAG_BLOCKS.to_raw() + 1
                ))
            ),
        ] {
            seen.push(request_raw(ep.target(), &head).await);
        }
    }
    for resp in &seen {
        assert_eq!(
            resp.as_slice(),
            render_bad_request().as_bytes(),
            "every invalid request must be the one bare 400"
        );
    }
    assert_eq!(ep.served_count(), 0);
    assert_eq!(ep.lookup_failure_count(), 0);

    // No store lookup: a store that fails every read is never asked.
    let (failing, _) = bind(Arc::new(FailingProvider)).await;
    let out_of_gate = format!(
        "GET /shard/3 HTTP/1.1\r\n{}\r\n",
        header_line(&header_at(OWN_HEIGHT))
    );
    assert_eq!(
        request_raw(failing.target(), &out_of_gate).await,
        render_bad_request().as_bytes()
    );
    assert_eq!(
        failing.lookup_failure_count(),
        0,
        "an invalid request is refused before the store is touched"
    );
}

#[tokio::test]
async fn only_a_valid_request_for_an_unheld_shard_is_the_404() {
    // The 404 means one thing: the request was valid and the shard is not
    // held. A store that could not answer is this persona's fault and is
    // the bare 503 — never the 404, which would say "not held" of a shard
    // the chain says is.
    let (ep, _) = bind(FixtureProvider::new([(3, filler(128, 7))])).await;
    assert_eq!(
        fetch(ep.target(), "/shard/4").await,
        render_not_found().as_bytes()
    );
    assert_eq!(ep.lookup_failure_count(), 0, "not held is not a fault");
    assert_eq!(ep.served_count(), 0, "a 404 is not counted as a serve");

    let (failing, _) = bind(Arc::new(FailingProvider)).await;
    assert_eq!(
        fetch(failing.target(), "/shard/3").await,
        render_unavailable().as_bytes()
    );
    assert_eq!(failing.lookup_failure_count(), 1);
    assert_eq!(failing.sign_failure_count(), 0);
}

#[tokio::test]
async fn a_request_body_does_not_reset_the_response() {
    // Unread bytes left in the receive queue at close make Linux send
    // RST instead of FIN, and the RST can destroy the response already
    // queued for sending. A complete head followed by a body must still
    // deliver the whole bare 400 — the invariant says every invalid
    // request renders *the same bytes*, and "reset instead" is not the
    // same bytes.
    let (ep, _) = bind(FixtureProvider::new([(0, filler(128, 1))])).await;
    let mut s = crate::test_support::connect(ep.target())
        .await
        .expect("connect");
    let body = vec![b'z'; 64 * 1024];
    s.write_all(
        format!(
            "POST /shard/0 HTTP/1.1\r\nhost: x\r\ncontent-length: {}\r\n\r\n",
            body.len()
        )
        .as_bytes(),
    )
    .await
    .expect("write head");
    s.write_all(&body).await.expect("write body");

    let mut out = Vec::new();
    s.read_to_end(&mut out).await.expect("read response");
    assert_eq!(
        out,
        render_bad_request().as_bytes(),
        "the complete bare 400 must survive a request that carried a body"
    );
}

#[tokio::test]
async fn unread_request_bytes_do_not_truncate_the_served_shard() {
    // The same mechanism with real stakes. A peer that pipelines, or
    // that sends anything after a complete head, leaves bytes in the
    // receive queue; closing on top of them resets the connection and
    // the witness sees a *short shard*, failing content verification on
    // bytes this endpoint sent correctly.
    let payload: Vec<u8> = (0..256 * 1024u32).map(|i| (i % 251) as u8).collect();
    let (ep, _) = bind(FixtureProvider::new([(0, payload.clone())])).await;
    let s = crate::test_support::connect(ep.target())
        .await
        .expect("connect");
    let (mut rd, mut wr) = tokio::io::split(s);
    wr.write_all(good_get_shard_0().as_bytes())
        .await
        .expect("write request");
    // Never answered — no keep-alive — and exactly the unread remainder
    // that provokes the reset. Written from its own task, as Tor, the
    // endpoint's real peer, reads and writes independently: a client that
    // wrote it all before reading would wait on the endpoint's receive
    // buffer (8 KiB for a Unix socket on macOS) while the endpoint waited
    // on it to read the response, and only the stall cut would part them.
    let trailing = tokio::spawn(async move {
        wr.write_all(&vec![b'q'; 64 * 1024])
            .await
            .expect("write trailing bytes");
        wr
    });

    let mut out = Vec::new();
    rd.read_to_end(&mut out).await.expect("read response");
    let _wr = trailing.await.expect("the trailing write's task");
    assert!(head_of(&out).starts_with("HTTP/1.1 200 OK"));
    assert_eq!(
        payload_tail(&out, payload.len()),
        &payload[..],
        "the whole shard must arrive intact"
    );
    assert_eq!(ep.served_count(), 1);
}

#[tokio::test]
async fn a_slow_reader_is_not_reset_before_it_reads_the_shard() {
    // The sibling test above leaves the same unread bytes but reads
    // immediately, so a fast client empties the send buffer before the
    // server closes and the bug hides. This one pins the interleaving that
    // actually failed in CI: the client does not read until after the
    // server has written the response and finished closing.
    //
    // Pre-fix the drain stopped after MAX_DRAIN_BYTES with ~56 KiB still
    // queued, so the drop sent RST and purged the response that had not
    // been read yet — `read_to_end` returned ConnectionReset. The byte
    // bound was the whole cause: it guaranteed unread bytes remained,
    // which is precisely the condition close_gracefully exists to clear.
    let payload: Vec<u8> = (0..256 * 1024u32).map(|i| (i % 251) as u8).collect();
    let (ep, _) = bind(FixtureProvider::new([(0, payload.clone())])).await;
    let s = crate::test_support::connect(ep.target())
        .await
        .expect("connect");
    let (mut rd, mut wr) = tokio::io::split(s);
    wr.write_all(good_get_shard_0().as_bytes())
        .await
        .expect("write request");
    // The trailing bytes go from their own task, for the reason the sibling
    // test gives: written before the read, they would wait on the
    // endpoint's receive buffer where it is small (macOS).
    let trailing = tokio::spawn(async move {
        wr.write_all(&vec![b'q'; 64 * 1024])
            .await
            .expect("write trailing bytes");
        // Half-close so the drain observes EOF and the server's close
        // completes promptly. Without this the server sits in
        // close_gracefully until DRAIN_TIMEOUT, and the read below would
        // race that 2s window rather than testing what happens after the
        // close.
        wr.shutdown()
            .await
            .expect("half-close the client write side");
    });

    // Do not read yet. The response sits in the send buffer while the server
    // drains and closes; only then does this client collect it.
    tokio::time::sleep(Duration::from_millis(500)).await;

    let mut out = Vec::new();
    rd.read_to_end(&mut out)
        .await
        .expect("a peer with unread request bytes must still receive its response");
    trailing.await.expect("the trailing write's task");
    assert!(head_of(&out).starts_with("HTTP/1.1 200 OK"));
    assert_eq!(
        payload_tail(&out, payload.len()),
        &payload[..],
        "the whole shard must arrive intact for a reader that was slow to start"
    );
    assert_eq!(ep.served_count(), 1);
}

/// A requester that opens a connection and drops it before the endpoint
/// accepts is not the listener failing (Rick, 2026-12-29). macOS refuses
/// the send buffer's `setsockopt` on a Unix socket whose peer has closed,
/// and that refusal was counted as an accept error, which raises
/// `serve-listener-failing`. One peer closes at once and one after writing
/// its request, as a Tor stream with optimistic data can. Neither is
/// counted, and the next connection is served. On Linux the install
/// succeeds on such a socket, so the red run of this test is on macOS.
#[tokio::test]
async fn a_peer_gone_before_the_accept_is_not_an_accept_error() {
    use std::io::Write as _;
    let payload = filler(9 * 128, 0x51);
    let (ep, _) = bind(FixtureProvider::new([(0, payload.clone())])).await;
    // Blocking connects, closed with no await between: on this
    // current-thread runtime the accept loop cannot take either connection
    // until both peers have gone.
    #[cfg(unix)]
    let connect = || std::os::unix::net::UnixStream::connect(ep.target().path());
    #[cfg(windows)]
    let connect = || std::net::TcpStream::connect(ep.target().addr());
    drop(connect().expect("connect, then close"));
    let mut wrote = connect().expect("connect, write, then close");
    wrote
        .write_all(good_get_shard_0().as_bytes())
        .expect("write the request");
    drop(wrote);

    let r = fetch(ep.target(), "/shard/0").await;
    let Served { body, .. } = parse_served(&r);
    assert_eq!(body, payload, "the next connection is served");
    assert_eq!(
        ep.accept_error_count(),
        0,
        "a peer that had gone before the accept is not an accept error"
    );
}

#[tokio::test]
async fn a_multi_chunk_body_arrives_whole_and_in_order() {
    // The body is streamed in WRITE_CHUNK_BYTES pieces; a chunking or
    // cursor bug shows up as reordering, duplication, or a short body,
    // none of which a same-length assertion alone would catch.
    // Three full chunks plus a tail: a short final chunk is the cursor
    // bug this test exists for.
    let payload: Vec<u8> = (0..WRITE_CHUNK_BYTES * 3 + 128)
        .map(|i| u8::try_from(i % 253).expect("modulus is under 256"))
        .collect();
    let (ep, _) = bind(FixtureProvider::new([(0, payload.clone())])).await;
    let r = fetch(ep.target(), "/shard/0").await;
    let Served { head, body, .. } = parse_served(&r);
    let expected_len = RECEIPT_ENVELOPE_LEN + payload.len();
    assert!(head.contains(&format!("content-length: {expected_len}")));
    assert_eq!(body, payload);
}

#[tokio::test]
async fn the_served_body_is_the_providers_bytes_then_the_countersignature() {
    // The body then SF-D8 on the wire. The loop writes the provider's
    // bytes exactly — no frame of its own ahead of them — and the
    // signature binds the response to the request the witness made
    // (nonce, anchor, shard id) and comes last, so it is in hand only
    // once the body has been delivered. One `content-length` covers both.
    let payload = filler(9 * 128, 0x40);
    let (ep, signer) = bind(FixtureProvider::new([(0, payload.clone())])).await;
    let r = fetch(ep.target(), "/shard/0").await;

    let Served {
        head,
        signature,
        body,
    } = parse_served(&r);
    let digest = pass_delivery_digest(&NONCE, &body);
    assert!(head.starts_with("HTTP/1.1 200 OK"));
    // The countersignature verifies through the consensus verifier the
    // daemon runs, against exactly the header the request carried.
    verify_receipt_transcript(
        signer.public_key(),
        &shekyl_archival_retention::PassTranscript::new(
            shekyl_archival_retention::PassRequestHeader::from_parts(
                shekyl_archival_retention::PassStream::Economy,
                NONCE,
                BlockHeight::from_raw(IN_GATE_ANCHOR),
                shekyl_types::BlockHash::from_bytes(ANCHOR_HASH),
            ),
            0,
            digest,
        ),
        &signature,
    )
    .expect("the served signature covers the request header, shard id and delivered bytes");
    // ...and is bound to *this* shard id and *this* nonce.
    assert!(verify_receipt_transcript(
        signer.public_key(),
        &shekyl_archival_retention::PassTranscript::new(
            shekyl_archival_retention::PassRequestHeader::from_parts(
                shekyl_archival_retention::PassStream::Economy,
                NONCE,
                BlockHeight::from_raw(IN_GATE_ANCHOR),
                shekyl_types::BlockHash::from_bytes(ANCHOR_HASH)
            ),
            1,
            digest
        ),
        &signature
    )
    .is_err());
    assert!(verify_receipt_transcript(
        signer.public_key(),
        &shekyl_archival_retention::PassTranscript::new(
            shekyl_archival_retention::PassRequestHeader::from_parts(
                shekyl_archival_retention::PassStream::Economy,
                [0u8; 32],
                BlockHeight::from_raw(IN_GATE_ANCHOR),
                shekyl_types::BlockHash::from_bytes(ANCHOR_HASH)
            ),
            0,
            digest
        ),
        &signature
    )
    .is_err());
    // ...and to *these* bytes: the digest of a body one byte different, or
    // of this body under another request's nonce, does not verify.
    let mut tampered = body.clone();
    *tampered.last_mut().expect("a served shard is not empty") ^= 1;
    for other in [
        pass_delivery_digest(&NONCE, &tampered),
        pass_delivery_digest(&[0u8; 32], &body),
    ] {
        assert!(verify_receipt_transcript(
            signer.public_key(),
            &shekyl_archival_retention::PassTranscript::new(
                shekyl_archival_retention::PassRequestHeader::from_parts(
                    shekyl_archival_retention::PassStream::Economy,
                    NONCE,
                    BlockHeight::from_raw(IN_GATE_ANCHOR),
                    shekyl_types::BlockHash::from_bytes(ANCHOR_HASH)
                ),
                0,
                other
            ),
            &signature
        )
        .is_err());
    }

    // The body is the provider's bytes, exactly, and the declared length
    // accounts for every byte that arrived: nothing of the loop's own
    // ahead of the body, nothing beyond the envelope.
    assert_eq!(body, payload);
    assert_eq!(
        r.len() - (head.len() + 4),
        RECEIPT_ENVELOPE_LEN + payload.len()
    );
}

#[tokio::test]
async fn the_gate_is_two_sided_with_the_admission_lag() {
    // `anchor_height ∈ [p − 720 − L, p − 720 + L]`: both edges serve, one
    // past either edge is the bare 400 with no store read and no sign.
    let (ep, _) = bind(FixtureProvider::new([(0, filler(128, 1))])).await;
    let l = PASS_ANCHOR_LAG_BLOCKS.to_raw();
    for (anchor, servable) in [
        (IN_GATE_ANCHOR, true),
        (IN_GATE_ANCHOR - l, true),
        (IN_GATE_ANCHOR + l, true),
        (IN_GATE_ANCHOR - l - 1, false),
        (IN_GATE_ANCHOR + l + 1, false),
        (OWN_HEIGHT, false), // a requester anchoring at *its tip* is refused
    ] {
        let r = request_raw(
            ep.target(),
            &format!(
                "GET /shard/0 HTTP/1.1\r\n{}\r\n",
                header_line(&header_at(anchor))
            ),
        )
        .await;
        if servable {
            assert!(
                head_of(&r).starts_with("HTTP/1.1 200 OK"),
                "anchor {anchor}"
            );
        } else {
            assert_eq!(r, render_bad_request().as_bytes(), "anchor {anchor}");
        }
    }
    assert_eq!(ep.served_count(), 3);
    assert_eq!(ep.lookup_failure_count(), 0);
    assert_eq!(ep.sign_failure_count(), 0);
}

#[tokio::test]
async fn an_unreadable_height_renders_the_503_and_counts_a_lookup_failure() {
    // The host cannot read its own height — its serving store is gone.
    // The gate cannot run, so the request cannot be judged invalid; the
    // fault is this persona's, and a requester should move on. Nothing is
    // looked up and nothing is signed: the bare 503, and the fault lands
    // in `lookup_failure_count` (a store read that failed), not in
    // `sign_failure_count` and not silently in neither.
    struct Storeless(Arc<TestReceiptKeySigner>);
    impl PassKey for Storeless {
        fn ready(&self, shard_id: u64, anchor_height: BlockHeight) -> Result<(), SignRefused> {
            self.0.ready(shard_id, anchor_height)
        }
        fn sign_pass(
            &self,
            m: &crate::PassTranscript,
        ) -> Result<FnDsaHybridSignature, SignRefused> {
            self.0.sign_pass(m)
        }
    }
    impl PassSigner for Storeless {
        fn own_height(&self) -> Option<BlockHeight> {
            None
        }
    }
    let key = Arc::new(TestReceiptKeySigner::ephemeral(BlockHeight::from_raw(
        OWN_HEIGHT,
    )));
    let signer: Arc<dyn PassSigner> = Arc::new(Storeless(Arc::clone(&key)));
    let ep = crate::test_support::bind(FixtureProvider::new([(0, filler(128, 1))]), signer).await;
    let r = fetch(ep.target(), "/shard/0").await;
    assert_eq!(r, render_unavailable().as_bytes());
    assert_eq!(ep.lookup_failure_count(), 1);
    assert_eq!(ep.sign_failure_count(), 0);
    assert_eq!(ep.served_count(), 0);
}

#[tokio::test]
async fn the_loop_serves_a_body_of_any_length_it_was_opened_at() {
    // The loop is unit-agnostic (`SF-D8` amendment 2026-10-08): it has no
    // notion of leaf, segment or frame to refuse a body against, so a
    // body of any length is streamed and signed for, and the requester's
    // skeleton rows are what judge its content. Before the amendment a
    // body that was not a whole number of 128-byte leaves was the bare
    // 404 here; that rule described the retired unit and left with it.
    for len in [1usize, 127, 129, 1_000] {
        let payload = filler(len, 0x11);
        let (ep, _) = bind(FixtureProvider::new([(0, payload.clone())])).await;
        let r = fetch(ep.target(), "/shard/0").await;
        let Served { head, body, .. } = parse_served(&r);
        assert!(head.starts_with("HTTP/1.1 200 OK"), "{len} bytes");
        assert_eq!(body, payload, "{len} bytes");
        assert_eq!(ep.served_count(), 1, "{len} bytes");
    }
}

#[tokio::test]
async fn concurrency_past_the_cap_is_refused_by_close_not_by_a_status_code() {
    // Hold connections open (no request head → each keeps a permit
    // until READ_TIMEOUT). Poll until the accept loop has actually
    // filled the cap and starts shedding by CLOSE — never a fixed
    // sleep that flakes under load.
    let (ep, _) = bind(FixtureProvider::new([(0, filler(128, 3))])).await;

    let mut held: Vec<crate::test_support::TestStream> = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut saw_close_refusal = false;
    let mut refused_bodies = Vec::new();

    while tokio::time::Instant::now() < deadline {
        while held.len() < MAX_INFLIGHT {
            held.push(
                crate::test_support::connect(ep.target())
                    .await
                    .expect("connect hold"),
            );
        }
        // Let the accept loop drain the backlog.
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(5)).await;

        let before = ep.refused_count();
        let mut s = crate::test_support::connect(ep.target())
            .await
            .expect("probe");
        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_millis(100), s.read_to_end(&mut out))
            .await
            .ok();
        if ep.refused_count() > before {
            assert!(
                !out.starts_with(b"HTTP/"),
                "a refusal must be a close, never a status line"
            );
            saw_close_refusal = true;
            refused_bodies.push(out);
            // A few more excess arrivals for confidence.
            for _ in 0..4 {
                let mut s = crate::test_support::connect(ep.target())
                    .await
                    .expect("excess");
                let mut out = Vec::new();
                tokio::time::timeout(Duration::from_millis(100), s.read_to_end(&mut out))
                    .await
                    .ok();
                refused_bodies.push(out);
            }
            break;
        }
        // Still under capacity: this probe was accepted — hold it so
        // we fill the remaining slots.
        held.push(s);
    }

    assert!(
        saw_close_refusal && ep.refused_count() > 0,
        "the cap must shed load without a fixed sleep; refused = {}",
        ep.refused_count()
    );
    for body in &refused_bodies {
        assert!(
            !body.starts_with(b"HTTP/"),
            "a refusal must be a close, never a status line"
        );
    }
    drop(held);
}

#[tokio::test]
async fn the_cap_does_not_refuse_below_it() {
    // Negative control: without it, a cap of zero would pass
    // "refusals happen" while breaking the endpoint entirely.
    let payload = filler(512, 9);
    let (ep, _) = bind(FixtureProvider::new([(0, payload)])).await;
    for _ in 0..8 {
        let r = fetch(ep.target(), "/shard/0").await;
        assert!(head_of(&r).starts_with("HTTP/1.1 200 OK"));
    }
    assert_eq!(ep.refused_count(), 0, "no refusal below the cap");
    assert_eq!(ep.served_count(), 8);
}

#[tokio::test]
async fn oversized_request_head_is_closed_not_answered() {
    // Incomplete / hostile head: close with no HTTP bytes — same wire
    // class as over-capacity, not a complete-head status. The
    // pre-allocation bound is enforced while reading.
    let (ep, _) = bind(FixtureProvider::new([(0, filler(128, 0))])).await;
    let mut s = crate::test_support::connect(ep.target())
        .await
        .expect("connect");
    s.write_all(b"GET /shard/0 HTTP/1.1\r\n")
        .await
        .expect("write line");
    let filler = vec![b'x'; MAX_REQUEST_BYTES * 2];
    s.write_all(&filler).await.ok();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.ok();
    assert!(
        !out.starts_with(b"HTTP/"),
        "an incomplete/oversized head must close, not invent a status: {out:?}"
    );
    assert_eq!(ep.served_count(), 0);
}

#[test]
fn route_prefix_is_the_rf_r1_path() {
    assert_eq!(ROUTE_PREFIX, "/shard/");
    assert!(!ROUTE_PREFIX.contains("provisional"));
    assert!(!ROUTE_PREFIX.contains("v0"));
}

#[test]
fn request_parsing_accepts_only_the_ruled_route() {
    let h = header_line(&good_header());
    let with_header = |line: &str| format!("{line}\r\n{h}\r\n");
    assert_eq!(
        parse_request(with_header("GET /shard/42 HTTP/1.1").as_bytes()),
        Some(Request::Shard {
            shard_id: 42,
            header: good_header()
        })
    );
    // Discarded RF-R1 predecessor — a miss, not an alias.
    assert_eq!(
        parse_request(with_header("GET /x-provisional/v0/shard/42 HTTP/1.1").as_bytes()),
        None
    );
    // The spike's route is dead here — its framing did not carry over.
    assert_eq!(
        parse_request(with_header("GET /x-spike/v0/shard/42 HTTP/1.1").as_bytes()),
        None
    );
    assert_eq!(
        parse_request(with_header("HEAD /shard/1 HTTP/1.1").as_bytes()),
        None
    );
    // A negative id is not a u64 — rejected rather than wrapped.
    assert_eq!(
        parse_request(with_header("GET /shard/-1 HTTP/1.1").as_bytes()),
        None
    );
    // No version token / extra tokens → miss.
    assert_eq!(parse_request(with_header("GET /shard/1").as_bytes()), None);
    assert_eq!(
        parse_request(with_header("GET /shard/1 HTTP/1.1 extra").as_bytes()),
        None
    );
    // Query / suffix is not a bare u64.
    assert_eq!(
        parse_request(with_header("GET /shard/1?x=1 HTTP/1.1").as_bytes()),
        None
    );
}

#[test]
fn request_header_parsing_is_http_lenient_and_value_strict() {
    let good = encode_request_header(&good_header());
    let expect = Some(Request::Shard {
        shard_id: 1,
        header: good_header(),
    });
    // Name case and optional whitespace are HTTP's; other headers are
    // ignored on either side.
    let upper_name = REQUEST_HEADER_NAME.to_ascii_uppercase();
    assert_eq!(
        parse_request(
            format!("GET /shard/1 HTTP/1.1\r\nhost: x\r\n{upper_name}:\t {good} \r\nx: y\r\n\r\n")
                .as_bytes()
        ),
        expect
    );
    // Missing → miss.
    assert_eq!(
        parse_request(b"GET /shard/1 HTTP/1.1\r\nhost: x\r\n\r\n"),
        None
    );
    // Duplicate → miss, even if identical.
    assert_eq!(
        parse_request(
            format!("GET /shard/1 HTTP/1.1\r\n{REQUEST_HEADER_NAME}: {good}\r\n{REQUEST_HEADER_NAME}: {good}\r\n\r\n")
                .as_bytes()
        ),
        None
    );
    // The value is canonical lowercase hex of exactly 72 bytes.
    let mut upper_value = good.clone();
    upper_value.make_ascii_uppercase();
    assert_eq!(
        parse_request(
            format!("GET /shard/1 HTTP/1.1\r\n{REQUEST_HEADER_NAME}: {upper_value}\r\n\r\n")
                .as_bytes()
        ),
        None
    );
    assert_eq!(
        parse_request(
            format!("GET /shard/1 HTTP/1.1\r\n{REQUEST_HEADER_NAME}: {good}0\r\n\r\n").as_bytes()
        ),
        None
    );
    // A header line with no colon is a malformed head → miss.
    assert_eq!(
        parse_request(
            format!(
                "GET /shard/1 HTTP/1.1\r\nno-colon-here\r\n{REQUEST_HEADER_NAME}: {good}\r\n\r\n"
            )
            .as_bytes()
        ),
        None
    );
    // The header is only read from the head: a copy after the blank line
    // (pipelined bytes) does not count.
    assert_eq!(
        parse_request(
            format!("GET /shard/1 HTTP/1.1\r\n\r\n{REQUEST_HEADER_NAME}: {good}\r\n\r\n")
                .as_bytes()
        ),
        None
    );
}

#[path = "serve_seal_tests.rs"]
mod seal;

#[path = "serve_invariant_tests.rs"]
mod invariant;

#[path = "serve_bench_seam_tests.rs"]
mod bench_seam;

#[path = "serve_stall_tests.rs"]
mod stall;

#[path = "serve_receipt_width_tests.rs"]
mod receipt_width;

#[path = "serve_fault_report_tests.rs"]
mod fault_report;

#[path = "serve_probe_tests.rs"]
mod probe;
