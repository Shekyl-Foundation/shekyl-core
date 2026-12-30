// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A wallet RPC pointed at a daemon that is not the one it was built for
//! answers with the identity axis that disagreed, each on its own code
//! (`-29205..-29208`), not "daemon unreachable".
//!
//! Driven end to end: a real `refresh` over the router, a real
//! `DaemonClient` handshake over this computer's owner leg, and a daemon that
//! answers `get_version` from the real response type. Each case disagrees
//! on exactly one axis, and a daemon that does not answer at all is the
//! control that keeps `-29201`.
//!
//! Over an enrolled channel, the node's key is checked first, and each way
//! it fails is said once and never dialled again: a responder whose proof
//! the daemon bundle does not verify is `-29216 CHANNEL_PROOF_MISMATCH`, and
//! one that closes before its proof is `-29217 CHANNEL_UNRECOGNISED`. A
//! real node closes so when the bundle is another node's; that walk is a
//! live-daemon gate (`shekyl-engine-core`'s `regtest_e2e::channel_identity`).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::body::Body;
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use shekyl_crypto_pq::wallet_envelope::KdfParams;
use shekyl_engine_core::Network;
use shekyl_rpc_channel::deadline::HANDSHAKE_DEADLINE;
use shekyl_rpc_channel::handshake::{MESSAGE1_WIRE_LEN, MESSAGE2_LEN};
use shekyl_rpc_transport::channel::{bundle_text, create_client_key, Leg, RemoteNode};
use shekyl_rpc_transport::fake_owner::{self, FakeOwner};
use shekyl_rpc_types::kinds::{Height, Integer};
use shekyl_rpc_types::nullable::Nullable;
use shekyl_rpc_types::wire::chain::Version;
use shekyl_rpc_types::{
    genesis_hash_for, HashHex, CONSENSUS_CONSTANTS_DIGEST_HASH, CORE_RPC_VERSION,
};
use shekyl_wallet_rpc::auth::AuthConfig;
use shekyl_wallet_rpc::server::{build_router, AppState};
use shekyl_wallet_rpc::tenant::{DaemonTarget, TenantState};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;
use tower::ServiceExt;

/// The network the wallet RPC under test serves.
const SERVED: Network = Network::Stagenet;

/// A `version` reply agreeing with this build on `SERVED` except where
/// `edit` says otherwise.
fn version_reply(edit: impl FnOnce(&mut Version)) -> String {
    let mut reply = Version {
        version: Integer(u64::from(CORE_RPC_VERSION)),
        tagged: false,
        height: Height(0),
        target_height: Nullable(None),
        consensus_digest: CONSENSUS_CONSTANTS_DIGEST_HASH,
        network: SERVED,
        genesis: HashHex::from_bytes(genesis_hash_for(SERVED)),
    };
    edit(&mut reply);
    json!({"jsonrpc": "2.0", "id": "0", "result": reply}).to_string()
}

/// A daemon on this computer that answers every request with `reply`.
fn fake_daemon(reply: String) -> FakeOwner {
    FakeOwner::serve(SERVED, move |_| fake_owner::ok_json(reply.as_bytes()))
}

fn state(dir: &TempDir, daemon: DaemonTarget) -> Arc<AppState> {
    Arc::new(AppState {
        tenants: tokio::sync::Mutex::new(TenantState::new(
            dir.path().to_path_buf(),
            SERVED,
            daemon,
            shekyl_wallet_rpc::server::ServingOptions::new(
                shekyl_wallet_rpc::server::TorFile::discover(),
                shekyl_wallet_rpc::server::ServeSocketPlace::Session,
            ),
        )),
        auth: Arc::new(AuthConfig::Disabled),
        kdf: KdfParams {
            m_log2: 0x08,
            t: 1,
            p: 1,
        },
        shutdown: Arc::new(Notify::new()),
        closed: Arc::new(Notify::new()),
    })
}

async fn rpc(state: Arc<AppState>, method: &str, params: Value) -> Value {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let request = Request::builder()
        .method("POST")
        .uri("/json_rpc")
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).expect("encode")))
        .expect("request");
    let response = build_router(state).oneshot(request).await.expect("router");
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    serde_json::from_slice(&bytes).expect("json")
}

/// A wallet RPC with a wallet created in `dir` (which does not contact the
/// daemon), its daemon `daemon`.
async fn created(dir: &TempDir, daemon: DaemonTarget) -> Arc<AppState> {
    let state = state(dir, daemon);
    let created = rpc(
        state.clone(),
        "create_wallet",
        json!({ "name": "identity", "password": "pw" }),
    )
    .await;
    // Only the error is printed: a created wallet's result carries its seed.
    assert!(
        created.get("error").is_none(),
        "create_wallet failed: {}",
        created["error"]
    );
    state
}

/// The refusal of a refresh on `state`.
async fn refused_refresh(state: Arc<AppState>) -> Value {
    let refreshed = rpc(state, "refresh", json!({})).await;
    refreshed
        .get("error")
        .cloned()
        .unwrap_or_else(|| panic!("refresh against this daemon must be refused: {refreshed}"))
}

/// Create a wallet, then refresh against `node` and return the refusal.
async fn refresh_error(node: &FakeOwner) -> Value {
    let dir = TempDir::new().expect("tempdir");
    refused_refresh(created(&dir, node.daemon()).await).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_daemon_on_another_network_names_both_networks() {
    let error = refresh_error(&fake_daemon(version_reply(|r| {
        r.network = Network::Mainnet;
        r.genesis = HashHex::from_bytes(genesis_hash_for(Network::Mainnet));
    })))
    .await;
    assert_eq!(error["code"], -29207, "{error}");
    assert_eq!(error["data"]["wallet"], "stagenet", "{error}");
    assert_eq!(error["data"]["daemon"], "mainnet", "{error}");
    let message = error["message"].as_str().expect("message");
    assert!(
        message.contains("mainnet") && message.contains("stagenet"),
        "the remedy names both networks: {message}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_older_daemon_is_told_to_update() {
    let error = refresh_error(&fake_daemon(version_reply(|r| r.version.0 -= 1))).await;
    assert_eq!(error["code"], -29205, "{error}");
    assert_eq!(error["data"]["update"], "daemon", "{error}");
    assert!(
        error["message"]
            .as_str()
            .is_some_and(|m| m.contains("update the daemon")),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_daemon_on_another_chain_is_not_an_outage() {
    let error = refresh_error(&fake_daemon(version_reply(|r| {
        r.genesis = HashHex::from_bytes([0xab; 32]);
    })))
    .await;
    assert_eq!(error["code"], -29208, "{error}");
    assert_eq!(error["data"]["network"], "stagenet", "{error}");
}

/// The version is read before the rest (RK-Q11): a daemon of another RPC
/// version answers in a shape this build cannot decode, and is still named.
/// Before, this was the unreadable case below.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_daemon_of_another_version_is_named_though_its_reply_does_not_decode() {
    let error = refresh_error(&fake_daemon(
        json!({"jsonrpc": "2.0", "id": "0", "result": {
            "version": 1, "a_member_this_build_has_never_heard_of": true,
        }})
        .to_string(),
    ))
    .await;
    assert_eq!(error["code"], -29205, "{error}");
    assert_eq!(error["data"]["daemon_version"], "0.1", "{error}");
    assert_eq!(error["data"]["update"], "daemon", "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_version_reply_says_the_version_cannot_be_named() {
    let error = refresh_error(&fake_daemon(
        json!({"jsonrpc": "2.0", "id": "0", "result": {}}).to_string(),
    ))
    .await;
    assert_eq!(error["code"], -29205, "{error}");
    assert_eq!(error["data"]["daemon_version"], Value::Null, "{error}");
    assert_eq!(error["data"]["update"], Value::Null, "{error}");
    let message = error["message"].as_str().expect("message");
    assert!(
        !message.contains("missing field"),
        "the daemon's own text stays in the log: {message}"
    );
}

/// The control: a daemon that does not answer is still `-29201`, so the
/// cases above are the handshake's verdict, not a refresh that failed
/// some other way.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_daemon_that_does_not_answer_is_unreachable() {
    let error = refresh_error(&FakeOwner::absent(SERVED)).await;
    assert_eq!(error["code"], -29201, "{error}");
}

/// What a responder that is not the node the bundle names does after
/// message 1.
#[derive(Clone, Copy)]
enum Answer {
    /// Closes without a proof, as a real node does with a message made for
    /// another node's key, on another network or channel version.
    Close,
    /// Sends a whole message 2 that no bundle verifies.
    FalseProof,
}

/// A responder at a fresh loopback address that answers every connection
/// it accepts with `answer`, and the count of those connections. It
/// accepts for as long as the test runs, so a wallet that dialled again
/// would be counted, not refused.
async fn responder(answer: Answer) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let at = listener.local_addr().expect("the responder's address");
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                // The whole of message 1, its MAC included, as the node's
                // listener reads it: a close with bytes still unread resets
                // the connection, and the wallet would hear a reset, not a
                // close.
                let mut message1 = vec![0; MESSAGE1_WIRE_LEN];
                if stream.read_exact(&mut message1).await.is_err() {
                    return;
                }
                if let Answer::FalseProof = answer {
                    drop(stream.write_all(&vec![0; MESSAGE2_LEN]).await);
                    // Close only after the wallet has: a close with the
                    // wallet's bytes still unread resets the connection on
                    // Windows, and the reset would reach the wallet before
                    // the message it was sent.
                    let mut rest = Vec::new();
                    drop(stream.read_to_end(&mut rest).await);
                }
            });
        }
    });
    (at, accepted)
}

/// A wallet whose daemon is an enrolled channel to `answer`'s responder
/// refreshes twice: each refusal is `code` with `advice` and no data, and
/// once the refusal is said the responder is not dialled again.
///
/// The first refresh may reach it more than once: the wallet's readers
/// whose first calls overlap (the refresh's, and the cadence driver's tip
/// poll, which the refresh does not wait for) each run the identity
/// handshake (`DaemonClient::ensure_identity`), and each lend allowed
/// before the first refusal latches the pool dials. What the refusal stops
/// is every dial after it. A dial allowed before the latch may still reach
/// the responder after the refresh returns, so the baseline is read once
/// the handshake deadline, the pool's bound on every open, has passed
/// since: by then each such open has dialled or failed.
async fn refused_and_not_dialled_again(answer: Answer, code: i64, advice: &str) {
    let dir = TempDir::new().expect("tempdir");
    let (at, accepted) = responder(answer).await;
    // The wallet's key exists before its first use, as an enrolled key's
    // does: a key created at first use stops there, before any dial. The
    // bundle is a real node's public half, one the responder does not hold.
    let key_file = dir.path().join("client.key");
    create_client_key(&key_file).expect("the wallet's key");
    let node = create_client_key(&dir.path().join("node.key")).expect("a node's key");
    let mut bundle = node.public().x25519().to_vec();
    bundle.extend_from_slice(node.public().mlkem_ek());
    let bundle_file = dir.path().join("daemon.bundle");
    std::fs::write(&bundle_file, bundle_text(&bundle)).expect("the bundle file");

    let state = created(
        &dir,
        DaemonTarget::Channel {
            network: SERVED,
            node: RemoteNode {
                leg: Leg::ip(at, None),
                bundle_file,
            },
            key_file: Some(key_file),
        },
    )
    .await;
    let mut dialled = Vec::new();
    for attempt in ["first", "second"] {
        let error = refused_refresh(Arc::clone(&state)).await;
        assert_eq!(error["code"], code, "{attempt} refresh: {error}");
        assert_eq!(
            error["message"], advice,
            "{attempt} refresh: the advice says what to check"
        );
        assert!(error.get("data").is_none(), "{attempt} refresh: {error}");
        if attempt == "first" {
            tokio::time::sleep(HANDSHAKE_DEADLINE).await;
        }
        dialled.push(accepted.load(Ordering::SeqCst));
    }
    assert!(dialled[0] >= 1, "the first refresh reached the endpoint");
    assert_eq!(
        dialled[1], dialled[0],
        "the wallet dialled the endpoint that refused it again"
    );
}

/// A proof the daemon bundle does not verify is `-29216
/// CHANNEL_PROOF_MISMATCH` with its advice, and the wallet does not dial
/// that endpoint again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_proof_the_bundle_does_not_verify_is_not_the_daemon_and_is_not_retried() {
    refused_and_not_dialled_again(
        Answer::FalseProof,
        -29216,
        "The daemon proof does not match daemon-bundle-file. Check the endpoint and obtain \
         the bundle from your node.",
    )
    .await;
}

/// A node that closes after message 1 is `-29217 CHANNEL_UNRECOGNISED`,
/// with the bundle, network and channel-version advice, and the wallet does
/// not dial it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_close_before_the_proof_is_not_recognised_and_is_not_retried() {
    refused_and_not_dialled_again(
        Answer::Close,
        -29217,
        "The node closed before sending its proof. Check daemon-bundle-file, the network and \
         the channel version against your node.",
    )
    .await;
}
