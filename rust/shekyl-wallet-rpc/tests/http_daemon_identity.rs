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

use std::sync::Arc;

use axum::body::Body;
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use shekyl_crypto_pq::wallet_envelope::KdfParams;
use shekyl_engine_core::Network;
use shekyl_rpc_transport::fake_owner::{self, FakeOwner};
use shekyl_rpc_types::kinds::{Height, Integer};
use shekyl_rpc_types::nullable::Nullable;
use shekyl_rpc_types::wire::chain::Version;
use shekyl_rpc_types::{
    genesis_hash_for, HashHex, CONSENSUS_CONSTANTS_DIGEST_HASH, CORE_RPC_VERSION,
};
use shekyl_wallet_rpc::auth::AuthConfig;
use shekyl_wallet_rpc::server::{build_router, AppState};
use shekyl_wallet_rpc::tenant::TenantState;
use tempfile::TempDir;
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

fn state(dir: &TempDir, node: &FakeOwner) -> Arc<AppState> {
    Arc::new(AppState {
        tenants: tokio::sync::Mutex::new(TenantState::new(
            dir.path().to_path_buf(),
            SERVED,
            node.daemon(),
            shekyl_wallet_rpc::server::TorFile::discover(),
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

/// Create a wallet (which does not contact the daemon), then refresh
/// against `node` and return the refusal.
async fn refresh_error(node: &FakeOwner) -> Value {
    let dir = TempDir::new().expect("tempdir");
    let state = state(&dir, node);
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
    let refreshed = rpc(state, "refresh", json!({})).await;
    refreshed
        .get("error")
        .cloned()
        .unwrap_or_else(|| panic!("refresh against this daemon must be refused: {refreshed}"))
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
