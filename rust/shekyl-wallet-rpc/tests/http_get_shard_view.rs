// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `get_shard_view` (SV-D) over the router: the wallet forwards `shard_id`
//! to its daemon's `shard_fetch`, returns the aggregate in the contract's
//! names, and keeps each daemon refusal on its own wallet code — still
//! open, could not be retrieved, not offered — so a viewer shows a state
//! and never an empty picture.
//!
//! Driven end to end: a real `DaemonClient` (identity handshake included)
//! over this computer's owner leg against a daemon that answers `version` from the
//! real reply type and `shard_fetch` as the case dictates.

use std::sync::Arc;

use axum::body::Body;
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use shekyl_crypto_pq::wallet_envelope::KdfParams;
use shekyl_engine_core::Network;
use shekyl_rpc_transport::fake_owner::{self, FakeOwner};
use shekyl_rpc_types::kinds::{Count, Duration, Height, Integer, Size};
use shekyl_rpc_types::method::RpcMethod;
use shekyl_rpc_types::nullable::Nullable;
use shekyl_rpc_types::shard_refusal::{AttemptOutcome, FetchFailed, ShardRefusal};
use shekyl_rpc_types::wire;
use shekyl_rpc_types::{
    genesis_hash_for, HashHex, CONSENSUS_CONSTANTS_DIGEST_HASH, CORE_RPC_VERSION,
};
use shekyl_wallet_rpc::auth::AuthConfig;
use shekyl_wallet_rpc::server::{build_router, AppState};
use shekyl_wallet_rpc::tenant::TenantState;
use tempfile::TempDir;
use tokio::sync::Notify;
use tower::ServiceExt;

const SERVED: Network = Network::Stagenet;

fn version_reply() -> String {
    let reply = wire::chain::Version {
        version: Integer(u64::from(CORE_RPC_VERSION)),
        tagged: false,
        height: Height(0),
        target_height: Nullable(None),
        consensus_digest: CONSENSUS_CONSTANTS_DIGEST_HASH,
        network: SERVED,
        genesis: HashHex::from_bytes(genesis_hash_for(SERVED)),
    };
    json!({"jsonrpc": "2.0", "id": "0", "result": reply}).to_string()
}

/// A daemon on this computer that passes the identity handshake and
/// answers `shard_fetch` with `shard_reply` (a full JSON-RPC envelope).
fn fake_daemon(shard_reply: String) -> FakeOwner {
    let version = version_reply();
    let other = json!({"jsonrpc": "2.0", "id": 0, "error": {
        "code": -32601, "message": "not served by this fake"
    }})
    .to_string();
    let asks = |name: &str| format!("\"method\":\"{name}\"");
    let (version_call, shard_call) = (
        asks(<wire::Version as RpcMethod>::NAME),
        asks(<wire::ShardFetch as RpcMethod>::NAME),
    );
    FakeOwner::serve(SERVED, move |request| {
        let request = String::from_utf8_lossy(&request.body);
        // Anything else the wallet asks in the background (an opened
        // wallet's own reads) is refused, not served: this daemon is only
        // here to answer the view.
        let reply = if request.contains(&version_call) {
            &version
        } else if request.contains(&shard_call) {
            &shard_reply
        } else {
            &other
        };
        fake_owner::ok_json(reply.as_bytes())
    })
}

fn state(dir: &TempDir, node: &FakeOwner) -> Arc<AppState> {
    Arc::new(AppState {
        tenants: tokio::sync::Mutex::new(TenantState::new(
            dir.path().to_path_buf(),
            SERVED,
            node.daemon(),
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

/// Create a wallet (no daemon contact), then ask for shard 7's view.
async fn shard_view(node: &FakeOwner) -> Value {
    let dir = TempDir::new().expect("tempdir");
    let state = state(&dir, node);
    let created = rpc(
        state.clone(),
        "create_wallet",
        json!({ "name": "viewer", "password": "pw" }),
    )
    .await;
    assert!(
        created.get("error").is_none(),
        "create_wallet failed: {}",
        created["error"]
    );
    rpc(state, "get_shard_view", json!({ "shard_id": 7 })).await
}

/// The refusal the daemon's method sends.
fn by_method(refusal: &ShardRefusal) -> String {
    let message = refusal.message();
    json!({"jsonrpc": "2.0", "id": 0, "error": {
        "code": shekyl_rpc_types::errors::ErrorClass::RefusedByMethod.code(),
        "message": message,
        "data": refusal.diagnostic(),
    }})
    .to_string()
}

/// A refusal of `class` carrying the dotted `code` (RW-Q3).
fn refusal(class: shekyl_rpc_types::errors::ErrorClass, code: &str, message: &str) -> String {
    json!({"jsonrpc": "2.0", "id": 0, "error": {
        "code": class.code(),
        "message": message,
        "data": {"code": code, "parameter": {}, "message": message},
    }})
    .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_served_shard_is_the_daemons_aggregate_in_the_contracts_names() {
    let daemon_answer = wire::archival::ShardView {
        id: Integer(7),
        hash: HashHex::from_bytes([0x5a; 32]),
        size: Size(4_000_000),
        block_count: Count(33),
        tx_count: Count(1_200),
        output_count: Count(2_433),
        coinbase_output_count: Count(33),
        duration: Duration(3_900),
        closing_height: Height(20_481),
    };
    let reply = shard_view(&fake_daemon(
        json!({"jsonrpc": "2.0", "id": 0, "result": daemon_answer}).to_string(),
    ))
    .await;
    assert!(reply.get("error").is_none(), "{reply}");
    let result = &reply["result"];
    assert_eq!(
        *result,
        json!({
            "shard_id": 7,
            "shard_hash": "5a".repeat(32),
            "archival_len": 4_000_000,
            "block_count": 33,
            "tx_count": 1_200,
            "output_count": 2_433,
            "coinbase_output_count": 33,
            "time_range_seconds": 3_900,
            "close_height": 20_481,
        }),
        "exactly the contract's GetShardViewResult: {result}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_shard_is_still_open_not_a_picture() {
    let reply = shard_view(&fake_daemon(by_method(&ShardRefusal::Open {
        id: 7,
        open: 7,
        remaining: Some(1_000),
    })))
    .await;
    let error = &reply["error"];
    assert_eq!(error["code"], -29534, "{reply}");
    assert!(
        error["message"]
            .as_str()
            .is_some_and(|m| m.contains("still open")),
        "{reply}"
    );
}

/// The three states a closed shard can be refused in reach the client as
/// three codes, and the failed fetch with its whole account.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn not_final_no_holder_and_a_failed_fetch_are_three_answers() {
    let unfinal = shard_view(&fake_daemon(by_method(&ShardRefusal::Unfinal {
        id: 7,
        closing_height: Height(868),
        final_height: Height(1_588),
        height: Height(947),
    })))
    .await;
    assert_eq!(unfinal["error"]["code"], -29548, "{unfinal}");
    assert_eq!(unfinal["error"]["data"]["final_height"], 1_588, "{unfinal}");

    let unheld = shard_view(&fake_daemon(by_method(&ShardRefusal::Unheld { id: 7 }))).await;
    assert_eq!(unheld["error"]["code"], -29549, "{unheld}");

    let failed = FetchFailed::new(1, vec![AttemptOutcome::Timeout, AttemptOutcome::Missing])
        .expect("one holder, two attempts");
    let miss = shard_view(&fake_daemon(by_method(&ShardRefusal::Unavailable {
        id: 7,
        failed,
    })))
    .await;
    assert_eq!(miss["error"]["code"], -29535, "{miss}");
    let data = &miss["error"]["data"];
    assert_eq!(data["holders"], 1, "{miss}");
    assert_eq!(data["attempts"], 2, "{miss}");
    assert_eq!(data["outcomes"], json!(["timeout", "missing"]), "{miss}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_outside_the_grant_and_a_skeletonless_store_are_each_not_offered() {
    let restricted = shard_view(&fake_daemon(refusal(
        shekyl_rpc_types::errors::ErrorClass::OutsideTheGrant,
        "grant.outside",
        "outside this connection's grant",
    )))
    .await;
    assert_eq!(restricted["error"]["code"], -29536, "{restricted}");
    assert_eq!(
        restricted["error"]["data"]["cause"], "restricted",
        "{restricted}"
    );

    let tor_off = shard_view(&fake_daemon(by_method(&ShardRefusal::TorOff))).await;
    assert_eq!(tor_off["error"]["code"], -29536, "{tor_off}");
    assert_eq!(tor_off["error"]["data"]["cause"], "tor-off", "{tor_off}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_params_are_exactly_a_shard_id() {
    let dir = TempDir::new().expect("tempdir");
    let state = state(&dir, &FakeOwner::absent(SERVED));
    let missing = rpc(state.clone(), "get_shard_view", json!({})).await;
    assert_eq!(missing["error"]["code"], -32602, "{missing}");
    let extra = rpc(
        state,
        "get_shard_view",
        json!({ "shard_id": 1, "size": 512 }),
    )
    .await;
    assert_eq!(
        extra["error"]["code"], -32602,
        "a render size is never on this wire: {extra}"
    );
}
