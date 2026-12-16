// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The catch-up gate on the wire (`ENGINE_CADENCE_DRIVER.md` §3 leg 7,
//! wallet RPC 0.41.0).
//!
//! The service is held behind: its daemon passes the identity handshake and
//! answers `daemon_status`, and refuses every block, so the sync leg cannot
//! advance. A method that answers from chain state then refuses with the
//! gap, and a daemon that says it is still synchronizing refuses every
//! chain-state call, refresh and rescan as syncing. The progress read
//! answers either way.

use std::sync::Arc;

use axum::body::Body;
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use shekyl_crypto_pq::wallet_envelope::KdfParams;
use shekyl_engine_core::Network;
use shekyl_rpc_transport::fake_owner::{self, FakeOwner};
use shekyl_rpc_types::kinds::{Height, Integer};
use shekyl_rpc_types::method::RpcMethod;
use shekyl_rpc_types::nullable::Nullable;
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

/// The daemon's chain count in these tests: far past the wait bound from a
/// wallet that has scanned nothing.
const DAEMON_COUNT: u64 = 30;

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

/// `daemon_status` at [`DAEMON_COUNT`], synchronized or still syncing.
fn status_reply(synchronized: bool) -> String {
    let newest = DAEMON_COUNT - 1;
    let mut status = json!({
        "height": newest,
        "hash": "b1".repeat(32),
        "target_height": if synchronized { Value::Null } else { json!(newest + 10_000) },
        "synchronized": synchronized,
        "syncing": !synchronized,
        "offline": false,
        "degraded": false,
        "peered": true,
        "writer": {"live": null},
        "protocol_version": 3,
        "difficulty": "0x1",
        "difficulty_cumulative": format!("{DAEMON_COUNT:#x}"),
        "block_spacing": 120,
        "tx_count": 0,
        "block_weight_max": 600_000,
        "block_weight_median": 300_000,
        "time_adjusted": 1_700_000_000_u64,
        "emission": "0",
        "emission_multiplier": 1_000_000,
        "burn": 0,
        "burn_total": "0",
        "stake_share": 0,
        "txpool_count": 0,
        "grant": ["health", "chain"],
    });
    status["hiding"] = json!(false);
    json!({"jsonrpc": "2.0", "id": 0, "result": status}).to_string()
}

/// A daemon that answers the handshake and `daemon_status`, and refuses
/// everything else, blocks included: the leg cannot scan.
fn held_daemon(synchronized: bool) -> FakeOwner {
    let version = version_reply();
    let status = status_reply(synchronized);
    let refused = json!({"jsonrpc": "2.0", "id": 0, "error": {
        "code": -32601, "message": "not served by this fake"
    }})
    .to_string();
    let asks = |name: &str| format!("\"method\":\"{name}\"");
    let (version_call, status_call) = (
        asks(<wire::Version as RpcMethod>::NAME),
        asks(<wire::DaemonStatus as RpcMethod>::NAME),
    );
    FakeOwner::serve(SERVED, move |request| {
        let request = String::from_utf8_lossy(&request.body);
        let reply = if request.contains(&version_call) {
            &version
        } else if request.contains(&status_call) {
            &status
        } else {
            &refused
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

/// A new wallet on a service whose daemon is `node`.
async fn opened(dir: &TempDir, node: &FakeOwner) -> Arc<AppState> {
    let state = state(dir, node);
    let created = rpc(
        state.clone(),
        "create_wallet",
        json!({ "name": "held", "password": "pw" }),
    )
    .await;
    assert!(
        created.get("error").is_none(),
        "create_wallet failed: {}",
        created["error"]
    );
    state
}

/// A service held behind answers a chain-state call with the gap: the
/// wallet's count, the daemon's and how many blocks lie between, in
/// `get_height`'s names. It does not wait for a pass that cannot come.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_held_behind_refuses_with_the_gap() {
    let dir = TempDir::new().expect("tempdir");
    let node = held_daemon(true);
    let state = opened(&dir, &node).await;

    for method in ["get_balance", "get_transfers", "staking_info"] {
        let reply = rpc(state.clone(), method, json!({})).await;
        let error = &reply["error"];
        assert_eq!(error["code"], -29228, "{method}: {reply}");
        assert_eq!(
            error["data"],
            json!({
                "wallet_height": 0,
                "daemon_height": DAEMON_COUNT,
                "blocks_behind": DAEMON_COUNT,
            }),
            "{method}: {reply}"
        );
        assert!(
            error["message"]
                .as_str()
                .is_some_and(|m| m.starts_with("syncing: 30 blocks behind")),
            "{method}: {reply}"
        );
    }

    // The progress read is never gated: it answers while the wallet is
    // behind, with the wallet's own count.
    let height = rpc(state, "get_height", json!({})).await;
    assert!(height.get("error").is_none(), "{height}");
    assert_eq!(height["result"]["wallet_height"], 0, "{height}");
}

/// A daemon still synchronizing has no tip: every chain-state call, refresh
/// and rescan refuses as syncing, with no data, and nothing is reset.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_syncing_daemon_refuses_chain_state_refresh_and_rescan() {
    let dir = TempDir::new().expect("tempdir");
    let node = held_daemon(false);
    let state = opened(&dir, &node).await;

    for method in ["get_balance", "refresh", "rescan_blockchain"] {
        let reply = rpc(state.clone(), method, json!({})).await;
        let error = &reply["error"];
        assert_eq!(error["code"], -29229, "{method}: {reply}");
        assert!(error.get("data").is_none(), "{method}: {reply}");
    }
}
