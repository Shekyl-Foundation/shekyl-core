// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The catch-up gate on the wire (`ENGINE_CADENCE_DRIVER.md` §3 leg 7,
//! wallet RPC 0.41.0).
//!
//! The service is held behind: its daemon passes the identity handshake and
//! answers `daemon_status`, and holds every block read open, so the sync
//! leg's pass neither ends nor fails. Every method the contract marks
//! `gate: AT_TIP` then refuses with the gap. A daemon that refuses every
//! block instead fails the leg's passes, and the same methods answer that
//! failure. A daemon that says it is still synchronizing refuses every
//! chain-state call, refresh and rescan as syncing, and an unreachable one
//! refuses as unreachable. The progress read answers throughout.

use std::sync::Arc;

use axum::body::Body;
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use shekyl_crypto_pq::wallet_envelope::KdfParams;
use shekyl_engine_core::Network;
use shekyl_rpc_transport::fake_owner::{ChainState, FakeOwner};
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

/// A synchronized daemon holding [`DAEMON_COUNT`] blocks whose block reads
/// never return: the leg's pass stays in flight.
fn stalling_daemon() -> FakeOwner {
    FakeOwner::stalling(SERVED, DAEMON_COUNT)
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
    let node = stalling_daemon();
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

/// A service whose scans fail answers a chain-state call with the failure,
/// `refresh`'s own code for it, and not as behind: the wallet is not
/// gaining, so waiting does not help. The progress read still answers. Red
/// edit: answer `Behind` in the gate whatever the leg's state.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_whose_scans_fail_answers_the_failure() {
    let dir = TempDir::new().expect("tempdir");
    let node = FakeOwner::holding(SERVED, DAEMON_COUNT, ChainState::Synchronized);
    let state = opened(&dir, &node).await;

    // The refresh waits on a pass, so from its reply on one has failed.
    let refresh = rpc(state.clone(), "refresh", json!({})).await;
    let failure = refresh["error"]["code"]
        .as_i64()
        .unwrap_or_else(|| panic!("the pass fails: {refresh}"));
    assert_ne!(failure, -29228, "{refresh}");
    for method in ["get_balance", "get_transfers", "staking_info"] {
        let reply = rpc(state.clone(), method, json!({})).await;
        assert_eq!(reply["error"]["code"], failure, "{method}: {reply}");
    }
    let height = rpc(state, "get_height", json!({})).await;
    assert_eq!(height["result"]["daemon_height"], DAEMON_COUNT, "{height}");
}

/// `create_wallet` starts a new wallet a finality window below the daemon's
/// height, says so in its reply, and keeps it; a chain shorter than the
/// window, or no daemon, starts it at genesis. A daemon still synchronizing
/// serves: its height is a lower bound here, never the tip. Red edit:
/// create with a restore height of 0.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_created_wallet_starts_a_finality_window_below_the_daemon() {
    const PAST_WINDOW: u64 = 30;
    let long = shekyl_curve_tree::FINALITY_DEPTH_BLOCKS + PAST_WINDOW;
    for (what, node, floor) in [
        (
            "a synchronized daemon",
            FakeOwner::holding(SERVED, long, ChainState::Synchronized),
            PAST_WINDOW,
        ),
        (
            "a syncing daemon",
            FakeOwner::holding(SERVED, long, ChainState::Syncing),
            PAST_WINDOW,
        ),
        (
            "a short chain",
            FakeOwner::holding(SERVED, DAEMON_COUNT, ChainState::Synchronized),
            0,
        ),
        ("no daemon", FakeOwner::absent(SERVED), 0),
    ] {
        let dir = TempDir::new().expect("tempdir");
        let state = state(&dir, &node);
        let created = rpc(
            state.clone(),
            "create_wallet",
            json!({ "name": "new", "password": "pw" }),
        )
        .await;
        assert!(
            created.get("error").is_none(),
            "{what}: {}",
            created["error"]
        );
        assert_eq!(created["result"]["restore_height"], floor, "{what}");
        let info = rpc(state, "get_wallet_info", json!({})).await;
        assert_eq!(info["result"]["restore_height"], floor, "{what}: {info}");
    }
}

/// A daemon still synchronizing has no tip: every chain-state call, refresh
/// and rescan refuses as syncing, with no data, and nothing is reset.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_syncing_daemon_refuses_chain_state_refresh_and_rescan() {
    let dir = TempDir::new().expect("tempdir");
    let node = FakeOwner::holding(SERVED, DAEMON_COUNT, ChainState::Syncing);
    let state = opened(&dir, &node).await;

    for method in ["get_balance", "refresh", "rescan_blockchain"] {
        let reply = rpc(state.clone(), method, json!({})).await;
        let error = &reply["error"];
        assert_eq!(error["code"], -29229, "{method}: {reply}");
        assert!(error.get("data").is_none(), "{method}: {reply}");
    }
}

/// Valid params for each method the contract marks `gate: AT_TIP`, so the
/// call gets past its own params check to the gate. A gated row with no
/// entry here fails the test rather than going unchecked.
fn gated_call(method: &str, address: &str) -> Option<Value> {
    let hash = "de".repeat(32);
    Some(match method {
        "get_balance" | "get_transfers" | "get_staked_balance" | "get_staked_outputs"
        | "staking_info" | "unstake" | "collect_unstaked" | "get_reserve_proof" => json!({}),
        "get_transfer_by_id" => json!({ "id": format!("{hash}:0") }),
        "build_pending_tx" => json!({
            "recipients": [{ "address": address, "amount": "1" }],
            "priority": "standard",
        }),
        "stake_quote" | "stake_confirm" => json!({ "amount": "1" }),
        "stake" => json!({ "amount": "1", "password": "pw" }),
        "get_tx_proof" => json!({ "txid": hash, "address": address }),
        _ => return None,
    })
}

/// The methods the contract's method registry marks `gate: AT_TIP`.
fn contract_gated_methods() -> Vec<String> {
    let contract = include_str!("../../../docs/api/wallet_rpc.yaml");
    let start = contract
        .find("\nx-shekyl-method-registry:\n")
        .expect("the contract declares its method registry");
    let gated: Vec<String> = contract[start + 1..]
        .lines()
        .skip(1)
        .take_while(|line| line.starts_with("  "))
        .filter_map(|line| {
            let (name, row) = line.trim().split_once(": ")?;
            (row == "{ status: SPECIFIED, gate: AT_TIP }").then(|| name.to_owned())
        })
        .collect();
    assert!(gated.len() > 10, "the parse found the registry: {gated:?}");
    gated
}

/// Every method the contract gates is gated on the wire: each, called with
/// valid params on a service held behind, refuses with the gap. This holds
/// the handlers to the contract's column, the half a table test cannot see.
/// Red edit: drop a gated handler's `at_tip.reached()`; its method answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_gated_method_refuses_while_the_wallet_is_behind() {
    let dir = TempDir::new().expect("tempdir");
    let node = stalling_daemon();
    let state = opened(&dir, &node).await;
    let address = rpc(state.clone(), "get_primary_address", json!({})).await;
    let address = address["result"]["address"]
        .as_str()
        .expect("the wallet's address")
        .to_owned();

    for method in contract_gated_methods() {
        let params = gated_call(&method, &address)
            .unwrap_or_else(|| panic!("{method}: no valid params here for a gated method"));
        let reply = rpc(state.clone(), &method, params).await;
        assert_eq!(reply["error"]["code"], -29228, "{method}: {reply}");
    }
}

/// An address that cannot be paid or proved to is the request's own fault,
/// refused as one whatever the wallet's state: on a service held behind,
/// a send or a proof to it answers its address class (`-29137
/// ADDRESS_DAMAGED` here), not the gap. Red edit: check
/// the address after the gate in `build_pending_tx` or `get_tx_proof`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bad_address_is_refused_before_the_gate() {
    let dir = TempDir::new().expect("tempdir");
    let node = stalling_daemon();
    let state = opened(&dir, &node).await;

    for method in ["build_pending_tx", "get_tx_proof"] {
        let params = gated_call(method, "not-an-address").expect("a gated method");
        let reply = rpc(state.clone(), method, params).await;
        assert_eq!(reply["error"]["code"], -29137, "{method}: {reply}");
    }
}

/// An unreachable daemon has no tip: a chain-state call refuses as
/// unreachable (`-29201`), and what the wallet holds itself still answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreachable_daemon_refuses_chain_state_calls() {
    let dir = TempDir::new().expect("tempdir");
    let node = FakeOwner::absent(SERVED);
    let state = opened(&dir, &node).await;

    for method in ["get_balance", "get_transfers", "staking_info"] {
        let reply = rpc(state.clone(), method, json!({})).await;
        assert_eq!(reply["error"]["code"], -29201, "{method}: {reply}");
    }
    let address = rpc(state, "get_primary_address", json!({})).await;
    assert!(address.get("error").is_none(), "{address}");
}
