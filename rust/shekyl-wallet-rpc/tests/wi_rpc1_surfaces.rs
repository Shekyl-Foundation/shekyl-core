// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! HTTP-level conformance tests for the WI-RPC-1 surfaces: receiving
//! (payment requests / URIs), fee estimates, and staking reads.
//!
//! These exercise the full dispatch + JSON wire shape per family (one seeded
//! wallet, unreachable daemon). They bite against dispatch wiring, param
//! validation, and wire-shape drift; they do NOT re-verify the Engine-side
//! aggregation semantics (the `staking_read` / `tx_fee_model` unit KATs and
//! the `attribution.rs` reorg-rewind tests cover those).

use std::sync::Arc;

use axum::body::Body;
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use shekyl_crypto_pq::wallet_envelope::KdfParams;
use shekyl_engine_core::Network;
use shekyl_wallet_rpc::auth::AuthConfig;
use shekyl_wallet_rpc::server::{build_router, AppState};
use shekyl_wallet_rpc::tenant::TenantState;
use tempfile::TempDir;
use tokio::sync::Notify;

/// Fast Argon2id for tests (matches engine-core lifecycle tests).
fn test_kdf() -> KdfParams {
    KdfParams {
        m_log2: 0x08,
        t: 1,
        p: 1,
    }
}

fn state(dir: &TempDir) -> Arc<AppState> {
    state_on(
        dir,
        &shekyl_rpc_transport::fake_owner::FakeOwner::absent(Network::Stagenet),
    )
}

/// The daemon's chain for the tests whose wallet answers at its tip.
const NODE_COUNT: u64 = 30;

/// A service on `node`.
fn state_on(dir: &TempDir, node: &shekyl_rpc_transport::fake_owner::FakeOwner) -> Arc<AppState> {
    Arc::new(AppState {
        tenants: tokio::sync::Mutex::new(TenantState::new(
            dir.path().to_path_buf(),
            Network::Stagenet,
            node.daemon(),
            shekyl_wallet_rpc::server::ServingOptions::new(
                shekyl_wallet_rpc::server::TorFile::discover(),
                shekyl_wallet_rpc::server::ServeSocketPlace::Session,
            ),
        )),
        auth: Arc::new(AuthConfig::Disabled),
        kdf: test_kdf(),
        shutdown: Arc::new(Notify::new()),
        closed: Arc::new(Notify::new()),
    })
}

async fn rpc(state: Arc<AppState>, method: &str, params: Value) -> Value {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let app = build_router(state);
    let req = Request::builder()
        .method("POST")
        .uri("/json_rpc")
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let response = tower::ServiceExt::oneshot(app, req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

async fn create_wallet(state: &Arc<AppState>, name: &str) {
    let created = rpc(
        state.clone(),
        "create_wallet",
        json!({ "name": name, "password": "pw" }),
    )
    .await;
    assert!(created.get("error").is_none(), "create_wallet failed");
}

/// A new wallet named `name`, open, with nothing below its birthday at the
/// daemon's tip, so the catch-up gate passes at once: restored at
/// [`NODE_COUNT`] from the seed of a second wallet, created and closed.
async fn wallet_at_the_tip(state: &Arc<AppState>, name: &str) {
    let created = rpc(
        state.clone(),
        "create_wallet",
        json!({ "name": format!("{name}-seed"), "password": "pw" }),
    )
    .await;
    let mnemonic = created["result"]["mnemonic"]
        .as_str()
        .expect("a stagenet create returns its mnemonic")
        .to_owned();
    let closed = rpc(state.clone(), "close_wallet", json!({})).await;
    assert!(
        closed.get("error").is_none(),
        "close_wallet failed: {closed}"
    );
    let restored = rpc(
        state.clone(),
        "restore_wallet",
        json!({
            "name": name,
            "password": "pw",
            "mnemonic": mnemonic,
            "restore_height": NODE_COUNT,
        }),
    )
    .await;
    assert!(
        restored.get("error").is_none(),
        "restore_wallet failed: {}",
        restored["error"]
    );
}

/// One `rid` past the u48 wire ceiling (`2^48`).
const RID_OVERSIZE: u64 = 1 << 48;

// ---------------------------------------------------------------------------
// Receiving
// ---------------------------------------------------------------------------

/// A created payment request round-trips through `list_payment_requests`,
/// its composed URI parses back to the same `rid`/amount/label, and the
/// request survives a close/reopen cycle (persists via the normal ledger
/// save path — pin 3's persistence half; the reorg-rewind half lives in
/// `attribution.rs` and gains no new path from the RPC).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn payment_request_create_list_uri_round_trip_and_persistence() {
    let dir = TempDir::new().expect("tempdir");
    let state = state(&dir);
    create_wallet(&state, "recv").await;

    let created = rpc(
        state.clone(),
        "create_payment_request",
        json!({ "label": "invoice-7", "amount": "12345", "expiry": 2_000_000_000 }),
    )
    .await;
    assert!(created.get("error").is_none(), "{created}");
    let id = created["result"]["id"].as_str().expect("id").to_owned();
    let uri = created["result"]["uri"].as_str().expect("uri").to_owned();
    assert!(!id.is_empty() && id != "0", "rid must be non-zero: {id}");

    // The composed URI parses back to the stored request's fields (rid
    // cannot drift from bookkeeping — it was composed via format_request_uri).
    let parsed = rpc(state.clone(), "parse_uri", json!({ "uri": uri })).await;
    assert!(parsed.get("error").is_none(), "{parsed}");
    assert_eq!(parsed["result"]["rid"], id);
    assert_eq!(parsed["result"]["amount"], "12345");
    assert_eq!(parsed["result"]["label"], "invoice-7");
    assert_eq!(parsed["result"]["expiry"], 2_000_000_000);

    // ALL and PENDING contain it; MATCHED does not (nothing paid it).
    for filter in ["all", "pending"] {
        let listed = rpc(
            state.clone(),
            "list_payment_requests",
            json!({ "filter": filter }),
        )
        .await;
        assert!(listed.get("error").is_none(), "{listed}");
        let reqs = listed["result"]["payment_requests"].as_array().unwrap();
        assert_eq!(reqs.len(), 1, "filter={filter}: {listed}");
        assert_eq!(reqs[0]["id"], id);
        assert_eq!(reqs[0]["amount"], "12345");
        assert_eq!(reqs[0]["label"], "invoice-7");
        assert_eq!(reqs[0]["state"], "pending");
        assert!(reqs[0]["matched_tx_hash"].is_null());
    }
    let matched = rpc(
        state.clone(),
        "list_payment_requests",
        json!({ "filter": "matched" }),
    )
    .await;
    assert_eq!(
        matched["result"]["payment_requests"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // Unknown filter is a params error, not silently ALL.
    let bad = rpc(
        state.clone(),
        "list_payment_requests",
        json!({ "filter": "PAID" }),
    )
    .await;
    assert_eq!(bad["error"]["code"], -32602, "{bad}");

    // Persistence: close, reopen, and the request is still there.
    let closed = rpc(state.clone(), "close_wallet", json!({})).await;
    assert!(closed.get("error").is_none(), "{closed}");
    let opened = rpc(
        state.clone(),
        "open_wallet",
        json!({ "name": "recv", "password": "pw" }),
    )
    .await;
    assert!(opened.get("error").is_none(), "{opened}");
    let listed = rpc(state.clone(), "list_payment_requests", json!({})).await;
    let reqs = listed["result"]["payment_requests"].as_array().unwrap();
    assert_eq!(reqs.len(), 1, "request lost across reopen: {listed}");
    assert_eq!(reqs[0]["id"], id);
}

/// The longest label makes a request and a link, and the link reads back.
/// One character more is refused by both methods, records nothing, and is
/// not echoed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_label_at_its_bound_reads_back_and_one_over_is_refused() {
    let dir = TempDir::new().expect("tempdir");
    let state = state(&dir);
    create_wallet(&state, "recv").await;

    // The widest character, so the link is the longest a label can make.
    let at = char::MAX
        .to_string()
        .repeat(shekyl_engine_state::PAYMENT_REQUEST_LABEL_MAX_CHARS);
    let over = format!("{at}x");

    for (method, params) in [
        (
            "create_payment_request",
            json!({ "label": at, "amount": "1" }),
        ),
        ("make_uri", json!({ "label": at })),
    ] {
        let made = rpc(state.clone(), method, params).await;
        let uri = made["result"]["uri"]
            .as_str()
            .unwrap_or_else(|| panic!("{method}: {made}"));
        let parsed = rpc(state.clone(), "parse_uri", json!({ "uri": uri })).await;
        assert_eq!(parsed["result"]["label"], at, "{method}");
    }
    for (method, params) in [
        (
            "create_payment_request",
            json!({ "label": over, "amount": "1" }),
        ),
        ("make_uri", json!({ "label": over })),
    ] {
        let refused = rpc(state.clone(), method, params).await;
        assert_eq!(refused["error"]["code"], -32602, "{method}: {refused}");
        let words = refused["error"]["message"].as_str().expect("a message");
        assert!(
            words.contains("256-character maximum (257 characters)"),
            "{method}: {words}"
        );
        assert!(!words.contains(char::MAX), "{method} echoed the label");
    }
    let listed = rpc(state.clone(), "list_payment_requests", json!({})).await;
    assert_eq!(
        listed["result"]["payment_requests"]
            .as_array()
            .expect("a list")
            .len(),
        1,
        "a refused request records nothing"
    );
}

/// Height-shaped expiry integers are refused at the minting edge (RTN-6),
/// the same floor the CLI `--expiry` flag uses.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_payment_request_refuses_height_shaped_expiry() {
    let dir = TempDir::new().expect("tempdir");
    let state = state(&dir);
    create_wallet(&state, "recv").await;

    let created = rpc(
        state.clone(),
        "create_payment_request",
        json!({ "label": "invoice-height", "amount": "1", "expiry": 9_000 }),
    )
    .await;
    assert_eq!(created["error"]["code"], -32602, "{created}");
}

/// `make_uri` ↔ `parse_uri` round-trip with an explicit address (no open
/// wallet needed), and the `rid` wire bounds: zero and >u48 are rejected as
/// invalid params, never silently dropped or clamped.
#[tokio::test]
async fn make_uri_parse_uri_round_trip_and_rid_bounds() {
    let dir = TempDir::new().expect("tempdir");
    let state = state(&dir);

    let made = rpc(
        state.clone(),
        "make_uri",
        json!({
            "address": "shekylstubaddress1",
            "amount": "777",
            "label": "till 4",
            "rid": "281474976710655", // u48::MAX — largest wire-valid rid
            "expiry": 2_000_000_000
        }),
    )
    .await;
    assert!(made.get("error").is_none(), "{made}");
    let uri = made["result"]["uri"].as_str().expect("uri");

    let parsed = rpc(state.clone(), "parse_uri", json!({ "uri": uri })).await;
    assert!(parsed.get("error").is_none(), "{parsed}");
    assert_eq!(parsed["result"]["address"], "shekylstubaddress1");
    assert_eq!(parsed["result"]["amount"], "777");
    assert_eq!(parsed["result"]["label"], "till 4");
    assert_eq!(parsed["result"]["rid"], "281474976710655");
    assert_eq!(parsed["result"]["expiry"], 2_000_000_000);

    // rid == 0 → invalid params.
    let zero = rpc(
        state.clone(),
        "make_uri",
        json!({ "address": "a", "rid": "0" }),
    )
    .await;
    assert_eq!(zero["error"]["code"], -32602, "{zero}");

    // rid > u48::MAX → invalid params.
    let oversize = rpc(
        state.clone(),
        "make_uri",
        json!({ "address": "a", "rid": RID_OVERSIZE.to_string() }),
    )
    .await;
    assert_eq!(oversize["error"]["code"], -32602, "{oversize}");

    // Garbage URI → invalid params.
    let garbage = rpc(state.clone(), "parse_uri", json!({ "uri": "http://x" })).await;
    assert_eq!(garbage["error"]["code"], -32602, "{garbage}");

    // Whitespace in a provided address → invalid params, never embedded
    // into the composed URI (padding and internal whitespace alike).
    for bad_address in [" shekylstubaddress1", "shekyl stub", "\taddr\n", "  "] {
        let ws = rpc(state.clone(), "make_uri", json!({ "address": bad_address })).await;
        assert_eq!(ws["error"]["code"], -32602, "{bad_address:?}: {ws}");
    }

    // Receiving methods that need the engine refuse without an open wallet.
    let no_wallet = rpc(
        state,
        "create_payment_request",
        json!({ "label": "x", "amount": "1" }),
    )
    .await;
    assert_eq!(no_wallet["error"]["code"], -29001, "{no_wallet}");
}

// ---------------------------------------------------------------------------
// Fees
// ---------------------------------------------------------------------------

/// `estimate_tx_size_and_weight` is offline-capable (tree-depth fallback),
/// returns a plausible size/weight pair (weight ≥ size — the clawback is
/// non-negative), and rejects out-of-range counts. With the daemon
/// unreachable, `get_default_fee_priority` fails as `-29102` — the same code
/// the build path uses for a failed fee snapshot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fee_estimate_shape_bounds_and_daemon_failure() {
    let dir = TempDir::new().expect("tempdir");
    let state = state(&dir);
    create_wallet(&state, "fees").await;

    let est = rpc(
        state.clone(),
        "estimate_tx_size_and_weight",
        json!({ "n_inputs": 2, "n_outputs": 2 }),
    )
    .await;
    assert!(est.get("error").is_none(), "{est}");
    let size = est["result"]["size"].as_i64().expect("size");
    let weight = est["result"]["weight"].as_i64().expect("weight");
    let depth = est["result"]["tree_depth"].as_i64().expect("tree_depth");
    assert!(size > 0, "{est}");
    assert!(weight >= size, "{est}");
    assert!(depth >= 1, "{est}");

    // Zero inputs is not a valid tx shape → invalid params, not a clamp.
    let zero_in = rpc(
        state.clone(),
        "estimate_tx_size_and_weight",
        json!({ "n_inputs": 0, "n_outputs": 2 }),
    )
    .await;
    assert_eq!(zero_in["error"]["code"], -32602, "{zero_in}");

    // Oversize output count → invalid params.
    let oversize_out = rpc(
        state.clone(),
        "estimate_tx_size_and_weight",
        json!({ "n_inputs": 1, "n_outputs": 10_000 }),
    )
    .await;
    assert_eq!(oversize_out["error"]["code"], -32602, "{oversize_out}");

    // A single output is below the contract minimum (a valid transfer always
    // carries a payment/change pair, `n_outputs >= 2`) → invalid params, not a
    // silent estimate for an unbuildable shape.
    let one_out = rpc(
        state.clone(),
        "estimate_tx_size_and_weight",
        json!({ "n_inputs": 2, "n_outputs": 1 }),
    )
    .await;
    assert_eq!(one_out["error"]["code"], -32602, "{one_out}");

    // Unreachable daemon → fee snapshot fails → -29102.
    let quote = rpc(state, "get_default_fee_priority", json!({})).await;
    assert_eq!(quote["error"]["code"], -29102, "{quote}");
}

// ---------------------------------------------------------------------------
// Staking reads
// ---------------------------------------------------------------------------

/// A fresh non-staker wallet at the daemon's tip reads as all-zero staked
/// balance, an empty staked-output list, staking disabled, and no P-scan
/// frontier. The daemon serves no block: past the catch-up gate's tip read,
/// the reads are the wallet's own. (With the daemon unreachable they refuse
/// as chain-state calls do: `http_catch_up_gate.rs`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn staking_reads_on_fresh_wallet_at_the_tip_are_zero() {
    let dir = TempDir::new().expect("tempdir");
    let node = shekyl_rpc_transport::fake_owner::FakeOwner::holding(
        Network::Stagenet,
        NODE_COUNT,
        shekyl_rpc_transport::fake_owner::ChainState::Synchronized,
    );
    let state = state_on(&dir, &node);
    wallet_at_the_tip(&state, "staker0").await;

    let bal = rpc(state.clone(), "get_staked_balance", json!({})).await;
    assert!(bal.get("error").is_none(), "{bal}");
    assert_eq!(bal["result"]["bonded_principal_confirmed"], "0");
    assert_eq!(bal["result"]["bonded_principal_pending"], "0");
    assert_eq!(bal["result"]["rewards_received_unspent"], "0");

    let outs = rpc(state.clone(), "get_staked_outputs", json!({})).await;
    assert!(outs.get("error").is_none(), "{outs}");
    assert_eq!(
        outs["result"]["staked_outputs"].as_array().unwrap().len(),
        0
    );

    let info = rpc(state.clone(), "staking_info", json!({})).await;
    assert!(info.get("error").is_none(), "{info}");
    assert_eq!(info["result"]["staking_enabled"], false);
    assert_eq!(info["result"]["staked_output_count"], 0);
    // Every field is present, its absence-free form (rule 43): "never
    // scanned" is a `null` member, "nothing in flight" an empty list.
    let result = info["result"].as_object().expect("object");
    assert!(
        result.get("pscan_synced_height") == Some(&Value::Null),
        "{info}"
    );
    assert_eq!(result.get("recovery_pending_reopen"), Some(&json!(false)));
    assert_eq!(result.get("in_flight"), Some(&json!([])));
    assert!(result.get("posture") == Some(&Value::Null), "{info}");
    assert!(
        result.get("serving_priority_not_lowered") == Some(&Value::Null),
        "{info}"
    );
    // The detailed level (STS-Q8): no host is up, so no cut totals.
    assert!(result.get("serving_cuts") == Some(&Value::Null), "{info}");
    assert_eq!(result.get("outcomes"), Some(&json!([])));
    let typed: shekyl_wallet_rpc::types::StakingInfoDetailResult =
        serde_json::from_value(info["result"].clone()).expect("the reply decodes as its type");
    assert!(typed.staking.in_flight.is_empty() && typed.staking.outcomes.is_empty());
    assert_eq!(typed.detail.serving_cuts, shekyl_rpc_types::Nullable::NULL);

    // A fresh wallet has no endings, so there is nothing to clear.
    let ack = rpc(
        state.clone(),
        "acknowledge_staking_outcome",
        json!({"kind": "stake", "through_height": 100}),
    )
    .await;
    assert_eq!(ack["result"], json!({"cleared": 0}), "{ack}");
    // No slot, no unknown kind, and the height is required (WR-Q5).
    for params in [
        json!({"kind": "stake", "through_height": 100, "p_slot": 0}),
        json!({"kind": "bond", "through_height": 100}),
        json!({"kind": "stake"}),
        json!({}),
    ] {
        let r = rpc(state.clone(), "acknowledge_staking_outcome", params.clone()).await;
        assert_eq!(r["error"]["code"], -32602, "{params}: {r}");
    }

    // All three refuse without an open wallet.
    let _ = rpc(state.clone(), "close_wallet", json!({})).await;
    for (method, params) in [
        ("get_staked_balance", json!({})),
        ("get_staked_outputs", json!({})),
        ("staking_info", json!({})),
        (
            "acknowledge_staking_outcome",
            json!({"kind": "claim", "through_height": 100}),
        ),
    ] {
        let r = rpc(state.clone(), method, params).await;
        assert_eq!(r["error"]["code"], -29001, "{method}: {r}");
    }
}
