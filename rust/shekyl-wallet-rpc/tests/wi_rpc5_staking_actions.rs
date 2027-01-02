// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! HTTP-level conformance tests for the staking actions `unstake` and
//! `collect_unstaked`, for `drain` and `get_drain_balance` being gone, and
//! for `get_balance`'s live staking-field semantics.
//!
//! These exercise the full dispatch + JSON wire shape (one seeded wallet,
//! restored at the tip of a daemon that serves no block: the catch-up gate
//! passes, and nothing past it reaches the daemon). They bite against
//! dispatch wiring, the F-1 `deny_unknown_fields` enforcement, the pinned
//! refusal codes, and wire-shape drift; the Engine-side semantics are the
//! `unstake_facade` unit suite's.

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

/// Fast Argon2id for tests (matches engine-core lifecycle tests).
fn test_kdf() -> KdfParams {
    KdfParams {
        m_log2: 0x08,
        t: 1,
        p: 1,
    }
}

/// The daemon's chain: the wallets here are restored at its tip.
const NODE_COUNT: u64 = 30;

/// A daemon synchronized at [`NODE_COUNT`] blocks that serves no block.
fn node() -> FakeOwner {
    FakeOwner::holding(Network::Stagenet, NODE_COUNT, ChainState::Synchronized)
}

fn state(dir: &TempDir, node: &FakeOwner) -> Arc<AppState> {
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

// ---------------------------------------------------------------------------
// F-1: extra-field rejection is enforcement, not yaml prose
// ---------------------------------------------------------------------------

/// A client steering the exit pair with `fee` / `amount` / `p_slot` is
/// answered `-32602` — the extra key is never silently dropped (the
/// anti-fingerprint pin: a caller must not *believe* it steered an exit it
/// did not). Params parse ahead of the wallet gate, so no wallet is opened.
#[tokio::test]
async fn staking_actions_reject_steering_params_with_invalid_params() {
    let dir = TempDir::new().expect("tempdir");
    let node = node();
    let state = state(&dir, &node);

    for method in ["unstake", "collect_unstaked"] {
        for params in [
            json!({ "fee": "1" }),
            json!({ "amount": "5" }),
            json!({ "p_slot": 0 }),
        ] {
            let r = rpc(state.clone(), method, params.clone()).await;
            assert_eq!(r["error"]["code"], -32602, "{method} {params}: {r}");
        }
        // With no wallet open, well-formed params reach the wallet gate.
        let r = rpc(state.clone(), method, json!({})).await;
        assert_eq!(r["error"]["code"], -29001, "{method}: {r}");
    }
}

/// A serving persona's money does not move by hand (`MARKET_STAKE_ENTRY.md`
/// SL-D13): the drain and its balance read are refused names, whatever their
/// params, and the refusal says how the money does come back.
#[tokio::test]
async fn the_mid_life_drain_is_not_a_method() {
    let dir = TempDir::new().expect("tempdir");
    let node = node();
    let state = state(&dir, &node);

    for (method, params) in [
        ("drain", json!({ "amount": "5" })),
        ("get_drain_balance", json!({})),
    ] {
        let r = rpc(state.clone(), method, params).await;
        assert_eq!(r["error"]["code"], -32601, "{method}: {r}");
        let said = r["error"]["message"].as_str().expect("a message");
        assert!(said.contains("unstake, then collect_unstaked"), "{said}");
    }
}

// ---------------------------------------------------------------------------
// Refusal codes on a non-staker (offline: both refuse before any daemon I/O)
// ---------------------------------------------------------------------------

/// A wallet that never staked refuses both exit verbs with `-29513`
/// (`STAKE_ENGINE_ABSENT`): the exit lane does not exist on a non-staker.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_non_stakers_exit_is_29513() {
    let dir = TempDir::new().expect("tempdir");
    let node = node();
    let state = state(&dir, &node);
    wallet_at_the_tip(&state, "plain").await;

    for method in ["unstake", "collect_unstaked"] {
        let r = rpc(state.clone(), method, json!({})).await;
        assert_eq!(r["error"]["code"], -29513, "{method}: {r}");
    }
}

// ---------------------------------------------------------------------------
// Staking records that did not load (-29559)
// ---------------------------------------------------------------------------

/// A wallet whose pending file does not read still opens, and every staking
/// call that reads or changes its stakes answers `-29559`
/// (`STAKE_RECORDS_UNUSABLE`) with `data.cause` `unreadable`, never
/// `-29110`, `-29513` or `-32603`, and never the file's path. `get_balance`
/// answers with its staking fields absent, and `collect_unstaked`, which
/// reads no record, answers as it does on any wallet that never staked.
///
/// Red edit: drop the `RecordsNotLoaded` arm from `map_staking_read`, and
/// the three staking reads answer `-32603`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unread_staking_records_answer_29559_and_the_wallet_still_opens() {
    let dir = TempDir::new().expect("tempdir");
    let node = node();
    let state = state(&dir, &node);
    wallet_at_the_tip(&state, "damaged").await;
    let closed = rpc(state.clone(), "close_wallet", json!({})).await;
    assert!(closed.get("error").is_none(), "{closed}");

    // The pending file, as a fault of the disk or another program leaves it.
    let base = shekyl_engine_file::paths::wallet_base_in(dir.path(), "damaged");
    let pending = shekyl_engine_file::paths::pending_post_path_from(&base);
    std::fs::write(&pending, b"not a file this wallet sealed").expect("the file is written");

    let opened = rpc(
        state.clone(),
        "open_wallet",
        json!({ "name": "damaged", "password": "pw" }),
    )
    .await;
    assert!(
        opened.get("error").is_none(),
        "the wallet opens over staking records it cannot read: {opened}"
    );

    for (method, params) in [
        ("unstake", json!({})),
        ("staking_info", json!({})),
        ("get_staked_balance", json!({})),
        ("get_staked_outputs", json!({})),
        (
            "acknowledge_staking_outcome",
            json!({ "kind": "claim", "through_height": NODE_COUNT }),
        ),
        ("stake_cancel", json!({})),
        ("stake_confirm", json!({ "amount": "1" })),
        ("stake_quote", json!({})),
    ] {
        let r = rpc(state.clone(), method, params).await;
        assert_eq!(r["error"]["code"], -29559, "{method}: {r}");
        assert_eq!(r["error"]["data"]["cause"], "unreadable", "{method}: {r}");
        let said = r["error"]["message"].as_str().expect("a message");
        assert!(
            !said.contains(&*dir.path().to_string_lossy()),
            "{method}: the refusal names no path: {said}"
        );
    }

    let bal = rpc(state.clone(), "get_balance", json!({})).await;
    assert!(
        bal.get("error").is_none(),
        "the wallet's other funds are read: {bal}"
    );
    for field in ["staked", "claimable_rewards"] {
        assert!(
            bal["result"].get(field).is_none_or(Value::is_null),
            "{field} is absent, never a zero: {bal}"
        );
    }

    let collect = rpc(state.clone(), "collect_unstaked", json!({})).await;
    assert_eq!(collect["error"]["code"], -29513, "{collect}");
}

// ---------------------------------------------------------------------------
// get_balance staking-field semantics (WI-RPC-5: live values, never "0" hint)
// ---------------------------------------------------------------------------

/// `get_balance.staked` equals the sum of `get_staked_balance`'s two bonded
/// legs and `claimable_rewards` equals `rewards_received_unspent` — asserted
/// cross-method from the two live responses (never against literals), so the
/// one-glance scalar cannot drift from the authoritative three-leg view.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_balance_staking_fields_match_the_staked_balance_legs() {
    let dir = TempDir::new().expect("tempdir");
    let node = node();
    let state = state(&dir, &node);
    wallet_at_the_tip(&state, "legs").await;

    let legs = rpc(state.clone(), "get_staked_balance", json!({})).await;
    assert!(legs.get("error").is_none(), "{legs}");
    let confirmed: u64 = legs["result"]["bonded_principal_confirmed"]
        .as_str()
        .expect("confirmed")
        .parse()
        .expect("decimal");
    let pending: u64 = legs["result"]["bonded_principal_pending"]
        .as_str()
        .expect("pending")
        .parse()
        .expect("decimal");
    let rewards = legs["result"]["rewards_received_unspent"]
        .as_str()
        .expect("rewards");

    let bal = rpc(state.clone(), "get_balance", json!({})).await;
    assert!(bal.get("error").is_none(), "{bal}");
    assert_eq!(
        bal["result"]["staked"],
        (confirmed + pending).to_string(),
        "{bal}"
    );
    assert_eq!(bal["result"]["claimable_rewards"], rewards, "{bal}");

    // And `get_wallet_info.balance` projects the same fields (one source).
    let info = rpc(state.clone(), "get_wallet_info", json!({})).await;
    assert!(info.get("error").is_none(), "{info}");
    assert_eq!(
        info["result"]["balance"]["staked"], bal["result"]["staked"],
        "{info}"
    );
    assert_eq!(
        info["result"]["balance"]["claimable_rewards"], bal["result"]["claimable_rewards"],
        "{info}"
    );
}

/// `stake {"amount":"0"}` parses and reaches the wallet gate: a zero stake is
/// refused by the engine's bond gate (`-29546`, `ARCHIVAL_BOND_POST_DELAY.md`
/// §3.7), once a staker's wallet is open and the fee is known, never by the
/// shared amount parser.
#[tokio::test]
async fn a_zero_stake_is_the_bond_gates_refusal_not_the_parsers() {
    let dir = TempDir::new().expect("tempdir");
    let node = node();
    let state = state(&dir, &node);

    let r = rpc(
        state.clone(),
        "stake",
        json!({ "amount": "0", "password": "pw" }),
    )
    .await;
    assert_eq!(r["error"]["code"], -29001, "{r}");
}

// ---------------------------------------------------------------------------
// Live staking fields: nonzero values project through the real handlers
// ---------------------------------------------------------------------------

/// The staking fields on `get_balance` / `get_wallet_info` carry the LIVE
/// authoritative view — proven with a **nonzero** seeded staking history,
/// because the all-zero fresh-wallet fixture cannot distinguish live
/// projection from a regression to hardcoded zeros (a `&StakedBalance::ZERO`
/// mutation in the handler wiring survived the previous suite green).
/// Cross-method: expectations come from `get_staked_balance`'s live reply,
/// never literals.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn staking_fields_project_live_nonzero_values_through_the_handlers() {
    let dir = TempDir::new().expect("tempdir");
    let node = node();
    let state = state(&dir, &node);
    wallet_at_the_tip(&state, "seeded").await;

    // Seed a nonzero staking history through the engine's own persistence
    // (the feature-gated test-helpers surface; no production API reaches
    // this state offline).
    {
        let ts = state.tenants.lock().await;
        let shared = ts.tenant.engine().expect("wallet open");
        let engine = shared.read().await;
        shekyl_engine_core::__test_helpers::seed_staking_history_for_test(&engine, 3, 1_234_567)
            .expect("seed staking history");
    }

    let legs = rpc(state.clone(), "get_staked_balance", json!({})).await;
    assert!(legs.get("error").is_none(), "{legs}");
    let confirmed: u64 = legs["result"]["bonded_principal_confirmed"]
        .as_str()
        .expect("confirmed")
        .parse()
        .expect("decimal");
    let pending: u64 = legs["result"]["bonded_principal_pending"]
        .as_str()
        .expect("pending")
        .parse()
        .expect("decimal");
    let rewards: u64 = legs["result"]["rewards_received_unspent"]
        .as_str()
        .expect("rewards")
        .parse()
        .expect("decimal");
    assert!(
        confirmed + pending > 0 && rewards > 0,
        "the seeded view must be nonzero on both legs or this test proves \
         nothing beyond the fresh-wallet zeros: {legs}"
    );

    let bal = rpc(state.clone(), "get_balance", json!({})).await;
    assert!(bal.get("error").is_none(), "{bal}");
    assert_eq!(
        bal["result"]["staked"],
        (confirmed + pending).to_string(),
        "{bal}"
    );
    assert_eq!(
        bal["result"]["claimable_rewards"],
        rewards.to_string(),
        "{bal}"
    );

    let info = rpc(state.clone(), "get_wallet_info", json!({})).await;
    assert!(info.get("error").is_none(), "{info}");
    assert_eq!(
        info["result"]["balance"]["staked"], bal["result"]["staked"],
        "{info}"
    );
    assert_eq!(
        info["result"]["staking"]["balance"]["rewards_received_unspent"],
        rewards.to_string(),
        "{info}"
    );
    // The serving cut totals are `staking_info`'s detailed level and
    // nowhere else (STS-Q8): the block `get_wallet_info` carries has none.
    assert!(
        info["result"]["staking"].get("serving_cuts").is_none(),
        "{info}"
    );
}

// ---------------------------------------------------------------------------
// Corrupt staking seal: degrade to liquid, never a blackout, never zeros
// ---------------------------------------------------------------------------

/// A present-but-unreadable staking seal must NOT black out the whole
/// balance surface (`-32603`) — the liquid principal is exactly what the
/// user most needs to see when staking state is damaged — and must NOT
/// render staking zeros over the bad seal (the engine's fail-closed pin).
/// The degrade contract: `get_balance` serves the liquid fields with
/// `staked` / `claimable_rewards` structurally ABSENT, and
/// `get_wallet_info` serves identity/heights/balance with the `staking`
/// block absent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupt_staking_seal_degrades_to_liquid_with_absent_staking_fields() {
    let dir = TempDir::new().expect("tempdir");
    let node = node();
    let state = state(&dir, &node);
    wallet_at_the_tip(&state, "corrupt").await;

    // Materialize a real seal first (a fresh wallet has none), then corrupt
    // it on disk — the seal is re-read per call, so the next read sees the
    // damage.
    let seal_path = {
        let ts = state.tenants.lock().await;
        let shared = ts.tenant.engine().expect("wallet open");
        let engine = shared.read().await;
        shekyl_engine_core::__test_helpers::seed_staking_history_for_test(&engine, 3, 1)
            .expect("seed a real seal");
        drop(engine);
        drop(ts);
        let mut seals: Vec<_> = std::fs::read_dir(dir.path())
            .expect("read tempdir")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "pscan"))
            .collect();
        assert_eq!(seals.len(), 1, "exactly one pscan seal expected: {seals:?}");
        seals.pop().expect("seal path")
    };
    std::fs::write(&seal_path, b"not a sealed pscan state").expect("corrupt the seal");

    let bal = rpc(state.clone(), "get_balance", json!({})).await;
    assert!(
        bal.get("error").is_none(),
        "a staking-seal fault must not black out the balance surface: {bal}"
    );
    let result = &bal["result"];
    assert!(result.get("balance").is_some(), "{bal}");
    assert!(result.get("spendable").is_some(), "{bal}");
    assert!(
        result.get("staked").is_none(),
        "an unreadable seal must project ABSENT, never a fabricated value: {bal}"
    );
    assert!(result.get("claimable_rewards").is_none(), "{bal}");

    let info = rpc(state.clone(), "get_wallet_info", json!({})).await;
    assert!(info.get("error").is_none(), "{info}");
    assert!(info["result"].get("address").is_some(), "{info}");
    assert!(
        info["result"].get("staking").is_none(),
        "the staking block degrades to absent alongside the balance fields: {info}"
    );

    // The dedicated staking read methods stay fail-closed (-32603): they
    // exist to answer the staking question and have nothing to degrade to.
    let staked = rpc(state.clone(), "get_staked_balance", json!({})).await;
    assert_eq!(staked["error"]["code"], -32603, "{staked}");
}
