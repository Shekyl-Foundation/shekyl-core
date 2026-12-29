// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! HTTP-level conformance tests for Phase 4a (`get_version` + envelope)
//! and Phase 4b lifecycle smoke (create / open / close / change_password).

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use shekyl_crypto_pq::wallet_envelope::KdfParams;
use shekyl_engine_core::Network;
use shekyl_wallet_rpc::auth::AuthConfig;
use shekyl_wallet_rpc::server::{build_router, AppState, ListenAddr, ServerConfig};
use shekyl_wallet_rpc::tenant::TenantState;
use shekyl_wallet_rpc::{API_VERSION, VERSION};
use tempfile::TempDir;
use tokio::sync::Notify;
use tower::ServiceExt;

/// Fast Argon2id for tests (matches engine-core lifecycle tests).
fn test_kdf() -> KdfParams {
    KdfParams {
        m_log2: 0x08,
        t: 1,
        p: 1,
    }
}

fn test_state(auth: AuthConfig) -> Arc<AppState> {
    Arc::new(AppState {
        tenants: tokio::sync::Mutex::new(TenantState::new(
            std::env::temp_dir(),
            Network::Stagenet,
            shekyl_rpc_transport::fake_owner::FakeOwner::absent(Network::Stagenet).daemon(),
            shekyl_wallet_rpc::server::ServingOptions::new(
                shekyl_wallet_rpc::server::TorFile::discover(),
                shekyl_wallet_rpc::server::ServeSocketPlace::Session,
            ),
        )),
        auth: Arc::new(auth),
        kdf: test_kdf(),
        shutdown: Arc::new(Notify::new()),
        closed: Arc::new(Notify::new()),
    })
}

fn lifecycle_state(dir: &TempDir) -> Arc<AppState> {
    lifecycle_state_on(
        dir,
        &shekyl_rpc_transport::fake_owner::FakeOwner::absent(Network::Stagenet),
    )
}

/// A service on `node`.
fn lifecycle_state_on(
    dir: &TempDir,
    node: &shekyl_rpc_transport::fake_owner::FakeOwner,
) -> Arc<AppState> {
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

/// Redact one-shot backup secrets from a `create_wallet` JSON-RPC response
/// before formatting it into an assertion failure message (CI logs).
fn redact_create_wallet_response(v: &Value) -> Value {
    let mut out = v.clone();
    if let Some(result) = out.get_mut("result") {
        if let Some(obj) = result.as_object_mut() {
            if obj.contains_key("mnemonic") {
                obj.insert("mnemonic".into(), Value::String("[REDACTED]".into()));
            }
        }
    }
    out
}

async fn post_json(auth: AuthConfig, body: Value) -> (StatusCode, Value) {
    let state = test_state(auth);
    let app = build_router(state);
    let req = Request::builder()
        .method("POST")
        .uri("/json_rpc")
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let response = app.oneshot(req).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

async fn post_raw(auth: AuthConfig, body: &'static [u8]) -> (StatusCode, Value) {
    let state = test_state(auth);
    let app = build_router(state);
    let req = Request::builder()
        .method("POST")
        .uri("/json_rpc")
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    let response = app.oneshot(req).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

async fn post_json_with_auth(user: &str, pass: &str, body: Value) -> (StatusCode, Value) {
    use base64::Engine as _;
    let cred = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
    let state = test_state(AuthConfig::Basic(
        shekyl_wallet_rpc::auth::BasicCredential::new(user, pass).expect("valid credential"),
    ));
    let app = build_router(state);
    let req = Request::builder()
        .method("POST")
        .uri("/json_rpc")
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .header("authorization", format!("Basic {cred}"))
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let response = app.oneshot(req).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

async fn rpc(state: Arc<AppState>, body: Value) -> Value {
    let app = build_router(state);
    let req = Request::builder()
        .method("POST")
        .uri("/json_rpc")
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let response = app.oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

/// Split an HTTP/1.1 response into (headers, body) on the `\r\n\r\n` terminator.
fn http_body(raw: &str) -> &str {
    raw.split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .expect("HTTP response missing header terminator")
}

#[tokio::test]
async fn get_version_success() {
    let (status, json) = post_json(
        AuthConfig::Disabled,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "get_version",
            "params": {}
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["jsonrpc"], "2.0");
    assert_eq!(json["id"], 1);
    assert!(json.get("error").is_none());
    assert_eq!(json["result"]["version"], VERSION);
    assert_eq!(json["result"]["api_version"], API_VERSION);
}

#[tokio::test]
async fn get_version_omitted_params() {
    let (status, json) = post_json(
        AuthConfig::Disabled,
        json!({
            "jsonrpc": "2.0",
            "id": "abc",
            "method": "get_version"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["result"]["api_version"], API_VERSION);
    assert_eq!(json["id"], "abc");
}

/// A method name the OpenAPI contract RESERVES but this build has not
/// implemented answers `-32601` over the real transport. Pinned at the
/// HTTP layer (not only in the dispatch unit tests) because the wire code is
/// what a conforming client branches on. `match_transfer_to_request` is the
/// current RESERVED stand-in (this case exercised `sign_message` until
/// PR-SM-2 landed it, then `unstake` until PR-C landed the exit pair — each
/// landing correctly turned this case red on the old name, per its own
/// instruction); when it lands too, retarget at another RESERVED method
/// rather than deleting the case — the property is about the
/// RESERVED-but-unimplemented class, not about any one method.
#[tokio::test]
async fn method_not_found_for_reserved_unimplemented() {
    let (status, json) = post_json(
        AuthConfig::Disabled,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "match_transfer_to_request",
            "params": {}
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(json.get("result").is_none());
    assert_eq!(json["error"]["code"], -32601);
}

#[tokio::test]
async fn invalid_jsonrpc_version() {
    let (status, json) = post_json(
        AuthConfig::Disabled,
        json!({
            "jsonrpc": "1.0",
            "id": 3,
            "method": "get_version"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["error"]["code"], -32600);
    // Valid id is still echoed on structural invalid-request.
    assert_eq!(json["id"], 3);
}

#[tokio::test]
async fn malformed_json_is_parse_error() {
    let (status, json) = post_raw(AuthConfig::Disabled, b"{not-json").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["error"]["code"], -32700);
    assert!(json["id"].is_null());
}

#[tokio::test]
async fn missing_required_fields_is_invalid_request_not_parse_error() {
    // Syntactically valid JSON, structurally incomplete → -32600, not -32700.
    let (status, json) = post_json(
        AuthConfig::Disabled,
        json!({
            "jsonrpc": "2.0",
            "id": 1
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["error"]["code"], -32600);
    assert_eq!(json["id"], 1);
}

#[tokio::test]
async fn invalid_id_type_responds_with_null_id() {
    let (status, json) = post_json(
        AuthConfig::Disabled,
        json!({
            "jsonrpc": "2.0",
            "id": true,
            "method": "get_version"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["error"]["code"], -32600);
    assert!(json["id"].is_null());
}

#[tokio::test]
async fn basic_auth_rejects_missing_header() {
    let state = test_state(AuthConfig::Basic(
        shekyl_wallet_rpc::auth::BasicCredential::new("alice", "secret").expect("valid credential"),
    ));
    let app = build_router(state);
    let req = Request::builder()
        .method("POST")
        .uri("/json_rpc")
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "get_version"
            }))
            .unwrap(),
        ))
        .unwrap();
    let response = app.oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn basic_auth_accepts_valid_credentials() {
    let (status, json) = post_json_with_auth(
        "alice",
        "secret",
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "get_version"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["result"]["api_version"], API_VERSION);
}

#[cfg(unix)]
#[tokio::test]
async fn spawn_in_process_serves_get_version_over_private_uds() {
    let handle = shekyl_wallet_rpc::spawn_in_process(
        std::env::temp_dir(),
        Network::Stagenet,
        shekyl_rpc_transport::fake_owner::FakeOwner::absent(Network::Stagenet).daemon(),
        shekyl_wallet_rpc::server::TorFile::discover(),
    )
    .await
    .expect("spawn");

    // The secure default is UDS: socket 0600 in a 0700 private dir. That
    // filesystem gate is the auth story for the auth-disabled in-process
    // server, so the perms are load-bearing, not cosmetic.
    let socket = handle
        .socket_path()
        .expect("default spawn is UDS")
        .to_owned();
    use std::os::unix::fs::PermissionsExt;
    let socket_mode = std::fs::metadata(&socket)
        .expect("socket meta")
        .permissions()
        .mode();
    assert_eq!(socket_mode & 0o777, 0o600, "socket must be owner-only");
    let dir = socket.parent().expect("socket has parent dir").to_owned();
    let dir_mode = std::fs::metadata(&dir)
        .expect("dir meta")
        .permissions()
        .mode();
    assert_eq!(dir_mode & 0o777, 0o700, "socket dir must be owner-only");

    let body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 42,
        "method": "get_version"
    }))
    .unwrap();
    let request = format!(
        "POST /json_rpc HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );

    let mut stream = tokio::net::UnixStream::connect(&socket)
        .await
        .expect("connect");
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.write_all(&body).await.unwrap();

    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    let json: Value = serde_json::from_str(http_body(&text)).expect("parse body");
    assert_eq!(json["result"]["api_version"], API_VERSION);
    assert_eq!(json["id"], 42);

    handle.shutdown().await.expect("shutdown");
    // Shutdown removes both the socket and its private directory.
    assert!(!socket.exists(), "socket must be unlinked on shutdown");
    assert!(
        !dir.exists(),
        "private socket dir must be removed on shutdown"
    );
}

/// The Windows twin of the test above: the secure default is an owner-only
/// named pipe, dialled through the peer check. The dial is the shipping one
/// (`open_verified`), so a pipe whose descriptor the check would refuse fails
/// this test at connect rather than being read around. Probe P-10's wallet
/// RPC half (`WINDOWS_WALLET_PROBE_SHEET.md`); `check_probe_registry.py` reads
/// the name.
#[cfg(windows)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p10_spawn_in_process_serves_get_version_over_the_verified_pipe() {
    let handle = shekyl_wallet_rpc::spawn_in_process(
        std::env::temp_dir(),
        Network::Stagenet,
        shekyl_rpc_transport::fake_owner::FakeOwner::absent(Network::Stagenet).daemon(),
        shekyl_wallet_rpc::server::TorFile::discover(),
    )
    .await
    .expect("spawn");
    let name = handle
        .pipe_name()
        .expect("default spawn is a named pipe")
        .to_owned();
    assert!(
        name.starts_with(shekyl_win_sec::PIPE_PREFIX),
        "pipe name must carry the WP-D1 prefix"
    );

    let body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 42,
        "method": "get_version"
    }))
    .unwrap();
    let request = format!(
        "POST /json_rpc HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );

    // The client side is synchronous by design (it is what shekyl-cli does);
    // run it off the runtime threads the server needs.
    let dial_name = name.clone();
    let raw = tokio::task::spawn_blocking(move || {
        use std::io::{Read, Write};
        let mut pipe = shekyl_win_sec::open_verified(&dial_name).expect("open + peer check");
        pipe.write_all(request.as_bytes()).unwrap();
        pipe.write_all(&body).unwrap();
        let mut buf = Vec::new();
        pipe.read_to_end(&mut buf).unwrap();
        buf
    })
    .await
    .expect("client task");
    let text = String::from_utf8_lossy(&raw);
    let json: Value = serde_json::from_str(http_body(&text)).expect("parse body");
    assert_eq!(json["result"]["api_version"], API_VERSION);
    assert_eq!(json["id"], 42);

    handle.shutdown().await.expect("shutdown");
    // Nothing to unlink, but nothing may be left listening either.
    let after = tokio::task::spawn_blocking(move || shekyl_win_sec::open_verified(&name))
        .await
        .expect("probe task");
    assert!(
        matches!(after, Err(shekyl_win_sec::DialError::NotFound)),
        "shutdown must leave nothing listening at the pipe name"
    );
}

/// A new wallet at the daemon's tip answers the queries: its height at the
/// tip, zero legs, its address, no transfers, and the two
/// `get_transfer_by_id` refusals. The
/// wallet is restored at the tip of a daemon that serves no block, so the
/// catch-up gate passes at once and the answers are the wallet's own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queries_balance_address_transfers_on_a_new_wallet_at_the_tip() {
    const NODE_COUNT: u64 = 30;
    let dir = TempDir::new().expect("tempdir");
    let node = shekyl_rpc_transport::fake_owner::FakeOwner::holding(
        Network::Stagenet,
        NODE_COUNT,
        shekyl_rpc_transport::fake_owner::ChainState::Synchronized,
    );
    let state = lifecycle_state_on(&dir, &node);

    let created = rpc(
        state.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "create_wallet",
            "params": { "name": "q-seed", "password": "pw" }
        }),
    )
    .await;
    assert!(
        created.get("error").is_none(),
        "{:?}",
        redact_create_wallet_response(&created)
    );
    let mnemonic = created["result"]["mnemonic"]
        .as_str()
        .expect("a stagenet create returns its mnemonic")
        .to_owned();
    let closed = rpc(
        state.clone(),
        json!({ "jsonrpc": "2.0", "id": 1, "method": "close_wallet", "params": {} }),
    )
    .await;
    assert!(closed.get("error").is_none(), "{closed}");
    let restored = rpc(
        state.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "restore_wallet",
            "params": {
                "name": "q",
                "password": "pw",
                "mnemonic": mnemonic,
                "restore_height": NODE_COUNT,
            }
        }),
    )
    .await;
    assert!(restored.get("error").is_none(), "{}", restored["error"]);

    // Restored at the tip, the wallet is at the tip before any pass has
    // scanned a block: get_height says what the gate counts, the restore
    // height, not the blocks scanned. Red edit: report the scanned count.
    let height = rpc(
        state.clone(),
        json!({ "jsonrpc": "2.0", "id": 1, "method": "get_height", "params": {} }),
    )
    .await;
    assert_eq!(height["result"]["wallet_height"], NODE_COUNT, "{height}");

    let bal = rpc(
        state.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "get_balance",
            "params": {}
        }),
    )
    .await;
    assert!(bal.get("error").is_none(), "{bal}");
    for leg in [
        "balance",
        "spendable",
        "syncing",
        "incoming",
        "outgoing",
        "unspendable",
    ] {
        assert_eq!(bal["result"][leg], "0", "{leg}");
    }
    assert!(
        bal["result"].get("incoming_wait").is_none(),
        "nothing incoming: absent"
    );
    assert!(bal["result"].get("parked").is_none(), "no parked leg");
    assert_eq!(bal["result"]["staked"], "0");
    assert_eq!(bal["result"]["claimable_rewards"], "0");

    let addr = rpc(
        state.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "get_primary_address",
            "params": {}
        }),
    )
    .await;
    assert!(addr.get("error").is_none(), "{addr}");
    let address = addr["result"]["address"].as_str().expect("address");
    assert!(!address.is_empty());

    let transfers = rpc(
        state.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "get_transfers",
            "params": {}
        }),
    )
    .await;
    assert!(transfers.get("error").is_none(), "{transfers}");
    assert_eq!(
        transfers["result"]["transfers"].as_array().unwrap().len(),
        0
    );

    // An id shape this wallet never emits is a malformed request, not a
    // missing transfer: `deadbeef` is not a 32-byte hash.
    let malformed = rpc(
        state.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "get_transfer_by_id",
            "params": { "id": "deadbeef:0" }
        }),
    )
    .await;
    assert_eq!(malformed["error"]["code"], -32602, "{malformed}");

    // A well-formed id that names no row is the unknown-transfer case.
    let missing = rpc(
        state.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "get_transfer_by_id",
            "params": { "id": format!("{}:0", "de".repeat(32)) }
        }),
    )
    .await;
    assert_eq!(missing["error"]["code"], -29400, "{missing}");

    // The same applies to the bare-txid (OUTGOING) shape.
    let missing_send = rpc(
        state.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "get_transfer_by_id",
            "params": { "id": "de".repeat(32) }
        }),
    )
    .await;
    assert_eq!(missing_send["error"]["code"], -29400, "{missing_send}");

    // Discard unknown id is idempotent success (no open funds needed).
    let discarded = rpc(
        state.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "discard_pending_tx",
            "params": { "pending_tx_id": "999" }
        }),
    )
    .await;
    assert!(discarded.get("error").is_none(), "{discarded}");

    // Build with an undecodable recipient → -29137 ADDRESS_DAMAGED (or
    // invalid params / funds).
    let build = rpc(
        state,
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "build_pending_tx",
            "params": {
                "recipients": [{ "address": "not-an-address", "amount": "1" }],
                "priority": "standard"
            }
        }),
    )
    .await;
    assert!(build.get("error").is_some(), "{build}");
    let code = build["error"]["code"].as_i64().unwrap();
    // The node serves no fee estimate (-29102); a bad address
    // may also surface as -29137 / invalid params / internal.
    assert!(
        code == -29137 || code == -29101 || code == -29102 || code == -32602 || code == -32603,
        "unexpected build error code {code}: {build}"
    );
}

/// A wallet whose daemon cannot be reached still says its own height, with
/// the daemon's as null, and a refresh refuses at once with `-29201`
/// rather than waiting on a node that is not there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreachable_daemon_leaves_get_height_and_refuses_refresh() {
    let dir = TempDir::new().expect("tempdir");
    let state = lifecycle_state(&dir);
    let created = rpc(
        state.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "create_wallet",
            "params": { "name": "u", "password": "pw" }
        }),
    )
    .await;
    assert!(
        created.get("error").is_none(),
        "{:?}",
        redact_create_wallet_response(&created)
    );

    // get_height still succeeds, returning the local wallet height with
    // daemon_height=null (an offline node must not hide the wallet's own
    // status).
    let height = rpc(
        state.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "get_height",
            "params": {}
        }),
    )
    .await;
    assert!(height.get("error").is_none(), "{height}");
    assert!(
        height["result"]["wallet_height"].is_i64(),
        "wallet_height present: {height}"
    );
    assert!(
        height["result"]["daemon_height"].is_null(),
        "daemon_height null when daemon unreachable: {height}"
    );

    // Unreachable daemon → -29201 for refresh.
    let refreshed = rpc(
        state,
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "refresh",
            "params": {}
        }),
    )
    .await;
    assert_eq!(refreshed["error"]["code"], -29201);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lifecycle_create_open_close_change_password() {
    let dir = TempDir::new().expect("tempdir");
    let state = lifecycle_state(&dir);

    let created = rpc(
        state.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "create_wallet",
            "params": {
                "name": "alice",
                "password": "correct horse"
            }
        }),
    )
    .await;
    assert!(
        created.get("error").is_none(),
        "{:?}",
        redact_create_wallet_response(&created)
    );
    assert_eq!(created["result"]["wallet"]["name"], "alice");
    assert_eq!(created["result"]["wallet"]["capability"], "full");
    assert_eq!(created["result"]["wallet"]["network"], "stagenet");
    let mnemonic = created["result"]["mnemonic"]
        .as_str()
        .expect("mnemonic on stagenet");
    assert_eq!(mnemonic.split_whitespace().count(), 24);

    // Second create while open → -29000.
    let already = rpc(
        state.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "create_wallet",
            "params": { "name": "bob", "password": "x" }
        }),
    )
    .await;
    assert_eq!(already["error"]["code"], -29000);

    let closed = rpc(
        state.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "close_wallet",
            "params": {}
        }),
    )
    .await;
    assert!(closed.get("error").is_none(), "{closed}");

    // Wrong password → -29004.
    let bad = rpc(
        state.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "open_wallet",
            "params": { "name": "alice", "password": "wrong" }
        }),
    )
    .await;
    assert_eq!(bad["error"]["code"], -29004);

    let opened = rpc(
        state.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "open_wallet",
            "params": { "name": "alice", "password": "correct horse" }
        }),
    )
    .await;
    assert!(opened.get("error").is_none(), "{opened}");
    assert_eq!(opened["result"]["wallet"]["name"], "alice");

    let changed = rpc(
        state.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "change_password",
            "params": {
                "old_password": "correct horse",
                "new_password": "new secret"
            }
        }),
    )
    .await;
    assert!(changed.get("error").is_none(), "{changed}");

    let _ = rpc(
        state.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "close_wallet",
            "params": {}
        }),
    )
    .await;

    let reopen = rpc(
        state.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "open_wallet",
            "params": { "name": "alice", "password": "new secret" }
        }),
    )
    .await;
    assert!(reopen.get("error").is_none(), "{reopen}");

    // Missing wallet → -29003.
    let _ = rpc(
        state.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "close_wallet",
            "params": {}
        }),
    )
    .await;
    let missing = rpc(
        state,
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "open_wallet",
            "params": { "name": "nobody", "password": "x" }
        }),
    )
    .await;
    assert_eq!(missing["error"]["code"], -29003);
}

/// A wallet directory that does not exist is its own refusal, not
/// "wallet file not found": create writes files, it looks none up, and
/// the remedy is "create the directory". The message names no path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_wallet_into_a_missing_directory_says_so() {
    let dir = TempDir::new().expect("tempdir");
    let missing = dir.path().join("no-such-dir");
    let state = Arc::new(AppState {
        tenants: tokio::sync::Mutex::new(TenantState::new(
            missing,
            Network::Stagenet,
            shekyl_rpc_transport::fake_owner::FakeOwner::absent(Network::Stagenet).daemon(),
            shekyl_wallet_rpc::server::ServingOptions::new(
                shekyl_wallet_rpc::server::TorFile::discover(),
                shekyl_wallet_rpc::server::ServeSocketPlace::Session,
            ),
        )),
        auth: Arc::new(AuthConfig::Disabled),
        kdf: test_kdf(),
        shutdown: Arc::new(Notify::new()),
        closed: Arc::new(Notify::new()),
    });
    let out = rpc(
        state,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "create_wallet",
            "params": { "name": "fresh", "password": "pw" }
        }),
    )
    .await;
    assert_eq!(
        out["error"]["code"],
        -29009,
        "{}",
        redact_create_wallet_response(&out)
    );
    let message = out["error"]["message"].as_str().expect("message");
    assert!(
        !message.contains("no-such-dir") && !message.contains(&*dir.path().to_string_lossy()),
        "the wallet directory stays off the wire: {message}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_wallet_file_exists() {
    let dir = TempDir::new().expect("tempdir");
    let state = lifecycle_state(&dir);

    let first = rpc(
        state.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "create_wallet",
            "params": { "name": "dup", "password": "pw" }
        }),
    )
    .await;
    assert!(
        first.get("error").is_none(),
        "{:?}",
        redact_create_wallet_response(&first)
    );
    let _ = rpc(
        state.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "close_wallet",
            "params": {}
        }),
    )
    .await;

    let second = rpc(
        state,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "create_wallet",
            "params": { "name": "dup", "password": "pw" }
        }),
    )
    .await;
    assert_eq!(second["error"]["code"], -29002);
}

/// Startup refuses an unreadable node bundle with an error naming the
/// file — deferred to first use it would surface on `open_wallet` as a
/// misdiagnosed "daemon unreachable" (rule 82). The endpoint's and the
/// proxy's shapes are the grammar's (an address, never a URL), checked when
/// the configuration loads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spawn_refuses_an_unreadable_bundle_at_startup() {
    let dir = TempDir::new().expect("tempdir");
    let err = shekyl_wallet_rpc::spawn_in_process_with(ServerConfig {
        listen: ListenAddr::Tcp(SocketAddr::from(([127, 0, 0, 1], 0))),
        wallet_dir: dir.path().to_path_buf(),
        network: Network::Stagenet,
        daemon: shekyl_wallet_rpc::tenant::DaemonTarget::Channel {
            network: Network::Stagenet,
            node: shekyl_rpc_transport::channel::RemoteNode {
                leg: shekyl_rpc_transport::channel::Leg::ip(
                    SocketAddr::from(([127, 0, 0, 1], 1)),
                    None,
                ),
                bundle_file: dir.path().join("absent.bundle"),
            },
            key_file: None,
        },
        auth: AuthConfig::Disabled,
        kdf: test_kdf(),
        serving: shekyl_wallet_rpc::server::ServingOptions::new(
            shekyl_wallet_rpc::server::TorFile::discover(),
            shekyl_wallet_rpc::server::ServeSocketPlace::Session,
        ),
    })
    .await
    .err()
    .expect("an unreadable bundle must refuse at startup");
    let rendered = format!("{err}");
    assert!(
        rendered.contains("daemon-bundle-file"),
        "the startup error names the file to fix: {rendered}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spawn_in_process_with_lifecycle() {
    let dir = TempDir::new().expect("tempdir");
    let handle = shekyl_wallet_rpc::spawn_in_process_with(ServerConfig {
        listen: ListenAddr::Tcp(SocketAddr::from(([127, 0, 0, 1], 0))),
        wallet_dir: dir.path().to_path_buf(),
        network: Network::Stagenet,
        daemon: shekyl_rpc_transport::fake_owner::FakeOwner::absent(Network::Stagenet).daemon(),
        auth: AuthConfig::Disabled,
        kdf: test_kdf(),
        serving: shekyl_wallet_rpc::server::ServingOptions::new(
            shekyl_wallet_rpc::server::TorFile::discover(),
            shekyl_wallet_rpc::server::ServeSocketPlace::Session,
        ),
    })
    .await
    .expect("spawn");

    let body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "create_wallet",
        "params": { "name": "cli", "password": "pw" }
    }))
    .unwrap();
    let request = format!(
        "POST /json_rpc HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let local_addr = match &handle.listen {
        shekyl_wallet_rpc::InProcessListen::Tcp(addr) => *addr,
        other => panic!("expected TCP listen, got {other:?}"),
    };
    let mut stream = tokio::net::TcpStream::connect(local_addr)
        .await
        .expect("connect");
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.write_all(&body).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    let json: Value = serde_json::from_str(http_body(&text)).expect("parse body");
    assert!(
        json.get("error").is_none(),
        "{:?}",
        redact_create_wallet_response(&json)
    );
    assert_eq!(json["result"]["wallet"]["name"], "cli");

    handle.shutdown().await.expect("shutdown");
}

/// Regression: a `close_wallet` that races an in-flight Engine clone (e.g. a
/// running `refresh`) refuses with `-29020 WALLET_IN_USE` WITHOUT evicting
/// the still-live wallet.
/// Before the fix, `close_wallet` cleared the tenant slot before the
/// `Arc::try_unwrap` liveness check, so a failed close permanently orphaned
/// the wallet (subsequent queries returned `-29001 WalletClosed`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_wallet_racing_inflight_clone_does_not_evict() {
    let dir = TempDir::new().expect("tempdir");
    let state = lifecycle_state(&dir);

    let created = rpc(
        state.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "create_wallet",
            "params": { "name": "race", "password": "pw" }
        }),
    )
    .await;
    assert!(
        created.get("error").is_none(),
        "{:?}",
        redact_create_wallet_response(&created)
    );

    // Simulate an in-flight refresh by holding a clone of the shared Engine.
    let inflight = {
        let ts = state.tenants.lock().await;
        ts.tenant.engine().expect("wallet open")
    };

    // close_wallet cannot reclaim sole ownership: a request is in progress
    // (-29020 WALLET_IN_USE), not a server failure.
    let closed = rpc(
        state.clone(),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "close_wallet", "params": {} }),
    )
    .await;
    assert_eq!(closed["error"]["code"], -29020, "{closed}");

    // ...but the wallet must remain open and operable (not evicted). The
    // probe is a read of the wallet's own: a chain-state read would meet
    // the catch-up gate, and this service has no node.
    let probe = rpc(
        state.clone(),
        json!({ "jsonrpc": "2.0", "id": 3, "method": "get_primary_address", "params": {} }),
    )
    .await;
    assert!(
        probe.get("error").is_none(),
        "wallet was evicted by a failed close: {probe}"
    );

    // Once the in-flight clone drops, close succeeds cleanly.
    drop(inflight);
    let closed2 = rpc(
        state.clone(),
        json!({ "jsonrpc": "2.0", "id": 4, "method": "close_wallet", "params": {} }),
    )
    .await;
    assert!(closed2.get("error").is_none(), "{closed2}");

    // And the wallet is now genuinely closed.
    let after = rpc(
        state.clone(),
        json!({ "jsonrpc": "2.0", "id": 5, "method": "get_balance", "params": {} }),
    )
    .await;
    assert_eq!(after["error"]["code"], -29001, "{after}");
}

/// Regression: while `close_wallet` is unwrapping / persisting outside the
/// tenant mutex (slot temporarily empty), a concurrent `create_wallet` must
/// be refused as busy — not claim the slot. Before the fix, the racing open
/// could `set_open` a new wallet, and the close's failure-path restore then
/// panicked the server on the empty-slot assert.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn open_during_inflight_close_is_refused_busy() {
    let dir = TempDir::new().expect("tempdir");
    let state = lifecycle_state(&dir);

    let created = rpc(
        state.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "create_wallet",
            "params": { "name": "closer", "password": "pw" }
        }),
    )
    .await;
    assert!(
        created.get("error").is_none(),
        "{:?}",
        redact_create_wallet_response(&created)
    );

    // Freeze the close at its mid-flight point: slot taken, tenant mutex
    // released, engine not yet persisted/dropped.
    let (name, shared, pscan) = {
        let mut ts = state.tenants.lock().await;
        ts.tenant.take_open().expect("wallet open")
    };

    // A concurrent create must see the closing reservation and refuse busy,
    // not claim the emptied slot.
    let racer = rpc(
        state.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "create_wallet",
            "params": { "name": "racer", "password": "pw" }
        }),
    )
    .await;
    assert_eq!(racer["error"]["code"], -29000, "{racer}");

    // The close's failure path can therefore restore into a still-empty slot.
    // This "closer" wallet is a non-staker, so `pscan` is `None` (no P-scan task
    // to re-arm); thread it back through faithfully.
    state
        .tenants
        .lock()
        .await
        .tenant
        .restore_open(name, shared, pscan);
    // The probe is a read of the wallet's own: a chain-state read would
    // meet the catch-up gate, and this service has no node.
    let probe = rpc(
        state.clone(),
        json!({ "jsonrpc": "2.0", "id": 3, "method": "get_primary_address", "params": {} }),
    )
    .await;
    assert!(probe.get("error").is_none(), "restore failed: {probe}");
}

/// The browser boundary: a `text/plain` POST — what a web page can make a
/// browser send cross-origin with no preflight — and a POST with no
/// `Content-Type` at all are refused with 415 before the body or a
/// credential is looked at, authentication enabled or not; the same body
/// as `application/json` is served. The edit that turns this red is
/// removing the JSON gate from `build_router`.
#[tokio::test]
async fn non_json_content_type_is_refused_before_anything_else() {
    let body = serde_json::to_vec(&serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "get_version"
    }))
    .unwrap();
    let configs = || {
        [
            AuthConfig::Disabled,
            AuthConfig::Basic(
                shekyl_wallet_rpc::auth::BasicCredential::new("alice", "secret")
                    .expect("valid credential"),
            ),
        ]
    };
    for auth in configs() {
        for content_type in [
            Some("text/plain"),
            Some("application/x-www-form-urlencoded"),
            None,
        ] {
            let app = build_router(test_state(auth.clone()));
            let mut req = Request::builder().method("POST").uri("/json_rpc");
            if let Some(ct) = content_type {
                req = req.header("content-type", ct);
            }
            let response = app
                .oneshot(req.body(Body::from(body.clone())).unwrap())
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "{content_type:?} with {auth:?} must be refused by the JSON gate"
            );
        }
    }
    // The gate is outside the body limit: a non-JSON request declaring an
    // oversize body is 415, not 413 — nothing else judges it first.
    for auth in configs() {
        let app = build_router(test_state(auth));
        let req = Request::builder()
            .method("POST")
            .uri("/json_rpc")
            .header("host", "127.0.0.1")
            .header("content-type", "text/plain")
            .header("content-length", (10 * 1024 * 1024).to_string())
            .body(Body::from(body.clone()))
            .unwrap();
        let response = app.oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    // The control: the same request as JSON reaches the handler (the
    // Disabled config, so the outcome is the method's, not the credential's).
    let app = build_router(test_state(AuthConfig::Disabled));
    let req = Request::builder()
        .method("POST")
        .uri("/json_rpc")
        .header("host", "127.0.0.1")
        .header("content-type", "application/json; charset=utf-8")
        .body(Body::from(body))
        .unwrap();
    let response = app.oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

/// The rebinding half of the browser boundary. Where authentication is
/// disabled, a request addressed by a DNS name other than `localhost` is
/// 421 — a page that rebound its hostname to this machine arrives exactly
/// so — while the IP literals and `localhost` are served. Where
/// authentication is enabled the credential is the gate: the same rebound
/// request is the ordinary 401, and an operator's hostname works with a
/// credential. The edit that turns this red is dropping the Host check
/// from `browser_boundary`.
#[tokio::test]
async fn rebindable_host_is_refused_where_auth_is_disabled() {
    let body = serde_json::to_vec(&serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "get_version"
    }))
    .unwrap();
    async fn post(auth: AuthConfig, host: Option<&str>, body: Vec<u8>) -> StatusCode {
        let app = build_router(test_state(auth));
        let mut req = Request::builder()
            .method("POST")
            .uri("/json_rpc")
            .header("content-type", "application/json");
        if let Some(h) = host {
            req = req.header("host", h);
        }
        app.oneshot(req.body(Body::from(body)).unwrap())
            .await
            .unwrap()
            .status()
    }
    for bad in [
        Some("evil.example:29500"),
        Some("localhost.evil.example"),
        None,
    ] {
        assert_eq!(
            post(AuthConfig::Disabled, bad, body.clone()).await,
            StatusCode::MISDIRECTED_REQUEST,
            "{bad:?} with auth disabled"
        );
    }
    for ok in ["127.0.0.1:29500", "[::1]:29500", "localhost", "LOCALHOST"] {
        assert_eq!(
            post(AuthConfig::Disabled, Some(ok), body.clone()).await,
            StatusCode::OK,
            "{ok:?} with auth disabled"
        );
    }
    // The refusal's body is the shared one, with its own code.
    let refused = build_router(test_state(AuthConfig::Disabled))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/json_rpc")
                .header("content-type", "application/json")
                .header("host", "evil.example:29500")
                .body(Body::from(body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    let refused = refused.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&refused).expect("a JSON body"),
        shekyl_rpc_types::endpoint::BrowserRefusal::Host.body()
    );
    let basic = AuthConfig::Basic(
        shekyl_wallet_rpc::auth::BasicCredential::new("alice", "secret").expect("valid credential"),
    );
    assert_eq!(
        post(basic, Some("evil.example:29500"), body).await,
        StatusCode::UNAUTHORIZED,
        "with authentication enabled the credential is the gate, not the Host"
    );
}

/// The media-type half judges only requests that carry a body: a `GET /`
/// has none, so the router's 405 is the answer, not a misleading 415. The
/// rebinding half is method-independent — a rebound `GET` is still 421
/// where authentication is disabled. The edit that turns the first half
/// red is gating every method; the second, gating the Host check by method.
#[tokio::test]
async fn bodiless_methods_are_not_judged_by_media_type() {
    let get = |host: &'static str| async move {
        let app = build_router(test_state(AuthConfig::Disabled));
        let req = Request::builder()
            .method("GET")
            .uri("/json_rpc")
            .header("host", host)
            .body(Body::empty())
            .unwrap();
        app.oneshot(req).await.unwrap().status()
    };
    assert_eq!(get("127.0.0.1").await, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(get("evil.example").await, StatusCode::MISDIRECTED_REQUEST);
}

/// One request to `path` through the router that ships.
async fn send(
    auth: AuthConfig,
    method: &str,
    path: &str,
    content_type: &str,
    basic: Option<&str>,
) -> (StatusCode, Value) {
    let app = build_router(test_state(auth));
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "127.0.0.1")
        .header("content-type", content_type);
    if let Some(basic) = basic {
        req = req.header("authorization", format!("Basic {basic}"));
    }
    let response = app
        .oneshot(
            req.body(Body::from(
                r#"{"jsonrpc":"2.0","id":1,"method":"get_version"}"#,
            ))
            .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// A15: JSON-RPC is served at `/json_rpc`, the daemon's path, and nowhere
/// else. `/` (where it used to be) and any other path get HTTP 404 with the
/// shared body naming `/json_rpc`, never an empty 404.
#[tokio::test]
async fn json_rpc_is_served_at_json_rpc_only() {
    let (status, body) = send(
        AuthConfig::Disabled,
        "POST",
        "/json_rpc",
        "application/json",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["version"], json!(VERSION));

    for path in ["/", "/json_rpc/", "/jsonrpc", "/get_version"] {
        let (status, body) =
            send(AuthConfig::Disabled, "POST", path, "application/json", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(
            body,
            shekyl_rpc_types::endpoint::unrouted_path(path),
            "{path}"
        );
    }
}

/// The unrouted answer sits behind the same gates as the route: a request
/// without the credential is refused before it learns which path is served,
/// and a non-JSON request is refused by the browser boundary first.
#[tokio::test]
async fn an_unrouted_path_is_answered_behind_the_gates() {
    use base64::Engine as _;
    let basic = || {
        AuthConfig::Basic(
            shekyl_wallet_rpc::auth::BasicCredential::new("u", "p").expect("valid credential"),
        )
    };
    let good = base64::engine::general_purpose::STANDARD.encode("u:p");

    let (status, body) = send(basic(), "POST", "/", "application/json", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_ne!(body, shekyl_rpc_types::endpoint::unrouted_path("/"));

    let (status, body) = send(basic(), "POST", "/", "application/json", Some(&good)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, shekyl_rpc_types::endpoint::unrouted_path("/"));

    let (status, body) = send(AuthConfig::Disabled, "POST", "/", "text/plain", None).await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(
        body,
        shekyl_rpc_types::endpoint::BrowserRefusal::MediaType.body()
    );
}
