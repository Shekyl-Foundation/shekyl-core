// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Nothing that names a bond's shard set is logged
//! (`docs/design/MARKET_STAKE_ENTRY.md` SL-D12).
//!
//! One test in its own process, because it captures every thread's events at
//! every level: the server's, the engine's actors', and the error mapping's.

use std::io::Write;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use http::Request;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use shekyl_crypto_pq::wallet_envelope::KdfParams;
use shekyl_engine_core::{
    CompleteTreeFillError, FillFailure, InvalidShardChoice, Network, ShardNotReady, StakeError,
};
use shekyl_rpc_transport::fake_owner::{ChainState, FakeOwner};
use shekyl_types::{BlockHeight, ShardId};
use shekyl_wallet_rpc::auth::AuthConfig;
use shekyl_wallet_rpc::error::WalletRpcError;
use shekyl_wallet_rpc::server::{build_router, AppState};
use shekyl_wallet_rpc::tenant::TenantState;
use tempfile::TempDir;
use tokio::sync::Notify;
use tower::ServiceExt;

/// Two shard ids no height, port, length or timestamp in a log happens to
/// contain.
const SET: [u64; 2] = [918_273_645_546, 918_273_645_547];
const MARK: &str = "918273645";

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("capture").extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Captured {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().expect("capture")).into_owned()
    }
}

async fn rpc(state: &Arc<AppState>, method: &str, params: Value) -> Value {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let request = Request::builder()
        .method("POST")
        .uri("/json_rpc")
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).expect("encode")))
        .expect("request");
    let reply = build_router(state.clone())
        .oneshot(request)
        .await
        .expect("router");
    let bytes = reply.into_body().collect().await.expect("body").to_bytes();
    serde_json::from_slice(&bytes).expect("json")
}

/// A quote and a stake that name a set, the refusals that carry a shard, and
/// `staking_info` leave no shard id in the log at any level. Red edit: log
/// the request's params, or a refusal's message, anywhere on the way.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_log_line_names_a_shard_of_the_set() {
    let log = Captured::default();
    let writer = log.clone();
    tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish(),
    )
    .expect("this process has one subscriber");

    let dir = TempDir::new().expect("tempdir");
    let node = FakeOwner::holding(Network::Stagenet, 30, ChainState::Synchronized);
    let state = Arc::new(AppState {
        tenants: tokio::sync::Mutex::new(TenantState::new(
            dir.path().to_path_buf(),
            Network::Stagenet,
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
    });
    let created = rpc(
        &state,
        "create_wallet",
        json!({ "name": "quiet", "password": "pw" }),
    )
    .await;
    assert!(created.get("error").is_none(), "{created}");

    // The request, whichever method carries it and however it is refused.
    for (method, params) in [
        ("get_stake_quote", json!({ "shard_ids": SET })),
        ("stake", json!({ "shard_ids": SET, "password": "pw" })),
        (
            "stake",
            json!({ "shard_ids": SET, "storage_bytes": 1, "password": "pw" }),
        ),
        ("staking_info", json!({})),
    ] {
        let reply = rpc(&state, method, params).await;
        assert!(reply.get("error").is_some(), "{method}: {reply}");
    }

    // Every refusal that carries a shard, on its way to the caller.
    let shard = ShardId::from_raw(SET[0]);
    let height = BlockHeight::from_raw(1);
    for refused in [
        StakeError::ShardNotReady {
            shard,
            why: ShardNotReady::NotClosed,
        },
        StakeError::ShardNotReady {
            shard,
            why: ShardNotReady::NotFinal {
                closed_at: height,
                final_at: height,
                as_of: height,
            },
        },
        StakeError::InvalidShardChoice(InvalidShardChoice::Duplicate { shard }),
        StakeError::Fill(CompleteTreeFillError::Fill(FillFailure::DaemonMismatch {
            shard,
            detail: "a running total".into(),
        })),
        StakeError::Fill(CompleteTreeFillError::Fill(FillFailure::StoreFailed {
            shard,
            detail: "the disk".into(),
        })),
    ] {
        let answered = WalletRpcError::from(refused);
        assert!(
            format!("{} {:?}", answered.message(), answered.data()).contains(MARK),
            "the caller is told which shard: {answered:?}"
        );
    }

    // The wallet is open and worked; its log is not empty, and says nothing.
    tracing::info!("the capture is live");
    let said = log.text();
    assert!(said.contains("the capture is live"));
    let line = said.lines().find(|line| line.contains(MARK));
    assert_eq!(line, None, "a log line names a shard of the set");
}
