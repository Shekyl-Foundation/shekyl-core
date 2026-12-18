// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Sync JSON-RPC methods (`ENGINE_CADENCE_DRIVER.md` §3 leg 7).
//!
//! The cadence driver's sync leg is the wallet's only scanner. `refresh` is
//! a request to it and returns once the wallet reaches the node's tip as of
//! the request; `rescan_blockchain` asks it to stop at its next chunk
//! boundary, reset, and rescan. Neither scans here, so neither can meet a
//! second scanner. The process-level tenant mutex is not held across the
//! wait: clone the shared Engine under a short hold, then wait (see
//! [`crate::tenant`]), and a server stop ends the wait as
//! `-29204 REFRESH_CANCELLED`.

use serde_json::Value;
use shekyl_engine_core::Engine;

use crate::error::WalletRpcError;
use crate::params::require_empty_object;
use crate::project::{refresh_result, rescan_result, wallet_height};
use crate::tenant::{require_open_engine, until_stopping, TenantState};

pub(crate) async fn refresh(
    tenants: &tokio::sync::Mutex<TenantState>,
    params: &Value,
) -> Result<Value, WalletRpcError> {
    require_empty_object(params, "refresh")?;

    // Clone the shared Engine handle under a short tenant-mutex hold;
    // do not keep the tenant mutex across the refresh await.
    let engine = require_open_engine(tenants).await?;

    let summary = until_stopping(tenants, Engine::refresh_to_tip(&engine)).await?;
    let synced_height = {
        let engine = engine.read().await;
        let ledger = engine.ledger();
        wallet_height(engine.wallet_position(&ledger.ledger))?
    };
    let result = refresh_result(&summary, synced_height);
    serde_json::to_value(result)
        .map_err(|e| WalletRpcError::InternalError(format!("serialize refresh: {e}")))
}

/// `rescan_blockchain`: rebuild the wallet's history from the chain.
///
/// Destructive by contract, so the refusals matter as much as the happy
/// path. The node's refusals come before the request reaches the leg —
/// unreachable (`-29201`), syncing (`-29229`) — and the leg raises the
/// rest before it resets anything: in-flight transactions whose spend
/// record a replay cannot rebuild (`-29202`). A client that sees any of
/// those knows the wallet is untouched. A failure after the reset is
/// durable maps to `-29203 RESCAN_INCOMPLETE`, except a rollback past
/// finality, which is `-29211 RESYNC_REQUIRED` with `history_cleared` —
/// the reset emptied history and left the curve-tree file. Never `-29201`
/// (untouched) and never a catch-all `-32603` that would hide the
/// durability claim from clients that only handle `-29203`.
pub(crate) async fn rescan_blockchain(
    tenants: &tokio::sync::Mutex<TenantState>,
    params: &Value,
) -> Result<Value, WalletRpcError> {
    require_empty_object(params, "rescan_blockchain")?;

    let engine = require_open_engine(tenants).await?;

    let summary = until_stopping(tenants, Engine::rescan_from_floor(&engine)).await?;
    let synced_height = {
        let engine = engine.read().await;
        let ledger = engine.ledger();
        wallet_height(engine.wallet_position(&ledger.ledger))?
    };
    // OpenAPI `RescanBlockchainResult` omits `reorg_fork_height`.
    let result = rescan_result(&summary, synced_height);
    serde_json::to_value(result)
        .map_err(|e| WalletRpcError::InternalError(format!("serialize rescan: {e}")))
}
