// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `wallet_alarm` and `wallet_alarm_acknowledge` (OA-1) on the wallet RPC.
//!
//! The board's types and the functions that read and acknowledge it are the
//! contract's (`shekyl_wallet_contract::wallet_alarm`, which also says who
//! may read the board and why reading it opens no covert channel). These
//! handlers parse the params, take the open wallet's board and call them.

use serde_json::Value;
use shekyl_wallet_contract::wallet_alarm::{self as board, WalletAlarmAcknowledgeParams};

use crate::error::WalletRpcError;
use crate::params::{parse_required_object, require_empty_object};
use crate::tenant::{require_open_engine, TenantState};

/// `wallet_alarm`: the board as it stands.
pub(crate) async fn wallet_alarm(
    tenants: &tokio::sync::Mutex<TenantState>,
    params: &Value,
) -> Result<Value, WalletRpcError> {
    require_empty_object(params, "wallet_alarm")?;
    let shared = require_open_engine(tenants).await?;
    let result = board::wallet_alarm(&shared.read().await.operator_alarms());
    serde_json::to_value(result)
        .map_err(|e| WalletRpcError::InternalError(format!("serialize wallet_alarm: {e}")))
}

/// `wallet_alarm_acknowledge`: clear the outstanding fault the operator
/// was shown. A live fault is not in the queue, so this cannot silence one
/// that is still happening.
pub(crate) async fn wallet_alarm_acknowledge(
    tenants: &tokio::sync::Mutex<TenantState>,
    params: &Value,
) -> Result<Value, WalletRpcError> {
    let p: WalletAlarmAcknowledgeParams =
        parse_required_object(params, "wallet_alarm_acknowledge")?;
    let shared = require_open_engine(tenants).await?;
    let result = board::wallet_alarm_acknowledge(&shared.read().await.operator_alarms(), p);
    serde_json::to_value(result).map_err(|e| {
        WalletRpcError::InternalError(format!("serialize wallet_alarm_acknowledge: {e}"))
    })
}
