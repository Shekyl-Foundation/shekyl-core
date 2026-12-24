// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Send-lifecycle JSON-RPC methods (Phase 4b; `abandon_tx` PR-SJ-3).
//!
//! `build_pending_tx`, `submit_pending_tx`, `discard_pending_tx`,
//! `abandon_tx`. Transaction notes live in [`crate::notes`] (SJ-DQ-7) —
//! they are not send-lifecycle state.

use serde::Deserialize;
use serde_json::Value;
use shekyl_engine_core::{
    FeePriority, ReservationId, TxDestination, TxHash, TxRecipient, TxRequest,
};

use shekyl_units::AtomicUnitsString;
use shekyl_wallet_contract::wire_names;

use crate::error::WalletRpcError;
use crate::params::{parse_hex32, parse_required_object, parse_rid};
use crate::project::{pending_tx_result, submit_pending_tx_result, tx_alarm_view};
use crate::tenant::{require_open_engine, AtTip, TenantState};
use crate::types::{AbandonTxResult, DiscardPendingTxResult, TransferState};

/// One recipient in `build_pending_tx` params. `rid` is the contract's
/// `TxRecipient.rid`: the payment request this send answers, echoed in the
/// output's encrypted label.
#[derive(Debug, Deserialize)]
pub(crate) struct TxRecipientParams {
    address: String,
    amount: AtomicUnitsString,
    rid: Option<String>,
}
wire_names!(["tx"] struct TxRecipientParams { address, amount, rid });

/// Params for `build_pending_tx`.
#[derive(Debug, Deserialize)]
pub(crate) struct BuildPendingTxParams {
    recipients: Vec<TxRecipientParams>,
    /// One of the three tiers, lowercase (IG-Q52). Anything else, an
    /// uppercase name or a `{custom: …}` rate, is refused `-32602` by the
    /// type, naming the closed set.
    priority: FeePriority,
}
wire_names!(["tx"] struct BuildPendingTxParams { recipients, priority });

/// Params for `submit_pending_tx`.
#[derive(Debug, Deserialize)]
pub(crate) struct SubmitPendingTxParams {
    pending_tx_id: String,
    seen_gen: i64,
}
wire_names!(["tx"] struct SubmitPendingTxParams { pending_tx_id, seen_gen });

/// Params for `discard_pending_tx`.
#[derive(Debug, Deserialize)]
pub(crate) struct DiscardPendingTxParams {
    pending_tx_id: String,
}
wire_names!(["tx"] struct DiscardPendingTxParams { pending_tx_id });

/// Params for `abandon_tx`.
#[derive(Debug, Deserialize)]
pub(crate) struct AbandonTxParams {
    tx_hash: String,
}
wire_names!(["tx"] struct AbandonTxParams { tx_hash });

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TxResendParams {
    id: String,
}
wire_names!(["tx"] struct TxResendParams { id });

pub(crate) async fn build_pending_tx(
    tenants: &tokio::sync::Mutex<TenantState>,
    params: &Value,
    at_tip: AtTip<'_>,
) -> Result<Value, WalletRpcError> {
    let p: BuildPendingTxParams = parse_required_object(params, "build_pending_tx")?;
    if p.recipients.is_empty() {
        return Err(WalletRpcError::InvalidParams(
            "build_pending_tx requires at least one recipient".into(),
        ));
    }
    let request = TxRequest {
        recipients: p
            .recipients
            .into_iter()
            .map(|r| {
                Ok(TxRecipient {
                    destination: TxDestination::Address(r.address),
                    amount_atomic_units: r.amount.to_atomic_units(),
                    rid: r.rid.as_deref().map(parse_rid).transpose()?,
                })
            })
            .collect::<Result<Vec<_>, WalletRpcError>>()?,
        priority: p.priority,
    };

    // The recipients are the request's own: refused for their shape before
    // the gate, whatever the wallet's state.
    let network = tenants.lock().await.network;
    request.check_recipients(network)?;
    let gated = at_tip.reached().await?;
    // W-B step 1: build runs under a *read* lock — the slow FCMP++
    // assembly lives inside `LocalPendingTx`'s interior mutability behind
    // an engine-owned permit of one (network observable unchanged:
    // serialized `AssembleTx`), so concurrent read RPCs (`get_balance`,
    // `get_height`, `get_transfers`) are no longer stalled behind a
    // build.
    //
    // This lock orders nothing against `refresh`: the refresh driver and
    // its ledger merge take *read* guards too (`Engine::start_refresh`),
    // so a merge could always land while a build ran, and can now land
    // mid-build. Build owns that: it re-validates its selected inputs
    // under the state lock at the commit boundary
    // (`revalidate_selected_inputs`) and refuses rather than hand back a
    // `PendingTx` the merge already invalidated.
    let engine = gated.read().await?;
    let pending = engine.build_pending_tx(&request).await?;
    let result = pending_tx_result(&pending);
    serde_json::to_value(result)
        .map_err(|e| WalletRpcError::InternalError(format!("serialize build_pending_tx: {e}")))
}

pub(crate) async fn submit_pending_tx(
    tenants: &tokio::sync::Mutex<TenantState>,
    params: &Value,
) -> Result<Value, WalletRpcError> {
    let p: SubmitPendingTxParams = parse_required_object(params, "submit_pending_tx")?;
    let id = parse_reservation_id(&p.pending_tx_id)?;
    let seen_gen = u64::try_from(p.seen_gen).map_err(|_| {
        WalletRpcError::InvalidParams("seen_gen must be a non-negative integer".into())
    })?;

    let shared = require_open_engine(tenants).await?;
    // Same interior-mutability insight as build (W-B review): submit
    // mutates under `LocalPendingTx`'s own state lock and awaits the
    // daemon under that implementor — exclusive Engine borrow only
    // stalled concurrent read RPCs for the network round-trip. Submit's
    // own slow segment work (the stale-reference re-anchor) takes the
    // same build permit, so the serialized `AssembleTx` observable holds
    // across build and submit alike.
    let engine = shared.read().await;
    let outcome = engine.submit_pending_tx(id, seen_gen).await?;
    let result = submit_pending_tx_result(&outcome);
    serde_json::to_value(result)
        .map_err(|e| WalletRpcError::InternalError(format!("serialize submit_pending_tx: {e}")))
}

pub(crate) async fn discard_pending_tx(
    tenants: &tokio::sync::Mutex<TenantState>,
    params: &Value,
) -> Result<Value, WalletRpcError> {
    let p: DiscardPendingTxParams = parse_required_object(params, "discard_pending_tx")?;
    let id = parse_reservation_id(&p.pending_tx_id)?;

    let shared = require_open_engine(tenants).await?;
    // Discard is a short pending-tx state mutation under interior
    // mutability; exclusive Engine borrow is not required.
    let engine = shared.read().await;
    // Engine maps unknown handles to Ok(()) (idempotent discard).
    engine.discard_pending_tx(id)?;
    let result = DiscardPendingTxResult {};
    serde_json::to_value(result)
        .map_err(|e| WalletRpcError::InternalError(format!("serialize discard_pending_tx: {e}")))
}

/// `abandon_tx` (`WALLET_SEND_RECORD.md` P3-4 / SJ-DQ-8, PR-SJ-3): the
/// user-authored give-up on a dispatched send. The journal row moves to
/// `Abandoned` and its retention reference migrates off the pending set
/// (keys retained — the OUTBOUND proof still works). Idempotent; there
/// is deliberately **no force path** (`-29108` names the refusing
/// state; row hiding is deletion's job, not abandon's).
pub(crate) async fn abandon_tx(
    tenants: &tokio::sync::Mutex<TenantState>,
    params: &Value,
) -> Result<Value, WalletRpcError> {
    let p: AbandonTxParams = parse_required_object(params, "abandon_tx")?;
    let txid = parse_hex32(&p.tx_hash).ok_or_else(|| {
        WalletRpcError::InvalidParams(
            shekyl_wallet_contract::canonical_hex::invalid_hex32_message("tx_hash"),
        )
    })?;

    let shared = require_open_engine(tenants).await?;
    // Abandon is a message to the ledger owner, which drives its own
    // crash-atomic save; exclusive Engine borrow is not required (same
    // shape as discard).
    let engine = shared.read().await;
    engine
        .abandon_tx_persisted(TxHash::from_bytes(txid))
        .await?;
    // Both outcomes (fresh abandon, idempotent re-abandon) answer with
    // the row's resulting state — the same vocabulary `get_transfers`
    // speaks.
    let result = AbandonTxResult {
        state: TransferState::Abandoned,
    };
    serde_json::to_value(result)
        .map_err(|e| WalletRpcError::InternalError(format!("serialize abandon_tx: {e}")))
}

/// `tx_alarm` (A19): the held sends that need the user's decision —
/// every held send sent before this session, and every one the watchdog
/// has alarmed on in it. Derived from the saved journal each time; the
/// reply is the list itself (Part C: a `list`-shaped read).
pub(crate) async fn tx_alarm(
    tenants: &tokio::sync::Mutex<TenantState>,
    params: &Value,
) -> Result<Value, WalletRpcError> {
    crate::params::require_empty_object(params, "tx_alarm")?;
    let shared = require_open_engine(tenants).await?;
    let engine = shared.read().await;
    let sends: Vec<_> = engine
        .held_sends()
        .list()
        .await?
        .iter()
        .map(tx_alarm_view)
        .collect();
    serde_json::to_value(sends)
        .map_err(|e| WalletRpcError::InternalError(format!("serialize tx_alarm: {e}")))
}

/// `tx_resend` (A19): resend a held send's saved bytes, by the user's
/// decision, and answer the daemon's verdict exactly as
/// `submit_pending_tx` does — the same result, and the same `-29106` /
/// `-29107` refusals. From here the session owns the send.
pub(crate) async fn tx_resend(
    tenants: &tokio::sync::Mutex<TenantState>,
    params: &Value,
) -> Result<Value, WalletRpcError> {
    let p: TxResendParams = parse_required_object(params, "tx_resend")?;
    let txid = parse_hex32(&p.id).ok_or_else(|| {
        WalletRpcError::InvalidParams(
            shekyl_wallet_contract::canonical_hex::invalid_hex32_message("id"),
        )
    })?;
    let shared = require_open_engine(tenants).await?;
    let engine = shared.read().await;
    let receipt = engine.held_sends().resend(TxHash::from_bytes(txid)).await?;
    let result = submit_pending_tx_result(&receipt);
    serde_json::to_value(result)
        .map_err(|e| WalletRpcError::InternalError(format!("serialize tx_resend: {e}")))
}

fn parse_reservation_id(s: &str) -> Result<ReservationId, WalletRpcError> {
    let raw: u64 = s.parse().map_err(|_| {
        WalletRpcError::InvalidParams("pending_tx_id must be a decimal reservation id".into())
    })?;
    Ok(ReservationId::from_raw(raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(priority: &Value) -> Result<BuildPendingTxParams, WalletRpcError> {
        parse_required_object(
            &serde_json::json!({ "recipients": [], "priority": priority }),
            "build_pending_tx",
        )
    }

    /// The three tiers parse by their lowercase names.
    #[test]
    fn the_three_tiers_parse_by_name() {
        for (name, tier) in [
            ("economy", FeePriority::Economy),
            ("standard", FeePriority::Standard),
            ("high", FeePriority::High),
        ] {
            assert_eq!(params(&Value::from(name)).unwrap().priority, tier);
        }
    }

    /// An uppercase name, the retired `PRIORITY` and a `{custom: …}` rate
    /// are each refused `-32602`, and the refusal names the closed set.
    #[test]
    fn anything_but_a_tier_name_is_refused_naming_the_set() {
        for refused in [
            Value::from("STANDARD"),
            Value::from("PRIORITY"),
            Value::from("priority"),
            serde_json::json!({ "custom": "42" }),
        ] {
            match params(&refused) {
                Err(WalletRpcError::InvalidParams(msg)) => {
                    assert!(
                        msg.contains("`economy`, `standard`, `high`"),
                        "{refused}: {msg}"
                    );
                }
                other => panic!("{refused}: {other:?}"),
            }
        }
    }
}
