// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Archival principal staking **actions**: the exit pair `unstake` /
//! `collect_unstaked`, and WR-Q2's `acknowledge_staking_outcome`.
//!
//! Its own module rather than growth on [`crate::staking`] (which stays the
//! read-only projection surface). The params discipline is the F-1 pin —
//! every params struct here carries `#[serde(deny_unknown_fields)]`, so a
//! client sending `fee` / `amount` / `p_slot` gets `-32602` instead of
//! having the extra key silently dropped. That rejection is the *actual
//! enforcement* of the contract's `additionalProperties: false`; the yaml
//! alone enforces nothing.
//! The stake verb itself is `stake` (`crate::lifecycle`, `SINGLE_STAKE_ENTRY.md`
//! SV-Q1).

use serde::Deserialize;
use serde_json::Value;
use shekyl_engine_core::{CollectOutcome, StakeFacade, SweepPass, UnstakeOutcome};

use shekyl_wallet_contract::wire_names;

use crate::error::WalletRpcError;
use crate::params::{parse_optional_object, parse_required_object};
use crate::tenant::{require_open_engine, AtTip, TenantState};
use crate::types::{
    AcknowledgeStakingOutcomeParams, AcknowledgeStakingOutcomeResult, CollectUnstakedResult,
    SweepPassView, UnstakeResult, UnstakeStopped,
};
use shekyl_engine_state::pending_post_block::RecordKind;
use shekyl_wallet_contract::StakingRecordKind;

/// `acknowledge_staking_outcome` — clear every ending of `kind`, across the
/// wallet's staking identities, written at or below `through_height`, so
/// `staking_info.outcomes` stops reporting it (WR-Q2, ruled 2026-10-17).
/// Names no identity or slot (WR-Q5): `deny_unknown_fields` refuses
/// `p_slot` with `-32602`. Idempotent: `cleared: 0` when there was nothing
/// to clear.
pub(crate) async fn acknowledge_staking_outcome(
    tenants: &tokio::sync::Mutex<TenantState>,
    params: &Value,
) -> Result<Value, WalletRpcError> {
    let p: AcknowledgeStakingOutcomeParams =
        parse_required_object(params, "acknowledge_staking_outcome")?;
    let kind = match p.kind {
        StakingRecordKind::Stake => RecordKind::Post,
        StakingRecordKind::Claim => RecordKind::Claim,
        StakingRecordKind::Drain => RecordKind::Drain,
        StakingRecordKind::Exit => RecordKind::Release,
    };
    let shared = require_open_engine(tenants).await?;
    let through = shekyl_types::BlockHeight::from_raw(p.through_height);
    let cleared = StakeFacade::acknowledge_staking_outcome(shared, kind, through)
        .await
        .map_err(|e| match e {
            shekyl_engine_core::AcknowledgeOutcomeError::RecordsNotLoaded(fault) => fault.into(),
            e @ shekyl_engine_core::AcknowledgeOutcomeError::State { .. } => {
                tracing::warn!(error = %e, "acknowledge_staking_outcome failed");
                WalletRpcError::InternalError("staking state failed to load".into())
            }
        })?;
    let cleared = u64::try_from(cleared).unwrap_or(u64::MAX);
    serde_json::to_value(AcknowledgeStakingOutcomeResult { cleared }).map_err(|e| {
        WalletRpcError::InternalError(format!("serialize acknowledge_staking_outcome: {e}"))
    })
}

/// Project the Engine's [`CollectOutcome`] onto the wire's tagged result.
fn collect_result(outcome: CollectOutcome) -> CollectUnstakedResult {
    let view = |pass: SweepPass| SweepPassView {
        tx_hash: pass.tx_hash.to_string(),
        swept: pass.swept.into(),
        another_pool_remains: pass.another_pool_remains,
    };
    match outcome {
        CollectOutcome::Swept(pass) => CollectUnstakedResult::Swept(view(pass)),
        CollectOutcome::Queued(pass) => CollectUnstakedResult::Queued(view(pass)),
        CollectOutcome::NothingLeft => CollectUnstakedResult::NothingLeft,
    }
}

/// Params for `unstake` and `collect_unstaked`: none. The wire never names
/// a slot, a fee, or a destination — both verbs resolve their slot
/// engine-side (the `first_stake` precedent) — and `deny_unknown_fields`
/// is what makes those absences enforced rather than prose (F-1): a client
/// steering with `p_slot` / `amount` / `fee` gets `-32602`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExitParams {}
wire_names!(["stake"] struct ExitParams {});

/// `unstake` — stop the first live-bonded persona not already stopped
/// (`SINGLE_STAKE_ENTRY.md` SV-Q5). **The irreversible step**: a stopped
/// persona is not served again, and its exit, sent by the wallet once its
/// cooldown ends, debits the bond to zero for good. The CLI carries the
/// confirmation prompt (prompts are CLI-side, not RPC-side); this method
/// stops on call.
pub(crate) async fn unstake(params: &Value, at_tip: AtTip<'_>) -> Result<Value, WalletRpcError> {
    let _p: ExitParams = parse_optional_object(params, "unstake")?;
    let shared = at_tip.reached().await?.checked().await?;
    let outcome = StakeFacade::unstake(shared).await?;
    let result = match outcome {
        UnstakeOutcome::Stopped { onion_down } => {
            UnstakeResult::Stopped(UnstakeStopped { onion_down })
        }
        UnstakeOutcome::Withdrawn => UnstakeResult::Withdrawn,
    };
    serde_json::to_value(result)
        .map_err(|e| WalletRpcError::InternalError(format!("serialize unstake: {e}")))
}

/// `collect_unstaked` — drain one slot's exit keys, where a release paid the
/// stake back, to this wallet's own address: the drain the wallet runs by
/// itself at each chain advance, asked for now (`INPUT_GRAMMAR.md`
/// IG-Q135). [`CollectUnstakedResult`] carries `another_pool_remains`:
/// another slot's exit keys, or this slot's outputs the sweep did not take,
/// can still be left to collect. `nothing-left` means
/// the collection is already complete.
pub(crate) async fn collect_unstaked(
    params: &Value,
    at_tip: AtTip<'_>,
) -> Result<Value, WalletRpcError> {
    let _p: ExitParams = parse_optional_object(params, "collect_unstaked")?;
    let shared = at_tip.reached().await?.checked().await?;
    let result = collect_result(StakeFacade::collect_unstaked(shared).await?);
    serde_json::to_value(result)
        .map_err(|e| WalletRpcError::InternalError(format!("serialize collect_unstaked: {e}")))
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use shekyl_types::TxHash;

    use super::*;

    /// The F-1 pin, at the deserializer (the actual enforcement): an extra
    /// key is a params error, never silently dropped. This bites against
    /// removing `deny_unknown_fields` from any params struct here; the HTTP
    /// suite covers the same property end-to-end with the wire `-32602`
    /// code. The exit pair is in scope: a `p_slot` / `amount` / `fee` on
    /// `unstake` or `collect_unstaked` is the anti-shape this PR refuses.
    #[test]
    fn extra_params_are_rejected_not_dropped() {
        for (method, bad) in [
            ("unstake", json!({ "p_slot": 1 })),
            ("unstake", json!({ "amount": "5" })),
            ("unstake", json!({ "fee": "1" })),
            ("collect_unstaked", json!({ "p_slot": 1 })),
            ("collect_unstaked", json!({ "amount": "5" })),
            ("collect_unstaked", json!({ "fee": "1" })),
        ] {
            let err = parse_optional_object::<ExitParams>(&bad, method).expect_err("must reject");
            assert!(
                matches!(err, WalletRpcError::InvalidParams(_)),
                "{method} {bad}: {err:?}"
            );
        }

        // And the well-formed shapes still parse.
        parse_optional_object::<ExitParams>(&Value::Null, "unstake")
            .expect("omitted unstake params");
        parse_optional_object::<ExitParams>(&json!({}), "collect_unstaked")
            .expect("empty collect_unstaked params");
    }

    /// `CollectUnstakedResult` is internally tagged: swept and queued carry
    /// the same three required fields. A pass sweeps one slot's exit keys.
    /// `another_pool_remains` is what that sweep did not finish: another
    /// slot, or outputs this sweep left. A missing `another_pool_remains`
    /// cannot deserialize: omitting it would let one slot's collection
    /// read as the whole collection being done. nothing-left carries only
    /// the tag.
    #[test]
    fn collect_unstaked_result_arms_match_the_contract_shapes() {
        let pass = SweepPass {
            tx_hash: TxHash::from_bytes([0xab; 32]),
            swept: shekyl_units::AtomicUnits::from_raw(100),
            another_pool_remains: true,
        };
        // Red edit: fold `Queued` into `Swept`.
        for (outcome, status) in [
            (CollectOutcome::Swept(pass), "swept"),
            (CollectOutcome::Queued(pass), "queued"),
        ] {
            let wire = serde_json::to_value(collect_result(outcome)).expect("serialize");
            assert_eq!(
                wire,
                json!({
                    "status": status,
                    "tx_hash": "ab".repeat(32),
                    "swept": "100",
                    "another_pool_remains": true,
                })
            );
        }

        let no_lane = serde_json::from_value::<CollectUnstakedResult>(json!({
            "status": "swept",
            "tx_hash": "ab".repeat(32),
            "swept": "100"
        }));
        assert!(
            no_lane.is_err(),
            "swept without another_pool_remains must not deserialize — one \
             persona's collection must not read as the lane being done: {no_lane:?}"
        );

        let done = serde_json::to_value(CollectUnstakedResult::NothingLeft).expect("serialize");
        assert_eq!(done, json!({ "status": "nothing-left" }));
    }
}
