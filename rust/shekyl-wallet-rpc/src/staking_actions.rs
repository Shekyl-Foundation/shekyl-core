// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Archival principal staking **actions**: WI-RPC-5's
//! `get_drain_balance` and `drain`, PR-C's exit pair `unstake` /
//! `collect_unstaked`, and WR-Q2's `acknowledge_staking_outcome`.
//!
//! Its own module rather than growth on [`crate::staking`] (which stays the
//! read-only projection surface): every method here moves money or reads the
//! value-out leg, and their params discipline is the F-1 pin — every params
//! struct here carries `#[serde(deny_unknown_fields)]`, so a client sending
//! `fee` / `destination` / `p_slot` next to `amount` gets `-32602` instead of
//! having the extra key silently dropped. That rejection is the *actual
//! enforcement* of the contract's `additionalProperties: false`; the yaml
//! alone enforces nothing.
//! The stake verb itself is `stake` (`crate::lifecycle`, `SINGLE_STAKE_ENTRY.md`
//! SV-Q1).

use serde::Deserialize;
use serde_json::Value;
use shekyl_engine_core::{
    CollectOutcome, DrainBalanceReadError, DrainOutcome, StakeFacade, SweepPass, UnstakeOutcome,
};

use shekyl_units::AtomicUnitsString;
use shekyl_wallet_contract::wire_names;

use crate::error::WalletRpcError;
use crate::params::{parse_optional_object, parse_required_object};
use crate::tenant::{require_open_engine, AtTip, TenantState};
use crate::types::{
    AcknowledgeStakingOutcomeParams, AcknowledgeStakingOutcomeResult, CollectUnstakedResult,
    DrainBalanceReady, DrainBalanceSyncing, DrainResult, DrainVerdictView, GetDrainBalanceResult,
    StakingRecordKind, SweepPassView, UnstakeResult, UnstakeStopped,
};
use shekyl_engine_state::pending_post_block::RecordKind;

/// Params for `drain`: `{ amount }` only — **no `fee`, no `destination`, no
/// `p_slot`**, and `deny_unknown_fields` is what makes those absences
/// enforced rather than prose (F-1). The fee is the canonical P-lane fee
/// quoted inside the Engine, the destination is engine-pinned to this
/// wallet's primary address (T-DS-3), and the persona is the live active
/// persona resolved from actor state.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DrainParams {
    /// Decimal atomic-units string — the payment (user intent, F-D2: never
    /// pre-filled from a reward vector).
    amount: AtomicUnitsString,
}
wire_names!(["stake"] struct DrainParams { amount });

/// Params for `get_drain_balance`: none. Deserialized through serde (rather
/// than `require_empty_object`) so the rejection mechanism is the same
/// `deny_unknown_fields` gate the other two methods use.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GetDrainBalanceParams {}
wire_names!(["stake"] struct GetDrainBalanceParams {});

/// `get_drain_balance` — the aggregate drainable `P` scalar, **scoped to
/// the live active persona** (the same slot-scoped set `drain` can spend,
/// so the advertised figure is affordable by construction), two-armed
/// (F-D2 / rule 82): `ready` with the amount, or `syncing` with a
/// scalar-free detail — **never `"0"` while syncing**. A non-staker, an
/// idle staker (no active persona — `drain` would refuse `-29508`), or a
/// staker that has scanned nothing is an honest `ready` zero: nothing is
/// drainable right now, which is a true answer, not a placeholder.
pub(crate) async fn get_drain_balance(
    params: &Value,
    at_tip: AtTip<'_>,
) -> Result<Value, WalletRpcError> {
    let _p: GetDrainBalanceParams = parse_optional_object(params, "get_drain_balance")?;
    let gated = at_tip.reached().await?;
    let aggregate = StakeFacade::drain_balance_aggregate(gated.engine().clone()).await;
    // Checked after the read: a rescan reset since the gate would have
    // emptied what the facade summed.
    drop(gated.read().await?);
    let result = drain_balance_result(aggregate)?;
    serde_json::to_value(result)
        .map_err(|e| WalletRpcError::InternalError(format!("serialize get_drain_balance: {e}")))
}

/// Map the engine's aggregate-read outcome onto the two-armed wire contract
/// — a pure function so the fail-closed arm is unit-testable (the corrupt
/// seal that produces a real `State` error is not constructible through the
/// HTTP fixture).
///
/// The `State` arm **fails closed** (an error, never a zero): collapsing it
/// to `Ready { spendable: "0" }` would render a corrupt read as a plausible
/// drained-to-zero balance — the exact fail-open F-D2/rule 82 forbids.
/// Category-only on the wire; the engine's rendering is public text but
/// stays in the server log like every other internal fault.
fn drain_balance_result(
    outcome: Result<shekyl_units::AtomicUnits, DrainBalanceReadError>,
) -> Result<GetDrainBalanceResult, WalletRpcError> {
    match outcome {
        Ok(spendable) => Ok(GetDrainBalanceResult::Ready(DrainBalanceReady {
            spendable: spendable.into(),
        })),
        Err(DrainBalanceReadError::Unanchorable { detail }) => {
            Ok(GetDrainBalanceResult::Syncing(DrainBalanceSyncing {
                detail: detail.to_owned(),
            }))
        }
        Err(DrainBalanceReadError::State { detail }) => {
            tracing::warn!(detail = %detail, "drain balance read failed");
            Err(WalletRpcError::InternalError(
                "drain balance read failed".into(),
            ))
        }
    }
}

/// `drain` — move `amount` from the live active persona's staking pool back
/// to this wallet's own principal balance. Seals before it sends
/// (persist-then-dispatch) and submits in the same call; there is no
/// confirm step, and the one-live-drain seal (`-29511`) is the in-flight
/// brake.
pub(crate) async fn drain(params: &Value, at_tip: AtTip<'_>) -> Result<Value, WalletRpcError> {
    let p: DrainParams = parse_required_object(params, "drain")?;
    let payment = p.amount.to_atomic_units();
    // A zero drain is a malformed request, refused at the params boundary
    // (`-32602`) before the wallet gate or any engine/daemon work. Folding
    // it into `-29101` would hand out an unsatisfiable remedy ("lower the
    // payment" has no answer at zero — rule 82); the engine façade carries
    // its own `EmptyRequest` arm for direct embedder callers. `stake`
    // has NO such check: its floor is the engine's bond gate (`-29546`,
    // `ARCHIVAL_BOND_POST_DELAY.md` §3.7), which knows the fee, and
    // `AtomicUnitsString` keeps accepting `"0"`.
    if payment.is_zero() {
        return Err(WalletRpcError::InvalidParams(
            "the drain amount must be greater than zero".into(),
        ));
    }

    let shared = at_tip.reached().await?.checked().await?;
    let outcome = StakeFacade::drain_to_principal(shared, payment).await?;
    let result = drain_result(&outcome);
    serde_json::to_value(result)
        .map_err(|e| WalletRpcError::InternalError(format!("serialize drain: {e}")))
}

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
        .map_err(|e| {
            tracing::warn!(error = %e, "acknowledge_staking_outcome failed");
            WalletRpcError::InternalError("staking state failed to load".into())
        })?;
    let cleared = u64::try_from(cleared).unwrap_or(u64::MAX);
    serde_json::to_value(AcknowledgeStakingOutcomeResult { cleared }).map_err(|e| {
        WalletRpcError::InternalError(format!("serialize acknowledge_staking_outcome: {e}"))
    })
}

/// Project the Engine's [`DrainOutcome`] onto the OpenAPI `DrainResult`
/// shape (`confirmed_height` present iff `ALREADY_IN_CHAIN`).
fn drain_result(outcome: &DrainOutcome) -> DrainResult {
    let (tx_hash, verdict, confirmed_height) = match outcome {
        DrainOutcome::Broadcast { tx_hash } => (tx_hash, DrainVerdictView::Broadcast, None),
        DrainOutcome::Queued { tx_hash } => (tx_hash, DrainVerdictView::Queued, None),
        DrainOutcome::AlreadyInChain { tx_hash, height } => (
            tx_hash,
            DrainVerdictView::AlreadyInChain,
            Some(i64::try_from(*height).unwrap_or(i64::MAX)),
        ),
    };
    DrainResult {
        tx_hash: tx_hash.to_string(),
        verdict,
        confirmed_height,
    }
}

/// Project the Engine's [`CollectOutcome`] onto the wire's tagged result.
fn collect_result(outcome: CollectOutcome) -> CollectUnstakedResult {
    let view = |pass: SweepPass| SweepPassView {
        tx_hash: pass.tx_hash.to_string(),
        swept: pass.swept.into(),
        remainder: pass.remainder.into(),
        another_pool_remains: pass.another_pool_remains,
    };
    match outcome {
        CollectOutcome::Swept(pass) => CollectUnstakedResult::Swept(view(pass)),
        CollectOutcome::Queued(pass) => CollectUnstakedResult::Queued(view(pass)),
        CollectOutcome::NothingLeft => CollectUnstakedResult::NothingLeft,
    }
}

/// Params for `unstake` and `collect_unstaked`: none. The wire never names
/// a slot, a fee, or a destination — both verbs resolve their persona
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

/// `collect_unstaked` — sweep one pass of the released exit collateral to
/// this wallet's principal. The reply carries the two-part completion fact
/// (see [`CollectUnstakedResult`]); `NOTHING_LEFT` means the collection
/// is already complete and the funded-gated retirement proceeds on its own.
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
            ("drain", json!({ "amount": "5", "destination": "shekyl1x" })),
            ("drain", json!({ "amount": "5", "p_slot": 3 })),
            ("drain", json!({ "amount": "5", "fee": "1" })),
        ] {
            let err = parse_required_object::<DrainParams>(&bad, method).expect_err("must reject");
            assert!(
                matches!(err, WalletRpcError::InvalidParams(_)),
                "{method} {bad}: {err:?}"
            );
        }

        let err = parse_optional_object::<GetDrainBalanceParams>(
            &json!({ "p_slot": 1 }),
            "get_drain_balance",
        )
        .expect_err("must reject");
        assert!(matches!(err, WalletRpcError::InvalidParams(_)));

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
        parse_required_object::<DrainParams>(&json!({ "amount": "5" }), "drain")
            .expect("well-formed drain params");
        parse_optional_object::<GetDrainBalanceParams>(&Value::Null, "get_drain_balance")
            .expect("omitted get_drain_balance params");
        parse_optional_object::<ExitParams>(&Value::Null, "unstake")
            .expect("omitted unstake params");
        parse_optional_object::<ExitParams>(&json!({}), "collect_unstaked")
            .expect("empty collect_unstaked params");
    }

    /// The two result arms serialize to the contract's tagged shapes: the
    /// ready arm carries `spendable` and no `detail`; the syncing arm
    /// carries `detail` and **no `spendable`** — there is structurally no
    /// way to render a `"0"` beside `syncing` (rule 82 / F-D2).
    #[test]
    fn drain_balance_result_arms_match_the_contract_shapes() {
        let ready = serde_json::to_value(GetDrainBalanceResult::Ready(DrainBalanceReady {
            spendable: "12345".parse().unwrap(),
        }))
        .expect("serialize");
        assert_eq!(ready, json!({ "status": "ready", "spendable": "12345" }));

        let syncing = serde_json::to_value(GetDrainBalanceResult::Syncing(DrainBalanceSyncing {
            detail: "curve-tree ingest behind the anchor age".into(),
        }))
        .expect("serialize");
        assert_eq!(syncing["status"], "syncing");
        assert!(syncing.get("spendable").is_none(), "{syncing}");
    }

    /// `confirmed_height` is present iff the verdict is `ALREADY_IN_CHAIN` —
    /// the same field discipline as `submit_pending_tx`.
    #[test]
    fn drain_result_confirmed_height_tracks_the_verdict() {
        let hash = TxHash::from_bytes([0xab; 32]);

        let broadcast =
            serde_json::to_value(drain_result(&DrainOutcome::Broadcast { tx_hash: hash }))
                .expect("serialize");
        assert_eq!(broadcast["verdict"], "BROADCAST");
        assert_eq!(broadcast["tx_hash"], "ab".repeat(32));
        assert!(broadcast.get("confirmed_height").is_none());

        // Red edit: fold `Queued` into `Broadcast`.
        let queued = serde_json::to_value(drain_result(&DrainOutcome::Queued { tx_hash: hash }))
            .expect("serialize");
        assert_eq!(queued["verdict"], "QUEUED");
        assert!(queued.get("confirmed_height").is_none());

        let in_chain = serde_json::to_value(drain_result(&DrainOutcome::AlreadyInChain {
            tx_hash: hash,
            height: 4242,
        }))
        .expect("serialize");
        assert_eq!(in_chain["verdict"], "ALREADY_IN_CHAIN");
        assert_eq!(in_chain["confirmed_height"], 4242);
    }

    /// `CollectUnstakedResult` is internally tagged like
    /// `GetDrainBalanceResult`: SWEPT and QUEUED carry the same four required
    /// fields —
    /// neither half of the completion fact is optional (a missing
    /// `remainder` OR a missing `another_pool_remains` cannot deserialize,
    /// so neither the per-slot nor the lane-wide claim can be forged by
    /// omission) — and NOTHING_LEFT carries only the tag.
    #[test]
    fn collect_unstaked_result_arms_match_the_contract_shapes() {
        let pass = SweepPass {
            tx_hash: TxHash::from_bytes([0xab; 32]),
            swept: shekyl_units::AtomicUnits::from_raw(100),
            remainder: shekyl_units::AtomicUnits::from_raw(0),
            another_pool_remains: true,
        };
        // Red edit: fold `Queued` into `Swept`.
        for (outcome, status) in [
            (CollectOutcome::Swept(pass), "SWEPT"),
            (CollectOutcome::Queued(pass), "QUEUED"),
        ] {
            let wire = serde_json::to_value(collect_result(outcome)).expect("serialize");
            assert_eq!(
                wire,
                json!({
                    "status": status,
                    "tx_hash": "ab".repeat(32),
                    "swept": "100",
                    "remainder": "0",
                    "another_pool_remains": true,
                })
            );
        }

        let empty = serde_json::from_value::<CollectUnstakedResult>(json!({
            "status": "SWEPT",
            "tx_hash": "ab".repeat(32),
            "swept": "100",
            "another_pool_remains": false
        }));
        assert!(
            empty.is_err(),
            "SWEPT without remainder must not deserialize: {empty:?}"
        );
        let no_lane = serde_json::from_value::<CollectUnstakedResult>(json!({
            "status": "SWEPT",
            "tx_hash": "ab".repeat(32),
            "swept": "100",
            "remainder": "0"
        }));
        assert!(
            no_lane.is_err(),
            "SWEPT without another_pool_remains must not deserialize — a \
             per-slot 0 alone must not read as lane-wide completion: {no_lane:?}"
        );

        let done = serde_json::to_value(CollectUnstakedResult::NothingLeft).expect("serialize");
        assert_eq!(done, json!({ "status": "NOTHING_LEFT" }));
    }

    /// The engine outcome → wire mapping, all three arms — in particular the
    /// fail-closed `State` arm: a non-transient read fault answers `-32603`,
    /// NEVER `Ready {"0"}` (the fail-open would render a corrupt read as a
    /// plausible drained-to-zero balance — F-D2 / rule 82). Unit-level
    /// because a real corrupt seal is not constructible through the HTTP
    /// fixture; the arm was previously only hand-described in a comment.
    #[test]
    fn drain_balance_outcome_maps_ready_syncing_and_fail_closed() {
        use shekyl_engine_core::DrainBalanceReadError;
        use shekyl_units::AtomicUnits;

        let ready = drain_balance_result(Ok(AtomicUnits::from_raw(42_000))).expect("ready");
        assert!(matches!(
            &ready,
            GetDrainBalanceResult::Ready(DrainBalanceReady { spendable })
                if spendable.to_string() == "42000"
        ));

        let syncing = drain_balance_result(Err(DrainBalanceReadError::Unanchorable {
            detail: "curve-tree ingest behind the anchor age",
        }))
        .expect("syncing is a result arm, not an error");
        assert!(matches!(&syncing, GetDrainBalanceResult::Syncing { .. }));

        let err = drain_balance_result(Err(DrainBalanceReadError::State {
            detail: "seal version refused".into(),
        }))
        .expect_err("a state fault must fail closed, never render a zero");
        assert!(matches!(err, WalletRpcError::InternalError(_)), "{err:?}");
    }
}
