// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Staking read-only JSON-RPC methods (WI-RPC-1).
//!
//! Pure projections of [`shekyl_engine_core::Engine::stake`] /
//! [`shekyl_engine_core::StakeFacade::staking_read_view`], the one
//! authoritative aggregation over the sealed pscan / pending-post records —
//! never the `bonded_slots` hint. Every method here is read-only (`&self`
//! under the engine read guard). The façade is always a view, so non-stakers
//! get honest zeros rather than a missing-handle error. Staking *actions*
//! (unstake, claim) are out of scope: they land on
//! [`shekyl_engine_core::StakeFacade`] when reachable.
//!
//! `get_balance` / `get_wallet_info` read through the engine's own
//! `StakeFacade::balance_snapshot` / `balance_view`: one message to the
//! ledger owner each, so the degrade/loud split lives in engine-core, once,
//! for this server and the desktop wallet alike; [`map_balance_view`] is the
//! only balance-side mapping left here.

use std::sync::Arc;

use serde::Deserialize;
use serde_json::{json, Value};
use shekyl_engine_core::{
    Engine, InFlightRecord, ReportedOutcome, ServingStatus, SoloSigner, StakeFacade, StakedOutput,
    StakingReadView,
};
use shekyl_types::BlockHeight;
use shekyl_wallet_contract::keyword::Open;
use shekyl_wallet_contract::stake_request::{
    StakeChoiceParams, StakeConfirmParams, StakeQuoteResult, STAKE_CANCEL, STAKE_CONFIRM,
    STAKE_QUOTE,
};
use shekyl_wallet_contract::wire_names;
use shekyl_wallet_contract::wire_words::ServingPostureWord;
use shekyl_wallet_contract::{
    StakingOutcome, StakingOutcomeFunds, StakingRecordKind, StakingRecordState,
};

use crate::error::WalletRpcError;
use crate::params::{parse_optional_object, parse_required_object, require_empty_object};
use crate::tenant::{require_open_engine, AtTip, Gated, TenantState};
use crate::types::{
    AtomicUnitsString, GetStakedBalanceResult, GetStakedOutputsResult, InFlightEntry,
    ServingCutsView, StakedOutputView, StakingDetail, StakingInfoDetailResult, StakingInfoResult,
    StakingOutcomeEntry,
};

/// Params for `get_staked_outputs`.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct GetStakedOutputsParams {
    /// Accepted for wire-shape stability; the authoritative set contains
    /// only finality-confirmed outputs at V3.0, so `false` changes nothing.
    #[allow(dead_code)]
    confirmed_only: Option<bool>,
}
wire_names!(["stake"] struct GetStakedOutputsParams { confirmed_only });

pub(crate) async fn get_staked_balance(
    params: &Value,
    at_tip: AtTip<'_>,
) -> Result<Value, WalletRpcError> {
    require_empty_object(params, "get_staked_balance")?;
    let view = read_view(&at_tip.reached().await?).await?;
    serde_json::to_value(balance_result(&view))
        .map_err(|e| WalletRpcError::InternalError(format!("serialize get_staked_balance: {e}")))
}

pub(crate) async fn get_staked_outputs(
    params: &Value,
    at_tip: AtTip<'_>,
) -> Result<Value, WalletRpcError> {
    let _p: GetStakedOutputsParams = parse_optional_object(params, "get_staked_outputs")?;
    let view = read_view(&at_tip.reached().await?).await?;
    let result = GetStakedOutputsResult {
        staked_outputs: view.outputs.iter().map(staked_output_view).collect(),
    };
    serde_json::to_value(result)
        .map_err(|e| WalletRpcError::InternalError(format!("serialize get_staked_outputs: {e}")))
}

/// `shard_alarm` (`WSS-Q17`): the last check of the persona's body store
/// that completed this session, and the shards the bond owes that the store
/// did not hold or could not verify, with what the refill did. A view, in
/// the `tx_alarm` shape: re-derived each open by the cadence driver's
/// body-store leg, never persisted.
pub(crate) async fn shard_alarm(
    tenants: &tokio::sync::Mutex<TenantState>,
    params: &Value,
) -> Result<Value, WalletRpcError> {
    require_empty_object(params, "shard_alarm")?;
    let report = {
        let state = tenants.lock().await;
        state.tenant.engine().ok_or(WalletRpcError::WalletClosed)?;
        state.tenant.shard_alarm_report()
    };
    serde_json::to_value(crate::project::shard_alarm_result(&report))
        .map_err(|e| WalletRpcError::InternalError(format!("serialize shard_alarm: {e}")))
}

/// `stake_quote` (`MARKET_STAKE_ENTRY.md` SL-D10): what a market stake
/// would commit its user to, shown before `stake` is called. Reads only.
pub(crate) async fn stake_quote(
    params: &Value,
    at_tip: AtTip<'_>,
) -> Result<Value, WalletRpcError> {
    let choice = parse_required_object::<StakeChoiceParams>(params, STAKE_QUOTE)?;
    // Nothing named asks about the stake that waits to be funded (SL-D19).
    let choice = if choice.is_empty() {
        None
    } else {
        Some(choice.into_market()?)
    };
    let gated = at_tip.reached().await?;
    // Checked again here, then released: the read waits on the node, and no
    // other method should wait on the engine for that.
    drop(gated.read().await?);
    let engine = gated.engine().clone();
    let quote = match choice {
        Some(choice) => StakeFacade::stake_quote(engine, choice)
            .await
            .map_err(WalletRpcError::from)?,
        None => StakeFacade::open_stake_quote(engine)
            .await
            .map_err(WalletRpcError::from)?,
    };
    serde_json::to_value(StakeQuoteResult::from(quote))
        .map_err(|e| WalletRpcError::InternalError(format!("serialize {STAKE_QUOTE}: {e}")))
}

/// `stake_confirm` (SL-D19): the owner agrees, in this session, to fund the
/// stake that waits. It is funded once its shards are held.
pub(crate) async fn stake_confirm(
    params: &Value,
    at_tip: AtTip<'_>,
) -> Result<Value, WalletRpcError> {
    let p = parse_required_object::<StakeConfirmParams>(params, STAKE_CONFIRM)?;
    let gated = at_tip.reached().await?;
    drop(gated.read().await?);
    StakeFacade::confirm_stake(gated.engine().clone(), p.amount.to_atomic_units()).await?;
    Ok(json!({}))
}

/// `stake_cancel` (SL-D11): end the stake that waits before it is funded. It
/// asks the node nothing, so it answers with the node away.
pub(crate) async fn stake_cancel(
    tenants: &tokio::sync::Mutex<TenantState>,
    params: &Value,
) -> Result<Value, WalletRpcError> {
    require_empty_object(params, STAKE_CANCEL)?;
    let engine = require_open_engine(tenants).await?;
    StakeFacade::cancel_stake(engine).await?;
    Ok(json!({}))
}

pub(crate) async fn staking_info(
    tenants: &tokio::sync::Mutex<TenantState>,
    params: &Value,
    at_tip: AtTip<'_>,
) -> Result<Value, WalletRpcError> {
    require_empty_object(params, "staking_info")?;
    let gated = at_tip.reached().await?;
    let (view, serving) = read_view_with_serving(tenants, &gated).await?;
    serde_json::to_value(staking_info_detail_result(&view, serving))
        .map_err(|e| WalletRpcError::InternalError(format!("serialize staking_info: {e}")))
}

/// `staking_info`'s reply: the shared staking block and the detailed level
/// (`STAKING_SERVICE.md` STS-Q8). `get_wallet_info` takes only the block.
/// Both halves come from one [`ServingStatus`], so the cut totals belong to
/// the lifecycle the posture does.
pub(crate) fn staking_info_detail_result(
    view: &StakingReadView,
    serving: Option<ServingStatus>,
) -> StakingInfoDetailResult {
    StakingInfoDetailResult {
        staking: staking_info_result(view, serving),
        detail: StakingDetail {
            serving_cuts: serving_cuts_wire(serving).into(),
        },
    }
}

/// The wire cut totals from one [`ServingStatus`]: absent when no lifecycle
/// is parked or its host is not up, the same span as a `null` posture
/// after teardown.
pub(crate) fn serving_cuts_wire(status: Option<ServingStatus>) -> Option<ServingCutsView> {
    status
        .and_then(|status| status.cuts)
        .map(|cuts| ServingCutsView {
            pause: cuts.pause,
            slow: cuts.slow,
            overrun: cuts.whole_response,
        })
}

/// Compute the authoritative view from an already-held engine read guard.
///
/// The staking RPC methods' single call site of
/// [`StakeFacade::staking_read_view`](shekyl_engine_core::StakeFacade::staking_read_view)
/// (product door; the Engine inherent still owns the body). The
/// off-the-worker discipline and the error mapping below have one home
/// rather than a copy per caller.
///
/// A reply that also needs the balance asks
/// `StakeFacade::balance_snapshot` instead, so both come from one question
/// to the ledger owner (`get_wallet_info` is the exemplar).
///
/// `staking_read_view` asks the ledger owner for the staking facts, then
/// opens and decrypts the sealed `.wallet.pscan` file inline (envelope
/// KDF, AEAD and postcard decode), so it runs through [`off_the_worker`].
/// The pending records are the ones the wallet's open read, and no file
/// is read for them here.
///
/// A corrupt or version-mismatched seal fails closed as `InternalError` with
/// a stable, detail-free client message (the cause can carry filesystem
/// paths; it is logged server-side only — same discipline as the
/// `PScanStartError::LoadFailed` mapping).
pub(crate) fn read_view_under_guard(
    engine: &Engine<SoloSigner>,
) -> Result<StakingReadView, WalletRpcError> {
    map_staking_read(off_the_worker(engine.stake().staking_read_view()))
}

/// Run an engine read that opens sealed files inline, off the tokio worker:
/// [`tokio::task::block_in_place`] around the read, so a large seal cannot
/// stall the worker (and any tenant scheduled on it) for the decrypt. The
/// read's question to the ledger owner is answered on the owner's own
/// thread meanwhile. Every runtime that hosts this server is multi-threaded
/// — the `#[tokio::main]` binary and the CLI's in-process
/// `Builder::new_multi_thread` spawn — so `block_in_place` never hits its
/// `current_thread` panic. A future single-threaded host would have to move
/// this to `spawn_blocking`, which is why the call has one home.
pub(crate) fn off_the_worker<T>(read: impl std::future::Future<Output = T>) -> T {
    let runtime = tokio::runtime::Handle::current();
    tokio::task::block_in_place(|| runtime.block_on(read))
}

/// Map a staking read's refusal. A stopped ledger owner is the wallet
/// closing under the read: its session ended (`-29006`), the code every
/// method that asks the owner answers. Staking records that did not load
/// answer their own code (`-29559`). Every other refusal is unreadable
/// staking state (`-32603`), logged here.
fn map_staking_read(
    result: Result<StakingReadView, shekyl_engine_core::StakingReadError>,
) -> Result<StakingReadView, WalletRpcError> {
    use shekyl_engine_core::StakingReadError;
    result.map_err(|e| match e {
        StakingReadError::LedgerStopped(_) => WalletRpcError::WalletSessionEnded,
        StakingReadError::RecordsNotLoaded(fault) => fault.into(),
        e => {
            tracing::warn!(error = %e, "staking read view failed");
            WalletRpcError::InternalError("staking state failed to load".into())
        }
    })
}

/// Map a [`shekyl_engine_core::BalanceViewError`]. A stopped ledger owner
/// is the wallet closing under the read: its session ended (`-29006`).
/// The loud arms are `-32603`, and the client message is the error's own
/// text, so [`shekyl_engine_core::BalanceViewError::BondedLegs`] and
/// [`shekyl_engine_core::BalanceViewError::SealedTotals`] stay distinct.
/// An unreadable seal never reaches here: the engine degrades it to absent
/// staking fields, and the engine is the one that logs the loud arm.
pub(crate) fn map_balance_view(e: shekyl_engine_core::BalanceViewError) -> WalletRpcError {
    use shekyl_engine_core::BalanceViewError;
    match e {
        BalanceViewError::LedgerStopped(_) => WalletRpcError::WalletSessionEnded,
        e @ (BalanceViewError::BondedLegs | BalanceViewError::SealedTotals) => {
            WalletRpcError::InternalError(e.to_string())
        }
    }
}

/// Acquire the engine read guard and compute the authoritative view.
async fn read_view(gated: &Gated) -> Result<StakingReadView, WalletRpcError> {
    let engine = gated.read().await?;
    read_view_under_guard(&engine)
}

/// Like [`read_view`], but also snapshots the parked lifecycle under the
/// tenant lock — before the engine guard, never nested.
///
/// The snapshot is the embedder's fact (`Tenant::serving_status`); it
/// does not belong on [`StakingReadView`]. Assembled here so
/// `staking_info` can project it without stuffing an embedder snapshot
/// into the engine's sealed-state aggregation. One value: a restart
/// cannot pair one lifecycle's posture with another's count.
async fn read_view_with_serving(
    tenants: &tokio::sync::Mutex<TenantState>,
    gated: &Gated,
) -> Result<(StakingReadView, Option<ServingStatus>), WalletRpcError> {
    let serving = {
        let state = tenants.lock().await;
        // The lifecycle is the tenant's: read it only while the tenant
        // still holds the wallet the gate checked.
        match state.tenant.engine() {
            Some(open) if Arc::ptr_eq(&open, gated.engine()) => state.tenant.serving_status(),
            _ => return Err(WalletRpcError::WalletClosed),
        }
    };
    let engine = gated.read().await?;
    Ok((read_view_under_guard(&engine)?, serving))
}

/// The wire pair from one [`ServingStatus`].
///
/// The count is absent exactly when no lifecycle is parked, the same
/// absence as a missing posture from a missing lifecycle. A parked
/// lifecycle that has not published a posture still carries a count, and
/// zero is that reading.
pub(crate) fn serving_wire(
    status: Option<ServingStatus>,
) -> (Option<Open<ServingPostureWord>>, Option<u32>) {
    match status {
        None => (None, None),
        Some(status) => (
            status
                .posture
                .map(|posture| ServingPostureWord::from(posture).into()),
            Some(status.priority_not_lowered),
        ),
    }
}

/// The `staking_info` block, projected once for both methods that carry it
/// (`staking_info` and `get_wallet_info`), so the two cannot disagree.
pub(crate) fn staking_info_result(
    view: &StakingReadView,
    serving: Option<ServingStatus>,
) -> StakingInfoResult {
    let (posture, serving_priority_not_lowered) = serving_wire(serving);
    StakingInfoResult {
        staking_enabled: view.staking_enabled,
        balance: balance_result(view),
        staked_output_count: i64::try_from(view.outputs.len()).unwrap_or(i64::MAX),
        pscan_synced_height: view.pscan_synced_height.map(height_wire).into(),
        recovery_pending_reopen: view.recovery_pending_reopen,
        in_flight: view.in_flight.iter().map(in_flight_entry).collect(),
        outcomes: view.outcomes.iter().map(outcome_entry).collect(),
        posture: posture.into(),
        serving_priority_not_lowered: serving_priority_not_lowered.into(),
    }
}

fn height_wire(h: BlockHeight) -> i64 {
    i64::try_from(h.to_raw()).unwrap_or(i64::MAX)
}

fn in_flight_entry(r: &InFlightRecord) -> InFlightEntry {
    InFlightEntry {
        kind: StakingRecordKind::from(r.kind).into(),
        state: StakingRecordState::from(r.state).into(),
        dispatched_at_height: r.sends.map(|s| height_wire(s.first_at_height)).into(),
        attempts: r.sends.map_or(0, |s| s.attempts),
        funds_return_at: r.state.funds_return_at().map(height_wire).into(),
        reserved: r.reserved.map(AtomicUnitsString::from).into(),
        reason: r.reason().into(),
    }
}

fn outcome_entry(o: &ReportedOutcome) -> StakingOutcomeEntry {
    StakingOutcomeEntry {
        kind: StakingRecordKind::from(o.kind).into(),
        outcome: StakingOutcome::from(o.outcome).into(),
        reason: o.reason(),
        at_height: height_wire(o.at_height),
        funds: StakingOutcomeFunds::from(o).into(),
    }
}

fn balance_result(view: &StakingReadView) -> GetStakedBalanceResult {
    GetStakedBalanceResult {
        bonded_principal_confirmed: view.balance.bonded_principal_confirmed.into(),
        bonded_principal_pending: view.balance.bonded_principal_pending.into(),
        rewards_received_unspent: view.balance.rewards_received_unspent.into(),
    }
}

fn staked_output_view(o: &StakedOutput) -> StakedOutputView {
    StakedOutputView {
        gindex: o.gindex.to_raw().to_string(),
        amount: o.amount.into(),
        p_slot: i64::from(o.p_slot.to_raw()),
        unlock_height: i64::try_from(o.unlock_height.to_raw()).unwrap_or(i64::MAX),
        confirmed: o.confirmed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shekyl_engine_core::{InFlightState, ServingPosture};
    use shekyl_engine_state::pending_post_block::RecordKind;

    #[test]
    fn a_posture_is_the_contract_spelling() {
        let word = |posture| serde_json::to_value(ServingPostureWord::from(posture)).unwrap();
        assert_eq!(word(ServingPosture::Market), "market");
        assert_eq!(
            word(ServingPosture::SupportCompleteTree),
            "support-complete-tree"
        );
    }

    #[test]
    fn serving_wire_is_absent_only_when_no_lifecycle_is_parked() {
        assert_eq!(serving_wire(None), (None, None));
        assert_eq!(
            serving_wire(Some(ServingStatus {
                posture: None,
                priority_not_lowered: 0,
                cuts: None,
            })),
            (None, Some(0)),
            "a parked lifecycle that has not published a posture still has a count"
        );
        assert_eq!(
            serving_wire(Some(ServingStatus {
                posture: Some(ServingPosture::Market),
                priority_not_lowered: 3,
                cuts: None,
            })),
            (Some(Open::Known(ServingPostureWord::Market)), Some(3))
        );
    }

    /// **The cut totals are at the detailed level and nowhere else**
    /// (`STAKING_SERVICE.md` STS-Q8). `staking_info` carries them;
    /// `get_wallet_info`'s staking block, the same projection without the
    /// detailed level, does not. A host that is not up answers `null`, and
    /// zero is a reading. Red edits: put `serving_cuts` on the shared block
    /// (the `get_wallet_info` half fails), or map a host that is not up to
    /// zeros (the `null` half fails).
    #[test]
    fn the_cut_totals_are_on_staking_info_and_not_on_the_wallet_info_block() {
        use shekyl_engine_core::{ServingCuts, StakedBalance};
        let view = StakingReadView {
            staking_enabled: true,
            balance: StakedBalance::ZERO,
            outputs: Vec::new(),
            pscan_synced_height: None,
            recovery_pending_reopen: false,
            in_flight: Vec::new(),
            outcomes: Vec::new(),
        };
        let up = Some(ServingStatus {
            posture: Some(ServingPosture::Market),
            priority_not_lowered: 0,
            cuts: Some(ServingCuts {
                pause: 4,
                slow: 3,
                whole_response: 1,
            }),
        });

        let detailed =
            serde_json::to_value(staking_info_detail_result(&view, up)).expect("encodes");
        assert_eq!(
            detailed["serving_cuts"],
            json!({ "pause": 4, "slow": 3, "overrun": 1 })
        );
        assert_eq!(
            detailed["posture"], "market",
            "the shared block is all there"
        );

        let block = serde_json::to_value(staking_info_result(&view, up)).expect("encodes");
        assert!(
            block.get("serving_cuts").is_none(),
            "get_wallet_info's staking block must not carry the cut totals: {block}"
        );

        for not_up in [
            None,
            Some(ServingStatus {
                posture: None,
                priority_not_lowered: 0,
                cuts: None,
            }),
        ] {
            let detailed =
                serde_json::to_value(staking_info_detail_result(&view, not_up)).expect("encodes");
            assert_eq!(
                detailed.get("serving_cuts"),
                Some(&Value::Null),
                "no host up is `null`, never zeros"
            );
        }
        let idle = Some(ServingStatus {
            posture: Some(ServingPosture::Market),
            priority_not_lowered: 0,
            cuts: Some(ServingCuts {
                pause: 0,
                slow: 0,
                whole_response: 0,
            }),
        });
        let detailed =
            serde_json::to_value(staking_info_detail_result(&view, idle)).expect("encodes");
        assert_eq!(
            detailed["serving_cuts"],
            json!({ "pause": 0, "slow": 0, "overrun": 0 }),
            "zero is a reading"
        );
    }

    /// WR-Q6 on the wire: a known amount is its decimal string, and "not
    /// known yet" stays `null`, never `"0"`.
    #[test]
    fn an_in_flight_entry_carries_what_it_holds() {
        use shekyl_units::AtomicUnits;
        let record = |reserved| InFlightRecord {
            kind: RecordKind::Post,
            state: InFlightState::Pending,
            sends: None,
            reserved,
        };
        let held = |reserved| {
            serde_json::to_value(in_flight_entry(&record(reserved))).expect("an entry encodes")
                ["reserved"]
                .clone()
        };
        assert_eq!(held(Some(AtomicUnits::from_raw(350))), "350");
        assert_eq!(held(Some(AtomicUnits::ZERO)), "0");
        assert_eq!(held(None), Value::Null);
    }

    /// A refused or expired record names the block its funds return after,
    /// under its contract keyword; a record still able to land names no
    /// end date (`null`, never a height).
    #[test]
    fn an_in_flight_entry_names_its_state_and_end_date() {
        use shekyl_engine_state::pending_post_block::TerminalCause;
        let entry = |state| {
            serde_json::to_value(in_flight_entry(&InFlightRecord {
                kind: RecordKind::Post,
                state,
                sends: None,
                reserved: None,
            }))
            .expect("an entry encodes")
        };
        let end = BlockHeight::from_raw(5_100);
        let refused = entry(InFlightState::Refused {
            cause: TerminalCause::FeeTooLow,
            funds_return_at: end,
        });
        assert_eq!(refused["kind"], "stake");
        assert_eq!(refused["state"], "refused");
        assert_eq!(refused["funds_return_at"], 5_100);
        let expired = entry(InFlightState::Expired {
            funds_return_at: end,
            cause: None,
        });
        assert_eq!(expired["state"], "expired");
        assert_eq!(expired["funds_return_at"], 5_100);
        let confirming = entry(InFlightState::Confirming {
            funds_return_at: end,
            cause: None,
        });
        assert_eq!(confirming["state"], "confirming");
        assert_eq!(confirming["funds_return_at"], 5_100);
        assert!(confirming["reason"].as_str().is_some_and(|r| !r.is_empty()));
        let planned = entry(InFlightState::Planned { wait: None });
        assert_eq!(planned["state"], "pending");
        assert_eq!(planned["funds_return_at"], Value::Null);
        // A post the send would offer, held for its onion, is pending on
        // the wire, and says so.
        let awaiting = entry(InFlightState::AwaitingServe);
        assert_eq!(awaiting["state"], "pending");
        assert_eq!(awaiting["funds_return_at"], Value::Null);
        assert_eq!(
            awaiting["reason"],
            InFlightState::AwaitingServe
                .reason(RecordKind::Post)
                .expect("it has a sentence")
        );
    }

    /// A read that meets a closing wallet answers that its session ended,
    /// as every method that asks the ledger owner does, not an internal
    /// error. Red edit: drop either `LedgerStopped` arm.
    #[test]
    fn a_stopped_ledger_owner_ends_the_session_on_both_reads() {
        use shekyl_engine_core::{BalanceViewError, LedgerStopped, StakingReadError};
        assert!(matches!(
            map_balance_view(BalanceViewError::LedgerStopped(LedgerStopped)),
            WalletRpcError::WalletSessionEnded
        ));
        assert!(matches!(
            map_staking_read(Err(StakingReadError::LedgerStopped(LedgerStopped))),
            Err(WalletRpcError::WalletSessionEnded)
        ));
        assert!(matches!(
            map_staking_read(Err(StakingReadError::Overflow)),
            Err(WalletRpcError::InternalError(_))
        ));
    }

    #[test]
    fn balance_overflows_keep_their_client_messages() {
        use shekyl_engine_core::BalanceViewError;
        for err in [BalanceViewError::BondedLegs, BalanceViewError::SealedTotals] {
            let mapped = map_balance_view(err);
            assert!(
                matches!(mapped, WalletRpcError::InternalError(ref message) if message == &err.to_string()),
                "{err:?} must reach the client as its own text, got {mapped:?}"
            );
        }
    }
}
