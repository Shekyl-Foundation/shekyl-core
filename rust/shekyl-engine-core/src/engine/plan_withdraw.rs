// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The owner's withdrawal of a stake that is still a plan
//! (`ARCHIVAL_BOND_POST_DELAY.md` §3.6, ruled 2026-11-26), reached through
//! `unstake` when the stake has not been signed. Carved beside the composed
//! exit in `unstake_facade.rs`, which resolves what `unstake` does.

use std::sync::Arc;

use super::signer::EngineSignerKind;
use super::stake_engine::WithdrawPlan;
use super::stake_services::{StakeServices as _, WithdrawFailed};
use super::stake_stage::StageMismatch;
use super::traits::{DaemonEngine, EconomicsEngine, PendingTxEngine, RefreshEngine};
use super::unstake_facade::{UnstakeError, UnstakeOutcome};
use super::{Engine, LedgerHandle};
use shekyl_engine_file::WalletFile;
use shekyl_engine_state::Withdrawal;
use shekyl_types::PCanonicalId;
use tokio::sync::RwLock;

/// Withdraw `persona`'s planned stake (BD-Q3 as ruled 2026-11-26), in one
/// confirmed save: the plan ends as withdrawn and its persona's drain is
/// owed. A plan signed between the read and this write refuses: a signed
/// post is never withdrawn. The stake engine does it, so it never meets a
/// funding half made.
#[allow(private_bounds, clippy::type_complexity)]
#[expect(dead_code, reason = "legacy staking: nothing reaches it")]
pub(crate) async fn withdraw_plan<S, D, E, R, P>(
    engine: Arc<RwLock<Engine<S, D, LedgerHandle, E, R, P, WalletFile>>>,
    persona: PCanonicalId,
) -> Result<UnstakeOutcome, UnstakeError>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    Engine<S, D, LedgerHandle, E, R, P, WalletFile>: Send + Sync,
{
    let (stake, services) = {
        let g = engine.read().await;
        let stake = g.stake_handle().ok_or(UnstakeError::NotStaker)?;
        let services = g.stake_services(&stake);
        (stake, services)
    };
    let engine_failed = |detail: String| UnstakeError::Engine {
        context: "withdraw the planned stake",
        detail,
    };
    let at = services
        .synced_height()
        .await
        .map_err(|e| engine_failed(e.to_string()))?
        .ok_or(UnstakeError::NotSynced)?;
    let progress = stake.stake_progress();
    let withdrawal = stake
        .withdraw_plan(WithdrawPlan {
            services,
            persona,
            at,
        })
        .await
        .map_err(|e| match e {
            WithdrawFailed::NotConfirmed(cause) => UnstakeError::SealNotSaved(cause),
            e @ (WithdrawFailed::Store(_) | WithdrawFailed::Stopped) => {
                engine_failed(e.to_string())
            }
        })?;
    match withdrawal {
        Withdrawal::Withdrawn(_) => Ok(UnstakeOutcome::Withdrawn),
        Withdrawal::AlreadySigned => Err(UnstakeError::BondConfirming),
        Withdrawal::NotFunded => Err(StageMismatch::unfunded(progress).into()),
        Withdrawal::NoPlan => Err(UnstakeError::ExitInProgress),
    }
}

#[cfg(all(test, unix))]
#[path = "plan_withdraw_tests.rs"]
mod tests;
