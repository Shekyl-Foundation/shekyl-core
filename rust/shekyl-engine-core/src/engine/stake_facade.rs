// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Product-surface door for staking: [`Engine::stake`] → [`StakeFacade`].
//!
//! This type is the **ownership cut** for new staking / drain / claim
//! behavior (`ENGINE_COMPOSITION_DECOMPOSITION.md`). Bodies of methods that
//! already existed on [`Engine`] stay in those workflow modules
//! (`bond_orchestrator`, `drain_*`, `pscan`, serving);
//! this façade **forwards** to them so GUI/CLI keep compiling against the
//! inherent names. New verbs land here first, not as a new inherent
//! `Engine::` method.
//!
//! [`Engine::stake`] is always a view — including for non-stakers.
//! Handle-gated verbs still fail closed inside their bodies.
//! [`Engine::has_stake_engine`] is the
//! predicate for a resident actor. The exit pair (`unstake` /
//! `collect_unstaked`) landed here with PR-C
//! ([`unstake_facade`](super::unstake_facade) — the freeze held).

use std::sync::Arc;

use shekyl_engine_file::WalletFile;
use shekyl_units::AtomicUnits;
use tokio::sync::RwLock;

use super::bond_orchestrator::{StakeError, StakeOutcome};
use super::market_stake::{authorize_stake_funding, ShardChoice, StakeQuote, StakeRequest};
use super::owner_asks::{stage_of, stake_not_saved, stake_refused, stake_unasked};
use super::pscan::start::{PScanHandle, PScanStartError};
use super::stake_engine::serving::{ServingHandle, ServingStartError};
use super::stake_engine::{OpenStakeError, StakeEngineHandle};
use super::stake_lifecycle::{AskId, OpeningId, Reply, WorldEvent};
use super::stake_services::{EngineStakeServices, StakeServices as _};
use super::stake_stage::StageMismatch;
use super::staking_read::{StakingReadError, StakingReadView};
use super::traits::{
    DaemonEngine, EconomicsEngine, LedgerEngine, PendingTxEngine, PersistenceEngine, RefreshEngine,
};
use super::{Engine, EngineSignerKind, LedgerHandle, LedgerStopped, LocalRefresh};
use shekyl_engine_state::UnfundedStake;

/// Borrow of an [`Engine`] for the staking product surface.
///
/// Always constructible ([`Engine::stake`]). Read methods that are valid
/// for non-stakers (`staking_read_view`) are callable here; handle-gated
/// verbs refuse with their existing error types when no
/// [`super::stake_engine::StakeEngineHandle`] is resident.
///
/// `Copy`/`Clone` are manual: `#[derive]` would demand those bounds on
/// every Engine type parameter, and production `LedgerHandle` /
/// `WalletFile` are neither. The only field is a shared reference, so the
/// view copies regardless.
#[allow(private_bounds)] // same Engine-trait privacy posture as `Engine` itself
pub struct StakeFacade<'a, S, D, L, E, R, P, F>
where
    S: EngineSignerKind,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    F: PersistenceEngine,
{
    engine: &'a Engine<S, D, L, E, R, P, F>,
}

#[allow(private_bounds)]
impl<S, D, L, E, R, P, F> Copy for StakeFacade<'_, S, D, L, E, R, P, F>
where
    S: EngineSignerKind,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    F: PersistenceEngine,
{
}

#[allow(private_bounds)]
impl<S, D, L, E, R, P, F> Clone for StakeFacade<'_, S, D, L, E, R, P, F>
where
    S: EngineSignerKind,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    F: PersistenceEngine,
{
    fn clone(&self) -> Self {
        *self
    }
}

#[allow(private_bounds)]
impl<'a, S, D, E, R, P> StakeFacade<'a, S, D, LedgerHandle, E, R, P, WalletFile>
where
    S: EngineSignerKind,
    D: DaemonEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
{
    /// Authoritative staking read (WI-RPC-1). Valid for non-stakers
    /// (honest zeros).
    ///
    /// # Errors
    ///
    /// See [`Engine::staking_read_view`].
    pub async fn staking_read_view(&self) -> Result<StakingReadView, StakingReadError> {
        self.engine.staking_read_view().await
    }

    /// Whether bond-watch adopted a recovered staked slot this session.
    ///
    /// # Errors
    ///
    /// [`LedgerStopped`] when the wallet is closing.
    pub async fn staking_recovery_pending_reopen(&self) -> Result<bool, LedgerStopped> {
        self.engine.staking_recovery_pending_reopen().await
    }
}

#[allow(private_bounds, clippy::type_complexity)]
impl<S, D, L, E, R, P> StakeFacade<'_, S, D, L, E, R, P, WalletFile>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    Engine<S, D, L, E, R, P, WalletFile>: Send + Sync,
{
    /// Start the serving host iff this wallet is a staker with an active persona.
    pub async fn start_serving_if_staker(
        engine: Arc<RwLock<Engine<S, D, L, E, R, P, WalletFile>>>,
        options: &crate::ServingOptions,
    ) -> Result<Option<ServingHandle>, ServingStartError> {
        Engine::start_serving_if_staker(engine, options).await
    }
}

#[allow(private_bounds, clippy::type_complexity)]
impl<S, D, E, P> StakeFacade<'_, S, D, LedgerHandle, E, LocalRefresh, P, WalletFile>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    E: EconomicsEngine,
    P: PendingTxEngine,
    Engine<S, D, LedgerHandle, E, LocalRefresh, P, WalletFile>: Send + Sync,
{
    /// What a market stake would commit the user to
    /// (`MARKET_STAKE_ENTRY.md` SL-D10). Reads only.
    ///
    /// # Errors
    ///
    /// [`StakeError`]: the choice cannot be bonded, or the node or the
    /// wallet's tree could not be read.
    pub async fn stake_quote(
        engine: Arc<RwLock<Engine<S, D, LedgerHandle, E, LocalRefresh, P, WalletFile>>>,
        choice: ShardChoice,
    ) -> Result<StakeQuote, StakeError> {
        Engine::stake_quote_entry(engine, choice).await
    }

    /// Start P-scan iff this wallet is a staker. The stake lifecycle's owner
    /// is loaded at the scan's start, from the records the wallet's open
    /// read, or at the first sweep when the wallet had verified no block:
    /// a stake an earlier session left unfunded gathers its shards again
    /// from there, and is funded only once its owner agrees in this
    /// session ([`Self::confirm_stake`]).
    pub async fn start_pscan_if_staker(
        engine: Arc<RwLock<Engine<S, D, LedgerHandle, E, LocalRefresh, P, WalletFile>>>,
    ) -> Result<Option<PScanHandle>, PScanStartError> {
        Engine::start_pscan_if_staker(engine).await
    }

    /// Close the stake lifecycle's owner while the wallet tries to close
    /// (`L2`): its rounds end, and a funding being built is released. Once
    /// this returns no funding is half made. A close that does not finish
    /// leaves the owner closed, and starting the scan again
    /// ([`Self::start_pscan_if_staker`]) loads it again from the file.
    pub async fn pause_stake(
        engine: &Arc<RwLock<Engine<S, D, LedgerHandle, E, LocalRefresh, P, WalletFile>>>,
    ) {
        let stake = { engine.read().await.stake_handle() };
        if let Some(stake) = stake {
            stake.close_owner().await;
        }
    }

    /// The owner agrees to fund the open stake for `amount`
    /// (`MARKET_STAKE_ENTRY.md` SL-D19). It is funded as soon as its shards
    /// are held.
    ///
    /// # Errors
    ///
    /// [`OpenStakeError`]: no stake waits to be funded, or `amount` no longer
    /// covers what it needs.
    pub async fn confirm_stake(
        engine: Arc<RwLock<Engine<S, D, LedgerHandle, E, LocalRefresh, P, WalletFile>>>,
        amount: AtomicUnits,
    ) -> Result<(), OpenStakeError> {
        let (stake, services) = Self::open_stake_parts(&engine).await?;
        // Read before the node is asked. A cancel and a new request during
        // that wait reuse the persona; the owner refuses this agreement
        // unless the opening is still the one read here.
        let progress = stake.stake_progress();
        let saved = Self::saved_unfunded(&stake)?;
        let Some(opening) = progress.map(|progress| OpeningId(progress.opening)) else {
            return Err(StageMismatch::unfunded(progress).into());
        };
        // The node is asked here, not in the stake engine's handler, which
        // every other staking message waits behind. The balance check is the
        // same one the request made: amount, most padding, least funding fee.
        let terms = services.terms(&saved.posture).await?;
        authorize_stake_funding(
            amount,
            terms.needed,
            terms.funding_fee,
            services
                .ledger
                .balance()
                .await
                .map_err(StakeError::from)?
                .balance(),
        )?;
        if amount < terms.needed {
            return Err(StakeError::AmountCannotBond {
                amount: amount.to_raw(),
                required: terms.needed.to_raw(),
            }
            .into());
        }
        Self::ask_open(&stake, Some(amount), move |ask| WorldEvent::Confirm {
            ask,
            opening,
            amount,
        })
        .await
    }

    /// The unfunded stake the owner last wrote, or where the stake stands.
    fn saved_unfunded(stake: &StakeEngineHandle) -> Result<UnfundedStake, OpenStakeError> {
        let written = stake.records().map_err(StakeError::RecordsNotLoaded)?;
        match written.unfunded() {
            Some(saved) => Ok(saved.clone()),
            None => Err(stage_of(Some(&written), stake.stake_progress()).into()),
        }
    }

    /// Ask the owner `ask` about the open stake, agreeing to `amount` (none
    /// for a cancel); its answer as `confirm_stake` and `cancel_stake` give
    /// it.
    async fn ask_open(
        stake: &StakeEngineHandle,
        amount: Option<AtomicUnits>,
        ask: impl FnOnce(AskId) -> WorldEvent + Send + 'static,
    ) -> Result<(), OpenStakeError> {
        match stake.ask_owner(ask).await.map_err(stake_unasked)? {
            Reply::Done(_) => Ok(()),
            Reply::Refused(refusal) => Err(stake_refused(&refusal, amount, || {
                stage_of(stake.written().as_deref(), stake.stake_progress())
            })),
            Reply::NotSaved(cause) => Err(stake_not_saved(cause)),
        }
    }

    /// The owner cancels the open stake before it is funded
    /// (`MARKET_STAKE_ENTRY.md` SL-D11). Nothing was set aside for it.
    ///
    /// # Errors
    ///
    /// [`OpenStakeError`]: no stake waits to be funded.
    pub async fn cancel_stake(
        engine: Arc<RwLock<Engine<S, D, LedgerHandle, E, LocalRefresh, P, WalletFile>>>,
    ) -> Result<(), OpenStakeError> {
        let (stake, _services) = Self::open_stake_parts(&engine).await?;
        Self::ask_open(&stake, None, |ask| WorldEvent::Cancel { ask }).await
    }

    /// What the open stake commits the owner to now, shown before they agree
    /// to it again ([`Self::confirm_stake`]). Reads only.
    ///
    /// # Errors
    ///
    /// [`OpenStakeError`]: no stake waits to be funded, or the node could
    /// not be read.
    pub async fn open_stake_quote(
        engine: Arc<RwLock<Engine<S, D, LedgerHandle, E, LocalRefresh, P, WalletFile>>>,
    ) -> Result<StakeQuote, OpenStakeError> {
        let (stake, _services) = Self::open_stake_parts(&engine).await?;
        let saved = Self::saved_unfunded(&stake)?;
        Ok(Engine::saved_stake_quote(engine, saved.posture, saved.amount).await?)
    }

    /// The stake engine and what it works on. A wallet that has none has no
    /// stake open: one that had would have been opened with it. A wallet
    /// whose staking records did not load cannot say, and refuses with
    /// their fault.
    async fn open_stake_parts(
        engine: &Arc<RwLock<Engine<S, D, LedgerHandle, E, LocalRefresh, P, WalletFile>>>,
    ) -> Result<(StakeEngineHandle, Arc<EngineStakeServices<D, P>>), OpenStakeError> {
        let engine = engine.read().await;
        if let Some(fault) = engine.staking_unloaded() {
            return Err(StakeError::RecordsNotLoaded(fault).into());
        }
        match engine.stake_parts().await {
            Ok(parts) => Ok(parts),
            Err(StakeError::NoStakeEngine) => Err(StageMismatch::IDLE.into()),
            Err(e) => Err(e.into()),
        }
    }

    /// Stake `request` at the cursor persona: save it and start gathering its
    /// shards (`MARKET_STAKE_ENTRY.md` SL-D11). It is funded, and its bond
    /// planned, once every shard it owes is held.
    pub async fn stake(
        engine: Arc<RwLock<Engine<S, D, LedgerHandle, E, LocalRefresh, P, WalletFile>>>,
        slot: u32,
        request: StakeRequest,
    ) -> Result<StakeOutcome, StakeError> {
        Engine::stake_entry(engine, slot, request).await
    }
}

#[allow(private_bounds)]
impl<S, D, L, E, R, P, F> Engine<S, D, L, E, R, P, F>
where
    S: EngineSignerKind,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    F: PersistenceEngine,
{
    /// Product-surface door for staking. Always a view — including when no
    /// [`StakeEngine`](super::stake_engine::StakeEngine) is resident.
    /// [`Self::has_stake_engine`] is the handle predicate. New staking
    /// behavior lands on [`StakeFacade`], not as a new inherent `Engine`
    /// method.
    ///
    /// Homonym: the crate-private field `stake` is the
    /// [`super::stake_engine::StakeEngineHandle`]; this method is the façade.
    pub fn stake(&self) -> StakeFacade<'_, S, D, L, E, R, P, F> {
        StakeFacade { engine: self }
    }
}

// `L = LedgerHandle` / `F = WalletFile`: the one-glance balance composes the
// ledger summary with the sealed staking read, so it lives behind the same
// façade as that read (the 2026-09-02 freeze: new behaviour lands on the
// façade, never as a new inherent `Engine::` method).
#[allow(private_bounds, clippy::type_complexity)]
impl<S, D, E, R, P> StakeFacade<'_, S, D, LedgerHandle, E, R, P, WalletFile>
where
    S: EngineSignerKind,
    D: DaemonEngine,
    E: EconomicsEngine,
    R: RefreshEngine + super::scan_floor::ScanStartFloorProvider,
    P: PendingTxEngine,
{
    /// The one-glance balance (the contract's `get_balance`) with the
    /// wallet's heights, from one question to the ledger owner — see
    /// [`super::balance_view`] for the degrade / loud split. Small
    /// synchronous file I/O on the staking leg after the question.
    ///
    /// # Errors
    ///
    /// [`super::balance_view::BalanceViewError::BondedLegs`] when the two
    /// bonded legs sum past the money type,
    /// [`super::balance_view::BalanceViewError::SealedTotals`] when the
    /// sealed staking totals themselves overflow, and
    /// [`super::balance_view::BalanceViewError::LedgerStopped`] when the
    /// wallet is closing. An unreadable staking seal is not an error: it
    /// degrades to `staking: None`.
    pub async fn balance_snapshot(
        &self,
    ) -> Result<super::balance_view::BalanceSnapshot, super::balance_view::BalanceViewError> {
        super::balance_view::balance_snapshot(self.engine).await
    }

    /// [`Self::balance_snapshot`]'s balance alone.
    ///
    /// # Errors
    ///
    /// As [`Self::balance_snapshot`].
    pub async fn balance_view(
        &self,
    ) -> Result<super::balance_view::BalanceView, super::balance_view::BalanceViewError> {
        self.balance_snapshot().await.map(|s| s.view)
    }
}

#[cfg(test)]
mod tests {
    use crate::engine::test_support::{non_staker_engine, staker_engine};
    use crate::engine::StakedBalance;
    use shekyl_units::AtomicUnits;

    const SEED: u8 = 11;

    /// This bites against gating `Engine::stake()` on a resident handle
    /// (so non-staker `staking_info` / `get_staked_balance` would fail
    /// closed). It does NOT cover a corrupt-seal fail-closed path.
    #[tokio::test(flavor = "multi_thread")]
    async fn stake_view_serves_honest_zeros_on_a_non_staker() {
        let (_tmp, engine) = non_staker_engine(SEED);
        assert!(
            !engine.has_stake_engine(),
            "the handle predicate is independent of the view"
        );
        let via_facade = engine
            .stake()
            .staking_read_view()
            .await
            .expect("a non-staker read is honest zeros, not NotStaking");
        let via_engine = engine
            .staking_read_view()
            .await
            .expect("inherent read remains the same answer");
        assert_eq!(via_facade, via_engine);
        assert!(!via_facade.staking_enabled);
        assert_eq!(via_facade.balance, StakedBalance::ZERO);
        assert!(via_facade.outputs.is_empty());
        assert!(via_facade.pscan_synced_height.is_none());
        assert!(!via_facade.recovery_pending_reopen);
    }

    /// This bites against `has_stake_engine` drifting from the resident
    /// handle. It does NOT cover first-stake assembly.
    #[tokio::test(flavor = "multi_thread")]
    async fn staker_view_and_handle_predicate_agree() {
        let (_tmp, engine) = staker_engine(3, SEED).await;
        assert!(engine.has_stake_engine());
        let view = engine
            .stake()
            .staking_read_view()
            .await
            .expect("a staker read is the same door");
        assert!(view.staking_enabled);
    }

    /// `#[derive(Clone, Copy)]` would not actually Copy a production Engine
    /// (LedgerHandle / WalletFile are not Copy). The manual impls must.
    #[tokio::test(flavor = "multi_thread")]
    async fn stake_facade_is_copy_on_a_production_engine() {
        let (_tmp, engine) = non_staker_engine(SEED);
        let a = engine.stake();
        let b = a;
        a.staking_read_view()
            .await
            .expect("copy must not consume the view");
        b.staking_read_view()
            .await
            .expect("copy must not consume the view");
    }

    /// An absent staking seal is a true zero on the glance, not the degrade
    /// arm. The session-adoption flag on that snapshot is the staking read's.
    #[tokio::test(flavor = "multi_thread")]
    async fn balance_view_on_a_non_staker_is_present_zeros() {
        use crate::engine::balance_view::StakedTotals;

        let (_tmp, engine) = non_staker_engine(SEED);
        let view = engine
            .stake()
            .balance_view()
            .await
            .expect("a non-staker glance is honest zeros");
        assert_eq!(view.legs, shekyl_scanner::BalanceSummary::default());
        assert_eq!(view.legs.balance(), AtomicUnits::ZERO);
        assert_eq!(
            view.staking,
            Some(StakedTotals {
                staked: AtomicUnits::ZERO,
                claimable_rewards: AtomicUnits::ZERO,
            })
        );
        let snap = engine.stake().balance_snapshot().await.expect("snapshot");
        let read = engine
            .stake()
            .staking_read_view()
            .await
            .expect("staking read");
        assert_eq!(
            snap.staking.as_ref().map(|v| v.recovery_pending_reopen),
            Some(read.recovery_pending_reopen)
        );
        assert!(!read.recovery_pending_reopen);
    }
}
