// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Reading what a stake needs from the wallet's node, and what the user is
//! shown before anything is saved (SL-D10).

use std::sync::Arc;

use shekyl_archival_retention::{archival_params, HoldingsDescriptor, HoldingsKind, ShardSet};
use shekyl_engine_file::WalletFile;
use shekyl_engine_state::pending_post_block::PlannedPosture;
use shekyl_standoff::CoverBounds;
use shekyl_types::archival::SHARD_LENGTH;
use shekyl_types::{BlockHeight, ChainCount, ShardId};
use shekyl_units::AtomicUnits;
use tokio::sync::RwLock;

use super::choose::cannot_bond;
use super::{choose, AdmissionClock, ChosenStake, ShardChoice, StakeRequest};
use crate::engine::bond_orchestrator::{
    bond_fee_estimates, price_stake, probe_entropy, stake_layers, StakeError,
};
use crate::engine::curve_tree_actor::CurveTreeHandle;
use crate::engine::fee_policy::ValidatedFeeEstimates;
use crate::engine::fee_snapshot::map_daemon_engine_fee_error;
use crate::engine::holdings_fill::{
    read_of_rpc, CompleteTreeFillError, FillFailure, MarketFillError,
};
use crate::engine::p_lane_fee::{funding_send_fee, StakeRequirement};
use crate::engine::signer::EngineSignerKind;
use crate::engine::stake_timing::OsRngGapAdapter;
use crate::engine::traits::{
    DaemonEngine, EconomicsEngine, LedgerEngine, PendingTxEngine, RefreshEngine,
};
use crate::engine::tx_fee_model::ProofLayers;
use crate::engine::Engine;

/// What a market stake commits its user to: the disclosure shown before
/// anything is saved (`MARKET_STAKE_ENTRY.md` SL-D10). Staking
/// [`Self::shard_ids`] at [`Self::amount`] commits to exactly this.
#[derive(Clone, PartialEq, Eq)]
pub struct StakeQuote {
    /// The shards the bond would hold, ascending.
    pub shard_ids: Vec<u64>,
    /// The storage they take, in bytes.
    pub archival_size: u64,
    /// The bond locked. It returns after the stake is released and the
    /// cooldown has passed.
    pub bond_total: AtomicUnits,
    /// The bond post's fee at today's rate.
    pub post_fee: AtomicUnits,
    /// The release's fee at today's rate, carried so the stake can end.
    pub release_fee: AtomicUnits,
    /// The fee of collecting the released bond at today's rate, carried so the
    /// bond can come back.
    pub collect_fee: AtomicUnits,
    /// The least fee of the send that funds the stake, at today's rate: a
    /// send that spends one coin. It is paid beside [`Self::amount`], and is
    /// more when the wallet has to spend several coins.
    pub funding_fee: AtomicUnits,
    /// What is sent to fund the stake, before the padding: the bond and the
    /// three fees the staking balance pays, or more.
    pub amount: AtomicUnits,
    /// The least padding that can be added to [`Self::amount`].
    pub padding_min: AtomicUnits,
    /// The most padding that can be added to it.
    pub padding_max: AtomicUnits,
    /// The blocks, counted from the start of the last epoch served, before a
    /// release returns the bond.
    pub cooldown_blocks: u64,
    /// The blocks in one settlement epoch.
    pub epoch_blocks: u64,
    /// How many missed epochs, out of the last [`Self::slash_epoch_count`]
    /// checked, lose a shard's share of the bond.
    pub slash_failure_count: u32,
    /// How many of a shard's last checked epochs are counted over.
    pub slash_epoch_count: u32,
    /// What the set would earn over one epoch, at the last settled epoch's
    /// budget and work. `None`: not known yet.
    pub profit: Option<AtomicUnits>,
    /// The first block that can carry the bond, when a named shard is not
    /// priced yet. `None`: the bond is admissible now.
    pub admissible_at: Option<BlockHeight>,
}

impl std::fmt::Debug for StakeQuote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StakeQuote(<redacted shard set>)")
    }
}

impl StakeQuote {
    /// `clock` is the schedule that produced `chosen`. The cooldown and the
    /// epoch length are that same schedule, not a second read of the latch.
    pub(super) fn of(
        chosen: &ChosenStake,
        funding_fee: AtomicUnits,
        clock: AdmissionClock,
    ) -> Self {
        let shard_ids = chosen.holdings.shard_ids.as_slice().to_vec();
        let shard_count = u64::try_from(shard_ids.len()).expect("a bond's shard count fits in u64");
        let params = archival_params();
        let epoch_blocks = clock.schedule.blocks().get();
        let cover = CoverBounds::of_rung(params.bond_floor_atomic)
            .expect("the bond floor admits a cover strictly inside it");
        Self {
            archival_size: shard_count
                .checked_mul(SHARD_LENGTH.to_raw())
                .expect("shard count times shard length fits in u64"),
            shard_ids,
            bond_total: chosen.requirement.bond,
            post_fee: chosen.requirement.post_fee,
            release_fee: chosen.requirement.exit_fee,
            collect_fee: chosen.requirement.collect_fee,
            funding_fee,
            amount: chosen.amount,
            padding_min: AtomicUnits::from_raw(cover.least),
            padding_max: AtomicUnits::from_raw(cover.most),
            cooldown_blocks: params
                .release_cooldown_epochs
                .checked_mul(epoch_blocks)
                .expect("the cooldown in blocks fits in u64"),
            epoch_blocks,
            slash_failure_count: params.failure_window_m,
            slash_epoch_count: params.failure_window_n,
            profit: chosen.profit,
            admissible_at: chosen.admissible_from.map(ChainCount::next_height),
        }
    }
}

/// The fee snapshot and the tree depth a stake is priced against, read once
/// so every set a choice considers, and the funding send, share one view.
pub(crate) struct StakePricer {
    estimates: ValidatedFeeEstimates,
    layers: ProofLayers,
}

impl StakePricer {
    /// What `holdings` must carry to bond.
    pub(crate) fn price(
        &self,
        holdings: &HoldingsDescriptor,
    ) -> Result<StakeRequirement, StakeError> {
        price_stake(holdings, self.estimates, self.layers)
    }

    /// The least fee of the send that funds the persona. It does not depend
    /// on the set, so a choice prices it once.
    pub(crate) fn funding_fee(&self) -> Result<AtomicUnits, StakeError> {
        funding_send_fee(self.estimates, self.layers).map_err(StakeError::FeeEstimate)
    }
}

/// A request ready to fill, fund and plan.
pub(crate) struct PreparedStake {
    /// The holdings the bond posts.
    pub(crate) holdings: HoldingsDescriptor,
    /// The same obligation as the plan saves it.
    pub(crate) posture: PlannedPosture,
    /// The stake, before the padding.
    pub(crate) amount: AtomicUnits,
    /// The first count the join is admissible at, when it waits for a price.
    pub(crate) admissible_from: Option<ChainCount>,
}

#[allow(private_bounds)] // same Engine-trait privacy posture as seal_bond_plan
impl<S, D, L, E, R, P> Engine<S, D, L, E, R, P, WalletFile>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    Self: Send + Sync,
{
    /// What `choice` would commit the user to, at the node's current view.
    /// Reads only: nothing is saved, filled or sent, and no lock on the
    /// wallet is held while the node answers.
    ///
    /// A choice that draws draws afresh on every call, so the stake that
    /// follows names the shards this one answered.
    pub(crate) async fn stake_quote_entry(
        self_arc: Arc<RwLock<Self>>,
        choice: ShardChoice,
    ) -> Result<StakeQuote, StakeError> {
        let (daemon, curve_tree) = {
            let g = self_arc.read().await;
            (g.daemon().clone(), g.curve_tree.clone())
        };
        let pricer = Self::stake_pricer(&daemon, &curve_tree).await?;
        let clock = AdmissionClock::effective();
        let chosen =
            Self::choose_shards(&daemon, &choice, clock, |holdings| pricer.price(holdings)).await?;
        Ok(StakeQuote::of(&chosen, pricer.funding_fee()?, clock))
    }

    /// Turn a request into the holdings, the money and the wait it comes to.
    pub(crate) async fn prepare_stake(
        daemon: &D,
        curve_tree: &CurveTreeHandle,
        request: StakeRequest,
    ) -> Result<PreparedStake, StakeError> {
        let pricer = Self::stake_pricer(daemon, curve_tree).await?;
        match request {
            StakeRequest::SupportCompleteTree { amount } => {
                let holdings = HoldingsDescriptor {
                    kind: HoldingsKind::CompleteTree,
                    shard_ids: ShardSet::empty(),
                };
                let requirement = pricer.price(&holdings)?;
                if amount < requirement.total() {
                    return Err(cannot_bond(amount, &requirement));
                }
                Ok(PreparedStake {
                    holdings,
                    posture: PlannedPosture::SupportCompleteTree,
                    amount,
                    admissible_from: None,
                })
            }
            StakeRequest::Market(choice) => {
                let chosen =
                    Self::choose_shards(daemon, &choice, AdmissionClock::effective(), |holdings| {
                        pricer.price(holdings)
                    })
                    .await?;
                Ok(PreparedStake {
                    posture: PlannedPosture::Market {
                        shard_ids: chosen.holdings.shard_ids.as_slice().to_vec(),
                    },
                    holdings: chosen.holdings,
                    amount: chosen.amount,
                    admissible_from: chosen.admissible_from,
                })
            }
        }
    }

    /// Today's rate and the tree's depth, read once so every set a choice
    /// considers is priced on one view.
    async fn stake_pricer(
        daemon: &D,
        curve_tree: &CurveTreeHandle,
    ) -> Result<StakePricer, StakeError> {
        let estimates = bond_fee_estimates(
            daemon
                .get_fee_estimates()
                .await
                .map_err(|e| StakeError::FeeEstimate(map_daemon_engine_fee_error(e)))?,
        )?;
        let layers = stake_layers(curve_tree).await?;
        Ok(StakePricer { estimates, layers })
    }

    async fn choose_shards(
        daemon: &D,
        choice: &ShardChoice,
        clock: AdmissionClock,
        price: impl Fn(&HoldingsDescriptor) -> Result<StakeRequirement, StakeError>,
    ) -> Result<ChosenStake, StakeError> {
        let coverage = daemon
            .get_shard_coverage()
            .await
            .map_err(|e| StakeError::Fill(read_of_rpc(&e).into()))?;
        probe_entropy()?;
        choose(choice, &coverage, clock, price, &mut OsRngGapAdapter)
    }

    /// Fill the shards `holdings` owes before anything durable is written
    /// (`WSS-Q4`).
    pub(crate) async fn fill_for_request(
        self_arc: Arc<RwLock<Self>>,
        holdings: HoldingsDescriptor,
    ) -> Result<(), StakeError> {
        match holdings.kind {
            HoldingsKind::CompleteTree => Self::fill_complete_tree(self_arc, holdings)
                .await
                .map(drop)
                .map_err(StakeError::Fill),
            HoldingsKind::ShardSetCompact => Self::fill_market(self_arc, holdings)
                .await
                .map(drop)
                .map_err(|e| StakeError::Fill(request_fill_error(e))),
        }
    }
}

/// A market fill's failure as a stake answers it. The node listed every
/// shard here as final, so a scan that has read past the shard and disagrees
/// is the node's reply not matching the verified chain.
fn request_fill_error(e: MarketFillError) -> CompleteTreeFillError {
    match e {
        MarketFillError::ScanBehind {
            scanned, needed, ..
        } => CompleteTreeFillError::ScanBehind { scanned, needed },
        MarketFillError::NotFinal { shard } => not_final_here(shard).into(),
        MarketFillError::Fill(failure) => failure.into(),
    }
}

fn not_final_here(shard: ShardId) -> FillFailure {
    FillFailure::DaemonMismatch {
        shard,
        detail: "the node lists it as final, and the persona scan does not".to_owned(),
    }
}
