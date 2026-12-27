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
use shekyl_types::archival::{ArchivalLength, SHARD_LENGTH};
use shekyl_types::{BlockHeight, ChainCount};
use shekyl_units::AtomicUnits;
use tokio::sync::RwLock;

use super::choose::cannot_bond;
use super::{choose, AdmissionClock, ChosenStake, ShardChoice, StakeRequest};
use crate::engine::bond_orchestrator::{
    bond_fee_estimates, price_stake, probe_entropy, stake_layers, StakeError,
};
use crate::engine::curve_tree_actor::CurveTreeHandle;
use crate::engine::daemon::reply_bounds::coverage_shards;
use crate::engine::error::SendError;
use crate::engine::fee_policy::ValidatedFeeEstimates;
use crate::engine::fee_snapshot::map_daemon_engine_fee_error;
use crate::engine::holdings_fill::node_fault;
use crate::engine::p_lane_fee::{funding_send_fee, StakeRequirement};
use crate::engine::pscan::start::{load_pscan_state, SealedFiles};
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
    /// The bond holds every shard, the ones still to close included, and
    /// [`Self::shard_ids`] is empty. Only a saved stake is quoted so
    /// ([`Engine::saved_stake_quote`]).
    pub complete_tree: bool,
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
        let shard_count = counted_shards(shard_ids.len());
        let params = archival_params();
        let epoch_blocks = clock.schedule.blocks().get();
        let padding = padding_bounds();
        Self {
            archival_size: shard_count
                .checked_mul(SHARD_LENGTH.to_raw())
                .expect("shard count times shard length fits in u64"),
            complete_tree: chosen.holdings.kind == HoldingsKind::CompleteTree,
            shard_ids,
            bond_total: chosen.requirement.bond,
            post_fee: chosen.requirement.post_fee,
            release_fee: chosen.requirement.exit_fee,
            collect_fee: chosen.requirement.collect_fee,
            funding_fee,
            amount: chosen.amount,
            padding_min: AtomicUnits::from_raw(padding.least),
            padding_max: AtomicUnits::from_raw(padding.most),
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

/// The padding a funding can draw: the two ends the quote shows, and the one
/// the balance must cover.
fn padding_bounds() -> CoverBounds {
    CoverBounds::of_rung(archival_params().bond_floor_atomic)
        .expect("the bond floor admits a cover strictly inside it")
}

/// A shard list's length as a count. A bond's shard count fits in `u64`.
pub(crate) fn counted_shards(shards: usize) -> u64 {
    u64::try_from(shards).expect("a bond's shard count fits in u64")
}

/// The fee snapshot and the tree depth a stake is priced against, read once
/// so every set a choice considers, and the funding send, share one view.
pub(crate) struct StakePricer {
    estimates: ValidatedFeeEstimates,
    layers: ProofLayers,
}

impl StakePricer {
    /// Today's rate and the tree's depth. The request, the quote and the
    /// funding all price through this read.
    pub(crate) async fn load(
        daemon: &impl DaemonEngine,
        curve_tree: &CurveTreeHandle,
    ) -> Result<Self, StakeError> {
        let estimates = bond_fee_estimates(
            daemon
                .get_fee_estimates()
                .await
                .map_err(|e| StakeError::FeeEstimate(map_daemon_engine_fee_error(e)))?,
        )?;
        let layers = stake_layers(curve_tree).await?;
        Ok(Self { estimates, layers })
    }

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

/// Whether the owner may fund a stake of `agreed`.
///
/// `agreed` must cover `needed`: the bond and its three fees, before the
/// padding. The balance must cover `agreed`, the most padding the funding can
/// draw, and `funding_fee`. The request and the later confirmation both
/// authorize here, so a short balance is refused while the owner is present.
/// A stake saved on less would gather every shard and then end
/// `balance_short` on its own padding.
pub(crate) fn authorize_stake_funding(
    agreed: AtomicUnits,
    needed: AtomicUnits,
    funding_fee: AtomicUnits,
    balance: AtomicUnits,
) -> Result<(), StakeError> {
    if agreed < needed {
        return Err(StakeError::AmountCannotBond {
            amount: agreed.to_raw(),
            required: needed.to_raw(),
        });
    }
    // A sum past `u64` saturates, and no balance covers it.
    let required = agreed
        .to_raw()
        .saturating_add(padding_bounds().most)
        .saturating_add(funding_fee.to_raw());
    if balance.to_raw() < required {
        return Err(StakeError::FundingBuild(SendError::InsufficientFunds {
            needed: required,
            available: balance.to_raw(),
        }));
    }
    Ok(())
}

/// A request ready to be saved and gathered.
pub(crate) struct PreparedStake {
    /// The holdings the bond posts.
    pub(crate) holdings: HoldingsDescriptor,
    /// The same obligation as the plan saves it.
    pub(crate) posture: PlannedPosture,
    /// The stake, before the padding. At least [`Self::needed`].
    pub(crate) amount: AtomicUnits,
    /// What the set costs before the padding: the bond and its three fees.
    pub(crate) needed: AtomicUnits,
    /// The least fee of the send that funds the persona
    /// ([`funding_send_fee`]).
    pub(crate) funding_fee: AtomicUnits,
    /// The first count the join is admissible at, when it waits for a price.
    pub(crate) admissible_from: Option<ChainCount>,
}

/// The node's shard list could not be read. A list longer than this
/// wallet's scans allow is the node ahead of the wallet: sync first.
pub(super) fn coverage_unread(error: &shekyl_rpc_client::RpcError) -> StakeError {
    if let shekyl_rpc_client::RpcError::ReplyPastBound(_) = error {
        return StakeError::BehindTheNode;
    }
    let (fault, detail) = node_fault(error);
    StakeError::NodeRead { fault, detail }
}

/// The most closed shards the node may name to this wallet now (Rick,
/// 2026-12-26; [`coverage_shards`]): from the persona scan's checked
/// archival length and frontier, and the ledger's tip. A wallet whose
/// persona scan has not run yet counts from the chain's start.
pub(crate) async fn coverage_ceiling(
    files: SealedFiles,
    ledger: &impl LedgerEngine,
) -> Result<u64, StakeError> {
    let (checked, scanned) = match load_pscan_state(files)
        .await
        .map_err(|e| StakeError::State(format!("the persona scan could not be read: {e}")))?
    {
        Some(state) => (state.cursor().archival().total(), state.synced_height()),
        None => (ArchivalLength::from_raw(0), BlockHeight::ZERO),
    };
    let tip = ledger.synced_height().await?;
    coverage_shards(checked, scanned, tip).ok_or_else(|| {
        StakeError::State(format!(
            "the shard ceiling past checked {} bytes through height {} is past u64",
            checked.to_raw(),
            scanned.to_raw()
        ))
    })
}

/// The complete-tree holdings: every shard, none of them named.
fn complete_tree() -> HoldingsDescriptor {
    HoldingsDescriptor {
        kind: HoldingsKind::CompleteTree,
        shard_ids: ShardSet::empty(),
    }
}

#[allow(private_bounds)] // same Engine-trait privacy posture as start_pscan_with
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
        let (daemon, curve_tree, files, ledger) = {
            let g = self_arc.read().await;
            (
                g.daemon().clone(),
                g.curve_tree.clone(),
                g.sealed_files(),
                g.ledger.clone(),
            )
        };
        let shards = coverage_ceiling(files, &ledger).await?;
        let pricer = StakePricer::load(&daemon, &curve_tree).await?;
        let clock = AdmissionClock::effective();
        let chosen = Self::choose_shards(&daemon, shards, &choice, clock, |holdings| {
            pricer.price(holdings)
        })
        .await?;
        Ok(StakeQuote::of(&chosen, pricer.funding_fee()?, clock))
    }

    /// What the saved stake of `amount` would commit the user to now, shown
    /// again before they agree to it in a later session (SL-D19). Its set is
    /// the one it was saved with, and its amount is at least the saved one.
    pub(crate) async fn saved_stake_quote(
        self_arc: Arc<RwLock<Self>>,
        posture: PlannedPosture,
        amount: AtomicUnits,
    ) -> Result<StakeQuote, StakeError> {
        let (daemon, curve_tree, files, ledger) = {
            let g = self_arc.read().await;
            (
                g.daemon().clone(),
                g.curve_tree.clone(),
                g.sealed_files(),
                g.ledger.clone(),
            )
        };
        let shards = coverage_ceiling(files, &ledger).await?;
        let pricer = StakePricer::load(&daemon, &curve_tree).await?;
        let funding_fee = pricer.funding_fee()?;
        let clock = AdmissionClock::effective();
        let mut quote = match posture {
            PlannedPosture::Market { shard_ids } => {
                let named = ShardChoice::Named {
                    shard_ids,
                    amount: None,
                };
                let chosen = Self::choose_shards(&daemon, shards, &named, clock, |holdings| {
                    pricer.price(holdings)
                })
                .await?;
                StakeQuote::of(&chosen, funding_fee, clock)
            }
            PlannedPosture::SupportCompleteTree => {
                let held = counted_shards(
                    daemon
                        .get_shard_coverage(shards)
                        .await
                        .map_err(|e| coverage_unread(&e))?
                        .shards
                        .len(),
                );
                let holdings = complete_tree();
                let requirement = pricer.price(&holdings)?;
                StakeQuote {
                    // What the whole set takes today; it grows with the chain.
                    archival_size: held.saturating_mul(SHARD_LENGTH.to_raw()),
                    ..StakeQuote::of(
                        &ChosenStake {
                            amount: requirement.total(),
                            holdings,
                            requirement,
                            // The complete tree is outside the reward market.
                            profit: Some(AtomicUnits::ZERO),
                            admissible_from: None,
                        },
                        funding_fee,
                        clock,
                    )
                }
            }
        };
        quote.amount = quote.amount.max(amount);
        Ok(quote)
    }

    /// Turn a request into the holdings, the money and the wait it comes to.
    /// `shards` is [`coverage_ceiling`]'s, the most closed shards the node
    /// may name to this wallet.
    pub(crate) async fn prepare_stake(
        daemon: &D,
        curve_tree: &CurveTreeHandle,
        shards: u64,
        request: StakeRequest,
    ) -> Result<PreparedStake, StakeError> {
        let pricer = StakePricer::load(daemon, curve_tree).await?;
        let funding_fee = pricer.funding_fee()?;
        match request {
            StakeRequest::SupportCompleteTree { amount } => {
                let holdings = complete_tree();
                let requirement = pricer.price(&holdings)?;
                let needed = requirement.total();
                if amount < needed {
                    return Err(cannot_bond(amount, &requirement));
                }
                Ok(PreparedStake {
                    holdings,
                    posture: PlannedPosture::SupportCompleteTree,
                    amount,
                    needed,
                    funding_fee,
                    admissible_from: None,
                })
            }
            StakeRequest::Market(choice) => {
                let chosen = Self::choose_shards(
                    daemon,
                    shards,
                    &choice,
                    AdmissionClock::effective(),
                    |holdings| pricer.price(holdings),
                )
                .await?;
                Ok(PreparedStake {
                    posture: PlannedPosture::Market {
                        shard_ids: chosen.holdings.shard_ids.as_slice().to_vec(),
                    },
                    holdings: chosen.holdings,
                    amount: chosen.amount,
                    needed: chosen.requirement.total(),
                    funding_fee,
                    admissible_from: chosen.admissible_from,
                })
            }
        }
    }

    async fn choose_shards(
        daemon: &D,
        shards: u64,
        choice: &ShardChoice,
        clock: AdmissionClock,
        price: impl Fn(&HoldingsDescriptor) -> Result<StakeRequirement, StakeError>,
    ) -> Result<ChosenStake, StakeError> {
        let coverage = daemon
            .get_shard_coverage(shards)
            .await
            .map_err(|e| coverage_unread(&e))?;
        probe_entropy()?;
        choose(choice, &coverage, clock, price, &mut OsRngGapAdapter)
    }
}
