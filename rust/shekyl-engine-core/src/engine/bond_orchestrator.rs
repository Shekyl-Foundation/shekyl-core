// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The stake's two halves (`ARCHIVAL_BOND_WI2_ASSEMBLY.md` §3.3,
//! `ARCHIVAL_BOND_POST_DELAY.md` BD-Q2, BD-Q3, `SINGLE_STAKE_ENTRY.md`
//! SV-Q1): the request sends the persona's funding and seals a plan that
//! waits for it (delay drawn, nothing signed), and the due block signs
//! it (fill, live fee, sweep at a fresh canonical reference, curve-tree
//! paths, `AssembleBond` ask, checked seal via an independently constructed
//! [`PendingPostStore`]). Secrets stay inside the stake actor (rule 36).

use std::collections::BTreeMap;
use std::sync::Arc;

use super::ledger_owner::LedgerHandle;
use rand_core::RngCore as _;
use shekyl_archival_retention::{
    bond_floor, HoldingsDescriptor, HoldingsKind, ShardSet, ShardSetError,
};
use shekyl_curve_tree::{
    select_reference_height, should_reanchor, BlockHash, CurveTreeRoot, ReferenceBlock,
};
use shekyl_engine_file::WalletFile;
use shekyl_engine_state::pending_post_block::{PlannedPosture, StakeStage};
use shekyl_engine_state::pscan_state::PScanState;
use shekyl_types::{BlockHeight, GlobalOutputIndex, PCanonicalId, PSlot, ShardId};
use shekyl_units::AtomicUnits;
use tokio::sync::RwLock;

use super::bond_assembly::{plan_funding, BondAssemblyError, SpentRecordsDurablyPruned};
use super::curve_tree_actor::CurveTreeHandle;
use super::fee_policy::{CeilingViolation, FeeEstimatorError};
use super::market_stake::{
    authorize_stake_funding, InvalidShardChoice, NothingToBond, PreparedStake, ShardNotReady,
    StakeRequest,
};
use super::p_lane_fee::{
    p_lane_estimates, stake_requirement, BondFunding, BondPostFeeError, PLaneLeg, PLaneShape,
    StakeRequirement,
};
use super::pscan::dispatch::PendingPostStore;
use super::pscan::pending_file::WalletFilePendingSealStore;
use super::pscan::seal_basis::{load_seal_basis, SealBasisError};
use super::tx_fee_model::InputCount;
use super::SendError;
use shekyl_engine_state::PendingPostBlock;

/// The first-stake's fee snapshot, checked before anything is swept: the
/// bond post pays the `P`-lane fee on its own weight
/// ([`PLaneLeg::BondPost`]), and the sweep prices it once it knows the
/// funding count, so the snapshot is refused here, under the stake's own
/// remedy, before the sweep meets it.
///
/// Until 2026-08-17 the bond fee was the one production
/// `get_fee_estimates` consumer that did **not** go through
/// [`ValidatedFeeEstimates`](super::fee_policy::ValidatedFeeEstimates). The bond fee is charged to persona working
/// capital and carries no user-facing control by design (the P-lane pin),
/// so an inflated rate would be paid with nobody positioned to see
/// it. That makes this the lane that most needs the ceiling, not the one
/// that can do without it. The whole snapshot is validated, not just
/// the tier read: a non-monotonic band is a defect or a lie whichever tier is
/// read.
///
/// # Errors
///
/// [`StakeError::FeeUnreasonable`] when the daemon answered and
/// the ceiling refused it; [`StakeError::FeeEstimate`] when the
/// reply was malformed. The split is by remedy (rule 82), mirroring
/// `-29109` vs `-29102` on the send path.
pub(super) fn bond_fee_estimates(
    estimates: super::traits::FeeEstimates,
) -> Result<super::fee_policy::ValidatedFeeEstimates, StakeError> {
    p_lane_estimates(estimates).map_err(|e| match e {
        FeeEstimatorError::DaemonFeeUnreasonable(v) => StakeError::FeeUnreasonable(v),
        other => StakeError::FeeEstimate(other),
    })
}

/// The proof layers a stake's fees are priced at: the curve tree's depth at
/// the wallet's own tip (`ARCHIVAL_BOND_POST_DELAY.md` §3.7).
pub(super) async fn stake_layers(
    curve_tree: &CurveTreeHandle,
) -> Result<shekyl_tx_weight::ProofLayers, StakeError> {
    // A wallet that has ingested no block yet is the not-synced refusal,
    // with its own remedy: let the wallet sync, then stake again (rule 82).
    // A tree that cannot be read is a fault of this wallet, never that.
    let tip = curve_tree
        .ingested_tip_height()
        .await
        .map_err(|e| StakeError::State(format!("the curve tree's tip could not be read: {e:?}")))?
        .ok_or(StakeError::NotSynced)?;
    let (_, depth) = curve_tree
        .reference_root_and_depth(tip)
        .await
        .map_err(|e| {
            StakeError::State(format!(
                "the curve tree's root at its tip could not be read: {e:?}"
            ))
        })?;
    // With no spend depth yet, the requirement is the one-layer formula,
    // as the transfer quotes a fee before a spend depth: the post it prices
    // cannot be built until the tree has something to spend.
    Ok(shekyl_tx_weight::SpendLayers::new(depth).map_or(
        shekyl_tx_weight::ProofLayers::ONE,
        shekyl_tx_weight::SpendLayers::as_proof,
    ))
}

/// What `holdings` needs to bond ([`stake_requirement`]), with its refusals
/// as a stake answers them.
pub(super) fn price_stake(
    holdings: &HoldingsDescriptor,
    estimates: super::fee_policy::ValidatedFeeEstimates,
    layers: shekyl_tx_weight::ProofLayers,
) -> Result<StakeRequirement, StakeError> {
    stake_requirement(holdings, estimates, layers).map_err(|e| match e {
        BondPostFeeError::Fee(e) => StakeError::FeeEstimate(e),
        BondPostFeeError::Holdings(e) => StakeError::State(funding_refusal_detail(&e)),
    })
}

/// The OS entropy source answers, so a draw from it will not panic for a
/// source that is already dead (rule 82).
pub(super) fn probe_entropy() -> Result<(), StakeError> {
    rand_core::OsRng
        .try_fill_bytes(&mut [0u8; 8])
        .map_err(StakeError::RngSourceFailed)
}

/// What a stake reports back to its caller (public identity only).
///
/// `Debug` leaves the shards out: nothing that names a bond's shard set is
/// logged (`MARKET_STAKE_ENTRY.md` SL-D12).
#[derive(Clone, PartialEq, Eq)]
pub struct StakeOutcome {
    /// The persona slot staked (raw — the pub boundary follows the
    /// `make_staker_for_test` precedent: no crate-internal newtype leaks to
    /// embedders).
    pub p_slot: u32,
    /// The shards the bond will hold, ascending (SL-D9). Empty for a complete
    /// tree, which names none.
    pub shard_ids: Vec<u64>,
}

impl std::fmt::Debug for StakeOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StakeOutcome")
            .field("p_slot", &self.p_slot)
            .finish_non_exhaustive()
    }
}

/// Render a bond-assembly error for the `stake` error surface **without
/// amounts or gindexes** (the error-text discipline: `error.data`/messages
/// are the most-logged surface and must never carry persona funding figures
/// or the funding output's global index — the exact off-chain correlates the
/// firewall keeps dark). Variant identity and non-numeric detail survive;
/// numeric arms are reduced to their names. The **single** sanitizer for
/// every `BondAssemblyError` that reaches the first-stake surface — the
/// preflight refusal, the preflight's internal arms, and (via
/// [`engine_failure_detail`]) an actor error that wraps one.
fn funding_refusal_detail(e: &BondAssemblyError) -> String {
    match e {
        BondAssemblyError::InsufficientFunding { .. } => {
            "insufficient persona funding for the bond floor + fee".to_owned()
        }
        BondAssemblyError::OutputsUnfillable { minimum, .. } => format!(
            "persona funding leaves too little to fill the {minimum} nonzero outputs a \
             transaction requires; fund the persona and retry"
        ),
        BondAssemblyError::OutputNotYetDrained { .. } => {
            "a persona funding output is not yet drained into the reference tree; \
             wait for the tree to catch up and retry"
                .to_owned()
        }
        BondAssemblyError::OutputNotYetRegistered { .. } => {
            "a persona funding output is not ready to spend yet, the wallet is still \
             syncing; retry after the next refresh"
                .to_owned()
        }
        BondAssemblyError::FundingNotYetDeep { .. } => {
            "a persona funding output is not yet deep enough in the chain to spend; \
             wait a few blocks and retry"
                .to_owned()
        }
        other => other.to_string(),
    }
}

/// Render a post-persist actor/assembly failure for the `stake` error
/// surface: the amount-bearing [`BondAssemblyError`] arms nested inside
/// [`StakeEngineError::Assembly`] are routed through
/// [`funding_refusal_detail`] (the assemble path checks the funding again,
/// so `InsufficientFunding {available, required}` is reachable here too and
/// must not leak persona amounts past the preflight-only sanitizer).
fn engine_failure_detail(e: &StakeEngineError) -> String {
    match e {
        StakeEngineError::Assembly(inner) => {
            format!("bond assembly failed: {}", funding_refusal_detail(inner))
        }
        other => other.to_string(),
    }
}

/// Whether stopped personas still owe funds back to the balance.
///
/// One answer for the request and for the funding. An id the actor did not
/// give is a refusal: absence is not "drained", and the amount-bearing arms
/// of that error stay behind [`engine_failure_detail`].
pub(crate) fn funds_still_returning(
    ids: &BTreeMap<PSlot, PCanonicalId>,
    unread: Option<&StakeEngineError>,
    pscan: &PScanState,
    pending: &PendingPostBlock,
) -> Result<bool, StakeError> {
    if let Some(error) = unread {
        return Err(StakeError::Engine(engine_failure_detail(error)));
    }
    Ok(stopped_drain_owed(ids, pscan, Some(pending)))
}

/// The first-stake refusal the pending-post block owes, if any. Any stake
/// of any stage refuses: the check reads `stake_slots`, which spans every
/// stage, so a stage added later is refused too. An ended stake whose funds
/// are still returning, with nothing else in flight, is its own reason
/// (`ARCHIVAL_BOND_POST_DELAY.md` §3.6, ruled 2026-11-27).
pub(super) fn in_flight_refusal(block: &PendingPostBlock) -> Option<StakeError> {
    let mut stages = block.stake_stages().peekable();
    stages.peek()?;
    Some(if stages.all(|s| matches!(s, StakeStage::Ended(_))) {
        StakeError::EndedStakeReturning
    } else {
        StakeError::BondInFlight
    })
}

/// Stake refusal/failure taxonomy (rule 82; `SINGLE_STAKE_ENTRY.md` SV-Q1,
/// SV-Q2). Refusals are caller-recoverable states with user-meaning, each
/// carrying the remedy that actually fixes it. Every arm leaves no funds
/// moved: a funding that was built is discarded and its inputs released
/// before the arm is returned (W1).
#[derive(Debug, thiserror::Error)]
pub enum StakeError {
    /// No StakeEngine is resident — first-stake must enter through the
    /// credentialed open-with-intent (SA-R1-a). An internal sequencing
    /// defect at the caller, not a user refusal.
    #[error("no stake engine resident: first-stake requires the open-with-intent path")]
    NoStakeEngine,
    /// The bond watch recovered (adopted) a staked slot **this session**
    /// (`staking_enabled` with no resident actor — the only way to occupy
    /// that state, since a staker session spawns its actor at open): the
    /// recovered persona's keys are derivable only at open under Model D,
    /// so staking becomes operational at the next open. A **domain**
    /// refusal with a self-contained remedy: close and reopen the wallet,
    /// then retry.
    #[error("staking recovered this session: close and reopen the wallet to finish recovery")]
    RecoveredPendingReopen,
    /// A stake is already in flight: a plan waiting for its due block, or a
    /// signed post awaiting its send. The dispatch driver finishes it.
    #[error("a stake is already in flight")]
    BondInFlight,
    /// A stake ended without bonding, or a stopped persona was released,
    /// and its funds are still returning to the principal balance: its drain
    /// is owed (`SINGLE_STAKE_ENTRY.md` SV-Q6). A new persona's funding
    /// never overlaps the last one's drain (`ARCHIVAL_BOND_POST_DELAY.md`
    /// §3.6, ruled 2026-11-27). The drain has no maximum, so while the
    /// network fee stays above what the funds hold, staking waits for the
    /// fee to fall.
    #[error("an ended stake's funds are still returning to the principal balance")]
    EndedStakeReturning,
    /// The requested slot is not the monotone cursor, the one slot a stake
    /// may fund (any other slot would re-activate a rotated-past persona —
    /// the no-reuse privacy invariant — or burn cursor slots). An embedder
    /// sequencing defect or a raced wallet swap; nothing durable was
    /// written. Slots are public-function data (they appear in
    /// [`StakeOutcome`]), so naming them here leaks nothing.
    #[error("stake slot mismatch: requested {requested}, the monotone cursor is {expected}")]
    WrongSlot {
        /// The slot the caller passed.
        requested: u32,
        /// The monotone cursor in the wallet's current state.
        expected: u32,
    },
    /// `amount` cannot bond: it is below the cheapest bond plus the fees of
    /// its post, its exit and the collect at today's rate
    /// (`ARCHIVAL_BOND_POST_DELAY.md` §3.7). A persona funded below that never bonds, and its owner pays
    /// for the funding and then for the drain. Nothing was built.
    #[error(
        "stake amount {amount} cannot bond: a bond and its fees need {required} at today's \
         network fee, {shortfall} more",
        shortfall = required.saturating_sub(*amount)
    )]
    AmountCannotBond {
        /// The amount the caller asked to stake.
        amount: u64,
        /// The cheapest bond and the fees of its post, its exit and the collect.
        required: u64,
    },
    /// The OS entropy source failed the pre-draw probe for the funding's
    /// cover. Typed rather than left to the draw's panic backstop: a stake
    /// is user-initiated, so a dead entropy source refuses the call rather
    /// than felling the process (rule 82). Nothing was built.
    #[error("OS entropy source unavailable for the padding draw: {0}")]
    RngSourceFailed(#[source] rand_core::Error),
    /// `amount + cover` overflowed `AtomicUnits`. Unreachable for any real
    /// amount (the cover is one rung); loud rather than wrapping, because a
    /// wrapped total would send the wrong amount.
    #[error("stake amount {stake} + cover {cover} overflows the money type")]
    CoverOverflow {
        /// The amount the caller asked to stake.
        stake: u64,
        /// The drawn cover.
        cover: u64,
    },
    /// The funding transfer could not be built (funds, fee snapshot,
    /// reservation, …). Nothing was written and nothing was sent.
    #[error("the stake's funding could not be built: {0}")]
    FundingBuild(#[source] SendError),
    /// The wallet has not synced a block yet, so the stake cannot be priced
    /// against the tree. A readiness state with its own remedy: let the
    /// wallet sync, then stake again. Nothing was built.
    #[error("the wallet has not synced a block yet")]
    NotSynced,
    /// The node names more closed shards than this wallet's scans allow
    /// it: the node is ahead of the wallet (Rick, 2026-12-26). Its shard
    /// list is not read past the bound the wallet's own scan sets, so the
    /// remedy is the not-synced one: let the wallet sync, then stake again.
    /// Nothing was built.
    #[error("the node is ahead of this wallet: let the wallet sync, then stake again")]
    BehindTheNode,
    /// A wallet-state read failed before anything was built (the pending
    /// seal, persona id, tree depth): funding cannot fix it, so this arm
    /// keeps its own diagnosis (rule 82's misdiagnosis guard).
    #[error("staking state unavailable: {0}")]
    State(String),
    /// The node named its own remedy while the bond was being read.
    /// Nothing durable was written. The fault is the sentence.
    #[error("{0}")]
    Daemon(shekyl_rpc_client::DaemonFault),
    /// The daemon fee-estimate query failed — check the daemon connection
    /// and retry; nothing durable was written (W1-clean).
    #[error("bond fee estimate failed: {0}")]
    FeeEstimate(FeeEstimatorError),
    /// The daemon *answered* the fee query and the wallet refused the
    /// answer (`ValidatedFeeEstimates`). Distinct from
    /// [`Self::FeeEstimate`] by remedy, exactly as `-29109` is distinct
    /// from `-29102` on the send path: retrying the connection does not
    /// help, because the connection worked. Nothing durable was written
    /// (W1-clean) — the refusal happens before the durable point.
    #[error("bond fee estimate refused: {0}")]
    FeeUnreasonable(CeilingViolation),
    /// The durable staker record could not be written. The funding was
    /// discarded unsent (W1).
    #[error("persisting the bond record failed: {0}")]
    Persist(String),
    /// The plan's seal was saved, but the save was not confirmed on disk:
    /// the seal was removed and the funding discarded unsent (W1; Rick,
    /// 2026-11-19). The cause is the save's, and names its fix.
    #[error("the stake was not sent: {0}")]
    SealNotSaved(#[source] super::error::PersistenceError),
    /// The actor or the plan's seal failed. The funding was discarded
    /// unsent (W1).
    #[error("stake engine failed: {0}")]
    Engine(String),
    /// The wallet is closing: its ledger answers no more questions, so
    /// nothing was saved or sent.
    #[error("{0}; nothing was saved")]
    LedgerStopped(#[from] super::ledger_owner::LedgerStopped),
    /// The request does not describe a stake: an empty list, a repeated
    /// shard, or less storage than one shard. The caller's to correct.
    #[error("{0}; nothing was saved")]
    InvalidShardChoice(#[from] InvalidShardChoice),
    /// A shard the user named cannot be bonded yet
    /// (`MARKET_STAKE_ENTRY.md` SL-D9). Nothing was saved.
    #[error("shard {shard} {why}; nothing was saved")]
    ShardNotReady {
        /// The shard named.
        shard: ShardId,
        /// What it waits for.
        why: ShardNotReady,
    },
    /// The draw found no shard to take (SL-D16). Nothing was saved.
    #[error("{0}; nothing was saved")]
    NothingToBond(#[from] NothingToBond),
    /// The node's shard list could not be read. Nothing was saved. The fault
    /// is the remedy; `detail` is the transport's line.
    #[error("the node could not be read ({fault}); nothing was saved")]
    NodeRead {
        /// What went wrong, in the node client's terms.
        fault: shekyl_rpc_client::DaemonFault,
        /// The transport's line.
        detail: String,
    },
}

/// The holdings a planned posture posts at its due block: the one
/// conversion from a persisted posture into a [`HoldingsDescriptor`].
///
/// # Errors
///
/// [`ShardSetError`] when a market plan's shard list is no longer a valid
/// set (a corrupt record; the request built it from a valid one).
pub(crate) fn planned_holdings(
    posture: &PlannedPosture,
) -> Result<HoldingsDescriptor, ShardSetError> {
    Ok(match posture {
        PlannedPosture::SupportCompleteTree => HoldingsDescriptor {
            kind: HoldingsKind::CompleteTree,
            shard_ids: ShardSet::empty(),
        },
        PlannedPosture::Market { shard_ids } => HoldingsDescriptor {
            kind: HoldingsKind::ShardSetCompact,
            shard_ids: ShardSet::new(shard_ids.clone())?,
        },
    })
}

use super::cadence::stopped_drain_owed;
use super::owner_asks::{stake_not_saved, stake_refused, stake_unasked};
use super::signer::EngineSignerKind;
use super::stake_engine::{OpenStakeError, StakeEngineError, StakeEngineHandle};
use super::stake_lifecycle::{Reply, WorldEvent};
use super::stake_services::{EngineStakeServices, StakeServices as _};
use super::stake_stage::StageMismatch;
use super::traits::{DaemonEngine, EconomicsEngine, LedgerEngine, PendingTxEngine, RefreshEngine};
use super::Engine;
use shekyl_engine_state::UnfundedStake;

/// Obtain one [`ReferenceBlock`] via the ordinary send-path anchoring
/// procedure (WI-2 F-6): reorg-safe ∧ not-too-stale (loud) ∧ ingest-available ∧
/// ledger-present. **Not** a hand-rolled `tip − FCMP_REFERENCE_BLOCK_MIN_AGE`.
pub(crate) async fn anchored_reference_block(
    curve_tree: &CurveTreeHandle,
    chain_tip: Option<shekyl_types::BlockHeight>,
    block_hash_at: impl FnOnce(shekyl_types::BlockHeight) -> Option<BlockHash>,
) -> Result<(ReferenceBlock, u8), BondAssemblyError> {
    // A wallet with nothing scanned (fresh, or a rescan under way) has no
    // tip to anchor at: the same transient refusal as a tree that has
    // ingested nothing.
    let chain_tip = chain_tip.ok_or(BondAssemblyError::ReferenceResyncing {
        detail: "wallet has not scanned any block yet",
    })?;
    let covered_through = curve_tree
        .ingested_tip_height()
        .await
        .map_err(|err| BondAssemblyError::build("curve-tree ingested tip", format!("{err:?}")))?;
    let ingested = covered_through.ok_or(BondAssemblyError::ReferenceResyncing {
        detail: "curve tree has not ingested any block yet",
    })?;
    let anchor_tip = chain_tip.min(ingested);
    // Canonical send-path derivation (`tip − REF_ANCHOR_AGE`); reuse the
    // exported helper so this can never silently diverge from it (WI-2 F-6).
    let reference_height =
        select_reference_height(anchor_tip).ok_or(BondAssemblyError::ReferenceResyncing {
            detail: "chain too short to anchor a reference",
        })?;
    if should_reanchor(chain_tip, reference_height) {
        return Err(BondAssemblyError::ReferenceResyncing {
            detail: "tree too far behind to anchor a submittable reference; resync",
        });
    }
    reference_block_at(curve_tree, reference_height, block_hash_at).await
}

/// The [`ReferenceBlock`] at a named `reference_height`: its curve-tree root
/// and block hash, with the tree's depth there. The wallet's tree and ledger need only have reached that
/// block, not the tip it was named for: a due post is signed at the
/// canonical reference for the daemon-claimed tip (BD-Q3), and a wallet one
/// block behind that tip still holds the reference.
pub(crate) async fn reference_block_at(
    curve_tree: &CurveTreeHandle,
    reference_height: shekyl_types::BlockHeight,
    block_hash_at: impl FnOnce(shekyl_types::BlockHeight) -> Option<BlockHash>,
) -> Result<(ReferenceBlock, u8), BondAssemblyError> {
    let covered_through = curve_tree
        .ingested_tip_height()
        .await
        .map_err(|err| BondAssemblyError::build("curve-tree ingested tip", format!("{err:?}")))?;
    if covered_through.is_none_or(|ingested| ingested < reference_height) {
        return Err(BondAssemblyError::ReferenceResyncing {
            detail: "curve tree has not reached the reference",
        });
    }
    let (curve_tree_root, tree_depth) = curve_tree
        .reference_root_and_depth(reference_height)
        .await
        .map_err(|err| BondAssemblyError::build("reference root and depth", format!("{err:?}")))?;
    let block_hash =
        block_hash_at(reference_height).ok_or(BondAssemblyError::ReferenceResyncing {
            detail: "reference-height block hash missing from ledger",
        })?;
    Ok((
        ReferenceBlock {
            height: reference_height,
            curve_tree_root: CurveTreeRoot::from_bytes(curve_tree_root),
            block_hash,
        },
        tree_depth,
    ))
}

/// The plan's own output among the persona scan's `funding_outputs`
/// ([`plan_funding`] over `own`, ready at `horizon`), and the bond post over
/// it at a reference tree `tree_depth` deep, priced: the floor and fee it
/// must cover, with the [`BondAssemblyError::BondFloorZero`] typed refusal.
/// The due-sign path and the stake lifecycle's post round both take it.
#[allow(clippy::too_many_arguments)] // the post's full funding surface
pub(crate) fn priced_bond_funding(
    funding_outputs: &[shekyl_engine_state::pscan_state::PFundingOutputRecord],
    tree_depth: u8,
    p_slot: PSlot,
    holdings: &HoldingsDescriptor,
    estimates: super::fee_policy::ValidatedFeeEstimates,
    pruning_landed: &SpentRecordsDurablyPruned,
    own: &[GlobalOutputIndex],
    horizon: shekyl_engine_state::SpendHorizon,
) -> Result<
    (
        shekyl_engine_state::pscan_state::PFundingOutputRecord,
        super::p_lane_fee::PricedShape,
    ),
    BondAssemblyError,
> {
    let record = plan_funding(pruning_landed, funding_outputs, p_slot, own, horizon)?;

    let floor = AtomicUnits::from_raw(bond_floor(
        holdings,
        shekyl_archival_retention::archival_params(),
    ));
    // Align with the wire builder / retention verifier: a zero floor is
    // structurally invalid holdings. Typed refusal before any proof work
    // (rule 82).
    if floor == AtomicUnits::ZERO {
        return Err(BondAssemblyError::BondFloorZero);
    }
    let layers = shekyl_tx_weight::SpendLayers::new(tree_depth).ok_or_else(|| {
        BondAssemblyError::build(
            "reference tree depth",
            "the reference tree has nothing to spend",
        )
    })?;
    // The post pays the `P`-lane fee on its own weight (ruled
    // 2026-11-23), at its one funding input.
    let post = PLaneShape::new(
        PLaneLeg::bond_post(holdings)?,
        InputCount::clamped(1),
        layers.as_proof(),
    )
    .price(estimates)
    // The caller minted a validated snapshot before the sweep, so a fee
    // error here is the product not fitting in `u64`.
    .map_err(|_| BondAssemblyError::AmountOverflow)?;
    let required = floor
        .checked_add(post.fee())
        .ok_or(BondAssemblyError::AmountOverflow)?;
    if record.amount < required {
        return Err(BondAssemblyError::InsufficientFunding {
            available: record.amount.to_raw(),
            required: required.to_raw(),
        });
    }
    Ok((record, post))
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
    /// The post's funding at due ([`Engine::sign_bond_at_due`]): the plan's
    /// own output ([`plan_funding`] over `own`) out of the sealed records,
    /// the floor and fee it must cover (including the
    /// [`BondAssemblyError::BondFloorZero`] typed refusal), and the reference
    /// at `horizon`'s (the canonical one for the daemon-claimed tip,
    /// BD-Q3). The funding is spent only once it is ready at `horizon`:
    /// in that reference's tree and the session's reorg depth deep.
    #[allow(clippy::too_many_arguments)] // the post's full funding surface
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    pub(crate) async fn bond_funding_at(
        self_arc: Arc<RwLock<Self>>,
        store: &PendingPostStore<WalletFilePendingSealStore>,
        curve_tree: &CurveTreeHandle,
        horizon: shekyl_engine_state::SpendHorizon,
        tip_hash_at: impl FnOnce(BlockHeight) -> Option<BlockHash>,
        p_slot: PSlot,
        holdings: &HoldingsDescriptor,
        estimates: super::fee_policy::ValidatedFeeEstimates,
        pruning_landed: &SpentRecordsDurablyPruned,
        own: &[GlobalOutputIndex],
    ) -> Result<BondFunding, BondAssemblyError> {
        let reference_height =
            horizon
                .reference()
                .ok_or(BondAssemblyError::ReferenceResyncing {
                    detail: "chain too short to anchor a reference",
                })?;
        let (reference, tree_depth) =
            reference_block_at(curve_tree, reference_height, tip_hash_at).await?;

        // The seal basis is ONE ordered read — pending block, then pscan seal.
        // The order is `load_seal_basis`'s guarantee: loading the pscan seal
        // first (as this path did until review #572 round 6) can pair funding
        // from before a settlement with a generation from after it, so the seal
        // admits an input the settled record already spent. The generation
        // rides out to the seal so `seal_post` can tell whether this
        // selection's basis still holds.
        let basis = load_seal_basis(self_arc, store)
            .await
            .map_err(|e| match e {
                SealBasisError::Pending(e) => BondAssemblyError::build("reserved gindexes", e),
                SealBasisError::PScan(e) => BondAssemblyError::build("pscan state load", e),
            })?;
        let snapshot_generation = basis.generation();
        let (record, post) = priced_bond_funding(
            basis.pscan().map_or(&[][..], |s| s.funding_outputs()),
            tree_depth,
            p_slot,
            holdings,
            estimates,
            pruning_landed,
            own,
            horizon,
        )?;
        Ok(BondFunding {
            record,
            reference,
            snapshot_generation,
            post,
        })
    }
}

#[allow(private_bounds)]
impl<
        S: EngineSignerKind + Send + Sync + 'static,
        D: DaemonEngine,
        E: EconomicsEngine,
        P: PendingTxEngine,
    > Engine<S, D, LedgerHandle, E, super::LocalRefresh, P, WalletFile>
where
    Self: Send + Sync,
{
    /// Stake: save the request and start gathering its shards
    /// (`MARKET_STAKE_ENTRY.md` SL-D11). Nothing is funded here, and the
    /// answer does not wait for a shard.
    ///
    /// The gates run before anything is durable: a stake in flight or an
    /// owed drain refuses, the slot must be the monotone cursor, the request
    /// must come to a set of shards that can be bonded, the amount must
    /// carry that set's bond and its fees at today's rate, and the balance
    /// must cover it with the most padding it can draw. The stake engine then owns the stake
    /// until it is funded or ends
    /// ([`open_stake`](super::stake_engine)).
    ///
    /// # What is staked is the caller's to say
    ///
    /// `request` names the obligation this bond takes on ([`StakeRequest`],
    /// `COMPLETETREE_ACTIVATION.md` D-3), with no default. A market request's
    /// shards are chosen here, once (`MARKET_STAKE_ENTRY.md` SL-D9, SL-D10),
    /// and the stake keeps the set it was given until its due block.
    ///
    /// This is the body of [`StakeFacade::stake`](super::stake_facade::StakeFacade::stake).
    /// [`Engine::stake`] is the façade
    /// constructor, so the entry cannot take that name.
    pub(crate) async fn stake_entry(
        self_arc: Arc<RwLock<Self>>,
        slot: u32,
        request: StakeRequest,
    ) -> Result<StakeOutcome, StakeError> {
        let slot = PSlot::from_raw(slot);
        let (stake, services) = self_arc.read().await.stake_parts().await?;
        let cursor = services.ledger.staking_facts().await?.cursor;

        // An unfunded stake, a plan, a signed post, or an ended or stopped
        // stake whose funds are returning refuses (SV-Q6: a serving stake
        // does not). The owner asks the first of these again when it takes
        // the stake; this read of what it last wrote answers before the
        // node is asked anything.
        if let Some(refusal) = stake.written().as_deref().and_then(in_flight_refusal) {
            return Err(refusal);
        }
        if Self::returning_funds(&services, &stake).await? {
            return Err(StakeError::EndedStakeReturning);
        }
        // A stake funds only the monotone cursor: a lower slot would
        // re-activate a rotated-past persona (the no-reuse privacy invariant
        // `record_bond` maintains), a higher one would burn cursor
        // slots. The RPC computes exactly this value; the guard makes the
        // `pub` surface safe for embedders.
        if slot.index() != cursor {
            return Err(StakeError::WrongSlot {
                requested: slot.to_raw(),
                expected: cursor,
            });
        }

        // After the in-flight guard on purpose: a wallet with a stake in
        // flight should hear `BondInFlight`, not what the shards are waiting
        // for (rule 82's misdiagnosis guard).
        let PreparedStake {
            holdings,
            posture,
            amount,
            needed,
            funding_fee,
            admissible_from,
        } = Self::prepare_stake(
            &services.daemon,
            &services.curve_tree,
            crate::engine::market_stake::coverage_ceiling(services.files.clone(), &services.ledger)
                .await?,
            request,
        )
        .await?;

        // The whole balance, spendable yet or not: what cannot be spent yet
        // will be by the time the shards are here. The same authorization
        // runs again when a later session confirms the stake.
        authorize_stake_funding(
            amount,
            needed,
            funding_fee,
            services.ledger.balance().await?.balance(),
        )?;

        let persona = stake
            .persona_canonical_id(slot)
            .await
            .map_err(|e| StakeError::Engine(e.to_string()))?;
        let unfunded = UnfundedStake {
            p_slot: slot,
            persona,
            posture,
            amount,
            admissible_from,
        };
        match stake
            .ask_owner(move |ask| WorldEvent::Stake {
                ask,
                stake: unfunded,
            })
            .await
            .map_err(stake_unasked)?
        {
            Reply::Done(_) => {}
            Reply::Refused(refusal) => {
                return Err(
                    match stake_refused(&refusal, Some(amount), || StageMismatch::IDLE) {
                        OpenStakeError::Stake(refused) => refused,
                        other => StakeError::Engine(other.to_string()),
                    },
                );
            }
            Reply::NotSaved(cause) => {
                return Err(match stake_not_saved(cause) {
                    OpenStakeError::Stake(refused) => refused,
                    other => StakeError::Engine(other.to_string()),
                });
            }
        }
        Ok(StakeOutcome {
            p_slot: slot.to_raw(),
            shard_ids: holdings.shard_ids.as_slice().to_vec(),
        })
    }

    /// The stake engine and the wallet's parts an open stake uses.
    ///
    /// # Errors
    ///
    /// No stake engine is resident: `staking_enabled` without one is exactly
    /// the mid-session bond-watch recovery state, which names its remedy
    /// (reopen) rather than an internal fault over a healthy wallet.
    pub(crate) async fn stake_parts(
        &self,
    ) -> Result<(StakeEngineHandle, Arc<EngineStakeServices<D, P>>), StakeError> {
        let Some(stake) = self.stake_handle() else {
            return Err(if self.ledger.staking_enabled().await? {
                StakeError::RecoveredPendingReopen
            } else {
                StakeError::NoStakeEngine
            });
        };
        let services = self.stake_services(&stake);
        Ok((stake, services))
    }

    /// Whether a stopped persona's funds are still returning
    /// ([`funds_still_returning`]). The drain the stopped-release leg owes
    /// runs before a new funding. The same read answers the request and the
    /// funding, so the two cannot disagree about an unreadable id.
    async fn returning_funds(
        services: &EngineStakeServices<D, P>,
        stake: &StakeEngineHandle,
    ) -> Result<bool, StakeError> {
        let Some(records) = services.stopped_records().await? else {
            return Ok(false);
        };
        let read = stake.read_canonical_ids(&records.slots).await;
        funds_still_returning(
            &read.ids,
            read.unread.first().map(|(_, error)| error),
            &records.pscan,
            &records.pending,
        )
    }
}

/// KAT helpers for the two height couplings (F-2 / F-6).
#[cfg(test)]
#[path = "bond_orchestrator_tests.rs"]
mod tests;

/// The owed-drain refusal and the due-block reference. Split out when
/// `bond_orchestrator_tests.rs` crossed 1000 lines.
#[cfg(test)]
#[path = "bond_orchestrator_due_tests.rs"]
mod due_tests;

/// A rescan's replay of kept bond sightings. Split out when
/// `bond_orchestrator_tests.rs` crossed 1000 lines.
#[cfg(test)]
#[path = "bond_sighting_replay_tests.rs"]
mod sighting_replay_tests;
