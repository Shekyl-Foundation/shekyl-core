// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A post's round, as the stake lifecycle's owner runs it: the post at its
//! due (`P3`), or the re-sign of a post never sent whose reference aged
//! (`P6`) (`STAKE_LIFECYCLE_TABLES.md` §6.2).
//!
//! The owner has already begun the persona's serving and handed the round
//! its reference, the canonical one for the daemon's tip (`D4`). The round
//! fills the shards the bond owes, reads the plan's own funding among the
//! persona scan's records at that reference, and has the stake actor prove
//! and sign the post. It answers the owner and seals nothing: the owner
//! saves the signed post, and only that save's commit lets it be sent
//! (`SLO-4`). Whether the tip moved while the post was proved is the
//! owner's reading (`started_at`), not the round's.

use kameo::actor::ActorRef;
use shekyl_curve_tree::BlockHash;
use shekyl_engine_state::pending_post_block::{PlanWait, PlannedPosture};
use shekyl_engine_state::SpendHorizon;
use shekyl_types::{BlockCount, GlobalOutputIndex, PCanonicalId, PSlot};

use super::super::bond_assembly::SpentRecordsDurablyPruned;
use super::super::bond_due::{assemble_signed_bond, DueBlock};
use super::super::bond_orchestrator::{planned_holdings, priced_bond_funding, reference_block_at};
use super::super::curve_tree_actor::CurveTreeHandle;
use super::super::fee_policy::FeeEstimatorError;
use super::super::holdings_fill::{
    fill_complete_tree_over, fill_context, fill_market_over, CompleteTreeFillError, MarketFillError,
};
use super::super::p_lane_fee::p_lane_estimates;
use super::super::pscan::block_source::daemon_claimed_tip;
use super::super::pscan::start::{load_pscan_state, SealedFiles};
use super::super::stake_engine::body_store_actor::BodyStoreHandle;
use super::super::stake_engine::{StakeEngine, StakeEngineError};
use super::super::stake_lifecycle::{ProofResult, ReferenceBlock};
use super::super::traits::DaemonEngine;
use super::claim::CLAIM_RPC_TIMEOUT;

/// The parts a post's round reads, held by the owner's world.
pub(crate) struct PostRoundParts<'a, D> {
    /// The wallet's daemon; each read of the round is bounded.
    pub(crate) daemon: &'a D,
    /// The stake actor, which proves and signs the post.
    pub(crate) stake: &'a ActorRef<StakeEngine>,
    /// The curve tree: the reference's root and the funding's path.
    pub(crate) tree: &'a CurveTreeHandle,
    /// The body store the fill brings the owed shards into.
    pub(crate) bodies: BodyStoreHandle,
    /// The wallet file: the persona scan's sealed records.
    pub(crate) files: SealedFiles,
    /// The session's reorg depth: the funding is spent only once it is
    /// this deep under the reference.
    pub(crate) reorg_depth: BlockCount,
}

/// What a post's round proves: the persona, its set, and the funding its
/// record holds.
pub(crate) struct PostSubject<'a> {
    pub(crate) slot: PSlot,
    pub(crate) persona: PCanonicalId,
    pub(crate) posture: &'a PlannedPosture,
    pub(crate) own: &'a [GlobalOutputIndex],
}

/// Run a post's round at `reference`. Every refusal is the reason the plan
/// waits, the set's end (`Unbondable`), or a failed round; none seals.
pub(crate) async fn run_post_round<D: DaemonEngine>(
    parts: PostRoundParts<'_, D>,
    subject: PostSubject<'_>,
    reference: ReferenceBlock,
) -> ProofResult {
    match post_round(parts, subject, reference).await {
        Ok(result) => result,
        Err(DueBlock::Wait(wait)) => ProofResult::Wait(wait),
        Err(DueBlock::Unbondable) => ProofResult::Unbondable,
    }
}

async fn post_round<D: DaemonEngine>(
    parts: PostRoundParts<'_, D>,
    subject: PostSubject<'_>,
    reference: ReferenceBlock,
) -> Result<ProofResult, DueBlock> {
    let PostSubject {
        slot,
        persona,
        posture,
        own,
    } = subject;
    let rpc = parts.daemon.bounded(CLAIM_RPC_TIMEOUT);
    let tip = daemon_claimed_tip(&rpc)
        .await
        .map_err(|_| DueBlock::Wait(PlanWait::NodeUnreachable))?;
    let top = tip.tip().ok_or(DueBlock::Wait(PlanWait::WalletBehind))?;
    // The post spends its funding once it is ready at the handed reference
    // under the session's reorg depth (`max(17, depth)`).
    let horizon = SpendHorizon::anchored(top, reference.height, parts.reorg_depth);

    // The live fee snapshot, refused by name when unusable; the post is
    // priced on its own weight from it.
    let estimates = rpc
        .get_fee_estimates()
        .await
        .map_err(|_| DueBlock::Wait(PlanWait::NodeUnreachable))?;
    let estimates = p_lane_estimates(estimates).map_err(|e| match e {
        FeeEstimatorError::DaemonFeeUnreasonable(_) => DueBlock::Wait(PlanWait::FeeAboveFunding),
        _ => DueBlock::Wait(PlanWait::NodeUnreachable),
    })?;

    // Every shard the bond owes at this block, in the body store before
    // anything is signed (WSS-Q4). First, because it can take blocks.
    // The refusal would name a shard of the set, and no log does (SL-D12).
    let holdings = planned_holdings(posture).map_err(|_| {
        DueBlock::assembly(
            "planned holdings",
            "the saved set is not one a bond can hold",
        )
    })?;
    let filled = match posture {
        PlannedPosture::SupportCompleteTree => {
            let ctx = fill_context(parts.daemon, parts.bodies.clone(), parts.files.clone())
                .await
                .map_err(|e| DueBlock::from_fill(CompleteTreeFillError::from(e)))?;
            fill_complete_tree_over(&ctx, holdings)
                .await
                .map_err(DueBlock::from_fill)?
        }
        PlannedPosture::Market { .. } => {
            let ctx = fill_context(parts.daemon, parts.bodies.clone(), parts.files.clone())
                .await
                .map_err(|e| DueBlock::from_market_fill(MarketFillError::from(e)))?;
            fill_market_over(&ctx, holdings)
                .await
                .map_err(DueBlock::from_market_fill)?
        }
    };

    // The reference the owner handed: its hash is the one the post is
    // anchored to, whatever the ledger reads now.
    let handed = BlockHash::from_bytes(reference.hash);
    let (block, tree_depth) = reference_block_at(parts.tree, reference.height, move |h| {
        (h == reference.height).then_some(handed)
    })
    .await
    .map_err(DueBlock::from_funding)?;
    let scanned = load_pscan_state(parts.files.clone())
        .await
        .map_err(|e| DueBlock::assembly("pscan state load", e))?;
    let witness = SpentRecordsDurablyPruned::arm1_watch_pruning_live();
    let (record, post) = priced_bond_funding(
        scanned.as_ref().map_or(&[][..], |s| s.funding_outputs()),
        tree_depth,
        slot,
        filled.descriptor(),
        estimates,
        &witness,
        own,
        horizon,
    )
    .map_err(DueBlock::from_funding)?;

    let assembled = match assemble_signed_bond(
        parts.tree,
        parts.stake,
        slot,
        filled,
        record,
        block,
        post,
    )
    .await
    {
        Ok(assembled) => assembled,
        // The owner ended the round (the slot changed while it was
        // proved): nothing to answer that the owner reads.
        Err(StakeEngineError::RoundEnded { .. }) => return Ok(ProofResult::Failed),
        Err(e) => return Err(DueBlock::from_engine(e)),
    };
    if *assembled.bound_tx.persona() != persona {
        return Err(DueBlock::assembly(
            "persona",
            "the signed post names another persona",
        ));
    }
    Ok(ProofResult::Signed {
        tx_bytes: assembled.bound_tx.bytes().to_vec(),
        reference_height: reference.height,
        spent: assembled.funding_gindexes,
    })
}
