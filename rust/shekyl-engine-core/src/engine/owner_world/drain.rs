// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A drain's round, as the stake lifecycle's owner runs it: the drain of an
//! ended plan (`P12`) or of a slashed persona (`P13`), over the coins the
//! owner reserved for it, at the reference it handed (`C10`, `R1`;
//! `STAKE_LIFECYCLE_TABLES.md` §6.3).
//!
//! The owner names what the drain spends from the persona's stage
//! ([`DrainCoins`]): an ended plan's own funding, or the persona's own pair.
//! A coin anyone else sent is never spent (`MARKET_STAKE_ENTRY.md` SL-D13,
//! condition 3). The round prices, paths and has the stake actor sign the
//! drain, and answers the owner unbroadcast: the owner seals it, and only
//! that save's commit submits it (`SLO-4`).

use std::collections::BTreeSet;

use kameo::actor::ActorRef;
use shekyl_curve_tree::BlockHash;
use shekyl_engine_state::pscan_state::PFundingOutputRecord;
use shekyl_engine_state::SpendHorizon;
use shekyl_types::{BlockCount, BlockHeight, GlobalOutputIndex, PCanonicalId, PSlot};

use super::super::bond_assembly::SpentRecordsDurablyPruned;
use super::super::bond_orchestrator::reference_block_at;
use super::super::curve_tree_actor::CurveTreeHandle;
use super::super::drain_assembly::DrainDestination;
use super::super::drain_orchestrator::{assemble_drain_of, DrainCoins};
use super::super::fee_policy::ValidatedFeeEstimates;
use super::super::stake_engine::StakeEngine;
use super::super::stake_lifecycle::{ProofResult, ReferenceBlock};

/// The parts a drain's round reads, held by the owner's world.
pub(crate) struct DrainRoundParts<'a> {
    /// The stake actor, which signs the drain.
    pub(crate) stake: &'a ActorRef<StakeEngine>,
    /// The curve tree: the reference's root and the membership paths.
    pub(crate) tree: &'a CurveTreeHandle,
    /// The persona scan's sealed funding records.
    pub(crate) funding_records: &'a [PFundingOutputRecord],
    /// The wallet's own principal address, the drain's one payee.
    pub(crate) dest: DrainDestination,
    /// The fee snapshot the drain is priced at.
    pub(crate) estimates: ValidatedFeeEstimates,
    /// The wallet's synced tip: a coin is drained once it is `reorg_depth`
    /// deep under the reference.
    pub(crate) tip: BlockHeight,
    /// The session's reorg depth.
    pub(crate) reorg_depth: BlockCount,
}

/// What a drain's round drains: the persona, what it owes back, and the
/// coins the owner reserved for the round.
pub(crate) struct DrainSubject<'a> {
    pub(crate) slot: PSlot,
    pub(crate) persona: PCanonicalId,
    pub(crate) coins: DrainCoins,
    pub(crate) reserved: &'a [GlobalOutputIndex],
}

/// Run a drain's round at `reference`. A refusal is logged and answers
/// `Failed`: the reservation is released, and a later tick drains again.
/// There is no maximum, because nothing else returns these funds.
pub(crate) async fn run_drain_round(
    parts: DrainRoundParts<'_>,
    subject: DrainSubject<'_>,
    reference: ReferenceBlock,
) -> ProofResult {
    match drain_round(parts, subject, reference).await {
        Ok(result) => result,
        Err(cause) => drain_waits(&cause),
    }
}

/// A drain's round that cannot send its drain this tick, for any cause: the
/// round's own refusals and the engine world's reads before it (the scan,
/// the wallet's tip, the node's fees). It is a wait, said once at `INFO`:
/// nothing else returns these funds, so the owner drains again at a later
/// tick, and the operator is not warned on every tick it waits.
pub(crate) fn drain_waits(cause: &dyn std::fmt::Display) -> ProofResult {
    tracing::info!(
        %cause,
        "staking: an ended stake's funds could not be sent back this tick; retrying"
    );
    ProofResult::Failed
}

async fn drain_round(
    parts: DrainRoundParts<'_>,
    subject: DrainSubject<'_>,
    reference: ReferenceBlock,
) -> Result<ProofResult, String> {
    let DrainSubject {
        slot,
        persona,
        coins,
        reserved,
    } = subject;
    // The handed reference: its hash is the one the drain is anchored to,
    // whatever the ledger reads now.
    let handed = BlockHash::from_bytes(reference.hash);
    let (block, tree_depth) = reference_block_at(parts.tree, reference.height, move |h| {
        (h == reference.height).then_some(handed)
    })
    .await
    .map_err(|e| e.to_string())?;
    // Every coin of the persona outside the round's reservation is taken:
    // the drain spends only what the owner reserved for it.
    let taken: BTreeSet<GlobalOutputIndex> = parts
        .funding_records
        .iter()
        .map(|record| record.gindex)
        .filter(|gindex| !reserved.contains(gindex))
        .collect();
    let horizon = SpendHorizon::anchored(parts.tip, reference.height, parts.reorg_depth);
    let spent = coins
        .coins(
            &SpentRecordsDurablyPruned::arm1_watch_pruning_live(),
            parts.funding_records,
            slot,
            &taken,
            horizon,
        )
        .map_err(|e| e.to_string())?;
    let assembled = assemble_drain_of(
        parts.stake,
        parts.tree,
        slot,
        spent,
        (block, tree_depth),
        parts.dest,
        parts.estimates,
    )
    .await
    .map_err(|e| e.to_string())?;
    if *assembled.bound_tx.persona() != persona {
        return Err("the signed drain names another persona".to_owned());
    }
    Ok(ProofResult::Signed {
        tx_bytes: assembled.bound_tx.bytes().to_vec(),
        reference_height: reference.height,
        spent: assembled.funding_gindexes,
    })
}

#[cfg(test)]
#[path = "drain_tests.rs"]
mod tests;
