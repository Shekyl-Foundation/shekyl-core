// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A claim round, as the stake lifecycle's owner runs it
//! (`STAKE_LIFECYCLE.md` §5.4 `C8`, `STAKE_LIFECYCLE_TABLES.md` §6.3 `R1`).
//!
//! The owner starts a claim round for a bonded persona once an epoch, over
//! the persona's coins no other record holds, and asks the round's
//! reference block (`D4`). This is the round's work, run in a task: fetch
//! the persona's claim source, build the claim at that reference over those
//! coins only, and answer the round. The answer is the reading claims first
//! compares (§6.6):
//!
//! - the claim's bytes, the reference it was proved at, and the coins it
//!   spends, which the owner seals before it is sent (`SLO-4`);
//! - nothing owed on the chain the source was read in: no settled epoch to
//!   claim, or every one held below the claim's own fee;
//! - or no answer: the round failed, and the next tick that owes it starts
//!   again.
//!
//! Only a reading of the chain answers "nothing owed". A source that did not
//! fetch, a pair not yet provable, or a reference the fetched tip does not
//! admit is a failed round, never that reading, so a release never takes
//! claims first on a read that did not happen.

use std::collections::BTreeSet;

use kameo::actor::ActorRef;
use shekyl_curve_tree::BlockHash;
use shekyl_engine_state::pscan_state::PFundingOutputRecord;
use shekyl_types::{BlockCount, BlockHeight, GlobalOutputIndex, PCanonicalId, PSlot};

use super::super::backing_set::PersonaPairError;
use super::super::bond_assembly::SpentRecordsDurablyPruned;
use super::super::claim_orchestrator::{
    claim_at_reference, ClaimAssemblyContext, ClaimOrchestrationError,
};
use super::super::emission_claim::EmissionClaimError;
use super::super::emission_source::BondReading;
use super::super::prpc::WalletChainReader;
use super::super::stake_engine::{StakeEngine, StakeEngineError};
use super::super::stake_lifecycle::ProofResult;
use super::super::traits::FeeEstimates;

/// What a claim round came to: its answer to the owner, and whether a
/// failure is one the operator should hear about.
#[derive(Debug)]
pub(crate) struct ClaimRound {
    /// The round's answer (`K1`, or `K2` as [`ProofResult::Failed`]).
    pub(crate) result: ProofResult,
    /// A failed round's cause, when it is a fault and not a wait that
    /// blocks lift (the pair in flight or not yet provable, or the persona's
    /// round ended). The owner counts these toward the claims-behind alarm.
    pub(crate) fault: Option<String>,
    /// The persona's bond record as the round read it, whatever the round
    /// came to; `None` when it read none it may act on. The owner judges a
    /// zero bond from it (`STAKE_LIFECYCLE.md` §6.0).
    pub(crate) reading: Option<BondReading>,
}

impl ClaimRound {
    /// A round that failed before its claim was built, at a fault the
    /// operator should hear about.
    pub(crate) fn failed(cause: impl std::fmt::Display) -> Self {
        Self {
            result: ProofResult::Failed,
            fault: Some(cause.to_string()),
            reading: None,
        }
    }
}

/// How long a claim round waits on one read of the wallet's daemon
/// (`EMISSION_CLAIM_BUILDER.md` §7.4).
pub(crate) const CLAIM_RPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// The parts a claim round reads, held by the owner's world.
pub(crate) struct ClaimRoundParts<'a, R> {
    /// The wallet's daemon, bounded for the read (`EMISSION_CLAIM_BUILDER.md`
    /// §7.4).
    pub(crate) rpc: &'a R,
    /// The stake actor, which builds and signs the claim.
    pub(crate) stake: &'a ActorRef<StakeEngine>,
    /// The curve tree: the reference's root and the membership paths.
    pub(crate) tree: &'a super::super::curve_tree_actor::CurveTreeHandle,
    /// The persona scan's sealed funding records.
    pub(crate) funding_records: &'a [PFundingOutputRecord],
    /// The session's reorg depth.
    pub(crate) reorg_depth: BlockCount,
    /// The fee snapshot the claim is priced at.
    pub(crate) estimates: FeeEstimates,
}

/// Run the claim round of the persona at `slot` (`persona`), over the coins
/// in `reserved`, at the reference the round was handed.
///
/// The designation picks the persona's two coins from `reserved` only:
/// every other coin of the persona is passed to it as taken, so the claim
/// cannot spend an output the round was not given.
pub(crate) async fn run_claim_round<R: WalletChainReader>(
    parts: ClaimRoundParts<'_, R>,
    slot: PSlot,
    persona: PCanonicalId,
    reserved: &[GlobalOutputIndex],
    reference: (BlockHeight, BlockHash),
) -> ClaimRound {
    let taken: BTreeSet<GlobalOutputIndex> = parts
        .funding_records
        .iter()
        .map(|record| record.gindex)
        .filter(|gindex| !reserved.contains(gindex))
        .collect();
    let mut reading = None;
    let built = claim_at_reference(
        parts.rpc,
        slot,
        ClaimAssemblyContext {
            stake: parts.stake,
            tree: parts.tree,
            pruning_landed: &SpentRecordsDurablyPruned::arm1_watch_pruning_live(),
            funding_records: parts.funding_records,
            reserved: &taken,
            p_canonical_id: persona,
            reorg_depth: parts.reorg_depth,
        },
        parts.estimates,
        reference,
        &mut reading,
    )
    .await;
    match built {
        Ok(claim) => ClaimRound {
            result: ProofResult::Signed {
                tx_bytes: claim.assembled.bound_tx.bytes().to_vec(),
                reference_height: claim.reference_height,
                spent: claim.assembled.spent_gindexes,
            },
            fault: None,
            reading,
        },
        Err(refused) => match nothing_owed(&refused) {
            Some(read_in) => ClaimRound {
                result: ProofResult::NoneOwed { read_in },
                fault: None,
                reading,
            },
            None => ClaimRound {
                result: ProofResult::Failed,
                fault: (!lifted_by_blocks(&refused)).then(|| refused.to_string()),
                reading,
            },
        },
    }
}

/// The settlement epoch a refusal read "nothing owed" in: no settled epoch
/// to claim, or every claimable epoch held below the claim's own fee. `None`
/// for every other refusal, which read nothing.
fn nothing_owed(refused: &ClaimOrchestrationError) -> Option<u64> {
    let (ClaimOrchestrationError::Shape(claim)
    | ClaimOrchestrationError::Stake(StakeEngineError::EmissionClaim(claim))) = refused
    else {
        return None;
    };
    match claim {
        EmissionClaimError::NoClaimableEpochs { read_in }
        | EmissionClaimError::ValueDeferred { read_in, .. } => Some(*read_in),
        _ => None,
    }
}

/// Whether a refusal is a wait that blocks lift, not a fault: the persona's
/// two coins are in a transaction not yet confirmed or were paid too
/// recently to be proved, or the persona changed while its claim was
/// proved. The claim leg read these as a yield (`claim_dispatch.rs`).
fn lifted_by_blocks(refused: &ClaimOrchestrationError) -> bool {
    matches!(
        refused,
        ClaimOrchestrationError::Pair(
            PersonaPairError::InFlight | PersonaPairError::NotYetProvable { .. }
        ) | ClaimOrchestrationError::Stake(StakeEngineError::RoundEnded { .. })
    )
}
