// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A release's round, as the stake lifecycle's owner runs it: the stopped
//! persona's `Release` (`C9`, `R1`; `STAKE_LIFECYCLE_TABLES.md` §6.3), over
//! the coins the owner reserved for it, at the reference it handed.
//!
//! Claims first is the owner's rule (§6.6): the round is started only once
//! the persona's claims were read in the release's epoch, and it passes that
//! reading to the record's readiness. The round reads the bond record,
//! judges the exit ready, designates the pair and has the stake actor build
//! the exit ([`build_release`]). It answers the owner unbroadcast: the
//! owner seals it, and only that save's commit submits it (`SLO-4`).

use std::collections::BTreeSet;

use kameo::actor::ActorRef;
use shekyl_curve_tree::BlockHash;
use shekyl_engine_state::pscan_state::PFundingOutputRecord;
use shekyl_types::{BlockCount, BlockHeight, GlobalOutputIndex, PCanonicalId, PSlot};

use super::super::bond_assembly::SpentRecordsDurablyPruned;
use super::super::curve_tree_actor::CurveTreeHandle;
use super::super::emission_source::BondReading;
use super::super::fee_policy::ValidatedFeeEstimates;
use super::super::prpc::WalletChainReader;
use super::super::release_dispatch::{
    build_release, ReleaseAnchor, ReleaseBuild, ReleaseRequestError,
};
use super::super::stake_engine::{ReleaseNotReady, StakeEngine, StakeEngineError};
use super::super::stake_lifecycle::{HeldCause, ProofResult, ReferenceBlock, ReleaseWait};
use super::super::traits::LedgerEngine;

/// The parts a release's round reads, held by the owner's world.
pub(crate) struct ReleaseRoundParts<'a, R, L> {
    /// The wallet's daemon, bounded for the read.
    pub(crate) rpc: &'a R,
    /// The stake actor, which builds and signs the exit.
    pub(crate) stake: &'a ActorRef<StakeEngine>,
    /// The curve tree: the reference and the membership paths.
    pub(crate) tree: &'a CurveTreeHandle,
    /// The wallet's ledger: the saved stop and the join's registration.
    pub(crate) ledger: &'a L,
    /// The persona scan's sealed funding records.
    pub(crate) funding_records: &'a [PFundingOutputRecord],
    /// The fee snapshot the exit is priced at.
    pub(crate) estimates: ValidatedFeeEstimates,
    /// The wallet's synced tip.
    pub(crate) tip: BlockHeight,
    /// The session's reorg depth.
    pub(crate) reorg_depth: BlockCount,
}

/// What a release's round releases: the persona, the epoch its claims were
/// read in, and the coins the owner reserved for the round.
pub(crate) struct ReleaseSubject<'a> {
    pub(crate) slot: PSlot,
    pub(crate) persona: PCanonicalId,
    pub(crate) claims_read_in: u64,
    pub(crate) reserved: &'a [GlobalOutputIndex],
}

/// What a release's round came to: its answer, and the persona's bond
/// record as it read it.
#[derive(Debug)]
pub(crate) struct ReleaseRound {
    /// The round's answer.
    pub(crate) result: ProofResult,
    /// The bond record as the round read it, whatever the round came to;
    /// `None` when it read none it may act on (`STAKE_LIFECYCLE.md` §6.0).
    pub(crate) reading: Option<BondReading>,
}

impl ReleaseRound {
    /// A round that could not build its release this tick, before it read
    /// the record: the engine world's reads (the scan, the wallet's tip, the
    /// node's fees) failed. It waits as the round's own refusals do.
    pub(crate) fn waits(cause: &dyn std::fmt::Display) -> Self {
        Self {
            result: release_waits(cause),
            reading: None,
        }
    }
}

/// Run a release's round at `reference`. A refusal is logged and answers
/// `Failed`: the reservation is released, and a later tick releases again.
pub(crate) async fn run_release_round<R: WalletChainReader, L: LedgerEngine>(
    parts: ReleaseRoundParts<'_, R, L>,
    subject: ReleaseSubject<'_>,
    reference: ReferenceBlock,
) -> ReleaseRound {
    let ReleaseSubject {
        slot,
        persona,
        claims_read_in,
        reserved,
    } = subject;
    // Every coin outside the round's reservation is taken: the exit spends
    // only what the owner reserved for it.
    let taken: BTreeSet<GlobalOutputIndex> = parts
        .funding_records
        .iter()
        .map(|record| record.gindex)
        .filter(|gindex| !reserved.contains(gindex))
        .collect();
    let mut reading = None;
    let built = build_release(
        parts.rpc,
        ReleaseBuild {
            stake: parts.stake,
            tree: parts.tree,
            ledger: parts.ledger,
            funding_records: parts.funding_records,
            taken: &taken,
            fee_estimates: parts.estimates,
            pruning_landed: &SpentRecordsDurablyPruned::arm1_watch_pruning_live(),
            chain_tip: Some(parts.tip),
            reorg_depth: parts.reorg_depth,
        },
        slot,
        persona,
        claims_read_in,
        ReleaseAnchor {
            height: reference.height,
            hash: BlockHash::from_bytes(reference.hash),
        },
        &mut reading,
    )
    .await;
    let result = match built {
        Ok((assembled, reference_height)) if *assembled.bound_tx.persona() == persona => {
            ProofResult::Signed {
                tx_bytes: assembled.bound_tx.bytes().to_vec(),
                reference_height,
                spent: assembled.funding_gindexes,
            }
        }
        Ok(_) => {
            tracing::warn!("staking: a signed release names another persona");
            ProofResult::Failed
        }
        Err(cause) => match not_ready(&cause) {
            Some(wait) => {
                tracing::info!(
                    %cause,
                    "staking: a stopped stake's release is not ready; it waits"
                );
                ProofResult::NotReady(wait)
            }
            None => release_waits(&cause),
        },
    };
    ReleaseRound { result, reading }
}

/// A release that cannot be built this tick, for a cause that names no wait
/// of its own: said at `INFO`, and the owner builds it again at a later
/// tick.
fn release_waits(cause: &dyn std::fmt::Display) -> ProofResult {
    tracing::info!(
        %cause,
        "staking: a stopped stake's release could not be built this tick; retrying"
    );
    ProofResult::Failed
}

/// The wait a refusal names, when it read the record and found the exit not
/// ready for a reason the owner schedules the next round from. `None` for a
/// refusal that is not that reading: a zero bond, which the owner judges
/// from the reading (`C11`); claims read in an earlier epoch, which claims
/// first reads again; and every failure to build.
fn not_ready(refused: &ReleaseRequestError) -> Option<ReleaseWait> {
    let ReleaseRequestError::Stake(StakeEngineError::ReleaseNotReady(cause)) = refused else {
        return None;
    };
    match cause {
        ReleaseNotReady::CooldownNotElapsed { last_served, .. } => Some(ReleaseWait::Cooldown {
            last_served: last_served.as_verify_operand(),
        }),
        ReleaseNotReady::LastPassesInFlight { served_until, .. } => Some(ReleaseWait::LastPasses {
            served_until: *served_until,
        }),
        ReleaseNotReady::IntervalLogFull { .. } => {
            Some(ReleaseWait::Held(HeldCause::IntervalLogFull))
        }
        ReleaseNotReady::PaysUnregisteredOutputs => {
            Some(ReleaseWait::Held(HeldCause::PaysUnregisteredOutputs))
        }
        ReleaseNotReady::JoinRegisteredOtherOutputs => {
            Some(ReleaseWait::Held(HeldCause::JoinRegisteredOtherOutputs))
        }
        ReleaseNotReady::ServingEndNotRecorded => {
            Some(ReleaseWait::Held(HeldCause::ServingEndNotRecorded))
        }
        ReleaseNotReady::NothingToRelease | ReleaseNotReady::ClaimsReadInAnEarlierEpoch { .. } => {
            None
        }
    }
}

#[cfg(test)]
#[path = "release_tests.rs"]
mod tests;
