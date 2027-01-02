// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Building a stopped persona's exit: the Engine-side half of the terminal
//! `Release` (`PRINCIPAL_STAKE_LIFECYCLE.md` PR-P4; the claim's and the
//! drain's sibling).
//!
//! [`AssembleRelease`] is the production assembler and deliberately returns
//! its reply **unbroadcast** (the CB-3 discipline: the builder never
//! self-schedules). [`build_release`] is what stands before it: the record
//! read, the readiness judgment, the pair and its membership paths. The
//! stake lifecycle's owner runs it as its release round, saves the built
//! exit and sends it at once (`STAKE_LIFECYCLE.md`). The exit draws no
//! decorrelation offset: the event it follows, a release cooldown expiring,
//! is already public on-chain, so a delay would defer an irreversible
//! operation the user asked for and hide nothing (the ruling on
//! [`AssembleRelease`]). Secrets stay inside the stake actor (rule 36);
//! this module touches public material only.
//!
//! ## The record facts ride the wallet's daemon
//!
//! The exit's readiness operands (`bonded_total`, the interval log, the
//! cooldown anchor, the slash watermark) are the daemon's bond-record row,
//! fetched as ONE read view through [`fetch_claim_source_for`] — the binding
//! form, which pairs the response with the `P` it was requested for so a
//! caller cannot answer readiness from one persona's record and build
//! another's post. The transport is [`WalletChainReader`]-bound for the
//! same §7.4 reason as the claim fetch: the wallet's daemon, re-bounded
//! for the read, with the plaintext view reader kept out by the marker.
//! A second connection is refuted (RT-W12): the node already sees the
//! persona's reads and the principal's as one client key, so it separated
//! sessions only, and it dialed a key the wallet's pool had stopped on.
//!
//! ## Saved before it is sent
//!
//! The bond path's load-bearing invariant holds here too: no exit bytes
//! reach any submitter unless a saved `PendingRelease` already holds them
//! (pin P-2's sibling). The record carries the funding-input reservation (it
//! feeds the shared
//! [`reserved_gindexes`](shekyl_engine_state::PendingPostBlock::reserved_gindexes)
//! union, so no claim or drain can double-spend an input while the exit is in
//! flight: each spends the persona's own two coins, as the exit does, so any
//! concurrent same-persona spender collides on the union and refuses). One
//! live exit per persona: the exit debits the record's whole bonded total,
//! so a second is doomed by construction and "wait" is its only correct
//! remedy. A sent exit's record is held, funds-safe, until it lands or
//! reaches its end date (`WALLET_RPC_STAKING_OUTCOMES.md` WR-Q3); past the
//! end date the retained bytes can never be mined, which closes their
//! replay channel.
//!
//! ## Reachability
//!
//! The caller is the owner's release round, which builds the exit of a
//! persona the user stopped with `unstake` once consensus admits it
//! (`SINGLE_STAKE_ENTRY.md` SV-Q5). The user's `unstake` is the irreversible
//! step: it saves the stop, and a stopped persona is never served again.
//! What protects the path: the CLI-side confirmation on the stop, the
//! consensus-ordered readiness refusal below and the engine-side persona
//! resolution (no wire slot).

use std::collections::BTreeSet;

use kameo::actor::ActorRef;

use shekyl_curve_tree::{AssembleInput, ClientError};

use shekyl_engine_state::pscan_state::PFundingOutputRecord;
use shekyl_types::{BlockHeight, GlobalOutputIndex, PCanonicalId, PSlot};

use super::backing_set::{BackingSet, PersonaPairError};
use super::bond_assembly::{BondAssemblyError, FundingInputContext, SpentRecordsDurablyPruned};
use super::bond_orchestrator::reference_block_at;
use super::bond_watch::RegistrationRefusal;
use super::curve_tree_actor::{CurveTreeHandle, CurveTreeHandleError};
use super::daemon::synced_chain_facts::{ChainAnchor, TimelineBreak};
use super::emission_source::{
    fetch_claim_source_for, BondReading, ClaimSourceFor, EmissionSourceError,
};
use super::fee_policy::{FeeEstimatorError, ValidatedFeeEstimates};
use super::p_lane_fee::{PLaneLeg, PLaneShape};
use super::prpc::WalletChainReader;
use super::signing_assembly::{membership_path_from, tree_context_from};
use super::stake_engine::{
    collapse_send_error, AssembleRelease, AssembledReleasePost, ReleaseNotReady,
    ReleaseOutputsHash, ReleaseRecordState, StakeEngine, StakeEngineError,
};
use super::traits::LedgerEngine;
use super::transaction_submitter::BroadcastSubmitError;
use super::tx_fee_model::InputCount;

/// Why the exit request refused, at any rung: before assembly (no stake
/// engine, the fee quote, state reads, the record fetch), inside it (the
/// actor's own refusals, which carry the consensus-ordered
/// `ReleaseNotReady` causes), or at the dispatch choke point. Every arm is
/// caller-actionable per rule 82 — this path's confirmation fires the
/// irreversible persona-key wipe, so a refusal must name *which* condition
/// and, where it can, when it lifts.
///
/// **Rendering posture — bond-path parity, NOT the drain's scalar-free
/// contract, and deliberately so.** The `Stake` arm renders
/// `BondAssemblyError` operands (funding totals, gindexes), exactly as the
/// bond entry's own errors do. `DrainRequestError` commits to a scalar-free
/// rendering because the drain is the firewall's **P→principal value-out
/// leg** — its refusals must not carry `P`-side placement across that edge.
/// The exit never draws that edge: it pays `P`'s own base address, and its
/// refusals describe `P`-side state to the `P`-side caller deciding a
/// `P`-side operation, the same trust domain the bond path's errors already
/// inhabit. Scrubbing here would trade rule-82 actionability (a funding
/// shortfall must say how short) for a boundary this path never crosses.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ReleaseRequestError {
    /// A stake-actor call refused — an unheld slot, or the assembly itself,
    /// whose arms carry the record-state causes (`ReleaseNotReady`), the
    /// persona-binding refusal (`RecordPersonaMismatch`), and the
    /// funding/construction failures.
    #[error("stake engine: {0}")]
    Stake(#[from] StakeEngineError),
    /// The canonical P-lane fee could not be quoted — the daemon's
    /// answer was refused ([`FeeEstimatorError::DaemonFeeUnreasonable`]) or
    /// malformed. The exit pays the same single fee decision every P-lane
    /// spend quotes ([`p_lane_fee`](super::p_lane_fee::p_lane_fee)); there is no caller override to
    /// fall back to.
    #[error("P-lane fee: {0}")]
    Fee(#[from] FeeEstimatorError),
    /// A daemon query needed to *prepare* the exit failed transiently.
    /// Every such site is **before** the save, so nothing was assembled or
    /// propagated and the next tick's round may try again.
    #[error("daemon unreachable ({context}): {detail}")]
    DaemonUnreachable {
        /// Which daemon query failed.
        context: &'static str,
        /// The transport's own rendering of the failure.
        detail: String,
    },
    /// The node named its own remedy: a channel fault, a peer check, or a
    /// service at this computer. Not the retry-as-unreachable arm.
    #[error("{0}")]
    Target(shekyl_rpc_client::DaemonFault),
    /// The record-facts fetch failed on the wallet's daemon, re-bounded
    /// for the read. Its
    /// [`EmissionSourceError`] inner class decides the disposition at the
    /// façade: `Rpc`/`Status` are a reachable daemon outage (retryable),
    /// `Malformed` is an untrusted-response rejection (internal).
    #[error("bond record fetch: {0}")]
    Fetch(#[from] EmissionSourceError),
    /// The daemon holds no bond record for this persona — there is no exit
    /// to assess. Reported as its own condition rather than an error bucket:
    /// the remedy (this persona never bonded, or its record lives on a chain
    /// this daemon does not have) is not the remedy for any refusal below.
    #[error("the daemon holds no bond record for this persona; there is nothing to release")]
    NoBondRecord,
    /// The open derived no hash for this slot's release outputs, so the
    /// wallet cannot say what its release pays (`STAKING_SERVICE.md`
    /// STS-F26). The open derives one for every slot it derives exit keys
    /// for, which covers every slot with a bundle, so this is a fault in the
    /// open, and nothing is sent.
    #[error("the wallet derived no release outputs for this persona at open; nothing is sent")]
    NoExpectedExitOutputs,
    /// The persona's whole bond was slashed: its record's bonded total is
    /// zero, so it has no release (`NothingToRelease` at consensus) and owes
    /// none (`MARKET_STAKE_ENTRY.md` SL-D13, "A fully slashed persona exits
    /// with no release"). `at` is the block the record was read at. Not a
    /// fault: the exit leg keeps the earliest such block still in the
    /// wallet's chain, and once it is `max_reorg_depth` deep the slash is
    /// final and the persona's coins are drained with no release.
    #[error("the persona's whole bond was slashed; it has no release, and its exit is the drain")]
    FullySlashed {
        /// The block the zero record was read at.
        at: ChainAnchor,
    },

    /// The daemon reports it is still synchronizing (`WSS-Q14`), so its bond
    /// record is not a settled view and no exit verdict can rest on it.
    ///
    /// `R-B`: while the daemon reports syncing the answer is **unknown**.
    /// Distinct from [`Self::NoBondRecord`] — "there is no record" and "the
    /// record cannot be trusted yet" send an operator to different places
    /// (rule 82). Retry once the daemon is caught up.
    #[error("the daemon is still synchronizing; no exit verdict can be read yet")]
    DaemonSyncing,
    /// The persona's two coins are not there to spend: none, not two, in an
    /// unconfirmed transaction, or paid too recently to be proved
    /// ([`PersonaPairError`] names which, and which of them blocks lift).
    #[error("the exit's two coins: {0}")]
    Pair(#[from] PersonaPairError),
    /// The assembled bytes' dispatch failed at (or behind) the submit choke
    /// point; the exit was assembled and sealed, and its network fate is the
    /// error's to name. **What happened to the sealed record depends on the
    /// verdict class** (the dispatch site's disposition match): the
    /// pre-transport [`BroadcastSubmitError::PersonaMismatch`] has already
    /// RELEASED it (the bytes were never handed to a daemon, so the record
    /// could never settle), and the caller may rebuild and retry at will;
    /// every other failure HOLDS it — the bytes may have propagated, or a
    /// daemon refused bytes it still holds (BD-Q3 Rule 2) — and the
    /// one-live-exit lane stays shut until the record lands or its end date
    /// passes (WR-Q3).
    #[error("release broadcast: {0}")]
    Submit(#[from] BroadcastSubmitError),
    /// The wallet is closing: its ledger answers no more questions, so
    /// nothing was sealed or sent.
    #[error(transparent)]
    LedgerStopped(#[from] super::ledger_owner::LedgerStopped),
}

/// A funding or assembly refusal reaches the caller through the stake
/// engine's error, as every other refusal of the exit's construction does.
impl From<BondAssemblyError> for ReleaseRequestError {
    fn from(err: BondAssemblyError) -> Self {
        Self::Stake(StakeEngineError::from(err))
    }
}

impl ReleaseRequestError {
    /// A transient **daemon** query failure (pre-seal), context named.
    fn daemon_unreachable(context: &'static str, detail: impl std::fmt::Display) -> Self {
        Self::DaemonUnreachable {
            context,
            detail: detail.to_string(),
        }
    }
}

/// A release's reference block, handed by the stake lifecycle's owner
/// (`D4`).
pub(crate) struct ReleaseAnchor {
    /// The reference's height.
    pub(crate) height: BlockHeight,
    /// The hash the exit is anchored to, whatever the ledger reads now.
    pub(crate) hash: shekyl_curve_tree::BlockHash,
}

/// What a release is built from, apart from its persona.
pub(crate) struct ReleaseBuild<'a, L> {
    /// The stake actor: the custody keys' hash, and the assembly.
    pub(crate) stake: &'a ActorRef<StakeEngine>,
    /// The curve tree: the reference and the membership paths.
    pub(crate) tree: &'a CurveTreeHandle,
    /// The wallet's ledger: the saved stop and the join's registration.
    pub(crate) ledger: &'a L,
    /// The persona scan's sealed funding records.
    pub(crate) funding_records: &'a [PFundingOutputRecord],
    /// Coins the release may not spend: reserved by another record.
    pub(crate) taken: &'a BTreeSet<GlobalOutputIndex>,
    /// The fee snapshot the exit is priced at.
    pub(crate) fee_estimates: ValidatedFeeEstimates,
    /// The SP-R0 witness every funding-output spender takes.
    pub(crate) pruning_landed: &'a SpentRecordsDurablyPruned,
    /// The wallet's synced tip; `None` before the first block.
    pub(crate) chain_tip: Option<BlockHeight>,
    /// The session's reorg depth.
    pub(crate) reorg_depth: shekyl_types::BlockCount,
}

/// Read the persona's bond record, judge the exit's readiness, designate
/// the pair and have the actor build the `Release`, unbroadcast: the
/// release round of the stake lifecycle's owner, which is handed its
/// reference. Returns the assembled
/// exit and the reference height its paths were proved against.
/// `claims_read_in` is the settlement epoch the persona's claims were last
/// read in (claims first, `MARKET_STAKE_ENTRY.md` SL-D13).
pub(crate) async fn build_release<T, L>(
    release_rpc: &T,
    parts: ReleaseBuild<'_, L>,
    p_slot: PSlot,
    p_canonical_id: PCanonicalId,
    claims_read_in: u64,
    anchor: ReleaseAnchor,
    read: &mut Option<BondReading>,
) -> Result<(AssembledReleasePost, BlockHeight), ReleaseRequestError>
where
    T: WalletChainReader,
    L: LedgerEngine,
{
    let ReleaseBuild {
        stake,
        tree: curve_tree,
        ledger,
        funding_records,
        taken: reserved,
        fee_estimates,
        pruning_landed,
        chain_tip,
        reorg_depth,
    } = parts;
    // The record facts, as ONE read view bound to the persona they were
    // requested for (the binding fetch — never the bare form, which
    // returns facts with no record of whose they are). `None` means the
    // daemon holds no bond record: nothing to exit, its own condition.
    // `R-B` before the record is read as truth. An exit is a post, and a
    // readiness verdict computed on a resyncing daemon's record is a
    // claim about the chain ("you may exit now") the wallet cannot
    // vouch for — `ReleaseRecordState::from_claim_source` reads the
    // cooldown and the slash watermark straight out of it. Refusing here
    // rather than at the dispatch stamp below keeps the verdict and the
    // post on the same footing; the stamp is gated too, by
    // `daemon_claimed_tip`.
    //
    // The three failure states are kept apart rather than collapsed to a
    // boolean. "Still catching up" is routine and retryable; "answered
    // garbage" is a contract fault; "unreachable" is the network. The
    // public surface already distinguishes the last from the first
    // ([`Self::DaemonUnreachable`]), and reporting a dead transport as
    // `Resyncing` tells an operator to wait for something that will
    // never happen (rule 82).
    //
    // `actionable` also refuses a record that came back BELOW the
    // witness read before it: a rolled-back source would otherwise read
    // as a pre-bond response and surface as `NoBondRecord` — "you have
    // nothing staked" — which is the most damaging possible wording for
    // a wallet that does.
    let fetched = fetch_claim_source_for(release_rpc, p_canonical_id).await?;
    // The record as read, whatever the release then comes to: the stake
    // lifecycle's owner judges a zero bond, and when to try again, from it.
    *read = fetched.bond_reading();
    let at = admit_exit_record(&fetched)?;
    // When this persona stopped answering reads, from the saved stop: the
    // one operand of the exit's readiness that is the wallet's and not
    // the daemon's. `None` for a persona that is not stopped, or whose
    // tip has not been read yet; readiness refuses on it.
    let served_until = ledger
        .serving_ends()
        .await?
        .get(&p_slot.index())
        .copied()
        .flatten();
    // The wallet's own facts of the join, from its scan and the hash
    // the open derived (`STAKING_SERVICE.md` STS-F26). A slot with a
    // bundle always has the derived hash. Its absence is named before
    // the record's readiness: no block lifts an open fault, so a
    // cooling bond is not waited out for a release the open cannot build.
    let registration = ledger.exit_registration(p_slot.index()).await?;
    registration_refusal(registration.require_derived())?;
    let record = ReleaseRecordState::from_claim_source(&fetched, served_until, claims_read_in)
        .ok_or(ReleaseRequestError::NoBondRecord)?;

    // Readiness BEFORE any curve-tree work, in consensus's own order,
    // so a zero-balance record refuses as `NothingToRelease` here rather
    // than as a funding shortfall three stages later. The hash the
    // release pays is the custody keys', asked of the stake engine
    // ([`StakeEngineHandle::release_outputs_hash`](super::stake_engine::StakeEngineHandle::release_outputs_hash)).
    // The watch's hash is not a stand-in for it. The sighting check
    // sits between that comparison and the last-passes wait: a zero
    // bond and a cooldown keep the names consensus gives them, and the
    // scan's refusal is still named before the wallet's own two waits.
    // Assembly runs `terms_hold`, `pays_registered`, `passes_recorded`
    // and `claims_counted` again, through `ensure_exit_ready`, over the
    // same custody hash.
    record_refusal(record.terms_hold(), at)?;
    let pays = stake
        .ask(ReleaseOutputsHash { p_slot })
        .await
        .map_err(collapse_send_error)?;
    record_refusal(record.pays_registered(pays), at)?;
    registration_refusal(registration.sighting_matches())?;
    record_refusal(record.passes_recorded(), at)?;
    record_refusal(record.claims_counted(), at)?;

    // Anchor, the persona's pair, then membership paths (the WI-2 shape).
    let chain_tip = chain_tip.ok_or_else(|| {
        StakeEngineError::from(BondAssemblyError::ReferenceResyncing {
            detail: "wallet has not scanned any block yet",
        })
    })?;
    // The reference the owner handed: its hash is the one the exit is
    // anchored to, whatever the ledger reads now.
    let ReleaseAnchor { height, hash } = anchor;
    let (reference, tree_depth) =
        reference_block_at(curve_tree, height, move |h| (h == height).then_some(hash))
            .await
            .map_err(StakeEngineError::from)?;
    let reference_height = reference.height;

    // The coins the exit spends: the pair, by the one designation the
    // claim uses. The count is judged over every coin of the persona's
    // own, so a wallet that holds one or three refuses by name before
    // anything is proved.
    let pair = BackingSet::of_persona(
        funding_records,
        p_slot,
        shekyl_engine_state::SpendHorizon::anchored(chain_tip, reference_height, reorg_depth),
    )
    .designate_pair(pruning_landed, reserved)?
    .into_records();

    // The exit's fee is the `P`-lane fee on its own weight: the
    // extra-input model over its `Release` vin and its two spends. The
    // actor refuses a built weight that is not that prediction.
    let layers = shekyl_tx_weight::SpendLayers::new(tree_depth)
        .ok_or_else(|| {
            StakeEngineError::from(BondAssemblyError::build(
                "reference tree depth",
                "the reference tree has nothing to spend",
            ))
        })?
        .as_proof();
    let exit = PLaneShape::new(
        PLaneLeg::exit(record.bonded_total_atomic()),
        InputCount::clamped(pair.len()),
        layers,
    )
    .price(fee_estimates)?;

    let assemble_inputs: Vec<AssembleInput> = pair
        .iter()
        .map(crate::engine::ownership::p_assemble_input)
        .collect();
    let paths = curve_tree
        .assemble_tx(reference, assemble_inputs)
        .await
        .map_err(|e| match e {
            // The two retryable path-assembly refusals, kept typed across
            // the boundary (same as the bond path).
            CurveTreeHandleError::Client(ClientError::OutputNotDrained { gindex, .. }) => {
                BondAssemblyError::OutputNotYetDrained {
                    gindex: gindex.to_raw(),
                }
            }
            CurveTreeHandleError::Client(ClientError::OutputNotRegistered { gindex, .. }) => {
                BondAssemblyError::OutputNotYetRegistered {
                    gindex: gindex.to_raw(),
                }
            }
            other => BondAssemblyError::build("assemble_tx", format!("{other:?}")),
        })
        .map_err(StakeEngineError::from)?;
    // One path per input asked for, in that order, all to one tree: the
    // batch's own properties (R-26), so the records zip with its paths.
    // The operands copy each path; the batch stays for
    // [`super::signing_assembly::map_path_fault`] if the sign fails.
    let tree_ctx = tree_context_from(&paths.tree());
    let mut path_of = paths.paths().map(|(_, path)| membership_path_from(path));
    let funding = pair.map(|record| FundingInputContext {
        record,
        path: path_of
            .next()
            .expect("the batch answers one path per input"),
    });

    // Assemble inside the actor — the reply comes back unbroadcast; the
    // handler checks the slot is held, re-proves the record↔slot persona
    // binding, re-runs the
    // readiness predicates, and refuses a weight that is not the
    // prediction, before anything is returned.
    let assembled = stake
        .ask(AssembleRelease {
            p_slot,
            record,
            funding,
            tree_ctx,
            exit,
        })
        .await
        .map_err(collapse_send_error)
        .map_err(|e| {
            let sign_fault = e.sign_fault();
            super::signing_assembly::map_path_fault(e, sign_fault, &paths, |fault| {
                StakeEngineError::from(BondAssemblyError::build(
                    "membership self-check",
                    format!("{:?}", CurveTreeHandleError::Client(fault)),
                ))
            })
        })?;
    Ok((assembled, reference_height))
}

/// Whether the record admits a full exit, with consensus's own predicates in
/// consensus's own order ([`ReleaseRecordState::ensure_exit_ready`]).
///
/// A zero record is a fully slashed bond, the one refusal that is the
/// persona's exit rather than a wait for it (`MARKET_STAKE_ENTRY.md` SL-D13,
/// "A fully slashed persona exits with no release"). It is named with `at`,
/// the block the record was read at, so the exit leg can judge the slash's
/// depth. Whatever the bond held, the bonded total is the one operand: a
/// demoted complete tree ends as an empty compact record at zero (ABS-D1),
/// as a market bond slashed of every shard does.
/// A record-state refusal, with a zero bond named as the slashed exit.
fn record_refusal(
    ready: Result<(), ReleaseNotReady>,
    at: ChainAnchor,
) -> Result<(), ReleaseRequestError> {
    ready.map_err(|reason| match reason {
        ReleaseNotReady::NothingToRelease => ReleaseRequestError::FullySlashed { at },
        other => StakeEngineError::from(other).into(),
    })
}

/// A registration refusal, in the release path's own names.
fn registration_refusal(ready: Result<(), RegistrationRefusal>) -> Result<(), ReleaseRequestError> {
    ready.map_err(|reason| match reason {
        RegistrationRefusal::NoExpected => ReleaseRequestError::NoExpectedExitOutputs,
        RegistrationRefusal::OtherOutputs => {
            StakeEngineError::ReleaseNotReady(ReleaseNotReady::JoinRegisteredOtherOutputs).into()
        }
    })
}

/// Admit a bond record to the exit path, or say why it may not be read.
///
/// Its own function so the decision can be driven directly: a test of the
/// gate *in situ* would have to construct the refusal it is checking for,
/// and could not fail.
///
/// The ordering is the contract: this runs **before**
/// `ReleaseRecordState::from_claim_source`, because that function reads
/// `bond: None` as *nothing to exit* (`NoBondRecord`), and a rolled-back or
/// unvouched record answers `None` for a persona that does have a bond. Let
/// it through and a staker is told they have nothing staked.
fn admit_exit_record(fetched: &ClaimSourceFor) -> Result<ChainAnchor, ReleaseRequestError> {
    match fetched.actionable() {
        Ok(view) => Ok(view.anchor()),
        Err(TimelineBreak::DaemonSyncing) => Err(ReleaseRequestError::DaemonSyncing),
        Err(why) => Err(match why.own_remedy() {
            Some(fault) => ReleaseRequestError::Target(fault),
            None => {
                ReleaseRequestError::daemon_unreachable("exit-path chain facts", format!("{why:?}"))
            }
        }),
    }
}

#[cfg(test)]
#[path = "release_dispatch_tests.rs"]
mod tests;
