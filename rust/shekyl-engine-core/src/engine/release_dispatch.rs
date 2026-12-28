// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The `submit_release` dispatch seam — the Engine-side terminal-exit
//! **request path** (`PRINCIPAL_STAKE_LIFECYCLE.md` PR-P4; the claim/drain
//! sibling).
//!
//! [`AssembleRelease`] is the production assembler and deliberately returns
//! its reply **unbroadcast** (the CB-3 discipline: the builder never
//! self-schedules). This module is the other half of that routing: one
//! explicit exit intent in, one assembled `Release` dispatched through the
//! audited posture→submitter choke point ([`BroadcastSubmitter::for_wallet`] →
//! [`submit_bound`]) out — **immediately**. The exit draws no decorrelation
//! offset and takes no dispatch plan: the event it follows — a release
//! cooldown expiring — is already public on-chain, so a delay would defer an
//! irreversible operation the user asked for and hide nothing (the ruling on
//! [`AssembleRelease`]). That immediacy is why the sealed record is a
//! [`PendingRelease`], never a `PendingBondPost`: it must not enter WI-3's
//! due-check, and its confirmation observable is its reservation settling
//! (`remove_settled`), not a pscan bond-post match.
//!
//! Mirrors [`Engine::submit_drain`](super::drain_dispatch)'s shape: a
//! self-arc method that clones its actor handles under one brief read lock,
//! loads the sealed P-scan state and the live reservation set through the
//! same independent stores, and hands everything to the assembler. Secrets
//! stay inside the stake actor (rule 36); this seam touches public material
//! only.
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
//! ## Persist-before-dispatch
//!
//! The bond path's load-bearing invariant holds here too: no exit bytes
//! reach any submitter unless a sealed [`PendingRelease`] already holds them
//! (pin P-2's sibling). The record carries the funding-input reservation (it
//! feeds the shared
//! [`reserved_gindexes`](shekyl_engine_state::PendingPostBlock::reserved_gindexes)
//! union, so no claim or drain can double-spend an input while the exit is in
//! flight: each spends the persona's own two coins, as the exit does, so any
//! concurrent same-persona spender collides on the union and refuses). One live exit per persona: the exit
//! debits the record's whole bonded total, so a second is doomed by
//! construction and "wait" is its only correct remedy. Retirement is the
//! dispatch driver's reservation-settlement pass, exactly as for a drain.
//!
//! **Failure disposition, and the recovery residue this lane shares.** A
//! refusal before any byte left the wallet (the pre-transport
//! `PersonaMismatch`) releases the seal it just took — see the dispatch
//! site: the bytes were never handed to a daemon, so the record could
//! never settle and holding it would brick the lane. Every failure after
//! the bytes went out HOLDS the record, funds-safe (reservation intact,
//! stored bytes the only re-sendable form): a daemon's terminal verdict is
//! recorded on it and stops sending, because the daemon holds valid bytes
//! and only the chain decides (`ARCHIVAL_BOND_POST_DELAY.md` BD-Q3 Rule 2);
//! a retryable or ambiguous failure, or a crash between seal and send,
//! leaves it as it was. A held exit ends when it lands (reservation
//! settlement) or at its end date, where the dispatch tick releases it
//! with an outcome (`WALLET_RPC_STAKING_OUTCOMES.md` WR-Q3); past the end
//! date the retained bytes can never be mined, which closes their replay
//! channel. Until then the dispatch tick offers the same bytes again on
//! every tick, for as long as the node has not judged them
//! (`pscan/offer.rs`).
//!
//! ## Reachability (the gate PR-C lifted)
//!
//! This seam stays `pub(crate)`; its production caller is the cadence
//! driver's release leg (`cadence/release.rs`), which posts the exit of a
//! persona the user stopped with `unstake` once consensus admits it
//! (`SINGLE_STAKE_ENTRY.md` SV-Q5). The user's `unstake` is the irreversible
//! step: it saves the stop, and a stopped persona is never served again.
//! What protects the path: the CLI-side confirmation on the stop, the
//! consensus-ordered readiness refusal below, the engine-side persona
//! resolution (no wire slot), and the funds-safe seal semantics. The caller
//! is background work, so the seal yields to a user operation in flight
//! ([`ReleaseRequestError::ForegroundHold`]).
//!
//! [`submit_bound`]: BroadcastSubmitter::submit_bound

use std::sync::Arc;

use shekyl_curve_tree::{AssembleInput, ClientError};
use shekyl_engine_file::WalletFile;
use shekyl_engine_state::pending_post_block::{
    PendingPostState, PendingRelease, RecordKind, SealAdmission,
};

use super::pscan::offer::{settle_answer, FIRST_OFFER};
use shekyl_engine_state::pscan_state::PFundingOutputRecord;
use shekyl_types::BlockHeight;
use tokio::sync::RwLock;

use super::backing_set::{BackingSet, PersonaPairError};
use super::bond_assembly::{BondAssemblyError, FundingInputContext, SpentRecordsDurablyPruned};
use super::bond_orchestrator::anchored_reference_block;
use super::curve_tree_actor::CurveTreeHandleError;
use super::daemon::synced_chain_facts::{ChainAnchor, TimelineBreak};
use super::emission_source::{fetch_claim_source_for, ClaimSourceFor, EmissionSourceError};
use super::fee_policy::{FeeEstimatorError, ValidatedFeeEstimates};
use super::fee_snapshot::map_daemon_engine_fee_error;
use super::p_lane_fee::{PLaneLeg, PLaneShape};
use super::pending_post_gate::NoClaimOwed;
use super::prpc::WalletChainReader;
use super::pscan::block_source::daemon_claimed_tip;
use super::pscan::seal_basis::{load_seal_basis, SealBasisError};
use super::signer::EngineSignerKind;
use super::signing_assembly::{membership_path_from, tree_context_from};
use super::stake_engine::{
    AssembleRelease, AssembledReleasePost, ReleaseNotReady, ReleaseRecordState, StakeEngineError,
};
use super::traits::{DaemonEngine, EconomicsEngine, LedgerEngine, PendingTxEngine, RefreshEngine};
use super::transaction_submitter::{BroadcastSubmitError, BroadcastSubmitter, SubmitSuccess};
use super::tx_fee_model::InputCount;
use super::Engine;

/// What one dispatched terminal exit did: the assembled exit's public facts
/// plus the network verdict. Secrets never cross the boundary — the contained
/// [`PBoundBytes`](super::bond_assembly::PBoundBytes) redacts its own `Debug`.
/// The production reader landed with PR-C: the exit façade
/// ([`unstake_facade`](super::unstake_facade)) projects [`Self::submit`] into
/// the public [`UnstakeOutcome`](super::unstake_facade::UnstakeOutcome).
#[derive(Debug)]
pub(crate) struct ReleaseReceipt {
    /// The dispatched exit exactly as assembled (bytes + funding
    /// reservation) — the actor's reply embedded whole, not field-restated.
    // The daemon-walk regtest e2e reads it; production reads `submit`.
    #[allow(dead_code)]
    pub release: AssembledReleasePost,
    /// The daemon's submit verdict (network-exposed / queued / already mined).
    pub submit: SubmitSuccess,
}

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
    /// This wallet runs no stake engine — it is not a staker, and the exit
    /// path does not exist here.
    #[error("this wallet is not a staker: no stake engine is running")]
    NotStaker,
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
    /// A **local** sealed-state read failed (the P-scan seal, the
    /// pending-post seal) — fail-closed, never an invented-empty set over a
    /// bad seal. This is our own store, so a failure here is internal
    /// corruption, not a reachable-daemon condition: distinct from
    /// [`DaemonUnreachable`](ReleaseRequestError::DaemonUnreachable), which the
    /// caller can retry.
    #[error("engine state read ({context}): {detail}")]
    State {
        /// Which read refused.
        context: &'static str,
        /// The store's own rendering of the failure.
        detail: String,
    },
    /// A daemon query needed to *prepare* the exit failed transiently — the
    /// dispatch-tip clock read here. Every such site is **before** the seal,
    /// so nothing was assembled or propagated and the caller may retry at
    /// will. Kept distinct from [`State`](ReleaseRequestError::State) (a local
    /// sealed-store read) so wallet-RPC can name a reachable daemon outage as
    /// retryable rather than an opaque internal fault.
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
    /// A live pending exit already exists for this persona. One live exit
    /// per persona: the exit debits the whole bonded total, so a second is
    /// doomed by construction — wait for the pending exit to settle.
    #[error("a pending release exit already exists for this persona; one live exit per persona")]
    ReleasePending,
    /// A live pending **bond post** exists for this persona. Its connect
    /// will change the bonded total this exit must debit exactly, so an exit
    /// assembled now is doomed at the chain (`DebitNotFull`) — wait for the
    /// post to confirm, then exit against the settled balance. A courtesy
    /// fast-fail: the chain's exact-debit rule is the authoritative refusal.
    #[error(
        "a pending bond post is in flight for this persona; its connect changes the \
         bonded total the exit debits — wait for it to confirm, then release"
    )]
    BondPostPending,
    /// The persona's two coins are not there to spend: none, not two, in an
    /// unconfirmed transaction, or paid too recently to be proved
    /// ([`PersonaPairError`] names which, and which of them blocks lift).
    #[error("the exit's two coins: {0}")]
    Pair(#[from] PersonaPairError),
    /// This exit's funding inputs are no longer selectable: a concurrent
    /// record now reserves one of them (`SealAdmission::InputRaced`), or a
    /// reservation was released between the pre-assembly snapshot and the
    /// seal (`SealAdmission::Stale`). Both refuse **before** sealing, and
    /// both take the same remedy: retry against a fresh snapshot.
    #[error(
        "this exit's funding inputs are no longer current — another live record \
         holds one, or a reservation was released mid-assembly; retry"
    )]
    InputRaced,
    /// A user-initiated staking operation was in flight at the seal: the
    /// background exit yields, and nothing was sealed or sent. Re-evaluated
    /// on the next chain advance.
    #[error(
        "a user-initiated staking operation is in flight; the background \
         exit yields and re-evaluates next tick"
    )]
    ForegroundHold,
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

/// Outcome of the locked seal attempt. Yielding to foreground is a
/// distinct decision from any [`SealAdmission`] — not `Option::None`.
enum ReleaseSealAttempt {
    YieldToForeground,
    Decided(SealAdmission),
}

/// A funding or assembly refusal reaches the caller through the stake
/// engine's error, as every other refusal of the exit's construction does.
impl From<BondAssemblyError> for ReleaseRequestError {
    fn from(err: BondAssemblyError) -> Self {
        Self::Stake(StakeEngineError::from(err))
    }
}

impl ReleaseRequestError {
    /// A fail-closed **local** sealed-state read refusal, context named.
    fn state(context: &'static str, detail: impl std::fmt::Display) -> Self {
        Self::State {
            context,
            detail: detail.to_string(),
        }
    }

    /// A transient **daemon** query failure (pre-seal), context named.
    fn daemon_unreachable(context: &'static str, detail: impl std::fmt::Display) -> Self {
        Self::DaemonUnreachable {
            context,
            detail: detail.to_string(),
        }
    }

    /// A tip read. A fault that names its own remedy stays that fault.
    /// Syncing and a plain miss stay the unreachable arm: the façade's
    /// retry code is that arm's.
    fn from_tip(error: crate::engine::pscan::block_source::BlockSourceError) -> Self {
        match error.own_remedy() {
            Some(fault) => Self::Target(fault),
            None => Self::daemon_unreachable("dispatch tip", error),
        }
    }
}

/// Whether a first-send submit failure proves no byte left the wallet — the
/// release predicate for the seal the seam just took.
///
/// `true` only for the pre-transport pairing refusal
/// ([`BroadcastSubmitError::PersonaMismatch`]): it is refused before any
/// transport, so no daemon holds the bytes. `false` for every daemon
/// verdict (BD-Q3 Rule 2): a definite [`SubmitterError::RejectedTerminal`](crate::engine::transaction_submitter::SubmitterError::RejectedTerminal)
/// is recorded on the held record (a lying daemon keeps valid bytes and can
/// relay them inside the window), [`SubmitterError::RejectedRetryable`](crate::engine::transaction_submitter::SubmitterError::RejectedRetryable)
/// preserves the selection by contract, and [`SubmitterError::Ambiguous`](crate::engine::transaction_submitter::SubmitterError::Ambiguous)
/// means the bytes may have propagated (Two Generals). Each of those ends at
/// the record's end date.
///
/// A pure function so the disposition is testable outcome-by-outcome
/// without driving the engine to the dispatch stage; the seam's tripwire
/// pins that the release call sits behind exactly this predicate.
fn released_on_first_send_failure(e: &BroadcastSubmitError) -> bool {
    // Nothing left the wallet: a persona mismatch, or a seal whose
    // durability was not confirmed, which `seal_reporting` has already
    // removed (Rick, 2026-11-19). The just-taken seal is released so the
    // lane can be retried.
    matches!(
        e,
        BroadcastSubmitError::PersonaMismatch { .. } | BroadcastSubmitError::SealNotSaved(_)
    )
}

#[allow(private_bounds)] // same Engine-trait privacy posture as submit_drain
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
    /// Assemble and dispatch the terminal `Release` exit for the persona
    /// `claims` names — the exit's request path (module docs).
    ///
    /// **Takes the claims-first evidence, which names the slot.** The exit
    /// spends the coins a claim would, so it is built only for a persona the
    /// epoch-claim leg found owed no claim (`MARKET_STAKE_ENTRY.md` SL-D13,
    /// build condition 1; [`NoClaimOwed`]).
    ///
    /// **Takes a slot, not the active persona, on purpose** — the anti-shape
    /// is an `active_persona()` resolution, which would brick releasing every
    /// retired-but-bonded persona here (see [`ClaimSourceFor`]'s note: the
    /// persona being exited is routinely *not* the active one).
    ///
    /// **Takes no fee** — the exit pays the canonical weight-priced P-lane
    /// fee ([`p_lane_fee`](super::p_lane_fee::p_lane_fee), the same single fee decision the bond
    /// post and drain quote; §3.5 rule 3: a tunable fee on a `P`-attributed
    /// transaction is a wallet-fingerprint channel in a cleartext field).
    ///
    /// **Spends exactly the persona's two coins** — the two outputs of the
    /// last transaction that paid it, its post or its last claim
    /// (`MARKET_STAKE_ENTRY.md` SL-D13). Consensus admits a `Release` at two
    /// spends and two outputs only; which two is this wallet's, and it is the
    /// pair a claim would spend ([`BackingSet`], the one designation both
    /// use). The exit pays the bond and the pair, less the fee, back to `P`'s
    /// own base address as two outputs, which the drain then spends. A coin
    /// somebody else sent to the persona is never among them. The fee comes
    /// from the bond, which is far above it; the actor's
    /// `verify_debit_funding` is the authoritative balance check.
    ///
    /// `release_rpc` is the wallet's daemon, re-bounded for this read
    /// (`EMISSION_CLAIM_BUILDER.md` §7.4). [`WalletChainReader`] keeps the
    /// plaintext view reader out. The earlier pin — a second connection,
    /// because the principal's session did not implement the marker — is
    /// refuted: the node already sees both reads as one client key (RT-W12).
    /// `pruning_landed` is the shared SP-R0
    /// witness every funding-output spender takes; tests pass
    /// `SpentRecordsDurablyPruned::for_test`.
    ///
    /// [`ClaimSourceFor`]: super::emission_source::ClaimSourceFor
    pub(crate) async fn submit_release<T: WalletChainReader>(
        self_arc: Arc<RwLock<Self>>,
        release_rpc: &T,
        claims: NoClaimOwed,
        pruning_landed: &SpentRecordsDurablyPruned,
    ) -> Result<ReleaseReceipt, ReleaseRequestError> {
        let p_slot = claims.p_slot();
        // Brief read: clone the actor handles + the ledger snapshot the
        // assembly needs (same discipline as submit_drain). The exit anchors
        // off the wallet's own synced tip, like a bond post.
        let (daemon, stake, curve_tree, pending_gate, store, ledger, reorg_depth) = {
            let g = self_arc.read().await;
            let stake = g.stake_handle().ok_or(ReleaseRequestError::NotStaker)?;
            (
                g.daemon().clone(),
                stake,
                g.curve_tree.clone(),
                g.pending_gate.clone(),
                g.pending_store(),
                g.ledger.clone(),
                g.file().effective_max_reorg_depth(),
            )
        };
        // One question: the tip and the hashes below it are one ledger's.
        let snapshot = ledger.snapshot().await?;
        let chain_tip = snapshot.synced_height;
        let block_hash_at = move |h: BlockHeight| snapshot.block_hash_at(h);

        // The daemon's fee snapshot, validated here so the RPC layer keeps the
        // -29109 (refused answer) vs -29102 (failed query) remedy split. The
        // exit is priced from it on its own weight below.
        let fee_estimates = daemon
            .get_fee_estimates()
            .await
            .map_err(|e| ReleaseRequestError::Fee(map_daemon_engine_fee_error(e)))?;
        let fee_estimates = ValidatedFeeEstimates::try_new(fee_estimates)?;

        // Two independent reads, joined: the persona canonical id (a pure
        // actor projection over the resident keys — never a caller-supplied
        // id that could disagree with the slot; the same ask `submit_drain`
        // uses) and the seal basis. The basis is ONE ordered read — pending
        // block, then pscan seal (`load_seal_basis`: reading them
        // concurrently pairs stale funding with a current generation and
        // reopens the race the counter closes). The id stays concurrent
        // because it touches neither store.
        let (p_canonical_id, basis) = tokio::join!(
            stake.persona_canonical_id(p_slot),
            load_seal_basis(self_arc.clone(), &store),
        );
        let p_canonical_id = p_canonical_id?;
        let basis = basis.map_err(|e| match e {
            SealBasisError::Pending(e) => ReleaseRequestError::state("reserved gindexes", e),
            SealBasisError::PScan(e) => ReleaseRequestError::state("pscan state load", e),
        })?;

        // Borrowed from the loaded seal, like both sibling seams — no copy
        // of the wallet's whole funding history on a request path.
        let funding_records: &[PFundingOutputRecord] = basis
            .pscan()
            .map(shekyl_engine_state::pscan_state::PScanState::funding_outputs)
            .unwrap_or(&[]);
        let snapshot_generation = basis.generation();
        let reserved = basis.reserved();

        // Optimistic fast-fails, of two different strengths. One live exit
        // per persona IS authoritatively serialized — by `seal_release` under
        // the write lock at the seal below, which re-checks it atomically.
        // The bond-post condition is a COURTESY fast-fail only (`classify_seal`
        // never re-checks it; the chain's exact-debit rule is the
        // authoritative refusal): a post's connect changes the bonded total
        // this exit must debit exactly, so assembling now builds a post the
        // chain rejects — refusing early just saves the wasted proof work.
        let (live_exit, live_post) = store
            .read(|block| {
                (
                    block.has_live_release_for(&p_canonical_id),
                    block.has_live_post_for(&p_canonical_id),
                )
            })
            .await
            .map_err(|e| ReleaseRequestError::state("pending-release read", e))?;
        if live_exit {
            return Err(ReleaseRequestError::ReleasePending);
        }
        if live_post {
            return Err(ReleaseRequestError::BondPostPending);
        }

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
        let at = admit_exit_record(&fetched)?;
        // When this persona stopped answering reads, from the saved stop: the
        // one operand of the exit's readiness that is the wallet's and not
        // the daemon's. `None` for a persona that is not stopped, or whose
        // tip the release leg has not read yet; readiness refuses on it.
        let served_until = ledger
            .serving_ends()
            .await?
            .get(&p_slot.index())
            .copied()
            .flatten();
        let record = ReleaseRecordState::from_claim_source(&fetched, served_until, claims)
            .ok_or(ReleaseRequestError::NoBondRecord)?;

        // Readiness BEFORE any curve-tree work, with consensus's own
        // predicates in consensus's own order — so a zero-balance record
        // refuses as `NothingToRelease` here rather than as a funding
        // shortfall three stages later. The wallet's own wait comes last in
        // it: the passes the persona signed before it stopped are all
        // recorded (`ReleaseNotReady::LastPassesInFlight`), which consensus
        // does not ask. The actor re-runs the same function
        // on the same operands at assembly (`ensure_exit_ready` is called,
        // not restated, at both sites, so the two verdicts cannot drift).
        exit_readiness(&record, at)?;

        // Anchor, the persona's pair, then membership paths (the WI-2 shape).
        let chain_tip = chain_tip.ok_or_else(|| {
            StakeEngineError::from(BondAssemblyError::ReferenceResyncing {
                detail: "wallet has not scanned any block yet",
            })
        })?;
        let (reference, tree_depth) =
            anchored_reference_block(&curve_tree, Some(chain_tip), block_hash_at)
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
                CurveTreeHandleError::Client(ClientError::OutputNotRegistered {
                    gindex, ..
                }) => BondAssemblyError::OutputNotYetRegistered {
                    gindex: gindex.to_raw(),
                },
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
            .assemble_release(AssembleRelease {
                p_slot,
                record,
                funding,
                tree_ctx,
                exit,
            })
            .await
            .map_err(|e| {
                let sign_fault = e.sign_fault();
                super::signing_assembly::map_path_fault(e, sign_fault, &paths, |fault| {
                    StakeEngineError::from(BondAssemblyError::build(
                        "membership self-check",
                        format!("{:?}", CurveTreeHandleError::Client(fault)),
                    ))
                })
            })?;

        // Persist-before-dispatch (module docs; pin P-2's sibling): seal the
        // exit record — bytes and funding reservation — and its Dispatched
        // transition in ONE mutation, before any network send. A crash
        // between this seal and the send below resumes as "maybe sent":
        // FUNDS-safe by construction (the reservation holds, nothing can
        // double-spend the inputs, and the stored bytes are the only thing
        // a future re-send may carry — pin P-2), but not yet LIVE — no
        // driver resubmits a reservation-observed record today, so the lane
        // stays held (stall-alarmed) until the shared dispatch-driver
        // recovery slice lands (module docs: the same registered residue
        // the claim and drain lanes carry). `at` reads the same named
        // daemon-claimed-tip clock as the bond/claim/drain dispatch.
        let dispatch_tip = daemon_claimed_tip(&daemon)
            .await
            .map_err(ReleaseRequestError::from_tip)?;
        let persona = *assembled.bound_tx.persona();
        let sealed = PendingRelease {
            persona,
            tx_bytes: assembled.bound_tx.bytes().to_vec(),
            funding_gindexes: assembled.funding_gindexes.clone(),
            state: PendingPostState::Pending,
            reference_height,
            terminal: None,
        };
        let (attempt, durability) = store
            .seal_reporting(
                move |block| {
                    // User work always wins (`ENGINE_CADENCE_DRIVER.md` §3),
                    // the authoritative half, as the claim seam has it: under
                    // the pending write lock, so a user operation begun before
                    // this instant makes the background exit yield, and one
                    // begun after selects around its reservation.
                    if pending_gate.foreground_in_flight() {
                        return (false, ReleaseSealAttempt::YieldToForeground);
                    }
                    // One locked decision, shared with the bond-post/claim/drain
                    // seams: persona dedup first (remedy: wait), then cross-kind
                    // gindex overlap (remedy: retry), then the generation guard.
                    let admission = block.seal_release(sealed, dispatch_tip, snapshot_generation);
                    (
                        admission == SealAdmission::Admit,
                        ReleaseSealAttempt::Decided(admission),
                    )
                },
                move |block| block.remove_release(&persona).is_some(),
            )
            .await
            .map_err(|e| match e {
                // The seal's save failed: nothing was sent, and the exit
                // answers the save's cause (Rick, 2026-11-19).
                super::pscan::pending_store::SealError::NotSaved(cause) => {
                    ReleaseRequestError::Submit(BroadcastSubmitError::SealNotSaved(cause))
                }
                super::pscan::pending_store::SealError::Store(e) => {
                    ReleaseRequestError::state("pending-release seal", e)
                }
            })?;
        match attempt {
            ReleaseSealAttempt::Decided(SealAdmission::Admit) => {}
            ReleaseSealAttempt::YieldToForeground => {
                return Err(ReleaseRequestError::ForegroundHold)
            }
            ReleaseSealAttempt::Decided(SealAdmission::PersonaLive) => {
                return Err(ReleaseRequestError::ReleasePending)
            }
            // Same remedy — retry against a fresh snapshot — so both map to
            // the one retryable refusal, whose message names every cause.
            ReleaseSealAttempt::Decided(SealAdmission::InputRaced | SealAdmission::Stale) => {
                return Err(ReleaseRequestError::InputRaced)
            }
        }

        // Dispatch through the pre-bound ① `Local` posture (the audited
        // posture→submitter choke point) — the privacy default: loopback on
        // the operator's own box.
        //
        // The failure disposition (BD-Q3 Rule 2: no daemon verdict releases
        // a submitted record):
        //
        // - `PersonaMismatch` is refused before any transport: no byte left
        //   the wallet and no daemon gave a verdict, so the seal this call
        //   just took is released (`remove_release`: byte-prune +
        //   reservation release + generation bump in one seal).
        // - `SealNotSaved`: the seal's save was not confirmed, so nothing
        //   was sent; `seal_reporting` removed the seal under its own guard,
        //   so the removal here finds nothing, and the exit answers with the
        //   save's own code (Rick, 2026-11-19).
        // - A definite `RejectedTerminal` is recorded on the record, which
        //   stays sealed with its reservation. "Never admitted, never
        //   relayed" holds only for an honest daemon: a lying one keeps valid
        //   bytes and can relay them inside the window. The record ends at
        //   its end date (`release_ended`), which also keeps the one-live-exit
        //   lane from bricking: the lane reopens there, with the outcome.
        // - `Queued`, `RejectedRetryable` and `Ambiguous` are no verdict: the
        //   record stays live, and the dispatch tick offers the same bytes
        //   until there is one or the end date passes (`pscan/offer.rs`).
        let submitter = BroadcastSubmitter::for_wallet(persona, Arc::new(daemon));
        let sent = submitter
            .submit_bound(super::transaction_submitter::BoundForSend::Fresh(
                assembled.bound_tx.clone(),
                durability,
            ))
            .await;
        if sent
            .as_ref()
            .err()
            .is_some_and(released_on_first_send_failure)
        {
            store
                .mutate(|block| {
                    let removed = block.remove_release(&persona);
                    (removed.is_some(), ())
                })
                .await
                .map_err(|e| ReleaseRequestError::state("pre-transport release", e))?;
        } else {
            settle_answer(&store, RecordKind::Release, persona, FIRST_OFFER, &sent)
                .await
                .map_err(|e| ReleaseRequestError::state("node's answer", e))?;
        }
        let submit = sent?;

        Ok(ReleaseReceipt {
            release: assembled,
            submit,
        })
    }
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
fn exit_readiness(record: &ReleaseRecordState, at: ChainAnchor) -> Result<(), ReleaseRequestError> {
    record.ensure_exit_ready().map_err(|e| match e {
        ReleaseNotReady::NothingToRelease => ReleaseRequestError::FullySlashed { at },
        other => StakeEngineError::from(other).into(),
    })
}

/// Admit a bond record to the exit path, or say why it may not be read.
///
/// Extracted from `submit_release` so the decision can be driven directly:
/// that method hangs off the seven-generic `Engine` and has no async
/// fixture, so a test of the gate *in situ* would have had to construct the
/// refusal it was checking for — which is what the first attempt did, and
/// what made it unable to fail.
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
mod tests {
    use shekyl_types::PCanonicalId;

    use super::super::error::{AmbiguousErrorKind, RetryableRejectCause, TerminalErrorKind};
    use super::super::transaction_submitter::{BroadcastSubmitError, SubmitterError};
    use super::{
        admit_exit_record, exit_readiness, released_on_first_send_failure, ReleaseRequestError,
    };

    /// The release predicate, outcome by outcome — the behavioral half of
    /// the seam's failure disposition (the tripwire below pins that the
    /// release call sits behind exactly this predicate). Releases ONLY the
    /// pre-transport pairing refusal, which no daemon ever saw. No daemon
    /// verdict releases a submitted record (BD-Q3 Rule 2): a definite
    /// terminal verdict is recorded on the held record instead (a lying
    /// daemon keeps valid bytes), a retryable one preserves the selection by
    /// contract, and an ambiguous one may have propagated.
    #[test]
    fn only_the_pre_transport_refusal_releases_the_seal() {
        let terminal = BroadcastSubmitError::Submit(SubmitterError::RejectedTerminal {
            kind: TerminalErrorKind::DoubleSpend,
        });
        assert!(
            !released_on_first_send_failure(&terminal),
            "a terminal verdict holds the record to its end date (BD-Q3 Rule 2)"
        );

        let mismatch = BroadcastSubmitError::PersonaMismatch {
            bytes_persona: PCanonicalId::from_bytes([1; 32]),
            submitter_persona: PCanonicalId::from_bytes([2; 32]),
        };
        assert!(released_on_first_send_failure(&mismatch));

        let unconfirmed = BroadcastSubmitError::SealNotSaved(
            super::super::error::PersistenceError::DurabilityUnconfirmed(
                shekyl_engine_file::Unconfirmed::ClassicRename,
            ),
        );
        assert!(
            released_on_first_send_failure(&unconfirmed),
            "an unconfirmed seal sent nothing: the lane reopens (Rick, 2026-11-19)"
        );

        let retryable = BroadcastSubmitError::Submit(SubmitterError::RejectedRetryable {
            cause: RetryableRejectCause::StaleRoot,
        });
        assert!(
            !released_on_first_send_failure(&retryable),
            "a retryable verdict preserves the selection by contract — the record must hold"
        );

        let ambiguous = BroadcastSubmitError::Submit(SubmitterError::Ambiguous {
            kind: AmbiguousErrorKind::DaemonTimeout,
        });
        assert!(
            !released_on_first_send_failure(&ambiguous),
            "an ambiguous outcome may have propagated (Two Generals) — the record must hold"
        );
    }

    /// The seam's structural pins, `wire.rs`-tripwire style (drop the
    /// trailing test module so these needles cannot self-match; drop
    /// comment-only lines so doc mentions of forbidden tokens cannot trip
    /// the negative guards):
    ///
    /// 1. the record facts enter ONLY through the binding fetch
    ///    (`fetch_claim_source_for`) — never the bare
    ///    `fetch_emission_claim_source`, which returns facts with no record
    ///    of whose they are;
    /// 2. the fee is ONLY the shared canonical P-lane quote
    ///    (`p_lane_fee`) — the fee-uniformity contract pin;
    /// 3. the coins spent come ONLY from the pair designation
    ///    (`BackingSet::designate_pair`) — the one the claim uses, no local
    ///    re-derivation;
    /// 4. dispatch rides ONLY the audited posture→submitter choke point
    ///    (`BroadcastSubmitter::for_wallet` + `submit_bound`) — never a bare
    ///    submitter and never a raw `DaemonClient` (T-DS-2);
    /// 5. persist-before-dispatch: the pending-release seal (`seal_release`)
    ///    textually precedes the network send.
    #[test]
    fn seam_routes_through_the_pipeline_and_the_submit_choke_point() {
        // `split_once`, not `split().next()`: the latter always yields a
        // first piece, so a drifted marker would silently make the
        // "production half" the whole file and let this test module's own
        // text satisfy the positive needles below. Marker drift must be red.
        let (production, _) = include_str!("release_dispatch.rs")
            .split_once("\n#[cfg(test)]\nmod tests {")
            .expect("release_dispatch.rs carries the tests-module marker this split relies on");
        // Code-only view: drop comment-only lines (`//`, `///`, `//!`).
        let code: String = production
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");

        let binding_fetch = "fetch_claim_source_for(";
        assert!(
            code.contains(binding_fetch),
            "the record facts must enter through the binding fetch"
        );
        let bare_fetch = "fetch_emission_claim_source(";
        assert!(
            !code.contains(bare_fetch),
            "the bare fetch loses the persona binding the exit path requires"
        );

        let fee_quote = "PLaneShape::new(";
        assert!(
            code.contains(fee_quote) && !code.contains("p_lane_fee("),
            "the fee must be the exit's own shape, priced at the shared P-lane fee"
        );

        let designation = ".designate_pair(";
        assert!(
            code.contains("BackingSet::of_persona(") && code.contains(designation),
            "the exit spends the persona's designated pair"
        );

        let choke_construct = "BroadcastSubmitter::for_wallet(";
        assert!(
            code.contains(choke_construct),
            "submitter construction must stay on the audited choke point"
        );
        let choke_submit = ".submit_bound(";
        assert!(
            code.contains(choke_submit),
            "dispatch must ride submit_bound's persona-pairing check"
        );
        let bare_submit = ".submit(";
        assert!(
            !code.contains(bare_submit),
            "no bare TransactionSubmitter::submit around the persona-pairing check (T-DS-2)"
        );
        let raw_client = "DaemonClient";
        assert!(
            !code.contains(raw_client),
            "the exit must not reach for a raw daemon client to broadcast (T-DS-2)"
        );

        // The failure disposition (BD-Q3 Rule 2): the pre-transport refusal
        // releases the seal it just took; a terminal verdict is recorded on
        // the held record, never released. The one-live-exit lane reopens
        // at the record's end date instead (`release_ended`).
        let settle_call = "settle_answer(&store, RecordKind::Release, persona, FIRST_OFFER, &sent)";
        assert!(
            code.contains(settle_call),
            "every other answer must be settled by the one owner of the next offer"
        );
        let release_call = ".remove_release(";
        assert!(
            code.contains(release_call),
            "the pre-transport refusal must release the sealed record"
        );
        let guard = ".is_some_and(released_on_first_send_failure)";
        let guard_at = code
            .find(guard)
            .expect("the release must be gated on the tested predicate, not inlined");
        // The seal's own unseal (`seal_reporting`) also calls it, before the
        // send; the release this pin is about is the first one after the
        // predicate.
        let release_at = guard_at
            + code[guard_at..]
                .find(release_call)
                .expect("the predicate's branch releases the sealed record");
        let record_at = code.find(settle_call).expect("checked non-empty above");
        assert!(
            guard_at < release_at && release_at < record_at,
            "the release call must sit behind the predicate the behavioral test covers, \
             and the verdict's record in the branch after it"
        );

        // Persist-before-dispatch ordering pin.
        let seal_call = ".seal_release(";
        let seal_at = code
            .find(seal_call)
            .expect("the seam must seal a pending release");
        let submit_at = code.find(choke_submit).expect("checked non-empty above");
        assert!(
            seal_at < submit_at,
            "the pending-release seal must precede the network send"
        );
    }

    // ── WSS-Q14 class-C bite, non-vacuous ───────────────────────────────
    //
    // The first attempt constructed `ReleaseRequestError::DaemonSyncing`
    // and checked how it flattened, which cannot fail on the gate itself.
    // This drives the gate with the states it exists to refuse.

    /// A record with no bond, as a resyncing daemon would answer for a
    /// persona that has one.
    fn bondless_source() -> crate::engine::emission_source::EmissionClaimSource {
        crate::engine::emission_source::EmissionClaimSource {
            chain_height: shekyl_types::ChainCount::from_raw(10_001),
            tip_hash: crate::engine::test_support::test_block_hash_at(10_000),
            current_settled_epoch: shekyl_archival_retention::settlement_epoch_at_height(10_001),
            bond: None,
            epochs: Vec::new(),
        }
    }

    /// A record whose whole bond was slashed refuses its exit as
    /// [`ReleaseRequestError::FullySlashed`], naming the block it was read
    /// at, and never as a fault: a complete tree demoted to zero (ABS-D1)
    /// and a market bond slashed of every shard end as the same empty
    /// compact record. A record with a bond left is not slashed. Red edit:
    /// pass `NothingToRelease` through as a stake refusal, and the exit leg
    /// faults on every advance with no depth to wait for.
    #[test]
    fn a_record_slashed_to_zero_is_the_personas_exit() {
        use crate::engine::emission_source::{BondContext, ClaimSourceFor, ServeAnchor};
        use crate::engine::stake_engine::ReleaseRecordState;
        use shekyl_types::archival::{HoldingsDescriptor, HoldingsKind, ShardSet};

        let p_id = shekyl_types::PCanonicalId::from_bytes([1; 32]);
        let record = |kind, bonded, served_until| {
            let mut source = bondless_source();
            source.bond = Some(BondContext {
                join_settlement_epoch: 0,
                holdings: HoldingsDescriptor {
                    kind,
                    shard_ids: ShardSet::empty(),
                },
                claimed_settlement_epochs: Vec::new(),
                bonded_total_atomic: bonded,
                bad_interval_count: 1,
                last_served: ServeAnchor::OutsideWindow,
            });
            let fetched = ClaimSourceFor::for_test(p_id, source);
            ReleaseRecordState::from_claim_source(
                &fetched,
                served_until,
                super::NoClaimOwed::for_test(
                    shekyl_types::PSlot::from_raw(0),
                    fetched.source().current_settled_epoch,
                ),
            )
            .expect("a bond record")
        };
        let at = bondless_source().anchor();

        // The demoted tree and the fully slashed market bond: one record.
        // It is the slashed exit whatever is known of when its serving
        // ended: nothing is released, so no pass is outrun.
        let slashed = record(HoldingsKind::ShardSetCompact, 0, None);
        assert!(matches!(
            exit_readiness(&slashed, at),
            Err(ReleaseRequestError::FullySlashed { at: named }) if named == at
        ));

        // A bond left is never the slashed exit: with no pass in the
        // cooldown's window, and its last passes all recorded, it is ready
        // to release.
        let long_stopped = shekyl_archival_retention::last_passes_recorded_from(
            shekyl_types::BlockHeight::from_raw(0),
            shekyl_archival_retention::SettlementSchedule::effective(),
        )
        .expect("the shipped reach fits");
        assert!(
            long_stopped <= at.height,
            "the fixture reads past the reach"
        );
        let bonded = record(
            HoldingsKind::CompleteTree,
            1,
            Some(shekyl_types::BlockHeight::from_raw(0)),
        );
        assert!(matches!(exit_readiness(&bonded, at), Ok(())));
    }

    /// Every unvouchable state is refused **before** the record is read —
    /// and refused as the state it is, never as `NoBondRecord`.
    ///
    /// The edit that turns this red is `admit_exit_record` returning `Ok`
    /// unconditionally (or `submit_release` skipping it). It bites against
    /// a rolled-back or unvouched bondless record reaching
    /// `from_claim_source`; it does **not** cover a daemon that lies about
    /// being synchronized.
    #[test]
    fn an_unvouchable_record_is_refused_before_it_can_read_as_no_bond() {
        use crate::engine::daemon::synced_chain_facts::{
            ChainAnchor, CoherentChainView, SyncedChainFacts, TimelineBreak,
        };
        use crate::engine::emission_source::{ClaimSourceFor, Vouching};
        use shekyl_types::{BlockHash, ChainCount};

        let p_id = shekyl_types::PCanonicalId::from_bytes([1; 32]);

        // Each broken state, and the public class it must keep.
        for (why, expect_syncing) in [
            (TimelineBreak::DaemonSyncing, true),
            (TimelineBreak::FactsUnreadable, false),
            (TimelineBreak::DaemonUnreachable, false),
            (
                TimelineBreak::IdentityRefused(shekyl_rpc_types::IdentityMismatch::unreadable()),
                false,
            ),
            (TimelineBreak::WitnessBlockReplaced, false),
        ] {
            let fetched = ClaimSourceFor::for_test_with_vouching(
                p_id,
                bondless_source(),
                Vouching::Broken(why),
            );
            let err = admit_exit_record(&fetched).expect_err("an unvouched record is refused");
            assert!(
                !matches!(err, ReleaseRequestError::NoBondRecord),
                "{why:?} must never surface as 'you have nothing staked': {err:?}"
            );
            assert_eq!(
                matches!(err, ReleaseRequestError::DaemonSyncing),
                expect_syncing,
                "{why:?} keeps its own public class: {err:?}"
            );
        }

        // The rollback: the witness read at 20 000, the record answered at
        // 10 000 with no bond, `synchronized` still true. Admitting it would
        // read straight through to `NoBondRecord`.
        let stale_high = SyncedChainFacts::new(
            ChainCount::from_raw(20_001),
            true,
            BlockHash::from_bytes([0xAB; 32]),
        )
        .expect("synced");
        let view = CoherentChainView::reconcile(
            &stale_high,
            ChainAnchor {
                height: shekyl_types::BlockHeight::from_raw(10_000),
                hash: BlockHash::from_bytes([0xCD; 32]),
            },
        );
        assert!(view.rolled_back(), "the fixture must actually roll back");
        let fetched = ClaimSourceFor::for_test_with_vouching(
            p_id,
            bondless_source(),
            Vouching::Vouched(view),
        );
        let err = admit_exit_record(&fetched).expect_err("a rolled-back record is refused");
        assert!(
            matches!(err, ReleaseRequestError::DaemonUnreachable { .. }),
            "a rollback is refused as unreachable-class, never as NoBondRecord: {err:?}"
        );

        // And the control: an agreeing, vouched record is admitted, so the
        // refusals above are the gate and not a helper that refuses all.
        let agreeing = CoherentChainView::reconcile(
            &stale_high,
            ChainAnchor {
                height: shekyl_types::BlockHeight::from_raw(20_000),
                hash: BlockHash::from_bytes([0xAB; 32]),
            },
        );
        let fetched = ClaimSourceFor::for_test_with_vouching(
            p_id,
            bondless_source(),
            Vouching::Vouched(agreeing),
        );
        admit_exit_record(&fetched).expect("a vouched record is admitted");
    }
}
