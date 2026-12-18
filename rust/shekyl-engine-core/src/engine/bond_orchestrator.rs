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

use std::sync::Arc;

use super::local_ledger::LocalLedger;
use rand_core::RngCore as _;
use shekyl_archival_retention::{
    bond_floor, HoldingsDescriptor, HoldingsKind, ShardSet, ShardSetError,
};
use shekyl_crypto_pq::archival_p::PersonaDestination;
use shekyl_curve_tree::{
    select_reference_height, should_reanchor, BlockHash, CurveTreeRoot, ReferenceBlock,
};
use shekyl_engine_file::WalletFile;
use shekyl_engine_state::pending_post_block::{
    PendingBondPlan, PlanEnding, PlannedPosture, SealAdmission,
};
use shekyl_standoff::draw_cover_amount;
use shekyl_types::{BlockHeight, GlobalOutputIndex, PCanonicalId, PSlot, TxHash};
use shekyl_units::AtomicUnits;
use tokio::sync::RwLock;

use super::bond_assembly::{
    bond_funding_limit, eligible_funding_count, sweep_funding_outputs, BondAssemblyError,
    SpentRecordsDurablyPruned,
};
use super::bond_funding_send::{follow_reanchored_funding, send_bound_funding};
use super::curve_tree_actor::CurveTreeHandle;
use super::error::{ReservationAfterSubmit, SubmitError};
use super::fee_estimator::FeePriority;
use super::fee_policy::{CeilingViolation, FeeEstimatorError};
use super::fee_snapshot::map_daemon_engine_fee_error;
use super::p_lane_fee::{
    p_lane_estimates, stake_requirement, BondFunding, BondPostFeeError, PLaneLeg, PLaneShape,
};
use super::pending::{TxDestination, TxRecipient, TxRequest};
use super::pending_post_gate::{ForegroundSession, UserPendingPost};
use super::pscan::block_source::daemon_claimed_tip;
use super::pscan::dispatch::PendingPostStore;
use super::pscan::seal_basis::{load_seal_basis, SealBasisError};
use super::pscan::start::{pending_post_store_for_engine, WalletFilePendingSealStore};
use super::stake_timing::OsRngGapAdapter;
use super::transaction_submitter::canonical_tx_id;
use super::tx_fee_model::InputCount;
use super::SendError;
use shekyl_engine_state::PendingPostBlock;

/// The first-stake's fee snapshot, checked before anything is swept: the
/// bond post pays the `P`-lane floor rate on its own weight
/// ([`PLaneLeg::BondPost`]), and the sweep prices it once it knows the
/// funding count, so the snapshot is refused here, under the stake's own
/// remedy, before the sweep meets it.
///
/// Until 2026-08-17 the bond fee was the one production
/// `get_fee_estimates` consumer that did **not** go through
/// [`ValidatedFeeEstimates`](super::fee_policy::ValidatedFeeEstimates). The bond fee is charged to persona working
/// capital and carries no user-facing control by design (the P-lane pin),
/// so an inflated economy rate would be paid with nobody positioned to see
/// it. That makes this the lane that most needs the ceiling, not the one
/// that can do without it. The whole snapshot is validated, not just
/// `economy`: a non-monotonic band is a defect or a lie whichever tier is
/// read.
///
/// # Errors
///
/// [`StakeError::FeeUnreasonable`] when the daemon answered and
/// the ceiling refused it; [`StakeError::FeeEstimate`] when the
/// reply was malformed. The split is by remedy (rule 82), mirroring
/// `-29109` vs `-29102` on the send path.
fn bond_fee_estimates(
    estimates: super::traits::FeeEstimates,
) -> Result<super::fee_policy::ValidatedFeeEstimates, StakeError> {
    p_lane_estimates(estimates).map_err(|e| match e {
        FeeEstimatorError::DaemonFeeUnreasonable(v) => StakeError::FeeUnreasonable(v),
        other => StakeError::FeeEstimate(other),
    })
}

/// Refuse an `amount` that cannot bond `holdings`
/// (`ARCHIVAL_BOND_POST_DELAY.md` §3.7): its bond, its post's fee and the
/// exit's fee at today's rate. The gate reads the caller's `amount` alone,
/// never the cover, which is the protocol's and not the staker's.
async fn refuse_unbondable(
    curve_tree: &CurveTreeHandle,
    holdings: &HoldingsDescriptor,
    estimates: super::fee_policy::ValidatedFeeEstimates,
    amount: AtomicUnits,
) -> Result<(), StakeError> {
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
    let layers = shekyl_tx_weight::SpendLayers::new(depth).map_or(
        shekyl_tx_weight::ProofLayers::ONE,
        shekyl_tx_weight::SpendLayers::as_proof,
    );
    let required = stake_requirement(holdings, estimates, layers).map_err(|e| match e {
        BondPostFeeError::Fee(e) => StakeError::FeeEstimate(e),
        BondPostFeeError::Holdings(e) => StakeError::State(funding_refusal_detail(&e)),
    })?;
    if amount < required {
        return Err(StakeError::AmountCannotBond {
            amount: amount.to_raw(),
            required: required.to_raw(),
        });
    }
    Ok(())
}

/// `amount` plus the funding seam's cover (`ARCHIVAL_COVER_DRAW.md` §8).
///
/// The persona stakes the floor and holds the cover as working capital.
/// Without it the funding carries a clean bond-shaped amount: a direct
/// amount fingerprint tying the principal's send to the public bond. The
/// cover is system-determined, never a caller parameter: a caller-chosen
/// cover is a cross-wallet uniformity break, which is itself the leak.
///
/// The source is probed first so a dead RNG returns a typed refusal; the
/// draw's panic stays the backstop for a source dying between probe and
/// draw, which must never yield a silent low-entropy cover.
fn funded_with_cover(amount: AtomicUnits) -> Result<AtomicUnits, StakeError> {
    let mut probe = [0u8; 8];
    rand_core::OsRng
        .try_fill_bytes(&mut probe)
        .map_err(StakeError::RngSourceFailed)?;
    let cover = AtomicUnits::from_raw(draw_cover_amount(
        &mut OsRngGapAdapter,
        shekyl_archival_retention::archival_params().bond_floor_atomic,
    ));
    amount.checked_add(cover).ok_or(StakeError::CoverOverflow {
        stake: amount.to_raw(),
        cover: cover.to_raw(),
    })
}

/// A stake's funding: one output to the persona, carrying `funded`.
///
/// One recipient, so the persona's funding is one output and its bond
/// post spends one input from it (GF4b-2, `SINGLE_STAKE_ENTRY.md` SV-Q1).
/// A second recipient here would put that count on chain.
fn stake_funding_request(destination: PersonaDestination, funded: AtomicUnits) -> TxRequest {
    TxRequest {
        recipients: vec![TxRecipient {
            destination: TxDestination::OwnPersona(destination),
            amount_atomic_units: funded,
            rid: None,
        }],
        priority: FeePriority::Standard,
    }
}

/// What a stake reports back to its caller (public identity only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StakeOutcome {
    /// The persona slot staked (raw — the pub boundary follows the
    /// `make_staker_for_test` precedent: no crate-internal newtype leaks to
    /// embedders).
    pub p_slot: u32,
    /// The funding send's transaction id. The plan waits for the scan to
    /// find it (`SINGLE_STAKE_ENTRY.md` SV-Q2 W3).
    pub funding_tx: TxHash,
}

/// Render a bond-assembly error for the `stake` error surface **without
/// amounts or gindexes** (the error-text discipline: `error.data`/messages
/// are the most-logged surface and must never carry persona funding figures
/// or the funding output's global index — the exact off-chain correlates the
/// firewall keeps dark). Variant identity and non-numeric detail survive;
/// numeric arms are reduced to their names. The **single** sanitizer for
/// every `BondAssemblyError` that reaches the first-stake surface — the
/// preflight refusal, the preflight's internal arms, and (via
/// [`engine_failure_detail`]) the post-persist assemble/sign path.
fn funding_refusal_detail(e: &BondAssemblyError) -> String {
    match e {
        BondAssemblyError::InsufficientFunding { .. } => {
            "insufficient persona funding for the bond floor + fee".to_owned()
        }
        // Count-free: the wallet's spendable-record count is P-activity
        // volume (the same class the pending-block Debug redacts); the
        // headroom itself is a public constant and survives.
        BondAssemblyError::TooManyFundingInputs { max, .. } => format!(
            "persona funding is fragmented across more than {max} spendable              outputs — more than one bond post can carry"
        ),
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
        other => other.to_string(),
    }
}

/// Render a post-persist actor/assembly failure for the `stake` error
/// surface: the amount-bearing [`BondAssemblyError`] arms nested inside
/// [`StakeEngineError::Assembly`] are routed through
/// [`funding_refusal_detail`] (the assemble path re-runs the funding sweep,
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

/// The first-stake refusal the pending-post block owes, if any. Any stake
/// of any stage refuses: the check reads `stake_slots`, which spans every
/// stage, so a stage added later is refused too. An ended stake whose funds
/// are still returning, with nothing else in flight, is its own reason
/// (`ARCHIVAL_BOND_POST_DELAY.md` §3.6, ruled 2026-11-27).
pub(super) fn in_flight_refusal(block: &PendingPostBlock) -> Option<StakeError> {
    if block.stake_slots().is_empty() {
        None
    } else if block.plans().is_empty() && block.posts().is_empty() {
        Some(StakeError::EndedStakeReturning)
    } else {
        Some(StakeError::BondInFlight)
    }
}

/// A failure sealing the stake's plan: an unsaved seal keeps its type, the
/// node's own remedy keeps its fault, and anything else renders through the
/// amount-free sanitizer. Nothing is signed at the request, so no signer
/// fault reaches here.
pub(super) fn plan_seal_failure(e: StakeEngineError) -> StakeError {
    match e {
        StakeEngineError::Daemon(fault) => StakeError::Daemon(fault),
        StakeEngineError::Assembly(BondAssemblyError::SealNotSaved(error)) => {
            StakeError::SealNotSaved(error)
        }
        // The seal's wallet-wide recheck, or this persona's own live row.
        StakeEngineError::Assembly(BondAssemblyError::PendingPostExists) => {
            StakeError::BondInFlight
        }
        e => StakeError::Engine(engine_failure_detail(&e)),
    }
}

/// Which archival posture a first-stake bonds into
/// (`COMPLETETREE_ACTIVATION.md` D-3).
///
/// **Mandatory on [`Engine::stake_entry`], with no default, deliberately.**
/// A defaulted parameter is exactly the `ARCHIVAL_BOND_CONSTRUCTION.md`
/// §9.1 footgun this round exists to close: it makes one posture reachable
/// without anyone stating it, and the posture that would be reachable is
/// the unbounded one. A mandatory enum forces every caller — RPC, CLI,
/// e2e fixture, embedder — to say which obligation it is asking for.
///
/// This amends §9.1 items 1–2 (from "separately-named constructor; the
/// standard entry takes no holdings argument" to "one entry, mandatory
/// posture enum"). The property §9.1 was protecting is preserved and
/// strengthened: opt-in by intent, no default to override, and no
/// select-all affordance anywhere — a caller names a *posture*, never a
/// shard set and never a raw [`HoldingsKind`].
///
/// The **warning** that must precede a foundation choice is not this
/// type's job: D-4 puts it structurally at the RPC boundary (an
/// acknowledgment field whose absence returns the warning text) and in the
/// CLI's typed phrase. The engine trusts that its caller stated intent,
/// because the engine has no user to warn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StakePosture {
    /// Ordinary market archival staking: a per-shard bond over an assigned
    /// subset of the corpus, inside the reward market.
    ///
    /// **A stub in this round** — shard assignment does not exist yet, so
    /// this arm refuses with [`StakeError::NoShardsAvailable`] rather
    /// than posting anything. The refusal is typed and names its remedy
    /// (rule 22: scoped work lands where scoped, and a deferral is
    /// disclosed, never silent). When the assignment round lands, this arm
    /// assigns and posts; **the caller's shape does not change**, which is
    /// why the parameter is a posture rather than a shard set.
    Market,
    /// The Foundation whole-corpus archival backstop: `CompleteTree`
    /// holdings, outside the reward market by holdings shape and fully
    /// inside the penalty economy.
    ///
    /// Never a default and never reachable without a caller naming it
    /// here — the hardcode that used to produce it unconditionally was
    /// deleted in the same change that made this arm opt-in, so no code
    /// state ever existed where an ordinary staker silently owed the
    /// corpus.
    SupportCompleteTree,
}

/// Stake refusal/failure taxonomy (rule 82; `SINGLE_STAKE_ENTRY.md` SV-Q1,
/// SV-Q2). Refusals are caller-recoverable states with user-meaning, each
/// carrying the remedy that actually fixes it. Every arm but
/// [`Self::FundingNotSent`] leaves no funds moved: the funding is discarded
/// and its inputs released before the arm is returned (W1).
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
    /// `amount` cannot bond: it is below the cheapest bond plus its post's
    /// fee and the exit's fee at today's rate (`ARCHIVAL_BOND_POST_DELAY.md`
    /// §3.7). A persona funded below that never bonds, and its owner pays
    /// for the funding and then for the drain. Nothing was built.
    #[error(
        "stake amount {amount} cannot bond: a bond and its fees need {required} at today's \
         network fee, {shortfall} more",
        shortfall = required.saturating_sub(*amount)
    )]
    AmountCannotBond {
        /// The amount the caller asked to stake.
        amount: u64,
        /// The cheapest bond, its post's fee and the exit's fee.
        required: u64,
    },
    /// The OS entropy source failed the pre-draw probe for the funding's
    /// cover. Typed rather than left to the draw's panic backstop: a stake
    /// is user-initiated, so a dead entropy source refuses the call rather
    /// than felling the process (rule 82). Nothing was built.
    #[error("OS entropy source unavailable for the cover draw: {0}")]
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
    /// The funding send was refused or could not be sent, after the plan's
    /// seal: nothing reached the persona, the plan ended unfunded and its
    /// slot retires (`SINGLE_STAKE_ENTRY.md` SV-Q2). A new `stake` funds the
    /// next slot.
    #[error("the stake's funding was not sent: {0}")]
    FundingNotSent(#[source] SubmitError),
    /// The wallet has not synced a block yet, so the stake cannot be priced
    /// against the tree. A readiness state with its own remedy: let the
    /// wallet sync, then stake again. Nothing was built.
    #[error("the wallet has not synced a block yet")]
    NotSynced,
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
    /// [`StakePosture::Market`] was requested and **no shard assignment
    /// exists yet** (`COMPLETETREE_ACTIVATION.md` §10 item 1): market
    /// staking bonds over an assigned subset of the corpus, and the
    /// mechanism that picks that subset is its own design round.
    ///
    /// A typed refusal with a named remedy rather than a silent deferral
    /// (rule 22), and W1-clean: it fires after the in-flight guard — so a
    /// wallet with a stake in flight still gets *that* diagnosis, which is
    /// the more specific one — but before the fee estimate, the funding
    /// build, and every durable write. Nothing is written and no daemon
    /// round trip is spent on a bond that cannot be assembled.
    ///
    /// **Not** an invitation to pass
    /// [`StakePosture::SupportCompleteTree`] instead: that posture is a
    /// permanent, non-earning, unbounded-storage obligation, and choosing
    /// it to route around this refusal is precisely the mistake D-4's
    /// warning gate exists to prevent.
    #[error(
        "market staking assigns a shard automatically, and shard assignment \
         is not built yet: no shards are available to bond. Nothing was written"
    )]
    NoShardsAvailable,
    /// The persona body store could not be filled with every shard this
    /// bond owes (`WSS-Q4`, `WSS-Q15`; `WALLET_SIDE_STORE.md` §6.5.3).
    /// Fill comes before the durable point, so this is W1-clean: nothing
    /// was written and nothing was posted. Each arm names its remedy.
    #[error("{0}; nothing was posted")]
    Fill(CompleteTreeFillError),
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

impl StakePosture {
    /// The posture as the plan persists it. [`Self::Market`] refuses here,
    /// before anything is written: market staking assigns shards, and shard
    /// assignment is not built.
    pub(crate) fn planned(self) -> Result<PlannedPosture, StakeError> {
        match self {
            Self::Market => Err(StakeError::NoShardsAvailable),
            Self::SupportCompleteTree => Ok(PlannedPosture::SupportCompleteTree),
        }
    }
}

use super::cadence::stopped_drain_owed;
use super::holdings_fill::CompleteTreeFillError;
use super::signer::EngineSignerKind;
use super::stake_engine::{PersonaHandle, StakeEngineError, StakeEngineHandle};
use super::stake_persist::PersistedBondTicket;
use super::traits::{DaemonEngine, EconomicsEngine, LedgerEngine, PendingTxEngine, RefreshEngine};
use super::Engine;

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
    /// Seal the stake's plan at the request (`ARCHIVAL_BOND_POST_DELAY.md`
    /// BD-Q2, BD-Q3; `SINGLE_STAKE_ENTRY.md` SV-Q1): the actor draws the
    /// delay once, and the plan is sealed with no bytes and no funding
    /// outputs yet. The plan names the funding send it waits for
    /// (`funding_tx`); the P-scan finds that send's output and the plan's
    /// due counts from it. The post is assembled, proved and signed at its
    /// due block by [`Self::sign_bond_at_due`]; nothing is emitted here.
    pub(crate) async fn seal_bond_plan(
        self_arc: Arc<RwLock<Self>>,
        handle: PersonaHandle,
        ticket: PersistedBondTicket,
        posture: PlannedPosture,
        funding_tx: TxHash,
    ) -> Result<PCanonicalId, StakeEngineError> {
        let p_slot = handle.p_slot();

        // Brief read: clone the inputs the plan needs.
        let (daemon, stake, pending_gate, chain_tip) = {
            let g = self_arc.read().await;
            let stake = g
                .stake_handle()
                .ok_or_else(|| BondAssemblyError::build("plan", "no stake engine"))?;
            (
                g.daemon().clone(),
                stake,
                g.pending_gate.clone(),
                g.ledger.synced_height(),
            )
        };
        // A plan records the tip its funding was sent through; with
        // nothing scanned (a rescan under way) there is none yet.
        let funded_through = chain_tip.ok_or(BondAssemblyError::ReferenceResyncing {
            detail: "wallet has not scanned any block yet",
        })?;
        let store = pending_post_store_for_engine(self_arc.clone(), pending_gate);
        let persona = stake.persona_canonical_id(p_slot).await?;

        // One stake per persona. This early read is an optimistic fast-fail
        // only; the authoritative serialization is `seal_plan` under the
        // write lock, which refuses atomically by persona.
        let already = store
            .read(|block| block.has_live_post_for(&persona))
            .await
            .map_err(|e| BondAssemblyError::build("pending-post read", e))?;
        if already {
            return Err(BondAssemblyError::PendingPostExists.into());
        }

        // The request's count on the daemon-claimed clock: the due is never
        // before it (BD-Q2, elapsed time counts). A node that names its own
        // remedy is answered with that remedy.
        let requested_at = match daemon_claimed_tip(&daemon).await {
            Ok(tip) => tip,
            Err(error) => {
                return Err(match error.own_remedy() {
                    Some(fault) => StakeEngineError::Daemon(fault),
                    None => BondAssemblyError::build("daemon claimed tip", error).into(),
                });
            }
        };

        // The delay, drawn once (BD-Q2). A refused seal discards it with the
        // plan; an existing plan is never re-drawn.
        let draw = stake.plan_bond_post(handle, ticket).await?;

        let plan = PendingBondPlan {
            p_slot,
            persona,
            posture,
            draw,
            requested_at,
            funding_tx,
            funding_gindexes: Vec::new(),
            funded_through,
            wait: None,
            entry_gap: None,
        };
        let (admission, durability) = store
            .seal_reporting(
                |block| {
                    // Wallet-wide, under the seal lock. The read before the
                    // fill can go stale: another stake can persist its slot
                    // and reach this seal while this one was building
                    // (SV-Q1, one stake in flight).
                    if in_flight_refusal(block).is_some() {
                        return (false, SealAdmission::PersonaLive);
                    }
                    // The plan reserves no input yet, so the block's own
                    // generation is the basis: only the persona check binds.
                    let generation = block.generation();
                    let admission = block.seal_plan(plan, generation);
                    (admission == SealAdmission::Admit, admission)
                },
                move |block| block.remove_plan(&persona).is_some(),
            )
            .await
            .map_err(|e| match e {
                super::pscan::pending_store::SealError::NotSaved(cause) => {
                    BondAssemblyError::SealNotSaved(cause)
                }
                super::pscan::pending_store::SealError::Store(e) => {
                    BondAssemblyError::build("pending-plan seal", e)
                }
            })?;
        match admission {
            SealAdmission::Admit => {}
            SealAdmission::PersonaLive => return Err(BondAssemblyError::PendingPostExists.into()),
            SealAdmission::InputRaced | SealAdmission::Stale => {
                return Err(BondAssemblyError::InputRaced.into())
            }
        }
        // A plan whose save was not confirmed was removed under the seal's own
        // guard (`seal_reporting`); the stake answers with the save's own code
        // (Rick, 2026-11-19).
        super::dispatch_durability::require_confirmed(durability)
            .map_err(BondAssemblyError::SealNotSaved)?;

        Ok(persona)
    }

    /// The funding sweep at due ([`Engine::sign_bond_at_due`]): sealed
    /// funding records + reserved gindexes + floor/fee arithmetic (including
    /// the [`BondAssemblyError::BondFloorZero`] typed refusal) + the
    /// reference at `reference_height` (the canonical one for the
    /// daemon-claimed tip, BD-Q3) + [`sweep_funding_outputs`].
    #[allow(clippy::too_many_arguments)] // the sweep's full input surface
    pub(crate) async fn sweep_bond_funding(
        self_arc: Arc<RwLock<Self>>,
        store: &PendingPostStore<WalletFilePendingSealStore<S, D, L, E, R, P>>,
        curve_tree: &CurveTreeHandle,
        reference_height: BlockHeight,
        tip_hash_at: impl FnOnce(BlockHeight) -> Option<BlockHash>,
        p_slot: PSlot,
        holdings: &HoldingsDescriptor,
        estimates: super::fee_policy::ValidatedFeeEstimates,
        pruning_landed: &SpentRecordsDurablyPruned,
        own: &[GlobalOutputIndex],
    ) -> Result<BondFunding, BondAssemblyError> {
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
        // The stake's own reservation (its plan or never-sent post) is its to
        // spend at due; every other record's still excludes.
        let mut reserved = basis.reserved().clone();
        for g in own {
            reserved.remove(g);
        }
        let funding_records = basis
            .into_pscan()
            .map(|s| s.funding_outputs().to_vec())
            .unwrap_or_default();

        let floor = AtomicUnits::from_raw(bond_floor(
            holdings,
            shekyl_archival_retention::archival_params(),
        ));
        // Align with the wire builder / retention verifier: a zero floor is
        // structurally invalid holdings, not a sweep-to-empty success that
        // would later index an empty `paths` vector. Typed refusal before
        // any curve-tree work (rule 82).
        if floor == AtomicUnits::ZERO {
            return Err(BondAssemblyError::BondFloorZero);
        }
        // The bond post's consume-everything semantics (GF-4b structural
        // emptiness) forbid a silent subset, so the sweep refuses a pool past
        // the limit. The limit is how many funding spends fit beside this
        // post's vin at this depth.
        let funding_limit = bond_funding_limit(
            tree_depth,
            shekyl_wire::transaction::BondInputKind::JoinMarket,
            holdings,
        )
        .ok_or_else(|| {
            BondAssemblyError::build(
                "reference tree depth",
                "the reference tree has nothing to spend",
            )
        })?;
        let layers = shekyl_tx_weight::SpendLayers::new(tree_depth).ok_or_else(|| {
            BondAssemblyError::build(
                "reference tree depth",
                "the reference tree has nothing to spend",
            )
        })?;
        // The post pays the floor rate on its own weight (P-lane fee ruling,
        // 2026-11-23). It spends every eligible output, so the count is known
        // before the fee: count the eligible set, price that count at this
        // reference's depth, and sweep once for the floor and fee.
        let n_funding = eligible_funding_count(
            pruning_landed,
            &funding_records,
            p_slot,
            &reserved,
            reference_height,
            funding_limit,
        )?;
        let post = PLaneShape::new(
            PLaneLeg::bond_post(holdings)?,
            InputCount::clamped(n_funding),
            layers.as_proof(),
        )
        .price(estimates)
        // The caller minted a validated snapshot before the sweep, so a fee
        // error here is the product not fitting in `u64`.
        .map_err(|_| BondAssemblyError::AmountOverflow)?;
        let required = floor
            .checked_add(post.fee())
            .ok_or(BondAssemblyError::AmountOverflow)?;
        let selection = sweep_funding_outputs(
            pruning_landed,
            &funding_records,
            p_slot,
            &reserved,
            required,
            reference_height,
            funding_limit,
        )?;
        Ok(BondFunding {
            selection,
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
    > Engine<S, D, LocalLedger, E, super::LocalRefresh, P, WalletFile>
where
    Self: Send + Sync,
{
    /// End a stake's plan unfunded: nothing reached its persona, so nothing
    /// is drained and its slot retires (SV-Q2). A failed end leaves the plan
    /// for the dispatch driver, which judges a funding with no live send
    /// unfunded the same way.
    async fn end_unfunded(
        self_arc: &Arc<RwLock<Self>>,
        store: &PendingPostStore<
            WalletFilePendingSealStore<S, D, LocalLedger, E, super::LocalRefresh, P>,
        >,
        persona: &PCanonicalId,
    ) {
        // With nothing scanned (a rescan cleared the tip) the outcome has
        // no height to record; the plan stays for the dispatch driver,
        // which ends an unfunded plan the same way once the scan places a
        // block.
        let Some(at) = self_arc.read().await.ledger.synced_height() else {
            tracing::warn!(
                "staking: an unfunded plan is left for the dispatch driver; the wallet \
                 has not scanned a block yet"
            );
            return;
        };
        if let Err(end) = store
            .mutate(|block| {
                let ended = block.end_plan(persona, PlanEnding::Unfunded, at);
                (ended.is_some(), ())
            })
            .await
        {
            tracing::warn!(error = %end, "the unfunded stake's plan could not be ended now");
        }
    }

    /// Stake: fund the cursor persona and plan its bond, in one call
    /// (`SINGLE_STAKE_ENTRY.md` SV-Q1, SV-Q2; `ARCHIVAL_BOND_POST_DELAY.md`
    /// BD-Q2).
    ///
    /// The gates run before anything is durable: a stake in flight or an
    /// owed drain refuses, the slot must be the monotone cursor, the
    /// posture must be one a bond can post, `amount` must carry the
    /// cheapest bond and its fees at today's rate, and the fill
    /// (`WSS-Q4`) must complete. The funding is then built as one
    /// structured output to the cursor persona, carrying `amount` plus the
    /// system-drawn cover (GF-4b-2, `ARCHIVAL_COVER_DRAW.md` §8).
    ///
    /// The order is the crash story:
    ///
    /// 1. `persist_bond_record` (`bonded_slots[S]`) and the plan's seal,
    ///    which names the funding's transaction id. A failure here discards
    ///    the built funding and releases its inputs (W1).
    /// 2. The submit saves the funding's bytes in the send journal before
    ///    they leave. A crash after the seal and before that save leaves a
    ///    plan with no saved send, which ends unfunded at the next open.
    ///    The submit is bound to the id the plan names: a submit-time
    ///    re-anchor sends nothing until the plan has followed the new id
    ///    with a confirmed save, so the id the plan names is always the one
    ///    the journal holds, or one nothing was sent under.
    /// 3. A crash after the save resubmits the saved bytes at the next
    ///    open, with no seed needed (W2). A sent funding the daemon has not
    ///    answered for leaves the plan waiting for the scan (W3).
    ///
    /// A submit that is refused or never sent ends the plan unfunded: no
    /// drain is owed, and the slot retires. A new `stake` funds the next
    /// slot.
    ///
    /// Nothing is signed here. The dispatch driver signs the post at its
    /// due block ([`Self::sign_bond_at_due`]).
    ///
    /// # The posture is the caller's, and it is mandatory
    ///
    /// `posture` names the obligation this bond takes on
    /// ([`StakePosture`], `COMPLETETREE_ACTIVATION.md` D-3). There is no
    /// default: the entry used to hardcode `CompleteTree` ("genesis
    /// posture", the named PR-4c deviation), which made every staking
    /// wallet owe the whole corpus without anyone asking for it. That
    /// hardcode is deleted rather than re-anchored behind a default, so no
    /// code state exists in which an ordinary staker silently owes the
    /// corpus. The plan persists the posture (`PlannedPosture`) until the
    /// due block, where it becomes the post's holdings.
    ///
    /// This is the body of [`StakeFacade::stake`](super::stake_facade::StakeFacade::stake).
    /// [`Engine::stake`] is the façade
    /// constructor, so the entry cannot take that name.
    pub(crate) async fn stake_entry(
        self_arc: Arc<RwLock<Self>>,
        slot: u32,
        amount: AtomicUnits,
        posture: StakePosture,
    ) -> Result<StakeOutcome, StakeError> {
        let slot = PSlot::from_raw(slot);
        let (daemon, stake, curve_tree, pending_gate, cursor) = {
            let g = self_arc.read().await;
            let stake = match g.stake_handle() {
                Some(stake) => stake,
                // `staking_enabled` with no resident actor is exactly the
                // mid-session bond-watch recovery state — name the remedy
                // (reopen) rather than reporting an internal sequencing
                // fault over a healthy wallet.
                None if g.ledger.read().ledger.staking.staking_enabled => {
                    return Err(StakeError::RecoveredPendingReopen);
                }
                None => return Err(StakeError::NoStakeEngine),
            };
            let cursor = g
                .ledger
                .read()
                .ledger
                .staking
                .monotone_current_slot_from_record();
            (
                g.daemon().clone(),
                stake,
                g.curve_tree.clone(),
                g.pending_gate.clone(),
                cursor,
            )
        };
        // User work always wins (`ENGINE_CADENCE_DRIVER.md` §3): register
        // this user-initiated stake on the foreground gauge for its whole
        // build→seal→submit span, so the cadence driver's epoch-claim leg
        // yields rather than racing it to the funding set, and the dispatch
        // driver does not judge the plan's funding missing before the send.
        let _foreground = ForegroundSession::enter(UserPendingPost::Stake, &pending_gate);
        let store = pending_post_store_for_engine(self_arc.clone(), pending_gate);

        // A plan, a signed post, or an ended or stopped stake whose funds are
        // returning refuses (SV-Q6: a serving stake does not).
        let refusal = store
            .read(in_flight_refusal)
            .await
            .map_err(|e| StakeError::State(format!("pending read: {e}")))?;
        if let Some(refusal) = refusal {
            return Err(refusal);
        }
        if Self::stopped_drain_pending(&self_arc, &stake).await? {
            return Err(StakeError::EndedStakeReturning);
        }
        // A stake funds only the monotone cursor: a lower slot would
        // re-activate a rotated-past persona (the no-reuse privacy invariant
        // `persist_bond_record` maintains), a higher one would burn cursor
        // slots. The RPC computes exactly this value; the guard makes the
        // `pub` surface safe for embedders.
        if slot.index() != cursor {
            return Err(StakeError::WrongSlot {
                requested: slot.to_raw(),
                expected: cursor,
            });
        }

        // After the in-flight guard and before the fee estimate on purpose:
        // a wallet with a stake in flight should hear `BondInFlight`, not
        // "no shards available" (rule 82's misdiagnosis guard), and a
        // refused posture costs no daemon round trip.
        let planned = posture.planned()?;
        let holdings = planned_holdings(&planned)
            .map_err(|e| StakeError::State(format!("planned holdings: {e:?}")))?;

        let estimates = bond_fee_estimates(
            daemon
                .get_fee_estimates()
                .await
                .map_err(|e| StakeError::FeeEstimate(map_daemon_engine_fee_error(e)))?,
        )?;
        refuse_unbondable(&curve_tree, &holdings, estimates, amount).await?;

        // Fill at the request (WSS-Q4, WSS-Q15): the shards final now are in
        // the persona body store before anything durable is written, so a
        // wallet whose node cannot fill hears it here, W1-clean. The fill at
        // due adds the shards that close while the plan waits.
        Self::fill_complete_tree(self_arc.clone(), holdings)
            .await
            .map(drop)
            .map_err(StakeError::Fill)?;

        // The funding: one output to the cursor persona, `amount + cover`.
        let funded = funded_with_cover(amount)?;
        let handle = stake
            .mint_handle(slot)
            .await
            .map_err(|e| StakeError::Engine(engine_failure_detail(&e)))?;
        // The actor hands over the persona's payment keys (public only, taken
        // in-actor from the bundle — rule 36). A persona has no address: the
        // keys go to the transfer path as they are.
        let destination = stake
            .persona_payment_destination(handle)
            .await
            .map_err(|e| StakeError::Engine(engine_failure_detail(&e)))?;
        let request = stake_funding_request(destination, funded);
        let pending = self_arc
            .read()
            .await
            .build_pending_tx(&request)
            .await
            .map_err(StakeError::FundingBuild)?;
        let funding_tx = canonical_tx_id(&pending.tx_bytes);

        // W1: anything refused from here to the seal discards the funding.
        let discard = |self_arc: Arc<RwLock<Self>>, id| async move {
            if let Err(e) = self_arc.read().await.discard_pending_tx(id) {
                tracing::warn!(error = %e, "discarding an unsent stake funding failed");
            }
        };
        let ticket = {
            let g = self_arc.read().await;
            g.persist_bond_record(slot)
                .map_err(|e| StakeError::Persist(e.to_string()))
        };
        let ticket = match ticket {
            Ok(ticket) => ticket,
            Err(e) => {
                discard(self_arc.clone(), pending.id).await;
                return Err(e);
            }
        };
        // The scan reads bonded holds only. The record is durable now, so
        // the resident actor must tag the slot before the funding is sent
        // or this session never finds it (SV-Q6). A failed tag leaves the
        // record; the next open tags it from the ledger.
        if let Err(error) = stake.note_persisted_bond(slot).await {
            tracing::warn!(
                error = %error,
                "staking: the persisted persona was not marked bonded; its funding is found at the next open"
            );
        }
        let handle = match stake.mint_handle(slot).await {
            Ok(handle) => handle,
            Err(e) => {
                discard(self_arc.clone(), pending.id).await;
                return Err(StakeError::Engine(engine_failure_detail(&e)));
            }
        };
        let persona =
            match Self::seal_bond_plan(self_arc.clone(), handle, ticket, planned, funding_tx).await
            {
                Ok(persona) => persona,
                Err(e) => {
                    discard(self_arc.clone(), pending.id).await;
                    return Err(plan_seal_failure(e));
                }
            };

        // The plan names its funding by id, and the send must leave under
        // that id: a funding sent under another one is never found by the
        // scan, and the plan would end unfunded with the payment out. So the
        // submit is bound to the plan's id. A submit-time re-anchor re-proves
        // the funding under a new id; the bound submit then sends nothing,
        // the plan follows the new id with a confirmed save, and the submit
        // is made again bound to it. A crash at any point leaves the plan on
        // an id the wallet has not sent anything under yet, or on the one it
        // sent.
        let (submitted, bound) = match send_bound_funding(
            funding_tx,
            |bound| {
                let self_arc = self_arc.clone();
                async move {
                    self_arc
                        .read()
                        .await
                        .submit_pending_tx_bound(pending.id, pending.content_gen, bound)
                        .await
                }
            },
            |txid| follow_reanchored_funding(&store, &persona, txid),
        )
        .await
        {
            Ok(sent) => sent,
            Err(detail) => {
                discard(self_arc.clone(), pending.id).await;
                Self::end_unfunded(&self_arc, &store, &persona).await;
                return Err(StakeError::Persist(detail));
            }
        };
        match submitted {
            Ok(receipt) => Ok(StakeOutcome {
                p_slot: slot.to_raw(),
                funding_tx: receipt.hash(),
            }),
            // The daemon may have it: the send journal holds it until a
            // verdict, and the plan waits for the scan (W3).
            Err(e) if e.reservation_after() == ReservationAfterSubmit::InFlight => {
                tracing::warn!(error = %e, "stake funding sent without a verdict; the plan waits");
                Ok(StakeOutcome {
                    p_slot: slot.to_raw(),
                    funding_tx: bound,
                })
            }
            // Nothing reached the persona: release what is still held, and
            // end the plan unfunded (SV-Q2).
            Err(e) => {
                if e.reservation_after() == ReservationAfterSubmit::Held {
                    discard(self_arc.clone(), pending.id).await;
                }
                Self::end_unfunded(&self_arc, &store, &persona).await;
                Err(StakeError::FundingNotSent(e))
            }
        }
    }

    /// Whether a stopped persona's funds are still returning
    /// ([`stopped_drain_owed`]): the drain the stopped-release leg owes runs
    /// before a new funding. A stopped persona whose id cannot be read
    /// refuses rather than being taken as drained.
    async fn stopped_drain_pending(
        self_arc: &Arc<RwLock<Self>>,
        stake: &StakeEngineHandle,
    ) -> Result<bool, StakeError> {
        let (stopped, records) = {
            let g = self_arc.read().await;
            let stopped = g.ledger.stopped_slots();
            if stopped.is_empty() {
                return Ok(false);
            }
            (stopped, g.sealed_staking_records())
        };
        let (pscan, pending) =
            records.map_err(|e| StakeError::State(format!("staking records read: {e}")))?;
        let Some(pscan) = pscan else {
            return Ok(false);
        };
        let read = stake.read_canonical_ids(&stopped).await;
        if let Some((_, error)) = read.unread.first() {
            return Err(StakeError::Engine(engine_failure_detail(error)));
        }
        Ok(stopped_drain_owed(&read.ids, &pscan, pending.as_ref()))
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
