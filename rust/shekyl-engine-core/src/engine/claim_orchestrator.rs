// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Engine-side emission-claim orchestration (`EMISSION_CLAIM_BUILDER.md` §8
//! PR-3; CB-2's Engine half).
//!
//! The `StakeEngine`'s [`AssembleEmissionClaim`] handler is deliberately
//! operand-driven: it receives the claim source, the persona's two coins
//! and their membership paths as one sealed
//! [`ClaimOperands`](super::backing_set::ClaimOperands) — mintable only
//! through the designation-event seal (`backing_set.rs`), so the item-6
//! same-tip check fires at the mint, not in the handler. This module is the production preparer — the single pipeline
//! that gathers those operands from their authoritative sources and hands
//! them to the actor:
//!
//! 1. **Fetch** ([`fetch_vouched_claim_source`]) — the single-field `p_id`
//!    query (§7.2: the request shape is identical for every claimant),
//!    over a [`WalletChainReader`] **only** (the §7.4 transport pin: the
//!    wallet's daemon, re-bounded for the read). The marker keeps the
//!    plaintext view reader out. The earlier claim that the principal's
//!    session does not implement the marker is refuted (RT-W12): that
//!    session is the connection the read uses.
//! 2. **Anchor** ([`claim_reference_height`]) — the shared two-sided
//!    reference gate ([`two_sided_reference_height`], the same definition
//!    the transfer path's re-anchor consumes): anchor
//!    [`REF_ANCHOR_AGE`](shekyl_curve_tree::REF_ANCHOR_AGE) behind
//!    `min(chain tip, ingested tip)`, refuse a
//!    reference already past the re-anchor threshold.
//! 3. **Designate** ([`BackingSet::of_persona`] → `designate_pair`) — the
//!    persona's two coins (`MARKET_STAKE_ENTRY.md` SL-D13), the claimant
//!    slot's rung-1/rung-2 records only, anchored at the gather **tip**
//!    (`source.chain_height − 1`) and provable at the reference height.
//! 4. **Seal** ([`DesignatedPair::seal`](crate::engine::backing_set::DesignatedPair::seal))
//!    — consumes the designation and the source into the sealed
//!    [`ClaimInputs`](super::backing_set::ClaimInputs) witness; the item-6
//!    same-tip check fires here, once.
//! 5. **Assemble paths** ([`CurveTreeHandle::assemble_tx`]) — both membership
//!    paths against ONE reference snapshot, zipped into the witness
//!    ([`ClaimInputs::with_paths`](super::backing_set::ClaimInputs::with_paths),
//!    the sole `ClaimOperands` mint).
//! 6. **Hand off** ([`AssembleEmissionClaim`] to the stake actor) — signing
//!    stays inside the actor (CB-2); the reply is returned to the caller
//!    unbroadcast (CB-3: dispatch is the `claim_dispatch` seam, driven by
//!    the cadence epoch-claim leg — not this builder).
//!
//! ## Provability
//!
//! The designation anchor is the gather **tip** (the daemon reports
//! `chain_height`, a block count; the tip is `chain_height − 1`), but a
//! membership proof exists only for outputs already **drained into the
//! tree at the reference height** — which sits
//! [`REF_ANCHOR_AGE`](shekyl_curve_tree::REF_ANCHOR_AGE) blocks behind that
//! tip ([`select_reference_height`](shekyl_curve_tree::reference::select_reference_height)).
//! The pair is designated over every one of the persona's coins, and only
//! then checked to be in the tree at the reference
//! ([`in_tree_at_reference`](shekyl_curve_tree::in_tree_at_reference)):
//! a pair paid too recently refuses by name
//! ([`PersonaPairError::NotYetProvable`]),
//! the same drained-at-reference rule the transfer fixture pins
//! (`funded_ledger_and_tree`:
//! `owned_block + SPENDABLE_AGE <= synced - REF_ANCHOR_AGE`).
//!
//! ## The SP-R0 witness
//!
//! [`SpentRecordsDurablyPruned`]'s precondition is **discharged** (SP-R0
//! arm #1, 2026-07-18): `arm1_watch_pruning_live` is its sole production
//! constructor. The orchestrator still takes the witness by reference and
//! threads it to the designation — the type stays load-bearing (any future build
//! that conditions the watch/prune must confront it) — but it is **no longer
//! a compile block**: production-caller sequencing is the #332
//! staker-activation entry's responsibility. Tests mint via `for_test()`.

use std::collections::BTreeSet;

use super::backing_set::{BackingSet, ClaimFundingError, PersonaPairError};
use super::bond_assembly::SpentRecordsDurablyPruned;
use super::curve_tree_actor::{CurveTreeHandle, CurveTreeHandleError};
use super::daemon::synced_chain_facts::TimelineBreak;
use super::emission_budget::EMISSION_CLAIMS_SIZE_BUDGET;
use super::emission_claim::{
    derive_claimable_epochs, emission_input_len, hold_below_own_fee, size_claims,
    EmissionClaimError,
};
use super::emission_source::{fetch_vouched_claim_source, BondReading, EmissionSourceError};
use super::fee_policy::{FeeEstimatorError, ValidatedFeeEstimates};
use super::p_lane_fee::{p_lane_estimates, PLaneLeg, PLaneShape};
use super::prpc::WalletChainReader;
use super::signing_assembly::{membership_path_from, tree_context_from};
use super::stake_engine::{AssembleEmissionClaim, AssembledEmissionClaim, StakeEngineError};
use super::traits::FeeEstimates;
use super::tx_fee_model::InputCount;
use shekyl_archival_retention::persona_shape::PERSONA_SPENDS;
use shekyl_curve_generators::SpendLayers;
use shekyl_curve_tree::{
    should_reanchor, two_sided_reference_height, AssembleInput, BlockHash, CurveTreeRoot,
    ReferenceBlock, TwoSidedRefusal, WidePath,
};
use shekyl_engine_state::pscan_state::PFundingOutputRecord;
use shekyl_engine_state::SpendHorizon;
use shekyl_types::{BlockCount, BlockHeight, ChainCount, GlobalOutputIndex, PCanonicalId, PSlot};

/// Why the claim pipeline refused before (or at) the actor hand-off. Every
/// arm is caller-recoverable state, not a defect: refetch/resync/refund and
/// retry per the arm's docs.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ClaimOrchestrationError {
    /// The claim-source fetch or decode refused (transport, non-OK status,
    /// or a malformed reply — the untrusted-boundary refusals).
    #[error("claim-source fetch failed: {0}")]
    Source(#[from] EmissionSourceError),
    /// A curve-tree handle call failed (client refusal, or a stopped actor,
    /// which is terminal for the session).
    #[error("curve tree unavailable or refused: {0:?}")]
    Tree(CurveTreeHandleError),
    /// No submittable reference can be anchored right now (chain too short,
    /// tree not yet ingesting, or the tree too far behind the daemon tip).
    /// Resync and retry; assembling against a stale reference would produce
    /// a proof the daemon rejects.
    #[error("no submittable reference can be anchored: {detail}")]
    ReferenceUnanchorable { detail: &'static str },
    /// The ledger has no block hash at the reference height — the wallet's
    /// header window does not cover the anchor yet. Resync and retry.
    #[error("no block hash at reference height {height}")]
    MissingBlockHash { height: u64 },
    /// The persona's two coins could not be designated (none yet, one in
    /// flight, not two, or not yet provable — see [`PersonaPairError`]'s
    /// arms).
    #[error(transparent)]
    Pair(#[from] PersonaPairError),
    /// The designation-event seal refused to mint (a stale anchor or a
    /// path-count mismatch — see [`ClaimFundingError`]'s arms).
    #[error(transparent)]
    Funding(#[from] ClaimFundingError),
    /// The actor refused or failed the assembly itself.
    #[error(transparent)]
    Stake(#[from] StakeEngineError),
    /// The claim could not be priced on its own weight: the fee snapshot
    /// was refused, or the fee does not fit. Nothing was proved or sealed.
    #[error("the claim's fee: {0}")]
    Fee(FeeEstimatorError),
    /// The claim's shape refused before any path was assembled: nothing
    /// claimable, a source the derivation will not encode, a size bound,
    /// or a reward that does not cover the claim's own fee.
    #[error(transparent)]
    Shape(EmissionClaimError),
    /// The daemon reports it is still synchronizing (`WSS-Q14`), so the
    /// record it would answer with is not a settled view of the chain.
    ///
    /// `R-B`: while the daemon reports syncing the answer is **unknown** — do
    /// not erase, post or sign. A claim assembled here would be signed against
    /// a gather tip the network has not agreed to, so the lane declines and
    /// retries on its cadence. Distinct from [`Self::ReferenceUnanchorable`],
    /// which is about the *tree* lagging the daemon; this is the daemon
    /// lagging the network, the axis `WSS-25` found nothing was measuring.
    #[error(
        "the daemon's chain facts cannot be vouched for ({0:?}); no claim can be assembled yet"
    )]
    Unvouchable(TimelineBreak),
}

/// The read-side operands of one claim assembly, borrowed from their owners
/// (the engine's actors, the persisted P-scan state, the live reservation
/// set). Bundled so the pipeline's signature names the flow's inputs once.
pub(crate) struct ClaimAssemblyContext<'a> {
    /// The stake actor — assembly and signing stay inside it (CB-2).
    pub stake: &'a kameo::actor::ActorRef<super::stake_engine::StakeEngine>,
    /// The curve-tree actor — reference root and membership paths.
    pub tree: &'a CurveTreeHandle,
    /// SP-R0 sequencing witness, threaded to the designation (see module
    /// docs).
    pub pruning_landed: &'a SpentRecordsDurablyPruned,
    /// The persona's persisted funding records (`PScanState::funding_outputs`).
    pub funding_records: &'a [PFundingOutputRecord],
    /// Live gindex reservations (outputs already committed to in-flight txs).
    pub reserved: &'a BTreeSet<GlobalOutputIndex>,
    /// The claimant persona's canonical id — the fetch's single query field.
    pub p_canonical_id: PCanonicalId,
    /// The session's reorg depth (`WalletFile::effective_max_reorg_depth`):
    /// the pair is spent only once its block is that deep, and in the
    /// reference's tree.
    pub reorg_depth: BlockCount,
}

/// The gather tip and the claim's curve-tree reference height, or a refusal
/// when none is submittable — [`ChainCount::tip`] over the daemon-reported
/// count, then the shared two-sided gate ([`two_sided_reference_height`]:
/// the one definition the transfer path's re-anchor also consumes, §3b F-C)
/// against the tree's ingested tip. Returned as a pair so the designation
/// anchor (the tip) and the reference anchor come from one derivation.
fn claim_reference_height(
    chain_height: ChainCount,
    ingested_tip: Option<BlockHeight>,
) -> Result<(BlockHeight, BlockHeight), ClaimOrchestrationError> {
    let tip = chain_height
        .tip()
        .ok_or(ClaimOrchestrationError::ReferenceUnanchorable {
            detail: "daemon reports an empty chain",
        })?;
    let ingested = ingested_tip.ok_or(ClaimOrchestrationError::ReferenceUnanchorable {
        detail: "curve tree has not ingested any block yet",
    })?;
    let reference_height = two_sided_reference_height(tip, ingested).map_err(|refusal| {
        ClaimOrchestrationError::ReferenceUnanchorable {
            detail: match refusal {
                TwoSidedRefusal::ChainTooShort => "chain too short to anchor a reference",
                TwoSidedRefusal::TreeTooFarBehind => {
                    "tree too far behind the daemon tip to anchor a submittable reference"
                }
            },
        }
    })?;
    Ok((tip, reference_height))
}

/// Run the full claim pipeline (module docs, steps 1–6) and return the
/// actor's reply — the signed, wire-encoded claim plus its public facts —
/// **unbroadcast** (CB-3).
///
/// The claim pays the `P`-lane fee on its own weight (ruled 2026-11-23 and
/// 2026-12-16; `ENGINE_CADENCE_DRIVER.md` §4), from its mint
/// (`MARKET_STAKE_ENTRY.md` SL-D13). The kept epochs and the emission input
/// they complete into are known before any membership path is assembled,
/// and the spends are always the persona's two coins. The value gate reads
/// the claim's own fee, so a claim whose reward does not exceed it is
/// refused ([`EmissionClaimError::ValueDeferred`]) before any path is
/// assembled. The stake engine prices the same shape and refuses a built
/// weight that is not the prediction
/// ([`EmissionClaimError::WeightMispredicted`]).
///
/// `block_hash_at` resolves the reference-height block hash from the caller's
/// ledger (the orchestrator has no ledger access of its own; the engine owns
/// the header window). `p_slot` names the claiming persona and the
/// designation's record filter; the stake engine checks it is held when the
/// assembly arrives.
///
/// [`EmissionClaimError::ValueDeferred`]: super::emission_claim::EmissionClaimError::ValueDeferred
/// [`EmissionClaimError::WeightMispredicted`]: super::emission_claim::EmissionClaimError::WeightMispredicted
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "legacy staking: the owner replaced it")
)]
pub(crate) async fn orchestrate_emission_claim<R: WalletChainReader>(
    rpc: &R,
    p_slot: PSlot,
    ctx: ClaimAssemblyContext<'_>,
    estimates: FeeEstimates,
    block_hash_at: impl Fn(BlockHeight) -> Option<BlockHash>,
) -> Result<OrchestratedClaim, ClaimOrchestrationError> {
    let estimates = p_lane_estimates(estimates).map_err(ClaimOrchestrationError::Fee)?;
    let anchored = anchor_claim(
        rpc,
        &ctx,
        p_slot,
        Anchor::Derived(&block_hash_at),
        &mut None,
    )
    .await?;
    let assembled = build_claim(&anchored, p_slot, &ctx, estimates).await?;
    Ok(OrchestratedClaim {
        assembled,
        reference_height: anchored.reference.height,
    })
}

/// [`orchestrate_emission_claim`] against the reference block the claim's
/// round was handed (`STAKE_LIFECYCLE.md` `D4`), in place of one it chooses.
///
/// The round's reference is used only if the two-sided gate over the
/// fetched source's gather tip admits it: at or below the reference that
/// gate would choose, and not past the re-anchor threshold. Otherwise the
/// claim refuses [`ClaimOrchestrationError::ReferenceUnanchorable`] and
/// nothing is proved; the next tick starts a round with a newer reference.
///
/// `read` is set to the persona's bond record as the claim read it, when
/// it read one it may act on, whatever the claim then comes to: the
/// stake lifecycle's owner judges a zero bond from it (§6.0).
pub(crate) async fn claim_at_reference<R: WalletChainReader>(
    rpc: &R,
    p_slot: PSlot,
    ctx: ClaimAssemblyContext<'_>,
    estimates: FeeEstimates,
    reference: (BlockHeight, BlockHash),
    read: &mut Option<BondReading>,
) -> Result<OrchestratedClaim, ClaimOrchestrationError> {
    let estimates = p_lane_estimates(estimates).map_err(ClaimOrchestrationError::Fee)?;
    let anchored = anchor_claim(
        rpc,
        &ctx,
        p_slot,
        Anchor::<fn(BlockHeight) -> Option<BlockHash>>::Given(reference),
        read,
    )
    .await?;
    let assembled = build_claim(&anchored, p_slot, &ctx, estimates).await?;
    Ok(OrchestratedClaim {
        assembled,
        reference_height: anchored.reference.height,
    })
}

/// Where a claim's reference block comes from.
enum Anchor<'f, F> {
    /// Chosen by the two-sided gate over the gather tip and the tree's
    /// ingested tip; its hash from the caller's ledger.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    Derived(&'f F),
    /// Handed to the claim's round (`D4`): its height and hash.
    Given((BlockHeight, BlockHash)),
}

impl<F: Fn(BlockHeight) -> Option<BlockHash>> Anchor<'_, F> {
    /// The reference height, at a gather tip whose two-sided gate chose
    /// `gated`. A handed reference above `gated`, or past the re-anchor
    /// threshold at `gather_tip`, is not submittable there.
    fn height(
        &self,
        gather_tip: BlockHeight,
        gated: BlockHeight,
    ) -> Result<BlockHeight, ClaimOrchestrationError> {
        match self {
            Self::Derived(_) => Ok(gated),
            Self::Given((height, _)) => {
                if *height > gated || should_reanchor(gather_tip, *height) {
                    return Err(ClaimOrchestrationError::ReferenceUnanchorable {
                        detail:
                            "the round's reference is not submittable at the claim's gather tip",
                    });
                }
                Ok(*height)
            }
        }
    }

    /// The hash of the block at `height`, the height [`Self::height`] chose.
    fn hash(&self, height: BlockHeight) -> Result<BlockHash, ClaimOrchestrationError> {
        match self {
            Self::Derived(block_hash_at) => {
                block_hash_at(height).ok_or(ClaimOrchestrationError::MissingBlockHash {
                    height: height.to_raw(),
                })
            }
            Self::Given((_, hash)) => Ok(*hash),
        }
    }
}

/// What a claim is built on, read once per request: the vouched source, its
/// gather tip, the reference every path is proved against, and its proof
/// layers.
struct AnchoredClaim {
    source: super::emission_source::EmissionClaimSource,
    gather_tip: BlockHeight,
    reference: ReferenceBlock,
    layers: SpendLayers,
}

/// Steps 1–2 and the reference snapshot of step 5: fetch the vouched claim
/// source, anchor the gather tip and the reference height, and read the
/// reference's root, depth and block hash.
async fn anchor_claim<R: WalletChainReader, F: Fn(BlockHeight) -> Option<BlockHash>>(
    rpc: &R,
    ctx: &ClaimAssemblyContext<'_>,
    p_slot: PSlot,
    anchor: Anchor<'_, F>,
    read: &mut Option<BondReading>,
) -> Result<AnchoredClaim, ClaimOrchestrationError> {
    // 1+2a. Fetch the claim source (single-field query over the wallet's
    //    daemon, re-bounded for the read. The `WalletChainReader` bound is
    //    the §7.4 pin: it keeps the plaintext view reader out. Decode
    //    enforces the settled/height invariant at the untrusted boundary.)
    //    and read the tree's ingested tip — two
    //    independent awaits, joined.
    //    The sync witness rides the same join: `R-B` forbids signing on an
    //    unsynchronized view, and the claim is signed inside the stake actor
    //    further down, so the refusal has to happen before assembly rather
    //    than at dispatch. Unlike the release gate, the witness does **not**
    //    supply this lane's clock — the record's own `chain_height` is the
    //    gather tip the handler's same-tip check compares against, so
    //    substituting the witness's tip would break that invariant. Its role
    //    here is narrower and worth naming: may this lane act at all.
    //    The two RPCs are ordered inside `fetch_vouched_claim_source` —
    //    witness first, awaited, then the record — so a record height below
    //    the witness is a rollback rather than a race. They are NOT joined
    //    with each other: joining them destroys that ordering while reading
    //    as though it had been kept, which is the defect this replaced. The
    //    join that remains is against the *tree* read, which is local and
    //    independent, so the ordering that matters is untouched.
    let (vouched, ingested) = tokio::join!(
        fetch_vouched_claim_source(rpc, ctx.p_canonical_id.as_bytes()),
        ctx.tree.ingested_tip_height()
    );
    let vouched = vouched?;
    // The record as read, before anything below can refuse: a persona with
    // nothing to claim is still a reading of its bond.
    *read = vouched.bond_reading();
    let ingested = ingested.map_err(ClaimOrchestrationError::Tree)?;
    // This lane SIGNS against the record's own gather tip further down, so
    // it needs the record to be actionable, not merely the daemon to have
    // been synced at some moment. `actionable` refuses a rolled-back read
    // for that reason: no choice of clock repairs contents drawn from a
    // view the chain has abandoned.
    vouched
        .actionable()
        .map_err(ClaimOrchestrationError::Unvouchable)?;
    let source = vouched.into_source();

    // 2, asked before anything the claim would need. A persona with no
    // settled epoch to claim is idle, whatever else it lacks: one whose bond
    // just posted has no output to back a claim, and refusing it for that
    // told a new staker that epochs were unclaimed before any had settled.
    // The build derives the set again from the same source.
    derive_claimable_epochs(&source).map_err(ClaimOrchestrationError::Shape)?;

    // 2b. Anchor: the gather tip ([`ChainCount::tip`] — typed, so the count
    //    cannot be laundered into a height) and the reference height (the
    //    shared two-sided gate over gather tip × ingested tip), from one
    //    derivation.
    let (gather_tip, gated) = claim_reference_height(source.chain_height, ingested)?;
    let reference_height = anchor.height(gather_tip, gated)?;

    // 3, refused early. A persona without its two coins is refused here,
    // before any tree or ledger read; each build designates its own (the
    // designation moves into the build's seal).
    BackingSet::of_persona(
        ctx.funding_records,
        p_slot,
        SpendHorizon::anchored(gather_tip, reference_height, ctx.reorg_depth),
    )
    .designate_pair(ctx.pruning_landed, ctx.reserved)?;

    // 5 (the snapshot). One reference, every membership path against it;
    // its depth prices the claim.
    let (curve_tree_root, depth) = ctx
        .tree
        .reference_root_and_depth(reference_height)
        .await
        .map_err(ClaimOrchestrationError::Tree)?;
    let block_hash = anchor.hash(reference_height)?;
    Ok(AnchoredClaim {
        source,
        gather_tip,
        reference: ReferenceBlock {
            height: reference_height,
            curve_tree_root: CurveTreeRoot::from_bytes(curve_tree_root),
            block_hash,
        },
        layers: SpendLayers::new(depth).ok_or(ClaimOrchestrationError::ReferenceUnanchorable {
            detail: "the reference tree has nothing to spend",
        })?,
    })
}

/// Steps 3–6: designate the persona's two coins, size the claim, price
/// its own fee from that shape, assemble both membership paths, and hand
/// the sealed operands to the actor.
async fn build_claim(
    anchored: &AnchoredClaim,
    p_slot: PSlot,
    ctx: &ClaimAssemblyContext<'_>,
    estimates: ValidatedFeeEstimates,
) -> Result<AssembledEmissionClaim, ClaimOrchestrationError> {
    // 3. Designate the pair — the claimant slot's coins only, anchored at
    //    the gather tip, provable at the reference — so the handler's
    //    same-tip operand holds by construction (`backing_set.rs` stores
    //    ONE height).
    let pair = BackingSet::of_persona(
        ctx.funding_records,
        p_slot,
        SpendHorizon::anchored(
            anchored.gather_tip,
            anchored.reference.height,
            ctx.reorg_depth,
        ),
    )
    .designate_pair(ctx.pruning_landed, ctx.reserved)?;

    // The claim's shape, before any path exists. The emission input's length
    // and the mint come from the kept epochs; the spends are the pair.
    let layers = anchored.layers.as_proof();
    let derived =
        derive_claimable_epochs(&anchored.source).map_err(ClaimOrchestrationError::Shape)?;
    let claims = size_claims(&derived, EMISSION_CLAIMS_SIZE_BUDGET)
        .map_err(ClaimOrchestrationError::Shape)?;
    let input_len = emission_input_len(&claims, layers).map_err(ClaimOrchestrationError::Shape)?;
    let fee = PLaneShape::new(
        PLaneLeg::Claim {
            emission_len: input_len,
            total_reward: claims.total_reward,
        },
        InputCount::clamped(PERSONA_SPENDS),
        layers,
    )
    .price(estimates)
    .map_err(ClaimOrchestrationError::Fee)?
    .fee();
    // The value gate before any path assembly. The actor runs it again on
    // the shape it derives, so a direct message cannot skip it.
    hold_below_own_fee(&derived, &claims, fee.to_raw()).map_err(ClaimOrchestrationError::Shape)?;

    // 4. The designation-event seal's mint: the source and the pair move
    //    into the [`ClaimInputs`] witness together, and the item-6
    //    same-tip check fires here, once.
    let inputs = pair.seal(anchored.source.clone())?;

    // 5. Both membership paths against the one reference.
    let assemble_inputs: Vec<AssembleInput> = inputs
        .path_records()
        .map(crate::engine::ownership::p_assemble_input)
        .collect();
    let paths = ctx
        .tree
        .assemble_tx(anchored.reference, assemble_inputs)
        .await
        .map_err(ClaimOrchestrationError::Tree)?;

    // Field-copy across the curve-tree → tx-builder boundary. The batch is
    // to one tree by construction (R-26), so the message takes the batch's;
    // the path↔record pairing itself is the seal's — `with_paths` counts and
    // zips in the mint's own order, refusing a mismatch loudly.
    let tree_ctx = tree_context_from(&paths.tree());
    // The operands copy each path; the batch stays for
    // [`super::signing_assembly::map_path_fault`] if the sign fails, and for
    // the cause-blind backing check's log.
    let membership_paths: Vec<WidePath> = paths
        .paths()
        .map(|(_, path)| membership_path_from(path))
        .collect();
    let operands = inputs.with_paths(membership_paths)?;

    // 6. Hand the sealed operands to the actor (CB-2: derivation, proving,
    //    and signing stay inside it) and return the reply unbroadcast.
    ctx.stake
        .ask(AssembleEmissionClaim {
            p_slot,
            operands,
            tree_ctx,
            estimates,
        })
        .await
        .map_err(super::stake_engine::collapse_send_error)
        .map_err(|e| -> ClaimOrchestrationError {
            if matches!(
                &e,
                super::stake_engine::StakeEngineError::EmissionClaim(
                    super::emission_claim::EmissionClaimError::SelfCheckFailed
                )
            ) {
                super::signing_assembly::log_backing_path_fault(&paths);
                return ClaimOrchestrationError::from(e);
            }
            let sign_fault = e.sign_fault();
            super::signing_assembly::map_path_fault(
                ClaimOrchestrationError::from(e),
                sign_fault,
                &paths,
                |fault| ClaimOrchestrationError::Tree(CurveTreeHandleError::Client(fault)),
            )
        })
}

/// What [`orchestrate_emission_claim`] returns: the actor's unbroadcast reply
/// and the reference height every membership path in it was proved against.
/// The seam seals that height on the pending record, whose end date it sets
/// (`WALLET_RPC_STAKING_OUTCOMES.md` WR-Q3). It is the backing path's
/// reference, and its other coin's.
#[derive(Debug)]
pub(crate) struct OrchestratedClaim {
    /// The actor's assembled, unbroadcast reply.
    pub assembled: AssembledEmissionClaim,
    /// The FCMP++ reference height of every membership path in the claim.
    pub reference_height: BlockHeight,
}

#[cfg(test)]
#[path = "claim_orchestrator_tests.rs"]
mod tests;
