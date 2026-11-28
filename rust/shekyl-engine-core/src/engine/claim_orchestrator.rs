// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Engine-side emission-claim orchestration (`EMISSION_CLAIM_BUILDER.md` §8
//! PR-3; CB-2's Engine half).
//!
//! The `StakeEngine`'s [`AssembleEmissionClaim`] handler is deliberately
//! operand-driven: it receives the claim source, the designated backing, the
//! swept fee inputs, and the assembled membership paths as one sealed
//! [`ClaimOperands`](super::backing_set::ClaimOperands) — mintable only
//! through the designation-event seal (`backing_set.rs`), so the item-6
//! same-tip check and the Q11 exclusion fire at the mint, not in the
//! handler. This module is the production preparer — the single pipeline
//! that gathers those operands from their authoritative sources and hands
//! them to the actor:
//!
//! 1. **Fetch** ([`fetch_vouched_claim_source`]) — the single-field `p_id`
//!    query (§7.2: the request shape is identical for every claimant),
//!    over a [`WalletChainReader`] **only** (the §7.4 transport pin,
//!    structural: the principal's daemon session does not implement the
//!    marker, so a claim fetch on the principal's network identity is a
//!    compile error).
//! 2. **Anchor** ([`claim_reference_height`]) — the shared two-sided
//!    reference gate ([`two_sided_reference_height`], the same definition
//!    the transfer path's re-anchor consumes): anchor
//!    [`REF_ANCHOR_AGE`](shekyl_curve_tree::REF_ANCHOR_AGE) behind
//!    `min(chain tip, ingested tip)`, refuse a
//!    reference already past the re-anchor threshold.
//! 3. **Designate** ([`BackingSet::from_spendable`] → `designate_backing`) —
//!    the sole backing exit, the claimant slot's records only, anchored at
//!    the gather **tip** (`source.chain_height − 1`) so the handler's
//!    same-tip check holds by construction.
//! 4. **Fee-sweep** ([`DesignatedBacking::fee_sweep`](crate::engine::backing_set::DesignatedBacking::fee_sweep)) — the Q11-excluding
//!    sole fee entry, over the same provable record set; consumes the
//!    designation and the source into the sealed
//!    [`SweptFeeInputs`](super::backing_set::SweptFeeInputs) witness.
//! 5. **Assemble paths** ([`CurveTreeHandle::assemble_tx`]) — every membership
//!    path (backing + fees) against ONE reference snapshot, zipped into the
//!    witness ([`SweptFeeInputs::with_paths`](super::backing_set::SweptFeeInputs::with_paths),
//!    the sole `ClaimOperands` mint).
//! 6. **Hand off** ([`StakeEngineHandle::assemble_emission_claim`]) — signing
//!    stays inside the actor (CB-2); the reply is returned to the caller
//!    unbroadcast (CB-3: dispatch is the `claim_dispatch` seam, driven by
//!    the cadence epoch-claim leg — not this builder).
//!
//! ## Provability pre-filter
//!
//! The designation/sweep spendability anchor is the gather **tip** (the
//! daemon reports `chain_height`, a block count; the tip is
//! `chain_height − 1`), but a membership proof exists only for outputs
//! already **drained into the tree at the reference height** — which sits
//! [`REF_ANCHOR_AGE`](shekyl_curve_tree::REF_ANCHOR_AGE) blocks behind that
//! tip ([`select_reference_height`](shekyl_curve_tree::reference::select_reference_height)). Records not yet in the tree at the
//! reference ([`in_tree_at_reference`](shekyl_curve_tree::in_tree_at_reference)
//! is false: `spendable_height >= reference_height`) are spendable
//! but not yet provable — selecting one would assemble a claim the daemon
//! rejects. The pipeline therefore pre-filters the record set to the provable
//! subset before designation and sweep, the same drained-at-reference rule
//! the transfer fixture pins (`funded_ledger_and_tree`:
//! `owned_block + SPENDABLE_AGE <= synced - REF_ANCHOR_AGE`).
//!
//! ## The SP-R0 witness
//!
//! [`SpentRecordsDurablyPruned`]'s precondition is **discharged** (SP-R0
//! arm #1, 2026-07-18): `arm1_watch_pruning_live` is its sole production
//! constructor. The orchestrator still takes the witness by reference and
//! threads it to the sweep — the type stays load-bearing (any future build
//! that conditions the watch/prune must confront it) — but it is **no longer
//! a compile block**: production-caller sequencing is the #332
//! staker-activation entry's responsibility. Tests mint via `for_test()`.

use std::collections::BTreeSet;

use shekyl_curve_tree::{
    two_sided_reference_height, AssembleInput, BlockHash, CurveTreeRoot, ReferenceBlock,
    TwoSidedRefusal,
};
use shekyl_engine_state::pscan_state::{BondPostRecord, PFundingOutputRecord};
#[cfg(test)]
use shekyl_types::BlockCount;
use shekyl_types::{BlockHeight, ChainCount, GlobalOutputIndex, PCanonicalId, PSlot};
use shekyl_units::AtomicUnits;

use super::backing_set::{BackingSet, ClaimFundingError, InsufficientBacking, MembershipPath};
use super::bond_assembly::SpentRecordsDurablyPruned;
use super::bond_orchestrator::{p_lane_fee_from_build, p_lane_spend_fee, MEASURED_FEE_BUILDS};
use super::curve_tree_actor::{CurveTreeHandle, CurveTreeHandleError};
use super::daemon::synced_chain_facts::TimelineBreak;
use super::emission_source::{fetch_vouched_claim_source, EmissionSourceError};
use super::fee_policy::FeeEstimatorError;
use super::output_selector::selection_layers;
use super::prpc::WalletChainReader;
use super::signing_assembly::{leaf_entry_from_chunk, tree_context_from};
use super::stake_engine::{
    AssembleEmissionClaim, AssembledEmissionClaim, PersonaHandle, StakeEngineError,
    StakeEngineHandle,
};
use super::traits::FeeEstimates;
use super::tx_fee_model::{InputCount, OutputCount};
use shekyl_curve_generators::SpendLayers;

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
    /// No backing-eligible output exists at the gather tip.
    #[error(transparent)]
    NoBackingEligible(#[from] InsufficientBacking),
    /// The designation-event seal refused to mint (a stale anchor, no fee
    /// input at all, a genuine shortfall, or a path-count mismatch — see
    /// [`ClaimFundingError`]'s arms).
    #[error(transparent)]
    Funding(#[from] ClaimFundingError),
    /// The actor refused or failed the assembly itself.
    #[error(transparent)]
    Stake(#[from] StakeEngineError),
    /// The claim could not be priced on its own weight: the fee snapshot
    /// was refused, the fee does not fit, or the fee did not settle within
    /// [`MEASURED_FEE_BUILDS`] builds. Nothing was sealed.
    #[error("the claim's fee: {0}")]
    Fee(FeeEstimatorError),
    /// The OS's random source failed while drawing the claim's transaction
    /// key; nothing was assembled.
    #[error(transparent)]
    Randomness(#[from] shekyl_crypto_pq::tx_key::RandomnessUnavailable),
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
    pub stake: &'a StakeEngineHandle,
    /// The curve-tree actor — reference root and membership paths.
    pub tree: &'a CurveTreeHandle,
    /// SP-R0 sequencing witness, threaded to the sweep (see module docs).
    pub pruning_landed: &'a SpentRecordsDurablyPruned,
    /// The persona's persisted funding records (`PScanState::funding_outputs`).
    pub funding_records: &'a [PFundingOutputRecord],
    /// The persona's confirmed bond-post matches
    /// (`PScanState::bond_post_matches`) — the last-sweep-height source.
    pub bond_posts: &'a [BondPostRecord],
    /// Live gindex reservations (outputs already committed to in-flight txs).
    pub reserved: &'a BTreeSet<GlobalOutputIndex>,
    /// The claimant persona's canonical id — the fetch's single query field
    /// and the bond-post ownership filter.
    pub p_canonical_id: PCanonicalId,
}

/// The last **confirmed** sweep height for `persona`: the highest bond-post
/// match carrying its canonical id, or height 0 when none is recorded (a
/// persona that never posted sweeps from genesis). Feeds
/// [`BackingSet::from_spendable`]'s legal-tranche boundary.
fn last_confirmed_sweep_height(posts: &[BondPostRecord], persona: &PCanonicalId) -> BlockHeight {
    posts
        .iter()
        .filter(|p| p.p_canonical_id == *persona)
        .map(|p| p.height)
        .max()
        .unwrap_or(BlockHeight::from_raw(0))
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

/// The provability pre-filter (module docs): the subset of `records` already
/// drained into the curve tree at `reference_height`, by the tree's drain
/// rule ([`in_tree_at_reference`](shekyl_curve_tree::in_tree_at_reference):
/// a record maturing at the reference height itself is not in it yet).
/// Borrows: the designation and the sweep clone only what they select.
fn provable_records(
    records: &[PFundingOutputRecord],
    reference_height: BlockHeight,
) -> Vec<&PFundingOutputRecord> {
    records
        .iter()
        .filter(|r| shekyl_curve_tree::in_tree_at_reference(r.spendable_height, reference_height))
        .collect()
}

/// Run the full claim pipeline (module docs, steps 1–6) and return the
/// actor's reply — the signed, wire-encoded claim plus its public facts —
/// **unbroadcast** (CB-3).
///
/// The claim pays the `P`-lane floor rate on its own weight (the P-lane fee
/// ruling, 2026-11-23; `ENGINE_CADENCE_DRIVER.md` §4, 2026-11-28). Its fee
/// sweep takes every eligible output and its size bound keeps the same
/// epochs at any fee, so only the fee varint moves the weight: the claim is
/// built at a fee below its own (a one-input spend of its outputs with no
/// emission input), its weight read from the build
/// ([`p_lane_fee_from_build`]), and built again at that fee, which settles.
/// The value gate runs at each build's fee, so a claim whose reward does not
/// cover its own fee is refused ([`EmissionClaimError::ValueDeferred`]),
/// never sealed.
///
/// `block_hash_at` resolves the reference-height block hash from the caller's
/// ledger (the orchestrator has no ledger access of its own; the engine owns
/// the header window). `handle` is the operation-scoped slot capability; its
/// slot also names the sweep's record filter.
///
/// [`EmissionClaimError::ValueDeferred`]: super::emission_claim::EmissionClaimError::ValueDeferred
pub(crate) async fn orchestrate_emission_claim<R: WalletChainReader>(
    rpc: &R,
    handle: PersonaHandle,
    ctx: ClaimAssemblyContext<'_>,
    estimates: FeeEstimates,
    block_hash_at: impl Fn(BlockHeight) -> Option<BlockHash>,
) -> Result<OrchestratedClaim, ClaimOrchestrationError> {
    let p_slot = handle.p_slot();
    let anchored = anchor_claim(rpc, &ctx, p_slot, &block_hash_at).await?;
    let mut fee = p_lane_spend_fee(
        estimates,
        InputCount::clamped(1),
        OutputCount::clamped(CLAIM_OUTPUTS),
        anchored.layers.as_proof(),
    )
    .map_err(ClaimOrchestrationError::Fee)?;
    let mut handle = Some(handle);
    for _ in 0..MEASURED_FEE_BUILDS {
        let handle = match handle.take() {
            Some(handle) => handle,
            None => ctx.stake.mint_handle(p_slot).await?,
        };
        let assembled = build_claim(&anchored, handle, &ctx, fee, fee.to_raw()).await?;
        let built_fee = fee;
        fee = p_lane_fee_from_build(estimates, assembled.bound_tx.bytes(), built_fee)
            .map_err(ClaimOrchestrationError::Fee)?;
        if fee == built_fee {
            return Ok(OrchestratedClaim {
                assembled,
                reference_height: anchored.reference.height,
            });
        }
    }
    Err(ClaimOrchestrationError::Fee(
        FeeEstimatorError::DaemonResponseInvalid {
            reason: "the claim's fee did not settle on its own weight",
        },
    ))
}

/// The claim's outputs: the loud reward vout and the change split across the
/// consensus minimum of outputs.
const CLAIM_OUTPUTS: usize = 1 + shekyl_tx_weight::MIN_NON_COINBASE_OUTPUTS;

/// How many fee inputs a claim carries at `layers`: what fits the non-claims
/// reserve beside the claim's emission vin, whose rows take the rest of the
/// weight limit ([`EMISSION_CLAIMS_SIZE_BUDGET`]), so the claim sweep is
/// limited to its byte budget (the P-lane fee ruling, 2026-11-23). The loud
/// reward vout's plaintext amount is counted at its widest varint.
///
/// [`EMISSION_CLAIMS_SIZE_BUDGET`]: super::emission_claim::EMISSION_CLAIMS_SIZE_BUDGET
fn claim_fee_input_limit(layers: SpendLayers) -> usize {
    const LOUD_AMOUNT_WIDEST: usize =
        shekyl_wire::varint::varint_len(u64::MAX) - shekyl_wire::varint::varint_len(0);
    shekyl_wire::transaction::weight::max_funding_inputs_within(
        shekyl_wire::transaction::weight::NonCoinbaseOutputs::new(CLAIM_OUTPUTS)
            .expect("the claim's outputs are a mineable count"),
        layers,
        0,
        super::emission_claim::EMISSION_NON_CLAIMS_RESERVE_BYTES - LOUD_AMOUNT_WIDEST,
    )
}

/// One build of the pipeline at a named `fee` and value-gate fee, for a test
/// whose subject is not the fee: the same stages
/// [`orchestrate_emission_claim`] runs, built once.
#[cfg(test)]
pub(crate) async fn orchestrate_emission_claim_at<R: WalletChainReader>(
    rpc: &R,
    handle: PersonaHandle,
    ctx: ClaimAssemblyContext<'_>,
    fee: AtomicUnits,
    gate_fee: u64,
    block_hash_at: impl Fn(BlockHeight) -> Option<BlockHash>,
) -> Result<OrchestratedClaim, ClaimOrchestrationError> {
    let anchored = anchor_claim(rpc, &ctx, handle.p_slot(), &block_hash_at).await?;
    let assembled = build_claim(&anchored, handle, &ctx, fee, gate_fee).await?;
    Ok(OrchestratedClaim {
        assembled,
        reference_height: anchored.reference.height,
    })
}

/// What a claim is built on, read once per request: the vouched source, its
/// gather tip, the reference every path is proved against, its proof
/// layers, and the persona's last confirmed sweep height.
struct AnchoredClaim {
    source: super::emission_source::EmissionClaimSource,
    gather_tip: BlockHeight,
    reference: ReferenceBlock,
    layers: SpendLayers,
    last_sweep: BlockHeight,
}

/// Steps 1–2 and the reference snapshot of step 5: fetch the vouched claim
/// source, anchor the gather tip and the reference height, and read the
/// reference's root, depth and block hash.
async fn anchor_claim<R: WalletChainReader>(
    rpc: &R,
    ctx: &ClaimAssemblyContext<'_>,
    p_slot: PSlot,
    block_hash_at: &impl Fn(BlockHeight) -> Option<BlockHash>,
) -> Result<AnchoredClaim, ClaimOrchestrationError> {
    // 1+2a. Fetch the claim source (single-field query over the persona's
    //    OWN transport — the `WalletChainReader` bound is the §7.4
    //    structural pin; decode enforces the settled/height invariant at
    //    the untrusted boundary) and read the tree's ingested tip — two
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

    // 2b. Anchor: the gather tip ([`ChainCount::tip`] — typed, so the count
    //    cannot be laundered into a height) and the reference height (the
    //    shared two-sided gate over gather tip × ingested tip), from one
    //    derivation.
    let (gather_tip, reference_height) = claim_reference_height(source.chain_height, ingested)?;

    // 3, refused early. A persona with no backing-eligible output is refused
    // here, before any tree or ledger read, as it always was; each build
    // designates its own (the designation moves into the build's seal).
    let last_sweep = last_confirmed_sweep_height(ctx.bond_posts, &ctx.p_canonical_id);
    BackingSet::from_spendable(
        provable_records(ctx.funding_records, reference_height)
            .iter()
            .copied(),
        p_slot,
        gather_tip,
        last_sweep,
    )
    .designate_backing()?;

    // 5 (the snapshot). One reference, every membership path against it;
    // its depth prices the claim.
    let (curve_tree_root, depth) = ctx
        .tree
        .reference_root_and_depth(reference_height)
        .await
        .map_err(ClaimOrchestrationError::Tree)?;
    let block_hash =
        block_hash_at(reference_height).ok_or(ClaimOrchestrationError::MissingBlockHash {
            height: reference_height.to_raw(),
        })?;
    Ok(AnchoredClaim {
        source,
        gather_tip,
        reference: ReferenceBlock {
            height: reference_height,
            curve_tree_root: CurveTreeRoot::from_bytes(curve_tree_root),
            block_hash,
        },
        layers: selection_layers(depth),
        last_sweep,
    })
}

/// Steps 3–6 at `fee`: designate the backing, sweep the fee inputs, assemble
/// every membership path, and hand the sealed operands to the actor, whose
/// value gate reads `gate_fee`.
async fn build_claim(
    anchored: &AnchoredClaim,
    handle: PersonaHandle,
    ctx: &ClaimAssemblyContext<'_>,
    fee: AtomicUnits,
    gate_fee: u64,
) -> Result<AssembledEmissionClaim, ClaimOrchestrationError> {
    // Provability pre-filter (module docs): only outputs drained into the
    // tree at the reference height can carry a membership proof.
    let provable = provable_records(ctx.funding_records, anchored.reference.height);

    // 3. Designate the backing — the claimant slot's records only, anchored
    //    at the gather tip — so the handler's same-tip operand holds by
    //    construction (`backing_set.rs` stores ONE height).
    let backing = BackingSet::from_spendable(
        provable.iter().copied(),
        handle.p_slot(),
        anchored.gather_tip,
        anchored.last_sweep,
    )
    .designate_backing()?;

    // 4. Fee sweep through the designated backing (the Q11-excluding sole
    //    fee entry), over the same provable set and spendability anchor —
    //    the designation-event seal's mint: the source and the backing move
    //    into the [`SweptFeeInputs`] witness together, and the item-6
    //    same-tip check fires here, once.
    let swept = backing.fee_sweep(
        anchored.source.clone(),
        ctx.pruning_landed,
        provable.iter().copied(),
        handle.p_slot(),
        ctx.reserved,
        fee,
        claim_fee_input_limit(anchored.layers),
    )?;

    // 5. Every membership path against the one reference.
    let assemble_inputs: Vec<AssembleInput> = swept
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
    let membership_paths: Vec<MembershipPath> = paths
        .into_paths()
        .map(|(_, path)| path.into_parts())
        .map(|path| MembershipPath {
            leaf_chunk: path.leaf_chunk.iter().map(leaf_entry_from_chunk).collect(),
            c1_layers: path.c1_layers,
            c2_layers: path.c2_layers,
        })
        .collect();
    let operands = swept.with_paths(membership_paths)?;

    // 6. Hand the sealed operands to the actor (CB-2: derivation, proving,
    //    and signing stay inside it) and return the reply unbroadcast.
    Ok(ctx
        .stake
        .assemble_emission_claim(AssembleEmissionClaim {
            handle,
            operands,
            tree_ctx,
            gate_fee,
            tx_key: shekyl_crypto_pq::TxKey::random()?,
        })
        .await?)
}

/// What [`orchestrate_emission_claim`] returns: the actor's unbroadcast reply
/// and the reference height every membership path in it was proved against.
/// The seam seals that height on the pending record, whose end date it sets
/// (`WALLET_RPC_STAKING_OUTCOMES.md` WR-Q3). It is the backing path's
/// reference too, so a claim that sweeps no fee inputs still has one.
#[derive(Debug)]
pub(crate) struct OrchestratedClaim {
    /// The actor's assembled, unbroadcast reply.
    pub assembled: AssembledEmissionClaim,
    /// The FCMP++ reference height of every membership path in the claim.
    pub reference_height: BlockHeight,
}

#[cfg(test)]
mod tests {

    /// A claim carries at least one fee input at every legal depth, or no
    /// claim could be made there: the loud reward vout consumes the mint, so
    /// the fee side must supply a spend. Bites against the non-claims reserve
    /// being too small for the deepest proof, or the limit being read at the
    /// wrong output count.
    #[test]
    fn a_claim_carries_a_fee_input_at_every_depth() {
        for depth in SpendLayers::SHALLOWEST.get()..=shekyl_curve_generators::MAX_TREE_DEPTH {
            let layers = SpendLayers::new(depth).expect("a spend depth");
            assert!(claim_fee_input_limit(layers) >= 1, "depth {depth}");
        }
    }
    use super::*;

    use shekyl_curve_tree::REF_ANCHOR_AGE;
    use shekyl_engine_state::pscan_state::MintLineageOutput;

    fn post(height: u64, persona: PCanonicalId) -> BondPostRecord {
        BondPostRecord {
            height: BlockHeight::from_raw(height),
            p_canonical_id: persona,
            post_kind: shekyl_wire::transaction::BOND_POST_KIND_JOINMARKET,
        }
    }

    /// The sweep boundary reads the persona's OWN posts only: the max height
    /// among matching ids, height 0 when the persona never posted — another
    /// persona's later post must not move the boundary.
    #[test]
    fn last_sweep_height_is_the_personas_own_max() {
        let ours = PCanonicalId::from_bytes([1u8; 32]);
        let theirs = PCanonicalId::from_bytes([2u8; 32]);
        let posts = vec![post(100, ours), post(300, theirs), post(250, ours)];

        assert_eq!(
            last_confirmed_sweep_height(&posts, &ours),
            BlockHeight::from_raw(250),
            "our max is 250; the foreign 300 must not be read"
        );
        assert_eq!(
            last_confirmed_sweep_height(&posts, &PCanonicalId::from_bytes([3u8; 32])),
            BlockHeight::from_raw(0),
            "a persona with no posts sweeps from genesis"
        );
    }

    /// The two-sided reference gate, all four arms: the happy anchor
    /// (`min(tip, ingested) − REF_ANCHOR_AGE`, paired with the typed gather
    /// tip), and the three refusals — no ingest yet, chain too short, tree
    /// too far behind (`should_reanchor` inclusive at `REBUILD_AT`).
    #[test]
    fn claim_reference_height_arms() {
        let count = |c: u64| ChainCount::from_raw(c);

        // Happy: tree synced to the tip; count 30_001 → tip 30_000.
        assert_eq!(
            claim_reference_height(count(30_001), Some(BlockHeight::from_raw(30_000)))
                .expect("anchorable"),
            (
                BlockHeight::from_raw(30_000),
                BlockHeight::from_raw(30_000) - REF_ANCHOR_AGE,
            )
        );
        // Happy, tree one block behind: the min-arm anchors off the tree;
        // the gather tip stays the chain's.
        assert_eq!(
            claim_reference_height(count(30_001), Some(BlockHeight::from_raw(29_999)))
                .expect("anchorable"),
            (
                BlockHeight::from_raw(30_000),
                BlockHeight::from_raw(29_999) - REF_ANCHOR_AGE,
            )
        );

        // Refusal: no ingest.
        assert!(matches!(
            claim_reference_height(count(30_001), None),
            Err(ClaimOrchestrationError::ReferenceUnanchorable { .. })
        ));
        // Refusal: chain shorter than the anchor age (and the empty chain,
        // where `ChainCount::tip()` itself is None).
        assert!(matches!(
            claim_reference_height(
                count(REF_ANCHOR_AGE.to_raw()),
                Some(BlockHeight::from_raw(REF_ANCHOR_AGE.to_raw() - 1)),
            ),
            Err(ClaimOrchestrationError::ReferenceUnanchorable { .. })
        ));
        assert!(matches!(
            claim_reference_height(
                ChainCount::ZERO,
                Some(shekyl_types::BlockHeight::from_raw(0))
            ),
            Err(ClaimOrchestrationError::ReferenceUnanchorable { .. })
        ));
        // Refusal: the tree so far behind that the anchored reference is
        // already at the re-anchor threshold. Boundary-exact: one block
        // inside the threshold anchors, at the threshold refuses.
        let tip = BlockHeight::from_raw(30_000);
        let rebuild_at = shekyl_curve_tree::REBUILD_AT;
        let barely_ok = tip - rebuild_at + REF_ANCHOR_AGE + BlockCount::ONE;
        assert!(claim_reference_height(count(tip.to_raw() + 1), Some(barely_ok)).is_ok());
        assert!(matches!(
            claim_reference_height(count(tip.to_raw() + 1), Some(barely_ok - BlockCount::ONE)),
            Err(ClaimOrchestrationError::ReferenceUnanchorable { .. })
        ));
    }

    /// The provability pre-filter at its boundary. The tree committed at the
    /// reference height holds leaves matured by the block before it
    /// (`in_tree_at_reference`), so a record maturing one block before the
    /// reference proves, and one maturing AT the reference is spendable at
    /// the gather tip but not yet provable and must not enter designation or
    /// the sweep. This test pinned the boundary as inclusive until the RT-P5
    /// dry run met the refusal that rule produces at assembly
    /// (`OutputNotDrained`); the tree's drain rule was always `r − 1`.
    #[test]
    fn provability_boundary_excludes_a_record_maturing_at_the_reference_height() {
        let earlier = crate::engine::test_support::funding_record(
            0,
            7,
            100,
            1_000,
            MintLineageOutput::ExternalTransfer,
        );
        let mut at = crate::engine::test_support::funding_record(
            0,
            8,
            101,
            1_000,
            MintLineageOutput::ExternalTransfer,
        );
        at.spendable_height = BlockHeight::from_raw(earlier.spendable_height.to_raw() + 1);

        let reference_height = at.spendable_height;
        let records = [earlier, at];
        let kept = provable_records(&records, reference_height);
        assert_eq!(
            kept.iter().map(|r| r.gindex.to_raw()).collect::<Vec<_>>(),
            vec![7],
            "the record maturing a block before the reference proves; the one maturing at it does not"
        );
    }

    mod end_to_end {
        use super::*;

        use std::sync::Arc;

        use serde_json::{json, Value};
        use shekyl_archival_retention::{emission_vin_verify_backing, ArchivalRewardEmissionVin};
        use shekyl_curve_tree::{
            BlockLeaves, CurveTreeClient, RawOutput, TargetKind, TxLeafInputs,
        };
        use shekyl_engine_state::pscan_state::MintLineageOutput;
        use shekyl_rpc_client::{Rpc, RpcError};
        use shekyl_wire::{Input, Transaction};

        // `source_json` is the crate's single test-side encoder of the
        // daemon wire shape (see its doc in `emission_claim::test_fixtures`)
        // — the fetch leg decodes the exact typed fixture through the real
        // untrusted-boundary path.
        use crate::engine::emission_claim::test_fixtures::{
            snapshot, source_at_count, source_json,
        };
        use crate::engine::stake_engine::test_fixtures::{
            constructed_record_with_entry, derive_bundle, spawn_over,
        };
        use crate::engine::stake_engine::PSlot;

        /// A daemon that serves one canned claim-source result through the
        /// real envelope path (the trait's `call` runs unmocked — only the
        /// transport is canned).
        #[derive(Clone)]
        /// The canned claim source, plus the sync state the daemon reports.
        ///
        /// `synchronized` is the lever the `WSS-Q14` bite pulls; every other
        /// test in this module wants the default (synced), because they were
        /// written against a daemon whose record is authoritative.
        struct ClaimSourceDaemon(Arc<Value>, bool);

        impl ClaimSourceDaemon {
            fn synced(source: Arc<Value>) -> Self {
                Self(source, true)
            }
            fn syncing(source: Arc<Value>) -> Self {
                Self(source, false)
            }
        }

        impl Rpc for ClaimSourceDaemon {
            /// Dispatches on the JSON-RPC method: the orchestrator now reads
            /// `daemon_status` for the sync witness alongside the claim source, so
            /// answering every method with the claim source would decode as a
            /// status reply and refuse the whole lane.
            fn post(
                &self,
                route: &str,
                body: Vec<u8>,
            ) -> impl Send + std::future::Future<Output = Result<Vec<u8>, RpcError>> {
                let is_status = crate::engine::test_support::requested_method(&body)
                    == crate::engine::test_support::method_name::<
                        shekyl_rpc_client::wire::DaemonStatus,
                    >();
                let synced = self.1;
                let result = if is_status {
                    crate::engine::daemon::synced_chain_facts::DaemonStatusDocument {
                        chain_count: shekyl_types::ChainCount::from_raw(10_000),
                        target_height: (!synced).then_some(1_000_000),
                        synchronized: synced,
                        top_hash: crate::engine::test_support::test_block_hash_at(9_999),
                        peered: true,
                    }
                    .to_value()
                } else {
                    (*self.0).clone()
                };
                let reply =
                    serde_json::to_vec(&json!({ "result": result })).expect("fixture encodes");
                let ok = route == "json_rpc";
                async move {
                    if ok {
                        Ok(reply)
                    } else {
                        Err(RpcError::InternalError("unexpected route".into()))
                    }
                }
            }
        }

        // Test transport (see the marker's doc): the §7.4 pin is against
        // production misuse; a canned test daemon carries no network
        // identity at all.
        impl WalletChainReader for ClaimSourceDaemon {}

        /// The pipeline end-to-end over the REAL substrate — no synthetic
        /// paths, no pre-prepared operands:
        ///
        /// - a real [`CurveTreeClient`] with the whole fixture chain ingested
        ///   (the two P-paid outputs mined at one block, drained by maturity),
        ///   so `reference_root_and_depth` and `assemble_tx` produce the
        ///   actual root, depth, and membership paths;
        /// - a mock daemon serving the wire-shape JSON reply, so the fetch
        ///   leg decodes through the real untrusted-boundary path;
        /// - the real `StakeEngine` actor doing derivation, proving, and
        ///   signing over the pipeline-prepared operands.
        ///
        /// The produced bytes then face the same daemon-side re-derivation
        /// the handler KAT pins, against the REAL tree root: erase the
        /// emission vin at its index, verify the membership proof + leaf
        /// gate + both auths against that root and depth. A pipeline that
        /// designated the wrong record, mixed reference snapshots, or
        /// mis-paired paths to records refuses here.
        #[tokio::test(flavor = "multi_thread")]
        async fn orchestrated_claim_assembles_and_verifies_over_a_real_tree() {
            // Fixture chain: count 30_001 (tip 30_000) — settled epoch 3,
            // epoch 2 past its close by exactly one count (the strict-
            // finalization earliest), matching the decode fixture's shape.
            let chain_height = 30_001u64;
            let tip = chain_height - 1;
            let owned_block = 100u64;
            let source = source_at_count(chain_height, vec![], vec![snapshot(2)]);

            let stake = spawn_over(&[0], &[], None);
            let handle = stake
                .mint_handle(PSlot::from_raw(0))
                .await
                .expect("slot 0 held");
            let keys = derive_bundle(0);
            let p_id = shekyl_archival_retention::p_canonical_id_from_hybrid_pubkey(
                &keys
                    .hybrid_sign_pk
                    .to_canonical_bytes()
                    .expect("identity encodes"),
            );

            // Two REAL P-paid outputs mined at `owned_block` as the chain's
            // only outputs, so gindex == chain position (0: backing, 1: fee).
            let (backing_record, backing_leaf, backing_entry) = constructed_record_with_entry(
                &keys,
                0,
                owned_block,
                750_000,
                0,
                MintLineageOutput::BondPostChange,
            );
            let (fee_record, fee_leaf, fee_entry) = constructed_record_with_entry(
                &keys,
                1,
                owned_block,
                90_000,
                1,
                MintLineageOutput::ExternalTransfer,
            );
            let backing_gindex = backing_record.gindex;
            let fee_gindex = fee_record.gindex;

            // Ingest the whole chain into a real (ephemeral-store) client —
            // maturity drain, gindex threading, root reconstruction all real.
            // One 64-byte `0x07` entry per output (PL-D3); the client takes
            // the commitment point from each.
            let leaf_blob: Vec<u8> = [backing_entry, fee_entry].concat();
            let raw_outputs = vec![
                RawOutput {
                    output_key: shekyl_curve_tree::OneTimePubkey::from_bytes(
                        backing_leaf.output_key,
                    ),
                    commitment: Some(shekyl_curve_tree::CommitmentBytes::from_bytes(
                        backing_leaf.commitment,
                    )),
                    target: TargetKind::TaggedKey,
                },
                RawOutput {
                    output_key: shekyl_curve_tree::OneTimePubkey::from_bytes(fee_leaf.output_key),
                    commitment: Some(shekyl_curve_tree::CommitmentBytes::from_bytes(
                        fee_leaf.commitment,
                    )),
                    target: TargetKind::TaggedKey,
                },
            ];
            let client = tokio::task::spawn_blocking(move || {
                let mut client = CurveTreeClient::new();
                for h in 0..=tip {
                    let txs: Vec<TxLeafInputs<'_>> = if h == owned_block {
                        vec![TxLeafInputs {
                            is_miner: false,
                            tx_hash: None,
                            leaf_entry_blob: Some(&leaf_blob),
                            outputs: &raw_outputs,
                        }]
                    } else {
                        vec![]
                    };
                    client
                        .ingest_block(BlockLeaves {
                            height: BlockHeight::from_raw(h),
                            txs: &txs,
                        })
                        .expect("fixture chain ingests");
                }
                client
            })
            .await
            .expect("tree-build task completes");
            let tree = CurveTreeHandle::spawn(client);

            // A FOREIGN persona's later bond post: the ownership filter must
            // not read it — if it did, the sweep boundary would move past the
            // rung-3 fee record and the survivor tripwire would fire loudly.
            let bond_posts = vec![BondPostRecord {
                height: BlockHeight::from_raw(tip),
                p_canonical_id: PCanonicalId::from_bytes([9u8; 32]),
                post_kind: shekyl_wire::transaction::BOND_POST_KIND_JOINMARKET,
            }];

            let expected_reference = BlockHeight::from_raw(tip) - REF_ANCHOR_AGE;
            let funding_records = vec![backing_record, fee_record];
            let reserved = BTreeSet::new();
            let pruned = SpentRecordsDurablyPruned::for_test();
            let fee = 10_000u64;
            let canned = Arc::new(source_json(&source));

            // ── WSS-Q14 class-B refusal bite ────────────────────────────
            //
            // The claim is SIGNED inside the stake actor further down this
            // same call, so `R-B`'s "do not sign" has to bite here rather
            // than at the dispatch stamp. Same substrate, same operands, one
            // lever moved: the daemon says it is still catching up.
            //
            // The edit that turns this red is deleting the `DaemonSyncing`
            // early return in `orchestrate_emission_claim`. It bites against
            // assembling a claim on a resyncing view; it does **not** cover a
            // daemon that lies "synchronized".
            {
                let syncing = ClaimSourceDaemon::syncing(Arc::clone(&canned));
                // Its own handle: `PersonaHandle` is deliberately one-shot,
                // and a refused lane must not consume the one the assertion
                // path below needs.
                let bite_handle = stake
                    .mint_handle(PSlot::from_raw(0))
                    .await
                    .expect("slot 0 held");
                let err = orchestrate_emission_claim_at(
                    &syncing,
                    bite_handle,
                    ClaimAssemblyContext {
                        stake: &stake,
                        tree: &tree,
                        pruning_landed: &pruned,
                        funding_records: &funding_records,
                        bond_posts: &bond_posts,
                        reserved: &reserved,
                        p_canonical_id: p_id,
                    },
                    AtomicUnits::from_raw(fee),
                    0,
                    |_| panic!("a refused lane must not reach the block-hash lookup"),
                )
                .await
                .expect_err("a syncing daemon cannot ground a claim");
                assert!(
                    matches!(
                        err,
                        ClaimOrchestrationError::Unvouchable(TimelineBreak::DaemonSyncing)
                    ),
                    "must refuse as Unvouchable(DaemonSyncing) — not ReferenceUnanchorable, \
                     which is the tree lagging the daemon, the other axis: {err:?}"
                );
            }

            let rpc = ClaimSourceDaemon::synced(canned);

            let reply = orchestrate_emission_claim_at(
                &rpc,
                handle,
                ClaimAssemblyContext {
                    stake: &stake,
                    tree: &tree,
                    pruning_landed: &pruned,
                    funding_records: &funding_records,
                    bond_posts: &bond_posts,
                    reserved: &reserved,
                    p_canonical_id: p_id,
                },
                AtomicUnits::from_raw(fee),
                // Value gate stood down: the KAT fixture's budget is
                // genesis-scale-small by design, and this test's subject is
                // the pipeline substrate, not the §4 value policy (which has
                // its own gate-can-fail test in `emission_claim`).
                0,
                |height| {
                    assert_eq!(height, expected_reference, "anchor per the two-sided gate");
                    Some(BlockHash::from_bytes([0xB1u8; 32]))
                },
            )
            .await
            .expect("the pipeline assembles end-to-end over the real substrate");

            // Public facts: epoch 2 claimed, a live reward, and the Q11
            // surface through the WHOLE pipeline — the sweep reserved only
            // the fee spend; the backing was never selected as a fee input.
            let reply = reply.assembled;
            assert_eq!(reply.claimed_epochs, vec![2]);
            assert!(
                reply.total_reward > 0,
                "fixture epoch carries a real reward"
            );
            assert!(reply.size_deferred.is_empty());
            assert_eq!(reply.fee_gindexes, vec![fee_gindex]);
            assert!(!reply.fee_gindexes.contains(&backing_gindex));

            // Daemon-side re-derivation against the REAL root: parse the
            // bytes, erase the emission vin at its index (the
            // `blockchain.cpp:3866` rule), and verify the membership proof,
            // leaf gate, and both auths against the root and depth the tree
            // reports at the anchored reference.
            let (root, depth) = tree
                .reference_root_and_depth(expected_reference)
                .await
                .expect("reference root resolves");
            let mut cursor: &[u8] = reply.bound_tx.bytes();
            let tx = Transaction::read(&mut cursor).expect("assembled bytes parse whole");
            assert!(cursor.is_empty(), "no trailing bytes after the tx");
            let emission_index = tx
                .prefix
                .inputs
                .iter()
                .position(|i| matches!(i, Input::ArchivalRewardEmission { .. }))
                .expect("emission vin present");
            let Input::ArchivalRewardEmission { canonical_bytes } =
                &tx.prefix.inputs[emission_index]
            else {
                unreachable!("position() matched this variant");
            };
            let vin = ArchivalRewardEmissionVin::read(&mut canonical_bytes.as_slice())
                .expect("vin blob parses");
            // The transaction's one network-bound message, over CEN-J22's
            // prefix (the wire strips the emission vin itself).
            let tx_signable = tx.tx_signable(&shekyl_network::HARNESS_NETWORK_ID);
            emission_vin_verify_backing(
                &vin,
                &CurveTreeRoot::from_bytes(root),
                depth,
                &tx_signable,
            )
            .expect("backing leg verifies against the REAL tree root and depth");
        }
    }
}
