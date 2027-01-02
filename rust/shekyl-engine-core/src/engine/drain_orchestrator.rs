// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The drain pipeline: what one drain moves, and the trust boundary that
//! reads the persona's funding records to say so (`MARKET_STAKE_ENTRY.md`
//! SL-D13).
//!
//! A persona is paid out once. When its exit has confirmed and no claim is
//! owed it, when its whole bond was slashed and the slash is final, or when
//! its planned stake ended without a bond, one drain sends
//! everything it is owed back to the wallet's principal, less the fee. There
//! is no drain of a persona that serves, and so no amount to choose, no coin
//! to select and no reserve to hold back.
//!
//! [`NoExitOwed`] is the evidence that a persona owes no exit, and it names
//! the coins that evidence covers ([`NoExitOwed::coins`]): a matter of mint
//! lineage, settled here and nowhere downstream. [`orchestrate_drain`]
//! anchors a reference, prices the coins, assembles their membership paths
//! and hands them to the stake actor.

use std::collections::BTreeSet;

use kameo::actor::ActorRef;
use shekyl_curve_tree::AssembleInput;
use shekyl_engine_state::pscan_state::PFundingOutputRecord;
use shekyl_engine_state::{with_spend_rule, PendingPostBlock, Rule, SpendHorizon};
use shekyl_tx_builder::TreeContext;
use shekyl_types::{GlobalOutputIndex, PCanonicalId};
use shekyl_units::AtomicUnits;

use super::backing_set::{BackingSet, PersonaPairError};
use super::bond_assembly::{FundingInputContext, SpentRecordsDurablyPruned};
use super::bond_orchestrator::anchored_reference_block;
use super::curve_tree_actor::{CurveTreeHandle, CurveTreeHandleError};
use super::drain_assembly::{AssembleDrain, AssembledDrain, DrainDestination};
use super::p_lane_fee::{PLaneLeg, PLaneShape};
use super::pending_post_gate::NoClaimOwed;
use super::signing_assembly::membership_path_from;
use super::stake_engine::{
    collapse_send_error, split_across_minimum_outputs, PSlot, StakeEngine, StakeEngineError,
    StakeEngineHandle,
};
use super::tx_fee_model::InputCount;
use shekyl_tx_weight::{ProofLayers, SpendLayers};

/// Why what a persona is owed back cannot be moved now.
///
/// Scalar-free: no arm renders an amount or a global index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum DrainError {
    /// Atomic-unit arithmetic overflowed while summing the coins
    /// (structurally unreachable under the supply cap; a corrupt state
    /// otherwise).
    #[error("atomic-unit arithmetic overflowed while planning the drain")]
    AmountOverflow,
    /// An ended plan's funding is not all spendable at the reference height:
    /// not landed, not matured, or held by a pending transaction. The remedy
    /// is to wait, distinct from the dust arm. A slashed persona's pair waits
    /// as [`DrainOrchestrationError::Pair`] instead.
    #[error("the ended stake's funding is not spendable yet — wait for maturity")]
    SweepNothingSpendable,
    /// What is owed back does not cover the drain's fee plus the
    /// 2-atomic-unit minimum its two outputs can pay (T-DS-6). The named dust
    /// residual: it stays in `P`, and the funded
    /// retirement gate stays held by it, until the fee falls.
    #[error("what the persona owes back is too small to move")]
    SweepDustPool,
}

/// Witness that a persona **owes no exit**, so its drain may empty it. Two
/// facts make that true, each with its own constructor:
///
/// - its whole bond was slashed, and the slash is as deep as the wallet
///   needs before it treats a transfer as final (`max_reorg_depth`): the
///   finding is saved in the pending block
///   ([`PendingPostBlock::slashed_exits`]), the persona has no release to
///   send, and no claim is owed it ([`Self::for_slashed`]; SL-D13, "A fully
///   slashed persona exits with no release");
/// - its planned stake ended without a bond (`ARCHIVAL_BOND_POST_DELAY.md`
///   BD-Q3 as ruled 2026-11-26): it never bonded, so no `Release` can ever be
///   owed, and its funding is drained to the principal
///   ([`Self::for_ended_plan`]).
///
/// A released persona needs no drain: its `Release` spent its two coins with
/// the bond and paid the slot's exit keys (`STAKING_SERVICE.md` §7), which
/// the exit-key drain empties (`cadence/exit_drain.rs`).
///
/// Private fields + fallible constructors, and the witness is the drain's only
/// request ([`DrainCtx::witness`]), so a drain is **unconstructable for a live
/// persona** at the type level (the `load_seal_basis` unconstructable-pair
/// pattern): the witness makes misuse a compile error, while the AUTHORITATIVE
/// check stays the dispatch seam's own basis re-resolution
/// ([`SealBasis::owes_no_exit`](super::pscan::seal_basis::SealBasis::owes_no_exit))
/// — a witness minted from one seal read can be stale by the seam's, and the
/// seam refuses the divergence rather than trusting the token
/// (`submit_drain`).
///
/// The witness also says which coins the drain may move ([`DrainCoins::covers`]):
/// what the persona's own transactions paid a slashed one, or the funding of
/// a plan that ended. A coin anyone else sent to the persona's address is in
/// neither, so no drain spends it (`MARKET_STAKE_ENTRY.md` SL-D13,
/// condition 3).
#[derive(Clone)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "legacy staking: the owner replaced it")
)]
pub(crate) struct NoExitOwed {
    p_canonical_id: PCanonicalId,
    owed: OwedCoins,
}

/// The coins a persona that owes no exit owes back to the principal.
#[derive(Clone)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "legacy staking: the owner replaced it")
)]
enum OwedCoins {
    /// An exited or fully slashed persona's own coins
    /// ([`MintLineageOutput::is_personas_own`](shekyl_engine_state::pscan_state::MintLineageOutput::is_personas_own)),
    /// once no claim is owed it.
    PersonasOwn { claims: NoClaimOwed },
    /// The funding of a plan that ended without a bond.
    PlanFunding(Vec<GlobalOutputIndex>),
}

/// What a drain spends: all the coins a persona that owes no exit owes
/// back to the principal, never a selection among them. The dispatch seam
/// reads it from its witness ([`NoExitOwed`]); the stake lifecycle's owner
/// names it from the persona's stage.
#[derive(Clone)]
pub(crate) enum DrainCoins {
    /// An exited or fully slashed persona's own coins: its pair.
    PersonasOwn,
    /// The funding of a plan that ended without a bond.
    PlanFunding(Vec<GlobalOutputIndex>),
}

impl OwedCoins {
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    fn drain_coins(&self) -> DrainCoins {
        match self {
            Self::PersonasOwn { .. } => DrainCoins::PersonasOwn,
            Self::PlanFunding(gindexes) => DrainCoins::PlanFunding(gindexes.clone()),
        }
    }
}

impl NoExitOwed {
    /// Mint the witness iff `p_canonical_id`'s whole bond was found slashed,
    /// final at the wallet's reorg depth ([`PendingPostBlock::slashed_exits`]).
    /// `None` otherwise. Its coins are the persona's own: the change and the
    /// last reward, its pair, so the drain
    /// spends exactly two inputs (SL-D13, "The exit drain spends exactly two
    /// inputs"). `claims` is the evidence that no claim is owed it.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    pub(crate) fn for_slashed(
        pending: &PendingPostBlock,
        p_canonical_id: PCanonicalId,
        claims: NoClaimOwed,
    ) -> Option<Self> {
        pending
            .has_slashed_exit_for(&p_canonical_id)
            .then_some(Self {
                p_canonical_id,
                owed: OwedCoins::PersonasOwn { claims },
            })
    }

    /// Mint the witness iff `p_canonical_id`'s planned stake ended without a
    /// bond and its drain is owed. `None` otherwise.
    #[cfg_attr(
        not(all(test, feature = "gf7-hooks")),
        expect(
            dead_code,
            reason = "legacy staking: only the gf7 sealing run reaches it"
        )
    )]
    pub(crate) fn for_ended_plan(
        pending: &PendingPostBlock,
        p_canonical_id: PCanonicalId,
    ) -> Option<Self> {
        pending
            .ended_plans()
            .iter()
            .find(|ended| ended.persona == p_canonical_id)
            .map(|ended| Self {
                p_canonical_id,
                owed: OwedCoins::PlanFunding(ended.funding_gindexes.clone()),
            })
    }

    /// The coins the drain under this witness spends ([`DrainCoins::coins`]).
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    fn coins(
        &self,
        pruning_landed: &SpentRecordsDurablyPruned,
        records: &[PFundingOutputRecord],
        slot: super::stake_engine::PSlot,
        reserved: &BTreeSet<GlobalOutputIndex>,
        horizon: SpendHorizon,
    ) -> Result<Vec<PFundingOutputRecord>, DrainOrchestrationError> {
        self.owed
            .drain_coins()
            .coins(pruning_landed, records, slot, reserved, horizon)
    }

    /// Whether the witness is of the persona at `p_slot`, whose id is
    /// `p_canonical_id`: both the exit it saw and the claims it saw settled.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    pub(crate) fn names(
        &self,
        p_slot: super::stake_engine::PSlot,
        p_canonical_id: &PCanonicalId,
    ) -> bool {
        let claims_named = match &self.owed {
            OwedCoins::PersonasOwn { claims } => claims.p_slot() == p_slot,
            OwedCoins::PlanFunding(_) => true,
        };
        claims_named && self.p_canonical_id == *p_canonical_id
    }
}

impl DrainCoins {
    /// The coins a drain of these spends: all of what the persona
    /// owes back, never a selection among it.
    ///
    /// A slashed persona's are its pair, the two outputs of the last
    /// transaction that paid it, through the one designation its claim and
    /// its release use ([`BackingSet::designate_pair`]). So every exit drain
    /// spends exactly two inputs, whatever anyone else has sent to the
    /// persona's address (`MARKET_STAKE_ENTRY.md` SL-D13, conditions 2 and
    /// 3); consensus does not enforce a drain's count, so a third input
    /// would mark it. An ended plan's are the funding its own transaction
    /// paid.
    ///
    /// Settled on the trust boundary's side of the carve (§12.3): the pair is
    /// a matter of lineage, which nothing downstream sees.
    ///
    /// # Errors
    ///
    /// [`DrainOrchestrationError::Pair`] when the persona's own coins are
    /// not a spendable pair, and [`DrainError::SweepNothingSpendable`] while
    /// what is left of an ended plan's funding is not all spendable. What is
    /// owed back is never drained in part.
    pub(crate) fn coins(
        &self,
        pruning_landed: &SpentRecordsDurablyPruned,
        records: &[PFundingOutputRecord],
        slot: super::stake_engine::PSlot,
        reserved: &BTreeSet<GlobalOutputIndex>,
        horizon: SpendHorizon,
    ) -> Result<Vec<PFundingOutputRecord>, DrainOrchestrationError> {
        match self {
            Self::PersonasOwn => Ok(BackingSet::of_persona(records, slot, horizon)
                .designate_pair(pruning_landed, reserved)?
                .into_records()
                .into()),
            Self::PlanFunding(_) => {
                let scoped = scoped_records(pruning_landed, records, slot, reserved);
                let funding = with_spend_rule!(horizon, |rule| self.owed_ready(scoped, rule));
                // A funding coin with no record left was spent elsewhere, and
                // the rest is still owed back (`ARCHIVAL_BOND_POST_DELAY.md`
                // §3.6). It is not one the scan has yet to reach: one
                // transaction paid them all, so one block holds them all.
                let left = records
                    .iter()
                    .filter(|r| r.p_slot == slot && self.covers(r))
                    .count();
                if funding.is_empty() || funding.len() != left {
                    return Err(DrainError::SweepNothingSpendable.into());
                }
                Ok(funding)
            }
        }
    }

    /// The records of `scoped` this drain owes back that are ready under
    /// one resolved rule ([`PFundingOutputRecord::ready`]).
    fn owed_ready<R: Rule>(
        &self,
        scoped: Vec<PFundingOutputRecord>,
        rule: R,
    ) -> Vec<PFundingOutputRecord> {
        scoped
            .into_iter()
            .filter(|r| self.covers(r) && r.ready(rule))
            .collect()
    }

    /// Whether a drain of these may move `record`, a coin at the
    /// persona's address.
    fn covers(&self, record: &PFundingOutputRecord) -> bool {
        match self {
            Self::PersonasOwn => record.lineage.is_personas_own(),
            Self::PlanFunding(gindexes) => gindexes.contains(&record.gindex),
        }
    }
}

impl std::fmt::Debug for NoExitOwed {
    /// The id follows the persona-key no-clear-`Debug` discipline of the
    /// state it was minted from.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NoExitOwed(<redacted persona>)")
    }
}

/// Why the drain orchestration pipeline refused before (or at) the actor
/// hand-off (`ARCHIVAL_DRAIN_SEND_FD2.md` §4, DS-PR-2). Every arm is
/// caller-recoverable state, not a defect: resync or retry per the arm's docs.
///
/// Amount- and gindex-free by construction (the firewall's error-text
/// discipline, `bond_orchestrator::funding_refusal_detail`): the drain
/// amount is the §12.3 taint the firewall keeps dark, so no arm renders a
/// payment figure or a funding output's global index. [`Plan`]'s inner
/// [`DrainError`] arms are already scalar-free; the reference and tree arms
/// carry only public chain/tree facts.
///
/// [`Plan`]: DrainOrchestrationError::Plan
#[derive(Debug, thiserror::Error)]
pub(crate) enum DrainOrchestrationError {
    /// No submittable curve-tree reference can be anchored right now (chain
    /// too short, tree not yet ingesting, tree too far behind the tip, or the
    /// reference-height block hash is outside the wallet's header window).
    /// Resync and retry; assembling against a stale reference would produce a
    /// proof the daemon rejects. Rendered from the shared send-path anchoring
    /// helper ([`anchored_reference_block`]) — its detail strings are
    /// amount-free.
    #[error("no submittable reference can be anchored: {detail}")]
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    ReferenceUnanchorable {
        /// The anchoring helper's own (scalar-free) reason.
        detail: String,
    },
    /// What the persona is owed back cannot be moved now (see
    /// [`DrainError`]'s arms).
    #[error(transparent)]
    Plan(#[from] DrainError),
    /// A curve-tree handle call failed while assembling membership paths (a
    /// client refusal or a stopped actor) — a stopped actor is terminal for
    /// the session; a lagging-ingest refusal clears on a resync.
    #[error("curve tree unavailable or refused: {0:?}")]
    Tree(CurveTreeHandleError),
    /// The stake actor refused or failed the drain assembly itself (the
    /// [`DrainAssemblyError`](super::drain_assembly::DrainAssemblyError) it
    /// wraps names the drain-specific reason).
    #[error(transparent)]
    Stake(#[from] StakeEngineError),
    /// The slashed persona's own coins are not a pair the drain can
    /// spend now: a pending transaction holds them, or they have not matured
    /// (both lift on their own), or it holds a number of them other than two
    /// (a wallet state no persona transaction makes).
    #[error(transparent)]
    Pair(#[from] PersonaPairError),
    /// The drain's own-weight fee could not be priced. A refused snapshot
    /// and a product that does not fit in `u64` both stay this arm, so
    /// neither is reported as an amount overflow.
    #[error("the drain's fee: {0}")]
    Fee(super::fee_policy::FeeEstimatorError),
    /// The drain's witness names a persona the pipeline's own `retired`
    /// resolution says is still live. The witness certifies an *earlier* seal
    /// read; the seam's basis re-resolution is authoritative, and a
    /// divergence fails closed here (belt to the seam's own refusal) rather
    /// than spending the coins a live persona's claims and exit spend.
    #[error("terminal sweep refused: the persona's exit is not observed confirmed")]
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    SweepOnLivePersona,
}

/// The read-side operands of one drain assembly, borrowed from their owners
/// (the engine's actors, the persisted P-scan state, the live reservation
/// set) plus the engine-resolved principal destination. Bundled so the
/// pipeline's signature names the flow's inputs once — the
/// [`ClaimAssemblyContext`](super::claim_orchestrator::ClaimAssemblyContext)
/// sibling for the value-out path.
///
/// The drain is a **self-initiated** `P`-spend (like a bond post, unlike a
/// claim there is no daemon-side source to fetch): the reference is anchored
/// off the wallet's own `chain_tip` ([`crate::engine::traits::LedgerEngine::synced_height`]),
/// not a fetched `chain_height`.
///
/// Constructed by the dispatch seam ([`crate::engine::drain_dispatch`]) — the
/// `claim_dispatch`/`ClaimAssemblyContext` sibling.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "legacy staking: the owner replaced it")
)]
pub(crate) struct DrainCtx<'a> {
    /// The stake actor — assembly and signing stay inside it (rule 36).
    pub stake: &'a StakeEngineHandle,
    /// The curve-tree actor — reference root and membership paths.
    pub tree: &'a CurveTreeHandle,
    /// Witness that durable pruning of spent funding outputs has landed
    /// (SP-R0). Held to the funding-output selection site ([`scoped_records`])
    /// exactly as the bond/claim spenders hold it, so the drain's production
    /// go-live is compile-blocked on the same production mint.
    pub pruning_landed: &'a SpentRecordsDurablyPruned,
    /// The persona's persisted funding records
    /// (`PScanState::funding_outputs`). Scoped to the drained slot and
    /// filtered against [`reserved`](Self::reserved) inside the pipeline
    /// before anything is spent.
    pub funding_records: &'a [PFundingOutputRecord],
    /// Live gindex reservations (outputs already committed to in-flight txs —
    /// bond posts, claims, or other drains). Never spent, so a drain can not
    /// double-spend an in-flight funding input.
    pub reserved: &'a BTreeSet<GlobalOutputIndex>,
    /// The wallet's own principal destination, resolved engine-side
    /// from the primary address (T-DS-3: never caller-supplied).
    pub dest: DrainDestination,
    /// The evidence that the persona owes no exit, and through it the coins
    /// the drain spends. The witness proposes, [`Self::retired`] disposes.
    pub witness: NoExitOwed,
    /// The validated daemon fee snapshot the drain is priced from: the
    /// `P`-lane fee on the drain's own weight ([`PLaneLeg::Drain`]). A
    /// transfer-shaped drain so pays what an ordinary transfer of its shape pays (T-DS-6/7).
    pub fee_estimates: super::fee_policy::ValidatedFeeEstimates,
    /// Whether the persona owes no exit, as the dispatch seam resolved it from
    /// its own read of the seal
    /// ([`SealBasis::owes_no_exit`](super::pscan::seal_basis::SealBasis::owes_no_exit)):
    /// its `Release` is observed confirmed, or its plan ended without a bond.
    /// Deliberately not `retired_records`, which is funded-gated and omits a
    /// persona until the very drain that empties its slot.
    pub retired: bool,
    /// The wallet's synced chain tip — the send-path anchor input. `None`
    /// before the first block is scanned; the anchor refuses it as
    /// resyncing.
    pub chain_tip: Option<shekyl_types::BlockHeight>,
    /// The session's reorg depth (`WalletFile::effective_max_reorg_depth`):
    /// a coin is drained only once its block is that deep, and in the
    /// reference's tree.
    pub reorg_depth: shekyl_types::BlockCount,
}

/// One orchestrated drain: the actor's assembled reply.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "legacy staking: the owner replaced it")
)]
pub(crate) struct OrchestratedDrain {
    /// The actor's assembled, unbroadcast reply.
    pub assembled: AssembledDrain,
    /// The FCMP++ reference height every input's membership path was proved
    /// against; the seam seals it on the pending record, whose end date it
    /// sets (`WALLET_RPC_STAKING_OUTCOMES.md` WR-Q3).
    pub reference_height: shekyl_types::BlockHeight,
}

/// Scope `records` to the coins of `slot`, dropping any whose gindex is
/// already [`reserved`](DrainCtx::reserved) for an in-flight tx.
///
/// Takes the [`SpentRecordsDurablyPruned`] witness for the identical reason
/// the bond post ([`plan_funding`](super::bond_assembly::plan_funding))
/// does: `reserved` covers only *live* pending posts, so a funding output spent
/// by a drain/bond/claim that has since **confirmed** is un-reserved yet still
/// present in `records` until durable pruning lands (SP-R0). Selecting it would
/// assemble a double-spend. The witness makes that sequencing compile-enforced —
/// the drain path's go-live is blocked on the same production mint the sibling
/// spenders wait for.
fn scoped_records(
    _pruning_landed: &SpentRecordsDurablyPruned,
    records: &[PFundingOutputRecord],
    slot: shekyl_types::PSlot,
    reserved: &BTreeSet<GlobalOutputIndex>,
) -> Vec<PFundingOutputRecord> {
    records
        .iter()
        .filter(|r| r.p_slot == slot && !reserved.contains(&r.gindex))
        .cloned()
        .collect()
}

/// What a terminal sweep of coins worth `total` pays the principal at `fee`:
/// everything past the fee, which the assembly pays as the T-DS-6 two-output
/// principal split.
///
/// The payment is not a caller's amount: the funded retirement gate needs the
/// slot at exactly zero, and the fee that settles the figure is the wallet's
/// own quote. What a total-shaped payment discloses, and why it is
/// accepted for this one terminal figure, is stated in
/// `PRINCIPAL_STAKE_LIFECYCLE.md`.
///
/// # Errors
///
/// [`DrainError::SweepDustPool`] when what is left cannot give both principal
/// outputs one atomic unit: the assembly splits the payment into two nonzero
/// outputs, so a payment of 1 is dust here rather than its
/// `PaymentUnsplittable`, an internal fault.
pub(super) fn sweep_payment(
    total: AtomicUnits,
    fee: AtomicUnits,
) -> Result<AtomicUnits, DrainError> {
    total
        .checked_sub(fee)
        .filter(|payment| split_across_minimum_outputs(payment.to_raw()).is_some())
        .ok_or(DrainError::SweepDustPool)
}

/// Run the full drain pipeline and return the actor's reply — the signed,
/// wire-encoded, transfer-shaped drain plus its spent-gindex reservation set
/// — **unbroadcast** (`ARCHIVAL_DRAIN_SEND_FD2.md` §4; the CB-3 discipline
/// the claim path also follows: the builder never self-schedules, dispatch is
/// the DS-PR-2 seam's).
///
/// A **free function over [`DrainCtx`]**, deliberately not an `Engine` method
/// (the composition-decomposition discipline, `ENGINE_COMPOSITION_DECOMPOSITION.md`):
/// the engine-side entry is a thin façade that resolves the destination,
/// loads the operands, and delegates here — this pipeline never names
/// `Engine`. Steps, in order:
///
/// 1. **Anchor** — one [`ReferenceBlock`](shekyl_curve_tree::ReferenceBlock)
///    via the shared send-path helper ([`anchored_reference_block`], WI-2
///    F-6): reorg-safe ∧ not-too-stale ∧ ingest-available ∧ ledger-present.
///    A drain anchors identically to a bond, so it reuses the exported helper
///    rather than re-deriving `tip − REF_ANCHOR_AGE`.
/// 2. **Take the coins** — everything the witness covers
///    ([`NoExitOwed::coins`]); there is no selection. They pay the principal
///    what they hold less the fee ([`sweep_payment`]), and the drain is
///    priced at the count it spends ([`PLaneShape::price`]).
/// 3. **Assemble paths** — every membership path against ONE reference
///    snapshot ([`CurveTreeHandle::assemble_tx`]), zipped into
///    [`FundingInputContext`]s + a shared [`TreeContext`] (the exact
///    `sign_bond_at_due` shape).
/// 4. **Hand off** — the actor's [`AssembleDrain`]; derivation, proving,
///    and signing stay inside the actor, and the reply returns unbroadcast.
///
/// Steps 2 to 4 after the coins are chosen are [`assemble_drain_of`], which
/// the stake lifecycle's drain round shares.
///
/// `block_hash_at` resolves the reference-height block hash from the caller's
/// ledger (this pipeline has no ledger access of its own; the engine owns the
/// header window). `p_slot` names the persona drained and the record filter;
/// the stake engine checks it is held when the assembly arrives.
///
/// Called by the dispatch seam ([`crate::engine::drain_dispatch`], the
/// `claim_dispatch` sibling).
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "legacy staking: the owner replaced it")
)]
pub(crate) async fn orchestrate_drain(
    p_slot: PSlot,
    ctx: DrainCtx<'_>,
    block_hash_at: impl FnOnce(shekyl_types::BlockHeight) -> Option<shekyl_types::BlockHash>,
) -> Result<OrchestratedDrain, DrainOrchestrationError> {
    // 1. Anchor one ReferenceBlock via the ordinary send-path procedure
    //    (shared with the bond path — never a hand-rolled `tip − age`, WI-2
    //    F-6). Its refusals are scalar-free; render them into the drain arm.
    let (reference, tree_depth) = anchored_reference_block(ctx.tree, ctx.chain_tip, block_hash_at)
        .await
        .map_err(|e| DrainOrchestrationError::ReferenceUnanchorable {
            detail: e.to_string(),
        })?;
    let reference_height = reference.height;

    // 2. The coins and what they pay. The witness proposes; the seam's own
    //    basis resolution disposes — a stale witness (exit re-orged out
    //    between the caller's read and the seam's) fails closed here rather
    //    than emptying a live persona.
    if !ctx.retired {
        return Err(DrainOrchestrationError::SweepOnLivePersona);
    }
    let tip = ctx
        .chain_tip
        .ok_or_else(|| DrainOrchestrationError::ReferenceUnanchorable {
            detail: "no block is scanned yet".to_owned(),
        })?;
    let coins = ctx.witness.coins(
        ctx.pruning_landed,
        ctx.funding_records,
        p_slot,
        ctx.reserved,
        SpendHorizon::anchored(tip, reference_height, ctx.reorg_depth),
    )?;
    let assembled = assemble_drain_of(
        &ctx.stake.actor,
        ctx.tree,
        p_slot,
        coins,
        (reference, tree_depth),
        ctx.dest,
        ctx.fee_estimates,
    )
    .await?;
    Ok(OrchestratedDrain {
        assembled,
        reference_height,
    })
}

/// Price, path and have the actor sign a drain of `coins` at `reference`
/// (the reference block and the tree's depth there), and return it
/// unbroadcast: steps 2 to 4 of [`orchestrate_drain`], and the drain round
/// of the stake lifecycle's owner, which is handed its reference.
#[allow(clippy::too_many_arguments)] // the drain's whole input
pub(crate) async fn assemble_drain_of(
    stake: &ActorRef<StakeEngine>,
    tree: &CurveTreeHandle,
    p_slot: PSlot,
    coins: Vec<PFundingOutputRecord>,
    (reference, tree_depth): (shekyl_curve_tree::ReferenceBlock, u8),
    dest: DrainDestination,
    fee_estimates: super::fee_policy::ValidatedFeeEstimates,
) -> Result<AssembledDrain, DrainOrchestrationError> {
    let total = AtomicUnits::checked_sum(coins.iter().map(|r| r.amount))
        .ok_or(DrainError::AmountOverflow)?;
    // The drain at the count it spends: a transfer of two outputs at the
    // reference depth (T-DS-6) on its own weight, carried to the build, which
    // confirms it. With no spend depth the build does not assemble, and the
    // fee is the one-layer formula, as the transfer quotes it.
    let layers = SpendLayers::new(tree_depth).map_or(ProofLayers::ONE, SpendLayers::as_proof);
    let priced = PLaneShape::new(PLaneLeg::Drain, InputCount::clamped(coins.len()), layers)
        .price(fee_estimates)
        .map_err(DrainOrchestrationError::Fee)?;
    // What is left past the fee must pay both outputs; the actor builds the
    // payment itself, so only the dust refusal is read here.
    sweep_payment(total, priced.fee())?;

    // 3. Assemble every membership path against ONE reference snapshot, then
    //    zip records↔paths into the funding contexts (the exact
    //    `sign_bond_at_due` shape — one shared TreeContext, per-input
    //    leaf chunk + layers).
    let assemble_inputs: Vec<AssembleInput> = coins
        .iter()
        .map(crate::engine::ownership::p_assemble_input)
        .collect();
    let paths = tree
        .assemble_tx(reference, assemble_inputs)
        .await
        .map_err(DrainOrchestrationError::Tree)?;
    // One path per input asked for, in that order, all to one tree: the
    // batch's own properties (R-26), so the records zip with its paths.
    let tree = paths.tree();
    let tree_ctx = TreeContext {
        reference_block: tree.reference_block,
        tree_root: tree.tree_root,
        tree_depth: tree.tree_depth,
    };
    // The operands copy each path; the batch stays for
    // [`super::signing_assembly::map_path_fault`] if the sign fails.
    let funding: Vec<FundingInputContext> = coins
        .into_iter()
        .zip(paths.paths().map(|(_, path)| membership_path_from(path)))
        .map(|(record, path)| FundingInputContext { record, path })
        .collect();

    // 4. Hand the operands to the actor (derivation, proving, signing stay
    //    inside it) and return the reply unbroadcast (CB-3).
    stake
        .ask(AssembleDrain {
            p_slot,
            funding,
            tree_ctx,
            dest,
            priced,
        })
        .await
        .map_err(collapse_send_error)
        .map_err(|e| {
            let sign_fault = e.sign_fault();
            super::signing_assembly::map_path_fault(
                DrainOrchestrationError::from(e),
                sign_fault,
                &paths,
                |fault| DrainOrchestrationError::Tree(CurveTreeHandleError::Client(fault)),
            )
        })
}

#[cfg(test)]
#[path = "drain_orchestrator_tests.rs"]
mod tests;
