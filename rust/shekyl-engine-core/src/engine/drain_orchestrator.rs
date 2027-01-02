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
//! The stake lifecycle's owner decides that a persona owes no exit, from
//! the persona's stage, and names what its drain spends ([`DrainCoins`]).
//! Which records those are ([`DrainCoins::coins`]) is a matter of mint
//! lineage, settled here and nowhere downstream. [`assemble_drain_of`]
//! prices the coins at the reference the drain's round was handed,
//! assembles their membership paths and hands them to the stake actor.

use std::collections::BTreeSet;

use kameo::actor::ActorRef;
use shekyl_curve_tree::AssembleInput;
use shekyl_engine_state::pscan_state::PFundingOutputRecord;
use shekyl_engine_state::{with_spend_rule, Rule, SpendHorizon};
use shekyl_tx_builder::TreeContext;
use shekyl_types::GlobalOutputIndex;
use shekyl_units::AtomicUnits;

use super::backing_set::{BackingSet, PersonaPairError};
use super::bond_assembly::{FundingInputContext, SpentRecordsDurablyPruned};
use super::curve_tree_actor::{CurveTreeHandle, CurveTreeHandleError};
use super::drain_assembly::{AssembleDrain, AssembledDrain, DrainDestination};
use super::p_lane_fee::{PLaneLeg, PLaneShape};
use super::signing_assembly::membership_path_from;
use super::stake_engine::{
    collapse_send_error, split_across_minimum_outputs, PSlot, StakeEngine, StakeEngineError,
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

/// What a drain spends: all the coins a persona that owes no exit owes
/// back to the principal, never a selection among them. The stake
/// lifecycle's owner names it from the persona's stage.
#[derive(Clone)]
pub(crate) enum DrainCoins {
    /// An exited or fully slashed persona's own coins: its pair.
    PersonasOwn,
    /// The funding of a plan that ended without a bond.
    PlanFunding(Vec<GlobalOutputIndex>),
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
}

/// Scope `records` to the coins of `slot`, dropping any whose gindex is
/// already in `reserved` for an in-flight tx.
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

/// Price, path and have the actor sign a drain of `coins` at `reference`
/// (the reference block and the tree's depth there), and return it
/// unbroadcast: the drain round of the stake lifecycle's owner, which is
/// handed its reference.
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
    //    zip records↔paths into the funding contexts (the bond post's
    //    shape — one shared TreeContext, per-input leaf chunk + layers).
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
