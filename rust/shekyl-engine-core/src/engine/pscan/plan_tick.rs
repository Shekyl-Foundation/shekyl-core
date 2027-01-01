// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The plan half of the dispatch tick (`ARCHIVAL_BOND_POST_DELAY.md` BD-Q2,
//! BD-Q3, §3.6): the seam through which the engine signs a due stake and
//! drains an ended persona, the choice of what to sign this tick, the
//! spent-elsewhere ending decided from the scan's evidence, and the sign
//! phase that records what blocked it. Carved out of `dispatch.rs`, whose
//! driver keeps the order of the phases and the single send.

use std::collections::{BTreeMap, BTreeSet};

use shekyl_engine_state::pending_post_block::{EndedPlan, PlanWait, UnsentEnding};
use shekyl_engine_state::{
    DrainedEndedPlan, DrainedSlashedExit, FundingFate, PendingPostBlock, WaitingStake,
};
use shekyl_types::{
    BlockCount, BlockHeight, ChainCount, GlobalOutputIndex, PCanonicalId, PSlot, TxHash,
};
use tokio_util::sync::CancellationToken;

use super::dispatch::{DispatchError, PendingPostStore, PendingSealStore, TickEvidence};
pub(crate) use crate::engine::bond_plan::PlanAttempt;
use crate::engine::bond_plan::{
    canonical_reference, is_due, landed_funding, past_max_wait, plan_due, FundingPlace, SignSubject,
};

/// The driver's signing seam: the engine assembles, proves and signs a due
/// stake, and drains a persona whose plan ended. The driver decides **when**; the engine does the work and
/// owns every secret (BD-Q3: "the driver has the engine assemble, then seals
/// the signed bytes, then sends"). Tests script the outcomes.
pub(crate) trait BondPlanSigner: Send + Sync + 'static {
    /// Sign `persona`'s due plan, or re-sign its post never sent, at the
    /// canonical reference for `tip`, and seal it in place of the record.
    fn sign_at_due(
        &self,
        persona: PCanonicalId,
        tip: ChainCount,
    ) -> impl std::future::Future<Output = PlanAttempt> + Send;

    /// Send the drain that empties the ended persona at `p_slot` to the
    /// principal (it never bonded, so it owes no exit). A fee above the funding, or any other refusal, waits
    /// for the next tick; there is no maximum, because nothing else can return
    /// these funds.
    fn drain_ended(
        &self,
        p_slot: PSlot,
        persona: PCanonicalId,
    ) -> impl std::future::Future<Output = ()> + Send;

    /// The persona at `p_slot` ended without a bond: it stops serving, so it
    /// never receives a second funding, and its retirement is not held back
    /// as serving. Called for every ended plan on every tick. The actor call
    /// is idempotent, so a tick whose previous call failed stops it on the
    /// next one.
    fn persona_ended(&self, p_slot: PSlot) -> impl std::future::Future<Output = ()> + Send;

    /// The persona at `p_slot` has a signed post with no terminal verdict:
    /// it serves (`SINGLE_STAKE_ENTRY.md` SV-Q4). Its due already began it;
    /// this covers a reopen, which starts with only a matched bond serving.
    /// Called for every such post on every tick, after the endings; the
    /// actor call is idempotent, and a refusal (another persona serves) is
    /// logged.
    fn persona_serving(&self, p_slot: PSlot) -> impl std::future::Future<Output = ()> + Send;

    /// Whether the onion of the persona at `p_slot` is confirmed reachable
    /// now (`SINGLE_STAKE_ENTRY.md` SV-Q4): its host mints an
    /// `OnionConfirmed` for that slot at this call. Its bond post is sent
    /// only then, so the post never names a persona nobody can reach. Asked
    /// at selection, under the pending lock, so it does not wait; and again
    /// immediately before the send, since a confirmation says nothing about
    /// a later moment.
    fn onion_confirmed(&self, p_slot: PSlot) -> bool;

    /// The ended persona at `p_slot` is durably retired (its retired record is
    /// in the scan's seal): its slot leaves the live staking record this
    /// session, as the open-time reconcile would, so staking again takes a
    /// new persona.
    fn slot_retired(&self, p_slot: PSlot) -> impl std::future::Future<Output = ()> + Send;

    /// What the send journal says about each funding send in `txs`
    /// (`SINGLE_STAKE_ENTRY.md` SV-Q2). A send with no journal row is judged
    /// only when no first stake is in its foreground: a foreground stake
    /// seals its plan before its send's row exists.
    ///
    /// # Errors
    ///
    /// [`LedgerStopped`](crate::engine::ledger_owner::LedgerStopped): the
    /// wallet is closing, so the tick judges nothing.
    fn funding_fates(
        &self,
        txs: BTreeSet<TxHash>,
    ) -> impl std::future::Future<
        Output = Result<BTreeMap<TxHash, FundingFate>, crate::engine::ledger_owner::LedgerStopped>,
    > + Send;

    /// Offer the saved bytes of the funding send `tx` to the daemon again
    /// (SV-Q2's W2 window: saved, then the wallet stopped before the
    /// daemon's answer). A refusal is logged; the send's fate still ends
    /// the plan.
    fn resend_funding(&self, tx: TxHash) -> impl std::future::Future<Output = ()> + Send;
}

/// The funding sends still awaited (`SINGLE_STAKE_ENTRY.md` SV-Q2), judged
/// from the journal before the plan pass, with each one's fate.
///
/// A send saved in an earlier session that may still land is offered to the
/// daemon again, once per session: its bytes are durable and nothing else
/// re-offers a send this session did not dispatch (W2). A send that landed
/// or can no longer land is not.
pub(crate) async fn funding_fates_resending<S: PendingSealStore, G: BondPlanSigner>(
    store: &PendingPostStore<S>,
    signer: &G,
    resent_this_session: &mut BTreeSet<TxHash>,
) -> Result<BTreeMap<TxHash, FundingFate>, DispatchError> {
    let awaiting = store
        .read(PendingPostBlock::awaiting_funding_txs)
        .await
        .map_err(|e| DispatchError::Store(Box::new(e)))?;
    if awaiting.is_empty() {
        return Ok(BTreeMap::new());
    }
    let fates = signer.funding_fates(awaiting).await?;
    for (tx, fate) in &fates {
        if *fate == FundingFate::Pending && resent_this_session.insert(*tx) {
            signer.resend_funding(*tx).await;
        }
    }
    Ok(fates)
}

/// A post never sent whose reference is no longer the canonical one for
/// `tip`: it is signed again before its first send (BD-Q3 Rule 1), never
/// sent at an older age. Only once it is due ([`is_due`]): a tip a reorg
/// took below the due signs nothing. Lowest persona first. The maximum wait
/// is measured from the count the post was signed at.
pub(super) fn resign_candidate(block: &PendingPostBlock, tip: ChainCount) -> Option<SignSubject> {
    let canonical = canonical_reference(tip)?;
    block
        .waiting_stakes()
        .filter_map(|waiting| {
            let WaitingStake::Unsent(post) = waiting else {
                return None;
            };
            (post.reference_height != canonical && is_due(post.due, tip))
                .then_some(SignSubject::at(post.persona, post.due))
        })
        .min_by_key(|subject| subject.persona())
}

/// The due plan to sign this tick: the earliest due at or below `tip`
/// (BD-Q2), ties by persona. A plan whose funding has no live record has no
/// due; the spent-elsewhere ending has already removed it this pass.
pub(super) fn sign_candidate(
    block: &PendingPostBlock,
    funding: &BTreeMap<GlobalOutputIndex, FundingPlace>,
    reorg_depth: BlockCount,
    tip: ChainCount,
) -> Option<SignSubject> {
    block
        .waiting_stakes()
        .filter_map(|waiting| {
            let WaitingStake::Plan(plan) = waiting else {
                return None;
            };
            plan_due(plan, funding, reorg_depth).map(|due| SignSubject::at(plan.persona, due))
        })
        .filter(|subject| is_due(subject.due(), tip))
        .min_by_key(|subject| (subject.due(), subject.persona()))
}

/// What to sign this tick: a post never sent whose reference aged first
/// (BD-Q3 Rule 1), else the earliest due plan (BD-Q2). A post never sent
/// comes before a plan, because it was due first.
pub(super) fn select_sign_target(
    block: &PendingPostBlock,
    funding: &BTreeMap<GlobalOutputIndex, FundingPlace>,
    reorg_depth: BlockCount,
    tip: ChainCount,
) -> Option<SignSubject> {
    resign_candidate(block, tip).or_else(|| sign_candidate(block, funding, reorg_depth, tip))
}

/// End every plan, and every post never sent, whose reserved funding left
/// the reorg-deep live set (ruled 2026-11-26): it was spent by another
/// transaction, since nothing outside the wallet can spend `P`'s outputs
/// and a record never sent cannot have landed. Whatever is left is drained.
/// Absence counts only once the sealed scan has covered the block the
/// funding sits in: an output missing from a scan that has not reached it (a
/// rescan, a reset seal) is not spent.
pub(super) fn end_spent_elsewhere(
    block: &mut PendingPostBlock,
    evidence: &TickEvidence<'_>,
    at: BlockHeight,
) -> Vec<EndedPlan> {
    let covered = |through: BlockHeight| evidence.scanned_through.is_some_and(|s| s >= through);
    let gone = |gindexes: &[GlobalOutputIndex]| {
        gindexes.iter().any(|g| !evidence.live_funding.contains(g))
    };
    // Waiting rows only: a sent post's missing input is its own confirmation,
    // and [`StakeStage::waiting`] is what keeps that row out of this ending.
    let spent: Vec<PCanonicalId> = block
        .waiting_stakes()
        .filter(|waiting| covered(waiting.funded_through()) && gone(waiting.funding_gindexes()))
        .map(WaitingStake::persona)
        .collect();
    spent
        .iter()
        .filter_map(|persona| block.end_plan(persona, UnsentEnding::SpentElsewhere, at))
        .collect()
}

/// The sign phase (outside the pending lock): the engine assembles and seals
/// the signed post itself, through the same gate; this records what blocked
/// an attempt, and ends a plan that is unbondable, or still blocked for a
/// limited reason past its maximum wait. An ended persona stops serving at
/// once.
pub(super) async fn sign_due<S: PendingSealStore, G: BondPlanSigner>(
    store: &PendingPostStore<S>,
    signer: &G,
    target: SignSubject,
    tip: ChainCount,
    at: BlockHeight,
    cancel: &CancellationToken,
) -> Result<(), DispatchError> {
    // A close does not wait out a fill or a proof: the attempt is dropped,
    // and its one write, the checked seal, is a single atomic save that
    // either happened or did not. The next open signs again.
    let attempt = tokio::select! {
        biased;
        () = cancel.cancelled() => return Ok(()),
        attempt = signer.sign_at_due(target.persona(), tip) => attempt,
    };
    let ended = match attempt {
        PlanAttempt::Signed | PlanAttempt::Raced => None,
        PlanAttempt::StopGap(gap) => {
            let until = tip.saturating_add(gap);
            store
                .mutate(|block| {
                    // It no longer waits on the other persona, only on its
                    // own later due.
                    let mut changed = block.start_entry_gap(&target.persona(), until);
                    changed |= block.set_sign_wait(&target.persona(), None);
                    (changed, ())
                })
                .await
                .map_err(|e| DispatchError::Store(Box::new(e)))?;
            tracing::info!(
                gap = gap.to_raw(),
                "staking: the persona that served has stopped; a due stake begins after \
                 its gap"
            );
            None
        }
        PlanAttempt::Wait(wait) => {
            let waited_out = wait.is_limited() && past_max_wait(target.due(), tip);
            let ended = store
                .mutate(|block| {
                    let mut changed = block.set_sign_wait(&target.persona(), Some(wait));
                    // A plan that waits on another persona's serving takes
                    // the gap after its stop (SV-Q7).
                    if wait == PlanWait::PredecessorServing {
                        changed |= block.await_predecessor_stop(&target.persona());
                    }
                    let ended = waited_out
                        .then(|| block.end_plan(&target.persona(), UnsentEnding::WaitedOut, at))
                        .flatten();
                    changed |= ended.is_some();
                    (changed, ended)
                })
                .await
                .map_err(|e| DispatchError::Store(Box::new(e)))?;
            if ended.is_some() {
                tracing::warn!(
                    ?wait,
                    "staking: a planned stake could still not be signed when its maximum \
                     wait passed; it ended, nothing was sent, and its funding is returned to \
                     this wallet"
                );
            } else {
                tracing::info!(?wait, "staking: a due stake was not signed this tick");
            }
            ended
        }
        PlanAttempt::Unbondable => {
            let ended = store
                .mutate(|block| {
                    let ended = block.end_plan(&target.persona(), UnsentEnding::Unbondable, at);
                    (ended.is_some(), ended)
                })
                .await
                .map_err(|e| DispatchError::Store(Box::new(e)))?;
            if ended.is_some() {
                tracing::warn!(
                    "staking: the shards a planned stake owes can no longer be bonded; it \
                     ended, nothing was sent, and its funding is returned to this wallet"
                );
            }
            ended
        }
    };
    if let Some(ended) = ended {
        signer.persona_ended(ended.p_slot).await;
    }
    Ok(())
}

/// What one tick hands back to the scan task: the ended personas whose
/// funding is drained and that the task retires, the way it retires a
/// released persona (the actor wipe behind the funded gate, then the durable
/// retired record). The driver drops their pending records once the retired
/// set shows them, on a later tick.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct TickOutcome {
    /// Ended plans to retire, in record order. Each value is the drain
    /// predicate, so the task's witness does not re-derive it.
    pub(crate) retire: Vec<DrainedEndedPlan>,
    /// Stopped personas found slashed to zero whose own coins are drained, in
    /// record order: retired the same way.
    pub(crate) retire_slashed: Vec<DrainedSlashedExit>,
}

/// What this tick does about a due stake.
///
/// [`Self::Sign`] is signed. [`Self::Unconfirmed`] is not: the pending
/// file's last save is not confirmed. [`report_plan_endings`] says so on
/// each such tick, because that line is the hold's only signal. This pass
/// does not log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DueSign {
    /// Nothing is due.
    NotDue,
    /// The seal is covered and a due target exists.
    Sign(SignSubject),
    /// A due target exists, and the pending file's last save is not confirmed.
    Unconfirmed(SignSubject),
}

/// What the plan half of phase 1 decided, under the pending lock.
pub(super) struct PlanPass {
    /// Plans whose funding send can no longer land (SV-Q2): ended as
    /// `unfunded`, with nothing to drain.
    pub(super) unfunded: Vec<EndedPlan>,
    /// Plans (or posts never sent) whose reserved funding was spent by
    /// another transaction this tick: ended as `spent_elsewhere`.
    pub(super) spent_elsewhere: Vec<EndedPlan>,
    /// Ended plans whose persona's funding is drained: the task retires them.
    /// A [`DrainedEndedPlan`] is this predicate's proof.
    pub(super) drained: Vec<DrainedEndedPlan>,
    /// Slashed exits whose persona's own coins are drained: the task retires
    /// them. A [`DrainedSlashedExit`] is that predicate's proof.
    pub(super) drained_slashed: Vec<DrainedSlashedExit>,
    /// What this tick does about a due stake. [`DueSign::Sign`] is the one
    /// the driver signs.
    pub(super) due: DueSign,
    /// The one ended persona whose drain is owed this tick, if any.
    pub(super) drain_owed: Option<(PSlot, PCanonicalId)>,
    /// Slots of ended personas whose retirement is durable: their records
    /// were dropped this tick, and they leave the live staking record.
    pub(super) retired_slots: Vec<PSlot>,
    /// Every ended plan's slot. Each tick stops these serving, so a failed
    /// stop is retried while the row remains.
    pub(super) ended_slots: Vec<PSlot>,
    /// The slot of every signed post with no terminal verdict. Each tick
    /// begins these serving, after the endings.
    pub(super) serving_slots: Vec<PSlot>,
}

/// The plan half of phase 1: take up the funding the scan found and end the
/// plans whose funding send can no longer land (SV-Q1, SV-Q2), end what was
/// spent elsewhere, drop ended plans whose persona the scan has durably
/// retired, find the ended plans whose funding is drained (the task retires
/// them) and the one drain owed, and choose what a due stake does this tick
/// ([`DueSign`]). Returns whether the block changed.
#[allow(clippy::too_many_arguments)] // each is a distinct input of the one pass; a struct would only rename them.
pub(super) fn plan_pass(
    block: &mut PendingPostBlock,
    evidence: &TickEvidence<'_>,
    fates: &BTreeMap<TxHash, FundingFate>,
    covered: bool,
    reorg_depth: BlockCount,
    tip: ChainCount,
    at: BlockHeight,
) -> (bool, PlanPass) {
    let (funding_changed, unfunded) =
        block.resolve_funding(&landed_funding(evidence.funding), fates, at);
    let spent_elsewhere = end_spent_elsewhere(block, evidence, at);
    let dropped = block.drop_retired_plans(evidence.retired);
    let dropped_slashed = block.drop_retired_slashed_exits(evidence.retired);
    let changed = funding_changed
        || !spent_elsewhere.is_empty()
        || !dropped.is_empty()
        || !dropped_slashed.is_empty();
    let retired_slots = dropped
        .iter()
        .map(|e| e.p_slot)
        .chain(dropped_slashed.iter().map(|e| e.p_slot))
        .collect();
    let ended_slots = block
        .ended_plans()
        .iter()
        .map(|ended| ended.p_slot)
        .collect();
    let serving_slots = block
        .posts()
        .iter()
        .filter(|post| post.terminal.is_none())
        .map(|post| post.p_slot)
        .collect();
    let drained: Vec<DrainedEndedPlan> = block
        .drained_plans(evidence.live_funding, evidence.scanned_through)
        .collect();
    let drained_slashed: Vec<DrainedSlashedExit> = block
        .drained_slashed_exits(evidence.own_coin_slots, evidence.scanned_through)
        .collect();
    let drain_owed = block
        .ended_plans()
        .iter()
        .find(|e| e.holds_funding(evidence.live_funding) && !block.has_live_drain_for(&e.persona))
        .map(|e| (e.p_slot, e.persona));
    // A covered seal signs. An uncovered one names the target and does not
    // sign it; the log of that hold is [`report_plan_endings`]'s.
    let due = match select_sign_target(block, evidence.funding, reorg_depth, tip) {
        Some(subject) if covered => DueSign::Sign(subject),
        Some(subject) => DueSign::Unconfirmed(subject),
        None => DueSign::NotDue,
    };
    (
        changed,
        PlanPass {
            unfunded,
            spent_elsewhere,
            drained,
            drained_slashed,
            due,
            drain_owed,
            retired_slots,
            ended_slots,
            serving_slots,
        },
    )
}

/// After the seal that decided them: each durably retired slot leaves the
/// live staking record, every ended plan's persona stops serving, and then
/// every signed post's persona serves. The second call covers endings from
/// earlier ticks whose stop did not land.
pub(super) async fn report_plan_endings<G: BondPlanSigner>(signer: &G, pass: &PlanPass) {
    for slot in &pass.retired_slots {
        signer.slot_retired(*slot).await;
    }
    for slot in &pass.ended_slots {
        signer.persona_ended(*slot).await;
    }
    for slot in &pass.serving_slots {
        signer.persona_serving(*slot).await;
    }
    if !pass.unfunded.is_empty() {
        tracing::warn!(
            count = pass.unfunded.len(),
            "staking: the payment that would have started a stake did not go through; the \
             stake was stopped, nothing was set aside, and the amount is still in this \
             wallet's balance"
        );
    }
    let ended = &pass.spent_elsewhere;
    if !ended.is_empty() {
        tracing::warn!(
            count = ended.len(),
            "staking: a planned stake's funding was spent by another transaction; the stake \
             ended as spent elsewhere, nothing was sent, and whatever is left is returned to \
             this wallet"
        );
    }
    // The hold's only signal. The onion hold logs once, because the user
    // sentence and the alarms carry it after that; nothing else says that a
    // save is what holds this sign, so the line is said on each tick it lasts.
    if let DueSign::Unconfirmed(_) = pass.due {
        tracing::info!(
            "staking: a due stake is not signed this tick: the pending file's last save \
             is not yet confirmed on disk"
        );
    }
}
