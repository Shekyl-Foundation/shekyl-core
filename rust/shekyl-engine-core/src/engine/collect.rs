// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! How [`StakeFacade::collect_unstaked`] turns exit-key holdings into one drain.
//!
//! One loop. It asks [`Engine::drain_exit_slot`]
//! for each slot the step names, stops at the first send or real fault, and
//! then reads the holdings again. A slot whose exit keys can be spent now is
//! tried first. A slot the tree has not served is tried only when that wait
//! is the collection's answer, and then every such slot is tried, lowest
//! first, so one refusal does not hide a later slot the tree has caught up
//! for. The loop does not ask a second time.
//!
//! The ledger stores a slot as the raw index on
//! [`ExitTransfer`](shekyl_engine_state::ExitTransfer). [`PSlot`] is the edge
//! this procedure speaks.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;

use shekyl_engine_file::WalletFile;
use shekyl_types::PSlot;
use shekyl_units::AtomicUnits;
use tokio::sync::RwLock;

use super::super::cadence::ExitDrain;
use super::super::error::SendError;
use super::super::ledger_spend::ExitHolding;
use super::super::pending::{SubmitOutcome, SubmitReceipt};
use super::super::pending_post_gate::{ForegroundSession, UserPendingPost};
use super::super::signer::EngineSignerKind;
use super::super::stake_facade::StakeFacade;
use super::super::traits::{DaemonEngine, EconomicsEngine, PendingTxEngine, RefreshEngine};
use super::super::{Engine, LedgerHandle};
use super::{CollectOutcome, CollectUnstakedError, SweepPass};

/// What the collection does next.
enum CollectStep {
    /// Drain these slots. Each holds an output a build would take.
    /// Afterwards the holdings are read again.
    DrainReady(Vec<PSlot>),
    /// Drain these slots once. The tree had not served them at the
    /// reading. A send, a fault, or the strongest refusal is the reply.
    ProbeRebuild(Vec<PSlot>),
    /// The reply is known. No slot is drained.
    Settled(Result<CollectOutcome, CollectUnstakedError>),
}

/// The wait the exit keys are under, strongest first. A drain in flight,
/// then an output still maturing, then one the tree has not served.
#[derive(Clone, Copy)]
enum ExitWait {
    InFlight,
    Immature,
    Rebuilding,
}

/// A refusal that means this slot, on this call, and not the collection.
/// A later slot replaces an earlier one only when its class outranks:
/// the tree, then maturity, then dust. The same class keeps the earlier
/// slot, which is the lower one. Dust and maturity become the collection's
/// own replies, so they carry no build error. A tree refusal is the
/// build's own error, figures included.
enum HeldRefusal {
    Dust,
    Immature,
    Rebuilding(SendError),
}

impl HeldRefusal {
    /// Whether `self` replaces `earlier` as the refusal the walk keeps.
    fn outranks(&self, earlier: &Self) -> bool {
        matches!(
            (self, earlier),
            (Self::Rebuilding(_), Self::Immature | Self::Dust) | (Self::Immature, Self::Dust)
        )
    }
}

/// One slot, inside the loop.
enum OneSlot {
    /// Stop. This is the reply.
    Done(Result<CollectOutcome, CollectUnstakedError>),
    /// Try the next slot, carrying this refusal.
    Continue(Option<HeldRefusal>),
}

/// The slots whose exit keys hold an output a build would take, lowest
/// first. The map is keyed by [`PSlot`], so iteration order is slot order.
fn ready_slots(holdings: &BTreeMap<PSlot, ExitHolding>) -> Vec<PSlot> {
    holdings
        .iter()
        .filter(|(_, holding)| holding.has_ready())
        .map(|(&slot, _)| slot)
        .collect()
}

/// The slots whose exit keys hold an output the tree has not served,
/// lowest first.
fn rebuilding_slots(holdings: &BTreeMap<PSlot, ExitHolding>) -> Vec<PSlot> {
    holdings
        .iter()
        .filter(|(_, holding)| !holding.rebuilding.is_zero())
        .map(|(&slot, _)| slot)
        .collect()
}

/// The wait the holdings name. `None` when nothing is waiting.
fn exit_wait(holdings: &BTreeMap<PSlot, ExitHolding>) -> Option<ExitWait> {
    if holdings.values().any(|holding| holding.in_flight) {
        Some(ExitWait::InFlight)
    } else if holdings.values().any(|holding| !holding.incoming.is_zero()) {
        Some(ExitWait::Immature)
    } else if holdings
        .values()
        .any(|holding| !holding.rebuilding.is_zero())
    {
        Some(ExitWait::Rebuilding)
    } else {
        None
    }
}

/// The reply for a holdings wait the collection does not probe.
/// `None` for a tree wait: that wait is the probe.
fn terminal_wait(wait: ExitWait) -> Option<CollectUnstakedError> {
    match wait {
        ExitWait::InFlight => Some(CollectUnstakedError::PassInFlight),
        ExitWait::Immature => Some(CollectUnstakedError::NothingSpendableYet),
        ExitWait::Rebuilding => None,
    }
}

/// The first step. Ready slots are drained even while another slot waits.
/// With nothing ready, a holdings wait is the reply, except a tree wait,
/// which is the probe.
fn collect_opening(holdings: &BTreeMap<PSlot, ExitHolding>) -> CollectStep {
    let ready = ready_slots(holdings);
    if !ready.is_empty() {
        return CollectStep::DrainReady(ready);
    }
    match exit_wait(holdings) {
        Some(wait) => match terminal_wait(wait) {
            Some(err) => CollectStep::Settled(Err(err)),
            None => CollectStep::ProbeRebuild(rebuilding_slots(holdings)),
        },
        None if holdings.is_empty() => {
            CollectStep::Settled(Err(CollectUnstakedError::NoExitToCollect))
        }
        None => CollectStep::Settled(Ok(CollectOutcome::NothingLeft)),
    }
}

/// The step after every ready slot refused. A holdings wait outranks the
/// refusal the builds returned. A tree wait uses a rebuild refusal a build
/// already returned; otherwise it probes the rebuilding slots.
fn after_ready(
    holdings: &BTreeMap<PSlot, ExitHolding>,
    deferred: Option<HeldRefusal>,
) -> CollectStep {
    match exit_wait(holdings) {
        Some(ExitWait::InFlight) => CollectStep::Settled(Err(CollectUnstakedError::PassInFlight)),
        Some(ExitWait::Immature) => {
            CollectStep::Settled(Err(CollectUnstakedError::NothingSpendableYet))
        }
        Some(ExitWait::Rebuilding) => match deferred {
            Some(HeldRefusal::Rebuilding(err)) => {
                CollectStep::Settled(Err(CollectUnstakedError::Send(err)))
            }
            _ => CollectStep::ProbeRebuild(rebuilding_slots(holdings)),
        },
        None => CollectStep::Settled(Err(match deferred {
            Some(refusal) => collection_refusal(refusal),
            None => CollectUnstakedError::DustRemainder,
        })),
    }
}

/// Keep the refusal that outranks. The same class keeps the earlier one.
fn prefer(kept: Option<HeldRefusal>, next: HeldRefusal) -> HeldRefusal {
    match kept {
        Some(kept) if !next.outranks(&kept) => kept,
        _ => next,
    }
}

/// A not-now refusal, or a fault that stops the walk.
fn hold_refusal(err: SendError) -> Result<HeldRefusal, CollectUnstakedError> {
    match err {
        SendError::InsufficientFunds { .. } => Ok(HeldRefusal::Dust),
        SendError::OutputNotYetSpendable { .. } => Ok(HeldRefusal::Immature),
        SendError::SpendUnavailableRebuilding { .. } => Ok(HeldRefusal::Rebuilding(err)),
        other => Err(CollectUnstakedError::Send(other)),
    }
}

/// The collection's reply for the refusal the walk kept, once no holdings
/// wait outranks it.
fn collection_refusal(refusal: HeldRefusal) -> CollectUnstakedError {
    match refusal {
        HeldRefusal::Dust => CollectUnstakedError::DustRemainder,
        HeldRefusal::Immature => CollectUnstakedError::NothingSpendableYet,
        HeldRefusal::Rebuilding(err) => CollectUnstakedError::Send(err),
    }
}

/// The reply when the probe sent nothing. The probe's slots were named by
/// a tree wait, so a refusal was returned for one of them.
fn probe_refusal(deferred: Option<HeldRefusal>) -> CollectUnstakedError {
    collection_refusal(deferred.expect("a rebuild probe is named by a slot whose build refused"))
}

/// Whether anything stays on the exit keys once `drained` is swept.
///
/// `candidates_left` is what this sweep's input limit did not take. Every
/// other slot counts whatever it holds. The drained slot counts what the
/// sweep could not take: candidates left, an output the tree has not
/// served, one still maturing, or one an earlier send carries. Its ready
/// outputs do not count: the sweep took them.
fn collection_remains(
    holdings: &BTreeMap<PSlot, ExitHolding>,
    drained: PSlot,
    candidates_left: usize,
) -> bool {
    holdings.iter().any(|(&slot, holding)| {
        if slot == drained {
            candidates_left > 0
                || !holding.rebuilding.is_zero()
                || !holding.incoming.is_zero()
                || holding.in_flight
        } else {
            holding.holds_any()
        }
    })
}

/// The collection's answer from one sent drain.
fn sent_outcome(
    receipt: SubmitReceipt,
    amount: AtomicUnits,
    another_pool_remains: bool,
) -> CollectOutcome {
    let pass = SweepPass {
        tx_hash: receipt.hash(),
        swept: amount,
        another_pool_remains,
    };
    match receipt.outcome {
        SubmitOutcome::Queued { .. } => CollectOutcome::Queued(pass),
        SubmitOutcome::Accepted { .. }
        | SubmitOutcome::AlreadyInPool { .. }
        | SubmitOutcome::AlreadyInChain { .. } => CollectOutcome::Swept(pass),
    }
}

/// Apply one drain. A not-now refusal continues. A send or a fault stops.
fn apply_one(
    holdings: &BTreeMap<PSlot, ExitHolding>,
    slot: PSlot,
    drained: ExitDrain,
    deferred: Option<HeldRefusal>,
) -> OneSlot {
    match drained {
        ExitDrain::Sent {
            receipt,
            amount,
            candidates_left,
        } => OneSlot::Done(Ok(sent_outcome(
            receipt,
            amount,
            collection_remains(holdings, slot, candidates_left),
        ))),
        ExitDrain::NotBuilt(err) => match hold_refusal(err) {
            Ok(next) => OneSlot::Continue(Some(prefer(deferred, next))),
            Err(fault) => OneSlot::Done(Err(fault)),
        },
        ExitDrain::NotSent(err) => OneSlot::Done(Err(CollectUnstakedError::NotSent(err))),
    }
}

/// Walk `drain_slot` until the collection has a reply.
///
/// `drain_slot` is called for one slot at a time and only for a slot the
/// current step names. A send or a fault returns before the next slot.
/// A probe is the last step: its refusals are the reply.
async fn drive<F, Fut>(
    holdings: &BTreeMap<PSlot, ExitHolding>,
    mut drain_slot: F,
) -> Result<CollectOutcome, CollectUnstakedError>
where
    F: FnMut(PSlot) -> Fut,
    Fut: Future<Output = ExitDrain>,
{
    let mut step = collect_opening(holdings);
    loop {
        let (slots, probe) = match step {
            CollectStep::Settled(result) => return result,
            CollectStep::DrainReady(slots) => (slots, false),
            CollectStep::ProbeRebuild(slots) => (slots, true),
        };
        let mut deferred = None;
        for slot in slots {
            let drained = drain_slot(slot).await;
            match apply_one(holdings, slot, drained, deferred.take()) {
                OneSlot::Done(result) => return result,
                OneSlot::Continue(next) => deferred = next,
            }
        }
        step = if probe {
            CollectStep::Settled(Err(probe_refusal(deferred)))
        } else {
            after_ready(holdings, deferred)
        };
    }
}

/// Exit-key rows, keyed by [`PSlot`]. The ledger answers the raw index.
fn holdings_by_slot(raw: BTreeMap<u32, ExitHolding>) -> BTreeMap<PSlot, ExitHolding> {
    raw.into_iter()
        .map(|(slot, holding)| (PSlot::from_raw(slot), holding))
        .collect()
}

#[allow(private_bounds, clippy::type_complexity)]
impl<S, D, E, R, P> StakeFacade<'_, S, D, LedgerHandle, E, R, P, WalletFile>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    Engine<S, D, LedgerHandle, E, R, P, WalletFile>: Send + Sync,
{
    /// Drain the exit keys of one staking slot to this wallet's own
    /// address: the drain the wallet runs by itself at each chain advance,
    /// asked for now (`INPUT_GRAMMAR.md` IG-Q135, ruled 2026-12-25). A
    /// release pays the slot's exit keys (`STAKING_SERVICE.md` §7), so this
    /// is where a stake's money comes back.
    ///
    /// The slot is the lowest whose exit keys hold an output a build would
    /// take (engine-resolved; no wire parameter). The drain is an ordinary
    /// sweep of those candidates, or of the input limit's count of the
    /// largest. A slot that cannot be swept now is passed over, so its wait
    /// or its dust cannot hide a later slot a build can take. When none was
    /// sent, one answer names the result: a drain in flight, then an output
    /// that has not matured, then one the tree has not served, then dust.
    /// The reply's completion fact is [`SweepPass::another_pool_remains`].
    pub async fn collect_unstaked(
        engine: Arc<RwLock<Engine<S, D, LedgerHandle, E, R, P, WalletFile>>>,
    ) -> Result<CollectOutcome, CollectUnstakedError> {
        let (gate, ledger, readiness, staker) = {
            let g = engine.read().await;
            (
                g.pending_gate.clone(),
                g.ledger.clone(),
                g.curve_tree.published_readiness(),
                g.has_stake_engine(),
            )
        };
        // User work always wins (`ENGINE_CADENCE_DRIVER.md` §3): while this
        // collection runs, the cadence's own exit drain yields instead of
        // racing it for the same outputs.
        let _foreground = ForegroundSession::enter(UserPendingPost::CollectUnstaked, &gate);
        // The tree's readiness is read before the question, as the balance
        // reads it: a block merged in between counts as still syncing.
        let holdings = holdings_by_slot(ledger.exit_holdings(readiness).await?);
        // A wallet with no stake engine and no exit row has staked nothing,
        // and answers `NotStaker` (-29513) as `unstake` does. A wallet whose
        // last persona was retired runs no stake engine after its next open
        // either (`stake_persist::retire_bonded_slot_in`), and what that
        // persona's release paid is still on its exit keys: its rows answer.
        if !staker && holdings.is_empty() {
            return Err(CollectUnstakedError::NotStaker);
        }
        drive(&holdings, |slot| {
            let engine = Arc::clone(&engine);
            async move { engine.read().await.drain_exit_slot(slot).await }
        })
        .await
    }
}

#[cfg(test)]
#[path = "collect_tests.rs"]
mod tests;
