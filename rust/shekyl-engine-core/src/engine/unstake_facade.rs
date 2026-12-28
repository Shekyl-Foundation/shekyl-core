// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The **public** exit façade (PR-C): the composed `unstake` verb, discharged
//! across two named actions on [`StakeFacade`] —
//! [`StakeFacade::unstake`] (the irreversible **stop**, `SINGLE_STAKE_ENTRY.md`
//! SV-Q5) and [`StakeFacade::collect_unstaked`] (the drain of the released
//! stake from its exit keys to the wallet's own address).
//!
//! ## What `unstake` does
//!
//! It saves the persona's stop, then takes its onion down. That is the whole
//! user step. The persona serves out its cooldown (CEN-J16: the cooldown
//! elapsed and its slashes settled), and the cadence driver's release leg
//! (`cadence/release.rs`) then sends its `Release` exit on its own, once
//! consensus admits it. The `Release` spends the persona's two coins with
//! its bond and pays the slot's exit keys (`STAKING_SERVICE.md` §7), so the
//! persona's keys are empty after it and the persona retires on its own. A
//! stop is never undone: the stopped persona is not served again, at this
//! open or any later one.
//!
//! ## Why two verbs, not one
//!
//! A verb overload is an ergonomics question **until its resolution ladder
//! can fall through to an irreversible action**. A single `unstake` that
//! "stops if nothing is exited, else collects" mis-fires exactly when the
//! caller's mental model and the engine's state have diverged: with stake A
//! released but its payout still immature and persona B still bonded, a
//! "finish A" call finds nothing to collect, falls through, and stops **B**
//! for good. Multi-bonded is a routine state (the archival model
//! rotates while bonded — `emission_source.rs`), so the fallback is a trap,
//! not an edge. Two verbs, each refusing outside its own state, cannot
//! mis-select the irreversible step. The frozen §2 method surface
//! (`PRINCIPAL_STAKE_LIFECYCLE.md`) keeps `release()` and `drain()` as
//! separate signatures for the same reason.
//!
//! ## The wire never names a slot
//!
//! Both verbs resolve their slot engine-side (the `first_stake` precedent:
//! the user never names a slot). `unstake` picks the **first eligible
//! live-bonded slot** — the [`live_bonded_personas`] set (confirmed
//! JoinMarket bond, not pending-release, not retired), minus any persona
//! already stopped or whose exit is already sealed in flight, intersected
//! with the persisted slot↔id cache, lowest slot first; a multi-bonded
//! wallet stops one persona per invocation. `unstake` never resolves the
//! *active* persona: the one being exited is routinely not it, and an
//! active-only verb would strand every rotated-away persona's collateral
//! (the `submit_release` slot rationale, one level up). `collect_unstaked`
//! names no persona at all: it drains the lowest slot whose exit keys can
//! spend now.
//!
//! ## What `collect_unstaked` does
//!
//! It runs the drain the wallet runs by itself at each chain advance
//! (`cadence/exit_drain.rs`), now (`INPUT_GRAMMAR.md` IG-Q135, ruled
//! 2026-12-25): one ordinary sweep of a slot's spendable exit-key outputs to
//! the wallet's own address, less the fee. The persona's keys are not
//! touched; a fully slashed persona's pair, which has no release, is the
//! release leg's to drain.
//!
//! ## Completion is a reported fact, never an implication
//!
//! One call drains one slot's exit keys, so a call may not finish the
//! collection: another slot can still hold outputs, this slot can still be
//! maturing or waiting on the tree, or the sweep can leave candidates the
//! input limit did not take. [`CollectOutcome::Swept`] means this slot was
//! drained. The completion fact is [`SweepPass::another_pool_remains`].
//! The caller cannot infer that from the payment.
//!
//! ## Failure disposition (the irreversible-path posture)
//!
//! `unstake` sends nothing, so it has one failure after its resolution: the
//! stop's save was not confirmed ([`UnstakeError::SealNotSaved`]), and the
//! persona still serves. Once the stop is saved the step is taken. A host
//! that is not seen to come down within its bound is reported, not refused
//! ([`UnstakeOutcome::Stopped`]); the serving leg keeps shutting it down. The
//! exit's own failures are the release leg's (`release_dispatch` keeps the
//! seal-before-send dispositions), and the leg looks again at the next
//! block or settlement close.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use shekyl_engine_file::WalletFile;
use shekyl_engine_state::pscan_state::PScanState;
use shekyl_engine_state::PendingPostBlock;
use shekyl_types::{PCanonicalId, PSlot};
use shekyl_units::AtomicUnits;
use tokio::sync::RwLock;

use super::cadence::ExitDrain;
use super::error::{PersistenceError, SendError, SubmitError};
use super::ledger_spend::ExitHolding;
use super::pending::{SubmitOutcome, SubmitReceipt, TxHash};
use super::pending_post_gate::{ForegroundSession, UserPendingPost};
use super::signer::EngineSignerKind;
use super::stake_facade::StakeFacade;
use super::stake_stage::StageMismatch;
use super::staking_read::live_bonded_personas;

use super::traits::{DaemonEngine, EconomicsEngine, PendingTxEngine, RefreshEngine};
use super::{Engine, LedgerHandle, StakingReadError};

/// How long `unstake` waits for a stopped persona's host to come down: the
/// serving task's shutdown, which stops its tor and waits for the task, takes
/// seconds. Past the bound the stop is still saved, and the next open does not
/// serve the persona.
const ONION_DOWN_BOUND: Duration = Duration::from_secs(30);

/// What one `unstake` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnstakeOutcome {
    /// The persona was stopped (`SINGLE_STAKE_ENTRY.md` SV-Q5): its stop is
    /// saved, and it is not served again. Its exit is sent on its own once
    /// its cooldown has elapsed and its slashes have settled; once that exit
    /// is observed, its payout is on the exit keys, which the wallet drains
    /// by itself and [`StakeFacade::collect_unstaked`] drains on request.
    Stopped {
        /// Whether the persona's host was seen to shut down, its onion with
        /// it, within the wait `unstake` gives it. When not, the serving leg
        /// keeps shutting it down, and the next open does not serve it.
        onion_down: bool,
    },
    /// The stake was still a plan, not yet signed, so it was withdrawn
    /// (`ARCHIVAL_BOND_POST_DELAY.md` BD-Q3 as ruled 2026-11-26). Nothing was
    /// sent; the persona's funding returns to this wallet by a drain the
    /// staking scan sends.
    Withdrawn,
}

/// Why [`StakeFacade::unstake`] refused. Arms are cut by remedy (rule 82).
/// The exit's own refusals are not here: the release leg sends it and looks
/// again when one lifts (`cadence/release.rs`).
#[derive(Debug, thiserror::Error)]
pub enum UnstakeError {
    /// This wallet runs no stake engine — it is not an archival staker, and
    /// the exit path does not exist here.
    #[error("this wallet is not a staker: no stake engine is running")]
    NotStaker,
    /// No persona holds a live confirmed bond, and nothing is mid-exit —
    /// there is nothing to unstake.
    #[error("nothing is staked: no persona holds a live bond")]
    NothingStaked,
    /// The stake has not been funded, so there is nothing to stop or to
    /// withdraw: cancelling ends it, and nothing was set aside
    /// (`MARKET_STAKE_ENTRY.md` SL-D11).
    #[error(transparent)]
    Stage(#[from] StageMismatch),
    /// The only bond activity is an in-flight bond **post** — its connect
    /// sets the balance the exit must debit exactly, so wait for it to
    /// confirm, then unstake.
    #[error(
        "your stake is still confirming: a bond post is in flight — wait for it \
         to confirm, then unstake"
    )]
    BondConfirming,
    /// An exit is already in progress for every bonded persona: stopped and
    /// serving out its cooldown, a dispatched exit not yet confirmed (one
    /// live exit per persona), or a confirmed exit awaiting collection. The
    /// exit is sent on its own; the next step is waiting or
    /// [`StakeFacade::collect_unstaked`], never a second stop.
    #[error(
        "an exit is already in progress — the stake is stopped and its exit is \
         sent on its own once its cooldown ends; collect the released collateral \
         with collect_unstaked once the exit confirms"
    )]
    ExitInProgress,
    /// A planned stake's withdrawal records the height it was written at,
    /// and the wallet has scanned no block yet (a rescan under way). A
    /// readiness state with its own remedy: let the wallet sync, then
    /// unstake again. Nothing was written.
    #[error("the wallet has not synced a block yet")]
    NotSynced,
    /// A save of the staking records was not confirmed on disk, so nothing
    /// was sent (Rick, 2026-11-19). For a stop (`SINGLE_STAKE_ENTRY.md`
    /// SV-Q5), the persona was not stopped and still serves; unstaking again
    /// saves it. For a withdrawal, the plan's ending was written but its save
    /// not confirmed; nothing was ever sent for a plan, and once the save is
    /// confirmed the funds are returned. The cause is the save's, and names
    /// its fix.
    #[error("nothing was sent: {0}")]
    SealNotSaved(#[source] PersistenceError),
    /// A non-transient engine fault: a sealed-state read or the resolution
    /// over an incomplete slot index. Fail closed; not retryable by waiting.
    #[error("engine state ({context}): {detail}")]
    Engine {
        /// Which stage refused.
        context: &'static str,
        /// The stage's own rendering.
        detail: String,
    },
    /// The wallet is closing: its ledger answers no more questions, so
    /// nothing was saved or sent.
    #[error("{0}; nothing was saved")]
    LedgerStopped(#[from] super::ledger_owner::LedgerStopped),
}

/// One collection: the drain of one slot's exit keys.
///
/// The drain spends the candidates those keys can spend now, or the input
/// limit's count of the largest.
/// [`Self::another_pool_remains`] is the completion fact: something
/// uncollected remains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SweepPass {
    /// The locally computed tx id of the drain.
    pub tx_hash: TxHash,
    /// What the drain pays the wallet's own address: everything this sweep
    /// could spend, less the fee.
    pub swept: AtomicUnits,
    /// Whether anything uncollected remains: another slot, or this slot's
    /// outputs the sweep did not take (still maturing, waiting on the tree,
    /// in an earlier send, or past the input limit). `false` means the
    /// collection is complete; `true` means run `collect_unstaked` again
    /// later. Normally `false` — one persona stakes at a time.
    pub another_pool_remains: bool,
}

/// What one `collect_unstaked` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollectOutcome {
    /// The drain was sent: the daemon admitted it, or already had it.
    Swept(SweepPass),
    /// The drain was delivered, and the daemon has not judged it yet. The
    /// send journal holds it, and the wallet offers the same bytes again
    /// until it has.
    Queued(SweepPass),
    /// The exit keys were paid and every output on them is spent:
    /// collection is complete.
    NothingLeft,
}

/// Why [`StakeFacade::collect_unstaked`] refused. The collection is an
/// ordinary sweep from a slot's exit keys to the wallet's own address, so a
/// refusal of the build or the submit is the send path's own
/// ([`Self::Send`], [`Self::NotSent`]); the arms before them are the
/// collection's judgement of what the exit keys hold.
#[derive(Debug, thiserror::Error)]
pub enum CollectUnstakedError {
    /// This wallet runs no stake engine.
    #[error("this wallet is not a staker: no stake engine is running")]
    NotStaker,
    /// No release has paid this wallet's exit keys — there is nothing to
    /// collect. Unstake first; the release is sent on its own once the
    /// cooldown ends, and must confirm and be scanned before collection.
    #[error(
        "no confirmed exit awaits collection — unstake first, or wait for the \
         exit to confirm and the wallet to observe it"
    )]
    NoExitToCollect,
    /// The release's outputs are on the exit keys and not spendable **yet**
    /// (not mature at the tip). Wait and call again.
    #[error("the released collateral is not spendable yet — wait for maturity and retry")]
    NothingSpendableYet,
    /// What the exit keys hold cannot pay the drain's fee. It stays on the
    /// exit keys until the fee falls.
    #[error(
        "the remaining residue is too small to move (it cannot fund the fee \
         plus a payable amount); it stays on the stake's exit keys"
    )]
    DustRemainder,
    /// A drain this wallet sent is still in flight and holds the outputs;
    /// wait for it to settle.
    #[error("a sweep pass is already in flight for this stake; wait for it to settle")]
    PassInFlight,
    /// The drain could not be built: the send path's refusal.
    #[error("the collection was not built: {0}")]
    Send(SendError),
    /// The drain was built and not sent: the send path's refusal. Its
    /// reservation was discarded, so its outputs are free again.
    #[error("the collection was not sent: {0}")]
    NotSent(SubmitError),
    /// The wallet is closing: its ledger answers no more questions, so
    /// nothing was saved or sent.
    #[error("{0}; nothing was saved")]
    LedgerStopped(#[from] super::ledger_owner::LedgerStopped),
}

/// The sealed evidence both resolutions read: the P-scan state (live bonds,
/// observed exits, per-slot funding), the pending-post block (in-flight
/// seals), the persisted slot↔id cache, and the saved stops. One read, plain
/// (not the seam's generation-coherent basis — resolution only *proposes*;
/// every race is re-checked at the seam's own seal admission).
struct ExitEvidence {
    pscan: Option<PScanState>,
    pending: Option<PendingPostBlock>,
    /// Slot↔id addressing, keyed by [`PSlot`]. The persisted cache keeps raw
    /// `u32` keys (postcard state, rule 118); [`read_exit_evidence`] converts
    /// at the boundary so everything transform-shaped speaks the typed slot.
    id_by_slot: BTreeMap<PSlot, PCanonicalId>,
    /// The personas `unstake` has stopped (`SINGLE_STAKE_ENTRY.md` SV-Q5).
    stopped: BTreeSet<PSlot>,
}

/// The `unstake` resolution verdict, separated from I/O so the ladder is
/// unit-testable state-by-state.
#[derive(Debug, PartialEq, Eq)]
enum UnstakeTarget {
    /// Stop this slot (the first live-bonded slot not already stopped).
    Stop(PSlot),
    /// Nothing live-bonded, but a stake is still a plan: withdraw it.
    Withdraw(PCanonicalId),
    /// Nothing left to stop, but exits are owed, in flight or awaiting
    /// collection. `unfunded` is a stake still being gathered beside that
    /// exit: `cancel` is the verb that applies to it.
    ExitInProgress {
        /// A stake that has not been funded is also in the block.
        unfunded: bool,
    },
    /// Nothing live-bonded, but a bond post is confirming.
    BondConfirming,
    /// Nothing is bonded, and the stake in flight has not been funded:
    /// `cancel` ends it.
    NotFunded,
    /// Nothing staked at all.
    NothingStaked,
}

/// An exit is already underway. `unfunded` is read here, with the rest of
/// the classification, so the handler does not scan the block again.
fn exit_in_progress(pending: Option<&PendingPostBlock>) -> UnstakeTarget {
    UnstakeTarget::ExitInProgress {
        unfunded: pending.is_some_and(|block| block.unfunded().is_some()),
    }
}

/// Resolve what `unstake` should do from the sealed evidence.
///
/// The live-bond set is the authoritative derivation
/// ([`live_bonded_personas`]); the slot cache only *addresses* it. A live
/// persona missing from the cache fails closed ([`Err`]) rather than
/// reading as "nothing staked" — a bonded staker must never be told they
/// hold nothing over an incomplete index (the staking-read fail-closed
/// posture).
fn resolve_unstake_target(evidence: &ExitEvidence) -> Result<UnstakeTarget, &'static str> {
    let Some(pscan) = evidence.pscan.as_ref() else {
        // Never scanned: no confirmed bond can be observed. In-flight posts
        // can still exist (sealed before the first scan seal).
        return Ok(match evidence.pending.as_ref() {
            Some(p) => in_flight_target(p),
            None => UnstakeTarget::NothingStaked,
        });
    };

    let live = live_bonded_personas(pscan);
    // A persona already stopped, or whose exit is already sealed (dispatched,
    // unconfirmed), is still in the confirmed-bond set — the exit is not yet
    // observed — but it must not be an unstake target: its exit is owed or
    // in flight, and while it held the lowest slot it would shadow every
    // OTHER live bond, which could then never be stopped. Exclude the
    // mid-exit personas and target the lowest ELIGIBLE bond — the ladder's
    // order is unchanged, the candidate set is not. When every live bond is
    // mid-exit, `candidates` is empty and the fall-through below returns
    // `ExitInProgress`.
    let mut exiting: BTreeSet<PCanonicalId> = evidence
        .pending
        .as_ref()
        .map(|p| p.releases().iter().map(|u| u.persona).collect())
        .unwrap_or_default();
    exiting.extend(
        evidence
            .stopped
            .iter()
            .filter_map(|slot| evidence.id_by_slot.get(slot).copied()),
    );
    let candidates: BTreeSet<PCanonicalId> = live
        .iter()
        .copied()
        .filter(|id| !exiting.contains(id))
        .collect();
    let live_slots = address_personas(
        &evidence.id_by_slot,
        |id| candidates.contains(id),
        candidates.len(),
        "a live-bonded persona is missing from the slot index; refusing to \
         resolve an exit over an incomplete index",
    )?;
    if let Some((first, _)) = live_slots.first() {
        return Ok(UnstakeTarget::Stop(*first));
    }

    // An unsigned plan is withdrawn even while another persona's exit is
    // in progress (SV-Q6: B may be a plan while A cools down). A plan whose
    // persona is already exiting is not a second target.
    if let Some(pending) = evidence.pending.as_ref() {
        if let Some(plan) = pending
            .plans()
            .iter()
            .find(|plan| !exiting.contains(&plan.persona))
        {
            return Ok(UnstakeTarget::Withdraw(plan.persona));
        }
    }

    // Nothing left to stop. Name the in-progress states before concluding
    // "nothing staked": a live bond mid-exit (stopped or its exit sealed),
    // an observed exit (awaiting collection), then an in-flight bond post.
    if live.len() > candidates.len() || !pscan.pending_releases().is_empty() {
        return Ok(exit_in_progress(evidence.pending.as_ref()));
    }
    Ok(evidence
        .pending
        .as_ref()
        .map_or(UnstakeTarget::NothingStaked, in_flight_target))
}

/// What `unstake` does with a stake that has not bonded (BD-Q3 as ruled
/// 2026-11-26): a plan not yet signed is withdrawn; a signed post refuses
/// withdrawal and confirms first; a stake that has not been funded is
/// cancelled instead (`MARKET_STAKE_ENTRY.md` SL-D11); a stake that ended and
/// whose funds are returning is an exit already in progress.
fn in_flight_target(pending: &PendingPostBlock) -> UnstakeTarget {
    if let Some(plan) = pending.plans().first() {
        UnstakeTarget::Withdraw(plan.persona)
    } else if !pending.posts().is_empty() {
        UnstakeTarget::BondConfirming
    } else if pending.unfunded().is_some() {
        UnstakeTarget::NotFunded
    } else if !pending.ended_plans().is_empty() {
        exit_in_progress(Some(pending))
    } else {
        UnstakeTarget::NothingStaked
    }
}

/// What `collect_unstaked` does, read from what each slot's exit keys
/// hold ([`ExitHolding`]).
#[derive(Debug, PartialEq, Eq)]
enum CollectTarget {
    /// Drain these slots, lowest first: each one's exit keys hold an output
    /// a build would take ([`ExitHolding::has_ready`]).
    Drain(Vec<u32>),
    /// Nothing is ready now and something is on its way: wait.
    Wait(CollectWait),
    /// The exit keys were paid and every output is spent: collection is
    /// complete.
    NothingLeft,
    /// No release has paid this wallet's exit keys.
    NoExit,
}

/// What a collection waits on when no slot's exit keys can be drained now.
/// The resolution and the answer after every ready slot has been tried
/// both read [`collect_wait`], so they cannot name different waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CollectWait {
    /// A drain this wallet sent is in flight: wait for it to settle.
    InFlight,
    /// The exit keys hold outputs that are not spendable yet: wait for
    /// them to mature.
    NotYet,
    /// The rule can spend an output and the tree cannot serve its path yet.
    Rebuilding,
}

/// The wait the exit keys are under. A drain in flight, then an output
/// still maturing, then one the tree has not served. `None` when nothing
/// is waiting.
fn collect_wait(holdings: &BTreeMap<u32, ExitHolding>) -> Option<CollectWait> {
    if holdings.values().any(|holding| holding.in_flight) {
        Some(CollectWait::InFlight)
    } else if holdings.values().any(|holding| !holding.incoming.is_zero()) {
        Some(CollectWait::NotYet)
    } else if holdings
        .values()
        .any(|holding| !holding.rebuilding.is_zero())
    {
        Some(CollectWait::Rebuilding)
    } else {
        None
    }
}

/// Resolve what `collect_unstaked` does. Ready outputs come first, so a
/// slot that waits never holds back one a build can take; then a drain in
/// flight, then an output that has not matured, then one the tree has not
/// served. A slot the scan has seen paid and whose outputs are all spent
/// is "nothing left", and a wallet whose exit keys were never paid has no
/// exit to collect.
fn resolve_collect_target(holdings: &BTreeMap<u32, ExitHolding>) -> CollectTarget {
    let ready: Vec<u32> = holdings
        .iter()
        .filter(|(_, holding)| holding.has_ready())
        .map(|(&slot, _)| slot)
        .collect();
    if !ready.is_empty() {
        return CollectTarget::Drain(ready);
    }
    if let Some(wait) = collect_wait(holdings) {
        return CollectTarget::Wait(wait);
    }
    if holdings.is_empty() {
        CollectTarget::NoExit
    } else {
        CollectTarget::NothingLeft
    }
}

/// Whether anything stays on the exit keys once `drained` is swept.
/// `candidates_left` is what this sweep's input limit did not take.
/// Every other slot counts whatever it holds. The drained slot counts
/// what the sweep could not take: candidates left, an output still
/// maturing, one the tree has not served, or one an earlier send carries.
fn collection_remains(
    holdings: &BTreeMap<u32, ExitHolding>,
    drained: u32,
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

/// What one slot's drain means for the collection.
#[derive(Debug)]
enum SlotAnswer {
    /// The drain was sent.
    Sent {
        /// The node's verdict.
        receipt: SubmitReceipt,
        /// What the drain pays the wallet's own address.
        amount: AtomicUnits,
        /// Candidates the input limit left on the slot.
        candidates_left: usize,
    },
    /// This slot cannot be swept now. The next ready slot is tried.
    NotNow(SendError),
    /// The build or the submit failed for a reason that is not "not this slot".
    Failed(CollectUnstakedError),
}

/// A refusal that means this slot, on this call, and not the collection.
fn slot_not_now(err: &SendError) -> bool {
    matches!(
        err,
        SendError::InsufficientFunds { .. }
            | SendError::OutputNotYetSpendable { .. }
            | SendError::SpendUnavailableRebuilding { .. }
    )
}

/// Read one drain. A not-now refusal does not answer the collection: a
/// later slot may still send.
fn slot_answer(drained: ExitDrain) -> SlotAnswer {
    match drained {
        ExitDrain::Sent {
            receipt,
            amount,
            candidates_left,
        } => SlotAnswer::Sent {
            receipt,
            amount,
            candidates_left,
        },
        ExitDrain::NotBuilt(refused) if slot_not_now(&refused) => SlotAnswer::NotNow(refused),
        ExitDrain::NotBuilt(refused) => SlotAnswer::Failed(CollectUnstakedError::Send(refused)),
        ExitDrain::NotSent(refused) => SlotAnswer::Failed(CollectUnstakedError::NotSent(refused)),
    }
}

/// How strongly a not-now refusal should be kept when every ready slot
/// fails. The tree's refusal outranks a maturity wait, which outranks dust,
/// so the answer after the loop can use the refusal the build already made.
fn deferred_rank(err: &SendError) -> u8 {
    match err {
        SendError::SpendUnavailableRebuilding { .. } => 2,
        SendError::OutputNotYetSpendable { .. } => 1,
        _ => 0,
    }
}

fn keep_deferred(have: Option<SendError>, next: SendError) -> SendError {
    match have {
        Some(kept) if deferred_rank(&kept) >= deferred_rank(&next) => kept,
        _ => next,
    }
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

/// What the collection answers when no drain was sent.
#[derive(Debug)]
enum Unsent {
    /// The answer is known.
    Error(CollectUnstakedError),
    /// A slot's outputs wait on the tree. `error` is a build that already
    /// said so. `slot` is asked only when `error` is absent, so the refusal
    /// is the build's own, with its own figures.
    AskRebuild {
        /// The lowest slot whose outputs the tree has not served.
        slot: u32,
        /// A build that already refused this as a rebuild.
        error: Option<SendError>,
    },
}

/// The answer after every ready slot has been tried, or when none was
/// ready. A wait the holdings name outranks dust. A tree wait keeps a
/// rebuilding refusal a build already returned.
fn unsent_collect(holdings: &BTreeMap<u32, ExitHolding>, deferred: Option<SendError>) -> Unsent {
    match collect_wait(holdings) {
        Some(CollectWait::InFlight) => Unsent::Error(CollectUnstakedError::PassInFlight),
        Some(CollectWait::NotYet) => Unsent::Error(CollectUnstakedError::NothingSpendableYet),
        Some(CollectWait::Rebuilding) => {
            let slot = holdings
                .iter()
                .find(|(_, holding)| !holding.rebuilding.is_zero())
                .map(|(&slot, _)| slot)
                .expect("a rebuilding wait names a slot");
            let error = match deferred {
                Some(err @ SendError::SpendUnavailableRebuilding { .. }) => Some(err),
                _ => None,
            };
            Unsent::AskRebuild { slot, error }
        }
        None => Unsent::Error(match deferred {
            Some(err) => refusal_answer(err),
            None => CollectUnstakedError::DustRemainder,
        }),
    }
}

/// A not-now refusal, once it is the collection's answer.
fn refusal_answer(err: SendError) -> CollectUnstakedError {
    match err {
        SendError::InsufficientFunds { .. } => CollectUnstakedError::DustRemainder,
        SendError::OutputNotYetSpendable { .. } => CollectUnstakedError::NothingSpendableYet,
        other => CollectUnstakedError::Send(other),
    }
}

/// Apply one slot's answer. `None` means try the next slot.
fn step_collect(
    deferred: &mut Option<SendError>,
    slot: u32,
    answer: SlotAnswer,
    holdings: &BTreeMap<u32, ExitHolding>,
) -> Option<Result<CollectOutcome, Unsent>> {
    match answer {
        SlotAnswer::Sent {
            receipt,
            amount,
            candidates_left,
        } => Some(Ok(sent_outcome(
            receipt,
            amount,
            collection_remains(holdings, slot, candidates_left),
        ))),
        SlotAnswer::NotNow(err) => {
            *deferred = Some(keep_deferred(deferred.take(), err));
            None
        }
        SlotAnswer::Failed(err) => Some(Err(Unsent::Error(err))),
    }
}

/// The collection's answer from slot answers in order. A sent drain or a
/// real fault stops the walk. Not-now refusals continue, and the walk's
/// end is [`unsent_collect`]. The production loop is these steps over
/// awaited drains; this walks a prepared list so the order can be tested
/// without a build.
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "the production loop awaits each drain; tests walk this list"
    )
)]
fn apply_answers(
    holdings: &BTreeMap<u32, ExitHolding>,
    answers: impl IntoIterator<Item = (u32, SlotAnswer)>,
) -> Result<CollectOutcome, Unsent> {
    let mut deferred = None;
    for (slot, answer) in answers {
        if let Some(done) = step_collect(&mut deferred, slot, answer, holdings) {
            return done;
        }
    }
    Err(unsent_collect(holdings, deferred))
}

/// Address a set of persona ids through the slot cache. Fail closed if any
/// wanted id is missing from the index (the staking-read posture: a bonded
/// staker must never be told they hold nothing over an incomplete index).
/// Returns `(slot, id)` pairs in **ascending slot order** — the lowest-slot
/// rule is explicit (`sort_unstable_by_key`), not a `BTreeMap` iteration
/// accident.
fn address_personas(
    id_by_slot: &BTreeMap<PSlot, PCanonicalId>,
    wanted: impl Fn(&PCanonicalId) -> bool,
    expected: usize,
    missing: &'static str,
) -> Result<Vec<(PSlot, PCanonicalId)>, &'static str> {
    let mut slots: Vec<(PSlot, PCanonicalId)> = id_by_slot
        .iter()
        .filter(|(_, id)| wanted(id))
        .map(|(&slot, &id)| (slot, id))
        .collect();
    if slots.len() != expected {
        return Err(missing);
    }
    slots.sort_unstable_by_key(|(slot, _)| *slot);
    Ok(slots)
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
    /// Stop the first live-bonded persona (`SINGLE_STAKE_ENTRY.md` SV-Q5) —
    /// **the irreversible step**: the stop is saved, the persona's onion
    /// comes down, and it is never served again. Its terminal `Release` exit
    /// is the cadence driver's to send, once its cooldown has elapsed and its
    /// slashes have settled; once that exit connects, the bond debits to zero
    /// and the persona can never re-bond on this record. A stake still a
    /// plan is withdrawn instead (BD-Q3 as ruled 2026-11-26).
    ///
    /// The wire carries no slot: the persona is the first live-bonded slot
    /// not already stopped (engine-resolved; a multi-bonded wallet stops one
    /// persona per invocation).
    pub async fn unstake(
        engine: Arc<RwLock<Engine<S, D, LedgerHandle, E, R, P, WalletFile>>>,
    ) -> Result<UnstakeOutcome, UnstakeError> {
        // A wallet with no stake engine owns no exit. Answer the seam's
        // `NotStaker` (-29513) here: a non-staker's empty snapshot resolves
        // to `NothingStaked` (-29514), so without this the seam's `NotStaker`
        // arm is façade-unreachable and one state gets two names. This is the
        // same `self.stake.is_some()` predicate `submit_release`'s
        // `stake_handle().ok_or(NotStaker)` rests on (lifted, not restated),
        // and the drain façade rejects a non-staker before reading evidence
        // for the same reason.
        let gate = {
            let g = engine.read().await;
            if !g.has_stake_engine() {
                return Err(UnstakeError::NotStaker);
            }
            g.pending_gate.clone()
        };
        // User work always wins (`ENGINE_CADENCE_DRIVER.md` §3): register
        // this user-initiated stop or withdrawal on the foreground gauge, so
        // the cadence driver's legs yield rather than racing it to the
        // staking records.
        let _foreground = ForegroundSession::enter(UserPendingPost::Unstake, &gate);
        let evidence = read_exit_evidence(&engine).await.map_err(|e| match e {
            StakingReadError::LedgerStopped(stopped) => UnstakeError::LedgerStopped(stopped),
            e => UnstakeError::Engine {
                context: "exit evidence",
                detail: e.to_string(),
            },
        })?;
        let slot =
            match resolve_unstake_target(&evidence).map_err(|detail| UnstakeError::Engine {
                context: "exit resolution",
                detail: detail.to_owned(),
            })? {
                UnstakeTarget::Stop(slot) => slot,
                UnstakeTarget::Withdraw(persona) => {
                    return super::plan_withdraw::withdraw_plan(engine, persona).await;
                }
                UnstakeTarget::ExitInProgress { unfunded } => {
                    // A stop that was saved but whose host is still the one
                    // serving did not finish (an unconfirmed save returns
                    // before `end_serving`). Finish it instead of answering
                    // that the exit is already underway.
                    if let Some(slot) = Self::unfinished_stop(&engine).await {
                        let onion_down = Self::stop_serving_persona(&engine, slot).await?;
                        return Ok(UnstakeOutcome::Stopped { onion_down });
                    }
                    // The exit is on its way by itself. A stake that is not
                    // funded yet is the one the caller can still act on; the
                    // resolver already said whether one is there.
                    return Err(if unfunded {
                        Self::unfunded_stage(&engine).await.into()
                    } else {
                        UnstakeError::ExitInProgress
                    });
                }
                UnstakeTarget::NotFunded => {
                    return Err(Self::unfunded_stage(&engine).await.into());
                }
                UnstakeTarget::BondConfirming => return Err(UnstakeError::BondConfirming),
                UnstakeTarget::NothingStaked => return Err(UnstakeError::NothingStaked),
            };
        let onion_down = Self::stop_serving_persona(&engine, slot).await?;
        Ok(UnstakeOutcome::Stopped { onion_down })
    }

    /// Where the stake that is not funded yet stands.
    async fn unfunded_stage(
        engine: &Arc<RwLock<Engine<S, D, LedgerHandle, E, R, P, WalletFile>>>,
    ) -> StageMismatch {
        let stake = engine.read().await.stake_handle();
        StageMismatch::unfunded(stake.and_then(|stake| stake.stake_progress()))
    }

    /// The persona at `slot` stops serving for good (`SINGLE_STAKE_ENTRY.md`
    /// SV-Q5): the stop is saved first, then the persona stops being the one
    /// this wallet serves, and the serving leg shuts its host down. A crash
    /// after the save leaves the onion down at the next open. Once the save
    /// is confirmed the step is taken, so a failure after it is reported in
    /// the answer, never as a refusal: a refusal would read as "not stopped".
    async fn stop_serving_persona(
        engine: &Arc<RwLock<Engine<S, D, LedgerHandle, E, R, P, WalletFile>>>,
        slot: PSlot,
    ) -> Result<bool, UnstakeError> {
        let (stake, services, lane) = {
            let guard = engine.read().await;
            let stake = guard.stake_handle().ok_or(UnstakeError::NotStaker)?;
            let services = guard.stake_services(&stake);
            (stake, services, guard.open_slots.serving.clone())
        };
        stake
            .stop_persona(services, slot)
            .await
            .map_err(|e| UnstakeError::Engine {
                context: "stop the persona",
                detail: e.to_string(),
            })?
            .map_err(UnstakeError::SealNotSaved)?;
        let onion_down = lane.wait_down(slot, ONION_DOWN_BOUND).await;
        if !onion_down {
            tracing::warn!(
                "staking: the unstaked persona's host was not seen to shut down within {}s, \
                 so its onion may stay published until the wallet closes; it stays \
                 stopped and is not served at the next open",
                ONION_DOWN_BOUND.as_secs()
            );
        }
        Ok(onion_down)
    }

    /// A stopped persona whose host still holds the lane: the stop was saved
    /// and the shutdown did not finish (an unconfirmed save returns before
    /// the host is taken down). The lane is the evidence, not which persona
    /// the actor calls serving. `None` when the lane is down.
    async fn unfinished_stop(
        engine: &Arc<RwLock<Engine<S, D, LedgerHandle, E, R, P, WalletFile>>>,
    ) -> Option<PSlot> {
        let (lane, ledger) = {
            let guard = engine.read().await;
            (guard.open_slots.serving.clone(), guard.ledger.clone())
        };
        if lane.is_down() {
            return None;
        }
        // A closing wallet's host comes down with it.
        let stopped = ledger.stopped_slots().await.ok()?;
        for raw in stopped {
            let slot = PSlot::from_raw(raw);
            // False while this slot holds the lane, or the lane is poisoned.
            if !lane.wait_down(slot, Duration::ZERO).await {
                return Some(slot);
            }
        }
        None
    }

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
        // A wallet with no stake engine has staked nothing, and answers
        // `NotStaker` (-29513) as `unstake` does.
        let (gate, ledger, readiness) = {
            let g = engine.read().await;
            if !g.has_stake_engine() {
                return Err(CollectUnstakedError::NotStaker);
            }
            (
                g.pending_gate.clone(),
                g.ledger.clone(),
                g.curve_tree.published_readiness(),
            )
        };
        // User work always wins (`ENGINE_CADENCE_DRIVER.md` §3): while this
        // collection runs, the cadence's own exit drain yields instead of
        // racing it for the same outputs.
        let _foreground = ForegroundSession::enter(UserPendingPost::CollectUnstaked, &gate);
        // The tree's readiness is read before the question, as the balance
        // reads it: a block merged in between counts as still syncing.
        let holdings = ledger.exit_holdings(readiness).await?;
        let slots = match resolve_collect_target(&holdings) {
            CollectTarget::Drain(slots) => slots,
            CollectTarget::NothingLeft => return Ok(CollectOutcome::NothingLeft),
            CollectTarget::NoExit => return Err(CollectUnstakedError::NoExitToCollect),
            CollectTarget::Wait(_) => {
                return Self::answer_unsent(&engine, &holdings, unsent_collect(&holdings, None))
                    .await;
            }
        };
        let mut deferred = None;
        for slot in slots {
            let answer = slot_answer(engine.read().await.drain_exit_slot(slot).await);
            if let Some(done) = step_collect(&mut deferred, slot, answer, &holdings) {
                return Self::answer_done(&engine, &holdings, done).await;
            }
        }
        Self::answer_unsent(&engine, &holdings, unsent_collect(&holdings, deferred)).await
    }

    /// A sent drain is the outcome. An unsent collection is
    /// [`Self::answer_unsent`].
    async fn answer_done(
        engine: &Arc<RwLock<Engine<S, D, LedgerHandle, E, R, P, WalletFile>>>,
        holdings: &BTreeMap<u32, ExitHolding>,
        done: Result<CollectOutcome, Unsent>,
    ) -> Result<CollectOutcome, CollectUnstakedError> {
        match done {
            Ok(outcome) => Ok(outcome),
            Err(unsent) => Self::answer_unsent(engine, holdings, unsent).await,
        }
    }

    /// Finish a collection that has not sent a drain. A tree wait with no
    /// refusal yet asks the build for that slot, so the error is the send
    /// path's own. A build that sends — the tree caught up between the read
    /// and the sweep — is the collection's outcome.
    async fn answer_unsent(
        engine: &Arc<RwLock<Engine<S, D, LedgerHandle, E, R, P, WalletFile>>>,
        holdings: &BTreeMap<u32, ExitHolding>,
        unsent: Unsent,
    ) -> Result<CollectOutcome, CollectUnstakedError> {
        let (slot, error) = match unsent {
            Unsent::Error(err) => return Err(err),
            Unsent::AskRebuild { slot, error } => (slot, error),
        };
        if let Some(err) = error {
            return Err(CollectUnstakedError::Send(err));
        }
        match slot_answer(engine.read().await.drain_exit_slot(slot).await) {
            SlotAnswer::Sent {
                receipt,
                amount,
                candidates_left,
            } => Ok(sent_outcome(
                receipt,
                amount,
                collection_remains(holdings, slot, candidates_left),
            )),
            SlotAnswer::NotNow(err) => Err(refusal_answer(err)),
            SlotAnswer::Failed(err) => Err(err),
        }
    }
}

/// Read the sealed evidence both resolutions consume: the two sibling seals
/// (the [`StakeFacade::staking_read_view`] shape) plus the persisted slot↔id
/// cache and the stopped slots, from one question to the ledger.
#[allow(clippy::type_complexity)] // the Engine generic set, the facade impls' own allow
async fn read_exit_evidence<S, D, E, R, P>(
    engine: &Arc<RwLock<Engine<S, D, LedgerHandle, E, R, P, WalletFile>>>,
) -> Result<ExitEvidence, StakingReadError>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
{
    let g = engine.read().await;
    let facts = g.ledger.staking_facts().await?;
    // The typed-domain edge: the persisted cache's raw u32 keys become
    // `PSlot` here, once, so no downstream logic juggles raw and typed slots.
    let id_by_slot = facts
        .persona_ids
        .iter()
        .map(|(&slot, &id)| (PSlot::from_raw(slot), id))
        .collect();
    let stopped = facts
        .stopped_slots
        .into_iter()
        .map(PSlot::from_raw)
        .collect();
    let (pscan, pending) = g.sealed_staking_records()?;
    Ok(ExitEvidence {
        pscan,
        pending,
        id_by_slot,
        stopped,
    })
}

#[cfg(test)]
#[path = "unstake_facade_tests.rs"]
mod tests;
