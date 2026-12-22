// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The **public** exit façade (PR-C): the composed `unstake` verb, discharged
//! across two named actions on [`StakeFacade`] —
//! [`StakeFacade::unstake`] (the irreversible **stop**, `SINGLE_STAKE_ENTRY.md`
//! SV-Q5) and [`StakeFacade::collect_unstaked`] (the **terminal sweep** of the
//! released collateral to principal).
//!
//! ## What `unstake` does
//!
//! It saves the persona's stop, then takes its onion down. That is the whole
//! user step. The persona serves out its cooldown (CEN-J16: the cooldown
//! elapsed and its slashes settled), and the cadence driver's release leg
//! (`cadence/release.rs`) then sends its `Release` exit on its own, once
//! consensus admits it. A stop is never undone: the stopped persona is not
//! served again, at this open or any later one.
//!
//! ## Why two verbs, not one
//!
//! A verb overload is an ergonomics question **until its resolution ladder
//! can fall through to an irreversible action**. A single `unstake` that
//! "posts if nothing is exited, else sweeps" mis-fires exactly when the
//! caller's mental model and the engine's state have diverged: with persona
//! A exited but its payouts still immature and persona B still bonded, a
//! "finish A" call finds nothing sweepable, falls through, and posts **B's**
//! irreversible exit. Multi-bonded is a routine state (the archival model
//! rotates while bonded — `emission_source.rs`), so the fallback is a trap,
//! not an edge. Two verbs, each refusing outside its own state, cannot
//! mis-select the irreversible step. The frozen §2 method surface
//! (`PRINCIPAL_STAKE_LIFECYCLE.md`) keeps `release()` and `drain()` as
//! separate signatures for the same reason.
//!
//! ## The wire never names a slot
//!
//! Both verbs resolve their persona engine-side (the `first_stake`
//! precedent: the user never names a slot). `unstake` picks the **first
//! eligible live-bonded slot** — the [`live_bonded_personas`] set (confirmed
//! JoinMarket bond, not pending-release, not retired), minus any persona
//! already stopped or whose exit is already sealed in flight, intersected
//! with the persisted slot↔id cache, lowest slot first; a multi-bonded
//! wallet stops one persona per invocation. `collect_unstaked` picks the first slot
//! whose persona has an **observed confirmed exit**
//! ([`PScanState::pending_releases`]). Neither verb copies
//! `drain_to_principal`'s active-persona resolution: the persona being
//! exited or collected is routinely *not* the active one, and an
//! active-only verb would strand every rotated-away persona's collateral
//! (the `submit_release` slot rationale, one level up).
//!
//! ## The finding this façade discharges
//!
//! Until this PR, the funded retirement gate (`pscan/task.rs`
//! `dispatch_retires` / `RetireOutcome::SkippedFunded`) had **passing
//! coverage and zero production reach**: emptying a slot requires a drain
//! of exactly `spendable − fee`, the fee is an internal quote over a live
//! daemon estimate ([`p_lane_fee`](super::p_lane_fee::p_lane_fee)) — never a parameter, never
//! exposed by any RPC read — and `get_drain_balance` is gross-of-fee, so no
//! user path could construct the zero the gate fires on (the normal exit
//! arc always leaves outputs on the slot: the bond post's change, then the
//! exit's payout pair). The retire engine walk (#575) observed the gate
//! fire only on synthetically constructed states. The terminal sweep is
//! what makes it reachable: it spends the persona's two coins and pays the
//! principal everything past the fee, zero change by construction, reachable
//! only under a [`NoExitOwed`] witness — the carve-amendment rationale lives
//! in `PRINCIPAL_STAKE_LIFECYCLE.md`.
//!
//! ## Completion is a reported fact, never an implication
//!
//! One call sends back one exited persona's coins, so a call may not finish
//! the collection. The verb's name claims
//! collection, not completion, and [`CollectOutcome::Swept`] carries the
//! completion fact in two required halves: `remainder` (the swept
//! persona's — `0` means nothing beyond this pass) and
//! `another_pool_remains` (the lane's — another exited persona's
//! uncollected pool means call again, so a per-persona `0` can never read
//! as lane-wide completion). The engine knows both; the caller cannot
//! infer either from any payment figure.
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

use super::backing_set::PersonaPairError;
use super::bond_assembly::SpentRecordsDurablyPruned;
use super::drain_dispatch::DrainRequestError;
use super::drain_orchestrator::{
    DrainError, DrainIntent, DrainMoved, DrainOrchestrationError, NoExitOwed,
};
use super::error::PersistenceError;
use super::fee_policy::{FeeEstimatorError, ValidatedFeeEstimates};
use super::fee_snapshot::map_daemon_engine_fee_error;
use super::pending::TxHash;
use super::pending_post_gate::{ForegroundSession, UserPendingPost};
use super::signer::EngineSignerKind;
use super::stake_facade::StakeFacade;
use super::stake_stage::StageMismatch;
use super::staking_read::live_bonded_personas;

use super::traits::{DaemonEngine, EconomicsEngine, LedgerEngine, PendingTxEngine, RefreshEngine};
use super::transaction_submitter::{BroadcastSubmitError, SubmitSuccess};
use super::{Engine, LocalLedger, StakingReadError};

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
    /// is observed, [`StakeFacade::collect_unstaked`] takes over.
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
}

/// One sweep pass of a released pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SweepPass {
    /// The locally computed tx id of the pass.
    pub tx_hash: TxHash,
    /// What this pass moves to the principal: the persona's two coins
    /// less the fee.
    pub swept: AtomicUnits,
    /// What the persona still owes back beyond this pass. A pass spends
    /// both of the persona's coins or refuses, so this is `0`:
    /// **THIS SLOT's completion fact**, nothing remains on the swept
    /// persona beyond this pass. Deliberately per-slot — it is the operand
    /// the funded retirement gate acts on — and therefore NOT a
    /// lane-wide claim; `another_pool_remains` carries that (a value
    /// whose scope is narrower than its reading forges completion).
    pub remainder: AtomicUnits,
    /// Whether any OTHER exited persona still holds an uncollected
    /// pool (a dust-skipped slot counts). The lane-wide fact: `false`
    /// plus `remainder == 0` means the exit lane is fully collected;
    /// `true` means run `collect_unstaked` again for the next persona.
    /// Normally `false` — one persona stakes at a time — and `true`
    /// only in the rotation-residue exception (sequential exits left
    /// uncollected), which must not be able to forge lane-wide
    /// completion.
    pub another_pool_remains: bool,
}

/// What one `collect_unstaked` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollectOutcome {
    /// One sweep pass was sent: the daemon admitted it, or already had it.
    Swept(SweepPass),
    /// One sweep pass was delivered, and the daemon has not judged it yet.
    /// The wallet offers the same bytes again until it has
    /// (`pscan/offer.rs`).
    Queued(SweepPass),
    /// The exited persona's pool is already empty — collection is complete,
    /// and the funded-gated retirement proceeds on its own (`pscan/task.rs`
    /// `dispatch_retires`; an active persona retires after the next
    /// rotation).
    NothingLeft,
}

/// Why [`StakeFacade::collect_unstaked`] refused. The sweep IS the
/// firewall's P→principal value-out leg, so — unlike [`UnstakeError`] —
/// every rendering here inherits the drain path's **scalar-free** contract:
/// no amount, no gindex, no output count.
#[derive(Debug, thiserror::Error)]
pub enum CollectUnstakedError {
    /// This wallet runs no stake engine.
    #[error("this wallet is not a staker: no stake engine is running")]
    NotStaker,
    /// No persona has an observed confirmed exit — there is nothing to
    /// collect. Unstake first; a just-dispatched exit must also confirm
    /// (and be observed by the wallet's own scan) before collection.
    #[error(
        "no confirmed exit awaits collection — unstake first, or wait for the \
         exit to confirm and the wallet to observe it"
    )]
    NoExitToCollect,
    /// The exit is observed, but nothing in the pool is spendable **yet**
    /// (the payouts, or the last pass's residue, have not matured at the
    /// reference height). Wait and call again.
    #[error("the released collateral is not spendable yet — wait for maturity and retry")]
    NothingSpendableYet,
    /// The exited persona may still be owed a claim, which spends the coins
    /// this would collect (`MARKET_STAKE_ENTRY.md` SL-D13, build
    /// condition 1). The wallet claims and then collects on its own; wait for
    /// the claim to confirm.
    #[error(
        "the exited persona's last rewards are still being claimed — the wallet \
         returns them with the collateral once they confirm"
    )]
    ClaimsOwed,
    /// The spendable residue cannot fund a valid pass — the fee plus the
    /// 2-atomic-unit minimum the zero-change two-output split can pay
    /// (T-DS-6). The named dust residual: it stays in `P` (and the funded
    /// retirement gate stays held by it) until the fee falls. `fee + 1` is still dust: net 1
    /// cannot form the two nonzero outputs a drain-all pays.
    #[error(
        "the remaining residue is too small to move (it cannot fund the fee \
         plus a payable amount); it stays in the persona's pool"
    )]
    DustRemainder,
    /// A previous pass (or another drain) is still in flight for this
    /// persona — one live drain per persona; wait for it to settle.
    #[error("a sweep pass is already in flight for this persona; wait for it to settle")]
    PassInFlight,
    /// The pass's inputs are no longer current — retry against a fresh
    /// snapshot.
    #[error(
        "this pass's inputs are no longer current — another live record holds \
         one, or a reservation was released mid-assembly; retry"
    )]
    InputRaced,
    /// No submittable curve-tree reference can be anchored yet — transient;
    /// let the wallet sync and retry.
    #[error("no submittable reference can be anchored: {detail}")]
    Unanchorable {
        /// The anchoring helper's own (scalar-free) reason.
        detail: String,
    },
    /// The node named its own remedy while preparing the sweep. The fault
    /// is the sentence; this is not the retry-as-unreachable arm.
    #[error("{0}")]
    Daemon(shekyl_rpc_client::DaemonFault),
    /// A daemon query needed to prepare the sweep failed transiently — the
    /// dispatch-tip clock read. Pre-seal, so nothing propagated: check the
    /// daemon and retry. Distinct from `Unanchorable` (the wallet's reference
    /// is syncing) and from `Engine` (an internal fault): the remedy here is
    /// "the daemon is unreachable", not "wait for sync".
    #[error("the daemon could not be reached to prepare the sweep: {detail}")]
    DaemonUnreachable {
        /// Which daemon query failed, and the transport's own reason.
        detail: String,
    },
    /// The daemon fee-estimate query failed — check the daemon connection
    /// and retry.
    #[error("sweep fee estimate failed: {0}")]
    FeeEstimate(FeeEstimatorError),
    /// The daemon *answered* the fee query and the wallet refused the
    /// answer (sanity ceiling) — retrying the connection does not help.
    #[error("sweep fee estimate refused by the wallet's sanity ceiling ({reason})")]
    FeeUnreasonable {
        /// Which interim check refused.
        reason: &'static str,
        /// Offending per-weight rate (atomic units) — a chain fact.
        rate: u64,
        /// The violated bound — a chain fact.
        bound: u64,
    },
    /// The assembled pass's dispatch failed at (or behind) the submit choke
    /// point. The sealed record stays live; do **not** re-fire blindly.
    #[error("sweep broadcast: {detail}")]
    Submit {
        /// The transport failure's rendering.
        detail: String,
    },
    /// The sweep pass's seal was saved, but the save was not confirmed on disk,
    /// so nothing was sent; the seal was removed and the lane is open again
    /// (Rick, 2026-11-19). The cause is the save's, and names its fix.
    #[error("the sweep was not sent: {0}")]
    SealNotSaved(#[source] PersistenceError),
    /// The wallet's signer refused the sweep: `-29119`, or the code of the
    /// fault the user can act on. Nothing was sent.
    #[error("the signer refused the sweep: {0}")]
    Signer(shekyl_tx_builder::SignFault),
    /// A non-transient engine fault. Fail closed; not retryable by waiting.
    #[error("engine state ({context}): {detail}")]
    Engine {
        /// Which stage refused.
        context: &'static str,
        /// The stage's own (scalar-free) rendering.
        detail: String,
    },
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

/// The `collect_unstaked` resolution verdict.
#[derive(Debug, PartialEq, Eq)]
enum CollectTarget {
    /// Sweep this slot (the first slot with an observed confirmed exit and
    /// a nonempty pool).
    Sweep(PSlot, PCanonicalId),
    /// Exits are observed but every exited slot's pool is already empty —
    /// collection is complete.
    NothingLeft,
    /// No observed confirmed exit exists.
    NoExit,
}

/// Resolve what `collect_unstaked` should do from the sealed evidence.
///
/// Exited personas come from [`PScanState::pending_releases`] (the observed
/// on-chain exits); the same fail-closed index rule as
/// [`resolve_unstake_target`] applies. "Pool is nonempty" reads the
/// persisted coins the persona's own transactions paid it — a coin anyone
/// else sent there is never returned (`MARKET_STAKE_ENTRY.md` SL-D13,
/// condition 3). Spendability (maturity, reservations) is the pipeline's
/// call, not resolution's.
fn resolve_collect_target(
    evidence: &ExitEvidence,
    skip: &BTreeSet<PSlot>,
) -> Result<CollectTarget, &'static str> {
    let Some(pscan) = evidence.pscan.as_ref() else {
        return Ok(CollectTarget::NoExit);
    };
    let exited = pscan.pending_releases();
    if exited.is_empty() {
        return Ok(CollectTarget::NoExit);
    }

    let exited_slots = address_personas(
        &evidence.id_by_slot,
        |id| exited.contains_key(id),
        exited.len(),
        "an exited persona is missing from the slot index; refusing to \
         resolve a collection over an incomplete index",
    )?;

    // Lowest exited slot with a pool, skipping any the caller has proven
    // permanently unsweepable this call (coins worth less than the fee).
    // Resolution stays fee-blind — it cannot tell dust from a real pool — so
    // the skip set, not a fee check here, is what lets a stuck low slot fall
    // through to a higher collectable one.
    for (slot, id) in &exited_slots {
        if skip.contains(slot) {
            continue;
        }
        if pscan.own_coins(*slot).next().is_some() {
            return Ok(CollectTarget::Sweep(*slot, *id));
        }
    }
    Ok(CollectTarget::NothingLeft)
}

/// Whether any exited persona OTHER than `swept` still holds funding rows —
/// the lane-wide half of the completion fact (a dust-skipped slot counts:
/// its pool is uncollected even if unsweepable today). Runs only after
/// [`resolve_collect_target`] returned a sweep target, so the fail-closed
/// index-completeness check over the exited set has already passed and a
/// plain map walk cannot silently miss an exited persona.
fn other_exited_pools_remain(evidence: &ExitEvidence, swept: PSlot) -> bool {
    let Some(pscan) = evidence.pscan.as_ref() else {
        return false;
    };
    let exited = pscan.pending_releases();
    evidence
        .id_by_slot
        .iter()
        .filter(|(&slot, id)| slot != swept && exited.contains_key(id))
        .any(|(&slot, _)| pscan.own_coins(slot).next().is_some())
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
impl<S, D, E, R, P> StakeFacade<'_, S, D, LocalLedger, E, R, P, WalletFile>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    Engine<S, D, LocalLedger, E, R, P, WalletFile>: Send + Sync,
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
        engine: Arc<RwLock<Engine<S, D, LocalLedger, E, R, P, WalletFile>>>,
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
        let evidence = read_exit_evidence(&engine)
            .await
            .map_err(|e| UnstakeError::Engine {
                context: "exit evidence",
                detail: e.to_string(),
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
        engine: &Arc<RwLock<Engine<S, D, LocalLedger, E, R, P, WalletFile>>>,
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
        engine: &Arc<RwLock<Engine<S, D, LocalLedger, E, R, P, WalletFile>>>,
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
        engine: &Arc<RwLock<Engine<S, D, LocalLedger, E, R, P, WalletFile>>>,
    ) -> Option<PSlot> {
        let (lane, stopped) = {
            let guard = engine.read().await;
            (
                guard.open_slots.serving.clone(),
                guard.ledger.stopped_slots(),
            )
        };
        if lane.is_down() {
            return None;
        }
        for raw in stopped {
            let slot = PSlot::from_raw(raw);
            // False while this slot holds the lane, or the lane is poisoned.
            if !lane.wait_down(slot, Duration::ZERO).await {
                return Some(slot);
            }
        }
        None
    }

    /// Sweep one pass of an exited persona's released collateral to this
    /// wallet's principal — the composed `unstake`'s second, separate,
    /// FCMP-private leg (never in the same transaction as the post).
    ///
    /// The persona is the first slot with an observed confirmed exit and a
    /// nonempty pool (engine-resolved; no wire parameter). The pass's
    /// payment is the persona's two coins less the fee — exactly zero change,
    /// which is what lets the funded retirement gate finally fire — computed
    /// by the pipeline under a [`NoExitOwed`] witness; no caller
    /// amount exists to get wrong. The reply carries the two-part
    /// completion fact: see [`CollectOutcome::Swept`].
    pub async fn collect_unstaked(
        engine: Arc<RwLock<Engine<S, D, LocalLedger, E, R, P, WalletFile>>>,
    ) -> Result<CollectOutcome, CollectUnstakedError> {
        // Non-staker first, exactly as `unstake` and the drain façade do: an
        // empty snapshot otherwise resolves to `NoExitToCollect` (-29523) and
        // the seam's shared `NotStaker` (-29513) never lands. Same lifted
        // `has_stake_engine` predicate `submit_drain`'s NotStaker rests on.
        let (gate, synced) = {
            let g = engine.read().await;
            if !g.has_stake_engine() {
                return Err(CollectUnstakedError::NotStaker);
            }
            (g.pending_gate.clone(), g.ledger.synced_height())
        };
        // The close the claims-first evidence must stand at. A wallet that has
        // scanned no block has no exit to collect, which the resolution says.
        let settled = synced.map_or(0, |tip| {
            shekyl_archival_retention::settlement_epoch_at_height(tip.to_raw())
        });
        // User-initiated foreground post: register on the gauge for the whole
        // pass (evidence read through every sweep's seal), so the cadence
        // driver's claim leg yields instead of racing the sweep for the same
        // persona funding set (ENGINE_CADENCE_DRIVER.md §3 — "user work
        // always wins"). Registration lives here at the user-intent boundary,
        // not inside `submit_drain`: the shared seam also serves the
        // stopped-release leg, which is background work and must not read as
        // foreground.
        let _foreground = ForegroundSession::enter(UserPendingPost::CollectUnstaked, &gate);
        let evidence =
            read_exit_evidence(&engine)
                .await
                .map_err(|e| CollectUnstakedError::Engine {
                    context: "exit evidence",
                    detail: e.to_string(),
                })?;
        // The fee snapshot is the P-lane rate's source — persona-independent, so it
        // is fetched once and reused across the loop. It is memoised (fetched
        // on first need) so a `PassInFlight` answer still lands before any
        // fee I/O.
        let mut fee_estimates: Option<ValidatedFeeEstimates> = None;
        // Exited slots proven unsweepable this call — coins worth less than
        // the drain's fee. Skipping them lets a lower stuck slot fall
        // through to a higher collectable pool instead of stranding it.
        let mut skip: BTreeSet<PSlot> = BTreeSet::new();

        loop {
            let (slot, p_id) = match resolve_collect_target(&evidence, &skip).map_err(|detail| {
                CollectUnstakedError::Engine {
                    context: "collection resolution",
                    detail: detail.to_owned(),
                }
            })? {
                CollectTarget::Sweep(slot, id) => (slot, id),
                // Nothing left to sweep. If we skipped dust slots to get here,
                // every exited pool was permanently unsweepable dust — the
                // stranded-residual answer (-29525), not the completion one.
                CollectTarget::NothingLeft if skip.is_empty() => {
                    return Ok(CollectOutcome::NothingLeft)
                }
                CollectTarget::NothingLeft => return Err(CollectUnstakedError::DustRemainder),
                CollectTarget::NoExit => return Err(CollectUnstakedError::NoExitToCollect),
            };

            // A sweep already in flight is visible in the evidence we already
            // loaded; surface `PassInFlight` (-29526) here rather than after a
            // daemon fee round trip whose failure would mask it as -29102 and
            // send the person to debug a healthy daemon. The sibling drain
            // façade prechecks the seal before its fee I/O for exactly this
            // reason; the seam still rechecks atomically under the write lock,
            // so this is an advisory fast-answer, not the authoritative
            // serialization.
            if evidence
                .pending
                .as_ref()
                .is_some_and(|b| b.has_live_drain_for(&p_id))
            {
                return Err(CollectUnstakedError::PassInFlight);
            }

            // Claims first: the drain spends the coins a claim would.
            let claims = gate
                .no_claim_owed(slot, settled)
                .ok_or(CollectUnstakedError::ClaimsOwed)?;
            // The boundary's witness: minted from the same evidence the
            // resolution read. The seam re-resolves exited-ness from its own
            // basis load and refuses a divergence — the witness proposes, the
            // seam disposes.
            let witness = evidence
                .pscan
                .as_ref()
                .and_then(|s| NoExitOwed::for_released(s, p_id, claims))
                .ok_or(CollectUnstakedError::Engine {
                    context: "sweep witness",
                    detail: "the resolved persona lost its observed exit between reads".to_owned(),
                })?;

            // The daemon's fee snapshot — fetched and validated once,
            // memoised, no override. It is the rate every slot's sweep is
            // priced from, each on its own weight (`PLaneLeg::Drain` in the
            // drain pipeline); a fee would be wrong for every slot but the
            // first, whose weight it was quoted for.
            let fee_estimates = match fee_estimates {
                Some(estimates) => estimates,
                None => {
                    let daemon = { engine.read().await.daemon().clone() };
                    let quoted = daemon.get_fee_estimates().await.map_err(|e| {
                        CollectUnstakedError::FeeEstimate(map_daemon_engine_fee_error(e))
                    })?;
                    let validated =
                        ValidatedFeeEstimates::try_new(quoted).map_err(|e| match e {
                            FeeEstimatorError::DaemonFeeUnreasonable(v) => {
                                CollectUnstakedError::FeeUnreasonable {
                                    reason: v.reason(),
                                    rate: v.rate(),
                                    bound: v.bound(),
                                }
                            }
                            other => CollectUnstakedError::FeeEstimate(other),
                        })?;
                    fee_estimates = Some(validated);
                    validated
                }
            };

            let pruning = SpentRecordsDurablyPruned::arm1_watch_pruning_live();
            let receipt = match Engine::submit_drain(
                engine.clone(),
                slot,
                DrainIntent::TerminalSweep(witness),
                fee_estimates,
                &pruning,
            )
            .await
            {
                Ok(receipt) => receipt,
                // This slot's coins are dust, and they are all it has: skip it,
                // so a lower stuck slot cannot strand a higher pool. The dust
                // refusal comes before the seal, so a skipped attempt leaves
                // no record.
                Err(DrainRequestError::Drain(DrainOrchestrationError::Plan(
                    DrainError::SweepDustPool,
                ))) => {
                    skip.insert(slot);
                    continue;
                }
                Err(other) => return Err(flatten_collect_error(other)),
            };

            let (outcome, tx_hash): (fn(SweepPass) -> CollectOutcome, TxHash) = match receipt.submit
            {
                SubmitSuccess::Queued { hash } => (CollectOutcome::Queued, hash),
                SubmitSuccess::Broadcast { hash, .. }
                | SubmitSuccess::AlreadyInChain { hash, .. } => (CollectOutcome::Swept, hash),
            };
            // The receipt's arm is the completion fact: a Payment variant here
            // means the payment path ran on a sweep intent — a defect, not a
            // missing Option to default to zero.
            let DrainMoved::Sweep { payment, remainder } = receipt.moved else {
                return Err(CollectUnstakedError::Engine {
                    context: "sweep receipt",
                    detail:
                        "the sweep receipt is a payment — the payment path ran on a sweep intent"
                            .to_owned(),
                });
            };
            return Ok(outcome(SweepPass {
                tx_hash,
                swept: payment,
                remainder,
                // The lane-wide half of the completion fact, from the same
                // evidence resolution read: another exited persona's pool
                // (dust-skipped included) means "run collect_unstaked
                // again", regardless of this slot's remainder.
                another_pool_remains: other_exited_pools_remain(&evidence, slot),
            }));
        }
    }
}

/// Read the sealed evidence both resolutions consume: the two sibling seals
/// (the [`StakeFacade::staking_read_view`] shape) plus the persisted slot↔id
/// cache, under one brief ledger read guard each.
#[allow(clippy::type_complexity)] // the Engine generic set, the facade impls' own allow
async fn read_exit_evidence<S, D, E, R, P>(
    engine: &Arc<RwLock<Engine<S, D, LocalLedger, E, R, P, WalletFile>>>,
) -> Result<ExitEvidence, StakingReadError>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
{
    let g = engine.read().await;
    // The typed-domain edge: the persisted cache's raw u32 keys become
    // `PSlot` here, once, so no downstream logic juggles raw and typed slots.
    let id_by_slot = {
        let guard = g.ledger.read();
        guard
            .ledger
            .staking
            .persona_id_cache
            .iter()
            .map(|(&slot, &id)| (PSlot::from_raw(slot), id))
            .collect()
    };
    let stopped = g
        .ledger
        .stopped_slots()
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

/// Flatten the crate-internal drain-seam error onto the collect boundary
/// (scalar-free, module docs).
fn flatten_collect_error(e: DrainRequestError) -> CollectUnstakedError {
    if let Some(fault) = e.sign_fault() {
        return CollectUnstakedError::Signer(fault);
    }
    match e {
        DrainRequestError::NotStaker => CollectUnstakedError::NotStaker,
        DrainRequestError::DrainPending => CollectUnstakedError::PassInFlight,
        DrainRequestError::InputRaced => CollectUnstakedError::InputRaced,
        DrainRequestError::Drain(orch) => match orch {
            DrainOrchestrationError::ReferenceUnanchorable { detail } => {
                CollectUnstakedError::Unanchorable { detail }
            }
            // A pending claim or release holds the pair, or it has not
            // matured: either way the next pair becomes spendable on its own.
            DrainOrchestrationError::Pair(
                PersonaPairError::InFlight | PersonaPairError::NotYetProvable { .. },
            ) => CollectUnstakedError::NothingSpendableYet,
            // The arm's own text counts the persona's coins, which this
            // boundary never renders.
            DrainOrchestrationError::Pair(
                PersonaPairError::NoCoins { .. } | PersonaPairError::NotAPair { .. },
            ) => CollectUnstakedError::Engine {
                context: "exit drain",
                detail: "the exited persona does not hold exactly the two coins its \
                         exit paid; resync, and report this if it persists"
                    .to_owned(),
            },
            DrainOrchestrationError::Plan(DrainError::SweepDustPool) => {
                CollectUnstakedError::DustRemainder
            }
            DrainOrchestrationError::SweepOnLivePersona => CollectUnstakedError::Engine {
                context: "sweep intent",
                detail: DrainOrchestrationError::SweepOnLivePersona.to_string(),
            },
            DrainOrchestrationError::Fee(
                super::fee_policy::FeeEstimatorError::DaemonFeeUnreasonable(v),
            ) => CollectUnstakedError::FeeUnreasonable {
                reason: v.reason(),
                rate: v.rate(),
                bound: v.bound(),
            },
            DrainOrchestrationError::Fee(e) => CollectUnstakedError::FeeEstimate(e),
            other => CollectUnstakedError::Engine {
                context: "sweep pipeline",
                detail: other.to_string(),
            },
        },
        DrainRequestError::Stake(e) => CollectUnstakedError::Engine {
            context: "sweep assembly",
            detail: e.to_string(),
        },
        DrainRequestError::Destination { detail } => CollectUnstakedError::Engine {
            context: "principal destination",
            detail: detail.to_string(),
        },
        // Pre-seal daemon-tip failure: retryable, never the opaque internal
        // -32603 a sealed-store read gets.
        DrainRequestError::Target(fault) => CollectUnstakedError::Daemon(fault),
        DrainRequestError::DaemonUnreachable { context, detail } => {
            CollectUnstakedError::DaemonUnreachable {
                detail: format!("{context}: {detail}"),
            }
        }
        DrainRequestError::State { context, detail } => {
            CollectUnstakedError::Engine { context, detail }
        }
        DrainRequestError::Submit(BroadcastSubmitError::SealNotSaved(error)) => {
            CollectUnstakedError::SealNotSaved(error)
        }
        DrainRequestError::Submit(e) => CollectUnstakedError::Submit {
            detail: e.to_string(),
        },
    }
}

#[cfg(test)]
#[path = "unstake_facade_tests.rs"]
mod tests;
