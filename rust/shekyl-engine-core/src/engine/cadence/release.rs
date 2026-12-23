// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Leg 6 (`ENGINE_CADENCE_DRIVER.md` §3 leg 6): the stopped persona's exit.
//!
//! `unstake` on a live bond saves a stop and takes the persona's onion down
//! (`SINGLE_STAKE_ENTRY.md` SV-Q5). This leg is the rest of the sequence: once
//! consensus admits the exit (the CEN-J16 cooldown elapsed, the slashes through
//! the persona's last-served epoch settled), it posts the `Release` through
//! [`Engine::submit_release`]; once the `Release` is observed, it sends the
//! persona's two coins to the principal through [`Engine::submit_drain`], naming the
//! stopped persona's slot. Nothing is asked of the user between the stop and
//! the funds' return, so a refusal that only time lifts is a wait, never a
//! fault.
//!
//! **Claims first** (`MARKET_STAKE_ENTRY.md` SL-D13, build condition 1). The
//! claim, the exit and the drain spend the same two coins, so each step waits
//! for the claims the persona is owed: the cooldown runs at least one
//! settlement close past its last served epoch, so every epoch it earned is
//! claimable by the time its `Release` can be legal, and the epoch-claim leg
//! fires before this one. What this leg waits for is that leg's finding that
//! nothing is owed ([`NoClaimOwed`]), not only for a claim already sent: a
//! claim the node refused is owed again. After the exit the order holds once
//! more, for a wallet whose claim could not be sent before it.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::time::Duration;

use shekyl_engine_file::WalletFile;
use shekyl_engine_state::pscan_state::PScanState;
use shekyl_engine_state::PendingPostBlock;
use shekyl_operator_alarm::WatchedRows;
use shekyl_types::PCanonicalId;

use super::super::backing_set::PersonaPairError;
use super::super::bond_assembly::{BondAssemblyError, SpentRecordsDurablyPruned};
use super::super::drain_dispatch::DrainRequestError;
use super::super::drain_orchestrator::NoExitOwed;
use super::super::error::AmbiguousErrorKind;
use super::super::fee_snapshot::map_daemon_engine_fee_error;
use super::super::p_lane_fee::p_lane_estimates;
use super::super::pending_post_gate::NoClaimOwed;
use super::super::release_dispatch::ReleaseRequestError;
use super::super::signer::EngineSignerKind;
use super::super::stake_engine::{PSlot, ReleaseNotReady, StakeEngineError};
use super::super::staking_read::live_bonded_personas;
use super::super::traits::{
    DaemonEngine, EconomicsEngine, LedgerEngine, PendingTxEngine, RefreshEngine,
};
use super::super::transaction_submitter::{BroadcastSubmitError, SubmitSuccess, SubmitterError};
use super::super::Engine;
use super::{CadenceLeg, WeakEngine};

/// The bound on the exit's record fetch, on the wallet's daemon re-bounded
/// for it: one round trip, the claim leg's shape.
const RELEASE_RPC_TIMEOUT: Duration = Duration::from_secs(10);

/// What one candidate's attempt says about when to look again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NextLook {
    /// The cooldown has not elapsed. It counts settled epochs, so nothing
    /// changes before the next settlement close.
    NextClose,
    /// A refusal that can lift at any block: a confirming bond post, a claim
    /// that holds the persona's coins, a pair not yet mature, a sealed exit, a syncing daemon, a race with another record, or a user
    /// operation in flight.
    NextAdvance,
    /// A fault: a refusal no wait lifts by itself. Logged, and tried again on
    /// the next advance.
    Fault,
}

/// When a refusal lifts, read off the seam's own arms.
fn next_look(err: &ReleaseRequestError) -> NextLook {
    match err {
        ReleaseRequestError::Stake(StakeEngineError::ReleaseNotReady(
            ReleaseNotReady::CooldownNotElapsed { .. },
        )) => NextLook::NextClose,
        ReleaseRequestError::Stake(StakeEngineError::Assembly(
            BondAssemblyError::ReferenceResyncing { .. }
            | BondAssemblyError::OutputNotYetRegistered { .. },
        ))
        | ReleaseRequestError::Pair(
            PersonaPairError::InFlight | PersonaPairError::NotYetProvable { .. },
        )
        | ReleaseRequestError::DaemonSyncing
        | ReleaseRequestError::ReleasePending
        | ReleaseRequestError::BondPostPending
        | ReleaseRequestError::InputRaced
        | ReleaseRequestError::ForegroundHold => NextLook::NextAdvance,
        ReleaseRequestError::Submit(sent) if not_taken(sent) => NextLook::NextAdvance,
        _ => NextLook::Fault,
    }
}

/// When a drain refusal lifts, read off the seam's own arms. Coins worth less
/// than the drain's fee wait for the fee to fall, which the leg reads once per
/// close: the drain spends all the persona has, so nothing else matures into
/// it.
fn drain_next_look(err: &DrainRequestError) -> NextLook {
    use super::super::drain_orchestrator::{DrainError, DrainOrchestrationError as O};
    match err {
        DrainRequestError::Drain(O::Plan(DrainError::SweepDustPool)) => NextLook::NextClose,
        DrainRequestError::DrainPending
        | DrainRequestError::InputRaced
        | DrainRequestError::DaemonUnreachable { .. }
        | DrainRequestError::Drain(
            O::ReferenceUnanchorable { .. }
            | O::Pair(PersonaPairError::InFlight | PersonaPairError::NotYetProvable { .. }),
        ) => NextLook::NextAdvance,
        DrainRequestError::Submit(sent) if not_taken(sent) => NextLook::NextAdvance,
        _ => NextLook::Fault,
    }
}

/// Whether the node had no room to queue what was just sealed. The record
/// waits for the dispatch tick, which offers it again.
fn not_taken(sent: &BroadcastSubmitError) -> bool {
    matches!(
        sent,
        BroadcastSubmitError::Submit(SubmitterError::Ambiguous {
            kind: AmbiguousErrorKind::NotTaken,
        })
    )
}

/// The stopped personas, sorted by what the leg owes each.
#[derive(Debug, Default, PartialEq, Eq)]
struct Candidates {
    /// Still bonded, no exit sealed: an exit is owed. Ascending slot order.
    owed: Vec<PSlot>,
    /// Still bonded, an exit sealed and not yet observed. The outcome leg
    /// settles it; a rejected one is owed again at once.
    sealed: usize,
    /// Exit observed, funds still in the pool, no drain sealed: the sweep is
    /// owed. Ascending slot order.
    drain: Vec<(PSlot, PCanonicalId)>,
    /// Exit observed and a drain sealed and not yet settled. Its settlement
    /// can leave a second pass owed before the next close.
    draining: usize,
}

/// Sort the stopped slots against the confirmed bonds, the observed exits,
/// the pools and the sealed records. A stopped persona that has exited and
/// which holds no coin of its own is owed nothing: a coin anyone else sent to
/// it is never returned (`MARKET_STAKE_ENTRY.md` SL-D13, condition 3).
fn release_candidates(
    stopped: &BTreeMap<PSlot, PCanonicalId>,
    pscan: &PScanState,
    pending: Option<&PendingPostBlock>,
) -> Candidates {
    let live = live_bonded_personas(pscan);
    let sealing: BTreeSet<PCanonicalId> = pending
        .map(|p| p.releases().iter().map(|u| u.persona).collect())
        .unwrap_or_default();
    let mut out = Candidates::default();
    for (&slot, id) in stopped {
        if live.contains(id) {
            if sealing.contains(id) {
                out.sealed += 1;
            } else {
                out.owed.push(slot);
            }
            continue;
        }
        if !exited_with_coins(pscan, slot, id) {
            continue;
        }
        if drain_owed(pscan, pending, slot, id) {
            out.drain.push((slot, *id));
        } else {
            out.draining += 1;
        }
    }
    out
}

/// Whether the persona at `slot` has exited and still holds coins of its own.
fn exited_with_coins(pscan: &PScanState, slot: PSlot, id: &PCanonicalId) -> bool {
    pscan.pending_releases().contains_key(id) && pscan.own_coins(slot).next().is_some()
}

/// Whether the persona at `slot` has exited, still holds coins of its own, and
/// has no drain sealed over them: its exit drain is owed, and until that is
/// sent the epoch-claim leg can still claim for it.
pub(super) fn drain_owed(
    pscan: &PScanState,
    pending: Option<&PendingPostBlock>,
    slot: PSlot,
    id: &PCanonicalId,
) -> bool {
    exited_with_coins(pscan, slot, id) && !pending.is_some_and(|p| p.has_live_drain_for(id))
}

/// Whether a stopped persona's funds are still owed back to the principal:
/// its exit is observed and its pool holds funding, with or without a drain
/// sealed. A new stake waits for it (`SINGLE_STAKE_ENTRY.md` SV-Q6), so the
/// next persona's funding never overlaps the last one's drain
/// (`ARCHIVAL_BOND_POST_DELAY.md` §3.6).
pub(crate) fn stopped_drain_owed(
    stopped: &BTreeMap<PSlot, PCanonicalId>,
    pscan: &PScanState,
    pending: Option<&PendingPostBlock>,
) -> bool {
    let candidates = release_candidates(stopped, pscan, pending);
    !candidates.drain.is_empty() || candidates.draining > 0
}

/// The leg's memory between fires. Session-scoped: the stop is durable in the
/// ledger and the exit in the sealed pending block, so a reopened wallet
/// re-derives everything from them.
#[derive(Default)]
pub(super) struct ReleaseLegState {
    /// Quiet through this settled epoch while the stops are this set: set
    /// when nothing is sealed and every remaining wait (an exit's cooldown, a
    /// dust pool with nothing maturing) lifts only at a close, including when
    /// nothing is owed at all. A new stop ends it, since that persona's own
    /// readiness was never read. `None` checks on every advance.
    quiet: Option<(u64, BTreeSet<u32>)>,
    /// The last fault logged for each slot, so a refusal that repeats on every
    /// advance is logged at warn once and at debug after.
    warned: BTreeMap<PSlot, String>,
}

/// Posts the exit of every persona the user stopped, once consensus admits
/// it, and returns its funds once the exit is observed.
///
/// Fire shape, in order:
///
/// 1. **Staker, and a stop saved:** a wallet with no stopped slot does no
///    work and reads nothing sealed.
/// 2. **Quiet until the next close** when the last fire found only waits a
///    close lifts and the stops are unchanged.
/// 3. **User work always wins (§3):** a raised foreground gauge yields the
///    fire. The seam's seal checks the gauge again under the pending write
///    lock ([`ReleaseRequestError::ForegroundHold`]).
/// 4. **Candidates:** stopped slots whose persona is still bonded and has no
///    exit sealed (one live exit per persona; the outcome leg settles a
///    sealed one).
/// 5. **Claims first:** a persona the epoch-claim leg has not found owed
///    nothing since the last close waits, whether for its exit or its drain
///    (module docs).
/// 6. **Dispatch** through [`Engine::submit_release`] for each, lowest slot
///    first.
/// 7. **Return the funds:** a stopped persona whose exit is observed, whose
///    pool still holds coins of its own and which has no drain sealed has
///    them sent to the principal through [`Engine::submit_drain`] under a
///    [`NoExitOwed::for_released`] witness. The
///    seam's seal refuses a second live drain and raced inputs, so a user
///    `collect_unstaked` and this sweep cannot both spend the pool.
pub(super) struct StoppedReleaseLeg<S, D, L, E, R, P>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
{
    pub(super) engine: WeakEngine<S, D, L, E, R, P, WalletFile>,
    pub(super) state: Arc<std::sync::Mutex<ReleaseLegState>>,
}

impl<S, D, L, E, R, P> CadenceLeg for StoppedReleaseLeg<S, D, L, E, R, P>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    Engine<S, D, L, E, R, P, WalletFile>: Send + Sync + 'static,
{
    fn name(&self) -> &'static str {
        "stopped-release"
    }

    fn park_conditions(&self) -> WatchedRows {
        // The leg raises no operator-alarm row: a stopped persona's state is
        // `staking_info`'s, and a fault is logged.
        WatchedRows::NONE
    }

    fn fire(&mut self, tip: u64) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        let weak = Weak::clone(&self.engine);
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            let settled = shekyl_archival_retention::settlement_epoch_at_height(tip);
            let Some(engine) = weak.upgrade() else {
                return;
            };
            let (stake, daemon, pending_gate, stopped, records) = {
                let g = engine.read().await;
                let Some(stake) = g.stake_handle() else {
                    return;
                };
                // A closing wallet releases nothing more.
                let Ok(stopped) = g.ledger.stopped_slots().await else {
                    return;
                };
                if stopped.is_empty() {
                    return;
                }
                let quiet = state
                    .lock()
                    .expect("release leg state lock")
                    .quiet
                    .as_ref()
                    .is_some_and(|(epoch, set)| *epoch >= settled && *set == stopped);
                if quiet {
                    return;
                }
                (
                    stake,
                    g.daemon().clone(),
                    g.pending_gate.clone(),
                    stopped,
                    g.sealed_staking_records(),
                )
            };
            if pending_gate.foreground_in_flight() {
                return;
            }
            let (pscan, pending) = match records {
                Ok(records) => records,
                Err(e) => {
                    tracing::warn!(error = %e, "stopped-release leg: the staking records could not be read");
                    return;
                }
            };
            // Never scanned: no bond is observed, so no exit is owed yet.
            let Some(pscan) = pscan else {
                return;
            };

            let read = stake.read_canonical_ids(&stopped).await;
            let unread = !read.unread.is_empty();
            for (slot, error) in &read.unread {
                tracing::warn!(p_slot = slot.index(), error = %error, "stopped-release leg: the stopped persona's id could not be read");
            }
            let candidates = release_candidates(&read.ids, &pscan, pending.as_ref());

            let release_rpc = daemon.bounded(RELEASE_RPC_TIMEOUT);
            let witness = SpentRecordsDurablyPruned::arm1_watch_pruning_live();
            let mut only_close_waits =
                !unread && candidates.sealed == 0 && candidates.draining == 0;
            // The claims-first evidence for one persona, or the wait for it.
            let claims_settled = |slot: PSlot| -> Option<NoClaimOwed> {
                let found = pending_gate.no_claim_owed(slot, settled);
                if found.is_none() {
                    tracing::debug!(
                        p_slot = slot.index(),
                        "stopped-release leg: the persona's claims come first"
                    );
                }
                found
            };
            for slot in candidates.owed {
                let Some(claims) = claims_settled(slot) else {
                    only_close_waits = false;
                    continue;
                };
                let result =
                    Engine::submit_release(Arc::clone(&engine), &release_rpc, claims, &witness)
                        .await;
                let err = match result {
                    Ok(receipt) => {
                        state
                            .lock()
                            .expect("release leg state lock")
                            .warned
                            .remove(&slot);
                        match receipt.submit {
                            SubmitSuccess::Queued { .. } => tracing::info!(
                                p_slot = slot.index(),
                                "staking: the node has queued the stopped persona's exit"
                            ),
                            SubmitSuccess::Broadcast { .. }
                            | SubmitSuccess::AlreadyInChain { .. } => tracing::info!(
                                p_slot = slot.index(),
                                verdict = ?receipt.submit,
                                "staking: the stopped persona's exit was sent"
                            ),
                        }
                        only_close_waits = false;
                        continue;
                    }
                    Err(e) => e,
                };
                let look = next_look(&err);
                if look != NextLook::NextClose {
                    only_close_waits = false;
                }
                if look != NextLook::Fault {
                    tracing::debug!(p_slot = slot.index(), reason = %err, "stopped-release leg: the exit waits");
                    continue;
                }
                log_fault(&state, slot, &err.to_string(), "exit");
            }

            let drains: Vec<_> = candidates
                .drain
                .iter()
                .filter_map(|(slot, id)| Some((*slot, *id, claims_settled(*slot)?)))
                .collect();
            if drains.len() != candidates.drain.len() {
                only_close_waits = false;
            }
            if !drains.is_empty() {
                // One fee read for every sweep owed this fire; a node that
                // cannot price one is a wait, read again on the next advance.
                let estimates = match daemon.get_fee_estimates().await {
                    Ok(estimates) => p_lane_estimates(estimates).map_err(|e| e.to_string()),
                    Err(e) => Err(map_daemon_engine_fee_error(e).to_string()),
                };
                match estimates {
                    Ok(estimates) => {
                        for (slot, id, claims) in drains {
                            let Some(exited) = NoExitOwed::for_released(&pscan, id, claims) else {
                                continue;
                            };
                            let result = Engine::submit_drain(
                                Arc::clone(&engine),
                                slot,
                                exited,
                                estimates,
                                &witness,
                            )
                            .await;
                            let err = match result {
                                Ok(receipt) => {
                                    state
                                        .lock()
                                        .expect("release leg state lock")
                                        .warned
                                        .remove(&slot);
                                    match receipt.submit {
                                        SubmitSuccess::Queued { .. } => tracing::info!(
                                            p_slot = slot.index(),
                                            "staking: the node has queued the return of the stopped persona's funds"
                                        ),
                                        SubmitSuccess::Broadcast { .. }
                                        | SubmitSuccess::AlreadyInChain { .. } => tracing::info!(
                                            p_slot = slot.index(),
                                            "staking: the stopped persona's funds were sent back to this wallet"
                                        ),
                                    }
                                    only_close_waits = false;
                                    continue;
                                }
                                Err(err) => err,
                            };
                            let look = drain_next_look(&err);
                            if look != NextLook::NextClose {
                                only_close_waits = false;
                            }
                            if look != NextLook::Fault {
                                tracing::debug!(p_slot = slot.index(), reason = %err, "stopped-release leg: the returning funds wait");
                                continue;
                            }
                            log_fault(&state, slot, &err.to_string(), "return of funds");
                        }
                    }
                    Err(reason) => {
                        only_close_waits = false;
                        tracing::debug!(%reason, "stopped-release leg: the returning funds wait for a usable fee");
                    }
                }
            }
            state.lock().expect("release leg state lock").quiet =
                only_close_waits.then_some((settled, stopped));
        })
    }
}

/// Log a fault at warn the first time a slot is refused with this wording, and
/// at debug while it repeats.
fn log_fault(
    state: &std::sync::Mutex<ReleaseLegState>,
    slot: PSlot,
    rendering: &str,
    step: &'static str,
) {
    let repeat = state
        .lock()
        .expect("release leg state lock")
        .warned
        .insert(slot, rendering.to_owned())
        .is_some_and(|last| last == rendering);
    if repeat {
        tracing::debug!(p_slot = slot.index(), error = %rendering, step, "stopped-release leg: refused again");
    } else {
        tracing::warn!(
            p_slot = slot.index(),
            error = %rendering,
            step,
            "staking: a stopped persona's {step} was refused; retrying on the next chain advance"
        );
    }
}

#[cfg(test)]
#[path = "release_tests.rs"]
pub(super) mod tests;
