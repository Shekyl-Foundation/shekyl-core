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
//! [`Engine::submit_release`]. Nothing is asked of the user between the stop and
//! the exit, so a refusal that only time lifts is a wait, never a fault.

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

use super::super::bond_assembly::{BondAssemblyError, SpentRecordsDurablyPruned};
use super::super::release_dispatch::ReleaseRequestError;
use super::super::signer::EngineSignerKind;
use super::super::stake_engine::{PSlot, ReleaseNotReady, StakeEngineError};
use super::super::staking_read::live_bonded_personas;
use super::super::traits::{
    DaemonEngine, EconomicsEngine, LedgerEngine, PendingTxEngine, RefreshEngine,
};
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
    /// A refusal that can lift at any block: the slash watermark, a
    /// confirming bond post, a sealed exit, a syncing daemon, a race with
    /// another record, or a user operation in flight.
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
        ReleaseRequestError::Stake(
            StakeEngineError::ReleaseNotReady(ReleaseNotReady::SlashSettlementPending { .. })
            | StakeEngineError::Assembly(
                BondAssemblyError::ReferenceResyncing { .. }
                | BondAssemblyError::OutputNotYetRegistered { .. },
            ),
        )
        | ReleaseRequestError::DaemonSyncing
        | ReleaseRequestError::ReleasePending
        | ReleaseRequestError::BondPostPending
        | ReleaseRequestError::InputRaced
        | ReleaseRequestError::ForegroundHold => NextLook::NextAdvance,
        _ => NextLook::Fault,
    }
}

/// The stopped personas, sorted by what the leg owes each.
#[derive(Debug, Default, PartialEq, Eq)]
struct Candidates {
    /// Still bonded, no exit sealed: an exit is owed. Ascending slot order.
    owed: Vec<PSlot>,
    /// Still bonded, an exit sealed and not yet observed. The outcome leg
    /// settles it; a rejected one is owed again at once.
    sealed: usize,
}

/// Sort the stopped slots against the confirmed bonds and the sealed exits.
/// A stopped slot whose persona is no longer bonded has exited and is owed
/// nothing here (the drain is the next step).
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
        if !live.contains(id) {
            continue;
        }
        if sealing.contains(id) {
            out.sealed += 1;
        } else {
            out.owed.push(slot);
        }
    }
    out
}

/// The leg's memory between fires. Session-scoped: the stop is durable in the
/// ledger and the exit in the sealed pending block, so a reopened wallet
/// re-derives everything from them.
#[derive(Default)]
pub(super) struct ReleaseLegState {
    /// Quiet through this settled epoch while the stops are this set: set
    /// when every owed exit waits on its cooldown, which no block before the
    /// next close can lift. A new stop ends it, since that persona's own
    /// readiness was never read. `None` checks on every advance.
    quiet: Option<(u64, BTreeSet<u32>)>,
    /// The last fault logged for each slot, so a refusal that repeats on every
    /// advance is logged at warn once and at debug after.
    warned: BTreeMap<PSlot, String>,
}

/// Posts the exit of every persona the user stopped, once consensus admits
/// it.
///
/// Fire shape, in order:
///
/// 1. **Staker, and a stop saved:** a wallet with no stopped slot does no
///    work and reads nothing sealed.
/// 2. **Quiet until the next close** when the last fire found only
///    cooldowns and the stops are unchanged.
/// 3. **User work always wins (§3):** a raised foreground gauge yields the
///    fire. The seam's seal checks the gauge again under the pending write
///    lock ([`ReleaseRequestError::ForegroundHold`]).
/// 4. **Candidates:** stopped slots whose persona is still bonded and has no
///    exit sealed (one live exit per persona; the outcome leg settles a
///    sealed one).
/// 5. **Dispatch** through [`Engine::submit_release`] for each, lowest slot
///    first.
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
                let stopped = g.ledger.stopped_slots();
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

            let mut ids = BTreeMap::new();
            let mut unread = false;
            for &raw in &stopped {
                let slot = PSlot::from_raw(raw);
                match stake.persona_canonical_id(slot).await {
                    Ok(id) => {
                        ids.insert(slot, id);
                    }
                    Err(e) => {
                        unread = true;
                        tracing::warn!(p_slot = raw, error = %e, "stopped-release leg: the stopped persona's id could not be read");
                    }
                }
            }
            let candidates = release_candidates(&ids, &pscan, pending.as_ref());

            let release_rpc = daemon.bounded(RELEASE_RPC_TIMEOUT);
            let witness = SpentRecordsDurablyPruned::arm1_watch_pruning_live();
            let mut only_cooldowns =
                !unread && candidates.sealed == 0 && !candidates.owed.is_empty();
            for slot in candidates.owed {
                let result =
                    Engine::submit_release(Arc::clone(&engine), &release_rpc, slot, &witness).await;
                let err = match result {
                    Ok(receipt) => {
                        state
                            .lock()
                            .expect("release leg state lock")
                            .warned
                            .remove(&slot);
                        tracing::info!(
                            p_slot = slot.index(),
                            verdict = ?receipt.submit,
                            "staking: the stopped persona's exit was sent"
                        );
                        only_cooldowns = false;
                        continue;
                    }
                    Err(e) => e,
                };
                let look = next_look(&err);
                if look != NextLook::NextClose {
                    only_cooldowns = false;
                }
                if look != NextLook::Fault {
                    tracing::debug!(p_slot = slot.index(), reason = %err, "stopped-release leg: the exit waits");
                    continue;
                }
                let rendering = err.to_string();
                let repeat = state
                    .lock()
                    .expect("release leg state lock")
                    .warned
                    .insert(slot, rendering.clone())
                    .is_some_and(|last| last == rendering);
                if repeat {
                    tracing::debug!(p_slot = slot.index(), error = %rendering, "stopped-release leg: the exit was refused again");
                } else {
                    tracing::warn!(
                        p_slot = slot.index(),
                        error = %rendering,
                        "staking: the stopped persona's exit was refused; retrying on the next chain advance"
                    );
                }
            }
            state.lock().expect("release leg state lock").quiet =
                only_cooldowns.then_some((settled, stopped));
        })
    }
}

#[cfg(test)]
#[path = "release_tests.rs"]
mod tests;
