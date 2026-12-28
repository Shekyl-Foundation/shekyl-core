// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Leg 3 (`ENGINE_CADENCE_DRIVER.md` §3 leg 3, §4): per-epoch emission claim.
//!
//! The scheduler in [`super`] fires this adapter; claim policy — held-epoch
//! memory, evaluate-and-forfeit, the value gate, the foreground yield —
//! lives here, next to the dispatch seam it calls.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::time::Duration;

use shekyl_engine_file::WalletFile;
use shekyl_operator_alarm::{CadencePark, OperatorAlarms, WatchedRows};

use super::super::claim_dispatch::ClaimTickOutcome;
use super::super::pscan::offer::{claim_step, ClaimStep, OfferStanding};
use super::super::signer::EngineSignerKind;
use super::super::stake_engine::PSlot;
use super::super::staking_read::live_bonded_personas;
use super::super::traits::{
    DaemonEngine, EconomicsEngine, LedgerEngine, PendingTxEngine, RefreshEngine,
};
use super::super::transaction_submitter::SubmitSuccess;
use super::super::Engine;
use super::release::drain_owed;
use super::{CadenceLeg, WeakEngine};
use shekyl_engine_state::pending_post_block::RecordKind;
use shekyl_engine_state::pscan_state::PScanState;
use shekyl_engine_state::PendingPostBlock;
use shekyl_types::PCanonicalId;

/// Consecutive claim-leg faults before
/// [`EpochClaim`](shekyl_operator_alarm::AlarmCondition::EpochClaim)
/// raises (rule 175: rationale + bounds).
///
/// **Rationale.** One fault is routine (a daemon restart, a transient
/// transport refusal); the leg retries on the next chain advance for free.
/// Three consecutive faults span ≥ 3 observed block advances — minutes of
/// wall time over distinct daemon round-trips — at which point the refusal
/// is a condition, not a blip.
///
/// **Bounds.** [2, 10]: 1 alarm-fatigues on transients; past ~10 the
/// operator has been blind to a real refusal for the better part of an
/// hour.
pub(crate) const CLAIM_FAULT_ALARM_THRESHOLD: u32 = 3;

/// The bound on each of the claim leg's claim-source reads, on the
/// wallet's daemon re-bounded for them.
const CLAIM_RPC_TIMEOUT: Duration = Duration::from_secs(10);

/// Leg 3's cross-tick state, shared between fires through an `Arc<Mutex>`
/// (a fire's future is `'static`, so it cannot borrow the leg).
/// Session-scoped, deliberately: everything durable about a claim lives in
/// the sealed [`PendingEmissionClaim`] record and the chain itself; this is
/// only the leg's memory of what it deferred and what it already looked at.
///
/// [`PendingEmissionClaim`]: shekyl_engine_state::pending_post_block::PendingEmissionClaim
#[derive(Default)]
pub(crate) struct ClaimLegState {
    /// The settled epoch as of the last evaluation **every** claimant
    /// completed (claimed, idle, or value-deferred). `None` until the first
    /// one — which is why a wallet closed for months evaluates its whole
    /// backlog on the first post-open tick (§4: expected; for a serving
    /// persona, liveness is already public). Not advanced by yields, faults,
    /// or a pending claim, so those retry on the next chain advance instead
    /// of waiting a close.
    pub(crate) evaluated_at_epoch: Option<u64>,
    /// The connecting epoch of a reading, on the last block of a tip epoch,
    /// that covered every stopped claimant. [`Self::evaluated_at_epoch`] is
    /// the epoch of the wallet's tip and does not advance on that block; the
    /// connecting epoch does, and that block is where a release first becomes
    /// legal (`STAKE_LIFECYCLE.md` §4). `None` until such a reading.
    pub(crate) read_through: Option<u64>,
    /// The stopped slots as of that evaluation. A stop saved since ends its
    /// quiet: the persona may have claimed as a serving one, and its exit
    /// waits for an evaluation that finds nothing owed. A slot that left the
    /// set, because its persona retired, does not: it is owed nothing more.
    pub(crate) evaluated_stops: BTreeSet<u32>,
    /// Per claimant, the settled epoch of its own last completed
    /// evaluation, so a fire retried because another claimant faulted or
    /// yielded does not evaluate one that already completed this close. A
    /// stopped persona completes only when no claim is owed: one that sent a
    /// claim is evaluated again until the claim has settled, because its
    /// exit and its drain wait for that. One that completed while serving,
    /// by sending a claim, is due again once it is stopped. A serving persona
    /// whose claim the node only queued has not completed: it stays due until
    /// the node admits that claim, or the claim has settled ([`claim_step`]).
    pub(crate) completed: BTreeMap<PSlot, u64>,
    /// Per claimant that sent a claim and stayed due ([`claim_on_its_way`]),
    /// the settled epoch it was sent for. When the node admits that claim
    /// later, it completes this close and no other: one still unconfirmed at
    /// the next close does not claim the epoch that settled meanwhile.
    pub(crate) sent_for: BTreeMap<PSlot, u64>,
    /// Per persona, its last `ValueDeferred` set, `(epoch, reward)` — kept
    /// because the reward is recomputed inside derivation and is no longer
    /// derivable once the window expires the epoch; pricing a forfeit
    /// honestly needs it (§4 evaluate-and-forfeit). A persona that stopped
    /// claiming keeps its entry until each epoch reaches the window floor.
    pub(crate) held: BTreeMap<PSlot, Vec<(u64, u64)>>,
    /// Consecutive faulted fires; reset by any completed evaluation. A fire
    /// counts once however many of its claimants faulted.
    pub(crate) consecutive_faults: u32,
    /// Session-running forfeited total ([`record_forfeit`](shekyl_operator_alarm::cadence::record_forfeit)'s
    /// contract: the standing alarm shows the full amount lost this session).
    pub(crate) forfeited_total: u64,
    /// The last fault logged for each claimant (`None`: a fault before any
    /// claimant was reached), so a refusal that repeats on every advance is
    /// warned once and logged at debug after. Kept as [`refusal_key`]: a
    /// refusal that names the height it was read at is the same refusal at
    /// the next height.
    pub(crate) warned: BTreeMap<Option<PSlot>, String>,
}

/// Uniform per-epoch claim. Un-GF-4: the "scheduling stays external (the
/// GF-4 seam)" comments deferred to a grading scheduler that was never
/// built; this leg is the scheduler, and the schedule is **uniform** —
/// every staker wallet evaluates at every settlement close (plus its own
/// poll phase), no per-wallet jitter, no grading. The *inclusion decision*
/// is value-conditional (the §4 concession): the claim's total reward must
/// exceed its own fee at the current rate, or the whole set holds
/// ([`EmissionClaimError::ValueDeferred`]), re-evaluated at every close,
/// **evaluate-and-forfeit** at the window floor — never force a claim whose
/// fee exceeds its reward.
///
/// Fire shape, in order:
///
/// 1. **Once per close:** no-op unless the tip's epoch advanced past the
///    last completed evaluation, or — on the last block of that epoch — the
///    connecting epoch has, or a persona was stopped since it (or a prior
///    fire faulted/yielded — those retry every advance). The connecting
///    epoch is the epoch of the next block ([`connecting_epoch_at_tip`](
///    shekyl_archival_retention::connecting_epoch_at_tip)): what a claim
///    source reports, and the epoch a release connects in.
/// 2. **Staker, and its claimants:** a non-staker produces no claim
///    observations at all (the board reads "not watched", honestly). The
///    claimants are the serving persona and every stopped persona still
///    bonded (`SINGLE_STAKE_ENTRY.md` SV-Q5) or exited and not yet drained
///    (`MARKET_STAKE_ENTRY.md` SL-D13, build condition 1: a claim after the
///    exit spends the exit's two outputs), each claimed by its own slot;
///    one that already completed this close is not evaluated again. An
///    evaluation that finds a stopped persona owed nothing is recorded on
///    the engine's gate, which its exit and its drain wait for. A
///    staker with no claimant only sweeps what a departed persona held.
/// 3. **User work always wins (§3):** user-initiated pending-post
///    operations hold the engine gate's [`ForegroundSession`] across their
///    whole assemble→seal span. The leg reads the gauge twice — here, as a
///    cheap pre-assembly skip, and authoritatively inside the dispatch
///    seam's seal critical section ([`ForegroundHold`]), where the pending
///    write lock totally orders the check against every foreground
///    registration.
/// 4. **Fee + transport:** the daemon's live fee snapshot, refused by name
///    when unusable; the claim is priced on its own weight from it
///    ([`Engine::submit_emission_claim`]). The claim-source fetch rides the
///    wallet's own daemon, re-bounded for it
///    ([`DaemonEngine::bounded`]):
///    this computer, or an enrolled channel (RT-W12).
/// 5. **Dispatch** through [`Engine::submit_emission_claim`] — the CB-3
///    seam, persist-before-dispatch and the audited submitter choke point
///    included.
///
/// [`EmissionClaimError::ValueDeferred`]: super::super::emission_claim::EmissionClaimError::ValueDeferred
/// [`ForegroundSession`]: super::super::pending_post_gate::ForegroundSession
/// [`ForegroundHold`]: super::super::claim_dispatch::EmissionClaimRequestError::ForegroundHold
pub(crate) struct EpochClaimLeg<S, D, L, E, R, P>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
{
    pub(crate) engine: WeakEngine<S, D, L, E, R, P, WalletFile>,
    /// The wallet's board ([`Engine::operator_alarms`](crate::engine::Engine::operator_alarms)),
    /// which the driver and every serving start share.
    pub(crate) alarms: Arc<OperatorAlarms>,
    pub(crate) state: Arc<std::sync::Mutex<ClaimLegState>>,
}

/// One claimant's completed evaluation (claimed / deferred / idle): sweep
/// its previously-held set for forfeits and replace it.
///
/// **Forfeit rule (§4):** a previously-held epoch that is in neither
/// the newly-claimed nor the newly-deferred set *and* has passed the
/// claim-window floor was let expire underwater — record it at its held
/// reward. (Missing but unexpired epochs just fell out of this
/// evaluation — a re-derivation picks them up next close; nothing to
/// record.)
pub(crate) fn claimant_complete(
    state: &std::sync::Mutex<ClaimLegState>,
    alarms: &OperatorAlarms,
    settled: u64,
    p_slot: PSlot,
    claimed: &[u64],
    new_held: Vec<(u64, u64)>,
) {
    let mut s = state.lock().expect("claim leg state lock");
    sweep_held(&mut s, alarms, settled, p_slot, claimed, new_held);
    s.completed.insert(p_slot, settled);
    s.warned.remove(&Some(p_slot));
}

/// Whether a claim just sent completes its claimant's evaluation for this
/// close. The offer book is the same decision on a later fire of the close
/// ([`claim_step`]): a serving persona completes once the node has admitted
/// the claim, including when that admission arrives on an offer after the
/// one that was only queued.
/// Whether the stopped persona `id` at `slot` still claims: it is bonded and
/// was not found slashed to zero (SV-Q5), or it has exited, by its release or
/// a final full slash, and its drain is still owed (`MARKET_STAKE_ENTRY.md`
/// SL-D13, build condition 1). A persona found slashed has left as a released
/// one has, though the scan still holds its bond post.
pub(super) fn stopped_claimant(
    live: &BTreeSet<PCanonicalId>,
    pscan: &PScanState,
    pending: Option<&PendingPostBlock>,
    slot: PSlot,
    id: &PCanonicalId,
) -> bool {
    let left = pending.is_some_and(|p| p.has_slashed_exit_for(id));
    (live.contains(id) && !left) || drain_owed(pscan, pending, slot, id)
}

pub(crate) fn claim_completes(submit: &SubmitSuccess, stopped: bool) -> bool {
    matches!(
        claim_step(Some(OfferStanding::from_success(submit)), true, stopped),
        ClaimStep::Complete
    )
}

/// A claim was sent and its claimant stays due ([`claim_completes`]): its held
/// set is swept as a completed evaluation's is, and it stays due until the
/// node admits the claim or the claim has settled ([`claim_step`]).
pub(crate) fn claim_on_its_way(
    state: &std::sync::Mutex<ClaimLegState>,
    alarms: &OperatorAlarms,
    settled: u64,
    p_slot: PSlot,
    claimed: &[u64],
) {
    let mut s = state.lock().expect("claim leg state lock");
    sweep_held(&mut s, alarms, settled, p_slot, claimed, Vec::new());
    s.sent_for.insert(p_slot, settled);
    s.warned.remove(&Some(p_slot));
}

/// Replace `p_slot`'s held set, recording what it forfeited
/// ([`claimant_complete`]'s rule).
fn sweep_held(
    s: &mut ClaimLegState,
    alarms: &OperatorAlarms,
    settled: u64,
    p_slot: PSlot,
    claimed: &[u64],
    new_held: Vec<(u64, u64)>,
) {
    let previously_held = s.held.remove(&p_slot).unwrap_or_default();
    for (epoch, reward) in previously_held {
        let still_present = claimed.contains(&epoch) || new_held.iter().any(|(e, _)| *e == epoch);
        if !still_present && claim_expired(epoch, settled) {
            forfeit(s, alarms, epoch, reward);
        }
    }
    if !new_held.is_empty() {
        s.held.insert(p_slot, new_held);
    }
}

/// On the last block of a tip epoch, remember that this reading covered
/// every stopped claimant in the connecting epoch. The next fire at that
/// same tip then stays quiet. A reading that did not — the node's chain
/// was still in the tip's epoch — leaves the cursor, and the next advance
/// reads again.
fn note_fold_read(
    state: &std::sync::Mutex<ClaimLegState>,
    gate: &super::super::pending_post_gate::PendingPostGate,
    claimants: &BTreeSet<PSlot>,
    stopped: &BTreeSet<u32>,
    settled: u64,
    connecting: u64,
) {
    if connecting <= settled {
        return;
    }
    let covers = claimants
        .iter()
        .filter(|slot| stopped.contains(&slot.index()))
        .all(|slot| gate.no_claim_owed(*slot, connecting).is_some());
    if covers {
        state.lock().expect("claim leg state lock").read_through = Some(connecting);
    }
}

/// Every claimant completed this close: sweep the held epochs of personas
/// no longer claiming, advance the epoch cursor, clear the fault streak, and
/// read healthy on the board.
///
/// A persona stops claiming once its exit drain is sent, which spends its
/// coins, so what it still held can never be claimed: each such epoch is
/// recorded as forfeited when it reaches the window floor, the same reading
/// a serving persona's underwater epoch gets.
pub(crate) fn evaluation_complete(
    state: &std::sync::Mutex<ClaimLegState>,
    alarms: &OperatorAlarms,
    settled: u64,
    claimants: &BTreeSet<PSlot>,
    stopped: &BTreeSet<u32>,
) {
    let mut s = state.lock().expect("claim leg state lock");
    let departed: Vec<PSlot> = s
        .held
        .keys()
        .filter(|slot| !claimants.contains(slot))
        .copied()
        .collect();
    for slot in departed {
        let held = s.held.remove(&slot).unwrap_or_default();
        let mut kept = Vec::new();
        for (epoch, reward) in held {
            if claim_expired(epoch, settled) {
                forfeit(&mut s, alarms, epoch, reward);
            } else {
                kept.push((epoch, reward));
            }
        }
        if !kept.is_empty() {
            s.held.insert(slot, kept);
        }
    }
    s.completed.retain(|slot, _| claimants.contains(slot));
    s.sent_for.retain(|slot, _| claimants.contains(slot));
    s.evaluated_at_epoch = Some(settled);
    s.evaluated_stops.clone_from(stopped);
    s.consecutive_faults = 0;
    s.warned.clear();
    // The sweeps are the forfeit floor. Arm the row even when nothing was
    // forfeited, so "checked, nothing forfeited" is a reading this
    // evaluation earned. A faulted fire does not reach here.
    shekyl_operator_alarm::cadence::report_forfeit_evaluated(alarms);
    shekyl_operator_alarm::cadence::apply_claim(
        alarms,
        shekyl_operator_alarm::cadence::ClaimObservation::Current,
    );
}

fn claim_expired(epoch: u64, settled: u64) -> bool {
    shekyl_archival_retention::epoch_is_claim_expired(
        epoch,
        settled,
        shekyl_archival_retention::archival_params(),
    )
}

fn forfeit(s: &mut ClaimLegState, alarms: &OperatorAlarms, epoch: u64, reward: u64) {
    s.forfeited_total += reward;
    shekyl_operator_alarm::cadence::record_forfeit(alarms, epoch, s.forfeited_total);
    tracing::warn!(
        epoch,
        forfeited_atomic = reward,
        session_total = s.forfeited_total,
        "emission claim forfeited: epoch reached the window floor \
         still below its own fee and was let expire (§4 \
         evaluate-and-forfeit)"
    );
}

/// One faulted fire: count it, and past the threshold raise the
/// backlog alarm. The oldest/outstanding figures derive from the last
/// completed evaluation — a heuristic that may **under**state the
/// backlog when the leg never completed one (it claims one outstanding
/// epoch, not the true count it cannot know without the derivation
/// that is itself faulting) — honest, never overstated.
pub(crate) fn claim_fault(
    state: &std::sync::Mutex<ClaimLegState>,
    alarms: &OperatorAlarms,
    settled: u64,
    p_slot: Option<PSlot>,
    detail: &dyn std::fmt::Display,
) {
    let _ = log_claim_fault(state, p_slot, detail);
    let mut s = state.lock().expect("claim leg state lock");
    s.consecutive_faults += 1;
    if s.consecutive_faults >= CLAIM_FAULT_ALARM_THRESHOLD {
        let oldest_epoch = s.evaluated_at_epoch.map_or(settled, |e| e + 1);
        let outstanding_epochs = settled.saturating_sub(oldest_epoch).max(1);
        shekyl_operator_alarm::cadence::apply_claim(
            alarms,
            shekyl_operator_alarm::cadence::ClaimObservation::Behind {
                oldest_epoch,
                outstanding_epochs,
            },
        );
    }
}

/// A refusal's wording with each run of digits read as one: the heights,
/// counts and amounts a refusal names move with the chain, and the leg
/// retries on every advance, so the same refusal must not read as new at
/// each block.
fn refusal_key(rendering: &str) -> String {
    let mut key = String::with_capacity(rendering.len());
    let mut in_digits = false;
    for c in rendering.chars() {
        if c.is_ascii_digit() {
            if !in_digits {
                key.push('#');
            }
            in_digits = true;
        } else {
            key.push(c);
            in_digits = false;
        }
    }
    key
}

/// Log a claim refusal: at warn the first time its wording appears for this
/// claimant, at debug while it repeats. Returns whether it warned.
pub(crate) fn log_claim_fault(
    state: &std::sync::Mutex<ClaimLegState>,
    p_slot: Option<PSlot>,
    detail: &dyn std::fmt::Display,
) -> bool {
    let rendering = detail.to_string();
    let key = refusal_key(&rendering);
    let repeat = state
        .lock()
        .expect("claim leg state lock")
        .warned
        .insert(p_slot, key.clone())
        .is_some_and(|last| last == key);
    let p_slot = p_slot.map(PSlot::index);
    if repeat {
        tracing::debug!(?p_slot, error = %rendering, "epoch-claim leg: the claim was refused again");
    } else {
        tracing::warn!(
            ?p_slot,
            error = %rendering,
            "epoch-claim leg: attempt faulted; retrying on the next chain advance"
        );
    }
    !repeat
}

impl<S, D, L, E, R, P> CadenceLeg for EpochClaimLeg<S, D, L, E, R, P>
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
        "epoch-claim"
    }

    fn park_conditions(&self) -> WatchedRows {
        WatchedRows::parked_by(CadencePark::Claim)
    }

    fn fire(&mut self, tip: u64) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        let weak = Weak::clone(&self.engine);
        let alarms = Arc::clone(&self.alarms);
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            // The epoch of this tip. Forfeit, the alarm and the once-per-close
            // cursor use it. The connecting epoch is the epoch of the next
            // block — what a claim source and a release record report — and
            // it steps forward on the last block of an epoch, where the tip's
            // own epoch does not.
            let settled = shekyl_archival_retention::settlement_epoch_at_height(tip);
            let connecting = shekyl_archival_retention::connecting_epoch_at_tip(tip);
            // A sleep while serving stands until the epoch the machine woke
            // in has settled, and this leg is what sees epochs close. Before
            // the once-per-close return, and with no engine: the alarm's
            // own epoch decides.
            shekyl_operator_alarm::serving_awake::epoch_reached(&alarms, settled);
            let Some(engine) = weak.upgrade() else {
                return;
            };
            let (stake, daemon, pending_gate, stopped, records) = {
                let g = engine.read().await;
                let Some(stake) = g.stake_handle() else {
                    // Not a staker: no claim obligation, and deliberately no
                    // claim observation either — the board carries no
                    // EpochClaim row at all ("not watched", the honest
                    // rendering).
                    return;
                };
                // A closing wallet claims nothing more.
                let Ok(stopped) = g.ledger.stopped_slots().await else {
                    return;
                };
                {
                    let s = state.lock().expect("claim leg state lock");
                    // Once per close — unless a persona was stopped since, or
                    // the last fire faulted or yielded, which retry on every
                    // advance rather than waiting a close.
                    // On the last block of the epoch the tip's epoch is
                    // unchanged, so the cursor above would skip the reading
                    // a release connecting in the next block needs.
                    let fold_block = connecting > settled;
                    let read_the_fold = s.read_through == Some(connecting);
                    if s.consecutive_faults == 0
                        && s.evaluated_at_epoch == Some(settled)
                        && stopped.is_subset(&s.evaluated_stops)
                        && (!fold_block || read_the_fold)
                    {
                        return;
                    }
                }
                let records = (!stopped.is_empty()).then(|| g.sealed_staking_records());
                (
                    stake,
                    g.daemon().clone(),
                    g.pending_gate.clone(),
                    stopped,
                    records,
                )
            };

            // The claimants: the serving persona, and every stopped persona
            // that still has coins of its own to claim with — bonded (SV-Q5),
            // or exited with no drain sent (SL-D13, build condition 1).
            let mut claimants = BTreeSet::new();
            let mut persona_ids: BTreeMap<PSlot, PCanonicalId> = BTreeMap::new();
            match stake.active_persona().await {
                Ok(Some(identity)) => {
                    claimants.insert(identity.p_slot);
                    match stake.persona_canonical_id(identity.p_slot).await {
                        Ok(id) => {
                            persona_ids.insert(identity.p_slot, id);
                        }
                        Err(e) => {
                            return claim_fault(&state, &alarms, settled, Some(identity.p_slot), &e)
                        }
                    }
                }
                Ok(None) => {}
                Err(e) => return claim_fault(&state, &alarms, settled, None, &e),
            }
            match records {
                None | Some(Ok((None, _))) => {}
                Some(Ok((Some(pscan), pending))) => {
                    let live = live_bonded_personas(&pscan);
                    let read = stake.read_canonical_ids(&stopped).await;
                    if let Some((slot, error)) = read.unread.first() {
                        return claim_fault(&state, &alarms, settled, Some(*slot), error);
                    }
                    for (slot, id) in read.ids {
                        persona_ids.insert(slot, id);
                        if stopped_claimant(&live, &pscan, pending.as_ref(), slot, &id) {
                            claimants.insert(slot);
                        }
                    }
                }
                Some(Err(e)) => return claim_fault(&state, &alarms, settled, None, &e),
            }
            let due: Vec<PSlot> = {
                let s = state.lock().expect("claim leg state lock");
                if claimants.is_empty() {
                    // No claimant to sign as. Only a persona that stopped
                    // claiming with epochs still held has anything to sweep.
                    let sweep = s.held.keys().next().is_some();
                    drop(s);
                    if sweep {
                        evaluation_complete(&state, &alarms, settled, &claimants, &stopped);
                        note_fold_read(
                            &state,
                            &pending_gate,
                            &claimants,
                            &stopped,
                            settled,
                            connecting,
                        );
                    }
                    return;
                }
                claimants
                    .iter()
                    .filter(|slot| {
                        // A stopped persona is done only once it was found
                        // owed nothing in the epoch a release would connect
                        // in: a claim it sent while serving is not that
                        // finding, and one read earlier in this tip epoch
                        // was read before the fold.
                        s.completed.get(slot) != Some(&settled)
                            || (stopped.contains(&slot.index())
                                && pending_gate.no_claim_owed(**slot, connecting).is_none())
                    })
                    .copied()
                    .collect()
            };

            // §3: user work always wins. A raised foreground gauge means a
            // user-initiated pending-post is somewhere in its assemble→seal
            // span; yield the whole tick before spending any work. This
            // pre-assembly read is the cheap skip — the authoritative check
            // runs inside the dispatch seam's seal critical section
            // (`ForegroundHold`). Ordinary transfers are not part of this
            // gauge: they fund from the wallet ledger under `output_locks`,
            // a pool disjoint from the persona funding gindexes claims
            // reserve.
            if pending_gate.foreground_in_flight() {
                return;
            }
            if due.is_empty() {
                evaluation_complete(&state, &alarms, settled, &claimants, &stopped);
                note_fold_read(
                    &state,
                    &pending_gate,
                    &claimants,
                    &stopped,
                    settled,
                    connecting,
                );
                return;
            }

            // Asked once, and only if a persona still has to assemble. A claim
            // the book already holds is not a submission.
            let mut estimates = None;
            let claim_rpc = daemon.bounded(CLAIM_RPC_TIMEOUT);

            let mut every_one_completed = true;
            let mut fire_faulted = false;
            for p_slot in due {
                let stopped_persona = stopped.contains(&p_slot.index());
                let standing = persona_ids
                    .get(&p_slot)
                    .and_then(|id| pending_gate.offers.standing(RecordKind::Claim, id));
                let this_close = state
                    .lock()
                    .expect("claim leg state lock")
                    .sent_for
                    .get(&p_slot)
                    == Some(&settled);
                match claim_step(standing, this_close, stopped_persona) {
                    ClaimStep::Complete => {
                        tracing::info!(
                            p_slot = p_slot.index(),
                            "emission claim: the node admitted it"
                        );
                        claimant_complete(&state, &alarms, settled, p_slot, &[], Vec::new());
                        continue;
                    }
                    ClaimStep::Wait => {
                        every_one_completed = false;
                        continue;
                    }
                    ClaimStep::Assemble => {}
                }
                let estimates = match estimates {
                    Some(ready) => ready,
                    None => {
                        let ready = match daemon.get_fee_estimates().await {
                            Ok(ready) => ready,
                            Err(e) => {
                                return claim_fault(&state, &alarms, settled, None, &e.into())
                            }
                        };
                        estimates = Some(ready);
                        ready
                    }
                };
                let result = Engine::submit_emission_claim(
                    Arc::clone(&engine),
                    &claim_rpc,
                    p_slot,
                    estimates,
                    &super::super::bond_assembly::SpentRecordsDurablyPruned::arm1_watch_pruning_live(),
                )
                .await;
                let e = match result {
                    Ok(receipt) => {
                        tracing::info!(
                            p_slot = p_slot.index(),
                            claimed = ?receipt.claim.claimed_epochs,
                            total_reward = receipt.claim.total_reward,
                            verdict = ?receipt.submit,
                            "emission claim: {}",
                            match receipt.submit {
                                SubmitSuccess::Queued { .. } => "queued by the node",
                                SubmitSuccess::Broadcast { .. }
                                | SubmitSuccess::AlreadyInChain { .. } => "sent",
                            }
                        );
                        let claimed = &receipt.claim.claimed_epochs;
                        // The book's later reading is [`claim_step`]. This
                        // first answer is that decision on the submit itself.
                        if claim_completes(&receipt.submit, stopped_persona) {
                            claimant_complete(
                                &state,
                                &alarms,
                                settled,
                                p_slot,
                                claimed,
                                Vec::new(),
                            );
                        } else {
                            claim_on_its_way(&state, &alarms, settled, p_slot, claimed);
                            every_one_completed = false;
                        }
                        continue;
                    }
                    Err(e) => e,
                };
                match e.tick_outcome() {
                    // The evidence is of the chain state the claim read, in
                    // its own epoch, not of this fire's tip: the exit
                    // compares it with the epoch it would connect in
                    // (`STAKE_LIFECYCLE.md` §4, claims first).
                    ClaimTickOutcome::Idle { read_in } => {
                        pending_gate.record_no_claim_owed(p_slot, read_in);
                        claimant_complete(&state, &alarms, settled, p_slot, &[], Vec::new());
                    }
                    ClaimTickOutcome::Deferred { held, read_in } => {
                        tracing::debug!(
                            p_slot = p_slot.index(),
                            held = ?held,
                            "emission claim value-deferred: holding until the \
                             accumulated set exceeds its own fee (§4)"
                        );
                        // Not owed: a claim is sent only when its reward
                        // exceeds its fee, so an exit does not wait for this.
                        pending_gate.record_no_claim_owed(p_slot, read_in);
                        claimant_complete(&state, &alarms, settled, p_slot, &[], held);
                    }
                    ClaimTickOutcome::Yield => every_one_completed = false,
                    ClaimTickOutcome::Fault => {
                        every_one_completed = false;
                        if fire_faulted {
                            let _ = log_claim_fault(&state, Some(p_slot), &e);
                        } else {
                            claim_fault(&state, &alarms, settled, Some(p_slot), &e);
                        }
                        fire_faulted = true;
                    }
                }
            }
            if every_one_completed {
                evaluation_complete(&state, &alarms, settled, &claimants, &stopped);
                note_fold_read(
                    &state,
                    &pending_gate,
                    &claimants,
                    &stopped,
                    settled,
                    connecting,
                );
            }
        })
    }
}

#[cfg(test)]
#[path = "claim_tests.rs"]
mod claim_tests;
