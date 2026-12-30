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
//! **The last passes first** (ruled 2026-12-23). Consensus reads the
//! cooldown from recorded passes, and a pass is recorded up to `W₂` blocks
//! after its draw. A `Release` sent before then can connect, and the pass it
//! outran settles nothing. So the leg records the node's tip once a stopped
//! persona's host has stopped answering reads, beside the stop, and the exit
//! waits `L + W₂` blocks past it
//! (`shekyl_archival_retention::last_passes_recorded`, in
//! `ReleaseRecordState::ensure_exit_ready`). From there the cooldown counts
//! every pass the persona earned.
//!
//! **Claims first** (`MARKET_STAKE_ENTRY.md` SL-D13, build condition 1;
//! `STAKE_LIFECYCLE.md` §4). The claim, the exit and the drain spend the same
//! two coins, so each step waits for the claims the persona is owed. The
//! cooldown is the slash grace plus one epoch, so the first block a `Release`
//! can connect in is the block right after the fold that makes the persona's
//! last served epoch claimable, and with the wait above that epoch is the
//! last one it earned in. What this leg waits for is the epoch-claim leg's
//! finding that nothing is owed ([`NoClaimOwed`]), not only for a claim
//! already sent: a claim the node refused is owed again. The finding carries
//! the epoch of the chain state it read, and the exit takes it only when that
//! epoch is the one the exit would connect in or later
//! (`ReleaseNotReady::ClaimsReadInAnEarlierEpoch`): read earlier, it was read
//! before that fold. After the exit the order holds once more, for a wallet
//! whose claim could not be sent before it.
//!
//! **A fully slashed persona** (`MARKET_STAKE_ENTRY.md` SL-D13, "A fully
//! slashed persona exits with no release") has no release: its record's
//! bonded total is zero, and consensus refuses a release of nothing. The
//! node's record is read at a named block, so the leg keeps the earliest such
//! block still in the wallet's chain, and waits until it is the wallet's
//! reorg depth deep (`max_reorg_depth`, as the session set it). Then the
//! slash is final: the leg saves the finding in the pending block
//! ([`SlashedExit`]), and from there the persona is one that has exited. Its
//! claims come first as for any exit, and its drain spends its two coins
//! under a [`NoExitOwed::for_slashed`] witness. A reorg that replaces the
//! block before that depth drops the sighting, and a bond it brings back is
//! released as usual.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::time::Duration;

use shekyl_engine_file::WalletFile;
use shekyl_engine_state::pscan_state::PScanState;
use shekyl_engine_state::{PendingPostBlock, SlashedExit};
use shekyl_operator_alarm::WatchedRows;
use shekyl_types::{BlockCount, BlockHeight, ChainCount, PCanonicalId};

use super::super::backing_set::PersonaPairError;
use super::super::bond_assembly::{BondAssemblyError, SpentRecordsDurablyPruned};
use super::super::daemon::synced_chain_facts::ChainAnchor;
use super::super::drain_dispatch::DrainRequestError;
use super::super::drain_orchestrator::NoExitOwed;
use super::super::error::{AmbiguousErrorKind, TerminalErrorKind};
use super::super::fee_snapshot::map_daemon_engine_fee_error;
use super::super::p_lane_fee::p_lane_estimates;
use super::super::pending_post_gate::NoClaimOwed;
use super::super::pscan::block_source::daemon_claimed_tip;
use super::super::refresh::LedgerSnapshot;
use super::super::release_dispatch::ReleaseRequestError;
use super::super::signer::EngineSignerKind;
use super::super::stake_engine::serving::lane::ServingLane;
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
    /// that holds the persona's coins, a pair not yet mature, a sealed exit, a syncing daemon, a race with another record, a user
    /// operation in flight, the persona's last passes still able to be
    /// recorded, or its claims read in an earlier epoch than the exit's.
    NextAdvance,
    /// A fault: a refusal no wait lifts by itself. Logged, and tried again on
    /// the next advance.
    Fault,
    /// The release is not sent again this session: no block lifts the
    /// refusal. The persona's join registered other outputs than the seed
    /// gives (the record's, the wallet's own sighting, or the node's CEN-J38
    /// rejection of what was sent). Logged at warn once. The next open checks
    /// again: a node's refusal is no chain fact, so a wallet that changes
    /// node is not held to one node's word.
    Ended,
}

/// The consensus row that refuses a release whose outputs do not hash to
/// its record's (`REGISTERED_EXIT_OUTPUTS.md` REO-D3). The census names it;
/// the wallet does not link the rules crate, so the name is held equal to
/// `shekyl_chain_rules::CenRow::J38` by `release_tests`.
pub(super) const RELEASE_OUTPUTS_ROW: &str = "CEN-J38";

/// When a refusal lifts, read off the seam's own arms.
fn next_look(err: &ReleaseRequestError) -> NextLook {
    match err {
        ReleaseRequestError::Stake(StakeEngineError::ReleaseNotReady(
            ReleaseNotReady::PaysUnregisteredOutputs | ReleaseNotReady::JoinRegisteredOtherOutputs,
        ))
        | ReleaseRequestError::NoExpectedExitOutputs => NextLook::Ended,
        ReleaseRequestError::Submit(BroadcastSubmitError::Submit(
            SubmitterError::RejectedTerminal {
                kind: TerminalErrorKind::ConsensusRule { row },
            },
        )) if row.as_str() == RELEASE_OUTPUTS_ROW => NextLook::Ended,
        ReleaseRequestError::Stake(StakeEngineError::ReleaseNotReady(
            ReleaseNotReady::CooldownNotElapsed { .. },
        )) => NextLook::NextClose,
        // The wait for the persona's last passes is counted in blocks from
        // the tip its serving ended at, and that tip is read on an advance.
        ReleaseRequestError::Stake(
            StakeEngineError::ReleaseNotReady(
                ReleaseNotReady::ServingEndNotRecorded
                | ReleaseNotReady::LastPassesInFlight { .. }
                // The claims were read in an earlier epoch: the claim leg
                // reads the chain again on the next advance.
                | ReleaseNotReady::ClaimsReadInAnEarlierEpoch { .. },
            )
            | StakeEngineError::Assembly(
                BondAssemblyError::ReferenceResyncing { .. }
                | BondAssemblyError::OutputNotYetRegistered { .. },
            )
            // The persona changed while its exit was proved (the stake
            // engine ended the round): the next advance reads it again.
            | StakeEngineError::RoundEnded { .. },
        )
        | ReleaseRequestError::Pair(
            PersonaPairError::InFlight | PersonaPairError::NotYetProvable { .. },
        )
        | ReleaseRequestError::DaemonSyncing
        | ReleaseRequestError::ReleasePending
        | ReleaseRequestError::BondPostPending
        | ReleaseRequestError::InputRaced
        | ReleaseRequestError::ForegroundHold
        // The slash's depth grows with every block.
        | ReleaseRequestError::FullySlashed { .. } => NextLook::NextAdvance,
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
        // The persona changed while its drain was proved (the stake engine
        // ended the round): the next advance reads it again.
        | DrainRequestError::Stake(StakeEngineError::RoundEnded { .. })
        | DrainRequestError::Drain(
            O::ReferenceUnanchorable { .. }
            | O::Stake(StakeEngineError::RoundEnded { .. })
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

/// Where a fully slashed persona's slash stands in the wallet's own chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SlashDepth {
    /// The block the zero record was read at is in the wallet's chain with
    /// `max_reorg_depth` blocks or more on top of it: no reorg the wallet
    /// tolerates can bring the bond back.
    Final,
    /// Not that deep yet, or the wallet has not reached the block.
    Waiting,
    /// The wallet's chain holds another block at that height: a reorg
    /// replaced the block the zero was read at, so the reading is void.
    Replaced,
}

/// How deep `seen`, the block a zero bond record was read at, sits in the
/// wallet's chain, against `depth`, the session's `max_reorg_depth`.
///
/// The wallet's chain is its ledger: the tip it has ingested and the hashes
/// of its reorg window. A block below that window is older than any reorg the
/// wallet follows, so it counts as final once it is `depth` deep; a block the
/// window should hold and does not is a wait, never a finding.
fn slash_depth(seen: ChainAnchor, ledger: &LedgerSnapshot, depth: BlockCount) -> SlashDepth {
    let Some(tip) = ledger.synced_height else {
        return SlashDepth::Waiting;
    };
    let deep = tip
        .to_raw()
        .checked_sub(seen.height.to_raw())
        .is_some_and(|above| above >= depth.to_raw());
    match ledger.block_hash_at(seen.height) {
        Some(hash) if hash != seen.hash => SlashDepth::Replaced,
        Some(_) if deep => SlashDepth::Final,
        Some(_) => SlashDepth::Waiting,
        None => {
            let below_window = ledger
                .reorg_blocks
                .blocks
                .first()
                .is_some_and(|(lowest, _)| seen.height < *lowest);
            if deep && below_window {
                SlashDepth::Final
            } else {
                SlashDepth::Waiting
            }
        }
    }
}

/// Keep the earliest zero reading of `slot`'s record that the wallet's chain
/// still holds, given `at`, this fire's reading, and say where it stands. A
/// replaced reading gives way to this fire's, and a reading the wallet's chain
/// does not hold either, read by a node on another branch, is not kept. The
/// reading stays until the finding is saved.
fn judge_slash(
    sightings: &mut BTreeMap<PSlot, ChainAnchor>,
    slot: PSlot,
    at: ChainAnchor,
    ledger: &LedgerSnapshot,
    depth: BlockCount,
) -> SlashDepth {
    let seen = *sightings.entry(slot).or_insert(at);
    let mut verdict = slash_depth(seen, ledger, depth);
    if verdict == SlashDepth::Replaced && seen != at {
        sightings.insert(slot, at);
        verdict = slash_depth(at, ledger, depth);
    }
    if verdict == SlashDepth::Replaced {
        sightings.remove(&slot);
    }
    verdict
}

/// Whether `id` has left: its `Release` is confirmed in the sealed scan, or
/// its whole bond was found slashed at the wallet's reorg depth.
fn has_exited(pscan: &PScanState, pending: Option<&PendingPostBlock>, id: &PCanonicalId) -> bool {
    pscan.pending_releases().contains_key(id) || pending.is_some_and(|p| p.has_slashed_exit_for(id))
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
        if live.contains(id) && !has_exited(pscan, pending, id) {
            if sealing.contains(id) {
                out.sealed += 1;
            } else {
                out.owed.push(slot);
            }
            continue;
        }
        if !exited_with_coins(pscan, pending, slot, id) {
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

/// Whether the persona at `slot` has exited, by its release or a final full
/// slash, and still holds coins of its own.
fn exited_with_coins(
    pscan: &PScanState,
    pending: Option<&PendingPostBlock>,
    slot: PSlot,
    id: &PCanonicalId,
) -> bool {
    has_exited(pscan, pending, id) && pscan.own_coins(slot).next().is_some()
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
    exited_with_coins(pscan, pending, slot, id)
        && !pending.is_some_and(|p| p.has_live_drain_for(id))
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

/// The stopped slots in `ends` whose serving has ended and whose tip is not
/// recorded yet: no tip, and the persona's host proven down
/// ([`ServingLane::wait_down`]).
///
/// The host is the only thing that asks the stake actor to sign a receipt, so
/// a host that is down signs no further pass. A host still up, or one whose
/// shutdown could not be proven, is not an ended serving: its tip is read on
/// a later fire, or at the next open, where a stopped persona never serves.
async fn serving_ended_unrecorded(
    lane: &ServingLane,
    ends: &BTreeMap<u32, Option<BlockHeight>>,
) -> Vec<PSlot> {
    let mut ended = Vec::new();
    for (&raw, end) in ends {
        let slot = PSlot::from_raw(raw);
        if end.is_none() && lane.wait_down(slot, Duration::ZERO).await {
            ended.push(slot);
        }
    }
    ended
}

/// Save, beside each stop that lacks one, the tip its persona's serving ended
/// at (ruled 2026-12-23; `StakingBlock::stopped_slots`).
///
/// The order is the contract: the host is seen down **first**, and the node's
/// tip is read **after**. So the tip is at or above every tip the host gated a
/// signature on, and the exit's wait of `L + W₂` blocks past it covers every
/// pass the persona signed (`shekyl_archival_retention::late_pass_reach`).
/// The tip is the node's own claim of a synchronized chain
/// ([`daemon_claimed_tip`], `R-B`): a node still catching up gives no reading,
/// and the next fire asks again. A reading taken later than it could have
/// been only lengthens the wait.
async fn record_serving_ends<L: LedgerEngine, D: DaemonEngine>(
    ledger: &L,
    lane: &ServingLane,
    daemon: &D,
    ends: &BTreeMap<u32, Option<BlockHeight>>,
) {
    let ended = serving_ended_unrecorded(lane, ends).await;
    if ended.is_empty() {
        return;
    }
    let tip = match daemon_claimed_tip(daemon).await {
        Ok(count) => count.tip(),
        Err(e) => {
            tracing::debug!(error = %e, "stopped-release leg: the node gave no tip to end the persona's serving at");
            return;
        }
    };
    // A chain with no block has no tip, and no pass to wait for either; the
    // next advance reads one.
    let Some(tip) = tip else {
        return;
    };
    for slot in ended {
        match ledger.record_serving_end(slot, tip).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                tracing::warn!(p_slot = slot.index(), error = %e, "stopped-release leg: the tip the stopped persona's serving ended at was not saved");
            }
            // A closing wallet records nothing more.
            Err(_) => return,
        }
    }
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
    /// For each stopped persona whose record read zero, the earliest block
    /// it was read at that the wallet's chain still holds: the slash is at
    /// least that deep. Session-scoped: a reopened wallet reads it again and
    /// waits the depth from there.
    sightings: BTreeMap<PSlot, ChainAnchor>,
    /// The stopped personas whose release ended this session
    /// ([`NextLook::Ended`]): no block lifts the refusal, so the leg sends
    /// nothing more for them. Session-scoped: a reopened wallet checks
    /// again.
    ended: BTreeSet<PSlot>,
}

/// Posts the exit of every persona the user stopped, once consensus admits
/// it, and returns its funds once the exit is observed.
///
/// Fire shape, in order:
///
/// 1. **Staker, and a stop saved:** a wallet with no stopped slot does no
///    work and reads nothing sealed.
/// 2. **User work always wins (§3):** a raised foreground gauge yields the
///    fire. The seam's seal checks the gauge again under the pending write
///    lock ([`ReleaseRequestError::ForegroundHold`]).
/// 3. **When each stopped persona's serving ended:** a stop with no tip yet,
///    whose host is down, has the node's tip read and saved beside it
///    ([`record_serving_ends`]). Before the quiet check, since the exit's
///    last wait is measured from that tip and a later reading is a longer
///    wait.
/// 4. **Quiet until the next close** when the last fire found only waits a
///    close lifts and the stops are unchanged.
/// 5. **Candidates:** stopped slots whose persona is still bonded and has no
///    exit sealed (one live exit per persona; the outcome leg settles a
///    sealed one).
/// 6. **Claims first:** a persona the epoch-claim leg has not found owed
///    nothing since the last close waits, whether for its exit or its drain
///    (module docs).
/// 7. **Dispatch** through [`Engine::submit_release`] for each, lowest slot
///    first. Its readiness check holds the exit until the persona's last
///    passes are recorded (module docs, "The last passes first").
/// 8. **A fully slashed persona** is refused its exit with the block its zero
///    record was read at. Once that block is the wallet's reorg depth deep in
///    its chain, the finding is saved ([`SlashedExit`]); a reorg that
///    replaces it first voids the reading (module docs).
/// 9. **Return the funds:** a stopped persona whose exit is observed or whose
///    full slash is saved, whose pool still holds coins of its own and which
///    has no drain sealed has them sent to the principal through
///    [`Engine::submit_drain`] under a [`NoExitOwed::for_released`] or
///    [`NoExitOwed::for_slashed`] witness. The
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

    fn fire(&mut self, count: ChainCount) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        let weak = Weak::clone(&self.engine);
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            // The epoch of the next block on this chain: the one a claim
            // source reports as settled, and the one a release built now
            // connects in (`connecting_epoch`, defined once).
            let settled = shekyl_archival_retention::connecting_epoch(count).to_raw();
            let Some(engine) = weak.upgrade() else {
                return;
            };
            let (stake, daemon, pending_gate, ends, records, ledger, lane) = {
                let g = engine.read().await;
                let Some(stake) = g.stake_handle() else {
                    return;
                };
                // A closing wallet releases nothing more.
                let Ok(ends) = g.ledger.serving_ends().await else {
                    return;
                };
                if ends.is_empty() {
                    return;
                }
                (
                    stake,
                    g.daemon().clone(),
                    g.pending_gate.clone(),
                    ends,
                    g.sealed_staking_records(),
                    g.ledger.clone(),
                    g.open_slots.serving.clone(),
                )
            };
            if pending_gate.foreground_in_flight() {
                return;
            }
            record_serving_ends(&ledger, &lane, &daemon, &ends).await;
            let stopped: BTreeSet<u32> = ends.keys().copied().collect();
            let quiet = state
                .lock()
                .expect("release leg state lock")
                .quiet
                .as_ref()
                .is_some_and(|(epoch, set)| *epoch >= settled && *set == stopped);
            if quiet {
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
                if state
                    .lock()
                    .expect("release leg state lock")
                    .ended
                    .contains(&slot)
                {
                    continue;
                }
                let Some(claims) = claims_settled(slot) else {
                    only_close_waits = false;
                    continue;
                };
                let result =
                    Engine::submit_release(Arc::clone(&engine), &release_rpc, claims, &witness)
                        .await;
                if let Err(ReleaseRequestError::FullySlashed { at }) = &result {
                    only_close_waits = false;
                    let Some(&id) = read.ids.get(&slot) else {
                        continue;
                    };
                    note_if_final(&engine, &state, slot, id, *at).await;
                    continue;
                }
                // Any other outcome keeps the zero reading: a fault such as an
                // unreachable node says nothing of the slash, and a zero the
                // wallet's chain still holds stays true, since nothing raises
                // a zero bond again (a reinstatement moves no money and needs
                // holdings at the floor; re-entry is a new persona,
                // `verify_reinstate_bond_post`). Only a replaced block voids
                // it (`judge_slash`), or the exit being sent.
                let err = match result {
                    Ok(receipt) => {
                        let mut s = state.lock().expect("release leg state lock");
                        s.warned.remove(&slot);
                        s.sightings.remove(&slot);
                        drop(s);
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
                let look = judge_exit_refusal(&state, slot, &err);
                if look == NextLook::Ended {
                    continue;
                }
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
                            let slashed = pending
                                .as_ref()
                                .is_some_and(|p| p.has_slashed_exit_for(&id));
                            let owed = match pending.as_ref() {
                                Some(p) if slashed => NoExitOwed::for_slashed(p, id, claims),
                                _ => NoExitOwed::for_released(&pscan, id, claims),
                            };
                            let Some(exited) = owed else {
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

/// Judge a fully slashed persona's zero reading against the wallet's chain,
/// and save the finding once the slash is final. A save that fails is logged,
/// and the reading is judged again on the next advance.
async fn note_if_final<S, D, L, E, R, P>(
    engine: &tokio::sync::RwLock<Engine<S, D, L, E, R, P, WalletFile>>,
    state: &std::sync::Mutex<ReleaseLegState>,
    slot: PSlot,
    persona: PCanonicalId,
    at: ChainAnchor,
) where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    Engine<S, D, L, E, R, P, WalletFile>: Send + Sync + 'static,
{
    let (ledger, depth, store) = {
        let g = engine.read().await;
        (
            g.ledger.clone(),
            g.file().effective_max_reorg_depth(),
            g.pending_store(),
        )
    };
    // A closing wallet keeps the reading; the next session judges it again.
    let Ok(ledger) = ledger.snapshot().await else {
        return;
    };
    let verdict = judge_slash(
        &mut state.lock().expect("release leg state lock").sightings,
        slot,
        at,
        &ledger,
        depth,
    );
    match verdict {
        SlashDepth::Waiting => tracing::debug!(
            p_slot = slot.index(),
            "stopped-release leg: the persona's bond was slashed to zero; its exit waits for the slash's depth"
        ),
        SlashDepth::Replaced => tracing::debug!(
            p_slot = slot.index(),
            "stopped-release leg: a reorg replaced the block the slash was read at; read again"
        ),
        SlashDepth::Final => {
            let noted_at = ledger.synced_height.unwrap_or(at.height);
            let exit = SlashedExit {
                p_slot: slot,
                persona,
                noted_at,
            };
            match store.mutate(|block| (block.note_slashed_exit(exit), ())).await {
                Ok(()) => {
                    state
                        .lock()
                        .expect("release leg state lock")
                        .sightings
                        .remove(&slot);
                    tracing::info!(
                        p_slot = slot.index(),
                        "staking: the stopped persona's whole bond was slashed; its two coins go back to this wallet with no release"
                    );
                }
                // The reading is kept, and judged again on the next advance.
                Err(e) => tracing::warn!(p_slot = slot.index(), error = %e, "stopped-release leg: the slashed persona's exit could not be saved"),
            }
        }
    }
}

/// Log a fault at warn the first time a slot is refused with this wording, and
/// at debug while it repeats.
/// When `slot`'s refused exit is looked at again ([`next_look`]). A refusal
/// no block lifts ends the release for the session: the slot joins
/// [`ReleaseLegState::ended`], which the leg skips, and the refusal is logged
/// at warn once.
fn judge_exit_refusal(
    state: &std::sync::Mutex<ReleaseLegState>,
    slot: PSlot,
    err: &ReleaseRequestError,
) -> NextLook {
    let look = next_look(err);
    if look == NextLook::Ended {
        state
            .lock()
            .expect("release leg state lock")
            .ended
            .insert(slot);
        tracing::warn!(
            p_slot = slot.index(),
            error = %err,
            "staking: a stopped persona's release is not sent again this session"
        );
    }
    look
}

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
