// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Submit lifecycle driver — the §5.3 wallet-side actor that drives the
//! [`submit_watchdog`](super::submit_watchdog) decision kernel
//! (`docs/design/DAEMON_SUBMIT_VERDICT.md`).
//!
//! The kernel is pure: facts in, one decision out. This module is the
//! thin scheduler around those audited decisions — it projects the held
//! set from the ledger's F14 locks, overlays the in-memory probe state
//! the kernel doc anticipates (per-txid relay sight / wait-epoch
//! baseline), fetches daemon health, runs the escape ladder per held tx,
//! executes the rung-1 resubmit-same-bytes probe against the retained
//! bytes, applies the probe outcome (including the §2.6 confirmed-absent
//! release), and executes the F40 targeted re-scan with its R2
//! fruitless-rescan breaker.
//!
//! # Cadence is the engine cadence driver's (`ENGINE_CADENCE_DRIVER.md`)
//!
//! The driver exposes [`SubmitLifecycleDriver::tick`]; **scheduling is
//! owned by the engine cadence driver** ([`cadence`](super::cadence)
//! leg 1), which fires one tick per observed chain advance — the right
//! base, since the held projection and `synced_height` only move with
//! the chain. §5.3's original "scheduling is the embedding runtime's"
//! posture is overturned per the design doc §1: no embedder ever
//! scheduled the tick, and it sat with zero production callers. The
//! driver itself stays a plain struct with an `async fn`, testable
//! without timers.
//!
//! # State vs. handles: persistent overlays, per-tick host/daemon
//!
//! The driver owns the in-memory overlays the kernel doc anticipates
//! (see the struct docs) and **nothing else** — it is not coupled to the
//! wallet or the daemon by ownership. Each [`tick`](SubmitLifecycleDriver::tick)
//! borrows the wallet surface as a [`WatchdogHost`] trait object
//! (`&dyn WatchdogHost`) and the daemon as `&D`. This keeps the
//! persistent state decoupled from the transient
//! handles: the embedding [`Engine`](super::Engine) owns the pending-tx
//! engine and the daemon by value and lends both to the driver for the
//! duration of one tick, with no `Arc`-sharing of the wallet state.
//!
//! # Host indirection ([`WatchdogHost`])
//!
//! The driver reaches the ledger, the retained probe bytes, the rescan
//! queue, and the diagnostic sink through the object-safe
//! [`WatchdogHost`] trait rather than the six-parameter
//! [`LocalPendingTx`](super::local_pending_tx::LocalPendingTx) generic.
//! This makes the host contract an explicit, narrow surface — the driver
//! can only do to the wallet what `WatchdogHost` names. The daemon
//! surface [`DaemonEngine`] is *not* object-safe (its async methods are
//! `-> impl Future`), so the daemon is a per-tick monomorphic `&D`, not
//! a trait object.
//!
//! # What the kernel cannot represent (driver-level conditions)
//!
//! Two conditions live here, not in the kernel:
//!
//! - **Dispatched before this session.** The rung-1 probe re-offers the
//!   network-exposed bytes, saved on the send's journal row at dispatch
//!   (A19), so they survive a restart. Re-offering them on its own is
//!   the watchdog's to do only for a send this session dispatched; after
//!   a restart — perhaps to a different daemon — resending is the user's
//!   decision. So when the kernel calls for the probe on a send
//!   dispatched before this session, the probe rung becomes the
//!   operator-alarm rung
//!   ([`WatchdogAlarmReason::DispatchedBeforeThisSession`]) — preserving
//!   §2.6's "every exit is verdict, confirmation, or operator alarm." A
//!   held row with no bytes to re-offer alarms
//!   [`WatchdogAlarmReason::HeldBytesMissing`].
//! - **Retryable probe rejection.** The daemon can reject the resubmit
//!   with a *retryable* cause (stale root / reference too recent /
//!   reference not found). While the bytes may still be in their window
//!   they are neither admitted nor terminally dead. The kernel's
//!   [`ProbeOutcome`] has no retryable arm by construction, so the driver
//!   asks the cause (`RetryableRejectCause::held_probe`). A stale root
//!   stops the re-offer until the user resends and raises
//!   [`WatchdogAlarmReason::ReferenceStaleNeedsRebuild`]: the same bytes
//!   would only be refused again, and the probe does not rebuild them. A
//!   reference too recent, or one the daemon does not know yet, is a daemon
//!   behind the bytes: the same bytes can still be admitted once it catches
//!   up, so the watchdog keeps re-offering them and raises no alarm. A
//!   refusal ends nothing (Rick, 2026-12-07). A send ends when its end date
//!   is final on the wallet's own chain (`WalletLedger::end_final_sends`),
//!   and by then it is no longer held.

use std::collections::{HashMap, HashSet};

use shekyl_types::{BlockHash, BlockHeight, TxHash};

use super::diagnostics::{PendingTxDiagnostic, WatchdogAlarmReason, WatchdogProbeOutcome};
pub(crate) use super::dispatch_durability::ReleasePersistence;
use super::error::HeldProbe;
use super::ledger_owner::LedgerStopped;
use super::local_pending_tx::RescanRequest;
use super::submit_watchdog::{
    apply_probe_outcome, escape_ladder_step, AlarmReason, HeldSubmit, ProbeDisposition,
    ProbeOutcome, WatchdogConfig, WatchdogStep,
};
use super::traits::{DaemonEngine, DaemonHealth, TxSubmitOutcome};
use super::transaction_submitter::{classify_rejection, ClassifiedRejection};

/// One held send, read once for the user-facing list.
///
/// The session set and the alarm latch are copied, then the journal is
/// read. The two locks are not held together: a build holds the pending-tx
/// state lock across a ledger read, so taking the state lock under the
/// ledger lock can deadlock behind a waiting writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HeldSendFact {
    /// The send's canonical transaction id.
    pub tx_hash: TxHash,
    /// The wallet's synced height when the send left.
    pub sent_height: BlockHeight,
    /// The journal row still holds the signed bytes.
    pub has_bytes: bool,
    /// This session dispatched the send, or the user resent it.
    pub dispatched_this_session: bool,
    /// A stale refusal stopped the watchdog's resubmits of it this session,
    /// until the user resends it.
    pub resubmits_stopped: bool,
    /// The alarm the watchdog has latched for it this session.
    pub latched: Option<WatchdogAlarmReason>,
}

/// Whether the watchdog may re-offer a held send, and what the user is shown.
///
/// One order, shared by the probe and by [`HeldSends::list`](super::held_sends::HeldSends::list):
/// a row with no bytes asks for those bytes, even when the send is also
/// from an earlier session; an earlier-session row that has bytes asks the
/// user; a row whose resubmits a stale root stopped asks the user, whatever
/// alarm was latched before; a row this session owns is the watchdog's, and
/// the user sees it only once an alarm is latched. A daemon that has not
/// reached the reference raises no alarm, so the row stays off the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeldSendAttention {
    /// This session may re-offer the bytes.
    Automatic {
        /// The latched alarm, when the watchdog has raised one.
        latched: Option<WatchdogAlarmReason>,
    },
    /// The probe must not run. The user is asked.
    Ask(WatchdogAlarmReason),
}

/// Classify one held send. See [`HeldSendAttention`].
pub(crate) fn held_send_attention(
    has_bytes: bool,
    dispatched_this_session: bool,
    resubmits_stopped: bool,
    latched: Option<WatchdogAlarmReason>,
) -> HeldSendAttention {
    if !has_bytes {
        HeldSendAttention::Ask(WatchdogAlarmReason::HeldBytesMissing)
    } else if !dispatched_this_session {
        HeldSendAttention::Ask(WatchdogAlarmReason::DispatchedBeforeThisSession)
    } else if resubmits_stopped {
        HeldSendAttention::Ask(WatchdogAlarmReason::ReferenceStaleNeedsRebuild)
    } else {
        HeldSendAttention::Automatic { latched }
    }
}

/// The wallet-side operations the §5.3 watchdog driver performs, behind
/// an object-safe surface so the driver reaches the wallet through a
/// narrow, named contract (not the six-parameter
/// [`LocalPendingTx`](super::local_pending_tx::LocalPendingTx) generic).
///
/// Every method is a narrow, named capability: the driver can project
/// the held set, read / prune the saved probe bytes, ask whether a send
/// was dispatched this session, latch and release the per-send operator
/// alarm, drain the F40 rescan queue, read the ledger's sync position and
/// stored block hashes, release the confirmed-absent F14 locks, and emit
/// observability events — and nothing else. The production implementor
/// is `LocalPendingTx`; the contract is small enough to stub in tests.
/// A host answer that asks the ledger owner: [`LedgerStopped`] once the
/// wallet has closed. Boxed so the host stays object-safe.
pub(crate) type HostAnswer<'a, T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, LedgerStopped>> + Send + 'a>>;

pub(crate) trait WatchdogHost: Send + Sync {
    /// Project the current held-submit set from the ledger's F14 locks
    /// ([`submit_watchdog::held_submits`](super::submit_watchdog::held_submits)),
    /// one fresh entry per awaited txid (relay unread).
    fn held_submits(&self) -> HostAnswer<'_, Vec<HeldSubmit>>;

    /// The wallet's current synced chain height — the horizon reference
    /// and the fruitless-soundness guard's `synced_height`. `None` before
    /// the first block is scanned; a held send spends ledger outputs, so
    /// any held send implies a tip (I-1).
    fn synced_height(&self) -> HostAnswer<'_, Option<BlockHeight>>;

    /// The ledger's stored block hash at `height`, or `None` when the
    /// height is outside the retained range. Used by the F40 executor's
    /// cheap hash-compare (decision 1).
    fn block_hash_at(&self, height: BlockHeight) -> HostAnswer<'_, Option<BlockHash>>;

    /// The saved network-exposed bytes of the held send `tx_hash`, cloned
    /// for the resubmit-same-bytes probe (they live on its journal row,
    /// saved at dispatch). `None` when the row holds none.
    fn held_bytes_for(&self, tx_hash: &TxHash) -> HostAnswer<'_, Option<Vec<u8>>>;

    /// What the journal says about `tx_hash` when it is not in the held
    /// projection. The resend's answer for an id the projection does not
    /// hold: a send the end step released is not an unknown id.
    fn unheld_send(&self, tx_hash: &TxHash) -> HostAnswer<'_, super::held_sends::UnheldSend>;

    /// Stop the watchdog's resubmits of `tx_hash` until the user resends it
    /// (a stale refusal: the same bytes would be refused again). Returns
    /// `true` the first time, the edge on which the alarm is emitted. Cleared
    /// by [`Self::adopt_into_session`] and when the send leaves the held
    /// projection ([`Self::release_alarms`]).
    fn stop_resubmits(&self, tx_hash: TxHash) -> bool;

    /// Whether a stale refusal stopped the watchdog's resubmits of `tx_hash`
    /// ([`Self::stop_resubmits`]).
    fn resubmits_stopped(&self, tx_hash: &TxHash) -> bool;

    /// Drop the saved bytes of every send that has settled. The rule
    /// reads each row's state, never the held projection: a send awaiting
    /// its verdict is outside the projection and still needs its bytes.
    fn prune_settled_send_bytes(&self) -> HostAnswer<'_, ()>;

    /// Whether this session dispatched `tx_hash` (or the user resent it):
    /// only then may the watchdog re-offer its bytes on its own.
    fn dispatched_this_session(&self, tx_hash: &TxHash) -> bool;

    /// Latch the operator alarm for `tx_hash` with `reason`, returning
    /// `true` the first time (the edge trigger: one alarm per held send
    /// until it leaves the projection or the user resends it). The latch
    /// lives with the wallet, not the driver, so the held-sends read sees
    /// it and a resend clears it.
    fn latch_alarm(&self, tx_hash: TxHash, reason: WatchdogAlarmReason) -> bool;

    /// Clear the alarm latch, and the resubmit stop, of every send not in
    /// `live` (it left the held projection: confirmed, or released).
    fn release_alarms(&self, live: &HashSet<TxHash>);

    /// Clear the alarm latch of `tx_hash` (its wait ended by verdict).
    fn clear_alarm(&self, tx_hash: &TxHash);

    /// Drain the F40 targeted re-scan queue (decision 3), returning this
    /// tick's requests and leaving the queue empty.
    fn drain_rescan_queue(&self) -> Vec<RescanRequest>;

    /// Release the F14 awaiting-confirmation locks under every txid in
    /// `tx_hashes` (the §2.6 confirmed-absent leg) and save the release
    /// with it, in one step of the ledger owner. The release frees
    /// inputs a new send can select, so it reaches disk before anything
    /// else can act on it. A save that fails before the rename puts the
    /// locks back. A rename whose durability was not confirmed leaves the
    /// applied rows. **Release is not rebuild authorization.**
    fn release_awaiting_confirmation(
        &self,
        tx_hashes: &HashSet<TxHash>,
    ) -> HostAnswer<'_, ReleasePersistence>;

    /// Every held send, read once: the journal row, whether this session
    /// owns it, and the alarm latched for it. See [`HeldSendFact`].
    fn held_send_facts(&self) -> HostAnswer<'_, Vec<HeldSendFact>>;

    /// The user resent the held send `tx_hash`: this session owns it from
    /// here (the watchdog's rung 1 applies again), and its alarm and its
    /// resubmit stop clear.
    fn adopt_into_session(&self, tx_hash: TxHash);

    /// Emit one diagnostic event onto the wallet's sink (observability
    /// only; control flow never rides the sink).
    fn emit(&self, event: PendingTxDiagnostic);
}

/// The submit lifecycle driver: a thin, testable scheduler around the
/// [`submit_watchdog`](super::submit_watchdog) kernel and the F40 re-scan
/// executor.
///
/// Holds only the in-memory overlays the kernel doc anticipates; the
/// wallet surface and the daemon are borrowed per
/// [`tick`](Self::tick), not owned:
///
/// - `overlay`: per-txid [`HeldSubmit`] state carried across ticks — the
///   relay sight and the wait-epoch baseline the kernel
///   advances when a resubmit or an in-chain observation moves the
///   baseline. Fresh projections seed missing entries;
///   confirmed / released txids are reaped.
/// - The edge-trigger alarm latch is the host's
///   ([`WatchdogHost::latch_alarm`]): each held tx emits its **first**
///   alarm; subsequent ticks suppress re-emission (alarm-fatigue bound,
///   §5.3). Cleared when the tx leaves the held projection or the user
///   resends it.
/// - `rescan_targets`: the F40 targeted-re-scan verification state — one
///   entry per unverified `AlreadyInChain` claim, persisted across ticks
///   so the R2 breaker can count *consecutive* fruitless re-scans. Seeded
///   from the host's rescan queue; reaped when the tx leaves the held
///   projection (confirmation observed by refresh).
/// - `breaker_tripped`: the F40-R2 breaker edge-trigger latch, distinct
///   from the host's watchdog alarm latch so the two operator signals (watchdog vs. lying-daemon
///   confirmation) are independent. Emits `FruitlessRescanBreakerTripped`
///   once per trip.
pub(crate) struct SubmitLifecycleDriver {
    /// Watchdog tunables (horizon), derived from the block target.
    config: WatchdogConfig,
    /// Per-txid tracking overlaid across ticks (see struct docs).
    overlay: HashMap<TxHash, HeldSubmit>,
    /// F40 targeted-re-scan verification state (see struct docs).
    rescan_targets: HashMap<TxHash, RescanTarget>,
    /// F40-R2 breaker edge-trigger latch (see struct docs).
    breaker_tripped: HashSet<TxHash>,
}

/// One in-flight F40 targeted-re-scan verification, persisted across
/// ticks (`DAEMON_SUBMIT_VERDICT.md` §7.2, F40).
///
/// The daemon claimed this tx confirmed at `claimed_height` (an
/// already-scanned height, per the §2.5(b) enqueue guard). Each tick the
/// executor re-checks the daemon's block hash there against the ledger's;
/// a match with the spend still unobserved is one fruitless re-scan
/// (`consecutive_fruitless += 1`), and
/// [`FRUITLESS_RESCAN_BREAKER_THRESHOLD`] consecutive fruitless re-scans
/// trip the R2 breaker.
struct RescanTarget {
    /// Daemon-claimed confirming height (a release-path discriminant,
    /// never settlement truth). The fruitless-soundness guard re-checks
    /// `claimed_height ≤ current synced_height` at execution time.
    claimed_height: u64,
    /// Consecutive fruitless re-scans observed (reset semantics: a
    /// non-fruitless outcome leaves the counter untouched per decision 1;
    /// the target is reaped on confirmation, which resets it by removal).
    consecutive_fruitless: u32,
}

/// Consecutive fruitless targeted re-scans (the daemon claims
/// confirmation at an already-scanned height whose block matches ours but
/// lacks the spend) at which the F40-R2 breaker trips
/// (`DAEMON_SUBMIT_VERDICT.md` §7.2, F40-R2).
///
/// **Default rationale (rule 175).** The breaker bounds a lying daemon's
/// work-amplification and alerts the operator; it is not a one-off-race
/// detector. One fruitless re-scan can be a benign transient (the
/// executor observed the claim a tick before refresh cleared the lock);
/// two could still be slow refresh under load. Three *consecutive*
/// fruitless re-scans — each a full tick apart, each re-confirming the
/// block hash matches and the spend is still absent — is a daemon
/// persistently lying about confirmation, which no wallet action can
/// remedy (the lock stays placed; F40-R1 is structural). Safe-adjustment
/// bounds: at least 2 (a single transient must not trip), and small
/// enough that three persistent lies alert the operator. The ladder
/// still asks on each of those ticks; the breaker is the signal that
/// the confirmation claim is the lie.
const FRUITLESS_RESCAN_BREAKER_THRESHOLD: u32 = 3;

impl SubmitLifecycleDriver {
    /// Construct a driver at the production escape horizon
    /// ([`WatchdogConfig::production`], the dispatched proof's life in
    /// blocks, and the relay policy's lookback for a published
    /// transaction).
    pub(crate) fn new() -> Self {
        Self {
            config: WatchdogConfig::production(),
            overlay: HashMap::new(),
            rescan_targets: HashMap::new(),
            breaker_tripped: HashSet::new(),
        }
    }

    /// One driver cadence step (§5.3). Projects the held set once,
    /// reconciles the in-memory overlays, executes the F40 targeted
    /// re-scan verification (with the R2 breaker), then runs the escape
    /// ladder per held tx.
    ///
    /// `host` and `daemon` are borrowed for the tick only. No mutex
    /// guard is held across an `.await` — every host read is a discrete
    /// call — so the driver cannot deadlock the wallet state lock across
    /// a daemon round-trip. A ledger owner that has stopped (the wallet
    /// closed) ends the tick where it is.
    pub(crate) async fn tick<D: DaemonEngine>(&mut self, host: &dyn WatchdogHost, daemon: &D) {
        if self.tick_until_stopped(host, daemon).await.is_err() {
            tracing::debug!("the submit lifecycle tick ended: the ledger owner has stopped");
        }
    }

    async fn tick_until_stopped<D: DaemonEngine>(
        &mut self,
        host: &dyn WatchdogHost,
        daemon: &D,
    ) -> Result<(), LedgerStopped> {
        // Seed rescan targets from the host queue before reconciling, so
        // the just-enqueued targets survive the live-set prune (their
        // F14 locks are placed, so they are in the held projection).
        for request in host.drain_rescan_queue() {
            self.rescan_targets
                .entry(request.tx_hash)
                .or_insert(RescanTarget {
                    claimed_height: request.claimed_height,
                    consecutive_fruitless: 0,
                });
        }

        let projected = host.held_submits().await?;
        let live: HashSet<TxHash> = projected.iter().map(|h| h.tx_hash).collect();
        self.reconcile_overlays(host, &live, &projected).await?;

        self.execute_rescans(host, daemon).await?;
        self.run_escape_ladder(host, daemon).await
    }

    /// Fetch health once and step the escape ladder per held tx.
    async fn run_escape_ladder<D: DaemonEngine>(
        &mut self,
        host: &dyn WatchdogHost,
        daemon: &D,
    ) -> Result<(), LedgerStopped> {
        // Nothing awaiting → skip the health RPC entirely.
        if self.overlay.is_empty() {
            return Ok(());
        }

        // A failed health round-trip is not a verdict (§7.2): without
        // health facts the ladder cannot separate "tx stuck" from
        // "daemon behind / peerless", so make no decision this tick.
        let Ok(health) = daemon.get_health().await else {
            return Ok(());
        };
        // A rescan keeps dispatched sends while it clears the tip; the
        // ladder waits for the scan to place a block before it judges.
        let Some(synced) = host.synced_height().await?.map(BlockHeight::to_raw) else {
            return Ok(());
        };
        // Snapshot the entries so no overlay borrow is held across the
        // per-tx `.await`.
        let entries: Vec<HeldSubmit> = self.overlay.values().copied().collect();
        for held in entries {
            self.step_held(host, daemon, held, synced, health).await?;
        }
        Ok(())
    }

    /// Drop overlay / alarm / rescan state for txids that left the
    /// projection (confirmed via refresh, or released), prune the saved
    /// bytes of settled sends, and seed overlay entries for newly-held
    /// txids.
    ///
    /// `entry(..).or_insert(..)` preserves an existing overlay entry: a
    /// resubmit or an in-chain observation may have advanced its baseline
    /// past the F14 accept height the fresh projection carries, and that
    /// higher baseline is the live wait epoch. The recorded relay sight
    /// stays with it.
    ///
    /// Reaping the rescan target on projection-exit is the R2 breaker's
    /// success path: a tx that left the held set confirmed via refresh
    /// (`mark_spent` cleared the F14 lock), so the `AlreadyInChain` claim
    /// was truthful — the consecutive-fruitless streak resets by removal.
    async fn reconcile_overlays(
        &mut self,
        host: &dyn WatchdogHost,
        live: &HashSet<TxHash>,
        projected: &[HeldSubmit],
    ) -> Result<(), LedgerStopped> {
        self.overlay.retain(|tx, _| live.contains(tx));
        host.release_alarms(live);
        self.rescan_targets.retain(|tx, _| live.contains(tx));
        self.breaker_tripped.retain(|tx| live.contains(tx));
        host.prune_settled_send_bytes().await?;
        for h in projected {
            self.overlay.entry(h.tx_hash).or_insert(*h);
        }
        Ok(())
    }

    /// Execute the F40 targeted re-scan verification for every active
    /// target (`DAEMON_SUBMIT_VERDICT.md` §7.2, decision 1). All targets
    /// remaining after [`reconcile_overlays`](Self::reconcile_overlays)
    /// are held (spend unobserved); each is re-checked against the
    /// daemon's block hash at the claimed height.
    async fn execute_rescans<D: DaemonEngine>(
        &mut self,
        host: &dyn WatchdogHost,
        daemon: &D,
    ) -> Result<(), LedgerStopped> {
        if self.rescan_targets.is_empty() {
            return Ok(());
        }
        let Some(synced) = host.synced_height().await?.map(BlockHeight::to_raw) else {
            return Ok(());
        };
        // Snapshot keys so no `rescan_targets` borrow is held across the
        // per-target `.await`.
        let targets: Vec<(TxHash, u64)> = self
            .rescan_targets
            .iter()
            .map(|(tx, target)| (*tx, target.claimed_height))
            .collect();
        for (tx_hash, claimed_height) in targets {
            self.check_rescan_target(host, daemon, tx_hash, claimed_height, synced)
                .await?;
        }
        Ok(())
    }

    /// Verify one targeted re-scan (decision 1 + its fruitless-soundness
    /// refinement). Fruitless (block matches, spend absent) increments
    /// the consecutive counter and trips the R2 breaker at the threshold;
    /// every other outcome leaves the counter untouched.
    async fn check_rescan_target<D: DaemonEngine>(
        &mut self,
        host: &dyn WatchdogHost,
        daemon: &D,
        tx_hash: TxHash,
        claimed_height: u64,
        synced: u64,
    ) -> Result<(), LedgerStopped> {
        // Fruitless-soundness guard (decision 1 refinement), re-checked at
        // execution time: synced_height may have rewound below the claimed
        // height since enqueue (reorg). Above current synced the block is
        // not (or no longer) scanned, so "spend unobserved" is refresh lag,
        // not absence — re-route to the §2.6 path-1 wait (the escape ladder
        // owns liveness), never the fruitless counter.
        if claimed_height > synced {
            return Ok(());
        }

        // The ledger's stored hash at the claimed height. Absent (outside
        // the retained range) → the cheap hash-compare is impossible, so
        // the fruitless inference cannot be made soundly: defer (the
        // escape ladder still bounds liveness). Counter untouched.
        let Some(ledger_hash) = host
            .block_hash_at(BlockHeight::from_raw(claimed_height))
            .await?
        else {
            return Ok(());
        };

        // One block-header fetch — the entire per-lie cost cap (decision
        // 1). A claimed height that exceeds `usize` on this platform is
        // unrepresentable/unfetchable: defer, counter untouched.
        let Ok(height_usize) = usize::try_from(claimed_height) else {
            return Ok(());
        };
        // Transport ambiguity is not a verdict: retry next tick, counter
        // untouched.
        let Ok(daemon_hash) = daemon.get_block_hash(height_usize).await else {
            return Ok(());
        };

        if daemon_hash == ledger_hash {
            // Same block we scanned, spend still unobserved (the target
            // is held, guaranteed by reconcile) → the daemon lied about
            // this tx confirming there. One fruitless re-scan.
            self.record_fruitless(host, tx_hash);
        }
        // Divergence (daemon_hash != ledger_hash): a reorg replaced the
        // block at the claimed height. Defer to the refresh reorg-heal
        // machinery (parent-hash divergence at synced+1 rewinds and
        // re-scans); counter untouched (decision 1).
        Ok(())
    }

    /// Record one fruitless re-scan for `tx_hash` and trip the R2 breaker
    /// at [`FRUITLESS_RESCAN_BREAKER_THRESHOLD`] consecutive occurrences.
    ///
    /// The breaker trip is an operator alarm only: the F14 lock stays
    /// placed (F40-R1 is structural — no path here releases it), so the
    /// tx's outputs remain reserved and the operator adjudicates the
    /// lying daemon. Edge-triggered via `breaker_tripped` (emit once per
    /// trip), independent of the host's watchdog alarm latch.
    fn record_fruitless(&mut self, host: &dyn WatchdogHost, tx_hash: TxHash) {
        let attempts = {
            let target = self
                .rescan_targets
                .get_mut(&tx_hash)
                .expect("rescan target present: iterated from rescan_targets");
            target.consecutive_fruitless += 1;
            target.consecutive_fruitless
        };
        if attempts >= FRUITLESS_RESCAN_BREAKER_THRESHOLD && self.breaker_tripped.insert(tx_hash) {
            host.emit(PendingTxDiagnostic::FruitlessRescanBreakerTripped { tx_hash, attempts });
        }
    }

    /// Run the escape ladder for one held tx and act on the step.
    async fn step_held<D: DaemonEngine>(
        &mut self,
        host: &dyn WatchdogHost,
        daemon: &D,
        held: HeldSubmit,
        synced: u64,
        health: DaemonHealth,
    ) -> Result<(), LedgerStopped> {
        match escape_ladder_step(&held, synced, health, self.config) {
            WatchdogStep::Wait(_) => Ok(()),
            WatchdogStep::OperatorAlarm(reason) => {
                raise_alarm(host, held.tx_hash, project_alarm(reason));
                Ok(())
            }
            WatchdogStep::ProbeResubmitSameBytes => {
                self.probe(host, daemon, held, synced, health).await
            }
        }
    }

    /// Execute the rung-1 resubmit-same-bytes probe: re-offer the
    /// retained bytes to the daemon, project the verdict onto the
    /// kernel's presence facts, and apply the resulting disposition.
    async fn probe<D: DaemonEngine>(
        &mut self,
        host: &dyn WatchdogHost,
        daemon: &D,
        held: HeldSubmit,
        synced: u64,
        health: DaemonHealth,
    ) -> Result<(), LedgerStopped> {
        let bytes = host.held_bytes_for(&held.tx_hash).await?;
        match held_send_attention(
            bytes.is_some(),
            host.dispatched_this_session(&held.tx_hash),
            host.resubmits_stopped(&held.tx_hash),
            None,
        ) {
            // No bytes, dispatched before a restart, or refused stale:
            // re-offering is not this watchdog's to do (A19). The same order
            // the user-facing list uses.
            HeldSendAttention::Ask(reason) => {
                raise_alarm(host, held.tx_hash, reason);
                return Ok(());
            }
            HeldSendAttention::Automatic { .. } => {}
        }
        let bytes = bytes.expect("a held send the watchdog may probe holds its bytes");

        host.emit(PendingTxDiagnostic::WatchdogProbeDispatched {
            tx_hash: held.tx_hash,
            baseline_height: held.baseline_height,
        });

        let Ok(outcome) = daemon.submit_transaction(bytes).await else {
            // Transport ambiguity is not a verdict: retry next tick.
            host.emit(PendingTxDiagnostic::WatchdogProbeResolved {
                tx_hash: held.tx_hash,
                outcome: WatchdogProbeOutcome::TransportAmbiguous,
            });
            return Ok(());
        };

        let verdict = classify_probe(outcome);
        host.emit(PendingTxDiagnostic::WatchdogProbeResolved {
            tx_hash: held.tx_hash,
            outcome: probe_trace(&verdict),
        });

        if let ClassifiedProbe::Kernel(kernel_outcome) =
            settle_classified(host, held.tx_hash, verdict)
        {
            self.apply_kernel_outcome(host, held, kernel_outcome, synced, health)
                .await?;
        }
        Ok(())
    }

    /// Record a kernel [`ProbeOutcome`] and judge the sight it wrote.
    ///
    /// A probe the judgment asks for is the next chain advance, not a
    /// second round-trip in this tick. Only an operator alarm acts now.
    async fn apply_kernel_outcome(
        &mut self,
        host: &dyn WatchdogHost,
        held: HeldSubmit,
        outcome: ProbeOutcome,
        probe_height: u64,
        health: DaemonHealth,
    ) -> Result<(), LedgerStopped> {
        let RecordedVerdict::Continued(next) = self
            .record_verdict(host, held, outcome, probe_height)
            .await?
        else {
            return Ok(());
        };
        if let WatchdogStep::OperatorAlarm(reason) =
            escape_ladder_step(&next, probe_height, health, self.config)
        {
            raise_alarm(host, next.tx_hash, project_alarm(reason));
        }
        Ok(())
    }

    /// Write a probe outcome into the overlay, or release on a definite
    /// terminal verdict. Shared by the probe and by the user's resend, so
    /// the two cannot record different sights for one answer.
    async fn record_verdict(
        &mut self,
        host: &dyn WatchdogHost,
        held: HeldSubmit,
        outcome: ProbeOutcome,
        probe_height: u64,
    ) -> Result<RecordedVerdict, LedgerStopped> {
        Ok(match apply_probe_outcome(&held, outcome, probe_height) {
            ProbeDisposition::ReleaseConfirmedAbsent => {
                // §2.6 release path 2: the definite terminal verdict
                // proves the tx never confirmed; release the F14 locks.
                let released: HashSet<TxHash> = std::iter::once(held.tx_hash).collect();
                let persistence = host.release_awaiting_confirmation(&released).await?;
                if persistence.inputs_confirmed_free() {
                    self.overlay.remove(&held.tx_hash);
                    host.clear_alarm(&held.tx_hash);
                }
                RecordedVerdict::Released(persistence)
            }
            ProbeDisposition::Continue(next) => {
                self.overlay.insert(next.tx_hash, next);
                RecordedVerdict::Continued(next)
            }
        })
    }

    /// Record a verdict learned outside a tick — the user's resend.
    /// The sight lands in this overlay. The next tick judges it against
    /// the daemon's health; this call does not invent that health.
    ///
    /// # Errors
    ///
    /// [`LedgerStopped`]: the wallet closed before the verdict was
    /// recorded.
    pub(crate) async fn apply_reported_verdict(
        &mut self,
        host: &dyn WatchdogHost,
        held: HeldSubmit,
        outcome: TxSubmitOutcome,
    ) -> Result<ReportedVerdict, LedgerStopped> {
        // A rescan keeps dispatched sends while it clears the tip; until
        // the scan places a block there is no height to anchor the sight
        // at, so the resend's verdict is asked again later.
        let Some(synced) = host.synced_height().await?.map(BlockHeight::to_raw) else {
            return Ok(ReportedVerdict::Unrecorded);
        };
        Ok(
            match settle_classified(host, held.tx_hash, classify_probe(outcome)) {
                ClassifiedProbe::StaleRoot | ClassifiedProbe::NotYetServed => {
                    ReportedVerdict::Unrecorded
                }
                ClassifiedProbe::Kernel(kernel_outcome) => {
                    match self
                        .record_verdict(host, held, kernel_outcome, synced)
                        .await?
                    {
                        RecordedVerdict::Continued(_) => ReportedVerdict::Continued,
                        RecordedVerdict::Released(persistence) => {
                            ReportedVerdict::Released(persistence)
                        }
                    }
                }
            },
        )
    }
}

/// A verdict written into the driver.
enum RecordedVerdict {
    /// The sight is in the overlay. The ladder judges it.
    Continued(HeldSubmit),
    /// A terminal refusal released, or tried to release, the inputs.
    Released(ReleasePersistence),
}

/// A verdict the user's resend asked the driver to record.
pub(crate) enum ReportedVerdict {
    /// The sight is recorded. The ledger did not need a release.
    Continued,
    /// A terminal refusal. The persistence says whether the inputs are
    /// confirmed free.
    Released(ReleasePersistence),
    /// Nothing was recorded, and the send stays held: a retryable refusal,
    /// a queued offer whose verdict is pending, or any verdict while a
    /// rescan leaves no height to anchor it at. A stale root has stopped
    /// the watchdog's resubmits; otherwise the next tick asks again.
    Unrecorded,
}

/// What [`settle_classified`] did with a [`ProbeVerdict`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClassifiedProbe {
    /// A kernel fact. The caller records it.
    Kernel(ProbeOutcome),
    /// A stale root. Resubmits are stopped and the rebuild alarm is raised.
    StaleRoot,
    /// The daemon has not reached the reference, or has not judged the bytes
    /// yet. Nothing was stopped and no alarm was raised; the next tick
    /// offers the same bytes.
    NotYetServed,
}

/// Stop the watchdog's resubmits of `tx_hash` after a stale refusal and raise
/// the alarm (Rick, 2026-12-07: a daemon's stale verdict only stops
/// resubmits and raises the alarm). The stop, not the first-write latch,
/// carries the alarm's edge, so a send that was already latched for another
/// reason (overdue, published unmined) still reports the stale refusal, and
/// the user-facing list shows it ([`held_send_attention`]).
fn stop_resubmits(host: &dyn WatchdogHost, tx_hash: TxHash) {
    let reason = WatchdogAlarmReason::ReferenceStaleNeedsRebuild;
    host.latch_alarm(tx_hash, reason);
    if host.stop_resubmits(tx_hash) {
        host.emit(PendingTxDiagnostic::WatchdogAlarm { tx_hash, reason });
    }
}

/// Emit a watchdog alarm for `tx_hash`, edge-triggered on the host's latch:
/// the first alarm for a held tx fires; subsequent ticks suppress
/// re-emission (alarm-fatigue bound, §5.3). The latch clears when the tx
/// leaves the held projection
/// ([`SubmitLifecycleDriver::reconcile_overlays`]) or the user resends it.
fn raise_alarm(host: &dyn WatchdogHost, tx_hash: TxHash, reason: WatchdogAlarmReason) {
    if host.latch_alarm(tx_hash, reason) {
        host.emit(PendingTxDiagnostic::WatchdogAlarm { tx_hash, reason });
    }
}

/// The daemon-verdict classification the driver acts on: either a fact
/// the kernel can branch (`Kernel`), or one of the two retryable-rejection
/// conditions the kernel cannot represent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProbeVerdict {
    Kernel(ProbeOutcome),
    /// A stale root: the bytes' reference left the daemon's chain. Only a
    /// rebuild against a fresh reference can be admitted.
    ReferenceStale,
    /// A reference too recent, or unknown, to this daemon: it has not
    /// caught up to the bytes. The same bytes can be admitted once it does.
    ReferenceNotYetServed,
    /// The daemon holds the bytes and has not judged them yet (`queued`).
    NotYetJudged,
    /// The daemon had no room to queue the bytes (`bound.queued`).
    NotTaken,
}

/// Project the daemon [`TxSubmitOutcome`] onto the kernel's presence
/// facts, splitting off the retryable-rejection arm the kernel has no
/// representation for.
fn classify_probe(outcome: TxSubmitOutcome) -> ProbeVerdict {
    match outcome {
        TxSubmitOutcome::Submitted { .. } => {
            ProbeVerdict::Kernel(ProbeOutcome::ReofferedAfterAbsence)
        }
        TxSubmitOutcome::AlreadyInPool { relay, .. } => {
            ProbeVerdict::Kernel(ProbeOutcome::InPool(relay))
        }
        TxSubmitOutcome::AlreadyInChain { .. } => {
            ProbeVerdict::Kernel(ProbeOutcome::ConfirmedInChain)
        }
        // The daemon holds the bytes and has not judged them: as a daemon
        // that has not reached the reference, it is offered them again on
        // the next tick, with no sight change and no alarm.
        TxSubmitOutcome::Queued { .. } => ProbeVerdict::NotYetJudged,
        // It has no room to hold them yet: the same answer, for the same
        // reason.
        TxSubmitOutcome::NotTaken { .. } => ProbeVerdict::NotTaken,
        // One map from the daemon's cause. A retryable cause answers the probe.
        TxSubmitOutcome::Rejected { cause, .. } => match classify_rejection(&cause) {
            ClassifiedRejection::Terminal(_) => {
                ProbeVerdict::Kernel(ProbeOutcome::RejectedTerminal)
            }
            ClassifiedRejection::Retryable(cause) => match cause.held_probe() {
                HeldProbe::StopResubmits => ProbeVerdict::ReferenceStale,
                HeldProbe::OfferAgain => ProbeVerdict::ReferenceNotYetServed,
            },
        },
    }
}

/// Apply a classified probe's retryable side effects. A refusal never ends
/// a send: the merge's end step does, and a send it has ended is not held.
/// A stale root stops the resubmits and asks the user. A daemon that has
/// not reached the reference is offered the same bytes again, with no alarm.
fn settle_classified(
    host: &dyn WatchdogHost,
    tx_hash: TxHash,
    verdict: ProbeVerdict,
) -> ClassifiedProbe {
    match verdict {
        ProbeVerdict::ReferenceStale => {
            stop_resubmits(host, tx_hash);
            ClassifiedProbe::StaleRoot
        }
        ProbeVerdict::ReferenceNotYetServed
        | ProbeVerdict::NotYetJudged
        | ProbeVerdict::NotTaken => ClassifiedProbe::NotYetServed,
        ProbeVerdict::Kernel(outcome) => ClassifiedProbe::Kernel(outcome),
    }
}

/// Project one classified probe onto the observability trace
/// (`WatchdogProbeResolved`). The classification is [`classify_probe`];
/// this function does not classify again.
fn probe_trace(verdict: &ProbeVerdict) -> WatchdogProbeOutcome {
    match verdict {
        ProbeVerdict::Kernel(ProbeOutcome::ReofferedAfterAbsence) => {
            WatchdogProbeOutcome::ReofferedAfterAbsence
        }
        ProbeVerdict::Kernel(ProbeOutcome::InPool(relay)) => WatchdogProbeOutcome::InPool(*relay),
        ProbeVerdict::Kernel(ProbeOutcome::ConfirmedInChain) => {
            WatchdogProbeOutcome::ConfirmedInChain
        }
        ProbeVerdict::Kernel(ProbeOutcome::RejectedTerminal) => {
            WatchdogProbeOutcome::RejectedTerminal
        }
        ProbeVerdict::ReferenceStale | ProbeVerdict::ReferenceNotYetServed => {
            WatchdogProbeOutcome::RejectedRetryable
        }
        ProbeVerdict::NotYetJudged => WatchdogProbeOutcome::Queued,
        ProbeVerdict::NotTaken => WatchdogProbeOutcome::NotTaken,
    }
}

/// Project the kernel [`AlarmReason`] onto the diagnostic
/// [`WatchdogAlarmReason`].
fn project_alarm(reason: AlarmReason) -> WatchdogAlarmReason {
    match reason {
        AlarmReason::HeldOverdue => WatchdogAlarmReason::HeldOverdue,
        AlarmReason::OriginUntracked => WatchdogAlarmReason::OriginUntracked,
        AlarmReason::PublishedUnmined => WatchdogAlarmReason::PublishedUnmined,
        AlarmReason::DaemonPeerless => WatchdogAlarmReason::DaemonPeerless,
        AlarmReason::DaemonOffline => WatchdogAlarmReason::DaemonOffline,
    }
}

#[cfg(test)]
#[path = "submit_lifecycle_tests.rs"]
mod tests;
