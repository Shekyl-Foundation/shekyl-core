// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The engine cadence driver (`docs/design/ENGINE_CADENCE_DRIVER.md`).
//!
//! One engine-owned loop that schedules the wallet's non-interactive
//! maintenance legs — the entry points that were built with no scheduler
//! (submit lifecycle, serving liveness, per-epoch claim), and the stopped
//! persona's exit. The design doc §1
//! records why this overturns the prior "cadence is the embedding
//! runtime's" policy: none of these legs
//! is interactive, all of them fail silently when unstarted, and the
//! embedder-called-tick shape already produced exactly that failure once.
//!
//! Legs live in sibling modules ([`submit`], [`serving`], [`claim`],
//! [`release`]); this file is the scheduler — trait, loop, watchdog, handle,
//! registry.
//!
//! # Tick architecture (§2)
//!
//! Two clocks. The loop polls the daemon tip on a fixed wall-clock
//! interval but **fires legs only when the observed tip height
//! advanced** — firing against a known-stale view is the failure the
//! chain-progress base exists to prevent (an eclipsed staker
//! auto-claiming against an attacker's chain view is the named hazard).
//! Because a chain-progress tick goes silent when the chain does, the
//! loop carries a wall-clock watchdog *on the tick*: no observed advance
//! past the horizon raises [`AlarmCondition::ChainProgress`] and legs
//! stay quiet; the alarm clears on the next observed advance.
//!
//! One exception, and it is not an advance: a synchronized poll whose
//! count did not rise is handed to the legs that follow the daemon's top
//! ([`CadenceLeg::follow_top`]), which is the sync leg alone. The
//! daemon's chain can change without growing (fork choice is by cumulative
//! work; an operator pops blocks on a node that syncs from no peer), and
//! the ledger is a view stamped with the top it followed, so it rewinds
//! while the stamp does not match (rule 48). The leg is handed the top at
//! every such poll, so a check it declined is asked again. A shorter
//! count replaces the length the driver has accepted
//! ([`step_accepted_count`]), so the next taller poll is an advance and
//! every leg runs. The stall clock is not reset by either, and no other
//! leg runs on the poll that did not grow.
//!
//! # Ownership (§1 "Ownership and close")
//!
//! The driver task holds a **`Weak`** engine reference and upgrades per
//! tick; a failed upgrade means the engine is closing and the loop
//! exits. The [`CadenceHandle`] is embedder-held (the [`PScanHandle`]
//! discipline), so `Arc::try_unwrap → close` keeps working; the pscan
//! module's "reopen engine-held storage only if the store moves to a
//! Weak upgrade-per-sweep shape" reopening criterion is exactly the
//! shape this module has.
//!
//! [`PScanHandle`]: super::pscan::start::PScanHandle
//! [`AlarmCondition::ChainProgress`]: shekyl_operator_alarm::AlarmCondition::ChainProgress

mod body_store;
mod claim;
mod exit_drain;
mod outcomes;
mod release;
mod serving;
mod submit;
mod sync;

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::time::Duration;

use shekyl_engine_file::WalletFile;
use shekyl_operator_alarm::cadence::{apply_chain_progress, ChainProgressObservation};
use shekyl_operator_alarm::{CheckOwner, OperatorAlarms, WatchedRows};
use shekyl_timing_engine::{Asleep, Clock, MonotonicClock, Tick};
use shekyl_types::{BlockHash, ChainCount};
use tokio::sync::RwLock;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::pscan::cadence::{FixedRateSchedule, ScanSchedule};
use super::scan_floor::ScanStartFloorProvider;
use super::signer::EngineSignerKind;
use super::stake_engine::serving::{ServingHandle, ServingPosture, ServingStatus};
use super::submit_lifecycle::WatchdogHost;
use super::sync::SyncPort;
use super::traits::{DaemonEngine, EconomicsEngine, PendingTxEngine, RefreshEngine};
use super::{Engine, LedgerHandle};

use self::body_store::BodyStoreLeg;
use self::serving::ServingLivenessLeg;
use self::submit::SubmitLifecycleLeg;
use self::sync::SyncLeg;
use super::body_reconcile::{ShardAlarmReport, ShardAlarms};

pub(crate) use self::claim::{EpochClaimLeg, CLAIM_FAULT_ALARM_THRESHOLD};
pub(crate) use self::exit_drain::ExitDrain;
pub(crate) use self::release::stopped_drain_owed;

/// Wall-clock interval between tip polls (rule 175: rationale + bounds).
///
/// **Rationale.** The poll is one `daemon_status`-class read per tick; legs fire
/// only on an observed height advance (the sync leg is also handed the top of
/// a synchronized poll without one, and reads the ledger's stamp in memory),
/// so the poll rate bounds *detection latency*, not work rate. 60 s keeps
/// worst-case leg latency within half a block target (120 s) for one cheap
/// RPC per minute — the same figure the
/// P-scan sweep uses ([`DEFAULT_PSCAN_CADENCE`]), deliberately, though the
/// equality is not load-bearing: the two loops poll independently and may
/// diverge without coordination.
///
/// **Bounds.** [10 s, 300 s] is safe: below wastes RPC (blocks arrive ~120 s
/// apart), above only delays leg fires and watchdog detection. Not
/// embedder-tunable (rule 81); tests inject their own schedule through
/// [`spawn_cadence_loop`].
///
/// [`DEFAULT_PSCAN_CADENCE`]: super::pscan::start::DEFAULT_PSCAN_CADENCE
pub(crate) const DEFAULT_CADENCE_POLL: Duration = Duration::from_secs(60);

/// Watchdog horizon: no observed tip advance for this long raises
/// [`AlarmCondition::ChainProgress`](shekyl_operator_alarm::AlarmCondition::ChainProgress) (rule 175: rationale + bounds).
///
/// **Rationale.** 30 minutes = 15 blocks at the 120 s target. Block
/// intervals are exponential, so multi-minute gaps are routine; 15 missed
/// targets is P(no block) ≈ e⁻¹⁵ on a healthy chain and daemon — at that
/// point the alarm is telling the operator about a real condition (daemon
/// down/behind, or the chain itself stalled), not variance.
///
/// **Bounds.** [10 min, 2 h]: below alarm-fatigues on ordinary variance;
/// above leaves the operator blind to a dead daemon for hours while every
/// leg silently stops firing.
pub(crate) const CHAIN_STALL_HORIZON: Duration = Duration::from_secs(30 * 60);

/// The daemon's top as one `daemon_status` reply gave it: its block count
/// and the hash of its newest block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ObservedTop {
    /// The daemon's block count.
    pub(crate) count: ChainCount,
    /// The hash of the daemon's newest block.
    pub(crate) top_hash: BlockHash,
}

/// One tip-poll result, as the loop consumes it.
pub(crate) enum TipPoll {
    /// The daemon answered: its top, and whether the same reply said it is
    /// synchronized.
    Tip {
        /// The count and top hash the reply gave.
        top: ObservedTop,
        /// The reply's `synchronized` flag. Only a synchronized top is handed
        /// to the legs that follow the top: a syncing daemon below the
        /// wallet is not a fork.
        synchronized: bool,
    },
    /// The daemon did not answer (transport error, timeout). Counts as
    /// no-advance: the watchdog accrues, which is the designed conflation —
    /// [`ChainProgressStalled`] deliberately covers "daemon unreachable"
    /// and "chain stalled" with one condition (§5; the variant doc tells
    /// renderers to name both).
    ///
    /// [`ChainProgressStalled`]: shekyl_operator_alarm::OperatorAlarm::ChainProgressStalled
    Unavailable,
    /// The engine is gone (the `Weak` upgrade failed): the wallet is
    /// closing. The loop exits.
    EngineGone,
}

#[cfg(test)]
impl TipPoll {
    /// A synchronized daemon at `count` blocks whose newest block is the
    /// test chain's block at that height
    /// ([`test_block_hash_at`](crate::engine::test_support::test_block_hash_at)):
    /// a poll that differs only in count, as an ordinary advance does.
    pub(crate) fn at(count: u64) -> Self {
        Self::Tip {
            top: ObservedTop {
                count: ChainCount::from_raw(count),
                top_hash: crate::engine::test_support::test_block_hash_at(count.saturating_sub(1)),
            },
            synchronized: true,
        }
    }
}

/// A registered driver leg (`ENGINE_CADENCE_DRIVER.md` §3).
///
/// Legs evaluate every fire and may no-op; the *driver* decides when to
/// fire (on observed chain advance), the *leg* decides whether its
/// predicate holds. `fire` returns a `'static` boxed future because the
/// driver runs each fire inside [`tokio::spawn`] — the panic isolation
/// boundary: a panicking leg parks (with
/// [`DisarmedReason::DriverLegParked`] on every row it evaluates)
/// and the other legs keep firing.
///
/// [`DisarmedReason::DriverLegParked`]: shekyl_operator_alarm::DisarmedReason::DriverLegParked
pub(crate) trait CadenceLeg: Send + 'static {
    /// Stable name for logs and park records.
    fn name(&self) -> &'static str;

    /// The rows parked when this leg panics. [`WatchedRows::NONE`] for a leg
    /// that watches no operator-alarm condition. A production leg derives
    /// the set from [`AlarmCondition::watch`](shekyl_operator_alarm::AlarmCondition::watch).
    fn park_conditions(&self) -> WatchedRows;

    /// One fire on a chain of `count` blocks, as the daemon reported it
    /// ([`DaemonHealth::count`](crate::engine::traits::daemon::DaemonHealth::count)).
    /// The next block's height is [`ChainCount::next_height`]; the tip's is
    /// [`ChainCount::tip`].
    fn fire(&mut self, count: ChainCount) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

    /// The top of a synchronized daemon, at a poll whose count did not rise:
    /// `Some` for a leg that follows the daemon's top, with the work that
    /// does it.
    ///
    /// The daemon's chain can change without growing: fork choice is by
    /// cumulative work, so a heavier branch can be shorter, and an operator
    /// can pop blocks on a node that syncs from no peer. Every other leg
    /// fires only on an advance (§2), so none acts on a view that went back.
    /// The sync leg is the exception: the ledger is a view stamped with the
    /// top it followed, and it rewinds while the stamp does not match the
    /// daemon's top (rule 48). The leg is handed the top at every such poll,
    /// not only when it changes, so a check its pass declined is asked again
    /// at the next poll.
    fn follow_top(
        &mut self,
        _top: ObservedTop,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + Send + 'static>>> {
        None
    }

    /// Wind down anything the leg owns. Awaited by the loop after it exits
    /// (cancellation or [`TipPoll::EngineGone`]), so it completes before the
    /// embedder's [`CadenceHandle::shutdown`] returns. Runs for parked legs
    /// too: a panicked leg must not leak what it holds. Most legs own
    /// nothing; the serving-liveness leg shuts down the [`ServingHandle`] it
    /// parks, which is what keeps "stop advertising before the P-scan stops"
    /// an order the embedder's shutdown sequence still controls (§3 leg 2).
    fn teardown(self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        Box::pin(async {})
    }
}

/// The one serving handle the driver parks (§3 leg 2: "restart makes the
/// driver the natural owner of the current handle"). Shared between the
/// serving-liveness leg (liveness reads, reap, restart writes), the
/// [`CadenceHandle`] (posture reads, open-time adoption), and the leg's
/// teardown. A `std` mutex, deliberately: every access is a brief
/// lock-inspect-release, and no `.await` ever runs under the guard.
pub(crate) type ServingSlot = Arc<std::sync::Mutex<Option<ServingHandle>>>;

/// The weak grip on the shared engine that every leg (and the tip poll)
/// holds — upgrade per fire, never a strong clone, so close is never
/// blocked (§1 "Ownership and close").
pub(crate) type WeakEngine<S, D, L, E, R, P, F> = Weak<RwLock<Engine<S, D, L, E, R, P, F>>>;

/// The embedder-held driver handle: cancel-on-drop token + join handle
/// (the [`PScanHandle`] shape), parked beside the pscan/serving handles
/// for the open lifetime.
///
/// [`PScanHandle`]: super::pscan::start::PScanHandle
pub struct CadenceHandle {
    cancel_token: CancellationToken,
    // `Option` so [`shutdown`](Self::shutdown) can take the join handle out
    // for `.await` without moving a field out of a `Drop` type.
    join: Option<JoinHandle<()>>,
    serving: ServingSlot,
    /// The body-store leg's shard alarms (`WSS-Q17`), shared with the leg.
    shard_alarms: ShardAlarms,
}

impl CadenceHandle {
    /// Park an embedder-started serving lifecycle with the driver
    /// (`ENGINE_CADENCE_DRIVER.md` §3 leg 2). The embedder still makes the
    /// first start — wallet-rpc's open stays fail-closed — and then hands
    /// the handle here, so the serving-liveness leg owns restart and the
    /// driver's teardown owns the ordered shutdown.
    ///
    /// Cannot collide with a leg-started handle: the engine's serving slot
    /// guard is single-flight, so at most one live handle exists to park. A
    /// dead handle already parked is simply replaced (its token has fired or
    /// fires on drop; the task is gone either way).
    pub fn adopt_serving(&self, handle: ServingHandle) {
        *self.serving.lock().expect("serving slot lock") = Some(handle);
    }

    /// The parked lifecycle's posture, unlowered-thread count and cut
    /// totals, under one lock (`SH-3`).
    ///
    /// `None` when nothing is parked. A parked lifecycle that has not
    /// published a posture still returns `Some`, with `posture: None` and
    /// a real count — zero is a reading, not an absence. The lock is held
    /// across both reads, so [`Self::adopt_serving`] cannot swap the
    /// handle between them. A status query never waits on the task.
    #[must_use]
    pub fn serving_status(&self) -> Option<ServingStatus> {
        self.serving
            .lock()
            .expect("serving slot lock")
            .as_ref()
            .map(ServingHandle::status)
    }

    /// What the parked serving lifecycle is serving right now, or `None`
    /// when no host is parked — or the parked host has died, in which case
    /// the serving-liveness leg restarts it on the next chain advance and
    /// "not serving" is exactly the truth in the interim.
    ///
    /// The posture half of [`Self::serving_status`]. A caller that also
    /// needs the unlowered count takes that one snapshot; this answer is
    /// complete on its own for the posture question.
    #[must_use]
    pub fn serving_posture(&self) -> Option<ServingPosture> {
        self.serving_status().and_then(|status| status.posture)
    }

    /// The `shard_alarm` read (`WSS-Q17`): the last check this session's
    /// body-store passes completed, and the alarms they raised — what the
    /// persona's bond owes that its body store did not hold or could not
    /// verify, and what the refill did about it. Re-derived each open;
    /// never persisted.
    #[must_use]
    pub fn shard_alarm_report(&self) -> ShardAlarmReport {
        self.shard_alarms.report()
    }

    /// Fire the cancel token. Idempotent. The task observes it at the next
    /// poll (or mid-`select!`) and exits after any in-flight leg completes.
    pub fn cancel(&self) {
        self.cancel_token.cancel();
    }

    /// Cancel and await the task's exit — including the legs' teardown, so
    /// any serving lifecycle the driver parks is fully stopped (tor before
    /// listener, awaited) before this returns. Deterministically observing
    /// the stop is the step that makes a subsequent `Arc::try_unwrap` →
    /// `Engine::close` possible.
    pub async fn shutdown(mut self) {
        self.cancel_token.cancel();
        if let Some(join) = self.join.take() {
            // A `JoinError` here means the task panicked; on shutdown there
            // is nothing to recover, so we observe the result only to
            // retire it.
            let _outcome = join.await;
        }
    }
}

impl Drop for CadenceHandle {
    fn drop(&mut self) {
        self.cancel_token.cancel();
    }
}

/// The clock the chain's stall is aged on: awake time plus the machine's
/// sleep.
pub(crate) type StallClock = Arc<dyn Clock + Send + Sync>;

/// One leg plus its park state. Parking is loop-local: a parked leg is
/// never fired again this session (the panic left its state unknown;
/// re-firing it would run a leg whose invariants no longer hold), and the
/// park is rendered on the board via the leg's condition when it has one.
struct LegSlot {
    leg: Box<dyn CadenceLeg>,
    parked: bool,
}

/// Spawn the driver loop with injected schedule, tip source, and legs —
/// the test seam, and the single spawn site production goes through.
///
/// The tip source owns the engine access (a `Weak` upgrade per poll in
/// production); the loop itself is engine-generic-free so its behavior —
/// fire-on-advance, watchdog, ordering, isolation — is testable with
/// scripted polls.
/// `alarms` is caller-created (production: [`Engine::start_cadence`])
/// because the claim leg raises through the same board the loop's watchdog
/// and the handle's accessor share.
pub(crate) fn spawn_cadence_loop<Sched, TipFn, TipFut>(
    schedule: Sched,
    poll_tip: TipFn,
    legs: Vec<Box<dyn CadenceLeg>>,
    alarms: Arc<OperatorAlarms>,
    stall_horizon: Duration,
    serving: ServingSlot,
    shard_alarms: ShardAlarms,
) -> CadenceHandle
where
    Sched: ScanSchedule,
    TipFn: FnMut() -> TipFut + Send + 'static,
    TipFut: Future<Output = TipPoll> + Send + 'static,
{
    spawn_cadence_loop_on(
        Arc::new(MonotonicClock::new()),
        schedule,
        poll_tip,
        legs,
        alarms,
        stall_horizon,
        serving,
        shard_alarms,
    )
}

/// [`spawn_cadence_loop`], measuring the chain's stall on `clock`: a test
/// that moves time by hand, sleep included, passes its own.
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_cadence_loop_on<Sched, TipFn, TipFut>(
    clock: StallClock,
    schedule: Sched,
    poll_tip: TipFn,
    legs: Vec<Box<dyn CadenceLeg>>,
    alarms: Arc<OperatorAlarms>,
    stall_horizon: Duration,
    serving: ServingSlot,
    shard_alarms: ShardAlarms,
) -> CadenceHandle
where
    Sched: ScanSchedule,
    TipFn: FnMut() -> TipFut + Send + 'static,
    TipFut: Future<Output = TipPoll> + Send + 'static,
{
    let cancel_token = CancellationToken::new();
    let join = tokio::spawn(run_cadence_loop(
        clock,
        schedule,
        poll_tip,
        legs,
        alarms,
        stall_horizon,
        cancel_token.clone(),
    ));
    CadenceHandle {
        cancel_token,
        join: Some(join),
        serving,
        shard_alarms,
    }
}

/// The production leg registry, in fire order (§3: retire before
/// assemble — leg 1 releases reservations before leg 3 snapshots the
/// funding set).
///
/// Leg 1 (submit lifecycle), leg 2 (serving liveness), then the
/// pending-outcomes read, then leg 3 (per-epoch claim), then the stopped
/// persona's Release. Leg 4 is retired: the P-scan's dispatch tick offers the
/// sealed staking records again and ends them (`pscan/offer.rs`). Claim precedes that Release
/// so a reopen on which both are due reserves the claim's inputs first
/// (SV-Q5). The submit-lifecycle leg still retires old reservations before
/// either assembles.
///
/// `WalletFile`-specialized because legs 2 and 3's construction sites
/// (`start_serving_if_staker`, `submit_emission_claim`) are; the shared
/// `serving` slot is leg 2's, and `alarms` is leg 3's (the driver-shared
/// board). Every leg reads the chain through the engine's own daemon
/// (RT-W12).
pub(crate) fn production_legs<S, D, E, R, P>(
    engine: WeakEngine<S, D, LedgerHandle, E, R, P, WalletFile>,
    sync: &SyncPort,
    options: &crate::ServingOptions,
    serving: &ServingSlot,
    alarms: &Arc<OperatorAlarms>,
    shard_alarms: &ShardAlarms,
) -> Vec<Box<dyn CadenceLeg>>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    E: EconomicsEngine,
    R: RefreshEngine + ScanStartFloorProvider,
    P: PendingTxEngine + WatchdogHost,
    Engine<S, D, LedgerHandle, E, R, P, WalletFile>: Send + Sync + 'static,
{
    vec![
        // First: the tick hands the runner the new tip before any other leg
        // fires. Its scan runs on its own runner, so the legs after it never
        // wait on a catch-up (§3 leg 7).
        Box::new(SyncLeg::new(Weak::clone(&engine), sync.clone())),
        Box::new(SubmitLifecycleLeg {
            engine: Weak::clone(&engine),
        }),
        Box::new(ServingLivenessLeg {
            engine: Weak::clone(&engine),
            options: options.clone(),
            slot: Arc::clone(serving),
            turn: Arc::default(),
            watcher: Arc::default(),
        }),
        Box::new(outcomes::PendingOutcomeLeg {
            engine: Weak::clone(&engine),
            alarms: Arc::clone(alarms),
            logged: Arc::default(),
        }),
        // Claim before the stopped persona's Release. A wallet that was
        // closed through the cooldown reopens with both due; the claim
        // must reserve its inputs before the Release does
        // (`SINGLE_STAKE_ENTRY.md` SV-Q5).
        Box::new(EpochClaimLeg {
            engine: Weak::clone(&engine),
            alarms: Arc::clone(alarms),
            state: Arc::default(),
        }),
        Box::new(release::StoppedReleaseLeg {
            engine: Weak::clone(&engine),
            state: Arc::default(),
        }),
        // After the exit leg: a release pays the exit keys, and this moves
        // what the exit-key scan found there to the wallet's own address.
        Box::new(exit_drain::ExitDrainLeg {
            engine: Weak::clone(&engine),
        }),
        // Last: its passes run on its own runner task, so its place in the
        // order costs the legs before it nothing.
        Box::new(BodyStoreLeg::new(engine, shard_alarms.clone())),
    ]
}

/// The epoch-claim leg and the stopped persona's exit leg, in the order and as
/// [`production_legs`] builds them, for a walk that drives the exit itself. The
/// exit waits for the claim leg's finding, so neither is given alone; the walk
/// fires them apart when it makes its own collect.
#[cfg(test)]
pub(crate) fn exit_legs<S, D, L, E, R, P>(
    engine: WeakEngine<S, D, L, E, R, P, WalletFile>,
    alarms: &Arc<OperatorAlarms>,
) -> [Box<dyn CadenceLeg>; 2]
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    L: super::traits::LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    Engine<S, D, L, E, R, P, WalletFile>: Send + Sync + 'static,
{
    [
        Box::new(EpochClaimLeg {
            engine: Weak::clone(&engine),
            alarms: Arc::clone(alarms),
            state: Arc::default(),
        }),
        Box::new(release::StoppedReleaseLeg {
            engine,
            state: Arc::default(),
        }),
    ]
}

/// The drain leg, as [`production_legs`] builds it, for a walk that fires
/// it itself.
#[cfg(test)]
pub(crate) fn exit_drain_leg<S, D, E, R, P>(
    engine: WeakEngine<S, D, LedgerHandle, E, R, P, WalletFile>,
) -> Box<dyn CadenceLeg>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    Engine<S, D, LedgerHandle, E, R, P, WalletFile>: Send + Sync + 'static,
{
    Box::new(exit_drain::ExitDrainLeg { engine })
}

/// Convenience for production spawns: the default fixed-rate poll.
pub(crate) fn production_schedule() -> FixedRateSchedule {
    FixedRateSchedule::new(DEFAULT_CADENCE_POLL)
}

// `private_bounds`: the engine traits are deliberately `pub(crate)` behind the
// `pub` `Engine` (see the `#[allow(private_bounds)]` on the struct itself); every
// engine impl that restates them carries the same allow.
#[allow(private_bounds)]
impl<S, D, E, R, P> Engine<S, D, LedgerHandle, E, R, P, WalletFile>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    E: EconomicsEngine,
    R: RefreshEngine + ScanStartFloorProvider,
    P: PendingTxEngine + WatchdogHost,
    Self: Send + Sync + 'static,
{
    /// Wrap an opened engine in its shared arc **and start the cadence
    /// driver** — the canonical wrap point (`ENGINE_CADENCE_DRIVER.md` §1
    /// "The structural start guarantee"). Replaces the bare
    /// `Arc::new(RwLock::new(engine))` in embedders so a wallet cannot be
    /// shared without its maintenance legs scheduled: a missing driver was
    /// the failure mode that left `run_submit_lifecycle_tick` with zero
    /// callers for a month.
    ///
    /// The driver task holds only a `Weak` to the returned arc (upgrade per
    /// poll; failed upgrade exits), so close is never blocked by it — but
    /// the embedder should still [`CadenceHandle::shutdown`] before
    /// `Arc::try_unwrap` so the exit is deterministic rather than
    /// next-poll.
    ///
    /// `options`, the serving host's ([`crate::ServingOptions`]), are the
    /// serving-liveness leg's (§3 leg 2). Every leg reads the chain through
    /// the engine's own daemon (RT-W12).
    ///
    /// # Panics
    ///
    /// Requires an ambient tokio runtime, because it spawns the driver task.
    /// This is not a new constraint — constructing an `Engine` already
    /// spawns the key-engine actor — but it is asserted here **by name** so
    /// a non-runtime embedder fails with the named requirement instead of a
    /// bare `tokio::spawn` panic (§1 "Runtime context").
    pub fn into_shared(
        self,
        options: &crate::ServingOptions,
    ) -> (Arc<RwLock<Self>>, CadenceHandle) {
        drop(tokio::runtime::Handle::try_current().expect(
            "Engine::into_shared spawns the cadence driver task and must be \
             called from within a tokio runtime (ENGINE_CADENCE_DRIVER.md §1)",
        ));
        let alarms = self.operator_alarms();
        let sync = self.scanner.port().clone();
        let shared = Arc::new(RwLock::new(self));
        let handle = Self::spawn_cadence(&shared, alarms, &sync, options);
        (shared, handle)
    }

    /// Start the cadence driver against an **already-shared** engine — the
    /// restore-path re-arm (wallet-rpc's `restart_tasks` shape: a close that
    /// could not complete leaves the wallet open and must re-arm the tasks
    /// it shut down). New code wraps via [`into_shared`](Self::into_shared);
    /// this exists because the restore path structurally cannot (the engine
    /// is already inside its arc). Infallible: the driver polls its way to
    /// health rather than failing to start.
    ///
    /// The driver reports onto the engine's own board
    /// ([`Engine::operator_alarms`]), read here under a brief read guard, so a
    /// re-armed driver writes where the first one did and a fault still
    /// awaiting acknowledgment survives the re-arm.
    ///
    /// # Panics
    ///
    /// Same runtime requirement as [`into_shared`](Self::into_shared).
    pub async fn start_cadence(
        self_arc: &Arc<RwLock<Self>>,
        options: &crate::ServingOptions,
    ) -> CadenceHandle {
        let (alarms, sync) = {
            let engine = self_arc.read().await;
            (engine.operator_alarms(), engine.scanner.port().clone())
        };
        Self::spawn_cadence(self_arc, alarms, &sync, options)
    }

    /// The one spawn behind [`into_shared`](Self::into_shared) and
    /// [`start_cadence`](Self::start_cadence). `alarms` is the engine's own
    /// board, which each caller reads in the way its lock state allows.
    fn spawn_cadence(
        self_arc: &Arc<RwLock<Self>>,
        alarms: Arc<OperatorAlarms>,
        sync: &SyncPort,
        options: &crate::ServingOptions,
    ) -> CadenceHandle {
        let serving = ServingSlot::default();
        let shard_alarms = ShardAlarms::default();
        let legs = production_legs(
            Arc::downgrade(self_arc),
            sync,
            options,
            &serving,
            &alarms,
            &shard_alarms,
        );
        let weak = Arc::downgrade(self_arc);
        let poll = move || {
            let weak = weak.clone();
            async move {
                let Some(engine) = weak.upgrade() else {
                    return TipPoll::EngineGone;
                };
                // Clone the daemon under a brief read guard, then drop both
                // the guard and the strong arc before the round-trip: the
                // poll must never hold the engine (lock or liveness) across
                // a daemon await (§2 merge write-lock constraint).
                let daemon = engine.read().await.daemon.clone();
                drop(engine);
                match daemon.get_health().await {
                    Ok(health) => TipPoll::Tip {
                        top: ObservedTop {
                            count: health.count,
                            top_hash: health.top_hash,
                        },
                        synchronized: health.synchronized,
                    },
                    Err(_) => TipPoll::Unavailable,
                }
            }
        };
        spawn_cadence_loop(
            production_schedule(),
            poll,
            legs,
            alarms,
            CHAIN_STALL_HORIZON,
            serving,
            shard_alarms,
        )
    }
}

/// What one answered poll does to the chain length the driver has accepted.
#[derive(Debug, PartialEq, Eq)]
enum AcceptedCountStep {
    /// Nothing accepted yet, or the count grew. Every leg fires and the
    /// stall clock resets.
    Advance(ChainCount),
    /// A synchronized poll whose count did not grow. `accepted` is the
    /// length the next poll is compared with: the same count, or the
    /// shorter one when the chain shrank. The followers see `top`. The
    /// stall clock does not reset.
    Follow {
        top: ObservedTop,
        accepted: ChainCount,
    },
    /// No leg runs. The accepted length is unchanged. An unsynchronized
    /// shorter count is this: a syncing daemon below the wallet is not
    /// the chain shrinking.
    Quiet,
}

/// The next accepted length, from the one the driver holds and one poll.
///
/// A taller count is an advance, synchronized or not: the wallet catches
/// up to blocks the daemon has grown. A shorter count replaces the
/// accepted length only when the same reply says the daemon is
/// synchronized, so the blocks that follow a shrink are advances. An
/// equal synchronized count leaves the length where it is and still
/// follows the top: the hash may have changed, and a check the pass
/// declined is asked again.
fn step_accepted_count(
    accepted: Option<ChainCount>,
    top: ObservedTop,
    synchronized: bool,
) -> AcceptedCountStep {
    match accepted {
        None => AcceptedCountStep::Advance(top.count),
        Some(prev) if top.count > prev => AcceptedCountStep::Advance(top.count),
        Some(prev) if synchronized => AcceptedCountStep::Follow {
            top,
            accepted: prev.min(top.count),
        },
        Some(_) => AcceptedCountStep::Quiet,
    }
}

/// The stall clock, on a poll that was not an advance.
///
/// `accepted_count` is the length the alarm names. A shrink has already
/// replaced it when the poll was synchronized; the clock itself is the
/// last time the count grew.
fn note_chain_stall(
    clock: &StallClock,
    last_advance: (Tick, Asleep),
    accepted_count: Option<ChainCount>,
    stall_horizon: Duration,
    alarms: &OperatorAlarms,
) {
    let (at, asleep_then) = last_advance;
    let (now, asleep) = clock.now_then_asleep();
    let stalled_for = Duration::from_nanos(asleep.elapsed(at.get(), asleep_then, now.get()));
    if stalled_for >= stall_horizon {
        apply_chain_progress(
            alarms,
            ChainProgressObservation::Stalled {
                // No poll has been accepted yet. The alarm's height is the
                // zero the field carries until the first count arrives.
                last_height: accepted_count.map_or(0, ChainCount::to_raw),
                stalled_for_secs: stalled_for.as_secs(),
            },
        );
    }
}

/// The driver loop. Exits on cancellation or [`TipPoll::EngineGone`];
/// nothing else stops it — no leg error, panic, or daemon outage does
/// (§3 leg isolation).
async fn run_cadence_loop<Sched, TipFn, TipFut>(
    clock: StallClock,
    mut schedule: Sched,
    mut poll_tip: TipFn,
    legs: Vec<Box<dyn CadenceLeg>>,
    alarms: Arc<OperatorAlarms>,
    stall_horizon: Duration,
    cancel: CancellationToken,
) where
    Sched: ScanSchedule,
    TipFn: FnMut() -> TipFut + Send + 'static,
    TipFut: Future<Output = TipPoll> + Send + 'static,
{
    // A loop that panics cannot say its rows stopped being watched; the guard
    // says it for it. A clean exit says it below, with the real reason.
    let guard = alarms.check_guard(CheckOwner::Cadence);
    let mut slots: Vec<LegSlot> = legs
        .into_iter()
        .map(|leg| LegSlot { leg, parked: false })
        .collect();

    // The chain length the driver has accepted. `None` until the first
    // successful poll: that observation is an advance (a wallet closed for
    // months evaluates its backlog on its first tick, §4). A taller count
    // is an advance. A shorter synchronized count replaces this length, so
    // the blocks after a shrink are advances ([`step_accepted_count`]).
    let mut accepted_count: Option<ChainCount> = None;
    // When the accepted length last grew. A shrink does not move it: the
    // stall is how long the chain has not been seen to advance, and the
    // chain advances while this machine sleeps, so the age counts the
    // sleep. A wallet that wakes to the tip it slept on reads stalled at
    // once, for as long as it was away, until its daemon catches up.
    let mut last_advance = clock.asleep_then_now();

    loop {
        tokio::select! {
            () = cancel.cancelled() => break,
            () = schedule.next_tick() => {}
        }

        let step = match poll_tip().await {
            TipPoll::EngineGone => break,
            TipPoll::Unavailable => AcceptedCountStep::Quiet,
            TipPoll::Tip { top, synchronized } => {
                step_accepted_count(accepted_count, top, synchronized)
            }
        };

        match step {
            AcceptedCountStep::Advance(count) => {
                accepted_count = Some(count);
                last_advance = clock.asleep_then_now();
                apply_chain_progress(&alarms, ChainProgressObservation::Advancing);
                fire_legs(&mut slots, &alarms, Fire::Every(count)).await;
            }
            AcceptedCountStep::Follow { top, accepted } => {
                accepted_count = Some(accepted);
                fire_legs(&mut slots, &alarms, Fire::FollowingTheTop(top)).await;
                note_chain_stall(&clock, last_advance, accepted_count, stall_horizon, &alarms);
            }
            AcceptedCountStep::Quiet => {
                note_chain_stall(&clock, last_advance, accepted_count, stall_horizon, &alarms);
            }
        }
    }

    // The loop has exited (cancellation or engine-gone): wind down anything
    // the legs own, awaited, before the task ends — which is before
    // [`CadenceHandle::shutdown`] returns. The serving-liveness leg's
    // teardown stops the parked serving lifecycle here, so the embedder's
    // shutdown sequence (cadence first, then P-scan) preserves
    // stop-advertising-before-stop-scanning. Parked legs tear down too: a
    // panicked leg must not leak the handle it holds.
    for slot in slots {
        slot.leg.teardown().await;
    }
    // Nothing watches the driver's conditions now. Said after the teardown so
    // no leg reports over it.
    shekyl_operator_alarm::cadence::report_driver_stopped(guard);
}

/// Which legs a fire reaches, with what.
#[derive(Clone, Copy)]
enum Fire {
    /// The chain advanced to this count: every leg ([`CadenceLeg::fire`]).
    Every(ChainCount),
    /// A synchronized poll whose count did not rise: the legs that follow
    /// the top ([`CadenceLeg::follow_top`]).
    FollowingTheTop(ObservedTop),
}

/// Fire every non-parked leg, in registration order, isolated: each fire
/// runs inside its own [`tokio::spawn`] so a panic is contained to the
/// leg — the leg parks (disarming its rows with
/// `DriverLegParked`) and the rest of the tick proceeds.
async fn fire_legs(slots: &mut [LegSlot], alarms: &OperatorAlarms, fire: Fire) {
    for slot in slots.iter_mut().filter(|s| !s.parked) {
        let fut = match fire {
            Fire::Every(count) => slot.leg.fire(count),
            Fire::FollowingTheTop(top) => match slot.leg.follow_top(top) {
                Some(fut) => fut,
                None => continue,
            },
        };
        match tokio::spawn(fut).await {
            Ok(()) => {}
            Err(join_error) => {
                // `is_panic` distinguishes a leg panic from a runtime
                // shutdown abort; on abort the loop is being torn down
                // anyway and parking is harmless.
                tracing::error!(
                    leg = slot.leg.name(),
                    panicked = join_error.is_panic(),
                    "cadence leg failed; parking it for this session \
                     (other legs unaffected)"
                );
                slot.parked = true;
                for condition in slot.leg.park_conditions() {
                    shekyl_operator_alarm::cadence::park_condition(alarms, condition);
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "../cadence_tests.rs"]
mod tests;
