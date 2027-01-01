// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The running serving loop: handle, spawn, standoff, refresh, ordered teardown.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use shekyl_types::PSlot;

use shekyl_operator_alarm::serve_set::{apply as report, ServeSetObservation};
use shekyl_operator_alarm::serve_socket::StartReport;
use shekyl_operator_alarm::{CheckOwner, OperatorAlarms};
use shekyl_p_host::{
    HostError, PersonaServing, PersonaServingHost, PinError, PinnedServeSet, PriorityFailures,
    ServeCounterReader, ServeCounters, ServeObligation, ServeSetPinner, StalenessBound,
    StartFailed,
};
use shekyl_timing_engine::{EngineService, MonotonicClock};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::admission::{Admission, Hold, NotAdmitted};
use super::disk::{spawn_disk_probe, DISK_HEADROOM_WARN_BYTES};
use super::health::spawn_health_probe;
use super::tor_config::TorPlace;

use super::lane::LaneClaim;
use super::tip_gate::{
    hold_until_tip, spawn_tip_watch, Hold as TipHold, OwesReads, TipFeed, TipWatch,
};
use crate::engine::stake_timing::{
    draw_serving_launch_delay, OsRngGapAdapter, DEFAULT_SERVING_LAUNCH_WINDOW,
};

/// How many refresh cadences of ingest may pass before the serve-set is stale.
///
/// The bound is `k × cadence` worth of ingest, armed only in steady state (see
/// the module docs). `k = 10` leaves nine missed refreshes of slack before the
/// tripwire fires: a bound of one would alarm on any single slow tick, and a
/// false alarm is how a tripwire gets ignored.
pub(crate) const STALENESS_BOUND_REFRESHES: u64 = 10;

/// Reads the wallet's synced height: the principal scan's frontier, the
/// height `caught_up` compares the bond record's height with (`WSS-Q18`).
/// A question to the ledger owner, built where the task is started, so the
/// task holds no engine. `None` before the first block, and once the ledger
/// has stopped: a closing wallet has no height to serve from.
pub(crate) type SyncedHeight = Arc<
    dyn Fn() -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Option<shekyl_types::BlockHeight>> + Send>,
        > + Send
        + Sync,
>;

/// [`SyncedHeight`] asked of `ledger`.
pub(crate) fn ledger_synced_height<L: crate::engine::traits::LedgerEngine>(
    ledger: L,
) -> SyncedHeight {
    Arc::new(move || {
        let ledger = ledger.clone();
        Box::pin(async move { ledger.synced_height().await.ok().flatten() })
    })
}

/// How far the wallet's sync may trail the chain and still count as caught up.
///
/// Not zero: the wallet is always a little behind a live chain, and requiring
/// exact equality would leave the tripwire disarmed forever. One archival reorg
/// depth is the natural unit — below it the wallet is inside the window the
/// chain itself treats as unsettled.
pub(crate) const CAUGHT_UP_SLACK_BLOCKS: u64 = 64;

/// Virtual port the persona's onion publishes — the port a witness dials.
/// Declared once in `shekyl_curve_tree::serving_route` so the fetch client
/// dials the port the persona publishes by construction (`SF-D4`, `SF-D5`).
pub(crate) use shekyl_curve_tree::serving_route::SERVING_VIRTUAL_PORT;

/// Per-rendezvous-circuit stream cap. **Carried placeholder (SPIKE-PIN-1), not
/// a derivation** — the W₂ rig chooses it, and the value here is the one the
/// composition tests already use. Named rather than inlined so the rig's answer
/// lands in one place.
pub(crate) const SERVING_MAX_STREAMS: u16 = 8;

/// Timeout for the claim-source round trip the serve-set is derived from.
/// Matches the loopback claim transport the regtest composition builds.
pub(crate) const CLAIM_SOURCE_TIMEOUT: Duration = Duration::from_secs(10);

/// Serving lifecycle settings. Parameterized rather than hardcoded so tests can
/// collapse the standoff and the cadence; production takes
/// [`ServingConfig::production`].
///
/// Timing only — the store volume the disk probe measures is a
/// construction-site path, not a setting, and travels beside this so
/// this type stays `Copy`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ServingConfig {
    /// Upper bound of the §10.9 launch standoff draw.
    pub(crate) launch_window: Duration,
    /// How often the serve-set is re-pinned against the bond record.
    pub(crate) refresh_cadence: Duration,
    /// How many blocks of local ingest may pass before the set reads stale.
    pub(crate) staleness_bound: StalenessBound,
}

impl ServingConfig {
    /// Production settings: the §10.9 standoff window, refreshing at the P-scan
    /// sweep cadence so the serve-set follows the chain at the rate the wallet
    /// learns about it.
    ///
    /// The staleness bound is **derived, not picked**: it is
    /// [`STALENESS_BOUND_REFRESHES`] refresh cadences expressed in blocks, which
    /// needs the chain's block target. That is taken as an argument rather than
    /// read from a constant here: a wallet-side horizon in blocks derived from a
    /// seconds cadence is a function of a consensus parameter, and burying that
    /// parameter in this module would fork it.
    ///
    /// # Panics
    ///
    /// If `block_target_seconds` is zero — a zero block target makes
    /// "blocks per cadence" undefined, and silently substituting a default
    /// would hide a mis-wired constant behind a plausible-looking bound.
    pub(crate) fn production(sweep_cadence: Duration, block_target_seconds: u64) -> Self {
        assert!(block_target_seconds > 0, "block target must be positive");
        // Round up: a cadence shorter than one block still advances the wallet
        // past at least one block boundary sometimes, and a floor of zero would
        // make the bound zero — alarming on every tick.
        let blocks_per_cadence = sweep_cadence
            .as_secs()
            .div_ceil(block_target_seconds)
            .max(1);
        Self {
            launch_window: DEFAULT_SERVING_LAUNCH_WINDOW,
            refresh_cadence: sweep_cadence,
            staleness_bound: StalenessBound::blocks(
                STALENESS_BOUND_REFRESHES.saturating_mul(blocks_per_cadence),
            ),
        }
    }
}

/// What this persona is currently obligated to serve — the *serving* truth,
/// published by the running task (`COMPLETETREE_ACTIVATION.md` Q-3/AF-4).
///
/// **The arm, not the size.** `staking_info` answers *which* posture, and
/// a growing count on a status line invites reading it as progress toward
/// something. The corpus size is the store's to report if it is ever
/// wanted. Derived from the live witness via
/// [`ServeSet::obligation`](shekyl_p_host::ServeSet::obligation) — the
/// single match site p-host exposes — so a second derivation cannot
/// disagree with the serving side.
///
/// Absent (`None` on the handle) means no host is running, or the persona it
/// runs for has no connected bond yet. Either way nothing is owed, which
/// renders as "not serving" rather than as either posture.
///
/// **Do not reconstruct this from the store's prune-disabled flag.** That
/// flag is one-way and survives Release (Q-5's named residue), so a former
/// foundation node would report `SupportCompleteTree` forever — a
/// retention fact misread as a posture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServingPosture {
    /// Ordinary market staking: the record's explicit shard list.
    Market,
    /// The Foundation whole-corpus backstop: the frozen prefix.
    SupportCompleteTree,
}

/// One read of a parked serving lifecycle (`SH-3`).
///
/// Posture and the unlowered-thread count belong to one lifecycle. A
/// restart swaps the handle under the cadence slot lock, and reading the
/// two through two locks can pair one lifecycle's posture with another's
/// count. [`ServingHandle::status`] is that pair. The caller that parks
/// the handle holds the slot lock across the read, so the swap cannot
/// land between the fields.
///
/// `posture` is `None` while the lifecycle is parked but has not published
/// an obligation: the launch standoff, a failed start, a bond not mined yet,
/// teardown. The count
/// is a reading whenever the lifecycle exists, and zero means every live
/// serving thread was lowered. Absence of this value is the only "no
/// lifecycle" answer, and it is the same absence the wire uses for both
/// fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServingStatus {
    /// What this persona is obligated to serve, or `None` while nothing
    /// has been published yet.
    pub posture: Option<ServingPosture>,
    /// Serving threads of this lifecycle at normal priority because
    /// lowering failed. Zero is a reading.
    pub priority_not_lowered: u32,
    /// The serving endpoint's three cut totals, or `None` while no host is
    /// up: the standoff, a failed start, teardown. Zero is a reading.
    pub cuts: Option<ServingCuts>,
}

/// The serving endpoint's three cut totals for the host this lifecycle
/// started (`REQUESTER_PROGRESS.md` §3.6, invariant 5).
///
/// Aggregate and monotone for the host's life, naming no peer, shard or
/// time. They are shown at the detailed level of the staking status read
/// and nowhere else (`STAKING_SERVICE.md` STS-Q8), they raise no alarm,
/// and nothing logs them when they move. A restarted lifecycle starts a
/// new host, and its totals start at zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServingCuts {
    /// Connections ended at the pause limit: the holder's socket accepted
    /// none of the response for that long (`SERVE_TARGET_SOCKET.md` §5.5).
    pub pause: u64,
    /// Connections ended by the pace line: after the start allowance, the
    /// bytes the holder's socket accepted fell behind the pace that
    /// finishes the response inside the whole-response bound (§5.5).
    pub slow: u64,
    /// Connections ended because the response was still being written at
    /// the whole-response bound. A connection is in one of the three only.
    pub whole_response: u64,
}

/// A running serving lifecycle: the cancel token plus the task's join handle.
///
/// Deliberately the same shape as `PScanHandle`. The handle parks with the
/// **engine cadence driver** (`ENGINE_CADENCE_DRIVER.md` §3 leg 2): the
/// embedder makes the first start and hands the handle over via
/// `CadenceHandle::adopt_serving`, the driver's serving-liveness leg owns
/// restart when the task dies, and the driver's teardown owns the ordered
/// shutdown. The token fires on both [`cancel`](Self::cancel) and `Drop`, so a
/// dropped handle winds the host down (stopping tor before the listener)
/// rather than leaking a published onion pointing at a dead port.
pub struct ServingHandle {
    p_slot: PSlot,
    cancel_token: CancellationToken,
    join: Option<JoinHandle<()>>,
    posture: watch::Receiver<Option<ServingPosture>>,
    priority_failures: PriorityFailures,
    cuts: watch::Receiver<Option<ServeCounterReader>>,
}

impl ServingHandle {
    /// Serving-runtime threads currently at normal priority because the
    /// OS refused to lower them (`SH-3`, `ARCHIVAL_CHALLENGE_MECHANISM.md`
    /// §9.8): the call's result for the threads that are still running,
    /// and nothing more. A thread that has exited leaves the count. Zero
    /// on every supported platform; a non-zero count is the one thing the
    /// operator is shown when the platform refused, beside the one warning
    /// this task logs per host (the host itself, on `P`'s serving path,
    /// logs nothing — `WSS-20`). It does not say whether the lowering
    /// yields CPU to the daemon. Born with this handle, so it reads after a
    /// failed start too.
    #[must_use]
    pub fn priority_not_lowered(&self) -> u32 {
        self.priority_failures.count()
    }

    /// What this persona is serving right now, or `None` when no host is up.
    ///
    /// **Held here because the value's lifetime is the serving lifetime**,
    /// and the embedder that parks this handle is the one thing that
    /// outlives a refresh tick but not the wallet's open. Published by the task at each successful pin and
    /// cleared on teardown, so a read is the last thing the host actually
    /// established rather than an intent someone recorded.
    ///
    /// A snapshot read, deliberately — not a subscription. The staking read
    /// path answers a question, and `borrow()` never waits on the task:
    /// nothing the operator asks can stall the thing that serves.
    #[must_use]
    pub fn posture(&self) -> Option<ServingPosture> {
        *self.posture.borrow()
    }

    /// The host's three cut totals, or `None` while no host is up.
    ///
    /// Read through the host's detached counter reader, which the task
    /// publishes when the host has pinned and clears at teardown, the same
    /// span as [`Self::posture`]. Three loads, not one snapshot: each total
    /// is monotone, and a cut landing between them shows at the next read.
    #[must_use]
    pub fn cuts(&self) -> Option<ServingCuts> {
        self.cuts.borrow().as_ref().map(|reader| ServingCuts {
            pause: reader.pause_cut_count(),
            slow: reader.slow_cut_count(),
            whole_response: reader.whole_response_cut_count(),
        })
    }

    /// Posture, unlowered count and cut totals together.
    ///
    /// The reads are this handle's two watches and its counter. They are
    /// one lifecycle by construction: this value is the lifecycle. The
    /// slot that parks the handle is what a caller holds when a restart
    /// must not swap the lifecycle between the reads.
    #[must_use]
    pub fn status(&self) -> ServingStatus {
        ServingStatus {
            posture: self.posture(),
            priority_not_lowered: self.priority_not_lowered(),
            cuts: self.cuts(),
        }
    }

    /// The slot of the persona this host serves. The cadence liveness leg
    /// stops a host whose slot no longer serves (`SINGLE_STAKE_ENTRY.md`
    /// SV-Q4).
    pub(crate) fn p_slot(&self) -> PSlot {
        self.p_slot
    }

    /// Whether the serving task is still running.
    ///
    /// Read off the posture channel: the sender lives inside the task's
    /// reporters and drops on **any** exit — clean teardown, cancellation, a
    /// failed start, a panic — so a closed channel is a dead task, with no
    /// separate liveness bit that could drift from reality. This is the
    /// liveness half of the cadence driver's serving-liveness predicate
    /// (`ENGINE_CADENCE_DRIVER.md` §3 leg 2).
    pub(crate) fn is_live(&self) -> bool {
        self.posture.has_changed().is_ok()
    }

    /// Fire the cancel token. Idempotent. The task observes it at its next
    /// await point — including *during* the launch standoff, so a wallet closed
    /// inside the standoff window never publishes at all.
    pub fn cancel(&self) {
        self.cancel_token.cancel();
    }

    /// Cancel and await the task's exit, including the host's ordered teardown.
    ///
    /// Awaiting matters here more than it does for the P-scan: shutdown stops
    /// tor *before* the listener (§9.7 item 4), and returning before that
    /// completes would leave a published descriptor naming a port that is
    /// already gone.
    pub async fn shutdown(mut self) {
        self.cancel_token.cancel();
        if let Some(join) = self.join.take() {
            let _outcome = join.await;
        }
    }
}

impl Drop for ServingHandle {
    fn drop(&mut self) {
        self.cancel_token.cancel();
    }
}

/// Spawn the serving lifecycle. Returns immediately; the host itself starts
/// after the §10.9 standoff.
///
/// `lane` is the serving lane's claim (`SINGLE_STAKE_ENTRY.md` SV-Q4). Held
/// for the task's whole life, so no second `start_serving_if_staker` in this
/// wallet starts a host beside this one, and ended with what the host's
/// shutdown settled: whether its Tor was proven gone.
pub(crate) fn spawn_serving_task<P>(
    tor: TorPlace,
    serving: PersonaServing,
    pinner: P,
    alarms: Arc<OperatorAlarms>,
    config: ServingConfig,
    site: ServingSite,
    lane: LaneClaim,
) -> ServingHandle
where
    P: ServeSetPinner + Send + Sync + 'static,
{
    let cancel_token = CancellationToken::new();
    // Starts absent: the task publishes only once a pin has actually
    // established what it serves, so the standoff window reads "not
    // serving" — which it is.
    let (posture_tx, posture_rx) = watch::channel(None);
    // Absent for the same span: there are no cut totals until a host is up.
    let (cuts_tx, cuts_rx) = watch::channel(None);
    // Born here, beside the handle the embedder reads, and handed to the
    // host: the count of serving threads the platform would not lower is
    // readable whether or not the host ever started (SH-3).
    let priority_failures = PriorityFailures::new();
    let p_slot = lane.p_slot();
    let join = tokio::spawn(run_serving_task(
        tor,
        serving,
        pinner,
        ServingReporters {
            alarms,
            posture: posture_tx,
            cuts: cuts_tx,
        },
        ServingSetup {
            config,
            store_fs_path: site.store_fs_path,
            priority_failures: priority_failures.clone(),
            synced_height: site.synced_height,
            admission: site.admission,
            tip_feed: site.tip_feed,
            start: site.start,
        },
        cancel_token.clone(),
        lane,
    ));
    ServingHandle {
        p_slot,
        posture: posture_rx,
        cancel_token,
        join: Some(join),
        priority_failures,
        cuts: cuts_rx,
    }
}

/// Facts about where the wallet was opened, which only
/// `start_serving_if_staker` knows: the volume the disk probe measures, and
/// how far the wallet has synced. Which persona serves is the lane claim's.
/// Bundled so the spawn keeps a readable arity without a lint suppression.
pub(crate) struct ServingSite {
    /// The wallet's own directory — the volume the curve-tree store grows
    /// on.
    pub(crate) store_fs_path: PathBuf,
    /// The wallet's synced height, for `caught_up` (`WSS-Q18`).
    pub(crate) synced_height: SyncedHeight,
    /// The holder of what admits the host's start: the process's.
    pub(crate) admission: &'static Admission,
    /// The tip producer's readings and the request to read now: the start
    /// is held on them, and a wake asks through them ([`super::tip_gate`]).
    pub(crate) tip_feed: TipFeed,
    /// The starter's report of whether the host could make its serving
    /// socket (`serve-socket`). The row is the starter's, not this task's:
    /// a refused start raises it, and only a later start that succeeds
    /// clears it, so this task ending, held or cancelled, leaves it as it
    /// stands (Rick, 2026-12-28).
    pub(crate) start: StartReport,
}

/// Everything the task publishes *to*, bundled.
///
/// The two channels have one lifetime and one writer — the task — and every
/// signature that carried one carried the other, so they travel as a pair
/// rather than as two more parameters. The same reasoning `OpenTasks` uses
/// one layer up, and it keeps the spawn signature at a readable arity
/// instead of buying that back with a lint suppression.
struct ServingReporters {
    /// The OA-1 board every condition lands on.
    alarms: Arc<OperatorAlarms>,
    /// The live serving-obligation snapshot the embedder reads.
    posture: watch::Sender<Option<ServingPosture>>,
    /// The host's counter reader, for the cut totals the embedder reads.
    cuts: watch::Sender<Option<ServeCounterReader>>,
}

/// Construction-site facts that are not host inputs: the timing
/// settings, and the volume the disk probe measures.
///
/// Bundled so [`run_serving_task`] does not pick up an extra arity slot
/// for a path that always travels with the config. The path is *not*
/// on [`ServingConfig`] — that type is `Copy` timing, and a `PathBuf`
/// is a fact about where the wallet was opened, which only
/// `start_serving_if_staker` knows.
struct ServingSetup {
    config: ServingConfig,
    /// The wallet's own directory — the volume the curve-tree store
    /// grows on. Tor's data dir is deliberately not used: it can be a
    /// different mount, and the disk that matters is the one the
    /// corpus lands on.
    store_fs_path: PathBuf,
    /// The handle's counter of serving threads the platform would not
    /// lower, handed to the host at start (SH-3).
    priority_failures: PriorityFailures,
    /// The wallet's synced height, for `caught_up`.
    synced_height: SyncedHeight,
    /// The holder of what admits the host's start.
    admission: &'static Admission,
    /// The tip producer's readings and the request to read now.
    tip_feed: TipFeed,
    /// The starter's report of how the host's start went.
    start: StartReport,
}

async fn run_serving_task<P>(
    tor: TorPlace,
    serving: PersonaServing,
    pinner: P,
    reporters: ServingReporters,
    setup: ServingSetup,
    cancel: CancellationToken,
    mut lane: LaneClaim,
) where
    P: ServeSetPinner + Send + Sync + 'static,
{
    let ServingReporters {
        alarms,
        posture: serving_posture,
        cuts: serving_cuts,
    } = reporters;
    let ServingSetup {
        config,
        store_fs_path,
        priority_failures,
        synced_height,
        admission,
        mut tip_feed,
        start,
    } = setup;
    // The serve-set row is this task's. Disk, health and tor each have
    // their own guard, held by the task that reports them. From the moment
    // this task exists the rows read "not serving yet" rather than nothing
    // — including when start fails or cancel fires before the host is up.
    // A panic drops the guard as check-stopped. A clean exit defuses it
    // after the real reason, so a reported start failure stays a failure.
    let guard = alarms.check_guard(CheckOwner::ServeSet);
    alarms.report_host_down();
    // Whatever way this task ends, its start is no longer held. Declared
    // after the guard, so it is dropped first and a panic still reads
    // check-stopped.
    let _start_row = StartRow(&alarms);

    // The tip gate, then the standoff, both before the admission is
    // claimed: a cancel in either drops no hold, so it costs the process
    // nothing. The standoff is drawn after the daemon gives a tip, not
    // before. Drawn first, a host whose daemon synced late would publish at
    // the moment of the sync, and a watcher of the node would see the
    // onion appear with it (`00-mission` commitment 2). The cache is asked
    // again after the standoff: a tip that aged out during it holds the
    // start again, with a fresh draw to follow.
    let tip = Arc::clone(&serving.tip);
    loop {
        match hold_until_tip(&tip, &mut tip_feed, &alarms, &cancel).await {
            TipHold::Released => {}
            TipHold::Cancelled => {
                guard.defuse();
                return;
            }
        }
        let delay = draw_serving_launch_delay(config.launch_window, &mut OsRngGapAdapter);
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                guard.defuse();
                return;
            }
            () = tokio::time::sleep(delay) => {}
        }
        if tip.height().is_some() {
            break;
        }
    }

    // `start_host` has already reported why it failed, and every reason it
    // gives up on is one this task cannot retry (its inputs are consumed).
    // Defuse: that report is the reason, and the guard must not relabel it
    // check-stopped.
    let Some(Started {
        host,
        engine,
        hold,
        wakes,
    }) = start_host(
        tor,
        serving,
        pinner,
        &alarms,
        &start,
        &priority_failures,
        admission,
    )
    .await
    else {
        guard.defuse();
        return;
    };
    // The dispatch tick sends this persona's bond post only once its onion
    // is confirmed reachable, and asks the lane (SV-Q4).
    lane.host_started(host.confirmations());
    // The one warning per host when the OS refused to lower a serving
    // thread (SH-3, rule 82). Own task, for the reason the health probe is
    // one: the refresh below awaits the store actor with no timeout, and a
    // refusal during that wait is the case the line exists for. The counter
    // wakes this task; the loop does not poll. Spawned here, before the
    // rest of setup, so a refusal recorded while the pool was built — the
    // build is synchronous, before `start`'s first await — is already
    // waiting and is said on the first poll. A start that failed returned
    // above and does not warn. The host itself logs nothing (WSS-20). This
    // task carries no span, so the warning task does not enter one.
    let priority_warning = spawn_priority_warning(priority_failures, cancel.clone());

    // OA-1's tor producer attaches to *this* host's supervisor, so the transport
    // conditions are on the board for as long as the host is.
    let posture = shekyl_operator_alarm::tor_posture::spawn_tor_posture_translator(
        host.posture(),
        Arc::clone(&alarms),
        cancel.clone().cancelled_owned(),
    );
    // The onion's own row: what this host's Tor instance last found about
    // its onion, read again whenever it moves, when the machine has slept,
    // and at the cadence the other serving probes keep, which is what
    // catches a verdict the instance has stopped renewing.
    let onion = shekyl_operator_alarm::onion::spawn_onion_producer(
        host.onion_readings(),
        Arc::clone(&alarms),
        config.refresh_cadence,
        cancel.clone().cancelled_owned(),
    );

    // The tip's part of a wake, and the
    // operator's word that the machine slept while this persona owed reads
    // ([`super::tip_gate`]). The onion is not this task's: the instance
    // republishes and checks it.
    shekyl_operator_alarm::serving_awake::watching(&alarms);
    // The host has pinned, so what it serves is established: publish it in
    // the same breath as the first witness read, for the same reason that
    // read exists — an operator must not see "not serving" while the onion
    // is up. The tip watch is given what this first witness says the
    // persona owes, so a wake it finds queued is judged by it.
    let owes = OwesReads::new(publish_posture(&serving_posture, &host));
    // The cut totals are this host's, readable from the same moment as its
    // posture. A dropped receiver is a wallet closing, not a serving fault.
    let _sent = serving_cuts.send(Some(host.counter_reader()));
    let tip_watch = spawn_tip_watch(
        TipWatch {
            tip,
            feed: tip_feed,
            wakes,
            owes: owes.clone(),
            synced_height: Arc::clone(&synced_height),
        },
        Arc::clone(&alarms),
        cancel.clone(),
    );

    let bound = config.staleness_bound;

    // The host is live *now*, and the board still says `NotServing` from the
    // standoff. Reporting the start witness immediately closes a window in
    // which an operator reads "not serving" while the onion is published —
    // which is precisely the misreading this channel exists to prevent, and it
    // would have lasted a full refresh cadence. Read rather than refresh:
    // `start` just pinned, so a refresh here would re-pin and re-derive what
    // the witness already holds.
    //
    // The read is an actor round trip with no timeout, same as a refresh, so
    // it stays under `cancel`. A store that stops answering after the host
    // is up must not hold `ServingHandle::shutdown` open. Dropping the read
    // leaves the witness `start` already installed. The probes below are
    // not spawned until the read returns, so a cancel during it tears down
    // only the host, the posture translator, and the priority warning.
    let mut health = None;
    let mut disk = None;
    tokio::select! {
        biased;
        () = cancel.cancelled() => {}
        observation = read(&host, bound, &synced_height) => {
            report(&alarms, observation);

            // TJ-D's operator surface (`SF-D6`): the host's serve counters, windowed
            // per cadence so the board answers "is the key refusing *now*". Own
            // task, sampling through the host's detached reader rather than through
            // `&host`: the loop below awaits `refresh` for as long as the store
            // actor takes (only `cancel` interrupts it), and a key that starts
            // refusing while a refresh is wedged on that actor is exactly the
            // reading this row exists to carry. First reading is
            // immediate, so a published onion never sits `NotServing` for a cadence.
            let counters = host.counter_reader();
            health = Some(spawn_health_probe(
                move || ServeCounters::read(&counters),
                config.refresh_cadence,
                Arc::clone(&alarms),
                cancel.clone(),
            ));

            // Own task: the probe is not a serve-set reading, and a wedged
            // refresh must not also silence the volume check. First reading is
            // immediate, so the board is not unwatched for a full cadence.
            disk = Some(spawn_disk_probe(
                store_fs_path,
                DISK_HEADROOM_WARN_BYTES,
                config.refresh_cadence,
                Arc::clone(&alarms),
                cancel.clone(),
            ));

            let mut ticker = tokio::time::interval(config.refresh_cadence);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // The first tick completes immediately, and the line above already reported
            // that state; consume it so the loop starts one cadence out.
            ticker.tick().await;

            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    _ = ticker.tick() => {}
                }

                // The refresh is an actor round trip with no timeout, so it stays
                // under `cancel` too: a refresh wedged on the store actor must not
                // hold `ServingHandle::shutdown` open. Dropping it mid-flight is
                // safe — `PersonaServingHost::refresh` swaps the witness only after
                // the pin returns, so an abandoned attempt leaves the previous pins
                // in place, and the teardown below reports `NotServing` over
                // whatever this tick would have said.
                let observation = tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    observation = observe(&host, bound, &synced_height) => observation,
                };
                report(&alarms, observation);
                // Re-read after every refresh so a host whose obligation *arm*
                // changes is not stuck on the start snapshot. The type is the
                // arm, not the size — a growing prefix does not change what we
                // publish.
                owes.set(publish_posture(&serving_posture, &host));
            }
        }
    }

    // Ordered teardown: tor first, then the listener (§9.7 item 4).
    // Reached whether the post-start read finished or cancel won it. What
    // the shutdown returns admits the next host in this process, or shows
    // that none can start (`TOR_PERSONA_HOST_ROUND.md` §1.2).
    let tor_gone = hold.settle(host.shutdown().await);
    // The wallet's own record of the same: a host not proven gone keeps the
    // lane from reading down, so no gap is drawn and no unstake reads its
    // onion as dropped (SV-Q5, SV-Q7).
    lane.host_ended(tor_gone.is_ok());
    // The instance's waits were owned on this engine; its run has returned
    // or was lost, and either way nothing waits on it now.
    drop(engine);
    // Awaited, not aborted. Cancel has fired, so a clean translator settles
    // not-serving and defuses its guard. Abort would drop that guard as
    // check-stopped and skip the reason. A panicked translator has already
    // said check-stopped; the join error is that panic, and teardown still
    // finishes.
    let _translator = posture.await;
    // The onion producer the same way: cancelled, so it writes not-serving
    // and defuses its guard.
    let _onion = onion.await;
    // The tip watch gives a wake it told with no epoch the wallet's own
    // before it goes, so the alarm can still be cleared.
    let _tip_watch = tip_watch.await;
    // Drain the probes that were spawned, and the priority warning, before
    // disarming. A late measured reading must not overwrite `NotServing`
    // after the host is gone, and a warning already woken must be said
    // before this task returns — dropping the join handle would detach it.
    // Cancel has already fired; the warning task prefers a ready refusal
    // over that cancel, so the line is not lost on the way out. A cancel
    // during the post-start read never spawned the probes.
    if let Some(disk) = disk {
        let _disk = disk.await;
    }
    if let Some(health) = health {
        let _health = health.await;
    }
    let _priority_warning = priority_warning.await;
    // Nothing is watched once the host is gone. Disarm rather than clear: a
    // closed wallet is not a healthy serve-set, and a live pruned-bytes report
    // stays live because nothing observed it fixed.
    alarms.report_host_down();
    if tor_gone.is_err() {
        // Said after the rows are disarmed, so it is what the board reads:
        // nothing proves this host's Tor has gone, and no host can start in
        // this process again.
        alarms.report_tor_unproven();
    }
    guard.defuse();
    // The posture, by contrast, IS cleared: it is a statement about what is
    // being served, and after teardown nothing is. Leaving the last value
    // would have `staking_info` report a posture for a host that has
    // stopped — the same false-healthy reading the alarm board refuses.
    // The send outcome is deliberately unused: a dropped receiver means the
    // embedder released the handle, which is a wallet closing rather than a
    // serving fault.
    let _sent = serving_posture.send(None);
    // So are the cut totals: they are this host's, and it has stopped.
    let _sent = serving_cuts.send(None);
}

/// Publish what the host is currently obligated to serve, read from the
/// live witness.
///
/// The witness is the one authority for the arm — `ServeSet::obligation()`
/// is the single match site `shekyl-p-host` exposes for exactly this, so a
/// second derivation cannot disagree with the one the serving side uses.
/// Send failures are ignored: a dropped receiver means the embedder let the
/// handle go, which is a wallet closing, not a serving fault.
///
/// Returns, from the same witness, whether the persona owes reads now: whether
/// its obligation is non-empty
/// ([`ServeSet::is_empty`](shekyl_p_host::ServeSet::is_empty)). A persona with
/// no bond record owes nothing, and a complete tree over a store that has
/// frozen nothing reports an empty prefix; neither owes reads, so a sleep
/// under it costs nothing and is not told.
#[must_use = "what the persona owes is the tip watch's"]
fn publish_posture<P>(
    serving_posture: &watch::Sender<Option<ServingPosture>>,
    host: &PersonaServingHost<P>,
) -> bool
where
    P: ServeSetPinner,
{
    let pinned = host.pinned_serve_set();
    let posture = match pinned.serve_set().obligation() {
        ServeObligation::NoBond => None,
        ServeObligation::ShardList(_) => Some(ServingPosture::Market),
        ServeObligation::CompleteTreePrefix { .. } => Some(ServingPosture::SupportCompleteTree),
    };
    let _sent = serving_posture.send(posture);
    !pinned.serve_set().is_empty()
}

/// Run one refresh and read the tripwire, producing the observation the alarm
/// board consumes. Every arm is a reading, never a decision — the mapping from
/// readings to alarms is `shekyl-operator-alarm`'s, so this function cannot
/// disagree with the tor producer about what an alarm means.
async fn observe<P>(
    host: &PersonaServingHost<P>,
    bound: StalenessBound,
    synced: &SyncedHeight,
) -> ServeSetObservation
where
    P: ServeSetPinner,
{
    if let Err(e) = host.refresh().await {
        return ServeSetObservation::RefreshFailed {
            already_pruned: match e {
                PinError::MembersAlreadyPruned { shard_ids } => Some(count(shard_ids.len())),
                _ => None,
            },
        };
    }
    read(host, bound, synced).await
}

/// Read the current witness without refreshing.
///
/// Split from [`observe`] for the post-start report: the host has just pinned,
/// so the state is known and a refresh would only re-derive it. Keeping the two
/// separate is also what stops "report the current state" from silently
/// acquiring a network round trip later. Its reads are of the local store,
/// through the curve-tree actor.
async fn read<P>(
    host: &PersonaServingHost<P>,
    bound: StalenessBound,
    synced: &SyncedHeight,
) -> ServeSetObservation
where
    P: ServeSetPinner,
{
    let pinned = host.pinned_serve_set();
    if !caught_up(&pinned, synced().await) {
        return ServeSetObservation::CatchingUp;
    }

    match host.staleness(bound).await {
        Ok(staleness) => ServeSetObservation::Refreshed {
            staleness,
            already_pruned: count(pinned.already_pruned().len()),
        },
        Err(_) => ServeSetObservation::RefreshFailed {
            already_pruned: None,
        },
    }
}

/// Saturating member count — the board's vocabulary is `u32`, and a serve-set
/// with more than `u32::MAX` terminally-pruned members is a store that has
/// bigger problems than the width of this counter.
fn count(members: usize) -> u32 {
    u32::try_from(members).unwrap_or(u32::MAX)
}

/// Say the one priority warning, then return.
///
/// The refusal arm is first and the select is biased. Teardown fires
/// `cancel` and then awaits this task; when both are ready, the refusal
/// is the line the operator gets. A cancel that won that race would drop
/// it. No cause, and a fired cancel, returns without a line.
fn spawn_priority_warning(failures: PriorityFailures, cancel: CancellationToken) -> JoinHandle<()> {
    tokio::spawn(async move {
        tokio::select! {
            biased;
            cause = failures.until_first_refusal() => {
                let line = priority_refusal_line(&cause);
                tracing::warn!("{line}");
            }
            () = cancel.cancelled() => {}
        }
    })
}

/// The one warning a host gets when the OS refused to lower a serving
/// thread's CPU priority.
///
/// Names the first cause the platform gave and where the count is, and
/// says serving continues — the operator's next action is to read the
/// count, not to restart anything (rule 82). Said once: the counter keeps
/// that cause and wakes this one task.
fn priority_refusal_line(cause: &str) -> String {
    format!(
        "the OS refused to lower a serving thread's CPU priority ({cause}); it serves at normal \
         priority, and the count of such threads is on the serving status as \
         serving_priority_not_lowered"
    )
}

/// The serving task's start row, cleared when the task ends by any path
/// (`serving_start`): a start nobody is making is not held.
struct StartRow<'a>(&'a OperatorAlarms);

impl Drop for StartRow<'_> {
    fn drop(&mut self) {
        shekyl_operator_alarm::serving_start::apply(
            self.0,
            shekyl_operator_alarm::serving_start::ServingStartObservation::Ended,
        );
    }
}

/// A started host and what was started with it.
struct Started<P: ServeSetPinner> {
    host: PersonaServingHost<P>,
    /// The timing engine the instance's waits are owned on.
    engine: EngineService<MonotonicClock>,
    /// The process's admission, held until the shutdown settles it.
    hold: Hold,
    /// Counts the wakes the instance says.
    wakes: watch::Receiver<u64>,
}

/// Start the host, reporting whichever condition prevented it.
///
/// **One attempt per start call, deliberately.** `PersonaServingHost::start`
/// consumes its inputs by value, so a retry *here* would have to rebuild
/// them, and this task is not the thing that knows how: a loop in this
/// function could only silently rebuild a *different* place from the one the
/// wallet was opened with. A failed start therefore ends this task with the
/// reason on the board. Retry **across** calls belongs to the cadence driver's
/// serving-liveness leg (`ENGINE_CADENCE_DRIVER.md` §3 leg 2), which observes
/// the dead task and makes a fresh `start_serving_if_staker` attempt per chain
/// advance — the one site that does know how to rebuild the inputs.
///
/// The start is admitted by the process ([`Admission`]): one persona's Tor
/// runs in a process at a time. A failed start hands what admitted it back.
/// The timing engine the instance's waits are owned on is started here and
/// returned with the host, which it outlives.
///
/// Whether the serving socket was made is said on the starter's report,
/// `start`: a refusal raises its row and a host that started clears it.
/// Every other outcome, a start held or a fault of another kind, leaves
/// it as it stands.
async fn start_host<P>(
    tor: TorPlace,
    serving: PersonaServing,
    pinner: P,
    alarms: &OperatorAlarms,
    start: &StartReport,
    priority_failures: &PriorityFailures,
    admission: &'static Admission,
) -> Option<Started<P>>
where
    P: ServeSetPinner + Send + Sync + 'static,
{
    let (hold, predecessor) = match admission.claim() {
        Ok(claimed) => claimed,
        Err(NotAdmitted::Held) => {
            // Another wallet in this process is serving. The rows stay
            // not-serving, which is what this wallet is.
            tracing::warn!(
                "the staking service did not start: another wallet open in this program \
                 is already serving"
            );
            return None;
        }
        Err(NotAdmitted::Lost) => {
            alarms.report_tor_unproven();
            return None;
        }
    };
    let engine = EngineService::start(MonotonicClock::new());
    let (said_wakes, wakes) = watch::channel(0);
    let tor = tor.into_tor(engine.handle(), said_wakes);
    let started =
        PersonaServingHost::start(tor, serving, pinner, priority_failures, predecessor).await;
    let error = match started {
        Ok(host) => {
            start.started();
            return Some(Started {
                host,
                engine,
                hold,
                wakes,
            });
        }
        Err(StartFailed { error, predecessor }) => {
            hold.hand_back(predecessor);
            error
        }
    };
    match error {
        HostError::Pin(PinError::MembersAlreadyPruned { shard_ids }) => {
            // Terminal by the store's own contract: chain replay, not retry.
            // Latched, so it outlives the task that reported it.
            report(
                alarms,
                ServeSetObservation::RefreshFailed {
                    already_pruned: Some(count(shard_ids.len())),
                },
            );
            None
        }
        HostError::Tor(_) => {
            // The instance did not start: its directory is held by another
            // program or open to another account, or the process refused
            // it. That is the transport's row, with the kind as its cause,
            // and no fault of the serve set's.
            if let Some(fault) = error.tor_fault() {
                alarms.report_tor_not_started(fault);
            }
            None
        }
        #[cfg(unix)]
        HostError::NoSessionDirectory | HostError::PortLine(_) | HostError::Socket(_) => {
            // The serving socket could not be made (`SERVE_TARGET_SOCKET.md`
            // §4.6): nothing serves until the operator acts. The board
            // says the cause keyword; the line says the rule the place
            // broke, and neither names the path (hard invariant 5). The
            // serve set's row is not this fault's: the set was never read.
            tracing::warn!(%error, "staking: the serving host did not start");
            if let Some(cause) = error.socket_fault() {
                start.refused(cause);
            }
            None
        }
        HostError::Pin(_) | HostError::Bind { .. } => {
            // A dead curve-tree actor, an unreachable daemon, a serving
            // runtime that could not be built. Nothing serves until the
            // operator acts, and the board is where they find out.
            report(
                alarms,
                ServeSetObservation::RefreshFailed {
                    already_pruned: None,
                },
            );
            None
        }
    }
}

/// Whether the wallet has synced close enough to the chain for the staleness
/// bound to mean anything (`WSS-Q18`).
///
/// `as_of_height` is the chain height the bond record was read at, off the
/// witness; `synced` is how far this wallet has scanned. The body store holds
/// no chain position, and whether it holds the bonded shards is the
/// reconcile's question (`WSS-Q17`), so the store is not read here. A
/// wallet with nothing scanned (`None`, a rescan under way) is not caught
/// up.
fn caught_up(pinned: &PinnedServeSet, synced: Option<shekyl_types::BlockHeight>) -> bool {
    let chain = pinned.serve_set().as_of_height().to_raw();
    synced.is_some_and(|synced| chain.saturating_sub(synced.to_raw()) <= CAUGHT_UP_SLACK_BLOCKS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_priority_refusal_line_names_the_cause_and_where_the_count_is() {
        let cause = "this platform has no per-thread priority under normal scheduling";
        let line = priority_refusal_line(cause);
        assert!(
            line.contains("no per-thread priority under normal scheduling"),
            "{line}"
        );
        assert!(line.contains("serving_priority_not_lowered"), "{line}");
    }

    /// The bound is derived from the cadence and the chain's block target, not
    /// picked — so a change to either moves it, and a mis-wired zero target is
    /// a loud panic rather than a plausible-looking number.
    #[test]
    fn the_staleness_bound_is_derived_from_cadence_and_block_target() {
        // Ten refreshes at a cadence of two blocks' worth of wall clock.
        let cfg = ServingConfig::production(Duration::from_secs(240), 120);
        assert_eq!(
            cfg.staleness_bound.get(),
            STALENESS_BOUND_REFRESHES * 2,
            "k refreshes x blocks-per-cadence",
        );

        // A cadence shorter than one block still bounds at one block per
        // refresh: a floor of zero would alarm on every tick.
        let fast = ServingConfig::production(Duration::from_secs(5), 120);
        assert_eq!(fast.staleness_bound.get(), STALENESS_BOUND_REFRESHES);
    }

    #[test]
    #[should_panic(expected = "block target must be positive")]
    fn a_zero_block_target_is_refused_rather_than_defaulted() {
        let _ = ServingConfig::production(Duration::from_secs(60), 0);
    }

    #[test]
    fn production_carries_the_gate6_launch_window() {
        let cfg = ServingConfig::production(Duration::from_secs(60), 120);
        assert_eq!(
            cfg.launch_window, DEFAULT_SERVING_LAUNCH_WINDOW,
            "the §10.9 standoff is not something a caller opts into",
        );
        assert!(
            cfg.launch_window > Duration::ZERO,
            "a zero standoff would co-time the onion with principal sync",
        );
    }
}

#[cfg(test)]
#[path = "task_lifecycle.rs"]
pub(crate) mod lifecycle_tests;

/// What the starter holds across the task's life: its lane claim and the
/// serving-socket row.
#[cfg(test)]
#[path = "task_starter.rs"]
mod starter_tests;
