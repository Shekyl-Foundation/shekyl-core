// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Scheduler tests for the engine cadence driver (`engine/cadence/`).
//!
//! Wired as a `#[path]` child of `cadence::tests`, so `use super::*`
//! resolves into the driver module and private items stay testable.
//! The serving-liveness and claim legs keep their suites beside
//! themselves (`serving_liveness_tests.rs`, `claim_tests.rs`).

use std::collections::VecDeque;
use std::sync::Mutex;

use shekyl_operator_alarm::{AlarmCondition, Arming, CadencePark, OperatorAlarm, WatchedRows};

use super::*;

/// A scripted tip source: pops one poll result per call and reports
/// the engine gone when the script runs out, so the loop (and the
/// test) terminates deterministically.
fn scripted(polls: Vec<TipPoll>) -> impl FnMut() -> std::future::Ready<TipPoll> + Send + 'static {
    let mut script: VecDeque<TipPoll> = polls.into();
    move || std::future::ready(script.pop_front().unwrap_or(TipPoll::EngineGone))
}

/// [`scripted`], with each poll one production poll interval later on
/// `clock`: the loop ages the stall on that clock, not on tokio's.
fn scripted_on(
    clock: shekyl_timing_engine::ManualClock,
    polls: Vec<TipPoll>,
) -> impl FnMut() -> std::future::Ready<TipPoll> + Send + 'static {
    use shekyl_timing_engine::{Clock, Tick};
    let mut script: VecDeque<TipPoll> = polls.into();
    move || {
        clock.set(Tick::new(clock.now().get() + POLL_NANOS));
        std::future::ready(script.pop_front().unwrap_or(TipPoll::EngineGone))
    }
}

/// One poll interval of the stall tests, in the clock's nanoseconds.
const POLL_NANOS: u64 = 60 * 1_000_000_000;

fn hand_clock() -> shekyl_timing_engine::ManualClock {
    shekyl_timing_engine::ManualClock::new(shekyl_timing_engine::Tick::new(0))
}

/// A schedule that fires immediately, every time; the scripted tip
/// source is what bounds the loop.
struct EagerSchedule;
impl ScanSchedule for EagerSchedule {
    fn next_tick(&mut self) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }
}

/// Records `(name, tip)` per fire into a shared log.
struct RecordingLeg {
    name: &'static str,
    log: Arc<Mutex<Vec<(&'static str, u64)>>>,
    parked: WatchedRows,
    panic_on_fire: bool,
    follows_top: bool,
}

impl RecordingLeg {
    fn recording(
        name: &'static str,
        log: &Arc<Mutex<Vec<(&'static str, u64)>>>,
    ) -> Box<dyn CadenceLeg> {
        Box::new(Self {
            name,
            log: Arc::clone(log),
            parked: WatchedRows::NONE,
            panic_on_fire: false,
            follows_top: false,
        })
    }

    /// [`Self::recording`] for a leg that also follows the daemon's top, as
    /// the sync leg does: each top it is handed is logged as `("top", count)`.
    fn following(
        name: &'static str,
        log: &Arc<Mutex<Vec<(&'static str, u64)>>>,
    ) -> Box<dyn CadenceLeg> {
        Box::new(Self {
            name,
            log: Arc::clone(log),
            parked: WatchedRows::NONE,
            panic_on_fire: false,
            follows_top: true,
        })
    }
}

impl CadenceLeg for RecordingLeg {
    fn name(&self) -> &'static str {
        self.name
    }

    fn park_conditions(&self) -> WatchedRows {
        self.parked
    }

    fn follow_top(
        &mut self,
        top: ObservedTop,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + Send + 'static>>> {
        let log = Arc::clone(&self.log);
        self.follows_top.then(|| {
            Box::pin(async move {
                log.lock().expect("test log lock").push(("top", top.count));
            }) as Pin<Box<dyn Future<Output = ()> + Send + 'static>>
        })
    }

    fn fire(&mut self, tip: u64) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        let log = Arc::clone(&self.log);
        let name = self.name;
        let panic_on_fire = self.panic_on_fire;
        Box::pin(async move {
            if panic_on_fire {
                panic!("scripted leg panic");
            }
            log.lock().expect("test log lock").push((name, tip));
        })
    }
}

/// Delegating wrapper that proves a production leg is invoked — used
/// by the registry test so the assertion runs against the real
/// [`production_legs`] registry, not a stand-in.
struct Witness {
    inner: Box<dyn CadenceLeg>,
    log: Arc<Mutex<Vec<(&'static str, u64)>>>,
}

impl CadenceLeg for Witness {
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    fn park_conditions(&self) -> WatchedRows {
        self.inner.park_conditions()
    }

    fn follow_top(
        &mut self,
        top: ObservedTop,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + Send + 'static>>> {
        self.inner.follow_top(top)
    }

    fn fire(&mut self, tip: u64) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        self.log
            .lock()
            .expect("test log lock")
            .push((self.inner.name(), tip));
        self.inner.fire(tip)
    }
}

fn drive(
    polls: Vec<TipPoll>,
    legs: Vec<Box<dyn CadenceLeg>>,
    stall_horizon: Duration,
) -> CadenceHandle {
    drive_on(Arc::new(OperatorAlarms::new()), polls, legs, stall_horizon)
}

/// [`drive`] onto a board the test keeps.
fn drive_on(
    alarms: Arc<OperatorAlarms>,
    polls: Vec<TipPoll>,
    legs: Vec<Box<dyn CadenceLeg>>,
    stall_horizon: Duration,
) -> CadenceHandle {
    spawn_cadence_loop(
        EagerSchedule,
        scripted(polls),
        legs,
        alarms,
        stall_horizon,
        ServingSlot::default(),
        crate::engine::body_reconcile::ShardAlarms::default(),
    )
}

#[tokio::test]
async fn fires_only_on_height_advance_first_reading_included() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let handle = drive(
        vec![
            TipPoll::at(10),      // first reading: fires (post-open backlog)
            TipPoll::at(10),      // no advance: quiet
            TipPoll::Unavailable, // no advance: quiet
            TipPoll::at(9),       // below last fired (reorg view): quiet
            TipPoll::at(11),      // advance: fires
        ],
        vec![RecordingLeg::recording("leg", &log)],
        CHAIN_STALL_HORIZON,
    );
    let mut handle = handle;
    handle.join.take().expect("join").await.expect("loop exit");
    assert_eq!(*log.lock().expect("log"), vec![("leg", 10), ("leg", 11)]);
}

/// A synchronized poll whose count did not rise is handed to the legs that
/// follow the daemon's top, every time and not only when the top changed,
/// at the count the poll read; the advance mark stays where it was, so a
/// leg that does not follow the top stays quiet until the count passes the
/// last one it fired at. An unsynchronized poll reaches no follower: a
/// syncing daemon below the wallet is not a fork. Red edits: fire every leg
/// at such a poll; reach none; hand over an unsynchronized top.
#[tokio::test]
async fn a_poll_that_does_not_advance_reaches_only_the_legs_that_follow_the_top() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let other_top = ObservedTop {
        count: 10,
        top_hash: shekyl_types::BlockHash::from_bytes([0x5a; 32]),
    };
    let mut handle = drive(
        vec![
            TipPoll::at(10), // first reading: every leg fires
            TipPoll::at(10), // the same top: the follower is handed it
            TipPoll::Tip {
                top: other_top,
                synchronized: true,
            }, // another top at the same count: the follower
            TipPoll::Tip {
                top: other_top,
                synchronized: false,
            }, // not synchronized: nobody
            TipPoll::at(9),  // shorter: the follower
            TipPoll::Unavailable, // nobody
            TipPoll::at(11), // an advance: every leg fires
        ],
        vec![
            RecordingLeg::recording("leg", &log),
            RecordingLeg::following("sync", &log),
        ],
        CHAIN_STALL_HORIZON,
    );
    handle.join.take().expect("join").await.expect("loop exit");
    assert_eq!(
        *log.lock().expect("log"),
        vec![
            ("leg", 10),
            ("sync", 10),
            ("top", 10),
            ("top", 10),
            ("top", 9),
            ("leg", 11),
            ("sync", 11),
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn watchdog_raises_on_stall_and_clears_on_resume() {
    // A schedule the test can step over paused time: fixed rate at the
    // production poll, with the stall horizon set to two polls.
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut polls = vec![TipPoll::at(5)];
    polls.extend((0..4).map(|_| TipPoll::Unavailable));
    polls.push(TipPoll::at(6));
    polls.push(TipPoll::Unavailable); // one read of the cleared board
    let alarms = Arc::new(OperatorAlarms::new());
    let clock = hand_clock();
    let handle = spawn_cadence_loop_on(
        Arc::new(clock.clone()),
        FixedRateSchedule::new(Duration::from_secs(60)),
        scripted_on(clock, polls),
        vec![RecordingLeg::recording("leg", &log)],
        Arc::clone(&alarms),
        Duration::from_secs(120),
        ServingSlot::default(),
        crate::engine::body_reconcile::ShardAlarms::default(),
    );
    let mut handle = handle;
    handle.join.take().expect("join").await.expect("loop exit");

    // The stall alarm was raised while unavailable and cleared by the
    // resume.
    let board = alarms.board();
    let chain = board.condition(AlarmCondition::ChainProgress);
    assert_eq!(
        chain.arming(),
        Arming::Disarmed(shekyl_operator_alarm::DisarmedReason::Unreported),
        "the loop has ended, so nothing watches chain progress now: a stopped \
         driver must not read armed"
    );
    assert!(
        chain.live().is_none(),
        "advance must clear the stall alarm, got {:?}",
        chain.live()
    );
    // Legs fired exactly on the two advances, never during the stall.
    assert_eq!(*log.lock().expect("log"), vec![("leg", 5), ("leg", 6)]);
}

#[tokio::test(start_paused = true)]
async fn stall_alarm_carries_last_height_and_duration() {
    let alarms = Arc::new(OperatorAlarms::new());
    let clock = hand_clock();
    let handle = spawn_cadence_loop_on(
        Arc::new(clock.clone()),
        FixedRateSchedule::new(Duration::from_secs(60)),
        scripted_on(
            clock,
            vec![
                TipPoll::at(42),
                TipPoll::Unavailable,
                TipPoll::Unavailable,
                TipPoll::Unavailable,
            ],
        ),
        Vec::new(),
        Arc::clone(&alarms),
        Duration::from_secs(120),
        ServingSlot::default(),
        crate::engine::body_reconcile::ShardAlarms::default(),
    );
    let mut handle = handle;
    handle.join.take().expect("join").await.expect("loop exit");

    let board = alarms.board();
    let chain = board.condition(AlarmCondition::ChainProgress);
    match chain.live().map(shekyl_operator_alarm::RaisedAlarm::alarm) {
        Some(OperatorAlarm::ChainProgressStalled {
            last_height,
            stalled_for_secs,
        }) => {
            assert_eq!(last_height, 42);
            assert!(
                stalled_for_secs >= 120,
                "stall duration must cover the horizon, got {stalled_for_secs}"
            );
        }
        other => panic!("expected ChainProgressStalled, got {other:?}"),
    }
}

/// **A wallet that wakes to the tip it slept on reads stalled at once.**
/// The chain went on while the machine slept, so the stall's age counts the
/// sleep: one poll after the wake, with no awake time near the horizon, the
/// board says the chain is not advancing, and for how long it was away.
///
/// Red edit: age the stall on awake time (`now - at`) and no alarm is
/// raised, because only one poll interval of awake time has passed.
#[tokio::test]
async fn a_sleep_counts_toward_the_stall() {
    use shekyl_timing_engine::Clock;
    let alarms = Arc::new(OperatorAlarms::new());
    let clock = hand_clock();
    let slept = clock.clone();
    let mut script: VecDeque<TipPoll> = vec![TipPoll::at(42), TipPoll::at(42)].into();
    let handle = spawn_cadence_loop_on(
        Arc::new(clock.clone()),
        EagerSchedule,
        move || {
            if script.len() == 1 {
                // Eight hours asleep between the two polls, and a second awake.
                slept.sleep(8 * 3_600 * 1_000_000_000);
                slept.set(shekyl_timing_engine::Tick::new(
                    slept.now().get() + 1_000_000_000,
                ));
            }
            std::future::ready(script.pop_front().unwrap_or(TipPoll::EngineGone))
        },
        Vec::new(),
        Arc::clone(&alarms),
        Duration::from_secs(120),
        ServingSlot::default(),
        crate::engine::body_reconcile::ShardAlarms::default(),
    );
    let mut handle = handle;
    handle.join.take().expect("join").await.expect("loop exit");

    let board = alarms.board();
    match board
        .condition(AlarmCondition::ChainProgress)
        .live()
        .map(shekyl_operator_alarm::RaisedAlarm::alarm)
    {
        Some(OperatorAlarm::ChainProgressStalled {
            last_height,
            stalled_for_secs,
        }) => {
            assert_eq!(last_height, 42);
            assert!(stalled_for_secs >= 8 * 3_600, "got {stalled_for_secs}");
        }
        other => panic!("a sleep on a stale tip did not read stalled, got {other:?}"),
    }
}

#[tokio::test]
async fn legs_fire_in_registration_order_every_advance() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let handle = drive(
        vec![TipPoll::at(1), TipPoll::at(2)],
        vec![
            RecordingLeg::recording("retire", &log),
            RecordingLeg::recording("assemble", &log),
        ],
        CHAIN_STALL_HORIZON,
    );
    let mut handle = handle;
    handle.join.take().expect("join").await.expect("loop exit");
    assert_eq!(
        *log.lock().expect("log"),
        vec![
            ("retire", 1),
            ("assemble", 1),
            ("retire", 2),
            ("assemble", 2)
        ]
    );
}

#[tokio::test]
async fn panicking_leg_parks_with_condition_and_others_keep_firing() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let panicker = Box::new(RecordingLeg {
        name: "panicker",
        log: Arc::clone(&log),
        parked: WatchedRows::parked_by(CadencePark::Claim),
        panic_on_fire: true,
        follows_top: false,
    });
    let alarms = Arc::new(OperatorAlarms::new());
    let handle = drive_on(
        Arc::clone(&alarms),
        vec![TipPoll::at(1), TipPoll::at(2)],
        vec![panicker, RecordingLeg::recording("survivor", &log)],
        CHAIN_STALL_HORIZON,
    );
    let mut handle = handle;
    handle.join.take().expect("join").await.expect("loop exit");

    // The survivor fired on both advances; the panicker never recorded
    // (it panicked before logging) and was not re-fired.
    assert_eq!(
        *log.lock().expect("log"),
        vec![("survivor", 1), ("survivor", 2)]
    );
    let board = alarms.board();
    let claim = board.condition(AlarmCondition::EpochClaim);
    assert!(
        matches!(
            claim.arming(),
            Arming::Disarmed(shekyl_operator_alarm::DisarmedReason::DriverLegParked)
        ),
        "panicked leg must park its condition, got {:?}",
        claim.arming()
    );
}

#[tokio::test]
async fn production_legs_are_registered_and_invoked_each_tick() {
    // Against the real production registry, wrapped in witnesses: an
    // empty leg that no-ops must stay distinguishable from a leg never
    // registered (ENGINE_CADENCE_DRIVER.md §7). A dead `Weak` stands in
    // for the engine — the submit-lifecycle leg's upgrade fails and it
    // no-ops, which is exactly the closing-wallet path; the assertion
    // is registration and invocation, not tick effect.
    let dead: Weak<RwLock<Engine<super::super::signer::SoloSigner>>> = Weak::new();
    let log = Arc::new(Mutex::new(Vec::new()));
    let legs: Vec<Box<dyn CadenceLeg>> = production_legs(
        dead,
        &crate::engine::sync::SyncPort::default(),
        &crate::TorFile::discover(),
        &ServingSlot::default(),
        &Arc::new(OperatorAlarms::new()),
        &crate::engine::body_reconcile::ShardAlarms::default(),
    )
    .into_iter()
    .map(|inner| {
        Box::new(Witness {
            inner,
            log: Arc::clone(&log),
        }) as Box<dyn CadenceLeg>
    })
    .collect();
    let handle = drive(
        vec![TipPoll::at(1), TipPoll::at(2)],
        legs,
        CHAIN_STALL_HORIZON,
    );
    let mut handle = handle;
    handle.join.take().expect("join").await.expect("loop exit");
    let fired = log.lock().expect("log").clone();
    for leg in [
        "sync",
        "submit-lifecycle",
        "serving-liveness",
        "pending-outcomes",
        "epoch-claim",
        "stopped-release",
        "body-store",
    ] {
        assert!(
            fired.contains(&(leg, 1)) && fired.contains(&(leg, 2)),
            "{leg} must be registered and invoked on every advance, got {fired:?}"
        );
    }
    // Fire order is the §3 retire-before-assemble registration order.
    assert_eq!(
        fired[..7],
        [
            ("sync", 1),
            ("submit-lifecycle", 1),
            ("serving-liveness", 1),
            ("pending-outcomes", 1),
            ("epoch-claim", 1),
            ("stopped-release", 1),
            ("body-store", 1)
        ],
        "registration order must be preserved per tick"
    );
}

/// Of the production legs, the sync leg alone follows the daemon's top:
/// it checks the ledger's stamp against it (rule 48), and no other leg has
/// anything to do at a count it has already seen. Red edit: drop
/// `SyncLeg`'s `follow_top`.
#[tokio::test]
async fn only_the_production_sync_leg_follows_the_top() {
    let dead: Weak<RwLock<Engine<super::super::signer::SoloSigner>>> = Weak::new();
    let mut legs = production_legs(
        dead,
        &crate::engine::sync::SyncPort::default(),
        &crate::TorFile::discover(),
        &ServingSlot::default(),
        &Arc::new(OperatorAlarms::new()),
        &crate::engine::body_reconcile::ShardAlarms::default(),
    );
    let top = ObservedTop {
        count: 1,
        top_hash: shekyl_types::BlockHash::from_bytes([0x11; 32]),
    };
    let following: Vec<&'static str> = legs
        .iter_mut()
        .filter_map(|leg| leg.follow_top(top).map(|_| leg.name()))
        .collect();
    assert_eq!(following, ["sync"]);
}

#[tokio::test]
async fn engine_gone_exits_the_loop_without_cancel() {
    let handle = drive(vec![TipPoll::EngineGone], Vec::new(), CHAIN_STALL_HORIZON);
    let mut handle = handle;
    // No cancel: the failed upgrade alone must end the task.
    handle.join.take().expect("join").await.expect("loop exit");
}

#[tokio::test]
async fn handle_drop_cancels_the_task() {
    // An endless script (always unavailable) — only the drop ends it.
    let handle = spawn_cadence_loop(
        EagerSchedule,
        || std::future::ready(TipPoll::Unavailable),
        Vec::new(),
        Arc::new(OperatorAlarms::new()),
        CHAIN_STALL_HORIZON,
        ServingSlot::default(),
        crate::engine::body_reconcile::ShardAlarms::default(),
    );
    let cancel_probe = handle.cancel_token.clone();
    drop(handle);
    assert!(cancel_probe.is_cancelled(), "drop must fire the token");
}

#[tokio::test]
async fn shutdown_awaits_task_exit() {
    let handle = spawn_cadence_loop(
        EagerSchedule,
        || std::future::ready(TipPoll::Unavailable),
        Vec::new(),
        Arc::new(OperatorAlarms::new()),
        CHAIN_STALL_HORIZON,
        ServingSlot::default(),
        crate::engine::body_reconcile::ShardAlarms::default(),
    );
    handle.shutdown().await;
}

/// A leg whose only job is proving [`CadenceLeg::teardown`] runs.
struct TeardownProbe {
    log: Arc<Mutex<Vec<&'static str>>>,
}

impl CadenceLeg for TeardownProbe {
    fn name(&self) -> &'static str {
        "teardown-probe"
    }

    fn park_conditions(&self) -> WatchedRows {
        WatchedRows::NONE
    }

    fn fire(&mut self, _tip: u64) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        Box::pin(async {})
    }

    fn teardown(self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        Box::pin(async move {
            self.log.lock().expect("probe log").push("torn-down");
        })
    }
}

#[tokio::test]
async fn leg_teardown_runs_before_shutdown_returns() {
    // Cancellation path: shutdown must observe the teardown, not race it.
    let log = Arc::new(Mutex::new(Vec::new()));
    let handle = spawn_cadence_loop(
        EagerSchedule,
        || std::future::ready(TipPoll::Unavailable),
        vec![Box::new(TeardownProbe {
            log: Arc::clone(&log),
        }) as Box<dyn CadenceLeg>],
        Arc::new(OperatorAlarms::new()),
        CHAIN_STALL_HORIZON,
        ServingSlot::default(),
        crate::engine::body_reconcile::ShardAlarms::default(),
    );
    handle.shutdown().await;
    assert_eq!(*log.lock().expect("probe log"), vec!["torn-down"]);
}

#[tokio::test]
async fn leg_teardown_runs_on_engine_gone_too() {
    // The close path that never calls shutdown: the failed upgrade exits
    // the loop, and anything a leg holds must still wind down.
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut handle = drive(
        vec![TipPoll::EngineGone],
        vec![Box::new(TeardownProbe {
            log: Arc::clone(&log),
        }) as Box<dyn CadenceLeg>],
        CHAIN_STALL_HORIZON,
    );
    handle.join.take().expect("join").await.expect("loop exit");
    assert_eq!(*log.lock().expect("probe log"), vec!["torn-down"]);
}
