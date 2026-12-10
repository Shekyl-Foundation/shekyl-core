// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Unit tests for the engine cadence driver (`engine/cadence/`).
//!
//! Wired as a `#[path]` child of `cadence::tests`, so `use super::*`
//! resolves into the driver module and private items stay testable;
//! the sibling file exists so the decomposition ratchet counts the
//! workflow file, not its test suite (the `proofs_tests.rs` pattern).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Mutex;

use shekyl_operator_alarm::{AlarmCondition, Arming, CadencePark, OperatorAlarm, WatchedRows};

use shekyl_engine_state::pscan_state::PScanState;
use shekyl_types::{PCanonicalId, PSlot};

use super::release::tests::bonded;
use super::*;

/// A scripted tip source: pops one poll result per call and reports
/// the engine gone when the script runs out, so the loop (and the
/// test) terminates deterministically.
fn scripted(polls: Vec<TipPoll>) -> impl FnMut() -> std::future::Ready<TipPoll> + Send + 'static {
    let mut script: VecDeque<TipPoll> = polls.into();
    move || std::future::ready(script.pop_front().unwrap_or(TipPoll::EngineGone))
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
/// by the leg-4 slot test so the assertion runs against the real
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
            TipPoll::Height(10),  // first reading: fires (post-open backlog)
            TipPoll::Height(10),  // no advance: quiet
            TipPoll::Unavailable, // no advance: quiet
            TipPoll::Height(9),   // below last fired (reorg view): quiet
            TipPoll::Height(11),  // advance: fires
        ],
        vec![RecordingLeg::recording("leg", &log)],
        CHAIN_STALL_HORIZON,
    );
    let mut handle = handle;
    handle.join.take().expect("join").await.expect("loop exit");
    assert_eq!(*log.lock().expect("log"), vec![("leg", 10), ("leg", 11)]);
}

#[tokio::test(start_paused = true)]
async fn watchdog_raises_on_stall_and_clears_on_resume() {
    // A schedule the test can step over paused time: fixed rate at the
    // production poll, with the stall horizon set to two polls.
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut polls = vec![TipPoll::Height(5)];
    polls.extend((0..4).map(|_| TipPoll::Unavailable));
    polls.push(TipPoll::Height(6));
    polls.push(TipPoll::Unavailable); // one read of the cleared board
    let alarms = Arc::new(OperatorAlarms::new());
    let handle = spawn_cadence_loop(
        FixedRateSchedule::new(Duration::from_secs(60)),
        scripted(polls),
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
    let handle = spawn_cadence_loop(
        FixedRateSchedule::new(Duration::from_secs(60)),
        scripted(vec![
            TipPoll::Height(42),
            TipPoll::Unavailable,
            TipPoll::Unavailable,
            TipPoll::Unavailable,
        ]),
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

#[tokio::test]
async fn legs_fire_in_registration_order_every_advance() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let handle = drive(
        vec![TipPoll::Height(1), TipPoll::Height(2)],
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
    });
    let alarms = Arc::new(OperatorAlarms::new());
    let handle = drive_on(
        Arc::clone(&alarms),
        vec![TipPoll::Height(1), TipPoll::Height(2)],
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
        vec![TipPoll::Height(1), TipPoll::Height(2)],
        legs,
        CHAIN_STALL_HORIZON,
    );
    let mut handle = handle;
    handle.join.take().expect("join").await.expect("loop exit");
    let fired = log.lock().expect("log").clone();
    for leg in [
        "submit-lifecycle",
        "serving-liveness",
        "terminal-reject",
        "pending-outcomes",
        "stopped-release",
        "epoch-claim",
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
            ("submit-lifecycle", 1),
            ("serving-liveness", 1),
            ("terminal-reject", 1),
            ("pending-outcomes", 1),
            ("stopped-release", 1),
            ("epoch-claim", 1),
            ("body-store", 1)
        ],
        "registration order must be preserved per tick"
    );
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

/// A schedule the test steps by hand: one tick per `send`, pending
/// forever once the sender drops (the loop then ends via cancel or
/// engine-gone). This is what lets a test interleave its own actions —
/// killing the serving task — between ticks deterministically.
struct StepSchedule(tokio::sync::mpsc::UnboundedReceiver<()>);

impl ScanSchedule for StepSchedule {
    fn next_tick(&mut self) -> impl Future<Output = ()> + Send {
        let recv = self.0.recv();
        async move {
            if recv.await.is_none() {
                std::future::pending::<()>().await;
            }
        }
    }
}

/// Poll `probe` until it returns true or the budget runs out. The
/// serving task's exit and the leg's restart are both asynchronous to
/// the test; this is the bounded wait that observes them.
async fn eventually(mut probe: impl FnMut() -> bool, what: &str) {
    for _ in 0..500 {
        if probe() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for: {what}");
}

/// Leg 2 end-to-end (`ENGINE_CADENCE_DRIVER.md` §3 leg 2, §7): against a
/// real staker engine, the serving-liveness leg starts the host when the
/// slot is empty, no-ops while it is live, and — the fire-once fix —
/// restarts it after the running task dies mid-session.
#[tokio::test(flavor = "multi_thread")]
async fn serving_liveness_leg_starts_and_restarts_a_dead_serving_task() {
    let (_tmp, engine) = crate::engine::test_support::staker_engine(3, 11).await;
    crate::engine::test_support::serve_persona(&engine, 3).await;
    let arc = Arc::new(RwLock::new(engine));

    let slot = ServingSlot::default();
    let alarms = Arc::new(OperatorAlarms::new());
    let legs = production_legs(
        Arc::downgrade(&arc),
        &crate::TorFile::discover(),
        &slot,
        &alarms,
        &crate::engine::body_reconcile::ShardAlarms::default(),
    );
    let (tick, rx) = tokio::sync::mpsc::unbounded_channel();
    let heights = std::sync::atomic::AtomicU64::new(0);
    let handle = spawn_cadence_loop(
        StepSchedule(rx),
        move || {
            let h = heights.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            std::future::ready(TipPoll::Height(h))
        },
        legs,
        alarms,
        CHAIN_STALL_HORIZON,
        Arc::clone(&slot),
        crate::engine::body_reconcile::ShardAlarms::default(),
    );

    // Tick 1: the slot is empty, the predicate holds, the leg starts
    // the host.
    tick.send(()).expect("loop alive");
    eventually(
        || {
            slot.lock()
                .expect("slot")
                .as_ref()
                .is_some_and(ServingHandle::is_live)
        },
        "leg 2 to start the serving host from an empty slot",
    )
    .await;

    // Kill the running task in place (a panic/Tor-drop stand-in),
    // leaving the dead handle parked — the died-later case the
    // unregister design could not recover.
    slot.lock()
        .expect("slot")
        .as_ref()
        .expect("parked handle")
        .cancel();
    eventually(
        || {
            slot.lock()
                .expect("slot")
                .as_ref()
                .is_some_and(|h| !h.is_live())
        },
        "the cancelled serving task to read dead",
    )
    .await;

    // Tick 2: the predicate holds again (obligation exists, task not
    // live); the leg reaps the dead handle and starts a fresh host.
    tick.send(()).expect("loop alive");
    eventually(
        || {
            slot.lock()
                .expect("slot")
                .as_ref()
                .is_some_and(ServingHandle::is_live)
        },
        "leg 2 to reap the dead handle and restart the host",
    )
    .await;

    // Shutdown tears the restarted host down via the leg's teardown and
    // releases the engine's serving slot guard.
    handle.shutdown().await;
    assert!(
        !arc.read().await.open_slots.serving.is_claimed(),
        "driver shutdown must wind the serving task down and release its slot"
    );
}

/// A persona's onion comes up at its due (`SINGLE_STAKE_ENTRY.md` SV-Q4,
/// §4.2): the post that waits on it is signed at the due block, and the
/// chain need not advance again before it is sent. Leg 2 starts the host
/// when the persona begins serving, and stops it when the persona stops,
/// with no tick between.
#[tokio::test(flavor = "multi_thread")]
async fn serving_liveness_leg_follows_the_serving_slot_between_ticks() {
    let (_tmp, engine) = crate::engine::test_support::staker_engine(3, 23).await;
    let stake = engine.stake_handle().expect("staker has a StakeEngine");
    let arc = Arc::new(RwLock::new(engine));

    let slot = ServingSlot::default();
    let alarms = Arc::new(OperatorAlarms::new());
    let legs = production_legs(
        Arc::downgrade(&arc),
        &crate::TorFile::discover(),
        &slot,
        &alarms,
        &crate::engine::body_reconcile::ShardAlarms::default(),
    );
    let (tick, rx) = tokio::sync::mpsc::unbounded_channel();
    let ticks = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let polled = Arc::clone(&ticks);
    let handle = spawn_cadence_loop(
        StepSchedule(rx),
        move || {
            let h = polled.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            std::future::ready(TipPoll::Height(h))
        },
        legs,
        alarms,
        CHAIN_STALL_HORIZON,
        Arc::clone(&slot),
        crate::engine::body_reconcile::ShardAlarms::default(),
    );

    // The one tick: nothing serves yet, so the leg starts nothing.
    tick.send(()).expect("loop alive");
    eventually(
        || ticks.load(std::sync::atomic::Ordering::SeqCst) >= 1,
        "the one tick to poll the tip",
    )
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(slot.lock().expect("slot").is_none(), "nothing serves yet");

    stake
        .begin_serving(shekyl_types::PSlot::from_raw(3))
        .await
        .expect("persona 3 begins serving at its due");
    eventually(
        || {
            slot.lock()
                .expect("slot")
                .as_ref()
                .is_some_and(|h| h.is_live() && h.p_slot() == shekyl_types::PSlot::from_raw(3))
        },
        "leg 2 to start persona 3's host with no further tick",
    )
    .await;

    stake
        .end_serving(shekyl_types::PSlot::from_raw(3))
        .await
        .expect("persona 3 stops serving");
    eventually(
        || slot.lock().expect("slot").is_none(),
        "leg 2 to stop persona 3's host with no further tick",
    )
    .await;
    assert_eq!(
        ticks.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the host followed the serving slot, not the chain"
    );

    handle.shutdown().await;
    assert!(
        !arc.read().await.open_slots.serving.is_claimed(),
        "driver shutdown released the engine's serving slot"
    );
}

/// At most one persona serves (`SINGLE_STAKE_ENTRY.md` SV-Q4): once the
/// running host's persona stops serving, the next fire of leg 2 shuts the
/// host down and releases the engine's serving slot, and with no persona
/// serving it starts nothing in its place.
#[tokio::test(flavor = "multi_thread")]
async fn serving_liveness_leg_stops_the_host_of_a_persona_that_stopped() {
    let (_tmp, engine) = crate::engine::test_support::staker_engine(3, 19).await;
    crate::engine::test_support::serve_persona(&engine, 3).await;
    let stake = engine.stake_handle().expect("staker has a StakeEngine");
    let arc = Arc::new(RwLock::new(engine));

    let slot = ServingSlot::default();
    let alarms = Arc::new(OperatorAlarms::new());
    let legs = production_legs(
        Arc::downgrade(&arc),
        &crate::TorFile::discover(),
        &slot,
        &alarms,
        &crate::engine::body_reconcile::ShardAlarms::default(),
    );
    let (tick, rx) = tokio::sync::mpsc::unbounded_channel();
    let heights = std::sync::atomic::AtomicU64::new(0);
    let handle = spawn_cadence_loop(
        StepSchedule(rx),
        move || {
            let h = heights.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            std::future::ready(TipPoll::Height(h))
        },
        legs,
        alarms,
        CHAIN_STALL_HORIZON,
        Arc::clone(&slot),
        crate::engine::body_reconcile::ShardAlarms::default(),
    );

    tick.send(()).expect("loop alive");
    eventually(
        || {
            slot.lock()
                .expect("slot")
                .as_ref()
                .is_some_and(ServingHandle::is_live)
        },
        "leg 2 to start the serving persona's host",
    )
    .await;

    stake
        .end_serving(shekyl_types::PSlot::from_raw(3))
        .await
        .expect("stop serving persona 3");
    tick.send(()).expect("loop alive");
    // The leg takes the handle out of the slot before it awaits the
    // shutdown, so the lane is released after the slot empties.
    let lane = arc.read().await.open_slots.serving.clone();
    eventually(
        || slot.lock().expect("slot").is_none() && !lane.is_claimed(),
        "leg 2 to stop the host of the persona that stopped serving and release the lane",
    )
    .await;

    // A further fire with no serving persona starts nothing.
    tick.send(()).expect("loop alive");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(slot.lock().expect("slot").is_none(), "nothing serves now");

    handle.shutdown().await;
}

/// Leg 3's refusal taxonomy (`ENGINE_CADENCE_DRIVER.md` §4): yields,
/// idle, and value-deferral are policy outcomes, never faults — and
/// everything else is one.
#[test]
fn claim_classify_maps_the_refusal_taxonomy() {
    use super::super::claim_dispatch::{ClaimTickOutcome, EmissionClaimRequestError as E};
    use super::super::claim_orchestrator::ClaimOrchestrationError as O;
    use super::super::emission_claim::EmissionClaimError as C;
    use super::super::stake_engine::StakeEngineError as SE;

    assert!(matches!(
        E::ClaimPending.tick_outcome(),
        ClaimTickOutcome::Yield
    ));
    assert!(matches!(
        E::InputRaced.tick_outcome(),
        ClaimTickOutcome::Yield
    ));
    assert!(matches!(
        E::ForegroundHold.tick_outcome(),
        ClaimTickOutcome::Yield
    ));
    assert!(matches!(
        E::Claim(O::Stake(SE::EmissionClaim(C::NoClaimableEpochs))).tick_outcome(),
        ClaimTickOutcome::Idle
    ));
    // The orchestrator sizes the claim before the actor, so the same two
    // outcomes arrive as `Shape` on the production path.
    assert!(matches!(
        E::Claim(O::Shape(C::NoClaimableEpochs)).tick_outcome(),
        ClaimTickOutcome::Idle
    ));
    let deferred_epochs = vec![(7, 100), (8, 200)];
    for deferred in [
        E::Claim(O::Stake(SE::EmissionClaim(C::ValueDeferred {
            value_deferred: deferred_epochs.clone(),
            total_reward: 300,
            fee: 1_000,
        }))),
        E::Claim(O::Shape(C::ValueDeferred {
            value_deferred: deferred_epochs.clone(),
            total_reward: 300,
            fee: 1_000,
        })),
    ] {
        match deferred.tick_outcome() {
            ClaimTickOutcome::Deferred(held) => assert_eq!(held, deferred_epochs),
            _ => panic!("ValueDeferred must classify as Deferred"),
        }
    }
    assert!(matches!(
        E::NotStaker.tick_outcome(),
        ClaimTickOutcome::Fault
    ));
}

/// §4 evaluate-and-forfeit: a claimant's completed evaluation forfeits a
/// previously-held epoch only when it is missing from both new sets
/// *and* expired — an unexpired missing epoch is next close's problem,
/// and a still-held epoch is never a forfeit.
#[test]
fn claimant_complete_forfeits_only_expired_missing_epochs() {
    let settled = 1_000;
    let floor = shekyl_archival_retention::claim_window_floor(
        settled,
        shekyl_archival_retention::archival_params(),
    );
    assert!(floor > 1, "test needs room below the claim window");
    let expired = floor - 1;
    let unexpired = settled - 1;
    let slot = PSlot::from_raw(3);

    let alarms = OperatorAlarms::new();
    let state = std::sync::Mutex::new(ClaimLegState {
        held: [(
            slot,
            vec![(expired, 111), (unexpired, 222), (settled - 2, 333)],
        )]
        .into(),
        consecutive_faults: 2,
        ..ClaimLegState::default()
    });
    // The new evaluation claims one held epoch, re-defers nothing, and
    // drops the other two: one expired (forfeit), one not (no record).
    claimant_complete(&state, &alarms, settled, slot, &[settled - 2], Vec::new());
    evaluation_complete(&state, &alarms, settled, &[slot].into());

    let s = state.lock().expect("state");
    assert_eq!(s.forfeited_total, 111, "only the expired epoch's reward");
    assert_eq!(s.evaluated_at_epoch, Some(settled));
    assert_eq!(s.consecutive_faults, 0, "completion clears the streak");
    assert!(s.held.is_empty());
    drop(s);

    let board = alarms.board();
    match board
        .condition(AlarmCondition::ClaimForfeiture)
        .live()
        .map(shekyl_operator_alarm::RaisedAlarm::alarm)
    {
        Some(OperatorAlarm::ClaimForfeited {
            epoch,
            forfeited_atomic,
        }) => {
            assert_eq!(epoch, expired);
            assert_eq!(forfeited_atomic, 111, "priced at the held reward");
        }
        other => panic!("expected a ClaimForfeited alarm, got {other:?}"),
    }
    // The claim condition itself reads healthy: forfeiture is its own
    // latched condition, not a claim-backlog fault.
    assert!(
        board.condition(AlarmCondition::EpochClaim).live().is_none(),
        "a completed evaluation reads current on the claim board"
    );
}

/// A persona that stopped claiming can no longer claim what it held, so each
/// held epoch is forfeited at the window floor and the rest are kept until
/// they reach it. A claimant's own held set is its own evaluation's to sweep.
/// Red edit: drop the departed sweep from `evaluation_complete`, and slot 5's
/// expired epoch is never recorded.
#[test]
fn a_departed_persona_forfeits_what_it_held_at_the_floor() {
    let settled = 1_000;
    let floor = shekyl_archival_retention::claim_window_floor(
        settled,
        shekyl_archival_retention::archival_params(),
    );
    let (expired, unexpired) = (floor - 1, settled - 1);
    let (serving, departed) = (PSlot::from_raw(3), PSlot::from_raw(5));

    let alarms = OperatorAlarms::new();
    let state = std::sync::Mutex::new(ClaimLegState {
        held: [
            (serving, vec![(unexpired, 40)]),
            (departed, vec![(expired, 7), (unexpired, 9)]),
        ]
        .into(),
        completed: [(departed, settled - 1)].into(),
        ..ClaimLegState::default()
    });
    evaluation_complete(&state, &alarms, settled, &[serving].into());

    let s = state.lock().expect("state");
    assert_eq!(s.forfeited_total, 7, "only the departed expired epoch");
    assert_eq!(
        s.held,
        BTreeMap::from([
            (serving, vec![(unexpired, 40)]),
            (departed, vec![(unexpired, 9)]),
        ])
    );
    assert!(s.completed.is_empty(), "a departed claimant's mark goes");
}

/// A refusal that repeats on every advance is warned once per claimant and
/// wording; a new wording, or the same wording for another claimant, warns
/// again. Red edit: warn on every call, and the second call returns true.
#[test]
fn a_repeated_claim_refusal_is_warned_once() {
    let state = std::sync::Mutex::new(ClaimLegState::default());
    let (a, b) = (Some(PSlot::from_raw(3)), Some(PSlot::from_raw(5)));
    assert!(log_claim_fault(&state, a, &"no route"));
    assert!(
        !log_claim_fault(&state, a, &"no route"),
        "the repeat is debug"
    );
    assert!(log_claim_fault(&state, b, &"no route"), "another claimant");
    assert!(log_claim_fault(&state, a, &"refused"), "a new wording");
    assert!(
        log_claim_fault(&state, None, &"refused"),
        "a leg-wide fault"
    );
}

/// Fault accounting: the backlog alarm raises only at the threshold,
/// and one completed evaluation clears both the streak and the board.
#[test]
fn claim_fault_threshold_raises_and_complete_clears() {
    let alarms = OperatorAlarms::new();
    let state = std::sync::Mutex::new(ClaimLegState::default());
    let settled = 50;

    let below = CLAIM_FAULT_ALARM_THRESHOLD - 1;
    for _ in 0..below {
        claim_fault(&state, &alarms, settled, None, &"transport refused");
    }
    assert!(
        alarms
            .board()
            .condition(AlarmCondition::EpochClaim)
            .live()
            .is_none(),
        "below the threshold the board stays quiet"
    );

    claim_fault(&state, &alarms, settled, None, &"transport refused");
    match alarms
        .board()
        .condition(AlarmCondition::EpochClaim)
        .live()
        .map(shekyl_operator_alarm::RaisedAlarm::alarm)
    {
        Some(OperatorAlarm::EpochUnclaimed {
            oldest_epoch,
            outstanding_epochs,
        }) => {
            // No completed evaluation yet: the leg claims one
            // outstanding epoch — honest, never overstated.
            assert_eq!(oldest_epoch, settled);
            assert_eq!(outstanding_epochs, 1);
        }
        other => panic!("expected EpochUnclaimed at the threshold, got {other:?}"),
    }
    assert_eq!(
        alarms
            .board()
            .condition(AlarmCondition::ClaimForfeiture)
            .arming(),
        shekyl_operator_alarm::Arming::Disarmed(shekyl_operator_alarm::DisarmedReason::Unreported),
        "a fault does not sweep the forfeit floor, so that row stays unreported"
    );

    evaluation_complete(&state, &alarms, settled, &BTreeSet::new());
    assert!(
        alarms
            .board()
            .condition(AlarmCondition::EpochClaim)
            .live()
            .is_none(),
        "a completed evaluation clears the backlog alarm"
    );
    assert_eq!(
        state.lock().expect("state").consecutive_faults,
        0,
        "and the streak"
    );
    let forfeited = alarms.board().condition(AlarmCondition::ClaimForfeiture);
    assert_eq!(
        forfeited.arming(),
        shekyl_operator_alarm::Arming::Armed,
        "the completed evaluation swept the floor"
    );
    assert!(
        forfeited.live().is_none(),
        "nothing was held, so nothing was forfeited"
    );
}

/// §3's asymmetry, the mirror of the stale-seal test: while a
/// user-initiated pending-post operation is registered on the foreground
/// gauge the leg yields its whole tick — no evaluation, no fault, no
/// alarm. Dropping the registration proves the yield was the gauge's
/// doing: the same fire then proceeds past the skip (and faults on this
/// rig's unreachable daemon, which is the point — the gate opened). The
/// authoritative in-seal half of the rule lives in the dispatch seam
/// (`ForegroundHold`, mapped to a yield by the classify test above).
#[tokio::test(flavor = "multi_thread")]
async fn claim_leg_yields_while_user_work_is_in_flight() {
    let (_tmp, engine) = crate::engine::test_support::staker_engine(3, 13).await;
    crate::engine::test_support::serve_persona(&engine, 3).await;
    let pending_gate = engine.pending_gate.clone();
    let arc = Arc::new(RwLock::new(engine));

    let alarms = Arc::new(OperatorAlarms::new());
    let state = Arc::new(std::sync::Mutex::new(ClaimLegState::default()));
    let mut leg = EpochClaimLeg {
        engine: Arc::downgrade(&arc),
        alarms: Arc::clone(&alarms),
        state: Arc::clone(&state),
    };

    let tip = 10 * shekyl_archival_retention::effective_settlement_epoch_blocks();

    // User work in flight (a drain/unstake/first-stake somewhere in its
    // assemble→seal span): the leg must yield without evaluating.
    let user_op = super::super::pending_post_gate::ForegroundSession::enter(
        super::super::pending_post_gate::UserPendingPost::DrainToPrincipal,
        &pending_gate,
    );
    leg.fire(tip).await;
    {
        let s = state.lock().expect("state");
        assert_eq!(
            s.evaluated_at_epoch, None,
            "a yielded tick is not an evaluation"
        );
        assert_eq!(s.consecutive_faults, 0, "a yield is never a fault");
    }
    drop(user_op);

    // Registration dropped: the same fire proceeds past the skip and
    // reaches the daemon (unreachable here → fault), proving the earlier
    // yield was the foreground gauge and nothing else.
    leg.fire(tip).await;
    assert_eq!(
        state.lock().expect("state").consecutive_faults,
        1,
        "with the gauge idle the leg proceeds to the daemon round-trip"
    );
}

/// §4 policy determinism (not timing): given the same settled epoch and
/// the same leg state, the inclusion decision is the same — one
/// evaluation per settlement close, and a clean cursor never re-fires
/// within the epoch. A faulted fire does retry on the next advance.
#[tokio::test(flavor = "multi_thread")]
async fn claim_leg_evaluates_once_per_settled_epoch() {
    let (_tmp, engine) = crate::engine::test_support::staker_engine(3, 17).await;
    crate::engine::test_support::serve_persona(&engine, 3).await;
    let arc = Arc::new(RwLock::new(engine));

    let alarms = Arc::new(OperatorAlarms::new());
    let state = Arc::new(std::sync::Mutex::new(ClaimLegState::default()));
    let mut leg = EpochClaimLeg {
        engine: Arc::downgrade(&arc),
        alarms: Arc::clone(&alarms),
        state: Arc::clone(&state),
    };

    let blocks = shekyl_archival_retention::effective_settlement_epoch_blocks();
    let tip = 10 * blocks;
    let settled = shekyl_archival_retention::settlement_epoch_at_height(tip);

    // A completed evaluation for this settled epoch already exists: any
    // tip inside the same epoch is a deterministic no-op.
    state.lock().expect("state").evaluated_at_epoch = Some(settled);
    leg.fire(tip).await;
    leg.fire(tip + 1).await;
    {
        let s = state.lock().expect("state");
        assert_eq!(s.consecutive_faults, 0, "same epoch: gated, no attempt");
        assert_eq!(s.evaluated_at_epoch, Some(settled));
    }

    // The next settlement close opens the gate (observable on this rig
    // as the daemon round-trip faulting).
    leg.fire(tip + blocks).await;
    assert_eq!(
        state.lock().expect("state").consecutive_faults,
        1,
        "a new settled epoch must re-open the evaluation gate"
    );
}

/// Seal `scan` of the persona at `slot`'s id as the engine's P-scan, and
/// return the id.
async fn seal_scan(
    engine: &Engine<crate::engine::SoloSigner>,
    slot: PSlot,
    scan: impl FnOnce(PCanonicalId) -> PScanState,
) -> PCanonicalId {
    let id = engine
        .stake_handle()
        .expect("staker")
        .persona_canonical_id(slot)
        .await
        .expect("persona id");
    let bytes = scan(id).to_postcard_bytes().expect("encode");
    engine
        .persistence()
        .save_pscan_state(engine.state_wrap_key().as_bytes(), &bytes)
        .expect("seal the scan");
    id
}

/// SV-Q5: a stopped persona keeps claiming the epochs it served until its
/// exit is observed, by its own slot, with no persona serving. Observable on
/// this rig as the fire reaching the unreachable daemon. Red edit: take only
/// the serving persona as a claimant, and the first fire does nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_stopped_persona_claims_until_its_exit_is_observed() {
    let (_tmp, engine) = crate::engine::test_support::staker_engine(3, 61).await;
    let slot = PSlot::from_raw(3);
    let id = seal_scan(&engine, slot, |id| bonded(&[id], &[])).await;
    engine.persist_stop(slot).expect("save the stop");
    let arc = Arc::new(RwLock::new(engine));
    let tip = 10 * shekyl_archival_retention::effective_settlement_epoch_blocks();

    let fire = |arc: &Arc<RwLock<Engine<crate::engine::SoloSigner>>>| {
        let state = Arc::new(std::sync::Mutex::new(ClaimLegState::default()));
        let mut leg = EpochClaimLeg {
            engine: Arc::downgrade(arc),
            alarms: Arc::new(OperatorAlarms::new()),
            state: Arc::clone(&state),
        };
        async move {
            leg.fire(tip).await;
            let s = state.lock().expect("state");
            (s.consecutive_faults, s.evaluated_at_epoch)
        }
    };
    assert_eq!(
        fire(&arc).await,
        (1, None),
        "the stopped, still-bonded persona is a claimant"
    );

    seal_scan(&*arc.read().await, slot, |_| bonded(&[], &[id])).await;
    assert_eq!(
        fire(&arc).await,
        (0, None),
        "once its exit is observed it claims nothing"
    );
}

/// A fire retried because one claimant faulted does not evaluate again a
/// claimant that completed this close; with none left due, the evaluation
/// completes without a daemon read. Red edit: drop the `completed` filter,
/// and the retry reaches the unreachable daemon and faults again.
#[tokio::test(flavor = "multi_thread")]
async fn a_claimant_completed_this_close_is_not_evaluated_again() {
    let (_tmp, engine) = crate::engine::test_support::staker_engine(3, 67).await;
    crate::engine::test_support::serve_persona(&engine, 3).await;
    let arc = Arc::new(RwLock::new(engine));
    let tip = 10 * shekyl_archival_retention::effective_settlement_epoch_blocks();
    let settled = shekyl_archival_retention::settlement_epoch_at_height(tip);

    let state = Arc::new(std::sync::Mutex::new(ClaimLegState {
        completed: [(PSlot::from_raw(3), settled)].into(),
        consecutive_faults: 1,
        ..ClaimLegState::default()
    }));
    let mut leg = EpochClaimLeg {
        engine: Arc::downgrade(&arc),
        alarms: Arc::new(OperatorAlarms::new()),
        state: Arc::clone(&state),
    };
    leg.fire(tip).await;
    let s = state.lock().expect("state");
    assert_eq!(
        s.consecutive_faults, 0,
        "nothing was due, so nothing faulted"
    );
    assert_eq!(s.evaluated_at_epoch, Some(settled));
}
