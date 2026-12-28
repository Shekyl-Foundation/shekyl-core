// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Serving-liveness leg tests (`ENGINE_CADENCE_DRIVER.md` §3 leg 2).
//!
//! A `#[path]` child of [`super`], so the leg's private items stay
//! testable and the scheduler suite stays the scheduler.

use super::super::*;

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
    let sockets = crate::engine::test_support::TestServing::new();
    crate::engine::test_support::serve_persona(&engine, 3).await;
    let arc = Arc::new(RwLock::new(engine));

    let slot = ServingSlot::default();
    let alarms = Arc::new(OperatorAlarms::new());
    let legs = production_legs(
        Arc::downgrade(&arc),
        &arc.read().await.scanner.port().clone(),
        &sockets.options(),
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
            std::future::ready(TipPoll::at(h))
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
    let sockets = crate::engine::test_support::TestServing::new();
    let stake = engine.stake_handle().expect("staker has a StakeEngine");
    let arc = Arc::new(RwLock::new(engine));

    let slot = ServingSlot::default();
    let alarms = Arc::new(OperatorAlarms::new());
    let legs = production_legs(
        Arc::downgrade(&arc),
        &arc.read().await.scanner.port().clone(),
        &sockets.options(),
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
            std::future::ready(TipPoll::at(h))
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
    let sockets = crate::engine::test_support::TestServing::new();
    crate::engine::test_support::serve_persona(&engine, 3).await;
    let stake = engine.stake_handle().expect("staker has a StakeEngine");
    let arc = Arc::new(RwLock::new(engine));

    let slot = ServingSlot::default();
    let alarms = Arc::new(OperatorAlarms::new());
    let legs = production_legs(
        Arc::downgrade(&arc),
        &arc.read().await.scanner.port().clone(),
        &sockets.options(),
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
            std::future::ready(TipPoll::at(h))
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

/// **A saved stop takes the host down when the stake engine cannot answer**
/// (SV-Q5). `unstake` saves the stop and promises the shutdown; if the stake
/// engine has stopped, it cannot take the persona off the serving slot and
/// cannot answer which persona serves. The leg reads the saved stop alone,
/// shuts the host down, releases the lane, and starts nothing.
///
/// Red edit: drop the saved-stop read from `reconcile`, and the leg returns
/// on the failed query with the host still up.
#[tokio::test(flavor = "multi_thread")]
async fn serving_liveness_leg_stops_a_stopped_personas_host_without_the_stake_engine() {
    let (_tmp, engine) = crate::engine::test_support::staker_engine(3, 23).await;
    let sockets = crate::engine::test_support::TestServing::new();
    crate::engine::test_support::serve_persona(&engine, 3).await;
    let stake = engine.stake_handle().expect("staker has a StakeEngine");
    let arc = Arc::new(RwLock::new(engine));

    let slot = ServingSlot::default();
    let alarms = Arc::new(OperatorAlarms::new());
    let legs = production_legs(
        Arc::downgrade(&arc),
        &arc.read().await.scanner.port().clone(),
        &sockets.options(),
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
            std::future::ready(TipPoll::at(h))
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

    arc.read()
        .await
        .persist_stop(shekyl_types::PSlot::from_raw(3))
        .await
        .expect("the stop is saved");
    stake.shutdown().await;
    assert!(
        stake.active_persona().await.is_err(),
        "the stake engine no longer answers"
    );

    tick.send(()).expect("loop alive");
    let lane = arc.read().await.open_slots.serving.clone();
    eventually(
        || slot.lock().expect("slot").is_none() && !lane.is_claimed(),
        "leg 2 to stop the stopped persona's host and release the lane",
    )
    .await;

    handle.shutdown().await;
}

/// **A saved stop the stake engine never heard is taken off the serving
/// slot** (SV-Q5). `unstake` saves the stop, then asks the stake engine to
/// end the persona; if that ask fails, the slot still names the stopped
/// persona, and the next due stake would wait on it for good. The leg reads
/// the saved stop, shuts the host down, and ends the persona on the slot.
///
/// Red edit: drop the `end_serving` from the stopped arm of
/// `start_serving_if_staker`, and the slot still names persona 3.
#[tokio::test(flavor = "multi_thread")]
async fn serving_liveness_leg_ends_a_stopped_persona_still_on_the_slot() {
    let (_tmp, engine) = crate::engine::test_support::staker_engine(3, 29).await;
    let sockets = crate::engine::test_support::TestServing::new();
    crate::engine::test_support::serve_persona(&engine, 3).await;
    let stake = engine.stake_handle().expect("staker has a StakeEngine");
    let arc = Arc::new(RwLock::new(engine));

    let slot = ServingSlot::default();
    let alarms = Arc::new(OperatorAlarms::new());
    let legs = production_legs(
        Arc::downgrade(&arc),
        &arc.read().await.scanner.port().clone(),
        &sockets.options(),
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
            std::future::ready(TipPoll::at(h))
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

    // The stop is saved; the stake engine is not told, as when unstake's
    // `end_serving` fails.
    arc.read()
        .await
        .persist_stop(shekyl_types::PSlot::from_raw(3))
        .await
        .expect("the stop is saved");
    tick.send(()).expect("loop alive");
    let lane = arc.read().await.open_slots.serving.clone();
    eventually(
        || slot.lock().expect("slot").is_none() && !lane.is_claimed(),
        "leg 2 to stop the stopped persona's host and release the lane",
    )
    .await;
    let mut ended = false;
    for _ in 0..500 {
        if stake
            .active_persona()
            .await
            .expect("active query")
            .is_none()
        {
            ended = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(ended, "the stopped persona is still on the serving slot");

    handle.shutdown().await;
}
