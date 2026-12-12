// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The tip watch, driven by hand: a wake, a Tor started again, and the
//! operator's alarm. The hold itself runs under the serving task in
//! `task_lifecycle`.

use std::time::Duration;

use shekyl_operator_alarm::{AlarmCondition, OperatorAlarm, RaisedAlarm};
use shekyl_timing_engine::{ManualClock, Tick};
use shekyl_types::BlockHeight;

use super::*;

const MAX_AGE: Duration = Duration::from_secs(120);

/// A watch over a stamped cache on a hand clock, with every channel the
/// test drives.
struct Rig {
    tip: Arc<DaemonTipCache>,
    clock: ManualClock,
    source: TipSource,
    wakes: watch::Sender<u64>,
    posture: watch::Sender<TorPosture>,
    owes: OwesReads,
    alarms: Arc<OperatorAlarms>,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

/// The height the wallet has synced to, for a wake whose reading never
/// came: in settlement epoch 2 on the production schedule.
fn synced_height() -> BlockHeight {
    BlockHeight::from_raw(2 * shekyl_archival_retention::SETTLEMENT_EPOCH_BLOCKS + 5)
}

fn ready() -> TorPosture {
    TorPosture::Ready { warning: None }
}

fn rig(posture: TorPosture) -> Rig {
    let clock = ManualClock::new(Tick::new(0));
    let tip = Arc::new(DaemonTipCache::on_clock(MAX_AGE, clock.clone()));
    tip.stamp_synced(BlockHeight::from_raw(9_000));
    let (source, feed) = tip_channel();
    let (wakes, wakes_rx) = watch::channel(0);
    let (posture, posture_rx) = watch::channel(posture);
    let owes = OwesReads::default();
    let alarms = Arc::new(OperatorAlarms::new());
    let cancel = CancellationToken::new();
    let task = spawn_tip_watch(
        TipWatch {
            tip: Arc::clone(&tip),
            feed,
            wakes: wakes_rx,
            posture: posture_rx,
            owes: owes.clone(),
            synced_height: Arc::new(synced_height),
        },
        Arc::clone(&alarms),
        cancel.clone(),
    );
    Rig {
        tip,
        clock,
        source,
        wakes,
        posture,
        owes,
        alarms,
        cancel,
        task,
    }
}

impl Rig {
    fn wake(&self) {
        self.wakes.send_modify(|wakes| *wakes += 1);
    }

    fn slept(&self) -> Option<OperatorAlarm> {
        self.alarms
            .board()
            .condition(AlarmCondition::ServingAwake)
            .live()
            .map(RaisedAlarm::alarm)
    }

    /// Wait until the producer has been asked to read now.
    async fn asked(&self) {
        tokio::time::timeout(Duration::from_secs(5), self.source.asked())
            .await
            .expect("the producer was not asked to read the daemon again");
    }

    async fn until(&self, what: &str, want: impl Fn(&Self) -> bool) {
        for _ in 0..500 {
            if want(self) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("{what}");
    }

    async fn stop(self) {
        self.cancel.cancel();
        self.task.await.expect("the watch ended cleanly");
    }
}

/// **A wake is a start for the tip, and the operator is told the machine
/// slept while a persona owed reads** (Rick, 2026-12-11). The cache holds a
/// stamp; the machine sleeps longer than `max_age`; the instance says the
/// wake. Before anything is told, the cache already refuses the stamp (the
/// read decides from the clock). At the wake the producer is asked to read
/// at once, the cache stays empty until that stamp, and the alarm is up
/// with no epoch. The first reading after the wake stamps the cache and
/// gives the alarm its epoch, and that epoch settling clears it.
///
/// Red edits: drop the `wakes` arm of `run_tip_watch` and the producer is
/// never asked; drop `serving_awake::slept` from it and no alarm is raised;
/// drop the `epoch_owed` reading arm and the alarm never gets an epoch, so
/// it never clears.
#[tokio::test]
async fn a_wake_rereads_the_daemon_at_once_and_tells_the_operator() {
    let rig = rig(ready());
    rig.owes.set(true);
    assert_eq!(rig.tip.height(), Some(BlockHeight::from_raw(9_000)));

    let slept = MAX_AGE + Duration::from_secs(1);
    rig.clock
        .sleep(u64::try_from(slept.as_nanos()).expect("fits u64 nanoseconds"));
    assert_eq!(
        rig.tip.height(),
        None,
        "the tip from before the sleep gated before the wake was told"
    );

    rig.wake();
    rig.asked().await;
    assert_eq!(rig.tip.height(), None, "no stamp since the wake");
    rig.until("a wake under a bonded persona raised no alarm", |rig| {
        rig.slept() == Some(OperatorAlarm::SleptWhileServing { epoch: None })
    })
    .await;

    // The producer's read after the wake: stamped, then published.
    let after = BlockHeight::from_raw(3 * shekyl_archival_retention::SETTLEMENT_EPOCH_BLOCKS + 7);
    rig.tip.stamp_synced(after);
    rig.source.publish(TipReading::Synced(after));
    rig.until(
        "the alarm did not take the epoch of the reading after the wake",
        |rig| rig.slept() == Some(OperatorAlarm::SleptWhileServing { epoch: Some(3) }),
    )
    .await;
    assert_eq!(rig.tip.height(), Some(after));

    // The cadence's part: epoch 3 still open, then settled.
    serving_awake::epoch_reached(&rig.alarms, 3);
    assert!(rig.slept().is_some(), "cleared while its epoch was open");
    serving_awake::epoch_reached(&rig.alarms, 4);
    assert_eq!(rig.slept(), None, "its epoch settled and the alarm stood");
    rig.stop().await;
}

/// **A wake under a persona that owes no reads re-reads the tip and tells
/// nobody.** A persona whose bond has not landed has no reads to miss.
/// Red edit: raise without asking `owes` and the alarm is up.
#[tokio::test]
async fn a_wake_with_nothing_owed_raises_no_alarm() {
    let rig = rig(ready());
    rig.wake();
    rig.asked().await;
    rig.until("the wake did not clear the cache", |rig| {
        rig.tip.height().is_none()
    })
    .await;
    assert_eq!(rig.slept(), None);
    rig.stop().await;
}

/// **A wake whose reading never came still gets an epoch.** The host goes
/// down before the daemon is read again: the alarm takes the wallet's own
/// synced epoch, so the cadence can clear it. Red edit: drop the
/// `epoch_owed` block after the loop and the alarm stands with no epoch
/// for the life of the process.
#[tokio::test]
async fn a_wake_with_no_reading_takes_the_wallets_epoch_when_the_host_stops() {
    let rig = rig(ready());
    rig.owes.set(true);
    rig.wake();
    rig.until("no alarm", |rig| rig.slept().is_some()).await;
    let alarms = Arc::clone(&rig.alarms);
    rig.stop().await;
    assert_eq!(
        alarms
            .board()
            .condition(AlarmCondition::ServingAwake)
            .live()
            .map(RaisedAlarm::alarm),
        Some(OperatorAlarm::SleptWhileServing { epoch: Some(2) })
    );
}

/// **A Tor started again is a start for the tip, at the moment the old one
/// is seen gone.** Ready, then Starting: the cache is cleared and the
/// producer asked, so the reading lands before the onion is published
/// again. A Tor that degrades and recovers is the same Tor and re-reads
/// nothing. Neither is a sleep.
///
/// Red edit: drop the `Starting if had_been_ready` arm and the producer is
/// never asked; act on every `Starting` and the first start below asks.
#[tokio::test]
async fn a_tor_started_again_rereads_the_tip_and_a_degraded_one_does_not() {
    let rig = rig(TorPosture::Starting);
    rig.owes.set(true);

    // The first start, and a degrade and recovery: nothing is re-read.
    rig.posture.send_replace(ready());
    rig.posture
        .send_replace(TorPosture::Degraded { cause: None });
    rig.posture.send_replace(ready());
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        rig.tip.height(),
        Some(BlockHeight::from_raw(9_000)),
        "the same Tor recovering cleared the tip"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), rig.source.asked())
            .await
            .is_err(),
        "the same Tor recovering asked for a read"
    );

    rig.posture.send_replace(TorPosture::Starting);
    rig.asked().await;
    assert_eq!(
        rig.tip.height(),
        None,
        "the old Tor is gone and its tip stood"
    );
    assert_eq!(rig.slept(), None, "a Tor restart is not a sleep");
    rig.stop().await;
}
