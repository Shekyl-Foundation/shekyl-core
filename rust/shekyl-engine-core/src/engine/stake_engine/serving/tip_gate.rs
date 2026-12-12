// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The tip gate: a serving host starts only once the wallet's daemon gives
//! a tip to gate on, and a wake or a Tor restart is a start for the tip
//! (`SINGLE_STAKE_ENTRY.md` §4.4; Rick, 2026-12-11).
//!
//! # Why a start waits
//!
//! The anchor gate centres on the daemon's tip
//! ([`DaemonTipCache`](shekyl_p_host::DaemonTipCache)). A host that
//! published its onion with no tip would answer every check of its stake
//! with a refusal, and a check that completes with a refusal is final: the
//! challenger does not read again. A check that finds no onion is read
//! again. So a persona that cannot say where the chain is stays
//! unreachable until it can: unreachable, or serving, never reachable and
//! refusing.
//!
//! # A wake and a Tor restart do not take the onion down
//!
//! Once the host is up, no tip is a reason to drop the onion: an old tip,
//! or a daemon that stopped following, answers the 503 and the onion
//! stays. At a wake the persona's Tor instance republishes and checks the
//! onion itself. What this module does at a wake is the tip's part: forget
//! what was read before the sleep, read the daemon at once, and tell the
//! operator the machine slept while a persona owed reads. A Tor that was
//! started again gets the same re-read, begun when the old one is seen
//! gone, so the reading lands before the onion is published again.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use shekyl_operator_alarm::serving_start::{apply as report_start, ServingStartObservation};
use shekyl_operator_alarm::{serving_awake, HoldCause, OperatorAlarms};
use shekyl_p_host::{DaemonTipCache, TorPosture};
use tokio::sync::{watch, Notify};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::daemon_tip::{NotFollowing, TipReading};

/// The producer's side of the tip: where it publishes each reading and
/// hears a request to read now. Held by the refresher.
pub(crate) struct TipSource {
    readings: watch::Sender<Option<TipReading>>,
    reread: Arc<Notify>,
}

/// The serving task's side: the readings, and the request to read now.
pub(crate) struct TipFeed {
    readings: watch::Receiver<Option<TipReading>>,
    reread: Arc<Notify>,
}

/// One producer and the feed its serving task reads.
pub(crate) fn tip_channel() -> (TipSource, TipFeed) {
    let (readings, feed) = watch::channel(None);
    let reread = Arc::new(Notify::new());
    (
        TipSource {
            readings,
            reread: Arc::clone(&reread),
        },
        TipFeed {
            readings: feed,
            reread,
        },
    )
}

impl TipSource {
    /// Publish one reading. Every reading is a change, the same one twice
    /// included: a held start reads the cache again on each.
    pub(crate) fn publish(&self, reading: TipReading) {
        self.readings.send_replace(Some(reading));
    }

    /// Returns when the serving task has asked for a read now. One request
    /// made while a read is in flight is kept for the next.
    pub(crate) async fn asked(&self) {
        self.reread.notified().await;
    }
}

impl TipFeed {
    /// Wait for the producer's next reading. `None` once it is gone.
    #[cfg(test)]
    pub(super) async fn next_reading(&mut self) -> Option<TipReading> {
        self.readings.changed().await.ok()?;
        *self.readings.borrow_and_update()
    }
}

impl TipFeed {
    /// Ask the producer to read the daemon now.
    pub(super) fn reread(&self) {
        self.reread.notify_one();
    }
}

/// What the daemon last said, as the cause a held start shows.
fn hold_cause(reading: Option<TipReading>) -> HoldCause {
    match reading {
        Some(TipReading::NotFollowing(NotFollowing::Offline)) => HoldCause::Offline,
        Some(TipReading::NotFollowing(NotFollowing::Degraded)) => HoldCause::Degraded,
        Some(TipReading::NotFollowing(NotFollowing::NeverSynchronized)) => HoldCause::Syncing,
        Some(TipReading::NotFollowing(NotFollowing::NoPeers)) => HoldCause::NoPeers,
        // No reading yet, one that could not be read, or a synced one the
        // cache no longer answers with (it aged out with no reading after
        // it): the wallet is not reading its daemon.
        Some(TipReading::Unusable | TipReading::Synced(_)) | None => HoldCause::Unread,
    }
}

/// How a hold ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Hold {
    /// The cache answers: the start goes ahead.
    Released,
    /// The serving task was cancelled while held.
    Cancelled,
}

/// Hold the start until `tip` answers, with the reason on the board.
///
/// The test is the cache's own answer now, never a latch that it was once
/// stamped: a stamp that aged out during the wait holds the start again.
/// Returns at once, writing only the release, when the cache already
/// answers.
pub(crate) async fn hold_until_tip(
    tip: &DaemonTipCache,
    feed: &mut TipFeed,
    alarms: &OperatorAlarms,
    cancel: &CancellationToken,
) -> Hold {
    loop {
        // Marked seen before the cache is read, so a reading that lands
        // after the read wakes the wait below.
        let last = *feed.readings.borrow_and_update();
        if tip.height().is_some() {
            report_start(alarms, ServingStartObservation::Released);
            return Hold::Released;
        }
        report_start(
            alarms,
            ServingStartObservation::Held {
                cause: hold_cause(last),
            },
        );
        tokio::select! {
            biased;
            () = cancel.cancelled() => return Hold::Cancelled,
            changed = feed.readings.changed() => {
                if changed.is_err() {
                    // The producer is gone, so no reading will come. Only a
                    // cancel ends this start.
                    cancel.cancelled().await;
                    return Hold::Cancelled;
                }
            }
        }
    }
}

/// Whether the persona owes reads now: the serving task writes it from the
/// host's own witness after every pin, and the wake reads it.
#[derive(Clone, Debug, Default)]
pub(crate) struct OwesReads(Arc<AtomicBool>);

impl OwesReads {
    pub(crate) fn set(&self, owes: bool) {
        self.0.store(owes, Ordering::Release);
    }

    fn get(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// What the watch task reads.
pub(crate) struct TipWatch {
    /// The cache the host gates on.
    pub(crate) tip: Arc<DaemonTipCache>,
    /// The producer's readings, and the request to read now.
    pub(crate) feed: TipFeed,
    /// Counts the wakes the persona's Tor instance has said.
    pub(crate) wakes: watch::Receiver<u64>,
    /// The transport's posture, for a Tor started again.
    pub(crate) posture: watch::Receiver<TorPosture>,
    /// Whether the persona owes reads.
    pub(crate) owes: OwesReads,
    /// The wallet's own synced height, for the epoch of a wake whose
    /// reading of the daemon never came.
    pub(crate) synced_height: super::task::SyncedHeight,
}

/// Watch a running host for a wake and for its Tor being started again.
///
/// At either, the held tip is forgotten and the producer reads the daemon at
/// once: the onion stays up and reads answer the 503 until that stamp. At a
/// wake with a persona that owes reads, the operator is told
/// ([`serving_awake::slept`]), first with no epoch and then with the epoch
/// of the first reading after the wake. The cadence clears it when that
/// epoch has settled.
pub(crate) fn spawn_tip_watch(
    watch: TipWatch,
    alarms: Arc<OperatorAlarms>,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(run_tip_watch(watch, alarms, cancel))
}

async fn run_tip_watch(
    mut watch: TipWatch,
    alarms: Arc<OperatorAlarms>,
    cancel: CancellationToken,
) {
    // A Tor that had been ready and reads starting again was started again.
    // Degraded and back is the same Tor, and is not this.
    let mut had_been_ready = matches!(*watch.posture.borrow_and_update(), TorPosture::Ready { .. });
    // A wake was told with no epoch, and the reading that gives it one has
    // not come.
    let mut epoch_owed = false;
    let mut readings_open = true;
    let mut posture_open = true;
    watch.feed.readings.borrow_and_update();
    // The wakes are not marked seen here: one said while the host was
    // coming up, before this watch first ran, is acted on below.
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            woke = watch.wakes.changed() => {
                if woke.is_err() {
                    // The instance's lines end with the host: so does this.
                    break;
                }
                watch.tip.clear();
                watch.feed.reread();
                if watch.owes.get() {
                    serving_awake::slept(&alarms, None);
                    epoch_owed = true;
                }
            }
            moved = watch.posture.changed(), if posture_open => {
                if moved.is_err() {
                    posture_open = false;
                    continue;
                }
                let posture = watch.posture.borrow_and_update().clone();
                match posture {
                    TorPosture::Ready { .. } => had_been_ready = true,
                    TorPosture::Starting if had_been_ready => {
                        had_been_ready = false;
                        watch.tip.clear();
                        watch.feed.reread();
                    }
                    TorPosture::Starting
                    | TorPosture::Degraded { .. }
                    | TorPosture::Stopped
                    | TorPosture::Ended { .. } => {}
                }
            }
            read = watch.feed.readings.changed(), if readings_open => {
                if read.is_err() {
                    readings_open = false;
                    continue;
                }
                let reading = *watch.feed.readings.borrow_and_update();
                if let (true, Some(TipReading::Synced(top))) = (epoch_owed, reading) {
                    serving_awake::slept(&alarms, Some(epoch_at(top)));
                    epoch_owed = false;
                }
            }
        }
    }
    if epoch_owed {
        // The host is going down before the daemon was read again. The
        // alarm needs an epoch to be cleared by, and the wallet's own
        // synced height is the latest it knows.
        serving_awake::slept(&alarms, Some(epoch_at((watch.synced_height)())));
    }
}

/// The settlement epoch the block at `height` is in.
fn epoch_at(height: shekyl_types::BlockHeight) -> u64 {
    shekyl_archival_retention::settlement_epoch_at_height(height.to_raw())
}

#[cfg(test)]
#[path = "tip_gate_tests.rs"]
mod tests;
