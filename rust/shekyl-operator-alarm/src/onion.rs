// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The onion producer for the [operator alarm channel](crate): it reads
//! what the persona's Tor instance last found about its own onion and
//! writes the [`AlarmCondition::OnionReachability`] row
//! (`TOR_SUPERVISOR_LIFT_ROUND.md` §7, `TOR_PERSONA_HOST_ROUND.md` §4).
//!
//! The instance decides what is reachable. This module is the mapping to
//! the board, and the moments the reading is taken.
//!
//! # Why the reading is taken again when nothing changed
//!
//! The instance tells its host a verdict only when the verdict changes. An
//! instance that stops checking says nothing more, and its last "reachable"
//! would stand for ever. So a reading carries its evidence's age, taken at
//! the read, and past the bound a healthy instance checks within it is
//! [`OnionReading::Unchecked`]. The producer reads at three moments: when
//! the verdict or the route moves, when the instance says the machine
//! slept, and at a steady tick, which is the backstop for a verdict that
//! goes stale with no wake.
//!
//! # The states
//!
//! - **Armed and clean:** only a probe that came back with the directories
//!   holding the descriptor, younger than the bound.
//! - **Live:** the instance found the onion unreachable, at any age; or the
//!   evidence is past the bound, with the `unchecked` cause, whose words
//!   never say the onion cannot be reached.
//! - **Disarmed:** no route is up ([`DisarmedReason::TransportNotReady`]),
//!   or the first check is pending
//!   ([`DisarmedReason::FirstCheckPending`]). Neither is the clean state.

use std::sync::Arc;
use std::time::Duration;

use shekyl_p_host::{OnionReading, OnionReadings};
use shekyl_tor_status::OnionFault;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::{AlarmCondition, CheckOwner, DisarmedReason, OperatorAlarm, OperatorAlarms};

/// Write the onion row from `readings` until `stop`.
///
/// `tick` is the steady read. It is awake time: a sleep is covered by the
/// instance saying the machine slept, which moves the readings' watch.
///
/// The task holds a [`CheckGuard`](super::CheckGuard) over the row for its
/// whole run. A panic leaves it [`DisarmedReason::CheckStopped`]. `stop` is
/// the serving task saying the host is going away, and leaves it
/// [`DisarmedReason::NotServing`]. The caller awaits this task.
pub fn spawn_onion_producer(
    readings: OnionReadings,
    alarms: Arc<OperatorAlarms>,
    tick: Duration,
    stop: impl std::future::Future<Output = ()> + Send + 'static,
) -> JoinHandle<()> {
    let moved = readings.moved();
    spawn_over(move || readings.read(), moved, alarms, tick, stop)
}

/// [`spawn_onion_producer`], over any reading and the watch that says it
/// moved: the loop is tested without a Tor.
fn spawn_over(
    read: impl Fn() -> OnionReading + Send + 'static,
    mut moved: watch::Receiver<u64>,
    alarms: Arc<OperatorAlarms>,
    tick: Duration,
    stop: impl std::future::Future<Output = ()> + Send + 'static,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let guard = alarms.check_guard(CheckOwner::Onion);
        let mut stop = std::pin::pin!(stop);
        loop {
            // Marked seen before the read, so a move during the read wakes
            // the next wait.
            moved.borrow_and_update();
            apply(&alarms, read());
            tokio::select! {
                biased;
                () = &mut stop => {
                    alarms.disarm_owner(CheckOwner::Onion, DisarmedReason::NotServing);
                    guard.defuse();
                    return;
                }
                changed = moved.changed() => {
                    if changed.is_err() {
                        // The readings are gone, and the host with them.
                        alarms.disarm_owner(
                            CheckOwner::Onion,
                            DisarmedReason::TransportStopped,
                        );
                        guard.defuse();
                        return;
                    }
                }
                () = tokio::time::sleep(tick) => {}
            }
        }
    })
}

/// One reading, written to the board.
pub fn apply(alarms: &OperatorAlarms, reading: OnionReading) {
    let row = AlarmCondition::OnionReachability;
    match reading {
        OnionReading::NoRoute => alarms.disarm(row, DisarmedReason::TransportNotReady),
        // A probe alone is not a confirmation: the check that counts the
        // directories is still to come.
        OnionReading::Pending | OnionReading::ProbeAlone => {
            alarms.disarm(row, DisarmedReason::FirstCheckPending);
        }
        OnionReading::Confirmed => {
            alarms.arm(row);
            alarms.clear(row);
        }
        OnionReading::Unchecked { age } => {
            alarms.arm(row);
            alarms.raise(OperatorAlarm::OnionUnreachable {
                cause: OnionFault::Unchecked,
                age,
            });
        }
        OnionReading::Unreachable { cause, age } => {
            alarms.arm(row);
            alarms.raise(OperatorAlarm::OnionUnreachable {
                cause: cause.fault(),
                age,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use shekyl_tor_control_client::supervisor::InboundCause;

    use super::*;
    use crate::{Arming, ConditionState, RaisedAlarm};

    const ROW: AlarmCondition = AlarmCondition::OnionReachability;

    fn state(alarms: &OperatorAlarms) -> ConditionState {
        alarms.board().condition(ROW)
    }

    fn live(alarms: &OperatorAlarms) -> Option<OperatorAlarm> {
        state(alarms).live().map(RaisedAlarm::alarm)
    }

    fn unreachable(age: u64) -> OnionReading {
        OnionReading::Unreachable {
            cause: InboundCause::ProbeTimedOut,
            age,
        }
    }

    /// **Only a confirmed reading is the clean state.** No route, a pending
    /// first check and a probe that came back alone each disarm the row
    /// with their own reason; confirmed arms it with nothing live. Fails if
    /// any state in which nothing has been proven reads as armed and clean,
    /// which an operator reads as "the checks of my stake reach me".
    #[test]
    fn only_a_confirmed_reading_is_clean() {
        let alarms = OperatorAlarms::new();
        for (reading, reason) in [
            (OnionReading::NoRoute, DisarmedReason::TransportNotReady),
            (OnionReading::Pending, DisarmedReason::FirstCheckPending),
            (OnionReading::ProbeAlone, DisarmedReason::FirstCheckPending),
        ] {
            apply(&alarms, reading);
            assert_eq!(state(&alarms).arming(), Arming::Disarmed(reason));
            assert_eq!(live(&alarms), None);
        }
        apply(&alarms, OnionReading::Confirmed);
        assert_eq!(state(&alarms).arming(), Arming::Armed);
        assert_eq!(live(&alarms), None);
    }

    /// **Unreachable is one incident until the onion is confirmed again.**
    /// A later read of the same verdict, older, keeps the incident and
    /// carries the new age; a change of cause keeps it too; a confirmed
    /// reading ends it. Fails if each read of a standing verdict opens a
    /// new incident, or if the age on the row stays at its first reading.
    #[test]
    fn unreachable_is_one_incident_until_confirmed() {
        let alarms = OperatorAlarms::new();
        apply(&alarms, unreachable(5));
        let first = state(&alarms).live().expect("live");
        assert_eq!(
            first.alarm(),
            OperatorAlarm::OnionUnreachable {
                cause: OnionFault::ProbeMissed,
                age: 5
            }
        );

        apply(&alarms, unreachable(65));
        apply(
            &alarms,
            OnionReading::Unreachable {
                cause: InboundCause::DescriptorNotFound,
                age: 70,
            },
        );
        let later = state(&alarms).live().expect("still live");
        assert_eq!(later.incident(), first.incident());
        assert_eq!(
            later.alarm(),
            OperatorAlarm::OnionUnreachable {
                cause: OnionFault::DescriptorMissing,
                age: 70
            }
        );

        apply(&alarms, OnionReading::Confirmed);
        assert_eq!(live(&alarms), None);
        assert_eq!(state(&alarms).arming(), Arming::Armed);
    }

    /// **Evidence past the bound is a live alarm, with its own cause.**
    /// Fails if a verdict the instance has stopped renewing reads as clean
    /// or as a quiet "not checked", or if it is said as a finding that the
    /// onion cannot be reached.
    #[test]
    fn evidence_past_the_bound_raises_unchecked() {
        let alarms = OperatorAlarms::new();
        apply(&alarms, OnionReading::Confirmed);
        apply(&alarms, OnionReading::Unchecked { age: 12_000 });
        assert_eq!(state(&alarms).arming(), Arming::Armed);
        assert_eq!(
            live(&alarms),
            Some(OperatorAlarm::OnionUnreachable {
                cause: OnionFault::Unchecked,
                age: 12_000
            })
        );
    }

    /// **Every cause the instance names has its own word.** Fails if two of
    /// the instance's causes reach the operator as one.
    #[test]
    fn each_cause_keeps_its_own_word() {
        let named = [
            InboundCause::ProbeTimedOut.fault(),
            InboundCause::UploadsRefused.fault(),
            InboundCause::ClockBehind {
                behind: Duration::from_secs(90),
            }
            .fault(),
            InboundCause::DescriptorNotFound.fault(),
            InboundCause::PublishedElsewhere.fault(),
            InboundCause::GuardsRefused.fault(),
            InboundCause::GuardsUnfilled.fault(),
            InboundCause::NetworkDown.fault(),
        ];
        for (at, one) in named.iter().enumerate() {
            assert_ne!(*one, OnionFault::Unchecked);
            for other in &named[at + 1..] {
                assert_ne!(one, other);
            }
        }
        assert_eq!(named[2], OnionFault::ClockBehind(90));
    }

    /// **The producer reads when the watch moves and at its tick, and a
    /// stop leaves the row not-serving.** The reading changes with no move
    /// said, and only the tick can carry it to the board; then a move is
    /// said with the tick far away. Fails if a verdict that goes stale in
    /// silence never reaches the board, if a said move waits for the tick,
    /// or if a stopped host's row keeps its last alarm.
    #[tokio::test(start_paused = true)]
    async fn the_producer_reads_on_a_move_and_at_its_tick() {
        const TICK: Duration = Duration::from_secs(60);
        const JUST_BEFORE: Duration = Duration::from_secs(59);
        let alarms = Arc::new(OperatorAlarms::new());
        let reading = Arc::new(Mutex::new(OnionReading::Confirmed));
        let (said, moved) = watch::channel(0_u64);
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let read = Arc::clone(&reading);
        let task = spawn_over(
            move || *read.lock().expect("reading"),
            moved,
            Arc::clone(&alarms),
            TICK,
            async move {
                let _stopped = stopped.await;
            },
        );
        tokio::task::yield_now().await;
        assert_eq!(state(&alarms).arming(), Arming::Armed);
        assert_eq!(live(&alarms), None);

        // Stale in silence: nothing says the watch moved.
        *reading.lock().expect("reading") = OnionReading::Unchecked { age: 12_000 };
        tokio::time::sleep(JUST_BEFORE).await;
        assert_eq!(
            live(&alarms),
            None,
            "read before its tick with no move said"
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(live(&alarms).is_some(), "the tick did not read");

        // A said move is read at once.
        *reading.lock().expect("reading") = OnionReading::Confirmed;
        said.send(1).expect("the producer holds the watch");
        tokio::task::yield_now().await;
        assert_eq!(live(&alarms), None, "a said move waited for the tick");

        *reading.lock().expect("reading") = unreachable(3);
        said.send(2).expect("the producer holds the watch");
        tokio::task::yield_now().await;
        assert!(live(&alarms).is_some());
        stop.send(()).expect("the producer waits on the stop");
        task.await.expect("the producer ends cleanly");
        assert_eq!(
            state(&alarms).arming(),
            Arming::Disarmed(DisarmedReason::NotServing)
        );
        // The finding leaves with the watch: the row says the host is not
        // serving, not an age that no longer moves.
        assert_eq!(live(&alarms), None);
    }

    /// **A finding lasts only while the row is watched** (lift round §7
    /// item 6: it ends on a disarm reason). After a finding, each reading in
    /// which the check cannot look (no route, the first check pending, a
    /// probe back alone) leaves the row disarmed with nothing live, and so
    /// does each disarm from outside the producer: the host's not-serving
    /// report, and a check that stopped. Fails if the operator keeps "check
    /// this computer's internet connection" beside "first check pending"
    /// after Tor's network came back, or keeps one host's finding under the
    /// next host's row.
    #[test]
    fn a_finding_ends_when_its_row_is_disarmed() {
        let network_down = OnionReading::Unreachable {
            cause: InboundCause::NetworkDown,
            age: 40,
        };
        for (reading, reason) in [
            (OnionReading::NoRoute, DisarmedReason::TransportNotReady),
            (OnionReading::Pending, DisarmedReason::FirstCheckPending),
            (OnionReading::ProbeAlone, DisarmedReason::FirstCheckPending),
        ] {
            let alarms = OperatorAlarms::new();
            apply(&alarms, network_down);
            assert!(live(&alarms).is_some());
            apply(&alarms, reading);
            assert_eq!(state(&alarms).arming(), Arming::Disarmed(reason));
            assert_eq!(live(&alarms), None, "{reading:?} left the finding live");
        }

        let alarms = OperatorAlarms::new();
        apply(&alarms, network_down);
        alarms.report_host_down();
        assert_eq!(
            state(&alarms).arming(),
            Arming::Disarmed(DisarmedReason::NotServing)
        );
        assert_eq!(live(&alarms), None, "the host-down report");

        let alarms = Arc::new(OperatorAlarms::new());
        let guard = alarms.check_guard(CheckOwner::Onion);
        apply(&alarms, network_down);
        drop(guard);
        assert_eq!(
            state(&alarms).arming(),
            Arming::Disarmed(DisarmedReason::CheckStopped)
        );
        assert_eq!(live(&alarms), None, "a check that stopped");
    }
}
