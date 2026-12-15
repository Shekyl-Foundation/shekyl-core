// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The transport producer for the [operator alarm channel](crate): it reads
//! the posture of the persona's Tor and writes the transport rows.
//!
//! The persona's Tor is an instance of the shared supervisor, and the
//! serving host publishes its posture (`shekyl_p_host::TorPosture`,
//! `TOR_PERSONA_HOST_ROUND.md` §7). The instance decides what is a passing
//! state and what is a fault. This module is the mapping to the board and
//! nothing else: it decides no retry and no backoff.
//!
//! # The one rule that is easy to get wrong
//!
//! A degraded transport is an **episode**, not an edge. While the instance
//! works on a fault it restarts Tor, and Tor bootstraps again: the posture
//! passes through `Starting` on its way to `Ready` or back to `Degraded`.
//! `Starting` therefore neither opens an incident nor ends one. An open
//! incident stays open, with the same [`IncidentId`](super::IncidentId),
//! until the route is up with nothing wrong named. A translator that
//! cleared on `Starting` would report a flapping Tor as a series of
//! resolved incidents, which is the shape an operator learns to ignore.
//!
//! # Why vanguard integrity is disarmed rather than quiet
//!
//! The guard manager's warning rides [`TorPosture::Ready`] and no other
//! variant. While Tor is starting or degraded the wallet does not *know*
//! whether the guard topology is intact, and reporting that as no-alarm
//! would be indistinguishable from reporting it as checked-and-fine. The
//! row is marked [`Disarmed`](super::Arming::Disarmed) instead. Same
//! reason the channel is a snapshot rather than a stream.

use std::sync::Arc;

use shekyl_p_host::TorPosture;
use shekyl_tor_control_client::vanguard_rotation::VanguardsWarning;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::{AlarmCondition, DegradedCause, DisarmedReason, OperatorAlarm, OperatorAlarms};

/// Drive the alarm board from the serving host's posture channel until the
/// host stops.
///
/// Takes the **receiver**, not the host: the mapping is a pure function of
/// the published posture, so binding it to a live host would make it
/// untestable without a verified Tor binary on the machine running the
/// test.
///
/// The task ends when the posture sender drops, which is the host gone. On
/// the way out it disarms both conditions rather than clearing them: a
/// transport that is gone is not a transport that is well.
///
/// `stop` is the serving task saying the host is going away. It is preferred
/// over the sender dropping: the rows then read not-serving, which is the
/// host, not a transport that failed. The caller awaits this task. Aborting
/// it would drop the guard as [`DisarmedReason::CheckStopped`] and skip the
/// reason.
///
/// It holds a [`CheckGuard`](super::CheckGuard) over both conditions for its
/// whole run. A panic leaves them reading [`DisarmedReason::CheckStopped`].
/// A clean exit writes its reason and defuses the guard.
pub fn spawn_tor_posture_translator(
    posture: watch::Receiver<TorPosture>,
    alarms: Arc<OperatorAlarms>,
    stop: impl std::future::Future<Output = ()> + Send + 'static,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let guard = alarms.check_guard(super::CheckOwner::Tor);
        let stop = std::pin::pin!(stop);
        translate(posture, &alarms, stop, guard).await;
    })
}

async fn translate(
    mut posture: watch::Receiver<TorPosture>,
    alarms: &OperatorAlarms,
    mut stop: std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
    guard: super::CheckGuard,
) {
    loop {
        let current = posture.borrow_and_update().clone();
        if current == TorPosture::Stopped {
            // The instance was stopped: the same end as the sender gone.
            break;
        }
        apply(alarms, &current);
        tokio::select! {
            biased;
            () = &mut stop => {
                alarms.disarm_owner(super::CheckOwner::Tor, DisarmedReason::NotServing);
                guard.defuse();
                return;
            }
            changed = posture.changed() => {
                if changed.is_err() {
                    break;
                }
            }
        }
    }
    alarms.disarm_owner(super::CheckOwner::Tor, DisarmedReason::TransportStopped);
    guard.defuse();
}

/// One posture, written to the board.
fn apply(alarms: &OperatorAlarms, posture: &TorPosture) {
    alarms.arm(AlarmCondition::TransportLiveness);
    match posture {
        // A passing state: it opens no incident and ends none. A stop is
        // handled by the caller and writes nothing here.
        TorPosture::Starting | TorPosture::Stopped => {
            alarms.disarm(
                AlarmCondition::VanguardIntegrity,
                DisarmedReason::TransportNotReady,
            );
        }
        TorPosture::Degraded { cause } => {
            // A cause this build does not know raises the incident with no
            // cause, and does not erase one the running instance named for
            // the same episode. An end on the row (an earlier instance's,
            // or a start that failed) is not that: a degraded posture is an
            // instance that runs, so the end no longer describes it.
            let named_already = matches!(
                alarms.live_alarm(AlarmCondition::TransportLiveness),
                Some(OperatorAlarm::TransportDegraded {
                    cause: Some(DegradedCause::Named(_))
                })
            );
            let cause = cause.map(DegradedCause::Named);
            if cause.is_some() || !named_already {
                alarms.raise(OperatorAlarm::TransportDegraded { cause });
            }
            alarms.disarm(
                AlarmCondition::VanguardIntegrity,
                DisarmedReason::TransportNotReady,
            );
        }
        TorPosture::Ended { fault } => {
            alarms.raise(OperatorAlarm::TransportDegraded {
                cause: Some(DegradedCause::Ended(*fault)),
            });
            alarms.disarm(
                AlarmCondition::VanguardIntegrity,
                DisarmedReason::TransportNotReady,
            );
        }
        TorPosture::Ready { warning } => {
            alarms.clear(AlarmCondition::TransportLiveness);
            alarms.arm(AlarmCondition::VanguardIntegrity);
            match warning {
                Some(warning) => alarms.raise(vanguard_alarm(warning)),
                None => alarms.clear(AlarmCondition::VanguardIntegrity),
            }
        }
    }
}

/// Project a vanguard warning onto its alarm.
///
/// The rendered causes (`String`s on two of the three variants) are dropped
/// deliberately: this vocabulary is bounded, and the detail belongs in the
/// transport crate's own logs, not in a value every board subscriber clones.
fn vanguard_alarm(warning: &VanguardsWarning) -> OperatorAlarm {
    match warning {
        VanguardsWarning::StateUnusable(_) => OperatorAlarm::VanguardStateRedrawn,
        VanguardsWarning::StateUnpersisted(_) => OperatorAlarm::VanguardStateUnpersisted,
        VanguardsWarning::RepairSkipped { decoded, announced } => {
            OperatorAlarm::VanguardRepairSkipped {
                decoded: *decoded,
                announced: *announced,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use shekyl_p_host::TransportFault;

    use super::*;
    use crate::{AlarmLifetime, Arming, IncidentId, RaisedAlarm};

    fn ready(warning: Option<VanguardsWarning>) -> TorPosture {
        TorPosture::Ready { warning }
    }

    fn degraded() -> TorPosture {
        TorPosture::Degraded {
            cause: Some(TransportFault::OutboundBlocked),
        }
    }

    fn live(alarms: &OperatorAlarms, condition: AlarmCondition) -> Option<RaisedAlarm> {
        alarms.board().condition(condition).live()
    }

    fn queued(alarms: &OperatorAlarms) -> Vec<OperatorAlarm> {
        alarms
            .board()
            .unacknowledged()
            .iter()
            .map(|r| r.alarm())
            .collect()
    }

    fn arming(alarms: &OperatorAlarms, condition: AlarmCondition) -> Arming {
        alarms.board().condition(condition).arming()
    }

    fn transport_incident(alarms: &OperatorAlarms) -> Option<IncidentId> {
        live(alarms, AlarmCondition::TransportLiveness).map(RaisedAlarm::incident)
    }

    /// **A Tor that restarts while degraded is one incident.** The posture
    /// passes through `Starting` each time the instance restarts Tor.
    /// Fails if a restart inside a degraded episode reads as a resolution,
    /// or falling back into degraded opens a second incident.
    #[test]
    fn a_flapping_transport_is_one_continuous_incident() {
        let alarms = OperatorAlarms::new();
        apply(&alarms, &degraded());
        let opened = transport_incident(&alarms).expect("the episode opens");

        apply(&alarms, &TorPosture::Starting);
        assert_eq!(
            transport_incident(&alarms),
            Some(opened),
            "a restart inside a degraded episode is not a resolution",
        );

        apply(&alarms, &degraded());
        assert_eq!(
            transport_incident(&alarms),
            Some(opened),
            "falling back into degraded continues the incident, it does not start one",
        );

        apply(&alarms, &ready(None));
        assert!(
            transport_incident(&alarms).is_none(),
            "the route up with nothing wrong named is the alarm-clear edge",
        );
    }

    /// **A known cause is not erased by one this build does not know.**
    /// Fails if a newer cause kind overwrites the cause on the row with
    /// none.
    #[test]
    fn a_known_cause_is_not_overwritten_by_an_unknown_one() {
        let alarms = OperatorAlarms::new();
        apply(&alarms, &degraded());
        apply(&alarms, &TorPosture::Degraded { cause: None });
        assert_eq!(
            live(&alarms, AlarmCondition::TransportLiveness).map(RaisedAlarm::alarm),
            Some(OperatorAlarm::TransportDegraded {
                cause: Some(DegradedCause::Named(TransportFault::OutboundBlocked))
            }),
        );
    }

    /// **An end on the row is not a cause of the instance that runs now.**
    /// A start that failed leaves its end on the row; the next instance's
    /// degraded posture with a cause this build does not know replaces it.
    /// Fails if the operator is told another program holds the directory
    /// about an instance that is running.
    #[test]
    fn an_end_is_not_kept_for_a_running_instance() {
        let alarms = OperatorAlarms::new();
        alarms.report_tor_not_started(shekyl_p_host::InstanceFault::RootHeld);
        apply(&alarms, &TorPosture::Starting);
        apply(&alarms, &TorPosture::Degraded { cause: None });
        assert_eq!(
            live(&alarms, AlarmCondition::TransportLiveness).map(RaisedAlarm::alarm),
            Some(OperatorAlarm::TransportDegraded { cause: None }),
        );
    }

    /// **A degraded transport with a cause this build does not know is
    /// still an incident.** Fails if an unknown cause reads as a clean row.
    #[test]
    fn an_unknown_cause_still_opens_the_incident() {
        let alarms = OperatorAlarms::new();
        apply(&alarms, &TorPosture::Degraded { cause: None });
        assert_eq!(
            live(&alarms, AlarmCondition::TransportLiveness).map(RaisedAlarm::alarm),
            Some(OperatorAlarm::TransportDegraded { cause: None }),
        );
    }

    /// **A Tor that is starting is not an alarm.** Fails if the first
    /// bootstrap of every session raises one.
    #[test]
    fn starting_is_a_passing_state_and_not_an_alarm() {
        let alarms = OperatorAlarms::new();
        apply(&alarms, &TorPosture::Starting);
        assert!(transport_incident(&alarms).is_none());
        assert_eq!(
            arming(&alarms, AlarmCondition::TransportLiveness),
            Arming::Armed,
            "the liveness check is running the whole time — that is why it can say nothing",
        );
    }

    /// **An instance that ended by itself is an alarm that keeps why.**
    /// Nothing in the process starts the instance again. Fails if the row
    /// reads as a Tor that is merely starting, or if a directory another
    /// program holds reaches the operator as a fault in the wallet.
    #[test]
    fn an_instance_that_ended_is_an_alarm() {
        use shekyl_p_host::InstanceFault;
        for fault in [
            InstanceFault::RootHeld,
            InstanceFault::RootExposed,
            InstanceFault::RootUnusable,
            InstanceFault::Internal,
        ] {
            let alarms = OperatorAlarms::new();
            apply(&alarms, &ready(None));
            apply(&alarms, &TorPosture::Ended { fault });
            assert_eq!(
                live(&alarms, AlarmCondition::TransportLiveness).map(RaisedAlarm::alarm),
                Some(OperatorAlarm::TransportDegraded {
                    cause: Some(DegradedCause::Ended(fault))
                }),
            );
        }
    }

    #[test]
    fn vanguard_integrity_is_disarmed_whenever_the_transport_is_not_ready() {
        let alarms = OperatorAlarms::new();
        let ended = TorPosture::Ended {
            fault: shekyl_p_host::InstanceFault::Internal,
        };
        for posture in [TorPosture::Starting, degraded(), ended] {
            apply(&alarms, &posture);
            assert_eq!(
                arming(&alarms, AlarmCondition::VanguardIntegrity),
                Arming::Disarmed(DisarmedReason::TransportNotReady),
                "no route means the guard topology is unknown, not known-good: {posture:?}",
            );
        }
    }

    #[test]
    fn a_clean_ready_arms_vanguard_integrity_and_reports_nothing() {
        let alarms = OperatorAlarms::new();
        apply(&alarms, &ready(None));
        assert_eq!(
            arming(&alarms, AlarmCondition::VanguardIntegrity),
            Arming::Armed,
        );
        assert!(live(&alarms, AlarmCondition::VanguardIntegrity).is_none());
    }

    #[test]
    fn a_re_drawn_vanguard_set_latches_past_the_warning_disappearing() {
        let alarms = OperatorAlarms::new();
        apply(
            &alarms,
            &ready(Some(VanguardsWarning::StateUnusable(
                "state file is not readable".to_owned(),
            ))),
        );
        let latched = live(&alarms, AlarmCondition::VanguardIntegrity).expect("live");
        assert_eq!(latched.alarm(), OperatorAlarm::VanguardStateRedrawn);
        assert_eq!(latched.lifetime(), AlarmLifetime::LatchedRederived);

        // The next pass persists cleanly, so the warning is gone — but the set
        // was already drawn fresh, and that is what the operator needs told.
        apply(&alarms, &ready(None));
        assert!(
            live(&alarms, AlarmCondition::VanguardIntegrity).is_none(),
            "the condition really did clear — the fault is history now, not status",
        );
        let held = *alarms.board().unacknowledged().first().expect("queued");
        assert_eq!(held.alarm(), OperatorAlarm::VanguardStateRedrawn);
        assert_eq!(held.incident(), latched.incident());
    }

    /// Regression: the three vanguard warnings share one `AlarmCondition`, and
    /// only one of them latches. A later, *different* warning must not evict
    /// the unacknowledged record of the re-draw.
    #[test]
    fn a_later_warning_does_not_evict_the_unacknowledged_redraw() {
        let alarms = OperatorAlarms::new();
        apply(
            &alarms,
            &ready(Some(VanguardsWarning::StateUnusable(
                "unreadable".to_owned(),
            ))),
        );
        // The write succeeds next pass: the warning is gone, the re-draw is not.
        apply(&alarms, &ready(None));
        // A *different* vanguard fault appears on a later pass.
        apply(
            &alarms,
            &ready(Some(VanguardsWarning::StateUnpersisted(
                "disk full".to_owned(),
            ))),
        );
        assert_eq!(
            queued(&alarms),
            vec![OperatorAlarm::VanguardStateRedrawn],
            "an unacknowledged re-draw must survive a later, unrelated vanguard fault",
        );
        assert_eq!(
            live(&alarms, AlarmCondition::VanguardIntegrity).map(RaisedAlarm::alarm),
            Some(OperatorAlarm::VanguardStateUnpersisted),
            "and the later fault is what the condition reports as its status",
        );
    }

    #[test]
    fn an_unpersisted_vanguard_set_clears_when_the_write_succeeds() {
        let alarms = OperatorAlarms::new();
        apply(
            &alarms,
            &ready(Some(VanguardsWarning::StateUnpersisted(
                "disk full".to_owned(),
            ))),
        );
        assert_eq!(
            live(&alarms, AlarmCondition::VanguardIntegrity).map(RaisedAlarm::alarm),
            Some(OperatorAlarm::VanguardStateUnpersisted),
        );

        apply(&alarms, &ready(None));
        assert!(
            live(&alarms, AlarmCondition::VanguardIntegrity).is_none(),
            "nothing rotated, so a successful write genuinely ends this one",
        );
    }

    #[test]
    fn a_skipped_repair_carries_its_counts() {
        let alarms = OperatorAlarms::new();
        apply(
            &alarms,
            &ready(Some(VanguardsWarning::RepairSkipped {
                decoded: 7,
                announced: 9,
            })),
        );
        assert_eq!(
            live(&alarms, AlarmCondition::VanguardIntegrity).map(RaisedAlarm::alarm),
            Some(OperatorAlarm::VanguardRepairSkipped {
                decoded: 7,
                announced: 9
            }),
        );
    }

    #[tokio::test]
    async fn a_stopped_supervisor_disarms_rather_than_clears() {
        let (tx, rx) = watch::channel(ready(Some(VanguardsWarning::StateUnusable(
            "unreadable".to_owned(),
        ))));
        let alarms = Arc::new(OperatorAlarms::new());
        let mut board = alarms.subscribe();
        let task = spawn_tor_posture_translator(rx, Arc::clone(&alarms), std::future::pending());

        // The host is gone: the sender drops.
        drop(tx);
        task.await.expect("translator task");

        for condition in [
            AlarmCondition::TransportLiveness,
            AlarmCondition::VanguardIntegrity,
        ] {
            assert_eq!(
                arming(&alarms, condition),
                Arming::Disarmed(DisarmedReason::TransportStopped),
                "a transport that is gone is not a transport that is well",
            );
        }
        assert_eq!(
            live(&alarms, AlarmCondition::VanguardIntegrity).map(RaisedAlarm::alarm),
            Some(OperatorAlarm::VanguardStateRedrawn),
            "shutting Tor down does not un-re-draw the guard set",
        );
        assert!(
            alarms.board().unacknowledged().is_empty(),
            "the condition never cleared — the supervisor stopped while it was still \
             true, and a stop is not a resolution",
        );

        // The board really was published, not just mutated in place.
        assert!(board.has_changed().expect("channel alive"));
        assert!(
            board
                .borrow_and_update()
                .condition(AlarmCondition::TransportLiveness)
                .arming()
                == Arming::Disarmed(DisarmedReason::TransportStopped)
        );
    }
}
