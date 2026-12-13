// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The serving-start producer for the [operator alarm channel](crate)
//! (`SINGLE_STAKE_ENTRY.md` §4.4).
//!
//! A serving host starts only once the wallet's daemon gives a tip to gate
//! on. The serving task makes the readings: its start is held and why, its
//! start went ahead, or it has ended. The mapping onto the board lives
//! here, where it is a total function a test can call.

use crate::{AlarmCondition, DisarmedReason, HoldCause, OperatorAlarm, OperatorAlarms};

/// What the serving task found about its own start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServingStartObservation {
    /// The start is held: the daemon gives no tip to gate on.
    Held {
        /// What the daemon last said, or that it could not be read.
        cause: HoldCause,
    },
    /// The daemon gave a tip and the start goes ahead. The row stays
    /// watched for as long as the task runs.
    Released,
    /// The serving task has ended: nothing is starting, so nothing is held.
    Ended,
}

/// Map one reading onto the board.
pub fn apply(alarms: &OperatorAlarms, observation: ServingStartObservation) {
    match observation {
        ServingStartObservation::Held { cause } => {
            alarms.arm(AlarmCondition::ServingStart);
            alarms.raise(OperatorAlarm::ServingHeld { cause });
        }
        ServingStartObservation::Released => {
            alarms.arm(AlarmCondition::ServingStart);
            alarms.clear(AlarmCondition::ServingStart);
        }
        // Cleared as well as disarmed: a disarm leaves a live alarm on its
        // row, and a start nobody is making is not held.
        ServingStartObservation::Ended => {
            alarms.clear(AlarmCondition::ServingStart);
            alarms.disarm(AlarmCondition::ServingStart, DisarmedReason::NotServing);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Arming, RaisedAlarm};

    fn state(alarms: &OperatorAlarms) -> crate::ConditionState {
        alarms.board().condition(AlarmCondition::ServingStart)
    }

    fn held(cause: HoldCause) -> ServingStartObservation {
        ServingStartObservation::Held { cause }
    }

    /// A wallet that never starts a host leaves the row unreported.
    #[test]
    fn the_row_is_unreported_until_a_serving_task_reports() {
        assert_eq!(
            state(&OperatorAlarms::new()).arming(),
            Arming::Disarmed(DisarmedReason::Unreported)
        );
    }

    /// A held start is live with its cause, a changed cause is the same
    /// incident, and the release clears it with nothing to acknowledge.
    /// Red edit: have `Released` leave the alarm live, or drop the cause.
    #[test]
    fn a_held_start_is_live_with_its_cause_and_the_release_clears_it() {
        let alarms = OperatorAlarms::new();
        apply(&alarms, held(HoldCause::Unread));
        let first = state(&alarms).live().expect("held");
        assert_eq!(state(&alarms).arming(), Arming::Armed);
        assert_eq!(
            first.alarm(),
            OperatorAlarm::ServingHeld {
                cause: HoldCause::Unread
            }
        );

        apply(&alarms, held(HoldCause::Syncing));
        let second = state(&alarms).live().expect("still held");
        assert_eq!(
            second.alarm(),
            OperatorAlarm::ServingHeld {
                cause: HoldCause::Syncing
            }
        );
        assert_eq!(
            second.incident(),
            first.incident(),
            "one hold is one incident, whatever the daemon says during it"
        );

        apply(&alarms, ServingStartObservation::Released);
        assert_eq!(state(&alarms).arming(), Arming::Armed);
        assert!(state(&alarms).live().is_none());
        assert!(alarms.board().unacknowledged().is_empty());
    }

    /// A serving task that ends while its start is held takes the alarm
    /// with it: the host-down sweep alone would leave it live on a
    /// disarmed row. Red edit: drop the `clear` from `Ended`.
    #[test]
    fn a_task_that_ends_while_held_leaves_nothing_live() {
        let alarms = OperatorAlarms::new();
        apply(&alarms, held(HoldCause::NoPeers));
        alarms.report_host_down();
        assert_eq!(
            state(&alarms).live().map(RaisedAlarm::alarm),
            Some(OperatorAlarm::ServingHeld {
                cause: HoldCause::NoPeers
            }),
            "the sweep disarms and does not clear"
        );
        apply(&alarms, ServingStartObservation::Ended);
        assert_eq!(
            state(&alarms).arming(),
            Arming::Disarmed(DisarmedReason::NotServing)
        );
        assert!(state(&alarms).live().is_none());
    }
}
