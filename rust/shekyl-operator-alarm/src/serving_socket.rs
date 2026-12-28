// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The serving-socket producer for the [operator alarm channel](crate)
//! (`SERVE_TARGET_SOCKET.md` §4.6).
//!
//! The row is owned by what starts the serving task, not by the task (Rick,
//! 2026-12-28): the wallet's engine today, the staking service's serving
//! half when it starts one. The starter makes a [`StartReport`] over its own
//! board and hands it to the task it starts. The task says how its start
//! went, refused or started, and nothing else: its end, a held start and
//! the host going down leave the row as it is. A refusal stands until a
//! later start succeeds, or until the wallet is opened again on a new
//! board.

use std::sync::Arc;

use crate::{AlarmCondition, OperatorAlarm, OperatorAlarms, ServeSocketFault};

/// How one start of the serving host went, as its starter hears it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServingSocketObservation {
    /// The socket could not be made, so the host did not start.
    Refused {
        /// Why.
        cause: ServeSocketFault,
    },
    /// The host started: its socket is bound and its onion published.
    Started,
}

/// Map one reading onto the board.
pub fn apply(alarms: &OperatorAlarms, observation: ServingSocketObservation) {
    alarms.arm(AlarmCondition::ServingSocket);
    match observation {
        ServingSocketObservation::Refused { cause } => {
            alarms.raise(OperatorAlarm::ServeSocketRefused { cause });
        }
        ServingSocketObservation::Started => alarms.clear(AlarmCondition::ServingSocket),
    }
}

/// What a starter hands the serving task it starts: the one way the task
/// writes this row, and only with how its start went.
#[derive(Clone)]
pub struct StartReport {
    alarms: Arc<OperatorAlarms>,
}

impl StartReport {
    /// A report onto the starter's board.
    #[must_use]
    pub fn new(alarms: Arc<OperatorAlarms>) -> Self {
        Self { alarms }
    }

    /// The socket could not be made, for `cause`.
    pub fn refused(&self, cause: ServeSocketFault) {
        apply(&self.alarms, ServingSocketObservation::Refused { cause });
    }

    /// The host started.
    pub fn started(&self) {
        apply(&self.alarms, ServingSocketObservation::Started);
    }
}

impl std::fmt::Debug for StartReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StartReport").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serving_start::{self, ServingStartObservation};
    use crate::{Arming, DisarmedReason, HoldCause, RaisedAlarm};

    fn state(alarms: &OperatorAlarms) -> crate::ConditionState {
        alarms.board().condition(AlarmCondition::ServingSocket)
    }

    /// A wallet that never starts a host leaves the row unreported, never
    /// healthy.
    #[test]
    fn the_row_is_unreported_until_a_start_is_heard() {
        assert_eq!(
            state(&OperatorAlarms::new()).arming(),
            Arming::Disarmed(DisarmedReason::Unreported)
        );
    }

    /// A refusal raises with its cause and stands through the serving
    /// task's end and through a later start that is held; only a start that
    /// succeeds clears it (Rick, 2026-12-28). Red edit: clear this row in
    /// `serving_start::apply`'s `Ended` arm, or have `Held` clear it.
    #[test]
    fn a_refusal_stands_until_a_start_succeeds() {
        let alarms = Arc::new(OperatorAlarms::new());
        let report = StartReport::new(Arc::clone(&alarms));
        report.refused(ServeSocketFault::Exposed);
        let live = || state(&alarms).live().map(RaisedAlarm::alarm);
        assert_eq!(state(&alarms).arming(), Arming::Armed);
        assert_eq!(
            live(),
            Some(OperatorAlarm::ServeSocketRefused {
                cause: ServeSocketFault::Exposed
            })
        );

        serving_start::apply(&alarms, ServingStartObservation::Ended);
        serving_start::apply(
            &alarms,
            ServingStartObservation::Held {
                cause: HoldCause::Syncing,
            },
        );
        serving_start::apply(&alarms, ServingStartObservation::Ended);
        assert_eq!(
            live(),
            Some(OperatorAlarm::ServeSocketRefused {
                cause: ServeSocketFault::Exposed
            }),
            "the task's end and a held start leave the refusal standing"
        );

        report.started();
        assert_eq!(state(&alarms).arming(), Arming::Armed);
        assert!(live().is_none());
    }

    /// A start refused again for another cause says the new one.
    #[test]
    fn a_second_refusal_says_its_own_cause() {
        let alarms = Arc::new(OperatorAlarms::new());
        let report = StartReport::new(Arc::clone(&alarms));
        report.refused(ServeSocketFault::PathLong);
        report.refused(ServeSocketFault::HeldElsewhere);
        assert_eq!(
            state(&alarms).live().map(RaisedAlarm::alarm),
            Some(OperatorAlarm::ServeSocketRefused {
                cause: ServeSocketFault::HeldElsewhere
            })
        );
    }
}
