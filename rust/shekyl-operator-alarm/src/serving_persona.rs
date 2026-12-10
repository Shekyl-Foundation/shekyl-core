// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The serving-persona producer for the [operator alarm channel](crate)
//! (`SINGLE_STAKE_ENTRY.md` SV-Q4).
//!
//! The wallet's open reads the sealed record for the personas that may serve:
//! bonded, no matched Release, no persisted stop. One or none is the normal
//! case. Two or more is a record the wallet cannot act on without linking its
//! personas, so it serves none and reports here. The reading belongs to the
//! open; the mapping onto the board lives here, where it is a total function a
//! test can call.

use crate::{AlarmCondition, OperatorAlarm, OperatorAlarms};

/// What the open found in the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServingPersonaObservation {
    /// At most one persona qualifies. The wallet serves it, or nothing.
    Settled,
    /// More than one persona qualifies, and the wallet serves none.
    Ambiguous {
        /// How many personas qualify.
        candidates: u64,
    },
}

/// Map one reading onto the board.
pub fn apply(alarms: &OperatorAlarms, observation: ServingPersonaObservation) {
    alarms.arm(AlarmCondition::ServingPersona);
    match observation {
        ServingPersonaObservation::Settled => alarms.clear(AlarmCondition::ServingPersona),
        ServingPersonaObservation::Ambiguous { candidates } => {
            alarms.raise(OperatorAlarm::ServingPersonaAmbiguous { candidates });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Arming, DisarmedReason, RaisedAlarm};

    fn state(alarms: &OperatorAlarms) -> crate::ConditionState {
        alarms.board().condition(AlarmCondition::ServingPersona)
    }

    /// A wallet that never reads the record (no staking) leaves the row
    /// unreported, never healthy.
    #[test]
    fn the_row_is_unreported_until_an_open_reads_the_record() {
        assert_eq!(
            state(&OperatorAlarms::new()).arming(),
            Arming::Disarmed(DisarmedReason::Unreported)
        );
    }

    /// Two candidates raise and carry the count; a later settled reading
    /// clears. Red edit: have `Ambiguous` clear, or drop `candidates`.
    #[test]
    fn two_candidates_raise_and_a_settled_reading_clears() {
        let alarms = OperatorAlarms::new();
        apply(
            &alarms,
            ServingPersonaObservation::Ambiguous { candidates: 2 },
        );
        let raised = state(&alarms);
        assert_eq!(raised.arming(), Arming::Armed);
        assert_eq!(
            raised.live().map(RaisedAlarm::alarm),
            Some(OperatorAlarm::ServingPersonaAmbiguous { candidates: 2 })
        );

        apply(&alarms, ServingPersonaObservation::Settled);
        let settled = state(&alarms);
        assert_eq!(settled.arming(), Arming::Armed);
        assert!(settled.live().is_none());
        assert!(
            alarms.board().unacknowledged().is_empty(),
            "an Episode leaves nothing to acknowledge"
        );
    }

    /// The host-down sweep does not touch the row: which persona the record
    /// names does not change when a host stops.
    #[test]
    fn host_down_leaves_the_reading_standing() {
        let alarms = OperatorAlarms::new();
        apply(
            &alarms,
            ServingPersonaObservation::Ambiguous { candidates: 3 },
        );
        alarms.report_host_down();
        assert_eq!(state(&alarms).arming(), Arming::Armed);
        assert!(state(&alarms).live().is_some());
    }
}
