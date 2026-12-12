// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The serving-awake producer for the [operator alarm channel](crate).
//!
//! Two writers, by what each can see. The serving task hears the wake from
//! its persona's Tor instance and knows whether the persona owes reads: it
//! raises. The cadence driver sees epochs close: it clears, once the epoch
//! the machine woke in has settled. Both mappings live here, where each is
//! a total function a test can call.

use crate::{AlarmCondition, OperatorAlarm, OperatorAlarms};

/// The serving host is up and listening for a wake: the row is watched.
pub fn watching(alarms: &OperatorAlarms) {
    alarms.arm(AlarmCondition::ServingAwake);
}

/// The machine slept while its persona was bonded and serving.
///
/// `woke_in` is the settlement epoch of the first reading of the daemon
/// after the wake, or `None` before that reading. A report with an epoch
/// replaces one without, and a later epoch replaces an earlier one: a
/// second sleep moves the settlement the alarm waits for. A report cannot
/// take the epoch back.
pub fn slept(alarms: &OperatorAlarms, woke_in: Option<u64>) {
    let standing = match alarms
        .board()
        .condition(AlarmCondition::ServingAwake)
        .live()
        .map(crate::RaisedAlarm::alarm)
    {
        Some(OperatorAlarm::SleptWhileServing { epoch }) => epoch,
        _ => None,
    };
    alarms.arm(AlarmCondition::ServingAwake);
    alarms.raise(OperatorAlarm::SleptWhileServing {
        epoch: woke_in.max(standing),
    });
}

/// The chain is in settlement epoch `current`: every earlier epoch has
/// closed. Clears a sleep whose epoch has settled. A sleep with no epoch yet
/// stands: the wallet has not read where the chain was at the wake.
pub fn epoch_reached(alarms: &OperatorAlarms, current: u64) {
    alarms.clear_if(AlarmCondition::ServingAwake, |alarm| {
        matches!(
            alarm,
            OperatorAlarm::SleptWhileServing { epoch: Some(woke_in) } if woke_in < current
        )
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Arming, DisarmedReason, RaisedAlarm};

    fn state(alarms: &OperatorAlarms) -> crate::ConditionState {
        alarms.board().condition(AlarmCondition::ServingAwake)
    }

    fn live(alarms: &OperatorAlarms) -> Option<OperatorAlarm> {
        state(alarms).live().map(RaisedAlarm::alarm)
    }

    const fn slept_in(epoch: Option<u64>) -> OperatorAlarm {
        OperatorAlarm::SleptWhileServing { epoch }
    }

    /// The row is unreported until a host is up, then watched and clean.
    #[test]
    fn the_row_is_watched_once_a_host_is_up() {
        let alarms = OperatorAlarms::new();
        assert_eq!(
            state(&alarms).arming(),
            Arming::Disarmed(DisarmedReason::Unreported)
        );
        watching(&alarms);
        assert_eq!(state(&alarms).arming(), Arming::Armed);
        assert!(state(&alarms).live().is_none());
    }

    /// **The alarm stands until the epoch the machine woke in settles.**
    /// The same epoch still open does not clear it; the next epoch does,
    /// and leaves nothing to acknowledge.
    ///
    /// Red edit: clear on `woke_in <= current` and the alarm goes while its
    /// epoch is still open.
    #[test]
    fn a_sleep_stands_until_its_epoch_settles() {
        let alarms = OperatorAlarms::new();
        slept(&alarms, Some(41));
        assert_eq!(live(&alarms), Some(slept_in(Some(41))));

        epoch_reached(&alarms, 41);
        assert_eq!(
            live(&alarms),
            Some(slept_in(Some(41))),
            "epoch 41 is still open: its settlement has not judged the missed reads"
        );
        epoch_reached(&alarms, 42);
        assert!(state(&alarms).live().is_none(), "epoch 41 has settled");
        assert_eq!(state(&alarms).arming(), Arming::Armed);
        assert!(alarms.board().unacknowledged().is_empty());
    }

    /// A sleep whose epoch is not read yet is not cleared by any close, and
    /// takes its epoch from the first reading. Red edit: have
    /// `epoch_reached` clear an alarm with no epoch.
    #[test]
    fn a_sleep_with_no_epoch_yet_stands_through_a_close() {
        let alarms = OperatorAlarms::new();
        slept(&alarms, None);
        let first = state(&alarms).live().expect("raised").incident();
        epoch_reached(&alarms, 99);
        assert_eq!(live(&alarms), Some(slept_in(None)));

        slept(&alarms, Some(41));
        assert_eq!(live(&alarms), Some(slept_in(Some(41))));
        assert_eq!(
            state(&alarms).live().expect("live").incident(),
            first,
            "the epoch arriving is the same incident"
        );
    }

    /// A second sleep moves the settlement the alarm waits for, and a
    /// report without an epoch does not take one back. Red edit: raise
    /// `woke_in` as given and the second assertion reads `None`.
    #[test]
    fn a_later_sleep_moves_the_epoch_forward_only() {
        let alarms = OperatorAlarms::new();
        slept(&alarms, Some(41));
        slept(&alarms, Some(43));
        assert_eq!(live(&alarms), Some(slept_in(Some(43))));
        slept(&alarms, None);
        assert_eq!(live(&alarms), Some(slept_in(Some(43))));
        slept(&alarms, Some(42));
        assert_eq!(live(&alarms), Some(slept_in(Some(43))));
        epoch_reached(&alarms, 43);
        assert_eq!(live(&alarms), Some(slept_in(Some(43))));
    }

    /// The host stopping does not un-miss the reads: the sweep disarms the
    /// row and the alarm stands, and its epoch settling still clears it.
    #[test]
    fn the_alarm_stands_through_the_host_going_down() {
        let alarms = OperatorAlarms::new();
        watching(&alarms);
        slept(&alarms, Some(41));
        alarms.report_host_down();
        assert_eq!(
            state(&alarms).arming(),
            Arming::Disarmed(DisarmedReason::NotServing)
        );
        assert_eq!(live(&alarms), Some(slept_in(Some(41))));
        epoch_reached(&alarms, 42);
        assert!(state(&alarms).live().is_none());
    }
}
