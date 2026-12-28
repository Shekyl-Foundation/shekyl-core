// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What the starter holds across the serving task's life: the lane it
//! claimed, and the serving-socket row (`serve-socket`), which the task
//! ending leaves as it stands.

use super::lifecycle_tests::{
    churning_tor, host_is_up, immediate, pinner, serving_identity, site_on, store_path,
};
use super::*;
use crate::engine::stake_engine::serving::lane::ServingLane;

/// **The lane holds one host at a time, and reads down only once its host
/// is proven gone** (`SINGLE_STAKE_ENTRY.md` SV-Q4). A failed start gives
/// the lane back down; a host that ran gives it back down only after its
/// shutdown proved its Tor gone.
///
/// Red edit: drop the `lane.host_ended(..)` after `hold.settle(..)` in
/// `run_serving_task` and the lane reads unproven here instead of down.
#[tokio::test]
async fn the_lane_is_down_after_a_failed_start_and_after_a_proven_shutdown() {
    let dir = tempfile::tempdir().expect("tmp");
    let sockets = crate::engine::test_support::TestServing::new();
    let alarms = Arc::new(OperatorAlarms::new());
    let admission = Admission::for_test();
    let lane = ServingLane::new();

    let failed = spawn_serving_task(
        churning_tor(&dir),
        serving_identity(&sockets),
        pinner(true),
        Arc::clone(&alarms),
        immediate(),
        site_on(store_path(), admission, &alarms),
        lane.try_claim(shekyl_types::PSlot::from_raw(0))
            .expect("a fresh lane is claimable"),
    );
    assert!(
        lane.try_claim(shekyl_types::PSlot::from_raw(0)).is_err(),
        "a second host may not start while the first task holds the lane"
    );
    failed.shutdown().await;
    assert!(
        lane.is_down(),
        "a start that published nothing frees the lane"
    );

    let served = spawn_serving_task(
        churning_tor(&dir),
        serving_identity(&sockets),
        pinner(false),
        Arc::clone(&alarms),
        immediate(),
        site_on(store_path(), admission, &alarms),
        lane.try_claim(shekyl_types::PSlot::from_raw(0))
            .expect("free after the failed start"),
    );
    assert!(host_is_up(&alarms).await, "the second host started");
    assert!(!lane.is_down(), "a serving host holds the lane");
    served.shutdown().await;
    assert!(
        lane.is_down() && !lane.is_unproven(),
        "a host shut down through its task proves its Tor gone"
    );
}

/// The serving-socket row: a Unix start's, since Windows serves over loopback
/// TCP and makes no socket.
#[cfg(unix)]
mod socket_row {
    use shekyl_operator_alarm::{AlarmCondition, Arming};

    use super::super::lifecycle_tests::{claim, settle_until};
    use super::*;

    /// The alarm live on the serving-socket row.
    fn socket_alarm(alarms: &OperatorAlarms) -> Option<shekyl_operator_alarm::OperatorAlarm> {
        alarms
            .board()
            .condition(AlarmCondition::ServingSocket)
            .live()
            .map(shekyl_operator_alarm::RaisedAlarm::alarm)
    }

    /// **The serving-socket row is the starter's, not the task's** (Rick,
    /// 2026-12-28). A start refused its socket raises `serve-socket-refused`
    /// with the cause; the task ending with that start leaves it standing; the
    /// next start that makes its socket clears it. Fails if the refusal is
    /// told as a failed refresh of the serve set, or if the task's end clears
    /// the row as it clears `serve-start`.
    ///
    /// Red edit: report a started socket from `StartRow`'s drop, and the row
    /// is clear after the refused task's shutdown.
    #[tokio::test]
    async fn a_refused_socket_stands_past_its_task_until_a_start_succeeds() {
        use std::os::unix::fs::PermissionsExt;

        use shekyl_operator_alarm::{OperatorAlarm, ServeSocketFault};

        let dir = tempfile::tempdir().expect("tmp");
        let sockets = crate::engine::test_support::TestServing::new();
        let alarms = Arc::new(OperatorAlarms::new());
        let admission = Admission::for_test();
        let refused = OperatorAlarm::ServeSocketRefused {
            cause: ServeSocketFault::Exposed,
        };

        let shared = tempfile::tempdir().expect("tmp");
        std::fs::set_permissions(shared.path(), std::fs::Permissions::from_mode(0o755))
            .expect("chmod");
        let mut exposed = serving_identity(&sockets);
        exposed.socket_place = shekyl_p_host::ServeSocketPlace::Named(shared.path().to_path_buf());
        let handle = spawn_serving_task(
            churning_tor(&dir),
            exposed,
            pinner(false),
            Arc::clone(&alarms),
            immediate(),
            site_on(store_path(), admission, &alarms),
            claim(),
        );
        let raised = settle_until(&alarms, |b| {
            b.condition(AlarmCondition::ServingSocket).live().is_some()
        })
        .await;
        assert!(raised, "a refused socket said nothing");
        assert_eq!(socket_alarm(&alarms), Some(refused));
        assert!(
            alarms
                .board()
                .condition(AlarmCondition::ServeSetIntegrity)
                .live()
                .is_none(),
            "the serve set did nothing wrong"
        );
        handle.shutdown().await;
        assert_eq!(
            socket_alarm(&alarms),
            Some(refused),
            "the task ending is not a start that made its socket"
        );

        let handle = spawn_serving_task(
            churning_tor(&dir),
            serving_identity(&sockets),
            pinner(false),
            Arc::clone(&alarms),
            immediate(),
            site_on(store_path(), admission, &alarms),
            claim(),
        );
        assert!(host_is_up(&alarms).await, "the second host started");
        assert_eq!(socket_alarm(&alarms), None, "a start that made its socket");
        assert_eq!(
            alarms
                .board()
                .condition(AlarmCondition::ServingSocket)
                .arming(),
            Arming::Armed
        );
        handle.shutdown().await;
        assert_eq!(
            alarms
                .board()
                .condition(AlarmCondition::ServingSocket)
                .arming(),
            Arming::Armed,
            "the row stays the starter's after the host is gone"
        );
    }
}
