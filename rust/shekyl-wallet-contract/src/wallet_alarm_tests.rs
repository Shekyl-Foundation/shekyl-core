// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

use std::sync::Arc;

use serde_json::{json, Value};
use shekyl_operator_alarm::cadence::{
    apply_chain_progress, apply_claim, apply_pending_outcomes, record_forfeit,
    ChainProgressObservation, ClaimObservation,
};
use shekyl_operator_alarm::disk::{self, DiskObservation};
use shekyl_operator_alarm::serve_health::{self, ServeHealthObservation};
use shekyl_operator_alarm::serve_set::{self, ServeSetObservation};
use shekyl_operator_alarm::serving_persona::{self, ServingPersonaObservation};
use shekyl_operator_alarm::tor_posture::spawn_tor_posture_translator;
use shekyl_operator_alarm::OperatorAlarms;
use shekyl_p_host::{ServeCounters, TorPosture, TransportFault};

use super::{wallet_alarm, wallet_alarm_acknowledge, WalletAlarmAcknowledgeParams};

fn wire(alarms: &OperatorAlarms) -> Value {
    serde_json::to_value(wallet_alarm(alarms)).expect("serialize")
}

/// Wait, bounded, until the board says what `done` asks.
async fn settle(alarms: &OperatorAlarms, done: impl Fn(&Value) -> bool) -> Value {
    for _ in 0..500 {
        let now = wire(alarms);
        if done(&now) {
            return now;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    wire(alarms)
}

fn row<'a>(reply: &'a Value, condition: &str) -> &'a Value {
    reply["conditions"]
        .as_array()
        .expect("conditions is a list")
        .iter()
        .find(|r| r["condition"] == condition)
        .unwrap_or_else(|| panic!("no row for {condition}: {reply}"))
}

fn alarm_key(row: &Value) -> Option<String> {
    row["fault"]["problem"]
        .as_object()
        .and_then(|o| o.keys().next().cloned())
}

/// A fresh board on the wire: every condition, in the board's order, each
/// one `{"disarmed": "unreported"}` with a `null` fault, and nothing
/// outstanding. Pinned whole, so a renamed keyword or a dropped row is a
/// diff here. Red edit: skip a disarmed row in `wallet_alarm_result`, or
/// write `fault` only when it is set.
#[test]
fn a_fresh_board_reads_every_row_unreported_on_the_wire() {
    let rows: Vec<Value> = [
        "transport-liveness",
        "onion-reachability",
        "vanguard-integrity",
        "serve-set-integrity",
        "serve-disk-headroom",
        "serve-health",
        "chain-progress",
        "epoch-claim",
        "claim-forfeiture",
        "pending-funds-integrity",
        "serve-persona",
        "serve-start",
        "serve-awake",
        "serve-socket",
    ]
    .into_iter()
    .map(|condition| {
        json!({
            "condition": condition,
            "arming": {"disarmed": "unreported"},
            "fault": null,
        })
    })
    .collect();
    assert_eq!(
        wire(&OperatorAlarms::new()),
        json!({"conditions": rows, "unacknowledged": []}),
    );
}

/// Every producer's condition reaches the reply, the serving task's three
/// (serve set, disk, serve health) and the persona's tor among them, each
/// raised through the producer that raises it in production. Red edit:
/// drop a row from `AlarmBoard::conditions`, or project a live alarm as
/// `null`.
#[tokio::test]
async fn every_producers_condition_reaches_the_reply() {
    let alarms = Arc::new(OperatorAlarms::new());

    // The cadence driver's four.
    apply_chain_progress(
        &alarms,
        ChainProgressObservation::Stalled {
            last_height: 40,
            stalled_for_secs: 900,
        },
    );
    apply_claim(
        &alarms,
        ClaimObservation::Behind {
            oldest_epoch: 3,
            outstanding_epochs: 2,
        },
    );
    record_forfeit(&alarms, 2, 111);
    apply_pending_outcomes(&alarms, 1, 0);

    // The open's reading of the record.
    serving_persona::apply(
        &alarms,
        ServingPersonaObservation::Ambiguous { candidates: 2 },
    );

    // The serving task's start, held, and the sleep under it.
    shekyl_operator_alarm::serving_start::apply(
        &alarms,
        shekyl_operator_alarm::serving_start::ServingStartObservation::Held {
            cause: shekyl_operator_alarm::HoldCause::NoPeers,
        },
    );
    shekyl_operator_alarm::serving_awake::slept(&alarms);
    // The starter's report of a start that could not make its socket.
    shekyl_operator_alarm::serve_socket::StartReport::new(Arc::clone(&alarms))
        .refused(shekyl_operator_alarm::ServeSocketFault::HeldElsewhere);

    // The serving task's three.
    serve_set::apply(
        &alarms,
        ServeSetObservation::RefreshFailed {
            already_pruned: None,
        },
    );
    disk::apply(
        &alarms,
        DiskObservation::Measured {
            free_bytes: 10,
            threshold_bytes: 20,
        },
    );
    serve_health::apply(
        &alarms,
        ServeHealthObservation::Tick(ServeCounters {
            sign_failures: 1,
            ..ServeCounters::default()
        }),
    );

    // The onion's row, through its producer's mapping: evidence past the
    // bound.
    shekyl_operator_alarm::onion::apply(
        &alarms,
        shekyl_p_host::OnionReading::Unchecked { age: 12_000 },
    );

    // The persona's tor, through its translator.
    let (posture, rx) = tokio::sync::watch::channel(TorPosture::Degraded {
        cause: Some(TransportFault::OutboundBlocked),
    });
    let translator = spawn_tor_posture_translator(rx, Arc::clone(&alarms), std::future::pending());

    let reply = settle(&alarms, |r| {
        alarm_key(row(r, "transport-liveness")).is_some()
    })
    .await;
    for (condition, alarm) in [
        ("transport-liveness", "transport-degraded"),
        ("onion-reachability", "onion-unreachable"),
        ("serve-set-integrity", "serve-set-refresh-failing"),
        ("serve-disk-headroom", "serve-disk-low"),
        ("serve-health", "serve-signing-refused"),
        ("chain-progress", "chain-progress-stalled"),
        ("epoch-claim", "epoch-unclaimed"),
        ("claim-forfeiture", "claim-forfeited"),
        ("pending-funds-integrity", "reservation-spent-elsewhere"),
        ("serve-persona", "serve-persona-ambiguous"),
        ("serve-start", "serve-held"),
        ("serve-awake", "serve-slept"),
        ("serve-socket", "serve-socket-refused"),
    ] {
        let at = row(&reply, condition);
        assert_eq!(at["arming"], json!({"armed": null}), "{condition}: {reply}");
        assert_eq!(
            alarm_key(at).as_deref(),
            Some(alarm),
            "{condition}: {reply}"
        );
    }
    assert_eq!(
        row(&reply, "transport-liveness")["fault"]["problem"],
        json!({"transport-degraded": {"cause": {"outbound-blocked": null}}}),
    );
    assert_eq!(
        row(&reply, "chain-progress")["fault"]["problem"],
        json!({"chain-progress-stalled": {"height": 40, "age": 900}}),
    );
    assert_eq!(
        row(&reply, "serve-persona")["fault"]["problem"],
        json!({"serve-persona-ambiguous": {"persona_count": 2}}),
    );
    assert_eq!(
        row(&reply, "serve-start")["fault"]["problem"],
        json!({"serve-held": {"cause": {"peerless": null}}}),
    );
    // The epoch is `null` until the wallet has read its node after the wake.
    assert_eq!(
        row(&reply, "serve-awake")["fault"]["problem"],
        json!({"serve-slept": {"epoch": null}}),
    );
    // The cause alone: no path, socket name or directory.
    assert_eq!(
        row(&reply, "serve-socket")["fault"]["problem"],
        json!({"serve-socket-refused": {"cause": {"held-elsewhere": null}}}),
    );
    // Vanguard integrity is unknown while tor is degraded: disarmed, and
    // its fault is `null` because nothing is known, not because it is fine.
    assert_eq!(
        row(&reply, "vanguard-integrity")["arming"],
        json!({"disarmed": "transport-unready"}),
    );
    // The onion's cause is the object `daemon_status` carries for a node's
    // onion, and `unchecked` is not a finding that it cannot be reached.
    assert_eq!(
        row(&reply, "onion-reachability")["fault"]["problem"],
        json!({"onion-unreachable": {"cause": {"unchecked": null}, "age": 12_000}}),
    );
    // Before its first check comes back the row is not checked, with the
    // reason of its own, and the finding before it has left the row.
    shekyl_operator_alarm::onion::apply(&alarms, shekyl_p_host::OnionReading::Pending);
    let reply = wire(&alarms);
    assert_eq!(
        row(&reply, "onion-reachability")["arming"],
        json!({"disarmed": "first-check-pending"}),
    );
    assert_eq!(row(&reply, "onion-reachability")["fault"], json!(null));

    drop(posture);
    translator
        .await
        .expect("the translator ends when its posture channel closes");
}

/// **Each way the persona's Tor can be gone for good has its own key.** A
/// directory another program holds, one another account can write, one
/// that cannot be opened, a fault of the wallet's own, and a Tor that
/// could not be proven gone. Fails if two of them reach a client as one,
/// since their remedies differ.
#[test]
fn a_tor_that_will_not_start_names_why() {
    use shekyl_operator_alarm::InstanceFault;
    let alarms = OperatorAlarms::new();
    for (fault, key) in [
        (InstanceFault::RootHeld, "held-elsewhere"),
        (InstanceFault::RootExposed, "exposed"),
        (InstanceFault::RootUnusable, "unusable"),
        (InstanceFault::Internal, "internal"),
    ] {
        alarms.report_tor_not_started(fault);
        assert_eq!(
            row(&wire(&alarms), "transport-liveness")["fault"]["problem"],
            json!({"transport-degraded": {"cause": {key: null}}}),
        );
    }
    alarms.report_tor_unproven();
    assert_eq!(
        row(&wire(&alarms), "transport-liveness")["fault"]["problem"],
        json!({"transport-degraded": {"cause": {"unproven": null}}}),
    );
}

/// The rows carry nothing that names the persona's onion or a clock: the
/// only numbers are counts, heights, epochs, amounts and durations (agreed
/// with the Tor lane, 2026-11-28). Red edit: add a field the allow-list
/// does not name.
#[test]
fn the_reply_names_no_onion_and_no_clock() {
    let alarms = OperatorAlarms::new();
    apply_chain_progress(
        &alarms,
        ChainProgressObservation::Stalled {
            last_height: 1,
            stalled_for_secs: 2,
        },
    );
    // The onion's own alarm is the one most at risk of naming the onion.
    shekyl_operator_alarm::onion::apply(&alarms, shekyl_p_host::OnionReading::Unchecked { age: 3 });
    let reply = wire(&alarms);
    let text = reply.to_string();
    for banned in [
        ".onion",
        "address",
        "service_id",
        "time",
        "timestamp",
        "_at",
    ] {
        assert!(
            !text.contains(banned),
            "the reply carries `{banned}`: {text}"
        );
    }
}

/// Each reason a start could not make its socket is its own cause key, and
/// the payload is that key alone (Rick, 2026-12-28). Red edit: map
/// `PathTaken` to `unusable` in `alarm_view`.
#[test]
fn each_serve_socket_cause_is_its_own_key() {
    use shekyl_operator_alarm::ServeSocketFault as F;

    for (cause, key) in [
        (F::SessionMissing, "session-missing"),
        (F::PathLong, "path-long"),
        (F::PathByte, "path-byte"),
        (F::Exposed, "exposed"),
        (F::HeldElsewhere, "held-elsewhere"),
        (F::PathTaken, "path-taken"),
        (F::Unusable, "unusable"),
        (F::Internal, "internal"),
    ] {
        assert_eq!(
            serde_json::to_value(super::alarm_view(
                shekyl_operator_alarm::OperatorAlarm::ServeSocketRefused { cause }
            ))
            .expect("serializes"),
            json!({"serve-socket-refused": {"cause": {key: null}}}),
            "{cause:?}"
        );
    }
}

/// Acknowledging names the incident the reply showed. A live fault is not
/// in the queue, another incident changes nothing, the named one clears,
/// and repeating it is harmless. Red edit: have `wallet_alarm_acknowledge`
/// drop the incident, or acknowledge a fault that is still live.
#[test]
fn acknowledging_names_the_queued_incident() {
    let alarms = OperatorAlarms::new();
    apply_pending_outcomes(&alarms, 1, 0);
    let incident = row(&wire(&alarms), "pending-funds-integrity")["fault"]["incident"]
        .as_u64()
        .expect("a live fault names its incident");

    let live = wallet_alarm_acknowledge(&alarms, WalletAlarmAcknowledgeParams { incident });
    assert!(!live.acknowledged);
    assert!(row(&wire(&alarms), "pending-funds-integrity")["fault"].is_object());

    apply_pending_outcomes(&alarms, 0, 0);
    let cleared = wire(&alarms);
    assert_eq!(
        row(&cleared, "pending-funds-integrity")["fault"],
        Value::Null
    );
    assert_eq!(
        cleared["unacknowledged"],
        json!([{
            "incident": incident,
            "condition": "pending-funds-integrity",
            "problem": {"reservation-spent-elsewhere": {"record_count": 1, "held_count": 0}},
        }]),
    );

    let other = wallet_alarm_acknowledge(
        &alarms,
        WalletAlarmAcknowledgeParams {
            incident: incident + 1,
        },
    );
    assert!(!other.acknowledged);
    assert_eq!(
        wire(&alarms)["unacknowledged"].as_array().map(Vec::len),
        Some(1),
    );

    let acknowledged = wallet_alarm_acknowledge(&alarms, WalletAlarmAcknowledgeParams { incident });
    assert!(acknowledged.acknowledged);
    assert_eq!(wire(&alarms)["unacknowledged"], json!([]));

    let repeated = wallet_alarm_acknowledge(&alarms, WalletAlarmAcknowledgeParams { incident });
    assert!(!repeated.acknowledged);
}
