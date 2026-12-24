// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Session-boundary tests for the submit lifecycle driver.
//!
//! A send dispatched before this session, a row with no bytes, and a
//! resend that hands the send back to the automatic rung. Split out of
//! `submit_lifecycle_tests.rs` so that file stays under the size cap.
//! The hermetic stubs stay in the parent; this module is its child.

use super::*;
use shekyl_rpc_client::{Publication, Rejection};

/// Presence branching — absent leg: the probe returns `Submitted`
/// (the tx was evicted / never landed, the resubmit *is* the remedy)
/// and records a fresh hold. No alarm. The next chain advance asks
/// again, because a hold is a status read, and that answer does not
/// alarm either.
#[tokio::test]
async fn absent_reoffer_is_held_and_asked_again() {
    let tx = txid(1);
    let host = StubHost::new(1_000)
        .with_held(held(1, 1_000))
        .with_bytes(tx, vec![0xAB; 8]);
    let daemon = StubDaemon::new();
    daemon.push_submit(Ok(TxSubmitOutcome::Submitted { hash: tx }));
    daemon.push_submit(Ok(TxSubmitOutcome::AlreadyInPool {
        hash: tx,
        relay: Publication::Held,
    }));
    let mut d = driver();

    d.tick(&host, &daemon).await;
    assert_eq!(daemon.submit_calls(), 1);
    assert!(
        alarm_reasons(&host.events()).is_empty(),
        "a re-offer is a remedy, not an alarm"
    );

    d.tick(&host, &daemon).await;
    assert_eq!(
        daemon.submit_calls(),
        2,
        "a fresh hold is asked again on the next chain advance"
    );
    assert!(alarm_reasons(&host.events()).is_empty());
}

/// §2.6 confirmed-absent release: a definite terminal verdict on the
/// probe proves the bytes are in neither pool nor chain (single
/// egress, §7.1), so the F14 locks are released — outputs selectable
/// again — with **no** alarm and **no** rebuild.
#[tokio::test]
async fn terminal_probe_releases_confirmed_absent() {
    let tx = txid(1);
    let host = StubHost::new(1_000 + CEILING)
        .with_held(held(1, 1_000))
        .with_bytes(tx, vec![0xAB; 8]);
    let daemon = StubDaemon::new();
    daemon.push_submit(Ok(TxSubmitOutcome::Rejected {
        cause: Rejection::DoubleSpendConflict,
    }));
    let mut d = driver();

    d.tick(&host, &daemon).await;

    assert!(host.released().contains(&tx), "locks released");
    assert!(!host.is_held(&tx), "tx left the held projection");
    assert!(
        alarm_reasons(&host.events()).is_empty(),
        "release is not an alarm"
    );
}

/// A held send whose record holds no bytes cannot be probed: the kernel
/// still calls for the probe (past horizon), and the driver raises the
/// operator alarm instead — the lock stays placed, nothing is released,
/// and the daemon is never contacted for a submit.
#[tokio::test]
async fn missing_bytes_degrade_probe_to_alarm() {
    let tx = txid(1);
    // No `with_bytes`: the record holds none.
    let host = StubHost::new(1_000 + CEILING).with_held(held(1, 1_000));
    let daemon = StubDaemon::new();
    let mut d = driver();

    d.tick(&host, &daemon).await;

    assert_eq!(daemon.submit_calls(), 0, "no bytes → no resubmit");
    assert_eq!(
        alarm_reasons(&host.events()),
        vec![WatchdogAlarmReason::HeldBytesMissing]
    );
    assert!(host.is_held(&tx), "the lock is retained");
    assert!(host.released().is_empty());
}

/// A19: after a restart the bytes are saved, but resending them is the
/// user's decision. A held send dispatched before this session, with its
/// bytes, raises the operator alarm where the probe would run; the daemon
/// is never offered the bytes and nothing is released or pruned.
#[tokio::test]
async fn a_send_from_an_earlier_session_alarms_instead_of_resending() {
    let tx = txid(1);
    let host = StubHost::new(1_000 + CEILING)
        .with_held(held(1, 1_000))
        .with_bytes(tx, vec![0xAB; 8])
        .dispatched_earlier(tx);
    let daemon = StubDaemon::new();
    let mut d = driver();

    d.tick(&host, &daemon).await;

    assert_eq!(
        daemon.submit_calls(),
        0,
        "no automatic resend after a restart"
    );
    assert_eq!(
        alarm_reasons(&host.events()),
        vec![WatchdogAlarmReason::DispatchedBeforeThisSession]
    );
    assert_eq!(
        host.held_send_facts()
            .await
            .expect("the stub answers")
            .iter()
            .find(|fact| fact.tx_hash == tx)
            .map(|fact| fact.latched),
        Some(Some(WatchdogAlarmReason::DispatchedBeforeThisSession)),
        "the alarm is latched where the held-sends read sees it"
    );
    assert!(host.is_held(&tx), "the lock is retained");
    assert!(
        host.has_bytes(&tx),
        "the bytes are kept for the user's resend"
    );
    assert!(host.released().is_empty());

    // Edge-triggered: a second tick does not alarm again.
    d.tick(&host, &daemon).await;
    assert_eq!(alarm_reasons(&host.events()).len(), 1);
    assert_eq!(daemon.submit_calls(), 0);
}

/// The user's resend adopts the send into this session: the alarm clears
/// and the watchdog's automatic rung 1 applies to it again.
#[tokio::test]
async fn a_resend_returns_the_send_to_the_automatic_rung() {
    let tx = txid(1);
    let host = StubHost::new(1_000 + CEILING)
        .with_held(held(1, 1_000))
        .with_bytes(tx, vec![0xAB; 8])
        .dispatched_earlier(tx);
    let daemon = StubDaemon::new();
    let mut d = driver();

    d.tick(&host, &daemon).await;
    assert_eq!(daemon.submit_calls(), 0);

    host.adopt_into_session(tx);
    assert_eq!(
        host.held_send_facts()
            .await
            .expect("the stub answers")
            .iter()
            .find(|fact| fact.tx_hash == tx)
            .map(|fact| fact.latched),
        Some(None),
        "the resend clears the alarm"
    );
    d.tick(&host, &daemon).await;
    assert_eq!(daemon.submit_calls(), 1, "rung 1 runs for an adopted send");
}

/// No saved bytes outranks "earlier session": the user cannot resend
/// what the row does not hold, so the alarm names the missing bytes.
#[tokio::test]
async fn missing_bytes_outrank_an_earlier_session() {
    let tx = txid(1);
    let host = StubHost::new(1_000 + CEILING)
        .with_held(held(1, 1_000))
        .dispatched_earlier(tx);
    let daemon = StubDaemon::new();
    let mut d = driver();

    d.tick(&host, &daemon).await;

    assert_eq!(daemon.submit_calls(), 0);
    assert_eq!(
        alarm_reasons(&host.events()),
        vec![WatchdogAlarmReason::HeldBytesMissing]
    );
}

/// A resend that learns the bytes are published replaces a stale
/// held-overdue sight. The next tick probes from the publication
/// instead of raising the overdue alarm again.
#[tokio::test]
async fn a_reported_resend_replaces_the_overdue_sight() {
    let tx = txid(1);
    let host = StubHost::new(1_000 + CEILING)
        .with_held(held(1, 1_000))
        .with_bytes(tx, vec![0xAB; 8]);
    let daemon = StubDaemon::new();
    daemon.push_submit(Ok(TxSubmitOutcome::AlreadyInPool {
        hash: tx,
        relay: Publication::Overdue,
    }));
    let mut d = driver();
    d.tick(&host, &daemon).await;
    assert_eq!(
        alarm_reasons(&host.events()),
        vec![WatchdogAlarmReason::HeldOverdue]
    );
    assert_eq!(daemon.submit_calls(), 1);

    host.adopt_into_session(tx);
    let held = host
        .held_submits()
        .await
        .expect("the stub answers")
        .into_iter()
        .find(|row| row.tx_hash == tx)
        .expect("still held");
    let recorded = d
        .apply_reported_verdict(
            &host,
            held,
            TxSubmitOutcome::AlreadyInPool {
                hash: tx,
                relay: Publication::Public,
            },
        )
        .await
        .expect("the ledger owner runs");
    assert!(matches!(recorded, ReportedVerdict::Continued));

    d.tick(&host, &daemon).await;
    assert_eq!(
        daemon.submit_calls(),
        2,
        "the published sight is probed, not re-alarmed as overdue"
    );
    assert_eq!(
        alarm_reasons(&host.events()),
        vec![WatchdogAlarmReason::HeldOverdue],
        "the cleared overdue alarm is not raised again"
    );
}

/// The user's resend meets the same rule as the watchdog's probe: a stale
/// refusal keeps the locks, stops the resubmits, and does not release.
/// The end step ends a send; a refusal does not. Red edit: record a stale
/// resend as a terminal release.
#[tokio::test]
async fn a_resend_refused_stale_keeps_the_locks_and_stops_resubmits() {
    let tx = txid(1);
    let host = StubHost::new(1_000)
        .with_held(held(1, 1_000))
        .with_bytes(tx, vec![0xAB; 8]);
    let mut d = driver();
    let recorded = d
        .apply_reported_verdict(
            &host,
            held(1, 1_000),
            TxSubmitOutcome::Rejected {
                cause: Rejection::StaleRoot,
            },
        )
        .await
        .expect("the ledger owner runs");
    assert!(matches!(recorded, ReportedVerdict::Unrecorded));
    assert!(host.released().is_empty());
    assert!(host.resubmits_are_stopped(&tx));
}

/// A resend the daemon has queued answers `Queued`: delivered, with the
/// verdict pending. The driver records nothing, the locks stay, no alarm is
/// raised and the resubmits go on, which is how the verdict is collected.
/// This is the path of `tx_resend`, and of a stake funding's resubmit at
/// open. Red edit: refuse a queued verdict in `resend_answer`.
#[tokio::test]
async fn a_resend_the_daemon_queues_answers_queued() {
    let tx = txid(1);
    let host = StubHost::new(1_000)
        .with_held(held(1, 1_000))
        .with_bytes(tx, vec![0xAB; 8]);
    let mut d = driver();
    let outcome = TxSubmitOutcome::Queued { hash: tx };
    let recorded = d
        .apply_reported_verdict(&host, held(1, 1_000), outcome.clone())
        .await
        .expect("the ledger owner runs");
    let receipt = crate::engine::held_sends::resend_answer(tx, outcome, &recorded)
        .expect("a queued offer is delivered");
    assert_eq!(
        receipt.outcome,
        crate::engine::SubmitOutcome::Queued { hash: tx }
    );
    assert!(host.is_held(&tx), "the locks stay");
    assert!(host.released().is_empty());
    assert!(!host.resubmits_are_stopped(&tx));
    assert!(alarm_reasons(&host.events()).is_empty());
}

/// A probe the daemon answers `queued`, or has no room to queue, changes
/// nothing and asks again: no sight, no alarm, no release, no stop, the trace
/// says which, and each later tick offers the same bytes until the verdict. The send starts
/// overdue, so a sight recorded from a queued answer would end the asking.
/// Red edit: record a queued answer as a hold, or raise an alarm on it.
#[tokio::test]
async fn a_queued_probe_changes_nothing_and_is_asked_again() {
    let tx = txid(1);
    let host = StubHost::new(1_000 + CEILING)
        .with_held(held(1, 1_000))
        .with_bytes(tx, vec![0xAB; 8]);
    let daemon = StubDaemon::new();
    daemon.push_submit(Ok(TxSubmitOutcome::NotTaken { hash: tx }));
    daemon.push_submit(Ok(TxSubmitOutcome::Queued { hash: tx }));
    daemon.push_submit(Ok(TxSubmitOutcome::AlreadyInPool {
        hash: tx,
        relay: Publication::Public,
    }));
    let mut d = driver();
    let traces = || -> Vec<_> {
        host.events()
            .into_iter()
            .filter_map(|event| match event {
                PendingTxDiagnostic::WatchdogProbeResolved { outcome, .. } => Some(outcome),
                _ => None,
            })
            .collect()
    };

    for nth in 1..=2u64 {
        host.set_synced(1_000 + CEILING + nth);
        d.tick(&host, &daemon).await;
        assert_eq!(
            daemon.submit_calls(),
            usize::try_from(nth).expect("small"),
            "each tick offers the same bytes"
        );
        assert_eq!(
            host.held_submits().await.expect("the stub answers"),
            vec![held(1, 1_000)],
            "the baseline and the sight stand"
        );
        assert!(alarm_reasons(&host.events()).is_empty());
        assert!(host.released().is_empty());
        assert!(!host.resubmits_are_stopped(&tx));
    }
    assert_eq!(
        traces(),
        vec![WatchdogProbeOutcome::NotTaken, WatchdogProbeOutcome::Queued]
    );

    host.set_synced(1_000 + CEILING + 3);
    d.tick(&host, &daemon).await;
    assert_eq!(
        traces().last(),
        Some(&WatchdogProbeOutcome::InPool(Publication::Public)),
        "the verdict is collected by the same offer"
    );
}
