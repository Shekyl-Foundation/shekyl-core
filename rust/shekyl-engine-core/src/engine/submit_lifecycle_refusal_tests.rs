// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Retryable-refusal tests for the submit lifecycle driver.
//!
//! A stale root stops the resubmits and asks the user. A reference the
//! daemon has not reached does neither. Split out of
//! `submit_lifecycle_tests.rs` so that file stays under its size. The
//! hermetic stubs stay in the parent; this module is its child.

use super::*;
use shekyl_rpc_client::Rejection;

/// A stale probe refusal ends nothing (Rick, 2026-12-07): it stops the
/// watchdog's resubmits and raises the alarm. The bytes are neither
/// admitted nor terminally dead, the kernel has no retryable arm, so the
/// driver alarms directly, keeps the lock, and does not offer the same
/// bytes again: the daemon would refuse them again. Red edit: drop the
/// stop, and the next tick resubmits.
#[tokio::test]
async fn retryable_rejection_alarms_needs_rebuild_and_stops_resubmits() {
    let tx = txid(1);
    let host = StubHost::new(1_000 + CEILING)
        .with_held(held(1, 1_000))
        .with_bytes(tx, vec![0xAB; 8]);
    let daemon = StubDaemon::new();
    daemon.push_submit(Ok(TxSubmitOutcome::Rejected {
        cause: Rejection::StaleRoot,
    }));
    let mut d = driver();

    d.tick(&host, &daemon, &NoSaveCommit).await;

    assert_eq!(
        alarm_reasons(&host.events()),
        vec![WatchdogAlarmReason::ReferenceStaleNeedsRebuild]
    );
    assert!(host.is_held(&tx), "no release on a retryable rejection");
    assert!(host.released().is_empty());
    assert!(host.resubmits_are_stopped(&tx));

    host.set_synced(1_000 + CEILING + 1);
    d.tick(&host, &daemon, &NoSaveCommit).await;
    assert_eq!(
        daemon.submit_calls(),
        1,
        "the stale bytes are not offered again"
    );
    assert!(host.is_held(&tx), "the send is still held");
}

/// A refusal of a reference too recent, or one the daemon does not know, is
/// a daemon behind the bytes (`RetryableRejectCause`'s dispositions): the
/// same bytes can be admitted once it catches up. The driver raises no
/// alarm and keeps re-offering them. Only a stale root stops the resubmits
/// and asks the user. Red edit: raise `ReferenceStaleNeedsRebuild` here,
/// and the send appears on the decision list while the wallet is still
/// offering it.
#[tokio::test]
async fn a_daemon_behind_the_reference_keeps_the_resubmits() {
    for cause in [Rejection::ReferenceTooRecent, Rejection::ReferenceUnknown] {
        let tx = txid(1);
        let host = StubHost::new(1_000 + CEILING)
            .with_held(held(1, 1_000))
            .with_bytes(tx, vec![0xAB; 8]);
        let daemon = StubDaemon::new();
        daemon.push_submit(Ok(TxSubmitOutcome::Rejected {
            cause: cause.clone(),
        }));
        daemon.push_submit(Ok(TxSubmitOutcome::Rejected {
            cause: cause.clone(),
        }));
        let mut d = driver();

        d.tick(&host, &daemon, &NoSaveCommit).await;
        assert!(
            alarm_reasons(&host.events()).is_empty(),
            "{cause:?}: a daemon behind the bytes is not an alarm"
        );
        assert!(!host.resubmits_are_stopped(&tx), "{cause:?}");
        let facts = host.held_send_facts();
        let fact = &facts[0];
        assert_eq!(
            held_send_attention(
                fact.has_bytes,
                fact.dispatched_this_session,
                fact.resubmits_stopped,
                fact.latched,
            ),
            HeldSendAttention::Automatic { latched: None },
            "{cause:?}: the send stays off the decision list"
        );

        host.set_synced(1_000 + CEILING + 1);
        d.tick(&host, &daemon, &NoSaveCommit).await;
        assert_eq!(
            daemon.submit_calls(),
            2,
            "{cause:?}: the same bytes are offered again"
        );
        assert!(
            alarm_reasons(&host.events()).is_empty(),
            "{cause:?}: the later tick still raises nothing"
        );
        assert!(host.is_held(&tx), "{cause:?}: the send is still held");
        assert!(host.released().is_empty(), "{cause:?}");
    }
}

/// A stale refusal reports itself even when another alarm was latched first
/// (the latch is first-write-wins): the stop carries the edge, and the
/// user-facing attention reads the stop. Red edit: emit through the latch
/// alone, and the stale refusal of an overdue send is never reported.
#[tokio::test]
async fn a_stale_refusal_after_an_earlier_alarm_still_alarms_stale() {
    let tx = txid(1);
    let host = StubHost::new(1_000 + CEILING)
        .with_held(held(1, 1_000))
        .with_bytes(tx, vec![0xAB; 8]);
    assert!(host.latch_alarm(tx, WatchdogAlarmReason::HeldOverdue));
    let daemon = StubDaemon::new();
    daemon.push_submit(Ok(TxSubmitOutcome::Rejected {
        cause: Rejection::StaleRoot,
    }));
    let mut d = driver();

    d.tick(&host, &daemon, &NoSaveCommit).await;

    assert_eq!(
        alarm_reasons(&host.events()),
        vec![WatchdogAlarmReason::ReferenceStaleNeedsRebuild]
    );
    let fact = host.held_send_facts()[0];
    assert_eq!(
        held_send_attention(
            fact.has_bytes,
            fact.dispatched_this_session,
            fact.resubmits_stopped,
            fact.latched,
        ),
        HeldSendAttention::Ask(WatchdogAlarmReason::ReferenceStaleNeedsRebuild)
    );
}
