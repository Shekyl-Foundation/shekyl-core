// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The port between requests and the sync leg's runner, driven by hand:
//! these tests stand in for the runner, so each asserts what a request sees
//! for one thing the runner does.

use std::sync::Arc;
use std::time::Duration;

use shekyl_types::{BlockHeight, ChainCount};

use super::{scanned_count, PassReport, RescanFailure, RescanReport, SyncPort, TipRefusal};
use crate::engine::error::RefreshError;
use crate::engine::refresh::RefreshSummary;

fn summary(blocks: u64) -> RefreshSummary {
    RefreshSummary {
        processed_height_range: BlockHeight::from_raw(0)..BlockHeight::from_raw(blocks),
        blocks_processed: blocks,
        transfers_detected: 0,
        key_images_observed: 0,
        reorg: None,
        merge_attempts: 1,
    }
}

/// Long enough for a spawned request to have posted, short for a suite.
const SETTLE: Duration = Duration::from_millis(50);

#[tokio::test]
async fn a_request_with_no_runner_is_not_followed() {
    let port = SyncPort::default();
    let refused = port.request_pass(ChainCount::from_raw(5)).await;
    assert!(
        matches!(refused, Err(TipRefusal::NotFollowing)),
        "{refused:?}"
    );
}

#[tokio::test]
async fn a_request_ends_with_the_report_of_the_pass_that_took_it() {
    let port = SyncPort::default();
    port.attach();
    let waiter = tokio::spawn({
        let port = port.clone();
        async move { port.request_pass(ChainCount::from_raw(7)).await }
    });
    tokio::time::sleep(SETTLE).await;
    let work = port.take_work();
    assert_eq!(work.target, Some(ChainCount::from_raw(7)));
    assert!(!work.rescan);
    port.publish_pass(PassReport {
        covers: work.covers,
        outcome: Ok(summary(7)),
    });
    let reached = waiter.await.expect("waiter");
    assert_eq!(reached.expect("pass").blocks_processed, 7);
}

/// A refresh that arrives while a pass runs is answered by the next pass,
/// and reports what both scanned: a catch-up the request waited through is
/// not reported as nothing done. A request that overlapped no pass counts
/// its own alone. Red edit: publish the answering pass's summary as it is.
#[tokio::test]
async fn a_request_during_a_pass_reports_both_passes() {
    let port = SyncPort::default();
    port.attach();
    let ask = |target: u64| {
        let port = port.clone();
        tokio::spawn(async move { port.request_pass(ChainCount::from_raw(target)).await })
    };
    let running = port.take_work();
    let during = ask(3000);
    tokio::time::sleep(SETTLE).await;
    port.publish_pass(PassReport {
        covers: running.covers,
        outcome: Ok(summary(3000)),
    });
    let next = port.take_work();
    port.publish_pass(PassReport {
        covers: next.covers,
        outcome: Ok(summary(0)),
    });
    let during = during.await.expect("waiter").expect("pass");
    assert_eq!(during.blocks_processed, 3000, "the pass it waited through");

    let alone = ask(3005);
    tokio::time::sleep(SETTLE).await;
    let work = port.take_work();
    port.publish_pass(PassReport {
        covers: work.covers,
        outcome: Ok(summary(5)),
    });
    let alone = alone.await.expect("waiter").expect("pass");
    assert_eq!(alone.blocks_processed, 5, "no pass overlapped it");
}

/// A request issued after a pass reported, and before the next took it,
/// waited through the next pass alone: the pass before is not its count.
/// Red edit: fold the earlier pass into every request the report covers.
#[tokio::test]
async fn a_request_after_a_pass_reported_counts_only_the_next() {
    let port = SyncPort::default();
    port.attach();
    let ask = |target: u64| {
        let port = port.clone();
        tokio::spawn(async move { port.request_pass(ChainCount::from_raw(target)).await })
    };
    let running = port.take_work();
    let during = ask(100);
    tokio::time::sleep(SETTLE).await;
    port.publish_pass(PassReport {
        covers: running.covers,
        outcome: Ok(summary(100)),
    });
    let after = ask(100);
    tokio::time::sleep(SETTLE).await;
    let next = port.take_work();
    port.publish_pass(PassReport {
        covers: next.covers,
        outcome: Ok(summary(0)),
    });
    let during = during.await.expect("waiter").expect("pass");
    assert_eq!(
        during.blocks_processed, 100,
        "it waited through both passes"
    );
    let after = after.await.expect("waiter").expect("pass");
    assert_eq!(
        after.blocks_processed, 0,
        "it waited through the next pass alone"
    );
}

/// A rescan's pass scans at least to the node's tip when the rescan was
/// asked for, not only to the last tip the driver saw: the reply says the
/// wallet is at the tip, so it must be. Red edit: leave the rescan's
/// target out of `wanted`.
#[tokio::test]
async fn a_rescan_scans_to_the_tip_it_was_asked_at() {
    let port = SyncPort::default();
    port.attach();
    port.advance(ChainCount::from_raw(1000));
    let waiter = tokio::spawn({
        let port = port.clone();
        async move { port.request_rescan(ChainCount::from_raw(1004)).await }
    });
    tokio::time::sleep(SETTLE).await;
    let work = port.take_work();
    assert!(work.rescan);
    assert_eq!(work.target, Some(ChainCount::from_raw(1004)));
    port.detach();
    let _stopped = waiter.await.expect("waiter");
}

/// A report of a pass that started before the request does not end it:
/// that pass's tip may be older than the one the request waits for.
#[tokio::test]
async fn a_report_of_an_earlier_pass_does_not_end_a_later_request() {
    let port = SyncPort::default();
    port.attach();
    let earlier = port.take_work();
    let waiter = tokio::spawn({
        let port = port.clone();
        async move { port.request_pass(ChainCount::from_raw(9)).await }
    });
    tokio::time::sleep(SETTLE).await;
    port.publish_pass(PassReport {
        covers: earlier.covers,
        outcome: Ok(summary(1)),
    });
    tokio::time::sleep(SETTLE).await;
    assert!(
        !waiter.is_finished(),
        "an earlier pass ended a later request"
    );
    let later = port.take_work();
    port.publish_pass(PassReport {
        covers: later.covers,
        outcome: Ok(summary(9)),
    });
    assert_eq!(
        waiter
            .await
            .expect("waiter")
            .expect("pass")
            .blocks_processed,
        10,
        "the later pass's nine, and the one it waited through"
    );
}

#[tokio::test]
async fn a_failed_pass_reaches_every_request_it_took() {
    let port = SyncPort::default();
    port.attach();
    let waiters: Vec<_> = (0..3)
        .map(|_| {
            let port = port.clone();
            tokio::spawn(async move { port.request_pass(ChainCount::from_raw(4)).await })
        })
        .collect();
    tokio::time::sleep(SETTLE).await;
    let work = port.take_work();
    port.publish_pass(PassReport {
        covers: work.covers,
        outcome: Err(Arc::new(RefreshError::ReorgStorm)),
    });
    for waiter in waiters {
        let refused = waiter.await.expect("waiter");
        assert!(
            matches!(&refused, Err(TipRefusal::Pass(e)) if matches!(**e, RefreshError::ReorgStorm)),
            "{refused:?}"
        );
    }
}

/// The runner stopping ends every wait: a closing wallet never leaves a
/// call waiting on a pass that will not come.
#[tokio::test]
async fn a_stopped_runner_ends_every_wait() {
    let port = SyncPort::default();
    port.attach();
    let pass = tokio::spawn({
        let port = port.clone();
        async move { port.request_pass(ChainCount::from_raw(3)).await }
    });
    let rescan = tokio::spawn({
        let port = port.clone();
        async move { port.request_rescan(ChainCount::from_raw(1)).await }
    });
    tokio::time::sleep(SETTLE).await;
    port.detach();
    let pass = pass.await.expect("pass waiter");
    assert!(matches!(pass, Err(TipRefusal::Stopped)), "{pass:?}");
    let rescan = rescan.await.expect("rescan waiter");
    assert!(
        matches!(rescan, Err(RescanFailure::Refused(TipRefusal::Stopped))),
        "{rescan:?}"
    );
    let later = port.request_pass(ChainCount::from_raw(3)).await;
    assert!(matches!(later, Err(TipRefusal::Stopped)), "{later:?}");
}

/// The pass scans to the higher of the driver's tip and the requests'.
#[tokio::test]
async fn the_pass_target_is_the_highest_tip_waited_for() {
    let port = SyncPort::default();
    port.attach();
    port.advance(ChainCount::from_raw(10));
    let _waiter = tokio::spawn({
        let port = port.clone();
        async move { port.request_pass(ChainCount::from_raw(12)).await }
    });
    tokio::time::sleep(SETTLE).await;
    assert_eq!(port.take_work().target, Some(ChainCount::from_raw(12)));
    port.advance(ChainCount::from_raw(11));
    assert_eq!(port.take_work().target, Some(ChainCount::from_raw(11)));
}

/// The driver's later count replaces the one it handed before, shorter
/// included. A pass after a shrink aims at the chain that exists. A
/// request's own tip is still the higher of the two. Red edit: keep
/// `max` in [`SyncPort::advance`](super::SyncPort::advance). The second
/// take then still aims at 12.
#[tokio::test]
async fn a_shorter_advance_replaces_the_drivers_count() {
    const PEAK: u64 = 12;
    const SHORTER: u64 = 9;
    let port = SyncPort::default();
    port.attach();
    port.advance(ChainCount::from_raw(PEAK));
    assert_eq!(port.take_work().target, Some(ChainCount::from_raw(PEAK)));
    port.advance(ChainCount::from_raw(SHORTER));
    assert_eq!(
        port.take_work().target,
        Some(ChainCount::from_raw(SHORTER)),
        "the pass aims at the chain the driver just handed over"
    );

    port.advance(ChainCount::from_raw(SHORTER));
    let _waiter = tokio::spawn({
        let port = port.clone();
        async move { port.request_pass(ChainCount::from_raw(PEAK)).await }
    });
    tokio::time::sleep(SETTLE).await;
    assert_eq!(
        port.take_work().target,
        Some(ChainCount::from_raw(PEAK)),
        "a request waiting for the old peak is not lowered"
    );
}

#[tokio::test]
async fn a_rescan_request_waits_until_the_pass_takes_it() {
    let port = SyncPort::default();
    port.attach();
    let waiter = tokio::spawn({
        let port = port.clone();
        async move { port.request_rescan(ChainCount::from_raw(1)).await }
    });
    tokio::time::sleep(SETTLE).await;
    assert!(
        port.rescan_asked(),
        "the pass sees the rescan between chunks"
    );
    let work = port.take_work();
    assert!(work.rescan);
    assert!(!port.rescan_asked(), "taking the work takes the rescan");
    port.publish_rescan(RescanReport {
        covers: work.covers,
        outcome: Ok(summary(2)),
    });
    assert_eq!(
        waiter
            .await
            .expect("waiter")
            .expect("rescan")
            .blocks_processed,
        2
    );
}

#[test]
fn the_scanned_count_is_one_past_the_tip() {
    assert_eq!(scanned_count(None), ChainCount::ZERO);
    assert_eq!(
        scanned_count(Some(BlockHeight::from_raw(0))),
        ChainCount::from_raw(1)
    );
    assert_eq!(
        scanned_count(Some(BlockHeight::from_raw(41))),
        ChainCount::from_raw(42)
    );
}
