// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Watching for the peer's end while a call is answered: what is an end,
//! what is not, and what the watch leaves as it was.
//!
//! Every test here pauses time. A paused clock moves only when no task can
//! run, so a watch that ends has ended before its limit however loaded the
//! host is, and one that runs out had nothing left to wake it.

use std::future::poll_fn;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::{bytes, pair, PeerEnd, RecordStream};
use crate::{MAX_PAYLOAD, RECORD_IDLE};

/// The watch, for as long as `within`. `None` while the peer is still
/// there and no record is ahead: the socket has not woken the watch.
async fn peer_end<T: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut RecordStream<T>,
    within: Duration,
) -> Option<std::io::Result<PeerEnd>> {
    tokio::time::timeout(within, poll_fn(|cx| stream.poll_peer_end(cx)))
        .await
        .ok()
}

/// The watch finished, and this is what it found.
fn found(watched: Option<std::io::Result<PeerEnd>>) -> PeerEnd {
    watched
        .expect("the watch finished")
        .expect("the stream is open")
}

const A_MOMENT: Duration = Duration::from_millis(50);

/// The peer's close record is its end, and so is a transport that ends
/// without one: a wallet that is gone sent no record.
#[tokio::test(start_paused = true)]
async fn a_close_record_and_a_cut_transport_are_both_the_peers_end() {
    let (mut client, mut daemon) = pair(1 << 20);
    assert!(peer_end(&mut daemon, A_MOMENT).await.is_none());
    client.shutdown().await.unwrap();
    assert_eq!(found(peer_end(&mut daemon, A_MOMENT).await), PeerEnd::Ended);

    let (client, mut daemon) = pair(1 << 20);
    drop(client);
    assert_eq!(found(peer_end(&mut daemon, A_MOMENT).await), PeerEnd::Ended);
}

/// A quiet peer is waited for past the idle, and the stream is as good as
/// before: the idle times a session nothing is asked of, not one the peer
/// waits on. Red edit: watch with `poll_read`, and the idle ends it.
#[tokio::test(start_paused = true)]
async fn no_idle_runs_while_the_end_is_watched_for() {
    let (mut client, mut daemon) = pair(1 << 20);
    assert!(peer_end(&mut daemon, RECORD_IDLE * 3).await.is_none());
    client.write_all(b"next").await.unwrap();
    client.flush().await.unwrap();
    let mut got = [0; 4];
    daemon.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"next");
}

/// Records sent early are not the peer's end. They are read afterwards in
/// order, and until then the claim of the message in hand stands: an
/// ordinary record sent behind a submission does not take the submission's
/// place. Red edit: admit the early record's shape in `peer_end_step`.
#[tokio::test(start_paused = true)]
async fn an_early_record_is_kept_and_leaves_the_claim_as_it_was() {
    let (mut client, mut daemon) = pair(1 << 20);
    let shape = daemon.inbound_shape();
    client.submission_mark().arm();
    client.write_all(&bytes(300)).await.unwrap();
    client.flush().await.unwrap();
    let mut got = vec![0; 300];
    daemon.read_exact(&mut got).await.unwrap();
    assert!(shape.ends_in_submission());

    for early in [b"one", b"two"] {
        client.write_all(early).await.unwrap();
        client.flush().await.unwrap();
    }
    assert_eq!(found(peer_end(&mut daemon, A_MOMENT).await), PeerEnd::Ahead);
    assert!(shape.ends_in_submission(), "the claim moved");

    let mut got = [0; 6];
    daemon.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"onetwo");
    assert!(!shape.ends_in_submission());
}

/// What a peer sends early is buffered up to one record and no further,
/// however much it sends and however often the watch is asked. Red edits,
/// each of which fails here: in `peer_end_step`, drop the `return` after a
/// record is set ahead; drop the check at its top that a record is ahead;
/// or fill until the transport is empty once one is.
///
/// The transport holds a mebibyte, and the sender fills it before the
/// watch first looks: on this one-thread runtime a yield runs the sender
/// until it can write no more. So far more than a record is there to take,
/// and a watch that took it would hold it.
#[tokio::test(start_paused = true)]
async fn the_watch_buffers_one_record_and_no_more() {
    const WAITING: usize = 1 << 20;
    let (mut client, mut daemon) = pair(WAITING);
    let daemon_counters = daemon.counters();
    let sending = tokio::spawn(async move {
        client.write_all(&bytes(4 << 20)).await.unwrap();
        client.flush().await.unwrap();
        client
    });
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(found(peer_end(&mut daemon, A_MOMENT).await), PeerEnd::Ahead);
    // One record is opened, the one ahead. What is left unopened is what
    // the last read took past it, less than a second record.
    let opened = || daemon_counters.lock().unwrap().received.iter().sum::<u64>();
    assert_eq!(opened(), 1, "the watch opened past the record ahead");
    let held = daemon.unread_wire();
    assert!(
        held < MAX_PAYLOAD,
        "the watch read {held} bytes past the record ahead"
    );
    // Asked again, with the sender refilling the transport between: the
    // watch reads nothing more.
    for _ in 0..64 {
        tokio::task::yield_now().await;
        assert_eq!(found(peer_end(&mut daemon, A_MOMENT).await), PeerEnd::Ahead);
        assert_eq!(daemon.unread_wire(), held, "the watch went on reading");
    }
    assert_eq!(opened(), 1, "the watch opened past the record ahead");
    assert!(!sending.is_finished(), "the daemon took it all in");
    let mut got = vec![0; 4 << 20];
    daemon.read_exact(&mut got).await.unwrap();
    assert_eq!(got, bytes(4 << 20));
    drop(sending.await.unwrap());
}
