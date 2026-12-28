// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The write-stall bound measures the peer.
//!
//! [`write_bounded`] times one [`tokio::io::AsyncWriteExt::write`] at a time.
//! Bytes accepted start [`WRITE_STALL_TIMEOUT`] over. A poll that finds the
//! socket writable writes, however late it is. The clock here is paused:
//! one peer drains across the bound, one poll arrives after the bound onto
//! a writable socket, and one peer stops reading. Only the last is a stall
//! cut, and only it moves the endpoint's count of them. A peer that keeps
//! reading, too slowly for the whole response to finish inside
//! [`WRITE_TIMEOUT`], is cut by that bound and counted there alone.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use shekyl_types::BlockHeight;
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};

use super::super::{
    render_bad_request, write_bounded, write_whole_response_bounded, Resolved, ResponseBound,
    StallBound, WRITE_STALL_TIMEOUT, WRITE_TIMEOUT,
};
use crate::serve_counters::ServeCounterReader;
use crate::{PassSigner, TestReceiptKeySigner};

/// Duplex capacity for a stall test. One poll fills it, so the clock arms
/// before any later advance.
const STALL_PIPE_BYTES: usize = 1024;

/// Pipe-fulls one cross-bound write sends. More than
/// [`STALL_DRAINS_PER_BOUND`], so the write is still open when the whole
/// span passes [`WRITE_STALL_TIMEOUT`].
const STALL_PIPE_FILLS: usize = 8;

/// Pipe-fulls in the late-poll write. One fills the pipe and arms the
/// clock, one is what the late poll accepts, and one is still waiting, so
/// a `write_all` of the whole slice cannot finish on that poll.
const STALL_LATE_POLL_FILLS: usize = 3;
const _: () = assert!(
    STALL_LATE_POLL_FILLS > 2,
    "the late poll accepts one fill and still leaves bytes waiting"
);

/// Pipe-fulls offered to a peer that never reads. One fills the pipe; the
/// next write finds no room and is the one the clock times.
const STALL_NEVER_READS_FILLS: usize = 2;
const _: () = assert!(
    STALL_NEVER_READS_FILLS > 1,
    "one fill leaves the pipe full, so the next write is the one that stalls"
);

/// Drains that fit inside one stall bound. Two or more, so one gap is
/// strictly inside the bound.
const STALL_DRAINS_PER_BOUND: u32 = 3;

/// One millisecond past a bound. The paused clock moves in millisecond
/// ticks, so this is the smallest advance that is strictly later.
const STALL_BOUND_STEP: Duration = Duration::from_millis(1);

/// One drain's wait. [`STALL_PIPE_FILLS`] of them run past the bound.
fn stall_drain_gap() -> Duration {
    WRITE_STALL_TIMEOUT / STALL_DRAINS_PER_BOUND
}

/// Strictly past a clock armed at the previous poll.
fn past_the_stall_bound() -> Duration {
    WRITE_STALL_TIMEOUT + STALL_BOUND_STEP
}

/// Take one buffered pipe-full.
///
/// The bytes are already written, so this polls and does not wait: a
/// paused clock does not move.
fn take_full_pipe(client: &mut tokio::io::DuplexStream, cx: &mut Context<'_>, buf: &mut [u8]) {
    let mut read = ReadBuf::new(buf);
    match Pin::new(client).poll_read(cx, &mut read) {
        Poll::Ready(Ok(())) => {
            assert_eq!(
                read.filled().len(),
                STALL_PIPE_BYTES,
                "a full pipe was buffered"
            );
        }
        other => panic!("a full pipe was buffered, got {other:?}"),
    }
}

fn assert_stall_schedule_crosses_the_bound() {
    let gap = stall_drain_gap();
    assert!(
        gap < WRITE_STALL_TIMEOUT,
        "one drain waits inside the stall bound"
    );
    assert!(
        gap * u32::try_from(STALL_PIPE_FILLS).expect("fills fit u32") > WRITE_STALL_TIMEOUT,
        "the whole write runs past the stall bound"
    );
}

/// A peer that drains inside the bound, across a span longer than the
/// bound, keeps the write.
///
/// The edit that makes this red is a timeout around `write_all` of the
/// whole slice: the clock then starts at the first poll and is not cleared
/// when a later poll accepts bytes.
#[tokio::test(start_paused = true)]
async fn a_peer_that_drains_across_the_bound_keeps_the_write() {
    assert_stall_schedule_crosses_the_bound();
    let (mut server, mut client) = tokio::io::duplex(STALL_PIPE_BYTES);
    let bytes = vec![0xcdu8; STALL_PIPE_BYTES * STALL_PIPE_FILLS];
    let counters = ServeCounterReader::zeroed();
    let count = counters.writer();
    let writer =
        tokio::spawn(
            async move { write_bounded(&mut server, &bytes, &count, StallBound::Ruled).await },
        );
    // The writer fills the pipe and blocks, which arms the clock, before
    // any advance.
    tokio::task::yield_now().await;

    let mut got = Vec::new();
    let mut buf = vec![0u8; STALL_PIPE_BYTES];
    for _ in 0..STALL_PIPE_FILLS {
        let n = client.read(&mut buf).await.expect("read");
        assert_eq!(n, STALL_PIPE_BYTES, "the writer had a full pipe buffered");
        got.extend_from_slice(&buf[..n]);
        tokio::time::advance(stall_drain_gap()).await;
    }
    writer
        .await
        .expect("join")
        .expect("drains inside the bound, across a span longer than it, are not a stall");
    assert_eq!(got.len(), STALL_PIPE_BYTES * STALL_PIPE_FILLS);
    assert_eq!(
        counters.stall_cut_count(),
        0,
        "a write that finished is not a cut"
    );
}

/// A poll that arrives after the bound, and finds the socket writable,
/// writes. That lateness is not a stall.
///
/// The first poll fills the pipe and arms the clock, with bytes still
/// waiting. One pipe-full is read back, so the next poll has room, and
/// the clock is moved past the bound before that poll. The poll accepts
/// one fill and still has one waiting. A timeout around `write_all` of
/// the whole slice stays pending on what is left and cuts. A clock that
/// starts over on the bytes just accepted writes the rest.
#[tokio::test(start_paused = true)]
async fn a_late_poll_of_a_writable_socket_is_not_a_stall() {
    let (mut server, mut client) = tokio::io::duplex(STALL_PIPE_BYTES);
    let bytes = vec![0xabu8; STALL_PIPE_BYTES * STALL_LATE_POLL_FILLS];
    // Polled here, not spawned: `advance` wakes a sleep and does not poll
    // it, so the late poll has to be this task's next poll of the write.
    let mut cx = Context::from_waker(Waker::noop());
    let counters = ServeCounterReader::zeroed();
    let count = counters.writer();
    let mut write = std::pin::pin!(write_bounded(
        &mut server,
        &bytes,
        &count,
        StallBound::Ruled
    ));
    assert!(
        write.as_mut().poll(&mut cx).is_pending(),
        "the first poll fills the pipe and arms the clock"
    );

    let mut buf = [0u8; STALL_PIPE_BYTES];
    take_full_pipe(&mut client, &mut cx, &mut buf);
    let mut got = buf.to_vec();

    // Armed after the write's own clock, for the same duration. Once this
    // one has fired, that earlier clock has too.
    let mut stall_clock = std::pin::pin!(tokio::time::sleep(WRITE_STALL_TIMEOUT));
    assert!(stall_clock.as_mut().poll(&mut cx).is_pending());
    tokio::time::advance(past_the_stall_bound()).await;
    assert!(
        stall_clock.as_mut().poll(&mut cx).is_ready(),
        "the stall clock has fired before the late poll"
    );

    match write.as_mut().poll(&mut cx) {
        Poll::Pending => {}
        Poll::Ready(Ok(())) => panic!(
            "the late poll finished the whole slice, so a timeout around write_all would too"
        ),
        Poll::Ready(Err(e)) => {
            panic!("a poll that finds room writes that room, it does not cut ({e})")
        }
    }

    // The late poll accepted one fill and left one. Drain that fill, then
    // the last poll finds room and finishes.
    take_full_pipe(&mut client, &mut cx, &mut buf);
    got.extend_from_slice(&buf);
    match write.as_mut().poll(&mut cx) {
        Poll::Ready(result) => {
            result.expect("a poll that finds room writes, however late it is");
        }
        Poll::Pending => panic!("the last fill found no room"),
    }
    take_full_pipe(&mut client, &mut cx, &mut buf);
    got.extend_from_slice(&buf);
    assert_eq!(got, bytes);
    assert_eq!(counters.stall_cut_count(), 0, "a late poll is not a cut");
}

/// A peer that stops reading is cut when the bound runs out. The clock
/// starts at the first poll that finds no room.
///
/// The edit that makes this red is a longer stall bound. Waiting on the
/// handle first lets the paused clock run on to whatever deadline the
/// write armed, so the cut would still arrive.
#[tokio::test(start_paused = true)]
async fn a_peer_that_stops_reading_is_cut_at_the_stall_bound() {
    let (mut server, _client_keeps_the_pipe_open_and_never_reads) =
        tokio::io::duplex(STALL_PIPE_BYTES);
    let bytes = vec![0xefu8; STALL_PIPE_BYTES * STALL_NEVER_READS_FILLS];
    let counters = ServeCounterReader::zeroed();
    let count = counters.writer();
    let writer =
        tokio::spawn(
            async move { write_bounded(&mut server, &bytes, &count, StallBound::Ruled).await },
        );
    // The writer fills the pipe and arms the clock before any advance.
    // Without this yield the later `is_finished` is false, and an await
    // would auto-advance to a deadline that was never pinned.
    tokio::task::yield_now().await;
    tokio::time::advance(past_the_stall_bound()).await;
    // The advance wakes the writer; this yield polls it, so the cut is
    // observed here rather than by an await that moves the clock.
    tokio::task::yield_now().await;
    assert!(
        writer.is_finished(),
        "the stall bound has already cut a peer that never reads"
    );
    let err = writer
        .await
        .expect("join")
        .expect_err("a peer that never drains is cut");
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert_eq!(counters.stall_cut_count(), 1, "the cut is counted once");
}

/// A pipe one byte wide: any response fills it on its first write.
const ONE_BYTE_PIPE: usize = 1;

/// A response the connection writes is counted when its peer stops
/// reading: the count is the connection's own writer, passed down from
/// the response to every write, so a response shape cannot skip it.
///
/// The 400 is the shortest response and goes through the same writes as a
/// shard's, under the whole-response bound as a connection writes it. The
/// edits that make this red are a stall that is not recorded where
/// `write_bounded` decides it, a response that records it on a writer other
/// than the one it was given, or a stall cut also counted as a
/// whole-response cut.
#[tokio::test(start_paused = true)]
async fn a_response_to_a_peer_that_stops_reading_is_a_counted_cut() {
    assert!(
        render_bad_request().len() > ONE_BYTE_PIPE,
        "the response does not fit the pipe, so its write stalls"
    );
    let (mut server, _client_never_reads) = tokio::io::duplex(ONE_BYTE_PIPE);
    let counters = ServeCounterReader::zeroed();
    let count = counters.writer();
    let signer: Arc<dyn PassSigner> =
        Arc::new(TestReceiptKeySigner::ephemeral(BlockHeight::from_raw(0)));
    let writer = tokio::spawn(async move {
        write_whole_response_bounded(
            &mut server,
            Resolved::Invalid,
            signer,
            &count,
            StallBound::Ruled,
        )
        .await
    });
    tokio::task::yield_now().await;
    tokio::time::advance(past_the_stall_bound()).await;
    tokio::task::yield_now().await;
    assert!(writer.is_finished(), "the stall bound has cut the response");
    let ResponseBound::Returned(Err(err)) = writer.await.expect("join") else {
        panic!("the stall bound cuts long before the whole-response bound");
    };
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert_eq!(counters.stall_cut_count(), 1);
    assert_eq!(
        counters.whole_response_cut_count(),
        0,
        "a stall cut is not a whole-response cut"
    );
    assert_eq!(counters.served_count(), 0);
}

/// How far inside the stall bound each one-byte read sits, so the write
/// finishes before the stall rule cuts it.
const INSIDE_THE_STALL_BOUND: Duration = Duration::from_secs(1);

/// One byte's wait for the slow reader: inside the stall bound, so no write
/// waits it out, and long enough that the 400 outlasts the whole-response
/// bound.
fn slow_reader_gap() -> Duration {
    WRITE_STALL_TIMEOUT
        .checked_sub(INSIDE_THE_STALL_BOUND)
        .expect("the stall bound is longer than the margin inside it")
}

/// A peer that reads one byte at a time, each inside the stall bound, is
/// cut by the whole-response bound once the response has run
/// [`WRITE_TIMEOUT`], and that cut is counted as a whole-response cut and
/// not as a stall cut (Rick, 2026-12-25).
///
/// Red edits: count the bound's cut as a stall cut, or count it in both;
/// or leave it uncounted.
#[tokio::test(start_paused = true)]
async fn a_response_cut_by_the_whole_bound_is_not_a_stall_cut() {
    let response_bytes = render_bad_request().len();
    let reads_to_finish = u32::try_from(response_bytes).expect("a 400 is short");
    assert!(
        slow_reader_gap() * reads_to_finish > WRITE_TIMEOUT,
        "the slow reader cannot finish the response inside the whole bound"
    );
    let (mut server, mut client) = tokio::io::duplex(ONE_BYTE_PIPE);
    let counters = ServeCounterReader::zeroed();
    let count = counters.writer();
    let signer: Arc<dyn PassSigner> =
        Arc::new(TestReceiptKeySigner::ephemeral(BlockHeight::from_raw(0)));
    let reader = tokio::spawn(async move {
        let mut taken = 0_usize;
        let mut byte = [0_u8; ONE_BYTE_PIPE];
        loop {
            tokio::time::sleep(slow_reader_gap()).await;
            match client.read(&mut byte).await {
                Ok(0) | Err(_) => return taken,
                Ok(read) => taken += read,
            }
        }
    });
    let started = tokio::time::Instant::now();
    let outcome = write_whole_response_bounded(
        &mut server,
        Resolved::Invalid,
        signer,
        &count,
        StallBound::Ruled,
    )
    .await;
    let elapsed = started.elapsed();
    drop(server);

    let ResponseBound::WholeResponseCut(err) = outcome else {
        panic!("the whole-response bound cuts the response");
    };
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert!(
        elapsed >= WRITE_TIMEOUT,
        "cut at the whole bound, {elapsed:?}"
    );
    assert!(
        elapsed < WRITE_TIMEOUT + WRITE_STALL_TIMEOUT,
        "cut at the whole bound and not later, {elapsed:?}"
    );
    let taken = reader.await.expect("join");
    assert!(
        taken > 0,
        "the peer read, so no write waited the stall bound"
    );
    assert!(taken < response_bytes, "the response was cut, not finished");
    assert_eq!(counters.whole_response_cut_count(), 1);
    assert_eq!(
        counters.stall_cut_count(),
        0,
        "a whole-response cut is not a stall"
    );
    assert_eq!(counters.served_count(), 0);
}

/// With the stall bound off (the serve-pace probe's pause measurement,
/// `BA-T65`), a peer that stops reading is not cut at the stall bound,
/// and the whole-response bound still cuts it, counted there alone.
///
/// Red edits: let [`StallBound::Off`] keep the per-write timeout, which
/// cuts at the stall bound; or let it skip the whole-response bound too,
/// which never returns.
#[tokio::test(start_paused = true)]
async fn with_the_stall_bound_off_only_the_whole_bound_cuts() {
    let (mut server, _client_never_reads) = tokio::io::duplex(ONE_BYTE_PIPE);
    let counters = ServeCounterReader::zeroed();
    let count = counters.writer();
    let signer: Arc<dyn PassSigner> =
        Arc::new(TestReceiptKeySigner::ephemeral(BlockHeight::from_raw(0)));
    let writer = tokio::spawn(async move {
        write_whole_response_bounded(
            &mut server,
            Resolved::Invalid,
            signer,
            &count,
            StallBound::Off,
        )
        .await
    });
    tokio::task::yield_now().await;
    tokio::time::advance(past_the_stall_bound()).await;
    tokio::task::yield_now().await;
    assert!(
        !writer.is_finished(),
        "with the stall bound off, a write waits past it"
    );
    assert_eq!(counters.stall_cut_count(), 0);

    let started = tokio::time::Instant::now();
    let outcome = writer.await.expect("join");
    let elapsed = started.elapsed() + past_the_stall_bound();
    let ResponseBound::WholeResponseCut(err) = outcome else {
        panic!("the whole-response bound cuts a peer that never reads");
    };
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert!(
        elapsed >= WRITE_TIMEOUT,
        "cut at the whole bound, {elapsed:?}"
    );
    assert_eq!(counters.whole_response_cut_count(), 1);
    assert_eq!(
        counters.stall_cut_count(),
        0,
        "no stall cut with the bound off"
    );
}
