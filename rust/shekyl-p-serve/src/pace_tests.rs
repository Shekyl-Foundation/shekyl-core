// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A late poll of a writable socket is not a cut.
//!
//! [`write_bounded`] waits on one [`tokio::io::AsyncWriteExt::write`] at a
//! time, until the earlier of [`PAUSE_LIMIT`] from the attempt's start and
//! the instant the pace line reaches the bytes accepted.
//! [`tokio::time::timeout_at`] polls the write first, so a poll that comes
//! after either deadline and finds the socket writable writes. The serving
//! runtime runs below the daemon (`SH-3`), and that lateness is not the
//! peer's. Each test here moves the paused clock past one of the two
//! deadlines before a poll that finds room, and nothing is counted.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use shekyl_types::SHARD_LENGTH;
use tokio::io::{AsyncRead, ReadBuf};

use super::super::WRITE_TIMEOUT;
use super::{write_bounded, Pace, WriteFail, PAUSE_LIMIT, START_ALLOWANCE};
use crate::serve_counters::ServeCounterReader;

/// Duplex capacity. One poll fills it.
const PIPE_BYTES: usize = 1024;

/// Pipe-fulls in each write. One fills the pipe on the first poll, and two
/// are left for the polls after it.
const FILLS: usize = 3;

/// One millisecond past a deadline. The paused clock moves in millisecond
/// ticks, so this is the smallest advance that is strictly later.
const STEP: Duration = Duration::from_millis(1);

/// Take one buffered pipe-full. The bytes are already written, so this
/// polls and does not wait: the paused clock does not move.
fn take_full_pipe(client: &mut tokio::io::DuplexStream, cx: &mut Context<'_>, got: &mut Vec<u8>) {
    let mut buf = [0u8; PIPE_BYTES];
    let mut read = ReadBuf::new(&mut buf);
    match Pin::new(client).poll_read(cx, &mut read) {
        Poll::Ready(Ok(())) => {
            assert_eq!(read.filled().len(), PIPE_BYTES, "a full pipe was buffered");
            got.extend_from_slice(read.filled());
        }
        other => panic!("a full pipe was buffered, got {other:?}"),
    }
}

/// The offset from the first write at which the pace line reaches
/// `accepted` bytes, to the millisecond above it.
fn line_reaches(accepted: usize) -> Duration {
    let rise = WRITE_TIMEOUT
        .checked_sub(START_ALLOWANCE)
        .expect("the line rises before the whole-response bound");
    let accepted = u32::try_from(accepted).expect("a few pipe-fulls fit u32");
    let shard = u32::try_from(SHARD_LENGTH.to_raw()).expect("a shard's length fits u32");
    START_ALLOWANCE + rise * accepted / shard + STEP
}

/// A poll after the pause deadline that finds room writes.
///
/// The first poll fills the pipe and arms the next attempt's deadline:
/// [`PAUSE_LIMIT`] from now, before the line, which reaches one pipe-full
/// later than that. One pipe-full is read back and the clock moves past
/// the pause deadline before the next poll. That poll accepts one fill and
/// leaves one waiting, and the attempt after it is armed afresh. A timeout
/// around `write_all` of the whole slice would stay pending on what is
/// left and cut.
///
/// Red edit: poll the deadline before the write (a `select!` biased to the
/// sleep), or arm one deadline for the whole slice.
#[tokio::test(start_paused = true)]
async fn a_late_poll_past_the_pause_deadline_writes_and_is_not_counted() {
    let (mut server, mut client) = tokio::io::duplex(PIPE_BYTES);
    let bytes = vec![0xabu8; PIPE_BYTES * FILLS];
    // Polled here, not spawned: `advance` wakes a sleep and does not poll
    // it, so the late poll has to be this task's next poll of the write.
    let mut cx = Context::from_waker(Waker::noop());
    let counters = ServeCounterReader::zeroed();
    let count = counters.writer();
    let mut pace = Pace::default();
    let start = tokio::time::Instant::now();
    let mut write = std::pin::pin!(write_bounded(&mut server, &bytes, &count, &mut pace));
    assert!(
        write.as_mut().poll(&mut cx).is_pending(),
        "the first poll fills the pipe and arms the pause deadline"
    );
    assert!(
        PAUSE_LIMIT < line_reaches(PIPE_BYTES),
        "the armed deadline is the pause's, not the line's"
    );

    let mut got = Vec::new();
    take_full_pipe(&mut client, &mut cx, &mut got);
    let mut pause_deadline = std::pin::pin!(tokio::time::sleep_until(start + PAUSE_LIMIT));
    assert!(pause_deadline.as_mut().poll(&mut cx).is_pending());
    tokio::time::advance(PAUSE_LIMIT + STEP).await;
    assert!(
        pause_deadline.as_mut().poll(&mut cx).is_ready(),
        "the pause deadline has passed before the late poll"
    );

    match write.as_mut().poll(&mut cx) {
        Poll::Pending => {}
        Poll::Ready(Ok(())) => {
            panic!(
                "the late poll finished the whole slice, so a timeout around write_all would too"
            )
        }
        Poll::Ready(Err(WriteFail::Cut(cut))) => {
            panic!("a poll that finds room writes that room; it is not a {cut:?} cut")
        }
        Poll::Ready(Err(WriteFail::Io(e))) => panic!("the duplex failed: {e}"),
    }

    // The late poll accepted one fill and left one. Drain it, and the last
    // poll finds room and finishes.
    take_full_pipe(&mut client, &mut cx, &mut got);
    match write.as_mut().poll(&mut cx) {
        Poll::Ready(Ok(())) => {}
        Poll::Ready(Err(_)) => panic!("a poll that finds room writes, however late it is"),
        Poll::Pending => panic!("the last fill found no room"),
    }
    take_full_pipe(&mut client, &mut cx, &mut got);
    assert_eq!(got, bytes);
    assert_eq!(counters.pause_cut_count(), 0, "a late poll is not a cut");
    assert_eq!(counters.slow_cut_count(), 0, "a late poll is not a cut");
}

/// A poll after the line's deadline that finds room writes.
///
/// The first poll fills the pipe. Half a pause limit later one fill is
/// read back and the next poll accepts one more, so the attempt after it
/// begins then, with two fills accepted: its pause deadline is a pause
/// limit from that start, and the line reaches two fills well before it.
/// The clock moves past the line's instant, one fill is read back, and the
/// late poll takes the last fill and finishes.
///
/// Red edit: poll the deadline before the write (a `select!` biased to
/// the sleep).
#[tokio::test(start_paused = true)]
async fn a_late_poll_past_the_line_writes_and_is_not_counted() {
    let (mut server, mut client) = tokio::io::duplex(PIPE_BYTES);
    let bytes = vec![0xcdu8; PIPE_BYTES * FILLS];
    let mut cx = Context::from_waker(Waker::noop());
    let counters = ServeCounterReader::zeroed();
    let count = counters.writer();
    let mut pace = Pace::default();
    let start = tokio::time::Instant::now();
    let mut write = std::pin::pin!(write_bounded(&mut server, &bytes, &count, &mut pace));
    assert!(
        write.as_mut().poll(&mut cx).is_pending(),
        "the first poll fills the pipe"
    );

    let mut got = Vec::new();
    let half = PAUSE_LIMIT / 2;
    tokio::time::advance(half).await;
    take_full_pipe(&mut client, &mut cx, &mut got);
    assert!(
        write.as_mut().poll(&mut cx).is_pending(),
        "the second fill is accepted and the third waits"
    );
    let line = line_reaches(2 * PIPE_BYTES);
    assert!(
        line < half + PAUSE_LIMIT,
        "the armed deadline is the line's, not the pause's"
    );

    take_full_pipe(&mut client, &mut cx, &mut got);
    let mut line_deadline = std::pin::pin!(tokio::time::sleep_until(start + line));
    assert!(line_deadline.as_mut().poll(&mut cx).is_pending());
    tokio::time::advance(
        line.checked_sub(half)
            .expect("the line is after half a pause")
            + STEP,
    )
    .await;
    assert!(
        line_deadline.as_mut().poll(&mut cx).is_ready(),
        "the line's deadline has passed before the late poll"
    );

    match write.as_mut().poll(&mut cx) {
        Poll::Ready(Ok(())) => {}
        Poll::Ready(Err(WriteFail::Cut(cut))) => {
            panic!("a poll that finds room writes that room; it is not a {cut:?} cut")
        }
        Poll::Ready(Err(WriteFail::Io(e))) => panic!("the duplex failed: {e}"),
        Poll::Pending => panic!("the late poll found room for the last fill"),
    }
    take_full_pipe(&mut client, &mut cx, &mut got);
    assert_eq!(got, bytes);
    assert_eq!(counters.pause_cut_count(), 0, "a late poll is not a cut");
    assert_eq!(counters.slow_cut_count(), 0, "a late poll is not a cut");
}
