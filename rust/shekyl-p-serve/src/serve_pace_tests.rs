// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pause limit and the pace line (`SERVE_TARGET_SOCKET.md` §5.5,
//! `SH-15`).
//!
//! Each test serves a whole shard through the connection handler the accept
//! loop spawns ([`serve_accepted`]), over a pipe that holds one
//! [`PIPE_BYTES`] at a time, with the clock paused. The requester reads the
//! pipe on a schedule, and the test reads how the connection ended and
//! which count moved. The pipe is small, so the bytes the handler has had
//! accepted run ahead of what the requester has read by at most one pipe.

use std::sync::Arc;
use std::time::Duration;

use shekyl_types::{BlockHeight, SHARD_LENGTH};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

use super::super::{
    serve_accepted, CompletedResponse, ConnectionDone, DRAIN_TIMEOUT, PAUSE_LIMIT, WRITE_TIMEOUT,
};
use super::{filler, good_get_shard_0, FixtureProvider, OWN_HEIGHT};
use crate::serve_counters::ServeCounterReader;
use crate::{PassSigner, ShardProvider, TestReceiptKeySigner};

/// What the pipe between the handler and the requester holds.
const PIPE_BYTES: usize = 1024;

/// The start allowance as the rules state it (`A`, RULED 120 s). The
/// handler's own constant is private; the line's cut times below are
/// worked from the ruled figures, so a change to the constant is a change
/// these tests see.
const START_ALLOWANCE_SECS: u64 = 120;

/// How the served connection ended, when, and the counts it left.
struct Ended {
    done: ConnectionDone,
    /// From the request's arrival to the handler's return. A response that
    /// returned, a cut included, is drained first: up to [`DRAIN_TIMEOUT`]
    /// more.
    after: Duration,
    /// Response bytes the requester read.
    read: usize,
    counters: ServeCounterReader,
}

/// The shard's length as a byte count.
fn shard_bytes() -> usize {
    usize::try_from(SHARD_LENGTH.to_raw()).expect("a shard fits usize")
}

/// Serve `GET /shard/0`, a whole shard, to a requester that `read` drives.
async fn serve_to<F, Fut>(read: F) -> Ended
where
    F: FnOnce(DuplexStream) -> Fut,
    Fut: std::future::Future<Output = usize> + Send + 'static,
{
    let (server, mut client) = tokio::io::duplex(PIPE_BYTES);
    client
        .write_all(good_get_shard_0().as_bytes())
        .await
        .expect("the request fits the pipe");
    let provider: Arc<dyn ShardProvider> = FixtureProvider::new([(0, filler(shard_bytes(), 0x3c))]);
    let signer: Arc<dyn PassSigner> = Arc::new(TestReceiptKeySigner::ephemeral(
        BlockHeight::from_raw(OWN_HEIGHT),
    ));
    let counters = ServeCounterReader::zeroed();
    let requester = tokio::spawn(read(client));
    let started = tokio::time::Instant::now();
    let done = serve_accepted(server, provider, signer, &counters).await;
    let after = started.elapsed();
    let read = requester.await.expect("the requester's task");
    Ended {
        done,
        after,
        read,
        counters,
    }
}

/// A requester that reads exactly `bytes` every `step`, to the end. A read
/// that finds less waits for the rest, so the pace is exactly the one asked
/// for. `step` is whole milliseconds: the paused clock moves in them, and a
/// step that is not would run slower than asked.
async fn read_at(mut client: DuplexStream, bytes: usize, step: Duration) -> usize {
    let mut taken = 0;
    let mut buf = [0_u8; PIPE_BYTES];
    loop {
        tokio::time::sleep(step).await;
        let mut this_step = 0;
        while this_step < bytes {
            let want = (bytes - this_step).min(PIPE_BYTES);
            match client.read(&mut buf[..want]).await {
                Ok(0) | Err(_) => return taken + this_step,
                Ok(read) => this_step += read,
            }
        }
        taken += this_step;
    }
}

/// A figure as `f64`, for the cut times worked below.
fn float(n: u64) -> f64 {
    f64::from(u32::try_from(n).expect("the figures here fit u32"))
}

/// When the line cuts a requester reading `bytes_per_second` from the
/// start, with a pipe-full accepted ahead of what it has read: the line
/// `S × (t − A) / (W − A)` meets `r × t + pipe` at
/// `t = (line pace × A + pipe) / (line pace − r)`.
fn line_cut_secs(bytes_per_second: u64) -> f64 {
    let rise = WRITE_TIMEOUT.as_secs() - START_ALLOWANCE_SECS;
    let line_pace = float(SHARD_LENGTH.to_raw()) / float(rise);
    let ahead = float(u64::try_from(PIPE_BYTES).expect("a pipe fits u64"));
    (line_pace * float(START_ALLOWANCE_SECS) + ahead) / (line_pace - float(bytes_per_second))
}

fn assert_counts(counters: &ServeCounterReader, pause: u64, slow: u64, overrun: u64) {
    assert_eq!(counters.pause_cut_count(), pause, "pause cuts");
    assert_eq!(counters.slow_cut_count(), slow, "slow cuts");
    assert_eq!(
        counters.whole_response_cut_count(),
        overrun,
        "whole-response cuts"
    );
}

/// A requester that stops reading is cut at the pause limit, counted as a
/// pause cut and nothing else.
///
/// Red edits: drop the pause limit from the write's deadline, and the line
/// cuts it a fraction of a second later as a slow cut; count the cut as a
/// slow cut; or leave it uncounted.
#[tokio::test(start_paused = true)]
async fn a_requester_that_stops_reading_is_cut_at_the_pause_limit() {
    let ended = serve_to(|client| async move {
        // Hold the pipe open and read nothing until the handler is done.
        let mut client = client;
        let mut buf = [0_u8; 1];
        tokio::time::sleep(WRITE_TIMEOUT * 2).await;
        drop(client.read(&mut buf).await);
        0
    })
    .await;
    assert!(
        matches!(ended.done, ConnectionDone::PauseCut),
        "{:?}",
        ended.done
    );
    assert!(ended.after >= PAUSE_LIMIT, "{:?}", ended.after);
    assert!(
        ended.after < PAUSE_LIMIT + DRAIN_TIMEOUT + Duration::from_secs(1),
        "cut at the pause limit, not later: {:?}",
        ended.after
    );
    assert_counts(&ended.counters, 1, 0, 0);
    assert_eq!(ended.counters.served_count(), 0);
}

/// A requester reading 3,000 bytes a second, below the line's pace, is cut
/// when the line reaches what it has had accepted: at about 231 s, counted
/// as a slow cut and nothing else. The design's ideal figure, with no pipe
/// ahead, is 230.8 s (§5.5).
///
/// Red edits: drop the line from the write's deadline, and the requester
/// holds its slot to the whole-response bound; count the cut as a pause
/// cut; or leave it uncounted.
#[tokio::test(start_paused = true)]
async fn a_requester_below_the_line_is_cut_when_the_line_reaches_it() {
    let rate = 3_000;
    let ended = serve_to(move |client| read_at(client, 3_000, Duration::from_secs(1))).await;
    assert!(
        matches!(ended.done, ConnectionDone::SlowCut),
        "{:?}",
        ended.done
    );
    let expected = line_cut_secs(rate);
    let after = ended.after.as_secs_f64();
    assert!(
        (after - expected).abs() < 2.0,
        "cut at {after:.1} s, the line at {expected:.1} s"
    );
    assert!(ended.after < PAUSE_LIMIT * 2, "{:?}", ended.after);
    assert_counts(&ended.counters, 0, 1, 0);
    assert!(
        ended.read < shard_bytes(),
        "the response was cut, not finished"
    );
}

/// A requester reading 5,000 bytes a second in small, even steps stays
/// ahead of the line until the whole-response bound ends it, counted there
/// alone (§5.5: "one at 5,000 reaches the line at 600 s, where the
/// whole-response rule ends it").
///
/// The steps are 1,000 bytes every 200 ms, so the reader takes 5,000 bytes
/// a second. While the pipe stays full the socket has accepted about that
/// many plus one pipe ([`PIPE_BYTES`], 1,024). After the start allowance
/// the line asks for `SHARD_LENGTH / (WRITE_TIMEOUT − A)` bytes a second,
/// 6,250. Those meet at `(6,250 × A + 1,024) / (6,250 − 5,000)`, about
/// 600.8 s, which is after [`WRITE_TIMEOUT`]. The line rises 1,250 bytes
/// in one step, more than the pipe, so the lead that carries the reader
/// past the bound is the cumulative one, not one step's rise. A requester
/// at the same pace in one-second bursts is passed between reads in its
/// last seconds and cut as slow just before the bound (§5.5); either way
/// it does not finish.
///
/// Red edits: count the whole-response cut as a slow cut, or in both; or
/// let the line rise faster than the ruled figures, which cuts it as slow
/// first.
#[tokio::test(start_paused = true)]
async fn a_requester_at_five_thousand_bytes_a_second_is_ended_by_the_whole_bound() {
    let ended = serve_to(|client| read_at(client, 1_000, Duration::from_millis(200))).await;
    assert!(
        matches!(ended.done, ConnectionDone::WholeResponseCut),
        "{:?}",
        ended.done
    );
    assert!(ended.after >= WRITE_TIMEOUT, "{:?}", ended.after);
    assert!(
        ended.after < WRITE_TIMEOUT + Duration::from_secs(1),
        "{:?}",
        ended.after
    );
    assert_counts(&ended.counters, 0, 0, 1);
}

/// One pause in the first seconds, inside the start allowance and the
/// pause limit, does not cut a requester that then reads the rest at once:
/// the response is served whole (`A` ≥ `P`, §5.5).
///
/// Red edit: a start allowance shorter than the pause, which cuts it as
/// slow while it waits.
#[tokio::test(start_paused = true)]
async fn one_pause_inside_the_start_allowance_does_not_cut() {
    let pause = PAUSE_LIMIT
        .checked_sub(Duration::from_secs(1))
        .expect("the pause limit is longer than a second");
    let ended = serve_to(move |mut client| async move {
        tokio::time::sleep(pause).await;
        let mut taken = Vec::new();
        drop(client.read_to_end(&mut taken).await);
        taken.len()
    })
    .await;
    assert!(
        matches!(
            ended.done,
            ConnectionDone::Completed(CompletedResponse::Served)
        ),
        "{:?}",
        ended.done
    );
    assert_counts(&ended.counters, 0, 0, 0);
    assert_eq!(ended.counters.served_count(), 1);
    assert!(ended.read > shard_bytes(), "the whole response arrived");
}

/// Bytes accepted start the pause over: a requester that pauses just
/// inside the limit twice, with the two pauses together longer than it,
/// and reads fast between them is served whole.
///
/// Red edit: time the pause from the response's first write, or from the
/// first wait, rather than from each write's own start; the second pause
/// then runs the clock past the limit.
#[tokio::test(start_paused = true)]
async fn bytes_accepted_start_the_pause_over() {
    let pause = PAUSE_LIMIT
        .checked_sub(Duration::from_secs(1))
        .expect("the pause limit is longer than a second");
    let third = shard_bytes() / 3;
    let ended = serve_to(move |mut client| async move {
        let mut taken = 0;
        let mut buf = [0_u8; PIPE_BYTES];
        for _ in 0..2 {
            let until = taken + third;
            while taken < until {
                match client.read(&mut buf).await {
                    Ok(0) | Err(_) => return taken,
                    Ok(read) => taken += read,
                }
            }
            tokio::time::sleep(pause).await;
        }
        let mut rest = Vec::new();
        drop(client.read_to_end(&mut rest).await);
        taken + rest.len()
    })
    .await;
    assert!(ended.after > PAUSE_LIMIT, "{:?}", ended.after);
    assert!(
        matches!(
            ended.done,
            ConnectionDone::Completed(CompletedResponse::Served)
        ),
        "{:?}",
        ended.done
    );
    assert_counts(&ended.counters, 0, 0, 0);
}
