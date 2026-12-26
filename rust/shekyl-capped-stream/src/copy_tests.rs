// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use shekyl_transport_layer::{CloseKind, ConnectorId, LinkDirection, MessageClass};
use tokio::io::AsyncWrite;

use super::{read_capped, write_capped, write_granted};
use crate::gate::LinkGate;
use crate::queue::{ByteQueue, Lane, PushError, QueueRoom};
use crate::read::ReadyRead;
use crate::stall::{process_write_stall, WriteStall};

struct StuckWrite {
    entered: Arc<AtomicBool>,
}

impl AsyncWrite for StuckWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        self.entered.store(true, Ordering::Release);
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), std::io::Error>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Poll::Ready(Ok(()))
    }
}

/// Pending once, then the whole buffer. The gap is the stall.
struct DelayWrite {
    entered: Arc<AtomicBool>,
    waker: Arc<std::sync::Mutex<Option<std::task::Waker>>>,
}

impl AsyncWrite for DelayWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        if !self.entered.load(Ordering::Acquire) {
            self.entered.store(true, Ordering::Release);
            *self.waker.lock().unwrap() = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), std::io::Error>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Poll::Ready(Ok(()))
    }
}

struct StuckRead {
    entered: Arc<AtomicBool>,
}

/// Accepts `limit` bytes, then fails. The flag is read on the failing poll,
/// which is after any accepted slice has had its chance to stamp.
struct PrefixThenFail {
    taken: usize,
    limit: usize,
    gate: LinkGate,
    conn: u64,
    stamped_before_error: bool,
}

impl AsyncWrite for PrefixThenFail {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        let this = self.get_mut();
        if this.taken >= this.limit {
            this.stamped_before_error = this.gate.activity(this.conn).0 > 0;
            return Poll::Ready(Err(std::io::Error::other("stopped")));
        }
        let n = buf.len().min(this.limit - this.taken);
        this.taken += n;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), std::io::Error>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Poll::Ready(Ok(()))
    }
}

impl ReadyRead for StuckRead {
    fn wait_readable(&mut self) -> impl std::future::Future<Output = std::io::Result<()>> + '_ {
        std::future::poll_fn(|_cx| {
            self.entered.store(true, Ordering::Release);
            Poll::Pending
        })
    }

    fn try_read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "stuck"))
    }
}

/// Bytes the test pushes, and a flag set when a read finds the pipe empty.
#[derive(Clone)]
struct Pipe {
    incoming: Arc<Mutex<VecDeque<u8>>>,
    waker: Arc<Mutex<Option<Waker>>>,
    waiting: Arc<AtomicBool>,
}

impl Pipe {
    fn new() -> Self {
        Self {
            incoming: Arc::new(Mutex::new(VecDeque::new())),
            waker: Arc::new(Mutex::new(None)),
            waiting: Arc::new(AtomicBool::new(false)),
        }
    }

    fn push(&self, bytes: &[u8]) {
        self.incoming.lock().expect("pipe").extend(bytes);
        self.waiting.store(false, Ordering::Release);
        if let Some(waker) = self.waker.lock().expect("pipe").take() {
            waker.wake();
        }
    }

    fn len(&self) -> usize {
        self.incoming.lock().expect("pipe").len()
    }
}

impl ReadyRead for Pipe {
    fn wait_readable(&mut self) -> impl std::future::Future<Output = std::io::Result<()>> + '_ {
        std::future::poll_fn(|cx| {
            if self.incoming.lock().expect("pipe").is_empty() {
                self.waiting.store(true, Ordering::Release);
                *self.waker.lock().expect("pipe") = Some(cx.waker().clone());
                return Poll::Pending;
            }
            Poll::Ready(Ok(()))
        })
    }

    fn try_read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut incoming = self.incoming.lock().expect("pipe");
        if incoming.is_empty() {
            return Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "empty"));
        }
        let n = buf.len().min(incoming.len());
        for slot in &mut buf[..n] {
            *slot = incoming.pop_front().expect("byte");
        }
        Ok(n)
    }
}

/// A queue with `paced` bytes of room in its paced lane and no window.
fn room(paced: usize) -> QueueRoom {
    QueueRoom { paced, window: 0 }
}

fn freeze(gate: &LinkGate) {
    gate.install_clock(Arc::new(|| 0));
}

async fn until_entered(flag: &AtomicBool) {
    let start = std::time::Instant::now();
    while !flag.load(Ordering::Acquire) {
        assert!(start.elapsed() < Duration::from_secs(2), "socket call");
        tokio::task::yield_now().await;
    }
}

/// A queue this node discards cuts off a write the peer is not taking: the
/// writer ends with the close's reason and does not wait for the socket.
///
/// Red edit: in `write_queued`, drop the `outbound.discarded()` arm beside
/// the socket write. The writer then never finishes.
#[tokio::test]
async fn a_discarded_queue_cancels_a_blocked_write() {
    let entered = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&entered);
    let queue = ByteQueue::new(room(8));
    let sender = queue.clone();
    queue
        .try_push(Lane::Paced, b"abcdefgh".to_vec())
        .expect("queue");
    let task = tokio::spawn(async move {
        let mut write = StuckWrite { entered: flag };
        let gate = LinkGate::new();
        let mut stall = WriteStall::new(1);
        let cause = write_capped(
            &mut write,
            &queue,
            &gate,
            &mut stall,
            ConnectorId::Clearnet,
            |plain| Ok(std::borrow::Cow::Borrowed(plain)),
        )
        .await;
        (cause, stall)
    });
    until_entered(&entered).await;
    // The eight bytes are still counted while the write is stuck, and a
    // send that does not fit closes nothing.
    assert_eq!(
        sender.try_push(Lane::Paced, b"x".to_vec()),
        Err(PushError::Full)
    );
    assert!(!task.is_finished());
    sender.discard();
    let (cause, stall) = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("writer finished")
        .expect("joined");
    assert_eq!(cause.kind(), CloseKind::LocalClose);
    // The socket write had started and was cancelled. It is the
    // in-flight sample, not a completed-write bucket.
    assert!(stall.in_flight_at_close_ns().is_some());
    assert_eq!(stall.buckets().iter().sum::<u64>(), 0);
}

/// While the writer waits on this node's own up budget the queue says
/// so, and stops saying so when the budget grants.
///
/// Red edit: in `grant_up`, drop `outbound.set_limited(true)`.
#[tokio::test]
async fn a_writer_waiting_on_the_up_budget_says_so() {
    const MESSAGE: usize = 8;
    let gate = LinkGate::new();
    freeze(&gate);
    gate.set_up(Some(MESSAGE as u64 / 2));
    let queue = ByteQueue::new(room(64));
    let sender = queue.clone();
    assert!(!sender.limited());
    queue
        .try_push(Lane::Paced, vec![b'a'; MESSAGE])
        .expect("queue");
    let gate_task = gate.clone();
    let task = tokio::spawn(async move {
        let mut sink = tokio::io::sink();
        let mut stall = WriteStall::new(1);
        write_capped(
            &mut sink,
            &queue,
            &gate_task,
            &mut stall,
            ConnectorId::Clearnet,
            |plain| Ok(std::borrow::Cow::Borrowed(plain)),
        )
        .await
    });
    // The clock is frozen: half the message is granted and the rest
    // waits on the budget, not on the peer.
    tokio::time::timeout(Duration::from_secs(2), sender.turned())
        .await
        .expect("the wait was marked");
    assert!(sender.limited());
    assert!(!sender.fits(Lane::Paced, 64), "still counted");
    gate.set_up(None);
    tokio::time::timeout(Duration::from_secs(2), async {
        while sender.limited() || !sender.fits(Lane::Paced, 64) {
            sender.turned().await;
        }
    })
    .await
    .expect("the grant ended the wait and the write finished");
    sender.close();
    let cause = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("writer finished")
        .expect("joined");
    assert_eq!(cause.kind(), CloseKind::LocalClose);
}

/// Closing from an end is a local close.
#[tokio::test]
async fn a_writer_waiting_on_a_closed_queue_reports_a_local_close() {
    let queue = ByteQueue::new(room(8));
    let closer = queue.clone();
    let task = tokio::spawn(async move {
        let mut sink = tokio::io::sink();
        let gate = LinkGate::new();
        let mut stall = WriteStall::new(1);
        write_capped(
            &mut sink,
            &queue,
            &gate,
            &mut stall,
            ConnectorId::Clearnet,
            |plain| Ok(std::borrow::Cow::Borrowed(plain)),
        )
        .await
    });
    tokio::task::yield_now().await;
    closer.close();
    let cause = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("writer finished")
        .expect("joined");
    assert_eq!(cause.kind(), CloseKind::LocalClose);
}

/// One delayed socket write lands in one power-of-two bucket. The max
/// is that sample. The process histogram is what a later reader sees
/// after the writer finishes. This does not cover a write cancelled
/// mid-flight; `a_discarded_queue_cancels_a_blocked_write` does.
#[tokio::test]
async fn a_delayed_write_is_a_bucket_and_the_max() {
    let entered = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&entered);
    let slot: Arc<std::sync::Mutex<Option<std::task::Waker>>> =
        Arc::new(std::sync::Mutex::new(None));
    let parked = Arc::clone(&slot);
    let queue = ByteQueue::new(room(8));
    let closer = queue.clone();
    queue
        .try_push(Lane::Paced, b"abcd".to_vec())
        .expect("queue");
    let before = process_write_stall();
    let task = tokio::spawn(async move {
        let mut write = DelayWrite {
            entered: flag,
            waker: parked,
        };
        let gate = LinkGate::new();
        let mut stall = WriteStall::new(41);
        let cause = write_capped(
            &mut write,
            &queue,
            &gate,
            &mut stall,
            ConnectorId::Clearnet,
            |plain| Ok(std::borrow::Cow::Borrowed(plain)),
        )
        .await;
        (cause, stall.max_ns(), stall.buckets().iter().sum::<u64>())
    });
    until_entered(&entered).await;
    std::thread::sleep(Duration::from_millis(20));
    slot.lock().unwrap().take().expect("waker").wake();
    closer.close();
    let (cause, max_ns, samples) = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("writer finished")
        .expect("joined");
    assert_eq!(cause.kind(), CloseKind::LocalClose);
    assert!(max_ns > 0);
    assert_eq!(samples, 1);
    let after = process_write_stall();
    // The histogram is process-wide. Another test can fold during the
    // delay, so the total grows by at least this write, not by exactly one.
    assert!(after.closes > before.closes);
    assert!(after.max_ns >= max_ns);
}

/// A reader waits for its peer with no tokens, and counts only what landed.
#[tokio::test]
async fn a_reader_waiting_for_its_peer_holds_no_tokens_and_counts_only_what_landed() {
    const RATE: u64 = 8 * 1024;
    const SENT: usize = 100;
    let gate = LinkGate::new();
    freeze(&gate);
    gate.set_down(Some(RATE));
    let ends = crate::StreamEnds::open(room(64));
    let pipe = Pipe::new();
    let peer = pipe.clone();
    let waiting = Arc::clone(&pipe.waiting);
    let reader_gate = gate.clone();
    let inbound = ends.inbound;
    let task = tokio::spawn(async move {
        let mut local = pipe;
        read_capped(
            &mut local,
            inbound,
            &reader_gate,
            1,
            ConnectorId::Clearnet,
            |chunk| Ok(vec![chunk.to_vec()]),
        )
        .await
    });
    until_entered(&waiting).await;
    peer.push(&[7u8; SENT]);
    until_entered(&waiting).await;
    assert_eq!(gate.connection(1).bytes_down, SENT as u64);
    let other = gate
        .acquire(
            LinkDirection::Down,
            2,
            MessageClass::Session,
            RATE - SENT as u64,
        )
        .await;
    assert_eq!(other, RATE - SENT as u64);
    task.abort();
    drop(ends.session);
}

/// Two sockets are readable at once. One grant is in a read; the other
/// connection's bytes stay in its pipe.
#[tokio::test]
async fn two_ready_readers_share_one_bucket() {
    let rate = super::READ_CHUNK_BYTES as u64;
    let gate = LinkGate::new();
    freeze(&gate);
    gate.set_down(Some(rate));
    let ends_a = crate::StreamEnds::open(room(64));
    let ends_b = crate::StreamEnds::open(room(64));
    let pipe_a = Pipe::new();
    let pipe_b = Pipe::new();
    pipe_a.push(&vec![1u8; super::READ_CHUNK_BYTES]);
    pipe_b.push(&vec![2u8; super::READ_CHUNK_BYTES]);
    let watch_a = pipe_a.clone();
    let watch_b = pipe_b.clone();
    let gate_a = gate.clone();
    let gate_b = gate.clone();
    let inbound_a = ends_a.inbound;
    let inbound_b = ends_b.inbound;
    let task_a = tokio::spawn(async move {
        let mut local = pipe_a;
        read_capped(
            &mut local,
            inbound_a,
            &gate_a,
            1,
            ConnectorId::Clearnet,
            |chunk| Ok(vec![chunk.to_vec()]),
        )
        .await
    });
    let task_b = tokio::spawn(async move {
        let mut local = pipe_b;
        read_capped(
            &mut local,
            inbound_b,
            &gate_b,
            2,
            ConnectorId::Clearnet,
            |chunk| Ok(vec![chunk.to_vec()]),
        )
        .await
    });
    let start = std::time::Instant::now();
    loop {
        let down_a = gate.connection(1).bytes_down;
        let down_b = gate.connection(2).bytes_down;
        let a_holds = watch_a.len() == super::READ_CHUNK_BYTES && down_a == 0 && down_b == rate;
        let b_holds = watch_b.len() == super::READ_CHUNK_BYTES && down_b == 0 && down_a == rate;
        if a_holds || b_holds {
            break;
        }
        assert!(down_a + down_b <= rate, "two readers drew one bucket");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "the second reader drew"
        );
        tokio::task::yield_now().await;
    }
    task_a.abort();
    task_b.abort();
    drop(ends_a.session);
    drop(ends_b.session);
}

#[tokio::test]
async fn aborting_a_stuck_write_releases_the_stamp() {
    let entered = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&entered);
    let gate = LinkGate::new();
    let gate_task = gate.clone();
    let queue = ByteQueue::new(room(8));
    queue
        .try_push(Lane::Paced, b"abcd".to_vec())
        .expect("queue");
    let task = tokio::spawn(async move {
        let mut write = StuckWrite { entered: flag };
        let mut stall = WriteStall::new(1);
        write_capped(
            &mut write,
            &queue,
            &gate_task,
            &mut stall,
            ConnectorId::Clearnet,
            |plain| Ok(std::borrow::Cow::Borrowed(plain)),
        )
        .await
    });
    until_entered(&entered).await;
    assert_eq!(gate.held_stamps(), 1);
    task.abort();
    task.await.expect_err("aborted");
    assert_eq!(gate.held_stamps(), 0);
}

#[tokio::test]
async fn aborting_a_stuck_read_releases_the_stamp() {
    let entered = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&entered);
    let gate = LinkGate::new();
    let gate_task = gate.clone();
    let inbound = crate::StreamEnds::open(room(64)).inbound;
    let task = tokio::spawn(async move {
        let mut read = StuckRead { entered: flag };
        read_capped(
            &mut read,
            inbound,
            &gate_task,
            1,
            ConnectorId::Clearnet,
            |chunk| Ok(vec![chunk.to_vec()]),
        )
        .await
    });
    until_entered(&entered).await;
    assert_eq!(gate.held_stamps(), 1);
    task.abort();
    task.await.expect_err("aborted");
    assert_eq!(gate.held_stamps(), 0);
}

#[tokio::test]
async fn a_prefix_before_an_error_stamps_the_send() {
    let queue = ByteQueue::new(room(64));
    queue
        .try_push(Lane::Paced, b"abcdef".to_vec())
        .expect("queue");
    let gate = LinkGate::new();
    let mut stall = WriteStall::new(7);
    let mut write = PrefixThenFail {
        taken: 0,
        limit: 2,
        gate: gate.clone(),
        conn: 7,
        stamped_before_error: false,
    };
    let cause = write_capped(
        &mut write,
        &queue,
        &gate,
        &mut stall,
        ConnectorId::Clearnet,
        |plain| Ok(std::borrow::Cow::Borrowed(plain)),
    )
    .await;
    assert_eq!(cause.kind(), CloseKind::IoError);
    assert!(write.stamped_before_error);
}

#[tokio::test]
async fn a_write_that_accepts_nothing_does_not_stamp() {
    let queue = ByteQueue::new(room(64));
    queue
        .try_push(Lane::Paced, b"abcdef".to_vec())
        .expect("queue");
    let gate = LinkGate::new();
    let mut stall = WriteStall::new(7);
    let mut write = PrefixThenFail {
        taken: 0,
        limit: 0,
        gate: gate.clone(),
        conn: 7,
        stamped_before_error: false,
    };
    let cause = write_capped(
        &mut write,
        &queue,
        &gate,
        &mut stall,
        ConnectorId::Clearnet,
        |plain| Ok(std::borrow::Cow::Borrowed(plain)),
    )
    .await;
    assert_eq!(cause.kind(), CloseKind::IoError);
    assert!(!write.stamped_before_error);
}

/// Accepts `limit` bytes, then stays pending so a cancel can land
/// after a prefix.
struct AcceptThenPend {
    taken: usize,
    limit: usize,
    entered: Arc<AtomicBool>,
}

impl AsyncWrite for AcceptThenPend {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        let this = self.get_mut();
        if this.taken < this.limit {
            let n = buf.len().min(this.limit - this.taken);
            this.taken += n;
            return Poll::Ready(Ok(n));
        }
        this.entered.store(true, Ordering::Release);
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), std::io::Error>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Poll::Ready(Ok(()))
    }
}

/// A write cancelled after a prefix counts that prefix and returns the
/// rest of the grant. This is the handshake deadline, which drops the
/// write while a grant is held.
#[tokio::test]
async fn aborting_a_partial_write_returns_the_untaken_grant() {
    const MESSAGE: usize = 8;
    const TOOK: usize = 3;
    let entered = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&entered);
    let gate = LinkGate::new();
    freeze(&gate);
    gate.set_up(Some(MESSAGE as u64));
    let gate_task = gate.clone();
    let task = tokio::spawn(async move {
        let mut write = AcceptThenPend {
            taken: 0,
            limit: TOOK,
            entered: flag,
        };
        write_granted(
            &mut write,
            &[b'a'; MESSAGE],
            &gate_task,
            4,
            MessageClass::Session,
        )
        .await
    });
    until_entered(&entered).await;
    task.abort();
    task.await.expect_err("aborted");
    assert_eq!(gate.connection(4).bytes_up, TOOK as u64);
    let rest = gate
        .acquire(LinkDirection::Up, 5, MessageClass::Session, MESSAGE as u64)
        .await;
    assert_eq!(rest, (MESSAGE - TOOK) as u64);
}

/// The session writer's close arm is the same drop: a prefix already
/// accepted stays counted, and the untaken tail is back in the bucket.
#[tokio::test]
async fn a_cancelled_prefix_returns_the_untaken_grant() {
    const MESSAGE: usize = 8;
    const TOOK: usize = 3;
    let entered = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&entered);
    let gate = LinkGate::new();
    freeze(&gate);
    gate.set_up(Some(MESSAGE as u64));
    let queue = ByteQueue::new(room(64));
    queue
        .try_push(Lane::Paced, vec![b'a'; MESSAGE])
        .expect("queue");
    let closer = queue.clone();
    let gate_task = gate.clone();
    let task = tokio::spawn(async move {
        let mut write = AcceptThenPend {
            taken: 0,
            limit: TOOK,
            entered: flag,
        };
        let mut stall = WriteStall::new(7);
        write_capped(
            &mut write,
            &queue,
            &gate_task,
            &mut stall,
            ConnectorId::Clearnet,
            |plain| Ok(std::borrow::Cow::Borrowed(plain)),
        )
        .await
    });
    until_entered(&entered).await;
    closer.discard();
    let cause = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("writer finished")
        .expect("joined");
    assert_eq!(cause.kind(), CloseKind::LocalClose);
    assert_eq!(gate.connection(7).bytes_up, TOOK as u64);
    let rest = gate
        .acquire(LinkDirection::Up, 8, MessageClass::Session, MESSAGE as u64)
        .await;
    assert_eq!(rest, (MESSAGE - TOOK) as u64);
}

/// The size record's session numbers for the two tests below: one per
/// connector and direction, apart from every other test's.
const SIZE_CONN: u64 = 900;

/// Wait until session `conn` has logged `want` lines.
async fn until_recorded(conn: u64, want: usize) -> Vec<crate::sizes::Line> {
    let start = std::time::Instant::now();
    loop {
        let lines = crate::sizes::recorded(conn);
        if lines.len() >= want {
            return lines;
        }
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "no line for {conn}"
        );
        tokio::task::yield_now().await;
    }
}

/// The one line a whole timed sync of ten bytes is, as the record keeps it.
fn timed_sync_line(
    connector: ConnectorId,
    way: crate::sizes::Way,
    conn: u64,
) -> crate::sizes::Line {
    crate::sizes::Line {
        connector,
        way,
        conn,
        bytes: u64::try_from(shekyl_link::SEND_CELL_LEN).expect("small"),
        kind: crate::sizes::Kind::Opening,
        id: 5,
        opening: Some(crate::sizes::Opening {
            declared: 10,
            reply: false,
            whole: true,
            class: crate::sizes::Class::Control,
        }),
    }
}

/// Every connector's writer logs each cell it takes from the queue, under
/// that connector's name, before the connector encodes it.
///
/// Red edits: in `write_queued`, drop `sizes.feed(&taken.bytes)`; no line
/// is logged. In `write_capped`, build the tap with
/// `ConnectorId::Clearnet` whatever `connector` is; Tor's line then names
/// clearnet.
#[tokio::test]
async fn each_connectors_writer_logs_a_sent_line_under_its_name() {
    let cells = crate::sizes::message(5, false, shekyl_levin::Command::TimedSync, 10);
    for (n, &connector) in (0u64..).zip(ConnectorId::ALL) {
        let conn = SIZE_CONN + 2 * n;
        let queue = ByteQueue::new(room(cells.len()));
        let sender = queue.clone();
        queue.try_push(Lane::Paced, cells.clone()).expect("queue");
        let task = tokio::spawn(async move {
            let mut sink = tokio::io::sink();
            let gate = LinkGate::new();
            let mut stall = WriteStall::new(conn);
            // The connector's encoding: the tap has the plaintext already.
            write_capped(&mut sink, &queue, &gate, &mut stall, connector, |plain| {
                Ok(std::borrow::Cow::Owned(plain.iter().map(|b| !b).collect()))
            })
            .await
        });
        let lines = until_recorded(conn, 1).await;
        assert_eq!(
            lines,
            [timed_sync_line(connector, crate::sizes::Way::Sent, conn)],
            "{connector:?}"
        );
        sender.discard();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("the writer ends")
            .expect("task");
    }
}

/// Every connector's reader logs each cell its decode hands up, under that
/// connector's name, before the session gets it.
///
/// Red edits: in `read_queued`, drop `sizes.feed(&piece)`; no line is
/// logged. In `read_capped`, build the tap with `ConnectorId::Clearnet`
/// whatever `connector` is; Tor's line then names clearnet.
#[tokio::test]
async fn each_connectors_reader_logs_a_received_line_under_its_name() {
    let cells = crate::sizes::message(5, false, shekyl_levin::Command::TimedSync, 10);
    for (n, &connector) in (0u64..).zip(ConnectorId::ALL) {
        let conn = SIZE_CONN + 2 * n + 1;
        let mut ends = crate::StreamEnds::open(room(64));
        let pipe = Pipe::new();
        let peer = pipe.clone();
        let inbound = ends.inbound;
        // The connector's decoding: what the peer wrote is the bytes
        // inverted, and the tap reads what decode hands up.
        let task = tokio::spawn(async move {
            let mut local = pipe;
            let gate = LinkGate::new();
            read_capped(&mut local, inbound, &gate, conn, connector, |chunk| {
                Ok(vec![chunk.iter().map(|b| !b).collect()])
            })
            .await
        });
        let wire: Vec<u8> = cells.iter().map(|b| !b).collect();
        peer.push(&wire);
        let lines = until_recorded(conn, 1).await;
        assert_eq!(
            lines,
            [timed_sync_line(
                connector,
                crate::sizes::Way::Received,
                conn
            )],
            "{connector:?}"
        );
        assert_eq!(ends.session.recv().await, Some(cells.clone()));
        task.abort();
    }
}
