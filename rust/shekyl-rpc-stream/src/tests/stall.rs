// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The read and write stalls measure progress, not the whole record.

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::{bytes, directions, wire_of, RecordStream, MESSAGE1_DEADLINE};

struct Gate {
    inner: Arc<Mutex<GateInner>>,
}

struct GateInner {
    inbound: Vec<u8>,
    read_at: usize,
    read_room: usize,
    read_waker: Option<Waker>,
    write_room: usize,
    write_waker: Option<Waker>,
}

struct Grant {
    inner: Arc<Mutex<GateInner>>,
}

impl Grant {
    fn write(&self, n: usize) {
        let mut gate = self.inner.lock().expect("gate");
        gate.write_room += n;
        if let Some(waker) = gate.write_waker.take() {
            waker.wake();
        }
    }

    fn read(&self, n: usize) {
        let mut gate = self.inner.lock().expect("gate");
        gate.read_room += n;
        if let Some(waker) = gate.read_waker.take() {
            waker.wake();
        }
    }
}

impl Gate {
    fn new(inbound: Vec<u8>) -> (Self, Grant) {
        let inner = Arc::new(Mutex::new(GateInner {
            inbound,
            read_at: 0,
            read_room: 0,
            read_waker: None,
            write_room: 0,
            write_waker: None,
        }));
        (
            Self {
                inner: Arc::clone(&inner),
            },
            Grant { inner },
        )
    }
}

impl AsyncRead for Gate {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut gate = self.inner.lock().expect("gate");
        if gate.read_room == 0 || gate.read_at >= gate.inbound.len() {
            gate.read_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = 1.min(buf.remaining());
        buf.put_slice(&gate.inbound[gate.read_at..gate.read_at + n]);
        gate.read_at += n;
        gate.read_room -= 1;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Gate {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut gate = self.inner.lock().expect("gate");
        if gate.write_room == 0 || buf.is_empty() {
            gate.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        gate.write_room -= 1;
        Poll::Ready(Ok(1.min(buf.len())))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let buf = bufs.iter().find(|buf| !buf.is_empty()).map(|buf| &buf[..]);
        match buf {
            Some(buf) => self.poll_write(cx, buf),
            None => Poll::Ready(Ok(0)),
        }
    }
}

/// One byte every three seconds is progress. The four-second stall must
/// not fire across a drain that keeps moving.
#[tokio::test(start_paused = true)]
async fn a_write_that_keeps_moving_is_not_a_stall() {
    let (gate, grant) = Gate::new(Vec::new());
    let ((send, recv), _) = directions();
    let mut client = RecordStream::new(gate, send, recv, MESSAGE1_DEADLINE);
    let message = bytes(32);
    let task = tokio::spawn(async move {
        client.write_all(&message).await?;
        client.flush().await?;
        Ok::<(), io::Error>(())
    });
    tokio::task::yield_now().await;
    for _ in 0..2_000 {
        if task.is_finished() {
            break;
        }
        tokio::time::advance(Duration::from_secs(3)).await;
        grant.write(1);
        tokio::task::yield_now().await;
    }
    task.await
        .expect("the write task finishes")
        .expect("slow progress is not a stall");
}

/// Nothing accepted for four seconds is a stall.
#[tokio::test(start_paused = true)]
async fn a_write_with_no_progress_stalls() {
    let (gate, _grant) = Gate::new(Vec::new());
    let ((send, recv), _) = directions();
    let mut client = RecordStream::new(gate, send, recv, MESSAGE1_DEADLINE);
    let message = bytes(32);
    let task = tokio::spawn(async move {
        client.write_all(&message).await?;
        client.flush().await
    });
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(5)).await;
    tokio::task::yield_now().await;
    let error = task
        .await
        .expect("the write task finishes")
        .expect_err("no progress stalls");
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

/// Ciphertext arriving one byte at a time still assembles the record.
#[tokio::test(start_paused = true)]
async fn a_read_that_keeps_moving_is_not_a_stall() {
    let plain = bytes(32);
    let ((c_send, c_recv), (d_send, d_recv)) = directions();
    let (client_io, mut raw) = tokio::io::duplex(1 << 16);
    let mut client = RecordStream::new(client_io, c_send, c_recv, MESSAGE1_DEADLINE);
    client.write_all(&plain).await.expect("seal");
    client.flush().await.expect("flush");
    drop(client);
    let mut inbound = Vec::new();
    let mut buf = [0u8; 1024];
    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    loop {
        let mut read = ReadBuf::new(&mut buf);
        match Pin::new(&mut raw).poll_read(&mut cx, &mut read) {
            Poll::Ready(Ok(())) => {
                let n = read.filled().len();
                if n == 0 {
                    break;
                }
                inbound.extend_from_slice(&buf[..n]);
            }
            Poll::Pending => break,
            Poll::Ready(Err(error)) => panic!("{error}"),
        }
    }
    assert!(
        !inbound.is_empty(),
        "the sealed record reached the transport"
    );
    let (gate, grant) = Gate::new(inbound);
    let mut daemon = RecordStream::new(gate, d_send, d_recv, MESSAGE1_DEADLINE);
    let expect = plain.clone();
    let task = tokio::spawn(async move {
        let mut got = vec![0u8; expect.len()];
        daemon.read_exact(&mut got).await?;
        Ok::<Vec<u8>, io::Error>(got)
    });
    tokio::task::yield_now().await;
    for _ in 0..2_000 {
        if task.is_finished() {
            break;
        }
        tokio::time::advance(Duration::from_secs(3)).await;
        grant.read(1);
        tokio::task::yield_now().await;
    }
    let got = task
        .await
        .expect("the read task finishes")
        .expect("slow ciphertext is not a stall");
    assert_eq!(got, plain);
}

/// One byte of a record, then nothing. The stall is [`MESSAGE1_DEADLINE`] from
/// the last byte. A second short of it, the read is still open.
#[tokio::test(start_paused = true)]
async fn a_partial_record_stalls_at_the_read_stall() {
    let inbound = wire_of(&bytes(32)).await;
    let (gate, grant) = Gate::new(inbound);
    let ((_, _), (d_send, d_recv)) = directions();
    let mut daemon = RecordStream::new(gate, d_send, d_recv, MESSAGE1_DEADLINE);
    let task = tokio::spawn(async move {
        let mut got = vec![0u8; 32];
        daemon.read_exact(&mut got).await
    });
    tokio::task::yield_now().await;
    grant.read(1);
    tokio::task::yield_now().await;
    let short = MESSAGE1_DEADLINE
        .checked_sub(Duration::from_secs(1))
        .expect("the stall is longer than a second");
    tokio::time::advance(short).await;
    tokio::task::yield_now().await;
    assert!(
        !task.is_finished(),
        "a partial record is open inside the stall"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    let error = task
        .await
        .expect("the read task finishes")
        .expect_err("a partial record with no further byte stalls");
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

/// Nothing has arrived, so the wait is the idle the caller set, not
/// [`MESSAGE1_DEADLINE`]. The stream is open after the stall and closed at the
/// idle.
#[tokio::test(start_paused = true)]
async fn an_untouched_stream_waits_out_its_idle() {
    let (gate, _grant) = Gate::new(Vec::new());
    let ((_, _), (d_send, d_recv)) = directions();
    let mut daemon = RecordStream::new(gate, d_send, d_recv, MESSAGE1_DEADLINE);
    let idle = MESSAGE1_DEADLINE.checked_mul(2).expect("the idle fits");
    daemon.set_idle(idle);
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 1];
        daemon.read(&mut buf).await
    });
    tokio::task::yield_now().await;
    tokio::time::advance(MESSAGE1_DEADLINE).await;
    tokio::task::yield_now().await;
    assert!(
        !task.is_finished(),
        "an untouched stream stays open through the read stall"
    );
    tokio::time::advance(MESSAGE1_DEADLINE).await;
    tokio::task::yield_now().await;
    let error = task
        .await
        .expect("the read task finishes")
        .expect_err("the configured idle closes an untouched stream");
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

/// The asking end sets no limit while its answer is owed, and idles again
/// once it has it: an answer three idles late is read, and the quiet after
/// it closes the stream at one idle. The answering end is not excused: what
/// follows its answer is the idle.
///
/// Red edits: drop `await_answers`, and the wait ends at the idle; leave
/// `answer_owed` set in `admit_shape`, and the quiet after never ends.
#[tokio::test(start_paused = true)]
async fn a_wait_for_an_answer_is_not_an_idle() {
    let (mut client, mut daemon) = super::pair(1 << 17);
    client.await_answers();
    let idle = MESSAGE1_DEADLINE.checked_mul(2).expect("the idle fits");
    client.set_idle(idle);
    daemon.set_idle(idle);

    client.write_all(b"question").await.expect("asked");
    client.flush().await.expect("asked");
    let asking = tokio::spawn(async move {
        let mut answer = [0u8; 6];
        client.read_exact(&mut answer).await.expect("answered late");
        assert_eq!(&answer, b"answer");
        let answered = tokio::time::Instant::now();
        let quiet = client.read(&mut answer).await;
        (quiet, answered.elapsed())
    });
    let mut question = [0u8; 8];
    daemon
        .read_exact(&mut question)
        .await
        .expect("the question");
    tokio::time::sleep(idle * 3).await;
    assert!(!asking.is_finished(), "the answer is still owed");
    daemon.write_all(b"answer").await.expect("answer");
    daemon.flush().await.expect("answer");

    let closed = daemon.read(&mut question).await;
    assert_eq!(
        closed.expect_err("the answering end idles").kind(),
        io::ErrorKind::TimedOut
    );
    let (quiet, after) = tokio::time::timeout(idle * 3, asking)
        .await
        .expect("the idle runs again once the answer has come")
        .expect("the asking end");
    assert_eq!(
        quiet.expect_err("an answered end idles").kind(),
        io::ErrorKind::TimedOut
    );
    assert!(after >= idle && after < idle * 2, "{after:?}");
}

/// Shutdown writes the close record through the same drain as a response.
/// No accepted byte for four seconds is the write stall.
#[tokio::test(start_paused = true)]
async fn a_shutdown_with_no_progress_stalls() {
    let (gate, _grant) = Gate::new(Vec::new());
    let ((send, recv), _) = directions();
    let mut client = RecordStream::new(gate, send, recv, MESSAGE1_DEADLINE);
    let task = tokio::spawn(async move { client.shutdown().await });
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(5)).await;
    tokio::task::yield_now().await;
    let error = task
        .await
        .expect("the shutdown task finishes")
        .expect_err("no progress stalls");
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

/// One byte of the close record every three seconds is progress. The
/// stall is four seconds without a byte, so a moving shutdown finishes.
#[tokio::test(start_paused = true)]
async fn a_shutdown_that_keeps_moving_is_not_a_stall() {
    let (gate, grant) = Gate::new(Vec::new());
    let ((send, recv), _) = directions();
    let mut client = RecordStream::new(gate, send, recv, MESSAGE1_DEADLINE);
    let task = tokio::spawn(async move { client.shutdown().await });
    tokio::task::yield_now().await;
    for _ in 0..2_000 {
        if task.is_finished() {
            break;
        }
        tokio::time::advance(Duration::from_secs(3)).await;
        grant.write(1);
        tokio::task::yield_now().await;
    }
    task.await
        .expect("the shutdown task finishes")
        .expect("slow progress is not a stall");
}
