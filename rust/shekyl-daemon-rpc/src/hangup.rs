// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What a connection does when its caller hangs up before the answer
//! (`RPC_CHANNEL.md` §6.3).
//!
//! The method table says it for each method ([`OnHangUp`]). The handler
//! tells its connection which kind of call is running ([`CallWatch::begin`])
//! and the connection's reader acts on it, because hyper drops a handler as
//! soon as a read during the call reports the end of the stream:
//!
//! - a call that **ends** lets that report through, so hyper drops it, and
//!   the connection with it;
//! - a call that **finishes** has the report kept from hyper until it is
//!   done. Its connection lives as long as it does, so whatever counts the
//!   connection (a listener's ceiling, a key's sessions, a submit's turn)
//!   still counts the call. That holds from the call's start: a hang-up
//!   that arrives with the request, before any handler has run, still
//!   means the call is not made.
//!
//! A call that is done is being answered. A plaintext connection carries
//! one call, so its end is kept from hyper then too: hyper would cut a long
//! answer short, and the connection closes once the answer is written or
//! its writing has stalled.
//!
//! **The node's stop waits for every running call**, whether or not its
//! caller is there, so a call that finishes has to end by itself. The one
//! that waits for something a stopping node may never reach is told of the
//! stop ([`CallWatch::stopping`]).
//!
//! The channel's reader is [`crate::channel`]'s one-message wrapper. The
//! plaintext listeners' is [`HoldHangUp`].

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{ready, Context, Poll, Waker};
use std::time::Duration;

use shekyl_rpc_types::method::OnHangUp;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;

/// One connection's running call, as its handler and its reader share it.
#[derive(Clone, Debug, Default)]
pub struct CallWatch {
    watched: Arc<Mutex<Watched>>,
    /// The listener has been told to stop.
    stop: Arc<watch::Sender<bool>>,
}

/// What a connection's reader knows of the call its handler is running:
/// the two columns of the method's row that are the connection's to act on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Running {
    /// What a hang-up does to the call.
    pub(crate) on_hang_up: OnHangUp,
    /// The call's own limit (`RpcMethod::WITHIN`). The channel's reader
    /// sends progress records for the call no longer than this
    /// (`RPC_CHANNEL.md` `RT-O38`, `RT-O39`).
    pub(crate) within: Duration,
}

#[derive(Debug, Default)]
struct Watched {
    /// The running call; `None` while no method runs.
    running: Option<Running>,
    /// A call has run and is done.
    done: bool,
    /// The reader's waker, for when the kind changes.
    reader: Option<Waker>,
}

impl CallWatch {
    /// A call of this kind, with this limit, runs on the connection until
    /// the value returned is dropped.
    pub(crate) fn begin(&self, on_hang_up: OnHangUp, within: Duration) -> RunningCall {
        self.update(|watched| watched.running = Some(Running { on_hang_up, within }));
        RunningCall(self.clone())
    }

    /// The running call. The reader is woken when it changes.
    pub(crate) fn running(&self, cx: &Context<'_>) -> Option<Running> {
        self.read(cx).running
    }

    /// Whether a hang-up is kept from hyper on a connection that carries
    /// one call: while the call runs, if it finishes, and while any call is
    /// answered. The reader is woken when this may have changed.
    fn holds(&self, cx: &Context<'_>) -> bool {
        let watched = self.read(cx);
        match watched.running {
            Some(running) => running.on_hang_up == OnHangUp::Finishes,
            None => watched.done,
        }
    }

    fn read(&self, cx: &Context<'_>) -> MutexGuard<'_, Watched> {
        let mut watched = self.watched.lock().unwrap_or_else(PoisonError::into_inner);
        watched.reader = Some(cx.waker().clone());
        watched
    }

    /// The listener is stopping: no request follows the running one.
    pub(crate) fn stop(&self) {
        self.stop.send_replace(true);
    }

    /// Completes once the listener is stopping.
    pub(crate) async fn stopping(&self) {
        // The sender is this value's own, so the wait ends only at the stop.
        drop(self.stop.subscribe().wait_for(|&stop| stop).await);
    }

    fn update(&self, change: impl FnOnce(&mut Watched)) {
        let reader = {
            let mut watched = self.watched.lock().unwrap_or_else(PoisonError::into_inner);
            change(&mut watched);
            watched.reader.take()
        };
        if let Some(reader) = reader {
            reader.wake();
        }
    }
}

/// A call in progress on a connection. Dropped when the call is done.
///
/// Hold it until the answer is built. Dropping it at the `let` tells the
/// connection the call has already finished.
#[must_use = "hold this until the call is done; dropping it ends the watch"]
#[derive(Debug)]
pub(crate) struct RunningCall(CallWatch);

impl Drop for RunningCall {
    fn drop(&mut self) {
        self.0.update(|watched| {
            watched.running = None;
            watched.done = true;
        });
    }
}

/// A plaintext connection whose end of stream is kept from hyper while a
/// call that finishes is running, and while its one call is answered.
pub(crate) struct HoldHangUp<T> {
    inner: T,
    watch: CallWatch,
    /// How the stream ended, until hyper is told.
    ended: Option<io::Result<()>>,
}

impl<T> HoldHangUp<T> {
    pub(crate) fn new(inner: T, watch: CallWatch) -> Self {
        Self {
            inner,
            watch,
            ended: None,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for HoldHangUp<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.ended.is_none() {
            let room = buf.remaining();
            let read = ready!(Pin::new(&mut this.inner).poll_read(cx, buf));
            if read.is_ok() && (room == 0 || buf.remaining() < room) {
                return Poll::Ready(Ok(()));
            }
            this.ended = Some(read);
        }
        if this.watch.holds(cx) {
            return Poll::Pending;
        }
        Poll::Ready(this.ended.take().unwrap_or(Ok(())))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for HoldHangUp<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}
