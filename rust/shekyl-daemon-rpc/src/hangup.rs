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
//! **The node's stop waits for every running call**, whether or not its
//! caller is there, so a call that finishes has to end by itself. The one
//! that waits for something a stopping node may never reach is told of the
//! stop ([`CallWatch::stopping`]).
//!
//! The channel's reader is [`crate::channel`]'s one-message wrapper. The
//! plaintext listeners' is [`HoldHangUp`].

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{ready, Context, Poll, Waker};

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

#[derive(Debug, Default)]
struct Watched {
    /// The running call's kind; `None` while no method runs.
    running: Option<OnHangUp>,
    /// The reader's waker, for when the kind changes.
    reader: Option<Waker>,
}

impl CallWatch {
    /// A call of this kind runs on the connection until the value returned
    /// is dropped.
    #[must_use]
    pub(crate) fn begin(&self, on_hang_up: OnHangUp) -> RunningCall {
        self.set(Some(on_hang_up));
        RunningCall(self.clone())
    }

    /// The running call's kind. The reader is woken when it changes.
    pub(crate) fn running(&self, cx: &Context<'_>) -> Option<OnHangUp> {
        let mut watched = self.watched.lock().unwrap_or_else(PoisonError::into_inner);
        watched.reader = Some(cx.waker().clone());
        watched.running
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

    fn set(&self, running: Option<OnHangUp>) {
        let reader = {
            let mut watched = self.watched.lock().unwrap_or_else(PoisonError::into_inner);
            watched.running = running;
            watched.reader.take()
        };
        if let Some(reader) = reader {
            reader.wake();
        }
    }
}

/// A call in progress on a connection. Dropped when the call is done.
#[derive(Debug)]
pub(crate) struct RunningCall(CallWatch);

impl Drop for RunningCall {
    fn drop(&mut self) {
        self.0.set(None);
    }
}

/// A plaintext connection whose end of stream is kept from hyper while a
/// call that finishes is running.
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
        if this.watch.running(cx) == Some(OnHangUp::Finishes) {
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
