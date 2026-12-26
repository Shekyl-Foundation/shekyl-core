// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What a plaintext connection does when its caller hangs up before the
//! answer (`RPC_CHANNEL.md` §6.3).
//!
//! The method table says it for each method
//! ([`OnHangUp`](shekyl_rpc_types::method::OnHangUp)). The handler tells
//! its connection which kind of call is running
//! ([`CallWatch::begin`](crate::call::CallWatch::begin)), and this reader
//! acts on it, because hyper drops a handler as soon as a read during the
//! call reports the end of the stream:
//!
//! - a call that **ends** lets that report through, so hyper drops it, and
//!   the connection with it;
//! - a call that **finishes** has the report kept from hyper until it is
//!   done. Its connection lives as long as it does, so whatever counts the
//!   connection still counts the call. That holds from the call's start: a
//!   hang-up that arrives with the request, before any handler has run,
//!   still means the call is not made.
//!
//! A call that is done is being answered. A plaintext connection carries
//! one call, so its end is kept from hyper then too: hyper would cut a long
//! answer short, and the connection closes once the answer is written or
//! its writing has stalled.
//!
//! A channel session does not use this reader. It serves many requests on
//! one session, and the one-message wrapper [`serve`](crate::serve) puts on
//! that stream asks which call is running instead of holding every hang-up
//! after the first answer.
//!
//! **The node's stop waits for every running call**, whether or not its
//! caller is there, so a call that finishes has to end by itself. The one
//! that waits for something a stopping node may never reach is told of the
//! stop ([`CallWatch::stopping`](crate::call::CallWatch::stopping)).

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::call::CallWatch;

/// A plaintext connection whose end of stream is kept from hyper while a
/// call that finishes is running, and while its one call is answered.
pub struct HoldHangUp<T> {
    inner: T,
    watch: CallWatch,
    /// How the stream ended, until hyper is told.
    ended: Option<io::Result<()>>,
}

impl<T> HoldHangUp<T> {
    /// `inner`, with `watch` deciding when its end reaches hyper.
    ///
    /// `watch` is the same value the connection's handlers receive. This
    /// reader and those handlers are the two sides of one call.
    #[must_use]
    pub fn new(inner: T, watch: CallWatch) -> Self {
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
