// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What a connection does when its caller hangs up before the answer
//! (`RPC_CHANNEL.md` §6.3).
//!
//! The method table says it for each method ([`OnHangUp`](shekyl_rpc_types::method::OnHangUp)). The handler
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
//! The watch itself and the channel's reader, the one-message wrapper, are
//! `shekyl-rpc-channel-http`'s. The plaintext listeners' reader is
//! [`HoldHangUp`], here.

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use shekyl_rpc_channel_http::call::CallWatch;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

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
