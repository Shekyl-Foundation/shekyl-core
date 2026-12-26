// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One HTTP message at a time, on top of the record stream.
//!
//! hyper reads ahead into its own buffer. A connection-wide submission
//! verdict would then describe the last record hyper happened to pull, and
//! two requests that share one padded frame would both see it. This wrapper
//! is the message boundary hyper does not have:
//!
//! - it forwards only the bytes of the current request;
//! - a request is the header plus its `Content-Length` body (a request
//!   with no length has no body);
//! - when that message ends exactly on the submission the stream finished,
//!   [`InboundShape::note_message`] records the claim, and the bytes left
//!   in the frame stay here for the next message;
//! - the next message is not read until this side writes a response, so
//!   the handler observes the claim for the body it just finished.
//!
//! While the handler runs, this wrapper does two things.
//!
//! It watches for the client ending the session, and only for a call that
//! ends with its caller ([`CallWatch`]). hyper is then told the stream has
//! ended, and drops the call. For any other call the session, and its place
//! among its key's, are held until the call is done.
//!
//! And it is the server's progress sender (`RPC_CHANNEL.md` `RT-O38`): from
//! the request's last byte until the first byte of the answer it sends one
//! progress record every
//! [`PROGRESS_INTERVAL`](shekyl_rpc_stream::PROGRESS_INTERVAL), for as long
//! as the running call's own limit allows and no longer. It sits below HTTP, so no method
//! sends a record or knows of one. A record whose write fails ends the
//! stream: a call that ends with its caller is dropped as at a hang-up, and
//! a call that finishes runs on, its session counted, until its answer's
//! write meets the same failure.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll, Waker};

use shekyl_rpc_stream::{progress_at, InboundShape, PeerEnd, RecordStream, MAX_PAYLOAD};
use shekyl_rpc_types::method::OnHangUp;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{sleep_until, Instant, Sleep};

use crate::call::CallWatch;

/// A request header longer than this is not one message this wrapper can
/// bound. The bytes pass through, and the message is not a submission.
const HEAD_LIMIT: usize = 8 * 1024;

/// Where the scanner is in the current request.
#[derive(Debug)]
enum Scan {
    /// The header, including the blank line, as far as it has been seen.
    Head(Vec<u8>),
    /// Body bytes still owed, from `Content-Length`. Zero ends the message.
    Body { left: u64 },
    /// The header never ended inside [`HEAD_LIMIT`]. Copy the rest.
    Pass,
}

impl Scan {
    fn head() -> Self {
        Self::Head(Vec::new())
    }

    /// Take a prefix of `input`, at most `max` bytes, into this message.
    /// The boolean is whether the message ends inside that prefix.
    fn take(&mut self, input: &[u8], max: usize) -> (usize, bool) {
        let input = &input[..input.len().min(max)];
        let mut used = 0;
        while used < input.len() {
            match self {
                Self::Pass => return (input.len(), false),
                Self::Body { left } if *left == 0 => return (used, true),
                Self::Body { left } => {
                    let room = input.len() - used;
                    let n = usize::try_from(*left).map_or(room, |left| left.min(room));
                    *left -= u64::try_from(n).expect("a slice length fits in u64");
                    used += n;
                    if *left == 0 {
                        return (used, true);
                    }
                    return (used, false);
                }
                Self::Head(buf) if buf.len() >= HEAD_LIMIT => {
                    *self = Self::Pass;
                    return (input.len(), false);
                }
                Self::Head(buf) => {
                    buf.push(input[used]);
                    used += 1;
                    if let Some(header_len) = header_end(buf) {
                        let left = body_len(&buf[..header_len]);
                        *self = Self::Body { left };
                    }
                }
            }
        }
        let ended = matches!(self, Self::Body { left: 0 });
        (used, ended)
    }
}

/// The index of the byte after `\r\n\r\n`, when the header has ended.
fn header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|four| four == b"\r\n\r\n")
        .map(|at| at + 4)
}

/// The body a request header names. No `Content-Length`, a second one, a
/// value that is not a length, or a `Transfer-Encoding` all mean the
/// message ends with the header: a request body this wrapper cannot bound
/// is not a submission's payload.
fn body_len(head: &[u8]) -> u64 {
    let mut found: Option<u64> = None;
    for line in head.split(|&byte| byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some((name, value)) = split_header(line) else {
            continue;
        };
        if name.eq_ignore_ascii_case(b"transfer-encoding") {
            return 0;
        }
        if name.eq_ignore_ascii_case(b"content-length") {
            let value = trim_ascii(value);
            let Ok(text) = std::str::from_utf8(value) else {
                return 0;
            };
            let Ok(length) = text.parse::<u64>() else {
                return 0;
            };
            if found.replace(length).is_some() {
                return 0;
            }
        }
    }
    found.unwrap_or(0)
}

/// The bytes before the first `:` and the bytes after it.
fn split_header(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let at = line.iter().position(|byte| *byte == b':')?;
    Some((&line[..at], &line[at + 1..]))
}

fn trim_ascii(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| !byte.is_ascii_whitespace())
        .map_or(start, |at| at + 1);
    &bytes[start..end]
}

/// The progress records of the call now running: when the next is due, and
/// the one that is leaving.
#[derive(Debug, Default)]
struct Progress {
    /// When the request's last byte was forwarded. `None` outside a call.
    since: Option<Instant>,
    /// Records due so far for this call, sent or not.
    due: u32,
    /// The wait for the next one.
    tick: Option<Pin<Box<Sleep>>>,
    /// A sealed record has not finished leaving.
    leaving: bool,
    /// A record's write failed. The stream is over, and no more are sent.
    failed: bool,
}

impl Progress {
    /// The request is whole: the first interval starts now.
    ///
    /// `since` is that instant for the whole call. Arming the sleep needs a
    /// runtime, and a poll that has none leaves `since` set, so the next
    /// poll inside one still measures from here.
    fn start(&mut self) {
        self.since = Some(Instant::now());
        self.due = 0;
        self.tick = None;
    }

    /// The answer has begun. A record still leaving goes out ahead of it,
    /// in the stream's own order.
    fn stop(&mut self) {
        self.since = None;
        self.tick = None;
        self.leaving = false;
    }
}

/// The record stream hyper reads, one HTTP message at a time.
///
/// Built by [`crate::serve`] and by nothing else. A host that wrapped the
/// stream itself would serve HTTP without the session's removal check.
pub(crate) struct OneMessage<T> {
    inner: RecordStream<T>,
    shape: InboundShape,
    /// The call the handler is running.
    watch: CallWatch,
    scan: Scan,
    /// Bytes already pulled from `inner` and not yet forwarded.
    pending: Vec<u8>,
    /// One record's payload, reused so a read does not allocate it.
    scratch: Vec<u8>,
    /// Payload bytes forwarded, the submission span's index.
    copied: u64,
    /// [`Self::copied`] at the first byte of the message now open.
    message_start: u64,
    /// [`InboundShape::clear_message`] has run for the message now open.
    started: bool,
    /// The message's bytes have been forwarded. The next read waits until
    /// this side writes a response, save to learn that the client has ended
    /// the session under a call that ends with it.
    hold: bool,
    read_waker: Option<Waker>,
    progress: Progress,
    /// hyper has written nothing since its last flush that completed.
    flushed: bool,
}

impl<T: AsyncRead + AsyncWrite + Unpin> OneMessage<T> {
    /// `inner`, read one HTTP message at a time, for the connection whose
    /// running call `watch` tells of.
    #[must_use]
    pub(crate) fn new(inner: RecordStream<T>, watch: CallWatch) -> Self {
        Self {
            shape: inner.inbound_shape(),
            inner,
            watch,
            scan: Scan::head(),
            pending: Vec::new(),
            scratch: vec![0u8; MAX_PAYLOAD],
            copied: 0,
            message_start: 0,
            started: false,
            hold: false,
            read_waker: None,
            progress: Progress::default(),
            flushed: true,
        }
    }

    /// Send the progress records that are due, for a call whose limit is
    /// `within`. `None` is no call running: the request is still on its way
    /// to a method, or was for none, and nothing is sent for it.
    ///
    /// The `n`th record is due `n` intervals after the request's last byte,
    /// and is sent only if that is inside the call's limit. A call that
    /// has the limit a caller gets by naming none (`CALL_WITHIN`, one
    /// interval) therefore sends none.
    ///
    /// A failure is not returned. It has ended the stream, and what the
    /// reader does next is the running call's mark: see `poll_read`.
    fn poll_progress(&mut self, cx: &mut Context<'_>, within: Option<std::time::Duration>) {
        loop {
            if self.progress.failed {
                return;
            }
            if self.progress.leaving {
                match Pin::new(&mut self.inner).poll_flush(cx) {
                    Poll::Pending => return,
                    Poll::Ready(Ok(())) => self.progress.leaving = false,
                    Poll::Ready(Err(_)) => {
                        self.progress.failed = true;
                        return;
                    }
                }
            }
            let (Some(since), Some(within)) = (self.progress.since, within) else {
                return;
            };
            // Record `due + 1`. Past the call's limit, or an interval count
            // a `Duration` cannot hold, nothing further is sent.
            let Some(after) = progress_at(self.progress.due.saturating_add(1), within) else {
                return;
            };
            // A caller polling by hand has no timer. The call's start stays
            // `since`, so a later poll inside a runtime still sends.
            if tokio::runtime::Handle::try_current().is_err() {
                return;
            }
            let tick = self
                .progress
                .tick
                .get_or_insert_with(|| Box::pin(sleep_until(since + after)));
            if tick.as_mut().poll(cx).is_pending() {
                return;
            }
            self.progress.tick = None;
            self.progress.due = self.progress.due.saturating_add(1);
            match self.inner.begin_progress() {
                Ok(sealed) => self.progress.leaving = sealed,
                Err(_) => self.progress.failed = true,
            }
        }
    }

    fn finish_message(&mut self) {
        if self.pending.is_empty() {
            self.shape.note_message(self.message_start, self.copied);
        } else {
            // The frame continues past this message. Neither this message
            // nor the bytes left in it is the frame.
            self.shape.clear_message();
        }
        self.scan = Scan::head();
        self.hold = true;
        self.started = false;
        self.progress.start();
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for OneMessage<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.hold {
            this.read_waker = Some(cx.waker().clone());
            let running = this.watch.running(cx);
            this.poll_progress(cx, running.map(|running| running.within));
            // After a progress record's write has failed the stream is
            // over. The watch below then reports that failure for a call
            // that ends with its caller, and hyper drops the call. A call
            // that finishes is not told: it runs on, and its answer's
            // write is what fails.
            if running.map(|running| running.on_hang_up) == Some(OnHangUp::Ends) {
                // `Ended` puts nothing in `buf`: the stream has ended, and
                // hyper drops the call. `Ahead` is not an end. The waker
                // stored above is the response write's, and that read takes
                // the record.
                return match ready!(this.inner.poll_peer_end(cx)) {
                    Ok(PeerEnd::Ended) => Poll::Ready(Ok(())),
                    Ok(PeerEnd::Ahead) => Poll::Pending,
                    Err(error) => Poll::Ready(Err(error)),
                };
            }
            return Poll::Pending;
        }
        if !this.started {
            this.shape.clear_message();
            this.started = true;
        }
        let room = buf.remaining();
        if room == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.pending.is_empty() {
            let n = {
                let mut read = ReadBuf::new(&mut this.scratch);
                match Pin::new(&mut this.inner).poll_read(cx, &mut read) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => read.filled().len(),
                }
            };
            if n == 0 {
                this.shape.clear_message();
                return Poll::Ready(Ok(()));
            }
            this.pending.extend_from_slice(&this.scratch[..n]);
        }
        let (n, ended) = this.scan.take(&this.pending, room);
        if n > 0 {
            buf.put_slice(&this.pending[..n]);
            this.pending.drain(..n);
            this.copied += n as u64;
        }
        if ended {
            this.finish_message();
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for OneMessage<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = result {
            if n > 0 {
                this.flushed = false;
            }
            if n > 0 && this.hold {
                this.hold = false;
                this.progress.stop();
                this.message_start = this.copied;
                if let Some(waker) = this.read_waker.take() {
                    waker.wake();
                }
            }
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // hyper asks on every turn of its loop. While a call runs, and
        // everything hyper wrote before it has been flushed, what the
        // stream holds is a progress record, which the reader flushes. A
        // failure of that record must not reach hyper here: it would drop
        // a call that finishes.
        if this.hold && this.flushed {
            return Poll::Ready(Ok(()));
        }
        let result = Pin::new(&mut this.inner).poll_flush(cx);
        if matches!(result, Poll::Ready(Ok(()))) {
            this.flushed = true;
        }
        result
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two requests in one buffer end at the first. The second stays for
    /// the next message. Red edit: take the whole buffer in `Scan::take`,
    /// and `n` is the length of both.
    #[test]
    fn two_requests_in_one_buffer_end_at_the_first() {
        let first = "POST /json_rpc HTTP/1.1\r\ncontent-length: 1\r\n\r\nx";
        let second = "POST /json_rpc HTTP/1.1\r\ncontent-length: 1\r\n\r\ny";
        let mut both = Vec::new();
        both.extend_from_slice(first.as_bytes());
        both.extend_from_slice(second.as_bytes());
        let mut scan = Scan::head();
        let (n, ended) = scan.take(&both, both.len());
        assert!(ended);
        assert_eq!(n, first.len());
        assert_eq!(&both[n..], second.as_bytes());
    }

    /// A request with no length ends at the header.
    #[test]
    fn a_request_with_no_length_has_no_body() {
        let head = b"POST /json_rpc HTTP/1.1\r\n\r\n";
        let mut scan = Scan::head();
        let (n, ended) = scan.take(head, head.len());
        assert!(ended);
        assert_eq!(n, head.len());
        assert_eq!(body_len(head), 0);
    }
}
