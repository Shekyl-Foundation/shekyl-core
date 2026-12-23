// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

#![deny(unsafe_code)]

//! The RPC channel's stream adapter (`RPC_CHANNEL.md` §4.4, RT-W9 step 5b).
//!
//! hyper and axum expect a byte stream; the channel carries records.
//! [`RecordStream`] is `AsyncRead` and `AsyncWrite` over two
//! halves, a [`ClassedSealer`] and a [`ClassedOpener`], and a transport:
//!
//! - **Writing combines bytes until a flush** (RT-P5's registered flush
//!   policy). The private `message` module decides the cut. An ordinary record is cut when
//!   the next byte would start another record, or at the flush. A full
//!   record is the largest class; the bytes left at a flush go in the
//!   smallest class that holds them. A flush ends its message: a write
//!   that arrives while the flush is still pending finishes sealing that
//!   message first and never joins it.
//! - **A submission is padded to a fixed size** (RT-O28). The client arms
//!   the [`SubmissionMark`] before the message is classified. The mark is
//!   taken once, at classification: a further byte while one full record
//!   is buffered, or a flush that has bytes. The message then goes out as
//!   exactly [`SUBMISSION_RECORDS`] records of the largest class, padding
//!   first, so the HTTP body is a suffix and is not complete until the
//!   last record. A flush that seals nothing leaves the mark armed. A
//!   submission past [`SUBMISSION_CAP`] is discarded unsealed and refused.
//! - **Backpressure.** An ordinary message holds at most one record's
//!   payload and one sealed record. A submission holds its payload until
//!   the flush, at most [`SUBMISSION_CAP`], and then one sealed record
//!   at a time. Either way a slow reader holds the writer.
//! - **Reading** delivers each record's payload in order. An empty record
//!   is accepted only in the shapes a sender makes: padding, at most
//!   `SUBMISSION_RECORDS - 1` largest-class records followed by the rest of
//!   their submission, and the close record. Anything else is refused,
//!   including a byte after the close. [`InboundShape`] is the verdict at
//!   the last data record, decided as the record is admitted: a finished
//!   padded frame, or exactly [`SUBMISSION_RECORDS`] largest-class payload
//!   records since a message boundary. The channel binds it to one HTTP
//!   message before `tx_submit` reads it (RT-W10).
//! - **An authenticated end.** Shutting down the write side flushes, seals
//!   the close record (occupancy 0 in the smallest class, which nothing
//!   else sends), then shuts the transport's write side. A reader sees the
//!   end of the stream only at that record; a transport that ends without
//!   it is a truncation. A later write on that shut side returns
//!   [`ErrorKind::BrokenPipe`](io::ErrorKind::BrokenPipe) and does not
//!   poison the read side, so the response can still be read.
//! - **One refusal is final.** A refused record, a transport error and a
//!   refused submission poison the stream: every later call returns an
//!   error, on both sides.
//! - **One class table in both directions** ([`class_table`], RT-O29):
//!   512, 16,384 and 65,535.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::Duration;

use shekyl_noise::{
    ClassId, ClassedError, ClassedOpener, ClassedSealer, Record, RecvDirection, SendDirection,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{sleep, Sleep};
use zeroize::{Zeroize, Zeroizing};

mod exchange;
mod frame;
mod message;

use exchange::Exchange;
use frame::{Admit, Frame, Refused, CLOSE_CLASS};
use message::{EndPlan, Message, MessageKind, SealPlan, WritePlan};

pub use frame::InboundShape;
pub use message::{class_table, CLASS_LENGTHS, MAX_PAYLOAD, SUBMISSION_CAP, SUBMISSION_RECORDS};

/// A response write that makes no progress for this long is closed, on
/// every listener: the channel's record stream, the daemon's plaintext
/// listeners and the tunnel's local listener (`RPC_CHANNEL.md` §6.3).
pub const WRITE_STALL: Duration = Duration::from_secs(4);

/// Idle between records when the caller has not set one: the daemon's
/// channel connections and a client pool's sessions (`RPC_CHANNEL.md`
/// §6.3, ruled 2026-11-15). An hour is long enough that a session is not
/// closed and opened again through a new handshake. A client waiting for an
/// answer waits under it too, counted from the last record received and
/// not from its question, so no call may be one whose node can take this
/// long to begin its answer. The plaintext listeners do not use this:
/// their idle is the 4-second header timer.
pub const RECORD_IDLE: Duration = Duration::from_secs(60 * 60);

/// How often a node sends a progress record while a call runs and no answer
/// has begun (`RPC_CHANNEL.md` `RT-O38`).
///
/// **Assumption** (Rick, 2026-12-21). Basis: it is the limit a call has
/// when its caller names none (`CALL_WITHIN`), so a call that ends inside
/// that limit sends no record and only the long calls do.
pub const PROGRESS_INTERVAL: Duration = Duration::from_secs(30);

/// How long a client waits in silence for an answer it is owed before it
/// ends the session (`RPC_CHANNEL.md` `RT-O38`).
///
/// **Assumption** (Rick, 2026-12-21). Basis: three intervals, and the
/// length of the keepalive's dead-path limit, so a dead node is noticed
/// through Tor as soon as a dead path is noticed without it. `RT-P11`
/// sets the figure by a rule fixed before its run: the longest first
/// silence or later gap it measures, plus one [`PROGRESS_INTERVAL`].
pub const PROGRESS_MISSED: Duration = Duration::from_secs(90);

/// How long after a request's last byte progress record `n` is due.
///
/// `n` is 1 for the first record. `None` when `n` intervals overflow a
/// [`Duration`]. The node and the `RT-P11` probe both send on this delay
/// (`RPC_CHANNEL.md` `RT-O38`): a second copy of the product is how the
/// measurement drifts off the sender.
#[must_use]
pub fn progress_delay(n: u32) -> Option<Duration> {
    // There is no zero-th record. The first is due one interval after the
    // request's last byte.
    if n == 0 {
        None
    } else {
        PROGRESS_INTERVAL.checked_mul(n)
    }
}

/// [`progress_delay`] when that instant is still inside the call's limit.
///
/// A record is sent only inside the limit. The instant at the limit is
/// outside it, so a call whose limit is one [`PROGRESS_INTERVAL`] sends none.
#[must_use]
pub fn progress_at(n: u32, within: Duration) -> Option<Duration> {
    let after = progress_delay(n)?;
    (after < within).then_some(after)
}

/// How much the adapter asks of the transport at once when reading.
const READ_CHUNK: usize = 16 * 1024;

/// Records that deliver nothing (padding, progress records) opened in one
/// read before the read yields, so a run of them cannot hold the task.
const EMPTY_RECORDS_PER_POLL: usize = 2;

/// What is at the front of the read buffer.
enum Front {
    /// A data record, opened and taken off the buffer.
    Data(ClassId, Zeroizing<Vec<u8>>),
    /// A progress record, taken where one may come. It delivers nothing.
    Progress,
    /// Not a whole record yet.
    Short,
}

/// The switch a client sets before a submission is classified.
///
/// hyper owns the stream on its own task, so the mark is shared. [`arm`](Self::arm)
/// publishes with [`Ordering::Release`]; the stream takes it with one
/// [`Ordering::AcqRel`] swap when the message is classified, and never
/// writes it back.
///
/// The mark belongs to the stream, not to a request. A client arms it on
/// the connection it is about to send the submission on, and that
/// connection is its own: hyper's `client::conn::http1`, not a pool
/// (`RPC_CHANNEL.md` §13, RT-W11 and RT-W12).
#[derive(Clone, Debug)]
pub struct SubmissionMark(Arc<AtomicBool>);

impl SubmissionMark {
    /// Arm the next message that has not been classified yet.
    ///
    /// Classification is when the kind first changes what is sealed: a
    /// further byte arrives while one full record is buffered, or a flush
    /// finds bytes waiting. An arm after that moment covers the following
    /// message. A flush that seals nothing does not take the mark. Arming
    /// twice before classification arms one message.
    pub fn arm(&self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Whether a stream ended its own session because the answer it was owed
/// did not come and no record of any kind did
/// ([`RecordStream::expect_progress`]).
///
/// hyper owns the stream on its own task and reports any end as a closed
/// connection. The session that opened the stream keeps this to tell its
/// caller which end it was: the peer did not close, this side stopped
/// waiting.
#[derive(Clone, Debug)]
pub struct SilenceMark(Arc<AtomicBool>);

impl SilenceMark {
    /// The stream ended the session at its limit on silence.
    #[must_use]
    pub fn fell_silent(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// A submission that does not fit [`SUBMISSION_CAP`]. Nothing of it was
/// sealed, and the stream is poisoned.
#[derive(Debug)]
pub struct SubmissionTooLarge;

impl std::fmt::Display for SubmissionTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "a submission needs more than its fixed {SUBMISSION_RECORDS} records"
        )
    }
}

impl std::error::Error for SubmissionTooLarge {}

/// The stream refused once and refuses everything after.
#[derive(Debug)]
pub struct StreamPoisoned;

impl std::fmt::Display for StreamPoisoned {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the record stream refused earlier and stays refused")
    }
}

impl std::error::Error for StreamPoisoned {}

/// A record in a shape no sender makes: padding out of place, too much of
/// it, an empty record in a middle class, or a record after the close.
#[derive(Debug)]
pub struct RecordShapeRefused;

impl std::fmt::Display for RecordShapeRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a record arrived in a shape no sender makes")
    }
}

impl std::error::Error for RecordShapeRefused {}

/// [`ClassedError`] stays the source. On the read side, truncation is an
/// unexpected end and every other failure is data the peer will not
/// accept.
fn read_error(error: ClassedError) -> io::Error {
    let kind = match error {
        ClassedError::Truncated => io::ErrorKind::UnexpectedEof,
        ClassedError::Refused
        | ClassedError::Poisoned
        | ClassedError::UnknownClass
        | ClassedError::PayloadTooLarge
        | ClassedError::State => io::ErrorKind::InvalidData,
    };
    io::Error::new(kind, error)
}

/// On the write side, a direction that cannot advance is this side's
/// failure, not bad data from the peer.
fn seal_error(error: ClassedError) -> io::Error {
    let kind = match error {
        ClassedError::State => io::ErrorKind::Other,
        _ => io::ErrorKind::InvalidInput,
    };
    io::Error::new(kind, error)
}

/// The errors a transport gives when the other end has already gone.
fn peer_gone(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset | io::ErrorKind::NotConnected
    )
}

/// What a test reads off a stream: records cut per class, flushes that
/// sent something, and the most the buffers ever held.
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct Counters {
    pub(crate) sent: [u64; 3],
    pub(crate) received: [u64; 3],
    pub(crate) flushes_with_records: u64,
    pub(crate) max_pending: usize,
    pub(crate) max_out: usize,
    /// An ordinary write accepted payload while a sealed record was still
    /// leaving. That overlap is the one-record backpressure: the next
    /// payload fills during the write, and the seal after it waits.
    pub(crate) payload_while_record_in_flight: bool,
}

/// A byte stream over the channel's records.
pub struct RecordStream<T> {
    io: T,
    send: ClassedSealer,
    recv: ClassedOpener,
    /// The message being cut. The transport's in-flight record is `out`,
    /// not here: a seal commits in the message only after it succeeds,
    /// and `out` is that record until the transport takes it.
    message: Message,
    /// One sealed record not yet written to the transport, from `out_pos`.
    out: Vec<u8>,
    out_pos: usize,
    submission: Arc<AtomicBool>,
    /// The kind of the first error, once one has happened.
    poisoned: Option<io::ErrorKind>,
    /// Shutdown has begun: no more writes.
    write_closed: bool,
    close_sealed: bool,
    /// Wire bytes not yet opened are `wire[..wire_len]`. The spare tail is
    /// room a later read fills. The buffer grows by [`READ_CHUNK`] when that
    /// room is short, and only the new tail is zeroed.
    wire: Vec<u8>,
    wire_len: usize,
    /// The length of the record at the front of `wire`, once known.
    next_len: Option<usize>,
    /// One data record opened while the peer's end was watched for
    /// ([`Self::poll_peer_end`]). Finding it answers [`PeerEnd::Ahead`] and
    /// the watch stops; the record's shape is admitted when it is read.
    ahead: Option<(ClassId, Zeroizing<Vec<u8>>)>,
    /// An opened payload not yet read, from `plain_pos`.
    plain: Zeroizing<Vec<u8>>,
    plain_pos: usize,
    frame: Frame,
    shape: InboundShape,
    /// Payload bytes admitted, in the order the reader copies them.
    queued: u64,
    /// [`Self::queued`] where the open message's payload began.
    origin: u64,
    /// The peer's close record has been read.
    peer_closed: bool,
    eof: bool,
    idle: Duration,
    /// How long a record already started may go without a byte: the
    /// caller's, which is the handshake's message-1 deadline. The adapter
    /// does not depend on the handshake (RT-O19), so the caller names it.
    read_stall: Duration,
    read_wait: Option<Pin<Box<Sleep>>>,
    read_wait_for: Duration,
    /// How long this side waits in silence for an answer it is owed, when
    /// its peer sends progress records ([`Self::expect_progress`]). `None`
    /// reads none: a progress record is then refused wherever it comes.
    progress: Option<Duration>,
    /// Where this side stands with the peer ([`Exchange`]). A progress
    /// record is sealed only while they have asked, and the limit on
    /// silence runs only while an answer is owed.
    exchange: Exchange,
    /// The reader's waker at its last pending read, woken when the
    /// exchange turns so the reader arms the limit that now applies.
    read_waker: Option<std::task::Waker>,
    /// Set when the limit on silence ends the session ([`SilenceMark`]).
    silent: Arc<AtomicBool>,
    write_wait: Option<Pin<Box<Sleep>>>,
    write_wait_for: Duration,
    #[cfg(test)]
    counters: Arc<std::sync::Mutex<Counters>>,
}

/// What watching for the peer's end found, without reading a request.
///
/// [`Poll::Pending`] from [`RecordStream::poll_peer_end`] is only "the
/// socket will wake this task". Both of these are ready answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerEnd {
    /// The close record, or the transport's end.
    Ended,
    /// One data record is ahead. The watch stops; the next read takes the
    /// record, and an end behind it.
    Ahead,
}

impl<T: AsyncRead + AsyncWrite + Unpin> RecordStream<T> {
    /// A stream over `io`, sealing with `send` and opening with `recv`. A
    /// record already started fails after `read_stall` without a byte.
    #[must_use]
    pub fn new(io: T, send: SendDirection, recv: RecvDirection, read_stall: Duration) -> Self {
        Self::after_first_record(io, send, recv, Vec::new(), Vec::new(), read_stall)
    }

    /// A stream whose first record the handshake already opened.
    ///
    /// The caller is the handshake's release of a pending session: it
    /// lends the receiving [`RecvDirection`], opens the first record with a
    /// [`ClassedOpener`], and takes the direction back with
    /// [`ClassedOpener::into_direction`]. That direction has spent the
    /// first record's nonce. `first_payload` is read before anything
    /// else, then `unread_wire` (bytes already read past that record,
    /// which may be the next record or only the start of it), then the
    /// transport. The half built here derives its header key again for
    /// the epoch the direction is on.
    ///
    /// This is the handoff the session release will call. The release
    /// itself is not in this crate: the adapter does not depend on the
    /// handshake (RT-O19).
    #[must_use]
    pub fn after_first_record(
        io: T,
        send: SendDirection,
        recv: RecvDirection,
        first_payload: Vec<u8>,
        unread_wire: Vec<u8>,
        read_stall: Duration,
    ) -> Self {
        Self {
            io,
            send: ClassedSealer::new(send, class_table()),
            recv: ClassedOpener::new(recv, class_table()),
            message: Message::new(),
            out: Vec::new(),
            out_pos: 0,
            submission: Arc::new(AtomicBool::new(false)),
            poisoned: None,
            write_closed: false,
            close_sealed: false,
            wire_len: unread_wire.len(),
            wire: unread_wire,
            next_len: None,
            ahead: None,
            plain: Zeroizing::new(first_payload),
            plain_pos: 0,
            frame: Frame::new(),
            shape: InboundShape::default(),
            queued: 0,
            origin: 0,
            peer_closed: false,
            eof: false,
            idle: RECORD_IDLE,
            read_stall,
            read_wait: None,
            read_wait_for: RECORD_IDLE,
            progress: None,
            exchange: Exchange::Quiet,
            read_waker: None,
            silent: Arc::new(AtomicBool::new(false)),
            write_wait: None,
            write_wait_for: WRITE_STALL,
            #[cfg(test)]
            counters: Arc::default(),
        }
    }

    /// A stream whose first record the handshake already opened, that
    /// record admitted into the stream's record shapes as if this stream had
    /// read it: its class and whether it was empty. A submission that starts
    /// in the first record is then counted whole, so the connection's first
    /// `tx_submit` is shaped as one ([`InboundShape`]). This is what the
    /// daemon's listener calls; [`Self::after_first_record`] is the payload
    /// alone.
    ///
    /// # Errors
    ///
    /// The first record is in a shape no sender makes, or is the close:
    /// [`RecordShapeRefused`], as an [`io::ErrorKind::InvalidData`].
    pub fn after_first_opened(
        io: T,
        send: SendDirection,
        recv: RecvDirection,
        first: shekyl_noise::Opened,
        unread_wire: Vec<u8>,
        read_stall: Duration,
    ) -> io::Result<Self> {
        let class = first.class;
        let payload_len = first.payload.len();
        let mut stream =
            Self::after_first_record(io, send, recv, first.payload, unread_wire, read_stall);
        if stream.admit_shape(class, payload_len)? {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                RecordShapeRefused,
            ));
        }
        Ok(stream)
    }

    /// An idle other than [`RECORD_IDLE`]. A session waits this long with
    /// no record in progress before it is closed. A record already started
    /// still fails at the read stall the stream was given.
    pub fn set_idle(&mut self, idle: Duration) {
        self.idle = idle;
    }

    /// Read the peer's progress records (`RPC_CHANNEL.md` `RT-O38`), and
    /// end the session when an answer this side is owed is `missed` in
    /// coming with no record at all. The caller is a client whose node
    /// sends them; a node never calls this, since a client sends none.
    ///
    /// A progress record yields no bytes and restarts the wait. It may come
    /// only while an answer is owed: after this side has sent a record and
    /// before the answer's first record. Anywhere else it ends the session,
    /// as a record out of place does. It does not begin the answer.
    ///
    /// The limit runs only while an answer is owed. A session with nothing
    /// asked waits its idle, as before.
    pub fn expect_progress(&mut self, missed: Duration) {
        self.progress = Some(missed);
    }

    /// Whether this stream ends its session at the limit on silence.
    #[must_use]
    pub fn silence_mark(&self) -> SilenceMark {
        SilenceMark(Arc::clone(&self.silent))
    }

    /// Seal one progress record (`RPC_CHANNEL.md` `RT-O38`), when one may
    /// go: the peer has asked, this side has taken no byte of its answer,
    /// and no record is leaving. The caller is a node whose call is still
    /// running, and it sends one every [`PROGRESS_INTERVAL`]. `true` means
    /// a record now waits for the transport; the caller flushes it, under
    /// [`WRITE_STALL`] as any record. `false` means none was sealed, and
    /// there is nothing to flush for it.
    ///
    /// Whether the whole request has arrived and its call is running is
    /// the caller's to know. What this stream holds to is the client's own
    /// rule read from the other side: a progress record goes only between
    /// a question and the first record of its answer. After a byte of the
    /// answer, or with nothing asked, the client would refuse it and end
    /// the session.
    ///
    /// # Errors
    ///
    /// The stream is already over, or the seal failed. Either ends it.
    pub fn begin_progress(&mut self) -> io::Result<bool> {
        let begun = self.progress_step();
        if let Err(error) = &begun {
            self.poisoned.get_or_insert(error.kind());
        }
        begun
    }

    fn progress_step(&mut self) -> io::Result<bool> {
        if let Some(error) = self.poisoned_error() {
            return Err(error);
        }
        if !self.exchange.peer_has_asked()
            || self.write_closed
            || !self.message.is_idle()
            || !self.out.is_empty()
        {
            return Ok(false);
        }
        let wire = self.send.seal_progress().map_err(seal_error)?;
        #[cfg(test)]
        self.note_sent(CLOSE_CLASS, wire.len());
        self.install_out(wire);
        Ok(true)
    }

    /// The transport, once this stream's session is over. Nothing more is
    /// opened or sealed: bytes buffered here are dropped, and what the
    /// transport still carries is the caller's to discard. A client that has
    /// closed a session reads its transport to the end, which is the peer's
    /// close, with no stall or idle limit of this stream's to end it first.
    #[must_use]
    pub fn into_transport(self) -> T {
        self.io
    }

    /// Whether the peer has ended the session, asked without reading a
    /// request from it. The daemon asks while it answers a call that ends
    /// with its caller.
    ///
    /// [`Poll::Pending`] means the socket will wake this task: no record is
    /// buffered yet. A finished watch is [`Poll::Ready`]:
    ///
    /// - [`PeerEnd::Ended`] — the close record, or the transport's end;
    /// - [`PeerEnd::Ahead`] — one data record is held for the next read, and
    ///   the watch stops. Its shape is not admitted, so the claim the
    ///   running call reads is still its own message's
    ///   ([`InboundShape::message_is_submission`]). An end behind that
    ///   record is the next read's. The wallet sends nothing while it
    ///   waits: its padding belongs to a submission, and its next message
    ///   follows the answer.
    ///
    /// No idle and no stall runs. The peer owes nothing while it waits for
    /// an answer.
    ///
    /// # Errors
    ///
    /// The transport's, or a record that does not open. The stream is then
    /// over, as after any error.
    pub fn poll_peer_end(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<PeerEnd>> {
        let ended = self.peer_end_step(cx);
        self.guard(ended)
    }

    fn peer_end_step(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<PeerEnd>> {
        if let Some(error) = self.poisoned_error() {
            return Poll::Ready(Err(error));
        }
        // Ready, not pending: the socket is not being watched. A later
        // close stays buffered until the record ahead is read.
        if self.ahead.is_some() {
            return Poll::Ready(Ok(PeerEnd::Ahead));
        }
        let mut empty_run = 0;
        while !self.peer_closed && !self.eof {
            match self.open_buffered()? {
                // The close, where a sender may close. Anywhere else the
                // shape refuses it, as a read would.
                Front::Data(CLOSE_CLASS, payload) if payload.is_empty() => {
                    self.peer_closed = self.admit_shape(CLOSE_CLASS, 0)?;
                }
                Front::Data(class, payload) => {
                    self.ahead = Some((class, payload));
                    return Poll::Ready(Ok(PeerEnd::Ahead));
                }
                Front::Progress => {
                    empty_run += 1;
                    if empty_run >= EMPTY_RECORDS_PER_POLL {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                }
                Front::Short => ready!(self.poll_fill(cx))?,
            }
        }
        Poll::Ready(Ok(PeerEnd::Ended))
    }

    /// The switch that arms this stream's next unclassified message.
    #[must_use]
    pub fn submission_mark(&self) -> SubmissionMark {
        SubmissionMark(Arc::clone(&self.submission))
    }

    /// The shapes of the records this stream reads.
    #[must_use]
    pub fn inbound_shape(&self) -> InboundShape {
        self.shape.clone()
    }

    /// How many bytes the stream has read off the transport and not yet
    /// opened.
    #[cfg(test)]
    pub(crate) fn unread_wire(&self) -> usize {
        self.wire_len
    }

    #[cfg(test)]
    pub(crate) fn counters(&self) -> Arc<std::sync::Mutex<Counters>> {
        Arc::clone(&self.counters)
    }

    /// The mark is taken once. A later [`SubmissionMark::arm`] is the
    /// next message, and this flush does not clear it.
    fn take_kind(&self) -> MessageKind {
        if self.submission.swap(false, Ordering::AcqRel) {
            MessageKind::Submission
        } else {
            MessageKind::Ordinary
        }
    }

    fn poisoned_error(&self) -> Option<io::Error> {
        self.poisoned
            .map(|kind| io::Error::new(kind, StreamPoisoned))
    }

    /// Every error a call returns poisons the stream for the calls after it.
    fn guard<R>(&mut self, result: Poll<io::Result<R>>) -> Poll<io::Result<R>> {
        if let Poll::Ready(Err(error)) = &result {
            self.poisoned.get_or_insert(error.kind());
        }
        result
    }

    /// The write stall on one poll. Pending arms [`WRITE_STALL`]. Ready
    /// clears it, including an empty completion and an error: the wait
    /// measures a writer that has not answered.
    ///
    /// `poll_drain` clears the same wait when a byte leaves, so a poll
    /// that is still pending after progress restarts the wait here.
    /// Shutdown is that write: the close record drains through
    /// `poll_write`, and this is the bound on it. `stalled` is the success
    /// a deadline that returned `Ok` would report. The deadline returns
    /// `Err`.
    fn bound_write<R>(
        &mut self,
        cx: &mut Context<'_>,
        result: Poll<io::Result<R>>,
        stalled: R,
    ) -> Poll<io::Result<R>> {
        if result.is_pending() {
            if let Poll::Ready(timed_out) = poll_deadline(
                &mut self.write_wait,
                &mut self.write_wait_for,
                WRITE_STALL,
                cx,
                "the response write made no progress",
            ) {
                return self.guard(Poll::Ready(timed_out.map(|()| stalled)));
            }
        } else {
            self.write_wait = None;
        }
        self.guard(result)
    }

    /// Write out the sealed record waiting for the transport.
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.out.len() {
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, &self.out[self.out_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
            }
            self.out_pos += n;
            // A byte left. The stall is no progress, not a slow drain, so
            // the next wait starts from this write.
            self.write_wait = None;
        }
        self.out.clear();
        self.out_pos = 0;
        if self.exchange.is_sending() {
            self.note_record_left();
        }
        Poll::Ready(Ok(()))
    }

    /// Seal what `plan` names. The message keeps its bytes until the seal
    /// returns, so a failure is retried as the same record.
    fn seal(&mut self, plan: SealPlan) -> io::Result<()> {
        debug_assert!(
            self.out.is_empty() && self.out_pos == 0,
            "the previous record has not left; two sealed records would wait"
        );
        let wire = {
            let Self { send, message, .. } = self;
            send.seal(plan.class, message.prefix(plan.len))
                .map_err(seal_error)?
        };
        self.message.commit_seal(plan);
        #[cfg(test)]
        self.note_sent(plan.class, wire.len());
        self.install_out(wire);
        // An answer is owed once this record has left, not before: see
        // `poll_drain`. The seal ends the question, so no progress record
        // follows it.
        self.exchange = self.exchange.seal();
        Ok(())
    }

    /// `out` and `out_pos` are one record. A finished drain has already
    /// cleared both; installing the next record says so again, so a new
    /// buffer cannot be treated as already written.
    fn install_out(&mut self, wire: Vec<u8>) {
        debug_assert!(
            self.out.is_empty() && self.out_pos == 0,
            "the previous record has not left; two sealed records would wait"
        );
        self.out = wire;
        self.out_pos = 0;
        // Whatever this side sends ends the peer's message before it.
        self.frame.sent();
    }

    /// The peer's data was admitted. The wait for our answer ends when one
    /// was running. A record of ours still leaving stays in flight.
    fn note_peer_data(&mut self) {
        let was_owed = self.exchange.owes_an_answer();
        self.exchange = self.exchange.admit();
        if was_owed {
            self.rearm_read_wait();
        }
    }

    /// The sealed record left. An answer is owed from here, or owed again
    /// when an earlier record of this send had already left: every record
    /// this side sends starts the wait again, not only the first. The node
    /// sends no progress record until it has the whole request, so a
    /// request of many records is silent for as long as it takes to leave,
    /// and that silence is this side's own. The wait starts when the record
    /// has left for the transport ([`Self::poll_drain`]), not when it is
    /// sealed: a record that is slow to leave is not the node's silence.
    fn note_record_left(&mut self) {
        self.exchange = self.exchange.record_left();
        self.rearm_read_wait();
    }

    /// The wait a pending read armed is dropped and the reader woken, so
    /// it arms the limit that applies now.
    fn rearm_read_wait(&mut self) {
        if self.progress.is_some() {
            self.read_wait = None;
            if let Some(reader) = self.read_waker.take() {
                reader.wake();
            }
        }
    }

    /// The message's last record has left: count it and go idle.
    fn close_message(&mut self, counted: bool) {
        #[cfg(test)]
        if counted {
            self.counters.lock().unwrap().flushes_with_records += 1;
        }
        let _ = counted;
        self.message.finish();
    }

    #[cfg(test)]
    fn note_sent(&self, class: ClassId, wire_len: usize) {
        let mut counters = self.counters.lock().unwrap();
        let index = usize::from(class.0);
        debug_assert!(index < counters.sent.len(), "the table has three classes");
        counters.sent[index] += 1;
        counters.max_out = counters.max_out.max(wire_len);
    }

    #[cfg(test)]
    fn note_pending(&self) {
        let buffered = self.message.buffered_len();
        let mut counters = self.counters.lock().unwrap();
        counters.max_pending = counters.max_pending.max(buffered);
        if buffered > 0 && self.out_pos < self.out.len() {
            counters.payload_while_record_in_flight = true;
        }
    }

    fn write_step(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if let Some(error) = self.poisoned_error() {
            return Poll::Ready(Err(error));
        }
        loop {
            // The cut uses the table this half seals with. `class_table()`
            // would re-check and allocate the same rows on every poll.
            let write_plan = self.message.plan_write(buf.len(), self.send.table());
            match write_plan {
                WritePlan::Accept(n) => {
                    debug_assert!(
                        n > 0 || buf.is_empty(),
                        "a non-empty write made no progress"
                    );
                    // A sealed record may already be in flight. Move what
                    // the transport will take, and accept these bytes
                    // either way: the message has room for them. Waiting
                    // here would hold the next payload until the record
                    // was gone, which is a second record of delay the
                    // ordinary path does not take. The next seal waits.
                    if let Poll::Ready(result) = self.poll_drain(cx) {
                        result?;
                    }
                    self.message.accept(&buf[..n]);
                    #[cfg(test)]
                    self.note_pending();
                    return Poll::Ready(Ok(n));
                }
                WritePlan::Classify => self.message.classify(self.take_kind()),
                WritePlan::Seal(plan) => {
                    ready!(self.poll_drain(cx))?;
                    self.seal(plan)?;
                }
                WritePlan::Close { counted } => {
                    ready!(self.poll_drain(cx))?;
                    self.close_message(counted);
                }
                WritePlan::TooLarge => {
                    self.message.discard();
                    return Poll::Ready(Err(io::Error::other(SubmissionTooLarge)));
                }
            }
        }
    }

    fn flush_step(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(error) = self.poisoned_error() {
            return Poll::Ready(Err(error));
        }
        loop {
            let end_plan = self.message.plan_flush(self.send.table());
            match end_plan {
                EndPlan::Nothing => {
                    ready!(self.poll_drain(cx))?;
                    break;
                }
                EndPlan::Classify => self.message.classify(self.take_kind()),
                EndPlan::Seal(plan) => {
                    ready!(self.poll_drain(cx))?;
                    self.seal(plan)?;
                }
                EndPlan::Close { counted } => {
                    // Idle afterwards, and the mark is untouched. An arm
                    // taken for the next message stays armed.
                    ready!(self.poll_drain(cx))?;
                    self.close_message(counted);
                    break;
                }
            }
        }
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn shutdown_step(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write_closed = true;
        ready!(self.flush_step(cx))?;
        if !self.close_sealed {
            let close = self.send.seal(CLOSE_CLASS, &[]).map_err(seal_error)?;
            #[cfg(test)]
            self.note_sent(CLOSE_CLASS, close.len());
            self.install_out(close);
            self.close_sealed = true;
        }
        // Once the peer's close has been read the session is over both ways,
        // and a transport that refuses ours because the peer has gone has
        // nothing left to deliver it to. Before that, the same error is a
        // failure: the peer has not been told the stream ended.
        let after_peer_close = |result: io::Result<()>, peer_closed: bool| match result {
            Err(error) if peer_closed && peer_gone(&error) => Ok(true),
            Err(error) => Err(error),
            Ok(()) => Ok(false),
        };
        let drained = ready!(self.poll_drain(cx));
        if after_peer_close(drained, self.peer_closed)? {
            return Poll::Ready(Ok(()));
        }
        let flushed = ready!(Pin::new(&mut self.io).poll_flush(cx));
        if after_peer_close(flushed, self.peer_closed)? {
            return Poll::Ready(Ok(()));
        }
        let shut = ready!(Pin::new(&mut self.io).poll_shutdown(cx));
        after_peer_close(shut, self.peer_closed)?;
        Poll::Ready(Ok(()))
    }

    /// Check an opened record against what a sender makes, and publish the
    /// verdict. Returns whether it is the peer's close. The close record
    /// leaves the verdict as the last data record set it.
    ///
    /// `payload_len` is the bytes this record delivers. Padding delivers
    /// none, so it does not move the submission's span.
    fn admit_shape(&mut self, class: ClassId, payload_len: usize) -> io::Result<bool> {
        let empty = payload_len == 0;
        let opens = self.frame.opening_payload();
        let largest = self.recv.table().largest();
        match self.frame.admit(class, empty, largest) {
            Ok(Admit::Close) => Ok(true),
            Ok(Admit::Data) => {
                // Their data ends the wait, when one was running, and
                // opens the window a progress record may leave from.
                self.note_peer_data();
                if payload_len > 0 && opens {
                    self.origin = self.queued;
                }
                self.queued += payload_len as u64;
                let submission = self.frame.submission();
                self.shape.publish(submission, self.origin, self.queued);
                Ok(false)
            }
            Err(Refused) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                RecordShapeRefused,
            )),
        }
    }

    fn read_step(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if let Some(error) = self.poisoned_error() {
            return Poll::Ready(Err(error));
        }
        let mut empty_run = 0;
        loop {
            if self.plain_pos < self.plain.len() {
                let n = buf.remaining().min(self.plain.len() - self.plain_pos);
                buf.put_slice(&self.plain[self.plain_pos..self.plain_pos + n]);
                self.plain_pos += n;
                if self.plain_pos == self.plain.len() {
                    // `clear` would drop the length and leave the plaintext
                    // in the spare capacity until this buffer is replaced.
                    self.plain.zeroize();
                    self.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if self.peer_closed {
                return self.read_after_close(cx);
            }
            let next = match self.ahead.take() {
                Some(early) => Some(early),
                None => match self.open_buffered()? {
                    Front::Data(class, payload) => Some((class, payload)),
                    Front::Progress => {
                        empty_run += 1;
                        if empty_run >= EMPTY_RECORDS_PER_POLL {
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                        continue;
                    }
                    Front::Short => None,
                },
            };
            if let Some((class, payload)) = next {
                let payload_len = payload.len();
                if self.admit_shape(class, payload_len)? {
                    self.peer_closed = true;
                    return self.read_after_close(cx);
                }
                self.plain = payload;
                self.plain_pos = 0;
                if payload_len == 0 {
                    // Padding delivers nothing and is not the end of
                    // the stream. A run of it yields now and then.
                    empty_run += 1;
                    if empty_run >= EMPTY_RECORDS_PER_POLL {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                }
                continue;
            }
            if self.eof {
                // The peer ends the stream with its close record. A
                // transport that ends without one was cut, at a record
                // boundary or inside one.
                return Poll::Ready(Err(read_error(ClassedError::Truncated)));
            }
            ready!(self.poll_fill(cx))?;
        }
    }

    /// Open the record at the front of the buffer, once all of it is
    /// there. One record for each call: a progress record restarts the wait
    /// for the answer and delivers nothing, and the caller counts a run of
    /// them as it counts padding, so the run cannot hold the task.
    fn open_buffered(&mut self) -> io::Result<Front> {
        let Some(record) = self.open_front()? else {
            return Ok(Front::Short);
        };
        match record {
            Record::Data(opened) => {
                #[cfg(test)]
                {
                    let index = usize::from(opened.class.0);
                    let mut counters = self.counters.lock().unwrap();
                    debug_assert!(index < counters.received.len());
                    counters.received[index] += 1;
                }
                Ok(Front::Data(opened.class, Zeroizing::new(opened.payload)))
            }
            Record::Progress { .. } => {
                // Out of place unless an answer is owed and has not begun.
                if !self.exchange.owes_an_answer() {
                    return Err(shape_refused());
                }
                // The peer is alive: the wait for its answer starts again.
                self.read_wait = None;
                Ok(Front::Progress)
            }
        }
    }

    /// Open whatever record is at the front of the buffer, once all of it
    /// is there, and take it off the buffer.
    fn open_front(&mut self) -> io::Result<Option<Record>> {
        if self.next_len.is_none() && self.wire_len > 0 {
            let header = self.wire[0];
            self.next_len = Some(self.recv.record_len(header).map_err(read_error)?);
        }
        if self.next_len.is_none_or(|len| self.wire_len < len) {
            return Ok(None);
        }
        let wire = &self.wire[..self.wire_len];
        // A side that expects no progress record opens every record as
        // data, where one is refused by the opener itself.
        let record = if self.progress.is_some() {
            self.recv.open_record(wire)
        } else {
            self.recv.open(wire).map(Record::Data)
        }
        .map_err(read_error)?;
        let consumed = match &record {
            Record::Data(opened) => opened.consumed,
            Record::Progress { consumed } => *consumed,
        };
        self.wire.copy_within(consumed..self.wire_len, 0);
        self.wire_len -= consumed;
        self.next_len = None;
        Ok(Some(record))
    }

    /// Read what the transport has, or learn that it has ended.
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.wire.len() - self.wire_len < READ_CHUNK {
            self.wire.resize(self.wire_len + READ_CHUNK, 0);
        }
        let mut read = ReadBuf::new(&mut self.wire[self.wire_len..]);
        ready!(Pin::new(&mut self.io).poll_read(cx, &mut read))?;
        let got = read.filled().len();
        self.wire_len += got;
        if got == 0 {
            self.eof = true;
        } else {
            // Ciphertext arrived. A record that is still short starts
            // its stall again; the previous wait did see progress.
            self.read_wait = None;
        }
        Poll::Ready(Ok(()))
    }

    /// The peer's close has been read. Bytes already buffered, or readable
    /// without waiting, are a record after the close. A quiet transport is
    /// the end: waiting here would stall a half-close that has nothing more
    /// to send.
    fn read_after_close(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.wire_len > 0 {
            return Poll::Ready(Err(shape_refused()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        if self.wire.len() == self.wire_len {
            self.wire.resize(self.wire_len + READ_CHUNK, 0);
        }
        let mut read = ReadBuf::new(&mut self.wire[self.wire_len..]);
        match Pin::new(&mut self.io).poll_read(cx, &mut read) {
            Poll::Pending => Poll::Ready(Ok(())),
            Poll::Ready(Err(error)) if peer_gone(&error) => Poll::Ready(Ok(())),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                let got = read.filled().len();
                if got == 0 {
                    self.eof = true;
                    Poll::Ready(Ok(()))
                } else {
                    self.wire_len += got;
                    Poll::Ready(Err(shape_refused()))
                }
            }
        }
    }

    fn read_limit(&self) -> Duration {
        if self.wire_len > 0 || self.next_len.is_some() {
            self.read_stall
        } else {
            self.silence_limit().unwrap_or(self.idle)
        }
    }

    /// The limit on silence, when that limit is the wait now armed.
    ///
    /// `None` when the armed wait is a record's stall, the idle, or a
    /// session with nothing owed. An idle shorter than the silence limit
    /// is the idle: ending there is not a silent node.
    fn silence_limit(&self) -> Option<Duration> {
        if self.wire_len > 0 || self.next_len.is_some() || !self.exchange.owes_an_answer() {
            return None;
        }
        let missed = self.progress?;
        (missed <= self.idle).then_some(missed)
    }

    /// The wait now armed is [`Self::silence_limit`].
    fn waits_in_silence(&self) -> bool {
        self.silence_limit().is_some()
    }
}

fn poll_deadline(
    wait: &mut Option<Pin<Box<Sleep>>>,
    armed_for: &mut Duration,
    limit: Duration,
    cx: &mut Context<'_>,
    message: &'static str,
) -> Poll<io::Result<()>> {
    // A caller polling with its own waker, outside a runtime, has no timer
    // to wake it. The bound is enforced where the listeners run.
    if tokio::runtime::Handle::try_current().is_err() {
        return Poll::Pending;
    }
    let restart = wait.is_none() || *armed_for != limit;
    if restart {
        *wait = Some(Box::pin(sleep(limit)));
        *armed_for = limit;
    }
    let sleep = wait.as_mut().expect("the deadline was just armed");
    if sleep.as_mut().poll(cx).is_ready() {
        *wait = None;
        Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, message)))
    } else {
        Poll::Pending
    }
}

fn shape_refused() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, RecordShapeRefused)
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for RecordStream<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // Shutdown already ended this side. A later write is the caller's,
        // and it must not poison the read side: half-close still delivers
        // the response. A stream that is already poisoned stays poisoned.
        if this.write_closed && this.poisoned.is_none() {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        let result = this.write_step(cx, buf);
        this.bound_write(cx, result, 0)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = this.flush_step(cx);
        this.bound_write(cx, result, ())
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = this.shutdown_step(cx);
        this.bound_write(cx, result, ())
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for RecordStream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = this.read_step(cx, buf);
        if matches!(result, Poll::Pending) {
            if this.progress.is_some() {
                this.read_waker = Some(cx.waker().clone());
            }
            let limit = this.read_limit();
            if let Poll::Ready(timed_out) = poll_deadline(
                &mut this.read_wait,
                &mut this.read_wait_for,
                limit,
                cx,
                "the channel session made no progress",
            ) {
                if this.waits_in_silence() {
                    this.silent.store(true, Ordering::Release);
                }
                return this.guard(Poll::Ready(timed_out));
            }
        } else if matches!(result, Poll::Ready(Ok(()))) {
            this.read_wait = None;
        }
        this.guard(result)
    }
}

#[cfg(test)]
mod tests;
