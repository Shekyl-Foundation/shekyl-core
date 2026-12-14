// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Incremental stream reader: socket bytes in, complete Levin messages out.
//!
//! This is the framing half of the C++ `async_protocol_handler::handle_recv`
//! state machine (`contrib/epee/include/net/levin_protocol_handler_async.h`),
//! without the invoke/response correlation, timers, or command dispatch —
//! payloads come out as opaque bytes for a higher layer to decode.
//!
//! # Feed / pull, one message at a time
//!
//! [`BucketReader::feed`] only buffers bytes; **all** parsing and fragment
//! reassembly happen in [`BucketReader::next_message`],
//! which advances the state machine by exactly one bucket per delivered
//! message and hands ownership of that message straight to the caller.
//!
//! That is the shape of the oracle: `handle_recv` dispatches each message to
//! the commands handler *inside* its parse loop, so at most one decoded
//! payload is live at a time and a message that has already been dispatched
//! survives a later bucket in the same read turning out to be malformed.
//! A reader that returned a `Vec` of everything one read completed would
//! break both properties — it would hold every payload of the read
//! simultaneously and it would discard already-decoded messages on the
//! error path.
//!
//! ```text
//! reader.feed(&socket_bytes)?;
//! while let Some(message) = reader.next_message()? {
//!     dispatch(message);   // one payload live at a time
//! }
//! ```
//!
//! # Mirrored behaviors
//!
//! - early connection-fatal signature check as soon as 8 bytes arrive;
//! - per-header payload-length check against the per-command cap after
//!   the PWD-B3a flag-class discriminator
//!   ([`crate::ingress_payload_cap`]): unknown flag bits are rejected; a
//!   Q/S-flagged bucket whose command is not a [`crate::Command`] is
//!   rejected; a noise/fragment bucket (neither Q nor S) takes the class
//!   cap ([`crate::CAP_NOISE_CLASS`]) whatever its command field says, so
//!   cover traffic with command 0 is not treated as an unknown command.
//!   There is no packet limit (`PWD-T6`): before the session is
//!   established every bucket is held to the Levin handshake's cap
//!   ([`crate::CAP_BEFORE_SESSION`]), the only legal message in that state,
//!   and the caller lifts that with [`BucketReader::complete_handshake`],
//!   handing over the session's [`ReceiveCaps`];
//! - total buffered-bytes cap (cache + fragment buffer) against the
//!   ceiling in force: [`RECEIVE_BUFFER_BEFORE_SESSION`] until the
//!   handshake completes, then one bucket of the largest cap in force (or
//!   of the message being read, if larger) beside one transaction notice;
//! - noise/fragment class = header with **neither** `Q` nor `S` set: `B|E`
//!   is a dummy (discarded), `B` restarts reassembly, `E` completes it and
//!   the reassembled bytes must open with an inner Levin header, which
//!   becomes the message; reassembled inner messages are never recursively
//!   reassembled.
//!
//! # A fragment train is bounded by its own inner header
//!
//! The inner header is read when its last byte arrives in the reassembly
//! buffer, whichever fragment carries it, and judged there: its signature,
//! its flags, its command's cap. From then on a fragment that does not end
//! the train must leave the inner message incomplete, and the fragment
//! that ends it is copied only as far as the inner message's end: its
//! padding, which is less than that fragment's own body, is never copied.
//! So an unfinished train holds fewer bytes than one inner message its
//! command admits, and the reassembly buffer never holds more than that
//! inner message. What a train does not bound is the bucket in front of
//! it: one fragment's body waits in the receive buffer, up to the class
//! cap, until the bucket is complete. These checks are
//! stricter than the oracle's, which judged the inner header only when the
//! train ended (crate docs, "inner header judged on arrival", "train
//! overrun", "inner dispatch class").
//!
//! Further:
//!
//! - classification: `S` + protocol version 1 → [`Received::Response`];
//!   otherwise `Expect Response` non-zero → [`Received::Request`], zero →
//!   [`Received::Notification`]. The version checked is the **logical
//!   message header** (outer for ordinary buckets; inner after fragment
//!   reassembly).
//!
//! Where this reader is deliberately stricter than the oracle, the crate
//! docs ([`crate`]) carry the single authoritative divergence census; the
//! sites below point at it by name rather than restating it.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};

use crate::error::Error;
use crate::header::{signature_matches, BucketHead, Flags, HEADER_SIZE, PROTOCOL_VERSION_1};
use crate::ingress::{self, AnswerCommand, CapsInForce, CAP_BEFORE_SESSION, CAP_NOISE_CLASS};
use crate::{TipCaps, CAP_NEW_TRANSACTIONS};

/// One bucket: its header and a payload of `payload` bytes.
const fn bucket_bytes(payload: u64) -> u64 {
    (HEADER_SIZE as u64).saturating_add(payload)
}

/// The most a reader buffers before the session is established: one
/// handshake bucket. The only legal message in that state is the Levin
/// handshake, and it is not a fragment train.
pub const RECEIVE_BUFFER_BEFORE_SESSION: u64 = bucket_bytes(CAP_BEFORE_SESSION);

/// The most a reader buffers once the session is established, under
/// `largest`, the largest payload it admits: one bucket of it, beside a
/// reassembly buffer of at most one inner transaction notice (module docs,
/// "a fragment train is bounded by its own inner header"). Derived from
/// the caps in force, not chosen.
const fn receive_buffer_bytes(largest: u64) -> u64 {
    bucket_bytes(largest).saturating_add(bucket_bytes(CAP_NEW_TRANSACTIONS))
}

const _: () = assert!(RECEIVE_BUFFER_BEFORE_SESSION < receive_buffer_bytes(CAP_NOISE_CLASS));

/// The caps one established session's reader applies, shared with the
/// session's send path (`ARCHIVAL_SETTLEMENT_WRITER.md` §18.5).
///
/// Two kinds. This node's tip caps ([`TipCaps`]) follow its tip, and the
/// session sets them from the same value it advertises its height from.
/// An answer's cap is registered by the request it answers, **before**
/// that request is sent, so the answer can never arrive ahead of its cap,
/// and a delivered answer spends it. A send the queue refuses drops that
/// registration ([`ReceiveCaps::hold_answer`]). With none registered, an answer
/// command takes [`CAP_BEFORE_SESSION`], so an answer nobody asked for is
/// refused at its header.
///
/// The two answer commands hold their caps differently, as their askers
/// hold their requests:
///
/// - **A body response (2014)** has one slot. The asker holds one body
///   request per session in flight and sends the next only once the last
///   is answered or past its deadline: a span in flight stays across a new
///   selected chain until then. A request past its deadline is not
///   withdrawn from the peer: the next request replaces it here as it does
///   in the asker. So a request that is never answered leaves no cap
///   behind for the next answer to be read against; a late answer, if one
///   comes after the next request, is read against that request, and the
///   asker judges it against that request too.
/// - **A bundle body response (2017)** has a queue: several requests are
///   in flight, every one is answered, if only with nothing (`SCS-P27`),
///   and answers come in request order, so each delivered answer spends
///   the oldest cap. The asker closes a session that leaves its asks
///   unanswered past its bound, and the queue goes with the session.
///
/// Clones name the same caps: the reader holds one, the session's send
/// path another.
#[derive(Clone, Debug)]
pub struct ReceiveCaps {
    inner: Arc<Mutex<CapsState>>,
}

#[derive(Debug)]
struct CapsState {
    tip: TipCaps,
    /// The awaited body response's cap: one slot (type docs).
    bodies: Option<u64>,
    /// The awaited bundle body responses' caps, oldest first.
    bundle_bodies: VecDeque<u64>,
}

impl ReceiveCaps {
    /// Caps at `tip`, with no answer awaited.
    #[must_use]
    pub fn new(tip: TipCaps) -> Self {
        Self {
            inner: Arc::new(Mutex::new(CapsState {
                tip,
                bodies: None,
                bundle_bodies: VecDeque::new(),
            })),
        }
    }

    /// The state, whatever a panicking holder left: every field is a plain
    /// value written whole, so no holder can leave it half-written.
    fn state(&self) -> std::sync::MutexGuard<'_, CapsState> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// This node's tip moved: from the next header on, 2008 and 2015 take
    /// `tip`. A message admitted under the old caps completes under them.
    pub fn set_tip(&self, tip: TipCaps) {
        self.state().tip = tip;
    }

    /// Register `cap` for `answer` and keep it. A send that may be refused
    /// uses [`Self::hold_answer`], whose drop undoes the registration.
    pub fn await_answer(&self, answer: AnswerCommand, cap: u64) {
        self.hold_answer(answer, cap).keep();
    }

    /// Register `cap` for `answer` before the request is queued, so the
    /// answer cannot arrive ahead of its cap. A body request replaces the
    /// one awaited before it (type docs). Drop the hold when the queue
    /// refuses the bytes: the registration is undone if it is still the
    /// one in force. [`AnswerHold::keep`] leaves it once the bytes are
    /// queued.
    #[must_use = "drop undoes the registration; call keep() once the send is queued"]
    pub fn hold_answer(&self, answer: AnswerCommand, cap: u64) -> AnswerHold {
        let mut state = self.state();
        let kind = match answer {
            AnswerCommand::Bodies => HoldKind::Bodies {
                installed: cap,
                previous: state.bodies.replace(cap),
            },
            AnswerCommand::BundleBodies => {
                state.bundle_bodies.push_back(cap);
                HoldKind::Bundle { installed: cap }
            }
        };
        AnswerHold {
            caps: self.clone(),
            kind: Some(kind),
        }
    }

    /// The caps in force now.
    #[must_use]
    pub fn in_force(&self) -> CapsInForce {
        let state = self.state();
        CapsInForce {
            tip: state.tip,
            bodies: state.bodies,
            bundle_bodies: state.bundle_bodies.front().copied(),
        }
    }

    /// An answer of `answer` was delivered: its cap is spent.
    fn answered(&self, answer: AnswerCommand) {
        let mut state = self.state();
        match answer {
            AnswerCommand::Bodies => state.bodies = None,
            AnswerCommand::BundleBodies => {
                state.bundle_bodies.pop_front();
            }
        }
    }
}

/// What [`ReceiveCaps::hold_answer`] installed, and what a body request
/// displaced. Private: the hold is the only way to undo it.
enum HoldKind {
    /// The body slot, and the cap it replaced.
    Bodies {
        installed: u64,
        previous: Option<u64>,
    },
    /// One bundle-body cap, appended.
    Bundle { installed: u64 },
}

/// A cap registered for a request that has not been queued yet.
///
/// Drop undoes the registration when it is still the one in force: the
/// body slot is restored to the cap the hold replaced, and a bundle-body
/// cap is popped only while it is still the newest. An answer that arrived
/// in the window has already spent the slot, and a later request has
/// replaced it; neither is put back.
#[must_use = "drop undoes the registration; call keep() once the send is queued"]
pub struct AnswerHold {
    caps: ReceiveCaps,
    kind: Option<HoldKind>,
}

impl AnswerHold {
    /// The bytes were queued. The cap stays.
    pub fn keep(mut self) {
        self.kind = None;
    }
}

impl Drop for AnswerHold {
    fn drop(&mut self) {
        let Some(kind) = self.kind.take() else {
            return;
        };
        let mut state = self.caps.state();
        match kind {
            HoldKind::Bodies {
                installed,
                previous,
            } => {
                if state.bodies == Some(installed) {
                    state.bodies = previous;
                }
            }
            HoldKind::Bundle { installed } => {
                if state.bundle_bodies.back() == Some(&installed) {
                    state.bundle_bodies.pop_back();
                }
            }
        }
    }
}

/// The caps before the session: every command at the handshake's cap.
const BEFORE_SESSION: CapsInForce = CapsInForce {
    tip: TipCaps {
        compact_block: CAP_BEFORE_SESSION,
        new_bundle: CAP_BEFORE_SESSION,
    },
    bodies: None,
    bundle_bodies: None,
};

/// A complete message delivered by [`BucketReader::next_message`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Received {
    /// One-way notification; no response is expected.
    Notification {
        /// Command identifier.
        command: u32,
        /// Opaque payload bytes.
        payload: Vec<u8>,
    },
    /// Request that expects a response with the same command number.
    Request {
        /// Command identifier.
        command: u32,
        /// Opaque payload bytes.
        payload: Vec<u8>,
    },
    /// Response to a previously-sent request.
    Response {
        /// Command identifier (matches the request).
        command: u32,
        /// Opaque payload bytes.
        payload: Vec<u8>,
    },
}

enum State {
    /// Waiting for a complete 29-byte header.
    Head,
    /// Header parsed; waiting for `payload_len` bytes of body.
    Body(BucketHead),
}

/// Incremental Levin demultiplexer for one connection.
pub struct BucketReader {
    /// Socket bytes yet to be fully consumed, plus any already-consumed
    /// prefix not yet reclaimed by [`Self::compact`].
    cache: Vec<u8>,
    /// Start of the unconsumed region in [`Self::cache`]. Advanced past each
    /// completed header/body instead of front-draining (see [`Self::compact`]).
    read_pos: usize,
    fragment: Vec<u8>,
    /// The inner header of the train in [`Self::fragment`], read and
    /// judged when its last byte arrived. `None` while the buffer holds
    /// less than a header; reset wherever the buffer is cleared or taken.
    inner: Option<BucketHead>,
    state: State,
    /// The session's caps, once the Levin handshake has completed: each
    /// bucket takes its command's cap in force, not [`CAP_BEFORE_SESSION`].
    established: Option<ReceiveCaps>,
    /// Set by the first [`Error`]. Every framing error is connection-fatal in
    /// the oracle, where returning `false` *is* the disconnect; here the
    /// guard and the consequence are separate statements, so the reader
    /// latches instead of trusting the caller to close.
    failed: bool,
}

impl Default for BucketReader {
    fn default() -> Self {
        BucketReader::new()
    }
}

impl BucketReader {
    /// A reader before the session is established: every bucket is held
    /// to [`CAP_BEFORE_SESSION`].
    #[must_use]
    pub fn new() -> BucketReader {
        BucketReader {
            cache: Vec::new(),
            read_pos: 0,
            fragment: Vec::new(),
            inner: None,
            state: State::Head,
            established: None,
            failed: false,
        }
    }

    /// The Levin handshake has completed: from the next bucket on, each
    /// bucket takes its own command's cap in force under `caps`, in place
    /// of [`CAP_BEFORE_SESSION`].
    ///
    /// A fresh reader holds every bucket to the handshake's cap, which is
    /// what structurally caps a peer with no session (`PWD-T6`). Framing
    /// cannot detect handshake completion on its own — it does not decode
    /// command bodies — so the caller must make this call at that moment
    /// and no earlier. From then on the caps move only through `caps`
    /// ([`ReceiveCaps::set_tip`], [`ReceiveCaps::await_answer`]), read once
    /// at each header.
    pub fn complete_handshake(&mut self, caps: ReceiveCaps) {
        self.established = Some(caps);
    }

    /// The caps in force, before the session or after it.
    fn caps_in_force(&self) -> CapsInForce {
        self.established
            .as_ref()
            .map_or(BEFORE_SESSION, ReceiveCaps::in_force)
    }

    /// The limit in force for one parsed header: the PWD-B3 command cap
    /// (the class cap for the noise/fragment class), held to
    /// [`CAP_BEFORE_SESSION`] until the handshake completes.
    fn limit_for(&self, command: u32, flags: Flags) -> Result<u64, Error> {
        let admitted = ingress::ingress_payload_cap(command, flags, &self.caps_in_force())?;
        Ok(if self.established.is_some() {
            admitted
        } else {
            admitted.min(CAP_BEFORE_SESSION)
        })
    }

    /// Bytes still waiting to be parsed.
    fn pending(&self) -> &[u8] {
        &self.cache[self.read_pos..]
    }

    /// Bytes held by this reader and counted toward the buffer ceiling in
    /// force: buffered-but-unparsed input plus the
    /// fragment reassembly buffer. The consumed-but-not-yet-compacted prefix
    /// is not charged — it is already accounted for by delivered messages.
    ///
    /// No decoded message is retained: [`Self::next_message`] hands each one
    /// to the caller and keeps nothing.
    ///
    /// This is the *charged* size, not the allocated one. The consumed
    /// prefix is reclaimed lazily — and only once it is at least as large as
    /// the tail — so the backing allocation can be up to roughly twice this
    /// value. A caller sizing
    /// backpressure off this number should budget that factor. (The bound
    /// is still strictly tighter than the oracle's
    /// `epee::net_utils::buffer::erase`, which reclaims only when the buffer
    /// is fully consumed.)
    #[must_use]
    pub fn buffered_bytes(&self) -> u64 {
        let pending = self.cache.len() - self.read_pos;
        u64::try_from(pending + self.fragment.len()).expect("buffer lengths fit in u64")
    }

    /// Reclaim the consumed prefix of the receive buffer.
    ///
    /// Front-draining moves the whole remaining tail, so it must be paid for
    /// out of bytes already consumed or a burst of buckets is O(n²). The
    /// proportional trigger below bounds each drain's memmove by the bytes
    /// consumed since the previous one, making a stream amortized O(n) for
    /// any feed size. A fully consumed buffer resets its storage instead of
    /// moving an empty tail.
    fn compact(&mut self) {
        if self.read_pos == 0 {
            return;
        }
        if self.read_pos >= self.cache.len() {
            self.cache.clear();
            self.read_pos = 0;
        } else if self.read_pos >= self.cache.len() - self.read_pos {
            // Tail is no longer than the consumed prefix: the memmove costs
            // at most what this compaction reclaims.
            self.cache.drain(..self.read_pos);
            self.read_pos = 0;
        }
    }

    /// The ceiling on [`Self::buffered_bytes`]: one handshake bucket before
    /// the session; after [`Self::complete_handshake`], one bucket of the
    /// largest cap in force beside one transaction notice. A message whose
    /// header was admitted under a larger cap than the one now in force is
    /// read whole: the ceiling is its bucket while it is being read.
    fn buffer_ceiling(&self) -> u64 {
        let Some(caps) = &self.established else {
            return RECEIVE_BUFFER_BEFORE_SESSION;
        };
        let reading = match self.state {
            State::Head => 0,
            State::Body(head) => head.payload_len,
        };
        receive_buffer_bytes(caps.in_force().largest().max(reading))
    }

    /// How many more bytes fit under [`Self::buffer_ceiling`].
    fn room(&self) -> u64 {
        self.buffer_ceiling().saturating_sub(self.buffered_bytes())
    }

    /// Buffer received bytes. Parsing happens in [`Self::next_message`].
    ///
    /// The whole slice is taken or none of it is. A delivery that may be
    /// larger than the ceiling — a transport frame, a socket read — is
    /// [`Self::feed_pending`], which takes the prefix that fits and leaves
    /// the rest with the caller.
    ///
    /// # Errors
    ///
    /// [`Error::BufferLimit`] if the bytes would push the buffered total
    /// (pending cache + fragment buffer) past the ceiling in force, and
    /// [`Error::Poisoned`] if a previous call already failed. Both are
    /// connection-fatal — see [`Self::next_message`].
    pub fn feed(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.latching(|reader| {
            let incoming = u64::try_from(bytes.len()).expect("slice length fits in u64");
            if incoming > reader.room() {
                return Err(Error::BufferLimit {
                    limit: reader.buffer_ceiling(),
                });
            }
            reader.cache.extend_from_slice(bytes);
            Ok(())
        })
    }

    /// Buffer the prefix of `pending` that fits under the ceiling, and
    /// remove that prefix. An empty `pending` is a no-op.
    ///
    /// A transport delivery can be larger than one handshake bucket before
    /// the session exists. The caller keeps the suffix, parses with
    /// [`Self::next_message`], and feeds again: the handshake at the front
    /// is delivered, and the bytes after it wait until the ceiling lifts
    /// or the next message has room.
    ///
    /// # Errors
    ///
    /// [`Error::BufferLimit`] when `pending` is non-empty and nothing more
    /// fits — the ceiling is full and parsing has not freed it. A previous
    /// failure returns [`Error::Poisoned`].
    pub fn feed_pending(&mut self, pending: &mut Vec<u8>) -> Result<(), Error> {
        self.latching(|reader| {
            if pending.is_empty() {
                return Ok(());
            }
            let room = reader.room();
            if room == 0 {
                return Err(Error::BufferLimit {
                    limit: reader.buffer_ceiling(),
                });
            }
            let n = usize::try_from(room)
                .unwrap_or(usize::MAX)
                .min(pending.len());
            reader.cache.extend_from_slice(&pending[..n]);
            pending.drain(..n);
            Ok(())
        })
    }

    /// Parse and return the next complete message, or `None` when the
    /// buffered bytes do not yet complete one.
    ///
    /// Dummies and non-final fragments are consumed silently: a call returns
    /// only when a logical message is ready or the buffer runs short.
    ///
    /// # Errors
    ///
    /// Any [`Error`] is connection-fatal (mirroring `handle_recv` returning
    /// `false`) and **latches**: the reader is poisoned, every later call
    /// returns [`Error::Poisoned`], and the connection must be closed.
    /// Messages completed before the offending bucket have already been
    /// returned by earlier calls and are not lost.
    pub fn next_message(&mut self) -> Result<Option<Received>, Error> {
        self.latching(BucketReader::parse_next)
    }

    /// Run one fallible step, latching [`Self::failed`] on the first error so
    /// a fatal condition cannot be walked past.
    fn latching<T>(
        &mut self,
        step: impl FnOnce(&mut BucketReader) -> Result<T, Error>,
    ) -> Result<T, Error> {
        if self.failed {
            return Err(Error::Poisoned);
        }
        let outcome = step(self);
        if outcome.is_err() {
            self.failed = true;
        }
        outcome
    }

    /// The state machine proper: advance until a message is ready or the
    /// buffered bytes run out.
    fn parse_next(&mut self) -> Result<Option<Received>, Error> {
        loop {
            match self.state {
                State::Head => {
                    let pending = self.pending();
                    if pending.len() < HEADER_SIZE {
                        // Early reject: a wrong signature is fatal as soon as
                        // the first 8 bytes are visible.
                        if pending.len() >= 8 && !signature_matches(pending) {
                            return Err(Error::BadSignature);
                        }
                        self.compact();
                        return Ok(None);
                    }
                    let header_bytes: &[u8; HEADER_SIZE] = pending[..HEADER_SIZE]
                        .try_into()
                        .expect("static header slice");
                    let head = BucketHead::read(header_bytes)?;
                    let limit = self.limit_for(head.command, head.flags)?;
                    // A length this target cannot address is over any cap
                    // it can hold.
                    if head.payload_len > limit || usize::try_from(head.payload_len).is_err() {
                        return Err(Error::OversizePacket {
                            claimed: head.payload_len,
                            limit,
                        });
                    }
                    self.read_pos += HEADER_SIZE;
                    self.state = State::Body(head);
                }
                State::Body(head) => {
                    let Ok(need) = usize::try_from(head.payload_len) else {
                        // Refused at its header (above); never reached.
                        return Err(Error::OversizePacket {
                            claimed: head.payload_len,
                            limit: 0,
                        });
                    };
                    if self.pending().len() < need {
                        self.compact();
                        return Ok(None);
                    }
                    // Consume the body window, then hand its bounds to
                    // `finish_bucket`: dummies and fragments never need an
                    // owned copy, so only ordinary buckets pay for one.
                    // Nothing may compact until those bounds are used.
                    let body = self.read_pos..self.read_pos + need;
                    self.read_pos += need;
                    self.state = State::Head;
                    let message = self.finish_bucket(head, body)?;
                    self.compact();
                    if message.is_some() {
                        return Ok(message);
                    }
                }
            }
        }
    }

    /// Process one complete bucket, whose body occupies `body` in
    /// [`Self::cache`]. Returns `None` for dummies and non-final fragments.
    fn finish_bucket(
        &mut self,
        head: BucketHead,
        body: core::ops::Range<usize>,
    ) -> Result<Option<Received>, Error> {
        let (head, payload) = if head.flags.intersects(Flags::REQUEST.union(Flags::RESPONSE)) {
            (head, self.cache[body].to_vec())
        } else {
            match self.absorb_noise_or_fragment(&head, body)? {
                Some(inner) => inner,
                None => return Ok(None),
            }
        };
        let received = classify(&head, payload);
        // An answer this session awaited spends its cap. Only a
        // notification is an answer: a 2014 or 2017 framed as an invoke or
        // a response is a form failure the session refuses, and must not
        // spend the cap the real answer is read against.
        if let (Some(caps), Received::Notification { command, .. }) = (&self.established, &received)
        {
            if let Some(answer) = AnswerCommand::of(*command) {
                caps.answered(answer);
            }
        }
        Ok(Some(received))
    }

    /// Noise / fragment class handler. `None` = dummy or non-final fragment
    /// (nothing to deliver yet). `Some` = a complete logical message ready
    /// for classification.
    ///
    /// The train's bounds are applied here, before the fragment's body is
    /// copied into the reassembly buffer (module docs).
    fn absorb_noise_or_fragment(
        &mut self,
        head: &BucketHead,
        body: core::ops::Range<usize>,
    ) -> Result<Option<(BucketHead, Vec<u8>)>, Error> {
        if head.flags.contains(Flags::BEGIN.union(Flags::END)) {
            return Ok(None); // dummy message: discard, body never copied
        }
        if head.flags.contains(Flags::BEGIN) {
            self.fragment.clear();
            self.inner = None;
        }
        let ends = head.flags.contains(Flags::END);
        let held_before = self.fragment.len();
        let mut body = body;

        // The inner header first: copy only the bytes that complete it, and
        // judge it before anything behind it is copied.
        if self.inner.is_none() {
            let missing = HEADER_SIZE - held_before;
            let take = missing.min(body.len());
            self.fragment
                .extend_from_slice(&self.cache[body.start..body.start + take]);
            body.start += take;
            if self.fragment.len() == HEADER_SIZE {
                self.inner = Some(self.judge_inner_header()?);
            }
        }

        if let Some(inner) = self.inner {
            let inner_len = HEADER_SIZE
                + usize::try_from(inner.payload_len)
                    .expect("bounded by the transaction notice's cap");
            if ends {
                // The last fragment is the padded one: copy what the inner
                // message still lacks and leave the padding where it is, so
                // the buffer never holds more than the inner message. A
                // body short of that is copied whole and refused below.
                let lacking = inner_len.saturating_sub(self.fragment.len());
                body.end = body.start + lacking.min(body.len());
            } else {
                // Divergence "train overrun": a fragment that does not end
                // the train must leave the inner message incomplete.
                let held = self.fragment.len() + body.len();
                if held >= inner_len {
                    return Err(Error::FragmentOverrun {
                        inner: u64::try_from(inner_len).expect("buffer length fits in u64"),
                        held: u64::try_from(held).expect("buffer length fits in u64"),
                    });
                }
            }
        }

        // Disjoint field borrows: append straight from the cursor window,
        // with no intermediate owned body.
        self.fragment.extend_from_slice(&self.cache[body]);
        if !ends {
            return Ok(None); // more fragments to come
        }

        let assembled = std::mem::take(&mut self.fragment);
        let inner = self.inner.take().ok_or(Error::FragmentTooSmall)?;
        Ok(Some(take_reassembled_inner(inner, assembled)?))
    }

    /// Read and judge the inner header a train's first [`HEADER_SIZE`]
    /// bytes are, as soon as they are all here.
    ///
    /// Four divergences live here — "inner-signature verify", "inner
    /// header judged on arrival", "inner dispatch class" and "train carries
    /// a transaction notice" (crate docs).
    fn judge_inner_header(&self) -> Result<BucketHead, Error> {
        let header_bytes: &[u8; HEADER_SIZE] = self.fragment[..HEADER_SIZE]
            .try_into()
            .expect("static header slice");
        // Divergence "inner-signature verify" (C++ memcpys unchecked).
        let inner = BucketHead::read(header_bytes)?;
        // Divergence "inner dispatch class": a train carries a request or a
        // response. An inner dummy or fragment takes no command cap.
        if !inner
            .flags
            .intersects(Flags::REQUEST.union(Flags::RESPONSE))
        {
            return Err(Error::InnerNotDispatch {
                flags: inner.flags.bits(),
            });
        }
        // Divergence "train carries a transaction notice": nothing else is
        // ever cut into a train.
        if inner.command != crate::NOTIFY_NEW_TRANSACTIONS {
            return Err(Error::InnerNotTransactionNotice {
                command: inner.command,
            });
        }
        // The cap is looked up last: an inner command this crate does not
        // know is refused above as not the transaction notice, the same
        // refusal a known command gets, and never as an unknown command.
        let limit = self.limit_for(inner.command, inner.flags)?;
        if inner.payload_len > limit {
            return Err(Error::InnerOversize {
                claimed: inner.payload_len,
                limit,
            });
        }
        Ok(inner)
    }
}

/// Cut the logical message out of a completed fragment train whose inner
/// header was already judged. `assembled` is the inner header and as much
/// of its payload as the train carried, and never more than the inner
/// message: the last fragment's padding was not copied.
///
/// Divergence "inner-length trim" (crate docs).
fn take_reassembled_inner(
    inner: BucketHead,
    mut assembled: Vec<u8>,
) -> Result<(BucketHead, Vec<u8>), Error> {
    let available =
        u64::try_from(assembled.len() - HEADER_SIZE).expect("buffer length fits in u64");
    // Divergence "inner-length trim": the inner length must fit, and the
    // payload is exactly it (C++ forwards the zero padding).
    if inner.payload_len > available {
        return Err(Error::InnerLengthTruncated {
            claimed: inner.payload_len,
            available,
        });
    }
    debug_assert_eq!(
        available, inner.payload_len,
        "the reassembly buffer never holds more than its inner message"
    );
    // Reuse the reassembly buffer as the payload: shift the inner header
    // off the front. One memmove, no second allocation.
    assembled.drain(..HEADER_SIZE);
    Ok((inner, assembled))
}

/// Classify a fully-parsed logical message.
///
/// Divergence "logical-header classification": the version is taken from this
/// header (the delivered logical message), not from a sticky outer-header
/// field (crate docs).
fn classify(head: &BucketHead, payload: Vec<u8>) -> Received {
    if head.protocol_version == PROTOCOL_VERSION_1 && head.flags.contains(Flags::RESPONSE) {
        Received::Response {
            command: head.command,
            payload,
        }
    } else if head.expects_response() {
        Received::Request {
            command: head.command,
            payload,
        }
    } else {
        Received::Notification {
            command: head.command,
            payload,
        }
    }
}
