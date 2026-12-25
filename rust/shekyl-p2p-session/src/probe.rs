// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One session's reader with no task around it (feature `harness`): the
//! bytes a peer sent go in, and what the session makes of them comes out,
//! one step at a time and with no runtime.
//!
//! The probe is the session's task with its waiting taken out. It reads
//! through the session's own reader, takes the session's own decisions
//! (`route`: what opens a session, the dispatch table, the end a refusal
//! carries), registers requests through a real [`SessionHandle`] and holds
//! a delivered message under a real [`Taken`]. What it leaves out is what
//! a task does with a message once it is routed: no owner hears of it, no
//! reply is written, no nonce is taken. So it answers one question, for
//! bytes from anyone: what does the reader deliver, and how does the
//! session close?
//!
//! The session's fuzz target drives it
//! (`fuzz/fuzz_targets/fuzz_session_reader.rs`).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use shekyl_capped_stream::{ByteQueue, StreamEnds};
use shekyl_levin::{PortableMap, TimedSyncRequest, TimedSyncResponse, TipCaps};
use shekyl_link::{CellHeader, Charged, Message, MessageId, CELL_HEADER_LEN};
use shekyl_transport_layer::{CloseCause, ConnectorId, DialEnd, SocketId};
use tokio::sync::Semaphore;

use crate::endpoint::Endpoint;
use crate::handle::{Control, Request, RequestId, SendRefused, SessionHandle};
use crate::handshake;
use crate::layer::SESSION_QUEUE_DEPTH;
use crate::link::{self, under, Link, Owed, Read, Refused, Unread};
use crate::owners::Taken;
use crate::route::{self, Phase, Route, Unrouted};
use crate::Command;

/// What the probe's handle and leases reach: a clock the probe moves.
#[derive(Debug)]
struct Bench {
    now: Mutex<Duration>,
    closed: Mutex<Option<CloseCause>>,
}

impl Control for Bench {
    fn close(&self, _id: SocketId, cause: CloseCause) {
        self.closed
            .lock()
            .expect("the bench's close")
            .get_or_insert(cause);
    }

    fn now(&self) -> Duration {
        *self.now.lock().expect("the bench's clock")
    }

    fn held(&self, _command: Command, _held: Duration) {}
}

/// Where the probe's session stands.
#[derive(Clone, Copy, Debug)]
enum Stage {
    /// Before the handshake.
    Opening(Phase),
    /// Established.
    Open,
    /// Closed, with its first end.
    Closed(DialEnd),
}

/// A delivered message an owner would hold: what it was, and its lease.
#[derive(Debug)]
struct Held {
    command: Command,
    reply: bool,
    bytes: u64,
    _taken: Taken,
}

/// What one read did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The bytes given so far end inside a cell, or are used up.
    More,
    /// A delivered message is still held: nothing was read.
    Held,
    /// A whole message was delivered, and is held until
    /// [`Probe::release`].
    Delivered {
        /// Its command.
        command: Command,
        /// Its id: the request it answers when a reply, the peer's own
        /// otherwise.
        id: u32,
        /// Whether it answers a request the probe sent.
        reply: bool,
        /// Its payload's length.
        bytes: u64,
    },
    /// The session is closed, with this end.
    Closed(DialEnd),
}

/// One session's reader, driven by hand.
pub struct Probe {
    link: Arc<Link>,
    bench: Arc<Bench>,
    handle: SessionHandle,
    /// The connector's side of the session's queue, and the ends that
    /// keep it open.
    wire: ByteQueue,
    _ends: StreamEnds,
    /// Whether the far side takes no bytes.
    stalled: bool,
    unread: Unread,
    stage: Stage,
    connector: ConnectorId,
    network_id: [u8; 16],
    caps: TipCaps,
    permits: Arc<Semaphore>,
    held: Option<Held>,
    /// The probe's own 1002 while its reply is awaited.
    sync_asked: Option<MessageId>,
    /// Whether the reader has taken a cell from the peer.
    heard: bool,
    /// Whether the close was the link layer's own.
    link_closed: bool,
    /// What each request the peer made was routed as, kept: no reply is
    /// written here, so each keeps its reply's place as an owner that has
    /// not answered yet does.
    unanswered: Vec<Unanswered>,
}

/// A request the probe was handed and does not answer.
enum Unanswered {
    /// One the session's task answers itself: 1001 or 1002.
    Own(#[expect(dead_code, reason = "held for the place it keeps")] Owed),
    /// One an owner answers.
    Routed(#[expect(dead_code, reason = "held for the place it keeps")] Route),
}

impl std::fmt::Debug for Probe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Probe")
            .field("stage", &self.stage)
            .field("held", &self.held)
            .finish_non_exhaustive()
    }
}

impl Probe {
    fn open(endpoint: Endpoint, network_id: [u8; 16], caps: TipCaps, phase: Phase) -> Self {
        let now = Duration::from_secs(1);
        let bench = Arc::new(Bench {
            now: Mutex::new(now),
            closed: Mutex::new(None),
        });
        let ends = StreamEnds::open(link::CONNECTOR_QUEUE);
        let wire = ends.writer_queue.clone();
        let link = Arc::new(Link::new(caps, now, ends.session.send_half()));
        let id = SocketId::from_ffi(1).expect("one is an id");
        let control: Arc<dyn Control> = Arc::clone(&bench) as Arc<dyn Control>;
        let handle = SessionHandle::new(id, endpoint, control, Arc::clone(&link));
        Self {
            link,
            bench,
            handle,
            wire,
            _ends: ends,
            stalled: false,
            unread: Unread::default(),
            stage: Stage::Opening(phase),
            connector: endpoint.connector(),
            network_id,
            caps,
            permits: Arc::new(Semaphore::new(SESSION_QUEUE_DEPTH)),
            held: None,
            sync_asked: None,
            heard: false,
            link_closed: false,
            unanswered: Vec::new(),
        }
    }

    /// A session this node accepted, on `network_id`, under the tip caps
    /// `caps`: it waits for the peer's 1001.
    #[must_use]
    pub fn accepted(network_id: [u8; 16], caps: TipCaps) -> Self {
        Self::open(Endpoint::TorInbound, network_id, caps, Phase::Accepted)
    }

    /// A session this node dialed: its 1001 is sent, under the id this
    /// returns, and it waits for the reply.
    ///
    /// # Panics
    /// A new session did not register its handshake.
    #[must_use]
    pub fn dialed(network_id: [u8; 16], caps: TipCaps) -> (Self, u32) {
        let endpoint = Endpoint::Tor {
            key: [7; 32],
            port: 1,
        };
        let probe = Self::open(endpoint, network_id, caps, Phase::Dialing);
        let now = probe.bench.now();
        let id = probe
            .link
            .lock()
            .ask(Command::Handshake, under::HANDSHAKE, now)
            .expect("a new session registers its handshake");
        (probe, id.get())
    }

    /// Bytes the transport delivered. A closed session takes none.
    pub fn push(&mut self, bytes: Vec<u8>) {
        if !matches!(self.stage, Stage::Closed(_)) && !bytes.is_empty() {
            self.unread.push(bytes);
        }
    }

    /// Read until a message is whole, the bytes run out or the session
    /// closes. Nothing is read while a delivered message is held.
    ///
    /// # Panics
    /// When the reader breaks what the session relies on: bytes left
    /// unread that hold a whole cell; a refusal as another framing after a
    /// cell was read; a message the link layer admitted and the dispatch
    /// table has no place for; a timed-sync reply the session did not
    /// await.
    pub fn read(&mut self) -> Step {
        let phase = match self.stage {
            Stage::Closed(end) => return Step::Closed(end),
            Stage::Opening(phase) => phase,
            Stage::Open => Phase::Accepted,
        };
        if self.held.is_some() {
            return Step::Held;
        }
        let permit = Arc::clone(&self.permits)
            .try_acquire_owned()
            .expect("no message is held, so the permit is free");
        let now = self.bench.now();
        let before = self.unread.rest().len();
        let read = {
            let mut link = self.link.lock();
            link.set_caps(self.caps);
            link::read(&mut link, now, &mut self.unread)
        };
        let took = self.unread.rest().len() < before;
        let heard_before = self.heard;
        self.heard |= took;
        match read {
            Ok(Read::More) => {
                self.nothing_whole_is_left();
                Step::More
            }
            Err(refused) => {
                if refused == Refused::NotThisWire {
                    assert!(
                        !heard_before && !took,
                        "another framing is a session's first bytes only"
                    );
                }
                self.link_closed = matches!(refused, Refused::Link(_));
                self.close(route::refused_end(phase, self.connector, refused))
            }
            Ok(Read::Message(message, charge, owed)) => {
                let command = Command::from_wire(u32::from(message.command.get()))
                    .expect("the link layer admits only the table's commands");
                let reply = message.reply;
                let id = message.id.get();
                let bytes = u64::try_from(message.payload.len()).unwrap_or(u64::MAX);
                assert_eq!(
                    u64::from(charge.declared().get()),
                    bytes,
                    "a delivered message is what it declared"
                );
                if let Err(end) = self.take(phase, command, message, owed) {
                    return self.close(end);
                }
                let since = self.bench.now();
                let control: Arc<dyn Control> = Arc::clone(&self.bench) as Arc<dyn Control>;
                self.held = Some(Held {
                    command,
                    reply,
                    bytes,
                    _taken: Taken::lease(
                        permit,
                        charge,
                        Arc::clone(&self.link),
                        control,
                        command,
                        since,
                    ),
                });
                Step::Delivered {
                    command,
                    id,
                    reply,
                    bytes,
                }
            }
        }
    }

    /// What the session does with one whole message, up to the owner it
    /// would go to.
    fn take(
        &mut self,
        phase: Phase,
        command: Command,
        message: Message,
        owed: Option<Owed>,
    ) -> Result<(), DialEnd> {
        if let Stage::Opening(_) = self.stage {
            if !route::opens(phase, command, message.reply) {
                return Err(route::form_end(phase, self.connector));
            }
            match phase {
                Phase::Accepted => {
                    handshake::check_request(&message.payload, self.network_id, self.connector)?;
                }
                Phase::Dialing => {
                    handshake::check_response(&message.payload, self.network_id, self.connector)?;
                }
            }
            self.link.lock().receiver.establish();
            self.stage = Stage::Open;
            self.unanswered.extend(owed.map(Unanswered::Own));
            return Ok(());
        }
        let route = match route::route(command, message, owed, &self.handle) {
            Ok(route) => route,
            Err(Unrouted::Payload) => return Err(handshake::form_failure()),
            Err(Unrouted::OffTable) => {
                panic!("the link layer admitted {command:?} where the table has no place for it")
            }
        };
        match route {
            Route::TimedSyncRequest(owed, payload) => {
                self.unanswered.push(Unanswered::Own(owed));
                TimedSyncRequest::load(&payload)
                    .map(drop)
                    .map_err(|_| handshake::form_failure())
            }
            Route::TimedSyncReply(id, payload) => {
                assert_eq!(
                    self.sync_asked.take(),
                    Some(id),
                    "a timed-sync reply is delivered only for the request awaited"
                );
                TimedSyncResponse::load(&payload)
                    .map(drop)
                    .map_err(|_| handshake::form_failure())
            }
            route @ (Route::Fluff(_)
            | Route::Stem(_)
            | Route::Complement(..)
            | Route::Refill(..)
            | Route::Sync(_)) => {
                self.unanswered.push(Unanswered::Routed(route));
                Ok(())
            }
        }
    }

    fn close(&mut self, end: DialEnd) -> Step {
        self.stage = Stage::Closed(end);
        Step::Closed(end)
    }

    /// A read that asks for more leaves less than one cell.
    fn nothing_whole_is_left(&self) {
        let rest = self.unread.rest();
        if let Some(header) = rest.first_chunk::<CELL_HEADER_LEN>() {
            let cell = CellHeader::decode(header)
                .map(|header| usize::from(header.length().get()))
                .expect("a header the reader did not refuse decodes");
            assert!(cell > rest.len(), "a whole cell was left unread");
        }
    }

    /// The owner lets the delivered message go: its charge is released
    /// and the session reads again.
    pub fn release(&mut self) {
        self.held = None;
    }

    /// Time passes. A reply past its deadline closes the session; none is
    /// late while a delivered message is held.
    pub fn advance(&mut self, by: Duration) -> Option<DialEnd> {
        let now = {
            let mut now = self.bench.now.lock().expect("the bench's clock");
            *now = now.saturating_add(by);
            *now
        };
        let phase = match self.stage {
            Stage::Closed(_) => return None,
            Stage::Opening(phase) => phase,
            Stage::Open => Phase::Accepted,
        };
        let expired = {
            let mut link = self.link.lock();
            let due = link.receiver.next_deadline().is_some_and(|by| by <= now);
            if due {
                link.receiver.expire(now)
            } else {
                Ok(())
            }
        };
        if let Err(close) = expired {
            self.link_closed = true;
            let end = route::refused_end(phase, self.connector, Refused::Link(close));
            self.close(end);
            return Some(end);
        }
        // What is due leaves first, as the task's timers have it: a message
        // is late only when the far side did not take it.
        self.drain();
        let late = self.link.lock().expire_sends(now, &self.link.send).err()?;
        tracing::debug!(%late, "a send deadline passed");
        let end = handshake::send_stalled();
        self.close(end);
        Some(end)
    }

    /// The far side takes what the session has queued and what is due
    /// behind it, unless it is stalled.
    fn drain(&self) {
        let now = self.bench.now();
        loop {
            let _next = self.link.lock().pump(now, &self.link.send);
            if self.stalled {
                break;
            }
            let mut took = false;
            while let Some(taken) = self.wire.pop_now() {
                self.wire.release(&taken);
                took = true;
            }
            if !took {
                break;
            }
        }
    }

    /// An owner sends `request` on the established session.
    ///
    /// # Errors
    /// As [`SessionHandle::request`]; [`SendRefused::Closed`] before the
    /// handshake is done and after a close.
    pub fn request(&mut self, request: &Request) -> Result<RequestId, SendRefused> {
        // What is due has left before the request is judged, so the room
        // it finds is the room [`Self::has_room`] reported.
        self.drain();
        let sent = match self.stage {
            Stage::Open => self.handle.request(request),
            Stage::Opening(_) | Stage::Closed(_) => Err(SendRefused::Closed),
        };
        self.drain();
        sent
    }

    /// The session sends its own 1002, unless one is unanswered or the
    /// session is not established. The id it went under.
    pub fn timed_sync(&mut self) -> Option<u32> {
        if !matches!(self.stage, Stage::Open) || self.sync_asked.is_some() {
            return None;
        }
        let now = self.bench.now();
        let id = {
            let mut link = self.link.lock();
            let id = link.ask(Command::TimedSync, under::TIMED_SYNC, now).ok()?;
            if link
                .start(
                    now,
                    id,
                    Command::TimedSync,
                    Arc::from([]),
                    under::TIMED_SYNC,
                )
                .is_err()
            {
                link.receiver.withdraw(id);
                link.unmint(id);
                return None;
            }
            id
        };
        self.drain();
        self.sync_asked = Some(id);
        Some(id.get())
    }

    /// The node's tip moved: the session reads under `caps` from the next
    /// cell it parses.
    pub fn set_tip_caps(&mut self, caps: TipCaps) {
        self.caps = caps;
    }

    /// Whether the far side takes no bytes from here on. What the session
    /// sends is then held: a cell in the connector's queue and the rest in
    /// the scheduler, until a deadline closes the session.
    pub fn stall_wire(&mut self, stalled: bool) {
        self.stalled = stalled;
        self.drain();
    }

    /// What the session's receive side holds charged.
    #[must_use]
    pub fn charged(&self) -> Charged {
        self.link.lock().receiver.charged()
    }

    /// The delivered message that is held: whether it is a reply, and its
    /// bytes.
    #[must_use]
    pub fn held(&self) -> Option<(Command, bool, u64)> {
        self.held
            .as_ref()
            .map(|held| (held.command, held.reply, held.bytes))
    }

    /// The end the session closed with.
    #[must_use]
    pub const fn closed(&self) -> Option<DialEnd> {
        match self.stage {
            Stage::Closed(end) => Some(end),
            Stage::Opening(_) | Stage::Open => None,
        }
    }

    /// Whether the session closed by the link layer's own close: a cell or
    /// a message it refuses, or a deadline. The receive side then holds
    /// nothing but what an owner still holds.
    #[must_use]
    pub const fn link_closed(&self) -> bool {
        self.link_closed
    }

    /// Whether the handshake is done and the session is open.
    #[must_use]
    pub const fn is_established(&self) -> bool {
        matches!(self.stage, Stage::Open)
    }

    /// Whether another request of `command` has room on the session.
    #[must_use]
    pub fn has_room(&self, command: Command) -> bool {
        self.drain();
        self.handle.has_room(command)
    }

    /// The payload bytes the session's scheduler holds; the most they
    /// could be by the caps its messages were taken under; and the send
    /// bound under the caps in force (`WSZ-7`). Each is at most the next.
    #[must_use]
    pub fn send_bytes(&self) -> (u64, u64, u64) {
        let link = self.link.lock();
        let (held, under) = link.send_bytes();
        (
            u64::try_from(held).unwrap_or(u64::MAX),
            under,
            link.send_bound(),
        )
    }

    /// The first deadline of the session's link, as time since the probe
    /// opened counts it.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Duration> {
        self.link.lock().receiver.next_deadline()
    }
}
