// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One session's reader with no task around it (feature `harness`): the
//! bytes a peer sent go in, and what the session makes of them comes out,
//! one step at a time and with no runtime.
//!
//! The probe owns the same link state the session's task drives and calls
//! the same handlers (`SESSION_OWNER_ROUND.md` §7): it reads through the
//! session's reader, takes the session's own decisions (`route`: what
//! opens a session, the dispatch table, the end a refusal carries), sends
//! requests in the session's own places and holds a delivered message
//! under a real [`Taken`]. What it leaves out is what a task does with a
//! message once it is routed: no owner hears of it, no reply is written,
//! no nonce is taken. So it answers one question, for bytes from anyone:
//! what does the reader deliver, and how does the session close?
//!
//! The session's fuzz target drives it
//! (`fuzz/fuzz_targets/fuzz_session_reader.rs`).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use shekyl_capped_stream::{ByteQueue, StreamEnds};
use shekyl_levin::{
    GetTxpoolComplement, PortableMap, RequestBodies, RequestBundleBodies, RequestCompactMissingTx,
    RequestHeaders, TimedSyncRequest, TimedSyncResponse, TipCaps,
};
use shekyl_link::{CellHeader, Charge, Charged, Message, Place, CELL_HEADER_LEN};
use shekyl_transport_layer::{CloseCause, ConnectorId, DialEnd, SocketId};

use crate::door::{Door, Hand};
use crate::handshake;
use crate::link::{self, request_of, under, LinkState, Owed, Read, Refused, Under, Unread};
use crate::owners::Taken;
use crate::place::within_cap;
use crate::route::{self, Phase, Route, Unrouted};
use crate::Command;

/// What the probe's tokens reach: a clock the probe moves, and what they
/// posted, which the probe serves as the task would.
#[derive(Debug)]
struct Bench {
    id: SocketId,
    now: Mutex<Duration>,
    closed: Mutex<Option<CloseCause>>,
    posted: Mutex<Vec<Hand>>,
}

impl Bench {
    fn now(&self) -> Duration {
        *self.now.lock().expect("the bench's clock")
    }
}

impl Door for Bench {
    fn id(&self) -> SocketId {
        self.id
    }

    fn hand(&self, hand: Hand) {
        self.posted.lock().expect("the bench's inbox").push(hand);
    }

    fn dropped(&self) {
        self.closed
            .lock()
            .expect("the bench's close")
            .get_or_insert(CloseCause::new(
                shekyl_transport_layer::CloseKind::LocalClose,
            ));
    }

    fn now(&self) -> Duration {
        Self::now(self)
    }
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

/// A request an owner sends, as the probe takes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// 2009.
    CompactMissingTx(RequestCompactMissingTx),
    /// 2010.
    TxpoolComplement(GetTxpoolComplement),
    /// 2011.
    Headers(RequestHeaders),
    /// 2013, and the most bytes its answer may be.
    Bodies {
        /// The request.
        request: RequestBodies,
        /// The longest answer it can have.
        answer_cap: u64,
    },
    /// 2016, and the most bytes its answer may be.
    BundleBodies {
        /// The request.
        request: RequestBundleBodies,
        /// The longest answer it can have.
        answer_cap: u64,
    },
}

impl Request {
    /// The command it is sent as.
    #[must_use]
    pub const fn command(&self) -> Command {
        match self {
            Self::CompactMissingTx(_) => Command::RequestCompactMissingTx,
            Self::TxpoolComplement(_) => Command::GetTxpoolComplement,
            Self::Headers(_) => Command::RequestHeaders,
            Self::Bodies { .. } => Command::RequestBodies,
            Self::BundleBodies { .. } => Command::RequestBundleBodies,
        }
    }

    /// Its payload, and what its answer is entitled to.
    fn encode(&self) -> Option<(Arc<[u8]>, Under)> {
        let (payload, answer) = match self {
            Self::CompactMissingTx(m) => (m.store(), under::NEW_COMPACT_BLOCK),
            Self::TxpoolComplement(m) => (m.store(), under::RESPONSE_TXPOOL_COMPLEMENT),
            Self::Headers(m) => (m.store(), under::RESPONSE_HEADERS),
            Self::Bodies {
                request,
                answer_cap,
            } => (request.store(), Under::Bound(*answer_cap)),
            Self::BundleBodies {
                request,
                answer_cap,
            } => (request.store(), Under::Bound(*answer_cap)),
        };
        Some((within_cap(self.command(), payload.ok()?).ok()?, answer))
    }
}

/// One session's reader, driven by hand.
pub struct Probe {
    /// The session's link state; a request is keyed by its own command,
    /// so its place goes back to that command's places.
    link: LinkState<Command>,
    /// The places of the commands this node starts, the session's own
    /// and every owner's, held here.
    places: BTreeMap<Command, Vec<Place>>,
    bench: Arc<Bench>,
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
    held: Option<Held>,
    /// The probe's own 1002 while its reply is awaited.
    sync_asked: bool,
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
    Routed(#[expect(dead_code, reason = "held for the place it keeps")] Route<Command>),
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
    fn open(network_id: [u8; 16], caps: TipCaps, connector: ConnectorId, phase: Phase) -> Self {
        let now = Duration::from_secs(1);
        let id = SocketId::from_ffi(1).expect("one is an id");
        let bench = Arc::new(Bench {
            id,
            now: Mutex::new(now),
            closed: Mutex::new(None),
            posted: Mutex::new(Vec::new()),
        });
        let ends = StreamEnds::open(link::CONNECTOR_QUEUE);
        let wire = ends.writer_queue.clone();
        let (link, places) = LinkState::open(caps, now, &ends.session.send_half());
        Self {
            link,
            places,
            bench,
            wire,
            _ends: ends,
            stalled: false,
            unread: Unread::default(),
            stage: Stage::Opening(phase),
            connector,
            network_id,
            caps,
            held: None,
            sync_asked: false,
            heard: false,
            link_closed: false,
            unanswered: Vec::new(),
        }
    }

    /// A session this node accepted, on `network_id`, under the tip caps
    /// `caps`: it waits for the peer's 1001.
    #[must_use]
    pub fn accepted(network_id: [u8; 16], caps: TipCaps) -> Self {
        Self::open(network_id, caps, ConnectorId::Tor, Phase::Accepted)
    }

    /// A session this node dialed: its 1001 is sent, under the id this
    /// returns, and it waits for the reply.
    ///
    /// # Panics
    /// A new session did not send its handshake.
    #[must_use]
    pub fn dialed(network_id: [u8; 16], caps: TipCaps) -> (Self, u32) {
        let mut probe = Self::open(network_id, caps, ConnectorId::Tor, Phase::Dialing);
        let id = probe
            .ask(Command::Handshake, Arc::from([]), under::HANDSHAKE)
            .expect("a new session sends its handshake");
        (probe, id)
    }

    /// Send a request of `command` in one of its places, keyed by the
    /// command, and pump: the id it went under.
    fn ask(&mut self, command: Command, payload: Arc<[u8]>, answer: Under) -> Option<u32> {
        let place = self.places.get_mut(&command)?.pop()?;
        let now = self.bench.now();
        let id = match self
            .link
            .request(now, place, request_of(command), payload, answer, command)
        {
            Ok(id) => id,
            Err((untaken, place)) => {
                let _ended_with_session = place;
                tracing::debug!(?untaken, "a probe request was not taken; closing");
                self.close(DialEnd::local_close_after_channel());
                return None;
            }
        };
        self.drain();
        Some(id.get())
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
    /// table has no place for.
    pub fn read(&mut self) -> Step {
        let phase = match self.stage {
            Stage::Closed(end) => return Step::Closed(end),
            Stage::Opening(phase) => phase,
            Stage::Open => Phase::Accepted,
        };
        if self.held.is_some() {
            return Step::Held;
        }
        let now = self.bench.now();
        let before = self.unread.rest().len();
        self.link.set_caps(self.caps);
        let read = link::read(&mut self.link, now, &mut self.unread);
        let took = self.unread.rest().len() < before;
        let heard_before = self.heard;
        self.heard |= took;
        let (message, charge, delivered) = match read {
            Ok(Read::More) => {
                self.nothing_whole_is_left();
                return Step::More;
            }
            Err(refused) => {
                if refused == Refused::NotThisWire {
                    assert!(
                        !heard_before && !took,
                        "another framing is a session's first bytes only"
                    );
                }
                self.link_closed = matches!(refused, Refused::Link(_));
                return self.close(route::refused_end(phase, self.connector, refused));
            }
            Ok(Read::Message(message, charge, owed)) => (message, charge, Delivered::Started(owed)),
            Ok(Read::Answer {
                message,
                charge,
                key,
                place,
            }) => (message, charge, Delivered::Answer(key, place)),
        };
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
        let taken = match delivered {
            Delivered::Started(owed) => self.take(phase, command, message, owed),
            Delivered::Answer(key, place) => self.answered(phase, command, &message, key, place),
        };
        if let Err(end) = taken {
            return self.close(end);
        }
        self.held = Some(Held {
            command,
            reply,
            bytes,
            _taken: self.lease(charge),
        });
        Step::Delivered {
            command,
            id,
            reply,
            bytes,
        }
    }

    /// The lease on a delivered message: the link's deadlines stop until
    /// it ends.
    fn lease(&mut self, charge: Charge) -> Taken {
        self.link.receiver.pause(self.bench.now());
        let door: Arc<dyn Door> = Arc::clone(&self.bench) as Arc<dyn Door>;
        Taken::lease(charge, door)
    }

    /// What the session does with one whole message the peer started, up
    /// to the owner it would go to.
    fn take(
        &mut self,
        phase: Phase,
        command: Command,
        message: Message,
        owed: Option<Owed>,
    ) -> Result<(), DialEnd> {
        if let Stage::Opening(_) = self.stage {
            if phase == Phase::Dialing || !route::opens(phase, command, message.reply) {
                return Err(route::form_end(phase, self.connector));
            }
            handshake::check_request(&message.payload, self.network_id, self.connector)?;
            self.establish();
            self.unanswered.extend(owed.map(Unanswered::Own));
            return Ok(());
        }
        let door: Arc<dyn Door> = Arc::clone(&self.bench) as Arc<dyn Door>;
        let route = match route::route(command, message, owed, &door) {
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
            route @ (Route::Fluff(_) | Route::Stem(_) | Route::Complement(..) | Route::Sync(_)) => {
                self.unanswered.push(Unanswered::Routed(route));
                Ok(())
            }
        }
    }

    /// A reply to a request the probe sent, keyed by its command: the
    /// place goes back to that command's places.
    fn answered(
        &mut self,
        phase: Phase,
        command: Command,
        message: &Message,
        key: Command,
        place: Place,
    ) -> Result<(), DialEnd> {
        self.places.entry(key).or_default().push(place);
        match (self.stage, key) {
            (Stage::Opening(Phase::Dialing), Command::Handshake) => {
                handshake::check_response(&message.payload, self.network_id, self.connector)?;
                self.establish();
                Ok(())
            }
            (Stage::Opening(_), _) => Err(route::form_end(phase, self.connector)),
            (_, Command::TimedSync) => {
                self.sync_asked = false;
                TimedSyncResponse::load(&message.payload)
                    .map(drop)
                    .map_err(|_| handshake::form_failure())
            }
            (_, Command::Handshake) => Err(handshake::form_failure()),
            // An owner decodes its own replies.
            (_, _) => {
                let _ = command;
                Ok(())
            }
        }
    }

    fn establish(&mut self) {
        self.link.receiver.establish();
        self.stage = Stage::Open;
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

    /// The owner lets the delivered message go: its charge is released,
    /// the lease's end is served as the task serves it, and the session
    /// reads again.
    pub fn release(&mut self) {
        self.held = None;
        self.serve();
    }

    /// Serve what the probe's tokens posted: a lease's end resumes the
    /// link's deadlines from its instant.
    fn serve(&mut self) {
        let posted = std::mem::take(&mut *self.bench.posted.lock().expect("the bench's inbox"));
        for hand in posted {
            if let Hand::LeaseEnd { at } = hand {
                self.link.receiver.resume(at);
            }
        }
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
        // What is due leaves first, as the task's timers have it: a
        // request's reply deadline starts when it has left, and a message
        // is late only when the far side did not take it.
        self.drain();
        let due = self
            .link
            .receiver
            .next_deadline()
            .is_some_and(|by| by <= now);
        if due {
            if let Err(close) = self.link.receiver.expire(now) {
                self.link_closed = true;
                let end = route::refused_end(phase, self.connector, Refused::Link(close));
                self.close(end);
                return Some(end);
            }
        }
        let late = self.link.expire_sends(now).err()?;
        tracing::debug!(%late, "a send deadline passed");
        let end = handshake::send_stalled();
        self.close(end);
        Some(end)
    }

    /// The far side takes what the session has queued and what is due
    /// behind it, unless it is stalled.
    fn drain(&mut self) {
        let now = self.bench.now();
        loop {
            let _next = self.link.pump(now);
            if self.stalled {
                break;
            }
            let mut took = false;
            while let Some(taken) = self.wire.pop_now() {
                self.wire.release(taken);
                took = true;
            }
            if !took {
                break;
            }
        }
    }

    /// An owner sends `request` on the established session, in one of the
    /// command's places: the id it went under. `None` before the handshake
    /// is done, after a close, when the request does not encode within its
    /// cap, and when every place of the command is out
    /// ([`Self::has_room`]).
    pub fn request(&mut self, request: &Request) -> Option<u32> {
        if !matches!(self.stage, Stage::Open) {
            return None;
        }
        let (payload, answer) = request.encode()?;
        self.ask(request.command(), payload, answer)
    }

    /// The session sends its own 1002, unless one is unanswered or the
    /// session is not established. The id it went under.
    pub fn timed_sync(&mut self) -> Option<u32> {
        if !matches!(self.stage, Stage::Open) || self.sync_asked {
            return None;
        }
        let id = self.ask(Command::TimedSync, Arc::from([]), under::TIMED_SYNC)?;
        self.sync_asked = true;
        Some(id)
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
        self.link.receiver.charged()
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

    /// Whether a place of `command` is free on the session: a request of
    /// it would be sent.
    #[must_use]
    pub fn has_room(&self, command: Command) -> bool {
        matches!(self.stage, Stage::Open)
            && self
                .places
                .get(&command)
                .is_some_and(|places| !places.is_empty())
    }

    /// The payload bytes the session's scheduler holds; the most they
    /// could be by the caps its messages were taken under; and the send
    /// bound under the caps in force (`WSZ-7`). Each is at most the next.
    #[must_use]
    pub fn send_bytes(&self) -> (u64, u64, u64) {
        let (held, under) = self.link.send_bytes();
        (
            u64::try_from(held).unwrap_or(u64::MAX),
            under,
            self.link.send_bound(),
        )
    }

    /// The first deadline of the session's link, as time since the probe
    /// opened counts it.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Duration> {
        self.link.receiver.next_deadline()
    }

    /// Whether a request the peer made was answered by nobody yet and
    /// dropped: the probe keeps every one, so a close from a dropped
    /// token is a defect here.
    #[must_use]
    pub fn dropped_a_token(&self) -> bool {
        self.bench
            .closed
            .lock()
            .expect("the bench's close")
            .is_some()
    }
}

/// How a whole message reached the probe.
enum Delivered {
    /// The peer started it; a request comes with its reply's place.
    Started(Option<Owed>),
    /// It answers the probe's request keyed by this command, whose place
    /// it brings back.
    Answer(Command, Place),
}
