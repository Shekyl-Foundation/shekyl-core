// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! An in-memory peer for tests (feature `harness`): a [`Dial`] whose
//! channels are two capped-stream ends with the test on the far side, and
//! the cells a far side writes.
//!
//! The far side reads leniently: it puts the session's cells back together
//! by id and judges nothing, so a test sees exactly what the session
//! wrote. What it writes, the test chooses: [`notice`], [`request`] and
//! [`reply`] cut a message whole, as a node does, under an id of the far
//! side's own counter. The session layer's own tests and the
//! owners' tests drive it; nothing in production reaches it.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use shekyl_capped_stream::{ByteQueue, InboundEnd, QueueHold, Session, StreamEnds};
use shekyl_levin::{
    BasicNodeData, CoreSyncData, GetTxpoolComplement, HandshakeRequest, HandshakeResponse,
    NewTransactions, PeerlistEntry, PortableMap, RequestHeaders, TimedSyncRequest,
    TimedSyncResponse,
};
use shekyl_link::{decode, CellBody, Decoded, Flags, MessageHeader, MessageId, Outgoing};
use shekyl_peer_policy::InboundCeiling;
use shekyl_timing_engine::{Clock, ManualClock, OwnerHandle, Tick};
use shekyl_transport_layer::{
    CloseCause, CloseKind, ConnectorId, DialEnd, DialFailure, Direction, NetworkAddress, OpenError,
    OpenSocket, Reached, Retry, SocketId, Sockets, StreamEnd,
};
use tokio::sync::mpsc;

use crate::dial::{Channel, ConnectFuture, Dial};
use crate::endpoint::Endpoint;
use crate::layer::SessionLayer;
use crate::Command;

/// How long a test waits for anything before it fails.
pub const WAIT: Duration = Duration::from_secs(5);
/// How long a test waits before it says nothing arrived.
pub const SETTLE: Duration = Duration::from_millis(300);

/// Block until `fut` resolves, or fail the test after [`WAIT`].
///
/// # Panics
/// Nothing within [`WAIT`].
pub async fn within<F: std::future::Future>(what: &str, fut: F) -> F::Output {
    tokio::time::timeout(WAIT, fut)
        .await
        .unwrap_or_else(|_| panic!("{what}: nothing within {WAIT:?}"))
}

/// One whole message the session wrote, as the far side read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Heard {
    /// Its command.
    pub command: Command,
    /// Its id: the session's own for a notice or a request, and the far
    /// side's request's for a reply.
    pub id: u32,
    /// Whether it answers a request the far side sent.
    pub reply: bool,
    /// Its payload.
    pub payload: Vec<u8>,
}

/// The session's cells, put back together by id. Nothing is judged: no
/// cap, no table, no deadline.
#[derive(Default)]
pub struct Reassembly {
    bytes: Vec<u8>,
    open: BTreeMap<(u32, bool), (MessageHeader, Vec<u8>)>,
    /// Dummy cells read, by the whole cell's length.
    dummies: Vec<usize>,
}

impl Reassembly {
    /// More of the stream.
    pub fn feed(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
    }

    /// The next whole message in what was fed, if one is there.
    ///
    /// # Panics
    /// What was fed is not what a session writes ([`Self::try_next`]).
    fn next(&mut self) -> Option<Heard> {
        self.try_next()
            .unwrap_or_else(|why| panic!("the session wrote what a reader refuses: {why}"))
    }

    /// The next whole message in what was fed, or `None` when what is left
    /// is the start of a cell.
    ///
    /// # Errors
    /// What was fed is not what a session writes: a cell a reader refuses,
    /// a message opened twice or continued unopened, a message that is not
    /// its declared length, or a command outside the set. The text says
    /// which.
    pub fn try_next(&mut self) -> Result<Option<Heard>, String> {
        loop {
            let (consumed, done) = match decode(&self.bytes) {
                Ok(Decoded::Incomplete) => return Ok(None),
                Err(refusal) => return Err(format!("a cell a reader refuses: {refusal}")),
                Ok(Decoded::Cell { cell, rest }) => {
                    let consumed = self.bytes.len().saturating_sub(rest.len());
                    let header = cell.header();
                    let key = (header.id().get(), header.flags().contains(Flags::REPLY));
                    let last = header.flags().contains(Flags::LAST);
                    match cell.body() {
                        CellBody::Dummy => {
                            self.dummies.push(consumed);
                        }
                        CellBody::Opening { message, payload } => {
                            if self.open.insert(key, (message, payload.to_vec())).is_some() {
                                return Err(format!("{key:?} opened twice"));
                            }
                        }
                        CellBody::Continuing { payload } => {
                            self.open
                                .get_mut(&key)
                                .ok_or_else(|| format!("{key:?} continued unopened"))?
                                .1
                                .extend_from_slice(payload);
                        }
                    }
                    (consumed, last.then_some(key))
                }
            };
            self.bytes.drain(..consumed);
            if let Some(key) = done {
                let (message, mut payload) = self
                    .open
                    .remove(&key)
                    .ok_or_else(|| format!("{key:?} ended unopened"))?;
                // A last cell is padded to the send length: what is past
                // the declared length is not the message's.
                if let Ok(declared) = usize::try_from(message.declared.get()) {
                    payload.truncate(declared);
                }
                if usize::try_from(message.declared.get()).ok() != Some(payload.len()) {
                    return Err(format!("{key:?} is not its declared length"));
                }
                let command = Command::from_wire(u32::from(message.command.get()))
                    .ok_or_else(|| format!("{key:?} has a command outside the set"))?;
                return Ok(Some(Heard {
                    command,
                    id: key.0,
                    reply: key.1,
                    payload,
                }));
            }
        }
    }
}

/// The far side of one channel: inject bytes toward the session, read
/// what the session wrote.
pub struct Wire {
    /// The admission the channel runs under.
    pub id: SocketId,
    inject: Option<InboundEnd>,
    out: mpsc::UnboundedReceiver<Vec<u8>>,
    hold: Option<QueueHold>,
    writer: Option<JoinHandle<()>>,
    /// How many more pieces the far side takes; `None` for all of them
    /// ([`Self::stall`], [`Self::let_through`]).
    credits: Arc<(Mutex<Option<usize>>, Condvar)>,
    /// The session's queue, as its writer holds it.
    queue: ByteQueue,
    reader: Reassembly,
    /// Each piece the session queued, by its length, in order: one push of
    /// the session is one entry.
    pushes: Vec<usize>,
}

impl Wire {
    /// The length of each piece the session has queued and the far side
    /// has read so far, in order. One message sent whole is one piece, and
    /// so is one window of the relay's carrier.
    #[must_use]
    pub fn pushes(&self) -> &[usize] {
        &self.pushes
    }

    /// The whole length of each dummy cell read so far, in order.
    #[must_use]
    pub fn dummies(&self) -> &[usize] {
        &self.reader.dummies
    }

    /// The commands of the messages the session has opened and not yet
    /// finished, as read so far: a message sent one window at a time shows
    /// here between its first window and its last.
    ///
    /// # Panics
    /// The session opened a message of a command outside the set.
    #[must_use]
    pub fn unfinished(&self) -> Vec<Command> {
        self.reader
            .open
            .values()
            .map(|(message, _)| {
                Command::from_wire(u32::from(message.command.get()))
                    .expect("the session writes a command of the set")
            })
            .collect()
    }

    /// Build both ends. With `drain`, a writer thread drains the session's
    /// queue to the wire, one push per piece; without it the queue fills.
    #[must_use]
    pub fn open(id: SocketId, drain: bool) -> (Self, Session) {
        let ends = StreamEnds::open(crate::CONNECTOR_QUEUE);
        let (tx, out) = mpsc::unbounded_channel();
        let credits = Arc::new((Mutex::new(None), Condvar::new()));
        let writer = drain.then(|| {
            let queue: ByteQueue = ends.writer_queue.clone();
            let credits = Arc::clone(&credits);
            thread::spawn(move || {
                let flowing = || {
                    let (credits, moved) = &*credits;
                    let held = credits.lock().expect("the stall");
                    let mut left = moved
                        .wait_while(held, |left| *left == Some(0))
                        .expect("the stall");
                    if let Some(left) = left.as_mut() {
                        *left -= 1;
                    }
                };
                while let Ok(taken) = queue.pop_blocking() {
                    // A stalled far side holds the piece it was given: the
                    // writer is in the middle of its write, and the queue's
                    // room is not given back.
                    flowing();
                    let bytes = taken.bytes.clone();
                    queue.release(taken);
                    if let Err(_test_gone) = tx.send(bytes) {}
                }
            })
        });
        (
            Self {
                id,
                inject: Some(ends.inbound),
                out,
                hold: Some(ends.hold),
                writer,
                credits,
                queue: ends.writer_queue.clone(),
                reader: Reassembly::default(),
                pushes: Vec::new(),
            },
            ends.session,
        )
    }

    /// Whether the far side takes no bytes from here on. While it does
    /// not, the piece the writer holds stays in the session's queue and
    /// everything behind it stays in the session's scheduler.
    ///
    /// # Panics
    /// The writer thread panicked.
    pub fn stall(&self, stalled: bool) {
        let (left, moved) = &*self.credits;
        *left.lock().expect("the stall") = stalled.then_some(0);
        moved.notify_all();
    }

    /// A stalled far side takes `pieces` more, then none: a link slower
    /// than the session's pace, a piece at a time.
    ///
    /// # Panics
    /// The writer thread panicked.
    pub fn let_through(&self, pieces: usize) {
        let (left, moved) = &*self.credits;
        let mut left = left.lock().expect("the stall");
        *left = Some(left.unwrap_or(0) + pieces);
        drop(left);
        moved.notify_all();
    }

    /// The far side's writer waits, or no longer waits, on this node's own
    /// upload limiter, as a connector's writer says it does.
    pub fn limit(&self, limited: bool) {
        self.queue.set_limited(limited);
    }

    /// Every whole message in what the session has written so far,
    /// without waiting.
    ///
    /// # Panics
    /// The session wrote a cell a reader refuses.
    pub fn read_now(&mut self) -> Vec<Heard> {
        while let Ok(bytes) = self.out.try_recv() {
            self.pushes.push(bytes.len());
            self.reader.feed(&bytes);
        }
        let mut heard = Vec::new();
        while let Some(message) = self.reader.next() {
            heard.push(message);
        }
        heard
    }

    /// Push raw bytes toward the session, as a connector's reader would.
    ///
    /// # Panics
    /// The inbound end was closed, or the session stopped reading.
    pub async fn inject(&self, bytes: Vec<u8>) {
        let end = self.inject.as_ref().expect("the inbound end is still open");
        end.send(bytes).await.expect("the session still reads");
    }

    /// [`Self::inject`] from a thread that is not a task.
    ///
    /// # Panics
    /// The inbound end was closed, or the session stopped reading.
    pub fn inject_blocking(&self, bytes: Vec<u8>) {
        let end = self.inject.as_ref().expect("the inbound end is still open");
        end.blocking_send(bytes).expect("the session still reads");
    }

    /// Close the inbound end without storing an end: the peer closed.
    pub fn peer_closes(&mut self) {
        drop(self.inject.take());
    }

    /// Close the outbound queue with `end`'s cause, as a connector whose
    /// write failed does before it seals the inbound end. The session's
    /// next send is refused; its reader is still open.
    pub fn writer_fails(&self, end: DialEnd) {
        if let Some(hold) = self.hold.as_ref() {
            hold.close_with(end.cause());
        }
    }

    /// Close the inbound end with `end` stored: the connector saw it.
    pub fn connector_ends(&mut self, end: DialEnd) {
        if let Some(inbound) = self.inject.take() {
            inbound.close(end);
            drop(inbound);
        }
    }

    /// The next whole message the session wrote.
    ///
    /// # Panics
    /// The session wrote a cell a reader refuses, closed its queue first,
    /// or wrote nothing within [`WAIT`].
    pub async fn read(&mut self) -> Heard {
        loop {
            if let Some(heard) = self.reader.next() {
                return heard;
            }
            let bytes = within("a message from the session", self.out.recv())
                .await
                .expect("the session's queue closed before the message");
            self.pushes.push(bytes.len());
            self.reader.feed(&bytes);
        }
    }

    /// [`Self::read`] from a thread that is not a task.
    ///
    /// # Panics
    /// As [`Self::read`].
    pub fn read_blocking(&mut self) -> Heard {
        loop {
            if let Some(heard) = self.reader.next() {
                return heard;
            }
            let bytes = self
                .out
                .blocking_recv()
                .expect("the session's queue closed before the message");
            self.pushes.push(bytes.len());
            self.reader.feed(&bytes);
        }
    }

    /// Read whatever the session has queued by now, after [`SETTLE`], and
    /// return the whole messages in it. For a test that counts windows, or
    /// that expects dummies and no message.
    pub async fn read_settled(&mut self) -> Vec<Heard> {
        tokio::time::sleep(SETTLE).await;
        while let Ok(bytes) = self.out.try_recv() {
            self.pushes.push(bytes.len());
            self.reader.feed(&bytes);
        }
        std::iter::from_fn(|| self.reader.next()).collect()
    }

    /// `true` once the session's queue closed with nothing more to read.
    pub async fn drained(&mut self) -> bool {
        within("the session's queue to close", self.out.recv())
            .await
            .is_none()
    }

    /// Whether anything is waiting to be read, after [`SETTLE`].
    pub async fn is_quiet(&mut self) -> bool {
        tokio::time::sleep(SETTLE).await;
        self.out.try_recv().is_err()
    }
}

impl Drop for Wire {
    fn drop(&mut self) {
        drop(self.inject.take());
        drop(self.hold.take());
        self.stall(false);
        if let Some(writer) = self.writer.take() {
            writer.join().expect("harness writer");
        }
    }
}

/// How the loopback answers the next dial.
pub enum Answer {
    /// Admit and build a channel; the wire goes to the test.
    Connect,
    /// Refuse with this end before any I/O.
    Refuse(DialEnd),
}

/// The connectors: admission through the shared table, channels built in
/// memory. Each connected dial's far side arrives on the receiver
/// [`Self::new`] returns.
pub struct Loopback {
    sockets: Sockets,
    ceiling: InboundCeiling,
    answers: Mutex<VecDeque<Answer>>,
    dialed: mpsc::UnboundedSender<Wire>,
}

impl Loopback {
    /// Build the loopback over `sockets`. A dial with no queued answer
    /// connects.
    #[must_use]
    pub fn new(
        sockets: Sockets,
        ceiling: InboundCeiling,
    ) -> (Arc<Self>, mpsc::UnboundedReceiver<Wire>) {
        let (dialed, wires) = mpsc::unbounded_channel();
        (
            Arc::new(Self {
                sockets,
                ceiling,
                answers: Mutex::new(VecDeque::new()),
                dialed,
            }),
            wires,
        )
    }

    /// Queue how the next dial is answered.
    pub fn answer_next(&self, answer: Answer) {
        self.answers.lock().expect("answers").push_back(answer);
    }

    /// Admit an inbound connection from `endpoint` and build its channel:
    /// the far side for the test, the channel for the layer to adopt.
    ///
    /// # Panics
    /// The admission table refused it.
    #[must_use]
    pub fn accept(&self, endpoint: Endpoint, drain: bool) -> (Wire, Channel) {
        let open = admit(&self.sockets, &endpoint, Tick::new(0), self.ceiling).expect("admitted");
        let (wire, session) = Wire::open(open.id(), drain);
        (
            wire,
            Channel {
                open,
                session,
                endpoint,
                gap: None,
            },
        )
    }
}

impl Dial for Loopback {
    fn connect_async(&self, endpoint: &Endpoint) -> ConnectFuture {
        let endpoint = *endpoint;
        let answer = self
            .answers
            .lock()
            .expect("answers")
            .pop_front()
            .unwrap_or(Answer::Connect);
        let result = match answer {
            Answer::Refuse(end) => Err(end),
            Answer::Connect => {
                let now = Tick::new(0);
                match admit(&self.sockets, &endpoint, now, self.ceiling) {
                    Err(cause) => Err(DialEnd::new(
                        DialFailure::local(Retry::Again, Reached::NoStream),
                        cause,
                    )),
                    Ok(open) => {
                        let (wire, session) = Wire::open(open.id(), true);
                        if let Err(_test_gone) = self.dialed.send(wire) {}
                        Ok(Channel {
                            open,
                            session,
                            endpoint,
                            gap: None,
                        })
                    }
                }
            }
        };
        Box::pin(async move { result })
    }

    fn stamp_stream_end(&self, _connector: ConnectorId, end: StreamEnd) -> DialFailure {
        match end {
            StreamEnd::PeerClosed => DialFailure::uncertain(Retry::Again, Reached::StreamOpened),
            StreamEnd::IoError => DialFailure::local(Retry::Again, Reached::StreamOpened),
        }
    }
}

/// Moves a hand clock to the instant the next paced cell is due, for as
/// long as it lives.
///
/// A session paces its cells on the engine's clock. On a clock a test
/// moves by hand, only a message's first cell would leave: the next is due
/// an interval later, and that instant never comes. A rig whose sessions
/// exchange more than one cell starts a driver: whenever a session holds a
/// cell that waits only for its instant, the clock moves to that instant
/// and the engine is woken. The clock moves by what the pace asks and no
/// more, so a deadline the test steps to is still the test's to reach.
///
/// A test that reads the pace itself runs without one, and steps.
pub struct PaceDriver {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl PaceDriver {
    /// How long the driver sleeps between looks.
    const LOOK: Duration = Duration::from_micros(100);

    /// Drive `clock` for `layer`'s sessions. `nudge` is an owner of the
    /// engine that reads the clock: clearing it wakes the engine.
    #[must_use]
    pub fn start(
        layer: SessionLayer<ManualClock>,
        clock: ManualClock,
        nudge: OwnerHandle<ManualClock>,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let thread = thread::spawn(move || {
            while !stopped.load(Ordering::Relaxed) {
                if let Some(due) = layer.next_send_due() {
                    if due > clock.now() {
                        clock.advance_to(due);
                        if nudge.clear().is_err() {
                            return;
                        }
                    }
                }
                thread::sleep(Self::LOOK);
            }
        });
        Self {
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for PaceDriver {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _joined = thread.join();
        }
    }
}

/// The id of a session's first message. A session's ids count up from 1,
/// and on a session this node dialed the first message is its handshake
/// request, so a far side that answers before it reads the request
/// answers this id.
pub const FIRST_ID: u32 = 1;

/// The far side's message ids: one counter for every wire a test opens,
/// which keeps each session's ids distinct and counting up, as a node's
/// are.
static NEXT_ID: AtomicU32 = AtomicU32::new(1);

/// The whole messages in `bytes`, as a far side reading them from its
/// first byte hears them.
///
/// # Panics
///
/// When `bytes` hold a cell a reader refuses.
#[must_use]
pub fn hear(bytes: &[u8]) -> Vec<Heard> {
    let mut reader = Reassembly::default();
    reader.feed(bytes);
    std::iter::from_fn(|| reader.next()).collect()
}

/// The next id of the far side's counter.
#[must_use]
pub fn next_id() -> u32 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

/// A notice of `command` from the far side, whole.
///
/// # Panics
/// The payload is longer than a message declares.
#[must_use]
pub fn notice(command: Command, payload: &[u8]) -> Vec<u8> {
    request(command, payload).1
}

/// A message of `command` the far side starts, whole, and the id it went
/// under: the session's reply to a request carries that id.
///
/// # Panics
/// The payload is longer than a message declares.
#[must_use]
pub fn request(command: Command, payload: &[u8]) -> (u32, Vec<u8>) {
    let id = next_id();
    let cells = cells(id, false, command, payload);
    (id, cells)
}

/// The cells of one whole message, as a peer's scheduler cuts them.
fn cells(id: u32, reply: bool, command: Command, payload: &[u8]) -> Vec<u8> {
    Outgoing::new(MessageId::new(id), reply, command.link(), payload.into())
        .expect("a message")
        .cells()
}

/// The far side's reply of `command` to the session's request `id`, whole.
///
/// # Panics
/// The payload is longer than a message declares.
#[must_use]
pub fn reply(id: u32, command: Command, payload: &[u8]) -> Vec<u8> {
    cells(id, true, command, payload)
}

/// A peer's 1001 request.
///
/// # Panics
/// The payload does not store.
#[must_use]
pub fn handshake_request(network_id: [u8; 16], nonce: [u8; 32], tip: CoreSyncData) -> Vec<u8> {
    let payload = HandshakeRequest {
        node_data: BasicNodeData { network_id },
        payload_data: tip,
        nonce,
    }
    .store()
    .expect("request stores");
    notice(Command::Handshake, &payload)
}

/// A peer's 1001 reply to the session's request `id`.
///
/// # Panics
/// The payload does not store.
#[must_use]
pub fn handshake_response(
    id: u32,
    network_id: [u8; 16],
    list: Vec<PeerlistEntry>,
    tip: CoreSyncData,
) -> Vec<u8> {
    let payload = HandshakeResponse {
        node_data: BasicNodeData { network_id },
        payload_data: tip,
        local_peerlist_new: list,
    }
    .store()
    .expect("response stores");
    reply(id, Command::Handshake, &payload)
}

/// A peer's 1002 request, and the id it went under.
///
/// # Panics
/// The payload does not store.
#[must_use]
pub fn timed_sync_request(tip: CoreSyncData) -> (u32, Vec<u8>) {
    let payload = TimedSyncRequest { payload_data: tip }
        .store()
        .expect("request stores");
    request(Command::TimedSync, &payload)
}

/// A peer's 1002 reply to the session's request `id`.
///
/// # Panics
/// The payload does not store.
#[must_use]
pub fn timed_sync_response(id: u32, list: Vec<PeerlistEntry>, tip: CoreSyncData) -> Vec<u8> {
    let payload = TimedSyncResponse {
        payload_data: tip,
        local_peerlist_new: list,
    }
    .store()
    .expect("response stores");
    reply(id, Command::TimedSync, &payload)
}

/// A peer's 2002 with `count` eight-byte transactions.
///
/// # Panics
/// The payload does not store.
#[must_use]
pub fn new_transactions(count: u8) -> Vec<u8> {
    let payload = NewTransactions {
        txs: (0..count).map(|i| vec![i; 8]).collect(),
        padding: Vec::new(),
    }
    .store()
    .expect("batch stores");
    notice(Command::NewTransactions, &payload)
}

/// A peer's 2010 naming `count` hashes, and the id it went under.
///
/// # Panics
/// The payload does not store.
#[must_use]
pub fn txpool_complement(count: u8) -> (u32, Vec<u8>) {
    let payload = GetTxpoolComplement {
        hashes: (0..count).map(|i| [i; 32]).collect(),
    }
    .store()
    .expect("request stores");
    request(Command::GetTxpoolComplement, &payload)
}

/// A peer's 2011 naming one block, and the id it went under.
///
/// # Panics
/// The payload does not store.
#[must_use]
pub fn request_headers() -> (u32, Vec<u8>) {
    let payload = RequestHeaders {
        block_ids: vec![[3; 32]],
    }
    .store()
    .expect("request stores");
    request(Command::RequestHeaders, &payload)
}

/// Reserve a socket for `endpoint` on `sockets`, as the connector that
/// carries it would: the clearnet listener's accept, a dial, the Tor
/// forward's accept. Refusal is a D12 cause; nothing is reserved then. A
/// harness builds its table with no accept-rate gate
/// ([`Sockets::with_clearnet_gate`]`(None)`), since it admits at a fixed
/// tick where no bucket refills.
pub fn admit(
    sockets: &Sockets,
    endpoint: &Endpoint,
    now: Tick,
    ceiling: InboundCeiling,
) -> Result<OpenSocket, CloseCause> {
    let opened = match endpoint {
        Endpoint::Clearnet {
            ip,
            direction: Direction::Outbound,
            ..
        } => sockets.open_clearnet(*ip),
        Endpoint::Clearnet {
            ip,
            direction: Direction::Inbound,
            ..
        } => sockets.accept_clearnet(*ip, ceiling, now),
        Endpoint::TorInbound => sockets.accept_tor(ceiling),
        Endpoint::Tor { key, port } => sockets.open_tor(&NetworkAddress::Tor {
            host: shekyl_onion_v3::v3_onion_hostname(key),
            port: *port,
        }),
    };
    match opened {
        Ok(open) => Ok(open),
        Err(OpenError::Refused(cause)) => Err(cause),
        Err(OpenError::Exhausted) => Err(CloseCause::new(CloseKind::AdmissionRefused)),
    }
}
