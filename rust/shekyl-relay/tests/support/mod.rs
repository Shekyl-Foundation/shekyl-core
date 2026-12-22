// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The relay owner on live sessions: a session layer over the harness's
//! in-memory peer, the real [`Port`] in its relay seat, a fake pool, and
//! a manual clock behind the timing engine. Tests sit on the far side of
//! the wire, as a peer does.

#![allow(dead_code)]

use std::collections::HashMap;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread;
use std::time::{Duration, Instant};

use shekyl_draw_rng::{RelayRng, SplitMix64};
use shekyl_levin::{
    notify, GetTxpoolComplement, NewTransactions, PeerlistEntry, PortableMap, Received,
    ResponseTxpoolComplement, NOTIFY_GET_TXPOOL_COMPLEMENT, NOTIFY_NEW_TRANSACTIONS,
    NOTIFY_RESPONSE_TXPOOL_COMPLEMENT,
};
use shekyl_p2p_session::harness::{self, Loopback, Wire};
use shekyl_p2p_session::{
    AdvertisedTip, ClaimCarrier, Command, CoreSyncData, DialAim, DialEnd, DialOutcome, Direction,
    Endpoint, Established, Intervals, Owners, Parts, PeerOwner, PerConnector, ProbeArrival,
    ProbeSink, SessionConfig, SessionFacts, SessionLayer, SocketId, SyncInbound, SyncOwner, Taken,
};
use shekyl_peer_policy::InboundCeiling;
use shekyl_relay::owner::{
    start, Admit, Answered, Arrival, PoolDoor, Port, RelayConfig, RelayHandle, RelayParts,
    SessionPool, Started,
};
use shekyl_relay::{ConnectorId, NodeSync, TxId};
use shekyl_timing_engine::{
    Clock, EngineService, Handle, ManualClock, OwnerClass, OwnerHandle, Tick,
};
use shekyl_transport_layer::Sockets;
use tokio::sync::watch;

/// Log lines captured as text, for a `tracing_subscriber` writer.
pub struct Sink(pub Arc<Mutex<Vec<u8>>>);

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("the log").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub const NETWORK: [u8; 16] = [7; 16];
pub const SEND_CAP: usize = 64 * 1024;
pub const CEILING: InboundCeiling = InboundCeiling::Bounded(64);
/// How long a frame, a row or a state the test expects may take to show.
/// A read that waits for something that must come waits this long and
/// returns as soon as it comes, so a loaded host only slows it.
pub const WAIT: Duration = Duration::from_secs(5);
/// Long enough for anything queued to have been written. Only for showing
/// that nothing comes (`quiet`, a drain): a wait for something that must
/// come is [`WAIT`], since a loaded host can take longer than this to write
/// it, and a frame that comes late is then read as a frame that never came.
pub const SETTLE: Duration = Duration::from_millis(150);
/// One look at a wire while waiting on several: short, so each wire is
/// looked at often within [`WAIT`].
const GLANCE: Duration = Duration::from_millis(10);

pub fn tip() -> CoreSyncData {
    CoreSyncData {
        current_height: 10,
        cumulative_difficulty: 100,
        cumulative_difficulty_top64: 0,
        top_id: [1; 32],
    }
}

pub fn inbound_clearnet(last: u8) -> Endpoint {
    Endpoint::Clearnet {
        ip: IpAddr::V4(Ipv4Addr::new(10, 1, 0, last)),
        port: 40_000 + u16::from(last),
        direction: Direction::Inbound,
    }
}

pub fn outbound_clearnet(last: u8) -> Endpoint {
    Endpoint::Clearnet {
        ip: IpAddr::V4(Ipv4Addr::new(10, 2, 0, last)),
        port: 12_000,
        direction: Direction::Outbound,
    }
}

/// A 2002 carrying `blobs` with the given flag.
pub fn new_transactions(blobs: Vec<Vec<u8>>, fluff: bool) -> Vec<u8> {
    let payload = NewTransactions {
        txs: blobs,
        padding: Vec::new(),
        dandelionpp_fluff: fluff,
    }
    .store()
    .expect("a batch stores");
    notify(NOTIFY_NEW_TRANSACTIONS, &payload)
}

/// A 2018 carrying `blobs`, saying whether `more` remain.
pub fn refill_answer(blobs: Vec<Vec<u8>>, more: bool) -> Vec<u8> {
    let payload = ResponseTxpoolComplement { txs: blobs, more }
        .store()
        .expect("an answer stores");
    notify(NOTIFY_RESPONSE_TXPOOL_COMPLEMENT, &payload)
}

/// A 2010 naming `known`.
pub fn txpool_complement(known: Vec<[u8; 32]>) -> Vec<u8> {
    let payload = GetTxpoolComplement { hashes: known }
        .store()
        .expect("a complement request stores");
    notify(Command::GetTxpoolComplement.wire_id(), &payload)
}

/// The id a blob gets in the fake pool: its first byte repeated.
pub fn id_of(blob: &[u8]) -> TxId {
    TxId::from_bytes([blob[0]; 32])
}

pub fn blob(tag: u8) -> Vec<u8> {
    vec![tag; 16]
}

/// Poll `condition` until it holds, or fail after [`WAIT`].
pub fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    let start = Instant::now();
    while !condition() {
        assert!(start.elapsed() < WAIT, "{what}");
        thread::sleep(Duration::from_millis(2));
    }
}

/// What the fake pool was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    Admit(Vec<u8>, Arrival),
    Shown(TxId),
    Complement(Vec<TxId>),
}

/// An offer waiting for its answer: its blob and where the answer goes.
type Deferred = (Vec<u8>, Answered);

/// The pool as the owner sees it, scripted per blob.
pub struct FakePool {
    me: Weak<FakePool>,
    verdicts: Mutex<HashMap<Vec<u8>, Admit>>,
    complement: Mutex<Vec<Vec<u8>>>,
    shown_ids: Mutex<Vec<TxId>>,
    asked: Mutex<Vec<Asked>>,
    /// While closed, an offer blocks: the backpressure test's gate.
    gate: (Mutex<bool>, Condvar),
    /// While `Some`, offers are answered later, as the real pool answers
    /// from its own thread: each waits here until [`FakePool::answer_deferred`].
    deferred: Mutex<Option<Vec<Deferred>>>,
    /// The session doors made and not yet dropped.
    doors_open: std::sync::atomic::AtomicUsize,
}

/// One session's door to the fake pool.
struct FakeSession {
    pool: Arc<FakePool>,
}

impl Drop for FakeSession {
    fn drop(&mut self) {
        self.pool
            .doors_open
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl SessionPool for FakeSession {
    fn offer(&self, blob: Vec<u8>, arrival: Arrival, answered: Answered) {
        let mut deferred = self.pool.deferred.lock().expect("deferred");
        if let Some(waiting) = deferred.as_mut() {
            self.pool.record(Asked::Admit(blob.clone(), arrival));
            waiting.push((blob, answered));
            return;
        }
        drop(deferred);
        answered(self.pool.offer(&blob, arrival));
    }
}

impl FakePool {
    pub fn new() -> Arc<Self> {
        Arc::new_cyclic(|me| Self {
            me: me.clone(),
            verdicts: Mutex::new(HashMap::new()),
            complement: Mutex::new(Vec::new()),
            shown_ids: Mutex::new(Vec::new()),
            asked: Mutex::new(Vec::new()),
            gate: (Mutex::new(true), Condvar::new()),
            deferred: Mutex::new(None),
            doors_open: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    /// How many session doors are open: made and not yet dropped.
    pub fn doors_open(&self) -> usize {
        self.doors_open.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// From now on, offers are answered only at [`Self::answer_deferred`].
    pub fn defer_answers(&self) {
        *self.deferred.lock().expect("deferred") = Some(Vec::new());
    }

    /// Answer every deferred offer, and answer at once from now on.
    pub fn answer_deferred(&self) {
        let waiting = self
            .deferred
            .lock()
            .expect("deferred")
            .take()
            .unwrap_or_default();
        for (blob, answered) in waiting {
            let verdict = self
                .verdicts
                .lock()
                .expect("verdicts")
                .get(&blob)
                .copied()
                .unwrap_or(Admit::Admitted(id_of(&blob)));
            answered(verdict);
        }
    }

    fn offer(&self, blob: &[u8], arrival: Arrival) -> Admit {
        self.record(Asked::Admit(blob.to_vec(), arrival));
        {
            let mut open = self.gate.0.lock().expect("gate");
            while !*open {
                open = self.gate.1.wait(open).expect("gate");
            }
        }
        self.verdicts
            .lock()
            .expect("verdicts")
            .get(blob)
            .copied()
            .unwrap_or(Admit::Admitted(id_of(blob)))
    }

    /// What this node's own 2010 names.
    pub fn set_shown_ids(&self, ids: Vec<TxId>) {
        *self.shown_ids.lock().expect("shown ids") = ids;
    }

    /// What `admit` answers for `blob`. Unscripted blobs are admitted
    /// under [`id_of`].
    pub fn script(&self, blob: &[u8], verdict: Admit) {
        self.verdicts
            .lock()
            .expect("verdicts")
            .insert(blob.to_vec(), verdict);
    }

    pub fn set_complement(&self, txs: Vec<Vec<u8>>) {
        *self.complement.lock().expect("complement") = txs;
    }

    pub fn asked(&self) -> Vec<Asked> {
        self.asked.lock().expect("asked").clone()
    }

    /// Every blob offered, however it arrived.
    pub fn admits(&self) -> Vec<Vec<u8>> {
        self.asked()
            .into_iter()
            .filter_map(|asked| match asked {
                Asked::Admit(blob, _) => Some(blob),
                _ => None,
            })
            .collect()
    }

    /// The blobs offered as a refill.
    pub fn refills(&self) -> Vec<Vec<u8>> {
        self.asked()
            .into_iter()
            .filter_map(|asked| match asked {
                Asked::Admit(blob, Arrival::Refill) => Some(blob),
                _ => None,
            })
            .collect()
    }

    pub fn shown(&self) -> Vec<TxId> {
        self.asked()
            .into_iter()
            .filter_map(|asked| match asked {
                Asked::Shown(tx) => Some(tx),
                _ => None,
            })
            .collect()
    }

    /// Close the gate: an offer blocks until [`Self::open_gate`].
    pub fn close_gate(&self) {
        *self.gate.0.lock().expect("gate") = false;
    }

    pub fn open_gate(&self) {
        *self.gate.0.lock().expect("gate") = true;
        self.gate.1.notify_all();
    }

    fn record(&self, asked: Asked) {
        self.asked.lock().expect("asked").push(asked);
    }
}

impl PoolDoor for FakePool {
    fn session(&self, _id: SocketId) -> Arc<dyn SessionPool> {
        self.doors_open
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Arc::new(FakeSession {
            pool: self.me.upgrade().expect("the pool is alive"),
        })
    }

    fn shown(&self, tx: &TxId) {
        self.record(Asked::Shown(*tx));
    }

    fn complement(&self, known: &[TxId]) -> Vec<Vec<u8>> {
        self.record(Asked::Complement(known.to_vec()));
        self.complement.lock().expect("complement").clone()
    }

    fn shown_ids(&self) -> Vec<TxId> {
        self.shown_ids.lock().expect("shown ids").clone()
    }
}

/// The other owners: a peers owner with nothing to say, and recorders.
#[derive(Default)]
pub struct Others {
    pub told: Mutex<Vec<Told>>,
}

#[derive(Debug)]
pub enum Told {
    Established(SocketId),
    Closed(SocketId, DialEnd),
    Sync(SocketId, Command),
}

impl PeerOwner for Others {
    fn disclosure(&self, _connector: ConnectorId) -> Vec<PeerlistEntry> {
        Vec::new()
    }
    fn list_received(&self, _session: &Established, _list: Vec<PeerlistEntry>) {}
}

impl SyncOwner for Others {
    fn claim(
        &self,
        _session: &Established,
        _sync: CoreSyncData,
        _carrier: ClaimCarrier,
        _taken: Taken,
    ) {
    }
    fn message(&self, session: &Established, message: SyncInbound, taken: Taken) {
        self.told
            .lock()
            .expect("told")
            .push(Told::Sync(session.id(), message.command()));
        drop(taken);
    }
    fn on_established(&self, session: &Established) {
        self.told
            .lock()
            .expect("told")
            .push(Told::Established(session.id()));
    }
    fn on_closed(&self, facts: &SessionFacts, end: DialEnd) {
        self.told
            .lock()
            .expect("told")
            .push(Told::Closed(facts.id, end));
    }
}

impl ProbeSink for Others {
    fn probe_arrived(&self, _arrival: ProbeArrival) {}
}

/// A draw source that returns one word for ever, so a test can state what
/// the owner drew: a deadline drawn from it is the same number whichever
/// draw of the owner's it was. The word must lie under 2^63, where every
/// bounded draw accepts it at the first try.
#[derive(Clone, Copy, Debug)]
pub struct FixedDraw(pub u64);

impl RelayRng for FixedDraw {
    fn next_u64(&mut self) -> u64 {
        self.0
    }
}

/// What the relay owner draws from.
#[derive(Clone, Copy)]
pub enum Draws {
    /// The rig's seeded generator.
    Seeded,
    /// [`FixedDraw`] of this word.
    Fixed(u64),
}

#[derive(Clone, Copy)]
pub struct Build {
    pub noise: bool,
    pub node_sync: NodeSync,
    /// Build the relay with no connector: a node with no network.
    pub offline: bool,
    /// Each channel's send-queue cap. A message larger than this closes
    /// the session it is sent on.
    pub send_cap: usize,
    /// The relay owner's draw source.
    pub draws: Draws,
    /// A node synchronised from its start asks its first session for a
    /// refill: answer it, empty and with nothing more, as a peer with an
    /// empty pool would, so a test that is not about the refill sees none
    /// of it. A refill test sets this `false` and drives it.
    pub answer_start_refill: bool,
}

impl Default for Build {
    fn default() -> Self {
        Self {
            noise: false,
            node_sync: NodeSync::Synchronised,
            offline: false,
            send_cap: SEND_CAP,
            draws: Draws::Seeded,
            answer_start_refill: true,
        }
    }
}

pub struct Rig {
    pub clock: ManualClock,
    pub sockets: Sockets,
    pub layer: SessionLayer<ManualClock>,
    pub pool: Arc<FakePool>,
    pub relay: RelayHandle,
    pub port: Arc<Port>,
    pub node_sync: watch::Sender<NodeSync>,
    pub timing: Handle<ManualClock>,
    pub others: Arc<Others>,
    send_cap: usize,
    /// Outlives the layer, which reads it.
    tip: watch::Sender<AdvertisedTip>,
    /// A manual clock does not wake the engine by moving: a command does.
    /// This owner's `clear` is that command.
    nudge: OwnerHandle<ManualClock>,
    loopback: Arc<Loopback>,
    dialed: Mutex<tokio::sync::mpsc::UnboundedReceiver<Wire>>,
    /// The start-up refill is still to be answered ([`Build::answer_start_refill`]).
    start_refill: std::sync::atomic::AtomicBool,
    engine: EngineService<ManualClock>,
    runtime: tokio::runtime::Runtime,
}

impl Rig {
    pub fn build(build: Build) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("the rig's runtime");
        let clock = ManualClock::new(Tick::new(1_000_000));
        // No accept-rate gate: the loopback admits at a fixed tick.
        let sockets = Sockets::with_clearnet_gate(None);
        let (loopback, dialed) = Loopback::new(sockets.clone(), CEILING, build.send_cap);
        let engine = EngineService::start(clock.clone());
        let timing = engine.handle();
        let nudge = timing
            .register(OwnerClass::Housekeeping)
            .expect("the nudge registers");
        let pool = FakePool::new();
        let (node_sync, node_sync_rx) = watch::channel(build.node_sync);
        let Started { port, handle } = start(RelayParts {
            config: RelayConfig::inherited(
                if build.offline {
                    Vec::new()
                } else {
                    vec![ConnectorId::Clearnet]
                },
                build.noise,
            ),
            pool: pool.clone(),
            node_sync: node_sync_rx,
            timing: timing.clone(),
            runtime: runtime.handle().clone(),
            rng: match build.draws {
                Draws::Seeded => Box::new(SplitMix64::new(0x5eed)),
                Draws::Fixed(word) => Box::new(FixedDraw(word)),
            },
            verdict: None,
        })
        .expect("the relay owner starts");
        let others = Arc::new(Others::default());
        let (tip_tx, tip_rx) = watch::channel(AdvertisedTip {
            sync: tip(),
            caps: shekyl_levin::TipCaps::of_empty_sections(),
        });
        let layer = SessionLayer::new(Parts {
            sockets: sockets.clone(),
            config: SessionConfig {
                network_id: NETWORK,
                handshake_within: PerConnector::both(Duration::from_secs(24 * 3600)),
                intervals: Intervals {
                    invoke_timeout: Duration::from_secs(365 * 24 * 3600),
                    timed_sync_min: Duration::from_secs(365 * 24 * 3600),
                    timed_sync_jitter: Duration::from_secs(1),
                },
            },
            owners: Owners {
                peers: others.clone(),
                sync: others.clone(),
                relay: port.clone(),
                probes: Some(others.clone()),
                sessions: None,
                established: None,
            },
            connectors: loopback.clone(),
            timing: timing.clone(),
            tip: tip_rx,
            runtime: runtime.handle().clone(),
            rng: Box::new(SplitMix64::new(0x5eed + 1)),
        });
        Self {
            clock,
            sockets,
            layer,
            pool,
            relay: handle,
            port,
            node_sync,
            timing,
            others,
            send_cap: build.send_cap,
            tip: tip_tx,
            nudge,
            loopback,
            dialed: Mutex::new(dialed),
            start_refill: std::sync::atomic::AtomicBool::new(
                build.answer_start_refill
                    && !build.offline
                    && build.node_sync == NodeSync::Synchronised,
            ),
            engine,
            runtime,
        }
    }

    /// Advance the manual clock by `by` and let the engine fire what is
    /// due.
    pub fn advance(&self, by: Duration) {
        let now = self.clock.now();
        let ns = u64::try_from(by.as_nanos()).expect("fits");
        self.clock.set(Tick::new(now.get() + ns));
        self.nudge.clear().expect("the engine is open");
    }

    /// An inbound channel from `endpoint`, adopted by the layer; the far
    /// side is returned.
    pub fn accept(&self, endpoint: Endpoint) -> Wire {
        let (wire, channel) = self.loopback.accept(endpoint, self.send_cap, true);
        self.layer.adopt(channel);
        wire
    }

    /// Run the inbound handshake on `wire` from the far side and wait
    /// until the relay owner holds the session.
    pub fn establish_inbound(&self, wire: &mut Wire) {
        wire.inject_blocking(harness::handshake_request(NETWORK, [9; 32], tip()));
        let received = wire.read_blocking();
        let Received::Response { command, .. } = received else {
            panic!("expected the handshake response, got {received:?}");
        };
        assert_eq!(command, Command::Handshake.wire_id());
        let id = wire.id;
        wait_until("the inbound row is established", || {
            self.layer
                .board()
                .get(id)
                .is_some_and(|row| row.established())
        });
        self.answer_start_refill(wire);
    }

    /// The first session established in a node synchronised from its
    /// start is asked for a refill: answer it, empty, once.
    fn answer_start_refill(&self, wire: &mut Wire) {
        if self
            .start_refill
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            let _request = self.read_request(wire);
            wire.inject_blocking(refill_answer(Vec::new(), false));
        }
    }

    /// An inbound peer, established.
    pub fn inbound(&self, last: u8) -> Wire {
        let mut wire = self.accept(inbound_clearnet(last));
        self.establish_inbound(&mut wire);
        wire
    }

    /// An outbound session kept by the layer, with the far side answering
    /// the handshake. Returns the far side.
    pub fn outbound(&self, last: u8) -> Wire {
        let layer = self.layer.clone();
        let endpoint = outbound_clearnet(last);
        let dial = self
            .runtime
            .spawn(async move { layer.dial(endpoint, DialAim::Keep).await });
        let mut wire = self.dialed();
        let received = wire.read_blocking();
        assert!(
            matches!(received, Received::Request { command, .. } if command == Command::Handshake.wire_id()),
            "the layer wrote its handshake request first, not {received:?}"
        );
        wire.inject_blocking(harness::handshake_response(NETWORK, Vec::new(), tip()));
        let outcome = self
            .runtime
            .block_on(dial)
            .expect("dial task")
            .expect("the dial is kept");
        assert!(matches!(outcome, DialOutcome::Kept { .. }));
        wait_until("the outbound row is established", || {
            self.layer
                .board()
                .get(wire.id)
                .is_some_and(|row| row.established())
        });
        self.answer_start_refill(&mut wire);
        wire
    }

    fn dialed(&self) -> Wire {
        let start = Instant::now();
        loop {
            if let Ok(wire) = self.dialed.lock().expect("dialed").try_recv() {
                return wire;
            }
            assert!(start.elapsed() < WAIT, "the channel never opened");
            thread::sleep(Duration::from_millis(2));
        }
    }

    /// Wait until the row left the board.
    pub fn wait_closed(&self, id: SocketId) {
        wait_until("the row left the board", || {
            self.layer.board().get(id).is_none()
        });
    }

    /// The next frame `wire` reads within `within`, if any.
    pub fn read_within(&self, wire: &mut Wire, within: Duration) -> Option<Received> {
        self.runtime
            .block_on(async { tokio::time::timeout(within, wire.read()).await })
            .ok()
    }

    /// Whether `wire` reads nothing within [`SETTLE`].
    pub fn quiet(&self, wire: &mut Wire) -> bool {
        self.read_within(wire, SETTLE).is_none()
    }

    /// The next frame `wire` reads, which must come: waited for up to
    /// [`WAIT`].
    pub fn read_arrival(&self, wire: &mut Wire, what: &str) -> Received {
        self.read_within(wire, WAIT)
            .unwrap_or_else(|| panic!("{what} within {WAIT:?}"))
    }

    /// The first of `wires` to read a frame, and the frame, which must come
    /// on one of them: each is looked at in turn until one reads, up to
    /// [`WAIT`].
    pub fn first_to_read(&self, wires: &mut [&mut Wire], what: &str) -> (usize, Received) {
        let start = Instant::now();
        loop {
            for (at, wire) in wires.iter_mut().enumerate() {
                if let Some(received) = self.read_within(wire, GLANCE) {
                    return (at, received);
                }
            }
            assert!(start.elapsed() < WAIT, "{what} within {WAIT:?}");
        }
    }

    /// The next 2018 `wire` reads, waited for up to [`WAIT`].
    pub fn read_answer(&self, wire: &mut Wire) -> ResponseTxpoolComplement {
        let received = self.read_arrival(wire, "an answer");
        let Received::Notification { command, payload } = received else {
            panic!("expected a notification, got {received:?}");
        };
        assert_eq!(command, NOTIFY_RESPONSE_TXPOOL_COMPLEMENT);
        ResponseTxpoolComplement::load(&payload).expect("an answer")
    }

    /// The next 2010 `wire` reads, waited for up to [`WAIT`]: this node
    /// asking.
    pub fn read_request(&self, wire: &mut Wire) -> GetTxpoolComplement {
        let received = self.read_arrival(wire, "a request");
        let Received::Notification { command, payload } = received else {
            panic!("expected a notification, got {received:?}");
        };
        assert_eq!(command, NOTIFY_GET_TXPOOL_COMPLEMENT);
        GetTxpoolComplement::load(&payload).expect("a request")
    }

    /// The next 2002 `wire` reads, waited for up to [`WAIT`].
    pub fn read_batch(&self, wire: &mut Wire) -> NewTransactions {
        batch_of(self.read_arrival(wire, "a batch"))
    }

    /// Every 2002 `wires` read once one of them has read one, which must
    /// come: the first is waited for up to [`WAIT`], then each wire is
    /// drained until it is quiet for [`SETTLE`]. One list per wire, in
    /// order.
    pub fn batches_after_one(
        &self,
        wires: &mut [&mut Wire],
        what: &str,
    ) -> Vec<Vec<NewTransactions>> {
        let (at, first) = self.first_to_read(wires, what);
        let mut out: Vec<Vec<NewTransactions>> = vec![Vec::new(); wires.len()];
        out[at].push(batch_of(first));
        for (wire, read) in wires.iter_mut().zip(out.iter_mut()) {
            read.extend(self.batches(wire));
        }
        out
    }

    /// Advance the clock `step` at a time, up to `steps` times, until
    /// `done` holds; whether it held. Each step gives the owner a moment
    /// to run the wake it caused: one poll emits at most one carrier
    /// window, so a window drive moves in steps shorter than the cadence.
    pub fn drive(&self, step: Duration, steps: u32, mut done: impl FnMut() -> bool) -> bool {
        for _ in 0..steps {
            if done() {
                return true;
            }
            self.advance(step);
            thread::sleep(Duration::from_millis(25));
        }
        done()
    }

    /// Every 2002 `wire` reads until it is quiet for [`SETTLE`]. A carrier
    /// dummy is consumed by the reader and never shows here; a carried
    /// stem shows as the 2002 it reassembles to.
    pub fn batches(&self, wire: &mut Wire) -> Vec<NewTransactions> {
        let mut out = Vec::new();
        while let Some(received) = self.read_within(wire, SETTLE) {
            out.push(batch_of(received));
        }
        out
    }

    /// The 2002 `wire` reads by the time the clock has gone `steps`
    /// minutes on, a minute at a time. Once all `steps` are taken the
    /// batch must come, so that last read waits [`WAIT`]: the bound is
    /// on the manual clock, which never passes `steps` minutes, and a
    /// loaded host that writes the batch late only slows the read. The
    /// reads between steps wait [`SETTLE`], so a batch due early is
    /// taken without stepping further.
    pub fn read_batch_within(&self, wire: &mut Wire, steps: u32) -> NewTransactions {
        for _ in 0..steps {
            if let Some(received) = self.read_within(wire, SETTLE) {
                return batch_of(received);
            }
            self.advance(Duration::from_secs(60));
        }
        let received = self
            .read_within(wire, WAIT)
            .unwrap_or_else(|| panic!("no batch within {steps} minutes"));
        batch_of(received)
    }
}

/// `received` as the 2002 it must be.
pub fn batch_of(received: Received) -> NewTransactions {
    let Received::Notification { command, payload } = received else {
        panic!("expected a notification, got {received:?}");
    };
    assert_eq!(command, NOTIFY_NEW_TRANSACTIONS);
    NewTransactions::load(&payload).expect("a batch")
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.relay.stop();
        self.layer.shutdown();
        self.engine.close();
    }
}

// The carrier's rig and its discard, shared by `carrier.rs` and
// `stem_logs.rs`.

/// One second: shorter than the carrier's fastest cadence, so a drive in
/// these steps sees every window a channel emits.
pub const STEP: Duration = Duration::from_secs(1);

pub fn carrier_rig() -> Rig {
    carrier_rig_from(Build::default())
}

pub fn carrier_rig_from(build: Build) -> Rig {
    let rig = Rig::build(Build {
        noise: true,
        ..build
    });
    wait_until("fixture: the zone must run the carrier", || {
        rig.relay.snapshot().noise
    });
    rig
}

/// Past the first epoch's end (600 s plus up to 30 s of jitter, from a
/// clock at 1 ms): the roll that rebuilds the stem slots from the
/// sessions that are left.
pub const PAST_THE_FIRST_EPOCH: Duration = Duration::from_secs(640);

/// Close every outbound session, then roll the epoch with none left. A
/// close alone does not unbind a channel: the slot keeps the dead peer
/// until the map is rebuilt, and only a due tick on an empty slot clears
/// the channel's queue, reporting each message it held as discarded.
pub fn discard_the_carrier(rig: &Rig, outbound: Vec<Wire>) {
    let doors = rig.pool.doors_open();
    let closing = outbound.len();
    for mut wire in outbound {
        let id = wire.id;
        wire.peer_closes();
        rig.wait_closed(id);
        drop(wire);
    }
    // The owner hears the closes after the board does: the port drops each
    // session's door and then posts the close, so the doors going is the
    // close on its way. The settle covers the post that follows the drop.
    wait_until("the closed sessions' doors were dropped", || {
        rig.pool.doors_open() + closing <= doors
    });
    thread::sleep(SETTLE);
    rig.advance(PAST_THE_FIRST_EPOCH);
    thread::sleep(SETTLE);
    // Each channel is due within 6.7 s of the roll, one per wake.
    rig.drive(STEP, 15, || false);
    thread::sleep(SETTLE);
}
