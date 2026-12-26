// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The in-memory harness the session tests drive: a `Dial` whose channels
//! are two capped-stream ends with the test on the far side, owners that
//! record what they are handed, and a real timing engine with the
//! intervals narrowed: on the monotonic clock, or on a clock the test
//! moves for the link layer's deadlines, which are minutes long.

#![allow(dead_code)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use shekyl_draw_rng::SplitMix64;
use shekyl_levin::{
    GetTxpoolComplement, NewTransactions, PeerlistEntry, ResponseTxpoolComplement, StemTransaction,
};
use shekyl_net_address::NetworkAddress;
use shekyl_p2p_session::harness;
use shekyl_p2p_session::{
    Asked, ClaimCarrier, CloseKind, Command, ConnectorId, CoreSyncData, DialEnd, Direction,
    Endpoint, Established, Intervals, Owners, Parts, PeerOwner, PerConnector, ProbeArrival,
    ProbeSink, RelayOwner, RequestId, SessionConfig, SessionFacts, SessionLayer, SocketId,
    SyncInbound, SyncOwner, Taken,
};
use shekyl_peer_policy::InboundCeiling;
use shekyl_timing_engine::{
    Clock, EngineService, ManualClock, MonotonicClock, OwnerClass, OwnerHandle, Tick,
};
use shekyl_transport_layer::Sockets;
use tokio::sync::{mpsc, oneshot, watch};

pub const NETWORK: [u8; 16] = *b"shekyl-test-net!";
pub const OTHER_NETWORK: [u8; 16] = *b"another-network!";
pub const PEER_HEIGHT: u64 = 41;
pub const OUR_HEIGHT: u64 = 7;

pub use harness::{within, Answer, Loopback, Wire, SETTLE};

/// Our tip as the tests publish it.
pub fn our_tip() -> CoreSyncData {
    CoreSyncData {
        current_height: OUR_HEIGHT,
        cumulative_difficulty: 70,
        cumulative_difficulty_top64: 0,
        top_id: [7; 32],
    }
}

/// The far side's tip.
pub fn peer_tip() -> CoreSyncData {
    CoreSyncData {
        current_height: PEER_HEIGHT,
        cumulative_difficulty: 410,
        cumulative_difficulty_top64: 0,
        top_id: [41; 32],
    }
}

pub fn entry(last: u8) -> PeerlistEntry {
    PeerlistEntry {
        adr: NetworkAddress::Ipv4 {
            ip: Ipv4Addr::new(203, 0, 113, last),
            port: 12_000,
        },
    }
}

pub fn ip(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(198, 51, 100, last))
}

pub fn inbound_clearnet(last: u8) -> Endpoint {
    Endpoint::Clearnet {
        ip: ip(last),
        port: 40_000 + u16::from(last),
        direction: Direction::Inbound,
    }
}

pub fn outbound_clearnet(last: u8) -> Endpoint {
    Endpoint::Clearnet {
        ip: ip(last),
        port: 12_000,
        direction: Direction::Outbound,
    }
}

pub const CEILING: InboundCeiling = InboundCeiling::Bounded(64);

/// What the owners were handed, in order.
#[derive(Debug)]
pub enum Event {
    Established(Established),
    Closed(SessionFacts, DialEnd),
    Claim(SocketId, u64, ClaimCarrier),
    ListReceived(SocketId, usize),
    /// One of the sync owner's commands, as it was handed over: a request
    /// with its [`Asked`], a reply with its [`RequestId`].
    Sync(SocketId, Command, Taken, SyncInbound),
    /// A fluff notice (2002): its transaction count.
    Relay(SocketId, usize, Taken),
    /// A stem notice (2019): its transaction's length.
    Stem(SocketId, usize, Taken),
    Complement(SocketId, usize, Taken, Asked),
    /// A refill batch arrived: its session, its transaction count,
    /// whether more remain, and the request it answers.
    Refill(SocketId, usize, bool, Taken, RequestId),
    Probe(ProbeArrival),
}

/// One recorder stands in for all three owners and the probe sink. The
/// established and closed events are recorded from the peers owner's
/// hooks; the other two owners' hooks count, so a test can show all
/// three were told.
pub struct Recorder {
    events: mpsc::UnboundedSender<Event>,
    pub disclosure: Vec<PeerlistEntry>,
    pub established_told: AtomicUsize,
    pub closed_told: AtomicUsize,
    /// When set, a claim's permit is kept in `held_claims` instead of
    /// dropped as the claim is recorded: the owner has not taken it yet.
    pub hold_claims: AtomicBool,
    pub held_claims: Mutex<Vec<Taken>>,
}

impl PeerOwner for Recorder {
    fn disclosure(&self, _connector: ConnectorId) -> Vec<PeerlistEntry> {
        self.disclosure.clone()
    }

    fn list_received(&self, session: &Established, list: Vec<PeerlistEntry>) {
        self.send(Event::ListReceived(session.id(), list.len()));
    }

    fn on_established(&self, session: &Established) {
        self.established_told.fetch_add(1, Ordering::SeqCst);
        self.send(Event::Established(session.clone()));
    }

    fn on_closed(&self, facts: &SessionFacts, end: DialEnd) {
        self.closed_told.fetch_add(1, Ordering::SeqCst);
        self.send(Event::Closed(*facts, end));
    }
}

impl SyncOwner for Recorder {
    fn claim(
        &self,
        session: &Established,
        sync: CoreSyncData,
        carrier: ClaimCarrier,
        taken: Taken,
    ) {
        if self.hold_claims.load(Ordering::SeqCst) {
            self.held_claims.lock().expect("held claims").push(taken);
        }
        self.send(Event::Claim(session.id(), sync.current_height, carrier));
    }

    fn message(&self, session: &Established, message: SyncInbound, taken: Taken) {
        self.send(Event::Sync(session.id(), message.command(), taken, message));
    }

    fn on_established(&self, _session: &Established) {
        self.established_told.fetch_add(1, Ordering::SeqCst);
    }

    fn on_closed(&self, _facts: &SessionFacts, _end: DialEnd) {
        self.closed_told.fetch_add(1, Ordering::SeqCst);
    }
}

impl RelayOwner for Recorder {
    fn new_transactions(&self, session: &Established, batch: NewTransactions, taken: Taken) {
        self.send(Event::Relay(session.id(), batch.txs.len(), taken));
    }

    fn stem_transaction(&self, session: &Established, stem: StemTransaction, taken: Taken) {
        self.send(Event::Stem(session.id(), stem.tx.len(), taken));
    }

    fn txpool_complement(
        &self,
        session: &Established,
        request: GetTxpoolComplement,
        asked: Asked,
        taken: Taken,
    ) {
        self.send(Event::Complement(
            session.id(),
            request.hashes.len(),
            taken,
            asked,
        ));
    }

    fn txpool_refill(
        &self,
        session: &Established,
        request: RequestId,
        reply: ResponseTxpoolComplement,
        taken: Taken,
    ) {
        self.send(Event::Refill(
            session.id(),
            reply.txs.len(),
            reply.more,
            taken,
            request,
        ));
    }

    fn on_established(&self, _session: &Established) {
        self.established_told.fetch_add(1, Ordering::SeqCst);
    }

    fn on_closed(&self, _facts: &SessionFacts, _end: DialEnd) {
        self.closed_told.fetch_add(1, Ordering::SeqCst);
    }
}

impl ProbeSink for Recorder {
    fn probe_arrived(&self, arrival: ProbeArrival) {
        self.send(Event::Probe(arrival));
    }
}

impl Recorder {
    fn send(&self, event: Event) {
        if let Err(_test_gone) = self.events.send(event) {}
    }
}

/// Everything one test holds.
pub struct Rig<C: Clock + Clone = MonotonicClock> {
    pub layer: SessionLayer<C>,
    pub sockets: Sockets,
    pub events: mpsc::UnboundedReceiver<Event>,
    pub dialed: mpsc::UnboundedReceiver<Wire>,
    pub recorder: Arc<Recorder>,
    pub loopback: Arc<Loopback>,
    pub tip: watch::Sender<shekyl_p2p_session::AdvertisedTip>,
    pub timing: shekyl_timing_engine::Handle<C>,
    /// Every report of the sessions each connector holds, in order.
    pub held: Arc<Mutex<Vec<PerConnector<u32>>>>,
    /// Every session the layer reported established, in order.
    pub established: Arc<Mutex<Vec<(ConnectorId, Direction)>>>,
    /// How long each delivered message was held, by command, in the order
    /// the leases dropped.
    pub holds: Arc<Mutex<Vec<(Command, Duration)>>>,
    pub clock: C,
    /// An owner of the engine the rig clears after it moves the clock, so
    /// the engine reads the new time.
    nudge: OwnerHandle<C>,
    _engine: EngineService<C>,
}

/// The settings a test narrows.
pub struct Settings {
    pub handshake_within: Duration,
    pub intervals: Intervals,
    pub disclosure: Vec<PeerlistEntry>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            handshake_within: Duration::from_secs(30),
            intervals: Intervals {
                timed_sync_min: Duration::from_secs(30),
                timed_sync_jitter: Duration::from_secs(1),
            },
            disclosure: vec![entry(1), entry(2)],
        }
    }
}

impl Rig<MonotonicClock> {
    pub fn new(settings: Settings) -> Self {
        Self::on(MonotonicClock::new(), settings)
    }
}

impl Rig<ManualClock> {
    /// A rig on a clock that moves only when the test moves it.
    pub fn manual(settings: Settings) -> Self {
        Self::on(ManualClock::new(Tick::new(1_000_000)), settings)
    }

    /// Move the clock forward `by` and have the engine read it.
    pub fn step(&self, by: Duration) {
        let now = self.clock.now();
        let ns = u64::try_from(by.as_nanos()).expect("fits");
        self.clock.set(Tick::new(now.get() + ns));
        self.nudge.clear().expect("the engine is open");
    }
}

impl<C: Clock + Clone + Send + Sync + 'static> Rig<C> {
    fn on(clock: C, settings: Settings) -> Self {
        // No accept-rate gate: the loopback admits at a fixed tick.
        let sockets = Sockets::with_clearnet_gate(None);
        let (events_tx, events) = mpsc::unbounded_channel();
        let recorder = Arc::new(Recorder {
            events: events_tx,
            disclosure: settings.disclosure,
            established_told: AtomicUsize::new(0),
            closed_told: AtomicUsize::new(0),
            hold_claims: AtomicBool::new(false),
            held_claims: Mutex::new(Vec::new()),
        });
        let (loopback, dialed) = Loopback::new(sockets.clone(), CEILING);
        let engine = EngineService::start(clock.clone());
        let timing = engine.handle();
        let nudge = timing
            .register(OwnerClass::Housekeeping)
            .expect("the nudge registers");
        let holds = Arc::new(Mutex::new(Vec::new()));
        let held_for = Arc::clone(&holds);
        let (tip, tip_rx) = watch::channel(shekyl_p2p_session::AdvertisedTip {
            sync: our_tip(),
            caps: shekyl_levin::TipCaps::of_empty_sections(),
        });
        let held = Arc::new(Mutex::new(Vec::new()));
        let reports = Arc::clone(&held);
        let established = Arc::new(Mutex::new(Vec::new()));
        let opened = Arc::clone(&established);
        let owners = Owners {
            peers: recorder.clone(),
            sync: recorder.clone(),
            relay: recorder.clone(),
            probes: Some(recorder.clone()),
            sessions: Some(Arc::new(move |sessions| {
                reports.lock().expect("held reports").push(sessions);
            })),
            established: Some(Arc::new(move |connector, direction| {
                opened
                    .lock()
                    .expect("established")
                    .push((connector, direction));
            })),
            holds: Some(Arc::new(move |command, held| {
                held_for.lock().expect("holds").push((command, held));
            })),
        };
        let layer = SessionLayer::new(Parts {
            sockets: sockets.clone(),
            config: SessionConfig {
                network_id: NETWORK,
                handshake_within: PerConnector::both(settings.handshake_within),
                intervals: settings.intervals,
            },
            owners,
            connectors: loopback.clone(),
            timing: timing.clone(),
            tip: tip_rx,
            runtime: tokio::runtime::Handle::current(),
            rng: Box::new(SplitMix64::new(0x5eed)),
        });
        Self {
            layer,
            sockets,
            events,
            dialed,
            recorder,
            loopback,
            tip,
            timing,
            held,
            established,
            holds,
            clock,
            nudge,
            _engine: engine,
        }
    }

    /// Queue how the loopback answers the next dial.
    pub fn next_dial(&self, answer: Answer) {
        self.loopback.answer_next(answer);
    }

    /// Admit an inbound connection from `endpoint` and adopt it. Returns
    /// the far side and the gap's receiver.
    pub fn accept(&self, endpoint: Endpoint) -> (Wire, oneshot::Receiver<()>) {
        self.accept_drained(endpoint, true)
    }

    /// [`Self::accept`], with whether a writer drains the session's queue:
    /// without one the far side takes no bytes.
    pub fn accept_drained(&self, endpoint: Endpoint, drain: bool) -> (Wire, oneshot::Receiver<()>) {
        let (wire, mut channel) = self.loopback.accept(endpoint, drain);
        let (gap, gap_rx) = oneshot::channel();
        channel.gap = Some(gap);
        self.layer.adopt(channel);
        (wire, gap_rx)
    }

    /// The next event an owner recorded.
    pub async fn event(&mut self) -> Event {
        within("an owner event", self.events.recv())
            .await
            .expect("the recorder is alive")
    }

    /// Whether no event arrives within [`SETTLE`].
    pub async fn no_event(&mut self) -> bool {
        tokio::time::timeout(SETTLE, self.events.recv())
            .await
            .is_err()
    }

    /// Wait for the close of `id` and return its facts and end. Events
    /// before it are dropped.
    pub async fn closed(&mut self, id: SocketId) -> (SessionFacts, DialEnd) {
        loop {
            match self.event().await {
                Event::Closed(facts, end) if facts.id == id => return (facts, end),
                _ => {}
            }
        }
    }

    /// Run the inbound handshake on `wire` and return once the session is
    /// established: the response read, the events consumed.
    pub async fn establish_inbound(&mut self, wire: &mut Wire) -> Established {
        wire.inject(handshake_request(NETWORK, [9; 32])).await;
        let heard = wire.read().await;
        assert!(
            heard.reply && heard.command == Command::Handshake,
            "expected the handshake reply, got {heard:?}"
        );
        let mut established = None;
        loop {
            match self.event().await {
                Event::Established(session) => {
                    assert_eq!(session.id(), wire.id);
                    established = Some(session);
                }
                Event::Claim(id, height, ClaimCarrier::Handshake) => {
                    assert_eq!(id, wire.id);
                    assert_eq!(height, PEER_HEIGHT);
                    break;
                }
                other => panic!("unexpected event during the handshake: {other:?}"),
            }
        }
        let row = self.layer.board();
        let row = row.get(wire.id).expect("the row is on the board");
        assert!(row.established());
        established.expect("the owners were told before the claim")
    }

    /// Dial with [`shekyl_p2p_session::DialAim::Keep`] and run the far
    /// side's half of the handshake.
    pub async fn dial_kept(&mut self, endpoint: Endpoint) -> (Established, Wire) {
        let layer = self.layer.clone();
        let dial = tokio::spawn(async move {
            layer
                .dial(endpoint, shekyl_p2p_session::DialAim::Keep)
                .await
        });
        let mut wire = within("the dialed wire", self.dialed.recv())
            .await
            .expect("the loopback is alive");
        let heard = wire.read().await;
        assert!(
            !heard.reply && heard.command == Command::Handshake,
            "expected the handshake request, got {heard:?}"
        );
        wire.inject(handshake_response(heard.id, NETWORK, vec![entry(5)]))
            .await;
        let outcome = within("the dial outcome", dial)
            .await
            .expect("the dial task")
            .expect("the dial succeeded");
        let shekyl_p2p_session::DialOutcome::Kept { session, .. } = outcome else {
            panic!("expected Kept, got {outcome:?}");
        };
        loop {
            match self.event().await {
                Event::Established(session) => assert_eq!(session.id(), wire.id),
                Event::Claim(id, _, ClaimCarrier::Handshake) => {
                    assert_eq!(id, wire.id);
                    break;
                }
                other => panic!("unexpected event during the dial: {other:?}"),
            }
        }
        (session, wire)
    }
}

pub fn handshake_request(network_id: [u8; 16], nonce: [u8; 32]) -> Vec<u8> {
    harness::handshake_request(network_id, nonce, peer_tip())
}

pub fn handshake_response(id: u32, network_id: [u8; 16], list: Vec<PeerlistEntry>) -> Vec<u8> {
    harness::handshake_response(id, network_id, list, peer_tip())
}

/// The far side's 1002, and the id it went under.
pub fn timed_sync_request() -> (u32, Vec<u8>) {
    harness::timed_sync_request(peer_tip())
}

pub fn timed_sync_response(id: u32, list: Vec<PeerlistEntry>) -> Vec<u8> {
    harness::timed_sync_response(id, list, peer_tip())
}

pub use harness::{hear, new_transactions, notice, reply, request_headers, txpool_complement};

/// A 2012 with no header in it.
pub fn no_headers() -> shekyl_levin::ResponseHeaders {
    shekyl_levin::ResponseHeaders {
        blobs: Vec::new(),
        tip_work: 0,
        more: false,
    }
}

/// One second short of `deadline`.
pub fn second_before(deadline: Duration) -> Duration {
    deadline
        .checked_sub(Duration::from_secs(1))
        .expect("the deadline is longer than a second")
}

pub fn kind(end: DialEnd) -> CloseKind {
    end.cause().kind()
}

/// How long the link layer gives the reply to a request of `command` whose
/// answer is held to the command's own fixed cap, as the handshake's and
/// the timed sync's are: that size at an N-th of the link's rate, and the
/// allowance.
pub fn reply_deadline(command: Command) -> Duration {
    let shekyl_levin::PayloadCap::Fixed(cap) = command.payload_cap() else {
        panic!("{command:?} has no fixed cap");
    };
    let turns = shekyl_levin::TipCaps::of_empty_sections().on_link().turns();
    shekyl_link::total_deadline(shekyl_link::Cap::of_bytes(cap).largest(), turns)
}

/// The handshake's payload cap: the cap on the one message admitted
/// before the session, and on an answer nothing awaits.
pub fn handshake_cap() -> u64 {
    match shekyl_levin::Command::Handshake.payload_cap() {
        shekyl_levin::PayloadCap::Fixed(cap) => cap,
        other => panic!("the handshake's cap is fixed, not {other:?}"),
    }
}
