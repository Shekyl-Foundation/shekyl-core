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
    GetTxpoolComplement, NewTransactions, PeerlistEntry, PortableMap, ResponseTxpoolComplement,
    StemTransaction,
};
use shekyl_p2p_session::harness::{self, Heard, Loopback, PaceDriver, Wire};
use shekyl_p2p_session::{
    AdvertisedTip, Asks, ClaimCarrier, Command, CoreSyncData, DialAim, DialEnd, DialOutcome,
    Direction, Endpoint, Established, Intervals, Owners, Parts, PeerOwner, PerConnector,
    ProbeArrival, ProbeSink, SessionConfig, SessionFacts, SessionLayer, SocketId, SyncInbound,
    SyncOwner, SyncPlace, SyncPlaces, Taken,
};
use shekyl_peer_policy::InboundCeiling;
use shekyl_relay::owner::{
    start, Admit, Answered, Arrival, Charged, ComplementAnswer, Intake, PoolDoor, Port, RefillKey,
    RelayConfig, RelayHandle, RelayParts, RelaySnapshot, SessionDoor, SessionIntake, ShownAnswer,
    Started,
};
use shekyl_relay::{ConnectorId, NodeSync, TxId};
use shekyl_timing_engine::{EngineService, Handle, ManualClock, OwnerClass, OwnerHandle, Tick};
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

/// What a peer relays `blobs` as: one fluff notice (2002) carrying them
/// all, or one stem notice (2019) for each, since a stem notice carries
/// one transaction.
pub fn new_transactions(blobs: Vec<Vec<u8>>, fluff: bool) -> Vec<u8> {
    if fluff {
        let payload = NewTransactions {
            txs: blobs,
            padding: Vec::new(),
        }
        .store()
        .expect("a batch stores");
        return harness::notice(Command::NewTransactions, &payload);
    }
    blobs.into_iter().flat_map(stem_notice).collect()
}

/// A peer's stem notice (2019) of `blob`.
pub fn stem_notice(blob: Vec<u8>) -> Vec<u8> {
    let payload = StemTransaction { tx: blob }.store().expect("a stem stores");
    harness::notice(Command::StemTransaction, &payload)
}

/// A 2018 carrying `blobs`, saying whether `more` remain: the reply to
/// this node's request `request`.
pub fn refill_answer(request: u32, blobs: Vec<Vec<u8>>, more: bool) -> Vec<u8> {
    let payload = ResponseTxpoolComplement { txs: blobs, more }
        .store()
        .expect("an answer stores");
    harness::reply(request, Command::ResponseTxpoolComplement, &payload)
}

/// A peer's 2010 naming `known`, and the id it went under.
pub fn txpool_complement(known: Vec<[u8; 32]>) -> (u32, Vec<u8>) {
    let payload = GetTxpoolComplement { hashes: known }
        .store()
        .expect("a complement request stores");
    harness::request(Command::GetTxpoolComplement, &payload)
}

/// One relayed notice as the far side read it: its transactions, and
/// whether it came as a fluff notice (2002) or a stem notice (2019).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Batch {
    pub txs: Vec<Vec<u8>>,
    pub fluff: bool,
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
    /// Every blob a session's intake took, in order, on the session's task.
    taken: Mutex<Vec<Vec<u8>>>,
    /// The blobs whose offer blocks the relay task until
    /// [`FakePool::release_offers`]: a step of the task held, while what
    /// reaches it queues.
    offer_gate: (Mutex<std::collections::HashSet<Vec<u8>>>, Condvar),
    /// Every blob the relay task began to offer, held or not.
    offering: Mutex<Vec<Vec<u8>>>,
    /// The blobs whose take blocks, as a slow parse would, until
    /// [`FakePool::release_takes`]: the backpressure test's gate. It blocks
    /// the session's own task.
    gate: (Mutex<std::collections::HashSet<Vec<u8>>>, Condvar),
    /// While closed, [`PoolDoor::complement`] is answered only when the
    /// gate opens: a pool slow to say what it shows.
    complement_gate: Mutex<Option<Vec<ComplementAnswer>>>,
    /// While `Some`, offers are answered later, as the real pool answers
    /// from its own thread: each waits here until [`FakePool::answer_deferred`].
    deferred: Mutex<Option<Vec<Deferred>>>,
    /// The session doors made and not yet dropped.
    doors_open: std::sync::atomic::AtomicUsize,
    /// A gate's hold lapsed at [`HELD_AT_MOST`] before the test let it go.
    lapsed: std::sync::atomic::AtomicBool,
}

/// One session's door to the fake pool: counted while the relay task holds
/// it.
struct FakeDoor {
    pool: Arc<FakePool>,
}

impl Drop for FakeDoor {
    fn drop(&mut self) {
        self.pool
            .doors_open
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// How long a gate holds a blob at most: past every wait a test makes. A
/// test whose thread is stuck while a gate holds then reports, at the rig's
/// drop, that the hold lapsed, instead of hanging on the held task.
const HELD_AT_MOST: Duration = Duration::from_secs(15);

/// Block while `gate` holds `blob`, at most [`HELD_AT_MOST`]. A hold that
/// lapses is recorded in `lapsed`: what the test held was let go by the
/// clock, not by the test, and the rig's drop fails the test for it.
fn held_until_released(
    gate: &(Mutex<std::collections::HashSet<Vec<u8>>>, Condvar),
    blob: &[u8],
    lapsed: &std::sync::atomic::AtomicBool,
) {
    let held = gate.0.lock().expect("gate");
    let (_held, waited) = gate
        .1
        .wait_timeout_while(held, HELD_AT_MOST, |held| held.contains(blob))
        .expect("gate");
    if waited.timed_out() {
        lapsed.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Wait for `read` on a thread of its own and send its answer on the
/// returned receiver. Not on the rig's runtime: a held offer blocks the
/// worker the relay task runs on, and a reader woken there would wait with
/// it, so the answer would seem not given while the task is held.
fn asked_on_a_thread<T: Send + 'static>(
    read: impl std::future::Future<Output = T> + Send + 'static,
) -> std::sync::mpsc::Receiver<T> {
    let (send, answer) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a reader's runtime");
        let _gone = send.send(runtime.block_on(read));
    });
    answer
}

/// One session's intake: it takes every blob, after the gate.
struct FakeIntake {
    pool: Arc<FakePool>,
}

impl SessionIntake for FakeIntake {
    fn take(&self, blob: &[u8]) -> Result<Box<dyn Charged>, Admit> {
        self.pool.taken.lock().expect("taken").push(blob.to_vec());
        held_until_released(&self.pool.gate, blob, &self.pool.lapsed);
        Ok(Box::new(FakeCharged {
            pool: Arc::clone(&self.pool),
            blob: blob.to_vec(),
        }))
    }
}

/// A blob the fake intake took. Its verdict is the script's, given when
/// it is offered.
struct FakeCharged {
    pool: Arc<FakePool>,
    blob: Vec<u8>,
}

impl Charged for FakeCharged {
    fn id(&self) -> TxId {
        id_of(&self.blob)
    }

    fn offer(self: Box<Self>, arrival: Arrival, answered: Answered) {
        let Self { pool, blob } = *self;
        pool.offering.lock().expect("offering").push(blob.clone());
        held_until_released(&pool.offer_gate, &blob, &pool.lapsed);
        pool.record(Asked::Admit(blob.clone(), arrival));
        let mut deferred = pool.deferred.lock().expect("deferred");
        if let Some(waiting) = deferred.as_mut() {
            waiting.push((blob, answered));
            return;
        }
        drop(deferred);
        answered(pool.verdict(&blob));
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
            taken: Mutex::new(Vec::new()),
            gate: (Mutex::new(std::collections::HashSet::new()), Condvar::new()),
            offer_gate: (Mutex::new(std::collections::HashSet::new()), Condvar::new()),
            offering: Mutex::new(Vec::new()),
            complement_gate: Mutex::new(None),
            deferred: Mutex::new(None),
            doors_open: std::sync::atomic::AtomicUsize::new(0),
            lapsed: std::sync::atomic::AtomicBool::new(false),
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
            answered(self.verdict(&blob));
        }
    }

    /// The scripted verdict for `blob`: admitted under [`id_of`] unless
    /// scripted otherwise.
    fn verdict(&self, blob: &[u8]) -> Admit {
        self.verdicts
            .lock()
            .expect("verdicts")
            .get(blob)
            .copied()
            .unwrap_or(Admit::Admitted(id_of(blob)))
    }

    /// Every blob a session's intake took, offered or not yet.
    pub fn taken(&self) -> Vec<Vec<u8>> {
        self.taken.lock().expect("taken").clone()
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

    /// Hold `blob`'s take: an intake taking it blocks until
    /// [`Self::release_takes`].
    pub fn hold_take(&self, blob: &[u8]) {
        self.gate.0.lock().expect("gate").insert(blob.to_vec());
    }

    /// Hold `blob`'s offer: the relay task, offering it, blocks until
    /// [`Self::release_offers`].
    pub fn hold_offer(&self, blob: &[u8]) {
        self.offer_gate
            .0
            .lock()
            .expect("offer gate")
            .insert(blob.to_vec());
    }

    /// Let `blob`'s held offer go on, and no other.
    pub fn release_offer(&self, blob: &[u8]) {
        self.offer_gate.0.lock().expect("offer gate").remove(blob);
        self.offer_gate.1.notify_all();
    }

    /// Every blob the relay task began to offer, held or not.
    pub fn offering(&self) -> Vec<Vec<u8>> {
        self.offering.lock().expect("offering").clone()
    }

    /// Let every held offer go on.
    pub fn release_offers(&self) {
        self.offer_gate.0.lock().expect("offer gate").clear();
        self.offer_gate.1.notify_all();
    }

    /// Let every held take go on.
    pub fn release_takes(&self) {
        self.gate.0.lock().expect("gate").clear();
        self.gate.1.notify_all();
    }

    /// Close the complement's gate: [`PoolDoor::complement`] is recorded
    /// as asked and answered only at [`Self::open_complement_gate`].
    pub fn close_complement_gate(&self) {
        *self.complement_gate.lock().expect("complement gate") = Some(Vec::new());
    }

    /// Answer every question the closed gate held, with what the pool
    /// shows now, and answer at once from now on.
    pub fn open_complement_gate(&self) {
        let waiting = self
            .complement_gate
            .lock()
            .expect("complement gate")
            .take()
            .unwrap_or_default();
        for answer in waiting {
            self.answer_complement(answer);
        }
    }

    fn answer_complement(&self, answer: ComplementAnswer) {
        let txs = self.complement.lock().expect("complement").clone();
        answer(Box::new(move || txs));
    }

    fn record(&self, asked: Asked) {
        self.asked.lock().expect("asked").push(asked);
    }
}

impl PoolDoor for FakePool {
    fn session(&self, _id: SocketId) -> (SessionDoor, Intake) {
        self.doors_open
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let pool = self.me.upgrade().expect("the pool is alive");
        (
            SessionDoor::new(FakeDoor {
                pool: Arc::clone(&pool),
            }),
            Arc::new(FakeIntake { pool }),
        )
    }

    fn shown(&self, tx: &TxId) {
        self.record(Asked::Shown(*tx));
    }

    fn complement(&self, known: Vec<TxId>, answer: ComplementAnswer) {
        self.record(Asked::Complement(known));
        let mut gate = self.complement_gate.lock().expect("complement gate");
        if let Some(waiting) = gate.as_mut() {
            waiting.push(answer);
            return;
        }
        drop(gate);
        self.answer_complement(answer);
    }

    fn shown_then(&self, answer: ShownAnswer) {
        let ids = self.shown_ids.lock().expect("shown ids").clone();
        answer(Box::new(move || ids));
    }
}

/// Opens the pool's complement gate when dropped, a panic's unwinding
/// included: a session left waiting on a closed gate would keep the rig
/// from ending.
pub struct AnswersOnDrop<'a>(pub &'a FakePool);

impl Drop for AnswersOnDrop<'_> {
    fn drop(&mut self) {
        self.0.open_complement_gate();
    }
}

/// The keys the rig's owners ask with: chain sync asks nothing here.
pub struct Keys;

impl Asks for Keys {
    type Sync = ();
    type Relay = RefillKey;
    type RelayIntake = shekyl_relay::owner::Intake;
}

/// The other owners: a peers owner with nothing to say, and recorders.
/// Chain sync's places are held for each session's life: a place dropped
/// unspent closes its session.
#[derive(Default)]
pub struct Others {
    pub told: Mutex<Vec<Told>>,
    places: Mutex<HashMap<SocketId, SyncPlaces<()>>>,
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
    type Ask = ();

    fn claim(
        &self,
        _session: &Established,
        _sync: CoreSyncData,
        _carrier: ClaimCarrier,
        _taken: Taken,
    ) {
    }
    fn message(&self, session: &Established, message: SyncInbound<()>, taken: Taken) {
        self.told
            .lock()
            .expect("told")
            .push(Told::Sync(session.id(), message.command()));
        drop(taken);
    }
    fn on_established(&self, session: &Established, places: SyncPlaces<()>) {
        self.places
            .lock()
            .expect("places")
            .insert(session.id(), places);
        self.told
            .lock()
            .expect("told")
            .push(Told::Established(session.id()));
    }
    fn returned(&self, session: &Established, place: SyncPlace) {
        let mut held = self.places.lock().expect("places");
        let Some(places) = held.get_mut(&session.id()) else {
            return;
        };
        match place {
            SyncPlace::CompactBlock(place, _) => places.compact_blocks.push(place),
            SyncPlace::Bundle(place, ..) => places.bundles.push(place),
        }
    }
    fn on_closed(&self, facts: &SessionFacts, end: DialEnd) {
        let gone = self.places.lock().expect("places").remove(&facts.id);
        drop(gone);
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
    /// Configure a connector that hides this node's address beside the
    /// clearnet one. The rig opens no session on it, so the node has a
    /// hidden connector and no session that hides its address.
    pub hidden: bool,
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
            hidden: false,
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
    /// Every lease dropped so far, as the layer reports it (`Owners::holds`):
    /// the message's command and how long its `Taken` lived, on the manual
    /// clock.
    holds: Arc<Mutex<Vec<(Command, Duration)>>>,
    /// Outlives the layer, which reads it.
    tip: watch::Sender<AdvertisedTip>,
    /// A manual clock does not wake the engine by moving: a command does.
    /// This owner's `clear` is that command.
    nudge: OwnerHandle<ManualClock>,
    /// Moves the clock to each paced cell's instant, so a message leaves
    /// without the test stepping for it. Gone after [`Self::freeze`].
    pace: Mutex<Option<PaceDriver>>,
    loopback: Arc<Loopback>,
    dialed: Mutex<tokio::sync::mpsc::UnboundedReceiver<Wire>>,
    /// The start-up refill is still to be answered ([`Build::answer_start_refill`]).
    start_refill: std::sync::atomic::AtomicBool,
    engine: EngineService<ManualClock>,
    runtime: tokio::runtime::Runtime,
}

impl Rig {
    /// The zone's reads, asked of the relay task and waited for: the test
    /// thread may block.
    pub fn snapshot(&self) -> RelaySnapshot {
        self.runtime
            .block_on(self.relay.snapshot())
            .expect("the relay task answers")
    }

    /// Ask the relay task for the zone's reads. The answer comes on the
    /// returned receiver, as [`Self::ask_origin`]'s.
    pub fn ask_snapshot(
        &self,
    ) -> std::sync::mpsc::Receiver<Result<RelaySnapshot, shekyl_relay::owner::RelayStopped>> {
        let relay = self.relay.clone();
        asked_on_a_thread(async move { relay.snapshot().await })
    }

    /// Ask the relay task what it holds of `tx`. The answer comes on the
    /// returned receiver, so the test thread may hold the task meanwhile.
    pub fn ask_origin(
        &self,
        tx: TxId,
    ) -> std::sync::mpsc::Receiver<
        Result<Option<shekyl_relay::OriginPublication>, shekyl_relay::owner::RelayStopped>,
    > {
        let relay = self.relay.clone();
        asked_on_a_thread(async move { relay.origin(tx).await })
    }

    pub fn build(build: Build) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("the rig's runtime");
        let clock = ManualClock::new(Tick::new(1_000_000));
        // No accept-rate gate: the loopback admits at a fixed tick.
        let sockets = Sockets::with_clearnet_gate(None);
        let (loopback, dialed) = Loopback::new(sockets.clone(), CEILING);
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
                } else if build.hidden {
                    vec![ConnectorId::Clearnet, ConnectorId::Tor]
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
        let holds: Arc<Mutex<Vec<(Command, Duration)>>> = Arc::default();
        let hold_sink = Arc::clone(&holds);
        let layer = SessionLayer::new(Parts {
            sockets: sockets.clone(),
            config: SessionConfig {
                network_id: NETWORK,
                handshake_within: PerConnector::both(Duration::from_secs(24 * 3600)),
                intervals: Intervals {
                    timed_sync_min: Duration::from_secs(365 * 24 * 3600),
                    timed_sync_jitter: Duration::from_secs(1),
                },
            },
            owners: Owners::<Keys> {
                peers: others.clone(),
                sync: others.clone(),
                relay: port.clone(),
                probes: Some(others.clone()),
                sessions: None,
                established: None,
                holds: Some(Arc::new(move |command, held| {
                    hold_sink.lock().expect("holds").push((command, held));
                })),
            },
            connectors: loopback.clone(),
            timing: timing.clone(),
            tip: tip_rx,
            runtime: runtime.handle().clone(),
            rng: Box::new(SplitMix64::new(0x5eed + 1)),
        });
        let pace = PaceDriver::start(
            layer.clone(),
            clock.clone(),
            timing
                .register(OwnerClass::Housekeeping)
                .expect("the pace driver registers"),
        );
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
            holds,
            tip: tip_tx,
            pace: Mutex::new(Some(pace)),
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

    /// How long each lease on a message of `command` lived, in the order
    /// the leases dropped, on the manual clock.
    pub fn held(&self, command: Command) -> Vec<Duration> {
        self.holds
            .lock()
            .expect("holds")
            .iter()
            .filter(|(held, _)| *held == command)
            .map(|(_, lived)| *lived)
            .collect()
    }

    /// From here the clock moves by [`Self::advance`] alone, for a test
    /// that reads it to the millisecond. A cell that is not the first
    /// after an idle interval then waits for a step: advance by a second
    /// before the traffic the test reads.
    pub fn freeze(&self) {
        drop(self.pace.lock().expect("the pace driver").take());
    }

    /// Advance the manual clock by `by` and let the engine fire what is
    /// due.
    pub fn advance(&self, by: Duration) {
        self.clock
            .advance(u64::try_from(by.as_nanos()).expect("fits"));
        self.nudge.clear().expect("the engine is open");
    }

    /// An inbound channel from `endpoint`, adopted by the layer; the far
    /// side is returned.
    pub fn accept(&self, endpoint: Endpoint) -> Wire {
        let (wire, channel) = self.loopback.accept(endpoint, true);
        self.layer.adopt(channel);
        wire
    }

    /// Run the inbound handshake on `wire` from the far side and wait
    /// until the relay owner holds the session.
    pub fn establish_inbound(&self, wire: &mut Wire) {
        wire.inject_blocking(harness::handshake_request(NETWORK, [9; 32], tip()));
        let heard = wire.read_blocking();
        assert!(
            heard.reply && heard.command == Command::Handshake,
            "expected the handshake reply, got {heard:?}"
        );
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
            let (request, _) = self.read_request(wire);
            wire.inject_blocking(refill_answer(request, Vec::new(), false));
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
        let heard = wire.read_blocking();
        assert!(
            !heard.reply && heard.command == Command::Handshake,
            "the layer wrote its handshake request first, not {heard:?}"
        );
        wire.inject_blocking(harness::handshake_response(
            heard.id,
            NETWORK,
            Vec::new(),
            tip(),
        ));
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
    pub fn read_within(&self, wire: &mut Wire, within: Duration) -> Option<Heard> {
        self.runtime
            .block_on(async { tokio::time::timeout(within, wire.read()).await })
            .ok()
    }

    /// Whatever `wire` has to read by now, after [`SETTLE`]: the whole
    /// messages in it. What is still open across windows stays with the
    /// wire ([`Wire::unfinished`]), and its pushes and dummies are counted.
    pub fn settled(&self, wire: &mut Wire) -> Vec<Heard> {
        self.runtime.block_on(wire.read_settled())
    }

    /// Whether `wire` reads nothing within [`SETTLE`].
    pub fn quiet(&self, wire: &mut Wire) -> bool {
        self.read_within(wire, SETTLE).is_none()
    }

    /// The next frame `wire` reads, which must come: waited for up to
    /// [`WAIT`].
    pub fn read_arrival(&self, wire: &mut Wire, what: &str) -> Heard {
        self.read_within(wire, WAIT)
            .unwrap_or_else(|| panic!("{what} within {WAIT:?}"))
    }

    /// The first of `wires` to read a frame, and the frame, which must come
    /// on one of them: each is looked at in turn until one reads, up to
    /// [`WAIT`].
    pub fn first_to_read(&self, wires: &mut [&mut Wire], what: &str) -> (usize, Heard) {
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

    /// The next message `wire` reads, which must be the 2018 replying to
    /// the far side's request `request`. Waited for up to [`WAIT`].
    pub fn read_answer(&self, wire: &mut Wire, request: u32) -> ResponseTxpoolComplement {
        let heard = self.read_arrival(wire, "an answer");
        assert!(
            heard.reply && heard.command == Command::ResponseTxpoolComplement,
            "expected the complement's reply, got {heard:?}"
        );
        assert_eq!(heard.id, request, "the reply carries its request's id");
        ResponseTxpoolComplement::load(&heard.payload).expect("an answer")
    }

    /// The next message `wire` reads, which must be a 2010: this node
    /// asking. Returns the id it went under, which its answer carries.
    /// Waited for up to [`WAIT`].
    pub fn read_request(&self, wire: &mut Wire) -> (u32, GetTxpoolComplement) {
        let heard = self.read_arrival(wire, "a request");
        assert!(
            !heard.reply && heard.command == Command::GetTxpoolComplement,
            "expected a complement request, got {heard:?}"
        );
        let request = GetTxpoolComplement::load(&heard.payload).expect("a request");
        (heard.id, request)
    }

    /// The next relayed notice `wire` reads, waited for up to [`WAIT`].
    pub fn read_batch(&self, wire: &mut Wire) -> Batch {
        batch_of(&self.read_arrival(wire, "a batch"))
    }

    /// Every relayed notice `wires` read once one of them has read one, which must
    /// come: the first is waited for up to [`WAIT`], then each wire is
    /// drained until it is quiet for [`SETTLE`]. One list per wire, in
    /// order.
    pub fn batches_after_one(&self, wires: &mut [&mut Wire], what: &str) -> Vec<Vec<Batch>> {
        let (at, first) = self.first_to_read(wires, what);
        let mut out: Vec<Vec<Batch>> = vec![Vec::new(); wires.len()];
        out[at].push(batch_of(&first));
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

    /// Every relayed notice `wire` reads until it is quiet for [`SETTLE`].
    /// A carrier dummy is consumed by the reader and never shows here; a
    /// carried stem shows as the stem notice its windows come to.
    pub fn batches(&self, wire: &mut Wire) -> Vec<Batch> {
        let mut out = Vec::new();
        while let Some(received) = self.read_within(wire, SETTLE) {
            out.push(batch_of(&received));
        }
        out
    }

    /// The relayed notice `wire` reads by the time the clock has gone `steps`
    /// minutes on, a minute at a time. Once all `steps` are taken the
    /// batch must come, so that last read waits [`WAIT`]: the bound is
    /// on the manual clock, which never passes `steps` minutes, and a
    /// loaded host that writes the batch late only slows the read. The
    /// reads between steps wait [`SETTLE`], so a batch due early is
    /// taken without stepping further.
    pub fn read_batch_within(&self, wire: &mut Wire, steps: u32) -> Batch {
        for _ in 0..steps {
            if let Some(received) = self.read_within(wire, SETTLE) {
                return batch_of(&received);
            }
            self.advance(Duration::from_secs(60));
        }
        let received = self
            .read_within(wire, WAIT)
            .unwrap_or_else(|| panic!("no batch within {steps} minutes"));
        batch_of(&received)
    }
}

/// `heard` as the relayed notice it must be: a fluff notice's batch, or a
/// stem notice's one transaction. Which it was is the command's to say.
pub fn batch_of(heard: &Heard) -> Batch {
    assert!(!heard.reply, "expected a notice, got {heard:?}");
    match heard.command {
        Command::NewTransactions => Batch {
            txs: NewTransactions::load(&heard.payload).expect("a batch").txs,
            fluff: true,
        },
        Command::StemTransaction => Batch {
            txs: vec![StemTransaction::load(&heard.payload).expect("a stem").tx],
            fluff: false,
        },
        other => panic!("expected a relayed notice, got {other:?}"),
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        // A test that failed while the pool held answers back would leave
        // the task waiting on them: answered here, the rig stops and the
        // failure is reported instead of a hang.
        self.pool.answer_deferred();
        self.pool.release_offers();
        self.pool.release_takes();
        self.relay.stop();
        self.layer.shutdown();
        self.engine.close();
        if !thread::panicking() {
            assert!(
                !self.pool.lapsed.load(std::sync::atomic::Ordering::SeqCst),
                "a gate's hold lapsed before the test let it go: the test did \
                 not prove what it held"
            );
        }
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
        rig.snapshot().noise
    });
    rig
}
