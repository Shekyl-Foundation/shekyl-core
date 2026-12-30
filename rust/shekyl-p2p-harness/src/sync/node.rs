// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One node under test: a real store and ingest service, the daemon's
//! hasher budget and RandomX, the session layer over loopback channels,
//! and the sync owner on the layer's dispatch table through its port.
//!
//! The peers and relay owners are a recorder: nothing in these tests
//! reaches them but a session's establishment and its close, which the
//! recorder keeps so a test can ask how a session ended after its row has
//! left the board.
//!
//! The node's clock is a hand clock: a deadline fires only when a test
//! moves it ([`Node::advance`]).
//!
//! A node started with [`Node::start_mining`] also seats the tip
//! follower's job, reading the state the owner publishes, as the daemon's
//! node does (`shekyl-node`): the follower posts a template only while
//! that state is `Synced`.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use shekyl_block_template::MinerKeys;
use shekyl_bundle_producer::WitnessRing;
use shekyl_chain_ingest::follower::{JobSeat, MinerFeed, NoJob, Posting};
use shekyl_chain_ingest::service::Follow;
use shekyl_chain_ingest::Metrics;
use shekyl_chain_rules::DrawableMemo;
use shekyl_chain_sync::SyncState;
use shekyl_chain_sync_runtime::caps::advertised_tip;
use shekyl_chain_sync_runtime::executor::Executor;
use shekyl_chain_sync_runtime::owner::{self, OwnerParts, Running};
use shekyl_chain_sync_runtime::port;
use shekyl_draw_rng::RelayRng;
use shekyl_levin::{
    GetTxpoolComplement, NewTransactions, PeerlistEntry, ResponseTxpoolComplement, StemTransaction,
};
use shekyl_miner::{FoundBlocks, JobBoard};
use shekyl_p2p_session::{
    AdvertisedTip, Asked, CoreSyncData, DialAim, DialOutcome, Endpoint, Established, Intervals,
    Owners, Parts, PeerOwner, PerConnector, ProbeArrival, ProbeSink, RelayOwner, RelayPlace,
    RelayPlaces, Reply, RequestPlace, SessionConfig, SessionFacts, SessionLayer, SocketId, Taken,
};
use shekyl_peer_policy::InboundCeiling;
use shekyl_timing_engine::{EngineService, ManualClock, OwnerClass, OwnerHandle, Tick};
use shekyl_transport_layer::{CloseKind, ConnectorId, DialEnd, Direction, Sockets};

use super::chain::{own_hasher, Chain};
use super::dial::{PeerDial, SyncPeer};

/// The network every harness node and peer names in its handshake.
pub const NETWORK_ID: [u8; 16] = [0x5a; 16];

/// What the owners that are not under test were told (module docs).
#[derive(Debug, Default, Clone)]
pub struct Record {
    /// Sessions established, in order.
    pub established: Vec<SocketId>,
    /// Sessions a 2002 arrived on, one entry per batch, in order.
    pub transactions: Vec<SocketId>,
    /// Closes, with the cause that won.
    pub closed: Vec<(SocketId, CloseKind)>,
}

impl Record {
    /// Whether `id` was closed, and why.
    #[must_use]
    pub fn closed(&self, id: SocketId) -> Option<CloseKind> {
        self.closed
            .iter()
            .find(|(closed, _)| *closed == id)
            .map(|(_, kind)| *kind)
    }
}

/// The keys the harness node's owners ask with: chain sync's own, and
/// none for the recorder, which asks nothing.
struct HarnessAsks;

impl shekyl_p2p_session::Asks for HarnessAsks {
    type Sync = shekyl_chain_sync_runtime::owner::SyncKey;
    type Relay = ();
    type RelayIntake = ();
}

/// The peers and relay owners, and the probe sink: a recorder. It holds
/// the relay's places on each session and spends none: a place dropped
/// on a live session closes it.
#[derive(Default)]
struct Recorder {
    record: Mutex<Record>,
    places: Mutex<std::collections::HashMap<SocketId, RelayPlaces<()>>>,
}

impl Recorder {
    fn record(&self) -> std::sync::MutexGuard<'_, Record> {
        self.record.lock().expect("the record")
    }
}

impl PeerOwner for Recorder {
    fn disclosure(&self, _connector: ConnectorId) -> Vec<PeerlistEntry> {
        Vec::new()
    }
    fn list_received(&self, _session: &Established, _list: Vec<PeerlistEntry>) {}
    fn on_established(&self, session: &Established) {
        self.record().established.push(session.id());
    }
    fn on_closed(&self, facts: &SessionFacts, end: DialEnd) {
        self.record().closed.push((facts.id, end.cause().kind()));
    }
}

impl RelayOwner for Recorder {
    type Ask = ();
    type Intake = ();

    fn new_transactions(
        &self,
        session: &Established,
        _intake: &(),
        _batch: NewTransactions,
        taken: Taken,
    ) {
        self.record().transactions.push(session.id());
        drop(taken);
    }
    fn stem_transaction(
        &self,
        session: &Established,
        _intake: &(),
        _stem: StemTransaction,
        taken: Taken,
    ) {
        self.record().transactions.push(session.id());
        drop(taken);
    }
    fn txpool_complement(
        &self,
        _session: &Established,
        _request: GetTxpoolComplement,
        asked: Asked,
        taken: Taken,
    ) {
        // An empty pool: a 2010 left unanswered would close the session.
        let empty = Reply::TxpoolComplement(ResponseTxpoolComplement {
            txs: Vec::new(),
            more: false,
        })
        .encode()
        .expect("an empty 2018 encodes");
        let _closed = asked.reply(&empty);
        drop(taken);
    }
    fn txpool_refill(
        &self,
        _session: &Established,
        _intake: &(),
        _key: (),
        _place: RequestPlace<shekyl_p2p_session::Complement, ()>,
        _reply: ResponseTxpoolComplement,
        taken: Taken,
    ) {
        drop(taken);
    }
    fn on_established(&self, session: &Established, places: RelayPlaces<()>) {
        self.places
            .lock()
            .expect("places")
            .insert(session.id(), places);
    }
    fn returned(&self, session: &Established, place: RelayPlace) {
        let mut held = self.places.lock().expect("places");
        let Some(places) = held.get_mut(&session.id()) else {
            return;
        };
        match place {
            RelayPlace::Fluff(place, _) => places.fluff.push(place),
            RelayPlace::Stem { places: back, .. } => places.stems.extend(back),
            RelayPlace::Window { token, .. } => places.window = token,
        }
    }
    fn on_closed(&self, facts: &SessionFacts, _end: DialEnd) {
        let gone = self.places.lock().expect("places").remove(&facts.id);
        drop(gone);
    }
}

impl ProbeSink for Recorder {
    fn probe_arrived(&self, _arrival: ProbeArrival) {}
}

/// The tip follower's job seat on a node that mines (module docs).
pub struct MinerSeat {
    /// The board the follower posts the node's template on.
    pub board: Arc<JobBoard>,
    /// What the follower says the board holds.
    pub posting: tokio::sync::watch::Receiver<Posting>,
    /// The miner's sender, held so the found-block sink stays open.
    _found: FoundBlocks,
}

/// The node (module docs).
pub struct Node {
    /// The node's store and service.
    pub chain: Chain,
    /// The session layer.
    pub layer: SessionLayer<ManualClock>,
    /// The connectors whose channels end at scripted peers.
    pub dial: Arc<PeerDial>,
    /// The node's hand clock.
    pub clock: ManualClock,
    /// The published sync state: the handle a node's consumers read.
    pub state: tokio::sync::watch::Sender<SyncState>,
    /// The boundary's measurements: one sink for ingest and the executor.
    pub metrics: Arc<Metrics>,
    /// The follower's job seat, on a node started to mine.
    pub miner: Option<MinerSeat>,
    /// The pool's owner, on a node started with a pool. It stops after
    /// the service, whose tip follower reads it.
    pool: Option<shekyl_mempool::owner::OwnerThread>,
    recorder: Arc<Recorder>,
    /// Moves the clock to each paced cell's instant: a body of many cells
    /// leaves without the test stepping for it.
    _pace: Box<dyn Send + Sync>,
    engine: EngineService<ManualClock>,
    running: Option<Running>,
    /// What this node claims to its peers, as the layer sends it; the
    /// layer holds the receiver.
    tip: tokio::sync::watch::Sender<AdvertisedTip>,
    next_ip: u8,
}

/// Starts what moves a node's hand clock to the instant each paced cell is
/// due, and returns it to be held for the node's life. A session paces its
/// cells on the engine's clock, and on a hand clock only a message's first
/// cell would leave. The caller builds it from the session crate's rig
/// (`shekyl_p2p_session::harness::PaceDriver`), which is test-only and so
/// is not this library's to name.
pub type Pace =
    fn(SessionLayer<ManualClock>, ManualClock, OwnerHandle<ManualClock>) -> Box<dyn Send + Sync>;

impl Node {
    /// Start a node over a fresh store under `rules`, holding the `before`
    /// steps first. `rng` is the sync owner's draw; `session_rng` is the
    /// session layer's, for its nonces and timed-sync jitter. They are two
    /// sequences: the layer's is not the owner's. `pace` keeps the hand
    /// clock at the send pace ([`Pace`]). Call from inside a
    /// multi-thread runtime.
    ///
    /// # Panics
    ///
    /// A part does not start.
    pub async fn start<R, S>(
        tag: &str,
        rules: shekyl_chain_ingest::ChainRules,
        before: &[super::chain::Step],
        permits: usize,
        rng: R,
        session_rng: S,
        pace: Pace,
    ) -> Self
    where
        R: RelayRng + Send + 'static,
        S: RelayRng + Send + 'static,
    {
        Self::start_seated(
            tag,
            rules,
            before,
            permits,
            rng,
            session_rng,
            pace,
            None,
            None,
            false,
        )
        .await
    }

    /// [`Node::start`], with a pool: a real owner over the node's store,
    /// which the tip follower reads and whose shown rows a compact block
    /// resolves from, as the daemon's node wires it.
    ///
    /// # Panics
    ///
    /// A part does not start.
    pub async fn start_pooled<R, S>(
        tag: &str,
        rules: shekyl_chain_ingest::ChainRules,
        before: &[super::chain::Step],
        permits: usize,
        rng: R,
        session_rng: S,
        pace: Pace,
    ) -> Self
    where
        R: RelayRng + Send + 'static,
        S: RelayRng + Send + 'static,
    {
        Self::start_seated(
            tag,
            rules,
            before,
            permits,
            rng,
            session_rng,
            pace,
            None,
            None,
            true,
        )
        .await
    }

    /// [`Node::start`], with the tip follower's job seated: templates pay
    /// `keys`, and the follower reads the state the owner publishes.
    ///
    /// # Panics
    ///
    /// A part does not start.
    #[expect(
        clippy::too_many_arguments,
        reason = "a node's parts, each its own: none is another's default"
    )]
    pub async fn start_mining<R, S>(
        tag: &str,
        rules: shekyl_chain_ingest::ChainRules,
        before: &[super::chain::Step],
        permits: usize,
        rng: R,
        session_rng: S,
        pace: Pace,
        keys: MinerKeys,
    ) -> Self
    where
        R: RelayRng + Send + 'static,
        S: RelayRng + Send + 'static,
    {
        Self::start_seated(
            tag,
            rules,
            before,
            permits,
            rng,
            session_rng,
            pace,
            Some(keys),
            None,
            false,
        )
        .await
    }

    /// Stop this node and start it again over the same store, as a daemon
    /// restarts: the store holds what it held, and the sync owner, the
    /// session layer and every session start empty. `rng`, `session_rng`
    /// and `pace` are the new run's. A node started with
    /// [`Node::start_mining`] restarts without its miner.
    ///
    /// # Panics
    ///
    /// A part does not stop, or does not start again.
    pub async fn restart<R, S>(
        self,
        tag: &str,
        permits: usize,
        rng: R,
        session_rng: S,
        pace: Pace,
    ) -> Self
    where
        R: RelayRng + Send + 'static,
        S: RelayRng + Send + 'static,
    {
        let rules = self.chain.rules;
        let dir = self.stop_keeping().await;
        Self::start_seated(
            tag,
            rules,
            &[],
            permits,
            rng,
            session_rng,
            pace,
            None,
            Some(dir),
            false,
        )
        .await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "a node's parts, each its own: none is another's default"
    )]
    async fn start_seated<R, S>(
        tag: &str,
        rules: shekyl_chain_ingest::ChainRules,
        before: &[super::chain::Step],
        permits: usize,
        rng: R,
        session_rng: S,
        pace: Pace,
        keys: Option<MinerKeys>,
        reopen: Option<tempfile::TempDir>,
        pooled: bool,
    ) -> Self
    where
        R: RelayRng + Send + 'static,
        S: RelayRng + Send + 'static,
    {
        // A hasher of this node's own: its own cap and its own ranked
        // list, as each daemon has.
        let own = own_hasher(permits);
        let metrics = Arc::clone(&own.metrics);
        let sync_pow = own.pow.clone();
        // The published state, as the node's handle holds it.
        let state = tokio::sync::watch::Sender::new(SyncState::NoView);
        let (follow, miner) = match keys {
            None => (Follow::default(), None),
            Some(keys) => {
                let board = Arc::new(JobBoard::new());
                let (found, inbox) = shekyl_miner::found_blocks();
                let (posting_tx, posting) =
                    tokio::sync::watch::channel(Posting::Withdrawn(NoJob::Starting));
                let seat = JobSeat {
                    board: Arc::clone(&board),
                    keys: Some(keys),
                    miner: MinerFeed {
                        found: inbox,
                        sync: state.subscribe(),
                    },
                    posting: posting_tx,
                    asks: Arc::default(),
                    witness: Arc::new(WitnessRing::new(rules.trust().network_id())),
                };
                let follow = Follow {
                    job: Some(seat),
                    ..Follow::default()
                };
                (
                    follow,
                    Some(MinerSeat {
                        board,
                        posting,
                        _found: found,
                    }),
                )
            }
        };
        let (chain, pool) = match (reopen, pooled) {
            (None, false) => (Chain::empty_following(tag, rules, own, follow), None),
            (None, true) => {
                let (chain, owner) = Chain::empty_pooled(tag, rules, own, follow);
                (chain, Some(owner))
            }
            (Some(dir), _) => (Chain::following_in(dir, rules, own, follow), None),
        };
        chain.apply(before).await;

        let clock = ManualClock::new(Tick::new(1));
        let engine = EngineService::start(clock.clone());
        let timing = engine.handle();
        let timer = timing.register(OwnerClass::Sync).expect("registered");
        let executor = Arc::new(Executor::new(sync_pow));
        // The handshake's tip and the section caps, as the daemon's node
        // publishes them: read from one snapshot on every change.
        let mut tips = chain.service.watch_tip().await.expect("the tip watch");
        tips.borrow_and_update();
        let mut memo = DrawableMemo::new();
        let first =
            advertised_tip(&chain.store, &rules, &mut memo).expect("the tip and its caps read");
        let (tip_tx, tip_rx) = tokio::sync::watch::channel(first);
        {
            let tip_tx = tip_tx.clone();
            let store = Arc::clone(&chain.store);
            tokio::spawn(async move {
                while tips.changed().await.is_ok() {
                    tips.borrow_and_update();
                    let next = advertised_tip(&store, &rules, &mut memo)
                        .expect("the tip and its caps read");
                    tip_tx.send_replace(next);
                }
            });
        }
        // No accept-rate gate: the harness admits at a fixed tick.
        let sockets = Sockets::with_clearnet_gate(None);
        let dial = Arc::new(PeerDial::new(
            sockets.clone(),
            NETWORK_ID,
            InboundCeiling::Bounded(64),
        ));
        let recorder = Arc::new(Recorder::default());
        let (sync_port, inbound) = port::port();
        let layer = SessionLayer::new(Parts {
            sockets,
            config: SessionConfig {
                network_id: NETWORK_ID,
                handshake_within: PerConnector::both(Duration::from_secs(24 * 3600)),
                // A hand clock: the timed sync never falls due on its own.
                intervals: Intervals {
                    timed_sync_min: Duration::from_secs(365 * 24 * 3600),
                    timed_sync_jitter: Duration::from_secs(1),
                },
            },
            owners: Owners::<HarnessAsks> {
                peers: Arc::clone(&recorder) as Arc<dyn PeerOwner>,
                sync: Arc::new(sync_port),
                relay: Arc::clone(&recorder) as Arc<dyn RelayOwner<Ask = (), Intake = ()>>,
                probes: Some(Arc::clone(&recorder) as Arc<dyn ProbeSink>),
                sessions: None,
                established: None,
                holds: None,
            },
            connectors: Arc::clone(&dial) as Arc<dyn shekyl_p2p_session::Dial>,
            timing: timing.clone(),
            tip: tip_rx,
            runtime: tokio::runtime::Handle::current(),
            rng: Box::new(session_rng),
        });
        let parts = OwnerParts {
            store: Arc::clone(&chain.store),
            door: chain.service.door(),
            alarm: chain.service.alarm(),
            tips: chain.service.watch_tip().await.expect("the tip watch"),
            latch: chain.service.watch_latch().await.expect("the latch watch"),
            executor,
            timer,
            rules,
            requesting: shekyl_chain_sync::Requesting::On,
            // A harness node is on an open network: no peer list is closed,
            // so it has no view until its opening resolves.
            declaration: shekyl_chain_sync::Declaration::Open,
            rng,
            inbound,
            state: state.clone(),
            // The owner publishes on the chain's own channel; the chain
            // keeps the sender alive, so the owner holds a second one.
            frontier: chain.frontier.clone(),
        };
        // The owner's log lines carry the node's tag.
        let span = tracing::info_span!("node", tag);
        let running = span
            .in_scope(|| owner::spawn(parts))
            .expect("the owner row");
        let pace = pace(
            layer.clone(),
            clock.clone(),
            timing
                .register(OwnerClass::Sync)
                .expect("the pace driver registers"),
        );
        Self {
            chain,
            layer,
            dial,
            clock,
            _pace: pace,
            state,
            metrics,
            miner,
            pool,
            recorder,
            engine,
            running: Some(running),
            tip: tip_tx,
            next_ip: 1,
        }
    }

    /// Dial a scripted peer and keep the session. `claim` is what the
    /// peer answers the handshake with; `None` claims this node's own tip,
    /// a peer level with us and so no source. Returns once the owners
    /// hold the session.
    ///
    /// # Panics
    ///
    /// The dial or the handshake failed.
    pub async fn connect(
        &mut self,
        peer: Box<dyn SyncPeer>,
        claim: Option<CoreSyncData>,
    ) -> SocketId {
        let (ip, endpoint) = self.next_endpoint(Direction::Outbound);
        self.dial
            .expect(ip, peer, claim.unwrap_or_else(|| self.level()));
        let dialed = self.layer.connect(endpoint).await.expect("admitted");
        let id = dialed.id();
        let outcome = dialed
            .handshake(DialAim::Keep)
            .await
            .expect("the handshake passes");
        assert!(matches!(outcome, DialOutcome::Kept { .. }));
        id
    }

    /// A scripted peer that dialed this node, its handshake request
    /// claiming `claim` (`None` claims this node's own tip, a peer level
    /// with us and so no source). Returns once the session is established.
    ///
    /// # Panics
    ///
    /// The channel was not admitted, or the handshake did not complete.
    pub async fn accept(
        &mut self,
        peer: Box<dyn SyncPeer>,
        claim: Option<CoreSyncData>,
    ) -> SocketId {
        let (_, endpoint) = self.next_endpoint(Direction::Inbound);
        // The far side's first frame is injected with a blocking send, so
        // the channel is opened off the runtime's worker threads.
        let dial = Arc::clone(&self.dial);
        let claim = claim.unwrap_or_else(|| self.level());
        let channel = tokio::task::spawn_blocking(move || dial.accept(endpoint, peer, claim))
            .await
            .expect("the accept thread ends")
            .expect("admitted");
        let id = channel.open.id();
        self.layer.adopt(channel);
        assert!(
            self.wait(Duration::from_secs(10), |node| node
                .layer
                .board()
                .get(id)
                .is_some_and(|row| row.established()))
                .await,
            "the inbound handshake did not complete"
        );
        id
    }

    /// The claim of a peer level with this node: its own tip, or genesis
    /// alone before the chain reports one. A claim of no chain at all is
    /// refused by the sync owner (`PayloadRefused::Height`), so a scripted
    /// peer that is to be no source claims this instead.
    fn level(&self) -> CoreSyncData {
        self.tip.borrow().sync.clone()
    }

    fn next_endpoint(&mut self, direction: Direction) -> (IpAddr, Endpoint) {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, self.next_ip));
        self.next_ip += 1;
        (
            ip,
            Endpoint::Clearnet {
                ip,
                port: 18080,
                direction,
            },
        )
    }

    /// The published sync state.
    ///
    /// # Panics
    ///
    /// The node was stopped.
    #[must_use]
    pub fn state(&self) -> SyncState {
        *self.running.as_ref().expect("running").state().borrow()
    }

    /// Whether the model reads the latch as set.
    ///
    /// # Panics
    ///
    /// The node was stopped.
    #[must_use]
    pub fn alarm(&self) -> bool {
        *self.running.as_ref().expect("running").alarm().borrow()
    }

    /// The model's view (CS-5 §7), as the owner last published it.
    ///
    /// # Panics
    ///
    /// The node was stopped.
    #[must_use]
    pub fn view(&self) -> shekyl_chain_sync::SyncView<SocketId> {
        self.running
            .as_ref()
            .expect("running")
            .view()
            .borrow()
            .clone()
    }

    /// How far behind the owner says this node's clock appears to be.
    ///
    /// # Panics
    ///
    /// The node was stopped.
    #[must_use]
    pub fn clock_behind(&self) -> Option<Duration> {
        *self
            .running
            .as_ref()
            .expect("running")
            .clock_behind()
            .borrow()
    }

    /// Wait until `done` holds, at most `limit`. `true` when it held.
    pub async fn wait(&self, limit: Duration, mut done: impl FnMut(&Self) -> bool) -> bool {
        let started = Instant::now();
        while !done(self) {
            // Always, quiet or not: no more caches than the cap (HA-R5).
            {
                let resident = self.chain.own.hasher.resident();
                let resident = resident.borrow();
                assert!(
                    resident.caches.len() <= shekyl_hasher::CAP,
                    "more caches than the cap: {resident:?}"
                );
            }
            if started.elapsed() > limit {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        true
    }

    /// The node's tip as a block count.
    #[must_use]
    pub fn count(&self) -> u64 {
        self.chain.tip().map_or(0, |(count, _, _)| count)
    }

    /// Whether `id` was closed, and why: the recorder's, which outlives
    /// the board's row.
    #[must_use]
    pub fn closed(&self, id: SocketId) -> Option<CloseKind> {
        self.recorder.record().closed(id)
    }

    /// What the peers and relay owners were told, so far.
    #[must_use]
    pub fn record(&self) -> Record {
        self.recorder.record().clone()
    }

    /// Close `id` as this node's own close.
    pub fn close(&self, id: SocketId) {
        self.layer.close(id, DialEnd::local_close());
    }

    /// Move the hand clock by `by`, and have the engine read it.
    ///
    /// # Panics
    ///
    /// The engine is gone.
    pub fn advance(&self, by: Duration) {
        self.clock
            .advance(u64::try_from(by.as_nanos()).unwrap_or(u64::MAX));
        // The engine blocks on a hand clock until a command arrives: an
        // owner of the test's arms past now, which wakes it to poll.
        let nudge = self
            .engine
            .handle()
            .register(OwnerClass::Sync)
            .expect("registered");
        nudge.arm(Tick::new(u64::MAX)).expect("armed");
        let _gone = nudge.deregister();
    }

    /// The machine sleeps for `by`: the hand clock's sleep total grows and
    /// its instant stays, as across a real sleep. The engine does not wake.
    pub fn sleep_machine(&self, by: Duration) {
        self.clock
            .sleep(u64::try_from(by.as_nanos()).unwrap_or(u64::MAX));
    }

    /// How the node's owner ended, once it has: `None` while it runs.
    ///
    /// # Panics
    ///
    /// The node was stopped.
    #[must_use]
    pub fn ended(&self) -> tokio::sync::watch::Receiver<Option<owner::Ended>> {
        self.running.as_ref().expect("a running node").ended()
    }

    /// Close the node's timing engine under its running owner, as if the
    /// process's engine had gone: the owner ends on its own.
    pub fn close_engine(&self) {
        self.engine.close();
    }

    /// Push `frame` into `id`'s channel as its peer, from a blocking
    /// thread: the channel's send blocks.
    ///
    /// # Panics
    ///
    /// The blocking task panicked.
    pub async fn inject(&self, id: SocketId, frame: Vec<u8>) -> bool {
        let dial = Arc::clone(&self.dial);
        tokio::task::spawn_blocking(move || dial.inject(id, frame))
            .await
            .expect("the inject returns")
    }

    /// The RandomX hashes the node's boundary has run.
    #[must_use]
    pub fn hashes(&self) -> u64 {
        self.chain.own.pow.artifact().hashes
    }

    /// Stop the owner, the layer and the service, and remove the store.
    pub async fn stop(self) {
        self.stop_keeping()
            .await
            .close()
            .expect("remove the store's directory");
    }

    /// [`Self::stop`], keeping the store's directory for a restart.
    async fn stop_keeping(mut self) -> tempfile::TempDir {
        if let Some(running) = self.running.take() {
            tokio::task::spawn_blocking(move || running.stop(Duration::from_secs(10)))
                .await
                .expect("the owner stops");
        }
        self.layer.shutdown();
        self.engine.close();
        let Self { chain, pool, .. } = self;
        let dir = chain.stop_keeping().await;
        if let Some(owner) = pool {
            tokio::task::spawn_blocking(move || owner.stop())
                .await
                .expect("the pool owner stops");
        }
        dir
    }

    fn pool_door(&self) -> shekyl_mempool::owner::OperatorDoor {
        self.pool
            .as_ref()
            .expect("a node started with a pool")
            .operator()
    }

    /// Admit `tx` to this node's pool on a stem: held, not shown.
    ///
    /// # Panics
    ///
    /// The node has no pool, or the pool does not admit `tx`.
    pub async fn pool_stem(&self, tx: shekyl_wire::Transaction) {
        super::pool::stem(&self.pool_door(), tx).await;
    }

    /// Show `txid`, as the relay does when it fluffs it.
    ///
    /// # Panics
    ///
    /// The node has no pool.
    pub fn pool_show(&self, txid: shekyl_types::TxHash) {
        self.pool
            .as_ref()
            .expect("a node started with a pool")
            .node()
            .shown(txid);
    }

    /// Admit `tx` to this node's pool and show it, and wait until the
    /// pool records it shown.
    ///
    /// # Panics
    ///
    /// The node has no pool, the pool does not admit `tx`, or it is not
    /// shown within the bound.
    pub async fn pool_shown(&self, tx: shekyl_wire::Transaction) {
        let txid = tx.txid_parts().hash;
        self.pool_stem(tx).await;
        self.pool_show(txid);
        let shown = tokio::time::timeout(Duration::from_secs(120), async {
            while self.pool_record(&txid).await != Some(true) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(shown.is_ok(), "the pool did not show {txid:?}");
    }

    /// The pool's record of `txid`: `Some(shown)` while it holds it.
    ///
    /// # Panics
    ///
    /// The node has no pool, or the pool does not answer.
    pub async fn pool_record(&self, txid: &shekyl_types::TxHash) -> Option<bool> {
        super::pool::record(&self.pool_door(), txid).await
    }
}
