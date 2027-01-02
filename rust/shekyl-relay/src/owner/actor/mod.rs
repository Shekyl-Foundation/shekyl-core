// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The relay task: the zone, its driver, the carrier queues, the floor
//! watch and the session map, owned by one task and reached by
//! [`Cmd`]. This is `levin_notify.cpp`'s strand with the callbacks made
//! direct calls (`P2P_3_REMNANT_CUTOVER_BRIEF.md` §2.1, "Relay dispatch").
//!
//! Four things wake it: the node's sync watch turning (a held origin
//! becomes due the moment the node is synchronised, RX-2), a question from
//! a handle, a command from a port, a handle or the pool, and the timing
//! engine at the zone's `next_wake`. After any of them the wake is
//! re-armed at the zone's new `next_wake`.
//!
//! **The relay's state is all the task's** (`OWNERSHIP_ROUND.md` package
//! 8). It holds each session's pool door and each batch with the pool
//! ([`batch`]), and nothing it holds is behind a lock. A read is a
//! question to it ([`RelayHandle::snapshot`], [`RelayHandle::origin`]),
//! answered from its state as the question arrives (`OW-R2`). It parses no
//! peer's bytes: what a session receives is charged and parsed on the
//! session's own task, and the task hands it on. It waits on no other
//! owner: the pool's answers and reads come back to it as messages.
//!
//! **What reaches it, and what bounds each** (`OW-R4`). The commands
//! ([`Cmd`]) share one inbox, which takes every send; each kind is bounded
//! upstream, as its rustdoc says, so the inbox needs no bound of its own
//! and a sender, the pool's thread among them, never waits on it. The
//! questions have their own inbox of [`QUESTIONS`]; a reader past that
//! waits for room on its own task, and no thread blocks. The task takes,
//! in this order, a turn of the node's sync state, a question, a command,
//! and the zone's wake, one at a time: a busy inbox does not delay hearing
//! that the node fell behind.
//!
//! **Its longest step** (`OW-R2`), measured on the floor device (a
//! Raspberry Pi 4, 2026-12-27; `OWNERSHIP_ROUND.md` package 8): 3.3 ms,
//! one pool answer, with ten sessions sending full 2002 batches and a
//! refill answering; a batch's step took at most 1.4 ms. A question waits
//! at most that long behind the step in hand, and the carrier's ticks, 37
//! or 38 a 90 s run, ran at most 0.30 ms late.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use shekyl_draw_rng::RelayRng;
use shekyl_levin::PayloadError;
use shekyl_p2p_session::{
    Asking, Carried, Complement, Direction, Established, Fluff, Handed, NoticePlace, RelayPlace,
    RelayPlaces, RequestPlace, SocketId, Stem, StemKey, Taken, WindowOutcome, WindowToken,
};
use shekyl_relay_privacy::params::{DandelionParams, MIN_PROVISIONED_OUT_PEERS};
use shekyl_relay_privacy::schedule::{Millis, PeerDirection};
use shekyl_relay_privacy::stem_map::ConnectionId;
use shekyl_timing_engine::{Clock, EngineError, Handle, OwnerClass, OwnerHandle, Tick};
use tokio::sync::{mpsc, oneshot, watch};

use super::pool::{Admit, Arrival, Charged, PoolDoor, SessionDoor};
use super::port::Port;
pub(crate) use batch::Received;
use batch::{BatchKey, Batches};
use refill::Refill;

mod batch;
mod effects;
mod refill;
mod refill_drive;
use super::snapshot::RelaySnapshot;
use crate::driver::Driver;
use crate::floor_diag::{AchievedOutConnections, FloorTransition, FloorWatch};
use crate::graph::{
    ConnectorId, OriginPublication, OriginVerdict, Relay, RelayNewError, StanceTurn, StemWork,
    SyncPosition, SyncStance, TxBlob,
};
use crate::noise_queue::{NoiseQueues, WINDOW};
use crate::stem_watch::TxId;

/// The zone a node runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayConfig {
    /// Outgoing stem connections per epoch.
    pub stems: usize,
    /// The epoch floor, seconds.
    pub min_epoch_secs: u32,
    /// Added to the floor at each draw, up to this many seconds.
    pub epoch_jitter_secs: u32,
    /// Whether the zone runs the covert carrier. Development only
    /// (`dev-relay-cover`); a shipped node never sets it.
    pub noise: bool,
    /// The connectors this node built. The zone's embargo timers and its
    /// hidden slot are derived from their declarations.
    pub connectors: Vec<ConnectorId>,
}

impl RelayConfig {
    /// The inherited zone: two stems, a ten-minute epoch with up to thirty
    /// seconds of jitter (`DandelionParams::inherited`), the carrier off
    /// unless asked.
    #[must_use]
    pub fn inherited(connectors: Vec<ConnectorId>, noise: bool) -> Self {
        Self {
            stems: 2,
            min_epoch_secs: 600,
            epoch_jitter_secs: 30,
            noise,
            connectors,
        }
    }
}

/// What the owner is built with.
pub struct RelayParts<C: Clock + Clone + Send + Sync + 'static> {
    /// The zone.
    pub config: RelayConfig,
    /// The node's pool.
    pub pool: Arc<dyn PoolDoor>,
    /// The node's sync position, as the chain publishes it.
    pub node_sync: watch::Receiver<SyncPosition>,
    /// The timing engine the wake registers with.
    pub timing: Handle<C>,
    /// Where the task runs.
    pub runtime: tokio::runtime::Handle,
    /// The zone's draws. `SecureRelayRng` in production.
    pub rng: Box<dyn RelayRng + Send>,
    /// Who hears the hop-0 verdict for a local origin: the managed Tor
    /// supervisor (`GS-Q3`). `None` when none runs.
    pub verdict: Option<VerdictSink>,
}

/// Where the relay reports its hop-0 verdict for a local origin: the value
/// at start, then each change. Called from the relay's task: it must not
/// block.
pub type VerdictSink = Arc<dyn Fn(OriginVerdict) + Send + Sync>;

/// Why the owner did not start.
#[derive(Debug)]
pub enum RelayStartError {
    /// `min_epoch_secs` was zero: no epoch can be drawn.
    ZeroEpoch,
    /// The zone refused its configuration.
    Zone(RelayNewError),
    /// The timing engine refused the registration: it is closing.
    Timing(EngineError),
}

impl std::fmt::Display for RelayStartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroEpoch => f.write_str("the relay epoch floor is zero"),
            Self::Zone(err) => write!(f, "the relay zone refused its configuration: {err:?}"),
            Self::Timing(err) => write!(f, "the timing engine refused the relay owner: {err:?}"),
        }
    }
}

impl std::error::Error for RelayStartError {}

/// The owner, started: its seat for the session layer and its handle for
/// the node.
pub struct Started {
    /// Goes to `Owners::relay`.
    pub port: Arc<Port>,
    /// Stays with the node.
    pub handle: RelayHandle,
}

/// The relay task has stopped: a question to it has no answer. The node
/// stops it last, so a read that finds it stopped is a read during the
/// node's stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayStopped;

impl std::fmt::Display for RelayStopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the relay task has stopped")
    }
}

impl std::error::Error for RelayStopped {}

/// How many questions the task holds unanswered: a reader past that waits
/// for room on its own task. The readers are the RPC's calls, each asking
/// one question and waiting for its answer, so the RPC's own bound on its
/// calls holds them first.
pub const QUESTIONS: usize = 64;

/// A read, asked of the task and answered from its state as it arrives.
enum Question {
    /// The zone's reads.
    Snapshot(oneshot::Sender<RelaySnapshot>),
    /// This node's judgment of `tx`.
    Origin {
        tx: TxId,
        answer: oneshot::Sender<Option<OriginPublication>>,
    },
}

/// The node's end of the owner.
#[derive(Clone, Debug)]
pub struct RelayHandle {
    inbox: mpsc::UnboundedSender<Cmd>,
    questions: mpsc::Sender<Question>,
}

impl RelayHandle {
    /// A transaction this node originated: it stems from here. `true` when
    /// the relay took it; `false` when the owner has stopped, which is the
    /// one case the pool shows the transaction itself (RX-2).
    pub fn relay_local(&self, tx: TxId, blob: Vec<u8>) -> bool {
        self.inbox
            .send(Cmd::Local {
                tx,
                blob: blob.into(),
            })
            .is_ok()
    }

    /// Transactions that left the pool: their relay state is released.
    pub fn departed(&self, txs: Vec<TxId>) {
        let _gone = self.inbox.send(Cmd::Departed(txs));
    }

    /// The zone's reads, as the task answers them when it takes the
    /// question. The read waits behind the task's queue, on the caller's
    /// own task: no thread blocks.
    ///
    /// # Errors
    ///
    /// [`RelayStopped`]: the task has ended, before or while it was asked.
    pub async fn snapshot(&self) -> Result<RelaySnapshot, RelayStopped> {
        let (answer, read) = oneshot::channel();
        self.questions
            .send(Question::Snapshot(answer))
            .await
            .map_err(|_| RelayStopped)?;
        read.await.map_err(|_| RelayStopped)
    }

    /// This node's judgment of `tx`, judged on the task's clock when it
    /// takes the question: `None` when the zone holds no origin row for it,
    /// once it has fluffed, and for a relay position. The read waits behind
    /// the task's queue, on the caller's own task: no thread blocks. "No
    /// row" counts every command posted before the question was asked, so
    /// a local origin the pool admitted before it is read as held.
    ///
    /// # Errors
    ///
    /// [`RelayStopped`]: the task has ended, before or while it was asked.
    /// That is not "no row": a stopped task holds no rows to read.
    pub async fn origin(&self, tx: TxId) -> Result<Option<OriginPublication>, RelayStopped> {
        let (answer, read) = oneshot::channel();
        self.questions
            .send(Question::Origin { tx, answer })
            .await
            .map_err(|_| RelayStopped)?;
        read.await.map_err(|_| RelayStopped)
    }

    /// End the task. Sessions established after this are not relayed to.
    /// The places it holds drop with it, which closes every session still
    /// open that it held places on: the network stops its sessions first.
    pub fn stop(&self) {
        let _gone = self.inbox.send(Cmd::Stop);
    }
}

/// The relay's key for a 2010 it sends: the refill request's number. It
/// comes back with the 2018 that answers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RefillKey(u64);

/// One established session as the task holds it: the session, its door
/// to the pool, and the places and window token the relay has on it.
pub(super) struct Seat {
    pub(super) session: Established,
    /// Held for its drop, which closes the session at the pool and takes
    /// the offers waiting there. A charge offers itself; nothing reads the
    /// door.
    #[expect(
        dead_code,
        reason = "held for its drop, which closes the session at the pool"
    )]
    pub(super) door: SessionDoor,
    /// 2002's places that are home.
    pub(super) fluff: Vec<NoticePlace<Fluff>>,
    /// 2019's places that are home.
    pub(super) stems: Vec<NoticePlace<Stem>>,
    /// 2010's places that are home.
    pub(super) complement: Vec<RequestPlace<Complement, RefillKey>>,
    /// The window token: home, or spent on a window of a carrier
    /// channel. Never spent when the zone does not carry, and never
    /// dropped while the session is open.
    pub(super) window: SeatWindow,
}

/// Where a session's window token is.
pub(super) enum SeatWindow {
    /// Home: the next tick of its channel spends it.
    Home(WindowToken),
    /// Spent on a window of the carrier's `channel`. It comes back with
    /// what that window did ([`WindowOutcome`]), and the line for the
    /// window is written then, from the outcome.
    Spent {
        /// The channel whose tick spent it.
        channel: usize,
    },
}

/// The line for one carrier window, written when its token comes back:
/// a window the session cut, at the instant it cut it, or a window it
/// refused. Channel, instant and size only: the realised cadence is read
/// from these lines (`DAEMON_RELAY_PRIVACY.md` §97), and no line says
/// whether a window carried a stem or dummies.
fn window_line(channel: usize, outcome: WindowOutcome) {
    match outcome {
        WindowOutcome::Cut { at } => tracing::debug!(
            channel,
            at_ns = at.get(),
            bytes = WINDOW.bytes(),
            "a carrier window was written"
        ),
        WindowOutcome::NotCut => tracing::debug!(channel, "a carrier window was refused"),
    }
}

/// A stem out on a session, until its verdict.
pub(super) struct Out {
    pub(super) stem: StemWork,
    /// The session it was handed to.
    pub(super) session: ConnectionId,
    /// A held transaction's looped stem sent on as on a first receipt
    /// ([`Actor::route_loop`]): the hold and its embargo stand, so its
    /// verdict records nothing in the zone.
    pub(super) forward: bool,
}

/// The keys stems are handed over under: one a stem, never reused.
#[derive(Debug, Default)]
pub(super) struct StemKeys(u64);

impl StemKeys {
    pub(super) fn mint(&mut self) -> StemKey {
        self.0 = self.0.wrapping_add(1);
        StemKey::new(self.0)
    }
}

/// What reaches the task. Each kind names what bounds it (`OW-R4`).
pub(super) enum Cmd {
    /// A session completed its handshake, with the relay's places on it
    /// and its door to the pool. Once a session.
    Established(Established, RelayPlaces<RefillKey>, SessionDoor),
    /// A place, a stem's verdict or the window token came back. At most
    /// the places the relay holds on the session, a fixed number each.
    Returned(SocketId, RelayPlace),
    /// A session is gone. Once a session.
    Closed(SocketId),
    /// What a fluff notice (2002) or a stem notice (2019) carried, charged
    /// and parsed by the session's task, with the permit its delivery
    /// took: the task hands it to the pool. The permit travels with it, so
    /// a session has at most one in the inbox: the session reads its next
    /// message only once the task has taken this one.
    Offer {
        session: Established,
        received: Vec<Received>,
        arrival: Arrival,
        taken: Taken,
    },
    /// The pool's answer to one transaction of the batch `batch`. `blob` is
    /// the relayed bytes for a received batch, and `None` for a refill's,
    /// which is never relayed again. One for each transaction the pool
    /// holds charged: at most a session's bound at the pool, in bytes, by
    /// the shortest transaction, for each session.
    Answered {
        batch: BatchKey,
        admit: Admit,
        blob: Option<TxBlob>,
    },
    /// A transaction this node originated. One for each the pool admits
    /// from the node's own submit, which the operator's bound at the pool
    /// holds.
    Local { tx: TxId, blob: TxBlob },
    /// Transactions that left the pool. One for each departure the pool's
    /// thread tells, each naming at most what the pool held.
    Departed(Vec<TxId>),
    /// A 2018: the refill answer to the 2010 this node sent on this
    /// session under `key`, its transactions charged and parsed by the
    /// session's task, with the 2010's place back. The session layer admits
    /// a 2018 only as the reply to a 2010 the node sent, and one is open at
    /// a time: at most one.
    Refill {
        session: Established,
        key: RefillKey,
        place: RequestPlace<Complement, RefillKey>,
        received: Vec<Result<Box<dyn Charged>, Admit>>,
        more: bool,
        taken: Taken,
    },
    /// The pool's read of what it shows came back, made into the 2010 for
    /// `session`. At most one for each session a refill round drew while
    /// the pool had not yet answered the read before.
    RefillRead {
        session: ConnectionId,
        request: Result<Asking<Complement>, PayloadError>,
    },
    /// An origin question the zone held no row for when the task took
    /// it, asked again behind every command posted before it was asked:
    /// the local origin of a transaction the pool has just admitted may
    /// still wait in the inbox, and a row not yet made is not "untracked".
    /// At most [`QUESTIONS`]: the task takes no question while that many
    /// wait here.
    Origin {
        tx: TxId,
        answer: oneshot::Sender<Option<OriginPublication>>,
    },
    /// End the task. Once.
    Stop,
}

/// The zone's name for a session: the socket id, little-endian, in the
/// first eight bytes. The nil id stays "this node" (`Relay`'s local
/// origin), which no socket id maps to: zero is not a socket id.
#[must_use]
pub fn connection_id(id: SocketId) -> ConnectionId {
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&id.get().to_le_bytes());
    ConnectionId::from_bytes(bytes)
}

/// The carrier's lanes as the task holds them: each with the stem it has
/// out on its session.
type Carrier = NoiseQueues<Carried>;

/// Start the owner on `parts.runtime`.
///
/// # Errors
/// [`RelayStartError`]: the zone refused the configuration, or the timing
/// engine is closing.
pub fn start<C: Clock + Clone + Send + Sync + 'static>(
    parts: RelayParts<C>,
) -> Result<Started, RelayStartError> {
    let RelayParts {
        config,
        pool,
        node_sync,
        timing,
        runtime,
        verdict,
        mut rng,
    } = parts;
    if config.min_epoch_secs == 0 {
        return Err(RelayStartError::ZeroEpoch);
    }
    let owner = timing
        .register(OwnerClass::Relay)
        .map_err(RelayStartError::Timing)?;
    let clock = owner.clock().clone();
    let now = millis(clock.now());
    // The epoch scheduler reads only this pair; embargo timers are built per
    // connector inside `Relay::new`, from the declarations.
    let params = DandelionParams {
        min_epoch_secs: config.min_epoch_secs,
        epoch_jitter_secs: config.epoch_jitter_secs,
        ..DandelionParams::inherited()
    };
    let zone = Relay::new(
        params,
        config.stems,
        config.noise,
        &config.connectors,
        now,
        &mut *rng,
    )
    .map_err(RelayStartError::Zone)?;
    // The carrier's lanes exist exactly when the zone carries.
    let noise = config.noise.then(|| Carrier::new(config.stems));
    let floors = config
        .connectors
        .iter()
        .map(|connector| (*connector, FloorWatch::new(MIN_PROVISIONED_OUT_PEERS)))
        .collect();
    let (inbox_tx, inbox) = mpsc::unbounded_channel();
    let (questions_tx, questions) = mpsc::channel(QUESTIONS);
    let inbox_tx_for_actor = inbox_tx.clone();
    let last_verdict = zone.origin_verdict();
    if let Some(sink) = &verdict {
        sink(last_verdict);
    }
    let port = Arc::new(Port::new(
        inbox_tx.clone(),
        Arc::clone(&pool),
        runtime.clone(),
    ));
    let handle = RelayHandle {
        inbox: inbox_tx,
        questions: questions_tx,
    };
    let actor = Actor {
        driver: Driver::new(zone),
        noise,
        rng,
        sessions: HashMap::new(),
        out: HashMap::new(),
        keys: StemKeys::default(),
        floors,
        pool,
        batches: Batches::default(),
        refill: Refill::default(),
        refill_keys: 0,
        inbox_tx: inbox_tx_for_actor,
        runtime: runtime.clone(),
        last_sync: SyncPosition::NoView,
        node_sync,
        owner,
        inbox,
        questions,
        origins_behind: 0,
        verdict,
        last_verdict,
    };
    runtime.spawn(actor.run());
    Ok(Started { port, handle })
}

fn millis(tick: Tick) -> Millis {
    tick.get() / 1_000_000
}

fn tick_of(ms: Millis) -> Tick {
    Tick::new(ms.saturating_mul(1_000_000))
}

struct Actor<C: Clock + Clone + Send + Sync + 'static> {
    driver: Driver,
    noise: Option<Carrier>,
    rng: Box<dyn RelayRng + Send>,
    /// The registry: every established session, by the zone's name for it,
    /// with the relay's places on it.
    sessions: HashMap<ConnectionId, Seat>,
    /// Every stem out on a session, plain or carried, by its key, until its
    /// verdict.
    out: HashMap<StemKey, Out>,
    keys: StemKeys,
    floors: Vec<(ConnectorId, FloorWatch)>,
    pool: Arc<dyn PoolDoor>,
    /// The batches with the pool, received and refill, and the permits
    /// the received ones hold.
    batches: Batches,
    /// The pool refill's binding.
    refill: Refill<RefillKey>,
    /// The last refill key given.
    refill_keys: u64,
    /// The task's own inbox, for the pool's answers to a batch and its
    /// reads.
    inbox_tx: mpsc::UnboundedSender<Cmd>,
    /// Where the work the task hands off runs: the refill's request is
    /// built here, off the task.
    runtime: tokio::runtime::Handle,
    /// The sync position at the last change. [`StanceTurn::Entered`]
    /// starts a refill round. A block arriving and connecting is
    /// [`StanceTurn::Unchanged`].
    last_sync: SyncPosition,
    node_sync: watch::Receiver<SyncPosition>,
    owner: OwnerHandle<C>,
    inbox: mpsc::UnboundedReceiver<Cmd>,
    questions: mpsc::Receiver<Question>,
    /// Origin questions asked again behind the inbox ([`Cmd::Origin`]).
    origins_behind: usize,
    /// Who hears the hop-0 verdict, and the value it last heard.
    verdict: Option<VerdictSink>,
    last_verdict: OriginVerdict,
}

impl<C: Clock + Clone + Send + Sync + 'static> Actor<C> {
    async fn run(mut self) {
        // The zone's own sync state starts from the watch as it reads now:
        // a node already synchronised has no change to wait for, and the
        // zone's planner of held origins reads only its own copy.
        let sync = *self.node_sync.borrow_and_update();
        let now = self.now();
        self.driver.zone_mut().set_node_sync(sync, now);
        self.last_sync = sync;
        // A node synchronised from its start has no turn to wait for: its
        // refill round starts now, and with no session yet the first one
        // established is asked.
        match sync.stance() {
            SyncStance::Synchronised => {
                self.refill.start();
                self.start_refill();
            }
            SyncStance::Unsynchronised => {}
        }
        // The zone drew its first epoch at construction; arm its deadline.
        self.arm();
        self.tell_verdict();
        // A turn of the sync state first: the permits are given back the
        // moment the node falls behind, however much waits in the inbox. A
        // question next: there are at most `QUESTIONS`, so they cannot keep
        // the inbox waiting, and a busy inbox cannot keep a reader waiting
        // past the task's queue; an origin question that finds no row waits
        // its turn in the inbox (`Cmd::Origin`), and while `QUESTIONS` wait
        // there no question is taken. Then a command, then the wake: a tick
        // finds every window token and stem verdict that came back before
        // it, so what waits in the inbox does not move the carrier's
        // cadence (CV-4).
        loop {
            tokio::select! {
                biased;
                changed = self.node_sync.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    self.on_sync_changed();
                }
                Some(question) = self.questions.recv(), if self.origins_behind < QUESTIONS => {
                    self.on_question(question);
                }
                cmd = self.inbox.recv() => match cmd {
                    None | Some(Cmd::Stop) => break,
                    Some(cmd) => self.on_cmd(cmd),
                },
                wake = self.owner.wait_wake_async() => {
                    if wake.is_err() {
                        break;
                    }
                    self.on_wake();
                }
            }
        }
        if let Err(_engine_closing) = self.owner.deregister() {}
    }

    fn now(&self) -> Millis {
        millis(self.owner.clock().now())
    }

    fn arm(&self) {
        let next = self.driver.next_wake();
        if let Err(_engine_closing) = self.owner.clear() {}
        if let Err(_engine_closing) = self.owner.arm(tick_of(next)) {}
    }

    /// The zone's reads as they stand.
    fn snapshot(&self) -> RelaySnapshot {
        let zone = self.driver.zone();
        RelaySnapshot {
            noise: zone.noise_enabled(),
            live_stems: zone.live_stems(),
            stem_in_flight: zone.stem_observations_in_flight(),
            tallies: zone.stem_snapshot(),
            floors: self
                .floors
                .iter()
                .filter_map(|(connector, watch)| watch.snapshot().map(|snap| (*connector, snap)))
                .collect(),
        }
    }

    /// Tell the verdict sink the hop-0 verdict, when it changed.
    fn tell_verdict(&mut self) {
        let verdict = self.driver.zone().origin_verdict();
        if verdict != self.last_verdict {
            self.last_verdict = verdict;
            if let Some(sink) = &self.verdict {
                sink(verdict);
            }
        }
    }

    /// A question, answered from the task's state as it arrives. An asker
    /// that has gone has nothing to be told.
    ///
    /// An origin question the zone holds no row for is asked again behind
    /// the inbox ([`Cmd::Origin`]): the question came ahead of the commands
    /// waiting there, and one of them may be the local origin that makes
    /// the row. Its answer then counts every command posted before it was
    /// asked.
    fn on_question(&mut self, question: Question) {
        match question {
            Question::Snapshot(answer) => {
                let _gone = answer.send(self.snapshot());
            }
            Question::Origin { tx, answer } => {
                let now = self.now();
                match self.driver.zone().origin_publication(&tx, now) {
                    Some(held) => {
                        let _gone = answer.send(Some(held));
                    }
                    None => {
                        self.origins_behind = self.origins_behind.saturating_add(1);
                        // A task that is ending drops it, and the asker reads
                        // the stop.
                        let _ending = self.inbox_tx.send(Cmd::Origin { tx, answer });
                    }
                }
            }
        }
    }

    fn on_cmd(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Established(session, places, door) => {
                let id = connection_id(session.id());
                let direction = match session.direction() {
                    Direction::Inbound => PeerDirection::Inbound,
                    Direction::Outbound => PeerDirection::Outbound,
                };
                let connector = session.connector();
                let RelayPlaces {
                    fluff,
                    stems,
                    complement,
                    window,
                } = places;
                self.sessions.insert(
                    id,
                    Seat {
                        session,
                        door,
                        fluff,
                        stems,
                        complement,
                        window: SeatWindow::Home(window),
                    },
                );
                self.driver.zone_mut().on_session_established(
                    id,
                    direction,
                    connector,
                    &mut *self.rng,
                );
                if self.refill.wanted() && !self.refill.open() {
                    self.start_refill();
                }
            }
            Cmd::Returned(socket, place) => self.returned(connection_id(socket), place),
            Cmd::Closed(socket) => {
                let id = connection_id(socket);
                // Its places have ended with it, and its door's drop takes
                // what it had waiting at the pool.
                self.sessions.remove(&id);
                self.release_session(id);
                // A lane bound to it is free at once.
                if let Some(queue) = self.noise.as_mut() {
                    queue.closed(id);
                }
                let now = self.now();
                let departed = self
                    .driver
                    .zone_mut()
                    .on_connection_close(&id, now, &mut *self.rng);
                // The stem map hears of the close here, so no plan names a
                // session that is gone: a stem planned to one would not be
                // sent, and would wait out an embargo for nothing. A source
                // pinned to the closed peer walks to its frozen alternate.
                self.driver.zone_mut().update_stems(&mut *self.rng);
                // What the closed session left waiting past the shared
                // source's bound takes its next step now.
                self.waits(departed, now);
                // What it held of stems was not sent, and waits again, after
                // the zone has heard of the close.
                self.session_ended(id);
                if self.refill.closed(id) {
                    self.start_refill();
                }
            }
            Cmd::Offer {
                session,
                received,
                arrival,
                taken,
            } => self.offer(&session, received, arrival, taken),
            Cmd::Answered { batch, admit, blob } => self.answered(batch, admit, blob),
            Cmd::Local { tx, blob } => {
                let now = self.now();
                self.dispatch(&[(tx, blob)], None, true, now);
            }
            Cmd::Origin { tx, answer } => {
                self.origins_behind = self.origins_behind.saturating_sub(1);
                let now = self.now();
                let _gone = answer.send(self.driver.zone().origin_publication(&tx, now));
            }
            Cmd::Departed(txs) => {
                for tx in &txs {
                    self.driver.zone_mut().release(tx);
                }
                // Taken by a block meanwhile: a verdict on a stem of it has
                // nothing to record. The verdict still frees its lane.
                let departed: HashSet<&TxId> = txs.iter().collect();
                self.out.retain(|_, out| !departed.contains(&out.stem.tx));
            }
            Cmd::Refill {
                session,
                key,
                place,
                received,
                more,
                taken,
            } => {
                // One refill request is open at a time, so its answer needs no
                // permit held for backpressure, and a permit held while the
                // pool waits could keep the session from reading a block.
                drop(taken);
                if let Some(seat) = self.sessions.get_mut(&connection_id(session.id())) {
                    seat.complement.push(place);
                }
                self.on_refill(&session, key, received, more);
            }
            Cmd::RefillRead { session, request } => self.on_refill_read(session, request),
            Cmd::Stop => {}
        }
        self.arm();
        self.tell_verdict();
    }

    /// A received batch the pool has answered. The admitted ones are relayed
    /// by the command they came as, and **an arrival is handled the same
    /// whether or not this node already holds the transaction** (Rick,
    /// 2027-01-02). The pool verifies a held one again and answers it as a
    /// first receipt.
    ///
    /// - A broadcast that shows this node a transaction it holds unshown
    ///   is a first receipt for it: the node's bytes join the admitted ones
    ///   and go out in the same broadcast, to every peer but `source`, once
    ///   each. From a peer this node handed it to, it is nothing (F-10).
    /// - A held transaction that comes back as a stem is routed as on a
    ///   first receipt, and its hold and embargo stand
    ///   ([`Self::route_loop`]).
    fn arrived(
        &mut self,
        source: ConnectionId,
        arrival: Arrival,
        parsed: &[TxId],
        stem: &[(TxId, TxBlob)],
        fluff: &[(TxId, TxBlob)],
    ) {
        let now = self.now();
        let mut broadcast: Vec<(TxId, TxBlob)> = fluff
            .iter()
            .filter(|(tx, _)| !self.driver.zone().was_handed(tx, source))
            .cloned()
            .collect();
        if arrival == Arrival::Fluff {
            let released = self
                .driver
                .zone_mut()
                .record_broadcast(parsed, source)
                .into_broadcast();
            // The node's own bytes, once each: the pool's verifying a held
            // one again (F41) also lists it among the admitted.
            for (tx, blob) in released {
                match broadcast.iter_mut().find(|(sent, _)| *sent == tx) {
                    Some(admitted) => admitted.1 = blob,
                    None => broadcast.push((tx, blob)),
                }
            }
        }
        let (looped, fresh): (Vec<_>, Vec<_>) = stem
            .iter()
            .cloned()
            .partition(|(tx, _)| self.driver.zone().holds(tx));
        if !fresh.is_empty() {
            self.dispatch(&fresh, Some(source), false, now);
        }
        for (tx, _) in &looped {
            self.route_loop(*tx, source, now);
        }
        if !broadcast.is_empty() {
            self.fluff_and_record(&broadcast, Some(source), now);
        }
    }

    fn on_sync_changed(&mut self) {
        let sync = *self.node_sync.borrow_and_update();
        let now = self.now();
        self.driver.zone_mut().set_node_sync(sync, now);
        // The turns are between the two stances. A block arriving and
        // connecting, and a run proving while behind, are unchanged.
        let turn = self.last_sync.stance().turn(sync.stance());
        self.last_sync = sync;
        match self.last_sync.stance() {
            SyncStance::Synchronised => {
                if turn == StanceTurn::Entered && !self.refill.open() {
                    self.refill.start();
                    self.start_refill();
                }
            }
            // Permits follow the accepted stance, not the edge: every
            // unsynchronised observation gives back every permit held
            // (Rick 2026-12-31). It backs the read in `Actor::offer`, where
            // a batch keeps its permit only while the accepted stance is
            // synchronised.
            SyncStance::Unsynchronised => self.release_held(),
        }
        // A turn to synchronised makes held origins due now: poll rather
        // than wait for the grid.
        self.on_wake();
    }

    /// The timing engine's wake: the floor watch, then the zone's poll and
    /// its effects.
    fn on_wake(&mut self) {
        self.note_floors();
        let now = self.now();
        let effects = self.driver.poll(now, &mut *self.rng);
        for effect in effects {
            self.apply(effect);
        }
        self.arm();
        self.tell_verdict();
    }

    /// A place, a stem's verdict, or the window token came back from
    /// `id`'s session.
    fn returned(&mut self, id: ConnectionId, place: RelayPlace) {
        let seat = self.sessions.get_mut(&id);
        match place {
            RelayPlace::Fluff(place, handed) => {
                if handed == Handed::NotTaken {
                    tracing::debug!("a fluff batch was over its cap and not taken");
                }
                if let Some(seat) = seat {
                    seat.fluff.push(place);
                }
            }
            RelayPlace::Stem {
                key,
                verdict,
                places,
            } => {
                if let Some(seat) = seat {
                    seat.stems.extend(places);
                }
                self.verdict(key, verdict);
                self.serve_waiting(id);
            }
            RelayPlace::Window { token, outcome } => {
                // Cut or not, the token is home: a window the session
                // refused moved nothing, and the next tick spends it again.
                if let Some(seat) = seat {
                    let spent = std::mem::replace(&mut seat.window, SeatWindow::Home(token));
                    if let SeatWindow::Spent { channel } = spent {
                        window_line(channel, outcome);
                    }
                }
            }
        }
    }

    /// Per configured connector, the achieved outbound count against the
    /// provisioning floor; a crossing is logged once each way (§16.6).
    fn note_floors(&mut self) {
        for (connector, watch) in &mut self.floors {
            let achieved = self
                .sessions
                .values()
                .map(|seat| &seat.session)
                .filter(|session: &&Established| {
                    session.direction() == Direction::Outbound && session.connector() == *connector
                })
                .count();
            let achieved = u32::try_from(achieved).unwrap_or(u32::MAX);
            match watch.note(AchievedOutConnections::new(achieved)) {
                FloorTransition::Steady => {}
                FloorTransition::WentBelow => tracing::warn!(
                    ?connector,
                    achieved,
                    floor = MIN_PROVISIONED_OUT_PEERS,
                    "outbound connections fell below the relay provisioning floor"
                ),
                FloorTransition::Recovered => tracing::warn!(
                    ?connector,
                    achieved,
                    floor = MIN_PROVISIONED_OUT_PEERS,
                    "outbound connections recovered the relay provisioning floor"
                ),
            }
        }
    }
}
