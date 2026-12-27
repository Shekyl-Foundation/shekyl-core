// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The relay task: the zone, its driver, the carrier queues, the floor
//! watch and the session map, owned by one task and reached by
//! [`Cmd`]. This is `levin_notify.cpp`'s strand with the callbacks made
//! direct calls (`P2P_3_REMNANT_CUTOVER_BRIEF.md` §2.1, "Relay dispatch").
//!
//! Three things wake it: a command from a port or a handle, the timing
//! engine at the zone's `next_wake`, and the node's sync watch turning
//! (a held origin becomes due the moment the node is synchronised, RX-2).
//! After any of them the wake is re-armed at the zone's new `next_wake`
//! and the published snapshot replaced.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use shekyl_draw_rng::RelayRng;
use shekyl_levin::ResponseTxpoolComplement;
use shekyl_p2p_session::{
    Carried, Complement, Direction, Established, Fluff, Handed, NoticePlace, RelayPlace,
    RelayPlaces, RequestPlace, SocketId, Stem, StemKey, Taken, WindowOutcome, WindowToken,
};
use shekyl_relay_privacy::params::{DandelionParams, MIN_PROVISIONED_OUT_PEERS};
use shekyl_relay_privacy::schedule::{Millis, PeerDirection};
use shekyl_relay_privacy::stem_map::ConnectionId;
use shekyl_timing_engine::{Clock, EngineError, Handle, OwnerClass, OwnerHandle, Tick};
use tokio::sync::{mpsc, watch};

use super::pool::PoolDoor;
use super::port::{release_held, Doors, Held, Port};
use refill::Refill;

mod effects;
mod refill;
mod refill_drive;
use super::snapshot::RelaySnapshot;
use crate::driver::Driver;
use crate::floor_diag::{AchievedOutConnections, FloorTransition, FloorWatch};
use crate::graph::{
    ConnectorId, NodeSync, OriginPublication, OriginVerdict, Relay, RelayNewError, StemWork, TxBlob,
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
    /// The node's sync state, as the chain publishes it.
    pub node_sync: watch::Receiver<NodeSync>,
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

/// The relay task's clock, cloned onto the handle so a publication read
/// is judged when it is asked. The closure is the clock; `Debug` names
/// the clock rather than printing it.
struct RelayNow {
    now: Arc<dyn Fn() -> Millis + Send + Sync>,
}

impl RelayNow {
    fn new(now: impl Fn() -> Millis + Send + Sync + 'static) -> Self {
        Self { now: Arc::new(now) }
    }

    fn get(&self) -> Millis {
        (self.now)()
    }
}

impl Clone for RelayNow {
    fn clone(&self) -> Self {
        Self {
            now: Arc::clone(&self.now),
        }
    }
}

impl std::fmt::Debug for RelayNow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RelayNow")
    }
}

/// The node's end of the owner.
#[derive(Clone, Debug)]
pub struct RelayHandle {
    inbox: mpsc::UnboundedSender<Cmd>,
    /// Written by the task, read by the handle. Both sides take the value
    /// from a poisoned lock (`PoisonError::into_inner`). The guarded value
    /// is an `Arc` replaced in one assignment, so no panic can leave it
    /// half-written; and every shipped build aborts on panic, so only a
    /// test can poison it. Skipping the write would freeze every reader on
    /// a stale snapshot; panicking on the read would turn one panic into
    /// another. The same rule applies to `origins` (`OW-F14`).
    snapshot: Arc<Mutex<Arc<RelaySnapshot>>>,
    /// This node's origin arm times. Not a field of [`RelaySnapshot`]:
    /// that snapshot is what health projects, and a transaction id does
    /// not belong on it. A read judges the arm with [`RelayNow`].
    origins: Arc<Mutex<Arc<HashMap<TxId, Millis>>>>,
    now: RelayNow,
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

    /// The zone's published reads.
    #[must_use]
    pub fn snapshot(&self) -> Arc<RelaySnapshot> {
        Arc::clone(&self.snapshot.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// This node's judgment of `tx`, if it still holds the origin
    /// unpublished. Absent once the transaction has fluffed, and absent
    /// for a relay position.
    ///
    /// The arm time is the last snapshot. The clock is this read's. A
    /// timer that has not yet woken still reports
    /// [`OriginPublication::HeldOverdue`] once the budget has elapsed.
    #[must_use]
    pub fn origin_publication(&self, tx: TxId) -> Option<OriginPublication> {
        let armed_at = self
            .origins
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&tx)
            .copied()?;
        Some(OriginPublication::judge(armed_at, self.now.get()))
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

/// One established session as the task holds it: the session, and the
/// places and window token the relay has on it.
pub(super) struct Seat {
    pub(super) session: Established,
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

/// What reaches the task.
pub(super) enum Cmd {
    /// A session completed its handshake, with the relay's places on it.
    Established(Established, RelayPlaces<RefillKey>),
    /// A place, a stem's verdict or the window token came back.
    Returned(SocketId, RelayPlace),
    /// A session is gone.
    Closed(SocketId),
    /// A fluff notice's batch (2002) or a stem notice's transaction (2019),
    /// admitted. `parsed` is every id the pool could read; `stem` and
    /// `fluff` are the admitted ones, by the command they arrived as.
    Arrived {
        source: ConnectionId,
        parsed: Vec<TxId>,
        stem: Vec<(TxId, TxBlob)>,
        fluff: Vec<(TxId, TxBlob)>,
        /// The session's permit for the batch, dropped once the arrival
        /// is in the zone: the session reads its next frame then. `None`
        /// for a batch that was held while the node was not synchronised,
        /// which gave its permit back when it was held.
        taken: Option<Taken>,
    },
    /// A transaction this node originated.
    Local { tx: TxId, blob: TxBlob },
    /// Transactions that left the pool.
    Departed(Vec<TxId>),
    /// A 2018: the refill answer to the 2010 this node sent on this
    /// session under `key`, with the 2010's place back.
    Refill {
        session: Established,
        key: RefillKey,
        place: RequestPlace<Complement, RefillKey>,
        reply: ResponseTxpoolComplement,
        taken: Taken,
    },
    /// The pool has answered every transaction of a refill batch. `parsed`
    /// is every id it could read; `severed` whether a blob was not a
    /// transaction.
    RefillTaken {
        session: Established,
        parsed: Vec<TxId>,
        /// More remain: the answer said so, or the pool did not take every
        /// transaction (one past the session's bound, or a fault), which a
        /// second request names again.
        more: bool,
        severed: bool,
    },
    /// End the task.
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
    let inbox_tx_for_actor = inbox_tx.clone();
    let last_verdict = zone.origin_verdict();
    if let Some(sink) = &verdict {
        sink(last_verdict);
    }
    let snapshot = Arc::new(Mutex::new(Arc::new(RelaySnapshot::default())));
    let origins = Arc::new(Mutex::new(Arc::new(HashMap::new())));
    let doors: Doors = Arc::new(Mutex::new(HashMap::new()));
    let held: Held = Arc::new(Mutex::new(Vec::new()));
    let port = Arc::new(Port::new(
        inbox_tx.clone(),
        Arc::clone(&pool),
        Arc::clone(&doors),
        node_sync.clone(),
        Arc::clone(&held),
        runtime.clone(),
    ));
    let handle = RelayHandle {
        inbox: inbox_tx,
        snapshot: Arc::clone(&snapshot),
        origins: Arc::clone(&origins),
        now: RelayNow::new(move || millis(clock.now())),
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
        doors,
        held,
        refill: Refill::default(),
        refill_keys: 0,
        inbox_tx: inbox_tx_for_actor,
        last_sync: NodeSync::Unsynchronised,
        node_sync,
        owner,
        inbox,
        verdict,
        last_verdict,
        snapshot,
        origins,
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
    /// Every established session's pool door, shared with the port.
    doors: Doors,
    /// The batches holding their session's permit, shared with the port.
    held: Held,
    /// The pool refill's binding.
    refill: Refill<RefillKey>,
    /// The last refill key given.
    refill_keys: u64,
    /// The task's own inbox, for the pool's answers to a refill batch.
    inbox_tx: mpsc::UnboundedSender<Cmd>,
    /// The sync state at the last change: a turn to synchronised starts a
    /// refill round.
    last_sync: NodeSync,
    node_sync: watch::Receiver<NodeSync>,
    owner: OwnerHandle<C>,
    inbox: mpsc::UnboundedReceiver<Cmd>,
    /// Who hears the hop-0 verdict, and the value it last heard.
    verdict: Option<VerdictSink>,
    last_verdict: OriginVerdict,
    snapshot: Arc<Mutex<Arc<RelaySnapshot>>>,
    origins: Arc<Mutex<Arc<HashMap<TxId, Millis>>>>,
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
        if sync == NodeSync::Synchronised {
            self.refill.start();
            self.start_refill();
        }
        // The zone drew its first epoch at construction; arm its deadline.
        self.arm();
        self.publish();
        loop {
            tokio::select! {
                biased;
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
                changed = self.node_sync.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    self.on_sync_changed();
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

    fn publish(&mut self) {
        let zone = self.driver.zone();
        let snapshot = RelaySnapshot {
            noise: zone.noise_enabled(),
            live_stems: zone.live_stems(),
            stem_in_flight: zone.stem_observations_in_flight(),
            tallies: zone.stem_snapshot(),
            floors: self
                .floors
                .iter()
                .filter_map(|(connector, watch)| watch.snapshot().map(|snap| (*connector, snap)))
                .collect(),
        };
        *self.snapshot.lock().unwrap_or_else(PoisonError::into_inner) = Arc::new(snapshot);
        *self.origins.lock().unwrap_or_else(PoisonError::into_inner) =
            Arc::new(zone.origin_armed());
        let verdict = zone.origin_verdict();
        if verdict != self.last_verdict {
            self.last_verdict = verdict;
            if let Some(sink) = &self.verdict {
                sink(verdict);
            }
        }
    }

    fn on_cmd(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Established(session, places) => {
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
                // Its places have ended with it.
                self.sessions.remove(&id);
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
            Cmd::Arrived {
                source,
                parsed,
                stem,
                fluff,
                taken,
            } => {
                let now = self.now();
                // Seen circulating: the stem watch resolves what it was
                // waiting on, and the pool shows those (Q9).
                let propagated = self.driver.zone_mut().record_arrival(&parsed, Some(source));
                for tx in &propagated {
                    self.pool.shown(tx);
                }
                if !stem.is_empty() {
                    self.dispatch(&stem, Some(source), false, now);
                }
                if !fluff.is_empty() {
                    self.fluff_and_record(&fluff, Some(source), now);
                }
                drop(taken);
            }
            Cmd::Local { tx, blob } => {
                let now = self.now();
                self.dispatch(&[(tx, blob)], None, true, now);
            }
            Cmd::Departed(txs) => {
                for tx in &txs {
                    self.driver.zone_mut().release(tx);
                }
                // Taken by a block meanwhile: a verdict on a stem of it has
                // nothing to record. The verdict still frees its lane.
                self.out.retain(|_, out| !txs.contains(&out.stem.tx));
            }
            Cmd::Refill {
                session,
                key,
                place,
                reply,
                taken,
            } => {
                // One refill request is open at a time, so its answer needs no
                // permit held for backpressure, and a permit held while the
                // pool waits could keep the session from reading a block.
                drop(taken);
                if let Some(seat) = self.sessions.get_mut(&connection_id(session.id())) {
                    seat.complement.push(place);
                }
                self.on_refill(&session, key, reply);
            }
            Cmd::RefillTaken {
                session,
                parsed,
                more,
                severed,
            } => self.on_refill_taken(&session, &parsed, more, severed),
            Cmd::Stop => {}
        }
        self.arm();
        self.publish();
    }

    fn on_sync_changed(&mut self) {
        let sync = *self.node_sync.borrow_and_update();
        let now = self.now();
        self.driver.zone_mut().set_node_sync(sync, now);
        let turned = sync == NodeSync::Synchronised && self.last_sync != NodeSync::Synchronised;
        self.last_sync = sync;
        if sync == NodeSync::Unsynchronised {
            // The pool answers nothing while the node is behind: a session
            // waiting on its batch could not read the block the node needs.
            release_held(&self.held);
        }
        if turned && !self.refill.open() {
            self.refill.start();
            self.start_refill();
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
        self.publish();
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
