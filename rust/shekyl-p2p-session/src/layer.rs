// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The session table and the layer's verbs (brief §7.1, §7.8).
//!
//! The table has one row per admitted connection from adoption to the end
//! of its task. The row's state is written by the session's own task and
//! by [`SessionLayer::close`], which records the first end; everything
//! else reads a published [`Board`]. The admission reservation and the
//! send half sit in the row so that a close from any thread reaches the
//! socket at once; the receive half sits in the task alone.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use shekyl_capped_stream::SendHalf;
use shekyl_draw_rng::RelayRng;
use shekyl_levin::{BasicNodeData, Command, CoreSyncData, PeerlistEntry, TipCaps};
use shekyl_link::{MessageId, Outgoing};
use shekyl_timing_engine::{Clock, Handle, Stamp, Tick};
use shekyl_transport_layer::{
    monotonic_ms, CloseCause, CloseKind, ConnectorId, DialEnd, DialFailure, Direction, Ipv4Subnet,
    OpenSocket, Reached, Retry, SocketId, Sockets, StreamEnd,
};
use tokio::sync::{oneshot, watch, Notify};

use crate::board::{Board, Row};
use crate::dial::{Channel, Dial};
use crate::door::Asks;
use crate::endpoint::Endpoint;
use crate::handle::{Control, Established, SessionHandle};
use crate::handshake;
use crate::link;
use crate::nonce::{HandshakeNonceSet, InFlightNonce};
use crate::owners::{Owners, RelayOwner, SessionFacts, SessionsSink, Sinks, SyncOwner};
use crate::session::{self, Role, Start};
use crate::timing::Intervals;

/// Messages a session hands to owners before it reads the next cell
/// (brief §7.7): one. The owner's [`crate::Taken`] is the lease; a
/// second slot would hide the stall from the peer, and the session's
/// derived memory figure counts on there being one (`WSZ-6`). The task
/// holds at most one lease (`session::Lease`).
pub const SESSION_QUEUE_DEPTH: usize = 1;

/// One value per connector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PerConnector<T> {
    /// Clearnet's.
    pub clearnet: T,
    /// Tor's.
    pub tor: T,
}

impl<T: Copy> PerConnector<T> {
    /// The same value on both connectors.
    pub const fn both(value: T) -> Self {
        Self {
            clearnet: value,
            tor: value,
        }
    }

    /// `connector`'s value.
    pub const fn get(&self, connector: ConnectorId) -> T {
        match connector {
            ConnectorId::Clearnet => self.clearnet,
            ConnectorId::Tor => self.tor,
        }
    }
}

/// What the layer is told once, at construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionConfig {
    /// This node's network. A handshake naming another is dropped.
    pub network_id: [u8; 16],
    /// How long an inbound session may sit in `Handshaking`, per
    /// connector: the connector profile's `handshake_within`.
    pub handshake_within: PerConnector<Duration>,
    /// The timed-sync draw.
    pub intervals: Intervals,
}

/// Why the dialer dials (brief §7.4): to keep the session, or to confirm
/// the address answers and close.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialAim {
    /// Keep the session: it becomes [`Established`].
    Keep,
    /// Confirm the address and close after the handshake response.
    Confirm,
}

/// What an outbound dial returns when the handshake response passed the
/// checks. A failure is the [`DialEnd`] the row kept.
#[derive(Debug)]
pub enum DialOutcome {
    /// [`DialAim::Keep`]: the session is established and the owners have
    /// been told. The response's list is the dialer's to admit, once.
    Kept {
        session: Established,
        node_data: BasicNodeData,
        list: Vec<PeerlistEntry>,
        sync: CoreSyncData,
    },
    /// [`DialAim::Confirm`]: the response passed and the session is
    /// closed as this node's own close after the channel. `id` is the
    /// admission the response came on, so the list can be admitted under
    /// the session that carried it.
    Confirmed {
        id: SocketId,
        node_data: BasicNodeData,
        list: Vec<PeerlistEntry>,
        sync: CoreSyncData,
    },
}

/// The managed Tor's probe of this node's own onion (`TOR_SUPERVISOR.md`
/// §4.5), ready to write ([`SessionLayer::mint_probe`]).
///
/// Holding it keeps the nonce in the set: dropping it erases the nonce, so
/// a probe the supervisor gave up on cannot arrive as evidence afterwards.
/// The supervisor holds it, not the dial task. The dial can end before the
/// inbound handshake takes the nonce, and aborting the task drops whatever
/// it owns later, on that task.
#[derive(Debug)]
pub struct ProbeHandshake {
    /// The probe nonce. Keep it until the probe ends.
    pub nonce: InFlightNonce,
    /// The 1001 request carrying the nonce, as the cells a dialer writes:
    /// the stream's first message, under the first id.
    pub request: Vec<u8>,
    /// When the nonce was minted; the arrival names the probe by it.
    pub minted_at: Tick,
}

/// A channel the layer opened for an outbound dial, before its handshake
/// ([`SessionLayer::connect`]). The caller dates the stream's open here,
/// then runs [`Self::handshake`]. Dropped unhandshaken, the channel is
/// closed as this node's own close and no row is ever placed.
pub struct Dialed<C: Clock + Clone + Send + Sync + 'static> {
    shared: Arc<Shared<C>>,
    channel: Option<Channel>,
    nonce: Option<InFlightNonce>,
    /// The 1001 request's payload.
    request: Vec<u8>,
    /// The caps at the tip `request` advertises, from the same watch value.
    advertised: TipCaps,
}

impl<C: Clock + Clone + Send + Sync + 'static> Dialed<C> {
    /// The admission id the handshake will run under.
    #[must_use]
    pub fn id(&self) -> SocketId {
        self.channel
            .as_ref()
            .expect("a dialed channel is held until its handshake")
            .open
            .id()
    }

    /// Run the outbound handshake and return what it said. [`DialAim::Keep`]
    /// leaves the session established; the owners have been told before
    /// this returns. A failure is the row's end. A caller that stops
    /// waiting (drops this future after the row is placed) ends the
    /// session as this node's own close after the channel: a session
    /// nobody is waiting to keep is not kept.
    ///
    /// # Errors
    /// The handshake's end.
    pub async fn handshake(mut self, aim: DialAim) -> Result<DialOutcome, DialEnd> {
        let channel = self
            .channel
            .take()
            .expect("a dialed channel is held until its handshake");
        let nonce = self
            .nonce
            .take()
            .expect("a dialed channel holds its nonce until its handshake");
        let request = std::mem::take(&mut self.request);
        let id = channel.open.id();
        let (reply, outcome) = oneshot::channel();
        self.shared.place(
            channel,
            Role::Outbound {
                request,
                advertised: self.advertised,
                nonce,
                aim,
                reply,
            },
        );
        tracing::debug!(?id, ?aim, "session adopted (outbound)");
        let mut abandon = Abandon {
            shared: Arc::clone(&self.shared),
            id,
            armed: true,
        };
        let result = outcome
            .await
            .unwrap_or_else(|_| Err(DialEnd::local_close_after_channel()));
        abandon.armed = false;
        result
    }
}

impl<C: Clock + Clone + Send + Sync + 'static> Drop for Dialed<C> {
    fn drop(&mut self) {
        let Some(Channel {
            open, session, gap, ..
        }) = self.channel.take()
        else {
            return;
        };
        drop(session);
        drop(gap);
        let _ = open.close(CloseCause::new(CloseKind::LocalClose));
    }
}

/// Ends a placed outbound session when the dial's caller stops waiting
/// for it. Disarmed once the outcome has been read.
struct Abandon<C: Clock + Clone + Send + Sync + 'static> {
    shared: Arc<Shared<C>>,
    id: SocketId,
    armed: bool,
}

impl<C: Clock + Clone + Send + Sync + 'static> Drop for Abandon<C> {
    fn drop(&mut self) {
        if self.armed {
            self.shared
                .close(self.id, DialEnd::local_close_after_channel());
        }
    }
}

/// This node's tip as the session layer advertises it, beside the caps that
/// tip fixes on what peers may send (`ARCHIVAL_SETTLEMENT_WRITER.md`
/// §18.5): the compact block (2008) and the bundle relay (2015).
///
/// One value, published whole, so no session advertises a height before
/// the caps that cover what peers send at that height are in force: a
/// peer's relay is gated on the height this node claims, and this node's
/// reader takes its caps from the same value the claim was read from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdvertisedTip {
    /// The tip as the handshake and timed sync carry it.
    pub sync: CoreSyncData,
    /// The caps at that tip.
    pub caps: TipCaps,
}

/// What the composition hands the layer. `A` names the keys the two
/// asking owners register their requests with.
pub struct Parts<C: Clock + Clone, A: Asks> {
    /// The admission table, shared with the connectors.
    pub sockets: Sockets,
    pub config: SessionConfig,
    pub owners: Owners<A>,
    /// The connectors, for outbound dials.
    pub connectors: Arc<dyn Dial>,
    /// The daemon's one timing engine.
    pub timing: Handle<C>,
    /// This node's tip and the caps it fixes, published by the chain. Read
    /// at each handshake and each timed sync, and by each session's reader.
    pub tip: watch::Receiver<AdvertisedTip>,
    /// Where session tasks run: the transport runtime.
    pub runtime: tokio::runtime::Handle,
    /// The nonce bytes and the timed-sync jitter.
    pub rng: Box<dyn RelayRng + Send>,
}

pub(crate) struct Slot {
    pub(crate) endpoint: Endpoint,
    pub(crate) established: bool,
    pub(crate) end: Option<DialEnd>,
    open: Option<OpenSocket>,
    send: SendHalf,
    started_unix: u64,
    started_mono: u64,
    stop: Arc<Notify>,
}

/// One snapshot of the sessions each connector holds, numbered in the
/// order the table took it. Small enough to copy: a sequence and two counts.
#[derive(Clone, Copy)]
struct SessionsReport {
    /// The sequence of this snapshot. [`Self::CONSTRUCTION`] is given out
    /// before the layer is shared; every later snapshot is numbered after it.
    seq: u64,
    held: PerConnector<u32>,
}

impl SessionsReport {
    /// The sequence of the report given at construction. Both connectors
    /// hold nothing, and nothing else has been issued, so a later report
    /// cannot carry this sequence.
    const CONSTRUCTION: u64 = 0;

    /// Both connectors hold nothing. Issued before the layer is shared.
    fn construction() -> Self {
        Self {
            seq: Self::CONSTRUCTION,
            held: PerConnector::both(0),
        }
    }

    /// `incoming` is still newer than every report already handed to the sink.
    fn is_later(delivered: Option<u64>, incoming: u64) -> bool {
        delivered.is_none_or(|delivered| incoming > delivered)
    }
}

/// Hands each [`SessionsReport`] to the sink. A report that arrives after
/// a later one is dropped, so the sink keeps the latest count and is never
/// handed an earlier one afterwards.
struct SessionsOut {
    sink: Option<SessionsSink>,
    /// The highest sequence the sink has been given. `None` until the first.
    delivered: Option<u64>,
}

impl SessionsOut {
    /// Give `report` to the sink when it is later than every one already
    /// given. The caller holds the report gate across this call, and the
    /// sink must not re-enter the session layer.
    fn deliver(&mut self, report: SessionsReport) {
        if !SessionsReport::is_later(self.delivered, report.seq) {
            return;
        }
        self.delivered = Some(report.seq);
        if let Some(sink) = &self.sink {
            sink(report.held);
        }
    }
}

struct Table {
    slots: HashMap<SocketId, Slot>,
    board: Board,
    /// [`SessionLayer::shutdown`] ran: no channel is placed after it.
    shut: bool,
    /// The counts last taken into a report. The sink is not called here:
    /// a report is delivered after this lock is dropped.
    held: PerConnector<u32>,
    /// The last sequence issued, including the construction report.
    issued: u64,
}

impl Table {
    /// Rebuild the board from the rows. When the sessions each connector
    /// holds moved, issue the next report. The caller delivers it after
    /// dropping this lock, so the sink never runs under it.
    fn republish(&mut self) -> Option<SessionsReport> {
        let rows = self
            .slots
            .iter()
            .map(|(id, slot)| {
                Row::new(
                    *id,
                    slot.endpoint,
                    slot.established,
                    slot.started_unix,
                    slot.started_mono,
                )
            })
            .collect();
        self.board = Board::from_rows(rows);
        let held = held_sessions(&self.board);
        if held == self.held {
            return None;
        }
        self.held = held;
        self.issued = self
            .issued
            .checked_add(1)
            .expect("session report space exhausted");
        Some(SessionsReport {
            seq: self.issued,
            held,
        })
    }
}

/// The sessions each connector holds on `board`: rows whose handshake has
/// finished, in either direction.
fn held_sessions(board: &Board) -> PerConnector<u32> {
    let held = |connector| {
        let both = board
            .established_sessions(connector, Direction::Outbound)
            .saturating_add(board.established_sessions(connector, Direction::Inbound));
        u32::try_from(both).unwrap_or(u32::MAX)
    };
    PerConnector {
        clearnet: held(ConnectorId::Clearnet),
        tor: held(ConnectorId::Tor),
    }
}

/// The two owners that ask, with their keys' types: what a session's task
/// is run with. The layer's shared state holds it erased ([`Seat`]), so
/// the layer itself names no key.
pub(crate) struct Typed<A: Asks> {
    pub(crate) sync: Arc<dyn SyncOwner<Ask = A::Sync>>,
    pub(crate) relay: Arc<dyn RelayOwner<Ask = A::Relay, Intake = A::RelayIntake>>,
}

impl<A: Asks> Typed<A> {
    /// Session `facts` closed with `end`: both owners hear it once.
    pub(crate) fn closed(&self, facts: &SessionFacts, end: DialEnd) {
        self.sync.on_closed(facts, end);
        self.relay.on_closed(facts, end);
    }
}

/// What starts a session's task with its owners' key types.
pub(crate) trait Seat<C: Clock + Clone>: Send + Sync {
    /// Run `start`'s task on `shared`'s runtime.
    fn spawn(self: Arc<Self>, shared: Arc<Shared<C>>, start: Start);
}

impl<C: Clock + Clone + Send + Sync + 'static, A: Asks> Seat<C> for Typed<A> {
    fn spawn(self: Arc<Self>, shared: Arc<Shared<C>>, start: Start) {
        let runtime = shared.runtime.clone();
        runtime.spawn(session::run(shared, self, start));
    }
}

pub(crate) struct Shared<C: Clock + Clone> {
    pub(crate) sockets: Sockets,
    pub(crate) config: SessionConfig,
    /// The owners that hold no places.
    pub(crate) sinks: Sinks,
    /// The owners that do, with their keys' types.
    seat: Arc<dyn Seat<C>>,
    pub(crate) connectors: Arc<dyn Dial>,
    pub(crate) timing: Handle<C>,
    pub(crate) tip: watch::Receiver<AdvertisedTip>,
    runtime: tokio::runtime::Handle,
    pub(crate) rng: Mutex<Box<dyn RelayRng + Send>>,
    pub(crate) nonces: HandshakeNonceSet,
    table: Mutex<Table>,
    /// Reports of the sessions each connector holds. Taken under the
    /// table's lock and delivered here after that lock is dropped, so a
    /// sink cannot stall the table. The gate is held across the sink: a
    /// later report is never overtaken by an earlier one.
    sessions_out: Mutex<SessionsOut>,
    /// When each session's scheduler may send its next cell, for a rig
    /// that moves its clock there ([`crate::harness::PaceDriver`]).
    #[cfg(feature = "harness")]
    send_due: Mutex<HashMap<SocketId, Tick>>,
}

/// The session layer. Clones share one table.
pub struct SessionLayer<C: Clock + Clone> {
    shared: Arc<Shared<C>>,
}

impl<C: Clock + Clone> Clone for SessionLayer<C> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<C: Clock + Clone + Send + Sync + 'static> SessionLayer<C> {
    /// Build the layer. Nothing runs until a connection is adopted or
    /// dialed.
    #[must_use]
    pub fn new<A: Asks>(parts: Parts<C, A>) -> Self {
        let Owners {
            peers,
            sync,
            relay,
            probes,
            sessions,
            established,
            holds,
        } = parts.owners;
        let mut sessions_out = SessionsOut {
            sink: sessions,
            delivered: None,
        };
        // Before the layer is shared, so this report cannot race a later one.
        sessions_out.deliver(SessionsReport::construction());
        let shared = Shared {
            sockets: parts.sockets,
            config: parts.config,
            sinks: Sinks {
                peers,
                probes,
                established,
                holds,
            },
            seat: Arc::new(Typed::<A> { sync, relay }),
            connectors: parts.connectors,
            timing: parts.timing,
            tip: parts.tip,
            runtime: parts.runtime,
            rng: Mutex::new(parts.rng),
            nonces: HandshakeNonceSet::new(),
            table: Mutex::new(Table {
                slots: HashMap::new(),
                board: Board::empty(),
                shut: false,
                held: PerConnector::both(0),
                issued: SessionsReport::CONSTRUCTION,
            }),
            sessions_out: Mutex::new(sessions_out),
            #[cfg(feature = "harness")]
            send_due: Mutex::new(HashMap::new()),
        };
        Self {
            shared: Arc::new(shared),
        }
    }

    /// The nonce set, for the managed Tor's probe mint.
    #[must_use]
    pub fn nonces(&self) -> &HandshakeNonceSet {
        &self.shared.nonces
    }

    /// This node's tip as the layer last read it.
    #[must_use]
    pub fn tip(&self) -> CoreSyncData {
        self.shared.tip.borrow().sync.clone()
    }

    /// The earliest instant a session's scheduler waits for to send its
    /// next cell. `None` when no session holds a cell it could send.
    #[cfg(feature = "harness")]
    #[must_use]
    pub fn next_send_due(&self) -> Option<Tick> {
        let due = self.shared.send_due.lock().expect("send instants");
        due.values().copied().min()
    }

    /// The rows at this moment.
    #[must_use]
    pub fn board(&self) -> Board {
        self.shared
            .table
            .lock()
            .expect("session table")
            .board
            .clone()
    }

    /// Adopt a connection a connector accepted. The row is placed, its
    /// task started, and the inbound handshake awaited under the
    /// connector's `handshake_within`.
    pub fn adopt(&self, channel: Channel) {
        let id = channel.open.id();
        self.shared.place(channel, Role::Inbound);
        tracing::debug!(?id, "session adopted (inbound)");
    }

    /// The engine clock's now: the one clock every owner dates by.
    #[must_use]
    pub fn now(&self) -> Tick {
        self.shared.timing.clock().now()
    }

    /// [`Self::now`], as a stamp only the clock can mint.
    #[must_use]
    pub fn stamp(&self) -> Stamp {
        self.shared.timing.clock().stamp()
    }

    /// The runtime session tasks run on, for an owner's own tasks.
    #[must_use]
    pub fn runtime(&self) -> &tokio::runtime::Handle {
        &self.shared.runtime
    }

    /// Open a channel to `endpoint` with a 1001 request minted for it: the
    /// nonce is in the set from here. The caller dates the open and runs
    /// [`Dialed::handshake`].
    ///
    /// # Errors
    /// The connector's end: the dial never reached a stream, or the
    /// request could not be built.
    pub async fn connect(&self, endpoint: Endpoint) -> Result<Dialed<C>, DialEnd> {
        let shared = &self.shared;
        let connector = endpoint.connector();
        let nonce = {
            let mut rng = shared.rng.lock().expect("session rng");
            shared.nonces.mint(connector, &mut **rng)
        };
        // One read of the watch: the request advertises the tip whose caps
        // the session reads under until it advertises another (§18.5).
        let tip = shared.tip.borrow().clone();
        let Some(request) =
            handshake::request_payload(shared.config.network_id, tip.sync, *nonce.bytes())
        else {
            return Err(DialEnd::local_close());
        };
        let channel = shared.connectors.connect_async(&endpoint).await?;
        Ok(Dialed {
            shared: Arc::clone(shared),
            channel: Some(channel),
            nonce: Some(nonce),
            request,
            advertised: tip.caps,
        })
    }

    /// [`Self::connect`] then [`Dialed::handshake`].
    ///
    /// # Errors
    /// The connector's end, or the handshake's.
    pub async fn dial(&self, endpoint: Endpoint, aim: DialAim) -> Result<DialOutcome, DialEnd> {
        self.connect(endpoint).await?.handshake(aim).await
    }

    /// Mint the managed Tor's probe of this node's own onion
    /// (`TOR_SUPERVISOR.md` §4.5): a probe nonce on the Tor connector and
    /// the 1001 request carrying it. `None` when the request could not be
    /// built.
    #[must_use]
    pub fn mint_probe(&self) -> Option<ProbeHandshake> {
        let shared = &self.shared;
        let minted_at = self.now();
        let nonce = {
            let mut rng = shared.rng.lock().expect("session rng");
            shared
                .nonces
                .mint_probe(ConnectorId::Tor, minted_at, &mut **rng)
        };
        let tip = shared.tip.borrow().sync.clone();
        let payload = handshake::request_payload(shared.config.network_id, tip, *nonce.bytes())?;
        // The probe's dial writes these bytes itself and reads nothing: the
        // inbound side drops the session when it reads the nonce.
        let request = Outgoing::new(
            MessageId::new(1),
            false,
            Command::Handshake.link(),
            payload.into(),
        )
        .ok()?
        .cells();
        Some(ProbeHandshake {
            nonce,
            request,
            minted_at,
        })
    }

    /// Record `end` as the session's first end and close it: the socket is
    /// closed with the end's cause, the send queue discarded, the task
    /// told to stop. A later end does not replace the first. A session
    /// already gone is left alone.
    pub fn close(&self, id: SocketId, end: DialEnd) {
        self.shared.close(id, end);
    }

    /// Close every session with this node's own close after the channel,
    /// and place none after: a channel a connector hands over once this has
    /// run is dropped, so the stop leaves no session its owners never hear
    /// of.
    pub fn shutdown(&self) {
        let ids: Vec<SocketId> = {
            let mut table = self.shared.table.lock().expect("session table");
            table.shut = true;
            table.slots.keys().copied().collect()
        };
        for id in ids {
            self.shared.close(id, DialEnd::local_close_after_channel());
        }
    }

    /// The admission table, for the composition's reads (counts, bans in
    /// force) and the connectors that share it.
    #[must_use]
    pub fn sockets(&self) -> &Sockets {
        &self.shared.sockets
    }

    /// Ban `host` until `until` and close every session the ban drops.
    /// The ban itself is admission's (brief §7.8): it refuses the next
    /// accept and the next dial; this layer ends the sessions it already
    /// holds. A deadline already past bans nothing.
    pub fn ban_host(&self, host: IpAddr, until: Tick) -> Vec<SocketId> {
        let now = self.shared.timing.clock().now();
        let ids = self.shared.sockets.ban_host(host, until, now);
        self.drop_banned(&ids);
        ids
    }

    /// Ban an IPv4 subnet the same way as [`Self::ban_host`].
    pub fn ban_subnet(&self, subnet: Ipv4Subnet, until: Tick) -> Vec<SocketId> {
        let now = self.shared.timing.clock().now();
        let ids = self.shared.sockets.ban_subnet(subnet, until, now);
        self.drop_banned(&ids);
        ids
    }

    /// Ban `host` until it is lifted.
    pub fn ban_host_permanent(&self, host: IpAddr) -> Vec<SocketId> {
        let ids = self.shared.sockets.ban_host_permanent(host);
        self.drop_banned(&ids);
        ids
    }

    /// Ban an IPv4 subnet until it is lifted.
    pub fn ban_subnet_permanent(&self, subnet: Ipv4Subnet) -> Vec<SocketId> {
        let ids = self.shared.sockets.ban_subnet_permanent(subnet);
        self.drop_banned(&ids);
        ids
    }

    fn drop_banned(&self, ids: &[SocketId]) {
        for id in ids {
            self.shared.close(*id, DialEnd::local_close_after_channel());
        }
    }

    /// How many rows the table holds, established or not.
    #[must_use]
    pub fn len(&self) -> usize {
        self.shared.table.lock().expect("session table").slots.len()
    }

    /// Whether the table is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<C: Clock + Clone + Send + Sync + 'static> Shared<C> {
    /// Hand `report` to the sink, when it is still the latest. The table's
    /// lock is not held. The gate is held across the sink, so a later
    /// report cannot be overtaken; the sink must not re-enter this layer.
    fn deliver_sessions(&self, report: Option<SessionsReport>) {
        let Some(report) = report else {
            return;
        };
        self.sessions_out
            .lock()
            .expect("session reports")
            .deliver(report);
    }

    /// Place the row and start the task. The board is republished with the
    /// row in `Handshaking`.
    fn place(self: &Arc<Self>, channel: Channel, role: Role) {
        let Channel {
            open,
            session,
            endpoint,
            gap,
        } = channel;
        let id = open.id();
        let stop = Arc::new(Notify::new());
        let slot = Slot {
            endpoint,
            established: false,
            end: None,
            open: Some(open),
            send: session.send_half(),
            started_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            started_mono: monotonic_ms(),
            stop: Arc::clone(&stop),
        };
        let report = {
            let mut table = self.table.lock().expect("session table");
            // A ban that lands while the channel is between the connector's
            // publish and this placement (or a dial between its connect and
            // its handshake) releases the admission and finds no session to
            // close. Admission is read here under the table's lock: a ban
            // either released it before this read, or finds the row once
            // it is placed and closes it (§7.9). An unplaced channel drops,
            // closing its socket; a dial's caller hears this node's close.
            if !self.sockets.is_live(id) {
                drop(table);
                tracing::debug!(?id, "admission was released before adoption; no session");
                return;
            }
            if table.shut {
                drop(table);
                tracing::debug!(?id, "the session layer has shut down; no session");
                return;
            }
            let replaced = table.slots.insert(id, slot);
            debug_assert!(replaced.is_none(), "one row per admission id");
            table.republish()
        };
        self.deliver_sessions(report);
        let connector = endpoint.connector();
        Arc::clone(&self.seat).spawn(
            Arc::clone(self),
            Start {
                id,
                connector,
                session,
                gap,
                stop,
                role,
            },
        );
    }

    /// The first end wins. Closes the socket, discards the queue, and
    /// tells the task to stop. Idempotent.
    pub(crate) fn close(&self, id: SocketId, end: DialEnd) {
        let (open, send, stop) = {
            let mut table = self.table.lock().expect("session table");
            let Some(slot) = table.slots.get_mut(&id) else {
                return;
            };
            if slot.end.is_some() {
                return;
            }
            slot.end = Some(end);
            (slot.open.take(), slot.send.clone(), Arc::clone(&slot.stop))
        };
        if let Some(open) = open {
            let _ = open.close(end.cause());
        }
        send.discard();
        stop.notify_one();
    }

    /// A stream end the task observed: the connector stamps it.
    pub(crate) fn stream_end(&self, connector: ConnectorId, end: StreamEnd) -> DialEnd {
        let failure = self.connectors.stamp_stream_end(connector, end);
        let cause = match end {
            StreamEnd::PeerClosed => CloseCause::new(CloseKind::PeerClosed),
            StreamEnd::IoError => CloseCause::new(CloseKind::IoError),
        };
        DialEnd::new(failure, cause)
    }

    /// The session's handshake completed: the row is established, the
    /// board republished.
    pub(crate) fn establish(self: &Arc<Self>, id: SocketId) -> Option<Established> {
        let (endpoint, report) = {
            let mut table = self.table.lock().expect("session table");
            let slot = table.slots.get_mut(&id)?;
            if slot.end.is_some() {
                return None;
            }
            slot.established = true;
            let endpoint = slot.endpoint;
            (endpoint, table.republish())
        };
        self.deliver_sessions(report);
        let control: Arc<dyn Control> = Arc::clone(self) as Arc<dyn Control>;
        Some(Established::mint(SessionHandle::new(id, endpoint, control)))
    }

    /// The task ended: take the row out, republish, tell the peers owner.
    /// The end is the recorded one, or `fallback` when the task observed
    /// the end itself (the peer closed, the connector errored). The task
    /// tells the owners that hold places, with their key types.
    pub(crate) fn finish(&self, id: SocketId, fallback: DialEnd) -> (SessionFacts, DialEnd) {
        let (slot, end, report) = {
            let mut table = self.table.lock().expect("session table");
            let slot = table
                .slots
                .remove(&id)
                .expect("a session task finishes the row it was started for");
            let report = table.republish();
            let end = slot.end.unwrap_or(fallback);
            (slot, end, report)
        };
        self.deliver_sessions(report);
        #[cfg(feature = "harness")]
        self.note_send_due(id, None);
        if let Some(open) = slot.open {
            let _ = open.close(end.cause());
        }
        slot.send.discard();
        let facts = SessionFacts {
            id,
            endpoint: slot.endpoint,
            established: slot.established,
        };
        self.sinks.peers.on_closed(&facts, end);
        (facts, end)
    }

    /// The instant session `id`'s scheduler waits for, or that it waits
    /// for none.
    #[cfg(feature = "harness")]
    pub(crate) fn note_send_due(&self, id: SocketId, due: Option<Tick>) {
        let mut all = self.send_due.lock().expect("send instants");
        match due {
            Some(due) => all.insert(id, due),
            None => all.remove(&id),
        };
    }

    /// Whether `id` has an end recorded.
    pub(crate) fn ended(&self, id: SocketId) -> Option<DialEnd> {
        let table = self.table.lock().expect("session table");
        table.slots.get(&id).and_then(|slot| slot.end)
    }
}

impl<C: Clock + Clone + Send + Sync + 'static> Control for Shared<C> {
    fn close(&self, id: SocketId, cause: CloseCause) {
        let end = DialEnd::new(
            DialFailure::local(Retry::Again, Reached::StreamOpened),
            cause,
        );
        Shared::close(self, id, end);
    }

    fn now(&self) -> Duration {
        link::at(self.timing.clock().now())
    }

    fn held(&self, command: Command, held: Duration) {
        if let Some(sink) = &self.sinks.holds {
            sink(command, held);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::{PerConnector, SessionsOut, SessionsReport};

    /// A report that arrives after a later one is not handed to the sink.
    /// The single-threaded rig already covers reports that stay in order.
    #[test]
    fn a_later_session_report_suppresses_an_earlier_one() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        let mut gate = SessionsOut {
            sink: Some(Arc::new(move |held| {
                record.lock().expect("held reports").push(held);
            })),
            delivered: None,
        };
        gate.deliver(SessionsReport::construction());
        gate.deliver(SessionsReport {
            seq: 2,
            held: PerConnector {
                clearnet: 2,
                tor: 0,
            },
        });
        gate.deliver(SessionsReport {
            seq: 1,
            held: PerConnector {
                clearnet: 1,
                tor: 0,
            },
        });
        gate.deliver(SessionsReport {
            seq: 3,
            held: PerConnector {
                clearnet: 1,
                tor: 1,
            },
        });
        assert_eq!(
            seen.lock().expect("held reports").as_slice(),
            &[
                PerConnector::both(0),
                PerConnector {
                    clearnet: 2,
                    tor: 0,
                },
                PerConnector {
                    clearnet: 1,
                    tor: 1,
                },
            ]
        );
    }
}
