// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The three owners the dispatch table routes to (brief §7.2).
//!
//! The session layer defines these traits and never implements them. The
//! composition hands one [`Owners`] value to the layer at construction;
//! the traits are the whole of what the layer knows about an owner (brief
//! §2 rule 5). Every method is called from a session's own task, on the
//! transport runtime, with the layer holding no lock: an owner that
//! enqueues returns at once, and an owner that does work there stalls that
//! one session only. The session never waits on an owner
//! (`SESSION_OWNER_ROUND.md`, `LO-4`).
//!
//! An owner that asks keys its requests with a type of its own
//! ([`SyncOwner::Ask`], [`RelayOwner::Ask`]). The session hands the key
//! back with the answer and never reads it (`LO-2`).
//!
//! A message an owner receives arrives with a [`Taken`]. Dropping it is
//! the owner's acknowledgement that the message has been taken into the
//! owner's own state; the session reads its next cell only then (brief
//! §7.7). An owner that holds the `Taken` holds the session's reader.

use std::fmt;
use std::sync::Arc;

use std::time::Duration;

use shekyl_levin::{
    Command, CoreSyncData, GetTxpoolComplement, NewTransactions, PeerlistEntry,
    ResponseTxpoolComplement, StemTransaction,
};
use shekyl_link::Charge;
use shekyl_timing_engine::{Asleep, Tick};
use shekyl_transport_layer::{ConnectorId, DialEnd, Direction, SocketId};

use crate::door::{Door, Hand};
use crate::endpoint::Endpoint;
use crate::handle::{Asked, Established};
use crate::layer::PerConnector;
use crate::place::{
    Bodies, BundleBodies, Complement, Headers, MissingTxs, RelayPlace, RelayPlaces, RequestKind,
    RequestPlace, SyncPlace, SyncPlaces,
};

/// The lease on one delivered message (`WSZ-6`, amended 2026-12-22): the
/// session's one read, and the charge the message's bytes are held under.
/// Holding the message means holding both, and dropping this drops both:
/// the charge is released, and the session hears that the lease ended,
/// with the instant, through its inbox. Its deadlines run again from that
/// instant, and it reads its next cell.
///
/// While it is held the session parses nothing more from its peer and no
/// deadline of the link runs, because the wait is this node's. An owner
/// keeps it only while it waits on local work; otherwise it moves the
/// bytes under a bound of its own and drops it.
pub struct Taken {
    charge: Option<Charge>,
    door: Arc<dyn Door>,
}

impl Taken {
    /// The lease on a message delivered under `charge`, ended through
    /// `door`.
    pub(crate) fn lease(charge: Charge, door: Arc<dyn Door>) -> Self {
        Self {
            charge: Some(charge),
            door,
        }
    }
}

impl Drop for Taken {
    fn drop(&mut self) {
        drop(self.charge.take());
        let at = self.door.now();
        self.door.hand(Hand::LeaseEnd { at });
    }
}

impl fmt::Debug for Taken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Taken")
    }
}

/// The facts of a session that is no longer [`Established`]: what
/// [`PeerOwner::on_closed`] and its siblings receive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionFacts {
    /// The admission id.
    pub id: SocketId,
    /// The endpoint observed at admission.
    pub endpoint: Endpoint,
    /// Whether the handshake had completed before the close.
    pub established: bool,
}

impl SessionFacts {
    /// The connector that carried the session.
    #[must_use]
    pub const fn connector(&self) -> ConnectorId {
        self.endpoint.connector()
    }
}

/// Which message carried a peer's sync payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimCarrier {
    /// The handshake (1001).
    Handshake,
    /// A timed sync (1002), request or response.
    TimedSync,
}

/// The peers owner: the lists and the dialer.
pub trait PeerOwner: Send + Sync {
    /// The addresses this node discloses to a peer on `connector`, in a
    /// handshake response and in a timed-sync response.
    fn disclosure(&self, connector: ConnectorId) -> Vec<PeerlistEntry>;

    /// A list a peer sent in a timed-sync response. The list of a
    /// handshake response is returned to the dialer in its
    /// [`crate::DialOutcome`] instead, so it is admitted once.
    fn list_received(&self, session: &Established, list: Vec<PeerlistEntry>);

    /// A session completed its handshake.
    fn on_established(&self, session: &Established) {
        let _ = session;
    }

    /// A session closed with `end` as its first recorded end.
    fn on_closed(&self, facts: &SessionFacts, end: DialEnd) {
        let _ = (facts, end);
    }
}

/// A reply to a request this node sent: the key the request was asked
/// with, and its place, back for the next request. The link layer has
/// already held the reply to that request's command, its entitled size
/// and its deadline, so the owner matches nothing by hand.
#[derive(Debug)]
pub struct Answered<C: RequestKind, K> {
    /// The key.
    pub key: K,
    /// The request's place.
    pub place: RequestPlace<C, K>,
    /// The payload, still encoded.
    pub payload: Vec<u8>,
}

/// One message the sync owner receives: the payload as the wire carried
/// it, under the arm that names its command. Decoding is the owner's,
/// as it was the router's.
///
/// A request a peer made comes with its [`Asked`], which the answer takes.
/// A reply comes [`Answered`].
#[derive(Debug)]
pub enum SyncInbound<K> {
    /// 2008, announced.
    NewCompactBlock(Vec<u8>),
    /// 2008 as the reply to a 2009 this node sent.
    MissingTxs(Answered<MissingTxs, K>),
    /// 2009.
    RequestCompactMissingTx(Asked, Vec<u8>),
    /// 2011.
    RequestHeaders(Asked, Vec<u8>),
    /// 2012.
    ResponseHeaders(Answered<Headers, K>),
    /// 2013.
    RequestBodies(Asked, Vec<u8>),
    /// 2014.
    ResponseBodies(Answered<Bodies, K>),
    /// 2015.
    NewBundle(Vec<u8>),
    /// 2016.
    RequestBundleBodies(Asked, Vec<u8>),
    /// 2017.
    ResponseBundleBodies(Answered<BundleBodies, K>),
}

impl<K> SyncInbound<K> {
    /// The command the payload arrived under.
    #[must_use]
    pub const fn command(&self) -> Command {
        match self {
            Self::NewCompactBlock(_) | Self::MissingTxs(..) => Command::NewCompactBlock,
            Self::RequestCompactMissingTx(..) => Command::RequestCompactMissingTx,
            Self::RequestHeaders(..) => Command::RequestHeaders,
            Self::ResponseHeaders(..) => Command::ResponseHeaders,
            Self::RequestBodies(..) => Command::RequestBodies,
            Self::ResponseBodies(..) => Command::ResponseBodies,
            Self::NewBundle(_) => Command::NewBundle,
            Self::RequestBundleBodies(..) => Command::RequestBundleBodies,
            Self::ResponseBundleBodies(..) => Command::ResponseBundleBodies,
        }
    }

    /// The payload, still encoded.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        match self {
            Self::NewCompactBlock(p)
            | Self::RequestCompactMissingTx(_, p)
            | Self::RequestHeaders(_, p)
            | Self::RequestBodies(_, p)
            | Self::NewBundle(p)
            | Self::RequestBundleBodies(_, p) => p,
            Self::MissingTxs(a) => &a.payload,
            Self::ResponseHeaders(a) => &a.payload,
            Self::ResponseBodies(a) => &a.payload,
            Self::ResponseBundleBodies(a) => &a.payload,
        }
    }
}

/// The sync owner: chain sync and block relay.
pub trait SyncOwner: Send + Sync {
    /// The key it asks with.
    type Ask: Send + 'static;

    /// A peer's sync payload, read as a claim and not judged here. From
    /// both handshake directions and both timed-sync directions. `taken`
    /// is the lease of the message that carried it: the session reads its
    /// next cell once the owner has taken the claim (§7.7), so a peer's
    /// claims queue no faster than the owner takes them.
    fn claim(&self, session: &Established, sync: CoreSyncData, carrier: ClaimCarrier, taken: Taken);

    /// One of the owner's commands arrived.
    fn message(&self, session: &Established, message: SyncInbound<Self::Ask>, taken: Taken);

    /// A session completed its handshake, with the owner's places on it.
    /// A place dropped unspent closes the session.
    fn on_established(&self, session: &Established, places: SyncPlaces<Self::Ask>);

    /// A notice's place came back: its last cell was cut, or it was over
    /// the cap in force and not taken.
    fn returned(&self, session: &Established, place: SyncPlace);

    /// A session closed with `end` as its first recorded end. Every place
    /// and key the owner held on it has ended: it hears this once.
    fn on_closed(&self, facts: &SessionFacts, end: DialEnd);
}

/// The relay owner: transaction relay and the pool complement.
pub trait RelayOwner: Send + Sync {
    /// The key it asks with: its refill round.
    type Ask: Send + 'static;

    /// The owner's part of one session that runs on the session's own
    /// task: made when the session is established, handed back with each
    /// 2002, 2019 and 2018 the session delivers, and dropped with the
    /// task. What the owner does with a message's bytes before it hands
    /// them on, it does with this, on the session's task and at the
    /// session's cost.
    type Intake: Send + Sync + 'static;

    /// 2002 arrived and decoded: transactions in fluff. The command says
    /// so; the notice carries no flag.
    fn new_transactions(
        &self,
        session: &Established,
        intake: &Self::Intake,
        batch: NewTransactions,
        taken: Taken,
    );

    /// 2019 arrived and decoded: one transaction on its stem.
    fn stem_transaction(
        &self,
        session: &Established,
        intake: &Self::Intake,
        stem: StemTransaction,
        taken: Taken,
    );

    /// 2010 arrived and decoded. `asked` is what the one 2018 answers.
    /// The owner answers it later, through `asked` (`LO-4`): the session
    /// does not wait.
    fn txpool_complement(
        &self,
        session: &Established,
        request: GetTxpoolComplement,
        asked: Asked,
        taken: Taken,
    );

    /// 2018 arrived and decoded: the refill batch answering the 2010 this
    /// node sent with `key`, and the 2010's place back. A key whose round
    /// the owner gave up is dropped with no fault to the peer.
    fn txpool_refill(
        &self,
        session: &Established,
        intake: &Self::Intake,
        key: Self::Ask,
        place: RequestPlace<Complement, Self::Ask>,
        reply: ResponseTxpoolComplement,
        taken: Taken,
    );

    /// A session completed its handshake, with the owner's places and its
    /// window token on it. A place dropped unspent closes the session. The
    /// answer is the session's intake, which its task holds from here.
    fn on_established(&self, session: &Established, places: RelayPlaces<Self::Ask>)
        -> Self::Intake;

    /// A place, a stem's verdict, or the window token came back.
    fn returned(&self, session: &Established, place: RelayPlace);

    /// A session closed with `end` as its first recorded end. Every place,
    /// key and stem the owner held on it has ended: it hears this once.
    fn on_closed(&self, facts: &SessionFacts, end: DialEnd);
}

/// A reachability probe of this node's own onion arrived
/// (`TOR_SUPERVISOR.md` §4.5): the inbound handshake carried a nonce the
/// managed Tor minted with [`crate::HandshakeNonceSet::mint_probe`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeArrival {
    /// When the probe's nonce was minted, on the engine clock.
    pub minted_at: Tick,
    /// When the handshake carrying it was read, on the same clock.
    pub arrived_at: Tick,
    /// The machine's sleep total read with `arrived_at`. The evidence is
    /// aged by every sleep after this reading, so the two are one moment
    /// on that clock.
    pub asleep: Asleep,
}

/// Who hears a probe arrive: the managed Tor supervisor. Not a command's
/// owner; a probe is a handshake this node sent itself and the session is
/// closed as soon as the nonce is read.
pub trait ProbeSink: Send + Sync {
    /// A probe arrived. Called from the inbound session's task.
    fn probe_arrived(&self, arrival: ProbeArrival);
}

/// Where the layer reports how many sessions each connector holds: every
/// row whose handshake has finished, outbound and inbound. A handshake
/// still open is not a session: the probe of this node's own onion is
/// dropped in that handshake, so it never counts (`TOR_SUPERVISOR.md`
/// §4.5).
///
/// Called with the count at construction, before the layer is shared, and
/// after each change. The count is taken under the session table's lock
/// and delivered after that lock is dropped, so the call does not stall
/// the table. A later count is never overtaken by an earlier one; a count
/// that lost the race is skipped, and the sink keeps the latest. The call
/// must return without waiting, and must not re-enter the session layer:
/// the report gate is held across it.
pub type SessionsSink = Arc<dyn Fn(PerConnector<u32>) + Send + Sync>;

/// Where the layer reports each session whose handshake finished: its
/// connector and direction. A handshake still open is not a session, so the
/// probe of this node's own onion, dropped in its handshake, is never one
/// (`TOR_SUPERVISOR.md` §4.5a). Called from the session's task; it must
/// return without waiting and must not re-enter the session layer.
pub type EstablishedSink = Arc<dyn Fn(ConnectorId, Direction) + Send + Sync>;

/// Where the layer reports how long an owner held each delivered message:
/// its command, and the time its [`Taken`] lived. While that time runs the
/// session reads nothing from its peer, so this is the measurement a
/// second slot for a session would be reopened on
/// (`LINK_LAYER_LAYOUT.md`, the lease). Called from whichever thread drops
/// the lease; it must return without waiting and must not re-enter the
/// session layer.
pub type HoldSink = Arc<dyn Fn(Command, Duration) + Send + Sync>;

/// The three owners, as the composition hands them to the layer, and what
/// the managed Tor supervisor hears from it. `A` names the keys the two
/// asking owners register their requests with.
pub struct Owners<A: crate::door::Asks> {
    /// The lists and the dialer.
    pub peers: Arc<dyn PeerOwner>,
    /// Chain sync and block relay.
    pub sync: Arc<dyn SyncOwner<Ask = A::Sync>>,
    /// Transaction relay.
    pub relay: Arc<dyn RelayOwner<Ask = A::Relay, Intake = A::RelayIntake>>,
    /// The managed Tor supervisor's reachability probe. `None` when no
    /// supervisor runs: then no probe is minted, and none can arrive.
    pub probes: Option<Arc<dyn ProbeSink>>,
    /// The sessions each connector holds, for the supervisor's posture
    /// line (`TSR-Q12`). `None` when no supervisor runs.
    pub sessions: Option<SessionsSink>,
    /// Each session established, for the Tor Manager's onion-path reading
    /// (`TOR_SUPERVISOR.md` §4.5a). `None` when no supervisor runs.
    pub established: Option<EstablishedSink>,
    /// How long each delivered message was held, by command. `None` when
    /// nothing records it.
    pub holds: Option<HoldSink>,
}

impl<A: crate::door::Asks> Clone for Owners<A> {
    fn clone(&self) -> Self {
        Self {
            peers: Arc::clone(&self.peers),
            sync: Arc::clone(&self.sync),
            relay: Arc::clone(&self.relay),
            probes: self.probes.clone(),
            sessions: self.sessions.clone(),
            established: self.established.clone(),
            holds: self.holds.clone(),
        }
    }
}

impl<A: crate::door::Asks> fmt::Debug for Owners<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Owners")
    }
}

/// The owners that hold no places: what the layer's shared state keeps.
#[derive(Clone)]
pub(crate) struct Sinks {
    pub(crate) peers: Arc<dyn PeerOwner>,
    pub(crate) probes: Option<Arc<dyn ProbeSink>>,
    pub(crate) established: Option<EstablishedSink>,
    pub(crate) holds: Option<HoldSink>,
}

impl Sinks {
    /// The facts of an established session to the sinks and the peers
    /// owner.
    pub(crate) fn established(&self, session: &Established) {
        if let Some(sink) = &self.established {
            sink(session.handle().connector(), session.handle().direction());
        }
        self.peers.on_established(session);
    }
}
