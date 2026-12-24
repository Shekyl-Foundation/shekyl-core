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
//! one session only.
//!
//! A message an owner receives arrives with a [`Taken`]. Dropping it is
//! the owner's acknowledgement that the message has been taken into the
//! owner's own state; the session reads its next frame only then (brief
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
use tokio::sync::OwnedSemaphorePermit;

use crate::endpoint::Endpoint;
use crate::handle::{Asked, Control, Established, RequestId};
use crate::layer::PerConnector;
use crate::link::Link;

/// The lease on one delivered message (`WSZ-6`, amended 2026-12-22): the
/// session's one permit, and the charge the message's bytes are held
/// under. Holding the message means holding both, and dropping this drops
/// both: the charge is released, the session's deadlines run again, and it
/// reads its next cell.
///
/// While it is held the session parses nothing more from its peer and no
/// deadline of the link runs, because the wait is this node's. An owner
/// keeps it only while it waits on local work; otherwise it moves the
/// bytes under a bound of its own and drops it.
pub struct Taken {
    lease: Option<Lease>,
    /// Released last, after the charge and the clock.
    _permit: OwnedSemaphorePermit,
}

/// What a lease gives back when it drops.
struct Lease {
    charge: Charge,
    link: Arc<Link>,
    control: Arc<dyn Control>,
    command: Command,
    since: Duration,
}

impl Taken {
    /// The lease on a message of `command`, delivered under `charge`, held
    /// from `since`: the session's link is paused here, and runs again
    /// when the lease drops.
    pub(crate) fn lease(
        permit: OwnedSemaphorePermit,
        charge: Charge,
        link: Arc<Link>,
        control: Arc<dyn Control>,
        command: Command,
        since: Duration,
    ) -> Self {
        link.lock().receiver.pause(since);
        Self {
            lease: Some(Lease {
                charge,
                link,
                control,
                command,
                since,
            }),
            _permit: permit,
        }
    }
}

impl Drop for Taken {
    fn drop(&mut self) {
        let Some(lease) = self.lease.take() else {
            return;
        };
        let Lease {
            charge,
            link,
            control,
            command,
            since,
        } = lease;
        drop(charge);
        let now = control.now();
        // The deadlines run again from here. The task arms the first of
        // them: it waits on the permit this lease holds, which is released
        // after this, and it arms the link after every read.
        link.lock().receiver.resume(now);
        control.held(command, now.saturating_sub(since));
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

/// One message the sync owner receives: the payload as the wire carried
/// it, under the arm that names its command. Decoding is the owner's,
/// as it was the router's.
///
/// A request a peer made comes with its [`Asked`], which the answer takes.
/// A reply comes with the [`RequestId`] of the request this node sent: the
/// link layer has already held it to that request's command, its entitled
/// size and its deadline, so the owner finds what it asked by the id and
/// matches nothing by hand. A reply whose id the owner has forgotten is
/// one to a request it withdrew: it is dropped, with no fault to the peer.
#[derive(Debug, PartialEq, Eq)]
pub enum SyncInbound {
    /// 2008, announced.
    NewCompactBlock(Vec<u8>),
    /// 2008 as the reply to a 2009 this node sent.
    MissingTxs(RequestId, Vec<u8>),
    /// 2009.
    RequestCompactMissingTx(Asked, Vec<u8>),
    /// 2011.
    RequestHeaders(Asked, Vec<u8>),
    /// 2012.
    ResponseHeaders(RequestId, Vec<u8>),
    /// 2013.
    RequestBodies(Asked, Vec<u8>),
    /// 2014.
    ResponseBodies(RequestId, Vec<u8>),
    /// 2015.
    NewBundle(Vec<u8>),
    /// 2016.
    RequestBundleBodies(Asked, Vec<u8>),
    /// 2017.
    ResponseBundleBodies(RequestId, Vec<u8>),
}

impl SyncInbound {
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
            | Self::MissingTxs(_, p)
            | Self::RequestCompactMissingTx(_, p)
            | Self::RequestHeaders(_, p)
            | Self::ResponseHeaders(_, p)
            | Self::RequestBodies(_, p)
            | Self::ResponseBodies(_, p)
            | Self::NewBundle(p)
            | Self::RequestBundleBodies(_, p)
            | Self::ResponseBundleBodies(_, p) => p,
        }
    }
}

/// The sync owner: chain sync and block relay.
pub trait SyncOwner: Send + Sync {
    /// A peer's sync payload, read as a claim and not judged here. From
    /// both handshake directions and both timed-sync directions. `taken`
    /// is the permit of the frame that carried it: the session reads its
    /// next frame once the owner has taken the claim (§7.7), so a peer's
    /// claims queue no faster than the owner takes them.
    fn claim(&self, session: &Established, sync: CoreSyncData, carrier: ClaimCarrier, taken: Taken);

    /// One of the owner's commands arrived.
    fn message(&self, session: &Established, message: SyncInbound, taken: Taken);

    /// A session completed its handshake.
    fn on_established(&self, session: &Established) {
        let _ = session;
    }

    /// A session closed with `end` as its first recorded end.
    fn on_closed(&self, facts: &SessionFacts, end: DialEnd) {
        let _ = (facts, end);
    }
}

/// The relay owner: transaction relay and the pool complement.
pub trait RelayOwner: Send + Sync {
    /// 2002 arrived and decoded: transactions in fluff. The command says
    /// so; the notice carries no flag.
    fn new_transactions(&self, session: &Established, batch: NewTransactions, taken: Taken);

    /// 2019 arrived and decoded: one transaction on its stem.
    fn stem_transaction(&self, session: &Established, stem: StemTransaction, taken: Taken);

    /// 2010 arrived and decoded. `asked` is what the one 2018 answers.
    fn txpool_complement(
        &self,
        session: &Established,
        request: GetTxpoolComplement,
        asked: Asked,
        taken: Taken,
    );

    /// 2018 arrived and decoded: the refill batch answering the 2010 this
    /// node sent as `request`. The link layer has held it to that request;
    /// an id the owner has forgotten is a round it gave up, and the batch
    /// is dropped with no fault to the peer.
    fn txpool_refill(
        &self,
        session: &Established,
        request: RequestId,
        reply: ResponseTxpoolComplement,
        taken: Taken,
    );

    /// A session completed its handshake.
    fn on_established(&self, session: &Established) {
        let _ = session;
    }

    /// A session closed with `end` as its first recorded end.
    fn on_closed(&self, facts: &SessionFacts, end: DialEnd) {
        let _ = (facts, end);
    }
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
/// the managed Tor supervisor hears from it.
#[derive(Clone)]
pub struct Owners {
    /// The lists and the dialer.
    pub peers: Arc<dyn PeerOwner>,
    /// Chain sync and block relay.
    pub sync: Arc<dyn SyncOwner>,
    /// Transaction relay.
    pub relay: Arc<dyn RelayOwner>,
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

impl Owners {
    pub(crate) fn established(&self, session: &Established) {
        if let Some(sink) = &self.established {
            sink(session.handle().connector(), session.handle().direction());
        }
        self.peers.on_established(session);
        self.sync.on_established(session);
        self.relay.on_established(session);
    }

    pub(crate) fn closed(&self, facts: &SessionFacts, end: DialEnd) {
        self.peers.on_closed(facts, end);
        self.sync.on_closed(facts, end);
        self.relay.on_closed(facts, end);
    }
}

impl fmt::Debug for Owners {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Owners")
    }
}
