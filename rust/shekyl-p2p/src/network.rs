// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The network as one value: built from a [`NetworkPlan`] and the node's
//! two owners-in-waiting, started in the order its parts depend on each
//! other, stopped in the reverse.
//!
//! **Start order.** The transport runtime and the process clock; the
//! timing engine on that clock; the link gate on the same clock; the
//! inbound ceiling, resolved once; the peers owner (the dialer, its lists,
//! the plan's addresses); the relay owner; the connectors as the session
//! layer's dial; the session layer over all three owners; the dialer and
//! the ban verbs attached to it; the ban expiry and the periodic reports;
//! then each connector the plan names: its listeners bound, its route
//! published, its owner loop started, its accept loops spawned.
//!
//! **Stop order.** The owner loops end and their threads are joined; the
//! session layer closes every slot; the relay owner stops; the engine
//! closes, which ends every timing owner; the runtime shuts down within
//! its timeout; the links are withdrawn.

use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use shekyl_capped_stream::{node_gate, process_write_stall};
use shekyl_clearnet::{channel_choice, zero_tally, Linger};
use shekyl_dialer::Dialer;
use shekyl_p2p_session::{
    Board, Intervals, Owners, Parts, PerConnector, ProbeHandshake, SessionConfig, SessionLayer,
};
use shekyl_peer_policy::InboundCeiling;
use shekyl_peerlist::RefusedSet;
use shekyl_relay::owner::{
    self as relay, PoolDoor, RelayConfig, RelayHandle, RelayParts, RelaySnapshot, RelayStartError,
    SecureRelayRng,
};
use shekyl_relay::NodeSync;
use shekyl_runtime::{runtime, Pool, RuntimeBudget, ThreadName};
use shekyl_socks::{Proxy, SocksUsername};
use shekyl_timing_engine::{Clock, EngineService, Handle, MonotonicClock};
use shekyl_transport_layer::{
    spans, ConnectorId, Direction, DownCause, InboundFacet, Links, PathReading, PathSource, Route,
    RoutePublish, SocketId, Sockets, CLEARNET_READING_WAIT_NANOS,
};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::bans::{self, BanSpan, Bans};
use crate::descriptors;
use crate::dial::{ClearnetReady, Connectors, Spans, ACCEPT_BACKOFF};
use crate::facts::{
    self, ConnectorCounts, HoldTime, Holds, LinkTotals, ListedAddress, SocketTraffic,
};
use crate::path::{OnionPathSource, OutboundSessions, PathFact, PathFactsSink};
use crate::peers::{self, OwnerLoops, Peers};
use crate::plan::{LinkLimits, NetworkPlan, TorPlan};
use crate::tor::{SupervisorFeeds, TorLink, TOR_SOCKS_TIMEOUT};

/// What the node hands the network. `K` is the key chain sync asks its
/// requests with (`SESSION_OWNER_ROUND.md`, `LO-2`): the network carries
/// it to the session layer and never reads it.
pub struct NetworkParts<K> {
    /// The configuration, resolved.
    pub plan: NetworkPlan,
    /// The node's socket table: the one admission.
    pub sockets: Sockets,
    /// The sync owner's port. Its task is spawned by the node after the
    /// network starts, on the network's engine.
    pub sync: Arc<dyn shekyl_p2p_session::SyncOwner<Ask = K>>,
    /// The pool, as the relay owner admits to it and serves from it.
    pub pool: Arc<dyn PoolDoor>,
    /// The node's synchronised/unsynchronised watch.
    pub node_sync: watch::Receiver<NodeSync>,
    /// The chain tip as the handshake and timed sync carry it, beside the
    /// caps it fixes on what peers send (`ARCHIVAL_SETTLEMENT_WRITER.md`
    /// §18.5).
    pub tip: watch::Receiver<shekyl_p2p_session::AdvertisedTip>,
    /// What the managed-Tor supervisor hears, when one runs.
    pub supervisor: Option<SupervisorFeeds>,
}

/// [`SupervisorFeeds`] split for the parts that take them, each `None`
/// when no supervisor runs.
struct SupervisorParts {
    tally: Option<shekyl_dialer::TallySink>,
    path: Option<PathFactsSink>,
    /// The Tor Manager's declared wait for a reading; zero when none runs.
    reading_wait: Duration,
    probes: Option<Arc<dyn shekyl_p2p_session::ProbeSink>>,
    verdict: Option<shekyl_relay::owner::VerdictSink>,
    sessions: Option<shekyl_p2p_session::SessionsSink>,
}

impl SupervisorParts {
    fn of(feeds: Option<SupervisorFeeds>) -> Self {
        match feeds {
            Some(SupervisorFeeds {
                tally,
                path,
                reading_wait,
                probes,
                verdict,
                sessions,
            }) => Self {
                tally: Some(tally),
                path: Some(path),
                reading_wait,
                probes: Some(probes),
                verdict: Some(verdict),
                sessions: Some(sessions),
            },
            None => Self {
                tally: None,
                path: None,
                reading_wait: Duration::ZERO,
                probes: None,
                verdict: None,
                sessions: None,
            },
        }
    }
}

/// Where the connectors listen.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listening {
    /// The clearnet listeners, as bound.
    pub clearnet: Vec<SocketAddr>,
    /// The loopback listener an onion service forwards to.
    pub tor_forward: Option<SocketAddr>,
}

/// Why the network could not start. Nothing started is undone by the
/// error; the parts that did start are dropped with it.
#[derive(Debug)]
pub enum StartError {
    /// The transport runtime could not start.
    Runtime(std::io::Error),
    /// A listener could not bind.
    Bind {
        addr: SocketAddr,
        error: std::io::Error,
    },
    /// The clearnet channel choice was refused.
    Channel(String),
    /// The relay owner could not start.
    Relay(RelayStartError),
    /// A connector's owner loop could not start.
    OwnerLoop(ConnectorId),
}

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Runtime(e) => write!(f, "the transport runtime could not start: {e}"),
            Self::Bind { addr, error } => write!(f, "could not bind {addr}: {error}"),
            Self::Channel(e) => write!(f, "the clearnet channel could not be chosen: {e}"),
            Self::Relay(e) => write!(f, "the relay owner could not start: {e}"),
            Self::OwnerLoop(c) => write!(f, "{c:?}'s owner loop could not start"),
        }
    }
}

impl std::error::Error for StartError {}

/// The ban timer's generation: one per engine this process starts.
static ENGINE_GENERATION: AtomicU64 = AtomicU64::new(0);

type Layer = SessionLayer<MonotonicClock>;

/// The keys the node's two asking owners register their requests with:
/// chain sync's `K`, and the relay's refill round.
struct NodeAsks<K>(std::marker::PhantomData<fn() -> K>);

impl<K: Send + Sync + 'static> shekyl_p2p_session::Asks for NodeAsks<K> {
    type Sync = K;
    type Relay = shekyl_relay::owner::RefillKey;
}

struct Inner {
    pool: Mutex<Option<Pool>>,
    runtime: tokio::runtime::Handle,
    engine: EngineService<MonotonicClock>,
    handle: Handle<MonotonicClock>,
    clock: MonotonicClock,
    sockets: Sockets,
    links: Arc<Links>,
    dialer: Peers,
    loops: OwnerLoops,
    relay: RelayHandle,
    layer: Layer,
    connectors: Arc<Connectors>,
    /// The connectors the plan starts, in declaration order. `daemon_status`
    /// reports one row for each and none for the others.
    running: Vec<ConnectorId>,
    tor_link: Arc<TorLink>,
    /// The Tor connector's source of path readings: the Tor Manager's
    /// reading, as it publishes it.
    onion_path: Arc<OnionPathSource>,
    bans: Bans,
    /// How long owners held delivered messages, by command.
    holds: Arc<Holds>,
    listening: Listening,
    stopped: AtomicBool,
}

/// The network. Clones share one network; [`Network::stop`] stops it once.
#[derive(Clone)]
pub struct Network {
    inner: Arc<Inner>,
}

impl Network {
    /// Build and start the network `parts` describe.
    ///
    /// # Errors
    /// [`StartError`].
    pub fn start<K: Send + Sync + 'static>(parts: NetworkParts<K>) -> Result<Self, StartError> {
        let NetworkParts {
            plan,
            sockets,
            sync,
            pool: door,
            node_sync,
            tip,
            supervisor,
        } = parts;
        let SupervisorParts {
            tally,
            path,
            reading_wait,
            probes,
            verdict,
            sessions,
        } = SupervisorParts::of(supervisor);

        // The transport runtime and the one process clock. The engine
        // (every transport deadline) and the link gate read the origin
        // every ban reads, so an admission check that compares an engine
        // `now` with a ban compares on one clock.
        let name = ThreadName::new("p2p-transport").map_err(|e| {
            StartError::Runtime(std::io::Error::new(std::io::ErrorKind::InvalidInput, e))
        })?;
        let pool = runtime(
            RuntimeBudget {
                workers: NonZeroUsize::new(spans::WORKERS).unwrap_or(NonZeroUsize::MIN),
                blocking: NonZeroUsize::new(spans::BLOCKING).unwrap_or(NonZeroUsize::MIN),
            },
            &name,
        )
        .map_err(StartError::Runtime)?;
        let handle = pool.handle().clone();
        let clock = MonotonicClock::new();
        let engine = EngineService::start(clock.clone());
        let timing = engine.handle();
        let generation = ENGINE_GENERATION.fetch_add(1, Ordering::AcqRel) + 1;
        {
            let gate_clock = clock.clone();
            node_gate().install_clock(Arc::new(move || gate_clock.now().get()));
        }
        node_gate().set_up(plan.limits.upload);
        node_gate().set_down(plan.limits.download);
        if spans::MEASUREMENT_SPANS {
            tracing::warn!(
                tor_dial_within_ns = spans::TOR_DIAL_WITHIN_NANOS,
                tor_gap_within_ns = spans::TOR_GAP_WITHIN_NANOS,
                "measurement build: the Tor gap deadline is lifted to the dial's; not a release"
            );
        }

        // The inbound ceiling, resolved once before the listeners bind:
        // the reservation counts them with what the daemon promised.
        let ceiling = descriptors::inbound_ceiling(
            plan.reserved_descriptors
                .saturating_add(plan.listener_descriptors()),
        );
        tracing::info!(?ceiling, "inbound ceiling");

        // The peers owner.
        let links = Arc::new(Links::new());
        let refused = if plan.allow_local {
            RefusedSet::EMPTY
        } else {
            RefusedSet::NON_GLOBAL
        };
        let dialer: Peers = Arc::new(Dialer::new(
            timing.clone(),
            Arc::clone(&links),
            &sockets,
            refused,
            Box::new(SecureRelayRng),
        ));
        let tor_link = Arc::new(TorLink::new());
        if let Some(tally) = tally {
            dialer.report_link(ConnectorId::Tor, tally);
        }
        if let Some(clearnet) = &plan.clearnet {
            dialer.set_own_addresses(ConnectorId::Clearnet, clearnet.own.clone());
        }
        if let TorPlan::Operator { own, .. } = &plan.tor {
            dialer.set_own_addresses(ConnectorId::Tor, own.clone());
        }
        peers::apply(&dialer, &plan.peers);

        // The relay owner.
        let relay = relay::start(RelayParts {
            config: RelayConfig::inherited(plan.connectors(), plan.relay_noise),
            pool: door,
            node_sync,
            timing: timing.clone(),
            runtime: handle.clone(),
            rng: Box::new(SecureRelayRng),
            verdict,
        })
        .map_err(StartError::Relay)?;

        // The connectors and the session layer over the three owners.
        let connectors = Arc::new(Connectors {
            runtime: handle.clone(),
            engine: timing.clone(),
            sockets: sockets.clone(),
            links: Arc::clone(&links),
            network_id: plan.network_id,
            spans: Spans::measured(),
            on_cause: Connectors::on_cause(),
            clearnet: Mutex::new(None),
            tor_proxy: Mutex::new(None),
            path_facts: path.clone(),
        });
        // A new inbound Tor session is the Tor Manager's working fact; the
        // probe of this node's own onion is dropped in its handshake and is
        // never one (`TOR_SUPERVISOR.md` §4.5a).
        let established = path.clone().map(|facts| {
            let clock = timing.clock().clone();
            Arc::new(move |connector, direction| {
                if connector == ConnectorId::Tor && direction == Direction::Inbound {
                    facts(PathFact::InboundTorSession(clock.stamp()));
                }
            }) as shekyl_p2p_session::EstablishedSink
        });
        let holds = Arc::new(Holds::default());
        let layer = SessionLayer::new(Parts {
            sockets: sockets.clone(),
            config: SessionConfig {
                network_id: plan.network_id,
                handshake_within: PerConnector {
                    clearnet: Duration::from_nanos(spans::CLEARNET_GAP_WITHIN_NANOS),
                    tor: Duration::from_nanos(spans::TOR_GAP_WITHIN_NANOS),
                },
                intervals: Intervals::default(),
            },
            owners: Owners::<NodeAsks<K>> {
                peers: Arc::clone(&dialer) as Arc<dyn shekyl_p2p_session::PeerOwner>,
                sync,
                relay: Arc::clone(&relay.port)
                    as Arc<
                        dyn shekyl_p2p_session::RelayOwner<Ask = shekyl_relay::owner::RefillKey>,
                    >,
                probes,
                sessions,
                established,
                holds: Some(holds.sink()),
            },
            connectors: Arc::clone(&connectors) as Arc<dyn shekyl_p2p_session::Dial>,
            timing: timing.clone(),
            tip,
            runtime: handle.clone(),
            rng: Box::new(SecureRelayRng),
        });
        dialer.attach(layer.clone());
        // Each connector's source of path readings (`DIALER_OUTAGE_EVIDENCE.md`
        // §3.3): Tor asks the Tor Manager, clearnet reads its outbound
        // sessions.
        let onion_path = Arc::new(OnionPathSource::new(
            path,
            u64::try_from(reading_wait.as_nanos()).unwrap_or(u64::MAX),
        ));
        dialer.set_path_source(
            ConnectorId::Tor,
            Arc::clone(&onion_path) as Arc<dyn PathSource>,
        );
        dialer.set_path_source(
            ConnectorId::Clearnet,
            Arc::new(OutboundSessions::new(
                layer.clone(),
                ConnectorId::Clearnet,
                CLEARNET_READING_WAIT_NANOS,
            )),
        );
        let bans = Bans::new(sockets.clone(), clock.clone());
        bans.attach(layer.clone());
        for target in &plan.bans {
            bans.ban(*target, BanSpan::Permanent);
        }
        bans::spawn_expiry(&handle, &timing, sockets.clone(), generation);
        crate::reports::spawn_lateness_report(&handle, timing.clone());
        crate::reports::spawn_refusal_report(&handle, &timing, sockets.clone());

        let mut network = Self {
            inner: Arc::new(Inner {
                pool: Mutex::new(Some(pool)),
                runtime: handle,
                engine,
                handle: timing,
                clock,
                sockets,
                links,
                dialer,
                loops: OwnerLoops::new(),
                relay: relay.handle,
                layer,
                connectors,
                running: plan.connectors(),
                tor_link,
                onion_path,
                bans,
                holds,
                listening: Listening::default(),
                stopped: AtomicBool::new(false),
            }),
        };
        let listening = match network.start_connectors(&plan, ceiling) {
            Ok(listening) => listening,
            Err(err) => {
                network.stop();
                return Err(err);
            }
        };
        Arc::get_mut(&mut network.inner)
            .expect("no clone before the connectors start")
            .listening = listening;
        Ok(network)
    }

    fn start_connectors(
        &self,
        plan: &NetworkPlan,
        ceiling: InboundCeiling,
    ) -> Result<Listening, StartError> {
        let inner = &self.inner;
        let mut listening = Listening::default();
        if let Some(clearnet) = &plan.clearnet {
            let kind = channel_choice(ConnectorId::Clearnet.column())
                .map_err(|e| StartError::Channel(format!("{e:?}")))?;
            let tally = Arc::new(zero_tally());
            let mut listeners = Vec::with_capacity(clearnet.listen.len());
            for addr in &clearnet.listen {
                let listener = inner
                    .runtime
                    .block_on(TcpListener::bind(*addr))
                    .map_err(|error| StartError::Bind { addr: *addr, error })?;
                listening.clearnet.push(
                    listener
                        .local_addr()
                        .map_err(|error| StartError::Bind { addr: *addr, error })?,
                );
                listeners.push(listener);
            }
            let route = clearnet
                .proxy
                .as_ref()
                .map_or(Route::Direct, |proxy| Route::Socks(proxy.at()));
            *inner.connectors.clearnet.lock().expect("clearnet") = Some(ClearnetReady {
                kind,
                tally: Arc::clone(&tally),
                proxy: clearnet.proxy.clone(),
            });
            if let RoutePublish::Installed { .. } =
                inner
                    .links
                    .publish_usable(ConnectorId::Clearnet, route, inner.clock.now())
            {
                tracing::info!("the clearnet connector dials {route:?}");
            }
            if !inner.loops.start(
                &inner.dialer,
                ConnectorId::Clearnet,
                &inner.handle,
                plan.seeds,
            ) {
                return Err(StartError::OwnerLoop(ConnectorId::Clearnet));
            }
            let spans = inner.connectors.spans;
            let linger = {
                let engine = inner.handle.clone();
                let span = spans.clearnet_handshake_within;
                let cap = inner.sockets.clearnet_linger_cap(span);
                inner
                    .runtime
                    .block_on(async move { Linger::spawn(engine, cap, span) })
            };
            let publish = crate::dial::adopt_clearnet(inner.layer.clone());
            for listener in listeners {
                let inbound = shekyl_clearnet::Inbound {
                    sockets: inner.sockets.clone(),
                    ceiling: move || ceiling,
                    kind,
                    network_id: plan.network_id,
                    handshake_within: spans.clearnet_handshake_within,
                    gap_within: Some(spans.clearnet_gap_within),
                    tally: Arc::clone(&tally),
                    on_cause: Arc::clone(&inner.connectors.on_cause),
                    send_queue: shekyl_p2p_session::CONNECTOR_QUEUE,
                    admitted: Arc::clone(&publish),
                    linger: linger.clone(),
                    backoff: ACCEPT_BACKOFF,
                };
                let engine = inner.handle.clone();
                drop(inner.runtime.spawn(async move {
                    shekyl_clearnet::accept_inbound(listener, inbound, engine).await;
                }));
            }
        }
        match &plan.tor {
            TorPlan::None => {}
            TorPlan::Managed => {
                if !inner
                    .loops
                    .start(&inner.dialer, ConnectorId::Tor, &inner.handle, plan.seeds)
                {
                    return Err(StartError::OwnerLoop(ConnectorId::Tor));
                }
                let forward = self.bind_tor(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
                listening.tor_forward = Some(forward.0);
                self.spawn_tor_accept(
                    forward.1,
                    ceiling,
                    crate::dial::adopt_tor(inner.layer.clone()),
                );
            }
            TorPlan::Operator {
                socks,
                onion_listen,
                ..
            } => {
                self.install_tor_proxy(socks.clone());
                if !inner
                    .loops
                    .start(&inner.dialer, ConnectorId::Tor, &inner.handle, plan.seeds)
                {
                    return Err(StartError::OwnerLoop(ConnectorId::Tor));
                }
                if let Some(extra) = onion_listen {
                    let forward = self.bind_tor(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
                    listening.tor_forward = Some(forward.0);
                    let publish = crate::dial::adopt_tor(inner.layer.clone());
                    self.spawn_tor_accept(forward.1, ceiling, Arc::clone(&publish));
                    let extra = self.bind_tor(*extra)?;
                    self.spawn_tor_accept(extra.1, ceiling, publish);
                }
            }
        }
        Ok(listening)
    }

    fn bind_tor(&self, addr: SocketAddr) -> Result<(SocketAddr, TcpListener), StartError> {
        let listener = self
            .inner
            .runtime
            .block_on(TcpListener::bind(addr))
            .map_err(|error| StartError::Bind { addr, error })?;
        let local = listener
            .local_addr()
            .map_err(|error| StartError::Bind { addr, error })?;
        Ok((local, listener))
    }

    fn spawn_tor_accept(
        &self,
        listener: TcpListener,
        ceiling: InboundCeiling,
        admitted: shekyl_tor::Publish,
    ) {
        let inner = &self.inner;
        let spans = inner.connectors.spans;
        let inbound = shekyl_tor::Inbound {
            sockets: inner.sockets.clone(),
            ceiling: move || ceiling,
            gap_within: spans.tor_gap_within,
            on_cause: Arc::clone(&inner.connectors.on_cause),
            send_queue: shekyl_p2p_session::CONNECTOR_QUEUE,
            admitted,
            backoff: ACCEPT_BACKOFF,
        };
        let engine = inner.handle.clone();
        drop(inner.runtime.spawn(async move {
            shekyl_tor::accept_inbound(listener, inbound, engine).await;
        }));
    }

    /// An operator's Tor: its proxy is what every Tor dial presents, and
    /// its SOCKS address is the Tor link's route. An operator's Tor gives
    /// the dialer no window (its `SocksTimeout` is not this node's).
    fn install_tor_proxy(&self, socks: Proxy) {
        self.inner.dialer.set_window(ConnectorId::Tor, None);
        let (at, authenticates) = (socks.at(), socks.authenticates());
        self.inner.connectors.set_tor_proxy(socks);
        if let RoutePublish::Installed { .. } = self.inner.links.publish_usable(
            ConnectorId::Tor,
            Route::Socks(at),
            self.inner.clock.now(),
        ) {
            tracing::info!(
                "the Tor connector dials through the SOCKS proxy at {at}{}",
                if authenticates {
                    ", with the configured username and password"
                } else {
                    ""
                }
            );
        }
    }

    /// Where the connectors listen.
    #[must_use]
    pub fn listening(&self) -> &Listening {
        &self.inner.listening
    }

    /// The process timing engine: every wake in the node is one of its
    /// owners.
    #[must_use]
    pub fn engine(&self) -> Handle<MonotonicClock> {
        self.inner.handle.clone()
    }

    /// The process clock the engine, the link gate and the bans read.
    #[must_use]
    pub fn clock(&self) -> MonotonicClock {
        self.inner.clock.clone()
    }

    /// The transport runtime's handle.
    #[must_use]
    pub fn runtime(&self) -> &tokio::runtime::Handle {
        &self.inner.runtime
    }

    /// The relay owner's handle: local relay, departures, the origin
    /// verdict, the snapshot.
    #[must_use]
    pub fn relay(&self) -> &RelayHandle {
        &self.inner.relay
    }

    /// The ban verbs.
    #[must_use]
    pub fn bans(&self) -> &Bans {
        &self.inner.bans
    }

    /// The session board at this moment. Cloning it clones an `Arc`.
    #[must_use]
    pub fn board(&self) -> Board {
        self.inner.layer.board()
    }

    /// Traffic the link gate holds for one admission id.
    #[must_use]
    pub fn socket_traffic(&self, id: SocketId) -> SocketTraffic {
        facts::socket_traffic(id)
    }

    /// The link totals.
    #[must_use]
    pub fn link_totals(&self) -> LinkTotals {
        facts::link_totals()
    }

    /// The peer lists, white then gray, for every connector or clearnet
    /// only. Each row is the list's address, not an RPC rendering of it.
    #[must_use]
    pub fn listed(&self, public_only: bool) -> Vec<ListedAddress> {
        facts::listed(&self.inner.dialer, public_only)
    }

    /// The relay owner's published snapshot.
    #[must_use]
    pub fn relay_snapshot(&self) -> Arc<RelaySnapshot> {
        self.inner.relay.snapshot()
    }

    /// One row per connector this network runs, in declaration order: its
    /// sockets per direction and its white and gray list sizes.
    #[must_use]
    pub fn peer_counts(&self) -> Vec<ConnectorCounts> {
        facts::peer_counts(&self.inner.sockets, &self.inner.dialer, &self.inner.running)
    }

    /// Established sessions, outbound then inbound.
    #[must_use]
    pub fn session_counts(&self) -> (u64, u64) {
        facts::session_counts(&self.inner.layer.board())
    }

    /// Store the address file if its interval has passed. The node calls
    /// this from its housekeeping.
    ///
    /// # Errors
    /// The store's write.
    pub fn store_addresses_if_due(&self) -> std::io::Result<bool> {
        self.inner.dialer.store_if_due(self.inner.clock.now())
    }

    /// The Tor Manager's onion-path reading, learned at `at_nanos` on the
    /// process clock (`TOR_SUPERVISOR.md` §4.5a): the Tor connector's source
    /// answers from it, and a newer one rings the dialer's bell.
    pub fn publish_onion_path(&self, reading: PathReading, at_nanos: u64) {
        self.inner.onion_path.publish(reading, at_nanos);
    }

    /// Mint the Tor probe's handshake (`TOR_SUPERVISOR.md` §4.5).
    #[must_use]
    pub fn mint_probe(&self) -> Option<ProbeHandshake> {
        self.inner.layer.mint_probe()
    }

    /// The managed Tor is running at `socks`: publish the route, give the
    /// dialer that Tor's `SocksTimeout` window, and return the route's
    /// incarnation.
    pub fn publish_managed_running(&self, socks: SocketAddr) -> u64 {
        let inner = &self.inner;
        inner
            .dialer
            .set_window(ConnectorId::Tor, TOR_SOCKS_TIMEOUT.earliest_expiry());
        inner
            .connectors
            .set_tor_proxy(Proxy::unauthenticated(socks));
        let published =
            inner
                .links
                .publish_usable(ConnectorId::Tor, Route::Socks(socks), inner.clock.now());
        inner
            .tor_link
            .record_managed(published.incarnation(), socks);
        published.incarnation()
    }

    /// The operator's link budget, changed while running (`option set`,
    /// `DAEMON_CONFIG_CUTOVER.md` §2.7): the same gate the start set.
    pub fn set_limits(&self, limits: LinkLimits) {
        node_gate().set_up(limits.upload);
        node_gate().set_down(limits.download);
    }

    /// One uniform draw from the OS CSPRNG, for the managed Tor's probe
    /// delay (`TOR_SUPERVISOR.md` §4.5). The supervisor's core maps it onto
    /// the delay range; a predictable delay is the self-probe signature the
    /// jitter exists to hide.
    #[must_use]
    pub fn probe_delay_draw(&self) -> u64 {
        use shekyl_draw_rng::RelayRng;
        SecureRelayRng.next_u64()
    }

    /// The managed Tor's SOCKS address while the link is that route.
    #[must_use]
    pub fn managed_socks(&self) -> Option<SocketAddr> {
        self.inner.tor_link.managed_socks(&self.inner.links)
    }

    /// The managed route with `isolation` as its pair, for this node's own
    /// dials through its Tor.
    #[must_use]
    pub fn managed_route(&self, isolation: &Arc<SocksUsername>) -> Option<Proxy> {
        self.inner
            .tor_link
            .managed_route(&self.inner.links, isolation)
    }

    /// The Tor link's inbound facet for `incarnation`.
    pub fn publish_tor_inbound(&self, incarnation: u64, inbound: InboundFacet) -> bool {
        self.inner
            .links
            .publish_inbound(ConnectorId::Tor, incarnation, inbound)
    }

    /// The Tor link at `incarnation` fell.
    pub fn publish_tor_down(&self, incarnation: u64, cause: DownCause) -> bool {
        self.inner
            .links
            .publish_down(ConnectorId::Tor, incarnation, cause, self.inner.clock.now())
    }

    /// This node's own onion, once the managed Tor publishes it.
    pub fn note_own_onion(&self, service_id: &str, virtual_port: u16) {
        peers::note_own_onion(&self.inner.dialer, service_id, virtual_port);
    }

    /// How long owners held delivered messages, by command, since the
    /// network started. A command none of whose messages was held has no
    /// row. [`Self::stop`] logs the same rows.
    #[must_use]
    pub fn hold_times(&self) -> Vec<HoldTime> {
        self.inner.holds.read()
    }

    /// Stop the network in dependency order. A second call does nothing.
    pub fn stop(&self) {
        let inner = &self.inner;
        if inner.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        inner.loops.stop(&inner.dialer);
        inner.layer.shutdown();
        inner.bans.detach();
        inner.relay.stop();
        inner.engine.close();
        let pool = inner.pool.lock().expect("pool").take();
        if let Some(pool) = pool {
            pool.shutdown(Duration::from_nanos(spans::SHUTDOWN_TIMEOUT_NANOS));
        }
        let stall = process_write_stall();
        tracing::info!(
            closes = stall.closes,
            max_ns = stall.max_ns,
            in_flight_at_close = stall.in_flight_at_close,
            in_flight_max_ns = stall.in_flight_at_close_max_ns,
            histogram_ns = %crate::reports::pow2_histogram(&stall.buckets),
            "process write stall"
        );
        for held in inner.holds.read() {
            tracing::info!(
                command = held.command.wire_id(),
                count = held.count,
                total_ns = u64::try_from(held.total.as_nanos()).unwrap_or(u64::MAX),
                longest_ns = u64::try_from(held.longest.as_nanos()).unwrap_or(u64::MAX),
                "delivered messages held"
            );
        }
        inner.sockets.clear_zone_caps();
        for connector in ConnectorId::ALL {
            inner.links.withdraw(*connector);
        }
    }
}
