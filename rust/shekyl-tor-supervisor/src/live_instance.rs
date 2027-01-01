// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One instance against a real Tor, as a host runs it, for the live tests
//! (`#[cfg(test)]` only): the driver ([`Instance`]) over a host shaped like
//! the daemon's.
//!
//! The host recognises its probe the way the daemon does: the nonce is
//! minted into the daemon's own table (`shekyl_p2p_session`'s
//! `HandshakeNonceSet`) on the Tor connector, and the onion's forward
//! listener takes it from that table. The request around the nonce is this
//! file's own fixed head, not the daemon's handshake frame: what is under
//! test is whose table recognises the nonce, not the frame's codec.
//!
//! Every fact the host and its `Beside` hear goes to the test as a
//! [`Heard`], in order.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use shekyl_draw_rng::SplitMix64;
use shekyl_p2p_session::{HandshakeNonce, HandshakeNonceSet, InFlightNonce, NonceTake};
use shekyl_socks::Proxy;
use shekyl_timing_engine::{Clock, EngineService, MonotonicClock};
use shekyl_tor_control_client::control::{ServiceId, ServingListener, SocksTimeout};
use shekyl_tor_control_client::supervisor::{Inbound, Policy, Report};
use shekyl_transport_layer::ConnectorId;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::test_support::launch_binary;
use crate::{
    instance_inbox, Beside, DataDirs, Instance, InstanceEnd, InstanceHost, InstanceOwner,
    InstancePoster, InstanceRoot, IsolationPair, OnionPorts, OnionSource, PinSource, ProbeArrival,
    ProbeTicket, RouteDown, RouteMark, Said, Start,
};

/// The onion's virtual port in these tests.
pub(crate) const VIRTUAL_PORT: u16 = 11_031;

/// The head every probe request starts with; the nonce follows it.
const PROBE_HEAD: &[u8] = b"shekyl-live-probe ";

/// How long the forward listener waits for a request's bytes.
const READ_BOUND: Duration = Duration::from_secs(30);

/// What the host and its `Beside` heard, in order.
#[derive(Debug)]
pub(crate) enum Heard {
    /// Tor is running, under the mark.
    RouteUp(RouteMark),
    /// The route fell.
    RouteDown(RouteMark, RouteDown),
    /// Tor answered an `ADD_ONION` for the onion.
    Published(RouteMark, ServiceId),
    /// The verdict on the onion.
    Inbound(RouteMark, Inbound),
    /// The forward listener read a probe's head and asked the table.
    Took(NonceTake),
    /// What the instance said ([`InstanceHost::say`]), as text: the run's
    /// record, kept for a failure's message.
    Said(String),
}

/// The daemon-shaped host: its route, its probe table, what it hears.
struct LiveHost {
    heard: mpsc::UnboundedSender<Heard>,
    socks: Arc<Mutex<Option<SocketAddr>>>,
    nonces: HandshakeNonceSet,
    rng: SplitMix64,
    clock: MonotonicClock,
    routes: u64,
}

impl InstanceHost for LiveHost {
    type Held = InFlightNonce;

    fn route_up(&mut self, socks: SocketAddr) -> RouteMark {
        self.routes += 1;
        let mark = RouteMark::new(self.routes);
        *self.socks.lock().expect("the route") = Some(socks);
        let _heard = self.heard.send(Heard::RouteUp(mark));
        mark
    }

    fn route_down(&mut self, mark: RouteMark, cause: RouteDown) {
        *self.socks.lock().expect("the route") = None;
        let _heard = self.heard.send(Heard::RouteDown(mark, cause));
    }

    fn probe_route(&self, pair: &IsolationPair) -> Option<Proxy> {
        let socks = (*self.socks.lock().expect("the route"))?;
        Some(Proxy::authenticated_shared(
            socks,
            Arc::clone(pair.shared()),
        ))
    }

    fn mint_probe(&mut self) -> Option<ProbeTicket<InFlightNonce>> {
        let minted_at = self.clock.now();
        let nonce = self
            .nonces
            .mint_probe(ConnectorId::Tor, minted_at, &mut self.rng);
        Some(ProbeTicket {
            request: request_of(nonce.bytes()),
            minted_at,
            held: nonce,
        })
    }

    fn inbound(&mut self, mark: RouteMark, _onion: &ServiceId, verdict: Inbound) {
        let _heard = self.heard.send(Heard::Inbound(mark, verdict));
    }

    fn say(&self, said: Said) {
        let _heard = self.heard.send(Heard::Said(format!("{said:?}")));
    }
}

struct LiveBeside {
    heard: mpsc::UnboundedSender<Heard>,
}

impl Beside for LiveBeside {
    fn report(&mut self, _report: Report) {}

    fn published(&mut self, mark: RouteMark, onion: &ServiceId) {
        let _heard = self.heard.send(Heard::Published(mark, onion.clone()));
    }
}

/// A probe's request bytes: the head, then the nonce.
pub(crate) fn request_of(nonce: &HandshakeNonce) -> Vec<u8> {
    let mut request = PROBE_HEAD.to_vec();
    request.extend_from_slice(nonce);
    request
}

/// The onion's forward target. A stream whose first bytes are a probe's
/// head has its nonce taken from `nonces`; a probe of this instance goes to
/// its inbox as an arrival. Every stream is then closed, as the daemon's
/// handshake drops its own probe.
async fn forward(
    listener: TcpListener,
    nonces: HandshakeNonceSet,
    poster: InstancePoster,
    heard: mpsc::UnboundedSender<Heard>,
) {
    let clock = MonotonicClock::new();
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let nonces = nonces.clone();
        let poster = poster.clone();
        let heard = heard.clone();
        let clock = clock.clone();
        tokio::spawn(async move {
            let mut request = vec![0u8; PROBE_HEAD.len() + 32];
            let read = tokio::time::timeout(READ_BOUND, stream.read_exact(&mut request)).await;
            if !matches!(read, Ok(Ok(_))) || !request.starts_with(PROBE_HEAD) {
                return;
            }
            let mut nonce: HandshakeNonce = [0u8; 32];
            nonce.copy_from_slice(&request[PROBE_HEAD.len()..]);
            let take = nonces.take(ConnectorId::Tor, &nonce);
            if let NonceTake::Probe { minted_at } = take {
                let (arrived_at, asleep) = clock.asleep_then_now();
                poster.probe_arrived(ProbeArrival {
                    minted_at,
                    arrived_at,
                    asleep,
                });
            }
            let _heard = heard.send(Heard::Took(take));
        });
    }
}

/// What [`LiveInstance::next_or_end`] found.
#[derive(Debug)]
pub(crate) enum Next {
    /// A fact.
    Heard(Heard),
    /// The instance ended by itself.
    Ended(Result<(), InstanceEnd>),
    /// Nothing more can be heard.
    Quiet,
}

/// One instance, running on the test's runtime.
pub(crate) struct LiveInstance {
    owner: InstanceOwner,
    /// What a host posts through: here, its descriptor fetches.
    poster: InstancePoster,
    heard: mpsc::UnboundedReceiver<Heard>,
    /// The instance's probe table, shared with its host.
    pub(crate) nonces: HandshakeNonceSet,
    socks: Arc<Mutex<Option<SocketAddr>>>,
    run: Option<JoinHandle<Result<(), InstanceEnd>>>,
    forward: JoinHandle<()>,
    clock: MonotonicClock,
    rng: SplitMix64,
    /// Every fact [`Self::until`] passed over, the run's record for its
    /// failure's message.
    transcript: Vec<String>,
    _engine: EngineService<MonotonicClock>,
}

impl LiveInstance {
    /// An instance in the root at `root`, its directories as `dirs`, its
    /// onion per boot, on the Tor `SHEKYL_TEST_TOR_BINARY` names.
    pub(crate) async fn start(root: &Path, dirs: DataDirs) -> Self {
        let (heard_tx, heard) = mpsc::unbounded_channel();
        let socks = Arc::new(Mutex::new(None));
        let nonces = HandshakeNonceSet::new();
        let engine = EngineService::start(MonotonicClock::new());
        let (owner, inbox) = instance_inbox();
        let poster = inbox.poster();
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("the forward listener");
        let at = listener.local_addr().expect("the forward address");
        let forward = tokio::spawn(forward(
            listener,
            nonces.clone(),
            poster.clone(),
            heard_tx.clone(),
        ));
        owner.forward(crate::Forward::Loopback {
            at,
            listener: ServingListener::none(),
        });
        let binary = launch_binary();
        let start = Start {
            host: LiveHost {
                heard: heard_tx.clone(),
                socks: Arc::clone(&socks),
                nonces: nonces.clone(),
                rng: SplitMix64::new(seed()),
                clock: MonotonicClock::new(),
                routes: 0,
            },
            beside: LiveBeside { heard: heard_tx },
            root: InstanceRoot::at(root),
            dirs,
            onion: OnionSource::PerBoot,
            pin: PinSource::unchecked(binary),
            ports: OnionPorts {
                virtual_port: VIRTUAL_PORT,
                max_streams: 8,
            },
            socks_timeout: SocksTimeout::TorDefault,
            engine: engine.handle(),
            draws: Box::new(SplitMix64::new(seed())),
            free_space: |_| Ok(u64::MAX),
            policy: Policy::provisional(),
        };
        let instance = Instance::start(start, inbox).expect("the instance starts");
        let run = tokio::spawn(instance.run());
        Self {
            owner,
            poster,
            heard,
            nonces,
            socks,
            run: Some(run),
            forward,
            clock: MonotonicClock::new(),
            rng: SplitMix64::new(seed()),
            transcript: Vec::new(),
            _engine: engine,
        }
    }

    /// The next fact, or `None` at `within`.
    pub(crate) async fn next(&mut self, within: Duration) -> Option<Heard> {
        tokio::time::timeout(within, self.heard.recv())
            .await
            .ok()
            .flatten()
    }

    /// The first fact `pick` takes, every fact before it passed to `seen`.
    /// Panics naming `what` at `within`.
    pub(crate) async fn until<T>(
        &mut self,
        within: Duration,
        what: &str,
        mut pick: impl FnMut(&Heard) -> Option<T>,
    ) -> T {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let Some(heard) = self.next(left).await else {
                panic!(
                    "{what}: not heard within {within:?}; the last facts:\n{}",
                    tail(&self.transcript)
                );
            };
            self.transcript.push(format!("{heard:?}"));
            if let Some(found) = pick(&heard) {
                return found;
            }
        }
    }

    /// A probe nonce minted into this instance's table, held while the
    /// returned value lives.
    pub(crate) fn mint(&mut self) -> InFlightNonce {
        self.nonces
            .mint_probe(ConnectorId::Tor, self.clock.now(), &mut self.rng)
    }

    /// Dial `onion` through this instance's Tor, on a pair of its own, and
    /// write a probe request carrying `nonce`.
    pub(crate) async fn dial(
        &self,
        onion: &ServiceId,
        nonce: &HandshakeNonce,
    ) -> Option<crate::probe::ProbeDial> {
        let socks = (*self.socks.lock().expect("the route"))?;
        let pair = IsolationPair::mint().expect("a pair");
        let proxy = Proxy::authenticated_shared(socks, Arc::clone(pair.shared()));
        let request = request_of(nonce);
        let dial = crate::probe_own_onion(&proxy, onion, VIRTUAL_PORT, &request);
        tokio::time::timeout(Duration::from_secs(120), dial)
            .await
            .ok()
    }

    /// Ask this instance's Tor for `onion`'s descriptor, as a host does
    /// (§4.13), and wait for the answer. Panics at `within`.
    pub(crate) async fn fetch(
        &self,
        onion: &ServiceId,
        within: Duration,
    ) -> crate::DescriptorFetched {
        let (done, fetched) = tokio::sync::oneshot::channel();
        self.poster.fetch_descriptor(onion.clone(), done);
        tokio::time::timeout(within, fetched)
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "the fetch of {} not answered within {within:?}",
                    onion.as_str()
                )
            })
            .expect("the instance answers while it runs")
    }

    /// The next fact, or the instance's end when it ends by itself first.
    pub(crate) async fn next_or_end(&mut self) -> Next {
        let Some(run) = self.run.as_mut() else {
            return self.heard.recv().await.map_or(Next::Quiet, Next::Heard);
        };
        // A closed channel disables its branch: the end is waited for.
        tokio::select! {
            Some(heard) = self.heard.recv() => Next::Heard(heard),
            ended = run => {
                self.run = None;
                Next::Ended(ended.expect("the instance's task"))
            }
        }
    }

    /// Stop the instance and wait for its end: its Tor reaped, its
    /// directory ended.
    pub(crate) async fn stop(mut self) -> Result<(), InstanceEnd> {
        self.owner.stop();
        let run = self.run.take().expect("the instance runs");
        let ended = run.await.expect("the instance's task");
        self.forward.abort();
        ended
    }
}

/// A seed for a test's generator, from the operating system.
fn seed() -> u64 {
    let mut bytes = [0u8; 8];
    getrandom::getrandom(&mut bytes).expect("entropy");
    u64::from_le_bytes(bytes)
}

/// The last lines of a run's record, for a failure's message.
pub(crate) fn tail(lines: &[String]) -> String {
    const SHOWN: usize = 60;
    lines[lines.len().saturating_sub(SHOWN)..].join("\n")
}
