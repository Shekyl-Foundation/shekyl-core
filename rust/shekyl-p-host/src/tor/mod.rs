// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The persona's Tor: one instance of the shared supervisor
//! (`TOR_PERSONA_HOST_ROUND.md` §2, §3, §8).
//!
//! The persona's Tor is driven by the same instance the daemon's is
//! (`shekyl-tor-supervisor`). What differs is the host the instance reaches
//! outside itself through, `PersonaHost`, and the values it starts with.
//! Nothing keeps facts beside a persona's instance
//! ([`shekyl_tor_supervisor::Alone`]).
//!
//! The instance checks that the persona's onion can be reached: it dials
//! the onion through its own Tor and writes a head carrying a nonce, and
//! the serving endpoint recognises it (`shekyl_p_serve::probe`). The
//! verdict comes back to the host, which keeps it for the bond gate's
//! confirmation and for the alarm board ([`OnionReadings`]).
//!
//! While the row reads confirmed, the host asks for a check of its own when
//! nothing has come in through the onion for the check's spacing
//! ([`silence`]; Rick, 2026-12-12).

use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use shekyl_draw_rng::RelayRng;
use shekyl_p_serve::{probe_request, ProbeHold, ProbeNonce, ProbeSink, ProbeTable};
use shekyl_socks::Proxy;
use shekyl_timing_engine::{Clock, Handle, MonotonicClock, OwnerClass, Tick};
use shekyl_tor_control_client::control::{ServiceId, SocksTimeout};
use shekyl_tor_control_client::onion_identity::OnionIdentity;
use shekyl_tor_control_client::supervisor::{Inbound, Policy};
use shekyl_tor_supervisor::{
    instance_inbox, Alone, DataDirs, FreeSpace, Instance, InstanceEnd, InstanceHost, InstanceInbox,
    InstanceOwner, InstancePoster, InstanceRoot, IsolationPair, OnionPorts, OnionSource, PinSource,
    ProbeArrival, ProbeTicket, RouteDown, RouteMark, Said, Start,
};
use shekyl_types::PSlot;
use tokio::sync::watch;
use tokio::task::JoinHandle;

mod dropped;
mod posture;
mod said;
mod silence;
mod verdict;

pub use dropped::{FirstInProcess, OnionDropped, Predecessor, StillUp};
pub use posture::{InstanceFault, TorPosture, TransportFault};
pub use said::{persona_line, LineKind, LineLevel, NoLines, PersonaLine, PersonaLines};
pub use silence::LEAVES_CONFIRMED_WITHIN;
pub use verdict::{Confirmations, OnionConfirmed, OnionReading, OnionReadings};

use posture::Transport;
use silence::{Heard, SilenceTo, SilenceWatch};
use verdict::{process_clock, Verdicts, WakeClock};

/// What the wallet gives a persona's Tor: where it lives, which binary it
/// runs, and the wallet process's own engine, disk probe and log.
///
/// Everything else the instance starts with is the persona's and is fixed
/// where the host starts it: one durable directory in the root, the
/// onion's identity, managed guards, Tor's own SOCKS timeout, the
/// persona's own draws, and the supervisor's policy as the daemon runs it.
pub struct PersonaTor {
    /// The directory the persona's Tor keeps everything in: the wallet's
    /// own, beside the wallet file. Named, not claimed: the instance claims
    /// it before its first launch.
    pub root: PathBuf,
    /// Where the Tor binary comes from: discovered and checked against the
    /// pin, at the wallet's `tor-file` or the bundle's.
    pub pin: PinSource,
    /// The wallet process's timing engine. The instance's waits are owned
    /// on it.
    pub engine: Handle<MonotonicClock>,
    /// The wallet's probe of the free space under a path.
    pub free_space: FreeSpace,
    /// Who writes the instance's lines.
    pub lines: Arc<dyn PersonaLines>,
}

impl std::fmt::Debug for PersonaTor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersonaTor").finish_non_exhaustive()
    }
}

/// Where the persona's Tor writes its own log, under the root the wallet
/// names ([`PersonaTor::root`]): in the one directory a durable instance
/// keeps.
#[must_use]
pub fn tor_log_path(root: &std::path::Path) -> PathBuf {
    root.join(shekyl_tor_supervisor::DURABLE_DIR_NAME)
        .join(shekyl_tor_control_client::control::LOG_FILE_NAME)
}

/// The persona's own draws: the operating system's random source, read at
/// each draw. The instance's probe delays and the probe's nonce come from
/// it, and from nothing a second persona shares.
#[derive(Clone, Copy, Debug, Default)]
struct OsDraws;

impl RelayRng for OsDraws {
    fn next_u64(&mut self) -> u64 {
        use rand::RngCore as _;
        rand::rngs::OsRng.next_u64()
    }
}

/// A probe's nonce, from the persona's draws.
fn draw_nonce(draws: &mut OsDraws) -> ProbeNonce {
    let mut nonce: ProbeNonce = [0u8; size_of::<ProbeNonce>()];
    for word in nonce.chunks_exact_mut(size_of::<u64>()) {
        word.copy_from_slice(&draws.next_u64().to_le_bytes());
    }
    nonce
}

/// What the host shares with its readers: the verdict, and the posture the
/// alarm board's transport rows read.
struct Shared {
    verdicts: Arc<Verdicts>,
    transport: Mutex<Transport>,
    posture: watch::Sender<TorPosture>,
}

impl Shared {
    fn new(clock: Arc<dyn WakeClock>) -> Arc<Self> {
        Arc::new(Self {
            verdicts: Verdicts::new(clock),
            transport: Mutex::new(Transport::default()),
            posture: watch::Sender::new(TorPosture::Starting),
        })
    }

    /// Change what is held of the transport, and publish the posture it
    /// now reads as when that differs from the one published.
    fn transport(&self, change: impl FnOnce(&mut Transport)) {
        let posture = {
            // Held across assignments only.
            let mut transport = self
                .transport
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            change(&mut transport);
            transport.posture()
        };
        self.posture.send_if_modified(|published| {
            let moved = *published != posture;
            if moved {
                *published = posture;
            }
            moved
        });
    }
}

/// The persona's domain, as its Tor instance reaches it.
struct PersonaHost {
    shared: Arc<Shared>,
    /// The SOCKS port of the route that is up.
    socks: Option<SocketAddr>,
    /// The serving endpoint's probe table.
    table: Arc<ProbeTable>,
    draws: OsDraws,
    /// The wake clock. A probe's mint is a bare tick ([`WakeClock::tick`]).
    clock: Arc<dyn WakeClock>,
    lines: Arc<dyn PersonaLines>,
}

impl InstanceHost for PersonaHost {
    /// The table's hold on the nonce: dropping it empties the slot.
    type Held = ProbeHold;

    fn route_up(&mut self, socks: SocketAddr) -> RouteMark {
        self.socks = Some(socks);
        let mark = self.shared.verdicts.route_up();
        self.shared.transport(|transport| transport.routed = true);
        mark
    }

    fn route_down(&mut self, mark: RouteMark, cause: RouteDown) {
        if !self.shared.verdicts.route_down(mark) {
            return;
        }
        self.socks = None;
        self.shared.transport(|transport| {
            transport.routed = false;
            if cause == RouteDown::Stopped {
                transport.stopped = true;
            }
        });
    }

    fn probe_route(&self, pair: &IsolationPair) -> Option<Proxy> {
        let socks = self.socks?;
        Some(Proxy::authenticated_shared(
            socks,
            Arc::clone(pair.shared()),
        ))
    }

    fn mint_probe(&mut self) -> Option<ProbeTicket<ProbeHold>> {
        let nonce = draw_nonce(&mut self.draws);
        let minted_at = self.clock.tick();
        // In the table before the request exists, so the head cannot
        // arrive ahead of its nonce.
        let held = self.table.hold(nonce, minted_at)?;
        Some(ProbeTicket {
            request: probe_request(&nonce),
            minted_at: Tick::new(minted_at),
            held,
        })
    }

    fn inbound(&mut self, mark: RouteMark, _onion: &ServiceId, verdict: Inbound) {
        // The onion is read by nothing here and written nowhere.
        self.shared.verdicts.inbound(mark, verdict);
    }

    fn say(&self, said: Said) {
        match &said {
            Said::Posture(tor) => self.shared.transport(|transport| transport.note(tor)),
            Said::GuardWarning(warning) => {
                let warning = warning.clone();
                self.shared
                    .transport(|transport| transport.warning = Some(warning));
            }
            Said::GuardStateSaved => self.shared.transport(|transport| transport.warning = None),
            // The machine slept: the verdict's age is read again now, ahead
            // of the wake's own probe.
            Said::Resumed { .. } => self.shared.verdicts.resumed(),
            _ => {}
        }
        if let Some(line) = persona_line(&said) {
            self.lines.line(line);
        }
    }
}

/// The endpoint's arrivals. A probe's is posted to the instance with the
/// tick and the sleep total read here, on the connection task, at the take.
/// Every arrival, the probe's and any request's, restarts the wait for
/// silence, and does nothing else ([`silence`]).
struct ArrivalsToInstance {
    instance: InstancePoster,
    heard: Heard,
}

impl ProbeSink for ArrivalsToInstance {
    fn arrived(&self, minted_at: u64) {
        // The arrival's own order, not the age-read's. The total is read
        // first, so a sleep between the two reads is counted later. The
        // process clock is the engine's: one origin for the process.
        let (arrived_at, asleep) = MonotonicClock::new().asleep_then_now();
        self.heard.at(arrived_at.get());
        self.instance.probe_arrived(ProbeArrival {
            minted_at: Tick::new(minted_at),
            arrived_at,
            asleep,
        });
    }

    fn request(&self) {
        self.heard.at(MonotonicClock::new().now().get());
    }
}

/// A persona's Tor before it runs: its inbox is open, so the serving
/// endpoint can be bound with the sink its probes are said to.
pub(crate) struct PreparedTor {
    owner: InstanceOwner,
    inbox: InstanceInbox,
    table: Arc<ProbeTable>,
    clock: Arc<dyn WakeClock>,
    /// Where the endpoint tells its arrivals.
    heard: Heard,
    /// Where the wait for silence hears them.
    hearing: watch::Receiver<u64>,
}

impl PreparedTor {
    pub(crate) fn new() -> Self {
        let (owner, inbox) = instance_inbox();
        let (heard, hearing) = Heard::new();
        Self {
            owner,
            inbox,
            table: ProbeTable::new(),
            clock: process_clock(),
            heard,
            hearing,
        }
    }

    /// What the serving endpoint recognises this instance's probes with.
    pub(crate) fn probes(&self) -> shekyl_p_serve::Probes {
        shekyl_p_serve::Probes::new(
            Arc::clone(&self.table),
            Arc::new(ArrivalsToInstance {
                instance: self.inbox.poster(),
                heard: self.heard.clone(),
            }),
        )
    }

    /// Start the instance, with its onion forwarded to `forward`.
    ///
    /// # Errors
    ///
    /// The instance's own end at its start: the engine refused its
    /// registration or the wait for silence's, or the operating system's
    /// random source refused the isolation pair its probe dials on.
    pub(crate) fn start(
        self,
        tor: PersonaTor,
        identity: OnionIdentity,
        slot: PSlot,
        ports: OnionPorts,
        forward: shekyl_tor_supervisor::Forward,
    ) -> Result<RunningTor, InstanceEnd> {
        let Self {
            owner,
            inbox,
            table,
            clock,
            heard: _,
            hearing,
        } = self;
        let silence_owner = tor
            .engine
            .register(OwnerClass::Housekeeping)
            .map_err(InstanceEnd::NoScheduler)?;
        let shared = Shared::new(Arc::clone(&clock));
        let silence_to = SilenceTo {
            verdicts: Arc::clone(&shared.verdicts),
            instance: inbox.poster(),
            lines: Arc::clone(&tor.lines),
        };
        owner.forward(forward);
        let start = Start {
            host: PersonaHost {
                shared: Arc::clone(&shared),
                socks: None,
                table,
                draws: OsDraws,
                clock,
                lines: tor.lines,
            },
            beside: Alone,
            root: InstanceRoot::at(tor.root),
            // One directory, kept across launches and across wallet
            // sessions: it holds the guards this onion keeps.
            dirs: DataDirs::Durable,
            // The same onion at every start. The key is the wallet's,
            // derived for the slot, and is never written to disk.
            onion: OnionSource::Persistent(identity),
            pin: tor.pin,
            ports,
            // The probe's dial has the core's bound and no dialer deadline
            // of its own.
            socks_timeout: SocksTimeout::TorDefault,
            engine: tor.engine,
            draws: Box::new(OsDraws),
            free_space: tor.free_space,
            // The daemon's waits, and managed guards: `provisional` sets both.
            policy: Policy::provisional(),
        };
        let instance = Instance::start(start, inbox)?;
        let mut running =
            RunningTor::spawn(owner, shared, slot, async move { instance.run().await });
        running.silence = Some(SilenceWatch::start(silence_owner, hearing, silence_to));
        Ok(running)
    }
}

/// Says the instance's end when its task ends, however it ends.
///
/// The run returning is the end it names: Tor has exited, whoever asked,
/// and an end nobody asked for is said as its fault, since nothing in this
/// process starts the instance again. A task that ends without returning
/// (a panic unwinding through it, or a runtime that cancels it) drops the
/// guard unsaid, and that is said as [`InstanceFault::Internal`]. Either
/// way the verdict goes first, so no witness is minted from a check whose
/// instance has ended.
struct RunEnd {
    shared: Arc<Shared>,
    end: TaskEnd,
}

/// How the instance's task ended, as [`RunEnd`] says it.
#[derive(Clone, Copy)]
enum TaskEnd {
    /// The task ended without its run returning.
    Unreturned,
    /// The run returned after a stop was asked.
    Asked,
    /// The run returned by itself, with this fault.
    ByItself(InstanceFault),
}

impl RunEnd {
    fn returned(&mut self, end: &Result<(), InstanceEnd>) {
        self.end = match end {
            Ok(()) => TaskEnd::Asked,
            Err(end) => TaskEnd::ByItself(InstanceFault::of(end)),
        };
    }
}

impl Drop for RunEnd {
    fn drop(&mut self) {
        self.shared.verdicts.stopped();
        let end = self.end;
        self.shared.transport(|transport| {
            transport.routed = false;
            match end {
                TaskEnd::Asked => transport.stopped = true,
                TaskEnd::ByItself(fault) => transport.ended = Some(fault),
                TaskEnd::Unreturned => transport.ended = Some(InstanceFault::Internal),
            }
        });
    }
}

/// A persona's Tor, running.
pub(crate) struct RunningTor {
    owner: InstanceOwner,
    run: JoinHandle<Result<(), InstanceEnd>>,
    shared: Arc<Shared>,
    slot: PSlot,
    /// The wait for silence, ended when this drops. A test that runs no
    /// instance starts none.
    silence: Option<SilenceWatch>,
}

impl RunningTor {
    /// Run `run` on its own task, its end said by a [`RunEnd`].
    fn spawn(
        owner: InstanceOwner,
        shared: Arc<Shared>,
        slot: PSlot,
        run: impl Future<Output = Result<(), InstanceEnd>> + Send + 'static,
    ) -> Self {
        let mut end = RunEnd {
            shared: Arc::clone(&shared),
            end: TaskEnd::Unreturned,
        };
        let run = tokio::spawn(async move {
            let returned = run.await;
            end.returned(&returned);
            returned
        });
        Self {
            owner,
            run,
            shared,
            slot,
            silence: None,
        }
    }

    pub(crate) fn posture(&self) -> watch::Receiver<TorPosture> {
        self.shared.posture.subscribe()
    }

    pub(crate) fn confirmations(&self) -> Confirmations {
        Confirmations::new(Arc::clone(&self.shared.verdicts), self.slot)
    }

    pub(crate) fn readings(&self) -> OnionReadings {
        OnionReadings::new(Arc::clone(&self.shared.verdicts))
    }

    /// Stop the instance and wait for its run to return
    /// (`TOR_PERSONA_HOST_ROUND.md` §8, steps 1 to 3). When it has, the Tor
    /// has exited or been killed, so no circuit can reach the serving
    /// port, and the witness is minted.
    ///
    /// # Errors
    ///
    /// [`StillUp`] when the instance's task panicked or was cancelled: its
    /// run did not return, and nothing proves the Tor is gone. Its
    /// [`RunEnd`] has already said the fault.
    pub(crate) async fn stop(self) -> Result<OnionDropped, StillUp> {
        let Self {
            mut owner,
            run,
            silence,
            ..
        } = self;
        // No check is asked of an instance being stopped.
        drop(silence);
        owner.stop();
        match run.await {
            // `Ok` or an `InstanceEnd`: either way the run returned.
            Ok(_end) => Ok(OnionDropped::minted_by_shutdown()),
            Err(_join) => Err(StillUp::unproven()),
        }
    }
}

#[cfg(test)]
#[path = "host_tests.rs"]
mod tests;
