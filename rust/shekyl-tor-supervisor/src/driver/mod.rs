// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The managed Tor instance's driver (`TOR_SUPERVISOR.md` §4;
//! `TOR_SUPERVISOR_LIFT_ROUND.md` §3, §9.1).
//!
//! [`Drive`] is the manager's hands. The [`Core`] decides. This driver
//! performs each [`Action`] and reports what happened, including a publish
//! the endpoint was not ready for and a republish a liveness sample has
//! since ruled out. It keeps no second schedule.
//!
//! The Tor connector is not this driver. It reads the route a publish
//! installs and dials. Questions to Tor stay on the owning control
//! connection (`TSR-Q9`).
//!
//! A sleep is a wait this driver was in that returned more than
//! `control::RESUMED_AFTER` past the deadline it was armed with: the loop's
//! wait, whatever woke it, or a control ask. The core does not infer one
//! from a deadline that merely looks late. The wait itself lives in
//! [`mod@inbox`]: one queue of what happened, in order, and one doorbell for
//! the cells that hold state. Each pass folds the sleep the wait observed,
//! then every cell that changed, then the one arrival that woke it.
//!
//! A host starts an instance in two steps (§3.2). [`inbox::inbox`] makes
//! the instance's inbox and the ends the host posts through, before anything
//! that posts exists: a host's network may take the probe sink at its own
//! start. [`Instance::start`] then takes the [`Start`] and the inbox, and
//! the host awaits [`Instance::run`].

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use shekyl_draw_rng::RelayRng;
use shekyl_timing_engine::{Clock, MonotonicClock, OwnerClass};
use shekyl_tor_control_client::binary::TorBinaryError;
use shekyl_tor_control_client::control::{
    parse_event, resume_lateness, BootstrapState, ControlReply, EventSink, Resume, ServiceId,
    SocksTimeout, TorEvent, UploadRounds,
};
use shekyl_tor_control_client::directory_cache::GuardState;
use shekyl_tor_control_client::onion_identity::OnionIdentity;
use shekyl_tor_control_client::supervisor::{
    clock_evidence_of, directory_content_input_of, input_of, Action, Core, Input, ManagedRunning,
    NetworkView, Policy, Produced, Space, Step,
};
use shekyl_tor_control_client::vanguard_rotation::{VanguardsActive, VanguardsMode};
use shekyl_tor_status::ManagedTor;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::{
    classify_pin, space_needed, sweep_stale_data_dirs, Beside, ClaimedRoot, DaemonTorControl,
    DaemonTorStartError, DataDirs, FreeSpace, InstanceEnd, InstanceHost, InstanceRoot,
    IsolationPair, KeptDataDir, OnionPorts, OnionSource, PinSource, RootRefused, RouteDown,
    RouteMark, Said, Start, TorDeath,
};

mod guards;
pub(crate) mod inbox;
#[cfg(all(test, unix))]
mod loop_tests;
mod probe;
#[cfg(all(test, unix))]
mod publish_tests;
mod requests;
#[cfg(all(test, unix))]
mod test_host;

use self::inbox::{Arrival, Changed, Inbox, Left, Timer, Wanted, Woken};

/// One managed Tor instance, started and not yet run: its core started,
/// its secrets minted, and the forward listener posted before the start
/// folded.
pub struct Instance<H: InstanceHost, B: Beside>(Drive<H, B>);

impl<H: InstanceHost, B: Beside> Instance<H, B> {
    /// The instance over `start`, waiting on `inbox`.
    ///
    /// # Errors
    ///
    /// The host's engine refuses the instance's registration, or the
    /// operating system's random source refuses a per-boot onion key or the
    /// probe's isolation pair.
    pub fn start(start: Start<H, B>, inbox: Inbox) -> Result<Self, InstanceEnd> {
        Drive::start(start, inbox).map(Self)
    }

    /// Run until the host stops it, through the inbox's owner, or until an
    /// end. Either way the work that holds a Tor or a directory ends first.
    ///
    /// # Errors
    ///
    /// The end: a root another process holds or another account can write,
    /// a guard draw the random source refused, or a broken promise between
    /// the core and the driver.
    pub async fn run(self) -> Result<(), InstanceEnd> {
        self.0.run().await
    }
}

/// `GETINFO` key for the bootstrap phase. One sample asks this and the listener.
const BOOTSTRAP_PHASE: &str = "status/bootstrap-phase";
/// `GETINFO` key for the bytes Tor has read: with the bootstrap phase, it
/// tells a slow directory mirror from one that is not answering (§5).
const TRAFFIC_READ: &str = "traffic/read";
/// Tor's own view of its network (`TSR-Q14`). Asked only while Running.
const NETWORK_LIVENESS: &str = "network-liveness";
/// Whether Tor holds a built circuit. Asked with [`NETWORK_LIVENESS`].
const CIRCUIT_ESTABLISHED: &str = "status/circuit-established";
/// `GETINFO` key for the SOCKS listeners.
const SOCKS_LISTENERS: &str = "net/listeners/socks";
/// `GETINFO` key for the consensus's `valid-after`: the clock this machine's
/// is judged against (§4.2). Asked on its own: before Tor holds a consensus
/// it is an error, and one failing key fails the whole `GETINFO` (tor
/// 0.4.9.14 `control_getinfo.c:1760`).
const CONSENSUS_VALID_AFTER: &str = "consensus/valid-after";

/// Keys one sample asks. The network keys are Running only (§4.2).
fn sample_keys(reads_network: bool) -> Vec<String> {
    let mut keys = vec![
        BOOTSTRAP_PHASE.to_owned(),
        SOCKS_LISTENERS.to_owned(),
        TRAFFIC_READ.to_owned(),
    ];
    if reads_network {
        keys.extend([NETWORK_LIVENESS.to_owned(), CIRCUIT_ESTABLISHED.to_owned()]);
    }
    keys
}

/// Which check of the Tor binary a pin is. The start's refusal is the
/// start's announcement, the host's to make; a running re-check's refusal is
/// said only here, in full: the file and the reason (Rick, 2026-11-12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PinCheck {
    /// The first pin, which the start announces.
    Start,
    /// A pin while the instance runs.
    Recheck,
}

impl PinCheck {
    /// A refusal this check's caller does not announce elsewhere, to say.
    fn refusal(self, error: &TorBinaryError) -> Option<Said> {
        (self == Self::Recheck).then(|| Said::PinRefused(error.clone()))
    }
}

/// What a managed Tor holds for the boot: the binary's source, the onion
/// and its guards, and the probe's isolation pair. Under `off` or an
/// operator's Tor the supervisor runs no Tor and holds none of it.
struct ManagedBoot {
    /// Where the binary comes from.
    pin: PinSource,
    /// The boot's onion identity: the keypair Tor is handed on every
    /// publish, held until the instance stops. Shared with the publish's task,
    /// never copied.
    onion: Arc<OnionIdentity>,
    /// A persistent onion's kept guards, handed to every launch; `None` for
    /// a per-boot onion.
    guard_state: Option<GuardState>,
    /// A persistent onion's second-layer guard manager (`TSR-W1`), loaded
    /// from the root once it is claimed; `None` before that, and always for
    /// a per-boot onion, whose Tor keeps its own.
    guards: Option<guards::GuardSlot>,
    /// The probe's isolation pair, held beside the onion for the boot.
    probe_pair: IsolationPair,
}

impl ManagedBoot {
    /// The boot's secrets for a managed Tor: a persistent onion and its
    /// guards, or a new onion; and the probe's isolation pair, minted beside
    /// the onion and held with it for the boot (§4.5), so the probe's
    /// circuits are its own.
    fn mint(pin: PinSource, onion: OnionSource, root: &InstanceRoot) -> Result<Self, InstanceEnd> {
        // A persistent onion keeps its guards beside the directory cache, in
        // a directory of its own (`TSR-Q2` as amended); a per-boot onion keeps
        // none. Both mints fail only when the random source refuses.
        let (onion, guard_state) = match onion {
            OnionSource::Persistent(onion) => {
                let guards = root.guard_state(onion.service_id().as_str());
                (onion, Some(guards))
            }
            OnionSource::PerBoot => (
                DaemonTorControl::mint_identity().map_err(|_| InstanceEnd::NoOnionKey)?,
                None,
            ),
        };
        let probe_pair = IsolationPair::mint().map_err(|_| InstanceEnd::NoProbeIsolation)?;
        // The guards are read from the root only once it is claimed.
        Ok(Self {
            pin,
            onion: Arc::new(onion),
            guard_state,
            guards: None,
            probe_pair,
        })
    }
}

impl<H: InstanceHost, B: Beside> Drive<H, B> {
    /// The managed Tor's driver, its core started and the forward listener
    /// at start folded; the instance's end when a scheduler or the managed
    /// Tor's secrets are not to be had. Its waits are owned on the start's
    /// engine, and its probe delays are the start's draws (§5.3).
    pub(crate) fn start(start: Start<H, B>, inbox: Inbox) -> Result<Self, InstanceEnd> {
        let Start {
            host,
            beside,
            root,
            dirs,
            onion,
            pin,
            ports,
            socks_timeout,
            engine,
            draws,
            free_space,
            policy,
        } = start;
        let owner = engine
            .register(OwnerClass::Housekeeping)
            .map_err(InstanceEnd::NoScheduler)?;
        let managed = ManagedBoot::mint(pin, onion, &root)?;
        // An onion that keeps its guards pins them before each publish
        // (`TSR-W1`); a per-boot onion's Tor keeps its own.
        let vanguards = if managed.guard_state.is_some() {
            VanguardsMode::Managed
        } else {
            VanguardsMode::Off
        };
        let policy = Policy {
            vanguards,
            ..policy
        };
        let clock = owner.clock().clone();
        let poster = inbox.poster();
        let timer = Timer::start(owner, poster.clone());
        let started = clock.now().get();
        let (core, step) = Core::start(policy, started);
        let mut drive = Drive {
            core,
            step,
            clock,
            managed,
            host,
            beside,
            draws,
            root,
            dirs,
            claimed: None,
            socks_timeout,
            events: poster.events(),
            poster,
            inbox,
            timer,
            forward: None,
            ports,
            free_space,
            service: None,
            rounds: None,
            dropped_seen: 0,
            probe: None,
            network_view: NetworkView::default(),
            control: None,
            kept: None,
            next_pin: PinCheck::Start,
            route: None,
            generation: 0,
            held: None,
            launch: None,
            witness: None,
            ending: None,
        };
        // The forward listener, when the zone host bound it before this
        // loop. Folded after the start's own step, so the pin check stays
        // the first action.
        let first = drive.changed_inputs();
        drive.fold_after_start(first, started);
        Ok(drive)
    }

    /// The claimed root, claiming it on the first call: a pre-spawn
    /// precondition, beside the space check (§0.3 item 8). `Ok(None)` when
    /// the directory cannot be made or opened: Tor is held, and the next
    /// launch tries again. A root held by another process, or writable by
    /// another account, ends the supervisor.
    pub(super) fn claimed_root(&mut self) -> Result<Option<Arc<ClaimedRoot>>, InstanceEnd> {
        if let Some(root) = &self.claimed {
            return Ok(Some(Arc::clone(root)));
        }
        match self.root.claim() {
            Ok(root) => {
                let root = Arc::new(root);
                self.claimed = Some(Arc::clone(&root));
                // A persistent onion's guards live in the root: read now,
                // and not before, since nothing in the root is touched
                // until it is claimed.
                if let Some(state) = &self.managed.guard_state {
                    let (slot, lines) = guards::GuardSlot::load(state);
                    self.managed.guards = Some(slot);
                    for said in lines {
                        self.say(said);
                    }
                }
                Ok(Some(root))
            }
            Err(refused @ RootRefused::Unusable { .. }) => {
                self.say(Said::RootUnusable(refused));
                Ok(None)
            }
            Err(refused) => Err(InstanceEnd::TorRoot(refused)),
        }
    }
}

/// The process, the directory, and the route. The phase lives in [`Core`].
struct Drive<H: InstanceHost, B: Beside> {
    core: Core,
    step: Step,
    /// The process clock: the network's, which the dialer's stamps are on.
    clock: MonotonicClock,
    /// What the Tor this instance launches holds for the boot.
    managed: ManagedBoot,
    /// The instance's domain: its route, verdict and words go there, and its
    /// probe's route and bytes come from there (§3.1).
    host: H,
    /// Whoever keeps facts beside the instance: its reports, and each
    /// publish's onion (§0.3 items 7 and 9).
    beside: B,
    /// The probe delays' draw source, this instance's own (§5.3).
    draws: Box<dyn RelayRng + Send>,
    /// The instance's root as the host named it.
    root: InstanceRoot,
    /// The root, once this driver has claimed it: everything this Tor writes
    /// or removes is in it, and its lock is held while this driver is.
    /// `None` until the first launch claims it (§0.3 item 8).
    claimed: Option<Arc<ClaimedRoot>>,
    /// Whether each launch takes a new directory or the root's durable one.
    dirs: DataDirs,
    /// Tor's SOCKS timeout, handed to every launch.
    socks_timeout: SocksTimeout,
    /// The sink Tor's control connection routes its events into. Each
    /// incarnation gets a clone; the drop count spans them all.
    events: EventSink,
    /// This loop's own producers post through this: deaths, bootstrap
    /// transitions.
    poster: inbox::Poster,
    /// What happened, and the cells.
    inbox: Inbox,
    /// The deadline's producer.
    timer: Timer,
    /// The zone host's forward listener, once bound.
    forward: Option<SocketAddr>,
    /// The onion's ports.
    ports: OnionPorts,
    /// The host's free-space probe, for the pre-spawn space check.
    free_space: FreeSpace,
    /// The onion as last sent to Tor (`ADD_ONION`).
    service: Option<ServiceId>,
    /// That onion's descriptor upload rounds (`TSR-Q5`).
    rounds: Option<UploadRounds>,
    /// The event sink's drop count already resynchronised.
    dropped_seen: u64,
    /// The probe in flight. The nonce lives on this driver; aborting the
    /// dial does not erase it ([`probe::Flight`]).
    probe: Option<probe::Flight<H::Held>>,
    /// Tor's sampled view at the last Running sample, logged when it changes.
    network_view: NetworkView,
    control: Option<DaemonTorControl>,
    kept: Option<KeptDataDir>,
    /// Which check of the Tor binary the next pin is.
    next_pin: PinCheck,
    /// The route as the host named it, while one is up.
    route: Option<RouteMark>,
    /// The incarnation a death or a bootstrap transition must name to be
    /// folded. It moves at each spawn and each reap, so the stop's own
    /// death is not a second fault.
    generation: u64,
    /// The last task that holds a Tor or a directory: a launch, a reap, or
    /// the end of what a stale answer held. The next waits for it, and so
    /// does the stop ([`Self::hold`]).
    held: Option<JoinHandle<()>>,
    /// The launch in flight, by its number, and the signal that abandons
    /// its wait for Tor's first reply ([`Self::abandon_launch`]).
    launch: Option<(u64, watch::Sender<bool>)>,
    /// The confirmed pin of this incarnation's guards (`TSR-W1`): what a
    /// persistent onion's publish is sent through. Dropped when the Tor it
    /// was minted on goes.
    witness: Option<VanguardsActive>,
    /// An end an answer named (the guards' draw refused, or a broken
    /// promise), taken at the next pass before anything else runs.
    ending: Option<InstanceEnd>,
}

/// What [`Drive::perform`] decided for the loop.
enum Performed {
    /// The queue ran out. Wait for the next arrival.
    Waiting,
    /// [`Action::StopChild`]: tear down and return.
    Stopping,
    /// Tear down as at a stop, then end with this. The action's inputs are
    /// not folded.
    Ending(InstanceEnd),
}

/// What one action produced. A Tor ask with no managed Tor is the `Err` of
/// [`Drive::act`], and nothing here is folded.
enum Acted {
    /// Inputs to fold, in order.
    Fold(Vec<Input>),
    /// [`Action::StopChild`].
    Stop,
}

impl Acted {
    fn fold(inputs: Vec<Input>) -> Self {
        Self::Fold(inputs)
    }
}

impl<H: InstanceHost, B: Beside> Drive<H, B> {
    /// Run until the host stops the loop, or until a Tor action is asked
    /// with no managed Tor. Either way the work that holds a Tor or a
    /// directory ends first. `Err` is that ask.
    async fn run(mut self) -> Result<(), InstanceEnd> {
        let ending = loop {
            match self.perform() {
                Performed::Waiting => {}
                Performed::Stopping => break None,
                Performed::Ending(end) => break Some(end),
            }
            // A launch the core gave up on, in this pass or by what was
            // just performed, stops waiting.
            self.abandon_launch(false);
            // Captured before the wait. The wait's lateness is this
            // interval, not how late a deadline stored during `perform`
            // looks afterwards.
            let armed = self.step.deadline;
            let wanted = self.timer.want(armed);
            let entered = self.now();
            let woken = self.inbox.wait().await;
            let woke = self.now();
            let lead = slept(armed, entered, woke).map(|late_by| Input::Resumed { late_by });
            self.pass(woken, lead, woke, wanted);
        };
        // The stop. A launch still waiting for Tor stops waiting, and the
        // work that holds a Tor or a directory ends before the supervisor
        // does: what its answers hold is ended here, so no Tor and no
        // directory outlives the stop.
        self.abandon_launch(true);
        self.cancel_probe();
        if let Some(held) = self.held.take() {
            if let Err(error) = held.await {
                self.say(Said::WorkEndedAtStop(error));
            }
        }
        // What the work posted and the loop has not taken: its lines are
        // said in the order they were posted, and what its answers hold is
        // ended.
        for left in self.inbox.left() {
            match left {
                Left::Said(said) => self.say(said),
                Left::Reply(answer) => {
                    for said in answer.discard().await {
                        self.say(said);
                    }
                }
            }
        }
        if let Some(control) = self.control.take() {
            let teardown = control.shutdown().await;
            self.say(Said::Kept(teardown.saved));
            if let Some(retirement) = teardown.retirement {
                self.say(Said::Retirement(retirement));
            }
        }
        // Tor was down at the stop: the directory held for its respawn ends
        // here, the same way.
        if let Some(kept) = self.kept.take() {
            // Awaited before `say` borrows the driver: a borrow held across
            // the wait would ask every host to be `Sync`.
            if let Some(retirement) = kept.retire().await {
                self.say(Said::Retirement(retirement));
            }
        }
        ending.map_or(Ok(()), Err)
    }

    /// Fold what the network published before the loop, after the start's
    /// own step: its actions follow the start's, and an empty batch leaves
    /// the start's deadline.
    fn fold_after_start(&mut self, inputs: Vec<Input>, at: u64) {
        let start = std::mem::replace(
            &mut self.step,
            Step {
                items: Vec::new(),
                deadline: None,
            },
        );
        self.fold_at(inputs, at);
        let folded = std::mem::replace(&mut self.step, start);
        if !folded.items.is_empty() || folded.deadline.is_some() {
            self.step.items.extend(folded.items);
            self.step.deadline = folded.deadline;
        }
    }

    /// Perform every action the last fold produced. Inputs from one action
    /// are folded in order and their actions run in that order, ahead of
    /// anything already queued. [`Performed::Stopping`] is the host's
    /// stop. [`Performed::Ending`] is a Tor action this supervisor cannot
    /// run, and nothing that action returned is folded.
    fn perform(&mut self) -> Performed {
        if let Some(end) = self.ending.take() {
            return Performed::Ending(end);
        }
        let mut queue: VecDeque<Produced> = self.step.items.drain(..).collect();
        while let Some(item) = queue.pop_front() {
            let action = match item {
                Produced::Report(report) => {
                    self.beside.report(report);
                    continue;
                }
                Produced::Act(action) => action,
            };
            let inputs = match self.act(action) {
                Ok(Acted::Fold(inputs)) => inputs,
                Ok(Acted::Stop) => return Performed::Stopping,
                Err(end) => return Performed::Ending(end),
            };
            let mut produced = Vec::new();
            for input in inputs {
                self.fold(input);
                produced.append(&mut self.step.items);
            }
            for item in produced.into_iter().rev() {
                queue.push_front(item);
            }
        }
        Performed::Waiting
    }

    /// Fold one observation. See [`Self::fold_many`].
    fn fold(&mut self, input: Input) {
        self.fold_many(vec![input]);
    }

    /// Fold `inputs` at the driver's clock. See [`Self::fold_at`].
    fn fold_many(&mut self, inputs: Vec<Input>) {
        self.fold_at(inputs, self.now());
    }

    /// Fold `inputs` as one step at `at`. Each transition's actions are kept,
    /// in order, and the deadline is the last transition's. An empty list
    /// leaves the step alone, so a batch that carried nothing does not
    /// disarm a wait that is already armed. A process that ended is reaped
    /// by the core's [`Action::Reap`] request, off the loop.
    fn fold_at(&mut self, inputs: Vec<Input>, at: u64) {
        if inputs.is_empty() {
            return;
        }
        let mut items = Vec::new();
        let mut deadline = None;
        for input in inputs {
            let step = self.core.on(input, at);
            items.extend(step.items);
            deadline = step.deadline;
        }
        self.step = Step { items, deadline };
    }

    /// A probe this core no longer wants is dropped. A request that no
    /// longer stands is withheld in the core, at its turn in the queue.
    fn withheld(&self, action: &Action) -> Option<Vec<Input>> {
        (matches!(action, Action::Probe) && !self.core.action_stands(action)).then(Vec::new)
    }

    /// Run `action`. `Err` is an end the action named: a broken promise
    /// between the core and this driver.
    fn act(&mut self, action: Action) -> Result<Acted, InstanceEnd> {
        if let Some(instead) = self.withheld(&action) {
            return Ok(Acted::fold(instead));
        }
        Ok(match action {
            // The host says the line: it composes its part of the status
            // with this Tor's, read now.
            Action::Announce => {
                self.speak(Said::Posture);
                Acted::fold(Vec::new())
            }
            // The progress line is news. The core only asks for it when no
            // cause is set, so the line does not re-read the posture.
            Action::SayProgress => {
                self.speak(Said::Progress);
                Acted::fold(Vec::new())
            }
            Action::CheckPin => Acted::fold(vec![self.pin()]),
            // A request: sent off the loop, answered as an arrival. The
            // action moves: a launch's binary is the driver's to spawn.
            action @ (Action::Reap
            | Action::Spawn(_)
            | Action::SubscribeEvents
            | Action::Sample
            | Action::SetConfAvoidDiskWrites
            | Action::RepublishOnion
            | Action::AddOnion
            | Action::RefetchDescriptor
            | Action::CheckDirectories
            | Action::FetchFromDirectory { .. }
            | Action::PinGuards) => Acted::fold(self.send(action)?),
            Action::RotationFailed(fault) => {
                self.rotation_failed(fault);
                Acted::fold(Vec::new())
            }
            Action::WatchState => Acted::fold(self.watch_state().into_iter().collect()),
            Action::Publish(route) => Acted::fold(vec![self.publish_route(route)]),
            Action::Probe => Acted::fold(vec![self.probe()]),
            Action::CancelProbe => {
                self.cancel_probe();
                Acted::fold(Vec::new())
            }
            Action::RoundStuck { descriptor } => Acted::fold(self.round_stuck(descriptor)),
            Action::Resumed { late_by } => {
                self.say(Said::Resumed { late_by });
                Acted::fold(Vec::new())
            }
            Action::ProbeAfterJump => Acted::fold(vec![self.jump_probe()]),
            Action::DirectoriesUnmatched => {
                self.say(Said::DirectoriesUnmatched);
                Acted::fold(Vec::new())
            }
            Action::DirectoriesSettled(report) => {
                for line in report {
                    self.say(Said::DirectoryCounted(line));
                }
                Acted::fold(Vec::new())
            }
            Action::DescriptorOverdue => {
                self.say(Said::DescriptorOverdue);
                Acted::fold(Vec::new())
            }
            Action::PublishInbound(inbound) => {
                self.publish_inbound(inbound);
                Acted::fold(Vec::new())
            }
            Action::TakeDown => {
                self.withdraw_route(RouteDown::Exited);
                Acted::fold(Vec::new())
            }
            Action::StopRoute => {
                self.withdraw_route(RouteDown::Stopped);
                Acted::fold(Vec::new())
            }
            Action::StopChild => Acted::Stop,
        })
    }

    /// Fold one pass: the sleep the wait observed first, so what woke the
    /// loop is judged on windows that start at the wake; then every cell
    /// that changed; then the arrival. A deadline is folded only when it
    /// names the generation the loop gave the deadline it waited with.
    fn pass(&mut self, woken: Woken, lead: Option<Input>, woke: u64, wanted: Option<Wanted>) {
        let changed = self.changed_inputs();
        let mut inputs = led(lead, changed);
        let arrival = match woken {
            Woken::Arrived(arrival) => arrival,
            Woken::Rang => {
                self.fold_at(inputs, woke);
                return;
            }
        };
        match arrival {
            Arrival::Deadline { generation } => {
                self.fold_at(inputs, woke);
                if wanted.is_some_and(|wanted| wanted.generation == generation) {
                    self.timer.spent();
                    let due = self.core.on_deadline(woke);
                    self.step.items.extend(due.items);
                    self.step.deadline = due.deadline;
                }
                return;
            }
            Arrival::Event(reply) => inputs.extend(self.event_inputs(&reply)),
            Arrival::Death { generation, how } => {
                if generation == self.generation {
                    inputs.extend(observed_death(how));
                }
            }
            Arrival::Bootstrap { generation, state } => {
                if generation == self.generation && self.control.is_some() {
                    inputs.push(self.bootstrap_input(state));
                }
            }
            Arrival::Probe(arrival) => {
                self.say(Said::ProbeArrived);
                inputs.push(Input::ProbeArrived {
                    minted_at: arrival.minted_at.get(),
                    arrived_at: arrival.arrived_at.get(),
                });
            }
            Arrival::Host(input) => inputs.push(input),
            Arrival::Reply { number, answer } => inputs.extend(self.answered(number, *answer)),
            // A line a task said: said now, in the order it was posted.
            Arrival::Said(said) => self.say(said),
            Arrival::View(reply) => {
                // Answered from the one place that holds this Tor's state, at
                // once: nothing on this loop waits on Tor. Every age is taken
                // now.
                drop(reply.send(self.core.view(self.now())));
            }
            Arrival::Stop => inputs.push(Input::Shutdown),
        }
        self.fold_at(inputs, woke);
    }

    /// The cell's value not yet folded, as an input: the forward listener,
    /// kept here; once bound, the endpoint is ready.
    fn changed_inputs(&mut self) -> Vec<Input> {
        let Changed { forward } = self.inbox.take_changed();
        let mut inputs = Vec::new();
        if let Some(bound) = forward {
            self.forward = Some(bound);
            inputs.push(Input::EndpointReady);
        }
        inputs
    }

    /// One event batch from Tor: the round resync, this onion's descriptor
    /// line (one consumer), the clock evidence, and the statement, in that
    /// order, folded as one step.
    /// Folding each input on its own replaces the step, and the earlier
    /// actions, a recovery among them, would never be performed.
    fn event_inputs(&mut self, reply: &ControlReply) -> Vec<Input> {
        let mut inputs = self.round_resync();
        if let Some(parsed) = parse_event(reply) {
            // This onion's descriptor events, as Tor states them: which
            // directory, which descriptor (its blinded key), and how it
            // ended. A run reads them to see where a descriptor went.
            if let TorEvent::HsDesc(desc) = &parsed {
                if desc.address.is_some() && desc.address == self.service {
                    self.say(Said::DescriptorEvent {
                        action: desc.action,
                        hsdir: desc.hsdir,
                        descriptor_id: desc.descriptor_id.clone(),
                        reason: desc.reason.clone(),
                    });
                    // One consumer: an upload's line is the round's, a fetch's
                    // is the directory check's.
                    inputs.extend(self.read_hs_desc(desc));
                }
            }
            // A directory's copy of this onion's descriptor, after a fetch:
            // its counter is the directory check's answer. The descriptor
            // itself is not logged.
            if let TorEvent::HsDescContent(content) = &parsed {
                if content.address.is_some() && content.address == self.service {
                    self.say(Said::DescriptorCopy {
                        hsdir: content.hsdir,
                        descriptor_id: content.descriptor_id.clone(),
                        revision_counter: content.revision_counter,
                    });
                    inputs.extend(directory_content_input_of(content));
                }
            }
            // Tor's own log line, in the host's log (§4.10). A run reads
            // why Tor did what it did here, after the host has stopped.
            if let TorEvent::Log(line) = &parsed {
                self.say(Said::TorLog(line.clone()));
            }
            // Evidence first: a problem that is also the blocked link is
            // judged against the clock it may already name.
            if let Some(input) = clock_evidence_of(&parsed) {
                self.say(Said::ClockEvidence(input.clone()));
                inputs.push(input);
            }
            if let Some(input) = input_of(&parsed) {
                // A Tor statement the supervisor acts on, said as it
                // arrives: what a run records.
                self.say(Said::TorSays(input.clone()));
                inputs.push(input);
            }
        }
        inputs
    }

    /// Check the binary the managed Tor launches.
    fn pin(&mut self) -> Input {
        let input = match self.managed.pin.verify() {
            Ok(binary) => Input::PinAccepted { binary },
            Err(error) => {
                if let Some(said) = self.next_pin.refusal(&error) {
                    self.say(said);
                }
                classify_pin(&error).input
            }
        };
        self.next_pin = PinCheck::Recheck;
        input
    }

    fn watch_state(&self) -> Option<Input> {
        let path = self.control.as_ref()?.data_path()?;
        path.join("state")
            .is_file()
            .then_some(Input::StateFileAppeared)
    }

    /// Publish the route on the network's Tor link. The network outlives
    /// the supervisor, so the link is always there to take it; the core's
    /// `HostAbsent` input, for a zone host not yet bound, has no producer.
    fn publish_route(&mut self, route: ManagedRunning) -> Input {
        self.route = Some(self.host.route_up(route.socks()));
        // A facet decided before the route was in has no incarnation to
        // name until now.
        self.publish_inbound(self.core.status().inbound);
        Input::RouteInstalled
    }

    fn withdraw_route(&mut self, cause: RouteDown) {
        if let Some(mark) = self.route.take() {
            self.host.route_down(mark, cause);
        }
    }

    /// The pre-spawn space check (`TOR_SUPERVISOR.md` §5, "Data directory
    /// unusable"). `fresh` is the spawn's own bit: a new directory needs
    /// Tor's write headroom plus the cache copy, and a kept one needs the
    /// headroom. A disk that fills after the spawn is not this check's.
    /// A probe that cannot read the disk lets the spawn go ahead: "I cannot
    /// tell" is not "full".
    /// The bootstrap's state as the core reads it. `Ready` and `Failed`
    /// arrive once: the incarnation's producer stops after either.
    fn bootstrap_input(&mut self, state: BootstrapState) -> Input {
        match state {
            BootstrapState::Ready => {
                if let Some(control) = self.control.as_mut() {
                    control.mark_bootstrapped();
                }
                Input::BootstrapComplete
            }
            BootstrapState::Failed => Input::ControlEnded,
            BootstrapState::Connecting { progress } => Input::BootstrapNoted { progress },
        }
    }

    /// Ask the host to say `line`, with this Tor's part of the status as it
    /// reads now. The host renders it beside its own part, through the one
    /// renderer every client speaks it with.
    fn speak(&self, line: fn(Box<ManagedTor>) -> Said) {
        self.say(line(Box::new(self.core.view(self.now()))));
    }

    /// Say `said` through the host's renderer (§3.5).
    pub(super) fn say(&self, said: Said) {
        self.host.say(said);
    }

    /// The next probe delay draw, from this instance's own source (§5.3).
    pub(super) fn draw(&mut self) -> u64 {
        self.draws.next_u64()
    }

    fn now(&self) -> u64 {
        self.clock.now().get()
    }
}

/// One incarnation's producer: its bootstrap transitions, then its death,
/// posted with its generation. It ends with the process. The bootstrap
/// watch leaves it after `Ready` or `Failed`, or when its sender closes:
/// nothing follows either, and a closed watch answers at once, every time.
async fn incarnation(
    generation: u64,
    death: impl std::future::Future<Output = TorDeath>,
    mut bootstrap: tokio::sync::watch::Receiver<BootstrapState>,
    poster: inbox::Poster,
) {
    let mut watching = true;
    tokio::pin!(death);
    loop {
        tokio::select! {
            biased;
            how = &mut death => {
                poster.post(Arrival::Death { generation, how });
                return;
            }
            moved = bootstrap.changed(), if watching => {
                if moved.is_err() {
                    watching = false;
                    continue;
                }
                let state = *bootstrap.borrow_and_update();
                watching = !matches!(state, BootstrapState::Ready | BootstrapState::Failed);
                poster.post(Arrival::Bootstrap { generation, state });
            }
        }
    }
}

/// A pass's first inputs: the sleep the wait observed, then the cells that
/// changed. What woke the loop is judged on windows that start at the
/// wake.
fn led(lead: Option<Input>, changed: Vec<Input>) -> Vec<Input> {
    lead.into_iter().chain(changed).collect()
}

/// How late a wait armed with `armed` at `entered` returned at `woke`, when
/// that is a sleep ([`resume_lateness`]). A deadline already past when the
/// wait began has no time left: a return more than `RESUMED_AFTER` later
/// is still a sleep. With no deadline armed nothing can be late. A host
/// that watches for a wake on its own loop reads it by this rule.
#[must_use]
pub fn slept(armed: Option<u64>, entered: u64, woke: u64) -> Option<Duration> {
    let due = armed?;
    let until_due = Duration::from_nanos(due.saturating_sub(entered));
    let waited = Duration::from_nanos(woke.saturating_sub(entered));
    match resume_lateness(until_due, waited) {
        Resume::Slept { late_by } => Some(late_by),
        Resume::Awake => None,
    }
}

/// A death the phase treats as the process ending. A stop is not one:
/// the driver asked for it.
fn observed_death(death: TorDeath) -> Option<Input> {
    match death {
        TorDeath::Stopped => None,
        TorDeath::Exited { code } => Some(Input::ProcessEnded { exit_code: code }),
    }
}

/// The data directory's free space against what a launch needs, read after
/// any replacement (§5, "Data directory unusable"). `new_directory` counts
/// the cache a created directory is seeded from; a reused one already holds
/// it. An unreadable figure starts Tor anyway.
fn space_short(
    root: &ClaimedRoot,
    new_directory: bool,
    free_space: FreeSpace,
    say: impl FnOnce(Said),
) -> Option<Input> {
    let needed = space_needed(root, new_directory);
    match free_space(root.path()) {
        Ok(available) if available < needed => Some(Input::DirectoryUnusable {
            space: Some(Space { available, needed }),
        }),
        Ok(_) => None,
        Err(error) => {
            say(Said::FreeSpaceUnread {
                path: root.path().to_path_buf(),
                error,
            });
            None
        }
    }
}

fn input_of_ask(_error: &DaemonTorStartError) -> Input {
    // The core holds the reply bound, so an ask that ends without an answer
    // is the control connection ending: a control error or a dead actor.
    Input::ControlEnded
}

/// A consensus ask beside the wall time it is compared with. `Ok(None)` is
/// Tor with no `valid-after` yet, or no wall time to compare. An ask that
/// failed is the process fault [`input_of_ask`] names.
fn consensus_sample(
    asked: Result<Option<u64>, &DaemonTorStartError>,
    wall: Option<u64>,
) -> Result<Option<Input>, Input> {
    let valid_after = asked.map_err(input_of_ask)?;
    Ok(valid_after
        .zip(wall)
        .map(|(valid_after, wall)| Input::ConsensusClock { valid_after, wall }))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use shekyl_tor_control_client::supervisor::{wire_cause, Cause};
    use shekyl_tor_status::TorCause;

    /// A bootstrap sample does not ask Tor about its network. A Running
    /// sample does (§4.2): "no circuit" during bootstrap is not a statement.
    #[test]
    fn a_bootstrap_sample_does_not_ask_tor_about_its_network() {
        let bootstrap = sample_keys(false);
        assert!(!bootstrap.iter().any(|key| key == NETWORK_LIVENESS));
        assert!(!bootstrap.iter().any(|key| key == CIRCUIT_ESTABLISHED));
        let running = sample_keys(true);
        assert!(running.iter().any(|key| key == NETWORK_LIVENESS));
        assert!(running.iter().any(|key| key == CIRCUIT_ESTABLISHED));
        assert!(running.starts_with(&bootstrap));
    }

    /// A consensus ask that fails is a process fault: the control ended
    /// (the core holds the reply bound, so no ask here times out). Tor having
    /// no `valid-after` yet, or no wall time to compare, is no clock input.
    /// Fails if `consensus_sample` turns a failed ask into `Ok(None)`: the
    /// supervisor would keep a dead control connection and never name the
    /// clock.
    #[test]
    fn a_failed_consensus_ask_is_a_process_fault_and_a_missing_consensus_is_not() {
        let closed = DaemonTorStartError::Control(
            shekyl_tor_control_client::control::ControlError::ConnectionClosed,
        );
        let gone = DaemonTorStartError::Died(None);
        assert_eq!(
            consensus_sample(Err(&closed), Some(1)),
            Err(Input::ControlEnded)
        );
        assert_eq!(
            consensus_sample(Err(&gone), Some(1)),
            Err(Input::ControlEnded)
        );
        assert_eq!(consensus_sample(Ok(None), Some(1)), Ok(None));
        assert_eq!(consensus_sample(Ok(Some(10)), None), Ok(None));
        assert_eq!(
            consensus_sample(Ok(Some(10)), Some(20)),
            Ok(Some(Input::ConsensusClock {
                valid_after: 10,
                wall: 20,
            }))
        );
    }

    fn secs(seconds: u64) -> u64 {
        seconds * 1_000_000_000
    }

    fn duration_ns_of(duration: Duration) -> u64 {
        u64::try_from(duration.as_nanos()).expect("fits")
    }

    /// At a wake other producers fire too, so a cell can hold a value when
    /// the late wait returns. The pass folds the sleep before it, so it is
    /// judged on windows that start at the wake (§5, "Resumed from
    /// suspend"). The one cell this loop keeps is the forward listener; a
    /// host's own facts are its own loop's, which reads the wake by the same
    /// rule ([`slept`]). Folding the cells ahead of the lead fails
    /// this; so does judging the sleep only when a deadline woke the loop.
    #[test]
    fn a_wake_with_a_cell_waiting_folds_the_resume_first() {
        use shekyl_tor_control_client::control::RESUMED_AFTER;
        let due = secs(30);
        let woke = due + duration_ns_of(RESUMED_AFTER) + secs(1);
        let lead = slept(Some(due), 0, woke).map(|late_by| Input::Resumed { late_by });
        let batch = led(lead, vec![Input::EndpointReady]);
        assert!(
            matches!(
                batch.as_slice(),
                [Input::Resumed { .. }, Input::EndpointReady]
            ),
            "the resume is folded first: {batch:?}"
        );
        let on_time = due + duration_ns_of(RESUMED_AFTER);
        let lead = slept(Some(due), 0, on_time).map(|late_by| Input::Resumed { late_by });
        assert_eq!(lead, None, "a wake on time is not a sleep");
    }

    /// A deadline already past when the wait began has no time left; a
    /// return more than `RESUMED_AFTER` later is still a sleep. With no
    /// deadline armed nothing is late.
    #[test]
    fn a_wait_is_late_against_the_deadline_it_was_armed_with() {
        use shekyl_tor_control_client::control::RESUMED_AFTER;
        let after = duration_ns_of(RESUMED_AFTER);
        assert_eq!(slept(Some(secs(5)), secs(10), secs(10) + after), None);
        assert_eq!(
            slept(Some(secs(5)), secs(10), secs(11) + after),
            Some(Duration::from_nanos(secs(1) + after))
        );
        assert_eq!(slept(None, 0, secs(3600)), None);
    }

    /// An exit reaches the phase with its code. A stop does not. Swapping
    /// the arms fails this.
    #[test]
    fn an_exit_reaches_the_phase_and_a_stop_does_not() {
        assert_eq!(
            observed_death(TorDeath::Exited { code: Some(9) }),
            Some(Input::ProcessEnded { exit_code: Some(9) })
        );
        assert_eq!(
            observed_death(TorDeath::Exited { code: None }),
            Some(Input::ProcessEnded { exit_code: None })
        );
        assert_eq!(observed_death(TorDeath::Stopped), None);
    }

    /// **One class for the core and the posture.** A missed discovery and a
    /// platform with no managed Tor are their own inputs; every other refusal
    /// is a binary that was found and refused, an install defect on the wire.
    /// The host's warning speaks the cause this match gives, so the two cannot
    /// disagree. Red edit: classify a refusal as missing, or give the core
    /// and the posture two matches.
    #[test]
    fn a_refused_pin_is_one_class_for_the_core_and_the_posture() {
        let missing = TorBinaryError::NotFound {
            searched: vec![PathBuf::from("/srv/missing/tor")],
        };
        let class = classify_pin(&missing);
        assert_eq!(class.input, Input::BundleMissing);
        assert_eq!(class.cause, Cause::BundleMissing);

        let unavailable = TorBinaryError::Unavailable {
            reason: "no bundle for this target",
        };
        let class = classify_pin(&unavailable);
        assert_eq!(class.input, Input::Unavailable);
        assert_eq!(class.cause, Cause::Unavailable);

        let refused = TorBinaryError::NotAFile(PathBuf::from("/srv/tor-dir"));
        let class = classify_pin(&refused);
        assert_eq!(class.input, Input::PinRefused);
        assert_eq!(class.cause, Cause::PinRefused);
        assert_eq!(wire_cause(&class.cause), Some(TorCause::InstallDefect));
    }

    /// **A running re-check's refusal is said, with the error** (Rick,
    /// 2026-11-12): the status carries no path, so the log does. The first
    /// pin's refusal is the start's announcement and is not said twice. The
    /// host's words for it are its own (the daemon's names the file and the
    /// reason). Fails if the re-check's error is thrown away, or the first is
    /// said again.
    #[test]
    fn a_re_checks_refusal_is_said_with_its_error() {
        let refused = TorBinaryError::NotExecutable(PathBuf::from("/srv/tor/tor"));
        assert!(
            PinCheck::Start.refusal(&refused).is_none(),
            "the first pin's refusal is the start's to announce"
        );
        assert!(
            matches!(
                PinCheck::Recheck.refusal(&refused),
                Some(Said::PinRefused(TorBinaryError::NotExecutable(path)))
                    if path == std::path::Path::new("/srv/tor/tor")
            ),
            "a re-check's refusal is said, with its error"
        );
    }
}
