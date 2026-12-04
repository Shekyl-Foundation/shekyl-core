// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The node layer's actor: its inbox, and the loop that folds what arrives
//! into [`NodeLayer`] and performs what comes out.
//!
//! The inbox is the instance's in miniature (`super::super::inbox`): one
//! queue of what happened, in order, and cells for state, latest value only,
//! behind one doorbell.
//!
//! - **The queue** holds the Tor connector's onion-path facts and wants, the
//!   instance's reports and what it asks to be said, the status and `hiding`
//!   asks, and the stop. A producer posts and never waits.
//! - **The cells** hold the relay's verdict, the dial tally and the sessions
//!   each connector holds. A change rings the doorbell; a value not yet
//!   taken is replaced, never queued.
//!
//! A wake is the node layer's own to see (Rick, 2026-11-30). It keeps one
//! deadline armed at all times ([`WAKE_WATCH`]), and a wait that returns
//! more than `control::RESUMED_AFTER` past it is a sleep, read by the rule
//! the managed Tor's loop reads its own by (`super::super::slept`). Each pass
//! folds that wake first, then the cells, then the arrival: a dial result
//! waiting in its cell at a wake is judged on a quiet line that starts at the
//! wake, so a sleep never says "no peer answers" from failures it caused
//! (`DIALER_OUTAGE_EVIDENCE.md` §6.1).
//!
//! Only the [`NodeOwner`], which `Supervisor` holds, keeps the queue open;
//! every other producer, the instance among them, holds it weakly. The queue
//! closing is the stop. Nothing on this loop waits on Tor: a status ask asks
//! the instance for its own part, and the instance answers in its next pass
//! from the one place that holds its state.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};

use shekyl_node::Network;
use shekyl_p2p::{
    LinkCensus, LinkTally, OriginVerdict, PathFact, PathReading as Reading, PerConnector,
};
use shekyl_timing_engine::{Clock, MonotonicClock, OwnerClass};
use shekyl_tor_control_client::supervisor::{OnionPath, PathReading, Policy, Report};
use shekyl_tor_status::{render, ManagedTor, TorStatus};
use tokio::sync::{mpsc, oneshot, Notify};

use super::super::inbox::{self as instance, Arrival as InstanceArrival, DeadlinePost, Timer};
use super::super::said::say_resumed;
use super::super::{slept, SupervisorEnd};
use super::{Connectors, DialTally, NodeEffect, NodeFact, NodeLayer, Sessions, TorCensus};

/// One thing that happened, in the order it was posted.
#[derive(Debug)]
pub(in crate::tor) enum NodeArrival {
    /// The Tor connector's fact about the onion path, or a failed dial's
    /// want for a reading (`TOR_SUPERVISOR.md` §4.5a). Each is an event:
    /// none replaces another.
    Path(PathFact),
    /// What the instance just did that the node layer gates on.
    Report(Report),
    /// The instance asks for a line: the posture or the progress line, with
    /// its own part of the status as it read it then.
    Speak {
        /// Which line.
        line: Line,
        /// The instance's part, read by the instance when it asked.
        tor: Box<ManagedTor>,
    },
    /// A caller asks for the status. The loop answers in the pass that
    /// takes this, with the instance's part as the instance answers it.
    Status(oneshot::Sender<TorStatus>),
    /// A caller asks Health's one boolean, `hiding`. The loop answers in
    /// the pass that takes this, and builds no status for it.
    Hiding(oneshot::Sender<bool>),
    /// The wake watch the loop gave `generation` came due.
    Deadline {
        /// The generation the loop gave it.
        generation: u64,
    },
    /// The daemon is stopping.
    Stop,
}

/// How long the node layer's wake watch waits before it is armed again: the
/// managed Tor's live check (`Policy::alive_every`). A sleep is a wait that
/// returns more than `control::RESUMED_AFTER` past the deadline it was armed
/// with, so a deadline is armed at all times; this sets only how often the
/// loop wakes when nothing else happens.
pub(in crate::tor) const WAKE_WATCH: std::time::Duration = Policy::provisional().alive_every;

/// A line the instance asks the daemon's log for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::tor) enum Line {
    /// The posture, at info when an address-hiding session exists and at
    /// warn otherwise.
    Posture,
    /// The progress line: news, at info.
    Progress,
}

/// The cells: each holds a value the loop has not taken yet, or nothing.
#[derive(Debug, Default, PartialEq, Eq)]
pub(in crate::tor) struct NodeCells {
    /// The Tor connector's copy of the dialer's tally.
    pub(in crate::tor) tally: Option<LinkTally>,
    /// The relay's hop-0 verdict for a local origin.
    pub(in crate::tor) verdict: Option<OriginVerdict>,
    /// The sessions each connector holds.
    pub(in crate::tor) sessions: Option<PerConnector<u32>>,
}

/// What the loop and every producer share.
struct Shared {
    cells: Mutex<NodeCells>,
    doorbell: Notify,
}

impl Shared {
    fn set(&self, store: impl FnOnce(&mut NodeCells)) {
        store(&mut self.cells.lock().expect("node layer cells"));
        self.doorbell.notify_one();
    }
}

/// Make the node layer's inbox: its owner and the loop's end.
pub(in crate::tor) fn node_inbox() -> (NodeOwner, NodeInbox) {
    let shared = Arc::new(Shared {
        cells: Mutex::new(NodeCells::default()),
        doorbell: Notify::new(),
    });
    let (queue, receiver) = mpsc::unbounded_channel();
    let poster = NodePoster {
        queue: queue.downgrade(),
        shared: Arc::downgrade(&shared),
    };
    (
        NodeOwner { queue: Some(queue) },
        NodeInbox {
            queue: receiver,
            closed: false,
            shared,
            poster,
        },
    )
}

/// The end that keeps the queue open. Dropping it closes the queue, which
/// the loop reads as the stop.
pub(in crate::tor) struct NodeOwner {
    queue: Option<mpsc::UnboundedSender<NodeArrival>>,
}

impl NodeOwner {
    /// Close the queue: the stop, said once.
    pub(in crate::tor) fn stop(&mut self) {
        self.queue.take();
    }

    /// Ask the loop for the status. `None` once the queue has closed.
    pub(in crate::tor) fn ask_status(&self) -> Option<oneshot::Receiver<TorStatus>> {
        self.asker()?.ask_status()
    }

    /// An end that asks and never keeps the queue open: the RPC's. `None`
    /// once the queue has closed.
    pub(in crate::tor) fn asker(&self) -> Option<NodeAsker> {
        Some(NodeAsker {
            queue: self.queue.as_ref()?.downgrade(),
        })
    }
}

impl Drop for NodeOwner {
    fn drop(&mut self) {
        self.stop();
    }
}

/// An asking end: it posts a status or `hiding` ask while the inbox lives,
/// and is refused after. It never holds off the stop.
#[derive(Clone)]
pub(in crate::tor) struct NodeAsker {
    queue: mpsc::WeakUnboundedSender<NodeArrival>,
}

impl NodeAsker {
    fn ask<T>(
        &self,
        arrival: impl FnOnce(oneshot::Sender<T>) -> NodeArrival,
    ) -> Option<oneshot::Receiver<T>> {
        let (reply, answer) = oneshot::channel();
        self.queue.upgrade()?.send(arrival(reply)).ok()?;
        Some(answer)
    }

    /// Ask the status. `None` once the inbox is gone.
    pub(in crate::tor) fn ask_status(&self) -> Option<oneshot::Receiver<TorStatus>> {
        self.ask(NodeArrival::Status)
    }

    /// Ask `hiding`. `None` once the inbox is gone.
    pub(in crate::tor) fn ask_hiding(&self) -> Option<oneshot::Receiver<bool>> {
        self.ask(NodeArrival::Hiding)
    }
}

/// A producer's end: it posts and rings while the inbox lives, and does
/// nothing after.
#[derive(Clone)]
pub(in crate::tor) struct NodePoster {
    queue: mpsc::WeakUnboundedSender<NodeArrival>,
    shared: Weak<Shared>,
}

impl NodePoster {
    /// Post `arrival`. Nothing happens when the inbox is gone.
    pub(in crate::tor) fn post(&self, arrival: NodeArrival) {
        if let Some(queue) = self.queue.upgrade() {
            let _posted = queue.send(arrival);
        }
    }

    /// Store into a cell and ring. Nothing happens when the inbox is gone.
    pub(in crate::tor) fn set(&self, store: impl FnOnce(&mut NodeCells)) {
        if let Some(shared) = self.shared.upgrade() {
            shared.set(store);
        }
    }
}

impl DeadlinePost for NodePoster {
    fn deadline(&self, generation: u64) {
        self.post(NodeArrival::Deadline { generation });
    }
}

/// What ended a wait: the next arrival, or the doorbell.
#[derive(Debug)]
pub(in crate::tor) enum NodeWoken {
    /// The next thing that happened.
    Arrived(NodeArrival),
    /// A cell changed.
    Rang,
}

/// The loop's end.
pub(in crate::tor) struct NodeInbox {
    queue: mpsc::UnboundedReceiver<NodeArrival>,
    /// The queue has closed and said so: it is read no more.
    closed: bool,
    shared: Arc<Shared>,
    poster: NodePoster,
}

impl NodeInbox {
    /// The next arrival, or the doorbell. A closed queue is the stop, said
    /// once; after it only the doorbell is heard, so the loop cannot spin.
    pub(in crate::tor) async fn wait(&mut self) -> NodeWoken {
        if self.closed {
            self.shared.doorbell.notified().await;
            return NodeWoken::Rang;
        }
        tokio::select! {
            biased;
            arrival = self.queue.recv() => match arrival {
                Some(arrival) => NodeWoken::Arrived(arrival),
                None => {
                    self.closed = true;
                    NodeWoken::Arrived(NodeArrival::Stop)
                }
            },
            () = self.shared.doorbell.notified() => NodeWoken::Rang,
        }
    }

    /// Every cell's value not yet taken.
    pub(in crate::tor) fn take_changed(&self) -> NodeCells {
        std::mem::take(&mut self.shared.cells.lock().expect("node layer cells"))
    }

    /// A producer's end.
    pub(in crate::tor) fn poster(&self) -> NodePoster {
        self.poster.clone()
    }
}

/// The Tor connector's tally on the process clock (§4.2). Display only
/// (`TSR-Q14`).
pub(in crate::tor) fn dial_tally(tally: LinkTally) -> DialTally {
    DialTally {
        failed_attempt_began: tally.failed_attempt_began.map(|at| at.tick().get()),
        census: match tally.census {
            LinkCensus::Pending => TorCensus::Pending,
            LinkCensus::Empty => TorCensus::Empty,
            LinkCensus::Held { seats, since } => TorCensus::Held {
                seats,
                since: since.tick().get(),
            },
        },
    }
}

/// The sessions each connector holds (`TSR-Q12`).
fn sessions_fact(held: PerConnector<u32>) -> NodeFact {
    NodeFact::Sessions(Sessions {
        clearnet: held.clearnet,
        tor: held.tor,
    })
}

/// The Tor connector's onion-path fact (§4.5a). A want carries a CSPRNG
/// draw for the check's delay, as a round's probe does.
pub(in crate::tor) fn path_fact(fact: PathFact, network: &Network) -> NodeFact {
    match fact {
        PathFact::OnionDialOpened(at) | PathFact::InboundTorSession(at) => NodeFact::PathWorked {
            at: at.tick().get(),
        },
        PathFact::Wanted(after) => NodeFact::PathWanted {
            after: after.tick().get(),
            draw: network.probe_delay_draw(),
        },
    }
}

/// The node layer's actor.
pub(in crate::tor) struct NodeActor {
    node: NodeLayer,
    inbox: NodeInbox,
    /// The process clock: the network's, which the dialer's stamps are on.
    clock: MonotonicClock,
    /// Where the reading is published, and the want's draw is taken.
    network: Network,
    /// The managed Tor's instance. `None` under `off` or an operator's Tor.
    instance: Option<instance::Poster>,
    /// The daemon's data directory, which its log names.
    data_dir: PathBuf,
    /// The wake watch's producer.
    timer: Timer,
    /// When the wake watch is next due, on the process clock.
    watch_at: u64,
}

impl NodeActor {
    /// The actor under `connectors`, beside the managed Tor whose inbox
    /// `instance` posts into, or alone. The supervisor's end when the
    /// node's timing engine refuses its wake watch.
    pub(in crate::tor) fn new(
        connectors: Connectors,
        inbox: NodeInbox,
        network: Network,
        instance: Option<instance::Poster>,
        data_dir: PathBuf,
    ) -> Result<Self, SupervisorEnd> {
        let owner = network
            .engine()
            .register(OwnerClass::Housekeeping)
            .map_err(SupervisorEnd::NoScheduler)?;
        let clock = owner.clock().clone();
        let timer = Timer::start(owner, inbox.poster());
        let now = clock.now().get();
        let node = NodeLayer::start(connectors, now);
        Ok(Self {
            node,
            inbox,
            clock,
            network,
            instance,
            data_dir,
            timer,
            watch_at: now.saturating_add(duration_ns(WAKE_WATCH)),
        })
    }

    /// Run until the stop. Each pass folds the wake its wait observed, then
    /// the cells that changed, then the arrival that woke it, and performs
    /// what they produced.
    pub(in crate::tor) async fn run(mut self) {
        loop {
            let armed = self.watch_at;
            let wanted = self.timer.want(Some(armed));
            let entered = self.now();
            let woken = self.inbox.wait().await;
            let now = self.now();
            let mut effects = self.led(slept(Some(armed), entered, now), &woken, now);
            match woken {
                NodeWoken::Rang
                | NodeWoken::Arrived(NodeArrival::Report(
                    Report::Running { .. } | Report::Woke { .. },
                )) => {}
                NodeWoken::Arrived(NodeArrival::Deadline { generation }) => {
                    if wanted.is_some_and(|wanted| wanted.generation == generation) {
                        self.timer.spent();
                        self.watch_at = now.saturating_add(duration_ns(WAKE_WATCH));
                    }
                }
                NodeWoken::Arrived(NodeArrival::Path(fact)) => {
                    let fact = path_fact(fact, &self.network);
                    effects.extend(self.node.on(fact, now));
                }
                NodeWoken::Arrived(NodeArrival::Report(report)) => {
                    effects.extend(self.node.report(report, now));
                }
                NodeWoken::Arrived(NodeArrival::Speak { line, tor }) => {
                    self.speak(line, *tor, now);
                }
                NodeWoken::Arrived(NodeArrival::Status(reply)) => {
                    let tor = self.instance_view().await;
                    let _answered = reply.send(self.node.status(tor, self.now()));
                }
                NodeWoken::Arrived(NodeArrival::Hiding(reply)) => {
                    let _answered = reply.send(self.node.hiding());
                }
                NodeWoken::Arrived(NodeArrival::Stop) => {
                    self.perform(effects);
                    return;
                }
            }
            self.perform(effects);
        }
    }

    /// A pass's first folds: the sleep the wait observed, `late_by` late,
    /// then a [`Report::Running`] or [`Report::Woke`] that woke the pass,
    /// then the cells that changed. Each restart is ahead of any dial result
    /// the pass finds waiting. With no managed Tor the node layer says its
    /// own wake; beside one, that Tor's loop says it for both.
    fn led(
        &mut self,
        late_by: Option<std::time::Duration>,
        woken: &NodeWoken,
        now: u64,
    ) -> Vec<NodeEffect> {
        if let Some(late_by) = late_by {
            self.node.restart(now);
            if self.instance.is_none() {
                say_resumed(late_by);
            }
        }
        if let NodeWoken::Arrived(NodeArrival::Report(
            Report::Running { at } | Report::Woke { at },
        )) = woken
        {
            self.node.restart(*at);
        }
        self.changed(now)
    }

    /// The cells' values not yet folded, folded: the relay's verdict, the
    /// tally, the sessions.
    fn changed(&mut self, now: u64) -> Vec<NodeEffect> {
        let NodeCells {
            tally,
            verdict,
            sessions,
        } = self.inbox.take_changed();
        let facts = verdict
            .map(NodeFact::Origin)
            .into_iter()
            .chain(tally.map(|tally| NodeFact::Dials(dial_tally(tally))))
            .chain(sessions.map(sessions_fact));
        let mut effects = Vec::new();
        for fact in facts {
            effects.extend(self.node.on(fact, now));
        }
        effects
    }

    /// The instance's own part of the status, as it answers it now. `None`
    /// with no instance, or once it has gone.
    async fn instance_view(&self) -> Option<ManagedTor> {
        let instance = self.instance.as_ref()?;
        let (reply, answer) = oneshot::channel();
        instance.post(InstanceArrival::View(reply));
        answer.await.ok()
    }

    /// Say `line`: the node's status, this layer's part and the instance's
    /// `tor`, through the one renderer every client speaks it with. The
    /// daemon's own log names its data directory.
    fn speak(&self, line: Line, tor: ManagedTor, now: u64) {
        let data_dir = self.data_dir.display().to_string();
        let text = render(&self.node.status(Some(tor), now), Some(&data_dir));
        match line {
            Line::Posture if self.node.hiding() => tracing::info!(target: "global", "{text}"),
            Line::Posture => tracing::warn!(target: "global", "{text}"),
            Line::Progress => tracing::info!(target: "global", "{text}"),
        }
    }

    /// Perform `effects` in order.
    fn perform(&self, effects: Vec<NodeEffect>) {
        for effect in effects {
            match effect {
                NodeEffect::Reading(PathReading { path, at }) => {
                    tracing::debug!(target: "tor", ?path, "the onion-path reading");
                    let reading = match path {
                        OnionPath::Working => Reading::Working,
                        OnionPath::Impaired => Reading::Impaired,
                    };
                    self.network.publish_onion_path(reading, at);
                }
                NodeEffect::Instance(input) => {
                    if let Some(instance) = &self.instance {
                        instance.post(InstanceArrival::Host(input));
                    }
                }
            }
        }
    }

    fn now(&self) -> u64 {
        self.clock.now().get()
    }
}

fn duration_ns(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

#[cfg(test)]
#[path = "actor_tests.rs"]
mod tests;
