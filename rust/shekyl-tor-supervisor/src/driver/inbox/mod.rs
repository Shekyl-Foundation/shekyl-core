// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What the managed Tor's loop waits on (`TOR_SUPERVISOR.md` §5): one queue
//! and one doorbell.
//!
//! - **The queue** holds what happened, in the order it happened: Tor's
//!   events, a process's death and its bootstrap transitions, a probe's
//!   arrival, a deadline, what the host asks of this Tor, and the stop.
//!   Every producer posts and never waits.
//! - **The cell** holds state, latest value only: the forward listener. A
//!   change rings the doorbell. A value the loop has not taken is replaced,
//!   never queued. A host's own facts are the host's, on its own loop.
//!
//! A producer that ends stops posting and stops ringing, and nothing in the
//! loop waits on its end: the loop cannot spin on a closed source. Only the
//! [`Owner`], which the host holds, keeps the queue open; every other
//! producer holds it weakly. The queue closing is the stop.
//!
//! The deadline is a producer too. The [`Timer`] keeps the engine armed for
//! the deadline the loop wants and posts it, tagged with the generation the
//! loop gave it, when it comes due. A deadline the loop has since replaced
//! carries an old generation and is ignored. No arm is cleared and armed
//! again, and no wake already delivered can fire a deadline the loop no
//! longer wants.
//!
//! A deadline is the one arrival that carries no fact: it says the clock
//! passed an instant, and the loop judges it at the moment it folds it.
//! Everything already queued behind it happened before that moment, so the
//! inbox hands those out first ([`Inbox::wait`]): a probe's nonce taken
//! inside its bound is folded before the deadline that would time it out.
//!
//! Nothing between waits waits on Tor (Rick, 2026-11-10): a request to Tor
//! runs in a task that posts its answer here ([`Arrival::Reply`]). So the
//! stop, the queue's close said once, and the host's ask for this Tor's
//! part of the status ([`Arrival::View`]) are folded in the next
//! pass, whatever Tor is doing.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};

use crate::{ProbeArrival, Said, TorDeath};
use shekyl_timing_engine::{Clock, OwnerHandle, Tick};
#[cfg(unix)]
use shekyl_tor_control_client::control::PortLinePath;
use shekyl_tor_control_client::control::{
    BootstrapState, ControlReply, EventSink, Fed, ServiceId, ServingListener, EVENT_QUEUE_EVENTS,
};
use shekyl_tor_control_client::supervisor::{Input, SayAsk};
use shekyl_tor_status::ManagedTor;
use tokio::sync::{mpsc, oneshot, watch, Notify};

/// One thing that happened, in the order it was posted.
#[derive(Debug)]
pub(super) enum Arrival {
    /// An event from Tor.
    Event(ControlReply),
    /// The process of `generation` ended.
    Death { generation: u64, how: TorDeath },
    /// The bootstrap of `generation` moved, to this state.
    Bootstrap {
        generation: u64,
        state: BootstrapState,
    },
    /// A probe's nonce came back through this node's onion.
    Probe(ProbeArrival),
    /// An input the host sends this Tor: a want for a check, a fact
    /// that answered one, a cadence for the posture line
    /// (`TOR_SUPERVISOR_LIFT_ROUND.md` §3.3). Each is an event.
    Host(Input),
    /// The deadline the loop gave `generation` came due.
    Deadline { generation: u64 },
    /// The answer to the request the core numbered `number`, posted by the
    /// task that ran it ([`super::requests`]). Boxed: a launch's answer
    /// carries the whole incarnation.
    Reply {
        number: u64,
        answer: Box<super::requests::Answer>,
    },
    /// The host asks for this Tor's part of the status, in the wire's
    /// shape at the moment it is taken. The loop answers in the pass that
    /// takes this.
    View(oneshot::Sender<ManagedTor>),
    /// The host asks this Tor to fetch `onion`'s descriptor
    /// (`TOR_SUPERVISOR.md` §4.13); `done` hears how it ended.
    Fetch {
        onion: ServiceId,
        done: oneshot::Sender<DescriptorFetched>,
    },
    /// The `HSFETCH` for fetch `id` and the fence behind it were answered.
    /// `window` is where each reply fell in the stream
    /// ([`ControlReply::events_before`]), or `None` when Tor refused the
    /// `HSFETCH` or the connection ended first.
    ///
    /// [`ControlReply::events_before`]: shekyl_tor_control_client::control::ControlReply::events_before
    Fenced {
        id: u64,
        window: Option<super::fetch::Window>,
    },
    /// A line a task said (`TOR_SUPERVISOR_LIFT_ROUND.md` §0.3 item 8),
    /// said when the loop takes it.
    Said(Said),
    /// The host is stopping.
    Stop,
}

/// What the loop had not taken at the stop and still has to end: a task's
/// line, or an answer, in the order they were posted.
pub(super) enum Left {
    /// A line a task said.
    Said(Said),
    /// An answer, whose holdings are ended.
    Reply(super::requests::Answer),
}

/// Where the onion's port forwards to: the zone host's listener, which
/// the driver holds once it is bound and every publish reads back
/// (`SERVE_TARGET_SOCKET.md` §4.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Forward {
    /// A loopback TCP listener.
    ///
    /// `listener` is [`ServingListener::none`] when the listener serves
    /// whoever reaches it: the daemon's P2P onion. It is the serving
    /// host's record when the listener serves only the Tor a launch holds
    /// there (`SH-14`). Each launch reads `listener`. The publish uses
    /// `at`. [`OnionPort::loopback`] still refuses any other address.
    ///
    /// [`ServingListener::none`]: shekyl_tor_control_client::control::ServingListener::none
    /// [`OnionPort::loopback`]: shekyl_tor_control_client::control::OnionPort::loopback
    Loopback {
        /// The listener's address.
        at: SocketAddr,
        /// The record a launch holds its Tor in, or none when the
        /// listener serves whoever reaches it.
        listener: ServingListener,
    },
    /// The serving host's Unix socket on Linux, macOS and FreeBSD
    /// (`SH-4`). The host keeps the socket and its path for as long as it
    /// serves; a respawned Tor reads the same path back from the driver.
    #[cfg(unix)]
    Unix(PortLinePath),
}

impl Forward {
    /// The listener a launch holds its Tor in. [`ServingListener::none`]
    /// when this forward's listener serves whoever reaches it.
    ///
    /// [`ServingListener::none`]: shekyl_tor_control_client::control::ServingListener::none
    #[must_use]
    pub fn listener(&self) -> ServingListener {
        match self {
            Self::Loopback { listener, .. } => listener.clone(),
            #[cfg(unix)]
            Self::Unix(_) => ServingListener::none(),
        }
    }
}

/// The cell: the value the loop has not taken yet, or nothing.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Changed {
    /// The zone host's forward listener, once bound.
    pub(super) forward: Option<Forward>,
}

/// What the loop and every producer share.
struct Shared {
    cells: Mutex<Changed>,
    doorbell: Notify,
    /// Tor events posted and not yet taken: the event feed's bound.
    events_held: AtomicUsize,
}

impl Shared {
    /// Store a value into its cell and ring. Never waits: the lock is held
    /// for the store alone.
    fn set(&self, store: impl FnOnce(&mut Changed)) {
        store(&mut self.cells.lock().expect("supervisor cells"));
        self.doorbell.notify_one();
    }
}

/// Make the managed Tor's inbox: its owner and the loop's end. Made before
/// the network starts, so the probe sink it hands the network posts into it
/// from the first probe.
pub fn inbox() -> (Owner, Inbox) {
    let shared = Arc::new(Shared {
        cells: Mutex::new(Changed::default()),
        doorbell: Notify::new(),
        events_held: AtomicUsize::new(0),
    });
    let (queue, receiver) = mpsc::unbounded_channel();
    let poster = Poster {
        queue: queue.downgrade(),
        shared: Arc::downgrade(&shared),
    };
    let owner = Owner {
        queue: Some(queue),
        shared: Arc::clone(&shared),
    };
    let inbox = Inbox {
        queue: receiver,
        ahead: VecDeque::new(),
        closed: false,
        shared,
        poster,
    };
    (owner, inbox)
}

/// The end that keeps the queue open, the host's. Dropping it closes the
/// queue, which the loop reads as the stop.
pub struct Owner {
    queue: Option<mpsc::UnboundedSender<Arrival>>,
    shared: Arc<Shared>,
}

impl Owner {
    /// The forward listener is bound.
    pub fn forward(&self, at: Forward) {
        self.shared.set(|cells| cells.forward = Some(at));
    }

    /// Close the queue. That close is the stop, said once. Posting a stop
    /// as well would say it a second time when the loop reads the close.
    pub fn stop(&mut self) {
        self.queue.take();
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.stop();
    }
}

/// A producer's end: it posts and rings while the inbox lives, and does
/// nothing after.
#[derive(Clone)]
pub struct Poster {
    queue: mpsc::WeakUnboundedSender<Arrival>,
    shared: Weak<Shared>,
}

impl Poster {
    /// Post `arrival`. Nothing happens when the inbox is gone.
    pub(super) fn post(&self, arrival: Arrival) {
        if let Some(queue) = self.queue.upgrade() {
            let _posted = queue.send(arrival);
        }
    }

    /// Post the answer to request `number`. When the inbox is gone the
    /// answer comes back, for the caller to end what it holds.
    pub(super) fn deliver(
        &self,
        number: u64,
        answer: Box<super::requests::Answer>,
    ) -> Result<(), Box<super::requests::Answer>> {
        let Some(queue) = self.queue.upgrade() else {
            return Err(answer);
        };
        match queue.send(Arrival::Reply { number, answer }) {
            Ok(()) => Ok(()),
            Err(mpsc::error::SendError(Arrival::Reply { answer, .. })) => Err(answer),
            Err(mpsc::error::SendError(_)) => unreachable!("the reply was sent"),
        }
    }

    /// The sink Tor's control connection routes its events into: the queue,
    /// holding at most [`EVENT_QUEUE_EVENTS`] not yet taken (`TSR-F2`). A
    /// full one drops the event, and the sink counts it.
    pub(super) fn events(&self) -> EventSink {
        let poster = self.clone();
        EventSink::feeding(move |reply| {
            let (Some(queue), Some(shared)) = (poster.queue.upgrade(), poster.shared.upgrade())
            else {
                return Fed::Gone;
            };
            if shared.events_held.fetch_add(1, Ordering::AcqRel) >= EVENT_QUEUE_EVENTS {
                shared.events_held.fetch_sub(1, Ordering::AcqRel);
                return Fed::Full;
            }
            if queue.send(Arrival::Event(reply)).is_err() {
                shared.events_held.fetch_sub(1, Ordering::AcqRel);
                return Fed::Gone;
            }
            Fed::Held
        })
    }
}

impl Poster {
    /// What a host asks of the instance (`TOR_SUPERVISOR_LIFT_ROUND.md`
    /// §3.4), folded in the order posted.
    pub fn ask(&self, ask: HostInput) {
        self.post(Arrival::Host(ask.into()));
    }

    /// Ask the instance for its part of the status, in the wire's shape at
    /// the moment the loop takes this. `reply` hears nothing if the loop has
    /// gone.
    pub fn view(&self, reply: oneshot::Sender<ManagedTor>) {
        self.post(Arrival::View(reply));
    }

    /// Ask this Tor to fetch `onion`'s descriptor (`TOR_SUPERVISOR.md`
    /// §4.13): `onion` is the 56-character id, without `.onion`. `done`
    /// hears how the fetch ended. It closes unanswered when the loop has
    /// gone. The caller keeps its own bound on the wait: the driver keeps
    /// none.
    pub fn fetch_descriptor(&self, onion: ServiceId, done: oneshot::Sender<DescriptorFetched>) {
        self.post(Arrival::Fetch { onion, done });
    }

    /// A probe's nonce came back through the instance's own onion (§3.4).
    pub fn probe_arrived(&self, arrival: ProbeArrival) {
        self.post(Arrival::Probe(arrival));
    }
}

/// How a host's descriptor fetch ended (`TOR_SUPERVISOR.md` §4.13).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DescriptorFetched {
    /// Tor received the onion's descriptor (`HS_DESC RECEIVED`).
    Received,
    /// Tor launched no fetch: every directory it would ask was asked for
    /// this onion in the last 15 minutes, or it holds no consensus. Tor says
    /// nothing then; the fence after the `HSFETCH` reply tells it apart.
    NotLaunched,
    /// The one fetch Tor launched failed (`HS_DESC FAILED`).
    Failed,
    /// Nothing was asked of Tor, or its answer will not come: no Tor is
    /// running, Tor refused the `HSFETCH`, or the incarnation ended first.
    NotAsked,
}

/// What a host may ask of the instance (`TOR_SUPERVISOR_LIFT_ROUND.md`
/// §3.4): the core's three host inputs, and no other. The rest of the core's
/// inputs are what the instance itself observes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostInput {
    /// The host wants the onion path checked after an instant it has no
    /// fact for: a failed dial, or a persona's silence
    /// ([`Input::CheckWanted`]).
    CheckWanted {
        /// The failure's instant, or the last arrival before the silence, on
        /// the engine clock.
        after: u64,
        /// The draw for the check's delay.
        draw: u64,
    },
    /// The host learned a fact about the onion path at `at`, on its own: a
    /// waiting want is answered before it is checked
    /// ([`Input::CheckAnswered`]).
    CheckAnswered {
        /// When, on the engine clock.
        at: u64,
    },
    /// The host asks for a line, at a cadence it keeps.
    Say(SayAsk),
}

impl From<HostInput> for Input {
    fn from(ask: HostInput) -> Self {
        match ask {
            HostInput::CheckWanted { after, draw } => Self::CheckWanted { after, draw },
            HostInput::CheckAnswered { at } => Self::CheckAnswered { at },
            HostInput::Say(ask) => Self::Say(ask),
        }
    }
}

/// What ended a wait: the next arrival, or the doorbell.
#[derive(Debug)]
pub(super) enum Woken {
    /// The next thing that happened.
    Arrived(Arrival),
    /// A cell changed.
    Rang,
}

/// The loop's end.
pub struct Inbox {
    queue: mpsc::UnboundedReceiver<Arrival>,
    /// Arrivals taken from the queue to go ahead of a deadline, the
    /// deadline last. Handed out before the queue is read again.
    ahead: VecDeque<Arrival>,
    /// The queue has closed and said so: it is read no more.
    closed: bool,
    shared: Arc<Shared>,
    poster: Poster,
}

/// A host's tests read what its layer asked of the instance, as the loop
/// would take it. Under the crate's test-only feature, which only a
/// dev-dependency edge enables.
#[cfg(any(test, feature = "unpinned-tor-for-tests"))]
impl Inbox {
    /// The next arrival, when it is a host's ask, as the core will fold
    /// it; `None` when the next arrival is anything else.
    pub async fn next_asked(&mut self) -> Option<Input> {
        match self.wait().await {
            Woken::Arrived(Arrival::Host(input)) => Some(input),
            _ => None,
        }
    }
}

impl Inbox {
    /// The next arrival, or the doorbell. Arrivals come first, in order,
    /// except that a deadline goes after every arrival already queued
    /// behind it when it is taken ([`Self::behind_queued`]).
    ///
    /// A closed queue is the stop, said once. A closed queue answers at
    /// once, every time, so after that it is not read: the loop that keeps
    /// waiting hears only the doorbell, and cannot spin.
    pub(super) async fn wait(&mut self) -> Woken {
        if let Some(arrival) = self.ahead.pop_front() {
            return Woken::Arrived(arrival);
        }
        if self.closed {
            self.shared.doorbell.notified().await;
            return Woken::Rang;
        }
        tokio::select! {
            biased;
            arrival = self.queue.recv() => match arrival {
                Some(Arrival::Deadline { generation }) => self.behind_queued(generation),
                Some(arrival) => self.taken(arrival),
                None => {
                    self.closed = true;
                    Woken::Arrived(Arrival::Stop)
                }
            },
            () = self.shared.doorbell.notified() => Woken::Rang,
        }
    }

    /// At the stop: the lines and answers still queued, in order, each line
    /// to be said and each answer to have what it holds ended. Everything
    /// else queued is dropped with the loop; a status ask among it hears
    /// that the loop has gone.
    pub(super) fn left(&mut self) -> Vec<Left> {
        let mut answers = Vec::new();
        let mut take = |arrival| match arrival {
            Arrival::Reply { answer, .. } => answers.push(Left::Reply(*answer)),
            Arrival::Said(said) => answers.push(Left::Said(said)),
            _ => {}
        };
        while let Some(arrival) = self.ahead.pop_front() {
            take(arrival);
        }
        while let Ok(arrival) = self.queue.try_recv() {
            take(arrival);
        }
        answers
    }

    fn taken(&self, arrival: Arrival) -> Woken {
        self.count_taken(&arrival);
        Woken::Arrived(arrival)
    }

    /// A Tor event taken off the queue makes room for another
    /// ([`EVENT_QUEUE_EVENTS`]).
    fn count_taken(&self, arrival: &Arrival) {
        if matches!(arrival, Arrival::Event(_)) {
            self.shared.events_held.fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// The deadline `generation`, after the arrivals queued behind it now.
    ///
    /// The loop folds a deadline at the moment it takes it, and an arrival
    /// already queued happened before that moment. Folded after it, a
    /// probe's nonce taken inside its bound would find the probe already
    /// timed out by a deadline the loop reached late, behind a pass that was
    /// still folding. Only what is queued when the deadline is taken goes ahead:
    /// an event stream that keeps arriving cannot hold the deadline back.
    fn behind_queued(&mut self, generation: u64) -> Woken {
        let queued = self.queue.len();
        for _ in 0..queued {
            let Ok(arrival) = self.queue.try_recv() else {
                break;
            };
            self.count_taken(&arrival);
            self.ahead.push_back(arrival);
        }
        let deadline = Arrival::Deadline { generation };
        match self.ahead.pop_front() {
            Some(first) => {
                self.ahead.push_back(deadline);
                Woken::Arrived(first)
            }
            None => Woken::Arrived(deadline),
        }
    }

    /// Every cell's value not yet taken.
    pub(super) fn take_changed(&self) -> Changed {
        std::mem::take(&mut self.shared.cells.lock().expect("supervisor cells"))
    }

    /// A producer's end.
    pub fn poster(&self) -> Poster {
        self.poster.clone()
    }
}

/// The deadline the loop wants, and the generation it gave it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wanted {
    pub generation: u64,
    pub at: u64,
}

/// Where a [`Timer`] posts the deadline it was armed for: a loop's inbox.
/// The managed Tor's loop keeps one, and a host's own loop may.
pub trait DeadlinePost: Clone + Send + Sync + 'static {
    /// The deadline the loop gave `generation` came due.
    fn deadline(&self, generation: u64);
}

impl DeadlinePost for Poster {
    fn deadline(&self, generation: u64) {
        self.post(Arrival::Deadline { generation });
    }
}

/// The producer that keeps the engine armed for the loop's deadline and
/// posts it when due.
pub struct Timer {
    wanted: watch::Sender<Option<Wanted>>,
    next: u64,
}

impl Timer {
    /// Start the timer on `owner`, posting through `poster`. It ends when
    /// this handle drops or the engine closes: then nothing posts a
    /// deadline, and nothing waits on that end.
    pub fn start<C: Clock + Send + Sync + 'static>(
        owner: OwnerHandle<C>,
        poster: impl DeadlinePost,
    ) -> Self {
        let (wanted, watched) = watch::channel(None);
        tokio::spawn(keep_armed(owner, watched, poster));
        Self { wanted, next: 0 }
    }

    /// The loop folded the deadline it wanted: the next one it wants gets a
    /// new generation, even at the same instant, and is armed again.
    pub fn spent(&mut self) {
        self.wanted.send_replace(None);
    }

    /// The loop wants `deadline`, or none. A deadline unchanged keeps its
    /// generation; a new one gets the next. The generation does not wrap:
    /// zero is never issued, and a wrapped zero would alias a generation
    /// the loop has already folded.
    pub fn want(&mut self, deadline: Option<u64>) -> Option<Wanted> {
        let current = *self.wanted.borrow();
        let wanted = match (current, deadline) {
            (_, None) => None,
            (Some(current), Some(at)) if current.at == at => Some(current),
            (_, Some(at)) => {
                self.next = self
                    .next
                    .checked_add(1)
                    .expect("deadline generation space exhausted");
                Some(Wanted {
                    generation: self.next,
                    at,
                })
            }
        };
        self.wanted.send_if_modified(|held| {
            let moved = *held != wanted;
            *held = wanted;
            moved
        });
        wanted
    }
}

/// Keep `owner` armed for the deadline `wanted` holds, and post it once,
/// when the clock reaches it. The engine keeps only the earlier of two
/// hints, so a deadline moved later fires its old hint first: the clock is
/// short of the new one, and it is armed again. A generation already posted
/// is not armed again, and its timer waits only for the loop to want
/// another. A wake that names no deadline still wanted, one delivered
/// before the deadline moved among them, posts nothing.
async fn keep_armed<C: Clock + Send + Sync + 'static>(
    owner: OwnerHandle<C>,
    mut wanted: watch::Receiver<Option<Wanted>>,
    poster: impl DeadlinePost,
) {
    let mut posted = None;
    loop {
        let armed =
            (*wanted.borrow_and_update()).filter(|current| Some(current.generation) != posted);
        if let Some(Wanted { at, .. }) = armed {
            if owner.arm(Tick::new(at)).is_err() {
                return;
            }
        }
        tokio::select! {
            moved = wanted.changed() => {
                if moved.is_err() {
                    return;
                }
            }
            wake = owner.wait_wake_async(), if armed.is_some() => {
                if wake.is_err() {
                    return;
                }
                let now = owner.clock().now().get();
                if let Some(Wanted { generation, at }) = armed {
                    if now >= at {
                        poster.deadline(generation);
                        posted = Some(generation);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
