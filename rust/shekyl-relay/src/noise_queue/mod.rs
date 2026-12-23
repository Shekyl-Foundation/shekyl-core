// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Per-channel carrier queues: the **executor** half of the noise path,
//! kept apart from the scheduler.
//!
//! # CV-4: why this is its own module and not a field of [`crate::Relay`]
//!
//! **The noise schedule must carry no information about whether real
//! traffic is pending** (§20.2). A cadence that reacts to queue depth is a
//! timing channel, and constant-rate cover exists to defeat exactly that.
//! The scheduler decides *when* and *who*; this decides *what*. The
//! scheduler does not see this queue, and
//! `cv4_the_cadence_does_not_depend_on_queue_depth` is the gate on that.
//!
//! # Every emission is one window
//!
//! A channel that is bound sends exactly one window of [`WINDOW`] bytes at
//! each of its scheduled ticks: the next window of a stem notice, or a
//! dummy. The link layer cuts both to the same length
//! (`shekyl_link::Window`), so length says nothing about which it was.
//!
//! # One stem lane a session
//!
//! A stem notice is sent one window at a time on the session of the
//! channel's peer, and a session holds one unfinished stem notice. A
//! channel's queue is that session's stem lane: every stem to a covered
//! session waits in it, and nothing sends one there whole.
//!
//! # A rebind takes effect after a fixed grace
//!
//! When a channel's slot names another peer, or none, the channel keeps
//! sending to the peer it is bound to for [`REBIND_GRACE`] more scheduled
//! windows, whether or not a message is in flight. The message in flight
//! finishes there and dummies fill the rest. No message starts during the
//! grace: queued messages wait for the new binding. The grace is the
//! carrier's longest run, so a message that was open when the slot moved
//! has the windows it needs.
//!
//! **The grace is counted in scheduled windows, not in sends.** A window
//! the session refused still counts, so how long the old peer keeps its
//! windows does not depend on what was queued or on how its sends went.
//! At the end of the grace the channel takes whatever the slot names then.
//! A slot that changed again during the grace does not start another.
//!
//! **A message finishes on the session it started on.** A send the session
//! refused leaves the message where it was, and the same window is offered
//! at the next tick, under the same id. A message restarts, under a new
//! id, only when its session is gone: closed ([`NoiseQueues::closed`]), or
//! still unfinished when its grace ran out. A binding whose session is
//! gone has nothing to finish, so the channel takes the slot's peer at
//! once.
//!
//! CV-1, "a rebind restarts the run and never resumes it", is retired
//! (Rick, 2026-12-22): its restart sent the head of a message to two
//! peers, and on cells a session admits one unfinished message a command,
//! so a run abandoned mid-message closes its session.

use std::collections::VecDeque;

use shekyl_levin::CAP_STEM_TRANSACTION;
use shekyl_link::{Cap, Window};
use shekyl_relay_privacy::params::carrier;
use shekyl_relay_privacy::stem_map::ConnectionId;

/// The carrier's window: every emission on a noise channel is this long.
pub const WINDOW: Window = match Window::new(carrier::WINDOW_BYTES) {
    Some(window) => window,
    None => panic!("the carrier's window is not a length the link layer cuts to"),
};

/// The most windows a stem notice takes: what the stem notice's cap
/// (`CAP_STEM_TRANSACTION`) comes to on [`WINDOW`], by the link layer's
/// cutting rule.
pub const LONGEST_RUN: usize = WINDOW.longest_run(Cap::of_bytes(CAP_STEM_TRANSACTION));

// The zone checks an epoch against `carrier::MAX_FRAGMENTS`, which a crate
// below the link layer holds. It is this figure.
const _: () = assert!(LONGEST_RUN == carrier::MAX_FRAGMENTS as usize);

/// How many scheduled windows a channel keeps sending to its peer after
/// its slot names another, or none: the longest run, so a message open
/// when the slot moved finishes on the session it started on.
pub const REBIND_GRACE: usize = LONGEST_RUN;

/// The windows an epoch must afford a channel for a message to start in
/// it after a rebind: the grace, then one longest run. The zone refuses a
/// noise epoch shorter than this (`Relay::new`).
pub const NOISE_EPOCH_WINDOWS: u32 = 2 * carrier::MAX_FRAGMENTS;

const _: () = assert!(NOISE_EPOCH_WINDOWS as usize == REBIND_GRACE + LONGEST_RUN);

/// A caller-minted handle for one enqueued message.
///
/// Opaque on purpose: the queue stores and returns it, and only the
/// caller knows what it means. It is not a transaction hash, so the queue
/// has nothing to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CarrierToken(pub u64);

/// What became of an enqueued message. Reported once, terminally: every
/// enqueued message ends as one of these.
///
/// # What [`Self::Sent`] means, and what it does not
///
/// Every window was **accepted by the session's send queue**, not
/// acknowledged by the peer. A socket that fails after accepting them
/// never reports back, so relay recording and the F-10 observation are
/// charged on acceptance.
///
/// # The failure arm is the load-bearing one
///
/// A message can leave the queue without being sent: its channel lost its
/// slot. A caller waiting only for [`Self::Sent`] would wait for ever on a
/// record that never fires. The consumer treats [`Self::Discarded`] as
/// **not relayed**: an origin recorded for a message that was discarded
/// would wait out an embargo for a transaction that was never sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarrierOutcome {
    /// Every window was accepted by the send queue of `peer`'s session.
    ///
    /// **The peer is reported because the enqueuer cannot know it.** A
    /// channel sends to the peer it is bound to when the message starts,
    /// and during a grace that is not the peer the slot names. A message
    /// goes whole to one session, and this is its peer.
    Sent {
        token: CarrierToken,
        peer: ConnectionId,
    },
    /// The message left the queue without being sent. No peer: a
    /// discarded message has no successor to charge.
    Discarded(CarrierToken),
}

impl CarrierOutcome {
    /// The peer every window was accepted for, or `None` for a discard.
    #[must_use]
    pub fn peer(self) -> Option<ConnectionId> {
        match self {
            Self::Sent { peer, .. } => Some(peer),
            Self::Discarded(_) => None,
        }
    }

    /// The token this outcome is about.
    #[must_use]
    pub fn token(self) -> CarrierToken {
        match self {
            Self::Sent { token, .. } | Self::Discarded(token) => token,
        }
    }

    /// Whether every window was accepted by the session's send queue.
    #[must_use]
    pub fn was_sent(self) -> bool {
        matches!(self, Self::Sent { .. })
    }
}

/// A window the session did not take. Nothing moved: the same window is
/// next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unsent;

/// The sessions, as the queue reaches them: one window at a time.
///
/// The owner's implementation is the session layer's paced send. The
/// queue's own tests implement it over a record.
pub trait CarrierLink {
    /// A message as it is queued.
    type Message;
    /// A message open on one session, and how far it has got. Dropping
    /// one that is unfinished abandons the message on that session.
    type Flight;

    /// Open `message` on `peer`'s session, under a new id. `None` when
    /// the session does not take it now; nothing was sent.
    fn open(&mut self, peer: ConnectionId, message: &Self::Message) -> Option<Self::Flight>;

    /// Send the flight's next window. `Ok(true)` when that was its last.
    ///
    /// # Errors
    /// [`Unsent`]: the flight has not moved.
    fn send_next(&mut self, flight: &mut Self::Flight) -> Result<bool, Unsent>;

    /// Send one window that carries nothing to `peer`.
    ///
    /// # Errors
    /// [`Unsent`].
    fn send_dummy(&mut self, peer: ConnectionId) -> Result<(), Unsent>;
}

/// A queued message, how many windows it takes, and the handle its
/// enqueuer will recognise it by.
#[derive(Debug)]
struct PendingMessage<M> {
    message: M,
    windows: usize,
    token: CarrierToken,
}

/// One channel's work.
#[derive(Debug)]
struct ChannelQueue<M, F> {
    /// Messages waiting for this channel's ticks. The front one is the
    /// message in flight while `flight` is set, and leaves when its last
    /// window is sent.
    pending: VecDeque<PendingMessage<M>>,
    /// The front message, open on `bound`'s session.
    flight: Option<F>,
    /// The peer this channel's windows go to. During a grace it is not
    /// the peer the slot names.
    bound: Option<ConnectionId>,
    /// The scheduled windows `bound` still gets before the channel takes
    /// what its slot names.
    grace: Option<usize>,
}

impl<M, F> Default for ChannelQueue<M, F> {
    fn default() -> Self {
        Self {
            pending: VecDeque::new(),
            flight: None,
            bound: None,
            grace: None,
        }
    }
}

impl<M, F> ChannelQueue<M, F> {
    /// One window to `peer`: the flight's next, the front message's first
    /// when `may_start`, or a dummy.
    fn window<L>(
        &mut self,
        peer: ConnectionId,
        may_start: bool,
        link: &mut L,
        resolved: &mut Vec<CarrierOutcome>,
    ) where
        L: CarrierLink<Message = M, Flight = F>,
    {
        if self.flight.is_none() && may_start {
            if let Some(front) = self.pending.front() {
                self.flight = link.open(peer, &front.message);
            }
        }
        let Some(flight) = self.flight.as_mut() else {
            // A dummy the session refused is a window not sent. The tick
            // is spent either way.
            let _unsent = link.send_dummy(peer);
            return;
        };
        // A refused window changes nothing here: the same one is next.
        if link.send_next(flight) == Ok(true) {
            self.flight = None;
            if let Some(done) = self.pending.pop_front() {
                resolved.push(CarrierOutcome::Sent {
                    token: done.token,
                    peer,
                });
            }
        }
    }

    /// The channel has no peer. An unfinished flight is abandoned, and
    /// its message stays at the front to start again.
    fn release(&mut self) {
        self.flight = None;
        self.bound = None;
        self.grace = None;
    }

    fn discard(&mut self, resolved: &mut Vec<CarrierOutcome>) {
        resolved.extend(
            self.pending
                .drain(..)
                .map(|message| CarrierOutcome::Discarded(message.token)),
        );
    }
}

/// Per-channel carrier queues, indexed by channel, which **is** the stem
/// slot (§20.3).
///
/// Holds no schedule and no clock. It cannot advance time, and nothing
/// here is reachable from [`crate::Driver::poll`].
#[derive(Debug)]
pub struct NoiseQueues<M, F> {
    channels: Vec<ChannelQueue<M, F>>,
    /// Windows one channel may hold pending, in total.
    ///
    /// **The drain rate is fixed and the input rate is not.** A channel
    /// emits one window a tick whether or not anything is queued, so a
    /// node stemming faster than the cadence would grow `pending`, and the
    /// caller's token map with it, without bound. A message the budget
    /// refuses is not carried, and its caller takes the failed stem's
    /// path.
    ///
    /// This is the only bound on growth. An epoch roll does not empty a
    /// queue: messages wait for the new binding. The one drain is a slot
    /// that names no peer the carrier sends to, which reports
    /// [`CarrierOutcome::Discarded`] for everything it clears.
    ///
    /// The owner sets it to what one epoch delivers on a channel at the
    /// slowest cadence, less a grace. It is a backlog bound and not a
    /// delivery promise: a message accepted behind a full budget waits up
    /// to about an epoch.
    window_budget: usize,
    /// Terminal outcomes awaiting [`NoiseQueues::take_resolved`].
    resolved: Vec<CarrierOutcome>,
}

impl<M, F> NoiseQueues<M, F> {
    /// `window_budget` is how many windows one channel may hold pending.
    /// `None` when it is zero: a queue that can accept nothing is not a
    /// carrier.
    #[must_use]
    pub fn new(channels: usize, window_budget: usize) -> Option<Self> {
        if window_budget == 0 {
            return None;
        }
        Some(Self {
            channels: (0..channels).map(|_| ChannelQueue::default()).collect(),
            resolved: Vec::new(),
            window_budget,
        })
    }

    /// Windows one channel may hold pending, in total.
    #[must_use]
    pub fn window_budget(&self) -> usize {
        self.window_budget
    }

    /// Channel count: the stem width, not a queue depth.
    #[must_use]
    pub fn channels(&self) -> usize {
        self.channels.len()
    }

    /// The channel whose windows go to `peer` now, if any. During a grace
    /// that is the channel still bound to it, not the one whose slot names
    /// it.
    #[must_use]
    pub fn bound_to(&self, peer: ConnectionId) -> Option<usize> {
        self.channels
            .iter()
            .position(|channel| channel.bound == Some(peer))
    }

    /// Offer a message of `windows` windows to `channel`.
    ///
    /// Refused when the channel is out of range, when `windows` is zero or
    /// over [`LONGEST_RUN`], or when the channel's budget is spent. The
    /// run bound is what the grace and the zone's epoch check were sized
    /// for, so it is enforced where work is accepted.
    ///
    /// `token` is the caller's handle for this message: opaque to the
    /// queue, returned in the [`CarrierOutcome`] that resolves it.
    pub fn enqueue(
        &mut self,
        channel: usize,
        message: M,
        windows: usize,
        token: CarrierToken,
    ) -> bool {
        if windows == 0 || windows > LONGEST_RUN {
            return false;
        }
        let Some(queue) = self.channels.get_mut(channel) else {
            return false;
        };
        let held: usize = queue.pending.iter().map(|message| message.windows).sum();
        if held.saturating_add(windows) > self.window_budget {
            return false;
        }
        queue.pending.push_back(PendingMessage {
            message,
            windows,
            token,
        });
        true
    }

    /// `channel`'s scheduled tick. `slot` is the peer its stem slot names
    /// now, or `None` when it names none the carrier sends to.
    ///
    /// A bound channel sends exactly one window, real or dummy. A channel
    /// whose binding differs from its slot starts its grace, or takes the
    /// slot at once when it had no peer. A channel with no peer and none
    /// named sends nothing, and what it holds is discarded: nothing is
    /// coming to carry it. Nothing here reads a clock or reports back to
    /// the schedule.
    pub fn due<L>(&mut self, channel: usize, slot: Option<ConnectionId>, link: &mut L)
    where
        L: CarrierLink<Message = M, Flight = F>,
    {
        let Some(queue) = self.channels.get_mut(channel) else {
            return;
        };
        if queue.grace.is_none() && queue.bound != slot {
            if queue.bound.is_some() {
                queue.grace = Some(REBIND_GRACE);
            } else {
                queue.bound = slot;
            }
        }
        if let Some(peer) = queue.bound {
            let starts = queue.grace.is_none();
            queue.window(peer, starts, link, &mut self.resolved);
            match queue.grace {
                None => return,
                Some(left) if left > 1 => {
                    queue.grace = Some(left - 1);
                    return;
                }
                // That was the grace's last window: the peer gets no more.
                Some(_) => queue.release(),
            }
        }
        if slot.is_none() {
            queue.discard(&mut self.resolved);
        }
    }

    /// `peer`'s session is gone. A channel bound to it has no peer: a
    /// message in flight there starts again, under a new id, on the peer
    /// the channel takes next, and no grace runs for a session that is
    /// not there.
    pub fn closed(&mut self, peer: ConnectionId) {
        for queue in &mut self.channels {
            if queue.bound == Some(peer) {
                queue.release();
            }
        }
    }

    /// Take every outcome resolved since the last call.
    ///
    /// # CV-4: this is an output, not a channel back into the scheduler
    ///
    /// These outcomes report what the cadence already did, after it did
    /// it. Nothing here is readable by the schedule.
    ///
    /// Drains, so an outcome is delivered once.
    pub fn take_resolved(&mut self) -> Vec<CarrierOutcome> {
        std::mem::take(&mut self.resolved)
    }
}

#[cfg(test)]
mod tests;
