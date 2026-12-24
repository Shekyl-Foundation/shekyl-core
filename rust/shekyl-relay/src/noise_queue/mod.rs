// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The carrier's lanes: the **executor** half of the noise path, kept
//! apart from the scheduler.
//!
//! # CV-4: why this is its own module and not a field of [`crate::Relay`]
//!
//! **The noise schedule must carry no information about whether real
//! traffic is pending** (§20.2). A cadence that reacts to what waits is a
//! timing channel, and constant-rate cover exists to defeat exactly that.
//! The scheduler decides *when* and *who*; this decides *what*. The
//! scheduler sees neither a lane nor the stems waiting for one, and
//! `cv4_the_cadence_does_not_depend_on_queue_depth` is the gate on that.
//!
//! # Every emission is one window
//!
//! A channel that is bound sends exactly one window of [`WINDOW`] bytes at
//! each of its scheduled ticks: the next window of a stem notice, or a
//! dummy. The link layer cuts both to the same length
//! (`shekyl_link::Window`), so length says nothing about which it was.
//!
//! # One lane a stem successor, two lanes a node
//!
//! A stem notice is sent one window at a time on the session of the
//! channel's peer, and a session holds one unfinished stem notice. A
//! channel is that session's stem lane, and a lane holds exactly that: the
//! one notice in flight. Channel `i` follows stem slot `i`, and the zone's
//! stem width is two, so a node has two lanes, each on its own successor's
//! session, each with one unfinished stem notice at most. **Nothing
//! carrying a transaction leaves a covered session outside a window**: a
//! stem to a covered session with no lane is not sent, and neither is one
//! whose lane is busy.
//!
//! **The lanes are independent.** A lane that is busy, stalled or in its
//! grace takes nothing from the other and gives it nothing: each has its
//! own flight, its own binding and its own grace count, and each takes
//! only the stems that wait for its own peer.
//!
//! # A lane says "sent" or "not sent", and nothing else
//!
//! What becomes of a transaction is the zone's to decide, never the lane's
//! (Rick, 2026-12-23). A lane takes its next message from the zone when it
//! is free ([`CarrierLink::open`]): the next stem waiting for its peer,
//! which the zone picks by serving sources in turn.
//! It reports each message once, [`CarrierOutcome::Sent`] or
//! [`CarrierOutcome::Discarded`]. Every stem a lane has not sent waits in
//! the zone under its embargo (`Relay::wait_stem`), this node's own and
//! relayed ones alike, and the zone's one path acts when that fires: the
//! other stem once, then fluff. The lane keeps no backlog of its own and
//! there is no retry grid.
//!
//! Two attacks set that rule. A successor that stops reading stalls its
//! lane at no cost; a peer that pays fees can keep a lane busy with valid
//! stems. If relayed stems were then fluffed and this node's own held,
//! what later came down that lane unfluffed would be this node's own, and
//! an own transaction retried on a grid could be starved for as long as
//! the peer paid. RX-2's hold therefore does not cover a busy lane: it is
//! for an origin with no safe route and for a node not yet synchronised,
//! and a transaction behind a busy lane waits its turn and its timer like
//! every other.
//!
//! # A rebind takes effect after a fixed grace
//!
//! When a channel's slot names another peer, or none, the channel keeps
//! sending to the peer it is bound to for [`REBIND_GRACE`] more scheduled
//! windows, whether or not a message is in flight. The message in flight
//! finishes there and dummies fill the rest. No message starts during the
//! grace. The grace is the carrier's longest run, so a message that was
//! open when the slot moved has the windows it needs.
//!
//! **The grace is counted in scheduled windows, not in sends.** A window
//! the session refused still counts, so how long the old peer keeps its
//! windows does not depend on what waited or on how its sends went. At the
//! end of the grace the channel takes whatever the slot names then. A slot
//! that changed again during the grace does not start another. **The
//! grace is a channel's own.** After an epoch roll both channels may be in
//! grace at once, and each counts its own windows.
//!
//! **A message finishes on the session it started on.** A send the session
//! refused leaves the message where it was, and the same window is offered
//! at the next tick, under the same id. A message leaves its lane unsent
//! only when its session is gone: closed ([`NoiseQueues::closed`]), or
//! still unfinished when its grace ran out. It is then
//! [`CarrierOutcome::Discarded`], and waits in the zone like any stem that
//! was not sent. A binding whose session is gone has nothing to finish, so
//! the channel takes the slot's peer at once.
//!
//! CV-1, "a rebind restarts the run and never resumes it", is retired
//! (Rick, 2026-12-22): its restart sent the head of a message to two
//! peers, and on cells a session admits one unfinished message a command,
//! so a run abandoned mid-message closes its session.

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

/// A caller-minted handle for one message a lane took.
///
/// Opaque on purpose: the lane stores and returns it, and only the
/// caller knows what it means. It is not a transaction hash, so the lane
/// has nothing to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CarrierToken(pub u64);

/// What became of a message a lane took. Reported once, terminally: every
/// message a lane takes ends as one of these.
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
/// A message can leave its lane without being sent: its session went
/// away. A caller waiting only for [`Self::Sent`] would wait for ever on a
/// record that never fires. The consumer treats [`Self::Discarded`] as
/// **not sent**, which is all it says: the stem waits in the zone like
/// any other that was not sent.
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
    /// The message left its lane without being sent. No peer: a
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

/// The sessions and the waiting stems, as a lane reaches them: one window
/// at a time, and one message when the lane is free.
///
/// The owner's implementation is the session layer's paced send over the
/// zone's waiting stems. The lanes' own tests implement it over a record.
pub trait CarrierLink {
    /// A message open on one session, and how far it has got. Dropping
    /// one that is unfinished abandons the message on that session.
    type Flight;

    /// Open the oldest message waiting for `peer` on `peer`'s session,
    /// under a new id, and name it. `None` when nothing waits for `peer`
    /// or the session does not take it now; nothing was sent, and what
    /// waited still waits.
    fn open(&mut self, peer: ConnectionId) -> Option<(Self::Flight, CarrierToken)>;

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

/// One channel: a lane.
#[derive(Debug)]
struct Lane<F> {
    /// The message in flight on `bound`'s session, and its enqueuer's
    /// handle for it. The lane holds no other message.
    flight: Option<(F, CarrierToken)>,
    /// The peer this channel's windows go to. During a grace it is not
    /// the peer the slot names.
    bound: Option<ConnectionId>,
    /// The scheduled windows `bound` still gets before the channel takes
    /// what its slot names.
    grace: Option<usize>,
}

impl<F> Default for Lane<F> {
    fn default() -> Self {
        Self {
            flight: None,
            bound: None,
            grace: None,
        }
    }
}

impl<F> Lane<F> {
    /// One window to `peer`: the flight's next, the first of the oldest
    /// message waiting for `peer` when `may_start`, or a dummy.
    fn window<L>(
        &mut self,
        peer: ConnectionId,
        may_start: bool,
        link: &mut L,
        resolved: &mut Vec<CarrierOutcome>,
    ) where
        L: CarrierLink<Flight = F>,
    {
        if self.flight.is_none() && may_start {
            self.flight = link.open(peer);
        }
        let Some((flight, token)) = self.flight.as_mut() else {
            // A dummy the session refused is a window not sent. The tick
            // is spent either way.
            let _unsent = link.send_dummy(peer);
            return;
        };
        // A refused window changes nothing here: the same one is next.
        if link.send_next(flight) == Ok(true) {
            resolved.push(CarrierOutcome::Sent {
                token: *token,
                peer,
            });
            self.flight = None;
        }
    }

    /// The channel has no peer. An unfinished flight is abandoned with
    /// its session and reported not sent.
    fn release(&mut self, resolved: &mut Vec<CarrierOutcome>) {
        if let Some((_abandoned, token)) = self.flight.take() {
            resolved.push(CarrierOutcome::Discarded(token));
        }
        self.bound = None;
        self.grace = None;
    }
}

/// The carrier's lanes, indexed by channel, which **is** the stem slot
/// (§20.3).
///
/// Holds no schedule, no clock and no backlog. It cannot advance time, and
/// nothing here is reachable from [`crate::Driver::poll`].
#[derive(Debug)]
pub struct NoiseQueues<F> {
    channels: Vec<Lane<F>>,
    /// Terminal outcomes awaiting [`NoiseQueues::take_resolved`].
    resolved: Vec<CarrierOutcome>,
}

impl<F> NoiseQueues<F> {
    /// `channels` lanes, none bound.
    #[must_use]
    pub fn new(channels: usize) -> Self {
        Self {
            channels: (0..channels).map(|_| Lane::default()).collect(),
            resolved: Vec::new(),
        }
    }

    /// Channel count: the stem width.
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

    /// `channel`'s scheduled tick. `slot` is the peer its stem slot names
    /// now, or `None` when it names none the carrier sends to.
    ///
    /// A bound channel sends exactly one window, real or dummy. A channel
    /// whose binding differs from its slot starts its grace, or takes the
    /// slot at once when it had no peer. A channel with no peer and none
    /// named sends nothing. Nothing here reads a clock or reports back to
    /// the schedule.
    pub fn due<L>(&mut self, channel: usize, slot: Option<ConnectionId>, link: &mut L)
    where
        L: CarrierLink<Flight = F>,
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
                None => {}
                Some(left) if left > 1 => queue.grace = Some(left - 1),
                // That was the grace's last window: the peer gets no more.
                Some(_) => queue.release(&mut self.resolved),
            }
        }
    }

    /// `peer`'s session is gone. A channel bound to it has no peer: a
    /// message in flight there is reported not sent, and no grace runs for
    /// a session that is not there.
    pub fn closed(&mut self, peer: ConnectionId) {
        for queue in &mut self.channels {
            if queue.bound == Some(peer) {
                queue.release(&mut self.resolved);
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
