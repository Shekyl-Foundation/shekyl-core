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
//! # A lane judges nothing
//!
//! What became of a stem is its session's to say, and what becomes of a
//! transaction is the zone's (Rick, 2026-12-23 and 2026-12-26, `LO-5`). A
//! lane takes its next message from the zone when it is free
//! ([`CarrierLink::open`]): the next stem waiting for its peer, which the
//! zone picks by serving sources in turn, handed whole to the session for
//! the carrier to send by windows. From then on the lane only spends the
//! session's window on it. It never says the message was sent or not sent:
//! the session answers that, "finished" at its last cell's cut or "not
//! sent", and the owner frees the lane on that verdict
//! ([`NoiseQueues::settled`]). Every stem the session did not send waits
//! in the zone under its embargo (`Relay::wait_stem`), this node's own and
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
//! **A message finishes on the session it started on.** A window the
//! session has not handed back leaves the message where it was, and the
//! next tick offers the message again. A message leaves its lane unsent
//! only when its session is gone ([`NoiseQueues::closed`]), or when the
//! grace ran out: the lane then gives it up ([`CarrierLink::give_up`]),
//! after that tick's window, and the session's verdict says whether its
//! last cell was cut first. A binding whose session is gone has nothing to
//! finish, so the channel takes the slot's peer at once.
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
/// Opaque on purpose: the lane stores it and is freed by it, and only the
/// caller knows what it means. It is not a transaction hash, so the lane
/// has nothing to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CarrierToken(pub u64);

/// A window the session did not take: its window is not back yet. Nothing
/// moved, and the tick is spent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unsent;

/// The sessions and the waiting stems, as a lane reaches them: one window
/// at a time, and one message when the lane is free.
///
/// The owner's implementation spends the session's window token over the
/// zone's waiting stems. The lanes' own tests implement it over a record.
pub trait CarrierLink {
    /// A message handed to one session for the carrier to send by windows.
    type Flight;

    /// Hand the oldest message waiting for `peer` to `peer`'s session, and
    /// name it. `None` when nothing waits for `peer` or the session does not
    /// take it now; nothing was sent, and what waited still waits.
    fn open(&mut self, peer: ConnectionId) -> Option<(Self::Flight, CarrierToken)>;

    /// Spend `peer`'s window on the flight's next cells. A flight whose last
    /// cell is cut gets dummies.
    ///
    /// # Errors
    /// [`Unsent`]: the session's window is not back.
    fn send_next(&mut self, peer: ConnectionId, flight: &Self::Flight) -> Result<(), Unsent>;

    /// Spend `peer`'s window on one window that carries nothing.
    ///
    /// # Errors
    /// [`Unsent`].
    fn send_dummy(&mut self, peer: ConnectionId) -> Result<(), Unsent>;

    /// Give the flight up. Its session answers with the verdict: "not sent",
    /// or "finished" when its last cell was cut first.
    fn give_up(&mut self, flight: Self::Flight);
}

/// One channel: a lane.
#[derive(Debug)]
struct Lane<F> {
    /// The message on `bound`'s session, and its owner's handle for it,
    /// until the session's verdict frees the lane. The lane holds no other
    /// message.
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
    fn window<L>(&mut self, peer: ConnectionId, may_start: bool, link: &mut L)
    where
        L: CarrierLink<Flight = F>,
    {
        if self.flight.is_none() && may_start {
            self.flight = link.open(peer);
        }
        // A window not taken is a window not sent. The tick is spent either
        // way, and the same message is offered at the next.
        let _unsent = match self.flight.as_ref() {
            Some((flight, _)) => link.send_next(peer, flight),
            None => link.send_dummy(peer),
        };
    }

    /// The grace is over: the channel has no peer. A flight still held is
    /// given up on its session, after the window that tick sent.
    fn release<L>(&mut self, link: &mut L)
    where
        L: CarrierLink<Flight = F>,
    {
        if let Some((flight, _)) = self.flight.take() {
            link.give_up(flight);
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
}

impl<F> NoiseQueues<F> {
    /// `channels` lanes, none bound.
    #[must_use]
    pub fn new(channels: usize) -> Self {
        Self {
            channels: (0..channels).map(|_| Lane::default()).collect(),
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
            queue.window(peer, starts, link);
            match queue.grace {
                None => {}
                Some(left) if left > 1 => queue.grace = Some(left - 1),
                // That was the grace's last window: the peer gets no more.
                Some(_) => queue.release(link),
            }
        }
    }

    /// `peer`'s session is gone. A channel bound to it has no peer: a
    /// flight there ends with its session, whose end the owner hears, and
    /// no grace runs for a session that is not there.
    pub fn closed(&mut self, peer: ConnectionId) {
        for queue in &mut self.channels {
            if queue.bound == Some(peer) {
                queue.flight = None;
                queue.bound = None;
                queue.grace = None;
            }
        }
    }

    /// The session gave its verdict on the message `token` names: the lane
    /// that holds it is free. `false` when no lane holds it: it was given
    /// up at a grace's end, or its session closed.
    ///
    /// # CV-4: this is an input to the lanes, not to the scheduler
    ///
    /// A freed lane takes its next message at its next scheduled tick.
    /// Nothing here is readable by the schedule.
    pub fn settled(&mut self, token: CarrierToken) -> bool {
        for queue in &mut self.channels {
            if queue
                .flight
                .as_ref()
                .is_some_and(|(_, held)| *held == token)
            {
                queue.flight = None;
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests;
