// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The clock a message's deadlines are read on (`WSZ-5`;
//! `LINK_LAYER_LAYOUT.md` §5, "Clocks").
//!
//! It runs only while this node is reading the session. While an owner
//! holds the session's permit the peer's bytes wait unread, and that time
//! is this node's, not the peer's. So a deadline is a [`RunningTime`]: how
//! long the clock will have run when it passes. A pause moves no deadline
//! and needs no list of them.
//!
//! Nothing here reads the time. The caller passes `now`, the time since any
//! fixed origin of its own, which must not go back.

use std::time::Duration;

use crate::cell::MAX_CELL_LEN;
use crate::message::Declared;

/// How long a session's clock has run, its pauses left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RunningTime(Duration);

impl RunningTime {
    /// This time and `more` after it.
    #[must_use]
    pub const fn after(self, more: Duration) -> Self {
        Self(self.0.saturating_add(more))
    }

    /// The first running time at which a deadline at this time has passed.
    /// A deadline is met at its own instant, so it is missed one nanosecond
    /// after: the instant a caller wakes to expire it, and the instant from
    /// which [`Self::passed`] holds, so the two cannot disagree.
    #[must_use]
    pub(crate) const fn missed(self) -> Self {
        self.after(Duration::from_nanos(1))
    }

    /// Whether a deadline at this time has passed once the clock has run
    /// `ran`.
    #[must_use]
    pub(crate) fn passed(self, ran: Self) -> bool {
        ran >= self.missed()
    }
}

/// A session's clock.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Clock {
    /// What had run when it was last paused, or resumed.
    ran: Duration,
    /// When it last started running, or `None` while it is paused.
    since: Option<Duration>,
}

impl Clock {
    /// A clock that starts running at `now`.
    pub(crate) const fn start(now: Duration) -> Self {
        Self {
            ran: Duration::ZERO,
            since: Some(now),
        }
    }

    /// How long it has run at `now`.
    pub(crate) const fn at(&self, now: Duration) -> RunningTime {
        RunningTime(match self.since {
            Some(since) => self.ran.saturating_add(now.saturating_sub(since)),
            None => self.ran,
        })
    }

    /// Stop it at `now`. A paused clock stays as it is.
    pub(crate) const fn pause(&mut self, now: Duration) {
        self.ran = self.at(now).0;
        self.since = None;
    }

    /// Run it from `now`. A running clock stays as it is.
    pub(crate) const fn resume(&mut self, now: Duration) {
        if self.since.is_none() {
            self.since = Some(now);
        }
    }

    /// When, on the caller's clock, `deadline` has passed if nothing pauses
    /// this one: the first instant it is [`RunningTime::missed`], so a
    /// caller that wakes then and expires the session closes it. `None`
    /// while it is paused.
    pub(crate) const fn when(&self, deadline: RunningTime) -> Option<Duration> {
        match self.since {
            Some(since) => Some(since.saturating_add(deadline.missed().0.saturating_sub(self.ran))),
            None => None,
        }
    }
}

/// The bytes a second a message's total deadline allows for.
///
/// **PROVISIONAL**, a placeholder at chain sync's deadline rate
/// (`shekyl_levin::SYNC_RATE_FLOOR`, held equal there) until the platform
/// tests on the built layer set it (`WSZ-8` step 5; `BA-T52`). The
/// acceptance condition is Rick's, 2026-12-06: an honest Tor peer passes.
///
/// Chain sync's rate was read on whole responses, each alone on its stream.
/// Here open messages take turns, one cell each (`WSZ-7`), so a message
/// gets the link's rate divided by how many are open. What the platform
/// tests must read is that figure.
pub const MESSAGE_FLOOR_RATE: u64 = 8 * 1024;

/// What a message's total deadline adds to its declared length at
/// [`MESSAGE_FLOOR_RATE`]: the link's round trips and stalls, which its
/// length does not count.
///
/// **PROVISIONAL**, until `BA-T52`. Over the managed Tor the slowest body
/// response of CS-Q11's run (2026-11-03, 122 responses) took 8.2 s from
/// request to arrival; this is about four times that.
pub const DEADLINE_ALLOWANCE: Duration = Duration::from_secs(30);

/// How long after its first cell a message's second must arrive.
///
/// **PROVISIONAL**, until `BA-T52`. A cell of 65,535 bytes takes 8 s at
/// [`MESSAGE_FLOOR_RATE`], and every other open message may send one first.
/// This is room for eleven such cells and the allowance.
pub const SECOND_CELL_DEADLINE: Duration = Duration::from_secs(120);

// The second-cell deadline leaves an honest peer at least its own cell and
// the allowance.
const _: () = assert!(
    SECOND_CELL_DEADLINE.as_secs()
        >= DEADLINE_ALLOWANCE.as_secs() + (MAX_CELL_LEN as u64).div_ceil(MESSAGE_FLOOR_RATE)
);

/// How long a message of `declared` bytes has from its admission to its
/// last cell: its length at [`MESSAGE_FLOOR_RATE`], to the nanosecond and
/// rounded up, and [`DEADLINE_ALLOWANCE`].
#[must_use]
pub const fn total_deadline(declared: Declared) -> Duration {
    const NANOS: u64 = 1_000_000_000;
    // `u32::MAX` bytes times 10⁹ fits `u64`.
    let nanos = (declared.get() as u64 * NANOS).div_ceil(MESSAGE_FLOOR_RATE);
    Duration::from_nanos(nanos).saturating_add(DEADLINE_ALLOWANCE)
}
