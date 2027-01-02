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

    /// Whether it runs: `false` between a pause and the resume.
    pub(crate) const fn runs(&self) -> bool {
        self.since.is_some()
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

/// The bytes a second the slowest link an honest peer is on carries,
/// over the managed Tor (`WSZ-5`, amended 2026-12-22).
///
/// **Confirmed** at 8 KiB/s on one reading of the "after" run (`WSZ-8`
/// step 6; `BA-T58`; Rick, 2027-01-02): sustained per-session throughput,
/// from the cell walker's record. The lowest run read 14,191 B/s, on
/// healthy links between two hosts; `BA-T52` still tests slow links. The
/// acceptance condition is
/// Rick's, 2026-12-06: an honest Tor peer passes. It is the link's rate, not one
/// message's: open messages take byte-fair turns (`WSZ-7`), so each of the
/// N a link can carry at once gets this divided by N.
pub const LINK_FLOOR_RATE: u64 = 8 * 1024;

/// What a message's deadlines add to its bytes at its share of
/// [`LINK_FLOOR_RATE`]: the link's round trips and stalls, which its
/// length does not count.
///
/// **PROVISIONAL**, until `BA-T52`. Over the managed Tor the slowest body
/// response of CS-Q11's run (2026-11-03, 122 responses) took 8.2 s from
/// request to arrival; this is about four times that.
pub const DEADLINE_ALLOWANCE: Duration = Duration::from_secs(30);

/// How long `bytes` take at a `turns`-th of [`LINK_FLOOR_RATE`], to the
/// nanosecond and rounded up, and [`DEADLINE_ALLOWANCE`].
#[allow(clippy::cast_possible_truncation)] // Each guarded by the line above it.
const fn at_floor(bytes: u64, turns: usize) -> Duration {
    const NANOS: u128 = 1_000_000_000;
    // `u32::MAX` bytes, times any `usize` turns, times 10⁹, fits `u128`.
    let nanos = (bytes as u128 * turns as u128 * NANOS).div_ceil(LINK_FLOOR_RATE as u128);
    let secs = nanos / NANOS;
    let secs = if secs > u64::MAX as u128 {
        u64::MAX
    } else {
        secs as u64
    };
    // Under 10⁹, so it fits `u32`.
    let sub = (nanos % NANOS) as u32;
    Duration::new(secs, sub).saturating_add(DEADLINE_ALLOWANCE)
}

/// How long a message of `declared` bytes has from its admission to its
/// last cell, on a link that may carry `turns` messages at once (N = K + R,
/// `WSZ-5`, amended 2026-12-22): its length at a `turns`-th of
/// [`LINK_FLOOR_RATE`], and [`DEADLINE_ALLOWANCE`].
#[must_use]
pub const fn total_deadline(declared: Declared, turns: usize) -> Duration {
    at_floor(declared.get() as u64, turns)
}

/// How long after its first cell a message's second must arrive, on a link
/// that may carry `turns` messages at once: one largest cell from each of
/// them at [`LINK_FLOOR_RATE`], and [`DEADLINE_ALLOWANCE`]. Every other
/// open message may send its turn first.
#[must_use]
pub const fn second_cell_deadline(turns: usize) -> Duration {
    at_floor(MAX_CELL_LEN as u64, turns)
}
