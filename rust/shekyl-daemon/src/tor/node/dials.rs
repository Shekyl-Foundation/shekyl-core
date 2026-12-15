// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The quiet line (`TOR_SUPERVISOR.md` §4.2; `DIALER_OUTAGE_EVIDENCE.md`
//! §6, as ruled 2026-11-15): display only, never a cause, never a respawn
//! (`TSR-Q14`).
//!
//! The line stands only when the manager's own onion-path reading is
//! impaired, peers are known, and a Tor dial launched since that reading
//! failed. What the line needs from the dialer, whether peers are known
//! and when a failed dial was launched, is the Tor connector's copy of the
//! dialer's per-connector tally. The line is a neutral fact with no fix:
//! not "this machine cannot reach the Tor network", which Tor alone may
//! say, and which it says through its own cause.

use shekyl_tor_control_client::supervisor::{OnionPath, PathReading};

use super::facts::TorQuiet;

/// The Tor connector's census, on the node layer's clock
/// (`DIALER_OUTAGE_EVIDENCE.md` §6). The dialer's census mapped at the
/// daemon: `since` is nanoseconds on the process clock.
///
/// [`Self::Pending`] is no census yet. [`Self::Empty`] holds no address.
/// [`Self::Held`] is a non-empty run opened at `since`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TorCensus {
    /// No wake has censused the Tor connector.
    #[default]
    Pending,
    /// The latest census holds no Tor address.
    Empty,
    /// The latest census holds `seats` Tor addresses. `since` opened this
    /// non-empty run, in nanoseconds on the process clock.
    Held { seats: u32, since: u64 },
}

/// The Tor connector's copy of the dialer's tally. The node layer never
/// sees an address or a reply code.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DialTally {
    /// The latest launch among Tor dials that ended without a stream, in
    /// nanoseconds on the process clock the node layer runs on
    /// (`attempt_began`, `DIALER_OUTAGE_EVIDENCE.md` §6.1). `None` until
    /// the first.
    pub failed_attempt_began: Option<u64>,
    /// The Tor connector's latest census. [`TorCensus::Pending`] until the
    /// first.
    pub census: TorCensus,
}

/// The node layer's reading of the tally.
#[derive(Debug)]
pub(super) struct Dials {
    last: DialTally,
    /// When this Tor reached Running, or the node woke from a sleep.
    running_at: u64,
    /// The line at the last evaluation, when it stands.
    line: Option<TorQuiet>,
}

impl Dials {
    pub(super) fn new(now: u64) -> Self {
        Self {
            last: DialTally::default(),
            running_at: now,
            line: None,
        }
    }

    /// Fold a tally. The cell keeps only the latest one; its failure is
    /// read by its launch, never by when the tally arrived.
    pub(super) fn fold(&mut self, tally: DialTally) {
        self.last = tally;
    }

    /// A Tor reached Running, or the node woke, at `at`. A reading or a
    /// failure from before `at` does not stand the line. An `at` that is not
    /// later than the stretch already open does nothing, and neither does
    /// one that arrives after the line has stood on a reading at or after
    /// it: that line belongs to the stretch this wake would open.
    pub(super) fn restart(&mut self, at: u64) {
        if at <= self.running_at {
            return;
        }
        if self.line_since().is_some_and(|since| since >= at) {
            return;
        }
        self.running_at = at;
        self.line = None;
    }

    /// The reading's instant, while the line stands.
    fn line_since(&self) -> Option<u64> {
        self.line.map(|TorQuiet::Unreached { since }| since)
    }

    /// Re-read the line against the node layer's `path` reading.
    ///
    /// It stands as [`TorQuiet::Unreached`] when the reading is impaired and
    /// learned since [`Self::restart`], the census holds peers, and a Tor
    /// dial launched at or after the later of the reading and the census's
    /// run failed (`DIALER_OUTAGE_EVIDENCE.md` §6.1: only failures are
    /// filtered by launch). The line carries the reading's instant.
    ///
    /// Returns `true` when the line has just begun.
    pub(super) fn evaluate(&mut self, path: Option<PathReading>) -> bool {
        let line = path
            .filter(|reading| reading.path == OnionPath::Impaired && reading.at >= self.running_at)
            .and_then(|reading| match self.last.census {
                TorCensus::Held { since, .. } => {
                    let from = reading.at.max(since);
                    self.last
                        .failed_attempt_began
                        .is_some_and(|began| began >= from)
                        .then_some(TorQuiet::Unreached { since: reading.at })
                }
                TorCensus::Pending | TorCensus::Empty => None,
            });
        let began = line.is_some() && self.line.is_none();
        self.line = line;
        began
    }

    /// The line, while it stands.
    pub(super) fn line(&self) -> Option<TorQuiet> {
        self.line
    }
}
