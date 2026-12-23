// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The quiet line (`TOR_SUPERVISOR.md` §4.2; `DIALER_OUTAGE_EVIDENCE.md`
//! §6, as ruled 2026-11-15): display only, never a cause, never a respawn
//! (`TSR-Q14`).
//!
//! The line stands only when the manager's own onion-path reading is
//! impaired, peers are known, and a Tor dial launched since it became so
//! failed. In a long outage the manager's check fails again and again: the
//! line dates from the first of them, so its time is the outage's. What the line needs from the dialer, whether peers are known
//! and when a failed dial was launched, is the Tor connector's copy of the
//! dialer's per-connector tally. The line is a neutral fact with no fix:
//! not "this machine cannot reach the Tor network", which Tor alone may
//! say, and which it says through its own cause.

use shekyl_tor_control_client::supervisor::{OnionPath, PathReading};
use shekyl_warning::{Edge, Warning, WithAnEvent};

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

/// Impaired readings with no working one between them.
#[derive(Clone, Copy, Debug)]
struct ImpairedRun {
    /// The first of them, which dates the line.
    first: u64,
    /// The latest of them.
    latest: u64,
}

/// The node layer's reading of the tally.
#[derive(Debug)]
pub(super) struct Dials {
    last: DialTally,
    /// When this Tor reached Running, or the node woke from a sleep.
    running_at: u64,
    /// The impaired readings learned since `running_at`, when the latest
    /// reading is one.
    impaired: Option<ImpairedRun>,
    /// The line, as the last evaluation weighed it. It ends with an event:
    /// a working reading, a census with no peer, or a restart. Each is
    /// something the node layer handles and evaluates after.
    line: Warning<TorQuiet, WithAnEvent>,
}

impl Dials {
    pub(super) fn new(now: u64) -> Self {
        Self {
            last: DialTally::default(),
            running_at: now,
            impaired: None,
            line: Warning::new(),
        }
    }

    /// Fold an onion-path reading, whether Tor runs or not. An impaired one
    /// opens a run or extends the open one; a working one ends it. One
    /// from before [`Self::restart`] opens nothing.
    pub(super) fn read(&mut self, reading: PathReading) {
        self.impaired = match reading.path {
            OnionPath::Impaired if reading.at >= self.running_at => Some(ImpairedRun {
                first: self.impaired.map_or(reading.at, |run| run.first),
                latest: reading.at,
            }),
            OnionPath::Impaired | OnionPath::Working => None,
        };
    }

    /// Fold a tally. The cell keeps only the latest one; its failure is
    /// read by its launch, never by when the tally arrived.
    pub(super) fn fold(&mut self, tally: DialTally) {
        self.last = tally;
    }

    /// A Tor reached Running, or the node woke, at `at`. A reading or a
    /// failure from before `at` does not stand the line. An `at` that is not
    /// later than the stretch already open does nothing, and neither does
    /// one that arrives after the line has stood on readings all at or after
    /// it: that line belongs to the stretch this wake would open. A run of
    /// impaired readings that began before `at` and goes on after it is
    /// dated from its latest.
    pub(super) fn restart(&mut self, at: u64) {
        if at <= self.running_at {
            return;
        }
        if self.line_since().is_some_and(|since| since >= at) {
            return;
        }
        self.running_at = at;
        self.impaired = self
            .impaired
            .filter(|run| run.latest >= at)
            .map(|run| ImpairedRun {
                first: if run.first >= at {
                    run.first
                } else {
                    run.latest
                },
                latest: run.latest,
            });
        // A restart is said by its own line: the start's posture, or the
        // wake's. The quiet line ends with it unsaid.
        let _said_by_the_restart: Option<Edge> = self.line.weigh(None);
    }

    /// The first impaired reading's instant, while the line stands.
    fn line_since(&self) -> Option<u64> {
        self.line
            .standing()
            .map(|TorQuiet::Unreached { since }| *since)
    }

    /// Re-read the line.
    ///
    /// It stands as [`TorQuiet::Unreached`] when the latest reading is
    /// impaired and learned since [`Self::restart`], the census holds peers,
    /// and a Tor dial launched at or after the later of the run's first
    /// impaired reading and the census's run failed
    /// (`DIALER_OUTAGE_EVIDENCE.md` §6.1: only failures are filtered by
    /// launch). The line carries that first reading's instant, so another
    /// failed check neither takes it down nor starts its time again.
    ///
    /// Returns the edge, when the line has just begun or ended.
    #[must_use = "the quiet line is said when it begins and when it ends"]
    pub(super) fn evaluate(&mut self) -> Option<Edge> {
        let line = self.impaired.and_then(|run| match self.last.census {
            TorCensus::Held { since, .. } => {
                let from = run.first.max(since);
                self.last
                    .failed_attempt_began
                    .is_some_and(|began| began >= from)
                    .then_some(TorQuiet::Unreached { since: run.first })
            }
            TorCensus::Pending | TorCensus::Empty => None,
        });
        self.line.weigh(line)
    }

    /// The line, while it stands.
    pub(super) fn line(&self) -> Option<TorQuiet> {
        self.line.standing().copied()
    }
}
