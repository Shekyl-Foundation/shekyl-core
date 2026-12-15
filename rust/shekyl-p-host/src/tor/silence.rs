// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The persona's own check on silence (Rick, 2026-12-12;
//! `TOR_PERSONA_HOST_ROUND.md` §5).
//!
//! Tor's statement that it cannot reach its network takes the reachability
//! row out of `confirmed`, and Tor does not always make it. On the floor
//! device the same outage got it at 61 s and at 991 s, and twice not at all
//! (1,801 s and 7,200 s). Nothing else would check: the instance checks
//! after Tor's own upload rounds, and with no network Tor completes none.
//!
//! So while the row reads `confirmed`, the host asks its instance for a
//! check ([`HostInput::CheckWanted`]) when nothing has come in through the
//! onion for [`CHECK_SPACING`]. What comes in is anything the serving
//! endpoint reads a head of: the instance's own probe, or any request. An
//! arrival restarts the wait and does nothing else. It mints no
//! confirmation and moves no verdict: only the instance's check does. The
//! manager is unchanged. The want is the one the daemon's node layer
//! sends, and the check it starts is the one a round schedules, under the
//! same gates and the same spacing. It still never reads a single circuit's
//! failure (`TSR-Q14`).
//!
//! The wait runs on the process clock's awake ticks. After a sleep, the
//! instance's own wake check runs first (`Said::Resumed`).

use std::sync::Arc;
use std::time::Duration;

use shekyl_draw_rng::RelayRng;
use shekyl_timing_engine::{Clock, MonotonicClock, OwnerHandle};
use shekyl_tor_control_client::supervisor::{CHECK_SPACING, MISSED_CHECK_LONGEST};
use shekyl_tor_supervisor::{DeadlinePost, HostInput, InstancePoster, Timer};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::said::{LineKind, LineLevel, PersonaLine, PersonaLines};
use super::verdict::{OnionReading, Verdicts};
use super::OsDraws;

/// How long after the link dies the row leaves `confirmed`, at the latest,
/// while Tor says nothing: 1,350 s. Nothing comes in through the onion
/// after the link dies, so the last arrival is at or before it. The wait
/// asks [`CHECK_SPACING`] after that arrival, and the check it starts
/// reaches its `Impaired` verdict within [`MISSED_CHECK_LONGEST`].
///
/// The spacing never holds the ask back. A check begun inside the spacing
/// before the ask either brought its probe back, which is an arrival and
/// moved the ask later, or is missing on the dead link and reaches its own
/// verdict sooner. It is not a hard bound: [`MISSED_CHECK_LONGEST`] is not
/// one. When Tor does say its network is down, the row leaves `confirmed`
/// on that statement, sooner.
pub const LEAVES_CONFIRMED_WITHIN: Duration = CHECK_SPACING.saturating_add(MISSED_CHECK_LONGEST);

/// [`CHECK_SPACING`] in ticks. Fifteen minutes fits a tick many times
/// over; a spacing that did not would wait forever, never sooner.
fn spacing_ns() -> u64 {
    u64::try_from(CHECK_SPACING.as_nanos()).unwrap_or(u64::MAX)
}

/// The wait for silence, on the process clock's awake ticks.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Silence {
    /// The last arrival, or the wait's start.
    heard_at: u64,
    /// When the wait last came due.
    due_at: Option<u64>,
}

impl Silence {
    /// The wait, begun at `now`.
    pub(crate) const fn new(now: u64) -> Self {
        Self {
            heard_at: now,
            due_at: None,
        }
    }

    /// Something came in through the onion at `at`. A late report of an
    /// earlier arrival does not move the wait back.
    pub(crate) fn heard(&mut self, at: u64) {
        self.heard_at = self.heard_at.max(at);
    }

    /// When the wait is next due: the spacing after the last arrival, or
    /// after it last came due, whichever is later.
    pub(crate) fn due(&self) -> u64 {
        self.heard_at
            .max(self.due_at.unwrap_or(0))
            .saturating_add(spacing_ns())
    }

    /// The wait's deadline was reached at `now`. Before [`Self::due`] it is
    /// nothing. At or after it, the wait begins again from `now`, and while
    /// the row reads `confirmed` a check is wanted after the last arrival:
    /// that instant is returned.
    pub(crate) fn on_due(&mut self, now: u64, confirmed: bool) -> Option<u64> {
        if now < self.due() {
            return None;
        }
        self.due_at = Some(now);
        confirmed.then_some(self.heard_at)
    }

    /// The timer fired at `now`: the latest arrival on `heard` is heard
    /// first, then the deadline is judged as [`Self::on_due`] judges it.
    /// When an arrival and the deadline are both ready, the wait's `select!`
    /// may take the deadline's arm before the arrival's; an arrival sent
    /// before the deadline fired must still restart the wait, so the
    /// deadline is never judged without it. An arrival sent after this read
    /// came after a whole spacing of silence, and the check is owed.
    pub(crate) fn on_fire(
        &mut self,
        heard: &mut watch::Receiver<u64>,
        now: u64,
        confirmed: bool,
    ) -> Option<u64> {
        self.heard(*heard.borrow_and_update());
        self.on_due(now, confirmed)
    }
}

/// Where the endpoint's arrivals are told: the latest arrival's tick.
#[derive(Clone)]
pub(crate) struct Heard(Arc<watch::Sender<u64>>);

impl Heard {
    pub(crate) fn new() -> (Self, watch::Receiver<u64>) {
        let (sender, receiver) = watch::channel(0);
        (Self(Arc::new(sender)), receiver)
    }

    /// Something came in through the onion at `at`.
    pub(crate) fn at(&self, at: u64) {
        self.0.send_if_modified(|latest| {
            let later = at > *latest;
            if later {
                *latest = at;
            }
            later
        });
    }
}

/// Where the timer posts the wait's deadline: its generation.
#[derive(Clone)]
struct DuePost(Arc<watch::Sender<u64>>);

impl DeadlinePost for DuePost {
    fn deadline(&self, generation: u64) {
        self.0.send_replace(generation);
    }
}

/// The running wait. Dropping it ends the wait.
pub(crate) struct SilenceWatch {
    task: JoinHandle<()>,
}

impl Drop for SilenceWatch {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// What the wait reads and where it asks.
pub(crate) struct SilenceTo {
    pub(crate) verdicts: Arc<Verdicts>,
    pub(crate) instance: InstancePoster,
    pub(crate) lines: Arc<dyn PersonaLines>,
}

impl SilenceWatch {
    /// Start the wait on `owner`, hearing arrivals on `heard`.
    pub(crate) fn start(
        owner: OwnerHandle<MonotonicClock>,
        heard: watch::Receiver<u64>,
        to: SilenceTo,
    ) -> Self {
        let clock = owner.clock().clone();
        let (due_sender, due) = watch::channel(0);
        let timer = Timer::start(owner, DuePost(Arc::new(due_sender)));
        let task = tokio::spawn(run(clock, timer, heard, due, to));
        Self { task }
    }
}

/// Wait for silence, and ask for a check each time it comes due while the
/// row reads `confirmed`. Ends when the endpoint's arrivals or the timer
/// end.
async fn run(
    clock: MonotonicClock,
    mut timer: Timer,
    mut heard: watch::Receiver<u64>,
    mut due: watch::Receiver<u64>,
    to: SilenceTo,
) {
    let mut silence = Silence::new(clock.now().get());
    let mut draws = OsDraws;
    loop {
        let wanted = timer.want(Some(silence.due()));
        tokio::select! {
            moved = heard.changed() => {
                if moved.is_err() {
                    return;
                }
                silence.heard(*heard.borrow_and_update());
            }
            fired = due.changed() => {
                if fired.is_err() {
                    return;
                }
                let generation = *due.borrow_and_update();
                if wanted.is_none_or(|wanted| wanted.generation != generation) {
                    continue;
                }
                timer.spent();
                let confirmed = to.verdicts.read() == OnionReading::Confirmed;
                if let Some(after) = silence.on_fire(&mut heard, clock.now().get(), confirmed) {
                    to.lines.line(PersonaLine {
                        kind: LineKind::SilenceCheckAsked,
                        level: LineLevel::Info,
                    });
                    to.instance.ask(HostInput::CheckWanted {
                        after,
                        draw: draws.next_u64(),
                    });
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "silence_tests.rs"]
mod tests;
