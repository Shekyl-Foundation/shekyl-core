// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Windows count awake time on every platform (`TOR_SUPERVISOR.md` §5,
//! "Resumed from suspend"; Rick, 2026-10-30).
//!
//! Rust's `Instant` stops during a sleep on Linux and macOS and counts
//! through it on Windows (`TSR-M8`). On Windows every window armed before a
//! sleep had silently included it at wake, and two misfired: a stall window
//! held across the sleep was already past its bound, and a probe in flight
//! had missed its own.
//!
//! The core does not decide that the machine slept. The driver says so,
//! with [`Input::Resumed`](crate::supervisor::Input::Resumed), when across the one wait its loop makes the
//! machine's sleep total moved more than [`crate::control::RESUMED_AFTER`],
//! or the wait returned that much past the deadline it was armed with
//! ([`crate::control::resume_lateness`]), whatever woke it (at a wake a
//! dial result can be ready with the late timer). The process clock leaves
//! a sleep out, so the first is what shows a suspend, and the second a
//! stalled process. Nothing else on
//! the loop waits: a request to Tor runs off it (Rick, 2026-11-10). It folds
//! that input before what the wait returned, so that is judged on windows
//! that start at the wake.
//!
//! On a resume every window starts again from the wake: the bootstrap's
//! stall window and the stranded check's byte mark, the probe's bound, an
//! open round's waits, and the reply bound of the request in flight. The
//! host hears [`super::Report::Woke`], so a composition with no actor
//! restarts the node layer's quiet stretch here too. The node layer's actor
//! also sees the sleep itself, and a wake it already folded does not move
//! the stretch again. The sample and liveness
//! cadences re-arm from the wake, so nothing that came due in the sleep
//! fires, and one sample is asked at once: the §5 row's "re-evaluate now".
//! A respawn backoff and a repeated announcement are left as they are: a
//! pin check for an absent Tor and a line that repeats the current state
//! are what the wake should do anyway.
//!
//! Two things the core keeps are not its own waits, and a wake restarts
//! neither (Rick, 2026-12-05): the evidence behind a `Reachable`, and the
//! descriptor's lifetime at the directories. Other clocks age them through
//! the sleep, so each is kept with the machine's sleep total at its moment
//! ([`Marked`]). [`Asleep::elapsed`](shekyl_timing_engine::Asleep::elapsed)
//! is how old that moment is, and [`Asleep::due`](shekyl_timing_engine::Asleep::due)
//! is when a span from it comes due on this clock. The total arrives with
//! [`Core::hear_asleep`], which the driver calls before the pass answers,
//! whenever the total moved. A
//! probe's take is dated where it is taken, off the core: it comes in with
//! the total read at the take
//! ([`Input::ProbeArrived`](crate::supervisor::Input::ProbeArrived)), since
//! the fold can follow a sleep the take was before.
//!
//! Each moment the probe keeps is one of two kinds
//! ([`Core::probe_resumed`]):
//!
//! | Moment | What it stands for | At a wake |
//! | --- | --- | --- |
//! | `Probe::InFlight::bound_at` | this node's own wait for its dial | the whole bound from the wake |
//! | `Probe::Scheduled::at` | this node's own wait before it checks | the wake plus the delay's floor, earlier or later than it stood |
//! | `check_from` | where the check's fetches count their delays from | the wake, when it was earlier |
//! | an open check's fetch times and answer windows | this node's own waits | from the wake (`DirectoryCheck::resumed`) |
//! | a closed check's held fetch (`RetiredFetch::until`) | this node's own wait for an answer it will discard | the whole answer window from the wake ([`Core::holds_resumed`]) |
//! | `recovery_check_at` | the check owed since Tor's network statement ended | the wake plus the delay's floor, when it was earlier |
//! | `RoundTrack::started_at` | this node's wait for Tor's round to end, or to count as stuck | the wake |
//! | `RoundTrack::first`'s moment | this node's wait for the round before its probe | the wake |
//! | `lifetime_from` | the descriptor's lifetime at the directories, which their clocks run | left where it is; the sleep is counted ([`Core::overdue_due`]) |
//!
//! A network return places only its own check, at the floor
//! ([`Core::network_edge`]). It does not restart an in-flight bound, a
//! directory check or a round. Those rows are this node's waits, and a wake
//! is what restarts them.

use std::time::Duration;

use shekyl_timing_engine::Asleep;

use super::{duration_ns, Action, Core, Phase, Produced, Report};

/// A moment on the core's clock, with the machine's sleep total at it.
///
/// The core's clock counts awake time. What another machine's clock ages
/// (the descriptor at the directories, the evidence a reader weighs) has
/// also aged by every sleep since, so its moment is kept with the sleep
/// total it was taken at, and its age adds the sleep between
/// ([`Core::aged`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Marked {
    pub(super) at: u64,
    pub(super) asleep: Asleep,
}

impl Core {
    /// The sleep total last folded. The supervisor's view reads it; the
    /// total is not part of the core's public surface.
    pub(in crate::supervisor) const fn asleep(&self) -> Asleep {
        self.asleep
    }

    /// `now`, marked with the sleep total.
    pub(super) const fn mark(&self, now: u64) -> Marked {
        Marked {
            at: now,
            asleep: self.asleep,
        }
    }

    /// When `mark` is `span` old with the sleep since it counted, as a
    /// moment on the core's clock: the sleep moves it earlier.
    pub(super) const fn aged(&self, mark: Marked, span: u64) -> u64 {
        self.asleep.due(mark.at, mark.asleep, span)
    }

    /// The machine's sleep total, read by the driver beside `now`.
    ///
    /// Stored and nothing else. The total is the pass's other clock, not an
    /// input: folding it would close the fold and step, and the driver would
    /// have to throw that step away to answer a status ask with the total
    /// the rest of the pass then folds. A total that is not past the one
    /// already stored is the same reading.
    pub fn hear_asleep(&mut self, total: Asleep) {
        if total <= self.asleep {
            return;
        }
        self.asleep = total;
    }

    /// The machine slept. Restart the windows from `now`. `late_by` is how
    /// late the waited timer was, and it is said once.
    pub(super) fn resumed(&mut self, now: u64, late_by: Duration) -> Vec<Produced> {
        if self.sample_at.is_some() {
            self.arm_sample(now);
        }
        if self.alive_at.is_some() {
            self.arm_alive(now);
        }
        self.progress.resumed(now);
        self.jump.resumed(now);
        self.probe_resumed(now);
        self.requests.restart(now);
        self.wake_floor_until = Some(now.saturating_add(duration_ns(self.policy.wake_floor)));
        let mut items = vec![
            Produced::Report(Report::Woke { at: now }),
            Produced::Act(Action::Resumed { late_by }),
        ];
        if matches!(
            self.phase,
            Phase::Bootstrapping { .. } | Phase::Running { .. }
        ) {
            items.push(Produced::Act(Action::Sample));
        }
        items
    }
}
