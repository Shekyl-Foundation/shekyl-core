// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What this instance reports to a host that keeps facts beside it
//! (`TOR_SUPERVISOR_LIFT_ROUND.md` §3.3). The daemon's node layer holds the
//! onion-path reading and the quiet line, and gates both on this Tor: a
//! check's verdict, Tor saying it cannot reach its network, a restart, the
//! live check. Those happen at this instance's folds, so the instance says
//! them as they happen, as messages; the node layer never reads its state,
//! and it never reads the node layer's.

use super::onion_path::{OnionPath, PathReading};
use super::{Action, Core, Phase};
use crate::supervisor::posture::Cause;

/// The instance as a report finds it: what the node layer gates its reading
/// and quiet line on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RunState {
    /// Tor is Running.
    pub running: bool,
    /// A cause is named.
    pub cause_named: bool,
    /// Tor says it cannot reach its network, or that no directory answers,
    /// while it runs.
    pub unreachable: bool,
}

/// One report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Report {
    /// A check ended with a fact about the onion path (§4.5a): the probe
    /// came back and the directory check passed, or the two-miss verdict.
    /// `tor` is this instance as the verdict found it.
    Checked {
        /// The fact, learned now.
        reading: PathReading,
        /// This instance at the verdict.
        tor: RunState,
    },
    /// The live check fired while Tor runs: a quiet line gated on a restart
    /// is read again.
    Alive(RunState),
    /// This Tor reached Running, or the node woke from a sleep, at `at`: a
    /// reading or a failure from before it does not stand the quiet line.
    Restarted {
        /// The instant, on this core's clock.
        at: u64,
    },
    /// A fold ended and this instance stands as `tor`. `input` is an input's
    /// fold; otherwise a deadline's. After an input, Tor's own statement
    /// that it cannot reach its network is an impaired reading, however it
    /// arrived (an event or a sample).
    Settled {
        /// This instance now.
        tor: RunState,
        /// An input's fold, not a deadline's.
        input: bool,
    },
}

impl Core {
    /// This instance now, as a report carries it.
    pub(super) fn run_state(&self) -> RunState {
        RunState {
            running: matches!(self.phase, Phase::Running { .. }),
            cause_named: self.cause != Cause::None,
            unreachable: self.tor_says_unreachable(),
        }
    }

    /// A check's verdict: the want it answers retires here, and the host is
    /// told.
    pub(super) fn checked(&mut self, path: OnionPath, now: u64) -> Action {
        self.answered(now);
        Action::Report(Report::Checked {
            reading: PathReading { path, at: now },
            tor: self.run_state(),
        })
    }

    /// The fold's closing report.
    pub(super) fn settled(&self, input: bool) -> Action {
        Action::Report(Report::Settled {
            tor: self.run_state(),
            input,
        })
    }
}
