// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What this instance tells a host that keeps facts beside it
//! (`TOR_SUPERVISOR_LIFT_ROUND.md` §3.3). The daemon's node layer holds the
//! onion-path reading and the quiet line, and gates both on this Tor: a
//! check's verdict, Tor saying it cannot reach its network, a new Tor, a
//! wake, the live check. Those happen at this instance's folds, so the
//! instance says them as they happen. They are reports, not driver actions:
//! the driver posts them and does no Tor work for one. The node layer never
//! reads this instance's state, and this instance never reads the node
//! layer's.

use super::onion_path::{OnionPath, PathReading};
use super::{Core, Produced};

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

/// One report. A fold emits these beside its actions, in the order the fold
/// produced them. [`Report::Standing`] is the gate state, and only when it
/// changed. [`Report::Unreachable`] is an input fold that ended with Tor
/// saying it cannot reach its network: the node layer reads that as an
/// impaired reading. A deadline does not emit it. Repeating the whole state
/// after every fold would publish a new reading on every tick, because the
/// reading's instant is the fold's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Report {
    /// A check ended with a fact about the onion path (§4.5a): the probe
    /// came back and the directory check passed, or the two-miss verdict.
    /// `tor` is this instance as the verdict found it, which can be earlier
    /// than the fold's close.
    Checked {
        /// The fact, learned now.
        reading: PathReading,
        /// This instance at the verdict.
        tor: RunState,
    },
    /// The live check fired while Tor runs. `tor` is this instance then.
    /// The quiet line gated on a restart is read again.
    Alive(RunState),
    /// This Tor reached Running at `at`. A reading or a dial failure from
    /// before it does not stand the quiet line. The host hears this before
    /// the route is published.
    Running {
        /// The instant, on this core's clock.
        at: u64,
    },
    /// The machine woke at `at`. The node layer's actor also watches for a
    /// sleep, and folds that wake before the dial results of the pass. This
    /// report is the same fact for a composition with no actor, and for a
    /// wake that actor's own deadline did not call late: the two loops arm
    /// different deadlines, so one can see a sleep the other does not.
    Woke {
        /// The instant, on this core's clock.
        at: u64,
    },
    /// The gate state changed, and no earlier report in this fold already
    /// carried the new one.
    Standing(RunState),
    /// An input's fold ended with Tor saying it cannot reach its network.
    /// The node layer turns that into an impaired reading when its latest
    /// reading is not already impaired.
    Unreachable,
}

impl Core {
    /// This instance now, as a report carries it.
    pub(super) fn run_state(&self) -> RunState {
        RunState {
            running: matches!(self.phase, super::Phase::Running { .. }),
            cause_named: self.cause != super::Cause::None,
            unreachable: self.tor_says_unreachable(),
        }
    }

    /// A check's verdict: the want it answers retires here, and the host is
    /// told. The gate state this carries is the one last told.
    pub(super) fn checked(&mut self, path: OnionPath, now: u64) -> Report {
        self.answered(now);
        let tor = self.run_state();
        self.told = tor;
        Report::Checked {
            reading: PathReading { path, at: now },
            tor,
        }
    }

    /// The fold's close, after its own reports. A gate state nobody in this
    /// fold has told yet is [`Report::Standing`]. An input fold that ends
    /// unreachable also says [`Report::Unreachable`], so a reading published
    /// since the last such fold is impaired again. A deadline does not: the
    /// same pulse on a tick would move the reading's instant every time.
    pub(super) fn close(&mut self, input: bool, items: &mut Vec<Produced>) {
        let state = self.run_state();
        if state != self.told {
            items.push(Produced::Report(Report::Standing(state)));
            self.told = state;
        }
        if input && state.unreachable {
            items.push(Produced::Report(Report::Unreachable));
        }
    }
}
