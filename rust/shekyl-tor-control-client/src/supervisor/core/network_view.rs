// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Tor's sampled view of its network (`TOR_SUPERVISOR.md` §4.2).
//!
//! An event overwrites whatever cause is standing. A sample does not: it
//! names a blocked link only while Running, and only when nothing else is
//! named, and it clears only the causes about reaching the network.

use super::super::posture::{Cause, Inbound, InboundCause};
use super::announce::Cadence;
use super::probe::Probe;
use super::{duration_ns, Action, Core};
use crate::control::NetworkView;

impl Core {
    /// Whether a sample asks for the network view. Only while Running:
    /// during a bootstrap no circuit is built yet, and that is not a
    /// statement about the network.
    #[must_use]
    pub fn reads_network(&self) -> bool {
        matches!(self.phase, super::Phase::Running { .. })
    }

    /// Fold one sampled view. Unknown says nothing. A negative answer names
    /// the blocked link when no cause is set. Both affirmative answers clear
    /// the network causes.
    pub(super) fn network_view(&mut self, now: u64, view: NetworkView) -> Vec<Action> {
        if !self.reads_network() {
            return Vec::new();
        }
        if view.reports_blocked() && self.cause == Cause::None {
            return self.external(now, Cause::ExternalBlocked);
        }
        if view.reports_blocked() {
            return Vec::new();
        }
        if view.reports_reachable() {
            return self.external_cleared(now);
        }
        Vec::new()
    }

    /// Name an external cause. The process stays up. The line is built
    /// after the edge, so it carries the cause and the onion it took down.
    pub(super) fn external(&mut self, now: u64, cause: Cause) -> Vec<Action> {
        self.set_cause(cause);
        self.say(now, Cadence::Due)
    }

    /// Tor says it reaches its network. Its judgment governs the causes
    /// about reaching the network (`TSR-Q14`): a blocked link and an
    /// unreachable directory clear. A clock report and the open-file limit
    /// are other kinds, each with its own evidence. The recovery is said at
    /// once.
    pub(super) fn external_cleared(&mut self, now: u64) -> Vec<Action> {
        if !matches!(
            self.cause,
            Cause::ExternalBlocked | Cause::DirectoryUnreachable
        ) {
            return Vec::new();
        }
        self.set_cause(Cause::None);
        self.say(now, Cadence::Now)
    }

    /// Follow Tor's statement about its network onto the onion's facet
    /// (Rick, 2026-12-11). Returns whether the facet changed.
    ///
    /// While Tor runs and says it cannot reach its network, or that no
    /// directory answers, the facet is not `Reachable`: the evidence behind
    /// it is from before Tor was cut off. A facet already down for its own
    /// cause keeps that cause, and one still `Publishing` stays so. No
    /// republish is sent and no probe is added: Tor's report is the only
    /// signal, and its timing is Tor's.
    ///
    /// When that statement ends, the facet is `Publishing` again and a
    /// check is put at `probe_after_min`, as at a wake
    /// ([`Core::probe_resumed`]). A probe that can run is that check: one
    /// already scheduled moves there, and one in flight is left to finish.
    /// A judgment or a refetch is evidence from before the statement ended,
    /// so it is dropped and the check is a new one. A check that cannot run
    /// yet is owed until a probe can: arming
    /// it now would have the deadline drop it, and nothing would arm
    /// another. `Reachable` returns with that check and not before.
    ///
    /// The statement ends when Tor clears it, when another cause replaces
    /// it, and when Tor leaves Running. This reads the state, not the
    /// input, so each of those is the same edge. [`Core::say`] applies it
    /// before the line's key is built. [`Core::step`] applies it for a fold
    /// that built no line.
    pub(super) fn network_edge(&mut self, now: u64) -> bool {
        let down = self.tor_says_unreachable();
        if down == self.network_down {
            return false;
        }
        self.network_down = down;
        if down {
            // The owed check belonged to the end that this statement
            // replaces. The next end waits its own floor.
            self.recovery_check_at = None;
            if matches!(self.inbound, Inbound::Reachable { .. }) {
                self.inbound = Inbound::Unreachable {
                    cause: InboundCause::NetworkDown,
                    since: now,
                };
                return true;
            }
            return false;
        }
        let held = matches!(
            self.inbound,
            Inbound::Unreachable {
                cause: InboundCause::NetworkDown,
                ..
            }
        );
        if held {
            self.inbound = Inbound::Publishing { since: now };
        }
        self.check_after_network_returned(now);
        held
    }

    /// The check the end of Tor's network statement asks for.
    fn check_after_network_returned(&mut self, now: u64) {
        let floor = duration_ns(self.policy.probe_after_min);
        if !matches!(self.phase, super::Phase::Running { .. }) {
            self.recovery_check_at = None;
            return;
        }
        match self.probe {
            Probe::InFlight { .. } if self.probe_may_run() => {
                // The dial still out can finish, and it is the check.
                self.recovery_check_at = None;
            }
            Probe::InFlight { .. } => {
                // The dial is out and cannot be judged yet. Leave it; the
                // deadline drops it if it still cannot run. The check is
                // owed until a probe can.
                self.ask_recovery_check(now, floor);
            }
            Probe::Scheduled { .. } if self.probe_may_run() => {
                self.recovery_check_at = None;
                self.place_floor_check(now, floor);
            }
            Probe::Judging { .. } | Probe::Refetching => {
                // Evidence from before the statement ended. A fetch already
                // sent keeps its directory until that answer arrives, so the
                // next check does not count it.
                self.retire_open_fetches(now);
                self.probe = Probe::Idle;
                self.probe_confirms = false;
                self.directories = None;
                self.ask_recovery_check(now, floor);
            }
            Probe::Scheduled { .. } | Probe::Idle => {
                self.probe = Probe::Idle;
                self.probe_confirms = false;
                self.ask_recovery_check(now, floor);
            }
        }
    }

    /// Ask for the recovery check at `now + floor`, replacing any owed
    /// moment. This end of the statement has its own floor: keeping an
    /// earlier one would send the probe as soon as a probe can run, while
    /// Tor is still rebuilding. A probe that can run is scheduled. One that
    /// cannot is owed until it can.
    fn ask_recovery_check(&mut self, now: u64, floor: u64) {
        self.recovery_check_at = Some(now.saturating_add(floor));
        self.arm_owed_recovery(now);
    }

    /// Schedule the owed recovery check once a probe can run and none is in
    /// hand. A probe already in hand that can finish is the check, so the
    /// debt goes. Leaving Running retires it: the next Tor starts its own.
    pub(super) fn arm_owed_recovery(&mut self, now: u64) {
        let Some(at) = self.recovery_check_at else {
            return;
        };
        if !matches!(self.phase, super::Phase::Running { .. }) {
            self.recovery_check_at = None;
            return;
        }
        if self.probe != Probe::Idle && self.probe_may_run() {
            self.recovery_check_at = None;
            return;
        }
        if self.probe != Probe::Idle || !self.probe_may_run() {
            return;
        }
        self.recovery_check_at = None;
        let delay = at.saturating_sub(now);
        self.trigger_after(now, delay, false);
    }

    /// Move a scheduled probe to `now + floor`, or schedule one there when
    /// none is in hand. An in-flight probe, a refetch and a judgment are
    /// left. The arrival confirms no republish: this is not a round's probe.
    pub(super) fn place_floor_check(&mut self, now: u64, floor: u64) {
        match &mut self.probe {
            Probe::Scheduled { at, .. } => {
                *at = now.saturating_add(floor);
                self.check_from = self.check_from.max(now);
            }
            Probe::Idle => {
                self.trigger_after(now, floor, false);
            }
            Probe::InFlight { .. } | Probe::Refetching | Probe::Judging { .. } => {}
        }
    }
}
