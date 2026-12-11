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
use super::{Action, Core};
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

    /// Name an external cause. The process stays up.
    pub(super) fn external(&mut self, now: u64, cause: Cause) -> Vec<Action> {
        self.set_cause(cause);
        // Before the line is said, so one line carries the cause and the
        // onion it took down.
        self.network_edge(now);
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
        self.network_edge(now);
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
    /// When that statement ends, [`Core::schedule_at_floor`] places the
    /// next check: a scheduled probe moves there, and with none in hand
    /// one is scheduled under a round's gates. A probe in flight, a
    /// refetch and a judgment are left to finish. A wake
    /// ([`Core::probe_resumed`]) places that same check and also restarts
    /// this node's own waits. A facet this edge had set to `NetworkDown`
    /// is `Publishing` again, and `Reachable` returns with that check and
    /// not before. A facet already down for another cause keeps it.
    ///
    /// The statement ends when Tor clears it, when another cause replaces
    /// it, and when Tor leaves Running. This reads the state, not the
    /// input, so each of those is the same edge; [`Core::step`] calls it at
    /// the close of every fold.
    pub(super) fn network_edge(&mut self, now: u64) -> bool {
        let down = self.tor_says_unreachable();
        if down == self.network_down {
            return false;
        }
        self.network_down = down;
        if down {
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
        self.schedule_at_floor(now);
        held
    }
}
