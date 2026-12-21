// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The transition into Running, and what ends with it
//! (`TOR_SUPERVISOR.md` §4.1, §4.2).
//!
//! The quiet stretch starts here, so dials from before this Tor are not an
//! open on it. A sampled network view is read only from here on. The route
//! and the onion are owed, and an onion that keeps its guards owes their
//! pin first.

use std::net::SocketAddr;

use super::super::posture::{Cause, Inbound};
use super::{Action, Core, Disk, Duty, Link, ManagedRunning, Phase, Probe, Produced, Report};

impl Core {
    /// A `Reachable` ends with the Tor whose probe earned it, whatever took
    /// that Tor out of Running: a death, a wedge, a hold, a stop. No onion
    /// is served from then on, so the facet is `Publishing` until the next
    /// Tor's own probe arrives. An `Unreachable` stands: it is still so.
    /// This reads the state, not the input, so every way out of Running is
    /// the same edge.
    pub(super) fn evidence_ends_with_its_tor(&mut self, now: u64) {
        if !matches!(self.phase, Phase::Running { .. })
            && matches!(self.inbound, Inbound::Reachable { .. })
        {
            self.inbound = Inbound::Publishing { since: now };
        }
    }

    /// Enter Running.
    pub(super) fn enter_running(&mut self, now: u64, socks: SocketAddr) -> Vec<Produced> {
        self.phase = Phase::Running {
            socks,
            route: Duty::Owed,
            onion: Duty::Owed,
            disk: Disk::Watching,
            link: Link::Open,
            guards: self.guards_for_new_tor(),
        };
        self.set_cause(Cause::None);
        // A new route drops the inbound evidence. An onion that owes a pin
        // is not offered until this Tor's pin is confirmed: the previous
        // Tor's offer is not this one's. Any other onion keeps the offer,
        // publishing until this Tor's probe arrives. A named clock still
        // stands: this Tor's uploads are numbered from the same clock. The
        // old Tor's refused rounds are not this one's.
        self.refusals.clear();
        if self.owes_guard_pin() {
            if !self.clock_is_behind() {
                self.inbound = Inbound::NotOffered;
            }
        } else if !self.clock_is_behind() && self.inbound != Inbound::NotOffered {
            self.inbound = Inbound::Publishing { since: now };
        }
        self.probe = Probe::Idle;
        self.probe_confirms = false;
        self.directories = None;
        // The previous Tor's fetches died with it.
        self.retired_fetches.clear();
        self.rounds.clear();
        self.service_republish = false;
        self.republish_new_tor();
        self.arm_sample(now);
        self.arm_alive(now);
        // An onion that keeps its guards waits for them: the publish below
        // is withheld until the pin is confirmed (`guards`).
        // A reading or a dial failure from before this Tor does not stand
        // the quiet line: the host hears this Tor reached Running first.
        let mut items = vec![
            Produced::Report(Report::Running { at: now }),
            Produced::Act(Action::Publish(ManagedRunning { socks })),
        ];
        items.extend(self.pin_on_entry().map(Produced::Act));
        items.push(Produced::Act(Action::RepublishOnion));
        items
    }
}
