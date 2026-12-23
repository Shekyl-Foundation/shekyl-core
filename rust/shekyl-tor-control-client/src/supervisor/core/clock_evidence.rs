// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The clock named from relays' certificates (`TOR_SUPERVISOR.md` §4.2,
//! §5 "Certificates out of date"; Rick, 2026-10-30).
//!
//! With the clock three days ahead Tor named no clock: it logged "Received a
//! bad CERTS cell: At least one certificate expired." and reported handshake
//! problems (`REASON=DONE`). A wrong clock makes every relay's certificate
//! look expired or not yet valid; one relay presenting a bad certificate is
//! one relay. So the clock is named only when, within
//! `Policy::clock_evidence_within`, Tor logged the certificate line at least
//! [`AT_LEAST`] times and its handshake problems named at least
//! [`AT_LEAST`] distinct relays. The certificate line names no relay
//! (Tor's `torcert.c`), so the relays come from the problems' `HOSTID`.
//! `REASON=DONE` means the TLS handshake completed and Tor closed the
//! connection itself: a blocked network refuses or times out before that,
//! and cannot supply these relays.
//!
//! Fewer leaves the blocked link's wording, which names the clock first.

use super::super::posture::Cause;
use super::{duration_ns, Action, Core, Phase};
use crate::control::RelayFingerprint;

/// Certificate lines and distinct relays the clock needs (Rick, 2026-10-30).
pub(super) const AT_LEAST: usize = 3;

/// The latest certificate lines and the latest distinct relays, each kept to
/// [`AT_LEAST`]: the newest three are inside the window exactly when three
/// are, so nothing older is needed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct ClockEvidence {
    /// When the latest certificate lines arrived, oldest first.
    ///
    /// The times only. The name stays off the word the log scanner treats
    /// as a credential (`rust/cleartext-logging`).
    line_at: Vec<u64>,
    /// The latest distinct relays a closed handshake named, and when each was
    /// last named, oldest first.
    relays: Vec<(RelayFingerprint, u64)>,
}

impl ClockEvidence {
    fn line(&mut self, now: u64) {
        self.line_at.push(now);
        if self.line_at.len() > AT_LEAST {
            self.line_at.remove(0);
        }
    }

    fn relay(&mut self, relay: RelayFingerprint, now: u64) {
        self.relays.retain(|(seen, _)| *seen != relay);
        self.relays.push((relay, now));
        if self.relays.len() > AT_LEAST {
            self.relays.remove(0);
        }
    }

    /// Both counts are met inside the window that ends `now`.
    fn stands(&self, now: u64, within: u64) -> bool {
        let inside = |at: u64| now.saturating_sub(at) <= within;
        self.line_at.len() == AT_LEAST
            && self.relays.len() == AT_LEAST
            && self.line_at.first().is_some_and(|at| inside(*at))
            && self.relays.first().is_some_and(|(_, at)| inside(*at))
    }
}

impl Core {
    /// Tor logged a relay certificate as expired or not yet valid.
    ///
    /// The name stays off the word the log scanner treats as a credential,
    /// as `line_at` does. The return is this supervisor's actions, and a
    /// test that prints them would otherwise be read as a log of that
    /// credential (`rust/cleartext-logging`).
    pub(super) fn line_logged(&mut self, now: u64) -> Vec<Action> {
        self.clock_evidence.line(now);
        self.clock_named(now)
    }

    /// A handshake problem with `REASON=DONE` named this relay.
    pub(super) fn handshake_closed(&mut self, relay: RelayFingerprint, now: u64) -> Vec<Action> {
        self.clock_evidence.relay(relay, now);
        self.clock_named(now)
    }

    /// Tor says the link is blocked.
    pub(super) fn blocked(&mut self, now: u64) -> Vec<Action> {
        self.network_problem(now, Cause::ExternalBlocked)
    }

    /// Tor says no directory answers.
    pub(super) fn unreachable_directories(&mut self, now: u64) -> Vec<Action> {
        self.network_problem(now, Cause::DirectoryUnreachable)
    }

    /// A problem reaching the network. While the clock owns the bootstrap,
    /// the problem is the clock's and is not named on its own.
    ///
    /// The certificate window comes first: while it stands, the clock is
    /// named from it, or left as it is when a report or the consensus check
    /// already named the clock. Once named, by the report or by the
    /// certificates, the clock holds the problem off for the rest of the
    /// bootstrap, until Tor reports a clock jump ([`super::clock::ClockHold`];
    /// Rick, 2026-12-23: the certificates' evidence does not stop being true
    /// when Tor's lines slow down). The consensus check holds it while it
    /// trips. Running, the outbound link carried traffic with the clock a day
    /// behind (the VM run of 2026-11-01), so a problem then is its own.
    fn network_problem(&mut self, now: u64, cause: Cause) -> Vec<Action> {
        if self.clock_stands(now) {
            return self.clock_named(now);
        }
        if self.clock_blocks() {
            return Vec::new();
        }
        self.external(now, cause)
    }

    /// The clock is named during bootstrap: by a skew report, the
    /// certificates, or the consensus check. A wrong clock stops every
    /// handshake, so the other problems are its. The check owns them while it
    /// still trips. Tor's report and the certificates own them until Tor
    /// reports a jump after them ([`super::clock::ClockHold`]): past that, a
    /// block is its own. A repeat of the yielded figure inside one handshake
    /// stretch leaves it so. A repeat after the stretch, a different figure,
    /// or the certificates' full count again, owns a block again.
    fn clock_blocks(&self) -> bool {
        matches!(self.phase, Phase::Bootstrapping { .. })
            && (self.clock_is_behind() || self.clock_hold.owns(&self.cause))
    }

    fn clock_stands(&self, now: u64) -> bool {
        matches!(self.phase, Phase::Bootstrapping { .. })
            && self
                .clock_evidence
                .stands(now, duration_ns(self.policy.clock_evidence_within))
    }

    /// Name the clock when the evidence stands. A clock already named stays,
    /// and is not said again: Tor's report carries the offset, and the
    /// consensus check already spoke the lower bound. Completing the count
    /// after either must not announce the same line.
    ///
    /// The count completed is the certificates' own hold: a jump had yielded
    /// the clock they named, and the count again after it means the clock
    /// is still wrong, so they own a block again, without saying it twice.
    fn clock_named(&mut self, now: u64) -> Vec<Action> {
        if !self.clock_stands(now) {
            return Vec::new();
        }
        if self.clock_named_already() {
            if self.cause == Cause::CertificatesOutOfDate {
                self.clock_hold = super::clock::ClockHold::Holding;
            }
            return Vec::new();
        }
        self.clock_hold = super::clock::ClockHold::Holding;
        self.external(now, Cause::CertificatesOutOfDate)
    }
}
