// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The clock named from the consensus, and when a republish may run
//! (`TOR_SUPERVISOR.md` §4.2, §4.5; Rick, 2026-11-01).
//!
//! **The clock.** At each liveness sample the driver reads the consensus's
//! `valid-after` and this machine's wall time and passes both as values. A
//! wall time behind `valid-after` by more than the tolerance names the clock.
//! Nothing legitimate produces a consensus from the future, and a majority
//! of the directory authorities signed its `valid-after`, so only this
//! machine's clock can trip it. Only that direction counts: a consensus past
//! its `valid-until` is legitimate while a node was offline. Tor numbers each
//! descriptor from its own clock (tor 0.4.9.14 `hs_service.c:3215-3270`), so
//! with the clock behind, the directories refuse what this node uploads and
//! keep serving the copy they have. The inbound facet says so; outbound and
//! `OwnTx` are untouched (outbound carried traffic throughout the VM run of
//! 2026-11-01). The lower bound clears at the first sample inside the
//! tolerance. Tor's own report that the clock is off stands until Tor
//! reaches Running, which clears every cause: this check cannot tell the
//! clock set right from a fixed consensus aging into the tolerance, or from
//! a sleep, and retiring the report on either would make Tor's next report
//! say the fault again. The clear is that event on every OS. Supervisor time
//! counts awake time, so a sleep moves the wall and not the supervisor,
//! whether the process clock is `CLOCK_MONOTONIC`, `CLOCK_UPTIME_RAW`, or
//! the unbiased interrupt time (#1352). The clear does not let a block take
//! the line.
//!
//! What does is Tor's `CLOCK_JUMPED` after the report ([`ClockHold`]). A
//! repeat of that figure inside one handshake stretch
//! ([`super::Policy::clock_evidence_within`]) is a handshake that was
//! already open: it leaves the line where it is. A repeat after the stretch
//! means Tor still sees the figure, which a wake does too, so the report
//! owns a block again. A different figure owns it at once. Nothing else is
//! done on the clear: Tor's next rebuild takes a counter above anything the
//! directories hold, and the overdue rule covers a stalled schedule.
//!
//! **No republish while it cannot help:** while the clock is named, or while
//! more than half of the latest round's directories refused its upload. A
//! republish replaces the introduction points, and the directories would
//! keep advertising the old ones (the VM run's loop, 36 republishes). One
//! already handed to the driver is withheld, and the lifetime it started
//! is put back.
//!
//! **The backoff.** A republish waits for its own round to end and its probe,
//! with the directory check, to judge it. A failed judgment holds the next
//! republish for a wait that doubles each time, from
//! `Policy::republish_after` up to the descriptor's lifetime; a confirmed
//! Reachable resets it. While a republish is waiting on its own round, only
//! that round's probe confirms it. This gap stood with a correct clock as well.

use std::time::Duration;

use super::super::posture::{Cause, Inbound, InboundCause, ReportedSkew};
use super::announce::Cadence;
use super::{duration_ns, Action, Core, Duty, Phase};
use crate::control::DescriptorKey;

/// The descriptors of this publication whose latest round was refused.
///
/// A key is the order the tracker first saw the descriptor, and a
/// publication never reuses one (`UploadRounds::next_publication`). The
/// refusal stands until a round of that same key is accepted, or until
/// the tracker retires the key. A rotation forgets the descriptor. A
/// new publication retires every key it holds, because none of them will
/// be accepted, and the next publication's own rounds note a refusal
/// again if the directories refuse those.
#[derive(Debug, Default)]
pub(super) struct Refusals {
    descriptors: Vec<DescriptorKey>,
}

impl Refusals {
    pub(super) fn new() -> Self {
        Self {
            descriptors: Vec::new(),
        }
    }

    /// Note `descriptor`'s refused round. The return is whether no
    /// descriptor of this publication was refused before this call.
    pub(super) fn note(&mut self, descriptor: DescriptorKey) -> bool {
        let first = self.descriptors.is_empty();
        if !self.descriptors.contains(&descriptor) {
            self.descriptors.push(descriptor);
        }
        first
    }

    /// Drop `descriptor`'s refusal. `None` when it had none. `Some(true)`
    /// when it was the last one standing.
    pub(super) fn clear_one(&mut self, descriptor: DescriptorKey) -> Option<bool> {
        let before = self.descriptors.len();
        self.descriptors.retain(|held| *held != descriptor);
        (before != self.descriptors.len()).then_some(self.descriptors.is_empty())
    }

    /// Drop every refusal. The publication's keys are finished.
    pub(super) fn clear(&mut self) {
        self.descriptors.clear();
    }

    pub(super) fn any(&self) -> bool {
        !self.descriptors.is_empty()
    }
}

/// Whether the named clock owns a bootstrap block (Rick, 2026-11-10 for
/// Tor's report; 2026-12-23 for the certificates).
///
/// The clock is named by Tor's skew report or by the certificates' count
/// (`clock_evidence`). Either way a wrong clock stops every handshake, so a
/// blocked link or an unreachable directory during the bootstrap is the
/// clock's, and is not named on its own. [`Self::Holding`] owns one while the
/// cause is either of those. The hold ends when Tor reaches Running (which
/// clears every cause), when Tor is respawned (a new bootstrap starts
/// `Holding` with no cause), or when Tor reports `CLOCK_JUMPED`
/// ([`Self::Yielded`]): setting the clock right is a jump, and a link still
/// blocked after it is its own fault.
///
/// [`Self::Yielded`] is the cause a `CLOCK_JUMPED` superseded, at the
/// supervisor time of the jump: the report's figure, or `None` for the
/// certificates, which carry none. A later report of that figure inside one
/// handshake stretch is the handshake that was already open. A later report
/// past the stretch, or of another figure, owns blocks again, and so does
/// the certificates' full count arriving again after the jump.
///
/// The consensus check is not a writer. Its clear is an aging consensus or
/// a sleep on every OS, and [`Core::clock_is_behind`] already owns a block
/// while the check trips.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum ClockHold {
    /// The named clock owns a block.
    #[default]
    Holding,
    /// `CLOCK_JUMPED` at `at` yielded the clock named before it.
    Yielded {
        /// The report's figure the jump superseded; `None` when the
        /// certificates had named the clock.
        skew: Option<ReportedSkew>,
        /// Supervisor time of the jump.
        at: u64,
    },
}

impl ClockHold {
    /// The named clock owns a block.
    pub(super) fn owns(self, cause: &Cause) -> bool {
        match (self, cause) {
            (
                Self::Yielded {
                    skew: Some(yielded),
                    ..
                },
                Cause::ClockSkew { skew },
            ) if yielded == *skew => false,
            (_, Cause::ClockSkew { .. }) | (Self::Holding, Cause::CertificatesOutOfDate) => true,
            _ => false,
        }
    }

    /// Tor reported `CLOCK_JUMPED`. The clock standing as the cause, by the
    /// report or by the certificates, no longer owns a block. A jump with no
    /// clock named leaves the hold: the next naming is a new fact.
    pub(super) fn note_jump(self, cause: &Cause, now: u64) -> Self {
        match cause {
            Cause::ClockSkew { skew } => Self::Yielded {
                skew: Some(*skew),
                at: now,
            },
            Cause::CertificatesOutOfDate => Self::Yielded {
                skew: None,
                at: now,
            },
            _ => self,
        }
    }

    /// `skew` is the yielded figure, still inside `within` of the jump.
    fn is_tail(self, skew: ReportedSkew, now: u64, within: u64) -> bool {
        match self {
            Self::Yielded {
                skew: Some(yielded),
                at,
            } => skew == yielded && now.saturating_sub(at) <= within,
            Self::Yielded { skew: None, .. } | Self::Holding => false,
        }
    }
}

/// The republish backoff.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RepublishHold {
    /// The wait the next failed judgment holds for.
    wait: u64,
    /// A republish was sent and its round has not yet been judged.
    judging: bool,
    /// No republish before this; set by a failed judgment.
    until: Option<u64>,
    /// A republish was asked for while held; it runs when the hold ends.
    owed: bool,
}

impl RepublishHold {
    pub(super) const fn new(base: u64) -> Self {
        Self {
            wait: base,
            judging: false,
            until: None,
            owed: false,
        }
    }

    /// When an owed republish may run. Hidden while a republish cannot help,
    /// by [`Core::republish_due`]: a past hold must not spin, and it runs
    /// once standing down clears.
    pub(super) fn due(&self) -> Option<u64> {
        self.until.filter(|_| self.owed)
    }
}

/// A remedial republish handed to the driver and not yet published. If the
/// driver withholds it, these are what the core puts back.
#[derive(Clone, Copy, Debug)]
pub(super) struct QueuedSend {
    /// `lifetime_from` before the hand-over moved it.
    anchor: Option<super::resume::Marked>,
    /// The hold's `until` before the hand-over cleared it.
    until: Option<u64>,
    /// The hold's `owed` before the hand-over cleared it.
    owed: bool,
}

impl Core {
    /// The consensus's `valid-after` against this machine's wall time, at a
    /// liveness sample, Bootstrapping or Running.
    pub(super) fn consensus_clock(&mut self, now: u64, valid_after: u64, wall: u64) -> Vec<Action> {
        if !matches!(
            self.phase,
            Phase::Bootstrapping { .. } | Phase::Running { .. }
        ) {
            return Vec::new();
        }
        let gap = valid_after.saturating_sub(wall);
        if gap > self.policy.clock_behind_after.as_secs() {
            let behind = Duration::from_secs(gap);
            // While Tor bootstraps a named clock is what blocks it (§4.2): a
            // blocked link or an unreachable directory named before this
            // check gives way, so the line says the clock alone and Tor's
            // next skew report finds it already named.
            let displaced = matches!(self.phase, Phase::Bootstrapping { .. })
                && matches!(
                    self.cause,
                    Cause::ExternalBlocked | Cause::DirectoryUnreachable
                );
            if displaced {
                self.set_cause(Cause::None);
            }
            // Tor's report or the certificates may have named it already.
            let named = self.clock_named_already();
            let newly = self.note_clock_behind(now, behind);
            // A probe already in hand would judge the copy a republish
            // cannot replace. Drop it, including one this same deadline
            // armed before the sample was folded.
            let mut actions = self.stand_down_probe(now);
            if (newly && !named) || displaced {
                actions.extend(self.say(now, Cadence::Due));
            } else {
                // The lag moved, or this check joined a clock already named.
                // Record the key. Do not speak.
                self.note_key();
            }
            return actions;
        }
        if !self.clock_is_behind() {
            return Vec::new();
        }
        // The check no longer trips: its lower bound clears. Tor's own report
        // stands until Tor reaches Running, which clears every cause. This
        // check cannot tell the clock being set right from a fixed consensus
        // aging into the tolerance, or from a sleep: on Linux and macOS
        // supervisor time stops in a sleep and the wall does not (`TSR-M8`),
        // so either moves the wall without moving its offset. Retiring the
        // report here would let Tor's next report say the same fault again.
        // Refused uploads still stand if they did; otherwise the facet is
        // unknown again until a probe judges it.
        if self.any_refused() {
            self.inbound_unreachable(now, InboundCause::UploadsRefused);
        } else {
            // A withheld pin names itself once the clock no longer does.
            self.inbound = self.inbound_for_unproven(now);
        }
        if matches!(
            self.cause,
            Cause::ClockSkew { .. } | Cause::CertificatesOutOfDate
        ) {
            self.note_key();
            return Vec::new();
        }
        self.say(now, Cadence::Due)
    }

    /// Tor reports the clock off. Said when it newly names the clock. While
    /// the clock is already named (by an earlier report, the certificates,
    /// or the consensus check) the figure is kept and the key is recorded
    /// without speaking: a clock three days behind for four minutes is said
    /// once (Rick, 2026-11-10). Tor reports it at every handshake and
    /// directory fetch, seconds apart (the macOS run of 2026-11-09). A
    /// repeat of the figure a jump just yielded, inside one handshake
    /// stretch, is that same report: it does not speak, and it does not
    /// replace a block named since the jump.
    pub(super) fn clock_skew(&mut self, now: u64, skew: ReportedSkew) -> Vec<Action> {
        let within = duration_ns(self.policy.clock_evidence_within);
        // A repeat of the figure the jump yielded, inside one handshake
        // stretch: the handshake that was already open. It does not replace
        // a block named since the jump, and it does not speak.
        if self.clock_hold.is_tail(skew, now, within) {
            if self.clock_named_already() {
                self.note_key();
            }
            return Vec::new();
        }
        self.clock_hold = ClockHold::Holding;
        let named = self.clock_named_already();
        self.set_cause(Cause::ClockSkew { skew });
        if named {
            self.note_key();
            return Vec::new();
        }
        self.say(now, Cadence::Due)
    }

    /// Tor reported `CLOCK_JUMPED`. The clock standing as the cause yields a
    /// block from here ([`ClockHold::note_jump`]), and the certificates'
    /// evidence from before the jump is dropped: lines Tor logged on the old
    /// clock say nothing of the new one, and kept, they would hold the next
    /// block off for the rest of their window.
    pub(super) fn note_clock_jumped(&mut self, now: u64) {
        self.clock_hold = self.clock_hold.note_jump(&self.cause, now);
        self.clock_evidence = super::clock_evidence::ClockEvidence::default();
    }

    /// The clock is named: by Tor's report, the certificates, or the
    /// consensus check beside no other cause.
    pub(super) fn clock_named_already(&self) -> bool {
        matches!(
            self.cause,
            Cause::ClockSkew { .. } | Cause::CertificatesOutOfDate
        ) || (self.cause == Cause::None && self.clock_is_behind())
    }

    /// A round of `descriptor` in which more than half of the directories
    /// refused the upload. No republish; the facet says so unless the clock,
    /// the cause behind it, already does. Either descriptor's refused round
    /// stands until a round of that same descriptor is accepted, or until
    /// the tracker retires that descriptor.
    pub(super) fn uploads_refused(&mut self, now: u64, descriptor: DescriptorKey) -> Vec<Action> {
        let newly = self.refusals.note(descriptor);
        if self.republish.judging {
            self.republish_failed(now);
        }
        let mut actions = self.stand_down_probe(now);
        if self.clock_is_behind() || !newly {
            return actions;
        }
        // A refusal names itself over another publisher: the refused-upload
        // path is the one that names a clock run, and a newer copy is never
        // let swallow it (Rick, 2026-11-21).
        self.inbound_unreachable(now, InboundCause::UploadsRefused);
        actions.extend(self.say(now, Cadence::Due));
        actions
    }

    /// A round of `descriptor` that was not refused clears that
    /// descriptor's refusal. Once neither descriptor's stands, the facet is
    /// unknown again until a probe judges it. A descriptor the tracker
    /// retired is cleared the same way: that key will not be accepted.
    pub(super) fn uploads_accepted(&mut self, now: u64, descriptor: DescriptorKey) {
        if self.refusals.clear_one(descriptor) == Some(true) {
            self.publishing_after_refusal(now);
        }
    }

    /// `ADD_ONION` started the next publication. Every key held here is
    /// finished, and a refusal left on one would stand with no round that
    /// can clear it. The next publication notes its own.
    pub(super) fn clear_publication_refusals(&mut self, now: u64) {
        if !self.refusals.any() {
            return;
        }
        self.refusals.clear();
        self.publishing_after_refusal(now);
    }

    /// No refused descriptor remains. A facet that said the uploads were
    /// refused is publishing again: the next round speaks for itself.
    fn publishing_after_refusal(&mut self, now: u64) {
        if self.refusals.any() {
            return;
        }
        if matches!(
            self.inbound,
            Inbound::Unreachable {
                cause: InboundCause::UploadsRefused,
                ..
            }
        ) {
            self.inbound = Inbound::Publishing { since: now };
        }
    }

    /// Either descriptor's latest round was refused.
    pub(super) fn any_refused(&self) -> bool {
        self.refusals.any()
    }

    /// While the clock is named, or either descriptor's latest round was
    /// refused, a republish cannot help, and the probe stands down.
    pub(super) fn republish_cannot_help(&self) -> bool {
        self.clock_is_behind() || self.any_refused()
    }

    /// No republish is sent: it cannot help, another publisher is named and
    /// a republish would only race it, or Tor says its network is down and
    /// no upload could leave (Rick, 2026-12-11). Every republish passes
    /// here: the overdue check, an owed retry, and a send already queued
    /// ([`Core::action_stands`], which withholds it and puts its anchor
    /// back). A retry stays owed and an overdue check stays due, and each
    /// runs once the hold clears. Unlike standing down, the other two leave
    /// the probe as it is: another publisher's copy is still checked, and
    /// a probe cannot run while Tor's network is down.
    pub(super) fn republish_held_off(&self) -> bool {
        self.republish_cannot_help() || self.published_elsewhere() || self.tor_says_unreachable()
    }

    /// Another Tor holding this onion's key is named as publishing it.
    pub(super) fn published_elsewhere(&self) -> bool {
        matches!(
            self.inbound,
            Inbound::Unreachable {
                cause: InboundCause::PublishedElsewhere,
                ..
            }
        )
    }

    /// The republish is waiting on its own round's probe.
    pub(super) fn republish_is_judging(&self) -> bool {
        self.republish.judging
    }

    /// When an owed republish may run. None while one cannot help, so a
    /// hold that expired during standing down does not spin; the original
    /// instant is still there and fires once standing down clears.
    pub(super) fn republish_due(&self) -> Option<u64> {
        if self.republish_held_off() {
            None
        } else {
            self.republish.due()
        }
    }

    /// How far behind the consensus this computer's clock is, while the
    /// clock is named. The status projects this.
    pub(super) fn clock_lag(&self) -> Option<Duration> {
        match self.inbound {
            Inbound::Unreachable {
                cause: InboundCause::ClockBehind { behind },
                ..
            } => Some(behind),
            _ => None,
        }
    }

    /// The clock is named: inbound's cause carries the lag.
    pub(super) fn clock_is_behind(&self) -> bool {
        self.clock_lag().is_some()
    }

    /// Record `behind` on the standing clock cause. Returns whether this
    /// sample newly names the clock. A later sample that is still behind
    /// updates the lag and does not say the sentence again.
    fn note_clock_behind(&mut self, now: u64, behind: Duration) -> bool {
        if let Inbound::Unreachable {
            cause: InboundCause::ClockBehind { behind: named },
            ..
        } = &mut self.inbound
        {
            *named = behind;
            return false;
        }
        self.inbound_unreachable(now, InboundCause::ClockBehind { behind });
        true
    }

    /// Publish the onion again (`DEL_ONION`, then `ADD_ONION`), unless it
    /// cannot help or the backoff holds it; a held one is owed and runs when
    /// the hold ends. Refused, it is a process fault, as the Service remedy's
    /// is.
    ///
    /// The hand-over starts this republish's own lifetime and drops a probe
    /// already in hand, so that probe cannot confirm the republish. The
    /// driver may still withhold the send: a liveness sample queued ahead of
    /// it can name the clock first ([`Self::republish_withheld`]).
    pub(super) fn republish(&mut self, now: u64) -> Vec<Action> {
        if self.republish_held_off() {
            return Vec::new();
        }
        if self.republish.judging || self.republish.until.is_some_and(|until| now < until) {
            self.republish.owed = true;
            return Vec::new();
        }
        let handed = self.mark(now);
        let Phase::Running { onion, .. } = &mut self.phase else {
            return Vec::new();
        };
        self.queued_send = Some(QueuedSend {
            anchor: self.lifetime_from,
            until: self.republish.until,
            owed: self.republish.owed,
        });
        // The republish's own lifetime, not the remainder of the descriptor
        // the previous upload numbered (§4.5). A withhold puts `anchor` back.
        self.lifetime_from = Some(handed);
        *onion = Duty::Owed;
        self.service_republish = true;
        self.republish.judging = true;
        self.republish.until = None;
        self.republish.owed = false;
        let mut actions = self.disarm_probe(now);
        actions.push(Action::RepublishOnion);
        actions
    }

    /// The driver did not send the remedial republish: standing down was
    /// named after the hand-over. The anchor goes back. A hold started
    /// since the hand-over (a refused round failing the judgment) stays;
    /// otherwise the hold the hand-over cleared is restored, still due when
    /// a republish can help, and not spinning while one cannot.
    pub(super) fn republish_withheld(&mut self) -> Vec<Action> {
        let Some(queued) = self.queued_send.take() else {
            return Vec::new();
        };
        self.lifetime_from = queued.anchor;
        self.service_republish = false;
        // The send did not happen, so the onion already published is still
        // the one in service. `Waiting` is that same hand-over after the
        // forward listener was absent; leaving it would publish again when
        // the listener returns.
        if let Phase::Running { onion, .. } = &mut self.phase {
            if *onion != Duty::Done {
                *onion = Duty::Done;
            }
        }
        if self.republish.until.is_none() {
            self.republish.judging = false;
            self.republish.owed = queued.owed;
            self.republish.until = queued.until;
        }
        Vec::new()
    }

    /// The republish's round was judged unreachable, or ended with nothing
    /// to judge: hold the next for the current wait, then double it, up to
    /// the descriptor's lifetime.
    pub(super) fn republish_failed(&mut self, now: u64) {
        if !self.republish.judging {
            return;
        }
        let cap = duration_ns(self.policy.descriptor_lifetime);
        self.republish.judging = false;
        self.republish.until = Some(now.saturating_add(self.republish.wait));
        self.republish.wait = self.republish.wait.saturating_mul(2).min(cap);
    }

    /// A confirmed Reachable resets the backoff.
    pub(super) fn republish_confirmed(&mut self) {
        self.republish = RepublishHold::new(duration_ns(self.policy.republish_after));
    }

    /// The hold ended with a republish owed. While one cannot help the hold
    /// stays where it is (and [`Self::republish_due`] does not arm it, so
    /// this does not spin). A phase that can no longer send drops the debt
    /// rather than arming a past instant forever.
    pub(super) fn on_republish_deadline(&mut self, now: u64) -> Vec<Action> {
        if self.republish_held_off() {
            return Vec::new();
        }
        let actions = self.republish(now);
        if !actions
            .iter()
            .any(|action| matches!(action, Action::RepublishOnion))
            && !matches!(self.phase, Phase::Running { .. })
        {
            self.republish.until = None;
            self.republish.owed = false;
        }
        actions
    }

    /// A Tor reached Running: its first publish is not a republish, and
    /// nothing is owed on its behalf. The wait is kept until a Reachable.
    pub(super) fn republish_new_tor(&mut self) {
        self.republish.judging = false;
        self.republish.until = None;
        self.republish.owed = false;
        self.queued_send = None;
    }

    pub(super) fn inbound_unreachable(&mut self, now: u64, cause: InboundCause) {
        let since = match self.inbound {
            Inbound::Unreachable { since, .. } => since,
            _ => now,
        };
        self.inbound = Inbound::Unreachable { cause, since };
    }

    pub(super) fn onion_published_here(&self) -> bool {
        matches!(
            self.phase,
            Phase::Running {
                onion: Duty::Done,
                ..
            }
        )
    }
}
