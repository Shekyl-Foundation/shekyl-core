// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The probe of this node's own onion, and the inbound facet it proves
//! (`TOR_SUPERVISOR.md` §4.1, §4.4, §4.5).
//!
//! One probe per descriptor upload round (`TSR-Q5`): the end of a round in
//! which an upload succeeded, or `Policy::round_wait` after the round's
//! first upload, whichever comes first (Rick, 2026-10-29), schedules it,
//! after a delay drawn uniformly from the policy's range, so a hostile directory does not see "upload, then an
//! immediate fetch of the same descriptor". The probe's nonce arriving at
//! this node's inbound handshake is the evidence, when the handshake took
//! the nonce before the probe's bound. The evidence time is that take.
//!
//! **Each descriptor has its own rounds** (`UploadRounds`; Rick,
//! 2026-11-15). Two rounds ending close together still bring one probe: a
//! probe already in hand is each round's one probe. A scheduled probe does
//! not go out while any round is younger than `Policy::round_wait`: it
//! waits until every open round is that old, and only then is the check's
//! list drawn ([`Action::CheckDirectories`]), so the list holds what both
//! descriptors' rounds did. A list drawn when the probe was scheduled held
//! whatever round had just ended, and on the floor device's runs of
//! 2026-11-15 that was often the descriptor clients were not asking for.
//!
//! **Outside a round** (§4.5, "Overdue"; Rick, 2026-10-31): when no round
//! has begun within the descriptor's lifetime of the last round's first
//! upload, counted on this clock and the machine's sleep since, the onion
//! is published again, which forces a fresh upload; and when Tor reports a clock jump while Running,
//! one probe, which draws its delay through the driver
//! ([`Action::ProbeAfterJump`]) and then runs as a round's probe does.
//!
//! **One miss is not a verdict** (Rick, 2026-10-29). A probe that misses its
//! bound is followed by `HSFETCH` of this node's own onion, which refreshes
//! Tor's client view of that one address, and one more probe after a fresh
//! delay. The onion is unreachable after two consecutive misses, the second
//! preceded by the refetch; that, or a round in which every upload ended
//! and every one failed, is Service-class evidence: the onion is published
//! again on the running Tor, and only a refused republish escalates to a
//! respawn.
//!
//! The probe answers one question, whether this node is reachable at its
//! own onion (`TSR-Q14`). It never sets or clears an outbound or network
//! cause, and a probe that cannot be judged (outbound left usable while it
//! was in flight) is dropped without a verdict.

use super::super::posture::{Cause, Directories, Inbound, InboundCause};
use super::announce::Cadence;
use super::directories::{
    Counted, DirectoryAnswer, DirectoryCheck, DirectoryFetch, DirectoryHalf, DirectoryRow,
    DirectoryVerdict, Exclusion, OpenUploads,
};
use super::onion_path::OnionPath;
use super::resume::Marked;
use super::{duration_ns, Action, Core, Duty, Phase, RoundTally};
use crate::control::{DescriptorKey, RelayFingerprint, ServiceDescriptor, UploadEnd};

/// The probe's place in its round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Probe {
    /// None scheduled and none in flight.
    Idle,
    /// Scheduled, due at `at`.
    Scheduled { at: u64, attempt: Attempt },
    /// Asked of the driver. It has until `bound_at` to arrive. `minted_at`
    /// names it once the driver has minted its nonce.
    InFlight {
        bound_at: u64,
        minted_at: Option<u64>,
        attempt: Attempt,
    },
    /// The first probe missed; the refetch is asked and its answer awaited.
    Refetching,
    /// The probe arrived (`arrived`, the take) or missed (`None`), and the
    /// directory half of the check is still out.
    Judging {
        arrived: Option<Marked>,
        attempt: Attempt,
    },
}

/// One descriptor's round open now (§4.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RoundTrack {
    /// The descriptor the round uploads.
    descriptor: DescriptorKey,
    started_at: u64,
    /// When its first upload succeeded, and the draw that came with it.
    first: Option<(u64, u64)>,
    /// The round's one probe has been scheduled, or was not wanted.
    triggered: bool,
    /// The round has been counted as stuck.
    stuck: bool,
}

impl RoundTrack {
    const fn new(descriptor: DescriptorKey, started_at: u64) -> Self {
        Self {
            descriptor,
            started_at,
            first: None,
            triggered: false,
            stuck: false,
        }
    }
}

/// Which probe of a round this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Attempt {
    /// The round's probe.
    First,
    /// The probe after a miss and the refetch: its miss is the verdict.
    AfterRefetch,
}

impl Probe {
    /// The deadline the probe holds, if any.
    pub(super) const fn due(self) -> Option<u64> {
        match self {
            Self::Idle | Self::Refetching | Self::Judging { .. } => None,
            Self::Scheduled { at, .. } => Some(at),
            Self::InFlight { bound_at, .. } => Some(bound_at),
        }
    }
}

impl Core {
    /// The delay before a probe, from a uniform `draw` over the policy's
    /// range. The driver draws it from the daemon's CSPRNG.
    fn probe_delay(&self, draw: u64) -> u64 {
        let low = duration_ns(self.policy.probe_after_min);
        let high = duration_ns(self.policy.probe_after_max).max(low);
        let span = high - low;
        if span == u64::MAX {
            return low.saturating_add(draw);
        }
        // CLIPPY: `span + 1` fits in u128 and the remainder is at most span.
        #[allow(clippy::cast_possible_truncation)]
        let offset = (u128::from(draw) % (u128::from(span) + 1)) as u64;
        low + offset
    }

    /// `descriptor`'s open round, if one is.
    fn track_mut(&mut self, descriptor: DescriptorKey) -> Option<&mut RoundTrack> {
        self.rounds
            .iter_mut()
            .find(|track| track.descriptor == descriptor)
    }

    /// Take `descriptor`'s open round out, if one is.
    fn take_track(&mut self, descriptor: DescriptorKey) -> Option<RoundTrack> {
        let at = self
            .rounds
            .iter()
            .position(|track| track.descriptor == descriptor)?;
        Some(self.rounds.remove(at))
    }

    /// A round of `descriptor` began. One that was still open, its end
    /// lost, gives way to it.
    /// A check asked or open learns of it: the counter it reads, or read,
    /// may be older than what this round uploads (§4.5, "Another
    /// publisher").
    pub(super) fn round_started(&mut self, now: u64, descriptor: DescriptorKey) -> Vec<Action> {
        self.take_track(descriptor);
        self.rounds.push(RoundTrack::new(descriptor, now));
        match &mut self.directories {
            Some(DirectoryHalf::AwaitingDraw { republished }) => {
                if !republished.contains(&descriptor) {
                    republished.push(descriptor);
                }
            }
            Some(DirectoryHalf::Open(check)) => check.round_started(descriptor),
            None => {}
        }
        Vec::new()
    }

    /// A round's first upload reached a directory: the probe waits for the
    /// round's end, or `Policy::round_wait` from now.
    pub(super) fn first_uploaded(
        &mut self,
        now: u64,
        descriptor: DescriptorKey,
        draw: u64,
    ) -> Vec<Action> {
        if self.track_mut(descriptor).is_none() {
            self.rounds.push(RoundTrack::new(descriptor, now));
        }
        if let Some(track) = self.track_mut(descriptor) {
            if track.first.is_none() {
                track.first = Some((now, draw));
                self.lifetime_from = Some(self.mark(now));
            }
        }
        Vec::new()
    }

    /// `descriptor` left the tracker: Tor freed it at a rotation. An open
    /// round is not judged. Its refusal, if it had one, no longer stands,
    /// whether or not that round was still open.
    pub(super) fn round_forgotten(&mut self, now: u64, descriptor: DescriptorKey) -> Vec<Action> {
        self.take_track(descriptor);
        self.uploads_accepted(now, descriptor);
        Vec::new()
    }

    /// The driver is about to publish the onion afresh (`ADD_ONION`). The
    /// open rounds will never end in this core, and their keys will not be
    /// accepted, so the publication's refusals leave with them.
    pub(super) fn forget_publication(&mut self, now: u64) {
        self.rounds.clear();
        self.clear_publication_refusals(now);
    }

    /// A round of `descriptor` ended, judged on that descriptor's whole
    /// pass. Read in order. More than half of the uploads that began were
    /// refused: that names refused uploads and republishes nothing, because
    /// a republish cannot get past a directory holding a higher counter
    /// (§4.5, "Refused rounds"; Rick, 2026-11-01). Any upload reached a
    /// directory: that descriptor's refusal clears, the onion is published,
    /// as `ADD_ONION`'s reply does, and the round's one probe is scheduled
    /// unless the round's wait already did. Nothing reached a directory:
    /// the round says nothing about the onion, and Tor retries its own
    /// failed uploads. A republish uploads both descriptors, and the probe
    /// the first round with a success schedules judges it: that probe
    /// arrives only through the descriptor clients ask for. A round that
    /// reached nothing ends a republish's wait with nothing to judge only
    /// when no other round is open and no probe is judging it. Refused
    /// uploads keep standing.
    pub(super) fn round_ended(
        &mut self,
        now: u64,
        descriptor: DescriptorKey,
        tally: RoundTally,
        draw: u64,
    ) -> Vec<Action> {
        let track = self.take_track(descriptor);
        if tally.majority_refused() {
            return self.uploads_refused(now, descriptor);
        }
        if tally.uploaded == 0 {
            if self.rounds.is_empty() && !self.probe_confirms {
                self.republish_failed(now);
            }
            return Vec::new();
        }
        self.uploads_accepted(now, descriptor);
        let mut actions = self.onion_published(now);
        if !track.is_some_and(|track| track.triggered) {
            actions.extend(self.trigger(now, draw, self.republish_is_judging()));
        }
        actions
    }

    /// Whether a check is in hand: scheduled, in flight, refetching or
    /// being judged.
    pub(super) fn check_in_hand(&self) -> bool {
        self.probe != Probe::Idle
    }

    /// A check a waiting failure wants (§4.5a): the same check a round
    /// schedules, under the same gates. It confirms no republish: only the
    /// republish's own round does.
    pub(super) fn wanted_check(&mut self, now: u64, draw: u64) -> Vec<Action> {
        self.trigger(now, draw, false)
    }

    /// The round's one probe, or the jump's: scheduled while Running with
    /// none in hand, and not while a republish cannot help: its directory
    /// fetches would go out before the probe's own gate drops the check.
    /// `confirms` is set only for a round's probe scheduled while a
    /// republish is waiting on that round.
    fn trigger(&mut self, now: u64, draw: u64, confirms: bool) -> Vec<Action> {
        let delay = self.probe_delay(draw);
        self.trigger_after(now, delay, confirms)
    }

    /// [`Self::trigger`], after `delay`.
    fn trigger_after(&mut self, now: u64, delay: u64, confirms: bool) -> Vec<Action> {
        if matches!(self.phase, Phase::Running { .. })
            && self.probe == Probe::Idle
            && !self.republish_cannot_help()
        {
            self.schedule(now, delay, Attempt::First, confirms)
        } else {
            Vec::new()
        }
    }

    /// When an open round next needs the core: its wait for the probe, or
    /// the moment it counts as stuck.
    pub(super) fn round_due(&self) -> Option<u64> {
        self.rounds
            .iter()
            .flat_map(|track| {
                let wait = track
                    .first
                    .filter(|_| !track.triggered)
                    .map(|(at, _)| at.saturating_add(duration_ns(self.policy.round_wait)));
                let stuck = (!track.stuck).then(|| {
                    track
                        .started_at
                        .saturating_add(duration_ns(self.policy.round_stuck_after))
                });
                wait.into_iter().chain(stuck)
            })
            .min()
    }

    /// When the descriptor's lifetime runs out with no round begun: the
    /// lifetime from its anchor, while no round is open and a republish
    /// would be sent. The directories count that lifetime on their own
    /// clocks, which run through this machine's sleep, so the sleep since
    /// the anchor is counted and moves the moment earlier (Rick,
    /// 2026-12-05). After a wake it is not before the wake plus
    /// `Policy::wake_floor`: Tor's own upload schedule is on the wall
    /// clock, and its round usually begins first and moves the anchor. Another publisher holds the check off the same way a
    /// clock or a refused round does, and leaves the anchor where it is, so
    /// a check that came due while the send was held is due when one can
    /// go. The probe keeps running under another publisher: only a clock or
    /// a refused round stands it down. A round that ends with no upload
    /// leaves the old anchor, so the check can be due at once: nothing
    /// shows a fresh descriptor.
    pub(super) fn overdue_due(&self) -> Option<u64> {
        if !self.rounds.is_empty() || self.republish_held_off() {
            return None;
        }
        let anchor = self.lifetime_from?;
        let due = self.aged(anchor, duration_ns(self.policy.descriptor_lifetime));
        Some(due.max(self.wake_floor_until.unwrap_or(0)))
    }

    /// The descriptor's lifetime ran out with no round begun (§4.5,
    /// "Overdue"). Tor broke its own lifetime, and the directories drop the
    /// descriptor at their next cleanup. Publish the onion again from the
    /// held seed, which forces a fresh upload; that round's probe judges the
    /// facet. Inbound is not marked down: nothing shows peers cannot reach
    /// the onion yet. Not while the send is held — the clock is named, the
    /// latest round was refused, or another publisher is — and the backoff
    /// may hold it ([`Core::republish`]). Another publisher leaves the
    /// anchor where it is; the probe and the directory check keep running.
    /// The next lifetime counts from now, so a republish that brings no
    /// round does not ask again at every tick. A republish still waiting
    /// for its round a whole lifetime later never got one: that is its
    /// failed judgment, and the backoff holds this one. Holding the send
    /// leaves the anchor where it is. The onion not being published yet
    /// does move it: a past deadline would otherwise fire on every tick.
    pub(super) fn on_overdue_deadline(&mut self, now: u64) -> Vec<Action> {
        if !self.onion_done() {
            self.lifetime_from = Some(self.mark(now));
            return Vec::new();
        }
        if self.republish_held_off() {
            return Vec::new();
        }
        self.republish_failed(now);
        let mut actions = vec![Action::DescriptorOverdue];
        let republished = self.republish(now);
        if !republished
            .iter()
            .any(|action| matches!(action, Action::RepublishOnion))
        {
            // The check ran and the send is held, or this phase cannot
            // send. The next lifetime starts now so the check does not fire
            // on every tick. A send moves the anchor itself, and a withheld
            // send puts that anchor back.
            self.lifetime_from = Some(self.mark(now));
            return actions;
        }
        actions.extend(republished);
        actions
    }

    /// Tor reported a clock jump while Running: ask for one probe, with
    /// none in hand. A probe already scheduled, in flight or being
    /// refetched answers the same question. None while a republish cannot
    /// help: the facet already says why (§4.5). A clock named only after
    /// the ask still stops the probe when its draw folds ([`Self::trigger`]).
    pub(super) fn jump_probe(&self) -> Vec<Action> {
        if matches!(self.phase, Phase::Running { .. })
            && self.probe == Probe::Idle
            && !self.republish_cannot_help()
        {
            vec![Action::ProbeAfterJump]
        } else {
            Vec::new()
        }
    }

    /// The jump probe's delay was drawn: it is scheduled as a round's is, so
    /// it waits at least the delay's floor and takes the same miss path
    /// (`HSFETCH`, a second probe, then a republish).
    pub(super) fn jump_probe_drawn(&mut self, now: u64, draw: u64) -> Vec<Action> {
        // Not the republish's round: its arrival does not confirm one.
        self.trigger(now, draw, false)
    }

    /// The machine slept (§5, "Resumed from suspend"; Rick, 2026-12-05).
    /// Each moment the probe keeps is one of two kinds, and the wake treats
    /// it by its kind:
    ///
    /// | Moment | What it stands for | At a wake |
    /// | --- | --- | --- |
    /// | `Probe::InFlight::bound_at` | this node's own wait for its dial | the whole bound from the wake |
    /// | `Probe::Scheduled::at` | this node's own wait before it checks | the wake plus the delay's floor, earlier or later than it stood |
    /// | `check_from` | where the check's fetches count their delays from | the wake, when it was earlier |
    /// | an open check's fetch times and answer windows | this node's own waits | from the wake ([`DirectoryCheck::resumed`]) |
    /// | `RoundTrack::started_at` | this node's wait for Tor's round to end, or to count as stuck | the wake |
    /// | `RoundTrack::first`'s moment | this node's wait for the round before its probe | the wake |
    /// | `lifetime_from` | the descriptor's lifetime at the directories, which their clocks run | left where it is; the sleep is counted ([`Self::overdue_due`]) |
    ///
    /// The next check is at the wake plus the delay's floor: long enough
    /// that it does not dial while Tor rebuilds the circuits it closed (7 s
    /// in the VM suspend, §7), and no later, because the verdict standing
    /// is from before the sleep. A scheduled probe moves there, and with
    /// none in hand one is scheduled there under a round's gates. It is the
    /// floor and not a draw: the draw hides an upload from the fetch that
    /// follows it, and a wake is no upload. The check Tor's own
    /// `CLOCK_JUMPED` asks for finds this one in hand.
    pub(super) fn probe_resumed(&mut self, now: u64) {
        let floor = duration_ns(self.policy.probe_after_min);
        match &mut self.probe {
            Probe::InFlight { bound_at, .. } => {
                *bound_at = now.saturating_add(duration_ns(self.policy.probe_within));
            }
            Probe::Scheduled { at, .. } => {
                *at = now.saturating_add(floor);
                // Its check's fetches, not drawn yet, wait their delays from
                // the wake, as a drawn check's do.
                self.check_from = self.check_from.max(now);
            }
            Probe::Idle => {
                // Not the republish's round: its arrival confirms none.
                self.trigger_after(now, floor, false);
            }
            Probe::Refetching | Probe::Judging { .. } => {}
        }
        if let Some(DirectoryHalf::Open(check)) = &mut self.directories {
            check.resumed(now, floor, duration_ns(self.policy.probe_within));
        }
        for track in &mut self.rounds {
            track.started_at = now;
            if let Some((first_at, _)) = &mut track.first {
                *first_at = now;
            }
        }
    }

    /// An open round's deadline fired. Its wait ran out: the probe goes
    /// ahead with the first upload's draw. It has been open too long: it is
    /// counted, and the driver says so once and ends it in the coalescer.
    pub(super) fn on_round_deadline(&mut self, now: u64) -> Vec<Action> {
        let mut actions = Vec::new();
        for at in 0..self.rounds.len() {
            let mut track = self.rounds[at];
            if let Some((first_at, draw)) = track.first {
                if !track.triggered
                    && now >= first_at.saturating_add(duration_ns(self.policy.round_wait))
                {
                    let scheduled = self.trigger(now, draw, self.republish_is_judging());
                    // Standing down schedules nothing. The round's end can
                    // still schedule once it has cleared. A probe already in
                    // hand is this round's one probe.
                    if !scheduled.is_empty()
                        || (self.probe != Probe::Idle && !self.republish_cannot_help())
                    {
                        track.triggered = true;
                    }
                    actions.extend(scheduled);
                }
            }
            if !track.stuck
                && now
                    >= track
                        .started_at
                        .saturating_add(duration_ns(self.policy.round_stuck_after))
            {
                track.stuck = true;
                self.stuck_rounds = self.stuck_rounds.saturating_add(1);
                actions.push(Action::RoundStuck {
                    descriptor: track.descriptor,
                });
            }
            self.rounds[at] = track;
        }
        actions
    }

    /// The refetch after a first miss was asked: the second probe is
    /// scheduled after a fresh delay.
    pub(super) fn refetched(&mut self, now: u64, draw: u64) -> Vec<Action> {
        if self.probe == Probe::Refetching && matches!(self.phase, Phase::Running { .. }) {
            let confirms = self.probe_confirms;
            let delay = self.probe_delay(draw);
            self.schedule(now, delay, Attempt::AfterRefetch, confirms)
        } else {
            Vec::new()
        }
    }

    /// A probe's check begins: the rendezvous probe is scheduled. Its
    /// directories are drawn when it goes out ([`Self::on_probe_deadline`]).
    fn schedule(&mut self, now: u64, delay: u64, attempt: Attempt, confirms: bool) -> Vec<Action> {
        if attempt == Attempt::First {
            self.check_began(now);
        }
        self.probe_confirms = confirms;
        self.check_from = now;
        self.probe = Probe::Scheduled {
            at: now.saturating_add(delay),
            attempt,
        };
        self.directories = None;
        Vec::new()
    }

    /// The latest moment an open round is still younger than
    /// `Policy::round_wait`, when one is at `now`: a scheduled probe waits
    /// until then.
    fn rounds_settle_at(&self, now: u64) -> Option<u64> {
        self.rounds
            .iter()
            .map(|track| {
                track
                    .started_at
                    .saturating_add(duration_ns(self.policy.round_wait))
            })
            .filter(|&at| at > now)
            .max()
    }

    /// The directories to ask for the check in hand, each after its own
    /// delay from the probe's range, counted from when the probe was
    /// scheduled: a fetch at every directory straight after an upload is the
    /// signature the probe's jitter exists to hide. A fetch already due when
    /// the list comes in, because the probe waited for a round, goes out
    /// now.
    /// Installed only while the draw is still outstanding, including once
    /// the probe is already [`Probe::Judging`]. A draw that arrives after
    /// the check was dropped is ignored.
    ///
    /// An upload still open is asked only once its own round is older than
    /// `Policy::round_wait` (§4.5). The probe waits for that before the list
    /// is asked for, but the list's request can queue behind another, and a
    /// pass that begins in between leaves its uploads in flight. So the
    /// driver reads which descriptors' rounds are still young in the same
    /// turn as the list ([`Self::open_uploads`]), and the check keeps that
    /// reading: a round may end while the descriptor is being read, and a
    /// later reading would be a different round. Tor starts a pass's uploads
    /// in one turn of its main loop (`UploadRounds`), so the round's start
    /// is each upload's.
    pub(super) fn directories_drawn(
        &mut self,
        now: u64,
        fetches: Vec<DirectoryFetch>,
        ours: Option<ServiceDescriptor>,
        open_uploads: &OpenUploads,
    ) -> Vec<super::Produced> {
        let Some(DirectoryHalf::AwaitingDraw { republished }) = &mut self.directories else {
            return Vec::new();
        };
        let republished = std::mem::take(republished);
        let rows = fetches
            .into_iter()
            .map(|fetch| {
                let due = self.check_from.saturating_add(self.probe_delay(fetch.draw));
                if fetch.upload.ended == UploadEnd::Open
                    && !open_uploads.asks(fetch.upload.descriptor)
                {
                    DirectoryRow::Settled {
                        upload: fetch.upload,
                        counted: Counted::Excluded(Exclusion::UploadInFlight),
                    }
                } else {
                    DirectoryRow::Ask {
                        upload: fetch.upload,
                        due,
                    }
                }
            })
            .collect();
        self.directories = Some(DirectoryHalf::Open(DirectoryCheck::new(
            rows,
            ours,
            republished,
        )));
        self.on_directories_deadline(now)
    }

    /// How the rounds open at `now` treat uploads that have not ended: a
    /// round younger than `Policy::round_wait` leaves them in flight. The
    /// driver reads this in the same turn as the directory list.
    #[must_use]
    pub fn open_uploads(&self, now: u64) -> OpenUploads {
        OpenUploads::in_flight(
            self.rounds
                .iter()
                .filter(|track| {
                    now < track
                        .started_at
                        .saturating_add(duration_ns(self.policy.round_wait))
                })
                .map(|track| track.descriptor)
                .collect(),
        )
    }

    pub(super) fn directories_due(&self) -> Option<u64> {
        match &self.directories {
            Some(DirectoryHalf::Open(check)) => check.due(),
            Some(DirectoryHalf::AwaitingDraw { .. }) | None => None,
        }
    }

    /// A fetch came due, or one fetch's answer window elapsed. Nothing is
    /// sent while a republish cannot help: the facet already says what the
    /// fetch cannot change, and a fetch this deadline would have sent is
    /// dropped with the check.
    pub(super) fn on_directories_deadline(&mut self, now: u64) -> Vec<super::Produced> {
        if self.republish_cannot_help() {
            return super::produced(self.stand_down_probe());
        }
        let Some(DirectoryHalf::Open(check)) = &mut self.directories else {
            return Vec::new();
        };
        let fetches: Vec<Action> = check
            .on_deadline(now)
            .into_iter()
            .map(|hsdir| Action::FetchFromDirectory { hsdir })
            .collect();
        let mut items = super::produced(fetches);
        items.extend(self.judge(now));
        items
    }

    /// The fetch of `hsdir` was sent at `now`: its answer window starts.
    pub(super) fn directory_fetch_sent(&mut self, now: u64, hsdir: RelayFingerprint) {
        if let Some(DirectoryHalf::Open(check)) = &mut self.directories {
            check.dispatched(hsdir, now, duration_ns(self.policy.probe_within));
        }
    }

    /// The fetch of `hsdir` was withheld at its turn in the queue.
    pub(super) fn directory_fetch_withheld(&mut self, hsdir: RelayFingerprint) {
        if let Some(DirectoryHalf::Open(check)) = &mut self.directories {
            check.withheld(hsdir);
        }
    }

    /// Tor accepted one fetch. That fetch's answer window starts now.
    pub(super) fn directory_fetch_accepted(
        &mut self,
        now: u64,
        hsdir: RelayFingerprint,
    ) -> Vec<Action> {
        if let Some(DirectoryHalf::Open(check)) = &mut self.directories {
            check.accepted(hsdir, now, duration_ns(self.policy.probe_within));
        }
        Vec::new()
    }

    pub(super) fn directory_asked(
        &mut self,
        now: u64,
        hsdir: RelayFingerprint,
        descriptor_id: &str,
    ) -> Vec<super::Produced> {
        if let Some(DirectoryHalf::Open(check)) = &mut self.directories {
            check.requested(hsdir, descriptor_id);
        }
        self.judge(now)
    }

    pub(super) fn directory_answered(
        &mut self,
        now: u64,
        hsdir: RelayFingerprint,
        descriptor_id: Option<&str>,
        answer: DirectoryAnswer,
    ) -> Vec<super::Produced> {
        if let Some(DirectoryHalf::Open(check)) = &mut self.directories {
            check.answered(hsdir, descriptor_id, answer);
        }
        self.judge(now)
    }

    /// Both halves are in: the probe arrived or missed, and every directory
    /// this check sent has been decided. The draw still outstanding waits.
    /// Reachable needs the probe's arrival and the descriptor at more than
    /// half of the counted directories. Any other counted outcome is a miss,
    /// into the two-miss rule. An empty list is [`DirectoryVerdict::Unmatched`]:
    /// the probe alone decides. No list at all, because the check was
    /// dropped, decides nothing. A judged check's directories are said at
    /// debug, one line each ([`Action::DirectoriesSettled`]).
    ///
    /// Outbound must still be usable. A link that dropped while the
    /// directories were out discards the check, the same way a probe in
    /// flight is dropped at its bound: no refetch, and no inbound verdict.
    fn judge(&mut self, now: u64) -> Vec<super::Produced> {
        let Probe::Judging { arrived, attempt } = self.probe else {
            return Vec::new();
        };
        let (verdict, report) = match &self.directories {
            Some(DirectoryHalf::AwaitingDraw { .. }) => return Vec::new(),
            Some(DirectoryHalf::Open(check)) if !check.is_complete() => return Vec::new(),
            Some(DirectoryHalf::Open(check)) => (check.verdict(), check.report()),
            None => {
                self.probe = Probe::Idle;
                self.probe_confirms = false;
                return Vec::new();
            }
        };
        if !self.probe_may_run() {
            self.probe = Probe::Idle;
            self.probe_confirms = false;
            self.directories = None;
            return Vec::new();
        }
        self.directories = None;
        // Idle for the moment. A first miss becomes `Refetching` and keeps
        // `probe_confirms`, so the second probe is still this republish's.
        self.probe = Probe::Idle;
        let mut items = vec![super::Produced::Act(Action::DirectoriesSettled(report))];
        if verdict == DirectoryVerdict::Unmatched {
            items.push(super::Produced::Act(Action::DirectoriesUnmatched));
        }
        // The onion path worked only when the probe came back and the
        // directory check passed in the same check (§4.5a). The probe alone
        // (`Unmatched`) is answered from Tor's own cached descriptor, so it
        // is no fact about the path.
        if arrived.is_some() && verdict == DirectoryVerdict::Held {
            items.push(super::Produced::Report(
                self.checked(OnionPath::Working, now),
            ));
        }
        // A newer copy this node did not publish is decided at once, probe
        // or not, first miss or not. A named clock or a standing refused
        // round explains it, and stays the cause: a clock that went back
        // leaves this node's own earlier copy above its counter, and its
        // uploads are refused (Rick, 2026-11-21: the new cause never
        // swallows the clock case). Otherwise another Tor holds this onion's
        // key. No refetch and no republish: either would only race it.
        if verdict == DirectoryVerdict::Contested {
            self.probe_confirms = false;
            if self.republish_is_judging() {
                self.republish_failed(now);
            }
            if !self.clock_is_behind() && !self.any_refused() && !self.published_elsewhere() {
                self.inbound_unreachable(now, InboundCause::PublishedElsewhere);
                items.extend(super::produced(self.say(now, Cadence::Due)));
            }
            return items;
        }
        match (arrived, verdict) {
            (Some(taken), answer @ (DirectoryVerdict::Held | DirectoryVerdict::Unmatched)) => {
                let recovered = matches!(self.inbound, Inbound::Unreachable { .. });
                self.inbound = Inbound::Reachable {
                    evidence_at: taken.at,
                    asleep: taken.asleep,
                    directories: if answer == DirectoryVerdict::Held {
                        Directories::Held
                    } else {
                        Directories::Unmatched
                    },
                };
                // A Reachable while nothing is waiting on a round resets the
                // backoff. While a republish is waiting, only the probe its
                // own round scheduled confirms it: a jump probe, or one
                // scheduled before the republish, can still prove the onion.
                if self.probe_confirms || !self.republish_is_judging() {
                    self.republish_confirmed();
                }
                self.probe_confirms = false;
                if recovered {
                    items.extend(super::produced(self.say(now, Cadence::Now)));
                }
            }
            _ => match attempt {
                // One miss is not a verdict: refresh Tor's client view of
                // this address, then check once more.
                Attempt::First => {
                    self.probe = Probe::Refetching;
                    items.push(super::Produced::Act(Action::RefetchDescriptor));
                }
                Attempt::AfterRefetch => {
                    // The two-miss verdict is a failed check (§4.5a).
                    items.push(super::Produced::Report(
                        self.checked(OnionPath::Impaired, now),
                    ));
                    self.probe_confirms = false;
                    let cause = if arrived.is_some() {
                        InboundCause::DescriptorNotFound
                    } else {
                        InboundCause::ProbeTimedOut
                    };
                    items.extend(super::produced(self.inbound_down(now, cause)));
                }
            },
        }
        items
    }

    /// The driver minted the probe's nonce and launched the dial.
    pub(super) fn probe_dialed(&mut self, minted: u64) -> Vec<Action> {
        if let Probe::InFlight { minted_at, .. } = &mut self.probe {
            if minted_at.is_none() {
                *minted_at = Some(minted);
            }
        }
        Vec::new()
    }

    /// The driver could not dial: no route, no tip, or no onion yet. No
    /// evidence either way; the next round tries again.
    pub(super) fn probe_not_dialed(&mut self) -> Vec<Action> {
        if matches!(self.probe, Probe::InFlight { .. }) {
            self.probe = Probe::Idle;
            self.probe_confirms = false;
            self.directories = None;
        }
        Vec::new()
    }

    /// A probe's nonce came back through this node's onion. Only the probe
    /// in flight is evidence, and only when the handshake took the nonce
    /// before that probe's bound. `arrived` is that take, on this core's
    /// clock with the sleep total read at it; `now` is the fold, which can be later, and it does not move
    /// the evidence. A nonce taken at or after the bound leaves the probe
    /// in flight, so the deadline still misses it. One from before a
    /// respawn, or one given up on, is stale and changes nothing.
    pub(super) fn probe_arrived(
        &mut self,
        now: u64,
        minted: u64,
        arrived: Marked,
    ) -> Vec<super::Produced> {
        let Probe::InFlight {
            bound_at,
            minted_at: Some(current),
            attempt,
        } = self.probe
        else {
            return Vec::new();
        };
        if current != minted
            || !matches!(self.phase, Phase::Running { .. })
            || arrived.at >= bound_at
        {
            return Vec::new();
        }
        self.probe = Probe::Judging {
            arrived: Some(arrived),
            attempt,
        };
        self.judge(now)
    }

    /// The probe's deadline fired: a scheduled probe is due, or one in
    /// flight missed its bound.
    /// A scheduled probe that comes due while a round is younger than
    /// `Policy::round_wait` waits until every open round is that old. When
    /// it goes out, its check's directories are asked for: the list is
    /// drawn now, not when the probe was scheduled.
    pub(super) fn on_probe_deadline(&mut self, now: u64) -> Vec<super::Produced> {
        match self.probe {
            Probe::Scheduled { at, attempt } if now >= at => {
                if !self.probe_may_run() {
                    // Suppressed: outbound is not usable, or the onion is
                    // owed. The next round schedules the next one.
                    self.probe = Probe::Idle;
                    self.probe_confirms = false;
                    self.directories = None;
                    return Vec::new();
                }
                if let Some(settled) = self.rounds_settle_at(now) {
                    self.probe = Probe::Scheduled {
                        at: settled,
                        attempt,
                    };
                    return Vec::new();
                }
                self.probe = Probe::InFlight {
                    bound_at: now.saturating_add(duration_ns(self.policy.probe_within)),
                    minted_at: None,
                    attempt,
                };
                self.directories = Some(DirectoryHalf::AwaitingDraw {
                    republished: Vec::new(),
                });
                super::produced(vec![Action::Probe, Action::CheckDirectories])
            }
            Probe::InFlight {
                bound_at, attempt, ..
            } if now >= bound_at => {
                // Idle only until the miss is judged. Clearing
                // `probe_confirms` here would drop it before `Refetching`
                // copies it onto the second probe.
                self.probe = Probe::Idle;
                let mut items = vec![super::Produced::Act(Action::CancelProbe)];
                if !self.probe_may_run() {
                    self.probe_confirms = false;
                    self.directories = None;
                    return items;
                }
                self.probe = Probe::Judging {
                    arrived: None,
                    attempt,
                };
                items.extend(self.judge(now));
                items
            }
            _ => Vec::new(),
        }
    }

    /// Outbound is usable, the onion is published, and a republish could
    /// help: a probe can be judged. While the clock is named or the latest
    /// round was refused, the facet already says what a probe could not
    /// change, and a probe that reached the old copy would overwrite it
    /// with Reachable (§4.2, §4.5). The next accepted round's probe judges.
    fn probe_may_run(&self) -> bool {
        self.outbound_usable() && self.onion_done() && !self.republish_cannot_help()
    }

    fn onion_done(&self) -> bool {
        matches!(
            self.phase,
            Phase::Running {
                onion: Duty::Done,
                ..
            }
        )
    }

    /// Service-class evidence (§4.4), the two-miss rule: the inbound facet
    /// goes down and the onion is published again on the running Tor, unless
    /// that cannot help or the backoff holds it. When this judges a
    /// republish, the next one waits ([`Core::republish_failed`]). A probe
    /// still in flight is cancelled; the republish's own round schedules the
    /// next.
    fn inbound_down(&mut self, now: u64, cause: InboundCause) -> Vec<Action> {
        let mut actions = Vec::new();
        if matches!(self.probe, Probe::InFlight { .. }) {
            actions.push(Action::CancelProbe);
        }
        self.probe = Probe::Idle;
        self.directories = None;
        let since = match self.inbound {
            Inbound::Unreachable { since, .. } => since,
            _ => now,
        };
        self.inbound = Inbound::Unreachable { cause, since };
        self.republish_failed(now);
        actions.extend(self.republish(now));
        actions.extend(self.say(now, Cadence::Due));
        actions
    }

    /// `ADD_ONION` was refused. A republish the probe or a failed round
    /// asked for is Service-class: its control command failing is a
    /// process fault (§4.4). The first publish of a Tor keeps waiting for
    /// its endpoint, as before.
    pub(super) fn onion_refused(&mut self, now: u64) -> Vec<Action> {
        // A refused `DEL_ONION` sends no `ADD_ONION`.
        self.requests.refuse();
        if self.service_republish && matches!(self.phase, Phase::Running { .. }) {
            self.service_republish = false;
            return self.process_fault(now, Cause::OnionRefused, false);
        }
        self.onion_rejected(now)
    }

    /// Drop a probe a republish is replacing. Open rounds keep their
    /// `triggered` bits: those rounds are not this republish's.
    pub(super) fn disarm_probe(&mut self) -> Vec<Action> {
        let cancel = matches!(self.probe, Probe::InFlight { .. });
        self.probe = Probe::Idle;
        self.probe_confirms = false;
        self.directories = None;
        if cancel {
            vec![Action::CancelProbe]
        } else {
            Vec::new()
        }
    }

    /// Drop the probe because a republish cannot help. The open round can
    /// schedule its probe once standing down has cleared.
    pub(super) fn stand_down_probe(&mut self) -> Vec<Action> {
        for track in &mut self.rounds {
            track.triggered = false;
        }
        self.disarm_probe()
    }

    /// Drop the probe at a fault, a hold or a stop. The driver aborts the
    /// dial; the nonce leaves the set with it. A remedial send that had not
    /// been published is dropped with the anchor: this Tor is gone, and
    /// there is nothing to put back.
    pub(super) fn drop_probe(&mut self) -> Option<Action> {
        let in_flight = matches!(self.probe, Probe::InFlight { .. });
        self.probe = Probe::Idle;
        self.probe_confirms = false;
        self.directories = None;
        self.rounds.clear();
        self.lifetime_from = None;
        self.queued_send = None;
        self.service_republish = false;
        in_flight.then_some(Action::CancelProbe)
    }
}
