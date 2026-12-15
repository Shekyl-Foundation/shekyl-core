// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The board and the guard that watches it.
//!
//! One row per [`AlarmCondition`], from construction.
//! Live faults sit on the row. Faults whose evidence has cleared sit in the
//! acknowledgment queue. A [`CheckGuard`] disarms the rows of one
//! [`CheckOwner`] when that check ends without saying so.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use tokio::sync::watch;

use super::{
    AlarmCondition, AlarmLifetime, Arming, CheckOwner, DisarmedReason, OperatorAlarm, WatchedRows,
};

/// Identifies one continuous incident.
///
/// Needed because the board coalesces: a subscriber that samples
/// `Degraded → Starting → Degraded` cannot otherwise tell one
/// continuing incident from a re-raise, and the transport rows require
/// exactly that distinction (one continuous incident, no flapping). It is
/// also what makes [`OperatorAlarms::acknowledge`] safe against a race: an
/// acknowledgment names the incident the operator actually looked at, so it
/// cannot silently dismiss a newer one that opened in between.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IncidentId(u64);

impl IncidentId {
    /// The incident a reader names back: the value [`Self::get`] gave it,
    /// decoded from a request. A value no outstanding fault carries simply
    /// matches nothing in [`OperatorAlarms::acknowledge`].
    #[must_use]
    pub fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// The raw counter value, for rendering and correlation only.
    #[must_use]
    pub fn get(self) -> u64 {
        self.0
    }
}

/// An alarm on the [`AlarmBoard`] — either currently live on its condition's
/// row, or sitting in the acknowledgment queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RaisedAlarm {
    alarm: OperatorAlarm,
    incident: IncidentId,
}

impl RaisedAlarm {
    /// What is wrong.
    #[must_use]
    pub fn alarm(self) -> OperatorAlarm {
        self.alarm
    }

    /// Which continuous incident this is. Stable across an episode's
    /// interruptions; a new incident means a genuinely new fault.
    #[must_use]
    pub fn incident(self) -> IncidentId {
        self.incident
    }

    /// The condition this alarm reports on.
    #[must_use]
    pub fn condition(self) -> AlarmCondition {
        self.alarm.condition()
    }

    /// This alarm's lifetime class.
    #[must_use]
    pub fn lifetime(self) -> AlarmLifetime {
        self.alarm.lifetime()
    }
}

/// One condition's row on the board: whether it is being watched, and what is
/// wrong with it **right now**.
///
/// At most one live alarm, because that is what the producers can report — the
/// transport posture's `warning` is one `Option<VanguardsWarning>` and its
/// `Degraded` is one state, so "two things wrong with this condition
/// simultaneously" is not an observation any producer can make. Faults that
/// happened and are awaiting acknowledgment are **not** here; see
/// [`AlarmBoard::unacknowledged`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConditionState {
    arming: Arming,
    live: Option<RaisedAlarm>,
}

impl ConditionState {
    /// Whether this condition's tripwire can currently fire.
    #[must_use]
    pub fn arming(self) -> Arming {
        self.arming
    }

    /// The alarm live on this condition right now, if any.
    #[must_use]
    pub fn live(self) -> Option<RaisedAlarm> {
        self.live
    }

    /// Disarm the row for `reason`. A live
    /// [`AlarmLifetime::WhileWatched`] alarm leaves with the watch; any
    /// other stays. Whether the row changed.
    fn disarm(&mut self, reason: DisarmedReason) -> bool {
        let ended = self
            .live
            .take_if(|live| live.lifetime() == AlarmLifetime::WhileWatched)
            .is_some();
        let disarmed = Arming::Disarmed(reason);
        let moved = self.arming != disarmed;
        self.arming = disarmed;
        ended || moved
    }
}

/// The operator-visible snapshot: every condition with its arming and its live
/// alarm, plus the queue of resolved faults awaiting acknowledgment.
///
/// Every [`AlarmCondition`] has a row from construction, disarmed as
/// [`DisarmedReason::Unreported`] until its producer first reports, so a
/// condition nobody has checked reads "not checked" and never reads as a
/// missing row a consumer could take for "all clear".
///
/// # Why the acknowledgment queue is not a per-condition field
///
/// A live alarm is a *status* — it belongs to a condition, and there is one of
/// it. A resolved latch is a *fact awaiting acknowledgment*, and several can be
/// outstanding at once: the vanguard set has three distinct integrity faults on
/// one [`AlarmCondition`], of which one latches, so a per-condition slot would
/// have to choose between the re-draw the operator has not seen yet and the
/// unrelated fault that happened afterwards. Keeping them in separate shapes is
/// what makes that choice not exist.
///
/// It also makes two properties structural rather than checked. A latch
/// survives its condition being disarmed, because it does not live on the
/// condition's row. And [`OperatorAlarms::acknowledge`] cannot be used to
/// silence a fault that is still happening, because a live alarm is not in the
/// queue to be acknowledged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlarmBoard {
    /// One slot per [`AlarmCondition`], in [`AlarmCondition::ALL`]'s order.
    /// The length is the condition count, so a row cannot be absent and a
    /// reader cannot be handed a stand-in for one.
    rows: [ConditionState; AlarmCondition::COUNT],
    unacknowledged: Vec<RaisedAlarm>,
}

/// A row no producer has reported on.
const NOT_REPORTED: ConditionState = ConditionState {
    arming: Arming::Disarmed(DisarmedReason::Unreported),
    live: None,
};

impl Default for AlarmBoard {
    fn default() -> Self {
        Self {
            rows: [NOT_REPORTED; AlarmCondition::COUNT],
            unacknowledged: Vec::new(),
        }
    }
}

impl AlarmBoard {
    /// One condition's row. Every condition has one from construction,
    /// disarmed as [`DisarmedReason::Unreported`] until its producer reports.
    #[must_use]
    pub fn condition(&self, condition: AlarmCondition) -> ConditionState {
        self.rows[condition.index()]
    }

    /// Every condition's row, in [`AlarmCondition::ALL`]'s order.
    pub fn conditions(&self) -> impl Iterator<Item = (AlarmCondition, ConditionState)> + '_ {
        AlarmCondition::ALL
            .iter()
            .copied()
            .map(|condition| (condition, self.condition(condition)))
    }

    /// Every currently-live alarm, in a stable order.
    pub fn live(&self) -> impl Iterator<Item = (AlarmCondition, RaisedAlarm)> + '_ {
        self.conditions()
            .filter_map(|(condition, state)| state.live.map(|raised| (condition, raised)))
    }

    /// Faults whose condition has cleared but which have not been acknowledged.
    ///
    /// Only [`AlarmLifetime::LatchedRederived`] alarms reach here — an
    /// [`AlarmLifetime::Episode`] or [`AlarmLifetime::WhileWatched`] leaves
    /// the board when its condition clears.
    /// Ordered oldest incident first: this is a queue a human works through, and
    /// the fault they have been unaware of longest is the one to show first.
    #[must_use]
    pub fn unacknowledged(&self) -> &[RaisedAlarm] {
        &self.unacknowledged
    }

    /// Nothing live and nothing outstanding. **Not** "everything is fine": a
    /// disarmed row is quiet too — see the type docs.
    #[must_use]
    pub fn is_quiet(&self) -> bool {
        self.unacknowledged.is_empty() && self.rows.iter().all(|row| row.live.is_none())
    }

    /// This condition's row, for writing.
    fn entry(&mut self, condition: AlarmCondition) -> &mut ConditionState {
        &mut self.rows[condition.index()]
    }
}

/// The alarm channel: producers write, the embedder subscribes.
///
/// Held behind an [`Arc`] by whoever spawns producers. Writes
/// are `pub(crate)` — the vocabulary is public so an embedder can render and
/// match on it, but raising an alarm is a statement about a condition the
/// wallet observed, and the observation sites are in this crate.
#[derive(Debug)]
pub struct OperatorAlarms {
    board: watch::Sender<AlarmBoard>,
    next_incident: AtomicU64,
}

impl Default for OperatorAlarms {
    fn default() -> Self {
        Self {
            board: watch::Sender::new(AlarmBoard::default()),
            next_incident: AtomicU64::new(1),
        }
    }
}

impl OperatorAlarms {
    /// A channel whose board has every condition unreported.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Subscribe to the board.
    ///
    /// The receiver's initial value is the current board, so a late subscriber
    /// sees open incidents immediately rather than waiting for the next change
    /// — the property that makes a snapshot channel safe to attach to at any
    /// time.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<AlarmBoard> {
        self.board.subscribe()
    }

    /// The board as it stands.
    #[must_use]
    pub fn board(&self) -> AlarmBoard {
        self.board.borrow().clone()
    }

    /// Acknowledge a resolved fault, removing it from the acknowledgment queue.
    ///
    /// Returns `false`, changing nothing, when no outstanding fault carries that
    /// [`IncidentId`]. Naming the incident is what makes an acknowledgment apply
    /// to the fault the operator actually read: one that arrived while they were
    /// reading cannot be dismissed unseen.
    ///
    /// **This is not a mute button, and that is structural rather than
    /// enforced.** A fault that is still happening is live on its condition's
    /// row and is not in this queue at all, so there is nothing here to
    /// acknowledge it with. Silencing a live fault is a UI concern; an embedder
    /// that wants it must implement muting, not tell the board an operator
    /// handled something they did not.
    ///
    /// [`AlarmLifetime::Episode`] and [`AlarmLifetime::WhileWatched`] alarms
    /// are never acknowledgeable for the same structural reason: they leave
    /// the board when their condition clears, so they never enter the queue.
    pub fn acknowledge(&self, incident: IncidentId) -> bool {
        let mut applied = false;
        self.board.send_if_modified(|board| {
            let Some(at) = board
                .unacknowledged
                .iter()
                .position(|r| r.incident == incident)
            else {
                return false;
            };
            board.unacknowledged.remove(at);
            applied = true;
            true
        });
        applied
    }

    /// The alarm live on this condition, if any.
    ///
    /// For producers that must tell "continue the open incident" from
    /// "open one" without disturbing the incident's payload: see
    /// [`tor_posture`](crate::tor_posture), where a cause this build does not
    /// know keeps the cause the running instance named for the same episode.
    pub(crate) fn live_alarm(&self, condition: AlarmCondition) -> Option<OperatorAlarm> {
        self.board
            .borrow()
            .condition(condition)
            .live
            .map(RaisedAlarm::alarm)
    }

    /// A guard that disarms every row [`CheckOwner`] covers, as
    /// [`DisarmedReason::CheckStopped`], when it drops still unsettled.
    ///
    /// The rows are [`AlarmCondition::watch`], not a list the caller
    /// builds. The producer that watches them holds the guard for as long
    /// as it runs. Public because those producers run in the embedder's
    /// tasks; the guard can only ever *disarm*, which says "nothing is
    /// watching this", and cannot raise or clear anything.
    pub fn check_guard(self: &Arc<Self>, owner: CheckOwner) -> CheckGuard {
        CheckGuard {
            alarms: Arc::clone(self),
            owner,
            settled: false,
        }
    }

    /// Every row [`AlarmCondition::covered_when_host_down`] names, disarmed
    /// as not-serving.
    ///
    /// The serving task writes this before the host is up and after the
    /// probes have been awaited on the way down. A cadence row is left
    /// alone. A row with no watch stays unreported.
    pub fn report_host_down(&self) {
        for condition in AlarmCondition::ALL.iter().copied() {
            if condition.covered_when_host_down() {
                self.disarm(condition, DisarmedReason::NotServing);
            }
        }
    }

    /// The persona's Tor could not be proven gone when its host stopped, so
    /// no host can start in this process again: the transport row is armed
    /// and live with [`super::DegradedCause::Unproven`], whose remedy is to
    /// restart the program (`TOR_PERSONA_HOST_ROUND.md` §1.2).
    ///
    /// The serving task writes this after [`Self::report_host_down`], and
    /// again at each start that the process does not admit.
    pub fn report_tor_unproven(&self) {
        self.arm(AlarmCondition::TransportLiveness);
        self.raise(OperatorAlarm::TransportDegraded {
            cause: Some(super::DegradedCause::Unproven),
        });
    }

    /// The persona's Tor instance did not start, for `fault`: the transport
    /// row is armed and live with [`super::DegradedCause::Ended`]. The
    /// serving task writes this for a start that failed at the instance,
    /// after its not-serving report, so the board says why nothing serves.
    pub fn report_tor_not_started(&self, fault: shekyl_p_host::InstanceFault) {
        self.arm(AlarmCondition::TransportLiveness);
        self.raise(OperatorAlarm::TransportDegraded {
            cause: Some(super::DegradedCause::Ended(fault)),
        });
    }

    /// Disarm every row `owner` watches, including rows already disarmed.
    ///
    /// The exit reason replaces the one the row held. [`CheckGuard::settle`]
    /// does not: it leaves a reason the producer already wrote.
    pub(crate) fn disarm_owner(&self, owner: CheckOwner, reason: DisarmedReason) {
        for condition in WatchedRows::owned_by(owner) {
            self.disarm(condition, reason);
        }
    }

    /// Disarm `condition` for `reason`, unless it is already disarmed.
    pub(crate) fn disarm_if_armed(&self, condition: AlarmCondition, reason: DisarmedReason) {
        self.board.send_if_modified(|board| {
            let state = board.entry(condition);
            state.arming == Arming::Armed && state.disarm(reason)
        });
    }

    /// Mark a condition's tripwire as able to fire.
    pub(crate) fn arm(&self, condition: AlarmCondition) {
        self.set_arming(condition, Arming::Armed);
    }

    /// Mark a condition's tripwire as unable to fire, and say why.
    ///
    /// Does **not** touch the acknowledgment queue, and cannot: a latched fault
    /// does not live on the condition's row, so losing the ability to re-observe
    /// a condition can no longer discard the record of what it already did.
    /// A live [`AlarmLifetime::WhileWatched`] alarm leaves with the watch.
    pub(crate) fn disarm(&self, condition: AlarmCondition, reason: DisarmedReason) {
        self.board
            .send_if_modified(|board| board.entry(condition).disarm(reason));
    }

    /// Report a condition as live.
    ///
    /// Opens an incident if none is live for this condition. If one is live for
    /// the **same** alarm, the payload is updated in place and the incident id
    /// is kept — that is the "one fault, one incident" rule, and it is why a
    /// producer may call this every tick without leaking a cadence. A
    /// *different* alarm on the same condition replaces what is live, because a
    /// producer reporting B is reporting that A is no longer what is wrong.
    ///
    /// Replacing what is **live** never discards an outstanding fault: those are
    /// in the acknowledgment queue, which this does not touch except to *reclaim*
    /// a recurrence. A latched fault that is re-reported is the same unfixed
    /// problem observed again — `LatchedRederived` means exactly that the
    /// producer re-detects it on every start — so it returns to live carrying
    /// its original [`IncidentId`] rather than queueing a duplicate beside
    /// itself.
    pub(crate) fn raise(&self, alarm: OperatorAlarm) {
        let condition = alarm.condition();
        self.board.send_if_modified(|board| {
            // A recurrence of something still awaiting acknowledgment: take it
            // back out of the queue and keep its incident.
            let reclaimed = board
                .unacknowledged
                .iter()
                .position(|r| r.alarm == alarm)
                .map(|at| board.unacknowledged.remove(at).incident);

            let state = board.entry(condition);
            match state.live {
                Some(live) if same_fault(live.alarm, alarm) => {
                    if live.alarm == alarm && reclaimed.is_none() {
                        return false;
                    }
                    state.live = Some(RaisedAlarm {
                        alarm,
                        incident: live.incident,
                    });
                    true
                }
                _ => {
                    let incident = reclaimed.unwrap_or_else(|| {
                        IncidentId(self.next_incident.fetch_add(1, Ordering::Relaxed))
                    });
                    state.live = Some(RaisedAlarm { alarm, incident });
                    true
                }
            }
        });
    }

    /// Report a condition as no longer live.
    ///
    /// An [`AlarmLifetime::Episode`] or [`AlarmLifetime::WhileWatched`]
    /// alarm leaves the board. A
    /// [`AlarmLifetime::LatchedRederived`] one moves to the acknowledgment
    /// queue: the producer saying "it is fine now" is exactly the moment the
    /// evidence disappears, so it is the last moment at which dropping the
    /// report would be safe.
    pub(crate) fn clear(&self, condition: AlarmCondition) {
        self.board.send_if_modified(|board| {
            let state = board.entry(condition);
            let Some(live) = state.live.take() else {
                return false;
            };
            match live.lifetime() {
                AlarmLifetime::Episode | AlarmLifetime::WhileWatched => true,
                AlarmLifetime::LatchedRederived => {
                    // Queue order is incident order, and incidents are minted
                    // monotonically, so pushing keeps oldest-first.
                    board.unacknowledged.push(live);
                    true
                }
            }
        });
    }

    /// [`Self::clear`], only while the live alarm satisfies `ended`: the
    /// read and the clear are one step, so a producer that clears on what
    /// the alarm carries cannot clear a newer report it did not read.
    pub(crate) fn clear_if(
        &self,
        condition: AlarmCondition,
        ended: impl Fn(OperatorAlarm) -> bool,
    ) {
        self.board.send_if_modified(|board| {
            let state = board.entry(condition);
            match state.live {
                Some(live) if ended(live.alarm) => {
                    state.live = None;
                    if live.lifetime() == AlarmLifetime::LatchedRederived {
                        board.unacknowledged.push(live);
                    }
                    true
                }
                _ => false,
            }
        });
    }

    fn set_arming(&self, condition: AlarmCondition, arming: Arming) {
        self.board.send_if_modified(|board| {
            let state = board.entry(condition);
            if state.arming == arming {
                return false;
            }
            state.arming = arming;
            true
        });
    }
}

/// Disarms the conditions one check watches when that check ends without
/// saying so — see the module docs, "A check that stops must say so".
///
/// Made by [`OperatorAlarms::check_guard`] for one [`CheckOwner`]. The rows
/// are that owner's in [`AlarmCondition::watch`]. No second guard can be
/// named for them: a guard is the owner, not a list.
///
/// A clean exit calls [`Self::defuse`] after it has written the real reason,
/// or `settle`, which writes the reason on each row still armed. A
/// row already disarmed keeps the reason it was given. What a live alarm
/// does is its lifetime. An [`AlarmLifetime::Episode`] or a
/// [`AlarmLifetime::LatchedRederived`] stays, because a check that stopped
/// observed nothing being fixed. An [`AlarmLifetime::WhileWatched`] finding
/// leaves with the watch, because it is only true while the check can look,
/// and a frozen age would read as a standing fault. Dropping a guard that
/// was neither settled nor defused writes [`DisarmedReason::CheckStopped`]
/// on every row of its that is still armed — the panic and abort path —
/// and that disarm is the one those lifetimes answer.
#[must_use = "defuse or settle a clean exit; dropping the guard writes CheckStopped"]
#[derive(Debug)]
pub struct CheckGuard {
    alarms: Arc<OperatorAlarms>,
    /// Whose rows this guard disarms. The set is [`WatchedRows::owned_by`].
    owner: CheckOwner,
    /// Set by [`Self::defuse`] and [`Self::settle`]. Drop then leaves the
    /// rows alone.
    settled: bool,
}

impl CheckGuard {
    /// The check ended cleanly. Each row still armed takes `reason`; a row
    /// already disarmed keeps the reason it was given. A live
    /// [`AlarmLifetime::WhileWatched`] finding on a row still armed leaves
    /// with that disarm. Drop then writes nothing.
    pub(crate) fn settle(mut self, reason: DisarmedReason) {
        self.disarm_armed(reason);
        self.settled = true;
    }

    /// The check ended cleanly and the rows already say why. Drop then
    /// writes nothing, so a reason written by the producer is not replaced
    /// with [`DisarmedReason::CheckStopped`].
    pub fn defuse(mut self) {
        self.settled = true;
    }

    fn disarm_armed(&self, reason: DisarmedReason) {
        for condition in WatchedRows::owned_by(self.owner) {
            self.alarms.disarm_if_armed(condition, reason);
        }
    }
}

impl Drop for CheckGuard {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        self.disarm_armed(DisarmedReason::CheckStopped);
    }
}

/// Whether two alarms are the *same fault* — same variant, payload aside.
///
/// The payload is deliberately excluded: `TransportDegraded`'s cause is updated
/// on every failed retry, and a fresher cause for a fault that never stopped is
/// not a new fault.
fn same_fault(a: OperatorAlarm, b: OperatorAlarm) -> bool {
    std::mem::discriminant(&a) == std::mem::discriminant(&b)
}
