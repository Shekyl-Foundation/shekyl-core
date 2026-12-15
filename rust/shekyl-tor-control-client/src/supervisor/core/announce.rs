// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What the supervisor says, and when.
//!
//! The cap limits repeats of one announcement. A change of shown state or
//! cause kind is said at once (`TSR-F11`). A suppressed [`Cadence::Once`]
//! is a different debt from that repeat: a spawn or a pin check drops the
//! repeat and does not drop the once (`TOR_SUPERVISOR.md` §4.4).

use super::super::posture::{Inbound, InboundCause};
use super::{Cause, Shown};

/// When an announcement is said.
///
/// A recovery is [`Cadence::Now`]. A phase that repeats its sentence is
/// [`Cadence::Due`]. A loss of the origin verdict is [`Cadence::Once`]: one
/// announcement under the cap, including while the phase is quiet. Under
/// every cadence a change of what is said (the projection or the cause's
/// kind) is said at once (`TSR-F11`): the cap limits repeats only.
#[derive(Clone, Copy)]
pub(super) enum Cadence {
    /// Say now. Arm the next period only while the phase repeats.
    Now,
    /// Say when the cap has elapsed. Arm a suppressed repeat only while
    /// the phase repeats.
    Due,
    /// Say once, when the cap has elapsed. A suppressed say is still
    /// armed, so a quiet phase does not swallow it.
    Once,
}

/// What a host asks the posture line for (`TOR_SUPERVISOR_LIFT_ROUND.md`
/// §3.3): a cadence, never what to say. The daemon's node layer asks for its
/// relay verdict's loss and recovery, and for its quiet line. When the line
/// is said stays this instance's, under its one cap, so one moment says one
/// line: two caps would each limit their own source, not the daemon's speech.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SayAsk {
    /// Say the posture once, when the cap has elapsed, and keep it armed
    /// while it waits, so a quiet phase does not swallow it: a loss.
    Once,
    /// Retire an armed once and say nothing; with none armed, say the
    /// posture now: a recovery. A recovery that retires a
    /// loss not yet said keeps churn inside the cap silent. One request, not
    /// two: whether a once is armed is this instance's to know, and the host
    /// never reads it.
    ForgiveElseNow,
    /// Say the progress line, in its turn: behind a request in flight, so it
    /// never shows a state the reply has not folded.
    Progress,
}

/// The shown state, the cause's kind, and the inbound facet's kind when it
/// is down. Detail inside one kind is not a change (§4.4): Tor's skew
/// seconds, and the lag the consensus check rewrites at every liveness
/// sample. Keying on that lag made the first statement after every sample
/// new, and the macOS run of 2026-11-09 said the clock 18 times in four
/// minutes (§7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SayKey {
    shown: Shown,
    cause: std::mem::Discriminant<Cause>,
    inbound: Option<std::mem::Discriminant<InboundCause>>,
}

impl SayKey {
    pub(super) fn new(shown: Shown, cause: &Cause, inbound: Inbound) -> Self {
        Self {
            shown,
            cause: std::mem::discriminant(cause),
            inbound: match inbound {
                Inbound::Unreachable { cause, .. } => Some(std::mem::discriminant(&cause)),
                Inbound::NotOffered | Inbound::Publishing { .. } | Inbound::Reachable { .. } => {
                    None
                }
            },
        }
    }
}

/// An announcement armed for one cap after the last thing said.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PendingSay {
    /// The phase's sentence again. Drop it when the phase stops repeating,
    /// and when a pin check is due in the same tick.
    Repeat { at: u64 },
    /// A [`Cadence::Once`] that missed the cap. A spawn or a pin check
    /// does not drop it.
    Once { at: u64 },
}

impl PendingSay {
    fn at(self) -> u64 {
        match self {
            Self::Repeat { at } | Self::Once { at } => at,
        }
    }
}

/// The last thing said, and the one debt armed on the cap.
#[derive(Debug)]
pub(super) struct Announcements {
    last: Option<u64>,
    said: Option<SayKey>,
    pending: Option<PendingSay>,
}

impl Announcements {
    pub(super) const fn new() -> Self {
        Self {
            last: None,
            said: None,
            pending: None,
        }
    }

    /// The armed debt. The pin-tick test reads it: a repeat dropped there is
    /// gone, and an announcement count of zero does not say which.
    #[cfg(test)]
    pub(super) fn pending(&self) -> Option<PendingSay> {
        self.pending
    }

    /// When the armed debt is due.
    pub(super) fn due(&self) -> Option<u64> {
        self.pending.map(PendingSay::at)
    }

    /// Drop an armed debt. A stop does not say it later.
    pub(super) fn disarm(&mut self) {
        self.pending = None;
    }

    /// Retire an armed [`PendingSay::Once`]. Returns whether one was armed.
    ///
    /// While `repeats`, the phase's repeat takes that once's deadline: the
    /// once had replaced it. A pending repeat is left where it is. A host's
    /// [`SayAsk::Once`] is the only [`Cadence::Once`] this supervisor arms, so
    /// a retired once is that host's unsaid loss.
    #[must_use]
    pub(super) fn forgive_once(&mut self, repeats: bool) -> bool {
        if let Some(PendingSay::Once { at }) = self.pending {
            self.pending = repeats.then_some(PendingSay::Repeat { at });
            true
        } else {
            false
        }
    }

    /// The deadline fired. A due [`PendingSay::Once`] is said. A due
    /// [`PendingSay::Repeat`] is said only while `repeats` and this tick
    /// has no pin check; otherwise the repeat is dropped.
    pub(super) fn on_deadline(
        &mut self,
        now: u64,
        key: SayKey,
        cap: u64,
        repeats: bool,
        pin_due: bool,
    ) -> bool {
        let Some(pending) = self.pending else {
            return false;
        };
        if now < pending.at() {
            return false;
        }
        match pending {
            PendingSay::Once { .. } => self.say(now, Cadence::Due, key, cap, repeats),
            PendingSay::Repeat { .. } if repeats && !pin_due => {
                self.say(now, Cadence::Due, key, cap, repeats)
            }
            PendingSay::Repeat { .. } => {
                self.pending = None;
                false
            }
        }
    }

    /// The line's key changed and it was already said. Record the key the
    /// line has now. Do not speak, and do not move the cap: a clock that
    /// keeps a new figure is the same line.
    pub(super) fn note_key(&mut self, key: SayKey) {
        self.said = Some(key);
    }

    /// Say `key` under `cadence`, or arm the debt the cap still owes.
    /// `true` when the driver should announce.
    pub(super) fn say(
        &mut self,
        now: u64,
        cadence: Cadence,
        key: SayKey,
        cap: u64,
        repeats: bool,
    ) -> bool {
        let due = self.last.is_none_or(|then| now.saturating_sub(then) >= cap);
        let changed = self.said != Some(key);
        if !matches!(cadence, Cadence::Now) && !changed && !due {
            self.arm_suppressed(cadence, cap, repeats);
            return false;
        }
        self.last = Some(now);
        self.said = Some(key);
        self.pending = repeats.then_some(PendingSay::Repeat {
            at: now.saturating_add(cap),
        });
        true
    }

    /// A suppressed say. A [`Cadence::Once`] replaces a repeat. A repeat
    /// suppress leaves an owed once in place: that debt is not the phase's
    /// sentence.
    fn arm_suppressed(&mut self, cadence: Cadence, cap: u64, repeats: bool) {
        let Some(last) = self.last else {
            return;
        };
        let at = last.saturating_add(cap);
        let owed_once = matches!(cadence, Cadence::Once)
            || matches!(self.pending, Some(PendingSay::Once { .. }));
        if owed_once {
            self.pending = Some(PendingSay::Once { at });
        } else if repeats {
            self.pending = Some(PendingSay::Repeat { at });
        }
    }
}
