// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The persona's table of what its Tor instance says
//! (`TOR_SUPERVISOR_LIFT_ROUND.md` §3.5; `TOR_PERSONA_HOST_ROUND.md` §2).
//!
//! The instance says typed values ([`Said`]). This table gives each one a
//! kind and a fixed level, and nothing else. A line carries no field of the
//! value it was made from: not an error's text, which can print an onion id
//! (`AddOnionReplyError::ServiceIdMismatch`), not a directory, not a
//! descriptor id, not a figure. Three things the instance says make no
//! line at all:
//!
//! - Tor's own log lines. They stay in Tor's notice log inside the
//!   instance's root.
//! - The posture and the progress lines. The wallet's surface for them is
//!   the alarm board, which the host feeds from the posture
//!   ([`crate::tor::TorPosture`]).
//!
//! This crate has no logging surface and must keep none (`WSS-20`). A line
//! is handed to the wallet's [`PersonaLines`], which writes it.

use shekyl_tor_supervisor::Said;

/// How loud a line is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineLevel {
    /// Detail for someone reading closely.
    Debug,
    /// What the instance did.
    Info,
    /// Something is wrong, and the instance carries on.
    Warn,
}

/// What the instance said, with nothing of the value it said.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineKind {
    /// A running re-check refused the Tor binary.
    BinaryRefused,
    /// The Tor directory could not be made or opened.
    DirectoryUnusable,
    /// The free space beside the Tor directory could not be read.
    FreeSpaceUnread,
    /// A wait came due late: the machine slept.
    Resumed,
    /// Tor made a statement the instance acts on.
    TorStatement,
    /// Tor gave evidence about this machine's clock.
    ClockEvidence,
    /// Tor reported a descriptor event.
    DescriptorEvent,
    /// A directory's copy of the descriptor was read.
    DescriptorCopy,
    /// Tor's view of its network changed.
    NetworkView,
    /// The write-back at a clean stop was reported.
    StopWriteBack,
    /// A Tor directory was retired.
    DirectoryRetired,
    /// The process work before this one ended abnormally.
    EarlierWorkEnded,
    /// The process work ended abnormally at the stop.
    WorkEndedAtStop,
    /// A Tor launched for a request the instance gave up on was stopped.
    LaunchDiscarded,
    /// Tor's events were not subscribed.
    EventsNotSubscribed,
    /// Tor keeps writing its state to disk.
    DiskWritesKept,
    /// The address is being published again.
    Republishing,
    /// The address was not published.
    NotPublished,
    /// The reachability check is dialled.
    Probing,
    /// The reachability check's dial ended.
    ProbeDialEnded,
    /// The reachability check came back.
    ProbeArrived,
    /// Nothing came in through the onion for the check's spacing while the
    /// row read confirmed: a reachability check is asked.
    SilenceCheckAsked,
    /// A reachability check is scheduled after Tor's clock jumped.
    JumpProbeDrawn,
    /// Tor took the descriptor refetch.
    RefetchTaken,
    /// Tor did not take the descriptor refetch.
    RefetchRefused,
    /// The descriptor refetch was not asked.
    RefetchNotAsked,
    /// The current descriptor was read for the directory check.
    CheckDescriptor,
    /// Tor gave no descriptor for the directory check.
    CheckNoDescriptor,
    /// The descriptor was not asked for the directory check.
    CheckNotAsked,
    /// Tor did not take a directory fetch.
    FetchRefused,
    /// A directory fetch was not asked.
    FetchNotAsked,
    /// No directory could be counted: the reachability check alone decided.
    DirectoriesUnmatched,
    /// One directory was counted.
    DirectoryCounted,
    /// No descriptor upload began within the descriptor's lifetime.
    DescriptorOverdue,
    /// An upload round open too long was ended.
    RoundStuck,
    /// An upload round ended.
    RoundEnded,
    /// The guard directory could not be made.
    GuardDirectoryUnmade,
    /// The guard manager warned.
    GuardWarning,
    /// The guard state is saved again.
    GuardStateSaved,
    /// A guard pin answered.
    PinAnswered,
    /// The guards are pinned.
    GuardsPinned,
    /// The guard pin failed on the control connection.
    PinControlFailed,
    /// Tor refused the guard pins.
    PinsRefused,
    /// The guards wait for a fuller view of the network.
    GuardsWait,
    /// Guards due for rotation were not replaced.
    RotationNotReplaced,
}

impl LineKind {
    /// The line's words. Fixed: nothing is formatted into them.
    #[must_use]
    pub const fn words(self) -> &'static str {
        match self {
            Self::BinaryRefused => "the Tor binary was refused at a re-check",
            Self::DirectoryUnusable => "Tor's directory could not be made or opened",
            Self::FreeSpaceUnread => "the free space beside Tor's directory could not be read",
            Self::Resumed => "a wait came due late: this machine slept",
            Self::TorStatement => "Tor made a statement",
            Self::ClockEvidence => "Tor gave evidence about this machine's clock",
            Self::DescriptorEvent => "Tor reported a descriptor event",
            Self::DescriptorCopy => "a directory's copy of the descriptor was read",
            Self::NetworkView => "Tor's view of its network changed",
            Self::StopWriteBack => "the write-back at the stop was reported",
            Self::DirectoryRetired => "a Tor directory was retired",
            Self::EarlierWorkEnded => "earlier Tor process work ended abnormally",
            Self::WorkEndedAtStop => "Tor process work ended abnormally at the stop",
            Self::LaunchDiscarded => "a Tor launched for an abandoned request was stopped",
            Self::EventsNotSubscribed => "Tor's events were not subscribed",
            Self::DiskWritesKept => "Tor keeps writing its state to disk",
            Self::Republishing => "the address is being published again",
            Self::NotPublished => "the address was not published",
            Self::Probing => "the reachability check is dialled",
            Self::ProbeDialEnded => "the reachability check's dial ended",
            Self::ProbeArrived => "the reachability check came back",
            Self::SilenceCheckAsked => {
                "nothing came in through the onion for the check's spacing: a reachability check is asked"
            }
            Self::JumpProbeDrawn => "a reachability check is scheduled after a clock jump",
            Self::RefetchTaken => "Tor took the descriptor refetch",
            Self::RefetchRefused => "Tor did not take the descriptor refetch",
            Self::RefetchNotAsked => "the descriptor refetch was not asked",
            Self::CheckDescriptor => "the descriptor was read for the directory check",
            Self::CheckNoDescriptor => "Tor gave no descriptor for the directory check",
            Self::CheckNotAsked => "the descriptor was not asked for the directory check",
            Self::FetchRefused => "Tor did not take a directory fetch",
            Self::FetchNotAsked => "a directory fetch was not asked",
            Self::DirectoriesUnmatched => {
                "no directory could be counted: the reachability check alone decided"
            }
            Self::DirectoryCounted => "a directory was counted",
            Self::DescriptorOverdue => {
                "no descriptor upload began within the descriptor's lifetime"
            }
            Self::RoundStuck => "an upload round open too long was ended",
            Self::RoundEnded => "an upload round ended",
            Self::GuardDirectoryUnmade => "the guard directory could not be made",
            Self::GuardWarning => "the guard state is not kept as it should be",
            Self::GuardStateSaved => "the guard state is saved again",
            Self::PinAnswered => "a guard pin answered",
            Self::GuardsPinned => "the guards are pinned",
            Self::PinControlFailed => "the guard pin failed on the control connection",
            Self::PinsRefused => "Tor refused the guard pins",
            Self::GuardsWait => "the guards wait for a fuller view of the network",
            Self::RotationNotReplaced => "guards due for rotation were not replaced",
        }
    }
}

/// One line of the persona's Tor: its kind and its level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PersonaLine {
    /// What was said.
    pub kind: LineKind,
    /// How loud.
    pub level: LineLevel,
}

/// Whoever writes the persona's Tor lines: the wallet, which has a log.
pub trait PersonaLines: Send + Sync + 'static {
    /// Write `line`.
    fn line(&self, line: PersonaLine);
}

/// Nobody writes the lines.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoLines;

impl PersonaLines for NoLines {
    fn line(&self, _line: PersonaLine) {}
}

/// The line for `said`, and `None` for what the persona never writes: Tor's
/// own log lines, the posture and the progress.
///
/// The match is exhaustive and reads no field, so a new thing the instance
/// can say does not compile until it has a row here, and no row can carry
/// what its value held.
#[must_use]
pub fn persona_line(said: &Said) -> Option<PersonaLine> {
    use LineKind as K;
    use LineLevel::{Debug, Info, Warn};
    let (kind, level) = match said {
        Said::Posture(_) | Said::Progress(_) | Said::TorLog(_) => return None,
        Said::PinRefused(_) => (K::BinaryRefused, Warn),
        Said::RootUnusable(_) => (K::DirectoryUnusable, Warn),
        Said::FreeSpaceUnread { .. } => (K::FreeSpaceUnread, Warn),
        Said::Resumed { .. } => (K::Resumed, Info),
        Said::TorSays(_) => (K::TorStatement, Info),
        Said::ClockEvidence(_) => (K::ClockEvidence, Debug),
        Said::DescriptorEvent { .. } => (K::DescriptorEvent, Debug),
        Said::DescriptorCopy { .. } => (K::DescriptorCopy, Debug),
        Said::NetworkView(_) => (K::NetworkView, Info),
        Said::Kept(_) => (K::StopWriteBack, Info),
        Said::Retirement(_) => (K::DirectoryRetired, Info),
        Said::EarlierWorkEnded(_) => (K::EarlierWorkEnded, Warn),
        Said::WorkEndedAtStop(_) => (K::WorkEndedAtStop, Warn),
        Said::LaunchDiscarded => (K::LaunchDiscarded, Info),
        Said::EventsNotSubscribed(_) => (K::EventsNotSubscribed, Warn),
        Said::DiskWritesKept(_) => (K::DiskWritesKept, Warn),
        Said::Republishing => (K::Republishing, Info),
        Said::NotPublished(_) => (K::NotPublished, Warn),
        Said::Probing => (K::Probing, Info),
        Said::ProbeDialEnded { .. } => (K::ProbeDialEnded, Info),
        Said::ProbeArrived => (K::ProbeArrived, Info),
        Said::JumpProbeDrawn => (K::JumpProbeDrawn, Debug),
        Said::RefetchTaken => (K::RefetchTaken, Info),
        Said::RefetchRefused { .. } => (K::RefetchRefused, Info),
        Said::RefetchNotAsked(_) => (K::RefetchNotAsked, Info),
        Said::CheckDescriptor { .. } => (K::CheckDescriptor, Debug),
        Said::CheckNoDescriptor { .. } => (K::CheckNoDescriptor, Debug),
        Said::CheckNotAsked(_) => (K::CheckNotAsked, Debug),
        Said::FetchRefused { .. } => (K::FetchRefused, Debug),
        Said::FetchNotAsked { .. } => (K::FetchNotAsked, Debug),
        Said::DirectoriesUnmatched => (K::DirectoriesUnmatched, Info),
        Said::DirectoryCounted(_) => (K::DirectoryCounted, Debug),
        Said::DescriptorOverdue => (K::DescriptorOverdue, Info),
        Said::RoundStuck { .. } => (K::RoundStuck, Debug),
        Said::RoundEnded(_) => (K::RoundEnded, Info),
        Said::GuardDirectoryUnmade(_) => (K::GuardDirectoryUnmade, Warn),
        Said::GuardWarning(_) => (K::GuardWarning, Warn),
        Said::GuardStateSaved => (K::GuardStateSaved, Info),
        Said::PinAnswered { .. } => (K::PinAnswered, Info),
        Said::GuardsPinned => (K::GuardsPinned, Info),
        Said::PinControlFailed(_) => (K::PinControlFailed, Info),
        Said::PinsRefused { .. } => (K::PinsRefused, Warn),
        Said::GuardsWait(_) => (K::GuardsWait, Info),
        Said::RotationNotReplaced(_) => (K::RotationNotReplaced, Warn),
    };
    Some(PersonaLine { kind, level })
}
