// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What an instance says (`TOR_SUPERVISOR_LIFT_ROUND.md` §3.5).
//!
//! The instance has no logging of its own. Each thing it says is a [`Said`]
//! variant carrying typed fields, errors as their types, and its host renders
//! it ([`crate::InstanceHost::say`]): the daemon to today's target, level and
//! words, a persona to the subset its log allows.
//!
//! No variant carries an onion address. The daemon's own onion is logged in
//! its [`crate::InstanceHost::inbound`] body; a persona never logs its onion.
//! Fields that are Tor's descriptor events carry the directory and the
//! descriptor's blinded id, never the address the event names. Some carried
//! errors can display an onion id
//! (`AddOnionReplyError::ServiceIdMismatch`): a host that must not log one
//! renders the error's kind, not its `Display` (§3.5 item 3).
//!
//! The probe's delay draw is never said: its point is that no directory can
//! predict the probe, and a line would be one more copy of it.

use std::io;
use std::path::PathBuf;
use std::time::Duration;

use shekyl_tor_control_client::binary::TorBinaryError;
use shekyl_tor_control_client::control::{
    ControlError, HsDescAction, LogEvent, NetworkView, RelayFingerprint,
};
use shekyl_tor_control_client::supervisor::{DirectoryReport, GuardFault, Input, RoundTally};
use shekyl_tor_control_client::vanguard_rotation::{VanguardsError, VanguardsWarning};
use shekyl_tor_status::ManagedTor;

use crate::{
    DaemonTorPublishError, DaemonTorStartError, KeptSave, ProbeDial, Retirement, RootRefused,
};

/// Something the instance says (§3.5). Grouped by what it is about; a host
/// renders every variant.
#[derive(Debug)]
pub enum Said {
    // ---- Lines the node layer renders beside its own part (§3.3) ----
    /// The posture line, with this instance's part of the status as it reads
    /// when the line is asked for.
    Posture(Box<ManagedTor>),
    /// The progress line, likewise.
    Progress(Box<ManagedTor>),

    // ---- The binary and the root ----
    /// A running re-check of the Tor binary refused it. The start's own
    /// refusal is announced by the start and not said here.
    PinRefused(TorBinaryError),
    /// The root could not be made or opened, or a launch could not make its
    /// directory in it: Tor is held, and it is tried again at the next
    /// launch.
    RootUnusable(RootRefused),
    /// The free space beside the root could not be read; Tor starts anyway.
    FreeSpaceUnread {
        /// The root.
        path: PathBuf,
        /// What the system said.
        error: io::Error,
    },

    // ---- Waits ----
    /// A wait came due `late_by` late: the machine slept, and the windows
    /// start again from the wake.
    Resumed {
        /// How late.
        late_by: Duration,
    },

    // ---- Tor's own words ----
    /// One of Tor's own log lines, relayed.
    TorLog(LogEvent),
    /// A statement of Tor's the instance acts on, as it arrives.
    TorSays(Input),
    /// Tor's evidence about this machine's clock, as it arrives.
    ClockEvidence(Input),
    /// This onion's descriptor event.
    DescriptorEvent {
        /// Tor's action.
        action: HsDescAction,
        /// The directory.
        hsdir: Option<RelayFingerprint>,
        /// The descriptor's blinded id.
        descriptor_id: Option<String>,
        /// Tor's reason, when it gave one.
        reason: Option<String>,
    },
    /// A directory's copy of this onion's descriptor, after a fetch. The
    /// descriptor itself is not said.
    DescriptorCopy {
        /// The directory.
        hsdir: Option<RelayFingerprint>,
        /// The descriptor's blinded id.
        descriptor_id: Option<String>,
        /// The copy's revision counter.
        revision_counter: Option<u64>,
    },
    /// Tor's view of its network, when it changed.
    NetworkView(NetworkView),

    // ---- Directories and process work ----
    /// A clean stop's write-back. Only a failure in it is said.
    Kept(KeptSave),
    /// What became of a retired per-boot directory.
    Retirement(Retirement),
    /// The process work before this one ended abnormally.
    EarlierWorkEnded(tokio::task::JoinError),
    /// The process work ended abnormally at the stop.
    WorkEndedAtStop(tokio::task::JoinError),
    /// A Tor launched for a request the instance gave up on is stopped.
    LaunchDiscarded,

    // ---- Control requests ----
    /// Tor's events were not subscribed.
    EventsNotSubscribed(DaemonTorStartError),
    /// Tor's disk writes were not deferred: it keeps writing its state.
    DiskWritesKept(DaemonTorStartError),
    /// The onion is being published again.
    Republishing,
    /// The onion was not published: Tor did not take its removal (the
    /// first half of a publish) or its addition.
    NotPublished(DaemonTorPublishError),

    // ---- The onion probe ----
    /// The probe is dialled.
    Probing,
    /// The probe's dial ended, `elapsed_ms` after it began.
    ProbeDialEnded {
        /// How long the dial took.
        elapsed_ms: u64,
        /// How it ended.
        dial: ProbeDial,
    },
    /// The probe's nonce came back through this onion.
    ProbeArrived,
    /// A probe delay is drawn after Tor's clock jump. The draw is not said.
    JumpProbeDrawn,
    /// After a probe miss, Tor took the descriptor refetch.
    RefetchTaken,
    /// After a probe miss, Tor did not take the refetch.
    RefetchRefused {
        /// Tor's reply status.
        status: u16,
    },
    /// After a probe miss, the refetch was not asked.
    RefetchNotAsked(DaemonTorStartError),

    // ---- The directory check ----
    /// This onion's current descriptor, for the check.
    CheckDescriptor {
        /// Its blinded id.
        descriptor_id: String,
        /// Its revision counter.
        revision_counter: u64,
    },
    /// Tor gave no descriptor for this onion: the check counts nothing.
    CheckNoDescriptor {
        /// Tor's reply status.
        status: u16,
    },
    /// This onion's descriptor was not asked.
    CheckNotAsked(DaemonTorStartError),
    /// Tor did not take a directory fetch.
    FetchRefused {
        /// Tor's reply status.
        status: u16,
        /// The directory.
        hsdir: RelayFingerprint,
    },
    /// A directory fetch was not asked.
    FetchNotAsked {
        /// The directory.
        hsdir: RelayFingerprint,
        /// Why.
        error: DaemonTorStartError,
    },
    /// No directory the last upload round reached holds the descriptor
    /// Tor's client asks for: the probe alone decided.
    DirectoriesUnmatched,
    /// The descriptor at one directory, as the check counted it.
    DirectoryCounted(DirectoryReport),
    /// No descriptor upload began within the descriptor's lifetime.
    DescriptorOverdue,

    // ---- Upload rounds ----
    /// A round open for five minutes is ended.
    RoundStuck {
        /// Events the sink has dropped so far.
        events_dropped: u64,
    },
    /// A round ended.
    RoundEnded(RoundTally),

    // ---- A persistent onion's guards ----
    /// The guard directory could not be made: the guards cannot be kept
    /// across a restart.
    GuardDirectoryUnmade(io::Error),
    /// The guard manager's warning, when it changed.
    GuardWarning(VanguardsWarning),
    /// The guard state is saved again: the warning cleared.
    GuardStateSaved,
    /// A guard pin answered, `took_ms` after it was sent.
    PinAnswered {
        /// How long it took.
        took_ms: u64,
    },
    /// The second-layer guards are pinned.
    GuardsPinned,
    /// The pin failed on the control connection: Tor is started again.
    PinControlFailed(ControlError),
    /// Tor refused the guard pins: the onion is not published on unpinned
    /// guards, and the pin is asked again.
    PinsRefused {
        /// Tor's reply status.
        status: u16,
    },
    /// The guards wait for a fuller view of the network.
    GuardsWait(VanguardsError),
    /// Guards due for rotation were not replaced.
    RotationNotReplaced(GuardFault),
}
