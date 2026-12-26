// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The daemon's rendering of what its managed Tor says
//! (`TOR_SUPERVISOR_LIFT_ROUND.md` §3.5): each [`Said`] to the target, level
//! and words the driver logged before the lift. The posture and progress
//! lines are the node layer's to render, beside its own part of the status
//! (§3.3), so they are handed to it.
//!
//! This module's test rows pin every variant against the words the driver
//! logged before the lift.

use std::time::Duration;

use shekyl_tor_control_client::control::{LogEvent, LogSeverity};
use shekyl_tor_control_client::supervisor::GuardFault;
use shekyl_tor_control_client::vanguard_rotation::VanguardsError;
use shekyl_tor_supervisor::{
    CacheSave, KeptLog, KeptSave, ProbeDial, Retirement, Said, TombstoneEnd,
};

use super::node::actor::{Line, NodeArrival, NodePoster};
use super::pin_refusal_line;

/// Say `said` in the daemon's log, or hand a posture or progress line to the
/// node layer behind `node`.
pub(super) fn say(said: Said, node: &NodePoster) {
    match said {
        Said::Posture(tor) => node.post(NodeArrival::Speak {
            line: Line::Posture,
            tor,
        }),
        Said::Progress(tor) => node.post(NodeArrival::Speak {
            line: Line::Progress,
            tor,
        }),
        Said::PinRefused(error) => {
            tracing::warn!(target: "global", "{}", pin_refusal_line(&error));
        }
        Said::RootUnusable(refused) => tracing::warn!(
            target: "global",
            "{refused}. {}; Tor is held and tried again",
            refused.remedy()
        ),
        Said::FreeSpaceUnread { path, error } => tracing::warn!(
            target: "global",
            path = %path.display(),
            %error,
            "the free space for Tor's data directory could not be read; starting Tor anyway"
        ),
        Said::Resumed { late_by } => say_resumed(late_by),
        Said::TorLog(line) => say_tor_log(&line),
        Said::TorSays(input) => tracing::info!(target: "tor", "Tor says {input:?}"),
        Said::ClockEvidence(input) => {
            tracing::debug!(target: "tor", "Tor's clock evidence {input:?}");
        }
        Said::DescriptorEvent {
            action,
            hsdir,
            descriptor_id,
            reason,
        } => tracing::debug!(
            target: "tor",
            action = ?action,
            hsdir = ?hsdir,
            descriptor_id = ?descriptor_id,
            reason = ?reason,
            "Tor's descriptor event"
        ),
        Said::DescriptorCopy {
            hsdir,
            descriptor_id,
            revision_counter,
        } => tracing::debug!(
            target: "tor",
            hsdir = ?hsdir,
            descriptor_id = ?descriptor_id,
            revision_counter = ?revision_counter,
            "a directory's copy of this onion's descriptor"
        ),
        Said::NetworkView(view) => tracing::info!(
            target: "tor",
            network_liveness = ?view.liveness,
            circuit_established = ?view.circuits,
            "Tor's view of its network"
        ),
        Said::Kept(saved) => say_kept(&saved),
        Said::Retirement(retirement) => say_retirement(&retirement),
        Said::EarlierWorkEnded(error) => {
            tracing::warn!(target: "tor", "Tor's previous process work ended abnormally: {error}");
        }
        Said::WorkEndedAtStop(error) => {
            tracing::warn!(target: "tor", "Tor's process work ended abnormally at the stop: {error}");
        }
        Said::LaunchDiscarded => tracing::info!(
            target: "tor",
            "a Tor launched for a request the supervisor gave up on is stopped"
        ),
        Said::EventsNotSubscribed(error) => {
            tracing::warn!(target: "global", "Tor events were not subscribed ({error})");
        }
        Said::DiskWritesKept(error) => {
            tracing::warn!(target: "global", "leaving Tor writing its state ({error})");
        }
        Said::Republishing => tracing::info!(target: "tor", "publishing this node's onion again"),
        Said::NotPublished(error) => {
            tracing::warn!(target: "global", "the onion was not published ({error})");
        }
        Said::Probing => tracing::info!(target: "tor", "probing this node's onion"),
        Said::ProbeDialEnded { elapsed_ms, dial } => say_probe_dial(elapsed_ms, &dial),
        Said::ProbeArrived => tracing::info!(target: "tor", "this node's onion probe arrived"),
        Said::JumpProbeDrawn => {
            tracing::debug!(target: "tor", "a probe delay is drawn after Tor's clock jump");
        }
        Said::RefetchTaken => tracing::info!(
            target: "tor",
            "the onion probe missed; Tor refetches this node's descriptor"
        ),
        Said::RefetchRefused { status } => tracing::info!(
            target: "tor",
            status,
            "the onion probe missed; Tor did not take the refetch"
        ),
        Said::RefetchNotAsked(error) => tracing::info!(
            target: "tor",
            "the onion probe missed; the refetch was not asked ({error})"
        ),
        Said::CheckDescriptor {
            descriptor_id,
            revision_counter,
        } => tracing::debug!(
            target: "tor",
            descriptor_id = %descriptor_id,
            revision_counter,
            "this onion's current descriptor, for the directory check"
        ),
        Said::CheckNoDescriptor { status } => tracing::debug!(
            target: "tor",
            status,
            "Tor gave no descriptor for this onion; the check counts nothing and the probe alone decides"
        ),
        Said::CheckNotAsked(error) => {
            tracing::debug!(target: "tor", "this onion's descriptor was not asked ({error})");
        }
        Said::FetchRefused { status, hsdir } => tracing::debug!(
            target: "tor",
            status,
            ?hsdir,
            "Tor did not take the directory fetch"
        ),
        Said::FetchNotAsked { hsdir, error } => {
            tracing::debug!(target: "tor", ?hsdir, "the directory fetch was not asked ({error})");
        }
        Said::DirectoriesUnmatched => tracing::info!(
            target: "tor",
            "no directory the last upload round reached holds the descriptor Tor's client asks for; the probe alone decided"
        ),
        Said::DirectoryCounted(line) => tracing::debug!(
            target: "tor",
            hsdir = ?line.hsdir,
            upload = ?line.upload,
            answer = ?line.answer,
            counted = ?line.counted,
            "this onion's descriptor at one directory, as the directory check counted it"
        ),
        Said::DescriptorOverdue => tracing::info!(
            target: "tor",
            "no descriptor upload began within the descriptor's lifetime"
        ),
        Said::RoundStuck { events_dropped } => tracing::debug!(
            target: "tor",
            events_dropped,
            "a descriptor upload round has been open for five minutes; ending it"
        ),
        Said::RoundEnded(tally) => tracing::info!(
            target: "tor",
            uploaded = tally.uploaded,
            refused = tally.refused,
            begun = tally.begun,
            "descriptor round: ended"
        ),
        Said::GuardDirectoryUnmade(error) => tracing::warn!(
            target: "tor",
            "this onion's guard directory could not be made, so its guards cannot be kept across a restart: {error}"
        ),
        Said::GuardWarning(warning) => tracing::warn!(target: "tor", "{warning}"),
        Said::GuardStateSaved => {
            tracing::info!(target: "tor", "this onion's guard state is saved again");
        }
        Said::PinAnswered { took_ms } => {
            tracing::info!(target: "tor", took_ms, "this onion's guard pin answered");
        }
        Said::GuardsPinned => {
            tracing::info!(target: "tor", "this onion's second-layer guards are pinned");
        }
        Said::PinControlFailed(error) => tracing::info!(
            target: "tor",
            "pinning this onion's guards failed on the control connection, so Tor is started again: {error}"
        ),
        Said::PinsRefused { status } => tracing::warn!(
            target: "tor",
            status,
            "Tor refused this onion's guard pins; the onion is not published on unpinned guards, and the pin is asked again"
        ),
        Said::GuardsWait(error) => say_guards_wait(&error),
        Said::RotationNotReplaced(fault) => say_rotation_not_replaced(fault),
    }
}

/// Say once that a wait came due `late_by` late: the machine slept. The
/// managed Tor's loop says it for its own windows; with no managed Tor, the
/// node layer says it for its own.
pub(super) fn say_resumed(late_by: Duration) {
    // Milliseconds, not whole seconds: a wake 10 s and a fraction late is
    // past the threshold, and whole seconds would record it as the
    // threshold itself.
    let late_by_ms = u64::try_from(late_by.as_millis()).unwrap_or(u64::MAX);
    tracing::info!(
        target: "tor",
        late_by_ms,
        "a timer the supervisor was waiting on came due late: this machine slept, and its windows start again from the wake"
    );
}

/// Tor's log line in the daemon's log, under `tor` at Tor's severity
/// (§4.10). `TSR-M9` found no onion address in these lines at `notice`.
fn say_tor_log(line: &LogEvent) {
    let text = tor_log_text(&line.message);
    match line.severity {
        LogSeverity::Notice => tracing::info!(target: "tor", "Tor: {text}"),
        LogSeverity::Warn => tracing::warn!(target: "tor", "Tor: {text}"),
        LogSeverity::Err => tracing::error!(target: "tor", "Tor: {text}"),
    }
}

/// Tor's text with every control character replaced: the text can carry what
/// relays sent, and the daemon's log is read in a terminal.
fn tor_log_text(message: &str) -> String {
    message
        .chars()
        .map(|c| {
            if c.is_control() {
                char::REPLACEMENT_CHARACTER
            } else {
                c
            }
        })
        .collect()
}

/// Say a clean stop's write-back when it failed. The next start then fetches
/// the network directory again, or keeps the guards saved before this stop.
fn say_kept(saved: &KeptSave) {
    if let CacheSave::Failed(error) = &saved.cache {
        tracing::warn!(
            target: "global",
            "Tor's directory cache was not saved ({error}); the next start fetches the network directory again"
        );
    }
    if let Some(CacheSave::Failed(error)) = &saved.guards {
        tracing::warn!(
            target: "global",
            "this onion's Tor guards were not saved ({error}); the next start keeps the guards saved before"
        );
    }
}

/// Say what became of a retired directory. Tor's kept log is where a run
/// looks for why Tor stopped (§4.10); a failure leaves the next start's sweep
/// to finish.
fn say_retirement(retirement: &Retirement) {
    match &retirement.log {
        KeptLog::Kept(path) => tracing::info!(
            target: "tor",
            "Tor's log is kept at {}",
            path.display()
        ),
        KeptLog::Absent => {}
        KeptLog::NotMoved(error) => tracing::warn!(
            target: "tor",
            "Tor's log was not kept ({error}); it is removed with Tor's directory"
        ),
    }
    match &retirement.tombstone {
        TombstoneEnd::Deleted => {}
        TombstoneEnd::Outlived(path) => tracing::debug!(
            target: "tor",
            "Tor's old directory {} is still being deleted; the next start removes what is left",
            path.display()
        ),
        TombstoneEnd::NotDeleted(path, error) => tracing::warn!(
            target: "tor",
            "Tor's old directory {} was not deleted ({error}); the next start tries again",
            path.display()
        ),
        TombstoneEnd::NotRenamed(error) => tracing::warn!(
            target: "tor",
            "Tor's directory was not renamed for deletion ({error}); the next start removes it"
        ),
    }
}

/// The probe's dial, ended.
fn say_probe_dial(elapsed_ms: u64, dial: &ProbeDial) {
    match dial {
        ProbeDial::Delivered => {
            tracing::info!(
                target: "tor",
                elapsed_ms,
                "the onion probe's request was delivered"
            );
        }
        other => {
            tracing::info!(
                target: "tor",
                elapsed_ms,
                "the onion probe's dial ended: {other:?}"
            );
        }
    }
}

/// The guards wait for a fuller view of the network.
fn say_guards_wait(error: &VanguardsError) {
    tracing::info!(
        target: "tor",
        "this onion's guards wait for a fuller view of the network: {error}"
    );
}

/// A rotation on a pinned Tor did not take.
fn say_rotation_not_replaced(fault: GuardFault) {
    let why = match fault {
        GuardFault::Refused => "Tor refused the new pins",
        GuardFault::Unfilled => "Tor's view of the network could not fill the set",
    };
    tracing::warn!(
        target: "tor",
        "this onion's guards due for rotation were not replaced ({why}); it keeps serving on the guards Tor confirmed, and the rotation is asked again"
    );
}

/// What `said` writes to the daemon's log, one line per event.
#[cfg(test)]
pub(super) fn rendered(said: Said) -> String {
    let (_owner, inbox) = super::node::actor::node_inbox();
    let node = inbox.poster();
    shekyl_test_log::logged(tracing::Level::TRACE, || say(said, &node))
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::path::PathBuf;
    use std::time::Duration;

    use shekyl_tor_control_client::binary::TorBinaryError;
    use shekyl_tor_control_client::control::{
        ControlError, HsDescAction, LogEvent, LogSeverity, NetworkView, RelayFingerprint, Reported,
        UploadEnd,
    };
    use shekyl_tor_control_client::supervisor::{
        Core, Counted, DirectoryAnswer, DirectoryReport, GuardFault, Input, Policy, RoundTally,
    };
    use shekyl_tor_control_client::vanguard_rotation::{VanguardsError, VanguardsWarning};
    use shekyl_tor_supervisor::{
        CacheSave, DaemonTorPublishError, DaemonTorStartError, KeptLog, KeptSave, ProbeDial,
        Retirement, RootRefused, Said, TombstoneEnd,
    };

    use super::super::node::actor::{node_inbox, Line, NodeArrival, NodeWoken};
    use super::{rendered, say};

    /// Each variant's place in the table. Exhaustive, so a new variant does
    /// not compile until it has one, and the table test then fails until it
    /// has a row.
    fn index(said: &Said) -> usize {
        match said {
            Said::Posture(_) => 0,
            Said::Progress(_) => 1,
            Said::PinRefused(_) => 2,
            Said::RootUnusable(_) => 3,
            Said::FreeSpaceUnread { .. } => 4,
            Said::Resumed { .. } => 5,
            Said::TorLog(_) => 6,
            Said::TorSays(_) => 7,
            Said::ClockEvidence(_) => 8,
            Said::DescriptorEvent { .. } => 9,
            Said::DescriptorCopy { .. } => 10,
            Said::NetworkView(_) => 11,
            Said::Kept(_) => 12,
            Said::Retirement(_) => 13,
            Said::EarlierWorkEnded(_) => 14,
            Said::WorkEndedAtStop(_) => 15,
            Said::LaunchDiscarded => 16,
            Said::EventsNotSubscribed(_) => 17,
            Said::DiskWritesKept(_) => 18,
            Said::Republishing => 19,
            Said::NotPublished(_) => 20,
            Said::Probing => 21,
            Said::ProbeDialEnded { .. } => 22,
            Said::ProbeArrived => 23,
            Said::JumpProbeDrawn => 24,
            Said::RefetchTaken => 25,
            Said::RefetchRefused { .. } => 26,
            Said::RefetchNotAsked(_) => 27,
            Said::CheckDescriptor { .. } => 28,
            Said::CheckNoDescriptor { .. } => 29,
            Said::CheckNotAsked(_) => 30,
            Said::FetchRefused { .. } => 31,
            Said::FetchNotAsked { .. } => 32,
            Said::DirectoriesUnmatched => 33,
            Said::DirectoryCounted(_) => 34,
            Said::DescriptorOverdue => 35,
            Said::RoundStuck { .. } => 36,
            Said::RoundEnded(_) => 37,
            Said::GuardDirectoryUnmade(_) => 38,
            Said::GuardWarning(_) => 39,
            Said::GuardStateSaved => 40,
            Said::PinAnswered { .. } => 41,
            Said::GuardsPinned => 42,
            Said::PinControlFailed(_) => 43,
            Said::PinsRefused { .. } => 44,
            Said::GuardsWait(_) => 45,
            Said::RotationNotReplaced(_) => 46,
        }
    }

    /// Every variant the daemon writes to its log.
    const LOGGED: usize = 45;

    /// A cancelled task's error, which is the only kind a test can make
    /// without a panic.
    fn join_error() -> tokio::task::JoinError {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime");
        runtime.block_on(async {
            let task = tokio::spawn(std::future::pending::<()>());
            task.abort();
            task.await.expect_err("an aborted task")
        })
    }

    fn hsdir() -> RelayFingerprint {
        RelayFingerprint::from_bytes([0xab; 20])
    }

    /// The rows: each variant, and the lines the driver wrote for it before
    /// the lift, word for word (`TOR_SUPERVISOR_LIFT_ROUND.md` §3.5). The
    /// literal of each line is the origin/dev source's; a value's own text
    /// (an error's display, a field's debug) is read from the value.
    #[allow(clippy::too_many_lines)]
    fn rows() -> Vec<(Said, Vec<String>)> {
        let io_error = || io::Error::other("the disk said no");
        let path = PathBuf::from("/srv/data/tor/tor-data-1");
        let start_error = || DaemonTorStartError::Control(ControlError::Timeout);
        let publish_error = || DaemonTorPublishError::Control(ControlError::Timeout);
        let start_text = start_error().to_string();
        let publish_text = publish_error().to_string();
        let refused = TorBinaryError::NotExecutable(PathBuf::from("/srv/tor/tor"));
        let refusal = super::super::pin_refusal_line(&refused);
        let earlier = join_error();
        let earlier_text = earlier.to_string();
        let at_stop = join_error();
        let at_stop_text = at_stop.to_string();
        let warning = VanguardsWarning::StateUnusable("a truncated state file".to_owned());
        let warning_text = warning.to_string();
        let wait = VanguardsError::ConsensusRefused { status: 551 };
        let wait_text = wait.to_string();
        let hsdir_debug = format!("{:?}", Some(hsdir()));
        let report = DirectoryReport {
            hsdir: hsdir(),
            upload: UploadEnd::Uploaded,
            answer: Some(DirectoryAnswer::NotFound),
            counted: Counted::Missing,
        };
        let report_fields = format!(
            "hsdir={:?} upload={:?} answer={:?} counted={:?}",
            report.hsdir, report.upload, report.answer, report.counted
        );
        let root = RootRefused::Unusable {
            path: PathBuf::from("/srv/data/tor"),
            source: io_error(),
        };
        let root_text = format!("{root}. {}; Tor is held and tried again", root.remedy());
        let s = str::to_owned;
        vec![
            (Said::PinRefused(refused), vec![format!("WARN global: {refusal}")]),
            // New at the lift: the claim of the root (§0.3 item 8).
            (Said::RootUnusable(root), vec![format!("WARN global: {root_text}")]),
            (
                Said::FreeSpaceUnread { path: path.clone(), error: io_error() },
                vec![format!(
                    "WARN global: the free space for Tor's data directory could not be read; starting Tor anyway path={} error=the disk said no",
                    path.display()
                )],
            ),
            (
                Said::Resumed { late_by: Duration::from_millis(10_500) },
                vec![s("INFO tor: a timer the supervisor was waiting on came due late: this machine slept, and its windows start again from the wake late_by_ms=10500")],
            ),
            (
                Said::TorLog(LogEvent { severity: LogSeverity::Warn, message: s("Problem bootstrapping.") }),
                vec![s("WARN tor: Tor: Problem bootstrapping.")],
            ),
            (Said::TorSays(Input::ControlEnded), vec![s("INFO tor: Tor says ControlEnded")]),
            (
                Said::ClockEvidence(Input::ControlEnded),
                vec![s("DEBUG tor: Tor's clock evidence ControlEnded")],
            ),
            (
                Said::DescriptorEvent {
                    action: HsDescAction::Uploaded,
                    hsdir: Some(hsdir()),
                    descriptor_id: Some(s("blinded")),
                    reason: None,
                },
                vec![format!("DEBUG tor: Tor's descriptor event action=Uploaded hsdir={hsdir_debug} descriptor_id=Some(\"blinded\") reason=None")],
            ),
            (
                Said::DescriptorCopy {
                    hsdir: Some(hsdir()),
                    descriptor_id: Some(s("blinded")),
                    revision_counter: Some(7),
                },
                vec![format!("DEBUG tor: a directory's copy of this onion's descriptor hsdir={hsdir_debug} descriptor_id=Some(\"blinded\") revision_counter=Some(7)")],
            ),
            (
                Said::NetworkView(NetworkView { liveness: Reported::Yes, circuits: Reported::No }),
                vec![s("INFO tor: Tor's view of its network network_liveness=Yes circuit_established=No")],
            ),
            (
                Said::Kept(KeptSave {
                    cache: CacheSave::Failed(io_error()),
                    guards: Some(CacheSave::Failed(io_error())),
                }),
                vec![
                    s("WARN global: Tor's directory cache was not saved (the disk said no); the next start fetches the network directory again"),
                    s("WARN global: this onion's Tor guards were not saved (the disk said no); the next start keeps the guards saved before"),
                ],
            ),
            (
                Said::Retirement(Retirement {
                    log: KeptLog::Kept(path.clone()),
                    tombstone: TombstoneEnd::NotDeleted(path.clone(), io_error()),
                }),
                vec![
                    format!("INFO tor: Tor's log is kept at {}", path.display()),
                    format!("WARN tor: Tor's old directory {} was not deleted (the disk said no); the next start tries again", path.display()),
                ],
            ),
            (
                Said::Retirement(Retirement {
                    log: KeptLog::NotMoved(io_error()),
                    tombstone: TombstoneEnd::Outlived(path.clone()),
                }),
                vec![
                    s("WARN tor: Tor's log was not kept (the disk said no); it is removed with Tor's directory"),
                    format!("DEBUG tor: Tor's old directory {} is still being deleted; the next start removes what is left", path.display()),
                ],
            ),
            (
                Said::Retirement(Retirement {
                    log: KeptLog::Absent,
                    tombstone: TombstoneEnd::NotRenamed(io_error()),
                }),
                vec![s("WARN tor: Tor's directory was not renamed for deletion (the disk said no); the next start removes it")],
            ),
            (
                Said::EarlierWorkEnded(earlier),
                vec![format!("WARN tor: Tor's previous process work ended abnormally: {earlier_text}")],
            ),
            (
                Said::WorkEndedAtStop(at_stop),
                vec![format!("WARN tor: Tor's process work ended abnormally at the stop: {at_stop_text}")],
            ),
            (
                Said::LaunchDiscarded,
                vec![s("INFO tor: a Tor launched for a request the supervisor gave up on is stopped")],
            ),
            (
                Said::EventsNotSubscribed(start_error()),
                vec![format!("WARN global: Tor events were not subscribed ({start_text})")],
            ),
            (
                Said::DiskWritesKept(start_error()),
                vec![format!("WARN global: leaving Tor writing its state ({start_text})")],
            ),
            (Said::Republishing, vec![s("INFO tor: publishing this node's onion again")]),
            (
                Said::NotPublished(publish_error()),
                vec![format!("WARN global: the onion was not published ({publish_text})")],
            ),
            (Said::Probing, vec![s("INFO tor: probing this node's onion")]),
            (
                Said::ProbeDialEnded { elapsed_ms: 812, dial: ProbeDial::Delivered },
                vec![s("INFO tor: the onion probe's request was delivered elapsed_ms=812")],
            ),
            (
                Said::ProbeDialEnded { elapsed_ms: 812, dial: ProbeDial::Refused { reply: 5 } },
                vec![s("INFO tor: the onion probe's dial ended: Refused { reply: 5 } elapsed_ms=812")],
            ),
            (Said::ProbeArrived, vec![s("INFO tor: this node's onion probe arrived")]),
            (
                Said::JumpProbeDrawn,
                vec![s("DEBUG tor: a probe delay is drawn after Tor's clock jump")],
            ),
            (
                Said::RefetchTaken,
                vec![s("INFO tor: the onion probe missed; Tor refetches this node's descriptor")],
            ),
            (
                Said::RefetchRefused { status: 552 },
                vec![s("INFO tor: the onion probe missed; Tor did not take the refetch status=552")],
            ),
            (
                Said::RefetchNotAsked(start_error()),
                vec![format!("INFO tor: the onion probe missed; the refetch was not asked ({start_text})")],
            ),
            (
                Said::CheckDescriptor { descriptor_id: s("blinded"), revision_counter: 7 },
                vec![s("DEBUG tor: this onion's current descriptor, for the directory check descriptor_id=blinded revision_counter=7")],
            ),
            (
                Said::CheckNoDescriptor { status: 552 },
                vec![s("DEBUG tor: Tor gave no descriptor for this onion; the check counts nothing and the probe alone decides status=552")],
            ),
            (
                Said::CheckNotAsked(start_error()),
                vec![format!("DEBUG tor: this onion's descriptor was not asked ({start_text})")],
            ),
            (
                Said::FetchRefused { status: 552, hsdir: hsdir() },
                vec![format!("DEBUG tor: Tor did not take the directory fetch status=552 hsdir={:?}", hsdir())],
            ),
            (
                Said::FetchNotAsked { hsdir: hsdir(), error: start_error() },
                vec![format!("DEBUG tor: the directory fetch was not asked ({start_text}) hsdir={:?}", hsdir())],
            ),
            (
                Said::DirectoriesUnmatched,
                vec![s("INFO tor: no directory the last upload round reached holds the descriptor Tor's client asks for; the probe alone decided")],
            ),
            (
                Said::DirectoryCounted(report),
                vec![format!("DEBUG tor: this onion's descriptor at one directory, as the directory check counted it {report_fields}")],
            ),
            (
                Said::DescriptorOverdue,
                vec![s("INFO tor: no descriptor upload began within the descriptor's lifetime")],
            ),
            (
                Said::RoundStuck { events_dropped: 3 },
                vec![s("DEBUG tor: a descriptor upload round has been open for five minutes; ending it events_dropped=3")],
            ),
            (
                Said::RoundEnded(RoundTally { uploaded: 6, refused: 1, begun: 8 }),
                vec![s("INFO tor: descriptor round: ended uploaded=6 refused=1 begun=8")],
            ),
            (
                Said::GuardDirectoryUnmade(io_error()),
                vec![s("WARN tor: this onion's guard directory could not be made, so its guards cannot be kept across a restart: the disk said no")],
            ),
            (Said::GuardWarning(warning), vec![format!("WARN tor: {warning_text}")]),
            (
                Said::GuardStateSaved,
                vec![s("INFO tor: this onion's guard state is saved again")],
            ),
            (
                Said::PinAnswered { took_ms: 12_345 },
                vec![s("INFO tor: this onion's guard pin answered took_ms=12345")],
            ),
            (
                Said::GuardsPinned,
                vec![s("INFO tor: this onion's second-layer guards are pinned")],
            ),
            (
                Said::PinControlFailed(ControlError::Timeout),
                vec![format!("INFO tor: pinning this onion's guards failed on the control connection, so Tor is started again: {}", ControlError::Timeout)],
            ),
            (
                Said::PinsRefused { status: 552 },
                vec![s("WARN tor: Tor refused this onion's guard pins; the onion is not published on unpinned guards, and the pin is asked again status=552")],
            ),
            (
                Said::GuardsWait(wait),
                vec![format!("INFO tor: this onion's guards wait for a fuller view of the network: {wait_text}")],
            ),
            (
                Said::RotationNotReplaced(GuardFault::Refused),
                vec![s("WARN tor: this onion's guards due for rotation were not replaced (Tor refused the new pins); it keeps serving on the guards Tor confirmed, and the rotation is asked again")],
            ),
            (
                Said::RotationNotReplaced(GuardFault::Unfilled),
                vec![s("WARN tor: this onion's guards due for rotation were not replaced (Tor's view of the network could not fill the set); it keeps serving on the guards Tor confirmed, and the rotation is asked again")],
            ),
        ]
    }

    /// **Every `Said` renders to the target, level and words the driver
    /// logged before the lift** (§3.5), one row per variant, each line
    /// compared whole. A variant with no row fails, as does any edit to a
    /// line's words, level, target or fields. `RootUnusable` is the one line
    /// the lift adds (§0.3 item 8).
    #[test]
    fn every_said_renders_as_the_driver_logged_it() {
        let rows = rows();
        let mut covered: Vec<usize> = rows.iter().map(|(said, _)| index(said)).collect();
        covered.sort_unstable();
        covered.dedup();
        let logged: Vec<usize> = (2..2 + LOGGED).collect();
        assert_eq!(covered, logged, "a variant the daemon logs has no row");
        for (said, expected) in rows {
            let label = format!("{said:?}");
            let out = rendered(said);
            let lines: Vec<&str> = out.lines().map(str::trim).collect();
            assert_eq!(lines, expected, "{label}");
        }
    }

    /// **The posture and progress lines go to the node layer, not the log**
    /// (§3.3): each arrives there as an ask for its line, with the
    /// instance's part of the status, and nothing is logged. Red edit:
    /// render either line in the driver.
    #[test]
    fn the_posture_and_progress_lines_go_to_the_node_layer() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let tor = || {
            let (core, _) = Core::start(Policy::provisional(), 0);
            Box::new(core.view(0))
        };
        for (said, line) in [
            (Said::Posture(tor()), Line::Posture),
            (Said::Progress(tor()), Line::Progress),
        ] {
            let (_owner, mut inbox) = node_inbox();
            let node = inbox.poster();
            let out = shekyl_test_log::logged(tracing::Level::TRACE, || say(said, &node));
            assert!(out.is_empty(), "{line:?} was logged: {out}");
            let arrived = runtime.block_on(inbox.wait());
            assert!(
                matches!(&arrived, NodeWoken::Arrived(NodeArrival::Speak { line: asked, .. }) if *asked == line),
                "{arrived:?}"
            );
        }
    }
    /// Tor's log lines reach the daemon's log under `tor`, each at Tor's own
    /// severity (§4.10). Red edit: log every line at `info`, and the warning
    /// and the error read as notices.
    #[test]
    fn tors_log_lines_reach_the_daemons_log_at_tors_severity() {
        let line = |severity, message: &str| LogEvent {
            severity,
            message: message.to_owned(),
        };
        let out = shekyl_test_log::logged(tracing::Level::TRACE, || {
            super::say_tor_log(&line(LogSeverity::Notice, "Bootstrapped 100% (done): Done"));
            super::say_tor_log(&line(LogSeverity::Warn, "Problem bootstrapping."));
            super::say_tor_log(&line(LogSeverity::Err, "Couldn't open file for 'Log'"));
        });
        let lines: Vec<&str> = out.lines().map(str::trim).collect();
        assert_eq!(
            lines,
            vec![
                "INFO tor: Tor: Bootstrapped 100% (done): Done",
                "WARN tor: Tor: Problem bootstrapping.",
                "ERROR tor: Tor: Couldn't open file for 'Log'",
            ]
        );
    }

    /// A control character in Tor's text, which can carry what a relay sent,
    /// does not reach the log as itself. Red edit: log the text as Tor sent
    /// it, and the escape sequence is in the log.
    #[test]
    fn a_control_character_in_tors_text_is_replaced() {
        let out = shekyl_test_log::logged(tracing::Level::TRACE, || {
            super::say_tor_log(&LogEvent {
                severity: LogSeverity::Notice,
                message: "relay \u{1b}[31mred\u{7} said hi".to_owned(),
            });
        });
        assert!(!out.chars().any(|c| c.is_control() && c != '\n'), "{out:?}");
        assert!(
            out.contains("relay \u{fffd}[31mred\u{fffd} said hi"),
            "{out:?}"
        );
    }
}
