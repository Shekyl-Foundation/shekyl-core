// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The managed Tor's status in the wire's shape
//! (`docs/design/TOR_STATUS_CRATE.md` §5).
//!
//! [`managed`] is the one place the managed Tor's typed read becomes
//! `shekyl_tor_status::ManagedTor`, the `tor` part of the node's status. The
//! daemon's node layer composes that part with its own (the posture, what
//! the node's transactions do, what it syncs over, the quiet line): two
//! answers, each read by its owner (`TOR_SUPERVISOR_LIFT_ROUND.md` §3.3).
//! The clock readings here (when the state began, when the onion's state
//! began, when the last probe came back) become ages at `now`, the moment
//! the managed Tor is asked, on the clock its own windows run on: awake time
//! (IG-Q93, IG-Q96). One age is not this node's own wait: a `Reachable`
//! onion's is the age of its evidence, and the evidence aged through every
//! sleep since, so that age adds the machine's sleep since the probe came
//! back ([`evidence_age`]; Rick, 2026-12-05). Nothing it returns is a
//! clock reading. The bootstrap's
//! figures are a reading taken at the last sample and cross as they were
//! taken.

use shekyl_timing_engine::Asleep;
use shekyl_tor_status as wire;

use super::posture::{
    BootstrapPace, Carriage, Cause, Directories, Inbound, InboundCause, ReportedSkew, Shown, Status,
};

const NANOS_PER_SECOND: u64 = 1_000_000_000;

/// Whole seconds from `since` to `now`, both in the core's clock: how every
/// part of the status turns a clock reading into an age at its read.
#[must_use]
pub fn age(since: u64, now: u64) -> u64 {
    now.saturating_sub(since) / NANOS_PER_SECOND
}

/// Whole seconds since evidence taken at `evidence_at`, with the machine's
/// sleep total `taken` then: the awake time to `now`, and the sleep to
/// `asleep`, the total at the read.
#[must_use]
pub fn evidence_age(evidence_at: u64, taken: Asleep, now: u64, asleep: Asleep) -> u64 {
    now.saturating_sub(evidence_at)
        .saturating_add(asleep.since(taken))
        / NANOS_PER_SECOND
}

/// `status`, read at `now` with the machine's sleep total `asleep`, in the
/// wire's shape: the `tor` part of the node's status.
#[must_use]
pub fn managed(status: &Status, now: u64, asleep: Asleep) -> wire::ManagedTor {
    // The bootstrap is spoken of while the state is bootstrapping and while
    // a reading stands; the percent is on the wire exactly then, because
    // the renderer reads it then.
    let speaks_bootstrap = status.bootstrap.is_some() || status.shown == Shown::Bootstrapping;
    wire::ManagedTor {
        state: match status.shown {
            Shown::Restarting => wire::TorState::Restarting,
            Shown::RestartingHeld => wire::TorState::Waiting,
            Shown::Bootstrapping => wire::TorState::Bootstrapping,
            Shown::Usable => wire::TorState::Usable,
            Shown::Degraded => wire::TorState::Impaired,
        },
        cause: wire_cause(&status.cause),
        age: age(status.since, now),
        respawn_count: status.respawn_count,
        progress: speaks_bootstrap.then_some(status.progress),
        flagged: status.cause == Cause::DangerousVersion,
        // The fixes are advice about the host's own settings, which only the
        // host holds. The daemon's node layer fills them when it composes
        // the node's status (`TOR_SUPERVISOR_LIFT_ROUND.md` §0.3 item 8).
        fix: Vec::new(),
        onion: onion(status.inbound, now, asleep),
        bootstrap: status.bootstrap.map(|line| wire::Bootstrap {
            pace: match status.pace {
                Some(BootstrapPace::Advancing) => wire::Pace::Advancing,
                Some(BootstrapPace::SlowButNormal) => wire::Pace::Slow,
                Some(BootstrapPace::Stalled) => wire::Pace::Stalled,
                None => wire::Pace::Held,
            },
            unchanged: line.held_for.as_secs(),
            download: line.received,
            window: line.window.as_secs(),
        }),
        carriage: match status.carriage {
            Carriage::Carries => wire::Carriage::Carries,
            Carriage::OpenOnly => wire::Carriage::OpenOnly,
            Carriage::Gone => wire::Carriage::Gone,
        },
    }
}

/// The supervisor's cause as the wire's: `None` for no cause, and for the
/// version flag, which is `flagged` and not a cause (IG-Q70).
#[must_use]
pub fn wire_cause(cause: &Cause) -> Option<wire::TorCause> {
    Some(match cause {
        Cause::None | Cause::DangerousVersion => return None,
        Cause::BundleMissing => wire::TorCause::Missing,
        Cause::PinRefused => wire::TorCause::InstallDefect,
        Cause::Unavailable => wire::TorCause::Unavailable,
        Cause::FailedStart => wire::TorCause::LaunchFailed,
        Cause::Died { exit_code } => wire::TorCause::Exited(*exit_code),
        Cause::DirectoryUnusable { space, .. } => {
            wire::TorCause::Unusable(space.map(|space| wire::Unusable::Exhausted {
                free: space.available,
                needed: space.needed,
            }))
        }
        Cause::ExternalBlocked => wire::TorCause::OutboundBlocked,
        Cause::DirectoryUnreachable => wire::TorCause::DirectoryUnreachable,
        Cause::ClockSkew { skew } => wire::TorCause::ClockSkew(Some(match skew {
            ReportedSkew::Measured(seconds) => wire::Skew::Measured(*seconds),
            ReportedSkew::AtLeast(seconds) => wire::Skew::Minimum(*seconds),
        })),
        Cause::CertificatesOutOfDate => wire::TorCause::ClockSkew(None),
        Cause::TooManyFiles { open } => wire::TorCause::DescriptorLimit(*open),
        Cause::ReplyLate => wire::TorCause::Unanswered,
        Cause::OnionRefused => wire::TorCause::OnionRefused,
        Cause::StrandedAfterClockJump => wire::TorCause::Stranded,
    })
}

fn onion(inbound: Inbound, now: u64, asleep: Asleep) -> Option<wire::Onion> {
    Some(match inbound {
        Inbound::NotOffered => return None,
        Inbound::Publishing { since } => wire::Onion {
            state: wire::OnionState::Publishing,
            age: age(since, now),
            cause: None,
            directory: None,
        },
        Inbound::Reachable {
            evidence_at,
            asleep: taken,
            directories,
        } => wire::Onion {
            state: wire::OnionState::Reachable,
            age: evidence_age(evidence_at, taken, now, asleep),
            cause: None,
            directory: Some(match directories {
                Directories::Held => wire::OnionDirectory::Held,
                Directories::Unmatched => wire::OnionDirectory::Unmatched,
            }),
        },
        Inbound::Unreachable { cause, since } => wire::Onion {
            state: wire::OnionState::Unreachable,
            age: age(since, now),
            directory: None,
            cause: Some(match cause {
                InboundCause::ProbeTimedOut => wire::OnionCause::ProbeMissed,
                InboundCause::UploadsRefused => wire::OnionCause::UploadsRefused,
                InboundCause::DescriptorNotFound => wire::OnionCause::DescriptorMissing,
                InboundCause::PublishedElsewhere => wire::OnionCause::PublishedElsewhere,
                InboundCause::GuardsRefused => wire::OnionCause::GuardsRefused,
                InboundCause::GuardsUnfilled => wire::OnionCause::GuardsUnfilled,
                InboundCause::ClockBehind { behind } => {
                    wire::OnionCause::ClockBehind(behind.as_secs())
                }
            }),
        },
    })
}

impl super::core::Core {
    /// The managed Tor's part of the status at `now`, in the wire's shape:
    /// what this instance answers a status ask with. Its ages are taken
    /// now, by this instance; the node layer's part carries its own.
    /// `asleep` is the process clock's sleep total read with `now`, not the
    /// one last folded: an ask between a wake and the next fold already
    /// shows the sleep.
    #[must_use]
    pub fn view(&self, now: u64, asleep: Asleep) -> wire::ManagedTor {
        managed(&self.status(), now, asleep)
    }
}
