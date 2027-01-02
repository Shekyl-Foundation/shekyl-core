// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `wallet_alarm` and `wallet_alarm_acknowledge` (OA-1): the wallet's
//! alarm board as every reader gets it.
//!
//! The wallet RPC serves these over its socket and the GUI calls them in
//! the process that has the wallet open, so there is one shape for the
//! board and one function that builds it.
//!
//! Both functions take the wallet's [`OperatorAlarms`]: the one board for
//! the open span. Every signer exposes it through
//! [`Engine::operator_alarms`](shekyl_engine_core::Engine::operator_alarms).
//! That board holds every condition the wallet watches for the operator,
//! armed or not, and the faults whose condition cleared while their damage
//! stands. This module reads it and projects it; nothing here observes a
//! condition or decides one.
//!
//! # Who may read it
//!
//! Over the wallet RPC, whoever holds its credential: the owner-only socket,
//! or the basic-auth login on a TCP listener. The wallet RPC has no finer
//! grant, and a caller holding that credential can already move the wallet's
//! funds and read `staking_info` and `shard_alarm`. The GUI is the wallet's
//! owner, in the process that has it open. The board names no onion address,
//! no service id and no shard, and its only clock readings are durations, so
//! it tells a reader nothing beyond whether the persona's checks are running
//! and what they found.
//!
//! # Reading it does not tell anyone when it changed
//!
//! The crate doc of `shekyl-operator-alarm` names emission cadence as a
//! covert channel. A reader must not open a new one, so:
//! - The read is pull-only. There is no subscription, long poll or "changed
//!   since" form, so a reply's timing is the caller's, never the board's.
//! - Every reply has the same shape: every condition's row, in one fixed
//!   order, whatever has changed. Only the values differ.
//! - A read changes nothing. It copies the board's snapshot and does not
//!   reach a producer, the daemon or Tor, so reading more often puts no
//!   traffic anywhere a network observer could see.

use serde::{Deserialize, Serialize};
use shekyl_engine_core::{
    AlarmBoard, AlarmCondition, Arming, DegradedCause, DisarmedReason, HoldCause, IncidentId,
    InstanceFault, OperatorAlarm, OperatorAlarms, RaisedAlarm, ServeSocketFault, TransportFault,
};
use shekyl_rpc_types::Nullable;

use crate::{wire_keywords, wire_names};

/// A condition the wallet watches on the operator's behalf (`wallet_alarm`,
/// OA-1). One row per condition, every condition, in this order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AlarmConditionView {
    /// The persona's Tor is up and staying up.
    TransportLiveness,
    /// Challengers can reach the persona's onion.
    OnionReachability,
    /// The persona's guard set is intact and will survive a restart.
    VanguardIntegrity,
    /// The shards the bond owes are pinned and being refreshed.
    ServeSetIntegrity,
    /// The volume under the wallet's store has room to grow.
    ServeDiskHeadroom,
    /// The requests the persona's host answers are being answered.
    ServeHealth,
    /// The wallet's view of the chain is advancing.
    ChainProgress,
    /// Settled epochs are being claimed.
    EpochClaim,
    /// No claimable value has been let expire.
    ClaimForfeiture,
    /// Reserved staking funds were spent only by their own records.
    PendingFundsIntegrity,
    /// The wallet's record names at most one persona to serve.
    ServePersona,
    /// The serving host's start is going ahead, not held for the daemon.
    ServeStart,
    /// This computer has stayed awake while its persona served.
    ServeAwake,
    /// The serving host could make the socket its onion serves from.
    ServeSocket,
}

/// Why a condition is not being checked right now (`wallet_alarm`).
/// Rendered as "not checked", never as healthy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DisarmedReasonView {
    /// The persona's Tor is starting, bootstrapping, retrying or degraded,
    /// so what only a ready Tor can report is unknown.
    TransportUnready,
    /// The persona's Tor supervisor has stopped.
    TransportStopped,
    /// The wallet is still catching up to the chain.
    CatchingUp,
    /// The free-space probe could not read the volume.
    DiskUnreadable,
    /// No serving host is running.
    HostDown,
    /// The driver leg that checks it panicked and is parked until a reopen.
    DriverLegParked,
    /// No check is reporting on it: not started, stopped with the driver, or
    /// not in this build.
    Unreported,
    /// The check stopped without saying so; a reopen restarts it.
    CheckStopped,
    /// The staking address's first check has not come back yet. Not a
    /// finding either way.
    FirstCheckPending,
}

/// Whether a condition is being checked (`wallet_alarm`): one key, its
/// value `null` or the reason it is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArmingView {
    /// Checked: no fault on the row means checked and clean.
    Armed(()),
    /// Not checked, and why.
    Disarmed(DisarmedReasonView),
}
wire_names!(["wallet alarm"] enum ArmingView {
    Armed(held),
    Disarmed(held),
});

/// Why the persona's Tor is degraded (`wallet_alarm`, `transport-degraded`):
/// one key, its value `null`. Where the fault is one `daemon_status` names
/// (§23), the key is that one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TransportCauseView {
    /// Tor cannot reach its network.
    OutboundBlocked(()),
    /// Tor cannot reach a directory.
    DirectoryUnreachable(()),
    /// This computer's clock disagrees with the Tor network's.
    ClockSkew(()),
    /// Tor has run out of file descriptors.
    DescriptorLimit(()),
    /// The Tor process ended.
    Exited(()),
    /// Tor did not answer on its control connection.
    Unanswered(()),
    /// Tor passed the pin and did not come up.
    LaunchFailed(()),
    /// The pin refused the Tor binary it found.
    InstallDefect(()),
    /// No Tor binary was found.
    Missing(()),
    /// This platform has no managed Tor.
    Unavailable(()),
    /// Tor's own directory cannot be used.
    Unusable(()),
    /// Tor would not publish the persona's onion again.
    OnionRefused(()),
    /// The link did not come back after the clock jumped.
    Stranded(()),
    /// The persona's Tor manager ended by itself: a fault in the wallet,
    /// not in Tor.
    Internal(()),
    /// Another program holds the directory the persona's Tor keeps its
    /// state in: this wallet is serving somewhere else on this computer.
    HeldElsewhere(()),
    /// Another account on this computer can write that directory, so the
    /// wallet will not use it.
    Exposed(()),
    /// A serving host stopped and nothing proves its Tor has gone, so the
    /// wallet starts no other until the program is restarted.
    Unproven(()),
}
wire_names!(["wallet alarm"] enum TransportCauseView {
    OutboundBlocked(held),
    DirectoryUnreachable(held),
    ClockSkew(held),
    DescriptorLimit(held),
    Exited(held),
    Unanswered(held),
    LaunchFailed(held),
    InstallDefect(held),
    Missing(held),
    Unavailable(held),
    Unusable(held),
    OnionRefused(held),
    Stranded(held),
    Internal(held),
    HeldElsewhere(held),
    Exposed(held),
    Unproven(held),
});

/// What is wrong (`wallet_alarm`): one key, the alarm, its value the
/// payload object or `null`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AlarmView {
    /// The persona's Tor is not working: it keeps failing and retries at
    /// its slowest pace, or it ended and this program will not start it
    /// again. `cause` names which, when it is known.
    TransportDegraded {
        /// The latest failure, or `null` when it predates this session's
        /// reading.
        cause: Nullable<TransportCauseView>,
    },
    /// The saved guard set was unusable, so a fresh one was drawn.
    VanguardStateRedrawn(()),
    /// The guard set could not be saved, so the next start would draw anew.
    VanguardStateUnpersisted(()),
    /// Part of Tor's view of the network did not decode, so guard repair
    /// was held back this pass.
    VanguardViewIncomplete {
        /// Entries that decoded.
        decoded: u64,
        /// Entries announced.
        announced: u64,
    },
    /// The serve set has not been refreshed within its bound.
    ServeSetStale {
        /// Blocks the wallet ingested since the last refresh.
        block_count: u64,
    },
    /// Refreshes of the serve set keep failing.
    ServeSetRefreshFailing {
        /// Consecutive failed attempts.
        count: u64,
    },
    /// Pins for bonded shards are gone from the store; the next refresh
    /// restores them.
    ServeSetPinsDropped {
        /// Members with no pin.
        dropped_count: u64,
        /// Members the serve set holds.
        member_count: u64,
    },
    /// The store's declaration that it never prunes is gone.
    ServeSetPostureLost {
        /// The prefix length the declaration covered.
        frozen_count: u64,
    },
    /// The wallet's tip moved below the height the pins were made at.
    ServeSetRolledBack {
        /// The height the pins were made at.
        minted_height: u64,
        /// The wallet's height now.
        height: u64,
    },
    /// Bonded shard bytes are already pruned; a chain replay must rebuild
    /// them.
    ServeSetBytesPruned {
        /// Members whose bytes are gone.
        member_count: u64,
    },
    /// The volume under the wallet's store is running out of room.
    ServeDiskLow {
        /// Bytes free.
        free: u64,
        /// The fewest bytes free before this is raised.
        free_min: u64,
    },
    /// The wallet's view of the chain stopped advancing.
    ChainProgressStalled {
        /// The last height seen.
        height: u64,
        /// How long since it was seen, in seconds.
        age: u64,
    },
    /// Settled epochs remain unclaimed past when they should have been.
    EpochUnclaimed {
        /// The oldest outstanding epoch.
        epoch: u64,
        /// How many are outstanding.
        epoch_count: u64,
    },
    /// Claimable value was let expire this session.
    ClaimForfeited {
        /// The newest forfeited epoch.
        epoch: u64,
        /// The value forfeited this session, in atomic units.
        amount: u64,
    },
    /// Reserved staking funds were spent by another transaction.
    ReservationSpentElsewhere {
        /// Records that carry the outcome.
        record_count: u64,
        /// Stakes held with every reserved input spent.
        held_count: u64,
    },
    /// The persona's key refused to countersign passes for shards it holds.
    ServeSigningRefused {
        /// Refusals before any byte went out.
        pre_flight: u64,
        /// Refusals after the shard was sent.
        late: u64,
    },
    /// Requests the host could not answer, for want of its store or a usable
    /// daemon tip.
    ServeLookupFailing {
        /// Failures in the last window.
        count: u64,
    },
    /// The host's listener failed to accept connections.
    ServeListenerFailing {
        /// Accept errors in the last window.
        count: u64,
    },
    /// The host turned connections away because it was serving as many as
    /// it allows.
    ServeCapacityFull {
        /// Connections turned away in the last window.
        count: u64,
    },
    /// The checks of the stake cannot reach this wallet's staking address,
    /// or (cause `unchecked`) the wallet has stopped being able to tell.
    OnionUnreachable {
        /// Why, in the words `daemon_status` uses for a node's onion, with
        /// `unchecked` beside them.
        cause: shekyl_tor_status::OnionCause,
        /// How long it has stood, in seconds.
        age: u64,
    },
    /// The record names more than one persona to serve, so none serves.
    ServePersonaAmbiguous {
        /// How many personas it names.
        persona_count: u64,
    },
    /// The serving host's start is held until the wallet's node is
    /// following the chain, so the staking address is down.
    ServeHeld {
        /// What the node last said, or that it could not be read.
        cause: ServeHoldCauseView,
    },
    /// This computer slept while its persona was bonded and serving.
    /// Stands until `epoch` has settled.
    ServeSlept {
        /// The settlement epoch the computer woke in, or `null` until the
        /// wallet has read its node again.
        epoch: Nullable<u64>,
    },
    /// The serving host did not start: it could not make the socket its
    /// onion serves from, so the staking address is down. Stands until a
    /// later start makes it, or the wallet is opened again.
    ServeSocketRefused {
        /// What kept the socket from being made. No path, socket name or
        /// directory: the name is derived from the onion.
        cause: ServeSocketCauseView,
    },
}
wire_names!(["wallet alarm"] enum AlarmView {
    TransportDegraded { cause },
    VanguardStateRedrawn(held),
    VanguardStateUnpersisted(held),
    VanguardViewIncomplete { decoded, announced },
    ServeSetStale { block_count },
    ServeSetRefreshFailing { count },
    ServeSetPinsDropped { dropped_count, member_count },
    ServeSetPostureLost { frozen_count },
    ServeSetRolledBack { minted_height, height },
    ServeSetBytesPruned { member_count },
    ServeDiskLow { free, free_min },
    ChainProgressStalled { height, age },
    EpochUnclaimed { epoch, epoch_count },
    ClaimForfeited { epoch, amount },
    ReservationSpentElsewhere { record_count, held_count },
    ServeSigningRefused { pre_flight, late },
    ServeLookupFailing { count },
    ServeListenerFailing { count },
    ServeCapacityFull { count },
    // `OnionCause` is a one-key state. Its keys are the daemon schema's,
    // and this crate does not own the type, so the field is a leaf.
    OnionUnreachable { cause: leaf, age },
    ServePersonaAmbiguous { persona_count },
    ServeHeld { cause },
    ServeSlept { epoch },
    ServeSocketRefused { cause },
});

/// Why the serving host could not make its socket (`wallet_alarm`,
/// `serve-socket-refused`): one key, its value `null`. `exposed`,
/// `held-elsewhere`, `unusable` and `internal` are the persona's Tor's
/// words (`transport-degraded`), each for the same fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ServeSocketCauseView {
    /// The account has no session directory, and no directory for the
    /// socket was named.
    SessionMissing(()),
    /// The socket's path is longer than this system's socket address holds.
    PathLong(()),
    /// The socket's path has a byte the onion's port line cannot carry.
    PathByte(()),
    /// Other accounts can enter the socket's directory.
    Exposed(()),
    /// Another program on this computer serves at the socket's path.
    HeldElsewhere(()),
    /// Something the wallet does not remove is at the socket's path.
    PathTaken(()),
    /// The socket's directory cannot be used, or the socket could not be
    /// made in it.
    Unusable(()),
    /// A fault in the wallet.
    Internal(()),
}
wire_names!(["wallet alarm"] enum ServeSocketCauseView {
    SessionMissing(held),
    PathLong(held),
    PathByte(held),
    Exposed(held),
    HeldElsewhere(held),
    PathTaken(held),
    Unusable(held),
    Internal(held),
});

/// Why the serving host's start is held (`wallet_alarm`, `serve-held`):
/// one key, its value `null`. `offline` and `degraded` are `daemon_status`'s
/// words, `behind` is `sync_status`'s and `peerless` is `tx_alarm`'s, each
/// for the same fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ServeHoldCauseView {
    /// The node runs with its network off.
    Offline(()),
    /// The node knows it is not on the heaviest chain it has seen.
    Degraded(()),
    /// The node has not caught up with the chain.
    Behind(()),
    /// The node has no peer.
    Peerless(()),
    /// The wallet could not read its node.
    Unread(()),
}
wire_names!(["wallet alarm"] enum ServeHoldCauseView {
    Offline(held),
    Degraded(held),
    Behind(held),
    Peerless(held),
    Unread(held),
});

/// A fault and the incident it belongs to (`wallet_alarm`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlarmIncidentView {
    /// The incident: a counter this open session mints, from 1. It names
    /// one continuous fault, and is what `wallet_alarm_acknowledge`
    /// takes back. Not persisted; a reopen starts again.
    pub incident: u64,
    /// What is wrong.
    pub problem: AlarmView,
}
wire_names!(["wallet alarm"] struct AlarmIncidentView { incident, problem });

/// One condition's row (`wallet_alarm`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlarmRowView {
    /// Which condition.
    pub condition: AlarmConditionView,
    /// Whether it is being checked.
    pub arming: ArmingView,
    /// What is wrong with it now, or `null` when nothing is. With `arming`
    /// disarmed, `null` means unknown, not healthy.
    pub fault: Nullable<AlarmIncidentView>,
}
wire_names!(["wallet alarm"] struct AlarmRowView { condition, arming, fault });

/// A fault whose condition has cleared but whose damage stands, waiting for
/// the operator's acknowledgment (`wallet_alarm`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlarmOutstandingView {
    /// The incident to acknowledge.
    pub incident: u64,
    /// Which condition it was on.
    pub condition: AlarmConditionView,
    /// What was wrong.
    pub problem: AlarmView,
}
wire_names!(["wallet alarm"] struct AlarmOutstandingView { incident, condition, problem });

/// `wallet_alarm` result (OA-1): every condition the wallet watches for
/// the operator, and the faults awaiting acknowledgment. It carries no onion
/// address, no service id and no clock reading but durations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletAlarmResult {
    /// One row per condition, all of them, in a fixed order.
    pub conditions: Vec<AlarmRowView>,
    /// Oldest incident first.
    pub unacknowledged: Vec<AlarmOutstandingView>,
}
wire_names!(["wallet alarm"] struct WalletAlarmResult { conditions, unacknowledged });

/// `wallet_alarm_acknowledge` params.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WalletAlarmAcknowledgeParams {
    /// The incident the operator was shown.
    pub incident: u64,
}
wire_names!(["wallet alarm"] struct WalletAlarmAcknowledgeParams { incident });

/// `wallet_alarm_acknowledge` result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletAlarmAcknowledgeResult {
    /// Whether an outstanding fault carried that incident and was cleared.
    /// `false` changes nothing, so repeating an acknowledgment is harmless.
    pub acknowledged: bool,
}
wire_names!(["wallet alarm"] struct WalletAlarmAcknowledgeResult { acknowledged });

wire_keywords!(AlarmConditionView, DisarmedReasonView);

/// `wallet_alarm`: the board as it stands.
///
/// `alarms` is the wallet's board for this open span
/// ([`Engine::operator_alarms`](shekyl_engine_core::Engine::operator_alarms)).
#[must_use]
pub fn wallet_alarm(alarms: &OperatorAlarms) -> WalletAlarmResult {
    wallet_alarm_result(&alarms.board())
}

/// `wallet_alarm_acknowledge`: clear the outstanding fault the operator
/// was shown. A live fault is not in the queue, so this cannot silence one
/// that is still happening.
///
/// `alarms` is the same board [`wallet_alarm`] reads. `params.incident` is
/// the incident that read returned.
#[must_use]
pub fn wallet_alarm_acknowledge(
    alarms: &OperatorAlarms,
    params: WalletAlarmAcknowledgeParams,
) -> WalletAlarmAcknowledgeResult {
    WalletAlarmAcknowledgeResult {
        acknowledged: alarms.acknowledge(IncidentId::from_raw(params.incident)),
    }
}

/// Project the board to `wallet_alarm`'s result: every condition's row in
/// the board's order, then the acknowledgment queue, oldest first.
pub fn wallet_alarm_result(board: &AlarmBoard) -> WalletAlarmResult {
    WalletAlarmResult {
        conditions: board
            .conditions()
            .map(|(condition, state)| AlarmRowView {
                condition: condition_view(condition),
                arming: arming_view(state.arming()),
                fault: Nullable::from(state.live().map(incident_view)),
            })
            .collect(),
        unacknowledged: board
            .unacknowledged()
            .iter()
            .map(|raised| AlarmOutstandingView {
                incident: raised.incident().get(),
                condition: condition_view(raised.condition()),
                problem: alarm_view(raised.alarm()),
            })
            .collect(),
    }
}

fn incident_view(raised: RaisedAlarm) -> AlarmIncidentView {
    AlarmIncidentView {
        incident: raised.incident().get(),
        problem: alarm_view(raised.alarm()),
    }
}

/// Exhaustive, as every projection here is: a new condition, reason, alarm or
/// cause does not compile until it has its wire keyword.
fn condition_view(condition: AlarmCondition) -> AlarmConditionView {
    match condition {
        AlarmCondition::TransportLiveness => AlarmConditionView::TransportLiveness,
        AlarmCondition::OnionReachability => AlarmConditionView::OnionReachability,
        AlarmCondition::VanguardIntegrity => AlarmConditionView::VanguardIntegrity,
        AlarmCondition::ServeSetIntegrity => AlarmConditionView::ServeSetIntegrity,
        AlarmCondition::ServingDiskHeadroom => AlarmConditionView::ServeDiskHeadroom,
        AlarmCondition::ServeHealth => AlarmConditionView::ServeHealth,
        AlarmCondition::ChainProgress => AlarmConditionView::ChainProgress,
        AlarmCondition::EpochClaim => AlarmConditionView::EpochClaim,
        AlarmCondition::ClaimForfeiture => AlarmConditionView::ClaimForfeiture,
        AlarmCondition::PendingFundsIntegrity => AlarmConditionView::PendingFundsIntegrity,
        AlarmCondition::ServingPersona => AlarmConditionView::ServePersona,
        AlarmCondition::ServingStart => AlarmConditionView::ServeStart,
        AlarmCondition::ServingAwake => AlarmConditionView::ServeAwake,
        AlarmCondition::ServeSocket => AlarmConditionView::ServeSocket,
    }
}

fn arming_view(arming: Arming) -> ArmingView {
    match arming {
        Arming::Armed => ArmingView::Armed(()),
        Arming::Disarmed(reason) => ArmingView::Disarmed(match reason {
            DisarmedReason::TransportNotReady => DisarmedReasonView::TransportUnready,
            DisarmedReason::TransportStopped => DisarmedReasonView::TransportStopped,
            DisarmedReason::CatchingUp => DisarmedReasonView::CatchingUp,
            DisarmedReason::DiskUnreadable => DisarmedReasonView::DiskUnreadable,
            DisarmedReason::NotServing => DisarmedReasonView::HostDown,
            DisarmedReason::DriverLegParked => DisarmedReasonView::DriverLegParked,
            DisarmedReason::Unreported => DisarmedReasonView::Unreported,
            DisarmedReason::CheckStopped => DisarmedReasonView::CheckStopped,
            DisarmedReason::FirstCheckPending => DisarmedReasonView::FirstCheckPending,
        }),
    }
}

fn cause_view(cause: DegradedCause) -> TransportCauseView {
    use TransportCauseView as View;
    use TransportFault as Fault;
    match cause {
        DegradedCause::Named(fault) => match fault {
            Fault::OutboundBlocked => View::OutboundBlocked(()),
            Fault::DirectoryUnreachable => View::DirectoryUnreachable(()),
            Fault::ClockSkew => View::ClockSkew(()),
            Fault::DescriptorLimit => View::DescriptorLimit(()),
            Fault::Exited => View::Exited(()),
            Fault::Unanswered => View::Unanswered(()),
            Fault::LaunchFailed => View::LaunchFailed(()),
            Fault::InstallDefect => View::InstallDefect(()),
            Fault::Missing => View::Missing(()),
            Fault::Unavailable => View::Unavailable(()),
            Fault::Unusable => View::Unusable(()),
            Fault::OnionRefused => View::OnionRefused(()),
            Fault::Stranded => View::Stranded(()),
        },
        DegradedCause::Ended(fault) => match fault {
            InstanceFault::RootHeld => View::HeldElsewhere(()),
            InstanceFault::RootExposed => View::Exposed(()),
            // The same fault as a Tor that cannot use its data directory,
            // so the same key (IG-5).
            InstanceFault::RootUnusable => View::Unusable(()),
            InstanceFault::Internal => View::Internal(()),
        },
        DegradedCause::Unproven => View::Unproven(()),
    }
}

fn alarm_view(alarm: OperatorAlarm) -> AlarmView {
    match alarm {
        OperatorAlarm::TransportDegraded { cause } => AlarmView::TransportDegraded {
            cause: Nullable::from(cause.map(cause_view)),
        },
        OperatorAlarm::VanguardStateRedrawn => AlarmView::VanguardStateRedrawn(()),
        OperatorAlarm::VanguardStateUnpersisted => AlarmView::VanguardStateUnpersisted(()),
        OperatorAlarm::VanguardRepairSkipped { decoded, announced } => {
            AlarmView::VanguardViewIncomplete {
                decoded: decoded as u64,
                announced: announced as u64,
            }
        }
        OperatorAlarm::ServeSetStale { lag } => AlarmView::ServeSetStale { block_count: lag },
        OperatorAlarm::ServeSetRefreshFailing { consecutive } => {
            AlarmView::ServeSetRefreshFailing {
                count: u64::from(consecutive),
            }
        }
        OperatorAlarm::ServeSetPinsDropped { dropped, claimed } => AlarmView::ServeSetPinsDropped {
            dropped_count: u64::from(dropped),
            member_count: u64::from(claimed),
        },
        OperatorAlarm::ServeSetPostureLost { frozen_count } => {
            AlarmView::ServeSetPostureLost { frozen_count }
        }
        OperatorAlarm::ServingDiskLow {
            free_bytes,
            threshold_bytes,
        } => AlarmView::ServeDiskLow {
            free: free_bytes,
            free_min: threshold_bytes,
        },
        OperatorAlarm::ServeSetRolledBack { minted_at_tip, tip } => AlarmView::ServeSetRolledBack {
            minted_height: minted_at_tip,
            height: tip,
        },
        OperatorAlarm::ServeSetBytesPruned { members } => AlarmView::ServeSetBytesPruned {
            member_count: u64::from(members),
        },
        OperatorAlarm::ChainProgressStalled {
            last_height,
            stalled_for_secs,
        } => AlarmView::ChainProgressStalled {
            height: last_height,
            age: stalled_for_secs,
        },
        OperatorAlarm::EpochUnclaimed {
            oldest_epoch,
            outstanding_epochs,
        } => AlarmView::EpochUnclaimed {
            epoch: oldest_epoch,
            epoch_count: outstanding_epochs,
        },
        OperatorAlarm::ClaimForfeited {
            epoch,
            forfeited_atomic,
        } => AlarmView::ClaimForfeited {
            epoch,
            amount: forfeited_atomic,
        },
        OperatorAlarm::ReservationSpentElsewhere {
            records,
            held_stakes,
        } => AlarmView::ReservationSpentElsewhere {
            record_count: records,
            held_count: held_stakes,
        },
        OperatorAlarm::ServeSigningRefused { pre_flight, late } => {
            AlarmView::ServeSigningRefused { pre_flight, late }
        }
        OperatorAlarm::ServeLookupsFailing { failures } => {
            AlarmView::ServeLookupFailing { count: failures }
        }
        OperatorAlarm::ServeListenerFailing { accept_errors } => AlarmView::ServeListenerFailing {
            count: accept_errors,
        },
        OperatorAlarm::ServeCapacityFull { refused } => {
            AlarmView::ServeCapacityFull { count: refused }
        }
        OperatorAlarm::OnionUnreachable { cause, age } => AlarmView::OnionUnreachable {
            cause: cause.into(),
            age,
        },
        OperatorAlarm::ServingPersonaAmbiguous { candidates } => AlarmView::ServePersonaAmbiguous {
            persona_count: candidates,
        },
        OperatorAlarm::ServingHeld { cause } => AlarmView::ServeHeld {
            cause: match cause {
                HoldCause::Offline => ServeHoldCauseView::Offline(()),
                HoldCause::Degraded => ServeHoldCauseView::Degraded(()),
                HoldCause::Syncing => ServeHoldCauseView::Behind(()),
                HoldCause::NoPeers => ServeHoldCauseView::Peerless(()),
                HoldCause::Unread => ServeHoldCauseView::Unread(()),
            },
        },
        OperatorAlarm::SleptWhileServing { epoch } => AlarmView::ServeSlept {
            epoch: Nullable::from(epoch),
        },
        OperatorAlarm::ServeSocketRefused { cause } => AlarmView::ServeSocketRefused {
            cause: match cause {
                ServeSocketFault::SessionMissing => ServeSocketCauseView::SessionMissing(()),
                ServeSocketFault::PathLong => ServeSocketCauseView::PathLong(()),
                ServeSocketFault::PathByte => ServeSocketCauseView::PathByte(()),
                ServeSocketFault::Exposed => ServeSocketCauseView::Exposed(()),
                ServeSocketFault::HeldElsewhere => ServeSocketCauseView::HeldElsewhere(()),
                ServeSocketFault::PathTaken => ServeSocketCauseView::PathTaken(()),
                ServeSocketFault::Unusable => ServeSocketCauseView::Unusable(()),
                ServeSocketFault::Internal => ServeSocketCauseView::Internal(()),
            },
        },
    }
}

#[cfg(test)]
#[path = "wallet_alarm_tests.rs"]
mod tests;
