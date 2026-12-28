// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `operator alarm` and `operator alarm acknowledge <incident>` (OA-1): what
//! the wallet watches for its operator, said in plain words.
//!
//! Each fault is said as what is wrong and what to do about it (rule 82). A
//! condition that is not being checked says "not checked" and why, never
//! that it is fine: a check that cannot fire and a check that fired clean are
//! both quiet, and only the wallet's answer tells them apart. The command
//! reads the board when the operator asks, and at no other time.

use serde_json::{json, Value};
use shekyl_rpc_types::operator::Command;

use crate::reply::Replies;
use shekyl_rpc_types::Nullable;
use shekyl_wallet_rpc::types::{
    AlarmConditionView, AlarmView, ArmingView, DisarmedReasonView, OperatorAlarmAcknowledgeResult,
    OperatorAlarmResult, ServeHoldCauseView, ServeSocketCauseView, TransportCauseView,
};

use super::{format_amount, require_open};
use crate::outcome::CommandResult;
use crate::rpc_client::RpcSession;

/// `operator alarm`: the wallet's board.
pub fn cmd_operator_alarm(rpc: &RpcSession) -> CommandResult {
    require_open(rpc)?;
    rpc.call("operator_alarm", json!({}))
        .map_err(|e| rpc.report("Failed to read the wallet's alarms", &e))
}

/// `operator alarm acknowledge <incident>`.
pub fn cmd_operator_alarm_acknowledge(rpc: &RpcSession, incident: u64) -> CommandResult {
    require_open(rpc)?;
    rpc.call(
        "operator_alarm_acknowledge",
        json!({ "incident": incident }),
    )
    .map_err(|e| rpc.report("Failed to acknowledge the alarm", &e))
}

pub(crate) fn show_operator_alarm(val: &Value, replies: &Replies) {
    for line in board_lines(val, replies) {
        crate::out_line!("{line}");
    }
}

pub(crate) fn show_acknowledged(val: &Value) {
    crate::out_line!("{}", acknowledged_line(val));
}

fn board_lines(val: &Value, replies: &Replies) -> Vec<String> {
    match serde_json::from_value(val.clone()) {
        Ok(board) => operator_alarm_lines(&board, replies),
        Err(_) => vec!["(the wallet's answer was not an operator alarm board)".to_owned()],
    }
}

fn acknowledged_line(val: &Value) -> &'static str {
    match serde_json::from_value::<OperatorAlarmAcknowledgeResult>(val.clone()) {
        Ok(result) if result.acknowledged => "Acknowledged.",
        Ok(_) => {
            "Nothing waiting for acknowledgment carries that incident number. A fault that is \
             still happening cannot be acknowledged; it leaves when it is fixed."
        }
        Err(_) => "(the wallet's answer did not say whether it acknowledged)",
    }
}

/// `operator alarm`'s lines: what needs the operator, what is waiting for
/// acknowledgment, what was checked and found clean, and what is not
/// checked.
///
/// The board is the wallet RPC's view. A new condition, reason, alarm or
/// cause does not compile here until it has a sentence.
fn operator_alarm_lines(board: &OperatorAlarmResult, replies: &Replies) -> Vec<String> {
    let mut faults = Vec::new();
    let mut clean = Vec::new();
    let mut unchecked = Vec::new();
    // The onion row's words point at the serving row when the cap is what
    // is turning the checks away.
    let serving_full = board.conditions.iter().any(|row| {
        matches!(
            row.fault.0.as_ref().map(|fault| &fault.alarm),
            Some(AlarmView::ServeCapacityFull { .. })
        )
    });
    for row in &board.conditions {
        let name = condition_name(row.condition);
        let fault = row.fault.0.as_ref();
        if let Some(fault) = fault {
            faults.push(format!(
                "  {name}: {} [incident {}]",
                alarm_sentence(&fault.alarm, serving_full),
                fault.incident
            ));
        }
        match row.arming {
            ArmingView::Armed(()) => {
                if fault.is_none() {
                    clean.push(name.to_owned());
                }
            }
            ArmingView::Disarmed(reason) => unchecked.push(format!(
                "  {name}: not checked, {}.",
                disarmed_reason(reason)
            )),
        }
    }

    let mut lines = Vec::new();
    if faults.is_empty() {
        lines.push("Nothing that is being checked needs you now.".to_owned());
    } else {
        lines.push("Needs you now:".to_owned());
        lines.extend(faults);
    }
    if !board.unacknowledged.is_empty() {
        lines.push(
            "Fixed, but they did damage you should know about; acknowledge each once you have \
             read it:"
                .to_owned(),
        );
        for fault in &board.unacknowledged {
            // A reply to the reader's own run, as its replies name it.
            lines.push(format!(
                "  {}: {} Run `{}`.",
                condition_name(fault.condition),
                alarm_sentence(&fault.alarm, serving_full),
                replies.command(Command::OperatorAlarmAcknowledge {
                    incident: fault.incident
                }),
            ));
        }
    }
    if !clean.is_empty() {
        lines.push(format!("Checked, nothing wrong: {}.", clean.join(", ")));
    }
    if !unchecked.is_empty() {
        lines.push("Not checked:".to_owned());
        lines.extend(unchecked);
    }
    lines
}

/// A condition in words an operator knows (rule 81).
fn condition_name(condition: AlarmConditionView) -> &'static str {
    match condition {
        AlarmConditionView::TransportLiveness => "Staking Tor connection",
        AlarmConditionView::OnionReachability => "Reachable by challengers",
        AlarmConditionView::VanguardIntegrity => "Staking Tor guard set",
        AlarmConditionView::ServeSetIntegrity => "Shards your stake must keep",
        AlarmConditionView::ServeDiskHeadroom => "Disk space for staking data",
        AlarmConditionView::ServeHealth => "Answering challenges",
        AlarmConditionView::ChainProgress => "Chain progress",
        AlarmConditionView::EpochClaim => "Claiming staking rewards",
        AlarmConditionView::ClaimForfeiture => "Expired staking rewards",
        AlarmConditionView::PendingFundsIntegrity => "Funds reserved for staking",
        AlarmConditionView::ServePersona => "Which stake is serving",
        AlarmConditionView::ServeStart => "Starting to serve your stake",
        AlarmConditionView::ServeAwake => "This computer staying awake",
        AlarmConditionView::ServeSocket => "The staking service's connection to Tor",
    }
}

fn disarmed_reason(reason: DisarmedReasonView) -> &'static str {
    match reason {
        DisarmedReasonView::TransportUnready => "because the staking Tor connection is not ready",
        DisarmedReasonView::TransportStopped => "because the staking Tor connection has stopped",
        DisarmedReasonView::CatchingUp => "because the wallet is still catching up to the chain",
        DisarmedReasonView::DiskUnreadable => "because the disk's free space could not be read",
        DisarmedReasonView::HostDown => "because staking is not serving now",
        DisarmedReasonView::DriverLegParked => {
            "because its check failed and stopped; reopen the wallet, and report it if it recurs"
        }
        DisarmedReasonView::Unreported => "because no check is running for it",
        DisarmedReasonView::CheckStopped => {
            "because its check stopped unexpectedly; reopen the wallet, and report it if it recurs"
        }
        DisarmedReasonView::FirstCheckPending => {
            "because the first check of the staking address has not come back yet"
        }
    }
}

/// One fault: what is wrong, then what to do.
fn alarm_sentence(alarm: &AlarmView, serving_full: bool) -> String {
    match *alarm {
        // The alarm stands for a Tor still retrying and for one that ended
        // and will not be started again; the cause says which and what to
        // do, so the opening promises neither.
        AlarmView::TransportDegraded { ref cause } => format!(
            "the staking Tor connection is not working{}.",
            transport_cause(*cause)
        ),
        AlarmView::VanguardStateRedrawn(()) => "the saved Tor guard set could not be used, so a \
            new one was drawn, which weakens your privacy each time it happens. Remove the \
            damaged guard file so the next one is kept."
            .to_owned(),
        AlarmView::VanguardStateUnpersisted(()) => "the Tor guard set could not be saved, so the \
            next start would draw a new one. Check that the wallet's directory is writable and \
            has space."
            .to_owned(),
        AlarmView::VanguardViewIncomplete { decoded, announced } => format!(
            "part of Tor's view of the network could not be read ({decoded} of {announced} \
             entries), so guards that left the network are kept for now. This usually passes; \
             report it if it does not."
        ),
        AlarmView::ServeSetStale { block_count } => format!(
            "the shards your stake must keep have not been refreshed for {block_count} blocks, \
             so newly bonded shards may not be kept. Reopen the wallet; report it if it recurs."
        ),
        AlarmView::ServeSetRefreshFailing { count } => format!(
            "refreshing the shards your stake must keep has failed {count} times in a row. Check \
             that your node is running and synced, then reopen the wallet."
        ),
        AlarmView::ServeSetPinsDropped {
            dropped_count,
            member_count,
        } => format!(
            "{dropped_count} of the {member_count} shards your stake must keep lost their hold \
             after the chain rolled back. The next refresh restores it; nothing to do unless \
             this stays."
        ),
        AlarmView::ServeSetPostureLost { .. } => "the wallet's store no longer says it keeps \
            every shard, so shards could be discarded. Reopen the wallet; if this stays, rebuild \
            the store from the chain."
            .to_owned(),
        AlarmView::ServeSetRolledBack {
            minted_height,
            height,
        } => format!(
            "the chain rolled back from height {minted_height} to {height}. This resolves itself \
             as the wallet catches up."
        ),
        AlarmView::ServeSetBytesPruned { member_count } => format!(
            "{member_count} shards your stake must keep are gone from the store, and only \
             rebuilding the store from the chain brings them back. Until then those challenges \
             fail."
        ),
        AlarmView::ServeDiskLow { free, free_min } => format!(
            "the disk holding staking data has {} free, below the {} it needs. Add space or \
             stop staking before it runs out.",
            spoken_bytes(free),
            spoken_bytes(free_min)
        ),
        AlarmView::ChainProgressStalled { height, age } => format!(
            "the wallet has seen no new block for {} (last height {height}). Check that your \
             node is running, connected and synced; whether the chain itself stalled can be \
             checked against any other node.",
            spoken_age(age)
        ),
        AlarmView::EpochUnclaimed { epoch, epoch_count } => format!(
            "{epoch_count} settled epochs are unclaimed, the oldest {epoch}. Check that your \
             node is reachable; the wallet keeps trying."
        ),
        AlarmView::ClaimForfeited { epoch, amount } => format!(
            "staking rewards worth {} SKL expired unclaimed this session, the newest from epoch \
             {epoch}, because claiming them would have cost more than they were worth.",
            format_amount(amount)
        ),
        AlarmView::ReservationSpentElsewhere {
            record_count,
            held_count,
        } => format!(
            "funds reserved for staking were spent by another transaction ({record_count} \
             records, {held_count} stakes held). Nothing else can spend them, so check the \
             wallet's log and whether its keys are safe."
        ),
        AlarmView::ServeSigningRefused { pre_flight, late } => format!(
            "your staking key refused to sign challenge answers ({pre_flight} before sending, \
             {late} after), so those challenges earn nothing. Reopen the wallet."
        ),
        AlarmView::ServeLookupFailing { count } => format!(
            "{count} challenges could not be answered because the store or your node could not \
             be read. Check that your node is running and synced first."
        ),
        AlarmView::ServeListenerFailing { count } => format!(
            "the staking service failed to accept {count} connections. If it keeps happening, \
             reopen the wallet."
        ),
        AlarmView::ServeCapacityFull { count } => format!(
            "the staking service turned {count} connections away because it was answering as \
             many as it allows. A check of your stake that arrives then is turned away too. \
             Nothing to do if this passes; report it if it stays."
        ),
        // The words are the status crate's: the CLI writes no Tor sentence
        // for an onion of its own.
        AlarmView::OnionUnreachable { ref cause, age } => {
            shekyl_tor_status::persona_onion_sentence(cause, age, serving_full).unwrap_or_else(
                || {
                    "the checks of your stake may not reach this wallet, for a reason this \
                     version of the wallet does not know. Update the wallet."
                        .to_owned()
                },
            )
        }
        AlarmView::ServePersonaAmbiguous { persona_count } => format!(
            "the wallet holds {persona_count} stakes that could each be serving, so none is: \
             serving two at once would show they belong to one wallet. This should not happen; \
             report it."
        ),
        AlarmView::ServeHeld { cause } => format!(
            "serving held: the daemon isn't following the chain ({}). Your staking address \
             stays down until it is, and checks of your stake are missed meanwhile.",
            serve_hold_cause(cause)
        ),
        // Rick's words, 2026-12-11. The epoch is the wire's, for a program;
        // the sentence does not need it.
        AlarmView::ServeSlept { .. } => "This machine slept while serving. Reads during the \
            sleep and just after it are missed, and missed reads can cost an epoch's reward."
            .to_owned(),
        AlarmView::ServeSocketRefused { cause } => format!(
            "the staking service did not start: {}. Your staking address stays down until it \
             does, and checks of your stake are missed meanwhile.",
            serve_socket_cause(cause)
        ),
    }
}

/// Why the staking service could not make the connection its Tor reaches it
/// on. No path: the wire carries none (its name is derived from the onion),
/// so the words name the folder by what chose it.
fn serve_socket_cause(cause: ServeSocketCauseView) -> &'static str {
    match cause {
        ServeSocketCauseView::SessionMissing(()) => {
            "this account has no session folder to make its connection in; run the wallet \
             in a login session, or start it with rpc-socket-file in a folder only your \
             account can open"
        }
        ServeSocketCauseView::PathLong(()) => {
            "the folder it makes its connection in has a name too long for this system; \
             start the wallet with rpc-socket-file in a folder with a shorter name"
        }
        ServeSocketCauseView::PathByte(()) => {
            "the name of the folder it makes its connection in has a character Tor cannot \
             take, where only A-Z, a-z, 0-9, '/', '.', '_' and '-' can go; start the wallet \
             with rpc-socket-file in a folder named with those alone"
        }
        ServeSocketCauseView::Exposed(()) => {
            "another account on this computer can open the folder it makes its connection \
             in (your session folder, or rpc-socket-file's); make that folder private to \
             your account, then reopen the wallet"
        }
        ServeSocketCauseView::HeldElsewhere(()) => {
            "another program on this computer is already serving this stake; close the \
             other copy of this wallet, then reopen this one"
        }
        ServeSocketCauseView::PathTaken(()) => {
            "something the wallet will not remove has the name it makes its connection \
             under; close every other copy of this wallet, then reopen this one, and \
             report it if it stays"
        }
        ServeSocketCauseView::Unusable(()) => {
            "the folder it makes its connection in (your session folder, or \
             rpc-socket-file's) cannot be used; check that it is a folder, not a link, and \
             your account's, and the wallet tries again at the next block"
        }
        ServeSocketCauseView::Internal(()) => {
            "a fault in the wallet; close this program and start it again, and please \
             report it"
        }
    }
}

/// What the daemon last said while the serving start is held, or that the
/// wallet could not read it.
fn serve_hold_cause(cause: ServeHoldCauseView) -> &'static str {
    match cause {
        ServeHoldCauseView::Offline(()) => "its network is switched off",
        ServeHoldCauseView::Degraded(()) => {
            "it is on a chain it knows is not the longest; its own log says what to do"
        }
        ServeHoldCauseView::Behind(()) => "it is still catching up",
        ServeHoldCauseView::Peerless(()) => "it has no connection to other nodes",
        ServeHoldCauseView::Unread(()) => "the wallet cannot read it; check that it is running",
    }
}

fn transport_cause(cause: Nullable<TransportCauseView>) -> &'static str {
    match cause.into_option() {
        None => "",
        Some(TransportCauseView::OutboundBlocked(())) => {
            ": Tor cannot reach its network; check this computer's network \
            connection and whether Tor is blocked on it"
        }
        Some(TransportCauseView::DirectoryUnreachable(())) => {
            ": Tor cannot fetch its view of the network; check this \
            computer's network connection"
        }
        Some(TransportCauseView::ClockSkew(())) => {
            ": this computer's clock disagrees with the Tor network's; set \
            the clock"
        }
        Some(TransportCauseView::DescriptorLimit(())) => {
            ": Tor ran out of open files; raise this account's open-file limit"
        }
        Some(TransportCauseView::Exited(())) => ": the Tor process ended",
        Some(TransportCauseView::Unanswered(())) => ": Tor stopped answering the wallet",
        Some(TransportCauseView::LaunchFailed(())) => ": Tor did not start",
        Some(TransportCauseView::InstallDefect(())) => {
            ": the Tor program found is not the one that came with this \
            release; reinstall it"
        }
        Some(TransportCauseView::Missing(())) => {
            ": no Tor program was found; reinstall the Tor that came with \
            this release"
        }
        Some(TransportCauseView::Unavailable(())) => {
            ": this release has no Tor for this kind of computer"
        }
        Some(TransportCauseView::Unusable(())) => {
            ": the folder Tor keeps its files in cannot be used; check its \
            permissions and the free space"
        }
        Some(TransportCauseView::OnionRefused(())) => {
            ": Tor would not publish your staking address"
        }
        Some(TransportCauseView::Stranded(())) => {
            ": Tor did not reconnect after this computer's clock changed"
        }
        Some(TransportCauseView::Internal(())) => {
            ": a fault in the wallet, not in Tor; close this program and \
            start it again, and please report it"
        }
        Some(TransportCauseView::HeldElsewhere(())) => {
            ": another program on this computer is already using this \
            wallet's Tor; close the other copy of this wallet, then reopen \
            this one"
        }
        Some(TransportCauseView::Exposed(())) => {
            ": another account on this computer can change the folder this \
            wallet's Tor keeps its files in, so the wallet will not use it; \
            make that folder private to your account, then reopen the wallet"
        }
        Some(TransportCauseView::Unproven(())) => {
            ": the wallet could not confirm that the Tor it ran before has \
            stopped, so it will not start another; close this program and \
            start it again"
        }
    }
}

fn spoken_age(secs: u64) -> String {
    let (n, unit) = match secs {
        0..=119 => (secs, "second"),
        120..=7_199 => (secs / 60, "minute"),
        7_200..=172_799 => (secs / 3_600, "hour"),
        _ => (secs / 86_400, "day"),
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

fn spoken_bytes(bytes: u64) -> String {
    const GIB: u64 = 1 << 30;
    const MIB: u64 = 1 << 20;
    if bytes >= GIB {
        format!("{} GiB", bytes / GIB)
    } else if bytes >= MIB {
        format!("{} MiB", bytes / MIB)
    } else {
        format!("{bytes} bytes")
    }
}

#[cfg(test)]
mod tests {
    use shekyl_wallet_rpc::types::{AlarmIncidentView, AlarmOutstandingView, AlarmRowView};

    use super::*;

    fn armed_clean(condition: AlarmConditionView) -> AlarmRowView {
        AlarmRowView {
            condition,
            arming: ArmingView::Armed(()),
            fault: Nullable::NULL,
        }
    }

    fn unchecked(condition: AlarmConditionView) -> AlarmRowView {
        AlarmRowView {
            condition,
            arming: ArmingView::Disarmed(DisarmedReasonView::Unreported),
            fault: Nullable::NULL,
        }
    }

    /// A condition nobody checks says "not checked" and why, and the
    /// command never calls it fine. Red edit: count a disarmed row as clean.
    #[test]
    fn a_condition_not_checked_never_reads_fine() {
        let lines = operator_alarm_lines(
            &OperatorAlarmResult {
                conditions: vec![
                    unchecked(AlarmConditionView::TransportLiveness),
                    unchecked(AlarmConditionView::OnionReachability),
                    unchecked(AlarmConditionView::ChainProgress),
                ],
                unacknowledged: Vec::new(),
            },
            &Replies::Words,
        );
        let text = lines.join("\n");
        assert!(!text.contains("nothing wrong"), "{text}");
        assert!(
            text.contains("Reachable by challengers: not checked"),
            "{text}"
        );
        assert!(text.contains("no check is running"), "{text}");
    }

    /// A fault says what is wrong and what to do, with its incident; a
    /// fault waiting for acknowledgment names the command that clears it,
    /// as the run's replies name it: its words in a session or a script,
    /// a one-shot's whole line. Red edit: print the words in a one-shot.
    #[test]
    fn a_fault_says_what_is_wrong_and_what_to_do() {
        let board = OperatorAlarmResult {
            conditions: vec![AlarmRowView {
                condition: AlarmConditionView::ChainProgress,
                arming: ArmingView::Armed(()),
                fault: Nullable::value(AlarmIncidentView {
                    incident: 4,
                    alarm: AlarmView::ChainProgressStalled {
                        height: 40,
                        age: 900,
                    },
                }),
            }],
            unacknowledged: vec![AlarmOutstandingView {
                incident: 2,
                condition: AlarmConditionView::PendingFundsIntegrity,
                alarm: AlarmView::ReservationSpentElsewhere {
                    record_count: 1,
                    held_count: 0,
                },
            }],
        };
        let text = operator_alarm_lines(&board, &Replies::Words).join("\n");
        assert!(text.contains("Needs you now:"), "{text}");
        assert!(
            text.contains("no new block for 15 minutes (last height 40)"),
            "{text}"
        );
        assert!(text.contains("Check that your node is running"), "{text}");
        assert!(text.contains("[incident 4]"), "{text}");
        assert!(
            text.contains(&format!(
                "Run `{}`.",
                Command::OperatorAlarmAcknowledge { incident: 2 }.words()
            )),
            "{text}"
        );
        let one = Replies::for_source(
            &crate::commands::CommandSource::One(vec!["operator".to_owned()]),
            crate::reply::RunTarget::on(shekyl_wallet_rpc::Network::Testnet),
        );
        let text = operator_alarm_lines(&board, &one).join("\n");
        assert!(
            text.contains(&format!(
                "Run `{}`.",
                Command::OperatorAlarmAcknowledge { incident: 2 }
                    .invocation(shekyl_wallet_rpc::Network::Testnet)
            )),
            "{text}"
        );
    }

    /// Checked rows with nothing wrong are said once, as checked.
    #[test]
    fn checked_and_clean_rows_are_said_as_checked() {
        let lines = operator_alarm_lines(
            &OperatorAlarmResult {
                conditions: vec![
                    armed_clean(AlarmConditionView::TransportLiveness),
                    armed_clean(AlarmConditionView::OnionReachability),
                    armed_clean(AlarmConditionView::ChainProgress),
                ],
                unacknowledged: Vec::new(),
            },
            &Replies::Words,
        );
        assert_eq!(
            lines,
            vec![
                "Nothing that is being checked needs you now.".to_owned(),
                "Checked, nothing wrong: Staking Tor connection, Reachable by challengers, \
                 Chain progress."
                    .to_owned(),
            ]
        );
    }

    /// The sentence match and the wire are the same board. A renamed field
    /// fails this, not a later operator.
    #[test]
    fn a_wire_reply_renders_the_typed_board() {
        let board = OperatorAlarmResult {
            conditions: vec![armed_clean(AlarmConditionView::ChainProgress)],
            unacknowledged: Vec::new(),
        };
        let json = serde_json::to_value(&board).expect("the view serializes");
        assert_eq!(
            board_lines(&json, &Replies::Words),
            operator_alarm_lines(&board, &Replies::Words)
        );
    }

    /// A Tor that ended and will not be started again is not said to be
    /// retrying: its cause says what to do. Red edit: open the sentence
    /// with "keeps failing and is retrying slowly", as before.
    #[test]
    fn an_ended_tor_is_not_said_to_be_retrying() {
        for cause in [
            TransportCauseView::HeldElsewhere(()),
            TransportCauseView::Exposed(()),
            TransportCauseView::Internal(()),
            TransportCauseView::Unproven(()),
        ] {
            let text = alarm_sentence(
                &AlarmView::TransportDegraded {
                    cause: Nullable::value(cause),
                },
                false,
            );
            assert!(!text.contains("retrying"), "{text}");
            assert!(
                text.starts_with("the staking Tor connection is not working: "),
                "{text}"
            );
        }
    }

    #[test]
    fn a_reply_that_is_not_a_board_says_so() {
        assert_eq!(
            board_lines(&json!({}), &Replies::Words),
            vec!["(the wallet's answer was not an operator alarm board)".to_owned()]
        );
    }

    #[test]
    fn an_acknowledgment_that_matched_nothing_says_why() {
        assert_eq!(
            acknowledged_line(&json!({"acknowledged": true})),
            "Acknowledged."
        );
        assert!(acknowledged_line(&json!({"acknowledged": false})).contains("still happening"));
        assert!(acknowledged_line(&json!({})).contains("did not say"));
    }
}
