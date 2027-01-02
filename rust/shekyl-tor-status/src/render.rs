// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The one renderer (`TSR-Q13`): the daemon's log line, `shekyl-cli` and the
//! GUI all say what this says, from the wire shape alone.
//!
//! Clauses in order: what the node does with its traffic, or that its
//! report contradicts itself; the named cause,
//! or else the quiet line; the clock ([`names_clock`] says whether that
//! clause was spoken); the onion; the bootstrap; the fixes;
//! and, once, that the node reported something this version does not know.

use crate::{
    Bootstrap, Carriage, Clearnet, Connector, Fix, FixList, ManagedTor, OnionCause, OnionDirectory,
    OnionState, Origination, OwnTxFate, Pace, Skew, TorCause, TorQuiet, TorSetting, TorStatus,
    Unusable,
};

/// What [`FixList::Network`] says. One sentence for both causes in that list.
const CANNOT_REACH: &str = "This node cannot reach the Tor network. Check the date and time on the computer it runs on, then its firewall or network.";

/// Said once when the reply carries a keyword this build does not know
/// (rule 82): the rest is read as usual.
pub const UNKNOWN_SENTENCE: &str =
    "The node reports a Tor condition this version does not know. Update this program.";

/// What a node's clock sentences ask for. The node may run on another
/// computer than the one its words are read on, so they name the node, not
/// "this computer" (Rick, 2026-12-23).
const NODE_CHECK: &str = "Check the date and time on the computer it runs on.";

/// What a staking wallet's clock sentence asks for: the wallet's words are
/// read on its own computer.
const WALLET_CHECK: &str = "Check this computer's date and time.";

/// Said while the node's own transactions leave on a session that hides
/// its address and the link carries its traffic.
pub(crate) const CARRYING: &str = "Tor is carrying this node's traffic.";

/// Said while they do, over connections that were already open.
pub(crate) const CARRYING_OPEN_ONLY: &str =
    "Connections already open through Tor still carry this node's traffic.";

/// Said while the node holds its own transactions beside a link that is up.
pub(crate) const HOLDING: &str = "This node is holding its own transactions.";

/// Said while it holds them and the link is not up.
pub(crate) const WAITING: &str = "This node is waiting for Tor and holding its own transactions.";

/// Said while Tor is off and the node sends over clearnet.
pub(crate) const OPEN_NETWORK: &str = "This node is syncing and sending over the open network. The link is encrypted, but the peers it connects to can see its address.";

/// Said in a held line while a connector is configured and none holds a
/// session yet.
pub(crate) const NOT_SYNCING_YET: &str = "It is not syncing yet.";

/// Said while Tor and clearnet are both off.
pub(crate) const OFFLINE: &str = "This node is offline.";

/// Said when every keyword in the reply is known and they contradict each
/// other, so no fate can be read from them (Rick, 2026-11-17).
pub const CONTRADICTS_SENTENCE: &str = "The node's Tor report contradicts itself, so nothing can be said about where its transactions go.";

/// Whether [`render`] names a data directory for `status`. Only the
/// unusable sentence has a place for the path (IG-Q97). A caller that
/// holds `config` passes the directory; every other caller passes `None`.
#[must_use]
pub fn names_data_dir(status: &TorStatus) -> bool {
    status
        .tor
        .as_ref()
        .and_then(|tor| tor.cause.as_ref())
        .is_some_and(|cause| matches!(cause, TorCause::Unusable(_)))
}

/// The status in words. `data_dir` is Tor's data directory, named only by a
/// caller that holds the `config` grant (IG-Q97) and only when
/// [`names_data_dir`] is set; the daemon's own log always passes it.
#[must_use]
pub fn render(status: &TorStatus, data_dir: Option<&str>) -> String {
    // The posture is not spoken, but a keyword in it this build does not
    // know is still said, as every other is.
    let mut unknown = matches!(status.posture.tor, TorSetting::Unknown { .. })
        || matches!(status.posture.clearnet, Clearnet::Unknown { .. });
    let tor = status.tor.as_ref();
    let mut text = behaviour(status, &mut unknown);
    if let Some(cause) = tor.and_then(|tor| named_cause(tor, data_dir, &mut unknown)) {
        append(&mut text, &cause);
    } else if let Some(quiet) = quiet_sentence(status, &mut unknown) {
        append(&mut text, &quiet);
    }
    if let Some(clock) = tor.and_then(|tor| clock_sentence(tor, &mut unknown)) {
        append(&mut text, &clock);
    }
    if let Some(onion) = tor.and_then(|tor| onion_sentence(tor, &mut unknown)) {
        append(&mut text, &onion);
    }
    // The bootstrap is spoken exactly when `progress` is on the wire: the
    // snapshot alone decides when that is (Rick, 2026-11-12).
    if let Some((tor, progress)) = tor.and_then(|tor| tor.progress.map(|progress| (tor, progress)))
    {
        append(&mut text, &bootstrap_sentence(tor, progress, &mut unknown));
    }
    if let Some(tor) = tor.filter(|tor| !tor.fix.is_empty()) {
        append(&mut text, &fixes_sentence(&tor.fix, &mut unknown));
    }
    if unknown || status.has_unknown() {
        append(&mut text, UNKNOWN_SENTENCE);
    }
    text
}

fn append(text: &mut String, sentence: &str) {
    if !text.is_empty() {
        text.push(' ');
    }
    text.push_str(sentence);
}

/// What the node does with its traffic: the sentence for the fate of its
/// own transactions ([`TorStatus::own_tx_fate`], the one classification),
/// with what it syncs over where it holds. The fate picks the sentence;
/// this function decides nothing about where a transaction goes.
///
/// Two things the fate does not carry choose between sentences of one
/// fate. Hidden over a managed link says whether the link carries the
/// traffic or only connections already open do. Held says "waiting for
/// Tor" only while the link is not up: under a managed Tor that is the
/// carriage, and under an operator's a session that hides the address
/// exists while the origin pin is rebuilt and none does while it connects
/// (Rick, 2026-11-12).
fn behaviour(status: &TorStatus, unknown: &mut bool) -> String {
    let carriage = status.tor.as_ref().map(|tor| &tor.carriage);
    match status.own_tx_fate() {
        OwnTxFate::Hidden => match carriage {
            Some(Carriage::OpenOnly) => CARRYING_OPEN_ONLY.to_owned(),
            _ => CARRYING.to_owned(),
        },
        OwnTxFate::Held => {
            let tor_up = match carriage {
                Some(carriage) => *carriage == Carriage::Carries,
                None => status.origination == Origination::Rebuilding,
            };
            // A connector is configured when Tor is on (held needs it) or
            // clearnet is on: a node with one and no session yet is "not
            // syncing yet", not "not syncing" (Rick, 2026-11-17).
            let configured = matches!(
                status.posture.tor,
                TorSetting::Managed | TorSetting::Operator
            ) || status.posture.clearnet == Clearnet::On;
            held_sentence(tor_up, configured, &status.sync_connector, unknown)
        }
        OwnTxFate::OpenNetwork => OPEN_NETWORK.to_owned(),
        OwnTxFate::Offline => OFFLINE.to_owned(),
        // Two different things are unknown. A keyword this build does not
        // know is said by the update sentence, once, at the end. A reply
        // whose keywords are all known and do not fit together (Tor off
        // beside an origination that needs Tor) is not cured by an update:
        // the report contradicts itself, and the line says that.
        OwnTxFate::Unknown if status.has_unknown() => {
            *unknown = true;
            String::new()
        }
        OwnTxFate::Unknown => CONTRADICTS_SENTENCE.to_owned(),
    }
}

/// The held sentence. The node is "waiting for Tor" only while the link is
/// not up; a held origin beside a usable link is holding, not waiting.
/// With a connector `configured` and none holding a session, the node is
/// not syncing *yet*: its start said it would sync over that connector, and
/// a bare "not syncing" read as a contradiction of it.
fn held_sentence(tor_up: bool, configured: bool, sync: &[Connector], unknown: &mut bool) -> String {
    let over_tor = sync.contains(&Connector::Tor);
    let over_clearnet = sync.contains(&Connector::Clearnet);
    if sync
        .iter()
        .any(|connector| matches!(connector, Connector::Unknown { .. }))
    {
        *unknown = true;
    }
    let syncing = match (over_tor, over_clearnet) {
        (true, true) => "It is syncing over Tor and clearnet.",
        (true, false) => "It is syncing over Tor.",
        (false, true) => "It is syncing over clearnet.",
        (false, false) if configured => NOT_SYNCING_YET,
        (false, false) => "It is not syncing.",
    };
    if tor_up {
        format!("{HOLDING} {syncing}")
    } else {
        format!("{WAITING} {syncing}")
    }
}

/// What a refused pin means for a node not yet started: the configuration
/// check speaks it after the pin's cause (`INPUT_GRAMMAR.md` IG-Q59). Under
/// TB-2 it starts all the same, holds its own transactions, and syncs over
/// clearnet only when clearnet is on.
#[must_use]
pub fn held_at_start_sentence(clearnet_on: bool) -> String {
    let syncing = if clearnet_on {
        "It will sync over clearnet."
    } else {
        "It will not sync until Tor is up."
    };
    format!("When it starts, this node will wait for Tor and hold its own transactions. {syncing}")
}

/// The words for an install cause: a missing Tor, a refused pin, or no
/// managed Tor on this platform. The daemon's pin warning speaks these too.
/// `None` for every other cause.
#[must_use]
pub fn install_sentence(cause: &TorCause) -> Option<&'static str> {
    match cause {
        TorCause::Missing => Some("No Tor was found."),
        TorCause::InstallDefect => {
            Some("The Tor that was found failed its check, so it was not started.")
        }
        TorCause::Unavailable => Some("This release has no Tor for this platform yet."),
        _ => None,
    }
}

/// The named cause. The clock's causes are the clock clause's; the version
/// flag speaks when no cause does.
fn named_cause(tor: &ManagedTor, data_dir: Option<&str>, unknown: &mut bool) -> Option<String> {
    let Some(cause) = &tor.cause else {
        return tor
            .flagged
            .then(|| "The Tor network no longer recommends this Tor version.".to_owned());
    };
    Some(match cause {
        TorCause::ClockSkew(_) => return None,
        TorCause::Missing | TorCause::InstallDefect | TorCause::Unavailable => {
            debug_assert_eq!(cause.fix_list(), Some(FixList::Install));
            install_sentence(cause)?.to_owned()
        }
        TorCause::LaunchFailed => "Tor did not start.".to_owned(),
        TorCause::Exited(code) => died_sentence(tor.respawn_count, *code),
        TorCause::Unusable(kind) => unusable_sentence(kind.as_ref(), data_dir, unknown),
        // Clock first: a wrong clock also stops every handshake, Tor may name
        // nothing more specific than the handshake, and the date takes the
        // operator ten seconds to check.
        TorCause::OutboundBlocked | TorCause::DirectoryUnreachable => {
            debug_assert_eq!(cause.fix_list(), Some(FixList::Network));
            CANNOT_REACH.to_owned()
        }
        TorCause::DescriptorLimit(open) => {
            format!("Tor reached the open-file limit ({open} open). Raise the limit.")
        }
        TorCause::Unanswered => "Tor stopped answering and is being started again.".to_owned(),
        TorCause::OnionRefused => {
            "Tor refused to publish this node's address again and is being started again."
                .to_owned()
        }
        TorCause::Stranded => {
            "Tor stopped making progress after this node's clock changed, and is being started again."
                .to_owned()
        }
        TorCause::Unknown { .. } => {
            *unknown = true;
            return None;
        }
    })
}

fn unusable_sentence(
    kind: Option<&Unusable>,
    data_dir: Option<&str>,
    unknown: &mut bool,
) -> String {
    let named = data_dir.map_or_else(String::new, |path| format!(" {path}"));
    match kind {
        Some(Unusable::Exhausted { free, needed }) => format!(
            "Tor's data directory{named} has {} free and Tor needs {}. Free space there.",
            spoken_bytes(*free),
            spoken_bytes(*needed)
        ),
        Some(Unusable::Unknown { .. }) => {
            *unknown = true;
            format!("Tor's data directory{named} could not be used.")
        }
        Some(Unusable::Unwritable) | None => {
            format!("Tor's data directory{named} could not be used.")
        }
    }
}

fn died_sentence(count: u32, exit_code: Option<i32>) -> String {
    if count <= 1 {
        return "Tor stopped and is being started again.".to_owned();
    }
    match exit_code {
        Some(code) => format!(
            "Tor has stopped {count} times. The last exit code was {code}. It is being started again."
        ),
        None => format!("Tor has stopped {count} times and is being started again."),
    }
}

/// The quiet line, said only when the bootstrap line is not.
fn quiet_sentence(status: &TorStatus, unknown: &mut bool) -> Option<String> {
    if let Some(TorQuiet::Unknown { .. }) = status.tor_quiet {
        *unknown = true;
    }
    if status
        .tor
        .as_ref()
        .is_some_and(|tor| tor.progress.is_some())
    {
        return None;
    }
    Some(match status.tor_quiet.as_ref()? {
        TorQuiet::Unreached { age } => format!(
            "Peers are known, but Tor has not been able to reach them for {}.",
            spoken_duration(*age)
        ),
        TorQuiet::Unknown { .. } => {
            *unknown = true;
            return None;
        }
    })
}

/// The clock clause: Tor's figure, else the consensus check's lower bound,
/// else Tor's word that relays' certificates read as out of date.
fn clock_sentence(tor: &ManagedTor, unknown: &mut bool) -> Option<String> {
    if let Some(TorCause::ClockSkew(Some(Skew::Unknown { .. }))) = &tor.cause {
        *unknown = true;
    }
    let behind = tor.onion.as_ref().and_then(|onion| match onion.cause {
        Some(OnionCause::ClockBehind(seconds)) => Some(seconds),
        _ => None,
    });
    match &tor.cause {
        Some(TorCause::ClockSkew(Some(skew @ (Skew::Measured(_) | Skew::Minimum(_))))) => {
            Some(reported(skew, behind.is_some()))
        }
        _ if behind.is_some() => behind.map(lower_bound),
        Some(TorCause::ClockSkew(None)) => Some(format!(
            "Tor reports that the date or time on this node's computer looks wrong, so it cannot connect. {NODE_CHECK}"
        )),
        _ => None,
    }
}

/// Whether [`render`] appends [`clock_sentence`] for `status`.
///
/// A page that shows the rendering asks this so it does not say the clock a
/// second time. The answer is the sentence's own `Some`: a line that mentions
/// a date or the word clock for another reason is false, and so is a reading
/// this build does not know.
#[must_use]
pub fn names_clock(status: &TorStatus) -> bool {
    let Some(tor) = status.tor.as_ref() else {
        return false;
    };
    let mut unknown = false;
    clock_sentence(tor, &mut unknown).is_some()
}

/// Tor's figure. The reachability clause is the consensus check's.
fn reported(skew: &Skew, consensus_behind: bool) -> String {
    let (seconds, bound) = match skew {
        Skew::Measured(seconds) => (*seconds, ""),
        Skew::Minimum(seconds) => (*seconds, "at least "),
        Skew::Unknown { .. } => (0, ""),
    };
    let span = spoken_span(seconds.unsigned_abs());
    let direction = if seconds < 0 { "behind" } else { "ahead of" };
    let reach = if consensus_behind {
        " Others may not be able to reach this node."
    } else {
        ""
    };
    format!("This node's clock is {bound}{span} {direction} the Tor network's.{reach} {NODE_CHECK}")
}

/// The consensus check's lower bound. It only sees a clock behind.
fn lower_bound(behind: u64) -> String {
    let span = spoken_span(behind);
    format!(
        "This node's clock is at least {span} behind the Tor network's. Others may not be able to reach this node. {NODE_CHECK}"
    )
}

/// The onion's clause, when it is down. The clock's is the clock clause.
fn onion_sentence(tor: &ManagedTor, unknown: &mut bool) -> Option<String> {
    let onion = tor.onion.as_ref()?;
    if matches!(onion.directory, Some(OnionDirectory::Unknown { .. })) {
        *unknown = true;
    }
    match (&onion.state, &onion.cause) {
        (OnionState::Unreachable, Some(OnionCause::ProbeMissed | OnionCause::DescriptorMissing)) => Some(
            "Peers cannot reach this node through Tor right now. Its address is being published again."
                .to_owned(),
        ),
        (OnionState::Unreachable, Some(OnionCause::UploadsRefused)) => Some(
            "The Tor network is not accepting this node's address right now. Others may not be able to reach this node."
                .to_owned(),
        ),
        (OnionState::Unreachable, Some(OnionCause::PublishedElsewhere)) => Some(
            "Another computer is using this node's Tor address and key, so peers may reach it instead of this node. Stop the other one, or give this node its own key."
                .to_owned(),
        ),
        (OnionState::Unreachable, Some(OnionCause::GuardsRefused)) => Some(
            "Tor refused this node's guard settings, so its address is not published and peers cannot reach it through Tor. This is a fault in this release; please report it. The node keeps trying."
                .to_owned(),
        ),
        (OnionState::Unreachable, Some(OnionCause::GuardsUnfilled)) => Some(
            "Tor does not yet know enough of the network to choose this node's guards, so its address is not published yet and peers cannot reach it through Tor. It is published once Tor's view of the network is complete."
                .to_owned(),
        ),
        (OnionState::Unreachable, Some(OnionCause::NetworkDown)) => Some(
            "Peers cannot reach this node through Tor until Tor reaches its network again."
                .to_owned(),
        ),
        (OnionState::Unknown { .. }, _) | (_, Some(OnionCause::Unknown { .. })) => {
            *unknown = true;
            None
        }
        _ => None,
    }
}

/// The words for a staking wallet's onion, on the wallet's operator alarm
/// (`TOR_SUPERVISOR_LIFT_ROUND.md` §7 items 3, 8 and 9): a clause that
/// follows the row's name, then what to do. `age` is how long the state has
/// stood, in seconds. `serving_full` is whether the wallet is turning
/// connections away at its serving cap right now. `None` for a cause this
/// build does not know.
///
/// They speak of the stake and of the checks made of it, never of a node or
/// of peers, and they carry no address. For [`OnionCause::Unchecked`] they
/// do not say the wallet cannot be reached, because nothing found that.
#[must_use]
pub fn persona_onion_sentence(cause: &OnionCause, age: u64, serving_full: bool) -> Option<String> {
    const AT_RISK: &str =
        "While this lasts your stake can miss its checks, and missed checks cost the bond.";
    Some(match cause {
        OnionCause::ProbeMissed if serving_full => format!(
            "the checks of your stake may not be getting through: this wallet is answering as many connections as it allows and is turning the rest away. See \"Answering challenges\". {AT_RISK}"
        ),
        OnionCause::ProbeMissed => format!(
            "the checks of your stake cannot reach this wallet through Tor right now. Its staking address is being published again. {AT_RISK}"
        ),
        OnionCause::DescriptorMissing => format!(
            "the Tor network no longer lists this wallet's staking address, so the checks of your stake cannot find it. It is being published again. {AT_RISK}"
        ),
        OnionCause::UploadsRefused => format!(
            "the Tor network is not accepting this wallet's staking address right now, so the checks of your stake may not reach it. {AT_RISK}"
        ),
        OnionCause::ClockBehind(behind) => format!(
            "this computer's clock is at least {} behind the Tor network's, so the checks of your stake may not reach this wallet. {WALLET_CHECK} {AT_RISK}",
            spoken_span(*behind)
        ),
        OnionCause::PublishedElsewhere => format!(
            "another copy of this wallet is running somewhere and is using its staking address, so the checks of your stake may reach that copy and not this one. Close the other copy. {AT_RISK}"
        ),
        OnionCause::GuardsRefused => format!(
            "Tor refused this wallet's guard settings, so its staking address is not published and the checks of your stake cannot reach it. This is a fault in this release; please report it. The wallet keeps trying. {AT_RISK}"
        ),
        OnionCause::GuardsUnfilled => format!(
            "Tor does not yet know enough of the network to choose this wallet's guards, so its staking address is not published yet. It is published once Tor's view of the network is complete. {AT_RISK}"
        ),
        OnionCause::NetworkDown => format!(
            "Tor cannot reach its network from this computer right now, so the checks of your stake cannot reach this wallet. Check this computer's internet connection. {AT_RISK}"
        ),
        OnionCause::Unchecked => format!(
            "for {} this wallet has not been able to confirm that the checks of your stake can reach it. It may still be reachable. If this does not clear, close this program and start it again.",
            spoken_span(age)
        ),
        OnionCause::Unknown { .. } => return None,
    })
}

/// The bootstrap line: the percent, and how it is going. `progress` is a
/// sample, never a stand-in for a missing one (RK-D23).
fn bootstrap_sentence(tor: &ManagedTor, progress: u8, unknown: &mut bool) -> String {
    let fetching = format!("Tor is fetching the network directory ({progress}%)");
    let Some(Bootstrap {
        pace,
        unchanged,
        download,
        window,
    }) = &tor.bootstrap
    else {
        return format!("{fetching}.");
    };
    let held = spoken_duration(*unchanged);
    let window = spoken_duration(*window);
    match (pace, download) {
        (Pace::Advancing, Some(bytes)) if *bytes > 0 => format!(
            "{fetching}. {} arrived in the last {window}.",
            spoken_bytes(*bytes)
        ),
        (Pace::Advancing, _) => format!("{fetching}."),
        (Pace::Slow, Some(bytes)) => format!(
            "{fetching}, unchanged for {held}. {} arrived in the last {window}; a slow directory mirror can hold this for minutes.",
            spoken_bytes(*bytes)
        ),
        (Pace::Stalled, _) => {
            format!("{fetching}, unchanged for {held}. Nothing arrived in the last {window}.")
        }
        (Pace::Slow, None) | (Pace::Unread, _) => format!("{fetching}, unchanged for {held}."),
        (Pace::Unknown { .. }, _) => {
            *unknown = true;
            format!("{fetching}.")
        }
    }
}

/// The words for one fix: what the operator may do, and what follows from
/// it. `None` for a fix this build does not know. The status line joins
/// these in the reply's order; a client that offers the fixes one by one
/// says each in the same words.
#[must_use]
pub fn fix_sentence(fix: &Fix) -> Option<&'static str> {
    match fix {
        Fix::RestoreManaged => Some("Restore the bundled Tor, or name one that passes its check."),
        Fix::SystemPackage => Some(
            "Install or upgrade this system's Tor package, or name a Tor that passes its check.",
        ),
        Fix::UpgradeShekyl => Some("Upgrade Shekyl when a release updates the bundled Tor."),
        Fix::Operator => Some("Or use a Tor you run yourself."),
        Fix::ClearnetOn => Some("Or turn clearnet on and keep Tor managed."),
        Fix::ClearnetOnly => Some(
            "Or turn Tor off, with clearnet on, and send over the open network. The link is encrypted, but the peers this node connects to will see your address, and someone watching your network line may tell when you send.",
        ),
        Fix::Unknown { .. } => None,
    }
}

fn fixes_sentence(fixes: &[Fix], unknown: &mut bool) -> String {
    let mut parts = Vec::new();
    for fix in fixes {
        match fix_sentence(fix) {
            Some(sentence) => parts.push(sentence),
            None => *unknown = true,
        }
    }
    parts.join(" ")
}

/// A duration, as the log says it.
fn spoken_duration(seconds: u64) -> String {
    if seconds < 60 {
        format!("{seconds} s")
    } else {
        format!("{} min {} s", seconds / 60, seconds % 60)
    }
}

/// A span that can run to days, at the precision the clock line needs.
fn spoken_span(seconds: u64) -> String {
    if seconds >= 86_400 {
        format!("{} d {} h", seconds / 86_400, seconds % 86_400 / 3_600)
    } else if seconds >= 3_600 {
        format!("{} h {} min", seconds / 3_600, seconds % 3_600 / 60)
    } else {
        spoken_duration(seconds)
    }
}

fn spoken_bytes(bytes: u64) -> String {
    // CLIPPY: a display figure; a byte count below 2^52 is exact in f64.
    #[allow(clippy::cast_precision_loss)]
    let value = bytes as f64;
    if bytes < 1_000 {
        format!("{bytes} bytes")
    } else if bytes < 1_000_000 {
        format!("{:.1} kB", value / 1e3)
    } else {
        format!("{:.1} MB", value / 1e6)
    }
}
