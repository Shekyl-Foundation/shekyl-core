// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The node layer (`TOR_SUPERVISOR_LIFT_ROUND.md` §3.3, `TSR-Q19`): what only
//! a node has, beside the Tor it may run.
//!
//! [`NodeLayer`] owns the relay's verdict, the sessions each connector holds,
//! the dial tally, the onion-path reading and the connector settings. It
//! answers Health's `hiding` and its own part of `daemon_status`. It owns no
//! Tor state and sends Tor nothing. Under `off` or an operator's Tor it runs
//! alone. Under a managed Tor it sits beside that Tor's instance, and the two
//! reach each other by messages only, never a shared read (Rick, 2026-11-28):
//!
//! - **To the instance** go the [`HostInput`]s any host may send: a want
//!   for a check ([`HostInput::CheckWanted`]), a fact that answered one
//!   ([`HostInput::CheckAnswered`]), and a cadence for the posture line
//!   ([`HostInput::Say`]). When the daemon speaks stays the instance's, under its
//!   one cap.
//! - **From the instance** come its [`Report`]s: a check's verdict, where it
//!   stands after each fold, a restart, the live check. The reading and the
//!   quiet line are gated on those, as they happen.
//! - **The status** is two answers composed ([`NodeLayer::status`]): this
//!   layer's facts, read now, and the instance's own part, read by the
//!   instance when it answered. Each carries its own ages, and nothing here
//!   presents the two as one moment.
//!
//! This layer is sans-IO, like the instance's core: [`NodeEffect`]s come out,
//! and its actor ([`actor`]) performs them.

use shekyl_tor_control_client::binary::{TorDisposition, CURRENT_DISPOSITION};
use shekyl_tor_control_client::supervisor::{
    age, OnionPath, PathReading, Report, RunState, SayAsk,
};
use shekyl_tor_status::{self as wire, ManagedTor, TorStatus};
use shekyl_tor_supervisor::HostInput;
use shekyl_warning::Edge;

pub(super) mod actor;
mod dials;
mod facts;

pub(super) use dials::{DialTally, TorCensus};
use facts::TorQuiet;
pub(super) use facts::{own_tx, Connectors, OwnTx, Sessions, TorSetting};
pub(super) use shekyl_p2p::OriginVerdict;

/// What the node itself learns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum NodeFact {
    /// The relay's hop-0 verdict for a local origin moved (`GS-Q3`).
    Origin(OriginVerdict),
    /// The sessions each connector holds changed (`TSR-Q12`): what the node
    /// syncs over. Display only.
    Sessions(Sessions),
    /// The dialer's tally of this node's Tor dials changed (§4.2). Display
    /// only, never a cause (`TSR-Q14`).
    Dials(DialTally),
    /// The onion path worked at `at` (§4.5a): the Tor connector completed an
    /// outbound onion dial, or a new inbound Tor session was established. The
    /// probe of this node's own onion is dropped in its handshake, so it is
    /// never one.
    PathWorked {
        /// When, on the process clock.
        at: u64,
    },
    /// The Tor connector asks for a reading after `after`: a failed dial
    /// waits on it (§4.5a). `draw` is a CSPRNG draw for a check's delay.
    PathWanted {
        /// The failure's instant, on the process clock.
        after: u64,
        /// The draw for the check's delay.
        draw: u64,
    },
}

/// What the node layer asks to be done.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum NodeEffect {
    /// Publish the onion-path reading on the Tor link for the connector's
    /// path source (§4.5a): it changed.
    Reading(PathReading),
    /// Send the instance this input. With no instance (`off`, an operator's
    /// Tor) there is no one to send it to, and it is dropped: nothing the
    /// node layer asks of a Tor exists without one.
    Instance(HostInput),
}

/// The node layer's state.
#[derive(Debug)]
pub(super) struct NodeLayer {
    connectors: Connectors,
    /// The relay's hop-0 verdict, as last folded (`GS-Q3`).
    origin: OriginVerdict,
    /// The sessions each connector holds, as last folded.
    sessions: Sessions,
    /// What this node's own Tor dials show (§4.2). Display only.
    dials: dials::Dials,
    /// The latest fact about the onion path. `None` until the first.
    latest: Option<PathReading>,
    /// The instance as its last report found it. Under `off` or an
    /// operator's Tor no report comes, and no Tor runs.
    tor: RunState,
    /// Where this build's Tor comes from. The fixes are worded from this
    /// and from nothing else about the pin or the system row (TB-14). The
    /// build's own in production; a test may name one, so a pinned trace
    /// is the same on every target.
    source: TorSource,
}

impl NodeLayer {
    /// Start under `connectors` at `now`, with this build's source.
    pub(super) fn start(connectors: Connectors, now: u64) -> Self {
        Self::start_with(connectors, TorSource::of(&CURRENT_DISPOSITION), now)
    }

    /// Start under `connectors` at `now`, offering the fixes of `source`.
    pub(super) fn start_with(connectors: Connectors, source: TorSource, now: u64) -> Self {
        Self {
            connectors,
            origin: OriginVerdict::Absent,
            sessions: Sessions::default(),
            dials: dials::Dials::new(now),
            latest: None,
            tor: RunState::default(),
            source,
        }
    }

    /// Fold one fact the node learned. Then, as after every fold, Tor's own
    /// statement that it cannot reach its network is an impaired reading.
    pub(super) fn on(&mut self, fact: NodeFact, now: u64) -> Vec<NodeEffect> {
        let mut effects = match fact {
            NodeFact::Origin(verdict) => self.origin_verdict(verdict),
            NodeFact::Sessions(sessions) => {
                self.sessions = sessions;
                Vec::new()
            }
            NodeFact::Dials(tally) => self.dial_evidence(tally),
            NodeFact::PathWorked { at } => self.path_fact(OnionPath::Working, at, true),
            NodeFact::PathWanted { after, draw } => self.path_wanted(now, after, draw),
        };
        effects.extend(self.unreachable_impairs(now));
        effects
    }

    /// Fold one report from the instance.
    pub(super) fn report(&mut self, report: Report, now: u64) -> Vec<NodeEffect> {
        match report {
            // The instance already retired the want its own verdict answers.
            Report::Checked { reading, tor } => {
                self.tor = tor;
                self.path_fact(reading.path, reading.at, false)
            }
            Report::Alive(tor) => {
                self.tor = tor;
                self.quiet_line()
            }
            Report::Running { at } | Report::Woke { at } => {
                self.restart(at);
                Vec::new()
            }
            Report::Standing(tor) => {
                self.tor = tor;
                Vec::new()
            }
            Report::Unreachable => self.unreachable_impairs(now),
        }
    }

    /// A Tor reached Running, or the machine woke, at `at`: a reading or a
    /// dial failure from before it does not stand the quiet line
    /// (`DIALER_OUTAGE_EVIDENCE.md` §6.1). A wake the quiet line already
    /// started at or after is left as it is, so a second report of the same
    /// sleep does not take down a line that stood on a later reading. The
    /// actor folds a [`Report::Running`] or [`Report::Woke`] before the
    /// cells of that pass; this is the same restart.
    pub(super) fn restart(&mut self, at: u64) {
        self.dials.restart(at);
    }

    /// Health's one boolean, `hiding`: an address-hiding session exists now,
    /// the relay's verdict with no pin state (IG-Q67). Its own read, so a
    /// caller shown only Health causes no status read.
    pub(super) fn hiding(&self) -> bool {
        self.origin.hides_address()
    }

    /// The node's status at `now`: this layer's part, read now, beside the
    /// managed Tor's own part, `tor`, as the instance answered it with ages
    /// it took itself. `None` under `off` or an operator's Tor.
    pub(super) fn status(&self, tor: Option<ManagedTor>, now: u64) -> TorStatus {
        TorStatus {
            posture: wire::Posture {
                tor: match self.connectors.tor {
                    TorSetting::Managed => wire::TorSetting::Managed,
                    TorSetting::Operator => wire::TorSetting::Operator,
                    TorSetting::Off => wire::TorSetting::Off,
                },
                clearnet: if self.connectors.clearnet_on {
                    wire::Clearnet::On
                } else {
                    wire::Clearnet::Off
                },
            },
            origination: self.origination(),
            sync_connector: {
                let syncing = self.sessions.syncing();
                [
                    (syncing.clearnet, wire::Connector::Clearnet),
                    (syncing.tor, wire::Connector::Tor),
                ]
                .into_iter()
                .filter_map(|(on, connector)| on.then_some(connector))
                .collect()
            },
            tor_quiet: self.tor_quiet().map(|quiet| match quiet {
                TorQuiet::Unreached { since } => wire::TorQuiet::Unreached {
                    age: age(since, now),
                },
            }),
            tor: tor.map(|tor| ManagedTor {
                fix: fixes(&tor, self.source, self.connectors.clearnet_on).into(),
                ..tor
            }),
        }
    }

    /// `OwnTx`, with `Held` split by the relay's verdict: a session that
    /// hides the address and an exhausted pin is rebuilding; none is
    /// connecting (IG-Q68).
    fn origination(&self) -> wire::Origination {
        match own_tx(self.origin, self.connectors) {
            OwnTx::AddressHiding => wire::Origination::AddressHiding,
            OwnTx::Held if self.hiding() => wire::Origination::Rebuilding,
            OwnTx::Held => wire::Origination::Connecting,
            OwnTx::ClearnetOnly => wire::Origination::ClearnetOnly,
            OwnTx::Offline => wire::Origination::Offline,
        }
    }

    /// The quiet line, while Tor runs and names no cause (§4.2): the
    /// onion-path reading is impaired, peers are known, and a Tor dial
    /// launched since failed. A neutral fact, never a cause.
    fn tor_quiet(&self) -> Option<TorQuiet> {
        (self.tor.running && !self.tor.cause_named)
            .then(|| self.dials.line())
            .flatten()
    }

    /// The relay's verdict moved. Only a change in whether a local origin
    /// leaves is said. A loss asks for one announcement under the cap. A
    /// recovery asks to retire a loss not yet said, so churn inside the cap
    /// is silent, and to be said at once when there is none. The class moving
    /// on its own says nothing. The same routable state again is not a
    /// change. Health still follows the stored verdict.
    fn origin_verdict(&mut self, verdict: OriginVerdict) -> Vec<NodeEffect> {
        let was_leaving = self.origin.origin_leaves();
        let leaves = verdict.origin_leaves();
        self.origin = verdict;
        if was_leaving == leaves {
            return Vec::new();
        }
        let ask = if leaves {
            SayAsk::ForgiveElseNow
        } else {
            SayAsk::Once
        };
        vec![NodeEffect::Instance(HostInput::Say(ask))]
    }

    /// The dialer's tally moved. Display only (`TSR-Q14`): which reply a
    /// failed onion dial gets is the destination's to choose as much as the
    /// path's, so this never sets a cause.
    fn dial_evidence(&mut self, tally: DialTally) -> Vec<NodeEffect> {
        self.dials.fold(tally);
        self.quiet_line()
    }

    /// Re-read the quiet line, while Tor runs. It is said when it begins and
    /// when it ends, and only while no cause is named: as the progress line,
    /// in the instance's turn. The line that ends it is the same status
    /// without the quiet sentence.
    fn quiet_line(&mut self) -> Vec<NodeEffect> {
        if !self.tor.running {
            return Vec::new();
        }
        match self.dials.evaluate() {
            Some(Edge::Begins | Edge::Over) if !self.tor.cause_named => {
                vec![NodeEffect::Instance(HostInput::Say(SayAsk::Progress))]
            }
            // The line keeps the first impaired reading's instant, so what
            // it says does not move while it stands; a named cause speaks
            // for the node instead.
            Some(Edge::Begins | Edge::Changed | Edge::Over) | None => Vec::new(),
        }
    }

    /// A fact about the onion path, learned at `at`. A fact older than the
    /// latest one changes nothing. A fact answers every failure before it:
    /// one the node learned (`answers`) is told to the instance, whose want
    /// it may answer. The instance's own verdict already did.
    fn path_fact(&mut self, path: OnionPath, at: u64, answers: bool) -> Vec<NodeEffect> {
        if self.latest.is_some_and(|latest| latest.at > at) {
            return Vec::new();
        }
        let reading = PathReading { path, at };
        if self.latest == Some(reading) {
            return Vec::new();
        }
        self.latest = Some(reading);
        self.dials.read(reading);
        let mut effects = vec![NodeEffect::Reading(reading)];
        effects.extend(self.quiet_line());
        if answers {
            effects.push(NodeEffect::Instance(HostInput::CheckAnswered { at }));
        }
        effects
    }

    /// The connector asks for a reading after `after`, with `draw` for a
    /// check's delay. A fact after it already answers. While Tor says it
    /// cannot reach its network the answer is impaired now, and no check
    /// runs. Otherwise the instance is asked for its check, which it spaces
    /// and gates.
    fn path_wanted(&mut self, now: u64, after: u64, draw: u64) -> Vec<NodeEffect> {
        if self.latest.is_some_and(|latest| latest.at > after) {
            return Vec::new();
        }
        if self.tor.unreachable {
            return self.path_fact(OnionPath::Impaired, now, true);
        }
        vec![NodeEffect::Instance(HostInput::CheckWanted { after, draw })]
    }

    /// Tor's own statement that it cannot reach its network is an impaired
    /// reading, however it arrived (an event or a sample).
    fn unreachable_impairs(&mut self, now: u64) -> Vec<NodeEffect> {
        if self.tor.unreachable
            && self
                .latest
                .is_none_or(|reading| reading.path == OnionPath::Working)
        {
            self.path_fact(OnionPath::Impaired, now, true)
        } else {
            Vec::new()
        }
    }
}

/// Where this build's managed Tor comes from, for the words of its fixes
/// and for nothing else (TB-14). A pin row's path, floor and commands stay
/// in the binary check. A target with no managed Tor words the bundle's
/// remedies, as a pinned target does: that is what the status offered
/// before a system row existed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::tor) enum TorSource {
    /// A pinned bundle, or no managed Tor on this target.
    Bundled,
    /// The operating system's package.
    SystemPackage,
}

impl TorSource {
    /// The source `disposition` words its fixes from.
    pub(in crate::tor) fn of(disposition: &TorDisposition<'_>) -> Self {
        match disposition {
            TorDisposition::System(_) => Self::SystemPackage,
            TorDisposition::Pinned(_) | TorDisposition::Unavailable { .. } => Self::Bundled,
        }
    }

    /// The install cause's remedy: restore the bundle, or the system's package.
    fn install_fix(self) -> wire::Fix {
        match self {
            Self::Bundled => wire::Fix::RestoreManaged,
            Self::SystemPackage => wire::Fix::SystemPackage,
        }
    }

    /// The version flag's remedy: upgrade Shekyl, or the system's package.
    fn version_fix(self) -> wire::Fix {
        match self {
            Self::Bundled => wire::Fix::UpgradeShekyl,
            Self::SystemPackage => wire::Fix::SystemPackage,
        }
    }
}

/// The fixes the node's status offers for the managed Tor (`TOR_SUPERVISOR.md`
/// §5). Advice about this node's own settings, so the node layer gives it
/// and never applies it (`TSR-Q11`; `TOR_SUPERVISOR_LIFT_ROUND.md` §0.3 item
/// 8). [`shekyl_tor_status::TorCause::fix_list`] chooses the list. `source`
/// chooses the remedy for where this Tor comes from (Rick, 2026-12-24), and
/// `clearnet_on` drops clearnet-on when clearnet is already on.
///
/// The install list is the source's remedy, then a Tor of the operator's,
/// clearnet on only while it is off, then clearnet only. A Tor that did not
/// start has no version to flag, so the flag's remedy does not stand beside
/// that list. The network list is a Tor of the operator's, where a bridge
/// goes, then clearnet only, after the flag's remedy when the flag stands:
/// once the connections Tor has open are gone, an own transaction is held
/// until Tor reaches its network, and these are the two ways to send before
/// then (Rick, 2027-01-02). A cause with no list carries the flag's remedy
/// alone, when the flag stands (IG-Q70).
fn fixes(tor: &ManagedTor, source: TorSource, clearnet_on: bool) -> Vec<wire::Fix> {
    use wire::FixList;

    let list = tor.cause.as_ref().and_then(wire::TorCause::fix_list);
    let mut offered = Vec::new();
    // An install list stands in the flag's place: that Tor never started, so
    // it has no version to flag.
    if tor.flagged && list != Some(FixList::Install) {
        offered.push(source.version_fix());
    }
    match list {
        Some(FixList::Install) => {
            offered.push(source.install_fix());
            offered.push(wire::Fix::Operator);
            if !clearnet_on {
                offered.push(wire::Fix::ClearnetOn);
            }
            offered.push(wire::Fix::ClearnetOnly);
        }
        Some(FixList::Network) => {
            offered.extend([wire::Fix::Operator, wire::Fix::ClearnetOnly]);
        }
        None => {}
    }
    offered
}

#[cfg(test)]
pub(super) mod coupled;

#[cfg(test)]
mod tests;
