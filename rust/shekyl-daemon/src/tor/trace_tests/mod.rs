// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The action trace the node layer's split is proved against
//! (`TOR_SUPERVISOR_LIFT_ROUND.md` §9.1, L1).
//!
//! L1 takes the relay's verdict, the sessions, the dial tally and the
//! onion-path state out of the supervisor's core and gives them to the
//! daemon's node layer. The proof is that the host sees the same thing
//! before and after: every effect, in order, and the status after every
//! input. This module drives the node layer and the managed Tor's core,
//! coupled, through the world's inputs (Tor's and the node's) and its
//! deadlines. Actions, onion-path readings, the posture line as the log
//! says it, and the status in the wire's shape come out.
//!
//! Each run is a seeded world: a stand-in driver answers the supervisor's
//! requests as the real driver does (one in flight, its answer's decisions
//! leading the tail, a probe withheld once it no longer stands), and the
//! node and Tor do things at random times. Under `off` and an operator's Tor
//! the node alone does things: no Tor of the node's own exists to report a
//! process ending, a statement or a sleep. The run's whole trace is hashed,
//! and the digests are pinned in `testdata/node_layer_trace.txt`. They were
//! first recorded from the core as it stood before the split, so a split
//! that changes any effect, its order, or any status field changes a
//! digest. A change that means to alter what the core does changes one
//! too, and records the digests again: it writes the traces at its base
//! and at its head, and shows where each world first differs.
//!
//! The trace has to reach the states where one input reads both halves
//! (rule 47): Tor saying it cannot reach its network while a reading is
//! held, a node fact answering a waiting want, a check's verdict becoming a
//! reading, the quiet line, the relay's verdict spoken through the posture
//! line's cap, and a reading under a Tor the node does not run. Each is
//! counted, the counts are pinned beside the digests, and each must be
//! above zero.
//!
//! On a mismatch the test writes each run's full trace to a temporary
//! directory and names it. The pinned file changes only by copying a
//! summary in by hand; there is no switch that rewrites it.

use std::collections::BTreeMap;
use std::time::Duration;

use sha2::{Digest, Sha256};
use shekyl_tor_control_client::control::RelayFingerprint;
use shekyl_tor_control_client::supervisor::{Action, Core, Input, OnionPath, Policy};
use shekyl_tor_control_client::vanguard_rotation::VanguardsMode;

use shekyl_tor_control_client::binary::TorDisposition;

use super::node::coupled::{Coupled, Seen};
use super::node::{
    Connectors, DialTally, NodeFact, OriginVerdict, Sessions, TorCensus, TorSetting,
};

mod driver;

/// The pinned digests and reach counts.
const PINNED: &str = include_str!("../testdata/node_layer_trace.txt");

/// The disposition the pinned trace's node offers fixes for: a bundled Tor's,
/// on every target. The fixes depend on where a build's Tor comes from
/// (TB-14), and the pin is one file, so the trace fixes it; the node's own
/// tests hold each disposition's fixes (`node/tests.rs`).
const TRACE_DISPOSITION: TorDisposition<'static> = TorDisposition::Unavailable {
    reason: "the trace offers a bundled Tor's fixes on every target",
};

/// The data directory the posture line names.
const DATA_DIR: &str = "/data";

const SECOND: u64 = 1_000_000_000;
const MINUTE: u64 = 60 * SECOND;

/// How long each world runs before the node stops.
const HORIZON: u64 = 3 * 60 * MINUTE;

/// The wall clock at process time zero, in Unix seconds.
const WALL_AT_ZERO: u64 = 1_800_000_000;

/// The descriptor id every upload and fetch in these worlds names.
const DESCRIPTOR_ID: &str = "trace-descriptor";

/// The revision counter of this service's current descriptor.
const REVISION: u64 = 7;

/// What the node learns: the node layer's facts. Before the split they were
/// the core's own inputs, and the pinned trace names them so.
#[derive(Clone, Copy, Debug)]
enum NodeEvent {
    /// The relay's hop-0 verdict moved.
    Origin(OriginVerdict),
    /// The sessions each connector holds.
    Sessions(Sessions),
    /// The dialer's tally of Tor dials.
    Dials(DialTally),
    /// An outbound onion dial completed.
    DialOpened { at: u64 },
    /// A peer reached this node's onion.
    InboundSession { at: u64 },
    /// The Tor connector wants a reading after `after`.
    PathWanted { after: u64, draw: u64 },
}

/// One thing the world does.
#[derive(Debug)]
enum Event {
    /// Tor, or the driver's answer about it.
    Tor(Input),
    /// The node.
    Node(NodeEvent),
}

/// Fold one world event into the coupled node layer and instance.
fn fold_event(coupled: &mut Coupled, event: Event, now: u64) -> Vec<Seen> {
    match event {
        Event::Tor(input) => coupled.on_tor(input, now),
        Event::Node(event) => coupled.on_node(node_fact(&event), now),
    }
}

/// A node event as the fact the node layer folds.
fn node_fact(event: &NodeEvent) -> NodeFact {
    match *event {
        NodeEvent::Origin(verdict) => NodeFact::Origin(verdict),
        NodeEvent::Sessions(sessions) => NodeFact::Sessions(sessions),
        NodeEvent::Dials(tally) => NodeFact::Dials(tally),
        NodeEvent::DialOpened { at } | NodeEvent::InboundSession { at } => {
            NodeFact::PathWorked { at }
        }
        NodeEvent::PathWanted { after, draw } => NodeFact::PathWanted { after, draw },
    }
}

/// SplitMix64: a seeded stream, so each world is the same on every run.
struct Draws(u64);

impl Draws {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `low..=high`.
    fn within(&mut self, low: u64, high: u64) -> u64 {
        low + self.next() % (high - low + 1)
    }

    /// True `percent` times in a hundred.
    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
}

/// Something the world does later.
#[derive(Debug)]
enum Later {
    /// A request's answer, for the request numbered `number`.
    Reply { number: u64, inputs: Vec<Input> },
    /// An event from Tor's process, for the incarnation it belongs to.
    Incarnation { generation: u64, input: Input },
    /// An event the world sends whatever runs.
    World(WorldEvent),
}

/// The world's own doings, drawn ahead of the run.
#[derive(Clone, Copy, Debug)]
enum WorldEvent {
    Origin,
    Sessions,
    Dials,
    DialOpened,
    InboundSession,
    PathWanted,
    ExternalBlocked,
    ExternalCleared,
    DirectoryUnreachable,
    ClockJumped,
    Resumed,
    ProcessEnded,
    ControlEnded,
    TooManyFiles,
    CertificateOutOfDate,
    DangerousVersion,
}

impl WorldEvent {
    /// Whether the node does this, not Tor. A node that runs no Tor of its
    /// own sees only these: under `off` or an operator's Tor no process,
    /// control connection or timer of a managed Tor exists to report the
    /// rest.
    const fn is_nodes(self) -> bool {
        matches!(
            self,
            Self::Origin
                | Self::Sessions
                | Self::Dials
                | Self::DialOpened
                | Self::InboundSession
                | Self::PathWanted
        )
    }
}

/// The world's doings and their weights.
const WORLD: [(WorldEvent, u64); 16] = [
    (WorldEvent::Origin, 30),
    (WorldEvent::Sessions, 20),
    (WorldEvent::Dials, 60),
    (WorldEvent::DialOpened, 20),
    (WorldEvent::InboundSession, 20),
    (WorldEvent::PathWanted, 40),
    (WorldEvent::ExternalBlocked, 10),
    (WorldEvent::ExternalCleared, 10),
    (WorldEvent::DirectoryUnreachable, 10),
    (WorldEvent::ClockJumped, 5),
    (WorldEvent::Resumed, 5),
    (WorldEvent::ProcessEnded, 5),
    (WorldEvent::ControlEnded, 3),
    (WorldEvent::TooManyFiles, 3),
    (WorldEvent::CertificateOutOfDate, 3),
    (WorldEvent::DangerousVersion, 1),
];

/// The states where one input reads both halves, counted.
#[derive(Default)]
struct Reach {
    counts: BTreeMap<&'static str, u64>,
}

impl Reach {
    fn hit(&mut self, name: &'static str) {
        *self.counts.entry(name).or_default() += 1;
    }
}

/// The reach counters every pinned file must name, each above zero.
const REACHED: [&str; 10] = [
    "check_says_impaired",
    "check_says_working",
    "node_fact_answers_want",
    "origin_said",
    "origin_unsaid",
    "quiet_line_said",
    "quiet_line_stands",
    "tor_unreachable_impairs",
    "unmanaged_path_reading",
    "wanted_while_unreachable",
];

/// One world, driven to its end.
struct World {
    coupled: Coupled,
    draws: Draws,
    managed: bool,
    queue: Vec<(u64, u64, Later)>,
    sequence: u64,
    generation: u64,
    progress: u8,
    read: u64,
    trace: String,
    folds: u64,
    reach: Reach,
    /// The want the connector holds open, as the trace sees it.
    want: Option<u64>,
    stopped: bool,
}

impl World {
    fn new(coupled: Coupled, seed: u64, managed: bool) -> Self {
        Self {
            coupled,
            draws: Draws(seed),
            managed,
            queue: Vec::new(),
            sequence: 0,
            generation: 0,
            progress: 0,
            read: 0,
            trace: String::new(),
            folds: 0,
            reach: Reach::default(),
            want: None,
            stopped: false,
        }
    }

    fn later(&mut self, at: u64, later: Later) {
        self.sequence += 1;
        self.queue.push((at, self.sequence, later));
    }

    /// Draw the world's own doings for the whole run: the node's alone when
    /// the node runs no Tor.
    fn draw_world(&mut self) {
        let world: Vec<(WorldEvent, u64)> = WORLD
            .into_iter()
            .filter(|(event, _)| self.managed || event.is_nodes())
            .collect();
        let total: u64 = world.iter().map(|(_, weight)| weight).sum();
        let mut at = 0;
        loop {
            at += self.draws.within(10 * SECOND, 4 * MINUTE);
            if at >= HORIZON {
                break;
            }
            let mut pick = self.draws.within(0, total - 1);
            let mut chosen = world[0].0;
            for &(event, weight) in &world {
                if pick < weight {
                    chosen = event;
                    break;
                }
                pick -= weight;
            }
            self.later(at, Later::World(chosen));
        }
    }

    fn wall(now: u64) -> u64 {
        WALL_AT_ZERO + now / SECOND
    }

    /// The node's or Tor's doing, at `now`.
    fn world_event(&mut self, event: WorldEvent, now: u64) -> Event {
        let draws = &mut self.draws;
        match event {
            WorldEvent::Origin => Event::Node(NodeEvent::Origin(match draws.within(0, 2) {
                0 => OriginVerdict::Absent,
                1 => OriginVerdict::Connected,
                _ => OriginVerdict::Routable,
            })),
            WorldEvent::Sessions => Event::Node(NodeEvent::Sessions(Sessions {
                clearnet: u32::try_from(draws.within(0, 3)).expect("small"),
                tor: u32::try_from(draws.within(0, 3)).expect("small"),
            })),
            WorldEvent::Dials => {
                let census = match draws.within(0, 3) {
                    0 => TorCensus::Empty,
                    _ => TorCensus::Held {
                        seats: u32::try_from(draws.within(1, 8)).expect("small"),
                        since: now.saturating_sub(draws.within(0, 30 * MINUTE)),
                    },
                };
                Event::Node(NodeEvent::Dials(DialTally {
                    // Mostly a failure just now, so a tally after an
                    // impaired reading stands the quiet line.
                    failed_attempt_began: draws
                        .chance(75)
                        .then(|| now.saturating_sub(draws.within(0, MINUTE))),
                    census,
                }))
            }
            WorldEvent::DialOpened => Event::Node(NodeEvent::DialOpened { at: now }),
            WorldEvent::InboundSession => Event::Node(NodeEvent::InboundSession { at: now }),
            WorldEvent::PathWanted => Event::Node(NodeEvent::PathWanted {
                after: now.saturating_sub(draws.within(0, 30 * SECOND)),
                draw: draws.next(),
            }),
            WorldEvent::ExternalBlocked => Event::Tor(Input::ExternalBlocked),
            WorldEvent::ExternalCleared => Event::Tor(Input::ExternalCleared),
            WorldEvent::DirectoryUnreachable => Event::Tor(Input::DirectoryUnreachable),
            WorldEvent::ClockJumped => Event::Tor(Input::ClockJumped),
            WorldEvent::Resumed => Event::Tor(Input::Resumed {
                late_by: Duration::from_secs(draws.within(11, 600)),
            }),
            WorldEvent::ProcessEnded => Event::Tor(Input::ProcessEnded { exit_code: Some(1) }),
            WorldEvent::ControlEnded => Event::Tor(Input::ControlEnded),
            WorldEvent::TooManyFiles => Event::Tor(Input::TooManyFiles {
                open: draws.within(1000, 9000),
            }),
            WorldEvent::CertificateOutOfDate => Event::Tor(Input::CertificateOutOfDate),
            WorldEvent::DangerousVersion => Event::Tor(Input::DangerousVersion),
        }
    }

    fn record_status(&mut self, now: u64) {
        let status = serde_json::to_string(&self.coupled.view(now)).expect("the status serialises");
        let hiding = self.coupled.hiding();
        note(
            &mut self.trace,
            format_args!("  status hiding={hiding} {status}"),
        );
    }

    /// Fold one event and count what it reached.
    fn fold(&mut self, event: Event, now: u64) -> Vec<Seen> {
        self.folds += 1;
        note(&mut self.trace, format_args!("t={now} fold {event:?}"));
        let kind = Kind::of(&event, self.coupled.hiding());
        let seen = fold_event(&mut self.coupled, event, now);
        self.count(&kind, &seen, now);
        self.record_status(now);
        seen
    }

    /// A deadline that does nothing is the composition's own wake-up, not
    /// something the host sees, and the split may move one; only a deadline
    /// that produced an effect is part of the trace.
    fn fold_deadline(&mut self, now: u64) -> Vec<Seen> {
        let seen = self.coupled.on_deadline(now);
        if seen.is_empty() {
            return seen;
        }
        self.folds += 1;
        note(&mut self.trace, format_args!("t={now} deadline"));
        // A check's verdict also comes at a deadline: a probe past its
        // bound, or the directory half settling.
        self.count(&Kind::Check, &seen, now);
        self.record_status(now);
        seen
    }

    fn count(&mut self, kind: &Kind, seen: &[Seen], now: u64) {
        let impaired = seen
            .iter()
            .any(|item| matches!(item, Seen::Path(reading) if reading.path == OnionPath::Impaired));
        let working = seen
            .iter()
            .any(|item| matches!(item, Seen::Path(reading) if reading.path == OnionPath::Working));
        let announced = seen
            .iter()
            .any(|item| matches!(item, Seen::Act(Action::Announce)));
        let progress = seen
            .iter()
            .any(|item| matches!(item, Seen::Act(Action::SayProgress)));
        match kind {
            Kind::TorUnreachable if impaired => self.reach.hit("tor_unreachable_impairs"),
            Kind::PathWanted { .. } if impaired => self.reach.hit("wanted_while_unreachable"),
            Kind::NodeFact { at } => {
                if self.want.is_some_and(|after| *at > after) {
                    self.reach.hit("node_fact_answers_want");
                }
            }
            Kind::Origin { before } => {
                if self.managed && *before != self.coupled.hiding() {
                    if announced {
                        self.reach.hit("origin_said");
                    } else {
                        self.reach.hit("origin_unsaid");
                    }
                }
            }
            Kind::Check if working => self.reach.hit("check_says_working"),
            Kind::Check if impaired => self.reach.hit("check_says_impaired"),
            _ => {}
        }
        if let Kind::PathWanted { after } = kind {
            if !seen.iter().any(|item| matches!(item, Seen::Path(_))) {
                self.want = Some(self.want.map_or(*after, |held| held.max(*after)));
            }
        }
        for item in seen {
            if let Seen::Path(reading) = item {
                if self.want.is_some_and(|after| reading.at > after) {
                    self.want = None;
                }
                if !self.managed {
                    self.reach.hit("unmanaged_path_reading");
                }
            }
        }
        let quiet = self.coupled.view(now).tor_quiet.is_some();
        if quiet {
            self.reach.hit("quiet_line_stands");
            if progress {
                self.reach.hit("quiet_line_said");
            }
        }
    }

    /// Run the world to its end.
    fn run(&mut self, first: Vec<Seen>) {
        self.record_status(0);
        self.perform(first, 0);
        self.draw_world();
        let mut stop_sent = false;
        let mut now = 0;
        let mut steps: u64 = 0;
        while !self.stopped {
            self.queue
                .sort_by_key(|(at, sequence, _)| std::cmp::Reverse((*at, *sequence)));
            let next_at = self.queue.last().map(|(at, _, _)| *at);
            let due = self.coupled.deadline();
            let stop_at = (!stop_sent).then_some(HORIZON);
            let Some(at) = [next_at, due, stop_at].into_iter().flatten().min() else {
                break;
            };
            now = at.max(now);
            if stop_at == Some(at)
                && next_at.is_none_or(|next| next > at)
                && due.is_none_or(|due| due > at)
            {
                stop_sent = true;
                let seen = self.fold(Event::Tor(Input::Shutdown), now);
                self.perform(seen, now);
                continue;
            }
            if next_at == Some(at) {
                let (_, _, later) = self.queue.pop().expect("a queued event");
                self.deliver(later, now);
            } else {
                let seen = self.fold_deadline(now);
                self.perform(seen, now);
            }
            steps += 1;
            assert!(
                steps < 2_000_000,
                "the world kept folding at {now}: a deadline that never moves"
            );
        }
    }

    fn deliver(&mut self, later: Later, now: u64) {
        match later {
            Later::Reply { number, inputs } => {
                if self.coupled.core().and_then(Core::in_flight) != Some(number) {
                    note(
                        &mut self.trace,
                        format_args!("t={now} stale reply {number}"),
                    );
                    return;
                }
                if let Some(core) = self.coupled.core_mut() {
                    core.begin_reply_fold();
                }
                let mut produced = Vec::new();
                for input in inputs {
                    produced.extend(self.fold(Event::Tor(input), now));
                }
                produced.extend(self.fold(Event::Tor(Input::Replied { number }), now));
                self.perform(produced, now);
            }
            Later::Incarnation { generation, input } => {
                if generation != self.generation {
                    return;
                }
                match input {
                    Input::BootstrapNoted { progress } => self.progress = progress,
                    Input::BootstrapComplete => self.progress = 100,
                    _ => {}
                }
                let seen = self.fold(Event::Tor(input), now);
                self.perform(seen, now);
            }
            Later::World(event) => {
                let event = self.world_event(event, now);
                let seen = self.fold(event, now);
                self.perform(seen, now);
            }
        }
    }
}

/// What kind of event a fold was, for the reach counters.
enum Kind {
    TorUnreachable,
    PathWanted { after: u64 },
    NodeFact { at: u64 },
    Origin { before: bool },
    Check,
    Other,
}

impl Kind {
    /// The kind of `event`, folded while Health read `hiding`.
    fn of(event: &Event, hiding: bool) -> Self {
        match event {
            Event::Tor(Input::ExternalBlocked | Input::DirectoryUnreachable) => {
                Self::TorUnreachable
            }
            Event::Tor(
                Input::ProbeArrived { .. }
                | Input::DirectoryAnswered { .. }
                | Input::DirectoriesDrawn { .. }
                | Input::DirectoryFetchAccepted { .. }
                | Input::Replied { .. },
            ) => Self::Check,
            Event::Node(NodeEvent::PathWanted { after, .. }) => Self::PathWanted { after: *after },
            Event::Node(NodeEvent::DialOpened { at } | NodeEvent::InboundSession { at }) => {
                Self::NodeFact { at: *at }
            }
            Event::Node(NodeEvent::Origin(_)) => Self::Origin { before: hiding },
            _ => Self::Other,
        }
    }
}

/// One line of a trace or summary.
fn note(text: &mut String, line: std::fmt::Arguments<'_>) {
    text.push_str(&line.to_string());
    text.push('\n');
}

fn fingerprint(place: u64) -> RelayFingerprint {
    let mut bytes = [0_u8; 20];
    bytes[..8].copy_from_slice(&place.to_be_bytes());
    bytes[19] = 0xA5;
    RelayFingerprint::from_bytes(bytes)
}

/// One world's settings.
struct Setting {
    name: &'static str,
    tor: TorSetting,
    clearnet_on: bool,
    vanguards: VanguardsMode,
    seed: u64,
}

const SETTINGS: [Setting; 16] = [
    Setting {
        name: "managed-clearnet-a",
        tor: TorSetting::Managed,
        clearnet_on: true,
        vanguards: VanguardsMode::Off,
        seed: 0x5EED_0001,
    },
    Setting {
        name: "managed-clearnet-b",
        tor: TorSetting::Managed,
        clearnet_on: true,
        vanguards: VanguardsMode::Off,
        seed: 0x5EED_0002,
    },
    Setting {
        name: "managed-clearnet-c",
        tor: TorSetting::Managed,
        clearnet_on: true,
        vanguards: VanguardsMode::Off,
        seed: 0x5EED_0003,
    },
    Setting {
        name: "managed-tor-only-a",
        tor: TorSetting::Managed,
        clearnet_on: false,
        vanguards: VanguardsMode::Off,
        seed: 0x5EED_0004,
    },
    Setting {
        name: "managed-tor-only-b",
        tor: TorSetting::Managed,
        clearnet_on: false,
        vanguards: VanguardsMode::Off,
        seed: 0x5EED_0005,
    },
    Setting {
        name: "managed-tor-only-c",
        tor: TorSetting::Managed,
        clearnet_on: false,
        vanguards: VanguardsMode::Off,
        seed: 0x5EED_0006,
    },
    Setting {
        name: "managed-clearnet-d",
        tor: TorSetting::Managed,
        clearnet_on: true,
        vanguards: VanguardsMode::Off,
        seed: 0x5EED_000D,
    },
    Setting {
        name: "managed-clearnet-e",
        tor: TorSetting::Managed,
        clearnet_on: true,
        vanguards: VanguardsMode::Off,
        seed: 0x5EED_000E,
    },
    Setting {
        name: "managed-tor-only-d",
        tor: TorSetting::Managed,
        clearnet_on: false,
        vanguards: VanguardsMode::Off,
        seed: 0x5EED_000F,
    },
    Setting {
        name: "managed-tor-only-e",
        tor: TorSetting::Managed,
        clearnet_on: false,
        vanguards: VanguardsMode::Off,
        seed: 0x5EED_0010,
    },
    Setting {
        name: "managed-persistent-a",
        tor: TorSetting::Managed,
        clearnet_on: true,
        vanguards: VanguardsMode::Managed,
        seed: 0x5EED_0007,
    },
    Setting {
        name: "managed-persistent-b",
        tor: TorSetting::Managed,
        clearnet_on: false,
        vanguards: VanguardsMode::Managed,
        seed: 0x5EED_0008,
    },
    Setting {
        name: "off-a",
        tor: TorSetting::Off,
        clearnet_on: true,
        vanguards: VanguardsMode::Off,
        seed: 0x5EED_0009,
    },
    Setting {
        name: "off-b",
        tor: TorSetting::Off,
        clearnet_on: true,
        vanguards: VanguardsMode::Off,
        seed: 0x5EED_000A,
    },
    Setting {
        name: "operator-a",
        tor: TorSetting::Operator,
        clearnet_on: true,
        vanguards: VanguardsMode::Off,
        seed: 0x5EED_000B,
    },
    Setting {
        name: "operator-b",
        tor: TorSetting::Operator,
        clearnet_on: false,
        vanguards: VanguardsMode::Off,
        seed: 0x5EED_000C,
    },
];

/// Run every world through `start` and summarise it as the pinned file does.
fn summarise(
    start: impl Fn(Policy, Connectors) -> (Coupled, Vec<Seen>),
) -> (String, Vec<(&'static str, String)>) {
    let mut summary = String::from(
        "# The node layer's action trace (TOR_SUPERVISOR_LIFT_ROUND.md §9.1, L1).\n\
         # See tor/trace_tests/mod.rs for how it is recorded. One line per\n\
         # world: its folds and the SHA-256 of its whole trace. Then how often the\n\
         # worlds reached each state where one input reads both halves.\n",
    );
    let mut traces = Vec::new();
    let mut reach = Reach::default();
    for setting in &SETTINGS {
        let policy = Policy {
            vanguards: setting.vanguards,
            ..Policy::provisional()
        };
        let connectors = Connectors {
            tor: setting.tor,
            clearnet_on: setting.clearnet_on,
        };
        let (coupled, first) = start(policy, connectors);
        let mut world = World::new(coupled, setting.seed, setting.tor == TorSetting::Managed);
        world.run(first);
        assert!(
            world.stopped,
            "{}: the world reached its stop",
            setting.name
        );
        let digest = Sha256::digest(world.trace.as_bytes());
        let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        let (name, folds) = (setting.name, world.folds);
        note(
            &mut summary,
            format_args!("run {name} folds {folds} sha256 {hex}"),
        );
        for (name, count) in world.reach.counts {
            *reach.counts.entry(name).or_default() += count;
        }
        traces.push((setting.name, world.trace));
    }
    for name in REACHED {
        let count = reach.counts.get(name).copied().unwrap_or(0);
        note(&mut summary, format_args!("reach {name} {count}"));
    }
    (summary, traces)
}

#[test]
fn the_host_sees_the_pinned_trace() {
    let (summary, traces) = summarise(|policy, connectors| {
        Coupled::start_with(policy, connectors, TRACE_DISPOSITION, 0)
    });
    let mut failures: Vec<String> = summary
        .lines()
        .filter(|line| line.starts_with("reach ") && line.ends_with(" 0"))
        .map(|line| format!("the worlds never reached a coupled state: {line}"))
        .collect();
    if summary != PINNED {
        failures.push("the host's trace differs from the pinned one".to_owned());
    }
    if !failures.is_empty() {
        let dir =
            std::env::temp_dir().join(format!("shekyl-node-layer-trace-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("the trace directory");
        std::fs::write(dir.join("summary.txt"), &summary).expect("the summary");
        for (name, trace) in &traces {
            std::fs::write(dir.join(format!("{name}.trace")), trace).expect("a trace");
        }
        panic!(
            "{}; this run's summary and traces are in {}",
            failures.join("; "),
            dir.display()
        );
    }
}
