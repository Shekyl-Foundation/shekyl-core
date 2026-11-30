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
//! input. This module drives the supervisor through [`Composition`], which
//! is the boundary that survives the split: the world's inputs (Tor's and
//! the node's) and deadlines go in; actions, onion-path readings, the
//! posture line as the log says it, and the status in the wire's shape come
//! out.
//!
//! Each run is a seeded world: a stand-in driver answers the supervisor's
//! requests as the real driver does (one in flight, its answer's decisions
//! leading the tail, a probe withheld once it no longer stands), and the
//! node and Tor do things at random times. Under `off` and an operator's Tor
//! the node alone does things: no Tor of the node's own exists to report a
//! process ending, a statement or a sleep. The run's whole trace is hashed,
//! and the digests are pinned in `testdata/node_layer_trace.txt`, recorded
//! from the core as it stood before the split. A split that changes any
//! effect, its order, or any status field changes a digest.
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

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::time::Duration;

use sha2::{Digest, Sha256};
use shekyl_tor_control_client::binary::VerifiedTorBinary;
use shekyl_tor_control_client::control::{
    DescriptorKey, RelayFingerprint, RoundUpload, ServiceDescriptor, UploadEnd,
};
use shekyl_tor_control_client::supervisor::{
    Action, Connectors, Core, DialTally, DirectoryAnswer, DirectoryFetch, Input, OnionPath,
    OpenUploads, OriginVerdict, PathReading, Policy, RoundTally, Sessions, TorCensus, TorSetting,
};
use shekyl_tor_control_client::vanguard_rotation::VanguardsMode;
use shekyl_tor_status::{render, TorStatus};

/// The pinned digests and reach counts, recorded from the unsplit core.
const PINNED: &str = include_str!("testdata/node_layer_trace.txt");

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

/// What the node tells the supervisor: today the core's own inputs, after
/// the split the node layer's.
#[derive(Clone, Debug)]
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

/// What the host is asked to do or told, in order.
#[derive(Debug)]
enum Seen {
    /// One of the instance's actions.
    Act(Action),
    /// The onion-path reading, for the Tor connector's judge.
    Path(PathReading),
}

/// The supervisor as the host drives it. Today it is the one core; after
/// the split it is the node layer and the instance together.
trait Composition {
    /// Fold one event at `now`.
    fn on(&mut self, event: Event, now: u64) -> Vec<Seen>;
    /// The deadline fired at `now`.
    fn on_deadline(&mut self, now: u64) -> Vec<Seen>;
    /// When the next deadline is due.
    fn deadline(&self) -> Option<u64>;
    /// The request in flight.
    fn in_flight(&self) -> Option<u64>;
    /// The in-flight request's answer is about to be folded.
    fn begin_reply_fold(&mut self);
    /// Whether `action` still stands at its turn.
    fn action_stands(&self, action: &Action) -> bool;
    /// The status in the wire's shape, asked at `now`.
    fn view(&self, now: u64) -> TorStatus;
    /// Health's one boolean.
    fn hiding(&self) -> bool;
}

/// The core before the split: every event is one of its inputs.
struct Unsplit {
    core: Core,
    deadline: Option<u64>,
}

impl Unsplit {
    fn start(policy: Policy, connectors: Connectors) -> (Self, Vec<Seen>) {
        let (core, step) = Core::start(policy, connectors, 0);
        let mut this = Self {
            core,
            deadline: None,
        };
        let seen = this.seen(step);
        (this, seen)
    }

    fn seen(&mut self, step: shekyl_tor_control_client::supervisor::Step) -> Vec<Seen> {
        self.deadline = step.deadline;
        step.actions
            .into_iter()
            .map(|action| match action {
                Action::PathReading(reading) => Seen::Path(reading),
                other => Seen::Act(other),
            })
            .collect()
    }
}

impl Composition for Unsplit {
    fn on(&mut self, event: Event, now: u64) -> Vec<Seen> {
        let input = match event {
            Event::Tor(input) => input,
            Event::Node(NodeEvent::Origin(verdict)) => Input::AddressHidingOrigin(verdict),
            Event::Node(NodeEvent::Sessions(sessions)) => Input::Sessions(sessions),
            Event::Node(NodeEvent::Dials(tally)) => Input::DialEvidence(tally),
            Event::Node(NodeEvent::DialOpened { at }) => Input::OnionDialOpened { at },
            Event::Node(NodeEvent::InboundSession { at }) => Input::InboundTorSession { at },
            Event::Node(NodeEvent::PathWanted { after, draw }) => Input::PathWanted { after, draw },
        };
        let step = self.core.on(input, now);
        self.seen(step)
    }

    fn on_deadline(&mut self, now: u64) -> Vec<Seen> {
        let step = self.core.on_deadline(now);
        self.seen(step)
    }

    fn deadline(&self) -> Option<u64> {
        self.deadline
    }

    fn in_flight(&self) -> Option<u64> {
        self.core.in_flight()
    }

    fn begin_reply_fold(&mut self) {
        self.core.begin_reply_fold();
    }

    fn action_stands(&self, action: &Action) -> bool {
        self.core.action_stands(action)
    }

    fn view(&self, now: u64) -> TorStatus {
        self.core.view(now)
    }

    fn hiding(&self) -> bool {
        self.core.hiding()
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
struct World<C: Composition> {
    composition: C,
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

impl<C: Composition> World<C> {
    fn new(composition: C, seed: u64, managed: bool) -> Self {
        Self {
            composition,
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
        let status =
            serde_json::to_string(&self.composition.view(now)).expect("the status serialises");
        let hiding = self.composition.hiding();
        note(
            &mut self.trace,
            format_args!("  status hiding={hiding} {status}"),
        );
    }

    /// Fold one event and count what it reached.
    fn fold(&mut self, event: Event, now: u64) -> Vec<Seen> {
        self.folds += 1;
        note(&mut self.trace, format_args!("t={now} fold {event:?}"));
        let kind = Kind::of(&event, self.composition.hiding());
        let seen = self.composition.on(event, now);
        self.count(&kind, &seen, now);
        self.record_status(now);
        seen
    }

    /// A deadline that does nothing is the composition's own wake-up, not
    /// something the host sees, and the split may move one; only a deadline
    /// that produced an effect is part of the trace.
    fn fold_deadline(&mut self, now: u64) -> Vec<Seen> {
        let seen = self.composition.on_deadline(now);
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
                if self.managed && *before != self.composition.hiding() {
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
        let quiet = self.composition.view(now).tor_quiet.is_some();
        if quiet {
            self.reach.hit("quiet_line_stands");
            if progress {
                self.reach.hit("quiet_line_said");
            }
        }
    }

    /// Perform what a fold produced, as the driver does: an action's own
    /// answers are folded at once and their actions run ahead of the rest.
    fn perform(&mut self, seen: Vec<Seen>, now: u64) {
        let mut queue: VecDeque<Seen> = seen.into();
        while let Some(item) = queue.pop_front() {
            if self.stopped {
                return;
            }
            let inline = self.act(item, now);
            let mut produced = Vec::new();
            for input in inline {
                produced.extend(self.fold(Event::Tor(input), now));
            }
            for item in produced.into_iter().rev() {
                queue.push_front(item);
            }
        }
    }

    /// Act on one item: say it, answer it at once, or send it and answer
    /// it later.
    fn act(&mut self, item: Seen, now: u64) -> Vec<Input> {
        let action = match item {
            Seen::Path(reading) => {
                note(&mut self.trace, format_args!("  path {reading:?}"));
                return Vec::new();
            }
            Seen::Act(action) => action,
        };
        match action {
            Action::Announce => {
                let warn = !self.composition.hiding();
                let text = render(&self.composition.view(now), Some(DATA_DIR));
                note(
                    &mut self.trace,
                    format_args!("  announce warn={warn} {text}"),
                );
                Vec::new()
            }
            Action::SayProgress => {
                let text = render(&self.composition.view(now), Some(DATA_DIR));
                note(&mut self.trace, format_args!("  progress {text}"));
                Vec::new()
            }
            Action::StopChild => {
                note(&mut self.trace, format_args!("  act StopChild"));
                self.stopped = true;
                Vec::new()
            }
            Action::Probe if !self.composition.action_stands(&Action::Probe) => {
                note(&mut self.trace, format_args!("  withheld Probe"));
                Vec::new()
            }
            action @ (Action::Reap
            | Action::Spawn(_)
            | Action::SubscribeEvents
            | Action::Sample
            | Action::SetConfAvoidDiskWrites
            | Action::RepublishOnion
            | Action::AddOnion
            | Action::RefetchDescriptor
            | Action::CheckDirectories
            | Action::FetchFromDirectory { .. }
            | Action::PinGuards) => {
                note(&mut self.trace, format_args!("  send {action:?}"));
                self.send(&action, now);
                Vec::new()
            }
            other => {
                note(&mut self.trace, format_args!("  act {other:?}"));
                self.answer_at_once(&other, now)
            }
        }
    }

    /// The answers the driver folds in the same pass.
    fn answer_at_once(&mut self, action: &Action, now: u64) -> Vec<Input> {
        match action {
            Action::CheckPin => match self.draws.within(0, 19) {
                0 => vec![Input::PinRefused],
                1 => vec![Input::BundleMissing],
                _ => vec![Input::PinAccepted {
                    binary: VerifiedTorBinary::unchecked_for_test(PathBuf::from(
                        "/opt/shekyl/tor/tor",
                    )),
                }],
            },
            Action::Publish(_) => {
                if self.draws.chance(5) {
                    self.later(
                        now + 5 * SECOND,
                        Later::Incarnation {
                            generation: self.generation,
                            input: Input::EndpointReady,
                        },
                    );
                    vec![Input::HostAbsent]
                } else {
                    vec![Input::RouteInstalled]
                }
            }
            Action::Probe => {
                if self.draws.chance(10) {
                    return vec![Input::ProbeNotDialed];
                }
                if self.draws.chance(70) {
                    let travel = self.draws.within(2 * SECOND, 75 * SECOND);
                    self.later(
                        now + travel,
                        Later::Incarnation {
                            generation: self.generation,
                            input: Input::ProbeArrived {
                                minted_at: now,
                                arrived_at: now + travel,
                            },
                        },
                    );
                }
                vec![Input::ProbeDialed { minted_at: now }]
            }
            Action::ProbeAfterJump => vec![Input::JumpProbeDrawn {
                draw: self.draws.next(),
            }],
            Action::WatchState => {
                let at = now + self.draws.within(2 * SECOND, 20 * SECOND);
                self.later(
                    at,
                    Later::Incarnation {
                        generation: self.generation,
                        input: Input::StateFileAppeared,
                    },
                );
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    /// Send a request: its answer comes later, tagged with its number.
    fn send(&mut self, action: &Action, now: u64) {
        let Some(number) = self.composition.in_flight() else {
            return;
        };
        let latency = self.draws.within(SECOND / 50, SECOND / 3);
        let inputs = match action {
            Action::Spawn(_) => {
                self.generation += 1;
                self.progress = 0;
                if self.draws.chance(5) {
                    vec![Input::SpawnFailed]
                } else {
                    self.bootstrap(now + latency);
                    vec![Input::Spawned]
                }
            }
            Action::Sample => {
                if self.draws.chance(2) {
                    // No answer: the reply bound decides.
                    return;
                }
                self.read += self.draws.within(1_000, 200_000);
                let wall = Self::wall(now);
                vec![
                    Input::DirectorySample {
                        progress: Some(self.progress),
                        socks: Some("127.0.0.1:9150".parse().expect("socks")),
                        read: Some(self.read),
                    },
                    Input::ConsensusClock {
                        valid_after: wall.saturating_sub(self.draws.within(0, 3_000)),
                        wall,
                    },
                ]
            }
            Action::AddOnion => match self.draws.within(0, 24) {
                0 => vec![Input::OnionRejected],
                1 => vec![Input::ForwardAbsent],
                _ => {
                    self.rounds(now + latency);
                    vec![Input::OnionPublished]
                }
            },
            Action::RefetchDescriptor => vec![Input::DescriptorRefetched {
                draw: self.draws.next(),
            }],
            Action::CheckDirectories => {
                let count = self.draws.within(0, 4);
                let fetches = (0..count)
                    .map(|place| DirectoryFetch {
                        upload: RoundUpload {
                            hsdir: fingerprint(place),
                            descriptor_id: DESCRIPTOR_ID.to_owned(),
                            descriptor: DescriptorKey::new(0),
                            ended: if self.draws.chance(85) {
                                UploadEnd::Uploaded
                            } else {
                                UploadEnd::Failed
                            },
                        },
                        draw: self.draws.next(),
                    })
                    .collect();
                vec![Input::DirectoriesDrawn {
                    fetches,
                    ours: self.draws.chance(90).then(|| ServiceDescriptor {
                        descriptor_id: DESCRIPTOR_ID.to_owned(),
                        revision_counter: REVISION,
                    }),
                    open_uploads: OpenUploads::default(),
                }]
            }
            Action::FetchFromDirectory { hsdir } => {
                let hsdir = *hsdir;
                let asked = now + latency + SECOND / 2;
                self.later(
                    asked,
                    Later::Incarnation {
                        generation: self.generation,
                        input: Input::DirectoryAsked {
                            hsdir,
                            descriptor_id: DESCRIPTOR_ID.to_owned(),
                        },
                    },
                );
                if !self.draws.chance(15) {
                    let answer = match self.draws.within(0, 9) {
                        0 | 1 => DirectoryAnswer::NotFound,
                        2 => DirectoryAnswer::Other,
                        _ => DirectoryAnswer::Received {
                            revision_counter: Some(REVISION),
                        },
                    };
                    let at = asked + self.draws.within(SECOND, 70 * SECOND);
                    self.later(
                        at,
                        Later::Incarnation {
                            generation: self.generation,
                            input: Input::DirectoryAnswered {
                                hsdir,
                                descriptor_id: Some(DESCRIPTOR_ID.to_owned()),
                                answer,
                            },
                        },
                    );
                }
                vec![Input::DirectoryFetchAccepted { hsdir }]
            }
            Action::PinGuards => {
                if self.draws.chance(10) {
                    vec![Input::GuardsUnfilled]
                } else {
                    let wall = Self::wall(now);
                    vec![Input::GuardsPinned {
                        next_expiry: Some(wall + 24 * 3_600),
                        wall,
                    }]
                }
            }
            _ => Vec::new(),
        };
        self.later(now + latency, Later::Reply { number, inputs });
    }

    /// A launched Tor's bootstrap: its progress, then the ready gate.
    fn bootstrap(&mut self, from: u64) {
        let generation = self.generation;
        let mut at = from;
        for progress in [10_u8, 45, 75, 90] {
            at += self.draws.within(SECOND, 8 * SECOND);
            self.later(
                at,
                Later::Incarnation {
                    generation,
                    input: Input::BootstrapNoted { progress },
                },
            );
        }
        at += self.draws.within(SECOND, 20 * SECOND);
        self.later(
            at,
            Later::Incarnation {
                generation,
                input: Input::BootstrapComplete,
            },
        );
    }

    /// The descriptor rounds a publish starts, and the later rounds Tor
    /// uploads on its own while the incarnation lives.
    fn rounds(&mut self, from: u64) {
        let generation = self.generation;
        let mut start = from;
        for _ in 0..3 {
            for place in [0_u64, 1] {
                let descriptor = DescriptorKey::new(place);
                let began = start + self.draws.within(SECOND, 4 * SECOND);
                let first = began + self.draws.within(SECOND / 2, 3 * SECOND);
                let ended = first + self.draws.within(2 * SECOND, 15 * SECOND);
                let begun = 6;
                let uploaded = u32::try_from(self.draws.within(0, 6)).expect("small");
                let refused = u32::try_from(self.draws.within(0, u64::from(begun - uploaded)))
                    .expect("small");
                for (at, input) in [
                    (began, Input::UploadRoundStarted { descriptor }),
                    (
                        first,
                        Input::FirstUploaded {
                            descriptor,
                            draw: self.draws.next(),
                        },
                    ),
                    (
                        ended,
                        Input::UploadRoundEnded {
                            descriptor,
                            tally: RoundTally {
                                uploaded,
                                refused,
                                begun,
                            },
                            draw: self.draws.next(),
                        },
                    ),
                ] {
                    self.later(at, Later::Incarnation { generation, input });
                }
            }
            start += self.draws.within(30 * MINUTE, 90 * MINUTE);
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
            let due = self.composition.deadline();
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
                if self.composition.in_flight() != Some(number) {
                    note(
                        &mut self.trace,
                        format_args!("t={now} stale reply {number}"),
                    );
                    return;
                }
                self.composition.begin_reply_fold();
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
fn summarise<C: Composition>(
    start: impl Fn(Policy, Connectors) -> (C, Vec<Seen>),
) -> (String, Vec<(&'static str, String)>) {
    let mut summary = String::from(
        "# The node layer's action trace (TOR_SUPERVISOR_LIFT_ROUND.md §9.1, L1).\n\
         # Recorded from the unsplit core; see tor/trace_tests.rs. One line per\n\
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
        let (composition, first) = start(policy, connectors);
        let mut world = World::new(
            composition,
            setting.seed,
            setting.tor == TorSetting::Managed,
        );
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
fn the_host_sees_what_the_unsplit_core_showed_it() {
    let (summary, traces) = summarise(Unsplit::start);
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
