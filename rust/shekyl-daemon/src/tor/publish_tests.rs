// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Whoever keeps facts beside the instance is told the onion on every
//! successful publish, and never before it is answered
//! (`TOR_SUPERVISOR_LIFT_ROUND.md` §0.3 item 9).
//!
//! The driver runs with a host and a `Beside` that record what they are
//! told. Its core is brought along by the answers the daemon's driver gives,
//! as the core's own tests answer them; the route, the facet and the
//! `ADD_ONION` answer go through the driver itself.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use shekyl_node::Network;
use shekyl_socks::Proxy;
use shekyl_timing_engine::Tick;
use shekyl_tor_control_client::binary::VerifiedTorBinary;
use shekyl_tor_control_client::control::{DescriptorKey, ServiceId};
use shekyl_tor_control_client::supervisor::{Action, Core, Inbound, Input, Report, RoundTally};
use shekyl_tor_supervisor::{
    Beside, InstanceHost, InstanceRoot, IsolationPair, OnionPorts, OnionSource, PinSource,
    ProbeTicket, RouteDown, RouteMark, Said, Start,
};

use super::host::NetworkDraws;
use super::loop_tests::{network, on_the_loops_runtime};
use super::requests::Answer;
use super::{prepare, Acted, Drive, Prepared};

/// What the host and the `Beside` were told, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Heard {
    RouteUp(RouteMark),
    RouteDown(RouteMark, RouteDown),
    Inbound(RouteMark, Inbound),
    Published(RouteMark, ServiceId),
}

type Log = Arc<Mutex<Vec<Heard>>>;

fn heard(log: &Log) -> Vec<Heard> {
    log.lock().expect("the log").clone()
}

fn published(log: &Log) -> Vec<Heard> {
    heard(log)
        .into_iter()
        .filter(|heard| matches!(heard, Heard::Published(..)))
        .collect()
}

/// A host that records its route, its facet and nothing else.
struct RecordingHost {
    log: Log,
    routes: u64,
}

impl InstanceHost for RecordingHost {
    type Held = ();

    fn route_up(&mut self, _socks: std::net::SocketAddr) -> RouteMark {
        self.routes += 1;
        let mark = RouteMark::new(self.routes);
        self.log.lock().expect("the log").push(Heard::RouteUp(mark));
        mark
    }

    fn route_down(&mut self, mark: RouteMark, cause: RouteDown) {
        self.log
            .lock()
            .expect("the log")
            .push(Heard::RouteDown(mark, cause));
    }

    fn probe_route(&self, _pair: &IsolationPair) -> Option<Proxy> {
        None
    }

    fn mint_probe(&mut self) -> Option<ProbeTicket<()>> {
        Some(ProbeTicket {
            request: Vec::new(),
            minted_at: Tick::new(0),
            held: (),
        })
    }

    fn inbound(&mut self, mark: RouteMark, _onion: &ServiceId, verdict: Inbound) {
        self.log
            .lock()
            .expect("the log")
            .push(Heard::Inbound(mark, verdict));
    }

    fn say(&self, _said: Said) {}
}

/// A `Beside` that records each publish it is told.
struct RecordingBeside {
    log: Log,
}

impl Beside for RecordingBeside {
    fn report(&mut self, _report: Report) {}

    fn published(&mut self, mark: RouteMark, onion: &ServiceId) {
        self.log
            .lock()
            .expect("the log")
            .push(Heard::Published(mark, onion.clone()));
    }
}

type Recording = Drive<RecordingHost, RecordingBeside>;

/// A per-boot onion's driver over the recording host and `Beside`, its core
/// fresh at 0. The network only owns the engine the driver's waits are on.
fn recording_drive(dir: &Path) -> (Recording, Log, Network) {
    let data_dir = dir.join("data");
    std::fs::create_dir_all(&data_dir).expect("the data directory");
    let (prepared, feeds) = prepare(None);
    let Prepared { inbox, .. } = prepared;
    let network = network(dir, feeds);
    let log = Log::default();
    let drive = Drive::start(
        Start {
            host: RecordingHost {
                log: Arc::clone(&log),
                routes: 0,
            },
            beside: RecordingBeside {
                log: Arc::clone(&log),
            },
            root: InstanceRoot::at(data_dir.join(super::TOR_ROOT_NAME)),
            onion: OnionSource::PerBoot,
            pin: PinSource::Discover(None),
            ports: OnionPorts {
                virtual_port: 18_021,
                max_streams: super::MAX_STREAMS,
            },
            socks_timeout: super::SOCKS_TIMEOUT,
            engine: network.engine(),
            draws: Box::new(NetworkDraws::new(network.clone())),
            free_space: shekyl_node::free_bytes,
            policy: super::policy(),
        },
        inbox,
    )
    .expect("the driver");
    (drive, log, network)
}

fn secs(seconds: u64) -> u64 {
    u64::try_from(Duration::from_secs(seconds).as_nanos()).expect("in range")
}

/// Where the core stands after a fold: its next deadline, an `ADD_ONION`
/// left in flight, and whether a Tor was launched.
#[derive(Default)]
struct Served {
    deadline: Option<u64>,
    add_onion: Option<u64>,
    spawned: bool,
}

/// Fold `input` at `at`, then serve what it asks.
fn fold(drive: &mut Recording, input: Input, at: u64, served: &mut Served) {
    let step = drive.core.on(input, at);
    served.deadline = step.deadline;
    serve(drive, step.into_actions(), at, served);
}

/// Answer `actions` as the daemon's driver does, each answer's decisions
/// ahead of the tail. The route and the facet go through the driver. An
/// `ADD_ONION` is left in flight for the test to answer. A probe arrives at
/// once.
fn serve(drive: &mut Recording, actions: Vec<Action>, at: u64, served: &mut Served) {
    let mut queue: VecDeque<Action> = actions.into();
    while let Some(action) = queue.pop_front() {
        let number = drive.core.in_flight();
        let inputs = match action {
            Action::Publish(_)
            | Action::PublishInbound(_)
            | Action::TakeDown
            | Action::StopRoute => match drive.act(action) {
                Ok(Acted::Fold(inputs)) => inputs,
                Ok(Acted::Stop) | Err(_) => Vec::new(),
            },
            Action::CheckPin => vec![Input::PinAccepted {
                binary: VerifiedTorBinary::unchecked_for_test(PathBuf::from("/opt/shekyl/tor/tor")),
            }],
            Action::Spawn(_) => {
                served.spawned = true;
                vec![Input::Spawned, replied(number)]
            }
            Action::Sample => vec![
                Input::DirectorySample {
                    progress: Some(100),
                    socks: Some("127.0.0.1:9150".parse().expect("socks")),
                    read: None,
                },
                replied(number),
            ],
            Action::CheckDirectories => vec![
                Input::DirectoriesDrawn {
                    fetches: Vec::new(),
                    ours: None,
                    open_uploads: drive.core.open_uploads(at),
                },
                replied(number),
            ],
            Action::Probe => vec![
                Input::ProbeDialed { minted_at: at },
                Input::ProbeArrived {
                    minted_at: at,
                    arrived_at: at + secs(1),
                },
            ],
            Action::AddOnion => {
                served.add_onion = number;
                return;
            }
            Action::SubscribeEvents
            | Action::SetConfAvoidDiskWrites
            | Action::RepublishOnion
            | Action::RefetchDescriptor
            | Action::Reap => vec![replied(number)],
            _ => Vec::new(),
        };
        let mut produced = Vec::new();
        for input in inputs {
            let step = drive.core.on(input, at);
            served.deadline = step.deadline;
            produced.extend(step.into_actions());
        }
        for action in produced.into_iter().rev() {
            queue.push_front(action);
        }
    }
}

fn replied(number: Option<u64>) -> Input {
    Input::Replied {
        number: number.expect("a request in flight"),
    }
}

/// Serve every deadline up to `to`, stopping at an `ADD_ONION` left in
/// flight or a launch, whichever comes first; the time it stopped at.
fn run_to(drive: &mut Recording, served: &mut Served, to: u64) -> u64 {
    let mut at = 0;
    while let Some(due) = served.deadline.filter(|due| *due <= to) {
        at = due;
        let step = drive.core.on_deadline(due);
        served.deadline = step.deadline;
        serve(drive, step.into_actions(), due, served);
        if served.add_onion.is_some() || served.spawned {
            break;
        }
    }
    at
}

/// The `ADD_ONION` in flight, answered: Tor took the onion.
fn answer_add(drive: &mut Recording, served: &mut Served, at: u64) {
    let number = served.add_onion.take().expect("an ADD_ONION in flight");
    let mark = drive.route.expect("a route");
    let onion = drive.managed.onion.service_id().clone();
    let inputs = drive.answered(
        number,
        Answer::Added {
            mark,
            outcome: Ok(onion),
        },
    );
    for input in inputs {
        fold(drive, input, at, served);
    }
}

/// A fresh core at 0, its start served: the pin, the launch, the
/// subscription and the first sample.
fn started(drive: &mut Recording) -> Served {
    let (core, step) = Core::start(super::policy(), 0);
    drive.core = core;
    let mut served = Served {
        deadline: step.deadline,
        ..Served::default()
    };
    serve(drive, step.into_actions(), 0, &mut served);
    served
}

/// Launch, pass the ready gate, and put the route up: the core then asks
/// for the onion, and its `ADD_ONION` is left in flight.
fn bring_up(drive: &mut Recording, served: &mut Served, at: u64) {
    fold(drive, Input::BootstrapComplete, at, served);
    assert!(
        served.add_onion.is_some(),
        "the route and then the onion are asked for"
    );
}

async fn dropped(drive: Recording, network: Network) {
    // The network owns a runtime, which is not dropped on an async thread.
    tokio::task::spawn_blocking(move || drop((drive, network)))
        .await
        .expect("the driver drops");
}

/// **A republish while `Reachable` tells the onion again** (§0.3 item 9,
/// condition 4). The descriptor's lifetime passes with the onion reachable,
/// and the core republishes it. The verdict does not change, so no facet is
/// published, but the `Beside` is told the onion at that publish as at the
/// first: once each, on the route it was sent on, only when Tor answered.
/// Red edits: tell the `Beside` from `inbound` (the republish tells
/// nothing), or only on the first publish.
#[test]
fn a_republish_while_reachable_tells_the_onion_again() {
    on_the_loops_runtime(|dir| async move {
        let (mut drive, log, network) = recording_drive(dir.path());
        let mut served = started(&mut drive);
        bring_up(&mut drive, &mut served, 0);
        assert!(published(&log).is_empty(), "nothing before the answer");
        answer_add(&mut drive, &mut served, 0);
        let onion = drive.managed.onion.service_id().clone();
        let first = RouteMark::new(1);
        assert_eq!(published(&log), [Heard::Published(first, onion.clone())]);

        // A round, its upload, and the probe it schedules: Reachable.
        fold(&mut drive, Input::StateFileAppeared, 0, &mut served);
        let descriptor = DescriptorKey::new(0);
        fold(
            &mut drive,
            Input::UploadRoundStarted { descriptor },
            0,
            &mut served,
        );
        fold(
            &mut drive,
            Input::FirstUploaded {
                descriptor,
                draw: 0,
            },
            0,
            &mut served,
        );
        fold(
            &mut drive,
            Input::UploadRoundEnded {
                descriptor,
                tally: RoundTally {
                    uploaded: 16,
                    refused: 0,
                    begun: 16,
                },
                draw: 0,
            },
            secs(5),
            &mut served,
        );
        run_to(&mut drive, &mut served, secs(120));
        assert!(
            matches!(drive.core.status().inbound, Inbound::Reachable { .. }),
            "{:?}",
            drive.core.status().inbound
        );

        // The descriptor's lifetime passes: the core republishes.
        let before = heard(&log).len();
        let at = run_to(&mut drive, &mut served, secs(4 * 60 * 60));
        assert!(served.add_onion.is_some(), "the lifetime's republish");
        assert!(
            matches!(drive.core.status().inbound, Inbound::Reachable { .. }),
            "the republish leaves the verdict: {:?}",
            drive.core.status().inbound
        );
        assert_eq!(published(&log).len(), 1, "nothing before the answer");
        answer_add(&mut drive, &mut served, at);
        let since: Vec<Heard> = heard(&log).split_off(before);
        assert_eq!(
            since,
            [Heard::Published(first, onion.clone())],
            "the republish is told, and no facet moved"
        );
        assert_eq!(published(&log).len(), 2);
        dropped(drive, network).await;
    });
}

/// **Across a respawn, nothing is told before the new Tor's `ADD_ONION`
/// is answered** (§0.3 item 9, condition 4). The first Tor dies with its
/// `ADD_ONION` in flight: that answer, arriving after the death, tells
/// nothing. The new Tor's route goes up, and the core marks the onion
/// publishing then, before the new add is even sent (round §11 item 3);
/// the `Beside` is told only when that add is answered, on the new route.
/// Red edits: tell the `Beside` from a stale answer, or at the route's
/// install.
#[test]
fn a_respawn_tells_nothing_before_the_new_tors_add_onion_is_answered() {
    on_the_loops_runtime(|dir| async move {
        let (mut drive, log, network) = recording_drive(dir.path());
        let mut served = started(&mut drive);
        bring_up(&mut drive, &mut served, 0);
        let first = RouteMark::new(1);
        let onion = drive.managed.onion.service_id().clone();
        answer_add(&mut drive, &mut served, 0);
        assert_eq!(published(&log), [Heard::Published(first, onion.clone())]);

        // A republish's add in flight when the Tor dies.
        fold(&mut drive, Input::StateFileAppeared, 0, &mut served);
        let at = run_to(&mut drive, &mut served, secs(4 * 60 * 60));
        let stale = served.add_onion.take().expect("an ADD_ONION in flight");
        fold(
            &mut drive,
            Input::ProcessEnded { exit_code: None },
            at,
            &mut served,
        );
        assert!(
            heard(&log).contains(&Heard::RouteDown(first, RouteDown::Exited)),
            "{:?}",
            heard(&log)
        );
        let inputs = drive.answered(
            stale,
            Answer::Added {
                mark: first,
                outcome: Ok(onion.clone()),
            },
        );
        assert!(
            inputs.is_empty(),
            "a stale answer folds nothing: {inputs:?}"
        );
        assert_eq!(published(&log).len(), 1, "a stale answer tells nothing");

        // The respawn: launched at the backoff, up, its route in.
        served.spawned = false;
        let launched = run_to(&mut drive, &mut served, at + secs(3_600));
        assert!(served.spawned, "the respawn");
        let before = heard(&log).len();
        bring_up(&mut drive, &mut served, launched);
        let second = RouteMark::new(2);
        let since: Vec<Heard> = heard(&log).split_off(before);
        assert!(since.contains(&Heard::RouteUp(second)), "{since:?}");
        assert_eq!(published(&log).len(), 1, "nothing before the new answer");
        answer_add(&mut drive, &mut served, launched);
        assert_eq!(
            published(&log),
            [
                Heard::Published(first, onion.clone()),
                Heard::Published(second, onion),
            ]
        );
        dropped(drive, network).await;
    });
}
