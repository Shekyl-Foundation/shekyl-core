// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Whoever keeps facts beside the instance is told the onion on every
//! successful publish, and never before it is answered
//! (`TOR_SUPERVISOR_LIFT_ROUND.md` §0.3 item 9).
//!
//! The driver runs with a host and a `Beside` that record what they are
//! told. Its core is brought along by the answers the driver gives, as the
//! core's own tests answer them; the route, the facet and the `ADD_ONION`
//! answer go through the driver itself.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::{DaemonTorPublishError, OnionSource, PinSource, RouteDown, RouteMark, Said};
use shekyl_timing_engine::{Asleep, EngineService, MonotonicClock};
use shekyl_tor_control_client::binary::VerifiedTorBinary;
use shekyl_tor_control_client::control::DescriptorKey;
use shekyl_tor_control_client::supervisor::{Action, Core, Inbound, Input, Policy, RoundTally};

use super::requests::Answer;
use super::test_host::{on_the_loops_runtime, test_drive, Heard, Recorded, TestDrive};
use super::Acted;

/// The engine a test's driver waits on, kept for the test.
type Engine = EngineService<MonotonicClock>;

type Log = Recorded;

fn heard(log: &Log) -> Vec<Heard> {
    log.heard()
}

fn published(log: &Log) -> Vec<Heard> {
    log.published()
}

/// A per-boot onion's driver over the recording host and `Beside`, its core
/// fresh at 0, and the engine its waits are owned on.
fn recording_drive(dir: &Path) -> (TestDrive, Log, Engine) {
    test_drive(dir, PinSource::Discover(None), OnionSource::PerBoot)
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
fn fold(drive: &mut TestDrive, input: Input, at: u64, served: &mut Served) {
    let step = drive.core.on(input, at);
    served.deadline = step.deadline;
    serve(drive, step.into_actions(), at, served);
}

/// Answer `actions` as the driver does, each answer's decisions ahead of
/// the tail. The route and the facet go through the driver. An `ADD_ONION`
/// is left in flight for the test to answer. A probe arrives at
/// once.
fn serve(drive: &mut TestDrive, actions: Vec<Action>, at: u64, served: &mut Served) {
    let mut queue: VecDeque<Action> = actions.into();
    while let Some(action) = queue.pop_front() {
        let number = drive.core.in_flight();
        let inputs = match action {
            Action::Publish(_)
            | Action::PublishInbound(_)
            | Action::TakeDown
            | Action::StopRoute => match drive.act(action) {
                Ok(Acted::Fold(inputs)) => inputs,
                // This stand-in answers `CheckPin` itself, above.
                Ok(Acted::CheckPin) => {
                    unreachable!("CheckPin is answered above, not through act")
                }
                Ok(Acted::Stop) | Err(_) => Vec::new(),
            },
            Action::CheckPin => vec![Input::PinAccepted {
                binary: VerifiedTorBinary::unchecked_for_test(PathBuf::from("/opt/shekyl/tor/tor"))
                    .into(),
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
                    asleep: Asleep::NONE,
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
/// flight or a launch in this run, whichever comes first; the time it
/// stopped at. A launch before the run (the start's) does not stop it.
fn run_to(drive: &mut TestDrive, served: &mut Served, to: u64) -> u64 {
    served.spawned = false;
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
fn answer_add(drive: &mut TestDrive, served: &mut Served, at: u64) {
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
fn started(drive: &mut TestDrive) -> Served {
    let (core, step) = Core::start(Policy::provisional(), 0);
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
fn bring_up(drive: &mut TestDrive, served: &mut Served, at: u64) {
    fold(drive, Input::BootstrapComplete, at, served);
    assert!(
        served.add_onion.is_some(),
        "the route and then the onion are asked for"
    );
}

/// A descriptor's upload round from 0, every directory taking it, ended at
/// 5 s: its first upload starts the descriptor's lifetime.
fn upload_round(drive: &mut TestDrive, served: &mut Served) {
    let descriptor = DescriptorKey::new(0);
    fold(drive, Input::UploadRoundStarted { descriptor }, 0, served);
    fold(
        drive,
        Input::FirstUploaded {
            descriptor,
            draw: 0,
        },
        0,
        served,
    );
    fold(
        drive,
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
        served,
    );
}

async fn dropped(drive: TestDrive, network: Engine) {
    // The engine joins its thread, which is not done on an async thread.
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
        upload_round(&mut drive, &mut served);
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

/// **A refused publish is said even when the core no longer waits on it.**
/// The Tor dies with its first `ADD_ONION` in flight, and the answer then
/// arrives refused: it folds nothing and tells the `Beside` nothing, and the
/// refusal is still said, because the answer carries that line. Red edit:
/// `Answer::onion_added` drops the error, or `discard` drops a refusal's
/// lines, and the refusal is said nowhere.
#[test]
fn a_stale_refused_publish_is_still_said() {
    on_the_loops_runtime(|dir| async move {
        let (mut drive, log, network) = recording_drive(dir.path());
        let mut served = started(&mut drive);
        bring_up(&mut drive, &mut served, 0);
        let stale = served
            .add_onion
            .take()
            .expect("the first ADD_ONION in flight");
        fold(
            &mut drive,
            Input::ProcessEnded { exit_code: None },
            secs(1),
            &mut served,
        );
        let inputs = drive.answered(
            stale,
            Answer::onion_added(RouteMark::new(1), Err(DaemonTorPublishError::SeedRng)),
        );
        assert!(
            inputs.is_empty(),
            "a stale answer folds nothing: {inputs:?}"
        );
        assert!(published(&log).is_empty(), "a refusal tells nothing");
        assert!(
            log.said()
                .iter()
                .any(|said| matches!(said, Said::NotPublished(DaemonTorPublishError::SeedRng))),
            "the stale refusal is said: {:?}",
            log.said()
        );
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

        // A republish's add in flight when the Tor dies: the descriptor's
        // lifetime counts from its round's first upload.
        fold(&mut drive, Input::StateFileAppeared, 0, &mut served);
        upload_round(&mut drive, &mut served);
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
