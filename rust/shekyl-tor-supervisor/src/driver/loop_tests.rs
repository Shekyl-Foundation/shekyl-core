// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The driver's own loop tests, on the recording host
//! (`TOR_SUPERVISOR_LIFT_ROUND.md` §9.1). The tests that run through a
//! host's composition stay with that host: the daemon's run through its
//! node layer and a real network.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use shekyl_timing_engine::{Clock, EngineService, MonotonicClock};
use shekyl_tor_control_client::control::{ReplyFramer, ServingListener, SocksTimeout};
use shekyl_tor_control_client::supervisor::{Action, Input, Produced, Report};
use shekyl_tor_status::TorState;

use super::test_host::{on_the_loops_runtime, owned_drive, test_drive, Recorded, TestDrive};
use crate::stand_in::{
    fetching_tor, frozen_tor, launches, nothing_outlives, quiet_tor, stand_in_if_requested,
};
use crate::{
    DaemonTorConfig, DaemonTorControl, DaemonTorStartError, DescriptorFetched, OnionSource,
    PinSource, RootRefused, Said, SpawnError,
};

/// The engine a test's driver waits on, kept for the test.
pub(super) type Engine = EngineService<MonotonicClock>;

/// A driver for `pin` and `onion`, its root `dir/data/tor`, on the
/// recording host.
pub(super) fn start_drive(
    dir: &Path,
    pin: PinSource,
    onion: OnionSource,
) -> (TestDrive, Recorded, Engine) {
    test_drive(dir, pin, onion)
}

/// A driver for a persistent onion: its guard manager is loaded from the
/// onion's own guard directory under `dir` when the root is claimed.
pub(super) fn persistent(dir: &Path) -> (TestDrive, Recorded, Engine) {
    start_drive(
        dir,
        PinSource::Discover(None),
        OnionSource::Persistent(DaemonTorControl::mint_identity().expect("an onion identity")),
    )
}

/// The driver and its engine, dropped off the async thread: the engine
/// joins its worker.
async fn dropped(drive: TestDrive, engine: Engine) {
    tokio::task::spawn_blocking(move || drop((drive, engine)))
        .await
        .expect("the driver drops");
}

/// One `650` event line, framed as Tor sends it.
fn event(line: &str) -> shekyl_tor_control_client::control::ControlReply {
    let mut framer = ReplyFramer::default();
    framer.push_bytes(format!("650 {line}\r\n").as_bytes());
    framer
        .next_reply()
        .expect("frames")
        .expect("one complete reply")
}

/// **The onion's events are read from the `ADD_ONION` send.** Tor uploads
/// as soon as it takes the service, and its `HS_DESC` events reach the
/// inbox on their own path, ahead of the reply if the reply's task is slow.
/// Here the reply never comes: an `UPLOAD` for this onion, folded while the
/// add is in flight, starts its upload round. Fails if the service and its
/// rounds are set only when the reply is folded: the event is dropped, and
/// the first upload's probe never comes.
#[test]
fn an_upload_before_the_add_onion_reply_is_read() {
    stand_in_if_requested();
    on_the_loops_runtime(|dir| async move {
        let tor = frozen_tor(
            dir.path(),
            concat!(
                module_path!(),
                "::an_upload_before_the_add_onion_reply_is_read"
            ),
        );
        let (mut drive, _recorded, engine) = start_drive(
            dir.path(),
            PinSource::unchecked(tor.clone()),
            OnionSource::PerBoot,
        );
        let events = drive.events.clone();
        // A Tor that answered its launch, and answers nothing after it.
        let up = DaemonTorControl::spawn_keeping(
            DaemonTorConfig {
                tor_binary: tor.into(),
                dirs: crate::DataDirs::PerBoot,
                root: drive
                    .claimed_root()
                    .expect("the Tor root")
                    .expect("claimed"),
                events,
                reply_deadline: Duration::from_secs(5),
                socks_timeout: SocksTimeout::TorDefault,
                guard_state: None,
                listener: shekyl_tor_control_client::control::ServingListener::none(),
            },
            tokio::time::sleep(Duration::from_secs(5)),
        )
        .await
        .unwrap_or_else(|_| panic!("the launch"));
        drive.control = Some(up);
        drive.forward = Some(crate::Forward::Loopback {
            at: std::net::SocketAddr::from(([127, 0, 0, 1], 18_022)),
            listener: ServingListener::none(),
        });
        // The route is up before the onion is asked for.
        drive.route = Some(crate::RouteMark::new(1));
        assert_eq!(drive.send_add(1), Ok(None), "the add is sent off the loop");
        let onion = drive.managed.onion.service_id().as_str().to_owned();
        let upload = event(&format!(
            "HS_DESC UPLOAD {onion} UNKNOWN $9E67E885D46AE284534EBA3B71A2DFE13A0E4783~Torr4Tor GOkbpjFN0/2R6w08BkOWd3Zj62ZDCvu7bVmkseOLvcY"
        ));
        let inputs = drive.event_inputs(&upload);
        assert!(
            inputs
                .iter()
                .any(|input| matches!(input, Input::UploadRoundStarted { .. })),
            "the upload was not read: {inputs:?}"
        );
        if let Some(control) = drive.control.take() {
            drop(control.shutdown().await);
        }
        dropped(drive, engine).await;
        nothing_outlives(dir.path(), "the shutdown");
    });
}

/// **A managed instance holds its secrets from its start.** The onion key
/// and the probe's isolation are minted when the driver starts, so a failed
/// mint is the instance's end before anything is launched. That a host's
/// setting with no managed Tor mints none of it is the host's to show (the
/// daemon's `an_unmanaged_setting_mints_no_secret`). Red edit: mint the
/// onion only at the first publish.
#[test]
fn a_managed_instance_holds_its_secrets_from_its_start() {
    on_the_loops_runtime(|dir| async move {
        let (drive, _recorded, engine) = start_drive(
            &dir.path().join("managed"),
            PinSource::Discover(None),
            OnionSource::PerBoot,
        );
        assert!(
            !drive.managed.onion.service_id().as_str().is_empty(),
            "a managed Tor's secrets"
        );
        dropped(drive, engine).await;
    });
}

/// **The driver reports to whoever keeps facts beside it, and asks its host
/// for its lines** (`TOR_SUPERVISOR_LIFT_ROUND.md` §3.3, §3.5). A report in
/// the step reaches `Beside` as it was; the posture and the progress line
/// are said, each with the instance's own part of the status as the driver
/// read it. The daemon's bodies, which carry both to the node layer, are
/// the daemon's test. Red edits: drop a report while performing the step,
/// or say a line without the instance's part.
#[test]
fn the_driver_reports_beside_it_and_says_its_lines() {
    on_the_loops_runtime(|dir| async move {
        let (mut drive, recorded, engine) =
            start_drive(dir.path(), PinSource::Discover(None), OnionSource::PerBoot);
        let running = Report::Running { at: 5 };
        // This step is the report alone. Performing the pin check that the
        // start left queued would move the phase before the line is asked.
        drive.step.items = vec![Produced::Report(running)];
        let _performed = drive.perform().await;
        assert_eq!(recorded.reports(), [running]);
        drop(recorded.said());
        for (action, posture) in [(Action::Announce, true), (Action::SayProgress, false)] {
            let asked = format!("{action:?}");
            assert!(drive.act(action).is_ok());
            let said = recorded.said();
            let tor = match said.as_slice() {
                [Said::Posture(tor)] if posture => tor,
                [Said::Progress(tor)] if !posture => tor,
                other => panic!("the line for {asked}: {other:?}"),
            };
            assert_eq!(tor.state, TorState::Restarting, "the driver's own part");
        }
        dropped(drive, engine).await;
    });
}

/// **Nothing is written in the root until the driver claims it, and it is
/// claimed once**, for a per-boot onion and for a persistent one, whose
/// guards live in the root. A started driver has not made its root; the
/// first claim makes it, private, with its lock, and loads a persistent
/// onion's guard manager; a second hands back the same claim. Red edits:
/// claim at the start, or read the guards at the start (either makes the
/// root before the first launch), or claim on every launch (a second claim
/// of a held root is refused).
#[test]
fn the_root_is_claimed_at_the_first_launch_and_once() {
    on_the_loops_runtime(|dir| async move {
        for (name, keeps_guards) in [("per-boot", false), ("persistent", true)] {
            let dir = dir.path().join(name);
            let (mut drive, _recorded, engine) = if keeps_guards {
                persistent(&dir)
            } else {
                start_drive(&dir, PinSource::Discover(None), OnionSource::PerBoot)
            };
            let root = dir.join("data").join("tor");
            assert!(!root.exists(), "{name}: a started driver wrote its root");
            assert!(
                drive.managed.guards.is_none(),
                "{name}: guards read before the claim"
            );
            let first = drive.claimed_root().expect("not refused").expect("claimed");
            assert_eq!(first.path(), root, "{name}");
            let mode = std::fs::metadata(&root)
                .expect("the root")
                .permissions()
                .mode();
            assert_eq!(
                mode & 0o777,
                0o700,
                "{name}: the claim made the root private"
            );
            assert_eq!(
                drive.managed.guards.is_some(),
                keeps_guards,
                "{name}: the guard manager is loaded at the claim"
            );
            let second = drive.claimed_root().expect("not refused").expect("claimed");
            assert!(
                Arc::ptr_eq(&first, &second),
                "{name}: the root is claimed once"
            );
            dropped(drive, engine).await;
        }
    });
}

/// **A launch that cannot make its directory says what the system said.**
/// The root is claimed and then gone, so the launch's own directory cannot
/// be made in it. The core hears an unusable directory with no figure, and
/// the line names the root with the system's error: the status carries only
/// the path, and "could not be used" alone does not tell an operator to
/// look at the directory's access. Red edit: drop the error where the
/// launch's answer is folded, and nothing is said.
#[test]
fn a_launch_that_cannot_make_its_directory_says_why() {
    stand_in_if_requested();
    on_the_loops_runtime(|dir| async move {
        let tor = frozen_tor(
            dir.path(),
            concat!(
                module_path!(),
                "::a_launch_that_cannot_make_its_directory_says_why"
            ),
        );
        let (mut drive, recorded, engine) = start_drive(
            dir.path(),
            PinSource::unchecked(tor.clone()),
            OnionSource::PerBoot,
        );
        let root = drive
            .claimed_root()
            .expect("the Tor root")
            .expect("claimed");
        let path = root.path().to_path_buf();
        std::fs::remove_dir_all(&path).expect("the root is removed");
        let spawned = DaemonTorControl::spawn_keeping(
            DaemonTorConfig {
                tor_binary: tor.into(),
                dirs: crate::DataDirs::PerBoot,
                root,
                events: drive.events.clone(),
                reply_deadline: Duration::from_secs(5),
                socks_timeout: SocksTimeout::TorDefault,
                guard_state: None,
                listener: shekyl_tor_control_client::control::ServingListener::none(),
            },
            tokio::time::sleep(Duration::from_secs(5)),
        )
        .await;
        let Err(SpawnError::DataDir(error)) = spawned else {
            panic!("the launch made a directory in a root that is gone");
        };
        drop(recorded.said());
        let input = drive.launched(Err((DaemonTorStartError::DataDir(error), None)));
        assert_eq!(input, Input::DirectoryUnusable { space: None });
        let said = recorded.said();
        assert!(
            matches!(
                said.as_slice(),
                [Said::RootUnusable(RootRefused::Unusable { path: named, source })]
                    if *named == path && source.kind() == std::io::ErrorKind::NotFound
            ),
            "the line names the root and the system's error: {said:?}"
        );
        dropped(drive, engine).await;
    });
}

/// **A fetch asked while no Tor runs is answered at once: nothing was
/// asked** (§4.13). The stand-in is launched and never answers, so the
/// launch is in flight and no Tor is up; the host asks only once the
/// stand-in has started, hears `NotAsked`, and does not wait for its own
/// bound. Red edit: drop an ask with no Tor unanswered (the host hears
/// the channel close, not `NotAsked`).
#[test]
fn a_fetch_while_no_tor_runs_is_not_asked() {
    stand_in_if_requested();
    on_the_loops_runtime(|dir| async move {
        let tor = quiet_tor(
            dir.path(),
            concat!(module_path!(), "::a_fetch_while_no_tor_runs_is_not_asked"),
        );
        let (drive, mut owner, _recorded, engine) = owned_drive(
            dir.path(),
            PinSource::unchecked(tor.clone()),
            OnionSource::PerBoot,
        );
        let poster = drive.inbox.poster();
        let holder = DaemonTorControl::mint_identity()
            .expect("an onion identity")
            .service_id()
            .clone();
        let run = tokio::spawn(drive.run());
        // The launch is in flight once the stand-in has recorded itself.
        let started = tokio::time::Instant::now();
        while launches(dir.path()).is_empty() {
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "the stand-in is launched"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let (done, fetched) = tokio::sync::oneshot::channel();
        poster.fetch_descriptor(holder, done);
        let fetched = tokio::time::timeout(Duration::from_secs(30), fetched)
            .await
            .expect("answered while the loop runs");
        assert_eq!(fetched, Ok(DescriptorFetched::NotAsked));
        owner.stop();
        let ended = run.await.expect("the loop's task");
        assert!(ended.is_ok(), "the stop ends the loop: {ended:?}");
        tokio::task::spawn_blocking(move || drop(engine))
            .await
            .expect("the engine drops");
        nothing_outlives(dir.path(), "the stop");
    });
}

/// The loop's own waits and passes, until the host hears its fetch's end.
/// The performing half of the loop is left out: the Tor here is the test's,
/// and what the core would do about it is not this test's.
async fn heard_by_the_host(
    drive: &mut TestDrive,
    mut heard: tokio::sync::oneshot::Receiver<DescriptorFetched>,
) -> DescriptorFetched {
    loop {
        match heard.try_recv() {
            Ok(fetched) => return fetched,
            Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {}
            Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                panic!("the fetch was dropped unanswered")
            }
        }
        let woken = drive.inbox.wait().await;
        let woke = drive.now();
        let total = drive.clock.asleep();
        drive.pass(woken, Vec::new(), woke, total, None);
    }
}

/// **Another fetch's end is not the host's fetch's end** (§4.13). Tor's own
/// fetch of the same onion (a dial that found no descriptor) writes the
/// same events. Here the stand-in writes one, launched and failed, before
/// each `HSFETCH` reply, and once more its `FAILED` after the host's fetch
/// is launched to another directory; that fetch is received after the
/// fence's reply. The host hears `Received`, then, when the second
/// `HSFETCH` launches nothing, `NotLaunched`: never `Failed`, which would
/// end the wait early, so the redial would use the old descriptor. The
/// stream is scripted; that Tor writes its events in this order is the live
/// test's (`fetch_live_tests`). Red edits, each run 2027-01-01: take the
/// first `REQUESTED` heard since the ask, not the one between the `HSFETCH`
/// reply and the fence's (the first ask hears `Failed`); end on any
/// directory's end after it (`Failed`); leave command replies unstamped
/// (`NotLaunched`).
#[test]
fn another_fetchs_end_is_not_the_hosts() {
    stand_in_if_requested();
    on_the_loops_runtime(|dir| async move {
        let tor = fetching_tor(
            dir.path(),
            concat!(module_path!(), "::another_fetchs_end_is_not_the_hosts"),
        );
        // The owner is kept: the inbox takes posts only while it lives.
        let (mut drive, _owner, _recorded, engine) = owned_drive(
            dir.path(),
            PinSource::unchecked(tor.clone()),
            OnionSource::PerBoot,
        );
        let events = drive.events.clone();
        let up = DaemonTorControl::spawn_keeping(
            DaemonTorConfig {
                tor_binary: tor.into(),
                dirs: crate::DataDirs::PerBoot,
                root: drive
                    .claimed_root()
                    .expect("the Tor root")
                    .expect("claimed"),
                events,
                reply_deadline: Duration::from_secs(5),
                socks_timeout: SocksTimeout::TorDefault,
                guard_state: None,
                listener: ServingListener::none(),
            },
            tokio::time::sleep(Duration::from_secs(5)),
        )
        .await
        .unwrap_or_else(|_| panic!("the launch"));
        drive.control = Some(up);
        let poster = drive.inbox.poster();
        let holder = DaemonTorControl::mint_identity()
            .expect("an onion identity")
            .service_id()
            .clone();
        for (ask, expected) in [
            ("the launched fetch", DescriptorFetched::Received),
            ("the fetch not launched", DescriptorFetched::NotLaunched),
        ] {
            let (done, heard) = tokio::sync::oneshot::channel();
            poster.fetch_descriptor(holder.clone(), done);
            let fetched = tokio::time::timeout(
                Duration::from_secs(30),
                heard_by_the_host(&mut drive, heard),
            )
            .await
            .unwrap_or_else(|_| panic!("{ask} is answered"));
            assert_eq!(fetched, expected, "{ask}");
        }
        if let Some(control) = drive.control.take() {
            drop(control.shutdown().await);
        }
        dropped(drive, engine).await;
        nothing_outlives(dir.path(), "the shutdown");
    });
}
