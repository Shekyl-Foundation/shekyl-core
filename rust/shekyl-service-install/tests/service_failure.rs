// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A node that refuses its start under the real service manager: the
//! install's failure policy restarts it after each delay, then takes no
//! action, so it ends stopped with its exit code readable and is not
//! started again (Rick, 2026-12-12). The test needs an elevated session
//! and the release `shekyld` that `cargo xtask build` stages in
//! `build\bin`, so it is ignored by default; CI's Windows job runs it with
//! `--ignored` after its build step, on the daemon that job ships, and
//! compiles no test build of `shekyld` for it. It registers its own service,
//! named for this run, which runs a copy of that `shekyld` under its own
//! virtual account and is deleted on drop. The node's command line gives
//! `--data-dir`, which a service refuses before it reads anything, so every
//! start is refused the same way and nothing outside the test's directory
//! is touched.

#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use shekyl_daemon_config::exit::EXIT_REFUSED;
use shekyl_network::Network;
use shekyl_service_install::{set_failure_policy, ERROR_SERVICE_SPECIFIC_ERROR};
use shekyl_win_sec::install::{create_directory, is_elevated};
use shekyl_win_sec::service::{Manager, Service, ServiceSpec, State};

/// Where `cargo xtask build` stages the release daemon, from this crate's
/// directory: the repository's `build\bin` (rust/xtask's default `--out`,
/// which CI's Windows build step passes too).
const STAGED_DAEMON: &str = "../../build/bin/shekyld.exe";

/// The test's restart delays: the install's schedule, shortened. Its
/// shape, a restart after each delay and then no action, is the install's
/// own (`set_failure_policy`).
const RESTART_DELAYS: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(2)];

/// How long the cycle may take: every refused start and every delay, with
/// room for a loaded runner. The first start runs a freshly copied
/// executable, which the platform may scan before it runs: on a Windows
/// host the first refusal came 38 s after the start, and the two restarts
/// about a second each after their delays.
const CYCLE_WITHIN: Duration = Duration::from_secs(180);

/// The service manager's event for a failure it answers with an action:
/// "terminated unexpectedly ... the following corrective action will be
/// taken".
const RESTARTED: u32 = 7031;

/// Its event for a failure it answers with none: "terminated unexpectedly.
/// It has done this N time(s)", with no action after it.
const GIVEN_UP: u32 = 7034;

/// The directory holding the node's copy: Administrators and SYSTEM, and
/// read and execute for every service, so the test's virtual account can
/// run it.
const EXE_DIR_SDDL: &str =
    "O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;S-1-5-80-0)";

/// The test's service and directory, removed on drop.
struct Scratch {
    name: String,
    dir: PathBuf,
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Ok(manager) = Manager::to_install() {
            if let Ok(Some(service)) = manager.open(&self.name) {
                if !matches!(service.state(), Ok(State::Stopped { .. })) {
                    drop(service.stop());
                }
                drop(service.delete());
            }
        }
        drop(std::fs::remove_dir_all(&self.dir));
    }
}

/// Every refused start is a failure; the service manager restarts the node
/// once per restart delay and gives up on the next failure, and then
/// starts it no more. The service stays stopped with
/// `ERROR_SERVICE_SPECIFIC_ERROR` and the node's refusal code. The service
/// manager logs each failure with what it does next; the test counts those
/// events, since a refused start can begin and end between two reads of
/// the service's state. Red edits: drop the trailing no-action, and the
/// service manager restarts the node at every failure and never gives up;
/// count an error stop as no failure, and it is never restarted. Either
/// way, the cycle is not seen within its time.
#[test]
#[ignore = "runs the release shekyld that `cargo xtask build` stages, from an elevated session"]
fn a_refused_start_is_restarted_by_the_schedule_then_ends_stopped_with_its_code() {
    assert!(
        is_elevated().expect("this process's token"),
        "this test registers a service; run it from an elevated session (CI's runner is one)"
    );
    let daemon = Path::new(env!("CARGO_MANIFEST_DIR")).join(STAGED_DAEMON);
    assert!(
        daemon.is_file(),
        "no daemon at {}; build it first with `cargo xtask build` from rust/",
        daemon.display()
    );
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock")
        .as_secs();
    let name = format!("shekyl-test-refused-{}-{since}", std::process::id());
    let scratch = Scratch {
        dir: std::env::temp_dir().join(&name),
        name,
    };
    create_directory(&scratch.dir, EXE_DIR_SDDL).expect("the test's directory");
    let exe = scratch.dir.join("shekyld.exe");
    std::fs::copy(&daemon, &exe).expect("the node's copy");
    let command_line = format!(
        "\"{}\" --service --network {} --data-dir \"{}\"",
        exe.display(),
        Network::Regtest.name(),
        scratch.dir.join("refused").display()
    );
    let account = format!(r"NT SERVICE\{}", scratch.name);
    let manager = Manager::to_install().expect("the service manager");
    let service = manager
        .create(&ServiceSpec {
            name: &scratch.name,
            display_name: &scratch.name,
            command_line: &command_line,
            account: &account,
        })
        .unwrap_or_else(|fault| panic!("registering {}: {fault:?}", scratch.name));
    set_failure_policy(&service, &RESTART_DELAYS).expect("the failure policy");

    service.start().expect("the first start");
    let given_up = wait_until_given_up(&scratch.name);
    // A restart the schedule still owed would come within its delay.
    std::thread::sleep(RESTART_DELAYS.iter().max().copied().unwrap_or_default() * 3);

    let expected: Vec<u32> = RESTART_DELAYS
        .iter()
        .map(|_| RESTARTED)
        .chain([GIVEN_UP])
        .collect();
    assert_eq!(
        given_up, expected,
        "the cycle, as the service manager logged it"
    );
    assert_eq!(
        failures(&scratch.name),
        expected,
        "the node was started again after the service manager gave up"
    );
    assert_stopped_with_refusal(&service);
}

/// The failure events, once the service manager has given up.
fn wait_until_given_up(name: &str) -> Vec<u32> {
    let began = Instant::now();
    loop {
        let events = failures(name);
        if events.contains(&GIVEN_UP) {
            return events;
        }
        assert!(
            began.elapsed() < CYCLE_WITHIN,
            "the service manager logged {events:?} for {name} and did not give up within \
             {CYCLE_WITHIN:?}"
        );
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn assert_stopped_with_refusal(service: &Service) {
    let refused = u32::try_from(EXIT_REFUSED).expect("a refusal's code is positive");
    assert_eq!(
        service.state().expect("the service's state"),
        State::Stopped {
            win32: ERROR_SERVICE_SPECIFIC_ERROR,
            specific: refused,
        },
        "the refusal's code is readable after the service manager gave up"
    );
}

/// The service manager's failure events for `name`, oldest first:
/// [`RESTARTED`] or [`GIVEN_UP`] each.
fn failures(name: &str) -> Vec<u32> {
    let query = format!(
        "*[System[Provider[@Name='Service Control Manager'] and \
         (EventID={RESTARTED} or EventID={GIVEN_UP})]] and \
         *[EventData[Data[@Name='param1']='{name}']]"
    );
    let system = std::env::var_os("SystemRoot").expect("SystemRoot");
    let wevtutil = PathBuf::from(system).join("System32").join("wevtutil.exe");
    let out = Command::new(wevtutil)
        .args(["qe", "System", &format!("/q:{query}"), "/f:xml"])
        .output()
        .expect("wevtutil runs");
    assert!(
        out.status.success(),
        "wevtutil: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let xml = String::from_utf8_lossy(&out.stdout);
    xml.split("<EventID")
        .skip(1)
        .map(|rest| {
            let id = rest
                .split_once('>')
                .and_then(|(_, after)| after.split_once("</EventID>"))
                .map(|(id, _)| id)
                .unwrap_or_else(|| panic!("an event without its id: {rest}"));
            id.parse()
                .unwrap_or_else(|e| panic!("event id {id:?}: {e}"))
        })
        .collect()
}
