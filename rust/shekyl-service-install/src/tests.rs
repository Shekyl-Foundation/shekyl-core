// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::time::Duration;

use shekyl_network::Network;

use super::*;

fn plan(exe: &str) -> Plan {
    Plan::daemon(
        Network::Testnet,
        PathBuf::from(exe),
        PathBuf::from("/data/shekyl"),
        PathBuf::from("/data/shekyl/testnet"),
    )
}

/// The node's names follow its network (D3), and its command line is the
/// executable's path quoted, then `--service --network <n>` alone: no data
/// directory and no log file, which a service takes by default. Red edit:
/// drop the quotes, and a path with a space is registered unquoted.
#[test]
fn a_network_names_its_service_and_its_quoted_command_line() {
    let plan = plan("/Program Files/Shekyl/shekyld.exe");
    assert_eq!(plan.name, "shekyld-testnet");
    assert_eq!(plan.account(), r"NT SERVICE\shekyld-testnet");
    assert_eq!(
        plan.command_line().unwrap(),
        "\"/Program Files/Shekyl/shekyld.exe\" --service --network testnet"
    );
    let node = plan.node.expect("a node's parts");
    assert_eq!(node.network_key(), r"SOFTWARE\Shekyl\Rendezvous\testnet");
    assert_eq!(node.tor, PathBuf::from("/Program Files/Shekyl/tor/tor.exe"));
}

/// The tunnel is one service per computer, under its own account, with the
/// same quoted command line and nothing of a node's: no Tor, no shared root
/// and no registry key. Red edit: name the network in the tunnel's service.
#[test]
fn the_tunnel_is_one_service_with_nothing_of_a_nodes() {
    let home = PathBuf::from("/data").join(tunnel::HOME);
    let plan = Plan::tunnel(
        Network::Testnet,
        PathBuf::from("/Program Files/Shekyl/shekyl-rpc-tunnel.exe"),
        home.clone(),
    );
    assert_eq!(plan.account(), r"NT SERVICE\shekyl-rpc-tunnel");
    assert_eq!(
        plan.command_line().unwrap(),
        "\"/Program Files/Shekyl/shekyl-rpc-tunnel.exe\" --service --network testnet"
    );
    assert_eq!(plan.data_dir, home);
    assert!(plan.node.is_none());
    assert_eq!(
        plan.path_checks(true).len(),
        4,
        "the program, its folder and what is above it"
    );
}

/// Only a fingerprint reads as one: 64 hexadecimal characters and a line's
/// end. Red edit: read the file without its check, and a page of anything
/// is printed as the key to enroll.
#[test]
fn only_a_fingerprint_is_read_as_one() {
    let dir = std::env::temp_dir().join(format!("shekyl-fingerprint-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("a directory");
    let path = tunnel::fingerprint_file(&dir, Network::Testnet);
    assert!(tunnel::read_fingerprint(&path)
        .unwrap_err()
        .contains("left no fingerprint"));
    let good = "ab".repeat(32);
    for text in [good.clone(), format!("{good}\n"), format!("{good}\r\n")] {
        std::fs::write(&path, &text).expect("the file");
        assert_eq!(
            tunnel::read_fingerprint(&path),
            Ok(good.clone()),
            "{text:?}"
        );
    }
    for text in [
        String::new(),
        "ab".repeat(31),
        format!("{good}00"),
        format!("{good}\n\n\nmore"),
        "zz".repeat(32),
    ] {
        std::fs::write(&path, &text).expect("the file");
        assert!(tunnel::read_fingerprint(&path).is_err(), "{text:?}");
    }
    std::fs::remove_dir_all(&dir).expect("removed");
}

/// A path holding a double quote cannot be quoted, so it is refused, never
/// registered. Red edit: drop the check, and the command line's quoting
/// ends inside the path.
#[test]
fn a_path_holding_a_quote_is_refused() {
    let refused = plan("/odd\"dir/shekyld.exe").command_line().unwrap_err();
    assert_eq!(refused.code(), "service.path");
}

/// Every path the service runs from is judged: each file, the directory
/// holding it, and every directory above to the root, once each; the
/// install directory holds the executable, so it is judged as a holder
/// even though it is also above Tor's. Red edit: start the ancestors at the
/// file's parent's parent, and the install directory goes unjudged.
#[test]
fn the_install_path_is_judged_from_each_file_to_the_root() {
    let checks = plan("/Program Files/Shekyl/shekyld.exe").path_checks(true);
    let expected: Vec<(PathBuf, Judged)> = vec![
        ("/Program Files/Shekyl/shekyld.exe".into(), Judged::File),
        ("/Program Files/Shekyl".into(), Judged::Holder),
        ("/Program Files".into(), Judged::Above),
        ("/".into(), Judged::Above),
        ("/Program Files/Shekyl/tor/tor.exe".into(), Judged::File),
        ("/Program Files/Shekyl/tor".into(), Judged::Holder),
    ];
    assert_eq!(checks, expected);
    assert_eq!(
        plan("/Program Files/Shekyl/shekyld.exe")
            .path_checks(false)
            .len(),
        4,
        "Tor's paths are judged only when Tor is there"
    );
}

/// The data home's descriptors (D3): the root is one fixed descriptor,
/// whatever networks are installed; a network's directory and subkey admit
/// its own service's SID alone beside the platform's. Red edit: name the
/// service's SID on the root, and installing a second network would have
/// to change it.
#[test]
fn the_descriptors_admit_each_network_s_own_service_alone() {
    assert!(!root_sddl().contains("S-1-5-80-1"));
    assert_eq!(root_sddl(), root_sddl());
    let sid = "S-1-5-80-1-2-3-4-5";
    let dir = network_dir_sddl(sid);
    assert!(
        dir.starts_with("O:BAG:BAD:P("),
        "owned by Administrators, protected"
    );
    assert_eq!(dir.matches(sid).count(), 1);
    let key = network_key_sddl(sid);
    assert!(key.contains(&format!("(A;CI;0x2001b;;;{sid})")));
    assert!(
        key.contains("(A;CI;KR;;;BU)"),
        "every account reads the record"
    );
    assert!(!parent_key_sddl().contains("S-1-5-80-"));
}

/// A rendezvous key admits what the installer's descriptor does when its
/// owner, protection and entries are the same, whatever its auto-inherit
/// flag and the order of its allow entries (Rick, 2026-12-18): the key a
/// Windows host carried passes. Anything that changes who may do what is
/// refused. Red edits: compare the strings, and the host's key is refused;
/// drop the entries from the comparison, and the extra entry passes.
#[test]
fn a_key_s_access_is_its_owner_protection_and_entries() {
    let asked = "O:BAD:P(A;CI;KA;;;BA)(A;CI;KA;;;SY)(A;CI;KR;;;BU)";
    let hosts = "O:BAD:PAI(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KR;;;BU)";
    assert!(same_key_access(asked, asked));
    assert!(
        same_key_access(asked, hosts),
        "the auto-inherit flag and the order"
    );
    assert!(same_key_access(
        asked,
        "O:BAG:BAD:PAI(A;CI;KA;;;BA)(A;CI;KA;;;SY)(A;CI;KR;;;BU)"
    ));
    for (found, why) in [
        (
            "O:BAD:PAI(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KR;;;BU)(A;CI;KA;;;AU)",
            "an extra entry",
        ),
        ("O:BAD:PAI(A;CI;KA;;;SY)(A;CI;KA;;;BA)", "a missing entry"),
        (
            "O:BAD:PAI(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KA;;;BU)",
            "an entry with more rights",
        ),
        (
            "O:BAD:PAI(A;;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KR;;;BU)",
            "an entry its subkeys do not inherit",
        ),
        (
            "O:BAD:PAI(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KR;;;BU)(A;CI;KR;;;BU)",
            "an entry twice",
        ),
        (
            "O:SYD:P(A;CI;KA;;;BA)(A;CI;KA;;;SY)(A;CI;KR;;;BU)",
            "another owner",
        ),
        (
            "O:BAD:AI(A;CI;KA;;;BA)(A;CI;KA;;;SY)(A;CI;KR;;;BU)",
            "a list that inherits from its parent",
        ),
        (
            "O:BAD:PAR(A;CI;KA;;;BA)(A;CI;KA;;;SY)(A;CI;KR;;;BU)",
            "another flag",
        ),
        (
            "O:BAD:NO_ACCESS_CONTROL",
            "no access list, which admits everyone",
        ),
        (
            "O:BAD:P(D;CI;KA;;;BU)(A;CI;KA;;;BA)(A;CI;KA;;;SY)(A;CI;KR;;;BU)",
            "a deny entry",
        ),
        ("", "nothing"),
        ("D:P(A;CI;KA;;;BA)(A;CI;KA;;;SY)(A;CI;KR;;;BU)", "no owner"),
        ("O:BAD:PX(A;CI;KA;;;BA)", "a flag it cannot read"),
    ] {
        assert!(!same_key_access(asked, found), "{why}: {found}");
    }
    let deny_first = "O:BAD:P(D;;KA;;;BU)(A;;KA;;;BU)";
    let allow_first = "O:BAD:P(A;;KA;;;BU)(D;;KA;;;BU)";
    assert!(same_key_access(deny_first, deny_first));
    assert!(
        !same_key_access(deny_first, allow_first),
        "a list with a deny entry is compared in order"
    );
}

/// A refused rendezvous key's remedy names what deleting it takes with it,
/// and what each of those networks needs afterwards (Rick, 2026-12-18).
/// Subkeys that could not be listed keep the refusal and its remedy, and
/// say that any it has go with it. Red edit: write nothing for
/// `Subkeys::Unlisted`, and the warning is gone.
#[test]
fn a_refused_key_names_the_subkeys_its_deletion_takes() {
    let key = r"SOFTWARE\Shekyl\Rendezvous".to_owned();
    let refusal = |subkeys| {
        Refusal::KeyDescriptor {
            key: key.clone(),
            subkeys,
        }
        .to_string()
    };
    let alone = refusal(Subkeys::Listed(Vec::new()));
    assert!(alone.ends_with("then install again."), "{alone}");
    let shared = refusal(Subkeys::Listed(vec![
        "mainnet".to_owned(),
        "testnet".to_owned(),
    ]));
    assert!(shared.contains("its subkeys mainnet, testnet."), "{shared}");
    assert!(
        shared.contains("remove the service of each of those networks and install it again"),
        "{shared}"
    );
    let unlisted = refusal(Subkeys::Unlisted("Access is denied.".to_owned()));
    assert!(unlisted.starts_with(&alone), "{unlisted}");
    assert!(
        unlisted.contains("could not be listed (Access is denied.)"),
        "{unlisted}"
    );
    assert!(
        unlisted.contains("remove the service of each of those networks and install it again"),
        "{unlisted}"
    );
    assert_eq!(
        Refusal::KeyDescriptor {
            key: key.clone(),
            subkeys: Subkeys::Unlisted(String::new()),
        }
        .code(),
        "service.registry"
    );
}

/// Authenticated Users are granted `SERVICE_QUERY_STATUS` only when no
/// allow entry already grants it (pre-flight §3.1, ruled Q3): the stock
/// descriptor's `LC` for AU counts, as do generic read and a number with
/// the bit. Red edit: always append, and a service already readable gets
/// a second entry.
#[test]
fn status_is_granted_to_all_only_when_missing() {
    let stock = "D:(A;;CCLCSWLOCRRC;;;AU)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)";
    assert_eq!(with_status_for_all(stock), None);
    assert_eq!(with_status_for_all("D:(A;;0x4;;;AU)"), None);
    assert_eq!(with_status_for_all("D:(A;;GR;;;AU)"), None);
    let interactive_only = "D:(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";
    assert_eq!(
        with_status_for_all(interactive_only).as_deref(),
        Some("D:(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)(A;;LC;;;AU)")
    );
    // A deny entry grants nothing, and rights are read in pairs: `SWDLCC`
    // is `SW`, `DL`, `CC`, whose letters hold `LC` across a pair boundary.
    assert!(with_status_for_all("D:(A;;CCLC;;;BA)(D;;LC;;;AU)").is_some());
    assert!(with_status_for_all("D:(A;;SWDLCC;;;AU)").is_some());
}

fn starting(checkpoint: u32, hint_secs: u64) -> ServiceState {
    ServiceState::StartPending(Pending {
        checkpoint,
        hint: Duration::from_secs(hint_secs),
    })
}

/// Run a start's wait over `states`, one read per poll of 1 s; the last
/// state repeats. Returns the wait's end and how many reads it made.
fn wait_over(states: &[ServiceState]) -> (Result<(), Refusal>, usize) {
    let at = Cell::new(0);
    let end = wait(
        || {
            let state = states[at.get().min(states.len() - 1)];
            at.set(at.get() + 1);
            Ok(state)
        },
        |_| {},
        Duration::from_secs(1),
        Goal::Running {
            log_dir: Path::new("logs"),
        },
    );
    (end, at.get())
}

const STOPPED: ServiceState = ServiceState::Stopped {
    win32: 0,
    specific: 0,
};

fn stopping(checkpoint: u32) -> ServiceState {
    ServiceState::StopPending(Pending {
        checkpoint,
        hint: Duration::from_secs(60),
    })
}

/// A service's controls, scripted: `stop` is answered with `answer`, and
/// each read of the state takes the next of `states` (the last repeats)
/// until the process is ended, after which the service reads stopped. The
/// calls are kept in order.
struct Scripted {
    answer: StopAnswer,
    states: Vec<ServiceState>,
    at: Cell<usize>,
    ended: Cell<bool>,
    end_refused: bool,
    calls: RefCell<Vec<&'static str>>,
}

impl Scripted {
    fn new(answer: StopAnswer, states: &[ServiceState]) -> Self {
        Self {
            answer,
            states: states.to_vec(),
            at: Cell::new(0),
            ended: Cell::new(false),
            end_refused: false,
            calls: RefCell::new(Vec::new()),
        }
    }

    fn calls(&self) -> Vec<&'static str> {
        self.calls.borrow().clone()
    }
}

impl Controls for Scripted {
    fn state(&self) -> std::io::Result<ServiceState> {
        if self.ended.get() {
            return Ok(STOPPED);
        }
        let state = self.states[self.at.get().min(self.states.len() - 1)];
        self.at.set(self.at.get() + 1);
        Ok(state)
    }

    fn stop(&self) -> std::io::Result<StopAnswer> {
        self.calls.borrow_mut().push("stop");
        Ok(self.answer)
    }

    fn delete(&self) -> std::io::Result<()> {
        self.calls.borrow_mut().push("delete");
        Ok(())
    }

    fn end_process(&self, within: Duration) -> std::io::Result<()> {
        self.calls.borrow_mut().push("end");
        assert_eq!(within, END_WITHIN);
        if self.end_refused {
            return Err(std::io::Error::other("Access is denied."));
        }
        self.ended.set(true);
        Ok(())
    }
}

/// Release `service`, counting the waits it makes.
fn release_counted(service: &Scripted) -> (Result<Released, Refusal>, usize) {
    let slept = Cell::new(0);
    let end = release(service, |_| slept.set(slept.get() + 1), POLL);
    (end, slept.get())
}

/// A running service is marked for deletion, stopped, and waited on: its
/// node closes what it holds, and nothing is ended.
#[test]
fn a_running_service_is_stopped_not_ended() {
    let service = Scripted::new(
        StopAnswer::Sent,
        &[ServiceState::Running, stopping(1), STOPPED],
    );
    let (end, slept) = release_counted(&service);
    assert_eq!(end, Ok(Released::Stopped));
    assert_eq!(service.calls(), ["delete", "stop"]);
    assert_eq!(slept, 2);
}

/// A start still reporting progress takes no stop (the service manager
/// refuses it, `ERROR_SERVICE_CANNOT_ACCEPT_CTRL`), so its process is
/// ended, after the service is marked for deletion so that no failure
/// action starts it again. Red edit: return the refused stop as the
/// release's end, and a removal during a store's repair fails while the
/// process keeps the data directory, as `release_service` and `remove`
/// did before.
#[test]
fn a_start_that_takes_no_stop_has_its_process_ended() {
    let service = Scripted::new(StopAnswer::NotNow, &[starting(1577, 60)]);
    let (end, slept) = release_counted(&service);
    assert_eq!(end, Ok(Released::Ended));
    assert_eq!(service.calls(), ["delete", "stop", "end"]);
    assert_eq!(slept, 0);
}

/// A stop that has not ended within [`STOP_WITHIN`] has its process ended,
/// as systemd ends a unit whose stop runs past its bound.
#[test]
fn a_stop_that_runs_past_its_bound_is_ended() {
    let service = Scripted::new(StopAnswer::Sent, &[stopping(1)]);
    let (end, slept) = release_counted(&service);
    assert_eq!(end, Ok(Released::Ended));
    assert_eq!(service.calls(), ["delete", "stop", "end"]);
    let bound = usize::try_from(STOP_WITHIN.as_millis() / POLL.as_millis()).unwrap();
    assert_eq!(slept, bound);
}

/// A service already stopping takes no second stop; it is waited on as a
/// stopped one is, and ended only if its stop runs past the bound.
#[test]
fn a_service_already_stopping_is_waited_on() {
    let service = Scripted::new(StopAnswer::NotNow, &[stopping(1), stopping(2), STOPPED]);
    let (end, _) = release_counted(&service);
    assert_eq!(end, Ok(Released::Stopped));
    assert_eq!(service.calls(), ["delete", "stop"]);
}

/// A process that cannot be ended is refused with the step that failed;
/// the service is marked for deletion all the same.
#[test]
fn a_process_that_cannot_be_ended_names_the_step() {
    let mut service = Scripted::new(StopAnswer::NotNow, &[starting(3, 60)]);
    service.end_refused = true;
    let (end, _) = release_counted(&service);
    assert_eq!(
        end,
        Err(Refusal::Os {
            step: "ending the service's process",
            error: "Access is denied.".to_owned(),
        })
    );
    assert_eq!(service.calls(), ["delete", "stop", "end"]);
}

/// A start is waited on for as long as its checkpoints advance, however
/// long that is: an hour of a repair reporting each second reaches running.
/// Red edit: bound the start by a fixed time, and a large store's repair
/// after an unclean stop undoes the install while it is working.
#[test]
fn a_start_is_waited_on_while_its_checkpoints_advance() {
    let mut states: Vec<ServiceState> = (1..=3600).map(|c| starting(c, 60)).collect();
    states.push(ServiceState::Running);
    let (end, reads) = wait_over(&states);
    end.unwrap();
    assert_eq!(reads, 3601);
}

/// A checkpoint the start does not follow within the hint it gave is a
/// stall, refused with the hint and the log. Red edit: reset the quiet
/// time on every read, and a hung start is waited on forever.
#[test]
fn a_checkpoint_not_followed_within_its_hint_is_a_stall() {
    let (end, reads) = wait_over(&[starting(1, 5), starting(2, 3)]);
    let stalled = end.unwrap_err();
    assert_eq!(
        stalled,
        Refusal::Start {
            end: StartEnd::Stalled {
                hint: Duration::from_secs(3)
            },
            log_dir: PathBuf::from("logs"),
        }
    );
    assert_eq!(
        reads, 5,
        "checkpoint 2 read at 1 s, and again at 2, 3 and 4 s"
    );
    let said = stalled.to_string();
    assert!(said.contains("made no progress for 3 s"), "{said}");
    assert!(said.contains("in logs says why"), "{said}");
}

/// The service manager's report before the node's process connected
/// (checkpoint 0) is not the node's, so its hint does not stall the start:
/// the manager ends that wait itself. Red edit: hold checkpoint 0 to its
/// hint, and a process slow to load is undone before it could report.
#[test]
fn the_managers_own_report_is_not_held_to_its_hint() {
    let mut states = vec![starting(0, 2); 30];
    states.extend([starting(1, 60), ServiceState::Running]);
    let (end, reads) = wait_over(&states);
    end.unwrap();
    assert_eq!(reads, 32);
}

/// A failed start's teardown reports stopping with its own checkpoints,
/// and the wait follows them to the stop, which carries the daemon's own
/// code. Red edit: take a stopping state for the start's checkpoint, and
/// the teardown's first report reads as no progress.
#[test]
fn a_start_that_stops_ends_the_wait_with_its_code() {
    let stopping = |checkpoint| {
        ServiceState::StopPending(Pending {
            checkpoint,
            hint: Duration::from_secs(1),
        })
    };
    let (end, reads) = wait_over(&[
        starting(1, 1),
        stopping(1),
        stopping(2),
        ServiceState::Stopped {
            win32: ERROR_SERVICE_SPECIFIC_ERROR,
            specific: 2,
        },
    ]);
    let stopped = end.unwrap_err();
    assert_eq!(
        stopped,
        Refusal::Start {
            end: StartEnd::Stopped {
                win32: ERROR_SERVICE_SPECIFIC_ERROR,
                specific: 2
            },
            log_dir: PathBuf::from("logs"),
        }
    );
    assert_eq!(reads, 4);
    assert!(stopped.to_string().contains("code 2"));
    assert!(stopped.to_string().contains("in logs says why"));
}

/// A state that reports no progress is held to the start's last hint, and
/// is a stall at once when the start gave none. Red edit: let such a state
/// wait unbounded, and a service paused by hand hangs the install.
#[test]
fn a_state_without_progress_is_held_to_the_last_hint() {
    let (end, reads) = wait_over(&[starting(1, 2), ServiceState::Other]);
    assert!(matches!(
        end,
        Err(Refusal::Start {
            end: StartEnd::Stalled { hint },
            ..
        }) if hint == Duration::from_secs(2)
    ));
    assert_eq!(
        reads, 3,
        "the report at 0 s, then the other state at 1 and 2 s"
    );

    let (end, reads) = wait_over(&[ServiceState::Other]);
    assert!(matches!(
        end,
        Err(Refusal::Start {
            end: StartEnd::Stalled { hint },
            ..
        }) if hint == Duration::ZERO
    ));
    assert_eq!(reads, 1);
}

/// A start that ends by itself (the console key's reset) is waited on to
/// its stop for as long as its checkpoints advance, whatever its exit code:
/// the reset's result is its record, not its stop. Running is not its end,
/// and a stall is one, as for any start. Red edit: take `Running` as the
/// end, and a service that started the node reads as a reset done.
#[test]
fn a_start_that_ends_by_itself_is_waited_on_to_its_stop() {
    let ended = |states: &[ServiceState]| {
        let at = Cell::new(0);
        let end = wait(
            || {
                let state = states[at.get().min(states.len() - 1)];
                at.set(at.get() + 1);
                Ok(state)
            },
            |_| {},
            Duration::from_secs(1),
            Goal::Ended {
                log_dir: Path::new("logs"),
            },
        );
        (end, at.get())
    };
    let mut states: Vec<ServiceState> = (1..=120).map(|c| starting(c, 60)).collect();
    states.push(STOPPED);
    let (end, reads) = ended(&states);
    end.unwrap();
    assert_eq!(reads, 121);

    let (ran, _) = ended(&[starting(1, 60), ServiceState::Running]);
    let ran = ran.unwrap_err();
    assert_eq!(
        ran,
        Refusal::Start {
            end: StartEnd::Ran,
            log_dir: PathBuf::from("logs"),
        }
    );
    assert!(ran
        .to_string()
        .contains("where this start was to end by itself"));

    let (stalled, _) = ended(&[starting(1, 2), starting(1, 2)]);
    assert!(matches!(
        stalled,
        Err(Refusal::Start {
            end: StartEnd::Stalled { hint },
            ..
        }) if hint == Duration::from_secs(2)
    ));
}

/// A removal's wait ends when the service has stopped, or at its bound,
/// which is its own refusal. The clock is the start wait's. Red edit:
/// time the stop out as [`Refusal::Start`], and a removal that does not
/// stop claims the node failed to start.
#[test]
fn the_wait_for_a_stop_ends_on_stopped_or_at_its_bound() {
    let states = [
        ServiceState::Running,
        ServiceState::StopPending(Pending {
            checkpoint: 1,
            hint: Duration::from_secs(60),
        }),
        ServiceState::Stopped {
            win32: 0,
            specific: 0,
        },
    ];
    let at = Cell::new(0);
    let slept = Cell::new(0);
    wait(
        || {
            let state = states[at.get()];
            at.set(at.get() + 1);
            Ok(state)
        },
        |_| slept.set(slept.get() + 1),
        POLL,
        Goal::Stopped {
            within: STOP_WITHIN,
        },
    )
    .unwrap();
    assert_eq!((at.get(), slept.get()), (3, 2));

    let late = wait(
        || Ok(ServiceState::Running),
        |_| {},
        Duration::from_secs(1),
        Goal::Stopped {
            within: Duration::from_secs(3),
        },
    )
    .unwrap_err();
    assert_eq!(
        late,
        Refusal::Stop {
            within: Duration::from_secs(3)
        }
    );
    assert_eq!(late.code(), "service.stop");
    let said = late.to_string();
    assert!(said.contains("still running after 3 s"), "{said}");
    assert!(said.contains("was not removed"), "{said}");
    assert!(said.contains("Run the removal again"), "{said}");
}

/// A data home found in place is moved beside itself, named for the
/// moment, never deleted. Red edit: move it to a fixed name, and a second
/// untrusted home overwrites the first's evidence.
#[test]
fn a_home_found_in_place_moves_beside_itself() {
    assert_eq!(
        aside(&PathBuf::from("/data/shekyl"), 1_765_000_000),
        PathBuf::from("/data/shekyl.untrusted-1765000000")
    );
}

/// Each refusal has its own code (rule 82's typed diagnostics); none is
/// another's. Red edit: give two kinds one code, and a script cannot tell
/// them apart.
#[test]
fn each_refusal_kind_has_its_own_code() {
    let all = [
        Refusal::NotWindows,
        Refusal::NotElevated,
        Refusal::NoExecutable(PathBuf::new()),
        Refusal::Installed(String::new()),
        Refusal::NotInstalled(String::new()),
        Refusal::KeyExists(String::new()),
        Refusal::Mismatch {
            what: String::new(),
            asked: String::new(),
            found: String::new(),
        },
        Refusal::Os {
            step: "",
            error: String::new(),
        },
        Refusal::Start {
            end: StartEnd::Stalled {
                hint: Duration::ZERO,
            },
            log_dir: PathBuf::new(),
        },
        Refusal::Key {
            found: String::new(),
            log_dir: PathBuf::new(),
        },
        Refusal::Stop {
            within: Duration::ZERO,
        },
    ];
    let mut codes: Vec<&str> = all.iter().map(Refusal::code).collect();
    codes.sort_unstable();
    let before = codes.len();
    codes.dedup();
    assert_eq!(codes.len(), before);
}

/// A failed install says what the person must do about what is left: a
/// refusal before anything was made says nothing more; one after says the
/// install was undone, or names what the undo could not remove and the
/// word that removes it. Red edit: say "undone" whenever `left` is empty,
/// and a refusal before anything was made claims an undo that never ran.
#[test]
fn a_failed_install_says_what_it_left() {
    let refusal = Refusal::NotElevated;
    let before = Failed {
        refusal: refusal.clone(),
        report: Report::default(),
        undone: false,
        left: Vec::new(),
    };
    assert_eq!(before.to_string(), refusal.to_string());

    let undone = Failed {
        undone: true,
        report: Report {
            moved_aside: vec![(PathBuf::from("home"), PathBuf::from("home.untrusted-1"))],
            writable: vec![Writable {
                path: PathBuf::from("bin"),
                writers: vec!["S-1-5-11".to_owned()],
            }],
        },
        ..before.clone()
    };
    let text = undone.to_string();
    assert!(
        text.contains(&format!(
            "\nhome was moved aside to home.untrusted-1.\n{WRITABLE_MEANS}\nbin can be changed \
             by S-1-5-11.\n"
        )),
        "{text}"
    );
    assert!(text.ends_with("\nThe install was undone."), "{text}");

    let left = Failed {
        undone: true,
        left: vec!["the service shekyld-testnet".to_owned()],
        ..before
    };
    let text = left.to_string();
    assert!(
        text.contains("could not undo the service shekyld-testnet"),
        "{text}"
    );
    // The removal is the CLI's to spell, with its network (IG-Q87).
    assert!(
        text.ends_with("; removing the service takes them away."),
        "{text}"
    );
    assert!(!text.contains("was undone"), "{text}");
}

/// The Windows installer (`contrib/packaging/windows/shekyl.nsi`) finds,
/// stops, starts and removes the node's services by name, and deletes the
/// keys this crate creates: its copies of the names, the keys and the
/// stop's bound are this crate's, every network included.
#[test]
fn the_installer_names_the_services_and_keys_this_crate_does() {
    let script = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contrib/packaging/windows/shekyl.nsi"),
    )
    .expect("the installer's script");
    let define = |name: &str| -> String {
        let prefix = format!("!define {name} ");
        let line = script
            .lines()
            .find_map(|line| line.strip_prefix(&prefix))
            .unwrap_or_else(|| panic!("the installer defines {name}"));
        line.trim().trim_matches('"').to_owned()
    };
    assert_eq!(
        define("DAEMON_SERVICE_PREFIX"),
        shekyl_rpc_rendezvous::DAEMON_SERVICE_PREFIX
    );
    assert_eq!(define("TUNNEL_SERVICE"), tunnel::SERVICE);
    assert_eq!(define("TUNNEL_PROGRAM"), tunnel::PROGRAM);
    assert_eq!(define("TUNNEL_HOME"), tunnel::HOME);
    assert_eq!(define("SHEKYL_KEY"), SHEKYL_KEY);
    assert_eq!(
        define("RENDEZVOUS_KEY"),
        shekyl_rpc_rendezvous::RENDEZVOUS_KEY
    );
    assert_eq!(
        define("STOP_WITHIN_MS"),
        STOP_WITHIN.as_millis().to_string()
    );
    assert_eq!(define("POLL_MS"), POLL.as_millis().to_string());
    assert_eq!(define("END_WITHIN_MS"), END_WITHIN.as_millis().to_string());

    let networks: Vec<&str> = script
        .split("!macro ForEachNetwork m")
        .nth(1)
        .and_then(|rest| rest.split("!macroend").next())
        .expect("the installer's ForEachNetwork")
        .lines()
        .filter_map(|line| line.trim().strip_prefix("!insertmacro ${m} "))
        .collect();
    let all: Vec<&str> = Network::ALL.iter().map(|network| network.name()).collect();
    assert_eq!(networks, all);
}

/// Only Administrators and SYSTEM may start the node's service, or give
/// themselves the right to: the stock descriptor, with the status grant
/// the install adds, passes, and each wider grant is named. An entry the
/// judge cannot read is refused, never passed. Red edit: drop `RP` from
/// the rights read as a start, and a grant of `SERVICE_START` to
/// Authenticated Users passes.
#[test]
fn only_administrators_and_system_may_start_the_service() {
    use crate::{other_starters, who_may_start};
    let stock = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)\
                 (A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)(A;;LC;;;AU)";
    assert_eq!(
        who_may_start(stock),
        Ok(vec!["SY".to_owned(), "BA".to_owned()])
    );
    assert_eq!(other_starters(stock), Ok(Vec::new()));
    // The installer's own grant, the state for every account, lets no one
    // else start it.
    let without_status = stock.replace("(A;;LC;;;AU)", "");
    let widened = crate::with_status_for_all(&without_status).expect("the grant is added");
    assert_eq!(other_starters(&widened), Ok(Vec::new()));
    for (grant, account) in [
        ("(A;;RP;;;AU)", "AU"),
        ("(A;;0x10;;;WD)", "WD"),
        ("(A;;GA;;;BU)", "BU"),
        ("(A;;GX;;;IU)", "IU"),
        ("(A;;LCWD;;;IU)", "IU"),
        ("(A;;WO;;;AU)", "AU"),
        ("(A;;DC;;;S-1-5-21-1-2-3-1001)", "S-1-5-21-1-2-3-1001"),
    ] {
        assert_eq!(
            other_starters(&format!("{stock}{grant}")),
            Ok(vec![account.to_owned()]),
            "{grant}"
        );
    }
    for unread in [
        "(D;;RP;;;AU)",
        "(OA;;RP;x;;AU)",
        "(A;;ZZ;;;AU)",
        "(A;;RPX;;;AU)",
    ] {
        assert!(
            other_starters(&format!("{stock}{unread}")).is_err(),
            "{unread}"
        );
    }
}
