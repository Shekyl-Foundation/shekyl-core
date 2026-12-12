// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

use std::cell::Cell;
use std::path::PathBuf;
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
    assert_eq!(plan.network_key(), r"SOFTWARE\Shekyl\Rendezvous\testnet");
    assert_eq!(plan.tor, PathBuf::from("/Program Files/Shekyl/tor/tor.exe"));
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

/// The wait reads the state until the service runs, stops, or the bound
/// passes. A stop carries the daemon's own code. Red edit: return on the
/// first pending read, and an install reports success before the record is
/// published.
#[test]
fn the_wait_ends_on_running_on_a_stop_or_at_its_bound() {
    let states = [
        ServiceState::StartPending,
        ServiceState::StartPending,
        ServiceState::Running,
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
        START_WITHIN,
        Goal::Running {
            log_dir: Path::new("logs"),
        },
    )
    .unwrap();
    assert_eq!((at.get(), slept.get()), (3, 2));

    let stopped = wait(
        || {
            Ok(ServiceState::Stopped {
                win32: ERROR_SERVICE_SPECIFIC_ERROR,
                specific: 2,
            })
        },
        |_| {},
        POLL,
        START_WITHIN,
        Goal::Running {
            log_dir: Path::new("logs"),
        },
    )
    .unwrap_err();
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
    assert!(stopped.to_string().contains("code 2"));
    assert!(stopped.to_string().contains("in logs says why"));

    let reads = Cell::new(0);
    let late = wait(
        || {
            reads.set(reads.get() + 1);
            Ok(ServiceState::StartPending)
        },
        |_| {},
        Duration::from_secs(1),
        Duration::from_secs(3),
        Goal::Running {
            log_dir: Path::new("logs"),
        },
    )
    .unwrap_err();
    assert_eq!(
        late,
        Refusal::Start {
            end: StartEnd::NotRunningWithin(Duration::from_secs(3)),
            log_dir: PathBuf::from("logs"),
        }
    );
    assert_eq!(reads.get(), 4, "a read at 0, 1, 2 and 3 s");
}

/// A removal's wait ends when the service has stopped, or at its bound,
/// which is its own refusal. The clock is the start wait's. Red edit:
/// time the stop out as [`Refusal::Start`], and a removal that does not
/// stop claims the node failed to start.
#[test]
fn the_wait_for_a_stop_ends_on_stopped_or_at_its_bound() {
    let states = [
        ServiceState::Running,
        ServiceState::Other,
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
        STOP_WITHIN,
        Goal::Stopped,
    )
    .unwrap();
    assert_eq!((at.get(), slept.get()), (3, 2));

    let late = wait(
        || Ok(ServiceState::Running),
        |_| {},
        Duration::from_secs(1),
        Duration::from_secs(3),
        Goal::Stopped,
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
        Refusal::Writable {
            path: PathBuf::new(),
            writers: Vec::new(),
        },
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
            end: StartEnd::NotRunningWithin(Duration::ZERO),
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
        },
        ..before.clone()
    };
    assert!(undone
        .to_string()
        .ends_with(" home was moved aside to home.untrusted-1. The install was undone."));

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
    assert!(text.ends_with("shekyl-cli service daemon remove"), "{text}");
    assert!(!text.contains("was undone"), "{text}");
}
