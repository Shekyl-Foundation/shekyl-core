// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

use std::cell::Cell;
use std::path::PathBuf;

use super::*;

const FINGERPRINT: &str = "aa00000000000000000000000000000000000000000000000000000000000001";

fn plan() -> Plan {
    Plan::daemon(
        Network::Testnet,
        PathBuf::from(r"C:\Program Files\Shekyl\shekyld.exe"),
        PathBuf::from(r"C:\ProgramData\shekyl"),
        PathBuf::from(r"C:\ProgramData\shekyl\testnet"),
    )
}

fn code(ended: &Ended) -> Option<String> {
    let failed = ended.result.as_ref().err()?;
    Some(failed.data.as_ref()?["code"].as_str()?.to_owned())
}

/// An install that runs enrolls the fingerprint once, and exits 0; with no
/// fingerprint it enrolls no one and says how, naming the network. Red
/// edit: enroll before the install's result is read, and the failed
/// install below enrolls too.
#[test]
fn an_install_that_runs_enrolls_the_fingerprint_once() {
    let calls = Cell::new(0);
    let ended = installed(
        Network::Testnet,
        &plan(),
        Some(FINGERPRINT),
        Ok(Report::default()),
        |fingerprint| {
            assert_eq!(fingerprint, FINGERPRINT);
            calls.set(calls.get() + 1);
            Ok(Enrollment::Added)
        },
    );
    assert_eq!(ended.status, 0);
    assert_eq!(calls.get(), 1);
    let said = ended.result.unwrap();
    assert!(
        said.contains("runs as the service shekyld-testnet"),
        "{said}"
    );
    assert!(said.ends_with(&format!("{FINGERPRINT} is enrolled as a wallet.")));

    let ended = installed(
        Network::Testnet,
        &plan(),
        None,
        Ok(Report::default()),
        |_| unreachable!("no fingerprint, no enrollment"),
    );
    assert_eq!(ended.status, 0);
    let said = ended.result.unwrap();
    assert!(
        said.ends_with("shekyl-cli --network testnet rpc client add <fingerprint> wallet"),
        "{said}"
    );
    assert!(
        said.contains("`shekyl-cli --network testnet rpc key show`"),
        "the key shown is the testnet one: {said}"
    );
}

/// An install that did not happen exits with the failure status and its
/// refusal's code, and enrolls no one.
#[test]
fn a_failed_install_enrolls_no_one() {
    let ended = installed(
        Network::Testnet,
        &plan(),
        Some(FINGERPRINT),
        Err(Box::new(Failed {
            network: Network::Testnet,
            refusal: Refusal::NotElevated,
            report: Report::default(),
            undone: false,
            left: Vec::new(),
        })),
        |_| unreachable!("an install that failed enrolls no one"),
    );
    assert_eq!(ended.status, EXIT_FAILED);
    assert_eq!(code(&ended).as_deref(), Some("service.elevation"));
}

/// A failed enrollment leaves the service running and says so, exits with
/// its own status (never plain success) and prints the command that
/// enrolls the fingerprint on this network (Rick, 2026-12-11). Red edit:
/// return `EXIT_FAILED`, and an installer reads a running service as an
/// install that did not happen.
#[test]
fn a_failed_enrollment_has_its_own_status_and_prints_the_command() {
    let ended = installed(
        Network::Testnet,
        &plan(),
        Some(FINGERPRINT),
        Ok(Report::default()),
        |_| Err("the pipe closed".to_owned()),
    );
    assert_eq!(ended.status, EXIT_NOT_ENROLLED);
    assert_ne!(EXIT_NOT_ENROLLED, EXIT_FAILED);
    assert_eq!(code(&ended).as_deref(), Some("service.enroll"));
    let said = ended.result.unwrap_err().message;
    assert!(
        said.contains("runs as the service shekyld-testnet"),
        "{said}"
    );
    assert!(said.contains("the pipe closed"), "{said}");
    assert!(
        said.ends_with(&format!(
            "shekyl-cli --network testnet rpc client add {FINGERPRINT} wallet"
        )),
        "{said}"
    );
}

/// A fingerprint the node already holds, as a reinstall over a kept data
/// directory finds it, is enrolled: the install exits 0 and says its
/// ceiling was left as it was, never that it failed or that no one is
/// enrolled. Red edit: map `Enrollment::Held` to the failed arm, and the
/// status is `EXIT_NOT_ENROLLED`.
#[test]
fn a_fingerprint_already_held_is_enrolled() {
    let ended = installed(
        Network::Testnet,
        &plan(),
        Some(FINGERPRINT),
        Ok(Report::default()),
        |_| Ok(Enrollment::Held),
    );
    assert_eq!(ended.status, 0);
    let said = ended.result.unwrap();
    assert!(
        said.ends_with(&format!(
            "{FINGERPRINT} was already enrolled; its ceiling is as it was \
             (`rpc client set` changes it)."
        )),
        "{said}"
    );
}

/// The code an enrolled fingerprint's add is refused with is the daemon's.
#[test]
fn the_enrolled_refusal_is_the_daemons_code() {
    assert_eq!(ENROLLED, shekyl_daemon_rpc::channel::codes::ENROLLED);
}

/// Mainnet names its network too. The CLI's default is mainnet, so the
/// sentence would work without it, but one spelling on every network is
/// what keeps a testnet command from ever losing it. Red edit: leave the
/// option out on mainnet (the old spelling), and this fails.
#[test]
fn mainnet_names_its_network_too() {
    let ended = installed(
        Network::Mainnet,
        &plan(),
        None,
        Ok(Report::default()),
        |_| unreachable!("no fingerprint, no enrollment"),
    );
    let said = ended.result.unwrap();
    assert!(
        said.ends_with("shekyl-cli --network mainnet rpc client add <fingerprint> wallet"),
        "{said}"
    );
    assert!(
        said.contains("`shekyl-cli --network mainnet rpc key show`"),
        "{said}"
    );
}

/// A data home moved aside is said before the rest.
#[test]
fn a_home_moved_aside_is_said_first() {
    let ended = installed(
        Network::Testnet,
        &plan(),
        None,
        Ok(Report {
            moved_aside: vec![(PathBuf::from("home"), PathBuf::from("home.untrusted-1"))],
        }),
        |_| Ok(Enrollment::Added),
    );
    let said = ended.result.unwrap();
    assert!(
        said.starts_with("home was not the installer's and was moved aside to home.untrusted-1."),
        "{said}"
    );
}

/// A removal says whether the data went; a refusal exits with its code.
#[test]
fn a_removal_says_whether_the_data_went() {
    let kept = removed(&plan(), false, Ok(Some(Released::Stopped)))
        .result
        .unwrap();
    assert!(kept.contains("and its keys were kept."), "{kept}");
    assert!(!kept.contains("was ended"), "{kept}");
    let gone = removed(&plan(), true, Ok(Some(Released::Stopped)))
        .result
        .unwrap();
    assert!(gone.contains("went too"), "{gone}");
    let refused = removed(
        &plan(),
        false,
        Err(Refusal::NotInstalled("shekyld-testnet".to_owned())),
    );
    assert_eq!(refused.status, EXIT_FAILED);
    assert_eq!(code(&refused).as_deref(), Some("service.not-installed"));
}

/// A removal whose node took no stop says its process was ended. Neither
/// it nor a stopped node's removal says anything of the store's state,
/// which the release cannot know: the data line is the same either way.
/// Red edit: give the ended removal its own data line, and the two differ.
#[test]
fn a_removal_that_ended_the_node_says_so() {
    let ended = removed(&plan(), false, Ok(Some(Released::Ended)))
        .result
        .unwrap();
    assert!(ended.contains("Its process was ended."), "{ended}");
    let stopped = removed(&plan(), false, Ok(Some(Released::Stopped)))
        .result
        .unwrap();
    let data_line = |said: &str| {
        said.rsplit_once(" Its data directory ")
            .map(|(_, rest)| rest.to_owned())
    };
    assert_eq!(data_line(&ended), data_line(&stopped));
    assert!(data_line(&ended).is_some(), "{ended}");
    let gone = removed(&plan(), true, Ok(Some(Released::Ended)))
        .result
        .unwrap();
    assert!(gone.contains("Its process was ended."), "{gone}");
    assert!(gone.contains("went too"), "{gone}");
}

/// Off Windows a service word is refused with its own code: the platform's
/// package runs the node as a service.
#[cfg(not(windows))]
#[test]
fn off_windows_a_service_word_is_refused() {
    let ended = run(Network::Mainnet, &Service::DaemonRemove { data: false });
    assert_eq!(ended.status, EXIT_FAILED);
    assert_eq!(code(&ended).as_deref(), Some("service.platform"));
}
