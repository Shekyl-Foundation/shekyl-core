// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

use std::cell::Cell;
use std::path::PathBuf;

use super::*;
use shekyl_service_install::Writable;

const ENROLLEE: &str = "aa00000000000000000000000000000000000000000000000000000000000001";

fn plan() -> Plan {
    Plan::daemon(
        Network::Testnet,
        PathBuf::from(r"C:\Program Files\Shekyl\shekyld.exe"),
        PathBuf::from(r"C:\ProgramData\shekyl"),
        PathBuf::from(r"C:\ProgramData\shekyl\testnet"),
    )
}

fn config_file() -> PathBuf {
    PathBuf::from(r"C:\ProgramData\shekyl\testnet\shekyld-testnet.toml")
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
        &config_file(),
        Some(ENROLLEE),
        Ok(Report::default()),
        |fingerprint| {
            assert_eq!(fingerprint, ENROLLEE);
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
    assert!(said.ends_with(&format!("{ENROLLEE} is enrolled as a wallet.")));
    // Where its settings go, and that a moved-in file is not read.
    assert!(
        said.contains(
            r"is C:\ProgramData\shekyl\testnet\shekyld-testnet.toml: create it there or copy one in"
        ),
        "{said}"
    );

    // Every network: the lines are the owner's, whole (`--network` left out
    // on mainnet, named on any other), since the wallet's account and the
    // administrator run them on their own.
    for network in Network::ALL {
        let ended = installed(
            network,
            &plan(),
            &config_file(),
            None,
            Ok(Report::default()),
            |_| unreachable!("no fingerprint, no enrollment"),
        );
        assert_eq!(ended.status, 0);
        let said = ended.result.unwrap();
        assert!(
            said.ends_with(
                &Command::ClientAdd {
                    fingerprint: FINGERPRINT
                }
                .invocation(network)
            ),
            "{said}"
        );
        assert!(
            said.contains(&format!("`{}`", Command::KeyShow.invocation(network))),
            "the key shown is the network's: {said}"
        );
        assert!(
            said.contains(&format!("`{}`", Command::KeyCreate.invocation(network))),
            "the key made is the network's: {said}"
        );
    }
}

/// An install that did not happen exits with the failure status and its
/// refusal's code, and enrolls no one.
#[test]
fn a_failed_install_enrolls_no_one() {
    let ended = installed(
        Network::Testnet,
        &plan(),
        &config_file(),
        Some(ENROLLEE),
        Err(Box::new(Failed {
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
        &config_file(),
        Some(ENROLLEE),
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
        said.ends_with(
            &Command::ClientAdd {
                fingerprint: ENROLLEE
            }
            .invocation(Network::Testnet)
        ),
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
        &config_file(),
        Some(ENROLLEE),
        Ok(Report::default()),
        |_| Ok(Enrollment::Held),
    );
    assert_eq!(ended.status, 0);
    let said = ended.result.unwrap();
    assert!(
        said.ends_with(&format!(
            "{ENROLLEE} was already enrolled; its ceiling is as it was. Change it, as an \
             administrator, with: {}",
            Command::ClientSet {
                fingerprint: ENROLLEE,
                ceiling: Ceiling::Chosen
            }
            .invocation(Network::Testnet)
        )),
        "{said}"
    );
}

/// An install that stopped over a service already installed, or that left
/// some of what it made, names the removal on its own network: the removal
/// is a run of its own. Red edit: drop the network from the line, and a
/// testnet install sends the operator to remove mainnet's service.
#[test]
fn a_stopped_install_names_the_removal_on_its_network() {
    for network in Network::ALL {
        let remove = format!(
            "\nRemove it with: {}",
            Command::ServiceDaemonRemove.invocation(network)
        );
        let installed_already = Failed {
            refusal: Refusal::Installed("shekyld-testnet".to_owned()),
            report: Report::default(),
            undone: false,
            left: Vec::new(),
        };
        assert!(
            stopped(network, &installed_already, Command::ServiceDaemonRemove).ends_with(&remove)
        );
        let left = Failed {
            refusal: Refusal::NotElevated,
            report: Report::default(),
            undone: true,
            left: vec!["the service shekyld-testnet".to_owned()],
        };
        assert!(stopped(network, &left, Command::ServiceDaemonRemove).ends_with(&remove));
        let undone = Failed {
            refusal: Refusal::NotElevated,
            report: Report::default(),
            undone: true,
            left: Vec::new(),
        };
        assert_eq!(
            stopped(network, &undone, Command::ServiceDaemonRemove),
            undone.to_string()
        );
    }
}

/// A data home moved aside is said before the rest.
#[test]
fn a_home_moved_aside_is_said_first() {
    let ended = installed(
        Network::Testnet,
        &plan(),
        &config_file(),
        None,
        Ok(Report {
            moved_aside: vec![(PathBuf::from("home"), PathBuf::from("home.untrusted-1"))],
            ..Report::default()
        }),
        |_| Ok(Enrollment::Added),
    );
    let said = ended.result.unwrap();
    assert!(
        said.starts_with("home was not the installer's and was moved aside to home.untrusted-1."),
        "{said}"
    );
}

/// An install from a folder others can write goes on, and says so before
/// the rest, what that means once and then one path a line; it is a
/// success (Rick, 2026-12-16). Red edit: drop the report's paths from the
/// words, and the operator is not told.
#[test]
fn an_install_others_can_write_into_goes_on_and_says_so_first() {
    let ended = installed(
        Network::Testnet,
        &plan(),
        &config_file(),
        None,
        Ok(Report {
            writable: vec![Writable {
                path: PathBuf::from(r"C:\Shekyl\shekyld.exe"),
                writers: vec!["S-1-5-11".to_owned()],
            }],
            ..Report::default()
        }),
        |_| Ok(Enrollment::Added),
    );
    assert_eq!(ended.status, 0);
    let said = ended.result.unwrap();
    let lines: Vec<&str> = said.lines().collect();
    assert_eq!(lines[0], WRITABLE_MEANS, "{said}");
    assert_eq!(
        lines[1], r"C:\Shekyl\shekyld.exe can be changed by S-1-5-11.",
        "{said}"
    );
    assert!(
        lines[2].starts_with("The node runs as the service"),
        "{said}"
    );
    assert_eq!(lines.len(), 4, "one item a line: {said}");
}

/// A removal says whether the data went, and whether a service was
/// registered: the uninstaller deletes a data directory an earlier
/// uninstall kept, with no service left. A refusal exits with its code.
/// Red edit: say a service was removed when none was registered.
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
    assert!(gone.starts_with("The service shekyld-testnet "), "{gone}");
    let leftover = removed(&plan(), true, Ok(None)).result.unwrap();
    assert!(
        leftover.starts_with("No service shekyld-testnet was registered;"),
        "{leftover}"
    );
    assert!(leftover.contains("went too"), "{leftover}");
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

fn tunnel_plan() -> Plan {
    Plan::tunnel(
        Network::Testnet,
        PathBuf::from(r"C:\Program Files\Shekyl\shekyl-rpc-tunnel.exe"),
        PathBuf::from(r"C:\ProgramData\shekyl-tunnel"),
    )
}

/// The tunnel's install says its fingerprint and every step left, each on a
/// line of its own and whole, its network named, since two of them are run
/// on the node's computer. Red edit: drop the network from a command, and
/// the operator enrolls the tunnel on mainnet's node.
#[test]
fn an_installed_tunnel_says_each_step_left() {
    let config_file = PathBuf::from(r"C:\ProgramData\shekyl-tunnel\shekyl-rpc-tunnel-testnet.toml");
    for network in Network::ALL {
        let ended = tunnel_installed(
            network,
            &tunnel_plan(),
            &config_file,
            Ok((Report::default(), ENROLLEE.to_owned())),
        );
        assert_eq!(ended.status, 0);
        let said = ended.result.unwrap();
        let lines: Vec<&str> = said.lines().collect();
        assert_eq!(lines.len(), 5, "{said}");
        assert!(
            lines[0].contains("the service shekyl-rpc-tunnel, and is stopped")
                && lines[0].contains(ENROLLEE),
            "{said}"
        );
        assert!(
            lines[1].ends_with(
                &Command::ClientAddFor {
                    fingerprint: ENROLLEE,
                    ceiling: Ceiling::Chosen
                }
                .invocation(network)
            ),
            "{said}"
        );
        assert!(
            lines[2].contains(&format!("`{}`", Command::BundleShow.invocation(network))),
            "{said}"
        );
        assert!(
            lines[3].contains(&config_file.display().to_string()),
            "{said}"
        );
        assert!(
            lines[4].ends_with("Start-Service shekyl-rpc-tunnel"),
            "{said}"
        );
    }
}

/// A tunnel's install that stopped over one already installed names the
/// tunnel's removal, never the node's.
#[test]
fn a_stopped_tunnel_install_names_the_tunnels_removal() {
    let ended = tunnel_installed(
        Network::Testnet,
        &tunnel_plan(),
        &config_file(),
        Err(Box::new(Failed {
            refusal: Refusal::Installed("shekyl-rpc-tunnel".to_owned()),
            report: Report::default(),
            undone: false,
            left: Vec::new(),
        })),
    );
    assert_eq!(ended.status, EXIT_FAILED);
    assert_eq!(code(&ended).as_deref(), Some("service.installed"));
    let said = ended.result.unwrap_err().message;
    assert!(
        said.ends_with(&Command::ServiceTunnelRemove.invocation(Network::Testnet)),
        "{said}"
    );
}

/// A tunnel's removal says whether its key went, and then that the node
/// still enrolls it: a key deleted here is not revoked there.
#[test]
fn a_tunnels_removal_says_what_became_of_its_key() {
    let said = |data, released| {
        tunnel_removed(&tunnel_plan(), data, Ok(released))
            .result
            .unwrap()
    };
    let kept = said(false, Some(Released::Stopped));
    assert!(
        kept.ends_with("with its key and settings, was kept."),
        "{kept}"
    );
    let gone = said(true, Some(Released::Ended));
    assert!(gone.contains("its process was ended"), "{gone}");
    assert!(
        gone.ends_with("revoke its enrollment on the node."),
        "{gone}"
    );
    assert!(said(true, None).starts_with("No service shekyl-rpc-tunnel was registered."));
}

/// Off Windows a service word is refused with its own code: the platform's
/// package runs the node as a service.
#[cfg(not(windows))]
#[test]
fn off_windows_a_service_word_is_refused() {
    for word in [
        Service::DaemonRemove { data: false },
        Service::TunnelInstall,
    ] {
        let ended = run(Network::Mainnet, &word);
        assert_eq!(ended.status, EXIT_FAILED);
        assert_eq!(code(&ended).as_deref(), Some("service.platform"));
    }
}
