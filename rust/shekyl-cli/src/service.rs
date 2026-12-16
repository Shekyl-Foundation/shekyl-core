// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The service words (`INPUT_GRAMMAR.md` IG-Q123): install this computer's
//! node as a Windows service, and remove it (`RPC_CHANNEL_RT_W14_PREFLIGHT.md`
//! D2, D4). The steps and their refusals are `shekyl-service-install`'s;
//! this module names the plan, enrolls the fingerprint it is given, and
//! says how the word ended.
//!
//! A service word runs before any session: an installer runs it elevated,
//! and an install has no use for a wallet server, the account's data root
//! or a probe of a daemon. In a shell it runs as any other word does.
//!
//! An install either ends with the service running, or is undone. Once the
//! service runs, the fingerprint given is enrolled with the `wallet` preset
//! over the service's console pipe, and only there: never through another
//! leg. A failed enrollment leaves the service running, exits with
//! [`EXIT_NOT_ENROLLED`], and prints the command that enrolls it (Rick,
//! 2026-12-11). A fingerprint the node already holds, as a reinstall over a
//! kept data directory finds it, is enrolled: the install says so and
//! leaves its ceiling as it was, which an operator may have set. With no
//! fingerprint, no one is enrolled, and the install says how to enroll one.

use serde_json::json;
use shekyl_daemon_config::exit::EXIT_FAILED;
#[cfg(any(windows, test))]
use shekyl_rpc_types::operator::{Ceiling, Command, FINGERPRINT};
use shekyl_service_install::Refusal;
#[cfg(any(windows, test))]
use shekyl_service_install::{Failed, Plan, Released, Report, STOP_WITHIN, WRITABLE_MEANS};
use shekyl_wallet_rpc::Network;

use crate::outcome::{CommandFailed, CommandResult, LOCAL_REFUSAL};
use crate::resolve::Service;

/// An install whose service runs, but whose fingerprint was not enrolled.
/// Its own status, so an installer can tell it from a success and from an
/// install that did not happen (`EXIT_FAILED`).
pub const EXIT_NOT_ENROLLED: i32 = 3;

/// How an enrollment ended that left the fingerprint enrolled.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Enrollment {
    /// This install enrolled it, with the `wallet` preset.
    Added,
    /// The node already held it; its ceiling is as it was.
    Held,
}

/// How a service word ended: what it says, and the process's status.
#[derive(Debug)]
pub struct Ended {
    /// The line it prints, or why it failed.
    pub result: CommandResult<String>,
    /// The exit status of a one-shot: 0, [`EXIT_FAILED`] or
    /// [`EXIT_NOT_ENROLLED`].
    pub status: i32,
}

/// Run one service word for `network`.
#[cfg(windows)]
#[must_use]
pub fn run(network: Network, word: &Service) -> Ended {
    let (plan, config_file) = match plan(network) {
        Ok(planned) => planned,
        Err(refusal) => return refused(&refusal),
    };
    match word {
        Service::DaemonInstall { fingerprint } => installed(
            network,
            &plan,
            &config_file,
            fingerprint.as_deref(),
            shekyl_service_install::install(&plan),
            |fingerprint| enroll(&plan, network, fingerprint),
        ),
        Service::DaemonRemove { data } => {
            removed(&plan, *data, shekyl_service_install::remove(&plan, *data))
        }
    }
}

/// Run one service word: off Windows, the platform's package runs the node
/// as a service.
#[cfg(not(windows))]
#[must_use]
pub fn run(_network: Network, _word: &Service) -> Ended {
    refused(&Refusal::NotWindows)
}

/// The node's service for `network`: `shekyld.exe` beside this program,
/// and the service's data home and its default data directory, as the
/// daemon names them; and its configuration file's default path, in that
/// directory.
#[cfg(windows)]
fn plan(network: Network) -> Result<(Plan, std::path::PathBuf), Refusal> {
    use shekyl_daemon_config::{paths, RunMode};

    let exe = std::env::current_exe().map_err(|error| Refusal::Os {
        step: "finding this program",
        error: error.to_string(),
    })?;
    let platform = shekyl_process::platform::current();
    let root =
        paths::root(&platform, RunMode::Service, "service").map_err(|diagnostic| Refusal::Os {
            step: "finding the machine's data root",
            error: diagnostic.render(),
        })?;
    let data_dir = paths::data_dir_default(&root, network);
    let config_file =
        paths::config_file_default(&platform, RunMode::Service, network).map_err(|diagnostic| {
            Refusal::Os {
                step: "finding the configuration file's path",
                error: diagnostic.render(),
            }
        })?;
    Ok((
        Plan::daemon(network, exe.with_file_name("shekyld.exe"), root, data_dir),
        config_file,
    ))
}

/// Enroll `fingerprint` with the `wallet` preset on the service at `plan`,
/// over its console pipe.
#[cfg(windows)]
fn enroll(plan: &Plan, network: Network, fingerprint: &str) -> Result<Enrollment, String> {
    use crate::node_leg::LegError;
    use shekyl_rpc_client::wire;
    use shekyl_rpc_grants::GrantSet;
    use shekyl_rpc_transport::JsonRpcError;
    use shekyl_rpc_types::hash::HashHex;
    use shekyl_rpc_types::wire::rpc::{CeilingWord, ClientCeiling};

    let fingerprint = HashHex::from_hex(fingerprint).map_err(|error| error.to_string())?;
    let leg = crate::node_leg::console_leg(&plan.data_dir, network, GrantSet::ALL)?;
    match leg.call::<wire::RpcClientAdd>(&ClientCeiling {
        fingerprint,
        ceiling: vec![CeilingWord::Wallet],
    }) {
        Ok(_) => Ok(Enrollment::Added),
        Err(LegError::Channel(JsonRpcError::Refusal(refusal)))
            if refusal.diagnostic.code == shekyl_rpc_types::wire::rpc::codes::ENROLLED =>
        {
            Ok(Enrollment::Held)
        }
        Err(error) => Err(error.to_string()),
    }
}

#[cfg(any(windows, test))]
/// How an install ended: `install` is the install's result, and `enroll`
/// enrolls a fingerprint once the service runs. `config_file` is where the
/// service reads its settings, which the install names.
fn installed(
    network: Network,
    plan: &Plan,
    config_file: &std::path::Path,
    fingerprint: Option<&str>,
    install: Result<Report, Box<Failed>>,
    enroll: impl FnOnce(&str) -> Result<Enrollment, String>,
) -> Ended {
    let report = match install {
        Ok(report) => report,
        Err(failed) => {
            return Ended {
                result: Err(failure(failed.refusal.code(), stopped(network, &failed))),
                status: EXIT_FAILED,
            }
        }
    };
    // One item per line: an installer shows each line as it comes, never
    // the whole answer in one string.
    let mut lines = writable(&report);
    lines.extend(moved_aside(&report));
    lines.push(format!(
        "The node runs as the service {}. Its settings file, when you make one, is {}: create \
         it there or copy one in, since a file moved in keeps its own access list, which the \
         service cannot read.",
        plan.name,
        config_file.display()
    ));
    let Some(fingerprint) = fingerprint else {
        // The wallet's account and the administrator have no invocation of
        // this one in hand: each line is whole, its network named.
        lines.push(format!(
            "No one was enrolled. A wallet shows its fingerprint with `{}`, run as the \
             wallet's account (`{}` makes the key if it has none); enroll it here, as an \
             administrator, with: {}",
            Command::KeyShow.invocation(network),
            Command::KeyCreate.invocation(network),
            Command::ClientAdd {
                fingerprint: FINGERPRINT
            }
            .invocation(network)
        ));
        return Ended {
            result: Ok(lines.join("\n")),
            status: 0,
        };
    };
    match enroll(fingerprint) {
        Ok(enrollment) => {
            lines.push(match enrollment {
                Enrollment::Added => format!("{fingerprint} is enrolled as a wallet."),
                Enrollment::Held => format!(
                    "{fingerprint} was already enrolled; its ceiling is as it was. Change it, \
                     as an administrator, with: {}",
                    Command::ClientSet {
                        fingerprint,
                        ceiling: Ceiling::Chosen
                    }
                    .invocation(network)
                ),
            });
            Ended {
                result: Ok(lines.join("\n")),
                status: 0,
            }
        }
        Err(error) => {
            lines.push(format!(
                "Enrolling {fingerprint} failed: {error}. Enroll it, as an administrator, \
                 with: {}",
                Command::ClientAdd { fingerprint }.invocation(network)
            ));
            Ended {
                result: Err(failure("service.enroll", lines.join("\n"))),
                status: EXIT_NOT_ENROLLED,
            }
        }
    }
}

#[cfg(any(windows, test))]
/// How a removal ended: whether the node's process had to be ended, and
/// whether its data went. Nothing here says whether the node closed its
/// store: a stop taken during the store's open, or a kill before the
/// removal, leaves it unclosed as an ended process does, and the release
/// cannot tell them apart. The next node to open the store finds out, and
/// reports its repair as it starts.
fn removed(plan: &Plan, data: bool, remove: Result<Option<Released>, Refusal>) -> Ended {
    match remove {
        Ok(released) => {
            let ended = released == Some(Released::Ended);
            let process = if ended {
                format!(
                    " The node did not stop when asked: it was still starting, or its stop \
                     ran past {} seconds. Its process was ended.",
                    STOP_WITHIN.as_secs()
                )
            } else {
                String::new()
            };
            let data = if data {
                format!("Its data directory {} went too.", plan.data_dir.display())
            } else {
                format!(
                    "Its data directory {} and its keys were kept.",
                    plan.data_dir.display()
                )
            };
            // With no service registered, a removal deletes what one left:
            // its registry key, and its data when asked.
            let service = if released.is_some() {
                format!(
                    "The service {} and its registry key were removed.",
                    plan.name
                )
            } else {
                format!(
                    "No service {} was registered; its registry key, if one was left, was \
                     removed.",
                    plan.name
                )
            };
            Ended {
                result: Ok(format!("{service}{process} {data}")),
                status: 0,
            }
        }
        Err(refusal) => refused(&refusal),
    }
}

#[cfg(any(windows, test))]
/// What an install that stopped says. A service it left in place, or one
/// already installed, is removed before an install runs again: the line
/// that removes it is whole, its network named, since the removal is a run
/// of its own (IG-Q87).
fn stopped(network: Network, failed: &Failed) -> String {
    let mut said = failed.to_string();
    if matches!(failed.refusal, Refusal::Installed(_)) || !failed.left.is_empty() {
        said.push_str(&format!(
            "\nRemove it with: {}",
            Command::ServiceDaemonRemove.invocation(network)
        ));
    }
    said
}

/// A word refused or failed, with its code.
fn refused(refusal: &Refusal) -> Ended {
    Ended {
        result: Err(failure(refusal.code(), refusal.to_string())),
        status: EXIT_FAILED,
    }
}

/// A failure, its typed code in `data` for a script (rule 82).
fn failure(code: &str, message: String) -> CommandFailed {
    CommandFailed {
        code: LOCAL_REFUSAL,
        message,
        data: Some(json!({ "code": code })),
    }
}

#[cfg(any(windows, test))]
/// Each path the service runs from that others can write, said first, after
/// what that means: the install went on (Rick, 2026-12-16).
fn writable(report: &Report) -> Vec<String> {
    if report.writable.is_empty() {
        return Vec::new();
    }
    std::iter::once(WRITABLE_MEANS.to_owned())
        .chain(report.writable.iter().map(ToString::to_string))
        .collect()
}

#[cfg(any(windows, test))]
/// Each data home the install moved aside.
fn moved_aside(report: &Report) -> Vec<String> {
    report
        .moved_aside
        .iter()
        .map(|(from, to)| {
            format!(
                "{} was not the installer's and was moved aside to {}.",
                from.display(),
                to.display()
            )
        })
        .collect()
}

#[cfg(any(windows, test))]
#[cfg(test)]
mod tests;
