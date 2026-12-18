// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The console key's reset (IG-Q88; Rick, 2026-12-15).
//!
//! A start's arguments are their own grammar (`read_start_arguments`):
//! none is the node, exactly the reset switch is the reset, and anything
//! else is refused. The reset runs in the network's service
//! (`reset_in_service`) and reports through the result record. The
//! administrator's console run (`console_key_reset`) holds the network's
//! reset lock, starts that service, and prints the record. The service
//! module reports status; it does not own this protocol.

#[cfg(windows)]
use shekyl_daemon_config::Platform;

/// What a start of the service was asked for, by its start arguments
/// (IG-Q88; Rick, 2026-12-15).
#[cfg(any(windows, test))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ServiceStart {
    /// No argument: the node.
    Node,
    /// `--rpc-console-key-reset` alone: the console key's reset, run as
    /// the service's account, for the administrator who asked for it.
    ConsoleKeyReset,
}

/// The start arguments' own grammar: none is the node, exactly
/// `--rpc-console-key-reset` is the console key's reset, and anything else
/// is refused (`config.service.start-argument`). `given` is `None` when the
/// start gave more than the dispatcher reads. The network, the data folder
/// and the log file come from the service's registered command line alone,
/// so nothing here reaches the run's options.
#[cfg(any(windows, test))]
pub(crate) fn read_start_arguments(
    given: Option<&[std::ffi::OsString]>,
) -> Result<ServiceStart, shekyl_options::Diagnostic> {
    use shekyl_options::{Code, Diagnostic, Source};
    let reset = format!(
        "--{}",
        shekyl_daemon_config::ConsoleSession::ConsoleKeyReset.name()
    );
    let found = match given {
        Some([]) => return Ok(ServiceStart::Node),
        Some([one]) if one.as_os_str() == reset.as_str() => {
            return Ok(ServiceStart::ConsoleKeyReset);
        }
        Some(given) => given
            .iter()
            .map(|argument| format!("{:?}", argument.to_string_lossy()))
            .collect::<Vec<_>>()
            .join(" "),
        None => "more arguments than a start reads".to_owned(),
    };
    Err(Diagnostic::new(Code::ServiceStartArgument, Source::Cli)
        .option("service")
        .param("found", found)
        .param("taken", reset))
}

/// Where a refusal the service makes before its run is told apart goes:
/// its default log file, when the registered command line names its
/// network, otherwise standard error.
#[cfg(windows)]
pub(crate) fn early_end(
    args: &[std::ffi::OsString],
    platform: &Platform,
    status: &'static shekyl_win_sec::dispatcher::Status,
) -> crate::run::StartEnd {
    shekyl_options::read_cli(
        &shekyl_daemon_config::TABLE,
        args.get(1..).unwrap_or_default().iter().cloned(),
    )
    .ok()
    .and_then(|cli| crate::service::Starter::service_manager(status).early_log(&cli, platform))
    .map_or(crate::run::StartEnd::STDERR, crate::run::StartEnd::log_file)
}

/// The network's folder under the service's root, as the registered
/// command line names the network: where the reset's result record goes.
#[cfg(windows)]
fn network_folder(args: &[std::ffi::OsString], platform: &Platform) -> Option<std::path::PathBuf> {
    use shekyl_daemon_config::{paths, resolve::chosen_network, RunMode};
    let cli = shekyl_options::read_cli(
        &shekyl_daemon_config::TABLE,
        args.get(1..).unwrap_or_default().iter().cloned(),
    )
    .ok()?;
    let root = paths::root(platform, RunMode::Service, "service").ok()?;
    Some(paths::data_dir_default(&root, chosen_network(&cli)))
}

/// The console key's reset, in the service: the registered command line
/// with the reset switch, run as the service's account, its lines kept and
/// written with its status to the result record in the network's folder
/// for the administrator who asked for it. The service then stops clean,
/// whatever the reset's end: a failure action starts nothing nobody asked
/// for.
#[cfg(windows)]
pub(crate) fn reset_in_service(
    args: &[std::ffi::OsString],
    platform: &Platform,
    status: &'static shekyl_win_sec::dispatcher::Status,
) {
    use crate::reset_record::{self, Record, RECORD_FILE};
    let Some(folder) = network_folder(args, platform) else {
        early_end(args, platform, status).fail(
            "the console key was not replaced: the service's command line names no \
             network folder for its result"
                .to_owned(),
        );
        return;
    };
    let mut with_reset = args.to_vec();
    with_reset.push(std::ffi::OsString::from(format!(
        "--{}",
        shekyl_daemon_config::ConsoleSession::ConsoleKeyReset.name()
    )));
    let transcript = crate::run::Transcript::default();
    let reset = crate::run::sequence(
        &with_reset,
        platform,
        shekyl_daemon_config::load,
        &crate::service::Starter::service_reset(status, std::sync::Arc::clone(&transcript)),
    );
    let lines = std::mem::take(
        &mut *transcript
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    let record = Record {
        status: reset,
        lines,
    };
    if let Err(why) = reset_record::write(&folder.join(RECORD_FILE), &record) {
        early_end(args, platform, status).fail(format!(
            "the console key's reset ended with status {reset}, and its result was not \
             written: {why}"
        ));
    }
}

/// The console key's reset at an administrator's console on Windows
/// (IG-Q88; Rick, 2026-12-15): `--service --rpc-console-key-reset`, with
/// `--network` off mainnet and nothing else. The service manager starts the
/// network's service with the reset as its one start argument and this
/// run waits on it to its stop, as the installer waits, for as long as
/// checkpoints arrive. The reset's result comes back in the record in the
/// network's folder, whose owner must be the service's account; its code
/// and words are printed, the record removed, and its status is this run's.
/// `None` when the command line is not the reset's.
#[cfg(windows)]
pub(crate) fn console_key_reset(args: &[std::ffi::OsString], platform: &Platform) -> Option<i32> {
    use crate::reset_record::{self, RECORD_FILE};
    use crate::run::StartEnd;
    use shekyl_daemon_config::{paths, resolve::chosen_network, ConsoleSession, RunMode};
    use shekyl_options::{Code, Diagnostic, Source};

    let cli = shekyl_options::read_cli(
        &shekyl_daemon_config::TABLE,
        args.get(1..).unwrap_or_default().iter().cloned(),
    )
    .ok()?;
    let reset = ConsoleSession::ConsoleKeyReset.name();
    let given = |name: &str| cli.given.iter().any(|g| g.row.name == name);
    if !(given("service") && given(reset)) {
        return None;
    }
    let end = StartEnd::STDERR;
    if let Some(other) = cli
        .given
        .iter()
        .find(|g| !["service", "network", reset].contains(&g.row.name))
    {
        return Some(
            end.refuse(&[Diagnostic::new(Code::ValueConflict, Source::Cli)
                .option(other.row.name)
                .param(
                    "conflict",
                    format!(
                        "`{reset}` is given: the network's service runs the reset, and its \
                         own command line names everything else"
                    ),
                )]),
        );
    }
    if let Err(refusal) = paths::check_console_key_reset_elevated() {
        return Some(end.refuse(&[refusal]));
    }
    let network = chosen_network(&cli);
    let root = match paths::root(platform, RunMode::Service, "service") {
        Ok(root) => root,
        Err(refusal) => return Some(end.refuse(&[refusal])),
    };
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(e) => return Some(end.fail(format!("this program's path cannot be read: {e}"))),
    };
    let folder = paths::data_dir_default(&root, network);
    let plan = shekyl_service_install::Plan::daemon(network, exe, root, folder.clone());
    let record = folder.join(RECORD_FILE);
    let not_run = |found: String| {
        end.refuse(&[
            Diagnostic::new(Code::ConsoleKeyResetService, Source::Machine)
                .option(reset)
                .param("found", found),
        ])
    };
    let owner = match shekyl_win_sec::install::account_sid(&plan.account()) {
        Ok(Some(owner)) => owner,
        Ok(None) => {
            return Some(not_run(format!(
                "its account {} does not exist: the service is not installed",
                plan.account()
            )))
        }
        Err(e) => {
            return Some(not_run(format!(
                "its account {} cannot be read: {e}",
                plan.account()
            )))
        }
    };
    // One console run per network at a time, from here to its own
    // record's removal: a second one would remove this one's result.
    let _held = match reset_record::hold(&folder) {
        Ok(held) => held,
        Err(found) => return Some(not_run(found)),
    };
    // A record an earlier run left is not this run's result.
    if let Err(e) = reset_record::remove(&record) {
        return Some(not_run(format!(
            "an earlier result, {}, cannot be removed: {e}",
            record.display()
        )));
    }
    let switch = format!("--{reset}");
    if let Err(refusal) = shekyl_service_install::start_to_end(&plan, &[switch.as_str()]) {
        return Some(not_run(format!("{refusal} [{}]", refusal.code())));
    }
    let result = match reset_record::read(&record, &owner) {
        Ok(Some(result)) => result,
        Ok(None) => {
            return Some(not_run(format!(
                "the service stopped and left no result; its log is in {}",
                folder.display()
            )))
        }
        Err(why) => {
            return Some(not_run(format!(
                "its result, {}, is refused: {why}",
                record.display()
            )))
        }
    };
    let prefix = crate::PROGRAM;
    for line in &result.lines {
        if result.status == 0 {
            crate::run::tell(&mut std::io::stdout(), line);
        } else {
            crate::run::tell(&mut std::io::stderr(), &format!("{prefix}: {line}"));
        }
    }
    if let Err(e) = reset_record::remove(&record) {
        let shown = record.display();
        crate::run::tell(
            &mut std::io::stderr(),
            &format!("{prefix}: the result {shown} was read but not removed: {e}"),
        );
    }
    Some(result.status)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use super::{read_start_arguments, ServiceStart};

    /// A start's arguments have their own grammar: none is the node,
    /// `--rpc-console-key-reset` alone is the reset, and anything else is
    /// refused with its own code, never read as the run's options. Red
    /// edits: read the arguments as options, or take the switch beside
    /// another argument.
    #[test]
    fn a_start_takes_no_argument_but_the_reset() {
        let read = |given: &[&str]| {
            let given: Vec<OsString> = given.iter().map(OsString::from).collect();
            read_start_arguments(Some(&given))
        };
        assert_eq!(read(&[]), Ok(ServiceStart::Node));
        assert_eq!(
            read(&["--rpc-console-key-reset"]),
            Ok(ServiceStart::ConsoleKeyReset)
        );
        for refused in [
            &["--foo"][..],
            &["--network", "mainnet"],
            &["--rpc-console-key-reset", "--network", "testnet"],
            &["--rpc-console-key-reset", "--rpc-console-key-reset"],
            &["rpc-console-key-reset"],
            &[""],
        ] {
            let refusal = read(refused).expect_err("refused");
            assert_eq!(
                refusal.code,
                shekyl_options::Code::ServiceStartArgument,
                "{refused:?}"
            );
        }
        let over = read_start_arguments(None).expect_err("refused");
        assert_eq!(over.code, shekyl_options::Code::ServiceStartArgument);
    }
}
