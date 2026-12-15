// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Who started the daemon, and what it is told as the start and the stop go
//! (RT-W14, `RPC_CHANNEL_RT_W14_PREFLIGHT.md` D1).
//!
//! A console, a wallet, systemd or launchd starts the daemon and is told
//! nothing beyond its output and its exit. On Windows, `service` answers the
//! service manager: the start enters its dispatcher (`serve`, built on
//! Windows only), reports `SERVICE_START_PENDING` with a checkpoint per
//! step, `SERVICE_RUNNING` once the rendezvous record is published, so
//! "running" means a client can find the node, and `SERVICE_STOP_PENDING`
//! through the teardown. The service manager's stop and pre-shutdown
//! controls are the stops, through `shekyl-process`'s one stop path; no
//! console event is taken. They are accepted while the start is pending,
//! which lasts as long as the open of a store the last stop did not
//! close. One that arrives before the node has armed its stops, which it
//! does once its store is open, ends the process at once, as a Unix stop
//! before the handlers are installed does, and the next open repairs the
//! store.

use shekyl_daemon_config::Platform;
use shekyl_process::stop::Inherited;

/// How long the service manager, and the install that waits on it, may
/// wait for the start's next checkpoint. Each step of the start reports one,
/// and while the chain store opens so does its work on the file, at most
/// every [`PROGRESS_EVERY`]. So this bounds the longest silence between two
/// reports (a step, or one read or write of the store), not the store's
/// open, whose repair of a file the last stop did not close reads the whole
/// file three times and takes as long as the file and the disk make it.
#[cfg(windows)]
pub(crate) const START_STEP_HINT: std::time::Duration = std::time::Duration::from_secs(60);

/// The store's open reports each read and write of its file
/// ([`Starter::store_progress`]); the service manager is told at most this
/// often, not once per page.
#[cfg(windows)]
pub(crate) const PROGRESS_EVERY: std::time::Duration = std::time::Duration::from_secs(1);

/// How long the service manager may wait between two checkpoints of the
/// stop: the RPC's drain, the node's close and the managed Tor's teardown
/// are each one step.
#[cfg(windows)]
pub(crate) const STOP_STEP_HINT: std::time::Duration = std::time::Duration::from_secs(60);

/// Who started this daemon: the stops it takes, and on Windows the status
/// it reports to the service manager. A console start has no status.
pub(crate) struct Starter {
    /// Read before any handler was installed, or
    /// `Inherited::under_service_manager` (built on Windows only) for the
    /// service manager.
    inherited: Inherited,
    /// The service manager's status. `None` for a console, a wallet, or a
    /// Unix service manager: there is nothing to report to.
    #[cfg(windows)]
    status: Option<&'static shekyl_win_sec::dispatcher::Status>,
    /// Where a run's lines are kept for whoever asked for it elsewhere: a
    /// console key's reset the service manager runs. `None` otherwise.
    transcript: Option<crate::run::Transcript>,
}

impl Starter {
    /// A console start. `inherited` is [`Inherited::at_start`], read before
    /// anything in the process installs a handler, or [`Inherited::none`]
    /// in a test.
    pub(crate) fn console(inherited: Inherited) -> Self {
        Self {
            inherited,
            #[cfg(windows)]
            status: None,
            transcript: None,
        }
    }

    /// The Windows service manager, through its dispatcher's status. Its
    /// stops are the manager's controls, not the console's events.
    #[cfg(windows)]
    pub(crate) fn service_manager(status: &'static shekyl_win_sec::dispatcher::Status) -> Self {
        Self {
            inherited: Inherited::under_service_manager(),
            status: Some(status),
            transcript: None,
        }
    }

    /// The console key's reset, run by the service manager in the
    /// network's service for an administrator (IG-Q88): its lines are kept
    /// in `transcript` for the result record.
    #[cfg(windows)]
    pub(crate) fn service_reset(
        status: &'static shekyl_win_sec::dispatcher::Status,
        transcript: crate::run::Transcript,
    ) -> Self {
        Self {
            transcript: Some(transcript),
            ..Self::service_manager(status)
        }
    }

    /// Where this run's lines are kept as well, when someone else reads
    /// them.
    pub(crate) fn transcript(&self) -> Option<crate::run::Transcript> {
        self.transcript.clone()
    }

    /// The stops this start takes.
    pub(crate) fn inherited(&self) -> Inherited {
        self.inherited
    }

    /// Where a refusal made before the configuration names a log file is
    /// written: a Windows service has no standard error anyone reads, so
    /// its default log file, `<root>/<network>/shekyld-<network>.log`, the
    /// installer's directory. `None` for a console start.
    #[cfg_attr(
        not(windows),
        allow(
            clippy::unused_self,
            clippy::unnecessary_wraps,
            reason = "only a Windows service has no standard error"
        )
    )]
    pub(crate) fn early_log(
        &self,
        cli: &shekyl_options::Cli,
        platform: &Platform,
    ) -> Option<std::path::PathBuf> {
        #[cfg(windows)]
        if self.status.is_some() {
            use shekyl_daemon_config::{paths, resolve::chosen_network, RunMode};
            return paths::root(platform, RunMode::Service, "service")
                .ok()
                .map(|root| paths::log_file_default(&root, chosen_network(cli)));
        }
        let _ = (self, cli, platform);
        None
    }

    /// One step of the start is done.
    pub(crate) fn step(&self) {
        #[cfg(windows)]
        if let Err(e) = self.tell(|status| status.starting(START_STEP_HINT)) {
            tracing::debug!(
                target: "daemon",
                "the service manager was not told of a start step: {e}"
            );
        }
        #[cfg(not(windows))]
        let _ = self;
    }

    /// What the node's open calls as its chain store works
    /// ([`shekyl_node::OpenArgs::progress`]): under the service manager, a
    /// checkpoint of the start, at most every `PROGRESS_EVERY` (built on
    /// Windows only); at a console, nothing.
    pub(crate) fn store_progress(&self) -> std::sync::Arc<dyn Fn() + Send + Sync> {
        #[cfg(windows)]
        if let Some(status) = self.status {
            let last = std::sync::Mutex::new(std::time::Instant::now());
            return std::sync::Arc::new(move || {
                let mut last = last
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if last.elapsed() < PROGRESS_EVERY {
                    return;
                }
                *last = std::time::Instant::now();
                if let Err(e) = status.starting(START_STEP_HINT) {
                    tracing::debug!(
                        target: "daemon",
                        "the service manager was not told of the store's progress: {e}"
                    );
                }
            });
        }
        let _ = self;
        std::sync::Arc::new(|| {})
    }

    /// The node can be found: its rendezvous record is published. A missed
    /// report is a warning: "running" is what an install waits on.
    pub(crate) fn running(&self) {
        #[cfg(windows)]
        if let Err(e) = self.tell(shekyl_win_sec::dispatcher::Status::running) {
            tracing::warn!(
                target: "daemon",
                "the service manager was not told the node runs: {e}"
            );
        }
        #[cfg(not(windows))]
        let _ = self;
    }

    /// One step of the stop is done, or begins.
    pub(crate) fn stopping(&self) {
        #[cfg(windows)]
        if let Err(e) = self.tell(|status| status.stopping(STOP_STEP_HINT)) {
            tracing::debug!(
                target: "daemon",
                "the service manager was not told of a stop step: {e}"
            );
        }
        #[cfg(not(windows))]
        let _ = self;
    }

    /// Report one status, when this start has a service manager to tell.
    /// A console start has none, which is success: there is nobody to tell.
    /// The caller logs a refusal; the manager's record is not the node's.
    #[cfg(windows)]
    fn tell(
        &self,
        report: impl FnOnce(&shekyl_win_sec::dispatcher::Status) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        match self.status {
            Some(status) => report(status),
            None => Ok(()),
        }
    }
}

/// Whether a start with this command line answers the service manager:
/// `service` on a real start. A [`shekyl_daemon_config::ConsoleSession`]
/// runs at an administrator's console with `service` too, and prints or
/// checks without starting a service.
#[cfg(any(windows, test))]
fn serves_the_service_manager(cli: &shekyl_options::Cli) -> bool {
    let given = |name: &str| cli.given.iter().any(|g| g.row.name == name);
    let console_session = cli
        .given
        .iter()
        .any(|g| shekyl_daemon_config::ConsoleSession::from_name(g.row.name).is_some());
    given("service") && !console_session
}

/// [`serves_the_service_manager`] for the process's argument vector. A
/// command line that does not parse is refused at the console: the
/// service's is the installer's, read back at install.
#[cfg(windows)]
pub(crate) fn answers_the_service_manager(args: &[std::ffi::OsString]) -> bool {
    let rest = args.get(1..).unwrap_or_default();
    shekyl_options::read_cli(&shekyl_daemon_config::TABLE, rest.iter().cloned())
        .is_ok_and(|cli| serves_the_service_manager(&cli))
}

/// The start, under the service manager's dispatcher: the whole sequence
/// runs on the dispatcher's thread, reporting on its status, and the
/// process exits with the sequence's status once `SERVICE_STOPPED` is
/// reported. Started at a console, the dispatcher's connect fails and the
/// start is refused (`config.service.no-manager`).
#[cfg(windows)]
pub(crate) fn serve(args: &[std::ffi::OsString], platform: &Platform) -> i32 {
    use shekyl_options::{Code, Diagnostic, Source};
    use shekyl_win_sec::dispatcher::{dispatch, Control, DispatchFault, StartArguments};

    let owned_args = args.to_vec();
    let owned_platform = platform.clone();
    let body = move |status: &'static shekyl_win_sec::dispatcher::Status,
                     arguments: StartArguments| {
        let given = match &arguments {
            StartArguments::Given(given) => Some(given.as_slice()),
            StartArguments::Over => None,
        };
        match read_start_arguments(given) {
            Ok(ServiceStart::Node) => crate::run::sequence(
                &owned_args,
                &owned_platform,
                shekyl_daemon_config::load,
                &Starter::service_manager(status),
            ),
            Ok(ServiceStart::ConsoleKeyReset) => {
                reset_in_service(&owned_args, &owned_platform, status);
                0
            }
            // Refused where the service's refusals go, and a clean stop:
            // the failure actions start nothing nobody asked for.
            Err(refusal) => {
                early_end(&owned_args, &owned_platform, status).refuse(&[refusal]);
                0
            }
        }
    };
    // A stop before the node armed its stops (they are armed once its
    // store is open) is taken by nothing, and the dispatcher ends the
    // process: a stop during a store's repair ends it, and the next open
    // repairs the store again.
    let on_control = |control: Control| {
        shekyl_process::stop::service_control(match control {
            Control::Stop => shekyl_process::stop::ServiceControl::Stop,
            Control::Preshutdown => shekyl_process::stop::ServiceControl::Preshutdown,
        })
    };
    match dispatch(body, on_control, START_STEP_HINT, STOP_STEP_HINT) {
        Ok(status) => status,
        Err(DispatchFault::NotUnderManager) => crate::run::StartEnd::STDERR
            .refuse(&[Diagnostic::new(Code::ServiceNoManager, Source::Cli).option("service")]),
        Err(DispatchFault::Os(e)) => crate::run::StartEnd::STDERR
            .fail(format!("the service manager did not run the node: {e}")),
    }
}

/// What a start of the service was asked for, by its start arguments
/// (IG-Q88; Rick, 2026-12-15).
#[cfg(any(windows, test))]
#[derive(Debug, PartialEq, Eq)]
enum ServiceStart {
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
fn read_start_arguments(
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
        .param("found", found))
}

/// Where a refusal the service makes before its run is told apart goes:
/// its default log file, when the registered command line names its
/// network, otherwise standard error.
#[cfg(windows)]
fn early_end(
    args: &[std::ffi::OsString],
    platform: &Platform,
    status: &'static shekyl_win_sec::dispatcher::Status,
) -> crate::run::StartEnd {
    shekyl_options::read_cli(
        &shekyl_daemon_config::TABLE,
        args.get(1..).unwrap_or_default().iter().cloned(),
    )
    .ok()
    .and_then(|cli| Starter::service_manager(status).early_log(&cli, platform))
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
fn reset_in_service(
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
        &Starter::service_reset(status, std::sync::Arc::clone(&transcript)),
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
    for line in &result.lines {
        if result.status == 0 {
            crate::run::tell(&mut std::io::stdout(), line);
        } else {
            crate::run::tell(&mut std::io::stderr(), &format!("shekyld: {line}"));
        }
    }
    if let Err(e) = reset_record::remove(&record) {
        crate::run::tell(
            &mut std::io::stderr(),
            &format!(
                "shekyld: the result {} was read but not removed: {e}",
                record.display()
            ),
        );
    }
    Some(result.status)
}

#[cfg(test)]
mod tests {
    use super::serves_the_service_manager;

    fn serves(args: &[&str]) -> bool {
        let cli = shekyl_options::read_cli(
            &shekyl_daemon_config::TABLE,
            args.iter().map(std::ffi::OsString::from),
        )
        .expect("the command line parses");
        serves_the_service_manager(&cli)
    }

    /// A start's arguments have their own grammar: none is the node,
    /// `--rpc-console-key-reset` alone is the reset, and anything else is
    /// refused with its own code, never read as the run's options. Red
    /// edits: read the arguments as options, or take the switch beside
    /// another argument.
    #[test]
    fn a_start_takes_no_argument_but_the_reset() {
        use super::{read_start_arguments, ServiceStart};
        use std::ffi::OsString;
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

    /// Only a real start with `service` enters the service manager's
    /// dispatcher: the installed service's command line does, and an
    /// administrator's console session with `service` runs at the console.
    /// The sessions are the table's ([`shekyl_daemon_config::ConsoleSession`]).
    /// Red edits: enter on `service` whatever else is given, or drop a
    /// session from that set.
    #[test]
    fn only_a_real_service_start_answers_the_service_manager() {
        use shekyl_daemon_config::{ConsoleSession, TABLE};
        assert!(serves(&["--service", "--network", "testnet"]));
        assert!(!serves(&["--network", "testnet"]));
        let mut sessions = 0;
        for row in TABLE.rows {
            let Some(session) = ConsoleSession::from_name(row.name) else {
                continue;
            };
            sessions += 1;
            let flag = format!("--{}", session.name());
            assert!(
                !serves(&["--service", "--network", "testnet", &flag]),
                "{flag} runs at the console"
            );
        }
        assert_eq!(
            sessions,
            ConsoleSession::ALL.len(),
            "a console session has no row"
        );
    }
}
