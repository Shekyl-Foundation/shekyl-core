// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Who started the daemon, and what it is told as the start and the stop go
//! (RT-W14, `RPC_CHANNEL_RT_W14_PREFLIGHT.md` D1). The console key's reset
//! is [`crate::console_reset`], not a second job of this module.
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
        match crate::console_reset::read_start_arguments(given) {
            Ok(crate::console_reset::ServiceStart::Node) => crate::run::sequence(
                &owned_args,
                &owned_platform,
                shekyl_daemon_config::load,
                &Starter::service_manager(status),
            ),
            Ok(crate::console_reset::ServiceStart::ConsoleKeyReset) => {
                crate::console_reset::reset_in_service(&owned_args, &owned_platform, status);
                0
            }
            // Refused where the service's refusals go, and a clean stop:
            // the failure actions start nothing nobody asked for.
            Err(refusal) => {
                crate::console_reset::early_end(&owned_args, &owned_platform, status)
                    .refuse(&[refusal]);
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
