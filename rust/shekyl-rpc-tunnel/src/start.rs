// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One run of the tunnel, from its command line to its exit status
//! (`RPC_CHANNEL_RT_W14_PREFLIGHT.md` D7).
//!
//! A console, systemd, rc.d or launchd starts the tunnel and is told nothing
//! beyond its output and its exit. On Windows `service` answers the service
//! manager ([`serve`]): the start enters its dispatcher, reports running
//! once its listener is bound, so "running" means a consumer can connect,
//! and takes the manager's stop as its one stop. A service has no standard
//! error anyone reads, so each line that says why a start did not happen
//! goes to its log file too.

use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;

use shekyl_daemon_config::Platform;
use shekyl_options::Diagnostic;
use shekyl_process::stop::Inherited;
use shekyl_rpc_channel::handshake::StaticKeypair;
use shekyl_rpc_transport::channel::{create_client_key, fingerprint_hex, read_client_key};

use crate::config::{self, Action, Config};
use crate::{serve, table::TABLE};

/// The program's name: its help, the lines it says on standard error and
/// its panic hook's line begin with it.
pub const PROGRAM: &str = TABLE.binary;

/// The exit status of a run that did what it was asked.
pub const EXIT_OK: u8 = 0;
/// The exit status of a run that failed.
pub const EXIT_FAILED: u8 = 1;
/// The exit status of a run whose configuration was refused.
pub const EXIT_REFUSED: u8 = 2;

/// One line on a standard stream. A stream that takes no more, closed or
/// never there, ends nothing: what a run does is not undone by who reads it.
fn tell(stream: &mut dyn Write, line: &str) {
    drop(writeln!(stream, "{line}"));
}

/// Who started this run: the stops it takes, where it says why it did not
/// start, and whom it tells that it runs.
pub struct Starter {
    inherited: Inherited,
    /// Where a service's refusals go as well as to standard error.
    log: Option<PathBuf>,
    #[cfg(windows)]
    status: Option<&'static shekyl_win_sec::dispatcher::Status>,
}

impl Starter {
    /// A console, or a Unix service manager. `inherited` is
    /// [`Inherited::at_start`], read before anything installs a handler.
    #[must_use]
    pub fn console(inherited: Inherited) -> Self {
        Self {
            inherited,
            log: None,
            #[cfg(windows)]
            status: None,
        }
    }

    /// The Windows service manager. `log` is the service's default log file.
    #[cfg(windows)]
    fn service_manager(
        status: &'static shekyl_win_sec::dispatcher::Status,
        log: Option<PathBuf>,
    ) -> Self {
        Self {
            inherited: Inherited::under_service_manager(),
            log,
            status: Some(status),
        }
    }

    /// Consumers can connect.
    fn running(&self) {
        #[cfg(windows)]
        if let Some(status) = self.status {
            if let Err(error) = status.running() {
                tracing::warn!("the service manager was not told the tunnel runs: {error}");
            }
        }
        let _ = self;
    }

    /// Why this run ends, before its logger runs.
    fn say(&self, lines: &[String]) {
        for line in lines {
            tell(&mut std::io::stderr(), line);
        }
        if let Some(log) = &self.log {
            // A log that cannot be opened is left unwritten: there is
            // nowhere else to say it.
            drop(shekyl_logging::append_before_start(log, lines));
        }
    }

    fn refuse(&self, diagnostics: &[Diagnostic]) -> u8 {
        self.say(
            &diagnostics
                .iter()
                .map(Diagnostic::render)
                .collect::<Vec<_>>(),
        );
        EXIT_REFUSED
    }

    fn fail(&self, why: String) -> u8 {
        self.say(&[why]);
        EXIT_FAILED
    }
}

/// Read `args` (without the program's name) and the configuration file, and
/// do what they ask. Returns the process's exit status.
#[must_use]
pub fn sequence(args: Vec<OsString>, platform: &Platform, starter: &Starter) -> u8 {
    let action = match config::load(args, platform) {
        Ok(action) => action,
        Err(diagnostics) => return starter.refuse(&diagnostics),
    };
    match action {
        Action::Help => {
            let help = shekyl_options::help(
                &TABLE,
                PROGRAM,
                shekyl_version::RELEASE_NAME,
                shekyl_version::VERSION_FULL,
                "Serves a node's RPC to this host's consumers over the RPC channel.",
            );
            tell(&mut std::io::stdout(), help.trim_end());
            EXIT_OK
        }
        Action::Version => {
            tell(
                &mut std::io::stdout(),
                &format!(
                    "Shekyl '{}' (v{}, protocol {})\nOS: {} {}",
                    shekyl_version::RELEASE_NAME,
                    shekyl_version::VERSION_FULL,
                    shekyl_version::PROTOCOL_VERSION,
                    std::env::consts::OS,
                    std::env::consts::ARCH
                ),
            );
            EXIT_OK
        }
        Action::KeyCreate(path) => match create_client_key(&path) {
            Ok(key) => {
                tell(&mut std::io::stdout(), &fingerprint_hex(key.public()));
                EXIT_OK
            }
            Err(why) => starter.fail(why),
        },
        Action::KeyShow(path) => match read_client_key(&path) {
            Ok(Some(key)) => {
                tell(&mut std::io::stdout(), &fingerprint_hex(key.public()));
                EXIT_OK
            }
            Ok(None) => starter.fail(format!(
                "this tunnel has no key at {}; make one with --rpc-key-create",
                path.display()
            )),
            Err(why) => starter.fail(why),
        },
        Action::Verify(config, effective) => match start_key(&config) {
            Ok(_) => {
                tell(
                    &mut std::io::stdout(),
                    &format!("{PROGRAM}: configuration verified\n{PROGRAM}: {effective}"),
                );
                EXIT_OK
            }
            Err(why) => starter.fail(why),
        },
        Action::Run(config) => run(*config, starter),
    }
}

/// The key a start serves with. `config-verify` reads it as a start does.
fn start_key(config: &Config) -> Result<StaticKeypair, String> {
    read_client_key(&config.key_file)?.ok_or_else(|| {
        format!(
            "this tunnel has no key at {}; make one with --rpc-key-create, then enroll its \
             fingerprint on the node",
            config.key_file.display()
        )
    })
}

fn run(config: Config, starter: &Starter) -> u8 {
    let key = match start_key(&config) {
        Ok(key) => key,
        Err(why) => return starter.fail(why),
    };
    let _guard = match shekyl_logging::init(shekyl_logging::Config {
        file_sink: Some(config.logging.file_sink()),
        directive: config.logging.directive(),
    }) {
        Ok(guard) => guard,
        Err(error) => return starter.fail(format!("the log could not be started: {error}")),
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return starter.fail(format!("the runtime could not start: {error}")),
    };
    if let Some(line) = starter.inherited.line(PROGRAM) {
        tell(&mut std::io::stderr(), &format!("{PROGRAM}: {line}"));
    }
    match runtime.block_on(serve::run(
        config,
        starter.inherited,
        key,
        |line| tell(&mut std::io::stdout(), line),
        || starter.running(),
    )) {
        Ok(()) => EXIT_OK,
        Err(why) => {
            // What ended the tunnel goes to its log as well as to stderr:
            // an operator reading the log after a restart finds the
            // revocation there, at the default level.
            tracing::error!(target: "global", "{why}");
            tell(&mut std::io::stderr(), &why);
            EXIT_FAILED
        }
    }
}

/// How long the service manager, and whoever waits on the start, may wait
/// for the tunnel to run: the first session to the node, through Tor when
/// the node is an onion, is the one long step.
#[cfg(windows)]
const START_HINT: std::time::Duration = std::time::Duration::from_secs(120);

/// How long a stop may take: the requests in flight are answered within the
/// handshake's deadline.
#[cfg(windows)]
const STOP_HINT: std::time::Duration = std::time::Duration::from_secs(30);

/// This process as the tunnel's service, under the service manager's
/// dispatcher. Started at a console the dispatcher's connect fails, and the
/// start is refused (`config.service.no-manager`). `args` are the registered
/// command line's, without the program's name.
///
/// A start that gives no argument of its own is the tunnel. One that gives
/// `--rpc-key-create` alone makes the key (the install's one start). Any
/// other is refused: whoever may start the service does not choose its
/// options. Both of the last two stop clean whatever their end, since a
/// failure would have the service manager start a tunnel nobody asked for.
#[cfg(windows)]
#[must_use]
pub fn serve(args: &[OsString], platform: &Platform) -> u8 {
    use shekyl_options::{Code, Source};
    use shekyl_process::stop::{service_control, ServiceControl};
    use shekyl_win_sec::dispatcher::{dispatch, Control, DispatchFault, StartArguments, Status};

    let (owned_args, owned_platform) = (args.to_vec(), platform.clone());
    let body = move |status: &'static Status, given: StartArguments| {
        let log = config::service_log(owned_args.iter().cloned(), &owned_platform);
        let starter = Starter::service_manager(status, log);
        match service_start(&given) {
            Ok(ServiceStart::Tunnel) => i32::from(sequence(owned_args, &owned_platform, &starter)),
            Ok(ServiceStart::KeyCreate) => {
                if let Err(why) = make_service_key(owned_args, &owned_platform) {
                    starter.fail(why);
                }
                0
            }
            Err(refusal) => {
                starter.refuse(&[refusal]);
                0
            }
        }
    };
    let on_control = |control: Control| {
        service_control(match control {
            Control::Stop => ServiceControl::Stop,
            Control::Preshutdown => ServiceControl::Preshutdown,
        })
    };
    let console = Starter::console(Inherited::under_service_manager());
    match dispatch(body, on_control, START_HINT, STOP_HINT) {
        // The body's status is one of this module's, each a byte.
        Ok(status) => u8::try_from(status).unwrap_or(EXIT_FAILED),
        Err(DispatchFault::NotUnderManager) => {
            console
                .refuse(&[Diagnostic::new(Code::ServiceNoManager, Source::Cli).option("service")])
        }
        Err(DispatchFault::Os(error)) => console.fail(format!(
            "the service manager did not run the tunnel: {error}"
        )),
    }
}

/// What a start of the service was asked for, by its start arguments.
#[cfg(windows)]
#[derive(Debug, PartialEq, Eq)]
enum ServiceStart {
    /// None: the tunnel.
    Tunnel,
    /// `--rpc-key-create` alone.
    KeyCreate,
}

/// The start arguments' own grammar (`config.service.start-argument`).
#[cfg(windows)]
fn service_start(
    given: &shekyl_win_sec::dispatcher::StartArguments,
) -> Result<ServiceStart, Diagnostic> {
    use shekyl_options::{Code, Source};
    use shekyl_service_install::tunnel::KEY_CREATE;
    use shekyl_win_sec::dispatcher::StartArguments;
    let found = match given {
        StartArguments::Given(given) => match given.as_slice() {
            [] => return Ok(ServiceStart::Tunnel),
            [one] if one.as_os_str() == KEY_CREATE => return Ok(ServiceStart::KeyCreate),
            given => given
                .iter()
                .map(|argument| format!("{:?}", argument.to_string_lossy()))
                .collect::<Vec<_>>()
                .join(" "),
        },
        StartArguments::Over => "more arguments than a start reads".to_owned(),
    };
    Err(Diagnostic::new(Code::ServiceStartArgument, Source::Cli)
        .option("service")
        .param("found", found)
        .param("taken", KEY_CREATE))
}

/// Make the service's key, or read the one a kept directory holds, and
/// write its fingerprint where the installer and an administrator read it.
#[cfg(windows)]
fn make_service_key(args: Vec<OsString>, platform: &Platform) -> Result<(), String> {
    let (key_file, fingerprint_file) = config::service_key(args, platform).map_err(|refused| {
        refused
            .iter()
            .map(Diagnostic::render)
            .collect::<Vec<_>>()
            .join("\n")
    })?;
    let (key, _) = shekyl_rpc_transport::channel::load_or_create_client_key(&key_file)?;
    std::fs::write(
        &fingerprint_file,
        format!("{}\n", fingerprint_hex(key.public())),
    )
    .map_err(|error| format!("{}: {error}", fingerprint_file.display()))
}

#[cfg(all(test, windows))]
mod tests {
    use shekyl_options::Code;
    use shekyl_win_sec::dispatcher::StartArguments;

    use super::{service_start, ServiceStart};

    /// A start's arguments have their own grammar: none is the tunnel,
    /// `--rpc-key-create` alone makes the key, and anything else is refused.
    /// Red edit: take the switch beside another argument.
    #[test]
    fn a_start_takes_no_argument_but_the_keys_creation() {
        let read = |given: &[&str]| {
            service_start(&StartArguments::Given(
                given.iter().map(std::ffi::OsString::from).collect(),
            ))
        };
        assert_eq!(read(&[]), Ok(ServiceStart::Tunnel));
        assert_eq!(read(&["--rpc-key-create"]), Ok(ServiceStart::KeyCreate));
        for refused in [
            &["--network", "testnet"][..],
            &["--rpc-key-create", "--rpc-key-create"],
            &["rpc-key-create"],
            &[""],
        ] {
            assert_eq!(
                read(refused).expect_err("refused").code,
                Code::ServiceStartArgument,
                "{refused:?}"
            );
        }
        assert!(service_start(&StartArguments::Over).is_err());
    }
}
