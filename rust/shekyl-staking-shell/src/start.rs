// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One run of a half, from its command line to its exit status.
//!
//! A half's `main` calls [`shekyl_process::start`] as its first statement
//! (rule 135), then this. A run that serves:
//!
//! 1. reads its options and its file ([`crate::config`]);
//! 2. checks its data directory and takes the directory's lock
//!    ([`crate::directory`]);
//! 3. takes the plan step, which counts and opens nothing: no keystore and
//!    no key ([`plan`]);
//! 4. starts the arena from that plan, and refuses to start when the arena
//!    cannot be locked (`SECRET_STORAGE.md` LS-Q3, LS-Q10);
//! 5. starts the root, which holds the arena's [`Started`] and starts the
//!    half's owners, and stops them at the first stop.
//!
//! Exit statuses are the daemon's: 0 for a run that did what it was asked
//! (a first stop ends a half cleanly), 1 for a failure, 2 for a refused
//! configuration or start, and 130 for a second stop, which
//! [`shekyl_process::stop`] exits with at once.

use std::ffi::OsString;
use std::io::Write;
use std::path::Path;

use shekyl_daemon_config::exit::{EXIT_FAILED, EXIT_OK, EXIT_REFUSED};
use shekyl_daemon_config::Platform;
use shekyl_locked_pages::{OnRefusal, Plan, StartError, Started};
use shekyl_options::Diagnostic;
use shekyl_process::stop::{FirstStop, Inherited, Stops};
use shekyl_rpc_transport::channel::{create_client_key, fingerprint_hex, read_client_key};

use crate::config::{self, Action, Config, KeyFile};
use shekyl_daemon_config::Lock;

use crate::directory;
use crate::half::Half;

/// One line on a standard stream. A stream that takes no more, closed or
/// never there, ends nothing.
fn tell(stream: &mut dyn Write, line: &str) {
    drop(writeln!(stream, "{line}"));
}

/// The refusals, each on standard error, and the refusal's status.
fn refuse(diagnostics: &[Diagnostic]) -> i32 {
    for diagnostic in diagnostics {
        tell(&mut std::io::stderr(), &diagnostic.render());
    }
    EXIT_REFUSED
}

/// Why the run failed, on standard error, and the failure's status.
fn fail(program: &str, why: &str) -> i32 {
    tell(&mut std::io::stderr(), &format!("{program}: {why}"));
    EXIT_FAILED
}

/// Read `args` (without the program's name) and the configuration file,
/// and do what they ask. `inherited` is [`Inherited::at_start`], read
/// before anything installs a handler. Returns the process's exit status.
#[must_use]
pub fn sequence(
    half: &Half,
    args: Vec<OsString>,
    platform: &Platform,
    inherited: Inherited,
) -> i32 {
    let program = half.program();
    let action = match config::load(half, args, platform) {
        Ok(action) => action,
        Err(diagnostics) => return refuse(&diagnostics),
    };
    match action {
        Action::Help => {
            let help = shekyl_options::help(
                half.table,
                program,
                shekyl_version::VERSION_FULL,
                half.purpose,
            );
            tell(&mut std::io::stdout(), help.trim_end());
            EXIT_OK
        }
        Action::Version => {
            tell(
                &mut std::io::stdout(),
                &format!(
                    "Shekyl (v{}, protocol {})\nOS: {} {}",
                    shekyl_version::VERSION_FULL,
                    shekyl_version::PROTOCOL_VERSION,
                    std::env::consts::OS,
                    std::env::consts::ARCH
                ),
            );
            EXIT_OK
        }
        Action::KeyCreate(key) => {
            let path = match key_path(&key) {
                Ok(path) => path,
                Err(refusal) => return refuse(&[refusal]),
            };
            match create_client_key(path) {
                Ok(key) => {
                    tell(&mut std::io::stdout(), &fingerprint_hex(key.public()));
                    EXIT_OK
                }
                Err(why) => fail(program, &why),
            }
        }
        Action::KeyShow(key) => {
            let path = match key_path(&key) {
                Ok(path) => path,
                Err(refusal) => return refuse(&[refusal]),
            };
            show_key(program, path)
        }
        Action::Verify(config, effective) => match directory::check(&config.data_dir) {
            Ok(()) => {
                tell(
                    &mut std::io::stdout(),
                    &format!("{program}: configuration verified\n{program}: {effective}"),
                );
                EXIT_OK
            }
            Err(refusal) => refuse(&[refusal]),
        },
        Action::Run(config) => run(half, &config, inherited),
    }
}

/// The path a key switch acts on. The default is in the half's data
/// directory, which holds the half's keys: the start's checks run on it
/// first, so no key is made in, or read from, a directory the half would
/// refuse to run in (Rick, 2027-01-02). A path `rpc-key-file` names is
/// taken as it is.
fn key_path(key: &KeyFile) -> Result<&Path, Diagnostic> {
    match key {
        KeyFile::Named(path) => Ok(path),
        KeyFile::InDataDir { data_dir, path } => {
            directory::check(data_dir)?;
            Ok(path)
        }
    }
}

/// `rpc-key-show`: the fingerprint of the key at `path`.
fn show_key(program: &str, path: &Path) -> i32 {
    match read_client_key(path) {
        Ok(Some(key)) => {
            tell(&mut std::io::stdout(), &fingerprint_hex(key.public()));
            EXIT_OK
        }
        Ok(None) => fail(
            program,
            &format!(
                "there is no key at {}; make one with --rpc-key-create",
                path.display()
            ),
        ),
        Err(why) => fail(program, &why),
    }
}

/// The plan step (`SECRET_STORAGE.md` LS-Q10): the arena's plan from counts
/// alone. It opens no keystore and reads no key; each fixed unit is counted
/// at its count.
#[must_use]
pub fn plan(half: &Half) -> Plan {
    half.fixed_units
        .iter()
        .fold(Plan::new(), |plan, (need, units)| plan.need(need, *units))
}

fn run(half: &Half, config: &Config, inherited: Inherited) -> i32 {
    let program = half.program();
    if let Err(refusal) = directory::check(&config.data_dir) {
        return refuse(&[refusal]);
    }
    let lock = match directory::lock(half, &config.data_dir) {
        Ok(lock) => lock,
        Err(refusal) => return refuse(&[refusal]),
    };
    let started = match shekyl_locked_pages::start(&plan(half), OnRefusal::Refuse) {
        Ok(started) => started,
        // A service never runs with its secrets' memory unprotected
        // (LS-Q3): the refusal names the step and what the system allows.
        Err(StartError::Refused(refusal)) => {
            tell(
                &mut std::io::stderr(),
                &format!("{program}: not starting: {refusal}"),
            );
            return EXIT_REFUSED;
        }
        Err(StartError::AlreadyStarted) => {
            return fail(program, "the arena was started twice in one process");
        }
    };
    let _guard = match shekyl_logging::init(shekyl_logging::Config {
        file_sink: Some(config.logging.file_sink()),
        directive: config.logging.directive(),
    }) {
        Ok(guard) => guard,
        Err(error) => return fail(program, &format!("the log could not be started: {error}")),
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return fail(program, &format!("the runtime could not start: {error}")),
    };
    if let Some(line) = inherited.line(program) {
        tell(&mut std::io::stderr(), &format!("{program}: {line}"));
    }
    runtime.block_on(root(half, config, &lock, started, inherited))
}

/// The root: it starts the half's owners in order, waits for the first
/// stop, and stops them in the reverse order. It knows which owners are up
/// and nothing else. `started` is the arena's, which only the owner that
/// holds keys is given.
async fn root(
    half: &Half,
    config: &Config,
    lock: &Lock,
    started: Started,
    inherited: Inherited,
) -> i32 {
    let program = half.program();
    let mut stops = match Stops::arm(inherited) {
        Ok(stops) => stops,
        Err(error) => {
            return fail(
                program,
                &format!("the stop signals could not be taken: {error}"),
            )
        }
    };
    // No owner holds a key in this build: the arena is started from an
    // empty plan, refused if it cannot be locked, and held here until the
    // keystore owner takes it.
    let _arena = started;
    let running = format!(
        "{program}: running for {}, data in {}",
        config.network.name(),
        config.data_dir.display()
    );
    tracing::info!(
        target: "global",
        "{running}; lock {}",
        directory::lock_path(half, lock.data_dir()).display()
    );
    tell(&mut std::io::stdout(), &running);
    let stop = stops.first().await;
    let ended = match stop {
        FirstStop::Stop(trigger) => format!("{program}: stopped by {}", trigger.name()),
        FirstStop::Replaced => format!("{program}: stopped"),
    };
    tracing::info!(target: "global", "{ended}");
    tell(&mut std::io::stdout(), &ended);
    EXIT_OK
}
