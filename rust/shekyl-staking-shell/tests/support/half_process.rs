// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The process tests both halves run, each with its own [`Half`]: included by
//! each half's `tests/process.rs`, which names its half and its tests.
//!
//! Every run goes through `shekyl_staking_shell::start::sequence`, the
//! function each half's `main` hands its arguments to, with the machine's
//! facts as `shekyl_process::platform::current` reads them and one change:
//! the service parent is a test's own directory, where the real checks run.
//! A run that starts the arena or takes the stop signals is a child
//! process: the test binary again, marked, whose one test does what the
//! half's `main` does (`shekyl_process::start`, then `sequence`) and exits
//! with its status. A process starts its arena once.

#![allow(dead_code, reason = "each half's test file uses what it needs")]

use std::ffi::OsString;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use shekyl_daemon_config::exit::EXIT_OK;
use shekyl_daemon_config::Platform;
use shekyl_os_account::test_fixture::FixtureDir;
use shekyl_process::stop::Inherited;
use shekyl_staking_shell::half::Half;
use shekyl_staking_shell::start::sequence;

/// The marks a child reads: that it is one, the service parent it runs
/// under, and its arguments, one per line.
pub const CHILD: &str = "SHEKYL_STAKING_HALF_CHILD";
pub const CHILD_PARENT: &str = "SHEKYL_STAKING_HALF_CHILD_PARENT";
pub const CHILD_ARGS: &str = "SHEKYL_STAKING_HALF_CHILD_ARGS";

/// The network every test runs on.
pub const NETWORK: &str = "regtest";

/// This machine's facts, with the service parent moved to `parent`.
pub fn platform(parent: &Path) -> Platform {
    Platform {
        service_parent: Some(parent.to_path_buf()),
        ..shekyl_process::platform::current()
    }
}

/// A test's service parent, and in it the half's home and its network's
/// directory at mode 0700, as the package makes them.
pub fn installed(half: &Half) -> (FixtureDir, PathBuf) {
    let parent = shekyl_os_account::test_fixture::tempdir().expect("a test directory");
    let data = parent.path().join(half.program()).join(NETWORK);
    make_owner_only(&data.parent().expect("the home").to_path_buf());
    make_owner_only(&data);
    (parent, data)
}

/// `dir`, made at mode 0700.
pub fn make_owner_only(dir: &PathBuf) {
    std::fs::create_dir(dir).expect("the directory");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).expect("its mode");
    }
}

/// An empty configuration file, named on the command line so no host's
/// own file is read. It is set to mode 0600, as an operator's file would
/// be: the loader refuses a file its group can write, and the mode a
/// plain write leaves depends on the umask of whoever runs the test.
pub fn config_file(parent: &Path) -> PathBuf {
    let file = parent.join("empty.toml");
    std::fs::write(&file, b"").expect("the file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("its mode");
    }
    file
}

/// The arguments of a run of `NETWORK` with `file`, and `more`.
pub fn args(file: &Path, more: &[&str]) -> Vec<OsString> {
    let mut args: Vec<OsString> = ["--network", NETWORK, "--config-file"]
        .iter()
        .map(OsString::from)
        .collect();
    args.push(file.as_os_str().to_owned());
    args.extend(more.iter().map(OsString::from));
    args
}

/// `sequence` in this process: a run that starts no arena and takes no
/// stop signal.
pub fn run_here(half: &Half, parent: &Path, args: Vec<OsString>) -> i32 {
    sequence(half, args, &platform(parent), Inherited::none())
}

/// The child's body, in the marked test: what the half's `main` does, under
/// the parent's service parent, then exit with the run's status. Without
/// the mark it does nothing.
pub fn child_body(half: &Half) {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    let parent = PathBuf::from(std::env::var_os(CHILD_PARENT).expect("the parent"));
    let args: Vec<OsString> = std::env::var(CHILD_ARGS)
        .expect("the arguments")
        .lines()
        .map(OsString::from)
        .collect();
    if let Err(error) = shekyl_process::start(half.program()) {
        eprintln!(
            "{}: process hardening {error}; not starting",
            half.program()
        );
        std::process::exit(shekyl_daemon_config::exit::EXIT_FAILED);
    }
    let status = sequence(half, args, &platform(&parent), Inherited::at_start());
    std::process::exit(status);
}

/// A child running `child_test` with `args` under `parent`. `shell` is a
/// `sh` line run before the child starts (a limit set for it alone), or
/// empty.
pub fn spawn_child(child_test: &str, parent: &Path, args: &[OsString], shell: &str) -> Child {
    let exe = std::env::current_exe().expect("this test binary");
    let joined = args
        .iter()
        .map(|a| a.to_str().expect("a test argument is text"))
        .collect::<Vec<_>>()
        .join("\n");
    let mut command = Command::new("sh");
    command
        .arg("-c")
        .arg(format!("{shell}\nexec \"$0\" \"$@\""))
        .arg(exe)
        .args([child_test, "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .env(CHILD_PARENT, parent)
        .env(CHILD_ARGS, joined)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command.spawn().expect("the child starts")
}

/// Read `child`'s standard output until a line holds `wanted`; every line
/// read, the last included. Panics when the output ends first.
pub fn wait_for_line(child: &mut Child, wanted: &str) -> Vec<String> {
    let stdout = child.stdout.as_mut().expect("the child's output");
    let mut lines = Vec::new();
    for line in BufReader::new(stdout).lines() {
        let line = line.expect("a line");
        let found = line.contains(wanted);
        lines.push(line);
        if found {
            return lines;
        }
    }
    panic!("the child's output ended before {wanted:?}: {lines:?}");
}

/// `child`'s exit status and the rest of its two streams.
pub fn finish(mut child: Child) -> (i32, String, String) {
    use std::io::Read;
    let status = child.wait().expect("the child ends");
    let mut out = String::new();
    let mut err = String::new();
    if let Some(mut stdout) = child.stdout.take() {
        stdout.read_to_string(&mut out).expect("its output");
    }
    if let Some(mut stderr) = child.stderr.take() {
        stderr.read_to_string(&mut err).expect("its errors");
    }
    (status.code().unwrap_or(-1), out, err)
}

/// `child`'s exit status and the rest of its two streams, for a run that
/// must be refused. Its output is read to the end; a line saying the half
/// runs stops it and fails the test, so a start the half should have
/// refused ends the test with that line instead of running on.
#[cfg(unix)]
pub fn finish_refused(mut child: Child) -> (i32, String, String) {
    let stdout = child.stdout.take().expect("the child's output");
    let mut out = String::new();
    for line in BufReader::new(stdout).lines() {
        let line = line.expect("a line");
        if line.contains("running for") {
            terminate(&child);
            let (status, _, err) = finish(child);
            panic!(
                "the run started when it should have been refused, \
                 and ended with {status} when stopped:\n{out}{line}\n{err}"
            );
        }
        out.push_str(&line);
        out.push('\n');
    }
    let (status, _, err) = finish(child);
    (status, out, err)
}

/// A child that is meant to keep running until the test stops it. If the
/// test fails first, dropping this kills the child, so a failed assertion
/// leaves no half running on the host.
pub struct Running(Option<Child>);

impl Running {
    /// `child`, killed when this is dropped.
    pub fn new(child: Child) -> Self {
        Self(Some(child))
    }

    /// The child, to read its output.
    pub fn child(&mut self) -> &mut Child {
        self.0.as_mut().expect("the child is held until stopped")
    }

    /// Send the child a stop, as a service manager does; its exit status
    /// and the rest of its two streams.
    #[cfg(unix)]
    pub fn stop(mut self) -> (i32, String, String) {
        let child = self.0.take().expect("the child is held until stopped");
        terminate(&child);
        finish(child)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(child) = self.0.as_mut() {
            // Dropped while a test unwinds: say what failed, never panic.
            if let Err(error) = child.kill() {
                eprintln!("the child was not killed: {error}");
            }
            if let Err(error) = child.wait() {
                eprintln!("the child was not reaped: {error}");
            }
        }
    }
}

/// Send `child` a stop, as a service manager does.
#[cfg(unix)]
pub fn terminate(child: &Child) {
    let sent = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("kill runs");
    assert!(sent.success(), "the stop was sent");
}

/// The checks a start makes on its data directory, through
/// `config-verify`: a directory the package made passes; a missing one, a
/// link and one another account can enter are each refused, and the half
/// creates and repairs nothing. Red edit: drop the network directory from
/// `directory::check`'s list, and the missing-directory case passes.
#[cfg(unix)]
pub fn the_data_directory_is_checked_and_never_made(half: &Half) {
    use std::os::unix::fs::PermissionsExt;
    let verify = |parent: &Path| {
        let file = config_file(parent);
        run_here(half, parent, args(&file, &["--config-verify"]))
    };

    let (parent, data) = installed(half);
    assert_eq!(verify(parent.path()), EXIT_OK, "the package's directories");

    std::fs::remove_dir(&data).expect("remove the network's directory");
    assert_eq!(
        verify(parent.path()),
        shekyl_daemon_config::exit::EXIT_REFUSED,
        "a missing network directory"
    );
    assert!(!data.exists(), "the half made no directory");

    std::os::unix::fs::symlink(parent.path(), &data).expect("a link");
    assert_eq!(
        verify(parent.path()),
        shekyl_daemon_config::exit::EXIT_REFUSED,
        "a link"
    );
    std::fs::remove_file(&data).expect("remove the link");

    make_owner_only(&data);
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o750)).expect("loosen");
    assert_eq!(
        verify(parent.path()),
        shekyl_daemon_config::exit::EXIT_REFUSED,
        "a directory its group can enter"
    );
    let mode = std::fs::metadata(&data)
        .expect("still there")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o750, "the half repaired nothing");

    let bare = shekyl_os_account::test_fixture::tempdir().expect("a test directory");
    assert_eq!(
        verify(bare.path()),
        shekyl_daemon_config::exit::EXIT_REFUSED,
        "no home at all"
    );
    assert!(
        !bare.path().join(half.program()).exists(),
        "the half made no home"
    );
}

/// `rpc-key-create` and `rpc-key-show` on the default key, which is in the
/// data directory: each runs the start's checks on the directory first, so
/// a directory the half would refuse to run in gets no key and gives none
/// up. A path `rpc-key-file` names on the command line is taken as it is.
/// Red edit: drop the check from the default's path in `start::key_path`,
/// and the key is made in a directory its group can enter.
#[cfg(unix)]
pub fn the_key_switches_check_the_default_directory(half: &Half) {
    use std::os::unix::fs::PermissionsExt;
    let (parent, data) = installed(half);
    let file = config_file(parent.path());
    let key = data.join(format!("rpc-{}-{NETWORK}.key", half.program()));
    let switch = |name: &str| run_here(half, parent.path(), args(&file, &[name]));

    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o750)).expect("loosen");
    assert_eq!(
        switch("--rpc-key-create"),
        shekyl_daemon_config::exit::EXIT_REFUSED,
        "a key made in a directory its group can enter"
    );
    assert!(!key.exists(), "no key was made");

    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700)).expect("restore");
    assert_eq!(
        switch("--rpc-key-create"),
        EXIT_OK,
        "the package's directory"
    );
    assert!(key.exists(), "the key is at its default path");
    assert_eq!(switch("--rpc-key-show"), EXIT_OK, "the key it made");

    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o750)).expect("loosen");
    assert_eq!(
        switch("--rpc-key-show"),
        shekyl_daemon_config::exit::EXIT_REFUSED,
        "a key read from a directory its group can enter"
    );

    let elsewhere = shekyl_os_account::test_fixture::tempdir().expect("a test directory");
    let named = elsewhere.path().join("named.key");
    let named_arg = named.to_str().expect("a test path is text");
    let bare = shekyl_os_account::test_fixture::tempdir().expect("a test directory");
    let on_the_line = |name: &str| {
        run_here(
            half,
            bare.path(),
            args(&file, &[name, "--rpc-key-file", named_arg]),
        )
    };
    assert_eq!(
        on_the_line("--rpc-key-create"),
        EXIT_OK,
        "a named key, with no data directory at all"
    );
    assert!(named.exists(), "the named key was made");
    assert_eq!(on_the_line("--rpc-key-show"), EXIT_OK, "the named key");
}

/// A run: it says it runs, a second run for the same network is refused
/// naming the first, and a stop ends the first cleanly. Red edit: drop the
/// lock from the run, and the second run starts.
#[cfg(unix)]
pub fn a_run_holds_its_directory_and_stops_cleanly(half: &Half, child_test: &str) {
    let (parent, data) = installed(half);
    let file = config_file(parent.path());
    let run = args(&file, &[]);
    let mut first = Running::new(spawn_child(child_test, parent.path(), &run, ""));
    let lines = wait_for_line(first.child(), "running for regtest");
    assert!(
        lines
            .last()
            .expect("a line")
            .contains(&data.display().to_string()),
        "{lines:?}"
    );

    let second = spawn_child(child_test, parent.path(), &run, "");
    let (status, _, err) = finish_refused(second);
    assert_eq!(status, shekyl_daemon_config::exit::EXIT_REFUSED, "{err}");
    assert!(err.contains("config.service.locked"), "{err}");
    assert!(
        err.contains(
            &data
                .join(format!("{}.lock", half.program()))
                .display()
                .to_string()
        ),
        "{err}"
    );

    let (status, out, err) = first.stop();
    assert_eq!(status, EXIT_OK, "{out}\n{err}");
    assert!(out.contains("stopped by SIGTERM"), "{out}");
}

/// A half whose arena cannot be locked does not start (`SECRET_STORAGE.md`
/// LS-Q3): under a lock limit of zero the start is refused at the lock
/// step, before it says it runs. Red edit: start the arena with
/// `OnRefusal::RunUnlocked`, and the half runs.
#[cfg(unix)]
pub fn an_arena_it_cannot_lock_refuses_the_start(half: &Half, child_test: &str) {
    let (parent, _data) = installed(half);
    let file = config_file(parent.path());
    let child = spawn_child(child_test, parent.path(), &args(&file, &[]), "ulimit -l 0");
    let (status, out, err) = finish_refused(child);
    assert_eq!(
        status,
        shekyl_daemon_config::exit::EXIT_REFUSED,
        "{out}\n{err}"
    );
    assert!(err.contains("not starting"), "{err}");
}
