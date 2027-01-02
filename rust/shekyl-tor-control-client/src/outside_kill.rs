// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Killing a managed Tor from outside, for the live tests.
//!
//! The crash the supervisors exist for is a Tor that ends with no stop, no
//! control-connection close and no handle. The live tests deliver it the way
//! a platform's own tools would. They name the Tor by its command line, which
//! carries the test's unique data directory, and kill that process only:
//! the program is `tor` (on Windows, `tor.exe`), and the command line
//! contains the directory as text. On Unix that is `pkill -9 -f`. `pkill`
//! compiles an extended regular expression, so the directory is escaped and
//! the program is anchored. On Windows a CIM query uses `String.Contains`,
//! and `Stop-Process -Force` is `TerminateProcess`. The child's handle is
//! not used: a kill through it would be the supervisor's own act, not a
//! crash.
//!
//! Both tools report "nothing was killed" as exit status [`NOTHING_MATCHED`].
//! Any other failure is a broken pattern, a broken script or a tool error,
//! and panics: a live test must not read that as "the Tor was not there".
//!
//! Test-only: compiled under `cfg(test)` or the `unpinned-tor-for-tests`
//! feature, which only dev-dependency edges enable
//! (`scripts/ci/check_test_only_features.py`).

use std::ffi::OsStr;
use std::path::Path;
use std::process::{Command, ExitStatus};

#[cfg(unix)]
use shekyl_spawn::inherit;
use shekyl_spawn::spawn_lock;

/// `pkill`'s exit status when nothing was killed.
#[cfg(unix)]
const NOTHING_MATCHED: i32 = 1;

/// The signal `pkill` sends: `SIGKILL`, which a process cannot catch, as a
/// crash leaves no chance to.
#[cfg(unix)]
const KILL_SIGNAL: i32 = 9;

/// The Windows script's exit status when nothing was killed. PowerShell
/// exits 1 on its own when a `-Command` script fails to parse or ends on an
/// error, so "nothing" is a status PowerShell never gives by itself, and a
/// broken script panics instead of reading as "nothing was killed".
#[cfg(windows)]
const NOTHING_MATCHED: i32 = 3;

/// Extended-regex metacharacters. `pkill -f` compiles `REG_EXTENDED` on
/// Linux and on macOS. A data directory is text, so each of these is escaped.
#[cfg(unix)]
const REGEX_METACHARACTERS: &str = r"\.^$*+?()[]{}|";

/// Exit status `TerminateProcess` receives from .NET `Process.Kill`, which
/// is what `Stop-Process -Force` calls. `ExitStatus::code` returns that
/// `DWORD` as `i32`.
#[cfg(windows)]
const TERMINATED_BY_FORCE: i32 = -1;

/// Kill every Tor whose command line contains `needle`, from outside.
/// `true` when at least one was found and killed.
///
/// # Panics
///
/// When `needle` is not UTF-8, the platform's tool does not start, or the
/// tool fails for a reason other than [`NOTHING_MATCHED`].
#[must_use]
pub fn kill_tor_named_by(needle: &Path) -> bool {
    let needle = needle.to_str().expect("a UTF-8 path names the Tor");
    let status =
        spawn_lock::status(&mut kill_command(needle)).expect("the platform's kill tool starts");
    killed(status)
}

/// What a reap reports for a process killed by [`kill_tor_named_by`].
///
/// A Unix signal has no exit code. Windows `Stop-Process -Force` records
/// the `TerminateProcess` status, `-1`.
#[must_use]
#[cfg(unix)]
pub const fn reaped_exit_code() -> Option<i32> {
    None
}

/// What a reap reports for a process killed by [`kill_tor_named_by`].
///
/// A Unix signal has no exit code. Windows `Stop-Process -Force` records
/// [`TERMINATED_BY_FORCE`].
#[must_use]
#[cfg(windows)]
pub const fn reaped_exit_code() -> Option<i32> {
    Some(TERMINATED_BY_FORCE)
}

/// `true` when the tool killed a process. A tool that failed outright panics,
/// so "nothing matched" cannot hide a broken pattern.
fn killed(status: ExitStatus) -> bool {
    if status.success() {
        return true;
    }
    assert_eq!(
        status.code(),
        Some(NOTHING_MATCHED),
        "the kill tool failed ({status}), rather than reporting that nothing was killed"
    );
    false
}

/// A command whose child inherits standard input, output and error only.
/// The close-on-exec marks happen in the child (`DAEMON_CONFIG_CUTOVER.md`
/// §2.10).
#[cfg(unix)]
#[allow(unsafe_code)]
fn child_command(program: impl AsRef<OsStr>) -> Command {
    use std::os::unix::process::CommandExt;
    let mut command = Command::new(program);
    let stdio_only = inherit::StdioOnly::prepare();
    // SAFETY: the closure runs in the child between `fork` and `exec`, and
    // [`inherit::StdioOnly::apply`] is async-signal-safe.
    unsafe {
        command.pre_exec(move || stdio_only.apply());
    }
    command
}

/// A command whose child inherits standard input, output and error only. On
/// Windows a child inherits only the handles this process has marked
/// inheritable, and the spawn lock covers the one it marks for Tor, so the
/// command needs nothing more.
#[cfg(windows)]
fn child_command(program: impl AsRef<OsStr>) -> Command {
    Command::new(program)
}

/// `pkill -9 -f` with [`tor_pattern`]. `pkill` does not match itself.
#[cfg(unix)]
fn kill_command(needle: &str) -> Command {
    let mut command = child_command("pkill");
    command
        .arg(format!("-{KILL_SIGNAL}"))
        .arg("-f")
        .arg(tor_pattern(needle));
    command
}

/// The extended regular expression `pkill -f` reads.
///
/// The same predicate Windows applies with `Name = 'tor.exe'` and
/// `String.Contains`: the program is a file named `tor`, and the command
/// line contains `needle` as text. The managed launch runs Tor by its
/// absolute path (`launch.rs`), so the command line starts with `…/tor `
/// and the data directory is a later argument. The program's path may not
/// contain a space: a later argument ending in `/tor` would otherwise stand
/// in for the program. A Tor at such a path is not found, and the caller's
/// "Tor was killed" check fails.
#[cfg(unix)]
fn tor_pattern(needle: &str) -> String {
    let mut literal = String::with_capacity(needle.len() * 2);
    for c in needle.chars() {
        if REGEX_METACHARACTERS.contains(c) {
            literal.push('\\');
        }
        literal.push(c);
    }
    format!("^([^ ]*/)?tor .*{literal}")
}

/// Every `tor.exe` whose command line contains the needle, stopped with
/// `-Force`. `Contains` matches the text literally: `-like` would read `[`
/// and `]` in a path as a pattern. The needle travels in the environment, so
/// no quoting of the path reaches the script. Exit [`NOTHING_MATCHED`] when
/// none was found. Every error is terminating (`Stop`), and the query and
/// the stops are inside the `try`, so a failed query or a failed stop exits
/// 2: the caller panics instead of reporting that nothing was killed.
#[cfg(windows)]
fn kill_command(needle: &str) -> Command {
    const SCRIPT: &str = "$ErrorActionPreference = 'Stop'; \
        try { \
            $needle = $env:SHEKYL_KILL_TOR_NAMED_BY; \
            $found = @(Get-CimInstance Win32_Process -Filter \"Name = 'tor.exe'\" | \
                Where-Object { $_.CommandLine -and $_.CommandLine.Contains($needle) }); \
            if ($found.Count -eq 0) { exit 3 }; \
            $found | ForEach-Object { Stop-Process -Id $_.ProcessId -Force } \
        } catch { exit 2 }; \
        exit 0";
    let mut command = child_command("powershell");
    command
        .args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
        .env("SHEKYL_KILL_TOR_NAMED_BY", needle);
    command
}

#[cfg(test)]
mod tests {
    use std::process::{Child, Stdio};
    use std::time::{Duration, Instant};

    use super::*;

    /// How long a process the kill tool should have left alone is watched
    /// after the tool returned: one still running at the end of it survived.
    /// Only a survivor is read over this window. A kill is read by waiting
    /// for the exit ([`StandIn::end`]): under load a signalled process can
    /// take longer than any window to be reaped (`the_needle_is_text_not_a_pattern`
    /// read a killed carrier as running at 500 ms on a loaded FreeBSD host,
    /// 2027-01-01).
    const KILL_VISIBLE: Duration = Duration::from_millis(500);
    /// How often a stand-in is polled while [`KILL_VISIBLE`] runs.
    const KILL_POLL: Duration = Duration::from_millis(50);
    /// How many times a copied program is started again while another
    /// process still holds it for writing (`ETXTBSY`).
    const COPY_BUSY_TRIES: u32 = 50;
    /// Pause between those starts.
    const COPY_BUSY_PAUSE: Duration = Duration::from_millis(20);

    /// A needle no process carries finds nothing, and says so.
    ///
    /// The name contains `.` and an unclosed `[`, both extended-regex
    /// metacharacters. Unescaped, `pkill -f` rejects the pattern and the
    /// helper panics, so a helper that hands the path to `pkill` raw cannot
    /// pass. Red edit: return `true` whatever the tool reports, and every
    /// live test's "the managed tor was killed" check passes with nothing
    /// killed.
    #[test]
    fn a_needle_no_tor_carries_kills_nothing() {
        let unused = tempfile::tempdir().unwrap();
        let needle = unused.path().join("no.tor[was-ever-started-here");
        assert!(!kill_tor_named_by(&needle));
    }

    /// A process that is not Tor, kept alive until it is dropped. Its
    /// standard input is the pipe [`Child`] holds; dropping the child closes
    /// it, and the stand-in's read ends.
    struct StandIn {
        child: Child,
    }

    /// How a stand-in stands once the kill tool has returned.
    #[derive(Debug, PartialEq, Eq)]
    enum Fate {
        /// Still running at the end of [`KILL_VISIBLE`].
        Running,
        /// Ended with the kill tool's own mark: `SIGKILL` on Unix,
        /// [`TERMINATED_BY_FORCE`] on Windows.
        Killed,
        /// Ended by itself, which a stand-in whose pipe is still open does
        /// not do. Nothing can be read from it about the kill, so a test
        /// that meets this fails rather than reading it as either answer.
        EndedOnItsOwn(ExitStatus),
    }

    /// Whether `status` carries the kill tool's mark.
    #[cfg(unix)]
    fn by_the_kill(status: ExitStatus) -> bool {
        use std::os::unix::process::ExitStatusExt;
        status.signal() == Some(KILL_SIGNAL)
    }

    /// Whether `status` carries the kill tool's mark.
    #[cfg(windows)]
    fn by_the_kill(status: ExitStatus) -> bool {
        status.code() == Some(TERMINATED_BY_FORCE)
    }

    impl Drop for StandIn {
        fn drop(&mut self) {
            // The stand-in may already have exited. That error is the end
            // of the test, not a failure of it.
            drop(self.child.kill());
            drop(self.child.wait());
        }
    }

    impl StandIn {
        /// Its [`Fate`], read over [`KILL_VISIBLE`] after the kill tool
        /// returned, for a stand-in the tool should have left alone.
        fn fate(mut self) -> Fate {
            let deadline = Instant::now() + KILL_VISIBLE;
            while Instant::now() < deadline {
                if let Some(status) = self.child.try_wait().expect("the stand-in's state") {
                    return if by_the_kill(status) {
                        Fate::Killed
                    } else {
                        Fate::EndedOnItsOwn(status)
                    };
                }
                std::thread::sleep(KILL_POLL);
            }
            Fate::Running
        }

        /// Its [`Fate`] once it has ended, for a stand-in the kill tool
        /// reported killing. It cannot end by itself while the test holds its
        /// pipe, so the wait ends when the kill lands, however loaded the
        /// host. A kill that missed it leaves the wait running until the test
        /// runner ends the test, which then fails by name.
        fn end(mut self) -> Fate {
            let status = self.child.wait().expect("the stand-in's end");
            if by_the_kill(status) {
                Fate::Killed
            } else {
                Fate::EndedOnItsOwn(status)
            }
        }
    }

    /// A process started as `program` with `marker` on its command line. It
    /// reads a line from its standard input, a pipe this test holds and
    /// never writes, so it runs until the test closes the pipe or kills it.
    /// It cannot end by itself while the test runs, however long the kill
    /// tool takes. It is one process: the read is the shell's own builtin, so
    /// no child of it outlives a kill or holds the test's output open.
    ///
    /// Unix: `program -c 'read -r line; :' marker`. Windows:
    /// `program /c "set /p line= & rem marker"`, `cmd.exe`.
    fn stand_in(program: &Path, marker: &Path) -> StandIn {
        let mut command = child_command(program);
        #[cfg(unix)]
        command.arg("-c").arg("read -r line; :").arg(marker);
        #[cfg(windows)]
        {
            let marker = marker.to_str().expect("a UTF-8 path names the stand-in");
            command.args(["/c", &format!("set /p line= & rem {marker}")]);
        }
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        StandIn {
            child: spawn_stand_in(&mut command),
        }
    }

    /// Start `command`, again while the program is busy.
    ///
    /// A copied binary can be open for write for a moment: another test's
    /// child still holds the copy, or `codesign` has just written it. Unix
    /// refuses `exec` with `ETXTBSY` until that descriptor closes.
    fn spawn_stand_in(command: &mut Command) -> Child {
        for _ in 0..COPY_BUSY_TRIES {
            match spawn_lock::spawn(command) {
                Err(error) if error.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                    std::thread::sleep(COPY_BUSY_PAUSE);
                }
                started => return started.expect("the stand-in starts"),
            }
        }
        panic!(
            "the copied program stayed busy for {} ms",
            u128::from(COPY_BUSY_TRIES) * COPY_BUSY_PAUSE.as_millis()
        );
    }

    /// macOS kills a copied system binary at exec (status 137). An ad-hoc
    /// signature makes the copy a program of its own.
    #[cfg(target_os = "macos")]
    fn sign_ad_hoc(program: &Path) {
        let mut command = child_command("codesign");
        command
            .args(["-f", "-s", "-"])
            .arg(program)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        assert!(
            spawn_lock::status(&mut command)
                .expect("codesign starts")
                .success(),
            "the copy is signed ad hoc"
        );
    }

    /// A shell that runs as itself: `/bin/zsh` on macOS, whose `/bin/sh`
    /// starts another shell in its place; `/bin/sh` on the other Unixes;
    /// `cmd.exe` on Windows.
    fn shell() -> std::path::PathBuf {
        #[cfg(target_os = "macos")]
        let shell = std::path::PathBuf::from("/bin/zsh");
        #[cfg(all(unix, not(target_os = "macos")))]
        let shell = std::path::PathBuf::from("/bin/sh");
        #[cfg(windows)]
        let shell =
            std::path::PathBuf::from(std::env::var_os("ComSpec").expect("ComSpec names cmd.exe"));
        shell
    }

    /// A process that is not Tor survives, though its command line carries
    /// the needle. Red edit: drop the program from the match (Unix: match
    /// the needle anywhere; Windows: drop `Name = 'tor.exe'`), and the shell
    /// is killed.
    #[test]
    fn a_process_that_is_not_tor_survives() {
        let dir = tempfile::tempdir().unwrap();
        let needle = dir.path().join("data");
        let bystander = stand_in(&shell(), &needle);
        assert!(!kill_tor_named_by(&needle), "nothing named tor carries it");
        assert_eq!(bystander.fate(), Fate::Running, "the shell was not killed");
    }

    /// The needle is text, not a pattern. A Tor whose command line differs
    /// from it only where the needle has a `.` survives, and a Tor carrying
    /// the needle itself is killed. The Tor is a copy of the system shell
    /// named `tor`, signed ad hoc on macOS. Red edit: pass the needle to
    /// `pkill` unescaped, and the first Tor is killed.
    #[test]
    fn the_needle_is_text_not_a_pattern() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let tor = dir.path().join("tor");
        #[cfg(windows)]
        let tor = dir.path().join("tor.exe");
        std::fs::copy(shell(), &tor).expect("a copy of the shell named tor");
        #[cfg(target_os = "macos")]
        sign_ad_hoc(&tor);
        let needle = dir.path().join("data.dir");
        let near_miss = stand_in(&tor, &dir.path().join("dataXdir"));
        assert!(
            !kill_tor_named_by(&needle),
            "no tor carries the needle as text"
        );
        assert_eq!(
            near_miss.fate(),
            Fate::Running,
            "the near miss was not killed"
        );
        let carrier = stand_in(&tor, &needle);
        assert!(
            kill_tor_named_by(&needle),
            "the tor carrying the needle is found"
        );
        assert_eq!(carrier.end(), Fate::Killed, "and killed");
    }
}
