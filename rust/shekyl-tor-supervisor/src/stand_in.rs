// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A stand-in `tor` for the tests of an instance's loop, in this crate and
//! in its hosts: launched through the unpinned witness
//! ([`crate::PinSource::unchecked`]), it plays a Tor that does not answer.
//! Test-only: a host reaches it through `unpinned-tor-for-tests`, which only
//! a dev-dependency edge enables (`scripts/ci/check_test_only_features.py`).
//!
//! A stand-in that says nothing keeps the launch's first control reply from
//! coming, so the launch stays in flight for its bound; one that answers the
//! launch and then nothing, and ignores the close of its control connection,
//! holds the reap for Tor's grace. Each stand-in records its process and its
//! data directory, so a test can see that neither outlives what ended it.

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use shekyl_tor_control_client::binary::VerifiedTorBinary;

/// Set only in a stand-in: the role this test binary plays as `tor`.
const STAND_IN_ROLE: &str = "SHEKYL_TOR_STAND_IN_ROLE";

/// Set only in a stand-in: the inherited control connection's descriptor.
const STAND_IN_FD: &str = "SHEKYL_TOR_STAND_IN_FD";

/// How long a frozen stand-in lives on after its control connection
/// closes: longer than Tor's grace, so the reap has to kill it.
const FROZEN_LIVES: Duration = Duration::from_secs(45);

/// What a stand-in `tor` does on its control connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    /// Says nothing, and exits when the connection closes, as Tor does when
    /// it loses its owning controller.
    Quiet,
    /// Answers its first two control commands (the launch's `GETINFO
    /// version`, then the next) and then nothing, and ignores the close of
    /// its control connection: it lives on for [`FROZEN_LIVES`], until it is
    /// killed. The reap waits Tor's grace for an exit that never comes.
    Frozen,
    /// Answers every command, and plays another fetch of the same onion
    /// around each `HSFETCH` ([`fetching_tor`]). Exits when the connection
    /// closes.
    Fetching,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Self::Quiet => "quiet",
            Self::Frozen => "frozen",
            Self::Fetching => "fetching",
        }
    }
}

/// A stand-in `tor` at `dir/tor`: a POSIX shell script that records its
/// launch, finds the inherited control connection, and `exec`s this test
/// binary (so the recorded process is the stand-in itself) to re-run `test`
/// (its full path, from `module_path!`) in `role`. The test calls
/// [`stand_in_if_requested`] first. Rust, not the shell, reads and writes
/// the connection: dash takes only one-digit descriptor numbers in a
/// redirection, and bash, whose `read -u` takes more, is neither at
/// `/bin/bash` on FreeBSD nor installed everywhere.
fn stand_in(dir: &Path, role: Role, test: &str) -> VerifiedTorBinary {
    let exe = std::env::current_exe().expect("the test binary");
    let exe = sh_quoted(exe.to_str().expect("a UTF-8 test binary path"));
    let name = sh_quoted(
        test.split_once("::")
            .expect("module path has a crate segment")
            .1,
    );
    let script = format!(
        "#!/bin/sh\n{RECORD}{OWNING_FD}export {STAND_IN_ROLE}={}\nexport {STAND_IN_FD}=\"$fd\"\n\
         exec {exe} {name} --exact --nocapture --test-threads=1\n",
        role.name()
    );
    let path = dir.join("tor");
    let mut file = std::fs::File::create(&path).expect("the stand-in");
    file.write_all(script.as_bytes())
        .expect("the stand-in's text");
    drop(file);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
        .expect("the stand-in runs");
    VerifiedTorBinary::unchecked_for_test(path)
}

/// `text` as one POSIX shell word: single-quoted, each `'` closing the quote,
/// escaped, and reopening it, so any path a checkout can have is carried.
fn sh_quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// The stand-in's role, in a re-run of the test that calls it; returns in
/// the test itself. It takes the control connection by its inherited number,
/// which only `unsafe` can (rule 45: allowed on this item alone).
#[allow(unsafe_code)]
pub fn stand_in_if_requested() {
    use std::io::{BufRead, BufReader};
    use std::os::fd::FromRawFd;

    let Some(role) = std::env::var_os(STAND_IN_ROLE) else {
        return;
    };
    let fd = std::env::var_os(STAND_IN_FD)
        .and_then(|n| {
            n.to_str()
                .and_then(|n| n.parse::<std::os::fd::RawFd>().ok())
        })
        .expect("the control connection's descriptor");
    // SAFETY: `fd` is the control connection this process inherited, and
    // nothing else in it owns that descriptor.
    let connection = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut answers = connection.try_clone().expect("the connection's write half");
    let lines = BufReader::new(connection).split(b'\n');
    if role == Role::Quiet.name() {
        for line in lines {
            if line.is_err() {
                break;
            }
        }
        std::process::exit(0);
    }
    if role == Role::Fetching.name() {
        fetching(lines, answers);
        std::process::exit(0);
    }
    assert_eq!(role, Role::Frozen.name(), "a stand-in role");
    let mut answered = 0;
    for line in lines {
        let Ok(line) = line else {
            break;
        };
        if answered < 2 {
            answered += 1;
            let reply: &[u8] = if line.starts_with(b"GETINFO version") {
                b"250-version=0.4.9.14\r\n250 OK\r\n"
            } else {
                b"250 OK\r\n"
            };
            if answers.write_all(reply).is_err() {
                break;
            }
        }
    }
    std::thread::sleep(FROZEN_LIVES);
    std::process::exit(0);
}

/// The directory another fetch of the onion asked ([`Role::Fetching`]).
const OTHER_HSDIR: &str = "$9E67E885D46AE284534EBA3B71A2DFE13A0E4783~other";

/// The directory the host's fetch asks ([`Role::Fetching`]).
const FETCH_HSDIR: &str = "$5A2C3F8E1B7D4A6C9E0F2B4D6A8C1E3F5B7D9A0C~asked";

/// The descriptor both fetches name ([`Role::Fetching`]).
const FETCHED_KEY: &str = "GOkbpjFN0/2R6w08BkOWd3Zj62ZDCvu7bVmkseOLvcY";

/// [`Role::Fetching`] on its control connection. Each `HSFETCH <onion>` is
/// preceded by another fetch of that onion, launched and failed (a
/// `REQUESTED` and a `FAILED` from [`OTHER_HSDIR`], before the `250`). The
/// first `HSFETCH` is then launched, to [`FETCH_HSDIR`], the other fetch's
/// `FAILED` arriving once more after that launch; the fetch is received
/// after the fence's reply. Every later `HSFETCH` launches nothing, as Tor
/// does when it has asked every directory in the last 15 minutes.
fn fetching(lines: impl Iterator<Item = std::io::Result<Vec<u8>>>, mut answers: std::fs::File) {
    let mut fetches = 0_u32;
    // The onion whose fetch is received after the fence's reply.
    let mut receiving: Option<String> = None;
    for line in lines {
        let Ok(line) = line else {
            break;
        };
        let line = String::from_utf8_lossy(&line);
        let line = line.trim_end();
        let mut reply = String::new();
        if let Some(onion) = line.strip_prefix("HSFETCH ") {
            fetches += 1;
            let other = format!("{onion} NO_AUTH {OTHER_HSDIR} {FETCHED_KEY}");
            reply.push_str(&format!(
                "650 HS_DESC REQUESTED {other} HSDIR_INDEX=00\r\n\
                 650 HS_DESC FAILED {other} REASON=NOT_FOUND\r\n250 OK\r\n"
            ));
            if fetches == 1 {
                reply.push_str(&format!(
                    "650 HS_DESC REQUESTED {onion} NO_AUTH {FETCH_HSDIR} {FETCHED_KEY} \
                     HSDIR_INDEX=01\r\n650 HS_DESC FAILED {other} REASON=NOT_FOUND\r\n"
                ));
                receiving = Some(onion.to_owned());
            }
        } else if line.starts_with("GETINFO version") {
            reply.push_str("250-version=0.4.9.14\r\n250 OK\r\n");
            if let Some(onion) = receiving.take() {
                reply.push_str(&format!(
                    "650 HS_DESC RECEIVED {onion} NO_AUTH {FETCH_HSDIR} {FETCHED_KEY}\r\n"
                ));
            }
        } else {
            reply.push_str("250 OK\r\n");
        }
        if answers.write_all(reply.as_bytes()).is_err() {
            break;
        }
    }
}

/// The line each stand-in writes when it starts: its process id and the
/// data directory it was given (`--DataDirectory`, the first argument).
const RECORD: &str = r#"echo "$$ $2" >> "$(dirname "$0")/launches"
"#;

/// The shell that finds the inherited control connection's descriptor.
const OWNING_FD: &str = r#"fd=
while [ $# -gt 0 ]; do
  if [ "$1" = "--__OwningControllerFD" ]; then fd=$2; fi
  shift
done
"#;

/// A quiet stand-in ([`Role::Quiet`]) for `test`.
pub fn quiet_tor(dir: &Path, test: &str) -> VerifiedTorBinary {
    stand_in(dir, Role::Quiet, test)
}

/// A stand-in that plays another fetch around each `HSFETCH`
/// ([`Role::Fetching`]) for `test`.
pub fn fetching_tor(dir: &Path, test: &str) -> VerifiedTorBinary {
    stand_in(dir, Role::Fetching, test)
}

/// A frozen stand-in ([`Role::Frozen`]) for `test`.
pub fn frozen_tor(dir: &Path, test: &str) -> VerifiedTorBinary {
    stand_in(dir, Role::Frozen, test)
}

/// The stand-ins launched so far: each one's process and data directory.
pub fn launches(dir: &Path) -> Vec<(String, PathBuf)> {
    std::fs::read_to_string(dir.join("launches"))
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            let (pid, data) = line.split_once(' ')?;
            Some((pid.to_owned(), PathBuf::from(data)))
        })
        .collect()
}

/// Whether process `pid` still runs: signal 0, which checks and sends
/// nothing. No process is started for it: this process launches Tor, and a
/// start outside the spawn lock could inherit Tor's control connection.
/// `pid` is as [`launches`] recorded it.
#[must_use]
pub fn alive(pid: &str) -> bool {
    let pid = pid
        .parse::<i32>()
        .ok()
        .and_then(rustix::process::Pid::from_raw)
        .expect("a recorded process id");
    rustix::process::test_kill_process(pid).is_ok()
}

/// Each stand-in launched has exited and its data directory is gone.
pub fn nothing_outlives(dir: &Path, after: &str) {
    let launched = launches(dir);
    assert!(!launched.is_empty(), "{after}: no stand-in was launched");
    for (pid, data) in launched {
        assert!(!alive(&pid), "{after}: the stand-in {pid} still runs");
        assert!(
            !data.exists(),
            "{after}: its data directory {} is still there",
            data.display()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::sh_quoted;

    /// **A path with an apostrophe is carried to the stand-in whole** (Copilot,
    /// #1493): a checkout or build directory may hold one. Red edit: quote
    /// without escaping, and the word ends at the apostrophe.
    #[test]
    fn a_quoted_word_carries_an_apostrophe() {
        assert_eq!(sh_quoted("/srv/build"), "'/srv/build'");
        assert_eq!(sh_quoted("/srv/o'brien/t"), "'/srv/o'\\''brien/t'");
    }
}
