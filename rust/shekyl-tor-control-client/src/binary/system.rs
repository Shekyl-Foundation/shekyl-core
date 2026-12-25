// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The check that stands in for the pin on a target whose operating system
//! packages tor (`TOR_BUNDLE_DISTRIBUTION.md` TB-14).
//!
//! FreeBSD has no Expert Bundle, so there is no digest to compare. Its tor
//! comes from the operating system's packages (`pkg install tor`) and its
//! OpenSSL from the base system, both kept current by FreeBSD's security
//! process. What the check holds instead of the pin:
//!
//! 1. **Who can change it.** The canonical file, and every directory above
//!    it, is owned by the system (root), writable by no group and no other
//!    user, and carries no access-list entry beyond its mode (an entry could
//!    let another account write what the mode keeps closed). A package
//!    install gives exactly that; a tor an ordinary account could replace
//!    does not pass. No library path is set: the loader takes
//!    tor's libraries from the root-written hints.
//! 2. **What it is.** `tor --version` names a release at or above the
//!    row's floor, and `tor --list-modules` reports `pow: yes`. Both options
//!    are answered before tor reads any configuration file, so the check runs
//!    nothing a torrc could add. The floor is derived from the launch's
//!    options and the control client's commands, never from the pinned
//!    version, so a re-pin elsewhere cannot lock this target out.
//! 3. **That it stayed what was checked.** The witness carries the version
//!    text tor printed. The launch compares it with the running tor's own
//!    `GETINFO version` and refuses a difference. That guards against a
//!    `pkg upgrade tor` between the check and the exec. It does not guard
//!    against root replacing the file with one that reports the same
//!    version: what root installs is trusted, as the package is.
//!
//! The supervisor runs this before every launch, each respawn included,
//! as it runs the pin.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::TorBinaryError;

/// A tor release number as tor prints it: four numbers, `0.4.9.18`. A status
/// tag (`-alpha`, `-rc`, `-dev`) and a build note (`(git-…)`) are part of
/// the text the launch compares, not of the number the floor compares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TorVersion {
    /// The first number.
    pub major: u16,
    /// The second number.
    pub minor: u16,
    /// The third number.
    pub micro: u16,
    /// The fourth number.
    pub patch: u16,
}

impl TorVersion {
    /// The release number at the start of tor's version text, or `None`
    /// when the text does not start with one.
    ///
    /// The text is tor's: `0.4.9.18`, `0.4.9.2-alpha`, or either followed by
    /// a space and a build note. Exactly four dot-separated numbers, each
    /// one to five ASCII digits that fit a `u16`; anything else is refused,
    /// never guessed.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let release = text.split(' ').next()?;
        let number = release
            .split_once('-')
            .map_or(release, |(number, _tag)| number);
        let mut parts = number.split('.');
        let mut next = || -> Option<u16> {
            let part = parts.next()?;
            if part.is_empty()
                || part.len() > MAX_PART_DIGITS
                || !part.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            part.parse().ok()
        };
        let version = Self {
            major: next()?,
            minor: next()?,
            micro: next()?,
            patch: next()?,
        };
        parts.next().is_none().then_some(version)
    }
}

impl std::fmt::Display for TorVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}.{}.{}.{}",
            self.major, self.minor, self.micro, self.patch
        )
    }
}

/// A `u16` has at most five decimal digits. A longer run is refused before
/// it is parsed.
const MAX_PART_DIGITS: usize = 5;

/// A target whose operating system packages tor (TB-14), compiled from its
/// row in `config/tor_pins.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemTor<'a> {
    /// The path the operating system's package installs tor at. Discovery
    /// looks here and nowhere else; `tor-file` may name another path, held
    /// to the same check.
    pub path: &'a str,
    /// The oldest release whose options and control commands are all the
    /// launch's and the control client's.
    pub floor: TorVersion,
    /// The command that installs tor, named when none is found.
    pub install: &'a str,
    /// The command that upgrades it, named when it is below the floor,
    /// lacks a module, or the consensus does not recommend it.
    pub upgrade: &'a str,
}

/// A system tor that passed [`SystemTor`]'s check: the operating system's
/// own, at or above the floor, with the proof-of-work module. Like
/// [`super::VerifiedTorBinary`] for the pin, holding one is the proof: the
/// fields are private and [`super::discover_and_verify`] /
/// [`super::discover_and_verify_at`] are the production mints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSystemTor {
    /// The canonical path that was checked, the one the launch executes.
    path: PathBuf,
    /// The version text tor printed (`0.4.9.18`, with any tag and build
    /// note), which the running tor's `GETINFO version` must equal.
    version: String,
}

impl VerifiedSystemTor {
    /// The checked, canonical path: the spawn site's.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.path
    }

    /// The version text the checked file printed.
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// **Test-only bypass** of the check, for this crate's tests of what a
    /// system tor's launch carries. Only `cfg(test)`, not the
    /// `unpinned-tor-for-tests` feature: no other crate needs to forge one,
    /// so no feature build holds it. The launch still compares `version`
    /// with the running tor's.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn unchecked_for_test(path: PathBuf, version: String) -> Self {
        let path = std::fs::canonicalize(&path).unwrap_or(path);
        Self { path, version }
    }
}

/// Why tor could not be asked what it is. Carries no output: a failure is
/// described by its kind, and the file's path is on the error that holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AskFailure {
    /// The file could not be started.
    Spawn(std::io::ErrorKind),
    /// It had not exited when [`ASK_BOUND`] ran out, and was killed.
    Unfinished,
    /// It exited with a failure status.
    Failed,
    /// It printed more than [`ASK_OUTPUT_LIMIT`] bytes.
    TooLong,
    /// What it printed is not the answer tor gives: not UTF-8, or not the
    /// line the option produces.
    Unreadable,
}

impl std::fmt::Display for AskFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Spawn(kind) => write!(f, "it could not be started ({kind})"),
            Self::Unfinished => write!(
                f,
                "it had not answered after {} s and was stopped",
                ASK_BOUND.as_secs()
            ),
            Self::Failed => write!(f, "it exited with a failure"),
            Self::TooLong => write!(f, "it printed more than tor's answer"),
            Self::Unreadable => write!(f, "its answer is not tor's"),
        }
    }
}

/// How long `tor --version` or `tor --list-modules` may take before the
/// check gives up and stops it. Tor answers both from its command line,
/// before it reads a configuration file or starts its event loop, and exits:
/// milliseconds on any machine Shekyl supports. The bound is a failure
/// detector for a file that does not behave as tor does, not a wait for tor.
pub const ASK_BOUND: Duration = Duration::from_secs(5);

/// How often the check looks for the asked process's exit.
const ASK_POLL: Duration = Duration::from_millis(10);

/// The most a version or module answer may print. `--version` prints three
/// lines (about 300 bytes with every library named) and `--list-modules`
/// four short ones; a file that prints more is not answering as tor does.
pub const ASK_OUTPUT_LIMIT: usize = 4096;

/// The prefix of the first line `tor --version` prints. The release follows,
/// then a full stop.
const VERSION_LINE_PREFIX: &str = "Tor version ";

/// The line `tor --list-modules` prints when tor was built with the
/// proof-of-work module.
const POW_MODULE_LINE: &str = "pow: yes";

/// Run `path` with the one option `arg` and return what it printed, with
/// the launch's cleared environment and nothing on stdin or stderr. A file
/// still running after `bound` ([`ASK_BOUND`] outside tests) is killed.
///
/// `OPENSSL_CONF` names `/dev/null`, so OpenSSL loads no configuration
/// while tor prints its library versions: the same effect as the launch's
/// blank file, without a data directory to put one in.
fn ask(path: &Path, arg: &str, bound: Duration) -> Result<String, AskFailure> {
    let mut cmd = Command::new(path);
    cmd.arg(arg)
        .env_clear()
        .env("OPENSSL_CONF", "/dev/null")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // The child keeps standard input, output and error and nothing else, and
    // starts under the process's one spawn lock, so it cannot inherit the end
    // of a pair another launch is handing its own child.
    shekyl_spawn::inherit::stdio_only(&mut cmd);
    let mut child =
        shekyl_spawn::spawn_lock::spawn(&mut cmd).map_err(|e| AskFailure::Spawn(e.kind()))?;
    // Exit first, then read: the answer is far smaller than a pipe's
    // buffer, so a tor that answers has exited before its output is read,
    // and a file that does not exit is stopped at the bound rather than
    // read without end.
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() < bound => std::thread::sleep(ASK_POLL),
            Ok(None) | Err(_) => {
                // A kill fails only for a child that has already exited;
                // the wait reaps it either way.
                child.kill().ok();
                child.wait().ok();
                return Err(AskFailure::Unfinished);
            }
        }
    };
    let mut output = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        // One byte over the limit tells "at the limit" from "over it".
        let limit = u64::try_from(ASK_OUTPUT_LIMIT)
            .map_err(|_| AskFailure::TooLong)?
            .saturating_add(1);
        stdout
            .take(limit)
            .read_to_end(&mut output)
            .map_err(|_| AskFailure::Unreadable)?;
    }
    if output.len() > ASK_OUTPUT_LIMIT {
        return Err(AskFailure::TooLong);
    }
    if !status.success() {
        return Err(AskFailure::Failed);
    }
    String::from_utf8(output).map_err(|_| AskFailure::Unreadable)
}

/// The version text in `tor --version`'s answer: the line that starts
/// `Tor version `, without that prefix and the closing full stop. Tor runs
/// `--version` hushed, so only a warning could print before it, and no
/// warning starts with the prefix.
fn version_text(answer: &str) -> Option<&str> {
    answer
        .lines()
        .find_map(|line| line.strip_prefix(VERSION_LINE_PREFIX))?
        .strip_suffix('.')
}

/// Whether `tor --list-modules`'s answer reports the proof-of-work module.
fn has_pow_module(answer: &str) -> bool {
    answer.lines().any(|line| line == POW_MODULE_LINE)
}

/// Write permission for the group and for others.
#[cfg(unix)]
const GROUP_OR_OTHER_WRITE: u32 = 0o022;

/// Judge one component of the walk: owned by `owner`, and writable by no
/// group and no other user.
#[cfg(unix)]
fn judge(path: &Path, uid: u32, mode: u32, owner: u32) -> Result<(), TorBinaryError> {
    if uid != owner {
        return Err(TorBinaryError::NotSystemOwned {
            path: path.to_path_buf(),
            owner: uid,
        });
    }
    if mode & GROUP_OR_OTHER_WRITE != 0 {
        return Err(TorBinaryError::WritableByOthers(path.to_path_buf()));
    }
    Ok(())
}

/// Check that `path` and every directory above it, to the root, are owned
/// by `owner`, writable by no group and no other user, and carry no
/// access-list entry beyond their mode.
///
/// `path` is canonical, so no component is a symlink: a symlinked install
/// was resolved before this walk, and the walk checks where it points,
/// which is what the launch executes.
#[cfg(unix)]
fn owned_by(path: &Path, owner: u32) -> Result<(), TorBinaryError> {
    use std::os::unix::fs::MetadataExt;

    for component in path.ancestors() {
        let io = |e: std::io::Error| TorBinaryError::Io {
            path: component.to_path_buf(),
            kind: e.kind(),
        };
        let meta = std::fs::symlink_metadata(component).map_err(io)?;
        judge(component, meta.uid(), meta.mode(), owner)?;
        if extended_access_list(component).map_err(io)? {
            return Err(TorBinaryError::ExtendedAccessList(component.to_path_buf()));
        }
    }
    Ok(())
}

/// Whether a component's access list says more than its mode. The mode bits
/// [`judge`] reads are not the whole of who may write a file where the file
/// system keeps access lists: one entry can let another account write while
/// the mode passes (Rick, 2026-12-25). FreeBSD's are read.
#[cfg(target_os = "freebsd")]
fn extended_access_list(component: &Path) -> std::io::Result<bool> {
    shekyl_os_account::has_extended_access_list(component)
}

/// Only FreeBSD carries a system row (`build.rs` refuses one elsewhere),
/// because its access lists are the ones read; another Unix's walk runs
/// only in this crate's tests, on the mode alone. A Unix that gains a system
/// row gains its access-list read here first.
#[cfg(all(unix, not(target_os = "freebsd")))]
#[allow(
    clippy::unnecessary_wraps,
    reason = "the same signature as FreeBSD's read, which can fail"
)]
fn extended_access_list(_component: &Path) -> std::io::Result<bool> {
    Ok(false)
}

/// No target off Unix has a system row (`build.rs` refuses one), so no
/// file there can pass.
#[cfg(not(unix))]
fn owned_by(path: &Path, _owner: u32) -> Result<(), TorBinaryError> {
    Err(TorBinaryError::NotSystemOwned {
        path: path.to_path_buf(),
        owner: u32::MAX,
    })
}

/// The account that owns the operating system's files: root.
const SYSTEM_OWNER: u32 = 0;

/// The check itself: canonicalize, refuse anything but an executable regular
/// file, check that only the system can change it, then ask tor what it is.
pub(super) fn verify(
    path: &Path,
    system: &SystemTor<'_>,
) -> Result<VerifiedSystemTor, TorBinaryError> {
    let canonical = std::fs::canonicalize(path).map_err(|e| TorBinaryError::Io {
        path: path.to_path_buf(),
        kind: e.kind(),
    })?;
    let meta = std::fs::metadata(&canonical).map_err(|e| TorBinaryError::Io {
        path: canonical.clone(),
        kind: e.kind(),
    })?;
    if !meta.is_file() {
        return Err(TorBinaryError::NotAFile(canonical));
    }
    if !super::is_executable(&canonical) {
        return Err(TorBinaryError::NotExecutable(canonical));
    }
    owned_by(&canonical, SYSTEM_OWNER)?;
    identify(canonical, system, ASK_BOUND)
}

/// Ask the checked file what it is: its version, at or above the floor,
/// and its modules, with proof of work among them.
fn identify(
    canonical: PathBuf,
    system: &SystemTor<'_>,
    bound: Duration,
) -> Result<VerifiedSystemTor, TorBinaryError> {
    let unread = |path: &PathBuf, why| TorBinaryError::VersionUnread {
        path: path.clone(),
        why,
    };
    let answer = ask(&canonical, "--version", bound).map_err(|why| unread(&canonical, why))?;
    let Some((version, found)) =
        version_text(&answer).and_then(|text| Some((text, TorVersion::parse(text)?)))
    else {
        return Err(unread(&canonical, AskFailure::Unreadable));
    };
    if found < system.floor {
        return Err(TorBinaryError::BelowFloor {
            path: canonical,
            found,
            floor: system.floor,
            upgrade: system.upgrade.to_owned(),
        });
    }
    let version = version.to_owned();
    let modules =
        ask(&canonical, "--list-modules", bound).map_err(|why| unread(&canonical, why))?;
    if !has_pow_module(&modules) {
        return Err(TorBinaryError::NoProofOfWork {
            path: canonical,
            upgrade: system.upgrade.to_owned(),
        });
    }
    Ok(VerifiedSystemTor {
        path: canonical,
        version,
    })
}

#[cfg(test)]
#[path = "system_tests.rs"]
mod tests;
