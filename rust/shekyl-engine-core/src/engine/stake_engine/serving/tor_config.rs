// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Where this wallet's Tor lives and which binary it runs: the two things
//! the wallet supplies to its persona's Tor instance
//! ([`shekyl_p_host::PersonaTor`]).
//!
//! # Three rulings, recorded here because this is where they are visible
//!
//! The organizing principle is that **every knob is a fingerprint** —
//! DQ-T0.7's argument about data-directory rotation (deviation from
//! defaults is itself a signature) generalizes to the whole surface. So the
//! default answer is derive-or-inherit, and exposure is justified only where
//! the operator holds information the wallet cannot.
//!
//! 1. **The directory is derived, never configured** —
//!    [`tor_data_dir_from`](shekyl_engine_file::paths::tor_data_dir_from)
//!    gives DQ-T0.7's three placement requirements by construction, and
//!    forecloses the cross-wallet guard linkage a shared directory would create.
//! 2. **The binary is discovery by default**, with one override, the serving
//!    host's `tor-file` option ([`TorFile`]) — the single item where the
//!    operator knows something the wallet cannot derive. It is an option of
//!    the process, never stored with a wallet: which Tor binary a machine has
//!    is the machine's. The pin's check runs either way, before each launch.
//! 3. **The supervisor's waits get no surface at all.** They are observable
//!    in retry timing, so an operator-tuned supervisor is a *distinguishable
//!    client*. The serving host fixes them, with the onion, the managed
//!    guards and everything else its instance starts with; nothing here can
//!    name them.
//!
//! # The non-item, stated so nobody adds it
//!
//! **There is no serve-or-not toggle.** A staker with holdings that does not
//! serve accrues misses and eventually slashes, so serving is not a preference —
//! *the bond is the decision*. A configuration surface is exactly where someone
//! would add an "enable serving" checkbox, and it must not exist.
//!
//! # Operator-facing residual: two staking wallets on one machine
//!
//! Each derives its own directory, its own guards and its own tor process,
//! which is correct for isolation — but they are then two personas active from
//! one IP simultaneously. That is §10.9's co-activation at the *machine* level,
//! and no per-wallet mechanism can observe it, let alone prevent it. It is not
//! forced against here. **The recommended posture is one staking wallet per
//! machine (or per VM);** operators who want to serve several `P`s should serve
//! them from separate machines. Written down so it is a stated recommendation
//! rather than a discovered surprise.

use std::path::PathBuf;
use std::sync::Arc;

use shekyl_p_host::{LineKind, LineLevel, PersonaLine, PersonaLines, PersonaTor, PinSource};
use shekyl_timing_engine::{Handle, MonotonicClock};

/// Why a staker could not be given a Tor configuration.
///
/// **Fail-closed, mirroring `wrap_and_start_pscan`.** A staker whose serving
/// path cannot be configured must not open, for the same reason a staker whose
/// P-scan state will not load must not open: holdings that are not served
/// accrue misses and end in a slash, and the operator cannot see it happening.
/// Opening with serving dark is opening into an accruing loss.
#[derive(Debug)]
pub enum TorConfigError {
    /// The derived `<P>.tor/` directory could not be created.
    DataDirUnusable {
        /// The path that could not be established.
        path: std::path::PathBuf,
        /// The underlying I/O failure.
        source: std::io::Error,
    },
    /// The directory exists but is group- or world-writable, so another user on
    /// this machine can tamper with the entry-guard state. DQ-T0.7 requires a
    /// wallet-controlled, non-world-writable placement; a directory that fails
    /// that is refused rather than tightened silently, because the wallet did
    /// not create it and does not know what else is relying on its mode.
    #[cfg(unix)]
    DataDirTooPermissive {
        /// The offending directory.
        path: std::path::PathBuf,
        /// Its current mode.
        mode: u32,
    },
}

impl std::fmt::Display for TorConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DataDirUnusable { path, source } => write!(
                f,
                "the wallet's Tor data directory {} could not be created: {source}",
                path.display()
            ),
            #[cfg(unix)]
            Self::DataDirTooPermissive { path, mode } => write!(
                f,
                "the wallet's Tor data directory {} is mode {mode:o}: it must not be \
                 group- or world-writable, because it holds this wallet's entry-guard \
                 identity",
                path.display()
            ),
        }
    }
}

impl std::error::Error for TorConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::DataDirUnusable { source, .. } => Some(source),
            #[cfg(unix)]
            Self::DataDirTooPermissive { .. } => None,
        }
    }
}

/// The serving host's `tor-file` option, resolved once when the host reads
/// its options: the Tor binary serving runs, or discovery when unset.
///
/// The value is a `path` (`INPUT_GRAMMAR.md` IG-6), so it is absolute: serving
/// starts its supervisor again on a cadence, and a relative path would name
/// whatever file sits at that spelling under the process's working directory
/// at each start, not the one the operator named. A relative path is refused
/// before it is looked for.
///
/// A path that names no file on this machine is refused at start with its
/// remedy, never replaced by discovery, as the daemon's `tor-file` is
/// (`INPUT_GRAMMAR.md` IG-Q41; Rick, 2026-11-21): the option is the
/// machine's, so a missing file is a typo or a removed install, and serving
/// a different binary than the one named would hide it. A path naming a file
/// is taken, and the hash gate still decides whether it runs.
#[derive(Clone, Debug)]
pub struct TorFile(Option<std::path::PathBuf>);

/// Why a `tor-file` was refused at start.
#[derive(Debug)]
pub enum TorFileRefused {
    /// The path is relative (IG-6: a `path` is absolute).
    NotAbsolute(std::path::PathBuf),
    /// The path names no file on this machine (IG-Q41).
    Missing(std::path::PathBuf),
}

impl std::fmt::Display for TorFileRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAbsolute(path) => write!(
                f,
                "tor-file {} is not an absolute path: give the Tor binary's full path",
                path.display()
            ),
            Self::Missing(path) => write!(
                f,
                "tor-file {} names no file on this machine: point it at the Tor binary \
                 here, or remove the option to use the bundled one",
                path.display()
            ),
        }
    }
}

impl std::error::Error for TorFileRefused {}

impl TorFile {
    /// Unset: discovery. The only constructor for an absent option, so a
    /// host names discovery on purpose.
    #[must_use]
    pub fn discover() -> Self {
        Self(None)
    }

    /// The option as given: `None` is discovery; an absolute path naming a
    /// file is that file.
    ///
    /// # Errors
    ///
    /// [`TorFileRefused::NotAbsolute`] for a relative path, before it is
    /// looked for; [`TorFileRefused::Missing`] when the path names no file on
    /// this machine.
    pub fn from_option(path: Option<std::path::PathBuf>) -> Result<Self, TorFileRefused> {
        match path {
            None => Ok(Self(None)),
            Some(path) if !path.is_absolute() => Err(TorFileRefused::NotAbsolute(path)),
            Some(path) if path.is_file() => Ok(Self(Some(path))),
            Some(path) => Err(TorFileRefused::Missing(path)),
        }
    }

    /// The source the persona's Tor instance discovers and pin-checks.
    fn source(&self) -> PinSource {
        PinSource::Discover(self.0.clone())
    }
}

/// Where this wallet's Tor lives and which binary it runs. Assembled when
/// serving is asked for, and made into the instance's start values when the
/// host starts.
pub(crate) struct TorPlace {
    root: PathBuf,
    pin: PinSource,
}

impl TorPlace {
    /// What the serving host starts its Tor instance with: this place, the
    /// serving task's timing engine, the serving store's free-space probe
    /// and the wallet's log.
    ///
    /// `wakes` counts the wakes the instance says: the serving task's tip
    /// watch reads it ([`super::tip_gate`]).
    pub(crate) fn into_tor(
        self,
        engine: Handle<MonotonicClock>,
        wakes: tokio::sync::watch::Sender<u64>,
    ) -> PersonaTor {
        PersonaTor {
            root: self.root,
            pin: self.pin,
            engine,
            free_space: super::disk::free_bytes_available,
            lines: Arc::new(LoggedLines { wakes }),
        }
    }
}

/// The wallet's log, for its Tor instance's lines. A line is a fixed
/// sentence and a level: nothing of the persona is in it (`WSS-20`).
///
/// One line is also a signal: the instance saying this machine slept
/// ([`LineKind::Resumed`]) is the wake the tip watch acts on. The wake is
/// read from that line and from nothing else: a moved onion reading is not
/// one.
struct LoggedLines {
    wakes: tokio::sync::watch::Sender<u64>,
}

impl PersonaLines for LoggedLines {
    fn line(&self, line: PersonaLine) {
        if line.kind == LineKind::Resumed {
            self.wakes
                .send_modify(|wakes| *wakes = wakes.wrapping_add(1));
        }
        let words = line.kind.words();
        match line.level {
            LineLevel::Debug => tracing::debug!("the staking service's Tor: {words}"),
            LineLevel::Info => tracing::info!("the staking service's Tor: {words}"),
            LineLevel::Warn => tracing::warn!("the staking service's Tor: {words}"),
        }
    }
}

/// Establish this wallet's Tor directory and name its binary.
///
/// # Errors
///
/// [`TorConfigError`] when the derived directory cannot be created, or exists
/// with group/world-write permission. Both are fail-closed at open.
pub(crate) fn tor_service_config(
    wallet_state_path: &std::path::Path,
    tor_file: &TorFile,
) -> Result<TorPlace, TorConfigError> {
    let root = shekyl_engine_file::paths::tor_data_dir_from(wallet_state_path);
    establish_data_dir(&root)?;
    Ok(TorPlace {
        root,
        pin: tor_file.source(),
    })
}

/// Create the derived directory **private**, or refuse a too-permissive
/// pre-existing one.
///
/// The two halves are deliberately different, and the distinction is ownership.
/// A directory this wallet creates is created at `0o700`: `create_dir_all`
/// honours the process umask, which on a typical box yields `0o775` — group
/// writable — so *not* setting the mode would leave every fresh wallet's
/// entry-guard state writable by the operator's group. A directory that was
/// already there is **refused rather than tightened**: the wallet did not create
/// it, and does not know what else is relying on its mode.
fn establish_data_dir(path: &std::path::Path) -> Result<(), TorConfigError> {
    let pre_existing = path.is_dir();
    std::fs::create_dir_all(path).map_err(|source| TorConfigError::DataDirUnusable {
        path: path.to_path_buf(),
        source,
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if !pre_existing {
            // Ours, and freshly made: make it private rather than umask-shaped.
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).map_err(
                |source| TorConfigError::DataDirUnusable {
                    path: path.to_path_buf(),
                    source,
                },
            )?;
        }
        let mode = std::fs::metadata(path)
            .map_err(|source| TorConfigError::DataDirUnusable {
                path: path.to_path_buf(),
                source,
            })?
            .permissions()
            .mode();
        // Group- or world-writable means another account on this machine can
        // tamper with the entry-guard state. Read access is a separate (and
        // disclosed) at-rest residual — tor's state file is plaintext by
        // DQ-T0.7 — so this checks the write bits, which are the ones that let
        // someone else *change* the guard set.
        if mode & 0o022 != 0 {
            return Err(TorConfigError::DataDirTooPermissive {
                path: path.to_path_buf(),
                mode: mode & 0o777,
            });
        }
    }
    #[cfg(not(unix))]
    let _ = pre_existing;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **The instance saying the machine slept is the wake the tip watch
    /// acts on, and no other line is.** Red edit: drop the `Resumed` test
    /// from `LoggedLines::line` and the counter never moves, so a wake
    /// clears no tip and tells no operator.
    #[test]
    fn the_resumed_line_counts_a_wake_and_no_other_line_does() {
        let (wakes, counted) = tokio::sync::watch::channel(0);
        let lines = LoggedLines { wakes };
        lines.line(PersonaLine {
            kind: LineKind::TorStatement,
            level: LineLevel::Info,
        });
        lines.line(PersonaLine {
            kind: LineKind::ClockEvidence,
            level: LineLevel::Warn,
        });
        assert_eq!(*counted.borrow(), 0, "a line that is not a wake counted");
        lines.line(PersonaLine {
            kind: LineKind::Resumed,
            level: LineLevel::Info,
        });
        lines.line(PersonaLine {
            kind: LineKind::Resumed,
            level: LineLevel::Info,
        });
        assert_eq!(*counted.borrow(), 2, "each wake said is one wake counted");
    }

    #[test]
    fn the_data_dir_is_derived_from_the_wallet_path_and_created() {
        let tmp = tempfile::tempdir().expect("tmp");
        let wallet = tmp.path().join("alice.wallet");
        let cfg = tor_service_config(&wallet, &TorFile::discover()).expect("config");
        assert_eq!(cfg.root, tmp.path().join("alice.wallet.tor"));
        assert!(cfg.root.is_dir(), "the directory is established at open");
    }

    /// The linkage property, asserted rather than assumed: a shared directory
    /// would be a shared entry-guard set across two wallets.
    #[test]
    fn two_wallets_never_share_a_tor_directory() {
        let tmp = tempfile::tempdir().expect("tmp");
        let a =
            tor_service_config(&tmp.path().join("one.wallet"), &TorFile::discover()).expect("a");
        let b =
            tor_service_config(&tmp.path().join("two.wallet"), &TorFile::discover()).expect("b");
        assert_ne!(a.root, b.root);
    }

    #[test]
    fn an_unset_option_means_discovery() {
        assert!(matches!(
            TorFile::from_option(None).expect("unset").source(),
            PinSource::Discover(None)
        ));
    }

    #[test]
    fn an_option_naming_a_file_is_taken() {
        let tmp = tempfile::tempdir().expect("tmp");
        let bin = tmp.path().join("tor");
        std::fs::write(&bin, b"not really tor, but it is a file").expect("write");
        // The pin's check runs on this later; the option selects *which*
        // candidate is gated, never whether it is.
        match TorFile::from_option(Some(bin.clone()))
            .expect("a file")
            .source()
        {
            PinSource::Discover(Some(p)) => assert_eq!(p, bin),
            _ => panic!("expected the option to be taken"),
        }
    }

    /// An option naming no file on this machine refuses the start with its
    /// remedy; it is never replaced by discovery (IG-Q41, as the daemon's).
    #[test]
    fn an_option_naming_no_file_refuses_the_start_with_its_remedy() {
        let tmp = tempfile::tempdir().expect("tmp");
        let missing = tmp.path().join("no-such-tor");
        let refused = TorFile::from_option(Some(missing.clone()))
            .expect_err("a path naming no file is refused");
        let said = refused.to_string();
        assert!(said.contains(&missing.display().to_string()), "{said}");
        assert!(said.contains("point it at the Tor binary here"), "{said}");
        assert!(said.contains("remove the option"), "{said}");
        assert!(matches!(refused, TorFileRefused::Missing(_)), "{refused:?}");
    }

    /// A relative path is refused as one before it is looked for, even when
    /// it names a file from the working directory: a later start of the
    /// supervisor would look again from wherever the process then stands.
    /// `Cargo.toml` is this crate's own, the test's working directory. Red
    /// edit: drop the absolute check, and the file is taken.
    #[test]
    fn a_relative_path_is_refused_even_when_it_names_a_file() {
        let relative = std::path::PathBuf::from("Cargo.toml");
        assert!(relative.is_file(), "the test runs in the crate's directory");
        let refused =
            TorFile::from_option(Some(relative.clone())).expect_err("a relative path is refused");
        assert!(
            matches!(&refused, TorFileRefused::NotAbsolute(path) if *path == relative),
            "{refused:?}"
        );
        let said = refused.to_string();
        assert!(said.contains("is not an absolute path"), "{said}");
        assert!(said.contains("Cargo.toml"), "{said}");
    }

    #[cfg(unix)]
    #[test]
    fn a_group_or_world_writable_directory_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().expect("tmp");
        let wallet = tmp.path().join("loose.wallet");
        let dir = tmp.path().join("loose.wallet.tor");
        std::fs::create_dir(&dir).expect("mkdir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).expect("chmod");

        // `TorPlace` is not `Debug`, so match rather than `expect_err`.
        match tor_service_config(&wallet, &TorFile::discover()) {
            Err(TorConfigError::DataDirTooPermissive { mode, .. }) => {
                assert_eq!(
                    mode & 0o022,
                    0o022,
                    "the group/world write bits are what fail"
                );
            }
            Err(other) => panic!("wrong refusal: {other:?}"),
            Ok(_) => panic!(
                "entry-guard state another account can rewrite must be refused, not \
                 tightened silently"
            ),
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_private_directory_is_accepted() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().expect("tmp");
        let dir = tmp.path().join("tight.wallet.tor");
        std::fs::create_dir(&dir).expect("mkdir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        assert!(tor_service_config(&tmp.path().join("tight.wallet"), &TorFile::discover()).is_ok());
    }
}
