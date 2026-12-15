// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The instance's root: the one directory everything it writes or removes
//! lives in (`TOR_SUPERVISOR_LIFT_ROUND.md` §5.2).
//!
//! A host names the root ([`InstanceRoot`]); only the instance claims it
//! ([`ClaimedRoot`]), before its first spawn, beside the space check, and
//! nothing is written in it until then (§0.3 item 8). A claim that cannot
//! make or open the directory holds Tor and is tried again at the cap;
//! one that finds the root held, or on Unix writable by another account,
//! ends the instance. On Windows the root takes the access list its parent
//! passes down, so a service home stays writable by Administrators and
//! SYSTEM.
//!
//! Tor's per-boot directories, their kept logs and tombstones, the public
//! directory cache and a persistent onion's guard state all resolve inside
//! it, and the sweep reads only it. Two instances on one host therefore
//! cannot remove each other's directories: their roots are disjoint by how
//! each host derives them, and the lock refuses a second claim of one root.
//!
//! # Platform semantics
//!
//! The lock is `fd-lock`'s, on [`LOCK_FILE_NAME`]: `flock(2)` on POSIX,
//! which is advisory, so a process of the same account can ignore it (and
//! that is host compromise for this purpose); `LockFileEx` on Windows,
//! which is mandatory for byte 0. The lock file is empty and nothing reads
//! it, so the mandatory lock only stops it being opened through another
//! handle. On POSIX the lock belongs to the open file, and a child forked
//! on another thread holds a copy of it from its `fork` to its `exec`:
//! closing this process's handle alone would leave the lock held through
//! that copy, and a claim made just after it would read
//! [`RootRefused::Held`]. An unlock through any copy releases it for all of
//! them, so a root unlocks before it closes; once a root has dropped, its
//! lock is free. On Windows the handle is not inherited, so closing it
//! releases the lock.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use fd_lock::RwLock;
use shekyl_tor_control_client::directory_cache::{DirectoryCache, GuardState, KeptAccess};

/// The lock file inside every root. Not a sweep target.
pub const LOCK_FILE_NAME: &str = "instance.lock";

/// One instance's root as its host names it: a directory, not yet claimed.
/// The instance claims it, taking its lock, before its first launch writes
/// anything there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstanceRoot {
    dir: PathBuf,
    /// Who may reach the directories it keeps across boots.
    access: KeptAccess,
}

/// One instance's root, claimed: the directory exists, only its account can
/// write it, and this process holds its lock until the root drops.
pub struct ClaimedRoot {
    dir: PathBuf,
    access: KeptAccess,
    // Held, not read: dropping it releases the lock (module doc).
    _lock: HeldLock,
}

/// The root's lock file, locked. On Unix it unlocks before it closes, so a
/// child still holding a copy of the file does not keep the lock; on
/// Windows the handle is never inherited, and the close releases it (module
/// doc).
struct HeldLock(
    #[cfg_attr(
        not(unix),
        expect(dead_code, reason = "held, not read: the close releases the lock")
    )]
    RwLock<File>,
);

#[cfg(unix)]
impl Drop for HeldLock {
    fn drop(&mut self) {
        // Taking the lock again through the same open file succeeds, as
        // flock(2) converts a lock the file already holds; dropping that
        // guard is the unlock, for every copy of the file. The one way the
        // take can fail is ENOLCK, the kernel out of lock records. The close
        // then releases the lock once no child holds a copy, and a claim
        // inside that window is refused as held, loudly. Nothing to report it
        // to: a drop can run while a panic unwinds, and this crate speaks
        // only through its host.
        drop(self.0.try_write());
    }
}

impl std::fmt::Debug for ClaimedRoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClaimedRoot")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

/// Why a root was not claimed (rule 82).
#[derive(Debug)]
pub enum RootRefused {
    /// Another process holds this root's lock.
    Held(PathBuf),
    /// The directory was already there, and another account on this machine
    /// can write it. It is refused, never tightened: this instance did not
    /// create it, and does not know what else relies on its mode.
    Exposed {
        /// The directory.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
    },
    /// The directory or its lock file could not be made or opened.
    Unusable {
        /// The directory.
        path: PathBuf,
        /// What the system said.
        source: io::Error,
    },
}

impl std::fmt::Display for RootRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Held(path) => write!(
                f,
                "Tor's directory {} is in use by another process",
                path.display()
            ),
            Self::Exposed { path, mode } => write!(
                f,
                "Tor's directory {} can be written by other accounts on this machine (mode {mode:o})",
                path.display()
            ),
            Self::Unusable { path, source } => write!(
                f,
                "Tor's directory {} is not usable: {source}",
                path.display()
            ),
        }
    }
}

/// Two refusals are the same when they refuse the same directory for the
/// same reason: an I/O error compares by its kind, the part a caller acts
/// on.
impl PartialEq for RootRefused {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Held(left), Self::Held(right)) => left == right,
            (
                Self::Exposed { path, mode },
                Self::Exposed {
                    path: other_path,
                    mode: other_mode,
                },
            ) => path == other_path && mode == other_mode,
            (
                Self::Unusable { path, source },
                Self::Unusable {
                    path: other_path,
                    source: other_source,
                },
            ) => path == other_path && source.kind() == other_source.kind(),
            _ => false,
        }
    }
}

impl Eq for RootRefused {}

impl std::error::Error for RootRefused {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unusable { source, .. } => Some(source),
            Self::Held(_) | Self::Exposed { .. } => None,
        }
    }
}

impl RootRefused {
    /// What the operator does about it.
    #[must_use]
    pub const fn remedy(&self) -> &'static str {
        match self {
            Self::Held(_) => "Stop that process, or pick another directory",
            Self::Exposed { .. } => {
                "Remove group and world write from that directory, or pick another directory"
            }
            Self::Unusable { .. } => {
                "Check that the directory can be created and written by this account, then start again"
            }
        }
    }
}

impl InstanceRoot {
    /// The root at `dir`, for a node its operator runs: what it keeps across
    /// boots is this account's alone ([`KeptAccess::OwnerOnly`]). Nothing is
    /// made or opened.
    #[must_use]
    pub fn at(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            access: KeptAccess::OwnerOnly,
        }
    }

    /// The root at `dir` in a service's home, for the node the service
    /// manager runs: what it keeps across boots takes the home's access list
    /// ([`KeptAccess::Home`]). Nothing is made or opened.
    #[must_use]
    pub fn in_service_home(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            access: KeptAccess::Home,
        }
    }

    /// The root's directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// A persistent onion's guard state, kept in this root. Only its path:
    /// nothing is read or written here.
    #[must_use]
    pub fn guard_state(&self, service_id: &str) -> GuardState {
        GuardState::for_onion(&self.dir, service_id, self.access)
    }

    /// Claim this root from a host's tests, as the driver's first launch
    /// does: to hold it as another process would, and show what the
    /// instance does with a root it cannot claim, or to launch a Tor into it
    /// with no driver. Under the crate's test-only feature, which only a
    /// dev-dependency edge enables.
    ///
    /// # Errors
    /// [`RootRefused`], as the instance's own claim.
    #[cfg(any(test, feature = "unpinned-tor-for-tests"))]
    pub fn claim_for_tests(&self) -> Result<ClaimedRoot, RootRefused> {
        self.claim()
    }

    /// Claim this root, then take its lock without waiting. On Unix, create
    /// it private (0700), or refuse one that exists and another account can
    /// write. On Windows there are no mode bits: the directory takes the
    /// access list its parent passes down, which for [`Self::in_service_home`]
    /// is the service home's (Administrators, SYSTEM and the service). An
    /// owner-only list on that root would keep an administrator's
    /// `service daemon remove --data` from deleting it. This is the only way
    /// to have a [`ClaimedRoot`], and only the driver claims, at its first
    /// launch.
    ///
    /// # Errors
    /// [`RootRefused`], one variant per remedy.
    pub(crate) fn claim(&self) -> Result<ClaimedRoot, RootRefused> {
        let dir = self.dir.clone();
        let unusable = |source| RootRefused::Unusable {
            path: dir.clone(),
            source,
        };
        // Windows has no mode bits to read: the directory takes the ACL its
        // parent passes down, so the mode check is Unix's alone.
        #[cfg(unix)]
        let pre_existing = dir.is_dir();
        std::fs::create_dir_all(&dir).map_err(unusable)?;
        #[cfg(unix)]
        private(&dir, pre_existing)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join(LOCK_FILE_NAME))
            .map_err(unusable)?;
        let mut lock = RwLock::new(file);
        match lock.try_write() {
            // The guard borrows `lock`, which this root keeps. Forgetting it
            // ends the borrow without unlocking; the lock is released when
            // the handle closes with the root (module doc).
            Ok(guard) => std::mem::forget(guard),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                return Err(RootRefused::Held(dir));
            }
            Err(error) => return Err(unusable(error)),
        }
        Ok(ClaimedRoot {
            dir,
            access: self.access,
            _lock: HeldLock(lock),
        })
    }
}

impl ClaimedRoot {
    /// The root's directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// The public directory cache, kept in this root with the root's
    /// [`KeptAccess`].
    pub(crate) fn cache(&self) -> DirectoryCache {
        DirectoryCache::at(self.dir.join(crate::data_dir::CACHE_DIR_NAME), self.access)
    }

    /// A persistent onion's guard state, kept in this root.
    #[cfg(test)]
    pub(crate) fn guard_state(&self, service_id: &str) -> GuardState {
        GuardState::for_onion(&self.dir, service_id, self.access)
    }
}

/// Make a directory this claim created private, and refuse one it did not
/// create that another account can write. Read access is not checked: Tor's
/// `state` is plaintext at rest, a disclosed residual; the write bits are
/// the ones that let someone else change the guard set.
#[cfg(unix)]
fn private(dir: &Path, pre_existing: bool) -> Result<(), RootRefused> {
    use std::os::unix::fs::PermissionsExt as _;
    let unusable = |source| RootRefused::Unusable {
        path: dir.to_path_buf(),
        source,
    };
    if !pre_existing {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(unusable)?;
    }
    let mode = std::fs::metadata(dir)
        .map_err(unusable)?
        .permissions()
        .mode();
    if mode & 0o022 != 0 {
        return Err(RootRefused::Exposed {
            path: dir.to_path_buf(),
            mode: mode & 0o777,
        });
    }
    Ok(())
}

/// Make `dir`, a directory a test made, owner-only, as an operator's root
/// is: a temporary directory takes the process's umask (0775 under 002), and
/// the claim refuses a root another account can write ([`private`]).
#[cfg(test)]
pub(crate) fn owner_only(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .expect("the root's mode");
    }
    #[cfg(not(unix))]
    let _ = dir;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_claim_of_one_root_is_refused_as_held() {
        let parent = tempfile::tempdir().expect("tempdir");
        let dir = parent.path().join("tor");
        let first = InstanceRoot::at(&dir).claim().expect("the first claim");
        assert!(
            matches!(InstanceRoot::at(&dir).claim(), Err(RootRefused::Held(path)) if path == dir),
            "the root is held while the first claim lives"
        );
        drop(first);
        InstanceRoot::at(&dir)
            .claim()
            .expect("a dropped root can be claimed again");
    }

    /// A dropped root is free while a copy of its lock file is still open,
    /// as a child forked on another thread holds one until it execs (module
    /// doc). The copy is a duplicate of the root's descriptor: the same open
    /// file, as the child's is.
    #[cfg(unix)]
    #[test]
    fn a_dropped_root_is_free_while_a_copy_of_its_lock_file_is_open() {
        let parent = tempfile::tempdir().expect("tempdir");
        let dir = parent.path().join("tor");
        let mut first = InstanceRoot::at(&dir).claim().expect("the first claim");
        let guard = first
            ._lock
            .0
            .try_write()
            .expect("the root's own open file takes its lock again");
        let child_copy = guard.try_clone().expect("a copy of the lock file");
        // Kept locked: dropping this guard would unlock before the drop does.
        std::mem::forget(guard);
        drop(first);
        InstanceRoot::at(&dir)
            .claim()
            .expect("the root is free while the copy is open");
        drop(child_copy);
    }

    #[test]
    fn two_roots_under_one_parent_are_each_claimed() {
        let parent = tempfile::tempdir().expect("tempdir");
        let _a = InstanceRoot::at(parent.path().join("a"))
            .claim()
            .expect("a");
        let _b = InstanceRoot::at(parent.path().join("b"))
            .claim()
            .expect("b");
    }

    #[cfg(unix)]
    #[test]
    fn a_created_root_is_private_and_an_exposed_one_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let parent = tempfile::tempdir().expect("tempdir");
        let dir = parent.path().join("tor");
        let root = InstanceRoot::at(&dir).claim().expect("claim");
        let mode = std::fs::metadata(&dir).expect("meta").permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "a root this claim made is private");
        drop(root);

        let exposed = parent.path().join("exposed");
        std::fs::create_dir(&exposed).expect("mkdir");
        std::fs::set_permissions(&exposed, std::fs::Permissions::from_mode(0o775)).expect("chmod");
        assert!(
            matches!(
                InstanceRoot::at(&exposed).claim(),
                Err(RootRefused::Exposed { mode: 0o775, .. })
            ),
            "a group-writable root is refused, not tightened"
        );
        let mode = std::fs::metadata(&exposed)
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o775, "and left as it was");
    }
}
