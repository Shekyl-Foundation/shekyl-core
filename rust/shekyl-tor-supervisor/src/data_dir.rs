// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! An instance's tor `DataDirectory`, inside its root ([`ClaimedRoot`]),
//! as [`DataDirs`] says: one per boot, or one durable directory.
//!
//! **Per boot** (the daemon): ephemeral for identity by default, a new onion
//! every boot, and nothing identity-bearing (guards, keys, the onion) joins
//! this boot to the next. Tor's public directory cache is the exception
//! (`TSR-Q8`): it lives in [`CACHE_DIR_NAME`], a sibling the sweep does not
//! touch. So is a persistent onion's guard state (`TSR-Q15`):
//! `tor-guard-state-<service id>`, also a sibling the sweep leaves, and its
//! key is the operator's file, never in this directory. The per-boot
//! directory is a unique 0700 subdirectory of the root, never reused across
//! boots. It ends by being retired (`TOR_SUPERVISOR.md` §4.7, §4.10): Tor's
//! log moves out to `ephemeral-tor-<id>.log` in the root, then the directory
//! is renamed to `ephemeral-tor-<id>.tomb`. Both names carry the sweep's
//! prefix, so the next start's sweep removes them. Deleting the tombstone is
//! the caller's, off the stop path and under a bound
//! ([`crate::ephemeral::TOMBSTONE_DELETE_BOUND`]).
//!
//! **Durable** (a persona, `TSR-W3`): one directory, [`DURABLE_DIR_NAME`],
//! reused by every incarnation and every start, so Tor keeps its guards and
//! vanguards in its own `state` (`TOR_SUPERVISOR_LIFT_ROUND.md` §6). It is
//! never retired, and its name is outside the sweep's prefix.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use shekyl_tor_control_client::control::LOG_FILE_NAME;
use shekyl_tor_control_client::directory_cache::DirectoryCache;
use shekyl_tor_control_client::supervisor::{DirectoryPlan, LaunchDirectory};

use crate::ClaimedRoot;

/// Name prefix of every per-boot directory, kept log and tombstone. The
/// sweep removes whatever carries it.
const DIR_PREFIX: &str = "ephemeral-tor-";
/// Appended to a retired directory's name: the tombstone.
const TOMBSTONE_SUFFIX: &str = ".tomb";
/// Appended to a retired directory's name: Tor's log, kept beside it.
const KEPT_LOG_SUFFIX: &str = ".log";

/// The public directory cache. Not a sweep target: it does not start with
/// [`DIR_PREFIX`].
pub(crate) const CACHE_DIR_NAME: &str = "tor-directory-cache";

/// The durable `DataDirectory`. Not a sweep target: it does not start with
/// [`DIR_PREFIX`].
pub(crate) const DURABLE_DIR_NAME: &str = "tor-data";

/// The `DataDirectory` an instance's launches take (`TOR_SUPERVISOR_LIFT_ROUND.md`
/// §6), a value at start.
///
/// `Durable` is STAGED (rule 23): its consumer is the persona host
/// (`TSR-W3`), and it lands under the reversion clause the host trait and
/// [`crate::Beside`] carry (`TOR_SUPERVISOR_LIFT_ROUND.md` §0.2 item 8): if
/// `TSR-W3` is dropped, or re-scoped so that no persona host starts an
/// instance, the PR that folds the trait back deletes this variant too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataDirs {
    /// A new directory per boot, kept for a respawn inside the boot and
    /// retired at its end. The daemon's.
    PerBoot,
    /// One directory, reused by every launch of every start and never
    /// retired. A launch the core would give a fresh directory, after a run
    /// of failed launches, reuses it too: a fresh one would redraw the
    /// guards Tor keeps there. A persona's.
    Durable,
}

impl DataDirs {
    /// This choice, read with the core's `directory` policy against the
    /// directory `held` from the last incarnation. A durable directory is
    /// never retired.
    pub(crate) fn plan<T>(self, directory: LaunchDirectory, held: Option<T>) -> DirectoryPlan<T> {
        match (self, held) {
            (Self::PerBoot, held) => directory.plan(held),
            (Self::Durable, Some(directory)) => DirectoryPlan::Reuse(directory),
            (Self::Durable, None) => DirectoryPlan::New,
        }
    }

    /// Whether a launch with no directory held would make one in `root`,
    /// and so copy the directory cache into it: always per boot, and for a
    /// durable directory only the first time.
    pub(crate) fn makes_one(self, root: &ClaimedRoot) -> bool {
        match self {
            Self::PerBoot => true,
            Self::Durable => !root.path().join(DURABLE_DIR_NAME).is_dir(),
        }
    }
}

/// Space Tor writes into a running `DataDirectory` beyond the cache it was
/// given. It rebuilds its microdescriptor store at startup and every 30
/// minutes, so `cached-microdescs.new` holds at most about one full set
/// (29 MB measured, `TOR_SUPERVISOR.md` §10); `state`, the keys and the log
/// are small beside it.
pub const TOR_WRITE_HEADROOM: u64 = 32 * 1024 * 1024;

/// Bytes a spawn needs free in `root` (`TOR_SUPERVISOR.md` §5, "Data
/// directory unusable"). A new
/// `DataDirectory` is seeded from the public directory cache, so it also
/// needs the bytes [`DirectoryCache::copy_bytes`] would write; a reused one
/// (a respawn into a kept directory) already holds that copy.
#[must_use]
pub fn space_needed(root: &ClaimedRoot, new_directory: bool) -> u64 {
    let cache = if new_directory {
        DirectoryCache::at(root.cache_dir()).copy_bytes()
    } else {
        0
    };
    TOR_WRITE_HEADROOM.saturating_add(cache)
}

/// Remove what earlier incarnations left in `root`: their directories,
/// tombstones and kept logs, every entry named under the sweep's prefix
/// (`TSR-F14`). `spare` is a directory still held for a respawn; it wears the
/// same prefix and is not removed.
///
/// The directory cache and the root's lock file are not targets. A symlink
/// under the prefix is removed
/// as a link; what it points to is not followed (`TOR_SUPERVISOR.md` §8). A
/// fresh spawn sweeps before it measures free space: otherwise a crashed
/// boot's directories hold the disk and every retry refuses.
pub fn sweep_stale_data_dirs(root: &ClaimedRoot, spare: Option<&Path>) {
    let Ok(entries) = fs::read_dir(root.path()) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !is_sweep_target(name) || spare == Some(entry.path().as_path()) {
            continue;
        }
        // `DirEntry::file_type` does not follow a symlink.
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let removed = if kind.is_dir() {
            fs::remove_dir_all(entry.path())
        } else {
            fs::remove_file(entry.path())
        };
        // Best effort: what stays is swept at the next start.
        drop(removed);
    }
}

fn is_sweep_target(name: &str) -> bool {
    name.starts_with(DIR_PREFIX)
}

/// Where a retired directory's Tor log went.
#[derive(Debug)]
pub enum KeptLog {
    /// Moved out beside the directory, under the sweep's prefix.
    Kept(PathBuf),
    /// The directory held no log: Tor never opened one.
    Absent,
    /// The move failed. The log goes with the directory.
    NotMoved(io::Error),
}

/// A unique tor `DataDirectory`. It ends by [`Self::retire`]; a drop retires
/// it too.
pub(crate) struct EphemeralDataDir {
    path: PathBuf,
    /// The root it lives in, held while it does: its lock outlasts every
    /// write and removal inside it.
    root: Arc<ClaimedRoot>,
}

impl EphemeralDataDir {
    /// Create a unique 0700 subdirectory of `root`. Leftovers of earlier
    /// incarnations are the caller's sweep ([`sweep_stale_data_dirs`]): a
    /// sweep here would remove the log a retired directory just kept.
    pub(crate) fn create_in(root: &Arc<ClaimedRoot>) -> io::Result<Self> {
        let path = unique_child(root.path());
        fs::create_dir(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self {
            path,
            root: Arc::clone(root),
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The root this directory lives in.
    pub(crate) fn root(&self) -> &Arc<ClaimedRoot> {
        &self.root
    }

    /// Move Tor's log out into the root, then rename the directory to its
    /// tombstone there. Both are metadata operations in the root; the
    /// caller is past the reap, so on Windows no Tor handle holds a file
    /// inside. A log that does not move goes with the directory, and the
    /// rename is still tried. A failed rename leaves the directory under its
    /// live name, which the next start's sweep removes.
    pub(crate) fn retire(mut self) -> (KeptLog, io::Result<PathBuf>) {
        let path = std::mem::take(&mut self.path);
        retire_at(self.root.path(), &path)
    }
}

impl Drop for EphemeralDataDir {
    /// A directory dropped without [`Self::retire`] is retired here, and the
    /// tombstone is left to the next start's sweep: a drop cannot wait for
    /// the bounded delete.
    fn drop(&mut self) {
        if !self.path.as_os_str().is_empty() {
            let path = std::mem::take(&mut self.path);
            drop(retire_at(self.root.path(), &path));
        }
    }
}

/// The durable `DataDirectory` ([`DataDirs::Durable`]). It has no
/// retirement and no `Drop`: nothing ends it but an operator.
pub(crate) struct DurableDataDir {
    path: PathBuf,
    /// The root it lives in, held while it is in use.
    root: Arc<ClaimedRoot>,
}

impl DurableDataDir {
    /// The durable directory in `root`, made 0700 when it is not there yet.
    /// `true` with it when this call made it: a made directory takes the
    /// directory cache, an existing one already holds Tor's own.
    pub(crate) fn open_in(root: &Arc<ClaimedRoot>) -> io::Result<(Self, bool)> {
        let path = root.path().join(DURABLE_DIR_NAME);
        let made = match fs::create_dir(&path) {
            Ok(()) => true,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => false,
            Err(error) => return Err(error),
        };
        // An entry of that name that is not a directory (a file, or a link
        // to one) is not Tor's directory: refused, never replaced.
        if !fs::symlink_metadata(&path)?.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} is not a directory", path.display()),
            ));
        }
        if made {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
            }
        }
        Ok((
            Self {
                path,
                root: Arc::clone(root),
            },
            made,
        ))
    }
}

/// The `DataDirectory` one incarnation runs in, by what ends it: a per-boot
/// directory is retired, a durable one is left where it is.
pub(crate) enum InstanceDir {
    /// A per-boot directory ([`DataDirs::PerBoot`]).
    PerBoot(EphemeralDataDir),
    /// The durable directory ([`DataDirs::Durable`]).
    Durable(DurableDataDir),
}

impl InstanceDir {
    pub(crate) fn path(&self) -> &Path {
        match self {
            Self::PerBoot(dir) => dir.path(),
            Self::Durable(dir) => &dir.path,
        }
    }

    /// The root this directory lives in.
    pub(crate) fn root(&self) -> &Arc<ClaimedRoot> {
        match self {
            Self::PerBoot(dir) => dir.root(),
            Self::Durable(dir) => &dir.root,
        }
    }
}

// CLIPPY: disallowed_methods — a log kept aside and a directory tombstoned.
#[allow(
    clippy::disallowed_methods,
    reason = "moves a data directory's log aside and renames the directory to its tombstone; neither is a file replace"
)]
fn retire_at(root: &Path, path: &Path) -> (KeptLog, io::Result<PathBuf>) {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        let unnamed = io::Error::new(io::ErrorKind::InvalidInput, "no directory name");
        return (KeptLog::Absent, Err(unnamed));
    };
    let kept = root.join(format!("{name}{KEPT_LOG_SUFFIX}"));
    let log = match fs::rename(path.join(LOG_FILE_NAME), &kept) {
        Ok(()) => KeptLog::Kept(kept),
        Err(error) if error.kind() == io::ErrorKind::NotFound => KeptLog::Absent,
        Err(error) => KeptLog::NotMoved(error),
    };
    let tombstone = root.join(format!("{name}{TOMBSTONE_SUFFIX}"));
    let renamed = fs::rename(path, &tombstone).map(|()| tombstone);
    (log, renamed)
}

fn unique_child(root: &Path) -> PathBuf {
    let mut suffix = [0u8; 8];
    let name = if getrandom::getrandom(&mut suffix).is_ok() {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut name = String::with_capacity(DIR_PREFIX.len() + suffix.len() * 2);
        name.push_str(DIR_PREFIX);
        for byte in suffix {
            name.push(HEX[usize::from(byte >> 4)] as char);
            name.push(HEX[usize::from(byte & 0x0f)] as char);
        }
        name
    } else {
        format!(
            "{DIR_PREFIX}{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        )
    };
    root.join(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{InstanceRoot, LOCK_FILE_NAME};

    /// `parent`, made owner-only and claimed as an instance's root.
    fn claimed(parent: &tempfile::TempDir) -> Arc<ClaimedRoot> {
        crate::root::owner_only(parent.path());
        Arc::new(InstanceRoot::at(parent.path()).claim().unwrap())
    }

    /// The names under `parent`, sorted.
    fn names(parent: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(parent)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// Retiring moves Tor's log out and renames the directory: the live name
    /// is gone, the log and the tombstone carry the sweep's prefix. Red edit:
    /// delete the directory instead of renaming it, and the log is gone with
    /// it.
    #[test]
    fn retire_keeps_the_log_and_leaves_a_tombstone() {
        let parent = tempfile::tempdir().unwrap();
        let root = claimed(&parent);
        let dir = EphemeralDataDir::create_in(&root).unwrap();
        let live = dir.path().to_path_buf();
        let name = live.file_name().unwrap().to_str().unwrap().to_owned();
        fs::write(live.join(LOG_FILE_NAME), b"Tor's last words").unwrap();
        fs::write(live.join("state"), b"guards").unwrap();

        let (log, tombstone) = dir.retire();
        let tombstone = tombstone.unwrap();
        assert!(!live.exists(), "the live name is gone");
        let KeptLog::Kept(kept) = log else {
            panic!("the log was kept: {log:?}");
        };
        assert_eq!(fs::read(&kept).unwrap(), b"Tor's last words");
        assert!(
            tombstone.join("state").is_file(),
            "the tombstone holds the rest"
        );
        assert!(!tombstone.join(LOG_FILE_NAME).exists());
        assert_eq!(
            names(parent.path()),
            vec![
                format!("{name}{KEPT_LOG_SUFFIX}"),
                format!("{name}{TOMBSTONE_SUFFIX}"),
                LOCK_FILE_NAME.to_owned(),
            ]
        );
        assert!(names(parent.path())
            .iter()
            .filter(|n| *n != LOCK_FILE_NAME)
            .all(|n| is_sweep_target(n)));
    }

    /// A directory whose Tor never opened a log still retires.
    #[test]
    fn retire_without_a_log_reports_it_absent() {
        let parent = tempfile::tempdir().unwrap();
        let root = claimed(&parent);
        let dir = EphemeralDataDir::create_in(&root).unwrap();
        let (log, tombstone) = dir.retire();
        assert!(matches!(log, KeptLog::Absent), "{log:?}");
        assert!(tombstone.unwrap().is_dir());
    }

    /// A log that cannot move goes with the directory, and the directory is
    /// still renamed: a lost log never becomes a stuck directory. Red edit:
    /// return before the rename when the log move fails.
    #[test]
    fn a_log_that_does_not_move_still_lets_the_directory_retire() {
        let parent = tempfile::tempdir().unwrap();
        let root = claimed(&parent);
        let dir = EphemeralDataDir::create_in(&root).unwrap();
        let live = dir.path().to_path_buf();
        let name = live.file_name().unwrap().to_str().unwrap().to_owned();
        fs::write(live.join(LOG_FILE_NAME), b"log").unwrap();
        // A non-empty directory where the kept log would go: a file cannot
        // be renamed over it.
        let blocker = parent.path().join(format!("{name}{KEPT_LOG_SUFFIX}"));
        fs::create_dir(&blocker).unwrap();
        fs::write(blocker.join("x"), b"x").unwrap();

        let (log, tombstone) = dir.retire();
        assert!(matches!(log, KeptLog::NotMoved(_)), "{log:?}");
        let tombstone = tombstone.unwrap();
        assert!(
            tombstone.join(LOG_FILE_NAME).is_file(),
            "the log went with it"
        );
        assert!(!live.exists());
    }

    /// A drop retires the directory and deletes nothing: the tombstone waits
    /// for the next start's sweep. Red edit: wipe on drop, and the log is
    /// gone.
    #[test]
    fn a_drop_retires_the_directory() {
        let parent = tempfile::tempdir().unwrap();
        let root = claimed(&parent);
        let (live, name) = {
            let dir = EphemeralDataDir::create_in(&root).unwrap();
            fs::write(dir.path().join(LOG_FILE_NAME), b"log").unwrap();
            let live = dir.path().to_path_buf();
            let name = live.file_name().unwrap().to_str().unwrap().to_owned();
            (live, name)
        };
        assert!(!live.exists());
        assert_eq!(
            names(parent.path()),
            vec![
                format!("{name}{KEPT_LOG_SUFFIX}"),
                format!("{name}{TOMBSTONE_SUFFIX}"),
                LOCK_FILE_NAME.to_owned(),
            ]
        );
    }

    /// The sweep removes every entry under its prefix, files included: a
    /// crashed boot's directory, a tombstone, a kept log (`TSR-F14`). The
    /// root's lock file stays. Red edit: remove directories only, and the
    /// kept log and the stray file stay.
    #[test]
    fn the_sweep_removes_directories_tombstones_and_kept_logs() {
        let parent = tempfile::tempdir().unwrap();
        let root = claimed(&parent);
        let stale = parent.path().join(format!("{DIR_PREFIX}deadbeef"));
        fs::create_dir(&stale).unwrap();
        fs::write(stale.join("state"), b"guards").unwrap();
        let tomb = parent
            .path()
            .join(format!("{DIR_PREFIX}feedface{TOMBSTONE_SUFFIX}"));
        fs::create_dir(&tomb).unwrap();
        fs::write(tomb.join("cached-microdescs"), b"md").unwrap();
        let log = parent
            .path()
            .join(format!("{DIR_PREFIX}feedface{KEPT_LOG_SUFFIX}"));
        fs::write(&log, b"log").unwrap();
        let stray = parent.path().join(format!("{DIR_PREFIX}stray"));
        fs::write(&stray, b"file").unwrap();
        let unrelated = parent.path().join("lmdb");
        fs::create_dir(&unrelated).unwrap();

        sweep_stale_data_dirs(&root, None);
        assert_eq!(
            names(parent.path()),
            vec![LOCK_FILE_NAME.to_owned(), "lmdb".to_owned()]
        );
    }

    /// A directory held for a respawn wears the prefix and is spared. Red
    /// edit: ignore `spare`, and the held directory is deleted under a
    /// running respawn.
    #[test]
    fn the_sweep_spares_the_directory_held_for_a_respawn() {
        let parent = tempfile::tempdir().unwrap();
        let root = claimed(&parent);
        let held = EphemeralDataDir::create_in(&root).unwrap();
        fs::write(held.path().join("state"), b"guards").unwrap();
        let stale = parent.path().join(format!("{DIR_PREFIX}deadbeef"));
        fs::create_dir(&stale).unwrap();
        sweep_stale_data_dirs(&root, Some(held.path()));
        assert!(held.path().join("state").is_file());
        assert!(!stale.exists());
    }

    /// A symlink planted under the prefix is removed as a link; the
    /// directory it names keeps its files (`TOR_SUPERVISOR.md` §8). Red
    /// edit: resolve the entry (`fs::canonicalize`) before removing it, and
    /// the outside directory is deleted.
    #[cfg(unix)]
    #[test]
    fn a_planted_symlink_is_removed_and_its_target_survives() {
        let parent = tempfile::tempdir().unwrap();
        let root = claimed(&parent);
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("precious"), b"keep").unwrap();
        let plant = parent.path().join(format!("{DIR_PREFIX}plant"));
        std::os::unix::fs::symlink(outside.path(), &plant).unwrap();
        sweep_stale_data_dirs(&root, None);
        assert!(fs::symlink_metadata(&plant).is_err(), "the link is removed");
        assert_eq!(fs::read(outside.path().join("precious")).unwrap(), b"keep");
    }

    #[test]
    fn sweep_leaves_the_directory_cache() {
        // Fails if the cache name matches the sweep: a fresh spawn would
        // delete the cache.
        assert!(
            !is_sweep_target(CACHE_DIR_NAME),
            "{CACHE_DIR_NAME} must not match the ephemeral-tor sweep"
        );
        let parent = tempfile::tempdir().unwrap();
        let root = claimed(&parent);
        let cache = parent.path().join(CACHE_DIR_NAME);
        fs::create_dir(&cache).unwrap();
        fs::write(cache.join("cached-certs"), b"certs").unwrap();
        let stale = parent.path().join(format!("{DIR_PREFIX}deadbeef"));
        fs::create_dir(&stale).unwrap();
        sweep_stale_data_dirs(&root, None);
        assert!(cache.join("cached-certs").is_file());
        assert!(!stale.exists());
    }

    /// **The sweep leaves a persistent onion's guards** (`TSR-Q15`): its
    /// `state` lives in the root beside the per-boot directories, and the next boot
    /// copies it in. Fails if the guard-state prefix ever matches the sweep.
    #[test]
    fn sweep_leaves_a_persistent_onions_guard_state() {
        use shekyl_tor_control_client::directory_cache::GUARD_STATE_PREFIX;
        assert!(!is_sweep_target(&format!("{GUARD_STATE_PREFIX}abc")));
        let parent = tempfile::tempdir().unwrap();
        let root = claimed(&parent);
        let guards = root.guard_state("abc");
        fs::create_dir(guards.path()).unwrap();
        fs::write(guards.path().join("state"), b"Guard in=default\n").unwrap();
        sweep_stale_data_dirs(&root, None);
        assert!(guards.path().join("state").is_file());
    }

    /// **The sweep never reaches the durable directory**: its name is
    /// outside the prefix, so Tor's `state` and cache in it survive every
    /// sweep. Red edit: name it under [`DIR_PREFIX`], and the sweep removes
    /// it.
    #[test]
    fn the_sweep_never_reaches_the_durable_directory() {
        assert!(
            !is_sweep_target(DURABLE_DIR_NAME),
            "{DURABLE_DIR_NAME} must not match the ephemeral-tor sweep"
        );
        let parent = tempfile::tempdir().unwrap();
        let root = claimed(&parent);
        let (durable, made) = DurableDataDir::open_in(&root).unwrap();
        assert!(made);
        fs::write(durable.path.join("state"), b"Guard in=default\n").unwrap();
        let stale = parent.path().join(format!("{DIR_PREFIX}deadbeef"));
        fs::create_dir(&stale).unwrap();
        sweep_stale_data_dirs(&root, None);
        assert!(!stale.exists(), "the sweep ran");
        assert_eq!(
            fs::read(durable.path.join("state")).unwrap(),
            b"Guard in=default\n"
        );
    }

    /// The durable directory is made once, owner-only, and every later open
    /// is the same directory with what Tor left in it. Red edit: make a new
    /// directory on each open, and the second open reports it made and the
    /// `state` is gone.
    #[test]
    fn the_durable_directory_is_made_once_and_reopened() {
        let parent = tempfile::tempdir().unwrap();
        let root = claimed(&parent);
        let (first, made) = DurableDataDir::open_in(&root).unwrap();
        assert!(made, "the first open makes it");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&first.path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
        fs::write(first.path.join("state"), b"guards").unwrap();
        let path = first.path.clone();
        drop(first);
        assert!(path.is_dir(), "a drop leaves it");
        let (second, made) = DurableDataDir::open_in(&root).unwrap();
        assert!(!made, "the second open finds it");
        assert_eq!(second.path, path);
        assert_eq!(fs::read(second.path.join("state")).unwrap(), b"guards");
        assert!(!DataDirs::Durable.makes_one(&root));
        assert!(DataDirs::PerBoot.makes_one(&root));
    }

    /// An entry of the durable directory's name that is not a directory is
    /// refused, and left as it is. Red edit: remove it and make the
    /// directory, and an operator's file is deleted.
    #[test]
    fn a_file_in_the_durable_directorys_place_is_refused() {
        let parent = tempfile::tempdir().unwrap();
        let root = claimed(&parent);
        let file = parent.path().join(DURABLE_DIR_NAME);
        fs::write(&file, b"not Tor's").unwrap();
        assert!(DurableDataDir::open_in(&root).is_err());
        assert_eq!(fs::read(&file).unwrap(), b"not Tor's");
    }

    /// A durable directory is reused whatever the core's directory policy,
    /// and per boot the policy decides. Red edit: pass the policy through
    /// for `Durable`, and a run of failed launches retires the durable
    /// directory.
    #[test]
    fn a_durable_directory_is_reused_whatever_the_policy() {
        use shekyl_tor_control_client::supervisor::{DirectoryPlan, LaunchDirectory};
        for policy in [LaunchDirectory::Fresh, LaunchDirectory::Kept] {
            assert_eq!(
                DataDirs::Durable.plan(policy, Some(7)),
                DirectoryPlan::Reuse(7)
            );
            assert_eq!(
                DataDirs::Durable.plan(policy, None::<u8>),
                DirectoryPlan::New
            );
        }
        assert_eq!(
            DataDirs::PerBoot.plan(LaunchDirectory::Fresh, Some(7)),
            DirectoryPlan::Retire(7)
        );
        assert_eq!(
            DataDirs::PerBoot.plan(LaunchDirectory::Kept, Some(7)),
            DirectoryPlan::Reuse(7)
        );
    }

    /// Creating a directory sweeps nothing: the sweep is the caller's, so a
    /// log kept a moment ago survives the spawn that follows. Red edit: sweep
    /// in `create_in`, and the kept log is gone.
    #[test]
    fn creating_a_directory_leaves_a_kept_log() {
        let parent = tempfile::tempdir().unwrap();
        let root = claimed(&parent);
        let kept = parent
            .path()
            .join(format!("{DIR_PREFIX}feedface{KEPT_LOG_SUFFIX}"));
        fs::write(&kept, b"log").unwrap();
        let dir = EphemeralDataDir::create_in(&root).unwrap();
        assert!(kept.is_file());
        assert!(dir.path().is_dir());
    }

    /// A new directory needs the cache's size on top of Tor's own write
    /// headroom; a reused one needs only the headroom. A missing cache adds
    /// nothing. Dropping the `new_directory` branch fails the first assertion.
    #[test]
    fn space_needed_counts_the_cache_only_for_a_fresh_directory() {
        let parent = tempfile::tempdir().unwrap();
        let root = claimed(&parent);
        assert_eq!(space_needed(&root, true), TOR_WRITE_HEADROOM);
        let cache = parent.path().join(CACHE_DIR_NAME);
        fs::create_dir(&cache).unwrap();
        fs::write(cache.join("cached-certs"), vec![0u8; 1000]).unwrap();
        fs::write(cache.join("cached-microdesc-consensus"), vec![0u8; 2500]).unwrap();
        fs::create_dir(cache.join("not-a-file")).unwrap();
        fs::write(cache.join(".cached-certs.partial"), vec![0u8; 9000]).unwrap();
        fs::write(cache.join("notes"), vec![0u8; 800]).unwrap();
        assert_eq!(space_needed(&root, true), TOR_WRITE_HEADROOM + 3500);
        assert_eq!(space_needed(&root, false), TOR_WRITE_HEADROOM);
    }

    #[cfg(unix)]
    #[test]
    fn directory_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let parent = tempfile::tempdir().unwrap();
        let root = claimed(&parent);
        let dir = EphemeralDataDir::create_in(&root).unwrap();
        let mode = fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }
}
