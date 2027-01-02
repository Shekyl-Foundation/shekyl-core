// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A half's data directory: checked and never created, and held by one
//! running half at a time (`INPUT_GRAMMAR.md` IG-Q132, IG-Q137: "the half
//! checks it and never creates it, with IG-Q105's checks").
//!
//! The package, the rc.d script or the installer makes the half's home and
//! its network's directory. A half that finds either missing, a link, not
//! its account's, or open to another account refuses to start and repairs
//! nothing: a directory someone else made or loosened is not one to put
//! keys in. A half does not run as root.
//!
//! The judgments are the ones every service of the project makes at its
//! start, and `shekyl_daemon_config::directory` owns them; this module
//! holds the halves' policy: both directories must be there, as the
//! installer made them. The lock is `shekyl_daemon_config::Lock`, the
//! daemon's, taken in a directory it does not create.
//!
//! On Windows the check here is that each is a directory and not a reparse
//! point. The access list the installer sets on it, and the check of that
//! list, come with the Windows install (`STAKING_SERVICE.md` §8, slice 5's
//! installs), which is what sets it.

use std::path::{Path, PathBuf};

use shekyl_daemon_config::lock::InstalledLockRefusal;
use shekyl_daemon_config::Lock;
use shekyl_options::{Code, Diagnostic, Source};

use crate::half::Half;

/// `config.service.root` for `path`, naming what failed.
fn refused(path: &Path, found: impl Into<String>) -> Diagnostic {
    Diagnostic::new(Code::ServiceRoot, Source::Machine)
        .option("network")
        .param("path", path.display().to_string())
        .param("found", found)
}

/// Check the half's home and its network's directory, `data_dir`: each is
/// there as the installer made it, and the process is not root
/// (`shekyl_daemon_config::directory`).
///
/// # Errors
///
/// `config.service.root`, naming the directory and what failed.
pub fn check(data_dir: &Path) -> Result<(), Diagnostic> {
    let home = data_dir.parent().ok_or_else(|| {
        refused(
            data_dir,
            "it has no parent, so it is not under the half's home",
        )
    })?;
    #[cfg(unix)]
    {
        use shekyl_daemon_config::directory::{require_installed_dir, require_not_root};
        let account = shekyl_os_account::effective_uid();
        require_not_root(account, "the half").map_err(|found| refused(data_dir, found))?;
        for dir in [home, data_dir] {
            require_installed_dir(dir, account).map_err(|found| refused(dir, found))?;
        }
    }
    #[cfg(windows)]
    for dir in [home, data_dir] {
        shekyl_daemon_config::directory::require_installed_dir_kind(dir)
            .map_err(|found| refused(dir, found))?;
    }
    Ok(())
}

/// The half's lock file in `data_dir`.
#[must_use]
pub fn lock_path(half: &Half, data_dir: &Path) -> PathBuf {
    data_dir.join(lock_file(half))
}

fn lock_file(half: &Half) -> String {
    format!("{}.lock", half.program())
}

/// Take the half's lock in `data_dir`, a directory [`check`] passed. It is
/// held for as long as the value lives, and the kernel drops it with the
/// process, so a killed half leaves nothing to clear.
///
/// # Errors
///
/// `config.service.locked` when another run of the half holds it, and
/// `config.service.root` when the file cannot be opened or locked.
pub fn lock(half: &Half, data_dir: &Path) -> Result<Lock, Diagnostic> {
    Lock::take_installed(data_dir, &lock_file(half)).map_err(|refusal| {
        let path = lock_path(half, data_dir);
        match refusal {
            InstalledLockRefusal::Held => Diagnostic::new(Code::ServiceLocked, Source::Machine)
                .option("network")
                .param("program", half.program())
                .param("path", path.display().to_string()),
            InstalledLockRefusal::Io(error) => {
                refused(&path, format!("it cannot be opened or locked: {error}"))
            }
        }
    })
}
