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
//! On Windows the check here is that each is a directory and not a reparse
//! point. The access list the installer sets on it, and the check of that
//! list, come with the Windows install (`STAKING_SERVICE.md` §8, slice 5's
//! installs), which is what sets it.

use std::fs::File;
use std::path::{Path, PathBuf};

use shekyl_options::{Code, Diagnostic, Source};

use crate::half::Half;

/// `config.service.root` for `path`, naming what failed.
fn refused(path: &Path, found: impl Into<String>) -> Diagnostic {
    Diagnostic::new(Code::ServiceRoot, Source::Machine)
        .option("network")
        .param("path", path.display().to_string())
        .param("found", found)
}

/// Check the half's home and its network's directory, `data_dir`: each
/// exists, is a directory and not a link, belongs to this process's
/// account and no other account can enter it; and the process is not
/// root.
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
        let account = shekyl_os_account::effective_uid();
        if account == 0 {
            return Err(refused(
                data_dir,
                "this process runs as root; the half runs as its own account",
            ));
        }
        for dir in [home, data_dir] {
            check_unix(dir, account)?;
        }
    }
    #[cfg(windows)]
    for dir in [home, data_dir] {
        check_windows(dir)?;
    }
    Ok(())
}

#[cfg(unix)]
fn check_unix(dir: &Path, account: u32) -> Result<(), Diagnostic> {
    use shekyl_os_account::directory::DirectoryFacts;
    let facts = DirectoryFacts::inspect(dir)
        .and_then(|facts| facts.require_owner(account))
        .map_err(|fault| refused(dir, fault.clause(None)))?;
    if !facts.is_owner_only_mode() {
        return Err(refused(
            dir,
            format!(
                "its mode is {:04o}, not 0700, and it holds the half's keys",
                facts.mode()
            ),
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn check_windows(dir: &Path) -> Result<(), Diagnostic> {
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(refused(dir, "it does not exist"));
        }
        Err(error) => return Err(refused(dir, format!("it cannot be read: {error}"))),
    };
    if meta.file_type().is_symlink() {
        return Err(refused(dir, "it is a link or another reparse point"));
    }
    if !meta.is_dir() {
        return Err(refused(dir, "it is not a directory"));
    }
    Ok(())
}

/// The lock one running half holds on its data directory, for as long as
/// the value lives. The kernel drops it with the process, so a killed half
/// leaves nothing to clear.
#[derive(Debug)]
pub struct Lock {
    _held: File,
    path: PathBuf,
}

impl Lock {
    /// The lock file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Take the half's lock in `data_dir`, a directory [`check`] passed.
    ///
    /// # Errors
    ///
    /// `config.service.locked` when another run of the half holds it, and
    /// `config.service.root` when the file cannot be opened or locked.
    pub fn take(half: &Half, data_dir: &Path) -> Result<Self, Diagnostic> {
        let path = data_dir.join(format!("{}.lock", half.program()));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|error| refused(&path, format!("it cannot be opened: {error}")))?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _held: file, path }),
            Err(std::fs::TryLockError::WouldBlock) => {
                Err(Diagnostic::new(Code::ServiceLocked, Source::Machine)
                    .option("network")
                    .param("program", half.program())
                    .param("path", path.display().to_string()))
            }
            Err(std::fs::TryLockError::Error(error)) => {
                Err(refused(&path, format!("it cannot be locked: {error}")))
            }
        }
    }
}
