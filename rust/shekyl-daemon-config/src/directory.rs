// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The daemon's judgments of a directory.
//!
//! What the path is — it exists, it is not a link, it is a directory, who
//! owns it, which permission bits are set — is read once, in
//! [`shekyl_os_account::directory`]. A data directory and a socket directory
//! are [`shekyl_os_account::directory::account_alone`]: this account's, and
//! no other account can enter. A service home and the owner's socket
//! directory are [`shekyl_os_account::OWNER_ONLY_DIR_MODE`] exactly. A
//! service rendezvous is refused when the group or others can write.
//!
//! This module keeps the judgments a service makes at its start, which
//! every system service of the project shares: the node's, and the staking
//! service's two halves (`INPUT_GRAMMAR.md` IG-Q132, IG-Q137: "with
//! IG-Q105's checks"). A service does not run as root, and a directory its
//! installer made is still as the installer made it.

use std::path::Path;

#[cfg(unix)]
pub(crate) use shekyl_os_account::directory::{DirectoryFacts, DirectoryFault};
#[cfg(unix)]
pub(crate) use shekyl_os_account::OWNER_ONLY_DIR_MODE;

/// The account a service refuses to run as.
#[cfg(unix)]
pub(crate) const ROOT_ACCOUNT: u32 = 0;

/// A service runs as an ordinary account. `who` names the service in the
/// refusal.
///
/// # Errors
///
/// The clause saying `who` runs as root.
#[cfg(unix)]
pub fn require_not_root(account: u32, who: &str) -> Result<(), String> {
    if account == ROOT_ACCOUNT {
        Err(format!("{who} runs as root"))
    } else {
        Ok(())
    }
}

/// The daemon runs as an ordinary account.
///
/// # Errors
///
/// The daemon's effective uid is root.
#[cfg(unix)]
pub(crate) fn require_service_account(account: u32) -> Result<(), String> {
    require_not_root(account, "the daemon")
}

/// A directory a service's installer made, as it made it (IG-Q105): it is
/// there, it is a directory and not a link, `account` owns it, and its mode
/// is 0700 exactly.
///
/// # Errors
///
/// The clause naming what `dir` is instead.
#[cfg(unix)]
pub fn require_installed_dir(dir: &Path, account: u32) -> Result<(), String> {
    let shown = dir.display().to_string();
    let facts = DirectoryFacts::inspect(dir)
        .and_then(|facts| facts.require_owner(account))
        .map_err(|fault| fault.clause(Some(&shown)))?;
    if facts.is_owner_only_mode() {
        Ok(())
    } else {
        Err(format!(
            "{shown} has mode {:04o}, not {OWNER_ONLY_DIR_MODE:04o}",
            facts.mode()
        ))
    }
}

/// On Windows, the part of [`require_installed_dir`] that needs no
/// installer's descriptor: it is there, and it is a directory, not a file
/// and not a reparse point of any kind. The descriptor is the installer's,
/// so each service's start compares it with its own installer's.
///
/// # Errors
///
/// The clause naming what `dir` is instead.
#[cfg(windows)]
pub fn require_installed_dir_kind(dir: &Path) -> Result<(), String> {
    use shekyl_win_sec::install::{path_kind, PathKind};
    match path_kind(dir).map_err(|error| error.to_string())? {
        PathKind::Directory => Ok(()),
        PathKind::Missing => Err("is not there".to_owned()),
        PathKind::ReparsePoint => Err("is a reparse point".to_owned()),
        PathKind::File => Err("is a file".to_owned()),
    }
}
