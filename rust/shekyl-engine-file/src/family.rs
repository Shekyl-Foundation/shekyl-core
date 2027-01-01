// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A wallet's files are its owner's alone, at every open.
//!
//! Every file this crate writes is made mode `0600`
//! ([`Access::Private`](shekyl_os_account::private_file::Access::Private)).
//! A file that got to its path another way is whatever that way left it: a
//! build that let the umask choose, a copy, a restore from a backup. The
//! wallet's files say what it owns. The curve-tree store alone names which
//! outputs on the chain are the wallet's. So a mode is not left to how a
//! file arrived: [`keep_family_private`] runs at every open, under the
//! keys-file lock and before anything past the keys file is read, and at
//! every create, before anything is written, and makes each of the
//! wallet's files its owner's alone.
//!
//! # Which files
//!
//! Every file in the wallet's folder whose name is the wallet file's name,
//! or that name followed by a dot and anything: the files this crate
//! derives ([`crate::paths`]), their staged siblings, and whatever a person
//! put beside them under the wallet's name, a copy of the keys file
//! included.
//!
//! A directory is not one of them. The wallet's one directory is its Tor
//! data directory ([`crate::paths::tor_data_dir_from`]), and that has its
//! own rule where the staking engine sets it up: one another account can
//! write is refused, never tightened, because what it holds may be that
//! account's. Tightening it here first would hide that from the check.
//!
//! # What refuses the open
//!
//! One of the wallet's own files ([`FamilyFile`]) that cannot be made
//! private: it is a link, or another account's. The wallet does not run on
//! a file somebody else can read. A file this crate does not know, under
//! the wallet's name, is tightened the same way; one that cannot be is
//! logged and left, because the wallet never reads it.
//!
//! # The keys file first
//!
//! An open locks the keys file before it reads anything, and the lock
//! opens that file for reading and writing. So the keys file is made
//! private on its own, before the lock ([`keep_keys_file_private`]), and
//! the lock's open refuses a link: a keys file its owner cannot write is
//! tightened and then opens, and a link at its name is never followed.
//! Every other file is tightened under the lock.
//!
//! # A volume that keeps no modes
//!
//! A FAT or exFAT drive, and some network mounts, give every file the mode
//! and the owner the mount chose, and accept a change without making it or
//! refuse it. Mounted as the wallet's account, which is what a desktop does
//! with a drive its user plugs in, the wallet opens there, and says once an
//! open that its files can be read as the volume is mounted. Refusing would
//! keep a person with a wallet on a memory stick from their money for
//! something no change to the file can fix.
//!
//! Mounted as another account's, every file there is reported as that
//! account's, and the wallet refuses as it refuses another account's file
//! anywhere: it cannot tell such a file from one that account put there.
//! The remedy is to mount the volume as the wallet's account.
//!
//! # What is never said
//!
//! A path. The error and the log name the file by its kind.
//!
//! On Windows a wallet file's protection is its folder's, and nothing here
//! changes a file.

use std::ffi::OsStr;
use std::path::Path;

use shekyl_os_account::private_file::{keep_private, KeepError, Kept};
use shekyl_os_account::private_file::{CREATING_SUFFIX, REPLACING_SUFFIX};

use crate::error::WalletFileError;
use crate::paths::{CompanionShape, COMPANIONS};

/// One of the files a wallet is made of, by what it holds. A staged sibling
/// (`<file>.new`, `<file>.creating`) is its file's kind: it holds the same
/// bytes. Each kind is one [`CompanionShape::File`] row of [`COMPANIONS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FamilyFile {
    /// The wallet file itself: the sealed ledger.
    Wallet,
    /// `.keys`: the sealed keys.
    Keys,
    /// `.curvetree`: the membership data, which names the wallet's outputs.
    CurveTree,
    /// `.pstore`: the staker's serving body store.
    PStore,
    /// `.pscan`: the staker's archival-scan state.
    PScan,
    /// `.pending`: a post the wallet has still to make.
    Pending,
    /// `.outcomes`: the staking outcomes.
    Outcomes,
    /// `.multisig`: a group wallet's signing state.
    Multisig,
    /// `.txkeys`: the keys of the transactions the wallet sent.
    TxKeys,
}

impl FamilyFile {
    /// The kind's one-word name, for a log line and a wire's `data.file`:
    /// the file's suffix without its dot, and `wallet` for the wallet file.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Wallet => "wallet",
            Self::Keys => "keys",
            Self::CurveTree => "curvetree",
            Self::PStore => "pstore",
            Self::PScan => "pscan",
            Self::Pending => "pending",
            Self::Outcomes => "outcomes",
            Self::Multisig => "multisig",
            Self::TxKeys => "txkeys",
        }
    }
}

impl std::fmt::Display for FamilyFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// What a name in the wallet's folder is to the wallet at `base_name`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Member {
    /// One of the wallet's own files.
    File(FamilyFile),
    /// The wallet's directory (its Tor data directory). The sweep does not
    /// tighten a directory here: the staking engine refuses one another
    /// account can write, and tightening it first would hide that.
    Directory,
    /// Another file under the wallet's name. The wallet never reads it.
    Beside,
}

/// The companion whose suffix is `suffix`, if it is one of the wallet's names.
fn shape_of(suffix: &[u8]) -> Option<CompanionShape> {
    COMPANIONS
        .iter()
        .find(|companion| companion.suffix.as_bytes() == suffix)
        .map(|companion| companion.shape)
}

/// What `rest` (the bytes of a name after the wallet file's name) is.
///
/// A staged sibling (`.new`, `.creating`) is its file's kind. A directory
/// is not staged, so those endings never turn another name into the
/// directory.
fn classify(rest: &[u8]) -> Member {
    if let Some(shape) = shape_of(rest) {
        return match shape {
            CompanionShape::File(file) => Member::File(file),
            CompanionShape::Directory => Member::Directory,
        };
    }
    let staged = [REPLACING_SUFFIX, CREATING_SUFFIX]
        .iter()
        .find_map(|ending| rest.strip_suffix(ending.as_bytes()));
    if let Some(CompanionShape::File(file)) = staged.and_then(shape_of) {
        return Member::File(file);
    }
    Member::Beside
}

/// Whether `name` belongs to the wallet whose file is named `base_name`,
/// and as what.
fn member(base_name: &OsStr, name: &OsStr) -> Option<Member> {
    let rest = name
        .as_encoded_bytes()
        .strip_prefix(base_name.as_encoded_bytes())?;
    if !(rest.is_empty() || rest.starts_with(b".")) {
        return None;
    }
    Some(classify(rest))
}

/// Say that a file other accounts could read was tightened. Tightening
/// does not undo an earlier read, so it is never silent.
fn say_tightened(kind: &str, was: u32) {
    tracing::warn!(
        file = kind,
        was = format_args!("{was:04o}"),
        "a wallet file other accounts on this computer could read is now this \
         account's alone; what it held may already have been read"
    );
}

/// Make the keys file of the wallet at `base` its owner's alone, before
/// anything opens it.
///
/// An open calls it first, ahead of the keys-file lock. The lock opens the
/// keys file for reading and writing, so without this a keys file its
/// owner cannot write but others can read (mode `0444`, as a copy from
/// read-only media is) would fail at the lock and stay readable, and a
/// link at the keys file's name would be followed, locked and read before
/// [`keep_family_private`] refused it. Two opens racing here make the same
/// change, so it needs no lock.
///
/// A keys file that is not there is not this function's to report: the
/// lock's open says so.
///
/// # Errors
///
/// [`WalletFileError::NotPrivate`] naming [`FamilyFile::Keys`] when the
/// keys file cannot be made private.
pub(crate) fn keep_keys_file_private(base: &Path) -> Result<(), WalletFileError> {
    match keep_private(&crate::paths::keys_path_from(base)) {
        Ok(Kept::Tightened { was }) => say_tightened(FamilyFile::Keys.name(), was),
        // A mode that did not take is said once for the wallet, by the
        // sweep that follows.
        Ok(Kept::AlreadyPrivate | Kept::FolderProtected | Kept::ModeNotTaken { .. }) => {}
        Err(KeepError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(cause) => {
            return Err(WalletFileError::NotPrivate {
                file: FamilyFile::Keys,
                cause,
            })
        }
    }
    Ok(())
}

/// Make every file of the wallet at `base` its owner's alone.
///
/// An open calls it with the keys-file lock held, so no other process is
/// writing the wallet's files underneath; a create calls it before the
/// wallet has a file to lock.
///
/// # Errors
///
/// [`WalletFileError::NotPrivate`] when one of the wallet's own files
/// cannot be made private; [`WalletFileError::Io`] when the wallet's
/// folder cannot be listed.
pub(crate) fn keep_family_private(base: &Path) -> Result<(), WalletFileError> {
    let Some(base_name) = base.file_name() else {
        // No file name, no wallet: the open that follows says so.
        return Ok(());
    };
    let folder = match base.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    // Files whose volume keeps no modes: said once, not once a file.
    let mut not_taken = 0_usize;
    for entry in std::fs::read_dir(folder)? {
        let entry = entry?;
        let Some(member) = member(base_name, &entry.file_name()) else {
            continue;
        };
        let file_type = entry.file_type()?;
        // A directory keeps its own rule, the Tor directory included.
        // Tightening it here would hide a loose one from the staking
        // engine's check.
        if file_type.is_dir() {
            continue;
        }
        let (kind, known) = match member {
            Member::File(file) => (file.name(), Some(file)),
            // The directory's name, and not a directory. A link is left
            // and never followed. A plain file at the name is a file under
            // the wallet's name: the wallet does not read it as one of its
            // files, so it is tightened the way a file beside it is.
            Member::Directory if !file_type.is_file() => continue,
            Member::Directory | Member::Beside => ("beside", None),
        };
        match keep_private(&entry.path()) {
            Ok(Kept::AlreadyPrivate | Kept::FolderProtected) => {}
            Ok(Kept::Tightened { was }) => say_tightened(kind, was),
            Ok(Kept::ModeNotTaken { .. }) => not_taken += 1,
            // A staged file its writer removed since the listing.
            Err(KeepError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(cause) => match known {
                Some(file) => return Err(WalletFileError::NotPrivate { file, cause }),
                None => tracing::warn!(
                    file = kind,
                    cause = %cause,
                    "a file beside the wallet, under its name, can be read by other \
                     accounts and was left as it is"
                ),
            },
        }
    }
    if not_taken > 0 {
        tracing::warn!(
            files = not_taken,
            "the wallet's files can be read by other accounts on this computer and would \
             not take a change of mode: their volume keeps no file modes (a FAT or exFAT \
             drive, some network drives), or they are marked unchangeable. Who can read \
             them is set where the volume is mounted"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(base: &str, name: &str) -> Option<Member> {
        member(OsStr::new(base), OsStr::new(name))
    }

    /// Every file the list derives is its own kind, and the Tor directory's
    /// name is the wallet's directory.
    #[test]
    fn every_derived_path_is_a_known_member() {
        let base = Path::new("primary.wallet");
        for companion in COMPANIONS {
            let path = companion.path(base);
            let expected = match companion.shape {
                CompanionShape::File(file) => Member::File(file),
                CompanionShape::Directory => Member::Directory,
            };
            assert_eq!(
                member(base.as_os_str(), path.as_os_str()),
                Some(expected),
                "{companion:?}"
            );
        }
    }

    /// Every kind is in the list. `next` is exhaustive, so a new kind does not
    /// compile until it is placed in the walk. Red edit: drop a kind's entry
    /// from `COMPANIONS`.
    #[test]
    fn every_kind_is_a_listed_companion() {
        fn next(file: Option<FamilyFile>) -> Option<FamilyFile> {
            match file {
                None => Some(FamilyFile::Wallet),
                Some(FamilyFile::Wallet) => Some(FamilyFile::Keys),
                Some(FamilyFile::Keys) => Some(FamilyFile::CurveTree),
                Some(FamilyFile::CurveTree) => Some(FamilyFile::PStore),
                Some(FamilyFile::PStore) => Some(FamilyFile::PScan),
                Some(FamilyFile::PScan) => Some(FamilyFile::Pending),
                Some(FamilyFile::Pending) => Some(FamilyFile::Outcomes),
                Some(FamilyFile::Outcomes) => Some(FamilyFile::Multisig),
                Some(FamilyFile::Multisig) => Some(FamilyFile::TxKeys),
                Some(FamilyFile::TxKeys) => None,
            }
        }
        let kinds: Vec<_> = std::iter::successors(next(None), |file| next(Some(*file))).collect();
        assert!(!kinds.is_empty());
        for file in &kinds {
            assert_eq!(
                COMPANIONS
                    .iter()
                    .filter(|c| c.shape == CompanionShape::File(*file))
                    .count(),
                1,
                "{file}"
            );
        }
    }

    #[test]
    fn a_staged_sibling_is_its_files_kind() {
        for (name, file) in [
            ("primary.wallet.new", FamilyFile::Wallet),
            ("primary.wallet.keys.new", FamilyFile::Keys),
            ("primary.wallet.keys.creating", FamilyFile::Keys),
            ("primary.wallet.curvetree.creating", FamilyFile::CurveTree),
            ("primary.wallet.pstore.creating", FamilyFile::PStore),
        ] {
            assert_eq!(
                kind("primary.wallet", name),
                Some(Member::File(file)),
                "{name}"
            );
        }
    }

    /// `.tor.creating` is not the Tor directory: a directory is not staged.
    #[test]
    fn a_staged_ending_does_not_make_the_directory() {
        assert_eq!(
            kind("primary.wallet", "primary.wallet.tor"),
            Some(Member::Directory)
        );
        assert_eq!(
            kind("primary.wallet", "primary.wallet.tor.creating"),
            Some(Member::Beside)
        );
        assert_eq!(
            kind("primary.wallet", "primary.wallet.tor.new"),
            Some(Member::Beside)
        );
    }

    #[test]
    fn another_name_under_the_wallets_is_beside_it() {
        for name in [
            "primary.wallet.keys.bak",
            "primary.wallet.old",
            "primary.wallet.old.keys",
            "primary.wallet.",
        ] {
            assert_eq!(kind("primary.wallet", name), Some(Member::Beside), "{name}");
        }
    }

    #[test]
    fn another_wallets_file_is_not_this_wallets() {
        for name in [
            "primary.wallet2",
            "primary.wallet2.keys",
            "primary",
            "other.wallet.keys",
            "xprimary.wallet",
        ] {
            assert_eq!(kind("primary.wallet", name), None, "{name}");
        }
    }

    #[test]
    fn every_kind_has_its_own_name() {
        let mut names: Vec<_> = COMPANIONS
            .iter()
            .filter_map(|c| match c.shape {
                CompanionShape::File(file) => Some(file.name()),
                CompanionShape::Directory => None,
            })
            .collect();
        let listed = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), listed);
    }

    #[cfg(unix)]
    mod unix {
        use super::super::*;
        use std::os::unix::fs::PermissionsExt;

        fn mode(path: &Path) -> u32 {
            std::fs::symlink_metadata(path)
                .expect("the file")
                .permissions()
                .mode()
                & 0o7777
        }

        fn loose(path: &Path, mode: u32) {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
        }

        #[test]
        fn every_file_of_the_wallet_becomes_its_owners_alone() {
            let dir = tempfile::tempdir().expect("a folder");
            let base = dir.path().join("primary.wallet");
            let names = [
                "primary.wallet",
                "primary.wallet.keys",
                "primary.wallet.curvetree",
                "primary.wallet.pstore",
                "primary.wallet.pscan",
                "primary.wallet.pending",
                "primary.wallet.outcomes",
                "primary.wallet.multisig",
                "primary.wallet.keys.new",
                "primary.wallet.keys.bak",
            ];
            for name in names {
                let path = dir.path().join(name);
                std::fs::write(&path, b"x").expect("write");
                loose(&path, 0o664);
            }
            // The Tor directory has its own rule: this leaves its mode.
            let tor = dir.path().join("primary.wallet.tor");
            std::fs::create_dir(&tor).expect("mkdir");
            loose(&tor, 0o775);
            let other = dir.path().join("second.wallet.keys");
            std::fs::write(&other, b"x").expect("write");
            loose(&other, 0o664);

            keep_family_private(&base).expect("the sweep");

            for name in names {
                assert_eq!(mode(&dir.path().join(name)), 0o600, "{name}");
            }
            assert_eq!(mode(&tor), 0o775, "the Tor directory keeps its own rule");
            assert_eq!(mode(&other), 0o664, "another wallet's file is not touched");
        }

        /// A link at the Tor directory's name is left, and what it names is
        /// not changed. The sweep does not follow it and does not refuse the
        /// open: that name is the directory's, and a directory is not tightened
        /// here.
        #[test]
        fn a_link_at_the_tor_directorys_name_is_left() {
            let dir = tempfile::tempdir().expect("a folder");
            let base = dir.path().join("primary.wallet");
            let elsewhere = dir.path().join("somebody-elses");
            std::fs::create_dir(&elsewhere).expect("mkdir");
            std::fs::write(elsewhere.join("kept"), b"x").expect("write");
            loose(&elsewhere.join("kept"), 0o644);
            std::os::unix::fs::symlink(&elsewhere, dir.path().join("primary.wallet.tor"))
                .expect("a link");

            keep_family_private(&base).expect("the directory's name does not refuse");

            assert_eq!(mode(&elsewhere.join("kept")), 0o644);
        }

        /// A plain file sitting on the Tor directory's name is a file under
        /// the wallet's name, so it is made this account's alone.
        #[test]
        fn a_file_at_the_tor_directorys_name_is_tightened() {
            let dir = tempfile::tempdir().expect("a folder");
            let base = dir.path().join("primary.wallet");
            let file = dir.path().join("primary.wallet.tor");
            std::fs::write(&file, b"x").expect("write");
            loose(&file, 0o664);

            keep_family_private(&base).expect("the sweep");

            assert_eq!(mode(&file), 0o600);
        }

        #[test]
        fn a_link_at_one_of_the_wallets_names_refuses_and_its_target_is_unchanged() {
            let dir = tempfile::tempdir().expect("a folder");
            let base = dir.path().join("primary.wallet");
            let elsewhere = dir.path().join("somebody-elses");
            std::fs::write(&elsewhere, b"x").expect("write");
            loose(&elsewhere, 0o644);
            std::os::unix::fs::symlink(&elsewhere, dir.path().join("primary.wallet.curvetree"))
                .expect("a link");

            let refused = keep_family_private(&base).expect_err("a link is refused");

            assert!(
                matches!(
                    refused,
                    WalletFileError::NotPrivate {
                        file: FamilyFile::CurveTree,
                        cause: KeepError::NotPlain,
                    }
                ),
                "{refused:?}"
            );
            assert_eq!(mode(&elsewhere), 0o644);
        }

        #[test]
        fn a_link_beside_the_wallet_is_left_and_its_target_is_unchanged() {
            let dir = tempfile::tempdir().expect("a folder");
            let base = dir.path().join("primary.wallet");
            let elsewhere = dir.path().join("somebody-elses");
            std::fs::write(&elsewhere, b"x").expect("write");
            loose(&elsewhere, 0o644);
            std::os::unix::fs::symlink(&elsewhere, dir.path().join("primary.wallet.shortcut"))
                .expect("a link");

            keep_family_private(&base).expect("a file the wallet never reads does not refuse");

            assert_eq!(mode(&elsewhere), 0o644);
        }

        #[test]
        fn the_refusal_names_the_kind_and_no_part_of_the_path() {
            let dir = tempfile::tempdir().expect("a folder");
            let base = dir.path().join("primary.wallet");
            std::os::unix::fs::symlink(
                dir.path().join("nowhere"),
                dir.path().join("primary.wallet.keys"),
            )
            .expect("a link");

            let refused = keep_family_private(&base).expect_err("a link is refused");
            let said = format!("{refused} / {refused:?}");

            assert!(said.contains("keys"), "{said}");
            let folder = dir.path().to_string_lossy().into_owned();
            assert!(!said.contains(&folder), "{said}");
            assert!(!said.contains("primary"), "{said}");
        }

        #[test]
        fn a_wallet_with_no_loose_file_changes_nothing() {
            let dir = tempfile::tempdir().expect("a folder");
            let base = dir.path().join("primary.wallet");
            let keys = dir.path().join("primary.wallet.keys");
            std::fs::write(&keys, b"x").expect("write");
            loose(&keys, 0o400);

            keep_family_private(&base).expect("the sweep");

            assert_eq!(mode(&keys), 0o400, "a read-only keys file keeps its mode");
        }
    }
}
