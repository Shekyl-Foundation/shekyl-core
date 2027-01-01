// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Path rules for wallet files: companion names, and the default directory.
//!
//! [`COMPANIONS`] is every name that shares a wallet's base. The two a person
//! opens are the wallet file and its keys file:
//!
//! ```text
//! <base>.wallet.keys    ← the seed/capability file; written once at
//!                         creation, and again only on password rotation
//!                         or restore. Carries identity + settings.
//! <base>
//!   .wallet             ← the state file; rewritten on every auto-save.
//!                         Carries the ledger, bookkeeping, tx-meta, and
//!                         sync-state blocks inside a SWSP-framed
//!                         postcard payload.
//! ```
//!
//! Every other companion is the same base and a suffix, and that list is
//! what a reader of "every file of this wallet" takes.
//!
//! Every orchestrator entry point takes a single `base` path and this
//! module derives every companion path from it. Centralizing the rule
//! prevents the "some call sites use `.wallet.keys`, some use
//! `_keys.wallet`, some forget the dot" drift we saw in the Monero-
//! lineage codebase.
//!
//! # The derivation rule
//!
//! - `keys_path_from(base) = base + ".keys"`
//! - `state_path_from(base) = base`
//!
//! In other words, the user picks the `.wallet` path (the one they
//! actually want to `File → Open…` against), and the keys file is
//! always `<that>.keys`. Example:
//!
//! ```text
//! base               = /home/alice/wallets/primary.wallet
//! keys_path_from(..) = /home/alice/wallets/primary.wallet.keys
//! state_path_from(..)= /home/alice/wallets/primary.wallet
//! ```
//!
//! This matches the legacy Monero convention (`wallet` + `wallet.keys`)
//! so users migrating from pre-V3 builds have one less thing to
//! learn; the migration discontinuity is in the file *format*, not in
//! the file *naming*.
//!
//! # The default wallet directory
//!
//! [`wallet_dir_in`] names the directory a wallet binary uses when the
//! person names none: `wallets/<network>` in the per-account root, the
//! network's name from its row, mainnet included. In this tree
//! `shekyl-cli` is the caller. The GUI wallet takes the same function
//! up in its own repository.
//!
//! # What this module does not do
//!
//! It does not touch the filesystem. All functions are pure path
//! manipulation.

use std::path::{Path, PathBuf};

use crate::family::FamilyFile;
use crate::Network;

/// Extension suffix appended to the user-provided base path to derive
/// the keys-file path. Appended as raw bytes, not via `set_extension`,
/// so a base like `primary.wallet` becomes `primary.wallet.keys`
/// (rather than `primary.keys`, which `set_extension` would produce).
pub const KEYS_FILE_SUFFIX: &str = ".keys";

/// Derive the `.wallet.keys` companion path from a user-provided base.
/// The base is treated as the `.wallet` path; we append `".keys"` to
/// the full path including any extensions the user specified.
///
/// # Examples
///
/// ```
/// use shekyl_engine_file::paths::keys_path_from;
/// use std::path::Path;
/// assert_eq!(
///     keys_path_from(Path::new("/tmp/primary.wallet")),
///     Path::new("/tmp/primary.wallet.keys"),
/// );
/// // A base with no extension still works:
/// assert_eq!(
///     keys_path_from(Path::new("/tmp/primary")),
///     Path::new("/tmp/primary.keys"),
/// );
/// ```
pub fn keys_path_from(base: &Path) -> PathBuf {
    by_suffix(KEYS_FILE_SUFFIX).path(base)
}

/// The wallet file is the base itself: nothing follows its name.
const WALLET_FILE_SUFFIX: &str = "";

/// Derive the `.wallet` (state-file) path. The base, unchanged: the wallet
/// file's suffix is empty. Wrapped for symmetry with [`keys_path_from`].
pub fn state_path_from(base: &Path) -> PathBuf {
    by_suffix(WALLET_FILE_SUFFIX).path(base)
}

/// Extension suffix appended to the user-provided base path to derive
/// the FCMP++ curve-tree store path (CT-5). Appended as raw bytes (same
/// rule as [`KEYS_FILE_SUFFIX`]) so a base like `primary.wallet` becomes
/// `primary.wallet.curvetree`, keeping the store a visible sibling of the
/// `.wallet` / `.wallet.keys` pair rather than a hidden cache elsewhere.
pub const CURVE_TREE_STORE_SUFFIX: &str = ".curvetree";

/// Extension suffix for `P`'s serving body store (`WSS-Q1`(a)). Appended
/// as raw bytes so `primary.wallet` becomes `primary.wallet.pstore`.
pub const P_STORE_SUFFIX: &str = ".pstore";

/// Derive `P`'s body-store path from the `.wallet` base, sibling of
/// [`.curvetree`](CURVE_TREE_STORE_SUFFIX). Opened when a stake engine
/// spawns; a non-staker does not create the file.
///
/// # Examples
///
/// ```
/// use shekyl_engine_file::paths::p_store_path_from;
/// use std::path::Path;
/// assert_eq!(
///     p_store_path_from(Path::new("/tmp/primary.wallet")),
///     Path::new("/tmp/primary.wallet.pstore"),
/// );
/// ```
pub fn p_store_path_from(base: &Path) -> PathBuf {
    by_suffix(P_STORE_SUFFIX).path(base)
}

/// Derive the curve-tree store path from a user-provided base, per the
/// CT-5 engine-wiring design (`docs/design/CT5_ENGINE_WIRING.md` §3.1):
/// the `redb`-backed `shekyl_curve_tree::LeafStore` lives **beside the
/// wallet files**, sharing their base name. The base is the `.wallet`
/// path; we append [`CURVE_TREE_STORE_SUFFIX`] to the full path including
/// any extensions, exactly as [`keys_path_from`] does.
///
/// # Examples
///
/// ```
/// use shekyl_engine_file::paths::curve_tree_store_path_from;
/// use std::path::Path;
/// assert_eq!(
///     curve_tree_store_path_from(Path::new("/tmp/primary.wallet")),
///     Path::new("/tmp/primary.wallet.curvetree"),
/// );
/// ```
pub fn curve_tree_store_path_from(base: &Path) -> PathBuf {
    by_suffix(CURVE_TREE_STORE_SUFFIX).path(base)
}

/// Extension suffix appended to the base path to derive this wallet's **Tor
/// `DataDirectory`** (SH-2b-2). A directory rather than a file, and a sibling
/// of the rest of the cluster: `primary.wallet` → `primary.wallet.tor`.
pub const TOR_DATA_DIR_SUFFIX: &str = ".tor";

/// Derive this wallet's Tor `DataDirectory` from the base `.wallet` path.
///
/// # Why this is derived and not a setting
///
/// **DQ-T0.7's three placement requirements are satisfied by construction.**
/// That ruling requires a "wallet-adjacent, wallet-controlled,
/// non-world-writable" directory, held **persistently** across sessions —
/// the directory carries the entry-guard identity, and per-session rotation is
/// itself a deviation-from-defaults signature. Deriving from the wallet base
/// gives adjacency and per-wallet ownership for free; a configurable path lets
/// an operator put entry-guard state on a network share or in a world-readable
/// temp dir, with no compensating benefit.
///
/// **The stronger reason is linkage.** A shared Tor `DataDirectory` is a shared
/// entry-guard set, and shared guards link every persona served through them.
/// Two wallets pointed at one directory would be cross-linked *at the guard* —
/// the exact linkage the persona architecture exists to prevent. Per-wallet
/// derivation forecloses it structurally, where a configurable path actively
/// invites an operator to "save disk" by sharing one.
///
/// # Examples
///
/// ```
/// use shekyl_engine_file::paths::tor_data_dir_from;
/// use std::path::Path;
/// assert_eq!(
///     tor_data_dir_from(Path::new("/tmp/primary.wallet")),
///     Path::new("/tmp/primary.wallet.tor"),
/// );
/// ```
pub fn tor_data_dir_from(base: &Path) -> PathBuf {
    by_suffix(TOR_DATA_DIR_SUFFIX).path(base)
}

/// Extension suffix appended to the base path to derive the `P`-isolated
/// archival-scan state path (2d-1 SP-5). Appended as raw bytes (same rule as
/// [`KEYS_FILE_SUFFIX`]) so a base like `primary.wallet` becomes
/// `primary.wallet.pscan` — a visible sibling of the `.wallet` / `.wallet.keys`
/// pair, structurally separate from the principal ledger (the firewall keeps the
/// `P` scan state out of the principal state file).
pub const PSCAN_STATE_SUFFIX: &str = ".pscan";

/// Derive the `.wallet.pscan` `P`-scan state path from a user-provided base, the
/// same way [`keys_path_from`] / [`curve_tree_store_path_from`] do (append to the
/// full base, not `set_extension`).
///
/// # Examples
///
/// ```
/// use shekyl_engine_file::paths::pscan_state_path_from;
/// use std::path::Path;
/// assert_eq!(
///     pscan_state_path_from(Path::new("/tmp/primary.wallet")),
///     Path::new("/tmp/primary.wallet.pscan"),
/// );
/// ```
pub fn pscan_state_path_from(base: &Path) -> PathBuf {
    by_suffix(PSCAN_STATE_SUFFIX).path(base)
}

/// Extension suffix appended to the base path to derive the `P`-isolated
/// pending-bond-post path (WI-2 D-A4, `ARCHIVAL_BOND_WI2_ASSEMBLY.md` §3.5).
/// Appended as raw bytes (same rule as [`KEYS_FILE_SUFFIX`]) so a base like
/// `primary.wallet` becomes `primary.wallet.pending` — a sibling of
/// `.wallet.pscan`, deliberately a *separate* sealed file because its writer
/// (the bond-assemble path) is not the pscan task's single-flight loop.
pub const PENDING_POST_SUFFIX: &str = ".pending";

/// Derive the `.wallet.pending` pending-bond-post path from a user-provided
/// base, the same way [`pscan_state_path_from`] does (append to the full
/// base, not `set_extension`).
///
/// # Examples
///
/// ```
/// use shekyl_engine_file::paths::pending_post_path_from;
/// use std::path::Path;
/// assert_eq!(
///     pending_post_path_from(Path::new("/tmp/primary.wallet")),
///     Path::new("/tmp/primary.wallet.pending"),
/// );
/// ```
pub fn pending_post_path_from(base: &Path) -> PathBuf {
    by_suffix(PENDING_POST_SUFFIX).path(base)
}

/// Extension suffix appended to the base path to derive the staking endings'
/// path: how the records `.wallet.pending` held ended. Its own file because
/// the pending file goes when nothing in it is live (Rick, 2026-12-19).
pub const STAKING_OUTCOMES_SUFFIX: &str = ".outcomes";

/// Derive the `.wallet.outcomes` path from a user-provided base, the same
/// way [`pending_post_path_from`] does.
///
/// ```
/// use shekyl_engine_file::paths::staking_outcomes_path_from;
/// use std::path::Path;
/// assert_eq!(
///     staking_outcomes_path_from(Path::new("/tmp/primary.wallet")),
///     Path::new("/tmp/primary.wallet.outcomes"),
/// );
/// ```
pub fn staking_outcomes_path_from(base: &Path) -> PathBuf {
    by_suffix(STAKING_OUTCOMES_SUFFIX).path(base)
}

/// Extension suffix appended to the base path to derive a group wallet's
/// ceremony-records path (`.wallet.multisig`, R-30). Appended as raw bytes
/// (same rule as [`KEYS_FILE_SUFFIX`]) so a base like `group.wallet`
/// becomes `group.wallet.multisig`, a visible sibling of the `.wallet` /
/// `.wallet.keys` pair.
pub const MULTISIG_STATE_SUFFIX: &str = ".multisig";

/// Derive the `.wallet.multisig` path from a user-provided base, the same
/// way [`pscan_state_path_from`] does (append to the full base, never
/// replace an extension).
///
/// ```
/// use std::path::Path;
/// use shekyl_engine_file::paths::multisig_state_path_from;
/// assert_eq!(
///     multisig_state_path_from(Path::new("/tmp/group.wallet")),
///     Path::new("/tmp/group.wallet.multisig"),
/// );
/// ```
pub fn multisig_state_path_from(base: &Path) -> PathBuf {
    by_suffix(MULTISIG_STATE_SUFFIX).path(base)
}

/// Extension suffix appended to the base path to derive the transaction-key
/// store's path (`.wallet.txkeys`): the keys of the transactions the wallet
/// sent, sealed, one record per send, written only by the key actor (Rick,
/// 2026-12-29; [`crate::tx_key_store`]). Appended as raw bytes (same rule as
/// [`KEYS_FILE_SUFFIX`]) so a base like `primary.wallet` becomes
/// `primary.wallet.txkeys`.
pub const TX_KEYS_SUFFIX: &str = ".txkeys";

/// Derive the `.wallet.txkeys` path from a user-provided base, the same way
/// [`pscan_state_path_from`] does (append to the full base, never replace an
/// extension).
///
/// ```
/// use std::path::Path;
/// use shekyl_engine_file::paths::txkeys_path_from;
/// assert_eq!(
///     txkeys_path_from(Path::new("/tmp/primary.wallet")),
///     Path::new("/tmp/primary.wallet.txkeys"),
/// );
/// ```
pub fn txkeys_path_from(base: &Path) -> PathBuf {
    by_suffix(TX_KEYS_SUFFIX).path(base)
}

/// What a wallet's companion is on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompanionShape {
    /// One of the wallet's files, by what it holds.
    File(FamilyFile),
    /// The wallet's Tor data directory ([`tor_data_dir_from`]).
    Directory,
}

/// What a create does with a companion a deleted wallet left at the same base.
///
/// The create matches every variant, so a new one does not compile until the
/// create performs it. A variant is only an action that create takes. A check
/// that runs somewhere else is named on the row, not as a variant this match
/// would leave empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtCreate {
    /// A file already there refuses the create, and nothing is removed. The
    /// keys file ([`crate::WalletFileError::KeysFileAlreadyExists`]).
    Refused,
    /// Removed before the new wallet writes anything. A directory goes with
    /// everything in it. A link or a file at its name is removed and not
    /// followed.
    Removed,
    /// Not removed, and not a refusal. The row says who, if anyone, acts on it.
    Untouched,
}

/// One name that follows a wallet's base, and what it is.
#[derive(Debug, Clone, Copy)]
pub struct Companion {
    /// What follows the wallet file's name; empty for the wallet file.
    pub suffix: &'static str,
    /// A file of the wallet's, or its Tor directory.
    pub shape: CompanionShape,
    /// What a create does with one already there.
    pub at_create: AtCreate,
}

impl Companion {
    /// This companion's path for `base`: the base with [`Self::suffix`] appended.
    ///
    /// Appended as raw bytes, never via `set_extension`, so `primary.wallet`
    /// stays `primary.wallet` and then the suffix.
    #[must_use]
    pub fn path(self, base: &Path) -> PathBuf {
        append(base, self.suffix)
    }
}

/// The row whose suffix is `suffix`. Every suffix this module publishes is a
/// row; a path function calls this rather than appending on its own.
fn by_suffix(suffix: &str) -> Companion {
    COMPANIONS
        .into_iter()
        .find(|companion| companion.suffix == suffix)
        .expect("every companion suffix is a row of COMPANIONS")
}

/// Append `suffix` to `base` as raw bytes. The empty suffix is the base.
fn append(base: &Path, suffix: &str) -> PathBuf {
    let mut name = base.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// Every name that shares a wallet's base, in one list: the wallet file
/// and each file and directory beside it whose name is the wallet file's
/// name and a suffix.
///
/// A create ([`AtCreate`]) refuses, removes, or leaves each leftover by its
/// row. The sweep that makes the wallet's files private
/// ([`crate::family`]) classifies a name by its row. A person moving a
/// wallet closes it and renames every one of these
/// (`docs/USER_GUIDE.md`, "Moving a wallet"); that section is checked
/// against this list. A new [`FamilyFile`] does not compile into the
/// exhaustiveness walk until it has a row here.
pub const COMPANIONS: [Companion; 10] = [
    // One already there refuses the create.
    Companion {
        suffix: KEYS_FILE_SUFFIX,
        shape: CompanionShape::File(FamilyFile::Keys),
        at_create: AtCreate::Refused,
    },
    // The create writes this path.
    Companion {
        suffix: WALLET_FILE_SUFFIX,
        shape: CompanionShape::File(FamilyFile::Wallet),
        at_create: AtCreate::Untouched,
    },
    // The engine checks it before create, and keeps it only when it opens
    // under the new wallet's seal key (Rick, 2026-12-29).
    Companion {
        suffix: TX_KEYS_SUFFIX,
        shape: CompanionShape::File(FamilyFile::TxKeys),
        at_create: AtCreate::Untouched,
    },
    // Sealed under the old wallet's keys, which the new wallet could never open.
    Companion {
        suffix: PSCAN_STATE_SUFFIX,
        shape: CompanionShape::File(FamilyFile::PScan),
        at_create: AtCreate::Removed,
    },
    Companion {
        suffix: PENDING_POST_SUFFIX,
        shape: CompanionShape::File(FamilyFile::Pending),
        at_create: AtCreate::Removed,
    },
    Companion {
        suffix: STAKING_OUTCOMES_SUFFIX,
        shape: CompanionShape::File(FamilyFile::Outcomes),
        at_create: AtCreate::Removed,
    },
    Companion {
        suffix: MULTISIG_STATE_SUFFIX,
        shape: CompanionShape::File(FamilyFile::Multisig),
        at_create: AtCreate::Removed,
    },
    Companion {
        suffix: P_STORE_SUFFIX,
        shape: CompanionShape::File(FamilyFile::PStore),
        at_create: AtCreate::Removed,
    },
    // Chain data. A new wallet opens the store the old one built.
    Companion {
        suffix: CURVE_TREE_STORE_SUFFIX,
        shape: CompanionShape::File(FamilyFile::CurveTree),
        at_create: AtCreate::Untouched,
    },
    // Entry guards. A new wallet that inherited them would be linked to the
    // old one ([`tor_data_dir_from`]; Rick, 2026-12-31).
    Companion {
        suffix: TOR_DATA_DIR_SUFFIX,
        shape: CompanionShape::Directory,
        at_create: AtCreate::Removed,
    },
];

/// The wallet directory's name inside the per-account root (rule 83 IG-13).
pub const WALLET_DIR_NAME: &str = "wallets";

/// The default wallet directory for `network` inside the per-account root
/// `root` (`shekyl_os_account::per_account_root`): `wallets/<network>`, the
/// network's name from its row, so wallets on different networks never
/// share a directory. Where a wallet binary keeps its wallets when the
/// person names no other place; `shekyl-cli` and the GUI wallet read it
/// here. A directory the person names is taken as given, never joined.
#[must_use]
pub fn wallet_dir_in(root: &Path, network: Network) -> PathBuf {
    root.join(WALLET_DIR_NAME).join(network.name())
}

/// The extension of a wallet's state file, `<name>.wallet` (the keys file
/// is that path plus [`KEYS_FILE_SUFFIX`]). A wallet binary knows a wallet
/// by its name in one directory.
pub const WALLET_FILE_EXTENSION: &str = "wallet";

/// The base path of the wallet `name` in `wallet_dir`:
/// `<wallet_dir>/<name>.wallet`.
#[must_use]
pub fn wallet_base_in(wallet_dir: &Path, name: &str) -> PathBuf {
    wallet_dir.join(format!("{name}.{WALLET_FILE_EXTENSION}"))
}

/// `file` as the folder and name of a wallet: `<folder>/<name>.wallet`,
/// the inverse of [`wallet_base_in`]. `None` for any other shape, so the
/// `wallet-file` option is refused rather than read as something else.
#[must_use]
pub fn wallet_file_parts(file: &Path) -> Option<(PathBuf, String)> {
    if file.extension()?.to_str()? != WALLET_FILE_EXTENSION {
        return None;
    }
    let name = file.file_stem()?.to_str()?;
    if name.is_empty() {
        return None;
    }
    Some((file.parent()?.to_path_buf(), name.to_owned()))
}

#[cfg(test)]
mod tests {
    /// A wallet's base path and its parts are each other's inverse, and a
    /// path of another shape is no wallet.
    #[test]
    fn a_wallet_file_is_its_folder_and_name() {
        use super::{wallet_base_in, wallet_file_parts};
        use std::path::Path;
        let dir = Path::new("/srv/wallets/testnet");
        let base = wallet_base_in(dir, "seed");
        assert_eq!(base, Path::new("/srv/wallets/testnet/seed.wallet"));
        assert_eq!(
            wallet_file_parts(&base),
            Some((dir.to_path_buf(), "seed".to_owned()))
        );
        assert_eq!(wallet_file_parts(Path::new("/srv/seed.keys")), None);
        assert_eq!(wallet_file_parts(Path::new("/srv/.wallet")), None);
        assert_eq!(wallet_file_parts(Path::new("/srv/seed")), None);
    }

    /// Two wallets must never derive the same Tor directory: a shared
    /// `DataDirectory` is a shared entry-guard set, which links every persona
    /// served through it.
    #[test]
    fn distinct_wallets_derive_distinct_tor_dirs() {
        use super::tor_data_dir_from;
        assert_ne!(
            tor_data_dir_from(Path::new("/w/main.wallet")),
            tor_data_dir_from(Path::new("/w/second.wallet")),
        );
    }

    /// The tor directory is a sibling of the rest of the cluster, appended to
    /// the full base exactly as every other data companion is.
    #[test]
    fn tor_dir_joins_the_companion_family() {
        use super::{curve_tree_store_path_from, keys_path_from, tor_data_dir_from};
        let base = Path::new("/w/primary.wallet");
        assert_eq!(tor_data_dir_from(base), Path::new("/w/primary.wallet.tor"));
        assert_eq!(
            tor_data_dir_from(base).parent(),
            keys_path_from(base).parent()
        );
        assert_eq!(
            tor_data_dir_from(base).parent(),
            curve_tree_store_path_from(base).parent(),
        );
    }

    use super::*;

    #[test]
    fn keys_path_appends_suffix() {
        assert_eq!(
            keys_path_from(Path::new("/tmp/a.wallet")),
            Path::new("/tmp/a.wallet.keys"),
        );
    }

    #[test]
    fn keys_path_is_not_set_extension() {
        // set_extension would drop ".wallet" and give us "/tmp/a.keys";
        // we want to preserve it.
        let got = keys_path_from(Path::new("/tmp/a.wallet"));
        assert_ne!(got, Path::new("/tmp/a.keys"));
    }

    #[test]
    fn keys_path_on_extensionless_base() {
        assert_eq!(
            keys_path_from(Path::new("/tmp/primary")),
            Path::new("/tmp/primary.keys"),
        );
    }

    #[test]
    fn state_path_is_identity() {
        let p = Path::new("/tmp/a.wallet");
        assert_eq!(state_path_from(p), p);
    }

    #[test]
    fn keys_and_state_paths_are_siblings() {
        let base = Path::new("/home/alice/wallets/x.wallet");
        let k = keys_path_from(base);
        let s = state_path_from(base);
        assert_eq!(k.parent(), s.parent());
    }

    #[test]
    fn curve_tree_path_appends_suffix() {
        assert_eq!(
            curve_tree_store_path_from(Path::new("/tmp/a.wallet")),
            Path::new("/tmp/a.wallet.curvetree"),
        );
    }

    #[test]
    fn curve_tree_path_is_not_set_extension() {
        // set_extension would drop ".wallet" and give "/tmp/a.curvetree";
        // we preserve the full base, as for the keys file.
        let got = curve_tree_store_path_from(Path::new("/tmp/a.wallet"));
        assert_ne!(got, Path::new("/tmp/a.curvetree"));
    }

    #[test]
    fn curve_tree_store_is_sibling_of_wallet_files() {
        let base = Path::new("/home/alice/wallets/x.wallet");
        let k = keys_path_from(base);
        let s = state_path_from(base);
        let c = curve_tree_store_path_from(base);
        assert_eq!(c.parent(), s.parent());
        assert_eq!(c.parent(), k.parent());
    }

    #[test]
    fn p_store_path_appends_suffix() {
        assert_eq!(
            p_store_path_from(Path::new("/tmp/a.wallet")),
            Path::new("/tmp/a.wallet.pstore"),
        );
    }

    #[test]
    fn p_store_is_sibling_of_wallet_files() {
        let base = Path::new("/home/alice/wallets/x.wallet");
        assert_eq!(
            p_store_path_from(base).parent(),
            state_path_from(base).parent()
        );
    }

    /// Each companion's path is its base plus its suffix, and no two share a
    /// path. Red edit: give two rows the same suffix.
    #[test]
    fn every_companion_path_is_the_base_plus_its_suffix() {
        let base = Path::new("/w/primary.wallet");
        let mut paths = std::collections::BTreeSet::new();
        for companion in COMPANIONS {
            let mut expected = base.as_os_str().to_owned();
            expected.push(companion.suffix);
            let path = companion.path(base);
            assert_eq!(path, PathBuf::from(expected), "{companion:?}");
            assert!(paths.insert(path), "{companion:?} is listed twice");
        }
    }

    /// The keys file is the one leftover that refuses a create. Red edit: mark
    /// a second row [`AtCreate::Refused`].
    #[test]
    fn the_keys_file_is_the_one_a_create_refuses() {
        let refused: Vec<_> = COMPANIONS
            .iter()
            .filter(|companion| companion.at_create == AtCreate::Refused)
            .collect();
        assert_eq!(refused.len(), 1);
        assert!(matches!(
            refused[0].shape,
            CompanionShape::File(FamilyFile::Keys)
        ));
    }

    /// The operator's move table names every companion, so a row added here
    /// and not there fails. Red edit: drop one name from "Moving a wallet".
    #[test]
    fn the_user_guide_names_every_companion() {
        let guide = include_str!("../../../docs/USER_GUIDE.md");
        let after = guide
            .split_once("### Moving a wallet")
            .expect("the section")
            .1;
        let section = after.split_once("\n---").expect("the section ends").0;
        for companion in COMPANIONS {
            let named = format!("`<name>.wallet{}`", companion.suffix);
            assert!(
                section.contains(&named),
                "{named} is missing from Moving a wallet"
            );
        }
    }

    /// The Tor directory is the one directory; every other companion is one
    /// of the wallet's files, each kind once.
    #[test]
    fn every_companion_but_the_tor_directory_is_a_file_of_its_own_kind() {
        let mut kinds = Vec::new();
        for companion in COMPANIONS {
            match companion.shape {
                CompanionShape::File(kind) => kinds.push(kind.name()),
                CompanionShape::Directory => {
                    assert_eq!(companion.suffix, TOR_DATA_DIR_SUFFIX);
                }
            }
        }
        let listed = kinds.len();
        kinds.sort_unstable();
        kinds.dedup();
        assert_eq!(kinds.len(), listed);
        assert_eq!(listed, COMPANIONS.len() - 1);
    }

    /// The default wallet directory is `wallets/<network>` in the per-account
    /// root for every network, mainnet included, pinned by name as the
    /// wallets lay it out rather than recomputed from the row. Red edit: the
    /// daemon's data subdirectory (`Network::subdirectory`), which names no
    /// directory for mainnet, puts mainnet's wallets beside the others'.
    #[test]
    fn every_network_has_its_own_wallet_directory() {
        let root = Path::new("root");
        for (network, name) in [
            (Network::Mainnet, "mainnet"),
            (Network::Testnet, "testnet"),
            (Network::Stagenet, "stagenet"),
            (Network::Regtest, "regtest"),
        ] {
            assert_eq!(
                wallet_dir_in(root, network),
                root.join("wallets").join(name),
                "{network:?}"
            );
        }
    }
}
