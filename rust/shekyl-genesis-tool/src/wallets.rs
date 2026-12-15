// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Fresh-entropy genesis wallet ceremony (`geblock gen-wallets`).
//!
//! One pathway on every network (`NETWORK_IDENTITY.md` NI-R7): each wallet
//! is 32 bytes of fresh `OsRng` entropy, written down as its 24 BIP-39
//! words, and derived through `account_from_seed` under the network's
//! name. This mirrors the (private) `shekyl-wallet-rpc`
//! `generate_seed_material` shape; the entropy is zeroized after use.
//!
//! Seeds are shown exactly once, in the custody files written here — there
//! is no re-export path anywhere in the stack. Custody files are 0600,
//! never overwritten, and refused inside any git worktree so secret
//! material cannot end up committed by accident.
//!
//! The operator names one uniform cohort ([`Cohort`]): how many wallets,
//! what genesis pays each, and the label the published file gives them.
//! The recipients file is the allocation and may mix cohorts; a ceremony
//! makes one. [`Cohort::new`] is the only door onto that set. It refuses a
//! count genesis cannot pay and an amount sum that overflows, with the
//! same sum the recipients file uses ([`crate::recipients::checked_recipient_sum`]),
//! before any seed is drawn and before any directory is created.
//! [`Ceremony`] binds the cohort to the wallets that draw produced, so the
//! files that get written are the set that was checked.
//!
//! The full set is written to a sibling staging directory and published
//! with a single `rename(staging → out_dir)` so a failure never leaves a
//! partial seed set at the operator's final path (and never wipes
//! un-promoted seeds after some finals already exist).

use std::io::Write as _;
use std::iter::repeat_n;
use std::path::{Path, PathBuf};

use rand::rngs::OsRng;
use rand::RngCore;
use shekyl_address::{Network, ShekylAddress};
use shekyl_crypto_pq::account::{account_from_seed, SEED_BYTES};
use shekyl_crypto_pq::bip39::mnemonic_from_entropy;
use shekyl_units::AtomicUnits;
use shekyl_wire::transaction::MAX_OUTPUTS;
use zeroize::Zeroizing;

use crate::recipients::{checked_recipient_sum, RecipientEntry, RecipientsFile};
use crate::{invalid, GenesisToolError};

/// One uniform cohort a ceremony mints. Private fields: an unvalidated
/// count or amount cannot reach entropy or disk. The amount is
/// [`AtomicUnits`] inside the cohort; `amount_atomic` on [`Cohort::new`]
/// and [`Cohort::amount_atomic`] are the CLI and JSON edges.
pub struct Cohort {
    /// How many wallets. `1..=MAX_OUTPUTS` — one output per wallet.
    count: usize,
    /// What genesis pays each wallet.
    amount: AtomicUnits,
    /// The published label stem. Wallet `n` is labelled `"<label> <n>"`.
    label: String,
}

impl Cohort {
    /// A cohort genesis can pay.
    ///
    /// `count` is `1..=`[`MAX_OUTPUTS`]. The amount sum is
    /// [`checked_recipient_sum`] over `count` copies of `amount_atomic` —
    /// the file's fold, not a separate product, because a product and a
    /// fold can disagree about overflow and the file's amounts are not
    /// uniform. `amount_atomic` is the `--amount-atomic` / JSON edge
    /// ([`AtomicUnits::from_raw`]).
    ///
    /// # Errors
    ///
    /// The count is outside `1..=MAX_OUTPUTS`, or the sum overflows `u64`.
    pub fn new(count: usize, amount_atomic: u64, label: String) -> Result<Self, GenesisToolError> {
        if !(1..=MAX_OUTPUTS).contains(&count) {
            return Err(invalid(format!(
                "{count} wallets; a ceremony makes 1 to {MAX_OUTPUTS} \
                 (genesis pays each one output, and a transaction carries at most {MAX_OUTPUTS})"
            )));
        }
        let amount = AtomicUnits::from_raw(amount_atomic);
        // Count is already bounded, so this iterates at most MAX_OUTPUTS.
        checked_recipient_sum(repeat_n(amount, count))?;
        Ok(Self {
            count,
            amount,
            label,
        })
    }

    /// How many wallets this cohort mints.
    pub fn count(&self) -> usize {
        self.count
    }

    /// Atomic units, at the JSON edge (`RecipientEntry::amount_atomic`).
    pub fn amount_atomic(&self) -> u64 {
        self.amount.to_raw()
    }

    /// The label stem the operator gave.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// The skeleton's label for wallet `index` (1-based): `"{label} {index}"`.
    ///
    /// The custody-file header is a different line (`"{label} #{index}"`)
    /// and is not this string: existing ceremony files use the `#` form.
    pub fn wallet_label(&self, index: u32) -> String {
        format!("{} {index}", self.label)
    }
}

/// Seed backup material, captured at generation (the only time it exists):
/// the wallet's 24 BIP-39 words. The library writes it; the binary never
/// sees it.
pub(crate) struct SeedBackup(pub Zeroizing<String>);

/// One freshly generated genesis wallet.
pub struct GeneratedWallet {
    /// 1-based wallet index within this ceremony run.
    pub index: u32,
    /// Full canonical address string.
    pub address: String,
    /// The seed backup. Written by [`Ceremony::publish`]; not visible to
    /// the `geblock` binary.
    pub(crate) backup: SeedBackup,
}

/// A ceremony that has drawn its seeds: the network, the cohort that
/// authorized the draw, and the wallets that draw produced.
///
/// Dropping this value drops the only copy of the seeds. [`Self::publish`]
/// is what writes them.
#[must_use = "the seeds exist only in this value until publish writes them"]
pub struct Ceremony {
    network: Network,
    cohort: Cohort,
    wallets: Vec<GeneratedWallet>,
}

impl Ceremony {
    /// Draw fresh entropy for `cohort` on `network`.
    ///
    /// The cohort is already a set genesis can pay, so this is the first
    /// moment any seed exists. A later failure drops the seeds with their
    /// [`zeroize::Zeroizing`] buffers; nothing has been written.
    ///
    /// # Errors
    ///
    /// A wallet's address does not round-trip for `network`.
    pub fn generate(network: Network, cohort: Cohort) -> Result<Self, GenesisToolError> {
        let mut seeds = Vec::with_capacity(cohort.count);
        for _ in 0..cohort.count {
            let mut seed = Zeroizing::new([0u8; SEED_BYTES]);
            OsRng.fill_bytes(seed.as_mut());
            seeds.push(seed);
        }
        let wallets = wallets_from_seeds(network, &seeds)?;
        assert_eq!(
            wallets.len(),
            cohort.count,
            "wallets_from_seeds returns one wallet per seed, and the cohort named that count"
        );
        Ok(Self {
            network,
            cohort,
            wallets,
        })
    }

    /// The wallets this ceremony drew, in output order.
    pub fn wallets(&self) -> &[GeneratedWallet] {
        &self.wallets
    }

    /// The cohort that authorized the draw.
    pub fn cohort(&self) -> &Cohort {
        &self.cohort
    }

    /// Write per-wallet custody files (0600, never overwritten) and a
    /// ready-to-commit recipients-JSON skeleton: each address and the
    /// amount it is paid, no secrets. Returns the skeleton path under the
    /// published `out_dir`.
    ///
    /// Publish is atomic on the common path:
    /// 1. refuse any git worktree (before creating anything);
    /// 2. require `out_dir` does not already exist;
    /// 3. write the full set into a sibling staging directory;
    /// 4. `rename(staging → out_dir)` — one filesystem operation; either the
    ///    complete ceremony appears at `out_dir` or nothing does.
    ///
    /// Cross-device fallback (rare for offline ceremony media): create `out_dir`,
    /// copy the full tree, wipe staging only after every copy succeeds. A mid-copy
    /// failure removes the incomplete `out_dir` and **leaves staging intact** so
    /// seeds are never destroyed after a partial publish.
    pub fn publish(&self, dir: &Path) -> Result<PathBuf, GenesisToolError> {
        publish_ceremony(dir, self)
    }
}

/// The wallets `seeds` give on `net`, one per seed, in order: what
/// [`Ceremony::generate`] does with its fresh entropy, and what a fixture
/// with committed test seeds (regtest's recipients, NI-R11) does with its
/// own. The fixture path is not a ceremony: regtest's seeds are committed
/// and its amount lives on the fixture, so it does not pass through
/// [`Cohort`]. Every address is round-tripped through
/// [`ShekylAddress::decode_for_network`] before being returned.
pub fn wallets_from_seeds(
    net: Network,
    seeds: &[Zeroizing<[u8; SEED_BYTES]>],
) -> Result<Vec<GeneratedWallet>, GenesisToolError> {
    let mut out = Vec::with_capacity(seeds.len());
    for (seed, index) in seeds.iter().zip(1u32..) {
        let words = Zeroizing::new(
            mnemonic_from_entropy(seed)
                .map_err(|e| invalid(format!("mnemonic_from_entropy: {e:?}")))?,
        );
        let (_master, blob) =
            account_from_seed(seed, net).map_err(|e| invalid(format!("account: {e:?}")))?;
        let backup = SeedBackup(words);

        let address = blob
            .to_address(net)
            .encode()
            .map_err(|e| invalid(format!("wallet {index} address encode: {e:?}")))?;

        // Round-trip before anything is written: a wrong-network or truncated
        // address must fail here, not at chain launch.
        ShekylAddress::decode_for_network(&address, net)
            .map_err(|e| invalid(format!("wallet {index} address round-trip: {e:?}")))?;

        out.push(GeneratedWallet {
            index,
            address,
            backup,
        });
        // `blob` (AllKeysBlob) is ZeroizeOnDrop; secrets are wiped here.
    }
    Ok(out)
}

/// Absolute path for `dir` without requiring the leaf to exist.
fn absolute_path(dir: &Path) -> Result<PathBuf, GenesisToolError> {
    if dir.is_absolute() {
        Ok(dir.to_path_buf())
    } else {
        let cwd = std::env::current_dir()
            .map_err(|e| invalid(format!("cannot resolve current directory: {e}")))?;
        Ok(cwd.join(dir))
    }
}

/// Refuse any output directory that sits inside a git checkout or worktree —
/// custody files hold seed material and must never be committable.
///
/// Does **not** require `dir` to exist: the nearest existing ancestor is
/// canonicalized and walked, so a missing path inside a repo is refused
/// before anything is created on disk.
fn refuse_git_worktree(dir: &Path) -> Result<(), GenesisToolError> {
    let abs = absolute_path(dir)?;

    // Walk up until we hit an existing path (or the root).
    let mut probe = abs.as_path();
    while !probe.exists() {
        probe = probe.parent().ok_or_else(|| {
            invalid(format!(
                "cannot resolve parent of non-existent path {}",
                abs.display()
            ))
        })?;
    }
    let canonical = probe
        .canonicalize()
        .map_err(|e| invalid(format!("cannot canonicalize {}: {e}", probe.display())))?;

    for ancestor in canonical.ancestors() {
        // `.git` is a directory in a primary checkout and a file in a linked
        // worktree; either form marks the tree as committable territory.
        if ancestor.join(".git").exists() {
            return Err(invalid(format!(
                "refusing to write custody files inside a git tree ({} has a .git); \
                 choose an out-dir on user-secured storage outside any repository",
                ancestor.display()
            )));
        }
    }
    Ok(())
}

/// Final custody filename for wallet `index` on `net`.
fn custody_filename(net: Network, index: u32) -> String {
    format!("genesis-wallet-{}-{:02}.txt", net.name(), index)
}

/// Final recipients-skeleton filename for `net`.
fn skeleton_filename(net: Network) -> String {
    format!("genesis_recipients.{}.json", net.name())
}

/// Create a directory with mode `0700` on Unix (owner-only). On non-Unix the
/// platform default is used — production ceremony storage is Unix offline
/// media; the cfg keeps the workspace building on Windows CI.
fn create_dir_private(path: &Path, recursive: bool) -> Result<(), GenesisToolError> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(recursive);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .map_err(|e| invalid(format!("cannot create {}: {e}", path.display())))
}

/// Open a new file for writing with mode `0600` on Unix (owner read/write).
fn open_file_private(path: &Path) -> Result<std::fs::File, GenesisToolError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
        .map_err(|e| invalid(format!("cannot create {}: {e}", path.display())))
}

/// Remove a staging (or incomplete publish) directory; best-effort.
///
/// Failures are silent: the house "no debug macros in production library
/// Rust" gate forbids `eprintln!` here, and after a successful
/// `rename(staging → out_dir)` the staging path is already empty of
/// secrets. After a failed write the caller's primary `Err` is what the
/// operator acts on; a leftover `.*.geblock-staging-*` dir is still
/// discoverable by name if the wipe itself fails.
fn wipe_staging(staging: &Path) {
    drop(std::fs::remove_dir_all(staging));
}

/// Write the complete ceremony set into `staging` (must already exist, empty).
fn write_ceremony_tree(staging: &Path, ceremony: &Ceremony) -> Result<(), GenesisToolError> {
    let net = ceremony.network;
    let net_name = net.name();
    let role = ceremony.cohort.label();

    for w in &ceremony.wallets {
        let path = staging.join(custody_filename(net, w.index));
        let mut file = open_file_private(&path)?;

        let seed_value: &str = &w.backup.0;
        let body = Zeroizing::new(format!(
            "Shekyl genesis wallet — {net_name} {role} #{index}\n\
             \n\
             This file is the ONLY copy of this wallet's seed. It was shown once at\n\
             generation and cannot be re-exported by any tool in the stack. Store it\n\
             offline (paper / HSM). Anyone holding the seed controls the funds.\n\
             \n\
             address: {address}\n\
             \n\
             seed (24 BIP-39 words):\n{seed_value}\n",
            index = w.index,
            address = w.address,
        ));
        file.write_all(body.as_bytes())
            .map_err(|e| invalid(format!("write {}: {e}", path.display())))?;
    }

    let skeleton = RecipientsFile {
        network: net_name.to_owned(),
        recipients: ceremony
            .wallets
            .iter()
            .map(|w| RecipientEntry {
                label: ceremony.cohort.wallet_label(w.index),
                address: w.address.clone(),
                amount_atomic: ceremony.cohort.amount_atomic(),
            })
            .collect(),
    };
    let skel_path = staging.join(skeleton_filename(net));
    let mut file = open_file_private(&skel_path)?;
    let mut body = serde_json::to_string_pretty(&skeleton)?;
    body.push('\n');
    file.write_all(body.as_bytes())
        .map_err(|e| invalid(format!("write {}: {e}", skel_path.display())))?;
    Ok(())
}

/// True when `rename` failed because the paths are on different mount points.
fn is_cross_device(err: &std::io::Error) -> bool {
    // Linux/macOS: EXDEV. Windows: ERROR_NOT_SAME_DEVICE (17) sometimes
    // surfaces as Other; we also match the raw os error where available.
    err.raw_os_error() == Some(18) /* EXDEV on Linux/macOS */
        || err.kind() == std::io::ErrorKind::CrossesDevices
}

/// Copy every entry of a fully-written staging tree into an empty `dest`.
/// Used only when same-FS `rename(staging → dest)` is unavailable (EXDEV).
/// On any failure the caller must remove `dest` and leave `staging` intact.
fn copy_tree_into(staging: &Path, dest: &Path) -> Result<(), GenesisToolError> {
    let entries = std::fs::read_dir(staging)
        .map_err(|e| invalid(format!("read staging {}: {e}", staging.display())))?;
    for entry in entries {
        let entry = entry.map_err(|e| invalid(format!("read staging entry: {e}")))?;
        let from = entry.path();
        let to = dest.join(entry.file_name());
        std::fs::copy(&from, &to)
            .map_err(|e| invalid(format!("copy {} → {}: {e}", from.display(), to.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // `copy` does not preserve our 0600; re-apply owner-only.
            std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| invalid(format!("chmod {}: {e}", to.display())))?;
        }
    }
    Ok(())
}

/// The directory steps of [`Ceremony::publish`]. The cohort was checked
/// before the seeds existed; this function does not re-decide the count
/// or the sum.
fn publish_ceremony(dir: &Path, ceremony: &Ceremony) -> Result<PathBuf, GenesisToolError> {
    let net = ceremony.network;

    // (1) Refuse before any mkdir.
    refuse_git_worktree(dir)?;

    // (2) Atomic publish requires a vacant final path — no merge into a
    // pre-existing directory (that path re-introduces partial-promote races).
    if dir.exists() {
        return Err(invalid(format!(
            "out-dir {} already exists; pass a new path so the ceremony can \
             publish the full wallet set in one rename (refusing to merge into \
             an existing directory)",
            dir.display()
        )));
    }

    let abs_out = absolute_path(dir)?;
    let parent = abs_out.parent().ok_or_else(|| {
        invalid(format!(
            "out-dir {} has no parent directory",
            abs_out.display()
        ))
    })?;
    if !parent.exists() {
        create_dir_private(parent, true)?;
        // Parent was just created; re-check it is not inside a git tree.
        refuse_git_worktree(parent)?;
    }

    // Sibling staging: same parent as out_dir so rename is typically same-FS.
    let staging = parent.join(format!(
        ".{}.geblock-staging-{}-{}",
        abs_out
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "out".into()),
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    refuse_git_worktree(&staging)?;
    create_dir_private(&staging, false)?;

    // (3) Write the complete set into staging. Any failure → wipe staging
    // (nothing has been published to out_dir).
    if let Err(e) = write_ceremony_tree(&staging, ceremony) {
        wipe_staging(&staging);
        return Err(e);
    }

    // (4) Atomic publish.
    // CLIPPY: disallowed_methods — a directory moved onto a name that must not exist.
    #[allow(
        clippy::disallowed_methods,
        reason = "moves the staging directory onto out_dir, a name that must not exist; not a file replace (Rick, 2026-11-18)"
    )]
    let published = std::fs::rename(&staging, &abs_out);
    match published {
        Ok(()) => Ok(abs_out.join(skeleton_filename(net))),
        Err(e) if is_cross_device(&e) => {
            // Different mount points: copy full tree, never wipe staging
            // until every file is at abs_out.
            if let Err(create_err) = create_dir_private(&abs_out, false) {
                // Staging still holds the only seeds.
                return Err(invalid(format!(
                    "cross-device publish: cannot create {}: {create_err} \
                     (seeds remain in staging {})",
                    abs_out.display(),
                    staging.display()
                )));
            }
            if let Err(copy_err) = copy_tree_into(&staging, &abs_out) {
                // Incomplete out_dir must not remain; staging still has seeds.
                wipe_staging(&abs_out);
                return Err(invalid(format!(
                    "cross-device publish failed: {copy_err}; \
                     incomplete out-dir removed; seeds remain in staging {}",
                    staging.display()
                )));
            }
            wipe_staging(&staging);
            Ok(abs_out.join(skeleton_filename(net)))
        }
        Err(e) => {
            // rename failed before any publish: wipe staging, out_dir absent.
            wipe_staging(&staging);
            Err(invalid(format!(
                "cannot publish ceremony to {}: {e}",
                abs_out.display()
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A payable cohort no network's file uses, so nothing here reads as a
    /// real allocation. Amount is 7 SKL.
    fn test_cohort(count: usize) -> Cohort {
        Cohort::new(count, 7_000_000_000, "Ceremony test wallet".to_owned())
            .expect("a count genesis can pay, at an amount that sums")
    }

    #[test]
    fn a_cohort_is_a_count_genesis_can_pay() {
        for count in [1, 3, MAX_OUTPUTS] {
            let ceremony =
                Ceremony::generate(Network::Testnet, test_cohort(count)).expect("generate");
            assert_eq!(ceremony.wallets().len(), count);
            assert_eq!(ceremony.cohort().count(), count);
            assert_eq!(ceremony.cohort().wallet_label(1), "Ceremony test wallet 1");
        }
        for count in [0, MAX_OUTPUTS + 1] {
            // `Cohort` holds an `AtomicUnits`, which has no `Debug`, so the
            // refusal is read with `err()`.
            let err = Cohort::new(count, 1, "refused".to_owned())
                .err()
                .expect("refused");
            assert!(
                err.to_string().contains("a ceremony makes 1 to"),
                "unexpected error for {count}: {err}"
            );
        }
    }

    /// Copilot's case, and the case under the supply ceiling: two copies of
    /// `u64::MAX` overflow, and the refusal happens in the constructor, so
    /// no seed is drawn and no directory is created. One copy fits.
    #[test]
    fn a_cohort_whose_sum_overflows_is_refused_before_any_seed() {
        let err = Cohort::new(2, u64::MAX, "overflow".to_owned())
            .err()
            .expect("refused");
        assert!(
            err.to_string()
                .contains("recipient amount sum overflows u64"),
            "{err}"
        );
        let one = Cohort::new(1, u64::MAX, "one".to_owned()).expect("one u64::MAX fits");
        assert_eq!(one.amount_atomic(), u64::MAX);
    }

    /// Zero is a configured amount. Consensus accepts it at height 0, and
    /// the ceremony does not invent a stricter floor.
    #[test]
    fn a_zero_amount_is_a_configured_amount() {
        let cohort = Cohort::new(MAX_OUTPUTS, 0, "zero".to_owned()).expect("zero sums");
        assert_eq!(cohort.amount_atomic(), 0);
        assert_eq!(cohort.count(), MAX_OUTPUTS);
    }

    #[test]
    fn refuse_git_detects_repo_without_creating_leaf() {
        // This crate lives inside the shekyl-core git tree. A non-existent
        // path under CARGO_MANIFEST_DIR must be refused *and* must not be
        // created.
        let ghost = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("geblock-refuse-git-ghost-should-not-exist");
        assert!(!ghost.exists(), "precondition: ghost path absent");
        let err = refuse_git_worktree(&ghost).expect_err("must refuse inside git tree");
        assert!(
            err.to_string().contains("git tree"),
            "unexpected error: {err}"
        );
        assert!(
            !ghost.exists(),
            "refuse_git_worktree must not create the leaf path"
        );
    }

    #[test]
    fn write_custody_rejects_existing_out_dir() {
        let dir = std::env::temp_dir().join(format!(
            "geblock-exists-check-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        if refuse_git_worktree(&dir).is_err() {
            return; // cannot exercise exists-check inside a git tree
        }
        std::fs::create_dir_all(&dir).expect("create pre-existing out_dir");
        let ceremony = Ceremony::generate(Network::Testnet, test_cohort(2)).expect("generate");
        let err = ceremony.publish(&dir).unwrap_err();
        assert!(
            err.to_string().contains("already exists"),
            "unexpected error: {err}"
        );
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn write_custody_atomic_publish_complete_or_absent() {
        if refuse_git_worktree(&std::env::temp_dir()).is_err() {
            return; // cannot write custody under a git-ish temp root
        }
        let dir = std::env::temp_dir().join(format!(
            "geblock-atomic-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        assert!(!dir.exists());
        let ceremony = Ceremony::generate(Network::Testnet, test_cohort(3)).expect("generate");
        let skel = ceremony.publish(&dir).expect("write");
        assert!(dir.is_dir(), "out_dir must exist after success");
        assert!(skel.is_file(), "skeleton published");
        let mut custody = 0usize;
        for entry in std::fs::read_dir(&dir).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            // No leftover staging names under out_dir.
            assert!(!name.contains("geblock-staging"), "{name}");
            if name.starts_with("genesis-wallet-") {
                custody += 1;
            }
        }
        assert_eq!(custody, ceremony.wallets().len());
        // The skeleton is the ceremony's cohort, wallet for wallet, and a
        // file the build accepts as it stands.
        let body = std::fs::read_to_string(&skel).expect("read skeleton");
        let file: RecipientsFile = serde_json::from_str(&body).expect("parse skeleton");
        assert_eq!(file.recipients.len(), ceremony.wallets().len());
        for (entry, wallet) in file.recipients.iter().zip(ceremony.wallets()) {
            assert_eq!(entry.address, wallet.address);
            assert_eq!(entry.amount_atomic, ceremony.cohort().amount_atomic());
            assert_eq!(entry.label, ceremony.cohort().wallet_label(wallet.index));
        }
        crate::recipients::parse_and_validate(&body, Network::Testnet)
            .expect("the skeleton is a valid recipients file");
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
}
