// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The network marker (`DAEMON_CONFIG_CUTOVER.md` §2.6; IG-Q17, DC-Q15):
//! `shekyld.network` at the data directory's root, TOML holding the network
//! and the network id, written through the one replace (a staged file,
//! synced, renamed into place with the directory synced after), and read
//! only while the lock is held.

use std::path::Path;

use shekyl_options::{Code, Diagnostic, Source};
use shekyl_os_account::private_file::{self, Access};

use crate::lock::Lock;
use crate::network::Network;

/// The marker file's name: not mistaken for operator configuration.
pub const MARKER_FILE: &str = "shekyld.network";

/// The handshake id of the chain the data belongs to: 16 bytes derived from
/// its genesis, by the transport's one derivation.
pub type NetworkId = [u8; 16];

/// What a read of the marker found, with nothing written (IG-Q59).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkerRead {
    /// The directory is missing, or holds no marker and no store: a start
    /// would write the marker.
    Absent,
    /// The marker names this network and this id.
    Matched,
}

/// What the marker said, or that it was written.
#[derive(Debug)]
pub enum MarkerOutcome {
    /// The directory held no store and no marker; the marker is written.
    /// `Some` names why its save is not confirmed to survive a power loss
    /// (storage the daemon does not support), which the daemon logs once its
    /// logger runs (Rick, 2026-11-19).
    Written(Option<private_file::Unconfirmed>),
    /// The marker names this network and this id.
    Matched,
}

/// The chain store's file in a data directory: the file the node opens
/// (`shekyl-node`'s store sites) and whose presence marks a daemon store
/// here.
pub const CHAIN_STORE_FILE: &str = "chain.db";

/// Whether the directory holds a daemon store: the chain file the node
/// writes, or the inherited p2p state file.
#[must_use]
pub fn holds_store(data_dir: &Path) -> bool {
    data_dir.join(CHAIN_STORE_FILE).is_file() || data_dir.join("p2pstate.bin").is_file()
}

/// Reads the marker and writes nothing: the configuration check's half,
/// and the decision [`check_or_write`] makes before it writes (IG-Q59).
/// Outside the lock the answer can change under the reader, so start asks
/// again under it.
///
/// # Errors
/// `config.marker.network` for another network's data, `config.marker.network-id`
/// for this network's name with another id, `config.marker.missing` for a
/// store with no marker, and `config.marker.unreadable` for a marker that
/// cannot be read or parsed.
pub fn read(
    data_dir: &Path,
    network: Network,
    network_id: NetworkId,
) -> Result<MarkerRead, Diagnostic> {
    let path = data_dir.join(MARKER_FILE);
    let shown_dir = data_dir.display().to_string();
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            let (marked, marked_id) = parse(&text).ok_or_else(|| {
                Diagnostic::new(Code::MarkerUnreadable, Source::Machine)
                    .option("data-dir")
                    .param("path", path.display().to_string())
                    .param("error", "it does not hold a network and a network id")
            })?;
            if marked != network {
                return Err(Diagnostic::new(Code::MarkerNetwork, Source::Machine)
                    .option("data-dir")
                    .param("path", shown_dir)
                    .param("marked", marked.name())
                    .param("network", network.name()));
            }
            if marked_id != network_id {
                return Err(Diagnostic::new(Code::MarkerNetworkId, Source::Machine)
                    .option("data-dir")
                    .param("path", shown_dir)
                    .param("network", network.name()));
            }
            Ok(MarkerRead::Matched)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if holds_store(data_dir) {
                return Err(Diagnostic::new(Code::MarkerMissing, Source::Machine)
                    .option("data-dir")
                    .param("path", shown_dir));
            }
            Ok(MarkerRead::Absent)
        }
        Err(e) => Err(Diagnostic::new(Code::MarkerUnreadable, Source::Machine)
            .option("data-dir")
            .param("path", path.display().to_string())
            .param("error", e.to_string())),
    }
}

/// Checks the marker under the lock, writing it when the directory is
/// fresh. The `Lock` parameter is the proof the lock is held; the read is
/// [`read`], so the decision is written once.
///
/// # Errors
/// [`read`]'s refusals; `config.replace.held-open` when another program
/// held the marker's staged file or the marker past the replace's wait;
/// `config.replace.read-only` when a marker's read-only attribute refused
/// the replace; and `config.data-dir.unusable` when the marker cannot be
/// written otherwise.
pub fn check_or_write(
    lock: &Lock,
    network: Network,
    network_id: NetworkId,
) -> Result<MarkerOutcome, Diagnostic> {
    let data_dir = lock.data_dir();
    match read(data_dir, network, network_id)? {
        MarkerRead::Matched => Ok(MarkerOutcome::Matched),
        MarkerRead::Absent => {
            let path = data_dir.join(MARKER_FILE);
            let written = write(&path, network, network_id).map_err(|e| match e {
                // A scanner holding the marker's leftover staged file (or
                // the marker) past the wait: its own refusal, naming the
                // file and the directory to exclude from scanning.
                private_file::CommitError::HeldOpen(held) => {
                    crate::replace::held_open_refusal(&held, data_dir)
                }
                private_file::CommitError::ReadOnly(path) => {
                    crate::replace::read_only_refusal(&path)
                }
                other @ (private_file::CommitError::Io { .. }
                | private_file::CommitError::Unsynced(..)) => {
                    Diagnostic::new(Code::DataDirUnusable, Source::Machine)
                        .option("data-dir")
                        .param("path", data_dir.display().to_string())
                        .param(
                            "error",
                            format!("the network marker could not be written: {other}"),
                        )
                }
            })?;
            Ok(MarkerOutcome::Written(match written {
                private_file::Replaced::Written(private_file::Durability::Unconfirmed(why)) => {
                    Some(why)
                }
                private_file::Replaced::Written(private_file::Durability::Durable)
                | private_file::Replaced::Unchanged => None,
            }))
        }
    }
}

/// The marker's text.
#[must_use]
pub fn render(network: Network, network_id: NetworkId) -> String {
    let hex: String = network_id.iter().map(|b| format!("{b:02x}")).collect();
    format!("network = \"{}\"\nnetwork-id = \"{hex}\"\n", network.name())
}

/// The network and id a marker's text holds.
#[must_use]
pub fn parse(text: &str) -> Option<(Network, NetworkId)> {
    let table: toml::Table = text.parse().ok()?;
    let network = Network::from_name(table.get("network")?.as_str()?)?;
    let hex = table.get("network-id")?.as_str()?;
    if hex.len() != 32 {
        return None;
    }
    let mut id = [0u8; 16];
    for (i, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some((network, id))
}

/// The one replace (Rick, 2026-11-18): a staged file, synced, renamed over
/// `path`, and the directory synced. The marker keeps what a plain create
/// gives it ([`Access::Default`]).
fn write(
    path: &Path,
    network: Network,
    network_id: NetworkId,
) -> Result<private_file::Replaced, private_file::CommitError> {
    private_file::replace(
        path,
        render(network, network_id).as_bytes(),
        Access::Default,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID_A: NetworkId = [1; 16];
    const ID_B: NetworkId = [2; 16];

    fn locked() -> (shekyl_os_account::test_fixture::FixtureDir, Lock) {
        let d = shekyl_os_account::test_fixture::tempdir().unwrap();
        let lock = Lock::take(&d.path().join("data")).unwrap();
        (d, lock)
    }

    #[test]
    fn a_read_writes_nothing_and_sees_what_a_start_would() {
        let d = shekyl_os_account::test_fixture::tempdir().unwrap();
        let data = d.path().join("data");
        // Missing directory: absent, and still missing.
        assert_eq!(
            read(&data, Network::Testnet, ID_A).unwrap(),
            MarkerRead::Absent
        );
        assert!(!data.exists());
        // An empty directory, made as the daemon makes one: absent, and no
        // marker appears.
        shekyl_os_account::create_account_dir_all(&data).unwrap();
        assert_eq!(
            read(&data, Network::Testnet, ID_A).unwrap(),
            MarkerRead::Absent
        );
        assert!(!data.join(MARKER_FILE).exists());
        // Marked by a start: matched, or the refusals a start returns.
        let lock = Lock::take(&data).unwrap();
        check_or_write(&lock, Network::Testnet, ID_A).unwrap();
        drop(lock);
        assert_eq!(
            read(&data, Network::Testnet, ID_A).unwrap(),
            MarkerRead::Matched
        );
        assert_eq!(
            read(&data, Network::Mainnet, ID_A).unwrap_err().code,
            Code::MarkerNetwork
        );
        assert_eq!(
            read(&data, Network::Testnet, ID_B).unwrap_err().code,
            Code::MarkerNetworkId
        );
        let before = std::fs::read(data.join(MARKER_FILE)).unwrap();
        // A store with no marker, read without a lock: the same refusal.
        let bare = d.path().join("bare");
        std::fs::create_dir_all(&bare).unwrap();
        std::fs::write(bare.join("chain.db"), "").unwrap();
        assert_eq!(
            read(&bare, Network::Testnet, ID_A).unwrap_err().code,
            Code::MarkerMissing
        );
        assert!(!bare.join(MARKER_FILE).exists());
        assert_eq!(std::fs::read(data.join(MARKER_FILE)).unwrap(), before);
    }

    #[test]
    fn a_fresh_directory_is_marked_and_then_matches() {
        let (_d, lock) = locked();
        let written = check_or_write(&lock, Network::Testnet, ID_A).unwrap();
        assert!(
            matches!(written, MarkerOutcome::Written(None)),
            "a local disk's write is confirmed: {written:?}"
        );
        let text = std::fs::read_to_string(lock.data_dir().join(MARKER_FILE)).unwrap();
        assert_eq!(text, render(Network::Testnet, ID_A));
        assert_eq!(parse(&text), Some((Network::Testnet, ID_A)));
        assert!(matches!(
            check_or_write(&lock, Network::Testnet, ID_A).unwrap(),
            MarkerOutcome::Matched
        ));
        assert!(!private_file::staged_path(&lock.data_dir().join(MARKER_FILE)).exists());
    }

    #[test]
    fn another_network_refuses_naming_both_and_the_fix() {
        let (_d, lock) = locked();
        check_or_write(&lock, Network::Testnet, ID_A).unwrap();
        let e = check_or_write(&lock, Network::Mainnet, ID_B).unwrap_err();
        assert_eq!(e.code, Code::MarkerNetwork);
        let text = e.render();
        assert!(
            text.contains("belongs to testnet") && text.contains("starting on mainnet"),
            "{text}"
        );
        assert!(text.contains("--data-dir"), "{text}");
    }

    #[test]
    fn the_same_network_with_another_id_is_a_regenesis_refusal() {
        let (_d, lock) = locked();
        check_or_write(&lock, Network::Mainnet, ID_A).unwrap();
        let e = check_or_write(&lock, Network::Mainnet, ID_B).unwrap_err();
        assert_eq!(e.code, Code::MarkerNetworkId);
        assert!(e.render().contains("regenesis"), "{e}");
    }

    #[test]
    fn a_store_with_no_marker_is_never_marked_after_the_fact() {
        let (_d, lock) = locked();
        std::fs::write(lock.data_dir().join("chain.db"), "").unwrap();
        let e = check_or_write(&lock, Network::Mainnet, ID_A).unwrap_err();
        assert_eq!(e.code, Code::MarkerMissing);
        assert!(!lock.data_dir().join(MARKER_FILE).exists());
        let (_d2, lock2) = locked();
        std::fs::write(lock2.data_dir().join("p2pstate.bin"), "").unwrap();
        assert_eq!(
            check_or_write(&lock2, Network::Mainnet, ID_A)
                .unwrap_err()
                .code,
            Code::MarkerMissing
        );
    }

    #[test]
    fn a_marker_that_does_not_parse_is_unreadable_not_overwritten() {
        let (_d, lock) = locked();
        std::fs::write(lock.data_dir().join(MARKER_FILE), "network = 3\n").unwrap();
        let e = check_or_write(&lock, Network::Mainnet, ID_A).unwrap_err();
        assert_eq!(e.code, Code::MarkerUnreadable);
        assert_eq!(parse("network = \"mainnet\"\nnetwork-id = \"zz\"\n"), None);
    }

    /// On Windows a scanner holding the marker's leftover staged file past
    /// the replace's wait refuses the start with `config.replace.held-open`,
    /// naming the staged file and the data directory to exclude from
    /// scanning, never the generic `config.data-dir.unusable`. Red edit:
    /// map every write failure to `DataDirUnusable` (Copilot, #1439).
    #[cfg(windows)]
    #[test]
    fn a_held_leftover_marker_is_the_held_open_refusal() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
        let (_dir, lock) = locked();
        let staged = private_file::staged_path(&lock.data_dir().join(MARKER_FILE));
        std::fs::write(&staged, b"a crashed write").unwrap();
        let reader = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&staged)
            .unwrap();
        let refused = check_or_write(&lock, Network::Testnet, ID_A).unwrap_err();
        drop(reader);
        assert_eq!(refused.code, Code::ReplaceHeldOpen, "{}", refused.render());
        let text = refused.render();
        assert!(text.contains(&staged.display().to_string()), "{text}");
        assert!(
            text.contains(&format!(
                "exclude {} from scanning",
                lock.data_dir().display()
            )),
            "{text}"
        );
    }
}
