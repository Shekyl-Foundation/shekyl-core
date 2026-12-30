// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The key owner's store: its state at open, what a read answers, and that
//! a send's key is refused by a file that did not open. A file that can be
//! read still opens. The journal's part of a proof refusal is
//! [`super::key_for_proof`].

use std::path::Path;

use shekyl_crypto_pq::tx_key::TxKey;
#[cfg(unix)]
use shekyl_engine_file::tx_key_store::{TxKeyStoreError, TxKeyStoreFile};
use shekyl_engine_file::Network;

use super::{key_for_proof, TxKeyRead, TxKeyUnread, *};

fn keys() -> TxKeyStoreKeys {
    TxKeyStoreKeys::derive(&[0x5a; 64], Network::Testnet)
}

fn path(dir: &Path) -> PathBuf {
    dir.join("w.wallet.txkeys")
}

/// A wallet that has sent nothing has no file and is `present`; its first
/// send writes the file, and the key opens to the one stored. Red edit:
/// read no file as `missing` whatever the journal holds.
#[test]
fn a_wallet_with_no_send_and_no_file_is_present_and_its_first_send_writes_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut held = TxKeysHeld::open(path(dir.path()), keys(), false);
    assert_eq!(held.state(), TxKeysState::Present);
    let key = TxKey::seeded([3; 32]);
    held.store(&[1; 32], &key.store()).expect("stored");
    assert!(path(dir.path()).exists());
    let TxKeyRead::Key(opened) = held.read(&[1; 32]).expect("its key") else {
        panic!("the stored key reads");
    };
    assert_eq!(opened.public(), key.public());
    let status = held.status(&[[1; 32]]);
    assert_eq!(status.state, TxKeysState::Present);
    assert_eq!(status.unprovable_count, 0);
}

/// A wallet that has sent and has no file is `missing`, and every read
/// says so. Its next send writes the file: the store is `present`, and an
/// earlier send is absent. Red edit: leave `missing` set after a write.
#[test]
fn a_wallet_that_has_sent_with_no_file_is_missing_until_it_writes_one() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut held = TxKeysHeld::open(path(dir.path()), keys(), true);
    assert_eq!(held.state(), TxKeysState::Missing);
    assert!(matches!(held.read(&[1; 32]), Err(TxKeyUnread::Missing)));
    assert_eq!(held.status(&[[1; 32]]).unprovable_count, 1);

    held.store(&[2; 32], &TxKey::seeded([4; 32]).store())
        .expect("stored");
    assert_eq!(held.state(), TxKeysState::Present);
    assert!(matches!(held.read(&[1; 32]), Ok(TxKeyRead::Absent)));
    let status = held.status(&[[1; 32], [2; 32]]);
    assert_eq!(status.state, TxKeysState::Present);
    assert_eq!(status.unprovable_count, 1);
}

/// A file that does not open is `damaged`: the wallet opens, every read
/// and every send is refused, and every send counts as unprovable. Red
/// edit: write a send's key past a file that did not open.
#[test]
fn a_file_that_does_not_open_is_damaged_and_takes_no_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        path(dir.path()),
        b"not a key store at all, and long enough to read",
    )
    .expect("write");
    let mut held = TxKeysHeld::open(path(dir.path()), keys(), true);
    assert_eq!(held.state(), TxKeysState::Damaged);
    assert!(matches!(held.read(&[1; 32]), Err(TxKeyUnread::Damaged)));
    assert!(matches!(
        held.store(&[1; 32], &TxKey::seeded([3; 32]).store()),
        Err(TxKeyNotStored::Damaged)
    ));
    let status = held.status(&[[1; 32], [2; 32]]);
    assert_eq!(status.state, TxKeysState::Damaged);
    assert_eq!(status.unprovable_count, 2);
}

/// A record the file holds reads, and a transaction it does not is absent.
/// The journal is not this answer: a restored wallet proves a record the
/// new journal does not hold ([`key_for_proof`]). Red edit: refuse a record
/// the file holds.
#[test]
fn a_stored_key_reads_and_an_unknown_transaction_is_absent() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut held = TxKeysHeld::open(path(dir.path()), keys(), false);
    held.store(&[1; 32], &TxKey::seeded([3; 32]).store())
        .expect("stored");
    assert!(matches!(held.read(&[1; 32]), Ok(TxKeyRead::Key(_))));
    assert!(matches!(held.read(&[9; 32]), Ok(TxKeyRead::Absent)));
}

/// Absence is `unrecorded` when the journal holds the send, and a
/// transaction this wallet did not send when it does not. A file that
/// cannot be read is that cause either way. Red edit: answer `-29301` for
/// a send the journal holds.
#[test]
fn the_journal_names_an_absent_key_and_the_file_names_an_unread_one() {
    assert!(matches!(
        key_for_proof(Ok(TxKeyRead::Absent), false),
        Err(ProofsError::TxSecretUnavailable)
    ));
    assert!(matches!(
        key_for_proof(Ok(TxKeyRead::Absent), true),
        Err(ProofsError::TxKeysUnavailable(TxKeysCause::Unrecorded))
    ));
    assert!(matches!(
        key_for_proof(Err(TxKeyUnread::Missing), false),
        Err(ProofsError::TxKeysUnavailable(TxKeysCause::Missing))
    ));
    assert!(matches!(
        key_for_proof(Err(TxKeyUnread::Damaged), true),
        Err(ProofsError::TxKeysUnavailable(TxKeysCause::Damaged))
    ));
}

/// A file that can be read and not written is present, and its key reads.
/// A send that cannot append hears the disk, and the file stays present.
/// Red edit: hold a `0400` file as `damaged`.
#[cfg(unix)]
#[test]
fn a_read_only_file_is_present_and_its_key_reads() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");
    let path = path(dir.path());
    {
        let mut held = TxKeysHeld::open(path.clone(), keys(), true);
        held.store(&[1; 32], &TxKey::seeded([3; 32]).store())
            .expect("stored");
    }
    let before = std::fs::read(&path).expect("read");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).expect("chmod");
    let mut held = TxKeysHeld::open(path.clone(), keys(), true);
    assert_eq!(held.state(), TxKeysState::Present);
    assert!(matches!(held.read(&[1; 32]), Ok(TxKeyRead::Key(_))));
    let refused = held.store(&[2; 32], &TxKey::seeded([5; 32]).store());
    if refused.is_ok() {
        // Running as root: permissions do not refuse.
        return;
    }
    assert!(
        matches!(
            refused,
            Err(TxKeyNotStored::Store(TxKeyStoreError::Io { .. }))
        ),
        "a read-only append is a disk refusal, got {refused:?}"
    );
    assert_eq!(held.state(), TxKeysState::Present);
    assert_eq!(std::fs::read(&path).expect("read"), before);
}

/// A file that appears while the session is `missing` is kept: the next
/// send extends it, and a send that cannot write it still leaves the
/// session `present`. Red edit: replace the file with a fresh header, or
/// stay `missing` after the header is there.
#[cfg(unix)]
#[test]
fn a_file_that_appears_while_missing_is_kept() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");
    let file = path(dir.path());
    let mut held = TxKeysHeld::open(file.clone(), keys(), true);
    assert_eq!(held.state(), TxKeysState::Missing);
    {
        let mut store = TxKeyStoreFile::open(file.clone(), &keys())
            .expect("open")
            .store;
        store
            .append(&keys(), &[1; 32], &TxKey::seeded([3; 32]).store())
            .expect("plant");
    }
    let before = std::fs::read(&file).expect("read");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o400)).expect("chmod");
    let refused = held.store(&[2; 32], &TxKey::seeded([5; 32]).store());
    if refused.is_ok() {
        assert_eq!(held.state(), TxKeysState::Present);
        assert!(matches!(held.read(&[1; 32]), Ok(TxKeyRead::Key(_))));
        return;
    }
    assert!(
        matches!(
            refused,
            Err(TxKeyNotStored::Store(TxKeyStoreError::Io { .. }))
        ),
        "the appeared file is not replaced, got {refused:?}"
    );
    assert_eq!(held.state(), TxKeysState::Present, "the file is there");
    assert_eq!(std::fs::read(&file).expect("read"), before);
    assert!(matches!(held.read(&[1; 32]), Ok(TxKeyRead::Key(_))));
}

/// A file that opened and then cannot be read is `damaged` on the status,
/// and every send counts as unprovable. The session still holds the file
/// it opened. Red edit: report `present` with the count alone.
#[test]
fn a_file_that_stops_reading_is_damaged_on_the_status() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut held = TxKeysHeld::open(path(dir.path()), keys(), false);
    held.store(&[1; 32], &TxKey::seeded([3; 32]).store())
        .expect("stored");
    std::fs::write(path(dir.path()), b"replaced").expect("replace the file");
    assert_eq!(held.state(), TxKeysState::Present);
    let status = held.status(&[[1; 32], [2; 32]]);
    assert_eq!(status.state, TxKeysState::Damaged);
    assert_eq!(status.unprovable_count, 2);
}
