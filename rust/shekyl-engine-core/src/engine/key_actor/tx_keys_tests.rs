// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The key owner's store: its state at open, the cause each proof refusal
//! names, and that a send's key is refused only by a file that did not
//! open.

use std::path::Path;

use shekyl_crypto_pq::tx_key::TxKey;
use shekyl_engine_file::Network;

use super::*;

fn keys() -> TxKeyStoreKeys {
    TxKeyStoreKeys::derive(&[0x5a; 64], Network::Testnet)
}

fn path(dir: &Path) -> PathBuf {
    dir.join("w.wallet.txkeys")
}

fn cause(refused: &Result<TxKey, ProofsError>) -> Option<TxKeysCause> {
    match refused {
        Err(ProofsError::TxKeysUnavailable(cause)) => Some(*cause),
        _ => None,
    }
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
    let opened = held.key_of(&[1; 32], true).expect("its key");
    assert_eq!(opened.public(), key.public());
    let status = held.status(&[[1; 32]]);
    assert_eq!(status.state, TxKeysState::Present);
    assert_eq!(status.unprovable_count, 0);
}

/// A wallet that has sent and has no file is `missing`, and every proof
/// says so, the journal's sends or not. Its next send writes the file: the
/// store is `present`, and the earlier sends stay unprovable, `unrecorded`.
/// Red edit: leave `missing` set after a write.
#[test]
fn a_wallet_that_has_sent_with_no_file_is_missing_until_it_writes_one() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut held = TxKeysHeld::open(path(dir.path()), keys(), true);
    assert_eq!(held.state(), TxKeysState::Missing);
    assert_eq!(
        cause(&held.key_of(&[1; 32], true)),
        Some(TxKeysCause::Missing)
    );
    assert_eq!(
        cause(&held.key_of(&[1; 32], false)),
        Some(TxKeysCause::Missing)
    );
    assert_eq!(held.status(&[[1; 32]]).unprovable_count, 1);

    held.store(&[2; 32], &TxKey::seeded([4; 32]).store())
        .expect("stored");
    assert_eq!(held.state(), TxKeysState::Present);
    assert_eq!(
        cause(&held.key_of(&[1; 32], true)),
        Some(TxKeysCause::Unrecorded)
    );
    let status = held.status(&[[1; 32], [2; 32]]);
    assert_eq!(status.state, TxKeysState::Present);
    assert_eq!(status.unprovable_count, 1);
}

/// A file that does not open is `damaged`: the wallet opens, every proof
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
    assert_eq!(
        cause(&held.key_of(&[1; 32], true)),
        Some(TxKeysCause::Damaged)
    );
    assert!(matches!(
        held.store(&[1; 32], &TxKey::seeded([3; 32]).store()),
        Err(TxKeyNotStored::Damaged)
    ));
    let status = held.status(&[[1; 32], [2; 32]]);
    assert_eq!(status.state, TxKeysState::Damaged);
    assert_eq!(status.unprovable_count, 2);
}

/// With the file open, a transaction neither the file nor the journal
/// knows is not this wallet's (`-29301`), and one the journal holds with no
/// record is `unrecorded`. A record the file holds proves without a journal
/// row: a wallet restored from its seed has no journal for its old sends.
/// Red edit: refuse a record with no journal row.
#[test]
fn a_stored_key_proves_with_or_without_a_journal_row() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut held = TxKeysHeld::open(path(dir.path()), keys(), false);
    held.store(&[1; 32], &TxKey::seeded([3; 32]).store())
        .expect("stored");
    assert!(held.key_of(&[1; 32], false).is_ok());
    assert!(held.key_of(&[1; 32], true).is_ok());
    assert!(matches!(
        held.key_of(&[9; 32], false),
        Err(ProofsError::TxSecretUnavailable)
    ));
    assert_eq!(
        cause(&held.key_of(&[9; 32], true)),
        Some(TxKeysCause::Unrecorded)
    );
}
