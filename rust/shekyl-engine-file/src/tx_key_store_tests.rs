// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The transaction-key store's file: what an open keeps, drops and
//! refuses, and that a record written in one session opens in the next.

use std::fs;
use std::path::Path;

use shekyl_crypto_pq::tx_key::TxKey;

use super::*;
use crate::Network;

const SEED: [u8; 64] = [0x5a; 64];

fn keys() -> TxKeyStoreKeys {
    TxKeyStoreKeys::derive(&SEED, Network::Testnet)
}

fn binding(n: u8) -> WalletBinding {
    WalletBinding::of_keys_file(&[n; 40]).expect("40 bytes bind")
}

fn txid(n: u8) -> [u8; 32] {
    [n; 32]
}

fn key(n: u8) -> StoredTxKey {
    TxKey::seeded([n; 32]).store()
}

fn store_path(dir: &Path) -> PathBuf {
    dir.join("w.wallet.txkeys")
}

fn open(path: &Path, sends: &[[u8; 32]]) -> Result<OpenedTxKeyStore, TxKeyStoreError> {
    TxKeyStoreFile::open(path.to_path_buf(), binding(1), &keys(), sends)
}

/// A store holding records for transactions `1..=n`.
fn store_with(dir: &Path, n: u8) -> TxKeyStoreFile {
    let mut store = open(&store_path(dir), &[]).expect("open").store;
    for i in 1..=n {
        store.append(&keys(), &txid(i), &key(i)).expect("append");
    }
    store
}

fn expect_key(store: &TxKeyStoreFile, i: u8) {
    let found = store
        .find(&keys(), &txid(i))
        .expect("find")
        .expect("stored");
    assert!(found == key(i), "record {i} opens to its own key");
}

/// Red edit: seal under another binding in `append`, or skip the sync.
#[test]
fn a_key_stored_in_one_session_opens_in_the_next() {
    let dir = tempfile::tempdir().expect("tempdir");
    drop(store_with(dir.path(), 3));
    let opened = open(&store_path(dir.path()), &[txid(1), txid(2), txid(3)]).expect("reopen");
    assert!(opened.present);
    assert_eq!(opened.records, 3);
    assert!(!opened.dropped_torn);
    for i in 1..=3 {
        expect_key(&opened.store, i);
    }
    assert!(opened
        .store
        .find(&keys(), &txid(9))
        .expect("find")
        .is_none());
}

#[test]
fn the_file_holds_the_stated_layout_and_no_txid() {
    let dir = tempfile::tempdir().expect("tempdir");
    drop(store_with(dir.path(), 2));
    let bytes = fs::read(store_path(dir.path())).expect("read");
    assert_eq!(bytes.len(), TX_KEY_STORE_HEADER_LEN + 2 * TX_KEY_RECORD_LEN);
    assert_eq!(&bytes[..8], b"SHEKYLTK");
    assert_eq!(bytes[8], TX_KEY_STORE_FILE_VERSION);
    let first = &bytes[TX_KEY_STORE_HEADER_LEN..];
    assert_eq!(&first[..2], &105u16.to_le_bytes());
    assert_eq!(first[2], TX_KEY_RECORD_VERSION);
    assert_eq!(&first[3..35], keys().lookup_tag(&txid(1)).as_bytes());
    for i in 1..=2 {
        assert!(
            !bytes.windows(32).any(|w| w == txid(i)),
            "no txid in the file"
        );
    }
}

#[test]
fn a_store_with_no_file_finds_nothing_and_its_first_record_creates_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = store_path(dir.path());
    let mut opened = open(&path, &[txid(1)]).expect("open");
    assert!(!opened.present);
    assert!(!opened.store.is_present());
    assert!(opened
        .store
        .find(&keys(), &txid(1))
        .expect("find")
        .is_none());
    assert!(!path.exists(), "opening creates nothing");
    opened
        .store
        .append(&keys(), &txid(1), &key(1))
        .expect("append");
    assert!(opened.store.is_present());
    expect_key(&opened.store, 1);
}

/// Red edit: drop the header check in `read_header`.
#[test]
fn another_wallets_file_is_refused_and_left_as_it_was() {
    let dir = tempfile::tempdir().expect("tempdir");
    drop(store_with(dir.path(), 1));
    let path = store_path(dir.path());
    let before = fs::read(&path).expect("read");
    let refused = TxKeyStoreFile::open(path.clone(), binding(2), &keys(), &[]);
    assert!(
        matches!(refused, Err(TxKeyStoreError::OtherWallet)),
        "{refused:?}"
    );
    let other_seed = TxKeyStoreKeys::derive(&[0x11; 64], Network::Testnet);
    let refused = TxKeyStoreFile::open(path.clone(), binding(1), &other_seed, &[]);
    assert!(
        matches!(refused, Err(TxKeyStoreError::OtherWallet)),
        "{refused:?}"
    );
    assert_eq!(fs::read(&path).expect("read"), before, "untouched");
}

#[test]
fn a_header_that_is_not_the_stores_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    drop(store_with(dir.path(), 1));
    let path = store_path(dir.path());
    let good = fs::read(&path).expect("read");

    let mut bad = good.clone();
    bad[0] ^= 1;
    fs::write(&path, &bad).expect("write");
    assert!(matches!(open(&path, &[]), Err(TxKeyStoreError::NotAStore)));

    let mut bad = good.clone();
    bad[8] = 2;
    fs::write(&path, &bad).expect("write");
    assert!(matches!(
        open(&path, &[]),
        Err(TxKeyStoreError::UnknownFileVersion(2))
    ));

    fs::write(&path, &good[..TX_KEY_STORE_HEADER_LEN - 1]).expect("write");
    assert!(matches!(
        open(&path, &[]),
        Err(TxKeyStoreError::HeaderShort)
    ));
}

/// A store with two records and `tail` after them, reopened.
fn reopen_with_tail(tail: &[u8], sends: &[[u8; 32]]) -> (tempfile::TempDir, OpenedTxKeyStore) {
    let dir = tempfile::tempdir().expect("tempdir");
    drop(store_with(dir.path(), 2));
    let path = store_path(dir.path());
    let mut bytes = fs::read(&path).expect("read");
    bytes.extend_from_slice(tail);
    fs::write(&path, &bytes).expect("write");
    let opened = open(&path, sends).expect("open keeps the whole records");
    (dir, opened)
}

fn assert_cut_to_two(dir: &tempfile::TempDir, opened: &OpenedTxKeyStore) {
    assert!(opened.dropped_torn, "the torn record is dropped");
    assert_eq!(opened.records, 2);
    let len = fs::metadata(store_path(dir.path())).expect("meta").len();
    assert_eq!(
        len,
        offset(TX_KEY_STORE_HEADER_LEN + 2 * TX_KEY_RECORD_LEN),
        "the file is cut to the last whole record"
    );
    expect_key(&opened.store, 1);
    expect_key(&opened.store, 2);
}

/// Red edit: refuse a short tail instead of cutting it.
#[test]
fn a_short_last_record_is_torn_and_dropped() {
    let (dir, opened) = reopen_with_tail(&[0x69; 50], &[]);
    assert_cut_to_two(&dir, &opened);
}

#[test]
fn a_zero_filled_last_record_is_torn_and_dropped() {
    let (dir, opened) = reopen_with_tail(&[0; TX_KEY_RECORD_LEN], &[]);
    assert_cut_to_two(&dir, &opened);
}

/// A crash before the sync can leave a whole-length record whose sealed
/// bytes never reached the disk (Crypto Audit, 2026-12-30). Red edit:
/// return `true` from `opens_if_named`.
#[test]
fn a_whole_last_record_that_does_not_open_under_its_send_is_torn() {
    let dir = tempfile::tempdir().expect("tempdir");
    drop(store_with(dir.path(), 3));
    let path = store_path(dir.path());
    let mut bytes = fs::read(&path).expect("read");
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    fs::write(&path, &bytes).expect("write");
    let opened = open(&path, &[txid(1), txid(2), txid(3)]).expect("open");
    assert_cut_to_two(&dir, &opened);
    assert!(opened
        .store
        .find(&keys(), &txid(3))
        .expect("find")
        .is_none());
}

/// A last record no send names is kept: it may be a send whose journal row
/// a crash lost, and there is no id to open it under.
#[test]
fn a_whole_last_record_no_send_names_is_kept() {
    let dir = tempfile::tempdir().expect("tempdir");
    drop(store_with(dir.path(), 3));
    let opened = open(&store_path(dir.path()), &[txid(1), txid(2)]).expect("open");
    assert!(!opened.dropped_torn);
    assert_eq!(opened.records, 3);
    expect_key(&opened.store, 3);
}

/// A last record of an unknown version may be a newer build's key: it is
/// refused, never cut. Red edit: treat it as torn.
#[test]
fn a_last_record_of_an_unknown_version_is_refused_and_kept() {
    let dir = tempfile::tempdir().expect("tempdir");
    drop(store_with(dir.path(), 2));
    let path = store_path(dir.path());
    let mut bytes = fs::read(&path).expect("read");
    bytes[TX_KEY_STORE_HEADER_LEN + TX_KEY_RECORD_LEN + 2] = 2;
    fs::write(&path, &bytes).expect("write");
    let refused = open(&path, &[]);
    assert!(
        matches!(
            refused,
            Err(TxKeyStoreError::UnknownRecordVersion {
                index: 1,
                version: 2
            })
        ),
        "{refused:?}"
    );
    assert_eq!(fs::read(&path).expect("read"), bytes, "untouched");
}

/// Red edit: cut at the first bad length wherever it is.
#[test]
fn a_damaged_record_before_the_last_is_refused_by_index() {
    let dir = tempfile::tempdir().expect("tempdir");
    drop(store_with(dir.path(), 3));
    let path = store_path(dir.path());
    let mut bytes = fs::read(&path).expect("read");
    bytes[TX_KEY_STORE_HEADER_LEN + TX_KEY_RECORD_LEN] = 0xff;
    fs::write(&path, &bytes).expect("write");
    let refused = open(&path, &[]);
    assert!(
        matches!(refused, Err(TxKeyStoreError::DamagedRecord { index: 1 })),
        "{refused:?}"
    );
    assert_eq!(fs::read(&path).expect("read"), bytes, "untouched");
}

/// A record changed after it was written is refused when a proof opens
/// it, not handed out.
#[test]
fn a_changed_record_is_refused_when_its_proof_opens_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    drop(store_with(dir.path(), 3));
    let path = store_path(dir.path());
    let mut bytes = fs::read(&path).expect("read");
    let at = TX_KEY_STORE_HEADER_LEN + TX_KEY_RECORD_LEN + TX_KEY_RECORD_LEN - 1;
    bytes[at] ^= 1;
    fs::write(&path, &bytes).expect("write");
    let opened = open(&path, &[txid(1), txid(2), txid(3)]).expect("open");
    let refused = opened.store.find(&keys(), &txid(2));
    assert!(
        matches!(refused, Err(TxKeyStoreError::RecordRefused { index: 1 })),
        "{refused:?}"
    );
    expect_key(&opened.store, 1);
}

/// The count is bounded by the length before any record is read (rule 44).
#[test]
fn a_file_longer_than_the_record_bound_is_refused_before_the_walk() {
    let dir = tempfile::tempdir().expect("tempdir");
    drop(store_with(dir.path(), 1));
    let path = store_path(dir.path());
    let file = OpenOptions::new().write(true).open(&path).expect("open");
    file.set_len(header_len() + (MAX_TX_KEY_RECORDS + 1) * record_len())
        .expect("sparse");
    drop(file);
    let refused = open(&path, &[]);
    assert!(
        matches!(refused, Err(TxKeyStoreError::TooManyRecords(n)) if n == MAX_TX_KEY_RECORDS + 1),
        "{refused:?}"
    );
}

/// Red edit: rewrite even when nothing is dropped.
#[test]
fn retain_rewrites_only_when_it_drops_and_keeps_the_rest_whole() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut store = store_with(dir.path(), 3);
    let path = store_path(dir.path());
    let before = fs::read(&path).expect("read");

    let kept_all = store.retain(&keys(), |_| true).expect("retain");
    assert_eq!(kept_all.dropped, 0);
    assert!(kept_all.durability.is_none());
    assert_eq!(fs::read(&path).expect("read"), before, "not rewritten");

    let drop_two = keys().lookup_tag(&txid(2));
    let retained = store
        .retain(&keys(), |tag| *tag != drop_two)
        .expect("retain");
    assert_eq!(retained.dropped, 1);
    assert!(matches!(retained.durability, Some(Durability::Confirmed)));
    assert!(store.find(&keys(), &txid(2)).expect("find").is_none());
    expect_key(&store, 1);
    expect_key(&store, 3);

    store
        .append(&keys(), &txid(4), &key(4))
        .expect("append after");
    let opened = open(&path, &[txid(1), txid(3), txid(4)]).expect("reopen");
    assert_eq!(opened.records, 3);
    for i in [1, 3, 4] {
        expect_key(&opened.store, i);
    }
}

/// A write the disk refuses leaves the store as it was, and the next one
/// lands after the last whole record.
#[cfg(unix)]
#[test]
fn a_refused_append_leaves_the_store_as_it_was() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");
    let mut store = store_with(dir.path(), 1);
    let path = store_path(dir.path());
    let before = fs::read(&path).expect("read");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).expect("chmod");
    let refused = store.append(&keys(), &txid(2), &key(2));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    if refused.is_ok() {
        // Running as root: permissions do not refuse; nothing to check.
        return;
    }
    assert_eq!(fs::read(&path).expect("read"), before);
    store.append(&keys(), &txid(3), &key(3)).expect("append");
    let opened = open(&path, &[txid(1), txid(3)]).expect("reopen");
    assert_eq!(opened.records, 2);
    expect_key(&opened.store, 3);
}

/// A poisoned store refuses writes and still reads what it confirmed.
#[test]
fn a_poisoned_store_refuses_writes_and_reads_to_its_last_confirmed_record() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut store = store_with(dir.path(), 1);
    let State::Present { len, .. } = store.state else {
        panic!("present");
    };
    store.state = State::Poisoned { len };
    assert!(matches!(
        store.append(&keys(), &txid(2), &key(2)),
        Err(TxKeyStoreError::Poisoned)
    ));
    assert!(matches!(
        store.retain(&keys(), |_| false),
        Err(TxKeyStoreError::Poisoned)
    ));
    expect_key(&store, 1);
}
