// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The transaction-key store's file: what an open keeps, drops and
//! refuses, that a record written in one session opens in the next, and
//! what a create finds left under its name.

#![cfg(test)]

use std::fs;
use std::path::Path;

use shekyl_crypto_pq::tx_key::TxKey;

use super::*;
use crate::Network;

const SEED: [u8; 64] = [0x5a; 64];

fn keys() -> TxKeyStoreKeys {
    TxKeyStoreKeys::derive(&SEED, Network::Testnet)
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

fn open(path: &Path) -> Result<OpenedTxKeyStore, TxKeyStoreError> {
    TxKeyStoreFile::open(path.to_path_buf(), &keys())
}

/// A store holding records for transactions `1..=n`.
fn store_with(dir: &Path, n: u8) -> TxKeyStoreFile {
    let mut store = open(&store_path(dir)).expect("open").store;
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

/// Red edit: skip the sync in `append`, or write at the wrong offset.
#[test]
fn a_key_stored_in_one_session_opens_in_the_next() {
    let dir = tempfile::tempdir().expect("tempdir");
    drop(store_with(dir.path(), 3));
    let opened = open(&store_path(dir.path())).expect("reopen");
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
    let mut opened = open(&path).expect("open");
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

/// The seal key is the binding: the same seed on the same network opens the
/// file whatever else changed; another seed or network is refused, and the
/// file is left as it was. Red edit: drop the header check in
/// `read_header`.
#[test]
fn a_file_opens_under_its_seed_and_network_alone() {
    let dir = tempfile::tempdir().expect("tempdir");
    drop(store_with(dir.path(), 1));
    let path = store_path(dir.path());
    let before = fs::read(&path).expect("read");

    let restored = TxKeyStoreKeys::derive(&SEED, Network::Testnet);
    let opened = TxKeyStoreFile::open(path.clone(), &restored).expect("the seed's keys open it");
    assert!(opened
        .store
        .find(&restored, &txid(1))
        .expect("find")
        .is_some());

    for (other, why) in [
        (
            TxKeyStoreKeys::derive(&[0x11; 64], Network::Testnet),
            "another seed",
        ),
        (
            TxKeyStoreKeys::derive(&SEED, Network::Mainnet),
            "another network",
        ),
    ] {
        let refused = TxKeyStoreFile::open(path.clone(), &other);
        assert!(
            matches!(refused, Err(TxKeyStoreError::OtherWallet)),
            "{why}: {refused:?}"
        );
    }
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
    assert!(matches!(open(&path), Err(TxKeyStoreError::NotAStore)));

    let mut bad = good.clone();
    bad[8] = 2;
    fs::write(&path, &bad).expect("write");
    assert!(matches!(
        open(&path),
        Err(TxKeyStoreError::UnknownFileVersion(2))
    ));

    fs::write(&path, &good[..TX_KEY_STORE_HEADER_LEN - 1]).expect("write");
    assert!(matches!(open(&path), Err(TxKeyStoreError::HeaderShort)));
}

/// A store with two records and `tail` after them, reopened.
fn reopen_with_tail(tail: &[u8]) -> (tempfile::TempDir, OpenedTxKeyStore) {
    let dir = tempfile::tempdir().expect("tempdir");
    drop(store_with(dir.path(), 2));
    let path = store_path(dir.path());
    let mut bytes = fs::read(&path).expect("read");
    bytes.extend_from_slice(tail);
    fs::write(&path, &bytes).expect("write");
    let opened = open(&path).expect("open keeps the whole records");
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
    let (dir, opened) = reopen_with_tail(&[0x69; 50]);
    assert_cut_to_two(&dir, &opened);
}

#[test]
fn a_zero_filled_last_record_is_torn_and_dropped() {
    let (dir, opened) = reopen_with_tail(&[0; TX_KEY_RECORD_LEN]);
    assert_cut_to_two(&dir, &opened);
}

/// A whole last record is not opened at open (its txid is in its
/// associated data, and the store is not told the ids): it is kept, and a
/// proof that asks for it is refused, never handed a key.
#[test]
fn a_whole_last_record_that_does_not_open_is_kept_and_refused_to_its_proof() {
    let dir = tempfile::tempdir().expect("tempdir");
    drop(store_with(dir.path(), 3));
    let path = store_path(dir.path());
    let mut bytes = fs::read(&path).expect("read");
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    fs::write(&path, &bytes).expect("write");
    let opened = open(&path).expect("open");
    assert!(!opened.dropped_torn);
    assert_eq!(opened.records, 3);
    let refused = opened.store.find(&keys(), &txid(3));
    assert!(
        matches!(refused, Err(TxKeyStoreError::RecordRefused { index: 2 })),
        "{refused:?}"
    );
    expect_key(&opened.store, 2);
}

/// A record that does not open and a later good one can share a tag; the
/// proof gets the good one. Red edit: return the first tag match's result.
#[test]
fn a_proof_skips_a_record_that_does_not_open_for_a_later_one_that_does() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut store = store_with(dir.path(), 1);
    store.append(&keys(), &txid(2), &key(2)).expect("append");
    let path = store_path(dir.path());
    let mut bytes = fs::read(&path).expect("read");
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    fs::write(&path, &bytes).expect("write");
    let mut opened = open(&path).expect("open");
    opened
        .store
        .append(&keys(), &txid(2), &key(2))
        .expect("append again");
    expect_key(&opened.store, 2);
    expect_key(&opened.store, 1);
}

/// The count of sends with no readable key: a send with no record, and one
/// whose only record does not open, count; a send with a record that opens,
/// listed twice, counts never. No file counts every send. Red edit: count a
/// tag match as readable without opening it, or stop at the first match.
#[test]
fn the_unreadable_count_opens_each_named_record_in_one_walk() {
    let dir = tempfile::tempdir().expect("tempdir");
    let none = open(&store_path(dir.path())).expect("open").store;
    assert_eq!(
        none.unreadable(&keys(), &[txid(1), txid(2)])
            .expect("count"),
        2
    );
    drop(none);

    drop(store_with(dir.path(), 3));
    let path = store_path(dir.path());
    let mut bytes = fs::read(&path).expect("read");
    // Record 2's sealed key no longer opens.
    bytes[TX_KEY_STORE_HEADER_LEN + 2 * TX_KEY_RECORD_LEN - 1] ^= 1;
    fs::write(&path, &bytes).expect("write");
    let mut store = open(&path).expect("reopen").store;
    store
        .append(&keys(), &txid(3), &key(3))
        .expect("append again");
    let asked = [txid(1), txid(2), txid(3), txid(3), txid(9)];
    assert_eq!(store.unreadable(&keys(), &asked).expect("count"), 2);
}

/// A last record of version 0, which no build assigns, is a write torn
/// after its length: dropped like any torn record. Red edit: drop the
/// version-0 arm.
#[test]
fn a_last_record_of_version_zero_is_torn_and_dropped() {
    let mut frame = [0u8; TX_KEY_RECORD_LEN];
    frame[..2].copy_from_slice(&TX_KEY_RECORD_BODY_LEN.to_le_bytes());
    let (dir, opened) = reopen_with_tail(&frame);
    assert_cut_to_two(&dir, &opened);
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
    let refused = open(&path);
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
    let refused = open(&path);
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
    let opened = open(&path).expect("open");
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
    let refused = open(&path);
    assert!(
        matches!(refused, Err(TxKeyStoreError::TooManyRecords(n)) if n == MAX_TX_KEY_RECORDS + 1),
        "{refused:?}"
    );
}

/// A file left under a new wallet's name is kept when its header verifies
/// under the new wallet's seal key (a restore), and refused otherwise; the
/// check never changes it.
#[test]
fn a_leftover_is_kept_only_when_it_is_this_wallets() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = store_path(dir.path());
    assert_eq!(
        TxKeyStoreFile::leftover(&path, &keys()).expect("none"),
        Leftover::None
    );
    drop(store_with(dir.path(), 1));
    let before = fs::read(&path).expect("read");
    assert_eq!(
        TxKeyStoreFile::leftover(&path, &keys()).expect("ours"),
        Leftover::ThisWallets
    );
    let other = TxKeyStoreKeys::derive(&[0x11; 64], Network::Testnet);
    assert!(matches!(
        TxKeyStoreFile::leftover(&path, &other),
        Err(TxKeyStoreError::OtherWallet)
    ));
    assert_eq!(fs::read(&path).expect("read"), before, "untouched");
    fs::write(&path, b"not a store").expect("write");
    assert!(matches!(
        TxKeyStoreFile::leftover(&path, &keys()),
        Err(TxKeyStoreError::HeaderShort)
    ));
}

/// A file that can be read and not written still opens, and its key is read.
/// Red edit: require a writable open, so a `0400` backup is `damaged`.
#[cfg(unix)]
#[test]
fn a_read_only_file_opens_and_its_key_is_read() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");
    let path = store_path(dir.path());
    store_with(dir.path(), 1);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).expect("chmod");
    let opened = open(&path).expect("a readable file opens");
    assert!(opened.present);
    expect_key(&opened.store, 1);
}

/// An append writes only at the length last confirmed. A longer file was
/// replaced; the write is refused and the replacement is left as it is.
/// Red edit: seek to the remembered length and write there.
#[test]
fn an_append_refuses_a_file_whose_length_changed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut store = store_with(dir.path(), 1);
    let path = store_path(dir.path());
    let mut bytes = fs::read(&path).expect("read");
    bytes.extend_from_slice(&[0; 10]);
    fs::write(&path, &bytes).expect("replace");
    assert!(matches!(
        store.append(&keys(), &txid(2), &key(2)),
        Err(TxKeyStoreError::Changed)
    ));
    assert_eq!(
        fs::read(&path).expect("read"),
        bytes,
        "the replacement is untouched"
    );
}

/// A file that appears where the store had none is extended, and the
/// records it already held still open. Red edit: replace it with a fresh
/// header.
#[test]
fn a_file_that_appears_is_extended_and_not_replaced() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = store_path(dir.path());
    let mut absent = open(&path).expect("open").store;
    drop(store_with(dir.path(), 1));
    absent
        .append(&keys(), &txid(2), &key(2))
        .expect("extend the file that appeared");
    let opened = open(&path).expect("reopen");
    assert_eq!(opened.records, 2);
    expect_key(&opened.store, 1);
    expect_key(&opened.store, 2);
}

/// A file that appears and is not this store is left as it is. Red edit:
/// replace it with a header.
#[test]
fn a_file_that_appears_and_is_not_a_store_is_left() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = store_path(dir.path());
    let mut absent = open(&path).expect("open").store;
    let bytes = b"not a transaction-key store, and long enough to read";
    fs::write(&path, bytes).expect("plant");
    assert!(matches!(
        absent.append(&keys(), &txid(2), &key(2)),
        Err(TxKeyStoreError::NotAStore)
    ));
    assert_eq!(fs::read(&path).expect("read"), bytes);
    assert!(!absent.is_present());
}

/// A readable file whose last record is torn still opens. The tail is left
/// when the file cannot be written, and the whole records still read.
/// Red edit: fail the open, or cut a file that cannot be written.
#[cfg(unix)]
#[test]
fn a_read_only_torn_tail_is_left_and_its_keys_read() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");
    drop(store_with(dir.path(), 1));
    let path = store_path(dir.path());
    let mut bytes = fs::read(&path).expect("read");
    bytes.extend_from_slice(&[0x69; 50]);
    fs::write(&path, &bytes).expect("tear");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).expect("chmod");
    let opened = open(&path).expect("a readable file opens");
    expect_key(&opened.store, 1);
    if opened.dropped_torn {
        // Running as root: the writable open cut the tail.
        return;
    }
    assert_eq!(
        fs::metadata(&path).expect("meta").len(),
        u64::try_from(bytes.len()).expect("len")
    );
}

/// A same-length file whose header is no longer this store's is refused
/// before any byte is written over it.
#[test]
fn an_append_refuses_a_file_whose_header_changed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut store = store_with(dir.path(), 1);
    let path = store_path(dir.path());
    let mut bytes = fs::read(&path).expect("read");
    bytes[0] = b'X';
    fs::write(&path, &bytes).expect("replace");
    assert!(matches!(
        store.append(&keys(), &txid(2), &key(2)),
        Err(TxKeyStoreError::NotAStore)
    ));
    assert_eq!(
        fs::read(&path).expect("read"),
        bytes,
        "the replacement is untouched"
    );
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
    let opened = open(&path).expect("reopen");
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
    expect_key(&store, 1);
}

// The per-send key write and a proof's walk, for the figures the PR and
// `WALLET_FILE_FORMAT_V1.md` §3.1 state. Run on the floor device, from a
// checkout on its own disk:
//
//   cargo test --release -p shekyl-engine-file --lib \
//       a_send_s_key_write_on_this_machine -- --ignored --nocapture
//
// It asserts only that the last key is found; the times are read.
#[test]
#[ignore = "a wall-clock measurement for the floor device, read by a person"]
fn a_send_s_key_write_on_this_machine() {
    /// Sends timed one by one: each is one record and one sync.
    const SENDS: usize = 200;
    /// Copies of those records behind the last send, for the walk: a
    /// wallet of about this many sends.
    const COPIES: usize = 500;

    // On the checkout's disk, as a wallet's directory is, never a memory
    // file system.
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).expect("tempdir");
    let path = store_path(dir.path());
    let mut store = open(&path).expect("open").store;
    let txid_of = |i: usize| {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&u64::try_from(i).expect("small").to_le_bytes());
        id
    };
    let mut micros = Vec::with_capacity(SENDS);
    for i in 0..SENDS {
        let started = std::time::Instant::now();
        store.append(&keys(), &txid_of(i), &key(7)).expect("append");
        micros.push(started.elapsed().as_micros());
    }
    micros.sort_unstable();
    println!(
        "key write, one record and one sync: sends={SENDS} min={}us median={}us p99={}us max={}us",
        micros[0],
        micros[SENDS / 2],
        micros[SENDS * 99 / 100],
        micros[SENDS - 1],
    );
    drop(store);

    // A large file: the records above, copied behind themselves, then one
    // more send whose key a proof looks for, last.
    let bytes = fs::read(&path).expect("read");
    let records = bytes[TX_KEY_STORE_HEADER_LEN..].to_vec();
    let mut grown = bytes;
    for _ in 0..COPIES {
        grown.extend_from_slice(&records);
    }
    fs::write(&path, &grown).expect("write");
    let mut store = open(&path).expect("open").store;
    let last = txid_of(SENDS);
    store.append(&keys(), &last, &key(9)).expect("append");
    drop(store);
    let total = SENDS * (COPIES + 1) + 1;

    let started = std::time::Instant::now();
    let store = open(&path).expect("open").store;
    let open_ms = started.elapsed().as_millis();
    let started = std::time::Instant::now();
    let found = store.find(&keys(), &last).expect("find").expect("stored");
    let find_ms = started.elapsed().as_millis();
    assert!(found == key(9));
    println!(
        "a store of {total} records ({} bytes): open {open_ms}ms, a proof's walk to the last {find_ms}ms",
        grown.len() + TX_KEY_RECORD_LEN,
    );
}
