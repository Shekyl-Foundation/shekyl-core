// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The tx-key store's sealing: what opens, and every way a record or a
//! header is refused. The bytes are pinned by
//! `tests/kat_tx_key_store_v1.rs`.

use super::*;

const SEED_A: [u8; MASTER_SEED_BYTES] = [0x11; MASTER_SEED_BYTES];
const SEED_B: [u8; MASTER_SEED_BYTES] = [0x22; MASTER_SEED_BYTES];
const TXID: [u8; 32] = [0x33; 32];
const OTHER_TXID: [u8; 32] = [0x34; 32];
const NET: Network = Network::Testnet;

fn binding(byte: u8) -> WalletBinding {
    WalletBinding::of_keys_file(&[byte; 100]).expect("a keys file binds")
}

fn key() -> StoredTxKey {
    StoredTxKey::from_seed_for_tests(&[0x44; TX_KEY_LEN])
}

/// A key sealed in one session opens in the next: the held keys are the
/// same function of the master seed and the network each time they are
/// derived, so a record outlives the session that wrote it.
#[test]
fn a_key_sealed_in_one_session_opens_in_the_next() {
    let sealed = TxKeyStoreKeys::derive(&SEED_A, NET)
        .seal(&TXID, &binding(1), 1, &key())
        .expect("the OS random source");
    let next = TxKeyStoreKeys::derive(&SEED_A, NET);
    let opened = next
        .open(&TXID, &binding(1), 1, &sealed)
        .expect("the next session opens it");
    assert_eq!(opened, key());
    assert_eq!(
        next.lookup_tag(&TXID),
        TxKeyStoreKeys::derive(&SEED_A, NET).lookup_tag(&TXID),
        "a txid's tag is the same in every session"
    );
}

/// Every operand of the associated data and the key is bound: a record
/// opens only for its own txid, its own file, its own version and its own
/// wallet's keys, and not after a byte of it changed.
#[test]
fn a_record_opens_only_against_what_it_was_sealed_with() {
    let keys = TxKeyStoreKeys::derive(&SEED_A, NET);
    let sealed = keys
        .seal(&TXID, &binding(1), 1, &key())
        .expect("the OS random source");
    assert!(keys.open(&TXID, &binding(1), 1, &sealed).is_ok());

    assert_eq!(
        keys.open(&OTHER_TXID, &binding(1), 1, &sealed),
        Err(SealedTxKeyRefused),
        "another txid"
    );
    assert_eq!(
        keys.open(&TXID, &binding(2), 1, &sealed),
        Err(SealedTxKeyRefused),
        "another wallet's file"
    );
    assert_eq!(
        keys.open(&TXID, &binding(1), 2, &sealed),
        Err(SealedTxKeyRefused),
        "another record version"
    );
    assert_eq!(
        TxKeyStoreKeys::derive(&SEED_B, NET).open(&TXID, &binding(1), 1, &sealed),
        Err(SealedTxKeyRefused),
        "another wallet's keys"
    );
    assert_eq!(
        TxKeyStoreKeys::derive(&SEED_A, Network::Mainnet).open(&TXID, &binding(1), 1, &sealed),
        Err(SealedTxKeyRefused),
        "the same seed on another network"
    );
    for at in [0, TX_KEY_LEN - 1, TX_KEY_LEN, SEALED_KEY_LEN - 1] {
        let mut flipped = sealed.clone();
        flipped.sealed[at] ^= 1;
        assert_eq!(
            keys.open(&TXID, &binding(1), 1, &flipped),
            Err(SealedTxKeyRefused),
            "a flipped byte at {at}"
        );
    }
    let mut renonced = sealed;
    renonced.nonce[0] ^= 1;
    assert_eq!(
        keys.open(&TXID, &binding(1), 1, &renonced),
        Err(SealedTxKeyRefused),
        "a changed nonce"
    );
}

/// Two seals of one key draw two nonces, so no nonce repeats under the
/// held key however often a send is sealed.
#[test]
fn each_seal_draws_its_own_nonce() {
    let keys = TxKeyStoreKeys::derive(&SEED_A, NET);
    let one = keys
        .seal(&TXID, &binding(1), 1, &key())
        .expect("the OS random source");
    let two = keys
        .seal(&TXID, &binding(1), 1, &key())
        .expect("the OS random source");
    assert_ne!(one.nonce, two.nonce);
    assert_ne!(one.sealed, two.sealed);
}

/// A tag names one txid of one wallet: two txids differ, and one txid
/// differs between two wallets, so a file shows nothing about which
/// transactions it holds.
#[test]
fn a_lookup_tag_names_one_txid_of_one_wallet() {
    let keys = TxKeyStoreKeys::derive(&SEED_A, NET);
    assert_ne!(keys.lookup_tag(&TXID), keys.lookup_tag(&OTHER_TXID));
    assert_ne!(
        keys.lookup_tag(&TXID),
        TxKeyStoreKeys::derive(&SEED_B, NET).lookup_tag(&TXID)
    );
    assert_ne!(
        keys.lookup_tag(&TXID).as_bytes(),
        &TXID,
        "the tag is not the txid"
    );
}

/// The header verifies only for its own wallet's keys, its own keys file
/// and its own version.
#[test]
fn a_header_verifies_only_for_its_own_wallet() {
    let keys = TxKeyStoreKeys::derive(&SEED_A, NET);
    let check = keys
        .header_check(1, &binding(1))
        .expect("the OS random source");
    assert!(keys.header_verifies(1, &binding(1), &check));
    assert!(
        !keys.header_verifies(1, &binding(2), &check),
        "another keys file"
    );
    assert!(
        !keys.header_verifies(2, &binding(1), &check),
        "another version"
    );
    assert!(
        !TxKeyStoreKeys::derive(&SEED_B, NET).header_verifies(1, &binding(1), &check),
        "another wallet's keys"
    );
    let mut flipped = check;
    flipped.tag[0] ^= 1;
    assert!(!keys.header_verifies(1, &binding(1), &flipped));
}

/// A keys file shorter than a binding has none.
#[test]
fn a_keys_file_shorter_than_a_binding_binds_nothing() {
    assert!(WalletBinding::of_keys_file(&[0u8; BINDING_LEN - 1]).is_none());
    assert!(WalletBinding::of_keys_file(&[0u8; BINDING_LEN]).is_some());
}
