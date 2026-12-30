// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The sealing of the sent transactions' keys against
//! `docs/test_vectors/TX_KEY_STORE_V1.json` (`WALLET_FILE_FORMAT_V1.md`
//! §3.1).
//!
//! `scripts/kat/tx_key_store_oracle.py` holds the same file independently:
//! both held keys, the lookup tag, the sealed key and the header check. This
//! test holds `shekyl-crypto-pq`'s derivation, tag, seal and header to the
//! pinned bytes, and opens each sealed key back to its seed.

use serde::Deserialize;
use shekyl_crypto_pq::account::{Network, MASTER_SEED_BYTES};
use shekyl_crypto_pq::tx_key::StoredTxKey;
use shekyl_crypto_pq::tx_key_store::{TxKeyStoreKeys, WalletBinding, NONCE_LEN};

const VECTORS: &str = include_str!("../../../docs/test_vectors/TX_KEY_STORE_V1.json");

/// The versions the vectors were sealed under (`WALLET_FILE_FORMAT_V1.md`
/// §3.1).
const FILE_VERSION: u8 = 1;
const RECORD_VERSION: u8 = 1;

#[derive(Deserialize)]
struct File {
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    network: String,
    master_seed_hex: String,
    txid_hex: String,
    binding_hex: String,
    seed_hex: String,
    nonce_hex: String,
    header_nonce_hex: String,
    lookup_tag_hex: String,
    sealed_hex: String,
    header_tag_hex: String,
}

fn bytes<const N: usize>(text: &str) -> [u8; N] {
    hex::decode(text)
        .expect("hex")
        .try_into()
        .unwrap_or_else(|_| panic!("{N} bytes"))
}

#[test]
fn the_store_seals_and_tags_as_the_pinned_vectors() {
    let file: File = serde_json::from_str(VECTORS).expect("the vectors parse");
    assert!(
        !file.vectors.is_empty(),
        "the file pins no vector (rule 47)"
    );
    let mut seen = Vec::with_capacity(file.vectors.len());
    for (k, v) in file.vectors.iter().enumerate() {
        let net = Network::from_name(&v.network)
            .unwrap_or_else(|| panic!("unknown network {}", v.network));
        seen.push(net);
        let master_seed: [u8; MASTER_SEED_BYTES] = bytes(&v.master_seed_hex);
        let keys = TxKeyStoreKeys::derive(&master_seed, net);
        let txid: [u8; 32] = bytes(&v.txid_hex);
        let binding_bytes: [u8; 16] = bytes(&v.binding_hex);
        let binding = WalletBinding::of_keys_file(&binding_bytes).expect("16 bytes bind");
        let seed: [u8; 32] = bytes(&v.seed_hex);
        let nonce: [u8; NONCE_LEN] = bytes(&v.nonce_hex);
        let header_nonce: [u8; NONCE_LEN] = bytes(&v.header_nonce_hex);

        assert_eq!(
            hex::encode(keys.lookup_tag(&txid).as_bytes()),
            v.lookup_tag_hex,
            "vector {k}: lookup tag"
        );

        let key = StoredTxKey::from_seed_for_tests(&seed);
        let sealed = keys.seal_with_nonce_for_tests(&txid, &binding, RECORD_VERSION, &key, nonce);
        assert_eq!(
            hex::encode(sealed.sealed),
            v.sealed_hex,
            "vector {k}: sealed key"
        );
        let opened = keys
            .open(&txid, &binding, RECORD_VERSION, &sealed)
            .expect("the pinned record opens");
        assert_eq!(opened.seed_for_tests(), seed, "vector {k}: opened seed");

        let header = keys.header_check_with_nonce_for_tests(FILE_VERSION, &binding, header_nonce);
        assert_eq!(
            hex::encode(header.tag),
            v.header_tag_hex,
            "vector {k}: header check"
        );
        assert!(keys.header_verifies(FILE_VERSION, &binding, &header));
    }
    for net in [
        Network::Mainnet,
        Network::Testnet,
        Network::Stagenet,
        Network::Regtest,
    ] {
        assert!(seen.contains(&net), "no vector for {net:?}");
    }
}
