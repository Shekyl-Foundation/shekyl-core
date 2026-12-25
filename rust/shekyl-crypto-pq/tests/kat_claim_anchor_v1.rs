// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! An account's claim keys and anchor against `docs/test_vectors/CLAIM_ANCHOR_V1.json`
//! (`PQ_OUTPUT_KEY_CUSTODY.md` §12.2, `OKC-D2`).
//!
//! `scripts/kat/claim_anchor_oracle.py` holds the same file independently:
//! the salt, both expands, each public key's seed-fixed prefix, and the
//! anchor over the pinned keys. This test holds the whole derivation, the
//! lattice key generations included, to the pinned bytes.

use serde::Deserialize;
use shekyl_crypto_pq::account::{salt_for, Network, MASTER_SEED_BYTES};
use shekyl_crypto_pq::claim_key::account_claim_public_keys;

const VECTORS: &str = include_str!("../../../docs/test_vectors/CLAIM_ANCHOR_V1.json");

#[derive(Deserialize)]
struct File {
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    network: String,
    master_seed_hex: String,
    salt_hex: String,
    ml_dsa_65_pk_hex: String,
    slh_dsa_pk_hex: String,
    anchor_hex: String,
}

fn network(name: &str) -> Network {
    Network::from_name(name).unwrap_or_else(|| panic!("unknown network {name}"))
}

#[test]
fn account_claim_keys_match_the_pinned_vectors() {
    let file: File = serde_json::from_str(VECTORS).expect("CLAIM_ANCHOR_V1.json parses");
    assert!(
        !file.vectors.is_empty(),
        "the file pins no vector (rule 47)"
    );
    let mut seen = Vec::with_capacity(file.vectors.len());
    for (n, v) in file.vectors.iter().enumerate() {
        let net = network(&v.network);
        seen.push(net);
        let seed: [u8; MASTER_SEED_BYTES] = hex::decode(&v.master_seed_hex)
            .expect("hex")
            .try_into()
            .expect("a 64-byte master seed");
        assert_eq!(hex::encode(salt_for(net)), v.salt_hex, "vector {n}: salt");
        let keys = account_claim_public_keys(&seed, net).expect("derives");
        assert_eq!(
            hex::encode(keys.ml_dsa_65()),
            v.ml_dsa_65_pk_hex,
            "vector {n}: ML-DSA-65 key"
        );
        assert_eq!(
            hex::encode(keys.slh_dsa()),
            v.slh_dsa_pk_hex,
            "vector {n}: SLH-DSA key"
        );
        assert_eq!(
            hex::encode(keys.anchor().as_bytes()),
            v.anchor_hex,
            "vector {n}: anchor"
        );
    }
    for net in Network::ALL {
        assert!(seen.contains(&net), "{net} has no claim-anchor vector");
    }
}
