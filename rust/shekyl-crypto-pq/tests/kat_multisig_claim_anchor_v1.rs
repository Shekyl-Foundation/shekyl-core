// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A multisig member's claim keys and the group anchor against
//! `docs/test_vectors/MULTISIG_CLAIM_ANCHOR_V1.json`
//! (`PQ_OUTPUT_KEY_CUSTODY.md` §12.3, §12.8, `OKC-D3`).
//!
//! `scripts/kat/multisig_claim_anchor_oracle.py` holds the same file
//! independently: the salt, each key's seed-fixed prefix, every member
//! anchor and the group anchor. This test holds the whole derivation, the
//! lattice key generations included, to the pinned bytes.

use serde::Deserialize;
use shekyl_crypto_pq::account::{salt_for, Network};
use shekyl_crypto_pq::claim_key::{group_anchor, MemberClaimSeed, MEMBER_CLAIM_SEED_LEN};
use zeroize::Zeroizing;

const VECTORS: &str = include_str!("../../../docs/test_vectors/MULTISIG_CLAIM_ANCHOR_V1.json");

#[derive(Deserialize)]
struct File {
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    network: String,
    salt_hex: String,
    b_group_hex: String,
    y_group_hex: String,
    m: u8,
    n: u8,
    members: Vec<Member>,
    group_anchor_hex: String,
}

#[derive(Deserialize)]
struct Member {
    claim_seed_hex: String,
    ml_dsa_65_pk_hex: String,
    slh_dsa_pk_hex: String,
    anchor_hex: String,
}

fn bytes32(text: &str) -> [u8; 32] {
    hex::decode(text)
        .expect("hex")
        .try_into()
        .expect("32 bytes")
}

#[test]
fn member_claim_keys_and_group_anchors_match_the_pinned_vectors() {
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
        assert_eq!(hex::encode(salt_for(net)), v.salt_hex, "vector {k}: salt");
        let mut anchors = Vec::with_capacity(v.members.len());
        for (i, m) in v.members.iter().enumerate() {
            let seed: [u8; MEMBER_CLAIM_SEED_LEN] = bytes32(&m.claim_seed_hex);
            let keys = MemberClaimSeed::from_bytes(Zeroizing::new(seed))
                .claim_public_keys(net)
                .expect("the claim keys derive");
            assert_eq!(
                hex::encode(keys.ml_dsa_65()),
                m.ml_dsa_65_pk_hex,
                "vector {k} member {i}: ML-DSA-65 key"
            );
            assert_eq!(
                hex::encode(keys.slh_dsa()),
                m.slh_dsa_pk_hex,
                "vector {k} member {i}: SLH-DSA key"
            );
            let anchor = keys.anchor();
            assert_eq!(
                hex::encode(anchor.as_bytes()),
                m.anchor_hex,
                "vector {k} member {i}: anchor"
            );
            anchors.push(anchor);
        }
        let group = group_anchor(
            net,
            &bytes32(&v.b_group_hex),
            &bytes32(&v.y_group_hex),
            v.m,
            v.n,
            &anchors,
        )
        .expect("the group anchor frames");
        assert_eq!(
            hex::encode(group.as_bytes()),
            v.group_anchor_hex,
            "vector {k}: group anchor"
        );
    }
    for net in Network::ALL {
        assert!(seen.contains(&net), "{net} has no group-anchor vector");
    }
}
