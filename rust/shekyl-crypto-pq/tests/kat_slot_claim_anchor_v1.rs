// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A persona slot's two pairs of claim keys and their anchors against
//! `docs/test_vectors/SLOT_CLAIM_ANCHOR_V1.json` (`PQ_OUTPUT_KEY_CUSTODY.md`
//! §12.4, `OKC-D4`): the persona destination's and the exit keys'.
//!
//! `scripts/kat/claim_anchor_oracle.py` holds the same file independently:
//! the salt, the labels, both expands, each public key's seed-fixed prefix,
//! and the anchor over the pinned keys. This test holds the whole
//! derivation, the lattice key generations included, to the pinned bytes.
//! A wallet restored from its seed rebuilds these anchors, so a differing
//! byte leaves an output's record bound to keys no restore can make.

use serde::Deserialize;
use shekyl_crypto_pq::account::{salt_for, Network, MASTER_SEED_BYTES};
use shekyl_crypto_pq::archival_p::{
    derive_exit_claim_public_keys, derive_persona_claim_public_keys, derive_slot_claim_anchors,
    derive_slot_intermediate_for_tests, ArchivalPLabel, ARCHIVAL_P_CLAIM_ML_DSA_INFO,
    ARCHIVAL_P_CLAIM_SLH_DSA_INFO, ARCHIVAL_P_EXIT_CLAIM_ML_DSA_INFO,
    ARCHIVAL_P_EXIT_CLAIM_SLH_DSA_INFO, SEED_LABEL_BYTES, SLH_LABEL_BYTES,
};
use shekyl_crypto_pq::claim_key::ClaimPublicKeys;

const VECTORS: &str = include_str!("../../../docs/test_vectors/SLOT_CLAIM_ANCHOR_V1.json");

#[derive(Deserialize)]
struct File {
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    network: String,
    role: String,
    p_slot: u32,
    master_seed_hex: String,
    salt_hex: String,
    ml_dsa_label: String,
    slh_dsa_label: String,
    xi_hex: String,
    slh_seed_hex: String,
    ml_dsa_65_pk_hex: String,
    slh_dsa_pk_hex: String,
    anchor_hex: String,
}

/// A role's derivation and its two labels.
type Role = (
    fn(&[u8; MASTER_SEED_BYTES], Network, u32) -> ClaimPublicKeys,
    ArchivalPLabel<SEED_LABEL_BYTES>,
    ArchivalPLabel<SLH_LABEL_BYTES>,
);

fn role(name: &str) -> Role {
    match name {
        "persona" => (
            derive_persona_claim_public_keys,
            ARCHIVAL_P_CLAIM_ML_DSA_INFO,
            ARCHIVAL_P_CLAIM_SLH_DSA_INFO,
        ),
        "exit" => (
            derive_exit_claim_public_keys,
            ARCHIVAL_P_EXIT_CLAIM_ML_DSA_INFO,
            ARCHIVAL_P_EXIT_CLAIM_SLH_DSA_INFO,
        ),
        other => panic!("unknown role {other}"),
    }
}

fn label(info: &[u8]) -> &str {
    std::str::from_utf8(info).expect("labels are ASCII")
}

#[test]
fn slot_claim_keys_match_the_pinned_vectors() {
    let file: File = serde_json::from_str(VECTORS).expect("SLOT_CLAIM_ANCHOR_V1.json parses");
    assert!(
        !file.vectors.is_empty(),
        "the file pins no vector (rule 47)"
    );
    let mut seen = Vec::with_capacity(file.vectors.len());
    for (n, v) in file.vectors.iter().enumerate() {
        let net = Network::from_name(&v.network)
            .unwrap_or_else(|| panic!("unknown network {}", v.network));
        seen.push((net, v.role.as_str()));
        let (derive, ml_dsa, slh_dsa) = role(&v.role);
        let seed: [u8; MASTER_SEED_BYTES] = hex::decode(&v.master_seed_hex)
            .expect("hex")
            .try_into()
            .expect("a 64-byte master seed");
        assert_eq!(hex::encode(salt_for(net)), v.salt_hex, "vector {n}: salt");
        assert_eq!(label(ml_dsa.info()), v.ml_dsa_label, "vector {n}: label");
        assert_eq!(label(slh_dsa.info()), v.slh_dsa_label, "vector {n}: label");
        assert_eq!(
            hex::encode(*derive_slot_intermediate_for_tests(
                &seed, net, ml_dsa, v.p_slot
            )),
            v.xi_hex,
            "vector {n}: xi"
        );
        assert_eq!(
            hex::encode(*derive_slot_intermediate_for_tests(
                &seed, net, slh_dsa, v.p_slot
            )),
            v.slh_seed_hex,
            "vector {n}: SLH-DSA seed"
        );
        let keys = derive(&seed, net, v.p_slot);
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
    // The subjects are there (rule 47): both roles on every network.
    for net in Network::ALL {
        for role in ["persona", "exit"] {
            assert!(seen.contains(&(net, role)), "{net} has no {role} vector");
        }
    }
}

/// The pair the wallet caches puts each pinned anchor in its own field: the
/// persona vector's anchor is `persona()`, the exit vector's of the same
/// network, slot and seed is `exit()`. A swap inside
/// [`derive_slot_claim_anchors`] fails here, though each anchor alone is
/// right. One derivation per slot: each is two SLH-DSA key generations.
#[test]
fn the_cached_pair_names_each_anchor_by_its_role() {
    let file: File = serde_json::from_str(VECTORS).expect("SLOT_CLAIM_ANCHOR_V1.json parses");
    let mut checked = 0usize;
    for persona in file.vectors.iter().filter(|v| v.role == "persona") {
        let exit = file
            .vectors
            .iter()
            .find(|v| {
                v.role == "exit"
                    && v.network == persona.network
                    && v.p_slot == persona.p_slot
                    && v.master_seed_hex == persona.master_seed_hex
            })
            .unwrap_or_else(|| {
                panic!(
                    "{} slot {}: no exit vector beside the persona one",
                    persona.network, persona.p_slot
                )
            });
        let net = Network::from_name(&persona.network)
            .unwrap_or_else(|| panic!("unknown network {}", persona.network));
        let seed: [u8; MASTER_SEED_BYTES] = hex::decode(&persona.master_seed_hex)
            .expect("hex")
            .try_into()
            .expect("a 64-byte master seed");
        let pair = derive_slot_claim_anchors(&seed, net, persona.p_slot);
        assert_eq!(
            hex::encode(pair.persona().as_bytes()),
            persona.anchor_hex,
            "{} slot {}: the persona anchor",
            persona.network,
            persona.p_slot
        );
        assert_eq!(
            hex::encode(pair.exit().as_bytes()),
            exit.anchor_hex,
            "{} slot {}: the exit anchor",
            exit.network,
            exit.p_slot
        );
        checked += 1;
    }
    assert!(checked > 0, "the file pins no slot (rule 47)");
}
