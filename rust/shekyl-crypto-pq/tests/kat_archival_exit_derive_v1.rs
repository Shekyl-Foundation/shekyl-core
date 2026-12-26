// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Vectors for a persona slot's exit keys, control key and release
//! transaction key, the release's two outputs built ahead of their amounts,
//! and the hash a bond post registers for them (`STAKING_SERVICE.md` §7;
//! `shekyl_crypto_pq::archival_p`, `shekyl_crypto_pq::exit_outputs`).
//!
//! Corpus: `docs/test_vectors/ARCHIVAL_EXIT_DERIVE_V1/{manifest.json,vectors.json}`.
//!
//! The test rebuilds the whole corpus from its fixed inputs and compares it
//! with the files, value by value. A wallet restored on any architecture has
//! to rederive these bytes: a differing exit key cannot spend a returned
//! bond, and a differing output or hash makes a posted bond unreleasable.
//! So this binary runs on the `aarch64` lane beside the persona's
//! (`depends-aarch64-kats.yml`).
//!
//! # Oracle, per value (rule 50)
//!
//! Independent: every Tier-1 HKDF output, the Tier-2 exit scalars with their
//! Ed25519 and X25519 public keys, and the release transaction key's public
//! key are recomputed from the vectors' inputs by
//! `scripts/kat/address_derivation_v3_oracle.py`. Self-pinned (drift
//! tripwire only): the ML-KEM-768 and ML-DSA-65 key material, the control
//! key, the outputs built ahead and their hash.
//!
//! Regenerating is a decision, not a command:
//!
//! ```text
//! SHEKYL_PINNED_REGEN_DECISION="YYYY-MM-DD <rationale>" \
//!   cargo test -p shekyl-crypto-pq --test kat_archival_exit_derive_v1 \
//!   kat_regenerate_archival_exit_derive_v1 -- --ignored --nocapture
//! ```

use std::path::PathBuf;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use shekyl_crypto_pq::account::{Network, MASTER_SEED_BYTES};
use shekyl_crypto_pq::archival_p::{
    derive_control_key, derive_exit_keys, derive_release_tx_key_seed,
    derive_slot_intermediate_for_tests, ArchivalPLabelRef, ARCHIVAL_P_CONTROL_ED_INFO,
    ARCHIVAL_P_CONTROL_ML_DSA_INFO, ARCHIVAL_P_EXIT_KEM_INFO, ARCHIVAL_P_EXIT_SPEND_INFO,
    ARCHIVAL_P_EXIT_VIEW_INFO, ARCHIVAL_P_RELEASE_TX_SEED_INFO,
};
use shekyl_crypto_pq::exit_outputs::{exit_outputs_hash, release_outputs_ahead};
use shekyl_crypto_pq::TxKey;

const MANIFEST_JSON: &str =
    include_str!("../../../docs/test_vectors/ARCHIVAL_EXIT_DERIVE_V1/manifest.json");
const VECTORS_JSON: &str =
    include_str!("../../../docs/test_vectors/ARCHIVAL_EXIT_DERIVE_V1/vectors.json");

const DERIVATION_VERSION: &str = "v1 (salt name_id(net) || shekyl-master-derive-v3)";

const MASTER_33: [u8; MASTER_SEED_BYTES] = [0x33; MASTER_SEED_BYTES];
const MASTER_44: [u8; MASTER_SEED_BYTES] = [0x44; MASTER_SEED_BYTES];

/// Each intermediate: its kind and its family row. The row's width is the
/// expand length.
const INTERMEDIATES: &[(&str, ArchivalPLabelRef)] = &[
    (
        "exit_spend_wide",
        ArchivalPLabelRef::Wide(ARCHIVAL_P_EXIT_SPEND_INFO),
    ),
    (
        "exit_view_wide",
        ArchivalPLabelRef::Wide(ARCHIVAL_P_EXIT_VIEW_INFO),
    ),
    (
        "exit_kem_d_z",
        ArchivalPLabelRef::Wide(ARCHIVAL_P_EXIT_KEM_INFO),
    ),
    (
        "control_ed_seed",
        ArchivalPLabelRef::Seed(ARCHIVAL_P_CONTROL_ED_INFO),
    ),
    (
        "control_ml_dsa_seed",
        ArchivalPLabelRef::Seed(ARCHIVAL_P_CONTROL_ML_DSA_INFO),
    ),
    (
        "release_tx_seed",
        ArchivalPLabelRef::Seed(ARCHIVAL_P_RELEASE_TX_SEED_INFO),
    ),
];

/// The inputs every tier is built over: all four networks, two seeds.
const CASES: [(&str, Network, &[u8; MASTER_SEED_BYTES], u32); 5] = [
    ("mainnet_slot0", Network::Mainnet, &MASTER_33, 0),
    ("mainnet_slot7", Network::Mainnet, &MASTER_33, 7),
    ("testnet_slot0", Network::Testnet, &MASTER_44, 0),
    ("stagenet_slot3", Network::Stagenet, &MASTER_33, 3),
    ("regtest_slot2", Network::Regtest, &MASTER_44, 2),
];

fn network_name(net: Network) -> &'static str {
    match net {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet",
        Network::Stagenet => "stagenet",
        Network::Regtest => "regtest",
    }
}

fn intermediate(
    master: &[u8; MASTER_SEED_BYTES],
    net: Network,
    label: ArchivalPLabelRef,
    slot: u32,
) -> String {
    let bytes = match label {
        ArchivalPLabelRef::Wide(label) => {
            derive_slot_intermediate_for_tests(master, net, label, slot).to_vec()
        }
        ArchivalPLabelRef::Seed(label) => {
            derive_slot_intermediate_for_tests(master, net, label, slot).to_vec()
        }
        ArchivalPLabelRef::Slh(label) => {
            derive_slot_intermediate_for_tests(master, net, label, slot).to_vec()
        }
    };
    hex::encode(bytes)
}

fn build_tier1() -> Vec<Value> {
    let mut out = Vec::new();
    for (case, net, master, slot) in CASES {
        for (kind, label) in INTERMEDIATES {
            out.push(json!({
                "id": format!("{kind}_{case}"),
                "kind": kind,
                "label": std::str::from_utf8(label.info()).expect("labels are ASCII"),
                "master_seed_hex": hex::encode(master),
                "network": network_name(net),
                "p_slot": slot,
                "expected": { "out_hex": intermediate(master, net, *label, slot) },
            }));
        }
    }
    out
}

fn build_tier2() -> Vec<Value> {
    CASES
        .iter()
        .map(|&(case, net, master, slot)| {
            let exit = derive_exit_keys(master, net, slot).expect("exit keys derive");
            let (control_pk, control_sk) =
                derive_control_key(master, net, slot).expect("a control key derives");
            let tx_key = TxKey::from_release_seed(&derive_release_tx_key_seed(master, net, slot));
            let ahead = release_outputs_ahead(&tx_key, &exit.destination())
                .expect("the outputs build ahead");
            let network_id = net.network_id();
            let hash = exit_outputs_hash(&network_id, &ahead);
            json!({
                "id": case,
                "master_seed_hex": hex::encode(master),
                "network": network_name(net),
                "p_slot": slot,
                "expected": {
                    "exit_spend_sk_hex": hex::encode(exit.spend_sk().as_canonical_bytes()),
                    "exit_spend_pk_hex": hex::encode(exit.spend_pk().as_canonical_bytes()),
                    "exit_view_sk_hex": hex::encode(exit.view_sk().as_canonical_bytes()),
                    "exit_view_pk_hex": hex::encode(exit.view_pk().as_canonical_bytes()),
                    "exit_x25519_pk_hex": hex::encode(exit.x25519_pk()),
                    "exit_ml_kem_ek_hex": hex::encode(exit.ml_kem_ek()),
                    "exit_ml_kem_dk_hex": hex::encode(exit.ml_kem_dk().as_canonical_bytes()),
                    "control_pk_hex": hex::encode(
                        control_pk.to_canonical_bytes().expect("a derived key encodes")),
                    "control_sk_hex": hex::encode(&*control_sk
                        .canonical_bytes_for_tests().expect("a derived key encodes")),
                    "release_tx_public_key_hex": hex::encode(tx_key.public_bytes()),
                    "network_id_hex": hex::encode(network_id),
                    "release_output_0_hex": hex::encode(ahead[0].encode()),
                    "release_output_1_hex": hex::encode(ahead[1].encode()),
                    "exit_outputs_hash_hex": hex::encode(hash.as_bytes()),
                },
            })
        })
        .collect()
}

fn corpus_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/test_vectors/ARCHIVAL_EXIT_DERIVE_V1")
}

/// Compare the rebuilt vectors of one tier with the file's, one by one.
fn assert_tier(name: &str, built: &[Value], on_disk: &Value) {
    let on_disk = on_disk[name].as_array().expect("a tier is a list");
    assert_eq!(built.len(), on_disk.len(), "{name}: vector count");
    for (ours, theirs) in built.iter().zip(on_disk) {
        let id = ours["id"].as_str().expect("a vector has an id");
        assert_eq!(theirs["id"], ours["id"], "{name}: order");
        let expected = ours["expected"].as_object().expect("expected is a map");
        let pinned = theirs["expected"].as_object().expect("expected is a map");
        assert_eq!(expected.len(), pinned.len(), "{name} {id}: value count");
        for (key, value) in expected {
            assert_eq!(Some(value), pinned.get(key), "{name} {id}: {key}");
        }
        assert_eq!(ours, theirs, "{name} {id}: inputs");
    }
}

#[test]
fn kat_archival_exit_derive_v1() {
    let manifest: Value = serde_json::from_str(MANIFEST_JSON).expect("the manifest parses");
    assert_eq!(manifest["derivation_version"], DERIVATION_VERSION);
    assert_eq!(
        manifest["vectors_sha256_hex"],
        hex::encode(Sha256::digest(VECTORS_JSON.as_bytes())),
        "vectors.json is not the file the manifest pins"
    );

    let on_disk: Value = serde_json::from_str(VECTORS_JSON).expect("the vectors parse");
    let tier1 = build_tier1();
    let tier2 = build_tier2();
    assert_eq!(manifest["tier1_count"], tier1.len());
    assert_eq!(manifest["tier2_count"], tier2.len());
    assert_eq!(tier1.len(), CASES.len() * INTERMEDIATES.len());
    assert_tier("tier1", &tier1, &on_disk);
    assert_tier("tier2", &tier2, &on_disk);

    // The subjects are there (rule 47): every network, and no value empty.
    for net in Network::ALL {
        assert!(CASES.iter().any(|case| case.1 == net), "{net:?}");
    }
    for vector in tier1.iter().chain(&tier2) {
        for (key, value) in vector["expected"].as_object().expect("a map") {
            assert!(
                value.as_str().is_some_and(|hex| !hex.is_empty()),
                "{}: {key}",
                vector["id"]
            );
        }
    }
}

/// Regenerates the on-disk corpus. Armed: it refuses unless
/// `SHEKYL_PINNED_REGEN_DECISION` cites the decision that moved the
/// derivation. Everything is derived from fixed inputs, so a rerun with
/// nothing changed rewrites the files byte-identically.
#[test]
#[ignore = "armed fixture regenerator; requires SHEKYL_PINNED_REGEN_DECISION"]
fn kat_regenerate_archival_exit_derive_v1() {
    use std::fs;

    let decision =
        shekyl_crypto_pq::test_support::regen_decision_or_refuse("ARCHIVAL_EXIT_DERIVE_V1");
    let dir = corpus_dir();
    fs::create_dir_all(&dir).expect("mkdir corpus dir");

    let tier1 = build_tier1();
    let tier2 = build_tier2();
    let vectors = json!({ "tier1": tier1, "tier2": tier2 });
    let vectors_on_disk = format!(
        "{}\n",
        serde_json::to_string_pretty(&vectors).expect("serialize vectors")
    );
    fs::write(dir.join("vectors.json"), &vectors_on_disk).expect("write vectors.json");

    let manifest = json!({
        "_comment": [
            "Vectors for a persona slot's exit keys, control key and release",
            "transaction key (STAKING_SERVICE.md STS-Q12, STS-Q16, STS-F19), the",
            "release's two outputs built ahead of their amounts, and the hash a",
            "bond post registers for them. Info strings are LABEL || 0x00 ||",
            "p_slot_le32 under the salt salt_for(net) = name_id(net) ||",
            "'shekyl-master-derive-v3', as the persona's are. Tier-1 pins the six",
            "per-label HKDF outputs; Tier-2 pins the keys, each output's",
            "amount-free encoding (key, view tag, amount tag, encrypted label,",
            "KEM ciphertext, 0x07 leaf point) and the hash, on all four networks.",
            "vectors_sha256_hex covers the exact on-disk bytes of vectors.json.",
            "Runs on the aarch64 lane: a divergent bit means a restored wallet",
            "cannot spend a returned bond, or a posted bond cannot be released."
        ],
        "derivation_version": DERIVATION_VERSION,
        "fips203_pin": "=0.5.0",
        "fips204_pin": "=0.5.2",
        "oracle_independent": [
            "tier1 every out_hex (HKDF-SHA-512 per label)",
            "tier2 exit_spend_sk_hex, exit_view_sk_hex (HKDF then reduction mod l)",
            "tier2 exit_spend_pk_hex, exit_view_pk_hex (Ed25519 base-point multiplication)",
            "tier2 exit_x25519_pk_hex (Edwards-to-Montgomery map of the view key)",
            "tier2 release_tx_public_key_hex (HKDF, reduction mod l, base-point multiplication)",
            "tier2 network_id_hex, exit_outputs_hash_hex (the signing envelope over the two pinned output encodings)"
        ],
        "oracle_self_pinned": [
            "tier2 exit_ml_kem_ek_hex, exit_ml_kem_dk_hex (fips203 keygen)",
            "tier2 control_pk_hex, control_sk_hex (Ed25519 + ML-DSA-65)",
            "tier2 release_output_0_hex, release_output_1_hex (the output constructor's amount-free part)"
        ],
        "regeneration_command": "SHEKYL_PINNED_REGEN_DECISION=\"YYYY-MM-DD <rationale>\" cargo test -p shekyl-crypto-pq --test kat_archival_exit_derive_v1 kat_regenerate_archival_exit_derive_v1 -- --ignored --nocapture",
        "regeneration_decision": decision,
        "tier1_count": tier1.len(),
        "tier2_count": tier2.len(),
        "vectors_sha256_hex": hex::encode(Sha256::digest(vectors_on_disk.as_bytes())),
    });
    let manifest_on_disk = format!(
        "{}\n",
        serde_json::to_string_pretty(&manifest).expect("serialize manifest")
    );
    fs::write(dir.join("manifest.json"), manifest_on_disk).expect("write manifest.json");
}
