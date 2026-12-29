// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

use super::label::{family_avoids_principal_labels, family_is_prefix_free, PRINCIPAL_LABELS};
use super::*;
use crate::fn_dsa_hybrid::HybridEd25519FnDsa;

const MASTER: [u8; MASTER_SEED_BYTES] = [0x33u8; MASTER_SEED_BYTES];

fn keys() -> ArchivalPKeys {
    derive_archival_p_keys(
        &MASTER,
        &derive_exit_keys(&MASTER, Network::Mainnet, 0).expect("exit keys derive"),
        &derive_slot_claim_anchors(&MASTER, Network::Mainnet, 0),
    )
    .expect("derive P keys")
}

/// The identity-only fast path is byte-identical to the full bundle's
/// `hybrid_bond_id` — same KDF labels, same build, no new domain. This
/// bites against either path changing its seed derivation alone (the
/// probe cache and the resident actor would then disagree on a persona's
/// public id and the bond watch would sight nothing).
#[test]
fn identity_pk_matches_the_full_bundle() {
    for slot in [0u32, 1, 7, 4_000_000] {
        let full = derive_archival_p_keys(
            &MASTER,
            &derive_exit_keys(&MASTER, Network::Mainnet, slot).expect("exit keys derive"),
            &derive_slot_claim_anchors(&MASTER, Network::Mainnet, slot),
        )
        .expect("full bundle");
        let fast =
            derive_archival_p_identity_pk(&MASTER, Network::Mainnet, slot).expect("identity-only");
        assert_eq!(
            fast.to_canonical_bytes().expect("encode fast"),
            full.hybrid_bond_id()
                .to_canonical_bytes()
                .expect("encode full"),
            "slot {slot}: identity-only derivation diverged from the bundle"
        );
    }
}

#[test]
fn derivation_is_deterministic() {
    let a = keys();
    let b = keys();
    assert_eq!(
        a.custody.hybrid_sign_pk.to_canonical_bytes().unwrap(),
        b.custody.hybrid_sign_pk.to_canonical_bytes().unwrap()
    );
    assert_eq!(
        a.custody.bond_spend_pk.to_canonical_bytes().unwrap(),
        b.custody.bond_spend_pk.to_canonical_bytes().unwrap()
    );
    assert_eq!(
        a.custody.spend_pk.as_canonical_bytes(),
        b.custody.spend_pk.as_canonical_bytes()
    );
}

#[test]
fn hybrid_bond_id_is_the_identity_key() {
    let k = keys();
    assert_eq!(
        k.hybrid_bond_id().to_canonical_bytes().unwrap(),
        k.custody.hybrid_sign_pk.to_canonical_bytes().unwrap(),
        "hybrid_bond_id must equal hybrid_sign_pk (§9.4)"
    );
}

/// GF-1-carve independence: the identity key, the debit authorizer, and the
/// address spend key are derived under distinct labels and must be distinct
/// keys. A future label-drift that collapsed two of them would trip here.
#[test]
fn identity_debit_and_address_keys_are_independent() {
    let k = keys();
    assert_ne!(
        k.custody.hybrid_sign_pk.ed25519, k.custody.bond_spend_pk.ed25519,
        "identity and bond-spend Ed25519 halves must differ"
    );
    assert_ne!(
        k.custody.hybrid_sign_pk.ml_dsa, k.custody.bond_spend_pk.ml_dsa,
        "identity and bond-spend ML-DSA halves must differ"
    );
    // The identity Ed25519 half is a dedicated seed, NOT the address spend
    // pubkey — the privacy property the §9.3 resolution establishes.
    assert_ne!(
        &k.custody.hybrid_sign_pk.ed25519,
        k.custody.spend_pk.as_canonical_bytes(),
        "identity Ed25519 must not equal the address spend pubkey (privacy)"
    );
}

/// Label-sensitivity negative: wrong label → wrong key. This proves the
/// GF-1-carve independence is delivered by domain separation in the HKDF
/// `info`, not merely asserted — the standoff-trap discipline applied to
/// label drift. A change to any label string flips the derived bytes.
#[test]
fn wrong_label_yields_different_key() {
    // Same (seed, net, slot); only the label differs.
    let account = p_expand_32(&MASTER, Network::Mainnet, ARCHIVAL_P_ACCOUNT_SIGN_INFO, 0);
    let bond = p_expand_32(&MASTER, Network::Mainnet, ARCHIVAL_P_BOND_SPEND_ED_INFO, 0);
    assert_ne!(
        account.as_slice(),
        bond.as_slice(),
        "distinct labels must give distinct seeds"
    );

    // A one-byte label perturbation must also diverge. The bytes are not a
    // family row; production expansion cannot take them.
    let mut tweaked = ARCHIVAL_P_ACCOUNT_SIGN_INFO.info().to_vec();
    let last = tweaked.len() - 1;
    tweaked[last] ^= 0x01;
    let perturbed = expand_info::<SEED_LABEL_BYTES>(&MASTER, Network::Mainnet, &tweaked, 0);
    assert_ne!(
        account.as_slice(),
        perturbed.as_slice(),
        "a 1-byte label change must change the seed"
    );

    // GF-9 serving key is a distinct label from the identity account-sign seed:
    // the two L=32 Ed25519 seeds under the same (seed, net, slot) must
    // differ, or the serving `.onion` would leak the on-chain identity key.
    let hs_id = derive_p_hs_id_seed(&MASTER, Network::Mainnet, 0);
    assert_ne!(
        account.as_slice(),
        hs_id.as_slice(),
        "hs-id serving seed must differ from the identity account-sign seed"
    );
}

/// `p_slot` separation: distinct slots derive distinct personas.
#[test]
fn distinct_slots_yield_distinct_personas() {
    let k0 = derive_archival_p_keys(
        &MASTER,
        &derive_exit_keys(&MASTER, Network::Mainnet, 0).expect("exit keys derive"),
        &derive_slot_claim_anchors(&MASTER, Network::Mainnet, 0),
    )
    .unwrap();
    let k1 = derive_archival_p_keys(
        &MASTER,
        &derive_exit_keys(&MASTER, Network::Mainnet, 1).expect("exit keys derive"),
        &derive_slot_claim_anchors(&MASTER, Network::Mainnet, 1),
    )
    .unwrap();
    assert_ne!(
        k0.custody.hybrid_sign_pk.to_canonical_bytes().unwrap(),
        k1.custody.hybrid_sign_pk.to_canonical_bytes().unwrap()
    );
    assert_ne!(
        k0.custody.spend_pk.as_canonical_bytes(),
        k1.custody.spend_pk.as_canonical_bytes()
    );
}

/// Recovery: a wallet restored from its seed holds the receipt key the
/// bond record names. A receipt signed before the restore verifies under
/// the public half derived after it, and the derivation is the one the
/// two seed functions and the scheme's seeded key generation compose to.
#[test]
fn receipt_key_recovers_from_the_seed() {
    use crate::signature::{SignatureScheme, SCHEME_DOMAIN_RECEIPT};

    let before = keys();
    let after = keys();
    assert_eq!(
        before.serving.receipt_sign_pk,
        after.serving.receipt_sign_pk
    );

    let transcript = [0x5a_u8; 112];
    let receipt = HybridEd25519FnDsa
        .sign(
            &before.serving.receipt_sign_sk,
            SCHEME_DOMAIN_RECEIPT,
            &transcript,
        )
        .expect("the receipt key signs");
    HybridEd25519FnDsa
        .verify(
            &after.serving.receipt_sign_pk,
            SCHEME_DOMAIN_RECEIPT,
            &transcript,
            &receipt,
        )
        .expect("a receipt made before a restore verifies after it");

    let ed = derive_p_receipt_ed_seed(&MASTER, Network::Mainnet, 0);
    let fn_dsa = derive_p_receipt_fn_dsa_seed(&MASTER, Network::Mainnet, 0);
    let (composed, _) =
        HybridEd25519FnDsa::keypair_from_seeds(&ed, &fn_dsa).expect("seeded keygen");
    assert_eq!(
        composed, before.serving.receipt_sign_pk,
        "the bundle's receipt key is the two labelled seeds through seeded keygen"
    );
}

/// The receipt key is per slot and per network, as every sibling is: a
/// persona's receipts link to no other persona of the wallet, and the
/// same wallet's receipt key on stagenet is not its key on mainnet.
#[test]
fn receipt_key_is_scoped_to_slot_and_network() {
    let here = keys();
    let other_slot = derive_archival_p_keys(
        &MASTER,
        &derive_exit_keys(&MASTER, Network::Mainnet, 1).expect("exit keys derive"),
        &derive_slot_claim_anchors(&MASTER, Network::Mainnet, 1),
    )
    .expect("slot 1");
    let other_net = derive_archival_p_keys(
        &MASTER,
        &derive_exit_keys(&MASTER, Network::Stagenet, 0).expect("exit keys derive"),
        &derive_slot_claim_anchors(&MASTER, Network::Stagenet, 0),
    )
    .expect("stagenet");
    let other_seed = derive_archival_p_keys(
        &[0x34u8; MASTER_SEED_BYTES],
        &derive_exit_keys(&[0x34u8; MASTER_SEED_BYTES], Network::Mainnet, 0)
            .expect("exit keys derive"),
        &derive_slot_claim_anchors(&[0x34u8; MASTER_SEED_BYTES], Network::Mainnet, 0),
    )
    .expect("another wallet");
    for (what, other) in [
        ("slot", &other_slot),
        ("network", &other_net),
        ("seed", &other_seed),
    ] {
        assert_ne!(
            here.serving.receipt_sign_pk, other.serving.receipt_sign_pk,
            "a different {what} must give a different receipt key"
        );
    }
}

/// Algorithm isolation (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §6.3): the
/// receipt key shares no seed with the identity key, the bond-spend key
/// or the onion identity. Its Ed25519 half is the one place a shared seed
/// would show as equal public bytes.
#[test]
fn receipt_key_shares_no_seed_with_its_siblings() {
    let net = Network::Mainnet;
    let receipt_ed = derive_p_receipt_ed_seed(&MASTER, net, 0);
    let receipt_fn_dsa = derive_p_receipt_fn_dsa_seed(&MASTER, net, 0);
    assert_ne!(receipt_ed.as_slice(), receipt_fn_dsa.as_slice());
    for (what, sibling) in [
        ("account-sign", derive_p_account_sign_seed(&MASTER, net, 0)),
        ("ml-dsa", derive_p_ml_dsa_seed(&MASTER, net, 0)),
        (
            "bond-spend ed25519",
            derive_p_bond_spend_ed_seed(&MASTER, net, 0),
        ),
        (
            "bond-spend ml-dsa",
            derive_p_bond_spend_ml_dsa_seed(&MASTER, net, 0),
        ),
        ("hs-id", derive_p_hs_id_seed(&MASTER, net, 0)),
    ] {
        assert_ne!(
            receipt_ed.as_slice(),
            sibling.as_slice(),
            "receipt ed25519 vs {what}"
        );
        assert_ne!(
            receipt_fn_dsa.as_slice(),
            sibling.as_slice(),
            "receipt fn-dsa vs {what}"
        );
    }

    let k = keys();
    let receipt_ed_pk = SigningKey::from_bytes(&receipt_ed)
        .verifying_key()
        .to_bytes();
    assert_ne!(receipt_ed_pk, k.custody.hybrid_sign_pk.ed25519);
    assert_ne!(receipt_ed_pk, k.custody.bond_spend_pk.ed25519);
    assert_ne!(&receipt_ed_pk, k.custody.spend_pk.as_canonical_bytes());
}

/// The family is one list. A label outside it is not expanded, and no row is
/// a prefix of another or of a principal-path label.
#[test]
fn labels_are_prefix_free_hyphenated_and_versioned() {
    assert!(!ARCHIVAL_P_LABELS.is_empty(), "the family has no rows");
    assert!(family_is_prefix_free());
    assert!(family_avoids_principal_labels());
    for label in ARCHIVAL_P_LABELS {
        let info = label.info();
        let text = String::from_utf8_lossy(info);
        assert!(info.ends_with(b"-v1"), "{text}");
        assert!(info.starts_with(b"shekyl-archival-p-"), "{text}");
        assert!(
            info.iter()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-'),
            "{text}: the family is lower-case, digits and hyphens"
        );
        for principal in PRINCIPAL_LABELS {
            assert_ne!(info, *principal, "{text} reuses a principal label");
            assert!(
                !info.starts_with(principal) && !principal.starts_with(info),
                "{text} shares a prefix with a principal label"
            );
        }
    }
}

/// The frozen info-string layout: `LABEL ‖ 0x00 ‖ p_slot_le32`.
#[test]
fn info_string_layout_is_frozen() {
    let info = p_info(ARCHIVAL_P_SPEND_INFO.info(), 0x0403_0201);
    let mut expected = ARCHIVAL_P_SPEND_INFO.info().to_vec();
    expected.push(0x00);
    expected.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);
    assert_eq!(info, expected);
}

/// A slot's claim keys are FIPS 204's key generation from the slot label's
/// `ξ` and the SLH-DSA split of the slot label's 72 bytes, the account's
/// claim-key derivation with the slot's labels (`PQ_OUTPUT_KEY_CUSTODY.md`
/// §12.4). Not the ChaCha-stream keygen the persona's other ML-DSA keys use.
#[test]
fn slot_claim_keys_are_the_claim_keygen_over_the_slot_labels() {
    use fips204::traits::{KeyGen as _, SerDes as _};
    use fips205::traits::SerDes as _;

    let master = [0x5c; MASTER_SEED_BYTES];
    let (net, slot) = (Network::Testnet, 9);
    let cases = [
        (
            derive_persona_claim_public_keys(&master, net, slot),
            ARCHIVAL_P_CLAIM_ML_DSA_INFO,
            ARCHIVAL_P_CLAIM_SLH_DSA_INFO,
        ),
        (
            derive_exit_claim_public_keys(&master, net, slot),
            ARCHIVAL_P_EXIT_CLAIM_ML_DSA_INFO,
            ARCHIVAL_P_EXIT_CLAIM_SLH_DSA_INFO,
        ),
    ];
    for (keys, ml_dsa, slh_dsa) in cases {
        let xi = p_expand(&master, net, ml_dsa, slot);
        let (pk, sk) = fips204::ml_dsa_65::KG::keygen_from_seed(&xi);
        drop(sk);
        assert_eq!(keys.ml_dsa_65(), &pk.into_bytes(), "{ml_dsa:?}");

        let seed = p_expand(&master, net, slh_dsa, slot);
        let (pk, sk) = crate::message_signing::slh_identity_from_okm(&seed);
        drop(sk);
        assert_eq!(keys.slh_dsa(), &pk.into_bytes(), "{slh_dsa:?}");
        // PK.seed is the expand's last third.
        let n = crate::message_signing::SLH_192S_N;
        assert_eq!(keys.slh_dsa()[..n], seed[2 * n..], "{slh_dsa:?}");
    }
}

/// A slot's two anchors are not each other's, not the account's, and not
/// another slot's or another network's: a claim reveals its keys, and a
/// shared pair would link what §12.4 keeps apart.
#[test]
fn slot_claim_anchors_are_distinct_by_role_slot_and_network() {
    let master = [0x5c; MASTER_SEED_BYTES];
    let anchors = [
        derive_persona_claim_public_keys(&master, Network::Mainnet, 0).anchor(),
        derive_exit_claim_public_keys(&master, Network::Mainnet, 0).anchor(),
        crate::claim_key::account_claim_public_keys(&master, Network::Mainnet)
            .expect("the account's claim keys derive")
            .anchor(),
        derive_persona_claim_public_keys(&master, Network::Mainnet, 1).anchor(),
        derive_exit_claim_public_keys(&master, Network::Stagenet, 0).anchor(),
    ];
    for (i, a) in anchors.iter().enumerate() {
        for b in &anchors[i + 1..] {
            assert_ne!(a, b, "anchor {i} repeats");
        }
    }
    // Deterministic: the wallet rederives a slot's anchors at open.
    assert_eq!(
        anchors[0],
        derive_persona_claim_public_keys(&master, Network::Mainnet, 0).anchor()
    );
}
