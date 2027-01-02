// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! STS-Q18's requirement 3: neither block's seeds make a key outside its
//! named list.
//!
//! Three things together show it:
//! - A seed set's fields and its list come from one `persona_seed_set!`
//!   row each, and its derivation expands each field from the label in
//!   that row. A seed the list does not name has no field to live in.
//! - [`the_lists_are_the_ruled_lists`] and
//!   [`every_label_is_in_one_block_or_named_in_neither`] pin each list to
//!   STS-Q18's text and sort every row of [`ARCHIVAL_P_LABELS`] into
//!   serving, custody or neither, by name. A label added to the family
//!   fails the second test until it is sorted; the wallet's handoff label
//!   (slice 5) joins `IN_NEITHER_BLOCK` when it lands.
//! - [`from_seeds_rebuilds_exactly_the_pinned_public_keys`] shows the keys
//!   each half builds are the keys `ARCHIVAL_P_DERIVE_V2` and
//!   `ARCHIVAL_EXIT_DERIVE_V1` pin, so no key is built from anything but
//!   those seeds.

use super::*;
use crate::archival_p::{
    derive_archival_p_keys, derive_exit_keys, derive_slot_claim_anchors,
    ARCHIVAL_P_CLAIM_ML_DSA_INFO, ARCHIVAL_P_CLAIM_SLH_DSA_INFO, ARCHIVAL_P_CONTROL_ED_INFO,
    ARCHIVAL_P_CONTROL_ML_DSA_INFO, ARCHIVAL_P_EXIT_CLAIM_ML_DSA_INFO,
    ARCHIVAL_P_EXIT_CLAIM_SLH_DSA_INFO, ARCHIVAL_P_EXIT_KEM_INFO, ARCHIVAL_P_EXIT_SPEND_INFO,
    ARCHIVAL_P_EXIT_VIEW_INFO, ARCHIVAL_P_LABELS,
};
use shekyl_locked_pages::{Need, Reservation};

const P_DERIVE_V2: &str =
    include_str!("../../../docs/test_vectors/ARCHIVAL_P_DERIVE_V2/vectors.json");
const EXIT_DERIVE_V1: &str =
    include_str!("../../../docs/test_vectors/ARCHIVAL_EXIT_DERIVE_V1/vectors.json");

/// STS-Q18's serving list, as its text names it.
const RULED_SERVING: &[&[u8]] = &[
    ARCHIVAL_P_HS_ID_INFO.info(),
    ARCHIVAL_P_RECEIPT_ED_INFO.info(),
    ARCHIVAL_P_RECEIPT_FN_DSA_INFO.info(),
];

/// STS-Q18's custody list, as its text names it.
const RULED_CUSTODY: &[&[u8]] = &[
    ARCHIVAL_P_SPEND_INFO.info(),
    ARCHIVAL_P_VIEW_INFO.info(),
    ARCHIVAL_P_KEM_INFO.info(),
    ARCHIVAL_P_ACCOUNT_SIGN_INFO.info(),
    ARCHIVAL_P_ML_DSA_INFO.info(),
    ARCHIVAL_P_BOND_SPEND_ED_INFO.info(),
    ARCHIVAL_P_BOND_SPEND_ML_DSA_INFO.info(),
    ARCHIVAL_P_RELEASE_TX_SEED_INFO.info(),
];

/// The labels STS-Q18 keeps out of both blocks: the exit keys, the control
/// key and the claim keys. The handoff key's label joins this list in
/// slice 5.
const IN_NEITHER_BLOCK: &[&[u8]] = &[
    ARCHIVAL_P_EXIT_SPEND_INFO.info(),
    ARCHIVAL_P_EXIT_VIEW_INFO.info(),
    ARCHIVAL_P_EXIT_KEM_INFO.info(),
    ARCHIVAL_P_CONTROL_ED_INFO.info(),
    ARCHIVAL_P_CONTROL_ML_DSA_INFO.info(),
    ARCHIVAL_P_CLAIM_ML_DSA_INFO.info(),
    ARCHIVAL_P_CLAIM_SLH_DSA_INFO.info(),
    ARCHIVAL_P_EXIT_CLAIM_ML_DSA_INFO.info(),
    ARCHIVAL_P_EXIT_CLAIM_SLH_DSA_INFO.info(),
];

fn infos(list: &[ArchivalPLabelRef]) -> Vec<&'static [u8]> {
    list.iter().map(|row| row.info()).collect()
}

fn count(list: &[&[u8]], info: &[u8]) -> usize {
    list.iter().filter(|entry| **entry == info).count()
}

#[test]
fn the_lists_are_the_ruled_lists() {
    assert_eq!(infos(PERSONA_SERVING_SEED_LABELS), RULED_SERVING);
    assert_eq!(infos(PERSONA_CUSTODY_SEED_LABELS), RULED_CUSTODY);
    assert_eq!(PERSONA_SERVING_SEED_BYTES, 96);
    assert_eq!(PERSONA_CUSTODY_SEED_BYTES, 352);
}

#[test]
fn every_label_is_in_one_block_or_named_in_neither() {
    let serving = infos(PERSONA_SERVING_SEED_LABELS);
    let custody = infos(PERSONA_CUSTODY_SEED_LABELS);
    // Every misplaced label is reported, not only the first: a label moved
    // into a block shows both where it went and the one it displaced.
    let mut faults = Vec::new();
    for row in ARCHIVAL_P_LABELS {
        let info = row.info();
        let places = (
            count(&serving, info),
            count(&custody, info),
            count(IN_NEITHER_BLOCK, info),
        );
        if !matches!(places, (1, 0, 0) | (0, 1, 0) | (0, 0, 1)) {
            faults.push(format!(
                "{} is in (serving, custody, neither) = {places:?}",
                String::from_utf8_lossy(info)
            ));
        }
    }
    // Every entry of the three lists is a family row, so none can name a
    // label the family does not hold.
    let family = infos(ARCHIVAL_P_LABELS);
    for info in serving.iter().chain(&custody).chain(IN_NEITHER_BLOCK) {
        if count(&family, info) != 1 {
            faults.push(format!(
                "{} is not one row of the family",
                String::from_utf8_lossy(info)
            ));
        }
    }
    assert!(
        faults.is_empty(),
        "each label must be in exactly one of serving, custody or neither:\n{}",
        faults.join("\n")
    );
}

fn vectors(json: &str) -> serde_json::Value {
    serde_json::from_str(json).expect("vector file parses")
}

fn master(v: &serde_json::Value) -> [u8; MASTER_SEED_BYTES] {
    hex::decode(v["master_seed_hex"].as_str().expect("master_seed_hex"))
        .expect("hex")
        .try_into()
        .expect("64 bytes")
}

fn net(v: &serde_json::Value) -> Network {
    Network::from_name(v["network"].as_str().expect("network")).expect("known network")
}

fn slot(v: &serde_json::Value) -> u32 {
    u32::try_from(v["p_slot"].as_u64().expect("p_slot")).expect("u32 slot")
}

fn expected(v: &serde_json::Value, field: &str) -> Vec<u8> {
    hex::decode(v["expected"][field].as_str().expect(field)).expect("hex")
}

fn reserve(need: &Need) -> Reservation {
    crate::test_arena::reserve(need)
}

/// The wallet's two blocks, read into the arena as the staking service
/// reads their handoff.
fn into_arena(
    custody: &PersonaCustodyBlock,
    serving: &PersonaServingBlock,
) -> (PersonaCustodyBlock<InArena>, PersonaServingBlock<InArena>) {
    (
        PersonaCustodyBlock::from_handoff(
            &custody.to_handoff().expect("handoff"),
            custody.net(),
            custody.p_slot(),
            &mut reserve(&PersonaCustodyBlock::<InArena>::NEED),
        )
        .expect("custody"),
        PersonaServingBlock::from_handoff(
            &serving.to_handoff(),
            serving.net(),
            serving.p_slot(),
            &mut reserve(&PersonaServingBlock::<InArena>::NEED),
        )
        .expect("serving"),
    )
}

fn custody_keys_of(
    block: &PersonaCustodyBlock<InArena>,
) -> Result<PersonaCustodyKeys<InArena>, PersonaHalfError> {
    PersonaCustodyKeys::from_seeds(block, &mut reserve(&PersonaCustodyKeys::<InArena>::NEED))
}

fn serving_keys_of(
    block: &PersonaServingBlock<InArena>,
) -> Result<PersonaServingKeys<InArena>, PersonaHalfError> {
    PersonaServingKeys::from_seeds(block, &mut reserve(&PersonaServingKeys::<InArena>::NEED))
}

/// Each tuple's two halves, through the path a half takes at start: derive
/// the handoff, read it into the arena, then `from_seeds` on each block.
fn halves_from_blocks(
    v: &serde_json::Value,
) -> (
    PersonaCustodyKeys<InArena>,
    PersonaServingKeys<InArena>,
    PersonaCustodyBlock<InArena>,
) {
    let (custody_block, serving_block) = derive_persona_handoff(
        &master(v),
        &derive_exit_keys(&master(v), net(v), slot(v)).expect("exit keys derive"),
        &derive_slot_claim_anchors(&master(v), net(v), slot(v)),
    )
    .expect("handoff");
    let (custody_block, serving_block) = into_arena(&custody_block, &serving_block);
    let serving = serving_keys_of(&serving_block).expect("serving half");
    let custody = custody_keys_of(&custody_block).expect("custody half");
    (custody, serving, custody_block)
}

#[test]
fn from_seeds_rebuilds_exactly_the_pinned_public_keys() {
    let derive = vectors(P_DERIVE_V2);
    let exit = vectors(EXIT_DERIVE_V1);
    let tier2 = derive["tier2"].as_array().expect("tier2");
    assert!(!tier2.is_empty(), "no ARCHIVAL_P_DERIVE_V2 bundle vectors");
    for v in tier2 {
        let id = v["id"].as_str().expect("id");
        let (custody, serving, block) = halves_from_blocks(v);
        let rows: [(&str, Vec<u8>); 7] = [
            (
                "spend_pk_hex",
                custody.spend_pk.as_canonical_bytes().to_vec(),
            ),
            ("view_pk_hex", custody.view_pk.as_canonical_bytes().to_vec()),
            ("x25519_pk_hex", custody.x25519_pk.to_vec()),
            ("ml_kem_ek_hex", custody.ml_kem_ek.to_vec()),
            (
                "hybrid_sign_pk_hex",
                custody.hybrid_sign_pk.to_canonical_bytes().expect("pk"),
            ),
            (
                "bond_spend_pk_hex",
                custody.bond_spend_pk.to_canonical_bytes().expect("pk"),
            ),
            (
                "receipt_sign_pk_hex",
                serving.receipt_sign_pk.to_canonical_bytes(),
            ),
        ];
        for (field, got) in rows {
            assert_eq!(got, expected(v, field), "{id}: {field}");
        }
        // The custody half carries the receipt key it cannot rebuild: the
        // serving half's, as built.
        assert_eq!(
            block
                .public()
                .serving()
                .receipt_sign_pk()
                .to_canonical_bytes(),
            expected(v, "receipt_sign_pk_hex"),
            "{id}: the carried receipt key"
        );

        // The release's R, pinned by the exit vectors for the same tuple.
        let release = exit["tier2"]
            .as_array()
            .expect("exit tier2")
            .iter()
            .find(|e| e["id"] == v["id"])
            .unwrap_or_else(|| panic!("{id}: no ARCHIVAL_EXIT_DERIVE_V1 vector"));
        assert_eq!(
            custody.release_tx_key().public_bytes().to_vec(),
            expected(release, "release_tx_public_key_hex"),
            "{id}: release R"
        );
    }

    // The onion public key, pinned per tuple by the tier-1 vectors.
    let onion_vectors: Vec<_> = derive["tier1"]
        .as_array()
        .expect("tier1")
        .iter()
        .filter(|v| v["kind"] == "hs_id_pubkey")
        .collect();
    assert!(!onion_vectors.is_empty(), "no hs_id_pubkey vectors");
    for v in onion_vectors {
        let (custody, serving, _) = halves_from_blocks(v);
        let pinned = expected(v, "out_hex");
        assert_eq!(
            serving.onion_key().public_key().to_vec(),
            pinned,
            "{}",
            v["id"]
        );
        assert_eq!(
            custody.onion_pk.to_vec(),
            pinned,
            "{}: the carried onion key",
            v["id"]
        );
    }
}

/// The halves the staking service builds in the arena from a block are the
/// wallet's bundle: the same keys, by the same builder (Rick, 2027-01-02,
/// the persona PR, item 8).
#[test]
fn the_halves_are_the_wallets_bundle() {
    let seed = [0x5a; MASTER_SEED_BYTES];
    for (net, p_slot) in [(Network::Mainnet, 0), (Network::Testnet, 9)] {
        let bundle = derive_archival_p_keys(
            &seed,
            &derive_exit_keys(&seed, net, p_slot).expect("exit keys derive"),
            &derive_slot_claim_anchors(&seed, net, p_slot),
        )
        .expect("bundle");
        let (custody_block, serving_block) = derive_persona_handoff(
            &seed,
            &derive_exit_keys(&seed, net, p_slot).expect("exit keys derive"),
            &derive_slot_claim_anchors(&seed, net, p_slot),
        )
        .expect("handoff");
        let (custody_block, serving_block) = into_arena(&custody_block, &serving_block);
        let custody = custody_keys_of(&custody_block).expect("custody");
        let serving = serving_keys_of(&serving_block).expect("serving");
        assert_eq!(custody.spend_pk, bundle.custody.spend_pk);
        assert_eq!(custody.view_pk, bundle.custody.view_pk);
        assert_eq!(custody.ml_kem_ek, bundle.custody.ml_kem_ek);
        assert_eq!(custody.x25519_pk, bundle.custody.x25519_pk);
        assert_eq!(
            custody
                .hybrid_sign_pk
                .to_canonical_bytes()
                .expect("encodes"),
            bundle
                .custody
                .hybrid_sign_pk
                .to_canonical_bytes()
                .expect("encodes")
        );
        assert_eq!(
            custody.bond_spend_pk.to_canonical_bytes().expect("encodes"),
            bundle
                .custody
                .bond_spend_pk
                .to_canonical_bytes()
                .expect("encodes")
        );
        assert_eq!(serving.public(), bundle.serving.public());
        assert_eq!(
            custody.spend_sk.as_canonical_bytes(),
            bundle.custody.spend_sk.as_canonical_bytes()
        );
        assert_eq!(
            custody.view_sk.as_canonical_bytes(),
            bundle.custody.view_sk.as_canonical_bytes()
        );
        assert_eq!(
            custody.ml_kem_dk.as_canonical_bytes(),
            bundle.custody.ml_kem_dk.as_canonical_bytes()
        );
        assert_eq!(
            custody.hybrid_sign_sk.lend().halves(),
            bundle
                .custody
                .hybrid_sign_sk
                .lend()
                .expect("widths")
                .halves()
        );
        assert_eq!(
            custody.bond_spend_sk.lend().halves(),
            bundle
                .custody
                .bond_spend_sk
                .lend()
                .expect("widths")
                .halves()
        );
        assert_eq!(serving.receipt_sign_pk, bundle.serving.receipt_sign_pk);
        assert_eq!(
            serving.onion_key().expanded_secret(),
            bundle.onion_keypair().expanded_secret()
        );
        assert_eq!(
            custody.release_tx_key().public_bytes(),
            TxKey::from_release_seed(&super::super::derive_release_tx_key_seed(
                &seed, net, p_slot
            ))
            .public_bytes()
        );
        // The hedge key the staking service holds from the block is the
        // one the wallet's own derivation builds (Rick, 2026-12-29).
        assert_eq!(
            custody.hedge_key().key().as_bytes(),
            bundle.custody.hedge_key().key().as_bytes()
        );
    }
}

/// Two slots of one wallet hedge under two keys, and neither is the
/// wallet's own hedge key.
#[test]
fn each_persona_hedges_under_its_own_key() {
    let seed = [0x5a; MASTER_SEED_BYTES];
    let net = Network::Regtest;
    let key_of = |p_slot| {
        let (custody_block, serving_block) = derive_persona_handoff(
            &seed,
            &derive_exit_keys(&seed, net, p_slot).expect("exit keys derive"),
            &derive_slot_claim_anchors(&seed, net, p_slot),
        )
        .expect("handoff");
        let (custody_block, _) = into_arena(&custody_block, &serving_block);
        *custody_keys_of(&custody_block)
            .expect("custody")
            .hedge_key()
            .key()
            .as_bytes()
    };
    let wallet = *crate::tx_seed_hedge::TxSeedHedgeKey::derive(&seed, net)
        .lend()
        .key()
        .as_bytes();
    assert_ne!(key_of(0), key_of(1));
    assert_ne!(key_of(0), wallet);
}

/// A persona's hedge key is the oracle's: from the wide spend seed under
/// `salt_for` and `shekyl/persona-tx-seed-hedge-key-v1`
/// (`TX_SEED_HEDGE_V1.json`'s `persona_vectors`).
#[test]
fn a_persona_hedge_key_matches_the_oracle() {
    let file = vectors(include_str!(
        "../../../docs/test_vectors/TX_SEED_HEDGE_V1.json"
    ));
    let pinned = file["persona_vectors"].as_array().expect("persona_vectors");
    assert!(!pinned.is_empty(), "the file pins no persona vector");
    for (n, v) in pinned.iter().enumerate() {
        let (custody, _, _) = halves_from_blocks(v);
        assert_eq!(
            hex::encode(custody.hedge_key().key().as_bytes()),
            v["hedge_key_hex"].as_str().expect("hedge_key_hex"),
            "persona vector {n}"
        );
    }
}

/// Requirement 1: a block whose stored public half differs from what its
/// seeds rebuild is refused, and the refusal names the key that differs.
#[test]
fn a_changed_public_key_is_refused_by_name() {
    let seed = [0x6b; MASTER_SEED_BYTES];
    let (other_custody, other_serving) = derive_persona_handoff(
        &seed,
        &derive_exit_keys(&seed, Network::Mainnet, 1).expect("exit keys derive"),
        &derive_slot_claim_anchors(&seed, Network::Mainnet, 1),
    )
    .expect("slot 1");

    type ServingChange = fn(&mut PersonaServingPublic, &PersonaServingPublic);
    let serving_cases: [(PersonaKey, ServingChange); 2] = [
        (PersonaKey::Onion, |p, o| p.onion_pk = o.onion_pk),
        (PersonaKey::Receipt, |p, o| {
            p.receipt_sign_pk = o.receipt_sign_pk.clone()
        }),
    ];
    for (key, change) in serving_cases {
        let (custody, serving) = derive_persona_handoff(
            &seed,
            &derive_exit_keys(&seed, Network::Mainnet, 0).expect("exit keys derive"),
            &derive_slot_claim_anchors(&seed, Network::Mainnet, 0),
        )
        .expect("slot 0");
        let (_, mut block) = into_arena(&custody, &serving);
        change(&mut block.public, &other_serving.public);
        match serving_keys_of(&block) {
            Err(PersonaHalfError::Mismatch(named)) => assert_eq!(named, key),
            other => panic!("{key:?}: expected a mismatch, got {:?}", other.err()),
        }
    }

    type Change = fn(&mut PersonaCustodyPublic, &PersonaCustodyPublic);
    let custody_cases: [(PersonaKey, Change); 7] = [
        (PersonaKey::Spend, |p, o| p.spend_pk = o.spend_pk),
        (PersonaKey::View, |p, o| p.view_pk = o.view_pk),
        (PersonaKey::Kem, |p, o| p.ml_kem_ek = o.ml_kem_ek.clone()),
        (PersonaKey::X25519, |p, o| p.x25519_pk = o.x25519_pk),
        (PersonaKey::Identity, |p, o| {
            p.identity_pk = o.identity_pk.clone()
        }),
        (PersonaKey::BondSpend, |p, o| {
            p.bond_spend_pk = o.bond_spend_pk.clone()
        }),
        (PersonaKey::Release, |p, o| p.release_r = o.release_r),
    ];
    for (key, change) in custody_cases {
        let (custody, serving) = derive_persona_handoff(
            &seed,
            &derive_exit_keys(&seed, Network::Mainnet, 0).expect("exit keys derive"),
            &derive_slot_claim_anchors(&seed, Network::Mainnet, 0),
        )
        .expect("slot 0");
        let (mut block, _) = into_arena(&custody, &serving);
        change(&mut block.public, &other_custody.public);
        match custody_keys_of(&block) {
            Err(PersonaHalfError::Mismatch(named)) => assert_eq!(named, key),
            other => panic!("{key:?}: expected a mismatch, got {:?}", other.err()),
        }
    }
}

#[test]
fn a_seed_set_prints_no_bytes() {
    let (custody, serving) = derive_persona_handoff(
        &[0x11; MASTER_SEED_BYTES],
        &derive_exit_keys(&[0x11; MASTER_SEED_BYTES], Network::Mainnet, 0)
            .expect("exit keys derive"),
        &derive_slot_claim_anchors(&[0x11; MASTER_SEED_BYTES], Network::Mainnet, 0),
    )
    .expect("handoff");
    assert_eq!(
        format!("{:?}", serving.seeds),
        "PersonaServingSeeds([REDACTED])"
    );
    assert_eq!(
        format!("{:?}", custody.seeds),
        "PersonaCustodySeeds([REDACTED])"
    );
}
