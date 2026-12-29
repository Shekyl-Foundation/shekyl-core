// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `p_canonical_id` cross-check against the `ARCHIVAL_P_DERIVE_V2` KAT.
//!
//! `shekyl-crypto-pq`'s KAT pins `p_canonical_id` via an inline cSHAKE256 of
//! the envelope frame under the network's name. This test derives the same
//! persona through `crypto_pq::archival_p` and recomputes the id through this
//! crate's `id::p_canonical_id_from_hybrid_pubkey` (the single-source
//! implementation). Both must equal the pinned value, proving the two cSHAKE256
//! paths agree — a divergence here is a consensus fault between
//! wallet derivation and the retention verify surface
//! (`ARCHIVAL_FIREWALL_GATE6.md` §9.5).
//!
//! The pinned hexes mirror `docs/test_vectors/ARCHIVAL_P_DERIVE_V2/vectors.json`.
//! A deliberate derivation-version bump that regenerates that corpus must update
//! these constants in lockstep; that lockstep is exactly the tripwire.

use shekyl_archival_retention::id::{p_canonical_id_from_hybrid_pubkey, P_CANONICAL_ID};
use shekyl_crypto_pq::account::{Network, MASTER_SEED_BYTES};
use shekyl_crypto_pq::archival_p::{
    derive_archival_p_keys, derive_exit_keys, derive_p_hs_id_seed, ARCHIVAL_P_HS_ID_INFO,
};

/// `(master_byte, network, p_slot, expected_p_canonical_id_hex)`,
/// copied from the crypto-pq KAT Tier-2 corpus.
const CASES: &[(u8, Network, u32, &str)] = &[
    (
        0x33,
        Network::Mainnet,
        0,
        "1090a991b51740f1243a9475f009771d56e494e3cab193d44f248ab3564ec473",
    ),
    (
        0x33,
        Network::Mainnet,
        7,
        "357e3610c18cf197c7efaf645d707c913123af394f4f1d30f315e82290f172c6",
    ),
    (
        0x44,
        Network::Testnet,
        0,
        "d4e03edcb4982bea63ccf4e69d6f44d57fc71afac28517a3d1ae2e69326e6cbd",
    ),
    (
        0x33,
        Network::Stagenet,
        3,
        "66e22c7af063cebab04791130f4fd1614389b9bb5f8cfdc0cecf2485929378a5",
    ),
    (
        0x44,
        Network::Regtest,
        2,
        "4532a72981999cf11f79675f3b32b98fdb4bd0dcb7b5c5631e55e2726bb199a2",
    ),
];

#[test]
fn id_rs_reproduces_the_kat_pinned_p_canonical_id() {
    for &(master_byte, net, p_slot, expected_hex) in CASES {
        let master = [master_byte; MASTER_SEED_BYTES];
        let keys = derive_archival_p_keys(
            &master,
            &derive_exit_keys(&master, net, p_slot).expect("exit keys derive"),
            &shekyl_crypto_pq::archival_p::derive_slot_claim_anchors(&master, net, p_slot),
        )
        .expect("derive_archival_p_keys for cross-check");

        let bond_bytes = keys
            .hybrid_bond_id()
            .to_canonical_bytes()
            .expect("hybrid_bond_id canonical bytes");
        let id = p_canonical_id_from_hybrid_pubkey(&net.name_id(), &bond_bytes);

        assert_eq!(
            hex::encode(id),
            expected_hex,
            "p_canonical_id mismatch for {net:?}/slot{p_slot}: \
             id.rs cSHAKE diverged from the crypto-pq KAT pin"
        );
    }
}

/// Domain separation between the **public, on-chain** `P_canonical_id` and the
/// persona's **serving** GF-9 HS-identity seed.
///
/// This invariant moved here from `shekyl-sp-t3-spike::onion_key` when SPIKE-F-4
/// relocated the onion-key derivation onto the production path: the property is
/// now about two production constructions (`P_CANONICAL_ID` in this
/// crate, `ARCHIVAL_P_HS_ID_INFO` in `crypto-pq`), so it belongs where both are
/// visible and the crate is not disposable — not in a spike that may be deleted.
///
/// The requirement is one-directional: an observer holding `P_canonical_id`
/// (public, appears on chain) must get **no** path to the serving onion key. The
/// copy-paste failure that would couple them is a shared domain separator; the
/// two are also produced by different primitives (HKDF-SHA-512 vs cSHAKE256),
/// but the separator distinctness is the assertable guard.
#[test]
fn hs_id_seed_is_domain_separated_from_p_canonical_id() {
    // The two domain separators must differ, and neither may be a prefix of the
    // other (the §9.3 non-prefix-free safety family the hyphen convention keeps).
    let hs_label = ARCHIVAL_P_HS_ID_INFO.info();
    let id_label = P_CANONICAL_ID.customization();
    assert_ne!(
        hs_label, id_label,
        "the HS-id HKDF label must not equal the canonical-id cSHAKE customization"
    );
    assert!(
        !hs_label.starts_with(id_label) && !id_label.starts_with(hs_label),
        "neither separator may be a prefix of the other"
    );

    // And end-to-end on a concrete persona: the derived HS seed and the derived
    // canonical id are distinct 32-byte values. A shared separator (the failure
    // this guards) would have collapsed the two maps.
    let master = [0x33u8; MASTER_SEED_BYTES];
    let hs_id = derive_p_hs_id_seed(&master, Network::Mainnet, 0);
    let keys = derive_archival_p_keys(
        &master,
        &derive_exit_keys(&master, Network::Mainnet, 0).expect("exit keys derive"),
        &shekyl_crypto_pq::archival_p::derive_slot_claim_anchors(&master, Network::Mainnet, 0),
    )
    .expect("derive_archival_p_keys for domain-separation check");
    let bond_bytes = keys
        .hybrid_bond_id()
        .to_canonical_bytes()
        .expect("hybrid_bond_id canonical bytes");
    let pid = p_canonical_id_from_hybrid_pubkey(&Network::Mainnet.name_id(), &bond_bytes);
    assert_ne!(
        &hs_id[..],
        pid.as_bytes(),
        "the serving HS seed must not equal the public canonical id"
    );
}
