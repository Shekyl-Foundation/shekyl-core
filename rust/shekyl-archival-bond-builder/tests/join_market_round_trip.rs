// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Round-trip KAT: construct a JoinMarket bond post and check it against the
//! `shekyl-archival-retention` verify side (`ARCHIVAL_BOND_CONSTRUCTION.md` §3).
//!
//! This is the honest milestone for PR 0–1: construction validated against
//! verify in a unit-test round-trip with a **synthetic** balance witness. It is
//! *not* a bond on a real chain — the FCMP++ membership proofs over the real
//! curve tree are CT-5 work (§8). The two verify entrypoints exercised here —
//! `verify_join_market_bond_post` (vin semantics) and
//! `verify_bond_post_ct_balance` (commitment sum) — are exactly the §3 KAT
//! targets and neither consults a membership proof.

use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT as G, scalar::Scalar};

use shekyl_archival_bond_builder::{build_join_market_vin, verify_credit_funding, BondBuildError};
use shekyl_archival_retention::{
    bond_floor, verify_bond_post_ct_balance, verify_join_market_bond_post, BondCtBalanceError,
    BondTerm, HoldingsDescriptor, HoldingsKind, ShardSet,
};
use shekyl_crypto_pq::account::{Network, MASTER_SEED_BYTES};
use shekyl_crypto_pq::archival_p::{derive_archival_p_keys, derive_exit_keys};
use shekyl_ct_balance::amount_commitment;
use shekyl_units::{AtomicUnits, NonZeroAtomicUnits};

const MASTER: [u8; MASTER_SEED_BYTES] = [0x33u8; MASTER_SEED_BYTES];

/// `mask * G + amount * H`, the masked commitment the verify side decompresses
/// and sums. Built inline here (the synthetic witness); in the real path the
/// prover (`shekyl-tx-builder::sign_transaction_with_terms`) emits these.
fn commit(amount: u64, mask: &Scalar) -> [u8; 32] {
    (mask * G + amount_commitment(AtomicUnits::from_raw(amount)))
        .compress()
        .to_bytes()
}

fn shard_set(shard_ids: Vec<u64>) -> HoldingsDescriptor {
    HoldingsDescriptor {
        kind: HoldingsKind::ShardSetCompact,
        shard_ids: ShardSet::new(shard_ids).expect("valid holdings fixture"),
    }
}

#[test]
fn join_market_construct_verifies_against_retention() {
    let keys = derive_archival_p_keys(
        &MASTER,
        &derive_exit_keys(&MASTER, Network::Mainnet, 0).expect("exit keys derive"),
        &shekyl_crypto_pq::archival_p::derive_slot_claim_anchors(&MASTER, Network::Mainnet, 0),
    )
    .expect("derive P keys");
    let holdings = shard_set(vec![7, 42]);
    let floor = bond_floor(&holdings, shekyl_archival_retention::archival_params());
    assert!(floor > 0);

    // --- construct: vin (no on-vin signature; authorization rides surface A) ---
    let built = build_join_market_vin(
        keys.bond_post_keys(),
        holdings.clone(),
        [0xEE; 32],
        shekyl_types::ExitOutputsHash::from_bytes([0u8; 32]),
    )
    .expect("build JoinMarket vin");

    // The vin is shaped exactly as the credit-path verify side requires.
    assert_eq!(built.vin().bonded_total_atomic, floor);
    assert_eq!(built.vin().bond_credit, floor);
    assert_eq!(built.vin().bond_debit, 0);

    // --- verify (1/2): vin semantics, record does not yet exist ---
    verify_join_market_bond_post(built.vin(), false).expect("verify accepts fresh JoinMarket post");

    // --- construct the synthetic RCT credit witness ---
    // One funding input committing F = change + fee + floor; one change output.
    // A shared mask makes the pseudo-out and output masks cancel, leaving only
    // the cleartext amount balance the verify side checks.
    const CHANGE: u64 = 1_000_000;
    const FEE: u64 = 2_000;
    let funding = CHANGE + FEE + floor;
    verify_credit_funding(
        AtomicUnits::from_raw(funding),
        AtomicUnits::from_raw(CHANGE),
        AtomicUnits::from_raw(FEE),
        &built,
    )
    .expect("credit funding rule holds");

    let mask = Scalar::from_bytes_mod_order([0x5Au8; 32]);
    let pseudo_outs = commit(funding, &mask);
    let out_masks = commit(CHANGE, &mask);

    // --- verify (2/2): CT cleartext balance, bond_credit = floor on output ---
    verify_bond_post_ct_balance(
        &pseudo_outs,
        &out_masks,
        FEE,
        BondTerm::Credit(
            NonZeroAtomicUnits::new(AtomicUnits::from_raw(floor)).expect("bond floor is non-zero"),
        ),
    )
    .expect("bond-post CT balance closes with bond_credit = floor");
}

#[test]
fn imbalanced_funding_is_rejected_before_proving() {
    let keys = derive_archival_p_keys(
        &MASTER,
        &derive_exit_keys(&MASTER, Network::Mainnet, 0).expect("exit keys derive"),
        &shekyl_crypto_pq::archival_p::derive_slot_claim_anchors(&MASTER, Network::Mainnet, 0),
    )
    .expect("derive P keys");
    let built = build_join_market_vin(
        keys.bond_post_keys(),
        shard_set(vec![1]),
        [0xEE; 32],
        shekyl_types::ExitOutputsHash::from_bytes([0u8; 32]),
    )
    .expect("build JoinMarket vin");

    // Funding short by 1 atomic unit: caught at the amount level.
    let result = verify_credit_funding(
        AtomicUnits::from_raw(99),
        AtomicUnits::from_raw(50),
        AtomicUnits::from_raw(10),
        &built,
    );
    assert!(matches!(
        result,
        Err(BondBuildError::CreditImbalance { .. })
    ));
}

#[test]
fn wrong_credit_amount_breaks_the_balance() {
    let keys = derive_archival_p_keys(
        &MASTER,
        &derive_exit_keys(&MASTER, Network::Mainnet, 0).expect("exit keys derive"),
        &shekyl_crypto_pq::archival_p::derive_slot_claim_anchors(&MASTER, Network::Mainnet, 0),
    )
    .expect("derive P keys");
    let holdings = shard_set(vec![7, 42]);
    let floor = bond_floor(&holdings, shekyl_archival_retention::archival_params());
    let built = build_join_market_vin(
        keys.bond_post_keys(),
        holdings,
        [0xEE; 32],
        shekyl_types::ExitOutputsHash::from_bytes([0u8; 32]),
    )
    .expect("build JoinMarket vin");

    const CHANGE: u64 = 1_000_000;
    const FEE: u64 = 2_000;
    let funding = CHANGE + FEE + floor;
    let mask = Scalar::from_bytes_mod_order([0x5Au8; 32]);
    let pseudo_outs = commit(funding, &mask);
    let out_masks = commit(CHANGE, &mask);

    // Claiming a bond_credit other than the funded floor must not balance.
    let result = verify_bond_post_ct_balance(
        &pseudo_outs,
        &out_masks,
        FEE,
        BondTerm::Credit(
            NonZeroAtomicUnits::new(AtomicUnits::from_raw(floor - 1))
                .expect("bond floor is non-zero"),
        ),
    );
    assert_eq!(result, Err(BondCtBalanceError::SumMismatch));
    assert_eq!(built.vin().bond_credit, floor);
}

/// The constructor emits the JoinMarket (wire `post_kind` 5): the post
/// commits exactly the persona's derived receipt key
/// (`ArchivalPKeys::receipt_sign_pk`), beside the persona's own
/// `bond_spend_pk`. The key is one CEN-J28 admits — it parses back, through
/// the function admission calls, to the key the persona holds — and the
/// post survives both wire representations byte for byte.
#[test]
fn join_market_commits_the_personas_receipt_key() {
    use shekyl_archival_bond_builder::bond_post_input;
    use shekyl_archival_retention::{ArchivalBondPostVin, BondPostKind};
    use shekyl_crypto_pq::fn_dsa_hybrid::FnDsaHybridPublicKey;

    let keys = derive_archival_p_keys(
        &MASTER,
        &derive_exit_keys(&MASTER, Network::Mainnet, 0).expect("exit keys derive"),
        &shekyl_crypto_pq::archival_p::derive_slot_claim_anchors(&MASTER, Network::Mainnet, 0),
    )
    .expect("derive P keys");
    let built = build_join_market_vin(
        keys.bond_post_keys(),
        shard_set(vec![7, 42]),
        [0xEE; 32],
        shekyl_types::ExitOutputsHash::from_bytes([0u8; 32]),
    )
    .expect("build JoinMarket vin");
    let vin = built.vin();

    assert_eq!(vin.post_kind(), BondPostKind::JoinMarket);
    assert_eq!(vin.post_kind() as u8, 5);
    let committed = vin
        .receipt_sign_pk()
        .expect("the post commits a receipt key");
    assert_eq!(
        committed.as_bytes()[..],
        keys.serving.receipt_sign_pk.to_canonical_bytes()[..]
    );
    assert_eq!(
        FnDsaHybridPublicKey::from_receipt_sign_pk(committed).expect("admission's parse"),
        keys.serving.receipt_sign_pk
    );
    assert_eq!(
        vin.bond_spend_pk().expect("a JoinMarket commits one"),
        keys.custody
            .bond_spend_pk
            .to_canonical_bytes()
            .expect("encode bond_spend_pk")
    );
    // Another slot's persona commits another key: the post's is this one's.
    let other = derive_archival_p_keys(
        &MASTER,
        &derive_exit_keys(&MASTER, Network::Mainnet, 1).expect("exit keys derive"),
        &shekyl_crypto_pq::archival_p::derive_slot_claim_anchors(&MASTER, Network::Mainnet, 1),
    )
    .expect("derive P keys");
    assert_ne!(
        *committed,
        other.serving.receipt_sign_pk.to_receipt_sign_pk()
    );

    verify_join_market_bond_post(vin, false).expect("the post verifies as a JoinMarket");

    // Both wire representations, one encoding.
    let retention_bytes = vin.serialize().expect("serialize");
    assert_eq!(
        ArchivalBondPostVin::read(&mut retention_bytes.as_slice()).expect("re-parses"),
        *vin
    );
    let input = bond_post_input(vin);
    let mut wire_bytes = Vec::new();
    input.write(&mut wire_bytes).expect("write");
    assert_eq!(wire_bytes, retention_bytes);
    match &input {
        shekyl_wire::Input::BondPost(post) => match &post.kind {
            shekyl_wire::BondPostKind::JoinMarket {
                receipt_sign_pk, ..
            } => assert_eq!(receipt_sign_pk, committed),
            shekyl_wire::BondPostKind::Other(tag) => panic!("a join mapped to Other({tag})"),
        },
        other => panic!("a vin maps to a bond post, not {other:?}"),
    }
}
