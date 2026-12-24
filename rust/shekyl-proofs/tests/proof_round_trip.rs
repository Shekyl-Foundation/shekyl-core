// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! EXIT CRITERION: tx_proof V3 10-point round-trip.
//!
//! Tests 1-8: Pure Rust, exercising the proof crate directly.
//! Tests 9-10: Engine-state tests. Stubbed here for checklist completeness;
//! the definitive implementations are C++/FFI core_tests that exercise
//! wallet2's tx_key absence error paths.
//!
//! Wire format size assertions are inline.

use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT as G, scalar::Scalar};
use rand_core::OsRng;
use shekyl_network::{Network, NetworkId};

use shekyl_crypto_pq::{
    kem::{HybridX25519MlKem, KeyEncapsulation},
    output::{
        compute_output_key_image, construct_output, derive_proof_secrets, scan_output_recover,
        OutputData,
    },
    TxKey,
};
use shekyl_proofs::{
    reserve_proof::{
        self, generate_reserve_proof, verify_reserve_proof, ReserveOnChainOutput,
        ReserveOutputEntry,
    },
    tx_proof::{
        self, generate_inbound_proof, generate_outbound_proof,
        generate_outbound_proof_with_secrets, verify_inbound_proof, verify_outbound_proof,
        OnChainOutput,
    },
};

struct TestContext {
    spend_secret: [u8; 32],
    spend_pubkey: [u8; 32],
    view_secret: [u8; 32],
    view_pubkey: [u8; 32],
    tx_key: TxKey,
    kem_pk_x25519: [u8; 32],
    kem_pk_ml_kem: Vec<u8>,
    kem_sk_x25519: [u8; 32],
    kem_sk_ml_kem: Vec<u8>,
    txid: [u8; 32],
    address_bytes: Vec<u8>,
    user_message: Vec<u8>,
    outputs: Vec<OutputData>,
    on_chain: Vec<OnChainOutput>,
}

/// The network every proof here is made on; the binding the envelope frames
/// at position 0 (the signing envelope §2.3).
fn net() -> NetworkId {
    Network::Testnet.network_id()
}

fn setup(num_outputs: usize, amount_base: u64) -> TestContext {
    let b = Scalar::random(&mut OsRng);
    let b_point = b * G;
    let spend_secret = b.to_bytes();
    let spend_pubkey = b_point.compress().to_bytes();

    let v = Scalar::random(&mut OsRng);
    let v_point = v * G;
    let view_secret = v.to_bytes();
    let view_pubkey = v_point.compress().to_bytes();

    let tx_key = TxKey::random().expect("the OS draws a key");

    let kem = HybridX25519MlKem;
    let (pk, sk) = kem.keypair_generate().expect("KEM keygen");

    let mut txid = [0u8; 32];
    rand::Rng::fill(&mut rand::thread_rng(), &mut txid[..]);
    let address_bytes = b"shekyl1qtest_address_placeholder".to_vec();
    let user_message = b"proof-test-message".to_vec();

    let mut outputs = Vec::with_capacity(num_outputs);
    let mut on_chain = Vec::with_capacity(num_outputs);

    let positions = tx_key.output_positions(num_outputs);
    for i in 0..num_outputs {
        let amount = amount_base + i as u64;
        let od = construct_output(
            positions.at(i as u64).unwrap(),
            &pk.x25519,
            &pk.ml_kem,
            &spend_pubkey,
            amount,
        )
        .expect("construct_output");

        on_chain.push(OnChainOutput {
            output_key: od.output_key,
            commitment: od.commitment,
            enc_amount: od.enc_amount_bytes(),
            x25519_eph_pk: od.kem_ciphertext_x25519,
            ml_kem_ct: od.kem_ciphertext_ml_kem.clone(),
        });
        outputs.push(od);
    }

    TestContext {
        spend_secret,
        spend_pubkey,
        view_secret,
        view_pubkey,
        tx_key,
        kem_pk_x25519: pk.x25519,
        kem_pk_ml_kem: pk.ml_kem.clone(),
        kem_sk_x25519: sk.x25519,
        kem_sk_ml_kem: sk.ml_kem.clone(),
        txid,
        address_bytes,
        user_message,
        outputs,
        on_chain,
    }
}

// --------------------------------------------------------------------------
// Test 1: Construct V3 tx, generate outbound proof, third-party verifies.
// --------------------------------------------------------------------------
#[test]
fn test_01_outbound_proof_round_trip() {
    let ctx = setup(1, 1_000_000);

    let proof = generate_outbound_proof(
        &net(),
        &ctx.tx_key,
        &ctx.txid,
        &ctx.address_bytes,
        &ctx.user_message,
        &ctx.kem_pk_x25519,
        &ctx.kem_pk_ml_kem,
        &[0],
    )
    .expect("generate outbound proof");

    let expected_size = tx_proof::outbound_proof_size(1);
    assert_eq!(
        proof.len(),
        expected_size,
        "outbound proof size: expected {expected_size}, got {}",
        proof.len()
    );
    assert_eq!(expected_size, 101 + 132, "wire format: 101 + 132*N");

    let verified = verify_outbound_proof(
        &net(),
        &proof,
        &ctx.txid,
        &ctx.tx_key.public_bytes(),
        &ctx.address_bytes,
        &ctx.user_message,
        &ctx.spend_pubkey,
        &ctx.kem_pk_x25519,
        &ctx.kem_pk_ml_kem,
        &ctx.on_chain,
    )
    .expect("verify outbound proof");

    assert_eq!(verified.len(), 1);
    assert_eq!(verified[0].output_index, 0);
    assert_eq!(verified[0].amount, 1_000_000);
    // The network is the envelope's binding (the signing envelope §2.3).
    for other in Network::ALL.into_iter().filter(|n| n.network_id() != net()) {
        verify_outbound_proof(
            &other.network_id(),
            &proof,
            &ctx.txid,
            &ctx.tx_key.public_bytes(),
            &ctx.address_bytes,
            &ctx.user_message,
            &ctx.spend_pubkey,
            &ctx.kem_pk_x25519,
            &ctx.kem_pk_ml_kem,
            &ctx.on_chain,
        )
        .expect_err("an outbound proof verified on another network");
    }
    eprintln!(
        "[test_01] outbound proof round-trip OK, amount={}",
        verified[0].amount
    );
}

// --------------------------------------------------------------------------
// Test 2: Generate inbound proof from recipient, verifier confirms.
// --------------------------------------------------------------------------
#[test]
fn test_02_inbound_proof_round_trip() {
    let ctx = setup(1, 2_000_000);

    let recovered = scan_output_recover(
        &ctx.kem_sk_x25519,
        &ctx.kem_sk_ml_kem,
        &ctx.on_chain[0].x25519_eph_pk,
        &ctx.on_chain[0].ml_kem_ct,
        &ctx.on_chain[0].output_key,
        &ctx.on_chain[0].commitment,
        &ctx.on_chain[0].enc_amount,
        ctx.outputs[0].amount_tag(),
        &ctx.outputs[0].enc_label_bytes(),
        ctx.outputs[0].label_tag(),
        ctx.outputs[0].view_tag_prefilter,
        0,
    )
    .expect("scan_output_recover");

    let ps = derive_proof_secrets(&recovered.combined_ss, 0);

    let proof = generate_inbound_proof(
        &net(),
        &ctx.view_secret,
        &ctx.txid,
        &ctx.address_bytes,
        &ctx.user_message,
        &[(0, ps)],
    )
    .expect("generate inbound proof");

    let expected_size = tx_proof::inbound_proof_size(1);
    assert_eq!(proof.len(), expected_size);
    assert_eq!(expected_size, 69 + 132, "wire format: 69 + 132*N");

    let verified = verify_inbound_proof(
        &net(),
        &proof,
        &ctx.txid,
        &ctx.address_bytes,
        &ctx.user_message,
        &ctx.view_pubkey,
        &ctx.spend_pubkey,
        &ctx.on_chain,
    )
    .expect("verify inbound proof");

    assert_eq!(verified.len(), 1);
    assert_eq!(verified[0].amount, 2_000_000);
    for other in Network::ALL.into_iter().filter(|n| n.network_id() != net()) {
        verify_inbound_proof(
            &other.network_id(),
            &proof,
            &ctx.txid,
            &ctx.address_bytes,
            &ctx.user_message,
            &ctx.view_pubkey,
            &ctx.spend_pubkey,
            &ctx.on_chain,
        )
        .expect_err("an inbound proof verified on another network");
    }
    eprintln!(
        "[test_02] inbound proof round-trip OK, amount={}",
        verified[0].amount
    );
}

// --------------------------------------------------------------------------
// Test 3: Inbound proof returns same result as outbound proof.
// --------------------------------------------------------------------------
#[test]
fn test_03_outbound_inbound_consistency() {
    let ctx = setup(2, 5_000_000);
    let indices: Vec<u64> = (0..2).collect();

    let outbound = generate_outbound_proof(
        &net(),
        &ctx.tx_key,
        &ctx.txid,
        &ctx.address_bytes,
        &ctx.user_message,
        &ctx.kem_pk_x25519,
        &ctx.kem_pk_ml_kem,
        &indices,
    )
    .expect("outbound");

    let outbound_verified = verify_outbound_proof(
        &net(),
        &outbound,
        &ctx.txid,
        &ctx.tx_key.public_bytes(),
        &ctx.address_bytes,
        &ctx.user_message,
        &ctx.spend_pubkey,
        &ctx.kem_pk_x25519,
        &ctx.kem_pk_ml_kem,
        &ctx.on_chain,
    )
    .expect("verify outbound");

    let mut per_output_secrets = Vec::new();
    for i in 0..2usize {
        let recovered = scan_output_recover(
            &ctx.kem_sk_x25519,
            &ctx.kem_sk_ml_kem,
            &ctx.on_chain[i].x25519_eph_pk,
            &ctx.on_chain[i].ml_kem_ct,
            &ctx.on_chain[i].output_key,
            &ctx.on_chain[i].commitment,
            &ctx.on_chain[i].enc_amount,
            ctx.outputs[i].amount_tag(),
            &ctx.outputs[i].enc_label_bytes(),
            ctx.outputs[i].label_tag(),
            ctx.outputs[i].view_tag_prefilter,
            i as u64,
        )
        .expect("scan");
        per_output_secrets.push((
            u32::try_from(i).unwrap(),
            derive_proof_secrets(&recovered.combined_ss, i as u64),
        ));
    }

    let inbound = generate_inbound_proof(
        &net(),
        &ctx.view_secret,
        &ctx.txid,
        &ctx.address_bytes,
        &ctx.user_message,
        &per_output_secrets,
    )
    .expect("inbound");

    let inbound_verified = verify_inbound_proof(
        &net(),
        &inbound,
        &ctx.txid,
        &ctx.address_bytes,
        &ctx.user_message,
        &ctx.view_pubkey,
        &ctx.spend_pubkey,
        &ctx.on_chain,
    )
    .expect("verify inbound");

    assert_eq!(outbound_verified.len(), inbound_verified.len());
    for (ov, iv) in outbound_verified.iter().zip(&inbound_verified) {
        assert_eq!(ov.output_index, iv.output_index);
        assert_eq!(
            ov.amount, iv.amount,
            "outbound/inbound amount mismatch at output {}",
            ov.output_index
        );
    }
    eprintln!(
        "[test_03] outbound/inbound consistency OK for {} outputs",
        outbound_verified.len()
    );
}

// --------------------------------------------------------------------------
// Test 4: Reserve proof round-trip.
// --------------------------------------------------------------------------
#[test]
fn test_04_reserve_proof_round_trip() {
    let ctx = setup(3, 10_000_000);

    let mut entries = Vec::new();
    let mut reserve_on_chain = Vec::new();

    for i in 0..3usize {
        let (combined_ss, _, _) = ctx
            .tx_key
            .rederive_combined_ss(&ctx.kem_pk_x25519, &ctx.kem_pk_ml_kem, i as u64)
            .expect("rederive");

        let ps = derive_proof_secrets(&combined_ss.0, i as u64);

        let hp_point = shekyl_curve_generators::biased_hash_to_point(ctx.on_chain[i].output_key);
        let hp_bytes = hp_point.compress().to_bytes();

        let ki_result =
            compute_output_key_image(&combined_ss.0, i as u64, &ctx.spend_secret, &hp_bytes)
                .expect("key image");

        entries.push(ReserveOutputEntry {
            proof_secrets: ps,
            key_image: ki_result.key_image,
            output_key: ctx.on_chain[i].output_key,
        });

        reserve_on_chain.push(ReserveOnChainOutput {
            output_key: ctx.on_chain[i].output_key,
            commitment: ctx.on_chain[i].commitment,
            enc_amount: ctx.on_chain[i].enc_amount,
        });
    }

    let proof = generate_reserve_proof(
        &net(),
        &ctx.spend_secret,
        &ctx.address_bytes,
        &ctx.user_message,
        &entries,
    )
    .expect("generate reserve proof");

    let expected_size = reserve_proof::reserve_proof_size(3);
    assert_eq!(proof.len(), expected_size);
    assert_eq!(expected_size, 69 + 192 * 3, "wire format: 69 + 192*N");

    let verified = verify_reserve_proof(
        &net(),
        &proof,
        &ctx.address_bytes,
        &ctx.user_message,
        &ctx.spend_pubkey,
        &reserve_on_chain,
    )
    .expect("verify reserve proof");

    assert_eq!(verified.len(), 3);
    let mut total = 0u64;
    for v in &verified {
        total += v.amount;
        eprintln!(
            "[test_04] output {}: amount={}, ki={}",
            v.output_index,
            v.amount,
            hex::encode(&v.key_image.as_bytes()[..8])
        );
    }
    assert_eq!(total, 10_000_000 + 10_000_001 + 10_000_002);
    eprintln!("[test_04] reserve proof round-trip OK, total={total}");

    // A version-2 proof (the network id rode inside the address bytes,
    // before the signing envelope) is refused as an unsupported version, by
    // name.
    let mut v2 = proof.clone();
    v2[0] = 2;
    let refused = verify_reserve_proof(
        &net(),
        &v2,
        &ctx.address_bytes,
        &ctx.user_message,
        &ctx.spend_pubkey,
        &reserve_on_chain,
    )
    .expect_err("a version-2 reserve proof is refused");
    assert!(
        refused.to_string().contains("unsupported proof version 2"),
        "{refused}"
    );

    // The network is the envelope's binding (the signing envelope §2.3): the
    // same proof, address and message on any other network are refused.
    for other in Network::ALL.into_iter().filter(|n| n.network_id() != net()) {
        verify_reserve_proof(
            &other.network_id(),
            &proof,
            &ctx.address_bytes,
            &ctx.user_message,
            &ctx.spend_pubkey,
            &reserve_on_chain,
        )
        .expect_err("a reserve proof verified on another network");
    }
}

// --------------------------------------------------------------------------
// Test 5: Tampered ProofSecrets (flip one bit in ho) -> verifier rejects.
// --------------------------------------------------------------------------
#[test]
fn test_05_tampered_proof_secrets_rejected() {
    let ctx = setup(1, 1_000_000);

    let mut proof = generate_outbound_proof(
        &net(),
        &ctx.tx_key,
        &ctx.txid,
        &ctx.address_bytes,
        &ctx.user_message,
        &ctx.kem_pk_x25519,
        &ctx.kem_pk_ml_kem,
        &[0],
    )
    .expect("generate");

    // Flip one bit in the first byte of ho (per-output entries start at
    // offset 101; the first 4 bytes are the carried vout index, ho follows)
    proof[105] ^= 0x01;

    let result = verify_outbound_proof(
        &net(),
        &proof,
        &ctx.txid,
        &ctx.tx_key.public_bytes(),
        &ctx.address_bytes,
        &ctx.user_message,
        &ctx.spend_pubkey,
        &ctx.kem_pk_x25519,
        &ctx.kem_pk_ml_kem,
        &ctx.on_chain,
    );

    assert!(result.is_err(), "tampered ho must be rejected");
    eprintln!(
        "[test_05] tampered ProofSecrets correctly rejected: {:?}",
        result.unwrap_err()
    );
}

// --------------------------------------------------------------------------
// Test 6: Swapped ProofSecrets between two outputs -> verifier rejects.
// --------------------------------------------------------------------------
#[test]
fn test_06_swapped_proof_secrets_rejected() {
    let ctx = setup(2, 3_000_000);

    let mut proof = generate_outbound_proof(
        &net(),
        &ctx.tx_key,
        &ctx.txid,
        &ctx.address_bytes,
        &ctx.user_message,
        &ctx.kem_pk_x25519,
        &ctx.kem_pk_ml_kem,
        &[0, 1],
    )
    .expect("generate");

    // Swap per-output entries (132 bytes each, starting at offset 101).
    // The swap also reverses the carried vout indices, so the verifier
    // refuses on the strictly-increasing ordering check.
    let header = 101;
    let entry_size = 132;
    let mut entry0 = [0u8; 132];
    let mut entry1 = [0u8; 132];
    entry0.copy_from_slice(&proof[header..header + entry_size]);
    entry1.copy_from_slice(&proof[header + entry_size..header + 2 * entry_size]);
    proof[header..header + entry_size].copy_from_slice(&entry1);
    proof[header + entry_size..header + 2 * entry_size].copy_from_slice(&entry0);

    let result = verify_outbound_proof(
        &net(),
        &proof,
        &ctx.txid,
        &ctx.tx_key.public_bytes(),
        &ctx.address_bytes,
        &ctx.user_message,
        &ctx.spend_pubkey,
        &ctx.kem_pk_x25519,
        &ctx.kem_pk_ml_kem,
        &ctx.on_chain,
    );

    assert!(result.is_err(), "swapped ProofSecrets must be rejected");
    eprintln!(
        "[test_06] swapped ProofSecrets correctly rejected: {:?}",
        result.unwrap_err()
    );
}

// --------------------------------------------------------------------------
// Test 7: Valid proof for tx A replayed against tx B -> verifier rejects.
// --------------------------------------------------------------------------
#[test]
fn test_07_cross_tx_replay_rejected() {
    let ctx = setup(1, 1_000_000);

    let proof = generate_outbound_proof(
        &net(),
        &ctx.tx_key,
        &ctx.txid,
        &ctx.address_bytes,
        &ctx.user_message,
        &ctx.kem_pk_x25519,
        &ctx.kem_pk_ml_kem,
        &[0],
    )
    .expect("generate");

    // Verify against a different txid
    let mut wrong_txid = ctx.txid;
    wrong_txid[0] ^= 0xFF;

    let result = verify_outbound_proof(
        &net(),
        &proof,
        &wrong_txid,
        &ctx.tx_key.public_bytes(),
        &ctx.address_bytes,
        &ctx.user_message,
        &ctx.spend_pubkey,
        &ctx.kem_pk_x25519,
        &ctx.kem_pk_ml_kem,
        &ctx.on_chain,
    );

    assert!(
        result.is_err(),
        "cross-tx replay must be rejected (Schnorr is txid-bound)"
    );
    eprintln!(
        "[test_07] cross-tx replay correctly rejected: {:?}",
        result.unwrap_err()
    );
}

// --------------------------------------------------------------------------
// Test 8: Inbound proof signed with wrong view key -> verifier rejects.
// --------------------------------------------------------------------------
#[test]
fn test_08_wrong_view_key_inbound_rejected() {
    let ctx = setup(1, 1_000_000);

    let recovered = scan_output_recover(
        &ctx.kem_sk_x25519,
        &ctx.kem_sk_ml_kem,
        &ctx.on_chain[0].x25519_eph_pk,
        &ctx.on_chain[0].ml_kem_ct,
        &ctx.on_chain[0].output_key,
        &ctx.on_chain[0].commitment,
        &ctx.on_chain[0].enc_amount,
        ctx.outputs[0].amount_tag(),
        &ctx.outputs[0].enc_label_bytes(),
        ctx.outputs[0].label_tag(),
        ctx.outputs[0].view_tag_prefilter,
        0,
    )
    .expect("scan");

    let ps = derive_proof_secrets(&recovered.combined_ss, 0);

    let wrong_view_secret = Scalar::random(&mut OsRng).to_bytes();

    let proof = generate_inbound_proof(
        &net(),
        &wrong_view_secret,
        &ctx.txid,
        &ctx.address_bytes,
        &ctx.user_message,
        &[(0, ps)],
    )
    .expect("generate with wrong view key");

    let result = verify_inbound_proof(
        &net(),
        &proof,
        &ctx.txid,
        &ctx.address_bytes,
        &ctx.user_message,
        &ctx.view_pubkey, // correct view pubkey — doesn't match signer
        &ctx.spend_pubkey,
        &ctx.on_chain,
    );

    assert!(result.is_err(), "wrong view key must be rejected");
    eprintln!(
        "[test_08] wrong view key correctly rejected: {:?}",
        result.unwrap_err()
    );
}

// Tests 9 and 10 (watch-only / restored wallet outbound proof errors) are
// wallet-state tests that belong in the C++ core_test suite exercising
// wallet2's m_tx_keys absence path. They will be implemented as part of
// the Engine State Migration project (see docs/WALLET_STATE_MIGRATION.md).

// --------------------------------------------------------------------------
// Wire format size assertions
// --------------------------------------------------------------------------
#[test]
fn test_wire_format_sizes() {
    for n in [0, 1, 2, 5, 10, 100] {
        assert_eq!(
            tx_proof::outbound_proof_size(n),
            101 + 132 * n,
            "outbound size for N={n}"
        );
        assert_eq!(
            tx_proof::inbound_proof_size(n),
            69 + 132 * n,
            "inbound size for N={n}"
        );
        assert_eq!(
            reserve_proof::reserve_proof_size(n),
            69 + 192 * n,
            "reserve size for N={n}"
        );
    }
    eprintln!("[wire_format] all size assertions passed");
}

// --------------------------------------------------------------------------
// Multi-output outbound proof
// --------------------------------------------------------------------------
#[test]
fn test_multi_output_outbound() {
    let ctx = setup(5, 100_000);
    let indices: Vec<u64> = (0..5).collect();

    let proof = generate_outbound_proof(
        &net(),
        &ctx.tx_key,
        &ctx.txid,
        &ctx.address_bytes,
        &ctx.user_message,
        &ctx.kem_pk_x25519,
        &ctx.kem_pk_ml_kem,
        &indices,
    )
    .expect("multi-output outbound");

    assert_eq!(proof.len(), tx_proof::outbound_proof_size(5));

    let verified = verify_outbound_proof(
        &net(),
        &proof,
        &ctx.txid,
        &ctx.tx_key.public_bytes(),
        &ctx.address_bytes,
        &ctx.user_message,
        &ctx.spend_pubkey,
        &ctx.kem_pk_x25519,
        &ctx.kem_pk_ml_kem,
        &ctx.on_chain,
    )
    .expect("verify multi-output");

    assert_eq!(verified.len(), 5);
    for (i, v) in verified.iter().enumerate() {
        assert_eq!(v.amount, 100_000 + i as u64);
    }
    eprintln!("[multi_output] 5-output outbound proof verified");
}

// --------------------------------------------------------------------------
// Non-prefix output subset: prove only output 1 of a 3-output tx.
//
// Regression for the positional-indexing defect: the pre-vout wire format
// re-derived KEM material by entry POSITION, so any proof over a subset
// that wasn't [0, 1, …, k] verified against the wrong outputs (the second
// recipient of a two-recipient tx was unprovable). The carried vout_index
// makes the subset explicit.
// --------------------------------------------------------------------------
#[test]
fn test_non_prefix_subset_round_trip() {
    let ctx = setup(3, 7_000_000);

    // Outbound: prove only vout 1.
    let proof = generate_outbound_proof(
        &net(),
        &ctx.tx_key,
        &ctx.txid,
        &ctx.address_bytes,
        &ctx.user_message,
        &ctx.kem_pk_x25519,
        &ctx.kem_pk_ml_kem,
        &[1],
    )
    .expect("outbound over vout 1");

    let verified = verify_outbound_proof(
        &net(),
        &proof,
        &ctx.txid,
        &ctx.tx_key.public_bytes(),
        &ctx.address_bytes,
        &ctx.user_message,
        &ctx.spend_pubkey,
        &ctx.kem_pk_x25519,
        &ctx.kem_pk_ml_kem,
        &ctx.on_chain,
    )
    .expect("verify outbound over vout 1");

    assert_eq!(verified.len(), 1);
    assert_eq!(verified[0].output_index, 1);
    assert_eq!(verified[0].amount, 7_000_001);

    // Inbound: prove only vout 1 with recipient-derived secrets.
    let recovered = scan_output_recover(
        &ctx.kem_sk_x25519,
        &ctx.kem_sk_ml_kem,
        &ctx.on_chain[1].x25519_eph_pk,
        &ctx.on_chain[1].ml_kem_ct,
        &ctx.on_chain[1].output_key,
        &ctx.on_chain[1].commitment,
        &ctx.on_chain[1].enc_amount,
        ctx.outputs[1].amount_tag(),
        &ctx.outputs[1].enc_label_bytes(),
        ctx.outputs[1].label_tag(),
        ctx.outputs[1].view_tag_prefilter,
        1,
    )
    .expect("scan vout 1");
    let ps = derive_proof_secrets(&recovered.combined_ss, 1);

    let inbound = generate_inbound_proof(
        &net(),
        &ctx.view_secret,
        &ctx.txid,
        &ctx.address_bytes,
        &ctx.user_message,
        &[(1, ps)],
    )
    .expect("inbound over vout 1");

    let verified = verify_inbound_proof(
        &net(),
        &inbound,
        &ctx.txid,
        &ctx.address_bytes,
        &ctx.user_message,
        &ctx.view_pubkey,
        &ctx.spend_pubkey,
        &ctx.on_chain,
    )
    .expect("verify inbound over vout 1");

    assert_eq!(verified.len(), 1);
    assert_eq!(verified[0].output_index, 1);
    assert_eq!(verified[0].amount, 7_000_001);

    // Ordering discipline: duplicate and descending indices are refused
    // at generation.
    assert!(generate_outbound_proof(
        &net(),
        &ctx.tx_key,
        &ctx.txid,
        &ctx.address_bytes,
        &ctx.user_message,
        &ctx.kem_pk_x25519,
        &ctx.kem_pk_ml_kem,
        &[1, 1],
    )
    .is_err());
    assert!(generate_outbound_proof(
        &net(),
        &ctx.tx_key,
        &ctx.txid,
        &ctx.address_bytes,
        &ctx.user_message,
        &ctx.kem_pk_x25519,
        &ctx.kem_pk_ml_kem,
        &[2, 0],
    )
    .is_err());

    eprintln!("[non_prefix_subset] vout-carrying wire format verified");
}

// --------------------------------------------------------------------------
// Gate 4: 100-iteration signing round-trip stress test.
//
// Runs the full outbound prove+verify cycle 100 times with unique
// randomness (fresh spend keys, tx keys, KEM keypairs) on each iteration.
// Catches non-determinism, resource leaks, and rare path failures.
// --------------------------------------------------------------------------
#[test]
fn test_gate4_signing_round_trip_100() {
    for iteration in 0u64..100 {
        let ctx = setup(1, 1_000_000 + iteration);
        let indices = vec![0u64];

        let proof = generate_outbound_proof(
            &net(),
            &ctx.tx_key,
            &ctx.txid,
            &ctx.address_bytes,
            &ctx.user_message,
            &ctx.kem_pk_x25519,
            &ctx.kem_pk_ml_kem,
            &indices,
        )
        .unwrap_or_else(|e| panic!("iteration {iteration}: generate failed: {e}"));

        let verified = verify_outbound_proof(
            &net(),
            &proof,
            &ctx.txid,
            &ctx.tx_key.public_bytes(),
            &ctx.address_bytes,
            &ctx.user_message,
            &ctx.spend_pubkey,
            &ctx.kem_pk_x25519,
            &ctx.kem_pk_ml_kem,
            &ctx.on_chain,
        )
        .unwrap_or_else(|e| panic!("iteration {iteration}: verify failed: {e}"));

        assert_eq!(
            verified.len(),
            1,
            "iteration {iteration}: wrong output count"
        );
        assert_eq!(
            verified[0].amount,
            1_000_000 + iteration,
            "iteration {iteration}: amount mismatch"
        );
    }
    eprintln!("[Gate 4] 100-iteration outbound prove+verify passed");
}

// --------------------------------------------------------------------------
// F3: pre-derived-secrets outbound generation matches the rederiving path.
// --------------------------------------------------------------------------
#[test]
fn test_outbound_with_secrets_matches_rederiving_path() {
    let ctx = setup(3, 10_000);
    // Non-prefix subset so the carried vout indices are load-bearing.
    let indices: Vec<u64> = vec![1, 2];

    let rederived = generate_outbound_proof(
        &net(),
        &ctx.tx_key,
        &ctx.txid,
        &ctx.address_bytes,
        &ctx.user_message,
        &ctx.kem_pk_x25519,
        &ctx.kem_pk_ml_kem,
        &indices,
    )
    .expect("derive-again generation succeeds");

    let secrets: Vec<(u64, shekyl_crypto_pq::kem::SharedSecret)> = indices
        .iter()
        .map(|&idx| {
            let (ss, _eph_pk, _ml_kem_ct) = ctx
                .tx_key
                .rederive_combined_ss(&ctx.kem_pk_x25519, &ctx.kem_pk_ml_kem, idx)
                .expect("rederive succeeds");
            (idx, ss)
        })
        .collect();
    let with_secrets = generate_outbound_proof_with_secrets(
        &net(),
        &ctx.tx_key,
        &ctx.txid,
        &ctx.address_bytes,
        &ctx.user_message,
        &secrets,
    )
    .expect("with-secrets generation succeeds");

    // Byte-identical wire format outside the 64-byte Schnorr signature
    // at [33..97) (fresh random nonce per signing): version +
    // disclosed key prefix, output count, and every per-output entry
    // agree exactly.
    assert_eq!(with_secrets.len(), rederived.len());
    assert_eq!(with_secrets[..33], rederived[..33]);
    assert_eq!(with_secrets[97..], rederived[97..]);

    // And both entry points produce proofs that verify against the same
    // on-chain outputs.
    for proof in [&rederived, &with_secrets] {
        let verified = verify_outbound_proof(
            &net(),
            proof,
            &ctx.txid,
            &ctx.tx_key.public_bytes(),
            &ctx.address_bytes,
            &ctx.user_message,
            &ctx.spend_pubkey,
            &ctx.kem_pk_x25519,
            &ctx.kem_pk_ml_kem,
            &ctx.on_chain,
        )
        .expect("proof verifies");
        assert_eq!(verified.len(), 2);
        assert_eq!(verified[0].output_index, 1);
        assert_eq!(verified[1].output_index, 2);
    }
}

#[test]
fn test_outbound_with_secrets_refuses_empty_set() {
    let ctx = setup(1, 5_000);
    let err = generate_outbound_proof_with_secrets(
        &net(),
        &ctx.tx_key,
        &ctx.txid,
        &ctx.address_bytes,
        &ctx.user_message,
        &[],
    )
    .expect_err("empty output set refuses");
    assert!(matches!(
        err,
        shekyl_proofs::error::ProofError::InvalidFormat(_)
    ));
}

// --------------------------------------------------------------------------
// The disclosed seed is checked against the transaction's own public key.
// --------------------------------------------------------------------------

fn outbound_for(ctx: &TestContext) -> Vec<u8> {
    generate_outbound_proof(
        &net(),
        &ctx.tx_key,
        &ctx.txid,
        &ctx.address_bytes,
        &ctx.user_message,
        &ctx.kem_pk_x25519,
        &ctx.kem_pk_ml_kem,
        &[0],
    )
    .expect("generate outbound proof")
}

fn verify_against(
    ctx: &TestContext,
    proof: &[u8],
    tx_public_key: &[u8; 32],
) -> Result<Vec<tx_proof::VerifiedOutput>, shekyl_proofs::error::ProofError> {
    verify_outbound_proof(
        &net(),
        proof,
        &ctx.txid,
        tx_public_key,
        &ctx.address_bytes,
        &ctx.user_message,
        &ctx.spend_pubkey,
        &ctx.kem_pk_x25519,
        &ctx.kem_pk_ml_kem,
        &ctx.on_chain,
    )
}

/// A proof whose seed does not make the transaction's `R` is refused before
/// anything else is read from it.
#[test]
fn an_outbound_proof_against_another_tx_public_key_is_refused() {
    let ctx = setup(1, 1_000_000);
    let proof = outbound_for(&ctx);
    let other = TxKey::random().expect("the OS draws a key").public_bytes();
    assert!(matches!(
        verify_against(&ctx, &proof, &other),
        Err(shekyl_proofs::error::ProofError::TxKeyMismatch)
    ));
    verify_against(&ctx, &proof, &ctx.tx_key.public_bytes()).expect("the transaction's own R");
}

/// Changing any byte of the disclosed seed changes the scalar it gives, so
/// the proof no longer names the transaction's key.
#[test]
fn an_outbound_proof_with_an_altered_seed_is_refused() {
    let ctx = setup(1, 1_000_000);
    let proof = outbound_for(&ctx);
    for at in [1usize, 16, 32] {
        let mut altered = proof.clone();
        altered[at] ^= 0x01;
        assert!(
            matches!(
                verify_against(&ctx, &altered, &ctx.tx_key.public_bytes()),
                Err(shekyl_proofs::error::ProofError::TxKeyMismatch)
            ),
            "byte {at}"
        );
    }
}

/// The proof carries the seed and not the scalar: the 32 bytes after the
/// version are not a discrete logarithm of `R`.
#[test]
fn an_outbound_proof_carries_the_seed_and_not_the_scalar() {
    use curve25519_dalek::{constants::ED25519_BASEPOINT_TABLE, scalar::Scalar};
    let ctx = setup(1, 1_000_000);
    let proof = outbound_for(&ctx);
    let carried: [u8; 32] = proof[1..33].try_into().expect("32 bytes");
    let as_scalar = Scalar::from_bytes_mod_order(carried);
    assert_ne!(
        (&as_scalar * ED25519_BASEPOINT_TABLE).compress().to_bytes(),
        ctx.tx_key.public_bytes()
    );
}
