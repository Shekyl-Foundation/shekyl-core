// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The fixture the transaction-proof integration tests share.

use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT as G, scalar::Scalar};
use rand_core::OsRng;
use shekyl_network::{Network, NetworkId};

use shekyl_crypto_pq::{
    kem::{HybridX25519MlKem, KeyEncapsulation},
    output::{construct_output, OutputData},
    TxKey,
};
use shekyl_proofs::{
    error::ProofError,
    tx_proof::{verify_outbound_proof, OnChainOutput, VerifiedOutput},
};

/// The claim anchor every output here is paid under. Nothing here scans
/// an output, so its record need only be well formed; any 32 bytes serve.
const TEST_CLAIM_ANCHOR: shekyl_crypto_pq::claim_key::ClaimAnchor =
    shekyl_crypto_pq::claim_key::ClaimAnchor::from_wire_unverified([0xa5; 32]);

// CLIPPY: each integration-test crate compiles this fixture alone and reads
// a different subset of the fields.
#[allow(dead_code)]
pub struct TestContext {
    pub spend_secret: [u8; 32],
    pub spend_pubkey: [u8; 32],
    pub view_secret: [u8; 32],
    pub view_pubkey: [u8; 32],
    pub tx_key: TxKey,
    pub kem_pk_x25519: [u8; 32],
    pub kem_pk_ml_kem: Vec<u8>,
    pub kem_sk_x25519: [u8; 32],
    pub kem_sk_ml_kem: Vec<u8>,
    pub txid: [u8; 32],
    pub address_bytes: Vec<u8>,
    pub user_message: Vec<u8>,
    pub outputs: Vec<OutputData>,
    pub on_chain: Vec<OnChainOutput>,
}

/// The network every proof here is made on; the binding the envelope frames
/// at position 0 (the signing envelope §2.3).
pub fn net() -> NetworkId {
    Network::Testnet.network_id()
}

pub fn setup(num_outputs: usize, amount_base: u64) -> TestContext {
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
        let index = u64::try_from(i).expect("an output count fits in a u64");
        let amount = amount_base + index;
        let od = construct_output(
            positions.at(index).unwrap(),
            shekyl_crypto_pq::recipient::SoloRecipient::mapped(
                &spend_pubkey,
                &pk.x25519,
                &pk.ml_kem,
                TEST_CLAIM_ANCHOR,
            ),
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

/// Verify `proof` with the chain facts the caller names. The public key is
/// the bytes an outbound proof is bound to.
pub fn verify_outbound_on(
    ctx: &TestContext,
    proof: &[u8],
    network_id: &NetworkId,
    txid: &[u8; 32],
    tx_public_key: &[u8; 32],
) -> Result<Vec<VerifiedOutput>, ProofError> {
    verify_outbound_proof(
        network_id,
        proof,
        txid,
        tx_public_key,
        &ctx.address_bytes,
        &ctx.user_message,
        &ctx.spend_pubkey,
        &ctx.kem_pk_x25519,
        &ctx.kem_pk_ml_kem,
        &ctx.on_chain,
    )
}
