// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The disclosed seed is checked against the transaction's own public key.

mod common;

use curve25519_dalek::{constants::ED25519_BASEPOINT_TABLE, scalar::Scalar};
use shekyl_crypto_pq::TxKey;
use shekyl_proofs::error::ProofError;
use shekyl_proofs::tx_proof::generate_outbound_proof;

use common::{net, setup, verify_outbound_on, TestContext};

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

/// A proof whose seed does not make the transaction's `R` is refused before
/// anything else is read from it.
#[test]
fn an_outbound_proof_against_another_tx_public_key_is_refused() {
    let ctx = setup(1, 1_000_000);
    let proof = outbound_for(&ctx);
    let other = TxKey::random().expect("the OS draws a key").public_bytes();
    assert!(matches!(
        verify_outbound_on(&ctx, &proof, &net(), &ctx.txid, &other),
        Err(ProofError::TxKeyMismatch)
    ));
    verify_outbound_on(&ctx, &proof, &net(), &ctx.txid, &ctx.tx_key.public_bytes())
        .expect("the transaction's own R");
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
                verify_outbound_on(
                    &ctx,
                    &altered,
                    &net(),
                    &ctx.txid,
                    &ctx.tx_key.public_bytes(),
                ),
                Err(ProofError::TxKeyMismatch)
            ),
            "byte {at}"
        );
    }
}

/// The proof carries the seed and not the scalar: the 32 bytes after the
/// version are not a discrete logarithm of `R`.
#[test]
fn an_outbound_proof_carries_the_seed_and_not_the_scalar() {
    let ctx = setup(1, 1_000_000);
    let proof = outbound_for(&ctx);
    let carried: [u8; 32] = proof[1..33].try_into().expect("32 bytes");
    let as_scalar = Scalar::from_bytes_mod_order(carried);
    assert_ne!(
        (&as_scalar * ED25519_BASEPOINT_TABLE).compress().to_bytes(),
        ctx.tx_key.public_bytes()
    );
}
