// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Outbound and inbound transaction proofs.
//!
//! Outbound: sender discloses the transaction key; verifier re-derives combined_ss
//! via deterministic KEM encapsulation, checks the derived ciphertexts
//! match on-chain, then projects to ProofSecrets and verifies O, C, and
//! amount. Ed25519 Schnorr signature seals the proof contents.
//!
//! Inbound: recipient derives ProofSecrets via KEM decapsulation, signs
//! with view_secret_key. Verifier checks O, C, amount, and signature
//! against the recipient's view public key.
//!
//! Wire format (hand-rolled canonical, no bincode):
//!
//! ```text
//! Outbound: 101 + 132*N bytes
//!   header: version[1] + tx_seed[32] (disclosed) + schnorr[64] + output_count[4]
//!   per-output: vout_index[u32 LE] + ho[32] + y[32] + z[32] + k_amount[32]
//!
//! Inbound: 69 + 132*N bytes
//!   header: version[1] + schnorr[64] + output_count[4]
//!   per-output: vout_index[u32 LE] + ho[32] + y[32] + z[32] + k_amount[32]
//! ```
//!
//! An outbound proof discloses the transaction's seed
//! (`shekyl_crypto_pq::tx_key`). The verifier derives the scalar `r` from
//! it and refuses the proof unless `r·G` is the transaction's own public
//! key `R` (its `0x01` extra field): only then is the seed the
//! transaction's, and the KEM root it gives the one the outputs were built
//! from. The Schnorr is `r`'s.
//!
//! Each entry carries the transaction-level output index (`vout_index`) it
//! proves, and entries are ordered strictly increasing by that index. The
//! carried index is load-bearing twice over: the verifier holds only
//! `(proof, txid, address)` and needs to know WHICH tx outputs each entry
//! refers to, and outbound KEM re-derivation is per-output-index
//! (`DisclosedTxKey::rederive_combined_ss(…, vout_index)`), so a positional
//! convention would silently mis-verify any proof over a non-prefix output
//! subset (e.g. the second recipient of a two-recipient tx). The index rides
//! inside the Schnorr-signed per-output blob; independently of the
//! signature, an entry re-pointed at a different output fails the
//! `O = ho*G + B + y*T` check against that output's on-chain key.

#![deny(unsafe_code)]

use curve25519_dalek::{
    constants::ED25519_BASEPOINT_POINT as G_POINT,
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
};

use shekyl_curve_generators::{H as H_POINT_LAZY, T as T_LAZY};

use crate::error::ProofError;
use shekyl_crypto_pq::kem::SharedSecret;
use shekyl_crypto_pq::output::{derive_proof_secrets, ProofSecrets};
use shekyl_crypto_pq::schnorr;
use shekyl_crypto_pq::tx_key::DisclosedTxKey;
use shekyl_crypto_pq::TxKey;
use shekyl_network::envelope::{Framed32, IdDomain};
use shekyl_network::NetworkId;

/// The tx proof format's version, the proof's first byte. Version 3: the
/// Schnorr signs the envelope frame of the proof's fields under the network's
/// id ([`OUTBOUND_MESSAGE`], [`INBOUND_MESSAGE`]; the signing envelope §2.3),
/// and the address bytes are the address alone. A proof of another version
/// is refused as an unsupported version.
pub const CURRENT_PROOF_VERSION: u8 = 3;

const OUTBOUND_DOMAIN: &[u8] = b"shekyl-outbound-tx-proof-v2";
const INBOUND_DOMAIN: &[u8] = b"shekyl-inbound-tx-proof-v1";

/// What an outbound proof's Schnorr signs: the envelope frame, bound to the
/// network's id, of `[txid, address_bytes, user_message, per_output_data]`
/// (the signing envelope §2.3; NI-R15: proved against the chain, so the id).
pub const OUTBOUND_MESSAGE: IdDomain<4> = IdDomain::new(b"shekyl/tx-proof-outbound-v2");

/// What an inbound proof's Schnorr signs: the same fields under their own
/// domain, so an outbound and an inbound proof never sign the same message.
pub const INBOUND_MESSAGE: IdDomain<4> = IdDomain::new(b"shekyl/tx-proof-inbound-v1");

const PER_OUTPUT_SIZE: usize = 132; // vout[4] + ho[32] + y[32] + z[32] + k_amount[32]
const OUTBOUND_HEADER_SIZE: usize = 101; // version[1] + tx_seed[32] + sig[64] + count[4]
const INBOUND_HEADER_SIZE: usize = 69; // version[1] + sig[64] + count[4]

// ── Per-output entry serialization ──────────────────────────────────

fn write_per_output(vout_index: u32, ps: &ProofSecrets, buf: &mut Vec<u8>) {
    buf.extend_from_slice(&vout_index.to_le_bytes());
    buf.extend_from_slice(&ps.ho);
    buf.extend_from_slice(&ps.y);
    buf.extend_from_slice(&ps.z);
    buf.extend_from_slice(&ps.k_amount);
}

fn read_per_output(data: &[u8]) -> Result<(u32, ProofSecrets), ProofError> {
    if data.len() < PER_OUTPUT_SIZE {
        return Err(ProofError::InvalidFormat(
            "per-output entry too short".into(),
        ));
    }
    let vout_index = u32::from_le_bytes(data[0..4].try_into().unwrap());
    let mut ho = [0u8; 32];
    let mut y = [0u8; 32];
    let mut z = [0u8; 32];
    let mut k_amount = [0u8; 32];
    ho.copy_from_slice(&data[4..36]);
    y.copy_from_slice(&data[36..68]);
    z.copy_from_slice(&data[68..100]);
    k_amount.copy_from_slice(&data[100..132]);
    Ok((vout_index, ProofSecrets { ho, y, z, k_amount }))
}

/// Enforce the strictly-increasing-`vout_index` entry ordering shared by
/// both proof directions. Rejects duplicates and unordered entries in one
/// check; generation and verification both call it so a proof that
/// generates also verifies, and a hand-forged unordered blob is refused
/// at parse.
fn check_strictly_increasing(prev: Option<u32>, next: u32) -> Result<(), ProofError> {
    if let Some(p) = prev {
        if next <= p {
            return Err(ProofError::InvalidFormat(format!(
                "output indices must be strictly increasing: {next} follows {p}"
            )));
        }
    }
    Ok(())
}

// ── Schnorr signature ───────────────────────────────────────────────
//
// The construction lives in `shekyl_crypto_pq::schnorr`, which owns it
// for every in-tree surface that signs with a raw scalar. It used to be
// copied here, in `reserve_proof`, and in wallet message signing; the
// hedged nonce that protects against RNG failure was added to one copy
// and not the others, which is what copies of a signing routine do.

// ── Message assembly (bound into Schnorr) ───────────────────────────

fn assemble_proof_message(
    domain: IdDomain<4>,
    network_id: &NetworkId,
    txid: &[u8; 32],
    address_bytes: &[u8],
    user_message: &[u8],
    per_output_data: &[u8],
) -> Framed32 {
    domain.frame(
        network_id,
        [txid, address_bytes, user_message, per_output_data],
    )
}

/// Sign `message` under `domain`.
///
/// The caller names the Schnorr domain beside the frame it just built.
/// [`schnorr::sign`] takes bytes; this is where a proof frame is opened.
fn sign_framed(
    domain: &[u8],
    secret: &Scalar,
    public: &EdwardsPoint,
    message: &Framed32,
) -> [u8; schnorr::SIG_LEN] {
    schnorr::sign(domain, secret, public, message.as_bytes())
}

/// Whether `signature` holds for `message` under `domain`.
fn framed_holds(
    domain: &[u8],
    public: &EdwardsPoint,
    message: &Framed32,
    signature: &[u8; schnorr::SIG_LEN],
) -> bool {
    schnorr::verify(domain, public, message.as_bytes(), signature)
}

// ═══════════════════════════════════════════════════════════════════════
// Outbound TX Proof
// ═══════════════════════════════════════════════════════════════════════

/// Data required to verify a single output in an outbound TX proof.
#[derive(Debug)]
pub struct VerifiedOutput {
    pub output_index: usize,
    pub amount: u64,
}

/// Generate an outbound transaction proof.
///
/// The sender discloses the transaction key and signs with it
/// ([`TxKey::disclose`]). The verifier re-derives combined_ss via KEM
/// re-encapsulation and checks that the per-output ProofSecrets match.
///
/// # Arguments
/// - `tx_key`: the transaction's key, as the wallet stored it
/// - `txid`: transaction hash (32 bytes)
/// - `address_bytes`: canonical encoding of the recipient address
/// - `user_message`: arbitrary user-supplied message string
/// - `recipient_x25519_pk`: recipient's X25519 view public key
/// - `recipient_ml_kem_ek`: recipient's ML-KEM-768 encapsulation key
/// - `output_indices`: which transaction-level output indices (vout) to
///   include; must be strictly increasing (each is carried in the proof
///   so the verifier knows which on-chain outputs the entries name)
#[allow(
    clippy::too_many_arguments,
    reason = "the proof boundary: the network id, the transaction, the address, the message and the keys are each a distinct part of what is proved"
)]
pub fn generate_outbound_proof(
    network_id: &NetworkId,
    tx_key: &TxKey,
    txid: &[u8; 32],
    address_bytes: &[u8],
    user_message: &[u8],
    recipient_x25519_pk: &[u8; 32],
    recipient_ml_kem_ek: &[u8],
    output_indices: &[u64],
) -> Result<Vec<u8>, ProofError> {
    if output_indices.is_empty() {
        return Err(ProofError::InvalidFormat("no outputs specified".into()));
    }

    // `SharedSecret` is `ZeroizeOnDrop`, so the derived secrets wipe when
    // this Vec drops at the end of the delegation below.
    let mut per_output_secrets: Vec<(u64, SharedSecret)> = Vec::with_capacity(output_indices.len());
    for &idx in output_indices {
        let (combined_ss, _x25519_eph_pk, _ml_kem_ct) =
            tx_key.rederive_combined_ss(recipient_x25519_pk, recipient_ml_kem_ek, idx)?;
        per_output_secrets.push((idx, combined_ss));
    }

    generate_outbound_proof_with_secrets(
        network_id,
        tx_key,
        txid,
        address_bytes,
        user_message,
        &per_output_secrets,
    )
}

/// As [`generate_outbound_proof`], but over **pre-derived** per-output
/// shared secrets: `(vout_index, combined_ss)` pairs, strictly increasing
/// by index, where each `combined_ss` is the
/// [`TxKey::rederive_combined_ss`]`(…, vout_index)` result the
/// caller already holds (a generator that discovered the recipient's
/// outputs by KEM re-derivation has run the hybrid KEM once per output
/// and need not run it again here).
///
/// The wire format is byte-identical to [`generate_outbound_proof`] —
/// that entry point derives the same pairs and delegates to this one, so
/// there is exactly one serializer. The caller is responsible for the
/// pairs actually matching `tx_key` (a mismatched key produces
/// a proof that fails the verifier's KEM re-derivation check).
#[allow(clippy::cast_possible_truncation)]
pub fn generate_outbound_proof_with_secrets(
    network_id: &NetworkId,
    tx_key: &TxKey,
    txid: &[u8; 32],
    address_bytes: &[u8],
    user_message: &[u8],
    per_output_secrets: &[(u64, SharedSecret)],
) -> Result<Vec<u8>, ProofError> {
    if per_output_secrets.is_empty() {
        return Err(ProofError::InvalidFormat("no outputs specified".into()));
    }

    let n = per_output_secrets.len();
    let mut per_output_blob = Vec::with_capacity(n * PER_OUTPUT_SIZE);

    let mut prev: Option<u32> = None;
    for (idx, combined_ss) in per_output_secrets {
        let vout: u32 = (*idx)
            .try_into()
            .map_err(|_| ProofError::InvalidFormat(format!("output index {idx} exceeds u32")))?;
        check_strictly_increasing(prev, vout)?;
        prev = Some(vout);

        let ps = derive_proof_secrets(&combined_ss.0, *idx);
        write_per_output(vout, &ps, &mut per_output_blob);
        // `ps` drops here; `ProofSecrets` is `ZeroizeOnDrop`.
    }

    // Typed so the domain-binding gate sees `OUTBOUND_DOMAIN` held to a
    // `Framed32` here; the key's signing method takes one across the crate.
    let message: Framed32 = assemble_proof_message(
        OUTBOUND_MESSAGE,
        network_id,
        txid,
        address_bytes,
        user_message,
        &per_output_blob,
    );

    let disclosure = tx_key.disclose(OUTBOUND_DOMAIN, &message);

    let mut proof = Vec::with_capacity(OUTBOUND_HEADER_SIZE + n * PER_OUTPUT_SIZE);
    proof.push(CURRENT_PROOF_VERSION);
    proof.extend_from_slice(&disclosure.key.to_bytes());
    proof.extend_from_slice(&disclosure.signature);
    proof.extend_from_slice(&(n as u32).to_le_bytes());
    proof.extend_from_slice(&per_output_blob);

    Ok(proof)
}

/// Verification context for an outbound TX proof: what the verifier
/// reads from the blockchain for each output.
pub struct OnChainOutput {
    pub output_key: [u8; 32],
    pub commitment: [u8; 32],
    pub enc_amount: [u8; 8],
    pub x25519_eph_pk: [u8; 32],
    pub ml_kem_ct: Vec<u8>,
}

/// Verify an outbound transaction proof.
///
/// Returns the list of verified outputs with their decrypted amounts.
///
/// # Arguments
/// - `proof_bytes`: the serialized proof blob
/// - `txid`: transaction hash (32 bytes)
/// - `tx_public_key`: the bytes of the transaction's one `0x01` extra
///   field, unread as a point. The disclosed seed's scalar must make
///   them ([`ProofError::TxKeyMismatch`])
/// - `address_bytes`: canonical encoding of the recipient address
/// - `user_message`: arbitrary user-supplied message string
/// - `recipient_spend_pubkey`: B (32 bytes)
/// - `recipient_x25519_pk`: recipient's X25519 view public key
/// - `recipient_ml_kem_ek`: recipient's ML-KEM-768 encapsulation key
/// - `on_chain_outputs`: ALL of the transaction's outputs, in vout order
///   (each proof entry names its output by carried `vout_index`)
#[allow(clippy::too_many_arguments)]
pub fn verify_outbound_proof(
    network_id: &NetworkId,
    proof_bytes: &[u8],
    txid: &[u8; 32],
    tx_public_key: &[u8; 32],
    address_bytes: &[u8],
    user_message: &[u8],
    recipient_spend_pubkey: &[u8; 32],
    recipient_x25519_pk: &[u8; 32],
    recipient_ml_kem_ek: &[u8],
    on_chain_outputs: &[OnChainOutput],
) -> Result<Vec<VerifiedOutput>, ProofError> {
    if proof_bytes.len() < OUTBOUND_HEADER_SIZE {
        return Err(ProofError::InvalidFormat(
            "proof too short for header".into(),
        ));
    }

    let version = proof_bytes[0];
    if version != CURRENT_PROOF_VERSION {
        return Err(ProofError::InvalidFormat(format!(
            "unsupported proof version {version}, expected {CURRENT_PROOF_VERSION}"
        )));
    }

    let mut disclosed = [0u8; 32];
    disclosed.copy_from_slice(&proof_bytes[1..33]);

    let mut sig = [0u8; 64];
    sig.copy_from_slice(&proof_bytes[33..97]);

    let output_count = u32::from_le_bytes(proof_bytes[97..101].try_into().unwrap()) as usize;

    let expected_len = OUTBOUND_HEADER_SIZE + output_count * PER_OUTPUT_SIZE;
    if proof_bytes.len() != expected_len {
        return Err(ProofError::InvalidFormat(format!(
            "proof length {}, expected {expected_len} for {output_count} outputs",
            proof_bytes.len(),
        )));
    }

    if output_count > on_chain_outputs.len() {
        return Err(ProofError::InvalidFormat(format!(
            "proof has {output_count} outputs but the tx has only {}",
            on_chain_outputs.len(),
        )));
    }

    let per_output_blob = &proof_bytes[OUTBOUND_HEADER_SIZE..];

    // Typed so the domain-binding gate sees `OUTBOUND_DOMAIN` held to a
    // `Framed32` here; the key's signing method takes one across the crate.
    let message: Framed32 = assemble_proof_message(
        OUTBOUND_MESSAGE,
        network_id,
        txid,
        address_bytes,
        user_message,
        per_output_blob,
    );

    // The seed is the transaction's only if its scalar makes the
    // transaction's `R`. Compared as compressed bytes: `R` is read off the
    // chain and never decompressed here.
    let tx_key = DisclosedTxKey::from_bytes(&disclosed);
    if tx_key.public().compress().as_bytes() != tx_public_key {
        return Err(ProofError::TxKeyMismatch);
    }

    if !tx_key.signed(OUTBOUND_DOMAIN, &message, &sig) {
        return Err(ProofError::SignatureFailed);
    }

    let b_point = CompressedEdwardsY(recipient_spend_pubkey.to_owned())
        .decompress()
        .ok_or(ProofError::InvalidFormat("invalid spend pubkey".into()))?;

    let mut results = Vec::with_capacity(output_count);

    let mut prev: Option<u32> = None;
    for entry in 0..output_count {
        let offset = entry * PER_OUTPUT_SIZE;
        let (vout, ps) = read_per_output(&per_output_blob[offset..])?;
        check_strictly_increasing(prev, vout)?;
        prev = Some(vout);

        let i = vout as usize;
        let on_chain = on_chain_outputs.get(i).ok_or_else(|| {
            ProofError::InvalidFormat(format!(
                "proof names output {i} but the tx has only {} outputs",
                on_chain_outputs.len(),
            ))
        })?;

        let (rederived_ss, rederived_x25519_eph, rederived_ml_kem_ct) = tx_key
            .rederive_combined_ss(recipient_x25519_pk, recipient_ml_kem_ek, u64::from(vout))?;

        if rederived_x25519_eph != on_chain.x25519_eph_pk {
            return Err(ProofError::KemCtMismatch);
        }
        if rederived_ml_kem_ct != on_chain.ml_kem_ct {
            return Err(ProofError::KemCtMismatch);
        }

        let expected_ps = derive_proof_secrets(&rederived_ss.0, u64::from(vout));
        if ps.ho != expected_ps.ho
            || ps.y != expected_ps.y
            || ps.z != expected_ps.z
            || ps.k_amount != expected_ps.k_amount
        {
            return Err(ProofError::VerificationFailed(format!(
                "ProofSecrets mismatch at output {i}"
            )));
        }

        let ho_scalar: Scalar = Option::from(Scalar::from_canonical_bytes(ps.ho)).ok_or(
            ProofError::InvalidFormat(format!("non-canonical ho at output {i}")),
        )?;
        let y_scalar: Scalar = Option::from(Scalar::from_canonical_bytes(ps.y)).ok_or(
            ProofError::InvalidFormat(format!("non-canonical y at output {i}")),
        )?;

        let expected_o = ho_scalar * G_POINT + b_point + y_scalar * *T_LAZY;
        let on_chain_o = CompressedEdwardsY(on_chain.output_key).decompress().ok_or(
            ProofError::InvalidFormat(format!("invalid on-chain output key at index {i}")),
        )?;

        if expected_o != on_chain_o {
            return Err(ProofError::OutputKeyMismatch { index: i });
        }

        let mut amount_bytes = [0u8; 8];
        for (j, b) in amount_bytes.iter_mut().enumerate() {
            *b = on_chain.enc_amount[j] ^ ps.k_amount[j];
        }
        let amount = u64::from_le_bytes(amount_bytes);

        let z_scalar: Scalar = Option::from(Scalar::from_canonical_bytes(ps.z)).ok_or(
            ProofError::InvalidFormat(format!("non-canonical z at output {i}")),
        )?;
        let amount_scalar = Scalar::from(amount);
        let expected_c = z_scalar * G_POINT + amount_scalar * *H_POINT_LAZY;
        let on_chain_c = CompressedEdwardsY(on_chain.commitment).decompress().ok_or(
            ProofError::InvalidFormat(format!("invalid on-chain commitment at index {i}")),
        )?;

        if expected_c != on_chain_c {
            return Err(ProofError::VerificationFailed(format!(
                "commitment mismatch at output {i}: C != z*G + amount*H"
            )));
        }

        results.push(VerifiedOutput {
            output_index: i,
            amount,
        });
    }

    Ok(results)
}

// ═══════════════════════════════════════════════════════════════════════
// Inbound TX Proof
// ═══════════════════════════════════════════════════════════════════════

/// Generate an inbound transaction proof.
///
/// The recipient signs with `view_secret_key`. The verifier checks the
/// signature against the recipient's view public key and verifies the
/// per-output ProofSecrets algebraically.
///
/// # Arguments
/// - `view_secret_key`: recipient's Ed25519 view secret scalar (32 bytes)
/// - `txid`: transaction hash
/// - `address_bytes`: canonical encoding of the recipient address
/// - `user_message`: arbitrary user-supplied message string
/// - `per_output_secrets`: `(vout_index, ProofSecrets)` for each proven
///   output — the transaction-level output index alongside the secrets the
///   recipient derived for it via KEM decapsulation; strictly increasing
///   by index
#[allow(clippy::cast_possible_truncation)]
pub fn generate_inbound_proof(
    network_id: &NetworkId,
    view_secret_key: &[u8; 32],
    txid: &[u8; 32],
    address_bytes: &[u8],
    user_message: &[u8],
    per_output_secrets: &[(u32, ProofSecrets)],
) -> Result<Vec<u8>, ProofError> {
    if per_output_secrets.is_empty() {
        return Err(ProofError::InvalidFormat("no outputs specified".into()));
    }

    let n = per_output_secrets.len();
    let mut per_output_blob = Vec::with_capacity(n * PER_OUTPUT_SIZE);
    let mut prev: Option<u32> = None;
    for (vout, ps) in per_output_secrets {
        check_strictly_increasing(prev, *vout)?;
        prev = Some(*vout);
        write_per_output(*vout, ps, &mut per_output_blob);
    }

    let message = assemble_proof_message(
        INBOUND_MESSAGE,
        network_id,
        txid,
        address_bytes,
        user_message,
        &per_output_blob,
    );

    let sk_scalar: Scalar = Option::from(Scalar::from_canonical_bytes(*view_secret_key)).ok_or(
        ProofError::InvalidFormat("view_secret_key not canonical".into()),
    )?;
    let pk_point = sk_scalar * G_POINT;

    let sig = sign_framed(INBOUND_DOMAIN, &sk_scalar, &pk_point, &message);

    let mut proof = Vec::with_capacity(INBOUND_HEADER_SIZE + n * PER_OUTPUT_SIZE);
    proof.push(CURRENT_PROOF_VERSION);
    proof.extend_from_slice(&sig);
    proof.extend_from_slice(&(n as u32).to_le_bytes());
    proof.extend_from_slice(&per_output_blob);

    Ok(proof)
}

/// Verify an inbound transaction proof.
///
/// # Arguments
/// - `proof_bytes`: the serialized proof blob
/// - `txid`: transaction hash
/// - `address_bytes`: canonical encoding of the recipient address
/// - `user_message`: arbitrary user-supplied message string
/// - `view_public_key`: recipient's Ed25519 view public key (32 bytes)
/// - `recipient_spend_pubkey`: B (32 bytes)
/// - `on_chain_outputs`: ALL of the transaction's outputs, in vout order
///   (each proof entry names its output by carried `vout_index`)
#[allow(
    clippy::too_many_arguments,
    reason = "the proof boundary: the network id, the transaction, the address, the message and the keys are each a distinct part of what is proved"
)]
pub fn verify_inbound_proof(
    network_id: &NetworkId,
    proof_bytes: &[u8],
    txid: &[u8; 32],
    address_bytes: &[u8],
    user_message: &[u8],
    view_public_key: &[u8; 32],
    recipient_spend_pubkey: &[u8; 32],
    on_chain_outputs: &[OnChainOutput],
) -> Result<Vec<VerifiedOutput>, ProofError> {
    if proof_bytes.len() < INBOUND_HEADER_SIZE {
        return Err(ProofError::InvalidFormat(
            "proof too short for header".into(),
        ));
    }

    let version = proof_bytes[0];
    if version != CURRENT_PROOF_VERSION {
        return Err(ProofError::InvalidFormat(format!(
            "unsupported proof version {version}, expected {CURRENT_PROOF_VERSION}"
        )));
    }

    let mut sig = [0u8; 64];
    sig.copy_from_slice(&proof_bytes[1..65]);

    let output_count = u32::from_le_bytes(proof_bytes[65..69].try_into().unwrap()) as usize;

    let expected_len = INBOUND_HEADER_SIZE + output_count * PER_OUTPUT_SIZE;
    if proof_bytes.len() != expected_len {
        return Err(ProofError::InvalidFormat(format!(
            "proof length {}, expected {expected_len} for {output_count} outputs",
            proof_bytes.len(),
        )));
    }

    if output_count > on_chain_outputs.len() {
        return Err(ProofError::InvalidFormat(format!(
            "proof has {output_count} outputs but the tx has only {}",
            on_chain_outputs.len(),
        )));
    }

    let per_output_blob = &proof_bytes[INBOUND_HEADER_SIZE..];

    let view_pk = CompressedEdwardsY(*view_public_key)
        .decompress()
        .ok_or(ProofError::InvalidFormat("invalid view public key".into()))?;

    let message = assemble_proof_message(
        INBOUND_MESSAGE,
        network_id,
        txid,
        address_bytes,
        user_message,
        per_output_blob,
    );

    if !framed_holds(INBOUND_DOMAIN, &view_pk, &message, &sig) {
        return Err(ProofError::SignatureFailed);
    }

    let b_point = CompressedEdwardsY(*recipient_spend_pubkey)
        .decompress()
        .ok_or(ProofError::InvalidFormat("invalid spend pubkey".into()))?;

    let mut results = Vec::with_capacity(output_count);

    let mut prev: Option<u32> = None;
    for entry in 0..output_count {
        let offset = entry * PER_OUTPUT_SIZE;
        let (vout, ps) = read_per_output(&per_output_blob[offset..])?;
        check_strictly_increasing(prev, vout)?;
        prev = Some(vout);

        let i = vout as usize;
        let on_chain = on_chain_outputs.get(i).ok_or_else(|| {
            ProofError::InvalidFormat(format!(
                "proof names output {i} but the tx has only {} outputs",
                on_chain_outputs.len(),
            ))
        })?;

        let ho_scalar: Scalar = Option::from(Scalar::from_canonical_bytes(ps.ho)).ok_or(
            ProofError::InvalidFormat(format!("non-canonical ho at output {i}")),
        )?;
        let y_scalar: Scalar = Option::from(Scalar::from_canonical_bytes(ps.y)).ok_or(
            ProofError::InvalidFormat(format!("non-canonical y at output {i}")),
        )?;

        let expected_o = ho_scalar * G_POINT + b_point + y_scalar * *T_LAZY;
        let on_chain_o = CompressedEdwardsY(on_chain.output_key).decompress().ok_or(
            ProofError::InvalidFormat(format!("invalid on-chain output key at index {i}")),
        )?;

        if expected_o != on_chain_o {
            return Err(ProofError::OutputKeyMismatch { index: i });
        }

        let mut amount_bytes = [0u8; 8];
        for (j, b) in amount_bytes.iter_mut().enumerate() {
            *b = on_chain.enc_amount[j] ^ ps.k_amount[j];
        }
        let amount = u64::from_le_bytes(amount_bytes);

        let z_scalar: Scalar = Option::from(Scalar::from_canonical_bytes(ps.z)).ok_or(
            ProofError::InvalidFormat(format!("non-canonical z at output {i}")),
        )?;
        let amount_scalar = Scalar::from(amount);
        let expected_c = z_scalar * G_POINT + amount_scalar * *H_POINT_LAZY;
        let on_chain_c = CompressedEdwardsY(on_chain.commitment).decompress().ok_or(
            ProofError::InvalidFormat(format!("invalid on-chain commitment at index {i}")),
        )?;

        if expected_c != on_chain_c {
            return Err(ProofError::VerificationFailed(format!(
                "commitment mismatch at output {i}: C != z*G + amount*H"
            )));
        }

        results.push(VerifiedOutput {
            output_index: i,
            amount,
        });
    }

    Ok(results)
}

/// Compute the expected proof size for an outbound TX proof.
pub const fn outbound_proof_size(output_count: usize) -> usize {
    OUTBOUND_HEADER_SIZE + output_count * PER_OUTPUT_SIZE
}

/// Compute the expected proof size for an inbound TX proof.
pub const fn inbound_proof_size(output_count: usize) -> usize {
    INBOUND_HEADER_SIZE + output_count * PER_OUTPUT_SIZE
}
