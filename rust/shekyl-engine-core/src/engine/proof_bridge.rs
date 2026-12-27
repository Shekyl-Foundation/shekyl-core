// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Proof-generation bridge: the crypto bodies behind the [`KeyActor`](crate::engine::key_actor::KeyActor)'s
//! proof messages (WI-RPC-3, Phase 2c): the inbound tx proof, the reserve
//! proof and the outbound tx proof.
//!
//! The inbound and reserve proofs sign with actor-owned key material (view
//! secret for INBOUND tx proofs, spend secret for reserve proofs), so
//! generation runs *inside* the key actor: the request carries only public
//! on-chain data (stored source ciphertexts, key images, output keys) and
//! the reply is the sealed proof blob — no scalar crosses the mailbox in
//! either direction (rule 36 secret-locality; `STAGE_2_KEY_ENGINE_ACTOR.md`
//! §3.2).
//!
//! The OUTBOUND tx proof signs with the transaction's own secret key, which
//! the ledger stores today (`TxMetaBlock.tx_keys`). It also runs inside the
//! key actor ([`generate_outbound_proof`]): the key owner's handler asks the
//! ledger owner for the stored key, whose answer opens it into a wiped cell
//! and moves it to the key owner without copying the seed, and no other
//! task holds it. The crypto lane's derivation round removes it: the key
//! owner then derives the key from its own secret and the send's journal
//! row, and asks the ledger nothing.
//!
//! These bodies are shared free functions: tests exercise the same body
//! directly against a `LocalKeys::from_test_seed` fixture and through the
//! actor mailbox.

use shekyl_crypto_pq::kem::{HybridCiphertext, SharedSecret};
use shekyl_crypto_pq::key_image::KeyImage;
use shekyl_crypto_pq::output::{derive_proof_secrets, recover_combined_ss};
use shekyl_crypto_pq::TxKey;
use shekyl_network::NetworkId;
use shekyl_proofs::reserve_proof::{self, ReserveOutputEntry};
use shekyl_proofs::tx_proof::{self, OnChainOutput};

use super::error::KeyEngineError;
use super::ledger_owner::SendRow;
use super::local_keys::LocalKeys;
use super::proofs::ProofsError;
use super::proofs_chain_facts::ChainTx;

/// One owned output an INBOUND tx proof discloses: its position in the
/// containing tx plus the stored hybrid KEM ciphertext the scan path
/// persisted for it (`TransferDetails::source_ciphertext` — present on
/// every incoming transfer by the scanner invariant the contract cites).
pub(crate) struct InboundProofOutput {
    /// The output's vout position in the containing transaction
    /// (`TransferDetails::internal_output_index`, narrowed).
    pub vout_index: u32,
    /// The on-chain hybrid KEM ciphertext for this output.
    pub ciphertext: HybridCiphertext,
}

/// Actor request for an INBOUND tx proof: "this wallet received the named
/// outputs of `txid`". Carries public data only; the actor re-derives the
/// per-output proof secrets from its view material and signs with the
/// view secret ([`tx_proof::generate_inbound_proof`]).
pub(crate) struct InboundProofRequest {
    /// The id of the network the proof is valid on: the envelope binding of
    /// the frame its Schnorr signs (the signing envelope §2.3).
    pub network_id: NetworkId,
    /// Hash of the transaction being proven.
    pub txid: [u8; 32],
    /// Canonical address bytes the proof binds to (the wallet's own
    /// primary address; the workflow builds the canonical form).
    pub address_bytes: Vec<u8>,
    /// Caller-supplied challenge message sealed into the Schnorr challenge.
    pub message: Vec<u8>,
    /// The owned outputs to disclose, in strictly increasing `vout_index`
    /// order (the proofs wire format enforces the order; the workflow
    /// sorts before building the request).
    pub outputs: Vec<InboundProofOutput>,
}

/// One unspent output a reserve proof discloses.
pub(crate) struct ReserveProofOutput {
    /// The output's vout position in its containing transaction — the
    /// per-output secret-derivation index (`derive_proof_secrets`).
    pub vout_index: u64,
    /// The stored hybrid KEM ciphertext (`TransferDetails::source_ciphertext`).
    pub ciphertext: HybridCiphertext,
    /// The output's canonical key image (disclosed by the proof — the
    /// permanent spend-detection beacon the contract's DISCLOSURE
    /// SEMANTICS block wargames).
    pub key_image: KeyImage,
    /// The on-chain output key `O` (compressed), checked by the verifier.
    pub output_key: [u8; 32],
}

/// Actor request for a reserve proof: "this wallet controls the named
/// unspent outputs". The actor re-derives per-output proof secrets from
/// view material and signs with the **spend** secret
/// ([`reserve_proof::generate_reserve_proof`]). Every wallet is FULL
/// (rule 23), so the spend secret is always present.
pub(crate) struct ReserveProofRequest {
    /// The id of the network the proof is valid on (the signing envelope
    /// §2.3).
    pub network_id: NetworkId,
    /// Canonical address bytes the proof binds to.
    pub address_bytes: Vec<u8>,
    /// Caller-supplied challenge message.
    pub message: Vec<u8>,
    /// The outputs to disclose (selection — largest-first, amount-bounded
    /// or prove-all — is workflow policy, done before the request).
    pub outputs: Vec<ReserveProofOutput>,
}

/// Actor request for an OUTBOUND tx proof: "this wallet's send paid the
/// named address". The proof signs with the send's own transaction key,
/// which the key owner asks the ledger owner for
/// ([`KeyEngineHandle::generate_outbound_proof`](super::key_actor::KeyEngineHandle::generate_outbound_proof)).
pub(crate) struct OutboundProofRequest {
    /// The id of the network the proof is valid on (the signing envelope
    /// §2.3).
    pub network_id: NetworkId,
    /// The send being proven: its journal row, as the ledger owner answered.
    pub row: SendRow,
    /// The transaction as the daemon serves it: its outputs and its public
    /// key.
    pub chain: ChainTx,
    /// Canonical address bytes of the counterparty the proof binds to.
    pub address_bytes: Vec<u8>,
    /// The counterparty's X25519 view public key.
    pub recipient_x25519_pk: [u8; 32],
    /// The counterparty's ML-KEM encapsulation key.
    pub recipient_ml_kem_ek: Vec<u8>,
    /// Caller-supplied challenge message sealed into the Schnorr challenge.
    pub message: Vec<u8>,
}

/// Generate an OUTBOUND tx proof with the send's transaction key. Returns
/// the raw `shekyl-proofs` wire blob (the workflow adds the direction byte
/// and the armor).
///
/// Any 32 bytes open as a key, so the key is the transaction's only when
/// it makes the transaction's public key: otherwise
/// [`ProofsError::TxSecretMismatch`], and no proof is made that every
/// verifier would refuse. A transaction with no output to the counterparty
/// under the key is [`ProofsError::NoProvableOutputs`].
pub(crate) fn generate_outbound_proof(
    tx_key: &TxKey,
    req: &OutboundProofRequest,
) -> Result<Vec<u8>, ProofsError> {
    if !req.chain.tx_public_key.is(tx_key.public_bytes()) {
        return Err(ProofsError::TxSecretMismatch);
    }
    let recipient_outputs = discover_recipient_outputs(
        tx_key,
        &req.recipient_x25519_pk,
        &req.recipient_ml_kem_ek,
        &req.chain.outputs,
    );
    if recipient_outputs.is_empty() {
        return Err(ProofsError::NoProvableOutputs(
            "no output of the named transaction pays the given address under the retained tx key"
                .into(),
        ));
    }
    Ok(tx_proof::generate_outbound_proof_with_secrets(
        &req.network_id,
        tx_key,
        &req.row.txid().to_bytes(),
        &req.address_bytes,
        &req.message,
        &recipient_outputs,
    )?)
}

/// Which outputs of `on_chain` derive to the recipient under `tx_key` —
/// exactly the verifier's KEM re-derivation check
/// (`verify_outbound_proof` compares the re-derived ephemeral key and
/// ML-KEM ciphertext against chain data), run generator-side so the
/// proof names precisely the outputs that will verify.
///
/// Returns `(vout_index, combined_ss)` pairs (strictly increasing by
/// index, by construction) so generation can reuse the derived shared
/// secrets via [`tx_proof::generate_outbound_proof_with_secrets`] instead
/// of running the hybrid KEM a second time per output. Each returned
/// `SharedSecret` is `ZeroizeOnDrop`; non-matching derivations drop —
/// and wipe — inside the loop.
pub(crate) fn discover_recipient_outputs(
    tx_key: &TxKey,
    recipient_x25519_pk: &[u8; 32],
    recipient_ml_kem_ek: &[u8],
    on_chain: &[OnChainOutput],
) -> Vec<(u64, SharedSecret)> {
    let mut recipient_outputs = Vec::new();
    for (idx, out) in (0u64..).zip(on_chain) {
        let Ok((ss, eph_pk, ml_kem_ct)) =
            tx_key.rederive_combined_ss(recipient_x25519_pk, recipient_ml_kem_ek, idx)
        else {
            continue;
        };
        if eph_pk == out.x25519_eph_pk && ml_kem_ct == out.ml_kem_ct {
            recipient_outputs.push((idx, ss));
        }
    }
    recipient_outputs
}

/// Re-derive the per-output [`shekyl_crypto_pq::output::ProofSecrets`]
/// for one stored ciphertext via the recipient-side hybrid decap path.
///
/// A failure is loud, not silent: the ciphertext came from this wallet's
/// own persisted state, so a decap rejection means storage corruption or
/// tampering (the same contract as
/// [`KeyEngineError::SourceCiphertextDecapsulationFailed`]).
fn rederive_proof_secrets(
    local: &LocalKeys,
    ciphertext: &HybridCiphertext,
    vout_index: u64,
) -> Result<shekyl_crypto_pq::output::ProofSecrets, KeyEngineError> {
    let combined_ss = recover_combined_ss(
        local.keys().view_sk.as_canonical_bytes(),
        local.keys().ml_kem_dk.as_canonical_bytes(),
        &ciphertext.x25519,
        &ciphertext.ml_kem,
    )?;
    Ok(derive_proof_secrets(&combined_ss.0, vout_index))
}

/// Generate an INBOUND tx proof over the request's outputs. Returns the
/// raw `shekyl-proofs` wire blob (the workflow adds the direction byte
/// and Bech32m framing).
pub(crate) fn generate_inbound_proof(
    local: &LocalKeys,
    req: &InboundProofRequest,
) -> Result<Vec<u8>, KeyEngineError> {
    let mut per_output = Vec::with_capacity(req.outputs.len());
    for out in &req.outputs {
        let ps = rederive_proof_secrets(local, &out.ciphertext, u64::from(out.vout_index))?;
        per_output.push((out.vout_index, ps));
    }
    Ok(tx_proof::generate_inbound_proof(
        &req.network_id,
        local.keys().view_sk.as_canonical_bytes(),
        &req.txid,
        &req.address_bytes,
        &req.message,
        &per_output,
    )?)
}

/// Generate a reserve proof over the request's outputs. Returns the raw
/// `shekyl-proofs` wire blob (the workflow prepends the locator section
/// and Bech32m framing).
pub(crate) fn generate_reserve_proof(
    local: &LocalKeys,
    req: &ReserveProofRequest,
) -> Result<Vec<u8>, KeyEngineError> {
    let mut entries = Vec::with_capacity(req.outputs.len());
    for out in &req.outputs {
        let proof_secrets = rederive_proof_secrets(local, &out.ciphertext, out.vout_index)?;
        entries.push(ReserveOutputEntry {
            proof_secrets,
            key_image: out.key_image,
            output_key: out.output_key,
        });
    }
    Ok(reserve_proof::generate_reserve_proof(
        &req.network_id,
        local.keys().spend_sk.as_canonical_bytes(),
        &req.address_bytes,
        &req.message,
        &entries,
    )?)
}
