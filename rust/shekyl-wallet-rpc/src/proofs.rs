// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Transaction-proof and reserve-proof JSON-RPC methods (WI-RPC-3).
//!
//! Thin projections of the Engine proofs workflow
//! (`shekyl_engine_core::engine::proofs`) onto the contract's four
//! methods:
//!
//! - `get_tx_proof` / `get_reserve_proof` require an open wallet and
//!   delegate to the Engine's thin proof delegators (which assemble the
//!   `ProofsCtx` per `ENGINE_COMPOSITION_DECOMPOSITION.md` — no proof
//!   logic lives here).
//! - `check_tx_proof` / `check_reserve_proof` are WALLET-LESS: a
//!   verifier checks someone else's proof against an address and the
//!   chain, so they dial the tenant's daemon directly
//!   ([`crate::lifecycle::make_daemon`]) and never touch wallet state.
//!
//! The counterparty address is compared and bound in DECODED form
//! (contract `GetTxProofParams`): Bech32m admits an all-uppercase
//! encoding of the same address, so raw string comparison would
//! silently misroute direction selection. Proofs bind the full hybrid
//! address (`network ‖ spend ‖ view ‖ ml_kem_encap_key`), so the
//! classical-only address form is refused as `-29139 ADDRESS_DISPLAY_ONLY` here rather than
//! failing verification confusingly downstream.

use serde::Deserialize;
use serde_json::Value;
use shekyl_address::{AddressClass, ShekylAddress};
use shekyl_engine_core::engine::proofs::{self, CheckedReserveProof, CheckedTxProof};

/// The longest payment-proof string, in characters: the tx proof armor's
/// ceiling. A client stops at this, not at the server's body limit.
pub const MAX_TX_PROOF_CHARS: usize = proofs::TX_PROOF_ARMOR.max_armored_len();

/// The longest reserve-proof string, in characters: the reserve proof
/// armor's ceiling, the largest proof the request budget admits.
pub const MAX_RESERVE_PROOF_CHARS: usize = proofs::RESERVE_PROOF_ARMOR.max_armored_len();

/// The one reader of a proof string a client sends: whitespace dropped,
/// the kind's prefix checked, held to the ceilings above. A client reads
/// a proof file through it and sends the canonical string it yields.
pub use proofs::{ProofKind, ProofText};
use shekyl_engine_core::Network;
use shekyl_types::TxHash;

use shekyl_units::{AtomicUnits, AtomicUnitsString};
use shekyl_wallet_contract::wire_names;

use crate::error::WalletRpcError;
use crate::lifecycle::make_daemon;
use crate::params::{parse_hex32, parse_optional_object, parse_required_object};
use crate::tenant::{AtTip, DaemonTarget, TenantState};
use crate::types::{
    CheckReserveProofResult, CheckTxProofResult, GetReserveProofResult, GetTxProofResult,
    TxProofOutputView,
};

// ── Params (contract shapes) ─────────────────────────────────────────

/// Params for `get_tx_proof`.
#[derive(Debug, Deserialize)]
pub(crate) struct GetTxProofParams {
    txid: String,
    address: String,
    #[serde(default)]
    message: String,
}
wire_names!(["tx"] struct GetTxProofParams { txid, address, message });

/// Params for `check_tx_proof`.
#[derive(Debug, Deserialize)]
pub(crate) struct CheckTxProofParams {
    txid: String,
    address: String,
    proof: String,
    #[serde(default)]
    message: String,
}
wire_names!(["tx"] struct CheckTxProofParams { txid, address, proof, message });

/// Params for `get_reserve_proof` (all fields optional: omitted
/// `amount` = prove the full eligible balance).
#[derive(Debug, Default, Deserialize)]
pub(crate) struct GetReserveProofParams {
    amount: Option<AtomicUnitsString>,
    #[serde(default)]
    message: String,
}
wire_names!(["balance"] struct GetReserveProofParams { amount, message });

/// Params for `check_reserve_proof`.
#[derive(Debug, Deserialize)]
pub(crate) struct CheckReserveProofParams {
    address: String,
    proof: String,
    #[serde(default)]
    message: String,
}
wire_names!(["balance"] struct CheckReserveProofParams { address, proof, message });

// ── Handlers ─────────────────────────────────────────────────────────

pub(crate) async fn get_tx_proof(
    tenants: &tokio::sync::Mutex<TenantState>,
    params: &Value,
    at_tip: AtTip<'_>,
) -> Result<Value, WalletRpcError> {
    let p: GetTxProofParams = parse_required_object(params, "get_tx_proof")?;
    let txid = parse_txid(&p.txid)?;
    proofs::check_proof_message(&p.message)?;
    // The address is the request's own: refused for its shape before the
    // gate, whatever the wallet's state.
    let network = tenants.lock().await.network;
    let address = decode_proof_address(&p.address, network)?;
    let gated = at_tip.reached().await?;
    let engine = gated.read().await?;

    let generated = engine
        .get_tx_proof(TxHash::from_bytes(txid), &address, &p.message)
        .await
        .map_err(WalletRpcError::from)?;

    let result = GetTxProofResult {
        proof: generated.proof,
        direction: generated.direction.as_contract_str().to_owned(),
    };
    serde_json::to_value(result)
        .map_err(|e| WalletRpcError::InternalError(format!("serialize get_tx_proof: {e}")))
}

pub(crate) async fn get_reserve_proof(
    params: &Value,
    at_tip: AtTip<'_>,
) -> Result<Value, WalletRpcError> {
    let p: GetReserveProofParams = parse_optional_object(params, "get_reserve_proof")?;
    proofs::check_proof_message(&p.message)?;
    let amount = p.amount.map(AtomicUnitsString::to_atomic_units);
    // `amount = "0"` is a caller error, not a reserve question: a zero
    // bound selects no outputs and proves nothing (omit `amount` to
    // prove the full balance). Refused at the params surface with a
    // stable message; the engine's selection refuses independently
    // (`-29302`) should any other caller pass zero through.
    if amount == Some(AtomicUnits::ZERO) {
        return Err(WalletRpcError::InvalidParams(
            "amount must be positive".into(),
        ));
    }

    let gated = at_tip.reached().await?;
    let engine = gated.read().await?;

    let generated = engine
        .get_reserve_proof(amount, &p.message)
        .await
        .map_err(WalletRpcError::from)?;

    let result = GetReserveProofResult {
        proof: generated.proof,
        total: generated.total.into(),
        output_count: generated.output_count as u64,
    };
    serde_json::to_value(result)
        .map_err(|e| WalletRpcError::InternalError(format!("serialize get_reserve_proof: {e}")))
}

pub(crate) async fn check_tx_proof(
    tenants: &tokio::sync::Mutex<TenantState>,
    params: &Value,
) -> Result<Value, WalletRpcError> {
    let p: CheckTxProofParams = parse_required_object(params, "check_tx_proof")?;
    let txid = parse_txid(&p.txid)?;

    // Wallet-less: only the tenant's network / daemon binding is read.
    let (network, endpoint) = network_and_daemon(tenants).await;
    let address = decode_proof_address(&p.address, network)?;
    let daemon = make_daemon(&tokio::runtime::Handle::current(), &endpoint, network)?;

    let checked = proofs::check_tx_proof(&daemon, txid, &address, &p.message, &p.proof)
        .await
        .map_err(WalletRpcError::from)?;

    let result = match checked {
        CheckedTxProof::Invalid => CheckTxProofResult {
            valid: false,
            direction: None,
            received: None,
            outputs: None,
            in_pool: None,
            confirmations: None,
        },
        CheckedTxProof::Valid {
            direction,
            received,
            outputs,
            in_pool,
            confirmations,
        } => CheckTxProofResult {
            valid: true,
            direction: Some(direction.as_contract_str().to_owned()),
            received: Some(received.into()),
            outputs: Some(
                outputs
                    .iter()
                    .map(|o| TxProofOutputView {
                        output_index: o.output_index,
                        amount: o.amount.into(),
                    })
                    .collect(),
            ),
            in_pool: Some(in_pool),
            confirmations: Some(confirmations),
        },
    };
    serde_json::to_value(result)
        .map_err(|e| WalletRpcError::InternalError(format!("serialize check_tx_proof: {e}")))
}

pub(crate) async fn check_reserve_proof(
    tenants: &tokio::sync::Mutex<TenantState>,
    params: &Value,
) -> Result<Value, WalletRpcError> {
    let p: CheckReserveProofParams = parse_required_object(params, "check_reserve_proof")?;

    let (network, endpoint) = network_and_daemon(tenants).await;
    let address = decode_proof_address(&p.address, network)?;
    let daemon = make_daemon(&tokio::runtime::Handle::current(), &endpoint, network)?;

    let checked = proofs::check_reserve_proof(&daemon, &address, &p.message, &p.proof)
        .await
        .map_err(WalletRpcError::from)?;

    let result = match checked {
        CheckedReserveProof::Invalid => CheckReserveProofResult {
            valid: false,
            total: None,
            spent: None,
            output_count: None,
        },
        CheckedReserveProof::Valid {
            total,
            spent,
            output_count,
        } => CheckReserveProofResult {
            valid: true,
            total: Some(total.into()),
            spent: Some(spent.into()),
            output_count: Some(output_count as u64),
        },
    };
    serde_json::to_value(result)
        .map_err(|e| WalletRpcError::InternalError(format!("serialize check_reserve_proof: {e}")))
}

// ── Helpers ──────────────────────────────────────────────────────────

/// Read the tenant's network / daemon binding without requiring an open
/// wallet (the `check_*` methods are wallet-less by contract). The full
/// [`DaemonTarget`] (address + proxy) travels together so the check
/// dial keeps the server's proxy posture.
async fn network_and_daemon(tenants: &tokio::sync::Mutex<TenantState>) -> (Network, DaemonTarget) {
    let state = tenants.lock().await;
    (state.network, state.daemon.clone())
}

/// Parse a contract `Hex32` txid (64 lowercase hex chars → 32 bytes) via
/// the crate's shared [`parse_hex32`] rule.
///
/// The error message is stable and never echoes the client string.
fn parse_txid(s: &str) -> Result<[u8; 32], WalletRpcError> {
    parse_hex32(s).ok_or_else(|| {
        WalletRpcError::InvalidParams(
            shekyl_wallet_contract::canonical_hex::invalid_hex32_message("txid"),
        )
    })
}

/// Decode a proof-bound address against the tenant's network.
///
/// A refusal takes its address class's code (-29135 to -29142). The
/// classical-only (single-segment) form is the display-only class: proofs
/// bind the full hybrid address bytes and OUTBOUND verification
/// re-encapsulates against the ML-KEM key, so an address without its PQC
/// segment can never verify, and refusing here beats a confusing
/// `valid: false` downstream. Parse detail is logged server-side, not
/// echoed (the input is client-controlled).
fn decode_proof_address(s: &str, network: Network) -> Result<ShekylAddress, WalletRpcError> {
    let address = ShekylAddress::decode_for_network(s, network).map_err(|e| {
        tracing::warn!(detail = %e, "proof address decode failed");
        WalletRpcError::Address { class: e.class() }
    })?;
    if !address.has_pqc_segment() {
        tracing::warn!("proof address lacks the PQC segment (classical-only form)");
        return Err(WalletRpcError::Address {
            class: AddressClass::DisplayOnly,
        });
    }
    Ok(address)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::WalletRpcErrorCode;

    // ── txid parsing ─────────────────────────────────────────────────

    #[test]
    fn parse_txid_accepts_canonical_hex32() {
        let txid = parse_txid(&"ab".repeat(32)).expect("canonical");
        assert_eq!(txid, [0xab; 32]);
    }

    #[test]
    fn parse_txid_rejects_non_canonical_forms() {
        for bad in [
            String::new(),
            "ab".repeat(31),                  // short
            "ab".repeat(33),                  // long
            "AB".repeat(32),                  // uppercase (contract pins lowercase)
            format!("{}zz", "ab".repeat(31)), // non-hex
        ] {
            let err = parse_txid(&bad).expect_err("must refuse");
            assert_eq!(err.code(), WalletRpcErrorCode::InvalidParams, "{bad:?}");
        }
    }

    // ── address decoding ─────────────────────────────────────────────

    fn test_address() -> ShekylAddress {
        ShekylAddress::new(
            shekyl_address::Network::Stagenet,
            [0xAA; 32],
            [0xBB; 32],
            [0xEE; 48],
            [0xa5; shekyl_address::CLAIM_ANCHOR_LEN],
            vec![0xCC; 1184],
        )
    }

    #[test]
    fn decode_proof_address_round_trips_full_form() {
        let addr = test_address();
        let encoded = addr.encode().expect("encode");
        let decoded =
            decode_proof_address(&encoded, shekyl_address::Network::Stagenet).expect("decode");
        assert_eq!(decoded, addr);
    }

    #[test]
    fn decode_proof_address_rejects_wrong_network() {
        let addr = test_address();
        let encoded = addr.encode().expect("encode");
        let err = decode_proof_address(&encoded, shekyl_address::Network::Mainnet)
            .expect_err("network mismatch");
        assert_eq!(err.code(), WalletRpcErrorCode::AddressOtherNetwork);
    }

    #[test]
    fn decode_proof_address_rejects_classical_only_form() {
        // The display form parses as a valid address but lacks the PQC
        // segment proofs bind to.
        let addr = test_address();
        let display = addr.encode_classical_display().expect("display form");
        let err = decode_proof_address(&display, shekyl_address::Network::Stagenet)
            .expect_err("classical-only must refuse");
        assert_eq!(err.code(), WalletRpcErrorCode::AddressDisplayOnly);
        // A full address's first segment alone is a cut address, not the
        // display form: it carries the tag the display form leaves out.
        let full = addr.encode().expect("encode");
        let first = full
            .split(shekyl_address::SEGMENT_SEPARATOR)
            .next()
            .expect("classical segment");
        let err = decode_proof_address(first, shekyl_address::Network::Stagenet)
            .expect_err("a cut address must refuse");
        assert_eq!(err.code(), WalletRpcErrorCode::AddressDamaged);
    }

    /// A whole address written in capitals answers -29142 ADDRESS_UPPERCASE;
    /// one with a single letter in capitals answers -29137 ADDRESS_DAMAGED.
    #[test]
    fn capitals_answer_uppercase_and_mixed_case_answers_damaged() {
        let encoded = test_address().encode().expect("encode");
        let err = decode_proof_address(&encoded.to_uppercase(), shekyl_address::Network::Stagenet)
            .expect_err("capitals refuse");
        assert_eq!(err.code(), WalletRpcErrorCode::AddressUppercase);
        let position = encoded
            .find(|c: char| c.is_ascii_lowercase())
            .expect("a letter to capitalize");
        let mut mixed = encoded.clone();
        mixed.replace_range(
            position..=position,
            &encoded[position..=position].to_uppercase(),
        );
        let err = decode_proof_address(&mixed, shekyl_address::Network::Stagenet)
            .expect_err("mixed case refuses");
        assert_eq!(err.code(), WalletRpcErrorCode::AddressDamaged);
    }

    #[test]
    fn decode_proof_address_rejects_garbage() {
        let err = decode_proof_address("not-an-address", shekyl_address::Network::Stagenet)
            .expect_err("garbage");
        assert_eq!(err.code(), WalletRpcErrorCode::AddressDamaged);
    }

    // ── get_reserve_proof params surface ─────────────────────────────

    #[tokio::test]
    async fn get_reserve_proof_refuses_zero_amount_at_the_params_surface() {
        // `amount = "0"` selects no outputs and proves nothing; it must
        // refuse as InvalidParams with a stable message — not surface
        // downstream as an internal key-engine error. The refusal fires
        // during params validation, before the open-wallet gate: the
        // tenant here has no wallet open, so any later surface would
        // answer differently.
        let dir = tempfile::tempdir().expect("tempdir");
        let tenants = tokio::sync::Mutex::new(TenantState::new(
            dir.path().to_path_buf(),
            Network::Testnet,
            shekyl_rpc_transport::fake_owner::FakeOwner::absent(Network::Testnet).daemon(),
            crate::server::TorFile::discover(),
        ));

        let err = get_reserve_proof(&serde_json::json!({ "amount": "0" }), AtTip::new(&tenants))
            .await
            .expect_err("zero amount must refuse");
        assert_eq!(err.code(), WalletRpcErrorCode::InvalidParams);
        assert_eq!(err.message(), "invalid params: amount must be positive");

        // A positive amount passes the params surface and reaches the
        // open-wallet gate instead (no wallet is open on this tenant).
        let err = get_reserve_proof(&serde_json::json!({ "amount": "1" }), AtTip::new(&tenants))
            .await
            .expect_err("no wallet open");
        assert_ne!(err.code(), WalletRpcErrorCode::InvalidParams);
    }
}
