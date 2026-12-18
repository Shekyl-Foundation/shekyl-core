// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The proofs' wire framing and size caps (`engine::proofs`, which
//! re-exports the public ones).
//!
//! Every cap is derived from the request that carries a proof to a
//! verifier: the largest reserve proof is the one whose
//! `check_reserve_proof` request, with the longest address and the
//! longest message, fits [`WALLET_RPC_BODY_LIMIT`]. Each fit is a
//! compile-time assertion below, so raising a cap past the limit does not
//! build.

use shekyl_address::MAX_ADDRESS_LEN;
use shekyl_encoding::armor::Armor;
use shekyl_proofs::reserve_proof::reserve_proof_size;
use shekyl_proofs::tx_proof::{inbound_proof_size, outbound_proof_size};
use shekyl_wire::transaction::MAX_OUTPUTS;

use crate::wallet_rpc_limits::{json_request_len, JSON_ESCAPE_MAX, WALLET_RPC_BODY_LIMIT};

// ── Wire-framing constants (contract "Proofs" section) ──────────────

/// Direction byte for an OUTBOUND tx proof (prover = sender).
pub(super) const DIRECTION_OUTBOUND: u8 = 0x01;
/// Direction byte for an INBOUND tx proof (prover = recipient).
pub(super) const DIRECTION_INBOUND: u8 = 0x02;

/// A locator's transaction id.
pub(super) const LOCATOR_TXID_BYTES: usize = 32;
/// A locator's output index, `u32` LE.
pub(super) const LOCATOR_VOUT_BYTES: usize = core::mem::size_of::<u32>();
/// One reserve-proof locator on the wire: `txid[32] ‖ vout_index[u32 LE]`.
pub(super) const LOCATOR_BYTES: usize = LOCATOR_TXID_BYTES + LOCATOR_VOUT_BYTES;

/// The reserve payload's leading locator count, `u32` LE.
pub(super) const LOCATOR_COUNT_BYTES: usize = core::mem::size_of::<u32>();

/// The tx-proof payload's leading direction byte.
pub(super) const DIRECTION_BYTES: usize = 1;

/// The longest message a proof binds, in bytes of UTF-8. A verifier's
/// request carries it beside the proof, so it is part of the budget.
pub const MAX_PROOF_MESSAGE_BYTES: usize = 1024;

/// A tx proof's string prefix: the kind and its armor version.
pub const TX_PROOF_PREFIX: &str = "shekyltxproof1.";
/// A reserve proof's string prefix: the kind and its armor version.
pub const RESERVE_PROOF_PREFIX: &str = "shekylreserveproof1.";

/// The tx proof's armor checksum domain. A checksum, not a security
/// check: the proof is that.
pub const TX_PROOF_CHECKSUM_DOMAIN: &[u8] = b"shekyl/tx-proof-ck-v1";
/// The reserve proof's armor checksum domain.
pub const RESERVE_PROOF_CHECKSUM_DOMAIN: &[u8] = b"shekyl/reserve-proof-ck-v1";

/// The payload of a reserve proof disclosing `outputs` outputs.
const fn reserve_payload_len(outputs: usize) -> usize {
    LOCATOR_COUNT_BYTES + outputs * LOCATOR_BYTES + reserve_proof_size(outputs)
}

/// The length of a reserve proof string of `outputs` outputs.
const fn reserve_proof_len(outputs: usize) -> usize {
    RESERVE_PROOF_PREFIX.len()
        + shekyl_encoding::armor::base64url_len(
            reserve_payload_len(outputs) + shekyl_encoding::armor::CHECKSUM_LEN,
        )
}

/// The size of a `check_reserve_proof` request carrying a reserve proof of
/// `outputs` outputs, the longest address and the longest message.
const fn check_reserve_request_len(outputs: usize) -> usize {
    json_request_len(
        "check_reserve_proof",
        &[
            ("address", MAX_ADDRESS_LEN),
            ("proof", reserve_proof_len(outputs)),
            ("message", MAX_PROOF_MESSAGE_BYTES * JSON_ESCAPE_MAX),
        ],
    )
}

/// The most outputs whose `check_reserve_proof` request fits
/// [`WALLET_RPC_BODY_LIMIT`].
const fn reserve_outputs_that_fit() -> usize {
    let mut outputs = 0;
    while check_reserve_request_len(outputs + 1) <= WALLET_RPC_BODY_LIMIT {
        outputs += 1;
    }
    outputs
}

/// The most outputs a reserve proof discloses: the most whose verifier's
/// request fits the wallet RPC's request limit. Enforced by the generator
/// (it never emits more) and by the verifier **before any daemon fetch**.
pub const MAX_RESERVE_PROOF_LOCATORS: usize = reserve_outputs_that_fit();

/// The largest reserve-proof payload, in bytes: that of
/// [`MAX_RESERVE_PROOF_LOCATORS`] outputs.
pub const MAX_DECODED_PROOF_BYTES: usize = reserve_payload_len(MAX_RESERVE_PROOF_LOCATORS);

/// The largest tx-proof payload, in bytes: a direction byte and the
/// longer of the two proofs over a transaction's most outputs.
pub const MAX_TX_PROOF_BYTES: usize = DIRECTION_BYTES
    + if outbound_proof_size(MAX_OUTPUTS) > inbound_proof_size(MAX_OUTPUTS) {
        outbound_proof_size(MAX_OUTPUTS)
    } else {
        inbound_proof_size(MAX_OUTPUTS)
    };

/// The tx proof's armor. [`Armor::max_armored_len`] is the longest string
/// of this kind: the ceiling a reader enforces, not the socket's body limit.
pub const TX_PROOF_ARMOR: Armor = Armor::new(
    TX_PROOF_PREFIX,
    TX_PROOF_CHECKSUM_DOMAIN,
    MAX_TX_PROOF_BYTES,
);
/// The reserve proof's armor. Its string is the longest proof, and the
/// one the request budget is derived against.
pub const RESERVE_PROOF_ARMOR: Armor = Armor::new(
    RESERVE_PROOF_PREFIX,
    RESERVE_PROOF_CHECKSUM_DOMAIN,
    MAX_DECODED_PROOF_BYTES,
);

// The cap fits, and one more output does not: the cap is the limit's,
// not a number beside it.
const _: () =
    assert!(check_reserve_request_len(MAX_RESERVE_PROOF_LOCATORS) <= WALLET_RPC_BODY_LIMIT);
const _: () =
    assert!(check_reserve_request_len(MAX_RESERVE_PROOF_LOCATORS + 1) > WALLET_RPC_BODY_LIMIT);
const _: () =
    assert!(reserve_proof_len(MAX_RESERVE_PROOF_LOCATORS) == RESERVE_PROOF_ARMOR.max_armored_len());
// The largest tx proof's request fits too.
const _: () = assert!(
    json_request_len(
        "check_tx_proof",
        &[
            ("txid", 2 * 32),
            ("address", MAX_ADDRESS_LEN),
            ("proof", TX_PROOF_ARMOR.max_armored_len()),
            ("message", MAX_PROOF_MESSAGE_BYTES * JSON_ESCAPE_MAX),
        ],
    ) <= WALLET_RPC_BODY_LIMIT
);
