// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Post-quantum cryptographic primitives for Shekyl.
//!
//! Hybrid classical + post-quantum operations. Identity, transaction
//! authorization, and the other long-lived keys use NIST-standardized
//! algorithms (ML-DSA-65, ML-KEM-768, SLH-DSA). Archival serve receipts and
//! the witness carrier use a second hybrid, Ed25519 + FN-DSA-1024 (scheme
//! byte 3, [`fn_dsa_hybrid`]). FN-DSA has no final standard: FIPS 206 is
//! unpublished, and that scheme's bytes are a property of the pinned
//! `fn-dsa` crate.

#![deny(unsafe_code)]

// ---------------------------------------------------------------------------
// 64-bit-only gate — Chore #3, v3.1.0-alpha.5 (Tripwire A — primary).
//
// Matching gates (defense-in-depth; all three must be defeated to ship a
// 32-bit build):
//   - rust/shekyl-tx-builder/src/lib.rs    (Tripwire C, direct fips204 consumer)
//   - rust/xtask/matrix.toml               (Tripwire D, no 32-bit host)
//
// This is the primary ML-KEM-768 / ML-DSA-65 consumer. The `fips203` /
// `fips204` constant-time guarantees are stated against native 64-bit
// arithmetic; on 32-bit targets the compiler emits libgcc helpers
// (`__muldi3`, `__udivdi3`, `__ashldi3`) with no constant-time guarantee,
// plus variable-latency u64 multiply on common 32-bit ARM cores. That is
// the threat model exploited by KyberSlash (Bernstein et al., 2024) against
// fielded CT implementations. The hybrid X25519+ML-KEM construction does
// not rescue the ML-KEM secret once it leaks via timing.
//
// See docs/CHANGELOG.md "Retired 32-bit build targets" and
// docs/audit_trail/ "Chore #3" before attempting to revert this gate.
// ---------------------------------------------------------------------------
#[cfg(not(target_pointer_width = "64"))]
compile_error!(
    "shekyl-crypto-pq refuses to build on non-64-bit targets. \
     ML-KEM-768 (fips203) and ML-DSA-65 (fips204) constant-time \
     guarantees are stated against native 64-bit arithmetic; on 32-bit \
     targets the compiler emits libgcc helpers (__muldi3, __udivdi3, \
     __ashldi3) with no constant-time guarantee, plus variable-latency \
     u64 multiply on common 32-bit ARM cores. This is the threat model \
     exploited by KyberSlash (Bernstein et al., 2024) against fielded \
     CT implementations. The hybrid X25519+ML-KEM construction does not \
     rescue the ML-KEM secret once it leaks via timing. Matching gates \
     live in shekyl-tx-builder and the release matrix (rust/xtask). \
     See docs/CHANGELOG.md entry 'Retired 32-bit build targets' before \
     attempting to revert this gate."
);

#[cfg(test)]
mod test_arena;

#[cfg(test)]
#[path = "arena_units_tests.rs"]
mod arena_units_tests;

pub mod account;
pub mod address_derivation_freeze;
pub mod archival_p;
pub mod archival_p_freeze;
pub mod bip39;
pub mod claim_key;
mod coinbase;
pub mod derivation;
mod encrypted_output_field;
pub mod error;
pub mod exit_outputs;
pub mod fn_dsa_hybrid;
pub mod handle;
pub mod held_key_image;
mod hybrid_combiner;
pub mod kem;
pub mod key_image;
pub mod keys;
pub mod label;
pub mod leaf_commitment;
pub mod member_file_layout;
pub mod message_signing;
pub mod montgomery;
pub mod multisig;
pub mod multisig_blob;
pub mod multisig_envelope;
pub mod multisig_intent;
pub mod multisig_output;
pub mod multisig_receive;
pub mod output;
pub mod output_mask;
pub mod output_order;
pub mod recipient;
pub mod rng;
mod salt_for_key;
pub mod schnorr;
mod secret_scalar;
pub mod seeded_rng;
pub mod signature;
pub mod tx_key;
pub mod tx_key_store;
pub mod tx_seed_hedge;
pub mod wallet_envelope;

#[doc(hidden)]
pub mod test_support;

pub use error::CryptoError;
pub use shekyl_address as address;
pub use tx_key::TxKey;
