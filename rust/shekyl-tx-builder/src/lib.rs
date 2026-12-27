//! # shekyl-tx-builder
//!
//! Native Rust transaction signing for Shekyl FCMP++ transactions.
//!
//! This crate consolidates Bulletproofs+ range proof generation, FCMP++
//! full-chain membership proof construction, and PQC (ML-DSA-65) signing
//! into a single Rust call path. It replaces the prior architecture where
//! the C++ wallet assembled a witness blob, serialized it across the FFI
//! boundary, and then the Rust prover decoded it — an error-prone round-trip
//! that caused the `tree_root` / `block_hash` confusion bug.
//!
//! ## Architecture
//!
//! ```text
//! Caller (wallet RPC or FFI) → sign_transaction()
//!   ├─ Input validation (typed errors before any crypto)
//!   ├─ Bulletproof+ range proof via shekyl-bulletproofs
//!   ├─ ECDH amount encoding (compact v2 format)
//!   ├─ Pseudo-output balancing
//!   ├─ FCMP++ membership proof via shekyl-fcmp::proof::prove
//!   ├─ Self-verify: the CT balance, and the membership proof under
//!   │  shekyl-fcmp::proof::verify (the consensus verifier's own call)
//!   └─ PQC signing (hybrid Ed25519 + ML-DSA-65) via shekyl-crypto-pq
//! ```
//!
//! ## Security
//!
//! - All secret key material (`spend_key_x`, `spend_key_y`, PQC secret keys,
//!   intermediate blinding factors) is wrapped in [`zeroize::Zeroizing`] and
//!   wiped on drop.
//! - Randomness comes exclusively from [`rand_core::OsRng`] (CSPRNG).
//! - No panics on malformed input — all failures surface as [`TxBuilderError`].
//!
//! ## Relationship to other crates
//!
//! - **shekyl-fcmp**: FCMP++ membership proofs (`proof::prove()`) and the
//!   `ProveInput` and the circuit-width `WidePath` it carries.
//! - **shekyl-bulletproofs**: Bulletproofs+ range proofs (`Bulletproof::prove_plus()`)
//!   over Pedersen commitments.
//! - **shekyl-crypto-pq**: Hybrid signature construction (`SignatureScheme::sign()`).
//! - **shekyl-curve-primitives**: `Commitment` and scalar arithmetic.

#![deny(unsafe_code)]

// ---------------------------------------------------------------------------
// 64-bit-only gate — Chore #3, v3.1.0-alpha.5 (Tripwire C — direct fips204
// consumer).
//
// `shekyl-tx-builder` is the transaction-signing entry point and is a direct
// consumer of ML-DSA-65 (`fips204`) via `shekyl-crypto-pq::signature`. The
// ML-DSA-65 constant-time guarantees only hold on native 64-bit arithmetic;
// on 32-bit targets the compiler decomposes u64 ops into libgcc helpers
// (`__muldi3`, `__udivdi3`, `__ashldi3`) with no CT guarantee, opening the
// exact timing side channel exploited by KyberSlash (Bernstein et al., 2024)
// against fielded CT implementations. Because this crate sits on the hot
// transaction-signing path (every user signature flows through it), the
// tripwire is placed here independently of Tripwire A so a future refactor
// that narrows the dependency shape cannot silently drop the refusal.
//
// Matching gates: Tripwire A (shekyl-crypto-pq, primary) and Tripwire D
// (rust/xtask/matrix.toml, no 32-bit host). All three duplicate the
// refusal by design; none of them should be deleted on "never fires"
// grounds.
//
// See docs/CHANGELOG.md "Retired 32-bit build targets" and
// docs/audit_trail/ "Chore #3" before attempting to revert this gate.
// ---------------------------------------------------------------------------
#[cfg(not(target_pointer_width = "64"))]
compile_error!(
    "shekyl-tx-builder refuses to build on non-64-bit targets. This is \
     Tripwire C: direct fips204 (ML-DSA-65) consumer on the transaction \
     signing hot path. ML-DSA-65 constant-time guarantees are stated \
     against native 64-bit arithmetic; on 32-bit targets the compiler \
     emits libgcc helpers (__muldi3, __udivdi3, __ashldi3) with no CT \
     guarantee — the exact threat model exploited by KyberSlash (Bernstein \
     et al., 2024). Matching gates live in shekyl-crypto-pq (Tripwire A) \
     and the release matrix, rust/xtask (Tripwire D). \
     See docs/CHANGELOG.md entry 'Retired 32-bit build targets' before \
     attempting to revert this gate."
);

mod assemble;
mod backing;
mod error;
mod leaf_chunk;
pub mod outputs;
mod sign;
pub mod types;
mod validate;
pub mod wire;

#[cfg(test)]
mod tests;

#[cfg(feature = "seeded-rng")]
pub use assemble::open_spend_seeded;
pub use assemble::{open_spend, AuthSlots, OpenSpend, SpendLayout};
#[cfg(feature = "seeded-rng")]
pub use backing::prove_backing_membership_seeded;
pub use backing::{
    prepare_backing_membership, prove_backing, prove_backing_membership, BackingProofRequest,
    MembershipOnlyProof,
};
pub use error::{InternalSignFault, SignFault, TxBuilderError};
pub use leaf_chunk::chunk_holds_output;
pub use sign::{
    prepare_spend_proof, prove_spend, sign_pqc_auths, sign_transaction,
    sign_transaction_with_terms, tx_signable_for, SpendProofRequest,
};
#[cfg(feature = "seeded-rng")]
pub use sign::{sign_pqc_auths_seeded, sign_transaction_with_terms_seeded, ProofSeeds};
pub use types::{
    OutputInfo, PqcAuth, PqcScheme, SignedProofs, SpendInput, TreeContext, PQC_AUTH_VERSION,
    SPEND_SLOT_SCHEME,
};

/// Cleartext balance terms, re-exported so `sign_transaction_with_terms`
/// callers name them through this crate (the signing boundary) rather than
/// depending on `shekyl-ct-balance` directly.
pub use shekyl_ct_balance::{InputTerm, OutputTerm};
pub use wire::{
    encode_final_tx, phase1_payload_hashes, tx_prefix_hash_for_signing, tx_prefix_hash_from_parts,
    tx_prefix_hash_from_parts_with_extra, WireEncodeInput,
};

/// Maximum number of inputs per transaction: the consensus cap, computed in
/// `shekyl-wire` from the weight limit (CEN-I4, `ICD-R1`).
///
/// It counts the **whole `vin`**, and every retention-family transaction
/// carries one vin that is not a spend (the bond post's bond vin, the exit's
/// `Release` vin, the claim's emission vin). A `MAX_INPUTS`-spend bond post
/// is a `MAX_INPUTS + 1`-vin transaction the chain refuses. That headroom is
/// the archival builder's to reserve (each class's funding limit at its depth,
/// `shekyl_wire::transaction::weight::max_spends_beside`), and a transfer-shaped
/// spend, with no extra vin, is the only shape for which this bound and
/// admissibility coincide. The limit at a given tree depth can be lower:
/// [`shekyl_wire::transaction::weight::max_inputs_at`].
pub const MAX_INPUTS: usize = shekyl_wire::transaction::MAX_FCMP_INPUTS;

/// Maximum curve-tree depth a membership proof spans (consensus limit,
/// re-exported from `shekyl-fcmp` so engine-side consumers that depend on
/// tx-builder — not fcmp directly — have a single source for the proof-system
/// limits alongside [`MAX_INPUTS`]).
pub const MAX_TREE_DEPTH: u8 = shekyl_fcmp::MAX_TREE_DEPTH;

/// Maximum number of outputs per transaction.
///
/// # Canonical source of truth
///
/// This constant mirrors
/// [`shekyl_curve_generators::MAX_BULLETPROOF_COMMITMENTS`] — the value the
/// Bulletproofs+ CRS is generated against. The builder cannot
/// construct a transaction with more outputs than the BP+ CRS
/// supports, so this mirror is structural rather than a separate
/// policy choice. The single-direction `const_assert` below couples
/// this constant to the canonical bound; a future bump of
/// `MAX_BULLETPROOF_COMMITMENTS` will fire a build error here until
/// the builder-side mirror is intentionally re-decided.
///
/// The sibling mirror in `shekyl-scanner` (`shekyl_scanner::MAX_OUTPUTS`,
/// the scanner-side defense-in-depth gate per PR 4 §3.1 / F11-S)
/// carries its own assertion against the same canonical, so a
/// loosening fires CI in each mirror crate independently rather than
/// triangulating through any single crate.
pub const MAX_OUTPUTS: usize = 16;

// Single-direction enforcement against the canonical source of truth.
// `shekyl_curve_generators::MAX_BULLETPROOF_COMMITMENTS` is the
// Bulletproofs+ CRS size; the builder-side cap must agree by
// construction. See the `MAX_OUTPUTS` doc-comment above for the
// canonical-source-of-truth rationale.
const _: () = assert!(
    MAX_OUTPUTS == shekyl_curve_generators::MAX_BULLETPROOF_COMMITMENTS,
    "shekyl-tx-builder MAX_OUTPUTS must match shekyl_curve_generators::MAX_BULLETPROOF_COMMITMENTS (Bulletproofs+ CRS size)",
);
