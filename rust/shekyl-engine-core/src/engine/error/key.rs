// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Key (de)derivation and `KeyEngine` runtime error vocabulary.

// --- Key (de)derivation ----------------------------------------------------

/// Failures while (re)deriving wallet key material from a master seed,
/// or while loading / sealing the keys-file payload. Wraps
/// [`shekyl_crypto_pq::CryptoError`] (lands as `#[from]` alongside the
/// `open_full` / `change_password` lifecycle commit).
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// Re-derivation produced material whose public bytes do not match
    /// the keys-file's stored `account_public_address`. Indicates either
    /// disk corruption, a wallet-file format bug, or a mismatched
    /// derivation salt — never a normal-operation outcome.
    #[error("rederived public material does not match keys-file declaration")]
    PublicBytesMismatch,
    /// The spend public key derived from the seed is not a prime-order
    /// Edwards point (`SpendPublicKey::prime_order_point`). The key is
    /// `b·G` and the file does not store it, so this is a derivation bug,
    /// not a damaged file. Create and open refuse it before the key engine
    /// starts, which is what lets signing use the key's bytes as they are.
    #[error("the derived spend public key is not a prime-order point")]
    SpendKeyNotPrimeOrder,

    /// HKDF expand, scalar reduction, or ML-KEM seed expansion produced
    /// an invalid intermediate value. Almost certainly indicates a bug
    /// in `shekyl-crypto-pq`; the variant exists so a future audit can
    /// distinguish "unreachable in practice" failure paths from disk-
    /// corruption ones.
    #[error("crypto primitive failure during key derivation: {detail}")]
    Primitive {
        /// Human-readable description of which primitive failed
        /// (named at the call site, not synthesized).
        detail: &'static str,
    },
    /// A persona bundle's slot is not in the exit-key set the open
    /// derived, so the bundle has no exit destination to carry. The open
    /// names both sets in one function (`OpenSlots`), so this is a defect
    /// in that naming, never a property of the seed or the file.
    #[error("persona slot {slot} has a bundle and no exit keys")]
    BundleSlotWithoutExitKeys {
        /// The bundle's slot.
        slot: u32,
    },
}

// --- KeyEngine runtime ops -------------------------------------------------

/// The key owner has stopped, so it derived nothing: the wallet is closing,
/// or the owner fail-stopped and wiped its keys. Terminal for the session;
/// reopening the wallet is the remedy.
///
/// The whole error of a key-owner question that cannot fail otherwise (the
/// handles of a scan batch), as
/// [`LedgerStopped`](crate::engine::ledger_owner::LedgerStopped) is the
/// ledger owner's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the wallet's key owner has stopped")]
pub struct KeyOwnerStopped;

/// Failures during runtime
/// [`KeyEngine`](crate::engine::traits::key::KeyEngine) operations (signing,
/// hybrid decapsulation, ECDH, subaddress derivation). Distinct from
/// [`KeyError`], which scopes wallet-open / derivation failures.
///
/// Cross-trait coordination failures (e.g., concurrent key rotation
/// invalidating an in-progress signing attempt) do **not** appear
/// here per the §3.2 negative-space framing in
/// `docs/design/STAGE_1_PR_3_KEY_ENGINE.md` — they accumulate on a
/// future cross-trait error type when concrete triggers materialize.
///
/// # Variant accretion
///
/// Per §7.2 of `STAGE_1_PR_3_KEY_ENGINE.md`, variants land at
/// implementation time, not speculatively in the spec round. The variants below
/// were surfaced by M3a Commit 4b's `LocalKeys` impl; further
/// variants accrete as later trait surfaces (M3b–M3e, PR 5+) reveal
/// additional failure modes.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub(crate) enum KeyEngineError {
    /// The deterministic-handle re-decap path (`SignerSecrets::source_secrets_bundle`,
    /// Layer 2 of M3b D1 per `STAGE_1_PR_3_M3B_PREFLIGHT.md` §2)
    /// failed to recover `combined_ss` from the persisted
    /// [`shekyl_crypto_pq::kem::HybridCiphertext`] using the wallet's
    /// view material.
    ///
    /// The expected operational case for this variant is **none**: the
    /// re-decap path is invoked only on outputs the wallet has already
    /// scanned and persisted as its own, so the ciphertext, view
    /// secret, and ML-KEM decap key all came from the same wallet's
    /// own state. A failure here implies storage corruption (the
    /// `TransferDetails.source_ciphertext` no longer matches the bytes
    /// originally written), key-engine state corruption (the wallet's
    /// view material has drifted), or — in the worst case — a
    /// malicious local actor who tampered with the persisted ledger.
    /// The variant is **loud, not silent**: surfaces as a typed error
    /// so the caller can refuse to construct a `TxToSign` against the
    /// affected output rather than silently fall back to derivation
    /// from suspect intermediate state.
    ///
    /// Carries the inner [`shekyl_crypto_pq::CryptoError`] so the
    /// caller (and audit logs) can see whether the failure was a
    /// low-order Montgomery rejection
    /// ([`shekyl_crypto_pq::CryptoError::LowOrderPoint`]),
    /// an invalid decap-key length
    /// ([`shekyl_crypto_pq::CryptoError::InvalidKeyMaterial`]), a stored
    /// decap key that does not parse
    /// ([`shekyl_crypto_pq::CryptoError::MalformedDecapsKey`]), or
    /// an ML-KEM-768 decap rejection
    /// ([`shekyl_crypto_pq::CryptoError::DecapsulationFailed`]).
    /// All four indicate the same operational class (corrupted /
    /// tampered persisted state) but the inner detail names which
    /// step rejected the input.
    #[error("source ciphertext re-decapsulation failed: {0}")]
    SourceCiphertextDecapsulationFailed(#[from] shekyl_crypto_pq::CryptoError),

    /// The key actor task has stopped — clean shutdown, panic, or
    /// fail-stop (`on_panic` → `ControlFlow::Break`). Surfaced by
    /// [`KeyEngineHandle`](crate::engine::key_actor::KeyEngineHandle) when a
    /// `kameo` `ask` against the actor returns a transport failure
    /// (`SendError::ActorNotRunning` / `ActorStopped` / `Timeout`, and
    /// — though unreachable on the awaiting `ask` path —
    /// `MailboxFull`), as opposed to a `HandlerError` carrying a real
    /// crypto/engine failure.
    ///
    /// **Terminal and non-retryable.** The actor is fail-stop by
    /// construction (`STAGE_2_KEY_ENGINE_ACTOR.md` §4.5): a stopped key
    /// actor is unrecoverable in-session because its `AllKeysBlob` is
    /// already zeroized. The only recovery is a full wallet close +
    /// re-open (`open_full` re-derives the blob from the encrypted
    /// envelope). Callers must **propagate**, not retry: every
    /// subsequent `ask` on the same handle returns this same error, so
    /// a retry loop against a dead actor spins forever. This is the
    /// inverse of the live-actor bounded-mailbox backpressure case,
    /// where the `ask` future simply blocks the sender until capacity
    /// frees (recoverable, and never surfaces as this variant).
    ///
    /// Distinguishable from crypto faults by being its own variant
    /// (not folded into a `CryptoError` wrapper), so the refresh/RPC
    /// tier can branch on "session-ended" vs "operation-failed." Per
    /// `35-secure-memory.mdc`, the variant carries only a discriminant
    /// — no secret material in its `Debug`/`Display`.
    #[error(
        "key actor unavailable: the key actor task has stopped (terminal, non-retryable; recover via wallet close + re-open)"
    )]
    KeyActorUnavailable,

    /// The wallet's prover has stopped, so a send's proofs were not made:
    /// the wallet is closing, or the prover fail-stopped. Terminal, like
    /// [`Self::KeyActorUnavailable`]: reopening the wallet is the remedy.
    /// Its own variant, because it is another owner's stop.
    #[error(
        "prover unavailable: the wallet's prover has stopped (terminal, non-retryable; recover via wallet close + re-open)"
    )]
    ProverStopped,

    /// Dust-fold pre-prove variant selection failed (§3.8.2 F4/F8).
    #[error("insufficient funds for fee variant: shortfall {shortfall} atomic units")]
    InsufficientFunds { shortfall: u64 },

    /// A recipient `rid` the label cannot echo reached the sign pass; the
    /// build refuses these at the request, so this arm is defence in depth.
    #[error(transparent)]
    RidNotEncodable(#[from] crate::outbound_label::RidNotEncodable),

    /// Spendable input lacks a canonical key image at assembly time (C7 PF8).
    #[error("missing key image for spend input at output index {output_index}")]
    MissingKeyImage { output_index: u64 },

    /// The key owner was asked for a slot's exit keys and holds none for
    /// it. The exit keys are derived at open for the slots the bond watch
    /// covers, so this names a slot outside that window: the next open
    /// derives its keys.
    #[error("the key owner holds no exit keys for slot {slot}")]
    ExitKeysNotHeld { slot: u32 },

    /// The operation does not serve this key set. Recognising outputs
    /// serves a slot's exit keys only: the wallet's own outputs are found
    /// by the ledger's scan.
    #[error("this operation does not serve the wallet's own key set")]
    KeySetNotServed,

    /// Handle does not match `derive_output_handle(view_sk, tx_hash, index)` (PF2).
    #[error("output handle mismatch for spend input at output index {output_index}")]
    HandleMismatch { output_index: u64 },

    /// Non-crypto structural failure during signing (address decode, wire encode, …).
    #[error("key engine primitive failure: {detail}")]
    Primitive { detail: &'static str },

    /// The OS's random source failed while drawing the transaction key, so
    /// nothing was built (`shekyl_crypto_pq::TxKey::random`).
    #[error(transparent)]
    Randomness(#[from] shekyl_crypto_pq::tx_key::RandomnessUnavailable),
    /// The transaction builder refused or failed the signing pass; the
    /// fault keeps its variant by identity, bounded (no inner text: the
    /// signer logs that locally at debug).
    #[error("signing failed: {0}")]
    Sign(shekyl_tx_builder::SignFault),

    /// Proof generation failed inside the key actor (WI-RPC-3 inbound
    /// tx proofs / reserve proofs). Wraps [`shekyl_proofs::error::ProofError`]
    /// so the proofs workflow keeps the typed proof failure: its
    /// `From<KeyEngineError> for ProofsError` maps this variant to
    /// `ProofsError::Generate` — the proof-generation error class,
    /// which the RPC layer reports as a generation failure — instead
    /// of flattening it into the stringified key-engine class like
    /// every other actor failure. The generation inputs are the
    /// wallet's own persisted state, so — as with
    /// [`Self::SourceCiphertextDecapsulationFailed`] — the expected
    /// operational frequency is zero; the variant is loud, not silent.
    #[error("proof generation failure: {0}")]
    Proof(#[from] shekyl_proofs::error::ProofError),
}
