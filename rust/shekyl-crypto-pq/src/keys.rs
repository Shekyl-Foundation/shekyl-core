// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Typed wrappers around the wallet's secret-bearing key material.
//!
//! Per `.cursor/rules/118-type-placement.mdc`, secret-bearing 32-byte
//! values get type-system protection against accidental misuse. Each
//! wrapper:
//!
//! - Encapsulates the raw bytes (private field; no `Copy`).
//! - Implements `Zeroize + ZeroizeOnDrop` so wipe-on-drop is structural,
//!   not per-call-site discipline (see `.cursor/rules/35-secure-memory.mdc`).
//! - Exposes an `as_canonical_bytes()` accessor (`-> &[u8; N]`) —
//!   the single auditable boundary at which the typed value is converted
//!   into raw bytes for cryptographic input. Cryptographic functions in
//!   this crate take primitive byte shapes — `&[u8; N]` for fixed-size
//!   material (e.g. Ed25519 32-byte scalars) and `&[u8]` where the API
//!   is intentionally slice-based (e.g. [`crate::output::scan_output_recover`]
//!   accepts `ml_kem_dk: &[u8]` and `kem_ct_ml_kem: &[u8]`) — not the
//!   typed values themselves. The crate stays consumable by callers
//!   that have raw bytes (FFI, wallet envelope deserialization) without
//!   forcing them through the typed wrapper.
//!
//! Houses the `AllKeysBlob` secret- and public-key wrappers:
//!
//! - [`ViewSecret`] — view-secret scalar (gates view-only access).
//! - [`SpendSecret`] — spend-secret scalar (gates spend authority).
//! - [`MlKem768DecapKey`] — ML-KEM-768 decap (secret) key.
//! - [`SpendPublicKey`] — Ed25519 spend public key (account identity).
//! - [`ViewPublicKey`] — Ed25519 view public key (account identity).
//!
//! Secret wrappers (`ViewSecret`, `SpendSecret`, `MlKem768DecapKey`)
//! carry `Zeroize + ZeroizeOnDrop` and forbid `Copy`. Public-key
//! wrappers (`SpendPublicKey`, `ViewPublicKey`) carry `Copy + Eq + Hash`
//! for use as identity-bearing values in maps and sets keyed by account
//! identity (e.g. `HashMap<SpendPublicKey, _>`); they implement
//! `Zeroize` (so
//! the surrounding `AllKeysBlob`'s derived `ZeroizeOnDrop` calls
//! `.zeroize()` on them as part of the uniform field-wipe pattern raw
//! `[u8; 32]` fields had) but not `ZeroizeOnDrop` (which would conflict
//! with `Copy`).
//!
//! All five wrappers are `#[repr(transparent)]`: each has exactly its
//! inner array's layout.

use std::fmt;

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CryptoError;
use crate::kem::ML_KEM_768_DK_LEN;

/// The wallet's view-secret scalar, 32 canonical little-endian bytes.
///
/// This is the secret that gates view-only access to the wallet:
/// scanning the chain for owned outputs, decapsulating their hybrid
/// shared secrets, and deriving per-output spend material. Holding
/// `ViewSecret` is sufficient to detect outputs and read amounts;
/// spending also requires `SpendSecret` (forthcoming typed wrapper).
///
/// # Hygiene properties
///
/// - **No `Copy`.** Compiler-emitted copies would defeat
///   wipe-on-drop discipline; `Clone` is opt-in by callers.
/// - **`Zeroize + ZeroizeOnDrop`.** The inner bytes are wiped when
///   the wrapper drops. Holding a `ViewSecret` and dropping it
///   leaves no readable secret residue in the dropped allocation.
/// - **No `Debug`.** Default `Debug` would format the bytes; a
///   manual impl would still encode the secret. Callers needing
///   to inspect bytes for debugging must explicitly route through
///   `as_canonical_bytes()` and accept responsibility for what they
///   do with the result.
///
/// # Canonical-bytes contract
///
/// `as_canonical_bytes()` returns the 32-byte little-endian
/// scalar representation. Cryptographic functions
/// (e.g., [`crate::handle::derive_output_handle`]) take
/// `&[u8; 32]` and rely on this representation being stable across
/// every call site. Changing the encoding here invalidates every
/// previously-derived value keyed on `view_secret`. See
/// `.cursor/rules/118-type-placement.mdc` for the discipline.
///
/// # FFI layout invariant
///
/// `#[repr(transparent)]` guarantees `ViewSecret` has identical
/// memory layout to its inner `[u8; 32]`.
#[repr(transparent)]
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ViewSecret([u8; 32]);

impl ViewSecret {
    /// Construct from raw bytes.
    ///
    /// `pub(crate)` because the only legitimate construction sites are
    /// inside this crate (key derivation in `account.rs`, wallet-file
    /// open paths in `wallet_envelope.rs`). External callers receive
    /// `AllKeysBlob` references and read via `as_canonical_bytes`; they
    /// do not synthesize new `ViewSecret` values.
    pub(crate) fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the canonical 32-byte representation for cryptographic
    /// input. See type-level "Canonical-bytes contract" doc-comment.
    pub fn as_canonical_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The wallet's spend-secret scalar, 32 canonical little-endian bytes.
///
/// This is the secret that gates spend authority: producing the
/// per-output spend material `x · H_p(O)` (and therefore the key
/// image `I`), and signing transaction inputs at the FCMP++
/// witness-assembly layer. Holding `ViewSecret` alone is insufficient
/// to spend; `SpendSecret` is required.
///
/// # Hygiene properties
///
/// Mirrors [`ViewSecret`]:
///
/// - **No `Copy`.** Compiler-emitted copies would defeat
///   wipe-on-drop discipline; `Clone` is opt-in by callers.
/// - **`Zeroize + ZeroizeOnDrop`.** Inner bytes wipe at drop time.
/// - **No `Debug`.** Manual or derived `Debug` on a 32-byte secret
///   would format the bytes; callers needing to inspect bytes for
///   debugging must explicitly route through `as_canonical_bytes()`
///   and accept responsibility for what they do with the result.
///
/// # Canonical-bytes contract
///
/// `as_canonical_bytes()` returns the 32-byte little-endian scalar
/// representation. Cryptographic functions (e.g.
/// [`crate::output::compute_output_key_image`]) take `&[u8; 32]` and
/// rely on this representation being stable across every call site.
/// See `.cursor/rules/118-type-placement.mdc`.
///
/// # FFI layout invariant
///
/// `#[repr(transparent)]` guarantees `SpendSecret` has identical
/// memory layout to its inner `[u8; 32]`.
#[repr(transparent)]
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SpendSecret([u8; 32]);

impl SpendSecret {
    /// Construct from raw bytes.
    ///
    /// `pub(crate)` because the only legitimate construction sites
    /// are inside this crate (key derivation in `account.rs`,
    /// wallet-file open paths in `wallet_envelope.rs`).
    pub(crate) fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the canonical 32-byte representation for cryptographic
    /// input. See type-level "Canonical-bytes contract" doc-comment.
    pub fn as_canonical_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The wallet's ML-KEM-768 decapsulation (secret) key, 2400 bytes
/// in the FIPS 203 canonical encoding.
///
/// This is the post-quantum half of the wallet's hybrid view-side
/// secret material: `(view_sk, ml_kem_dk)` together gate ECDH+KEM
/// decapsulation of every output's hybrid shared secret. Holding
/// `ViewSecret` alone is insufficient for view-only access on the
/// PQC-augmented chain; `MlKem768DecapKey` is required.
///
/// # Hygiene properties
///
/// Mirrors [`ViewSecret`] / [`SpendSecret`]:
///
/// - **No `Copy`.** Compiler-emitted copies of a 2400-byte secret
///   would defeat wipe-on-drop discipline; `Clone` is opt-in by
///   callers.
/// - **`Zeroize + ZeroizeOnDrop`.** Inner bytes wipe at drop time.
/// - **No `Debug`.** Manual or derived `Debug` on a 2400-byte
///   secret would format the bytes; callers needing to inspect
///   bytes for debugging must explicitly route through
///   `as_canonical_bytes()` and accept responsibility for what
///   they do with the result.
///
/// # Canonical-bytes contract
///
/// `as_canonical_bytes()` returns the 2400-byte FIPS 203
/// decapsulation-key encoding. Cryptographic functions
/// (e.g. [`crate::output::scan_output_recover`]) take
/// `&[u8]` and rely on this representation being stable across
/// every call site. See `.cursor/rules/118-type-placement.mdc`
/// for the discipline.
///
/// # FFI layout invariant
///
/// `#[repr(transparent)]` guarantees `MlKem768DecapKey` has
/// identical memory layout to its inner `[u8; ML_KEM_768_DK_LEN]`.
#[repr(transparent)]
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MlKem768DecapKey([u8; ML_KEM_768_DK_LEN]);

impl MlKem768DecapKey {
    /// Construct a zero-filled decap-key wrapper.
    ///
    /// Used by `AllKeysBlob::zeroed()` to produce the all-zero
    /// default state at the start of every fill and on every error
    /// path (constant-time write pattern). The 2400 zero bytes are
    /// not a secret; this entry is deliberately separate from
    /// [`Self::from_zeroizing`] so that the only path carrying real
    /// secret-bearing bytes through the type system is the one
    /// holding the source already inside `Zeroize` discipline.
    pub(crate) fn zero() -> Self {
        Self([0u8; ML_KEM_768_DK_LEN])
    }

    /// Construct from a `Zeroizing`-wrapped byte buffer, taking
    /// ownership of the source.
    ///
    /// The argument's `Zeroizing<[u8; N]>` wrapper is consumed; the
    /// inner bytes are written into a fresh `MlKem768DecapKey`'s
    /// `ZeroizeOnDrop`-bearing buffer via `copy_from_slice`. The
    /// source `Zeroizing` is then dropped, which wipes its inner
    /// stack slot. Both the source and the destination remain
    /// inside `Zeroize` discipline through the hand-off; no
    /// untracked stack temporary of the 2400-byte secret is
    /// materialised at the construction site.
    ///
    /// This is the only legitimate construction path for a decap
    /// key produced by in-crate key derivation (e.g.
    /// [`crate::account::ml_kem_keypair_from_d_z`]) — the producer
    /// hands the typed wrapper directly to the consumer rather
    /// than handing back raw `Zeroizing<[u8; N]>` and asking every
    /// call site to repeat the wrapping decision. Per
    /// `.cursor/rules/35-secure-memory.mdc`'s hand-off section and the
    /// typed-wrapper discipline of
    /// `.cursor/rules/118-type-placement.mdc`.
    ///
    /// `pub(crate)` because the only legitimate construction sites
    /// are inside this crate (key derivation in `account.rs`,
    /// wallet-file open paths in `wallet_envelope.rs`).
    //
    // `clippy::needless_pass_by_value` is denied workspace-wide
    // because the lint is sound for ordinary value parameters.
    // For this constructor the by-value parameter is the security
    // property: consuming the `Zeroizing` wrapper guarantees its
    // `Drop` (which wipes the inner buffer) runs at the end of
    // `from_zeroizing`, not at some arbitrary later point in the
    // caller's lifetime. Taking `&Zeroizing<[u8; N]>` would let the
    // caller retain a still-readable copy of the secret after the
    // hand-off, which is exactly what this API is designed to
    // prevent. Per `.cursor/rules/35-secure-memory.mdc`'s hand-off
    // section (the by-value `from_zeroizing` constructor).
    #[allow(clippy::needless_pass_by_value)]
    pub(crate) fn from_zeroizing(z: Zeroizing<[u8; ML_KEM_768_DK_LEN]>) -> Self {
        let mut out = Self([0u8; ML_KEM_768_DK_LEN]);
        out.0.copy_from_slice(z.as_ref());
        out
    }

    /// Borrow the canonical 2400-byte FIPS 203 representation for
    /// cryptographic input. See type-level "Canonical-bytes
    /// contract" doc-comment.
    pub fn as_canonical_bytes(&self) -> &[u8; ML_KEM_768_DK_LEN] {
        &self.0
    }
}

/// The wallet's Ed25519 spend public key, 32-byte canonical
/// compressed encoding.
///
/// Half of the wallet's public account identity (paired with
/// [`ViewPublicKey`] in the classical address). Public material —
/// no wipe-on-drop discipline applies, but a [`Zeroize`] impl is
/// provided so the surrounding [`crate::account::AllKeysBlob`]
/// derives `ZeroizeOnDrop`, which calls `.zeroize()` on every field
/// (including this one) at drop time as part of its uniform field-wipe
/// pattern.
///
/// # Hygiene properties
///
/// - **`Copy`.** Public-key values flow through registries
///   (e.g. primary spend-key equality checks in `LocalKeys`)
///   and through cryptographic plumbing; `Copy` matches their
///   value-type role.
/// - **`Eq + Hash + Ord`.** Required by spend-public-key keyed maps
///   and any other identity-bearing key map.
/// - **Manual truncated `Debug`** prints the first two bytes only.
///   Default `Debug` on an account-bound identifier invites
///   correlation through log output and panic backtraces; the
///   truncated form gives 16 bits of differentiation (sufficient
///   to disambiguate during debugging) without exposing the full
///   identifier even in unsanitised log streams.
/// - **`Zeroize` (without `ZeroizeOnDrop`).** `ZeroizeOnDrop`
///   would imply `Drop`, which is incompatible with `Copy`;
///   the surrounding `AllKeysBlob` derives `ZeroizeOnDrop`,
///   which calls `.zeroize()` on this field at drop time as
///   part of its uniform field-wipe pattern.
///
/// # FFI layout invariant
///
/// `#[repr(transparent)]` guarantees identical memory layout to
/// the inner `[u8; 32]`.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Zeroize)]
pub struct SpendPublicKey([u8; 32]);

/// `point` is a prime-order Edwards point. The identity and a point that
/// is not torsion-free are [`CryptoError::InvalidKeyMaterial`].
///
/// One predicate: a spend key's bytes decompress into it
/// ([`SpendPublicKey::prime_order_point`]), and an already-decompressed
/// point — `Hp(O)`, a hash-to-point — is judged by it directly.
pub(crate) fn prime_order_edwards(point: EdwardsPoint) -> Result<EdwardsPoint, CryptoError> {
    if point == EdwardsPoint::default() || !point.is_torsion_free() {
        return Err(CryptoError::InvalidKeyMaterial);
    }
    Ok(point)
}

impl SpendPublicKey {
    /// Wrap canonical 32-byte spend-public-key encoding.
    ///
    /// **Boundary constructor.** Caller's responsibility to ensure
    /// the bytes are the canonical compressed Ed25519 encoding of a
    /// spend public key. The newtype does not re-validate the
    /// encoding — invalid bytes here produce a `SpendPublicKey` that
    /// fails downstream decompression, which is the correct failure
    /// surface.
    ///
    /// Public constructor (rather than `pub(crate)`) because the
    /// engine boundary lives outside this crate, mirroring the
    /// [`crate::key_image::KeyImage::from_canonical_bytes`] pattern.
    pub fn from_canonical_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the canonical 32-byte representation for cryptographic
    /// input plumbing and on-chain serialization.
    pub fn as_canonical_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The key as a prime-order Edwards point: the bytes decompress, and
    /// the point is neither the identity nor has a small-order component.
    /// [`CryptoError::InvalidKeyMaterial`] otherwise.
    ///
    /// A key that passes is canonically encoded, so its bytes are the
    /// point's own compression, because the check demands a torsion-free
    /// point and not merely one that is not of small order. Of the 19
    /// encodings with `y` at or above the field prime (`y = p + k`), 7 are
    /// not on the curve (k = 2, 7, 8, 11, 12, 13, 17), 2 decode to points
    /// of small order (k = 0, 1), and 10 decode to points of large mixed
    /// order (k = 3, 4, 5, 6, 9, 10, 14, 15, 16, 18), which only the
    /// torsion-free requirement refuses. The two with `x = 0` and the sign
    /// bit set decode to the identity and the point of order 2. Weakening
    /// the check to "not of small order" would admit the 10, and signing,
    /// which pays change to the key's bytes as they are, would pay to an
    /// encoding that is not the point's.
    pub fn prime_order_point(&self) -> Result<EdwardsPoint, CryptoError> {
        let point = CompressedEdwardsY(self.0)
            .decompress()
            .ok_or(CryptoError::InvalidKeyMaterial)?;
        prime_order_edwards(point)
    }
}

impl fmt::Debug for SpendPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SpendPublicKey({:02x}{:02x}..)", self.0[0], self.0[1])
    }
}

/// The wallet's Ed25519 view public key, 32-byte canonical
/// compressed encoding.
///
/// Half of the wallet's public account identity (paired with
/// [`SpendPublicKey`] in the classical address). Birationally maps
/// to the X25519 KEM public-key half via
/// [`crate::montgomery::ed25519_pk_to_x25519_pk`]. Public material;
/// see [`SpendPublicKey`]'s "Hygiene properties" — `ViewPublicKey`
/// follows the identical discipline (Copy + Eq + Hash + Ord +
/// truncated Debug + Zeroize without ZeroizeOnDrop).
///
/// # Distinct type from `SpendPublicKey`
///
/// Both wrappers are 32-byte compressed Ed25519 points; the type
/// system distinguishes them so misframings ("passed view_pk where
/// spend_pk was expected") become compile errors rather than
/// silent address-rederivation bugs.
///
/// # FFI layout invariant
///
/// `#[repr(transparent)]` gives it exactly the inner array's layout.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Zeroize)]
pub struct ViewPublicKey([u8; 32]);

impl ViewPublicKey {
    /// Wrap canonical 32-byte view-public-key encoding. Public
    /// constructor for the same reasons as
    /// [`SpendPublicKey::from_canonical_bytes`].
    pub fn from_canonical_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the canonical 32-byte representation.
    pub fn as_canonical_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for ViewPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ViewPublicKey({:02x}{:02x}..)", self.0[0], self.0[1])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
    use curve25519_dalek::edwards::CompressedEdwardsY;
    use curve25519_dalek::Scalar;

    /// 2^255 - 19, little-endian.
    const FIELD_PRIME_LE: [u8; 32] = {
        let mut p = [0xffu8; 32];
        p[0] = 0xed;
        p[31] = 0x7f;
        p
    };

    fn refused(bytes: [u8; 32]) -> bool {
        matches!(
            SpendPublicKey::from_canonical_bytes(bytes).prime_order_point(),
            Err(CryptoError::InvalidKeyMaterial)
        )
    }

    #[test]
    fn a_derived_spend_key_is_a_prime_order_point() {
        for k in [1u64, 2, 7, 0x5eed_5eed] {
            let point = ED25519_BASEPOINT_POINT * Scalar::from(k);
            let bytes = point.compress().to_bytes();
            let key = SpendPublicKey::from_canonical_bytes(bytes);
            let accepted = key.prime_order_point().map(|p| p.compress().to_bytes());
            assert!(matches!(accepted, Ok(b) if b == bytes), "k = {k}");
        }
    }

    #[test]
    fn the_zeroed_key_is_refused() {
        // y = 0 decodes to a point of order 4.
        assert!(refused([0u8; 32]));
    }

    #[test]
    fn the_identity_is_refused() {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(refused(identity));
    }

    #[test]
    fn bytes_that_are_not_a_point_are_refused() {
        // y = 2: (y^2 - 1) / (d y^2 + 1) is not a square mod p.
        let mut y2 = [0u8; 32];
        y2[0] = 2;
        assert!(CompressedEdwardsY(y2).decompress().is_none());
        assert!(refused(y2));
    }

    #[test]
    fn every_non_canonical_encoding_is_refused() {
        // y = p + k for k in 0..19: the only encodings at or above p.
        for k in 0u8..19 {
            let mut bytes = FIELD_PRIME_LE;
            bytes[0] += k;
            assert!(refused(bytes), "y = p + {k}");
        }
        // Ten of them decode to points of large mixed order: not of small
        // order, yet refused, because the check demands a torsion-free
        // point. A check weakened to "not small order" fails here.
        let mut mixed = 0;
        for k in [3u8, 4, 5, 6, 9, 10, 14, 15, 16, 18] {
            let mut bytes = FIELD_PRIME_LE;
            bytes[0] += k;
            let point = CompressedEdwardsY(bytes)
                .decompress()
                .expect("y = p + k decodes for these k");
            assert!(!point.is_small_order(), "y = p + {k} is not small order");
            assert!(!point.is_torsion_free(), "y = p + {k} has a torsion part");
            assert_ne!(
                point.compress().to_bytes(),
                bytes,
                "y = p + {k} recompresses"
            );
            assert!(refused(bytes), "y = p + {k}");
            mixed += 1;
        }
        assert_eq!(mixed, 10);
        // x = 0 with the sign bit: y = 1 (the identity) and y = p - 1.
        let mut plus_one = [0u8; 32];
        plus_one[0] = 1;
        plus_one[31] |= 0x80;
        let mut minus_one = FIELD_PRIME_LE;
        minus_one[0] -= 1;
        minus_one[31] |= 0x80;
        assert!(refused(plus_one));
        assert!(refused(minus_one));
    }

    #[test]
    fn round_trip_canonical_bytes() {
        let bytes = [0x42u8; 32];
        let secret = ViewSecret::from_bytes(bytes);
        assert_eq!(secret.as_canonical_bytes(), &bytes);
    }

    #[test]
    fn clone_produces_equal_canonical_bytes() {
        let secret = ViewSecret::from_bytes([0x37u8; 32]);
        let cloned = secret.clone();
        assert_eq!(secret.as_canonical_bytes(), cloned.as_canonical_bytes(),);
    }

    #[test]
    fn spend_secret_round_trip_canonical_bytes() {
        let bytes = [0x99u8; 32];
        let secret = SpendSecret::from_bytes(bytes);
        assert_eq!(secret.as_canonical_bytes(), &bytes);
    }

    #[test]
    fn ml_kem_768_decap_key_round_trip_canonical_bytes() {
        let bytes = [0x55u8; ML_KEM_768_DK_LEN];
        let dk = MlKem768DecapKey::from_zeroizing(Zeroizing::new(bytes));
        assert_eq!(dk.as_canonical_bytes(), &bytes);
    }

    #[test]
    fn ml_kem_768_decap_key_clone_produces_equal_canonical_bytes() {
        let dk = MlKem768DecapKey::from_zeroizing(Zeroizing::new([0xa3u8; ML_KEM_768_DK_LEN]));
        let cloned = dk.clone();
        assert_eq!(dk.as_canonical_bytes(), cloned.as_canonical_bytes());
    }

    #[test]
    fn spend_public_key_round_trip_and_eq_hash() {
        use std::collections::HashMap;
        let bytes = [0x01u8; 32];
        let pk_a = SpendPublicKey::from_canonical_bytes(bytes);
        let pk_b = SpendPublicKey::from_canonical_bytes(bytes);
        let pk_c = SpendPublicKey::from_canonical_bytes([0x02u8; 32]);
        assert_eq!(pk_a, pk_b);
        assert_ne!(pk_a, pk_c);
        let mut map = HashMap::new();
        map.insert(pk_a, "primary");
        assert_eq!(map.get(&pk_b), Some(&"primary"));
    }

    #[test]
    fn spend_public_key_debug_is_truncated() {
        let pk = SpendPublicKey::from_canonical_bytes([0u8; 32]);
        assert_eq!(format!("{pk:?}"), "SpendPublicKey(0000..)");
    }

    #[test]
    fn view_public_key_round_trip_and_truncated_debug() {
        let bytes = [0xfeu8; 32];
        let pk = ViewPublicKey::from_canonical_bytes(bytes);
        assert_eq!(pk.as_canonical_bytes(), &bytes);
        assert_eq!(format!("{pk:?}"), "ViewPublicKey(fefe..)");
    }

    #[test]
    fn distinct_types_for_spend_and_view_public_keys() {
        // Compile-time type discipline: `SpendPublicKey` and
        // `ViewPublicKey` must NOT be coercible. This test simply
        // documents the invariant; if the types were merged, a
        // compile error here would surface the regression.
        fn _take_spend(_: SpendPublicKey) {}
        fn _take_view(_: ViewPublicKey) {}
        let s = SpendPublicKey::from_canonical_bytes([0u8; 32]);
        let v = ViewPublicKey::from_canonical_bytes([0u8; 32]);
        _take_spend(s);
        _take_view(v);
        // _take_spend(v); // would not compile; intentionally commented.
    }
}
