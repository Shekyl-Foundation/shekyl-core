// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Hybrid Ed25519 + FN-DSA-1024 signatures — scheme byte 3.
//!
//! The same nested combiner as [`crate::signature`] (SA-R-1, the private
//! `hybrid_combiner` module) with FN-DSA-1024 as the post-quantum half:
//!
//! ```text
//! preimage  = cSHAKE256-64(customization = domain, input = 0x03 ‖ message)
//! σ_pq      = FN-DSA-1024.Sign(preimage, ctx = "", raw message)   // PQ-inner
//! σ_ed      = Ed25519.Sign(preimage ‖ σ_pq)                       // classical-outer
//! ```
//!
//! # What it is for, and what it is not for
//!
//! The serve receipt and the witness's carrier signature
//! (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §6, §7.3). Both are signatures whose
//! value expires within an epoch. Persona identity, transaction
//! authorization and everything else long-lived stay on Ed25519 + ML-DSA-65
//! and FIPS 204. That isolation is the reason this is a second scheme
//! rather than a replacement.
//!
//! # Pre-standard
//!
//! FN-DSA (Falcon) has no final standard: FIPS 206 is not published. The
//! `fn-dsa` crate says of itself that keys and signatures it produces may
//! stop verifying under later versions and that only 1.0 will be stable.
//! Every byte this module emits is therefore a property of the pinned crate
//! version. The vectors in `docs/test_vectors/FN_DSA_HYBRID_V1_KAT.json`
//! pin that; `docs/design/FN_DSA_HYBRID.md` is the dependency record; a
//! genesis build on a pre-1.0 lock is refused in CI.
//!
//! # Distinct types
//!
//! [`FnDsaHybridPublicKey`], [`FnDsaHybridSecretKey`] and
//! [`FnDsaHybridSignature`] share no type with the ML-DSA scheme's
//! `Hybrid*`. An API that takes a receipt key cannot be handed an identity
//! key; a receipt signature cannot be offered where a transaction
//! authorization is expected. The parsers enforce the same thing on bytes:
//! each accepts its own scheme byte and no other.
//!
//! Sizes are fixed and derived from the crate's own constants
//! ([`FN_DSA_1024_PUBLIC_KEY_LENGTH`] and its siblings); none is written
//! here as a number.
//!
//! # Randomness
//!
//! - **Key generation** is deterministic from two 32-byte seeds
//!   ([`HybridEd25519FnDsa::keypair_from_seeds`]): the Ed25519 half is the
//!   RFC 8032 seed, the FN-DSA half seeds a ChaCha20 stream the generator
//!   draws from — the pattern [`crate::derivation::keygen_from_seed`] uses
//!   for ML-DSA. The generator draws 32 bytes once and is deterministic
//!   after that. [`HybridEd25519FnDsa::generate_keypair`] draws both seeds
//!   from the OS and **fails** if it cannot (key material is fail-loud,
//!   [`crate::rng`]).
//! - **Signing** takes OS randomness through the crate-private `rng::HedgedOsRng`.
//!   FN-DSA's signer hedges internally — the drawn seed is replaced by
//!   `SHAKE256(H(signing key) ‖ μ ‖ seed)` before use — so the adapter's
//!   zero-on-failure fallback yields a deterministic signature, never a
//!   panic and never a reused nonce across messages.
//!
//! # Floating point
//!
//! Key generation and verification are integer-only in the crate. Signing
//! uses hardware `f64` on x86_64 and aarch64, which both mandate strict
//! IEEE-754. The vectors pin all three operations on both architectures: if
//! a signing vector ever differs between them, that is a determinism defect
//! to report, not a test to loosen (a deterministic signer that is not
//! bit-reproducible can emit two signatures over one hashed point).
//!
//! # Memory
//!
//! A decoded FN-DSA-1024 signing key is a ~114 kB context (the secret
//! basis in FFT form plus working buffers) and the key generator carries
//! ~48 kB of scratch. Both are locals of the private `fn_dsa_sign` and
//! `fn_dsa_keygen`, wiped by the crate when they drop. The crate's
//! `small_context` feature would shrink the first to ~82 kB for ~25% more
//! signing time; it is not enabled and has not been measured here.
//!
//! These are **stack** objects, and the crate hands the signing key back by
//! value, so a caller's stack depth matters: signing needs up to 256 KiB in
//! an optimized build and up to 640 KiB in an unoptimized one (verification
//! needs 64 KiB and 128 KiB). `the_scheme_runs_on_a_small_stack` holds
//! those, with its measurements. A caller that signs from deep inside a
//! task should sign from a shallower frame, or hold a decoded key across
//! signatures rather than decoding per signature — the choice belongs to
//! the first consumer, the serve path's signing capability.
//!
//! [`FnDsaHybridSigner`] is that held key. It decodes once, into a heap
//! slot, and signs through the same private call `fn_dsa_sign` makes after
//! its own decode. The context and its working buffers leave the signing
//! stack, and the decode is paid once per key.
//! Its measurements are on `a_held_key_signs_on_a_small_stack`.

use crate::hybrid_combiner::{self, decode_canonical, encode_canonical, CANONICAL_OVERHEAD};
use crate::rng::{key_material32, HedgedOsRng};
use crate::seeded_rng::SeededRng;
use crate::signature::{
    SignatureScheme, HYBRID_KEY_VERSION, HYBRID_SCHEME_ID_ED25519_FN_DSA_1024, HYBRID_SIG_VERSION,
};
use crate::CryptoError;
use ed25519_dalek::{
    SigningKey as Ed25519SigningKey, VerifyingKey as Ed25519VerifyingKey,
    PUBLIC_KEY_LENGTH as ED25519_PUBLIC_KEY_LENGTH, SECRET_KEY_LENGTH as ED25519_SECRET_KEY_LENGTH,
    SIGNATURE_LENGTH as ED25519_SIGNATURE_LENGTH,
};
use fn_dsa::{
    sign_key_size, signature_size, vrfy_key_size, KeyPairGenerator as _, KeyPairGenerator1024,
    SigningKey as _, SigningKey1024, VerifyingKey as _, VerifyingKey1024, DOMAIN_NONE,
    FN_DSA_LOGN_1024, HASH_ID_RAW,
};
use rand::{CryptoRng, RngCore};
use shekyl_heap_secret::HeapSecret;
use shekyl_types::archival::{ReceiptSignPk, RECEIPT_SIGN_PK_LEN};

/// FN-DSA-1024 verifying-key length, from the crate.
pub const FN_DSA_1024_PUBLIC_KEY_LENGTH: usize = vrfy_key_size(FN_DSA_LOGN_1024);
/// FN-DSA-1024 signing-key length, from the crate.
pub const FN_DSA_1024_SECRET_KEY_LENGTH: usize = sign_key_size(FN_DSA_LOGN_1024);
/// FN-DSA-1024 signature length, from the crate. Fixed: the compressed
/// signature is padded to it.
pub const FN_DSA_1024_SIGNATURE_LENGTH: usize = signature_size(FN_DSA_LOGN_1024);

/// A canonical Ed25519 + FN-DSA-1024 public key.
///
/// Constructed only by [`Self::from_canonical_bytes`] and by key
/// generation, both of which establish that the two halves decode: a value
/// of this type is a key both verifiers will accept as a key.
#[derive(Clone, PartialEq, Eq)]
pub struct FnDsaHybridPublicKey {
    ed25519: [u8; ED25519_PUBLIC_KEY_LENGTH],
    fn_dsa: [u8; FN_DSA_1024_PUBLIC_KEY_LENGTH],
}

impl std::fmt::Debug for FnDsaHybridPublicKey {
    /// No key bytes: a receipt key is public, and it is still not something
    /// a log line should carry in full.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FnDsaHybridPublicKey(..)")
    }
}

impl FnDsaHybridPublicKey {
    /// Canonical wire length: the four-byte header and two length-prefixed
    /// halves.
    pub const CANONICAL_LEN: usize =
        CANONICAL_OVERHEAD + ED25519_PUBLIC_KEY_LENGTH + FN_DSA_1024_PUBLIC_KEY_LENGTH;

    /// The canonical encoding: version 1, scheme byte 3.
    #[must_use]
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        encode_canonical(
            HYBRID_KEY_VERSION,
            HYBRID_SCHEME_ID_ED25519_FN_DSA_1024,
            &self.ed25519,
            &self.fn_dsa,
        )
    }

    /// The canonical encoding as the chain's word for a receipt key
    /// ([`ReceiptSignPk`]): what a JoinMarket commits and a bond record
    /// keeps. Total — the two lengths are one, held at compile time below.
    #[must_use]
    pub fn to_receipt_sign_pk(&self) -> ReceiptSignPk {
        let mut bytes = [0u8; RECEIPT_SIGN_PK_LEN];
        bytes.copy_from_slice(&self.to_canonical_bytes());
        ReceiptSignPk::from_bytes(bytes)
    }

    /// Parse a chain-carried receipt key: [`Self::from_canonical_bytes`]
    /// over its bytes. This is admission's "parses" (CEN-J28).
    ///
    /// # Errors
    ///
    /// [`Self::from_canonical_bytes`]'s.
    pub fn from_receipt_sign_pk(key: &ReceiptSignPk) -> Result<Self, CryptoError> {
        Self::from_canonical_bytes(key.as_bytes())
    }

    /// Parse the canonical encoding.
    ///
    /// # Errors
    ///
    /// Any version but 1, any scheme byte but 3, a non-zero reserved field,
    /// either length off, a trailing byte, an Ed25519 half that is not a
    /// curve point, or an FN-DSA half the crate does not decode — which
    /// includes every non-canonical encoding of a valid key, since the
    /// crate accepts exactly one encoding per key.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (ed25519, fn_dsa) = decode_canonical(
            bytes,
            HYBRID_KEY_VERSION,
            HYBRID_SCHEME_ID_ED25519_FN_DSA_1024,
            ED25519_PUBLIC_KEY_LENGTH,
            FN_DSA_1024_PUBLIC_KEY_LENGTH,
            "invalid canonical FN-DSA hybrid public key",
        )?;
        let ed25519: [u8; ED25519_PUBLIC_KEY_LENGTH] = ed25519
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyMaterial)?;
        let fn_dsa: [u8; FN_DSA_1024_PUBLIC_KEY_LENGTH] = fn_dsa
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyMaterial)?;
        Ed25519VerifyingKey::from_bytes(&ed25519).map_err(|_| CryptoError::InvalidKeyMaterial)?;
        VerifyingKey1024::decode(&fn_dsa).ok_or(CryptoError::InvalidKeyMaterial)?;
        Ok(Self { ed25519, fn_dsa })
    }
}

// `shekyl-types` restates the canonical length for the crates that carry
// the key and depend on no cryptography; the two are one number or this
// crate does not build.
const _: () = assert!(FnDsaHybridPublicKey::CANONICAL_LEN == RECEIPT_SIGN_PK_LEN);

/// An Ed25519 + FN-DSA-1024 secret key. Wiped on drop; never serialized.
///
/// There is no canonical encoding for it and no `Clone`: the receipt key is
/// re-derived from the wallet seed, and the witness key lives in memory, in
/// the block producer's ring, until that block's bundle is filed. Neither
/// is written anywhere.
///
/// Both halves live on the heap, each at the one address it was written
/// to, and are wiped there on drop. The bytes are borrowed, not
/// dereferenced: the array is `Copy`, and a deref would let a caller
/// rebuild the stack copy a move used to leave behind. Moving this type
/// moves two pointers.
pub struct FnDsaHybridSecretKey {
    ed25519: HeapSecret<ED25519_SECRET_KEY_LENGTH>,
    fn_dsa: HeapSecret<FN_DSA_1024_SECRET_KEY_LENGTH>,
}

impl std::fmt::Debug for FnDsaHybridSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FnDsaHybridSecretKey([REDACTED])")
    }
}

/// An Ed25519 + FN-DSA-1024 secret key, lent: each half borrowed at its
/// width. Signing takes this form ([`HybridEd25519FnDsa::sign_lent`]), so
/// the owned heap key ([`FnDsaHybridSecretKey::lend`]) and the arena-held
/// key ([`FnDsaHybridSecretKeyInArena::lend`]) sign through one path, and
/// no owned key is ever built from a slot to sign.
#[derive(Clone, Copy)]
pub struct FnDsaHybridSecretKeyRef<'a> {
    ed25519: &'a [u8; ED25519_SECRET_KEY_LENGTH],
    fn_dsa: &'a [u8; FN_DSA_1024_SECRET_KEY_LENGTH],
}

impl std::fmt::Debug for FnDsaHybridSecretKeyRef<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FnDsaHybridSecretKeyRef([REDACTED])")
    }
}

impl FnDsaHybridSecretKey {
    /// The key, lent to sign.
    #[must_use]
    pub fn lend(&self) -> FnDsaHybridSecretKeyRef<'_> {
        FnDsaHybridSecretKeyRef {
            ed25519: self.ed25519.as_array(),
            fn_dsa: self.fn_dsa.as_array(),
        }
    }
}

/// An Ed25519 + FN-DSA-1024 secret key held in two slots of the locked
/// arena (`SECRET_STORAGE.md`): the staking service's form of
/// [`FnDsaHybridSecretKey`], for the serving half's receipt key. Built only
/// by [`HybridEd25519FnDsa::keypair_from_seeds_in`], from a reservation
/// ([`Self::NEED`]), and lent to sign ([`Self::lend`]). Step 4 moves the
/// other holders of [`FnDsaHybridSecretKey`] onto this form and deletes the
/// heap form.
pub struct FnDsaHybridSecretKeyInArena {
    ed25519: shekyl_locked_pages::HeapSecret<ED25519_SECRET_KEY_LENGTH>,
    fn_dsa: shekyl_locked_pages::HeapSecret<FN_DSA_1024_SECRET_KEY_LENGTH>,
}

impl FnDsaHybridSecretKeyInArena {
    /// The slots one key draws: each half.
    pub const NEED: shekyl_locked_pages::Need =
        shekyl_locked_pages::Need::new("FnDsaHybridSecretKeyInArena")
            .bytes::<ED25519_SECRET_KEY_LENGTH>(1)
            .bytes::<FN_DSA_1024_SECRET_KEY_LENGTH>(1);

    /// The key, lent to sign.
    #[must_use]
    pub fn lend(&self) -> FnDsaHybridSecretKeyRef<'_> {
        FnDsaHybridSecretKeyRef {
            ed25519: self.ed25519.as_array(),
            fn_dsa: self.fn_dsa.as_array(),
        }
    }
}

impl std::fmt::Debug for FnDsaHybridSecretKeyInArena {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FnDsaHybridSecretKeyInArena([REDACTED])")
    }
}

// A marker: each half is an arena slot's handle, which wipes its slot when
// it drops.
impl zeroize::ZeroizeOnDrop for FnDsaHybridSecretKeyInArena {}

// A marker, and it wipes nothing: each half is a `HeapSecret`, which wipes
// itself in its heap slot when it drops. This impl states that to the type
// system, so a holder of the key (the block producer's witness ring) can
// require `ZeroizeOnDrop` of what it holds and have the bound checked.
const _: () = {
    fn wipes_itself_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    let _ = wipes_itself_on_drop::<HeapSecret<ED25519_SECRET_KEY_LENGTH>>;
    let _ = wipes_itself_on_drop::<HeapSecret<FN_DSA_1024_SECRET_KEY_LENGTH>>;
};
impl zeroize::ZeroizeOnDrop for FnDsaHybridSecretKey {}

// Test-support surface, behind `test-utils`.
#[cfg(any(test, feature = "test-utils"))]
impl FnDsaHybridSecretKey {
    /// Make the FN-DSA half undecodable, in place: its header byte, which
    /// names the degree, is moved off 1024. For tests of what a holder of
    /// this key does when the key does not decode. No key byte is read out.
    pub fn corrupt_fn_dsa_half_for_tests(&mut self) {
        let header = &mut self.fn_dsa.as_array_mut()[0];
        *header = header.wrapping_sub(1);
    }
}

/// A canonical Ed25519 + FN-DSA-1024 signature.
#[derive(Clone, PartialEq, Eq)]
pub struct FnDsaHybridSignature {
    ed25519: [u8; ED25519_SIGNATURE_LENGTH],
    fn_dsa: [u8; FN_DSA_1024_SIGNATURE_LENGTH],
}

impl std::fmt::Debug for FnDsaHybridSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FnDsaHybridSignature(..)")
    }
}

impl FnDsaHybridSignature {
    /// Canonical wire length: the four-byte header and two length-prefixed
    /// halves.
    pub const CANONICAL_LEN: usize =
        CANONICAL_OVERHEAD + ED25519_SIGNATURE_LENGTH + FN_DSA_1024_SIGNATURE_LENGTH;

    /// The canonical encoding: version 2 (the nested combiner), scheme
    /// byte 3.
    #[must_use]
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        encode_canonical(
            HYBRID_SIG_VERSION,
            HYBRID_SCHEME_ID_ED25519_FN_DSA_1024,
            &self.ed25519,
            &self.fn_dsa,
        )
    }

    /// Parse the canonical encoding.
    ///
    /// This establishes the frame: version 2, scheme byte 3, both lengths,
    /// nothing trailing. Whether the FN-DSA half is the one canonical
    /// encoding of a signature is settled by the crate when the signature
    /// is verified, where a non-canonical encoding fails like a wrong one.
    ///
    /// # Errors
    ///
    /// Any version but 2 (a version-1 parallel signature included), any
    /// scheme byte but 3, a non-zero reserved field, either length off, or
    /// a trailing byte.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (ed25519, fn_dsa) = decode_canonical(
            bytes,
            HYBRID_SIG_VERSION,
            HYBRID_SCHEME_ID_ED25519_FN_DSA_1024,
            ED25519_SIGNATURE_LENGTH,
            FN_DSA_1024_SIGNATURE_LENGTH,
            "invalid canonical FN-DSA hybrid signature",
        )?;
        let malformed =
            || CryptoError::SerializationError("invalid canonical FN-DSA hybrid signature".into());
        Ok(Self {
            ed25519: ed25519.try_into().map_err(|_| malformed())?,
            fn_dsa: fn_dsa.try_into().map_err(|_| malformed())?,
        })
    }
}

/// The Ed25519 + FN-DSA-1024 scheme.
pub struct HybridEd25519FnDsa;

impl HybridEd25519FnDsa {
    /// The key pair two seeds determine.
    ///
    /// `ed25519_seed` is the RFC 8032 seed. `fn_dsa_seed` seeds a ChaCha20
    /// stream from which FN-DSA key generation draws; the same seeds give
    /// the same key pair on every supported architecture (pinned by
    /// vector). The caller owns both seeds and their wiping.
    ///
    /// # Errors
    ///
    /// Only if the generated FN-DSA key does not decode, which would be a
    /// defect in the pinned crate rather than a property of any seed.
    pub fn keypair_from_seeds(
        ed25519_seed: &[u8; 32],
        fn_dsa_seed: &[u8; 32],
    ) -> Result<(FnDsaHybridPublicKey, FnDsaHybridSecretKey), CryptoError> {
        let mut secret = FnDsaHybridSecretKey {
            ed25519: HeapSecret::zeroed(),
            fn_dsa: HeapSecret::zeroed(),
        };
        let public = keypair_into(
            ed25519_seed,
            fn_dsa_seed,
            secret.ed25519.as_array_mut(),
            secret.fn_dsa.as_array_mut(),
        )?;
        Ok((public, secret))
    }

    /// The key pair two seeds determine, as [`Self::keypair_from_seeds`],
    /// with the secret halves written into two slots drawn from
    /// `reservation`: the staking service's receipt key. The same
    /// derivation writes both forms.
    ///
    /// # Errors
    ///
    /// As [`Self::keypair_from_seeds`].
    pub fn keypair_from_seeds_in(
        reservation: &mut shekyl_locked_pages::Reservation,
        ed25519_seed: &[u8; 32],
        fn_dsa_seed: &[u8; 32],
    ) -> Result<(FnDsaHybridPublicKey, FnDsaHybridSecretKeyInArena), CryptoError> {
        let mut secret = FnDsaHybridSecretKeyInArena {
            ed25519: shekyl_locked_pages::HeapSecret::zeroed_in(reservation),
            fn_dsa: shekyl_locked_pages::HeapSecret::zeroed_in(reservation),
        };
        let public = keypair_into(
            ed25519_seed,
            fn_dsa_seed,
            secret.ed25519.as_array_mut(),
            secret.fn_dsa.as_array_mut(),
        )?;
        Ok((public, secret))
    }

    /// A fresh key pair from OS randomness — for a key that is never
    /// re-derived, such as the witness's per-block key.
    ///
    /// # Errors
    ///
    /// If the OS RNG fails. Key material has no safe fallback.
    pub fn generate_keypair() -> Result<(FnDsaHybridPublicKey, FnDsaHybridSecretKey), CryptoError> {
        let entropy = |e: rand::Error| CryptoError::KeyGenerationFailed(format!("OS RNG: {e}"));
        let ed25519_seed = key_material32().map_err(entropy)?;
        let fn_dsa_seed = key_material32().map_err(entropy)?;
        Self::keypair_from_seeds(&ed25519_seed, &fn_dsa_seed)
    }

    /// The nested sign with this scheme's post-quantum half. The free
    /// parameter is where FN-DSA's signer draws its seed. The body is
    /// [`nest_fn_dsa_signature`], which the held signer signs through too.
    fn sign_with_rng(
        secret_key: FnDsaHybridSecretKeyRef<'_>,
        domain: &[u8],
        message: &[u8],
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<FnDsaHybridSignature, CryptoError> {
        nest_fn_dsa_signature(secret_key.ed25519, domain, message, |inner| {
            fn_dsa_sign(secret_key.fn_dsa, rng, inner)
        })
    }

    /// Sign `message` under scheme-level `domain` with a lent key: the one
    /// signing path both the owned key ([`SignatureScheme::sign`]) and the
    /// arena-held key take.
    ///
    /// # Errors
    ///
    /// As [`SignatureScheme::sign`].
    pub fn sign_lent(
        &self,
        secret_key: FnDsaHybridSecretKeyRef<'_>,
        domain: &[u8],
        message: &[u8],
    ) -> Result<FnDsaHybridSignature, CryptoError> {
        Self::sign_with_rng(secret_key, domain, message, &mut HedgedOsRng)
    }
}

/// The key pair two seeds determine, written into the caller's storage: the
/// one derivation both forms of the secret key come from. Returns the
/// public key.
///
/// `Ed25519SigningKey::from_bytes` builds the expanded Ed25519 key by value
/// on this stack; ed25519-dalek wipes it when it drops. The FN-DSA secret
/// is generated straight into `fn_dsa_out`.
fn keypair_into(
    ed25519_seed: &[u8; 32],
    fn_dsa_seed: &[u8; 32],
    ed25519_out: &mut [u8; ED25519_SECRET_KEY_LENGTH],
    fn_dsa_out: &mut [u8; FN_DSA_1024_SECRET_KEY_LENGTH],
) -> Result<FnDsaHybridPublicKey, CryptoError> {
    let ed25519_signing = Ed25519SigningKey::from_bytes(ed25519_seed);
    let fn_dsa_public = fn_dsa_keygen(fn_dsa_seed, fn_dsa_out);
    VerifyingKey1024::decode(&fn_dsa_public).ok_or_else(|| {
        CryptoError::KeyGenerationFailed("FN-DSA-1024 keygen produced an undecodable key".into())
    })?;
    // The RFC 8032 secret key is the seed. Copied from the caller's borrow
    // straight into the storage, so it is never a by-value array here.
    ed25519_out.copy_from_slice(ed25519_seed);
    Ok(FnDsaHybridPublicKey {
        ed25519: ed25519_signing.verifying_key().to_bytes(),
        fn_dsa: fn_dsa_public,
    })
}

// Deterministic signing, behind `seeded-rng` like its ML-DSA counterpart.
#[cfg(any(test, feature = "seeded-rng"))]
impl HybridEd25519FnDsa {
    /// Deterministic nested sign for vectors and benches: FN-DSA's signer
    /// draws from a ChaCha20 stream over `rng_seed` instead of the OS.
    pub fn sign_with_rng_seed(
        &self,
        secret_key: &FnDsaHybridSecretKey,
        domain: &[u8],
        message: &[u8],
        rng_seed: &[u8; 32],
    ) -> Result<FnDsaHybridSignature, CryptoError> {
        let mut rng = SeededRng::from_seed(rng_seed);
        Self::sign_with_rng(secret_key.lend(), domain, message, &mut rng)
    }
}

impl SignatureScheme for HybridEd25519FnDsa {
    type PublicKey = FnDsaHybridPublicKey;
    type SecretKey = FnDsaHybridSecretKey;
    type Signature = FnDsaHybridSignature;

    fn sign(
        &self,
        secret_key: &FnDsaHybridSecretKey,
        domain: &[u8],
        message: &[u8],
    ) -> Result<FnDsaHybridSignature, CryptoError> {
        self.sign_lent(secret_key.lend(), domain, message)
    }

    fn verify(
        &self,
        public_key: &FnDsaHybridPublicKey,
        domain: &[u8],
        message: &[u8],
        signature: &FnDsaHybridSignature,
    ) -> Result<(), CryptoError> {
        hybrid_combiner::verify_nested(
            HYBRID_SCHEME_ID_ED25519_FN_DSA_1024,
            &hybrid_combiner::NestedSignature {
                ed25519_public: &public_key.ed25519,
                ed25519_signature: &signature.ed25519,
                sigma_pq: &signature.fn_dsa,
            },
            domain,
            message,
            || VerifyingKey1024::decode(&public_key.fn_dsa).ok_or(CryptoError::InvalidKeyMaterial),
            // Empty FN-DSA context, raw message: the 64-byte preimage is
            // already domain-separated and scheme-bound, as the ML-DSA half
            // signs it with an empty ML-DSA context (SA-R-3). `sigma_pq` is
            // the half the classical signature wraps. Pinned by vector.
            |fn_dsa_public, inner, sigma_pq| {
                fn_dsa_public.verify(sigma_pq, &DOMAIN_NONE, &HASH_ID_RAW, inner)
            },
        )
    }
}

mod signer;
pub use signer::FnDsaHybridSigner;

/// FN-DSA-1024 key generation from `seed`, the secret written into
/// `secret`, the caller's storage.
///
/// Returns the encoded public key. The generator's scratch is a local of
/// this function and is wiped by the crate when it drops.
///
/// `#[inline(never)]` keeps that scratch in this frame. Inlining it stacks
/// the scratch on the caller, and `the_scheme_runs_on_a_small_stack` fails
/// when that happens.
#[inline(never)]
fn fn_dsa_keygen(
    seed: &[u8; 32],
    secret: &mut [u8; FN_DSA_1024_SECRET_KEY_LENGTH],
) -> [u8; FN_DSA_1024_PUBLIC_KEY_LENGTH] {
    // The stream every seeded key in this crate is generated from. The
    // cipher is on the heap and is wiped there when this function returns.
    let mut rng = SeededRng::from_seed(seed);
    let mut generator = KeyPairGenerator1024::default();
    // Written at its final address: the secret key is never an array on
    // this stack.
    let mut public = [0u8; FN_DSA_1024_PUBLIC_KEY_LENGTH];
    generator.keygen(FN_DSA_LOGN_1024, &mut rng, secret, &mut public);
    public
}

/// The nested sign both scheme-3 signers share: the per-call path and the
/// held key. `sign_fn_dsa` produces the FN-DSA half over the 64-byte
/// preimage; the classical half wraps it.
fn nest_fn_dsa_signature(
    ed25519_seed: &[u8; ED25519_SECRET_KEY_LENGTH],
    domain: &[u8],
    message: &[u8],
    sign_fn_dsa: impl FnOnce(&[u8; 64]) -> Result<[u8; FN_DSA_1024_SIGNATURE_LENGTH], CryptoError>,
) -> Result<FnDsaHybridSignature, CryptoError> {
    let (ed25519, fn_dsa) = hybrid_combiner::sign_nested(
        HYBRID_SCHEME_ID_ED25519_FN_DSA_1024,
        ed25519_seed,
        domain,
        message,
        sign_fn_dsa,
    )?;
    Ok(FnDsaHybridSignature { ed25519, fn_dsa })
}

/// One signature from an already-decoded FN-DSA-1024 key.
///
/// Empty FN-DSA context, raw message: the 64-byte preimage is already
/// domain-separated. `InvalidKeyMaterial` is the crate giving up after a
/// long run of rejected samples.
fn sign_decoded_key(
    key: &mut SigningKey1024,
    rng: &mut (impl RngCore + CryptoRng),
    inner: &[u8; 64],
) -> Result<[u8; FN_DSA_1024_SIGNATURE_LENGTH], CryptoError> {
    let mut signature = [0u8; FN_DSA_1024_SIGNATURE_LENGTH];
    key.sign(rng, &DOMAIN_NONE, &HASH_ID_RAW, inner, &mut signature)
        .ok_or(CryptoError::InvalidKeyMaterial)?;
    Ok(signature)
}

/// One FN-DSA-1024 signature over `inner`, drawn from `rng`.
///
/// Returns the fixed-length signature. `InvalidKeyMaterial` means `secret`
/// did not decode: the crate reports a failed sign the same way, after it
/// has treated a long run of rejected samples as a bad key. The decoded
/// signing key is a local of this function and is wiped by the crate when
/// it drops.
///
/// `#[inline(never)]` keeps that key in this frame. Inlining it stacks the
/// key on the caller, and `the_scheme_runs_on_a_small_stack` fails when
/// that happens. The signature itself is [`sign_decoded_key`], which the
/// held signer calls on the key it already decoded.
#[inline(never)]
fn fn_dsa_sign(
    secret: &[u8; FN_DSA_1024_SECRET_KEY_LENGTH],
    rng: &mut (impl RngCore + CryptoRng),
    inner: &[u8; 64],
) -> Result<[u8; FN_DSA_1024_SIGNATURE_LENGTH], CryptoError> {
    // Borrowed out of the `Option` it was decoded into, not moved: a move
    // is another ~114 kB of stack in an unoptimized build, and a second
    // copy of the key for the crate's wipe-on-drop to miss.
    let mut decoded = SigningKey1024::decode(secret);
    let signing_key = decoded.as_mut().ok_or(CryptoError::InvalidKeyMaterial)?;
    sign_decoded_key(signing_key, rng, inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Moving a secret key moves two pointers and no key byte: an inline
    /// array would leave an unwiped copy behind at every move.
    #[test]
    fn a_secret_key_holds_neither_half_inline() {
        assert_eq!(
            std::mem::size_of::<FnDsaHybridSecretKey>(),
            2 * std::mem::size_of::<usize>(),
            "both halves of the secret key must stay on the heap"
        );
    }

    /// The Ed25519 half is the seed the caller passed, as RFC 8032 has it:
    /// copying it from the borrow must give the key `SigningKey` would.
    #[test]
    fn the_ed25519_half_is_the_seed() {
        let seed = [0x1d; 32];
        let (public, secret) = HybridEd25519FnDsa::keypair_from_seeds(&seed, &[2; 32]).unwrap();
        assert_eq!(secret.ed25519.as_array(), &seed);
        assert_eq!(
            public.ed25519,
            Ed25519SigningKey::from_bytes(secret.ed25519.as_array())
                .verifying_key()
                .to_bytes()
        );
    }
    use crate::error::PqcVerifyError;
    use crate::signature::{verify_pqc_auth, SCHEME_DOMAIN_RECEIPT, SCHEME_DOMAIN_WITNESS_BUNDLE};

    const D: &[u8] = SCHEME_DOMAIN_RECEIPT;

    fn keypair() -> (FnDsaHybridPublicKey, FnDsaHybridSecretKey) {
        HybridEd25519FnDsa::keypair_from_seeds(&[7u8; 32], &[8u8; 32]).expect("keygen")
    }

    #[test]
    fn sign_with_os_randomness_verifies_and_is_randomized() {
        let (pk, sk) = keypair();
        let scheme = HybridEd25519FnDsa;
        let a = scheme.sign(&sk, D, b"message").expect("sign");
        let b = scheme.sign(&sk, D, b"message").expect("sign");
        scheme.verify(&pk, D, b"message", &a).expect("verifies");
        scheme.verify(&pk, D, b"message", &b).expect("verifies");
        assert_ne!(a, b, "two production signatures draw different seeds");
    }

    #[test]
    fn keygen_is_a_function_of_both_seeds() {
        let (pk, _) = keypair();
        let (same, _) = keypair();
        assert_eq!(pk, same);
        let (other_ed, _) =
            HybridEd25519FnDsa::keypair_from_seeds(&[9u8; 32], &[8u8; 32]).expect("keygen");
        let (other_fn, _) =
            HybridEd25519FnDsa::keypair_from_seeds(&[7u8; 32], &[9u8; 32]).expect("keygen");
        assert_ne!(pk, other_ed);
        assert_ne!(pk, other_fn);
        assert_ne!(other_ed, other_fn);
    }

    /// The witness's key: fresh from the OS, never re-derived.
    #[test]
    fn generated_keypairs_are_fresh_and_usable() {
        let (pk_a, sk_a) = HybridEd25519FnDsa::generate_keypair().expect("OS RNG");
        let (pk_b, _) = HybridEd25519FnDsa::generate_keypair().expect("OS RNG");
        assert_ne!(pk_a, pk_b);
        let scheme = HybridEd25519FnDsa;
        let sig = scheme
            .sign(&sk_a, SCHEME_DOMAIN_WITNESS_BUNDLE, b"bundle commitment")
            .expect("sign");
        scheme
            .verify(
                &pk_a,
                SCHEME_DOMAIN_WITNESS_BUNDLE,
                b"bundle commitment",
                &sig,
            )
            .expect("verifies under its own key");
        assert!(scheme
            .verify(
                &pk_b,
                SCHEME_DOMAIN_WITNESS_BUNDLE,
                b"bundle commitment",
                &sig
            )
            .is_err());
    }

    #[test]
    fn domain_and_message_bind() {
        let (pk, sk) = keypair();
        let scheme = HybridEd25519FnDsa;
        let sig = scheme.sign(&sk, D, b"message").expect("sign");
        assert!(scheme
            .verify(&pk, SCHEME_DOMAIN_WITNESS_BUNDLE, b"message", &sig)
            .is_err());
        assert!(scheme.verify(&pk, D, b"massage", &sig).is_err());
    }

    /// The witness's bundle signature is its own surface: one key, one
    /// message, and the signature is dead under the receipt's domain. Red
    /// edit: give `SCHEME_DOMAIN_WITNESS_BUNDLE` the receipt's bytes and the
    /// `is_err` fails.
    #[test]
    fn the_bundle_domain_is_not_the_receipts() {
        let (pk, sk) = keypair();
        let scheme = HybridEd25519FnDsa;
        let commitment = [0xB7u8; 32];
        let sig = scheme
            .sign(&sk, SCHEME_DOMAIN_WITNESS_BUNDLE, &commitment)
            .expect("sign");
        scheme
            .verify(&pk, SCHEME_DOMAIN_WITNESS_BUNDLE, &commitment, &sig)
            .expect("verifies under its own domain");
        assert!(scheme
            .verify(&pk, SCHEME_DOMAIN_RECEIPT, &commitment, &sig)
            .is_err());
    }

    /// SA-R-2 holds for this scheme as for the other: no bare-message path,
    /// refused with an error rather than the hash helper's assertion.
    #[test]
    fn empty_domain_is_refused() {
        let (pk, sk) = keypair();
        let scheme = HybridEd25519FnDsa;
        assert!(matches!(
            scheme.sign(&sk, b"", b"message"),
            Err(CryptoError::InvalidInput(_))
        ));
        let sig = scheme.sign(&sk, D, b"message").expect("sign");
        assert!(matches!(
            scheme.verify(&pk, b"", b"message", &sig),
            Err(CryptoError::InvalidInput(_))
        ));
    }

    #[test]
    fn canonical_round_trips() {
        let (pk, sk) = keypair();
        let key_bytes = pk.to_canonical_bytes();
        assert_eq!(key_bytes.len(), FnDsaHybridPublicKey::CANONICAL_LEN);
        assert_eq!(
            FnDsaHybridPublicKey::from_canonical_bytes(&key_bytes).expect("parses"),
            pk
        );
        let sig = HybridEd25519FnDsa.sign(&sk, D, b"message").expect("sign");
        let sig_bytes = sig.to_canonical_bytes();
        assert_eq!(sig_bytes.len(), FnDsaHybridSignature::CANONICAL_LEN);
        assert_eq!(
            FnDsaHybridSignature::from_canonical_bytes(&sig_bytes).expect("parses"),
            sig
        );
    }

    /// The header is the gate. Each byte of it, and each length, refuses on
    /// its own; a signature that would verify is the control.
    #[test]
    fn the_signature_parser_holds_its_header() {
        let (pk, sk) = keypair();
        let scheme = HybridEd25519FnDsa;
        let good = scheme
            .sign(&sk, D, b"message")
            .expect("sign")
            .to_canonical_bytes();
        let parsed = FnDsaHybridSignature::from_canonical_bytes(&good).expect("control parses");
        scheme
            .verify(&pk, D, b"message", &parsed)
            .expect("control verifies");

        let mutated = |at: usize, value: u8| {
            let mut bytes = good.clone();
            bytes[at] = value;
            FnDsaHybridSignature::from_canonical_bytes(&bytes)
        };
        assert!(mutated(0, 1).is_err(), "a version-1 signature is refused");
        assert!(mutated(0, 3).is_err(), "an unknown version is refused");
        assert!(mutated(1, 1).is_err(), "the ML-DSA scheme byte is refused");
        assert!(
            mutated(1, 2).is_err(),
            "the multisig scheme byte is refused"
        );
        assert!(mutated(1, 4).is_err(), "an unknown scheme byte is refused");
        assert!(mutated(2, 1).is_err(), "a reserved byte is refused");
        assert!(mutated(3, 1).is_err(), "a reserved byte is refused");
        assert!(mutated(4, 63).is_err(), "a wrong Ed25519 length is refused");

        let mut trailing = good.clone();
        trailing.push(0);
        assert!(FnDsaHybridSignature::from_canonical_bytes(&trailing).is_err());
        assert!(FnDsaHybridSignature::from_canonical_bytes(&good[..good.len() - 1]).is_err());
        assert!(FnDsaHybridSignature::from_canonical_bytes(&[]).is_err());
    }

    #[test]
    fn the_key_parser_holds_its_header() {
        let (pk, _) = keypair();
        let good = pk.to_canonical_bytes();
        let mutated = |at: usize, value: u8| {
            let mut bytes = good.clone();
            bytes[at] = value;
            FnDsaHybridPublicKey::from_canonical_bytes(&bytes)
        };
        assert!(
            mutated(0, 2).is_err(),
            "the signature version is not a key version"
        );
        assert!(mutated(1, 1).is_err(), "the ML-DSA scheme byte is refused");
        assert!(mutated(2, 1).is_err(), "a reserved byte is refused");
        // The FN-DSA key opens with a byte naming its degree; another degree
        // is another scheme's key.
        let fn_dsa_at = CANONICAL_OVERHEAD + ED25519_PUBLIC_KEY_LENGTH;
        assert!(mutated(fn_dsa_at, good[fn_dsa_at] - 1).is_err());

        let mut trailing = good.clone();
        trailing.push(0);
        assert!(FnDsaHybridPublicKey::from_canonical_bytes(&trailing).is_err());
    }

    /// The serve path's refusal trailer is a signature-length run of `0xFF`
    /// in the place a receipt would be. It must never parse as one: the
    /// first byte is the version, and `0xFF` is not 2.
    #[test]
    fn an_all_ones_fill_is_not_a_signature() {
        let fill = vec![0xFFu8; FnDsaHybridSignature::CANONICAL_LEN];
        assert!(FnDsaHybridSignature::from_canonical_bytes(&fill).is_err());
        let fill = vec![0xFFu8; FnDsaHybridPublicKey::CANONICAL_LEN];
        assert!(FnDsaHybridPublicKey::from_canonical_bytes(&fill).is_err());
    }

    /// Scheme 3 signs receipts and carriers. It does not authorize a
    /// transaction: the `pqc_auths` verifier knows schemes 1 and 2 and
    /// refuses this one by its discriminant, whatever the bytes are.
    #[test]
    fn a_receipt_key_cannot_authorize_a_transaction() {
        let (pk, sk) = keypair();
        let sig = HybridEd25519FnDsa.sign(&sk, D, b"tx hash").expect("sign");
        assert_eq!(
            verify_pqc_auth(
                HYBRID_SCHEME_ID_ED25519_FN_DSA_1024,
                &pk.to_canonical_bytes(),
                &sig.to_canonical_bytes(),
                &shekyl_types::SigningPayloadHash::from_bytes([0x7a; 64]),
                &[0u8; 16],
            ),
            Err(PqcVerifyError::SchemeMismatch)
        );
        // And offered under scheme 1's discriminant, the bytes do not parse.
        assert_eq!(
            verify_pqc_auth(
                crate::signature::HYBRID_SCHEME_ID_ED25519_ML_DSA_65,
                &pk.to_canonical_bytes(),
                &sig.to_canonical_bytes(),
                &shekyl_types::SigningPayloadHash::from_bytes([0x7a; 64]),
                &[0u8; 16],
            ),
            Err(PqcVerifyError::DeserializationFailed)
        );
    }

    /// The scheme byte is inside the signed preimage, not only in the
    /// header: the two schemes' preimages over one domain and message
    /// differ, so no signature half made under one is a half under the
    /// other.
    #[test]
    fn the_scheme_byte_is_bound_in_the_preimage() {
        let fn_dsa = hybrid_combiner::preimage(HYBRID_SCHEME_ID_ED25519_FN_DSA_1024, D, b"message")
            .expect("preimage");
        let ml_dsa = hybrid_combiner::preimage(
            crate::signature::HYBRID_SCHEME_ID_ED25519_ML_DSA_65,
            D,
            b"message",
        )
        .expect("preimage");
        assert_ne!(fn_dsa, ml_dsa);
    }

    /// Key generation and signing each hold a large local — ~48 kB of
    /// generator scratch, a ~114 kB decoded signing key — and an
    /// unoptimized build copies such locals on every move. Measured on
    /// x86_64 at this commit, the smallest stack each ran on was:
    ///
    /// | | unoptimized | optimized |
    /// | --- | --- | --- |
    /// | key generation | 512 KiB | 128 KiB |
    /// | signing | 640 KiB | 256 KiB |
    /// | verification | 128 KiB | 64 KiB |
    ///
    /// (ladder steps, so each figure is an upper bound on the need). This
    /// test holds the whole scheme to half of the 2 MiB a spawned thread
    /// gets by default in an unoptimized build, and a quarter of it in an
    /// optimized one. A regression that moves the signing key again (the
    /// first draft did, and needed 1.25 MiB), or a crate bump that grows
    /// the context, fails here rather than as an overflow in a serving
    /// task.
    #[test]
    fn the_scheme_runs_on_a_small_stack() {
        const STACK_BYTES: usize = if cfg!(debug_assertions) {
            1024 * 1024
        } else {
            512 * 1024
        };
        std::thread::Builder::new()
            .stack_size(STACK_BYTES)
            .spawn(|| {
                let (pk, sk) = keypair();
                let scheme = HybridEd25519FnDsa;
                let sig = scheme.sign(&sk, D, b"message").expect("sign");
                scheme.verify(&pk, D, b"message", &sig).expect("verifies");
            })
            .expect("spawn")
            .join()
            .expect("the scheme ran within the stack");
    }
}
