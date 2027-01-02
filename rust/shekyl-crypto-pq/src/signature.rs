//! Hybrid Ed25519 + ML-DSA-65 signatures — the nested combiner (SA-R-1).
//!
//! # Construction
//!
//! ```text
//! preimage  = cSHAKE256-64(customization = domain, input = scheme_id ‖ message)
//! σ_pq      = MLDSA.Sign(preimage, ctx = "")          // PQ-inner
//! σ_ed      = Ed25519.Sign(preimage ‖ σ_pq)           // classical-outer
//! wire      = HybridSignature { ed25519: σ_ed, ml_dsa: σ_pq }  // v2
//! ```
//!
//! The preimage is **64 bytes** deliberately: the digest is the signed
//! content, so its collision resistance bounds the unforgeability of both
//! halves. 32 bytes would cap that at 2^128 — below ML-DSA-65's Category-3
//! target (cf. FIPS 204's HashML-DSA, which pairs ML-DSA-65 with ≥384-bit
//! digests); 64 bytes restores the full 2^256.
//!
//! Nesting is **fails-closed**: a verifier that skips the PQ half cannot
//! reconstruct the classical outer message, so a degenerate implementation
//! fails to verify rather than verifying insecurely. Do not flip the order.
//!
//! # Domain separation (SA-R-2)
//!
//! `sign` / `verify` take a required non-empty `domain` — there is no bare-
//! message path. Each signing surface has a named `SCHEME_DOMAIN_*` constant
//! below; a caller names the surface, never a domain string. Full surface
//! table: `docs/design/SIGNATURE_ALIGNMENT.md`.
//!
//! # Version byte is the security boundary (SA-R-4)
//!
//! Wire length does not move between the legacy *parallel* construction (v1)
//! and this nested one (v2). [`HYBRID_SIG_VERSION`] = 2; parse rejects any
//! other version before the combiner runs. A frozen v1 fixture pins that
//! gate; a hand-built parallel signature also fails nested verify.
//!
//! # Verify is `Result<()>` (not `Result<bool>`)
//!
//! There is no `Ok(false)` for a caller to mishandle. Fail-closed.

use crate::error::PqcVerifyError;
use crate::hybrid_combiner::{self, decode_canonical, encode_canonical, CANONICAL_OVERHEAD};
use crate::CryptoError;
use ed25519_dalek::{
    PUBLIC_KEY_LENGTH as ED25519_PUBLIC_KEY_LENGTH, SECRET_KEY_LENGTH as ED25519_SECRET_KEY_LENGTH,
    SIGNATURE_LENGTH as ED25519_SIGNATURE_LENGTH,
};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes as _, Signer as _, Verifier as _};
use serde::{Deserialize, Serialize};
use shekyl_network::envelope::Framed64;
use shekyl_types::SigningPayloadHash;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const HYBRID_KEY_VERSION: u8 = 1;
/// Signature layout version. **2** = the nested combiner (SA-R-1): PQ-inner /
/// Ed25519-outer over a domain-separated preimage. **1** was the legacy
/// weakly-separable *parallel* construction (both halves signed the bare
/// message). The bump is the security boundary of the round: the wire length
/// does not move, so this byte is the only thing distinguishing an old
/// parallel signature from a new nested one, and [`HybridSignature::from_canonical_bytes`]
/// **rejects any version but this** — a v1 signature is refused at parse,
/// before the combiner runs (SA-R-4). Every production verify path decodes
/// through `from_canonical_bytes` (enumerated in `SIGNATURE_ALIGNMENT.md`), so
/// the parse-time gate is uniform; the nested construction additionally
/// rejects a v1 signature cryptographically (its `σ_pq` signed the bare
/// message, not the domained preimage), so there is no in-memory bypass.
/// `HYBRID_KEY_VERSION` stays 1 — the *key* format is unchanged.
pub const HYBRID_SIG_VERSION: u8 = 2;
pub const HYBRID_SCHEME_ID_ED25519_ML_DSA_65: u8 = 1;
/// Ed25519 + FN-DSA-1024 ([`crate::fn_dsa_hybrid`]): the receipt key and the
/// witness carrier signature (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §6.2). Value 2
/// is the multisig container ([`crate::multisig::HYBRID_SCHEME_ID_MULTISIG`]).
///
/// This byte is not a transaction authorization scheme: [`verify_pqc_auth`]
/// refuses it, so a receipt key cannot sign for an output.
pub const HYBRID_SCHEME_ID_ED25519_FN_DSA_1024: u8 = 3;

/// Scheme-level domain-separation strings (SA-R-2): one distinct string per
/// signing **surface**. Each is the outer domain of the nested combiner — a
/// separate layer from any inner cSHAKE customization the caller already
/// applies to build `message`, and it gets its own string rather than reusing
/// the inner one (a shared string across two layers would create a standing
/// cross-parse proof obligation for no benefit). `sign`/`verify` take the
/// domain as a required parameter so a caller cannot sign a bare message.
pub const SCHEME_DOMAIN_PQC_AUTH_TX: &[u8] = b"shekyl/pqc-auth-tx-v1";
/// Multisig participant auth (scheme 2), **distinct** from single-sig
/// [`SCHEME_DOMAIN_PQC_AUTH_TX`] (SA-R-5). A multisig participant and a
/// single-signer both produce a `HybridEd25519MlDsa` signature, and the
/// preimage binds only the *hybrid* scheme id (constant 1) — so over the same
/// raw message the two signatures would be byte-identical without a separate
/// domain. The consensus tx path additionally distinguishes them structurally
/// (`PqcAuth::header_write` writes the container scheme_id 1 vs 2 into the
/// signed payload), but that is a caller-side property of the tx builder; the
/// scheme owns its separation here so a signature made in one context cannot be
/// reused in the other even for a caller that passes a bare payload to
/// `verify_multisig`. `verify_multisig` uses this constant; production
/// multisig signing is unbuilt (slice 3).
pub const SCHEME_DOMAIN_PQC_AUTH_TX_MULTISIG: &[u8] = b"shekyl/pqc-auth-tx-multisig-v1";
/// A multisig ceremony file's sender signature (R-6): a member's long-term
/// envelope key over the file's fields, framed under
/// `shekyl/multisig-envelope-v1` (`crate::multisig_envelope`). Distinct from
/// [`SCHEME_DOMAIN_PQC_AUTH_TX_MULTISIG`]: an envelope signature is never a
/// spend signature.
pub const SCHEME_DOMAIN_MULTISIG_ENVELOPE: &[u8] = b"shekyl/multisig-envelope-scheme-v1";
/// Emission claim-role auth (surface C).
pub const SCHEME_DOMAIN_EMISSION_CLAIM: &[u8] = b"shekyl/archival-emission-claim-scheme-v1";
/// Emission backing-role auth (surface D).
pub const SCHEME_DOMAIN_EMISSION_BACKING: &[u8] = b"shekyl/archival-emission-backing-scheme-v1";
/// A serve receipt, under scheme 3: `P`'s signature over the 113-byte
/// delivery transcript with its **receipt key**
/// (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §6).
pub const SCHEME_DOMAIN_RECEIPT: &[u8] = b"shekyl/archival-receipt-scheme-v1";
/// The witness's signature over a bundle's commitment, under scheme 3 with
/// the key generated fresh for the block and committed in its `0x0C`
/// (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §6.2, §7.3). The message is the 32-byte
/// `shekyl/archival-serve-credit-bundle-v1` commitment
/// (`shekyl_archival_retention::bundle_commitment`).
pub const SCHEME_DOMAIN_WITNESS_BUNDLE: &[u8] = b"shekyl/archival-witness-bundle-scheme-v1";
// Surface B (bond-post vin) has no scheme domain: the SA-2b reconciliation
// (SIGNATURE_ALIGNMENT.md §2.2) ruled the bond vin's on-chain auth rides the
// generic surface-A `pqc_auths` slot (SCHEME_DOMAIN_PQC_AUTH_TX), which binds a
// strict superset of any bond-specific preimage. The parked domain-separated
// signer was deleted.
pub const ML_DSA_65_PUBLIC_KEY_LENGTH: usize = ml_dsa_65::PK_LEN;
pub const ML_DSA_65_SECRET_KEY_LENGTH: usize = ml_dsa_65::SK_LEN;
pub const ML_DSA_65_SIGNATURE_LENGTH: usize = ml_dsa_65::SIG_LEN;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridPublicKey {
    pub ed25519: [u8; 32],
    pub ml_dsa: Vec<u8>,
}

// `ZeroizeOnDrop` is the rule-35 canonical wipe-on-drop idiom; it replaces
// the deprecated `#[zeroize(drop)]` attribute with identical behavior.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct HybridSecretKey {
    pub ed25519: Vec<u8>,
    pub ml_dsa: Vec<u8>,
}

impl std::fmt::Debug for HybridSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridSecretKey")
            .field("ed25519", &"[REDACTED]")
            .field("ml_dsa", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridSignature {
    pub ed25519: Vec<u8>,
    pub ml_dsa: Vec<u8>,
}

impl HybridPublicKey {
    /// Canonical wire length, defined once here where the encoding lives:
    /// `version(1) || scheme(1) || reserved(2) || ed_len(4) || ed(32) ||
    /// ml_len(4) || ml(1952)` = 1996. `from_canonical_bytes` is authoritative
    /// (it rejects any other total via `cursor != bytes.len()`); this const is
    /// the value the container layer (`multisig.rs`) and its DoS ceilings
    /// derive from, so the length is never written twice.
    pub const CANONICAL_LEN: usize =
        CANONICAL_OVERHEAD + ED25519_PUBLIC_KEY_LENGTH + ML_DSA_65_PUBLIC_KEY_LENGTH;

    pub fn validate(&self) -> Result<(), CryptoError> {
        if self.ml_dsa.len() != ML_DSA_65_PUBLIC_KEY_LENGTH {
            return Err(CryptoError::InvalidKeyMaterial);
        }
        Ok(())
    }

    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        self.validate()?;
        Ok(encode_canonical(
            HYBRID_KEY_VERSION,
            HYBRID_SCHEME_ID_ED25519_ML_DSA_65,
            &self.ed25519,
            &self.ml_dsa,
        ))
    }

    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (ed_bytes, ml_dsa) = decode_canonical(
            bytes,
            HYBRID_KEY_VERSION,
            HYBRID_SCHEME_ID_ED25519_ML_DSA_65,
            ED25519_PUBLIC_KEY_LENGTH,
            ML_DSA_65_PUBLIC_KEY_LENGTH,
            "invalid canonical hybrid public key",
        )?;
        let ed25519: [u8; ED25519_PUBLIC_KEY_LENGTH] = ed_bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyMaterial)?;
        let public_key = Self { ed25519, ml_dsa };
        public_key.validate()?;
        Ok(public_key)
    }
}

/// A hybrid Ed25519 + ML-DSA-65 secret key, lent: each half borrowed at
/// the width the scheme signs with. Signing takes this form
/// ([`HybridEd25519MlDsa::sign_lent`]), so the owned heap key
/// ([`HybridSecretKey::lend`]) and the arena-held key
/// ([`HybridSecretKeyInArena::lend`]) sign through one path, and no owned
/// key is ever built from a slot to sign.
#[derive(Clone, Copy)]
pub struct HybridSecretKeyRef<'a> {
    ed25519: &'a [u8; ED25519_SECRET_KEY_LENGTH],
    ml_dsa: &'a [u8; ML_DSA_65_SECRET_KEY_LENGTH],
}

impl<'a> HybridSecretKeyRef<'a> {
    /// Both halves, borrowed: the Ed25519 seed and the ML-DSA-65 secret.
    /// The tests compare a key held two ways by them.
    #[cfg(test)]
    pub(crate) fn halves(
        self,
    ) -> (
        &'a [u8; ED25519_SECRET_KEY_LENGTH],
        &'a [u8; ML_DSA_65_SECRET_KEY_LENGTH],
    ) {
        (self.ed25519, self.ml_dsa)
    }
}

impl std::fmt::Debug for HybridSecretKeyRef<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HybridSecretKeyRef([REDACTED])")
    }
}

/// A hybrid Ed25519 + ML-DSA-65 secret key held in two slots of the locked
/// arena (`SECRET_STORAGE.md`): the staking service's form of
/// [`HybridSecretKey`]. Built only by a derivation that writes into it, from
/// a reservation ([`Self::NEED`]). It lends itself to sign
/// ([`Self::lend`]); neither half leaves its slot. Step 4 moves the other
/// holders of [`HybridSecretKey`] onto this form and deletes the heap form.
pub struct HybridSecretKeyInArena {
    ed25519: shekyl_locked_pages::HeapSecret<ED25519_SECRET_KEY_LENGTH>,
    ml_dsa: shekyl_locked_pages::HeapSecret<ML_DSA_65_SECRET_KEY_LENGTH>,
}

impl HybridSecretKeyInArena {
    /// The slots one key draws: each half.
    pub const NEED: shekyl_locked_pages::Need =
        shekyl_locked_pages::Need::new("HybridSecretKeyInArena")
            .bytes::<ED25519_SECRET_KEY_LENGTH>(1)
            .bytes::<ML_DSA_65_SECRET_KEY_LENGTH>(1);

    /// Both halves zero, drawn from `reservation`, for a derivation to
    /// write into ([`Self::halves_mut`]).
    pub(crate) fn zeroed_in(reservation: &mut shekyl_locked_pages::Reservation) -> Self {
        Self {
            ed25519: shekyl_locked_pages::HeapSecret::zeroed_in(reservation),
            ml_dsa: shekyl_locked_pages::HeapSecret::zeroed_in(reservation),
        }
    }

    /// Both halves, to be written in place.
    pub(crate) fn halves_mut(
        &mut self,
    ) -> (
        &mut [u8; ED25519_SECRET_KEY_LENGTH],
        &mut [u8; ML_DSA_65_SECRET_KEY_LENGTH],
    ) {
        (self.ed25519.as_array_mut(), self.ml_dsa.as_array_mut())
    }

    /// The key, lent to sign.
    #[must_use]
    pub fn lend(&self) -> HybridSecretKeyRef<'_> {
        HybridSecretKeyRef {
            ed25519: self.ed25519.as_array(),
            ml_dsa: self.ml_dsa.as_array(),
        }
    }
}

impl std::fmt::Debug for HybridSecretKeyInArena {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HybridSecretKeyInArena([REDACTED])")
    }
}

// A marker: each half is an arena slot's handle, which wipes its slot when
// it drops.
impl ZeroizeOnDrop for HybridSecretKeyInArena {}

impl HybridSecretKey {
    /// The key, lent to sign: each half borrowed at its width, with no copy.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKeyMaterial`] when a half is not its width, as
    /// [`Self::validate`].
    pub fn lend(&self) -> Result<HybridSecretKeyRef<'_>, CryptoError> {
        Ok(HybridSecretKeyRef {
            ed25519: self
                .ed25519
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidKeyMaterial)?,
            ml_dsa: self
                .ml_dsa
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidKeyMaterial)?,
        })
    }

    pub fn validate(&self) -> Result<(), CryptoError> {
        if self.ed25519.len() != ED25519_SECRET_KEY_LENGTH
            || self.ml_dsa.len() != ML_DSA_65_SECRET_KEY_LENGTH
        {
            return Err(CryptoError::InvalidKeyMaterial);
        }
        Ok(())
    }

    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        self.validate()?;
        Ok(encode_canonical(
            HYBRID_KEY_VERSION,
            HYBRID_SCHEME_ID_ED25519_ML_DSA_65,
            &self.ed25519,
            &self.ml_dsa,
        ))
    }

    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (ed25519, ml_dsa) = decode_canonical(
            bytes,
            HYBRID_KEY_VERSION,
            HYBRID_SCHEME_ID_ED25519_ML_DSA_65,
            ED25519_SECRET_KEY_LENGTH,
            ML_DSA_65_SECRET_KEY_LENGTH,
            "invalid canonical hybrid secret key",
        )?;
        let secret_key = Self { ed25519, ml_dsa };
        secret_key.validate()?;
        Ok(secret_key)
    }
}

impl HybridSignature {
    /// Canonical wire length, defined once here (same layout as
    /// `HybridPublicKey::CANONICAL_LEN`, sig-sized) = 3385. The container
    /// layer and its DoS ceilings derive from this const.
    pub const CANONICAL_LEN: usize =
        CANONICAL_OVERHEAD + ED25519_SIGNATURE_LENGTH + ML_DSA_65_SIGNATURE_LENGTH;

    pub fn validate(&self) -> Result<(), CryptoError> {
        if self.ed25519.len() != ED25519_SIGNATURE_LENGTH
            || self.ml_dsa.len() != ML_DSA_65_SIGNATURE_LENGTH
        {
            return Err(CryptoError::SerializationError(
                "invalid hybrid signature length".into(),
            ));
        }
        Ok(())
    }

    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        self.validate()?;
        Ok(encode_canonical(
            HYBRID_SIG_VERSION,
            HYBRID_SCHEME_ID_ED25519_ML_DSA_65,
            &self.ed25519,
            &self.ml_dsa,
        ))
    }

    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (ed25519, ml_dsa) = decode_canonical(
            bytes,
            HYBRID_SIG_VERSION,
            HYBRID_SCHEME_ID_ED25519_ML_DSA_65,
            ED25519_SIGNATURE_LENGTH,
            ML_DSA_65_SIGNATURE_LENGTH,
            "invalid canonical hybrid signature",
        )?;
        let signature = Self { ed25519, ml_dsa };
        signature.validate()?;
        Ok(signature)
    }
}

/// A hybrid signature scheme: the nested combiner over Ed25519 and one
/// post-quantum algorithm (the private `hybrid_combiner` module).
///
/// The key and signature types are the scheme's own. Two schemes share the
/// trait and the combiner and nothing else: a key or signature of one is a
/// different type from the other's, so handing an ML-DSA signature to an
/// FN-DSA verifier is a compile error rather than a parse refusal.
pub trait SignatureScheme {
    /// The scheme's canonical public key.
    type PublicKey;
    /// The scheme's secret key.
    type SecretKey;
    /// The scheme's canonical signature.
    type Signature;

    /// Sign `message` under scheme-level `domain` (SA-R-2). The domain is a
    /// required parameter — there is no bare-message signing path — and it is
    /// the outer domain of the nested combiner, distinct from any inner
    /// customization the caller applied to build `message`.
    fn sign(
        &self,
        secret_key: &Self::SecretKey,
        domain: &[u8],
        message: &[u8],
    ) -> Result<Self::Signature, CryptoError>;
    /// Verify a signature, returning `Ok(())` on success and `Err` on any
    /// failure — malformed inputs, a failed component, or a wrong signature.
    ///
    /// The return is `Result<()>`, **not** `Result<bool>` (SA-R-1): there is no
    /// `Ok(false)` for a caller to mishandle, so the accepts-invalid shape a
    /// `.is_err()`-gated caller once produced is unrepresentable. Fails closed.
    /// Do not restore a boolean return.
    fn verify(
        &self,
        public_key: &Self::PublicKey,
        domain: &[u8],
        message: &[u8],
        signature: &Self::Signature,
    ) -> Result<(), CryptoError>;
}

pub struct HybridEd25519MlDsa;

impl HybridEd25519MlDsa {
    /// The nested sign with this scheme's post-quantum half
    /// ([`hybrid_combiner::sign_nested`]). Production
    /// [`SignatureScheme::sign`] and the deterministic bench path both call
    /// this; the only free parameter is how the ML-DSA half is drawn (hedged
    /// `OsRng` or a fixed seed).
    fn sign_nested(
        secret_key: HybridSecretKeyRef<'_>,
        domain: &[u8],
        message: &[u8],
        sign_pq: impl FnOnce(
            &ml_dsa_65::PrivateKey,
            &[u8; 64],
        ) -> Result<[u8; ML_DSA_65_SIGNATURE_LENGTH], CryptoError>,
    ) -> Result<HybridSignature, CryptoError> {
        // fips204 takes the encoded key by value: the argument is a stack
        // copy of the ML-DSA half that this crate cannot wipe (the owned
        // stack, step 2b, covers it). The decoded key wipes itself.
        let ml_dsa_private = ml_dsa_65::PrivateKey::try_from_bytes(*secret_key.ml_dsa)
            .map_err(|e| CryptoError::MalformedSigningKey(e.into()))?;

        let (ed25519_signature, ml_dsa_signature) = hybrid_combiner::sign_nested(
            HYBRID_SCHEME_ID_ED25519_ML_DSA_65,
            secret_key.ed25519,
            domain,
            message,
            |inner| sign_pq(&ml_dsa_private, inner),
        )?;

        Ok(HybridSignature {
            ed25519: ed25519_signature.to_vec(),
            ml_dsa: ml_dsa_signature.to_vec(),
        })
    }
}

/// fips204's refusal when no signing attempt is accepted: FIPS 204
/// Appendix C's limit of 814 attempts, which only a malformed private key
/// reaches (fips204 0.5.0 `traits.rs`; before 0.5.0 signing looped forever).
/// The crate reports it as this string alone; the exact pin keeps it, and
/// `tests::a_signing_key_no_attempt_accepts_is_malformed_within_a_bound`
/// fails if it moves.
const ML_DSA_TOO_MANY_ATTEMPTS: &str = "ML-DSA.Sign: too many attempts";

/// A fips204 signing error as Shekyl's: the attempt limit is a malformed
/// key; anything else (the RNG) keeps its existing class.
fn ml_dsa_sign_error(e: &'static str) -> CryptoError {
    if e == ML_DSA_TOO_MANY_ATTEMPTS {
        CryptoError::MalformedSigningKey(e.into())
    } else {
        CryptoError::SerializationError(e.into())
    }
}

/// Width of the seed [`HybridEd25519MlDsa::sign_with_ml_dsa_seed`] passes to
/// ML-DSA's `try_sign_with_seed`. Production [`SignatureScheme::sign`] does
/// not take this seed; ML-DSA draws its own nonce.
#[cfg(any(test, feature = "seeded-rng"))]
pub const ML_DSA_SIGNING_SEED_LEN: usize = 32;

// Test-support surface, behind `test-utils` (or `cfg(test)` in-crate), a
// TEST_ONLY feature enabled from dev edges only
// (`scripts/ci/check_test_only_features.py`). Names announce test-only intent;
// do not call from production paths.
#[cfg(any(test, feature = "test-utils"))]
impl HybridEd25519MlDsa {
    pub fn generate_ephemeral_keypair_for_tests(
        &self,
    ) -> Result<(HybridPublicKey, HybridSecretKey), CryptoError> {
        let signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
        let verifying_key = signing_key.verifying_key();
        let (ml_dsa_public, ml_dsa_secret) =
            ml_dsa_65::try_keygen().map_err(|e| CryptoError::KeyGenerationFailed(e.into()))?;

        let public_key = HybridPublicKey {
            ed25519: verifying_key.to_bytes(),
            ml_dsa: ml_dsa_public.into_bytes().to_vec(),
        };
        let secret_key = HybridSecretKey {
            ed25519: signing_key.to_bytes().to_vec(),
            ml_dsa: ml_dsa_secret.into_bytes().to_vec(),
        };

        Ok((public_key, secret_key))
    }
}

// Deterministic signing, behind the TEST_ONLY `seeded-rng` feature
// (CHAIN_FORGE.md §5.3, seam T3): no build that ships has it, so no
// production signer can be handed a seed.
#[cfg(any(test, feature = "seeded-rng"))]
impl HybridEd25519MlDsa {
    /// Deterministic nested sign for iai benches / KATs. Same nesting as
    /// [`SignatureScheme::sign`]; only the PQ half uses a fixed seed (stable
    /// instruction counts).
    pub fn sign_with_ml_dsa_seed(
        &self,
        secret_key: &HybridSecretKey,
        domain: &[u8],
        message: &[u8],
        ml_dsa_seed: &[u8; ML_DSA_SIGNING_SEED_LEN],
    ) -> Result<HybridSignature, CryptoError> {
        Self::sign_nested(secret_key.lend()?, domain, message, |pk, inner| {
            pk.try_sign_with_seed(ml_dsa_seed, inner, &[])
                .map_err(ml_dsa_sign_error)
        })
    }
}

impl HybridEd25519MlDsa {
    /// Sign `message` under scheme-level `domain` with a lent key: the one
    /// signing path both the owned key ([`SignatureScheme::sign`]) and the
    /// arena-held key take.
    ///
    /// # Errors
    ///
    /// As [`SignatureScheme::sign`].
    pub fn sign_lent(
        &self,
        secret_key: HybridSecretKeyRef<'_>,
        domain: &[u8],
        message: &[u8],
    ) -> Result<HybridSignature, CryptoError> {
        // PQ half: hedged OsRng, empty ML-DSA ctx (SA-R-3, KAT-pinned).
        Self::sign_nested(secret_key, domain, message, |pk, inner| {
            pk.try_sign(inner, &[]).map_err(ml_dsa_sign_error)
        })
    }
}

impl SignatureScheme for HybridEd25519MlDsa {
    type PublicKey = HybridPublicKey;
    type SecretKey = HybridSecretKey;
    type Signature = HybridSignature;

    fn sign(
        &self,
        secret_key: &HybridSecretKey,
        domain: &[u8],
        message: &[u8],
    ) -> Result<HybridSignature, CryptoError> {
        self.sign_lent(secret_key.lend()?, domain, message)
    }

    fn verify(
        &self,
        public_key: &HybridPublicKey,
        domain: &[u8],
        message: &[u8],
        signature: &HybridSignature,
    ) -> Result<(), CryptoError> {
        public_key.validate()?;
        signature.validate()?;

        hybrid_combiner::verify_nested(
            HYBRID_SCHEME_ID_ED25519_ML_DSA_65,
            &hybrid_combiner::NestedSignature {
                ed25519_public: &public_key.ed25519,
                ed25519_signature: &signature.ed25519,
                sigma_pq: &signature.ml_dsa,
            },
            domain,
            message,
            || {
                let ml_dsa_public: [u8; ML_DSA_65_PUBLIC_KEY_LENGTH] = public_key
                    .ml_dsa
                    .clone()
                    .try_into()
                    .map_err(|_| CryptoError::InvalidKeyMaterial)?;
                ml_dsa_65::PublicKey::try_from_bytes(ml_dsa_public)
                    .map_err(|e| CryptoError::SerializationError(e.into()))
            },
            |ml_dsa_public_key, inner, sigma_pq| {
                // The header check above already fixed this length. A slice
                // that is not the ML-DSA signature size fails closed here.
                let Ok(ml_dsa_signature) = <[u8; ML_DSA_65_SIGNATURE_LENGTH]>::try_from(sigma_pq)
                else {
                    return false;
                };
                ml_dsa_public_key.verify(inner, &ml_dsa_signature, &[])
            },
        )
    }
}

/// One transaction `pqc_auths` slot's signature, verified — **the** body
/// behind every consumer: the daemon-rpc submit verifier (K13) and the
/// consensus validator (CEN-I18) both call this, so they cannot disagree on
/// what a valid slot is. `network` is the chain's id: a multisig slot's key
/// hashes bind it ([`crate::multisig::MULTISIG_KEY_HASH`]).
///
/// Dispatch on the container `scheme_id`:
/// [`HYBRID_SCHEME_ID_ED25519_ML_DSA_65`] parses the single hybrid key and
/// signature (exact canonical lengths, at the parse) and verifies under
/// [`SCHEME_DOMAIN_PQC_AUTH_TX`]; [`crate::multisig::HYBRID_SCHEME_ID_MULTISIG`]
/// is [`crate::multisig::verify_multisig`], whose container parse holds the
/// M-of-N bounds and whose domain is [`SCHEME_DOMAIN_PQC_AUTH_TX_MULTISIG`].
/// Anything else is [`PqcVerifyError::SchemeMismatch`]. Structural pins on
/// the slot's *other* fields (`auth_version`, `flags`) are the wire's
/// business (CEN-I16), not this function's: it is given the three blobs and
/// the message and answers whether the signature is valid for them. The
/// message is the input's [`SigningPayloadHash`] by type: that is what binds
/// the slot to its network (`DOMAIN_BINDING_RATCHET.tsv`).
///
/// `Result<()>`, never `Result<bool>` (SA-R-1): there is no `Ok(false)` to
/// mishandle. A parse failure is [`PqcVerifyError::DeserializationFailed`], a
/// good parse that does not verify is [`PqcVerifyError::CryptoVerifyFailed`],
/// and a multisig slot's own checks have their own variants.
///
/// # Errors
///
/// As above; every arm's failure is a refusal of this slot, never a fault.
pub fn verify_pqc_auth(
    scheme_id: u8,
    public_key: &[u8],
    signature: &[u8],
    message: &SigningPayloadHash,
    network: &shekyl_network::NetworkId,
) -> Result<(), PqcVerifyError> {
    match scheme_id {
        HYBRID_SCHEME_ID_ED25519_ML_DSA_65 => {
            let public_key = HybridPublicKey::from_canonical_bytes(public_key)
                .map_err(|_| PqcVerifyError::DeserializationFailed)?;
            let signature = HybridSignature::from_canonical_bytes(signature)
                .map_err(|_| PqcVerifyError::DeserializationFailed)?;
            HybridEd25519MlDsa
                .verify(
                    &public_key,
                    SCHEME_DOMAIN_PQC_AUTH_TX,
                    message.as_bytes(),
                    &signature,
                )
                .map_err(|_| PqcVerifyError::CryptoVerifyFailed)
        }
        crate::multisig::HYBRID_SCHEME_ID_MULTISIG => {
            crate::multisig::verify_multisig(scheme_id, public_key, signature, message, network)
        }
        _ => Err(PqcVerifyError::SchemeMismatch),
    }
}

/// The bytes of a `pqc_auth` key blob that the spent output's leaf commits
/// to: `k = H_ℓ(these bytes)` (`PL-D3`). Both consensus verifiers derive `k`
/// through this one function, so they cannot disagree about it.
///
/// - Scheme 1 (solo): the whole key blob, which must be exactly one
///   canonical hybrid key.
/// - Scheme 2 (multisig): the committed form at the front of the blob,
///   `0x02 ‖ n ‖ m ‖ h_1 ‖ … ‖ h_n` — never the revealed signer keys, which
///   a spend chooses and the output could not have committed to.
///
/// # Errors
///
/// [`PqcVerifyError::SchemeMismatch`] for an unknown scheme;
/// [`PqcVerifyError::KeyBlobLength`] for a solo blob of the wrong length;
/// the committed form's own parse errors for scheme 2. The slot is refused
/// either way; these are the same refusals [`verify_pqc_auth`] makes.
pub fn pqc_leaf_key_bytes(scheme_id: u8, key_blob: &[u8]) -> Result<&[u8], PqcVerifyError> {
    match scheme_id {
        HYBRID_SCHEME_ID_ED25519_ML_DSA_65 => {
            if key_blob.len() == HybridPublicKey::CANONICAL_LEN {
                Ok(key_blob)
            } else {
                Err(PqcVerifyError::KeyBlobLength)
            }
        }
        crate::multisig::HYBRID_SCHEME_ID_MULTISIG => {
            let len = crate::multisig::MultisigCommittedForm::prefix_len(key_blob)?;
            Ok(&key_blob[..len])
        }
        _ => Err(PqcVerifyError::SchemeMismatch),
    }
}

/// Auth-P: sign an emission's claim-side binding message under
/// [`SCHEME_DOMAIN_EMISSION_CLAIM`]. The message is the envelope's
/// [`Framed64`] (`shekyl/archival-emission-auth-claim-v4`), so it is bound to
/// one network by type.
///
/// # Errors
///
/// The hybrid signer's refusal: malformed key material, or the combiner
/// giving up.
pub fn sign_emission_claim(
    secret: &HybridSecretKey,
    message: &Framed64,
) -> Result<HybridSignature, CryptoError> {
    HybridEd25519MlDsa.sign(secret, SCHEME_DOMAIN_EMISSION_CLAIM, message.as_bytes())
}

/// [`sign_emission_claim`] with the ML-DSA nonce drawn from `ml_dsa_seed`
/// ([`HybridEd25519MlDsa::sign_with_ml_dsa_seed`]), so a forged chain's
/// emission claims come out the same every forging (`CHAIN_FORGE.md` §5.3,
/// seam T3). Deterministic signing only (the TEST_ONLY `seeded-rng` feature,
/// or this crate's own tests).
///
/// # Errors
///
/// As [`sign_emission_claim`].
#[cfg(any(test, feature = "seeded-rng"))]
pub fn sign_emission_claim_with_ml_dsa_seed(
    secret: &HybridSecretKey,
    message: &Framed64,
    ml_dsa_seed: &[u8; ML_DSA_SIGNING_SEED_LEN],
) -> Result<HybridSignature, CryptoError> {
    HybridEd25519MlDsa.sign_with_ml_dsa_seed(
        secret,
        SCHEME_DOMAIN_EMISSION_CLAIM,
        message.as_bytes(),
        ml_dsa_seed,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn scheme() -> HybridEd25519MlDsa {
        HybridEd25519MlDsa
    }

    /// A real surface domain, used for the round-trip tests.
    const D: &[u8] = SCHEME_DOMAIN_PQC_AUTH_TX;

    fn kp() -> (HybridPublicKey, HybridSecretKey) {
        scheme().generate_ephemeral_keypair_for_tests().unwrap()
    }

    /// Where s1 starts in ML-DSA-65's serialized private key: after
    /// rho || K || tr (128 bytes). s1 and s2 follow as 256-coefficient
    /// polynomials of 4 bits each (eta = 4, stored as eta - x).
    const ML_DSA_65_S_START: usize = 128;

    /// A hybrid secret whose ML-DSA half is the deterministic key of
    /// `[9; 32]`, its bytes changed by `edit`.
    fn secret_with(edit: impl FnOnce(&mut [u8])) -> HybridSecretKey {
        let (_, sk) = crate::derivation::keygen_from_seed(&[9u8; 32]).unwrap();
        let mut ml_dsa = sk.into_bytes();
        edit(&mut ml_dsa);
        HybridSecretKey {
            ed25519: vec![7u8; 32],
            ml_dsa: ml_dsa.to_vec(),
        }
    }

    /// fips204 0.5.0 refuses a signing key whose s1 holds a coefficient
    /// outside [-eta, eta]: the stored field 15 decodes to 4 - 15 = -11.
    /// Shekyl reports a malformed signing key, not a serialization error.
    #[test]
    fn a_signing_key_with_s1_out_of_range_is_malformed() {
        let sk = secret_with(|b| b[ML_DSA_65_S_START] |= 0x0F);
        let err = scheme().sign(&sk, D, b"m").unwrap_err();
        assert!(
            matches!(err, CryptoError::MalformedSigningKey(_)),
            "{err:?}"
        );
        let err = scheme()
            .sign_with_ml_dsa_seed(&sk, D, b"m", &[0u8; ML_DSA_SIGNING_SEED_LEN])
            .unwrap_err();
        assert!(
            matches!(err, CryptoError::MalformedSigningKey(_)),
            "{err:?}"
        );
    }

    /// fips204 0.5.0 stops signing after FIPS 204 Appendix C's 814 attempts
    /// (before 0.5.0 it looped forever) and reports it as one string, which
    /// [`ml_dsa_sign_error`] turns into a malformed signing key. No
    /// ML-DSA-65 key that parses reaches the limit: its c*t0 bound cannot
    /// trip (tau * 2^12 = 200,704 < gamma2 = 261,888), s1 and s2 are
    /// range-checked at parse, and the z, r0 and hint checks draw fresh y on
    /// every attempt; two adversarial t0 patterns signed within the limit for
    /// 256 seeds each. So this pins the string and the mapping with
    /// upstream's own ML-DSA-44 key (`tests/negative.rs`
    /// `sign_attempt_limit_44`: t0 coefficients of 2^12 or -2^12 + 1, signing
    /// seed 12), on its own thread bounded at 60 s so a return to the loop
    /// fails here instead of hanging.
    #[test]
    fn a_signing_key_no_attempt_accepts_is_malformed_within_a_bound() {
        use fips204::ml_dsa_44;
        use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (_pk, sk) = ml_dsa_44::KG::keygen_from_seed(&[9u8; 32]);
            let mut sk_bytes = sk.into_bytes();
            // rho || K || tr, then s1 and s2 (4 polynomials each, 3 bits).
            let t0_start = 128 + 2 * 4 * 96;
            sk_bytes[t0_start..].fill(0);
            let mut state: u64 = 0x1234_5678_9abc_def1;
            for i in 0..(4 * 256) {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let field: u32 = if state & 1 == 0 { 0 } else { 8191 };
                for k in 0..13 {
                    let bit = t0_start * 8 + i * 13 + k;
                    if (field >> k) & 1 == 1 {
                        sk_bytes[bit / 8] |= 1 << (bit % 8);
                    }
                }
            }
            let sk = ml_dsa_44::PrivateKey::try_from_bytes(sk_bytes).expect("t0 always parses");
            let mut seed = [0u8; 32];
            seed[..4].copy_from_slice(&12u32.to_le_bytes());
            tx.send(sk.try_sign_with_seed(&seed, b"m", &[]).map(|_| ()))
                .expect("the receiver waits");
        });
        let signed = rx
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect("signing with a malformed key returns within 60 s");
        let refusal = signed.expect_err("no attempt accepts this key");
        assert_eq!(refusal, ML_DSA_TOO_MANY_ATTEMPTS, "fips204's string moved");
        assert!(
            matches!(
                ml_dsa_sign_error(refusal),
                CryptoError::MalformedSigningKey(_)
            ),
            "the attempt limit is a malformed key"
        );
        assert!(
            matches!(
                ml_dsa_sign_error("RNG failed"),
                CryptoError::SerializationError(_)
            ),
            "any other signing error keeps its class"
        );
    }

    #[allow(clippy::cast_possible_truncation)]
    fn from_hex(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0, "hex string must have even length");
        let mut out = Vec::with_capacity(s.len() / 2);
        let bytes = s.as_bytes();
        for i in (0..bytes.len()).step_by(2) {
            let hi = (bytes[i] as char).to_digit(16).expect("invalid hex") as u8;
            let lo = (bytes[i + 1] as char).to_digit(16).expect("invalid hex") as u8;
            out.push((hi << 4) | lo);
        }
        out
    }

    /// The classical half is verified strictly. Under the identity key
    /// (small order) the Ed25519 equation holds for `(R = [s]B, S = s)` over
    /// any message, so a plain verify accepts this forgery; the strict
    /// verify refuses it. The post-quantum half is a real signature, so the
    /// classical check is the only thing that can refuse.
    #[test]
    fn hybrid_refuses_a_small_order_classical_key() {
        use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT, Scalar};
        let (pk, sk) = kp();
        let msg = b"strict classical half";
        let honest = scheme().sign(&sk, D, msg).unwrap();

        let s = Scalar::from(7u64);
        let mut forged_ed = (ED25519_BASEPOINT_POINT * s).compress().to_bytes().to_vec();
        forged_ed.extend_from_slice(s.as_bytes());
        let mut identity = [0u8; 32];
        identity[0] = 1;

        let weak_pk = HybridPublicKey {
            ed25519: identity,
            ml_dsa: pk.ml_dsa.clone(),
        };
        let forged = HybridSignature {
            ed25519: forged_ed,
            ml_dsa: honest.ml_dsa.clone(),
        };
        assert!(scheme().verify(&weak_pk, D, msg, &forged).is_err());
    }

    /// A classical key spelled non-canonically (y at or above p) is refused
    /// by its encoding, before any signature check: `y = p + 1` decodes to
    /// the same point as `y = 1`, and a key's bytes are signed content.
    #[test]
    fn hybrid_refuses_a_non_canonical_classical_key() {
        let (mut pk, sk) = kp();
        let msg = b"canonical key";
        let sig = scheme().sign(&sk, D, msg).unwrap();
        // p + 1 = 2^255 - 18, little-endian.
        let mut p_plus_one = [0xffu8; 32];
        p_plus_one[0] = 0xee;
        p_plus_one[31] = 0x7f;
        pk.ed25519 = p_plus_one;
        assert!(matches!(
            scheme().verify(&pk, D, msg, &sig),
            Err(CryptoError::InvalidKeyMaterial)
        ));
    }

    #[test]
    fn keygen_sign_verify_roundtrip() {
        let scheme = scheme();
        let (pk, sk) = kp();
        let msg = b"shekyl hybrid pq signature test";
        let sig = scheme.sign(&sk, D, msg).unwrap();
        scheme.verify(&pk, D, msg, &sig).unwrap();
    }

    /// The one slot verifier every consumer calls: scheme 1 verifies a
    /// signature made under the tx-auth domain and refuses, by
    /// [`PqcVerifyError`], a wrong message, a garbled signature, a garbled key
    /// and an unknown scheme. Scheme 2's arm is `verify_multisig`'s and is
    /// held by that module's tests.
    #[test]
    fn verify_pqc_auth_dispatches_and_refuses_by_discriminant() {
        let scheme = scheme();
        let (pk, sk) = kp();
        let msg = [0x5a; 64];
        let sig = scheme.sign(&sk, SCHEME_DOMAIN_PQC_AUTH_TX, &msg).unwrap();
        let pk_bytes = pk.to_canonical_bytes().unwrap();
        let sig_bytes = sig.to_canonical_bytes().unwrap();
        verify_pqc_auth(
            HYBRID_SCHEME_ID_ED25519_ML_DSA_65,
            &pk_bytes,
            &sig_bytes,
            &SigningPayloadHash::from_bytes(msg),
            &[0u8; 16],
        )
        .expect("a slot signed under the tx-auth domain verifies");
        assert_eq!(
            verify_pqc_auth(
                HYBRID_SCHEME_ID_ED25519_ML_DSA_65,
                &pk_bytes,
                &sig_bytes,
                &SigningPayloadHash::from_bytes([0x5b; 64]),
                &[0u8; 16]
            ),
            Err(PqcVerifyError::CryptoVerifyFailed),
            "a different message"
        );
        let mut forged = sig_bytes.clone();
        *forged.last_mut().unwrap() ^= 0x01;
        assert_eq!(
            verify_pqc_auth(
                HYBRID_SCHEME_ID_ED25519_ML_DSA_65,
                &pk_bytes,
                &forged,
                &SigningPayloadHash::from_bytes(msg),
                &[0u8; 16]
            ),
            Err(PqcVerifyError::CryptoVerifyFailed),
            "a well-formed signature that does not verify"
        );
        assert_eq!(
            verify_pqc_auth(
                HYBRID_SCHEME_ID_ED25519_ML_DSA_65,
                &pk_bytes,
                &sig_bytes[1..],
                &SigningPayloadHash::from_bytes(msg),
                &[0u8; 16]
            ),
            Err(PqcVerifyError::DeserializationFailed),
            "a signature that does not parse"
        );
        assert_eq!(
            verify_pqc_auth(
                HYBRID_SCHEME_ID_ED25519_ML_DSA_65,
                &pk_bytes[1..],
                &sig_bytes,
                &SigningPayloadHash::from_bytes(msg),
                &[0u8; 16]
            ),
            Err(PqcVerifyError::DeserializationFailed),
            "a key that does not parse"
        );
        assert_eq!(
            verify_pqc_auth(
                0x7f,
                &pk_bytes,
                &sig_bytes,
                &SigningPayloadHash::from_bytes(msg),
                &[0u8; 16]
            ),
            Err(PqcVerifyError::SchemeMismatch),
            "an unknown scheme"
        );
        // The domain is the function's, not the caller's: a signature made
        // under another surface's domain is not a tx auth.
        let other = scheme
            .sign(&sk, SCHEME_DOMAIN_EMISSION_CLAIM, &msg)
            .unwrap();
        assert_eq!(
            verify_pqc_auth(
                HYBRID_SCHEME_ID_ED25519_ML_DSA_65,
                &pk_bytes,
                &other.to_canonical_bytes().unwrap(),
                &SigningPayloadHash::from_bytes(msg),
                &[0u8; 16]
            ),
            Err(PqcVerifyError::CryptoVerifyFailed),
            "another surface's domain"
        );
    }

    /// SA-R-4 frozen v1 negative control (never regenerated).
    /// `PQC_TEST_VECTOR_001.json` pins a **v1 parallel** signature from the
    /// pre-SA-2 construction. After the version bump, `from_canonical_bytes`
    /// must **reject** it at parse (version byte 1 ≠ `HYBRID_SIG_VERSION` = 2)
    /// — the security boundary of the round, proven by a signature that once
    /// verified and now cannot even be constructed into a `HybridSignature`.
    #[test]
    fn frozen_v1_vector_is_rejected_at_parse() {
        let raw = include_str!("../../../docs/PQC_TEST_VECTOR_001.json");
        let v: Value = serde_json::from_str(raw).unwrap();
        let signature_bytes = from_hex(v["hybrid_signature_hex"].as_str().unwrap());

        // The pinned bytes are a well-formed v1 encoding — the first byte is 1.
        assert_eq!(signature_bytes[0], 1, "fixture must be a v1 signature");
        assert!(
            HybridSignature::from_canonical_bytes(&signature_bytes).is_err(),
            "a v1 parallel signature must be refused at parse under HYBRID_SIG_VERSION=2"
        );
    }

    #[test]
    fn reject_when_ed25519_component_fails() {
        let scheme = scheme();
        let (pk, sk) = kp();
        let msg = b"shekyl hybrid pq signature test";
        let mut sig = scheme.sign(&sk, D, msg).unwrap();
        sig.ed25519[0] ^= 0x01;
        assert!(scheme.verify(&pk, D, msg, &sig).is_err());
    }

    #[test]
    fn reject_when_ml_dsa_component_fails() {
        let scheme = scheme();
        let (pk, sk) = kp();
        let msg = b"shekyl hybrid pq signature test";
        let mut sig = scheme.sign(&sk, D, msg).unwrap();
        sig.ml_dsa[0] ^= 0x01;
        assert!(scheme.verify(&pk, D, msg, &sig).is_err());
    }

    /// The domain binds: a signature made under one surface domain does not
    /// verify under another (SA-R-2).
    #[test]
    fn domain_binds() {
        let scheme = scheme();
        let (pk, sk) = kp();
        let msg = b"cross-surface message";
        let sig = scheme.sign(&sk, SCHEME_DOMAIN_PQC_AUTH_TX, msg).unwrap();
        assert!(
            scheme
                .verify(&pk, SCHEME_DOMAIN_EMISSION_CLAIM, msg, &sig)
                .is_err(),
            "a signature must not verify under a different surface domain"
        );
    }

    /// The ML-DSA half is signed with an empty context and the empty context
    /// is load-bearing (SA-R-3): the same PQ signature does not verify under a
    /// non-empty ctx, so a future edit that passed a ctx would break
    /// verification loudly rather than silently change the security surface.
    #[test]
    fn ml_dsa_empty_ctx_is_pinned() {
        use fips204::traits::{SerDes as _, Verifier as _};
        let (pk, sk) = kp();
        let msg = b"empty-ctx pin";
        let sig = scheme().sign(&sk, D, msg).unwrap();

        // Recompute the inner preimage the PQ half signed and check the ML-DSA
        // component directly: empty ctx verifies, a non-empty ctx does not.
        let inner = hybrid_combiner::preimage(HYBRID_SCHEME_ID_ED25519_ML_DSA_65, D, msg).unwrap();
        let ml_pk_bytes: [u8; ML_DSA_65_PUBLIC_KEY_LENGTH] = pk.ml_dsa.clone().try_into().unwrap();
        let ml_sig: [u8; ML_DSA_65_SIGNATURE_LENGTH] = sig.ml_dsa.clone().try_into().unwrap();
        let ml_pk = ml_dsa_65::PublicKey::try_from_bytes(ml_pk_bytes).unwrap();
        assert!(
            ml_pk.verify(&inner, &ml_sig, &[]),
            "the PQ half must verify under the pinned empty ctx"
        );
        assert!(
            !ml_pk.verify(&inner, &ml_sig, b"x"),
            "the PQ half must NOT verify under a non-empty ctx — empty ctx is load-bearing"
        );
    }

    /// Empty scheme domain is refuse-not-abort: cSHAKE would assert on empty
    /// customization; the consensus API maps that to `InvalidInput`.
    #[test]
    fn empty_domain_is_refused() {
        let (pk, sk) = kp();
        let msg = b"no-domain";
        assert!(
            matches!(
                scheme().sign(&sk, b"", msg),
                Err(CryptoError::InvalidInput(_))
            ),
            "sign must refuse an empty domain"
        );
        let sig = scheme().sign(&sk, D, msg).unwrap();
        assert!(
            matches!(
                scheme().verify(&pk, b"", msg, &sig),
                Err(CryptoError::InvalidInput(_))
            ),
            "verify must refuse an empty domain"
        );
    }

    /// A v1-style *parallel* signature (both halves over the bare message)
    /// fails v2 nested verification even with the version byte forced to 2 —
    /// the cryptographic backstop behind the parse-time gate. The PQ half
    /// signed the bare message, not `preimage`, so the nested check rejects it.
    #[test]
    fn parallel_signature_fails_nested_verify() {
        use ed25519_dalek::{Signer as _, SigningKey};
        use fips204::traits::{SerDes as _, Signer as _};
        let (pk, sk) = kp();
        let msg = b"parallel forgery attempt";

        // Hand-build the legacy parallel construction: both halves sign `msg`.
        let ed_secret: [u8; ED25519_SECRET_KEY_LENGTH] = sk.ed25519.clone().try_into().unwrap();
        let ml_secret: [u8; ML_DSA_65_SECRET_KEY_LENGTH] = sk.ml_dsa.clone().try_into().unwrap();
        let ed_key = SigningKey::from_bytes(&ed_secret);
        let ml_key = ml_dsa_65::PrivateKey::try_from_bytes(ml_secret).unwrap();
        let parallel = HybridSignature {
            ed25519: ed_key.sign(msg).to_bytes().to_vec(),
            ml_dsa: ml_key.try_sign(msg, &[]).unwrap().to_vec(),
        };
        assert!(
            scheme().verify(&pk, D, msg, &parallel).is_err(),
            "a parallel signature must fail nested verification"
        );
    }

    #[test]
    fn public_key_canonical_roundtrip() {
        let (pk, _) = kp();
        let encoded = pk.to_canonical_bytes().unwrap();
        let decoded = HybridPublicKey::from_canonical_bytes(&encoded).unwrap();
        assert_eq!(pk.ed25519, decoded.ed25519);
        assert_eq!(pk.ml_dsa, decoded.ml_dsa);
    }

    #[test]
    fn signature_canonical_roundtrip() {
        let scheme = scheme();
        let (_, sk) = kp();
        let msg = b"canonical signature roundtrip";
        let sig = scheme.sign(&sk, D, msg).unwrap();
        let encoded = sig.to_canonical_bytes().unwrap();
        let decoded = HybridSignature::from_canonical_bytes(&encoded).unwrap();
        assert_eq!(sig.ed25519, decoded.ed25519);
        assert_eq!(sig.ml_dsa, decoded.ml_dsa);
    }

    #[test]
    fn secret_key_canonical_roundtrip() {
        let (_, sk) = kp();
        let encoded = sk.to_canonical_bytes().unwrap();
        let decoded = HybridSecretKey::from_canonical_bytes(&encoded).unwrap();
        assert_eq!(sk.ed25519, decoded.ed25519);
        assert_eq!(sk.ml_dsa, decoded.ml_dsa);
    }

    #[test]
    fn malformed_public_key_rejected() {
        let (pk, _) = kp();
        let mut encoded = pk.to_canonical_bytes().unwrap();
        encoded[4] = 0; // corrupt encoded ed25519 length field
        assert!(HybridPublicKey::from_canonical_bytes(&encoded).is_err());
    }

    #[test]
    fn malformed_signature_length_rejected() {
        let sig = HybridSignature {
            ed25519: vec![0u8; ED25519_SIGNATURE_LENGTH - 1],
            ml_dsa: vec![0u8; ML_DSA_65_SIGNATURE_LENGTH],
        };
        assert!(sig.validate().is_err());
    }
}
