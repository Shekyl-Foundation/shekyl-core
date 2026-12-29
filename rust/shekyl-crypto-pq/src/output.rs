// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Two-component output construction and scanning.
//!
//! Implements the canonical Shekyl V3 output key derivation:
//!
//! ```text
//! Construction (sender):
//!   ephemeral_x25519_sk, combined_ss, kem_ct = HybridKEM.Encap(recipient_pk)
//!   secrets = derive_output_secrets(combined_ss, output_index)
//!   O = ho*G + B + y*T
//!   C = z*G + amount*H
//!   enc_amount = amount_le XOR k_amount[..8]
//!   pqc_kp = ML-DSA-65.KeyGen(ml_dsa_seed)
//!   pqc_leaf = { CM = H_ℓ(hybrid_pk)·G_k + r·J,                                     (PL-D3)
//!                record = cSHAKE256(pk ‖ a ‖ amount_le_u64 ‖ r_h) }   a = the recipient's claim anchor (PL-D3a, OKC-D2)
//!
//! Scanning (recipient, FA-6):
//!   ml_kem_ss = ML-KEM.Decap(ml_kem_dk, kem_ct.ml_kem)  [every output]
//!   view_tag pre-filter check (ml_kem_ss)
//!   x25519_ss = X25519(sk, kem_ct.x25519)  [on tag match]
//!   combined_ss = combine(x25519_ss, ml_kem_ss)
//!   secrets = derive_output_secrets(combined_ss, output_index)
//!   verify amount_tag
//!   recover amount = decrypt(enc_amount, k_amount)
//!   verify O == ho*G + B + y*T
//!   verify C == z*G + amount*H
//! ```
//!
//! A caller that needs only the key image uses
//! [`crate::held_key_image`]: one ML-KEM decapsulation, the view tag, and
//! `O = ho·G + B + y·T`. The amount, the commitment and the ML-DSA key
//! belong to the scan, not to the image.

use crate::secret_scalar::canonical_secret_scalar;
use curve25519_dalek::{
    constants::{ED25519_BASEPOINT_POINT as G, X25519_BASEPOINT},
    edwards::{CompressedEdwardsY, EdwardsPoint},
    montgomery::MontgomeryPoint,
    scalar::Scalar,
};
use fips203::{
    ml_kem_768,
    traits::{Decaps, Encaps, SerDes},
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use shekyl_curve_generators::{H, T};
use shekyl_network::envelope::Framed64;

#[cfg(test)]
thread_local! {
    /// Set by `ml_kem_decap_prefilter_with_dk` when a tag mismatch runs an
    /// explicit `ml_kem_ss` wipe before returning [`Prefilter::NotForThisKey`]
    /// (test-only observability). Per thread: the decapsulation runs on the
    /// test's own thread, so tests running in parallel each see only their
    /// own calls.
    static ML_KEM_SS_WIPED_ON_PREFILTER_REJECT: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn reset_ml_kem_ss_wipe_probe() {
    ML_KEM_SS_WIPED_ON_PREFILTER_REJECT.with(|wiped| wiped.set(false));
}

#[cfg(test)]
pub(crate) fn ml_kem_ss_wiped_on_last_prefilter_reject() -> bool {
    ML_KEM_SS_WIPED_ON_PREFILTER_REJECT.with(std::cell::Cell::get)
}

/// How many wrong KEM keys a view-tag test draws before it requires a miss.
///
/// A wrong key misses the 1-byte tag about 255 times in 256, so the chance
/// that every one of these samples collides is negligible.
#[cfg(test)]
pub(crate) const VIEW_TAG_MISS_SAMPLES: usize = 64;

use crate::claim_key::ClaimAnchor;
use crate::derivation::{
    derive_kem_seed, derive_output_opening, derive_output_secrets, derive_view_tag_prefilter,
    keygen_from_seed, OutputSecrets,
};
use crate::kem::MlKemDecapsKey;
use crate::kem::{
    combine_shared_secrets, SharedSecret, ML_KEM_768_CT_LEN, ML_KEM_768_DK_LEN, ML_KEM_768_EK_LEN,
    SHARED_SECRET_LEN,
};
use crate::keys::{prime_order_edwards, SpendPublicKey};
use crate::label::{decrypt_label_plaintext, encrypt_label_plaintext, sentinel_plaintext};
use crate::leaf_commitment::{
    pqc_leaf_opening, PqcLeafCommitment, PqcLeafEntry, PqcLeafOpening, PQC_LEAF_POINT_LEN,
};
use crate::output_mask::OutputMask;
use crate::output_order::OutputPosition;
use crate::recipient::SoloRecipient;
use crate::tx_key::TxKey;
use crate::CryptoError;

pub use crate::encrypted_output_field::EncryptedOutputField;

/// All data produced by output construction that the sender needs to build the tx.
#[derive(ZeroizeOnDrop)]
pub struct OutputData {
    /// Compressed output public key O = ho*G + B + y*T.
    #[zeroize(skip)]
    pub output_key: [u8; 32],
    /// Compressed Pedersen commitment C = z*G + amount*H.
    #[zeroize(skip)]
    pub commitment: [u8; 32],
    /// Encrypted amount (ciphertext ‖ tag), assembled at construction.
    ///
    /// **`pub(crate)` is load-bearing, not stylistic.** The field *is* an
    /// [`EncryptedOutputField`], so there is no 8+1 pair a late accessor
    /// could re-wrap after a constant overwrite. Keeping it crate-private
    /// additionally stops a field taken from one output being written onto
    /// another, and makes `OutputData` non-literal-constructible
    /// from outside the crate (`E0451`). Read access is unaffected: see the
    /// `*_bytes()` / `*_tag()` / `*_wire()` accessors. `tests/trybuild/`
    /// attempts the remaining forgeries from outside the crate.
    #[zeroize(skip)]
    pub(crate) enc_amount: EncryptedOutputField,
    /// Encrypted label (ciphertext ‖ tag), assembled at construction.
    /// Sentinel plaintext at V3.0 launch. Same visibility contract as
    /// [`Self::enc_amount`].
    #[zeroize(skip)]
    pub(crate) enc_label: EncryptedOutputField,
    /// ML-KEM-keyed view tag for scanner pre-filtering (wire: `view_tag`).
    #[zeroize(skip)]
    pub view_tag_prefilter: u8,
    /// Ephemeral X25519 public key (part of KEM ciphertext).
    #[zeroize(skip)]
    pub kem_ciphertext_x25519: [u8; 32],
    /// ML-KEM-768 ciphertext (part of KEM ciphertext).
    #[zeroize(skip)]
    pub kem_ciphertext_ml_kem: Vec<u8>,
    /// ML-DSA-65 public key for this output.
    #[zeroize(skip)]
    pub pqc_public_key: Vec<u8>,
    /// The PQC leaf commitment `CM ‖ record` published in `tx_extra` `0x07`, with
    /// its blinds (`PL-D3`, `PL-D3a`). `CM`'s x-coordinate is the leaf's 4th scalar.
    pub pqc_leaf: PqcLeafCommitment,
    /// HKDF-derived y scalar (sender keeps for coinbase self-spend).
    pub y: [u8; 32],
    /// HKDF-derived commitment mask z.
    pub z: [u8; 32],
    /// HKDF-derived amount encryption key.
    pub k_amount: [u8; 32],
    /// HKDF-derived label encryption key.
    pub k_label: [u8; 32],
}

impl OutputData {
    /// The output's commitment mask `z`, as the scalar it was derived as.
    #[must_use]
    pub fn commitment_mask(&self) -> OutputMask {
        OutputMask::from_derived(&self.z)
    }

    /// The raw `enc_label` ciphertext, without its tag.
    ///
    /// Read-only by construction: the field behind it is `pub(crate)` so that
    /// no code outside this crate can overwrite it with another output's
    /// field. Reading was never the hazard. Returned by value
    /// because `[u8; 8]` is `Copy` and eight bytes; assignment sites take
    /// the array, scan sites take `&` of the temporary.
    #[must_use]
    pub const fn enc_label_bytes(&self) -> [u8; 8] {
        *self.enc_label.ciphertext()
    }

    /// The HKDF-derived label tag.
    #[must_use]
    pub const fn label_tag(&self) -> u8 {
        self.enc_label.tag()
    }

    /// The raw `enc_amount` ciphertext, without its tag.
    #[must_use]
    pub const fn enc_amount_bytes(&self) -> [u8; 8] {
        *self.enc_amount.ciphertext()
    }

    /// The HKDF-derived amount tag.
    #[must_use]
    pub const fn amount_tag(&self) -> u8 {
        self.enc_amount.tag()
    }

    /// The `enc_label` wire field, assembled at construction.
    ///
    /// With the group output's own `enc_label_wire`, the only way to obtain
    /// an [`EncryptedOutputField`] for a label, which is what makes an
    /// unencrypted one unrepresentable; the type's own documentation lists
    /// every route.
    #[must_use]
    pub const fn enc_label_wire(&self) -> EncryptedOutputField {
        self.enc_label
    }

    /// The `enc_amount` wire field, assembled at construction.
    #[must_use]
    pub const fn enc_amount_wire(&self) -> EncryptedOutputField {
        self.enc_amount
    }

    /// The public bytes that do not read the amount.
    #[must_use]
    pub(crate) fn amount_independent(&self) -> AmountIndependent<'_> {
        AmountIndependent {
            output_key: &self.output_key,
            view_tag: self.view_tag_prefilter,
            amount_tag: self.enc_amount.tag(),
            enc_label: self.enc_label,
            kem_x25519: &self.kem_ciphertext_x25519,
            kem_ml_kem: &self.kem_ciphertext_ml_kem,
            pqc_leaf_point: &self.pqc_leaf.point,
        }
    }
}

/// The public bytes of one solo output that do not read its amount.
///
/// Borrowed from a built output or from the ahead constructor. The exit-output
/// hash owns the encoding of these bytes; this type does not.
pub(crate) struct AmountIndependent<'a> {
    pub output_key: &'a [u8; 32],
    pub view_tag: u8,
    pub amount_tag: u8,
    pub enc_label: EncryptedOutputField,
    pub kem_x25519: &'a [u8; 32],
    pub kem_ml_kem: &'a [u8],
    /// The leaf point alone: the record reads the amount and the anchor,
    /// so it is not among these bytes.
    pub pqc_leaf_point: &'a [u8; PQC_LEAF_POINT_LEN],
}

// CLIPPY: omitted fields are intentionally redacted (secrets or bulky ciphertexts).
#[allow(clippy::missing_fields_in_debug)]
impl std::fmt::Debug for OutputData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutputData")
            .field("output_key", &self.output_key)
            .field("commitment", &self.commitment)
            .field("amount_tag", &self.enc_amount.tag())
            .field("label_tag", &self.enc_label.tag())
            .field("view_tag_prefilter", &self.view_tag_prefilter)
            .field("y", &"[REDACTED]")
            .field("z", &"[REDACTED]")
            .field("k_amount", &"[REDACTED]")
            .finish()
    }
}

/// Result of scanning an output (recipient-side).
#[derive(ZeroizeOnDrop)]
pub struct ScannedOutput {
    /// HKDF-derived y scalar for the prover.
    pub y: [u8; 32],
    /// HKDF-derived commitment mask z.
    pub z: [u8; 32],
    /// HKDF-derived amount encryption key.
    pub k_amount: [u8; 32],
    /// Decrypted cleartext amount (secret; wiped on drop with the other fields).
    pub amount: u64,
    /// Verified amount tag.
    #[zeroize(skip)]
    pub amount_tag: u8,
    /// Decrypted label plaintext (8 bytes; sentinel = no cooperative label).
    pub label_plaintext: [u8; 8],
    /// Verified label tag.
    #[zeroize(skip)]
    pub label_tag: u8,
    /// ML-DSA-65 public key for this output.
    #[zeroize(skip)]
    pub pqc_public_key: Vec<u8>,
    /// ML-DSA-65 secret key for this output.
    pub pqc_secret_key: Vec<u8>,
    /// The PQC leaf opening the recipient re-derives (`PL-D3`); the entry it
    /// compares with the published `0x07` entry is [`Self::leaf_entry`]
    /// (`PQ_OUTPUT_KEY_CUSTODY.md` §12.5).
    pub pqc_leaf: PqcLeafOpening,
}

impl ScannedOutput {
    /// The `0x07` entry this output should carry if it was built for the
    /// holder of `anchor`, at the amount the scan verified against the
    /// commitment.
    #[must_use]
    pub fn leaf_entry(&self, anchor: &ClaimAnchor) -> PqcLeafEntry {
        self.pqc_leaf.entry_for(anchor, self.amount)
    }
}

// CLIPPY: pqc_public_key intentionally omitted (bulky, derivable from pqc_secret_key).
#[allow(clippy::missing_fields_in_debug)]
impl std::fmt::Debug for ScannedOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScannedOutput")
            .field("amount", &"[REDACTED]")
            .field("amount_tag", &self.amount_tag)
            .field("pqc_leaf_point", &self.pqc_leaf.point)
            .field("y", &"[REDACTED]")
            .field("z", &"[REDACTED]")
            .field("k_amount", &"[REDACTED]")
            .field("pqc_secret_key", &"[REDACTED]")
            .finish()
    }
}

/// Construct a two-component output with deterministic KEM from the
/// transaction key.
///
/// `spend_key` is interpreted as a **compressed Edwards point** (opaque B),
/// not a scalar. This preserves the V4 FROST SAL migration path where B
/// may be a multisig aggregate key unknown to any single party as a scalar.
///
/// KEM encapsulation is deterministic: the transaction key and the
/// output's index, which `position` carries (R-34), and the recipient's
/// public keys determine the X25519 ephemeral key and the ML-KEM
/// ciphertext. The sender re-derives `combined_ss` at proof time from the
/// key it stored ([`TxKey::store`]) and public data
/// ([`TxKey::rederive_combined_ss`]).
pub fn construct_output(
    position: OutputPosition<'_>,
    recipient: SoloRecipient<'_>,
    amount: u64,
) -> Result<OutputData, CryptoError> {
    construct_output_with_label_plaintext(position, recipient, amount, &sentinel_plaintext())
}

/// Like [`construct_output`] but encrypts the supplied 8-byte label plaintext.
///
/// A payment answering a `shekyl:` link's `rid` passes
/// [`crate::label::encode_request_plaintext`] (engine-core's
/// `outbound_label` chooses it); every other output passes the sentinel.
pub fn construct_output_with_label_plaintext(
    position: OutputPosition<'_>,
    recipient: SoloRecipient<'_>,
    amount: u64,
    label_plaintext: &[u8; 8],
) -> Result<OutputData, CryptoError> {
    Ok(solo_output_ahead(position, recipient, label_plaintext)?.with_amount(amount))
}

/// A solo output before its amount: everything the transaction key, the
/// position, the recipient and the label fix. [`Self::with_amount`] adds the
/// commitment, the encrypted amount and the leaf's record, the only three
/// parts that take it. The recipient's claim anchor is held for the record,
/// which reads nothing else that is not here already.
///
/// [`construct_output_with_label_plaintext`] is this and then the amount, so
/// what is computed ahead of an amount ([`Self::amount_independent`]) is what
/// the built output carries: there is one body, not two.
pub(crate) struct SoloOutputAhead {
    core: OutputCoreAhead,
    pqc_public_key: Vec<u8>,
    pqc_leaf: PqcLeafOpening,
    claim_anchor: ClaimAnchor,
}

/// Everything of a solo output that does not take its amount (see
/// [`SoloOutputAhead`]).
pub(crate) fn solo_output_ahead(
    position: OutputPosition<'_>,
    recipient: SoloRecipient<'_>,
    label_plaintext: &[u8; 8],
) -> Result<SoloOutputAhead, CryptoError> {
    let output_index = position.index();
    let view_x25519 = recipient.view_x25519();
    let core = output_core_ahead(
        position,
        &view_x25519,
        recipient.ml_kem_ek(),
        recipient.spend_key(),
        label_plaintext,
    )?;

    // --- PQC keypair ---

    let (pqc_public_key, _pqc_sk) = keygen_from_seed_bytes(&core.secrets.ml_dsa_seed)?;
    let pqc_leaf = compute_pqc_leaf(
        &core.secrets,
        &pqc_public_key,
        &core.combined_ss.0,
        output_index,
    )?;
    Ok(SoloOutputAhead {
        core,
        pqc_public_key,
        pqc_leaf,
        claim_anchor: recipient.claim_anchor(),
    })
}

impl SoloOutputAhead {
    /// The public bytes that do not read the amount.
    pub(crate) fn amount_independent(&self) -> AmountIndependent<'_> {
        AmountIndependent {
            output_key: &self.core.output_key,
            view_tag: self.core.view_tag_prefilter,
            amount_tag: self.core.secrets.amount_tag,
            enc_label: self.core.enc_label,
            kem_x25519: &self.core.kem_ciphertext_x25519,
            kem_ml_kem: &self.core.kem_ciphertext_ml_kem,
            pqc_leaf_point: &self.pqc_leaf.point,
        }
    }

    /// The output, paying `amount`.
    pub(crate) fn with_amount(self, amount: u64) -> OutputData {
        let core = self.core.with_amount(amount);
        OutputData {
            output_key: core.output_key,
            commitment: core.commitment,
            enc_amount: core.enc_amount,
            enc_label: core.enc_label,
            view_tag_prefilter: core.view_tag_prefilter,
            kem_ciphertext_x25519: core.kem_ciphertext_x25519,
            kem_ciphertext_ml_kem: core.kem_ciphertext_ml_kem.clone(),
            pqc_public_key: self.pqc_public_key,
            pqc_leaf: self.pqc_leaf.with_record(&self.claim_anchor, amount),
            y: core.secrets.y,
            z: core.secrets.z,
            k_amount: core.secrets.k_amount,
            k_label: core.secrets.k_label,
        }
    }
}

/// One deterministic hybrid encapsulation to `(x25519_pk, ml_kem_ek)`:
/// the per-recipient seed is [`derive_kem_seed`] over the transaction key,
/// **the recipient's two public keys** and the output index, so two
/// recipients of the same output (a multisig group's members) never share
/// encapsulation randomness — one member's decapsulation reveals nothing
/// about another's ciphertext.
pub(crate) struct Encapsulated {
    /// Ephemeral X25519 public key (the ciphertext's first 32 bytes).
    pub(crate) x25519_ct: [u8; 32],
    /// ML-KEM-768 ciphertext.
    pub(crate) ml_kem_ct: Vec<u8>,
    /// The ML-KEM shared secret alone (the wire view tag is over it only).
    pub(crate) ml_kem_ss: Zeroizing<[u8; 32]>,
    /// The combined shared secret every per-output value derives from.
    pub(crate) combined_ss: SharedSecret,
}

pub(crate) fn encapsulate_deterministic(
    tx_key: &TxKey,
    x25519_pk: &[u8; 32],
    ml_kem_ek: &[u8],
    output_index: u64,
) -> Result<Encapsulated, CryptoError> {
    encapsulate_from(&tx_key.kem_root(), x25519_pk, ml_kem_ek, output_index)
}

/// The encapsulation over a transaction's KEM root (`crate::tx_key`): the
/// sender's ([`encapsulate_deterministic`]) and an outbound proof
/// verifier's ([`rederive_combined_ss`]) are the same derivation.
fn encapsulate_from(
    kem_root: &[u8; 32],
    x25519_pk: &[u8; 32],
    ml_kem_ek: &[u8],
    output_index: u64,
) -> Result<Encapsulated, CryptoError> {
    // The KEM key is parsed once. A low-order X25519 point and an
    // unparseable ML-KEM key are refused before the seed is derived:
    // `derive_kem_seed` accepts any bytes.
    let ek = parse_recipient_kem(x25519_pk, ml_kem_ek)?;

    let per_output_seed = derive_kem_seed(kem_root, x25519_pk, ml_kem_ek, output_index);

    // `eph_scalar` is the per-output X25519 ephemeral secret (sender side) and
    // `x25519_raw_ss` the raw ECDH shared secret; both are secret-derived and
    // wrapped in `Zeroizing` so their limbs wipe on drop / early `Err`. `Scalar`
    // and `MontgomeryPoint` impl `Zeroize` (the `zeroize` feature, enabled in
    // this crate's `Cargo.toml`) but not `ZeroizeOnDrop`.
    let x25519_eph_secret_bytes: Zeroizing<[u8; 32]> = Zeroizing::new(
        per_output_seed[..32]
            .try_into()
            .expect("per_output_seed is 64 bytes"),
    );
    let eph_scalar = Zeroizing::new(Scalar::from_bytes_mod_order(*x25519_eph_secret_bytes));
    let eph_mont_pub = *eph_scalar * X25519_BASEPOINT;
    // `parse_recipient_kem` refused a low-order point, so this product is
    // a shared secret and not a fixed value.
    let recipient_mont = MontgomeryPoint(*x25519_pk);
    let x25519_raw_ss = Zeroizing::new(*eph_scalar * recipient_mont);

    let ml_kem_encaps_seed: [u8; 32] = per_output_seed[32..64]
        .try_into()
        .expect("per_output_seed is 64 bytes");
    let (ml_ss, ml_ct) = ek.encaps_from_seed(&ml_kem_encaps_seed);

    let ml_kem_ss = Zeroizing::new(ml_ss.into_bytes());
    let combined_ss = combine_shared_secrets(&x25519_raw_ss.0, &*ml_kem_ss)?;
    Ok(Encapsulated {
        x25519_ct: eph_mont_pub.0,
        ml_kem_ct: ml_ct.into_bytes().to_vec(),
        ml_kem_ss,
        combined_ss,
    })
}

/// What every two-component output shares, solo or multisig: the
/// encapsulation to the recipient's KEM key, the per-output secrets, the
/// output key `O = ho·G + B + y·T`, the commitment and the two encrypted
/// fields. The PQC leaf is the caller's: a solo output commits to its own
/// per-output key, a multisig output to its container's committed form.
pub(crate) struct OutputCore {
    pub(crate) output_key: [u8; 32],
    pub(crate) commitment: [u8; 32],
    pub(crate) enc_amount: EncryptedOutputField,
    pub(crate) enc_label: EncryptedOutputField,
    pub(crate) view_tag_prefilter: u8,
    pub(crate) kem_ciphertext_x25519: [u8; 32],
    pub(crate) kem_ciphertext_ml_kem: Vec<u8>,
    pub(crate) combined_ss: SharedSecret,
    pub(crate) secrets: OutputSecrets,
}

pub(crate) fn construct_output_core(
    position: OutputPosition<'_>,
    x25519_pk: &[u8; 32],
    ml_kem_ek: &[u8],
    spend_key: &[u8; 32],
    amount: u64,
    label_plaintext: &[u8; 8],
) -> Result<OutputCore, CryptoError> {
    Ok(
        output_core_ahead(position, x25519_pk, ml_kem_ek, spend_key, label_plaintext)?
            .with_amount(amount),
    )
}

/// An [`OutputCore`] before its amount: the encapsulation, the per-output
/// secrets, the output key, the view tag and the encrypted label. None of
/// them reads the amount; [`Self::with_amount`] adds the two fields that do.
pub(crate) struct OutputCoreAhead {
    output_key: [u8; 32],
    enc_label: EncryptedOutputField,
    view_tag_prefilter: u8,
    kem_ciphertext_x25519: [u8; 32],
    kem_ciphertext_ml_kem: Vec<u8>,
    combined_ss: SharedSecret,
    secrets: OutputSecrets,
}

/// Everything of an output's core that does not take its amount.
fn output_core_ahead(
    position: OutputPosition<'_>,
    x25519_pk: &[u8; 32],
    ml_kem_ek: &[u8],
    spend_key: &[u8; 32],
    label_plaintext: &[u8; 8],
) -> Result<OutputCoreAhead, CryptoError> {
    let tx_key = position.tx_key();
    let output_index = position.index();
    // The spend point. The KEM key is parsed by the encapsulation below,
    // the same parse [`check_recipient_keys`] makes.
    let b_point = recipient_spend_point(spend_key)?;

    // --- Deterministic KEM encapsulation from tx_key ---

    let encapsulated = encapsulate_deterministic(tx_key, x25519_pk, ml_kem_ek, output_index)?;
    let view_tag_prefilter = derive_view_tag_prefilter(&encapsulated.ml_kem_ss, output_index);
    let combined_ss = encapsulated.combined_ss;

    // --- Output secrets derivation ---

    let secrets: OutputSecrets = derive_output_secrets(&combined_ss.0, output_index);

    // `ho` and `y` are per-output secret scalars derived from the combined
    // shared secret; `Zeroizing` wipes their limbs on drop (`Scalar` is
    // `Zeroize` but not `ZeroizeOnDrop`).
    let ho: Zeroizing<Scalar> =
        canonical_secret_scalar(&secrets.ho).expect("ho from wide_reduce is always canonical");
    let y_scalar: Zeroizing<Scalar> =
        canonical_secret_scalar(&secrets.y).expect("y from wide_reduce is always canonical");

    // --- Output key: O = ho*G + B + y*T ---

    let output_point = (G * *ho) + b_point + (*T * *y_scalar);
    if !output_point.is_torsion_free() {
        return Err(CryptoError::KeyGenerationFailed(
            "constructed O is not in prime-order subgroup".into(),
        ));
    }
    let output_key = output_point.compress().to_bytes();

    // --- Label encryption ---

    let enc_label = encrypt_label_plaintext(label_plaintext, &secrets.k_label);

    Ok(OutputCoreAhead {
        output_key,
        enc_label: EncryptedOutputField::assemble(enc_label, secrets.label_tag),
        view_tag_prefilter,
        kem_ciphertext_x25519: encapsulated.x25519_ct,
        kem_ciphertext_ml_kem: encapsulated.ml_kem_ct,
        combined_ss,
        secrets,
    })
}

impl OutputCoreAhead {
    /// The core, paying `amount`: the commitment and the encrypted amount.
    fn with_amount(self, amount: u64) -> OutputCore {
        let secrets = self.secrets;
        // `z` is a per-output secret scalar; `Zeroizing` wipes its limbs.
        let z_scalar: Zeroizing<Scalar> =
            canonical_secret_scalar(&secrets.z).expect("z from wide_reduce is always canonical");

        // --- Pedersen commitment: C = z*G + amount*H ---

        // `amount_scalar` carries the cleartext amount; `Zeroizing` wipes its limbs.
        let amount_scalar = Zeroizing::new(Scalar::from(amount));
        let commitment_point = (G * *z_scalar) + (*H * *amount_scalar);
        let commitment = commitment_point.compress().to_bytes();

        // --- Amount encryption ---

        // `amount_le` is the cleartext amount being sent — a secret; `Zeroizing`
        // wipes it on drop.
        let amount_le = Zeroizing::new(amount.to_le_bytes());
        let mut enc_amount = [0u8; 8];
        for i in 0..8 {
            enc_amount[i] = amount_le[i] ^ secrets.k_amount[i];
        }

        OutputCore {
            output_key: self.output_key,
            commitment,
            enc_amount: EncryptedOutputField::assemble(enc_amount, secrets.amount_tag),
            enc_label: self.enc_label,
            view_tag_prefilter: self.view_tag_prefilter,
            kem_ciphertext_x25519: self.kem_ciphertext_x25519,
            kem_ciphertext_ml_kem: self.kem_ciphertext_ml_kem,
            combined_ss: self.combined_ss,
            secrets,
        }
    }
}

/// Re-decapsulate a hybrid X25519 + ML-KEM-768 ciphertext, returning the
/// 64-byte combined shared secret.
///
/// This is the cryptographic re-decap primitive that the engine's
/// deterministic-handle pathway (per `STAGE_1_PR_3_KEY_ENGINE.md` §7.12 and
/// `STAGE_1_PR_3_MIGRATION_PLAN.md` §3.2) calls to re-derive output secrets
/// from a stored [`crate::kem::HybridCiphertext`] plus the wallet's private
/// view material — without re-running the scan-time ownership confirmations
/// (Edwards-curve `O ?= ho*G + B + y*T` verification, amount-tag check,
/// commitment verification, PQC keypair regeneration). Those steps are
/// scan-time-only and have no purpose on the re-decap path for outputs the
/// wallet has already determined to be its own.
///
/// # Security properties
///
/// - **Low-order Montgomery rejection.** `kem_ct_x25519` is treated as
///   attacker-controlled (it arrived from `tx_extra` on a network
///   transaction); without the explicit low-order check,
///   `view_scalar * low_order_point` would leak `view_scalar mod 8`.
/// - **Constant-time scalar mult.** `curve25519-dalek`'s
///   `Scalar * MontgomeryPoint` is constant-time by construction.
/// - **Standardised primitives.** ML-KEM-768 decapsulation is FIPS-203
///   (`fips203` crate); HKDF combine is HKDF-SHA-512 with the canonical
///   [`KEM_DOMAIN_SALT`] (the project's pinned domain separator for hybrid
///   KEM secret combination, defined in [`crate::kem`]).
///
/// [`KEM_DOMAIN_SALT`]: crate::kem::KEM_DOMAIN_SALT
/// - **Output is `Zeroize`-bearing.** [`SharedSecret`] wipes its 64-byte
///   inner buffer on drop.
///
/// # Inputs
///
/// - `view_x25519_sk`: the wallet's X25519 view secret (per the project's
///   view-key derivation, this is the Ed25519 view secret reduced mod ℓ;
///   the X25519 secret is the same scalar).
/// - `ml_kem_dk`: the wallet's ML-KEM-768 decapsulation key
///   (`ML_KEM_768_DK_LEN` bytes; longer/shorter inputs are rejected).
/// - `kem_ct_x25519`: the on-chain X25519 ephemeral public key (32 bytes;
///   network-attacker-controlled).
/// - `kem_ct_ml_kem`: the on-chain ML-KEM-768 ciphertext
///   (`ML_KEM_768_CT_LEN` bytes; longer/shorter inputs are rejected).
///
/// # Errors
///
/// Returns [`CryptoError::LowOrderPoint`] if `kem_ct_x25519` is a low-order
/// Montgomery point.
/// Returns [`CryptoError::InvalidKeyMaterial`] if `ml_kem_dk` is the wrong
/// length.
/// Returns [`CryptoError::DecapsulationFailed`] for malformed
/// `kem_ct_ml_kem`, malformed decap key bytes, or ML-KEM-768 decap rejection.
///
/// # Companion: [`scan_output_recover`]
///
/// `scan_output_recover` runs the full scan pipeline (view-tag pre-filter,
/// re-decap, output-secrets derivation, Edwards-curve verification, amount
/// decryption, PQC keypair regeneration). Its X25519+ML-KEM+combine
/// sub-chain is exactly this function's body — internally,
/// `scan_output_recover` and `recover_combined_ss` share a private
/// `decap_ml_kem_and_combine` helper in this module so that any future
/// change to the chain lands in one place.
pub fn recover_combined_ss(
    view_x25519_sk: &[u8; 32],
    ml_kem_dk: &[u8],
    kem_ct_x25519: &[u8; 32],
    kem_ct_ml_kem: &[u8],
) -> Result<SharedSecret, CryptoError> {
    let x25519_raw_ss = x25519_shared_secret(view_x25519_sk, kem_ct_x25519)?;
    decap_ml_kem_and_combine(&x25519_raw_ss.0, ml_kem_dk, kem_ct_ml_kem)
}

/// X25519 of the view secret against the on-chain ephemeral point.
///
/// The scalar is [`crate::montgomery::ed25519_sk_as_montgomery_scalar`]'s
/// unclamped reading of the view secret, the one place it is formed. A
/// low-order ephemeral point is rejected before the multiplication. The
/// scalar and the shared secret are `Zeroizing`, so an early return wipes
/// them (`Scalar` and `MontgomeryPoint` are `Zeroize` but not `ZeroizeOnDrop`).
pub(crate) fn x25519_shared_secret(
    view_x25519_sk: &[u8; 32],
    kem_ct_x25519: &[u8; 32],
) -> Result<Zeroizing<MontgomeryPoint>, CryptoError> {
    let view_scalar = Zeroizing::new(crate::montgomery::ed25519_sk_as_montgomery_scalar(
        view_x25519_sk,
    ));
    let eph_mont = MontgomeryPoint(*kem_ct_x25519);
    if crate::montgomery::is_low_order_montgomery(&eph_mont) {
        return Err(CryptoError::LowOrderPoint);
    }
    Ok(Zeroizing::new(*view_scalar * eph_mont))
}

/// ML-KEM-768 decapsulation followed by HKDF-SHA-512 combine with a
/// caller-provided X25519 ECDH output.
///
/// Internal helper for the X25519 + ML-KEM + combine chain shared between
/// [`recover_combined_ss`] and [`scan_output_recover`]. Kept private to
/// `output.rs` so the chain has a single canonical implementation; public
/// callers go through [`recover_combined_ss`].
fn decap_ml_kem_and_combine(
    x25519_ss: &[u8; 32],
    ml_kem_dk: &[u8],
    kem_ct_ml_kem: &[u8],
) -> Result<SharedSecret, CryptoError> {
    if ml_kem_dk.len() != ML_KEM_768_DK_LEN {
        return Err(CryptoError::InvalidKeyMaterial);
    }
    if kem_ct_ml_kem.len() != ML_KEM_768_CT_LEN {
        return Err(CryptoError::DecapsulationFailed(
            "invalid ML-KEM ciphertext length".into(),
        ));
    }

    let dk_bytes: [u8; ML_KEM_768_DK_LEN] = ml_kem_dk
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyMaterial)?;
    let dk = ml_kem_768::DecapsKey::try_from_bytes(dk_bytes)
        .map_err(|e| CryptoError::MalformedDecapsKey(e.into()))?;

    let ct_bytes: [u8; ML_KEM_768_CT_LEN] = kem_ct_ml_kem
        .try_into()
        .map_err(|_| CryptoError::DecapsulationFailed("invalid ciphertext".into()))?;
    let ct = ml_kem_768::CipherText::try_from_bytes(ct_bytes)
        .map_err(|e| CryptoError::DecapsulationFailed(format!("invalid ciphertext: {e}")))?;

    let ml_ss = dk
        .try_decaps(&ct)
        .map_err(|e| CryptoError::DecapsulationFailed(format!("ML-KEM-768 decaps: {e}")))?;
    let ml_ss_bytes = Zeroizing::new(ml_ss.into_bytes());

    combine_shared_secrets(x25519_ss, &*ml_ss_bytes)
}

/// What one ML-KEM decapsulation said about the view tag.
///
/// A tag miss is not a decapsulation failure: the ciphertext opened, and it
/// is not this key's. The shared secret is wiped before
/// [`NotForThisKey`](Self::NotForThisKey) (FA-6: the miss is the common
/// path, so an early return must not leave it).
pub(crate) enum Prefilter {
    Matched(Zeroizing<[u8; 32]>),
    NotForThisKey,
}

/// ML-KEM decap + FA-6 pre-filter tag compare (universal scan path).
///
/// `ml_kem_ss` is held in `Zeroizing<[u8; 32]>` for the whole function. On tag
/// mismatch the buffer is explicitly zeroized before [`Prefilter::NotForThisKey`].
pub(crate) fn ml_kem_decap_prefilter_with_dk(
    ml_kem_dk: &ml_kem_768::DecapsKey,
    kem_ct_ml_kem: &[u8],
    view_tag_on_chain: u8,
    output_index: u64,
) -> Result<Prefilter, CryptoError> {
    if kem_ct_ml_kem.len() != ML_KEM_768_CT_LEN {
        return Err(CryptoError::DecapsulationFailed(
            "invalid ML-KEM ciphertext length".into(),
        ));
    }

    let ct_bytes: [u8; ML_KEM_768_CT_LEN] = kem_ct_ml_kem
        .try_into()
        .map_err(|_| CryptoError::DecapsulationFailed("invalid ciphertext".into()))?;
    let ct = ml_kem_768::CipherText::try_from_bytes(ct_bytes)
        .map_err(|e| CryptoError::DecapsulationFailed(format!("invalid ciphertext: {e}")))?;

    let ml_ss = ml_kem_dk
        .try_decaps(&ct)
        .map_err(|e| CryptoError::DecapsulationFailed(format!("ML-KEM-768 decaps: {e}")))?;
    let mut ml_ss_bytes = Zeroizing::new(ml_ss.into_bytes());

    let expected = derive_view_tag_prefilter(&ml_ss_bytes, output_index);
    if expected != view_tag_on_chain {
        ml_ss_bytes.zeroize();
        #[cfg(test)]
        ML_KEM_SS_WIPED_ON_PREFILTER_REJECT.with(|wiped| wiped.set(true));
        return Ok(Prefilter::NotForThisKey);
    }

    Ok(Prefilter::Matched(ml_ss_bytes))
}

/// The scan's name for a view-tag miss. [`scan_output`] and its tests match
/// this text. [`crate::held_key_image`] reads [`Prefilter`] and does not.
const VIEW_TAG_MISS: &str = "view tag pre-filter mismatch — output not for this key";

/// ML-KEM decap + FA-6 pre-filter using a parsed decapsulation key (batch scan).
///
/// A tag miss is [`CryptoError::DecapsulationFailed`] with the scan's
/// "view tag pre-filter mismatch" message. A malformed ciphertext stays
/// `Err` of its own.
pub fn ml_kem_decap_prefilter_with_parsed_dk(
    ml_kem_dk: &MlKemDecapsKey,
    kem_ct_ml_kem: &[u8],
    view_tag_on_chain: u8,
    output_index: u64,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    match ml_kem_decap_prefilter_with_dk(
        ml_kem_dk.as_decaps_key(),
        kem_ct_ml_kem,
        view_tag_on_chain,
        output_index,
    )? {
        Prefilter::Matched(shared_secret) => Ok(shared_secret),
        Prefilter::NotForThisKey => Err(CryptoError::DecapsulationFailed(VIEW_TAG_MISS.into())),
    }
}

/// A recipient's spend key as a prime-order point:
/// [`CryptoError::InvalidKeyMaterial`] for bytes that do not decompress,
/// the identity, or a point with a small-order component.
pub(crate) fn recipient_spend_point(spend_key: &[u8; 32]) -> Result<EdwardsPoint, CryptoError> {
    SpendPublicKey::from_canonical_bytes(*spend_key).prime_order_point()
}

/// The recipient's KEM key as the encapsulation key an output is paid to.
///
/// Length, the X25519 low-order refusal and the ML-KEM parse live here.
/// The payee check and the encapsulation both call it, so a key one accepts
/// is a key the other encapsulates to. Low order is refused before the
/// ML-KEM parse: that is the order construction reports.
///
/// # Errors
///
/// - [`CryptoError::InvalidKeyMaterial`]: `ml_kem_ek` is not
///   [`ML_KEM_768_EK_LEN`] bytes.
/// - [`CryptoError::LowOrderPoint`]: the X25519 key has low order, so
///   every shared secret with it is fixed.
/// - [`CryptoError::EncapsulationFailed`]: the ML-KEM-768 key does not
///   parse.
pub(crate) fn parse_recipient_kem(
    x25519_pk: &[u8; 32],
    ml_kem_ek: &[u8],
) -> Result<ml_kem_768::EncapsKey, CryptoError> {
    let ek_bytes = <[u8; ML_KEM_768_EK_LEN]>::try_from(ml_kem_ek)
        .map_err(|_| CryptoError::InvalidKeyMaterial)?;
    if crate::montgomery::is_low_order_montgomery(&MontgomeryPoint(*x25519_pk)) {
        return Err(CryptoError::LowOrderPoint);
    }
    ml_kem_768::EncapsKey::try_from_bytes(ek_bytes)
        .map_err(|e| CryptoError::EncapsulationFailed(format!("invalid encap key: {e}")))
}

/// Whether an output can be built to these recipient keys: exactly the
/// refusals [`construct_output`] makes on its keys, in its order, whatever
/// the transaction key. A sender checks a payee here before it selects
/// inputs or proves anything.
///
/// # Errors
///
/// - [`CryptoError::InvalidKeyMaterial`]: the spend key is not a
///   prime-order point, or the ML-KEM-768 key is not
///   [`ML_KEM_768_EK_LEN`] bytes.
/// - [`CryptoError::LowOrderPoint`]: the X25519 key has low order, so
///   every shared secret with it is fixed.
/// - [`CryptoError::EncapsulationFailed`]: the ML-KEM-768 key does not
///   parse.
pub fn check_recipient_keys(
    spend_key: &[u8; 32],
    x25519_pk: &[u8; 32],
    ml_kem_ek: &[u8],
) -> Result<(), CryptoError> {
    recipient_spend_point(spend_key)?;
    parse_recipient_kem(x25519_pk, ml_kem_ek)?;
    Ok(())
}

/// Decompress `hp_of_output` and require a prime-order point.
pub(crate) fn decompress_hp(hp_of_output: &[u8; 32]) -> Result<EdwardsPoint, CryptoError> {
    let point = CompressedEdwardsY(*hp_of_output)
        .decompress()
        .ok_or(CryptoError::InvalidKeyMaterial)?;
    prime_order_edwards(point)
}

/// `I = x · Hp(O)`.
///
/// `x` is the output spend scalar `ho + b`, held as a scalar. This returns
/// only the image. The signing path encodes `x`'s bytes in
/// [`KeyImageResult::spend_secret_x`]; this function does not.
pub(crate) fn image_from_spend_scalar(
    x: &Scalar,
    hp_of_output: &EdwardsPoint,
) -> crate::key_image::KeyImage {
    crate::key_image::KeyImage::from_canonical_bytes((*x * hp_of_output).compress().to_bytes())
}

/// `O == ho·G + B + y·T`.
///
/// `ho` and `y` are the wide-reduced scalars from [`derive_output_opening`].
/// `Zeroizing` wipes their limbs on drop. A spend public that is not an
/// Edwards point is [`CryptoError::InvalidKeyMaterial`]. A point that fails
/// the equation is `Ok(false)`: the output is not this spend key's.
pub(crate) fn output_key_holds(
    ho: &[u8; 32],
    y: &[u8; 32],
    spend_public: &[u8; 32],
    output_key: &[u8; 32],
) -> Result<bool, CryptoError> {
    let spend_public = CompressedEdwardsY(*spend_public)
        .decompress()
        .ok_or(CryptoError::InvalidKeyMaterial)?;
    let ho: Zeroizing<Scalar> =
        canonical_secret_scalar(ho).expect("ho from wide_reduce is always canonical");
    let y: Zeroizing<Scalar> =
        canonical_secret_scalar(y).expect("y from wide_reduce is always canonical");
    let expected: EdwardsPoint = (G * *ho) + spend_public + (*T * *y);
    Ok(expected.compress().to_bytes() == *output_key)
}

/// Scan an output to determine ownership and recover secrets.
///
/// Returns `Err` for outputs that don't belong to this key, or for
/// cryptographic integrity failures. Pre-filter tag mismatch returns after
/// ML-KEM decap (skips X25519 and downstream derivation; not the legacy
/// X25519-only prefilter cost model). Amount-tag mismatch is a loud failure.
///
/// Re-parses `ml_kem_dk` on every call. For batch chain scan, parse once with
/// [`crate::kem::MlKemDecapsKey::from_bytes`] and call
/// [`scan_output_with_ml_kem_dk`].
// CLIPPY: parameters correspond 1:1 to on-chain output fields plus recipient
// keys; bundling into a struct would just move the field list elsewhere.
#[allow(clippy::too_many_arguments)]
pub fn scan_output(
    x25519_sk: &[u8; 32],
    ml_kem_dk: &[u8],
    kem_ct_x25519: &[u8; 32],
    kem_ct_ml_kem: &[u8],
    output_key: &[u8; 32],
    commitment: &[u8; 32],
    enc_amount: &[u8; 8],
    amount_tag_on_chain: u8,
    enc_label: &[u8; 8],
    label_tag_on_chain: u8,
    view_tag_on_chain: u8,
    spend_key: &[u8; 32],
    output_index: u64,
) -> Result<ScannedOutput, CryptoError> {
    let parsed = MlKemDecapsKey::from_bytes(ml_kem_dk)?;
    scan_output_with_ml_kem_dk(
        x25519_sk,
        &parsed,
        kem_ct_x25519,
        kem_ct_ml_kem,
        output_key,
        commitment,
        enc_amount,
        amount_tag_on_chain,
        enc_label,
        label_tag_on_chain,
        view_tag_on_chain,
        spend_key,
        output_index,
    )
}

/// Like [`scan_output`] but reuses a parsed ML-KEM decapsulation key.
#[allow(clippy::too_many_arguments)]
pub fn scan_output_with_ml_kem_dk(
    x25519_sk: &[u8; 32],
    ml_kem_dk: &MlKemDecapsKey,
    kem_ct_x25519: &[u8; 32],
    kem_ct_ml_kem: &[u8],
    output_key: &[u8; 32],
    commitment: &[u8; 32],
    enc_amount: &[u8; 8],
    amount_tag_on_chain: u8,
    enc_label: &[u8; 8],
    label_tag_on_chain: u8,
    view_tag_on_chain: u8,
    spend_key: &[u8; 32],
    output_index: u64,
) -> Result<ScannedOutput, CryptoError> {
    // --- ML-KEM decap + PQ pre-filter (every output) ---

    let ml_ss_bytes = ml_kem_decap_prefilter_with_parsed_dk(
        ml_kem_dk,
        kem_ct_ml_kem,
        view_tag_on_chain,
        output_index,
    )?;

    // --- X25519 ECDH (tag match only) ---

    let x25519_raw_ss = x25519_shared_secret(x25519_sk, kem_ct_x25519)?;
    let combined_ss: SharedSecret = combine_shared_secrets(&x25519_raw_ss.0, &*ml_ss_bytes)?;

    // --- Output secrets derivation ---

    let secrets: OutputSecrets = derive_output_secrets(&combined_ss.0, output_index);

    // --- Amount tag verification (loud failure) ---

    if secrets.amount_tag != amount_tag_on_chain {
        return Err(CryptoError::DecapsulationFailed(
            "amount_tag mismatch — possible KEM ciphertext corruption or tampering".into(),
        ));
    }

    if secrets.label_tag != label_tag_on_chain {
        return Err(CryptoError::DecapsulationFailed(
            "label_tag mismatch — possible KEM ciphertext corruption or tampering".into(),
        ));
    }

    // --- Amount decryption ---

    // `amount_le` is the decrypted cleartext amount — a secret; `Zeroizing`
    // wipes it on drop.
    let mut amount_le = Zeroizing::new([0u8; 8]);
    for i in 0..8 {
        amount_le[i] = enc_amount[i] ^ secrets.k_amount[i];
    }
    let amount = Zeroizing::new(u64::from_le_bytes(*amount_le));

    let label_plaintext = decrypt_label_plaintext(enc_label, &secrets.k_label);

    // --- Output key verification: O == ho*G + B + y*T ---

    if !output_key_holds(&secrets.ho, &secrets.y, spend_key, output_key)? {
        return Err(CryptoError::DecapsulationFailed(
            "output key mismatch — not for this spend key".into(),
        ));
    }

    // `z` is the commitment mask, a per-output secret scalar. `Zeroizing`
    // wipes its limbs on drop (`Scalar` is `Zeroize` but not `ZeroizeOnDrop`).
    let z_scalar: Zeroizing<Scalar> =
        canonical_secret_scalar(&secrets.z).expect("z from wide_reduce is always canonical");

    // --- Commitment verification: C == z*G + amount*H ---

    // `amount_scalar` carries the cleartext amount; `Zeroizing` wipes its limbs.
    let amount_scalar = Zeroizing::new(Scalar::from(*amount));
    let expected_c = (G * *z_scalar) + (*H * *amount_scalar);
    if expected_c.compress().to_bytes() != *commitment {
        return Err(CryptoError::DecapsulationFailed(
            "commitment mismatch — amount or mask corrupted".into(),
        ));
    }

    // --- PQC keypair derivation ---

    let (pqc_pk, pqc_sk) = keygen_from_seed_bytes(&secrets.ml_dsa_seed)?;
    let pqc_leaf = compute_pqc_leaf(&secrets, &pqc_pk, &combined_ss.0, output_index)?;
    Ok(ScannedOutput {
        y: secrets.y,
        z: secrets.z,
        k_amount: secrets.k_amount,
        amount: *amount,
        amount_tag: secrets.amount_tag,
        label_plaintext,
        label_tag: secrets.label_tag,
        pqc_public_key: pqc_pk,
        pqc_secret_key: pqc_sk,
        pqc_leaf,
    })
}

/// Output of `scan_output_recover`: KEM decap + HKDF + amount decryption +
/// recovered spend key B' = O - ho*G - y*T (for subaddress lookup).
/// Does NOT verify the spend key — caller must look up B' in a subaddress
/// table and decide ownership.
///
/// # Zeroization
///
/// `#[derive(ZeroizeOnDrop)]` wipes **every** field on drop with no
/// per-field enumeration. This is deliberate, and replaces a hand-written
/// `Zeroize` that silently omitted `recovered_spend_key`, `amount`,
/// `amount_tag`, `pqc_public_key`, and `h_pqc` — the exact maintenance
/// landmine the derive macro exists to prevent (a field added later is
/// wiped automatically, and a non-`Zeroize` field is a compile error
/// rather than a silent leak).
///
/// The field set spans three secrecy classes and the derive wipes all of
/// them:
/// - **Secrets:** `ho`, `y`, `z`, `k_amount`, `combined_ss`,
///   `pqc_secret_key`, and `amount` (the decrypted cleartext amount).
/// - **Privacy-linkable artifacts:** `recovered_spend_key` (the per-wallet,
///   per-subaddress spend point B') and `h_pqc` — public-ish but a wallet
///   fingerprint if they linger in a core dump or swap.
/// - **Public:** `pqc_public_key`, `amount_tag` — wiped too, because the
///   cost is nil and wiping unconditionally removes the "is this field
///   secret?" judgment from an editable function body.
#[derive(ZeroizeOnDrop)]
pub struct RecoveredOutput {
    pub ho: [u8; 32],
    pub y: [u8; 32],
    pub z: [u8; 32],
    pub k_amount: [u8; 32],
    pub amount: u64,
    pub amount_tag: u8,
    pub label_plaintext: [u8; 8],
    pub label_tag: u8,
    pub recovered_spend_key: [u8; 32],
    pub combined_ss: [u8; 64],
    pub pqc_public_key: Vec<u8>,
    pub pqc_secret_key: Vec<u8>,
    /// The leaf opening the scan re-derives; [`Self::leaf_entry`] is the
    /// entry it makes.
    pub pqc_leaf: PqcLeafOpening,
}

impl RecoveredOutput {
    /// The `0x07` entry this output should carry if it was built for the
    /// holder of `anchor`, at the amount the scan verified against the
    /// commitment (`PQ_OUTPUT_KEY_CUSTODY.md` §12.5).
    #[must_use]
    pub fn leaf_entry(&self, anchor: &ClaimAnchor) -> PqcLeafEntry {
        self.pqc_leaf.entry_for(anchor, self.amount)
    }
}

// CLIPPY: omitted fields are secrets intentionally redacted for safe debug output.
#[allow(clippy::missing_fields_in_debug)]
impl std::fmt::Debug for RecoveredOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveredOutput")
            .field("amount", &"[REDACTED]")
            .field("amount_tag", &self.amount_tag)
            .field("recovered_spend_key", &"[REDACTED]")
            .field("y", &"[REDACTED]")
            .field("z", &"[REDACTED]")
            .finish()
    }
}

/// KEM decap + HKDF + amount verification, returning the recovered spend key
/// `B' = O - ho*G - y*T` for caller-side subaddress lookup.
///
/// This avoids iterating over subaddresses in Rust. The caller checks
/// `B'` against its subaddress table to determine ownership. Commitment
/// verification (`C == z*G + amount*H`) IS performed here.
///
/// Re-parses `ml_kem_dk` on every call. For batch chain scan, use
/// [`scan_output_recover_with_ml_kem_dk`].
// CLIPPY: parameters correspond 1:1 to on-chain output fields plus recipient keys.
#[allow(clippy::too_many_arguments)]
pub fn scan_output_recover(
    x25519_sk: &[u8; 32],
    ml_kem_dk: &[u8],
    kem_ct_x25519: &[u8; 32],
    kem_ct_ml_kem: &[u8],
    output_key: &[u8; 32],
    commitment: &[u8; 32],
    enc_amount: &[u8; 8],
    amount_tag_on_chain: u8,
    enc_label: &[u8; 8],
    label_tag_on_chain: u8,
    view_tag_on_chain: u8,
    output_index: u64,
) -> Result<RecoveredOutput, CryptoError> {
    let parsed = MlKemDecapsKey::from_bytes(ml_kem_dk)?;
    scan_output_recover_with_ml_kem_dk(
        x25519_sk,
        &parsed,
        kem_ct_x25519,
        kem_ct_ml_kem,
        output_key,
        commitment,
        enc_amount,
        amount_tag_on_chain,
        enc_label,
        label_tag_on_chain,
        view_tag_on_chain,
        output_index,
    )
}

/// Like [`scan_output_recover`] but reuses a parsed ML-KEM decapsulation key.
#[allow(clippy::too_many_arguments)]
pub fn scan_output_recover_with_ml_kem_dk(
    x25519_sk: &[u8; 32],
    ml_kem_dk: &MlKemDecapsKey,
    kem_ct_x25519: &[u8; 32],
    kem_ct_ml_kem: &[u8],
    output_key: &[u8; 32],
    commitment: &[u8; 32],
    enc_amount: &[u8; 8],
    amount_tag_on_chain: u8,
    enc_label: &[u8; 8],
    label_tag_on_chain: u8,
    view_tag_on_chain: u8,
    output_index: u64,
) -> Result<RecoveredOutput, CryptoError> {
    let ml_ss_bytes = ml_kem_decap_prefilter_with_parsed_dk(
        ml_kem_dk,
        kem_ct_ml_kem,
        view_tag_on_chain,
        output_index,
    )?;

    let x25519_raw_ss = x25519_shared_secret(x25519_sk, kem_ct_x25519)?;
    let combined_ss: SharedSecret = combine_shared_secrets(&x25519_raw_ss.0, &*ml_ss_bytes)?;

    // --- Output secrets derivation ---
    let secrets: OutputSecrets = derive_output_secrets(&combined_ss.0, output_index);

    // --- Amount tag verification (loud failure) ---
    if secrets.amount_tag != amount_tag_on_chain {
        return Err(CryptoError::DecapsulationFailed(
            "amount_tag mismatch — possible KEM ciphertext corruption or tampering".into(),
        ));
    }

    if secrets.label_tag != label_tag_on_chain {
        return Err(CryptoError::DecapsulationFailed(
            "label_tag mismatch — possible KEM ciphertext corruption or tampering".into(),
        ));
    }

    // --- Amount decryption ---
    // `amount_le` is the decrypted cleartext amount — a secret; `Zeroizing` wipes
    // it on drop. The cleartext `u64` is likewise `Zeroizing` so early returns on
    // commitment mismatch do not leave amount on the stack; the value moved into
    // `RecoveredOutput` is a separate copy wiped by that struct's `ZeroizeOnDrop`.
    let mut amount_le = Zeroizing::new([0u8; 8]);
    for i in 0..8 {
        amount_le[i] = enc_amount[i] ^ secrets.k_amount[i];
    }
    let amount = Zeroizing::new(u64::from_le_bytes(*amount_le));

    let label_plaintext = decrypt_label_plaintext(enc_label, &secrets.k_label);

    // --- Recover spend key: B' = O - ho*G - y*T ---
    let o_point = CompressedEdwardsY(*output_key)
        .decompress()
        .ok_or_else(|| CryptoError::DecapsulationFailed("invalid output key point".into()))?;

    // `ho`, `y`, `z` are per-output secret scalars derived from the combined
    // shared secret; `Zeroizing` wipes their limbs on drop. `curve25519-dalek`'s
    // `Scalar` is `Zeroize` but not `ZeroizeOnDrop`, so the bare locals would
    // otherwise be left resident on the stack on every exit path.
    let ho: Zeroizing<Scalar> =
        canonical_secret_scalar(&secrets.ho).expect("ho from wide_reduce is always canonical");
    let y_scalar: Zeroizing<Scalar> =
        canonical_secret_scalar(&secrets.y).expect("y from wide_reduce is always canonical");
    let z_scalar: Zeroizing<Scalar> =
        canonical_secret_scalar(&secrets.z).expect("z from wide_reduce is always canonical");

    let recovered_b = o_point - (G * *ho) - (*T * *y_scalar);
    let recovered_spend_key = recovered_b.compress().to_bytes();

    // --- Commitment verification: C == z*G + amount*H ---
    // `amount_scalar` carries the cleartext amount; `Zeroizing` wipes its limbs.
    let amount_scalar = Zeroizing::new(Scalar::from(*amount));
    let expected_c = (G * *z_scalar) + (*H * *amount_scalar);
    if expected_c.compress().to_bytes() != *commitment {
        return Err(CryptoError::DecapsulationFailed(
            "commitment mismatch — amount or mask corrupted".into(),
        ));
    }

    // --- PQC keypair derivation ---
    let (pqc_pk, pqc_sk) = keygen_from_seed_bytes(&secrets.ml_dsa_seed)?;
    let pqc_leaf = compute_pqc_leaf(&secrets, &pqc_pk, &combined_ss.0, output_index)?;
    Ok(RecoveredOutput {
        ho: secrets.ho,
        y: secrets.y,
        z: secrets.z,
        k_amount: secrets.k_amount,
        amount: *amount,
        amount_tag: secrets.amount_tag,
        label_plaintext,
        label_tag: secrets.label_tag,
        recovered_spend_key,
        combined_ss: combined_ss.0,
        pqc_public_key: pqc_pk,
        pqc_secret_key: pqc_sk,
        pqc_leaf,
    })
}

/// Result of PQC signing for an output.
///
/// Contains the hybrid public key (for on-chain leaf hash) and the
/// hybrid signature. The ML-DSA secret key is derived, used, and
/// zeroized inside this crate; only the public key and signature leave it.
pub struct PqcAuthSignature {
    /// Canonical hybrid public key bytes.
    pub hybrid_public_key: Vec<u8>,
    /// Canonical hybrid signature bytes.
    pub signature: Vec<u8>,
}

impl std::fmt::Debug for PqcAuthSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqcAuthSignature")
            .field("hybrid_public_key_len", &self.hybrid_public_key.len())
            .field("signature_len", &self.signature.len())
            .finish()
    }
}

/// Sign a message for a specific output using the HKDF-derived PQC keypair.
///
/// Derives the output's hybrid key, signs with the hedged production
/// nonce, and returns the canonical public key and signature. The secret
/// key exists only for that derivation, inside this crate, and is wiped
/// when it ends.
///
/// `domain` is the scheme-level domain-separation string for the calling
/// surface (SA-R-2): `SCHEME_DOMAIN_PQC_AUTH_TX` for a tx spend auth,
/// `SCHEME_DOMAIN_EMISSION_BACKING` for the emission backing role. It is
/// threaded through to the nested combiner, not applied here.
pub fn sign_pqc_auth_for_output(
    combined_ss: &[u8; SHARED_SECRET_LEN],
    output_index: u64,
    domain: &[u8],
    message: &[u8],
) -> Result<PqcAuthSignature, CryptoError> {
    use crate::signature::{HybridEd25519MlDsa, SignatureScheme};
    let scheme = HybridEd25519MlDsa;
    sign_derived_output_auth(combined_ss, output_index, |hybrid_sk| {
        scheme.sign(hybrid_sk, domain, message)
    })
}

/// The wallet signer's assembly with a fixed ML-DSA nonce.
///
/// Same derivation, same nested combiner and same canonical encodings as
/// [`sign_pqc_auth_for_output`]. The production entry draws the ML-DSA nonce
/// from `OsRng`, so a signature made that way differs every call and an
/// instruction count taken over it moves with the nonce. This entry passes
/// `ml_dsa_seed` through [`crate::signature::HybridEd25519MlDsa::sign_with_ml_dsa_seed`].
///
/// The seed the output's ML-DSA-65 key is generated from: the
/// `ml_dsa_seed` [`sign_pqc_auth_for_output`] derives and feeds to
/// [`crate::derivation::keygen_from_seed`], wrapped so it wipes on drop.
///
/// For CA-3's timing harness only (`examples/ca3_pq_sign_timing.rs`), which
/// matches two keys on the rejection-sampling work their generation does by
/// design (`docs/design/CRYPTO_AUDIT.md` §3.2). Behind the TEST_ONLY
/// `seeded-rng` feature, like the seeded twin below; production derives and
/// wipes the seed inside [`sign_pqc_auth_for_output`] and never returns it.
#[cfg(any(test, feature = "seeded-rng"))]
#[must_use]
pub fn output_ml_dsa_seed_for_tests(
    combined_ss: &[u8; SHARED_SECRET_LEN],
    output_index: u64,
) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(derive_output_secrets(combined_ss, output_index).ml_dsa_seed)
}

/// Deterministic signing only (the TEST_ONLY `seeded-rng` feature, or this
/// crate's own tests). Production signatures stay on [`sign_pqc_auth_for_output`].
#[cfg(any(test, feature = "seeded-rng"))]
pub fn sign_pqc_auth_for_output_with_ml_dsa_seed(
    combined_ss: &[u8; SHARED_SECRET_LEN],
    output_index: u64,
    domain: &[u8],
    message: &[u8],
    ml_dsa_seed: &[u8; crate::signature::ML_DSA_SIGNING_SEED_LEN],
) -> Result<PqcAuthSignature, CryptoError> {
    use crate::signature::HybridEd25519MlDsa;
    let scheme = HybridEd25519MlDsa;
    sign_derived_output_auth(combined_ss, output_index, |hybrid_sk| {
        scheme.sign_with_ml_dsa_seed(hybrid_sk, domain, message, ml_dsa_seed)
    })
}

/// Derive one output's hybrid key and sign with `sign`.
///
/// This is the single point where that key's ML-DSA secret exists. The key
/// comes from `derive_output_secrets(combined_ss, output_index)` (the ML-DSA
/// half from `ml_dsa_seed`, salt B; the Ed25519 half from
/// `ed25519_pqc_seed`, through [`ed25519_dalek::SigningKey`]), `sign` uses
/// it, and both the secret and the derived [`OutputSecrets`] are zeroized
/// on drop. Both public entries call this, so a bench cannot assemble a
/// second copy of the key.
fn sign_derived_output_auth<F>(
    combined_ss: &[u8; SHARED_SECRET_LEN],
    output_index: u64,
    sign: F,
) -> Result<PqcAuthSignature, CryptoError>
where
    F: FnOnce(
        &crate::signature::HybridSecretKey,
    ) -> Result<crate::signature::HybridSignature, CryptoError>,
{
    use crate::signature::{HybridPublicKey, HybridSecretKey};
    use ed25519_dalek::SigningKey;
    use fips204::traits::SerDes;

    let secrets: OutputSecrets = derive_output_secrets(combined_ss, output_index);

    let (ml_pk, ml_sk) = keygen_from_seed(&secrets.ml_dsa_seed)?;

    let ed_signing = SigningKey::from_bytes(&secrets.ed25519_pqc_seed);
    let ed_verifying = ed_signing.verifying_key();

    let hybrid_pk = HybridPublicKey {
        ed25519: ed_verifying.to_bytes(),
        ml_dsa: ml_pk.into_bytes().to_vec(),
    };
    let hybrid_sk = HybridSecretKey {
        ed25519: ed_signing.to_bytes().to_vec(),
        ml_dsa: ml_sk.into_bytes().to_vec(),
    };

    let sig = sign(&hybrid_sk)?;
    let pk_bytes = hybrid_pk.to_canonical_bytes()?;
    let sig_bytes = sig.to_canonical_bytes()?;

    // hybrid_sk drops here — zeroized via HybridSecretKey's Zeroize impl.
    // secrets drops here — zeroized via OutputSecrets's ZeroizeOnDrop.

    Ok(PqcAuthSignature {
        hybrid_public_key: pk_bytes,
        signature: sig_bytes,
    })
}

/// Auth-B: sign an emission's backing-side binding message with the
/// backing output's derived key, under
/// [`SCHEME_DOMAIN_EMISSION_BACKING`](crate::signature::SCHEME_DOMAIN_EMISSION_BACKING).
/// The message is the envelope's [`Framed64`]
/// (`shekyl/archival-emission-auth-backing-v4`), so it is bound to one
/// network by type.
///
/// # Errors
///
/// As [`sign_pqc_auth_for_output`].
pub fn sign_emission_backing_for_output(
    combined_ss: &[u8; 64],
    output_index: u64,
    message: &Framed64,
) -> Result<PqcAuthSignature, CryptoError> {
    sign_pqc_auth_for_output(
        combined_ss,
        output_index,
        crate::signature::SCHEME_DOMAIN_EMISSION_BACKING,
        message.as_bytes(),
    )
}

/// [`sign_emission_backing_for_output`] with the ML-DSA nonce drawn from
/// `ml_dsa_seed` ([`sign_pqc_auth_for_output_with_ml_dsa_seed`]), so a forged
/// chain's emission claims come out the same every forging
/// (`CHAIN_FORGE.md` §5.3, seam T3). Deterministic signing only (the
/// TEST_ONLY `seeded-rng` feature, or this crate's own tests).
///
/// # Errors
///
/// As [`sign_emission_backing_for_output`].
#[cfg(any(test, feature = "seeded-rng"))]
pub fn sign_emission_backing_for_output_with_ml_dsa_seed(
    combined_ss: &[u8; 64],
    output_index: u64,
    message: &Framed64,
    ml_dsa_seed: &[u8; crate::signature::ML_DSA_SIGNING_SEED_LEN],
) -> Result<PqcAuthSignature, CryptoError> {
    sign_pqc_auth_for_output_with_ml_dsa_seed(
        combined_ss,
        output_index,
        crate::signature::SCHEME_DOMAIN_EMISSION_BACKING,
        message.as_bytes(),
        ml_dsa_seed,
    )
}

// ── Proof helpers (Phase 1) ───────────────────────────────────────────

/// Narrow projection of output secrets for proof protocols.
///
/// Contains the values a proof verifier needs to verify output ownership
/// and decrypt amounts. `combined_ss` itself, `ml_dsa_seed`, and
/// `ed25519_pqc_seed` are never revealed.
///
/// TX proofs (outbound/inbound) use all four fields: ho and y for the
/// output key check `O = ho*G + B + y*T`, z for the commitment check
/// `C = z*G + amount*H`, and k_amount for amount decryption.
///
/// Reserve proofs use ho, y, k_amount plus a DLEQ proof for key image
/// correctness; z is omitted from the reserve wire format (the HKDF
/// binding argument and on-chain Bulletproofs+ make it redundant) but
/// is available here for optional defense-in-depth verification.
#[derive(ZeroizeOnDrop)]
pub struct ProofSecrets {
    pub ho: [u8; 32],
    pub y: [u8; 32],
    pub z: [u8; 32],
    pub k_amount: [u8; 32],
}

impl std::fmt::Debug for ProofSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProofSecrets")
            .field("ho", &"[REDACTED]")
            .field("y", &"[REDACTED]")
            .field("z", &"[REDACTED]")
            .field("k_amount", &"[REDACTED]")
            .finish()
    }
}

/// Re-derive `combined_ss` from a transaction's KEM root and the
/// recipient's public keys: the combined shared secret plus the X25519
/// ephemeral public key and ML-KEM ciphertext, for checking against the
/// chain. Reached only through [`TxKey::rederive_combined_ss`] (the sender)
/// and [`crate::tx_key::DisclosedTxKey::rederive_combined_ss`] (an outbound
/// proof's verifier).
pub(crate) fn rederive_combined_ss(
    kem_root: &[u8; 32],
    x25519_pk: &[u8; 32],
    ml_kem_ek: &[u8],
    output_index: u64,
) -> Result<(SharedSecret, [u8; 32], Vec<u8>), CryptoError> {
    let e = encapsulate_from(kem_root, x25519_pk, ml_kem_ek, output_index)?;
    Ok((e.combined_ss, e.x25519_ct, e.ml_kem_ct))
}

/// Derive the proof secrets projection from `combined_ss`.
///
/// Returns `(ho, y, z, k_amount)`. This is the ONLY function that
/// converts `combined_ss` into values that leave Rust in the proof path.
/// Does NOT return `ml_dsa_seed`, `ed25519_pqc_seed`, or `amount_tag`.
///
/// TX proofs use all four fields (z for commitment verification).
/// Reserve proofs use ho, y, k_amount (z omitted from wire format but
/// available for optional defense-in-depth).
pub fn derive_proof_secrets(combined_ss: &[u8; 64], output_index: u64) -> ProofSecrets {
    let secrets = derive_output_secrets(combined_ss, output_index);
    ProofSecrets {
        ho: secrets.ho,
        y: secrets.y,
        z: secrets.z,
        k_amount: secrets.k_amount,
    }
}

/// Derive the output public key `O = ho*G + B + y*T`.
///
/// Validates that `spend_key` decompresses to a prime-order point (not identity).
pub fn derive_output_key(
    combined_ss: &[u8; 64],
    spend_key: &[u8; 32],
    output_index: u64,
) -> Result<[u8; 32], CryptoError> {
    let b_point = recipient_spend_point(spend_key)?;

    let secrets = derive_output_secrets(combined_ss, output_index);

    // Per-output secret scalars; `Zeroizing` wipes their limbs on drop.
    let ho: Zeroizing<Scalar> =
        canonical_secret_scalar(&secrets.ho).expect("ho from wide_reduce is always canonical");
    let y_scalar: Zeroizing<Scalar> =
        canonical_secret_scalar(&secrets.y).expect("y from wide_reduce is always canonical");

    let output_point = (G * *ho) + b_point + (*T * *y_scalar);
    Ok(output_point.compress().to_bytes())
}

/// Recover the recipient's spend public key `B' = O - ho*G - y*T`.
///
/// Validates that the recovered `B'` is on the prime-order subgroup and
/// is not identity before returning.
pub fn recover_recipient_spend_pubkey(
    combined_ss: &[u8; 64],
    output_key: &[u8; 32],
    output_index: u64,
) -> Result<[u8; 32], CryptoError> {
    let o_point = CompressedEdwardsY(*output_key)
        .decompress()
        .ok_or_else(|| CryptoError::DecapsulationFailed("invalid output key point".into()))?;

    let secrets = derive_output_secrets(combined_ss, output_index);

    // Per-output secret scalars; `Zeroizing` wipes their limbs on drop.
    let ho: Zeroizing<Scalar> =
        canonical_secret_scalar(&secrets.ho).expect("ho from wide_reduce is always canonical");
    let y_scalar: Zeroizing<Scalar> =
        canonical_secret_scalar(&secrets.y).expect("y from wide_reduce is always canonical");

    let recovered_b = o_point - (G * *ho) - (*T * *y_scalar);

    if recovered_b == EdwardsPoint::default() {
        return Err(CryptoError::InvalidKeyMaterial);
    }
    if !recovered_b.is_torsion_free() {
        return Err(CryptoError::InvalidKeyMaterial);
    }

    Ok(recovered_b.compress().to_bytes())
}

/// Decrypt the amount from `enc_amount` using secrets derived from `combined_ss`.
///
/// Verifies the `amount_tag` before returning. Returns `Err` if the tag
/// doesn't match (possible KEM corruption or tampering).
pub fn decrypt_amount(
    combined_ss: &[u8; 64],
    enc_amount: &[u8; 8],
    amount_tag: u8,
    output_index: u64,
) -> Result<u64, CryptoError> {
    let secrets = derive_output_secrets(combined_ss, output_index);

    if secrets.amount_tag != amount_tag {
        return Err(CryptoError::DecapsulationFailed(
            "amount_tag mismatch — possible KEM ciphertext corruption or tampering".into(),
        ));
    }

    // `amount_le` is the decrypted cleartext amount — a secret; `Zeroizing`
    // wipes it on drop.
    let mut amount_le = Zeroizing::new([0u8; 8]);
    for i in 0..8 {
        amount_le[i] = enc_amount[i] ^ secrets.k_amount[i];
    }
    Ok(u64::from_le_bytes(*amount_le))
}

/// Result of key image computation.
///
/// The `key_image` field carries the typed [`KeyImage`](crate::key_image::KeyImage)
/// newtype rather than raw `[u8; 32]`: at the producer boundary the
/// derivation `I = x · H_p(O)` has just been performed, so the
/// canonical-bytes wrap is the most localised place to attach the
/// type-system label.
pub struct KeyImageResult {
    /// Key image `I = x * Hp(O)` where `x = ho + b`.
    pub key_image: crate::key_image::KeyImage,
    /// Output spend secret `x = ho + b` (needed by `inSk[i].dest` at signing).
    pub spend_secret_x: zeroize::Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for KeyImageResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `KeyImage` already implements truncated `Debug`
        // (privacy-correlation discipline; see its doc-comment).
        f.debug_struct("KeyImageResult")
            .field("key_image", &self.key_image)
            .field("spend_secret_x", &"[REDACTED]")
            .finish()
    }
}

/// Compute the key image and output spend secret for a V3 output.
///
/// Derives `ho` from `combined_ss`; the caller never sees it. Returns the
/// key image `I = x·Hp(O)` and the output spend secret `x = ho + b`.
/// Signing is the reason `x`'s bytes leave this function. A caller that
/// needs only the image uses [`crate::held_key_image`].
///
/// `hp_of_output` is `Hp(O)`, which the caller computes
/// (`shekyl_curve_generators::biased_hash_to_point`, as the scanner does).
/// It must decompress to a prime-order point.
pub fn compute_output_key_image(
    combined_ss: &[u8; 64],
    output_index: u64,
    spend_secret: &[u8; 32],
    hp_of_output: &[u8; 32],
) -> Result<KeyImageResult, CryptoError> {
    let hp_point = decompress_hp(hp_of_output)?;

    // `ho`, the spend secret `b`, and `x = ho + b` are secret scalars.
    // `Zeroizing` wipes their limbs on drop (`Scalar` is `Zeroize` but not
    // `ZeroizeOnDrop`). `x`'s bytes are the signing secret this function
    // returns; [`image_from_spend_scalar`] does not encode them.
    let opening = derive_output_opening(combined_ss, output_index);
    let ho: Zeroizing<Scalar> =
        canonical_secret_scalar(&opening.ho).expect("ho from wide_reduce is always canonical");
    let spend_secret: Zeroizing<Scalar> =
        canonical_secret_scalar(spend_secret).ok_or(CryptoError::InvalidKeyMaterial)?;
    let x: Zeroizing<Scalar> = Zeroizing::new(*ho + *spend_secret);
    let key_image = image_from_spend_scalar(&x, &hp_point);
    Ok(KeyImageResult {
        key_image,
        spend_secret_x: Zeroizing::new(x.to_bytes()),
    })
}

/// The key image `I = x·Hp(O)` of an output whose spend secret `x` the
/// caller already holds: the signer's (`SpendInput::spend_key_x` in
/// `shekyl-tx-builder`), which verifies the membership proof it has just made
/// against the key image the transaction will carry. A caller holding the
/// wallet's spend key instead derives the image with
/// [`compute_output_key_image`] or [`crate::held_key_image`].
///
/// `hp_of_output` is `Hp(O)`, as for [`compute_output_key_image`].
///
/// # Errors
///
/// [`CryptoError::InvalidKeyMaterial`] when `spend_secret_x` is not a
/// canonical scalar, or when `hp_of_output` is not a prime-order point.
pub fn spend_key_image(
    spend_secret_x: &[u8; 32],
    hp_of_output: &[u8; 32],
) -> Result<crate::key_image::KeyImage, CryptoError> {
    let hp_point = decompress_hp(hp_of_output)?;
    let x = canonical_secret_scalar(spend_secret_x).ok_or(CryptoError::InvalidKeyMaterial)?;
    Ok(image_from_spend_scalar(&x, &hp_point))
}

/// Internal helper: derive ML-DSA-65 keypair from seed bytes, returning
/// serialized public and secret key.
fn keygen_from_seed_bytes(ml_dsa_seed: &[u8; 32]) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    use fips204::traits::SerDes;
    let (pk, sk) = keygen_from_seed(ml_dsa_seed)?;
    let pk_bytes: Vec<u8> = pk.into_bytes().to_vec();
    let sk_bytes: Vec<u8> = sk.into_bytes().to_vec();
    Ok((pk_bytes, sk_bytes))
}

/// Build the output's PQC leaf opening from the full hybrid public key
/// (Ed25519 + ML-DSA) — the same canonical bytes the spend reveals in
/// `tx.pqc_auths[i].hybrid_public_key`, so the verifier's `K = k·G_k` opens it.
///
/// Takes the caller's already-serialized ML-DSA public key rather than
/// re-running keygen: every call site derives the keypair from
/// `secrets.ml_dsa_seed` one line earlier, and FIPS 204 keygen is
/// deterministic, so a second keygen here could only reproduce those bytes.
fn compute_pqc_leaf(
    secrets: &OutputSecrets,
    ml_dsa_pk_bytes: &[u8],
    combined_ss: &[u8],
    output_index: u64,
) -> Result<PqcLeafOpening, CryptoError> {
    use crate::signature::HybridPublicKey;
    use ed25519_dalek::SigningKey;

    let ed_signing = SigningKey::from_bytes(&secrets.ed25519_pqc_seed);
    let ed_verifying = ed_signing.verifying_key();

    let hybrid_pk = HybridPublicKey {
        ed25519: ed_verifying.to_bytes(),
        ml_dsa: ml_dsa_pk_bytes.to_vec(),
    };

    let pk_bytes = hybrid_pk
        .to_canonical_bytes()
        .map_err(|e| CryptoError::KeyGenerationFailed(format!("hybrid PK encoding: {e}")))?;

    pqc_leaf_opening(combined_ss, output_index, &pk_bytes)
        .map_err(|e| CryptoError::KeyGenerationFailed(format!("PQC leaf commitment guard: {e:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kem::{HybridX25519MlKem, KeyEncapsulation};
    use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;

    /// A recipient's claim anchor for outputs whose record no test here
    /// reads against a derived one.
    fn test_anchor() -> ClaimAnchor {
        ClaimAnchor::from_wire_unverified([0xa5; 32])
    }

    fn random_tx_key() -> TxKey {
        TxKey::random().expect("the OS draws a key")
    }

    /// Scanning parses the wallet's stored ML-KEM decapsulation key. fips203
    /// 0.5.0 refuses one with a secret coefficient of q or more (here the
    /// first, set to 0xFFF: the low 12 bits of the first two bytes), and the
    /// scan reports a malformed key, not a failed decapsulation.
    #[test]
    fn a_stored_decaps_key_with_a_coefficient_of_q_or_more_is_malformed() {
        let kem = HybridX25519MlKem;
        let (public, secret) = kem.keypair_generate().unwrap();
        let (_, ct) = kem.encapsulate(&public).unwrap();
        recover_combined_ss(&secret.x25519, &secret.ml_kem, &ct.x25519, &ct.ml_kem)
            .expect("the honest key recovers");
        let mut dk = secret.ml_kem.clone();
        dk[0] = 0xFF;
        dk[1] |= 0x0F;
        let err = recover_combined_ss(&secret.x25519, &dk, &ct.x25519, &ct.ml_kem).unwrap_err();
        assert!(matches!(err, CryptoError::MalformedDecapsKey(_)), "{err:?}");
    }

    #[test]
    fn construct_scan_round_trip() {
        let kem = HybridX25519MlKem;
        let (recipient_pk, recipient_sk) = kem.keypair_generate().unwrap();

        let tx_key = random_tx_key();
        let spend_scalar = Scalar::random(&mut rand::rngs::OsRng);
        let spend_point = G * spend_scalar;
        let spend_key = spend_point.compress().to_bytes();

        let amount = 1_000_000_000u64;
        let output_index = 0u64;

        let out = construct_output(
            tx_key
                .output_positions(usize::try_from(output_index).unwrap() + 1)
                .at(output_index)
                .unwrap(),
            crate::recipient::SoloRecipient::mapped(
                &spend_key,
                &recipient_pk.x25519,
                &recipient_pk.ml_kem,
                test_anchor(),
            ),
            amount,
        )
        .expect("construct_output should succeed");

        assert_ne!(out.output_key, [0u8; 32], "O must not be zero");
        assert_ne!(out.commitment, [0u8; 32], "C must not be zero");
        assert!(!out.pqc_public_key.is_empty(), "PQC pk must be non-empty");
        assert_ne!(out.pqc_leaf.point, [0u8; 32], "CM must not be zero");
        assert_ne!(out.pqc_leaf.record, [0u8; 32], "record must not be zero");

        let scanned = scan_output(
            &recipient_sk.x25519,
            &recipient_sk.ml_kem,
            &out.kem_ciphertext_x25519,
            &out.kem_ciphertext_ml_kem,
            &out.output_key,
            &out.commitment,
            &out.enc_amount_bytes(),
            out.amount_tag(),
            &out.enc_label_bytes(),
            out.label_tag(),
            out.view_tag_prefilter,
            &spend_key,
            output_index,
        )
        .expect("scan_output should succeed");

        assert_eq!(scanned.amount, amount, "recovered amount must match");
        assert_eq!(scanned.y, out.y, "scanner y must match sender y");
        assert_eq!(scanned.z, out.z, "scanner z must match sender z");
        assert_eq!(
            scanned.k_amount, out.k_amount,
            "scanner k_amount must match"
        );
        assert_eq!(
            scanned.pqc_public_key, out.pqc_public_key,
            "PQC pk must match"
        );
        assert_eq!(
            scanned.leaf_entry(&test_anchor()),
            out.pqc_leaf.entry(),
            "PQC leaf entry must match"
        );
        assert_eq!(
            scanned.pqc_leaf.blind, out.pqc_leaf.blind,
            "blind r must match"
        );
        assert!(
            !scanned.pqc_secret_key.is_empty(),
            "PQC sk must be non-empty"
        );
    }

    #[test]
    fn construct_scan_multiple_outputs() {
        let kem = HybridX25519MlKem;
        let (recipient_pk, recipient_sk) = kem.keypair_generate().unwrap();

        let tx_key = random_tx_key();
        let spend_scalar = Scalar::random(&mut rand::rngs::OsRng);
        let spend_key = (G * spend_scalar).compress().to_bytes();

        for idx in 0..4u64 {
            let amount = 100_000 * (idx + 1);
            let out = construct_output(
                tx_key
                    .output_positions(usize::try_from(idx).unwrap() + 1)
                    .at(idx)
                    .unwrap(),
                crate::recipient::SoloRecipient::mapped(
                    &spend_key,
                    &recipient_pk.x25519,
                    &recipient_pk.ml_kem,
                    test_anchor(),
                ),
                amount,
            )
            .unwrap();

            let scanned = scan_output(
                &recipient_sk.x25519,
                &recipient_sk.ml_kem,
                &out.kem_ciphertext_x25519,
                &out.kem_ciphertext_ml_kem,
                &out.output_key,
                &out.commitment,
                &out.enc_amount_bytes(),
                out.amount_tag(),
                &out.enc_label_bytes(),
                out.label_tag(),
                out.view_tag_prefilter,
                &spend_key,
                idx,
            )
            .unwrap();

            assert_eq!(scanned.amount, amount, "amount mismatch at index {idx}");
        }
    }

    #[test]
    fn scan_wrong_spend_key_fails() {
        let kem = HybridX25519MlKem;
        let (recipient_pk, recipient_sk) = kem.keypair_generate().unwrap();

        let tx_key = random_tx_key();
        let spend_key = (G * Scalar::random(&mut rand::rngs::OsRng))
            .compress()
            .to_bytes();
        let wrong_spend_key = (G * Scalar::random(&mut rand::rngs::OsRng))
            .compress()
            .to_bytes();

        let out = construct_output(
            tx_key.output_positions(1).at(0).unwrap(),
            crate::recipient::SoloRecipient::mapped(
                &spend_key,
                &recipient_pk.x25519,
                &recipient_pk.ml_kem,
                test_anchor(),
            ),
            500,
        )
        .unwrap();

        let result = scan_output(
            &recipient_sk.x25519,
            &recipient_sk.ml_kem,
            &out.kem_ciphertext_x25519,
            &out.kem_ciphertext_ml_kem,
            &out.output_key,
            &out.commitment,
            &out.enc_amount_bytes(),
            out.amount_tag(),
            &out.enc_label_bytes(),
            out.label_tag(),
            out.view_tag_prefilter,
            &wrong_spend_key,
            0,
        );

        assert!(result.is_err(), "scan with wrong spend key must fail");
        let err_msg = format!("{}", result.unwrap_err());
        assert!(
            err_msg.contains("output key mismatch"),
            "expected output key mismatch error, got: {err_msg}"
        );
    }

    #[test]
    fn ml_kem_ss_buffer_is_zeroize_on_drop() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<Zeroizing<[u8; 32]>>();
    }

    #[test]
    fn ml_kem_ss_wiped_on_view_tag_prefilter_mismatch() {
        reset_ml_kem_ss_wipe_probe();

        let kem = HybridX25519MlKem;
        let (recipient_pk, _) = kem.keypair_generate().unwrap();

        let tx_key = random_tx_key();
        let spend_key = (G * Scalar::random(&mut rand::rngs::OsRng))
            .compress()
            .to_bytes();

        let out = construct_output(
            tx_key.output_positions(1).at(0).unwrap(),
            crate::recipient::SoloRecipient::mapped(
                &spend_key,
                &recipient_pk.x25519,
                &recipient_pk.ml_kem,
                test_anchor(),
            ),
            1000,
        )
        .unwrap();

        // A wrong KEM key yields a wrong view-tag, which the 1-byte pre-filter rejects
        // ~255/256 of the time; the ~1/256 view-tag collision takes the amount_tag
        // path instead (covered by `scan_tampered_amount_tag_fails`). Sample until we
        // hit the pre-filter-reject path THIS test targets, so it is deterministic
        // rather than flaky on the view-tag collision. Match the error PAYLOAD (not
        // its Display string) and bound the attempts, so a wording/RNG change fails
        // fast instead of hanging. `reset_*` before each scan so the probe reflects
        // only the final (pre-filter-reject) decap.
        let mut result = None;
        for _ in 0..VIEW_TAG_MISS_SAMPLES {
            let (_, wrong_sk) = kem.keypair_generate().unwrap();
            reset_ml_kem_ss_wipe_probe();
            let r = scan_output(
                &wrong_sk.x25519,
                &wrong_sk.ml_kem,
                &out.kem_ciphertext_x25519,
                &out.kem_ciphertext_ml_kem,
                &out.output_key,
                &out.commitment,
                &out.enc_amount_bytes(),
                out.amount_tag(),
                &out.enc_label_bytes(),
                out.label_tag(),
                out.view_tag_prefilter,
                &spend_key,
                0,
            );
            if matches!(
                &r,
                Err(CryptoError::DecapsulationFailed(msg))
                    if msg.contains("view tag pre-filter mismatch")
            ) {
                result = Some(r);
                break;
            }
        }
        let result = result.expect(
            "a wrong KEM key must hit the view-tag pre-filter reject within the sample bound; \
             exhaustion means the error payload or scan path changed",
        );

        assert!(result.is_err(), "scan with wrong KEM key must fail");
        let err_msg = format!("{}", result.unwrap_err());
        assert!(
            err_msg.contains("view tag pre-filter mismatch"),
            "wrong KEM key must fail at pre-filter, not later: {err_msg}"
        );
        assert!(
            ml_kem_ss_wiped_on_last_prefilter_reject(),
            "ml_kem_ss must be wiped on tag-mismatch reject (universal decap path)"
        );
    }

    #[test]
    fn scan_tampered_amount_tag_fails() {
        let kem = HybridX25519MlKem;
        let (recipient_pk, recipient_sk) = kem.keypair_generate().unwrap();

        let tx_key = random_tx_key();
        let spend_key = (G * Scalar::random(&mut rand::rngs::OsRng))
            .compress()
            .to_bytes();

        let out = construct_output(
            tx_key.output_positions(1).at(0).unwrap(),
            crate::recipient::SoloRecipient::mapped(
                &spend_key,
                &recipient_pk.x25519,
                &recipient_pk.ml_kem,
                test_anchor(),
            ),
            7777,
        )
        .unwrap();

        let bad_tag = out.amount_tag().wrapping_add(1);
        let result = scan_output(
            &recipient_sk.x25519,
            &recipient_sk.ml_kem,
            &out.kem_ciphertext_x25519,
            &out.kem_ciphertext_ml_kem,
            &out.output_key,
            &out.commitment,
            &out.enc_amount_bytes(),
            bad_tag,
            &out.enc_label_bytes(),
            out.label_tag(),
            out.view_tag_prefilter,
            &spend_key,
            0,
        );

        assert!(result.is_err(), "tampered amount tag must be detected");
        let err_msg = format!("{}", result.unwrap_err());
        assert!(
            err_msg.contains("amount_tag mismatch"),
            "expected amount_tag error, got: {err_msg}"
        );
    }

    #[test]
    fn construct_rejects_identity_spend_key() {
        let kem = HybridX25519MlKem;
        let (pk, _) = kem.keypair_generate().unwrap();

        let tx_key = random_tx_key();
        let identity = EdwardsPoint::default().compress().to_bytes();
        let result = construct_output(
            tx_key.output_positions(1).at(0).unwrap(),
            crate::recipient::SoloRecipient::mapped(
                &identity,
                &pk.x25519,
                &pk.ml_kem,
                test_anchor(),
            ),
            100,
        );
        assert!(result.is_err(), "identity spend key must be rejected");
    }

    /// A key [`check_recipient_keys`] accepts still encapsulates, and each
    /// refusal class construction reports is the class the check reports.
    /// The two share [`recipient_spend_point`] and [`parse_recipient_kem`],
    /// so the agreement is the functions, and these cases pin the classes.
    #[test]
    fn check_recipient_keys_agrees_with_construct_output() {
        let kem = HybridX25519MlKem;
        let (pk, _) = kem.keypair_generate().unwrap();
        let prime = (ED25519_BASEPOINT_POINT * Scalar::from(7u64))
            .compress()
            .to_bytes();
        // y = p + 3: an encoding at or above the field prime, of large
        // mixed order. Only the torsion-free requirement refuses it.
        let mut non_canonical = [0xffu8; 32];
        non_canonical[0] = 0xf0;
        non_canonical[31] = 0x7f;
        let identity = EdwardsPoint::default().compress().to_bytes();
        let mut u_one = [0u8; 32];
        u_one[0] = 1;
        let tx_key = random_tx_key();
        let position = tx_key.output_positions(1).at(0).unwrap();

        let accepted = check_recipient_keys(&prime, &pk.x25519, &pk.ml_kem);
        let built = construct_output(
            position,
            crate::recipient::SoloRecipient::mapped(&prime, &pk.x25519, &pk.ml_kem, test_anchor()),
            100,
        );
        assert!(
            accepted.is_ok() && built.is_ok(),
            "a key the check accepts still encapsulates: {accepted:?} / {built:?}"
        );

        let refusals: [([u8; 32], [u8; 32], Vec<u8>); 8] = [
            ([0u8; 32], pk.x25519, pk.ml_kem.clone()),
            (non_canonical, pk.x25519, pk.ml_kem.clone()),
            (identity, pk.x25519, pk.ml_kem.clone()),
            (prime, [0u8; 32], pk.ml_kem.clone()),
            (prime, u_one, pk.ml_kem.clone()),
            (prime, pk.x25519, pk.ml_kem[..100].to_vec()),
            (prime, pk.x25519, Vec::new()),
            (prime, pk.x25519, vec![0xffu8; ML_KEM_768_EK_LEN]),
        ];
        for (spend, x25519, ml_kem) in refusals {
            let checked =
                check_recipient_keys(&spend, &x25519, &ml_kem).expect_err("this class is refused");
            let built = construct_output(
                position,
                crate::recipient::SoloRecipient::mapped(&spend, &x25519, &ml_kem, test_anchor()),
                100,
            )
            .expect_err("construction refuses the same class");
            assert_eq!(
                core::mem::discriminant(&checked),
                core::mem::discriminant(&built),
                "{checked} against {built}"
            );
        }
    }

    #[test]
    fn construct_rejects_invalid_spend_key() {
        let kem = HybridX25519MlKem;
        let (pk, _) = kem.keypair_generate().unwrap();

        let tx_key = random_tx_key();
        let garbage = [0xFFu8; 32];
        let result = construct_output(
            tx_key.output_positions(1).at(0).unwrap(),
            crate::recipient::SoloRecipient::mapped(
                &garbage,
                &pk.x25519,
                &pk.ml_kem,
                test_anchor(),
            ),
            100,
        );
        assert!(result.is_err(), "garbage spend key must be rejected");
    }

    #[test]
    fn zero_amount_round_trip() {
        let kem = HybridX25519MlKem;
        let (pk, sk) = kem.keypair_generate().unwrap();

        let spend_key = (G * Scalar::random(&mut rand::rngs::OsRng))
            .compress()
            .to_bytes();

        let tx_key = random_tx_key();
        let out = construct_output(
            tx_key.output_positions(1).at(0).unwrap(),
            crate::recipient::SoloRecipient::mapped(
                &spend_key,
                &pk.x25519,
                &pk.ml_kem,
                test_anchor(),
            ),
            0,
        )
        .unwrap();

        let scanned = scan_output(
            &sk.x25519,
            &sk.ml_kem,
            &out.kem_ciphertext_x25519,
            &out.kem_ciphertext_ml_kem,
            &out.output_key,
            &out.commitment,
            &out.enc_amount_bytes(),
            out.amount_tag(),
            &out.enc_label_bytes(),
            out.label_tag(),
            out.view_tag_prefilter,
            &spend_key,
            0,
        )
        .unwrap();

        assert_eq!(scanned.amount, 0);
    }

    #[test]
    fn max_amount_round_trip() {
        let kem = HybridX25519MlKem;
        let (pk, sk) = kem.keypair_generate().unwrap();

        let tx_key = random_tx_key();
        let spend_key = (G * Scalar::random(&mut rand::rngs::OsRng))
            .compress()
            .to_bytes();

        let out = construct_output(
            tx_key.output_positions(1).at(0).unwrap(),
            crate::recipient::SoloRecipient::mapped(
                &spend_key,
                &pk.x25519,
                &pk.ml_kem,
                test_anchor(),
            ),
            u64::MAX,
        )
        .unwrap();

        let scanned = scan_output(
            &sk.x25519,
            &sk.ml_kem,
            &out.kem_ciphertext_x25519,
            &out.kem_ciphertext_ml_kem,
            &out.output_key,
            &out.commitment,
            &out.enc_amount_bytes(),
            out.amount_tag(),
            &out.enc_label_bytes(),
            out.label_tag(),
            out.view_tag_prefilter,
            &spend_key,
            0,
        )
        .unwrap();

        assert_eq!(scanned.amount, u64::MAX);
    }

    #[test]
    fn different_indices_produce_different_outputs() {
        let kem = HybridX25519MlKem;
        let (pk, _) = kem.keypair_generate().unwrap();

        let tx_key = random_tx_key();
        let spend_key = (G * Scalar::random(&mut rand::rngs::OsRng))
            .compress()
            .to_bytes();

        let out0 = construct_output(
            tx_key.output_positions(1).at(0).unwrap(),
            crate::recipient::SoloRecipient::mapped(
                &spend_key,
                &pk.x25519,
                &pk.ml_kem,
                test_anchor(),
            ),
            100,
        )
        .unwrap();
        let out1 = construct_output(
            tx_key.output_positions(2).at(1).unwrap(),
            crate::recipient::SoloRecipient::mapped(
                &spend_key,
                &pk.x25519,
                &pk.ml_kem,
                test_anchor(),
            ),
            100,
        )
        .unwrap();

        assert_ne!(
            out0.output_key, out1.output_key,
            "different indices must produce different O"
        );
        assert_ne!(
            out0.commitment, out1.commitment,
            "different indices must produce different C"
        );
        assert_ne!(
            out0.pqc_leaf.point, out1.pqc_leaf.point,
            "different indices must produce different CM"
        );
    }

    #[test]
    fn sign_pqc_auth_round_trip() {
        use crate::signature::{
            HybridEd25519MlDsa, HybridPublicKey, HybridSignature, SignatureScheme,
        };

        let kem = HybridX25519MlKem;
        let (pk, sk) = kem.keypair_generate().unwrap();

        let tx_key = random_tx_key();
        let spend_key = (G * Scalar::random(&mut rand::rngs::OsRng))
            .compress()
            .to_bytes();

        let out = construct_output(
            tx_key.output_positions(1).at(0).unwrap(),
            crate::recipient::SoloRecipient::mapped(
                &spend_key,
                &pk.x25519,
                &pk.ml_kem,
                test_anchor(),
            ),
            999,
        )
        .unwrap();

        let scanned = scan_output(
            &sk.x25519,
            &sk.ml_kem,
            &out.kem_ciphertext_x25519,
            &out.kem_ciphertext_ml_kem,
            &out.output_key,
            &out.commitment,
            &out.enc_amount_bytes(),
            out.amount_tag(),
            &out.enc_label_bytes(),
            out.label_tag(),
            out.view_tag_prefilter,
            &spend_key,
            0,
        )
        .unwrap();

        // Recover the combined_ss by re-decapsulating (in real wallet this is cached)
        let view_scalar = Scalar::from_bytes_mod_order(sk.x25519);
        let eph_mont = MontgomeryPoint(out.kem_ciphertext_x25519);
        let x25519_raw_ss = view_scalar * eph_mont;

        let dk_bytes: [u8; ML_KEM_768_DK_LEN] = sk.ml_kem.as_slice().try_into().unwrap();
        let dk = ml_kem_768::DecapsKey::try_from_bytes(dk_bytes).unwrap();
        let ct_bytes: [u8; ML_KEM_768_CT_LEN] =
            out.kem_ciphertext_ml_kem.as_slice().try_into().unwrap();
        let ct = ml_kem_768::CipherText::try_from_bytes(ct_bytes).unwrap();
        let ml_ss = dk.try_decaps(&ct).unwrap();
        let combined_ss = combine_shared_secrets(&x25519_raw_ss.0, &ml_ss.into_bytes()).unwrap();

        let msg = b"test signing message";
        let domain = crate::signature::SCHEME_DOMAIN_PQC_AUTH_TX;
        let auth = sign_pqc_auth_for_output(&combined_ss.0, 0, domain, msg)
            .expect("sign_pqc_auth_for_output must succeed");

        // Verify the signature
        let hybrid_pk = HybridPublicKey::from_canonical_bytes(&auth.hybrid_public_key)
            .expect("hybrid pk must be parseable");
        let hybrid_sig = HybridSignature::from_canonical_bytes(&auth.signature)
            .expect("hybrid sig must be parseable");

        let scheme = HybridEd25519MlDsa;
        scheme
            .verify(&hybrid_pk, domain, msg, &hybrid_sig)
            .expect("signature must verify");

        // The commitment from construct/scan must open to the key the spend
        // reveals: K = k(pk)·G_k and CM = K + r·J (PL-D3).
        use curve25519_dalek::edwards::CompressedEdwardsY;
        let k_point = CompressedEdwardsY(crate::leaf_commitment::pqc_key_point(
            &auth.hybrid_public_key,
        ))
        .decompress()
        .unwrap();
        let r = Scalar::from_bytes_mod_order(out.pqc_leaf.blind);
        let cm = k_point + (*shekyl_curve_generators::PQC_LEAF_COMMITMENT_J * r);
        assert_eq!(
            scanned.leaf_entry(&test_anchor()),
            out.pqc_leaf.entry(),
            "scanner PQC leaf must match sender PQC leaf"
        );
        assert_eq!(
            out.pqc_leaf.point,
            cm.compress().to_bytes(),
            "construct CM must open to K(signing hybrid pk) under r"
        );
    }

    /// The seeded entry is the production assembly with one fixed nonce:
    /// the same public key [`derive_pqc_public_key`] returns, a signature
    /// that replays byte for byte, and a signature the production verifier
    /// accepts. The hedged entry's public key matches too, so the two
    /// entries cannot grow apart.
    #[test]
    fn seeded_output_auth_replays_and_matches_the_derived_public_key() {
        use crate::derivation::derive_pqc_public_key;
        use crate::signature::{
            HybridEd25519MlDsa, HybridPublicKey, HybridSignature, SignatureScheme,
            ML_DSA_SIGNING_SEED_LEN, SCHEME_DOMAIN_PQC_AUTH_TX,
        };

        /// Fill of the fixture's combined shared secret. Arbitrary, and
        /// fixed so the test replays.
        const COMBINED_SS_FILL: u8 = 0x3c;
        /// Fill of the fixture's ML-DSA nonce.
        const ML_DSA_SEED_FILL: u8 = 0x5e;
        const OUTPUT_INDEX: u64 = 0;
        const MESSAGE: &[u8] = b"seeded-output-auth";

        let combined_ss = [COMBINED_SS_FILL; SHARED_SECRET_LEN];
        let ml_dsa_seed = [ML_DSA_SEED_FILL; ML_DSA_SIGNING_SEED_LEN];
        let domain = SCHEME_DOMAIN_PQC_AUTH_TX;

        let first = sign_pqc_auth_for_output_with_ml_dsa_seed(
            &combined_ss,
            OUTPUT_INDEX,
            domain,
            MESSAGE,
            &ml_dsa_seed,
        )
        .expect("seeded sign");
        let replay = sign_pqc_auth_for_output_with_ml_dsa_seed(
            &combined_ss,
            OUTPUT_INDEX,
            domain,
            MESSAGE,
            &ml_dsa_seed,
        )
        .expect("seeded sign replays");
        assert_eq!(first.hybrid_public_key, replay.hybrid_public_key);
        assert_eq!(first.signature, replay.signature);

        let derived =
            derive_pqc_public_key(&combined_ss, OUTPUT_INDEX).expect("derived public key");
        assert_eq!(first.hybrid_public_key, derived);

        let hedged = sign_pqc_auth_for_output(&combined_ss, OUTPUT_INDEX, domain, MESSAGE)
            .expect("hedged sign");
        assert_eq!(
            hedged.hybrid_public_key, first.hybrid_public_key,
            "both entries share one key assembly"
        );

        let scheme = HybridEd25519MlDsa;
        let public_key = HybridPublicKey::from_canonical_bytes(&first.hybrid_public_key)
            .expect("public key parses");
        let signature =
            HybridSignature::from_canonical_bytes(&first.signature).expect("signature parses");
        scheme
            .verify(&public_key, domain, MESSAGE, &signature)
            .expect("seeded signature verifies");
    }

    #[test]
    fn pqc_leaf_matches_hybrid_pk() {
        use crate::kem::combine_shared_secrets;
        use crate::leaf_commitment::{derive_pqc_leaf, pqc_leaf_opening};

        let kem = HybridX25519MlKem;
        let (pk, sk) = kem.keypair_generate().unwrap();

        let tx_key = random_tx_key();
        let spend_key = (G * Scalar::random(&mut rand::rngs::OsRng))
            .compress()
            .to_bytes();

        let out = construct_output(
            tx_key.output_positions(1).at(0).unwrap(),
            crate::recipient::SoloRecipient::mapped(
                &spend_key,
                &pk.x25519,
                &pk.ml_kem,
                test_anchor(),
            ),
            500,
        )
        .unwrap();

        let scanned = scan_output(
            &sk.x25519,
            &sk.ml_kem,
            &out.kem_ciphertext_x25519,
            &out.kem_ciphertext_ml_kem,
            &out.output_key,
            &out.commitment,
            &out.enc_amount_bytes(),
            out.amount_tag(),
            &out.enc_label_bytes(),
            out.label_tag(),
            out.view_tag_prefilter,
            &spend_key,
            0,
        )
        .unwrap();

        assert_eq!(
            scanned.leaf_entry(&test_anchor()),
            out.pqc_leaf.entry(),
            "scanner PQC leaf must match sender PQC leaf"
        );

        // Also verify via derive_pqc_leaf (the standalone owner-side derivation)
        let view_scalar = Scalar::from_bytes_mod_order(sk.x25519);
        let eph_mont = MontgomeryPoint(out.kem_ciphertext_x25519);
        let x25519_raw_ss = view_scalar * eph_mont;
        let dk_bytes: [u8; ML_KEM_768_DK_LEN] = sk.ml_kem.as_slice().try_into().unwrap();
        let dk = ml_kem_768::DecapsKey::try_from_bytes(dk_bytes).unwrap();
        let ct_bytes: [u8; ML_KEM_768_CT_LEN] =
            out.kem_ciphertext_ml_kem.as_slice().try_into().unwrap();
        let ct = ml_kem_768::CipherText::try_from_bytes(ct_bytes).unwrap();
        let ml_ss = dk.try_decaps(&ct).unwrap();
        let combined_ss = combine_shared_secrets(&x25519_raw_ss.0, &ml_ss.into_bytes()).unwrap();
        let derived = derive_pqc_leaf(&combined_ss.0, 0).unwrap();
        assert_eq!(
            out.pqc_leaf.entry(),
            derived.entry_for(&test_anchor(), 500),
            "PQC leaf must match derive_pqc_leaf"
        );

        // The commitment must be to the full hybrid pk, not just the ML-DSA pk
        // (the old bug). Built from the REAL combined_ss and the same index, so
        // the blind r cancels by construction — the control below proves it —
        // and the point inequality can only come from the key axis.
        let ml_only = pqc_leaf_opening(&combined_ss.0, 0, &out.pqc_public_key).unwrap();
        assert_eq!(
            ml_only.blind, out.pqc_leaf.blind,
            "control: r derives from (combined_ss, index) alone, so the \
             ML-DSA-only commitment must reuse the same blind"
        );
        assert_ne!(
            out.pqc_leaf.point, ml_only.point,
            "CM must commit to the full hybrid pk, not just ML-DSA"
        );
        assert_eq!(
            out.pqc_leaf.counter, 0,
            "guard counter is 0 for a normal output"
        );
    }

    // ── Phase 1 tests: determinism, rederive, proof_secrets, key image ──

    /// `OKC-D9`: the recipient's anchor and the amount reach the record and
    /// nothing else of the leaf; the anchor reaches nothing else the output
    /// carries.
    #[test]
    fn the_anchor_and_the_amount_reach_only_the_record() {
        let (pk, _sk) = HybridX25519MlKem.keypair_generate().unwrap();
        let tx_key = random_tx_key();
        let spend_key = (G * Scalar::random(&mut rand::rngs::OsRng))
            .compress()
            .to_bytes();
        let build = |anchor: &ClaimAnchor, amount: u64| {
            construct_output(
                tx_key.output_positions(1).at(0).unwrap(),
                crate::recipient::SoloRecipient::mapped(
                    &spend_key, &pk.x25519, &pk.ml_kem, *anchor,
                ),
                amount,
            )
            .unwrap()
        };
        let base = build(&test_anchor(), 500);
        let other_anchor = build(&ClaimAnchor::from_wire_unverified([0x3c; 32]), 500);
        let other_amount = build(&test_anchor(), 501);
        for other in [&other_anchor, &other_amount] {
            assert_eq!(other.output_key, base.output_key);
            assert_eq!(other.pqc_leaf.point, base.pqc_leaf.point);
            assert_eq!(other.pqc_leaf.blind, base.pqc_leaf.blind);
            assert_eq!(other.pqc_leaf.record_blind, base.pqc_leaf.record_blind);
            assert_ne!(other.pqc_leaf.record, base.pqc_leaf.record);
        }
        assert_eq!(other_anchor.commitment, base.commitment);
        assert_eq!(other_anchor.enc_amount_wire(), base.enc_amount_wire());
    }

    #[test]
    fn construct_output_is_deterministic() {
        let kem = HybridX25519MlKem;
        let (pk, _) = kem.keypair_generate().unwrap();

        let tx_key = random_tx_key();
        let spend_key = (G * Scalar::random(&mut rand::rngs::OsRng))
            .compress()
            .to_bytes();

        let out1 = construct_output(
            tx_key.output_positions(8).at(7).unwrap(),
            crate::recipient::SoloRecipient::mapped(
                &spend_key,
                &pk.x25519,
                &pk.ml_kem,
                test_anchor(),
            ),
            42,
        )
        .unwrap();
        let out2 = construct_output(
            tx_key.output_positions(8).at(7).unwrap(),
            crate::recipient::SoloRecipient::mapped(
                &spend_key,
                &pk.x25519,
                &pk.ml_kem,
                test_anchor(),
            ),
            42,
        )
        .unwrap();

        assert_eq!(out1.output_key, out2.output_key, "O must be deterministic");
        assert_eq!(out1.commitment, out2.commitment, "C must be deterministic");
        assert_eq!(
            out1.enc_amount, out2.enc_amount,
            "enc_amount must be deterministic"
        );
        assert_eq!(
            out1.amount_tag(),
            out2.amount_tag(),
            "amount_tag must be deterministic"
        );
        assert_eq!(
            out1.view_tag_prefilter, out2.view_tag_prefilter,
            "view_tag must be deterministic"
        );
        assert_eq!(
            out1.kem_ciphertext_x25519, out2.kem_ciphertext_x25519,
            "X25519 eph pk must be deterministic"
        );
        assert_eq!(
            out1.kem_ciphertext_ml_kem, out2.kem_ciphertext_ml_kem,
            "ML-KEM CT must be deterministic"
        );
        assert_eq!(
            out1.pqc_public_key, out2.pqc_public_key,
            "PQC pk must be deterministic"
        );
        assert_eq!(
            out1.pqc_leaf.entry(),
            out2.pqc_leaf.entry(),
            "PQC leaf must be deterministic"
        );
        assert_eq!(out1.y, out2.y, "y must be deterministic");
        assert_eq!(out1.z, out2.z, "z must be deterministic");
        assert_eq!(
            out1.k_amount, out2.k_amount,
            "k_amount must be deterministic"
        );
    }

    #[test]
    fn rederive_combined_ss_matches_construct() {
        let kem = HybridX25519MlKem;
        let (pk, _sk) = kem.keypair_generate().unwrap();

        let tx_key = random_tx_key();
        let spend_key = (G * Scalar::random(&mut rand::rngs::OsRng))
            .compress()
            .to_bytes();
        let amount = 500_000u64;
        let idx = 3u64;

        let out = construct_output(
            tx_key
                .output_positions(usize::try_from(idx).unwrap() + 1)
                .at(idx)
                .unwrap(),
            crate::recipient::SoloRecipient::mapped(
                &spend_key,
                &pk.x25519,
                &pk.ml_kem,
                test_anchor(),
            ),
            amount,
        )
        .unwrap();

        let (ss_re, x25519_eph_re, ml_kem_ct_re) = tx_key
            .rederive_combined_ss(&pk.x25519, &pk.ml_kem, idx)
            .unwrap();

        assert_eq!(
            x25519_eph_re, out.kem_ciphertext_x25519,
            "rederived X25519 eph pk must match on-chain ciphertext"
        );
        assert_eq!(
            ml_kem_ct_re, out.kem_ciphertext_ml_kem,
            "rederived ML-KEM CT must match on-chain ciphertext"
        );

        let derived_o = derive_output_key(&ss_re.0, &spend_key, idx).unwrap();
        assert_eq!(
            derived_o, out.output_key,
            "rederived combined_ss must produce same output key as construct"
        );

        let ps = derive_proof_secrets(&ss_re.0, idx);
        assert_eq!(ps.y, out.y, "rederived y must match construct");
        assert_eq!(ps.z, out.z, "rederived z must match construct");
        assert_eq!(
            ps.k_amount, out.k_amount,
            "rederived k_amount must match construct"
        );
    }

    #[test]
    fn derive_proof_secrets_narrow_projection() {
        let kem = HybridX25519MlKem;
        let (pk, _) = kem.keypair_generate().unwrap();

        let tx_key = random_tx_key();
        let idx = 0u64;

        let (ss, _, _) = tx_key
            .rederive_combined_ss(&pk.x25519, &pk.ml_kem, idx)
            .unwrap();

        let ps = derive_proof_secrets(&ss.0, idx);

        assert_ne!(ps.ho, [0u8; 32], "ho must not be zero");
        assert_ne!(ps.y, [0u8; 32], "y must not be zero");
        assert_ne!(ps.z, [0u8; 32], "z must not be zero");
        assert_ne!(ps.k_amount, [0u8; 32], "k_amount must not be zero");

        let full_secrets = crate::derivation::derive_output_secrets(&ss.0, idx);
        assert_eq!(
            ps.ho, full_secrets.ho,
            "ProofSecrets.ho must equal OutputSecrets.ho"
        );
        assert_eq!(
            ps.y, full_secrets.y,
            "ProofSecrets.y must equal OutputSecrets.y"
        );
        assert_eq!(
            ps.z, full_secrets.z,
            "ProofSecrets.z must equal OutputSecrets.z"
        );
        assert_eq!(
            ps.k_amount, full_secrets.k_amount,
            "ProofSecrets.k_amount must equal OutputSecrets.k_amount"
        );
    }

    #[test]
    fn derive_output_key_matches_construct() {
        let kem = HybridX25519MlKem;
        let (pk, _) = kem.keypair_generate().unwrap();

        let tx_key = random_tx_key();
        let spend_key = (G * Scalar::random(&mut rand::rngs::OsRng))
            .compress()
            .to_bytes();

        for idx in 0..4u64 {
            let out = construct_output(
                tx_key
                    .output_positions(usize::try_from(idx).unwrap() + 1)
                    .at(idx)
                    .unwrap(),
                crate::recipient::SoloRecipient::mapped(
                    &spend_key,
                    &pk.x25519,
                    &pk.ml_kem,
                    test_anchor(),
                ),
                1000,
            )
            .unwrap();

            let (ss, _, _) = tx_key
                .rederive_combined_ss(&pk.x25519, &pk.ml_kem, idx)
                .unwrap();

            let derived_o = derive_output_key(&ss.0, &spend_key, idx).unwrap();
            assert_eq!(
                derived_o, out.output_key,
                "derive_output_key must match construct_output's O at index {idx}"
            );
        }
    }

    #[test]
    fn derive_output_key_rejects_identity() {
        let fake_ss = [0x42u8; 64];
        let identity = EdwardsPoint::default().compress().to_bytes();

        let result = derive_output_key(&fake_ss, &identity, 0);
        assert!(result.is_err(), "identity spend key must be rejected");
        eprintln!(
            "derive_output_key identity rejection: {:?}",
            result.unwrap_err()
        );
    }

    #[test]
    fn derive_output_key_rejects_torsion_point() {
        let fake_ss = [0x42u8; 64];

        // Small-order torsion point (order 8): the bytes of the
        // non-trivial low-order point on Curve25519.
        let torsion_bytes: [u8; 32] = {
            let mut b = [0u8; 32];
            // c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa
            // is a well-known small-order point
            let hex = "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa";
            for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
                b[i] = u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap();
            }
            b
        };

        if let Some(pt) = CompressedEdwardsY(torsion_bytes).decompress() {
            if !pt.is_torsion_free() {
                let result = derive_output_key(&fake_ss, &torsion_bytes, 0);
                assert!(result.is_err(), "torsion point spend key must be rejected");
                eprintln!(
                    "derive_output_key torsion rejection: {:?}",
                    result.unwrap_err()
                );
            }
        }
    }

    #[test]
    fn recover_spend_pubkey_round_trip() {
        let kem = HybridX25519MlKem;
        let (pk, _) = kem.keypair_generate().unwrap();

        let tx_key = random_tx_key();
        let spend_key = (G * Scalar::random(&mut rand::rngs::OsRng))
            .compress()
            .to_bytes();

        for idx in 0..3u64 {
            let (ss, _, _) = tx_key
                .rederive_combined_ss(&pk.x25519, &pk.ml_kem, idx)
                .unwrap();

            let output_key = derive_output_key(&ss.0, &spend_key, idx).unwrap();
            let recovered_b = recover_recipient_spend_pubkey(&ss.0, &output_key, idx).unwrap();

            assert_eq!(
                recovered_b, spend_key,
                "recovered spend pubkey must match original at index {idx}"
            );
        }
    }

    #[test]
    fn decrypt_amount_round_trip() {
        let kem = HybridX25519MlKem;
        let (pk, _) = kem.keypair_generate().unwrap();

        let tx_key = random_tx_key();
        let spend_key = (G * Scalar::random(&mut rand::rngs::OsRng))
            .compress()
            .to_bytes();

        let amounts = [0u64, 1, 999, 1_000_000_000, u64::MAX];
        let positions = tx_key.output_positions(amounts.len());
        for (idx, &amount) in amounts.iter().enumerate() {
            let out = construct_output(
                positions.at(idx as u64).unwrap(),
                crate::recipient::SoloRecipient::mapped(
                    &spend_key,
                    &pk.x25519,
                    &pk.ml_kem,
                    test_anchor(),
                ),
                amount,
            )
            .unwrap();

            let (ss, _, _) = tx_key
                .rederive_combined_ss(&pk.x25519, &pk.ml_kem, idx as u64)
                .unwrap();

            let decrypted =
                decrypt_amount(&ss.0, &out.enc_amount_bytes(), out.amount_tag(), idx as u64)
                    .unwrap();
            assert_eq!(
                decrypted, amount,
                "decrypted amount must match original (amount={amount}, idx={idx})"
            );
        }
    }

    #[test]
    fn decrypt_amount_wrong_tag_fails() {
        let kem = HybridX25519MlKem;
        let (pk, _) = kem.keypair_generate().unwrap();

        let tx_key = random_tx_key();
        let spend_key = (G * Scalar::random(&mut rand::rngs::OsRng))
            .compress()
            .to_bytes();

        let out = construct_output(
            tx_key.output_positions(1).at(0).unwrap(),
            crate::recipient::SoloRecipient::mapped(
                &spend_key,
                &pk.x25519,
                &pk.ml_kem,
                test_anchor(),
            ),
            12345,
        )
        .unwrap();

        let (ss, _, _) = tx_key
            .rederive_combined_ss(&pk.x25519, &pk.ml_kem, 0)
            .unwrap();

        let bad_tag = out.amount_tag().wrapping_add(1);
        let result = decrypt_amount(&ss.0, &out.enc_amount_bytes(), bad_tag, 0);
        assert!(result.is_err(), "wrong amount_tag must be rejected");
        let err = format!("{}", result.unwrap_err());
        assert!(
            err.contains("amount_tag mismatch"),
            "expected amount_tag mismatch error, got: {err}"
        );
    }

    /// Helper: get `combined_ss` and a valid `Hp(O)` point for key image tests.
    fn setup_key_image_test() -> (
        [u8; 64], // combined_ss
        [u8; 32], // spend_secret (scalar b)
        [u8; 32], // output_key O
        [u8; 32], // hp_of_output (a valid prime-order point, NOT real hash_to_ec)
        u64,      // output_index
    ) {
        let kem = HybridX25519MlKem;
        let (pk, _) = kem.keypair_generate().unwrap();

        let tx_key = random_tx_key();
        let spend_scalar = Scalar::random(&mut rand::rngs::OsRng);
        let spend_key = (G * spend_scalar).compress().to_bytes();
        let idx = 2u64;

        let out = construct_output(
            tx_key
                .output_positions(usize::try_from(idx).unwrap() + 1)
                .at(idx)
                .unwrap(),
            crate::recipient::SoloRecipient::mapped(
                &spend_key,
                &pk.x25519,
                &pk.ml_kem,
                test_anchor(),
            ),
            1000,
        )
        .unwrap();

        let (ss, _, _) = tx_key
            .rederive_combined_ss(&pk.x25519, &pk.ml_kem, idx)
            .unwrap();

        // Use a deterministic stand-in for Hp(O): hash output_key to a curve point
        // In production the caller hashes O to the curve. For testing, we use
        // the basepoint scaled by a hash (guaranteed prime-order and non-identity).
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"test-hp-of-output");
        hasher.update(&out.output_key);
        let hash: [u8; 32] = hasher.finalize().into();
        let hp_scalar = Scalar::from_bytes_mod_order(hash);
        let hp_point = (G * hp_scalar).compress().to_bytes();

        (ss.0, spend_scalar.to_bytes(), out.output_key, hp_point, idx)
    }

    #[test]
    fn key_image_is_deterministic() {
        let (combined_ss, spend_secret, _output_key, hp_of_output, idx) = setup_key_image_test();

        let r1 = compute_output_key_image(&combined_ss, idx, &spend_secret, &hp_of_output).unwrap();
        let r2 = compute_output_key_image(&combined_ss, idx, &spend_secret, &hp_of_output).unwrap();

        assert_eq!(
            r1.key_image, r2.key_image,
            "key image must be deterministic"
        );
        assert_eq!(
            r1.spend_secret_x.as_ref(),
            r2.spend_secret_x.as_ref(),
            "spend_secret_x must be deterministic"
        );
    }

    #[test]
    fn key_image_rejects_identity_hp() {
        let (combined_ss, spend_secret, _, _, idx) = setup_key_image_test();

        let identity = EdwardsPoint::default().compress().to_bytes();
        let result = compute_output_key_image(&combined_ss, idx, &spend_secret, &identity);
        assert!(result.is_err(), "identity Hp(O) must be rejected");
        eprintln!(
            "key_image identity Hp(O) rejection: {:?}",
            result.unwrap_err()
        );
    }

    #[test]
    fn key_image_rejects_non_canonical_spend_secret() {
        let (combined_ss, _, _, hp_of_output, idx) = setup_key_image_test();

        // L (the group order) is NOT a valid canonical scalar
        let l_bytes: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];

        let result = compute_output_key_image(&combined_ss, idx, &l_bytes, &hp_of_output);
        assert!(
            result.is_err(),
            "non-canonical spend secret must be rejected"
        );
        eprintln!(
            "key_image non-canonical rejection: {:?}",
            result.unwrap_err()
        );
    }

    #[test]
    fn full_proof_pipeline_end_to_end() {
        let kem = HybridX25519MlKem;
        let (pk, sk) = kem.keypair_generate().unwrap();

        let tx_key = random_tx_key();
        let spend_scalar = Scalar::random(&mut rand::rngs::OsRng);
        let spend_key = (G * spend_scalar).compress().to_bytes();
        let amount = 7_500_000u64;
        let idx = 1u64;

        // Step 1: Sender constructs output
        let out = construct_output(
            tx_key
                .output_positions(usize::try_from(idx).unwrap() + 1)
                .at(idx)
                .unwrap(),
            crate::recipient::SoloRecipient::mapped(
                &spend_key,
                &pk.x25519,
                &pk.ml_kem,
                test_anchor(),
            ),
            amount,
        )
        .unwrap();
        eprintln!(
            "[pipeline] constructed output O={}",
            hex::encode(out.output_key)
        );

        // Step 2: Sender rederives combined_ss from tx_key (outbound proof path)
        let (ss_re, x25519_eph_re, ml_kem_ct_re) = tx_key
            .rederive_combined_ss(&pk.x25519, &pk.ml_kem, idx)
            .unwrap();
        assert_eq!(
            x25519_eph_re, out.kem_ciphertext_x25519,
            "KEM CT X25519 integrity"
        );
        assert_eq!(
            ml_kem_ct_re, out.kem_ciphertext_ml_kem,
            "KEM CT ML-KEM integrity"
        );
        eprintln!("[pipeline] rederived combined_ss, KEM CT matches on-chain");

        // Step 3: Derive proof secrets (narrow projection)
        let ps = derive_proof_secrets(&ss_re.0, idx);
        assert_eq!(ps.y, out.y, "proof_secrets.y must match construct y");
        assert_eq!(ps.z, out.z, "proof_secrets.z must match construct z");
        assert_eq!(
            ps.k_amount, out.k_amount,
            "proof_secrets.k_amount must match construct k_amount"
        );
        eprintln!("[pipeline] derived ProofSecrets (ho, y, z, k_amount)");

        // Step 4: Derive output key and verify
        let derived_o = derive_output_key(&ss_re.0, &spend_key, idx).unwrap();
        assert_eq!(derived_o, out.output_key, "derived O must match");
        eprintln!("[pipeline] derive_output_key matches construct");

        // Step 5: Recover spend pubkey
        let recovered_b = recover_recipient_spend_pubkey(&ss_re.0, &out.output_key, idx).unwrap();
        assert_eq!(
            recovered_b, spend_key,
            "recovered B' must match original spend key"
        );
        eprintln!("[pipeline] recover_recipient_spend_pubkey round-trips");

        // Step 6: Decrypt amount
        let decrypted =
            decrypt_amount(&ss_re.0, &out.enc_amount_bytes(), out.amount_tag(), idx).unwrap();
        assert_eq!(decrypted, amount, "decrypted amount must match");
        eprintln!("[pipeline] decrypt_amount = {decrypted}");

        // Step 7: Recipient scans and verifies
        let scanned = scan_output(
            &sk.x25519,
            &sk.ml_kem,
            &out.kem_ciphertext_x25519,
            &out.kem_ciphertext_ml_kem,
            &out.output_key,
            &out.commitment,
            &out.enc_amount_bytes(),
            out.amount_tag(),
            &out.enc_label_bytes(),
            out.label_tag(),
            out.view_tag_prefilter,
            &spend_key,
            idx,
        )
        .unwrap();
        assert_eq!(scanned.amount, amount, "scan amount must match");
        eprintln!("[pipeline] scan_output succeeds, amount={}", scanned.amount);

        // Step 8: Compute key image (using test stand-in for Hp(O))
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"test-hp-of-output");
        hasher.update(&out.output_key);
        let hash: [u8; 32] = hasher.finalize().into();
        let hp_scalar = Scalar::from_bytes_mod_order(hash);
        let hp_point = (G * hp_scalar).compress().to_bytes();

        let ki_result =
            compute_output_key_image(&ss_re.0, idx, &spend_scalar.to_bytes(), &hp_point).unwrap();

        assert_ne!(
            ki_result.key_image.as_bytes(),
            &[0u8; 32],
            "key image must not be zero"
        );
        eprintln!(
            "[pipeline] key_image computed: {}",
            hex::encode(ki_result.key_image.as_bytes())
        );

        // Verify x = ho + b
        let ho_scalar: Scalar =
            Option::from(Scalar::from_canonical_bytes(ps.ho)).expect("ho must be canonical");
        let expected_x = ho_scalar + spend_scalar;
        assert_eq!(
            ki_result.spend_secret_x.as_ref(),
            &expected_x.to_bytes(),
            "spend_secret_x must equal ho + b"
        );

        // Verify I = x * Hp(O)
        let hp_pt = CompressedEdwardsY(hp_point).decompress().unwrap();
        let expected_ki = (expected_x * hp_pt).compress().to_bytes();
        assert_eq!(
            ki_result.key_image.as_bytes(),
            &expected_ki,
            "key image must equal x * Hp(O)"
        );
        eprintln!("[pipeline] key image algebraically verified: I = x * Hp(O)");

        eprintln!("[pipeline] full pipeline passed");
    }

    #[test]
    fn constructed_wire_label_decrypts_to_the_sentinel() {
        // Byte order of assemble() is pinned next to the type. This test
        // pins the property assemble cannot: construct_output stored a real
        // ciphertext of the sentinel, not the sentinel in the clear.
        //
        // Asserted by decrypting rather than by `assert_ne!(ct, plaintext)`.
        // That inequality is what this test first used and it was wrong twice
        // over: it is probabilistic (a uniform ciphertext equals any fixed
        // plaintext with probability 2^-64, so the test could flake), and it is
        // weak (it passes for *any* value that merely differs from the
        // sentinel, including a hand-written constant). Decrypting is
        // deterministic and states the property actually wanted.
        let kem = HybridX25519MlKem;
        let (pk, _) = kem.keypair_generate().unwrap();
        let spend_key = (G * Scalar::random(&mut rand::rngs::OsRng))
            .compress()
            .to_bytes();
        let od = construct_output(
            random_tx_key().output_positions(1).at(0).unwrap(),
            crate::recipient::SoloRecipient::mapped(
                &spend_key,
                &pk.x25519,
                &pk.ml_kem,
                test_anchor(),
            ),
            100,
        )
        .unwrap();

        assert_eq!(
            decrypt_label_plaintext(od.enc_label_wire().ciphertext(), &od.k_label),
            sentinel_plaintext(),
            "the wire label must decrypt to the sentinel under this output's k_label"
        );
    }

    #[test]
    fn different_tx_keys_produce_different_outputs() {
        let kem = HybridX25519MlKem;
        let (pk, _) = kem.keypair_generate().unwrap();

        let spend_key = (G * Scalar::random(&mut rand::rngs::OsRng))
            .compress()
            .to_bytes();

        let tx_key1 = random_tx_key();
        let tx_key2 = random_tx_key();

        let out1 = construct_output(
            tx_key1.output_positions(1).at(0).unwrap(),
            crate::recipient::SoloRecipient::mapped(
                &spend_key,
                &pk.x25519,
                &pk.ml_kem,
                test_anchor(),
            ),
            100,
        )
        .unwrap();
        let out2 = construct_output(
            tx_key2.output_positions(1).at(0).unwrap(),
            crate::recipient::SoloRecipient::mapped(
                &spend_key,
                &pk.x25519,
                &pk.ml_kem,
                test_anchor(),
            ),
            100,
        )
        .unwrap();

        assert_ne!(
            out1.output_key, out2.output_key,
            "different tx_keys must produce different O"
        );
        assert_ne!(
            out1.kem_ciphertext_x25519, out2.kem_ciphertext_x25519,
            "different tx_keys must produce different X25519 eph keys"
        );
        assert_ne!(
            out1.kem_ciphertext_ml_kem, out2.kem_ciphertext_ml_kem,
            "different tx_keys must produce different ML-KEM CTs"
        );
    }

    #[test]
    fn rederive_combined_ss_rejects_wrong_kem_ek_length() {
        let tx_key = random_tx_key();
        let x25519_pk = [0x42u8; 32];
        let bad_ek = vec![0u8; 100]; // wrong length

        let result = tx_key.rederive_combined_ss(&x25519_pk, &bad_ek, 0);
        assert!(result.is_err(), "wrong ML-KEM EK length must be rejected");
    }

    // ======================================================================
    // Phase 10: View-key-derived X25519 round-trip and low-order rejection
    // ======================================================================

    #[test]
    fn construct_scan_round_trip_with_view_key_derived_x25519() {
        use crate::montgomery::{ed25519_pk_to_x25519_pk, ed25519_sk_as_montgomery_scalar};

        let kem = HybridX25519MlKem;

        // Generate view keypair (Ed25519)
        let view_scalar = Scalar::random(&mut rand::rngs::OsRng);
        let view_pub =
            (&view_scalar * curve25519_dalek::constants::ED25519_BASEPOINT_TABLE).compress();

        // Derive X25519 from the view key
        let x25519_pub = ed25519_pk_to_x25519_pk(&view_pub.0).unwrap();
        let x25519_sec = ed25519_sk_as_montgomery_scalar(&view_scalar.to_bytes());

        // Generate ML-KEM keypair
        let (full_pk, full_sk) = kem.keypair_generate().unwrap();

        // Use the view-key-derived X25519 instead of the random one from keypair_generate
        let tx_key = random_tx_key();
        let spend_scalar = Scalar::random(&mut rand::rngs::OsRng);
        let spend_key = (G * spend_scalar).compress().to_bytes();
        let amount = 42_000_000u64;
        let idx = 0u64;

        // Sender constructs with view-key-derived X25519
        let out = construct_output(
            tx_key
                .output_positions(usize::try_from(idx).unwrap() + 1)
                .at(idx)
                .unwrap(),
            crate::recipient::SoloRecipient::mapped(
                &spend_key,
                &x25519_pub,
                &full_pk.ml_kem,
                test_anchor(),
            ),
            amount,
        )
        .unwrap();

        // Recipient scans using the view-key-derived secret
        let recovered = scan_output_recover(
            &x25519_sec.to_bytes(),
            &full_sk.ml_kem,
            &out.kem_ciphertext_x25519,
            &out.kem_ciphertext_ml_kem,
            &out.output_key,
            &out.commitment,
            &out.enc_amount_bytes(),
            out.amount_tag(),
            &out.enc_label_bytes(),
            out.label_tag(),
            out.view_tag_prefilter,
            idx,
        )
        .unwrap();

        assert_eq!(recovered.amount, amount, "amount must match");
        assert_eq!(
            recovered.pqc_public_key, out.pqc_public_key,
            "PQC public key must match"
        );
    }

    #[test]
    fn construct_scan_round_trip_multiple_outputs_with_view_key_x25519() {
        use crate::montgomery::{ed25519_pk_to_x25519_pk, ed25519_sk_as_montgomery_scalar};

        let kem = HybridX25519MlKem;

        let view_scalar = Scalar::random(&mut rand::rngs::OsRng);
        let view_pub =
            (&view_scalar * curve25519_dalek::constants::ED25519_BASEPOINT_TABLE).compress();
        let x25519_pub = ed25519_pk_to_x25519_pk(&view_pub.0).unwrap();
        let x25519_sec = ed25519_sk_as_montgomery_scalar(&view_scalar.to_bytes());

        let (full_pk, full_sk) = kem.keypair_generate().unwrap();
        let tx_key = random_tx_key();
        let spend_key = (G * Scalar::random(&mut rand::rngs::OsRng))
            .compress()
            .to_bytes();

        for idx in 0u64..5 {
            let amount = (idx + 1) * 1_000_000;
            let out = construct_output(
                tx_key
                    .output_positions(usize::try_from(idx).unwrap() + 1)
                    .at(idx)
                    .unwrap(),
                crate::recipient::SoloRecipient::mapped(
                    &spend_key,
                    &x25519_pub,
                    &full_pk.ml_kem,
                    test_anchor(),
                ),
                amount,
            )
            .unwrap();

            let recovered = scan_output_recover(
                &x25519_sec.to_bytes(),
                &full_sk.ml_kem,
                &out.kem_ciphertext_x25519,
                &out.kem_ciphertext_ml_kem,
                &out.output_key,
                &out.commitment,
                &out.enc_amount_bytes(),
                out.amount_tag(),
                &out.enc_label_bytes(),
                out.label_tag(),
                out.view_tag_prefilter,
                idx,
            )
            .unwrap();

            assert_eq!(recovered.amount, amount, "amount mismatch at output {idx}");
        }
    }

    #[test]
    fn scan_output_recover_rejects_low_order_x25519_ephemeral() {
        let kem = HybridX25519MlKem;
        let (recipient_pk, recipient_sk) = kem.keypair_generate().unwrap();
        let tx_key = TxKey::seeded([0x11u8; 32]);
        let spend_key = (G * Scalar::random(&mut rand::rngs::OsRng))
            .compress()
            .to_bytes();
        let out = construct_output(
            tx_key.output_positions(1).at(0).unwrap(),
            crate::recipient::SoloRecipient::mapped(
                &spend_key,
                &recipient_pk.x25519,
                &recipient_pk.ml_kem,
                test_anchor(),
            ),
            100,
        )
        .unwrap();

        // All known low-order u-coordinates on Curve25519
        let low_order_u_coords: Vec<[u8; 32]> = {
            let mut pts = Vec::new();

            // u = 0 (identity, order 1)
            pts.push([0u8; 32]);

            // u = 1 (order 2)
            let mut u1 = [0u8; 32];
            u1[0] = 1;
            pts.push(u1);

            // u = p-1 = 2^255 - 20 (order 4)
            let mut pm1 = [0u8; 32];
            pm1[0] = 0xEC;
            for byte in pm1.iter_mut().skip(1).take(30) {
                *byte = 0xFF;
            }
            pm1[31] = 0x7F;
            pts.push(pm1);

            // Additional low-order points from the 8-torsion subgroup.
            // These are the u-coordinates of the remaining 9 small-subgroup points
            // (total 12 points on the twist and curve combined).
            // u = 325606250916557431795983626356110631294008115727848805560023387167927233504
            // (from https://cr.yp.to/ecdh.html)
            let u_order8_a: [u8; 32] = [
                0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
                0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
                0x5f, 0x49, 0xb8, 0x00,
            ];
            pts.push(u_order8_a);

            // u = 39382357235489614581723060781553021112529911719440698176882885853963445705823
            let u_order8_b: [u8; 32] = [
                0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
                0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
                0xd0, 0x9f, 0x11, 0x57,
            ];
            pts.push(u_order8_b);

            pts
        };

        for (i, low_order_u) in low_order_u_coords.iter().enumerate() {
            let result = scan_output_recover(
                &recipient_sk.x25519,
                &recipient_sk.ml_kem,
                low_order_u,
                &out.kem_ciphertext_ml_kem,
                &out.output_key,
                &out.commitment,
                &out.enc_amount_bytes(),
                out.amount_tag(),
                &out.enc_label_bytes(),
                out.label_tag(),
                out.view_tag_prefilter,
                0,
            );
            assert!(
                result.is_err(),
                "low-order point {i} (u={:02x}{:02x}...) must be rejected",
                low_order_u[0],
                low_order_u[1],
            );
            match result.unwrap_err() {
                CryptoError::LowOrderPoint => {}
                other => panic!("low-order point {i} should give LowOrderPoint, got {other:?}"),
            }
        }
    }

    #[test]
    fn scan_output_rejects_low_order_x25519_ephemeral() {
        use crate::montgomery::ed25519_sk_as_montgomery_scalar;

        let kem = HybridX25519MlKem;
        let (_, full_sk) = kem.keypair_generate().unwrap();

        let view_scalar = Scalar::random(&mut rand::rngs::OsRng);
        let x25519_sec = ed25519_sk_as_montgomery_scalar(&view_scalar.to_bytes());
        let spend_key = (G * Scalar::random(&mut rand::rngs::OsRng))
            .compress()
            .to_bytes();

        // u = 0 (identity)
        let zero_eph = [0u8; 32];
        let result = scan_output(
            &x25519_sec.to_bytes(),
            &full_sk.ml_kem,
            &zero_eph,
            &vec![0u8; 1088],
            &[0u8; 32],
            &[0u8; 32],
            &[0u8; 8],
            0,
            &[0u8; 8],
            0,
            0,
            &spend_key,
            0,
        );
        assert!(
            result.is_err(),
            "zero ephemeral must be rejected by scan_output"
        );
    }

    /// FA-6 §6.4: universal decap must not panic on attacker-authored CT.
    #[test]
    fn scan_output_garbage_ml_kem_ct_no_panic() {
        use crate::montgomery::ed25519_sk_as_montgomery_scalar;

        let kem = HybridX25519MlKem;
        let (pk, full_sk) = kem.keypair_generate().unwrap();
        let tx_key = TxKey::seeded([0x42u8; 32]);
        let spend_key = (G * Scalar::random(&mut rand::rngs::OsRng))
            .compress()
            .to_bytes();
        let out = construct_output(
            tx_key.output_positions(1).at(0).unwrap(),
            crate::recipient::SoloRecipient::mapped(
                &spend_key,
                &pk.x25519,
                &pk.ml_kem,
                test_anchor(),
            ),
            100,
        )
        .unwrap();

        let view_scalar = Scalar::random(&mut rand::rngs::OsRng);
        let x25519_sec = ed25519_sk_as_montgomery_scalar(&view_scalar.to_bytes());
        let garbage_ct = vec![0xABu8; ML_KEM_768_CT_LEN];

        let result = scan_output(
            &x25519_sec.to_bytes(),
            &full_sk.ml_kem,
            &out.kem_ciphertext_x25519,
            &garbage_ct,
            &out.output_key,
            &out.commitment,
            &out.enc_amount_bytes(),
            out.amount_tag(),
            &out.enc_label_bytes(),
            out.label_tag(),
            out.view_tag_prefilter,
            &spend_key,
            0,
        );
        assert!(result.is_err());
    }
}
