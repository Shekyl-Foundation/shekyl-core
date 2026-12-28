// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Option E′ multisig outputs: the sender's constructor and the member's
//! receive check (`docs/PQC_MULTISIG.md` §7–§8).
//!
//! A multisig output is a solo output to the group, plus one thing per
//! member:
//!
//! - **The solo part.** [`construct_multisig_output`] runs the solo output
//!   core with spend key `B_group + Y_group` and KEM key `KEM_group`, so
//!   `O = ho·G + B_group + (y_group + y_kem)·T`, the `0x06` ciphertext, the
//!   commitment and the encrypted amount and label are exactly a solo
//!   output's. Every member holds the group KEM secret and `b`, so every
//!   member scans, sees the amount and computes the key image alone.
//! - **The per-member part** (the `0x0D` entry). For each member `i` the
//!   sender encapsulates to `KEM_i`. Member `i` alone recovers `ss_i`, and
//!   its per-output hybrid signing key `pk_i` derives from it, so no member
//!   can sign for another: the PQ leg stays M-of-N. The sender publishes
//!   `h_i = frame(shekyl/multisig-key-hash-v1, network_id, [pk_i])` for every
//!   member, encrypted under the group secret, and forgets `ss_i` and `pk_i`.
//! - **The leaf.** `CM` commits to the committed form
//!   `0x02 ‖ n ‖ m ‖ h_1 … h_n`, blinded from the group secret, not to any
//!   solo per-output key. The solo constructor's per-output key is never
//!   made: every member could derive it, which would make the PQ leg 1-of-N.
//!
//! The hashes are encrypted because in the clear they would equal the
//! committed form a spend reveals, and link the spend to its output.

use crate::secret_scalar::canonical_secret_scalar;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use curve25519_dalek::edwards::EdwardsPoint;
use hkdf::Hkdf;
use sha2::Sha512;
use shekyl_address::multisig_address::{MultisigAddressPayload, HYBRID_KEM_PUBKEY_LEN};
use shekyl_curve_primitives::Commitment;
use shekyl_network::NetworkId;
use subtle::ConstantTimeEq;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::claim_key::ClaimAnchor;
use crate::derivation::{derive_multisig_key_hashes_key, derive_output_secrets};
use crate::encrypted_output_field::EncryptedOutputField;
use crate::error::CryptoError;
use crate::kem::{HybridKemSecretKey, X25519_KEM_CT_LEN};
use crate::key_image::KeyImage;
use crate::keys::SpendPublicKey;
use crate::leaf_commitment::{
    pqc_leaf_opening, EntryAgreement, PqcLeafCommitment, PqcLeafCommitmentError, PqcLeafEntry,
    PQC_LEAF_ENTRY_LEN, PQC_LEAF_POINT_LEN,
};
use crate::multisig::{multisig_key_hash, MultisigCommittedForm, MULTISIG_KEY_HASH_LEN};
use crate::output::{
    compute_output_key_image, construct_output_core, encapsulate_deterministic, recover_combined_ss,
};
use crate::output_mask::OutputMask;
use crate::output_order::OutputPosition;
use crate::signature::{
    HybridEd25519MlDsa, HybridPublicKey, HybridSecretKey, HybridSignature, SignatureScheme,
    SCHEME_DOMAIN_PQC_AUTH_TX_MULTISIG,
};
use shekyl_curve_generators::biased_hash_to_point;
use shekyl_types::SigningPayloadHash;

/// The HKDF info label a member's per-output hybrid signing seed expands
/// under, from that member's KEM shared secret `ss_i`
/// (`CRYPTO_DOMAIN_REGISTRY.tsv`, mechanism 2, `local:per-output-secret`).
pub const LABEL_MULTISIG_MEMBER_SIGN: &[u8] = b"shekyl-v31-hybrid-sign";

/// Bytes of the AEAD tag after the encrypted key hashes.
pub const MULTISIG_HASHES_TAG_LEN: usize = 16;

/// The hash list is the only plaintext its key ever encrypts: the key is
/// derived per output from a fresh KEM secret and the output index, so a
/// fixed nonce is never reused under one key.
const HASHES_NONCE: [u8; 12] = [0u8; 12];

/// A member's per-output hybrid signing keypair from its KEM shared secret:
/// a 64-byte seed `HKDF-SHA-512(ikm = ss_i).expand("shekyl-v31-hybrid-sign")`,
/// its first half the Ed25519 seed and its second the ML-DSA-65 seed, the
/// same two-seed shape as a solo output's per-output key.
///
/// Crate-private: the secret half never leaves this crate. A member signs
/// through [`sign_multisig_member_auth`], which derives, signs and drops it
/// in one call.
///
/// # Errors
///
/// [`CryptoError`] if ML-DSA key generation fails.
pub(crate) fn derive_multisig_member_keypair(
    member_combined_ss: &[u8; 64],
) -> Result<(HybridPublicKey, HybridSecretKey), CryptoError> {
    let hk = Hkdf::<Sha512>::new(None, member_combined_ss);
    let mut seed = Zeroizing::new([0u8; 64]);
    hk.expand(LABEL_MULTISIG_MEMBER_SIGN, seed.as_mut())
        .map_err(|_| CryptoError::KeyGenerationFailed("HKDF-Expand failed".into()))?;
    crate::derivation::hybrid_keypair_from_seed(&seed)
}

const _: () = assert!(
    X25519_KEM_CT_LEN == shekyl_address::multisig_address::X25519_U_LEN,
    "the address canonical-u check and this split name different widths"
);

fn split_kem_pubkey(pubkey: &[u8]) -> Result<([u8; 32], &[u8]), CryptoError> {
    if pubkey.len() != HYBRID_KEM_PUBKEY_LEN {
        return Err(CryptoError::InvalidKeyMaterial);
    }
    let (x25519, ml_kem) = pubkey.split_at(X25519_KEM_CT_LEN);
    Ok((x25519.try_into().expect("32 bytes"), ml_kem))
}

fn group_point(bytes: &[u8; 32]) -> Result<EdwardsPoint, CryptoError> {
    SpendPublicKey::from_canonical_bytes(*bytes).prime_order_point()
}

/// Whether an output can be built to this group: the points, the spend key
/// their sum compresses to, and every KEM key. These are the refusals
/// [`construct_multisig_output`] makes on the address, and none of the
/// transaction work. A sender checks a group here before it selects inputs.
///
/// The address crate stores `b_group` and `y_group` as opaque bytes. Their
/// prime-order check, and the ML-KEM parse the address crate does not make,
/// live here because this is where the points are used.
///
/// # Errors
///
/// [`CryptoError::InvalidKeyMaterial`] when a group point is not
/// prime-order, when the points' sum is the identity, or when a KEM key is
/// the wrong length. [`CryptoError::LowOrderPoint`] and
/// [`CryptoError::EncapsulationFailed`] when a KEM key cannot be
/// encapsulated to.
pub fn check_group_keys(address: &MultisigAddressPayload) -> Result<(), CryptoError> {
    let spend = group_point(address.b_group())? + group_point(address.y_group())?;
    let spend_key = spend.compress().to_bytes();
    let (group_x25519, group_ml_kem) = split_kem_pubkey(address.group_kem_pubkey())?;
    crate::output::check_recipient_keys(&spend_key, &group_x25519, group_ml_kem)?;
    for member in address.hybrid_kem_pubkeys() {
        let (x25519, ml_kem) = split_kem_pubkey(member)?;
        crate::output::parse_recipient_kem(&x25519, ml_kem)?;
    }
    Ok(())
}

fn hashes_aad(out_idx: u8, n: u8) -> [u8; 2] {
    [out_idx, n]
}

/// A multisig output, as the sender builds it.
///
/// The solo fields mean what they mean on [`crate::output::OutputData`];
/// there is no per-output PQC key (see the module doc). The two encrypted
/// fields are `pub(crate)` with read accessors, as on `OutputData`. The
/// sender scalars `y`, `z`, `k_amount` and `k_label` are the same set
/// `OutputData` keeps, and they are wiped on drop.
#[derive(ZeroizeOnDrop)]
pub struct MultisigOutputData {
    /// `O = ho·G + B_group + (y_group + y_kem)·T`.
    #[zeroize(skip)]
    pub output_key: [u8; 32],
    /// `C = z·G + amount·H`.
    #[zeroize(skip)]
    pub commitment: [u8; 32],
    #[zeroize(skip)]
    pub(crate) enc_amount: EncryptedOutputField,
    #[zeroize(skip)]
    pub(crate) enc_label: EncryptedOutputField,
    /// The ML-KEM view tag.
    #[zeroize(skip)]
    pub view_tag_prefilter: u8,
    /// The `0x06` ciphertext to the group KEM key: X25519 part.
    #[zeroize(skip)]
    pub kem_ciphertext_x25519: [u8; 32],
    /// The `0x06` ciphertext to the group KEM key: ML-KEM part.
    #[zeroize(skip)]
    pub kem_ciphertext_ml_kem: Vec<u8>,
    /// The `0x07` entry: `CM` over the committed form, and its record.
    /// The blinds inside are secret and wipe with the leaf.
    pub pqc_leaf: PqcLeafCommitment,
    /// The `0x0D` entry's member ciphertexts (`x25519 ‖ ml_kem`,
    /// [`crate::kem::HYBRID_KEM_CT_LEN`] bytes each), member order.
    #[zeroize(skip)]
    pub member_kem_ciphertexts: Vec<Vec<u8>>,
    /// The `0x0D` entry's encrypted key hashes and their AEAD tag.
    #[zeroize(skip)]
    pub enc_key_hashes: Vec<u8>,
    /// HKDF-derived `y` scalar (the same sender scalar [`crate::output::OutputData`] keeps).
    pub y: [u8; 32],
    /// HKDF-derived commitment mask `z`.
    pub z: [u8; 32],
    /// HKDF-derived amount encryption key.
    pub k_amount: [u8; 32],
    /// HKDF-derived label encryption key.
    pub k_label: [u8; 32],
}

impl MultisigOutputData {
    /// The output's commitment mask `z`, as the scalar it was derived as.
    #[must_use]
    pub fn commitment_mask(&self) -> OutputMask {
        OutputMask::from_derived(&self.z)
    }

    /// The `enc_amount` wire field.
    #[must_use]
    pub fn enc_amount_wire(&self) -> EncryptedOutputField {
        self.enc_amount
    }

    /// The `enc_label` wire field.
    #[must_use]
    pub fn enc_label_wire(&self) -> EncryptedOutputField {
        self.enc_label
    }
}

/// Build an output paying `amount` to the multisig group `address`, at
/// `position` (its transaction's key and its index, R-34), on the chain
/// whose id is `network`.
///
/// # Errors
///
/// As [`check_group_keys`] for the address, then the solo core's own
/// errors. [`CryptoError::InvalidInput`] for an output index above 255
/// (the `0x0D` entry names its output in one byte).
pub fn construct_multisig_output(
    position: OutputPosition<'_>,
    address: &MultisigAddressPayload,
    amount: u64,
    network: &NetworkId,
) -> Result<MultisigOutputData, CryptoError> {
    // The address's refusals first, the ones a sender checks before it
    // selects inputs: an output is built only to a group that check passes.
    check_group_keys(address)?;
    let tx_key = position.tx_key();
    let output_index = position.index();
    let out_idx = u8::try_from(output_index)
        .map_err(|_| CryptoError::InvalidInput("multisig output index above 255".into()))?;
    let spend_point = group_point(address.b_group())? + group_point(address.y_group())?;
    let spend_key = spend_point.compress().to_bytes();
    let (group_x25519, group_ml_kem) = split_kem_pubkey(address.group_kem_pubkey())?;

    let core = construct_output_core(
        position,
        &group_x25519,
        group_ml_kem,
        &spend_key,
        amount,
        &crate::label::sentinel_plaintext(),
    )?;

    let mut member_kem_ciphertexts = Vec::with_capacity(address.hybrid_kem_pubkeys().len());
    let mut key_hashes = Vec::with_capacity(address.hybrid_kem_pubkeys().len());
    for member_kem in address.hybrid_kem_pubkeys() {
        let (x25519, ml_kem) = split_kem_pubkey(member_kem)?;
        let member = encapsulate_deterministic(tx_key, &x25519, ml_kem, output_index)?;
        let (member_pk, _member_sk) = derive_multisig_member_keypair(&member.combined_ss.0)?;
        key_hashes.push(multisig_key_hash(network, &member_pk));
        let mut ct = Vec::with_capacity(X25519_KEM_CT_LEN + member.ml_kem_ct.len());
        ct.extend_from_slice(&member.x25519_ct);
        ct.extend_from_slice(&member.ml_kem_ct);
        member_kem_ciphertexts.push(ct);
        // `member` (its shared secrets) and the keypair drop here, wiped.
    }

    let committed = MultisigCommittedForm::new(address.m_required(), key_hashes)
        .map_err(|_| CryptoError::InvalidKeyMaterial)?;
    let n = committed.n_total();
    // The record binds the group's anchor, read off its address as a
    // sender reads a solo recipient's (`PQ_OUTPUT_KEY_CUSTODY.md` §12.3).
    let group_anchor = ClaimAnchor::from_wire_unverified(*address.group_anchor());
    let pqc_leaf = pqc_leaf_opening(&core.combined_ss.0, output_index, &committed.to_bytes())
        .map_err(|e| CryptoError::KeyGenerationFailed(format!("multisig leaf commitment: {e:?}")))?
        .with_record(&group_anchor, amount);

    let key = derive_multisig_key_hashes_key(&core.combined_ss.0, output_index);
    let plaintext = Zeroizing::new(committed.key_hashes().concat());
    let enc_key_hashes = ChaCha20Poly1305::new((&*key).into())
        .encrypt(
            &Nonce::from(HASHES_NONCE),
            Payload {
                msg: &plaintext,
                aad: &hashes_aad(out_idx, n),
            },
        )
        .map_err(|_| CryptoError::InvalidInput("key hash encryption failed".into()))?;

    Ok(MultisigOutputData {
        output_key: core.output_key,
        commitment: core.commitment,
        enc_amount: core.enc_amount,
        enc_label: core.enc_label,
        view_tag_prefilter: core.view_tag_prefilter,
        kem_ciphertext_x25519: core.kem_ciphertext_x25519,
        kem_ciphertext_ml_kem: core.kem_ciphertext_ml_kem.clone(),
        pqc_leaf,
        member_kem_ciphertexts,
        enc_key_hashes,
        y: core.secrets.y,
        z: core.secrets.z,
        k_amount: core.secrets.k_amount,
        k_label: core.secrets.k_label,
    })
}

/// Why a member's receive check refuses an output it otherwise owns. The
/// sender can always burn an output, and this is how a member sees that it
/// did. [`Self::reach`] says whether the whole group lost it or only this
/// member's signature (R-35).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MultisigReceiveError {
    /// The entry's member count is not the group's, or this member's index
    /// is not below it.
    #[error("the multisig entry is not for a group of this size")]
    GroupSize,
    /// The key hashes do not decrypt under the output's group secret.
    #[error("the multisig entry's key hashes do not decrypt")]
    HashesUndecryptable,
    /// This member's own ciphertext does not decapsulate.
    #[error("this member's multisig ciphertext does not decapsulate")]
    MemberDecap,
    /// The hash at this member's index is not this member's key's.
    #[error("the entry's key hash for this member is not this member's key")]
    MemberKeyHash,
    /// Two decrypted key hashes are the same hash. A spend that revealed
    /// both would be refused as duplicate keys, so the output is unspendable
    /// as published. Every member can see the decrypted list.
    #[error("two of the entry's key hashes are the same hash")]
    DuplicateKeyHash,
    /// The published leaf point does not open to the committed form built
    /// from the decrypted hashes: a hash for some other member is wrong.
    /// A record that differs beside the derived point is not this refusal
    /// ([`OpenedGroupEntry::record_differs`]).
    #[error("the output's leaf does not commit to the entry's key hashes")]
    LeafMismatch,
}

/// Who an output that failed the member check is lost to (R-35).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalReach {
    /// No member can spend it: the group-level commitment does not hold.
    /// It counts in no balance.
    Everyone,
    /// The group can spend it and this member cannot sign for it: the
    /// group-level checks passed and this member's own entry did not. It is
    /// group funds, and this member cannot be a signer of an intent that
    /// spends it.
    ThisMember,
}

impl MultisigReceiveError {
    /// Who the output is lost to. The member check runs every
    /// group-level check before this member's own, so a member-level
    /// refusal means the group-level checks passed.
    #[must_use]
    pub const fn reach(self) -> RefusalReach {
        match self {
            Self::GroupSize
            | Self::HashesUndecryptable
            | Self::DuplicateKeyHash
            | Self::LeafMismatch => RefusalReach::Everyone,
            Self::MemberDecap | Self::MemberKeyHash => RefusalReach::ThisMember,
        }
    }
}

/// The receive-side context one member brings to an output its group owns.
pub struct MultisigMemberView<'a> {
    /// This member's index, `0..n`.
    pub member_index: u8,
    /// The group's member count.
    pub n_total: u8,
    /// The group's threshold.
    pub m_required: u8,
    /// This member's own hybrid KEM secret.
    pub member_kem_secret: &'a HybridKemSecretKey,
    /// The chain's network id (the key hashes bind it).
    pub network: &'a NetworkId,
    /// The group's claim anchor, the one its address carries: the record
    /// of every output paid to the group binds it.
    pub group_anchor: ClaimAnchor,
}

/// One output's `0x0D` entry, as the scanner hands it to one member.
///
/// The scanner has already selected this member's ciphertext. The receive
/// check does not need the other members' ciphertexts: it cannot open them,
/// and their contribution to the check is the decrypted hash list.
pub struct MultisigEntryView<'a> {
    /// The entry's output index byte. It is the associated data of the hash
    /// ciphertext, distinct from the `u64` output index the hash key binds.
    pub out_idx: u8,
    /// The entry's member count.
    pub n: u8,
    /// This member's X25519 ciphertext.
    pub own_x25519_ct: &'a [u8; X25519_KEM_CT_LEN],
    /// This member's ML-KEM-768 ciphertext.
    pub own_ml_kem_ct: &'a [u8],
    /// The encrypted key hashes and their tag.
    pub enc_key_hashes: &'a [u8],
}

/// What a member's check of an output the group can spend returns: the
/// committed form, which a spend reveals, and whether the published record
/// differs beside the derived point (`PQ_OUTPUT_KEY_CUSTODY.md` §12.5).
pub(crate) struct OpenedGroupEntry {
    /// The committed form the leaf point binds.
    pub(crate) committed_form: MultisigCommittedForm,
    /// The point is the group's and the record is not: the output is the
    /// group's and spendable, and marked to be moved.
    pub(crate) record_differs: bool,
}

/// Check, as one member, that an output the group owns can be spent by the
/// group as published (`docs/PQC_MULTISIG.md` §8). Returns the committed
/// form, which a spend reveals, and the record's standing.
///
/// The group-level checks run first, and every member reaches the same
/// verdict on them: the entry is for a group of this size, the key hashes
/// decrypt under the group secret, no hash repeats, and the published leaf
/// point commits to the committed form the hashes make. A record that
/// differs beside that point refuses nothing: the group's spend signs for
/// the point, and the record is reported ([`OpenedGroupEntry`]), never
/// folded into [`MultisigReceiveError::LeafMismatch`]. Only then does this
/// member check its own entry: its ciphertext decapsulates and the hash at
/// its index is its key's. So a refusal from the second half
/// ([`MultisigReceiveError::reach`] is [`RefusalReach::ThisMember`]) is
/// one where the group can still spend the output and this member cannot
/// sign for it (R-35).
///
/// `group_combined_ss` is the group KEM secret recovered for this output,
/// `amount` the amount its commitment was checked at, and `published_leaf`
/// the output's `0x07` entry. Crate-private: a wallet
/// receives a group output through
/// [`crate::multisig_receive::receive_group_output`], whose receipt only
/// this crate can make.
///
/// # Errors
///
/// [`MultisigReceiveError`], naming the first check that failed.
pub(crate) fn open_multisig_entry(
    group_combined_ss: &[u8; 64],
    output_index: u64,
    amount: u64,
    member: &MultisigMemberView<'_>,
    entry: &MultisigEntryView<'_>,
    published_leaf: &[u8; PQC_LEAF_ENTRY_LEN],
) -> Result<OpenedGroupEntry, MultisigReceiveError> {
    let n = member.n_total;
    if entry.n != n || member.member_index >= n {
        return Err(MultisigReceiveError::GroupSize);
    }

    // --- The group's checks: every member reaches the same verdict. ---

    let key = derive_multisig_key_hashes_key(group_combined_ss, output_index);
    let plaintext = Zeroizing::new(
        ChaCha20Poly1305::new((&*key).into())
            .decrypt(
                &Nonce::from(HASHES_NONCE),
                Payload {
                    msg: entry.enc_key_hashes,
                    aad: &hashes_aad(entry.out_idx, n),
                },
            )
            .map_err(|_| MultisigReceiveError::HashesUndecryptable)?,
    );
    if plaintext.len() != usize::from(n) * MULTISIG_KEY_HASH_LEN {
        return Err(MultisigReceiveError::HashesUndecryptable);
    }
    // The decrypted hashes are secret until a spend reveals the signers'
    // subset. The copy stays inside `Zeroizing` on every refusal path.
    let mut key_hashes = Zeroizing::new(
        plaintext
            .chunks_exact(MULTISIG_KEY_HASH_LEN)
            .map(|h| h.try_into().expect("chunks_exact width"))
            .collect::<Vec<[u8; MULTISIG_KEY_HASH_LEN]>>(),
    );
    // Compare them in constant time, and refuse a repeated hash:
    // `verify_multisig` would refuse the same bytes as duplicate keys.
    for (second, hash) in key_hashes.iter().enumerate() {
        if key_hashes[..second]
            .iter()
            .any(|earlier| bool::from(earlier.ct_eq(hash)))
        {
            return Err(MultisigReceiveError::DuplicateKeyHash);
        }
    }

    let committed = MultisigCommittedForm::new(member.m_required, std::mem::take(&mut *key_hashes))
        .map_err(|_| MultisigReceiveError::GroupSize)?;
    let derived = pqc_leaf_opening(group_combined_ss, output_index, &committed.to_bytes())
        .map_err(|_| MultisigReceiveError::LeafMismatch)?
        .entry_for(&member.group_anchor, amount);
    // [`PqcLeafEntry::agree`] is the compare a solo scan uses too. A point
    // that is not the group's is not the group's coin; a record that is
    // not, beside the group's point, is the coin and marked to be moved.
    let record_differs = match derived.agree(PqcLeafEntry::from_bytes(*published_leaf)) {
        EntryAgreement::PointDiffers => return Err(MultisigReceiveError::LeafMismatch),
        EntryAgreement::Same => false,
        EntryAgreement::RecordDiffers => true,
    };

    // --- This member's own entry: the group can spend the output either way. ---

    let member_ss = recover_combined_ss(
        &member.member_kem_secret.x25519,
        &member.member_kem_secret.ml_kem,
        entry.own_x25519_ct,
        entry.own_ml_kem_ct,
    )
    .map_err(|_| MultisigReceiveError::MemberDecap)?;
    let (member_pk, _member_sk) = derive_multisig_member_keypair(&member_ss.0)
        .map_err(|_| MultisigReceiveError::MemberDecap)?;
    let own_hash = multisig_key_hash(member.network, &member_pk);
    if !bool::from(own_hash.ct_eq(&committed.key_hashes()[usize::from(member.member_index)])) {
        return Err(MultisigReceiveError::MemberKeyHash);
    }
    Ok(OpenedGroupEntry {
        committed_form: committed,
        record_differs,
    })
}

/// This member's own `0x0D` ciphertext, which is all [`sign_multisig_member_auth`]
/// reads. The committed key hashes are not here: a signature under a key the
/// output did not commit fails [`crate::multisig::verify_multisig`], and ML-KEM's
/// implicit rejection would otherwise look like a successful decapsulation.
pub struct MemberOwnCiphertext<'a> {
    /// The entry's member count.
    pub n: u8,
    /// This member's X25519 ciphertext.
    pub own_x25519_ct: &'a [u8; X25519_KEM_CT_LEN],
    /// This member's ML-KEM-768 ciphertext.
    pub own_ml_kem_ct: &'a [u8],
}

/// Why a member cannot sign for an output its group owns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MultisigSignError {
    /// The ciphertext's member count is not the group's, or this member's
    /// index is not below it.
    #[error("the multisig ciphertext is not for a group of this size")]
    GroupSize,
    /// This member's ciphertext does not decapsulate, or the per-output key
    /// does not derive from the shared secret.
    #[error("this member's multisig ciphertext does not decapsulate")]
    MemberDecap,
    /// The hybrid signer refused.
    #[error("the hybrid signature failed")]
    Sign,
}

/// One member's signature on one input of a multisig spend: the per-output
/// public key it signed with, which the spend's key blob reveals, and the
/// hybrid signature, which goes into the signature container at the same
/// signer index.
#[derive(Debug, Clone)]
pub struct MultisigMemberSignature {
    /// The member's index, `0..n`.
    pub member_index: u8,
    /// The member's per-output hybrid public key.
    pub public_key: HybridPublicKey,
    /// The hybrid signature over the input's signed hash.
    pub signature: HybridSignature,
}

/// This member's per-output hybrid public key for an output its group owns:
/// the key [`sign_multisig_member_auth`] signs with, derived from the
/// member's own `0x0D` ciphertext. The shared secret and the secret key
/// exist only inside this call. A ceremony sends this key in its first
/// round, because every input's `signed_hash(i)` covers every signer's key
/// (CEN-I17) and no other member can derive it.
///
/// # Errors
///
/// [`MultisigSignError::GroupSize`] or [`MultisigSignError::MemberDecap`],
/// as for [`sign_multisig_member_auth`].
pub fn multisig_member_public_key(
    member: &MultisigMemberView<'_>,
    ciphertext: &MemberOwnCiphertext<'_>,
) -> Result<HybridPublicKey, MultisigSignError> {
    if ciphertext.n != member.n_total || member.member_index >= member.n_total {
        return Err(MultisigSignError::GroupSize);
    }
    let member_ss = recover_combined_ss(
        &member.member_kem_secret.x25519,
        &member.member_kem_secret.ml_kem,
        ciphertext.own_x25519_ct,
        ciphertext.own_ml_kem_ct,
    )
    .map_err(|_| MultisigSignError::MemberDecap)?;
    let (public_key, _secret_key) =
        derive_multisig_member_keypair(&member_ss.0).map_err(|_| MultisigSignError::MemberDecap)?;
    Ok(public_key)
}

/// Sign, as one member, input `i` of a spend of an output the group owns:
/// recover this member's `ss_i` from its own `0x0D` ciphertext, derive its
/// per-output hybrid key, and sign `message` (the input's `signed_hash(i)`,
/// CEN-I17) under [`SCHEME_DOMAIN_PQC_AUTH_TX_MULTISIG`], the domain
/// [`crate::multisig::verify_multisig`] checks. The shared secret and the
/// secret key exist only inside this call. The ciphertext is this member's
/// own; the function does not see the committed key hashes.
///
/// # Errors
///
/// [`MultisigSignError`], naming the step that failed.
pub fn sign_multisig_member_auth(
    member: &MultisigMemberView<'_>,
    ciphertext: &MemberOwnCiphertext<'_>,
    message: &SigningPayloadHash,
) -> Result<MultisigMemberSignature, MultisigSignError> {
    if ciphertext.n != member.n_total || member.member_index >= member.n_total {
        return Err(MultisigSignError::GroupSize);
    }
    let member_ss = recover_combined_ss(
        &member.member_kem_secret.x25519,
        &member.member_kem_secret.ml_kem,
        ciphertext.own_x25519_ct,
        ciphertext.own_ml_kem_ct,
    )
    .map_err(|_| MultisigSignError::MemberDecap)?;
    let (public_key, secret_key) =
        derive_multisig_member_keypair(&member_ss.0).map_err(|_| MultisigSignError::MemberDecap)?;
    let signature = HybridEd25519MlDsa
        .sign(
            &secret_key,
            SCHEME_DOMAIN_PQC_AUTH_TX_MULTISIG,
            message.as_bytes(),
        )
        .map_err(|_| MultisigSignError::Sign)?;
    // `member_ss` and `secret_key` drop here, wiped.
    Ok(MultisigMemberSignature {
        member_index: member.member_index,
        public_key,
        signature,
    })
}

/// Verify one member's signature on input `i` of a spend: `signature`
/// over `message` (the input's `signed_hash(i)`) under `public`, the
/// member's per-output key, in [`SCHEME_DOMAIN_PQC_AUTH_TX_MULTISIG`]. The
/// check [`sign_multisig_member_auth`] answers; the ceremony's proposer
/// runs it on each cosigner's signature before [`crate::multisig::verify_multisig`]
/// runs on the assembled blobs.
///
/// # Errors
///
/// [`CryptoError`] when the signature does not verify.
pub fn verify_multisig_member_auth(
    public: &HybridPublicKey,
    message: &SigningPayloadHash,
    signature: &HybridSignature,
) -> Result<(), CryptoError> {
    HybridEd25519MlDsa.verify(
        public,
        SCHEME_DOMAIN_PQC_AUTH_TX_MULTISIG,
        message.as_bytes(),
        signature,
    )
}

/// The group's spend key as one member's file holds it: the group KEM
/// secret that opens every group output's `0x06` ciphertext, and `b`.
/// [`recover_group_spend`] is the one reader, so `x = ho + b` is combined
/// here and nowhere a caller can see (rule 36).
pub struct MultisigGroupKey<'a> {
    group_kem_secret: &'a HybridKemSecretKey,
    b: &'a [u8; 32],
}

impl<'a> MultisigGroupKey<'a> {
    /// The group's key from a member file's group KEM secret and `b`.
    #[must_use]
    pub const fn new(group_kem_secret: &'a HybridKemSecretKey, b: &'a [u8; 32]) -> Self {
        Self {
            group_kem_secret,
            b,
        }
    }
}

/// One group output as a member's ledger records it: its public values and
/// its `0x06` source ciphertext, nothing secret.
pub struct GroupOutputSource<'a> {
    /// The output's index in its transaction (the derivations bind it).
    pub output_index: u64,
    /// The output's key `O`.
    pub output_key: &'a [u8; 32],
    /// The `0x06` X25519 ciphertext.
    pub x25519_ct: &'a [u8; X25519_KEM_CT_LEN],
    /// The `0x06` ML-KEM-768 ciphertext.
    pub ml_kem_ct: &'a [u8],
    /// The committed form the output's leaf binds.
    pub committed_form: &'a MultisigCommittedForm,
}

/// What a member re-derives to spend one group output, from its source
/// ciphertext and the group's key, as the solo scanner derives a solo
/// output's: the spend scalar `x = ho + b`, `y_kem`, the commitment mask
/// `z`, the leaf blind, and the public key image and leaf point a ledger
/// record is checked against. The secrets wipe on drop, and the type has
/// no `Debug`.
pub struct GroupSpendSecrets {
    spend_scalar: Zeroizing<[u8; 32]>,
    y_kem: Zeroizing<[u8; 32]>,
    commitment_mask: Zeroizing<[u8; 32]>,
    leaf_blind: Zeroizing<[u8; 32]>,
    key_image: KeyImage,
    leaf_point: [u8; PQC_LEAF_POINT_LEN],
}

impl GroupSpendSecrets {
    /// `x = ho + b`.
    #[must_use]
    pub fn spend_scalar(&self) -> &[u8; 32] {
        &self.spend_scalar
    }

    /// The output's `y_kem`.
    #[must_use]
    pub fn y_kem(&self) -> &[u8; 32] {
        &self.y_kem
    }

    /// The output's commitment mask `z`.
    #[must_use]
    pub fn commitment_mask(&self) -> &[u8; 32] {
        &self.commitment_mask
    }

    /// Whether `commitment`, the spent output's commitment as the chain
    /// holds it, opens to this output's re-derived mask `z` and `amount`:
    /// `C = z·G + amount·H` (R-27).
    #[must_use]
    pub fn commitment_opens(&self, commitment: &[u8; 32], amount: u64) -> bool {
        canonical_secret_scalar(&self.commitment_mask).is_some_and(|mask| {
            Commitment::new(*mask, amount)
                .calculate()
                .compress()
                .to_bytes()
                == *commitment
        })
    }

    /// The leaf commitment's blind `r`, the prover's witness.
    #[must_use]
    pub fn leaf_blind(&self) -> &[u8; 32] {
        &self.leaf_blind
    }

    /// The output's key image `x · H_p(O)`.
    #[must_use]
    pub const fn key_image(&self) -> KeyImage {
        self.key_image
    }

    /// The leaf commitment point `CM` the derivation reaches.
    #[must_use]
    pub const fn leaf_point(&self) -> &[u8; PQC_LEAF_POINT_LEN] {
        &self.leaf_point
    }
}

/// Why a group output's spend secrets do not derive.
#[derive(Debug, thiserror::Error)]
pub enum GroupSpendError {
    /// The `0x06` ciphertext does not open under the group's KEM key.
    #[error("the output's source ciphertext does not open under the group's key: {0}")]
    Decap(CryptoError),
    /// `b` or the output key is not a valid key, so no key image.
    #[error("the output's key image does not derive: {0}")]
    KeyImage(CryptoError),
    /// The leaf commitment does not derive.
    #[error("the output's leaf commitment does not derive: {0:?}")]
    Leaf(PqcLeafCommitmentError),
}

/// Re-derive one group output's spend secrets from its `0x06` ciphertext,
/// under the group's key: the scanner's own steps (`recover_combined_ss`,
/// the output secrets, `compute_output_key_image`, the leaf commitment).
/// The shared secret exists only inside this call.
///
/// # Errors
///
/// The [`GroupSpendError`] naming the step that failed.
pub fn recover_group_spend(
    key: &MultisigGroupKey<'_>,
    source: &GroupOutputSource<'_>,
) -> Result<GroupSpendSecrets, GroupSpendError> {
    let ss = recover_combined_ss(
        &key.group_kem_secret.x25519,
        &key.group_kem_secret.ml_kem,
        source.x25519_ct,
        source.ml_kem_ct,
    )
    .map_err(GroupSpendError::Decap)?;
    let secrets = derive_output_secrets(&ss.0, source.output_index);
    let hp_of_output = biased_hash_to_point(*source.output_key)
        .compress()
        .to_bytes();
    let spend = compute_output_key_image(&ss.0, source.output_index, key.b, &hp_of_output)
        .map_err(GroupSpendError::KeyImage)?;
    let leaf = pqc_leaf_opening(
        &ss.0,
        source.output_index,
        &source.committed_form.to_bytes(),
    )
    .map_err(GroupSpendError::Leaf)?;
    Ok(GroupSpendSecrets {
        spend_scalar: spend.spend_secret_x.clone(),
        y_kem: Zeroizing::new(secrets.y),
        commitment_mask: Zeroizing::new(secrets.z),
        leaf_blind: Zeroizing::new(leaf.blind),
        key_image: spend.key_image,
        leaf_point: leaf.point,
    })
}

#[cfg(test)]
#[path = "multisig_output_tests.rs"]
mod tests;
