// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A slot's exit keys, control key and release transaction key
//! (`STAKING_SERVICE.md` STS-Q12, STS-Q16, STS-F19), and the claim keys of
//! its persona destination and of its exit keys
//! (`PQ_OUTPUT_KEY_CUSTODY.md` §12.4).
//!
//! None of these is part of the persona bundle [`super::ArchivalPKeys`]. The
//! persona's holder is the staking service, and these are what the service
//! must not hold or must not make. They expand under the same salt and the
//! same `LABEL ‖ 0x00 ‖ p_slot` info as the persona, through labels of
//! [`super::ARCHIVAL_P_LABELS`].

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{
    build_hybrid, p_expand_32, p_expand_64, p_expand_72, p_expand_key, payment_keys_from,
    ArchivalPLabel, PaymentKeys, ARCHIVAL_P_CLAIM_ML_DSA_INFO, ARCHIVAL_P_CLAIM_SLH_DSA_INFO,
    ARCHIVAL_P_CONTROL_ED_INFO, ARCHIVAL_P_CONTROL_ML_DSA_INFO, ARCHIVAL_P_EXIT_CLAIM_ML_DSA_INFO,
    ARCHIVAL_P_EXIT_CLAIM_SLH_DSA_INFO, ARCHIVAL_P_EXIT_KEM_INFO, ARCHIVAL_P_EXIT_SPEND_INFO,
    ARCHIVAL_P_EXIT_VIEW_INFO, ARCHIVAL_P_RELEASE_TX_SEED_INFO, SEED_LABEL_BYTES, SLH_LABEL_BYTES,
};
use crate::account::{Network, MASTER_SEED_BYTES};
use crate::claim_key::{
    claim_public_keys_from_expands, ClaimAnchor, ClaimPublicKeys, CLAIM_ANCHOR_LEN,
};

use crate::kem::ML_KEM_768_EK_LEN;
use crate::keys::{MlKem768DecapKey, SpendPublicKey, SpendSecret, ViewPublicKey, ViewSecret};
use crate::signature::{HybridPublicKey, HybridSecretKey};
use crate::CryptoError;

/// A slot's **exit keys**: where its release returns the bond, and where the
/// staking service sends coins that never became one (`STAKING_SERVICE.md`
/// STS-Q4, STS-Q12). The wallet's, and only the wallet's: the service holds
/// the public half, [`ExitDestination`], and by its type can hold no more.
///
/// The keys are a [`PaymentKeys`] value, the same assembly a persona's
/// payment keys use, under three labels of their own. Rederived from the
/// seed for the slot; never persisted.
///
/// Every secret wipes on drop through its own type, as in
/// [`super::ArchivalPKeys`]. The type is not `Clone` and has no `Debug`.
pub struct ExitKeys {
    /// The network these keys were derived under.
    net: Network,
    /// The slot these keys belong to.
    p_slot: u32,
    keys: PaymentKeys,
}

impl ExitKeys {
    /// The network these keys were derived under. A persona bundle built
    /// from them takes this network, so the two cannot be of two networks.
    #[must_use]
    pub fn net(&self) -> Network {
        self.net
    }

    /// The slot these keys belong to. A persona bundle built from them
    /// takes this slot, so the two cannot be of two slots.
    #[must_use]
    pub fn p_slot(&self) -> u32 {
        self.p_slot
    }

    /// Ed25519 spend public key.
    #[must_use]
    pub fn spend_pk(&self) -> &SpendPublicKey {
        &self.keys.spend_pk
    }

    /// Ed25519 spend secret scalar.
    #[must_use]
    pub fn spend_sk(&self) -> &SpendSecret {
        &self.keys.spend_sk
    }

    /// Ed25519 view public key.
    #[must_use]
    pub fn view_pk(&self) -> &ViewPublicKey {
        &self.keys.view_pk
    }

    /// Ed25519 view secret scalar.
    #[must_use]
    pub fn view_sk(&self) -> &ViewSecret {
        &self.keys.view_sk
    }

    /// ML-KEM-768 encapsulation key.
    #[must_use]
    pub fn ml_kem_ek(&self) -> &[u8; ML_KEM_768_EK_LEN] {
        &self.keys.ml_kem_ek
    }

    /// ML-KEM-768 decapsulation key.
    #[must_use]
    pub fn ml_kem_dk(&self) -> &MlKem768DecapKey {
        &self.keys.ml_kem_dk
    }

    /// X25519 public key, `montgomery(view_pk)`.
    #[must_use]
    pub fn x25519_pk(&self) -> &[u8; 32] {
        &self.keys.x25519_pk
    }

    /// The public half: what the staking service is handed, and what an
    /// output to these keys is built to, with the exit keys' claim anchor
    /// from `anchors`, this slot's ([`derive_slot_claim_anchors`]; the
    /// wallet reads them from its per-slot cache and derives them on a
    /// miss). The only producer of [`ExitDestination`] outside its stored
    /// form, so its three keys are one slot's by construction and it is
    /// never made without its anchor. The other is the custody block, which
    /// stores this value as the wallet's derivation made it and is read
    /// back under its seal (`super::PersonaCustodyKeys::exit_destination`).
    #[must_use]
    pub fn destination(&self, anchors: &SlotClaimAnchors) -> ExitDestination {
        ExitDestination {
            spend_pk: self.keys.spend_pk,
            x25519_pk: self.keys.x25519_pk,
            ml_kem_ek: Box::new(self.keys.ml_kem_ek),
            anchor: anchors.exit(),
        }
    }
}

/// The public half of a slot's [`ExitKeys`]: its spend key, its X25519 key
/// and its ML-KEM-768 encapsulation key, and the exit keys' claim anchor,
/// which the record of an output paid here binds (`PQ_OUTPUT_KEY_CUSTODY.md`
/// §12.4). A holder can pay the exit keys and can spend nothing from them.
///
/// Fields are private. It is made by [`ExitKeys::destination`], and read
/// back from the custody block that stored one so made: the wire form
/// below is crate-private and the block is its only reader and writer.
/// `Debug` names the kind and prints no key.
#[derive(Clone, PartialEq, Eq)]
pub struct ExitDestination {
    spend_pk: SpendPublicKey,
    x25519_pk: [u8; 32],
    ml_kem_ek: Box<[u8; ML_KEM_768_EK_LEN]>,
    anchor: ClaimAnchor,
}

impl ExitDestination {
    /// The exit keys' Ed25519 spend public key.
    #[must_use]
    pub fn spend_pk(&self) -> &SpendPublicKey {
        &self.spend_pk
    }

    /// The exit keys' X25519 public key, the Montgomery image of the view key.
    #[must_use]
    pub fn x25519_pk(&self) -> &[u8; 32] {
        &self.x25519_pk
    }

    /// The exit keys' ML-KEM-768 encapsulation key.
    #[must_use]
    pub fn ml_kem_ek(&self) -> &[u8; ML_KEM_768_EK_LEN] {
        &self.ml_kem_ek
    }

    /// The exit keys' claim anchor: the record of an output paid to this
    /// destination binds it.
    #[must_use]
    pub fn anchor(&self) -> &ClaimAnchor {
        &self.anchor
    }

    /// This destination as the recipient an output is built to.
    #[must_use]
    pub fn recipient(&self) -> crate::recipient::SoloRecipient<'_> {
        crate::recipient::SoloRecipient::mapped(
            self.spend_pk.as_canonical_bytes(),
            &self.x25519_pk,
            self.ml_kem_ek.as_slice(),
            self.anchor,
        )
    }

    /// Wire width, in the order [`Self::write_to`] lays the fields out: the
    /// spend key, the X25519 key, the encapsulation key, then the anchor.
    pub(super) const WIRE_BYTES: usize = std::mem::size_of::<SpendPublicKey>()
        + X25519_PUBLIC_BYTES
        + ML_KEM_768_EK_LEN
        + CLAIM_ANCHOR_LEN;

    /// Append the wire bytes. Every field is named, so a new one does not
    /// compile here until it is written.
    pub(super) fn write_to(&self, out: &mut Vec<u8>) {
        let start = out.len();
        let Self {
            spend_pk,
            x25519_pk,
            ml_kem_ek,
            anchor,
        } = self;
        out.extend_from_slice(spend_pk.as_canonical_bytes());
        out.extend_from_slice(x25519_pk);
        out.extend_from_slice(ml_kem_ek.as_slice());
        out.extend_from_slice(anchor.as_bytes());
        debug_assert_eq!(out.len() - start, Self::WIRE_BYTES);
    }

    /// Read the wire bytes from the front of `cursor`. `None` when they run
    /// out. Every value of these widths is accepted here: a key that does
    /// not parse is refused where an output is built to it
    /// ([`crate::exit_outputs::release_outputs_ahead`]). The anchor is read
    /// as the wallet's derivation wrote it under the block's seal; it is not
    /// checked against claim keys, which this block does not hold.
    pub(super) fn read_from(cursor: &mut &[u8]) -> Option<Self> {
        let (spend, rest) =
            cursor.split_first_chunk::<{ std::mem::size_of::<SpendPublicKey>() }>()?;
        let (x25519_pk, rest) = rest.split_first_chunk::<X25519_PUBLIC_BYTES>()?;
        let (ml_kem_ek, rest) = rest.split_first_chunk::<ML_KEM_768_EK_LEN>()?;
        let (anchor, rest) = rest.split_first_chunk::<CLAIM_ANCHOR_LEN>()?;
        *cursor = rest;
        Some(Self {
            spend_pk: SpendPublicKey::from_canonical_bytes(*spend),
            x25519_pk: *x25519_pk,
            ml_kem_ek: Box::new(*ml_kem_ek),
            anchor: ClaimAnchor::from_wire_unverified(*anchor),
        })
    }
}

/// Width of the X25519 public key in [`ExitDestination`].
const X25519_PUBLIC_BYTES: usize = 32;

impl std::fmt::Debug for ExitDestination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ExitDestination(..)")
    }
}

/// Derive slot `p_slot`'s [`ExitKeys`]. Deterministic across architectures;
/// pinned by the `ARCHIVAL_EXIT_DERIVE_V1` vectors.
///
/// # Errors
///
/// As [`super::derive_archival_p_keys`]'s payment keys.
pub fn derive_exit_keys(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    p_slot: u32,
) -> Result<ExitKeys, CryptoError> {
    let keys = payment_keys_from(
        &p_expand_64(master_seed, net, ARCHIVAL_P_EXIT_SPEND_INFO, p_slot),
        &p_expand_64(master_seed, net, ARCHIVAL_P_EXIT_VIEW_INFO, p_slot),
        p_expand_key(master_seed, net, ARCHIVAL_P_EXIT_KEM_INFO, p_slot).lend(),
    )?;
    Ok(ExitKeys { net, p_slot, keys })
}

/// The public half of a slot's **control key** (`STAKING_SERVICE.md`
/// STS-Q16): what the staking service is handed, to check that a message
/// which stops a persona or ends its plan came from the seed's holder.
///
/// A hybrid Ed25519 + ML-DSA-65 key, the scheme of the persona's identity
/// key. Its type is its own, so it cannot be passed where the identity key
/// or the bond-spend key is taken, nor either of them here.
///
/// `Debug` names the kind and prints no key: the service holds this value,
/// and a log line is not where a hybrid public key belongs.
#[derive(Clone)]
pub struct ControlPublicKey(HybridPublicKey);

impl ControlPublicKey {
    /// The key's canonical bytes, the hybrid scheme's encoding.
    ///
    /// # Errors
    ///
    /// As [`HybridPublicKey::to_canonical_bytes`]; a derived key encodes.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        self.0.to_canonical_bytes()
    }
}

impl std::fmt::Debug for ControlPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ControlPublicKey(..)")
    }
}

/// The secret half of a slot's control key. The wallet's: rederived from the
/// seed when a stop is signed, wiped on drop, never cloned, never printed.
///
/// It signs nothing yet. The stop message's signing domain and preimage
/// land with the code that signs and checks them; until then the key can be
/// derived and pinned, and no accessor returns its bytes outside the tests.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ControlSecretKey(HybridSecretKey);

impl ControlSecretKey {
    /// The key's canonical bytes, for the known-answer tests that pin them.
    /// Compiled only for this crate's tests and under `test-utils`.
    ///
    /// # Errors
    ///
    /// As [`HybridSecretKey::to_canonical_bytes`]; a derived key encodes.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn canonical_bytes_for_tests(&self) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        self.0.to_canonical_bytes().map(Zeroizing::new)
    }
}

impl std::fmt::Debug for ControlSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ControlSecretKey([REDACTED])")
    }
}

/// Derive slot `p_slot`'s control key, public and secret halves.
///
/// # Errors
///
/// As the hybrid key generation ([`super::derive_archival_p_keys`]).
pub fn derive_control_key(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    p_slot: u32,
) -> Result<(ControlPublicKey, ControlSecretKey), CryptoError> {
    let ed_seed = p_expand_32(master_seed, net, ARCHIVAL_P_CONTROL_ED_INFO, p_slot);
    let ml_dsa_seed = p_expand_32(master_seed, net, ARCHIVAL_P_CONTROL_ML_DSA_INFO, p_slot);
    let (public, secret) = build_hybrid(&ed_seed, &ml_dsa_seed)?;
    Ok((ControlPublicKey(public), ControlSecretKey(secret)))
}

/// The seed of a slot's **release transaction** (`STAKING_SERVICE.md`
/// STS-F19): 32 bytes under their own label, a transaction seed like any
/// other, which [`crate::TxKey::from_release_seed`] splits into the scalar
/// and the KEM root. The release's two output keys
/// follow from its transaction key, and the bond post registers them, so the
/// key has to be one any restore can rebuild.
///
/// [`crate::TxKey::from_release_seed`] is the one place it becomes a key.
/// Wiped on drop, never cloned, never printed; no accessor returns its bytes.
pub struct ReleaseTxKeySeed(Zeroizing<[u8; SEED_LABEL_BYTES]>);

impl ReleaseTxKeySeed {
    /// A seed the custody half holds (`archival_p_halves.rs`), for
    /// [`crate::TxKey::from_release_seed`]. Visible only to the
    /// `archival_p` module and its children (`pub(super)` from here):
    /// everywhere else a release seed is only derived.
    pub(super) fn from_held(seed: &[u8; SEED_LABEL_BYTES]) -> Self {
        Self(Zeroizing::new(*seed))
    }

    /// The transaction's seed. For [`crate::TxKey::from_release_seed`]
    /// alone.
    pub(crate) fn tx_seed(&self) -> &[u8; SEED_LABEL_BYTES] {
        &self.0
    }
}

impl std::fmt::Debug for ReleaseTxKeySeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ReleaseTxKeySeed([REDACTED])")
    }
}

/// Derive slot `p_slot`'s release transaction key seed.
#[must_use]
pub fn derive_release_tx_key_seed(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    p_slot: u32,
) -> ReleaseTxKeySeed {
    ReleaseTxKeySeed(p_expand_32(
        master_seed,
        net,
        ARCHIVAL_P_RELEASE_TX_SEED_INFO,
        p_slot,
    ))
}

/// The public claim keys of slot `p_slot`'s **persona destination**
/// (`PQ_OUTPUT_KEY_CUSTODY.md` §12.4): their anchor goes into the record of
/// an output paid to the persona, an emission claim's or a bond post's.
///
/// Not part of [`super::ArchivalPKeys`]. The staking service holds that
/// bundle, and the anchor's work is to keep the service, which holds the
/// persona's spend keys, off a claim: it is handed the anchor, never these
/// keys or the seed they come from (`STAKING_SERVICE.md` §7).
///
/// Runs a full SLH-DSA-SHA2-192s key generation (about 415 ms on the floor
/// device), so the wallet computes a slot's anchors once and keeps them
/// (§12.8), never on a per-request path.
///
/// The wallet reaches it through [`derive_slot_claim_anchors`], at open,
/// and caches the anchor (`OKC-Q1` slice 6b).
#[must_use]
pub fn derive_persona_claim_public_keys(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    p_slot: u32,
) -> ClaimPublicKeys {
    slot_claim_public_keys(
        master_seed,
        net,
        p_slot,
        ARCHIVAL_P_CLAIM_ML_DSA_INFO,
        ARCHIVAL_P_CLAIM_SLH_DSA_INFO,
    )
}

/// The public claim keys of slot `p_slot`'s **exit keys**
/// (`PQ_OUTPUT_KEY_CUSTODY.md` §12.4): their anchor goes into the record of
/// an output paid to [`ExitDestination`], a release's. The staking service
/// builds the release and is handed this anchor, never the keys.
///
/// A pair of its own, not the persona destination's: a claim reveals its
/// claim keys, and one shared pair would link the persona to its exit
/// outputs at a claim.
///
/// Same cost as [`derive_persona_claim_public_keys`], and reached the same
/// way, through [`derive_slot_claim_anchors`].
#[must_use]
pub fn derive_exit_claim_public_keys(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    p_slot: u32,
) -> ClaimPublicKeys {
    slot_claim_public_keys(
        master_seed,
        net,
        p_slot,
        ARCHIVAL_P_EXIT_CLAIM_ML_DSA_INFO,
        ARCHIVAL_P_EXIT_CLAIM_SLH_DSA_INFO,
    )
}

/// A persona slot's two anchors (`PQ_OUTPUT_KEY_CUSTODY.md` §12.4): the
/// persona destination's and the exit keys'. Two named fields, not a pair,
/// so the one cannot be read where the other goes: an output whose record
/// binds the wrong one can never be claimed.
///
/// The wallet derives them at open for every slot it holds a bundle for,
/// and keeps them, since each is a function of the seed (§12.8; the staking
/// block's `slot_claim_anchors`). Public: the claim keys' secret halves are
/// wiped inside the derivation.
///
/// [`ExitKeys::destination`] puts the exit anchor inside the destination it
/// makes, and the persona's bundle carries the persona anchor inside its
/// payment destination ([`super::derive_archival_p_keys`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, postcard_schema::Schema)]
pub struct SlotClaimAnchors {
    persona: ClaimAnchor,
    exit: ClaimAnchor,
}

impl SlotClaimAnchors {
    /// The persona destination's anchor: an output paid to the persona, an
    /// emission claim's or a bond post's, and a release's until a release
    /// pays the exit keys (§12.4).
    #[must_use]
    pub fn persona(&self) -> ClaimAnchor {
        self.persona
    }

    /// The exit keys' anchor: an output paid to [`ExitDestination`].
    #[must_use]
    pub fn exit(&self) -> ClaimAnchor {
        self.exit
    }
}

/// Slot `p_slot`'s two anchors, from [`derive_persona_claim_public_keys`]
/// and [`derive_exit_claim_public_keys`]. Two SLH-DSA-SHA2-192s key
/// generations, about 830 ms on the floor device (rule 176): the wallet
/// runs it once per slot and caches the result, at open, never on a
/// request's path.
#[must_use]
pub fn derive_slot_claim_anchors(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    p_slot: u32,
) -> SlotClaimAnchors {
    SlotClaimAnchors {
        persona: derive_persona_claim_public_keys(master_seed, net, p_slot).anchor(),
        exit: derive_exit_claim_public_keys(master_seed, net, p_slot).anchor(),
    }
}

/// A slot's claim keys under one label pair, through the claim keys' one
/// key generation ([`claim_public_keys_from_expands`]): FIPS 204's from
/// `ξ` and the SLH-DSA split, not [`build_hybrid`]'s keygen. The expands
/// are the slot's own, so the result is the keys.
fn slot_claim_public_keys(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    p_slot: u32,
    ml_dsa: ArchivalPLabel<SEED_LABEL_BYTES>,
    slh_dsa: ArchivalPLabel<SLH_LABEL_BYTES>,
) -> ClaimPublicKeys {
    claim_public_keys_from_expands(
        net,
        || p_expand_32(master_seed, net, ml_dsa, p_slot),
        || p_expand_72(master_seed, net, slh_dsa, p_slot),
    )
}
