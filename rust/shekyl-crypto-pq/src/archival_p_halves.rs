// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A persona's keys as two halves (`STAKING_SERVICE.md` STS-Q17, STS-Q18):
//! the **serving** half, which holds the onion keypair and the receipt key,
//! and the **custody** half, which holds every other persona key and the
//! release's transaction key.
//!
//! Each half is kept as the seeds its keys are made from, never as the
//! keys. A seed set's fields and its label list are written once, in one
//! `persona_seed_set!` invocation: the list is what the derivation
//! expands, so a half's seeds cannot come from a label its list does not
//! name (STS-Q18, requirement 3). The keys are built from the seeds by one
//! builder for each half, which the wallet's own derivation
//! ([`super::derive_archival_p_keys`]) and the half's check at start
//! ([`PersonaServingKeys::from_seeds`], [`PersonaCustodyKeys::from_seeds`])
//! both call, so there is one key-generation path.
//!
//! Each block carries the public half of every key its seeds rebuild
//! (requirement 1). That public half is one struct: its wire bytes and
//! the comparison `from_seeds` makes are two exhaustive walks of it, so
//! a field added to the struct is written and compared or the crate
//! does not build. A mismatch names the key, never its bytes.
//!
//! Not in either block: the exit keys, the control key, the claim keys and
//! the wallet's handoff key ([`super::slot`] holds the first three). The
//! custody block carries the exit keys' public half, their destination, as
//! the wallet's derivation made it from exit keys it already holds: the
//! release pays it, and the custody seeds make no exit key.

use shekyl_heap_secret::HeapSecret;
use shekyl_locked_pages::{Need, Reservation};
use shekyl_onion_key::{OnionKeyRef, OnionKeypair, ONION_PUBLIC_KEY_BYTES};

use super::slot::{ExitDestination, ExitKeys, ReleaseTxKeySeed, SlotClaimAnchors};
use super::{
    p_expand, p_expand_key, ArchivalPLabelRef, BondPostKeys, Heap, InArena, PaymentKeys,
    PersonaDestination, PersonaHeld, PersonaHeldMint, ARCHIVAL_P_ACCOUNT_SIGN_INFO,
    ARCHIVAL_P_BOND_SPEND_ED_INFO, ARCHIVAL_P_BOND_SPEND_ML_DSA_INFO, ARCHIVAL_P_HS_ID_INFO,
    ARCHIVAL_P_KEM_INFO, ARCHIVAL_P_ML_DSA_INFO, ARCHIVAL_P_RECEIPT_ED_INFO,
    ARCHIVAL_P_RECEIPT_FN_DSA_INFO, ARCHIVAL_P_RELEASE_TX_SEED_INFO, ARCHIVAL_P_SPEND_INFO,
    ARCHIVAL_P_VIEW_INFO, SEED_LABEL_BYTES, WIDE_LABEL_BYTES,
};
use crate::account::{KeyBytes, Network, SaltForKey, MASTER_SEED_BYTES};
use crate::claim_key::{ClaimAnchor, CLAIM_ANCHOR_LEN};
use crate::exit_outputs::{exit_outputs_hash, release_outputs_ahead};
use crate::fn_dsa_hybrid::FnDsaHybridPublicKey;
use crate::kem::{ML_KEM_768_EK_LEN, X25519_SECRET_LEN};
use crate::keys::{SpendPublicKey, ViewPublicKey};
use crate::signature::HybridPublicKey;
use crate::tx_key::TX_KEY_LEN;
use crate::tx_seed_hedge::{TxSeedHedgeKey, TxSeedHedgeKeyRef};
use crate::{CryptoError, TxKey};
use shekyl_types::ExitOutputsHash;

/// The width a row of a seed set expands to, by the row's kind.
macro_rules! persona_seed_width {
    (wide) => {
        WIDE_LABEL_BYTES
    };
    (key) => {
        WIDE_LABEL_BYTES
    };
    (seed) => {
        SEED_LABEL_BYTES
    };
}

/// The list entry of a seed set's row.
macro_rules! persona_seed_row {
    (wide $label:ident) => {
        ArchivalPLabelRef::Wide($label)
    };
    (key $label:ident) => {
        ArchivalPLabelRef::Wide($label)
    };
    (seed $label:ident) => {
        ArchivalPLabelRef::Seed($label)
    };
}

/// What a row of a seed set holds, by the row's kind. A `key` row is an
/// ML-KEM `d_z`, held as the [`SaltForKey`] ML-KEM keygen takes.
macro_rules! persona_seed_holder {
    ($s:ident, wide) => { $s::Secret<WIDE_LABEL_BYTES> };
    ($s:ident, seed) => { $s::Secret<SEED_LABEL_BYTES> };
    ($s:ident, key) => { SaltForKey<WIDE_LABEL_BYTES, $s::Secret<WIDE_LABEL_BYTES>> };
}

/// Expand a row under `(master_seed, net, p_slot)`, by the row's kind.
macro_rules! persona_seed_expand {
    (key, $label:ident, $m:expr, $n:expr, $p:expr) => {
        p_expand_key($m, $n, $label, $p)
    };
    ($kind:ident, $label:ident, $m:expr, $n:expr, $p:expr) => {
        HeapSecret::copied_from(&p_expand($m, $n, $label, $p))
    };
}

/// A row's bytes, by the row's kind.
macro_rules! persona_seed_bytes {
    (key, $v:expr) => {
        $v.as_bytes()
    };
    ($kind:ident, $v:expr) => {
        KeyBytes::bytes(&$v)
    };
}

/// Read a row from the front of a cursor into storage drawn from `$d`, by
/// the row's kind. A `key` row is the one place a 64-byte [`SaltForKey`] is
/// loaded from bytes.
macro_rules! persona_seed_take {
    ($s:ident, key, $c:expr, $d:expr) => {
        take::<WIDE_LABEL_BYTES>($c).map(|bytes| $s::custody_d_z($d, bytes))
    };
    ($s:ident, $kind:ident, $c:expr, $d:expr) => {
        take($c).map(|bytes| $s::secret($d, bytes))
    };
}

/// One seed set: its fields, its label list and its length, from one list
/// of `field: width LABEL` rows. The derivation expands each field from the
/// label beside it and from nothing else, and the list is those labels in
/// that order, so the list cannot name a label the set does not expand nor
/// the set expand a label the list does not name.
macro_rules! persona_seed_set {
    (
        $(#[$meta:meta])*
        $name:ident, $labels:ident, $bytes:ident {
            $( $(#[$fmeta:meta])* $field:ident: $width:ident $label:ident, )+
        }
    ) => {
        $(#[$meta])*
        pub struct $name<S: PersonaHeld = Heap> {
            $( $(#[$fmeta])* $field: persona_seed_holder!(S, $width), )+
        }

        /// The labels this seed set expands, in the order its fixed-width
        /// form lays them out.
        pub const $labels: &[ArchivalPLabelRef] = &[ $( persona_seed_row!($width $label), )+ ];

        /// The length of this seed set's fixed-width form: the sum of its
        /// rows' widths.
        pub const $bytes: usize = 0 $( + persona_seed_width!($width) )+;

        impl $name<Heap> {
            /// Expand each row of the list under `(master_seed, net, p_slot)`:
            /// the wallet's derivation, on the heap.
            fn derive(
                master_seed: &[u8; MASTER_SEED_BYTES],
                net: Network,
                p_slot: u32,
            ) -> Self {
                Self {
                    $( $field: persona_seed_expand!($width, $label, master_seed, net, p_slot), )+
                }
            }
        }

        impl<S: PersonaHeld> $name<S> {
            /// One slot of the locked arena for each row, named `unit`: what
            /// a block of these seeds draws.
            const fn rows(unit: &'static str) -> Need {
                Need::new(unit) $( .bytes::<{ persona_seed_width!($width) }>(1) )+
            }

            /// Write the fixed-width form into `out`, exactly `$bytes` long:
            /// each row's bytes in list order. The caller's buffer is where
            /// the seeds go, a slot of the locked arena for a block the
            /// staking service seals.
            fn write_into(&self, out: &mut [u8; $bytes]) {
                let mut rest: &mut [u8] = out;
                $(
                    let bytes = persona_seed_bytes!($width, self.$field);
                    let (row, tail) = rest.split_at_mut(bytes.len());
                    row.copy_from_slice(bytes);
                    rest = tail;
                )+
                debug_assert!(rest.is_empty());
            }
        }

        // The seed set is public so a wallet names it. This reader is
        // private, and the mint that fills it is crate-private; the bound
        // does not leave the crate. A concrete impl per storage makes
        // `Type::read_from` ambiguous under the default type parameter.
        #[allow(private_bounds)]
        impl<S: PersonaHeldMint> $name<S> {
            /// Read the fixed-width form from the front of `cursor`, each
            /// row into storage drawn from `draw`. Every value of a row's
            /// width is a seed, so only the length can be wrong; `None` when
            /// the bytes run out.
            fn read_from(cursor: &mut &[u8], draw: &mut S::Draw) -> Option<Self> {
                Some(Self {
                    $( $field: persona_seed_take!(S, $width, cursor, draw)?, )+
                })
            }
        }

        impl<S: PersonaHeld> std::fmt::Debug for $name<S> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        }
    };
}

persona_seed_set! {
    /// The serving half's seeds (STS-Q18): the onion keypair's and the
    /// receipt key's, 96 bytes. Wiped on drop, not `Clone`, no bytes in
    /// `Debug`, and no accessor outside this module yields a seed.
    PersonaServingSeeds, PERSONA_SERVING_SEED_LABELS, PERSONA_SERVING_SEED_BYTES {
        /// GF-9's onion identity seed.
        hs_id: seed ARCHIVAL_P_HS_ID_INFO,
        /// The receipt key's Ed25519 half.
        receipt_ed: seed ARCHIVAL_P_RECEIPT_ED_INFO,
        /// The receipt key's FN-DSA-1024 half.
        receipt_fn_dsa: seed ARCHIVAL_P_RECEIPT_FN_DSA_INFO,
    }
}

persona_seed_set! {
    /// The custody half's seeds (STS-Q18): the payment keys', the identity
    /// key's, `bond_spend`'s and the release transaction's, 352 bytes.
    /// Wiped on drop, not `Clone`, no bytes in `Debug`, and no accessor
    /// outside this module yields a seed.
    PersonaCustodySeeds, PERSONA_CUSTODY_SEED_LABELS, PERSONA_CUSTODY_SEED_BYTES {
        /// The payment spend scalar's wide form.
        spend: wide ARCHIVAL_P_SPEND_INFO,
        /// The payment view scalar's wide form.
        view: wide ARCHIVAL_P_VIEW_INFO,
        /// ML-KEM-768's `d_z`.
        kem: key ARCHIVAL_P_KEM_INFO,
        /// The identity key's Ed25519 half.
        account_sign: seed ARCHIVAL_P_ACCOUNT_SIGN_INFO,
        /// The identity key's ML-DSA-65 half.
        ml_dsa: seed ARCHIVAL_P_ML_DSA_INFO,
        /// `bond_spend`'s Ed25519 half.
        bond_spend_ed: seed ARCHIVAL_P_BOND_SPEND_ED_INFO,
        /// `bond_spend`'s ML-DSA-65 half.
        bond_spend_ml_dsa: seed ARCHIVAL_P_BOND_SPEND_ML_DSA_INFO,
        /// The release transaction's seed, which only
        /// [`TxKey::from_release_seed`] makes a key.
        release_tx: seed ARCHIVAL_P_RELEASE_TX_SEED_INFO,
    }
}

/// Take `N` bytes from the front of `cursor`, borrowed. `None` when the
/// bytes run out: a short read is the caller's refusal, not a panic.
fn take<'a, const N: usize>(cursor: &mut &'a [u8]) -> Option<&'a [u8; N]> {
    let (head, rest) = cursor.split_first_chunk::<N>()?;
    *cursor = rest;
    Some(head)
}

/// Width of an Ed25519 public point on the wire: the canonical bytes of
/// [`SpendPublicKey`] and of [`ViewPublicKey`], which are the same width.
const EDWARDS_PUBLIC_BYTES: usize = std::mem::size_of::<SpendPublicKey>();
const _: () = assert!(EDWARDS_PUBLIC_BYTES == std::mem::size_of::<ViewPublicKey>());

/// Width of an X25519 public point. The view key's Montgomery image is
/// this wide, the same width as the X25519 secret.
const X25519_PUBLIC_BYTES: usize = X25519_SECRET_LEN;

// STS-Q18 states the two lengths; the lists are what make them.
const _: () = assert!(PERSONA_SERVING_SEED_BYTES == 96);
const _: () = assert!(PERSONA_CUSTODY_SEED_BYTES == 352);

/// A key of a persona's two halves, as a refusal names it. The name only:
/// a refusal never carries a key's bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PersonaKey {
    /// The onion keypair (serving).
    Onion,
    /// The receipt key (serving).
    Receipt,
    /// The payment spend key (custody).
    Spend,
    /// The payment view key (custody).
    View,
    /// The ML-KEM-768 encapsulation key (custody).
    Kem,
    /// The view key's X25519 image (custody). [`X25519_PUBLIC_BYTES`] wide.
    X25519,
    /// The identity key (custody).
    Identity,
    /// `bond_spend` (custody).
    BondSpend,
    /// The release transaction's key, by its `R` (custody).
    Release,
}

/// Why a half was not built from its block.
#[derive(Debug, thiserror::Error)]
pub enum PersonaHalfError {
    /// A rebuilt key's canonical bytes differ from the block's stored
    /// public half. The persona is refused; the key is named, its bytes
    /// are not.
    #[error("the rebuilt {0:?} key differs from the public key the block stores")]
    Mismatch(PersonaKey),
    /// Key generation refused a seed.
    #[error("key generation failed: {0}")]
    Build(#[from] CryptoError),
}

// --- the public halves -------------------------------------------------------

/// The public half of every key the serving seeds rebuild.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonaServingPublic {
    onion_pk: [u8; ONION_PUBLIC_KEY_BYTES],
    receipt_sign_pk: FnDsaHybridPublicKey,
}

impl PersonaServingPublic {
    /// Wire width: the onion public key, then the receipt key's canonical
    /// bytes. [`Self::write_to`] and [`Self::read_from`] are this wide.
    const WIRE_BYTES: usize = ONION_PUBLIC_KEY_BYTES + FnDsaHybridPublicKey::CANONICAL_LEN;

    /// The onion public key: the bond record's serving endpoint.
    #[must_use]
    pub fn onion_pk(&self) -> &[u8; ONION_PUBLIC_KEY_BYTES] {
        &self.onion_pk
    }

    /// The receipt key's public half.
    #[must_use]
    pub fn receipt_sign_pk(&self) -> &FnDsaHybridPublicKey {
        &self.receipt_sign_pk
    }

    /// Append the wire bytes. Every field is named, so a new one does not
    /// compile here until it is written.
    fn write_to(&self, out: &mut Vec<u8>) {
        let start = out.len();
        let Self {
            onion_pk,
            receipt_sign_pk,
        } = self;
        out.extend_from_slice(onion_pk);
        out.extend_from_slice(&receipt_sign_pk.to_canonical_bytes());
        debug_assert_eq!(out.len() - start, Self::WIRE_BYTES);
    }

    /// Read the wire bytes. `None` when they run out; `Some(Err)` when the
    /// receipt key does not decode.
    fn read_from(cursor: &mut &[u8]) -> Option<Result<Self, seal::PersonaBlockError>> {
        let onion_pk = *take::<ONION_PUBLIC_KEY_BYTES>(cursor)?;
        let receipt = take::<{ FnDsaHybridPublicKey::CANONICAL_LEN }>(cursor)?;
        Some(
            FnDsaHybridPublicKey::from_canonical_bytes(receipt)
                .map(|receipt_sign_pk| Self {
                    onion_pk,
                    receipt_sign_pk,
                })
                .map_err(|_| seal::PersonaBlockError::Public(PersonaKey::Receipt)),
        )
    }

    /// The first key whose rebuilt value differs from this stored half.
    /// Both halves of the struct are named, so a new field is a compile
    /// error until it is compared.
    fn first_differing<S: PersonaHeld>(
        &self,
        rebuilt: &PersonaServingKeys<S>,
    ) -> Option<PersonaKey> {
        let Self {
            onion_pk,
            receipt_sign_pk,
        } = self;
        if *onion_pk != S::onion_public(&rebuilt.onion) {
            return Some(PersonaKey::Onion);
        }
        if receipt_sign_pk != &rebuilt.receipt_sign_pk {
            return Some(PersonaKey::Receipt);
        }
        None
    }
}

/// The public half of every key the custody seeds rebuild, and beside it
/// the public values the custody half cannot rebuild: the receipt key and
/// the onion public key, which the bond post needs (STS-F9), the persona
/// destination's claim anchor, which a payment to the persona binds, and
/// the exit destination, which the release pays.
#[derive(Clone, Debug)]
pub struct PersonaCustodyPublic {
    spend_pk: SpendPublicKey,
    view_pk: ViewPublicKey,
    ml_kem_ek: Box<[u8; ML_KEM_768_EK_LEN]>,
    /// The view key's X25519 image, [`X25519_PUBLIC_BYTES`] wide.
    x25519_pk: [u8; X25519_PUBLIC_BYTES],
    identity_pk: HybridPublicKey,
    bond_spend_pk: HybridPublicKey,
    /// The release transaction's `R`. [`TX_KEY_LEN`] is that public key's width.
    release_r: [u8; TX_KEY_LEN],
    serving: PersonaServingPublic,
    /// The persona destination's claim anchor, carried: the custody half
    /// has no seed for the claim keys.
    persona_anchor: ClaimAnchor,
    /// The exit keys' public half, carried: the release pays it, and the
    /// custody half has no seed for the exit keys.
    exit: ExitDestination,
}

impl PersonaCustodyPublic {
    /// Wire width, in the order [`Self::write_to`] lays the fields out:
    /// spend, view, the encapsulation key, the X25519 image, the identity
    /// key, `bond_spend`, the release's `R`, then the carried serving half,
    /// the carried persona anchor and the carried exit destination.
    const WIRE_BYTES: usize = EDWARDS_PUBLIC_BYTES
        + EDWARDS_PUBLIC_BYTES
        + ML_KEM_768_EK_LEN
        + X25519_PUBLIC_BYTES
        + HybridPublicKey::CANONICAL_LEN
        + HybridPublicKey::CANONICAL_LEN
        + TX_KEY_LEN
        + PersonaServingPublic::WIRE_BYTES
        + CLAIM_ANCHOR_LEN
        + ExitDestination::WIRE_BYTES;

    /// The serving half's public keys, carried for the bond post and not
    /// rebuilt by the custody half.
    #[must_use]
    pub fn serving(&self) -> &PersonaServingPublic {
        &self.serving
    }

    /// Append the wire bytes. Every field is named, so a new one does not
    /// compile here until it is written.
    fn write_to(&self, out: &mut Vec<u8>) -> Result<(), seal::PersonaBlockError> {
        let start = out.len();
        let Self {
            spend_pk,
            view_pk,
            ml_kem_ek,
            x25519_pk,
            identity_pk,
            bond_spend_pk,
            release_r,
            serving,
            persona_anchor,
            exit,
        } = self;
        out.extend_from_slice(spend_pk.as_canonical_bytes());
        out.extend_from_slice(view_pk.as_canonical_bytes());
        out.extend_from_slice(ml_kem_ek.as_slice());
        out.extend_from_slice(x25519_pk);
        out.extend_from_slice(&canonical_hybrid(identity_pk, PersonaKey::Identity)?);
        out.extend_from_slice(&canonical_hybrid(bond_spend_pk, PersonaKey::BondSpend)?);
        out.extend_from_slice(release_r);
        serving.write_to(out);
        out.extend_from_slice(persona_anchor.as_bytes());
        exit.write_to(out);
        debug_assert_eq!(out.len() - start, Self::WIRE_BYTES);
        Ok(())
    }

    /// Read the wire bytes. `None` when they run out; `Some(Err)` when a
    /// key does not decode.
    fn read_from(cursor: &mut &[u8]) -> Option<Result<Self, seal::PersonaBlockError>> {
        let spend_pk = SpendPublicKey::from_canonical_bytes(*take::<EDWARDS_PUBLIC_BYTES>(cursor)?);
        let view_pk = ViewPublicKey::from_canonical_bytes(*take::<EDWARDS_PUBLIC_BYTES>(cursor)?);
        let ml_kem_ek = Box::new(*take::<ML_KEM_768_EK_LEN>(cursor)?);
        let x25519_pk = *take::<X25519_PUBLIC_BYTES>(cursor)?;
        let identity_pk = match hybrid_from_wire(cursor, PersonaKey::Identity)? {
            Ok(key) => key,
            Err(error) => return Some(Err(error)),
        };
        let bond_spend_pk = match hybrid_from_wire(cursor, PersonaKey::BondSpend)? {
            Ok(key) => key,
            Err(error) => return Some(Err(error)),
        };
        let release_r = *take::<TX_KEY_LEN>(cursor)?;
        let serving = match PersonaServingPublic::read_from(cursor)? {
            Ok(serving) => serving,
            Err(error) => return Some(Err(error)),
        };
        let persona_anchor = ClaimAnchor::from_wire_unverified(*take::<CLAIM_ANCHOR_LEN>(cursor)?);
        let exit = ExitDestination::read_from(cursor)?;
        Some(Ok(Self {
            spend_pk,
            view_pk,
            ml_kem_ek,
            x25519_pk,
            identity_pk,
            bond_spend_pk,
            release_r,
            serving,
            persona_anchor,
            exit,
        }))
    }

    /// The first rebuilt key whose canonical bytes differ from this stored
    /// half. The carried serving keys, persona anchor and exit destination
    /// are named and not compared: this half has no seed to rebuild them. Every field is
    /// named, so a new one is a compile error until someone decides whether
    /// the seeds rebuild it.
    fn first_differing<S: PersonaHeld>(
        &self,
        rebuilt: &PersonaCustodyKeys<S>,
    ) -> Result<Option<PersonaKey>, CryptoError> {
        let Self {
            spend_pk,
            view_pk,
            ml_kem_ek,
            x25519_pk,
            identity_pk,
            bond_spend_pk,
            release_r,
            serving: _,
            persona_anchor: _,
            exit: _,
        } = self;
        if spend_pk.as_canonical_bytes() != rebuilt.spend_pk.as_canonical_bytes() {
            return Ok(Some(PersonaKey::Spend));
        }
        if view_pk.as_canonical_bytes() != rebuilt.view_pk.as_canonical_bytes() {
            return Ok(Some(PersonaKey::View));
        }
        if ml_kem_ek.as_slice() != rebuilt.ml_kem_ek.as_slice() {
            return Ok(Some(PersonaKey::Kem));
        }
        if x25519_pk != &rebuilt.x25519_pk {
            return Ok(Some(PersonaKey::X25519));
        }
        // The same canonical bytes the wire layout writes.
        if identity_pk.to_canonical_bytes()? != rebuilt.hybrid_sign_pk.to_canonical_bytes()? {
            return Ok(Some(PersonaKey::Identity));
        }
        if bond_spend_pk.to_canonical_bytes()? != rebuilt.bond_spend_pk.to_canonical_bytes()? {
            return Ok(Some(PersonaKey::BondSpend));
        }
        if release_r != &rebuilt.release_tx_key().public_bytes() {
            return Ok(Some(PersonaKey::Release));
        }
        Ok(None)
    }
}

/// The hybrid key's canonical bytes, or the block error that names it.
fn canonical_hybrid(
    key: &HybridPublicKey,
    which: PersonaKey,
) -> Result<Vec<u8>, seal::PersonaBlockError> {
    key.to_canonical_bytes()
        .map_err(|_| seal::PersonaBlockError::Public(which))
}

/// Read one hybrid public key. `None` when the bytes run out.
fn hybrid_from_wire(
    cursor: &mut &[u8],
    which: PersonaKey,
) -> Option<Result<HybridPublicKey, seal::PersonaBlockError>> {
    let bytes = take::<{ HybridPublicKey::CANONICAL_LEN }>(cursor)?;
    Some(
        HybridPublicKey::from_canonical_bytes(bytes)
            .map_err(|_| seal::PersonaBlockError::Public(which)),
    )
}

// --- the blocks ---------------------------------------------------------------

/// What the serving half keeps for one persona: its network and slot, its
/// seeds and the public half of the keys they rebuild.
///
/// `S` is where the seeds live. The wallet's handoff makes a block on the
/// heap ([`derive_persona_handoff`]); the staking service's open and
/// handoff read one into slots of the locked arena, drawn from the caller's
/// reservation (`PersonaServingBlock::<InArena>::NEED`), and there is no
/// other way to build that form.
#[derive(Debug)]
pub struct PersonaServingBlock<S: PersonaHeld = Heap> {
    net: Network,
    p_slot: u32,
    seeds: PersonaServingSeeds<S>,
    public: PersonaServingPublic,
}

impl PersonaServingBlock<InArena> {
    /// The slots one opened or handed-off serving block draws: one for
    /// each seed.
    pub const NEED: Need = PersonaServingSeeds::<InArena>::rows("PersonaServingBlock<InArena>");
}

impl<S: PersonaHeld> PersonaServingBlock<S> {
    /// The network the seeds were derived under.
    #[must_use]
    pub fn net(&self) -> Network {
        self.net
    }

    /// The persona's slot.
    #[must_use]
    pub fn p_slot(&self) -> u32 {
        self.p_slot
    }

    /// The stored public half.
    #[must_use]
    pub fn public(&self) -> &PersonaServingPublic {
        &self.public
    }
}

/// What the custody half keeps for one persona: its network and slot, its
/// seeds, the public half of the keys they rebuild and the serving half's
/// two public keys.
///
/// `S` is where the seeds live, as for [`PersonaServingBlock`]
/// (`PersonaCustodyBlock::<InArena>::NEED`).
#[derive(Debug)]
pub struct PersonaCustodyBlock<S: PersonaHeld = Heap> {
    net: Network,
    p_slot: u32,
    seeds: PersonaCustodySeeds<S>,
    public: PersonaCustodyPublic,
}

impl PersonaCustodyBlock<InArena> {
    /// The slots one opened or handed-off custody block draws: one for
    /// each seed.
    pub const NEED: Need = PersonaCustodySeeds::<InArena>::rows("PersonaCustodyBlock<InArena>");
}

impl<S: PersonaHeld> PersonaCustodyBlock<S> {
    /// The network the seeds were derived under.
    #[must_use]
    pub fn net(&self) -> Network {
        self.net
    }

    /// The persona's slot.
    #[must_use]
    pub fn p_slot(&self) -> u32 {
        self.p_slot
    }

    /// The stored public half.
    #[must_use]
    pub fn public(&self) -> &PersonaCustodyPublic {
        &self.public
    }
}

// --- the keys -----------------------------------------------------------------

/// The serving half's keys: the onion keypair and the receipt key.
///
/// Built only from a serving seed set: on the heap by the wallet's
/// [`super::derive_archival_p_keys`], and in slots of the locked arena by
/// the staking service's [`PersonaServingKeys::from_seeds`], from a block
/// it opened, drawn from the caller's reservation
/// (`PersonaServingKeys::<InArena>::NEED`). Each secret wipes on drop by its
/// own destructor.
pub struct PersonaServingKeys<S: PersonaHeld = Heap> {
    /// The receipt key's public half (Ed25519 + FN-DSA-1024, hybrid scheme
    /// 3): what a JoinMarket commits into the bond record.
    pub receipt_sign_pk: FnDsaHybridPublicKey,
    /// The receipt key's secret half. Signs serve-credit receipts and
    /// nothing else; the arena-held key lends itself to sign.
    pub receipt_sign_sk: S::Receipt,
    onion: S::Onion,
}

impl PersonaServingKeys<InArena> {
    /// The slots one set of serving keys draws: the onion keypair's and the
    /// receipt key's.
    pub const NEED: Need = Need::new("PersonaServingKeys<InArena>")
        .bytes::<{ shekyl_onion_key::ONION_EXPANDED_SECRET_BYTES }>(1)
        .bytes::<32>(1)
        .bytes::<{ crate::fn_dsa_hybrid::FN_DSA_1024_SECRET_KEY_LENGTH }>(1);

    /// Build the serving keys from a block's seeds, into slots drawn from
    /// `reservation`, and check each against the block's stored public
    /// half (STS-Q18, requirement 1). A mismatch refuses the persona and
    /// names the key.
    ///
    /// # Errors
    ///
    /// [`PersonaHalfError`]: a key differs from the block's, or key
    /// generation refused a seed.
    pub fn from_seeds(
        block: &PersonaServingBlock<InArena>,
        reservation: &mut Reservation,
    ) -> Result<Self, PersonaHalfError> {
        let keys = build_serving(&block.seeds, reservation)?;
        match block.public.first_differing(&keys) {
            Some(key) => Err(PersonaHalfError::Mismatch(key)),
            None => Ok(keys),
        }
    }

    /// The onion keypair, lent. Its public key is the bond record's
    /// serving endpoint.
    #[must_use]
    pub fn onion_key(&self) -> OnionKeyRef<'_> {
        self.onion.lend()
    }
}

impl PersonaServingKeys {
    /// The onion keypair, borrowed: the wallet's serving task. A serving
    /// request takes [`OnionKeypair::duplicate`], a second owner of the
    /// same key.
    #[must_use]
    pub fn onion_keypair(&self) -> &OnionKeypair {
        &self.onion
    }
}

impl<S: PersonaHeld> PersonaServingKeys<S> {
    /// The public half of these keys.
    #[must_use]
    pub fn public(&self) -> PersonaServingPublic {
        PersonaServingPublic {
            onion_pk: S::onion_public(&self.onion),
            receipt_sign_pk: self.receipt_sign_pk.clone(),
        }
    }
}

/// The custody half's keys: the payment keys, the identity key,
/// `bond_spend`, and the release transaction's seed and `R`; and, carried,
/// the serving half's two public keys and the exit destination.
///
/// Built only from a custody seed set: on the heap by the wallet's
/// [`super::derive_archival_p_keys`], and in slots of the locked arena by
/// the staking service's [`PersonaCustodyKeys::from_seeds`], from a block
/// it opened, drawn from the caller's reservation
/// (`PersonaCustodyKeys::<InArena>::NEED`). Each secret wipes on drop by its
/// own destructor.
pub struct PersonaCustodyKeys<S: PersonaHeld = Heap> {
    /// Payment spend public key.
    pub spend_pk: SpendPublicKey,
    /// Payment spend secret.
    pub spend_sk: S::Spend,
    /// Payment view public key.
    pub view_pk: ViewPublicKey,
    /// Payment view secret.
    pub view_sk: S::View,
    /// ML-KEM-768 encapsulation key.
    pub ml_kem_ek: [u8; ML_KEM_768_EK_LEN],
    /// ML-KEM-768 decapsulation key.
    pub ml_kem_dk: S::Kem,
    /// The view key's X25519 image, [`X25519_PUBLIC_BYTES`] wide.
    pub x25519_pk: [u8; X25519_PUBLIC_BYTES],
    /// The identity key's public half; the bond record is named by it.
    pub hybrid_sign_pk: HybridPublicKey,
    /// The identity key's secret half.
    pub hybrid_sign_sk: S::Hybrid,
    /// GF-1's bond-debit authorizer, public half.
    pub bond_spend_pk: HybridPublicKey,
    /// GF-1's bond-debit authorizer, secret half.
    pub bond_spend_sk: S::Hybrid,
    /// The serving half's receipt key, carried: the bond post commits it,
    /// and the custody half has no seed to rebuild it from. Private, so
    /// only the authenticated block sets it ([`Self::receipt_sign_pk`]).
    receipt_sign_pk: FnDsaHybridPublicKey,
    /// The serving half's onion public key, carried for the bond post.
    /// Private, as the receipt key is ([`Self::onion_pk`]).
    onion_pk: [u8; ONION_PUBLIC_KEY_BYTES],
    /// The persona destination's claim anchor, carried: the custody half
    /// has no seed for the claim keys. Private, so only the wallet's
    /// derivation or the authenticated block sets it; a payment to the
    /// persona binds it ([`Self::payment_destination`]).
    persona_anchor: ClaimAnchor,
    /// The exit keys' public half, carried: the release pays it, and the
    /// custody half has no seed for the exit keys. Private, so only the
    /// wallet's derivation, from exit keys it holds, or the authenticated
    /// block sets it ([`Self::exit_destination`]).
    exit: ExitDestination,
    /// The network the keys were derived under; the release hash is bound
    /// to it.
    net: Network,
    release_tx: S::Secret<SEED_LABEL_BYTES>,
    /// The release transaction's `R`, [`TX_KEY_LEN`] wide.
    release_r: [u8; TX_KEY_LEN],
    /// The key this persona's spends hedge their transaction seeds under,
    /// from the wide spend seed ([`TxSeedHedgeKey::of_persona_spend_seed`]).
    hedge: TxSeedHedgeKey<S::Secret<32>>,
}

impl PersonaCustodyKeys<InArena> {
    /// The slots one set of custody keys draws: the spend, view and
    /// ML-KEM-768 secrets, the identity key and `bond_spend` (each an
    /// Ed25519 half and an ML-DSA-65 half), the release seed and the hedge
    /// key.
    pub const NEED: Need = Need::new("PersonaCustodyKeys<InArena>")
        .values::<crate::keys::SpendSecret>(1)
        .values::<crate::keys::ViewSecret>(1)
        .values::<crate::keys::MlKem768DecapKey>(1)
        .bytes::<32>(4)
        .bytes::<{ crate::signature::ML_DSA_65_SECRET_KEY_LENGTH }>(2);

    /// Build the custody keys from a block's seeds, into slots drawn from
    /// `reservation`, and check each against the block's stored public
    /// half (STS-Q18, requirement 1). A mismatch refuses the persona and
    /// names the key. The carried serving keys, persona anchor and exit
    /// destination are taken from the block as stored.
    ///
    /// # Errors
    ///
    /// [`PersonaHalfError`]: a key differs from the block's, or key
    /// generation refused a seed.
    pub fn from_seeds(
        block: &PersonaCustodyBlock<InArena>,
        reservation: &mut Reservation,
    ) -> Result<Self, PersonaHalfError> {
        let keys = build_custody(
            &block.seeds,
            reservation,
            block.net,
            &block.public.serving,
            Carried {
                persona_anchor: block.public.persona_anchor,
                exit: &block.public.exit,
            },
        )?;
        match block.public.first_differing(&keys)? {
            Some(key) => Err(PersonaHalfError::Mismatch(key)),
            None => Ok(keys),
        }
    }
}

impl<S: PersonaHeld> PersonaCustodyKeys<S> {
    /// The network the keys were derived under: a persona's id is framed
    /// under its name (`shekyl/archival-p-id-v2`).
    #[must_use]
    pub fn net(&self) -> Network {
        self.net
    }

    /// The bond-record identity public key. Identical to `hybrid_sign_pk`; the
    /// accessor enforces the §9.4 invariant `hybrid_bond_id == hybrid_sign_pk`
    /// structurally rather than carrying a second copy.
    #[must_use]
    pub fn hybrid_bond_id(&self) -> &HybridPublicKey {
        &self.hybrid_sign_pk
    }

    /// The serving half's receipt key, as the authenticated block carries
    /// it. The custody half has no seed for it, so no caller may replace
    /// it: [`Self::bond_post_keys`] commits it.
    #[must_use]
    pub fn receipt_sign_pk(&self) -> &FnDsaHybridPublicKey {
        &self.receipt_sign_pk
    }

    /// The serving half's onion public key, as the authenticated block
    /// carries it.
    #[must_use]
    pub fn onion_pk(&self) -> &[u8; ONION_PUBLIC_KEY_BYTES] {
        &self.onion_pk
    }

    /// The public keys a JoinMarket bond post carries, as one value:
    /// `P`'s identity key, the GF-1 bond-debit authorizer and the receipt
    /// key, same-persona by construction. This is the **only** producer of
    /// [`BondPostKeys`], so the two same-typed roles can be neither
    /// transposed nor mixed across personas by a caller, and the receipt
    /// key a post commits is the one this persona's block carries, without
    /// handing the secret keys to a public-only constructor (rule 36).
    #[must_use]
    pub fn bond_post_keys(&self) -> BondPostKeys<'_> {
        BondPostKeys {
            identity_pk: self.hybrid_bond_id(),
            bond_spend_pk: &self.bond_spend_pk,
            receipt_pk: &self.receipt_sign_pk,
            net: self.net,
        }
    }

    /// Where a payment to this persona is built to: its spend, view and
    /// ML-KEM-768 encapsulation keys, public only (rule 36), and the
    /// persona destination's claim anchor. The **only** producer of
    /// [`PersonaDestination`], so the three keys are one persona's by
    /// construction and the destination is never made without its anchor.
    /// A persona has no address: this value is handed to the transfer path
    /// directly and is never encoded or parsed.
    #[must_use]
    pub fn payment_destination(&self) -> PersonaDestination {
        PersonaDestination {
            spend_pk: self.spend_pk,
            view_pk: self.view_pk,
            view_x25519: self.x25519_pk,
            ml_kem_ek: Box::new(self.ml_kem_ek),
            anchor: self.persona_anchor,
        }
    }

    /// The key this persona's bond posts, claims and drains hedge their
    /// transaction keys under ([`TxKey::hedged`]), lent. The release keeps
    /// its own seed ([`Self::release_tx_key`]).
    #[must_use]
    pub fn hedge_key(&self) -> TxSeedHedgeKeyRef<'_> {
        self.hedge.lend()
    }

    /// The release transaction's key, rebuilt from its seed by
    /// [`TxKey::from_release_seed`], the one place that seed becomes a key.
    ///
    /// The seed and the key are returned by value
    /// ([`ReleaseTxKeySeed::from_held`], [`TxKey`]); those stack copies are
    /// step 2b's to cover (`SECRET_STORAGE.md`).
    #[must_use]
    pub fn release_tx_key(&self) -> TxKey {
        TxKey::from_release_seed(&ReleaseTxKeySeed::from_held(KeyBytes::bytes(
            &self.release_tx,
        )))
    }

    /// The exit keys' public half, as the wallet's derivation or the
    /// authenticated block carries it. The custody half has no seed for the
    /// exit keys, so no caller may replace it: the release pays it.
    #[must_use]
    pub fn exit_destination(&self) -> &ExitDestination {
        &self.exit
    }

    /// The hash of the release's two outputs (`STAKING_SERVICE.md` §7):
    /// this persona's release key and its exit destination, through
    /// [`release_outputs_ahead`] and [`exit_outputs_hash`] under the
    /// network the keys were derived under. Computed, never stored: the
    /// bond post registers it, and the release it registers is the one this
    /// persona's [`Self::release_tx_key`] builds to [`Self::exit_destination`].
    ///
    /// # Errors
    ///
    /// As [`release_outputs_ahead`]: a destination whose keys do not parse.
    pub fn exit_outputs_hash(&self) -> Result<ExitOutputsHash, CryptoError> {
        let outputs = release_outputs_ahead(&self.release_tx_key(), &self.exit)?;
        Ok(exit_outputs_hash(&self.net.network_id(), &outputs))
    }

    /// The public half of these keys, with the carried serving keys and
    /// exit destination.
    pub fn public(&self) -> Result<PersonaCustodyPublic, CryptoError> {
        Ok(PersonaCustodyPublic {
            spend_pk: self.spend_pk,
            view_pk: self.view_pk,
            ml_kem_ek: Box::new(self.ml_kem_ek),
            x25519_pk: self.x25519_pk,
            identity_pk: self.hybrid_sign_pk.clone(),
            bond_spend_pk: self.bond_spend_pk.clone(),
            release_r: self.release_r,
            serving: PersonaServingPublic {
                onion_pk: self.onion_pk,
                receipt_sign_pk: self.receipt_sign_pk.clone(),
            },
            persona_anchor: self.persona_anchor,
            exit: self.exit.clone(),
        })
    }
}

// --- the builders: the one key-generation path --------------------------------

/// The serving keys from their seeds, drawn from the same storage the
/// seeds live in. The one serving builder: the wallet's derivation builds
/// heap keys from heap seeds, and the staking service builds arena keys
/// from an opened block's arena seeds.
fn build_serving<S: PersonaHeldMint>(
    seeds: &PersonaServingSeeds<S>,
    draw: &mut S::Draw,
) -> Result<PersonaServingKeys<S>, CryptoError> {
    let onion = S::onion(draw, KeyBytes::bytes(&seeds.hs_id));
    let (receipt_sign_pk, receipt_sign_sk) = S::receipt(
        draw,
        KeyBytes::bytes(&seeds.receipt_ed),
        KeyBytes::bytes(&seeds.receipt_fn_dsa),
    )?;
    Ok(PersonaServingKeys {
        receipt_sign_pk,
        receipt_sign_sk,
        onion,
    })
}

/// What the custody keys carry and cannot rebuild from their seeds, beside
/// the serving half's public keys: the persona anchor and the exit
/// destination, both the wallet's derivation's or the block's.
#[derive(Clone, Copy)]
struct Carried<'a> {
    persona_anchor: ClaimAnchor,
    exit: &'a ExitDestination,
}

/// The custody keys from their seeds, with the serving half's public keys,
/// the persona anchor and the exit destination carried beside them. The
/// keys are drawn from the same storage the seeds live in: the one custody
/// builder, as [`build_serving`] is the serving half's.
fn build_custody<S: PersonaHeldMint>(
    seeds: &PersonaCustodySeeds<S>,
    draw: &mut S::Draw,
    net: Network,
    serving: &PersonaServingPublic,
    carried: Carried<'_>,
) -> Result<PersonaCustodyKeys<S>, CryptoError> {
    let Carried {
        persona_anchor,
        exit,
    } = carried;
    let PaymentKeys {
        spend_pk,
        spend_sk,
        view_pk,
        view_sk,
        ml_kem_ek,
        ml_kem_dk,
        x25519_pk,
    } = S::payment(
        draw,
        KeyBytes::bytes(&seeds.spend),
        KeyBytes::bytes(&seeds.view),
        seeds.kem.lend(),
    )?;
    let (hybrid_sign_pk, hybrid_sign_sk) = S::hybrid(
        draw,
        KeyBytes::bytes(&seeds.account_sign),
        KeyBytes::bytes(&seeds.ml_dsa),
    )?;
    let (bond_spend_pk, bond_spend_sk) = S::hybrid(
        draw,
        KeyBytes::bytes(&seeds.bond_spend_ed),
        KeyBytes::bytes(&seeds.bond_spend_ml_dsa),
    )?;
    let release_tx = S::secret(draw, KeyBytes::bytes(&seeds.release_tx));
    let release_r =
        TxKey::from_release_seed(&ReleaseTxKeySeed::from_held(KeyBytes::bytes(&release_tx)))
            .public_bytes();
    let hedge = S::hedge(draw, KeyBytes::bytes(&seeds.spend), net);
    Ok(PersonaCustodyKeys {
        spend_pk,
        spend_sk,
        view_pk,
        view_sk,
        ml_kem_ek,
        ml_kem_dk,
        x25519_pk,
        hybrid_sign_pk,
        hybrid_sign_sk,
        bond_spend_pk,
        bond_spend_sk,
        receipt_sign_pk: serving.receipt_sign_pk.clone(),
        onion_pk: serving.onion_pk,
        persona_anchor,
        exit: exit.clone(),
        net,
        release_tx,
        release_r,
        hedge,
    })
}

/// Both halves of one slot, seeds and keys, from one expansion. The wallet
/// keeps the keys ([`derive_persona_halves`]). The handoff keeps the seeds
/// and the public halves ([`derive_persona_handoff`]) and drops the secrets.
struct PersonaDerivation {
    custody_seeds: PersonaCustodySeeds,
    custody: PersonaCustodyKeys,
    serving_seeds: PersonaServingSeeds,
    serving: PersonaServingKeys,
}

/// Expand both seed sets and build both key sets, for the network and slot
/// of `exit`, the slot's exit keys the caller already derived. Serving is
/// built first: the custody half carries its public keys and has no seed
/// for them, and carries the persona anchor and the exit destination, its
/// anchor inside, from `anchors`. The network and slot are read from
/// `exit`, so the bundle cannot be of another; that `exit` and `anchors`
/// came from `master_seed` for that slot is the caller's, since neither
/// records its seed.
fn derive_persona(
    master_seed: &[u8; MASTER_SEED_BYTES],
    exit: &ExitKeys,
    anchors: &SlotClaimAnchors,
) -> Result<PersonaDerivation, CryptoError> {
    let (net, p_slot) = (exit.net(), exit.p_slot());
    let serving_seeds = PersonaServingSeeds::derive(master_seed, net, p_slot);
    let serving = build_serving(&serving_seeds, &mut ())?;
    let custody_seeds = PersonaCustodySeeds::derive(master_seed, net, p_slot);
    let custody = build_custody(
        &custody_seeds,
        &mut (),
        net,
        &serving.public(),
        Carried {
            persona_anchor: anchors.persona(),
            exit: &exit.destination(anchors),
        },
    )?;
    Ok(PersonaDerivation {
        custody_seeds,
        custody,
        serving_seeds,
        serving,
    })
}

/// Both halves' keys for `exit`'s slot: [`super::derive_archival_p_keys`].
pub(super) fn derive_persona_halves(
    master_seed: &[u8; MASTER_SEED_BYTES],
    exit: &ExitKeys,
    anchors: &SlotClaimAnchors,
) -> Result<(PersonaCustodyKeys, PersonaServingKeys), CryptoError> {
    let derived = derive_persona(master_seed, exit, anchors)?;
    Ok((derived.custody, derived.serving))
}

/// Both seed sets of `exit`'s slot, each with the public half of the keys
/// it rebuilds: what the wallet hands the custody half, which passes the
/// serving block on (STS-Q18). The custody block carries the slot's
/// persona anchor and `exit`'s destination, with the exit anchor, from
/// `anchors`. Built by [`derive_persona`], the same expansion the
/// wallet's bundle uses. The secrets are dropped after their public halves
/// are recorded; each half rebuilds them from the seeds and compares. No
/// new domain string: the slot's labels.
pub fn derive_persona_handoff(
    master_seed: &[u8; MASTER_SEED_BYTES],
    exit: &ExitKeys,
    anchors: &SlotClaimAnchors,
) -> Result<(PersonaCustodyBlock, PersonaServingBlock), CryptoError> {
    let (net, p_slot) = (exit.net(), exit.p_slot());
    let derived = derive_persona(master_seed, exit, anchors)?;
    Ok((
        PersonaCustodyBlock {
            net,
            p_slot,
            seeds: derived.custody_seeds,
            public: derived.custody.public()?,
        },
        PersonaServingBlock {
            net,
            p_slot,
            seeds: derived.serving_seeds,
            public: derived.serving.public(),
        },
    ))
}

#[path = "archival_p_seal.rs"]
mod seal;

pub use seal::{
    PersonaBlockError, PersonaBlockKind, PersonaBodyStoreKey, PersonaHandoff, PersonaWrappingKey,
    PERSONA_BODY_STORE_BLOCK_VERSION, PERSONA_CUSTODY_BLOCK_VERSION, PERSONA_KEYSTORE_AEAD_INFO,
    PERSONA_KEYSTORE_MAGIC, PERSONA_SERVING_BLOCK_VERSION, PERSONA_WRAPPING_KEY_BYTES,
};

#[cfg(test)]
#[path = "archival_p_halves_tests.rs"]
mod tests;
