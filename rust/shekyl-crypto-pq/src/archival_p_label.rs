// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The archival-persona label family. One macro emits every label and
//! [`ARCHIVAL_P_LABELS`]. Expansion takes a row; a byte string that is not a
//! row cannot be expanded on the production path.

use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::account::{
    salt_for, Network, SaltForKey, KEM_INFO, MASTER_SEED_BYTES, SPEND_INFO, VIEW_INFO,
};
use crate::derivation::{HKDF_SALT_OUTPUT_DERIVE, LABEL_OUTPUT_PQC};
use crate::message_signing::MSG_SIGN_IDENTITY_SEED_LEN;

// --- the slot-label family ---------------------------------------------------
//
// One macro emits every label and [`ARCHIVAL_P_LABELS`], so a label that is
// not in the family is not a label. Expansion takes an [`ArchivalPLabel`];
// the only constructor is the macro. Every label is versioned `-v1` and
// bumps only on a documented hard-fork / identity redesign. The principal
// path's labels and the output-derivation roots must never appear here
// (`ARCHIVAL_FIREWALL_GATE6.md` §9.3); [`PRINCIPAL_LABELS`] is those consts,
// and the family check refuses a prefix either way.
//
// The slot's exit keys, control key, release transaction key and the claim
// keys of its persona destination and its exit keys are rows of this same
// family. They are not part of [`ArchivalPKeys`]: the persona's holder is the
// staking service, and those derivations are what the service must not hold
// or must not make. Their types live in `archival_p_slot`.

/// HKDF output length of a wide label: the bytes a scalar consumer wide-reduces.
pub const WIDE_LABEL_BYTES: usize = 64;

/// HKDF output length of a seed label: the bytes an RFC 8032 or keygen seed takes.
pub const SEED_LABEL_BYTES: usize = 32;

/// HKDF output length of an SLH label: one SLH-DSA-SHA2-192s seed expand,
/// `SK.seed ‖ SK.prf ‖ PK.seed`, the message-signing key's layout
/// (`PQ_OUTPUT_KEY_CUSTODY.md` §12.2).
pub const SLH_LABEL_BYTES: usize = MSG_SIGN_IDENTITY_SEED_LEN;

const LABEL_PREFIX: &[u8] = b"shekyl-archival-p-";
const LABEL_VERSION: &[u8] = b"-v1";

/// One row of [`ARCHIVAL_P_LABELS`]. `N` is the HKDF output length, so a wide
/// label cannot be passed where a seed label is expanded.
#[derive(Clone, Copy)]
pub struct ArchivalPLabel<const N: usize> {
    info: &'static [u8],
}

impl<const N: usize> ArchivalPLabel<N> {
    const fn new(info: &'static [u8]) -> Self {
        assert!(
            label_bytes_ok(info),
            "an archival-p label is shekyl-archival-p-…-v1, lowercase, digits and hyphens"
        );
        Self { info }
    }

    /// The HKDF info label, before the slot suffix is appended.
    #[must_use]
    pub const fn info(self) -> &'static [u8] {
        self.info
    }
}

impl<const N: usize> std::fmt::Debug for ArchivalPLabel<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match std::str::from_utf8(self.info) {
            Ok(info) => f.write_str(info),
            Err(_) => f.write_str("ArchivalPLabel(..)"),
        }
    }
}

/// A row of [`ARCHIVAL_P_LABELS`] at whichever width it expands to. Derives
/// take the typed [`ArchivalPLabel`]; this is the family as one list.
#[derive(Clone, Copy)]
pub enum ArchivalPLabelRef {
    /// Expands to [`WIDE_LABEL_BYTES`].
    Wide(ArchivalPLabel<WIDE_LABEL_BYTES>),
    /// Expands to [`SEED_LABEL_BYTES`].
    Seed(ArchivalPLabel<SEED_LABEL_BYTES>),
    /// Expands to [`SLH_LABEL_BYTES`].
    Slh(ArchivalPLabel<SLH_LABEL_BYTES>),
}

impl ArchivalPLabelRef {
    /// The HKDF info label.
    #[must_use]
    pub const fn info(self) -> &'static [u8] {
        match self {
            Self::Wide(label) => label.info(),
            Self::Seed(label) => label.info(),
            Self::Slh(label) => label.info(),
        }
    }
}

/// A row expanded to its own width, for the known-answer tests. Production
/// expands a typed [`ArchivalPLabel`] through [`p_expand`]. A new width is
/// an arm of this match, which is the one place a width is erased.
#[cfg(any(test, feature = "test-utils"))]
impl ArchivalPLabelRef {
    /// `LABEL ‖ 0x00 ‖ p_slot` under `salt_for(net)`, at this row's width.
    /// The bytes wipe on drop: an expand is key material.
    #[must_use]
    pub fn expand_for_tests(
        self,
        master_seed: &[u8; MASTER_SEED_BYTES],
        net: Network,
        p_slot: u32,
    ) -> Zeroizing<Vec<u8>> {
        let bytes = match self {
            Self::Wide(label) => p_expand(master_seed, net, label, p_slot).to_vec(),
            Self::Seed(label) => p_expand(master_seed, net, label, p_slot).to_vec(),
            Self::Slh(label) => p_expand(master_seed, net, label, p_slot).to_vec(),
        };
        Zeroizing::new(bytes)
    }
}

const fn starts_with(bytes: &[u8], prefix: &[u8]) -> bool {
    if prefix.len() > bytes.len() {
        return false;
    }
    let mut i = 0;
    while i < prefix.len() {
        if bytes[i] != prefix[i] {
            return false;
        }
        i += 1;
    }
    true
}

const fn ends_with(bytes: &[u8], suffix: &[u8]) -> bool {
    if suffix.len() > bytes.len() {
        return false;
    }
    let start = bytes.len() - suffix.len();
    let mut i = 0;
    while i < suffix.len() {
        if bytes[start + i] != suffix[i] {
            return false;
        }
        i += 1;
    }
    true
}

const fn label_byte_ok(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
}

const fn label_bytes_ok(info: &[u8]) -> bool {
    if info.len() <= LABEL_PREFIX.len() + LABEL_VERSION.len() {
        return false;
    }
    if !starts_with(info, LABEL_PREFIX) || !ends_with(info, LABEL_VERSION) {
        return false;
    }
    let mut i = 0;
    while i < info.len() {
        if !label_byte_ok(info[i]) {
            return false;
        }
        i += 1;
    }
    true
}

macro_rules! archival_p_label {
    (wide $(#[$meta:meta])* $name:ident = $info:literal;) => {
        $(#[$meta])*
        pub const $name: ArchivalPLabel<WIDE_LABEL_BYTES> =
            ArchivalPLabel::<WIDE_LABEL_BYTES>::new($info);
    };
    (seed $(#[$meta:meta])* $name:ident = $info:literal;) => {
        $(#[$meta])*
        pub const $name: ArchivalPLabel<SEED_LABEL_BYTES> =
            ArchivalPLabel::<SEED_LABEL_BYTES>::new($info);
    };
    (slh $(#[$meta:meta])* $name:ident = $info:literal;) => {
        $(#[$meta])*
        pub const $name: ArchivalPLabel<SLH_LABEL_BYTES> =
            ArchivalPLabel::<SLH_LABEL_BYTES>::new($info);
    };
    (ref wide $name:ident) => {
        ArchivalPLabelRef::Wide($name)
    };
    (ref seed $name:ident) => {
        ArchivalPLabelRef::Seed($name)
    };
    (ref slh $name:ident) => {
        ArchivalPLabelRef::Slh($name)
    };
}

macro_rules! archival_p_labels {
    ($(
        $(#[$meta:meta])*
        $width:ident $name:ident = $info:literal;
    )+) => {
        $(
            archival_p_label!($width $(#[$meta])* $name = $info;);
        )+
        /// Every archival-persona and slot-service label, in definition order.
        /// Expansion takes a row; this is the list the prefix check walks.
        pub const ARCHIVAL_P_LABELS: &[ArchivalPLabelRef] = &[
            $( archival_p_label!(ref $width $name), )+
        ];
    };
}

archival_p_labels! {
    /// HKDF info-label for `P`'s Ed25519 **payment** spend scalar (`L=64`, wide-reduce).
    wide ARCHIVAL_P_SPEND_INFO = b"shekyl-archival-p-ed25519-spend-v1";

    /// HKDF info-label for `P`'s Ed25519 **payment** view scalar (`L=64`, wide-reduce).
    wide ARCHIVAL_P_VIEW_INFO = b"shekyl-archival-p-ed25519-view-v1";

    /// HKDF info-label for `P`'s ML-KEM-768 `d_z` (`L=64`, SHA3-ChaCha intermediary).
    wide ARCHIVAL_P_KEM_INFO = b"shekyl-archival-p-ml-kem-768-v1";

    /// HKDF info-label for `P`'s **identity** Ed25519 hybrid half (`L=32`, RFC 8032 seed).
    /// Dedicated seed — *not* the payment spend scalar (see module doc / §9.3).
    seed ARCHIVAL_P_ACCOUNT_SIGN_INFO = b"shekyl-archival-p-ed25519-account-sign-v1";

    /// HKDF info-label for `P`'s **identity** ML-DSA-65 hybrid half (`L=32`, keygen seed).
    seed ARCHIVAL_P_ML_DSA_INFO = b"shekyl-archival-p-ml-dsa-65-v1";

    /// HKDF info-label for the GF-1 `bond_spend` Ed25519 hybrid half (`L=32`, RFC 8032 seed).
    seed ARCHIVAL_P_BOND_SPEND_ED_INFO = b"shekyl-archival-p-bond-spend-ed25519-v1";

    /// HKDF info-label for the GF-1 `bond_spend` ML-DSA-65 hybrid half (`L=32`, keygen seed).
    seed ARCHIVAL_P_BOND_SPEND_ML_DSA_INFO = b"shekyl-archival-p-bond-spend-ml-dsa-65-v1";

    /// HKDF info-label for `P`'s **serving-side v3 onion (HS) identity** Ed25519 half
    /// (`L=32`, RFC 8032 seed) — GF-9 (`ARCHIVAL_FIREWALL_GATE6.md` §10.7 / §10.13).
    ///
    /// The `.onion` is `p_slot`-bound and seed-derived, so it rotates with the persona
    /// and never bridges a rotation. Like every sibling label it is **network-scoped**
    /// (`salt = salt_for(net)`): the same wallet serves at *different* `.onion`s on
    /// mainnet vs testnet/stagenet, so a persona's serving identity never links across
    /// networks. That is a deliberate, frozen choice — not incidental — and the KAT's
    /// `hs_id_network_separation` vector pins it un-regenerate-around-ably. **Hyphen-
    /// normalized** from §10.7's proposed `shekyl.archival.p.hs_id.v1` (dots) per the
    /// §10.13 carry — the dotted form is outside §9.3's hyphen-convention
    /// non-prefix-free safety family. [`super::derive_p_onion_keypair`] expands this seed
    /// and keeps the keypair. The seed leaves this crate only inside the
    /// serving block's sealed and handoff forms, which this crate alone writes
    /// and reads (`STAKING_SERVICE.md` STS-Q18).
    seed ARCHIVAL_P_HS_ID_INFO = b"shekyl-archival-p-hs-id-ed25519-v1";

    /// HKDF info-label for the Ed25519 half of `P`'s **receipt** key (`L=32`,
    /// RFC 8032 seed) — `ARCHIVAL_SERVE_CREDIT_SPEC.md` §6.3.
    ///
    /// The receipt key is Ed25519 + FN-DSA-1024 (hybrid scheme 3) and signs
    /// serve-credit receipts and nothing else. It is a second key beside the
    /// identity key so that persona identity stays on a finalized standard while
    /// the pre-standard scheme touches only signatures whose value expires within
    /// an epoch. Its seeds therefore share no label with the identity key's: a
    /// break of scheme 3, or a change to how it generates keys, moves no identity
    /// byte. Per-slot and network-scoped like every sibling label.
    seed ARCHIVAL_P_RECEIPT_ED_INFO = b"shekyl-archival-p-receipt-ed25519-v1";

    /// HKDF info-label for the FN-DSA-1024 half of `P`'s **receipt** key (`L=32`,
    /// the seed [`crate::fn_dsa_hybrid::HybridEd25519FnDsa::keypair_from_seeds`] expands for key
    /// generation).
    seed ARCHIVAL_P_RECEIPT_FN_DSA_INFO = b"shekyl-archival-p-receipt-fn-dsa-1024-v1";

    /// HKDF info-label for a slot's **exit** Ed25519 spend scalar (`L=64`,
    /// wide-reduce): `STAKING_SERVICE.md` STS-Q12.
    wide ARCHIVAL_P_EXIT_SPEND_INFO = b"shekyl-archival-p-exit-ed25519-spend-v1";

    /// HKDF info-label for a slot's **exit** Ed25519 view scalar (`L=64`, wide-reduce).
    wide ARCHIVAL_P_EXIT_VIEW_INFO = b"shekyl-archival-p-exit-ed25519-view-v1";

    /// HKDF info-label for a slot's **exit** ML-KEM-768 `d_z` (`L=64`).
    wide ARCHIVAL_P_EXIT_KEM_INFO = b"shekyl-archival-p-exit-ml-kem-768-v1";

    /// HKDF info-label for the Ed25519 half of a slot's **control** key (`L=32`,
    /// RFC 8032 seed): `STAKING_SERVICE.md` STS-Q16.
    seed ARCHIVAL_P_CONTROL_ED_INFO = b"shekyl-archival-p-control-ed25519-v1";

    /// HKDF info-label for the ML-DSA-65 half of a slot's **control** key (`L=32`,
    /// keygen seed).
    seed ARCHIVAL_P_CONTROL_ML_DSA_INFO = b"shekyl-archival-p-control-ml-dsa-65-v1";

    /// HKDF info-label for the seed of a slot's **release transaction**
    /// (`L=32`, a transaction seed that [`crate::TxKey::from_release_seed`]
    /// splits as every transaction's is): `STAKING_SERVICE.md` STS-F19.
    seed ARCHIVAL_P_RELEASE_TX_SEED_INFO = b"shekyl-archival-p-release-tx-seed-v1";

    /// HKDF info-label for the ML-DSA-65 claim key of a slot's **persona
    /// destination** (`L=32`, FIPS 204's `ξ`): `PQ_OUTPUT_KEY_CUSTODY.md`
    /// §12.4. The anchor over this key and its SLH-DSA sibling goes into the
    /// record of an output paid to the persona.
    seed ARCHIVAL_P_CLAIM_ML_DSA_INFO = b"shekyl-archival-p-claim-ml-dsa-65-v1";

    /// HKDF info-label for the SLH-DSA-SHA2-192s claim key of a slot's
    /// **persona destination** (`L=72`, `SK.seed ‖ SK.prf ‖ PK.seed`).
    slh ARCHIVAL_P_CLAIM_SLH_DSA_INFO = b"shekyl-archival-p-claim-slh-dsa-v1";

    /// HKDF info-label for the ML-DSA-65 claim key of a slot's **exit keys**
    /// (`L=32`, FIPS 204's `ξ`): `PQ_OUTPUT_KEY_CUSTODY.md` §12.4. The anchor
    /// over this key and its SLH-DSA sibling goes into the record of an
    /// output paid to the exit keys.
    seed ARCHIVAL_P_EXIT_CLAIM_ML_DSA_INFO = b"shekyl-archival-p-exit-claim-ml-dsa-65-v1";

    /// HKDF info-label for the SLH-DSA-SHA2-192s claim key of a slot's **exit
    /// keys** (`L=72`, `SK.seed ‖ SK.prf ‖ PK.seed`).
    slh ARCHIVAL_P_EXIT_CLAIM_SLH_DSA_INFO = b"shekyl-archival-p-exit-claim-slh-dsa-v1";
}

/// Labels the persona path must not reuse: the principal spend, view and KEM
/// infos, and the output-derivation roots. Each entry is that label's own
/// const, not a second spelling.
pub(crate) const PRINCIPAL_LABELS: &[&[u8]] = &[
    SPEND_INFO,
    VIEW_INFO,
    KEM_INFO,
    HKDF_SALT_OUTPUT_DERIVE,
    LABEL_OUTPUT_PQC,
];

pub(crate) const fn family_is_prefix_free() -> bool {
    let mut i = 0;
    while i < ARCHIVAL_P_LABELS.len() {
        let mut j = 0;
        while j < ARCHIVAL_P_LABELS.len() {
            if i != j && starts_with(ARCHIVAL_P_LABELS[j].info(), ARCHIVAL_P_LABELS[i].info()) {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    true
}

pub(crate) const fn family_avoids_principal_labels() -> bool {
    let mut i = 0;
    while i < ARCHIVAL_P_LABELS.len() {
        let label = ARCHIVAL_P_LABELS[i].info();
        let mut j = 0;
        while j < PRINCIPAL_LABELS.len() {
            let principal = PRINCIPAL_LABELS[j];
            if starts_with(label, principal) || starts_with(principal, label) {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    true
}

const _: () = assert!(!ARCHIVAL_P_LABELS.is_empty());
const _: () = assert!(family_is_prefix_free());
const _: () = assert!(family_avoids_principal_labels());

// --- info string and expansion ------------------------------------------------
// Here, beside the rows: a label is expanded under `salt_for` and nowhere
// else (the domain binding gate checks that a name-bound HKDF label sits
// in a file that calls it).

/// Single-byte separator between the info label and the little-endian `p_slot`.
/// Frozen into the wire from genesis (`ARCHIVAL_FIREWALL_GATE6.md` §9.3).
pub const ARCHIVAL_P_INFO_SEPARATOR: u8 = 0x00;

/// Build the frozen HKDF `info` string: `LABEL ‖ 0x00 ‖ p_slot.to_le_bytes()`.
pub(super) fn p_info(label: &[u8], p_slot: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(label.len() + 1 + 4);
    out.extend_from_slice(label);
    out.push(ARCHIVAL_P_INFO_SEPARATOR);
    out.extend_from_slice(&p_slot.to_le_bytes());
    out
}

/// HKDF-Expand `master_seed` to `N` bytes under `(net)` salt and an arbitrary
/// info label. Production goes through [`p_expand`], which takes a family
/// row. This body exists so the label-sensitivity test can feed one perturbed
/// byte that is not, and must not become, a row of [`ARCHIVAL_P_LABELS`].
pub(super) fn expand_info<const N: usize>(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    info_label: &[u8],
    p_slot: u32,
) -> Zeroizing<[u8; N]> {
    let salt = salt_for(net);
    let info = p_info(info_label, p_slot);
    let hk = Hkdf::<Sha512>::new(Some(&salt), master_seed);
    let mut out = Zeroizing::new([0u8; N]);
    hk.expand(&info, out.as_mut())
        .expect("output length is within HKDF-SHA-512's maximum");
    out
}

/// HKDF-Expand `master_seed` to `N` bytes under `(net)` salt and a row of
/// [`ARCHIVAL_P_LABELS`]. The output is written into the `Zeroizing` it is
/// returned in. A bare array filled and then wrapped would be `Copy`, so the
/// wrap would leave the first copy on the stack.
pub(super) fn p_expand<const N: usize>(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    label: ArchivalPLabel<N>,
    p_slot: u32,
) -> Zeroizing<[u8; N]> {
    expand_info(master_seed, net, label.info(), p_slot)
}

/// HKDF-Expand `master_seed` to an ML-KEM `d_z` under `(net)` salt and a
/// row: the same bytes as [`p_expand`], held as the [`SaltForKey`] ML-KEM
/// keygen takes.
pub(super) fn p_expand_key(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    label: ArchivalPLabel<WIDE_LABEL_BYTES>,
    p_slot: u32,
) -> SaltForKey<WIDE_LABEL_BYTES> {
    SaltForKey::derive(master_seed, net, &p_info(label.info(), p_slot))
}
