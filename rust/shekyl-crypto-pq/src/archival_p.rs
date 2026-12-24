// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `ARCHIVAL_P_DERIVE_V2`: frozen derivation of an archival staking persona `P`.
//!
//! This module is the **single source of truth** for how a Shekyl archival
//! staking persona (`P`) derives its keys from a wallet's `master_seed_64`.
//! It is the cryptographic foundation of the archival-bond construction flow
//! (`docs/design/ARCHIVAL_BOND_CONSTRUCTION.md`) and the firewall gate-6 design
//! (`docs/design/ARCHIVAL_FIREWALL_GATE6.md` §§9.3–9.6). The derivation is
//! frozen and pinned in CI by the `ARCHIVAL_P_DERIVE_V2` KAT suite
//! (`docs/test_vectors/ARCHIVAL_P_DERIVE_V2/`).
//!
//! # Why this is genesis-frozen
//!
//! A bond is recoverable only if every wallet — on every architecture — rederives
//! `P`'s keys byte-identically from the same `(master_seed_64, network, format,
//! p_slot)`. A single differing bit on `aarch64` means an ARM-phone user cannot
//! recover their own bond. This is the **third** cross-arch-deterministic primitive
//! (after `reward_arithmetic` and the standoff draw), and the highest-stakes one:
//! the `aarch64` qemu lane runs the KAT precisely to catch a platform divergence
//! before it freezes.
//!
//! # Pipeline overview
//!
//! ```text
//!  master_seed_64  ──HKDF-SHA-512(salt_for(net), info = LABEL ‖ 0x00 ‖ p_slot_le32)──┐
//!                                                                                        │
//!   ┌─── Payment keys (scalar consumers) ───────────────────────────────────────────────┤
//!   │  spend_wide (L=64) ── wide_reduce ── Ed25519 spend scalar ─→ spend_pk/spend_sk      │
//!   │  view_wide  (L=64) ── wide_reduce ── Ed25519 view  scalar ─→ view_pk/view_sk        │
//!   │                                                          └─ montgomery → x25519_pk  │
//!   │  kem_d_z    (L=64) ── SHA3-ChaCha ── ML-KEM-768 KG ─→ ml_kem_ek/ml_kem_dk           │
//!   │                                                                                     │
//!   ├─── Public identity (seed consumers) ────────────────────────────────────────────────┤
//!   │  account_sign_seed (L=32) ─ SigningKey::from_bytes ─┐                                  │
//!   │  ml_dsa_seed       (L=32) ─ keygen_from_seed ───────┴─→ hybrid_sign_pk/sk (= bond_id) │
//!   │                                                                                       │
//!   ├─── Debit authority (GF-1, seed consumers) ──────────────────────────────────────────┤
//!   │  bond_spend_ed_seed     (L=32) ─ SigningKey::from_bytes ─┐                             │
//!   │  bond_spend_ml_dsa_seed (L=32) ─ keygen_from_seed ───────┴─→ bond_spend_pk/sk         │
//!   │                                                                                       │
//!   └─── Serving identity (GF-9, seed consumer) ───────────────────────────────────────────┘
//!      hs_id_seed             (L=32) ─ OnionKeypair (RFC 8032 expansion) ─→ onion keypair → v3 .onion (serve)
//! ```
//!
//! # Scalar-vs-seed (the byte that gates this primitive)
//!
//! The `HybridEd25519MlDsa` scheme ([`crate::signature`]) is **seed-keyed**:
//! `SigningKey::from_bytes` treats its 32-byte input as an RFC 8032 seed and
//! derives the signing scalar as `clamp(SHA512(seed))`. A `wide_reduce_to_scalar`
//! output is a *scalar*, not a seed — feeding scalar bytes in as a seed re-hashes
//! them into a different key. Therefore:
//!
//! - The **payment-key** halves (`spend_wide`, `view_wide`) stay `L=64`
//!   wide-reduce-to-scalar, because they feed genuine scalar consumers
//!   (`spend·B`, `montgomery(view)`).
//! - Every **hybrid** half (`account_sign_seed`, `bond_spend_ed_seed`, plus the
//!   two ML-DSA seeds) is `L=32` and consumed as a seed, matching every other
//!   hybrid in the codebase ([`crate::derivation`], multisig).
//!
//! The identity hybrid uses its **own** `account_sign_seed` rather than reusing
//! the payment spend scalar. This is privacy-positive, not merely hygienic:
//! `hybrid_sign_pk` rides the wire as the public `P_pubkey`
//! (`ARCHIVAL_FIREWALL_GATE6.md` §9.6); reusing the payment spend pubkey would
//! leak the payment spend key to every bond-table observer and couple the
//! public identity to where `P` is paid. Identity, payment keys, and debit
//! authority are three independently-derived bundles under distinct labels — the
//! GF-1-carve separation principle (`ARCHIVAL_FIREWALL_GATE6.md` §9.3/§9.4).
//!
//! # Info-string construction (frozen)
//!
//! `info = LABEL ‖ 0x00 ‖ p_slot.to_le_bytes()`. The single-byte `0x00` separator
//! is locked into the wire from genesis so that adding a future label can never
//! produce a `(LABEL, p_slot)` collision against an existing label whose bytes are
//! a prefix of another (`ARCHIVAL_FIREWALL_GATE6.md` §9.3 info-string note).
//!
//! # Persona-slot lifecycle — the ruling on which `p_slot` values are bound (SA-R-6)
//!
//! Derivation here is deterministic and total over `(master_seed_64, network,
//! format, p_slot)`: any `p_slot` produces a valid persona. The **discipline on
//! which slots are ever bound** — never re-binding a used or lower slot — is a
//! **wallet-level** enforcement, not a consensus rule. This is the ratified
//! ruling **SA-R-6** (`docs/design/SIGNATURE_ALIGNMENT.md` §2).
//!
//! *Why wallet-level and not consensus.* Re-binding a retired `p_slot`
//! re-derives a persona the operator already rotated past and **clusters that
//! operator's own personas onto their own principal** — it links activities the
//! sequential rotation (`p_slot' = p_slot + 1`, `ARCHIVAL_FIREWALL_GATE6.md`
//! §9.2) exists to keep unlinkable. The harm is **self-inflicted**: no third
//! party is defrauded or deanonymized, so consensus rejection would impose a
//! permanent retirement-history state obligation on every verifier to prevent a
//! harm only the operator can suffer. The wallet is the correct enforcement tier.
//!
//! *What the wallet enforces.* It tracks a **monotone high-water mark** on
//! `p_slot` and never offers a used or lower slot for a new binding
//! (`current = max(persisted p_slot, highest_bonded_slot_seen + 1)`). The mark
//! is **scan-derivable, not merely cached**: a sealed blob has confidentiality
//! and integrity, but not anti-rollback, so a stored counter alone can reset
//! and re-offer a slot with on-chain activity. The wallet heals the mark at
//! open from three durable sources — its sealed bonded-slot hint, its retired-
//! persona records (burned into the mark *before* those slots are GC'd out of
//! the hint), and chain-observed bond posts.
//!
//! *The mark is raised WITH the record, never over it.* Chain evidence that
//! moves the mark forward is evidence of a bond the wallet must still be able
//! to spend, so the same pass **adopts** that slot back into the live bonded
//! record. Under Model D the seed is gone once the wallet is open, so a persona
//! outside the derive-forward set is unreachable for the wallet's life: a mark
//! raised past a chain-proven bond without adopting it would trade the
//! operator's collateral for the unlinkability guard, when the evidence in hand
//! buys both. The single exception is a **durably retired** persona — already
//! rotated past on purpose, so it burns the mark and is never re-adopted.
//!
//! The restore-from-seed reconstruction is the principal scan's **bond
//! watch**: at open, while the seed is transiently in scope, the wallet
//! derives the public persona canonical ids for a probe window of slots
//! (cached once — ids are a pure function of the seed and never
//! invalidate), and the ordinary refresh/rescan then matches on-chain
//! `Input::BondPost` observations against them. A sighting adopts the slot
//! back into the bonded record and raises the mark — unconditional for
//! every wallet (a never-staked wallet's watch simply never fires), so any
//! full rescan reconstructs a lost staking history from slot 0 without a
//! staking-specific recovery flow (engine-side: `StakingBlock`'s
//! `persona_id_cache` / `bond_sightings`, `engine::bond_watch`,
//! `merge::adopt_bond_sightings`).

use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::SigningKey;
use fips204::traits::SerDes as _;
use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::account::{
    ml_kem_keypair_from_d_z, salt_for, wide_reduce_to_scalar, Network, MASTER_SEED_BYTES,
};
use crate::derivation::keygen_from_seed;
use crate::fn_dsa_hybrid::{FnDsaHybridPublicKey, FnDsaHybridSecretKey, HybridEd25519FnDsa};
use crate::kem::ML_KEM_768_EK_LEN;
use crate::keys::{MlKem768DecapKey, SpendPublicKey, SpendSecret, ViewPublicKey, ViewSecret};
use crate::montgomery;
use crate::signature::{HybridPublicKey, HybridSecretKey, ML_DSA_65_SECRET_KEY_LENGTH};
use crate::CryptoError;
use shekyl_onion_key::OnionKeypair;

// --- frozen info labels ------------------------------------------------------
//
// Every label is versioned `-v1` and bumps only on a documented hard-fork /
// identity redesign. The forbidden principal-path labels (`shekyl-ed25519-spend`,
// `shekyl-ed25519-view`, `shekyl-ml-kem-768`, the `shekyl-output-derive-v1` /
// `shekyl-pqc-output` tree) must never appear on the `P` path
// (`ARCHIVAL_FIREWALL_GATE6.md` §9.3).

/// HKDF info-label for `P`'s Ed25519 **payment** spend scalar (`L=64`, wide-reduce).
pub const ARCHIVAL_P_SPEND_INFO: &[u8] = b"shekyl-archival-p-ed25519-spend-v1";

/// HKDF info-label for `P`'s Ed25519 **payment** view scalar (`L=64`, wide-reduce).
pub const ARCHIVAL_P_VIEW_INFO: &[u8] = b"shekyl-archival-p-ed25519-view-v1";

/// HKDF info-label for `P`'s ML-KEM-768 `d_z` (`L=64`, SHA3-ChaCha intermediary).
pub const ARCHIVAL_P_KEM_INFO: &[u8] = b"shekyl-archival-p-ml-kem-768-v1";

/// HKDF info-label for `P`'s **identity** Ed25519 hybrid half (`L=32`, RFC 8032 seed).
/// Dedicated seed — *not* the payment spend scalar (see module doc / §9.3).
pub const ARCHIVAL_P_ACCOUNT_SIGN_INFO: &[u8] = b"shekyl-archival-p-ed25519-account-sign-v1";

/// HKDF info-label for `P`'s **identity** ML-DSA-65 hybrid half (`L=32`, keygen seed).
pub const ARCHIVAL_P_ML_DSA_INFO: &[u8] = b"shekyl-archival-p-ml-dsa-65-v1";

/// HKDF info-label for the GF-1 `bond_spend` Ed25519 hybrid half (`L=32`, RFC 8032 seed).
pub const ARCHIVAL_P_BOND_SPEND_ED_INFO: &[u8] = b"shekyl-archival-p-bond-spend-ed25519-v1";

/// HKDF info-label for the GF-1 `bond_spend` ML-DSA-65 hybrid half (`L=32`, keygen seed).
pub const ARCHIVAL_P_BOND_SPEND_ML_DSA_INFO: &[u8] = b"shekyl-archival-p-bond-spend-ml-dsa-65-v1";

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
/// non-prefix-free safety family. Consumer: the serving path expands this seed to
/// tor's `ED25519-V3` expanded-private key and hands it to tor via `ADD_ONION`
/// (`shekyl-tor-control-client`'s `control::onion`); `crypto-pq` owns only the seed. That
/// production path is **forthcoming** (2d-2 SP-T3); today only the disposable
/// SP-T3 spike exercises it.
pub const ARCHIVAL_P_HS_ID_INFO: &[u8] = b"shekyl-archival-p-hs-id-ed25519-v1";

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
pub const ARCHIVAL_P_RECEIPT_ED_INFO: &[u8] = b"shekyl-archival-p-receipt-ed25519-v1";

/// HKDF info-label for the FN-DSA-1024 half of `P`'s **receipt** key (`L=32`,
/// the seed [`HybridEd25519FnDsa::keypair_from_seeds`] expands for key
/// generation).
pub const ARCHIVAL_P_RECEIPT_FN_DSA_INFO: &[u8] = b"shekyl-archival-p-receipt-fn-dsa-1024-v1";

// --- the slot's exit, control and release-key labels (`STAKING_SERVICE.md`) ---
//
// A slot derives three more things from the seed, none of them part of the
// persona's bundle ([`ArchivalPKeys`]): the persona's holder is the staking
// service, and these are what the service must not hold or must not make.
// Same salt, same `LABEL ‖ 0x00 ‖ p_slot` info and same `-v1` convention as
// the persona's labels above; `labels_are_prefix_free` holds the whole
// family apart.

/// HKDF info-label for a slot's **exit** Ed25519 spend scalar (`L=64`,
/// wide-reduce): `STAKING_SERVICE.md` STS-Q12.
pub const ARCHIVAL_P_EXIT_SPEND_INFO: &[u8] = b"shekyl-archival-p-exit-ed25519-spend-v1";

/// HKDF info-label for a slot's **exit** Ed25519 view scalar (`L=64`, wide-reduce).
pub const ARCHIVAL_P_EXIT_VIEW_INFO: &[u8] = b"shekyl-archival-p-exit-ed25519-view-v1";

/// HKDF info-label for a slot's **exit** ML-KEM-768 `d_z` (`L=64`).
pub const ARCHIVAL_P_EXIT_KEM_INFO: &[u8] = b"shekyl-archival-p-exit-ml-kem-768-v1";

/// HKDF info-label for the Ed25519 half of a slot's **control** key (`L=32`,
/// RFC 8032 seed): `STAKING_SERVICE.md` STS-Q16.
pub const ARCHIVAL_P_CONTROL_ED_INFO: &[u8] = b"shekyl-archival-p-control-ed25519-v1";

/// HKDF info-label for the ML-DSA-65 half of a slot's **control** key (`L=32`,
/// keygen seed).
pub const ARCHIVAL_P_CONTROL_ML_DSA_INFO: &[u8] = b"shekyl-archival-p-control-ml-dsa-65-v1";

/// HKDF info-label for the seed of a slot's **release transaction key**
/// (`L=64`, wide-reduced by [`crate::TxKey::from_release_seed`]):
/// `STAKING_SERVICE.md` STS-F19.
pub const ARCHIVAL_P_RELEASE_TX_KEY_INFO: &[u8] = b"shekyl-archival-p-release-tx-key-v1";

/// Single-byte separator between the info label and the little-endian `p_slot`.
/// Frozen into the wire from genesis (`ARCHIVAL_FIREWALL_GATE6.md` §9.3).
pub const ARCHIVAL_P_INFO_SEPARATOR: u8 = 0x00;

// --- info-string + HKDF helpers ---------------------------------------------

/// Build the frozen HKDF `info` string: `LABEL ‖ 0x00 ‖ p_slot.to_le_bytes()`.
fn p_info(label: &[u8], p_slot: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(label.len() + 1 + 4);
    out.extend_from_slice(label);
    out.push(ARCHIVAL_P_INFO_SEPARATOR);
    out.extend_from_slice(&p_slot.to_le_bytes());
    out
}

/// HKDF-Expand `master_seed` to `N` bytes under `(net)` salt and the
/// `(label, p_slot)` info. The output is written into the `Zeroizing` it is
/// returned in. A bare array filled and then wrapped would be `Copy`, so the
/// wrap would leave the first copy on the stack.
fn p_expand<const N: usize>(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    label: &[u8],
    p_slot: u32,
) -> Zeroizing<[u8; N]> {
    let salt = salt_for(net);
    let info = p_info(label, p_slot);
    let hk = Hkdf::<Sha512>::new(Some(&salt), master_seed);
    let mut out = Zeroizing::new([0u8; N]);
    hk.expand(&info, out.as_mut())
        .expect("output length is within HKDF-SHA-512's maximum");
    out
}

/// HKDF-Expand to the 64-byte form scalar consumers wide-reduce.
fn p_expand_64(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    label: &[u8],
    p_slot: u32,
) -> Zeroizing<[u8; 64]> {
    p_expand(master_seed, net, label, p_slot)
}

/// HKDF-Expand to the 32-byte form an RFC 8032 or ML-DSA keygen seed takes.
fn p_expand_32(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    label: &[u8],
    p_slot: u32,
) -> Zeroizing<[u8; 32]> {
    p_expand(master_seed, net, label, p_slot)
}

// --- per-row intermediate derivations (KAT Tier-1 pins) ----------------------

/// `P` payment spend 64-byte intermediate; wide-reduce via [`wide_reduce_to_scalar`].
#[must_use]
pub fn derive_p_spend_wide(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    p_slot: u32,
) -> Zeroizing<[u8; 64]> {
    p_expand_64(master_seed, net, ARCHIVAL_P_SPEND_INFO, p_slot)
}

/// `P` payment view 64-byte intermediate; wide-reduce via [`wide_reduce_to_scalar`].
#[must_use]
pub fn derive_p_view_wide(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    p_slot: u32,
) -> Zeroizing<[u8; 64]> {
    p_expand_64(master_seed, net, ARCHIVAL_P_VIEW_INFO, p_slot)
}

/// `P` ML-KEM `d_z` 64-byte intermediate; feeds [`ml_kem_keypair_from_d_z`].
#[must_use]
pub fn derive_p_kem_d_z(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    p_slot: u32,
) -> Zeroizing<[u8; 64]> {
    p_expand_64(master_seed, net, ARCHIVAL_P_KEM_INFO, p_slot)
}

/// `P` identity Ed25519 RFC 8032 seed (32 B).
#[must_use]
pub fn derive_p_account_sign_seed(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    p_slot: u32,
) -> Zeroizing<[u8; 32]> {
    p_expand_32(master_seed, net, ARCHIVAL_P_ACCOUNT_SIGN_INFO, p_slot)
}

/// `P` identity ML-DSA-65 keygen seed (32 B).
#[must_use]
pub fn derive_p_ml_dsa_seed(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    p_slot: u32,
) -> Zeroizing<[u8; 32]> {
    p_expand_32(master_seed, net, ARCHIVAL_P_ML_DSA_INFO, p_slot)
}

/// GF-1 `bond_spend` Ed25519 RFC 8032 seed (32 B).
#[must_use]
pub fn derive_p_bond_spend_ed_seed(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    p_slot: u32,
) -> Zeroizing<[u8; 32]> {
    p_expand_32(master_seed, net, ARCHIVAL_P_BOND_SPEND_ED_INFO, p_slot)
}

/// GF-1 `bond_spend` ML-DSA-65 keygen seed (32 B).
#[must_use]
pub fn derive_p_bond_spend_ml_dsa_seed(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    p_slot: u32,
) -> Zeroizing<[u8; 32]> {
    p_expand_32(master_seed, net, ARCHIVAL_P_BOND_SPEND_ML_DSA_INFO, p_slot)
}

/// `P` serving-side v3 onion (HS) identity Ed25519 RFC 8032 seed (32 B) — GF-9.
///
/// `p_slot`-bound and seed-derived (`ARCHIVAL_FIREWALL_GATE6.md` §10.7), so the
/// persona's `.onion` rotates with the slot. [`derive_p_onion_keypair`] expands
/// it to tor's `ED25519-V3` expanded secret ([`OnionKeypair`]); the seed is
/// created and consumed inside this crate.
///
/// **Premise REFUTED 2026-08-12 (SH-2) — this IS an [`ArchivalPKeys`] field
/// now.** The prior ruling was "serving-only, deliberately *not* an
/// `ArchivalPKeys` field … rederived from `(master_seed, net, p_slot)` on
/// each serve, exactly like the other secrets". That is a coherent design for a
/// serving path co-resident with the wallet, which is the architecture that
/// existed when it was written. Model D then put the serving host on the far
/// side of a boundary the master seed does not cross — `StakeEngine::on_start`
/// says it outright, "the seed never reaches the actor under Model D" — and the
/// comment did not move with it. Rederive-on-each-serve is not a slower path or
/// a worse one; it is **not a reachable path**, and a persona that cannot
/// re-derive its serving identity cannot publish the `.onion` its bond
/// obligates it to answer on.
///
/// **Wrong in both directions from one stale premise, which is the case worth
/// keeping.** Read literally, the comment also invited an implementer to hand
/// `master_seed_64` to the serving process alongside `bond_spend_ed` /
/// `bond_spend_ml_dsa` — so it pointed at a custody hazard the architecture had
/// already closed while describing a mechanism the architecture had already
/// removed. It read as authoritative and the code it described could not run.
/// A comment that survives the architecture it documents is not a stale note;
/// it is an instruction to rebuild the thing that was deleted.
///
/// The line the bundle drew was one label short of what serving needs, so the
/// fix moves the line rather than crossing it: the onion keypair is derived
/// with every other persona secret, while the master still exists, and travels
/// in the same per-slot bundle. §7.2(iii)'s custody boundary is untouched — it
/// governs StakeEngine→serving-host, and the host receives only the keypair's
/// `OnionIdentity`, never this seed.
///
/// # Callers
///
/// **One production caller: [`derive_p_onion_keypair`]**, which bundle
/// assembly ([`derive_archival_p_keys`]) calls. Outside this crate the seed
/// does not exist: a caller gets the keypair. The known-answer tests reach
/// the seed through `derive_p_hs_id_seed`, compiled only under `test-utils`,
/// so the frozen seed vectors stay pinned.
///
/// The derived Ed25519 **public** key is the v3 onion address's public key;
/// the `ARCHIVAL_P_DERIVE_V2` KAT pins both the seed and that public key, since
/// a cross-arch divergence there would leave an ARM user's persona unreachable
/// at its advertised `.onion`.
#[must_use]
pub(crate) fn hs_id_seed(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    p_slot: u32,
) -> Zeroizing<[u8; 32]> {
    p_expand_32(master_seed, net, ARCHIVAL_P_HS_ID_INFO, p_slot)
}

/// The GF-9 serving seed (`hs_id_seed`), for the known-answer tests that
/// pin it. Compiled only for this crate's tests and under the test-only
/// `test-utils` feature, which no shipped binary enables
/// (`scripts/ci/check_test_only_features.py`). Production takes the
/// persona's keypair, [`derive_p_onion_keypair`].
#[cfg(any(test, feature = "test-utils"))]
#[must_use]
pub fn derive_p_hs_id_seed(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    p_slot: u32,
) -> Zeroizing<[u8; 32]> {
    hs_id_seed(master_seed, net, p_slot)
}

/// A persona's v3 onion keypair — GF-9: the `hs_id_seed` for
/// `(master_seed, net, p_slot)`, expanded. The seed is wiped before this
/// returns and never leaves this crate; the keypair is what the serving path
/// holds and hands Tor.
#[must_use]
pub fn derive_p_onion_keypair(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    p_slot: u32,
) -> OnionKeypair {
    OnionKeypair::from_seed(&hs_id_seed(master_seed, net, p_slot))
}

/// Receipt-key Ed25519 RFC 8032 seed (32 B).
#[must_use]
pub fn derive_p_receipt_ed_seed(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    p_slot: u32,
) -> Zeroizing<[u8; 32]> {
    p_expand_32(master_seed, net, ARCHIVAL_P_RECEIPT_ED_INFO, p_slot)
}

/// Receipt-key FN-DSA-1024 keygen seed (32 B).
#[must_use]
pub fn derive_p_receipt_fn_dsa_seed(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    p_slot: u32,
) -> Zeroizing<[u8; 32]> {
    p_expand_32(master_seed, net, ARCHIVAL_P_RECEIPT_FN_DSA_INFO, p_slot)
}

// --- hybrid keypair assembly -------------------------------------------------

/// Build a seed-keyed hybrid `(public, secret)` pair from a 32-byte Ed25519 RFC
/// 8032 seed and a 32-byte ML-DSA-65 keygen seed. Matches the per-output
/// construction in [`crate::derivation`] exactly so the wire encoding is shared.
fn build_hybrid(
    ed_seed: &[u8; 32],
    ml_dsa_seed: &[u8; 32],
) -> Result<(HybridPublicKey, HybridSecretKey), CryptoError> {
    let ed_signing = SigningKey::from_bytes(ed_seed);
    let ed_verifying = ed_signing.verifying_key();

    let (ml_pk, ml_sk) = keygen_from_seed(ml_dsa_seed)?;

    // `ml_sk.into_bytes()` briefly materializes a stack-resident
    // `[u8; ML_DSA_65_SECRET_KEY_LENGTH]` by value (upstream `fips204` API);
    // wrap it in `Zeroizing` so the temporary is wiped after the move into the
    // `ZeroizeOnDrop` `HybridSecretKey` Vec (same discipline as
    // `account.rs::ml_kem_keypair_from_d_z`'s decap-key temporary).
    let ml_sk_bytes: Zeroizing<[u8; ML_DSA_65_SECRET_KEY_LENGTH]> =
        Zeroizing::new(ml_sk.into_bytes());

    let public = HybridPublicKey {
        ed25519: ed_verifying.to_bytes(),
        ml_dsa: ml_pk.into_bytes().to_vec(),
    };
    let secret = HybridSecretKey {
        ed25519: ed_seed.to_vec(),
        ml_dsa: ml_sk_bytes.to_vec(),
    };

    public.validate()?;
    secret.validate()?;
    Ok((public, secret))
}

// --- payment-key assembly ----------------------------------------------------

/// A spend key, a view key and an ML-KEM-768 key, with the X25519 image of
/// the view key: what an output is paid to and scanned with.
struct PaymentKeys {
    spend_pk: SpendPublicKey,
    spend_sk: SpendSecret,
    view_pk: ViewPublicKey,
    view_sk: ViewSecret,
    ml_kem_ek: [u8; ML_KEM_768_EK_LEN],
    ml_kem_dk: MlKem768DecapKey,
    x25519_pk: [u8; 32],
}

/// Build payment keys from their three 64-byte intermediates. The one body:
/// a persona's payment keys and a slot's exit keys are built here, so the
/// two cannot come to differ in construction, only in label.
fn payment_keys_from(
    spend_wide: &Zeroizing<[u8; 64]>,
    view_wide: &Zeroizing<[u8; 64]>,
    kem_d_z: &Zeroizing<[u8; 64]>,
) -> Result<PaymentKeys, CryptoError> {
    // --- Ed25519 spend (scalar consumer) ---
    let spend_scalar = Zeroizing::new(wide_reduce_to_scalar(spend_wide));
    let spend_sk = SpendSecret::from_bytes(*spend_scalar.as_bytes());
    let spend_pub = ED25519_BASEPOINT_TABLE * &*spend_scalar;
    let spend_pk = SpendPublicKey::from_canonical_bytes(*spend_pub.compress().as_bytes());

    // --- Ed25519 view (scalar consumer) ---
    let view_scalar = Zeroizing::new(wide_reduce_to_scalar(view_wide));
    let view_sk = ViewSecret::from_bytes(*view_scalar.as_bytes());
    let view_pub = ED25519_BASEPOINT_TABLE * &*view_scalar;
    let view_pk = ViewPublicKey::from_canonical_bytes(*view_pub.compress().as_bytes());
    let x25519_pk = montgomery::ed25519_pk_to_x25519_pk(view_pk.as_canonical_bytes())?;

    // --- ML-KEM-768 (SHA3-ChaCha intermediary) ---
    let (ml_kem_ek, ml_kem_dk) = ml_kem_keypair_from_d_z(kem_d_z)?;

    Ok(PaymentKeys {
        spend_pk,
        spend_sk,
        view_pk,
        view_sk,
        ml_kem_ek,
        ml_kem_dk,
        x25519_pk,
    })
}

// --- ArchivalPKeys -----------------------------------------------------------

/// Every key `P` holds, rederived from `(master_seed_64, network, format, p_slot)`.
///
/// Mirrors `ARCHIVAL_FIREWALL_GATE6.md` §9.4. `p_canonical_id` is intentionally
/// **not** a field: it is computed downstream by
/// `shekyl-archival-retention::id::p_canonical_id_from_hybrid_pubkey` over
/// [`Self::hybrid_bond_id`]'s canonical bytes (`crypto-pq` must not depend on
/// `archival-retention`). The `ARCHIVAL_P_DERIVE_V2` KAT pins the id and the
/// `archival-retention` cross-check proves the two cSHAKE paths agree.
///
/// # Wipe-on-drop
///
/// The container is **not** a single `#[derive(ZeroizeOnDrop)]` because
/// [`HybridPublicKey`] and the typed public-key wrappers do not implement
/// `Zeroize` (and carry no secret). Instead every secret-bearing field is
/// individually `ZeroizeOnDrop` — `spend_sk` / `view_sk` ([`SpendSecret`] /
/// [`ViewSecret`]), `ml_kem_dk` ([`MlKem768DecapKey`]), and `hybrid_sign_sk` /
/// `bond_spend_sk` ([`HybridSecretKey`]), `receipt_sign_sk`
/// ([`FnDsaHybridSecretKey`], both halves wiped on the heap) and `onion`
/// ([`OnionKeypair`], a heap buffer wiped on drop) — so each wipes on drop via its own
/// destructor. This is the rule-35 per-field discipline applied to a struct
/// that also holds non-`Zeroize` public material.
///
/// **Not persisted at rest.** Persist only `p_slot` (and the public
/// `p_canonical_id`); rederive every secret on wallet open.
pub struct ArchivalPKeys {
    /// Persona slot index; the only value persisted (besides public id material).
    pub p_slot: u32,

    /// Ed25519 spend public key (one of `P`'s payment keys; `P` has no address).
    pub spend_pk: SpendPublicKey,
    /// Ed25519 spend secret scalar.
    pub spend_sk: SpendSecret,
    /// Ed25519 view public key.
    pub view_pk: ViewPublicKey,
    /// Ed25519 view secret scalar.
    pub view_sk: ViewSecret,

    /// ML-KEM-768 account encapsulation key.
    pub ml_kem_ek: [u8; ML_KEM_768_EK_LEN],
    /// ML-KEM-768 account decapsulation key.
    pub ml_kem_dk: MlKem768DecapKey,

    /// X25519 public key, `montgomery(view_pk)` — same birational map as principal.
    pub x25519_pk: [u8; 32],

    /// Public identity hybrid key (= `hybrid_bond_id`). Rides the wire as `P_pubkey`.
    pub hybrid_sign_pk: HybridPublicKey,
    /// Public identity hybrid secret (Ed25519 RFC 8032 seed + ML-DSA-65 secret).
    pub hybrid_sign_sk: HybridSecretKey,

    /// GF-1 bond-debit authorizer hybrid public key.
    pub bond_spend_pk: HybridPublicKey,
    /// GF-1 bond-debit authorizer hybrid secret.
    pub bond_spend_sk: HybridSecretKey,

    /// The receipt key's public half (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §6.3):
    /// Ed25519 + FN-DSA-1024, for serve-credit receipts and nothing else.
    /// Its type is not the identity key's or the bond-spend key's, so
    /// neither can be handed where this one is wanted.
    pub receipt_sign_pk: FnDsaHybridPublicKey,
    /// The receipt key's secret half. The bond record carries the public
    /// half (`ReceiptSignPk`, the JoinMarket post's receipt-key field, beside
    /// the identity and bond-spend keys; `FN_DSA_HYBRID.md` §8, increment
    /// 3), and the serving route's receipt
    /// signer signs with this one (`ResidentReceiptKey` in
    /// `shekyl-engine-core`, increment 4) — **staged**: no production path
    /// selects that signer until a verifier accepts a scheme-3 receipt, so
    /// nothing on a live route signs with it today.
    pub receipt_sign_sk: FnDsaHybridSecretKey,

    /// GF-9 serving-side v3 onion keypair, from [`derive_p_onion_keypair`].
    ///
    /// Carried here because a serving persona must be able to publish its
    /// `.onion` for the life of its bond, and under Model D the master seed is
    /// gone after derivation. The bundle holds the keypair, not the seed: the
    /// seed ends with the derivation, and what the bundle keeps is what the
    /// serving path hands Tor. Borrowed through [`Self::onion_keypair`].
    onion: OnionKeypair,
}

impl ArchivalPKeys {
    /// The bond-record identity public key. Identical to `hybrid_sign_pk`; the
    /// accessor enforces the §9.4 invariant `hybrid_bond_id == hybrid_sign_pk`
    /// structurally rather than carrying a second copy.
    #[must_use]
    pub fn hybrid_bond_id(&self) -> &HybridPublicKey {
        &self.hybrid_sign_pk
    }

    /// The public keys a JoinMarket bond post carries, as one value:
    /// `P`'s identity key, the GF-1 bond-debit authorizer and the receipt
    /// key, same-persona by construction. This is the **only** producer of
    /// [`BondPostKeys`], so the two same-typed roles can be neither
    /// transposed nor mixed across personas by a caller, and the receipt
    /// key a post commits is this persona's — the pairing the pre-SA-2b `&ArchivalPKeys`
    /// builder parameter made structural, kept without handing the secret
    /// bundle to a public-only constructor (rule 36).
    #[must_use]
    pub fn bond_post_keys(&self) -> BondPostKeys<'_> {
        BondPostKeys {
            identity_pk: self.hybrid_bond_id(),
            bond_spend_pk: &self.bond_spend_pk,
            receipt_pk: &self.receipt_sign_pk,
        }
    }

    /// Where a payment to this persona is built to: its spend, view and
    /// ML-KEM-768 encapsulation keys, public only (rule 36). The **only**
    /// producer of [`PersonaDestination`], so the three keys are one
    /// persona's by construction. A persona has no address: this value is
    /// handed to the transfer path directly and is never encoded or parsed.
    #[must_use]
    pub fn payment_destination(&self) -> PersonaDestination {
        PersonaDestination {
            spend_pk: self.spend_pk,
            view_pk: self.view_pk,
            ml_kem_ek: Box::new(self.ml_kem_ek),
        }
    }

    /// The persona's onion keypair, borrowed. Its public key is the bond
    /// record's serving endpoint. A serving request takes
    /// [`OnionKeypair::duplicate`], a second owner of the same key. The
    /// bytes Tor receives are a separate copy: `*keypair.expanded_secret()`
    /// into one `ED25519-V3` blob (`OnionIdentity::mint_onion_key`).
    #[must_use]
    pub fn onion_keypair(&self) -> &OnionKeypair {
        &self.onion
    }
}

/// A persona's payment destination: the spend, view and ML-KEM-768
/// encapsulation keys an output to it is built from, public only.
///
/// Fields are private and the sole producer is
/// [`ArchivalPKeys::payment_destination`], so holding one witnesses that the
/// three keys are the *same persona's*: a destination assembled from loose
/// keys could pair one persona's spend key with another's KEM key and build
/// an output neither can open. `Debug` names the kind and never prints a key,
/// so a request or reservation that carries one logs no persona key material.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PersonaDestination {
    spend_pk: SpendPublicKey,
    view_pk: ViewPublicKey,
    ml_kem_ek: Box<[u8; ML_KEM_768_EK_LEN]>,
}

impl PersonaDestination {
    /// The persona's Ed25519 spend public key: the output's one-time key is
    /// derived over it.
    #[must_use]
    pub fn spend_pk(&self) -> &SpendPublicKey {
        &self.spend_pk
    }

    /// The persona's Ed25519 view public key: the X25519 half of the
    /// output's KEM encapsulates to its Montgomery image.
    #[must_use]
    pub fn view_pk(&self) -> &ViewPublicKey {
        &self.view_pk
    }

    /// The persona's ML-KEM-768 encapsulation key: the post-quantum half of
    /// the output's KEM.
    #[must_use]
    pub fn ml_kem_ek(&self) -> &[u8; ML_KEM_768_EK_LEN] {
        &self.ml_kem_ek
    }
}

impl std::fmt::Debug for PersonaDestination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PersonaDestination(..)")
    }
}

/// Public-only keys for constructing a JoinMarket bond post.
///
/// Fields are private and the sole producer is
/// [`ArchivalPKeys::bond_post_keys`]: holding one is a structural witness that
/// `identity_pk`, `bond_spend_pk` and `receipt_pk` are the *same persona's*
/// keys in the *right roles* — two free `&HybridPublicKey` parameters would let a
/// transposed or cross-persona call compile and produce a self-consistent vin
/// whose mistake surfaces only at daemon-side authorization (or worse, as a
/// committed record whose GF-1 debit key can never unlock the bond).
#[derive(Clone, Copy, Debug)]
pub struct BondPostKeys<'a> {
    identity_pk: &'a HybridPublicKey,
    bond_spend_pk: &'a HybridPublicKey,
    receipt_pk: &'a FnDsaHybridPublicKey,
}

impl BondPostKeys<'_> {
    /// `P`'s public identity (`hybrid_bond_id` / `hybrid_sign_pk`) — the key
    /// the bond record is named by and credit paths authorize against.
    #[must_use]
    pub fn identity_pk(&self) -> &HybridPublicKey {
        self.identity_pk
    }

    /// The GF-1 bond-debit authorizer, JoinMarket-committed and immutable for
    /// the record's life.
    #[must_use]
    pub fn bond_spend_pk(&self) -> &HybridPublicKey {
        self.bond_spend_pk
    }

    /// The persona's receipt key (Ed25519 + FN-DSA-1024,
    /// [`ArchivalPKeys::receipt_sign_pk`]): what a JoinMarket commits into
    /// the bond record so that receipts the persona signs can be verified
    /// under it. Committed once and immutable for the record's life, as
    /// `bond_spend_pk` is. Its type keeps it from being passed where either
    /// ML-DSA key belongs.
    #[must_use]
    pub fn receipt_pk(&self) -> &FnDsaHybridPublicKey {
        self.receipt_pk
    }
}

/// Derive the full `ArchivalPKeys` bundle for persona slot `p_slot`.
///
/// `master_seed` is the wallet's normalized 64-byte master seed.
/// Byte-for-byte deterministic across architectures — pinned by the
/// `ARCHIVAL_P_DERIVE_V2` KAT on the `aarch64` qemu lane.
pub fn derive_archival_p_keys(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    p_slot: u32,
) -> Result<ArchivalPKeys, CryptoError> {
    // --- Payment keys (scalar consumers; ML-KEM-768) ---
    let PaymentKeys {
        spend_pk,
        spend_sk,
        view_pk,
        view_sk,
        ml_kem_ek,
        ml_kem_dk,
        x25519_pk,
    } = payment_keys_from(
        &derive_p_spend_wide(master_seed, net, p_slot),
        &derive_p_view_wide(master_seed, net, p_slot),
        &derive_p_kem_d_z(master_seed, net, p_slot),
    )?;

    // --- Public identity hybrid (seed consumers) ---
    let account_sign_seed = derive_p_account_sign_seed(master_seed, net, p_slot);
    let ml_dsa_seed = derive_p_ml_dsa_seed(master_seed, net, p_slot);
    let (hybrid_sign_pk, hybrid_sign_sk) = build_hybrid(&account_sign_seed, &ml_dsa_seed)?;

    // --- GF-9 serving-side onion keypair ---
    let onion = derive_p_onion_keypair(master_seed, net, p_slot);

    // --- GF-1 bond-debit authorizer hybrid (seed consumers) ---
    let bond_ed_seed = derive_p_bond_spend_ed_seed(master_seed, net, p_slot);
    let bond_ml_dsa_seed = derive_p_bond_spend_ml_dsa_seed(master_seed, net, p_slot);
    let (bond_spend_pk, bond_spend_sk) = build_hybrid(&bond_ed_seed, &bond_ml_dsa_seed)?;

    // --- Receipt key: Ed25519 + FN-DSA-1024 (seed consumers) ---
    let receipt_ed_seed = derive_p_receipt_ed_seed(master_seed, net, p_slot);
    let receipt_fn_dsa_seed = derive_p_receipt_fn_dsa_seed(master_seed, net, p_slot);
    let (receipt_sign_pk, receipt_sign_sk) =
        HybridEd25519FnDsa::keypair_from_seeds(&receipt_ed_seed, &receipt_fn_dsa_seed)?;

    Ok(ArchivalPKeys {
        p_slot,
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
        receipt_sign_pk,
        receipt_sign_sk,
        onion,
    })
}

/// Derive **only** the persona's public identity key (`hybrid_sign_pk`) for
/// slot `p_slot` — the sole input to the public canonical id
/// (`p_canonical_id_from_hybrid_pubkey` hashes exactly this key's canonical
/// bytes; pinned by `hybrid_bond_id_is_the_identity_key`).
///
/// Byte-identical to `derive_archival_p_keys(..)?.hybrid_bond_id()` — the
/// **same** KDF labels (`derive_p_account_sign_seed` / `derive_p_ml_dsa_seed`)
/// feed the same private `build_hybrid`, so no new domain separator exists and the
/// two paths cannot diverge (pinned by
/// `identity_pk_matches_the_full_bundle`). What it skips is the rest of the
/// bundle: the ML-KEM-768 keygen, the receive spend/view scalar mults +
/// X25519 conversion, the onion keypair, and the GF-1 bond-spend hybrid keygen —
/// the cost that made the probe-window id derivation heavy at the rule-176
/// device floor. The secret half of the identity hybrid is still derived
/// (keygen is seed→keypair) but is dropped here — `HybridSecretKey` is
/// `ZeroizeOnDrop`, so nothing secret outlives the call.
pub fn derive_archival_p_identity_pk(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    p_slot: u32,
) -> Result<HybridPublicKey, CryptoError> {
    let account_sign_seed = derive_p_account_sign_seed(master_seed, net, p_slot);
    let ml_dsa_seed = derive_p_ml_dsa_seed(master_seed, net, p_slot);
    let (hybrid_sign_pk, _hybrid_sign_sk) = build_hybrid(&account_sign_seed, &ml_dsa_seed)?;
    Ok(hybrid_sign_pk)
}

// --- a slot's exit keys ------------------------------------------------------

/// Derive a slot's intermediate under `label`, for the known-answer tests
/// that pin the exit, control and release-key intermediates. Compiled only
/// for this crate's tests and under the test-only `test-utils` feature, which
/// no shipped binary enables: production takes the keys, never their seeds.
#[cfg(any(test, feature = "test-utils"))]
#[must_use]
pub fn derive_slot_intermediate_for_tests<const N: usize>(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    label: &[u8],
    p_slot: u32,
) -> Zeroizing<[u8; N]> {
    p_expand(master_seed, net, label, p_slot)
}

/// A slot's **exit keys**: where its release returns the bond, and where the
/// staking service sends coins that never became one (`STAKING_SERVICE.md`
/// STS-Q4, STS-Q12). The wallet's, and only the wallet's: the service holds
/// the public half, [`ExitDestination`], and by its type can hold no more.
///
/// A spend key, a view key and an ML-KEM-768 key, built exactly as a
/// persona's payment keys are ([`ArchivalPKeys`]), under three labels of
/// their own. Rederived from the seed for the slot; never persisted.
///
/// Every secret field wipes on drop through its own type, as in
/// [`ArchivalPKeys`]. The type is not `Clone` and has no `Debug`.
pub struct ExitKeys {
    /// The slot these keys belong to.
    pub p_slot: u32,
    /// Ed25519 spend public key.
    pub spend_pk: SpendPublicKey,
    /// Ed25519 spend secret scalar.
    pub spend_sk: SpendSecret,
    /// Ed25519 view public key.
    pub view_pk: ViewPublicKey,
    /// Ed25519 view secret scalar.
    pub view_sk: ViewSecret,
    /// ML-KEM-768 encapsulation key.
    pub ml_kem_ek: [u8; ML_KEM_768_EK_LEN],
    /// ML-KEM-768 decapsulation key.
    pub ml_kem_dk: MlKem768DecapKey,
    /// X25519 public key, `montgomery(view_pk)`.
    pub x25519_pk: [u8; 32],
}

impl ExitKeys {
    /// The public half: what the staking service is handed, and what an
    /// output to these keys is built to. The only producer of
    /// [`ExitDestination`], so its three keys are one slot's by construction.
    #[must_use]
    pub fn destination(&self) -> ExitDestination {
        ExitDestination {
            spend_pk: self.spend_pk,
            x25519_pk: self.x25519_pk,
            ml_kem_ek: Box::new(self.ml_kem_ek),
        }
    }
}

/// The public half of a slot's [`ExitKeys`]: its spend key, its X25519 key
/// and its ML-KEM-768 encapsulation key. A holder can pay the exit keys and
/// can spend nothing from them.
///
/// Fields are private and the sole producer is [`ExitKeys::destination`].
/// `Debug` names the kind and prints no key.
#[derive(Clone, PartialEq, Eq)]
pub struct ExitDestination {
    spend_pk: SpendPublicKey,
    x25519_pk: [u8; 32],
    ml_kem_ek: Box<[u8; ML_KEM_768_EK_LEN]>,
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
}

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
/// As [`derive_archival_p_keys`]'s payment keys.
pub fn derive_exit_keys(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    p_slot: u32,
) -> Result<ExitKeys, CryptoError> {
    let PaymentKeys {
        spend_pk,
        spend_sk,
        view_pk,
        view_sk,
        ml_kem_ek,
        ml_kem_dk,
        x25519_pk,
    } = payment_keys_from(
        &p_expand_64(master_seed, net, ARCHIVAL_P_EXIT_SPEND_INFO, p_slot),
        &p_expand_64(master_seed, net, ARCHIVAL_P_EXIT_VIEW_INFO, p_slot),
        &p_expand_64(master_seed, net, ARCHIVAL_P_EXIT_KEM_INFO, p_slot),
    )?;
    Ok(ExitKeys {
        p_slot,
        spend_pk,
        spend_sk,
        view_pk,
        view_sk,
        ml_kem_ek,
        ml_kem_dk,
        x25519_pk,
    })
}

// --- a slot's control key ----------------------------------------------------

/// The public half of a slot's **control key** (`STAKING_SERVICE.md`
/// STS-Q16): what the staking service is handed, to check that a message
/// which stops a persona or ends its plan came from the seed's holder.
///
/// A hybrid Ed25519 + ML-DSA-65 key, the scheme of the persona's identity
/// key. Its type is its own, so it cannot be passed where the identity key
/// or the bond-spend key is taken, nor either of them here.
#[derive(Clone, Debug)]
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
/// As the hybrid key generation ([`derive_archival_p_keys`]).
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

// --- a slot's release transaction key ----------------------------------------

/// The seed of a slot's **release transaction key** (`STAKING_SERVICE.md`
/// STS-F19): 64 bytes under their own label. The release's two output keys
/// follow from its transaction key, and the bond post registers them, so the
/// key has to be one any restore can rebuild.
///
/// [`crate::TxKey::from_release_seed`] is the one place it becomes a key.
/// Wiped on drop, never cloned, never printed; no accessor returns its bytes.
pub struct ReleaseTxKeySeed(Zeroizing<[u8; 64]>);

impl ReleaseTxKeySeed {
    /// The transaction key's scalar: the 64 bytes reduced mod ℓ, so the
    /// scalar is uniform and canonical. For
    /// [`crate::TxKey::from_release_seed`] alone.
    pub(crate) fn tx_key_scalar(&self) -> Zeroizing<Scalar> {
        Zeroizing::new(wide_reduce_to_scalar(&self.0))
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
    ReleaseTxKeySeed(p_expand_64(
        master_seed,
        net,
        ARCHIVAL_P_RELEASE_TX_KEY_INFO,
        p_slot,
    ))
}

#[cfg(test)]
#[path = "archival_p_tests.rs"]
mod tests;
