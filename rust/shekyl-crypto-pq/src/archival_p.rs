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
//! (`docs/test_vectors/ARCHIVAL_P_DERIVE_V2/`). A slot's exit keys, control
//! key and release transaction key use the same label family and are not
//! part of the persona bundle ([`ExitKeys`], [`ControlPublicKey`],
//! [`ReleaseTxKeySeed`]).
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
//! # Persona-slot lifecycle — a slot is bound once (SA-R-6, amended 2026-12-24)
//!
//! Derivation here is deterministic and total over `(master_seed_64, network,
//! format, p_slot)`: any `p_slot` is a valid persona. A slot is bound once:
//!
//! *Consensus.* A persona id joins once, for the life of the chain (Rick,
//! 2026-12-24, `docs/V3_WALLET_DECISION_LOG.md`): CEN-J11 makes the id the hash
//! of the slot's one identity key, CEN-J14 refuses an id that has a record, and
//! no post deletes a record. The registered exit outputs rest on it: exit keys
//! and the release's transaction key are per slot (`REGISTERED_EXIT_OUTPUTS.md`).
//!
//! *The wallet.* It never offers a used or lower slot (SA-R-6,
//! `docs/design/SIGNATURE_ALIGNMENT.md` §2): a reused slot **clusters the
//! operator's own personas onto their own principal**. The next persona is the
//! next slot (`ARCHIVAL_FIREWALL_GATE6.md` §9.2), so an honest wallet never
//! reaches the refusal.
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
//! left behind on purpose, so it burns the mark and is never re-adopted.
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
use ed25519_dalek::SigningKey;
use fips204::traits::SerDes as _;
use zeroize::Zeroizing;

use crate::account::{
    ml_kem_keypair_into, wide_reduce_to_scalar, Lent, Network, SaltForKey, MASTER_SEED_BYTES,
};
use crate::claim_key::ClaimAnchor;
use crate::derivation::keygen_from_seed;
use crate::fn_dsa_hybrid::FnDsaHybridPublicKey;
use crate::kem::ML_KEM_768_EK_LEN;
use crate::keys::{MlKem768DecapKey, SpendPublicKey, SpendSecret, ViewPublicKey, ViewSecret};
use crate::montgomery;
use crate::signature::{
    HybridPublicKey, HybridSecretKey, HybridSecretKeyInArena, ML_DSA_65_SECRET_KEY_LENGTH,
};
use crate::CryptoError;
use ed25519_dalek::SECRET_KEY_LENGTH as ED25519_SECRET_KEY_LENGTH;
use shekyl_onion_key::OnionKeypair;

// The slot-label family is `label`: one macro, every row, the prefix check.
#[path = "archival_p_label.rs"]
mod label;
// CLIPPY: the macro is the only definition of the family. A named re-export
// list would be a second copy a new row can miss.
#[allow(clippy::wildcard_imports)]
pub use label::*;

// The info string and the expansion are `label`'s: a row is expanded where
// it is declared, under `salt_for`.
#[cfg(test)]
use label::{expand_info, p_info};
use label::{p_expand, p_expand_key};

/// HKDF-Expand to the wide form scalar consumers wide-reduce.
fn p_expand_64(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    label: ArchivalPLabel<WIDE_LABEL_BYTES>,
    p_slot: u32,
) -> Zeroizing<[u8; WIDE_LABEL_BYTES]> {
    p_expand(master_seed, net, label, p_slot)
}

/// HKDF-Expand to the seed form an RFC 8032 or ML-DSA keygen seed takes.
fn p_expand_32(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    label: ArchivalPLabel<SEED_LABEL_BYTES>,
    p_slot: u32,
) -> Zeroizing<[u8; SEED_LABEL_BYTES]> {
    p_expand(master_seed, net, label, p_slot)
}

/// HKDF-Expand to the SLH-DSA-SHA2-192s seed form,
/// `SK.seed ‖ SK.prf ‖ PK.seed`.
fn p_expand_72(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    label: ArchivalPLabel<SLH_LABEL_BYTES>,
    p_slot: u32,
) -> Zeroizing<[u8; SLH_LABEL_BYTES]> {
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

/// `P` ML-KEM `d_z` 64-byte intermediate; feeds
/// [`crate::account::ml_kem_keypair_from_d_z`].
#[must_use]
pub fn derive_p_kem_d_z(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    p_slot: u32,
) -> SaltForKey<64> {
    p_expand_key(master_seed, net, ARCHIVAL_P_KEM_INFO, p_slot)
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
/// **One production caller: [`derive_p_onion_keypair`].** The persona's
/// serving seed set (`archival_p_halves.rs`) expands the same label for the
/// staking service's serving half, which keeps the seed in its sealed block
/// (`STAKING_SERVICE.md` STS-Q18). Outside this crate the seed exists only in
/// that block's two forms, the sealed one and the handoff one, which this
/// crate alone writes and reads: a caller gets the keypair. The known-answer tests reach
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
/// returns; the keypair is what the serving path holds and hands Tor. The
/// staking service's serving half keeps the seed itself, sealed
/// (`STAKING_SERVICE.md` STS-Q18), and rebuilds this keypair from it.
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
/// The secret is on the heap: the wallet's form. [`build_hybrid_in`] is the
/// same derivation into arena slots; both write through [`build_hybrid_into`].
fn build_hybrid(
    ed_seed: &[u8; 32],
    ml_dsa_seed: &[u8; 32],
) -> Result<(HybridPublicKey, HybridSecretKey), CryptoError> {
    let mut secret = HybridSecretKey {
        ed25519: vec![0u8; ED25519_SECRET_KEY_LENGTH],
        ml_dsa: vec![0u8; ML_DSA_65_SECRET_KEY_LENGTH],
    };
    let public = build_hybrid_into(
        ed_seed,
        ml_dsa_seed,
        secret
            .ed25519
            .as_mut_slice()
            .try_into()
            .expect("allocated at the Ed25519 width"),
        secret
            .ml_dsa
            .as_mut_slice()
            .try_into()
            .expect("allocated at the ML-DSA-65 width"),
    )?;
    secret.validate()?;
    Ok((public, secret))
}

/// [`build_hybrid`] into two slots drawn from `reservation`
/// ([`HybridSecretKeyInArena::NEED`]): the staking service's form.
pub(crate) fn build_hybrid_in(
    reservation: &mut shekyl_locked_pages::Reservation,
    ed_seed: &[u8; 32],
    ml_dsa_seed: &[u8; 32],
) -> Result<(HybridPublicKey, HybridSecretKeyInArena), CryptoError> {
    let mut secret = HybridSecretKeyInArena::zeroed_in(reservation);
    let (ed_out, ml_out) = secret.halves_mut();
    let public = build_hybrid_into(ed_seed, ml_dsa_seed, ed_out, ml_out)?;
    Ok((public, secret))
}

/// The one hybrid key generation: each secret half is written into the
/// storage the caller hands it, and the public key is returned.
///
/// `ml_sk.into_bytes()` returns the ML-DSA-65 secret by value (the upstream
/// `fips204` API has no encode-into); that stack copy is step 2b's to cover
/// (`SECRET_STORAGE.md`). It is moved into `ml_dsa_out` and its temporary is
/// wiped here.
fn build_hybrid_into(
    ed_seed: &[u8; 32],
    ml_dsa_seed: &[u8; 32],
    ed25519_out: &mut [u8; ED25519_SECRET_KEY_LENGTH],
    ml_dsa_out: &mut [u8; ML_DSA_65_SECRET_KEY_LENGTH],
) -> Result<HybridPublicKey, CryptoError> {
    let ed_signing = SigningKey::from_bytes(ed_seed);
    let ed_verifying = ed_signing.verifying_key();

    let (ml_pk, ml_sk) = keygen_from_seed(ml_dsa_seed)?;
    let ml_sk_bytes: Zeroizing<[u8; ML_DSA_65_SECRET_KEY_LENGTH]> =
        Zeroizing::new(ml_sk.into_bytes());
    ml_dsa_out.copy_from_slice(&*ml_sk_bytes);
    ed25519_out.copy_from_slice(ed_seed);

    let public = HybridPublicKey {
        ed25519: ed_verifying.to_bytes(),
        ml_dsa: ml_pk.into_bytes().to_vec(),
    };
    public.validate()?;
    Ok(public)
}

// --- payment-key assembly ----------------------------------------------------

/// A spend key, a view key and an ML-KEM-768 key, with the X25519 image of
/// the view key: what an output is paid to and scanned with. `S` is where
/// the three secrets live ([`PersonaHeld`]): the heap for the wallet's
/// derivation, slots of the locked arena for the staking service's.
struct PaymentKeys<S: PersonaHeld = Heap> {
    spend_pk: SpendPublicKey,
    spend_sk: S::Spend,
    view_pk: ViewPublicKey,
    view_sk: S::View,
    ml_kem_ek: [u8; ML_KEM_768_EK_LEN],
    ml_kem_dk: S::Kem,
    x25519_pk: [u8; 32],
}

/// The public keys [`payment_keys_into`] returns beside the secrets it
/// writes.
struct PaymentPublic {
    spend_pk: SpendPublicKey,
    view_pk: ViewPublicKey,
    ml_kem_ek: [u8; ML_KEM_768_EK_LEN],
    x25519_pk: [u8; 32],
}

/// Build payment keys from their three 64-byte intermediates, on the heap.
/// A persona's payment keys and a slot's exit keys are built through
/// [`payment_keys_into`], so the two cannot come to differ in construction,
/// only in label.
fn payment_keys_from(
    spend_wide: &[u8; 64],
    view_wide: &[u8; 64],
    kem_d_z: SaltForKey<64, Lent<'_, 64>>,
) -> Result<PaymentKeys, CryptoError> {
    Heap::payment(&mut (), spend_wide, view_wide, kem_d_z)
}

/// The one payment-key generation: each secret is written into the storage
/// the caller hands it, and the public keys are returned.
///
/// Returned by value, and step 2b's to cover (`SECRET_STORAGE.md`): the
/// reduced spend and view scalars ([`wide_reduce_to_scalar`] returns a
/// `Scalar`), and the ML-KEM decapsulation key's encoding
/// ([`crate::account::ml_kem_keypair_into`]).
fn payment_keys_into(
    spend_wide: &[u8; 64],
    view_wide: &[u8; 64],
    kem_d_z: SaltForKey<64, Lent<'_, 64>>,
    spend_sk: &mut SpendSecret,
    view_sk: &mut ViewSecret,
    ml_kem_dk: &mut MlKem768DecapKey,
) -> Result<PaymentPublic, CryptoError> {
    // --- Ed25519 spend (scalar consumer) ---
    let spend_scalar = Zeroizing::new(wide_reduce_to_scalar(spend_wide));
    spend_sk
        .bytes_mut()
        .copy_from_slice(spend_scalar.as_bytes());
    let spend_pub = ED25519_BASEPOINT_TABLE * &*spend_scalar;
    let spend_pk = SpendPublicKey::from_canonical_bytes(*spend_pub.compress().as_bytes());

    // --- Ed25519 view (scalar consumer) ---
    let view_scalar = Zeroizing::new(wide_reduce_to_scalar(view_wide));
    view_sk.bytes_mut().copy_from_slice(view_scalar.as_bytes());
    let view_pub = ED25519_BASEPOINT_TABLE * &*view_scalar;
    let view_pk = ViewPublicKey::from_canonical_bytes(*view_pub.compress().as_bytes());
    let x25519_pk = montgomery::ed25519_pk_to_x25519_pk(view_pk.as_canonical_bytes())?;

    // --- ML-KEM-768 (SHA3-ChaCha intermediary) ---
    let ml_kem_ek = ml_kem_keypair_into(kem_d_z, ml_kem_dk)?;

    Ok(PaymentPublic {
        spend_pk,
        view_pk,
        ml_kem_ek,
        x25519_pk,
    })
}

// --- ArchivalPKeys -----------------------------------------------------------

/// Every key `P` holds, rederived from `(master_seed_64, network, format, p_slot)`,
/// as the two halves the staking service runs under two accounts
/// (`STAKING_SERVICE.md` STS-Q17, STS-Q18): [`Self::custody`] and
/// [`Self::serving`].
///
/// Mirrors `ARCHIVAL_FIREWALL_GATE6.md` §9.4. `p_canonical_id` is intentionally
/// **not** a field: it is computed downstream by
/// `shekyl-archival-retention::id::p_canonical_id_from_hybrid_pubkey` over
/// [`Self::hybrid_bond_id`]'s canonical bytes (`crypto-pq` must not depend on
/// `archival-retention`). The `ARCHIVAL_P_DERIVE_V2` KAT pins the id and the
/// `archival-retention` cross-check proves the two cSHAKE paths agree.
///
/// The bond-post, payment-destination and identity accessors are the custody
/// half's and the onion keypair the serving half's; each stays here as a
/// one-line call, so each value still has one producer.
///
/// # Wipe-on-drop
///
/// Every secret-bearing field of either half is individually `ZeroizeOnDrop`
/// — `spend_sk` / `view_sk` ([`SpendSecret`] / [`ViewSecret`]), `ml_kem_dk`
/// ([`MlKem768DecapKey`]), `hybrid_sign_sk` / `bond_spend_sk`
/// ([`HybridSecretKey`]), the release seed (a heap buffer), `receipt_sign_sk`
/// ([`crate::fn_dsa_hybrid::FnDsaHybridSecretKey`], both halves wiped on the heap) and the onion
/// keypair ([`OnionKeypair`], a heap buffer wiped on drop) — so each wipes on
/// drop via its own destructor. This is the rule-35 per-field discipline
/// applied to structs that also hold non-`Zeroize` public material.
///
/// **Not persisted at rest by the wallet.** The wallet persists only `p_slot`
/// (and the public `p_canonical_id`) and rederives every secret on open. The
/// staking service keeps each half's seeds sealed ([`derive_persona_handoff`]).
pub struct ArchivalPKeys {
    /// The persona's slot.
    pub p_slot: u32,
    /// The custody half: the payment keys, the identity key, `bond_spend`
    /// and the release transaction's key.
    pub custody: PersonaCustodyKeys,
    /// The serving half: the onion keypair and the receipt key.
    pub serving: PersonaServingKeys,
}

impl ArchivalPKeys {
    /// The network the keys were derived under ([`PersonaCustodyKeys::net`]).
    #[must_use]
    pub fn net(&self) -> Network {
        self.custody.net()
    }

    /// The bond-record identity public key ([`PersonaCustodyKeys::hybrid_bond_id`]).
    #[must_use]
    pub fn hybrid_bond_id(&self) -> &HybridPublicKey {
        self.custody.hybrid_bond_id()
    }

    /// The public keys a JoinMarket bond post carries
    /// ([`PersonaCustodyKeys::bond_post_keys`]).
    #[must_use]
    pub fn bond_post_keys(&self) -> BondPostKeys<'_> {
        self.custody.bond_post_keys()
    }

    /// Where a payment to this persona is built to
    /// ([`PersonaCustodyKeys::payment_destination`]).
    #[must_use]
    pub fn payment_destination(&self) -> PersonaDestination {
        self.custody.payment_destination()
    }

    /// The persona's onion keypair, borrowed
    /// ([`PersonaServingKeys::onion_keypair`]).
    #[must_use]
    pub fn onion_keypair(&self) -> &OnionKeypair {
        self.serving.onion_keypair()
    }
}

/// A persona's payment destination: the spend, view and ML-KEM-768
/// encapsulation keys an output to it is built from, public only, and the
/// persona destination's claim anchor, which the record of an output paid
/// here binds (`PQ_OUTPUT_KEY_CUSTODY.md` §12.4).
///
/// Fields are private and the sole producer is
/// [`PersonaCustodyKeys::payment_destination`], so holding one witnesses that the
/// three keys are the *same persona's*: a destination assembled from loose
/// keys could pair one persona's spend key with another's KEM key and build
/// an output neither can open. `Debug` names the kind and never prints a key,
/// so a request or reservation that carries one logs no persona key material.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PersonaDestination {
    spend_pk: SpendPublicKey,
    view_pk: ViewPublicKey,
    /// The view key's Montgomery image, copied from the same custody
    /// half that holds `view_pk`. A payment uses this and does not map again.
    view_x25519: [u8; 32],
    ml_kem_ek: Box<[u8; ML_KEM_768_EK_LEN]>,
    anchor: ClaimAnchor,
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

    /// The persona destination's claim anchor: the record of an output paid
    /// here binds it.
    #[must_use]
    pub fn anchor(&self) -> &ClaimAnchor {
        &self.anchor
    }

    /// This destination as the recipient an output is built to. The spend
    /// point, the Montgomery image, the encapsulation key and the anchor
    /// are this one value.
    #[must_use]
    pub fn recipient(&self) -> crate::recipient::SoloRecipient<'_> {
        crate::recipient::SoloRecipient::mapped(
            self.spend_pk.as_canonical_bytes(),
            &self.view_x25519,
            self.ml_kem_ek.as_slice(),
            self.anchor,
        )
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
/// [`PersonaCustodyKeys::bond_post_keys`]: holding one is a structural witness that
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
    net: Network,
}

impl BondPostKeys<'_> {
    /// The network the keys were derived under: a persona's id is framed
    /// under its name (`shekyl/archival-p-id-v2`).
    #[must_use]
    pub fn net(&self) -> Network {
        self.net
    }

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
    /// [`PersonaServingKeys::receipt_sign_pk`]): what a JoinMarket commits into
    /// the bond record so that receipts the persona signs can be verified
    /// under it. Committed once and immutable for the record's life, as
    /// `bond_spend_pk` is. Its type keeps it from being passed where either
    /// ML-DSA key belongs.
    #[must_use]
    pub fn receipt_pk(&self) -> &FnDsaHybridPublicKey {
        self.receipt_pk
    }
}

/// Derive the full `ArchivalPKeys` bundle for the network and slot of
/// `exit`, that slot's exit keys, which the caller derived from the same
/// `master_seed` ([`derive_exit_keys`]), with `anchors`, that slot's two
/// claim anchors ([`derive_slot_claim_anchors`]; the wallet reads them from
/// its per-slot cache and derives them on a miss). The custody half carries
/// the exit destination, its anchor inside, and the persona anchor its
/// payment destination binds; a bundle is not built without them.
///
/// `master_seed` is the wallet's normalized 64-byte master seed.
/// Byte-for-byte deterministic across architectures — pinned by the
/// `ARCHIVAL_P_DERIVE_V2` KAT on the `aarch64` qemu lane.
pub fn derive_archival_p_keys(
    master_seed: &[u8; MASTER_SEED_BYTES],
    exit: &ExitKeys,
    anchors: &SlotClaimAnchors,
) -> Result<ArchivalPKeys, CryptoError> {
    let (custody, serving) = halves::derive_persona_halves(master_seed, exit, anchors)?;
    Ok(ArchivalPKeys {
        p_slot: exit.p_slot(),
        custody,
        serving,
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

/// Derive a slot's intermediate under a row of [`ARCHIVAL_P_LABELS`], for the
/// known-answer tests that pin the exit, control and release-key
/// intermediates. Compiled only for this crate's tests and under the
/// test-only `test-utils` feature, which no shipped binary enables:
/// production takes the keys, never their seeds. The label is a family row,
/// so a test cannot expand bytes that are not one.
#[cfg(any(test, feature = "test-utils"))]
#[must_use]
pub fn derive_slot_intermediate_for_tests<const N: usize>(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    label: ArchivalPLabel<N>,
    p_slot: u32,
) -> Zeroizing<[u8; N]> {
    p_expand(master_seed, net, label, p_slot)
}

#[path = "archival_p_held.rs"]
mod held;

pub(crate) use held::PersonaHeldMint;
pub use held::{Heap, InArena, PersonaHeld};

#[path = "archival_p_slot.rs"]
mod slot;

#[path = "archival_p_halves.rs"]
mod halves;

pub use halves::{
    derive_persona_handoff, PersonaCustodyBlock, PersonaCustodyKeys, PersonaCustodyPublic,
    PersonaCustodySeeds, PersonaHalfError, PersonaKey, PersonaServingBlock, PersonaServingKeys,
    PersonaServingPublic, PersonaServingSeeds, PERSONA_CUSTODY_SEED_BYTES,
    PERSONA_CUSTODY_SEED_LABELS, PERSONA_SERVING_SEED_BYTES, PERSONA_SERVING_SEED_LABELS,
};
pub use halves::{
    PersonaBlockError, PersonaBlockKind, PersonaBodyStoreKey, PersonaHandoff, PersonaWrappingKey,
    PERSONA_BODY_STORE_BLOCK_VERSION, PERSONA_CUSTODY_BLOCK_VERSION, PERSONA_KEYSTORE_AEAD_INFO,
    PERSONA_KEYSTORE_MAGIC, PERSONA_SERVING_BLOCK_VERSION, PERSONA_WRAPPING_KEY_BYTES,
};

pub use slot::{
    derive_control_key, derive_exit_claim_public_keys, derive_exit_keys,
    derive_persona_claim_public_keys, derive_release_tx_key_seed, derive_slot_claim_anchors,
    ControlPublicKey, ControlSecretKey, ExitDestination, ExitKeys, ReleaseTxKeySeed,
    SlotClaimAnchors,
};

#[cfg(test)]
#[path = "archival_p_tests.rs"]
mod tests;
