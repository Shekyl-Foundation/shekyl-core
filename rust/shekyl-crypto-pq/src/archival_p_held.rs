// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Where a persona's secrets live: the wallet's heap, or slots of the
//! staking service's locked arena (`SECRET_STORAGE.md`; Rick, 2027-01-02,
//! the persona PR).
//!
//! A persona's seed sets, its blocks and its two halves' keys are generic
//! over [`PersonaHeld`], which names where the bytes live. [`PersonaHeldMint`]
//! is how this crate fills that storage. Each key is generated once, by one
//! function that writes into the storage its caller hands it (the hybrid and
//! payment-key cores in `archival_p`, the FN-DSA and onion keygens, and the
//! `salt_for` mint); the two storages differ only in what they hand it.
//! The builders of the two halves are written once, over `S`.
//!
//! [`Heap`] is the wallet's: its derivation and the handoff it makes. The
//! wallet keeps today's storage until slice 7 moves staking out of it.
//! [`InArena`] is the staking service's: a block it opens or is handed,
//! and the keys it builds from that block, are drawn from the caller's
//! reservation, and there is no other way to build them.

use shekyl_heap_secret::HeapSecret;
use shekyl_locked_pages::{Locked, Reservation};
use shekyl_onion_key::{OnionKeypair, OnionKeypairInArena, ONION_PUBLIC_KEY_BYTES};

use super::{build_hybrid, build_hybrid_in, payment_keys_into, PaymentKeys, PaymentPublic};
use crate::account::{KeyBytes, Lent, Network, SaltForKey};
use crate::fn_dsa_hybrid::{
    FnDsaHybridPublicKey, FnDsaHybridSecretKey, FnDsaHybridSecretKeyInArena, HybridEd25519FnDsa,
};
use crate::keys::{MlKem768DecapKey, SpendSecret, ViewSecret};
use crate::signature::{HybridPublicKey, HybridSecretKey, HybridSecretKeyInArena};
use crate::tx_seed_hedge::{TxSeedHedgeKey, TxSeedHedgeKeyInArena};
use crate::CryptoError;

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::Heap {}
    impl Sealed for super::InArena {}
}

/// Where a persona's secrets live. Sealed: [`Heap`] and [`InArena`] are
/// the only two.
///
/// The associated types are the storage. Filling them is
/// [`PersonaHeldMint`], which this crate alone can call: a public trait
/// method would let another crate load a 64-byte [`SaltForKey`] from
/// bytes it chose.
pub trait PersonaHeld: sealed::Sealed + Sized {
    /// What a build draws its storage from: nothing on the heap, the
    /// caller's reservation in the arena.
    type Draw;
    /// `N` secret bytes.
    type Secret<const N: usize>: KeyBytes<N>;
    /// The onion keypair.
    type Onion;
    /// The receipt key's secret half.
    type Receipt;
    /// A hybrid Ed25519 + ML-DSA-65 secret key.
    type Hybrid;
    /// The payment spend secret.
    type Spend;
    /// The payment view secret.
    type View;
    /// The ML-KEM-768 decapsulation key.
    type Kem;

    /// The onion keypair's public key.
    fn onion_public(onion: &Self::Onion) -> [u8; ONION_PUBLIC_KEY_BYTES];
}

/// How this crate fills a [`PersonaHeld`] storage. Crate-private.
///
/// Each method is one storage's side of a key generation the crate writes
/// once; none generates a key itself. [`Self::custody_d_z`] is the one
/// place a 64-byte [`SaltForKey`] is read from bytes.
pub(crate) trait PersonaHeldMint: PersonaHeld {
    /// `bytes`, copied into storage drawn from `draw`: a seed read from a
    /// block.
    fn secret<const N: usize>(draw: &mut Self::Draw, bytes: &[u8; N]) -> Self::Secret<N>;

    /// A custody block's ML-KEM `d_z`, loaded into storage drawn from
    /// `draw`.
    fn custody_d_z(draw: &mut Self::Draw, bytes: &[u8; 64]) -> SaltForKey<64, Self::Secret<64>>;

    /// A persona's hedge key from its wide spend seed.
    fn hedge(
        draw: &mut Self::Draw,
        spend_wide: &[u8; 64],
        net: Network,
    ) -> TxSeedHedgeKey<Self::Secret<32>>;

    /// The onion keypair from its seed.
    fn onion(draw: &mut Self::Draw, seed: &[u8; 32]) -> Self::Onion;

    /// The receipt key from its two seeds.
    ///
    /// # Errors
    ///
    /// Key generation's own.
    fn receipt(
        draw: &mut Self::Draw,
        ed_seed: &[u8; 32],
        fn_dsa_seed: &[u8; 32],
    ) -> Result<(FnDsaHybridPublicKey, Self::Receipt), CryptoError>;

    /// A hybrid key from its two seeds.
    ///
    /// # Errors
    ///
    /// Key generation's own.
    fn hybrid(
        draw: &mut Self::Draw,
        ed_seed: &[u8; 32],
        ml_dsa_seed: &[u8; 32],
    ) -> Result<(HybridPublicKey, Self::Hybrid), CryptoError>;

    /// The payment keys from their three intermediates.
    ///
    /// # Errors
    ///
    /// Key generation's own.
    #[allow(private_interfaces)]
    fn payment(
        draw: &mut Self::Draw,
        spend_wide: &[u8; 64],
        view_wide: &[u8; 64],
        kem_d_z: SaltForKey<64, Lent<'_, 64>>,
    ) -> Result<PaymentKeys<Self>, CryptoError>;
}

/// The wallet's heap (the default): its derivation, and the blocks it
/// hands off.
#[derive(Debug)]
pub enum Heap {}

/// The staking service's locked arena: every secret is a slot drawn from
/// the caller's reservation.
#[derive(Debug)]
pub enum InArena {}

impl PersonaHeld for Heap {
    type Draw = ();
    type Secret<const N: usize> = HeapSecret<N>;
    type Onion = OnionKeypair;
    type Receipt = FnDsaHybridSecretKey;
    type Hybrid = HybridSecretKey;
    type Spend = SpendSecret;
    type View = ViewSecret;
    type Kem = MlKem768DecapKey;

    fn onion_public(onion: &OnionKeypair) -> [u8; ONION_PUBLIC_KEY_BYTES] {
        onion.public_key()
    }
}

impl PersonaHeldMint for Heap {
    fn secret<const N: usize>((): &mut (), bytes: &[u8; N]) -> HeapSecret<N> {
        HeapSecret::copied_from(bytes)
    }

    fn custody_d_z((): &mut (), bytes: &[u8; 64]) -> SaltForKey<64> {
        SaltForKey::from_custody_block(bytes)
    }

    fn hedge((): &mut (), spend_wide: &[u8; 64], net: Network) -> TxSeedHedgeKey {
        TxSeedHedgeKey::of_persona_spend_seed(spend_wide, net)
    }

    fn onion((): &mut (), seed: &[u8; 32]) -> OnionKeypair {
        OnionKeypair::from_seed(seed)
    }

    fn receipt(
        (): &mut (),
        ed_seed: &[u8; 32],
        fn_dsa_seed: &[u8; 32],
    ) -> Result<(FnDsaHybridPublicKey, FnDsaHybridSecretKey), CryptoError> {
        HybridEd25519FnDsa::keypair_from_seeds(ed_seed, fn_dsa_seed)
    }

    fn hybrid(
        (): &mut (),
        ed_seed: &[u8; 32],
        ml_dsa_seed: &[u8; 32],
    ) -> Result<(HybridPublicKey, HybridSecretKey), CryptoError> {
        build_hybrid(ed_seed, ml_dsa_seed)
    }

    #[allow(private_interfaces)]
    fn payment(
        (): &mut (),
        spend_wide: &[u8; 64],
        view_wide: &[u8; 64],
        kem_d_z: SaltForKey<64, Lent<'_, 64>>,
    ) -> Result<PaymentKeys<Self>, CryptoError> {
        let mut spend_sk = SpendSecret::zero();
        let mut view_sk = ViewSecret::zero();
        let mut ml_kem_dk = MlKem768DecapKey::zero();
        let public = payment_keys_into(
            spend_wide,
            view_wide,
            kem_d_z,
            &mut spend_sk,
            &mut view_sk,
            &mut ml_kem_dk,
        )?;
        Ok(payment_keys(&public, spend_sk, view_sk, ml_kem_dk))
    }
}

impl PersonaHeld for InArena {
    type Draw = Reservation;
    type Secret<const N: usize> = shekyl_locked_pages::HeapSecret<N>;
    type Onion = OnionKeypairInArena;
    type Receipt = FnDsaHybridSecretKeyInArena;
    type Hybrid = HybridSecretKeyInArena;
    type Spend = Locked<SpendSecret>;
    type View = Locked<ViewSecret>;
    type Kem = Locked<MlKem768DecapKey>;

    fn onion_public(onion: &OnionKeypairInArena) -> [u8; ONION_PUBLIC_KEY_BYTES] {
        onion.public_key()
    }
}

impl PersonaHeldMint for InArena {
    fn secret<const N: usize>(
        draw: &mut Reservation,
        bytes: &[u8; N],
    ) -> shekyl_locked_pages::HeapSecret<N> {
        shekyl_locked_pages::HeapSecret::copied_from_in(draw, bytes)
    }

    fn custody_d_z(
        draw: &mut Reservation,
        bytes: &[u8; 64],
    ) -> SaltForKey<64, shekyl_locked_pages::HeapSecret<64>> {
        SaltForKey::from_custody_block_in(draw, bytes)
    }

    fn hedge(draw: &mut Reservation, spend_wide: &[u8; 64], net: Network) -> TxSeedHedgeKeyInArena {
        TxSeedHedgeKeyInArena::of_persona_spend_seed_in(draw, spend_wide, net)
    }

    fn onion(draw: &mut Reservation, seed: &[u8; 32]) -> OnionKeypairInArena {
        OnionKeypairInArena::from_seed_in(draw, seed)
    }

    fn receipt(
        draw: &mut Reservation,
        ed_seed: &[u8; 32],
        fn_dsa_seed: &[u8; 32],
    ) -> Result<(FnDsaHybridPublicKey, FnDsaHybridSecretKeyInArena), CryptoError> {
        HybridEd25519FnDsa::keypair_from_seeds_in(draw, ed_seed, fn_dsa_seed)
    }

    fn hybrid(
        draw: &mut Reservation,
        ed_seed: &[u8; 32],
        ml_dsa_seed: &[u8; 32],
    ) -> Result<(HybridPublicKey, HybridSecretKeyInArena), CryptoError> {
        build_hybrid_in(draw, ed_seed, ml_dsa_seed)
    }

    #[allow(private_interfaces)]
    fn payment(
        draw: &mut Reservation,
        spend_wide: &[u8; 64],
        view_wide: &[u8; 64],
        kem_d_z: SaltForKey<64, Lent<'_, 64>>,
    ) -> Result<PaymentKeys<Self>, CryptoError> {
        let mut spend_sk = Locked::new_in(draw, SpendSecret::zero());
        let mut view_sk = Locked::new_in(draw, ViewSecret::zero());
        let mut ml_kem_dk = Locked::new_in(draw, MlKem768DecapKey::zero());
        let public = payment_keys_into(
            spend_wide,
            view_wide,
            kem_d_z,
            &mut spend_sk,
            &mut view_sk,
            &mut ml_kem_dk,
        )?;
        Ok(payment_keys(&public, spend_sk, view_sk, ml_kem_dk))
    }
}

fn payment_keys<S: PersonaHeld>(
    public: &PaymentPublic,
    spend_sk: S::Spend,
    view_sk: S::View,
    ml_kem_dk: S::Kem,
) -> PaymentKeys<S> {
    let &PaymentPublic {
        spend_pk,
        view_pk,
        ml_kem_ek,
        x25519_pk,
    } = public;
    PaymentKeys {
        spend_pk,
        spend_sk,
        view_pk,
        view_sk,
        ml_kem_ek,
        ml_kem_dk,
        x25519_pk,
    }
}
