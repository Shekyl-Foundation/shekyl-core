// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A key derived under [`salt_for`](crate::account::salt_for): where its
//! bytes live, and the one expansion that writes them.
//!
//! [`SaltForKey`] is generic over [`KeyBytes`]. The heap is the default.
//! A slot of the locked arena is the staking service's storage. [`Lent`]
//! is the borrow both of those hand to a function that applies the key's
//! domain. Re-exported from [`crate::account`], which is the path the
//! domain-binding gate and the other crates name.

use hkdf::Hkdf;
use sha2::Sha512;
use shekyl_heap_secret::HeapSecret;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::account::{salt_for, Network};

/// A key derived under [`salt_for`]: `N` bytes of HKDF-SHA-512 over a seed,
/// salted with the network's name. A domain the registry binds
/// `input:SaltForKey` (`NETWORK_IDENTITY.md` §2.4) is applied by a function
/// that takes this type, so its input is bound to one network by
/// construction (`rust/shekyl-crypto-pq/tests/domain_binding.rs`).
///
/// Only the `salt_for` derivations make one: [`derive_kem_d_z`](crate::account::derive_kem_d_z),
/// a persona's and a slot's exit `d_z` ([`crate::archival_p`]),
/// [`crate::derivation::derive_group_transport_secret`], the
/// transaction-key store's seal and lookup keys
/// ([`crate::tx_key_store::TxKeyStoreKeys::derive`]), and the two
/// transaction-seed hedge keys, a wallet's from its master seed
/// ([`crate::tx_seed_hedge::TxSeedHedgeKey::derive`]) and a persona's from
/// its custody block's wide spend seed, made where the custody keys are
/// built ([`crate::archival_p`]). Two loaders read
/// back a key one of them made: [`SaltForKey::from_stored`], the multisig
/// member file's 32-byte transport secret, and a loader private to this
/// crate for the persona custody block's 64-byte ML-KEM `d_z`. A 64-byte key
/// is never made from bytes outside this crate.
///
/// `B` is where the bytes live ([`KeyBytes`]):
///
/// - the heap ([`HeapSecret`], the default): a move moves a pointer, and the
///   bytes are wiped where they were written. [`Clone`] makes a second heap
///   copy, wiped on its own drop; the dealer hands one transport secret to
///   every member;
/// - a slot of the locked arena ([`shekyl_locked_pages::HeapSecret`]), which
///   the staking service's keys are drawn from (`SECRET_STORAGE.md`). Only
///   the mint and the custody loader make one, each drawing from the
///   caller's reservation;
/// - [`Lent`]: the key borrowed from either, which is what the functions
///   that apply a key's domain take ([`SaltForKey::lend`]). It is made only
///   by lending a key, so a lent key, too, comes only from a `salt_for`
///   derivation or one of the two loaders.
///
/// No `Debug` bytes and no `PartialEq`.
pub struct SaltForKey<const N: usize, B: KeyBytes<N> = HeapSecret<N>>(B);

/// Where a [`SaltForKey`]'s bytes live. Sealed: the heap, a slot of the
/// locked arena and [`Lent`] are the only three.
pub trait KeyBytes<const N: usize>: key_bytes::Sealed {
    /// The bytes, borrowed.
    fn bytes(&self) -> &[u8; N];
}

mod key_bytes {
    pub trait Sealed {}
    impl<const N: usize> Sealed for shekyl_heap_secret::HeapSecret<N> {}
    impl<const N: usize> Sealed for shekyl_locked_pages::HeapSecret<N> {}
    impl<const N: usize> Sealed for super::Lent<'_, N> {}
}

impl<const N: usize> KeyBytes<N> for HeapSecret<N> {
    fn bytes(&self) -> &[u8; N] {
        self.as_array()
    }
}

impl<const N: usize> KeyBytes<N> for shekyl_locked_pages::HeapSecret<N> {
    fn bytes(&self) -> &[u8; N] {
        self.as_array()
    }
}

/// A [`SaltForKey`]'s bytes, borrowed from the heap or from an arena slot.
/// Made only by [`SaltForKey::lend`]; it holds no bytes of its own, so it
/// copies freely and nothing is wiped when it goes.
#[derive(Clone, Copy)]
pub struct Lent<'a, const N: usize>(&'a [u8; N]);

impl<const N: usize> KeyBytes<N> for Lent<'_, N> {
    fn bytes(&self) -> &[u8; N] {
        self.0
    }
}

/// HKDF-SHA-512 of `ikm` under `salt_for(net)` and `info`, written into
/// `out`: the one expansion both mints call.
fn expand_under_salt_for(out: &mut [u8], ikm: &[u8], net: Network, info: &[u8]) {
    let salt = salt_for(net);
    Hkdf::<Sha512>::new(Some(&salt), ikm)
        .expand(info, out)
        .expect("a key is within HKDF-SHA-512's maximum output");
}

impl<const N: usize> SaltForKey<N> {
    /// HKDF-SHA-512 of `ikm` under `salt_for(net)` and `info`, `N` bytes,
    /// on the heap. The mint; [`SaltForKey::derive_in`] is the same
    /// expansion into an arena slot.
    pub(crate) fn derive(ikm: &[u8], net: Network, info: &[u8]) -> Self {
        let mut out = HeapSecret::<N>::zeroed();
        expand_under_salt_for(out.as_array_mut(), ikm, net, info);
        Self(out)
    }

    /// Wipe the key in place. Drop wipes it again.
    pub(crate) fn wipe(&mut self) {
        Zeroize::zeroize(&mut self.0);
    }
}

impl<const N: usize> SaltForKey<N, shekyl_locked_pages::HeapSecret<N>> {
    /// [`SaltForKey::derive`] into a slot drawn from `reservation`.
    pub(crate) fn derive_in(
        reservation: &mut shekyl_locked_pages::Reservation,
        ikm: &[u8],
        net: Network,
        info: &[u8],
    ) -> Self {
        let mut out = shekyl_locked_pages::HeapSecret::<N>::zeroed_in(reservation);
        expand_under_salt_for(out.as_array_mut(), ikm, net, info);
        Self(out)
    }

    /// Wipe the key in place. Drop wipes it again.
    pub(crate) fn wipe(&mut self) {
        Zeroize::zeroize(&mut self.0);
    }
}

impl<const N: usize, B: KeyBytes<N>> SaltForKey<N, B> {
    /// The key's bytes, borrowed.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; N] {
        self.0.bytes()
    }

    /// The key, lent: what a function that applies its domain takes.
    #[must_use]
    pub fn lend(&self) -> SaltForKey<N, Lent<'_, N>> {
        SaltForKey(Lent(self.0.bytes()))
    }
}

impl SaltForKey<32> {
    /// Load a 32-byte key a file stored: the multisig member file's
    /// transport secret, which the dealer derived with
    /// [`crate::derivation::derive_group_transport_secret`]. Nothing in 32
    /// bytes shows they were derived under `salt_for`; the file that held
    /// them vouches for them, as the wire does for
    /// [`crate::claim_key::ClaimAnchor::from_wire_unverified`]. The writer
    /// stores [`Self::as_bytes`].
    #[must_use]
    pub fn from_stored(bytes: &[u8; 32]) -> Self {
        Self(HeapSecret::copied_from(bytes))
    }
}

impl SaltForKey<64> {
    /// Load the persona custody block's ML-KEM `d_z` (STS-Q18): the block
    /// is authenticated, and the keys built from it are checked against
    /// its stored public half. This crate's block reader is the only
    /// caller (Rick, 2026-12-29).
    pub(crate) fn from_custody_block(bytes: &[u8; 64]) -> Self {
        Self(HeapSecret::copied_from(bytes))
    }
}

impl SaltForKey<64, shekyl_locked_pages::HeapSecret<64>> {
    /// [`SaltForKey::from_custody_block`] into a slot drawn from
    /// `reservation`: the staking service's block reader.
    pub(crate) fn from_custody_block_in(
        reservation: &mut shekyl_locked_pages::Reservation,
        bytes: &[u8; 64],
    ) -> Self {
        Self(shekyl_locked_pages::HeapSecret::copied_from_in(
            reservation,
            bytes,
        ))
    }
}

impl<const N: usize> Clone for SaltForKey<N> {
    fn clone(&self) -> Self {
        Self(HeapSecret::copied_from(self.0.as_array()))
    }
}

// CLIPPY: only the lent storage is `Copy`. A derive on `SaltForKey` would
// ask `Copy` of the heap and arena storages too, and those own their bytes.
#[allow(clippy::expl_impl_clone_on_copy)]
impl<const N: usize> Clone for SaltForKey<N, Lent<'_, N>> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<const N: usize> Copy for SaltForKey<N, Lent<'_, N>> {}

impl<const N: usize> ZeroizeOnDrop for SaltForKey<N> {}

impl<const N: usize> ZeroizeOnDrop for SaltForKey<N, shekyl_locked_pages::HeapSecret<N>> {}

impl<const N: usize, B: KeyBytes<N>> std::fmt::Debug for SaltForKey<N, B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SaltForKey<{N}>([REDACTED])")
    }
}
