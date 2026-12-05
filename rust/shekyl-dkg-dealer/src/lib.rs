// Provenance: from serai's `crypto/dkg/dealer` (upstream serai-dex/serai), published on crates.io
// as dkg-dealer 0.6.0. First-party in shekyl-core since 2026-12-04; upstream changes are read and
// ported by review. Licence: MIT (LICENSE). See README.md, "Provenance".

#![deny(unsafe_code)]
#![cfg_attr(docsrs, feature(doc_auto_cfg))]
#![doc = include_str!("../README.md")]
#![no_std]

use core::ops::Deref;
use std_shims::{collections::HashMap, vec::Vec};

use rand_core::{CryptoRng, RngCore};
use zeroize::{Zeroize, Zeroizing};

use ciphersuite::{
    group::ff::{Field, PrimeField},
    Ciphersuite,
};
pub use dkg::*;

/// Create a key via a dealer key generation protocol.
///
/// # Errors
///
/// [`DkgError::ZeroParameter`] when `threshold` or `participants` is zero, and
/// [`DkgError::InvalidThreshold`] when `threshold` exceeds `participants`, before any secret is
/// drawn.
pub fn key_gen<R: RngCore + CryptoRng, C: Ciphersuite>(
    rng: &mut R,
    threshold: u16,
    participants: u16,
) -> Result<HashMap<Participant, ThresholdKeys<C>>, DkgError> {
    // The group's shape is checked once, before any secret is drawn: with no participants the
    // share loops below are empty and would check nothing. Participant 1 is in every group the
    // check accepts, so its index refuses nothing the shape does not.
    ThresholdParams::new(
        threshold,
        participants,
        Participant::new(1).expect("1 is a valid Participant index"),
    )?;

    // A threshold of t is a polynomial of degree t - 1: t coefficients, the 0th the group's secret.
    let mut coefficients = Vec::with_capacity(usize::from(threshold));
    for _ in 0..threshold {
        coefficients.push(Zeroizing::new(C::F::random(&mut *rng)));
    }

    fn polynomial<F: PrimeField + Zeroize>(
        coefficients: &[Zeroizing<F>],
        l: Participant,
    ) -> Zeroizing<F> {
        let l = F::from(u64::from(u16::from(l)));
        // This should never be reached since Participant is explicitly non-zero
        assert!(l != F::ZERO, "zero participant passed to polynomial");
        let mut share = Zeroizing::new(F::ZERO);
        for (idx, coefficient) in coefficients.iter().rev().enumerate() {
            *share += coefficient.deref();
            if idx != (coefficients.len() - 1) {
                *share *= l;
            }
        }
        share
    }

    let group_key = C::generator() * coefficients[0].deref();
    let mut secret_shares = HashMap::with_capacity(participants as usize);
    let mut verification_shares = HashMap::with_capacity(participants as usize);
    for i in 1..=participants {
        let i = Participant::new(i).expect("non-zero u16 wasn't a valid Participant index");
        let secret_share = polynomial(&coefficients, i);
        secret_shares.insert(i, secret_share.clone());
        verification_shares.insert(i, C::generator() * *secret_share);
    }

    let mut res = HashMap::with_capacity(participants as usize);
    for (i, secret_share) in secret_shares {
        let keys = ThresholdKeys::new(
            ThresholdParams::new(threshold, participants, i)?,
            Interpolation::Lagrange,
            secret_share,
            verification_shares.clone(),
        )?;
        debug_assert_eq!(keys.group_key(), group_key);
        res.insert(i, keys);
    }
    Ok(res)
}

#[cfg(test)]
mod tests {
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    use dalek_ff_group::Ed25519;

    use super::*;

    fn rng() -> ChaCha20Rng {
        ChaCha20Rng::from_seed([7; 32])
    }

    #[test]
    fn no_participants_is_refused() {
        assert!(matches!(
            key_gen::<_, Ed25519>(&mut rng(), 1, 0),
            Err(DkgError::ZeroParameter { t: 1, n: 0 })
        ));
    }

    #[test]
    fn a_zero_threshold_is_refused() {
        assert!(matches!(
            key_gen::<_, Ed25519>(&mut rng(), 0, 3),
            Err(DkgError::ZeroParameter { t: 0, n: 3 })
        ));
    }

    #[test]
    fn a_threshold_above_the_participants_is_refused() {
        assert!(matches!(
            key_gen::<_, Ed25519>(&mut rng(), 4, 3),
            Err(DkgError::InvalidThreshold { t: 4, n: 3 })
        ));
    }

    #[test]
    fn every_participant_holds_a_share_of_one_group_key() {
        let keys = key_gen::<_, Ed25519>(&mut rng(), 2, 3).expect("2 of 3 is a valid group");
        assert_eq!(keys.len(), 3);
        let group_key = keys[&Participant::new(1).unwrap()].group_key();
        for i in 1..=3 {
            let k = &keys[&Participant::new(i).unwrap()];
            assert_eq!(k.params().t(), 2);
            assert_eq!(k.params().n(), 3);
            assert_eq!(k.group_key(), group_key);
        }
    }
}
