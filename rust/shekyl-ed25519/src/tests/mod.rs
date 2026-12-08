// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The point wrapper's decoders and their refusals: torsion, the identity,
//! and the encodings that are not canonical.

extern crate std;

use std::{collections::BTreeSet, vec::Vec};

use curve25519_dalek::{
    constants::EIGHT_TORSION,
    edwards::{CompressedEdwardsY, EdwardsPoint as DEdwardsPoint},
};
use group::{Group, GroupEncoding};
use rand_core::OsRng;

use crate::{EdwardsPoint, RistrettoPoint, Scalar, IDENTITY_ENCODING};

/// How many random points a test draws.
const SAMPLES: usize = 64;

/// The field prime `p = 2^255 - 19`, little-endian: the least `y` whose
/// 255-bit encoding is not canonical.
const FIELD_PRIME: [u8; 32] = {
    let mut bytes = [0xff; 32];
    bytes[0] = 0xed;
    bytes[31] = 0x7f;
    bytes
};

/// The largest `k` with `p + k` below `2^255`: `y = p + k` is every 255-bit
/// encoding of a `y` that is not reduced.
const UNREDUCED_SPAN: u8 = 18;

/// The sign bit of an encoding: the top bit of its last byte.
const SIGN_BIT: u8 = 0x80;

/// Every non-canonical encoding there is: `y = p + k` for `k` in
/// `0..=UNREDUCED_SPAN` under either sign bit (38), and a set sign bit over
/// the two `y` whose `x` is zero, `1` and `p - 1` (2).
fn non_canonical_encodings() -> Vec<[u8; 32]> {
    let mut encodings = Vec::new();
    for k in 0..=UNREDUCED_SPAN {
        let mut unreduced = FIELD_PRIME;
        unreduced[0] += k;
        encodings.push(unreduced);
        unreduced[31] |= SIGN_BIT;
        encodings.push(unreduced);
    }
    let mut negative_zero_x = IDENTITY_ENCODING;
    negative_zero_x[31] |= SIGN_BIT;
    encodings.push(negative_zero_x);
    let mut negative_zero_x = FIELD_PRIME;
    negative_zero_x[0] -= 1;
    negative_zero_x[31] |= SIGN_BIT;
    encodings.push(negative_zero_x);
    encodings
}

/// The oracle: an encoding is canonical when it decodes and re-encodes to
/// itself. Independent of the wrapper; dalek alone.
fn is_canonical(bytes: &[u8; 32]) -> bool {
    CompressedEdwardsY(*bytes)
        .decompress()
        .is_some_and(|point| point.compress().to_bytes() == *bytes)
}

/// A random point of the prime-order subgroup, other than the identity.
fn random_prime_order() -> DEdwardsPoint {
    *EdwardsPoint::random(&mut OsRng)
}

#[test]
fn test_ed25519_group() {
    ff_group_tests::group::test_prime_group_bits::<_, EdwardsPoint>(&mut OsRng);
}

#[test]
fn test_ristretto_group() {
    ff_group_tests::group::test_prime_group_bits::<_, RistrettoPoint>(&mut OsRng);
}

/// The list is the whole set, by the oracle: forty encodings, none canonical.
#[test]
fn the_non_canonical_list_is_the_oracles() {
    let encodings = non_canonical_encodings();
    let distinct: BTreeSet<_> = encodings.iter().collect();
    assert_eq!(distinct.len(), 2 * (usize::from(UNREDUCED_SPAN) + 1) + 2);
    for bytes in &encodings {
        assert!(!is_canonical(bytes), "{} is canonical", hex::encode(bytes));
    }
}

/// Three non-canonical encodings pass dalek's decode and the torsion test, each
/// to the identity: `y = p + 1` under either sign bit and `y = 1` under a set
/// one. Only the canonicity test refuses them, so the test below has a subject.
#[test]
fn three_non_canonical_encodings_pass_the_decode_and_the_torsion_test() {
    let mut passing = Vec::new();
    for bytes in non_canonical_encodings() {
        if let Some(point) = CompressedEdwardsY(bytes).decompress() {
            if point.is_torsion_free() {
                assert_eq!(point, DEdwardsPoint::default(), "{}", hex::encode(bytes));
                passing.push(bytes);
            }
        }
    }
    let mut unreduced_one = FIELD_PRIME;
    unreduced_one[0] += 1;
    let mut signed_unreduced_one = unreduced_one;
    signed_unreduced_one[31] |= SIGN_BIT;
    let mut signed_one = IDENTITY_ENCODING;
    signed_one[31] |= SIGN_BIT;
    assert_eq!(
        passing.into_iter().collect::<BTreeSet<_>>(),
        BTreeSet::from([unreduced_one, signed_unreduced_one, signed_one])
    );
}

/// Every non-canonical encoding is refused, the identity's three included: a
/// decoded point was read from its canonical encoding.
#[test]
fn every_non_canonical_encoding_is_refused() {
    for bytes in non_canonical_encodings() {
        assert!(
            bool::from(EdwardsPoint::from_bytes(&bytes).is_none()),
            "{} decodes",
            hex::encode(bytes)
        );
    }
}

/// The identity decodes from its canonical encoding, as the group's encoding
/// must; refusing it is a caller's rule (an output key, a key image). The
/// constant is dalek's encoding of it.
#[test]
fn the_identity_decodes_from_its_encoding() {
    assert_eq!(
        DEdwardsPoint::default().compress().to_bytes(),
        IDENTITY_ENCODING
    );
    let identity = Option::<EdwardsPoint>::from(EdwardsPoint::from_bytes(&IDENTITY_ENCODING))
        .expect("the identity's canonical encoding decodes");
    assert!(bool::from(identity.is_identity()));
    assert_eq!(identity.to_bytes(), IDENTITY_ENCODING);
    assert!(bool::from(
        EdwardsPoint::from_dalek(DEdwardsPoint::default()).is_some()
    ));
}

/// A point with a torsion component is refused by both tested constructors:
/// the eight-torsion points alone and added to prime-order points. The
/// unchecked constructor takes it as given.
#[test]
fn a_torsioned_point_is_refused_by_both_tested_constructors() {
    let torsion = &EIGHT_TORSION[1..];
    let mut torsioned: Vec<DEdwardsPoint> = torsion.to_vec();
    for _ in 0..SAMPLES {
        let point = random_prime_order();
        torsioned.extend(torsion.iter().map(|t| point + t));
    }
    for point in torsioned {
        let bytes = point.compress().to_bytes();
        assert!(
            bool::from(EdwardsPoint::from_bytes(&bytes).is_none()),
            "{} decodes",
            hex::encode(bytes)
        );
        assert!(
            bool::from(EdwardsPoint::from_dalek(point).is_none()),
            "{} is taken",
            hex::encode(bytes)
        );
        assert_eq!(*EdwardsPoint::from_dalek_unchecked(point), point);
    }
}

/// A prime-order point round-trips: its encoding is canonical and decodes
/// back to it, and `from_dalek` takes it.
#[test]
fn a_prime_order_point_round_trips() {
    for _ in 0..SAMPLES {
        let point = random_prime_order();
        let bytes = point.compress().to_bytes();
        assert!(is_canonical(&bytes));
        let decoded = Option::<EdwardsPoint>::from(EdwardsPoint::from_bytes(&bytes))
            .expect("a prime-order point's encoding decodes");
        assert_eq!(*decoded, point);
        assert_eq!(decoded.to_bytes(), bytes);
        let taken = Option::<EdwardsPoint>::from(EdwardsPoint::from_dalek(point))
            .expect("from_dalek takes a prime-order point");
        assert_eq!(taken, decoded);
    }
}

/// A scalar multiple stays a prime-order point: the operations the wrapper
/// forwards keep the subgroup.
#[test]
fn the_operations_keep_the_subgroup() {
    for _ in 0..SAMPLES {
        let a = EdwardsPoint::random(&mut OsRng);
        let b = EdwardsPoint::random(&mut OsRng);
        let k = Scalar::random(&mut OsRng);
        for point in [
            a + b,
            a - b,
            -a,
            a * k,
            a.double(),
            [a, b].into_iter().sum(),
        ] {
            assert!(point.is_torsion_free());
        }
    }
}
