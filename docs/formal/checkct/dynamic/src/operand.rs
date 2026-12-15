// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Operand domains. Every input type names the distribution it is drawn
//! from, so a row's domain is read off its type rather than off a comment:
//!
//! - [`Sample`] is the uniform draw over the type's whole domain: every
//!   field element (the near-modulus ones included, through the field's
//!   wide reduction), every byte string (invalid encodings included, and
//!   every 256-bit integer as its 32 little-endian bytes).
//! - [`Canonical<F>`] is the canonical little-endian encoding of a uniformly
//!   random element of `F`: the whole field [0, p), the values whose
//!   squares the reduction half of a square sees.
//! - [`Shape`] is a structured operand class (sparse, small, dense), for the
//!   rows that ask which operand property moves the time.

use core::marker::PhantomData;

use shekyl_ed25519::FieldElement as Field25519;

use crate::field::{decode, FieldUnderTest};
use crate::rng::Rng;

/// The uniform draw over the type's whole domain.
pub trait Sample: Sized {
    fn sample(rng: &mut Rng) -> Self;
}

impl Sample for u8 {
    fn sample(rng: &mut Rng) -> Self {
        rng.byte()
    }
}

/// Unrestricted bytes: for a 32-byte encoding, invalid ones included; as
/// an integer, all 256 bits.
impl<const N: usize> Sample for [u8; N] {
    fn sample(rng: &mut Rng) -> Self {
        rng.bytes()
    }
}

impl<A: Sample, B: Sample> Sample for (A, B) {
    fn sample(rng: &mut Rng) -> Self {
        (A::sample(rng), B::sample(rng))
    }
}

/// Every element of the field, through its wide reduction of 64 bytes (a
/// masked 32-byte encoding would never reach [2^CAPACITY, p)).
impl<F: FieldUnderTest> Sample for F {
    fn sample(rng: &mut Rng) -> Self {
        F::wide_reduce(rng.bytes())
    }
}

/// The canonical value of a uniformly random element of `F`, as its
/// little-endian encoding (`to_repr`).
#[derive(Clone, Copy)]
pub struct Canonical<F> {
    pub value: [u8; 32],
    field: PhantomData<F>,
}

impl<F: FieldUnderTest> Sample for Canonical<F> {
    fn sample(rng: &mut Rng) -> Self {
        Canonical {
            value: F::sample(rng).to_repr(),
            field: PhantomData,
        }
    }
}

/// 64-bit limbs in a 256-bit integer.
const LIMBS: usize = 4;

/// The 512-bit square of a 256-bit integer, both little-endian: the
/// schoolbook product of four 64-bit limbs. Harness arithmetic, run where
/// an operand is drawn and never in a timed loop.
pub fn wide_square(value: &[u8; 32]) -> [u8; 64] {
    let words: [u64; LIMBS] = core::array::from_fn(|i| {
        u64::from_le_bytes(
            value[i * LIMB_BYTES..(i + 1) * LIMB_BYTES]
                .try_into()
                .unwrap(),
        )
    });
    let mut product = [0u64; 2 * LIMBS];
    for i in 0..LIMBS {
        let mut carry = 0u128;
        for j in 0..LIMBS {
            // At most (2^64 − 1)^2 + 2 (2^64 − 1) = 2^128 − 1: no overflow.
            let term =
                u128::from(words[i]) * u128::from(words[j]) + u128::from(product[i + j]) + carry;
            product[i + j] = term as u64;
            carry = term >> u64::BITS;
        }
        product[i + LIMBS] = carry as u64;
    }
    let mut wide = [0u8; 64];
    for (bytes, word) in wide.chunks_mut(LIMB_BYTES).zip(product) {
        bytes.copy_from_slice(&word.to_le_bytes());
    }
    wide
}

/// The 512-bit square of a [`Canonical`] value of `F`: what `F`'s square
/// hands its wide reduction.
pub fn canonical_square<F: FieldUnderTest>(rng: &mut Rng) -> [u8; 64] {
    wide_square(&Canonical::<F>::sample(rng).value)
}

/// A structured operand class. Each draws a value below 2^CAPACITY, which
/// both fields decode as itself (canonical by construction).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    /// Low Hamming weight: one random byte at a random position per limb.
    Sparse,
    /// High limbs zero: a random value below 2^64.
    Small,
    /// Every bit below the capacity set: the one value 2^CAPACITY − 1,
    /// whose square has almost no bits set. A single value, so this class
    /// repeats its operand within a batch, as the constant control does.
    Dense,
}

/// Bytes in one 64-bit limb of the field encodings.
const LIMB_BYTES: usize = size_of::<u64>();

impl Shape {
    pub const ALL: [Shape; 3] = [Shape::Sparse, Shape::Small, Shape::Dense];

    pub fn label(self) -> &'static str {
        match self {
            Shape::Sparse => "sparse",
            Shape::Small => "small",
            Shape::Dense => "dense",
        }
    }

    /// A 32-byte little-endian encoding of this shape for `F`.
    pub fn encoding<F: FieldUnderTest>(self, rng: &mut Rng) -> [u8; 32] {
        let mut encoding = [0u8; 32];
        match self {
            Shape::Sparse => {
                for limb in encoding.chunks_mut(LIMB_BYTES) {
                    let position = rng.below(LIMB_BYTES);
                    limb[position] = rng.byte();
                }
            }
            Shape::Small => {
                encoding[..LIMB_BYTES].copy_from_slice(&rng.next_u64().to_le_bytes());
            }
            Shape::Dense => encoding = [u8::MAX; 32],
        }
        below_capacity::<F>(encoding)
    }
}

/// The encoding with every bit at or above `F::CAPACITY` cleared, so it
/// decodes to itself.
fn below_capacity<F: FieldUnderTest>(mut encoding: [u8; 32]) -> [u8; 32] {
    let capacity = F::CAPACITY as usize;
    let byte_bits = u8::BITS as usize;
    for (index, byte) in encoding.iter_mut().enumerate() {
        let low_bit = index * byte_bits;
        if low_bit >= capacity {
            *byte = 0;
        } else if low_bit + byte_bits > capacity {
            *byte &= u8::MAX >> (low_bit + byte_bits - capacity);
        }
    }
    encoding
}

/// A value of an operand shape, in the terms of field `F`: an element of
/// `F` decoded from the shape's encoding, the encoding itself (for the
/// decoding rows), or the encoding as the low half of 64 bytes (for the
/// wide-reduction rows). A row's shaped class is drawn from this, fresh
/// per element; its random class from [`Sample`].
pub trait FromShape<F>: Sized {
    fn from_shape(shape: Shape, rng: &mut Rng) -> Self;
}

impl<F: FieldUnderTest> FromShape<F> for F {
    fn from_shape(shape: Shape, rng: &mut Rng) -> Self {
        decode(shape.encoding::<F>(rng))
    }
}

impl<F: FieldUnderTest> FromShape<F> for [u8; 32] {
    fn from_shape(shape: Shape, rng: &mut Rng) -> Self {
        shape.encoding::<F>(rng)
    }
}

impl<F: FieldUnderTest> FromShape<F> for [u8; 64] {
    fn from_shape(shape: Shape, rng: &mut Rng) -> Self {
        let mut wide = [0u8; 64];
        wide[..32].copy_from_slice(&shape.encoding::<F>(rng));
        wide
    }
}

impl<F, A: FromShape<F>, B: FromShape<F>> FromShape<F> for (A, B) {
    fn from_shape(shape: Shape, rng: &mut Rng) -> Self {
        (A::from_shape(shape, rng), B::from_shape(shape, rng))
    }
}

/// R⁻¹ mod (2^255 − 19), where R = 2^256 mod (2^255 − 19) = 38 is the
/// radix of a Montgomery form over four 64-bit words.
const MONTGOMERY_R_INV: Field25519 =
    Field25519::from_be_hex("179435e50d79435e50d79435e50d79435e50d79435e50d79435e50d79435e50a");

/// A `Field25519` whose Montgomery residue `x·R mod p` is a sparse value:
/// `x = s·R⁻¹ mod p` for a sparse `s`. [`FromShape`] of [`Shape::Sparse`]
/// is a sparse canonical value, not a sparse residue; this is the operand
/// class CA-2's Montgomery-sparse rows measure.
pub fn sparse_montgomery_fe25519(rng: &mut Rng) -> Field25519 {
    decode::<Field25519>(Shape::Sparse.encoding::<Field25519>(rng)) * MONTGOMERY_R_INV
}

/// A product of two [`sparse_montgomery_fe25519`] draws.
pub fn sparse_montgomery_fe25519_pair(rng: &mut Rng) -> (Field25519, Field25519) {
    (
        sparse_montgomery_fe25519(rng),
        sparse_montgomery_fe25519(rng),
    )
}

/// An ML-KEM-768 ciphertext, the length `fips203` 0.5.0 compares.
pub const ML_KEM_768_CIPHERTEXT_BYTES: usize = 1088;

/// The two operands of that compare.
#[derive(Clone)]
pub struct CtPair {
    left: [u8; ML_KEM_768_CIPHERTEXT_BYTES],
    right: [u8; ML_KEM_768_CIPHERTEXT_BYTES],
}

impl CtPair {
    /// A random string and itself: a ciphertext and its re-encryption.
    pub fn equal(rng: &mut Rng) -> Self {
        let left: [u8; ML_KEM_768_CIPHERTEXT_BYTES] = rng.bytes();
        CtPair { left, right: left }
    }

    /// Two independent strings: an invalid ciphertext and a re-encryption.
    pub fn random(rng: &mut Rng) -> Self {
        CtPair {
            left: rng.bytes(),
            right: rng.bytes(),
        }
    }

    /// A random string and itself with one bit flipped.
    pub fn bitflip(rng: &mut Rng) -> Self {
        let left: [u8; ML_KEM_768_CIPHERTEXT_BYTES] = rng.bytes();
        let mut right = left;
        let bit = rng.below(ML_KEM_768_CIPHERTEXT_BYTES * 8);
        right[bit / 8] ^= 1u8 << (bit % 8);
        CtPair { left, right }
    }

    /// `subtle`'s slice compare, the impl `ct.ct_ne(&*c_prime)` resolves to.
    pub fn ne(pair: &Self) -> u64 {
        use subtle::ConstantTimeEq;
        u64::from(pair.left[..].ct_ne(&pair.right[..]).unwrap_u8())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ff::{Field, PrimeField};
    use helioselene::HelioseleneField;
    use shekyl_ed25519::FieldElement as Field25519;

    fn every_shape_is_canonical<F: FieldUnderTest>() {
        let mut rng = Rng::from_os();
        for shape in Shape::ALL {
            for _ in 0..256 {
                let encoding = shape.encoding::<F>(&mut rng);
                let decoded = F::from_repr(encoding);
                assert!(bool::from(decoded.is_some()), "{shape:?} not canonical");
                assert_eq!(decoded.unwrap().to_repr(), encoding);
            }
        }
    }

    #[test]
    fn shapes_are_canonical_in_both_fields() {
        every_shape_is_canonical::<Field25519>();
        every_shape_is_canonical::<HelioseleneField>();
    }

    /// Byte `index` of the 256-bit integer 2^capacity − 1, little-endian:
    /// every bit below the capacity set, and no other.
    fn below_capacity_byte(capacity: u32, index: usize) -> u8 {
        let below = capacity.saturating_sub(index as u32 * u8::BITS);
        u8::MAX
            .checked_shr(u8::BITS.saturating_sub(below))
            .unwrap_or(0)
    }

    #[test]
    fn dense_is_every_bit_below_the_capacity() {
        let mut rng = Rng::from_os();
        let dense = Shape::Dense.encoding::<HelioseleneField>(&mut rng);
        let capacity = HelioseleneField::CAPACITY;
        let expected: [u8; 32] = core::array::from_fn(|i| below_capacity_byte(capacity, i));
        assert_eq!(dense, expected);
    }

    /// The canonical sampler reaches [2^CAPACITY, p), which a masked
    /// encoding never does: the near-modulus values the fields hold.
    #[test]
    fn canonical_values_reach_above_the_capacity() {
        fn reaches<F: FieldUnderTest>() -> bool {
            let mut rng = Rng::from_os();
            (0..256).any(|_| {
                let value = Canonical::<F>::sample(&mut rng).value;
                value
                    .iter()
                    .enumerate()
                    .any(|(i, byte)| byte & !below_capacity_byte(F::CAPACITY, i) != 0)
            })
        }
        assert!(reaches::<HelioseleneField>());
        assert!(reaches::<Field25519>());
    }

    #[test]
    fn unrestricted_encodings_include_invalid_ones() {
        let mut rng = Rng::from_os();
        let invalid = (0..256).any(|_| {
            let encoding: [u8; 32] = Sample::sample(&mut rng);
            bool::from(HelioseleneField::from_repr(encoding).is_none())
        });
        assert!(invalid);
    }

    /// R = 2^256 mod (2^255 − 19) = 38.
    const MONTGOMERY_R: Field25519 = Field25519::from_u256(&{
        let mut le_bytes = [0u8; 32];
        le_bytes[0] = 38;
        le_bytes
    });

    /// R is 2^256 reduced, and R⁻¹ its inverse, by the field's own
    /// arithmetic: 2^254 is canonical, and two doublings make 2^256.
    #[test]
    fn the_montgomery_radix_and_its_inverse() {
        let mut two_254 = [0u8; 32];
        two_254[31] = 0x40;
        let two_256 = Field25519::from_repr(two_254).unwrap().double().double();
        assert_eq!(MONTGOMERY_R, two_256);
        assert_eq!(MONTGOMERY_R * MONTGOMERY_R_INV, Field25519::ONE);
    }

    /// The number of nonzero bytes of `x`'s Montgomery residue `x·R mod p`.
    fn residue_set_bytes(x: Field25519) -> usize {
        (x * MONTGOMERY_R)
            .to_repr()
            .iter()
            .filter(|byte| **byte != 0)
            .count()
    }

    /// Re-entering the canonical value into Montgomery form gives back at
    /// most one set byte per limb.
    #[test]
    fn sparse_montgomery_operands_hold_sparse_residues() {
        use crate::classes::{Retention, COMPLETE_OPERAND_MAX};
        let mut rng = Rng::from_os();
        for _ in 0..256 {
            let set_bytes = residue_set_bytes(sparse_montgomery_fe25519(&mut rng));
            assert!(set_bytes <= 4, "residue has {set_bytes} set bytes");
        }
        let uniform_set = residue_set_bytes(Field25519::sample(&mut rng));
        assert!(
            uniform_set > 4,
            "a uniform residue was sparse ({uniform_set} set bytes)"
        );
        assert!(size_of::<(Field25519, Field25519)>() <= COMPLETE_OPERAND_MAX);
        assert_eq!(
            Retention::for_operand(size_of::<CtPair>()),
            Retention::Windowed
        );
    }

    /// The square of the largest 256-bit integer, 2^512 − 2^257 + 1, sets
    /// every carry path of the schoolbook product.
    #[test]
    fn wide_square_of_the_largest_integer() {
        let mut expected = [0u8; 64];
        expected[0] = 1;
        expected[32] = 0xfe;
        expected[33..].fill(u8::MAX);
        assert_eq!(wide_square(&[u8::MAX; 32]), expected);
    }

    /// Each field's wide reduction of the harness's square is the field's
    /// own square: the field is the oracle.
    #[test]
    fn wide_square_reduces_to_the_field_square() {
        fn agrees<F: FieldUnderTest>() {
            let mut rng = Rng::from_os();
            for _ in 0..256 {
                let a = F::sample(&mut rng);
                assert_eq!(F::wide_reduce(wide_square(&a.to_repr())), a.square());
            }
        }
        agrees::<HelioseleneField>();
        agrees::<Field25519>();
    }

    #[test]
    fn ciphertext_pairs_compare_as_their_distribution_says() {
        let mut rng = Rng::from_os();
        for _ in 0..32 {
            let equal = CtPair::equal(&mut rng);
            assert_eq!(equal.left, equal.right);
            assert_eq!(CtPair::ne(&equal), 0);

            let flipped = CtPair::bitflip(&mut rng);
            let flipped_bits: u32 = flipped
                .left
                .iter()
                .zip(&flipped.right)
                .map(|(left, right)| (left ^ right).count_ones())
                .sum();
            assert_eq!(flipped_bits, 1);
            assert_eq!(CtPair::ne(&flipped), 1);

            assert_eq!(CtPair::ne(&CtPair::random(&mut rng)), 1);
        }
    }
}
