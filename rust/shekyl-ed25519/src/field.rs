// Provenance: from serai's `crypto/dalek-ff-group` (upstream serai-dex/serai), published on
// crates.io as dalek-ff-group 0.5.0. First-party in shekyl-core since 2026-12-04; upstream changes
// are read and ported by review. Licence: MIT (LICENSE). See README.md, "Provenance".

use core::{
    fmt,
    iter::{Product, Sum},
    ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign},
};

use rand_core::RngCore;
use zeroize::Zeroize;

use subtle::{Choice, ConditionallyNegatable, ConditionallySelectable, ConstantTimeEq, CtOption};

use fiat_crypto::curve25519_64::{
    fiat_25519_add, fiat_25519_carry, fiat_25519_carry_mul, fiat_25519_carry_square,
    fiat_25519_loose_field_element, fiat_25519_opp, fiat_25519_relax, fiat_25519_sub,
    fiat_25519_tight_field_element,
};

use group::ff::{Field, FieldBits, FromUniformBytes, PrimeField, PrimeFieldBits};

use crate::{fiat::fiat_25519_to_bytes, math, math_op, u8_from_bool};

/// 2 ** 255 - 19, little-endian.
const MODULUS: [u8; 32] = {
    let mut bytes = [0xff; 32];
    bytes[0] = 0xed;
    bytes[31] = 0x7f;
    bytes
};

/// The low 51 bits of a limb.
const LIMB_MASK: u64 = (1 << 51) - 1;

/// A constant-time implementation of the Ed25519 field.
///
/// Five 51-bit limbs, fiat-crypto's tight field element (`fiat_25519_tight_field_element`): every
/// limb is at most `2 ** 51`, and a value has more than one representation (`p` itself is one
/// of zero's). Equality, `is_zero` and `is_odd` read the canonical encoding, never the limbs.
#[derive(Clone, Copy, Default, Zeroize)]
#[repr(transparent)]
pub struct FieldElement([u64; 5]);

// Square root of -1.
// Formula from RFC-8032 (modp_sqrt_m1/sqrt8k5 z)
// 2 ** ((MODULUS - 1) // 4) % MODULUS
const SQRT_M1: FieldElement =
    FieldElement::from_be_hex("2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0");

// Constant useful in calculating square roots (RFC-8032 sqrt8k5's exponent used to calculate y)
// (MODULUS + 3) // 8
const MOD_3_8: FieldElement =
    FieldElement::from_be_hex("0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe");

// Constant useful in sqrt_ratio_i (sqrt(u / v))
// MOD_3_8 - 1
const MOD_5_8: FieldElement =
    FieldElement::from_be_hex("0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd");

// MODULUS - 2, the inverse's exponent
const NEG_2: FieldElement =
    FieldElement::from_be_hex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeb");

#[inline(always)]
fn tight(limbs: [u64; 5]) -> fiat_25519_tight_field_element {
    fiat_25519_tight_field_element(limbs)
}

#[inline(always)]
fn loose(limbs: [u64; 5]) -> fiat_25519_loose_field_element {
    let mut out = fiat_25519_loose_field_element([0; 5]);
    fiat_25519_relax(&mut out, &tight(limbs));
    out
}

/// A loose result back to tight bounds.
#[inline(always)]
fn carry(value: fiat_25519_loose_field_element) -> [u64; 5] {
    let mut out = fiat_25519_tight_field_element([0; 5]);
    fiat_25519_carry(&mut out, &value);
    out.0
}

#[inline(always)]
fn add_limbs(a: [u64; 5], b: [u64; 5]) -> [u64; 5] {
    let mut sum = fiat_25519_loose_field_element([0; 5]);
    fiat_25519_add(&mut sum, &tight(a), &tight(b));
    carry(sum)
}

#[inline(always)]
fn sub_limbs(a: [u64; 5], b: [u64; 5]) -> [u64; 5] {
    let mut difference = fiat_25519_loose_field_element([0; 5]);
    fiat_25519_sub(&mut difference, &tight(a), &tight(b));
    carry(difference)
}

#[inline(always)]
fn mul_limbs(a: [u64; 5], b: [u64; 5]) -> [u64; 5] {
    let mut product = fiat_25519_tight_field_element([0; 5]);
    fiat_25519_carry_mul(&mut product, &loose(a), &loose(b));
    product.0
}

math!(FieldElement, FieldElement, add_limbs, sub_limbs, mul_limbs);

impl ConstantTimeEq for FieldElement {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.to_repr().ct_eq(&other.to_repr())
    }
}

/// By value, as `ct_eq`: two representations of one value are equal.
impl PartialEq for FieldElement {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}
impl Eq for FieldElement {}

impl ConditionallySelectable for FieldElement {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        // 0 or all-ones, opaque to the optimizer
        let mask =
            shekyl_ct_barrier::value_barrier_u64(u64::from(choice.unwrap_u8()).wrapping_neg());
        let mut limbs = [0; 5];
        for (limb, (a, b)) in limbs.iter_mut().zip(a.0.iter().zip(b.0.iter())) {
            *limb = a ^ (mask & (a ^ b));
        }
        FieldElement(limbs)
    }
}

/// The canonical encoding, big-endian, as `FieldElement(0x…)`.
impl fmt::Debug for FieldElement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FieldElement(0x")?;
        for byte in self.to_repr().iter().rev() {
            write!(f, "{byte:02x}")?;
        }
        write!(f, ")")
    }
}

macro_rules! from_wrapper {
    ($uint: ident) => {
        impl From<$uint> for FieldElement {
            fn from(a: $uint) -> FieldElement {
                let mut bytes = [0; 32];
                bytes[..core::mem::size_of::<$uint>()].copy_from_slice(&a.to_le_bytes());
                Self::from_u256(&bytes)
            }
        }
    };
}

from_wrapper!(u8);
from_wrapper!(u16);
from_wrapper!(u32);
from_wrapper!(u64);
from_wrapper!(u128);

impl Neg for FieldElement {
    type Output = Self;
    fn neg(self) -> Self::Output {
        let mut negation = fiat_25519_loose_field_element([0; 5]);
        fiat_25519_opp(&mut negation, &tight(self.0));
        Self(carry(negation))
    }
}

impl Neg for &FieldElement {
    type Output = FieldElement;
    fn neg(self) -> Self::Output {
        (*self).neg()
    }
}

impl Field for FieldElement {
    const ZERO: Self = Self([0; 5]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    fn random(mut rng: impl RngCore) -> Self {
        let mut bytes = [0; 64];
        rng.fill_bytes(&mut bytes);
        let result = Self::wide_reduce(bytes);
        bytes.zeroize();
        result
    }

    fn square(&self) -> Self {
        let mut square = fiat_25519_tight_field_element([0; 5]);
        fiat_25519_carry_square(&mut square, &loose(self.0));
        FieldElement(square.0)
    }
    fn double(&self) -> Self {
        FieldElement(add_limbs(self.0, self.0))
    }

    fn invert(&self) -> CtOption<Self> {
        CtOption::new(self.pow(NEG_2), !self.is_zero())
    }

    // RFC-8032 sqrt8k5
    fn sqrt(&self) -> CtOption<Self> {
        let tv1 = self.pow(MOD_3_8);
        let tv2 = tv1 * SQRT_M1;
        let candidate = Self::conditional_select(&tv2, &tv1, tv1.square().ct_eq(self));
        CtOption::new(candidate, candidate.square().ct_eq(self))
    }

    fn sqrt_ratio(u: &FieldElement, v: &FieldElement) -> (Choice, FieldElement) {
        let i = SQRT_M1;

        let u = *u;
        let v = *v;

        let v3 = v.square() * v;
        let v7 = v3.square() * v;
        let mut r = (u * v3) * (u * v7).pow(MOD_5_8);

        let check = v * r.square();
        let correct_sign = check.ct_eq(&u);
        let flipped_sign = check.ct_eq(&(-u));
        let flipped_sign_i = check.ct_eq(&((-u) * i));

        r.conditional_assign(&(r * i), flipped_sign | flipped_sign_i);

        let r_is_negative = r.is_odd();
        r.conditional_negate(r_is_negative);

        (correct_sign | flipped_sign, r)
    }
}

impl PrimeField for FieldElement {
    type Repr = [u8; 32];

    // Big endian representation of the modulus
    const MODULUS: &'static str =
        "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed";

    const NUM_BITS: u32 = 255;
    const CAPACITY: u32 = 254;

    // (MODULUS + 1) // 2
    const TWO_INV: Self =
        Self::from_be_hex("3ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7");

    // This was calculated with the method from the ff crate docs
    // SageMath GF(modulus).primitive_element()
    const MULTIPLICATIVE_GENERATOR: Self = Self([2, 0, 0, 0, 0]);
    // This was set per the specification in the ff crate docs
    // The number of leading zero bits in the little-endian bit representation of (modulus - 1)
    const S: u32 = 2;

    // This was calculated via the formula from the ff crate docs
    // Self::MULTIPLICATIVE_GENERATOR ** ((modulus - 1) >> Self::S)
    const ROOT_OF_UNITY: Self =
        Self::from_be_hex("2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0");
    // Self::ROOT_OF_UNITY.invert(), which is -Self::ROOT_OF_UNITY as it is a fourth root of unity
    const ROOT_OF_UNITY_INV: Self =
        Self::from_be_hex("547cdb7fb03e20f4d4b2ff66c2042858d0bce7f952d01b873b11e4d8b5f15f3d");

    // This was calculated via the formula from the ff crate docs
    // Self::MULTIPLICATIVE_GENERATOR ** (2 ** Self::S)
    const DELTA: Self = Self([16, 0, 0, 0, 0]);

    /// Only the canonical encoding of each element, below the modulus: an encoding decodes if
    /// re-encoding what it decodes to gives it back.
    fn from_repr(bytes: [u8; 32]) -> CtOption<Self> {
        let res = Self::from_u256(&bytes);
        CtOption::new(res, res.to_repr().ct_eq(&bytes))
    }
    fn to_repr(&self) -> [u8; 32] {
        let mut bytes = [0; 32];
        fiat_25519_to_bytes(&mut bytes, &tight(self.0));
        bytes
    }

    fn is_odd(&self) -> Choice {
        Choice::from(self.to_repr()[0] & 1)
    }

    fn from_u128(num: u128) -> Self {
        Self::from(num)
    }
}

impl PrimeFieldBits for FieldElement {
    type ReprBits = [u8; 32];

    fn to_le_bits(&self) -> FieldBits<Self::ReprBits> {
        self.to_repr().into()
    }

    fn char_le_bits() -> FieldBits<Self::ReprBits> {
        MODULUS.into()
    }
}

impl FieldElement {
    /// Create a `FieldElement` from any 256-bit integer, given as its 32 little-endian bytes.
    ///
    /// This will reduce the integer by the modulus, into a member of the field. Constant-time,
    /// and usable in a `const`.
    // `u64::from` is not a `const fn`; every cast here widens a `u8`.
    #[allow(clippy::as_conversions)]
    pub const fn from_u256(le_bytes: &[u8; 32]) -> Self {
        // The four little-endian words
        let mut words = [0u64; 4];
        let mut i = 0;
        while i < 32 {
            words[i / 8] |= (le_bytes[i] as u64) << (8 * (i % 8));
            i += 1;
        }
        // Bits 0 to 254 as five 51-bit limbs, and bit 255 apart
        let mut limbs = [
            words[0] & LIMB_MASK,
            ((words[0] >> 51) | (words[1] << 13)) & LIMB_MASK,
            ((words[1] >> 38) | (words[2] << 26)) & LIMB_MASK,
            ((words[2] >> 25) | (words[3] << 39)) & LIMB_MASK,
            (words[3] >> 12) & LIMB_MASK,
        ];
        // 2 ** 255 is 19 modulo 2 ** 255 - 19
        limbs[0] += 19 * (words[3] >> 63);
        // One carry around the limbs leaves each below 2 ** 51: the first limb carries at most
        // one out; a carry out of the last can only follow one from the first, which left it at
        // most 18, so folding it back as 19 leaves it at most 37.
        let mut i = 0;
        while i < 4 {
            limbs[i + 1] += limbs[i] >> 51;
            limbs[i] &= LIMB_MASK;
            i += 1;
        }
        limbs[0] += 19 * (limbs[4] >> 51);
        limbs[4] &= LIMB_MASK;
        FieldElement(limbs)
    }

    /// Create a `FieldElement` from big-endian hex of exactly 64 digits, reducing it as
    /// [`FieldElement::from_u256`] does. For constants: in a `const`, anything but 64 hex digits
    /// fails the build.
    pub const fn from_be_hex(hex: &str) -> Self {
        let hex = hex.as_bytes();
        assert!(hex.len() == 64, "a 256-bit integer is 64 hex digits");
        let mut le_bytes = [0u8; 32];
        let mut i = 0;
        while i < 64 {
            let digit = match hex[i] {
                b @ b'0'..=b'9' => b - b'0',
                b @ b'a'..=b'f' => b - b'a' + 10,
                b @ b'A'..=b'F' => b - b'A' + 10,
                _ => panic!("not a hex digit"),
            };
            // digit `i` from the left is the high or low half of byte `31 - i / 2`
            let shift = if i % 2 == 0 { 4 } else { 0 };
            le_bytes[31 - (i / 2)] |= digit << shift;
            i += 1;
        }
        Self::from_u256(&le_bytes)
    }

    /// Create a `FieldElement` from the reduction of a 512-bit number.
    ///
    /// The bytes are interpreted in little-endian format.
    pub fn wide_reduce(value: [u8; 64]) -> Self {
        // low + (high * 2 ** 256), where 2 ** 256 is 38 modulo 2 ** 255 - 19
        let mut low = [0; 32];
        low.copy_from_slice(&value[..32]);
        let mut high = [0; 32];
        high.copy_from_slice(&value[32..]);
        let result = Self::from_u256(&low) + (Self::from_u256(&high) * Self([38, 0, 0, 0, 0]));
        low.zeroize();
        high.zeroize();
        result
    }

    /// Perform an exponentiation.
    pub fn pow(&self, other: FieldElement) -> FieldElement {
        let mut table = [FieldElement::ONE; 16];
        table[1] = *self;
        for i in 2..16 {
            table[i] = table[i - 1] * self;
        }

        let mut res = FieldElement::ONE;
        let mut bits = 0;
        for (i, mut bit) in other.to_le_bits().iter_mut().rev().enumerate() {
            bits <<= 1;
            let mut bit = u8_from_bool(&mut bit);
            bits |= bit;
            bit.zeroize();

            if ((i + 1) % 4) == 0 {
                if i != 3 {
                    for _ in 0..4 {
                        res *= res;
                    }
                }

                let mut scale_by = FieldElement::ONE;
                #[allow(clippy::needless_range_loop)]
                for i in 0..16 {
                    #[allow(clippy::cast_possible_truncation)] // Safe since 0 .. 16
                    {
                        scale_by =
                            <_>::conditional_select(&scale_by, &table[i], bits.ct_eq(&(i as u8)));
                    }
                }
                res *= scale_by;
                bits = 0;
            }
        }
        res
    }

    /// The square root of u/v, as used for Ed25519 point decoding (RFC 8032 5.1.3) and within
    /// Ristretto (5.1 Extracting an Inverse Square Root).
    ///
    /// The result is only a valid square root if the Choice is true.
    /// RFC 8032 simply fails if there isn't a square root, leaving any return value undefined.
    /// Ristretto explicitly returns 0 or sqrt((SQRT_M1 * u) / v).
    pub fn sqrt_ratio_i(u: FieldElement, v: FieldElement) -> (Choice, FieldElement) {
        let i = SQRT_M1;

        let v3 = v.square() * v;
        let v7 = v3.square() * v;
        // Candidate root
        let mut r = (u * v3) * (u * v7).pow(MOD_5_8);

        // 8032 3.1
        let check = v * r.square();
        let correct_sign = check.ct_eq(&u);
        // 8032 3.2 conditional
        let neg_u = -u;
        let flipped_sign = check.ct_eq(&neg_u);
        // Ristretto Step 5
        let flipped_sign_i = check.ct_eq(&(neg_u * i));

        // 3.2 set
        r.conditional_assign(&(r * i), flipped_sign | flipped_sign_i);

        // Always return the even root, per Ristretto
        // This doesn't break Ed25519 point decoding as that doesn't expect these steps to return a
        // specific root
        // Ed25519 points include a dedicated sign bit to determine which root to use, so at worst
        // this is a pointless inefficiency
        r.conditional_negate(r.is_odd());

        (correct_sign | flipped_sign, r)
    }
}

impl FromUniformBytes<64> for FieldElement {
    fn from_uniform_bytes(bytes: &[u8; 64]) -> Self {
        Self::wide_reduce(*bytes)
    }
}

impl Sum<FieldElement> for FieldElement {
    fn sum<I: Iterator<Item = FieldElement>>(iter: I) -> FieldElement {
        let mut res = FieldElement::ZERO;
        for item in iter {
            res += item;
        }
        res
    }
}

impl<'a> Sum<&'a FieldElement> for FieldElement {
    fn sum<I: Iterator<Item = &'a FieldElement>>(iter: I) -> FieldElement {
        iter.copied().sum()
    }
}

impl Product<FieldElement> for FieldElement {
    fn product<I: Iterator<Item = FieldElement>>(iter: I) -> FieldElement {
        let mut res = FieldElement::ONE;
        for item in iter {
            res *= item;
        }
        res
    }
}

impl<'a> Product<&'a FieldElement> for FieldElement {
    fn product<I: Iterator<Item = &'a FieldElement>>(iter: I) -> FieldElement {
        iter.copied().product()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every literal constant against what it is defined as, computed at run time.
    #[test]
    fn test_constants() {
        let minus_one = -FieldElement::ONE;
        // (p - 1) / 4, (p + 3) / 8 and p - 2, from p's encoding by the field's own operations
        let two = FieldElement::from(2u8);
        let four_inv = FieldElement::TWO_INV.square();
        let eight_inv = four_inv * FieldElement::TWO_INV;
        // The exponents are integers below p, so they are the field elements of those integers.
        assert_eq!(MOD_3_8 * FieldElement::from(8u8), FieldElement::from(3u8));
        assert_eq!(MOD_3_8 - FieldElement::ONE, MOD_5_8);
        assert_eq!(NEG_2, -two);
        assert_eq!(FieldElement::TWO_INV * two, FieldElement::ONE);
        assert_eq!(eight_inv * FieldElement::from(8u8), FieldElement::ONE);
        assert_eq!(
            FieldElement::ROOT_OF_UNITY * FieldElement::ROOT_OF_UNITY_INV,
            FieldElement::ONE
        );
        assert_eq!(FieldElement::ROOT_OF_UNITY.square(), minus_one);
        assert_eq!(
            FieldElement::DELTA,
            FieldElement::MULTIPLICATIVE_GENERATOR.pow(FieldElement::from(4u8))
        );
        // ROOT_OF_UNITY = MULTIPLICATIVE_GENERATOR ** ((p - 1) >> S)
        let p_minus_one_over_four = -four_inv;
        assert_eq!(
            FieldElement::MULTIPLICATIVE_GENERATOR.pow(p_minus_one_over_four),
            FieldElement::ROOT_OF_UNITY
        );
        assert_eq!(FieldElement::char_le_bits(), FieldBits::from(MODULUS));
    }

    #[test]
    fn test_sqrt_m1() {
        // Test equivalence against the known constant value
        let mut magic: [u8; 32] =
            hex::decode("2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0")
                .unwrap()
                .try_into()
                .unwrap();
        magic.reverse();
        assert_eq!(SQRT_M1.to_repr(), magic);

        // Also test equivalence against the result of the formula from RFC-8032 (modp_sqrt_m1/sqrt8k5 z)
        // 2 ** ((MODULUS - 1) // 4) % MODULUS
        // (MODULUS - 1) // 4 is an integer below the modulus, so it is -1 / 4 in the field
        let exponent = -(FieldElement::TWO_INV.square());
        assert_eq!(SQRT_M1, FieldElement::from(2u8).pow(exponent));
    }

    /// `from_u256` on the values that carry: the limbs stay within fiat's tight bounds, and the
    /// value is the integer modulo p.
    #[test]
    fn test_from_u256_bounds() {
        let check = |bytes: [u8; 32]| {
            let element = FieldElement::from_u256(&bytes);
            for limb in element.0 {
                assert!(
                    limb <= (1 << 51),
                    "{bytes:?} has a limb out of bounds: {limb:#x}"
                );
            }
            // The integer, reduced by subtracting p while it does not borrow (twice at most)
            let mut value = bytes;
            for _ in 0..2 {
                let mut borrow = 0i16;
                let mut reduced = [0u8; 32];
                for i in 0..32 {
                    let d = i16::from(value[i]) - i16::from(MODULUS[i]) - borrow;
                    reduced[i] = u8::try_from(d.rem_euclid(256)).unwrap();
                    borrow = i16::from(d < 0);
                }
                if borrow == 0 {
                    value = reduced;
                }
            }
            assert_eq!(element.to_repr(), value, "{bytes:?}");
        };
        let mut top = [0; 32];
        top[31] = 0x80;
        let mut p_minus_one = MODULUS;
        p_minus_one[0] -= 1;
        for bytes in [[0xff; 32], MODULUS, [0; 32], top, p_minus_one] {
            check(bytes);
        }
        for k in 0..64u8 {
            let mut x = [0xff; 32];
            x[0] = 0xff - k;
            check(x);
            let mut y = MODULUS;
            y[0] += k.min(18);
            check(y);
            let mut z = [0xff; 32];
            z[31] = 0x7f;
            z[0] = 0xff - k;
            check(z);
        }
        // 2 ** 255 is 19, 2 ** 256 - 1 is 37
        assert_eq!(FieldElement::from_u256(&top), FieldElement::from(19u8));
        assert_eq!(
            FieldElement::from_u256(&[0xff; 32]),
            FieldElement::from(37u8)
        );
    }

    /// Two representations of one value are one value: p and zero, p + 1 and one.
    #[test]
    fn test_redundant_representations() {
        // p's limbs are all ones but the first: a valid tight element whose value is zero
        let p = FieldElement([LIMB_MASK - 18, LIMB_MASK, LIMB_MASK, LIMB_MASK, LIMB_MASK]);
        assert_eq!(p, FieldElement::ZERO);
        assert!(bool::from(p.is_zero()));
        assert_eq!(p.to_repr(), [0; 32]);
        assert!(!bool::from(p.is_odd()));
        let p_plus_one = FieldElement([LIMB_MASK - 17, LIMB_MASK, LIMB_MASK, LIMB_MASK, LIMB_MASK]);
        assert_eq!(p_plus_one, FieldElement::ONE);
        assert!(bool::from(p_plus_one.is_odd()));
        assert_eq!(FieldElement::ONE - FieldElement::ONE, FieldElement::ZERO);
        assert_eq!(-FieldElement::ZERO, FieldElement::ZERO);
        // from_repr refuses p and every encoding with the top bit set
        assert!(bool::from(FieldElement::from_repr(MODULUS).is_none()));
        let mut one_top = [0; 32];
        one_top[0] = 1;
        one_top[31] = 0x80;
        assert!(bool::from(FieldElement::from_repr(one_top).is_none()));
    }

    #[test]
    fn test_field() {
        ff_group_tests::prime_field::test_prime_field_bits::<_, FieldElement>(
            &mut rand_core::OsRng,
        );
    }
}
