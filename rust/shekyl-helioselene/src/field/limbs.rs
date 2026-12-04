// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The integers HelioseleneField is built on: 64-bit limbs, 128-bit products.
//!
//! This replaces crypto-bigint 0.5 (CA-1). It carries the names, signatures and carry conventions
//! of the crypto-bigint 0.5.5 items `verified/` was written against (`Limb`, `Word`, `U128`,
//! `U256`, `adc`, `sbb`, `mac`, `mul_wide`, `square_wide`), so the verified functions read the same
//! as Veridise's proofs. Each item says which crypto-bigint item it stands for, and where its
//! behaviour is fixed by that item, it does what that item does:
//! - `sbb` returns a borrow of 0 or `Limb::MAX`, and takes one in;
//! - `adc` and `mac` return a carry of 0 or 1, and a full high limb respectively;
//! - `==` on a `Limb` or a `Uint` is constant-time, as crypto-bigint's `PartialEq` is.
//!
//! Two things differ from crypto-bigint, both on purpose:
//! - A limb is 64 bits on every target. crypto-bigint 0.5 used 32-bit limbs on 32-bit targets.
//!   The verified code counts limbs (`U256::LIMBS`) rather than assuming a width, so it is the
//!   same code either way.
//! - `conditional_select` builds its mask through `shekyl-ct-barrier`, as `verified/`'s own masks
//!   do, so the optimizer cannot see that the mask is 0 or all-ones.
//!
//! Only what `HelioseleneField` reads is here.

#![allow(clippy::as_conversions, clippy::cast_possible_truncation)]

use core::{
    fmt,
    ops::{BitAnd, BitOr, BitXor, Not, Shl, Shr},
};

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

/// A limb's integer (crypto-bigint's `Word` on a 64-bit target).
pub(crate) type Word = u64;
/// Twice a limb, for products and carries (crypto-bigint's `WideWord`).
type WideWord = u128;

/// One limb (crypto-bigint's `Limb`).
#[derive(Clone, Copy, Default)]
#[repr(transparent)]
pub(crate) struct Limb(pub(crate) Word);

impl Limb {
    pub(crate) const ZERO: Self = Limb(0);
    pub(crate) const ONE: Self = Limb(1);
    pub(crate) const MAX: Self = Limb(Word::MAX);
    /// The bits in a limb, as a `usize` as crypto-bigint's is.
    pub(crate) const BITS: usize = 64;

    /// `self + rhs + carry`: the low limb, and the carry (0 or 1).
    #[inline(always)]
    pub(crate) const fn adc(self, rhs: Limb, carry: Limb) -> (Limb, Limb) {
        let ret = (self.0 as WideWord) + (rhs.0 as WideWord) + (carry.0 as WideWord);
        (Limb(ret as Word), Limb((ret >> Self::BITS) as Word))
    }

    /// `self - (rhs + borrow)`, where only the borrow's top bit is read: the low limb, and the
    /// borrow (0 or `Limb::MAX`).
    #[inline(always)]
    pub(crate) const fn sbb(self, rhs: Limb, borrow: Limb) -> (Limb, Limb) {
        let borrow = (borrow.0 >> (Self::BITS - 1)) as WideWord;
        let ret = (self.0 as WideWord).wrapping_sub((rhs.0 as WideWord) + borrow);
        (Limb(ret as Word), Limb((ret >> Self::BITS) as Word))
    }

    /// `self + (b * c) + carry`: the low limb, and the high limb. It cannot overflow:
    /// `(2^64 - 1) + (2^64 - 1)^2 + (2^64 - 1) = 2^128 - 1`.
    #[inline(always)]
    pub(crate) const fn mac(self, b: Limb, c: Limb, carry: Limb) -> (Limb, Limb) {
        let ret =
            (self.0 as WideWord) + ((b.0 as WideWord) * (c.0 as WideWord)) + (carry.0 as WideWord);
        (Limb(ret as Word), Limb((ret >> Self::BITS) as Word))
    }

    #[inline(always)]
    pub(crate) const fn wrapping_add(&self, rhs: Self) -> Self {
        Limb(self.0.wrapping_add(rhs.0))
    }

    #[inline(always)]
    pub(crate) const fn wrapping_neg(self) -> Self {
        Limb(self.0.wrapping_neg())
    }
}

impl ConstantTimeEq for Limb {
    #[inline(always)]
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for Limb {
    #[inline(always)]
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}
impl Eq for Limb {}

impl fmt::Debug for Limb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Limb(0x{:016X})", self.0)
    }
}

impl BitAnd for Limb {
    type Output = Limb;
    #[inline(always)]
    fn bitand(self, rhs: Self) -> Limb {
        Limb(self.0 & rhs.0)
    }
}
impl BitOr for Limb {
    type Output = Limb;
    #[inline(always)]
    fn bitor(self, rhs: Self) -> Limb {
        Limb(self.0 | rhs.0)
    }
}
impl BitXor for Limb {
    type Output = Limb;
    #[inline(always)]
    fn bitxor(self, rhs: Self) -> Limb {
        Limb(self.0 ^ rhs.0)
    }
}
impl Not for Limb {
    type Output = Limb;
    #[inline(always)]
    fn not(self) -> Limb {
        Limb(!self.0)
    }
}
/// A shift by a public amount, below `Limb::BITS`.
impl Shl<usize> for Limb {
    type Output = Limb;
    #[inline(always)]
    fn shl(self, rhs: usize) -> Limb {
        Limb(self.0 << rhs)
    }
}
/// A shift by a public amount, below `Limb::BITS`.
impl Shr<usize> for Limb {
    type Output = Limb;
    #[inline(always)]
    fn shr(self, rhs: usize) -> Limb {
        Limb(self.0 >> rhs)
    }
}

/// An unsigned integer of `LIMBS` limbs, least significant first (crypto-bigint's `Uint`).
#[derive(Clone, Copy)]
pub(crate) struct Uint<const LIMBS: usize> {
    limbs: [Limb; LIMBS],
}

/// crypto-bigint's `U128`.
pub(crate) type U128 = Uint<2>;
/// crypto-bigint's `U256`.
pub(crate) type U256 = Uint<4>;

impl<const LIMBS: usize> Uint<LIMBS> {
    pub(crate) const LIMBS: usize = LIMBS;
    pub(crate) const ZERO: Self = Self {
        limbs: [Limb::ZERO; LIMBS],
    };
    pub(crate) const ONE: Self = {
        let mut limbs = [Limb::ZERO; LIMBS];
        limbs[0] = Limb::ONE;
        Self { limbs }
    };

    pub(crate) const fn from_u8(n: u8) -> Self {
        Self::from_u64(n as u64)
    }

    pub(crate) const fn from_u64(n: u64) -> Self {
        let mut limbs = [Limb::ZERO; LIMBS];
        limbs[0] = Limb(n);
        Self { limbs }
    }

    /// From big-endian hex of exactly `LIMBS * 16` digits. For constants: in a `const` it fails
    /// the build on anything else.
    pub(crate) const fn from_be_hex(hex: &str) -> Self {
        let hex = hex.as_bytes();
        assert!(
            hex.len() == LIMBS * 16,
            "the hex is not of this integer's width"
        );
        let mut limbs = [Limb::ZERO; LIMBS];
        let mut i = 0;
        while i < hex.len() {
            let digit = (match hex[i] {
                b @ b'0'..=b'9' => b - b'0',
                b @ b'a'..=b'f' => b - b'a' + 10,
                b @ b'A'..=b'F' => b - b'A' + 10,
                _ => panic!("not a hex digit"),
            }) as Word;
            // digit `i` from the left is bits 4 * (len - 1 - i) and up
            let bit = 4 * (hex.len() - 1 - i);
            limbs[bit / Limb::BITS].0 |= digit << (bit % Limb::BITS);
            i += 1;
        }
        Self { limbs }
    }

    /// From exactly `LIMBS * 8` little-endian bytes; panics on any other length.
    pub(crate) fn from_le_slice(bytes: &[u8]) -> Self {
        assert_eq!(
            bytes.len(),
            LIMBS * 8,
            "the slice is not of this integer's width"
        );
        let mut limbs = [Limb::ZERO; LIMBS];
        for (limb, chunk) in limbs.iter_mut().zip(bytes.chunks_exact(8)) {
            let mut word = [0; 8];
            word.copy_from_slice(chunk);
            limb.0 = Word::from_le_bytes(word);
        }
        Self { limbs }
    }

    #[inline(always)]
    pub(crate) const fn as_limbs(&self) -> &[Limb; LIMBS] {
        &self.limbs
    }

    #[inline(always)]
    pub(crate) fn as_limbs_mut(&mut self) -> &mut [Limb; LIMBS] {
        &mut self.limbs
    }

    /// `self + rhs + carry`, and the carry out (0 or 1).
    #[inline(always)]
    pub(crate) const fn adc(&self, rhs: &Self, mut carry: Limb) -> (Self, Limb) {
        let mut limbs = [Limb::ZERO; LIMBS];
        let mut i = 0;
        while i < LIMBS {
            (limbs[i], carry) = self.limbs[i].adc(rhs.limbs[i], carry);
            i += 1;
        }
        (Self { limbs }, carry)
    }

    /// `self - (rhs + borrow)`, and the borrow out (0 or `Limb::MAX`).
    #[inline(always)]
    pub(crate) const fn sbb(&self, rhs: &Self, mut borrow: Limb) -> (Self, Limb) {
        let mut limbs = [Limb::ZERO; LIMBS];
        let mut i = 0;
        while i < LIMBS {
            (limbs[i], borrow) = self.limbs[i].sbb(rhs.limbs[i], borrow);
            i += 1;
        }
        (Self { limbs }, borrow)
    }

    #[inline(always)]
    pub(crate) const fn wrapping_add(&self, rhs: &Self) -> Self {
        self.adc(rhs, Limb::ZERO).0
    }

    #[inline(always)]
    pub(crate) const fn wrapping_sub(&self, rhs: &Self) -> Self {
        self.sbb(rhs, Limb::ZERO).0
    }

    /// The full product, as `(low, high)` (crypto-bigint's schoolbook `mul_wide`).
    #[inline(always)]
    pub(crate) const fn mul_wide(&self, rhs: &Self) -> (Self, Self) {
        let mut lo = Self::ZERO;
        let mut hi = Self::ZERO;
        let mut i = 0;
        while i < LIMBS {
            let mut j = 0;
            let mut carry = Limb::ZERO;
            while j < LIMBS {
                let k = i + j;
                if k >= LIMBS {
                    (hi.limbs[k - LIMBS], carry) =
                        hi.limbs[k - LIMBS].mac(self.limbs[i], rhs.limbs[j], carry);
                } else {
                    (lo.limbs[k], carry) = lo.limbs[k].mac(self.limbs[i], rhs.limbs[j], carry);
                }
                j += 1;
            }
            if i + j >= LIMBS {
                hi.limbs[i + j - LIMBS] = carry;
            } else {
                lo.limbs[i + j] = carry;
            }
            i += 1;
        }
        (lo, hi)
    }

    /// The square, as `(low, high)`: each cross product once, doubled, then the diagonal
    /// (crypto-bigint's `square_wide`).
    #[inline(always)]
    pub(crate) const fn square_wide(&self) -> (Self, Self) {
        let mut lo = Self::ZERO;
        let mut hi = Self::ZERO;

        let mut i = 1;
        while i < LIMBS {
            let mut j = 0;
            let mut carry = Limb::ZERO;
            while j < i {
                let k = i + j;
                if k >= LIMBS {
                    (hi.limbs[k - LIMBS], carry) =
                        hi.limbs[k - LIMBS].mac(self.limbs[i], self.limbs[j], carry);
                } else {
                    (lo.limbs[k], carry) = lo.limbs[k].mac(self.limbs[i], self.limbs[j], carry);
                }
                j += 1;
            }
            if (2 * i) < LIMBS {
                lo.limbs[2 * i] = carry;
            } else {
                hi.limbs[2 * i - LIMBS] = carry;
            }
            i += 1;
        }

        // Double the cross products: shift (lo, hi) left by one
        let top = lo.limbs[LIMBS - 1].0 >> (Limb::BITS - 1);
        lo = lo.shl_vartime(1);
        hi = hi.shl_vartime(1);
        hi.limbs[0].0 |= top;

        // Add the diagonal
        let mut carry = Limb::ZERO;
        let mut i = 0;
        while i < LIMBS {
            if (i * 2) < LIMBS {
                (lo.limbs[i * 2], carry) = lo.limbs[i * 2].mac(self.limbs[i], self.limbs[i], carry);
            } else {
                (hi.limbs[i * 2 - LIMBS], carry) =
                    hi.limbs[i * 2 - LIMBS].mac(self.limbs[i], self.limbs[i], carry);
            }
            if (i * 2 + 1) < LIMBS {
                (lo.limbs[i * 2 + 1], carry) = lo.limbs[i * 2 + 1].adc(Limb::ZERO, carry);
            } else {
                (hi.limbs[i * 2 + 1 - LIMBS], carry) =
                    hi.limbs[i * 2 + 1 - LIMBS].adc(Limb::ZERO, carry);
            }
            i += 1;
        }

        (lo, hi)
    }

    /// `self << n`, variable-time in `n` only, which every caller fixes.
    #[inline(always)]
    pub(crate) const fn shl_vartime(&self, n: usize) -> Self {
        let mut limbs = [Limb::ZERO; LIMBS];
        if n >= Limb::BITS * LIMBS {
            return Self { limbs };
        }
        let whole = n / Limb::BITS;
        let rem = n % Limb::BITS;
        let mut i = whole;
        while i < LIMBS {
            let mut limb = self.limbs[i - whole].0 << rem;
            if (rem != 0) && (i > whole) {
                limb |= self.limbs[i - whole - 1].0 >> (Limb::BITS - rem);
            }
            limbs[i] = Limb(limb);
            i += 1;
        }
        Self { limbs }
    }

    /// `self >> n`, variable-time in `n` only, which every caller fixes.
    #[inline(always)]
    pub(crate) const fn shr_vartime(&self, n: usize) -> Self {
        let mut limbs = [Limb::ZERO; LIMBS];
        if n >= Limb::BITS * LIMBS {
            return Self { limbs };
        }
        let whole = n / Limb::BITS;
        let rem = n % Limb::BITS;
        let mut i = 0;
        while i < LIMBS - whole {
            let mut limb = self.limbs[i + whole].0 >> rem;
            if (rem != 0) && (i + whole + 1 < LIMBS) {
                limb |= self.limbs[i + whole + 1].0 << (Limb::BITS - rem);
            }
            limbs[i] = Limb(limb);
            i += 1;
        }
        Self { limbs }
    }

    /// The position of the highest set bit, plus one. Variable-time; read only by
    /// `debug_assertions` checks, so a release build does not compile it.
    #[cfg(any(test, debug_assertions))]
    pub(crate) const fn bits(&self) -> usize {
        let mut i = LIMBS;
        while i > 0 {
            i -= 1;
            if self.limbs[i].0 != 0 {
                return (i * Limb::BITS)
                    + (Limb::BITS - (self.limbs[i].0.leading_zeros() as usize));
            }
        }
        0
    }

    /// Little-endian bytes. A `Vec`-free copy for each width `HelioseleneField` reads.
    fn write_le_bytes(&self, out: &mut [u8]) {
        for (chunk, limb) in out.chunks_exact_mut(8).zip(self.limbs.iter()) {
            chunk.copy_from_slice(&limb.0.to_le_bytes());
        }
    }

    /// The limbs as words, least significant first.
    #[cfg(test)]
    pub(crate) const fn to_words(self) -> [Word; LIMBS] {
        let mut words = [0; LIMBS];
        let mut i = 0;
        while i < LIMBS {
            words[i] = self.limbs[i].0;
            i += 1;
        }
        words
    }
}

impl U256 {
    pub(crate) fn to_le_bytes(self) -> [u8; 32] {
        let mut out = [0; 32];
        self.write_le_bytes(&mut out);
        out
    }
}

impl<const LIMBS: usize> Default for Uint<LIMBS> {
    fn default() -> Self {
        Self::ZERO
    }
}

impl<const LIMBS: usize> From<u8> for Uint<LIMBS> {
    fn from(n: u8) -> Self {
        Self::from_u8(n)
    }
}
impl<const LIMBS: usize> From<u16> for Uint<LIMBS> {
    fn from(n: u16) -> Self {
        Self::from_u64(n.into())
    }
}
impl<const LIMBS: usize> From<u32> for Uint<LIMBS> {
    fn from(n: u32) -> Self {
        Self::from_u64(n.into())
    }
}
impl<const LIMBS: usize> From<u64> for Uint<LIMBS> {
    fn from(n: u64) -> Self {
        Self::from_u64(n)
    }
}

impl<const LIMBS: usize> ConstantTimeEq for Uint<LIMBS> {
    #[inline(always)]
    fn ct_eq(&self, other: &Self) -> Choice {
        let mut acc = 0;
        for i in 0..LIMBS {
            acc |= self.limbs[i].0 ^ other.limbs[i].0;
        }
        acc.ct_eq(&0)
    }
}

impl<const LIMBS: usize> ConditionallySelectable for Uint<LIMBS> {
    #[inline(always)]
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        // 0 or all-ones, opaque to the optimizer
        let mask =
            shekyl_ct_barrier::value_barrier_u64(Word::from(choice.unwrap_u8()).wrapping_neg());
        let mut limbs = [Limb::ZERO; LIMBS];
        for i in 0..LIMBS {
            limbs[i] = Limb(a.limbs[i].0 ^ (mask & (a.limbs[i].0 ^ b.limbs[i].0)));
        }
        Self { limbs }
    }
}

/// Constant-time, as crypto-bigint's is.
impl<const LIMBS: usize> PartialEq for Uint<LIMBS> {
    #[inline(always)]
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}
impl<const LIMBS: usize> Eq for Uint<LIMBS> {}

/// `Uint(0x…)`, big-endian hex, as crypto-bigint prints it.
impl<const LIMBS: usize> fmt::Debug for Uint<LIMBS> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Uint(0x")?;
        for limb in self.limbs.iter().rev() {
            write!(f, "{:016X}", limb.0)?;
        }
        write!(f, ")")
    }
}

impl<const LIMBS: usize> Zeroize for Uint<LIMBS> {
    fn zeroize(&mut self) {
        for limb in &mut self.limbs {
            limb.0.zeroize();
        }
    }
}

#[cfg(test)]
pub(crate) mod reference {
    //! A plain reference for the tests: `a mod m` by shift-and-subtract, one bit at a time.
    //! Variable-time and slow, and independent of every function above but `sbb`.
    use super::*;

    /// `(lo, hi) mod m`, for any 512-bit `(lo, hi)` and a non-zero `m`.
    pub(crate) fn rem_wide(lo: U256, hi: U256, m: &U256) -> U256 {
        let mut r = U256::ZERO;
        for bit in (0..512).rev() {
            let top = r.as_limbs()[U256::LIMBS - 1].0 >> (Limb::BITS - 1);
            r = r.shl_vartime(1);
            let src = if bit >= 256 { &hi } else { &lo };
            let b = bit % 256;
            r.as_limbs_mut()[0].0 |= (src.as_limbs()[b / Limb::BITS].0 >> (b % Limb::BITS)) & 1;
            // r < 2m before this subtraction, with `top` its 257th bit
            let (d, borrow) = r.sbb(m, Limb::ZERO);
            if (top == 1) || (borrow.0 == 0) {
                r = d;
            }
        }
        r
    }

    #[test]
    fn rem_wide_small() {
        let m = U256::from_u64(1_000_003);
        let lo =
            U256::from_be_hex("0000000000000000000000000000000000000000000000000000000123456789");
        assert_eq!(
            rem_wide(lo, U256::ZERO, &m),
            U256::from_u64(0x1_2345_6789 % 1_000_003)
        );
        // 2^256 mod m, by repeated doubling
        let mut want = 1u64;
        for _ in 0..256 {
            want = (want * 2) % 1_000_003;
        }
        assert_eq!(rem_wide(U256::ZERO, U256::ONE, &m), U256::from_u64(want));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_u128(x: U128) -> u128 {
        u128::from(x.as_limbs()[0].0) | (u128::from(x.as_limbs()[1].0) << 64)
    }
    fn from_u128(x: u128) -> U128 {
        let mut r = U128::ZERO;
        r.as_limbs_mut()[0] = Limb(x as u64);
        r.as_limbs_mut()[1] = Limb((x >> 64) as u64);
        r
    }

    /// The two-limb integer against `u128`, the oracle the language gives.
    #[test]
    fn u128_against_the_language() {
        let mut x = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210u128;
        let mut values = [0u128; 1000];
        values[..8].copy_from_slice(&[
            0,
            1,
            2,
            u128::MAX,
            u128::MAX - 1,
            1 << 64,
            (1 << 64) - 1,
            1 << 127,
        ]);
        for value in &mut values[8..] {
            // xorshift128 on the u128, enough spread for a check
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *value = x;
        }
        for &a in &values {
            for &b in values.iter().step_by(7) {
                let (ua, ub) = (from_u128(a), from_u128(b));
                assert_eq!(to_u128(ua.wrapping_add(&ub)), a.wrapping_add(b));
                assert_eq!(to_u128(ua.wrapping_sub(&ub)), a.wrapping_sub(b));
                let (_, borrow) = ua.sbb(&ub, Limb::ZERO);
                assert_eq!(borrow.0, if a < b { Word::MAX } else { 0 });
                let (_, carry) = ua.adc(&ub, Limb::ZERO);
                assert_eq!(carry.0, u64::from(a.checked_add(b).is_none()));
                let (lo, hi) = ua.mul_wide(&ub);
                let want = u128::from(a as u64) * u128::from(b as u64);
                if (a >> 64 == 0) && (b >> 64 == 0) {
                    assert_eq!(to_u128(lo), want);
                    assert_eq!(to_u128(hi), 0);
                }
                assert_eq!(to_u128(lo), a.wrapping_mul(b));
                assert_eq!(ua == ub, a == b);
                assert_eq!(bool::from(ua.ct_eq(&ub)), a == b);
                for c in [0u8, 1] {
                    let s = U128::conditional_select(&ua, &ub, Choice::from(c));
                    assert_eq!(to_u128(s), if c == 1 { b } else { a });
                }
            }
            for n in [0, 1, 7, 63, 64, 65, 100, 127, 128, 200] {
                assert_eq!(
                    to_u128(from_u128(a).shl_vartime(n)),
                    a.checked_shl(n as u32).unwrap_or(0)
                );
                assert_eq!(
                    to_u128(from_u128(a).shr_vartime(n)),
                    a.checked_shr(n as u32).unwrap_or(0)
                );
            }
            assert_eq!(from_u128(a).bits(), 128 - a.leading_zeros() as usize);
            let (lo, hi) = from_u128(a).square_wide();
            assert_eq!((lo, hi), from_u128(a).mul_wide(&from_u128(a)));
        }
    }

    /// Four limbs: the square against the product, the product against the reference reduction,
    /// the encodings against each other.
    #[test]
    fn u256_square_mul_encodings() {
        let mut seed = [7u8; 32];
        for round in 0..2000u32 {
            for (i, b) in seed.iter_mut().enumerate() {
                *b = b
                    .wrapping_mul(31)
                    .wrapping_add((i as u8) ^ (round as u8))
                    .rotate_left(3);
            }
            let a = U256::from_le_slice(&seed);
            assert_eq!(a.square_wide(), a.mul_wide(&a));
            assert_eq!(a.to_le_bytes(), seed);
            let mut be = [0u8; 64];
            for (i, byte) in seed.iter().rev().enumerate() {
                let hex = b"0123456789abcdef";
                be[2 * i] = hex[usize::from(byte >> 4)];
                be[2 * i + 1] = hex[usize::from(byte & 0xf)];
            }
            assert_eq!(U256::from_be_hex(core::str::from_utf8(&be).unwrap()), a);
            let m = U256::from_be_hex(
                "7ffffffffffffffffffffffffffffffff735481d1969f317f9850b68df11df53",
            );
            let b = U256::from_le_slice(&seed.map(|x| x.rotate_left(1)));
            let (lo, hi) = a.mul_wide(&b);
            // (a * b) mod m, both ways: the wide product, and the reduced operands' product
            let (ra, rb) = (
                reference::rem_wide(a, U256::ZERO, &m),
                reference::rem_wide(b, U256::ZERO, &m),
            );
            let (rlo, rhi) = ra.mul_wide(&rb);
            assert_eq!(
                reference::rem_wide(lo, hi, &m),
                reference::rem_wide(rlo, rhi, &m)
            );
        }
        assert_eq!(U256::from_u8(3).shl_vartime(66).to_words(), [0, 12, 0, 0]);
        assert_eq!(U256::ONE.shl_vartime(255).shr_vartime(255), U256::ONE);
        assert_eq!(U256::ZERO.bits(), 0);
        assert_eq!(U256::ONE.shl_vartime(200).bits(), 201);
    }
}
