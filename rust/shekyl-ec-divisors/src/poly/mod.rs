// Provenance: from monero-oxide's `crypto/divisors` (upstream monero-oxide/monero-oxide; the Shekyl
// fork, Shekyl-Foundation/monero-oxide), last vendored at fork commit 100473a166. First-party in
// shekyl-core since 2026-12-04; upstream changes are read and ported by review. Licence: MIT
// (LICENSE). See README.md, "Provenance".

//! A bivariate polynomial represented over `x, y` coefficients.

use alloc::boxed::Box;
use alloc::{vec, vec::Vec};
use core::ops::{Add, Mul, Neg, Rem, Sub};

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater as _};
use zeroize::{Zeroize, ZeroizeOnDrop};

use group::ff::PrimeField;

use crate::degree::DegreeBounds;

mod add_sub;
mod div_rem;
mod mul;

/// Replace `coefficients` with `leading` zeroes, the coefficients, then
/// `trailing` zeroes, and zeroize the old buffer.
///
/// The new buffer is allocated zero-filled at its final length before any
/// coefficient is copied in, so nothing reallocates once it holds them: the
/// coefficients exist in the new buffer and in the zeroized old one, and in
/// no freed copy between. This runs in time solely variable to the lengths.
fn pad_with_zeroes<F: Zeroize + PrimeField>(
    coefficients: &mut Box<[F]>,
    leading: usize,
    trailing: usize,
) {
    let held = coefficients.len();
    let mut padded = vec![F::ZERO; leading + held + trailing].into_boxed_slice();
    padded[leading..leading + held].copy_from_slice(coefficients);
    core::mem::swap(coefficients, &mut padded);
    padded.zeroize();
}

/// `zeroes` zeroes before `coefficients` (see [`pad_with_zeroes`]).
fn prepend_zeroes<F: Zeroize + PrimeField>(coefficients: &mut Box<[F]>, zeroes: usize) {
    pad_with_zeroes(coefficients, zeroes, 0);
}

/// `zeroes` zeroes after `coefficients` (see [`pad_with_zeroes`]).
fn append_zeroes<F: Zeroize + PrimeField>(coefficients: &mut Box<[F]>, zeroes: usize) {
    pad_with_zeroes(coefficients, 0, zeroes);
}

/// A structure representing a Polynomial with `x^i`, `y^i`, and `y^i * x^j` terms.
///
/// The implementation of `Zeroize` is solely intended with regard to _values_, not the structure
/// of the polynomial (the amount of coefficients).
///
/// No arithmetic is presented as correct or complete _except_ as used for the purposes of
/// constructing elliptic curve divisors via the algorithm present in this library.
#[derive(Clone, Debug, Zeroize, ZeroizeOnDrop)]
pub struct Poly<F: Zeroize + PrimeField> {
    /// `y_coefficients[i] * y^(i + 1)`
    pub y_coefficients: Box<[F]>,
    /// `yx_coefficients[i][j] * y^(i + 1) x^(j + 1)`
    pub yx_coefficients: Vec<Box<[F]>>,
    /// `x_coefficients[i] * x^(i + 1)`
    pub x_coefficients: Box<[F]>,
    /// `zero_coefficient`
    pub zero_coefficient: F,
}

impl<F: Zeroize + PrimeField> Poly<F> {
    pub(crate) fn all_coefficients_mut(&mut self) -> impl Iterator<Item = &mut F> {
        let Self {
            y_coefficients,
            yx_coefficients,
            x_coefficients,
            zero_coefficient,
        } = self;
        y_coefficients
            .iter_mut()
            .chain(yx_coefficients.iter_mut().flatten())
            .chain(x_coefficients.iter_mut())
            .chain(core::iter::once(zero_coefficient))
    }

    /// The zero polynomial.
    pub(crate) fn zero() -> Self {
        Poly {
            y_coefficients: Box::default(),
            yx_coefficients: vec![],
            x_coefficients: Box::default(),
            zero_coefficient: F::ZERO,
        }
    }

    /// If this polynomial is equal (in value, not necessarily in structure) to the zero polynomial.
    ///
    /// This runs in time solely variable to the structure of the polynomial.
    pub(crate) fn is_zero(&self) -> Choice {
        let Self {
            y_coefficients,
            yx_coefficients,
            x_coefficients,
            zero_coefficient,
        } = self;
        let all_coefficients = y_coefficients
            .iter()
            .chain(yx_coefficients.iter().flatten())
            .chain(x_coefficients.iter())
            .chain(core::iter::once(zero_coefficient));
        all_coefficients.fold(Choice::from(1u8), |accum, coeff| accum & coeff.is_zero())
    }

    /// Perform multiplication modulo `modulus`.
    ///
    /// This will NOT mutate the denominator, despite taking a mutable reference.
    ///
    /// This runs in time solely variable to the structure of the polynomials, if the
    /// modulus is not the zero polynomial.
    ///
    /// This panics when the modulus is the zero polynomial.
    // Only the reference construction, which the tests check the calculator against, multiplies.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub(crate) fn mul_mod(self, other: &Self, modulus: &mut Self) -> Self {
        (self * other) % modulus
    }

    /// Evaluate this polynomial for the specified variables.
    ///
    /// This runs in time solely variable to the structure of the polynomial.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub(crate) fn eval(&self, x: F, y: F) -> F {
        let mut res = self.zero_coefficient;
        for (pow, coeff) in self.y_coefficients.iter().scan(F::ONE, |y_pow, coeff| {
            *y_pow *= y;
            Some((*y_pow, coeff))
        }) {
            res += pow * coeff;
        }
        for (y_pow, coeffs) in self.yx_coefficients.iter().scan(F::ONE, |y_pow, coeffs| {
            *y_pow *= y;
            Some((*y_pow, coeffs))
        }) {
            for (x_pow, coeff) in coeffs.iter().scan(F::ONE, |x_pow, coeff| {
                *x_pow *= x;
                Some((*x_pow, coeff))
            }) {
                res += y_pow * x_pow * coeff;
            }
        }
        for (x_pow, coeff) in self.x_coefficients.iter().scan(F::ONE, |x_pow, coeff| {
            *x_pow *= x;
            Some((*x_pow, coeff))
        }) {
            res += x_pow * coeff;
        }
        res
    }

    /// Differentiate a polynomial by `x` and by `y`.
    ///
    /// The input polynomial MUST have no terms for any power of `y` greater than `y^1`.
    ///
    /// This runs in time solely variable to the structure of the polynomial.
    #[must_use]
    pub fn differentiate(&self) -> (Poly<F>, Poly<F>) {
        // Differentation by `x` practically involves:
        // - Dropping everything without an `x` component
        // - Shifting everything down a power of `x`
        // - Multiplying the new coefficient by the power it was prior associated with
        let diff_x = {
            let mut diff_x = Poly {
                y_coefficients: Box::default(),
                yx_coefficients: vec![],
                x_coefficients: Box::default(),
                zero_coefficient: F::ZERO,
            };
            if !self.x_coefficients.is_empty() {
                diff_x.zero_coefficient = self.x_coefficients[0];
                diff_x.x_coefficients = Box::from(&self.x_coefficients[1..]);

                let mut prior_x_power = F::ONE.double();
                for x_coeff in &mut diff_x.x_coefficients {
                    *x_coeff *= prior_x_power;
                    prior_x_power += F::ONE;
                }
            }

            if !self.yx_coefficients.is_empty() {
                debug_assert!(self.yx_coefficients.len() < 2);
                let yx_coeffs = &self.yx_coefficients[0];
                if !yx_coeffs.is_empty() {
                    diff_x.y_coefficients = vec![yx_coeffs[0]].into_boxed_slice();
                    diff_x.yx_coefficients = vec![Box::from(&yx_coeffs[1..])];

                    let mut prior_x_power = F::from(2);
                    for yx_coeff in &mut diff_x.yx_coefficients[0] {
                        *yx_coeff *= prior_x_power;
                        prior_x_power += F::ONE;
                    }
                }
            }

            diff_x
        };

        /*
          Differentation by `y` is trivial thanks to any power of `y` greater than `y^1`. It's the `y`
          coefficient as the zero coefficient, and the `y^1 x^j` coefficients as the `x` coefficients.
        */
        debug_assert!(self.y_coefficients.len() < 2);
        let diff_y = Poly {
            y_coefficients: Box::default(),
            yx_coefficients: vec![],
            x_coefficients: self
                .yx_coefficients
                .first()
                .cloned()
                .unwrap_or(Box::default()),
            zero_coefficient: self.y_coefficients.first().copied().unwrap_or(F::ZERO),
        };

        (diff_x, diff_y)
    }

    /// Drop the coefficients past the degrees a divisor is bound to.
    ///
    /// A divisor has none there, so each is zero. This is the check that it is so: it returns
    /// `None`, in variable time, if a coefficient past a bound is non-zero. It otherwise runs in
    /// time solely variable to the structure of the polynomial.
    ///
    /// What is dropped is zeroized.
    #[must_use]
    pub(crate) fn trimmed_to(mut self, bounds: DegreeBounds) -> Option<Self> {
        // A reduced divisor has a single power of `y`.
        debug_assert!(self.yx_coefficients.len() <= 1);

        // `x_coefficients[i]` is of `x^(i + 1)`, and `yx_coefficients[0][i]` of `y x^(i + 1)`
        let mut within_bounds = truncate_zero_tail(&mut self.x_coefficients, bounds.a());
        if let Some(yx) = self.yx_coefficients.first_mut() {
            within_bounds &= truncate_zero_tail(yx, bounds.b().unwrap_or(0));
        }
        // Without a bound for `B`, `B` is zero, and so is its constant term `y_coefficients[0]`
        if bounds.b().is_none() {
            within_bounds &= self
                .y_coefficients
                .iter()
                .fold(Choice::from(1u8), |zero, coeff| zero & coeff.is_zero());
        }

        bool::from(within_bounds).then_some(self)
    }
}

/// Shorten this to `len` coefficients, returning if every coefficient dropped was zero.
fn truncate_zero_tail<F: Zeroize + PrimeField>(coeffs: &mut Box<[F]>, len: usize) -> Choice {
    if coeffs.len() <= len {
        return Choice::from(1u8);
    }
    let tail_is_zero = coeffs[len..]
        .iter()
        .fold(Choice::from(1u8), |zero, coeff| zero & coeff.is_zero());
    let mut shortened = Box::from(&coeffs[..len]);
    core::mem::swap(coeffs, &mut shortened);
    shortened.zeroize();
    tail_is_zero
}

impl<F: Zeroize + PrimeField> Poly<F> {
    /// Normalize the `y^0 x^1` coefficient to `1`.
    ///
    /// This returns `None` if there is no `y^0 x^1` coefficient to normalize or if its `0`.
    ///
    /// This runs in time solely variable to the structure of the polynomial and if the `y^0 x^1`
    /// coefficient is `0`.
    #[must_use]
    pub fn normalize_x_coefficient(self) -> Option<Self> {
        let scalar = Option::<F>::from(self.x_coefficients.first()?.invert())?;
        Some(self * scalar)
    }
}
