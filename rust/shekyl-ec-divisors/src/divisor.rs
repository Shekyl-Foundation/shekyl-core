// Provenance: from monero-oxide's `crypto/divisors` (upstream monero-oxide/monero-oxide; the Shekyl
// fork, Shekyl-Foundation/monero-oxide), last vendored at fork commit 100473a166. First-party in
// shekyl-core since 2026-12-04; upstream changes are read and ported by review. Licence: MIT
// (LICENSE). See README.md, "Provenance".

use alloc::{boxed::Box, vec, vec::Vec};
use core::ops::Div;

use ff::{BatchInverter, PrimeField};
use subtle::{Choice, ConditionallySelectable, CtOption};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    barycentric::{EvaluationDomain, Interpolator},
    DivisorCurve,
};

/// The evaluations of a polynomial at each point of an [`EvaluationDomain`], in its order.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub(super) struct Evals<F: PrimeField + Zeroize>(Box<[F]>);

impl<F: PrimeField + Zeroize> Evals<F> {
    fn len(&self) -> usize {
        self.0.len()
    }

    /// The evaluations of `coeff * x + constant`.
    fn linear(coeff: F, constant: F, domain: &EvaluationDomain<F>) -> Self {
        Self(
            domain
                .points()
                .iter()
                .map(|point| (coeff * point) + constant)
                .collect(),
        )
    }

    fn constant(constant: F, domain: &EvaluationDomain<F>) -> Self {
        Self(vec![constant; domain.points().len()].into_boxed_slice())
    }
}

/// The `x` coordinate of a point a merge removes from a divisor, if that point isn't the identity.
///
/// The presence is held as the field element `1` or `0`, for the removal to be arithmetic.
#[derive(Clone, Copy, Zeroize)]
pub(super) struct Removed<F: PrimeField + Zeroize> {
    x: F,
    present: F,
}

impl<F: PrimeField + Zeroize> Removed<F> {
    pub(super) fn new(x: CtOption<F>) -> Self {
        let present = F::from(u64::from(x.is_some().unwrap_u8()));
        Self {
            x: x.unwrap_or(F::ZERO),
            present,
        }
    }

    /// `point - x` if there is a point to remove, else `1`.
    ///
    /// `point - x` is never zero for a `point` of the domain a curve's interpolator is over, as
    /// `x` is the `x` coordinate of a point on the curve and no `point` of that domain is.
    fn factor(&self, point: F) -> F {
        ((point - self.x) * self.present) + (F::ONE - self.present)
    }
}

#[allow(clippy::struct_field_names)]
#[derive(Clone, Copy, Zeroize)]
pub(super) struct SmallDivisor<F: PrimeField + Zeroize> {
    x_coefficient: F,
    zero_coefficient: F,
    y_coefficient: F,
}

impl<F> ConditionallySelectable for SmallDivisor<F>
where
    F: PrimeField + Zeroize + ConditionallySelectable,
{
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        let x_coefficient = <_>::conditional_select(&a.x_coefficient, &b.x_coefficient, choice);
        let zero_coefficient =
            <_>::conditional_select(&a.zero_coefficient, &b.zero_coefficient, choice);
        let y_coefficient = <_>::conditional_select(&a.y_coefficient, &b.y_coefficient, choice);
        SmallDivisor {
            x_coefficient,
            zero_coefficient,
            y_coefficient,
        }
    }
}

impl<F: PrimeField + Zeroize> SmallDivisor<F> {
    pub(super) fn new(x_coefficient: F, zero_coefficient: F, y_coefficient: F) -> Self {
        Self {
            x_coefficient,
            zero_coefficient,
            y_coefficient,
        }
    }
}

/// A function `f(x, y) = A(x) - yB(x)`.
///
/// `A` and `B` are represented as a sufficient amount of evaluations from them to perform
/// interpolation and recover them.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub(super) struct Divisor<F: PrimeField + Zeroize> {
    a: Evals<F>,
    b: Evals<F>,
}

impl<F: PrimeField + Zeroize> Div<Evals<F>> for Divisor<F> {
    type Output = Self;

    fn div(mut self, mut rhs: Evals<F>) -> Self::Output {
        debug_assert_eq!(self.a.len(), self.b.len());
        debug_assert_eq!(self.a.len(), rhs.len());

        // Batch inversion leaves a zero as zero, which would silently yield a wrong quotient
        debug_assert!(rhs.0.iter().all(|denom| !bool::from(denom.is_zero())));
        {
            let mut scratch = Zeroizing::new(vec![F::ZERO; rhs.len()]);
            BatchInverter::invert_with_external_scratch(&mut rhs.0, &mut scratch);
        }
        for ((a, b), denom) in self.a.0.iter_mut().zip(self.b.0.iter_mut()).zip(&rhs.0) {
            *a *= denom;
            *b *= denom;
        }
        self
    }
}

impl<F: PrimeField + Zeroize> Divisor<F> {
    /// The evaluations of `x^3 + a x + b`.
    pub(super) fn compute_modulus(a: F, b: F, domain: &EvaluationDomain<F>) -> Evals<F> {
        Evals(
            domain
                .points()
                .iter()
                .map(|x| ((x.square() + a) * x) + b)
                .collect(),
        )
    }

    pub(super) fn from_small(small: SmallDivisor<F>, domain: &EvaluationDomain<F>) -> Self {
        let SmallDivisor {
            x_coefficient,
            zero_coefficient,
            y_coefficient,
        } = small;
        let a = Evals::linear(x_coefficient, zero_coefficient, domain);
        let b = Evals::constant(y_coefficient, domain);
        Self { a, b }
    }

    fn ab(&self, i: usize) -> (F, F) {
        let a = self.a.0[i];
        let b = self.b.0[i];
        (a, b)
    }

    fn ab_mut(&mut self, i: usize) -> (&mut F, &mut F) {
        let a = &mut self.a.0[i];
        let b = &mut self.b.0[i];
        (a, b)
    }

    fn mul_mod(mut self, rhs: &Self, modulus: &Evals<F>) -> Self {
        debug_assert_eq!(self.a.len(), rhs.a.len());
        debug_assert_eq!(self.b.len(), rhs.b.len());
        debug_assert_eq!(self.a.len(), self.b.len());

        let len = self.a.len();

        // f1 * f2 = A1A2 - y(A1B2 + A2B1) + y^2 B1B2
        // f1 * f2 = A1A2 - y(A1B2 + A2B1) + (x^3 + ax + b) B1B2
        // (A1+B1)(A2+B2)
        // A1A2 + A1B2 + B1A2 + B1B2
        for i in 0..len {
            let modulus = modulus.0[i];
            let (a1, b1) = self.ab_mut(i);
            let (a2, b2) = rhs.ab(i);
            let a1a2 = *a1 * a2;
            let b1b2 = *b1 * b2;
            // (A1+B1)(A2+B2)
            let cross = (*a1 + *b1) * (a2 + b2);
            let b = cross - (a1a2 + b1b2);
            let a = a1a2 + (b1b2 * modulus);
            *a1 = a;
            *b1 = b;
        }
        self
    }

    /// Remove 2 points by dividing by `(x - x1) * (x - x2)`.
    fn remove_diff(self, removed: [Removed<F>; 2], domain: &EvaluationDomain<F>) -> Self {
        debug_assert_eq!(self.a.len(), self.b.len());
        debug_assert_eq!(self.a.len(), domain.points().len());

        let [x1, x2] = removed;
        self / Evals(
            domain
                .points()
                .iter()
                .map(|point| x1.factor(*point) * x2.factor(*point))
                .collect(),
        )
    }

    pub(super) fn merge(
        divisors: [Self; 2],
        small: SmallDivisor<F>,
        removed: [Removed<F>; 2],
        modulus: &Evals<F>,
        domain: &EvaluationDomain<F>,
    ) -> Self {
        let [d0, d1] = divisors;
        let line = Self::from_small(small, domain);
        let numerator = d0.mul_mod(&d1, modulus).mul_mod(&line, modulus);
        numerator.remove_diff(removed, domain)
    }

    /// The coefficients of `A` and of `B`, each with its leading coefficient _last_.
    pub(super) fn interpolate<C: DivisorCurve<FieldElement = F>>(
        &self,
        interpolator: &Interpolator<C>,
    ) -> [Zeroizing<Vec<F>>; 2] {
        [
            interpolator.interpolate(&self.a.0),
            interpolator.interpolate(&self.b.0),
        ]
    }
}
