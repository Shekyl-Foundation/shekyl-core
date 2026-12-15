// Provenance: from monero-oxide's `crypto/divisors` (upstream monero-oxide/monero-oxide; the Shekyl
// fork, Shekyl-Foundation/monero-oxide), last vendored at fork commit 100473a166. First-party in
// shekyl-core since 2026-12-04; upstream changes are read and ported by review. Licence: MIT
// (LICENSE). See README.md, "Provenance".

#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]
#![cfg_attr(not(feature = "std"), no_std)]
#![deny(missing_docs, unsafe_code)]
#![allow(non_snake_case)]

extern crate alloc;
use alloc::{boxed::Box, vec, vec::Vec};
use core::ops::Add as _;

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater as _, CtOption};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use group::{
    ff::{BatchInvert as _, Field as _, PrimeField, PrimeFieldBits},
    Group,
};

mod barycentric;
pub use barycentric::Interpolator;

mod divisor;
use divisor::{Divisor, Removed, SmallDivisor};

mod degree;
use degree::DegreeBounds;

mod ec;
pub use ec::{Projective, XyPoint};

mod poly;
pub use poly::Poly;

#[cfg(any(test, feature = "testing"))]
mod reference;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

#[cfg(test)]
mod tests;

/// The amount of points the divisor of a scalar multiplication on this curve interpolates.
///
/// One for `-(s * G)`, and one for each bit of the scalar's decomposition.
pub(crate) fn scalar_mul_point_count<C: DivisorCurve>() -> usize {
    usize::try_from(C::Scalar::NUM_BITS).expect("the scalar field's bit length fits in usize") + 1
}

/// A curve usable with this library.
pub trait DivisorCurve: Group + ConstantTimeEq + ConditionallySelectable + Zeroize {
    /// An element of the field this curve is defined over.
    type FieldElement: Zeroize + PrimeField + ConditionallySelectable;
    /// A point for which it's sufficiently efficient to retrieve the affine coordinates.
    type XyPoint: XyPoint<Self::FieldElement> + From<Self>;

    /// The A in the curve equation `y^2 = x^3 + A x + B`.
    fn a() -> Self::FieldElement;
    /// The B in the curve equation `y^2 = x^3 + A x + B`.
    fn b() -> Self::FieldElement;

    /// The interpolator for a scalar multiplication's divisor, [`Interpolator::for_scalar_mul`],
    /// built once.
    ///
    /// The same value in every feature set. A `no_std` build does not rebuild it per call.
    fn interpolator_for_scalar_mul() -> &'static Interpolator<Self>;

    /// Convert a point to its affine coordinates.
    ///
    /// Returns `None` if passed the point at infinity.
    ///
    /// This function may run in time variable to if the point is the identity.
    fn to_xy(point: Self) -> Option<(Self::FieldElement, Self::FieldElement)>;
}

type Xy<C> = (
    <C as DivisorCurve>::FieldElement,
    <C as DivisorCurve>::FieldElement,
);
type Denom<C> = [Removed<<C as DivisorCurve>::FieldElement>; 2];
/// A line, and the points the merge it is for removes.
type LineAndDenom<C> = (SmallDivisor<<C as DivisorCurve>::FieldElement>, Denom<C>);

struct LineArgs<C: DivisorCurve> {
    /// The `b` to use when calculating the line.
    ///
    /// This will be distinct if the points would otherwise share an `x` coordinate.
    b: C::XyPoint,
    /// If both points were the identity point.
    both_are_identity: Choice,
    /// If one point was the identity, or the points were additive inverses, and the single `x`
    /// coordinate between the two if so.
    one_is_identity_or_additive_inverses: (Choice, C::FieldElement),
}

/// Prepare points to calculate their lines.
fn line_args<C: DivisorCurve>(
    a: C::XyPoint,
    b: C::XyPoint,
    a_x: C::FieldElement,
    b_x: C::FieldElement,
    gen: &C::XyPoint,
) -> LineArgs<C> {
    let a_is_identity = a.is_identity();
    let b_is_identity = b.is_identity();

    let both_are_identity = a_is_identity & b_is_identity;

    let one_is_identity = a_is_identity | b_is_identity;
    let additive_inverses = a.ct_eq(&-b);
    let one_is_identity_or_additive_inverses = one_is_identity | additive_inverses;
    let one_is_identity_or_additive_inverses = (
        one_is_identity_or_additive_inverses,
        <_>::conditional_select(&a_x, &b_x, a.is_identity()),
    );

    let a = <_>::conditional_select(&a, gen, a_is_identity);
    let b = <_>::conditional_select(&b, gen, b_is_identity);
    let b = <_>::conditional_select(&b, &a.double(), additive_inverses);
    let b = <_>::conditional_select(&b, &-a.double(), a.ct_eq(&b));

    LineArgs {
        b,
        both_are_identity,
        one_is_identity_or_additive_inverses,
    }
}

/// Computes all (slope, intercept) pairs, batching inverses.
///
/// This will have undefined behavior if two points sharing an `x` coordinate is passed in.
fn slopes_and_intercepts<C: DivisorCurve>(
    a: Vec<Xy<C>>,
    b: &[C::XyPoint],
) -> Vec<(C::FieldElement, C::FieldElement)> {
    debug_assert_eq!(a.len(), b.len());
    let b: Vec<Xy<C>> = C::XyPoint::batch_to_xy(b);
    let mut diffs = a
        .iter()
        .zip(b.iter())
        .map(|(a, b)| {
            let (ax, bx) = (a.0, b.0);
            bx - ax
        })
        .collect::<Vec<_>>();

    (&mut diffs).batch_invert();

    a.into_iter()
        .zip(b)
        .zip(diffs)
        .map(|((a, b), inv_diff)| {
            let (ax, ay) = a;
            let (bx, by) = b;

            let slope = (by - ay) * inv_diff;
            let intercept = by - (slope * bx);
            debug_assert!(bool::from((ay - (slope * ax) - intercept).is_zero()));
            debug_assert!(bool::from((by - (slope * bx) - intercept).is_zero()));
            (slope, intercept)
        })
        .collect()
}

/// Complete calculation of a line from its arguments and the (potentitally stubbed)
/// slope/intercept.
fn finish_line<F: PrimeField + Zeroize>(
    slope: F,
    intercept: F,
    both_are_identity: Choice,
    one_is_identity_or_additive_inverses: (Choice, F),
) -> SmallDivisor<F> {
    // y - slope x - intercept
    let mut res = SmallDivisor::new(-slope, -intercept, F::ONE);
    // `x - x`, where the first `x` is the coefficient and the second `x` is a constant of the `x`
    // coordinate present within this pair of points
    let (one_is_identity_or_additive_inverses, constant_term) =
        one_is_identity_or_additive_inverses;
    res = <_>::conditional_select(
        &res,
        &SmallDivisor::new(F::ONE, -constant_term, F::ZERO),
        one_is_identity_or_additive_inverses,
    );
    // 1
    <_>::conditional_select(
        &res,
        &SmallDivisor::new(F::ZERO, F::ONE, F::ZERO),
        both_are_identity,
    )
}

/// Computes all lines required to construct a divisor, batching expensive operations.
fn lines_and_denoms<C: DivisorCurve>(points: &[C::XyPoint]) -> Zeroizing<Vec<LineAndDenom<C>>> {
    // All the pairs of points from which lines will be created
    let pairs = {
        let mut pairs = Vec::<[C::XyPoint; 2]>::with_capacity(points.len());
        let mut divs = Vec::<C::XyPoint>::with_capacity(points.len().div_ceil(2));

        let mut iter = points.iter().copied();
        while let Some(a) = iter.next() {
            let b = iter.next();
            pairs.push([a, b.unwrap_or(C::XyPoint::IDENTITY)]);
            let div = match b {
                Some(b) => a + b,
                None => a,
            };
            divs.push(div);
        }

        while divs.len() > 1 {
            let mut next_divs = Vec::with_capacity((divs.len() / 2) + 1);
            // If there's an odd amount of divisors, carry the odd one out to the next iteration
            if (divs.len() % 2) == 1 {
                next_divs.push(divs.pop().unwrap());
            }

            while let Some(a) = divs.pop() {
                let b = divs.pop().unwrap();
                pairs.push([a, b]);
                next_divs.push(a + b);
            }
            divs = next_divs;
        }
        pairs
    };

    let gen = C::XyPoint::from(C::generator());
    let (a_xy, b_xy) = {
        let mut points = pairs
            .iter()
            .map(|[a, _]| {
                let is_identity = a.is_identity();
                <_>::conditional_select(a, &gen, is_identity)
            })
            .collect::<Vec<_>>();
        let a = points.len();
        points.extend(pairs.iter().map(|[_, b]| {
            let is_identity = b.is_identity();
            <_>::conditional_select(b, &gen, is_identity)
        }));
        let mut xy = C::XyPoint::batch_to_xy(&points);
        let b_xy = xy.split_off(a);
        let a_xy = xy;
        (a_xy, b_xy)
    };

    let (line_args_and_denom, b): (Vec<_>, Vec<_>) = pairs
        .into_iter()
        .zip(a_xy.iter().zip(b_xy))
        .map(|(pair, (a_xy, b_xy))| {
            let (a_x, _) = a_xy;
            let ax = CtOption::new(*a_x, !pair[0].is_identity());
            let (b_x, _) = b_xy;
            let bx = CtOption::new(b_x, !pair[1].is_identity());
            let denom = [Removed::new(ax), Removed::new(bx)];
            let [a, b] = pair;
            let args = line_args::<C>(a, b, *a_x, b_x, &gen);
            let LineArgs {
                b,
                both_are_identity,
                one_is_identity_or_additive_inverses,
            } = args;
            (
                (
                    (both_are_identity, one_is_identity_or_additive_inverses),
                    denom,
                ),
                b,
            )
        })
        .unzip();

    let slopes_and_intercepts = slopes_and_intercepts::<C>(a_xy, &b);

    Zeroizing::new(
        line_args_and_denom
            .into_iter()
            .zip(slopes_and_intercepts)
            .map(
                |(
                    ((both_are_identity, one_is_identity_or_additive_inverses), denom),
                    (slope, intercept),
                )| {
                    let line = finish_line(
                        slope,
                        intercept,
                        both_are_identity,
                        one_is_identity_or_additive_inverses,
                    );
                    (line, denom)
                },
            )
            .collect(),
    )
}

/// Convert divisor from univariate to bivariate representation.
fn divisor_to_poly<C: DivisorCurve>(
    divisor: &Divisor<C::FieldElement>,
    interpolator: &Interpolator<C>,
) -> Poly<C::FieldElement> {
    let [a, b] = divisor.interpolate(interpolator);
    let zero_coefficient = a[0];
    let x_coefficients = Box::from(&a[1..]);
    let yx_coefficients = vec![Box::from(&b[1..])];
    let y_coefficients = Box::from([b[0]]);
    Poly {
        y_coefficients,
        yx_coefficients,
        x_coefficients,
        zero_coefficient,
    }
}

/// Why [`new_divisor`] or [`ScalarDecomposition::scalar_mul_divisor`] built no divisor.
///
/// Every case but [`DivisorError::DegreeBoundExceeded`] is a property of the input.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DivisorError {
    /// No points were passed in.
    NoPoints,
    /// The points don't sum to the point at infinity.
    NotSummingToIdentity,
    /// A point was the point at infinity.
    IdentityPoint,
    /// There are more points than the interpolator holds.
    MorePointsThanInterpolatorHolds,
    /// The divisor calculated has a non-zero coefficient past the degree its amount of points
    /// bounds it to.
    ///
    /// No divisor has one. This is a fault (a miscompilation, a hardware error, or a bug), never a
    /// property of the input, and calculating again from other input is no remedy for it.
    DegreeBoundExceeded,
}

impl core::fmt::Display for DivisorError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            DivisorError::NoPoints => "no points were passed in",
            DivisorError::NotSummingToIdentity => "the points don't sum to the point at infinity",
            DivisorError::IdentityPoint => "a point was the point at infinity",
            DivisorError::MorePointsThanInterpolatorHolds => {
                "there are more points than the interpolator holds"
            }
            DivisorError::DegreeBoundExceeded => {
                "the divisor has a non-zero coefficient past its degree bound, a fault"
            }
        })
    }
}

impl core::error::Error for DivisorError {}

/// Create a divisor interpolating the following points.
///
/// Returns an error, in variable time, if:
///   - No points were passed in ([`DivisorError::NoPoints`])
///   - There are more points than the interpolator holds
///     ([`DivisorError::MorePointsThanInterpolatorHolds`])
///   - A passed in point was the point at infinity ([`DivisorError::IdentityPoint`])
///   - The points don't sum to the point at infinity ([`DivisorError::NotSummingToIdentity`])
///   - The divisor has a coefficient past the degree its amount of points bounds it to, which no
///     divisor does ([`DivisorError::DegreeBoundExceeded`], a fault)
///
/// Where more than one holds, the first listed is returned.
///
/// If the arguments were valid, this function executes in an amount of time constant to the amount
/// of points.
///
/// Every division of evaluations this performs is by the evaluations of `(x - x_1)(x - x_2)`, for
/// `x_1, x_2` the `x` coordinates of points on the curve, at the interpolator's points. As none of
/// those is the `x` coordinate of a point on the curve, no such evaluation is zero and every such
/// division is defined, for every set of points.
///
/// The other inversions are of the difference in `x` between the two points a line is drawn
/// through, and of points' `z` coordinates. Where two points share an `x`, or one is the point at
/// infinity, a stand-in point is used and the line calculated with it is discarded for the line
/// specific to that case.
#[allow(clippy::new_ret_no_self)]
pub fn new_divisor<C: DivisorCurve>(
    points: &[C::XyPoint],
    interpolator: &Interpolator<C>,
) -> Result<Poly<C::FieldElement>, DivisorError> {
    // The amount of points is public, so these are decided before any work is done
    if points.is_empty() {
        return Err(DivisorError::NoPoints);
    }
    if !interpolator.holds(points.len()) {
        return Err(DivisorError::MorePointsThanInterpolatorHolds);
    }

    // A point was the point at infinity
    let mut identity_point = Choice::from(0);
    for point in points {
        identity_point |= point.is_identity();
    }
    // The points don't sum to the point at infinity
    let sum = points
        .iter()
        .copied()
        .reduce(C::XyPoint::add)
        .unwrap_or(C::XyPoint::IDENTITY);
    let not_summing_to_identity = !sum.is_identity();
    // Both are evaluated for every input, and only an invalid input branches on which
    if bool::from(identity_point | not_summing_to_identity) {
        return Err(if bool::from(identity_point) {
            DivisorError::IdentityPoint
        } else {
            DivisorError::NotSummingToIdentity
        });
    }

    let points_len = points.len();

    let domain = interpolator.domain();
    let modulus = Divisor::compute_modulus(C::a(), C::b(), domain);
    // Create the initial set of divisors
    let mut divs = vec![];
    let all_lines = lines_and_denoms::<C>(points);
    let mut all_lines = all_lines.iter().copied();
    for _ in 0..((points_len / 2) + (points_len % 2)) {
        let (line, _) = all_lines.next().unwrap();
        divs.push(Divisor::<C::FieldElement>::from_small(line, domain));
    }

    // Pair them off until only one remains
    while divs.len() > 1 {
        let mut next_divs = vec![];
        // If there's an odd amount of divisors, carry the odd one out to the next iteration
        if (divs.len() % 2) == 1 {
            next_divs.push(divs.pop().unwrap());
        }

        while let Some(a_div) = divs.pop() {
            let b_div = divs.pop().unwrap();

            // Merge the two divisors
            let (line, denom) = all_lines.next().unwrap();
            let merged = Divisor::merge([a_div, b_div], line, denom, &modulus, domain);
            next_divs.push(merged);
        }

        divs = next_divs;
    }

    // Return the unified divisor.
    // Interpolation returns one coefficient per domain point. A divisor of `points_len` points has
    // no more than its degree bounds allow, so any past them is zero. Dropping them checks that.
    // Drop them here, not between merges: the merges run on evaluations, which do not grow zero
    // coefficients.
    let divisor = divs.remove(0);
    divisor_to_poly::<C>(&divisor, interpolator)
        .trimmed_to(DegreeBounds::for_points(points_len))
        .ok_or(DivisorError::DegreeBoundExceeded)
}

/// The decomposition of a scalar.
///
/// The decomposition ($d$) of a scalar ($s$) has the following two properties:
///
/// - $\sum^{\mathsf{NUM_BITS} - 1}_{i=0} d_i * 2^i = s$
/// - $\sum^{\mathsf{NUM_BITS} - 1}_{i=0} d_i = \mathsf{NUM_BITS}$
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ScalarDecomposition<F: Zeroize + PrimeFieldBits> {
    scalar: F,
    decomposition: Vec<u64>,
}

impl<F: Zeroize + PrimeFieldBits> ScalarDecomposition<F> {
    /// Decompose a non-zero scalar.
    ///
    /// Returns `None` if the scalar is zero.
    ///
    /// This function is constant time if the scalar is non-zero.
    pub fn new(scalar: F) -> Option<Self> {
        if bool::from(scalar.is_zero()) {
            None?;
        }

        /*
          We need the sum of the coefficients to equal F::NUM_BITS. The scalar's bits will be less than
          F::NUM_BITS. Accordingly, we need to increment the sum of the coefficients without
          incrementing the scalar represented. We do this by finding the highest non-0 coefficient,
          decrementing it, and increasing the immediately less significant coefficient by 2. This
          increases the sum of the coefficients by 1 (-1+2=1).
        */

        let num_bits = u64::from(F::NUM_BITS);

        // Obtain the bits of the scalar
        let num_bits_usize = usize::try_from(num_bits).unwrap();
        let mut decomposition = vec![0; num_bits_usize];
        for (i, bit) in scalar
            .to_le_bits()
            .into_iter()
            .take(num_bits_usize)
            .enumerate()
        {
            let bit = u64::from(u8::from(bit));
            decomposition[i] = bit;
        }

        // The following algorithm only works if the value of the scalar exceeds num_bits
        // If it isn't, we increase it by the modulus such that it does exceed num_bits
        {
            let mut less_than_num_bits = Choice::from(0);
            for i in 0..num_bits {
                less_than_num_bits |= scalar.ct_eq(&F::from(i));
            }
            let mut decomposition_of_modulus = vec![0; num_bits_usize];
            // Decompose negative one
            for (i, bit) in (-F::ONE)
                .to_le_bits()
                .into_iter()
                .take(num_bits_usize)
                .enumerate()
            {
                let bit = u64::from(u8::from(bit));
                decomposition_of_modulus[i] = bit;
            }
            // Increment it by one
            decomposition_of_modulus[0] += 1;

            // Add the decomposition onto the decomposition of the modulus
            for i in 0..num_bits_usize {
                let new_decomposition = <_>::conditional_select(
                    &decomposition[i],
                    &(decomposition[i] + decomposition_of_modulus[i]),
                    less_than_num_bits,
                );
                decomposition[i] = new_decomposition;
            }
        }

        // Calculcate the sum of the coefficients
        let mut sum_of_coefficients: u64 = 0;
        for decomposition in &decomposition {
            sum_of_coefficients += *decomposition;
        }

        /*
          Now, because we added a log2(k)-bit number to a k-bit number, we may have our sum of
          coefficients be *too high*. We attempt to reduce the sum of the coefficients accordingly.

          This algorithm is guaranteed to complete as expected. Take the sequence `222`. `222` becomes
          `032` becomes `013`. Even if the next coefficient in the sequence is `2`, the third
          coefficient will be reduced once and the next coefficient (`2`, increased to `3`) will only
          be eligible for reduction once. This demonstrates, even for a worst case of log2(k) `2`s
          followed by `1`s (as possible if the modulus is a Mersenne prime), the log2(k) `2`s can be
          reduced as necessary so long as there is a single coefficient after (requiring the entire
          sequence be at least of length log2(k) + 1). For a 2-bit number, log2(k) + 1 == 2, so this
          holds for any odd prime field.

          To fully type out the demonstration for the Mersenne prime 3, with scalar to encode 1 (the
          highest value less than the number of bits):

          10 - Little-endian bits of 1
          21 - Little-endian bits of 1, plus the modulus
          02 - After one reduction, where the sum of the coefficients does in fact equal 2 (the target)
        */
        {
            let mut log2_num_bits = 0;
            while (1 << log2_num_bits) < num_bits {
                log2_num_bits += 1;
            }

            for _ in 0..log2_num_bits {
                // If the sum of coefficients is the amount of bits, we're done
                let mut done = sum_of_coefficients.ct_eq(&num_bits);

                for i in 0..(num_bits_usize - 1) {
                    let should_act = (!done) & decomposition[i].ct_gt(&1);
                    // Subtract 2 from this coefficient
                    let amount_to_sub = <_>::conditional_select(&0, &2, should_act);
                    decomposition[i] -= amount_to_sub;
                    // Add 1 to the next coefficient
                    let amount_to_add = <_>::conditional_select(&0, &1, should_act);
                    decomposition[i + 1] += amount_to_add;

                    // Also update the sum of coefficients
                    sum_of_coefficients -= <_>::conditional_select(&0, &1, should_act);

                    // If we updated the coefficients this loop iter, we're done for this loop iter
                    done |= should_act;
                }
            }
        }

        for _ in 0..num_bits {
            // If the sum of coefficients is the amount of bits, we're done
            let mut done = sum_of_coefficients.ct_eq(&num_bits);

            // Find the highest coefficient currently non-zero
            for i in (1..decomposition.len()).rev() {
                // If this is non-zero, we should decrement this coefficient if we haven't already
                // decremented a coefficient this round
                let is_non_zero = !(0.ct_eq(&decomposition[i]));
                let should_act = (!done) & is_non_zero;

                // Update this coefficient and the prior coefficient
                let amount_to_sub = <_>::conditional_select(&0, &1, should_act);
                decomposition[i] -= amount_to_sub;

                let amount_to_add = <_>::conditional_select(&0, &2, should_act);
                // i must be at least 1, so i - 1 will be at least 0 (meaning it's safe to index with)
                decomposition[i - 1] += amount_to_add;

                // Also update the sum of coefficients
                sum_of_coefficients += <_>::conditional_select(&0, &1, should_act);

                // If we updated the coefficients this loop iter, we're done for this loop iter
                done |= should_act;
            }
        }
        debug_assert!(bool::from(
            decomposition.iter().sum::<u64>().ct_eq(&num_bits)
        ));

        Some(ScalarDecomposition {
            scalar,
            decomposition,
        })
    }

    /// The scalar.
    pub fn scalar(&self) -> &F {
        &self.scalar
    }

    /// The decomposition of the scalar.
    pub fn decomposition(&self) -> &[u64] {
        &self.decomposition
    }

    /// A divisor to prove a scalar multiplication.
    ///
    /// The divisor will interpolate $-(s \cdot G)$ with $d_i$ instances of $2^i \cdot G$.
    ///
    /// This function executes in constant time with regards to the scalar.
    ///
    /// This returns an error, in variable time, if the generator is the point at infinity
    /// ([`DivisorError::IdentityPoint`]) or if the divisor calculated has a coefficient past the
    /// degree its amount of points bounds it to, which no divisor does
    /// ([`DivisorError::DegreeBoundExceeded`], a fault).
    ///
    /// This function MAY panic on integer overflow.
    pub fn scalar_mul_divisor<C: Zeroize + DivisorCurve<Scalar = F>>(
        &self,
        generator: C,
    ) -> Result<Poly<C::FieldElement>, DivisorError> {
        // 1 is used for the resulting point, NUM_BITS is used for the decomposition, and then we store
        // one additional index in a usize for the points we shouldn't write at all (hence the +2)
        let _ = usize::try_from(<C::Scalar as PrimeField>::NUM_BITS + 2)
            .expect("NUM_BITS + 2 didn't fit in usize");
        let mut divisor_points = vec![C::XyPoint::IDENTITY; scalar_mul_point_count::<C>()];

        // Write the inverse of the resulting point
        divisor_points[0] = C::XyPoint::from(-generator * self.scalar);
        let mut generator = C::XyPoint::from(generator);

        // Write the decomposition
        let mut write_above: u64 = 0;
        for coefficient in &self.decomposition {
            // Write the generator to every slot except the slots we have already written to.
            for i in 1..=<C::Scalar as PrimeField>::NUM_BITS {
                divisor_points[usize::try_from(i).unwrap()]
                    .conditional_assign(&generator, u64::from(i).ct_gt(&write_above));
            }

            // Increase the next write start by the coefficient.
            write_above += coefficient;
            generator = generator.double();
        }

        // Create a divisor out of the points
        let res = new_divisor::<C>(&divisor_points, C::interpolator_for_scalar_mul());
        divisor_points.zeroize();
        res
    }
}

#[cfg(any(test, feature = "ed25519"))]
mod ed25519 {
    use group::{
        ff::{Field as _, PrimeField as _},
        Group as _, GroupEncoding as _,
    };
    use subtle::{Choice, ConditionallySelectable as _};

    use shekyl_ed25519::{EdwardsPoint, FieldElement};

    use std_shims::sync::LazyLock;

    use crate::{Interpolator, Projective};

    // The constants of the map from Ed25519 to Wei25519, modulo `p = 2 ** 255 - 19`. The test below
    // recomputes each from its definition.

    /// Ed25519's `d`: `-121665 / 121666`.
    const D: FieldElement = FieldElement::from_be_hex(
        "52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3",
    );
    /// `486662 / 3`, Curve25519's `A / 3`.
    const Y_TO_X_MAP_CONST: FieldElement = FieldElement::from_be_hex(
        "2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaad2451",
    );
    /// `-(486662 + 2)`.
    const C_SQUARE: FieldElement = FieldElement::from_be_hex(
        "7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffff892e5",
    );
    /// A square root of `C_SQUARE`: `-(C_SQUARE ** ((p + 3) / 8) * sqrt(-1))`.
    const C: FieldElement = FieldElement::from_be_hex(
        "70d9120b9f5ff9442d84f723fc03b0813a5e2c2eb482e57d3391fb5500ba81e7",
    );

    #[test]
    fn map_constants() {
        let p_plus_3_over_8 = FieldElement::from_be_hex(
            "0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
        );
        let sqrt_m1 = FieldElement::from_be_hex(
            "2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0",
        );
        assert_eq!(sqrt_m1.square(), -FieldElement::ONE);
        assert_eq!(
            D * FieldElement::from(121_666u64),
            -FieldElement::from(121_665u64)
        );
        assert_eq!(
            Y_TO_X_MAP_CONST * FieldElement::from(3u64),
            FieldElement::from(486_662u64)
        );
        assert_eq!(C_SQUARE, -FieldElement::from(486_664u64));
        assert_eq!(C, -(C_SQUARE.pow(p_plus_3_over_8) * sqrt_m1));
        assert_eq!(C.square(), C_SQUARE);
        // Wei25519's a and b from Curve25519's `A = 486662` (and `B = 1`), by the Montgomery to
        // short Weierstrass map: `a = (3 - A^2) / 3` and `b = (2 A^3 - 9 A) / 27`
        let a = FieldElement::from(486_662u64);
        let three_inv = FieldElement::from(3u64).invert().unwrap();
        assert_eq!(
            <EdwardsPoint as crate::DivisorCurve>::a(),
            FieldElement::ONE - (a.square() * three_inv)
        );
        assert_eq!(
            <EdwardsPoint as crate::DivisorCurve>::b(),
            (FieldElement::from(2u64) * a.square() * a * three_inv.square() * three_inv)
                - (a * three_inv)
        );
    }

    impl crate::DivisorCurve for EdwardsPoint {
        type FieldElement = FieldElement;
        type XyPoint = Projective<Self>;

        // Wei25519 a/b
        // https://www.ietf.org/archive/id/draft-ietf-lwig-curve-representations-02.pdf E.3
        fn a() -> Self::FieldElement {
            Self::FieldElement::from_be_hex(
                "2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa984914a144",
            )
        }
        fn b() -> Self::FieldElement {
            Self::FieldElement::from_be_hex(
                "7b425ed097b425ed097b425ed097b425ed097b425ed097b4260b5e9c7710c864",
            )
        }

        fn interpolator_for_scalar_mul() -> &'static Interpolator<Self> {
            static PRECOMPUTE: LazyLock<Interpolator<EdwardsPoint>> =
                LazyLock::new(Interpolator::for_scalar_mul);
            &PRECOMPUTE
        }

        // https://www.ietf.org/archive/id/draft-ietf-lwig-curve-representations-02.pdf E.2
        fn to_xy(point: Self) -> Option<(Self::FieldElement, Self::FieldElement)> {
            if bool::from(point.is_identity()) {
                None?;
            }

            // Extract the y coordinate from the compressed point
            let mut edwards_y = point.to_bytes();
            let x_is_odd = edwards_y[31] >> 7;
            edwards_y[31] &= (1 << 7) - 1;
            let edwards_y = Self::FieldElement::from_repr(edwards_y)
                .expect("valid point compressed had an invalid coordinate");

            // Recover the x coordinate
            let edwards_y_sq = edwards_y * edwards_y;

            let mut edwards_x = ((edwards_y_sq - Self::FieldElement::ONE)
                * ((D * edwards_y_sq) + Self::FieldElement::ONE)
                    .invert()
                    .expect("couldn't recover x coordinate from y coordinate of valid point"))
            .sqrt()
            .expect("couldn't recover x coordinate from y coordinate of valid point");

            // Negate the x coordinate if the sign doesn't match
            edwards_x = <_>::conditional_select(
                &edwards_x,
                &-edwards_x,
                edwards_x.is_odd() ^ Choice::from(x_is_odd),
            );

            // Calculate the x and y coordinates for Wei25519
            let edwards_y_plus_one = Self::FieldElement::ONE + edwards_y;
            let one_minus_edwards_y = Self::FieldElement::ONE - edwards_y;
            let wei_x = (edwards_y_plus_one
                * one_minus_edwards_y.invert().expect(
                    "couldn't map non-identity Ed25519 point's y coordinate to Wei25519 x",
                ))
                + Y_TO_X_MAP_CONST;

            debug_assert_eq!(C.square(), C_SQUARE);
            let wei_y = C
                * edwards_y_plus_one
                * (one_minus_edwards_y * edwards_x)
                    .invert()
                    .expect("couldn't map non-identity Ed25519 point's x coordinate to Wei25519 y");
            Some((wei_x, wei_y))
        }
    }
}
