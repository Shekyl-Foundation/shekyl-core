//! Tests of the divisor calculator, generic to the curve.
//!
//! These are exported, under the `testing` feature, for a crate which implements [`DivisorCurve`]
//! to run on its curve. They go through [`new_divisor`] and
//! [`ScalarDecomposition::scalar_mul_divisor`], as a prover does.

use alloc::{vec, vec::Vec};
use core::borrow::Borrow as _;
use core::iter::Sum;

use rand_core::{CryptoRng, RngCore};

use group::ff::{Field as _, PrimeField, PrimeFieldBits};
use zeroize::Zeroize;

use crate::{new_divisor, reference, DivisorCurve, Interpolator, Poly, ScalarDecomposition};

/// Random scalar multiplications checked per curve.
///
/// A sample, not a search: a domain that divides by zero fails on the first scalar that hits it.
const SCALAR_MUL_REFERENCE_SAMPLES: usize = 8;

/// Point-set sizes checked against the reference construction.
///
/// A divisor merges its points in a binary tree. These are the first line (`2`), the first
/// complete trees and the sizes beside them (`3`, `4`, `5`, `8`), and a mid-size complete tree
/// with its neighbors (`31`, `32`, `33`). [`sampled_point_set_sizes`] appends the curve's scalar
/// width and one past it, the number of points a scalar multiplication's divisor interpolates.
const SAMPLED_MERGE_SIZES: [usize; 8] = [2, 3, 4, 5, 8, 31, 32, 33];

fn sampled_point_set_sizes(scalar_bits: usize) -> impl Iterator<Item = usize> {
    SAMPLED_MERGE_SIZES
        .into_iter()
        .chain([scalar_bits, scalar_bits + 1])
}

fn calculate<C: DivisorCurve>(
    points: &[C],
    interpolator: &Interpolator<C>,
) -> Option<Poly<C::FieldElement>> {
    let points = points
        .iter()
        .copied()
        .map(C::XyPoint::from)
        .collect::<Vec<_>>();
    new_divisor::<C>(&points, interpolator)
}

/// If these polynomials are equal in value, whatever zero coefficients either carries.
fn same_poly<F: Zeroize + PrimeField>(a: &Poly<F>, b: &Poly<F>) -> bool {
    bool::from((a.clone() - b.clone()).is_zero())
}

/// Assert the calculator's divisor for these points is the reference construction's.
pub fn assert_matches_reference<C: DivisorCurve>(points: &[C]) {
    let calculated = calculate(points, C::interpolator_for_scalar_mul().borrow())
        .expect("the calculator refused points the reference accepts");
    let reference = reference::new_divisor::<C>(points).expect("invalid points for a divisor");
    assert!(
        same_poly(&calculated, &reference),
        "the calculator's divisor isn't the reference's"
    );
}

/// Assert the divisor for a random scalar's multiplication is the reference construction's for
/// the points that divisor is defined to interpolate.
pub fn assert_scalar_mul_matches_reference<C: Zeroize + DivisorCurve>(
    rng: &mut (impl RngCore + CryptoRng),
) where
    C::Scalar: Zeroize + PrimeFieldBits,
{
    let generator = C::random(&mut *rng);
    let scalar = ScalarDecomposition::new(C::Scalar::random(&mut *rng)).unwrap();

    // `-(s * G)`, with `d_i` instances of `2^i * G`
    let mut points = vec![-generator * scalar.scalar()];
    let mut power_of_two = generator;
    for coefficient in scalar.decomposition() {
        for _ in 0..*coefficient {
            points.push(power_of_two);
        }
        power_of_two = power_of_two.double();
    }

    let calculated = scalar.scalar_mul_divisor(generator);
    let reference = reference::new_divisor::<C>(&points).unwrap();
    assert!(
        same_poly(&calculated, &reference),
        "the calculator's divisor isn't the reference's"
    );
}

/// `(p - 1) / 2`, as little-endian limbs, for the field's modulus `p`.
///
/// This assumes the field's representation is little-endian.
fn half_of_group_order<F: PrimeField>() -> Vec<u64> {
    assert_eq!(
        F::ONE.to_repr().as_ref()[0],
        1,
        "the field's representation isn't little-endian"
    );
    // `(p - 1) / 2`, as an integer, is the representative of `-1 / 2`
    let repr = (-F::ONE * F::TWO_INV).to_repr();
    repr.as_ref()
        .chunks(8)
        .map(|chunk| {
            let mut limb = [0; 8];
            limb[..chunk.len()].copy_from_slice(chunk);
            u64::from_le_bytes(limb)
        })
        .collect()
}

/// Assert the points this curve's interpolator evaluates at are the smallest non-negative integers
/// which aren't the `x` coordinate of any point on the curve.
///
/// This decides which `x` are such coordinates by Euler's criterion, where the library asks for a
/// square root.
pub fn assert_evaluation_points_are_off_curve<C: DivisorCurve>() {
    let interpolator = C::interpolator_for_scalar_mul();
    let interpolator: &Interpolator<C> = interpolator.borrow();
    let points = interpolator.domain().points();
    assert_eq!(points.len(), interpolator.degree() + 1);

    let exponent = half_of_group_order::<C::FieldElement>();
    // If `x^3 + a x + b` is a non-zero non-square
    let off_curve = |x: C::FieldElement| {
        let y_squared = ((x.square() + C::a()) * x) + C::b();
        y_squared.pow_vartime(&exponent) == -C::FieldElement::ONE
    };

    let mut candidate = C::FieldElement::ZERO;
    for point in points {
        // Every integer skipped over is on the curve, making these the smallest (and distinct)
        while candidate != *point {
            assert!(
                !off_curve(candidate),
                "a smaller integer off the curve was skipped"
            );
            candidate += C::FieldElement::ONE;
        }
        assert!(
            off_curve(*point),
            "an evaluation point is the x coordinate of a point on the curve"
        );
        candidate += C::FieldElement::ONE;
    }
}

/// Run the calculator checks every curve shares.
///
/// The domain is off the curve, `SCALAR_MUL_REFERENCE_SAMPLES` random scalar multiplications match
/// the reference, the sampled merge sizes match the reference (plus the curve's scalar width and
/// one past it), and a set that breaks a consecutive-integer domain still matches.
/// `point_with_x` returns a point on the curve with the given `x` coordinate, when the curve has
/// one.
pub fn assert_calculator_matches_reference<C>(
    rng: &mut (impl RngCore + CryptoRng),
    point_with_x: impl Fn(C::FieldElement) -> Option<C>,
) where
    C: Zeroize + DivisorCurve + for<'points> Sum<&'points C>,
    C::Scalar: Zeroize + PrimeFieldBits,
{
    assert_evaluation_points_are_off_curve::<C>();
    for _ in 0..SCALAR_MUL_REFERENCE_SAMPLES {
        assert_scalar_mul_matches_reference::<C>(rng);
    }
    let scalar_bits = usize::try_from(<C::Scalar as PrimeField>::NUM_BITS)
        .expect("a scalar's bit width fits in usize");
    for points in sampled_point_set_sizes(scalar_bits) {
        let mut set = core::iter::repeat_with(|| C::random(&mut *rng))
            .take(points - 1)
            .collect::<Vec<_>>();
        set.push(-set.iter().sum::<C>());
        assert_matches_reference(&set);
    }
    assert_complete_where_consecutive_integers_are_not(rng, point_with_x);
}

/// Assert the calculator is correct when it divides by a point whose `x` coordinate is one of
/// `0 ..= degree`, the points a calculator evaluating at consecutive integers would divide by
/// zero at.
///
/// `point_with_x` returns a point on the curve with the specified `x` coordinate, if it has one.
///
/// This first asserts that a calculator over those consecutive integers does in fact fail for
/// these points, in order to assert these points exercise the case.
pub fn assert_complete_where_consecutive_integers_are_not<C: DivisorCurve>(
    rng: &mut (impl RngCore + CryptoRng),
    point_with_x: impl Fn(C::FieldElement) -> Option<C>,
) {
    let interpolator = C::interpolator_for_scalar_mul();
    let interpolator: &Interpolator<C> = interpolator.borrow();
    let degree = interpolator.degree();

    let small_x = core::iter::successors(Some(C::FieldElement::ZERO), |x| {
        Some(*x + C::FieldElement::ONE)
    })
    .take(degree + 1);
    let r = small_x
        .filter_map(point_with_x)
        .find(|r| !bool::from(r.is_identity()))
        .expect("no point on the curve had a small x coordinate");

    // The first pass sums these pairs to `r, -r`, which the second pass divides by the `x`
    // coordinates of
    let a = C::random(&mut *rng);
    let b = C::random(&mut *rng);
    let points = [a, r - a, b, -r - b];

    let reference = reference::new_divisor::<C>(&points).unwrap();

    let consecutive = Interpolator::<C>::over_consecutive(degree);
    // A debug build panics on the zero denominator, where a release build yields a wrong divisor
    let over_consecutive = std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| {
        calculate(&points, &consecutive)
    }));
    assert!(
        !matches!(&over_consecutive, Ok(Some(divisor)) if same_poly(divisor, &reference)),
        "these points didn't exercise a division by zero over the consecutive integers"
    );

    let calculated = calculate(&points, interpolator).unwrap();
    assert!(
        same_poly(&calculated, &reference),
        "the calculator's divisor isn't the reference's"
    );
}
