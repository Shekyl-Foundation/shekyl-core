// Provenance: from monero-oxide's `crypto/divisors` (upstream monero-oxide/monero-oxide; the Shekyl
// fork, Shekyl-Foundation/monero-oxide), last vendored at fork commit 100473a166. First-party in
// shekyl-core since 2026-12-04; upstream changes are read and ported by review. Licence: MIT
// (LICENSE). See README.md, "Provenance".

//! Tests of the divisor calculator, generic to the curve.
//!
//! These are exported, under the `testing` feature, for a crate which implements [`DivisorCurve`]
//! to run on its curve. They go through [`new_divisor`] and
//! [`ScalarDecomposition::scalar_mul_divisor`], as a prover does.

use alloc::{borrow::Cow, vec, vec::Vec};

use rand_core::{CryptoRng, RngCore};

use group::ff::{Field as _, PrimeField, PrimeFieldBits};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroize;

use crate::{
    degree::DegreeBounds, new_divisor, reference, scalar_mul_point_count, DivisorCurve,
    DivisorError, Interpolator, Poly, ScalarDecomposition,
};

/// The scalar-multiplication interpolator when it is large enough, otherwise one built
/// for this many points.
pub(crate) fn interpolator_for_point_count<C: DivisorCurve>(
    point_count: usize,
) -> Cow<'static, Interpolator<C>> {
    let scalar_mul = C::interpolator_for_scalar_mul();
    if scalar_mul.holds(point_count) {
        Cow::Borrowed(scalar_mul)
    } else {
        Cow::Owned(Interpolator::for_points(point_count))
    }
}

fn calculate<C: DivisorCurve>(
    points: &[C],
    interpolator: &Interpolator<C>,
) -> Result<Poly<C::FieldElement>, DivisorError> {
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
    let interpolator = interpolator_for_point_count::<C>(points.len());
    let calculated = calculate(points, &interpolator)
        .expect("the calculator refused points the reference accepts");
    let reference = reference::new_divisor::<C>(points).expect("invalid points for a divisor");
    assert!(
        same_poly(&calculated, &reference),
        "the calculator's divisor isn't the reference's"
    );
}

/// Assert the divisor for a random scalar's multiplication is the reference construction's for
/// the points that divisor is defined to interpolate.
///
/// This is the interpolator with no slack. It has exactly as many evaluation points as the bound
/// on such a divisor's degree requires, and this asserts the divisor reaches that bound, was
/// recovered regardless, and vanishes at every one of its points.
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

    assert_eq!(points.len(), scalar_mul_point_count::<C>());
    let bounds = DegreeBounds::for_points(points.len());
    assert_eq!(
        C::interpolator_for_scalar_mul().domain().points().len(),
        bounds.evaluations(),
        "the scalar multiplication interpolator has slack"
    );

    let calculated = scalar.scalar_mul_divisor(generator).unwrap();
    let reference = reference::new_divisor::<C>(&points).unwrap();
    assert!(
        same_poly(&calculated, &reference),
        "the calculator's divisor isn't the reference's"
    );

    // The divisor's pole is of order exactly `n`, as all `n` points are affine. `x^i` has a pole of
    // order `2 i` and `y x^i` one of order `3 + 2 i`, so the term reaching `n` is `A`'s leading one
    // for an even `n` and `B`'s for an odd `n`.
    let leading = if (points.len() % 2) == 0 {
        assert_eq!(calculated.x_coefficients.len(), bounds.a());
        calculated.x_coefficients.last()
    } else {
        let yx = calculated
            .yx_coefficients
            .first()
            .expect("a divisor has a row of `y x^i` terms");
        assert_eq!(Some(yx.len()), bounds.b());
        yx.last()
    };
    let leading = leading.expect("a scalar multiplication's divisor has a leading term");
    assert!(
        !bool::from(leading.is_zero()),
        "the divisor doesn't reach its degree bound"
    );

    for point in points {
        let (x, y) = C::to_xy(point).expect("a divisor's points are affine");
        assert!(
            bool::from(calculated.eval(x, y).is_zero()),
            "the divisor doesn't vanish at a point"
        );
    }
}

/// A set of this many random points which sum to the identity.
fn random_points_summing_to_identity<C: DivisorCurve>(
    rng: &mut (impl RngCore + CryptoRng),
    point_count: usize,
) -> Vec<C> {
    let mut set = core::iter::repeat_with(|| C::random(&mut *rng))
        .take(point_count - 1)
        .collect::<Vec<_>>();
    set.push(
        -set.iter()
            .copied()
            .fold(C::identity(), |sum, point| sum + point),
    );
    set
}

/// Assert `new_divisor` accepts as many points as the scalar multiplication interpolator holds,
/// and refuses one more.
pub fn assert_refuses_more_points_than_the_interpolator_holds<C: DivisorCurve>(
    rng: &mut (impl RngCore + CryptoRng),
) {
    let interpolator = C::interpolator_for_scalar_mul();
    let mut capacity = scalar_mul_point_count::<C>();
    while interpolator.holds(capacity + 1) {
        capacity += 1;
    }

    let at_capacity = random_points_summing_to_identity::<C>(rng, capacity);
    let calculated = calculate(&at_capacity, interpolator)
        .expect("the calculator refused as many points as its interpolator holds");
    let reference = reference::new_divisor::<C>(&at_capacity).unwrap();
    assert!(
        same_poly(&calculated, &reference),
        "the calculator's divisor isn't the reference's"
    );

    let past_capacity = random_points_summing_to_identity::<C>(rng, capacity + 1);
    assert_eq!(
        calculate(&past_capacity, interpolator).err(),
        Some(DivisorError::MorePointsThanInterpolatorHolds),
        "the calculator accepted more points than its interpolator holds"
    );
}

/// Assert `new_divisor` names the cause when it refuses points, and that a scalar multiplication
/// by the point at infinity is refused as an identity point.
pub fn assert_refuses_invalid_points<C>(rng: &mut (impl RngCore + CryptoRng))
where
    C: Zeroize + DivisorCurve,
    C::Scalar: Zeroize + PrimeFieldBits,
{
    let interpolator = C::interpolator_for_scalar_mul();
    let refusal = |points: &[C]| calculate(points, interpolator).err();

    assert_eq!(refusal(&[]), Some(DivisorError::NoPoints));

    let point = C::random(&mut *rng);
    assert_eq!(refusal(&[point]), Some(DivisorError::NotSummingToIdentity));
    assert_eq!(
        refusal(&[point, point]),
        Some(DivisorError::NotSummingToIdentity)
    );

    assert_eq!(refusal(&[C::identity()]), Some(DivisorError::IdentityPoint));
    assert_eq!(
        refusal(&[point, -point, C::identity()]),
        Some(DivisorError::IdentityPoint)
    );
    // Where both hold, the identity point is named
    assert_eq!(
        refusal(&[point, C::identity()]),
        Some(DivisorError::IdentityPoint)
    );

    let scalar = ScalarDecomposition::new(C::Scalar::random(&mut *rng)).unwrap();
    assert_eq!(
        scalar.scalar_mul_divisor(C::identity()).err(),
        Some(DivisorError::IdentityPoint)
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
    let points = interpolator.domain().points();
    assert_eq!(
        points.len(),
        DegreeBounds::for_points(scalar_mul_point_count::<C>()).evaluations()
    );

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
    let domain = interpolator.domain().points();

    // `0 ..= degree` is the old evaluation domain. An `x` in it that lies on the curve is a
    // root of a denominator the old calculator divided by. This domain has none of those.
    // The workspace aborts on panic, so this does not run that division to watch it fail.
    let mut candidate = C::FieldElement::ZERO;
    let mut on_curve_outside_domain = None;
    for _ in 0..domain.len() {
        let in_domain = domain
            .iter()
            .any(|point| bool::from(point.ct_eq(&candidate)));
        if !in_domain && point_with_x(candidate).is_some() {
            on_curve_outside_domain = Some(candidate);
            break;
        }
        candidate += C::FieldElement::ONE;
    }
    let removed_x = on_curve_outside_domain
        .expect("no small x was on the curve and outside the off-curve domain");
    let r = point_with_x(removed_x).expect("this x is on the curve");
    assert!(
        !bool::from(r.is_identity()),
        "the identity is not an affine point with this x"
    );

    // The first pass sums these pairs to `r, -r`. The second pass divides by their `x`.
    let a = C::random(&mut *rng);
    let b = C::random(&mut *rng);
    let points = [a, r - a, b, -r - b];

    let calculated = calculate(&points, interpolator).unwrap();
    let reference = reference::new_divisor::<C>(&points).unwrap();
    assert!(
        same_poly(&calculated, &reference),
        "the calculator's divisor isn't the reference's"
    );
}

/// The off-curve domain, scalar-multiplication divisors, several point counts, the refusals, and
/// one point set whose removed `x` lies in `0 ..= degree`.
pub fn assert_calculator_on_curve<C>(
    rng: &mut (impl RngCore + CryptoRng),
    point_with_x: impl Fn(C::FieldElement) -> Option<C>,
) where
    C: Zeroize + DivisorCurve,
    C::Scalar: Zeroize + PrimeFieldBits,
{
    assert_evaluation_points_are_off_curve::<C>();
    for _ in 0..8 {
        assert_scalar_mul_matches_reference::<C>(rng);
    }

    let scalar_mul_points =
        usize::try_from(C::Scalar::NUM_BITS).expect("NUM_BITS fits in usize") + 1;
    let mut point_counts = vec![
        2,
        3,
        4,
        5,
        8,
        31,
        32,
        33,
        scalar_mul_points - 1,
        scalar_mul_points,
    ];
    point_counts.sort_unstable();
    point_counts.dedup();
    for points in point_counts {
        assert_matches_reference(&random_points_summing_to_identity::<C>(rng, points));
    }

    assert_refuses_more_points_than_the_interpolator_holds::<C>(rng);
    assert_refuses_invalid_points::<C>(rng);
    assert_complete_where_consecutive_integers_are_not(rng, point_with_x);
}
