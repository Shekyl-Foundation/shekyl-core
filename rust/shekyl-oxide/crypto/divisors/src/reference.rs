//! The divisor construction over [`Poly`]'s arithmetic, as upstream ships it.
//!
//! It is complete wherever its long division is defined, and it shares no arithmetic with the
//! evaluation-form calculator, so the tests use it as the reference that calculator must match.

use alloc::{boxed::Box, vec};

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq as _};
use zeroize::Zeroize as _;

use group::ff::Field;

use crate::{DivisorCurve, Poly};

/// Calculate the slope and intercept between two points.
///
/// This function panics when `a @ infinity`, `b @ infinity`, `a == b`, or when `a == -b`.
pub(crate) fn slope_intercept<C: DivisorCurve>(a: C, b: C) -> (C::FieldElement, C::FieldElement) {
    let (ax, ay) = C::to_xy(a).unwrap();
    debug_assert_eq!(divisor_modulus::<C>().eval(ax, ay), C::FieldElement::ZERO);
    let (bx, by) = C::to_xy(b).unwrap();
    debug_assert_eq!(divisor_modulus::<C>().eval(bx, by), C::FieldElement::ZERO);
    let slope = (by - ay)
        * Option::<C::FieldElement>::from((bx - ax).invert())
            .expect("trying to get slope/intercept of points sharing an x coordinate");
    let intercept = by - (slope * bx);
    debug_assert!(bool::from((ay - (slope * ax) - intercept).is_zero()));
    debug_assert!(bool::from((by - (slope * bx) - intercept).is_zero()));
    (slope, intercept)
}

// The line interpolating two points.
fn line<C: DivisorCurve>(a: C, b: C) -> Poly<C::FieldElement> {
    #[expect(clippy::struct_field_names)]
    #[derive(Clone, Copy)]
    struct LineRes<F: ConditionallySelectable> {
        y_coefficient: F,
        x_coefficient: F,
        zero_coefficient: F,
    }
    impl<F: ConditionallySelectable> ConditionallySelectable for LineRes<F> {
        fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
            Self {
                y_coefficient: <_>::conditional_select(&a.y_coefficient, &b.y_coefficient, choice),
                x_coefficient: <_>::conditional_select(&a.x_coefficient, &b.x_coefficient, choice),
                zero_coefficient: <_>::conditional_select(
                    &a.zero_coefficient,
                    &b.zero_coefficient,
                    choice,
                ),
            }
        }
    }

    let a_is_identity = a.is_identity();
    let b_is_identity = b.is_identity();

    // If they're both the point at infinity, we simply set the line to one
    let both_are_identity = a_is_identity & b_is_identity;
    let if_both_are_identity = LineRes {
        y_coefficient: C::FieldElement::ZERO,
        x_coefficient: C::FieldElement::ZERO,
        zero_coefficient: C::FieldElement::ONE,
    };

    // If either point is the point at infinity, or these are additive inverses, the line is
    // `1 * x - x`. The first `x` is a term in the polynomial, the `x` is the `x` coordinate of these
    // points (of which there is one, as the second point is either at infinity or has a matching `x`
    // coordinate).
    let one_is_identity = a_is_identity | b_is_identity;
    let additive_inverses = a.ct_eq(&-b);
    let one_is_identity_or_additive_inverses = one_is_identity | additive_inverses;
    let if_one_is_identity_or_additive_inverses = {
        // If both are identity, set `a` to the generator so we can safely evaluate the following
        // (which we won't select at the end of this function)
        let a = <_>::conditional_select(&a, &C::generator(), both_are_identity);
        // If `a` is identity, this selects `b`. If `a` isn't identity, this selects `a`
        let non_identity = <_>::conditional_select(&a, &b, a.is_identity());
        let (x, _) = C::to_xy(non_identity).unwrap();
        LineRes {
            y_coefficient: C::FieldElement::ZERO,
            x_coefficient: C::FieldElement::ONE,
            zero_coefficient: -x,
        }
    };

    // The following calculation assumes neither point is the point at infinity
    // If either are, we use a prior result
    // To ensure we can calculcate a result here, set any points at infinity to the generator
    let a = <_>::conditional_select(&a, &C::generator(), a_is_identity);
    let b = <_>::conditional_select(&b, &C::generator(), b_is_identity);
    // It also assumes a, b aren't additive inverses which is also covered by a prior result
    let b = <_>::conditional_select(&b, &a.double(), additive_inverses);

    // If the points are equal, we use the line interpolating the sum of these points with the point
    // at infinity
    let b = <_>::conditional_select(&b, &-a.double(), a.ct_eq(&b));

    let (slope, intercept) = slope_intercept::<C>(a, b);

    // Section 4 of the proofs explicitly state the line `L = y - lambda * x - mu`
    // y - (slope * x) - intercept
    let mut res = LineRes {
        y_coefficient: C::FieldElement::ONE,
        x_coefficient: -slope,
        zero_coefficient: -intercept,
    };

    res = <_>::conditional_select(
        &res,
        &if_one_is_identity_or_additive_inverses,
        one_is_identity_or_additive_inverses,
    );
    res = <_>::conditional_select(&res, &if_both_are_identity, both_are_identity);

    Poly {
        y_coefficients: vec![res.y_coefficient].into_boxed_slice(),
        yx_coefficients: vec![],
        x_coefficients: vec![res.x_coefficient].into_boxed_slice(),
        zero_coefficient: res.zero_coefficient,
    }
}

/// y^2 - x^3 - A x - B
///
/// Section 2 of Eagen's security proofs define this modulus.
fn divisor_modulus<C: DivisorCurve>() -> Poly<C::FieldElement> {
    Poly {
        // 0 y**1, 1 y*2
        y_coefficients: vec![C::FieldElement::ZERO, C::FieldElement::ONE].into_boxed_slice(),
        yx_coefficients: vec![],
        x_coefficients: vec![
            // - A x
            -C::a(),
            // 0 x^2
            C::FieldElement::ZERO,
            // - x^3
            -C::FieldElement::ONE,
        ]
        .into_boxed_slice(),
        // - B
        zero_coefficient: -C::b(),
    }
}

/// Create a divisor interpolating the following points.
///
/// Returns None if:
///   - No points were passed in
///   - The points don't sum to the point at infinity
///   - A passed in point was the point at infinity
///
/// If the arguments were valid, this function executes in an amount of time constant to the amount
/// of points.
#[allow(clippy::new_ret_no_self)]
pub(crate) fn new_divisor<C: DivisorCurve>(points: &[C]) -> Option<Poly<C::FieldElement>> {
    // No points were passed in, this is the point at infinity, or the single point isn't infinity
    // and accordingly doesn't sum to infinity. All three cause us to return None
    // Checks a bit other than the first bit is set, meaning this is >= 2
    let mut invalid_args = (points.len() & (!1)).ct_eq(&0);
    // The points don't sum to the point at infinity
    let sum = points.iter().copied().sum::<C>();
    invalid_args |= !sum.is_identity();
    // A point was the point at identity
    for point in points {
        invalid_args |= point.is_identity();
    }
    if bool::from(invalid_args) {
        None?;
    }

    let points_len = points.len();

    let mut modulus = divisor_modulus::<C>();
    // Create the initial set of divisors
    let mut divs = vec![];
    let mut iter = points.iter().copied();
    while let Some(a) = iter.next() {
        let b = iter.next();

        /*
          Draw the line between these points.

          These `unwrap`s are branching on the length of the iterator, without violating the desired
          constant-time properties.
        */
        divs.push((
            2,
            a + b.unwrap_or_else(C::identity),
            line::<C>(a, b.unwrap_or(-a)),
        ));
    }

    // Our Poly algorithm is leaky and will create an excessive amount of y x**j and x**j
    // coefficients which are zero, yet as our implementation is constant time, still come with
    // an immense performance cost. This code truncates the coefficients we know are zero.
    let trim = |divisor: &mut Poly<_>, points_len: usize| {
        // We should only be trimming divisors reduced by the modulus
        debug_assert!(divisor.yx_coefficients.len() <= 1);
        if divisor.yx_coefficients.len() == 1 {
            let truncate_to = points_len.div_ceil(2).saturating_sub(2);
            for coeff in divisor.yx_coefficients[0].iter().skip(truncate_to) {
                debug_assert_eq!(*coeff, <C::FieldElement as Field>::ZERO);
            }
            let mut yx_coefficients = Box::from(&divisor.yx_coefficients[0][..truncate_to]);
            core::mem::swap(&mut divisor.yx_coefficients[0], &mut yx_coefficients);
            yx_coefficients.zeroize();
        }
        {
            let truncate_to = points_len / 2;
            for coeff in divisor.x_coefficients.iter().skip(truncate_to) {
                debug_assert_eq!(*coeff, <C::FieldElement as Field>::ZERO);
            }
            let mut x_coefficients = Box::from(&divisor.x_coefficients[..truncate_to]);
            core::mem::swap(&mut divisor.x_coefficients, &mut x_coefficients);
            x_coefficients.zeroize();
        }
    };

    // Pair them off until only one remains
    while divs.len() > 1 {
        let mut next_divs = vec![];
        // If there's an odd amount of divisors, carry the odd one out to the next iteration
        if (divs.len() % 2) == 1 {
            next_divs.push(divs.pop().unwrap());
        }

        while let Some((a_points, a, a_div)) = divs.pop() {
            let (b_points, b, b_div) = divs.pop().unwrap();
            let points = a_points + b_points;

            // Merge the two divisors
            let numerator = a_div
                .mul_mod(&b_div, &mut modulus)
                .mul_mod(&line::<C>(a, b), &mut modulus);
            let mut denominator = line::<C>(a, -a).mul_mod(&line::<C>(b, -b), &mut modulus);
            let (mut q, r) = numerator.div_rem(&mut denominator);
            debug_assert!(bool::from(r.is_zero()));
            trim(&mut q, 1 + points);
            next_divs.push((points, a + b, q));
        }

        divs = next_divs;
    }

    // Return the unified divisor
    let (_points, _point, mut divisor) = divs.remove(0);
    trim(&mut divisor, points_len);
    Some(divisor)
}
