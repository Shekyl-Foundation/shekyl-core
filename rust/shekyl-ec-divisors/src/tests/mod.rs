// Provenance: from monero-oxide's `crypto/divisors` (upstream monero-oxide/monero-oxide; the Shekyl
// fork, Shekyl-Foundation/monero-oxide), last vendored at fork commit 100473a166. First-party in
// shekyl-core since 2026-12-04; upstream changes are read and ported by review. Licence: MIT
// (LICENSE). See README.md, "Provenance".

use rand_core::OsRng;

use dalek_ff_group::{EdwardsPoint, FieldElement};
use group::{
    ff::{Field as _, PrimeField as _},
    Group as _, GroupEncoding as _,
};

use crate::{
    degree::DegreeBounds, new_divisor, reference::slope_intercept, testing, DivisorCurve,
    DivisorError, Poly,
};

mod poly;

/// Create a divisor with the evaluation-form calculator, as the prover does.
fn fast_divisor<C: DivisorCurve>(points: &[C]) -> Result<Poly<C::FieldElement>, DivisorError> {
    let interpolator = testing::interpolator_for_point_count::<C>(points.len());
    let points = points
        .iter()
        .copied()
        .map(C::XyPoint::from)
        .collect::<Vec<_>>();
    new_divisor::<C>(&points, &interpolator)
}

// Equation 4 in the security proofs
fn check_divisor<C: DivisorCurve>(points: Vec<C>) {
    // Create the divisor
    let divisor = fast_divisor::<C>(&points).unwrap();
    let eval = |c| {
        let (x, y) = C::to_xy(c).unwrap();
        divisor.eval(x, y)
    };

    // Decide challenges
    let c0 = C::random(&mut OsRng);
    let c1 = C::random(&mut OsRng);
    let c2 = -(c0 + c1);
    let (slope, intercept) = slope_intercept::<C>(c0, c1);

    let mut rhs = <C as DivisorCurve>::FieldElement::ONE;
    for point in points {
        let (x, y) = C::to_xy(point).unwrap();
        rhs *= intercept - (y - (slope * x));
    }
    assert_eq!(eval(c0) * eval(c1) * eval(c2), rhs);
}

fn test_divisor<C: DivisorCurve>() {
    for i in 1..=(C::Scalar::NUM_BITS + 1) {
        println!("Test iteration {i}");

        // Select points
        let mut points = vec![];
        for _ in 0..i {
            points.push(C::random(&mut OsRng));
        }
        points.push(-points.iter().sum::<C>());
        println!("Points {}", points.len());

        // Perform the original check
        check_divisor(points.clone());

        // The calculator must agree with the construction over `Poly`'s arithmetic
        testing::assert_matches_reference(&points);

        // Create the divisor
        let divisor = fast_divisor::<C>(&points).unwrap();

        // The trimmed lengths are the divisor's, for this many points. The total still fits the
        // circuit row, which has room for 255 coefficients.
        let bounds = DegreeBounds::for_points(points.len());
        let (x_len, yx_len) = (bounds.a(), bounds.b().unwrap_or(0));
        let yx_actual = divisor
            .yx_coefficients
            .first()
            .map(|slice| slice.len())
            .unwrap_or(0);
        assert_eq!(divisor.x_coefficients.len(), x_len);
        assert_eq!(yx_actual, yx_len);
        assert!(1 + yx_actual + x_len.saturating_sub(1) < 255);

        // Decide challgenges
        let c0 = C::random(&mut OsRng);
        let c1 = C::random(&mut OsRng);
        let c2 = -(c0 + c1);
        let (slope, intercept) = slope_intercept::<C>(c0, c1);

        // Perform the Logarithmic derivative check
        {
            let dx_over_dz = {
                let dx = Poly {
                    y_coefficients: Box::default(),
                    yx_coefficients: vec![],
                    x_coefficients: vec![C::FieldElement::ZERO, C::FieldElement::from(3)]
                        .into_boxed_slice(),
                    zero_coefficient: C::a(),
                };

                let dy = Poly {
                    y_coefficients: vec![C::FieldElement::from(2)].into_boxed_slice(),
                    yx_coefficients: vec![],
                    x_coefficients: Box::default(),
                    zero_coefficient: C::FieldElement::ZERO,
                };

                let dz = (dy.clone() * -slope) + dx;

                // We want dx/dz, and dz/dx is equal to dy/dx - slope
                // Sagemath claims this, dy / dz, is the proper inverse
                (dy, dz)
            };

            {
                let sanity_eval = |c| {
                    let (x, y) = C::to_xy(c).unwrap();
                    dx_over_dz.0.eval(x, y) * dx_over_dz.1.eval(x, y).invert().unwrap()
                };
                let sanity = sanity_eval(c0) + sanity_eval(c1) + sanity_eval(c2);
                // This verifies the dx/dz polynomial is correct
                assert_eq!(sanity, C::FieldElement::ZERO);
            }

            // Logarithmic derivative check
            let test = |divisor: Poly<_>| {
                let (dx, dy) = divisor.differentiate();

                let lhs = |c| {
                    let (x, y) = C::to_xy(c).unwrap();

                    let n_0 = (C::FieldElement::from(3) * (x * x)) + C::a();
                    let d_0 = (C::FieldElement::from(2) * y).invert().unwrap();
                    let p_0_n_0 = n_0 * d_0;

                    let n_1 = dy.eval(x, y);
                    let first = p_0_n_0 * n_1;

                    let second = dx.eval(x, y);

                    let d_1 = divisor.eval(x, y);

                    let fraction_1_n = first + second;
                    let fraction_1_d = d_1;

                    let fraction_2_n = dx_over_dz.0.eval(x, y);
                    let fraction_2_d = dx_over_dz.1.eval(x, y);

                    fraction_1_n * fraction_2_n * (fraction_1_d * fraction_2_d).invert().unwrap()
                };
                let lhs = lhs(c0) + lhs(c1) + lhs(c2);

                let mut rhs = C::FieldElement::ZERO;
                for point in &points {
                    let (x, y) = <C as DivisorCurve>::to_xy(*point).unwrap();
                    rhs += (intercept - (y - (slope * x))).invert().unwrap();
                }

                assert_eq!(lhs, rhs);
            };
            // Test the divisor and the divisor with a normalized x coefficient
            test(divisor.clone());
            test(divisor.normalize_x_coefficient().unwrap());
        }
    }
}

fn test_same_point<C: DivisorCurve>() {
    let mut points = vec![C::random(&mut OsRng)];
    points.push(points[0]);
    points.push(-points.iter().sum::<C>());
    check_divisor(points);
}

fn test_subset_sum_to_infinity<C: DivisorCurve>() {
    // Internally, a binary tree algorithm is used
    // This executes the first pass to end up with [0, 0] for further reductions
    {
        let mut points = vec![C::random(&mut OsRng)];
        points.push(-points[0]);

        let next = C::random(&mut OsRng);
        points.push(next);
        points.push(-next);
        check_divisor(points);
    }

    // This executes the first pass to end up with [0, X, -X, 0]
    {
        let mut points = vec![C::random(&mut OsRng)];
        points.push(-points[0]);

        let x_1 = C::random(&mut OsRng);
        let x_2 = C::random(&mut OsRng);
        points.push(x_1);
        points.push(x_2);

        points.push(-x_1);
        points.push(-x_2);

        let next = C::random(&mut OsRng);
        points.push(next);
        points.push(-next);
        check_divisor(points);
    }
}

/// The point of Ed25519's prime-order subgroup with this `x` coordinate on Wei25519, if any.
///
/// This inverts the map `EdwardsPoint::to_xy` applies, and is checked against it.
fn ed25519_point_with_x(wei_x: FieldElement) -> Option<EdwardsPoint> {
    // The Montgomery `u` coordinate is `x - (486662 / 3)`, and the Edwards `y` is `(u - 1) / (u + 1)`
    let montgomery_a_over_three =
        FieldElement::from(486_662u64) * FieldElement::from(3u64).invert().unwrap();
    let u = wei_x - montgomery_a_over_three;
    let y =
        (u - FieldElement::ONE) * Option::<FieldElement>::from((u + FieldElement::ONE).invert())?;
    let point = Option::<EdwardsPoint>::from(EdwardsPoint::from_bytes(&y.to_repr()))?;
    (EdwardsPoint::to_xy(point)?.0 == wei_x).then_some(point)
}

#[test]
fn degree_bounds_follow_the_pole_order() {
    // `2 deg(A) <= n` and `3 + 2 deg(B) <= n`, for every amount of points a divisor may have
    for points in 2..512 {
        let bounds = DegreeBounds::for_points(points);
        assert!(2 * bounds.a() <= points);
        assert!(
            2 * (bounds.a() + 1) > points,
            "{points} points: the bound on A isn't tight"
        );
        match bounds.b() {
            Some(b) => {
                assert!((3 + (2 * b)) <= points);
                assert!(
                    (3 + (2 * (b + 1))) > points,
                    "{points} points: the bound on B isn't tight"
                );
            }
            None => assert!(points < 3, "{points} points have a non-zero B"),
        }
        assert_eq!(bounds.evaluations(), bounds.a() + 1);
    }
}

/// A polynomial shaped as a divisor is, with every coefficient one.
fn poly_of_ones(x_len: usize, yx_len: usize) -> Poly<FieldElement> {
    Poly {
        y_coefficients: vec![FieldElement::ONE].into_boxed_slice(),
        yx_coefficients: vec![vec![FieldElement::ONE; yx_len].into_boxed_slice()],
        x_coefficients: vec![FieldElement::ONE; x_len].into_boxed_slice(),
        zero_coefficient: FieldElement::ONE,
    }
}

#[test]
fn the_trim_refuses_a_non_zero_coefficient_past_the_bound() {
    // Five points: `deg A <= 2` and `deg B <= 1`
    let bounds = DegreeBounds::for_points(5);
    assert_eq!((bounds.a(), bounds.b()), (2, Some(1)));

    // Zeros past the bounds are dropped
    let mut padded = poly_of_ones(2, 1);
    padded.x_coefficients = vec![FieldElement::ONE, FieldElement::ONE, FieldElement::ZERO].into();
    padded.yx_coefficients[0] = vec![FieldElement::ONE, FieldElement::ZERO].into();
    let trimmed = padded
        .trimmed_to(bounds)
        .expect("only zeros were past the bounds");
    assert_eq!(trimmed.x_coefficients.len(), 2);
    assert_eq!(trimmed.yx_coefficients[0].len(), 1);

    // A non-zero coefficient past either bound is refused
    assert!(
        poly_of_ones(3, 1).trimmed_to(bounds).is_none(),
        "a non-zero x^3 was dropped"
    );
    assert!(
        poly_of_ones(2, 2).trimmed_to(bounds).is_none(),
        "a non-zero y x^2 was dropped"
    );

    // Two points have no `B`, so a non-zero `y` is past the bound
    let bounds = DegreeBounds::for_points(2);
    assert_eq!(bounds.b(), None);
    let mut without_y = poly_of_ones(1, 0);
    without_y.y_coefficients = vec![FieldElement::ZERO].into();
    assert!(
        without_y.trimmed_to(bounds).is_some(),
        "a divisor without `B` was refused"
    );
    assert!(
        poly_of_ones(1, 0).trimmed_to(bounds).is_none(),
        "a non-zero y was dropped"
    );
}

#[test]
fn test_divisor_ed25519() {
    // Since we're implementing Wei25519 ourselves, check the isomorphism works as expected
    {
        let incomplete_add = |p1, p2| {
            let (x1, y1) = EdwardsPoint::to_xy(p1).unwrap();
            let (x2, y2) = EdwardsPoint::to_xy(p2).unwrap();

            // mmadd-1998-cmo
            let u = y2 - y1;
            let uu = u * u;
            let v = x2 - x1;
            let vv = v * v;
            let vvv = v * vv;
            let R = vv * x1;
            let A = uu - vvv - R.double();
            let x3 = v * A;
            let y3 = (u * (R - A)) - (vvv * y1);
            let z3 = vvv;

            // Normalize from XYZ to XY
            let x3 = x3 * z3.invert().unwrap();
            let y3 = y3 * z3.invert().unwrap();

            // Edwards addition -> Wei25519 coordinates should be equivalent to Wei25519 addition
            assert_eq!(EdwardsPoint::to_xy(p1 + p2).unwrap(), (x3, y3));
        };

        for _ in 0..256 {
            incomplete_add(
                EdwardsPoint::random(&mut OsRng),
                EdwardsPoint::random(&mut OsRng),
            );
        }
    }

    testing::assert_calculator_on_curve(&mut OsRng, ed25519_point_with_x);

    test_same_point::<EdwardsPoint>();
    test_subset_sum_to_infinity::<EdwardsPoint>();
    test_divisor::<EdwardsPoint>();
}

#[test]
fn test_to_xy_matches_upstream() {
    let reader = include_str!("./tests.txt");
    for line in reader.lines() {
        let mut words = line.split_whitespace();

        let command = words.next().unwrap();
        match command {
            "point_to_wei_x_y" => {
                let point = hex::decode(words.next().unwrap()).unwrap();
                let point = Option::<EdwardsPoint>::from(EdwardsPoint::from_bytes(
                    &point.try_into().unwrap(),
                ))
                .expect("ed25519 test vector must decode");
                let (actual_wei_x, actual_wei_y) =
                    EdwardsPoint::to_xy(point).expect("decoded point must have affine coordinates");

                let mut get_next_fe = || {
                    let fe_repr = hex::decode(words.next().unwrap()).unwrap();
                    FieldElement::from_repr(fe_repr.try_into().unwrap()).unwrap()
                };
                let expected_wei_x = get_next_fe();
                let expected_wei_y = get_next_fe();

                assert_eq!(actual_wei_x, expected_wei_x);
                assert_eq!(actual_wei_y, expected_wei_y);
            }
            _ => unreachable!("unknown command"),
        }
    }
}
