use core::{
    iter::Sum,
    ops::{Add, AddAssign, DerefMut as _, Mul, MulAssign, Neg, Sub, SubAssign},
};

use rand_core::RngCore;

use zeroize::Zeroize;
#[rustfmt::skip]
use subtle::{Choice, CtOption, ConstantTimeEq, ConditionallySelectable, ConditionallyNegatable as _};

use group::{
    ff::{Field as _, PrimeField, PrimeFieldBits as _},
    prime::PrimeGroup,
    Group, GroupEncoding,
};

use crate::{field::HelioseleneField, u8_from_bool};
use dalek_ff_group::FieldElement as Field25519;

/// The degree of the interpolator for a scalar multiplication's divisor, on either curve.
///
/// Such a divisor interpolates `NUM_BITS + 1 = 256` points. `ec-divisors` bounds the degree of each
/// polynomial it merges, and refuses to interpolate past the interpolator's degree. For 256
/// points, that bound peaks at 130.
#[cfg(feature = "alloc")]
const SCALAR_MUL_INTERPOLATOR_DEGREE: usize = 130;

macro_rules! curve {
    (
    $Scalar: ident,
    $Field: ident,
    $Point: ident,
    $B: expr,
    $G_Y: expr,
  ) => {
        const G_X: $Field = $Field::from_u256(&U256::from_u8(1));
        const G_Y: $Field = $G_Y;

        const B: $Field = $B;

        /// Last byte of a 32-byte compressed point. The high bit is the sign of `y`.
        const Y_SIGN_BYTE: usize = 31;
        const Y_SIGN_SHIFT: u32 = 7;
        const Y_SIGN_BIT: u8 = 1 << Y_SIGN_SHIFT;

        // Evaluate the curve equation to obtain what would be the `y^2` for this `x`, if it was the
        // `x` coordinate for a valid, on-curve point
        fn curve_equation(x: $Field) -> $Field {
            (x.square() * x) - x.double() - x + B
        }

        fn recover_y(x: $Field) -> CtOption<$Field> {
            // x**3 + -3x + B
            curve_equation(x).sqrt()
        }

        /// Point.
        #[derive(Clone, Copy, Debug)]
        #[repr(C)]
        pub struct $Point {
            x: $Field, // / Z
            y: $Field, // / Z
            z: $Field,
        }

        impl Zeroize for $Point {
            fn zeroize(&mut self) {
                self.x.zeroize();
                self.y.zeroize();
                self.z.zeroize();
                let identity = Self::identity();
                self.x = identity.x;
                self.y = identity.y;
                self.z = identity.z;
            }
        }

        const G: $Point = $Point {
            x: G_X,
            y: G_Y,
            z: $Field::ONE,
        };

        impl ConstantTimeEq for $Point {
            fn ct_eq(&self, other: &Self) -> Choice {
                let x1 = self.x * other.z;
                let x2 = other.x * self.z;

                let y1 = self.y * other.z;
                let y2 = other.y * self.z;

                (self.x.is_zero() & other.x.is_zero()) | (x1.ct_eq(&x2) & y1.ct_eq(&y2))
            }
        }

        impl PartialEq for $Point {
            fn eq(&self, other: &$Point) -> bool {
                self.ct_eq(other).into()
            }
        }

        impl Eq for $Point {}

        impl ConditionallySelectable for $Point {
            fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
                $Point {
                    x: $Field::conditional_select(&a.x, &b.x, choice),
                    y: $Field::conditional_select(&a.y, &b.y, choice),
                    z: $Field::conditional_select(&a.z, &b.z, choice),
                }
            }
        }

        impl Add for $Point {
            type Output = $Point;
            #[allow(non_snake_case)]
            fn add(self, other: Self) -> Self {
                // add-2015-rcb-3
                let X1 = self.x;
                let Y1 = self.y;
                let Z1 = self.z;
                let X2 = other.x;
                let Y2 = other.y;
                let Z2 = other.z;

                let t0 = X1 * X2;
                let t1 = Y1 * Y2;
                let t2 = Z1 * Z2;
                let t3 = X1 + Y1;
                let t4 = X2 + Y2;
                let t3 = t3 * t4;
                let t4 = t0 + t1;
                let t3 = t3 - t4;
                let t4 = Y1 + Z1;
                let X3 = Y2 + Z2;
                let t4 = t4 * X3;
                let X3 = t1 + t2;
                let t4 = t4 - X3;
                let X3 = X1 + Z1;
                let Y3 = X2 + Z2;
                let X3 = X3 * Y3;
                let Y3 = t0 + t2;
                let Y3 = X3 - Y3;
                let Z3 = B * t2;
                let X3 = Y3 - Z3;
                let Z3 = X3.double();
                let X3 = X3 + Z3;
                let Z3 = t1 - X3;
                let X3 = t1 + X3;
                let Y3 = B * Y3;
                let t1 = t2.double();
                let t2 = t1 + t2;
                let Y3 = Y3 - t2;
                let Y3 = Y3 - t0;
                let t1 = Y3.double();
                let Y3 = t1 + Y3;
                let t1 = t0.double();
                let t0 = t1 + t0;
                let t0 = t0 - t2;
                let t1 = t4 * Y3;
                let t2 = t0 * Y3;
                let Y3 = X3 * Z3;
                let Y3 = Y3 + t2;
                let X3 = t3 * X3;
                let X3 = X3 - t1;
                let Z3 = t4 * Z3;
                let t1 = t3 * t0;
                let Z3 = Z3 + t1;

                $Point {
                    x: X3,
                    y: Y3,
                    z: Z3,
                }
            }
        }

        impl AddAssign for $Point {
            fn add_assign(&mut self, other: $Point) {
                *self = *self + other;
            }
        }

        impl Add<&$Point> for $Point {
            type Output = $Point;
            fn add(self, other: &$Point) -> $Point {
                self + *other
            }
        }

        impl AddAssign<&$Point> for $Point {
            fn add_assign(&mut self, other: &$Point) {
                *self += *other;
            }
        }

        impl Neg for $Point {
            type Output = $Point;
            fn neg(self) -> Self {
                $Point {
                    x: self.x,
                    y: -self.y,
                    z: self.z,
                }
            }
        }

        impl Sub for $Point {
            type Output = $Point;
            #[allow(clippy::suspicious_arithmetic_impl)]
            fn sub(self, other: Self) -> Self {
                self + other.neg()
            }
        }

        impl SubAssign for $Point {
            fn sub_assign(&mut self, other: $Point) {
                *self = *self - other;
            }
        }

        impl Sub<&$Point> for $Point {
            type Output = $Point;
            fn sub(self, other: &$Point) -> $Point {
                self - *other
            }
        }

        impl SubAssign<&$Point> for $Point {
            fn sub_assign(&mut self, other: &$Point) {
                *self -= *other;
            }
        }

        impl Group for $Point {
            type Scalar = $Scalar;
            fn random(mut rng: impl RngCore) -> Self {
                loop {
                    let mut bytes = $Field::random(&mut rng).to_repr();
                    let mut_ref: &mut [u8] = bytes.as_mut();
                    mut_ref[Y_SIGN_BYTE] |= u8::try_from(rng.next_u32() % 2).unwrap() * Y_SIGN_BIT;
                    let opt = Self::from_bytes(&bytes);
                    if opt.is_some().into() {
                        return opt.unwrap();
                    }
                }
            }
            fn identity() -> Self {
                $Point {
                    x: $Field::ZERO,
                    y: $Field::ONE,
                    z: $Field::ZERO,
                }
            }
            fn generator() -> Self {
                G
            }
            fn is_identity(&self) -> Choice {
                self.x.ct_eq(&$Field::ZERO)
            }
            #[allow(non_snake_case)]
            fn double(&self) -> Self {
                // dbl-2007-bl-2
                let X1 = self.x;
                let Y1 = self.y;
                let Z1 = self.z;

                let w = (X1 - Z1) * (X1 + Z1);
                let w = w.double() + w;
                let s = (Y1 * Z1).double();
                let ss = s.square();
                let sss = s * ss;
                let R = Y1 * s;
                let RR = R.square();
                let B_ = (X1 * R).double();
                let h = w.square() - B_.double();
                let X3 = h * s;
                let Y3 = w * (B_ - h) - RR.double();
                let Z3 = sss;

                // If self is identity, res will pass is_identity yet have a distinct internal
                // representation and not be well-formed when used for addition
                let res = Self {
                    x: X3,
                    y: Y3,
                    z: Z3,
                };
                // Select identity explicitly if this was identity
                Self::conditional_select(&res, &Self::identity(), self.is_identity())
            }
        }

        impl Sum<$Point> for $Point {
            fn sum<I: Iterator<Item = $Point>>(iter: I) -> $Point {
                let mut res = Self::identity();
                for i in iter {
                    res += i;
                }
                res
            }
        }

        impl<'a> Sum<&'a $Point> for $Point {
            fn sum<I: Iterator<Item = &'a $Point>>(iter: I) -> $Point {
                $Point::sum(iter.cloned())
            }
        }

        impl Mul<$Scalar> for $Point {
            type Output = $Point;
            fn mul(self, mut other: $Scalar) -> $Point {
                // Precompute the optimal amount that's a multiple of 2
                let mut table = [$Point::identity(); 16];
                table[1] = self;
                table[2] = self.double();
                table[3] = table[2] + self;
                table[4] = table[2].double();
                table[5] = table[4] + self;
                table[6] = table[3].double();
                table[7] = table[6] + self;
                table[8] = table[4].double();
                table[9] = table[8] + self;
                table[10] = table[5].double();
                table[11] = table[10] + self;
                table[12] = table[6].double();
                table[13] = table[12] + self;
                table[14] = table[7].double();
                table[15] = table[14] + self;

                let mut res = Self::identity();
                let mut bits = 0;
                for (i, mut bit) in other.to_le_bits().iter_mut().rev().enumerate() {
                    bits <<= 1;
                    let mut bit = u8_from_bool(bit.deref_mut());
                    bits |= bit;
                    bit.zeroize();

                    if ((i + 1) % 4) == 0 {
                        if i != 3 {
                            for _ in 0..4 {
                                res = res.double();
                            }
                        }

                        let mut term = table[0];
                        for (j, candidate) in table[1..].iter().enumerate() {
                            let j = j + 1;
                            term = Self::conditional_select(
                                &term,
                                &candidate,
                                usize::from(bits).ct_eq(&j),
                            );
                        }
                        res += term;
                        bits = 0;
                    }
                }
                other.zeroize();
                res
            }
        }

        impl MulAssign<$Scalar> for $Point {
            fn mul_assign(&mut self, other: $Scalar) {
                *self = *self * other;
            }
        }

        impl Mul<&$Scalar> for $Point {
            type Output = $Point;
            fn mul(self, other: &$Scalar) -> $Point {
                self * *other
            }
        }

        impl MulAssign<&$Scalar> for $Point {
            fn mul_assign(&mut self, other: &$Scalar) {
                *self *= *other;
            }
        }

        impl GroupEncoding for $Point {
            type Repr = <$Field as PrimeField>::Repr;

            fn from_bytes(bytes: &Self::Repr) -> CtOption<Self> {
                let sign = Choice::from((bytes[Y_SIGN_BYTE] & Y_SIGN_BIT) >> Y_SIGN_SHIFT);
                let mut bytes = *bytes;
                let mut_ref: &mut [u8] = bytes.as_mut();
                mut_ref[Y_SIGN_BYTE] &= !Y_SIGN_BIT;

                $Field::from_repr(bytes).and_then(|x| {
                    let is_identity = x.is_zero();

                    let y = recover_y(x).map(|mut y| {
                        y.conditional_negate(y.is_odd().ct_eq(&!sign));
                        y
                    });

                    let affine = y.map(|y| $Point {
                        x,
                        y,
                        z: $Field::ONE,
                    });
                    // `x == 0` is the identity, whichever representative `recover_y` produced.
                    let point = CtOption::conditional_select(
                        &affine,
                        &CtOption::new($Point::identity(), 1.into()),
                        is_identity,
                    );

                    // The identity, and a point whose y is zero, have one canonical sign.
                    let y_is_zero = y.map(|y| y.is_zero()).unwrap_or(0.into());
                    let sign_must_be_clear = is_identity | y_is_zero;
                    CtOption::conditional_select(
                        &CtOption::new($Point::identity(), 0.into()),
                        &point,
                        !(sign & sign_must_be_clear),
                    )
                })
            }

            fn from_bytes_unchecked(bytes: &Self::Repr) -> CtOption<Self> {
                $Point::from_bytes(bytes)
            }

            fn to_bytes(&self) -> Self::Repr {
                // A non-invertible z is the point at infinity, so the affine coordinates are zero.
                let z = self.z.invert().unwrap_or($Field::ZERO);
                let x = self.x * z;
                let y = self.y * z;

                let mut bytes = x.to_repr();
                let mut_ref: &mut [u8] = bytes.as_mut();
                // `is_identity` is `x == 0`, including a representative whose z still inverts.
                // That point has no y-parity, so the sign bit stays clear.
                let clear_sign = x.ct_eq(&$Field::ZERO);
                let y_sign = u8::conditional_select(&y.is_odd().unwrap_u8(), &0, clear_sign);
                mut_ref[Y_SIGN_BYTE] |= y_sign * Y_SIGN_BIT;
                bytes
            }
        }

        impl PrimeGroup for $Point {}

        impl $Point {
            /// Instantiate a point from its `x, y` coordinates in the affine model.
            ///
            /// Returns `None` if the provided coordinates don't satisfy the curve equation.
            // Unfortunately, there's no API in `group` to model affine coordinates, even though there is
            // a trait to model affine points...
            pub fn from_xy(x: $Field, y: $Field) -> CtOption<Self> {
                CtOption::new(
                    Self {
                        x,
                        y,
                        z: $Field::ONE,
                    },
                    y.square().ct_eq(&curve_equation(x)),
                )
            }
        }

        #[cfg(feature = "alloc")]
        impl ec_divisors::DivisorCurve for $Point {
            type FieldElement = $Field;
            type XyPoint = ec_divisors::Projective<Self>;

            type BorrowedInterpolator = &'static ec_divisors::Interpolator<Self>;
            fn interpolator_for_scalar_mul() -> Self::BorrowedInterpolator {
                static PRECOMPUTE: std_shims::sync::LazyLock<ec_divisors::Interpolator<$Point>> =
                    std_shims::sync::LazyLock::new(|| {
                        ec_divisors::Interpolator::new(SCALAR_MUL_INTERPOLATOR_DEGREE)
                    });
                &*PRECOMPUTE
            }

            fn a() -> Self::FieldElement {
                -$Field::from(3u64)
            }
            fn b() -> Self::FieldElement {
                B
            }

            fn to_xy(point: Self) -> Option<(Self::FieldElement, Self::FieldElement)> {
                let z: Self::FieldElement = Option::from(point.z.invert())?;
                Some((point.x * z, point.y * z))
            }
        }

        #[test]
        fn identity_encoding_round_trips_and_rejects_the_sign_bit() {
            use group::{Group as _, GroupEncoding as _};

            let identity = $Point::identity();
            let bytes = identity.to_bytes();
            let decoded = $Point::from_bytes(&bytes).unwrap();
            assert!(bool::from(decoded.x.is_zero()));
            assert!(bool::from(decoded.y.ct_eq(&$Field::ONE)));
            assert!(bool::from(decoded.z.is_zero()));
            assert_eq!(decoded.to_bytes(), bytes);

            let mut signed = bytes;
            signed[Y_SIGN_BYTE] |= Y_SIGN_BIT;
            assert!(Option::<$Point>::from($Point::from_bytes(&signed)).is_none());

            // x == 0 with an invertible z still compares as the identity, and must serialize as one.
            let noncanonical = $Point {
                x: $Field::ZERO,
                y: $Field::ONE,
                z: $Field::ONE,
            };
            assert!(bool::from(noncanonical.is_identity()));
            let encoded = noncanonical.to_bytes();
            assert_eq!(encoded[Y_SIGN_BYTE] & Y_SIGN_BIT, 0);
            assert_eq!(encoded, identity.to_bytes());
            let decoded = $Point::from_bytes(&encoded).unwrap();
            assert!(bool::from(decoded.z.is_zero()));
        }
    };
}

mod helios {
    use crypto_bigint::U256;

    use super::*;
    curve!(
        HelioseleneField,
        Field25519,
        HeliosPoint,
        Field25519::from_u256(&U256::from_be_hex(
            "26bdec0884fe05f20cb42071569fab6432be360d07da8c5b460b82b980fd8c60"
        )),
        Field25519::from_u256(&U256::from_be_hex(
            "611dffc62fe02c759e5ac10f40e009b8e3b147387068aaf810dbdf2d817c67ba"
        )),
    );

    #[test]
    fn test_helios() {
        ff_group_tests::group::test_prime_group_bits::<_, HeliosPoint>(&mut rand_core::OsRng);
    }

    #[test]
    fn divisors_helios() {
        use ec_divisors::testing;
        use group::Group as _;
        use rand_core::OsRng;
        use std_shims::vec::Vec;

        testing::assert_evaluation_points_are_off_curve::<HeliosPoint>();
        for _ in 0..8 {
            testing::assert_scalar_mul_matches_reference::<HeliosPoint>(&mut OsRng);
        }
        for points in [2, 3, 4, 5, 8, 31, 32, 33, 255, 256] {
            let mut points = core::iter::repeat_with(|| HeliosPoint::random(&mut OsRng))
                .take(points - 1)
                .collect::<Vec<_>>();
            points.push(-points.iter().sum::<HeliosPoint>());
            testing::assert_matches_reference(&points);
        }
        testing::assert_complete_where_consecutive_integers_are_not(&mut OsRng, |x| {
            let y = Option::<_>::from(recover_y(x))?;
            Option::<HeliosPoint>::from(HeliosPoint::from_xy(x, y))
        });
    }

    #[test]
    fn generator_helios() {
        use helios::{G, G_X, G_Y};
        assert!(G.x == G_X);
        assert!(G.y == G_Y);
        assert!(recover_y(G.x).unwrap() == G.y);
        assert!(bool::from(!G.y.is_odd()));
    }

    #[test]
    fn zero_x_is_invalid() {
        assert!(Option::<Field25519>::from(recover_y(Field25519::ZERO)).is_none());
    }
}
pub use helios::HeliosPoint;

mod selene {
    use crypto_bigint::U256;

    use super::*;

    curve!(
        Field25519,
        HelioseleneField,
        SelenePoint,
        HelioseleneField(U256::from_be_hex(
            "38c40d10c226ef3bc597c2e1e25bc748e3401c3d031d14ca2265f309ba81efe4"
        )),
        HelioseleneField(U256::from_be_hex(
            "39098c0a54bd9d2781c7d734720d5ca639ee79deeefcd74517fced93ad6635c0"
        )),
    );

    #[test]
    fn test_selene() {
        ff_group_tests::group::test_prime_group_bits::<_, SelenePoint>(&mut rand_core::OsRng);
    }

    #[test]
    fn divisors_selene() {
        use ec_divisors::testing;
        use group::Group as _;
        use rand_core::OsRng;
        use std_shims::vec::Vec;

        testing::assert_evaluation_points_are_off_curve::<SelenePoint>();
        for _ in 0..8 {
            testing::assert_scalar_mul_matches_reference::<SelenePoint>(&mut OsRng);
        }
        for points in [2, 3, 4, 5, 8, 31, 32, 33, 255, 256] {
            let mut points = core::iter::repeat_with(|| SelenePoint::random(&mut OsRng))
                .take(points - 1)
                .collect::<Vec<_>>();
            points.push(-points.iter().sum::<SelenePoint>());
            testing::assert_matches_reference(&points);
        }
        testing::assert_complete_where_consecutive_integers_are_not(&mut OsRng, |x| {
            let y = Option::<_>::from(recover_y(x))?;
            Option::<SelenePoint>::from(SelenePoint::from_xy(x, y))
        });
    }

    #[test]
    fn generator_selene() {
        use selene::{G, G_X, G_Y};
        assert!(G.x == G_X);
        assert!(G.y == G_Y);
        assert!(recover_y(G.x).unwrap() == G.y);
        assert!(bool::from(!G.y.is_odd()));
    }

    #[test]
    fn zero_x_is_invalid() {
        assert!(Option::<HelioseleneField>::from(recover_y(HelioseleneField::ZERO)).is_none());
    }
}
pub use selene::SelenePoint;

// Checks random won't infinitely loop
#[test]
fn random() {
    HeliosPoint::random(&mut rand_core::OsRng);
    SelenePoint::random(&mut rand_core::OsRng);
}
