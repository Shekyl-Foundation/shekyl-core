// Provenance: from serai's `crypto/dalek-ff-group` (upstream serai-dex/serai), published on
// crates.io as dalek-ff-group 0.5.0. First-party in shekyl-core since 2026-12-04; upstream changes
// are read and ported by review. Licence: MIT (LICENSE). See README.md, "Provenance".

#![deny(unsafe_code)]
#![cfg_attr(docsrs, feature(doc_auto_cfg))]
#![no_std] // Prevents writing new code, in what should be a simple wrapper, which requires std
#![doc = include_str!("../README.md")]

use core::{
    borrow::Borrow,
    hash::{Hash, Hasher},
    iter::{Iterator, Sum},
    ops::{Add, AddAssign, Deref, Mul, MulAssign, Neg, Sub, SubAssign},
};

use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

use rand_core::RngCore;

use subtle::{Choice, CtOption};

use curve25519_dalek::{
    constants,
    edwards::{CompressedEdwardsY, EdwardsPoint as DEdwardsPoint},
};
pub use curve25519_dalek::{RistrettoPoint, Scalar};

use group::{prime::PrimeGroup, Group, GroupEncoding};

mod fiat;
mod field;
pub use field::FieldElement;

mod ciphersuite;
pub use crate::ciphersuite::{Ed25519, Ristretto};

use core::hint::black_box;

fn u8_from_bool(bit_ref: &mut bool) -> u8 {
    let bit_ref = black_box(bit_ref);

    let mut bit = black_box(*bit_ref);
    #[allow(clippy::cast_lossless)]
    let res = black_box(bit as u8);
    bit.zeroize();
    debug_assert!((res | 1) == 1);

    bit_ref.zeroize();
    res
}

// Convert a boolean to a Choice in a *presumably* constant time manner
fn choice(mut value: bool) -> Choice {
    Choice::from(u8_from_bool(&mut value))
}

macro_rules! math_op {
    (
    $Value: ident,
    $Other: ident,
    $Op: ident,
    $op_fn: ident,
    $Assign: ident,
    $assign_fn: ident,
    $function: expr
  ) => {
        impl $Op<$Other> for $Value {
            type Output = $Value;
            fn $op_fn(self, other: $Other) -> Self::Output {
                Self($function(self.0, other.0))
            }
        }
        impl $Assign<$Other> for $Value {
            fn $assign_fn(&mut self, other: $Other) {
                self.0 = $function(self.0, other.0);
            }
        }
        impl<'a> $Op<&'a $Other> for $Value {
            type Output = $Value;
            fn $op_fn(self, other: &'a $Other) -> Self::Output {
                Self($function(self.0, other.0))
            }
        }
        impl<'a> $Assign<&'a $Other> for $Value {
            fn $assign_fn(&mut self, other: &'a $Other) {
                self.0 = $function(self.0, other.0);
            }
        }
    };
}
pub(crate) use math_op;

macro_rules! math {
    ($Value: ident, $Factor: ident, $add: expr, $sub: expr, $mul: expr) => {
        math_op!($Value, $Value, Add, add, AddAssign, add_assign, $add);
        math_op!($Value, $Value, Sub, sub, SubAssign, sub_assign, $sub);
        math_op!($Value, $Factor, Mul, mul, MulAssign, mul_assign, $mul);
    };
}
pub(crate) use math;

/// `$Op<$Other>` and `$Op<&$Other>`, with their assigning forms, for an operand
/// that is not a wrapper: the scalar a point is multiplied by.
macro_rules! math_op_without_wrapping {
    (
    $Value: ident,
    $Other: ident,
    $Op: ident,
    $op_fn: ident,
    $Assign: ident,
    $assign_fn: ident,
    $function: expr
  ) => {
        impl $Op<$Other> for $Value {
            type Output = $Value;
            fn $op_fn(self, other: $Other) -> Self::Output {
                Self($function(self.0, other))
            }
        }
        impl $Assign<$Other> for $Value {
            fn $assign_fn(&mut self, other: $Other) {
                self.0 = $function(self.0, other);
            }
        }
        impl<'a> $Op<&'a $Other> for $Value {
            type Output = $Value;
            fn $op_fn(self, other: &'a $Other) -> Self::Output {
                Self($function(self.0, other))
            }
        }
        impl<'a> $Assign<&'a $Other> for $Value {
            fn $assign_fn(&mut self, other: &'a $Other) {
                self.0 = $function(self.0, other);
            }
        }
    };
}

/// An element of Ed25519's prime-order subgroup, over dalek's point.
///
/// Every operation keeps a value in the subgroup. The field is private, so a
/// value is made in one of three ways: decoded and tested
/// ([`GroupEncoding::from_bytes`]), from a dalek point and tested
/// ([`EdwardsPoint::from_dalek`]), or from a dalek point with the test skipped
/// ([`EdwardsPoint::from_dalek_unchecked`]), which every caller justifies where
/// it calls it. Reading the dalek point goes through [`Deref`].
#[derive(Clone, Copy, PartialEq, Eq, Debug, Zeroize)]
pub struct EdwardsPoint(DEdwardsPoint);

impl EdwardsPoint {
    /// `point` as an element of the prime-order subgroup, or none when it has a
    /// torsion component: the test [`GroupEncoding::from_bytes`] applies to a
    /// decoded point, for a point computed in dalek.
    #[must_use]
    pub fn from_dalek(point: DEdwardsPoint) -> CtOption<Self> {
        CtOption::new(Self(point), choice(point.is_torsion_free()))
    }

    /// `point` taken as an element of the prime-order subgroup without the
    /// torsion test. Every operation on the result assumes it is in the
    /// subgroup. A caller states why it is (a cofactor-cleared hash, a
    /// multiple of a prime-order generator), or why a point outside it is
    /// meant (the FCMP++ padding leaf).
    #[must_use]
    pub const fn from_dalek_unchecked(point: DEdwardsPoint) -> Self {
        Self(point)
    }
}

impl Deref for EdwardsPoint {
    type Target = DEdwardsPoint;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Borrow<DEdwardsPoint> for EdwardsPoint {
    fn borrow(&self) -> &DEdwardsPoint {
        &self.0
    }
}

impl Borrow<DEdwardsPoint> for &EdwardsPoint {
    fn borrow(&self) -> &DEdwardsPoint {
        &self.0
    }
}

impl ConstantTimeEq for EdwardsPoint {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl ConditionallySelectable for EdwardsPoint {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self(DEdwardsPoint::conditional_select(&a.0, &b.0, choice))
    }
}

math_op!(
    EdwardsPoint,
    EdwardsPoint,
    Add,
    add,
    AddAssign,
    add_assign,
    DEdwardsPoint::add
);
math_op!(
    EdwardsPoint,
    EdwardsPoint,
    Sub,
    sub,
    SubAssign,
    sub_assign,
    DEdwardsPoint::sub
);
math_op_without_wrapping!(
    EdwardsPoint,
    Scalar,
    Mul,
    mul,
    MulAssign,
    mul_assign,
    DEdwardsPoint::mul
);

impl Neg for EdwardsPoint {
    type Output = Self;
    fn neg(self) -> Self::Output {
        Self(-self.0)
    }
}

/// The basepoint for this curve.
pub const ED25519_BASEPOINT_POINT: EdwardsPoint = EdwardsPoint(constants::ED25519_BASEPOINT_POINT);

impl Sum<EdwardsPoint> for EdwardsPoint {
    fn sum<I: Iterator<Item = EdwardsPoint>>(iter: I) -> EdwardsPoint {
        Self(DEdwardsPoint::sum(iter))
    }
}
impl<'a> Sum<&'a EdwardsPoint> for EdwardsPoint {
    fn sum<I: Iterator<Item = &'a EdwardsPoint>>(iter: I) -> EdwardsPoint {
        Self(DEdwardsPoint::sum(iter))
    }
}

impl Group for EdwardsPoint {
    type Scalar = Scalar;
    fn random(mut rng: impl RngCore) -> Self {
        loop {
            let mut bytes = [0; 32];
            rng.fill_bytes(&mut bytes);
            let Some(point) = Option::<EdwardsPoint>::from(EdwardsPoint::from_bytes(&bytes)) else {
                continue;
            };
            // Ban identity, per the trait specification
            if !bool::from(point.is_identity()) {
                return point;
            }
        }
    }
    fn identity() -> Self {
        Self(DEdwardsPoint::identity())
    }
    fn generator() -> Self {
        ED25519_BASEPOINT_POINT
    }
    fn is_identity(&self) -> Choice {
        self.0.ct_eq(&DEdwardsPoint::identity())
    }
    fn double(&self) -> Self {
        Self(self.0.double())
    }
}

/// The identity's canonical encoding: `y = 1`, the sign bit clear.
const IDENTITY_ENCODING: [u8; 32] = {
    let mut bytes = [0; 32];
    bytes[0] = 1;
    bytes
};

impl GroupEncoding for EdwardsPoint {
    type Repr = [u8; 32];

    /// The point `bytes` encode, or none when they encode no point, a point
    /// with a torsion component, or a point by an encoding that is not its
    /// canonical one. Of the forty encodings with `y` not below `p` or a sign
    /// bit over `x = 0`, dalek decodes some, and the torsion test leaves three:
    /// `y = p + 1` under either sign bit and `y = 1` under a set one, each the
    /// identity. The identity is taken only from its canonical encoding
    /// (`y = 1`, the sign bit clear), so every point decoded here was read from
    /// its canonical encoding (`tests::every_non_canonical_encoding_is_refused`).
    fn from_bytes(bytes: &Self::Repr) -> CtOption<Self> {
        let decompressed = CompressedEdwardsY(*bytes).decompress();
        // A refused encoding stands in as the identity, so the torsion test
        // has a point to read; the choice carries the refusal.
        let point = decompressed.unwrap_or(DEdwardsPoint::identity());
        // The identity is the one point a non-canonical encoding decodes to
        // past the torsion test; only its canonical encoding is taken.
        let canonical =
            !point.ct_eq(&DEdwardsPoint::identity()) | bytes.as_slice().ct_eq(&IDENTITY_ENCODING);
        CtOption::new(
            Self(point),
            choice(black_box(decompressed).is_some()) & choice(point.is_torsion_free()) & canonical,
        )
    }

    /// [`GroupEncoding::from_bytes`]: the subgroup test is kept, the decode
    /// costs far more.
    fn from_bytes_unchecked(bytes: &Self::Repr) -> CtOption<Self> {
        EdwardsPoint::from_bytes(bytes)
    }

    fn to_bytes(&self) -> Self::Repr {
        self.0.to_bytes()
    }
}

impl PrimeGroup for EdwardsPoint {}

// Support being used as a key in a table
// While it is expensive as a key, due to the field operations required, there's frequently
// use cases for public key -> value lookups
impl Hash for EdwardsPoint {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.to_bytes().hash(state);
    }
}

#[cfg(test)]
mod tests;
