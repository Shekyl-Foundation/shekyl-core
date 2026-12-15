// Provenance: from monero-oxide's `crypto/divisors` (upstream monero-oxide/monero-oxide; the Shekyl
// fork, Shekyl-Foundation/monero-oxide), last vendored at fork commit 100473a166. First-party in
// shekyl-core since 2026-12-04; upstream changes are read and ported by review. Licence: MIT
// (LICENSE). See README.md, "Provenance".

/// The degrees of a divisor's polynomials, bounded by how many points it interpolates.
///
/// A divisor `f = A(x) - y B(x)` of `n` affine points (with multiplicity) which sum to the
/// identity has a single pole, of order `n`, at infinity, and is unique up to a constant. `x` has
/// a pole of order 2 there and `y` one of order 3. So `2 deg(A) <= n` and `3 + 2 deg(B) <= n`.
///
/// This is the one statement of that bound. The interpolator's size, the amount of points
/// `new_divisor` accepts for an interpolator, and the lengths a divisor is trimmed to all read it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct DegreeBounds {
    a: usize,
    b: Option<usize>,
}

impl DegreeBounds {
    /// The bounds for a divisor interpolating this many points.
    pub(crate) const fn for_points(point_count: usize) -> Self {
        Self {
            a: point_count / 2,
            b: point_count.div_ceil(2).checked_sub(2),
        }
    }

    /// The highest degree `A` may have, `floor(n / 2)`.
    pub(crate) const fn a(self) -> usize {
        self.a
    }

    /// The highest degree `B` may have, `ceil(n / 2) - 2`, or `None` if `B` is zero.
    pub(crate) const fn b(self) -> Option<usize> {
        self.b
    }

    /// The amount of evaluations which determine such a divisor's polynomials.
    ///
    /// `A` has the higher bound, and a polynomial of degree `d` is determined by `d + 1` evaluations.
    /// The arithmetic on evaluations is exact whatever the degree of an intermediate product, so
    /// only the divisor returned has to fit.
    pub(crate) const fn evaluations(self) -> usize {
        self.a + 1
    }
}
