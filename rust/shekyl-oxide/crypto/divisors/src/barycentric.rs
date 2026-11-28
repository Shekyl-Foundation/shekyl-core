use alloc::{boxed::Box, vec, vec::Vec};
use core::ops::{AddAssign, Mul};

use zeroize::{Zeroize, Zeroizing};

use ff::{BatchInvert as _, Field, PrimeField};

use crate::DivisorCurve;

/// The coefficients for a univariate polynomial with the leading coefficient _first_.
#[cfg_attr(test, derive(Debug, PartialEq))]
#[derive(Clone)]
struct UnivariatePoly<F>(Vec<F>);

impl<F: Field> AddAssign<&Self> for UnivariatePoly<F> {
    /// Panics if the polynomials are of different lengths.
    fn add_assign(&mut self, rhs: &Self) {
        assert_eq!(self.0.len(), rhs.0.len());
        for i in 0..self.0.len() {
            self.0[i] += rhs.0[i];
        }
    }
}

impl<F: Field> Mul<F> for UnivariatePoly<F> {
    type Output = Self;
    fn mul(mut self, scalar: F) -> Self {
        for coeff in &mut self.0 {
            *coeff *= scalar;
        }
        self
    }
}

impl<F: Field> UnivariatePoly<F> {
    #[cfg(test)]
    fn eval(&self, x: F) -> F {
        self.0.iter().fold(F::ZERO, |acc, coeff| (acc * x) + coeff)
    }

    // Mul by `x + c`.
    fn mul_x_c(&mut self, c: F) {
        let coeffs = &mut self.0;
        coeffs.push(F::ZERO);
        let mut prior_coeff = coeffs[0];
        for coeff in &mut coeffs[1..] {
            let this_coeff = *coeff;
            *coeff += prior_coeff * c;
            prior_coeff = this_coeff;
        }
    }

    /// Divide the polynomial by `x + c` for given `c`.
    ///
    /// Executes in time variable to the length of the polynomial.
    fn div_x_c(mut self, c: F) -> (Self, F) {
        let coeffs = &mut self.0;
        if coeffs.is_empty() {
            return (Self(vec![]), F::ZERO);
        }
        let mut new_coeff = coeffs.remove(0);
        for coeff in coeffs {
            let this_coeff = *coeff;
            *coeff = new_coeff;
            new_coeff = this_coeff - (new_coeff * c);
        }
        let remainder = new_coeff;
        (self, remainder)
    }
}

/// The points a divisor's polynomials are evaluated at.
///
/// The calculator divides evaluations by the evaluations of `x - x_i`, where `x_i` is the `x`
/// coordinate of a point on the curve. That division is only defined where the evaluation isn't
/// zero, which is to say at any `x` other than `x_i`. A domain of points which are the `x`
/// coordinate of _no_ point on the curve accordingly makes it defined for every `x_i`.
#[derive(Clone)]
pub(crate) struct EvaluationDomain<F: PrimeField>(Box<[F]>);

impl<F: PrimeField> EvaluationDomain<F> {
    /// The `size` smallest non-negative integers which aren't the `x` coordinate of any point on
    /// the curve `y^2 = x^3 + a x + b`.
    ///
    /// `x` is such a coordinate if and only if `x^3 + a x + b` has a square root, where zero is its
    /// own (the point `(x, 0)`).
    ///
    /// This runs in variable time, solely with regard to the (public) curve.
    ///
    /// This panics if the field doesn't have `size` such elements.
    pub(crate) fn off_curve(a: F, b: F, size: usize) -> Self {
        let mut points = Vec::with_capacity(size);
        let mut candidate = F::ZERO;
        while points.len() < size {
            let y_squared = ((candidate.square() + a) * candidate) + b;
            if bool::from(y_squared.sqrt().is_none()) {
                points.push(candidate);
            }
            candidate += F::ONE;
            assert!(
                !bool::from(candidate.is_zero()),
                "the field has too few elements off the curve for this domain"
            );
        }
        Self(points.into_boxed_slice())
    }

    /// The domain `0 .. size`, regardless of any curve.
    ///
    /// The calculator is NOT complete over this domain. It exists for the tests to demonstrate so.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn consecutive(size: usize) -> Self {
        Self(
            core::iter::successors(Some(F::ZERO), |prev| Some(*prev + F::ONE))
                .take(size)
                .collect::<Box<[_]>>(),
        )
    }

    pub(crate) fn points(&self) -> &[F] {
        &self.0
    }
}

struct Weights<F: Field> {
    inverted_weights: Box<[F]>,
    l: UnivariatePoly<F>,
}

impl<F: PrimeField> Weights<F> {
    /// `l(x) = (x - x_0)(x - x_1)...(x - x_n)`, for the domain's points `x_i`.
    fn l(domain: &EvaluationDomain<F>) -> UnivariatePoly<F> {
        let mut poly = UnivariatePoly(vec![F::ONE]);
        for point in domain.points() {
            poly.mul_x_c(-*point);
        }
        poly
    }

    /// The Barycentric weights for this domain, inverted.
    ///
    /// The weight for `x_i` is the product of `x_i - x_j` for every other point `x_j`, which is
    /// non-zero as a domain's points are distinct.
    fn new(domain: &EvaluationDomain<F>) -> Self {
        let points = domain.points();
        assert!(!points.is_empty());

        let mut inverted_weights = points
            .iter()
            .enumerate()
            .map(|(i, x_i)| {
                let others = points.iter().enumerate().filter(|(j, _)| *j != i);
                others.fold(F::ONE, |weight, (_, x_j)| weight * (*x_i - x_j))
            })
            .collect::<Box<[_]>>();
        (&mut inverted_weights).batch_invert();

        Weights {
            inverted_weights,
            l: Self::l(domain),
        }
    }

    fn li(&self, domain: &EvaluationDomain<F>, i: usize) -> UnivariatePoly<F> {
        ({
            let (li, rem) = self.l.clone().div_x_c(-domain.points()[i]);
            // The `l` polynomial is the product of `x - x_i`, ensuring we can divide out `x - x_i`
            debug_assert_eq!(rem, F::ZERO);
            li
        }) * self.inverted_weights[i]
    }
}

/// Lagrange interpolation over a domain.
#[derive(Clone)]
struct Lagrange<F: PrimeField> {
    domain: EvaluationDomain<F>,
    lagrange_polys: Vec<UnivariatePoly<F>>,
}

impl<F: PrimeField + Zeroize> Lagrange<F> {
    fn over(domain: EvaluationDomain<F>) -> Self {
        let weights = Weights::new(&domain);
        let lagrange_polys = (0..domain.points().len())
            .map(|i| weights.li(&domain, i))
            .collect();
        Self {
            domain,
            lagrange_polys,
        }
    }

    /// Returns `None` if not enough evaluations were provided to attempt interpolation.
    fn interpolate(&self, evals: &[F]) -> Option<Zeroizing<Vec<F>>> {
        if evals.len() < self.lagrange_polys.len() {
            None?;
        }

        let domain_size = self.lagrange_polys.len();
        let mut poly = Zeroizing::new(vec![F::ZERO; domain_size]);
        for (eval, li) in evals.iter().zip(&self.lagrange_polys) {
            for (res, li) in poly.iter_mut().zip(li.0.iter().rev()) {
                *res += *li * *eval;
            }
        }
        Some(poly)
    }
}

/// A precomputed box which can perform Lagrange interpolation, for divisors on the curve `C`.
///
/// This box is able to interpolate evaluations of a polynomial to recover the original polynomial.
/// Notably, when this box is constructed, the degree of the output polynomial must be specified,
/// and the amount of evaluations provided MUST exceed the degree of the output polynomial.
///
/// It also fixes the points those evaluations are taken at, which are specific to the curve (none
/// is the `x` coordinate of any of its points). This is why it is bound to the curve by its type.
#[derive(Clone)]
pub struct Interpolator<C: DivisorCurve>(Lagrange<C::FieldElement>);

impl<C: DivisorCurve> Interpolator<C> {
    /// Create a new box eligible for Lagrange interpolation.
    ///
    /// This may panic if the degree is `usize::MAX` or if the field has no more than `degree`
    /// elements which aren't the `x` coordinate of a point on the curve.
    pub fn new(degree: usize) -> Self {
        Self(Lagrange::over(EvaluationDomain::off_curve(
            C::a(),
            C::b(),
            degree + 1,
        )))
    }

    /// An interpolator over the domain `0 ..= degree`, over which the calculator is NOT complete.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn over_consecutive(degree: usize) -> Self {
        Self(Lagrange::over(EvaluationDomain::consecutive(degree + 1)))
    }

    pub(super) fn degree(&self) -> usize {
        self.0.lagrange_polys.len() - 1
    }

    /// The points the evaluations to interpolate are taken at.
    pub(super) fn domain(&self) -> &EvaluationDomain<C::FieldElement> {
        &self.0.domain
    }

    /// Attempt to reconstruct the original polynomial via interpolation.
    ///
    /// The returned polynomial will have its leading coefficient _last_.
    ///
    /// Returns `None` if not enough evaluations were provided to attempt interpolation. Returns
    /// garbage if the polynomial's degree exceeds this interpolator's.
    pub(super) fn interpolate(
        &self,
        evals: &[C::FieldElement],
    ) -> Option<Zeroizing<Vec<C::FieldElement>>> {
        self.0.interpolate(evals)
    }
}

#[test]
fn test_div_x_c() {
    use crate::Poly;
    use dalek_ff_group::Scalar;
    use rand_core::OsRng;

    {
        assert_eq!(
            UnivariatePoly(vec![]).div_x_c(Scalar::random(&mut OsRng)),
            (UnivariatePoly(vec![]), Scalar::ZERO)
        );
    }
    {
        let c0 = Scalar::random(&mut OsRng);
        assert_eq!(
            UnivariatePoly(vec![c0]).div_x_c(Scalar::random(&mut OsRng)),
            (UnivariatePoly(vec![]), c0)
        );
    }
    for i in 2..256 {
        let mut coeffs = UnivariatePoly(vec![Scalar::ZERO; i]);
        for coeff in &mut coeffs.0 {
            *coeff = Scalar::random(&mut OsRng);
        }
        let poly = Poly::<Scalar> {
            zero_coefficient: *coeffs.0.last().unwrap(),
            x_coefficients: coeffs.0[..(i - 1)].iter().copied().rev().collect(),
            yx_coefficients: vec![],
            y_coefficients: Box::default(),
        };
        let denom = Scalar::random(&mut OsRng);
        let (coeffs_div, coeffs_rem) = coeffs.div_x_c(denom);
        let (poly_div, poly_rem) = poly.div_rem(&mut Poly {
            zero_coefficient: denom,
            x_coefficients: Box::from([Scalar::ONE]),
            yx_coefficients: vec![],
            y_coefficients: Box::default(),
        });
        assert_eq!(*coeffs_div.0.last().unwrap(), poly_div.zero_coefficient);
        assert_eq!(poly_div.x_coefficients.last(), Some(&Scalar::ZERO));
        assert_eq!(
            &coeffs_div.0[..(coeffs_div.0.len() - 1)]
                .iter()
                .copied()
                .rev()
                .collect::<Vec<_>>(),
            &poly_div.x_coefficients[..(poly_div.x_coefficients.len() - 1)]
        );
        assert!(poly_div.yx_coefficients.is_empty());
        assert!(poly_div.y_coefficients.is_empty());
        assert_eq!(coeffs_rem, poly_rem.zero_coefficient);
        assert!(poly_rem.x_coefficients.is_empty());
        assert!(poly_rem.yx_coefficients.is_empty());
        assert!(poly_rem.y_coefficients.is_empty());
    }
}

#[test]
fn interpolation() {
    use dalek_ff_group::Scalar;
    use rand_core::OsRng;

    for i in 2..256 {
        let mut evals = vec![Scalar::ZERO; i];
        for eval in &mut evals {
            *eval = Scalar::random(&mut OsRng);
        }

        // Any distinct points form a domain to interpolate over
        let domain = EvaluationDomain(
            core::iter::repeat_with(|| Scalar::random(&mut OsRng))
                .take(i)
                .collect::<Box<[_]>>(),
        );
        let lagrange = Lagrange::over(domain.clone());
        let coeffs = UnivariatePoly(
            lagrange
                .interpolate(&evals)
                .unwrap()
                .iter()
                .copied()
                .rev()
                .collect(),
        );
        for (point, eval) in domain.points().iter().zip(evals) {
            assert_eq!(coeffs.eval(*point), eval);
        }
    }
}
