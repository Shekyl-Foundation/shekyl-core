// Provenance: from monero-oxide's `crypto/fcmps` (upstream monero-oxide/monero-oxide; the Shekyl
// fork, Shekyl-Foundation/monero-oxide), last vendored at fork commit 100473a166. First-party in
// shekyl-core since 2026-12-04; upstream changes are read and ported by review. Licence: MIT
// (LICENSE). See README.md, "Provenance".

use core::ops::Deref as _;

use zeroize::{Zeroize, Zeroizing};

use shekyl_ciphersuite::group::ff::PrimeFieldBits;

use shekyl_ec_divisors::{DivisorCurve, DivisorError, Poly, ScalarDecomposition};

use crate::{FcmpError, Input, Output};

/// Why a blind's divisor is unusable.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UnusableDivisor {
    /// The divisor's `x` coefficient is zero, so it can't be normalized.
    ///
    /// A property of the protocol, held by about one scalar in the curve's order. A fresh blind is
    /// drawn again; [`KBlind`]'s scalar is fixed per output, so that output cannot be spent.
    ZeroXCoefficient,
    /// The divisor could not be built, for this cause.
    Divisor(DivisorError),
}

impl core::fmt::Display for UnusableDivisor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            UnusableDivisor::ZeroXCoefficient => f.write_str("the divisor's x coefficient is zero"),
            UnusableDivisor::Divisor(cause) => write!(f, "the divisor could not be built: {cause}"),
        }
    }
}

impl core::error::Error for UnusableDivisor {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            UnusableDivisor::ZeroXCoefficient => None,
            UnusableDivisor::Divisor(cause) => Some(cause),
        }
    }
}

#[derive(Clone, Zeroize)]
pub(crate) struct ScalarMulAndDivisor<G: DivisorCurve> {
    /// The point resulting from this scalar multiplication.
    pub(crate) point: Zeroizing<G>,
    /// The `x` coordinate of the result of this scalar multiplication.
    pub(crate) x: G::FieldElement,
    /// The `y` coordinate of the result of this scalar multiplication.
    pub(crate) y: G::FieldElement,
    /// The divisor interpolating the inverse of this result with instances of `2**i G`, where `G` is
    /// some generator.
    pub(crate) divisor: Poly<G::FieldElement>,
}

impl<G: DivisorCurve> ScalarMulAndDivisor<G>
where
    G::Scalar: Zeroize + PrimeFieldBits,
{
    fn new(A: G, scalar: &ScalarDecomposition<G::Scalar>) -> Result<Self, UnusableDivisor> {
        // The divisor refuses a generator at the point at infinity, so it is built first
        let divisor = scalar
            .scalar_mul_divisor(A)
            .map_err(UnusableDivisor::Divisor)?
            .normalize_x_coefficient()
            .ok_or(UnusableDivisor::ZeroXCoefficient)?;
        let point = Zeroizing::new(A * scalar.scalar());
        let (x, y) = G::to_xy(*point)
            .expect("a non-zero multiple of a point not at infinity was at infinity");
        Ok(ScalarMulAndDivisor {
            point,
            x,
            y,
            divisor,
        })
    }
}

/// A blind, prepared for usage within the circuit.
#[derive(Zeroize)]
pub(crate) struct PreparedBlind<G: DivisorCurve>
where
    G::Scalar: Zeroize + PrimeFieldBits,
{
    pub(crate) scalar: ScalarDecomposition<G::Scalar>,
    pub(crate) scalar_mul_and_divisor: ScalarMulAndDivisor<G>,
}

impl<G: DivisorCurve> PreparedBlind<G>
where
    G::Scalar: Zeroize + PrimeFieldBits,
{
    fn new(A: G, scalar: ScalarDecomposition<G::Scalar>) -> Result<Self, UnusableDivisor> {
        let scalar_mul_and_divisor = ScalarMulAndDivisor::new(A, &scalar)?;
        Ok(PreparedBlind {
            scalar,
            scalar_mul_and_divisor,
        })
    }
}

/// A blind for `O` (the output's key).
#[derive(Zeroize)]
pub struct OBlind<G: DivisorCurve>(pub(crate) PreparedBlind<G>)
where
    G::Scalar: Zeroize + PrimeFieldBits;
impl<G: DivisorCurve> OBlind<G>
where
    G::Scalar: Zeroize + PrimeFieldBits,
{
    /// Construct a new blind for `O`.
    ///
    /// `scalar` MUST be consumed just once, for a single blind, across any/all contexts.
    ///
    /// This will calculate a divisor and is computationally non-trivial.
    ///
    /// This will return why (in variable time) if the divisor wasn't usable. This function
    /// otherwise executes in constant time.
    pub fn new(T: G, scalar: ScalarDecomposition<G::Scalar>) -> Result<Self, UnusableDivisor>
    where
        G::Scalar: Zeroize + PrimeFieldBits,
    {
        PreparedBlind::new(T, scalar).map(Self)
    }
}

/// A blind for `I` (the output's key image generator).
#[derive(Zeroize)]
pub struct IBlind<G: DivisorCurve>
where
    G::Scalar: Zeroize + PrimeFieldBits,
{
    pub(crate) scalar: ScalarDecomposition<G::Scalar>,
    pub(crate) u: ScalarMulAndDivisor<G>,
    pub(crate) v: ScalarMulAndDivisor<G>,
}
impl<G: DivisorCurve> IBlind<G>
where
    G::Scalar: Zeroize + PrimeFieldBits,
{
    /// Construct a new blind for `I`.
    ///
    /// `scalar` MUST be consumed just once, for a single blind, across any/all contexts.
    ///
    /// This will calculate two divisors (distinct from the other blinds which only calculate one
    /// each) and is computationally non-trivial.
    ///
    /// This will return why (in variable time) if either of the divisors weren't usable. This
    /// function otherwise executes in constant time.
    pub fn new(
        U: G,
        V: G,
        scalar: ScalarDecomposition<G::Scalar>,
    ) -> Result<Self, UnusableDivisor> {
        let u = ScalarMulAndDivisor::new(U, &scalar)?;
        let v = ScalarMulAndDivisor::new(V, &scalar)?;
        Ok(IBlind { scalar, u, v })
    }
}

/// A blind for `I`'s blind.
#[derive(Zeroize)]
pub struct IBlindBlind<G: DivisorCurve>(pub(crate) PreparedBlind<G>)
where
    G::Scalar: Zeroize + PrimeFieldBits;
impl<G: DivisorCurve> IBlindBlind<G>
where
    G::Scalar: Zeroize + PrimeFieldBits,
{
    /// Construct a new blind for `I`'s blind.
    ///
    /// `scalar` MUST be consumed just once, for a single blind, across any/all contexts.
    ///
    /// This will calculate a divisor and is computationally non-trivial.
    ///
    /// This will return why (in variable time) if the divisor wasn't usable. This function
    /// otherwise executes in constant time.
    pub fn new(T: G, scalar: ScalarDecomposition<G::Scalar>) -> Result<Self, UnusableDivisor> {
        PreparedBlind::new(T, scalar).map(Self)
    }
}

/// A blind for `C` (the output's commitment).
#[derive(Zeroize)]
pub struct CBlind<G: DivisorCurve>(pub(crate) PreparedBlind<G>)
where
    G::Scalar: Zeroize + PrimeFieldBits;
impl<G: DivisorCurve> CBlind<G>
where
    G::Scalar: Zeroize + PrimeFieldBits,
{
    /// Construct a new blind for `C`.
    ///
    /// `scalar` MUST be consumed just once, for a single blind, across any/all contexts.
    ///
    /// This will calculate a divisor and is computationally non-trivial.
    ///
    /// This will return why (in variable time) if the divisor wasn't usable. This function
    /// otherwise executes in constant time.
    pub fn new(G: G, scalar: ScalarDecomposition<G::Scalar>) -> Result<Self, UnusableDivisor> {
        PreparedBlind::new(G, scalar).map(Self)
    }
}

/// The blind `r` over `J` opening the PQC leaf commitment `CM = k·G_k + r·J`
/// (Shekyl `PL-D3`).
#[derive(Zeroize)]
pub struct KBlind<G: DivisorCurve>(pub(crate) PreparedBlind<G>)
where
    G::Scalar: Zeroize + PrimeFieldBits;

impl<G: DivisorCurve> KBlind<G>
where
    G::Scalar: Zeroize + PrimeFieldBits,
{
    /// Prepare the blind `r` over the generator `J`.
    ///
    /// Unlike the other blinds, `r`'s value is not single-use, by design: it is the opening
    /// of the output's on-chain commitment `CM`, fixed when the output was created, and every
    /// attempt to spend the output proves with the same `r`. Reuse is sound here because `r`
    /// opens a fixed commitment rather than hiding a public point, and the key image already
    /// links every spend of the output. The value object is still consumed once per proof.
    ///
    /// This will calculate a divisor and is computationally non-trivial.
    ///
    /// This will return why (in variable time) if the divisor wasn't usable. Because `r` is
    /// fixed, a [`UnusableDivisor::ZeroXCoefficient`] here is not cured by retrying: the output
    /// cannot be spent. This function otherwise executes in constant time.
    pub fn new(J: G, scalar: ScalarDecomposition<G::Scalar>) -> Result<Self, UnusableDivisor> {
        PreparedBlind::new(J, scalar).map(Self)
    }
}

/// All of the blinds used for an output, prepared for usage within the circuit.
#[allow(clippy::struct_field_names)]
#[derive(Zeroize)]
pub struct OutputBlinds<G: DivisorCurve>
where
    G::Scalar: Zeroize + PrimeFieldBits,
{
    pub(crate) o_blind: OBlind<G>,
    pub(crate) i_blind: IBlind<G>,
    pub(crate) i_blind_blind: IBlindBlind<G>,
    pub(crate) c_blind: CBlind<G>,
    pub(crate) k_blind: KBlind<G>,
}

impl<G: DivisorCurve> OutputBlinds<G>
where
    G::Scalar: Zeroize + PrimeFieldBits,
{
    /// Construct a new blinded output.
    ///
    /// These blinds MUST be consumed just once across any/all contexts.
    pub fn new(
        o_blind: OBlind<G>,
        i_blind: IBlind<G>,
        i_blind_blind: IBlindBlind<G>,
        c_blind: CBlind<G>,
        k_blind: KBlind<G>,
    ) -> Self {
        Self {
            o_blind,
            i_blind,
            i_blind_blind,
            c_blind,
            k_blind,
        }
    }

    /// Blind an output.
    /// `cm` is the spent leaf's PQC commitment point `CM = k·G_k + r·J`; the
    /// resulting `K = CM - r·J` is the public point the verifier recomputes as
    /// `k·G_k` from the revealed key.
    pub(crate) fn blind(
        &self,
        output: &Output<G>,
        cm: G,
    ) -> Result<Input<<G as DivisorCurve>::FieldElement>, FcmpError> {
        // We add the proven results of the blinds to the input tuple to recalculate the output
        // tuple
        // In order for `input_tuple_value + blind_value = output_tuple_value`,
        // `input_tuple_value = output_tuple_value - blind_value`
        let O_tilde = output.O - self.o_blind.0.scalar_mul_and_divisor.point.deref();
        let I_tilde = output.I - self.i_blind.u.point.deref();
        let C_tilde = output.C - self.c_blind.0.scalar_mul_and_divisor.point.deref();
        // I's blind's blind is not inverted, yet I's blind was prior inverted and remains
        // inverted
        let R = *self.i_blind_blind.0.scalar_mul_and_divisor.point - self.i_blind.v.point.deref();
        let K = cm - self.k_blind.0.scalar_mul_and_divisor.point.deref();
        Input::new(O_tilde, I_tilde, R, C_tilde, K)
    }
}

/// A blind for a branch.
#[derive(Zeroize)]
pub struct BranchBlind<G: DivisorCurve>(pub(crate) PreparedBlind<G>)
where
    G::Scalar: Zeroize + PrimeFieldBits;
impl<G: DivisorCurve> BranchBlind<G>
where
    G::Scalar: Zeroize + PrimeFieldBits,
{
    /// Construct a new blind for a branch.
    ///
    /// `scalar` MUST be consumed just once, for a single blind, across any/all contexts.
    ///
    /// This will calculate a divisor and is computationally non-trivial.
    ///
    /// This will return why (in variable time) if the divisor wasn't usable. This function
    /// otherwise executes in constant time.
    pub fn new(H: G, scalar: ScalarDecomposition<G::Scalar>) -> Result<Self, UnusableDivisor> {
        PreparedBlind::new(H, scalar).map(Self)
    }
}
