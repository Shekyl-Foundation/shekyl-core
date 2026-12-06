// Provenance: from monero-oxide's `crypto/generalized-bulletproofs` (upstream
// monero-oxide/monero-oxide; the Shekyl fork, Shekyl-Foundation/monero-oxide), last vendored at
// fork commit 100473a166. First-party in shekyl-core since 2026-12-04; upstream changes are read
// and ported by review. Licence: MIT (LICENSE). See README.md, "Provenance".

use std_shims::{vec, vec::Vec};

use subtle::ConditionallySelectable;

use shekyl_ciphersuite::{
    group::ff::{BatchInvert as _, Field as _, FromUniformBytes},
    Ciphersuite,
};
use shekyl_multiexp::multiexp_vartime;

use crate::{transcript::*, BatchVerifier, PointVector, ProofGenerators, ScalarVector};

/// The Bulletproofs Inner-Product statement.
///
/// This is for usage with Protocol 2 from the Bulletproofs paper. The opening point is not an
/// input. The prover's transcript is a function of these generators, the `h` weights, `u`, and the
/// witness. The verifier batches the opening and takes that batch weight as an argument to
/// [`IpStatement::verify`].
#[derive(Clone, Debug)]
pub(crate) struct IpStatement<'a, C: Ciphersuite> {
    generators: ProofGenerators<'a, C>,
    // Weights for h_bold
    h_bold_weights: ScalarVector<C::F>,
    // u as the discrete logarithm of G
    u: C::F,
}

/// The witness for the Bulletproofs Inner-Product statement.
#[derive(Clone, Debug)]
pub(crate) struct IpWitness<C: Ciphersuite> {
    // a
    a: ScalarVector<C::F>,
    // b
    b: ScalarVector<C::F>,
}

impl<C: Ciphersuite> IpWitness<C> {
    /// Construct a new witness for an Inner-Product statement.
    ///
    /// This functions return `None` if `a.len() != b.len()` or if the lengths are not a power of
    /// two. An empty witness is padded to length one first, and one is a power of two.
    pub(crate) fn new(mut a: ScalarVector<C::F>, mut b: ScalarVector<C::F>) -> Option<Self> {
        if a.len() != b.len() {
            None?;
        }
        // If no IPA rows were used, pad to have a length of one. Zero is not a
        // power of two, so this has to happen before that check.
        if a.is_empty() {
            a.0.push(C::F::ZERO);
            b.0.push(C::F::ZERO);
        }
        if !a.len().is_power_of_two() {
            None?;
        }
        Some(Self { a, b })
    }
}

impl<'a, C: Ciphersuite> IpStatement<'a, C>
where
    C::F: FromUniformBytes<64>,
{
    /// Create a new Inner-Product statement.
    ///
    /// This does not perform any transcripting of any variables within this statement. They must be
    /// deterministic to the existing transcript.
    //
    /// Returns `None` if `generators.h_bold_slice().len() != h_bold_weights.len()` or if the lengths
    /// are not a power of two.
    pub(crate) fn new(
        generators: ProofGenerators<'a, C>,
        h_bold_weights: ScalarVector<C::F>,
        u: C::F,
    ) -> Option<Self> {
        if generators.h_bold_slice().len() != h_bold_weights.len() {
            None?;
        }
        if !generators.h_bold_slice().len().is_power_of_two() {
            None?;
        }
        Some(Self {
            generators,
            h_bold_weights,
            u,
        })
    }
}

/// An error from proving Inner-Product statements.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum IpProveError {
    /// The generator vector's length was not the witness length.
    ///
    /// Both lengths are powers of two. A longer generator vector is not extra capacity: each round
    /// splits every vector in half, so a different length folds generators the witness does not have.
    IncorrectAmountOfGenerators,
}

impl<C: Ciphersuite> IpStatement<'_, C>
where
    C::F: FromUniformBytes<64>,
    C::G: ConditionallySelectable,
{
    /// Prove for this Inner-Product statement.
    ///
    /// This function executes in constant-time to all secrets as the witness is not considered a
    /// secret (as a Bulletproof is not a zero-knowledge proof).
    pub(crate) fn prove(
        self,
        transcript: &mut Transcript,
        witness: IpWitness<C>,
    ) -> Result<(), IpProveError> {
        let IpStatement {
            generators,
            h_bold_weights,
            u,
        } = self;
        // The base `u` in the paper. The statement stores its discrete log with respect to `g`.
        let u = generators.g() * u;

        // `IpWitness::new` has already required a power-of-two length, so this comparison needs no
        // rounding and cannot overflow.
        if generators.len() != witness.a.len() {
            Err(IpProveError::IncorrectAmountOfGenerators)?;
        }
        // Acquire a local copy of the generators
        let mut g_bold = PointVector::<C>(generators.g_bold_slice().to_vec());
        let mut h_bold =
            PointVector::<C>(generators.h_bold_slice().to_vec()).mul_vec(&h_bold_weights);

        let IpWitness { mut a, mut b } = witness;

        // `else: (n > 1)` case, lines 18-35 of the Bulletproofs paper
        // This interprets `g_bold.len()` as `n`
        while g_bold.len() > 1 {
            // Split a, b, g_bold, h_bold in half for lines 20-24. Every vector shares the generators'
            // power-of-two length, so the halves are equal and fold element by element.
            let half = a.len() / 2;
            let (a1, a2) = a.split(half);
            let (b1, b2) = b.split(half);

            let (g_bold1, g_bold2) = g_bold.split();
            let (h_bold1, h_bold2) = h_bold.split();

            // cl, cr, lines 21-22
            let cl = b2.inner_product(a1.0.iter());
            let cr = a2.inner_product(b1.0.iter());

            let L = {
                let mut L_terms = Vec::with_capacity(1 + (2 * g_bold1.len()));
                for (a, g) in a1.0.iter().zip(g_bold2.0.iter()) {
                    L_terms.push((*a, *g));
                }
                for (b, h) in b2.0.iter().zip(h_bold1.0.iter()) {
                    L_terms.push((*b, *h));
                }
                L_terms.push((cl, u));
                // Uses vartime since this isn't a ZK proof
                multiexp_vartime(&L_terms)
            };

            let R = {
                let mut R_terms = Vec::with_capacity(1 + (2 * g_bold1.len()));
                for (a, g) in a2.0.iter().zip(g_bold1.0.iter()) {
                    R_terms.push((*a, *g));
                }
                for (b, h) in b1.0.iter().zip(h_bold2.0.iter()) {
                    R_terms.push((*b, *h));
                }
                R_terms.push((cr, u));
                multiexp_vartime(&R_terms)
            };

            // Now that we've calculate L, R, transcript them to receive x (26-27)
            transcript.push_point(&L);
            transcript.push_point(&R);
            let x: C::F = transcript.challenge::<C>();
            let x_inv = x.invert().expect("transcript challenge was 0");

            // The prover and verifier now calculate the following (28-31)
            g_bold = PointVector(Vec::with_capacity(g_bold1.len()));
            for (a, b) in g_bold1.0.into_iter().zip(g_bold2.0) {
                g_bold.0.push(multiexp_vartime(&[(x_inv, a), (x, b)]));
            }
            h_bold = PointVector(Vec::with_capacity(h_bold1.len()));
            for (a, b) in h_bold1.0.into_iter().zip(h_bold2.0) {
                h_bold.0.push(multiexp_vartime(&[(x, a), (x_inv, b)]));
            }

            // 32-34
            a = a1 * x;
            let a2 = a2 * x_inv;
            for (a, a2) in a.0.iter_mut().zip(a2.0.iter()) {
                *a += a2;
            }
            b = b1 * x_inv;
            let b2 = b2 * x;
            for (b, b2) in b.0.iter_mut().zip(b2.0.iter()) {
                *b += b2;
            }
        }

        // `if n = 1` case from line 14-17

        // Sanity
        debug_assert_eq!(g_bold.len(), 1);
        debug_assert_eq!(h_bold.len(), 1);
        debug_assert_eq!(a.len(), 1);
        debug_assert_eq!(b.len(), 1);

        // We simply send a/b
        transcript.push_scalar(a[0]);
        transcript.push_scalar(b[0]);
        Ok(())
    }
}

/// An error from verifying Inner-Product statements.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum IpVerifyError {
    /// The proof wasn't complete and the necessary values could not be read from the transcript.
    IncompleteProof,
}

impl<C: Ciphersuite> IpStatement<'_, C>
where
    C::F: FromUniformBytes<64>,
{
    /*
    This has room for optimization worth investigating further. It currently takes
    an iterative approach. It can be optimized further via divide and conquer.

    Assume there are 4 challenges.

    Iterative approach (current):
      1. Do the optimal multiplications across challenge column 0 and 1.
      2. Do the optimal multiplications across that result and column 2.
      3. Do the optimal multiplications across that result and column 3.

    Divide and conquer (worth investigating further):
      1. Do the optimal multiplications across challenge column 0 and 1.
      2. Do the optimal multiplications across challenge column 2 and 3.
      3. Multiply both results together.

    When there are 4 challenges (n=16), the iterative approach does 28 multiplications
    versus divide and conquer's 24.
    */
    fn challenge_products(challenges: &[(C::F, C::F)]) -> Vec<C::F> {
        let mut products = vec![C::F::ONE; 1 << challenges.len()];

        if !challenges.is_empty() {
            products[0] = challenges[0].1;
            products[1] = challenges[0].0;

            for (j, challenge) in challenges.iter().enumerate().skip(1) {
                let mut slots = (1 << (j + 1)) - 1;
                while slots > 0 {
                    products[slots] = products[slots / 2] * challenge.0;
                    products[slots - 1] = products[slots / 2] * challenge.1;

                    slots = slots.saturating_sub(2);
                }
            }

            // Sanity check since if the above failed to populate, it'd be critical
            for product in &products {
                debug_assert!(!bool::from(product.is_zero()));
            }
        }

        products
    }

    /// Queue an Inner-Product proof for batch verification.
    ///
    /// `verifier_weight` scales this proof's terms in the batch. The caller multiplies the opening
    /// point by the same weight when it contributes that point to the batch.
    ///
    /// This will return `Err(_)` if there is an error. This will return `Ok(_)` if the proof was
    /// successfully queued for batch verification. The caller is required to verify the batch in
    /// order to ensure the proof is actually correct.
    ///
    /// If this proof returns `Err(_)`, the BatchVerifier MUST be assumed corrupted and discarded.
    pub(crate) fn verify(
        self,
        verifier_weight: C::F,
        verifier: &mut BatchVerifier<C>,
        transcript: &mut VerifierTranscript,
    ) -> Result<(), IpVerifyError> {
        if verifier.g_bold.len() < self.generators.len() {
            verifier.g_bold.resize(self.generators.len(), C::F::ZERO);
        }
        if verifier.h_bold.len() < self.generators.len() {
            verifier.h_bold.resize(self.generators.len(), C::F::ZERO);
        }

        let IpStatement {
            generators,
            h_bold_weights,
            u,
        } = self;

        // Calculate the discrete log w.r.t. 2 for the amount of generators present
        let mut lr_len = 0;
        while (1 << lr_len) < generators.g_bold_slice().len() {
            lr_len += 1;
        }

        // Again, we start with the `else: (n > 1)` case

        // We need x, x_inv per lines 25-27 for lines 28-31
        let mut L = Vec::with_capacity(lr_len);
        let mut R = Vec::with_capacity(lr_len);
        let mut xs: Vec<C::F> = Vec::with_capacity(lr_len);
        for _ in 0..lr_len {
            L.push(
                transcript
                    .read_point::<C>()
                    .map_err(|_| IpVerifyError::IncompleteProof)?,
            );
            R.push(
                transcript
                    .read_point::<C>()
                    .map_err(|_| IpVerifyError::IncompleteProof)?,
            );
            let x = transcript.challenge::<C>();
            assert!(!bool::from(x.is_zero()), "transcript challenge was 0");
            xs.push(x);
        }

        // We calculate their inverse in batch
        let mut x_invs = xs.clone();
        (&mut x_invs).batch_invert();

        // Now, with x and x_inv, we need to calculate g_bold', h_bold', P'
        //
        // For the sake of performance, we solely want to calculate all of these in terms of scalings
        // for g_bold, h_bold, P, and don't want to actually perform intermediary scalings of the
        // points
        //
        // L and R are easy, as it's simply x**2, x**-2
        //
        // For the series of g_bold, h_bold, we use the `challenge_products` function
        // For how that works, please see its own documentation
        let product_cache = {
            let mut challenges = Vec::with_capacity(lr_len);
            verifier.additional.reserve(2 * lr_len);
            let x_iter = xs.into_iter().zip(x_invs);
            let lr_iter = L.into_iter().zip(R);
            for ((x, x_inv), (L, R)) in x_iter.zip(lr_iter) {
                challenges.push((x, x_inv));
                verifier.additional.push((verifier_weight * x.square(), L));
                verifier
                    .additional
                    .push((verifier_weight * x_inv.square(), R));
            }

            Self::challenge_products(&challenges)
        };

        // And now for the `if n = 1` case
        let a = transcript
            .read_scalar::<C>()
            .map_err(|_| IpVerifyError::IncompleteProof)?;
        let b = transcript
            .read_scalar::<C>()
            .map_err(|_| IpVerifyError::IncompleteProof)?;
        let c = a * b;

        // The multiexp of these terms equate to the final permutation of P
        // We now add terms for a * g_bold' + b * h_bold' b + c * u, with the scalars negative such
        // that the terms sum to 0 for an honest prover

        // The g_bold * a term case from line 16
        #[allow(clippy::needless_range_loop)]
        for i in 0..generators.g_bold_slice().len() {
            verifier.g_bold[i] -= verifier_weight * product_cache[i] * a;
        }
        // The h_bold * b term case from line 16
        for i in 0..generators.h_bold_slice().len() {
            verifier.h_bold[i] -= verifier_weight
                * product_cache[product_cache.len() - 1 - i]
                * b
                * h_bold_weights[i];
        }
        // The c * u term case from line 16
        verifier.g -= verifier_weight * c * u;

        Ok(())
    }
}
