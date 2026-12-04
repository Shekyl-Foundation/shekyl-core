use std_shims::io;

use rand_core::{CryptoRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use blake2::{Blake2b512, Digest};

use shekyl_ciphersuite::{
    group::{
        ff::{Field, PrimeField},
        Group, GroupEncoding,
    },
    Ciphersuite,
};
use shekyl_ed25519::{Ed25519, EdwardsPoint, Scalar};

use shekyl_curve_generators::{FCMP_PLUS_PLUS_U, FCMP_PLUS_PLUS_V, T};
use shekyl_types::TxSignableHash;

use crate::{Input, Output};

/// A multisignature algorithm for a secret-shared `y`, supporting outgoing view keys.
#[cfg(all(feature = "std", feature = "multisig"))]
pub mod multisig;

// Membership-only spend authority (the `R_O` leg of SAL, no key image).
pub mod membership_only;

/// Build a fixed-width 64-byte domain-separation tag from a human-readable label.
///
/// Both SAL-family challenge transcripts (full and membership-only) open with one of
/// these tags as their first field. The field is 64 bytes — the membership-only label
/// is 36 bytes and would overflow a 32-byte field — and zero-padded so the challenge
/// preimage stays length-regular: every field in both preimages is fixed-width, so the
/// tag occupies an invariant position and cross-type preimage collision requires a
/// Blake2b collision across differing first blocks. The tag is preimage-only, never on
/// the wire. See `docs/design/FCMP_MEMBERSHIP_ONLY.md` §4.
pub(crate) const fn sal_dst(label: &[u8]) -> [u8; 64] {
    assert!(
        label.len() <= 64,
        "SAL DST label exceeds the 64-byte tag field"
    );
    let mut tag = [0u8; 64];
    let mut i = 0;
    while i < label.len() {
        tag[i] = label[i];
        i += 1;
    }
    tag
}

/// Whether every 64-byte tag in `tags` is pairwise distinct.
///
/// Backs the `const` distinctness assertions for the domain-separation and
/// nonce-synthesis tags. A manual byte loop is used because array `PartialEq` is not
/// `const` under the crate's MSRV; consolidating it here keeps that custom logic in one
/// audited place rather than repeated per assertion site.
pub(crate) const fn tags_pairwise_distinct(tags: &[[u8; 64]]) -> bool {
    let mut i = 0;
    while i < tags.len() {
        let mut j = i + 1;
        while j < tags.len() {
            let mut identical = true;
            let mut k = 0;
            while k < 64 {
                if tags[i][k] != tags[j][k] {
                    identical = false;
                }
                k += 1;
            }
            if identical {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    true
}

/// Domain-separation tag for the full SAL (key-image-carrying) challenge transcript.
pub(crate) const SAL_FULL_DST: [u8; 64] = sal_dst(b"Shekyl FCMP++ SAL full v1");

/// Domain-separation tag for the membership-only (no key image) challenge transcript.
pub(crate) const SAL_MEMBERSHIP_ONLY_DST: [u8; 64] =
    sal_dst(b"Shekyl FCMP++ SAL membership-only v1");

// The two proof types must never share a challenge transcript prefix.
const _: () = assert!(
    tags_pairwise_distinct(&[SAL_FULL_DST, SAL_MEMBERSHIP_ONLY_DST]),
    "SAL domain-separation tags must be distinct"
);

/// A re-randomized output.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct RerandomizedOutput {
    input: Input,
    r_o: <Ed25519 as Ciphersuite>::F,
    r_i: <Ed25519 as Ciphersuite>::F,
    r_r_i: <Ed25519 as Ciphersuite>::F,
    r_c: <Ed25519 as Ciphersuite>::F,
}

impl core::fmt::Debug for RerandomizedOutput {
    fn fmt(&self, fmt: &mut core::fmt::Formatter<'_>) -> Result<(), core::fmt::Error> {
        fmt.debug_struct("RerandomizedOutput")
            .field("input", &self.input)
            .finish_non_exhaustive()
    }
}

impl RerandomizedOutput {
    /// Re-randomize an output with fully random blinds.
    pub fn new(rng: &mut (impl RngCore + CryptoRng), output: Output) -> RerandomizedOutput {
        let r_c = <Ed25519 as Ciphersuite>::F::random(&mut *rng);
        Self::with_commitment_blind(rng, output, r_c)
    }

    /// Re-randomize so the pseudo-out opens to `pseudo_out_blind`.
    ///
    /// `commitment_mask` is `z` in `C = z·G + amount·H`. The commitment blind
    /// is `r_c = pseudo_out_blind − z`, so
    /// `C~ = C + r_c·G = pseudo_out_blind·G + amount·H`. The solo prover and
    /// the multisig SAL proposer both balance through this function, so the
    /// equation has one definition. The other three blinds are drawn from `rng`.
    pub fn for_pseudo_out(
        rng: &mut (impl RngCore + CryptoRng),
        output: Output,
        commitment_mask: <Ed25519 as Ciphersuite>::F,
        pseudo_out_blind: <Ed25519 as Ciphersuite>::F,
    ) -> RerandomizedOutput {
        let r_c = Zeroizing::new(pseudo_out_blind - commitment_mask);
        Self::with_commitment_blind(rng, output, *r_c)
    }

    /// Re-randomize an output using a caller-specified commitment blind `r_c`.
    ///
    /// The resulting pseudo-out is `C_tilde = C + r_c * G`, so the pseudo-out
    /// blinding factor equals the original commitment mask plus `r_c`.
    /// A spend that must open to a chosen pseudo-out blind calls
    /// [`Self::for_pseudo_out`] instead of subtracting here.
    /// All other rerandomization scalars (`r_o`, `r_i`, `r_r_i`) remain random.
    pub fn with_commitment_blind(
        rng: &mut (impl RngCore + CryptoRng),
        output: Output,
        r_c: <Ed25519 as Ciphersuite>::F,
    ) -> RerandomizedOutput {
        let r_o = <Ed25519 as Ciphersuite>::F::random(&mut *rng);
        let r_i = <Ed25519 as Ciphersuite>::F::random(&mut *rng);
        let r_r_i = <Ed25519 as Ciphersuite>::F::random(&mut *rng);

        Self::with_blinds(output, r_o, r_i, r_r_i, r_c)
    }

    /// Re-randomize an output with explicit, caller-derived blinds.
    ///
    /// Used by the membership-only prove path, whose blinds are synthesized
    /// RFC-6979-style rather than drawn raw from an RNG
    /// (`membership_only::membership_only_rerandomize`).
    ///
    /// This constructor performs no validation of the blinds. A zero blind yields a
    /// rerandomized component equal to its base, which is a direct linkability defect
    /// for the membership-only flow. Any caller deriving blinds (rather than drawing
    /// them uniformly, where degeneracy is a ~2^-252 event) must run
    /// [`membership_only::check_nondegenerate`] on the result, as
    /// `membership_only_rerandomize` does.
    pub(crate) fn with_blinds(
        output: Output,
        r_o: <Ed25519 as Ciphersuite>::F,
        r_i: <Ed25519 as Ciphersuite>::F,
        r_r_i: <Ed25519 as Ciphersuite>::F,
        r_c: <Ed25519 as Ciphersuite>::F,
    ) -> RerandomizedOutput {
        let O_tilde = output.O() + (EdwardsPoint(*T) * r_o);
        let I_tilde = output.I() + (EdwardsPoint(*FCMP_PLUS_PLUS_U) * r_i);
        let R = (EdwardsPoint(*FCMP_PLUS_PLUS_V) * r_i) + (EdwardsPoint(*T) * r_r_i);
        let C_tilde = output.C() + (<Ed25519 as Ciphersuite>::generator() * r_c);

        RerandomizedOutput {
            input: Input {
                O_tilde,
                I_tilde,
                R,
                C_tilde,
            },
            r_o,
            r_i,
            r_r_i,
            r_c,
        }
    }

    /// Write a re-randomized output.
    ///
    /// This allows saving a re-randomization to prove for the output's membership later.
    ///
    /// This does contain secrets which allow linking an output to the input its spent with.
    pub fn write(&self, writer: &mut impl io::Write) -> io::Result<()> {
        self.input.write_full(writer)?;
        writer.write_all(&self.r_o.to_repr())?;
        writer.write_all(&self.r_i.to_repr())?;
        writer.write_all(&self.r_r_i.to_repr())?;
        writer.write_all(&self.r_c.to_repr())
    }

    /// Read a re-randomized output.
    pub fn read(reader: &mut impl io::Read) -> io::Result<Self> {
        Ok(Self {
            input: Input::read_full(reader)?,
            r_o: Ed25519::read_F(reader)?,
            r_i: Ed25519::read_F(reader)?,
            r_r_i: Ed25519::read_F(reader)?,
            r_c: Ed25519::read_F(reader)?,
        })
    }

    // The FCMP code expects these as used in the proof, which adds these blinds to the blinded
    // values to recover the original values (requiring their negation)
    /// The scalar to use with `OBlind::new`.
    ///
    /// This is the additive inverse of the re-randomization applied to the `y T` term.
    pub fn o_blind(&self) -> <Ed25519 as Ciphersuite>::F {
        -self.r_o
    }
    /// The scalar to use with `IBlind::new`.
    pub fn i_blind(&self) -> <Ed25519 as Ciphersuite>::F {
        -self.r_i
    }
    /// The scalar to use with `IBlindBlind::new`.
    // I's blind's blind is kept in its actual form
    pub fn i_blind_blind(&self) -> <Ed25519 as Ciphersuite>::F {
        self.r_r_i
    }
    /// The scalar to use with `CBlind::new`.
    pub fn c_blind(&self) -> <Ed25519 as Ciphersuite>::F {
        -self.r_c
    }

    /// The input tuple produced by this output and set of rerandomizations.
    pub fn input(&self) -> Input {
        self.input
    }
}

/// The opening for the O~, I~, R of an Input tuple.
///
/// This does not open C~ as it's unnecessary for the purposes of this proof.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct OpenedInputTuple {
    input: Input,
    // O~ = xG + yT
    x: <Ed25519 as Ciphersuite>::F,
    y: <Ed25519 as Ciphersuite>::F,
    // R = r_i V + r_r_i T
    r_i: <Ed25519 as Ciphersuite>::F,
    r_r_i: <Ed25519 as Ciphersuite>::F,
}

impl OpenedInputTuple {
    /// Open a re-randomized output as necessary for spending it.
    ///
    /// x and y are for the x and y variables in `O = xG + yT`.
    pub fn open(
        rerandomized_output: &RerandomizedOutput,
        x: &<Ed25519 as Ciphersuite>::F,
        y: &<Ed25519 as Ciphersuite>::F,
    ) -> Option<OpenedInputTuple> {
        // Verify the opening is consistent.
        let mut y_tilde = rerandomized_output.r_o + y;
        if (<Ed25519 as Ciphersuite>::generator() * x) + (EdwardsPoint(*T) * y_tilde)
            != rerandomized_output.input.O_tilde
        {
            y_tilde.zeroize();
            None?;
        }
        Some(OpenedInputTuple {
            input: rerandomized_output.input,
            x: *x,
            y: y_tilde,
            r_i: rerandomized_output.r_i,
            r_r_i: rerandomized_output.r_r_i,
        })
    }
}

/// The Spend-Authorization and Linkability proof for an input under FCMP++.
// BP+ and GSP Conjuction from Cypher Stack's Review of the FCMP++ Composition
#[derive(Clone, PartialEq, Eq, Debug, Zeroize)]
pub struct SpendAuthAndLinkability {
    P: <Ed25519 as Ciphersuite>::G,
    A: <Ed25519 as Ciphersuite>::G,
    B: <Ed25519 as Ciphersuite>::G,
    R_O: <Ed25519 as Ciphersuite>::G,
    R_P: <Ed25519 as Ciphersuite>::G,
    R_L: <Ed25519 as Ciphersuite>::G,
    s_alpha: <Ed25519 as Ciphersuite>::F,
    s_beta: <Ed25519 as Ciphersuite>::F,
    s_delta: <Ed25519 as Ciphersuite>::F,
    s_y: <Ed25519 as Ciphersuite>::F,
    s_z: <Ed25519 as Ciphersuite>::F,
    s_r_p: <Ed25519 as Ciphersuite>::F,
}

impl SpendAuthAndLinkability {
    /// Byte length of a serialized SAL leg: 6 points (`P`, `A`, `B`, `R_O`, `R_P`,
    /// `R_L`) plus 6 scalars (`s_alpha`, `s_beta`, `s_delta`, `s_y`, `s_z`, `s_r_p`).
    ///
    /// Single source of truth for the SAL contribution to [`crate::FcmpPlusPlus::proof_size`].
    /// Asserted against the actual [`SpendAuthAndLinkability::write`] footprint in the
    /// crate tests.
    pub const WIRE_SIZE: usize = 12 * crate::ED25519_REPR_BYTES;

    #[allow(clippy::too_many_arguments)]
    fn challenge(
        signable_tx_hash: TxSignableHash,
        input: &Input,
        L: EdwardsPoint,
        P: EdwardsPoint,
        A: EdwardsPoint,
        B: EdwardsPoint,
        R_O: EdwardsPoint,
        R_P: EdwardsPoint,
        R_L: EdwardsPoint,
    ) -> Scalar {
        let mut transcript = Blake2b512::new();

        // Proof-type domain separation: a full SAL challenge can never collide with a
        // membership-only challenge (`docs/design/FCMP_MEMBERSHIP_ONLY.md` §4.2).
        transcript.update(SAL_FULL_DST);
        transcript.update(signable_tx_hash);
        input.transcript(&mut transcript, L);

        transcript.update(P.to_bytes());
        transcript.update(A.to_bytes());
        transcript.update(B.to_bytes());
        transcript.update(R_O.to_bytes());
        transcript.update(R_P.to_bytes());
        transcript.update(R_L.to_bytes());

        Scalar::from_hash(transcript.clone())
    }

    /// Prove a Spend-Authorization and Linkability proof.
    pub fn prove(
        rng: &mut (impl RngCore + CryptoRng),
        signable_tx_hash: TxSignableHash,
        opening: &OpenedInputTuple,
    ) -> (<Ed25519 as Ciphersuite>::G, SpendAuthAndLinkability) {
        let G = <Ed25519 as Ciphersuite>::G::generator();
        let T_ = EdwardsPoint(*T);
        let U = EdwardsPoint(*FCMP_PLUS_PLUS_U);
        let V = EdwardsPoint(*FCMP_PLUS_PLUS_V);

        let L = (opening.input.I_tilde * opening.x) - (U * (opening.r_i * opening.x));

        let alpha = Zeroizing::new(<Ed25519 as Ciphersuite>::F::random(&mut *rng));
        let beta = Zeroizing::new(<Ed25519 as Ciphersuite>::F::random(&mut *rng));
        let delta = Zeroizing::new(<Ed25519 as Ciphersuite>::F::random(&mut *rng));
        let mu = Zeroizing::new(<Ed25519 as Ciphersuite>::F::random(&mut *rng));
        let r_y = Zeroizing::new(<Ed25519 as Ciphersuite>::F::random(&mut *rng));
        let r_z = Zeroizing::new(<Ed25519 as Ciphersuite>::F::random(&mut *rng));
        let r_p = Zeroizing::new(<Ed25519 as Ciphersuite>::F::random(&mut *rng));
        let r_r_p = Zeroizing::new(<Ed25519 as Ciphersuite>::F::random(&mut *rng));

        let x_r_i = Zeroizing::new(opening.x * opening.r_i);

        let P = (G * opening.x) + (V * opening.r_i) + (U * *x_r_i) + (T_ * *r_p);

        let alpha_G = G * *alpha;

        let A = alpha_G
            + (V * *beta)
            + (U * ((*alpha * opening.r_i) + (*beta * opening.x)))
            + (T_ * *delta);
        let B = (U * (*alpha * *beta)) + (T_ * *mu);

        let R_O = alpha_G + (T_ * *r_y);
        let R_P = (U * *r_z) + (T_ * *r_r_p);
        let R_L = (opening.input.I_tilde * *alpha) - (U * *r_z);

        let e = Self::challenge(signable_tx_hash, &opening.input, L, P, A, B, R_O, R_P, R_L);

        let s_alpha = *alpha + (e * opening.x);
        let s_beta = *beta + (e * opening.r_i);
        let s_delta = *mu + (e * *delta) + (*r_p * e.square());
        let s_y = *r_y + (e * opening.y);
        // z is x_r_i
        let s_z = *r_z + (e * *x_r_i);
        // r_p is overloaded into r_p' and r_p'' by the paper, hence this distinguishing
        let r_p_double_quote = Zeroizing::new(*r_p - opening.y - opening.r_r_i);
        let s_r_p = *r_r_p + (e * *r_p_double_quote);

        (
            L,
            SpendAuthAndLinkability {
                P,
                A,
                B,
                R_O,
                R_P,
                R_L,
                s_alpha,
                s_beta,
                s_delta,
                s_y,
                s_z,
                s_r_p,
            },
        )
    }

    /// Verify a Spend-Authorization and Linkability proof.
    ///
    /// This only queues the proof for batch verification. The BatchVerifier MUST also be verified.
    ///
    /// If this function returns an error, the BatchVerifier MUST be considered corrupted and
    /// discarded.
    #[allow(clippy::result_unit_err)]
    pub fn verify(
        &self,
        rng: &mut (impl RngCore + CryptoRng),
        verifier: &mut shekyl_multiexp::BatchVerifier<(), <Ed25519 as Ciphersuite>::G>,
        signable_tx_hash: TxSignableHash,
        input: &Input,
        L: <Ed25519 as Ciphersuite>::G,
    ) {
        let G = <Ed25519 as Ciphersuite>::G::generator();
        let T_ = EdwardsPoint(*T);
        let U = EdwardsPoint(*FCMP_PLUS_PLUS_U);
        let V = EdwardsPoint(*FCMP_PLUS_PLUS_V);

        let e = Self::challenge(
            signable_tx_hash,
            input,
            L,
            self.P,
            self.A,
            self.B,
            self.R_O,
            self.R_P,
            self.R_L,
        );

        // BP+ Verification Statement
        verifier.queue(
            rng,
            (),
            [
                (e * e, self.P),
                (e, self.A),
                (Scalar::ONE, self.B),
                // RHS
                (-(self.s_alpha * e), G),
                (-(self.s_beta * e), V),
                (-(self.s_alpha * self.s_beta), U),
                (-self.s_delta, T_),
            ],
        );

        // O_tilde GSP Verification Statement
        verifier.queue(
            rng,
            (),
            [
                (Scalar::ONE, self.R_O),
                (e, input.O_tilde),
                // RHS
                (-self.s_alpha, G),
                (-self.s_y, T_),
            ],
        );

        // P' GSP Verification Statement
        verifier.queue(
            rng,
            (),
            [
                (Scalar::ONE, self.R_P),
                (e, (self.P - input.O_tilde - input.R)),
                // RHS
                (-self.s_z, U),
                (-self.s_r_p, T_),
            ],
        );

        // L GSP Verification Statement
        verifier.queue(
            rng,
            (),
            [
                (Scalar::ONE, self.R_L),
                (e, L),
                // RHS
                (-self.s_alpha, input.I_tilde),
                // This term was supposed to be subtracted, so our negation cancels out
                (self.s_z, U),
            ],
        );
    }

    /// Write a Spend-Authorization and Linkability proof.
    pub fn write(&self, writer: &mut impl io::Write) -> io::Result<()> {
        writer.write_all(&self.P.to_bytes())?;
        writer.write_all(&self.A.to_bytes())?;
        writer.write_all(&self.B.to_bytes())?;
        writer.write_all(&self.R_O.to_bytes())?;
        writer.write_all(&self.R_P.to_bytes())?;
        writer.write_all(&self.R_L.to_bytes())?;
        writer.write_all(&self.s_alpha.to_repr())?;
        writer.write_all(&self.s_beta.to_repr())?;
        writer.write_all(&self.s_delta.to_repr())?;
        writer.write_all(&self.s_y.to_repr())?;
        writer.write_all(&self.s_z.to_repr())?;
        writer.write_all(&self.s_r_p.to_repr())
    }

    /// Read a Spend-Authorization and Linkability proof.
    pub fn read(reader: &mut impl io::Read) -> io::Result<Self> {
        Ok(Self {
            P: Ed25519::read_G(reader)?,
            A: Ed25519::read_G(reader)?,
            B: Ed25519::read_G(reader)?,
            R_O: Ed25519::read_G(reader)?,
            R_P: Ed25519::read_G(reader)?,
            R_L: Ed25519::read_G(reader)?,
            s_alpha: Ed25519::read_F(reader)?,
            s_beta: Ed25519::read_F(reader)?,
            s_delta: Ed25519::read_F(reader)?,
            s_y: Ed25519::read_F(reader)?,
            s_z: Ed25519::read_F(reader)?,
            s_r_p: Ed25519::read_F(reader)?,
        })
    }
}
