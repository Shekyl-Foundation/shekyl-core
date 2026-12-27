// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! FCMP++ proof construction and verification with PQC commitment binding.
//!
//! The Shekyl proof extends upstream FCMP++ with the `PL-D3` opening leg: the
//! 4th leaf scalar is `CM.x` for the output's Pedersen commitment
//! `CM = k·G_k + r·J`, and the circuit proves `K + r·J = CM` for the
//! verifier-supplied public input `K = k·G_k`, `k = H_ℓ(hybrid_pk)` of the key
//! the spend reveals. The key is bound to the spent leaf without the leaf value
//! being a public function of the key.

use crate::leaf::PqcKeyScalar;
use crate::wide_path::{WideBranch, WideLeafChunk, WidePath};
use crate::MAX_TREE_DEPTH;
use shekyl_curve_generators::{fcmp_fits_generators, ProofLayers};
use subtle::Choice;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

use rand_core::{CryptoRng, OsRng, RngCore};
use shekyl_ciphersuite::{
    group::{
        ff::{Field, PrimeField},
        Group, GroupEncoding,
    },
    Ciphersuite,
};
use shekyl_ec_divisors::{DivisorError, ScalarDecomposition};
use shekyl_ed25519::{Ed25519, EdwardsPoint, Scalar};
use shekyl_helioselene::{Helios, Selene};

use shekyl_curve_generators::ed25519;
use shekyl_fcmp_proofs::{
    fcmps::{
        BranchBlind, Branches, CBlind, Fcmp, IBlind, IBlindBlind, KBlind, OBlind, OutputBlinds,
        Path, TreeRoot, UnusableDivisor,
    },
    sal::{
        membership_only::{membership_only_rerandomize, MembershipSpendAuth},
        OpenedInputTuple, RerandomizedOutput, SpendAuthAndLinkability,
    },
    Curves, FcmpMembershipOnly, FcmpPlusPlus, InputVerification, Output, FCMP_PARAMS,
    HELIOS_FCMP_GENERATORS, SELENE_FCMP_GENERATORS,
};
use shekyl_types::{CurveTreeRoot, TxSignableHash};

/// Re-export of [`shekyl_crypto_pq::key_image::KeyImage`] so callers of
/// [`verify`] can name the type without taking a direct dependency on
/// `shekyl-crypto-pq` (e.g. fuzz harnesses that already depend on
/// `shekyl-fcmp`).
pub use shekyl_crypto_pq::key_image::KeyImage;

use crate::batch_weights::{BatchKind, BatchWeights};
pub use crate::batch_weights::{
    FCMP_MEMBERSHIP_ONLY_BATCH_WEIGHTS_CUSTOMIZATION, FCMP_PP_BATCH_WEIGHTS_CUSTOMIZATION,
};

/// Whether `inputs` is past what the generator tables prove at `layers`.
///
/// The one bound the prover and both verifiers read, so a proof that can be
/// built can be verified. Consensus refuses far earlier, at the input cap;
/// this is the proof system's own limit. `inputs` is an untrusted count.
/// `layers` is already a [`ProofLayers`]: a depth outside the formula is
/// refused by name before this runs.
fn exceeds_generators(inputs: usize, layers: ProofLayers) -> bool {
    !fcmp_fits_generators(inputs, layers)
}

/// The layer count a prove call was given, or the depth error.
fn prove_layers(tree_depth: u8) -> Result<ProofLayers, ProveError> {
    ProofLayers::new(tree_depth).ok_or(ProveError::TreeDepth(tree_depth))
}

/// The layer count a verify call was given. Zero and past the maximum are
/// [`VerifyError::TreeDepthTooLarge`]'s neighbours: zero has its own arm only
/// when a caller distinguishes it, and both are outside [`ProofLayers`].
fn verify_layers(tree_depth: u8) -> Result<ProofLayers, VerifyError> {
    ProofLayers::new(tree_depth).ok_or(VerifyError::TreeDepthTooLarge(tree_depth))
}

/// A blind drawn fresh for one proof, from the prover's RNG.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum FreshBlind {
    /// One of an input's rerandomization blinds.
    #[error("input {input_index}'s {blind} rerandomization blind")]
    Rerandomization {
        input_index: usize,
        blind: RerandomizationBlind,
    },
    /// A branch blind of the Selene or Helios layers.
    #[error("a branch blind")]
    Branch,
}

/// A blind the prover builds a divisor for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ProofBlind {
    /// A blind drawn fresh for this proof.
    #[error("{0}")]
    Fresh(FreshBlind),
    /// An input's PQC leaf blind `r`, the opening of the output's on-chain commitment.
    #[error("input {input_index}'s PQC leaf blind")]
    PqcLeaf { input_index: usize },
}

/// Which of an input's four rerandomization blinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum RerandomizationBlind {
    /// The blind on the output key `O`.
    #[error("O")]
    O,
    /// The blind on the key image generator `I`.
    #[error("I")]
    I,
    /// The blind on `I`'s blind.
    #[error("I-blind-blind")]
    IBlindBlind,
    /// The blind on the amount commitment `C`.
    #[error("C")]
    C,
}

/// Errors during FCMP++ proof construction.
#[derive(Debug, Error)]
pub enum ProveError {
    #[error("too many inputs: {0} exceed what the generators prove at this tree depth")]
    TooManyInputs(usize),

    /// The layer count is outside [`ProofLayers`].
    #[error("tree depth {0} is outside the layers a proof can use")]
    TreeDepth(u8),

    #[error("empty inputs")]
    EmptyInputs,

    #[error("invalid Ed25519 point at input {input_index}: {field}")]
    InvalidPoint {
        input_index: usize,
        field: &'static str,
    },

    #[error("invalid scalar at input {input_index}: {field}")]
    InvalidScalar {
        input_index: usize,
        field: &'static str,
    },

    #[error("scalar decomposition failed (zero blinding factor)")]
    ScalarDecompositionFailed,

    /// A fresh blind's divisor has a zero `x` coefficient, so it cannot be normalized.
    ///
    /// That is a property of the divisor scheme, not of the inputs: about one blind in the
    /// curve's order has it. These blinds are drawn from the prover's RNG, so proving again
    /// draws new ones.
    #[error("{blind}'s divisor is unusable; proving again draws new blinds")]
    FreshBlindDivisorUnusable { blind: FreshBlind },

    /// The PQC leaf blind's divisor has a zero `x` coefficient, so it cannot be normalized.
    /// That blind is the opening `r` of the output's on-chain commitment, fixed when the
    /// output was created, so no retry helps: this output cannot be spent.
    #[error(
        "input {input_index}'s PQC leaf blind has an unusable divisor: this output cannot be spent"
    )]
    LeafBlindDivisorUnusable { input_index: usize },

    /// A blind's divisor could not be built.
    ///
    /// The prover's generators are not the point at infinity and its point counts fit the
    /// interpolator, so no divisor it asks for is refused on a sound machine. This is a
    /// fault (a miscompilation, a hardware error, or a bug), not a property of the blind or
    /// the output, and proving again is no remedy.
    #[error("{blind}'s divisor could not be built, a fault: {cause}")]
    BlindDivisorFault {
        blind: ProofBlind,
        cause: DivisorError,
    },

    #[error("upstream proof generation failed: {0}")]
    UpstreamError(String),
}

impl ProveError {
    /// The error for this blind's unusable divisor: a zero `x` coefficient is chance, for
    /// a fresh blind, or the loss of the output, for the leaf blind; a divisor that could
    /// not be built is a fault for either.
    fn unusable_divisor(blind: ProofBlind, unusable: UnusableDivisor) -> Self {
        match (blind, unusable) {
            (blind, UnusableDivisor::Divisor(cause)) => Self::BlindDivisorFault { blind, cause },
            (ProofBlind::Fresh(blind), UnusableDivisor::ZeroXCoefficient) => {
                Self::FreshBlindDivisorUnusable { blind }
            }
            (ProofBlind::PqcLeaf { input_index }, UnusableDivisor::ZeroXCoefficient) => {
                Self::LeafBlindDivisorUnusable { input_index }
            }
        }
    }
}

/// Errors during FCMP++ proof verification.
#[derive(Debug, Error)]
pub enum VerifyError {
    #[error("proof deserialization failed")]
    DeserializationFailed,

    #[error("invalid tree root")]
    InvalidTreeRoot,

    // Discriminant 3 (`PqcKeyPointInvalid`) is RETIRED, not renumbered: the
    // verifier now computes `K = k·G_k` directly as a group element, so a
    // non-decompressible `K` is unrepresentable (a `k = 0` identity still
    // refuses loudly, in the circuit's `Input` constructor, surfacing as
    // `UpstreamError`). The C header mirrors the retirement.
    #[error("key image count mismatch: expected {expected}, got {got}")]
    KeyImageCountMismatch { expected: usize, got: usize },

    #[error("upstream verification failed: {0}")]
    UpstreamError(String),

    #[error("batch verification failed")]
    BatchVerificationFailed,

    #[error("tree depth {0} exceeds maximum {MAX_TREE_DEPTH}")]
    TreeDepthTooLarge(u8),

    /// The provided per-input arrays do not match the proof's declared input count.
    /// Distinct from [`Self::KeyImageCountMismatch`]: the membership-only path carries
    /// no key images, so a count error there is about pseudo-outs / pqc keys, not KIs.
    #[error("input count mismatch: expected {expected}, got {got}")]
    InputCountMismatch { expected: usize, got: usize },

    /// The full path's per-input PQC key array does not match the proof's
    /// declared input count. Split from the per-input point arm (census
    /// `d-12`): a wrong array length and an unusable point are different
    /// callers' mistakes and must not share a discriminant.
    #[error("PQC key count mismatch: expected {expected}, got {got}")]
    PqcKeyCountMismatch { expected: usize, got: usize },
}

impl VerifyError {
    /// FFI-stable discriminant for crossing the C ABI boundary.
    ///
    /// Code 0 is reserved for success (not an error); code 3 is RETIRED with
    /// the `PqcKeyPointInvalid` variant and must never be reassigned — the
    /// remaining codes keep their original values so the C header stays a
    /// stable mirror.
    pub fn discriminant(&self) -> u8 {
        match self {
            Self::DeserializationFailed => 1,
            Self::InvalidTreeRoot => 2,
            Self::KeyImageCountMismatch { .. } => 4,
            Self::UpstreamError(_) => 5,
            Self::BatchVerificationFailed => 6,
            Self::TreeDepthTooLarge(_) => 7,
            Self::InputCountMismatch { .. } => 8,
            Self::PqcKeyCountMismatch { .. } => 9,
        }
    }
}

/// A serialized FCMP++ proof blob (opaque to C++ callers).
#[derive(Clone, Debug, Zeroize)]
pub struct ShekylFcmpProof {
    pub data: Vec<u8>,
    pub num_inputs: u32,
    pub tree_depth: u8,
}

/// Full witness data for one input in an FCMP++ proof.
///
/// The wallet constructs this from the output being spent, the per-output
/// key derivation, and the Merkle path it assembles locally from its
/// block-derived leaf stream (`shekyl_curve_tree::CurveTreeClient::assemble_paths`).
/// The daemon serves no per-output path (`PHASE_2A_SEND_PATH.md` §3.0.1).
///
/// Carries the spend's signing secrets (`spend_key_x`, `spend_key_y`,
/// `commitment_mask`, `pseudo_out_blind`, `pqc_leaf_blind`), so the struct
/// wipes them on drop and its `Debug` redacts them; the public tree/path data
/// is skipped from the wipe. Not `Clone`: no caller duplicates a witness, and
/// every extra copy is another buffer to wipe.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ProveInput {
    /// Compressed Ed25519 output public key O.
    #[zeroize(skip)]
    pub output_key: [u8; 32],
    /// Compressed Ed25519 key image generator I = Hp(O).
    #[zeroize(skip)]
    pub key_image_gen: [u8; 32],
    /// Compressed Ed25519 Pedersen commitment C.
    #[zeroize(skip)]
    pub commitment: [u8; 32],
    /// The output's PQC leaf commitment point `CM = k·G_k + r·J`, compressed
    /// Ed25519 (the first 32 bytes of its `0x07` entry); `CM.x` is the 4th leaf
    /// scalar (`PL-D3`).
    #[zeroize(skip)]
    pub pqc_leaf_commitment: [u8; 32],
    /// The commitment's blind `r` (Ed25519 scalar) — the opening leg's witness.
    pub pqc_leaf_blind: [u8; 32],

    /// Spend secret key x where O = xG + yT.
    pub spend_key_x: [u8; 32],
    /// SAL output-key secret y where O = xG + yT.
    /// For legacy one-time addresses this is 0 (O = xG).
    /// For future two-component addresses this will be a non-trivial secret.
    pub spend_key_y: [u8; 32],
    /// Pedersen commitment mask z where C = zG + amount*H.
    /// This is independent of the SAL y: the commitment blinding factor
    /// is NOT the same scalar as the output-key T-component.
    pub commitment_mask: [u8; 32],
    /// Desired pseudo-out blinding factor `a_i`.
    ///
    /// The commitment rerandomization scalar is computed as `r_c = a_i - z`
    /// so that `C_tilde = (z + r_c)*G + amount*H = a_i*G + amount*H`,
    /// ensuring the sum of pseudo-out blinding factors matches the sum of
    /// output masks for the balance equation.
    pub pseudo_out_blind: [u8; 32],

    /// The membership path at the circuit's width (`CA-7`): the leaf chunk
    /// holding this output, at [`crate::tree::SELENE_CHUNK_WIDTH`], and both
    /// branch sets, bottom to top.
    #[zeroize(skip)]
    pub path: WidePath,
}

// The secret fields never reach logs or error messages: redacted here, at the
// only place they could be formatted.
impl std::fmt::Debug for ProveInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProveInput")
            .field("output_key", &self.output_key)
            .field("key_image_gen", &self.key_image_gen)
            .field("commitment", &self.commitment)
            .field("pqc_leaf_commitment", &self.pqc_leaf_commitment)
            .field("pqc_leaf_blind", &"[REDACTED]")
            .field("spend_key_x", &"[REDACTED]")
            .field("spend_key_y", &"[REDACTED]")
            .field("commitment_mask", &"[REDACTED]")
            .field("pseudo_out_blind", &"[REDACTED]")
            .field("path", &self.path)
            .finish()
    }
}

/// Result of FCMP++ proof construction.
pub struct ProveResult {
    /// The serialized proof blob.
    pub proof: ShekylFcmpProof,
    /// Per-input pseudo-outs (C_tilde compressed), needed by the wallet for balance proof.
    pub pseudo_outs: Vec<[u8; 32]>,
}

/// One input's membership-leg data, viewed uniformly across the two witness
/// carriers (`ProveInput` for the single-signer paths, `ProveInputLeafChunk`
/// for the multisig path): the spent output's `CM` and blind `r` bytes, the
/// leaf chunk, and the branch layers.
///
/// Borrowed views into the carrier, so the shared assembly
/// ([`assemble_input_path`]) never copies the blind out of its
/// zeroize-on-drop home. `Copy` copies only the references, never the bytes
/// behind them.
#[derive(Clone, Copy)]
struct InputPathData<'a> {
    pqc_leaf_commitment: &'a [u8; 32],
    pqc_leaf_blind: &'a [u8; 32],
    path: &'a WidePath,
}

/// Assemble one input's membership leg: the [`OutputBlinds`] (rerandomization
/// blinds plus the `PL-D3` `KBlind` over `J`) and the [`Path`] (leaf chunk
/// decompression, zero-padded branch layers).
///
/// The single definition for both membership steps ([`prove_with_sal`] and
/// [`prove_with_membership_auth`], through [`open_legs`]). The provers
/// differ only in what happens *before* this point — how the rerandomization
/// and the spend-auth leg are produced — never in how the membership leg is
/// marshaled; a second hand-copy of this body is exactly the drift surface
/// that broke the cfg-gated path once.
fn assemble_input_path(
    idx: usize,
    output: Output,
    rerand: &RerandomizedOutput,
    data: InputPathData<'_>,
) -> Result<(OutputBlinds<EdwardsPoint>, Path<Curves>), ProveError> {
    let output_cm =
        decompress_ed25519(data.pqc_leaf_commitment).ok_or(ProveError::InvalidPoint {
            input_index: idx,
            field: "pqc_leaf_commitment",
        })?;
    let pqc_leaf_blind =
        deserialize_ed25519_scalar(data.pqc_leaf_blind).ok_or(ProveError::InvalidScalar {
            input_index: idx,
            field: "pqc_leaf_blind",
        })?;

    let unusable = |blind, unusable| {
        ProveError::unusable_divisor(
            ProofBlind::Fresh(FreshBlind::Rerandomization {
                input_index: idx,
                blind,
            }),
            unusable,
        )
    };
    let output_blind = OutputBlinds::new(
        OBlind::new(
            *ed25519::T,
            ScalarDecomposition::new(rerand.o_blind())
                .ok_or(ProveError::ScalarDecompositionFailed)?,
        )
        .map_err(|cause| unusable(RerandomizationBlind::O, cause))?,
        IBlind::new(
            *ed25519::FCMP_PLUS_PLUS_U,
            *ed25519::FCMP_PLUS_PLUS_V,
            ScalarDecomposition::new(rerand.i_blind())
                .ok_or(ProveError::ScalarDecompositionFailed)?,
        )
        .map_err(|cause| unusable(RerandomizationBlind::I, cause))?,
        IBlindBlind::new(
            *ed25519::T,
            ScalarDecomposition::new(rerand.i_blind_blind())
                .ok_or(ProveError::ScalarDecompositionFailed)?,
        )
        .map_err(|cause| unusable(RerandomizationBlind::IBlindBlind, cause))?,
        CBlind::new(
            EdwardsPoint::generator(),
            ScalarDecomposition::new(rerand.c_blind())
                .ok_or(ProveError::ScalarDecompositionFailed)?,
        )
        .map_err(|cause| unusable(RerandomizationBlind::C, cause))?,
        KBlind::new(
            *ed25519::PQC_LEAF_COMMITMENT_J,
            ScalarDecomposition::new(pqc_leaf_blind)
                .ok_or(ProveError::ScalarDecompositionFailed)?,
        )
        .map_err(|unusable| {
            ProveError::unusable_divisor(ProofBlind::PqcLeaf { input_index: idx }, unusable)
        })?,
    );

    // The path is at the circuit's width by its type (`CA-7`): every slot of
    // the leaf chunk and of each branch is decoded, whatever the fill.
    let (chunk_outputs, chunk_cm_x) = decode_leaf_chunk(&data.path.leaf, idx)?;
    let c1_layers = data
        .path
        .c1
        .iter()
        .map(|chunk| {
            decode_branch::<Selene, { crate::tree::SELENE_CHUNK_WIDTH }>(chunk, idx, "c1_branch")
        })
        .collect::<Result<Vec<_>, _>>()?;
    let c2_layers = data
        .path
        .c2
        .iter()
        .map(|chunk| {
            decode_branch::<Helios, { crate::tree::HELIOS_CHUNK_WIDTH }>(chunk, idx, "c2_branch")
        })
        .collect::<Result<Vec<_>, _>>()?;

    Ok((
        output_blind,
        Path::<Curves> {
            output,
            output_cm,
            leaves: chunk_outputs,
            leaves_cm_x: chunk_cm_x,
            curve_2_layers: c2_layers,
            curve_1_layers: c1_layers,
        },
    ))
}

/// Run the shared membership-circuit tail every prover ends with: build the
/// [`Branches`], draw the branch blinds from `rng`, blind, and produce the
/// [`Fcmp`]. The provers differ only in their spend-auth leg and proof
/// container; the membership circuit is one code path.
fn prove_membership_circuit<R: RngCore + CryptoRng>(
    rng: &mut R,
    paths: Vec<Path<Curves>>,
    output_blinds_list: Vec<OutputBlinds<EdwardsPoint>>,
) -> Result<Fcmp<Curves>, ProveError> {
    let branches =
        Branches::new(paths).ok_or(ProveError::UpstreamError("Branches::new failed".into()))?;

    let c1_blind_count = branches.necessary_c1_blinds();
    let c2_blind_count = branches.necessary_c2_blinds();

    let c1_h = SELENE_FCMP_GENERATORS.generators.h();
    let c2_h = HELIOS_FCMP_GENERATORS.generators.h();

    let c1_blinds: Vec<_> = (0..c1_blind_count)
        .map(|_| {
            BranchBlind::<<Selene as Ciphersuite>::G>::new(
                c1_h,
                ScalarDecomposition::new(<Selene as Ciphersuite>::F::random(&mut *rng))
                    .ok_or(ProveError::ScalarDecompositionFailed)?,
            )
            .map_err(|unusable| {
                ProveError::unusable_divisor(ProofBlind::Fresh(FreshBlind::Branch), unusable)
            })
        })
        .collect::<Result<_, ProveError>>()?;
    let c2_blinds: Vec<_> = (0..c2_blind_count)
        .map(|_| {
            BranchBlind::<<Helios as Ciphersuite>::G>::new(
                c2_h,
                ScalarDecomposition::new(<Helios as Ciphersuite>::F::random(&mut *rng))
                    .ok_or(ProveError::ScalarDecompositionFailed)?,
            )
            .map_err(|unusable| {
                ProveError::unusable_divisor(ProofBlind::Fresh(FreshBlind::Branch), unusable)
            })
        })
        .collect::<Result<_, ProveError>>()?;

    let blinded = branches
        .blind(output_blinds_list, c1_blinds, c2_blinds)
        .map_err(|e| ProveError::UpstreamError(format!("blind: {e:?}")))?;

    Fcmp::prove(&mut *rng, &*FCMP_PARAMS, blinded)
        .map_err(|e| ProveError::UpstreamError(format!("Fcmp::prove: {e:?}")))
}

/// One input's leg of a [`SpendWitness`] or a [`MembershipOnlyWitness`]: its
/// rerandomized input and spend-auth proof (`A`: the SAL, or the
/// membership-only leg), the output it spends, the rerandomization, and its
/// membership-path data. The rerandomization and the PQC leaf blind are
/// secret and wipe on drop; the rest is public.
struct WitnessLeg<A> {
    auth: (shekyl_fcmp_proofs::Input, A),
    output: Output,
    rerand: RerandomizedOutput,
    pqc_leaf_commitment: [u8; 32],
    pqc_leaf_blind: zeroize::Zeroizing<[u8; 32]>,
    path: WidePath,
}

impl<A> WitnessLeg<A> {
    /// This leg's membership data, in the shape [`assemble_input_path`]
    /// takes.
    fn path_data(&self) -> InputPathData<'_> {
        InputPathData {
            pqc_leaf_commitment: &self.pqc_leaf_commitment,
            pqc_leaf_blind: &self.pqc_leaf_blind,
            path: &self.path,
        }
    }
}

/// What a spend's membership proof is made from: per input, the SAL proof
/// the signer made ([`prove_sal`], or the FROST group's), the output it
/// spends, its rerandomization and its path, and the tree's depth.
/// [`prove_with_sal`] consumes it.
///
/// The spend key is not in it: the signer made the SAL proofs and kept the
/// key (`OWNERSHIP_ROUND.md` package 3). The rerandomizations and the PQC
/// leaf blinds are: they link each pseudo-out to the output it spends, so
/// they are privacy secrets. They wipe when the witness drops, which
/// [`prove_with_sal`] does once it has proved. No `Debug`, no `Clone`.
pub struct SpendWitness {
    legs: Vec<WitnessLeg<SpendAuthAndLinkability>>,
    tree_depth: u8,
}

impl SpendWitness {
    /// How many inputs the spend has.
    #[must_use]
    pub fn input_count(&self) -> usize {
        self.legs.len()
    }

    /// The tree depth the membership proof will be made for.
    #[must_use]
    pub fn tree_depth(&self) -> u8 {
        self.tree_depth
    }

    /// A witness from SAL pairs made elsewhere: the FROST group's, for the
    /// multisig flow. `original_outputs`, `rerands` and `leaf_chunks` are per
    /// input, in the pairs' order.
    ///
    /// # Errors
    ///
    /// [`ProveError::EmptyInputs`], [`ProveError::TreeDepth`],
    /// [`ProveError::TooManyInputs`], or a length mismatch.
    #[cfg(feature = "multisig")]
    pub fn from_sal_pairs(
        sal_pairs: Vec<(shekyl_fcmp_proofs::Input, SpendAuthAndLinkability)>,
        original_outputs: &[Output],
        rerands: &[RerandomizedOutput],
        leaf_chunks: &[ProveInputLeafChunk],
        tree_depth: u8,
    ) -> Result<Self, ProveError> {
        check_spend_shape(sal_pairs.len(), tree_depth)?;
        if sal_pairs.len() != original_outputs.len()
            || sal_pairs.len() != rerands.len()
            || sal_pairs.len() != leaf_chunks.len()
        {
            return Err(ProveError::UpstreamError(
                "sal_pairs/original_outputs/rerands/leaf_chunks length mismatch".into(),
            ));
        }
        let legs = sal_pairs
            .into_iter()
            .zip(original_outputs)
            .zip(rerands)
            .zip(leaf_chunks)
            .map(|(((auth, output), rerand), chunk)| WitnessLeg {
                auth,
                output: *output,
                rerand: rerand.clone(),
                pqc_leaf_commitment: chunk.pqc_leaf_commitment,
                pqc_leaf_blind: zeroize::Zeroizing::new(chunk.pqc_leaf_blind),
                path: chunk.path.clone(),
            })
            .collect();
        Ok(Self { legs, tree_depth })
    }
}

/// One input opened for either prover step: the output, and the two spend
/// scalars both proofs open it with. The SAL step reads two further scalars
/// itself; the membership-only step does not.
struct OpenedSpend {
    output: Output,
    spend_key_x: Scalar,
    spend_key_y: Scalar,
}

/// Decode the points and spend scalars both prover steps share. Each step
/// then makes only its own rerandomization and auth proof, so a new field
/// on [`ProveInput`] is opened in one place.
fn open_spend_input(idx: usize, input: &ProveInput) -> Result<OpenedSpend, ProveError> {
    let output_key = decompress_ed25519(&input.output_key).ok_or(ProveError::InvalidPoint {
        input_index: idx,
        field: "output_key",
    })?;
    let key_image = decompress_ed25519(&input.key_image_gen).ok_or(ProveError::InvalidPoint {
        input_index: idx,
        field: "key_image_gen",
    })?;
    let commitment = decompress_ed25519(&input.commitment).ok_or(ProveError::InvalidPoint {
        input_index: idx,
        field: "commitment",
    })?;
    let output = Output::new(output_key, key_image, commitment)
        .map_err(|e| ProveError::UpstreamError(format!("Output::new at input {idx}: {e:?}")))?;
    let spend_key_x =
        deserialize_ed25519_scalar(&input.spend_key_x).ok_or(ProveError::InvalidScalar {
            input_index: idx,
            field: "spend_key_x",
        })?;
    let spend_key_y =
        deserialize_ed25519_scalar(&input.spend_key_y).ok_or(ProveError::InvalidScalar {
            input_index: idx,
            field: "spend_key_y",
        })?;
    Ok(OpenedSpend {
        output,
        spend_key_x,
        spend_key_y,
    })
}

/// The spend's input count against the proof's bounds: at least one input,
/// a depth the prover takes, and no more inputs than its generators cover.
fn check_spend_shape(inputs: usize, tree_depth: u8) -> Result<(), ProveError> {
    if inputs == 0 {
        return Err(ProveError::EmptyInputs);
    }
    let layers = prove_layers(tree_depth)?;
    if exceeds_generators(inputs, layers) {
        return Err(ProveError::TooManyInputs(inputs));
    }
    Ok(())
}

/// The signer's step of a spend's proof: per input, the rerandomization and
/// the SAL proof over `signable_tx_hash`, from the input's spend secrets. It
/// returns the [`SpendWitness`] the membership proof is made from
/// ([`prove_with_sal`]); the spend secrets stay with the caller. Randomness
/// from a fresh [`OsRng`].
///
/// # Errors
///
/// [`ProveError`] for an empty or oversized spend, a depth the prover does
/// not take, or a point or scalar that does not decode.
pub fn prove_sal(
    inputs: &[ProveInput],
    tree_depth: u8,
    signable_tx_hash: TxSignableHash,
) -> Result<SpendWitness, ProveError> {
    prove_sal_inner(&mut OsRng, inputs, tree_depth, signable_tx_hash)
}

/// [`prove_sal`] with its randomness drawn from `rng`. Only under the
/// TEST_ONLY `seeded-rng` feature (`CF-R9`).
///
/// # Errors
///
/// As [`prove_sal`].
#[cfg(feature = "seeded-rng")]
pub fn prove_sal_with_rng<R: RngCore + CryptoRng>(
    rng: &mut R,
    inputs: &[ProveInput],
    tree_depth: u8,
    signable_tx_hash: TxSignableHash,
) -> Result<SpendWitness, ProveError> {
    prove_sal_inner(rng, inputs, tree_depth, signable_tx_hash)
}

/// [`prove_sal`]'s body. Per input it draws the rerandomization, then the
/// SAL proof, from `rng`, in input order: the first of the draws [`prove`]
/// makes, so a seeded spend proved in two steps is byte for byte the spend
/// proved in one.
fn prove_sal_inner<R: RngCore + CryptoRng>(
    rng: &mut R,
    inputs: &[ProveInput],
    tree_depth: u8,
    signable_tx_hash: TxSignableHash,
) -> Result<SpendWitness, ProveError> {
    check_spend_shape(inputs.len(), tree_depth)?;
    let mut legs = Vec::with_capacity(inputs.len());
    for (idx, input) in inputs.iter().enumerate() {
        let opened = open_spend_input(idx, input)?;
        let commitment_mask = deserialize_ed25519_scalar(&input.commitment_mask).ok_or(
            ProveError::InvalidScalar {
                input_index: idx,
                field: "commitment_mask",
            },
        )?;
        let pseudo_out_blind = deserialize_ed25519_scalar(&input.pseudo_out_blind).ok_or(
            ProveError::InvalidScalar {
                input_index: idx,
                field: "pseudo_out_blind",
            },
        )?;

        let rerand = RerandomizedOutput::for_pseudo_out(
            &mut *rng,
            opened.output,
            commitment_mask,
            pseudo_out_blind,
        );
        let crate_input = rerand.input();

        let opening = OpenedInputTuple::open(&rerand, &opened.spend_key_x, &opened.spend_key_y)
            .ok_or(ProveError::UpstreamError(format!(
                "OpenedInputTuple::open failed at input {idx}"
            )))?;
        let (_, sal) = SpendAuthAndLinkability::prove(&mut *rng, signable_tx_hash, &opening);
        legs.push(WitnessLeg {
            auth: (crate_input, sal),
            output: opened.output,
            rerand,
            pqc_leaf_commitment: input.pqc_leaf_commitment,
            pqc_leaf_blind: zeroize::Zeroizing::new(input.pqc_leaf_blind),
            path: input.path.clone(),
        });
    }
    Ok(SpendWitness { legs, tree_depth })
}

/// The membership proof of a spend from its [`SpendWitness`]: the one
/// membership path, for a single signer's SAL proofs ([`prove_sal`]) and a
/// FROST group's (`SpendWitness::from_sal_pairs`) alike. It needs no spend
/// key, so it runs on a prover that holds none. Randomness from a fresh
/// [`OsRng`].
///
/// # Errors
///
/// [`ProveError`] when a path does not assemble or the circuit refuses.
pub fn prove_with_sal(witness: SpendWitness) -> Result<ProveResult, ProveError> {
    prove_with_sal_inner(&mut OsRng, witness)
}

/// [`prove_with_sal`] with its randomness drawn from `rng`. Only under the
/// TEST_ONLY `seeded-rng` feature (`CF-R9`).
///
/// # Errors
///
/// As [`prove_with_sal`].
#[cfg(feature = "seeded-rng")]
pub fn prove_with_sal_with_rng<R: RngCore + CryptoRng>(
    rng: &mut R,
    witness: SpendWitness,
) -> Result<ProveResult, ProveError> {
    prove_with_sal_inner(rng, witness)
}

/// [`prove_with_sal`]'s body: assemble each input's path, then the
/// membership circuit's draws from `rng`. The witness drops, and its
/// secrets wipe, before the proof is written.
fn prove_with_sal_inner<R: RngCore + CryptoRng>(
    rng: &mut R,
    witness: SpendWitness,
) -> Result<ProveResult, ProveError> {
    let tree_depth = witness.tree_depth;
    let OpenedLegs {
        num_inputs,
        pseudo_outs,
        pairs,
        output_blinds,
        paths,
    } = open_legs(&witness.legs, tree_depth)?;
    drop(witness);
    let fcmp = prove_membership_circuit(rng, paths, output_blinds)?;
    let mut data = Vec::new();
    FcmpPlusPlus::new(pairs, fcmp)
        .write(&mut data)
        .map_err(|e| ProveError::UpstreamError(format!("write: {e}")))?;
    Ok(ProveResult {
        proof: ShekylFcmpProof {
            data,
            num_inputs,
            tree_depth,
        },
        pseudo_outs,
    })
}

/// A witness's legs opened for the circuit: per input the pseudo-out, the
/// rerandomized input and its spend-auth proof, the output blinds and the
/// path, and the input count the proof records.
struct OpenedLegs<A> {
    num_inputs: u32,
    pseudo_outs: Vec<[u8; 32]>,
    pairs: Vec<(shekyl_fcmp_proofs::Input, A)>,
    output_blinds: Vec<OutputBlinds<EdwardsPoint>>,
    paths: Vec<Path<Curves>>,
}

/// Open each leg of a witness for the membership circuit
/// ([`assemble_input_path`]), after holding the leg count to the proof's
/// bounds. The one opening for both witnesses.
fn open_legs<A: Clone>(
    legs: &[WitnessLeg<A>],
    tree_depth: u8,
) -> Result<OpenedLegs<A>, ProveError> {
    check_spend_shape(legs.len(), tree_depth)?;
    let num_inputs =
        u32::try_from(legs.len()).map_err(|_| ProveError::TooManyInputs(legs.len()))?;
    let mut opened = OpenedLegs {
        num_inputs,
        pseudo_outs: Vec::with_capacity(legs.len()),
        pairs: Vec::with_capacity(legs.len()),
        output_blinds: Vec::with_capacity(legs.len()),
        paths: Vec::with_capacity(legs.len()),
    };
    for (idx, leg) in legs.iter().enumerate() {
        opened.pseudo_outs.push(leg.auth.0.C_tilde().to_bytes());
        opened.pairs.push(leg.auth.clone());
        let (output_blind, path) =
            assemble_input_path(idx, leg.output, &leg.rerand, leg.path_data())?;
        opened.output_blinds.push(output_blind);
        opened.paths.push(path);
    }
    Ok(opened)
}

/// [`prove`]'s body, drawing all randomness from `rng`: the SAL step
/// ([`prove_sal_inner`]) then the membership step
/// ([`prove_with_sal_inner`]) over one stream, so the proof is the one the
/// two steps make apart.
///
/// Private (`CHAIN_FORGE.md` `CF-R9`, seam T1): the production entry point is
/// [`prove`], over a fresh [`OsRng`], and no build that ships has a public
/// prover that takes its caller's randomness. The seeded form exists only
/// under the TEST_ONLY `seeded-rng` feature (`prove_with_rng`).
fn prove_inner<R: RngCore + CryptoRng>(
    rng: &mut R,
    inputs: &[ProveInput],
    _tree_root: &CurveTreeRoot,
    tree_depth: u8,
    signable_tx_hash: TxSignableHash,
) -> Result<ProveResult, ProveError> {
    let witness = prove_sal_inner(&mut *rng, inputs, tree_depth, signable_tx_hash)?;
    prove_with_sal_inner(rng, witness)
}

/// Construct an FCMP++ proof for a set of inputs, drawing all randomness from a
/// fresh [`OsRng`]. This is the production entry point (`shekyl-tx-builder`'s signing path).
#[allow(non_snake_case)]
pub fn prove(
    inputs: &[ProveInput],
    tree_root: &CurveTreeRoot,
    tree_depth: u8,
    signable_tx_hash: TxSignableHash,
) -> Result<ProveResult, ProveError> {
    prove_inner(&mut OsRng, inputs, tree_root, tree_depth, signable_tx_hash)
}

/// [`prove`] with its randomness drawn from `rng`, so a seeded generator gives
/// a byte-identical proof run to run: the instruction-count drift gate
/// (`shekyl-verify-cost`) and the chain forge's reproducible chains
/// (`CHAIN_FORGE.md` §5.3, seam T1). Only under the TEST_ONLY `seeded-rng`
/// feature, which no build that ships enables
/// (`scripts/ci/check_test_only_features.py`); a non-cryptographic RNG is
/// refused by the bound.
///
/// # Errors
///
/// As [`prove`].
#[cfg(feature = "seeded-rng")]
#[allow(non_snake_case)]
pub fn prove_with_rng<R: RngCore + CryptoRng>(
    rng: &mut R,
    inputs: &[ProveInput],
    tree_root: &CurveTreeRoot,
    tree_depth: u8,
    signable_tx_hash: TxSignableHash,
) -> Result<ProveResult, ProveError> {
    prove_inner(rng, inputs, tree_root, tree_depth, signable_tx_hash)
}

/// Prove a **membership-only** FCMP++ backing proof (reward-emission; **no key image**).
/// The prover half of [`verify_membership_only`]: the wallet builds this to back a
/// `txin_archival_reward_emission` (`REWARD_EMISSION_LEG.md` §7). Mirror of [`prove`] with
/// three swaps — the context-bound [`membership_only_rerandomize`] (instead of a
/// commitment-blind rerandomization), [`MembershipSpendAuth`] (the `R_O` leg alone,
/// instead of the full SAL), and [`FcmpMembershipOnly`] (no key image). Every other step
/// — branch building, blinds, `Fcmp::prove` — is identical.
///
/// `context` binds the proof (the emission caller passes the reference root, gate-6 §9.6);
/// distinct contexts yield distinct rerandomizations even under a degraded RNG.
///
/// # Errors
/// Same class as [`prove`]: empty / too-many inputs, invalid points/scalars, a degenerate
/// rerandomization, or an upstream prove failure.
///
/// # Maintenance
/// The membership leg (per-input assembly and the circuit tail) is shared code —
/// [`assemble_input_path`] and [`prove_membership_circuit`] — so it cannot drift
/// between the provers; only the three swaps above are this function's own body.
/// Both paths additionally have roundtrip KATs (`prove_verify_roundtrip`,
/// `membership_only_prove_verify_roundtrip_and_cross_type`) pinning the shared
/// shape end to end.
#[allow(non_snake_case)]
pub fn prove_membership_only(
    inputs: &[ProveInput],
    tree_root: &CurveTreeRoot,
    tree_depth: u8,
    signable_tx_hash: TxSignableHash,
    context: &[u8],
) -> Result<ProveResult, ProveError> {
    prove_membership_only_inner(
        &mut OsRng,
        inputs,
        tree_root,
        tree_depth,
        signable_tx_hash,
        context,
    )
}

/// [`prove_membership_only`] with its randomness drawn from `rng`: the
/// rerandomization's and the spend-auth leg's fresh bytes (both hedged over
/// the secret, so a degraded RNG still binds them) and the circuit's. Only
/// under the TEST_ONLY `seeded-rng` feature, for the chain forge's
/// reproducible emission claims (`CHAIN_FORGE.md` §5.3, seam T1).
///
/// # Errors
///
/// As [`prove_membership_only`].
#[cfg(feature = "seeded-rng")]
#[allow(non_snake_case)]
pub fn prove_membership_only_with_rng<R: RngCore + CryptoRng>(
    rng: &mut R,
    inputs: &[ProveInput],
    tree_root: &CurveTreeRoot,
    tree_depth: u8,
    signable_tx_hash: TxSignableHash,
    context: &[u8],
) -> Result<ProveResult, ProveError> {
    prove_membership_only_inner(
        rng,
        inputs,
        tree_root,
        tree_depth,
        signable_tx_hash,
        context,
    )
}

/// What a membership-only proof is made from: per input, the
/// membership-only spend-auth leg the signer made
/// ([`prove_membership_auth`]), the output it spends, its rerandomization
/// and its path, and the tree's depth. [`prove_with_membership_auth`]
/// consumes it. As [`SpendWitness`]: no spend key in it, the
/// rerandomizations and leaf blinds wipe when it drops, no `Debug`, no
/// `Clone`.
pub struct MembershipOnlyWitness {
    legs: Vec<WitnessLeg<MembershipSpendAuth>>,
    tree_depth: u8,
}

impl MembershipOnlyWitness {
    /// How many inputs the proof has.
    #[must_use]
    pub fn input_count(&self) -> usize {
        self.legs.len()
    }

    /// The tree depth the membership proof will be made for.
    #[must_use]
    pub fn tree_depth(&self) -> u8 {
        self.tree_depth
    }
}

/// The signer's step of a membership-only proof: per input, the
/// context-bound rerandomization and the membership-only spend-auth leg
/// over `signable_tx_hash`, from the input's spend secrets. It returns the
/// [`MembershipOnlyWitness`] the membership proof is made from
/// ([`prove_with_membership_auth`]); the spend secrets stay with the caller.
/// Randomness from a fresh [`OsRng`].
///
/// # Errors
///
/// As [`prove_sal`], and a degenerate rerandomization.
pub fn prove_membership_auth(
    inputs: &[ProveInput],
    tree_depth: u8,
    signable_tx_hash: TxSignableHash,
    context: &[u8],
) -> Result<MembershipOnlyWitness, ProveError> {
    prove_membership_auth_inner(&mut OsRng, inputs, tree_depth, signable_tx_hash, context)
}

/// [`prove_membership_auth`] with its randomness drawn from `rng`. Only
/// under the TEST_ONLY `seeded-rng` feature (`CF-R9`).
///
/// # Errors
///
/// As [`prove_membership_auth`].
#[cfg(feature = "seeded-rng")]
pub fn prove_membership_auth_with_rng<R: RngCore + CryptoRng>(
    rng: &mut R,
    inputs: &[ProveInput],
    tree_depth: u8,
    signable_tx_hash: TxSignableHash,
    context: &[u8],
) -> Result<MembershipOnlyWitness, ProveError> {
    prove_membership_auth_inner(rng, inputs, tree_depth, signable_tx_hash, context)
}

/// [`prove_membership_auth`]'s body. Per input it draws the
/// rerandomization, then the spend-auth leg, from `rng`, in input order:
/// the first of the draws [`prove_membership_only`] makes, so a seeded
/// proof made in two steps is byte for byte the proof made in one.
fn prove_membership_auth_inner<R: RngCore + CryptoRng>(
    rng: &mut R,
    inputs: &[ProveInput],
    tree_depth: u8,
    signable_tx_hash: TxSignableHash,
    context: &[u8],
) -> Result<MembershipOnlyWitness, ProveError> {
    check_spend_shape(inputs.len(), tree_depth)?;
    let mut legs = Vec::with_capacity(inputs.len());
    for (idx, input) in inputs.iter().enumerate() {
        let opened = open_spend_input(idx, input)?;

        // Membership-only rerandomization: synthesized blinds bound to (x, leaf, context).
        // No commitment-blind arithmetic (z/a) — those are full-path pseudo-out concerns.
        let rerand =
            membership_only_rerandomize(&mut *rng, opened.output, &opened.spend_key_x, context)
                .map_err(|e| {
                    ProveError::UpstreamError(format!(
                        "membership_only_rerandomize at input {idx}: {e:?}"
                    ))
                })?;
        let crate_input = rerand.input();

        let opening = OpenedInputTuple::open(&rerand, &opened.spend_key_x, &opened.spend_key_y)
            .ok_or(ProveError::UpstreamError(format!(
                "OpenedInputTuple::open failed at input {idx}"
            )))?;
        #[allow(clippy::cast_possible_truncation)]
        let msa = MembershipSpendAuth::prove(&mut *rng, signable_tx_hash, idx as u32, &opening);
        legs.push(WitnessLeg {
            auth: (crate_input, msa),
            output: opened.output,
            rerand,
            pqc_leaf_commitment: input.pqc_leaf_commitment,
            pqc_leaf_blind: zeroize::Zeroizing::new(input.pqc_leaf_blind),
            path: input.path.clone(),
        });
    }
    Ok(MembershipOnlyWitness { legs, tree_depth })
}

/// The membership proof of a membership-only spend from its
/// [`MembershipOnlyWitness`]. It needs no spend key, so it runs on a prover
/// that holds none. Randomness from a fresh [`OsRng`].
///
/// # Errors
///
/// [`ProveError`] when a path does not assemble or the circuit refuses.
pub fn prove_with_membership_auth(
    witness: MembershipOnlyWitness,
) -> Result<ProveResult, ProveError> {
    prove_with_membership_auth_inner(&mut OsRng, witness)
}

/// [`prove_with_membership_auth`] with its randomness drawn from `rng`.
/// Only under the TEST_ONLY `seeded-rng` feature (`CF-R9`).
///
/// # Errors
///
/// As [`prove_with_membership_auth`].
#[cfg(feature = "seeded-rng")]
pub fn prove_with_membership_auth_with_rng<R: RngCore + CryptoRng>(
    rng: &mut R,
    witness: MembershipOnlyWitness,
) -> Result<ProveResult, ProveError> {
    prove_with_membership_auth_inner(rng, witness)
}

/// [`prove_with_membership_auth`]'s body: the legs opened by
/// [`open_legs`], the witness dropped, then the circuit's draws from `rng`.
fn prove_with_membership_auth_inner<R: RngCore + CryptoRng>(
    rng: &mut R,
    witness: MembershipOnlyWitness,
) -> Result<ProveResult, ProveError> {
    let tree_depth = witness.tree_depth;
    let OpenedLegs {
        num_inputs,
        pseudo_outs,
        pairs,
        output_blinds,
        paths,
    } = open_legs(&witness.legs, tree_depth)?;
    drop(witness);
    let fcmp = prove_membership_circuit(rng, paths, output_blinds)?;
    let mut data = Vec::new();
    FcmpMembershipOnly::new(pairs, fcmp)
        .write(&mut data)
        .map_err(|e| ProveError::UpstreamError(format!("write: {e}")))?;
    Ok(ProveResult {
        proof: ShekylFcmpProof {
            data,
            num_inputs,
            tree_depth,
        },
        pseudo_outs,
    })
}

/// [`prove_membership_only`]'s body over `rng`: the signer's step
/// ([`prove_membership_auth_inner`]) then the membership step
/// ([`prove_with_membership_auth_inner`]) over one stream. Private, as
/// [`prove_inner`].
fn prove_membership_only_inner<R: RngCore + CryptoRng>(
    rng: &mut R,
    inputs: &[ProveInput],
    _tree_root: &CurveTreeRoot,
    tree_depth: u8,
    signable_tx_hash: TxSignableHash,
    context: &[u8],
) -> Result<ProveResult, ProveError> {
    let witness =
        prove_membership_auth_inner(&mut *rng, inputs, tree_depth, signable_tx_hash, context)?;
    prove_with_membership_auth_inner(rng, witness)
}

/// Leaf chunk and branch data for `prove_with_sal()`.
///
/// Carries the opening witness `pqc_leaf_blind`, so the struct wipes it on
/// drop and its `Debug` redacts it; the public tree data is skipped from the
/// wipe. Not `Clone`: no caller duplicates a witness.
#[cfg(feature = "multisig")]
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ProveInputLeafChunk {
    /// The spent output's PQC leaf commitment point `CM` (compressed Ed25519).
    #[zeroize(skip)]
    pub pqc_leaf_commitment: [u8; 32],
    /// The commitment's blind `r` (Ed25519 scalar).
    pub pqc_leaf_blind: [u8; 32],
    /// The membership path at the circuit's width (`CA-7`).
    #[zeroize(skip)]
    pub path: WidePath,
}

// The blind never reaches logs or error messages: redacted here, at the only
// place it could be formatted.
#[cfg(feature = "multisig")]
impl std::fmt::Debug for ProveInputLeafChunk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProveInputLeafChunk")
            .field("pqc_leaf_commitment", &self.pqc_leaf_commitment)
            .field("pqc_leaf_blind", &"[REDACTED]")
            .field("path", &self.path)
            .finish()
    }
}

/// Each PQC key point in its compressed encoding, as the seed reads it.
fn compressed(points: &[<Ed25519 as Ciphersuite>::G]) -> Vec<[u8; 32]> {
    use shekyl_ciphersuite::group::GroupEncoding;
    points.iter().map(GroupEncoding::to_bytes).collect()
}

/// Verify an FCMP++ proof against public inputs.
///
/// Uses batch verification for efficiency. Checks:
/// 1. Proof deserialization
/// 2. SAL (spend-auth-and-linkability) proof per input
/// 3. FCMP circuit proof (tree membership + in-circuit opening of `CM` to `K`)
/// 4. Finalizes batch verifiers (Ed25519, Selene, Helios)
///
/// `key_images` are typed [`KeyImage`]s (re-exported from
/// [`shekyl_crypto_pq::key_image`]); the type-system guarantee prevents
/// accidental cross-wiring of pseudo-output commitments or other
/// 32-byte payloads in the key-image slot.
pub fn verify(
    proof: &ShekylFcmpProof,
    key_images: &[KeyImage],
    pseudo_outs: &[[u8; 32]],
    pqc_keys: &[PqcKeyScalar],
    tree_root: &CurveTreeRoot,
    tree_depth: u8,
    signable_tx_hash: TxSignableHash,
) -> Result<bool, VerifyError> {
    let num_inputs = proof.num_inputs as usize;
    // Depth first, by name. Then the untrusted input count, before anything
    // is sized by it. `DeserializationFailed` (code 1) is the invalid-count
    // mapping.
    let layers = verify_layers(tree_depth)?;
    if num_inputs == 0 || exceeds_generators(num_inputs, layers) {
        return Err(VerifyError::DeserializationFailed);
    }
    if key_images.len() != num_inputs {
        return Err(VerifyError::KeyImageCountMismatch {
            expected: num_inputs,
            got: key_images.len(),
        });
    }
    if pseudo_outs.len() != num_inputs {
        return Err(VerifyError::KeyImageCountMismatch {
            expected: num_inputs,
            got: pseudo_outs.len(),
        });
    }
    if pqc_keys.len() != num_inputs {
        return Err(VerifyError::PqcKeyCountMismatch {
            expected: num_inputs,
            got: pqc_keys.len(),
        });
    }
    if proof.tree_depth != tree_depth {
        return Err(VerifyError::InvalidTreeRoot);
    }

    let layer_count = usize::from(layers.get());

    let tree = deserialize_tree_root(tree_root.as_bytes(), layer_count).ok_or_else(|| {
        tracing::debug!(layers = layer_count, "deserialize_tree_root failed");
        VerifyError::InvalidTreeRoot
    })?;

    let ki_points: Vec<<Ed25519 as Ciphersuite>::G> = key_images
        .iter()
        .map(|ki| decompress_ed25519(ki.as_bytes()))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| {
            tracing::debug!("key_image decompression failed");
            VerifyError::DeserializationFailed
        })?;

    // K = k·G_k per input, computed here from the revealed key's scalar as a
    // group element directly and never carried on the wire (PL-D3). Total: a
    // scalar multiple of G_k is always a point. A zero `k` yields the identity,
    // which the circuit's `Input` constructor refuses loudly (surfacing as
    // `UpstreamError`), never a silent skip.
    let pqc_key_points: Vec<<Ed25519 as Ciphersuite>::G> =
        pqc_keys.iter().map(PqcKeyScalar::key_point).collect();

    // The batch weights, derived from every value this verify reads before
    // any statement is queued (ruling R3; `batch_weights`).
    let pqc_key_bytes = compressed(&pqc_key_points);
    let mut weights = BatchWeights {
        proof,
        layers: tree_depth,
        tree_root,
        signable_tx_hash: &signable_tx_hash,
        kind: BatchKind::Full { key_images },
        pqc_key_points: &pqc_key_bytes,
        pseudo_outs,
    }
    .rng();

    // Both collections are length-validated to `num_inputs` above; zip them into the
    // single ordered per-input bundle the verifier takes, so alignment is structural.
    let per_input: Vec<InputVerification> = ki_points
        .into_iter()
        .zip(pqc_key_points)
        .map(|(key_image, pqc_key_point)| InputVerification {
            key_image,
            pqc_key_point,
        })
        .collect();

    let mut rest = proof.data.as_slice();
    let fcmp_pp = FcmpPlusPlus::read(pseudo_outs, layer_count, &mut rest).map_err(|e| {
        tracing::debug!(proof_len = proof.data.len(), layers = layer_count, error = %e, "FcmpPlusPlus::read failed");
        VerifyError::DeserializationFailed
    })?;
    refuse_trailing_bytes(rest, proof.data.len(), layer_count)?;

    let mut ed_verifier = shekyl_multiexp::BatchVerifier::new(num_inputs);
    let mut c1_verifier = shekyl_gbp::Generators::batch_verifier();
    let mut c2_verifier = shekyl_gbp::Generators::batch_verifier();

    fcmp_pp
        .verify(
            &mut weights,
            &mut ed_verifier,
            &mut c1_verifier,
            &mut c2_verifier,
            tree,
            layer_count,
            signable_tx_hash,
            per_input,
        )
        .map_err(|e| VerifyError::UpstreamError(format!("{e:?}")))?;

    let ed_ok = ed_verifier.verify_vartime();
    let c1_ok = SELENE_FCMP_GENERATORS.generators.verify(c1_verifier);
    let c2_ok = HELIOS_FCMP_GENERATORS.generators.verify(c2_verifier);

    if !ed_ok || !c1_ok || !c2_ok {
        tracing::debug!(ed_ok, c1_ok, c2_ok, "batch check failed");
        return Err(VerifyError::BatchVerificationFailed);
    }

    Ok(true)
}

/// Verify a **membership-only** FCMP++ proof — the reward-emission backing path
/// (`REWARD_EMISSION_LEG.md` §7). Mirror of [`verify`] with the key-image leg
/// removed: it proves membership **and** spend authority (the `R_O` Schnorr leg)
/// but publishes **no key image**, so anti-replay is the emission per-epoch dedup,
/// not a spent-set tag. The revealed key's binding to the proven leaf is this
/// proof's in-circuit `PL-D3` opening (`K = H_ℓ(pk)·G_k` as the per-input
/// public value); the ML-DSA signatures over the role-separated binding
/// messages are the caller's obligation (`emission_verify` §7.1), not this
/// function's — the former `H(pqc_pk)` hash gate is retired.
///
/// Transcript domain separation in [`FcmpMembershipOnly`] (`SAL_MEMBERSHIP_ONLY_DST`)
/// prevents a full proof from being accepted here and vice-versa; the FFI seam test
/// asserts the cross-type rejection.
///
/// # Errors
/// [`VerifyError::InputCountMismatch`] (pseudo-outs **or** pqc-key count vs proof input
/// count), [`VerifyError::InvalidTreeRoot`], [`VerifyError::TreeDepthTooLarge`],
/// [`VerifyError::DeserializationFailed`] (also `proof.num_inputs == 0` or past the generators' capacity at the depth),
/// [`VerifyError::UpstreamError`], or [`VerifyError::BatchVerificationFailed`].
/// Never [`VerifyError::KeyImageCountMismatch`] — this path has no key images.
pub fn verify_membership_only(
    proof: &ShekylFcmpProof,
    pseudo_outs: &[[u8; 32]],
    pqc_keys: &[PqcKeyScalar],
    tree_root: &CurveTreeRoot,
    tree_depth: u8,
    signable_tx_hash: TxSignableHash,
) -> Result<bool, VerifyError> {
    let num_inputs = proof.num_inputs as usize;
    // Depth first, by name. Then the untrusted input count, before anything
    // is sized by it.
    let layers = verify_layers(tree_depth)?;
    if num_inputs == 0 || exceeds_generators(num_inputs, layers) {
        return Err(VerifyError::DeserializationFailed);
    }
    if pseudo_outs.len() != num_inputs {
        return Err(VerifyError::InputCountMismatch {
            expected: num_inputs,
            got: pseudo_outs.len(),
        });
    }
    if pqc_keys.len() != num_inputs {
        return Err(VerifyError::InputCountMismatch {
            expected: num_inputs,
            got: pqc_keys.len(),
        });
    }
    if proof.tree_depth != tree_depth {
        return Err(VerifyError::InvalidTreeRoot);
    }

    let layer_count = usize::from(layers.get());

    let tree = deserialize_tree_root(tree_root.as_bytes(), layer_count).ok_or_else(|| {
        tracing::debug!(layers = layer_count, "deserialize_tree_root failed");
        VerifyError::InvalidTreeRoot
    })?;

    // K = k·G_k per input, computed here from the revealed key's scalar as a
    // group element directly and never carried on the wire (PL-D3). Total: a
    // scalar multiple of G_k is always a point. A zero `k` yields the identity,
    // which the circuit's `Input` constructor refuses loudly (surfacing as
    // `UpstreamError`), never a silent skip.
    let pqc_key_points: Vec<<Ed25519 as Ciphersuite>::G> =
        pqc_keys.iter().map(PqcKeyScalar::key_point).collect();

    // The batch weights, derived from every value this verify reads before
    // any statement is queued (ruling R3; `batch_weights`).
    let pqc_key_bytes = compressed(&pqc_key_points);
    let mut weights = BatchWeights {
        proof,
        layers: tree_depth,
        tree_root,
        signable_tx_hash: &signable_tx_hash,
        kind: BatchKind::MembershipOnly,
        pqc_key_points: &pqc_key_bytes,
        pseudo_outs,
    }
    .rng();

    let mut rest = proof.data.as_slice();
    let fcmp_mo = FcmpMembershipOnly::read(pseudo_outs, layer_count, &mut rest).map_err(|e| {
        tracing::debug!(
            proof_len = proof.data.len(),
            layers = layer_count,
            error = %e,
            "FcmpMembershipOnly::read failed"
        );
        VerifyError::DeserializationFailed
    })?;
    refuse_trailing_bytes(rest, proof.data.len(), layer_count)?;

    let mut ed_verifier = shekyl_multiexp::BatchVerifier::new(num_inputs);
    let mut c1_verifier = shekyl_gbp::Generators::batch_verifier();
    let mut c2_verifier = shekyl_gbp::Generators::batch_verifier();

    fcmp_mo
        .verify(
            &mut weights,
            &mut ed_verifier,
            &mut c1_verifier,
            &mut c2_verifier,
            tree,
            layer_count,
            signable_tx_hash,
            pqc_key_points,
        )
        .map_err(|e| VerifyError::UpstreamError(format!("{e:?}")))?;

    let ed_ok = ed_verifier.verify_vartime();
    let c1_ok = SELENE_FCMP_GENERATORS.generators.verify(c1_verifier);
    let c2_ok = HELIOS_FCMP_GENERATORS.generators.verify(c2_verifier);

    if !ed_ok || !c1_ok || !c2_ok {
        tracing::debug!(ed_ok, c1_ok, c2_ok, "membership-only batch check failed");
        return Err(VerifyError::BatchVerificationFailed);
    }

    Ok(true)
}

// ---------------------------------------------------------------------------
// Deserialization helpers
// ---------------------------------------------------------------------------

/// Decompress one leaf-chunk point at the same cost whether the slot is real
/// or padding: the decompression and the torsion test always run. A real
/// slot must be torsion-free ([`decompress_ed25519`]'s rule); a padding slot
/// holds [`PADDING_LEAF_POINT`](crate::wide_path::PADDING_LEAF_POINT), which is not. `None` only for a real slot's
/// malformed point.
fn decompress_leaf_point(bytes: &[u8; 32], padding: Choice) -> Option<EdwardsPoint> {
    let point = curve25519_dalek::edwards::CompressedEdwardsY(*bytes).decompress()?;
    let torsion_free = Choice::from(u8::from(point.is_torsion_free()));
    // Unchecked: a real slot passed the torsion test above, and a padding
    // slot is outside the subgroup on purpose (CA-7).
    bool::from(torsion_free | padding).then_some(EdwardsPoint::from_dalek_unchecked(point))
}

/// Decode every slot of a leaf chunk at [`crate::tree::SELENE_CHUNK_WIDTH`].
///
/// Every slot past the chunk's real leaves holds the padding leaf
/// ([`PADDING_LEAF_POINT`](crate::wide_path::PADDING_LEAF_POINT) for O, I and C, a zero `CM.x`; written by the
/// chunk's own constructor), which flattens to the zero scalars the circuit
/// pads a leaf layer with, so the proof is the one the narrow chunk gives.
/// Every slot is decompressed and decoded, whatever the count.
///
/// # Errors
///
/// [`ProveError::InvalidPoint`] or [`ProveError::InvalidScalar`] when a real
/// slot does not decode. A padding slot decodes: its point is not
/// torsion-free, and the padding flag admits it.
fn decode_leaf_chunk(
    chunk: &WideLeafChunk,
    input_index: usize,
) -> Result<(Vec<Output>, Vec<<Selene as Ciphersuite>::F>), ProveError> {
    let width = crate::tree::SELENE_CHUNK_WIDTH;
    let mut chunk_outputs = Vec::with_capacity(width);
    let mut chunk_cm_x = Vec::with_capacity(width);
    for (j, slot) in chunk.slots().iter().enumerate() {
        let padding = !chunk.count().is_real(j);
        let lo =
            decompress_leaf_point(&slot.output_key, padding).ok_or(ProveError::InvalidPoint {
                input_index,
                field: "leaf_O",
            })?;
        let li = decompress_leaf_point(&slot.key_image_gen, padding).ok_or(
            ProveError::InvalidPoint {
                input_index,
                field: "leaf_I",
            },
        )?;
        let lc =
            decompress_leaf_point(&slot.commitment, padding).ok_or(ProveError::InvalidPoint {
                input_index,
                field: "leaf_C",
            })?;
        chunk_outputs.push(Output::new(lo, li, lc).map_err(|e| {
            ProveError::UpstreamError(format!(
                "leaf Output::new at input {input_index}, leaf {j}: {e:?}"
            ))
        })?);
        let scalar = deserialize_selene_scalar(&slot.cm_x).ok_or(ProveError::InvalidScalar {
            input_index,
            field: "leaf_cm_x",
        })?;
        chunk_cm_x.push(scalar);
    }
    Ok((chunk_outputs, chunk_cm_x))
}

fn decompress_ed25519(bytes: &[u8; 32]) -> Option<EdwardsPoint> {
    let ct = <EdwardsPoint as GroupEncoding>::from_bytes(bytes);
    if bool::from(ct.is_some()) {
        Some(ct.unwrap())
    } else {
        None
    }
}

fn deserialize_ed25519_scalar(bytes: &[u8; 32]) -> Option<Scalar> {
    let ct = Scalar::from_repr(*bytes);
    if bool::from(ct.is_some()) {
        Some(ct.unwrap())
    } else {
        None
    }
}

fn deserialize_selene_scalar(bytes: &[u8; 32]) -> Option<<Selene as Ciphersuite>::F> {
    let ct = <Selene as Ciphersuite>::F::from_repr(*bytes);
    if bool::from(ct.is_some()) {
        Some(ct.unwrap())
    } else {
        None
    }
}

/// `SHT-10`: a proof's bytes are exactly its canonical encoding. The upstream `read`
/// consumes `proof_size(inputs, layers)` bytes and stops, so a remainder would be a
/// second valid encoding of the same statement, and it is refused. Every verifying
/// caller reaches this through [`verify`] or [`verify_membership_only`]: the C++ connect
/// path through the FFI, the daemon's submit verifier, and the emission backing proof.
fn refuse_trailing_bytes(rest: &[u8], proof_len: usize, layers: usize) -> Result<(), VerifyError> {
    if rest.is_empty() {
        return Ok(());
    }
    tracing::debug!(
        proof_len,
        layers,
        trailing = rest.len(),
        "FCMP++ proof carries bytes past its canonical encoding"
    );
    Err(VerifyError::DeserializationFailed)
}

/// Decode every child slot of a branch chunk at its layer's width `W`.
///
/// The consensus tree stores a partial chunk narrow; the circuit is built
/// for full width. Zero scalars vanish in the layer hash
/// (`hash_grow([c]) == hash_grow([c, 0…])`), so the chunk's zeros past its
/// real children satisfy the circuit and leave the consensus root unchanged.
/// Every slot is decoded, so the time does not say how full the chunk is
/// (`CA-7`): a narrow chunk is the tree's newest edge.
fn decode_branch<C: Ciphersuite, const W: usize>(
    chunk: &WideBranch<W>,
    input_index: usize,
    field: &'static str,
) -> Result<Vec<C::F>, ProveError>
where
    C::F: PrimeField<Repr = [u8; 32]>,
{
    chunk
        .children()
        .iter()
        .map(|bytes| {
            let ct = C::F::from_repr(*bytes);
            bool::from(ct.is_some()).then(|| ct.unwrap())
        })
        .collect::<Option<Vec<_>>>()
        .ok_or(ProveError::InvalidScalar { input_index, field })
}

fn deserialize_tree_root(bytes: &[u8; 32], layers: usize) -> Option<TreeRoot<Selene, Helios>> {
    if layers % 2 == 1 {
        let ct = <Selene as Ciphersuite>::G::from_bytes(bytes);
        if bool::from(ct.is_some()) {
            Some(TreeRoot::C1(ct.unwrap()))
        } else {
            None
        }
    } else {
        let ct = <Helios as Ciphersuite>::G::from_bytes(bytes);
        if bool::from(ct.is_some()) {
            Some(TreeRoot::C2(ct.unwrap()))
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wide_path::{LeafSlot, PADDING_LEAF_POINT};

    /// A path whose leaf chunk holds the one leaf `(o, i, c, cm_x)` and whose
    /// Helios layers are `c2` (each a narrow chunk the path widens).
    fn one_leaf_path(
        output_key: [u8; 32],
        key_image_gen: [u8; 32],
        commitment: [u8; 32],
        cm_x: [u8; 32],
        c2: &[Vec<[u8; 32]>],
    ) -> WidePath {
        let leaf = LeafSlot {
            output_key,
            key_image_gen,
            commitment,
            cm_x,
        };
        WidePath::from_narrow(&[leaf], &[], c2).expect("one leaf and narrow chunks fit")
    }

    /// The most inputs the generator tables prove at `tree_depth`.
    fn most_provable_inputs(layers: ProofLayers) -> usize {
        (1..)
            .take_while(|&n| !exceeds_generators(n, layers))
            .last()
            .expect("the generators prove one input at every legal depth")
    }

    /// The bound is the generators' at each legal depth, and a count past it
    /// does not fit. A depth outside [`ProofLayers`] is not a depth.
    #[test]
    fn the_one_bound_is_the_generators_capacity() {
        for depth in crate::MIN_SPEND_LAYERS..=MAX_TREE_DEPTH {
            let layers = ProofLayers::known(depth);
            let most = most_provable_inputs(layers);
            assert!(fcmp_fits_generators(most, layers));
            assert!(!fcmp_fits_generators(most + 1, layers));
        }
        for hostile in [usize::try_from(u32::MAX).expect("fits"), usize::MAX] {
            assert!(
                exceeds_generators(hostile, ProofLayers::known(2)),
                "{hostile}"
            );
        }
        assert!(ProofLayers::new(u8::MAX).is_none());
        assert!(!fcmp_fits_generators(
            most_provable_inputs(ProofLayers::known(MAX_TREE_DEPTH)) + 1,
            ProofLayers::known(MAX_TREE_DEPTH),
        ));
    }

    /// A random `PL-D3` leaf commitment: `k`, `K = k·G_k`, `r`, `CM = K + r·J`,
    /// and `CM.x` as the Selene leaf scalar.
    #[allow(non_snake_case)]
    struct PqcLeaf {
        key: PqcKeyScalar,
        blind: Scalar,
        cm: EdwardsPoint,
        x: <Selene as Ciphersuite>::F,
    }

    fn random_pqc_leaf(rng: &mut (impl RngCore + CryptoRng)) -> PqcLeaf {
        use shekyl_ec_divisors::DivisorCurve;
        let k = Scalar::random(&mut *rng);
        let r = Scalar::random(&mut *rng);
        let cm = (*ed25519::PQC_LEAF_COMMITMENT_G_K * k) + (*ed25519::PQC_LEAF_COMMITMENT_J * r);
        PqcLeaf {
            key: PqcKeyScalar::from_canonical_bytes(k.to_repr())
                .expect("a reduced scalar's encoding is canonical"),
            blind: r,
            cm,
            x: <EdwardsPoint as DivisorCurve>::to_xy(cm).unwrap().0,
        }
    }

    /// A depth-1 tree holding one output, and the values that spend it: the
    /// fixture the round-trip and determinism tests share. `z` and `a` are the
    /// full path's commitment mask and pseudo-out blind (the membership-only
    /// prover ignores them).
    #[allow(non_snake_case)]
    struct Depth1 {
        x: Scalar,
        y: Scalar,
        z: Scalar,
        a: Scalar,
        L: EdwardsPoint,
        pqc: PqcLeaf,
        h_pqc_bytes: [u8; 32],
        tree_root: CurveTreeRoot,
        o_bytes: [u8; 32],
        i_bytes: [u8; 32],
        c_bytes: [u8; 32],
    }

    impl Depth1 {
        fn input(&self) -> ProveInput {
            ProveInput {
                output_key: self.o_bytes,
                key_image_gen: self.i_bytes,
                commitment: self.c_bytes,
                pqc_leaf_commitment: self.pqc.cm.to_bytes(),
                pqc_leaf_blind: self.pqc.blind.to_repr(),
                spend_key_x: self.x.to_repr(),
                spend_key_y: self.y.to_repr(),
                commitment_mask: self.z.to_repr(),
                pseudo_out_blind: self.a.to_repr(),
                path: one_leaf_path(
                    self.o_bytes,
                    self.i_bytes,
                    self.c_bytes,
                    self.h_pqc_bytes,
                    &[],
                ),
            }
        }
    }

    #[allow(non_snake_case)]
    fn depth1_fixture(rng: &mut (impl RngCore + CryptoRng)) -> Depth1 {
        use shekyl_curve_generators::SELENE_HASH_INIT;
        use shekyl_ec_divisors::DivisorCurve;
        use shekyl_multiexp::multiexp_vartime;

        let x = Scalar::random(&mut *rng);
        let y = Scalar::random(&mut *rng);
        let O = (EdwardsPoint::generator() * x) + (*ed25519::T * y);
        let I = EdwardsPoint::random(&mut *rng);
        let C = EdwardsPoint::random(&mut *rng);
        let L = I * x;

        let pqc = random_pqc_leaf(&mut *rng);
        let h_pqc_field = pqc.x;
        let h_pqc_bytes: [u8; 32] = h_pqc_field.to_repr();

        let generators = SELENE_FCMP_GENERATORS.generators.g_bold_slice();
        let tree_root_point: <Selene as Ciphersuite>::G = *SELENE_HASH_INIT
            + multiexp_vartime(&[
                (
                    <EdwardsPoint as DivisorCurve>::to_xy(O).unwrap().0,
                    generators[0],
                ),
                (
                    <EdwardsPoint as DivisorCurve>::to_xy(I).unwrap().0,
                    generators[1],
                ),
                (
                    <EdwardsPoint as DivisorCurve>::to_xy(C).unwrap().0,
                    generators[2],
                ),
                (h_pqc_field, generators[3]),
            ]);
        let tree_root = CurveTreeRoot::from_bytes(tree_root_point.to_bytes());
        let z = Scalar::random(&mut *rng);
        let a = Scalar::random(&mut *rng);
        Depth1 {
            x,
            y,
            z,
            a,
            L,
            pqc,
            h_pqc_bytes,
            tree_root,
            o_bytes: O.to_bytes(),
            i_bytes: I.to_bytes(),
            c_bytes: C.to_bytes(),
        }
    }

    /// Seam T1 (`CHAIN_FORGE.md` §5.3): the same seed gives the same proof
    /// and pseudo-outs byte for byte, another seed another proof, and both
    /// verify. The seeded stream is what `prove_with_rng` exposes under
    /// `seeded-rng`; production [`prove`] draws from the OS and matches no
    /// seed's bytes.
    #[test]
    fn a_seeded_proof_is_byte_identical_per_seed_and_verifies() {
        use rand_chacha::rand_core::SeedableRng;
        let tree_depth: u8 = 1;
        let hash = TxSignableHash::from_bytes([0xABu8; 32]);
        let f = depth1_fixture(&mut OsRng);
        let inputs = [f.input()];
        let seeded = |seed: u64| {
            prove_inner(
                &mut rand_chacha::ChaCha20Rng::seed_from_u64(seed),
                &inputs,
                &f.tree_root,
                tree_depth,
                hash,
            )
            .expect("a seeded prove succeeds")
        };
        let one = seeded(7);
        let again = seeded(7);
        assert_eq!(one.proof.data, again.proof.data, "one seed, one proof");
        assert_eq!(
            one.pseudo_outs, again.pseudo_outs,
            "one seed, one set of pseudo-outs"
        );
        assert_ne!(
            one.proof.data,
            seeded(8).proof.data,
            "another seed, another proof"
        );
        let production = prove(&inputs, &f.tree_root, tree_depth, hash).expect("prove succeeds");
        assert_ne!(
            one.proof.data, production.proof.data,
            "production draws from the OS"
        );
        let key_images = [KeyImage::from_canonical_bytes(f.L.to_bytes())];
        let ok = verify(
            &one.proof,
            &key_images,
            &one.pseudo_outs,
            std::slice::from_ref(&f.pqc.key),
            &f.tree_root,
            tree_depth,
            hash,
        )
        .expect("verify runs");
        assert!(ok, "a seeded proof verifies like any other");
    }

    /// Package 3's split (`OWNERSHIP_ROUND.md`): the signer makes the SAL
    /// proofs ([`prove_sal`]) and a prover on another thread makes the
    /// membership proof from the witness alone ([`prove_with_sal`]). The
    /// proof verifies like one made in a single call; the pinned digest
    /// below holds the bytes, since [`prove`] is the same two steps.
    #[test]
    fn a_spend_proved_in_two_steps_on_two_threads_verifies() {
        let tree_depth: u8 = 1;
        let hash = TxSignableHash::from_bytes([0xCDu8; 32]);
        let f = depth1_fixture(&mut OsRng);
        let witness = prove_sal(&[f.input()], tree_depth, hash).expect("the SAL step succeeds");
        assert_eq!(witness.input_count(), 1);
        assert_eq!(witness.tree_depth(), tree_depth);
        let proved = std::thread::spawn(move || prove_with_sal(witness))
            .join()
            .expect("the prover thread finishes")
            .expect("the membership step succeeds");
        let key_images = [KeyImage::from_canonical_bytes(f.L.to_bytes())];
        let ok = verify(
            &proved.proof,
            &key_images,
            &proved.pseudo_outs,
            std::slice::from_ref(&f.pqc.key),
            &f.tree_root,
            tree_depth,
            hash,
        )
        .expect("verify runs");
        assert!(ok, "a proof made in two steps verifies");
    }

    /// A membership-only proof made in two steps, as the stake engine's
    /// backing leg is: the signer makes the spend-auth legs
    /// ([`prove_membership_auth`]) and a prover on another thread makes the
    /// membership proof from the witness alone
    /// ([`prove_with_membership_auth`]). It verifies under the
    /// membership-only verifier.
    #[test]
    fn a_membership_only_proof_made_in_two_steps_on_two_threads_verifies() {
        let tree_depth: u8 = 1;
        let hash = TxSignableHash::from_bytes([0xCEu8; 32]);
        let context = b"shekyl-emission-membership-only-context".to_vec();
        let f = depth1_fixture(&mut OsRng);
        let witness = prove_membership_auth(&[f.input()], tree_depth, hash, &context)
            .expect("the spend-auth step succeeds");
        assert_eq!(witness.input_count(), 1);
        assert_eq!(witness.tree_depth(), tree_depth);
        let proved = std::thread::spawn(move || prove_with_membership_auth(witness))
            .join()
            .expect("the prover thread finishes")
            .expect("the membership step succeeds");
        let ok = verify_membership_only(
            &proved.proof,
            &proved.pseudo_outs,
            std::slice::from_ref(&f.pqc.key),
            &f.tree_root,
            tree_depth,
            hash,
        )
        .expect("verify runs");
        assert!(ok, "a membership-only proof made in two steps verifies");
    }

    /// The seeded fixture's depth-1 proof and its pseudo-outs, hashed: the prover's output pinned
    /// byte for byte (rule 30). A change to the prover's crates (shekyl-gbp, shekyl-gbp-circuit,
    /// shekyl-ec-gadgets, shekyl-fcmp-membership) that moves no proof byte keeps this digest; one
    /// that moves a byte changes the genesis proof format and is re-vetted against the Q6 freeze
    /// (`GENESIS_TX_WIRE_FORMAT.md` §6) before the digest is re-pinned.
    #[test]
    fn a_seeded_proof_is_pinned_byte_for_byte() {
        use rand_chacha::rand_core::SeedableRng;
        /// The fixture's stream: its keys, leaf and tree.
        const FIXTURE_SEED: u64 = 0x5EED_0F1C;
        /// The prover's stream.
        const PROVER_SEED: u64 = 7;
        /// The signed message.
        const SIGNABLE: [u8; 32] = [0xAB; 32];
        /// `keccak256(proof || pseudo_outs)` at the pin.
        const PINNED_DIGEST: &str =
            "dcb32df4750a5b50aae3d13442e2fbe334ec7484a90b595ad9d694ccb517dcbc";
        let tree_depth: u8 = 1;
        let f = depth1_fixture(&mut rand_chacha::ChaCha20Rng::seed_from_u64(FIXTURE_SEED));
        let proved = prove_inner(
            &mut rand_chacha::ChaCha20Rng::seed_from_u64(PROVER_SEED),
            &[f.input()],
            &f.tree_root,
            tree_depth,
            TxSignableHash::from_bytes(SIGNABLE),
        )
        .expect("a seeded prove succeeds");
        let mut preimage = proved.proof.data.clone();
        preimage.extend(proved.pseudo_outs.as_flattened());
        let digest: String = shekyl_crypto_hash::keccak256(&preimage)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(digest, PINNED_DIGEST, "the seeded proof's bytes moved");
    }

    /// Seam T1 for the emission's backing proof: as above, for
    /// `prove_membership_only_with_rng`'s stream.
    #[test]
    fn a_seeded_membership_only_proof_is_byte_identical_per_seed_and_verifies() {
        use rand_chacha::rand_core::SeedableRng;
        let tree_depth: u8 = 1;
        let hash = TxSignableHash::from_bytes([0xABu8; 32]);
        let context = b"shekyl-emission-membership-only-context";
        let f = depth1_fixture(&mut OsRng);
        let inputs = [f.input()];
        let seeded = |seed: u64| {
            prove_membership_only_inner(
                &mut rand_chacha::ChaCha20Rng::seed_from_u64(seed),
                &inputs,
                &f.tree_root,
                tree_depth,
                hash,
                context,
            )
            .expect("a seeded membership-only prove succeeds")
        };
        let one = seeded(7);
        let again = seeded(7);
        assert_eq!(one.proof.data, again.proof.data, "one seed, one proof");
        assert_eq!(
            one.pseudo_outs, again.pseudo_outs,
            "one seed, one set of pseudo-outs"
        );
        assert_ne!(
            one.proof.data,
            seeded(8).proof.data,
            "another seed, another proof"
        );
        let production = prove_membership_only(&inputs, &f.tree_root, tree_depth, hash, context)
            .expect("prove_membership_only succeeds");
        assert_ne!(
            one.proof.data, production.proof.data,
            "production draws from the OS"
        );
        let ok = verify_membership_only(
            &one.proof,
            &one.pseudo_outs,
            std::slice::from_ref(&f.pqc.key),
            &f.tree_root,
            tree_depth,
            hash,
        )
        .expect("verify runs");
        assert!(ok, "a seeded membership-only proof verifies like any other");
    }

    #[test]
    fn prove_rejects_too_many_inputs() {
        let count = most_provable_inputs(ProofLayers::known(8)) + 1;
        let inputs: Vec<ProveInput> = (0..count).map(|_| dummy_prove_input()).collect();
        let result = prove(
            &inputs,
            &CurveTreeRoot::from_bytes([0; 32]),
            8,
            TxSignableHash::from_bytes([0; 32]),
        );
        assert!(matches!(result, Err(ProveError::TooManyInputs(n)) if n == count));
    }

    /// A branch chunk reaches the prover at its width: a short chunk is
    /// zero-filled when the path is built (the partial-chunk fix), an over-wide
    /// one cannot be built at all, and `decode_branch` refuses a non-canonical
    /// sibling by name.
    #[test]
    fn decode_branch_reads_the_whole_width_and_refuses_a_bad_sibling() {
        use crate::tree::HELIOS_CHUNK_WIDTH;
        use crate::wide_path::{C2Branch, WidthError};
        type F = <Helios as Ciphersuite>::F;
        let one = F::ONE.to_repr();

        // Short chunk → zero-filled to width, the real sibling at index 0.
        let short = C2Branch::from_prefix(&[one]).unwrap();
        let decoded = decode_branch::<Helios, HELIOS_CHUNK_WIDTH>(&short, 0, "c2_branch").unwrap();
        assert_eq!(decoded.len(), HELIOS_CHUNK_WIDTH);
        assert_eq!(decoded[0], F::ONE);
        assert!(decoded[1..].iter().all(|s| *s == F::ZERO));

        // Exactly width → every sibling read.
        let full = C2Branch::new([one; HELIOS_CHUNK_WIDTH]);
        let decoded = decode_branch::<Helios, HELIOS_CHUNK_WIDTH>(&full, 0, "c2_branch").unwrap();
        assert!(decoded.iter().all(|s| *s == F::ONE));

        // Over-wide → no chunk exists to hand the prover.
        assert_eq!(
            C2Branch::from_prefix(&[one; HELIOS_CHUNK_WIDTH + 1]).unwrap_err(),
            WidthError::TooWide {
                len: HELIOS_CHUNK_WIDTH + 1,
                max: HELIOS_CHUNK_WIDTH
            }
        );

        // A non-canonical sibling → refused by name.
        let bad = C2Branch::from_prefix(&[[0xff; 32]]).unwrap();
        let err = decode_branch::<Helios, HELIOS_CHUNK_WIDTH>(&bad, 1, "c2_branch").unwrap_err();
        assert!(matches!(
            err,
            ProveError::InvalidScalar {
                input_index: 1,
                field: "c2_branch"
            }
        ));
    }

    /// The padding leaf flattens to the zero scalars the prover pads a leaf
    /// layer with, and no output can be it (`CA-7`).
    #[test]
    fn the_padding_leaf_is_zero_in_the_tree_and_no_output() {
        let point = decompress_leaf_point(&PADDING_LEAF_POINT, Choice::from(1))
            .expect("the padding point decompresses");
        let (x, _) = <EdwardsPoint as shekyl_ec_divisors::DivisorCurve>::to_xy(point)
            .expect("the padding point is not the identity");
        assert_eq!(
            x,
            <Selene as Ciphersuite>::F::ZERO,
            "its Wei25519 x is zero"
        );
        assert!(
            !point.is_torsion_free(),
            "it is outside the prime-order subgroup"
        );
        assert!(
            decompress_ed25519(&PADDING_LEAF_POINT).is_none(),
            "so no output decodes to it"
        );
        assert!(
            decompress_leaf_point(&PADDING_LEAF_POINT, Choice::from(0)).is_none(),
            "and a real slot holding it is refused"
        );
        assert!(
            Output::new(point, point, point).is_ok(),
            "a padding leaf is an Output"
        );
    }

    #[test]
    fn prove_rejects_empty_inputs() {
        let result = prove(
            &[],
            &CurveTreeRoot::from_bytes([0; 32]),
            8,
            TxSignableHash::from_bytes([0; 32]),
        );
        assert!(matches!(result, Err(ProveError::EmptyInputs)));
    }

    #[test]
    fn verify_rejects_input_count_mismatch() {
        let proof = ShekylFcmpProof {
            data: vec![0; 100],
            num_inputs: 2,
            tree_depth: 8,
        };
        let result = verify(
            &proof,
            &[KeyImage::from_canonical_bytes([0; 32])],
            &[[0; 32], [0; 32]],
            &[
                PqcKeyScalar::from_pqc_public_key(b"test key"),
                PqcKeyScalar::from_pqc_public_key(b"test key"),
            ],
            &CurveTreeRoot::from_bytes([0; 32]),
            8,
            TxSignableHash::from_bytes([0; 32]),
        );
        assert!(matches!(
            result,
            Err(VerifyError::KeyImageCountMismatch { .. })
        ));
    }

    #[test]
    fn verify_rejects_wrong_tree_depth() {
        let proof = ShekylFcmpProof {
            data: vec![0; 100],
            num_inputs: 1,
            tree_depth: 8,
        };
        let result = verify(
            &proof,
            &[KeyImage::from_canonical_bytes([0; 32])],
            &[[0; 32]],
            &[PqcKeyScalar::from_pqc_public_key(b"test key")],
            &CurveTreeRoot::from_bytes([0; 32]),
            10,
            TxSignableHash::from_bytes([0; 32]),
        );
        assert!(matches!(result, Err(VerifyError::InvalidTreeRoot)));
    }

    fn dummy_prove_input() -> ProveInput {
        ProveInput {
            output_key: [0; 32],
            key_image_gen: [0; 32],
            commitment: [0; 32],
            pqc_leaf_commitment: [0; 32],
            pqc_leaf_blind: [0; 32],
            spend_key_x: [0; 32],
            spend_key_y: [0; 32],
            commitment_mask: [0; 32],
            pseudo_out_blind: [0; 32],
            path: one_leaf_path([0; 32], [0; 32], [0; 32], [0; 32], &[]),
        }
    }

    #[test]
    #[allow(non_snake_case)]
    fn prove_verify_roundtrip() {
        let tree_depth: u8 = 1;
        let signable_tx_hash = TxSignableHash::from_bytes([0xABu8; 32]);

        let Depth1 {
            x,
            y,
            z,
            a,
            L,
            pqc,
            h_pqc_bytes,
            tree_root,
            o_bytes,
            i_bytes,
            c_bytes,
        } = depth1_fixture(&mut OsRng);
        let input = ProveInput {
            output_key: o_bytes,
            key_image_gen: i_bytes,
            commitment: c_bytes,
            pqc_leaf_commitment: pqc.cm.to_bytes(),
            pqc_leaf_blind: pqc.blind.to_repr(),
            spend_key_x: x.to_repr(),
            spend_key_y: y.to_repr(),
            commitment_mask: z.to_repr(),
            pseudo_out_blind: a.to_repr(),
            path: one_leaf_path(o_bytes, i_bytes, c_bytes, h_pqc_bytes, &[]),
        };

        let result = prove(&[input], &tree_root, tree_depth, signable_tx_hash)
            .expect("prove should succeed");

        let key_images = [KeyImage::from_canonical_bytes(L.to_bytes())];

        let ok = verify(
            &result.proof,
            &key_images,
            &result.pseudo_outs,
            &[pqc.key],
            &tree_root,
            tree_depth,
            signable_tx_hash,
        )
        .expect("verify should succeed");
        assert!(ok, "valid proof must verify");

        // SHT-10: bytes past the canonical encoding are refused. Each padded proof is a
        // second encoding of a valid statement, which the upstream read alone accepts.
        for pad in [1usize, 64, 4096] {
            let mut padded = result.proof.clone();
            padded.data.resize(padded.data.len() + pad, 0);
            let r = verify(
                &padded,
                &key_images,
                &result.pseudo_outs,
                &[pqc.key],
                &tree_root,
                tree_depth,
                signable_tx_hash,
            );
            assert!(
                matches!(r, Err(VerifyError::DeserializationFailed)),
                "a proof with {pad} trailing bytes must be refused, got {r:?}"
            );
        }

        // Tampered key image must fail
        let mut bad_ki = *key_images[0].as_bytes();
        bad_ki[0] ^= 0xFF;
        let tampered = verify(
            &result.proof,
            &[KeyImage::from_canonical_bytes(bad_ki)],
            &result.pseudo_outs,
            &[pqc.key],
            &tree_root,
            tree_depth,
            signable_tx_hash,
        );
        assert!(
            tampered.is_err() || matches!(tampered, Ok(false)),
            "tampered key image must not verify"
        );

        // A flipped proof byte must fail under the derived weights: every
        // byte both moves the seed and changes the statement the weights
        // are applied to (ruling R3).
        for at in [0, result.proof.data.len() / 2, result.proof.data.len() - 1] {
            let mut flipped = result.proof.clone();
            flipped.data[at] ^= 1;
            let r = verify(
                &flipped,
                &key_images,
                &result.pseudo_outs,
                &[pqc.key],
                &tree_root,
                tree_depth,
                signable_tx_hash,
            );
            assert!(
                r.is_err() || matches!(r, Ok(false)),
                "a proof with byte {at} flipped must not verify, got {r:?}"
            );
        }

        // Wrong tree root must fail
        let mut bad_root = tree_root.to_bytes();
        bad_root[0] ^= 0xFF;
        let bad_root = CurveTreeRoot::from_bytes(bad_root);
        let wrong_root = verify(
            &result.proof,
            &key_images,
            &result.pseudo_outs,
            &[pqc.key],
            &bad_root,
            tree_depth,
            signable_tx_hash,
        );
        assert!(
            wrong_root.is_err() || matches!(wrong_root, Ok(false)),
            "wrong tree root must not verify"
        );
    }

    /// PR-E1 roundtrip KAT: a valid membership-only proof from `prove_membership_only`
    /// verifies through `verify_membership_only`, and the transcript domain separation
    /// (`SAL_MEMBERSHIP_ONLY_DST` vs `SAL_FULL_DST`) rejects each proof under the *other*
    /// verifier — the cross-type seam (full <-> membership-only).
    /// The full verify path shares the membership-only self-defending arity
    /// cap: out-of-range `num_inputs` rejects before any allocation or
    /// deserialization (so dummy inputs suffice here — the cap fires first).
    #[test]
    fn full_verify_rejects_out_of_range_num_inputs() {
        for bad in [0usize, most_provable_inputs(ProofLayers::ONE) + 1] {
            let proof = ShekylFcmpProof {
                data: Vec::new(),
                num_inputs: u32::try_from(bad).expect("test bad-count fits u32"),
                tree_depth: 1,
            };
            let r = verify(
                &proof,
                &[],
                &[],
                &[],
                &CurveTreeRoot::from_bytes([0u8; 32]),
                1,
                TxSignableHash::from_bytes([0u8; 32]),
            );
            assert!(
                matches!(r, Err(VerifyError::DeserializationFailed)),
                "num_inputs={bad} must reject as DeserializationFailed, got {r:?}"
            );
        }
    }

    #[test]
    #[allow(non_snake_case)]
    fn membership_only_prove_verify_roundtrip_and_cross_type() {
        let tree_depth: u8 = 1;
        let signable_tx_hash = TxSignableHash::from_bytes([0xABu8; 32]);
        let context = b"shekyl-emission-membership-only-context".to_vec();

        let Depth1 {
            x,
            y,
            L,
            pqc,
            h_pqc_bytes,
            tree_root,
            o_bytes,
            i_bytes,
            c_bytes,
            ..
        } = depth1_fixture(&mut OsRng);

        // `commitment_mask` / `pseudo_out_blind` (z/a) are ignored by
        // `prove_membership_only` — it synthesizes its own blinds from (x, leaf,
        // context) — but the shared `ProveInput` requires them; dummies suffice.
        let input = ProveInput {
            output_key: o_bytes,
            key_image_gen: i_bytes,
            commitment: c_bytes,
            pqc_leaf_commitment: pqc.cm.to_bytes(),
            pqc_leaf_blind: pqc.blind.to_repr(),
            spend_key_x: x.to_repr(),
            spend_key_y: y.to_repr(),
            commitment_mask: Scalar::random(&mut OsRng).to_repr(),
            pseudo_out_blind: Scalar::random(&mut OsRng).to_repr(),
            path: one_leaf_path(o_bytes, i_bytes, c_bytes, h_pqc_bytes, &[]),
        };
        // Both `prove*` take `&[ProveInput]` (shared borrow), so one array serves both.
        let inputs = [input];

        let mo = prove_membership_only(&inputs, &tree_root, tree_depth, signable_tx_hash, &context)
            .expect("prove_membership_only should succeed");

        // Positive: membership-only proof verifies through the membership-only verifier.
        let ok = verify_membership_only(
            &mo.proof,
            &mo.pseudo_outs,
            &[pqc.key],
            &tree_root,
            tree_depth,
            signable_tx_hash,
        )
        .expect("verify_membership_only should succeed");
        assert!(ok, "valid membership-only proof must verify");

        // SHT-10, the membership-only path: trailing bytes are refused here too.
        for pad in [1usize, 64] {
            let mut padded = mo.proof.clone();
            padded.data.resize(padded.data.len() + pad, 0);
            let r = verify_membership_only(
                &padded,
                &mo.pseudo_outs,
                &[pqc.key],
                &tree_root,
                tree_depth,
                signable_tx_hash,
            );
            assert!(
                matches!(r, Err(VerifyError::DeserializationFailed)),
                "a membership-only proof with {pad} trailing bytes must be refused, got {r:?}"
            );
        }

        // Arity cap: a crafted `num_inputs` (0 or past the generators' capacity) must reject
        // as DeserializationFailed before sizing the batch verifiers.
        for bad in [
            0usize,
            most_provable_inputs(ProofLayers::known(tree_depth)) + 1,
        ] {
            let mut tampered = mo.proof.clone();
            tampered.num_inputs = u32::try_from(bad).expect("test bad-count fits u32");
            let r = verify_membership_only(
                &tampered,
                &mo.pseudo_outs,
                &[pqc.key],
                &tree_root,
                tree_depth,
                signable_tx_hash,
            );
            assert!(
                matches!(r, Err(VerifyError::DeserializationFailed)),
                "num_inputs={bad} must reject as DeserializationFailed, got {r:?}"
            );
        }

        // Cross-type: the membership-only proof must NOT verify as a full proof. A dummy
        // key image is supplied only to satisfy the full ABI's arity.
        let dummy_ki = [KeyImage::from_canonical_bytes(L.to_bytes())];
        let as_full = verify(
            &mo.proof,
            &dummy_ki,
            &mo.pseudo_outs,
            &[pqc.key],
            &tree_root,
            tree_depth,
            signable_tx_hash,
        );
        assert!(
            as_full.is_err() || matches!(as_full, Ok(false)),
            "membership-only proof must not verify as a full proof, got {as_full:?}"
        );

        // Cross-type reverse: a full proof must NOT verify as membership-only.
        let full =
            prove(&inputs, &tree_root, tree_depth, signable_tx_hash).expect("prove should succeed");
        let as_mo = verify_membership_only(
            &full.proof,
            &full.pseudo_outs,
            &[pqc.key],
            &tree_root,
            tree_depth,
            signable_tx_hash,
        );
        assert!(
            as_mo.is_err() || matches!(as_mo, Ok(false)),
            "full proof must not verify as membership-only, got {as_mo:?}"
        );
    }

    /// CT-5 regression: a depth-2 proof over a **partial (narrow) Helios branch
    /// chunk** must verify. The consensus curve tree stores partial chunks for
    /// incomplete nodes (a single-leaf root's Helios chunk is 1-wide), but the
    /// FCMP circuit needs the full chunk width. `prove` zero-pads internally; this
    /// pins that, so a regression (dropping the pad) re-breaks `BatchVerificationFailed`.
    /// Pure-Rust, no real `assemble`: leaf → Selene node → narrow Helios root via
    /// the same `hash_grow_helios`/`selene_point_to_helios_scalar` the tree uses.
    #[test]
    #[allow(non_snake_case)]
    fn ct5_partial_branch_chunk_is_padded_and_verifies() {
        use crate::tree::{hash_grow_helios, helios_hash_init, selene_point_to_helios_scalar};
        use rand::SeedableRng;
        use rand_chacha::ChaCha20Rng;
        use shekyl_curve_generators::SELENE_HASH_INIT;
        use shekyl_ec_divisors::DivisorCurve;
        use shekyl_multiexp::multiexp_vartime;

        // Deterministic: a regression KAT must reproduce the same witness every
        // run, so a failure is debuggable and the `selene_point_to_helios_scalar`
        // `.expect()` below is guaranteed for this fixed fixture (the test passing
        // confirms the seed yields a convertible, non-identity leaf point).
        let mut rng = ChaCha20Rng::seed_from_u64(0xC75_0002_0000);
        let tree_depth: u8 = 2;
        let signable_tx_hash = TxSignableHash::from_bytes([0xABu8; 32]);

        let x = Scalar::random(&mut rng);
        let y = Scalar::random(&mut rng);
        let O = (EdwardsPoint::generator() * x) + (*ed25519::T * y);
        let I = EdwardsPoint::random(&mut rng);
        let C = EdwardsPoint::random(&mut rng);
        let L = I * x;
        let pqc = random_pqc_leaf(&mut rng);
        let h_pqc_field = pqc.x;
        let h_pqc_bytes: [u8; 32] = h_pqc_field.to_repr();

        // Leaf → Selene leaf node (the FCMP leaf hash; same formula the passing
        // depth-1 `prove_verify_roundtrip` uses for its root).
        let generators = SELENE_FCMP_GENERATORS.generators.g_bold_slice();
        let leaf_selene: <Selene as Ciphersuite>::G = *SELENE_HASH_INIT
            + multiexp_vartime(&[
                (
                    <EdwardsPoint as DivisorCurve>::to_xy(O).unwrap().0,
                    generators[0],
                ),
                (
                    <EdwardsPoint as DivisorCurve>::to_xy(I).unwrap().0,
                    generators[1],
                ),
                (
                    <EdwardsPoint as DivisorCurve>::to_xy(C).unwrap().0,
                    generators[2],
                ),
                (h_pqc_field, generators[3]),
            ]);
        let leaf_selene_bytes = leaf_selene.to_bytes();

        // The consensus root is the NARROW hash (`hash_grow` over the actual
        // children only — one child for a single-leaf root), exactly what
        // `build_layers` / the daemon produce. The branch chunk handed to the
        // prover is the matching narrow 1-wide chunk; `prove` zero-pads it to
        // width internally (zero scalars vanish, so the padded hash == this narrow
        // root), and verify must accept.
        let helios_child =
            selene_point_to_helios_scalar(&leaf_selene_bytes).expect("selene→helios conv");
        let tree_root: [u8; 32] =
            hash_grow_helios(&helios_hash_init(), 0, &[0u8; 32], &[helios_child])
                .expect("narrow consensus root");
        let helios_chunk: Vec<[u8; 32]> = vec![helios_child];

        let o_bytes = O.to_bytes();
        let i_bytes = I.to_bytes();
        let c_bytes = C.to_bytes();
        let z = Scalar::random(&mut rng);
        let a = Scalar::random(&mut rng);
        let input = ProveInput {
            output_key: o_bytes,
            key_image_gen: i_bytes,
            commitment: c_bytes,
            pqc_leaf_commitment: pqc.cm.to_bytes(),
            pqc_leaf_blind: pqc.blind.to_repr(),
            spend_key_x: x.to_repr(),
            spend_key_y: y.to_repr(),
            commitment_mask: z.to_repr(),
            pseudo_out_blind: a.to_repr(),
            // Narrow 1-wide Helios chunk (the partial-chunk case); widened to
            // the circuit's width when the path is built.
            path: one_leaf_path(
                o_bytes,
                i_bytes,
                c_bytes,
                h_pqc_bytes,
                std::slice::from_ref(&helios_chunk),
            ),
        };

        let result = prove(
            &[input],
            &CurveTreeRoot::from_bytes(tree_root),
            tree_depth,
            signable_tx_hash,
        )
        .expect("prove over a partial branch chunk should succeed");

        let key_images = [KeyImage::from_canonical_bytes(L.to_bytes())];
        let ok = verify(
            &result.proof,
            &key_images,
            &result.pseudo_outs,
            &[pqc.key],
            &CurveTreeRoot::from_bytes(tree_root),
            tree_depth,
            signable_tx_hash,
        );
        assert!(
            matches!(ok, Ok(true)),
            "a proof over a partial (zero-padded) Helios branch chunk must verify: {ok:?}"
        );
    }

    #[test]
    fn prove_rejects_max_plus_one_inputs() {
        let inputs: Vec<ProveInput> = (0..=most_provable_inputs(ProofLayers::known(8)))
            .map(|_| dummy_prove_input())
            .collect();
        let result = prove(
            &inputs,
            &CurveTreeRoot::from_bytes([0; 32]),
            8,
            TxSignableHash::from_bytes([0; 32]),
        );
        assert!(matches!(result, Err(ProveError::TooManyInputs(_))));
    }

    #[test]
    fn prove_at_max_inputs_count() {
        let inputs: Vec<ProveInput> = (0..most_provable_inputs(ProofLayers::known(8)))
            .map(|_| dummy_prove_input())
            .collect();
        let result = prove(
            &inputs,
            &CurveTreeRoot::from_bytes([0; 32]),
            8,
            TxSignableHash::from_bytes([0; 32]),
        );
        assert!(
            !matches!(result, Err(ProveError::TooManyInputs(_))),
            "the generators' capacity should be accepted (may fail for other reasons)"
        );
    }

    #[test]
    fn verify_rejects_empty_proof_data() {
        let proof = ShekylFcmpProof {
            data: vec![],
            num_inputs: 1,
            tree_depth: 8,
        };
        let result = verify(
            &proof,
            &[KeyImage::from_canonical_bytes([0; 32])],
            &[[0; 32]],
            &[PqcKeyScalar::from_pqc_public_key(b"test key")],
            &CurveTreeRoot::from_bytes([0; 32]),
            8,
            TxSignableHash::from_bytes([0; 32]),
        );
        assert!(result.is_err(), "empty proof data should be rejected");
    }

    #[test]
    fn verify_rejects_pseudo_out_count_mismatch() {
        let proof = ShekylFcmpProof {
            data: vec![0; 100],
            num_inputs: 1,
            tree_depth: 8,
        };
        let result = verify(
            &proof,
            &[KeyImage::from_canonical_bytes([0; 32])],
            &[[0; 32], [0; 32]],
            &[PqcKeyScalar::from_pqc_public_key(b"test key")],
            &CurveTreeRoot::from_bytes([0; 32]),
            8,
            TxSignableHash::from_bytes([0; 32]),
        );
        assert!(
            result.is_err(),
            "mismatched pseudo_outs count should be rejected"
        );
    }

    #[test]
    fn verify_rejects_pqc_leaf_count_mismatch() {
        let proof = ShekylFcmpProof {
            data: vec![0; 100],
            num_inputs: 1,
            tree_depth: 8,
        };
        let result = verify(
            &proof,
            &[KeyImage::from_canonical_bytes([0; 32])],
            &[[0; 32]],
            &[
                PqcKeyScalar::from_pqc_public_key(b"test key"),
                PqcKeyScalar::from_pqc_public_key(b"test key"),
            ],
            &CurveTreeRoot::from_bytes([0; 32]),
            8,
            TxSignableHash::from_bytes([0; 32]),
        );
        assert!(
            result.is_err(),
            "mismatched PQC leaf count should be rejected"
        );
    }

    #[test]
    fn verify_rejects_zero_tree_depth() {
        let proof = ShekylFcmpProof {
            data: vec![0; 100],
            num_inputs: 1,
            tree_depth: 0,
        };
        let result = verify(
            &proof,
            &[KeyImage::from_canonical_bytes([0; 32])],
            &[[0; 32]],
            &[PqcKeyScalar::from_pqc_public_key(b"test key")],
            &CurveTreeRoot::from_bytes([0; 32]),
            0,
            TxSignableHash::from_bytes([0; 32]),
        );
        assert!(result.is_err(), "tree depth 0 should be rejected");
    }

    #[test]
    fn verify_rejects_tree_depth_above_max() {
        let bad_depth = MAX_TREE_DEPTH + 1;
        let proof = ShekylFcmpProof {
            data: vec![0; 100],
            num_inputs: 1,
            tree_depth: bad_depth,
        };
        let result = verify(
            &proof,
            &[KeyImage::from_canonical_bytes([0; 32])],
            &[[0; 32]],
            &[PqcKeyScalar::from_pqc_public_key(b"test key")],
            &CurveTreeRoot::from_bytes([0; 32]),
            bad_depth,
            TxSignableHash::from_bytes([0; 32]),
        );
        assert!(
            matches!(result, Err(VerifyError::TreeDepthTooLarge(d)) if d == bad_depth),
            "tree depth {bad_depth} should be rejected as exceeding MAX_TREE_DEPTH ({MAX_TREE_DEPTH})",
        );
    }

    #[test]
    fn verify_rejects_all_zero_key_images() {
        let proof = ShekylFcmpProof {
            data: vec![0; 100],
            num_inputs: 1,
            tree_depth: 8,
        };
        let result = verify(
            &proof,
            &[KeyImage::from_canonical_bytes([0; 32])],
            &[[0; 32]],
            &[PqcKeyScalar::from_pqc_public_key(b"test key")],
            &CurveTreeRoot::from_bytes([0; 32]),
            8,
            TxSignableHash::from_bytes([0; 32]),
        );
        assert!(
            result.is_err() || matches!(result, Ok(false)),
            "all-zero key images should not verify"
        );
    }

    #[test]
    #[allow(non_snake_case)]
    fn prove_verify_wrong_signable_tx_hash_fails() {
        use shekyl_curve_generators::SELENE_HASH_INIT;
        use shekyl_ec_divisors::DivisorCurve;
        use shekyl_multiexp::multiexp_vartime;

        let tree_depth: u8 = 1;
        let signable_tx_hash = TxSignableHash::from_bytes([0xABu8; 32]);

        let x = Scalar::random(&mut OsRng);
        let y = Scalar::random(&mut OsRng);
        let O = (EdwardsPoint::generator() * x) + (*ed25519::T * y);
        let I = EdwardsPoint::random(&mut OsRng);
        let C = EdwardsPoint::random(&mut OsRng);
        let L = I * x;

        let pqc = random_pqc_leaf(&mut OsRng);
        let h_pqc_field = pqc.x;
        let h_pqc_bytes: [u8; 32] = h_pqc_field.to_repr();

        let generators = SELENE_FCMP_GENERATORS.generators.g_bold_slice();
        let tree_root_point: <Selene as Ciphersuite>::G = *SELENE_HASH_INIT
            + multiexp_vartime(&[
                (
                    <EdwardsPoint as DivisorCurve>::to_xy(O).unwrap().0,
                    generators[0],
                ),
                (
                    <EdwardsPoint as DivisorCurve>::to_xy(I).unwrap().0,
                    generators[1],
                ),
                (
                    <EdwardsPoint as DivisorCurve>::to_xy(C).unwrap().0,
                    generators[2],
                ),
                (h_pqc_field, generators[3]),
            ]);
        let tree_root = CurveTreeRoot::from_bytes(tree_root_point.to_bytes());

        let o_bytes = O.to_bytes();
        let i_bytes = I.to_bytes();
        let c_bytes = C.to_bytes();

        let z2 = Scalar::random(&mut OsRng);
        let a2 = Scalar::random(&mut OsRng);
        let input = ProveInput {
            output_key: o_bytes,
            key_image_gen: i_bytes,
            commitment: c_bytes,
            pqc_leaf_commitment: pqc.cm.to_bytes(),
            pqc_leaf_blind: pqc.blind.to_repr(),
            spend_key_x: x.to_repr(),
            spend_key_y: y.to_repr(),
            commitment_mask: z2.to_repr(),
            pseudo_out_blind: a2.to_repr(),
            path: one_leaf_path(o_bytes, i_bytes, c_bytes, h_pqc_bytes, &[]),
        };

        let result = prove(&[input], &tree_root, tree_depth, signable_tx_hash)
            .expect("prove should succeed");

        let different_hash = [0xCDu8; 32];
        let wrong_hash = verify(
            &result.proof,
            &[KeyImage::from_canonical_bytes(L.to_bytes())],
            &result.pseudo_outs,
            &[pqc.key],
            &tree_root,
            tree_depth,
            TxSignableHash::from_bytes(different_hash),
        );
        assert!(
            wrong_hash.is_err() || matches!(wrong_hash, Ok(false)),
            "wrong signable_tx_hash must not verify"
        );
    }

    #[test]
    #[allow(non_snake_case)]
    fn legacy_single_component_key_with_mask_as_y_must_fail() {
        use shekyl_curve_generators::SELENE_HASH_INIT;
        use shekyl_ec_divisors::DivisorCurve;
        use shekyl_multiexp::multiexp_vartime;

        let tree_depth: u8 = 1;
        let signable_tx_hash = [0xBBu8; 32];

        let x = Scalar::random(&mut OsRng);
        let mask = Scalar::random(&mut OsRng);

        let O = EdwardsPoint::generator() * x;
        let I = EdwardsPoint::random(&mut OsRng);
        let C = EdwardsPoint::random(&mut OsRng);

        let pqc = random_pqc_leaf(&mut OsRng);
        let h_pqc_field = pqc.x;
        let h_pqc_bytes: [u8; 32] = h_pqc_field.to_repr();

        let generators = SELENE_FCMP_GENERATORS.generators.g_bold_slice();
        let tree_root_point: <Selene as Ciphersuite>::G = *SELENE_HASH_INIT
            + multiexp_vartime(&[
                (
                    <EdwardsPoint as DivisorCurve>::to_xy(O).unwrap().0,
                    generators[0],
                ),
                (
                    <EdwardsPoint as DivisorCurve>::to_xy(I).unwrap().0,
                    generators[1],
                ),
                (
                    <EdwardsPoint as DivisorCurve>::to_xy(C).unwrap().0,
                    generators[2],
                ),
                (h_pqc_field, generators[3]),
            ]);
        let tree_root = CurveTreeRoot::from_bytes(tree_root_point.to_bytes());

        let o_bytes = O.to_bytes();
        let i_bytes = I.to_bytes();
        let c_bytes = C.to_bytes();

        let a = Scalar::random(&mut OsRng);
        let input = ProveInput {
            output_key: o_bytes,
            key_image_gen: i_bytes,
            commitment: c_bytes,
            pqc_leaf_commitment: pqc.cm.to_bytes(),
            pqc_leaf_blind: pqc.blind.to_repr(),
            spend_key_x: x.to_repr(),
            spend_key_y: mask.to_repr(),
            commitment_mask: mask.to_repr(),
            pseudo_out_blind: a.to_repr(),
            path: one_leaf_path(o_bytes, i_bytes, c_bytes, h_pqc_bytes, &[]),
        };

        let result = prove(
            &[input],
            &tree_root,
            tree_depth,
            TxSignableHash::from_bytes(signable_tx_hash),
        );
        assert!(
            result.is_err(),
            "O=xG with y=mask (nonzero) must fail at OpenedInputTuple::open"
        );
    }

    #[test]
    #[allow(non_snake_case)]
    fn two_component_key_with_real_y_must_succeed() {
        use shekyl_curve_generators::SELENE_HASH_INIT;
        use shekyl_ec_divisors::DivisorCurve;
        use shekyl_multiexp::multiexp_vartime;

        let tree_depth: u8 = 1;
        let signable_tx_hash = [0xCCu8; 32];

        let x = Scalar::random(&mut OsRng);
        let y = Scalar::random(&mut OsRng);
        let z = Scalar::random(&mut OsRng);

        let O = (EdwardsPoint::generator() * x) + (*ed25519::T * y);
        let I = EdwardsPoint::random(&mut OsRng);
        let C = EdwardsPoint::random(&mut OsRng);
        let L = I * x;

        let pqc = random_pqc_leaf(&mut OsRng);
        let h_pqc_field = pqc.x;
        let h_pqc_bytes: [u8; 32] = h_pqc_field.to_repr();

        let generators = SELENE_FCMP_GENERATORS.generators.g_bold_slice();
        let tree_root_point: <Selene as Ciphersuite>::G = *SELENE_HASH_INIT
            + multiexp_vartime(&[
                (
                    <EdwardsPoint as DivisorCurve>::to_xy(O).unwrap().0,
                    generators[0],
                ),
                (
                    <EdwardsPoint as DivisorCurve>::to_xy(I).unwrap().0,
                    generators[1],
                ),
                (
                    <EdwardsPoint as DivisorCurve>::to_xy(C).unwrap().0,
                    generators[2],
                ),
                (h_pqc_field, generators[3]),
            ]);
        let tree_root = CurveTreeRoot::from_bytes(tree_root_point.to_bytes());

        let o_bytes = O.to_bytes();
        let i_bytes = I.to_bytes();
        let c_bytes = C.to_bytes();

        let a = Scalar::random(&mut OsRng);
        let input = ProveInput {
            output_key: o_bytes,
            key_image_gen: i_bytes,
            commitment: c_bytes,
            pqc_leaf_commitment: pqc.cm.to_bytes(),
            pqc_leaf_blind: pqc.blind.to_repr(),
            spend_key_x: x.to_repr(),
            spend_key_y: y.to_repr(),
            commitment_mask: z.to_repr(),
            pseudo_out_blind: a.to_repr(),
            path: one_leaf_path(o_bytes, i_bytes, c_bytes, h_pqc_bytes, &[]),
        };

        let result = prove(
            &[input],
            &tree_root,
            tree_depth,
            TxSignableHash::from_bytes(signable_tx_hash),
        )
        .expect("prove with O=xG+yT and real y must succeed");

        let key_images = [KeyImage::from_canonical_bytes(L.to_bytes())];
        let ok = verify(
            &result.proof,
            &key_images,
            &result.pseudo_outs,
            &[pqc.key],
            &tree_root,
            tree_depth,
            TxSignableHash::from_bytes(signable_tx_hash),
        )
        .expect("verify must not error");
        assert!(ok, "valid two-component proof must verify");
    }
}
