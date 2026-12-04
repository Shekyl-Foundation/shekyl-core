// Provenance: this crate and all its modules are forked from monero-oxide
// (Shekyl-Foundation/monero-oxide, fcmp++ lineage), originally
// `shekyl-oxide/fcmp/fcmp++`, last vendored at 2753111c50. Relocated to a first-party
// shekyl-* crate in the shekyl-oxide un-vendor (slice 2); renamed off the `++` spelling
// to resolve the collision with the native `shekyl-fcmp` (which consumes this). Upstream
// changes are read through the upstream watch (rust/UPSTREAM_WATCH.toml). See
// docs/completed/SHEKYL_OXIDE_UNVENDOR.md.

#![cfg_attr(docsrs, feature(doc_auto_cfg))]
#![doc = include_str!("../README.md")]
#![cfg_attr(not(feature = "std"), no_std)]
#![deny(missing_docs)]
#![deny(unsafe_code)]
#![allow(non_snake_case)]

use std_shims::{io, sync::LazyLock, vec, vec::Vec};

use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroize;

use generic_array::typenum::U;

use blake2::{Blake2b512, Digest};

use shekyl_ciphersuite::{
    group::{ff::PrimeField, GroupEncoding},
    Ciphersuite,
};
use shekyl_ed25519::{Ed25519, EdwardsPoint};
use shekyl_helioselene::{Helios, Selene};

pub use fcmps;
use fcmps::*;
use shekyl_ec_gadgets::*;

use shekyl_curve_generators::{
    FCMP_PLUS_PLUS_U, FCMP_PLUS_PLUS_V, HELIOS_HASH_INIT, PQC_LEAF_COMMITMENT_J, SELENE_HASH_INIT,
    T,
};
use shekyl_types::TxSignableHash;

/// The Spend-Authorization and Linkability proof.
pub mod sal;
use sal::membership_only::MembershipSpendAuth;
use sal::*;

#[cfg(test)]
mod tests;

/// The discrete-log gadget parameters for Ed25519.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Ed25519Params;
impl DiscreteLogParameter for Ed25519Params {
    type ScalarBits = U<{ <<Ed25519 as Ciphersuite>::F as PrimeField>::NUM_BITS as usize }>;
}

/// The discrete-log gadget parameters for Selene.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SeleneParams;
impl DiscreteLogParameter for SeleneParams {
    type ScalarBits = U<{ <<Selene as Ciphersuite>::F as PrimeField>::NUM_BITS as usize }>;
}

/// The discrete-log gadget parameters for Helios.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct HeliosParams;
impl DiscreteLogParameter for HeliosParams {
    type ScalarBits = U<{ <<Helios as Ciphersuite>::F as PrimeField>::NUM_BITS as usize }>;
}

/// The curves to use with the FCMP.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Curves;
impl FcmpCurves for Curves {
    type OC = Ed25519;
    type OcParameters = Ed25519Params;
    type C1 = Selene;
    type C1Parameters = SeleneParams;
    type C2 = Helios;
    type C2Parameters = HeliosParams;
}

include!(concat!(env!("OUT_DIR"), "/generators.rs"));

/// The parameters for an FCMP.
// TODO(shekyl): Wrap in a safe builder/accessor API. Current LazyLock is immutable and safe;
// encapsulation is a code-quality improvement, not a correctness requirement.
pub static FCMP_PARAMS: LazyLock<FcmpParams<Curves>> = LazyLock::new(|| {
    FcmpParams::<Curves>::new(
        SELENE_FCMP_GENERATORS.generators.clone(),
        HELIOS_FCMP_GENERATORS.generators.clone(),
        // Hash init generators
        *SELENE_HASH_INIT,
        *HELIOS_HASH_INIT,
        // G, T, U, V, and the PQC leaf commitment blinding generator J (PL-D3)
        <Ed25519 as Ciphersuite>::generator(),
        EdwardsPoint(*T),
        EdwardsPoint(*FCMP_PLUS_PLUS_U),
        EdwardsPoint(*FCMP_PLUS_PLUS_V),
        EdwardsPoint(*PQC_LEAF_COMMITMENT_J),
    )
    // Upstream `FcmpParams::new` is infallible (returns `Self`); it would panic
    // internally only on identity generators, which these fixed constants are not.
});

/// An input tuple.
///
/// The FCMP crate has this same object yet with a distinct internal layout. This definition should
/// be preferred.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Zeroize)]
pub struct Input {
    O_tilde: <Ed25519 as Ciphersuite>::G,
    I_tilde: <Ed25519 as Ciphersuite>::G,
    R: <Ed25519 as Ciphersuite>::G,
    C_tilde: <Ed25519 as Ciphersuite>::G,
}

impl Input {
    /// Byte length of an `Input` written without its pseudo-out (`O~`, `I~`, `R`).
    ///
    /// This is the on-wire footprint of [`Input::write_partial`], which is the form
    /// carried inside both [`FcmpPlusPlus`] and [`FcmpMembershipOnly`] proofs (the
    /// pseudo-out `C~` travels in the transaction's existing field). Single source of
    /// truth for the proof-size accounting in `proof_size`.
    pub const PARTIAL_WIRE_SIZE: usize = 3 * ED25519_REPR_BYTES;

    // Write an Input without the pseudo-out.
    fn write_partial(&self, writer: &mut impl io::Write) -> io::Result<()> {
        writer.write_all(&self.O_tilde.to_bytes())?;
        writer.write_all(&self.I_tilde.to_bytes())?;
        writer.write_all(&self.R.to_bytes())
    }

    fn read_partial(
        C_tilde: <Ed25519 as Ciphersuite>::G,
        reader: &mut impl io::Read,
    ) -> io::Result<Input> {
        Ok(Self {
            O_tilde: Ed25519::read_G(reader)?,
            I_tilde: Ed25519::read_G(reader)?,
            R: Ed25519::read_G(reader)?,
            C_tilde,
        })
    }

    // Write the full pseudo-out.
    fn write_full(&self, writer: &mut impl io::Write) -> io::Result<()> {
        self.write_partial(writer)?;
        writer.write_all(&self.C_tilde.to_bytes())
    }

    fn read_full(reader: &mut impl io::Read) -> io::Result<Input> {
        let mut OIR = [0; 3 * 32];
        reader.read_exact(&mut OIR)?;
        let C_tilde = Ed25519::read_G(reader)?;
        Self::read_partial(C_tilde, &mut OIR.as_slice())
    }

    fn transcript(&self, transcript: &mut Blake2b512, L: <Ed25519 as Ciphersuite>::G) {
        transcript.update(self.O_tilde.to_bytes());
        transcript.update(self.I_tilde.to_bytes());
        transcript.update(self.C_tilde.to_bytes());
        transcript.update(self.R.to_bytes());
        transcript.update(L.to_bytes());
    }

    /// O~ from the input commitment.
    pub fn O_tilde(&self) -> <Ed25519 as Ciphersuite>::G {
        self.O_tilde
    }

    /// I~ from the input commitment.
    pub fn I_tilde(&self) -> <Ed25519 as Ciphersuite>::G {
        self.I_tilde
    }

    /// R from the input commitment.
    pub fn R(&self) -> <Ed25519 as Ciphersuite>::G {
        self.R
    }

    /// C~ from the input commitment (the pseudo-out).
    pub fn C_tilde(&self) -> <Ed25519 as Ciphersuite>::G {
        self.C_tilde
    }
}

/// A FCMP++ output tuple.
pub type Output = fcmps::Output<<Ed25519 as Ciphersuite>::G>;

/// Byte length of a canonically-encoded Ed25519 point or scalar on the wire.
pub(crate) const ED25519_REPR_BYTES: usize = 32;

/// Verifier-supplied, per-input context for [`FcmpPlusPlus::verify`].
///
/// The key image and the input's PQC key point `K = k·G_k` (the value the
/// circuit opens the leaf commitment to, `PL-D3`) are the two pieces of
/// verifier-side data that must align, by input index, with the proof's input
/// tuples. Bundling them into one ordered collection makes a length mismatch or a
/// cross-input transposition unrepresentable: there is a single `Vec` whose length
/// is checked once, not two parallel `Vec`s whose independent lengths each needed a
/// guard (and whose guards could misroute one count's error to the other variant).
#[derive(Clone, Copy, Debug)]
pub struct InputVerification {
    /// The input's key image (`L`), as an Ed25519 group element.
    pub key_image: <Ed25519 as Ciphersuite>::G,
    /// The input's PQC key point `K = k·G_k`, `k = H_ℓ(hybrid_pk)` for the key the
    /// spend reveals; the circuit proves the spent leaf's commitment `CM` opens to
    /// `K` under the prover's blind (`PL-D3`). Derived by the verifier, never on
    /// the wire.
    pub pqc_key_point: <Ed25519 as Ciphersuite>::G,
}

/// An error encountered when working with FCMP++.
#[derive(Debug)]
pub enum FcmpPlusPlusError {
    /// An empty input set was provided.
    ///
    /// A membership-only proof over zero inputs must reject, never verify
    /// vacuously-true (`docs/design/FCMP_MEMBERSHIP_ONLY.md` §8.2).
    EmptyInputs,
    /// The verifier-supplied per-input context count did not match the proof's
    /// input count.
    InvalidInputCount,
    /// A propagated FCMP error.
    FcmpError(FcmpError),
}
impl From<FcmpError> for FcmpPlusPlusError {
    fn from(err: FcmpError) -> FcmpPlusPlusError {
        FcmpPlusPlusError::FcmpError(err)
    }
}

/// A FCMP++ proof for a set of inputs.
#[derive(Clone, Debug, Zeroize)]
pub struct FcmpPlusPlus {
    inputs: Vec<(Input, SpendAuthAndLinkability)>,
    fcmp: Fcmp<Curves>,
}

impl FcmpPlusPlus {
    /// Create a new FCMP++ proof from its components.
    pub fn new(inputs: Vec<(Input, SpendAuthAndLinkability)>, fcmp: Fcmp<Curves>) -> FcmpPlusPlus {
        FcmpPlusPlus { inputs, fcmp }
    }

    /// The size of a FCMP++ proof. A `const fn`: the transaction weight model
    /// in `shekyl-wire` computes the input cap from it at compile time.
    #[must_use]
    pub const fn proof_size(inputs: usize, layers: usize) -> usize {
        // Per input: the partial input tuple plus a full SAL leg. The per-leg sizes
        // are owned by their respective types, so this stays correct if a leg's
        // field set changes.
        (inputs * (Input::PARTIAL_WIRE_SIZE + SpendAuthAndLinkability::WIRE_SIZE))
            + Fcmp::<Curves>::proof_size(inputs, layers)
    }

    /// Write a FCMP++ proof.
    pub fn write(&self, writer: &mut impl io::Write) -> io::Result<()> {
        for (input, spend_auth_and_linkability) in &self.inputs {
            input.write_partial(writer)?;
            spend_auth_and_linkability.write(writer)?;
        }
        self.fcmp.write(writer)
    }

    /// Read an FCMP++.
    ///
    /// The pseudo-outs are passed in as Monero already defines a field for them. It's less annoying
    /// to receive them here than to move them into here and expose them to Monero. It also informs
    /// us of how many inputs we're reading a proof for.
    ///
    /// The amount of layers for the FCMP are also passed in here as the FCMP's length is variable to
    /// that.
    pub fn read(
        pseudo_outs: &[[u8; 32]],
        layers: usize,
        reader: &mut impl io::Read,
    ) -> io::Result<Self> {
        let mut inputs = vec![];
        for pseudo_out in pseudo_outs {
            let C_tilde = Ed25519::read_G(&mut pseudo_out.as_slice())?;
            inputs.push((
                Input::read_partial(C_tilde, reader)?,
                SpendAuthAndLinkability::read(reader)?,
            ));
        }
        let fcmp = Fcmp::read(reader, pseudo_outs.len(), layers)?;
        Ok(Self { inputs, fcmp })
    }

    /// Verify an FCMP++.
    ///
    /// See [`Fcmp::verify`] for further context.
    ///
    /// `signable_tx_hash` must be binding to the transaction prefix, the RingCT base, and the
    /// pseudo-outs.
    ///
    /// This only queues the proofs for batch verification. The BatchVerifiers MUST also be verified.
    ///
    /// `per_input` carries the verifier-side key image and PQC key point for
    /// each input, in input order; its length must equal the proof's input count.
    ///
    /// On error, the BatchVerifiers MUST be considered corrupted and discarded. The
    /// input-count error (`InvalidInputCount`) is returned before any statement is
    /// queued, so the verifiers are in fact untouched in that case; an error raised
    /// once queuing has begun leaves them partially populated. Discarding on any error
    /// is the safe, uniform contract.
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        &self,
        rng: &mut (impl RngCore + CryptoRng),
        verifier_ed: &mut shekyl_multiexp::BatchVerifier<(), <Ed25519 as Ciphersuite>::G>,
        verifier_1: &mut shekyl_gbp::BatchVerifier<Selene>,
        verifier_2: &mut shekyl_gbp::BatchVerifier<Helios>,
        tree: TreeRoot<<Curves as FcmpCurves>::C1, <Curves as FcmpCurves>::C2>,
        layers: usize,
        signable_tx_hash: TxSignableHash,
        per_input: Vec<InputVerification>,
    ) -> Result<(), FcmpPlusPlusError> {
        if self.inputs.len() != per_input.len() {
            return Err(FcmpPlusPlusError::InvalidInputCount);
        }

        let mut fcmp_inputs = Vec::with_capacity(self.inputs.len());
        for ((input, spend_auth_and_linkability), ctx) in self.inputs.iter().zip(per_input) {
            spend_auth_and_linkability.verify(
                rng,
                verifier_ed,
                signable_tx_hash,
                input,
                ctx.key_image,
            );

            fcmp_inputs.push(fcmps::Input::new(
                input.O_tilde,
                input.I_tilde,
                input.R,
                input.C_tilde,
                ctx.pqc_key_point,
            )?);
        }

        Ok(self.fcmp.verify(
            rng,
            verifier_1,
            verifier_2,
            &*FCMP_PARAMS,
            tree,
            layers,
            &fcmp_inputs,
        )?)
    }
}

/// A membership-only FCMP++ proof for a set of inputs: spend authority + tree
/// membership, **no key image**.
///
/// Sibling type to [`FcmpPlusPlus`] — the SAL leg is replaced by
/// [`MembershipSpendAuth`] (the `R_O` leg alone); the `Fcmp` membership leg, including
/// the leaf-commitment opening to the PQC key point, is unchanged. A membership-only proof
/// cannot verify where a full proof is required (and vice versa): at the typed API by
/// construction, at the byte seam by transcript domain separation.
///
/// First consumer: the reward-emission vin (`docs/design/REWARD_EMISSION_LEG.md`
/// §7.2). Statement, wire format, and security argument:
/// `docs/design/FCMP_MEMBERSHIP_ONLY.md`.
#[derive(Clone, Debug, Zeroize)]
pub struct FcmpMembershipOnly {
    inputs: Vec<(Input, MembershipSpendAuth)>,
    fcmp: Fcmp<Curves>,
}

impl FcmpMembershipOnly {
    /// Create a new membership-only FCMP++ proof from its components.
    pub fn new(
        inputs: Vec<(Input, MembershipSpendAuth)>,
        fcmp: Fcmp<Curves>,
    ) -> FcmpMembershipOnly {
        FcmpMembershipOnly { inputs, fcmp }
    }

    /// The size of a membership-only FCMP++ proof.
    pub fn proof_size(inputs: usize, layers: usize) -> usize {
        // Per input: the partial input tuple plus a membership-only SAL-replacement
        // leg. The per-leg sizes are owned by their respective types.
        (inputs * (Input::PARTIAL_WIRE_SIZE + MembershipSpendAuth::WIRE_SIZE))
            + Fcmp::<Curves>::proof_size(inputs, layers)
    }

    /// Write a membership-only FCMP++ proof.
    pub fn write(&self, writer: &mut impl io::Write) -> io::Result<()> {
        for (input, membership_spend_auth) in &self.inputs {
            input.write_partial(writer)?;
            membership_spend_auth.write(writer)?;
        }
        self.fcmp.write(writer)
    }

    /// Read a membership-only FCMP++ proof.
    ///
    /// As with [`FcmpPlusPlus::read`], the pseudo-outs and the FCMP layer count are
    /// passed in; the pseudo-out count is the input count.
    pub fn read(
        pseudo_outs: &[[u8; 32]],
        layers: usize,
        reader: &mut impl io::Read,
    ) -> io::Result<Self> {
        let mut inputs = vec![];
        for pseudo_out in pseudo_outs {
            let C_tilde = Ed25519::read_G(&mut pseudo_out.as_slice())?;
            inputs.push((
                Input::read_partial(C_tilde, reader)?,
                MembershipSpendAuth::read(reader)?,
            ));
        }
        let fcmp = Fcmp::read(reader, pseudo_outs.len(), layers)?;
        Ok(Self { inputs, fcmp })
    }

    /// Verify a membership-only FCMP++ proof.
    ///
    /// See [`Fcmp::verify`] for further context.
    ///
    /// `signable_tx_hash` must be binding to the transaction prefix, the RingCT base,
    /// and the pseudo-outs. No key images are taken: nothing here is checked against
    /// the spent set. Each input's leaf commitment is opened in-circuit to the
    /// verifier-derived PQC key point;
    /// the ML-DSA authentication against that commitment is the caller's obligation
    /// (`docs/design/FCMP_MEMBERSHIP_ONLY.md` §7 — a hard gate on the emission vin).
    ///
    /// An empty input set is rejected, never vacuously verified.
    ///
    /// This only queues the proofs for batch verification. The BatchVerifiers MUST
    /// also be verified.
    ///
    /// On error, the BatchVerifiers MUST be considered corrupted and discarded. The
    /// input-validation errors (`EmptyInputs`, `InvalidInputCount`) are returned
    /// before any statement is queued, so the verifiers are in fact untouched in those
    /// cases; an error raised once queuing has begun leaves them partially populated.
    /// Discarding on any error is the safe, uniform contract.
    ///
    /// `pqc_key_points` (`K = k·G_k` per input, `PL-D3`) is the membership-only path's only verifier-supplied per-input
    /// collection (there is no key image by construction), so it stays a single `Vec`;
    /// the parallel-collection bundling that [`InputVerification`] gives the full path
    /// is not warranted here.
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        &self,
        rng: &mut (impl RngCore + CryptoRng),
        verifier_ed: &mut shekyl_multiexp::BatchVerifier<(), <Ed25519 as Ciphersuite>::G>,
        verifier_1: &mut shekyl_gbp::BatchVerifier<Selene>,
        verifier_2: &mut shekyl_gbp::BatchVerifier<Helios>,
        tree: TreeRoot<<Curves as FcmpCurves>::C1, <Curves as FcmpCurves>::C2>,
        layers: usize,
        signable_tx_hash: TxSignableHash,
        pqc_key_points: Vec<<Ed25519 as Ciphersuite>::G>,
    ) -> Result<(), FcmpPlusPlusError> {
        if self.inputs.is_empty() {
            return Err(FcmpPlusPlusError::EmptyInputs);
        }
        if self.inputs.len() != pqc_key_points.len() {
            return Err(FcmpPlusPlusError::InvalidInputCount);
        }

        let mut fcmp_inputs = Vec::with_capacity(self.inputs.len());
        for (index, ((input, membership_spend_auth), pqc_key_point)) in
            self.inputs.iter().zip(pqc_key_points).enumerate()
        {
            // A u32 cannot overflow here: a proof with 2^32 inputs cannot be
            // constructed or deserialized.
            let index = u32::try_from(index).expect("more than u32::MAX inputs");
            membership_spend_auth.verify(rng, verifier_ed, signable_tx_hash, index, input);

            fcmp_inputs.push(fcmps::Input::new(
                input.O_tilde,
                input.I_tilde,
                input.R,
                input.C_tilde,
                pqc_key_point,
            )?);
        }

        Ok(self.fcmp.verify(
            rng,
            verifier_1,
            verifier_2,
            &*FCMP_PARAMS,
            tree,
            layers,
            &fcmp_inputs,
        )?)
    }
}
