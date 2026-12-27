// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A membership-only FCMP++ backing proof (`REWARD_EMISSION_LEG.md` §7).
//!
//! The same two halves as a spend ([`crate::sign`]): the key owner makes the
//! membership-only spend-auth leg ([`prepare_backing_membership`]), and the
//! prover makes the membership proof from that witness ([`prove_backing`]).
//! The spend secrets stay in the input. The request that crosses holds none.

use shekyl_fcmp::proof::{self, MembershipOnlyWitness, ProveError, ProveInput, ProveResult};
use shekyl_types::TxSignableHash;

use crate::error::TxBuilderError;
use crate::sign::{prove_input_from_spend, SpendProofInput};
use crate::types::{SpendInput, TreeContext};

/// The prover half's output, shaped for the emission vin's
/// `MembershipOnlyBacking` fields: the proof blob, the single rerandomized
/// pseudo-out `C~`, and the tree depth the proof spans.
#[derive(Debug)]
pub struct MembershipOnlyProof {
    /// Serialized `FcmpMembershipOnly` proof bytes.
    pub proof: Vec<u8>,
    /// The backing's rerandomized commitment `C~` (real ×1 form).
    pub pseudo_out: [u8; 32],
    /// Tree depth the proof spans (copied from the `TreeContext`).
    pub tree_depth: u8,
}

/// Prove a **membership-only** backing for a reward-emission vin.
///
/// The thin boundary over `shekyl_fcmp::proof::prove_membership_only`: this
/// crate is engine-core's single production route into the FCMP++ prover
/// (`shekyl-fcmp` is not a direct production dependency of engine-core), so the
/// membership-only leg enters here alongside [`sign_transaction_with_terms`](crate::sign_transaction_with_terms).
///
/// The `SpendInput → ProveInput` conversion is the same as the full-path
/// signer's step 6, except `pseudo_out_blind` is zero: the membership-only
/// prover derives its pseudo-out from the context-bound rerandomization and
/// never reads a caller-supplied blind (no commitment-blind arithmetic on this
/// path). The rerandomization context is pinned to `tree.tree_root` here —
/// baked in, not a caller parameter — so every emission proof binds to the
/// reference block's root (gate-6 §9.6) and a caller cannot pass an
/// inconsistent context.
///
/// # Errors
///
/// [`TxBuilderError::FcmpProveError`] on any prover failure (invalid
/// points/scalars, missing tree path, upstream prove error).
pub fn prove_backing_membership(
    input: &SpendInput,
    tree: &TreeContext,
    tx_signable: TxSignableHash,
) -> Result<MembershipOnlyProof, TxBuilderError> {
    prove_backing(prepare_backing_membership(input, tree, tx_signable)?)
}

/// The key owner's half of [`prove_backing_membership`]: the input's
/// context-bound rerandomization and membership-only spend-auth leg from
/// its spend secrets ([`proof::prove_membership_auth`]). The spend secrets
/// stay in `input`. Randomness from the OS.
///
/// # Errors
///
/// As [`prove_backing_membership`], for the leaf check and the spend-auth
/// step.
pub fn prepare_backing_membership(
    input: &SpendInput,
    tree: &TreeContext,
    tx_signable: TxSignableHash,
) -> Result<BackingProofRequest, TxBuilderError> {
    prepare_backing_with(input, tree, tx_signable, proof::prove_membership_auth)
}

/// The prover's half of [`prove_backing_membership`]: the membership proof
/// from the key owner's witness ([`proof::prove_with_membership_auth`]). It
/// reads no spend key. Randomness from the OS.
///
/// # Errors
///
/// As [`prove_backing_membership`], for the proof.
pub fn prove_backing(request: BackingProofRequest) -> Result<MembershipOnlyProof, TxBuilderError> {
    prove_backing_with(proof::prove_with_membership_auth, request)
}

/// What the prover makes a backing's membership-only proof from: the key
/// owner's half's output ([`prepare_backing_membership`]), the prover's
/// half's input ([`prove_backing`]). No spend key is in it; the
/// rerandomization and the leaf blind wipe when it drops. No `Debug`, no
/// `Clone`.
pub struct BackingProofRequest {
    witness: MembershipOnlyWitness,
}

/// [`prove_backing_membership`] with the prover's randomness drawn from
/// `seed`, so one seed gives the same backing proof byte for byte
/// (`CHAIN_FORGE.md` §5.3, seam T2). Only under the TEST_ONLY `seeded-rng`
/// feature.
///
/// # Errors
///
/// As [`prove_backing_membership`].
#[cfg(feature = "seeded-rng")]
pub fn prove_backing_membership_seeded(
    seed: &[u8; 32],
    input: &SpendInput,
    tree: &TreeContext,
    tx_signable: TxSignableHash,
) -> Result<MembershipOnlyProof, TxBuilderError> {
    // One stream through both halves, as the one-call prover drew it.
    let mut rng = crate::sign::seeded::stream(seed);
    let request =
        prepare_backing_with(input, tree, tx_signable, |inputs, depth, hash, context| {
            proof::prove_membership_auth_with_rng(&mut rng, inputs, depth, hash, context)
        })?;
    prove_backing_with(
        |witness| proof::prove_with_membership_auth_with_rng(&mut rng, witness),
        request,
    )
}

/// [`prepare_backing_membership`]'s body, over `prove_auth` (production's
/// spend-auth step over the OS, or the seeded one).
fn prepare_backing_with(
    input: &SpendInput,
    tree: &TreeContext,
    tx_signable: TxSignableHash,
    prove_auth: impl FnOnce(
        &[ProveInput],
        u8,
        TxSignableHash,
        &[u8],
    ) -> Result<MembershipOnlyWitness, ProveError>,
) -> Result<BackingProofRequest, TxBuilderError> {
    // The blind is not read on the membership-only path: pseudo-out blinds
    // are a full-path (key-image) concern; the membership-only pseudo-out
    // comes from the context-bound rerandomization inside the prover.
    // Membership-only: the scalar is the spend slot's `k`, derived with the
    // leaf. This path does not verify a spend slot, so it does not use it.
    let SpendProofInput {
        for_prover: prove_input,
        pqc_key: _,
    } = prove_input_from_spend(0, input, [0u8; 32])?;

    let witness = prove_auth(
        &[prove_input],
        tree.tree_depth,
        tx_signable,
        tree.tree_root.as_bytes(),
    )
    .map_err(|e| TxBuilderError::FcmpProveError(e.to_string()))?;
    Ok(BackingProofRequest { witness })
}

/// [`prove_backing`]'s body, over `prove_membership` (production's
/// membership step over the OS, or the seeded one).
fn prove_backing_with(
    prove_membership: impl FnOnce(MembershipOnlyWitness) -> Result<ProveResult, ProveError>,
    request: BackingProofRequest,
) -> Result<MembershipOnlyProof, TxBuilderError> {
    let tree_depth = request.witness.tree_depth();
    let result = prove_membership(request.witness)
        .map_err(|e| TxBuilderError::FcmpProveError(e.to_string()))?;

    // Exactly one pseudo-out for the one input — enforced, not `.first()`:
    // a prover regression that returned extras would otherwise be silently
    // truncated here and surface as an unexplained daemon rejection.
    let [pseudo_out] = result.pseudo_outs.as_slice() else {
        return Err(TxBuilderError::FcmpProveError(format!(
            "membership-only prover returned {} pseudo-outs for one input",
            result.pseudo_outs.len()
        )));
    };

    Ok(MembershipOnlyProof {
        proof: result.proof.data,
        pseudo_out: *pseudo_out,
        tree_depth,
    })
}
