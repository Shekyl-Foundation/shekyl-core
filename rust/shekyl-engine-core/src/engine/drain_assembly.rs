// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! F-D2 — the `P`→principal **drain** assembly (`ARCHIVAL_P_DRAIN.md` §DS-PR-1).
//!
//! A drain moves value **out** of an archival persona's `P`-space back to the
//! wallet's own principal address: it spends the persona's sealed
//! [`PFundingOutputRecord`](shekyl_engine_state::pscan_state::PFundingOutputRecord) funding slice (persona-keyed, exactly like a bond or
//! claim fee sweep) and produces a **transfer-shaped** transaction: two
//! confidential outputs, both to the principal. It pays everything the coins
//! hold less the fee, so it has no change (`MARKET_STAKE_ENTRY.md` SL-D13).
//!
//! # The composite wire-shape arm (T-DS-6 ∧ T-DS-7)
//!
//! The gate-6 firewall's value-out leg must not be a fingerprint: a drain's
//! **full wire serialization** is byte-identical to a modal 2-out confidential
//! transfer (modulo the hidden amounts). This module holds that property *by
//! construction* — it owns no wire-shaping decision of its own. Every leg is the
//! **same primitive the transfer path uses**, and the whole wire record is built
//! by the **single shared constructor**
//! [`assemble_transfer_wire`] that a transfer's
//! [`SendLayout::wire`](super::sign_bridge::SendLayout::wire) itself calls: transfer-parity is
//! then a compile-time fact (one constructor, two callers), not a property a test
//! has to re-establish.
//!
//! - **Wire record** is assembled by `assemble_transfer_wire` from the shared
//!   [`SignedProofs`], so the `WireEncodeInput`
//!   shape cannot drift from the transfer path.
//! - **Outputs** are built by [`BuiltSpend::build`] (the exact transfer
//!   output builder), so a drain vout is bit-for-bit an ordinary transfer vout
//!   and its two outputs sit where the key's order puts them (R-24).
//! - **Spend inputs** come from [`prepare_funding_inputs`] (the exact bond/claim
//!   fee-sweep leg): persona-keyed derivation, key images, strict-descending
//!   order.
//! - **Prefix hash / proving / PQC auth** use the plain transfer calls
//!   ([`tx_prefix_hash_from_parts`], [`prepare_spend_proof`] and the
//!   prover's `prove_spend`, [`phase1_payload_hashes`] + [`sign_pqc_auths`]) with **empty
//!   `extra_inputs`** and **spend-only `pqc_auths`** — no bond `Input`, no
//!   identity auth slot, nothing that a bond/claim carries and a transfer does
//!   not.
//!
//! **Two nonzero outputs, always** (T-DS-6). Consensus requires
//! `vout.size() >= 2`, and the shared prover rejects a zero-value output
//! (`ZeroOutputAmount`), so the modal confidential tx is exactly *two nonzero*
//! confidential outputs. A drain has no residual to return, so its payment is
//! split into two nonzero principal outputs: never a single output plus a
//! distinguishable zero-value change. Pedersen commitments are perfectly
//! hiding, so an observer cannot tell the split from a payment and its change.
//!
//! The principal destination is **not** caller-supplied (T-DS-3): the
//! dispatch seam resolves it from the wallet's own primary address (see the
//! [`DrainDestination`] doc).
//!
//! # Secret-locality (rule 36)
//!
//! Persona secrets are re-derived from each record's `(ciphertext, index)`
//! inside [`prepare_funding_inputs`] and never appear in this module's message
//! surface; the reply carries only the persona-bound [`PBoundBytes`] and the
//! spent funding gindexes (the reservation set).

use shekyl_archival_retention::id::p_canonical_id_from_hybrid_pubkey;
use shekyl_crypto_pq::archival_p::ArchivalPKeys;
use shekyl_crypto_pq::label::sentinel_plaintext;
use shekyl_tx_builder::{
    phase1_payload_hashes, prepare_spend_proof, sign_pqc_auths, tx_prefix_hash_from_parts,
    OutputInfo, SignedProofs, SpendInput, SpendProofRequest, TreeContext,
};
use shekyl_types::GlobalOutputIndex;
use shekyl_units::AtomicUnits;

use super::bond_assembly::{finalize_bond_tx, FundingInputContext, PBoundBytes};
use super::p_lane_fee::{BuiltWeightFault, PricedShape};
use super::sign_bridge::assemble_transfer_wire;
use super::stake_engine::{
    prepare_funding_inputs, split_across_minimum_outputs, PSlot, StakeEngineError,
};
use shekyl_tx_builder::outputs::{BuiltSpend, HedgedSpendError, Payee, Recipient};

use crate::engine::error::{ClassifiedFailure, PipelineFailure};

/// Why a step of the drain's assembly ([`prepare_drain`], then
/// [`finish_drain_tx`] once the prover answers) refused or failed.
///
/// The value-out sibling of
/// [`BondAssemblyError`](super::bond_assembly::BondAssemblyError) and
/// [`EmissionClaimError`](super::emission_claim::EmissionClaimError): each
/// assembly subsystem owns its own taxonomy so a failure names the *operation*
/// that failed — a drain, never "bond assembly" — at both the outer
/// [`StakeEngineError::DrainAssembly`] prefix and the inner message. In every
/// arm nothing was persisted and no funding was reserved (§3.6).
#[derive(Debug, thiserror::Error)]
pub(crate) enum DrainAssemblyError {
    /// What the coins hold past the fee cannot be split into two nonzero
    /// principal outputs: less than 2 atomic units, or less than the fee. The
    /// pipeline refuses such dust before it assembles anything
    /// (`drain_orchestrator::sweep_payment`), so this is a defect; refused
    /// loudly rather than shaped into a distinguishable 1-out (T-DS-6).
    #[error("what the coins hold past the fee is too small to split into two nonzero outputs")]
    PaymentUnsplittable,

    /// The sum of the coins overflowed `u64` — unreachable with
    /// consensus-bounded amounts; fail closed rather than wrap.
    #[error("funding amount arithmetic overflowed")]
    AmountOverflow,

    /// A cryptographic step of the assemble pipeline failed (output
    /// construction, proving, PQC auth signing, wire assembly, or identity
    /// encoding). `stage` names the pipeline step; `detail` is the wrapped
    /// error's rendering (public error text — never key material). Nothing was
    /// persisted (§3.6: no partial state, funding never reserved).
    #[error("failed at {stage}: {detail}")]
    Build {
        /// Pipeline step that failed.
        stage: &'static str,
        /// Rendered cause.
        detail: String,
    },

    /// The signer refused the drain, with its own bounded fault, which
    /// reaches the wallet RPC as it does for a transfer. Nothing was
    /// persisted (§3.6).
    #[error("the signer refused the drain: {0}")]
    Signer(shekyl_tx_builder::SignFault),

    /// The built drain does not weigh what its fee was priced on: a defect in
    /// the weight model or the assembly, refused before the bytes are
    /// returned. Nothing was persisted (§3.6).
    #[error("the built drain weighs {built} bytes; its shape predicted {predicted}")]
    WeightMispredicted {
        /// The weight the fee was priced on.
        predicted: usize,
        /// The built transaction's weight.
        built: usize,
    },
}

impl From<BuiltWeightFault> for DrainAssemblyError {
    fn from(fault: BuiltWeightFault) -> Self {
        match fault {
            BuiltWeightFault::Unreadable => {
                Self::build("built drain", "the wallet's own bytes do not parse")
            }
            BuiltWeightFault::Mispredicted { predicted, built } => {
                Self::WeightMispredicted { predicted, built }
            }
        }
    }
}

impl DrainAssemblyError {
    /// The one constructor for a step that failed. A signer refusal — a
    /// builder error, a [`KeyEngineError::Sign`](crate::engine::error::KeyEngineError::Sign),
    /// or a bond-path [`Signer`](super::bond_assembly::BondAssemblyError::Signer)
    /// — keeps its fault. Every other failure is the [`Build`](Self::Build)
    /// arm. See [`PipelineFailure`].
    pub(crate) fn build(stage: &'static str, err: impl PipelineFailure) -> Self {
        match err.carry().classify(stage, "drain") {
            ClassifiedFailure::Signer(fault) => Self::Signer(fault),
            ClassifiedFailure::Pipeline { stage, detail } => Self::Build { stage, detail },
        }
    }
}

/// The principal destination a drain pays to.
///
/// **Not caller-supplied** (T-DS-3): the drain always pays the wallet's *own*
/// principal address, which the orchestrator resolves engine-side from the
/// master `LocalKeys` and packs into this value. The four public values are
/// one [`SoloRecipient`](shekyl_crypto_pq::recipient::SoloRecipient): the message carries no spend secret.
#[derive(Clone)]
pub(crate) struct DrainDestination {
    spend_pk: [u8; 32],
    view_x25519: [u8; 32],
    ml_kem_ek: Vec<u8>,
    claim_anchor: shekyl_crypto_pq::claim_key::ClaimAnchor,
}

impl DrainDestination {
    /// The principal `address` is the destination. The view key is mapped
    /// once, inside [`SoloRecipient::of_address`](shekyl_crypto_pq::recipient::SoloRecipient::of_address).
    pub(crate) fn of_address(
        address: &shekyl_address::ShekylAddress,
    ) -> Result<Self, shekyl_crypto_pq::CryptoError> {
        let recipient = shekyl_crypto_pq::recipient::SoloRecipient::of_address(address)?;
        Ok(Self::from_recipient(recipient))
    }

    /// Copy `recipient` into the message. A persona's
    /// [`shekyl_crypto_pq::archival_p::PersonaDestination::recipient`] is the usual source
    /// in a test that pays a well-formed principal.
    pub(crate) fn from_recipient(
        recipient: shekyl_crypto_pq::recipient::SoloRecipient<'_>,
    ) -> Self {
        Self {
            spend_pk: *recipient.spend_key(),
            view_x25519: recipient.view_x25519(),
            ml_kem_ek: recipient.ml_kem_ek().to_vec(),
            claim_anchor: recipient.claim_anchor(),
        }
    }

    /// This destination as the recipient the builder pays.
    pub(crate) fn recipient(&self) -> shekyl_crypto_pq::recipient::SoloRecipient<'_> {
        shekyl_crypto_pq::recipient::SoloRecipient::mapped(
            &self.spend_pk,
            &self.view_x25519,
            &self.ml_kem_ek,
            self.claim_anchor,
        )
    }
}

/// Assemble the **full, broadcast-ready** `P`→principal drain transaction
/// inside the actor (`ARCHIVAL_P_DRAIN.md` §DS-PR-1).
///
/// Carries the held-slot capability plus the **public** funding contexts the
/// Engine-side orchestrator took and path-assembled (records, membership
/// paths, tree context), the resolved principal [`DrainDestination`], and the
/// priced shape. It names no amount: the drain pays everything its coins hold
/// less the fee. The spend secrets are **not** in the message — they are
/// re-derived from each record's `(ciphertext, index)` inside the handler
/// (rule 36).
pub(crate) struct AssembleDrain {
    /// The persona drained. The handler refuses a slot it does not hold.
    pub p_slot: PSlot,
    /// The coins the drain spends, with their assembled membership paths —
    /// public identity + public tree data only.
    pub funding: Vec<FundingInputContext>,
    /// The curve-tree reference context the paths were assembled against.
    pub tree_ctx: TreeContext,
    /// The wallet's own principal destination, resolved engine-side.
    pub dest: DrainDestination,
    /// The drain priced over `funding`: its fee, and the weight the built
    /// drain must have.
    pub priced: PricedShape,
}

/// Reply of [`AssembleDrain`]: the persona-bound wire bytes (minted at the
/// single P-1 site, [`finalize_bond_tx`]) and the spent funding gindexes for
/// the caller's reservation record. Secrets never cross the boundary.
#[derive(Debug)]
pub(crate) struct AssembledDrain {
    /// The fully-signed, wire-encoded drain transaction, persona-bound.
    pub bound_tx: PBoundBytes,
    /// The spent funding records' gindexes — the reservation set.
    pub funding_gindexes: Vec<GlobalOutputIndex>,
}

/// A drain's key-owner half ([`prepare_drain`]): the prover's request, and
/// what [`finish_drain_tx`] needs once the proofs come back. The spend
/// secrets stay in [`DrainRest`], in the actor; the request carries none.
pub(super) struct PreparedDrain {
    /// The proofs to make, on the prover.
    pub(super) request: SpendProofRequest,
    /// The rest of the drain, kept by the actor.
    pub(super) rest: DrainRest,
}

/// What a drain keeps while it is proved.
pub(super) struct DrainRest {
    key_images: Vec<[u8; 32]>,
    output_keys: Vec<[u8; 32]>,
    view_tags: Vec<Option<u8>>,
    tx_extra: Vec<u8>,
    fee: u64,
    pqc_pubkeys: Vec<Vec<u8>>,
    /// The spends' secrets, for their PQC authorizations.
    spend_inputs: Vec<SpendInput>,
    funding_gindexes: Vec<GlobalOutputIndex>,
    priced: PricedShape,
}

/// The key owner's half of a **transfer-shaped** drain from persona `keys`,
/// the resolved principal `dest`, and the `funding` it spends: its outputs,
/// its spends and their SAL proofs (steps 1 to 6). The membership and range
/// proofs are the prover's; [`finish_drain_tx`] completes it. See the module
/// doc for the composite wire-shape arm the two realize.
///
/// `pub(super)`: the only caller is the [`AssembleDrain`] handler in the
/// sibling `stake_engine` module.
pub(super) fn prepare_drain(
    keys: &ArchivalPKeys,
    dest: &DrainDestination,
    funding: Vec<FundingInputContext>,
    tree_ctx: &TreeContext,
    priced: PricedShape,
    network: &shekyl_network::NetworkId,
) -> Result<PreparedDrain, StakeEngineError> {
    let fee = priced.fee().to_raw();
    // ── Step 1: what the coins hold less the fee, split into two nonzero
    // shares, both to the principal. Every valid tx carries exactly two
    // nonzero confidential outputs (consensus `vout >= 2` + the shared
    // prover's zero-output rejection), so a net too small to give each output
    // one atomic unit is refused (T-DS-6 never yields a 1-out). ──
    let available = AtomicUnits::checked_sum(funding.iter().map(|ctx| ctx.record.amount))
        .ok_or(DrainAssemblyError::AmountOverflow)?;
    let [second, first] = available
        .to_raw()
        .checked_sub(fee)
        .and_then(split_across_minimum_outputs)
        .ok_or(DrainAssemblyError::PaymentUnsplittable)?;

    // ── Step 2: persona-keyed spend inputs — the shared bond/claim fee-sweep
    // leg (rule 36: secrets re-derived inside; strict-descending key-image
    // order). This helper is shared with the bond/claim paths, so it returns
    // `BondAssemblyError`; remap into the drain taxonomy so a drain-path failure
    // never mis-reports as "bond assembly" (bare `?` would coerce via
    // `StakeEngineError::Assembly(#[from] BondAssemblyError)`). ──
    let prepared = prepare_funding_inputs(keys, funding)
        .map_err(|e| DrainAssemblyError::build("drain funding input preparation", e))?;
    let key_images: Vec<[u8; 32]> = prepared.iter().map(|p| p.key_image).collect();
    let funding_gindexes: Vec<GlobalOutputIndex> = prepared.iter().map(|p| p.gindex).collect();

    // ── Step 3: both outputs built by the transfer path's builder, so a drain vout is
    // bit-for-bit an ordinary transfer vout. One recipient list is hedged and
    // built under the persona's hedge key (`BuiltSpend::hedged`). ──
    let sentinel = sentinel_plaintext();
    let recipient = dest.recipient();
    let recipients = [first, second].map(|amount| Recipient {
        payee: Payee::solo(recipient, &sentinel),
        amount,
    });
    // The key's secret drops with the binding. Its public half is in the
    // built `tx_extra`.
    let (_, built) = BuiltSpend::hedged(
        keys.custody.hedge_key(),
        network,
        &key_images,
        &recipients,
        fee,
    )
    .map_err(|err| match err {
        HedgedSpendError::Randomness(source) => {
            DrainAssemblyError::build("drain transaction key", source)
        }
        HedgedSpendError::Build(source) => {
            DrainAssemblyError::build("drain output construction", source)
        }
    })?;
    let built_outputs = built.outputs();
    let output_infos: Vec<OutputInfo> = built_outputs.iter().map(|b| b.info.clone()).collect();
    let output_keys: Vec<[u8; 32]> = built_outputs.iter().map(|b| b.output_key).collect();
    let view_tags: Vec<Option<u8>> = built_outputs.iter().map(|b| Some(b.view_tag)).collect();

    // ── Step 4: tx_extra, the builder's. ──
    let tx_extra = built.extra().to_vec();

    // ── Step 5: prefix hash from PUBLIC parts — the plain transfer variant
    // (`tx_prefix_hash_from_parts`, NO `extra_inputs`): a drain carries no bond
    // `Input`, so its prefix is exactly a transfer's. Confidential amounts
    // (wire 0) are derived from the output count, same as the wire encode
    // below, so the two sites cannot disagree on arity. ──
    let prefix_hash = tx_prefix_hash_from_parts(&key_images, &output_keys, &view_tags, &tx_extra);

    // ── Step 6: the key owner's half of the proofs: each spend's SAL proof
    // over the prefix. The membership and range proofs are the prover's. ──
    let mut spend_inputs = Vec::with_capacity(prepared.len());
    let mut pqc_pubkeys = Vec::with_capacity(prepared.len());
    for p in prepared {
        spend_inputs.push(p.spend);
        pqc_pubkeys.push(p.pqc_pubkey);
    }
    let request = prepare_spend_proof(
        network,
        prefix_hash,
        &spend_inputs,
        &output_infos,
        AtomicUnits::from_raw(fee),
        &[],
        &[],
        tree_ctx,
    )
    .map_err(|e| DrainAssemblyError::build("drain proving", e))?;
    Ok(PreparedDrain {
        request,
        rest: DrainRest {
            key_images,
            output_keys,
            view_tags,
            tx_extra,
            fee,
            pqc_pubkeys,
            spend_inputs,
            funding_gindexes,
            priced,
        },
    })
}

/// Complete a drain from its proofs (steps 7 to 10): the wire, the spends'
/// PQC authorizations, the P-1 mint and the weight check. `keys` is the
/// persona's bundle, borrowed again once the proofs came back.
pub(super) fn finish_drain_tx(
    keys: &ArchivalPKeys,
    rest: DrainRest,
    signed: SignedProofs,
    network: &shekyl_network::NetworkId,
) -> Result<AssembledDrain, StakeEngineError> {
    let DrainRest {
        key_images,
        output_keys,
        view_tags,
        tx_extra,
        fee,
        pqc_pubkeys,
        spend_inputs,
        funding_gindexes,
        priced,
    } = rest;
    // ── Step 7: assemble the wire input through the SHARED transfer-wire
    // constructor (`sign_bridge::assemble_transfer_wire`) — the exact same
    // constructor a transfer's `SendLayout::wire` uses. Empty `extra_inputs`, all-zero
    // (confidential) `output_amounts`, one placeholder `pqc_auth` per spend (no
    // bond identity slot). Routing both paths through one constructor is what
    // makes a drain byte-shape-identical to a modal transfer *by construction*
    // (T-DS-6 ∧ T-DS-7), rather than by a hand-copied literal that could drift.
    // `signed` is MOVED in (not cloned): nothing below this point reads it, so
    // its proof buffers migrate straight into the wire — the drain never pays
    // the copy a transfer must (it keeps `signed` for its signatures).
    // ──
    let mut wire = assemble_transfer_wire(
        key_images,
        output_keys,
        view_tags,
        tx_extra,
        fee,
        signed,
        &pqc_pubkeys,
    )
    .map_err(|e| DrainAssemblyError::build("drain wire assembly", e))?;

    // ── Step 8: PQC auth completion (fast; inline). One payload hash per spend
    // slot — no `+1` bond slot (the byte-shape difference between a drain and a
    // bond is exactly this: a drain has no identity auth). ──
    let payload_hashes = phase1_payload_hashes(&wire, network)
        .map_err(|e| DrainAssemblyError::build("phase1 payload hash", e))?;
    if payload_hashes.len() != spend_inputs.len() {
        return Err(DrainAssemblyError::build(
            "phase1 payload hash",
            format!(
                "expected {} payload hashes, got {}",
                spend_inputs.len(),
                payload_hashes.len()
            ),
        )
        .into());
    }
    wire.pqc_auths = sign_pqc_auths(&payload_hashes, &spend_inputs)
        .map_err(|e| DrainAssemblyError::build("pqc auth signing", e))?;
    drop(spend_inputs); // secrets end here; nothing below needs them

    // ── Step 9: encode + mint at the P-1 site. The drain is a P-spend, so its
    // bytes are persona-bound exactly like a bond/claim. ──
    let hybrid_pk_bytes = keys
        .custody
        .hybrid_sign_pk
        .to_canonical_bytes()
        .map_err(|e| DrainAssemblyError::build("identity encoding", e))?;
    let persona = p_canonical_id_from_hybrid_pubkey(&keys.net().name_id(), &hybrid_pk_bytes);
    // `finalize_bond_tx` is the shared P-1 mint site (bond/claim/drain), so it
    // too returns `BondAssemblyError`; remap into the drain taxonomy for the
    // same reason as Step 2.
    let bound_tx = finalize_bond_tx(persona, &wire)
        .map_err(|e| DrainAssemblyError::build("drain finalize", e))?;

    // ── Step 10: the built drain weighs what its fee was priced on. ──
    priced
        .confirm(bound_tx.bytes())
        .map_err(DrainAssemblyError::from)?;

    Ok(AssembledDrain {
        bound_tx,
        funding_gindexes,
    })
}
