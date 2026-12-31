// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Bond-post assembly: funding spends, one bond-post extra input, two
//! confidential vouts to `P`'s base, and the bond slot signed by the
//! caller's key.
//!
//! [`AssembleBond`](crate::engine::stake_engine::bond::AssembleBond) and [`AssembleRelease`](crate::engine::stake_engine::release::AssembleRelease) are debit/credit twins of one
//! wire shape. The phase-1 / spend-slot / encode sequence is
//! [`shekyl_tx_builder::open_spend`]. What stays here is the bond-post
//! policy: the funding floor, which term is a debit and which a credit,
//! and which key signs the bond slot.
//!
//! A post is made in two halves around its proofs, which the prover makes
//! (`OWNERSHIP_ROUND.md` `OW-R5`, package 3): [`prepare_bond_post`] is the
//! keyed half (outputs, spends, SAL proofs), and [`finish_bond_post_tx`]
//! completes it once the proofs are back ([`super::proving`]).
//!
//! **GF-1 is named at the call site.** The caller builds
//! [`BondPostAssembleArgs::bond_auth_pk`] and picks the [`BondSlotKey`] from
//! the named key. A debit signs with `bond_spend_sk`, a credit with
//! `hybrid_sign_sk`, and the two are distinct variants, never a key passed in
//! a bag.

use shekyl_archival_retention::bond_post::bond_post_funding_floor_met;
use shekyl_archival_retention::bond_wire::ArchivalBondPostVin;
use shekyl_crypto_pq::archival_p::ArchivalPKeys;
use shekyl_crypto_pq::signature::{HybridEd25519MlDsa, SignatureScheme as _};
use shekyl_tx_builder::{
    open_spend, prepare_spend_proof, tx_prefix_hash_from_parts_with_extra, AuthSlots, InputTerm,
    OutputTerm, SignedProofs, SpendInput, SpendLayout, SpendProofRequest, TreeContext,
};
use shekyl_tx_weight::MIN_NON_COINBASE_OUTPUTS;
use shekyl_types::{GlobalOutputIndex, PCanonicalId, SigningPayloadHash};
use shekyl_units::AtomicUnits;
use shekyl_wire::Input;

use kameo::actor::ActorRef;
use kameo::reply::ReplySender;

use super::actor::StakeEngine;
use super::bond::AssembledBondPost;
use super::helpers::{
    construct_hedged_vouts, construct_vouts_to, prepare_funding_inputs, ConstructedVouts,
    UniformSpend, VoutPayee,
};
use super::proving::{answer, prove_spend, Proving, SpendFinish};
use super::release::AssembledReleasePost;
use super::types::StakeEngineError;
use crate::engine::bond_assembly::{
    finalize_bond_tx, wire_bond_post_input, BondAssemblyError, FundingInputContext, PBoundBytes,
};

/// Inputs the shared tail does not decide: amounts, terms, vin, and the
/// already-encoded bond-slot public key.
///
/// `extra_input_terms` is the debit side; `extra_output_terms` is the credit
/// side. Swapping them balances a *different* transaction than the one being
/// built — that is why the sides are two fields, not one signed term.
pub(crate) struct BondPostAssembleArgs<'a> {
    /// Resident persona bundle. Secrets stay in this frame (rule 36).
    pub keys: &'a ArchivalPKeys,
    /// Canonical id the bytes will be bound to (pin P-1).
    pub persona: PCanonicalId,
    /// Selected funding inputs; consumed (membership vecs move into spends).
    pub funding: Vec<FundingInputContext>,
    /// Curve-tree context the paths were assembled against.
    pub tree_ctx: TreeContext,
    /// Canonical weight-priced fee.
    pub fee: u64,
    /// The confidential output amounts, at the consensus minimum count.
    pub amounts: [u64; MIN_NON_COINBASE_OUTPUTS],
    /// Cleartext terms on the input side of the CT balance (Release debit).
    pub extra_input_terms: Vec<InputTerm>,
    /// Cleartext terms on the output side of the CT balance (JoinMarket credit).
    pub extra_output_terms: Vec<OutputTerm>,
    /// The constructed vin — the single source of the prefix bond-post input.
    pub vin: &'a ArchivalBondPostVin,
    /// Public key that occupies the bond `pqc_auths` slot. Built at the call
    /// site from the named key (identity for credit, `bond_spend_pk` for debit).
    pub bond_auth_pk: Vec<u8>,
    /// Failure-site label for vout construction.
    pub output_site: &'static str,
    /// The id of the network the bond post is for; every input's signature
    /// hash binds it (`NETWORK_IDENTITY.md` NI-Q4).
    pub network: shekyl_network::NetworkId,
    /// The key that signs the bond slot (GF-1).
    pub slot_key: BondSlotKey,
    /// The post priced on its shape: the built post must weigh what its fee
    /// paid for, or it is refused, not rebuilt.
    pub priced: crate::engine::p_lane_fee::PricedShape,
}

/// The key that signs a bond post's bond slot (GF-1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BondSlotKey {
    /// A credit (JoinMarket): the persona's identity key, `hybrid_sign_sk`.
    Identity,
    /// A debit (Release): the bond's cold key, `bond_spend_sk`, which
    /// consensus requires (`archival_cold_authority_pin`) and which a
    /// serving host does not hold.
    ///
    /// A release's outputs are the ones its join registered
    /// (`REGISTERED_EXIT_OUTPUTS.md` REO-D4): built under the custody keys'
    /// release key, both to their exit destination. So the key the caller
    /// cannot leave out is this one, and [`prepare_bond_post`] reads the
    /// rest from the custody half.
    BondSpend,
}

impl BondSlotKey {
    /// Sign the bond slot's phase-1 payload with this key of `keys`.
    fn sign(
        self,
        keys: &ArchivalPKeys,
        payload_hash: &SigningPayloadHash,
    ) -> Result<Vec<u8>, BondAssemblyError> {
        let (secret, site) = match self {
            Self::Identity => (&keys.custody.hybrid_sign_sk, "bond pqc auth"),
            Self::BondSpend => (&keys.custody.bond_spend_sk, "debit pqc auth"),
        };
        let sig = HybridEd25519MlDsa
            .sign(
                secret,
                shekyl_crypto_pq::signature::SCHEME_DOMAIN_PQC_AUTH_TX,
                payload_hash.as_bytes(),
            )
            .map_err(|e| BondAssemblyError::build(site, e))?;
        sig.to_canonical_bytes()
            .map_err(|e| BondAssemblyError::build(site, e))
    }
}

/// What a bond post keeps in the actor while it is proved.
pub(crate) struct BondPostRest {
    persona: PCanonicalId,
    key_images: Vec<[u8; 32]>,
    extra_inputs: Vec<Input>,
    output_keys: Vec<[u8; 32]>,
    view_tags: Vec<Option<u8>>,
    tx_extra: Vec<u8>,
    fee: u64,
    pqc_pubkeys: Vec<Vec<u8>>,
    bond_auth_pk: Vec<u8>,
    slot_key: BondSlotKey,
    /// The spends' secrets, for their PQC authorizations.
    spend_inputs: Vec<SpendInput>,
    funding_gindexes: Vec<GlobalOutputIndex>,
    priced: crate::engine::p_lane_fee::PricedShape,
    network: shekyl_network::NetworkId,
}

/// Persona-bound wire bytes plus the spent funding gindexes.
pub(crate) struct AssembledBondPostTx {
    pub bound_tx: PBoundBytes,
    pub funding_gindexes: Vec<GlobalOutputIndex>,
}

/// Refuse an empty funding set under the consensus name.
///
/// Handlers call this **before** amount arithmetic so empty funding is
/// `FundingInputsRequired` on both credit and debit, matching the chain.
/// [`prepare_bond_post`] calls it again so a future caller cannot skip it.
pub(crate) fn require_funding_inputs(count: usize) -> Result<(), BondAssemblyError> {
    if bond_post_funding_floor_met(count) {
        Ok(())
    } else {
        Err(BondAssemblyError::FundingInputsRequired)
    }
}

/// The stake engine's half of a bond post: its outputs, its spends and their
/// SAL proofs, and the request the prover proves.
pub(crate) fn prepare_bond_post(
    args: BondPostAssembleArgs<'_>,
) -> Result<(SpendProofRequest, BondPostRest), BondAssemblyError> {
    require_funding_inputs(args.funding.len())?;
    // The funding spends first: a credit's key is hedged on its key images.
    let prepared = prepare_funding_inputs(args.keys, args.funding)?;
    let key_images: Vec<[u8; 32]> = prepared.iter().map(|p| p.key_image).collect();
    let funding_gindexes: Vec<GlobalOutputIndex> = prepared.iter().map(|p| p.gindex).collect();

    // A credit's vouts are confidential change to `P`. One recipient list
    // is hedged and built under the persona's hedge key. A release's are
    // its two registered outputs: the custody keys' release key, to their
    // exit destination (`BondSlotKey::BondSpend`).
    let ConstructedVouts {
        output_infos,
        output_keys,
        view_tags,
        tx_extra,
        // Every bond-post vout pays one recipient: their places name
        // nothing.
        positions: _,
    } = match args.slot_key {
        BondSlotKey::Identity => {
            let payee = VoutPayee::base(args.keys);
            construct_hedged_vouts(
                &UniformSpend {
                    hedge: args.keys.custody.hedge_key(),
                    network: &args.network,
                    key_images: &key_images,
                    payee: payee.recipient(),
                    amounts: &args.amounts,
                    fee: args.fee,
                },
                "bond-post transaction key",
                args.output_site,
                |_, _| {},
            )?
        }
        BondSlotKey::BondSpend => {
            let tx_key = args.keys.custody.release_tx_key();
            let payee = VoutPayee::exit(args.keys.custody.exit_destination());
            construct_vouts_to(&payee, &tx_key, &args.amounts, args.output_site, |_, _| {})?
        }
    };

    let prefix_bond_input: Input = wire_bond_post_input(args.vin)?;
    let extra_inputs = vec![prefix_bond_input];

    let prefix_hash = tx_prefix_hash_from_parts_with_extra(
        &key_images,
        &extra_inputs,
        &output_keys,
        &vec![0; output_keys.len()],
        &view_tags,
        &tx_extra,
    )
    .map_err(|e| BondAssemblyError::build("prefix hash", e))?;

    let mut spend_inputs = Vec::with_capacity(prepared.len());
    let mut pqc_pubkeys = Vec::with_capacity(prepared.len());
    for p in prepared {
        spend_inputs.push(p.spend);
        pqc_pubkeys.push(p.pqc_pubkey);
    }
    let request = prepare_spend_proof(
        &args.network,
        prefix_hash,
        &spend_inputs,
        &output_infos,
        AtomicUnits::from_raw(args.fee),
        &args.extra_input_terms,
        &args.extra_output_terms,
        &args.tree_ctx,
    )
    .map_err(|e| BondAssemblyError::build("proving", e))?;
    Ok((
        request,
        BondPostRest {
            persona: args.persona,
            key_images,
            extra_inputs,
            output_keys,
            view_tags,
            tx_extra,
            fee: args.fee,
            pqc_pubkeys,
            bond_auth_pk: args.bond_auth_pk,
            slot_key: args.slot_key,
            spend_inputs,
            funding_gindexes,
            priced: args.priced,
            network: args.network,
        },
    ))
}

/// Complete a bond post from its proofs: open the spend, sign the bond slot
/// with the [`BondSlotKey`] of `keys`, seal, mint at the P-1 site, and check
/// the weight its fee was priced on. `keys` is the persona's bundle,
/// borrowed again once the proofs came back.
pub(crate) fn finish_bond_post_tx(
    keys: &ArchivalPKeys,
    rest: BondPostRest,
    signed: SignedProofs,
) -> Result<AssembledBondPostTx, BondAssemblyError> {
    let BondPostRest {
        persona,
        key_images,
        extra_inputs,
        output_keys,
        view_tags,
        tx_extra,
        fee,
        pqc_pubkeys,
        bond_auth_pk,
        slot_key,
        spend_inputs,
        funding_gindexes,
        priced,
        network,
    } = rest;
    let output_amounts = vec![0; output_keys.len()];
    let open = open_spend(
        signed,
        &spend_inputs,
        SpendLayout {
            key_images,
            extra_inputs,
            output_keys,
            output_amounts,
            view_tags,
            tx_extra,
            fee,
            slots: AuthSlots {
                spend: pqc_pubkeys,
                extra: vec![bond_auth_pk],
            },
        },
        &network,
    )
    .map_err(|e| BondAssemblyError::build("open spend", e))?;
    let bond_sig = {
        let bond_payload = open
            .sole_extra_payload()
            .map_err(|e| BondAssemblyError::build("bond slot payload", e))?;
        slot_key.sign(keys, bond_payload)?
    };
    let wire = open
        .seal(vec![bond_sig])
        .map_err(|e| BondAssemblyError::build("seal spend", e))?;
    drop(spend_inputs);

    let bound_tx = finalize_bond_tx(persona, &wire)?;
    // The post was priced on its shape before any key was at hand. The built
    // post weighs what that fee paid for, or it is refused: it is not rebuilt.
    priced
        .confirm(bound_tx.bytes())
        .map_err(BondAssemblyError::from)?;
    Ok(AssembledBondPostTx {
        bound_tx,
        funding_gindexes,
    })
}

/// What a bond post or a release keeps in the actor while it is proved.
pub(crate) struct BondPostFinish {
    rest: BondPostRest,
    reply: BondPostReply,
}

/// The ask a bond post answers: a JoinMarket post's or a release's.
pub(crate) enum BondPostReply {
    Bond(Option<ReplySender<Result<AssembledBondPost, StakeEngineError>>>),
    Release(Option<ReplySender<Result<AssembledReleasePost, StakeEngineError>>>),
}

impl StakeEngine {
    /// Prove the bond post `request` and `rest` make for the persona at
    /// `slot` on the prover, and answer `reply` when it is done.
    pub(super) fn prove_bond_post(
        &mut self,
        slot: super::types::PSlot,
        request: SpendProofRequest,
        rest: BondPostRest,
        reply: BondPostReply,
        actor: &ActorRef<Self>,
    ) {
        let (prover, asking) = self.prover.for_round();
        let proving: Proving<_> = Box::pin(async move {
            prove_spend(&prover, request, |e| {
                BondAssemblyError::build("proving", e).into()
            })
            .await
        });
        let finish = BondPostFinish { rest, reply };
        self.prove_then(
            slot,
            (proving, asking),
            SpendFinish::BondPost(finish),
            actor,
        );
    }

    /// The post's proofs are back: complete it under the persona's bundle
    /// and answer the ask. A change to the slot ended the round before this
    /// (`super::proving`), so the slot is still the one the post began with.
    pub(super) fn finish_bond_post(
        &mut self,
        slot: super::types::PSlot,
        finish: BondPostFinish,
        proofs: Result<SignedProofs, StakeEngineError>,
    ) {
        let BondPostFinish { rest, reply } = finish;
        let finished = proofs.and_then(|signed| {
            let keys = self.held_keys(slot)?;
            Ok(finish_bond_post_tx(keys, rest, signed)?)
        });
        reply.answer(finished);
    }
}

impl BondPostFinish {
    /// Answer the ask with why the round ended.
    pub(super) fn refuse(self, ended: StakeEngineError) {
        self.reply.answer(Err(ended));
    }
}

impl BondPostReply {
    /// Answer the ask with the post, or why it was refused.
    pub(super) fn answer(self, finished: Result<AssembledBondPostTx, StakeEngineError>) {
        match self {
            Self::Bond(reply) => answer(
                reply,
                finished.map(|tx| AssembledBondPost {
                    bound_tx: tx.bound_tx,
                    funding_gindexes: tx.funding_gindexes,
                }),
            ),
            Self::Release(reply) => answer(
                reply,
                finished.map(|tx| AssembledReleasePost {
                    bound_tx: tx.bound_tx,
                    funding_gindexes: tx.funding_gindexes,
                }),
            ),
        }
    }
}
