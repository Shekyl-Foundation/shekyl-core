// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! AssembleEmissionClaim message handler.

use kameo::message::{Context, Message};
use kameo::reply::{DelegatedReply, ReplySender};

use shekyl_archival_retention::id::p_canonical_id_from_hybrid_pubkey;
use shekyl_archival_retention::{
    emission_vin_verify_auth, emission_vin_verify_backing, ArchivalRewardEmissionVin,
    MembershipOnlyBacking, RewardCommit,
};
use shekyl_crypto_pq::archival_p::ArchivalPKeys;
use shekyl_crypto_pq::multisig::SINGLE_SIG_CANONICAL_LEN;
use shekyl_crypto_pq::signature::{HybridEd25519MlDsa, SignatureScheme as _};
#[cfg(test)]
use shekyl_crypto_pq::TxKey;
use shekyl_tx_builder::outputs::BuiltOutput;
use shekyl_tx_builder::{
    open_spend, prepare_backing_membership, prepare_spend_proof,
    tx_prefix_hash_from_parts_with_extra, tx_signable_for, AuthSlots, InputTerm,
    MembershipOnlyProof, SignedProofs, SpendInput, SpendLayout, TreeContext,
};
use shekyl_types::{GlobalOutputIndex, SigningPayloadHash, TxSignableHash};
use shekyl_units::AtomicUnits;
use shekyl_wire::Input;
use zeroize::Zeroizing;

use crate::engine::backing_set::ClaimOperands;
use crate::engine::bond_assembly::{
    finalize_bond_tx, BondAssemblyError, FundingInputContext, PBoundBytes,
};
use crate::engine::emission_budget::EMISSION_CLAIMS_SIZE_BUDGET;
use crate::engine::emission_claim::{
    derive_claimable_epochs, emission_input_len, hold_below_own_fee, self_check_claims,
    size_claims, AssembledClaims, EmissionClaimError,
};
use crate::engine::emission_source::EmissionClaimSource;
use crate::engine::p_lane_fee::{BuiltWeightFault, PLaneLeg, PLaneShape, PricedShape};
use shekyl_archival_retention::persona_shape::PERSONA_SPENDS;
use shekyl_curve_generators::ProofLayers;
use shekyl_tx_weight::InputCount;

use super::actor::StakeEngine;
#[cfg(test)]
use super::helpers::construct_vouts_to_base;
use super::helpers::{
    construct_hedged_vouts, derive_spend_parts, prepare_funding_inputs, ConstructedVouts,
    PreparedInput, UniformSpend, VoutPayee,
};
use super::proving::{answer, prove_spend, AskingRound, Proving};
use super::types::*;

// ---------------------------------------------------------------------------
// PR-3 commit 4 — AssembleEmissionClaim: the emission-claim assembly message
// ---------------------------------------------------------------------------

/// Assemble the **full, broadcast-ready** emission-claim transaction inside
/// the actor (`REWARD_EMISSION_VIN_PLAN.md` §8.0.2/§8.0.3, PR-3 commit 4) —
/// the emission sibling of [`AssembleBond`](crate::engine::stake_engine::bond::AssembleBond).
///
/// No saved bond record is asked for and no entry-seam plan: the claim consumes no funding-entry seam (the bond is
/// already on-chain), and claim-broadcast timing belongs to the cadence
/// driver's epoch-claim leg (through the `claim_dispatch` seam,
/// `ENGINE_CADENCE_DRIVER.md` §4), deliberately outside this builder (same
/// return-bytes-only posture as the bond path).
///
/// The claim's shape is SL-D13's (`MARKET_STAKE_ENTRY.md`, `CEN-H22`): it
/// spends the persona's two coins, the backing among them, and issues two
/// outputs — the public reward, the mint less the fee, and the change, the
/// two coins' value whole. The fee is paid from the mint.
///
/// Assembly order is forced by the F-C1c hash structure: spends + vouts +
/// extra → **signable hash** over the vin-less prefix → membership proof +
/// dual auths complete the vin → **full prefix hash** → spend-side proof →
/// tx PQC auths. The emission vin cannot be covered by the hash its own
/// proof and auths sign over.
///
/// The message carries no transaction key: the actor makes the claim's
/// key from the persona's hedge key and the claim's own spend
/// ([`shekyl_crypto_pq::TxKey::hedged`]), once its key images are known.
pub(crate) struct AssembleEmissionClaim {
    /// The persona claiming. The handler refuses a slot it does not hold.
    pub p_slot: PSlot,
    /// The sealed operand set — claim source, the persona's two coins and
    /// their membership paths — mintable only through
    /// [`DesignatedPair::seal`](crate::engine::backing_set::DesignatedPair::seal)
    /// → [`ClaimInputs::with_paths`](crate::engine::backing_set::ClaimInputs::with_paths),
    /// so possession is proof of same-tip (item 6) and of the pair's
    /// eligibility. The handler re-checks nothing (`backing_set.rs` module
    /// docs).
    pub operands: ClaimOperands,
    /// The curve-tree reference context all paths were assembled against.
    pub tree_ctx: TreeContext,
    /// The validated fee snapshot the claim is priced at
    /// (`ENGINE_CADENCE_DRIVER.md` §4). The handler prices the claim's own
    /// fee from its shape before anything is proved — the `P`-lane fee on the
    /// weight the kept claims, the two spends and the reference depth
    /// predict — and gates the reward on it. After building, it checks the
    /// claim weighs what was predicted
    /// ([`EmissionClaimError::WeightMispredicted`]). Each claim is proved
    /// once.
    pub estimates: crate::engine::fee_policy::ValidatedFeeEstimates,
}

/// Reply of [`AssembleEmissionClaim`]: the persona-bound wire bytes (minted
/// at the single P-1 site, [`finalize_bond_tx`]), plus the public facts the
/// caller's reservation and dedup records need. Secrets never cross the
/// boundary.
// Staging (not tolerated dead code, `15-deletion-and-debt.mdc`): the receipt
// (`claim_dispatch::EmissionClaimReceipt`) embeds this reply whole, so the
// lib-target field readers arrive with the RPC stake entry (rule-21, the same
// retirement condition as the seam's allow); the orchestrator e2e KAT reads
// every field today.
#[derive(Debug)]
#[allow(dead_code)] // 2c: the field readers land with the RPC stake entry (rule-21) / the wallet-side emission-claim builder (EMISSION_CLAIM_BUILDER.md).
pub(crate) struct AssembledEmissionClaim {
    /// The fully-signed, wire-encoded emission-claim transaction.
    pub bound_tx: PBoundBytes,
    /// The spent coins' gindexes — the reservation set: both of the
    /// persona's coins, the backing included (SL-D13: the backing is proved
    /// by membership **and** spent).
    pub spent_gindexes: Vec<GlobalOutputIndex>,
    /// The epochs this tx claims (the vin's `settlement_epochs`) — the
    /// caller's pending-dedup set.
    pub claimed_epochs: Vec<u64>,
    /// Epochs dropped by the size bound, deferred to the next claim tx.
    pub size_deferred: Vec<u64>,
    /// The loud mint this tx pays out (`Σ reward_amount_plain`).
    pub total_reward: u64,
}

impl Message<AssembleEmissionClaim> for StakeEngine {
    type Reply = DelegatedReply<Result<AssembledEmissionClaim, StakeEngineError>>;

    async fn handle(
        &mut self,
        msg: AssembleEmissionClaim,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        // The keyed half here (steps 1 to 10, and the two proofs'
        // requests); the backing's and the spend's proofs on the prover,
        // while the mailbox answers ([`super::proving`]); the rest when they
        // come back ([`complete_claim`]). The outputs are hedged on the
        // claim's own spend.
        let half = self.claim_half(msg);
        self.start_claim(half, ctx)
    }
}

/// [`AssembleEmissionClaim`] built under a key the test already holds.
///
/// The byte-identity test
/// (`the_drivers_assembly_and_the_handler_emit_identical_bytes`) names one
/// key for this handler and the chain-ingest driver. A hedged key draws
/// fresh bytes, and output order is derived from the key, so the two
/// assemblies are comparable only under one key. The production handler
/// hedges.
#[cfg(test)]
pub(crate) struct AssembleEmissionClaimKeyed {
    pub claim: AssembleEmissionClaim,
    /// The key both assemblies build under.
    pub tx_key: TxKey,
}

#[cfg(test)]
impl Message<AssembleEmissionClaimKeyed> for StakeEngine {
    type Reply = DelegatedReply<Result<AssembledEmissionClaim, StakeEngineError>>;

    async fn handle(
        &mut self,
        msg: AssembleEmissionClaimKeyed,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let AssembleEmissionClaimKeyed { claim, tx_key } = msg;
        let half = self.claim_half_with_key(claim, &tx_key);
        self.start_claim(half, ctx)
    }
}

impl StakeEngine {
    /// Send a claim's keyed half to be proved, or answer its refusal.
    fn start_claim(
        &mut self,
        half: Result<(PSlot, AskingRound<Box<ClaimProofs>>, ClaimRest), StakeEngineError>,
        ctx: &mut Context<Self, DelegatedReply<Result<AssembledEmissionClaim, StakeEngineError>>>,
    ) -> DelegatedReply<Result<AssembledEmissionClaim, StakeEngineError>> {
        let (delegated, reply) = ctx.reply_sender();
        match half {
            Ok((p_slot, proving, rest)) => {
                let finish = Box::new(ClaimFinish { rest, reply });
                self.prove_then(p_slot, proving, finish, ctx.actor_ref());
            }
            Err(refused) => answer(reply, Err(refused)),
        }
        delegated
    }
}

/// What a claim's proof round brings back: its emission vin, the backing
/// proved and checked by the consensus verifier, and its spend's proofs.
pub(super) struct ClaimProofs {
    vin: ArchivalRewardEmissionVin,
    signed: SignedProofs,
}

/// What a claim keeps in the actor while it is proved.
pub(super) struct ClaimFinish {
    rest: ClaimRest,
    reply: Option<ReplySender<Result<AssembledEmissionClaim, StakeEngineError>>>,
}

/// The claim's parts that [`complete_claim`] needs.
struct ClaimRest {
    source: EmissionClaimSource,
    own: PricedShape,
    fee: u64,
    public_reward: u64,
    total_reward: u64,
    settlement_epochs: Vec<u64>,
    size_deferred: Vec<u64>,
    reward_commits: Vec<RewardCommit>,
    reward_position: usize,
    output_amounts: Vec<u64>,
    output_keys: Vec<[u8; 32]>,
    output_count: usize,
    view_tags: Vec<Option<u8>>,
    tx_extra: Vec<u8>,
    key_images: Vec<[u8; 32]>,
    spent_gindexes: Vec<GlobalOutputIndex>,
    pqc_pubkeys: Vec<Vec<u8>>,
    /// The spends' secrets, for their PQC authorizations.
    spend_inputs: Vec<SpendInput>,
    /// The backing's combined secret, for Auth-B.
    backing_combined: Zeroizing<[u8; 64]>,
    backing_index: u64,
    backing_pubkey: Vec<u8>,
    hybrid_pk_bytes: Vec<u8>,
    persona: shekyl_types::PCanonicalId,
    tx_signable: TxSignableHash,
    tree_depth: u8,
}

/// A claim priced and opened through its spends, before its outputs exist.
struct OpenedClaim<'a> {
    slot: PSlot,
    keys: &'a ArchivalPKeys,
    source: EmissionClaimSource,
    backing: FundingInputContext,
    claims: AssembledClaims,
    own: PricedShape,
    fee: u64,
    public_reward: u64,
    total_reward: u64,
    /// The public reward, then the change: the list the builder is handed.
    vout_amounts: [u64; 2],
    prepared: Vec<PreparedInput>,
    key_images: Vec<[u8; 32]>,
    spent_gindexes: Vec<GlobalOutputIndex>,
    tree: TreeContext,
}

/// The claim's outputs once the reward commit is bound.
struct SealedOutputs {
    output_infos: Vec<shekyl_tx_builder::OutputInfo>,
    output_keys: Vec<[u8; 32]>,
    view_tags: Vec<Option<u8>>,
    tx_extra: Vec<u8>,
    reward_commits: Vec<RewardCommit>,
    reward_position: usize,
    output_amounts: Vec<u64>,
}

/// Record the public-reward output while the builder places it. Index 0 of
/// the amount list is that output, wherever the key seats it.
fn note_reward<'a>(
    public_reward: u64,
    found: &'a mut Option<RewardCommit>,
) -> impl FnMut(usize, &BuiltOutput) + 'a {
    move |idx, output| {
        if idx == 0 {
            *found = Some(RewardCommit {
                commitment: output.commitment,
                amount_plain: public_reward,
                one_time_key: output.output_key,
            });
        }
    }
}

/// Bind the loud reward into the constructed outputs. The reward commit is
/// the amount-list's first output. Wire amounts are plaintext at that
/// output's position and zero everywhere else.
fn seal_outputs(
    public_reward: u64,
    constructed: ConstructedVouts,
    reward: Option<RewardCommit>,
) -> SealedOutputs {
    let reward =
        reward.expect("the public reward is the first amount, so the builder constructs it");
    let reward_position = constructed.positions[0];
    let output_amounts: Vec<u64> = (0..constructed.positions.len())
        .map(|position| {
            if position == reward_position {
                public_reward
            } else {
                0
            }
        })
        .collect();
    SealedOutputs {
        output_infos: constructed.output_infos,
        output_keys: constructed.output_keys,
        view_tags: constructed.view_tags,
        tx_extra: constructed.tx_extra,
        reward_commits: vec![reward],
        reward_position,
        output_amounts,
    }
}

/// The claim's outputs under a key the caller holds, built from the same
/// recipient list the hedged claim builds.
#[cfg(test)]
fn pinned_claim_outputs(
    opened: &OpenedClaim<'_>,
    tx_key: &TxKey,
) -> Result<SealedOutputs, BondAssemblyError> {
    let mut reward = None;
    let constructed = construct_vouts_to_base(
        opened.keys,
        tx_key,
        &opened.vout_amounts,
        "claim-output construction",
        note_reward(opened.public_reward, &mut reward),
    )?;
    Ok(seal_outputs(opened.public_reward, constructed, reward))
}

impl StakeEngine {
    /// The keyed half of an emission claim. Its outputs are hedged on
    /// its own spend: one recipient list, framed and built together
    /// ([`shekyl_tx_builder::outputs::BuiltSpend::hedged`]).
    fn claim_half(
        &self,
        msg: AssembleEmissionClaim,
    ) -> Result<(PSlot, AskingRound<Box<ClaimProofs>>, ClaimRest), StakeEngineError> {
        let opened = self.open_claim(msg)?;
        let outputs = self.hedged_claim_outputs(&opened)?;
        self.prove_claim(opened, outputs)
    }

    /// [`Self::claim_half`] under `tx_key`, which the test shares with the
    /// chain-ingest driver. The recipient list is the claim's own.
    #[cfg(test)]
    fn claim_half_with_key(
        &self,
        msg: AssembleEmissionClaim,
        tx_key: &TxKey,
    ) -> Result<(PSlot, AskingRound<Box<ClaimProofs>>, ClaimRest), StakeEngineError> {
        let opened = self.open_claim(msg)?;
        let outputs = pinned_claim_outputs(&opened, tx_key)?;
        self.prove_claim(opened, outputs)
    }

    /// Steps 1 to 6: the slot, the priced claims, and the two spends.
    /// The spends come before the outputs because the transaction key is
    /// hedged on their key images.
    fn open_claim(&self, msg: AssembleEmissionClaim) -> Result<OpenedClaim<'_>, StakeEngineError> {
        // ── Step 1: the slot is held, checked as the message arrives (no
        // entry-seam draw — see the message doc). ───────────────────────
        let slot = msg.p_slot;
        let keys = self.held_keys(slot)?;

        // ── Step 2: unseal the operands. Consistency is the TYPE's, not
        // this handler's: `ClaimOperands` is mintable only through
        // `DesignatedPair::seal` → `ClaimInputs::with_paths`
        // (backing_set.rs), so same-tip (item 6) and the pair's
        // eligibility hold by possession.
        let ops = msg.operands.into_parts();

        // ── Step 3: the held bundle borrowed in step 1 never crosses the
        // boundary. CB-2: everything below signs with material derived from
        // this pre-derived bundle; the seed is not re-acquired anywhere.

        // ── Step 4: derive + size the claims leg (single-evaluator: rows
        // and rewards ride the derivation; assembly never re-runs the
        // recompute it was admitted on), then price the claim from its shape
        // and gate it, all before anything is proved.
        let layers = ProofLayers::new(msg.tree_ctx.tree_depth).ok_or_else(|| {
            BondAssemblyError::build("claim pricing", "the reference depth is not a proof depth")
        })?;
        let n_spends = InputCount::clamped(PERSONA_SPENDS);
        let (claims, own) = {
            let derived = derive_claimable_epochs(&ops.source)?;
            if !derived.skipped.is_empty() {
                // Local diagnostics only (CB-5: cause-blind toward the
                // daemon; nothing derived from these verdicts shapes
                // daemon-visible behavior).
                tracing::debug!(
                    skipped = ?derived.skipped,
                    "emission claim derivation: window epochs not selected"
                );
            }
            let claims = size_claims(&derived, EMISSION_CLAIMS_SIZE_BUDGET)?;
            // The claim's own fee: the `P`-lane fee on the weight its shape
            // predicts (the kept claims' emission input, the two spends,
            // the reference depth, the loud amount).
            let own = PLaneShape::new(
                PLaneLeg::Claim {
                    emission_len: emission_input_len(&claims, layers)?,
                    total_reward: claims.total_reward,
                },
                n_spends,
                layers,
            )
            .price(msg.estimates)
            .map_err(EmissionClaimError::Unpriceable)?;
            // The value gate reads the claim's own fee, so it follows the
            // pricing, which follows the size loop.
            hold_below_own_fee(&derived, &claims, own.fee().to_raw())?;
            (claims, own)
        };
        let total_reward = claims.total_reward;

        // ── Step 5: fee arithmetic (SL-D13). The claim pays its fee from
        // the mint: the public reward is the mint less the fee, and the
        // change carries the two coins' value whole. The daemon's step 5
        // holds `mint == public reward + fee`; its balance `Σ pseudoOuts +
        // mint·H = Σ out_masks + fee·H` then holds with the pair's value
        // on both sides. The value gate above refused a reward that does
        // not exceed the fee, so the public reward is non-zero (`CEN-H22`'s
        // one loud output).
        let fee = own.fee().to_raw();
        let public_reward = total_reward
            .checked_sub(fee)
            .filter(|reward| *reward > 0)
            .ok_or_else(|| {
                BondAssemblyError::build(
                    "claim value",
                    "the value gate admitted a reward that does not exceed its fee",
                )
            })?;
        let change = ops
            .backing
            .record
            .amount
            .checked_add(ops.other.record.amount)
            .ok_or(BondAssemblyError::AmountOverflow)?
            .to_raw();

        // ── Step 6: the two spends — the shared spend-side leg with the
        // bond path (descending key-image order). The backing is one of
        // them (SL-D13). They come before the outputs because the claim's
        // transaction key is hedged on their key images.
        let backing_ctx = FundingInputContext {
            record: ops.backing.record.clone(),
            path: ops.backing.path.clone(),
        };
        let prepared = prepare_funding_inputs(keys, vec![backing_ctx, ops.other])?;
        let key_images: Vec<[u8; 32]> = prepared.iter().map(|p| p.key_image).collect();
        let spent_gindexes: Vec<GlobalOutputIndex> = prepared.iter().map(|p| p.gindex).collect();
        Ok(OpenedClaim {
            slot,
            keys,
            source: ops.source,
            backing: ops.backing,
            claims,
            own,
            fee,
            public_reward,
            total_reward,
            vout_amounts: [public_reward, change],
            prepared,
            key_images,
            spent_gindexes,
            tree: msg.tree_ctx,
        })
    }

    /// The claim's outputs under the persona's hedge key. The list is the
    /// public reward, then the change, each to P's base address.
    fn hedged_claim_outputs(
        &self,
        opened: &OpenedClaim<'_>,
    ) -> Result<SealedOutputs, BondAssemblyError> {
        let mut reward = None;
        let payee = VoutPayee::base(opened.keys);
        let constructed = construct_hedged_vouts(
            &UniformSpend {
                hedge: opened.keys.custody.hedge_key(),
                network: self.network.id(),
                key_images: &opened.key_images,
                payee: payee.recipient(),
                amounts: &opened.vout_amounts,
                fee: opened.fee,
            },
            "claim transaction key",
            "claim-output construction",
            note_reward(opened.public_reward, &mut reward),
        )?;
        Ok(seal_outputs(opened.public_reward, constructed, reward))
    }

    /// Steps 9 to 15: the signable hash, the two proof requests, and the
    /// round that proves them.
    fn prove_claim(
        &self,
        opened: OpenedClaim<'_>,
        outputs: SealedOutputs,
    ) -> Result<(PSlot, AskingRound<Box<ClaimProofs>>, ClaimRest), StakeEngineError> {
        let OpenedClaim {
            slot,
            keys,
            source,
            backing,
            claims,
            own,
            fee,
            public_reward,
            total_reward,
            prepared,
            key_images,
            spent_gindexes,
            tree,
            ..
        } = opened;
        let SealedOutputs {
            output_infos,
            output_keys,
            view_tags,
            tx_extra,
            reward_commits,
            reward_position,
            output_amounts,
        } = outputs;

        // ── Step 9: the SIGNABLE hash (F-C1c) — the prefix with the
        // emission vin erased WHOLESALE. The wire encoder places ToKey key
        // images first and extra inputs after, so the emission vin sits at
        // `archival_emission_index == key_images.len()`; the daemon's
        // `classify_archival_tx` finds it there and `blockchain.cpp:3866`
        // erases exactly that entry — leaving these key images, these
        // outputs (loud amount included), and this extra: byte-identical to
        // the vin-less prefix hashed here.
        let signable_prefix = tx_prefix_hash_from_parts_with_extra(
            &key_images,
            &[],
            &output_keys,
            &output_amounts,
            &view_tags,
            &tx_extra,
        )
        .map_err(|e| BondAssemblyError::build("signable hash", e))?;
        // The transaction's one network-bound message (the signing envelope
        // §2.2): this prefix and the base the outputs commit, framed under
        // the engine's network id. The backing proof, both auths and both
        // spends' SAL prove over it.
        let tx_signable = tx_signable_for(
            self.network.id(),
            signable_prefix,
            AtomicUnits::from_raw(fee),
            &tree.reference_block,
            &output_infos,
        );

        // ── Step 10: the backing's membership input. The parts are
        // re-derived from the designation's own record through the SAME
        // [`derive_spend_parts`] its spend above uses (one derivation
        // definition; a divergence would fail every claim at the signer's
        // leaf check).
        let rec = &backing.record;
        let backing_index = rec.index_in_transaction;
        let mut parts = derive_spend_parts(keys, rec, &backing.path.leaf)?;
        let backing_pubkey = std::mem::take(&mut parts.pqc_pubkey);
        // Retained for Auth-B signing after the bundle moves into the
        // proving closure.
        let backing_combined = std::mem::replace(&mut parts.combined64, Zeroizing::new([0u8; 64]));
        // The backing leaf's binding to `backing_pubkey` is the proof itself
        // (`PL-D3`: the circuit opens the leaf commitment to the key's point);
        // the signer re-derives the opening and refuses before proving if the
        // chain's leaf is not this record's derivation (stale/defective tree
        // data, or a record not owned by this persona).
        let backing_spend = parts.into_spend_input(rec, backing.path);

        // ── Step 11: the backing's membership-only request over the signable
        // hash. The prover makes the proof. The backing secrets end here;
        // Auth-B uses only the retained combined-secret copy.
        let backing_request = prepare_backing_membership(&backing_spend, &tree, tx_signable)
            .map_err(|e| BondAssemblyError::build("membership proving", e))?;
        drop(backing_spend);

        // ── Step 12's public parts: the vin, but for its backing, which the
        // round fills in once it is proved, with placeholder auths at
        // canonical length (the auth digest spans every vin byte but the
        // auth legs, the backing proof included, so the proof is in place
        // first and the placeholders don't poison it).
        let hybrid_pk_bytes = keys
            .custody
            .hybrid_sign_pk
            .to_canonical_bytes()
            .map_err(|e| BondAssemblyError::build("identity encoding", e))?;
        let persona = p_canonical_id_from_hybrid_pubkey(&keys.net().name_id(), &hybrid_pk_bytes);
        let vin_parts = (
            hybrid_pk_bytes.clone(),
            claims.holdings.clone(),
            claims.settlement_epochs.clone(),
            claims.work_claim,
            claims.reward_amount_plain,
            backing_pubkey.clone(),
        );
        let vin_with = move |membership: MembershipOnlyProof| {
            let (
                p_pubkey,
                holdings,
                settlement_epochs,
                work_claim,
                reward_amount_plain,
                backing_pubkey,
            ) = vin_parts;
            ArchivalRewardEmissionVin {
                p_pubkey,
                holdings,
                settlement_epochs,
                work_claim,
                backing: MembershipOnlyBacking {
                    proof: membership.proof,
                    pseudo_out: membership.pseudo_out,
                    backing_pubkey,
                    tree_depth: membership.tree_depth,
                },
                reward_amount_plain,
                auth_backing: vec![0u8; SINGLE_SIG_CANONICAL_LEN],
                auth_claim: vec![0u8; SINGLE_SIG_CANONICAL_LEN],
            }
        };

        // ── Step 15's request: Bp+ over both vouts, the loud one included,
        // and FCMP over the two spends, with `total_reward` as the
        // INPUT-side cleartext term (the daemon's balance is
        // `Σ pseudoOuts + total_reward·H = Σ out_masks + fee·H`). J22's
        // prefix: the signer frames the same tx_signable the backing proof
        // and the auths are made over.
        let mut spend_inputs = Vec::with_capacity(prepared.len());
        let mut pqc_pubkeys = Vec::with_capacity(prepared.len());
        for p in prepared {
            spend_inputs.push(p.spend);
            pqc_pubkeys.push(p.pqc_pubkey);
        }
        let spend_request = prepare_spend_proof(
            self.network.id(),
            signable_prefix,
            &spend_inputs,
            &output_infos,
            AtomicUnits::from_raw(fee),
            &[InputTerm::new(AtomicUnits::from_raw(total_reward))],
            &[],
            &tree,
        )
        .map_err(|e| BondAssemblyError::build("proving", e))?;

        // The round: the backing proof, its check by the landed consensus
        // verifier over the assembled vin (the self-check's backing leg,
        // cause-blind on refusal, CB-5), then the spend's proofs.
        let (prover, asking) = self.prover.for_claim_round();
        let tree_root = tree.tree_root;
        let tree_depth = tree.tree_depth;
        let proving: Proving<Box<ClaimProofs>> = Box::pin(async move {
            let membership = match prover.prove_backing(backing_request).await {
                Ok(proved) => {
                    proved.map_err(|e| BondAssemblyError::build("membership proving", e))?
                }
                Err(_stopped) => return Err(StakeEngineError::ProverStopped),
            };
            let vin = vin_with(membership);
            let vin = tokio::task::spawn_blocking(move || {
                emission_vin_verify_backing(&vin, &tree_root, tree_depth, &tx_signable)
                    .map(|_verified| vin)
            })
            .await
            .map_err(|e| BondAssemblyError::build("backing self-check join", e))?
            .map_err(|e| {
                tracing::error!(error = %e, "emission self-check: backing verification failed");
                StakeEngineError::EmissionClaim(EmissionClaimError::SelfCheckFailed)
            })?;
            let signed = prove_spend(&prover, spend_request, |e| {
                BondAssemblyError::build("proving", e).into()
            })
            .await?;
            Ok(Box::new(ClaimProofs { vin, signed }))
        });

        Ok((
            slot,
            (proving, asking),
            ClaimRest {
                source,
                own,
                fee,
                public_reward,
                total_reward,
                settlement_epochs: claims.settlement_epochs,
                size_deferred: claims.size_deferred,
                reward_commits,
                reward_position,
                output_amounts,
                output_keys,
                output_count: output_infos.len(),
                view_tags,
                tx_extra,
                key_images,
                spent_gindexes,
                pqc_pubkeys,
                spend_inputs,
                backing_combined,
                backing_index,
                backing_pubkey,
                hybrid_pk_bytes,
                persona,
                tx_signable,
                tree_depth,
            },
        ))
    }

    /// The claim's proofs are back: complete it under the persona's bundle
    /// and answer the ask. A change to the slot ended the round before this
    /// (`super::proving`), so the slot is still the one the claim began with.
    pub(super) fn finish_claim(
        &mut self,
        slot: PSlot,
        finish: ClaimFinish,
        proofs: Result<Box<ClaimProofs>, StakeEngineError>,
    ) {
        let ClaimFinish { rest, reply } = finish;
        let finished = proofs.and_then(|proofs| {
            let keys = self.held_keys(slot)?;
            complete_claim(keys, &self.network, rest, *proofs)
        });
        answer(reply, finished);
    }
}

impl ClaimFinish {
    /// Answer the ask with why the round ended.
    pub(super) fn refuse_claim(self: Box<Self>, ended: StakeEngineError) {
        answer(self.reply, Err(ended));
    }
}

/// Complete an emission claim from its proofs (steps 13 to 20): the dual
/// auth, the vin in the prefix, the spend opened and its emission slot
/// signed, the remaining self-checks, the P-1 mint and the weight check.
fn complete_claim(
    keys: &ArchivalPKeys,
    network: &shekyl_network::ChainNetwork,
    rest: ClaimRest,
    proofs: ClaimProofs,
) -> Result<AssembledEmissionClaim, StakeEngineError> {
    let ClaimRest {
        source,
        own,
        fee,
        public_reward,
        total_reward,
        settlement_epochs,
        size_deferred,
        reward_commits,
        reward_position,
        output_amounts,
        output_keys,
        output_count,
        view_tags,
        tx_extra,
        key_images,
        spent_gindexes,
        pqc_pubkeys,
        spend_inputs,
        backing_combined,
        backing_index,
        backing_pubkey,
        hybrid_pk_bytes,
        persona,
        tx_signable,
        tree_depth,
    } = rest;
    let ClaimProofs { mut vin, signed } = proofs;
    // ── Step 13: dual auth over the role-separated binding messages
    // (Q1). Auth-B signs with the backing's OUTPUT-DERIVED hybrid key
    // (the proof opens the backing leaf to that key's point, verified at
    // emission_verify.rs — NOT P's identity key); Auth-P
    // signs with P's identity hybrid key (the daemon derives the vin's
    // p_canonical_id from it, blockchain.cpp:3783 id-equality). Both
    // messages start with the engine's network id (NI-F11).
    let auth_msgs = vin
        .auth_msgs(network, &reward_commits, &tx_signable)
        .map_err(|e| BondAssemblyError::build("auth binding message", e))?;
    let auth_b = shekyl_crypto_pq::output::sign_emission_backing_for_output(
        &backing_combined,
        backing_index,
        &auth_msgs.backing,
    )
    .map_err(|e| BondAssemblyError::build("backing auth signing", e))?;
    if auth_b.hybrid_public_key != backing_pubkey {
        // Same derivation, same inputs — divergence is a build defect.
        debug_assert!(
            false,
            "Auth-B pubkey diverged from the vin's backing_pubkey"
        );
        return Err(BondAssemblyError::build(
            "backing auth signing",
            "Auth-B signer pubkey diverged from the vin's backing_pubkey",
        )
        .into());
    }
    vin.auth_backing = auth_b.signature;
    let claim_sig = shekyl_crypto_pq::signature::sign_emission_claim(
        &keys.custody.hybrid_sign_sk,
        &auth_msgs.claim,
    )
    .map_err(|e| BondAssemblyError::build("claim auth signing", e))?;
    vin.auth_claim = claim_sig
        .to_canonical_bytes()
        .map_err(|e| BondAssemblyError::build("claim auth encoding", e))?;

    // ── Step 14: the completed vin joins the prefix as an extra input.
    let canonical_bytes = vin
        .serialize()
        .map_err(|e| BondAssemblyError::build("emission vin encoding", e))?;
    let vin_len =
        1 + shekyl_wire::varint::varint_len(canonical_bytes.len() as u64) + canonical_bytes.len();
    let beside = shekyl_tx_weight::BesideSpend::new(
        vin_len,
        shekyl_wire::transaction::weight::pqc_auth_weight(),
    )
    .ok_or_else(|| BondAssemblyError::build("emission vin", "the vin encoded no bytes"))?;
    let spend_layers = shekyl_tx_weight::SpendLayers::new(tree_depth).ok_or_else(|| {
        BondAssemblyError::build(
            "reference tree depth",
            "the reference tree has nothing to spend",
        )
    })?;
    let outputs = shekyl_tx_weight::NonCoinbaseOutputs::new(output_count).ok_or_else(|| {
        BondAssemblyError::build("claim outputs", "not a non-coinbase output count")
    })?;
    let funding_limit = shekyl_tx_weight::max_spends_beside(outputs, spend_layers, beside);
    if spend_inputs.len() > funding_limit {
        return Err(BondAssemblyError::TooManyFundingInputs {
            count: spend_inputs.len(),
            max: funding_limit,
        }
        .into());
    }
    let emission_input = Input::ArchivalRewardEmission { canonical_bytes };
    let extra_inputs = vec![emission_input];

    // The auth digest bound the pre-computed reward commit; the daemon
    // verifies against the tx's outPk (the signer's commitment). Both
    // are z·G + amount·H over the same mask — divergence is a build
    // defect, failed loudly before any bytes leave the builder.
    if signed.commitments.get(reward_position) != Some(&reward_commits[0].commitment) {
        debug_assert!(
            false,
            "signer reward commitment diverged from the auth-bound commit"
        );
        return Err(BondAssemblyError::build(
            "reward-commit cross-check",
            "signer commitment diverged from the auth-bound reward commit",
        )
        .into());
    }

    // ── Step 16–17: open the spend. Spend slots sign with output-derived
    // keys inside `open_spend`; the emission slot (P's identity key —
    // the daemon derives the vin's p_canonical_id from this slot's
    // pubkey) stays open until it is signed below.
    let open = open_spend(
        signed,
        &spend_inputs,
        SpendLayout {
            key_images,
            extra_inputs,
            output_amounts,
            output_keys,
            view_tags,
            tx_extra,
            fee,
            slots: AuthSlots {
                spend: pqc_pubkeys,
                extra: vec![hybrid_pk_bytes],
            },
        },
        network.id(),
    )
    .map_err(|e| BondAssemblyError::build("open spend", e))?;
    drop(spend_inputs); // secrets end here; nothing below needs them

    // ── Step 18: remaining self-check legs (fast; inline). Claims leg:
    // the landed verifier's economics recompute against the paired
    // source. Auth leg: both role signatures over the recomputed
    // binding messages (cause-blind on refusal, CB-5).
    self_check_claims(&source, &vin, public_reward, fee)?;
    if let Err(e) = emission_vin_verify_auth(&vin, &reward_commits, &tx_signable, network) {
        tracing::error!(error = %e, "emission self-check: auth verification failed");
        return Err(EmissionClaimError::SelfCheckFailed.into());
    }

    // The emission slot signs with P's `hybrid_sign_sk` (CB-2: derived
    // bundle, no seed re-borrow) over the payload hash phase 1 bound
    // to the identity key.
    let emission_sig = {
        let emission_payload: &SigningPayloadHash = open
            .sole_extra_payload()
            .map_err(|e| BondAssemblyError::build("emission slot payload", e))?;
        HybridEd25519MlDsa
            .sign(
                &keys.custody.hybrid_sign_sk,
                shekyl_crypto_pq::signature::SCHEME_DOMAIN_PQC_AUTH_TX,
                emission_payload.as_bytes(),
            )
            .map_err(|e| BondAssemblyError::build("emission pqc auth signing", e))?
    };
    let emission_sig_bytes = emission_sig
        .to_canonical_bytes()
        .map_err(|e| BondAssemblyError::build("emission pqc auth encoding", e))?;
    let wire = open
        .seal(vec![emission_sig_bytes])
        .map_err(|e| BondAssemblyError::build("seal spend", e))?;

    // ── Step 19: encode + mint at the P-1 site. ──────────────────────
    let bound_tx = finalize_bond_tx(persona, &wire)?;

    // ── Step 20: the built claim weighs what its fee was priced on.
    own.confirm(bound_tx.bytes()).map_err(|fault| match fault {
        BuiltWeightFault::Unreadable => StakeEngineError::from(BondAssemblyError::build(
            "built claim parse",
            "the claim's own bytes do not parse",
        )),
        BuiltWeightFault::Mispredicted { predicted, built } => {
            EmissionClaimError::WeightMispredicted { predicted, built }.into()
        }
    })?;

    Ok(AssembledEmissionClaim {
        bound_tx,
        spent_gindexes,
        claimed_epochs: settlement_epochs,
        size_deferred,
        total_reward,
    })
}
