// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! AssembleEmissionClaim message handler.

use kameo::message::{Context, Message};

use shekyl_archival_retention::id::p_canonical_id_from_hybrid_pubkey;
use shekyl_archival_retention::{
    emission_vin_verify_auth, emission_vin_verify_backing, ArchivalRewardEmissionVin,
    MembershipOnlyBacking, RewardCommit,
};
use shekyl_crypto_pq::multisig::SINGLE_SIG_CANONICAL_LEN;
use shekyl_crypto_pq::signature::{HybridEd25519MlDsa, SignatureScheme as _};
use shekyl_crypto_pq::TxKey;
use shekyl_tx_builder::{
    open_spend, prove_backing_membership, sign_transaction_with_terms,
    tx_prefix_hash_from_parts_with_extra, tx_signable_for, AuthSlots, InputTerm, SpendLayout,
    TreeContext,
};
use shekyl_tx_weight::MIN_NON_COINBASE_OUTPUTS;
use shekyl_types::{GlobalOutputIndex, SigningPayloadHash};
use shekyl_units::AtomicUnits;
use shekyl_wire::Input;
use zeroize::Zeroizing;

use crate::engine::backing_set::ClaimOperands;
use crate::engine::bond_assembly::{finalize_bond_tx, BondAssemblyError, PBoundBytes};
use crate::engine::emission_budget::EMISSION_CLAIMS_SIZE_BUDGET;
use crate::engine::emission_claim::{
    derive_claimable_epochs, emission_input_len, hold_below_own_fee, self_check_claims,
    size_claims, EmissionClaimError,
};
use crate::engine::p_lane_fee::{claim_weight, p_lane_claim_fee};
use shekyl_curve_generators::ProofLayers;
use shekyl_tx_weight::InputCount;

use super::actor::StakeEngine;
use super::helpers::{
    construct_vouts_to_base, derive_spend_parts, prepare_funding_inputs,
    split_across_minimum_outputs, ConstructedVouts,
};
use super::types::*;

// ---------------------------------------------------------------------------
// PR-3 commit 4 — AssembleEmissionClaim: the emission-claim assembly message
// ---------------------------------------------------------------------------

/// Assemble the **full, broadcast-ready** emission-claim transaction inside
/// the actor (`REWARD_EMISSION_VIN_PLAN.md` §8.0.2/§8.0.3, PR-3 commit 4) —
/// the emission sibling of [`AssembleBond`](crate::engine::stake_engine::bond::AssembleBond).
///
/// No [`PersistedBondTicket`](crate::engine::stake_persist::PersistedBondTicket) and
/// no entry-seam plan: the claim consumes no funding-entry seam (the bond is
/// already on-chain), and claim-broadcast timing belongs to the cadence
/// driver's epoch-claim leg (through the `claim_dispatch` seam,
/// `ENGINE_CADENCE_DRIVER.md` §4), deliberately outside this builder (same
/// return-bytes-only posture as the bond path).
///
/// Assembly order is forced by the F-C1c hash structure (verified at
/// `blockchain.cpp:3857-3868`): fee inputs + vouts + extra → **signable
/// hash** over the vin-less prefix → membership proof + dual auths complete
/// the vin → **full prefix hash** → fee-side proof → tx PQC auths. The
/// emission vin cannot be covered by the hash its own proof and auths sign
/// over.
pub(crate) struct AssembleEmissionClaim {
    /// Operation-scoped capability proving the slot is currently held.
    pub handle: PersonaHandle,
    /// The sealed operand set — claim source, designated backing, swept fee
    /// inputs, membership paths — mintable only through
    /// [`DesignatedBacking::fee_sweep`](crate::engine::backing_set::DesignatedBacking::fee_sweep)
    /// → [`SweptFeeInputs::with_paths`](crate::engine::backing_set::SweptFeeInputs::with_paths),
    /// so possession is proof of same-tip (item 6) and Q11 backing/fee
    /// disjointness. The handler re-checks nothing (`backing_set.rs` module
    /// docs: the old step-2 runtime refusals are deleted, not relocated).
    pub operands: ClaimOperands,
    /// The curve-tree reference context all paths were assembled against.
    pub tree_ctx: TreeContext,
    /// The validated fee snapshot the claim is priced at
    /// (`ENGINE_CADENCE_DRIVER.md` §4). The handler prices the claim's own
    /// fee from its shape before anything is proved — the floor rate on the
    /// weight the kept claims, these fee inputs and the reference depth
    /// predict — gates the reward on it, and refuses operands swept for any
    /// other fee ([`EmissionClaimError::FeeNotTheClaimsOwn`], a caller
    /// defect: nothing is proved and nothing is retried). After building,
    /// it checks the claim weighs what was predicted
    /// ([`EmissionClaimError::WeightMispredicted`]). Each claim is proved
    /// once.
    pub estimates: crate::engine::fee_policy::ValidatedFeeEstimates,
    /// The transaction key that seeds the three vouts' KEM encapsulations
    /// and the tx pubkey. The one input to the assembly that is neither
    /// derived from the persona's bundle nor read from the operands, so it
    /// is the one thing two assemblies of the same claim must share before
    /// their bytes can be compared (`CHAIN_RULES_SLICE_8.md` §5 row 7, Q3's
    /// byte-identity pin; `shekyl-chain-ingest`'s `emission_assembly` takes
    /// its key the same way). The claim orchestrator, the sole production
    /// sender, passes [`TxKey::random`]; only a test can pin one
    /// (`TxKey::seeded`, TEST_ONLY).
    pub tx_key: TxKey,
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
    /// The spent **fee** funding records' gindexes — the reservation set.
    /// The backing's gindex is deliberately absent: the backing is proven
    /// (membership-only, no key image), not spent.
    pub fee_gindexes: Vec<GlobalOutputIndex>,
    /// The epochs this tx claims (the vin's `settlement_epochs`) — the
    /// caller's pending-dedup set.
    pub claimed_epochs: Vec<u64>,
    /// Epochs dropped by the size bound, deferred to the next claim tx.
    pub size_deferred: Vec<u64>,
    /// The loud mint this tx pays out (`Σ reward_amount_plain`).
    pub total_reward: u64,
}

impl Message<AssembleEmissionClaim> for StakeEngine {
    type Reply = Result<AssembledEmissionClaim, StakeEngineError>;

    async fn handle(
        &mut self,
        msg: AssembleEmissionClaim,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        // ── Step 1: handle validation (no ticket, no entry-seam draw —
        // see the message doc). ─────────────────────────────────────────
        self.validate_handle(&msg.handle)?;
        let handle_slot = msg.handle.p_slot();

        // ── Step 2: unseal the operands. Consistency is the TYPE's, not
        // this handler's: `ClaimOperands` is mintable only through
        // `DesignatedBacking::fee_sweep` → `SweptFeeInputs::with_paths`
        // (backing_set.rs), so same-tip (item 6), Q11 backing/fee
        // disjointness, a non-empty fee set, and `fee_total >= fee` hold
        // by possession — the refusal arms that used to live here were
        // deleted with the seal, not relocated.
        let ops = msg.operands.into_parts();

        // ── Step 3: borrow the held bundle (never crosses the boundary).
        // CB-2: everything below signs with material derived from this
        // pre-derived bundle; the seed is not re-acquired anywhere.
        let keys = self
            .held
            .get(&handle_slot)
            .expect("validate_handle confirmed slot is held")
            .keys();

        // ── Step 4: derive + size the claims leg (single-evaluator: rows
        // and rewards ride the derivation; assembly never re-runs the
        // recompute it was admitted on), then price the claim from its shape
        // and gate it, all before anything is proved.
        let layers = ProofLayers::new(msg.tree_ctx.tree_depth).ok_or_else(|| {
            BondAssemblyError::build("claim pricing", "the reference depth is not a proof depth")
        })?;
        let n_fee_inputs = InputCount::clamped(ops.fee_funding.len());
        let (claims, input_len, own_fee) = {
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
            // The claim's own fee: the floor rate on the weight its shape
            // predicts (the kept claims' emission input, these fee inputs,
            // the reference depth, the loud amount).
            let input_len = emission_input_len(&claims, layers)?;
            let own_fee = p_lane_claim_fee(
                msg.estimates,
                n_fee_inputs,
                layers,
                input_len,
                claims.total_reward,
            )
            .map_err(EmissionClaimError::Unpriceable)?
            .to_raw();
            // The value gate reads the claim's own fee, so it follows the
            // pricing, which follows the size loop.
            hold_below_own_fee(&derived, &claims, own_fee)?;
            (claims, input_len, own_fee)
        };
        // A swept fee that is not this shape's own is a caller defect.
        // The orchestrator priced this count before it swept; a mismatch
        // means it priced a different shape. Nothing is proved.
        if ops.fee.to_raw() != own_fee {
            return Err(EmissionClaimError::FeeNotTheClaimsOwn {
                swept: ops.fee.to_raw(),
                own: own_fee,
            }
            .into());
        }
        let total_reward = claims.total_reward;

        // ── Step 5: fee arithmetic. The reward is fully consumed by the
        // loud vout (`vout_reward_sum == total_reward`, enforced by the
        // daemon's balance `Σ pseudoOuts + total_reward·H = Σ out_masks +
        // fee·H`), so the fee is funded by the sealed fee spends. The
        // structural refusals (empty selection, shortfall, sum overflow)
        // fired at the mint (`fee_sweep`); `fee_total` is the sweep's
        // exact checked sum and `fee_total >= fee` by its shortfall
        // refusal, so the change split is plain subtraction.
        let fee = ops.fee.to_raw();
        let change = ops.fee_total.to_raw() - fee;
        let [change_lo, change_hi] =
            split_across_minimum_outputs(change).ok_or(BondAssemblyError::OutputsUnfillable {
                amount: change,
                minimum: MIN_NON_COINBASE_OUTPUTS,
            })?;

        // ── Step 6: outputs. One LOUD reward vout (plaintext amount on the
        // wire, §5.5) paying the full mint to P's base address, plus two
        // confidential change vouts (daemon prunable-tx floor), at the
        // positions the key derives (R-24). The daemon's ordered
        // reward-commit set is "non-zero wire amounts, in vout order"
        // (CEN-J24), which fixes no position — exactly the reward vout
        // here, wherever it sits, so the auth digest binds one commit.
        let tx_key = msg.tx_key;

        let mut reward_commit: Option<RewardCommit> = None;
        let ConstructedVouts {
            output_infos,
            output_keys,
            view_tags,
            tx_extra,
            positions,
        } = construct_vouts_to_base(
            keys,
            &tx_key,
            &[total_reward, change_lo, change_hi],
            "claim-output construction",
            |idx, constructed| {
                if idx == 0 {
                    // The auth digest must bind the commitment the daemon
                    // reads from the tx's outPk. `build_output`'s C =
                    // z·G + amount·H is the same formula (and mask) the
                    // signer emits; the post-sign cross-check below fails
                    // loudly if they ever diverge.
                    reward_commit = Some(RewardCommit {
                        commitment: constructed.commitment,
                        amount_plain: total_reward,
                        one_time_key: constructed.output_key,
                    });
                }
            },
        )?;
        let reward_commits =
            vec![reward_commit.expect("vout_amounts is non-empty; index 0 always constructs")];
        // The reward vout is loud (plaintext amount on the wire) at its
        // position; the change vouts stay confidential (wire amount 0).
        let reward_position = positions[0];
        let output_amounts: Vec<u64> = (0..positions.len())
            .map(|position| {
                if position == reward_position {
                    total_reward
                } else {
                    0
                }
            })
            .collect();

        // ── Step 8: fee spend inputs — shared spend-side leg with the bond
        // path (descending key-image order).
        let prepared = prepare_funding_inputs(keys, ops.fee_funding)?;
        let key_images: Vec<[u8; 32]> = prepared.iter().map(|p| p.key_image).collect();
        let fee_gindexes: Vec<GlobalOutputIndex> = prepared.iter().map(|p| p.gindex).collect();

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
        // the engine's network id. The backing proof, both auths and every
        // fee input's SAL prove over it.
        let tx_signable = tx_signable_for(
            &self.network,
            signable_prefix,
            AtomicUnits::from_raw(fee),
            &msg.tree_ctx.reference_block,
            &output_infos,
        );

        // ── Step 10: backing spend input (membership-only; no key image).
        // The parts are re-derived from the designation's own record — the
        // single record owner (the `MembershipPath` doc in `backing_set.rs`:
        // paths carry no record copy) — through the SAME
        // [`derive_spend_parts`] the fee spends use (one derivation
        // definition; a divergence would fail every claim at the signer's
        // leaf check).
        let rec = ops.backing.record();
        let backing_index = rec.index_in_transaction;
        let mut parts = derive_spend_parts(keys, rec, &ops.backing_path.leaf_chunk)?;
        let backing_pubkey = std::mem::take(&mut parts.pqc_pubkey);
        // Retained for Auth-B signing after the bundle moves into the
        // proving closure.
        let backing_combined = std::mem::replace(&mut parts.combined64, Zeroizing::new([0u8; 64]));
        // The backing leaf's binding to `backing_pubkey` is the proof itself
        // (`PL-D3`: the circuit opens the leaf commitment to the key's point);
        // the signer re-derives the opening and refuses before proving if the
        // chain's leaf is not this record's derivation (stale/defective tree
        // data, or a record not owned by this persona).
        let backing_spend = parts.into_spend_input(
            rec,
            ops.backing_path.leaf_chunk,
            ops.backing_path.c1_layers,
            ops.backing_path.c2_layers,
        );

        // ── Step 11: membership-only proof over the signable hash (CPU-
        // bound → spawn_blocking, SP-5 pattern). The backing secrets end in
        // this closure; Auth-B below uses only the retained combined-secret
        // copy.
        let tree = msg.tree_ctx.clone();
        let membership = tokio::task::spawn_blocking(move || {
            prove_backing_membership(&backing_spend, &tree, tx_signable)
        })
        .await
        .map_err(|e| BondAssemblyError::build("membership proving offload join", e))?
        .map_err(|e| BondAssemblyError::build("membership proving", e))?;

        // ── Step 12: the vin, with placeholder auths at canonical length
        // (the auth digest spans every vin byte but the auth legs, the
        // backing proof included, so the proof is in place first and the
        // placeholders don't poison it).
        let hybrid_pk_bytes = keys
            .hybrid_sign_pk
            .to_canonical_bytes()
            .map_err(|e| BondAssemblyError::build("identity encoding", e))?;
        let persona = p_canonical_id_from_hybrid_pubkey(&hybrid_pk_bytes);
        let mut vin = ArchivalRewardEmissionVin {
            p_pubkey: hybrid_pk_bytes.clone(),
            holdings: claims.holdings.clone(),
            settlement_epochs: claims.settlement_epochs.clone(),
            work_claim: claims.work_claim,
            backing: MembershipOnlyBacking {
                proof: membership.proof,
                pseudo_out: membership.pseudo_out,
                backing_pubkey: backing_pubkey.clone(),
                tree_depth: membership.tree_depth,
            },
            reward_amount_plain: claims.reward_amount_plain,
            auth_backing: vec![0u8; SINGLE_SIG_CANONICAL_LEN],
            auth_claim: vec![0u8; SINGLE_SIG_CANONICAL_LEN],
        };

        // ── Step 13: dual auth over the role-separated binding messages
        // (Q1). Auth-B signs with the backing's OUTPUT-DERIVED hybrid key
        // (the proof opens the backing leaf to that key's point, verified at
        // emission_verify.rs — NOT P's identity key); Auth-P
        // signs with P's identity hybrid key (the daemon derives the vin's
        // p_canonical_id from it, blockchain.cpp:3783 id-equality). Both
        // messages start with the engine's network id (NI-F11).
        let auth_msgs = vin
            .auth_msgs(&self.network, &reward_commits, &tx_signable)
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
            &keys.hybrid_sign_sk,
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
        let vin_len = 1
            + shekyl_wire::varint::varint_len(canonical_bytes.len() as u64)
            + canonical_bytes.len();
        let beside = shekyl_tx_weight::BesideSpend::new(
            vin_len,
            shekyl_wire::transaction::weight::pqc_auth_weight(),
        )
        .ok_or_else(|| BondAssemblyError::build("emission vin", "the vin encoded no bytes"))?;
        let spend_layers =
            shekyl_tx_weight::SpendLayers::new(msg.tree_ctx.tree_depth).ok_or_else(|| {
                BondAssemblyError::build(
                    "reference tree depth",
                    "the reference tree has nothing to spend",
                )
            })?;
        let outputs =
            shekyl_tx_weight::NonCoinbaseOutputs::new(output_infos.len()).ok_or_else(|| {
                BondAssemblyError::build("claim outputs", "not a non-coinbase output count")
            })?;
        let funding_limit = shekyl_tx_weight::max_spends_beside(outputs, spend_layers, beside);
        if prepared.len() > funding_limit {
            return Err(BondAssemblyError::TooManyFundingInputs {
                count: prepared.len(),
                max: funding_limit,
            }
            .into());
        }
        let emission_input = Input::ArchivalRewardEmission { canonical_bytes };
        let extra_inputs = vec![emission_input];

        // ── Step 15: fee-side proving (Bp+ over all three vouts, loud one
        // included, + FCMP over the fee spends) with `total_reward` as the
        // INPUT-side cleartext term — the daemon's balance is
        // `Σ pseudoOuts + total_reward·H = Σ out_masks + fee·H`
        // (`verCtSemanticsEmission`, `ct_semantics.cpp` at `ac3836de90` (lines
        // 290–322)). The build-time
        // backing self-check (CPU-bound verify) rides the same closure.
        let mut spend_inputs = Vec::with_capacity(prepared.len());
        let mut pqc_pubkeys = Vec::with_capacity(prepared.len());
        for p in prepared {
            spend_inputs.push(p.spend);
            pqc_pubkeys.push(p.pqc_pubkey);
        }
        // `output_infos` and `vin` MOVE into the proving closure (no clones:
        // neither is read again until the closure returns them).
        let outputs_for_prove = output_infos;
        let tree = msg.tree_ctx.clone();
        let reward_term = InputTerm::new(AtomicUnits::from_raw(total_reward));
        let network_id = self.network;
        let (signed, spend_inputs, vin) = tokio::task::spawn_blocking(move || {
            let signed = sign_transaction_with_terms(
                &network_id,
                // J22's prefix: the signer frames the same tx_signable the
                // backing proof and the auths were made over.
                signable_prefix,
                &spend_inputs,
                &outputs_for_prove,
                AtomicUnits::from_raw(fee),
                &[reward_term],
                &[],
                &tree,
            )
            .map_err(|e| StakeEngineError::from(BondAssemblyError::build("proving", e)))?;
            // Step-7 self-check, backing leg: the landed consensus verifier
            // over the assembled vin (cause-blind on refusal, CB-5).
            if let Err(e) =
                emission_vin_verify_backing(&vin, &tree.tree_root, tree.tree_depth, &tx_signable)
            {
                tracing::error!(error = %e, "emission self-check: backing verification failed");
                return Err(StakeEngineError::EmissionClaim(
                    EmissionClaimError::SelfCheckFailed,
                ));
            }
            Ok((signed, spend_inputs, vin))
        })
        .await
        .map_err(|e| BondAssemblyError::build("proving offload join", e))??;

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

        // ── Step 16–17: open the spend. Fee slots sign with output-derived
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
            &self.network,
        )
        .map_err(|e| BondAssemblyError::build("open spend", e))?;
        drop(spend_inputs); // secrets end here; nothing below needs them

        // ── Step 18: remaining self-check legs (fast; inline). Claims leg:
        // the landed verifier's economics recompute against the paired
        // source. Auth leg: both role signatures over the recomputed
        // binding messages (cause-blind on refusal, CB-5).
        self_check_claims(&ops.source, &vin, total_reward)?;
        if let Err(e) = emission_vin_verify_auth(&vin, &reward_commits, &tx_signable, &self.network)
        {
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
                    &keys.hybrid_sign_sk,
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
        let predicted = claim_weight(n_fee_inputs, layers, fee, input_len, total_reward);
        match crate::engine::p_lane_fee::built_weight_is(bound_tx.bytes(), predicted) {
            Ok(()) => {}
            Err(crate::engine::p_lane_fee::BuiltWeightFault::Unreadable) => {
                return Err(BondAssemblyError::build(
                    "built claim parse",
                    "the claim's own bytes do not parse",
                )
                .into());
            }
            Err(crate::engine::p_lane_fee::BuiltWeightFault::Mispredicted { predicted, built }) => {
                return Err(EmissionClaimError::WeightMispredicted { predicted, built }.into());
            }
        }

        Ok(AssembledEmissionClaim {
            bound_tx,
            fee_gindexes,
            claimed_epochs: claims.settlement_epochs,
            size_deferred: claims.size_deferred,
            total_reward,
        })
    }
}

// ---------------------------------------------------------------------------
