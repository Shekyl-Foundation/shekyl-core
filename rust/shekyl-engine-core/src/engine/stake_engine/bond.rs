// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! AssembleBond message handler.

use kameo::message::{Context, Message};
use kameo::reply::DelegatedReply;

use crate::engine::holdings_fill::FilledHoldings;
use shekyl_archival_bond_builder::build_join_market_vin;
use shekyl_archival_retention::id::p_canonical_id_from_hybrid_pubkey;
use shekyl_tx_builder::{SpendProofRequest, TreeContext};
use shekyl_tx_weight::MIN_NON_COINBASE_OUTPUTS;

use crate::engine::bond_assembly::{BondAssemblyError, FundingInputContext, PBoundBytes};

use super::actor::StakeEngine;
use super::bond_post_assemble::{
    prepare_bond_post, require_funding_inputs, BondPostAssembleArgs, BondPostReply, BondPostRest,
    BondSlotKey,
};
use super::helpers::split_across_minimum_outputs;
use super::types::*;

// ---------------------------------------------------------------------------
// WI-2 D-A3 — AssembleBond: the production bond-assembly message
// ---------------------------------------------------------------------------

/// Assemble the **full, broadcast-ready** JoinMarket bond transaction inside
/// the actor (`ARCHIVAL_BOND_WI2_ASSEMBLY.md` §3.3), at the plan's due block
/// (`ARCHIVAL_BOND_POST_DELAY.md` BD-Q3). The funding's half is
/// [`StakeEngine::plan_bond_post`], which draws the delay and builds nothing.
///
/// Names the persona's slot, plus the **public** funding contexts the Engine-side orchestrator selected (§3.2)
/// and path-assembled: records, membership paths, and the tree context. The
/// spend secrets are **not** in the message — they are re-derived from each
/// record's `(ciphertext, index)` inside the handler
/// ([`derive_p_source_secrets_bundle`](crate::engine::stake_engine::helpers::derive_p_source_secrets_bundle), rule 36).
///
/// Lint-visible, deliberately: the wired Engine orchestrator consumes this, so
/// no suppression applies. Go-live still needs SP-R0/2d-1 pruning **and** the
/// RPC stake entry (rule-21 — neither alone;
/// half (a) landed 2026-07-18 with SP-R0 arm #1, logic-discharged — half (b)
/// is the remaining retirement, the staker-activation round).
pub(crate) struct AssembleBond {
    /// The persona whose bond this is. The handler refuses it unless the
    /// slot is held and carries its saved bond record
    /// ([`StakeEngine::bonded_keys`]).
    pub p_slot: PSlot,
    /// Holdings to bond; `bond_floor(holdings)` is recomputed inside.
    pub holdings: FilledHoldings,
    /// The selected funding inputs (§3.2) with their assembled membership
    /// paths — public identity + public tree data only.
    pub funding: Vec<FundingInputContext>,
    /// The curve-tree reference context the paths were assembled against.
    pub tree_ctx: TreeContext,
    /// The post priced over `funding`: the fee the Engine-side selection was
    /// run against, and the weight the built post must have.
    pub post: crate::engine::p_lane_fee::PricedShape,
}

/// Reply of [`AssembleBond`]: the persona-bound wire bytes (minted at the
/// single P-1 site, [`finalize_bond_tx`](crate::engine::bond_assembly::finalize_bond_tx))
/// and the funding gindexes for the caller's reservation record (§3.5).
/// Secrets never cross the boundary. No placement: the plan holds the delay
/// it drew at the request, and this reply is built at the due block.
///
/// Lint-visible, deliberately: reply type of the wired orchestrator, so no
/// suppression applies. Same dual go-live gate as [`AssembleBond`].
#[derive(Debug)]
pub(crate) struct AssembledBondPost {
    /// The fully-signed, wire-encoded bond transaction, persona-bound.
    pub bound_tx: PBoundBytes,
    /// The spent funding records' gindexes — the §3.5 reservation set.
    pub funding_gindexes: Vec<shekyl_types::GlobalOutputIndex>,
}

impl Message<AssembleBond> for StakeEngine {
    type Reply = DelegatedReply<Result<AssembledBondPost, StakeEngineError>>;

    async fn handle(
        &mut self,
        msg: AssembleBond,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        // The keyed half here; the proofs on the prover, while the
        // mailbox answers ([`super::proving`]).
        let (delegated, reply) = ctx.reply_sender();
        match self.bond_half(msg) {
            Ok((p_slot, request, rest)) => self.prove_bond_post(
                p_slot,
                request,
                rest,
                BondPostReply::Bond(reply),
                ctx.actor_ref(),
            ),
            Err(refused) => BondPostReply::Bond(reply).answer(Err(refused)),
        }
        delegated
    }
}

impl StakeEngine {
    /// The keyed half of a JoinMarket post: the vin, the funding
    /// arithmetic and [`prepare_bond_post`].
    fn bond_half(
        &self,
        msg: AssembleBond,
    ) -> Result<(PSlot, SpendProofRequest, BondPostRest), StakeEngineError> {
        // ── Steps 1–2: the slot is held and its bond record saved, checked
        // now, as the message arrives. No draw: the plan drew its delay
        // once, at the request, and assembly at the due block never re-draws
        // (BD-Q2). ──────────────────────────────────────────────────────────
        // ── Step 6: borrow the held bundle (never crosses the boundary) ──
        let keys = self.bonded_keys(msg.p_slot)?;

        // ── Step 7: construct the bond vin (public keys only; SA-2b — no
        // on-vin signature). The constructed value is the SINGLE source of the
        // JoinMarket post: it feeds the bond floor here, the wire prefix input
        // (step 12), the credit term, and the later surface-A bond slot — so
        // the prefix and the post cannot diverge by construction. (The
        // pre-SA-2b signing circularity forced a second, public-parts
        // construction plus a runtime A-1 equality check; deleting the on-vin
        // signature deleted the circularity, and the duplicate with it.)
        let endpoint = keys.onion_keypair().public_key();
        // The hash the join registers: the custody keys' own release key
        // and exit destination (`REGISTERED_EXIT_OUTPUTS.md` REO-D4). The
        // message carries neither, and nothing outside the custody half
        // computes it.
        let exit_outputs = keys
            .custody
            .exit_outputs_hash()
            .map_err(|e| BondAssemblyError::build("exit-outputs hash", e))?;
        let built = build_join_market_vin(
            keys.bond_post_keys(),
            msg.holdings.descriptor().clone(),
            endpoint,
            exit_outputs,
        )
        .map_err(StakeEngineError::BondBuild)?;
        let hybrid_pk_bytes = built.vin().hybrid_public_key.clone();
        let persona = p_canonical_id_from_hybrid_pubkey(&keys.net().name_id(), &hybrid_pk_bytes);
        let credit_term = built.credit_term();

        // Shape floor before any amount rule — consensus order, and the
        // name the chain uses (`FundingInputsRequired`). Without this, an
        // empty set is `InsufficientFunding` here and `FundingInputsRequired`
        // on the debit path. The shared tail repeats the check so a future
        // caller cannot skip it.
        require_funding_inputs(msg.funding.len())?;

        // ── Step 8: funding arithmetic (§3.2 balance rule, checked) ──────
        // `funding == change + fee + credit` exactly; change splits across
        // the consensus minimum of outputs.
        let fee = msg.post.fee().to_raw();
        let floor = built.vin().bond_credit;
        let required = floor
            .checked_add(fee)
            .ok_or(BondAssemblyError::AmountOverflow)?;
        let mut available: u64 = 0;
        for ctx in &msg.funding {
            available = available
                .checked_add(ctx.record.amount.to_raw())
                .ok_or(BondAssemblyError::AmountOverflow)?;
        }
        if available < required {
            return Err(BondAssemblyError::InsufficientFunding {
                available,
                required,
            }
            .into());
        }
        let change = available - required;
        let amounts =
            split_across_minimum_outputs(change).ok_or(BondAssemblyError::OutputsUnfillable {
                amount: change,
                minimum: MIN_NON_COINBASE_OUTPUTS,
            })?;

        // Credit policy stays here: identity-key slot, credit term on the
        // output side. The prove/sign/encode tail is shared with Release so
        // the two cannot drift on wire shape. GF-1 is the slot key named
        // here: a debit names `BondSpend` instead.
        let (request, rest) = prepare_bond_post(BondPostAssembleArgs {
            network: *self.network.id(),
            keys,
            persona,
            funding: msg.funding,
            tree_ctx: msg.tree_ctx,
            fee,
            amounts,
            extra_input_terms: vec![],
            extra_output_terms: vec![credit_term],
            vin: built.vin(),
            bond_auth_pk: hybrid_pk_bytes,
            output_site: "change-output construction",
            slot_key: BondSlotKey::Identity,
            priced: msg.post,
        })?;
        Ok((msg.p_slot, request, rest))
    }
}
