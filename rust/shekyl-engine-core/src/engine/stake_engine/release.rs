// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `AssembleRelease` — the terminal full exit's producer-side preconditions.
//!
//! `verify_release_bond_post`'s rejection arms are two categories, and this
//! module owns the half [`build_release_vin`] cannot.
//!
//! The builder fixes the five fields a producer controls. The remaining arms —
//! `RecordMissing`, `IntervalLogFull`, `CooldownNotElapsed` — are **record
//! state**: facts about the chain that
//! no vin construction can satisfy. A producer that ignored them would assemble
//! a well-formed post the daemon then rejects, and on this path that is the
//! difference that matters. An exit is the last step before an irreversible
//! persona-key wipe; a wallet that says "sent" and fails at the chain has told
//! the user the wrong thing about an operation they cannot take back. So the
//! refusal happens **here**, with a named cause, before anything is built.
//!
//! **The predicate is consensus's own, called — not restated.**
//! [`release_cooldown_elapsed`] is the exact function the verify arm runs, and
//! `MAX_BOND_BAD_INTERVALS` is the same
//! constant. A second implementation here could drift from the verifier that
//! decides the transaction, and the drift would be invisible until a real exit
//! failed. A gate could report that divergence after the fact; calling the same
//! function makes it not happen.

use kameo::message::{Context, Message};
use kameo::reply::DelegatedReply;

use shekyl_archival_bond_builder::{build_release_vin, verify_debit_funding};
use shekyl_archival_retention::bond_connect::MAX_BOND_BAD_INTERVALS;

use shekyl_archival_retention::id::p_canonical_id_from_hybrid_pubkey;
use shekyl_archival_retention::persona_shape::PERSONA_SPENDS;
use shekyl_archival_retention::release_cooldown::{last_passes_recorded, release_cooldown_elapsed};
use shekyl_tx_builder::{SpendProofRequest, TreeContext};
use shekyl_tx_weight::MIN_NON_COINBASE_OUTPUTS;
use shekyl_units::AtomicUnits;

use shekyl_types::{BlockHeight, ExitOutputsHash, PCanonicalId};

use crate::engine::bond_assembly::{BondAssemblyError, FundingInputContext, PBoundBytes};
use crate::engine::emission_source::{ClaimSourceFor, ServeAnchor};

use super::actor::{persona_canonical_id, StakeEngine};
use super::bond_post_assemble::{
    prepare_bond_post, BondPostAssembleArgs, BondPostReply, BondPostRest, BondSlotKey,
};
use super::helpers::split_across_minimum_outputs;
use super::types::*;

/// The record facts an exit's preconditions read, as the daemon reported them,
/// **bound to the persona they were read for**.
///
/// Fields are private and [`Self::from_claim_source`] is the only production
/// constructor, which takes one [`ClaimSourceFor`] — a decoded response
/// already paired with the `P` it was requested for. Two properties follow
/// structurally rather than by convention, and both matter on a path whose
/// confirmation is irreversible:
///
/// - **One read view.** Every field comes from a single response, so
///   `bonded_total_atomic` and the cooldown anchor cannot straddle a block —
///   which would otherwise let readiness be computed on one view and the vin be
///   built against another. The height the record was read at comes from it
///   too, so the wait for the persona's last passes is judged on the view the
///   cooldown anchor was read from.
/// - **One persona.** The id travels with the facts, so a caller cannot pair
///   persona A's balance and anchors with persona B's slot. Field-by-field
///   assembly is what would allow that, and it is not available.
/// - **Claims first, on the release's own epoch.** The constructor takes the
///   claims-first evidence, so no readiness exists without it, and readiness
///   compares the epoch it was read in with the epoch this record was read
///   in (`STAKE_LIFECYCLE.md` §4).
///
/// [`ServeAnchor`] rather than `Option<u64>` on purpose. The consensus
/// predicate treats an absent anchor as *permissive*, so a bare
/// `Option` reaching this struct could carry "the daemon says nothing served"
/// (correct, permissive) or "the field never arrived" (must be fail-closed) with
/// no way to tell them apart. The decoder makes the second unconstructible — an
/// absent field is a decode error — and this type carries that guarantee the
/// rest of the way.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ReleaseRecordState {
    /// The persona these facts describe — checked against the id derived
    /// from the named slot's keys before anything is built for it.
    p_id: PCanonicalId,
    /// The record's current bonded balance; the exit's `bond_debit` by contract.
    bonded_total_atomic: u64,
    /// The record's interval-log length.
    bad_interval_count: usize,
    /// The whole-record release-cooldown anchor, folded by the daemon.
    last_served: ServeAnchor,
    /// The settled epoch the daemon derived from its own tip.
    current_settlement_epoch: u64,
    /// The block this record was read at: the response's own tip.
    read_at: BlockHeight,
    /// The tip the persona's serving ended at, from the wallet's saved stop.
    /// `None` when the persona is not stopped or the tip is not read yet
    /// (rule 43), and then no exit is ready.
    ///
    /// One of two facts here that are not the daemon's. It is the wallet's
    /// own record of when this persona stopped answering reads, and the exit
    /// waits `L + W₂` blocks past it ([`last_passes_recorded`]).
    served_until: Option<BlockHeight>,
    /// The settlement epoch of the chain state the epoch-claim leg read when
    /// it found no claim owed ([`NoClaimOwed::read_in`](crate::engine::pending_post_gate::NoClaimOwed::read_in)). The other fact
    /// that is not the daemon's: the exit waits until it is at least
    /// `current_settlement_epoch`.
    claims_read_in: u64,
    /// The hash of the release outputs the record registered (CEN-J38).
    /// Compared with the hash the custody keys pay, which the caller
    /// computes from those keys. The scan's sighting is not a field here:
    /// it lives on the bond watch's registration.
    registered_exit_outputs: ExitOutputsHash,
}

impl ReleaseRecordState {
    /// Build from one [`ClaimSourceFor`] — the only production constructor.
    ///
    /// **Takes no `p_id` argument on purpose.** An earlier revision accepted the
    /// id and the response separately, which labels rather than binds: passing
    /// persona A's response with persona B's id produced A's facts wearing B's
    /// name, and the handler's equality check then agreed with the name. The id
    /// now arrives already fastened to the response by the code that sent the
    /// request, so the mismatched pair cannot be expressed here at all.
    ///
    /// `None` when the daemon holds no bond record for that `P`: there is no
    /// exit to assess, which the caller reports rather than treating as an
    /// error. Both the record facts and `current_settlement_epoch` come from
    /// this one response, so the settled epoch a refusal quotes is the epoch
    /// the anchors were read against.
    ///
    /// `served_until` is the tip the persona's serving ended at, as the
    /// wallet's stop recorded it; `None` when there is none. It is a required
    /// operand so that no caller can build an exit's readiness without
    /// saying when the persona stopped: a staking service that posts a
    /// persona's `Release` passes its own record of the same fact.
    ///
    /// `claims_read_in` is the claims-first evidence for the persona, the
    /// settlement epoch its claims were last read in
    /// ([`NoClaimOwed::read_in`](crate::engine::pending_post_gate::NoClaimOwed::read_in), or the stake lifecycle's own reading,
    /// `C8`), required for the same reason: an exit spends the coins a claim
    /// would, so no readiness is built without saying when its claims were
    /// last read.
    pub(crate) fn from_claim_source(
        fetched: &ClaimSourceFor,
        served_until: Option<BlockHeight>,
        claims_read_in: u64,
    ) -> Option<Self> {
        let source = fetched.source();
        let bond = source.bond.as_ref()?;
        Some(Self {
            p_id: fetched.p_id(),
            bonded_total_atomic: bond.bonded_total_atomic,
            bad_interval_count: bond.bad_interval_count,
            last_served: bond.last_served,
            current_settlement_epoch: source.current_settled_epoch,
            read_at: source.anchor().height,
            served_until,
            registered_exit_outputs: bond.exit_outputs,
            claims_read_in,
        })
    }

    /// The persona these facts describe.
    pub(crate) fn p_id(&self) -> PCanonicalId {
        self.p_id
    }

    /// The exit's `bond_debit` by contract — `verify_release_bond_post` requires
    /// the vin's debit to equal this exactly.
    pub(crate) fn bonded_total_atomic(&self) -> u64 {
        self.bonded_total_atomic
    }

    /// Refuse, with a named cause, if this record cannot support a full exit.
    ///
    /// Consensus's own predicates, in consensus's own order, then the two
    /// waits that are not consensus's: the persona's last passes (ruled
    /// 2026-12-23), and its claims read in the epoch the exit would connect
    /// in (`STAKE_LIFECYCLE.md` §4). The scan's comparison of the sighted join with the
    /// seed's hash is not here. It is [`crate::engine::bond_watch::ExitRegistration`],
    /// and the dispatch runs it between [`Self::pays_registered`] and
    /// [`Self::passes_recorded`].
    ///
    /// `pays` is the hash of the outputs this release pays, from the custody
    /// keys ([`release_pays`]). The watch's expected hash is a different fact
    /// and is not a stand-in for this one.
    pub(crate) fn ensure_exit_ready(&self, pays: ExitOutputsHash) -> Result<(), ReleaseNotReady> {
        self.terms_hold()?;
        self.pays_registered(pays)?;
        self.passes_recorded()?;
        self.claims_counted()
    }

    /// CEN-J16's record guards, in the verify arm's order: nothing left to
    /// release, a full interval log, then the cooldown.
    pub(crate) fn terms_hold(&self) -> Result<(), ReleaseNotReady> {
        // FIRST, because it is first at the verifier: `NothingToRelease` is
        // checked before the interval log, the cooldown, or the watermark
        // (`verify_release_bond_post` step 3). An earlier revision left this to
        // `build_release_vin` on the grounds that the builder consumes the
        // operand — true, and it does still check it as its own constructor
        // invariant. But deferring it here reordered the *reasons*: a
        // zero-balance record with a full interval log was refused as
        // `IntervalLogFull` while the chain would have said `NothingToRelease`.
        // The whole point of running consensus's own predicates in consensus's
        // own order is that a wallet refusal and a chain rejection cannot
        // disagree about why, so the operand this struct already holds is
        // tested here too. The two checks cannot diverge: same field, same
        // comparison, no derivation between them.
        if self.bonded_total_atomic == 0 {
            return Err(ReleaseNotReady::NothingToRelease);
        }

        // The connect must append a clean interval-close; a full log makes the
        // tx unconnectable, so verify rejects it too. Same bound, one constant.
        if self.bad_interval_count >= MAX_BOND_BAD_INTERVALS {
            return Err(ReleaseNotReady::IntervalLogFull {
                count: self.bad_interval_count,
                max: MAX_BOND_BAD_INTERVALS,
            });
        }

        // The predicate is called unconditionally, on the operand form
        // `as_verify_operand` produces and nothing else. A tempting shortening
        // is to note that it cannot refuse a record with no pass in the window
        // (`release_cooldown_elapsed(None, ..)` is `true`) and wrap it in a
        // `ServedAt` match. That trades a wrong message for a missing check:
        // if the absent arm ever moved, the match would *skip* the predicate
        // instead of running it. The cooldown is also the settlement
        // guarantee for the anchor it is given: with the L16 pin, every exit
        // it admits connects after the block that folds the anchor epoch's
        // slashes, so no watermark is read here (`release_cooldown` module
        // docs). What it cannot see is a pass not recorded yet, which is the
        // check after this one.
        // The refusals carry the anchor as read, so no branch here has to
        // restate what consensus does with `None`.
        if !release_cooldown_elapsed(
            self.last_served.as_verify_operand(),
            self.current_settlement_epoch,
            shekyl_archival_retention::archival_params(),
        ) {
            return Err(ReleaseNotReady::CooldownNotElapsed {
                last_served: self.last_served,
                current_settlement_epoch: self.current_settlement_epoch,
            });
        }

        Ok(())
    }

    /// CEN-J38, after J16 as consensus orders it: `pays` is the hash of the
    /// outputs this release pays, and it must equal the hash the record
    /// registered (`REGISTERED_EXIT_OUTPUTS.md` REO-D3). The record is the
    /// node's word for the registered hash. A node that lies here can only
    /// stop a release it could already refuse to relay.
    pub(crate) fn pays_registered(&self, pays: ExitOutputsHash) -> Result<(), ReleaseNotReady> {
        if self.registered_exit_outputs != pays {
            return Err(ReleaseNotReady::PaysUnregisteredOutputs);
        }
        Ok(())
    }

    /// The first wait that is not consensus's. The anchor counts recorded
    /// passes only, and a pass is recorded up to `W₂` blocks after its draw,
    /// so a persona that served a read shortly before it stopped can read as
    /// never having served. A `Release` sent then connects, and the pass it
    /// outran settles nothing. The exit waits until every pass the persona
    /// signed is on the chain as of the block this record was read at.
    ///
    /// After the cooldown on purpose. Both are judged on one read, so their
    /// order changes no verdict, only which wait is named; a record still
    /// inside its cooldown is the common case, which the release leg sleeps
    /// through to the next close.
    pub(crate) fn passes_recorded(&self) -> Result<(), ReleaseNotReady> {
        let Some(served_until) = self.served_until else {
            return Err(ReleaseNotReady::ServingEndNotRecorded);
        };
        if !last_passes_recorded(
            served_until,
            self.read_at,
            // The process-latched schedule, as the settled epoch the daemon
            // reported is checked against: a levered epoch has its own `W₂`.
            shekyl_archival_retention::SettlementSchedule::effective(),
        ) {
            return Err(ReleaseNotReady::LastPassesInFlight {
                served_until,
                read_at: self.read_at,
            });
        }
        Ok(())
    }

    /// The second wait that is not consensus's: claims first, on this
    /// record's own epoch. The cooldown is the slash grace plus one epoch
    /// (the two pins in `ArchivalParams::validate`), so the first block an
    /// exit can connect in is the block right after the fold that makes the
    /// persona's last served epoch claimable. Evidence read in an earlier
    /// epoch was read before that fold, and the claim it could not see is
    /// still owed; the exit spends the coins that claim needs. Read in this
    /// epoch or later, the evidence counted every epoch the persona earned
    /// in.
    ///
    /// Last. Both waits are judged on one read, so their order changes no
    /// verdict, only which wait is named.
    pub(crate) fn claims_counted(&self) -> Result<(), ReleaseNotReady> {
        if self.claims_read_in < self.current_settlement_epoch {
            return Err(ReleaseNotReady::ClaimsReadInAnEarlierEpoch {
                claims_read_in: self.claims_read_in,
                release_epoch: self.current_settlement_epoch,
            });
        }

        Ok(())
    }
}

/// The hash of the outputs `keys` will pay on a release: the custody
/// keys' own [`PersonaCustodyKeys::exit_outputs_hash`]. The dispatch asks
/// for it before it builds, and the assembler asks again from the keys it
/// holds, so both comparisons are this function.
///
/// [`PersonaCustodyKeys::exit_outputs_hash`]: shekyl_crypto_pq::archival_p::PersonaCustodyKeys::exit_outputs_hash
pub(crate) fn release_pays(
    keys: &shekyl_crypto_pq::archival_p::ArchivalPKeys,
) -> Result<ExitOutputsHash, StakeEngineError> {
    keys.custody
        .exit_outputs_hash()
        .map_err(|e| BondAssemblyError::build("exit-outputs hash", e).into())
}

/// The hash [`release_pays`] computes for the persona at `p_slot`. The
/// dispatch compares it with the record. It is not the watch's expected hash.
pub(crate) struct ReleaseOutputsHash {
    /// The persona whose release is being judged.
    pub p_slot: PSlot,
}

impl Message<ReleaseOutputsHash> for StakeEngine {
    type Reply = Result<ExitOutputsHash, StakeEngineError>;

    async fn handle(
        &mut self,
        msg: ReleaseOutputsHash,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        release_pays(self.held_keys(msg.p_slot)?)
    }
}

/// Assemble the **full, wire-encoded** `Release` exit transaction inside the
/// actor — the debit-side twin of `AssembleBond` (gate-4 §3.5).
///
/// The exit lane is REACHABLE as of PR-C: native `tx_submit`
/// admits a `Release` (2026-08-29, `DAEMON_SUBMIT_VERDICT.md` §8.7.1.1;
/// this producer is the construction leg that fired that reopening
/// criterion), the dispatch seam ([`Engine::submit_release`]) exists, and
/// `StakeFacade::unstake` drives it from wallet-RPC and the CLI. What
/// protects the irreversible path now is no longer unreachability but the
/// checks on the path itself — this handler's `ensure_exit_ready` refusal
/// (consensus's own predicates), the engine-side persona resolution, and
/// the CLI-side confirmation (`unstake_facade` module docs).
///
/// [`Engine::submit_release`]: crate::engine::Engine::submit_release
///
/// The exit carries no ticket and draws no entry-gap offset. That seam exists
/// to place a *bond post* at a random remove from the private funding intent
/// that preceded it; an exit has no such anchor — the event it follows is a
/// cooldown expiring on-chain, which is already public. Adding a draw here
/// would delay an irreversible operation the user asked for, and hide nothing.
///
/// **Reachable as of PR-C** through `StakeFacade::unstake` (wallet-RPC
/// `unstake` shipped; `docs/api/wallet_rpc.yaml` records the gate's lift
/// and the shipped-vs-RESERVED reconciliation).
pub(crate) struct AssembleRelease {
    /// The persona exiting. The handler refuses a slot it does not hold.
    pub p_slot: PSlot,
    /// The record facts, from one claim-source read view.
    pub record: ReleaseRecordState,
    /// The persona's two coins with their assembled membership paths —
    /// public identity + public tree data only; spend secrets are re-derived
    /// inside the handler (rule 36). Consensus admits a `Release` at exactly
    /// this many spends (`MARKET_STAKE_ENTRY.md` SL-D13), so the count is the
    /// type's.
    ///
    /// From the typed `P`-space pool, per `ARCHIVAL_BOND_CONSTRUCTION.md`
    /// §3.5 rule 1: a principal output is unrepresentable in the
    /// designation's input type
    /// ([`BackingSet`](crate::engine::backing_set::BackingSet)).
    pub funding: [FundingInputContext; PERSONA_SPENDS],
    /// The curve-tree reference context the paths were assembled against.
    pub tree_ctx: TreeContext,
    /// The exit priced over `funding`: the canonical weight-priced P-lane
    /// fee, resolved engine-side, and the weight the built exit must
    /// have.
    ///
    /// No knob, by contract (§3.5 rule 3): a tunable fee on a `P`-attributed
    /// transaction is a wallet-fingerprint channel in a cleartext field.
    pub exit: crate::engine::p_lane_fee::PricedShape,
}

/// Reply of [`AssembleRelease`]: the persona-bound wire bytes minted at the
/// single P-1 site, plus the spent funding records' gindexes for the caller's
/// reservation record. Secrets never cross the boundary.
///
/// No placement offset, unlike `AssembledBondPost` — see [`AssembleRelease`] for
/// why the exit draws none.
#[derive(Debug)]
pub(crate) struct AssembledReleasePost {
    /// The fully-signed, wire-encoded exit transaction, persona-bound.
    pub bound_tx: PBoundBytes,
    /// The spent funding records' gindexes — the reservation set.
    pub funding_gindexes: Vec<shekyl_types::GlobalOutputIndex>,
}

impl Message<AssembleRelease> for StakeEngine {
    type Reply = DelegatedReply<Result<AssembledReleasePost, StakeEngineError>>;

    async fn handle(
        &mut self,
        msg: AssembleRelease,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        // The keyed half here; the proofs on the prover, while the
        // mailbox answers ([`super::proving`]).
        let (delegated, reply) = ctx.reply_sender();
        match self.release_half(msg) {
            Ok((p_slot, request, rest)) => self.prove_bond_post(
                p_slot,
                request,
                rest,
                BondPostReply::Release(reply),
                ctx.actor_ref(),
            ),
            Err(refused) => BondPostReply::Release(reply).answer(Err(refused)),
        }
        delegated
    }
}

impl StakeEngine {
    /// The keyed half of an exit: the record checks, the debit
    /// arithmetic and [`prepare_bond_post`].
    fn release_half(
        &self,
        msg: AssembleRelease,
    ) -> Result<(PSlot, SpendProofRequest, BondPostRest), StakeEngineError> {
        // ── Steps 1–2: the slot is held, checked as the message arrives (no
        // entry-gap draw), and its bundle is borrowed (it never crosses the
        // boundary). ───────────────────────────────────────────────────────
        let keys = self.held_keys(msg.p_slot)?;

        // ── Step 3: the slot and the record facts arrive as two
        // independent values, so BEFORE either is used, prove they describe
        // the same persona. The slot names held keys; it says nothing about
        // whose record was read. Without this, a caller holding two
        // claim-source responses could pair persona A's balance and
        // anchors with persona B's slot, and the wallet would answer
        // readiness from A's cooldown while building B's post. The daemon
        // would reject the result — but the readiness answer would already
        // have been wrong, and this path's confirmation is an irreversible
        // persona-key wipe.
        //
        // Derived from the resident keys rather than carried on the message:
        // `persona_canonical_id` hashes the same canonical bytes an on-chain
        // bond-post carries, so this compares the id the chain will see.
        //
        // `a_record_read_for_another_persona_is_refused_at_the_actor` drives
        // this through the actor and goes red if the comparison is deleted. A
        // unit test on `ReleaseRecordState` cannot cover it: the id it would
        // check is the one the test itself supplied, so the refusal has to be
        // observed where the two independent values actually meet.
        let slot_p_id = persona_canonical_id(keys)
            .map_err(|e| StakeEngineError::ScanSetup(ScanSetupError::CanonicalId(e)))?;
        if slot_p_id != msg.record.p_id() {
            return Err(StakeEngineError::RecordPersonaMismatch);
        }

        // ── Step 4: preconditions BEFORE construction — nothing is built for
        // a record that cannot exit, so a refusal never produces a post a
        // caller ignoring the error could broadcast. ──────────────────────
        // The hash of the outputs this release pays. The same function the
        // dispatch asked, over the keys this handler holds.
        let paying = release_pays(keys)?;
        msg.record.ensure_exit_ready(paying)?;

        // ── Step 5: construct the vin. The constructed value is the SINGLE
        // source of the post: it feeds the debit term, the wire prefix input
        // (step 9), and the balance check — so the prefix and the post cannot
        // diverge by construction.
        let built = build_release_vin(keys.bond_post_keys(), msg.record.bonded_total_atomic())
            .map_err(StakeEngineError::BondBuild)?;
        let hybrid_pk_bytes = built.vin().hybrid_public_key.clone();
        let persona = p_canonical_id_from_hybrid_pubkey(&keys.net().name_id(), &hybrid_pk_bytes);
        let bond_debit = built.vin().bond_debit;
        let debit_term = built.debit_term();

        let fee = msg.exit.fee().to_raw();

        // The DEBIT rule inverts the credit path rather than sharing it.
        // Released collateral is a *source*: `sum(funding) + bond_debit ==
        // sum(outputs) + fee`. On the bond path the floor was a cost the
        // funding had to cover; here it is value arriving, so the only thing
        // funding must cover is whatever the fee exceeds.
        let mut funding_total: u64 = 0;
        for ctx in &msg.funding {
            funding_total = funding_total
                .checked_add(ctx.record.amount.to_raw())
                .ok_or(BondAssemblyError::AmountOverflow)?;
        }
        let sources = funding_total
            .checked_add(bond_debit)
            .ok_or(BondAssemblyError::AmountOverflow)?;
        if sources < fee {
            return Err(BondAssemblyError::InsufficientFunding {
                available: sources,
                required: fee,
            }
            .into());
        }
        // Payout splits across the consensus minimum of outputs, as the
        // credit path splits its change. That minimum is the release's two
        // registered outputs (`REGISTERED_EXIT_OUTPUTS.md` REO-D3).
        //
        // These outputs pay the slot's exit keys — never the principal, and
        // never `P`'s payment keys. The shared tail builds them under the
        // custody keys' release key to their exit destination
        // (`BondSlotKey::BondSpend`), so they are the outputs the join
        // registered. The wallet's key owner drains them from the exit keys
        // (`STAKING_SERVICE.md` `STS-F18`), so returning collateral never
        // draws the P↔principal edge on-chain.
        const _: () = assert!(
            MIN_NON_COINBASE_OUTPUTS == shekyl_crypto_pq::exit_outputs::RELEASE_OUTPUTS,
            "a release splits its payout across its registered outputs"
        );
        let payout = sources - fee;
        let amounts =
            split_across_minimum_outputs(payout).ok_or(BondAssemblyError::OutputsUnfillable {
                amount: payout,
                minimum: MIN_NON_COINBASE_OUTPUTS,
            })?;

        // The scalar precondition is CALLED, not restated. `verify_debit_funding`
        // is the mirror of the consensus rule and owns the side: `debit_term`
        // is an `InputTerm`, so the type system already refuses to place the
        // released collateral on the output side.
        //
        // It is fed the sum of the amounts the vouts are ACTUALLY built from,
        // not the `payout` they were derived from. Passing `payout` would make
        // this a tautology — `payout = sources - fee` by the line above, so the
        // equation could not fail — and would step straight past the one bug
        // the split can have: an arithmetic slip that loses or invents a unit
        // between `payout` and the two outputs. Summing what is built is the
        // only version that can go red.
        let output_total = amounts
            .iter()
            .try_fold(0u64, |acc, &v| acc.checked_add(v))
            .ok_or(BondAssemblyError::AmountOverflow)?;
        verify_debit_funding(
            AtomicUnits::from_raw(funding_total),
            AtomicUnits::from_raw(output_total),
            AtomicUnits::from_raw(fee),
            &built,
        )
        .map_err(StakeEngineError::BondBuild)?;

        // **The bond slot carries `bond_spend_pk`, NOT the identity key.** This
        // is the one place the exit diverges from every credit post, and it is
        // the whole of GF-1 cold authority: `archival_cold_authority_pin`
        // requires this slot's key to equal the record's COMMITTED
        // `bond_spend_pk` and rejects the identity key by name. Signing a
        // value-out with `hybrid_sign_sk` is exactly what a compromised serving
        // host could do, which is why consensus refuses it. The shared tail
        // does not choose the key; this call site names it (`BondSlotKey::BondSpend`).
        let bond_auth_pk = keys
            .custody
            .bond_spend_pk
            .to_canonical_bytes()
            .map_err(|e| BondAssemblyError::build("bond_spend_pk encoding", e))?;

        let (request, rest) = prepare_bond_post(BondPostAssembleArgs {
            network: *self.network.id(),
            keys,
            persona,
            funding: msg.funding.into(),
            tree_ctx: msg.tree_ctx,
            fee,
            amounts,
            extra_input_terms: vec![debit_term],
            extra_output_terms: vec![],
            vin: built.vin(),
            bond_auth_pk,
            output_site: "exit-output construction",
            slot_key: BondSlotKey::BondSpend,
            // The fee was priced on this shape. A built weight that is not
            // that prediction is a defect; the exit is not rebuilt.
            priced: msg.exit,
        })?;
        Ok((msg.p_slot, request, rest))
    }
}

#[cfg(test)]
#[path = "release_tests.rs"]
mod tests;
