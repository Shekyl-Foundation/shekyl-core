// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Emission claim assembly — the pure module of the wallet-side claim
//! builder (`EMISSION_CLAIM_BUILDER.md` §2, PR 2 of the §8 chain).
//!
//! This module is deterministic given a decoded [`EmissionClaimSource`]:
//! no daemon, no actor harness, no clock — KAT-able end-to-end with a
//! fixture source (§8 PR-2 validation surface). The RPC fetch/decode is
//! [`emission_source`](super::emission_source) (PR 1); backing selection,
//! membership proof, dual auth, and tx assembly are the PR-3 `StakeEngine`
//! handler's, which consumes this module's outputs.
//!
//! The daemon supplies only unclaimed member epochs. The live record supplies the
//! current holdings and claimed epochs. The wallet checks the window, dedup and
//! strict finalization at the next block's height. Frozen membership already
//! accounts for the join epoch and the slash pass at settlement.
//!
//! Each epoch supplies the persona's Served shards in strictly increasing order.
//! [`persona_served_work`] computes their scarcity terms and floors their sum
//! once. [`shekyl_archival_retention::reward_share_floor`] divides that work's share of the frozen budget
//! by the stored total. A zero share is skipped. Each positive share contributes
//! one ordered wire entry per Served shard and every entry has its credit bit set.
//!
//! - **The u64→u32 conversion guard.** The recompute chain is `u64`; the
//!   wire's `scarcity_micro` is `u32`. The builder refuses at its own
//!   conversion site ([`EmissionClaimError::ScarcityConversion`]) rather
//!   than relying on the encoder's `ScarcityOverflow` — the encoder
//!   catching it would mean the builder emitted an invalid value and got
//!   saved downstream, in the wrong component. Under the compiled
//!   constants pipeline the guard is structurally unreachable
//!   (`verify_view` pins `age_weight_milli`; `age_milli ≤ 1000`; so
//!   scarcity `≤ WORK_MILLI_SCALE + ARCHIVAL_REWARD_AGE_WEIGHT_MILLI` —
//!   const-asserted below, so a constant bump that could cross the wire
//!   field's width fails the build and reopens this analysis rather than
//!   silently arming the path). The KAT drives the refusal with a
//!   hostile-constants view built directly, because no daemon input can
//!   reach it through the decode path.
//!
//! - **Rewards.** `reward_amount_plain[i]` is the derivation's recomputed
//!   share, verbatim — the builder never invents an amount (§2 step 5).
//!   Strictly positive by the claimability predicate, so the rows are
//!   wire-encodable by construction. The batch total is `checked_add`
//!   (overflow ⇒ [`EmissionClaimError::SourceInvalid`]: budgets are
//!   daemon-supplied).
//!
//! - **Sizing (bound-or-split, GF-4b item 5).** The claims-leg projection
//!   is measured with the **production encoder** on **the** vin the
//!   assembly's content is returned from — built once with the
//!   cryptographic legs at their structural maxima (canonical-length
//!   pubkeys/sigs, [`MAX_BACKING_PROOF_BYTES`] proof, saturated depth) —
//!   a worst-case upper bound on the real vin's bytes, from the same
//!   write path, so no shadow size model can drift **and** the measured
//!   content is byte-identical to the emitted content (one construction
//!   site, [`claims_vin`]). Over budget ⇒ pop the youngest epoch
//!   (oldest-first retention mirrors the batch cap's
//!   never-strand-a-savable-epoch order) and re-measure; a single epoch
//!   alone over budget refuses
//!   [`EmissionClaimError::SizeBoundExceeded`]. The budget is a
//!   parameter; [`super::emission_budget::EMISSION_CLAIMS_SIZE_BUDGET`] is the documented
//!   default, derived from the **binding** relay bound — the per-tx
//!   weight limit ([`shekyl_wire::transaction::TX_WEIGHT_LIMIT`]) — never
//!   `MAX_TX_SIZE` (the 1 MB parse cap): a batch bounded against the
//!   parse cap could pass assembly and the step-7 self-check (which
//!   checks no size) yet be permanently unsubmittable at the mempool,
//!   re-assembled identically on every retry until the window's rewards
//!   expire.
//!
//! ## Step 7 — the build-time self-check
//!
//! [`self_check_claims`] runs the **landed consensus verifier**
//! ([`emission_vin_verify_claims`] — the literal function, never a
//! mirror) over the assembled vin and the same decoded source the
//! assembly consumed (§7.3 decode-locus pin: a self-check over a copy
//! tests the copy). A builder/verifier disagreement is a bug surfaced
//! loudly at build time, never a mempool rejection to diagnose post-hoc
//! — the differential test made a production invariant (M1's
//! walk-vs-counter idiom applied to assembly).
//!
//! The verify-context height is the source's gather tip
//! (`chain_height`, a block count — i.e. the next block's height, the
//! earliest the assembled tx could be included at), so the self-check
//! proves the batch verifies **for next-block inclusion**. The settled
//! operand the window verdicts consume is decode-enforced equal to
//! `settlement_epoch_at_height(chain_height)` (PR 1), so the derivation's
//! boundaries and the self-check's recomputed boundaries provably share
//! one basis.
//!
//! The window and finalization checks use the same schedule as the verifier.
//! The 15-epoch batch is selected oldest first so epochs nearest expiry go first.

use shekyl_archival_retention::{
    claimed_epochs_contains, emission_vin_verify_claims, epoch_close_height,
    epoch_is_claim_expired, epoch_is_not_settled, persona_served_work, ArchivalRewardEmissionVin,
    EmissionVerifyContext, EmissionWireError, HoldingsDescriptor, MembershipOnlyBacking,
    PersonaEpochView, PersonaServedWork, SettlementSchedule, ShardWorkEntry, WorkEpochClaim,
    MAX_BACKING_PROOF_BYTES, MAX_SETTLEMENT_EPOCHS_PER_EMISSION,
};
use shekyl_crypto_pq::multisig::{SINGLE_KEY_CANONICAL_LEN, SINGLE_SIG_CANONICAL_LEN};
use tracing::error;

use super::emission_source::{BondContext, EmissionClaimSource};

// The compiled-constants bound behind the conversion guard's structural-
// unreachability claim (module doc): an honest recompute through
// `verify_view` satisfies `scarcity_micro ≤ WORK_MICRO_PER_MILLI ·
// (WORK_MILLI_SCALE + weight)` (age is depth-fraction-bounded to
// `WORK_MILLI_SCALE`, so `g ≤ WORK_MILLI_SCALE + weight`, and `r_market ≥ 1`
// for a nonzero term makes `scarcity_micro = floor(WORK_MICRO_PER_MILLI · g /
// r) ≤ WORK_MICRO_PER_MILLI · g`). A weight bump that could cross the wire
// field's width must fail this build, not silently arm the runtime refusal.
//
// Evaluated in `u128`: every operand is a **config-generated** `u64`, so the
// drift this guard exists to catch is precisely the drift that could overflow a
// `u64` product first — and a const-eval overflow reports "attempt to compute …
// which would overflow" instead of the message below, i.e. the guard would fail
// to explain itself exactly when it fires. `u128` cannot overflow from `u64`
// operands, so the diagnostic is preserved for any value the config can produce.
//
// The age weight is a field of `ArchivalParams`, so the check is that set's:
// `ArchivalParams::validate` refuses a weight whose scarcity could cross the
// `u32` wire field (`AgeWeightPastWireField`), and the shipped set is
// const-asserted to pass it.

/// Builder refusals (CB-5 taxonomy, the arms this module constructs).
///
/// A persona without its claim pair is not refused here: that is the
/// selection-time refusal `backing_set::PersonaPairError`, raised by
/// `BackingSet::designate_pair` upstream of claim gathering.
#[derive(Debug, thiserror::Error)]
pub enum EmissionClaimError {
    /// Nothing claimable — an **idle state, not an error** (rule 82 /
    /// CB-5): every window epoch was skipped (zero share, expired,
    /// already claimed, not settled, pre-join, no close row) or the daemon
    /// has no bond record for `P`. Cause-blind by construction: the
    /// refusal carries no per-epoch reasons (the [`EpochSkip`] diagnostics
    /// ride the `Ok` path only, and `ZeroShare` is itself one verdict for
    /// all zero causes).
    ///
    /// `read_in` is the settlement epoch of the chain state the source was
    /// read at (its `current_settled_epoch`): the claims-first evidence an
    /// idle evaluation records is of that state, not of the wallet's tip.
    #[error("no claimable epochs")]
    NoClaimableEpochs {
        /// The source's `current_settled_epoch`.
        read_in: u64,
    },
    /// The daemon's gather rows are internally inconsistent (a credit
    /// pair or the claimant index references outside the bond/shard
    /// arrays; duplicate credited shards; an id-resolved recompute that
    /// disagrees with the pair-indexed accumulation; a reward sum
    /// overflowing `u64`; a window epoch whose close height does not
    /// exist) — malformed input from an untrusted daemon, refused loudly
    /// (`44-decoding-untrusted-bytes.mdc`), never
    /// skipped-and-continued: a
    /// daemon that mis-serializes one epoch cannot be trusted for the
    /// window.
    #[error("epoch {epoch}: claim-source rows are internally inconsistent")]
    SourceInvalid { epoch: u64 },
    /// The recomputed per-shard scarcity does not fit the wire's `u32`
    /// field. The builder refuses at its own conversion site — never
    /// relying on the encoder's `ScarcityOverflow` to be saved
    /// downstream (module doc; structurally unreachable under the
    /// compiled constants, const-asserted above).
    #[error("epoch {epoch} shard {shard_id}: recomputed scarcity exceeds the u32 wire field")]
    ScarcityConversion { epoch: u64, shard_id: u64 },
    /// The whole candidate set is held because the claim's reward does not
    /// exceed its own fee — **a policy outcome, not a fault**
    /// (`ENGINE_CADENCE_DRIVER.md` §4 value-defer: claiming rewards worth
    /// less than the claim's fee converts a zero into a negative). The hold
    /// is all-or-nothing by construction — one claim tx carries every kept
    /// epoch, so the fee gates the kept set's reward, never a per-epoch cut
    /// — which is why deferral surfaces as this
    /// typed refusal rather than an [`AssembledClaims`] field: an
    /// all-deferred assembly has no vin to build (an empty claims leg is
    /// unrepresentable on the wire).
    ///
    /// Carries `(epoch, reward)` per held epoch so the cadence driver's
    /// claim leg can both re-evaluate the accumulated set next close and
    /// price a later forfeit honestly (the expired epoch's reward is no
    /// longer derivable once the window drops it).
    #[error(
        "claim value-deferred: the claim's reward {total_reward} across {} held epoch(s) does \
         not exceed its own fee {fee}; holding until the accumulated set does",
        value_deferred.len()
    )]
    ValueDeferred {
        /// `(settlement_epoch, recomputed reward)` per held epoch, in
        /// window order — the §4 `value_deferred` surface.
        value_deferred: Vec<(u64, u64)>,
        /// `checked_add` Σ of the rewards the claim would carry (the epochs
        /// the size bound keeps), not above its fee.
        total_reward: u64,
        /// The claim's own fee at the current rate, which the reward did not
        /// exceed.
        fee: u64,
        /// The settlement epoch of the chain state the source was read at
        /// (its `current_settled_epoch`).
        read_in: u64,
    },
    /// A single epoch's claim alone exceeds the claims-leg size budget —
    /// nothing further to split (§2 step 5 bound-or-split's terminal
    /// refusal).
    #[error("epoch {epoch}: single-epoch claim ({projected} B) exceeds budget ({budget} B)")]
    SizeBoundExceeded {
        epoch: u64,
        projected: usize,
        budget: usize,
    },
    /// The builder-constructed claims rows violate a wire structural
    /// invariant (e.g. more credited shards than
    /// [`shekyl_archival_retention::bond_wire::MAX_HOLDINGS_SHARDS`]) —
    /// surfaced by the production encoder during the sizing measurement,
    /// refused before any vin leaves the builder.
    #[error("claims rows unencodable: {0}")]
    RowsUnencodable(#[source] EmissionWireError),
    /// The assembled vin failed the landed consensus verifier (§2 step 7)
    /// — a builder/verifier disagreement, i.e. a bug, surfaced loudly at
    /// build time rather than as a mempool rejection to diagnose post-hoc.
    ///
    /// **Cause-blind by construction (CB-5 builder pin):** a unit variant,
    /// no operand — "self-check failed on operand X" would leak which
    /// operand the daemon mis-sourced, an observable a lying daemon could
    /// farm. The verifier's rejection is logged locally only (module doc
    /// "Step 7").
    #[error("assembled claim failed the build-time self-check")]
    SelfCheckFailed,
    /// The kept claims' emission input does not encode as an `Input`
    /// (its canonical bytes exceed what the input's length prefix carries)
    /// — refused before the claim is priced or proved.
    #[error("the claim's emission input does not encode")]
    EmissionInputUnencodable,
    /// The claim's own fee could not be priced: the fee snapshot was
    /// refused, or the fee does not fit. Nothing was proved.
    #[error("the claim's own fee: {0}")]
    Unpriceable(#[source] super::fee_policy::FeeEstimatorError),
    /// The built claim's weight is not the weight its shape predicted, the
    /// weight its fee was priced on — a defect in the weight model or the
    /// assembly, refused before any bytes leave the builder (the fee would
    /// not be the claim's own).
    #[error("the built claim weighs {built} bytes; its shape predicted {predicted}")]
    WeightMispredicted {
        /// The weight the fee was priced on.
        predicted: usize,
        /// The built transaction's weight.
        built: usize,
    },
}

/// Why a window epoch was not selected by the derivation — **local
/// diagnostics**, never a transport operand or an observable refusal
/// payload (CB-5: the claim query is cause-blind; nothing derived from
/// these verdicts may shape daemon-visible behavior).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpochSkip {
    /// `E ≥ current_settled_epoch` ([`epoch_is_not_settled`] — the connect
    /// predicate's `NotSettled`).
    NotSettled,
    /// `E` fell below the claim window floor ([`epoch_is_claim_expired`] —
    /// the connect predicate's `Expired`).
    WindowExpired,
    /// `E` is already in the bond record's claimed set
    /// ([`claimed_epochs_contains`] — the connect predicate's dedup
    /// verdict).
    AlreadyClaimed,
    /// Settled by the connect window but not yet finalized for
    /// next-block inclusion: `chain_height ≤ h_close(E)` — verify's
    /// step-1 strict predicate, which admits `E` exactly one count
    /// after the connect window does (module doc "Step 7"). Fires only
    /// at `chain_height == h_close(E)` (the equality count); the epoch
    /// is claimable one block later. Named after verify's
    /// `EpochNotFinalized` rejection, whose predicate this consumes.
    NotFinalized,
    /// The recomputed share is zero. **One verdict for every zero cause**
    /// (gated, no serve credit, floored) — see the module doc's
    /// cause-blindness section.
    ZeroShare,
    /// Claimable, but the batch already holds
    /// [`MAX_SETTLEMENT_EPOCHS_PER_EMISSION`] older epochs — deferred to
    /// the next claim tx (§6.6 F4 drain-vs-batch: `W = 26`, batch 15, so
    /// a full backlog drains in two txs before anything expires).
    BatchDeferred,
}

/// One claimable epoch: every boundary verdict passed and the recomputed
/// share is strictly positive.
///
/// Carries the admitting evaluation's outputs — the canonical work-claim
/// row and the recomputed share — built in the same scope that admitted
/// the epoch (single-evaluator discipline: the row can never pair with a
/// different evaluation, and no later step re-indexes the source it came
/// from).
#[derive(Debug, Clone)]
pub struct ClaimableEpoch {
    /// The claimed `E`.
    pub settlement_epoch: u64,
    /// The canonical work-claim row (module doc "Canonical row form"),
    /// built from the admitting evaluation's per-shard terms.
    pub claim: WorkEpochClaim,
    /// `P`'s recomputed reward share — strictly positive (the §2.3 wire
    /// positivity predicate is the claimability predicate), byte-exactly
    /// what verify's step 5 recomputes ([`shekyl_archival_retention::reward_share_floor`]'s
    /// `reward` — the literal shared function).
    pub reward: u64,
}

/// Step-1 output: the selected batch plus per-epoch skip diagnostics.
///
/// Borrows the source's bond context (`'src`), so a stale batch cannot be
/// paired with a refetched source: PR-3's staleness/retry path must
/// re-derive after every refetch — the type makes the stale pairing
/// unrepresentable (a refusal at compile time, not a panic or a
/// mis-assembly at run time).
#[derive(Debug)]
pub struct ClaimableEpochs<'src> {
    /// The claim context the batch was derived against — the assembly
    /// copies the holdings descriptor by value from here (§5.3/§6.4.1:
    /// verify demands record equality; the builder never recomputes a
    /// descriptor).
    pub bond: &'src BondContext,
    /// Strictly increasing (window order), `1..=15` entries.
    pub claimable: Vec<ClaimableEpoch>,
    /// Local diagnostics for every window epoch **not** selected, in
    /// window order. See [`EpochSkip`]'s observability caveat.
    pub skipped: Vec<(u64, EpochSkip)>,
    /// The source's `current_settled_epoch`: the settlement epoch of the
    /// chain state the batch was derived from.
    pub read_in: u64,
}

/// §2 step 1 — derive the claimable-epoch batch from a decoded claim
/// source.
///
/// Per window epoch, in ascending (window) order:
///
/// Check window, dedup and finalization before pricing each member's view.
/// Keep epochs with a positive reward and construct their entries from that same work.
///
/// Selection is oldest-first (window order) up to
/// [`MAX_SETTLEMENT_EPOCHS_PER_EMISSION`]; younger claimable epochs
/// beyond the cap defer to the next claim tx ([`EpochSkip::BatchDeferred`]).
/// Oldest-first is load-bearing: the oldest epochs are nearest the
/// expiry floor, so deferral never pushes an epoch out of the window
/// that a different order could have saved.
///
/// Refuses [`EmissionClaimError::NoClaimableEpochs`] when the batch is
/// empty (including the no-bond-record case — an idle state, not an
/// error) and [`EmissionClaimError::SourceInvalid`] on internally
/// inconsistent gather rows.
pub fn derive_claimable_epochs(
    source: &EmissionClaimSource,
) -> Result<ClaimableEpochs<'_>, EmissionClaimError> {
    let read_in = source.current_settled_epoch;
    let Some(bond) = source.bond.as_ref() else {
        return Err(EmissionClaimError::NoClaimableEpochs { read_in });
    };

    let mut claimable: Vec<ClaimableEpoch> = Vec::new();
    let mut skipped: Vec<(u64, EpochSkip)> = Vec::new();

    for snap in &source.epochs {
        let epoch = snap.epoch.to_raw();

        // Boundary verdicts — the read-only predicates (module doc), in
        // the connect mutator's check order; no inline boundary
        // arithmetic.
        if epoch_is_not_settled(epoch, source.current_settled_epoch) {
            skipped.push((epoch, EpochSkip::NotSettled));
            continue;
        }
        if epoch_is_claim_expired(
            epoch,
            source.current_settled_epoch,
            shekyl_archival_retention::archival_params(),
        ) {
            skipped.push((epoch, EpochSkip::WindowExpired));
            continue;
        }
        if claimed_epochs_contains(&bond.claimed_settlement_epochs, epoch) {
            skipped.push((epoch, EpochSkip::AlreadyClaimed));
            continue;
        }
        // Verify's step-1 strict finalization at the earliest inclusion
        // height — consumed via the same `epoch_close_height` the verify
        // body calls (never inline arithmetic). The connect window admits
        // `E` one count before verify accepts it (module doc "Step 7"), so
        // the equality count defers one block. A window epoch with no
        // close height at all (`(E+1)·SEB` overflows u64) cannot come from
        // an honest daemon — the decode invariant pins `E < settled =
        // settlement_epoch_at_height(chain_height)`, which bounds
        // `h_close(E) ≤ chain_height` — so refuse loudly rather than defer
        // as transiently not-finalized (fail-closed on untrusted input).
        let Some(h_close) = epoch_close_height(epoch) else {
            return Err(EmissionClaimError::SourceInvalid { epoch });
        };
        // Verify's operand is the block carrying the tx; assembled now,
        // that is the chain count's next height (`ChainCount::next_height`
        // — the typed form of "the count IS the earliest inclusion height").
        if source.chain_height.next_height().to_raw() <= h_close {
            skipped.push((epoch, EpochSkip::NotFinalized));
            continue;
        }

        let work = persona_served_work(&snap.work_inputs(SettlementSchedule::effective()));
        let reward = snap
            .reward_for(work.work_milli)
            .map_err(|_| EmissionClaimError::SourceInvalid { epoch })?
            .to_raw();
        if reward == 0 {
            skipped.push((epoch, EpochSkip::ZeroShare));
            continue;
        }

        // Batch cap — deliberately *after* the share recompute: every
        // window epoch gets the full loud validation of the untrusted
        // gather (a malformed over-cap epoch is `SourceInvalid` now, not
        // on the next claim tx), and `BatchDeferred` keeps its documented
        // meaning — "claimable, deferred" — which a hoisted check would
        // dilute to "unevaluated". The discarded recomputes are bounded
        // (≤ `W − 15` epochs per derivation).
        if claimable.len() == MAX_SETTLEMENT_EPOCHS_PER_EMISSION {
            skipped.push((epoch, EpochSkip::BatchDeferred));
            continue;
        }

        let claim = work_epoch_claim(snap, work)?;
        claimable.push(ClaimableEpoch {
            settlement_epoch: epoch,
            claim,
            reward,
        });
    }

    if claimable.is_empty() {
        return Err(EmissionClaimError::NoClaimableEpochs { read_in });
    }
    Ok(ClaimableEpochs {
        bond,
        claimable,
        skipped,
        read_in,
    })
}

/// Steps 2 + 5 output: the vin's claims-side content, aligned per epoch,
/// plus the by-value holdings copy and the size-deferral diagnostics.
///
/// The PR-3 `StakeEngine` handler completes the vin around this (backing
/// selection, dual auth) and runs the step-7 self-check on the whole.
#[derive(Debug)]
pub struct AssembledClaims {
    /// Strictly increasing (window order) — the vin's `settlement_epochs`.
    pub settlement_epochs: Vec<u64>,
    /// Per-epoch canonical work-claim rows, aligned with
    /// `settlement_epochs` (module doc: credited shards only, sorted by
    /// `shard_id`, `serve_credit_bit = true`).
    pub work_claim: Vec<WorkEpochClaim>,
    /// Per-epoch recomputed shares, aligned — verbatim the derivation's
    /// rewards (the builder never invents an amount), strictly positive.
    pub reward_amount_plain: Vec<u64>,
    /// The bond record's holdings descriptor, copied **by value**
    /// (§5.3/§6.4.1: verify demands record equality; the builder never
    /// recomputes a descriptor).
    pub holdings: HoldingsDescriptor,
    /// `checked_add` sum of `reward_amount_plain` — the mint the PR-3
    /// reward-vout construction distributes.
    pub total_reward: u64,
    /// Epochs dropped by the size bound, in window order (the verdict is
    /// definitionally "size-deferred", so only the epoch rides here) —
    /// deferred to the next claim tx; same observability caveat as
    /// [`ClaimableEpochs::skipped`].
    pub size_deferred: Vec<u64>,
}

/// §2 steps 2 + 5 — assemble the claims-side vin content from the derived
/// batch (module doc: canonical row form, rewards, and the bound-or-split
/// size discipline).
///
/// Consumes the derivation's own evaluation (rows and rewards ride
/// [`ClaimableEpoch`]) — single-evaluator discipline: assembly never
/// re-runs the recompute it was admitted on. The `'src` borrow on
/// `derived` ties the batch to the source it was derived from, so a
/// refetched source cannot be paired with a stale batch.
///
/// `claims_size_budget` is the claims-leg byte bound
/// ([`super::emission_budget::EMISSION_CLAIMS_SIZE_BUDGET`] is the documented default; the
/// parameter exists so the bound is testable at exact boundaries).
///
/// The value gate is not applied here: the claim's own fee is priced on the
/// kept set's weight, so the caller sizes first, prices the claim, then
/// gates it ([`hold_below_own_fee`]).
pub fn size_claims(
    derived: &ClaimableEpochs<'_>,
    claims_size_budget: usize,
) -> Result<AssembledClaims, EmissionClaimError> {
    debug_assert!(
        !derived.claimable.is_empty(),
        "derive_claimable_epochs never returns an empty batch"
    );

    // Step 5 sizing — bound or split (GF-4b item 5) over **one** vin
    // ([`claims_vin`], the single construction site), built once with the
    // cryptographic legs at their structural maxima and measured by the
    // production encoder (module doc "Sizing"). While over budget, pop the
    // youngest epoch off the same vin and re-measure; refuse when one
    // epoch alone cannot fit.
    let mut vin = claims_vin(
        derived.bond.holdings.clone(),
        derived
            .claimable
            .iter()
            .map(|c| c.settlement_epoch)
            .collect(),
        derived.claimable.iter().map(|c| c.claim.clone()).collect(),
        derived.claimable.iter().map(|c| c.reward).collect(),
        MAX_BACKING_PROOF_BYTES,
        u8::MAX,
    );
    let mut size_deferred: Vec<u64> = Vec::new();
    loop {
        let projected = vin
            .serialize()
            .map_err(EmissionClaimError::RowsUnencodable)?
            .len();
        if projected <= claims_size_budget {
            break;
        }
        if vin.settlement_epochs.len() == 1 {
            return Err(EmissionClaimError::SizeBoundExceeded {
                epoch: vin.settlement_epochs[0],
                projected,
                budget: claims_size_budget,
            });
        }
        let epoch = vin.settlement_epochs.pop().expect("len > 1 checked above");
        vin.work_claim.pop();
        vin.reward_amount_plain.pop();
        size_deferred.push(epoch);
    }
    // Popped youngest-first; report in window order.
    size_deferred.reverse();

    // Step 5 rewards — verbatim derivation shares; the batch total is
    // checked (budgets are daemon-supplied; an overflowing sum is
    // malformed source, not arithmetic to saturate through).
    let mut total_reward: u64 = 0;
    for (&epoch, &reward) in vin
        .settlement_epochs
        .iter()
        .zip(vin.reward_amount_plain.iter())
    {
        total_reward = total_reward
            .checked_add(reward)
            .ok_or(EmissionClaimError::SourceInvalid { epoch })?;
    }

    // The emitted content is moved out of the measured vin itself: the
    // bytes bounded above are byte-identical to the content PR-3 completes
    // and submits.
    Ok(AssembledClaims {
        settlement_epochs: vin.settlement_epochs,
        work_claim: vin.work_claim,
        reward_amount_plain: vin.reward_amount_plain,
        holdings: vin.holdings,
        total_reward,
        size_deferred,
    })
}

/// The value gate (`ENGINE_CADENCE_DRIVER.md` §4): the kept set's reward
/// exceeds `fee`, the claim's own fee at the current rate priced on its own
/// weight, or every candidate holds — the size-deferred epochs too, since
/// nothing is claimed this close ([`EmissionClaimError::ValueDeferred`]).
/// All-or-nothing: one claim tx carries the kept set, and a claim that pays
/// as much in fee as it claims is never made. **Strictly**: the claim pays
/// its fee from the mint (`MARKET_STAKE_ENTRY.md` SL-D13), so a reward
/// equal to the fee would leave a zero public output, which `CEN-H22`
/// refuses (exactly one loud output). Deterministic by construction:
/// the same derived set and fee produce the same decision on every wallet
/// (the §4 uniformity claim — policy, not timing).
pub fn hold_below_own_fee(
    derived: &ClaimableEpochs<'_>,
    claims: &AssembledClaims,
    fee: u64,
) -> Result<(), EmissionClaimError> {
    if claims.total_reward <= fee {
        return Err(EmissionClaimError::ValueDeferred {
            value_deferred: derived
                .claimable
                .iter()
                .map(|c| (c.settlement_epoch, c.reward))
                .collect(),
            total_reward: claims.total_reward,
            fee,
            read_in: derived.read_in,
        });
    }
    Ok(())
}

/// The wire length of the emission input the kept `claims` complete into at
/// `layers`, as [`Input::write`](shekyl_wire::Input::write) emits it, before
/// any proof or signature exists: [`claims_vin`] (the one construction site)
/// with the membership-only backing proof at its exact length for one input
/// at `layers`, the depth byte, and every key and signature at its canonical
/// length. The claim is priced on it before anything is proved; the handler
/// checks the built transaction's weight against the prediction.
pub(crate) fn emission_input_len(
    claims: &AssembledClaims,
    layers: shekyl_curve_generators::ProofLayers,
) -> Result<usize, EmissionClaimError> {
    let vin = claims_vin(
        claims.holdings.clone(),
        claims.settlement_epochs.clone(),
        claims.work_claim.clone(),
        claims.reward_amount_plain.clone(),
        shekyl_fcmp_proofs::FcmpMembershipOnly::proof_size(1, usize::from(layers.get())),
        layers.get(),
    );
    let canonical_bytes = vin
        .serialize()
        .map_err(EmissionClaimError::RowsUnencodable)?;
    shekyl_wire::Input::ArchivalRewardEmission { canonical_bytes }
        .serialized_len()
        .ok_or(EmissionClaimError::EmissionInputUnencodable)
}

/// Encode one entry per Served shard, checking the wire's scarcity width.
fn work_epoch_claim(
    view: &PersonaEpochView,
    work: PersonaServedWork,
) -> Result<WorkEpochClaim, EmissionClaimError> {
    let epoch = view.epoch.to_raw();
    let shard_entries = view
        .shards
        .iter()
        .zip(work.shard_micro)
        .map(|(served, micro)| {
            let shard_id = served.shard.to_raw();
            Ok(ShardWorkEntry {
                shard_id,
                serve_credit_bit: true,
                scarcity_micro: u32::try_from(micro)
                    .map_err(|_| EmissionClaimError::ScarcityConversion { epoch, shard_id })?,
            })
        })
        .collect::<Result<_, EmissionClaimError>>()?;
    Ok(WorkEpochClaim {
        epoch,
        shard_entries,
    })
}

/// **The** builder vin construction site: the assembled claims content
/// inside a vin whose cryptographic legs are zeroed at caller-chosen
/// sizes. The sizing measurement uses the structural maxima
/// ([`MAX_BACKING_PROOF_BYTES`], saturated depth) for a worst-case bound;
/// the KATs' self-check vins use minimal legs (`validate()` pins the real
/// legs to the same canonical key/sig lengths used here, proof excepted,
/// which is `≤` the maximum). One constructor means the measured content,
/// the emitted content, and the KAT-verified content cannot drift.
fn claims_vin(
    holdings: HoldingsDescriptor,
    settlement_epochs: Vec<u64>,
    work_claim: Vec<WorkEpochClaim>,
    reward_amount_plain: Vec<u64>,
    proof_len: usize,
    tree_depth: u8,
) -> ArchivalRewardEmissionVin {
    ArchivalRewardEmissionVin {
        p_pubkey: vec![0; SINGLE_KEY_CANONICAL_LEN],
        holdings,
        settlement_epochs,
        work_claim,
        backing: MembershipOnlyBacking {
            proof: vec![0; proof_len],
            pseudo_out: [0; 32],
            backing_pubkey: vec![0; SINGLE_KEY_CANONICAL_LEN],
            tree_depth,
        },
        reward_amount_plain,
        auth_backing: vec![0; SINGLE_SIG_CANONICAL_LEN],
        auth_claim: vec![0; SINGLE_SIG_CANONICAL_LEN],
    }
}

/// §2 step 7 — the build-time self-check: run the **landed consensus
/// verifier** ([`emission_vin_verify_claims`], never a mirror) over the
/// assembled vin and the same decoded source the assembly consumed
/// (module doc "Step 7"; §7.3 decode-locus pin).
///
/// PR-3's handler calls this on the **completed** vin (real backing and
/// auth legs). The claims verifier reads those fields only through
/// `validate()`'s shape pins — never their content — so this module's
/// KATs drive it with canonical-length dummies (coverage boundary,
/// module doc).
///
/// `vout_reward_sum` is Σ of the tx's reward-vout `amount_plain`s — the
/// caller passes the sum of the vouts it **actually constructed**, so
/// verify's loud inflation compare bites on the real tx rather than on
/// the vin's own amounts echoed back. `fee` is the tx's fee: the claim pays
/// it from the mint (`MARKET_STAKE_ENTRY.md` SL-D13), so step 5 compares
/// the rewards with `vout_reward_sum + fee`.
///
/// Refuses [`EmissionClaimError::SelfCheckFailed`], cause-blind: the
/// verifier's rejection (and a caller-side pairing bug — a vin epoch or
/// bond record missing from the source, which forecloses even marshaling
/// the verify call) is logged locally only.
pub fn self_check_claims(
    source: &EmissionClaimSource,
    vin: &ArchivalRewardEmissionVin,
    vout_reward_sum: u64,
    fee: u64,
) -> Result<(), EmissionClaimError> {
    let Some(bond) = source.bond.as_ref() else {
        // An assembled vin implies its own source carried a bond record, so
        // a missing record here is a caller pairing bug (e.g. a refetched
        // source whose record vanished) — refused blind, never panicked.
        error!("step-7 self-check: no bond record in the paired source");
        return Err(EmissionClaimError::SelfCheckFailed);
    };

    // Marshal one frozen snapshot per claimed epoch, in vin order — the
    // same 1:1 alignment the consensus dispatch hands the verifier.
    let mut snaps: Vec<&PersonaEpochView> = Vec::with_capacity(vin.settlement_epochs.len());
    for &epoch in &vin.settlement_epochs {
        match source.epochs.iter().find(|s| s.epoch.to_raw() == epoch) {
            Some(snap) => snaps.push(snap),
            None => {
                error!(
                    epoch,
                    "step-7 self-check: claimed epoch missing from the decoded source"
                );
                return Err(EmissionClaimError::SelfCheckFailed);
            }
        }
    }
    // The gather tip is the verify-context height (module doc "Step 7":
    // `chain_height.next_height()` is the earliest inclusion height, and
    // the exact operand the daemon derived `current_settled_epoch` from).
    let ctx = EmissionVerifyContext {
        current_block_height: source.chain_height.next_height().to_raw(),
        bond: Some(bond.record()),
        vout_reward_sum,
        fee,
    };
    match emission_vin_verify_claims(vin, &ctx, &snaps) {
        Ok(_claims_verified) => Ok(()),
        Err(verify_err) => {
            // Log-local, refuse-blind (CB-5): the rejection detail never
            // rides the surfaced error.
            error!(%verify_err, "step-7 self-check: the landed verifier refused the assembled vin");
            Err(EmissionClaimError::SelfCheckFailed)
        }
    }
}

/// Shared emission-source KAT fixtures, built from [`EMISSION_KAT_SHAPE`] —
/// the same shape the consensus verify KATs
/// (`shekyl-archival-retention/tests/emission_verify_kat.rs`) pin, so every
/// differential half (this module's derivation/assembly KATs and the C-4
/// `AssembleEmissionClaim` handler KATs in `stake_engine.rs`) exercises one
/// fixture rather than growing a second source shape that can drift.
#[cfg(test)]
pub(crate) mod test_fixtures;

#[cfg(test)]
#[path = "emission_claim_tests.rs"]
mod tests;
