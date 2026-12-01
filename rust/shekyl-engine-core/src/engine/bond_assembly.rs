// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! WI-2 — production bond assembly (`ARCHIVAL_BOND_WI2_ASSEMBLY.md` §3.2–§3.3).
//!
//! This module is the **P-1 provenance boundary** (SP-T4 §3.1.1 pin P-1):
//! [`PBoundBytes`] lives here and its constructor is private to the module, so
//! possession of a `PBoundBytes` is proof the bytes came out of this module's
//! assemble/finalize path (or its [`PBoundBytes::from_pending`] re-lift of a
//! record this path previously sealed). No re-wrap site exists anywhere else.
//!
//! The module carries the Engine-side **public** halves of WI-2:
//!
//! - **D-A2 funding sweep** ([`sweep_funding_outputs`]): deterministic
//!   oldest-first consumption of the assembling persona's **entire**
//!   unreserved spendable slice of the sealed [`PFundingOutputRecord`] set
//!   (GF-4b sweep semantics, `ARCHIVAL_GF4B_BACKING_LINEAGE.md` §3.1 —
//!   subset selection ceased to exist with the rename).
//! - The **error surface** ([`BondAssemblyError`]) for the assemble path's
//!   named failure modes (§3.6, rule 82).
//!
//! The actor-side halves (P spend-bundle derivation, single-sourced vin
//! build + prefix assembly, proving, PQC auth completion, the `PBoundBytes`
//! mint) build on these types; secrets never appear in this module's Engine
//! surface (rule 36).

use shekyl_archival_bond_builder::bond_post_input;
use shekyl_archival_retention::bond_wire::ArchivalBondPostVin;
use shekyl_archival_retention::BondKind;
use shekyl_engine_state::pending_post_block::PendingBondPost;
use shekyl_engine_state::pscan_state::PFundingOutputRecord;
use shekyl_tx_builder::{encode_final_tx, LeafEntry, WireEncodeInput};
use shekyl_types::{BlockHeight, GlobalOutputIndex, PCanonicalId, PSlot};
use shekyl_units::AtomicUnits;
use shekyl_wire::Input;

use super::pscan::pending_store::Covered;

// ---------------------------------------------------------------------------
// PBoundBytes — the byte↔persona pairing, minted only here (pin P-1)
// ---------------------------------------------------------------------------

/// Bytes read back from the pending store while a save of it confirmed in
/// this process covered them.
///
/// The field is private. [`PBoundBytes::from_pending`] is the constructor,
/// and it takes the store's [`Covered`] witness, so a fresh assembly cannot
/// claim this one, and a record read back from an uncovered store cannot be
/// sent (Rick, 2026-11-19).
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct LoadedSeal {
    bound: PBoundBytes,
}

impl LoadedSeal {
    /// The sealed pairing.
    #[cfg(test)]
    pub(crate) fn as_bound(&self) -> &PBoundBytes {
        &self.bound
    }

    /// The persona these bytes are bound to.
    pub(crate) fn persona(&self) -> &PCanonicalId {
        self.bound.persona()
    }

    /// The stored transaction bytes.
    #[cfg(test)]
    pub(crate) fn bytes(&self) -> &[u8] {
        self.bound.bytes()
    }

    /// Consume into the raw bytes. [`DurableTxBytes::from_loaded_seal`](super::dispatch_durability::DurableTxBytes::from_loaded_seal)
    /// is the production caller.
    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.bound.into_bytes()
    }
}

impl std::fmt::Debug for LoadedSeal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LoadedSeal(<redacted>)")
    }
}

/// `P`-bound transaction bytes — the byte↔persona pairing carried as a value
/// (`ARCHIVAL_BOND_2D2_SP_T4_BROADCAST.md` §3.1 part 4).
///
/// [`BroadcastSubmitter::submit_bound`](crate::engine::transaction_submitter::BroadcastSubmitter::submit_bound) accepts a [`BoundForSend`](super::transaction_submitter::BoundForSend)
/// built from this pairing and equality-checks the carried persona against
/// the submitter's constructor-bound persona, so `P1`'s bytes cannot ride
/// `P2`'s circuit. Full per-persona type branding is rejected (the persona
/// set is dynamic; rule-21 reopen in §3.1 part 4) — the pairing is a checked
/// value, not a type parameter.
///
/// A record read back from the pending store is a [`LoadedSeal`], not a
/// fresh value of this type. Only [`Self::from_pending`] constructs it.
///
/// **Provenance pins (§3.1.1 part 6), discharged here:**
///
/// - **P-1 — single mint site.** The constructor ([`Self::bind`]) is private
///   to this module: production bytes are minted exactly once, by the
///   assemble/finalize path, from the transaction it just encoded. The only
///   other production path is [`Self::from_pending`], which re-lifts a
///   [`PendingBondPost`] this module previously sealed. Tests use
///   `Self::bind_for_test`.
/// - **P-2 — retries re-send the stored value.** The pending record persists
///   the pairing's fields (`persona`, `tx_bytes`); F31/watchdog resubmits
///   re-lift and re-send the stored bytes through the same `submit_bound`
///   choke path, never a re-encode.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct PBoundBytes {
    persona: PCanonicalId,
    bytes: Vec<u8>,
}

impl std::fmt::Debug for PBoundBytes {
    /// **Redacted on purpose** — the pairing *is* the persona↔transaction
    /// link; rendering it through a log / error / `{:?}` path is the
    /// off-chain correlation the firewall exists to prevent. (The persona id
    /// alone already truncates its own `Debug`; the pairing redacts wholesale.)
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PBoundBytes(<redacted persona-bound tx>)")
    }
}

impl PBoundBytes {
    /// Bind fully-assembled, signed transaction bytes to the persona they
    /// were built for. **Private to this module** (pin P-1): the only mint
    /// site is the assemble/finalize path.
    fn bind(persona: PCanonicalId, bytes: Vec<u8>) -> Self {
        Self { persona, bytes }
    }

    /// Re-lift a sealed [`PendingBondPost`] that was read from the pending
    /// store, under the store's [`Covered`] witness: a save of the store
    /// confirmed in this process covered the record when it was read. A
    /// fresh assembly does not construct a [`LoadedSeal`].
    pub(crate) fn from_pending(post: &PendingBondPost, _covered: Covered) -> LoadedSeal {
        LoadedSeal {
            bound: Self::bind(post.persona, post.tx_bytes.clone()),
        }
    }

    /// The persona these bytes are bound to.
    pub(crate) fn persona(&self) -> &PCanonicalId {
        &self.persona
    }

    /// The wire-encoded transaction bytes (read-only; dispatch consumes via
    /// [`Self::into_bytes`]).
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consume the pairing, yielding the bytes for a transport that has
    /// already passed the persona check (`submit_bound`'s post-check hand-off).
    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// Test-only constructor for exercising `submit_bound`'s pairing check
    /// without running the full assemble path. Never a production mint site.
    #[cfg(test)]
    pub(crate) fn bind_for_test(persona: PCanonicalId, bytes: Vec<u8>) -> Self {
        Self::bind(persona, bytes)
    }
}

// ---------------------------------------------------------------------------
// Errors (§3.6, rule 82): the `#[path]` sibling `bond_assembly_error.rs`
// ---------------------------------------------------------------------------

#[path = "bond_assembly_error.rs"]
mod assembly_error;
pub(crate) use assembly_error::BondAssemblyError;

// ---------------------------------------------------------------------------
// D-A2 — funding sweep (WI-2 §3.2 as amended by GF-4b §3.1)
// ---------------------------------------------------------------------------

/// Witness that durable removal of confirmed-spent funding records has
/// landed (`ARCHIVAL_GF4B_BACKING_LINEAGE.md` §3.2, GF4b-5 structural gate).
///
/// [`sweep_funding_outputs`] cannot be called without one. Load-bearing under
/// sweep semantics: **any single** stale spent record is in *every* subsequent
/// sweep, so one confirmed post would poison every later bond post for that
/// persona (daemon-rejected duplicate key image) unless pruning is live.
///
/// **The precondition holds — SP-R0 arm #1 landed the pruning** (disposition
/// D-1(a), `ARCHIVAL_BOND_SP_R0_PLAN.md` §2/§4): the arm-(c) spent-key-image
/// watch in `run_dual_extractor` and the prune-at-ingest in
/// `PScanAccrual::ingest` are **unconditional** in every production scan
/// step, and pre-genesis every wallet fresh-syncs from block 0 with the watch
/// on (D-2's airtight no-bump form) — so "the funding store durably prunes
/// spent records" holds for every wallet state that can exist.
/// [`arm1_watch_pruning_live`](Self::arm1_watch_pruning_live) is the **sole
/// production constructor**, and the witness **stays** (per the executed
/// rule-21 clause): any future build that removes or conditions the
/// watch/prune must first confront this type and its tripwire.
///
/// **Two named bounds on the attestation** (neither opens the poison):
///
/// - **Retired-persona window — deferred to arm #2.** A record whose owning
///   slot is not resident-**bonded** is unwatchable by construction (the keys
///   are wiped), so a spend scanned during a retired window is not observed
///   and sealed ranges never re-scan. Arm #2's retire-time atomic prune
///   (`docs/FOLLOWUPS.md`, SP-R0 arm #2) closes this by removing the
///   records *with* the persona. Until it lands, the sweep never reaches
///   such a record while retired (the sweep is scoped to the assembling —
///   resident-bonded — persona), and a re-bond of the same persona before
///   arm #2 is the tracked residual, not a silent one.
/// - **Quarantined records.** A record whose watch key-image derivation
///   fails deterministically is skipped from the watch (loudly), never
///   step-fatal. Sound because assemble re-derives the same bundle
///   (`derive_spend_parts`) and fails identically — a record the watch
///   cannot derive can never be swept into a bond post.
///
/// Reversion clause (rule 21, executed 2026-07-18 as disposition (a)): if the
/// watch or the prune is ever made conditional (feature-gated, posture-gated,
/// or skippable), the attestation below is void — the constructor must grow a
/// real precondition and this doc must be rewritten, not deleted.
pub(crate) struct SpentRecordsDurablyPruned {
    _sealed: (),
}

impl SpentRecordsDurablyPruned {
    /// The **sole production constructor** — minted by SP-R0 arm #1 (see the
    /// type docs for the soundness argument: unconditional watch + prune +
    /// pre-genesis fresh-sync). Callers are the production assemble/dispatch
    /// paths (bond orchestrator, claim orchestrator, claim-dispatch seam) via
    /// the activation round's entry.
    pub(crate) fn arm1_watch_pruning_live() -> Self {
        Self { _sealed: () }
    }

    /// Test-only mint — the only other constructor (KATs exercise the sweep
    /// through it without touring the scan path).
    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        Self { _sealed: () }
    }
}

/// The outcome of the D-A2 sweep: the consumed funding records (oldest-first
/// order preserved) and their exact sum.
///
/// **Invariant — `records` is non-empty.** [`sweep_funding_outputs`] is the
/// sole constructor and refuses a sweep that consumes nothing, so possession
/// of a `FundingSelection` is proof of ≥1 funding record. Callers rely on this
/// (the orchestrator indexes `paths[0]` after a length-equality check against
/// `records`); do not add a constructor that can bypass the refusal.
///
/// Redacted `Debug` via the contained records' own redaction; the struct adds
/// nothing renderable beyond the total, so it derives nothing.
pub(crate) struct FundingSelection {
    /// The swept records, in deterministic (oldest-first) order.
    pub records: Vec<PFundingOutputRecord>,
    /// Exact sum of the swept records' amounts.
    pub total: AtomicUnits,
}

/// D-A2 funding **sweep** (`ARCHIVAL_BOND_WI2_ASSEMBLY.md` §3.2 as amended by
/// `ARCHIVAL_GF4B_BACKING_LINEAGE.md` §3.1), Engine-side over public data
/// only. Consumes the assembling persona's **entire** unreserved spendable
/// eligible set — there is no way to express a subset:
///
/// 1. **Eligibility.** The sweep is scoped to `p_slot` — the assembling
///    persona's outputs only. This is load-bearing, not a filter of
///    convenience: the `AssembleBond` handler re-derives every input's spend
///    secrets with **one** persona's keys ([`derive_p_source_secrets_bundle`]
///    keyed on the handle's slot), so a record belonging to a *different*
///    bonded persona would derive a wrong key image and the daemon would reject
///    the post. The sealed set mixes every bonded persona's records
///    (`bonded_scan_inputs` slot-tags each), so the slot filter is what keeps
///    the sweep self-consistent with the single-persona derivation.
///    Every persisted record is already final (the pscan ingest horizon is
///    `tip − ARCHIVAL_REORG_DEPTH_BLOCKS`). Records whose `gindex` appears in
///    `reserved` — the union of live pending posts' reservation sets — are
///    excluded; the pending record is the single source of reservation truth.
///    Records whose `spendable_height` exceeds `reference_height` are
///    excluded (GF4b-6, §3.6): "consume everything" means everything
///    *spendable* — an immature record's leaf is absent from the curve tree,
///    so no membership proof exists and consuming it would deny bonding
///    until maturity, whether it arrived by ordinary fresh funding
///    (+`SPENDABLE_AGE`) or an adversarial coinbase-to-`P` (+60). Immature
///    records survive the sweep **by design** and join the next one.
///
/// [`derive_p_source_secrets_bundle`]: super::stake_engine::derive_p_source_secrets_bundle
/// 2. **Ramp.** If the swept total is below `required`, refuse with
///    [`BondAssemblyError::InsufficientFunding`].
/// 3. **Extent + order.** *All* eligible records, oldest-first
///    `(height, gindex)` — D-A2's determinism/auditability rationale survives
///    as the ordering of the swept input list. The early break at
///    `sum ≥ required` is gone: a subset selector leaves rung-3 funding
///    outputs alive in `P`'s spendable set, and GF-4b's structural-emptiness
///    claim ("nothing raw survives backing-eligible") rests on the bond
///    post consuming everything (§3.1's recorded argument; priority-2 binds
///    over assembly convenience). The change-split math absorbs the larger
///    remainder unchanged (`funding == change + fee + credit`).
///
/// `required` is `bond_floor(holdings) + fee`, computed by the caller with
/// checked arithmetic. `reference_height` is the sweep's spendability
/// anchor: the chain height the assemble path builds against (a record is in
/// the tree iff [`in_tree_at_reference`](shekyl_curve_tree::in_tree_at_reference)
/// holds for its `spendable_height`).
///
/// **Why the witness parameter (do not remove without the FOLLOWUP):**
/// `reserved` covers only *live pending posts*. A funding output spent by a
/// bond post that has since **confirmed** is un-reserved (its pending record
/// cleared) yet still present in `records` — nothing prunes
/// `funding_outputs` on spend today, and under sweep semantics such a record
/// is in **every** subsequent sweep, poisoning every later bond post for the
/// persona until durable removal lands. [`SpentRecordsDurablyPruned`] makes
/// that sequencing compile-enforced. See FOLLOWUPS "2d-1 WI-2 — durable
/// removal of SPENT funding outputs".
/// The count headroom every consumer of [`sweep_funding_outputs`] has:
/// [`shekyl_tx_builder::MAX_INPUTS`] **minus the one non-funding vin** each of
/// those transactions appends (CEN-I4 counts the whole `vin`).
///
/// This is the count cap, not the weight cap. A deep tree, or a heavy archival
/// vin, admits fewer funding spends. Callers pass that answer from
/// [`shekyl_tx_weight::max_spends_beside`]; the sweep never selects past this
/// headroom either. The drain does not take this constant: a drain is
/// transfer-shaped, so its selector caps at [`shekyl_tx_weight::max_buildable_inputs`].
pub(crate) const MAX_RETENTION_FUNDING_INPUTS: usize = shekyl_tx_builder::MAX_INPUTS - 1;

/// Funding spends beside one non-spend vin.
///
/// The count is at most [`MAX_RETENTION_FUNDING_INPUTS`]: the non-spend vin
/// occupies one of [`shekyl_tx_builder::MAX_INPUTS`]'s slots.
/// [`shekyl_tx_weight::max_spends_beside`] already returns a count inside
/// that, so construction is the only check. The sweep does not apply a
/// second cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FundingSpendLimit(usize);

impl FundingSpendLimit {
    /// The count cap: one slot reserved for the non-spend vin.
    pub const CAP: Self = Self(MAX_RETENTION_FUNDING_INPUTS);

    /// `count` when it is within [`Self::CAP`].
    #[must_use]
    pub const fn within_cap(count: usize) -> Option<Self> {
        if count <= MAX_RETENTION_FUNDING_INPUTS {
            Some(Self(count))
        } else {
            None
        }
    }

    /// The count.
    #[must_use]
    pub const fn get(self) -> usize {
        self.0
    }
}

const _: () = assert!(
    FundingSpendLimit::CAP.get() + 1 == shekyl_tx_builder::MAX_INPUTS,
    "the retention headroom is the input cap minus the one non-spend vin"
);

/// How many funding spends fit beside this bond-post vin at `depth`.
///
/// The vin length is [`shekyl_wire::transaction::bond_post_input_len`]: the
/// writer's own bytes, with the amount varints at their widest, so the
/// selection cannot be pushed over CEN-H3 by the amounts it computes.
/// `None` when `depth` is not a spend depth.
#[must_use]
pub(crate) fn bond_funding_limit(
    depth: u8,
    kind: shekyl_wire::transaction::BondInputKind,
    holdings: &shekyl_archival_retention::HoldingsDescriptor,
) -> Option<FundingSpendLimit> {
    use shekyl_archival_retention::HoldingsKind;
    use shekyl_tx_weight::{max_spends_beside, BesideSpend, NonCoinbaseOutputs, SpendLayers};
    use shekyl_wire::transaction::{weight::pqc_auth_weight, Holdings};

    let layers = SpendLayers::new(depth)?;
    let wire_holdings = match holdings.kind {
        HoldingsKind::CompleteTree => Holdings::CompleteTree,
        HoldingsKind::ShardSetCompact => {
            Holdings::ShardSetCompact(holdings.shard_ids.as_slice().to_vec())
        }
    };
    let vin_len = shekyl_wire::transaction::bond_post_input_len(kind, &wire_holdings);
    let beside = BesideSpend::new(vin_len, pqc_auth_weight())?;
    Some(
        FundingSpendLimit::within_cap(max_spends_beside(
            NonCoinbaseOutputs::FEWEST,
            layers,
            beside,
        ))
        .expect("a beside vin occupies one slot of the input cap"),
    )
}

/// What [`sweep_funding_outputs`] does when the eligible set exceeds the
/// funding limit, and what that limit is. The policy is the caller's
/// semantics. The limit is [`max_spends_beside`](shekyl_tx_weight::max_spends_beside)
/// at the reference depth, and never above [`MAX_RETENTION_FUNDING_INPUTS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SweepOverflowPolicy {
    /// Refuse, typed ([`BondAssemblyError::TooManyFundingInputs`]). For the
    /// consume-everything callers — the bond post and the claim's fee sweep
    /// — whose GF-4b structural-emptiness argument ("nothing raw survives
    /// backing-eligible") forbids silently leaving a subset alive: a loud
    /// refusal trades a transaction every public network rejects for a
    /// named state, and surrenders nothing GF-4b protects.
    RefuseTooMany,
    /// Select the funding limit's **largest** records
    /// (ties `(height, gindex)` ascending), restored to oldest-first wire
    /// order. For the terminal exit, which owes no consume-everything
    /// invariant: leftovers stay spendable and the retired persona's drain
    /// sweeps them to zero, while the greedy-max subset covers `required`
    /// whenever any admissible subset does.
    CapLargest,
}

/// The sweep's bound: how many funding spends it may take, and what it does
/// with a pool that does not fit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SweepLimit {
    /// Refuse or cap when the eligible set is longer than [`Self::funding_limit`].
    pub overflow: SweepOverflowPolicy,
    /// Funding spends that fit beside this transaction's non-spend vin.
    pub funding_limit: FundingSpendLimit,
}

/// How many funding spends [`sweep_funding_outputs`] would take for this
/// eligible set.
///
/// The sweep returns every eligible record, or the cap's largest under
/// [`SweepOverflowPolicy::CapLargest`]. The count does not depend on the
/// amount the set must cover. A caller that prices a fee from the count
/// reads it here, then sweeps once at that fee. The records themselves
/// still leave only through [`sweep_funding_outputs`].
pub(crate) fn eligible_funding_count<'a, I>(
    pruning_landed: &SpentRecordsDurablyPruned,
    records: I,
    p_slot: PSlot,
    reserved: &std::collections::BTreeSet<GlobalOutputIndex>,
    reference_height: BlockHeight,
    limit: SweepLimit,
) -> Result<usize, BondAssemblyError>
where
    I: IntoIterator<Item = &'a PFundingOutputRecord>,
{
    Ok(eligible_funding(
        pruning_landed,
        records,
        p_slot,
        reserved,
        reference_height,
        limit,
    )?
    .len())
}

/// The records [`sweep_funding_outputs`] would take, before the coverage check.
fn eligible_funding<'a, I>(
    _pruning_landed: &SpentRecordsDurablyPruned,
    records: I,
    p_slot: PSlot,
    reserved: &std::collections::BTreeSet<GlobalOutputIndex>,
    reference_height: BlockHeight,
    limit: SweepLimit,
) -> Result<Vec<&'a PFundingOutputRecord>, BondAssemblyError>
where
    I: IntoIterator<Item = &'a PFundingOutputRecord>,
{
    let mut eligible: Vec<&PFundingOutputRecord> = records
        .into_iter()
        .filter(|r| {
            r.p_slot == p_slot
                && !reserved.contains(&r.gindex)
                && shekyl_curve_tree::in_tree_at_reference(r.spendable_height, reference_height)
        })
        .collect();
    // Oldest-first: height, then gindex. Distinct outputs have distinct
    // gindexes, so the order is total and deterministic.
    eligible.sort_by_key(|r| (r.height, r.gindex));

    // The caller's limit. It is already inside the vin-count headroom:
    // [`FundingSpendLimit`] is constructed there. Applied before the
    // sufficiency arithmetic, so a shortfall reported below is a shortfall
    // of the selection that would actually assemble.
    let funding_limit = limit.funding_limit.get();
    if eligible.len() > funding_limit {
        match limit.overflow {
            SweepOverflowPolicy::RefuseTooMany => {
                return Err(BondAssemblyError::TooManyFundingInputs {
                    count: eligible.len(),
                    max: funding_limit,
                });
            }
            SweepOverflowPolicy::CapLargest => {
                eligible.sort_by(|a, b| {
                    b.amount
                        .cmp(&a.amount)
                        .then(a.height.cmp(&b.height))
                        .then(a.gindex.cmp(&b.gindex))
                });
                eligible.truncate(funding_limit);
                eligible.sort_by_key(|r| (r.height, r.gindex));
            }
        }
    }

    // An empty eligible set refuses structurally BEFORE any arithmetic —
    // never as a `0 < required` shortfall, which would conflate "nothing to
    // sweep" with "records exist but sum short" (the all-zero-amount case
    // makes the two genuinely different states with different remedies).
    // This is also what makes `FundingSelection` non-empty *by
    // construction*, so the downstream `assemble_tx` / `paths[0]` path can
    // never index an empty vec.
    if eligible.is_empty() {
        return Err(BondAssemblyError::NoSpendableFunding);
    }
    Ok(eligible)
}

pub(crate) fn sweep_funding_outputs<'a, I>(
    pruning_landed: &SpentRecordsDurablyPruned,
    records: I,
    p_slot: PSlot,
    reserved: &std::collections::BTreeSet<GlobalOutputIndex>,
    required: AtomicUnits,
    reference_height: BlockHeight,
    limit: SweepLimit,
) -> Result<FundingSelection, BondAssemblyError>
where
    I: IntoIterator<Item = &'a PFundingOutputRecord>,
{
    let eligible = eligible_funding(
        pruning_landed,
        records,
        p_slot,
        reserved,
        reference_height,
        limit,
    )?;

    // Sweep: the entire eligible set, no early break — a subset is
    // inexpressible from here down. One pass sums and materializes the
    // records together, so the reported `total` cannot drift from the
    // `records` actually returned (the change-split invariant
    // `funding == change + fee + credit` relies on that agreement).
    let mut total = AtomicUnits::ZERO;
    let mut taken = Vec::with_capacity(eligible.len());
    for record in eligible {
        total = total
            .checked_add(record.amount)
            .ok_or(BondAssemblyError::AmountOverflow)?;
        taken.push(record.clone());
    }

    if total < required {
        return Err(BondAssemblyError::InsufficientFunding {
            available: total.to_raw(),
            required: required.to_raw(),
        });
    }

    Ok(FundingSelection {
        records: taken,
        total,
    })
}

// ---------------------------------------------------------------------------
// D-A3 — assembly-flow types and the PBoundBytes mint site (§3.3)
// ---------------------------------------------------------------------------

/// One selected funding input, ready for the actor's `AssembleBond` handler:
/// the public identity record (D-A1) plus its curve-tree membership path,
/// already mapped to the tx-builder's mirror types by the Engine-side
/// orchestrator (§3.3 Engine step 2). Carries **public data only** — the
/// spend bundle is re-derived from `record.{ciphertext, index}` inside the
/// actor (rule 36).
pub(crate) struct FundingInputContext {
    /// The persisted public-identity funding record.
    pub record: PFundingOutputRecord,
    /// All outputs in the same Selene leaf chunk as this input.
    pub leaf_chunk: Vec<LeafEntry>,
    /// Selene (C1) branch layers, bottom-to-top.
    pub c1_layers: Vec<Vec<[u8; 32]>>,
    /// Helios (C2) branch layers, bottom-to-top.
    pub c2_layers: Vec<Vec<[u8; 32]>>,
}

/// Wallet producer policy over [`bond_post_input`]
/// (`GENESIS_TX_WIRE_FORMAT.md` §9.11).
///
/// The field copy has one home, [`bond_post_input`], and it maps every
/// [`BondKind`]. This function is which of those kinds the wallet produces.
/// JoinMarket and Release have producers (`build_join_market_vin`,
/// `build_release_vin`). Reinstate's verify and connect arms are live and
/// its wallet producer is not yet (staged, rule 21), so a Reinstate vin
/// refuses here. HoldingsUpdate is rejected (immutable-bond, 2026-09-20):
/// the kind is unrepresentable, so it has no arm.
pub(crate) fn wire_bond_post_input(vin: &ArchivalBondPostVin) -> Result<Input, BondAssemblyError> {
    match &vin.kind {
        BondKind::JoinMarket { .. } | BondKind::Release => Ok(bond_post_input(vin)),
        BondKind::Reinstate => Err(BondAssemblyError::build(
            "wire bond-post mapping",
            format!(
                "post kind {:?} has no wallet-side producer yet; \
                 JoinMarket and Release can be assembled",
                vin.kind.tag()
            ),
        )),
    }
}

/// Finalize the assembled bond transaction: serialize the fully-populated
/// [`WireEncodeInput`] via the canonical encoder and **mint the
/// [`PBoundBytes`] pairing** — the single production mint site (pin P-1).
///
/// The bytes bound here are the encoder's output over the typed parts the
/// assemble path built, never caller-supplied bytes: possession of the
/// returned value is proof the transaction came out of this path.
pub(crate) fn finalize_bond_tx(
    persona: PCanonicalId,
    input: &WireEncodeInput,
) -> Result<PBoundBytes, BondAssemblyError> {
    let bytes = encode_final_tx(input).map_err(|e| BondAssemblyError::build("wire encoding", e))?;
    Ok(PBoundBytes::bind(persona, bytes))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::test_support::funding_record;
    use shekyl_engine_state::pending_post_block::PendingPostState;
    use shekyl_engine_state::pscan_state::MintLineageOutput;
    use shekyl_types::{BlockHeight, ChainCount};

    // The sweep is lineage-blind (it consumes *all* spendable funding
    // regardless of rung — GF-4b §3.1), so these helpers pin rung 3 as the
    // representative fixture lineage; both delegate to the crate's single
    // `funding_record` builder (the immature-exclusion KATs override
    // `spendable_height` on the returned record).
    fn record(gindex: u64, height: u64, amount: u64) -> PFundingOutputRecord {
        record_for_slot(0, gindex, height, amount)
    }

    fn record_for_slot(p_slot: u32, gindex: u64, height: u64, amount: u64) -> PFundingOutputRecord {
        funding_record(
            p_slot,
            gindex,
            height,
            amount,
            MintLineageOutput::ExternalTransfer,
        )
    }

    /// A far-future reference height: every plain-maturity fixture record is
    /// spendable, so tests exercising non-spendability concerns are
    /// unaffected by the GF4b-6 filter.
    const REF_HEIGHT: u64 = 1_000_000;

    fn sweep(
        records: &[PFundingOutputRecord],
        p_slot: u32,
        reserved: &std::collections::BTreeSet<u64>,
        required: u64,
        reference_height: u64,
    ) -> Result<FundingSelection, BondAssemblyError> {
        sweep_with_policy(
            records,
            p_slot,
            reserved,
            required,
            reference_height,
            SweepOverflowPolicy::RefuseTooMany,
        )
    }

    fn sweep_with_policy(
        records: &[PFundingOutputRecord],
        p_slot: u32,
        reserved: &std::collections::BTreeSet<u64>,
        required: u64,
        reference_height: u64,
        overflow: SweepOverflowPolicy,
    ) -> Result<FundingSelection, BondAssemblyError> {
        let reference_height = BlockHeight::from_raw(reference_height);
        let reserved: std::collections::BTreeSet<_> = reserved
            .iter()
            .copied()
            .map(shekyl_types::GlobalOutputIndex::from_raw)
            .collect();
        sweep_funding_outputs(
            &SpentRecordsDurablyPruned::for_test(),
            records,
            shekyl_types::PSlot::from_raw(p_slot),
            &reserved,
            AtomicUnits::from_raw(required),
            reference_height,
            SweepLimit {
                overflow,
                funding_limit: FundingSpendLimit::CAP,
            },
        )
    }

    /// The headroom is the consensus cap minus the one non-funding vin.
    /// Every other test in this family measures relative to the constant, so
    /// this is the one that goes red if the `- 1` is dropped. The cap is the
    /// weight limit's derivation, so the headroom is not a second literal.
    #[test]
    fn vin_headroom_is_the_consensus_cap_minus_the_retention_vin() {
        assert_eq!(
            MAX_RETENTION_FUNDING_INPUTS + 1,
            shekyl_tx_builder::MAX_INPUTS
        );
        assert_eq!(
            shekyl_tx_builder::MAX_INPUTS,
            shekyl_wire::transaction::MAX_FCMP_INPUTS
        );
    }

    /// A pool past the headroom under RefuseTooMany refuses by name before any
    /// arithmetic. The transaction carries its own non-funding vin, so one
    /// record past the headroom is one vin over the consensus cap.
    #[test]
    fn refuse_policy_names_a_pool_past_the_vin_headroom() {
        let records: Vec<_> = (0..=MAX_RETENTION_FUNDING_INPUTS as u64)
            .map(|g| record(g, g, 10))
            .collect();
        let Err(err) = sweep(&records, 0, &Default::default(), 0, REF_HEIGHT) else {
            panic!("must refuse past the headroom");
        };
        assert!(
            matches!(
                err,
                BondAssemblyError::TooManyFundingInputs { count, max }
                    if count == MAX_RETENTION_FUNDING_INPUTS + 1
                        && max == MAX_RETENTION_FUNDING_INPUTS
            ),
            "got {err:?}"
        );
    }

    /// Exactly the headroom passes under BOTH policies — the bound is the
    /// funding-input count, not the vin count the tx ends up with.
    #[test]
    fn a_pool_at_the_headroom_sweeps_whole_under_both_policies() {
        let records: Vec<_> = (0..MAX_RETENTION_FUNDING_INPUTS as u64)
            .map(|g| record(g, g, 10))
            .collect();
        for policy in [
            SweepOverflowPolicy::RefuseTooMany,
            SweepOverflowPolicy::CapLargest,
        ] {
            let selection =
                sweep_with_policy(&records, 0, &Default::default(), 0, REF_HEIGHT, policy)
                    .expect("at the headroom, both policies admit the whole set");
            assert_eq!(selection.records.len(), MAX_RETENTION_FUNDING_INPUTS);
        }
    }

    /// CapLargest selects the covering record over older dust: eight old
    /// dust records must not shadow the one newer record that funds the
    /// requirement (an oldest-first truncation refused this shape forever,
    /// re-selecting the same dust on every retry), and the kept subset is
    /// restored to oldest-first wire order.
    #[test]
    fn cap_largest_selects_a_covering_record_over_older_dust() {
        let mut records: Vec<_> = (0..=MAX_RETENTION_FUNDING_INPUTS as u64 + 1)
            .map(|g| record(g, g, 1))
            .collect();
        let whale = MAX_RETENTION_FUNDING_INPUTS as u64 + 2;
        records.push(record(whale, whale, 1_000));
        let selection = sweep_with_policy(
            &records,
            0,
            &Default::default(),
            900,
            REF_HEIGHT,
            SweepOverflowPolicy::CapLargest,
        )
        .expect("the capped subset covers via the whale");
        assert_eq!(selection.records.len(), MAX_RETENTION_FUNDING_INPUTS);
        assert!(
            selection.records.iter().any(|r| r.gindex.to_raw() == whale),
            "largest-first selection must include the covering record"
        );
        assert!(
            selection
                .records
                .windows(2)
                .all(|w| (w[0].height, w[0].gindex) < (w[1].height, w[1].gindex)),
            "the kept subset must be restored to oldest-first wire order"
        );
        assert!(
            selection.total >= AtomicUnits::from_raw(900),
            "the re-summed total must reflect the capped subset"
        );
    }

    /// CapLargest with equal amounts tie-breaks oldest-first, and a
    /// shortfall of the capped subset refuses by name with the CAPPED
    /// total — because the subset is greedy-max, that refusal means no
    /// admissible subset covers.
    #[test]
    fn cap_largest_ties_oldest_and_a_capped_shortfall_refuses_by_name() {
        let records: Vec<_> = (0..MAX_RETENTION_FUNDING_INPUTS as u64 + 3)
            .map(|g| record(g, g, 10))
            .collect();
        let selection = sweep_with_policy(
            &records,
            0,
            &Default::default(),
            0,
            REF_HEIGHT,
            SweepOverflowPolicy::CapLargest,
        )
        .expect("cap admits");
        assert_eq!(
            picked_gindexes(&selection),
            (0..MAX_RETENTION_FUNDING_INPUTS as u64).collect::<Vec<_>>(),
            "equal amounts tie-break oldest-first"
        );

        let capped_total = 10 * MAX_RETENTION_FUNDING_INPUTS as u64;
        let Err(err) = sweep_with_policy(
            &records,
            0,
            &Default::default(),
            capped_total + 5,
            REF_HEIGHT,
            SweepOverflowPolicy::CapLargest,
        ) else {
            panic!("full pool covers but the capped subset cannot");
        };
        assert!(
            matches!(
                err,
                BondAssemblyError::InsufficientFunding { available, required }
                    if available == capped_total && required == capped_total + 5
            ),
            "got {err:?}"
        );
    }

    fn picked_gindexes(selection: &FundingSelection) -> Vec<u64> {
        selection
            .records
            .iter()
            .map(|r| r.gindex.to_raw())
            .collect()
    }

    /// GF-4b §3.1: the sweep consumes the **entire** spendable eligible set
    /// oldest-first — no early break at `required`, no expressible subset.
    /// (Formerly the subset selector's stop-when-satisfied test; the sweep
    /// conversion inverts the expectation.)
    #[test]
    fn sweep_consumes_the_entire_eligible_set_oldest_first() {
        // Deliberately unsorted input; heights 30/10/20, and a same-height
        // pair (10) discriminated by gindex.
        let records = vec![
            record(5, 30, 1_000),
            record(3, 10, 400),
            record(1, 10, 300),
            record(4, 20, 500),
        ];
        let selection = sweep(&records, 0, &Default::default(), 1_000, REF_HEIGHT).expect("sweeps");
        // Oldest-first over *everything*: 300+400 ≥ 1000 would have stopped
        // the old selector at [1, 3]; the sweep consumes all four.
        let picked = picked_gindexes(&selection);
        assert_eq!(picked, vec![1, 3, 4, 5], "the full eligible set, ordered");
        assert_eq!(selection.total, AtomicUnits::from_raw(2_200));
    }

    /// §3.2 rule 1: records reserved by a live pending post are excluded —
    /// the pending record is the single source of reservation truth.
    #[test]
    fn reserved_gindexes_are_excluded() {
        let records = vec![record(1, 10, 600), record(2, 20, 600)];
        let reserved = [1u64].into_iter().collect();
        let selection = sweep(&records, 0, &reserved, 500, REF_HEIGHT).expect("sweeps");
        let picked = picked_gindexes(&selection);
        assert_eq!(picked, vec![2], "the reserved record must not be swept");
    }

    /// §3.2 rule 1 (persona scoping): the sealed set mixes every bonded
    /// persona's records, but the sweep funds **one** persona's bond — records
    /// owned by a different `p_slot` must never be swept (they would derive a
    /// wrong key image under the single-persona `AssembleBond` derivation).
    #[test]
    fn sweep_excludes_other_personas_records() {
        // Persona 0 alone has just under the requirement; persona 1 has plenty.
        // A slot-blind sweep would reach across and "succeed" with persona
        // 1's outputs — the exact mis-keying this filter closes.
        let records = vec![
            record_for_slot(0, 1, 10, 400),
            record_for_slot(1, 2, 10, 5_000),
            record_for_slot(1, 3, 20, 5_000),
        ];
        // Assembling for persona 0: only its own 400 is eligible → refuse.
        let err = sweep(&records, 0, &Default::default(), 1_000, REF_HEIGHT)
            .err()
            .expect("persona 0 cannot reach across to persona 1's outputs");
        match err {
            BondAssemblyError::InsufficientFunding { available, .. } => {
                assert_eq!(available, 400, "only persona 0's own record is counted");
            }
            other => panic!("expected InsufficientFunding, got {other:?}"),
        }
        // Assembling for persona 1: sweeps persona 1's records — all of them.
        let selection = sweep(&records, 1, &Default::default(), 1_000, REF_HEIGHT).expect("sweeps");
        let picked = picked_gindexes(&selection);
        assert_eq!(
            picked,
            vec![2, 3],
            "persona 1's entire eligible set, never persona 0's"
        );
    }

    /// §3.2 rule 2 (fund-from-earnings ramp): a swept total below the
    /// requirement refuses with the exact `available`/`required` pair.
    #[test]
    fn insufficient_funding_refuses_with_available_and_required() {
        let records = vec![record(1, 10, 300), record(2, 20, 200)];
        let reserved = [2u64].into_iter().collect();
        let err = sweep(&records, 0, &reserved, 1_000, REF_HEIGHT)
            .err()
            .expect("must refuse");
        match err {
            BondAssemblyError::InsufficientFunding {
                available,
                required,
            } => {
                assert_eq!(available, 300, "available excludes the reserved record");
                assert_eq!(required, 1_000);
            }
            other => panic!("expected InsufficientFunding, got {other:?}"),
        }
    }

    /// GF4b-6 (§3.6): an immature record — `spendable_height` above the
    /// sweep's reference height — is excluded, and the sweep over the mature
    /// remainder still succeeds. Exercises both arrival paths: ordinary
    /// fresh funding (plain +`SPENDABLE_AGE` maturity) and a coinbase-shaped
    /// +60 lock (the adversarial mine-to-`P` griefing vector the sweep's
    /// totality would otherwise convert into a bonding denial).
    #[test]
    fn sweep_excludes_immature_records() {
        // reference_height 25: record at height 10 matured at 20 (in);
        // record at height 20 matures at 30 (out, ordinary +10 flow).
        let records = vec![record(1, 10, 600), record(2, 20, 600)];
        let selection = sweep(&records, 0, &Default::default(), 500, 25).expect("sweeps");
        let picked = picked_gindexes(&selection);
        assert_eq!(picked, vec![1], "the immature record is not in the sweep");
        assert_eq!(selection.total, AtomicUnits::from_raw(600));

        // Coinbase-shaped arrival: same height as the mature record, but the
        // +60 lock (via spendable_height) keeps it out until height 70.
        let mut coinbase_shaped = record(3, 10, 600);
        coinbase_shaped.spendable_height = BlockHeight::from_raw(10 + 60);
        let records = vec![record(1, 10, 600), coinbase_shaped];
        let selection = sweep(&records, 0, &Default::default(), 500, 25).expect("sweeps");
        let picked = picked_gindexes(&selection);
        assert_eq!(
            picked,
            vec![1],
            "an adversarially-mined immature coinbase cannot deny the bond"
        );
    }

    /// GF-4b §3.1 structural emptiness at the sweep boundary: the swept set
    /// **is** the spendable eligible set. Filtering the input by
    /// [`in_tree_at_reference`](shekyl_curve_tree::in_tree_at_reference) and
    /// subtracting the selection leaves nothing. A record maturing at the
    /// reference is not eligible — `spendable_height <= reference_height`
    /// would have swept it. (The state-level zero-pre-bond-output test
    /// extends this to the post-sweep record set; this KAT pins the
    /// function's totality.)
    #[test]
    fn sweep_leaves_no_spendable_eligible_remainder() {
        let reference_height = BlockHeight::from_raw(100);
        let reserved: std::collections::BTreeSet<u64> = [4u64].into_iter().collect();
        let mut immature = record(5, 90, 250);
        immature.spendable_height = BlockHeight::from_raw(150);
        let mut at_reference = record(6, 90, 250);
        at_reference.spendable_height = reference_height;
        let at_reference_gindex = at_reference.gindex.to_raw();
        let records = vec![
            record(1, 10, 300),
            record(2, 20, 400),
            record_for_slot(7, 3, 15, 999), // other persona
            record(4, 25, 500),             // reserved
            immature,                       // survives by design (GF4b-6)
            at_reference,                   // matures at the reference: not in its tree
        ];
        let selection =
            sweep(&records, 0, &reserved, 100, reference_height.to_raw()).expect("sweeps");
        let swept: std::collections::BTreeSet<u64> = selection
            .records
            .iter()
            .map(|r| r.gindex.to_raw())
            .collect();
        let remainder: Vec<u64> = records
            .iter()
            .filter(|r| {
                r.p_slot == shekyl_types::PSlot::from_raw(0)
                    && !reserved.contains(&r.gindex.to_raw())
                    && shekyl_curve_tree::in_tree_at_reference(r.spendable_height, reference_height)
            })
            .map(|r| r.gindex.to_raw())
            .filter(|g| !swept.contains(g))
            .collect();
        assert!(
            remainder.is_empty(),
            "a spendable eligible record survived the sweep: {remainder:?}"
        );
        assert!(
            !swept.contains(&at_reference_gindex),
            "a record maturing at the reference is not in that tree"
        );
        assert_eq!(
            swept.len(),
            2,
            "exactly the two spendable, unreserved, own-slot records"
        );
    }

    /// C-1 §5 item 4 / F-4: `sweep_funding_outputs` remains the sole
    /// funding-selection entry, and `SpentRecordsDurablyPruned` has no
    /// production constructor (only `for_test`).
    #[test]
    fn f4_sweep_is_sole_funding_selector_and_witness_is_test_only() {
        // Drop only the trailing `mod tests` — earlier `#[cfg(test)]` item
        // attrs (`bind_for_test`, `for_test`) live in the production region
        // of the source text and must remain visible to the witness check.
        // Whole-file `include_str!` would self-match the assertion literals
        // below (`wire.rs` tripwire shape).
        let src = include_str!("bond_assembly.rs")
            .split("\n#[cfg(test)]\nmod tests {")
            .next()
            .expect("bond_assembly.rs has a production section");
        let backing = include_str!("backing_set.rs")
            .split("\n#[cfg(test)]\nmod tests {")
            .next()
            .expect("backing_set.rs has a production section");
        // Sole funding-selection definition lives here; no alternate selector
        // in BackingSet. Orchestrator monopoly is asserted in
        // `bond_orchestrator::tests`.
        let sweep_def = concat!("pub(crate) fn sweep", "_funding_outputs");
        assert!(
            src.contains(sweep_def),
            "sweep definition must remain in bond_assembly"
        );
        let retired_def = concat!("fn select", "_funding_outputs");
        let retired = concat!("select", "_funding_outputs");
        assert!(
            !src.contains(retired_def),
            "retired subset selector must not reappear in bond_assembly"
        );
        assert!(
            !backing.contains(retired),
            "BackingSet must not revive the subset selector"
        );
        // Exactly ONE production constructor: SP-R0 arm #1's attestation
        // (`arm1_watch_pruning_live`), plus `for_test` under cfg(test) — and
        // nothing else. Inspect the impl region only — narrative mentions of
        // constructors elsewhere in production docs must not false-positive.
        let impl_region = src
            .split("impl SpentRecordsDurablyPruned")
            .nth(1)
            .and_then(|rest| rest.split("/// The outcome of the D-A2 sweep").next())
            .expect("SpentRecordsDurablyPruned impl region");
        assert!(
            impl_region.contains("fn arm1_watch_pruning_live()"),
            "the sole production SpentRecordsDurablyPruned constructor (SP-R0 arm #1) must remain"
        );
        assert!(
            impl_region.contains("fn for_test()"),
            "test-only witness constructor must remain"
        );
        assert!(
            !impl_region.contains("pub(crate) fn new(")
                && !impl_region.contains("pub fn new(")
                && !impl_region.contains("pub(crate) fn mint("),
            "no second production SpentRecordsDurablyPruned constructor"
        );
        // Orchestrator's sole-funding-path claim is asserted in
        // `bond_orchestrator::tests` (keeps this KAT independent of that module).
    }

    /// Pin P-2 round-trip: a sealed [`PendingBondPost`]'s `(persona, tx_bytes)`
    /// re-lifts into the exact `PBoundBytes` value the assemble path bound.
    #[test]
    fn from_pending_relifts_the_sealed_pairing() {
        let persona = PCanonicalId::from_bytes([9u8; 32]);
        let bytes = vec![1, 2, 3, 4];
        let post = PendingBondPost {
            wait: None,
            p_slot: PSlot::from_raw(0),
            persona,
            tx_bytes: bytes.clone(),
            posture: shekyl_engine_state::PlannedPosture::SupportCompleteTree,
            due: ChainCount::from_raw(100),
            funded_through: shekyl_types::BlockHeight::from_raw(0),
            funding_gindexes: vec![shekyl_types::GlobalOutputIndex::from_raw(1)],
            state: PendingPostState::Pending,
            reference_height: shekyl_types::BlockHeight::from_raw(1_000_000),
            terminal: None,
        };
        let bound = PBoundBytes::from_pending(&post, Covered::for_test());
        assert_eq!(bound.persona(), &persona);
        assert_eq!(bound.bytes(), bytes.as_slice());
        assert_eq!(
            bound.as_bound(),
            &PBoundBytes::bind_for_test(persona, bytes)
        );
    }

    /// The pairing's `Debug` is redacted wholesale — the persona↔tx link is
    /// exactly what must never reach a log path.
    #[test]
    fn pbound_bytes_debug_is_redacted() {
        let bound = PBoundBytes::bind_for_test(PCanonicalId::from_bytes([7u8; 32]), vec![0xAB]);
        let rendered = format!("{bound:?}");
        assert!(
            !rendered.contains("AB"),
            "bytes must not render: {rendered}"
        );
        assert_eq!(rendered, "PBoundBytes(<redacted persona-bound tx>)");
    }

    fn producer_vin(kind: BondKind) -> ArchivalBondPostVin {
        use shekyl_archival_retention::{HoldingsDescriptor, HoldingsKind, ShardSet};
        ArchivalBondPostVin {
            hybrid_public_key: vec![1],
            p_canonical_id: [2; 32],
            kind,
            holdings: HoldingsDescriptor {
                kind: HoldingsKind::CompleteTree,
                shard_ids: ShardSet::empty(),
            },
            bonded_total_atomic: 0,
            bond_credit: 0,
            bond_debit: 0,
        }
    }

    /// JoinMarket and Release assemble. Reinstate is staged: verify and
    /// connect are live, and the wallet producer is not, so the policy
    /// refuses it by name.
    #[test]
    fn the_wallet_produces_join_and_release_and_refuses_reinstate() {
        assert!(wire_bond_post_input(&producer_vin(BondKind::JoinMarket {
            bond_spend_pk: vec![3],
            receipt_sign_pk: shekyl_types::archival::ReceiptSignPk::from_bytes(
                [0x5c; shekyl_types::archival::RECEIPT_SIGN_PK_LEN]
            ),
            endpoint: [4; 32],
        }))
        .is_ok());
        assert!(wire_bond_post_input(&producer_vin(BondKind::Release)).is_ok());
        let text = wire_bond_post_input(&producer_vin(BondKind::Reinstate))
            .unwrap_err()
            .to_string();
        assert!(text.contains("Reinstate"), "{text}");
        assert!(
            text.contains("JoinMarket and Release can be assembled"),
            "{text}"
        );
    }
}
