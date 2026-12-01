// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! GF-4b backing-eligibility gate: the [`BackingSet`] constructor-mint type
//! and the C-1 designated-backing selector (`ARCHIVAL_GF4B_BACKING_LINEAGE.md`
//! §3.4, §5 item 1).
//!
//! **Why the wallet type is the *only* enforcement layer (the C-1 review
//! anchor).** Consensus is lineage-blind (`REWARD_EMISSION_VIN_PLAN.md`
//! §8.0.3: unenforceable by construction) **and** spend-blind for backing
//! (Q11: tree-root-anchored membership — even a *spent* rung-3 output
//! remains provable). No daemon-side check can ever reject a rung-3
//! backing. The designated-backing selector therefore obtains its candidate
//! **exclusively through [`BackingSet`]** — structurally, not by review
//! memory: [`BackingSet::designate_backing`] is [`DesignatedBacking`]'s sole
//! constructor, and the set's record slice has no production accessor (the
//! test-inspection `records()` is `cfg(test)`), so there is no path from
//! `funding_outputs` to a backing candidate that bypasses the eligibility
//! filter (GF-4b doc §5 item 1, checked here by shape and at the PR boundary
//! by grep).
//!
//! **The designation-event seal (`SweptFeeInputs` → [`ClaimOperands`]).**
//! The same monopoly discipline extends to the claim message's operands
//! (`EMISSION_CLAIM_BUILDER.md` §8's named forward item): the handler's two
//! old step-2 runtime refusals (`StaleClaimAnchor`, `BackingInFeeSet`) were
//! one invariant — *these operands came from one designation event* —
//! enforced as comparisons because the message fields were freely
//! constructible. [`DesignatedBacking::fee_sweep`] now consumes the
//! designation **and** the claim source and mints [`SweptFeeInputs`], the
//! sealed triple; [`SweptFeeInputs::with_paths`] zips the membership paths
//! in without breaking the seal; the message takes the resulting
//! [`ClaimOperands`] whole. Cross-pairing a fee selection, a designation,
//! and a source from different events is unrepresentable, and the refusal
//! arms are deleted, not relocated (the one remaining runtime comparison —
//! designation anchor vs. source tip — happens once, at the mint).

use std::collections::BTreeSet;

use shekyl_curve_tree::in_tree_at_reference;
use shekyl_engine_state::pscan_state::{MintLineageOutput, PFundingOutputRecord};
use shekyl_tx_builder::LeafEntry;
use shekyl_types::{BlockHeight, GlobalOutputIndex, PSlot};
use shekyl_units::AtomicUnits;

use crate::engine::bond_assembly::{
    eligible_funding_count, sweep_funding_outputs, BondAssemblyError, FundingInputContext,
    FundingSelection, SpentRecordsDurablyPruned, SweepLimit, SweepOverflowPolicy,
};
use crate::engine::emission_source::EmissionClaimSource;

/// What a claim's fee sweep is asked to fund, and how many spends fit beside
/// the emission vin.
#[derive(Clone, Copy)]
pub(crate) struct ClaimFee {
    /// The fee the selected spends must cover.
    pub fee: AtomicUnits,
    /// [`shekyl_tx_weight::max_spends_beside`] at the reference depth,
    /// inside the vin-count headroom.
    pub funding_limit: super::bond_assembly::FundingSpendLimit,
}

/// The backing-eligible subset of a persona's **spendable** funding records
/// — possession is proof that every member's lineage is rung 1 or rung 2
/// (`EmissionReward` / `BondPostChange`); a rung-3 (`ExternalTransfer`)
/// record inside one is unrepresentable
/// (`ARCHIVAL_GF4B_BACKING_LINEAGE.md` §3.4).
///
/// Constructor-mint pattern (the `RetirementWitness` /
/// `SpentRecordsDurablyPruned` shape): the field is private and
/// [`BackingSet::from_spendable`] is the sole constructor, so the eligibility
/// filter cannot be bypassed by literal construction.
///
/// **Filter, not fail-closed, on rung-3 input — deliberately.** Post-bond,
/// `P` may legitimately hold *new* raw funding outputs awaiting the next
/// re-bond sweep (the multi-tranche exception, GF-4b §3.5); their presence
/// in the wallet is legal. What must be impossible is their presence in the
/// backing candidate set — the constructor is the boundary that makes the
/// bad state unrepresentable rather than an error to handle. A fail-closed
/// constructor would turn a legal wallet state into a runtime error on
/// every between-sweeps emission.
pub(crate) struct BackingSet {
    /// Backing-eligible records, in the caller's order. Private on purpose —
    /// see the type docs.
    records: Vec<PFundingOutputRecord>,
    /// The spendability anchor the set was built against — the chain **tip**
    /// (a height, `chain_height − 1`) — retained so the backing decision and
    /// everything downstream of it (the fee sweep, the C-4 same-tip check)
    /// share literally the same height rather than re-supplied copies that
    /// can drift (GF-4b §4 item 6).
    reference_height: BlockHeight,
}

impl BackingSet {
    /// Build the backing-eligible set from **the claimant persona's**
    /// spendable funding records, filtering to the rung-1/rung-2 lineages
    /// and dropping `ExternalTransfer`.
    ///
    /// **The slot filter is enforced here, not assumed of the caller.**
    /// `records` may be the wallet's all-slot `funding_outputs` union;
    /// only `p_slot`'s records enter the set. Without this filter the
    /// most-recent-eligible comparator can designate ANOTHER slot's record
    /// (activation overlap: the new persona's bond-post change is the newest
    /// rung-2 on chain), and the claimant's key re-derivation then fails
    /// the pre-flight leaf gate on every claim attempt — a persona
    /// deterministically unable to claim. The fee sweep applies the same
    /// slot filter (`sweep_funding_outputs`); the two paths must not
    /// differ. Filtering before the survivor tripwire also keeps the
    /// tripwire per-persona: another slot's rung-3 tranche must not trip
    /// against *this* persona's sweep boundary.
    ///
    /// **Spendability is enforced here too.** The constructor applies the
    /// GF4b-6 filter itself — `spendable_height ≤ reference_height`,
    /// exactly as the sweep applies it — so the `spendable` in the name is
    /// a guarantee the type owns rather than a precondition a future
    /// caller must remember. `reference_height` is the caller's
    /// spendability anchor: the chain **tip** the backing decision is made
    /// against (a height, `chain_height − 1` — never the block count
    /// itself, which would admit a record one block early and report a
    /// not-yet-existing height in the refusal). Because the filter runs
    /// *before* the survivor tripwire, immature records cannot inflate it
    /// with false positives (GF-4b §3.4, minor note on GF4b-3).
    ///
    /// `last_sweep_height` is the max height of the persona's own
    /// **confirmed** bond posts (durable in `bond_post_matches`) — the
    /// boundary separating a legitimate between-sweeps tranche from a sweep
    /// regression:
    ///
    /// - a legitimate tranche is a rung-3 with `height > last_sweep_height`
    ///   (arrived after the last sweep; silently dropped, by design);
    /// - a survivor is a rung-3 with `height ≤ last_sweep_height` — it was
    ///   in scope for a sweep that should have consumed it.
    ///
    /// **The survivor tripwire (GF4b-3) — and its named false-positive
    /// mode.** The constructor `debug_assert!`s that no rung-3 record at or
    /// below `last_sweep_height` is present, so a sweep regression fails
    /// loudly in debug/test builds while release builds keep filter
    /// semantics (a wallet must not crash on a state it can filter). The
    /// assert's premise is **not airtight**: `P`'s funding set is
    /// adversary-influenceable (anyone can mine or send to `P`'s public
    /// pubkey, GF-4b §3.3), so a fire means a sweep bug **or** a
    /// late-surfaced low-height output (reorg-resurfaced, or an adversarial
    /// low-height output discovered late) — investigate, do not assume the
    /// sweep. The enforced spendability filter above removes the *immature*
    /// subset of these false positives; the mature-but-late subset remains a
    /// benign, debug-only false positive, accepted as the cost of keeping
    /// the sweep-regression tripwire armed.
    pub(crate) fn from_spendable<'a, I>(
        records: I,
        p_slot: PSlot,
        reference_height: BlockHeight,
        last_sweep_height: BlockHeight,
    ) -> Self
    where
        I: IntoIterator<Item = &'a PFundingOutputRecord>,
    {
        // Slot and tree membership are enforced here (GF4b-6), the same
        // predicate the sweep applies. Filtering before the survivor tripwire
        // drops immature and foreign-slot false positives, so every member
        // meets the type's guarantee.
        let spendable: Vec<&PFundingOutputRecord> = records
            .into_iter()
            .filter(|r| {
                r.p_slot == p_slot && in_tree_at_reference(r.spendable_height, reference_height)
            })
            .collect();

        debug_assert!(
            !spendable.iter().any(|r| {
                r.lineage == MintLineageOutput::ExternalTransfer && r.height <= last_sweep_height
            }),
            "rung-3 record at or below last_sweep_height ({last_sweep_height:?}) reached \
             BackingSet construction: a sweep bug OR a late-surfaced low-height output \
             (reorg / adversarial mine discovered late) — investigate, do not assume the sweep \
             (GF4b-3, ARCHIVAL_GF4B_BACKING_LINEAGE.md §3.4)"
        );

        Self {
            reference_height,
            records: spendable
                .into_iter()
                .filter(|r| {
                    matches!(
                        r.lineage,
                        MintLineageOutput::EmissionReward | MintLineageOutput::BondPostChange
                    )
                })
                .cloned()
                .collect(),
        }
    }

    /// The C-1 designated-backing selector (GF-4b §5 item 1, arity-1 per the
    /// `emission_wire.rs` single-vin pin): pick the persona's **single**
    /// designated backing output, consuming `self` so the candidate set
    /// cannot be re-consulted for a second designation.
    ///
    /// **Policy: most-recent-eligible — highest `(height, gindex)`.** The
    /// reveal is equally safe for rung 1 and rung 2 (`REWARD_EMISSION_VIN_PLAN.md`
    /// §8.0.3), so a lineage preference would add a distinguishable
    /// selection fingerprint without a safety benefit; keying on height
    /// alone (structural, lineage-blind) minimizes the revealed output's age
    /// instead. The order is total — distinct outputs have distinct
    /// gindexes — so the pick is deterministic.
    ///
    /// **Reproducible, not merely locally deterministic.** `BackingSet`
    /// membership is itself a deterministic function of chain state at
    /// `reference_height` (the constructor's spendability + lineage filters
    /// over scan-derived records), so two wallet instances — or the same
    /// wallet before and after a rescan — designate the **same** backing at
    /// the same reference height. "Most recent" is reproducible because the
    /// set it selects over is, not just because the comparator is total.
    ///
    /// An empty set refuses with [`InsufficientBacking`] — the bootstrap
    /// state before the first bond post confirms (GF-4b §4 item 3), or a
    /// persona whose only records are immature or rung-3 tranches. The
    /// caller waits or bonds; nothing is assembled.
    pub(crate) fn designate_backing(self) -> Result<DesignatedBacking, InsufficientBacking> {
        let reference_height = self.reference_height;
        self.records
            .into_iter()
            .max_by_key(|r| (r.height, r.gindex))
            .map(|record| DesignatedBacking {
                record,
                reference_height,
            })
            .ok_or(InsufficientBacking { reference_height })
    }

    /// Test-only inspection of the eligible records. Production code has no
    /// accessor to the slice **on purpose**: the only way a record leaves a
    /// `BackingSet` is through [`Self::designate_backing`], which is what
    /// makes "candidates come exclusively through `BackingSet`" a property
    /// of the type rather than a review obligation.
    #[cfg(test)]
    pub(crate) fn records(&self) -> &[PFundingOutputRecord] {
        &self.records
    }
}

/// The persona has no backing-eligible spendable output at the reference
/// height — no rung-1/rung-2 record to designate as the emission claim's
/// backing (GF-4b §4 item 3's bootstrap state, or an all-immature /
/// all-rung-3 wallet). Caller-recoverable refusal (rule 82): bond first
/// (the first confirmed post's change record is the first backing), or wait
/// for maturity; nothing was assembled or persisted.
#[derive(Debug, thiserror::Error)]
#[error(
    "no backing-eligible spendable output at reference height {reference_height:?}: \
     an emission claim needs a confirmed rung-1/rung-2 output as its designated \
     backing — post a bond first, or wait for a pending one to confirm and mature"
)]
pub(crate) struct InsufficientBacking {
    /// The spendability anchor the empty set was built against.
    pub reference_height: BlockHeight,
}

/// The single designated backing output of an emission claim (arity-1), as
/// selected by [`BackingSet::designate_backing`] — the **sole** constructor;
/// the record field is private so a backing candidate cannot be minted from
/// a raw `funding_outputs` read (GF-4b §5 item 1's exclusivity, by shape).
///
/// The type also owns the **Q11 fee-exclusion**: the designated backing
/// must never double as a fee input (one output serving once as backing and
/// once as a `txin_to_key` spend is the CB-4 double-use), and the exclusion
/// lives here — at fee-candidate-set construction — rather than at a call
/// site that must remember it. [`Self::fee_sweep`] is the claim path's only
/// fee-selection entry, and it inserts the backing's `gindex` into the
/// exclusion set before delegating, so a fee selection containing the
/// backing is unrepresentable through this path.
pub(crate) struct DesignatedBacking {
    /// The designated backing record. Private — see the type docs.
    record: PFundingOutputRecord,
    /// The spendability anchor inherited from the [`BackingSet`] this
    /// backing was designated from. The fee sweep below reuses it, so the
    /// backing decision and the fee-input spendability are anchored to the
    /// same height by construction; the mint-time same-tip check (GF-4b §4
    /// item 6, [`Self::fee_sweep`]) compares this single value against the
    /// claim source's gather tip and refuses-and-refetches on mismatch.
    reference_height: BlockHeight,
}

impl DesignatedBacking {
    /// The designated backing record (read-only).
    pub(crate) fn record(&self) -> &PFundingOutputRecord {
        &self.record
    }

    /// How many fee spends [`Self::fee_sweep`] will take.
    ///
    /// The sweep takes every eligible record beside this backing, or refuses
    /// when they do not fit the limit. The count does not depend on the fee.
    /// The caller prices that count and sweeps once at the price. An empty
    /// set is the structural no-fee-input refusal: the amount is not a quote,
    /// because the fee does not exist until the count does, and the refusal
    /// does not depend on it.
    pub(crate) fn fee_spend_count<'a, I>(
        &self,
        pruning_landed: &SpentRecordsDurablyPruned,
        records: I,
        p_slot: PSlot,
        reserved: &BTreeSet<GlobalOutputIndex>,
        funding_limit: super::bond_assembly::FundingSpendLimit,
    ) -> Result<usize, ClaimFundingError>
    where
        I: IntoIterator<Item = &'a PFundingOutputRecord>,
    {
        let excluded = self.fee_exclusion(reserved);
        eligible_funding_count(
            pruning_landed,
            records,
            p_slot,
            &excluded,
            self.reference_height,
            SweepLimit {
                overflow: SweepOverflowPolicy::RefuseTooMany,
                funding_limit,
            },
        )
        .map_err(|err| sweep_refusal(err, AtomicUnits::ZERO))
    }

    /// The backing's gindex, unioned into `reserved`, so a fee selection
    /// cannot spend the output it proves as backing.
    fn fee_exclusion(&self, reserved: &BTreeSet<GlobalOutputIndex>) -> BTreeSet<GlobalOutputIndex> {
        let mut excluded = reserved.clone();
        excluded.insert(self.record.gindex);
        excluded
    }

    /// The claim path's fee-input selection **and the designation-event
    /// seal's mint site** (module docs): [`sweep_funding_outputs`] with the
    /// designated backing structurally excluded (Q11) and the spendability
    /// anchor inherited from the backing decision (item 6), consuming the
    /// designation *and* the claim source so the three operands leave as one
    /// sealed [`SweptFeeInputs`].
    ///
    /// The item-6 same-tip comparison happens **once, here**: the
    /// designation's stored anchor must equal the source's gather tip
    /// (`chain_height − 1` — a height, never the block count), or backing
    /// spendability and claim-window finalization were evaluated against
    /// different chains ([`ClaimFundingError::StaleClaimAnchor`]; the caller
    /// refetches both at one tip). Downstream there is nothing left to
    /// re-check — the witness carries the pairing.
    ///
    /// `reserved` is the live pending posts' reservation union, exactly as
    /// on the bond path; this method unions the backing's `gindex` into it
    /// before delegating, so the exclusion cannot be forgotten or applied
    /// against the wrong output. The claim path obtains fee inputs
    /// **exclusively** through this method — the same monopoly discipline as
    /// `sweep_funding_outputs` on the bond path (GF-4b §5 item 4's grep
    /// shape), reviewed at the PR boundary.
    ///
    /// A sweep whose eligible set is **empty** refuses structurally
    /// ([`ClaimFundingError::ClaimFeeInputsRequired`], regardless of the fee
    /// amount): the loud reward vout consumes the entire mint, so the fee
    /// side must supply the tx's pseudoOuts and its FCMP++ fee-side proof
    /// anchor from at least one separate spendable output. A sweep that
    /// selects something but falls short of `fee` — including eligible
    /// records that all carry amount 0 — is a genuine shortfall and keeps
    /// the [`BondAssemblyError::InsufficientFunding`] taxonomy.
    pub(crate) fn fee_sweep<'a, I>(
        self,
        source: EmissionClaimSource,
        pruning_landed: &SpentRecordsDurablyPruned,
        records: I,
        p_slot: PSlot,
        reserved: &BTreeSet<GlobalOutputIndex>,
        ask: ClaimFee,
    ) -> Result<SweptFeeInputs, ClaimFundingError>
    where
        I: IntoIterator<Item = &'a PFundingOutputRecord>,
    {
        if source.chain_height.tip() != Some(self.reference_height) {
            return Err(ClaimFundingError::StaleClaimAnchor {
                anchor: self.reference_height.to_raw(),
                tip: source.chain_height.tip().map_or(0, BlockHeight::to_raw),
            });
        }

        let excluded = self.fee_exclusion(reserved);
        // RefuseTooMany: consume-everything semantics. `funding_limit` is how
        // many fee spends fit beside the emission vin at this depth.
        let selection = sweep_funding_outputs(
            pruning_landed,
            records,
            p_slot,
            &excluded,
            ask.fee,
            self.reference_height,
            SweepLimit {
                overflow: SweepOverflowPolicy::RefuseTooMany,
                funding_limit: ask.funding_limit,
            },
        )
        .map_err(|err| sweep_refusal(err, ask.fee))?;

        Ok(SweptFeeInputs {
            source,
            backing: self,
            selection,
            fee: ask.fee,
        })
    }
}

/// The sweep's refusal, as the claim's funding error.
///
/// An empty eligible set is the structural no-fee-input state, named with
/// `asked`. A zero `asked` is the count probe, which runs before a fee
/// exists; the refusal does not depend on the amount. A shortfall, including
/// records that all carry amount 0, stays [`BondAssemblyError::InsufficientFunding`].
fn sweep_refusal(err: BondAssemblyError, asked: AtomicUnits) -> ClaimFundingError {
    match err {
        BondAssemblyError::NoSpendableFunding => ClaimFundingError::ClaimFeeInputsRequired {
            fee: asked.to_raw(),
        },
        other => ClaimFundingError::Assembly(other),
    }
}

/// The sealed designation-event triple (module docs): the claim source, the
/// designated backing, and the fee selection swept **against that backing at
/// that source's tip** — [`DesignatedBacking::fee_sweep`] is the sole
/// constructor, so possession is proof the three operands came from one
/// designation event. Every field is private; the only exits are
/// [`Self::path_records`] (borrowed, for membership-path assembly) and
/// [`Self::with_paths`] (consuming, into [`ClaimOperands`]).
pub(crate) struct SweptFeeInputs {
    /// The claim source the designation was anchored against.
    source: EmissionClaimSource,
    /// The designated backing (its `gindex` is excluded from `selection` by
    /// the mint).
    backing: DesignatedBacking,
    /// The swept fee selection — non-empty by [`FundingSelection`]'s own
    /// constructor invariant.
    selection: FundingSelection,
    /// The fee the sweep was run against (`selection.total >= fee`, by the
    /// sweep's shortfall refusal).
    fee: AtomicUnits,
}

impl SweptFeeInputs {
    /// The records needing curve-tree membership paths, in path-request
    /// order: the backing first, then the fee records in sweep
    /// (oldest-first) order. [`Self::with_paths`] consumes the assembled
    /// paths in exactly this order.
    pub(crate) fn path_records(&self) -> impl Iterator<Item = &PFundingOutputRecord> {
        std::iter::once(&self.backing.record).chain(self.selection.records.iter())
    }

    /// Test-only inspection of the swept fee records (the production exits
    /// are `path_records` and `with_paths`; see the type docs).
    #[cfg(test)]
    pub(crate) fn fee_records(&self) -> &[PFundingOutputRecord] {
        &self.selection.records
    }

    /// Zip the assembled membership paths in — one per [`Self::path_records`]
    /// entry, same order — producing the message-ready [`ClaimOperands`]
    /// without breaking the seal. Refuses a count mismatch loudly
    /// ([`ClaimFundingError::PathCount`]) rather than mis-pairing paths to
    /// records.
    pub(crate) fn with_paths(
        self,
        mut paths: Vec<MembershipPath>,
    ) -> Result<ClaimOperands, ClaimFundingError> {
        let expected = 1 + self.selection.records.len();
        if paths.len() != expected {
            return Err(ClaimFundingError::PathCount {
                expected,
                got: paths.len(),
            });
        }
        let fee_paths = paths.split_off(1);
        let backing_path = paths
            .pop()
            .expect("length checked above: exactly 1 remains");
        let fee_funding = self
            .selection
            .records
            .into_iter()
            .zip(fee_paths)
            .map(|(record, path)| FundingInputContext {
                record,
                leaf_chunk: path.leaf_chunk,
                c1_layers: path.c1_layers,
                c2_layers: path.c2_layers,
            })
            .collect();
        Ok(ClaimOperands {
            source: self.source,
            backing: self.backing,
            backing_path,
            fee_funding,
            fee: self.fee,
            fee_total: self.selection.total,
        })
    }
}

/// One output's curve-tree membership path — public tree data only,
/// assembled by the Engine-side orchestrator against one reference snapshot
/// and consumed for both the backing and the fee legs.
///
/// Deliberately **not** a [`FundingInputContext`]: that type carries its own
/// record copy, and a second record here could silently disagree with the
/// sealed witness's private records (the single source of truth for which
/// outputs participate). Carrying the path alone keeps one record, one
/// owner; [`SweptFeeInputs::with_paths`] pairs paths to records by the
/// mint's own order.
pub(crate) struct MembershipPath {
    /// All outputs in the same Selene leaf chunk as this output.
    pub leaf_chunk: Vec<LeafEntry>,
    /// Selene (C1) branch layers, bottom-to-top.
    pub c1_layers: Vec<Vec<[u8; 32]>>,
    /// Helios (C2) branch layers, bottom-to-top.
    pub c2_layers: Vec<Vec<[u8; 32]>>,
}

/// The complete, sealed operand set of one emission-claim assembly — the
/// [`SweptFeeInputs`] triple with the membership paths zipped in
/// ([`SweptFeeInputs::with_paths`], the sole constructor). The
/// `AssembleEmissionClaim` message takes this whole; the handler
/// destructures it via [`Self::into_parts`] and re-checks **nothing** —
/// same-tip and Q11 consistency are properties of the type, not runtime
/// comparisons (module docs).
pub(crate) struct ClaimOperands {
    source: EmissionClaimSource,
    backing: DesignatedBacking,
    backing_path: MembershipPath,
    fee_funding: Vec<FundingInputContext>,
    fee: AtomicUnits,
    fee_total: AtomicUnits,
}

impl ClaimOperands {
    /// Destructure for handler consumption (the seal's job ends at the
    /// message boundary; the handler owns the parts).
    pub(crate) fn into_parts(self) -> ClaimOperandParts {
        ClaimOperandParts {
            source: self.source,
            backing: self.backing,
            backing_path: self.backing_path,
            fee_funding: self.fee_funding,
            fee: self.fee,
            fee_total: self.fee_total,
        }
    }
}

/// The destructured [`ClaimOperands`] — produced only by
/// [`ClaimOperands::into_parts`], inside the handler.
pub(crate) struct ClaimOperandParts {
    /// The decoded claim source (daemon gather + local dedup).
    pub source: EmissionClaimSource,
    /// The designated backing (owns the backing record).
    pub backing: DesignatedBacking,
    /// The backing output's membership path.
    pub backing_path: MembershipPath,
    /// The fee funding inputs with their membership paths, in sweep order.
    /// Non-empty, backing-free, and anchored with the backing — by the mint.
    pub fee_funding: Vec<FundingInputContext>,
    /// The fee the sweep was run against.
    pub fee: AtomicUnits,
    /// The swept fee inputs' exact sum (`>= fee`, by the sweep's shortfall
    /// refusal — the handler's change math needs no re-summation).
    pub fee_total: AtomicUnits,
}

/// Why [`DesignatedBacking::fee_sweep`] (or [`SweptFeeInputs::with_paths`])
/// refused to mint. Every arm is caller-recoverable — nothing was assembled,
/// signed, or reserved.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ClaimFundingError {
    /// The designation's stored spendability anchor does not equal the claim
    /// source's gather **tip** (`chain_height − 1`; the anchor is a height,
    /// never the block count) — item 6, checked once at the mint. Assembling
    /// against a stale anchor would let backing eligibility and claim-window
    /// finalization diverge across two tips; the caller refetches the claim
    /// source and re-designates the backing at one tip, then retries.
    #[error(
        "stale claim anchor: the backing was designated at height {anchor} but the \
         claim source was gathered at tip {tip}; refetch both at one tip and retry"
    )]
    StaleClaimAnchor { anchor: u64, tip: u64 },

    /// The fee sweep selected **zero** fee-funding inputs. At least one
    /// spendable `ToKey` input is structurally required regardless of the
    /// fee amount — the loud reward vout consumes the entire mint, so the
    /// fee side must supply the tx's pseudoOuts and its FCMP++ fee-side
    /// proof anchor. Deliberately **not** `InsufficientFunding` (rule 82):
    /// with `fee == 0` that would read "insufficient funding: available 0,
    /// required 0" — a shortfall error with no shortfall, misdirecting the
    /// remedy. The remedy is to have ANY spendable funding output: fund the
    /// persona or wait for one to mature, then retry.
    #[error(
        "emission claim needs at least one fee input regardless of the fee amount ({fee}): \
         the reward vout consumes the whole mint, so pseudoOuts and the FCMP++ fee-side \
         anchor must come from a separate spendable output — fund the persona or wait \
         for maturity"
    )]
    ClaimFeeInputsRequired { fee: u64 },

    /// The assembled membership paths did not pair one path per witness
    /// record — an internal plumbing defect surfaced loudly rather than
    /// mis-indexed.
    #[error("membership paths diverged from the witness records: expected {expected}, got {got}")]
    PathCount { expected: usize, got: usize },

    /// The underlying sweep refused (a genuine shortfall, or arithmetic
    /// overflow — see the wrapped [`BondAssemblyError`]).
    #[error(transparent)]
    Assembly(#[from] BondAssemblyError),
}

#[cfg(test)]
#[path = "backing_set_tests.rs"]
mod tests;
