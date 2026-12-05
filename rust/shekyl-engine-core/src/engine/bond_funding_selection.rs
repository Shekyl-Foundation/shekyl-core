// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The two selections over a persona's funding records, the `#[path]`
//! sibling of `bond_assembly.rs`, which re-exports them.
//!
//! - [`sweep_funding_outputs`] consumes everything eligible or refuses by
//!   name (the bond post and the claim's fee sweep, GF-4b §3.1).
//! - [`select_exit_funding`] takes the longest largest-first prefix that
//!   funds the terminal exit at its own price.
//!
//! Both start from one definition of eligibility (slot, reservation,
//! maturity), and only they construct a [`FundingSelection`].

use shekyl_engine_state::pscan_state::PFundingOutputRecord;
use shekyl_types::{BlockHeight, GlobalOutputIndex, PSlot};
use shekyl_units::AtomicUnits;

use super::{BondAssemblyError, FundingSpendLimit, SpentRecordsDurablyPruned};

/// The outcome of a funding selection: the consumed funding records
/// (oldest-first order preserved) and their exact sum.
///
/// **Invariant — `records` is non-empty.** `selection_of` is the sole
/// constructor, and both selections ([`sweep_funding_outputs`] and
/// [`select_exit_funding`]) reach it only past the empty-set refusal, so
/// possession of a `FundingSelection` is proof of ≥1 funding record. Callers
/// rely on this (the orchestrator indexes `paths[0]` after a length-equality
/// check against `records`); do not add a constructor that can bypass the
/// refusal.
///
/// Redacted `Debug` via the contained records' own redaction; the struct adds
/// nothing renderable beyond the total, so it derives nothing.
pub(crate) struct FundingSelection {
    /// The swept records, in deterministic (oldest-first) order.
    pub records: Vec<PFundingOutputRecord>,
    /// Exact sum of the swept records' amounts.
    pub total: AtomicUnits,
}

/// How many funding spends [`sweep_funding_outputs`] takes for this
/// eligible set: all of it, or a refusal by name past `funding_limit`.
///
/// The count does not depend on the amount the set must cover. A caller
/// that prices a fee from the count reads it here, then sweeps once at that
/// fee. The records themselves still leave only through
/// [`sweep_funding_outputs`].
pub(crate) fn eligible_funding_count<'a, I>(
    _pruning_landed: &SpentRecordsDurablyPruned,
    records: I,
    p_slot: PSlot,
    reserved: &std::collections::BTreeSet<GlobalOutputIndex>,
    reference_height: BlockHeight,
    funding_limit: FundingSpendLimit,
) -> Result<usize, BondAssemblyError>
where
    I: IntoIterator<Item = &'a PFundingOutputRecord>,
{
    Ok(sweepable_funding(records, p_slot, reserved, reference_height, funding_limit)?.len())
}

/// The persona's spendable, unreserved funding records at
/// `reference_height`, oldest-first `(height, gindex)`.
///
/// Both selections start here, so eligibility has one definition: the slot
/// filter, the reservation union and the maturity anchor of
/// [`sweep_funding_outputs`]'s step 1.
fn eligible_funding<'a, I>(
    records: I,
    p_slot: PSlot,
    reserved: &std::collections::BTreeSet<GlobalOutputIndex>,
    reference_height: BlockHeight,
) -> Vec<&'a PFundingOutputRecord>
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
    eligible
}

/// The consume-everything selection: every eligible record, refused by name
/// when the set is longer than `funding_limit`.
///
/// The limit is applied before the sufficiency arithmetic, so a shortfall
/// reported after it is a shortfall of the selection that would actually
/// assemble.
fn sweepable_funding<'a, I>(
    records: I,
    p_slot: PSlot,
    reserved: &std::collections::BTreeSet<GlobalOutputIndex>,
    reference_height: BlockHeight,
    funding_limit: FundingSpendLimit,
) -> Result<Vec<&'a PFundingOutputRecord>, BondAssemblyError>
where
    I: IntoIterator<Item = &'a PFundingOutputRecord>,
{
    let eligible = eligible_funding(records, p_slot, reserved, reference_height);
    if eligible.len() > funding_limit.get() {
        return Err(BondAssemblyError::TooManyFundingInputs {
            count: eligible.len(),
            max: funding_limit.get(),
        });
    }
    non_empty(eligible)
}

/// An empty selection refuses structurally, before any arithmetic.
///
/// Never as a `0 < required` shortfall, which would conflate "nothing to
/// sweep" with "records exist but sum short" (the all-zero-amount case
/// makes the two genuinely different states with different remedies). This
/// is also what makes [`FundingSelection`] non-empty by construction, so
/// the downstream `assemble_tx` / `paths[0]` path never indexes an empty
/// vec.
fn non_empty<T>(selected: Vec<T>) -> Result<Vec<T>, BondAssemblyError> {
    if selected.is_empty() {
        Err(BondAssemblyError::NoSpendableFunding)
    } else {
        Ok(selected)
    }
}

/// The selected records, cloned out in the order given, with their exact
/// sum.
///
/// One pass sums and materializes the records together, so the reported
/// `total` cannot drift from the `records` returned (the change-split
/// invariant `funding == change + fee + credit` relies on that agreement).
/// Both selections call it after [`non_empty`], which is what keeps
/// [`FundingSelection`] non-empty.
fn selection_of<'a>(
    selected: impl IntoIterator<Item = &'a PFundingOutputRecord>,
) -> Result<FundingSelection, BondAssemblyError> {
    let mut total = AtomicUnits::ZERO;
    let mut records = Vec::new();
    for record in selected {
        total = total
            .checked_add(record.amount)
            .ok_or(BondAssemblyError::AmountOverflow)?;
        records.push(record.clone());
    }
    Ok(FundingSelection { records, total })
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
///
/// [`derive_p_source_secrets_bundle`]: crate::engine::stake_engine::derive_p_source_secrets_bundle
pub(crate) fn sweep_funding_outputs<'a, I>(
    _pruning_landed: &SpentRecordsDurablyPruned,
    records: I,
    p_slot: PSlot,
    reserved: &std::collections::BTreeSet<GlobalOutputIndex>,
    required: AtomicUnits,
    reference_height: BlockHeight,
    funding_limit: FundingSpendLimit,
) -> Result<FundingSelection, BondAssemblyError>
where
    I: IntoIterator<Item = &'a PFundingOutputRecord>,
{
    // The entire eligible set, no early break: a subset is inexpressible
    // from here down.
    let selection = selection_of(sweepable_funding(
        records,
        p_slot,
        reserved,
        reference_height,
        funding_limit,
    )?)?;
    if selection.total < required {
        return Err(BondAssemblyError::InsufficientFunding {
            available: selection.total.to_raw(),
            required: required.to_raw(),
        });
    }
    Ok(selection)
}

/// What one funding count asks of the exit's sources: the shape priced at
/// that count, and the amount its price requires the funding records to
/// cover.
pub(crate) struct FundingCharge<S> {
    /// The shape priced at the count.
    pub priced: S,
    /// What the funding records must cover at that price.
    pub required: AtomicUnits,
}

/// A funding selection and the priced shape it was chosen at.
///
/// The exit's fee depends on its input count, so the records and the price
/// leave [`select_exit_funding`] together, and the build confirms its weight
/// against `priced`, never against a second pricing of the same count.
pub(crate) struct PricedFunding<S> {
    /// The selected records, oldest-first.
    pub selection: FundingSelection,
    /// The shape priced at `selection`'s count.
    pub priced: S,
}

/// The terminal exit's funding: the longest largest-first prefix of the
/// eligible set, at most `funding_limit` records, that funds itself at its
/// own price.
///
/// The exit owes no consume-everything invariant: what it leaves stays
/// spendable, and the retired persona's drain sweeps it. It still takes as
/// much as it can fund, because its released collateral can carry the fee
/// of records too small to fund a drain pass of their own.
///
/// Its fee grows with its count, so the whole set is not always the most
/// fundable selection: a record worth less than the fee it adds can sink a
/// set that a shorter prefix funds. `charge(count)` prices the exit at
/// `count` funding spends. The walk prices every count from the longest
/// down and takes the first that funds. It does not stop at a refusal,
/// because fundability need not be monotone in the count.
///
/// Largest-first, ties oldest-first `(height, gindex)`; the kept records
/// are restored to oldest-first wire order. Refuses
/// [`BondAssemblyError::NoSpendableFunding`] for an empty eligible set, and
/// [`BondAssemblyError::InsufficientFunding`] at the longest prefix's
/// charge when no prefix funds. A pricing error is the caller's, returned
/// as it is.
pub(crate) fn select_exit_funding<'a, I, S, E>(
    _pruning_landed: &SpentRecordsDurablyPruned,
    records: I,
    p_slot: PSlot,
    reserved: &std::collections::BTreeSet<GlobalOutputIndex>,
    reference_height: BlockHeight,
    funding_limit: FundingSpendLimit,
    mut charge: impl FnMut(usize) -> Result<FundingCharge<S>, E>,
) -> Result<PricedFunding<S>, E>
where
    I: IntoIterator<Item = &'a PFundingOutputRecord>,
    E: From<BondAssemblyError>,
{
    let mut largest_first = eligible_funding(records, p_slot, reserved, reference_height);
    largest_first.sort_by(|a, b| {
        b.amount
            .cmp(&a.amount)
            .then(a.height.cmp(&b.height))
            .then(a.gindex.cmp(&b.gindex))
    });
    largest_first.truncate(funding_limit.get());
    let largest_first = non_empty(largest_first)?;

    let mut prefix_totals = Vec::with_capacity(largest_first.len());
    let mut running = AtomicUnits::ZERO;
    for record in &largest_first {
        running = running
            .checked_add(record.amount)
            .ok_or(BondAssemblyError::AmountOverflow)?;
        prefix_totals.push(running);
    }

    let mut longest_shortfall = None;
    for (index, &available) in prefix_totals.iter().enumerate().rev() {
        let count = index + 1;
        let FundingCharge { priced, required } = charge(count)?;
        if available >= required {
            let mut kept = largest_first[..count].to_vec();
            kept.sort_by_key(|r| (r.height, r.gindex));
            return Ok(PricedFunding {
                selection: selection_of(kept)?,
                priced,
            });
        }
        longest_shortfall.get_or_insert(BondAssemblyError::InsufficientFunding {
            available: available.to_raw(),
            required: required.to_raw(),
        });
    }
    Err(longest_shortfall
        .expect("a non-empty selection prices at least its longest prefix")
        .into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::bond_assembly::MAX_RETENTION_FUNDING_INPUTS;
    use crate::engine::test_support::funding_record;
    use shekyl_engine_state::pscan_state::MintLineageOutput;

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
            FundingSpendLimit::CAP,
        )
    }

    /// The exit's selection over `records` (slot 0, nothing reserved, every
    /// record mature), charged `required(count)` at each count. The priced
    /// shape is the count itself, so a test reads which count was chosen.
    fn select_exit(
        records: &[PFundingOutputRecord],
        required: impl Fn(usize) -> u64,
    ) -> Result<PricedFunding<usize>, BondAssemblyError> {
        select_exit_funding(
            &SpentRecordsDurablyPruned::for_test(),
            records,
            shekyl_types::PSlot::from_raw(0),
            &Default::default(),
            BlockHeight::from_raw(REF_HEIGHT),
            FundingSpendLimit::CAP,
            |count| {
                Ok(FundingCharge {
                    priced: count,
                    required: AtomicUnits::from_raw(required(count)),
                })
            },
        )
    }

    /// A pool past the headroom refuses the sweep by name before any
    /// arithmetic. The transaction carries its own non-funding vin, so one
    /// record past the headroom is one vin over the consensus cap.
    #[test]
    fn the_sweep_names_a_pool_past_the_vin_headroom() {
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

    /// Exactly the headroom passes both selections whole: the bound is the
    /// funding-input count, not the vin count the tx ends up with.
    #[test]
    fn a_pool_at_the_headroom_is_taken_whole_by_both_selections() {
        let records: Vec<_> = (0..MAX_RETENTION_FUNDING_INPUTS as u64)
            .map(|g| record(g, g, 10))
            .collect();
        let swept = sweep(&records, 0, &Default::default(), 0, REF_HEIGHT)
            .expect("at the headroom, the sweep admits the whole set");
        assert_eq!(swept.records.len(), MAX_RETENTION_FUNDING_INPUTS);
        let exit = select_exit(&records, |_| 0).expect("a free exit funds the whole set");
        assert_eq!(exit.selection.records.len(), MAX_RETENTION_FUNDING_INPUTS);
        assert_eq!(exit.priced, MAX_RETENTION_FUNDING_INPUTS);
    }

    /// The exit selects the covering record over older dust: dust records
    /// past the headroom must not shadow the one newer record that funds the
    /// requirement (an oldest-first truncation refused this shape forever,
    /// re-selecting the same dust on every retry), and the kept subset is
    /// restored to oldest-first wire order.
    #[test]
    fn the_exit_selects_a_covering_record_over_older_dust() {
        let mut records: Vec<_> = (0..=MAX_RETENTION_FUNDING_INPUTS as u64 + 1)
            .map(|g| record(g, g, 1))
            .collect();
        let whale = MAX_RETENTION_FUNDING_INPUTS as u64 + 2;
        records.push(record(whale, whale, 1_000));
        let exit = select_exit(&records, |_| 900).expect("the capped subset covers via the whale");
        let selection = exit.selection;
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

    /// Equal amounts tie-break oldest-first, and when no prefix funds, the
    /// refusal names the longest prefix's total and its charge.
    #[test]
    fn the_exit_ties_oldest_and_names_the_longest_shortfall() {
        let records: Vec<_> = (0..MAX_RETENTION_FUNDING_INPUTS as u64 + 3)
            .map(|g| record(g, g, 10))
            .collect();
        let exit = select_exit(&records, |_| 0).expect("a free exit funds");
        assert_eq!(
            picked_gindexes(&exit.selection),
            (0..MAX_RETENTION_FUNDING_INPUTS as u64).collect::<Vec<_>>(),
            "equal amounts tie-break oldest-first"
        );

        let capped_total = 10 * MAX_RETENTION_FUNDING_INPUTS as u64;
        let Err(err) = select_exit(&records, |_| capped_total + 5) else {
            panic!("full pool covers but no capped prefix can");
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

    /// The exit's fee grows with its count, so dust that adds less than its
    /// own fee can sink the whole set while a shorter prefix funds. The
    /// selection takes the longest prefix that funds itself at its own
    /// price, and returns the shape priced at that count.
    #[test]
    fn the_exit_drops_dust_that_costs_more_than_it_adds() {
        // One covering record and three dust records, each newer. Every
        // input costs 5 more; dust adds 1.
        let records = vec![
            record(1, 1, 1),
            record(2, 2, 1),
            record(3, 3, 1_000),
            record(4, 4, 1),
        ];
        let required = |count: usize| 995 + 5 * (count as u64 - 1);
        // The whole set (1 003 against 1 010) and three records (1 002
        // against 1 005) fall short; two records (1 001 against 1 000) fund.
        let exit = select_exit(&records, required).expect("a shorter prefix funds the exit");
        assert_eq!(exit.priced, 2, "the shape is priced at the kept count");
        assert_eq!(picked_gindexes(&exit.selection), vec![1, 3]);
        assert_eq!(exit.selection.total, AtomicUnits::from_raw(1_001));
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
}
