// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What a bond post and a terminal exit spend of a persona's funding
//! records, the `#[path]` sibling of `bond_assembly.rs`, which re-exports
//! them.
//!
//! - [`plan_funding`] is the bond post's: the one output its plan's own
//!   funding send paid, or a refusal by name.
//! - [`select_exit_funding`] takes the longest largest-first prefix that
//!   funds the terminal exit at its own price.

use shekyl_engine_state::pscan_state::PFundingOutputRecord;
use shekyl_types::{BlockHeight, GlobalOutputIndex, PSlot};
use shekyl_units::AtomicUnits;

use super::{BondAssemblyError, FundingSpendLimit, SpentRecordsDurablyPruned};

/// The outcome of the exit's selection: the consumed funding records
/// (oldest-first order preserved) and their exact sum.
///
/// **Invariant — `records` is non-empty.** `selection_of` is the sole
/// constructor, and [`select_exit_funding`] reaches it only past the
/// empty-set refusal; do not add a constructor that can bypass it.
///
/// Redacted `Debug` via the contained records' own redaction; the struct adds
/// nothing renderable beyond the total, so it derives nothing.
pub(crate) struct FundingSelection {
    /// The swept records, in deterministic (oldest-first) order.
    pub records: Vec<PFundingOutputRecord>,
    /// Exact sum of the swept records' amounts.
    pub total: AtomicUnits,
}

/// The bond post's funding: exactly the output its plan's funding send paid
/// (`MARKET_STAKE_ENTRY.md` SL-D13, condition 3).
///
/// `own` is the plan's `funding_gindexes`, or the never-sent post's. The plan
/// took it up by the send's transaction id
/// ([`PendingPostBlock::resolve_funding`](shekyl_engine_state::PendingPostBlock::resolve_funding)),
/// so a coin anyone else sent to the persona is never in it, and the post
/// spends one funding input whatever else the address holds. The record must
/// be `p_slot`'s: the actor derives its spend secrets with that persona's
/// keys.
///
/// The [`SpentRecordsDurablyPruned`] witness is what makes "present" mean
/// "unspent": a confirmed spend removes its record.
///
/// # Errors
///
/// [`BondAssemblyError::PlanFundingGone`] when the output is not among the
/// unspent records, and [`BondAssemblyError::OutputNotYetDrained`] when it
/// matures after `reference_height`, whose tree then has no leaf for it.
pub(crate) fn plan_funding<'a, I>(
    _pruning_landed: &SpentRecordsDurablyPruned,
    records: I,
    p_slot: PSlot,
    own: &[GlobalOutputIndex],
    reference_height: BlockHeight,
) -> Result<PFundingOutputRecord, BondAssemblyError>
where
    I: IntoIterator<Item = &'a PFundingOutputRecord>,
{
    let &[gindex] = own else {
        return Err(BondAssemblyError::PlanFundingGone);
    };
    let record = records
        .into_iter()
        .find(|r| r.p_slot == p_slot && r.gindex == gindex)
        .ok_or(BondAssemblyError::PlanFundingGone)?;
    if !shekyl_curve_tree::in_tree_at_reference(record.spendable_height, reference_height) {
        return Err(BondAssemblyError::OutputNotYetDrained {
            gindex: gindex.to_raw(),
        });
    }
    Ok(record.clone())
}

/// The persona's spendable, unreserved funding records at
/// `reference_height`, oldest-first `(height, gindex)`.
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
/// The caller passes it what [`non_empty`] admitted, which is what keeps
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

    fn record(gindex: u64, height: u64, amount: u64) -> PFundingOutputRecord {
        funding_record(
            0,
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

    /// The post's funding for slot 0 over `records`, its plan's being `own`.
    fn funding(
        records: &[PFundingOutputRecord],
        own: &[u64],
        reference_height: u64,
    ) -> Result<PFundingOutputRecord, BondAssemblyError> {
        let own: Vec<_> = own
            .iter()
            .copied()
            .map(GlobalOutputIndex::from_raw)
            .collect();
        plan_funding(
            &SpentRecordsDurablyPruned::for_test(),
            records,
            PSlot::from_raw(0),
            &own,
            BlockHeight::from_raw(reference_height),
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

    /// A coin somebody else sent to the persona before its post, older and
    /// larger than the plan's funding, is not spent: the post's one funding
    /// input is the plan's own (`MARKET_STAKE_ENTRY.md` SL-D13, condition 3).
    #[test]
    fn the_post_spends_its_plans_funding_and_no_other_coin() {
        let records = vec![record(1, 5, 9_000), record(2, 10, 600), record(3, 20, 50)];
        let spent = funding(&records, &[2], REF_HEIGHT).expect("the plan's funding is there");
        assert_eq!(spent.gindex, GlobalOutputIndex::from_raw(2));
    }

    /// The plan's output gone refuses by name, whatever else is there: no
    /// other coin stands in for it. Another persona's record of the same
    /// index is not it either.
    #[test]
    fn a_missing_plan_funding_refuses_by_name() {
        let gone = |records: &[PFundingOutputRecord], own: &[u64]| {
            matches!(
                funding(records, own, REF_HEIGHT),
                Err(BondAssemblyError::PlanFundingGone)
            )
        };
        assert!(gone(&[record(1, 5, 9_000)], &[2]));
        assert!(gone(&[], &[2]));
        assert!(gone(&[record(1, 5, 9_000)], &[]));
        let other = funding_record(1, 2, 10, 600, MintLineageOutput::ExternalTransfer);
        assert!(gone(&[other], &[2]));
    }

    /// Funding that matures at the reference has no leaf in its tree: the
    /// post waits for it.
    #[test]
    fn immature_plan_funding_waits() {
        let mut immature = record(2, 10, 600);
        immature.spendable_height = BlockHeight::from_raw(25);
        assert!(matches!(
            funding(&[immature.clone()], &[2], 25),
            Err(BondAssemblyError::OutputNotYetDrained { gindex: 2 })
        ));
        assert!(funding(&[immature], &[2], 26).is_ok());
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
}
