// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What a bond post spends of a persona's funding records, the `#[path]`
//! sibling of `bond_assembly.rs`, which re-exports it: the one output its
//! plan's own funding send paid, or a refusal by name.
//!
//! What a claim, a release and a drain spend is the persona's pair
//! ([`BackingSet`](crate::engine::backing_set::BackingSet)).

use shekyl_engine_state::pscan_state::PFundingOutputRecord;
use shekyl_engine_state::{SpendHorizon, SpendReadiness};
use shekyl_types::{GlobalOutputIndex, PSlot};

use super::{BondAssemblyError, SpentRecordsDurablyPruned};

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
/// is not ready at `horizon` ([`PFundingOutputRecord::ready`]): it matures
/// after the reference, whose tree then has no leaf for it, or its block is
/// not yet the session's reorg depth deep.
pub(crate) fn plan_funding<'a, I>(
    _pruning_landed: &SpentRecordsDurablyPruned,
    records: I,
    p_slot: PSlot,
    own: &[GlobalOutputIndex],
    horizon: SpendHorizon,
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
    let ready = match horizon.readiness() {
        SpendReadiness::TreeOnly(r) => record.ready(r),
        SpendReadiness::TreeAndDepth(r) => record.ready(r),
    };
    if !ready {
        let in_tree = horizon
            .reference()
            .is_some_and(|r| shekyl_curve_tree::in_tree_at_reference(record.spendable_height, r));
        return Err(if in_tree {
            BondAssemblyError::FundingNotYetDeep {
                gindex: gindex.to_raw(),
                wait: horizon.wait(record.height, record.spendable_height),
            }
        } else {
            BondAssemblyError::OutputNotYetDrained {
                gindex: gindex.to_raw(),
            }
        });
    }
    Ok(record.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::test_support::funding_record;
    use shekyl_curve_tree::REF_ANCHOR_AGE;
    use shekyl_engine_state::pscan_state::MintLineageOutput;
    use shekyl_engine_state::MIN_REORG_DEPTH;
    use shekyl_types::{BlockCount, BlockHeight};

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
            horizon_at(reference_height, MIN_REORG_DEPTH),
        )
    }

    /// The horizon of a spend that anchors at `reference_height`, built at
    /// the tip that reference is the canonical one for.
    fn horizon_at(reference_height: u64, reorg_depth: BlockCount) -> SpendHorizon {
        let reference = BlockHeight::from_raw(reference_height);
        SpendHorizon::anchored(
            reference.saturating_add(REF_ANCHOR_AGE),
            reference,
            reorg_depth,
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

    /// A session that follows reorgs 25 deep posts no bond from funding 24
    /// blocks deep, though its leaf is long in the reference's tree; at 25
    /// deep it does (`spend readiness = max(17, depth)`). Red edit: check
    /// only the tree in [`plan_funding`].
    #[test]
    fn the_post_waits_for_the_sessions_reorg_depth() {
        let depth = BlockCount::from_raw(25);
        let block = 100;
        let at = |deep: u64| {
            let tip = BlockHeight::from_raw(block + deep);
            let horizon = SpendHorizon::anchored(tip, tip - REF_ANCHOR_AGE, depth);
            plan_funding(
                &SpentRecordsDurablyPruned::for_test(),
                &[record(2, block, 600)],
                PSlot::from_raw(0),
                &[GlobalOutputIndex::from_raw(2)],
                horizon,
            )
        };
        assert!(matches!(
            at(24),
            Err(BondAssemblyError::FundingNotYetDeep { gindex: 2, wait })
                if wait == BlockCount::ONE
        ));
        assert!(at(25).is_ok());
    }
}
