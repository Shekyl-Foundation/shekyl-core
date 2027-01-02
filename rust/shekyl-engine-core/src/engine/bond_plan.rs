// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! When a planned stake comes due, and how long it may wait past that
//! (`ARCHIVAL_BOND_POST_DELAY.md` BD-Q2, BD-Q3; how a plan ends, ruled
//! 2026-11-26).
//!
//! Pure arithmetic over the plan and the live records of the funding it
//! reserved. The dispatch driver reads it to decide what to sign, and the
//! staking read reads the same functions, so the two cannot disagree about
//! whether a plan is due.

use std::collections::BTreeMap;

use shekyl_curve_tree::reference::{select_reference_height, REF_ANCHOR_AGE};
use shekyl_engine_state::pending_post_block::{AdmissionWait, EntryGap, PlanWait};
use shekyl_engine_state::pscan_state::PFundingOutputRecord;
use shekyl_engine_state::PendingBondPlan;
use shekyl_types::{
    BlockCount, BlockHeight, ChainCount, GlobalOutputIndex, PCanonicalId, PSlot, TxHash,
};

use super::stake_timing::DEFAULT_ENTRY_GAP;

/// How long a plan may wait past its due block for a limited reason (a fee
/// above its funding, a node that is not the wallet's own) before it ends
/// and its funding is drained (BD-Q3 as ruled 2026-11-26: measured from the
/// due block; never the 94-block proof lifetime, because a plan holds no
/// proof).
///
/// **One draw window** (ruled 2026-11-27), read from the window's own
/// constant so it moves with BD-Q4: at 600 blocks a plan that cannot sign
/// gives up about 20 hours after it came due.
pub(crate) const PLAN_MAX_WAIT: BlockCount = BlockCount::from_raw(DEFAULT_ENTRY_GAP.as_blocks());

/// Where one live funding output sits: what a plan's anchor and an ended
/// plan's drain read of it. Filled from the scan's accrual by the dispatch
/// tick and from the sealed records by the staking read, so both compute
/// the same due from the same facts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FundingPlace {
    /// The persona slot that owns the output.
    pub(crate) p_slot: PSlot,
    /// The transaction that created the output: a plan takes up the output
    /// its own funding send paid, and no other.
    pub(crate) tx_hash: TxHash,
    /// The block the output is in.
    pub(crate) height: BlockHeight,
    /// The first height it can be spent at.
    pub(crate) spendable_height: BlockHeight,
}

impl From<&PFundingOutputRecord> for FundingPlace {
    fn from(record: &PFundingOutputRecord) -> Self {
        Self {
            p_slot: record.p_slot,
            tx_hash: record.tx_hash,
            height: record.height,
            spendable_height: record.spendable_height,
        }
    }
}

/// The scan's live coins by the slot they were paid to and the transaction
/// that paid them, as
/// [`PendingPostBlock::resolve_funding`](shekyl_engine_state::PendingPostBlock::resolve_funding)
/// takes them.
pub(crate) type LandedFunding = BTreeMap<(PSlot, TxHash), Vec<(GlobalOutputIndex, BlockHeight)>>;

/// Group the scan's live coins by the transaction that paid them.
pub(crate) fn landed_funding(funding: &BTreeMap<GlobalOutputIndex, FundingPlace>) -> LandedFunding {
    let mut landed = LandedFunding::new();
    for (gindex, place) in funding {
        landed
            .entry((place.p_slot, place.tx_hash))
            .or_default()
            .push((*gindex, place.height));
    }
    landed
}

/// The first tip at which the funding output can be swept into a bond
/// (BD-Q2): its leaf in the tree at the canonical reference, and its block
/// covered by the sealed persona scan, whose horizon trails the tip by
/// `reorg_depth`.
fn sweepable_from(record: &FundingPlace, reorg_depth: BlockCount) -> BlockHeight {
    let in_tree = record.spendable_height.saturating_add(REF_ANCHOR_AGE);
    let scanned = record.height.saturating_add(reorg_depth);
    in_tree.max(scanned)
}

/// The plan's due count on the daemon-claimed count clock (BD-Q2):
/// `max(a + 1 + draw, planned_at)`, where `a` is the latest
/// [`sweepable_from`] over the reserved funding, and no earlier than the end
/// of the gap after another persona's stop, if the plan took one
/// (`SINGLE_STAKE_ENTRY.md` SV-Q7): the later of the two anchors.
///
/// A due that falls before the first count the join is admissible at moves
/// to that count plus the plan's own fresh draw (`MARKET_STAKE_ENTRY.md`
/// SL-D17). Nothing is signed while it waits, so the wait never counts toward
/// [`PLAN_MAX_WAIT`], which runs from the count this returns.
///
/// `None` when a reserved output has no live record: it was spent by another
/// transaction or reorged away, and the plan cannot be signed against it.
pub(crate) fn plan_due(
    plan: &PendingBondPlan,
    funding: &BTreeMap<GlobalOutputIndex, FundingPlace>,
    reorg_depth: BlockCount,
) -> Option<ChainCount> {
    let mut anchor: Option<BlockHeight> = None;
    for gindex in &plan.funding_gindexes {
        let record = funding.get(gindex)?;
        let from = sweepable_from(record, reorg_depth);
        anchor = Some(anchor.map_or(from, |held| held.max(from)));
    }
    let anchor = anchor?;
    let anchored = ChainCount::with_tip(anchor)?.saturating_add(plan.draw);
    let due = anchored.max(plan.planned_at);
    let due = match plan.entry_gap {
        Some(EntryGap::Until(gap_end)) => due.max(gap_end),
        Some(EntryGap::AwaitingDrop) | None => due,
    };
    Some(match plan.admission {
        Some(AdmissionWait { from, draw }) if due < from => from.saturating_add(draw),
        Some(_) | None => due,
    })
}

/// Whether a stake due at `due` may be signed or first sent at `tip`: never
/// before its due (BD-Q2). The one gate for a plan's sign, a never-sent
/// post's re-sign and its first send, so a tip that a reorg took below the
/// due holds all three until the chain is back at it.
pub(crate) fn is_due(due: ChainCount, tip: ChainCount) -> bool {
    due <= tip
}

/// Whether a plan due at `due` has waited past its maximum at `tip`.
pub(crate) fn past_max_wait(due: ChainCount, tip: ChainCount) -> bool {
    tip >= due.saturating_add(PLAN_MAX_WAIT)
}

/// The canonical reference height for a post first sent at `tip`
/// (BD-Q3 Rule 1): `tip − REF_ANCHOR_AGE` on the daemon-claimed clock, so the
/// first send carries reference age 6 and the full proof lifetime. `None`
/// below the first legal reference.
pub(crate) fn canonical_reference(tip: ChainCount) -> Option<BlockHeight> {
    tip.tip().and_then(select_reference_height)
}

/// The stake one tick signs, and the count its maximum wait is measured
/// from. A plan contributes its scheduling due (`plan_due`). A post never
/// sent contributes the count it was signed at. The two are the same fact
/// by the time the tick holds them, so the stage is not a second field:
/// [`shekyl_engine_state::StakeStage`] already named the row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SignSubject {
    persona: PCanonicalId,
    due: ChainCount,
}

impl SignSubject {
    /// A sign this tick, for `persona`, whose maximum wait is measured from `due`.
    pub(crate) fn at(persona: PCanonicalId, due: ChainCount) -> Self {
        Self { persona, due }
    }

    /// The persona this tick signs for.
    pub(crate) fn persona(self) -> PCanonicalId {
        self.persona
    }

    /// The due the maximum wait is measured from.
    pub(crate) fn due(self) -> ChainCount {
        self.due
    }
}

/// What one attempt to sign a stake at its due block came to
/// (`ARCHIVAL_BOND_POST_DELAY.md` BD-Q3; how a plan ends, ruled 2026-11-26).
///
/// Defined with the plan, not in the dispatch driver: the engine that signs
/// produces it, and the driver only decides what to do with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PlanAttempt {
    /// The plan (or a post never sent) was replaced by a post signed at the
    /// canonical reference for this tick's tip. The driver marks and sends
    /// it in the same tick.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    Signed,
    /// The attempt was blocked. A temporary reason retries every tick; a
    /// limited one retries until the plan's maximum wait from its due block.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    Wait(PlanWait),
    /// The shards the bond owes can no longer be bonded. The plan ends at
    /// once and its funding is drained.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    Unbondable,
    /// The plan came due while another persona served, and that one has
    /// now stopped: the gap after its stop was drawn (`SINGLE_STAKE_ENTRY.md`
    /// SV-Q7, built against `DEFAULT_ENTRY_GAP_WINDOW`). The driver seals the
    /// gap's end, this tick's tip plus the draw, and the plan is due no
    /// earlier. Nothing was signed and nothing serves.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    StopGap(BlockCount),
    /// The record changed under the attempt, or it was already sent (BD-Q3
    /// Rule 1): nothing to record, and the next tick reads the new state.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    Raced,
}

#[cfg(test)]
mod tests {
    use super::*;
    use shekyl_engine_state::pscan_state::MintLineageOutput;
    use shekyl_engine_state::PlannedPosture;
    use shekyl_types::{PCanonicalId, PSlot};

    fn record(gindex: u64, height: u64, spendable: u64) -> PFundingOutputRecord {
        let mut r = crate::engine::test_support::funding_record(
            0,
            gindex,
            height,
            1_000,
            MintLineageOutput::ExternalTransfer,
        );
        r.spendable_height = BlockHeight::from_raw(spendable);
        r
    }

    fn plan(gindexes: &[u64], draw: u64, planned_at: u64) -> PendingBondPlan {
        PendingBondPlan {
            p_slot: PSlot::from_raw(0),
            persona: PCanonicalId::from_bytes([1; 32]),
            posture: PlannedPosture::SupportCompleteTree,
            draw: BlockCount::from_raw(draw),
            planned_at: ChainCount::from_raw(planned_at),
            funding_tx: shekyl_types::TxHash::from_bytes([0xFE; 32]),
            funding_gindexes: gindexes
                .iter()
                .copied()
                .map(GlobalOutputIndex::from_raw)
                .collect(),
            funded_through: BlockHeight::from_raw(1_300),
            wait: None,
            entry_gap: None,
            admission: None,
        }
    }

    /// BD-Q2's instant staker: a funding output at `h_f` anchors at
    /// `h_f + 720` (the scan's horizon dominates the leaf term), and a
    /// request at the anchor is due at count `a + 1 + s`.
    #[test]
    fn an_ordinary_funding_output_anchors_at_its_scan_horizon() {
        let depth = BlockCount::from_raw(720);
        let r = record(7, 1_000, 1_010);
        let funding = BTreeMap::from([(r.gindex, FundingPlace::from(&r))]);
        let due = plan_due(&plan(&[7], 37, 1_721), &funding, depth).expect("live funding");
        assert_eq!(due, ChainCount::from_raw(1_720 + 1 + 37));
    }

    /// The latest anchor governs a multi-input bond (BD-Q2).
    #[test]
    fn the_latest_funding_anchor_governs() {
        let depth = BlockCount::from_raw(720);
        let early = record(1, 1_000, 1_010);
        let late = record(2, 1_300, 1_310);
        let funding = BTreeMap::from([
            (early.gindex, FundingPlace::from(&early)),
            (late.gindex, FundingPlace::from(&late)),
        ]);
        let due = plan_due(&plan(&[1, 2], 0, 0), &funding, depth).expect("live funding");
        assert_eq!(due, ChainCount::from_raw(2_020 + 1));
    }

    /// Elapsed time counts: a request past `a + 1 + s` is due at once, with
    /// no added draw.
    #[test]
    fn a_late_request_is_due_at_its_own_count() {
        let depth = BlockCount::from_raw(720);
        let r = record(7, 1_000, 1_010);
        let funding = BTreeMap::from([(r.gindex, FundingPlace::from(&r))]);
        let due = plan_due(&plan(&[7], 5, 9_000), &funding, depth).expect("live funding");
        assert_eq!(due, ChainCount::from_raw(9_000));
    }

    /// SV-Q7: the gap after another persona's stop is a second anchor, and
    /// the later one governs; awaiting the stop adds nothing to the due (the
    /// sign waits instead). Red edit: return `due` for `Until` in `plan_due`.
    #[test]
    fn the_entry_gap_is_a_second_anchor_and_the_later_governs() {
        let depth = BlockCount::from_raw(720);
        let r = record(7, 1_000, 1_010);
        let funding = BTreeMap::from([(r.gindex, FundingPlace::from(&r))]);
        let with = |gap| PendingBondPlan {
            entry_gap: Some(gap),
            ..plan(&[7], 37, 1_721)
        };
        let own = ChainCount::from_raw(1_720 + 1 + 37);
        let later = ChainCount::from_raw(5_000);
        assert_eq!(
            plan_due(&with(EntryGap::Until(later)), &funding, depth),
            Some(later)
        );
        assert_eq!(
            plan_due(
                &with(EntryGap::Until(ChainCount::from_raw(10))),
                &funding,
                depth
            ),
            Some(own)
        );
        assert_eq!(
            plan_due(&with(EntryGap::AwaitingDrop), &funding, depth),
            Some(own)
        );
    }

    /// SL-D17: a due before the first admissible count moves to that count
    /// plus the fresh draw, and its maximum wait runs from there; a due at or
    /// past it is unchanged. Red edit: return `due` for both arms in
    /// `plan_due` (the post is sent early and refused, and the plan ends
    /// waited out before its join was ever admissible).
    #[test]
    fn a_due_before_admission_moves_to_it_plus_the_fresh_draw() {
        let depth = BlockCount::from_raw(720);
        let r = record(7, 1_000, 1_010);
        let funding = BTreeMap::from([(r.gindex, FundingPlace::from(&r))]);
        let own = ChainCount::from_raw(1_720 + 1 + 37);
        let due = |from: u64| {
            let plan = PendingBondPlan {
                admission: Some(AdmissionWait {
                    from: ChainCount::from_raw(from),
                    draw: BlockCount::from_raw(11),
                }),
                ..plan(&[7], 37, 1_721)
            };
            plan_due(&plan, &funding, depth).expect("live funding")
        };
        let from = 20_000;
        assert_eq!(due(from), ChainCount::from_raw(from + 11));
        assert!(!is_due(due(from), ChainCount::from_raw(from + 10)));
        assert!(is_due(due(from), ChainCount::from_raw(from + 11)));
        assert!(
            !past_max_wait(due(from), ChainCount::from_raw(from + 11)),
            "the wait for admission is not part of the maximum"
        );
        assert_eq!(due(own.to_raw()), own);
        assert_eq!(due(own.to_raw() - 1), own);
        assert_eq!(
            due(own.to_raw() + 1),
            ChainCount::from_raw(own.to_raw() + 12)
        );
    }

    /// A reserved output with no live record has no due: it was spent.
    #[test]
    fn a_missing_funding_record_has_no_due() {
        let funding = BTreeMap::new();
        assert_eq!(
            plan_due(&plan(&[7], 5, 0), &funding, BlockCount::from_raw(720)),
            None
        );
    }
}
