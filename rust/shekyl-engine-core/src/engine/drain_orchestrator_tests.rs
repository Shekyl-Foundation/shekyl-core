// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Unit tests for `drain_orchestrator`, in a `#[path]` sibling so the
//! production source stays under the engine-decomposition ratchet's
//! `NEW_FILE_CAP` (the pattern the crate's other `*_tests.rs` siblings
//! follow). Both files are scanned by the ratchet; this one is well under
//! the cap on its own.

use super::*;
use crate::engine::test_support::funding_record;
use shekyl_curve_tree::REF_ANCHOR_AGE;
use shekyl_engine_state::pscan_state::MintLineageOutput;
use shekyl_engine_state::{SpendHorizon, MIN_REORG_DEPTH};
use shekyl_types::{BlockCount, BlockHeight};

/// A mature funding record: `funding_record` derives
/// `spendable_height = height + SPENDABLE_AGE (10)`, so a record minted at
/// height 90 matures at 100 and is in the tree — provable — at every
/// reference height from 101 on (`in_tree_at_reference`: the tree committed
/// at a height holds leaves matured by the block before it).
fn mature(gindex: u64, amount: u64) -> PFundingOutputRecord {
    funding_record(0, gindex, 90, amount, MintLineageOutput::BondPostChange)
}

/// The first reference height at which [`mature`] records are provable.
const REF: u64 = 101;

/// A coin somebody else sent to the persona's address.
fn sent_by_a_stranger(gindex: u64, amount: u64) -> PFundingOutputRecord {
    funding_record(0, gindex, 90, amount, MintLineageOutput::ExternalTransfer)
}

/// What an exited persona's drain spends.
fn exited() -> DrainCoins {
    DrainCoins::PersonasOwn
}

#[test]
fn scoped_records_keeps_own_slot_and_drops_reserved() {
    use shekyl_types::PSlot;

    let s = |slot: u32, g: u64| funding_record(slot, g, 90, 100, MintLineageOutput::BondPostChange);
    // slot 0: g1 (keep), g2 (reserved → drop), g4 (keep); slot 1: g3 (foreign → drop).
    let records = [s(0, 1), s(0, 2), s(1, 3), s(0, 4)];
    let reserved: BTreeSet<GlobalOutputIndex> =
        [GlobalOutputIndex::from_raw(2)].into_iter().collect();

    let kept = scoped_records(
        &SpentRecordsDurablyPruned::for_test(),
        &records,
        PSlot::from_raw(0),
        &reserved,
    );
    let gindexes: Vec<u64> = kept.iter().map(|r| r.gindex.to_raw()).collect();
    assert_eq!(
        gindexes,
        vec![1, 4],
        "keep slot-0 unreserved records; drop the reserved g2 and the foreign-slot g3"
    );
}

/// The coins a drain of `owed` spends, by index.
fn swept(
    records: &[PFundingOutputRecord],
    owed: &DrainCoins,
    reserved: &[u64],
) -> Result<Vec<u64>, DrainOrchestrationError> {
    let horizon = SpendHorizon::anchored(
        BlockHeight::from_raw(REF + 6),
        BlockHeight::from_raw(REF),
        MIN_REORG_DEPTH,
    );
    swept_at(records, owed, reserved, horizon)
}

/// [`swept`] at `horizon`.
fn swept_at(
    records: &[PFundingOutputRecord],
    owed: &DrainCoins,
    reserved: &[u64],
    horizon: SpendHorizon,
) -> Result<Vec<u64>, DrainOrchestrationError> {
    let reserved = reserved
        .iter()
        .copied()
        .map(GlobalOutputIndex::from_raw)
        .collect();
    owed.coins(
        &SpentRecordsDurablyPruned::for_test(),
        records,
        shekyl_types::PSlot::from_raw(0),
        &reserved,
        horizon,
    )
    .map(|coins| coins.iter().map(|r| r.gindex.to_raw()).collect())
}

/// The exit drain spends exactly the persona's two coins, the same pair its
/// claim and its release designate (`MARKET_STAKE_ENTRY.md` SL-D13, conditions
/// 2 and 3). A stranger's coins, sent before or after and worth more, do not
/// add an input: a third would mark the drain, and consensus would not refuse
/// it.
#[test]
fn the_exit_drain_spends_two_inputs_beside_a_strangers_coins() {
    let records = [
        sent_by_a_stranger(3, 9_000),
        mature(10, 40),
        mature(11, 60),
        sent_by_a_stranger(20, 9_000),
    ];
    assert_eq!(swept(&records, &exited(), &[]).expect("a pair"), [10, 11]);
}

/// The pair drains whole or not at all. A claim made after the exit holds the
/// two coins until it confirms, and one that has not matured waits; neither
/// leaves a one-input drain behind. Three coins are a wallet state no persona
/// transaction makes.
#[test]
fn an_exit_drain_never_spends_part_of_the_pair() {
    let pair = [mature(10, 40), mature(11, 60)];
    assert!(matches!(
        swept(&pair, &exited(), &[11]),
        Err(DrainOrchestrationError::Pair(PersonaPairError::InFlight))
    ));

    let mut half = pair.clone();
    half[1].spendable_height = BlockHeight::from_raw(REF); // matures at the reference: not in its tree
    assert!(matches!(
        swept(&half, &exited(), &[]),
        Err(DrainOrchestrationError::Pair(
            PersonaPairError::NotYetProvable { .. }
        ))
    ));

    let three = [mature(10, 40), mature(11, 60), mature(12, 5)];
    assert!(matches!(
        swept(&three, &exited(), &[]),
        Err(DrainOrchestrationError::Pair(PersonaPairError::NotAPair {
            coins: 3
        }))
    ));
}

/// A fully slashed persona's drain spends exactly its two coins: the change
/// and the last reward, beside a stranger's coins worth more
/// (`MARKET_STAKE_ENTRY.md` SL-D13, "The exit drain spends exactly two
/// inputs"). The stake lifecycle's owner starts it only from a slash kept at
/// the wallet's reorg depth (`stake_lifecycle/zero_step_tests.rs`).
#[test]
fn a_fully_slashed_personas_drain_spends_its_change_and_last_reward() {
    let slashed = exited();
    let records = [
        sent_by_a_stranger(3, 9_000),
        mature(10, 40),
        funding_record(0, 11, 90, 60, MintLineageOutput::EmissionReward),
        sent_by_a_stranger(20, 9_000),
    ];
    assert_eq!(swept(&records, &slashed, &[]).expect("a pair"), [10, 11]);
}

/// An ended plan returns the funding its own transaction paid. That coin has
/// the same lineage as a stranger's: only its index tells them apart. Until it
/// is spendable there is nothing to send back.
#[test]
fn an_ended_plans_drain_returns_its_own_funding() {
    let ended = DrainCoins::PlanFunding(vec![GlobalOutputIndex::from_raw(4)]);
    let records = [sent_by_a_stranger(3, 9_000), sent_by_a_stranger(4, 500)];
    assert_eq!(swept(&records, &ended, &[]).expect("funded"), [4]);

    let waits = |records: &[PFundingOutputRecord], reserved: &[u64]| {
        assert!(matches!(
            swept(records, &ended, reserved),
            Err(DrainOrchestrationError::Plan(
                DrainError::SweepNothingSpendable
            ))
        ));
    };
    waits(&records[..1], &[]);
    waits(&records, &[4]);
}

/// A plan's funding partly spent by another transaction still returns the
/// rest, in one drain. The wallet funds a stake with one coin, so it does not
/// make this state itself. Red edit: compare the coins with the plan's whole
/// list, and the coin that is gone holds the rest for good.
#[test]
fn an_ended_plans_drain_returns_what_is_left_of_its_funding() {
    let ended = DrainCoins::PlanFunding([4, 5, 6].map(GlobalOutputIndex::from_raw).to_vec());
    // Coin 5 was spent, so the scan holds no record of it.
    let mut records = [sent_by_a_stranger(4, 500), sent_by_a_stranger(6, 700)];
    assert_eq!(swept(&records, &ended, &[]).expect("the rest"), [4, 6]);

    records[1].spendable_height = BlockHeight::from_raw(REF);
    assert!(
        matches!(
            swept(&records, &ended, &[]),
            Err(DrainOrchestrationError::Plan(
                DrainError::SweepNothingSpendable
            ))
        ),
        "one of the rest has not matured: they go back together"
    );
}

/// The sweep pays everything past the fee, and what cannot give both principal
/// outputs one atomic unit is dust. Boundary exact: net 1 is still dust, net 2
/// is the smallest sweep. Red edit: drop the split filter, and net 1 reaches
/// the assembly, which refuses it as an internal fault.
#[test]
fn a_sweep_pays_its_total_less_the_fee_or_is_dust() {
    let pays = |total: u64, fee: u64| {
        sweep_payment(AtomicUnits::from_raw(total), AtomicUnits::from_raw(fee))
            .map(AtomicUnits::to_raw)
    };
    assert_eq!(pays(500, 50), Ok(450));
    assert_eq!(pays(52, 50), Ok(2));
    for total in [49, 50, 51] {
        assert_eq!(pays(total, 50), Err(DrainError::SweepDustPool), "{total}");
    }
}

/// A session that follows reorgs 25 deep drains neither the persona's pair
/// nor an ended plan's funding while its block is 24 deep, though both are
/// long in the reference's tree; at 25 deep it drains both
/// (`spend readiness = max(17, depth)`). Red edits: check only the tree in
/// [`BackingSet::designate_pair`], or in the plan-funding filter of
/// `DrainCoins::coins`.
#[test]
fn a_drain_waits_for_the_sessions_reorg_depth() {
    let depth = BlockCount::from_raw(25);
    let at = |deep: u64| {
        let tip = BlockHeight::from_raw(90 + deep);
        SpendHorizon::anchored(tip, tip - REF_ANCHOR_AGE, depth)
    };
    let pair = [mature(10, 40), mature(11, 60)];
    assert!(matches!(
        swept_at(&pair, &exited(), &[], at(24)),
        Err(DrainOrchestrationError::Pair(
            PersonaPairError::NotYetProvable { wait }
        )) if wait == BlockCount::ONE
    ));
    assert_eq!(
        swept_at(&pair, &exited(), &[], at(25)).expect("deep enough"),
        [10, 11]
    );

    let ended = DrainCoins::PlanFunding(vec![GlobalOutputIndex::from_raw(4)]);
    let funding = [sent_by_a_stranger(4, 500)];
    assert!(matches!(
        swept_at(&funding, &ended, &[], at(24)),
        Err(DrainOrchestrationError::Plan(
            DrainError::SweepNothingSpendable
        ))
    ));
    assert_eq!(
        swept_at(&funding, &ended, &[], at(25)).expect("deep enough"),
        [4]
    );
}
