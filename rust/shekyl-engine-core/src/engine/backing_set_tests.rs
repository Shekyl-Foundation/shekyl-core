// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Unit tests for the designated backing (`engine/backing_set.rs`).
//!
//! Wired as a `#[path]` child of `backing_set::tests`, so `use super::*`
//! resolves into the module and private items stay testable; the sibling
//! file keeps the suite out of the decomposition ratchet's count of the
//! module (the `bond_orchestrator_tests.rs` pattern).

use super::*;
use crate::engine::bond_assembly::{sweep_funding_outputs, SpentRecordsDurablyPruned};
use crate::engine::emission_claim::test_fixtures::source_at_count;
use crate::engine::test_support::funding_record;
use shekyl_types::BlockHeight;

/// A claim source gathered at the tip a designation was anchored at —
/// the coherent pairing [`DesignatedBacking::fee_sweep`] mints from.
fn source_at_tip(tip: u64) -> EmissionClaimSource {
    source_at_count(tip + 1, vec![], vec![])
}

/// Slot-0 wrapper over the crate's single `funding_record` fixture — this
/// module varies `lineage`, so it threads that through.
fn record(
    gindex: u64,
    height: u64,
    amount: u64,
    lineage: MintLineageOutput,
) -> PFundingOutputRecord {
    funding_record(0, gindex, height, amount, lineage)
}

/// Lineage filter: rung 1 and rung 2 are admitted; rung 3 above
/// `last_sweep_height` (the legal between-sweeps tranche) is silently
/// dropped — no assert, no error (GF-4b §3.4 filter-not-fail-closed).
#[test]
fn filters_to_backing_eligible_lineages() {
    // Far-future reference height: every fixture record is spendable, so
    // this test isolates the lineage filter from the GF4b-6 spendability
    // filter.
    let reference_height = BlockHeight::from_raw(1_000_000);
    let last_sweep_height = BlockHeight::from_raw(100);
    let records = vec![
        record(1, 90, 500, MintLineageOutput::BondPostChange),
        record(2, 95, 700, MintLineageOutput::EmissionReward),
        // Legal tranche: rung 3 arrived after the last sweep.
        record(3, 150, 900, MintLineageOutput::ExternalTransfer),
    ];

    let set = BackingSet::from_spendable(
        &records,
        PSlot::from_raw(0),
        reference_height,
        last_sweep_height,
    );
    let gindexes: Vec<u64> = set.records().iter().map(|r| r.gindex.to_raw()).collect();
    assert_eq!(
        gindexes,
        vec![1, 2],
        "rung 1/2 admitted; the legal rung-3 tranche is dropped without incident"
    );
}

/// GF4b-3 survivor tripwire: a spendable rung-3 at or below `last_sweep_height`
/// panics in a debug build, and a release build keeps filter semantics and
/// drops it. Both profiles test the guard.
#[test]
#[cfg_attr(
    debug_assertions,
    should_panic(expected = "rung-3 record at or below last_sweep_height")
)]
fn a_survivor_trips_in_debug_and_is_dropped_in_release() {
    // Far-future reference: the survivor is spendable, so it reaches the tripwire.
    let (reference, swept) = (BlockHeight::from_raw(1_000_000), BlockHeight::from_raw(100));
    let records = vec![
        record(1, 90, 500, MintLineageOutput::BondPostChange),
        // Survivor: rung 3 that a sweep should have consumed.
        record(2, 80, 700, MintLineageOutput::ExternalTransfer),
    ];
    let set = BackingSet::from_spendable(&records, PSlot::from_raw(0), reference, swept);
    let kept: Vec<u64> = set.records().iter().map(|r| r.gindex.to_raw()).collect();
    assert_eq!(kept, vec![1], "release drops the survivor");
}

/// GF4b-6 enforcement: the constructor applies the spendability filter
/// itself, so (a) an immature rung-1/2 record is excluded from the set,
/// and (b) an immature rung-3 at or below `last_sweep_height` does **not**
/// trip the survivor tripwire — the immature subset of false positives is
/// removed before the assert, exactly as the type doc claims. Contrast
/// `a_survivor_trips_in_debug_and_is_dropped_in_release`, whose survivor is *spendable*.
#[test]
fn immature_records_are_excluded_before_the_tripwire() {
    // reference_height sits far below every record's spendable_height
    // (height + SPENDABLE_AGE), so both records are immature regardless of
    // the exact lock window.
    let reference_height = BlockHeight::from_raw(100);
    let last_sweep_height = BlockHeight::from_raw(250);
    let records = vec![
        // Immature rung-2: backing-eligible by lineage, but not yet in the
        // tree at reference_height → excluded.
        record(1, 200, 500, MintLineageOutput::BondPostChange),
        // Immature rung-3 at/below last_sweep_height: a survivor by height,
        // but the spendability filter removes it before the tripwire.
        record(2, 200, 700, MintLineageOutput::ExternalTransfer),
    ];

    let set = BackingSet::from_spendable(
        &records,
        PSlot::from_raw(0),
        reference_height,
        last_sweep_height,
    );
    assert!(
        set.records().is_empty(),
        "immature records — including the rung-2 — are excluded by the enforced spendability filter"
    );
}

/// The zero-pre-bond-output test (GF-4b §3.4 definition, §4 item 3) —
/// state-level, against the sweep + the funding-record set (the
/// bond-post path's data plane; this test builds no end-to-end tx).
///
/// One persona slot, mixed lineage: raw funding (rung 3) plus a
/// `BondPostChange` record from a prior post. Asserts, in order:
///
/// 1. the sweep selection **is** the full unreserved *spendable*
///    eligible set — including records a greedy subset selector would
///    have left behind;
/// 2. the post-sweep **spendable** remainder is empty — in particular,
///    zero spendable `ExternalTransfer` records survive;
/// 3. the post-bond state (the new bond-post change record, lineage
///    `BondPostChange`) yields a `BackingSet` containing it, while a
///    rung-3 record above `last_sweep_height` (the legal-tranche case)
///    injected into the same input set is **not** in the resulting set.
///
/// (Assert 4 of the definition — the survivor tripwire — is
/// `a_survivor_trips_in_debug_and_is_dropped_in_release` above.)
#[test]
fn zero_pre_bond_output_survives_the_sweep() {
    let reference_height = BlockHeight::from_raw(1_000);

    // Pre-sweep state: three raw funding outputs (rung 3) and one
    // change record from a prior post (rung 2). Amounts chosen so a
    // greedy subset selector would stop after the first two records —
    // the third rung-3 record (gindex 12) is exactly the survivor class
    // the sweep exists to eliminate.
    let pre_sweep = vec![
        record(10, 100, 600, MintLineageOutput::ExternalTransfer),
        record(11, 110, 500, MintLineageOutput::ExternalTransfer),
        record(12, 120, 400, MintLineageOutput::ExternalTransfer),
        record(13, 130, 300, MintLineageOutput::BondPostChange),
    ];
    let required = 1_000; // A greedy selector satisfies this at two records.

    let selection = sweep_funding_outputs(
        &SpentRecordsDurablyPruned::for_test(),
        &pre_sweep,
        shekyl_types::PSlot::from_raw(0),
        &Default::default(),
        shekyl_units::AtomicUnits::from_raw(required),
        reference_height,
        crate::engine::bond_assembly::FundingSpendLimit::CAP,
    )
    .expect("sweep succeeds");

    // (1) The sweep is the full spendable eligible set.
    let swept: std::collections::BTreeSet<u64> = selection
        .records
        .iter()
        .map(|r| r.gindex.to_raw())
        .collect();
    assert_eq!(
        swept,
        [10, 11, 12, 13].into_iter().collect(),
        "sweep consumed everything, including the record a greedy subset leaves behind"
    );
    assert_eq!(selection.total, shekyl_units::AtomicUnits::from_raw(1_800));

    // (2) Post-confirmation spendable remainder is empty. Durable
    // pruning is SP-R0-gated, so model spent-removal as records minus
    // swept gindexes.
    let remainder: Vec<&PFundingOutputRecord> = pre_sweep
        .iter()
        .filter(|r| {
            !swept.contains(&r.gindex.to_raw())
                && in_tree_at_reference(r.spendable_height, reference_height)
        })
        .collect();
    assert!(
        remainder.is_empty(),
        "zero spendable records — in particular zero rung-3 — survive the sweep"
    );

    // (3) Post-bond state: the confirmed post leaves one change record
    // (rung 2) at the post's height; a later rung-3 tranche arrives
    // above last_sweep_height. The BackingSet contains exactly the
    // change record.
    let last_sweep_height = BlockHeight::from_raw(200); // The confirmed post's height.
    let post_bond = vec![
        record(20, 200, 750, MintLineageOutput::BondPostChange),
        // Legal between-sweeps tranche (height > last_sweep_height).
        record(21, 250, 123, MintLineageOutput::ExternalTransfer),
    ];
    let set = BackingSet::from_spendable(
        &post_bond,
        PSlot::from_raw(0),
        reference_height,
        last_sweep_height,
    );
    let eligible: Vec<u64> = set.records().iter().map(|r| r.gindex.to_raw()).collect();
    assert_eq!(
        eligible,
        vec![20],
        "the bond-post change record is backing-eligible; the raw tranche is not"
    );
}

/// The slot filter: the set is the **claimant persona's** — a foreign
/// slot's newer, otherwise-eligible record (the activation-overlap window:
/// the new persona's bond-post change is the newest rung-2 on chain)
/// must neither enter the set nor win the most-recent-eligible
/// comparator. Without the filter, the claimant's key re-derivation
/// would fail the pre-flight leaf gate on every claim attempt for as
/// long as the foreign record stays newest — a persona deterministically
/// unable to claim.
#[test]
fn foreign_slot_records_never_enter_the_set() {
    let reference_height = BlockHeight::from_raw(1_000_000);
    let last_sweep_height = BlockHeight::from_raw(100);
    let records = vec![
        // The claimant's own (older) backing-eligible record.
        funding_record(0, 1, 90, 500, MintLineageOutput::BondPostChange),
        // A foreign slot's NEWER eligible record — the overlap window.
        funding_record(1, 2, 300, 700, MintLineageOutput::BondPostChange),
    ];

    let set = BackingSet::from_spendable(
        &records,
        PSlot::from_raw(0),
        reference_height,
        last_sweep_height,
    );
    let gindexes: Vec<u64> = set.records().iter().map(|r| r.gindex.to_raw()).collect();
    assert_eq!(gindexes, vec![1], "only the claimant slot's records enter");

    let designated = BackingSet::from_spendable(
        &records,
        PSlot::from_raw(0),
        reference_height,
        last_sweep_height,
    )
    .designate_backing()
    .expect("the claimant's record designates");
    assert_eq!(
        designated.record().gindex.to_raw(),
        1,
        "the foreign slot's newer record must not win the comparator"
    );

    // A foreign slot's rung-3 survivor must not trip the claimant's
    // tripwire either (the survivor semantics are per-persona).
    let with_foreign_survivor = vec![
        funding_record(0, 1, 90, 500, MintLineageOutput::BondPostChange),
        funding_record(1, 3, 50, 900, MintLineageOutput::ExternalTransfer),
    ];
    let set = BackingSet::from_spendable(
        &with_foreign_survivor,
        PSlot::from_raw(0),
        reference_height,
        last_sweep_height,
    );
    assert_eq!(set.records().len(), 1, "no trip, foreign survivor filtered");
}

/// Most-recent-eligible selection: highest `(height, gindex)` wins, so
/// the pick is total-ordered and deterministic. Two records share the
/// top height to exercise the gindex tie-break.
#[test]
fn designates_the_most_recent_eligible_backing() {
    let reference_height = BlockHeight::from_raw(1_000_000);
    let last_sweep_height = BlockHeight::from_raw(100);
    let records = vec![
        record(1, 90, 500, MintLineageOutput::BondPostChange),
        record(2, 95, 700, MintLineageOutput::EmissionReward),
        // Height tie at 95: the higher gindex is the later output in
        // chain order and wins the tie-break.
        record(3, 95, 300, MintLineageOutput::BondPostChange),
    ];

    let designated = BackingSet::from_spendable(
        &records,
        PSlot::from_raw(0),
        reference_height,
        last_sweep_height,
    )
    .designate_backing()
    .expect("eligible records exist");
    assert_eq!(
        designated.record().gindex.to_raw(),
        3,
        "highest (height, gindex) is designated"
    );
    assert_eq!(
        designated.reference_height, reference_height,
        "the designation carries the set's spendability anchor"
    );
}

/// The bootstrap refusal (GF-4b §4 item 3's precondition): a wallet
/// whose only records are a legal rung-3 tranche and an immature rung-2
/// has an empty `BackingSet`, and designation refuses with
/// `InsufficientBacking` carrying the anchor it was evaluated at.
#[test]
fn insufficient_backing_refuses_on_the_bootstrap_state() {
    let reference_height = BlockHeight::from_raw(1_000);
    let last_sweep_height = BlockHeight::from_raw(100);
    let records = vec![
        // Legal tranche: rung 3 above the last sweep — never eligible.
        record(1, 150, 900, MintLineageOutput::ExternalTransfer),
        // Backing-eligible lineage but immature at the reference height.
        record(2, 999, 500, MintLineageOutput::BondPostChange),
    ];

    // No `expect_err`: `DesignatedBacking` intentionally derives no
    // `Debug` (same redaction posture as `FundingSelection` — the
    // contained funding record is the sensitive part).
    match BackingSet::from_spendable(
        &records,
        PSlot::from_raw(0),
        reference_height,
        last_sweep_height,
    )
    .designate_backing()
    {
        Ok(_) => panic!("expected InsufficientBacking"),
        Err(err) => assert_eq!(err.reference_height, reference_height),
    }
}

/// GF-4b §4 item 3, the first-emission integration shape: after the
/// first bond post confirms, the persona's designated backing **is** the
/// post's change record (rung 2) — and a *more recent* rung-3 tranche
/// cannot displace it, because lineage filtering happens upstream of the
/// most-recent-eligible comparator. The tranche is deliberately the
/// highest-height record so this test fails if the rung-3 exclusion ever
/// moved downstream of (or into) the selection policy.
#[test]
fn first_emission_backing_is_the_bond_post_change() {
    let reference_height = BlockHeight::from_raw(1_000_000);
    let last_sweep_height = BlockHeight::from_raw(200); // The confirmed first post's height.
    let post_first_bond = vec![
        // The first post's change record — the persona's only rung-1/2.
        record(20, 200, 750, MintLineageOutput::BondPostChange),
        // A more recent legal tranche (height 250 > 200): ineligible
        // despite being the most recent record in the wallet.
        record(21, 250, 900, MintLineageOutput::ExternalTransfer),
    ];

    let designated = BackingSet::from_spendable(
        &post_first_bond,
        PSlot::from_raw(0),
        reference_height,
        last_sweep_height,
    )
    .designate_backing()
    .expect("the change record is eligible");
    assert_eq!(
        designated.record().gindex.to_raw(),
        20,
        "the first emission's backing is the bond-post change record, \
         not the more recent rung-3 tranche"
    );
    assert_eq!(
        designated.record().lineage,
        MintLineageOutput::BondPostChange
    );
}

/// Q11 fee-exclusion, with its premise armed: the designated backing is
/// spendable and unreserved, so the **plain** sweep would select it —
/// proven first, so the exclusion assertion below cannot pass vacuously.
/// `fee_sweep` over the same records must exclude exactly the backing
/// (double-use unrepresentable) while still honoring the live
/// reservation set.
#[test]
fn fee_sweep_excludes_the_designated_backing() {
    let reference_height = BlockHeight::from_raw(1_000_000);
    let last_sweep_height = BlockHeight::from_raw(100);
    let records = vec![
        record(1, 90, 500, MintLineageOutput::BondPostChange),
        record(2, 95, 700, MintLineageOutput::EmissionReward), // → designated
        // Legal tranche (height > last_sweep_height): fee-eligible,
        // never backing-eligible.
        record(3, 150, 400, MintLineageOutput::ExternalTransfer),
    ];
    let reserved: std::collections::BTreeSet<GlobalOutputIndex> =
        [GlobalOutputIndex::from_raw(1)].into_iter().collect();

    // Premise: without the exclusion, the sweep selects the backing.
    let plain = sweep_funding_outputs(
        &SpentRecordsDurablyPruned::for_test(),
        &records,
        PSlot::from_raw(0),
        &reserved,
        AtomicUnits::ZERO,
        reference_height,
        crate::engine::bond_assembly::FundingSpendLimit::CAP,
    )
    .expect("plain sweep succeeds");
    assert!(
        plain.records.iter().any(|r| r.gindex.to_raw() == 2),
        "premise: the backing is sweep-eligible, so the exclusion below is load-bearing"
    );

    let designated = BackingSet::from_spendable(
        &records,
        PSlot::from_raw(0),
        reference_height,
        last_sweep_height,
    )
    .designate_backing()
    .expect("eligible records exist");
    assert_eq!(
        designated.record().gindex.to_raw(),
        2,
        "premise: gindex 2 is the backing"
    );

    let swept = designated
        .fee_sweep(
            source_at_tip(reference_height.to_raw()),
            &SpentRecordsDurablyPruned::for_test(),
            &records,
            PSlot::from_raw(0),
            &reserved,
            ClaimFee {
                fee: AtomicUnits::ZERO,
                funding_limit: crate::engine::bond_assembly::FundingSpendLimit::CAP,
            },
        )
        .expect("fee sweep succeeds");
    let fee_gindexes: Vec<u64> = swept
        .fee_records()
        .iter()
        .map(|r| r.gindex.to_raw())
        .collect();
    assert!(
        !fee_gindexes.contains(&2),
        "the designated backing never appears in the fee selection (Q11)"
    );
    assert!(
        !fee_gindexes.contains(&1),
        "live reservations remain excluded alongside the backing"
    );
    assert_eq!(
        fee_gindexes,
        vec![3],
        "the fee sweep is the plain sweep minus the backing and reservations"
    );
    // The seal's path-request order: the backing first, then the fees.
    let path_order: Vec<u64> = swept.path_records().map(|r| r.gindex.to_raw()).collect();
    assert_eq!(path_order, vec![2, 3]);
}

/// Item 6 anchoring: the fee sweep reuses the backing's own
/// `reference_height` (one anchor, stored once at `BackingSet`
/// construction), so a record immature at the backing's anchor cannot
/// enter the fee selection even though the caller never re-supplies a
/// height to `fee_sweep`.
#[test]
fn fee_sweep_shares_the_backing_reference_height() {
    // eligible_height(999, None) = 999 + SPENDABLE_AGE > 1_000, so the
    // tranche is immature at the anchor while the older records are
    // spendable.
    let reference_height = BlockHeight::from_raw(1_000);
    let last_sweep_height = BlockHeight::from_raw(100);
    let records = vec![
        record(1, 90, 500, MintLineageOutput::BondPostChange), // → designated
        // Legal tranche (height > last_sweep_height), spendable at 1_000.
        record(2, 150, 400, MintLineageOutput::ExternalTransfer),
        record(3, 999, 900, MintLineageOutput::ExternalTransfer), // immature at 1_000
    ];

    let designated = BackingSet::from_spendable(
        &records,
        PSlot::from_raw(0),
        reference_height,
        last_sweep_height,
    )
    .designate_backing()
    .expect("eligible record exists");
    let swept = designated
        .fee_sweep(
            source_at_tip(reference_height.to_raw()),
            &SpentRecordsDurablyPruned::for_test(),
            &records,
            PSlot::from_raw(0),
            &Default::default(),
            ClaimFee {
                fee: AtomicUnits::ZERO,
                funding_limit: crate::engine::bond_assembly::FundingSpendLimit::CAP,
            },
        )
        .expect("fee sweep succeeds");
    let fee_gindexes: Vec<u64> = swept
        .fee_records()
        .iter()
        .map(|r| r.gindex.to_raw())
        .collect();
    assert_eq!(
        fee_gindexes,
        vec![2],
        "the immature record is excluded by the inherited anchor; the backing by Q11"
    );
}

/// Item 6 at the mint: a designation anchored at a height other than the
/// claim source's gather **tip** (`chain_height − 1` — a height, never
/// the block count) refuses as [`ClaimFundingError::StaleClaimAnchor`]
/// carrying both operands, before any sweep work — the caller refetches
/// both at one tip and retries. The count itself is the classic
/// off-by-one and must also refuse. (Formerly the handler's step-2
/// runtime check; the seal moved it here, once.)
#[test]
fn fee_sweep_refuses_a_stale_anchor() {
    let tip = 1_000_000u64;
    let last_sweep_height = BlockHeight::from_raw(100);
    let records = vec![record(1, 90, 500, MintLineageOutput::BondPostChange)];
    let designate_at = |anchor: u64| {
        BackingSet::from_spendable(
            &records,
            PSlot::from_raw(0),
            BlockHeight::from_raw(anchor),
            last_sweep_height,
        )
        .designate_backing()
        .expect("one eligible record designates")
    };

    // Anchored two past the tip.
    let err = designate_at(tip + 2)
        .fee_sweep(
            source_at_tip(tip),
            &SpentRecordsDurablyPruned::for_test(),
            &records,
            PSlot::from_raw(0),
            &Default::default(),
            ClaimFee {
                fee: AtomicUnits::ZERO,
                funding_limit: crate::engine::bond_assembly::FundingSpendLimit::CAP,
            },
        )
        .err()
        .expect("a stale anchor must refuse");
    assert!(
        matches!(
            err,
            ClaimFundingError::StaleClaimAnchor { anchor, tip: t }
                if anchor == BlockHeight::from_raw(tip + 2)
                    && t == Some(BlockHeight::from_raw(tip))
        ),
        "expected StaleClaimAnchor with both operands, got {err:?}"
    );

    // A source whose chain holds no block has no tip: the refusal says so
    // as `None`, never as a height-0 tip, which is a real block.
    let mut empty_chain = source_at_tip(tip);
    empty_chain.chain_height = shekyl_types::ChainCount::from_raw(0);
    let err = designate_at(tip)
        .fee_sweep(
            empty_chain,
            &SpentRecordsDurablyPruned::for_test(),
            &records,
            PSlot::from_raw(0),
            &Default::default(),
            ClaimFee {
                fee: AtomicUnits::ZERO,
                funding_limit: crate::engine::bond_assembly::FundingSpendLimit::CAP,
            },
        )
        .err()
        .expect("an anchor against a chain with no blocks must refuse");
    assert!(
        matches!(err, ClaimFundingError::StaleClaimAnchor { tip: None, .. }),
        "expected StaleClaimAnchor with no tip, got {err:?}"
    );

    // The block COUNT as the anchor (the unit mismatch this check pins):
    // one past the tip, must refuse — a count-anchored designation
    // admits records one block early.
    let err = designate_at(tip + 1)
        .fee_sweep(
            source_at_tip(tip),
            &SpentRecordsDurablyPruned::for_test(),
            &records,
            PSlot::from_raw(0),
            &Default::default(),
            ClaimFee {
                fee: AtomicUnits::ZERO,
                funding_limit: crate::engine::bond_assembly::FundingSpendLimit::CAP,
            },
        )
        .err()
        .expect("the count-as-height anchor must refuse");
    assert!(
        matches!(err, ClaimFundingError::StaleClaimAnchor { .. }),
        "expected StaleClaimAnchor, got {err:?}"
    );
}

/// Fee inputs are structurally mandatory (the reward is fully consumed
/// by the loud vout, so a zero-input claim has no pseudoOuts to fund a
/// fee): a sweep that selects nothing refuses with the **structural**
/// [`ClaimFundingError::ClaimFeeInputsRequired`] — never a shortfall
/// (with `fee == 0` that would read `InsufficientFunding { 0, 0 }`, a
/// self-contradiction misdirecting the remedy) — and a present-but-short
/// selection refuses with the actual shortfall. (Formerly the handler's
/// step-5 checks; the seal moved them to the mint.)
#[test]
fn fee_sweep_requires_a_fee_input_structurally() {
    let tip = 1_000_000u64;
    let last_sweep_height = BlockHeight::from_raw(100);
    // The backing is the persona's ONLY record: the Q11 exclusion leaves
    // the fee sweep nothing to select.
    let records = vec![record(1, 90, 500, MintLineageOutput::BondPostChange)];
    let designate = || {
        BackingSet::from_spendable(
            &records,
            PSlot::from_raw(0),
            BlockHeight::from_raw(tip),
            last_sweep_height,
        )
        .designate_backing()
        .expect("one eligible record designates")
    };

    // Arm 0: the count probe, which runs before any fee exists, refuses
    // the same way and names no amount.
    let probe = designate().fee_spend_count(
        &SpentRecordsDurablyPruned::for_test(),
        &records,
        PSlot::from_raw(0),
        &Default::default(),
        crate::engine::bond_assembly::FundingSpendLimit::CAP,
    );
    assert!(
        matches!(probe, Err(ClaimFundingError::ClaimFeeInputsRequired)),
        "expected the probe's ClaimFeeInputsRequired, got {probe:?}"
    );

    // Arm 1: nothing selectable — structural refusal, at fee 1 000 AND
    // at fee 0 (the 0/0 shortfall trap the variant exists to avoid).
    for fee in [1_000u64, 0] {
        let err = designate()
            .fee_sweep(
                source_at_tip(tip),
                &SpentRecordsDurablyPruned::for_test(),
                &records,
                PSlot::from_raw(0),
                &Default::default(),
                ClaimFee {
                    fee: AtomicUnits::from_raw(fee),
                    funding_limit: crate::engine::bond_assembly::FundingSpendLimit::CAP,
                },
            )
            .err()
            .expect("an empty fee selection must refuse");
        assert!(
            matches!(err, ClaimFundingError::ClaimFeeInputsRequired),
            "expected ClaimFeeInputsRequired at fee {fee}, got {err:?}"
        );
    }

    // Arm 2: a fee input exists but falls short of the fee — a genuine
    // shortfall, so `InsufficientFunding` is the right taxonomy.
    let with_short = vec![
        record(1, 90, 500, MintLineageOutput::BondPostChange),
        record(2, 150, 400, MintLineageOutput::ExternalTransfer),
    ];
    let err = BackingSet::from_spendable(
        &with_short,
        PSlot::from_raw(0),
        BlockHeight::from_raw(tip),
        last_sweep_height,
    )
    .designate_backing()
    .expect("eligible record exists")
    .fee_sweep(
        source_at_tip(tip),
        &SpentRecordsDurablyPruned::for_test(),
        &with_short,
        PSlot::from_raw(0),
        &Default::default(),
        ClaimFee {
            fee: AtomicUnits::from_raw(1_000),
            funding_limit: crate::engine::bond_assembly::FundingSpendLimit::CAP,
        },
    )
    .err()
    .expect("short fee funding must refuse");
    assert!(
        matches!(
            err,
            ClaimFundingError::Assembly(BondAssemblyError::InsufficientFunding {
                available: 400,
                required: 1_000,
            })
        ),
        "expected InsufficientFunding(400/1000), got {err:?}"
    );

    // Arm 3: an eligible fee record EXISTS but carries amount 0 (a
    // representable CT state). This is a shortfall — the persona is
    // funded-but-valueless, and the remedy is accrual — NOT the
    // structural no-fee-input refusal, whose "fund the persona" text
    // would misdirect. Pins the taxonomy the sweep's typed
    // empty-eligible-set arm exists to keep separate.
    let with_zero = vec![
        record(1, 90, 500, MintLineageOutput::BondPostChange),
        record(2, 150, 0, MintLineageOutput::ExternalTransfer),
    ];
    let err = BackingSet::from_spendable(
        &with_zero,
        PSlot::from_raw(0),
        BlockHeight::from_raw(tip),
        last_sweep_height,
    )
    .designate_backing()
    .expect("eligible record exists")
    .fee_sweep(
        source_at_tip(tip),
        &SpentRecordsDurablyPruned::for_test(),
        &with_zero,
        PSlot::from_raw(0),
        &Default::default(),
        ClaimFee {
            fee: AtomicUnits::from_raw(1_000),
            funding_limit: crate::engine::bond_assembly::FundingSpendLimit::CAP,
        },
    )
    .err()
    .expect("zero-value fee funding must refuse as a shortfall");
    assert!(
        matches!(
            err,
            ClaimFundingError::Assembly(BondAssemblyError::InsufficientFunding {
                available: 0,
                required: 1_000,
            })
        ),
        "a present-but-zero-value selection is a shortfall, got {err:?}"
    );
}

/// [`SweptFeeInputs::with_paths`] pairs one path per witness record —
/// backing first, fees in sweep order — and refuses a count mismatch
/// loudly rather than mis-pairing.
#[test]
fn with_paths_pairs_by_the_mints_order_and_refuses_a_count_mismatch() {
    let tip = 1_000_000u64;
    let last_sweep_height = BlockHeight::from_raw(100);
    let records = vec![
        record(1, 90, 500, MintLineageOutput::BondPostChange), // → designated
        record(2, 150, 400, MintLineageOutput::ExternalTransfer),
        record(3, 160, 300, MintLineageOutput::ExternalTransfer),
    ];
    let sweep = || {
        BackingSet::from_spendable(
            &records,
            PSlot::from_raw(0),
            BlockHeight::from_raw(tip),
            last_sweep_height,
        )
        .designate_backing()
        .expect("eligible record exists")
        .fee_sweep(
            source_at_tip(tip),
            &SpentRecordsDurablyPruned::for_test(),
            &records,
            PSlot::from_raw(0),
            &Default::default(),
            ClaimFee {
                fee: AtomicUnits::ZERO,
                funding_limit: crate::engine::bond_assembly::FundingSpendLimit::CAP,
            },
        )
        .expect("fee sweep succeeds")
    };
    let path = |marker: u8| {
        shekyl_curve_tree::WidePath::from_narrow(
            &[shekyl_curve_tree::PADDING_LEAF],
            &[vec![[marker; 32]]],
            &[],
        )
        .expect("one leaf and one sibling fit")
    };

    // Count mismatch (backing + 2 fees = 3 expected) refuses loudly.
    let err = sweep()
        .with_paths(vec![path(0), path(1)])
        .err()
        .expect("a path-count mismatch must refuse");
    assert!(
        matches!(
            err,
            ClaimFundingError::PathCount {
                expected: 3,
                got: 2
            }
        ),
        "expected PathCount, got {err:?}"
    );

    // Correct count: paths pair by the mint's order — the backing takes
    // path 0; the fee records (sweep order: gindex 2 then 3) take paths
    // 1 and 2.
    let parts = sweep()
        .with_paths(vec![path(0), path(1), path(2)])
        .expect("matched paths zip")
        .into_parts();
    assert_eq!(parts.backing.record().gindex.to_raw(), 1);
    assert_eq!(parts.backing_path.c1[0].children()[0], [0u8; 32]);
    let paired: Vec<(u64, u8)> = parts
        .fee_funding
        .iter()
        .map(|f| (f.record.gindex.to_raw(), f.path.c1[0].children()[0][0]))
        .collect();
    assert_eq!(
        paired,
        vec![(2, 1), (3, 2)],
        "fee paths pair to fee records in sweep order"
    );
    assert_eq!(parts.fee_total, AtomicUnits::from_raw(700));
}
