// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Unit tests for the claim pair (`engine/backing_set.rs`).
//!
//! Wired as a `#[path]` child of `backing_set::tests`, so `use super::*`
//! resolves into the module and private items stay testable; the sibling
//! file keeps the suite out of the decomposition ratchet's count of the
//! module (the `bond_orchestrator_tests.rs` pattern).

use super::*;
use crate::engine::emission_claim::test_fixtures::source_at_count;
use crate::engine::test_support::{funding_record, horizon_at};
use shekyl_engine_state::pscan_state::MintLineageOutput;

/// A claim source gathered at the tip a designation was anchored at —
/// the coherent pairing [`DesignatedPair::seal`] mints from.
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

/// A tip far above every fixture record, so each is mature there.
const FAR_TIP: u64 = 1_000_000;

/// Designate slot 0's pair over `records` at `tip`, provable at `tip`,
/// with `reserved` held by pending transactions.
fn designate(
    records: &[PFundingOutputRecord],
    tip: u64,
    reserved: &BTreeSet<GlobalOutputIndex>,
) -> Result<DesignatedPair, PersonaPairError> {
    BackingSet::of_persona(records, PSlot::from_raw(0), horizon_at(tip))
        .designate_pair(&SpentRecordsDurablyPruned::for_test(), reserved)
}

/// The pair's gindexes, `(backing, other)`, through the seal's own exit.
fn pair_gindexes(pair: DesignatedPair, tip: u64) -> (u64, u64) {
    let inputs = pair.seal(source_at_tip(tip)).expect("one tip");
    let order: Vec<u64> = inputs.path_records().map(|r| r.gindex.to_raw()).collect();
    (order[0], order[1])
}

/// Lineage filter: rung 1 and rung 2 are admitted; rung 3 is dropped without
/// incident at whatever height it arrived, before the persona's post or after
/// it (`MARKET_STAKE_ENTRY.md` SL-D13, condition 3).
#[test]
fn only_the_personas_own_coins_enter_the_set() {
    let records = vec![
        record(1, 90, 500, MintLineageOutput::BondPostChange),
        record(2, 95, 700, MintLineageOutput::EmissionReward),
        record(3, 80, 800, MintLineageOutput::ExternalTransfer),
        record(4, 150, 900, MintLineageOutput::ExternalTransfer),
    ];
    let set = BackingSet::of_persona(&records, PSlot::from_raw(0), horizon_at(FAR_TIP));
    let gindexes: Vec<u64> = set.records().iter().map(|r| r.gindex.to_raw()).collect();
    assert_eq!(
        gindexes,
        vec![1, 2],
        "rung 1/2 admitted; a coin somebody else sent is dropped"
    );
}

/// The set holds the persona's coins whatever their maturity: "exactly two"
/// is judged over all of them.
#[test]
fn immature_coins_count() {
    // The tip sits far below every record's spendable height (height +
    // SPENDABLE_AGE), so both records are immature there.
    let records = vec![
        record(1, 200, 500, MintLineageOutput::BondPostChange),
        record(2, 200, 700, MintLineageOutput::ExternalTransfer),
    ];
    let set = BackingSet::of_persona(&records, PSlot::from_raw(0), horizon_at(100));
    let kept: Vec<u64> = set.records().iter().map(|r| r.gindex.to_raw()).collect();
    assert_eq!(
        kept,
        vec![1],
        "the immature rung-2 counts; the rung-3 is dropped"
    );
}

/// The slot filter: the set is the **claimant persona's** — a foreign
/// slot's otherwise-eligible coin (the activation-overlap window: the new
/// persona's bond-post change is the newest rung-2 on chain) must neither
/// enter the set nor count toward the pair. Without the filter the pair
/// would hold another persona's coin, and the claimant's key re-derivation
/// would fail the pre-flight leaf gate on every claim attempt.
#[test]
fn foreign_slot_records_never_enter_the_set() {
    let records = vec![
        funding_record(0, 1, 90, 500, MintLineageOutput::BondPostChange),
        funding_record(0, 2, 90, 600, MintLineageOutput::BondPostChange),
        // A foreign slot's NEWER eligible coin — the overlap window.
        funding_record(1, 3, 300, 700, MintLineageOutput::BondPostChange),
    ];
    let set = BackingSet::of_persona(&records, PSlot::from_raw(0), horizon_at(FAR_TIP));
    let gindexes: Vec<u64> = set.records().iter().map(|r| r.gindex.to_raw()).collect();
    assert_eq!(gindexes, vec![1, 2], "only the claimant slot's coins enter");
    let pair = designate(&records, FAR_TIP, &BTreeSet::new()).expect("the claimant's pair");
    assert_eq!(
        pair_gindexes(pair, FAR_TIP),
        (2, 1),
        "the foreign slot's newer coin is not in the pair"
    );
}

/// The backing is the most recent coin of the pair — highest `(height,
/// gindex)` — whatever order the records arrive in. A claim's two outputs
/// share a height, so the gindex breaks the tie: the later output.
#[test]
fn the_backing_is_the_pairs_most_recent_coin() {
    for records in [
        vec![
            record(7, 95, 300, MintLineageOutput::EmissionReward),
            record(8, 95, 700, MintLineageOutput::EmissionReward),
        ],
        vec![
            record(8, 95, 700, MintLineageOutput::EmissionReward),
            record(7, 95, 300, MintLineageOutput::EmissionReward),
        ],
    ] {
        let pair = designate(&records, FAR_TIP, &BTreeSet::new()).expect("a pair");
        assert_eq!(
            pair_gindexes(pair, FAR_TIP),
            (8, 7),
            "the later output backs"
        );
    }
}

/// Condition 3 (Rick, 2026-12-18): a coin sent to the persona's address —
/// rung 3, the most recent record in the wallet — is never in the pair, so
/// a claim never spends it. The pair is the first post's two outputs.
#[test]
fn an_unsolicited_coin_is_never_in_the_pair() {
    let records = vec![
        record(20, 200, 750, MintLineageOutput::BondPostChange),
        record(21, 200, 250, MintLineageOutput::BondPostChange),
        // Sent to the persona after its post: the newest record, and rung 3.
        record(22, 250, 900, MintLineageOutput::ExternalTransfer),
    ];
    let pair = designate(&records, FAR_TIP, &BTreeSet::new()).expect("the post's pair");
    assert_eq!(
        pair_gindexes(pair, FAR_TIP),
        (21, 20),
        "the pair is the post's two outputs; the unsolicited coin is not spent"
    );
}

/// The pair is exactly two coins, judged over every one of the persona's
/// coins before provability: none refuses as the bootstrap state, one or
/// three refuse by count — including a third coin still immature, which a
/// provability filter applied first would have hidden.
#[test]
fn the_pair_is_exactly_two_coins() {
    let none = vec![record(1, 150, 900, MintLineageOutput::ExternalTransfer)];
    assert!(matches!(
        designate(&none, FAR_TIP, &BTreeSet::new()),
        Err(PersonaPairError::NoCoins { tip }) if tip == BlockHeight::from_raw(FAR_TIP)
    ));

    let one = vec![record(1, 90, 500, MintLineageOutput::BondPostChange)];
    assert!(matches!(
        designate(&one, FAR_TIP, &BTreeSet::new()),
        Err(PersonaPairError::NotAPair { coins: 1 })
    ));

    // Two mature coins and a third paid at the tip, immature there.
    let tip = 1_000;
    let three = vec![
        record(1, 90, 500, MintLineageOutput::EmissionReward),
        record(2, 90, 600, MintLineageOutput::EmissionReward),
        record(3, tip, 700, MintLineageOutput::EmissionReward),
    ];
    assert!(matches!(
        designate(&three, tip, &BTreeSet::new()),
        Err(PersonaPairError::NotAPair { coins: 3 })
    ));
}

/// A pair a pending transaction spends is in flight, whichever coin it
/// reserves; a pair paid too recently to be in the tree at the reference
/// is not yet provable.
#[test]
fn a_reserved_or_immature_pair_refuses() {
    let records = vec![
        record(1, 90, 500, MintLineageOutput::EmissionReward),
        record(2, 90, 600, MintLineageOutput::EmissionReward),
    ];
    for reserved in [1, 2] {
        let held: BTreeSet<GlobalOutputIndex> = [GlobalOutputIndex::from_raw(reserved)]
            .into_iter()
            .collect();
        assert!(matches!(
            designate(&records, FAR_TIP, &held),
            Err(PersonaPairError::InFlight)
        ));
    }
    assert!(matches!(
        designate(&records, 95, &BTreeSet::new()),
        Err(PersonaPairError::NotYetProvable { wait }) if wait > BlockCount::ZERO
    ));
}

/// Item 6 at the mint: a designation anchored at a height other than the
/// claim source's gather **tip** (`chain_height − 1` — a height, never
/// the block count) refuses as [`ClaimFundingError::StaleClaimAnchor`]
/// carrying both operands — the caller refetches both at one tip and
/// retries. The count itself is the classic off-by-one and must also
/// refuse.
#[test]
fn the_seal_refuses_a_stale_anchor() {
    let tip = FAR_TIP;
    let records = vec![
        record(1, 90, 500, MintLineageOutput::BondPostChange),
        record(2, 90, 600, MintLineageOutput::BondPostChange),
    ];
    let designate_at = |anchor: u64| designate(&records, anchor, &BTreeSet::new()).expect("a pair");

    // Anchored two past the tip.
    let err = designate_at(tip + 2)
        .seal(source_at_tip(tip))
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
        .seal(empty_chain)
        .err()
        .expect("an anchor against a chain with no blocks must refuse");
    assert!(
        matches!(err, ClaimFundingError::StaleClaimAnchor { tip: None, .. }),
        "expected StaleClaimAnchor with no tip, got {err:?}"
    );

    // The block COUNT as the anchor (the unit mismatch this check pins).
    let err = designate_at(tip + 1)
        .seal(source_at_tip(tip))
        .err()
        .expect("the count-as-height anchor must refuse");
    assert!(
        matches!(err, ClaimFundingError::StaleClaimAnchor { .. }),
        "expected StaleClaimAnchor, got {err:?}"
    );
}

/// [`ClaimInputs::with_paths`] pairs one path per claimed coin — the
/// backing first, then the other — and refuses a count mismatch loudly
/// rather than mis-pairing.
#[test]
fn with_paths_pairs_by_the_mints_order_and_refuses_a_count_mismatch() {
    let records = vec![
        record(1, 90, 500, MintLineageOutput::BondPostChange),
        record(2, 90, 400, MintLineageOutput::BondPostChange), // → the backing
    ];
    let sealed = || {
        designate(&records, FAR_TIP, &BTreeSet::new())
            .expect("a pair")
            .seal(source_at_tip(FAR_TIP))
            .expect("one tip")
    };
    let path = |marker: u8| {
        shekyl_curve_tree::WidePath::from_narrow(
            &[shekyl_curve_tree::PADDING_LEAF],
            &[vec![[marker; 32]]],
            &[],
        )
        .expect("one leaf and one sibling fit")
    };

    let err = sealed()
        .with_paths(vec![path(0)])
        .err()
        .expect("a path-count mismatch must refuse");
    assert!(
        matches!(
            err,
            ClaimFundingError::PathCount {
                expected: 2,
                got: 1
            }
        ),
        "expected PathCount, got {err:?}"
    );

    let parts = sealed()
        .with_paths(vec![path(0), path(1)])
        .expect("matched paths zip")
        .into_parts();
    assert_eq!(parts.backing.record.gindex.to_raw(), 2);
    assert_eq!(parts.backing.path.c1[0].children()[0], [0u8; 32]);
    assert_eq!(parts.other.record.gindex.to_raw(), 1);
    assert_eq!(parts.other.path.c1[0].children()[0], [1u8; 32]);
}

/// A session that follows reorgs 25 deep designates no pair 24 blocks deep,
/// though both coins are long in the reference's tree; at 25 deep it does
/// (`spend readiness = max(17, depth)`). The claim, the release and the
/// exit drain all designate through here. Red edit: check only the tree in
/// [`BackingSet::designate_pair`].
#[test]
fn the_pair_waits_for_the_sessions_reorg_depth() {
    let depth = BlockCount::from_raw(25);
    let records = vec![
        record(1, 90, 500, MintLineageOutput::EmissionReward),
        record(2, 90, 600, MintLineageOutput::EmissionReward),
    ];
    let at = |deep: u64| {
        let tip = BlockHeight::from_raw(90 + deep);
        BackingSet::of_persona(
            &records,
            PSlot::from_raw(0),
            SpendHorizon::anchored(tip, tip - shekyl_curve_tree::REF_ANCHOR_AGE, depth),
        )
        .designate_pair(&SpentRecordsDurablyPruned::for_test(), &BTreeSet::new())
    };
    assert!(matches!(
        at(24),
        Err(PersonaPairError::NotYetProvable { wait }) if wait == BlockCount::ONE
    ));
    assert!(at(25).is_ok());
}
