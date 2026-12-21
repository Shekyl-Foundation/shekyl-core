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
use shekyl_engine_state::pscan_state::MintLineageOutput;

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

/// The witness of an exited persona.
fn exited() -> NoExitOwed {
    NoExitOwed {
        p_canonical_id: PCanonicalId::from_bytes([1; 32]),
        owed: OwedCoins::PersonasOwn {
            claims: NoClaimOwed::for_test(shekyl_types::PSlot::from_raw(0)),
        },
    }
}

/// The remainder is everything the slot owes back past what the sweep spent,
/// an immature coin included: `0` is read as "the collection is complete", so
/// it must not be reported while a coin of the persona's is still there.
/// Another slot's record and a stranger's coin never enter the figure. It does
/// NOT cover the wire rendering (the facade's).
#[test]
fn sweep_remainder_counts_the_immature_residue_never_zero() {
    use super::super::stake_engine::PSlot;

    let mut immature = mature(3, 1_000_000);
    immature.spendable_height = BlockHeight::from_raw(REF); // matures at the reference: not in its tree
    let mut other_slot = mature(9, 777);
    other_slot.p_slot = PSlot::from_raw(1);
    // The pass swept the two mature records (40 + 60).
    let records = [mature(1, 40), mature(2, 60), immature, other_slot];

    let remainder = sweep_slot_remainder(
        &records,
        PSlot::from_raw(0),
        &exited(),
        AtomicUnits::from_raw(100),
    )
    .expect("sums are small");
    assert_eq!(
        remainder,
        AtomicUnits::from_raw(1_000_000),
        "the immature payout IS the remainder; a zero here forges completion"
    );

    // Completion is exactly what the slot owes swept — the genuine zero,
    // whatever somebody else has sent there.
    let remainder = sweep_slot_remainder(
        &[mature(1, 40), mature(2, 60), sent_by_a_stranger(5, 9_000)],
        PSlot::from_raw(0),
        &exited(),
        AtomicUnits::from_raw(100),
    )
    .expect("sums are small");
    assert_eq!(remainder, AtomicUnits::ZERO);
}

#[test]
fn drain_balance_sums_only_mature_outputs() {
    let mut immature = mature(3, 1_000_000);
    immature.spendable_height = BlockHeight::from_raw(REF); // matures at the reference: not in its tree
    let records = [mature(1, 40), mature(2, 60), immature];

    let balance =
        drain_balance(&records, BlockHeight::from_raw(REF), &BTreeSet::new()).expect("projects");

    // 40 + 60; the immature million is excluded from the spendable scalar.
    assert_eq!(balance.spendable, AtomicUnits::from_raw(100));
}

#[test]
fn drain_balance_excludes_reserved_outputs() {
    // gindex 2 is committed to an in-flight bond post / claim / drain, so it
    // is not drainable — it must not count toward the spendable scalar even
    // though it is mature ("spendable = unreserved mature").
    let records = [mature(1, 40), mature(2, 60), mature(3, 5)];
    let reserved = BTreeSet::from([GlobalOutputIndex::from_raw(2)]);

    let balance = drain_balance(&records, BlockHeight::from_raw(REF), &reserved).expect("projects");

    // 40 + 5; the reserved 60 is excluded.
    assert_eq!(balance.spendable, AtomicUnits::from_raw(45));
}

#[test]
fn plan_drain_selects_largest_first_and_returns_change() {
    let records = [mature(1, 30), mature(2, 100), mature(3, 30)];

    let plan = plan_drain(
        &records,
        BlockHeight::from_raw(REF),
        AtomicUnits::from_raw(90),
        &BTreeSet::new(),
        shekyl_tx_builder::MAX_INPUTS,
    )
    .expect("affordable and coverable");

    // Largest single output (100) covers 90; change is 10.
    assert_eq!(plan.amount, AtomicUnits::from_raw(90));
    assert_eq!(plan.inputs, vec![GlobalOutputIndex::from_raw(2)]);
    assert_eq!(plan.input_total, AtomicUnits::from_raw(100));
    assert_eq!(plan.change, AtomicUnits::from_raw(10));
}

#[test]
fn plan_drain_never_plans_against_or_selects_a_reserved_output() {
    // The big output (gindex 2, 100) is committed to an in-flight tx. The
    // plan must (a) size affordability against the unreserved total only —
    // 30 + 30 = 60, so a target of 90 is Unaffordable — and (b) never select
    // the reserved output. Both operands must be net, or the read total and
    // the drainable total disagree and the selector could double-spend an
    // in-flight input.
    let records = [mature(1, 30), mature(2, 100), mature(3, 30)];
    let reserved = BTreeSet::from([GlobalOutputIndex::from_raw(2)]);

    // (a) affordability is against the net scalar (60), not the gross (160).
    let err = plan_drain(
        &records,
        BlockHeight::from_raw(REF),
        AtomicUnits::from_raw(90),
        &reserved,
        shekyl_tx_builder::MAX_INPUTS,
    );
    assert_eq!(err, Err(DrainError::Unaffordable));

    // (b) an affordable target draws only from the unreserved candidates.
    let plan = plan_drain(
        &records,
        BlockHeight::from_raw(REF),
        AtomicUnits::from_raw(50),
        &reserved,
        shekyl_tx_builder::MAX_INPUTS,
    )
    .expect("50 <= 60 net spendable");
    assert!(
        !plan.inputs.contains(&GlobalOutputIndex::from_raw(2)),
        "selector chose a reserved (in-flight) output: {:?}",
        plan.inputs
    );
}

#[test]
fn plan_drain_rejects_zero_target() {
    let records = [mature(1, 100)];
    let err = plan_drain(
        &records,
        BlockHeight::from_raw(REF),
        AtomicUnits::from_raw(0),
        &BTreeSet::new(),
        shekyl_tx_builder::MAX_INPUTS,
    );
    assert_eq!(err, Err(DrainError::EmptyRequest));
}

#[test]
fn plan_drain_rejects_target_over_spendable_scalar() {
    // Mature spendable is 100; an immature output cannot lift the ceiling.
    let mut immature = mature(2, 1_000);
    immature.spendable_height = BlockHeight::from_raw(REF); // matures at the reference: not in its tree
    let records = [mature(1, 100), immature];

    let err = plan_drain(
        &records,
        BlockHeight::from_raw(REF),
        AtomicUnits::from_raw(101),
        &BTreeSet::new(),
        shekyl_tx_builder::MAX_INPUTS,
    );
    assert_eq!(err, Err(DrainError::Unaffordable));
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

/// A drain's evidence is of one persona: the exit and the settled claims are
/// the same slot's. Red edit: drop the slot comparison, and slot 1's settled
/// claims stand for slot 0's.
#[test]
fn a_drains_witness_is_of_one_persona() {
    use shekyl_types::PSlot;
    let id = PCanonicalId::from_bytes([1; 32]);
    assert!(exited().names(PSlot::from_raw(0), &id));
    assert!(!exited().names(PSlot::from_raw(1), &id));
    assert!(!exited().names(PSlot::from_raw(0), &PCanonicalId::from_bytes([2; 32])));
}

/// The coins a terminal sweep under `witness` spends, by index.
fn swept(
    records: &[PFundingOutputRecord],
    witness: &NoExitOwed,
    reserved: &[u64],
) -> Result<Vec<u64>, DrainOrchestrationError> {
    let reserved = reserved
        .iter()
        .copied()
        .map(GlobalOutputIndex::from_raw)
        .collect();
    witness
        .coins(
            &SpentRecordsDurablyPruned::for_test(),
            records,
            shekyl_types::PSlot::from_raw(0),
            &reserved,
            BlockHeight::from_raw(REF + 6),
            BlockHeight::from_raw(REF),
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

/// An ended plan returns the funding its own transaction paid. That coin has
/// the same lineage as a stranger's: only its index tells them apart. Until it
/// is spendable there is nothing to send back.
#[test]
fn an_ended_plans_drain_returns_its_own_funding() {
    let ended = NoExitOwed {
        owed: OwedCoins::PlanFunding(vec![GlobalOutputIndex::from_raw(4)]),
        ..exited()
    };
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
    let ended = NoExitOwed {
        owed: OwedCoins::PlanFunding([4, 5, 6].map(GlobalOutputIndex::from_raw).to_vec()),
        ..exited()
    };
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

#[test]
fn exit_reserve_maps_liveness_to_the_floor() {
    // A live persona holds the pinned reserve; a retired one holds nothing.
    assert_eq!(exit_reserve_atomic(false), EXIT_FEE_RESERVE_ATOMIC);
    assert_eq!(exit_reserve_atomic(true), 0);
}

#[test]
fn live_drain_must_leave_the_reserve() {
    let r = EXIT_FEE_RESERVE_ATOMIC;
    // Pool exactly one payment above the reserve: `payment + fee == r`
    // clears (leaves the reserve on the nose); one atomic more breaches.
    let pool = 2 * r;
    assert!(
        enforce_exit_reserve(pool, r, false).is_ok(),
        "target that leaves exactly the reserve is allowed"
    );
    assert!(
        matches!(
            enforce_exit_reserve(pool, r + 1, false),
            Err(DrainOrchestrationError::ReserveBreached)
        ),
        "one atomic into the reserve is refused"
    );
}

#[test]
fn live_drain_below_reserve_pool_is_wholly_undrainable() {
    // A pool that cannot even cover the reserve leaves nothing drainable:
    // every positive target breaches (the `checked_sub` underflow arm).
    assert!(matches!(
        enforce_exit_reserve(EXIT_FEE_RESERVE_ATOMIC - 1, 1, false),
        Err(DrainOrchestrationError::ReserveBreached)
    ));
}

#[test]
fn live_unaffordable_target_defers_to_the_planner_not_the_reserve() {
    // A live target that exceeds the WHOLE pool is plain unaffordability,
    // not a reserve breach: the reserve gate must pass it through so the
    // planner surfaces `Unaffordable` (the actionable "too large" error),
    // rather than masking it as `ReserveBreached` (Copilot r3626008352).
    let pool = 2 * EXIT_FEE_RESERVE_ATOMIC;
    assert!(
        enforce_exit_reserve(pool, pool + 1, false).is_ok(),
        "a target over the whole pool defers to the planner's Unaffordable"
    );
    // The planner is then the arm that actually rejects it.
    let r = mature(1, pool);
    let err = plan_drain(
        std::slice::from_ref(&r),
        BlockHeight::from_raw(REF),
        AtomicUnits::from_raw(pool + 1),
        &BTreeSet::new(),
        shekyl_tx_builder::MAX_INPUTS,
    );
    assert_eq!(err, Err(DrainError::Unaffordable));
}

#[test]
fn retired_sweep_ignores_the_reserve() {
    // A retired persona reserves nothing: a drain-all to the last atomic is
    // allowed, and the guard defers unaffordability entirely to the planner.
    let pool = EXIT_FEE_RESERVE_ATOMIC; // below the live floor, irrelevant here
    assert!(
        enforce_exit_reserve(pool, pool, true).is_ok(),
        "retired sweep of the whole pool clears the reserve gate"
    );
    // Even an over-balance target passes *this* gate (retired ⇒ no-op); the
    // planner's `Unaffordable` is the arm that catches it downstream.
    assert!(enforce_exit_reserve(pool, pool + 1, true).is_ok());
}

/// Composition + firewall pins (`wire.rs`-tripwire style; the test module
/// is split off so the needles cannot self-match):
///
/// 1. the drain pipeline is a **free function** over [`DrainCtx`], not an
///    `Engine` method — no `self_arc`, no `Arc<RwLock<Self>>` (the
///    `ENGINE_COMPOSITION_DECOMPOSITION.md` discipline the engine-side
///    entry delegates through);
/// 2. the **body of `orchestrate_drain`** — bounded at both ends, from its
///    signature to its column-0 closing brace, because `plan_drain` is
///    still defined here as the public planner (so grepping the *file* is
///    vacuous) and anything defined *below* the function would otherwise
///    be scanned as if it were inside it — routes the payment arm through
///    the F-D1 amount+select half ([`select_from_operands`]) and takes the
///    sweep arm's coins from its witness ([`NoExitOwed::coins`]), which is
///    where the pair is designated.
///
/// Named edits that make this red: delete the `select_from_operands(` call
/// from the payment arm; delete the `witness.coins(` call from the sweep
/// arm.
#[test]
fn orchestrate_drain_is_a_free_function_over_the_fd1_carve() {
    let (src, _tests) = include_str!("drain_orchestrator.rs")
        .split_once("\n#[cfg(test)]")
        .expect("drain_orchestrator.rs has a #[cfg(test)] section to exclude from the scan");

    let free_fn = concat!("pub(crate) async fn orchestrate", "_drain(");
    assert!(
        src.contains(free_fn),
        "the drain pipeline must be a free function over DrainCtx"
    );
    assert!(
        !src.contains("self_arc"),
        "orchestrate_drain must not be an Engine method (no self_arc)"
    );
    assert!(
        !src.contains("Arc<RwLock"),
        "orchestrate_drain must not hold the Engine lock"
    );

    // Everything after the signature — then bounded at the function's own
    // closing brace, because a top-level item closes at column 0. Without that
    // second bound the "body" is really "the whole production half below this
    // signature": today the two coincide only because `orchestrate_drain` is
    // the last item in the file (183 body lines out of a 185-line tail), and
    // one helper added underneath would let a relocated `select_from_operands(`
    // call satisfy a needle the payment arm had stopped satisfying. `expect`,
    // never `unwrap_or` — a boundary that stops naming the close must be red,
    // not a silently widened scan.
    let below_signature = src
        .split_once(free_fn)
        .expect("orchestrate_drain must exist to pin its body")
        .1;
    let (body, _rest_of_file) = below_signature
        .split_once("\n}\n")
        .expect("orchestrate_drain's body closes at column 0");
    let body: String = body
        .lines()
        .filter(|l| {
            let t = l.trim_start();
            !t.starts_with("//") && !t.starts_with("///")
        })
        .collect::<Vec<_>>()
        .join("\n");

    let payment_planner = concat!("select_from", "_operands(");
    assert!(
        body.contains(payment_planner),
        "the payment arm must route through the F-D1 amount+select half \
         (select_from_operands) — grepping the file for plan_drain is vacuous \
         because this module still defines that wrapper"
    );
    let witness_coins = concat!("witness", ".coins(");
    assert!(
        body.contains(witness_coins),
        "the sweep arm must spend the witness's coins, the one place the exit \
         drain's pair is designated"
    );
}
