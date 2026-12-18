// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The section byte bound (`SO-D12u`, `ARCHIVAL_SETTLEMENT_WRITER.md`
//! §18.2–§18.3).
//!
//! Each test names the edit that turns it red (rule 50).

use super::*;
use crate::bundle::{bundle_charge, section_budget, BundleKept, BundleRef, PassBitmap};
use shekyl_types::BlockHeight;

const SEB: u64 = 10_000;

fn seb() -> SettlementEpochBlocks {
    SettlementEpochBlocks::new(SEB).expect("non-zero")
}

fn params() -> ValidArchivalParams {
    ValidArchivalParams::SHIPPED
}

fn sizes(pairs: u64, support_members: u64) -> DrawableSizes {
    DrawableSizes::new(pairs, support_members).expect("within the bondable maximum")
}

/// The parts of a bound, for comparison.
fn parts(bound: SectionBytes) -> (u64, u64, u64) {
    (bound.references(), bound.bodies(), bound.elements())
}

/// A reference with `count` economy draws and `support` support draws, all
/// passed: the widest bitmaps and the longest body those counts allow.
fn full_ref(count: u32, support: u32) -> BundleRef {
    BundleRef::new(
        BundleKept {
            h: BlockHeight::from_raw(1_000_000),
            seed: [0x11; 32],
            passes: PassBitmap::from_passes(count, 0..count).expect("in range"),
            support: PassBitmap::from_passes(support, 0..support).expect("in range"),
        },
        [0x22; 32],
    )
}

/// The bytes a section of these references encodes to: references, bodies.
fn measured(refs: &[BundleRef]) -> (u64, u64) {
    let references = refs.iter().map(|r| r.encode().len() as u64).sum();
    let bodies = refs.iter().map(BundleRef::body_len).sum();
    (references, bodies)
}

/// Section shapes at least as wide as admission lets through at `sizes`
/// (one bundle may take more than the count cap): the charges sum to at
/// most the budget, at most [`MAX_SECTION_REFERENCES`] references,
/// each support count at most `M`, and the support counts together at most
/// `2 · SUPPORT_DRAWS_PER_EPOCH · M`. Each shape puts the slack somewhere
/// different: every count one (most bitmap padding), one count taking the
/// rest, counts spread evenly, support packed or spread.
fn admissible_shapes(budget: u64, members: u32) -> Vec<Vec<(u32, u32)>> {
    let references = budget.min(MAX_SECTION_REFERENCES as u64);
    let r = u32::try_from(references).expect("small");
    let budget = u32::try_from(budget).expect("small");
    let support_total = (members * 2 * SUPPORT_DRAWS_PER_EPOCH).min(r * members);
    let spread = |total: u32| -> Vec<u32> {
        (0..r)
            .map(|i| total / r + u32::from(i < total % r))
            .collect()
    };
    let packed = |total: u32, each: u32| -> Vec<u32> {
        (0..r)
            .map(|i| total.saturating_sub(i * each).min(each))
            .collect()
    };
    let ones_then_rest: Vec<u32> = (0..r)
        .map(|i| if i == 0 { budget - (r - 1) } else { 1 })
        .collect();
    let even = spread(budget);
    let support_shapes = [
        vec![0; r as usize],
        spread(support_total),
        packed(support_total, members),
    ];
    let mut shapes = Vec::new();
    for economy in [&ones_then_rest, &even] {
        for support in &support_shapes {
            shapes.push(
                economy
                    .iter()
                    .copied()
                    .zip(support.iter().copied())
                    .collect(),
            );
        }
    }
    shapes
}

/// Red if a term of §18.2 changes: the design note's worked example.
#[test]
fn the_design_notes_worked_example() {
    let bound = section_byte_bound(sizes(324_000, 100), seb());
    assert_eq!(parts(bound), (41_197, 5_206_348, 500));
    assert_eq!(bound.references_and_bodies(), 5_247_545);
}

/// Red if the bound undercounts any admissible section: a fixed width, a
/// bitmap's rounding, the reference cap, or the support term.
#[test]
fn every_admissible_section_encodes_within_the_bound() {
    for (pairs, members) in [
        (0, 0),
        (0, 5),
        (1_111, 1),
        (50_000, 3),
        (50_000, 0),
        (324_000, 7),
        (600_000, 2),
    ] {
        let budget = section_budget(params().params(), pairs, seb()).get();
        let bound = section_byte_bound(sizes(pairs, u64::from(members)), seb());
        for shape in admissible_shapes(budget, members) {
            let refs: Vec<BundleRef> = shape.iter().map(|&(c, s)| full_ref(c, s)).collect();
            let charged: u64 = refs.iter().map(BundleRef::charge).sum();
            assert!(charged <= budget, "the shape itself must be admissible");
            assert!(refs.len() as u64 <= bound.elements());
            let (references, bodies) = measured(&refs);
            assert!(
                references <= bound.references(),
                "D={pairs} M={members}: references {references} > {}",
                bound.references()
            );
            assert!(
                bodies <= bound.bodies(),
                "D={pairs} M={members}: bodies {bodies} > {}",
                bound.bodies()
            );
        }
    }
}

/// Red if a zero-draw bundle is charged nothing in the bound: each of the
/// `R` references may carry no draws at all and is still charged one.
#[test]
fn a_section_of_zero_draw_bundles_is_within_the_bound() {
    assert_eq!(bundle_charge(0), 1);
    let budget = section_budget(params().params(), 0, seb()).get();
    let bound = section_byte_bound(sizes(0, 0), seb());
    let refs: Vec<BundleRef> = (0..budget).map(|_| full_ref(0, 0)).collect();
    let (references, bodies) = measured(&refs);
    assert!(references <= bound.references());
    assert!(bodies <= bound.bodies());
    assert_eq!(bound.elements(), budget);
}

/// Red if the reference count is not capped at [`MAX_SECTION_REFERENCES`]:
/// past the cap only the bitmaps and records grow.
#[test]
fn references_stop_at_the_section_cap() {
    let big = section_byte_bound(sizes(10_000_000, 0), seb());
    assert_eq!(big.elements(), MAX_SECTION_REFERENCES as u64);
    let budget = section_budget(params().params(), 10_000_000, seb()).get();
    assert!(budget > MAX_SECTION_REFERENCES as u64);
    assert_eq!(
        big.bodies(),
        BUNDLE_WITNESS_LEN as u64 * MAX_SECTION_REFERENCES as u64
            + BUNDLE_RECORD_LEN as u64 * budget
    );
}

/// Red if support draws are bounded by the references (`R·M`) alone, or by
/// the epoch schedule (`2·10·M`) alone: each binds on one side.
#[test]
fn support_draws_take_the_smaller_of_the_two_limits() {
    let per_record = BUNDLE_RECORD_LEN as u64;
    // D = 0: two references, so R·M = 2·50 = 100 < 2·10·50 = 1,000.
    let few = section_byte_bound(sizes(0, 50), seb());
    let none = section_byte_bound(sizes(0, 0), seb());
    assert_eq!(few.bodies() - none.bodies(), 100 * per_record);
    // R = 500: the schedule binds, 2·10·50 = 1,000 < 500·50.
    let many = section_byte_bound(sizes(10_000_000, 50), seb());
    let bare = section_byte_bound(sizes(10_000_000, 0), seb());
    assert_eq!(many.bodies() - bare.bodies(), 1_000 * per_record);
}

/// Red if one bundle's bound is not exactly the widest bundle an epoch of
/// these sizes issues: a full count-cap bitmap and every member seated.
#[test]
fn one_bundles_bound_is_the_widest_bundle_exactly() {
    for (pairs, members) in [(0u64, 0u32), (50_000, 3), (324_000, 100), (1_000_000, 17)] {
        let bound = bundle_byte_bound(sizes(pairs, u64::from(members)), seb());
        let cap = u32::try_from(count_cap(params().params(), pairs, seb())).expect("small");
        let (references, bodies) = measured(&[full_ref(cap, members)]);
        assert_eq!(parts(bound), (references, bodies, 1));
    }
}

/// Red if the bound falls as the sizes grow: a cap set from the larger
/// sizes must hold every section of the smaller.
#[test]
fn the_bound_never_falls_as_the_sizes_grow() {
    let points = [
        0u64,
        1,
        1_111,
        1_112,
        50_000,
        555_555,
        5_555_556,
        100_000_000,
    ];
    for (i, &d) in points.iter().enumerate() {
        for &d2 in &points[i..] {
            for (m, m2) in [(0u64, 0u64), (0, 1), (3, 3), (3, 400)] {
                let lo = section_byte_bound(sizes(d, m), seb());
                let hi = section_byte_bound(sizes(d2, m2), seb());
                assert!(lo.references() <= hi.references());
                assert!(lo.bodies() <= hi.bodies());
                assert!(lo.elements() <= hi.elements());
                let lo = bundle_byte_bound(sizes(d, m), seb());
                let hi = bundle_byte_bound(sizes(d2, m2), seb());
                assert!(lo.references() <= hi.references());
                assert!(lo.bodies() <= hi.bodies());
            }
        }
    }
}

/// A count at its bondable maximum constructs, and one above it is
/// refused: pairs at `u64::MAX ÷ bond_floor_atomic`, support members at
/// `u64::MAX ÷ tree_bond_atomic` (ABS-D1), each held to its own.
///
/// Red edit: compare with `>=` in `bonded`; the maximum itself is refused.
/// Red edit: bound `SupportMembers::new` by `pairs_max`; a member count
/// past the tree's maximum is then accepted.
#[test]
fn a_count_at_the_bondable_maximum_constructs_and_one_above_is_refused() {
    let pairs = params().pairs_max();
    let members = params().support_max();
    assert_eq!(pairs, u64::MAX / params().params().bond_floor_atomic);
    assert_eq!(members, u64::MAX / params().params().tree_bond_atomic);
    assert!(members < pairs);
    assert_eq!(
        DrawablePairs::<Shipped>::new(pairs).map(DrawablePairs::get),
        Ok(pairs)
    );
    assert_eq!(
        SupportMembers::<Shipped>::new(members).map(SupportMembers::get),
        Ok(members)
    );
    let past_pairs = PastBondable {
        count: pairs + 1,
        max: pairs,
    };
    let past_members = PastBondable {
        count: members + 1,
        max: members,
    };
    assert_eq!(DrawablePairs::<Shipped>::new(pairs + 1), Err(past_pairs));
    assert_eq!(
        SupportMembers::<Shipped>::new(members + 1),
        Err(past_members)
    );
    assert_eq!(
        DrawableSizes::<Shipped>::new(0, members + 1),
        Err(past_members)
    );
}

/// The bound at the bondable maximum fits [`SECTION_BYTES_MAX`], at the shipped schedule
/// and at one block an epoch, the shortest a schedule can be: the const
/// assertion beside the bound, read at run time, with both parts and their
/// sum.
///
/// Red edit: drop the floor from `ValidArchivalParams::pairs_max`
/// (`u64::MAX`); the const assertion then stops the build, and this test
/// panics in `narrow`.
#[test]
fn the_bound_at_the_bondable_maximum_fits_its_maximum() {
    let widest = sizes(params().pairs_max(), params().support_max());
    let one = SettlementEpochBlocks::new(1).expect("non-zero");
    for seb in [seb(), one] {
        let section = section_byte_bound(widest, seb);
        let bundle = bundle_byte_bound(widest, seb);
        assert!(section.references_and_bodies() >= bundle.references_and_bodies());
        assert!(section.references_and_bodies() >= section.bodies());
    }
    // Near seven hundred terabytes at the shipped floor and one block an
    // epoch: four orders of magnitude inside `u64`.
    let at_one = section_byte_bound(widest, one).references_and_bodies();
    assert!(at_one < u64::MAX / 10_000, "{at_one}");
    assert!(at_one <= SECTION_BYTES_MAX);
    assert!(fits_at_bondable_max(params().params()));
}

/// `validate` refuses a floor so small that the bound at its bondable
/// maximum passes `u64`, and names the floor.
///
/// Red edit: drop the `fits_at_bondable_max` check from
/// `ArchivalParams::validate`; the floor of 2 is then accepted.
#[test]
fn validate_refuses_a_floor_that_overflows_the_bound() {
    let low = ArchivalParams {
        bond_floor_atomic: 2,
        ..ArchivalParams::SHIPPED
    };
    assert_eq!(
        ValidArchivalParams::new(low),
        Err(crate::params::ArchivalParamsError::SectionBoundTooLarge {
            floor: 2,
            tree_bond: ArchivalParams::SHIPPED.tree_bond_atomic,
        })
    );
    assert!(ValidArchivalParams::new(ArchivalParams::SHIPPED).is_ok());
}

/// `validate` reads the support roster at the tree bond's own maximum: a
/// tree bond of 2 at the shipped floor lets the roster's bytes pass the
/// bound, and is refused naming both amounts (ABS-D1).
///
/// Red edit: take the members' maximum from the floor in
/// `fits_at_bondable_max`; the tree bond of 2 is then accepted.
#[test]
fn validate_refuses_a_tree_bond_that_overflows_the_bound() {
    let low = ArchivalParams {
        tree_bond_atomic: 2,
        ..ArchivalParams::SHIPPED
    };
    assert_eq!(
        ValidArchivalParams::new(low),
        Err(crate::params::ArchivalParamsError::SectionBoundTooLarge {
            floor: ArchivalParams::SHIPPED.bond_floor_atomic,
            tree_bond: 2,
        })
    );
}

/// A set with a far lower floor than the shipped one, so a far larger
/// bondable maximum, and the smallest cap and section multiples, which
/// keep its own bound inside `u64` there: it passes `validate`. The
/// shipped multiples at its maximum do not fit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Lower;

impl ParamSet for Lower {
    const SET: ValidArchivalParams = match ValidArchivalParams::new(ArchivalParams {
        bond_floor_atomic: 120_000,
        count_cap_multiple: 1,
        bundle_section_budget_multiple: 1,
        ..ArchivalParams::SHIPPED
    }) {
        Ok(set) => set,
        Err(_) => panic!("a floor of 120,000 at the smallest multiples passes validate"),
    };
}

/// Sizes under a set carry it to the bound: counts at the lower floor's
/// maximum, thousands of times the shipped one, are bounded under that set
/// and fit, at one block an epoch. Under the shipped set's multiples they
/// would not; that mismatch, which a separate set argument allowed, cannot
/// be written now (the `compile_fail` example on `DrawableSizes`).
///
/// Red edit: take the bound under `Shipped::SET` in `section_byte_bound`
/// rather than `P::SET`; `narrow` then panics on these counts.
#[test]
fn the_bound_is_taken_under_the_set_the_sizes_carry() {
    let max = Lower::SET.pairs_max();
    assert!(max > Shipped::SET.pairs_max() * 1_000);
    let widest =
        DrawableSizes::<Lower>::new(max, Lower::SET.support_max()).expect("at the maximum");
    let one = SettlementEpochBlocks::new(1).expect("non-zero");
    let section = section_byte_bound(widest, one);
    assert!(
        section.references_and_bodies() >= bundle_byte_bound(widest, one).references_and_bodies()
    );
}

/// `validate` holds the bound to [`SECTION_BYTES_MAX`], a third of `u64`,
/// not to `u64` itself: the framing crate's caps add the section's parts
/// to fixed parts of their own, and need the rest. A floor and a tree
/// bond of 100,000 at the shipped multiples give a bound inside `u64` and
/// past that third.
///
/// Red edit: compare with `u64::MAX` in `fits_at_bondable_max`; this floor
/// is then accepted.
#[test]
fn validate_holds_the_bound_to_a_third_of_u64() {
    let floor = 100_000;
    let max = u64::MAX / floor;
    let one = SettlementEpochBlocks::new(1).expect("non-zero");
    let shipped = ArchivalParams::SHIPPED;
    let (references, budget, support) = section_terms(&shipped, count_cap(&shipped, max, one), max);
    let (reference_bytes, body_bytes) = bound_wide(references, budget, support);
    let bound = reference_bytes + body_bytes;
    assert!(bound > u128::from(SECTION_BYTES_MAX) && bound <= u128::from(u64::MAX));
    assert_eq!(
        ValidArchivalParams::new(ArchivalParams {
            bond_floor_atomic: floor,
            tree_bond_atomic: floor,
            ..ArchivalParams::SHIPPED
        }),
        Err(crate::params::ArchivalParamsError::SectionBoundTooLarge {
            floor,
            tree_bond: floor,
        })
    );
}
