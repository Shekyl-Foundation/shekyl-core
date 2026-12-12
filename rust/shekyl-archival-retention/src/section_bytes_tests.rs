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

fn params() -> ArchivalParams {
    ArchivalParams::SHIPPED
}

fn sizes(pairs: u64, support_members: u64) -> DrawableSizes {
    DrawableSizes {
        pairs,
        support_members,
    }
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
    let bound = section_byte_bound(&params(), sizes(324_000, 100), seb()).expect("fits");
    assert_eq!(
        bound,
        SectionBytes {
            references: 41_197,
            bodies: 5_206_348,
            elements: 500,
        }
    );
    assert_eq!(bound.references_and_bodies(), Ok(5_247_545));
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
        let budget = section_budget(&params(), pairs, seb()).get();
        let bound =
            section_byte_bound(&params(), sizes(pairs, u64::from(members)), seb()).expect("fits");
        for shape in admissible_shapes(budget, members) {
            let refs: Vec<BundleRef> = shape.iter().map(|&(c, s)| full_ref(c, s)).collect();
            let charged: u64 = refs.iter().map(BundleRef::charge).sum();
            assert!(charged <= budget, "the shape itself must be admissible");
            assert!(refs.len() as u64 <= bound.elements);
            let (references, bodies) = measured(&refs);
            assert!(
                references <= bound.references,
                "D={pairs} M={members}: references {references} > {}",
                bound.references
            );
            assert!(
                bodies <= bound.bodies,
                "D={pairs} M={members}: bodies {bodies} > {}",
                bound.bodies
            );
        }
    }
}

/// Red if a zero-draw bundle is charged nothing in the bound: each of the
/// `R` references may carry no draws at all and is still charged one.
#[test]
fn a_section_of_zero_draw_bundles_is_within_the_bound() {
    assert_eq!(bundle_charge(0), 1);
    let budget = section_budget(&params(), 0, seb()).get();
    let bound = section_byte_bound(&params(), sizes(0, 0), seb()).expect("fits");
    let refs: Vec<BundleRef> = (0..budget).map(|_| full_ref(0, 0)).collect();
    let (references, bodies) = measured(&refs);
    assert!(references <= bound.references);
    assert!(bodies <= bound.bodies);
    assert_eq!(bound.elements, budget);
}

/// Red if the reference count is not capped at [`MAX_SECTION_REFERENCES`]:
/// past the cap only the bitmaps and records grow.
#[test]
fn references_stop_at_the_section_cap() {
    let big = section_byte_bound(&params(), sizes(10_000_000, 0), seb()).expect("fits");
    assert_eq!(big.elements, MAX_SECTION_REFERENCES as u64);
    let budget = section_budget(&params(), 10_000_000, seb()).get();
    assert!(budget > MAX_SECTION_REFERENCES as u64);
    assert_eq!(
        big.bodies,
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
    let few = section_byte_bound(&params(), sizes(0, 50), seb()).expect("fits");
    let none = section_byte_bound(&params(), sizes(0, 0), seb()).expect("fits");
    assert_eq!(few.bodies - none.bodies, 100 * per_record);
    // R = 500: the schedule binds, 2·10·50 = 1,000 < 500·50.
    let many = section_byte_bound(&params(), sizes(10_000_000, 50), seb()).expect("fits");
    let bare = section_byte_bound(&params(), sizes(10_000_000, 0), seb()).expect("fits");
    assert_eq!(many.bodies - bare.bodies, 1_000 * per_record);
}

/// Red if one bundle's bound is not exactly the widest bundle an epoch of
/// these sizes issues: a full count-cap bitmap and every member seated.
#[test]
fn one_bundles_bound_is_the_widest_bundle_exactly() {
    for (pairs, members) in [(0u64, 0u32), (50_000, 3), (324_000, 100), (1_000_000, 17)] {
        let bound =
            bundle_byte_bound(&params(), sizes(pairs, u64::from(members)), seb()).expect("fits");
        let cap = u32::try_from(count_cap(&params(), pairs, seb())).expect("small");
        let (references, bodies) = measured(&[full_ref(cap, members)]);
        assert_eq!(
            bound,
            SectionBytes {
                references,
                bodies,
                elements: 1,
            }
        );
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
                let lo = section_byte_bound(&params(), sizes(d, m), seb()).expect("fits");
                let hi = section_byte_bound(&params(), sizes(d2, m2), seb()).expect("fits");
                assert!(lo.references <= hi.references);
                assert!(lo.bodies <= hi.bodies);
                assert!(lo.elements <= hi.elements);
                let lo = bundle_byte_bound(&params(), sizes(d, m), seb()).expect("fits");
                let hi = bundle_byte_bound(&params(), sizes(d2, m2), seb()).expect("fits");
                assert!(lo.references <= hi.references);
                assert!(lo.bodies <= hi.bodies);
            }
        }
    }
}

/// Red if a bound past `u64::MAX` wraps or saturates instead of refusing.
#[test]
fn a_bound_past_64_bits_is_refused() {
    // The support term: 2·10·M records of 1,397 bytes.
    assert_eq!(
        section_byte_bound(&params(), sizes(0, u64::MAX), seb()),
        Err(SectionBytesTooLarge)
    );
    assert_eq!(
        bundle_byte_bound(&params(), sizes(0, u64::MAX), seb()),
        Err(SectionBytesTooLarge)
    );
    // The budget itself: at one block an epoch the count cap is 9·D + 1.
    let one = SettlementEpochBlocks::new(1).expect("non-zero");
    assert_eq!(
        section_byte_bound(&params(), sizes(u64::MAX, 0), one),
        Err(SectionBytesTooLarge)
    );
    assert_eq!(
        bundle_byte_bound(&params(), sizes(u64::MAX, 0), one),
        Err(SectionBytesTooLarge)
    );
    // On the shipped schedule the bodies term is about 2.51 bytes a pair,
    // so the bound stops fitting near `D = 7.3·10¹⁸`: it fits below and is
    // refused at the top of `u64`.
    assert!(section_byte_bound(&params(), sizes(7_000_000_000_000_000_000, 0), seb()).is_ok());
    assert_eq!(
        section_byte_bound(&params(), sizes(u64::MAX, 0), seb()),
        Err(SectionBytesTooLarge)
    );
}

/// Red if the sum of the two parts wraps.
#[test]
fn references_and_bodies_refuse_a_sum_past_64_bits() {
    let at_edge = SectionBytes {
        references: u64::MAX,
        bodies: 1,
        elements: 1,
    };
    assert_eq!(at_edge.references_and_bodies(), Err(SectionBytesTooLarge));
}
