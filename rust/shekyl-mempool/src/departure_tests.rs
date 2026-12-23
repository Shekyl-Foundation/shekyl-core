// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Why a transaction left the pool, as the operator is told.

use shekyl_chain_rules::{CenRow, InvalidBlock, Locus, PolicyRefused, PolicyRow};

use super::{tally, Departure};
use crate::door::Judged;
use crate::evict::Evicted;
use crate::reconcile::Removed;

fn chain(rule: CenRow) -> Removed {
    Removed::Refused(Judged::Chain(InvalidBlock::new(rule, Locus::Block)))
}

/// **A reconcile's removal names its reason** (shekyl-dev #46): a
/// reference too old, a spent input and the fee floor each by name, any
/// other row by its id, and mined apart from them all.
///
/// Red edit: map every chain refusal to `Consensus`, and an expiry by
/// reference age is no longer said as one.
#[test]
fn a_reconcile_removal_names_its_reason() {
    assert_eq!(
        Departure::of_removed(&Removed::Mined),
        Some(Departure::Mined)
    );
    assert_eq!(
        Departure::of_removed(&chain(CenRow::I11)),
        Some(Departure::ReferenceAge)
    );
    assert_eq!(
        Departure::of_removed(&chain(CenRow::I7)),
        Some(Departure::InputSpent)
    );
    assert_eq!(
        Departure::of_removed(&chain(CenRow::I12)),
        Some(Departure::Consensus(CenRow::I12))
    );
    let floor = Removed::Refused(Judged::Policy(PolicyRefused {
        rule: PolicyRow::M3,
    }));
    assert_eq!(
        Departure::of_removed(&floor),
        Some(Departure::BelowFeeFloor)
    );
    assert_eq!(
        Departure::of_evicted(Evicted::OverWeight),
        Departure::OverWeight
    );
    assert_eq!(
        Departure::of_evicted(Evicted::Refused),
        Departure::TemplateRefused
    );
    assert_eq!(Departure::of_evicted(Evicted::Flushed), Departure::Flushed);
}

/// **The operator's line counts drops by reason and leaves mined ones
/// out**, each reason once, in the order it first appears.
///
/// Red edits: count mined transactions; give a line for an empty list.
#[test]
fn the_count_is_by_reason_and_leaves_mined_out() {
    assert_eq!(tally([Departure::Mined, Departure::Mined]), None);
    assert_eq!(tally([]), None);
    assert_eq!(
        tally([
            Departure::ReferenceAge,
            Departure::Mined,
            Departure::BelowFeeFloor,
            Departure::ReferenceAge,
            Departure::Consensus(CenRow::I12),
        ])
        .as_deref(),
        Some("expired by reference age: 2, below the fee floor: 1, refused by CEN-I12: 1")
    );
}
