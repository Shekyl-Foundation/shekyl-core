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

/// **A reconcile's removal is the door's row** (shekyl-dev #46): mined
/// apart from a refusal, and a reference too old, a spent input and the
/// fee floor each said as that fact. Any other row is said by its id.
///
/// Red edit: say CEN-I11 as "refused by CEN-I11", and an expiry by
/// reference age is no longer said as one. Say CEN-M4 as "refused by
/// CEN-M4", and the admission-policy sentence is no longer said.
#[test]
fn a_reconcile_removal_names_its_reason() {
    assert_eq!(Departure::of_removed(&Removed::Mined), Departure::Mined);
    let expired = Departure::of_removed(&chain(CenRow::I11));
    assert_eq!(expired, Departure::Consensus(CenRow::I11));
    assert_eq!(expired.to_string(), "expired by reference age");
    let spent = Departure::of_removed(&chain(CenRow::I7));
    assert_eq!(spent, Departure::Consensus(CenRow::I7));
    assert_eq!(spent.to_string(), "an input spent by a block");
    let other = Departure::of_removed(&chain(CenRow::I12));
    assert_eq!(other, Departure::Consensus(CenRow::I12));
    assert_eq!(other.to_string(), "refused by CEN-I12");
    let floor = Removed::Refused(Judged::Policy(PolicyRefused {
        rule: PolicyRow::M3,
    }));
    let below = Departure::of_removed(&floor);
    assert_eq!(below, Departure::Policy(PolicyRow::M3));
    assert_eq!(below.to_string(), "below the fee floor");
    let weight = Removed::Refused(Judged::Policy(PolicyRefused {
        rule: PolicyRow::M4,
    }));
    assert_eq!(
        Departure::of_removed(&weight).to_string(),
        "refused by admission policy CEN-M4"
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
            Departure::Consensus(CenRow::I11),
            Departure::Mined,
            Departure::Policy(PolicyRow::M3),
            Departure::Consensus(CenRow::I11),
            Departure::Consensus(CenRow::I12),
        ])
        .as_deref(),
        Some("expired by reference age: 2, below the fee floor: 1, refused by CEN-I12: 1")
    );
}
