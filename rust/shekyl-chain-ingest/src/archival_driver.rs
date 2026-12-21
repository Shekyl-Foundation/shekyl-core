// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Shared pins for the archival driver tests.
//!
//! The admission modules and `scenario_archival_tests` were each carrying
//! their own copy of the first spendable height and of the refusal shape.
//! One definition, typed as a [`BlockHeight`], is what both call.

use shekyl_archival_retention::persona_shape::PERSONA_SPENDS;
use shekyl_chain_rules::{CenRow, Locus, RuleSet, TxSlot};
use shekyl_types::archival::BondRecord;
use shekyl_types::BlockHeight;

use crate::scenario::{FreeHash, Mined, Scenario, StepOutcome};
use crate::scenario_archival::Persona;

/// A fixture fee large enough that a bond post's outputs balance.
pub const FEE: u64 = 1_000_000;

/// A non-zero serving endpoint. J14 refuses the all-zero one.
pub const ENDPOINT: [u8; 32] = [0xEE; 32];

/// The first height that can spend block 0's coinbase against a root that
/// holds it — the spender's derivation
/// ([`shekyl_harness_spender::first_spending_height`]: the unlock window,
/// one, and the reference age) under the genesis rule set. The same under
/// every regtest rule set here: a levered schedule moves settlement, not
/// the unlock window.
pub fn first_spending_height() -> BlockHeight {
    shekyl_harness_spender::first_spending_height(&RuleSet::GENESIS)
}

/// The bond post's vin. Every driven post but a release spends at input 0
/// and posts at input 1, in the listed transaction `slot`.
pub fn at_post(slot: usize) -> Locus {
    Locus::Input {
        slot: TxSlot::Listed(slot),
        input: 1,
    }
}

/// A release's bond vin, in the listed transaction `slot`: it follows the
/// two spends a release carries (CEN-H22).
pub fn at_release(slot: usize) -> Locus {
    Locus::Input {
        slot: TxSlot::Listed(slot),
        input: PERSONA_SPENDS,
    }
}

/// `outcome` is `row`'s refusal at `locus`. A connect, or another row, fails
/// the pin by name.
pub fn refused_at(outcome: Result<Mined, StepOutcome>, row: CenRow, locus: Locus) {
    match outcome {
        Err(StepOutcome::Refused(refused)) => {
            assert_eq!(refused.rule, row, "the row that refused: {refused}");
            assert_eq!(refused.locus, locus, "where it refused: {refused}");
        }
        Ok(block) => panic!("admitted at {}, expected {row}'s refusal", block.height),
        Err(other) => panic!("expected {row}'s refusal, got {other}"),
    }
}

/// The persona's record, which must exist.
pub async fn record_of(scenario: &Scenario<FreeHash>, persona: &Persona) -> BondRecord {
    scenario
        .bond_record(persona.id())
        .await
        .expect("the store answers")
        .expect("the persona has a record")
}
