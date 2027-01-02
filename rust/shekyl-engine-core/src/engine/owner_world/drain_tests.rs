// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What the owner hears from a drain's round that could not build its
//! drain (`STAKE_LIFECYCLE_TABLES.md` §6.3). The case runs [`run_drain_round`],
//! the call the engine's world makes, over a stake engine that holds the
//! persona's keys, the coin the owner reserved for the drain, and a curve
//! tree that has not reached the round's reference.

use shekyl_curve_tree::CurveTreeClient;
use shekyl_engine_state::pscan_state::MintLineageOutput;
use shekyl_rpc_client::FeeRate;
use shekyl_types::{BlockHeight, GlobalOutputIndex, PSlot};

use super::{run_drain_round, DrainRoundParts, DrainSubject};
use crate::engine::curve_tree_actor::CurveTreeHandle;
use crate::engine::drain_assembly::DrainDestination;
use crate::engine::drain_orchestrator::DrainCoins;
use crate::engine::fee_policy::ValidatedFeeEstimates;
use crate::engine::stake_engine::test_fixtures::{derive_bundle, spawn_over};
use crate::engine::stake_lifecycle::{ProofResult, ReferenceBlock};
use crate::engine::test_support::funding_record;
use crate::engine::traits::FeeEstimates;

const SLOT: u32 = 5;
/// The coin the owner reserved for the drain: an ended plan's funding.
const COIN: u64 = 11;
/// What the round writes when it cannot drain this tick.
const WAITS: &str = "an ended stake's funds could not be sent back this tick; retrying";

/// A drain's round that cannot build its drain, its coin still there,
/// answers `Failed`: the owner releases the reservation, and a later tick
/// drains again. It is a wait, not a fault: the operator's log has one
/// line for it, at `INFO`, and nothing at `WARN` or above.
///
/// The engine world's reads before the round (the scan, the wallet's tip,
/// the node's fees) wait through the same [`super::drain_waits`], so this
/// case holds their level too.
///
/// Red edit: log the wait with `tracing::warn!` in `drain_waits`, and the
/// operator is warned on every tick the drain waits.
#[tokio::test]
async fn a_drain_round_that_cannot_build_its_drain_fails_and_warns_nothing() {
    let stake = spawn_over(&[SLOT], &[]);
    let slot = PSlot::from_raw(SLOT);
    let persona = stake
        .persona_canonical_id(slot)
        .await
        .expect("the persona is held");
    let coin = funding_record(
        SLOT,
        COIN,
        100,
        1_000_000,
        MintLineageOutput::ExternalTransfer,
    );
    let reserved = [GlobalOutputIndex::from_raw(COIN)];
    let principal = derive_bundle(9);
    let tree = CurveTreeHandle::spawn(CurveTreeClient::new());
    let one = || FeeRate::new(1).expect("a non-zero rate");
    let log = shekyl_test_log::capture(tracing::Level::INFO);
    let result = run_drain_round(
        DrainRoundParts {
            stake: &stake.actor,
            tree: &tree,
            funding_records: std::slice::from_ref(&coin),
            dest: DrainDestination::from_recipient(principal.payment_destination().recipient()),
            estimates: ValidatedFeeEstimates::try_new(FeeEstimates {
                economy: one(),
                standard: one(),
                high: one(),
            })
            .expect("a well-formed snapshot"),
            tip: BlockHeight::from_raw(200),
            reorg_depth: shekyl_engine_state::MIN_REORG_DEPTH,
        },
        DrainSubject {
            slot,
            persona,
            coins: DrainCoins::PlanFunding(reserved.to_vec()),
            reserved: &reserved,
        },
        ReferenceBlock {
            height: BlockHeight::from_raw(190),
            hash: [0x4e; 32],
        },
    )
    .await;
    assert_eq!(result, ProofResult::Failed);
    let said = log.text();
    let lines: Vec<&str> = said.lines().filter(|line| line.contains(WAITS)).collect();
    assert_eq!(lines.len(), 1, "the wait is said once: {said}");
    assert!(
        lines[0].trim_start().starts_with("INFO"),
        "the wait is said at INFO, no louder: {said}"
    );
}
