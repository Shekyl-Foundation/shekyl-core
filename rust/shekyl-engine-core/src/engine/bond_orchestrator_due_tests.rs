// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The stake-refusal and due-reference tests for the bond orchestrator.
//!
//! Split from `bond_orchestrator_tests.rs` when that file crossed 1000 lines.

use super::*;
use crate::engine::test_support::test_block_link;
use shekyl_curve_tree::BlockHash;
use shekyl_types::BlockHeight;

/// An owed drain refuses a new stake with its own reason, not as a stake in
/// flight (`ARCHIVAL_BOND_POST_DELAY.md` §3.6, ruled 2026-11-27). A plan
/// still refuses as in flight, and so does a plan beside an ended one.
/// Red edit: answer an ended plan with `BondInFlight`.
#[test]
fn an_owed_drain_refuses_a_new_stake_with_its_own_reason() {
    use shekyl_engine_state::{PendingBondPlan, PendingPostBlock, PlannedPosture, UnsentEnding};
    use shekyl_types::{BlockCount, ChainCount, GlobalOutputIndex, PCanonicalId, PSlot};

    let plan = |byte: u8| PendingBondPlan {
        p_slot: PSlot::from_raw(u32::from(byte)),
        persona: PCanonicalId::from_bytes([byte; 32]),
        posture: PlannedPosture::SupportCompleteTree,
        draw: BlockCount::from_raw(20),
        requested_at: ChainCount::from_raw(1_000),
        funding_tx: shekyl_types::TxHash::from_bytes([byte ^ 0xFF; 32]),
        funding_gindexes: vec![GlobalOutputIndex::from_raw(u64::from(byte))],
        funded_through: BlockHeight::from_raw(1_000),
        wait: None,
        entry_gap: None,
        admission: None,
    };
    let seal = |block: &mut PendingPostBlock, byte: u8| {
        let g = block.generation();
        assert_eq!(
            block.seal_plan(plan(byte), g),
            shekyl_engine_state::pending_post_block::SealAdmission::Admit
        );
    };
    let refusal = |block: &PendingPostBlock| super::in_flight_refusal(block).map(|e| e.to_string());

    let mut block = PendingPostBlock::empty();
    assert_eq!(refusal(&block), None, "nothing in flight, nothing owed");

    seal(&mut block, 1);
    assert!(matches!(
        super::in_flight_refusal(&block),
        Some(StakeError::BondInFlight)
    ));

    let ended = block.end_plan(
        &PCanonicalId::from_bytes([1; 32]),
        UnsentEnding::Withdrawn,
        BlockHeight::from_raw(1_010),
    );
    assert!(ended.is_some(), "the plan ended");
    assert!(matches!(
        super::in_flight_refusal(&block),
        Some(StakeError::EndedStakeReturning)
    ));

    seal(&mut block, 2);
    assert!(
        matches!(
            super::in_flight_refusal(&block),
            Some(StakeError::BondInFlight)
        ),
        "a stake in flight is the first reason"
    );
}

/// A due post is signed at the canonical reference for the daemon-claimed
/// tip, and the wallet needs only to have reached that block: a wallet whose
/// tree is one block behind the claimed tip still signs (BD-Q3). Anchoring
/// from the wallet's own tip instead put the reference one block too old
/// whenever the driver ticked before the wallet took in the newest block,
/// and the sign waited on every such tick.
/// Red edit: answer `reference_block_at` from the wallet's ingested tip.
#[tokio::test(flavor = "current_thread")]
async fn a_due_reference_is_the_named_one_while_the_wallet_has_reached_it() {
    use super::{anchored_reference_block, reference_block_at};
    use crate::engine::curve_tree_actor::CurveTreeHandle;
    use shekyl_curve_tree::reference::select_reference_height;
    use shekyl_curve_tree::CurveTreeClient;

    let dir = tempfile::TempDir::new().expect("tempdir");
    let client = CurveTreeClient::open(dir.path().join("curve_tree.redb")).expect("open tree");
    let tree = CurveTreeHandle::spawn(client);
    let ingested = 40u64;
    for h in 0..=ingested {
        tree.ingest(
            test_block_link(BlockHeight::from_raw(h)),
            std::sync::Arc::new(Vec::new()),
        )
        .await
        .expect("empty-leaf ingest advances the cursor");
    }
    let hash = |h: BlockHeight| {
        Some(BlockHash::from_bytes(
            [u8::try_from(h.to_raw()).unwrap_or(0); 32],
        ))
    };

    // The claimed tip is one block past the wallet's: its canonical
    // reference is one block newer than the wallet's own anchor.
    let wallet_tip = BlockHeight::from_raw(ingested);
    let claimed_tip = BlockHeight::from_raw(ingested + 1);
    let canonical = select_reference_height(claimed_tip).expect("a long enough chain");
    let (from_wallet, _) = anchored_reference_block(&tree, Some(wallet_tip), hash)
        .await
        .expect("the wallet's own anchor");
    assert_eq!(from_wallet.height.to_raw() + 1, canonical.to_raw());

    let (named, _) = reference_block_at(&tree, canonical, hash)
        .await
        .expect("a reference the wallet has reached is used as named");
    assert_eq!(named.height, canonical);

    // A reference the wallet's tree has not reached refuses as resyncing.
    let ahead = BlockHeight::from_raw(ingested + 1);
    assert!(matches!(
        reference_block_at(&tree, ahead, hash).await,
        Err(BondAssemblyError::ReferenceResyncing { .. })
    ));
}

/// A plan that came due while another persona served draws the gap after
/// that one's stop only once it has stopped, and drawing it begins nothing:
/// while the other serves the plan waits for it, and after its stop the
/// attempt answers the gap, with no persona serving (SV-Q7).
/// Red edit: drop the awaiting-stop branch of the due sign.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plan_awaiting_a_stop_draws_its_gap_once_the_other_has_stopped() {
    use crate::engine::bond_plan::PlanAttempt;
    use crate::engine::pscan::start::pending_post_store_for_engine;
    use crate::engine::stake_timing::DEFAULT_ENTRY_GAP;
    use crate::engine::test_support::{serve_persona, staker_engine};
    use crate::SoloSigner;
    use shekyl_engine_state::pending_post_block::{EntryGap, PlanWait, SealAdmission};
    use shekyl_engine_state::{PendingBondPlan, PlannedPosture};
    use shekyl_types::{BlockCount, ChainCount, GlobalOutputIndex, PSlot};

    let (_tmp, engine) = staker_engine(0, 7).await;
    serve_persona(&engine, 0).await;
    let stake = engine.stake_handle().expect("a staker holds a StakeEngine");
    let next = PSlot::from_raw(1);
    let persona = stake
        .persona_canonical_id(next)
        .await
        .expect("the next slot is held");
    let arc = std::sync::Arc::new(tokio::sync::RwLock::new(engine));
    let gate = arc.read().await.pending_gate.clone();
    let admitted = pending_post_store_for_engine(arc.clone(), gate)
        .mutate(|block| {
            let g = block.generation();
            let admitted = block.seal_plan(
                PendingBondPlan {
                    p_slot: next,
                    persona,
                    posture: PlannedPosture::SupportCompleteTree,
                    draw: BlockCount::from_raw(20),
                    requested_at: ChainCount::from_raw(1_000),
                    funding_tx: shekyl_types::TxHash::from_bytes([0x5A; 32]),
                    funding_gindexes: vec![GlobalOutputIndex::from_raw(9)],
                    funded_through: BlockHeight::from_raw(1_000),
                    wait: Some(PlanWait::PredecessorServing),
                    entry_gap: Some(EntryGap::AwaitingDrop),
                    admission: None,
                },
                g,
            );
            (admitted == SealAdmission::Admit, admitted)
        })
        .await
        .expect("seal the plan");
    assert_eq!(admitted, SealAdmission::Admit);

    let tip = ChainCount::from_raw(2_000);
    assert_eq!(
        Engine::<SoloSigner>::sign_bond_at_due(arc.clone(), persona, tip).await,
        PlanAttempt::Wait(PlanWait::PredecessorServing),
        "slot 0 still serves"
    );

    stake.end_serving(PSlot::from_raw(0)).await.expect("stop 0");
    let attempt = Engine::<SoloSigner>::sign_bond_at_due(arc.clone(), persona, tip).await;
    assert!(
        matches!(attempt, PlanAttempt::StopGap(g) if g.to_raw() <= DEFAULT_ENTRY_GAP.as_blocks()),
        "expected the gap, got {attempt:?}"
    );
    assert!(
        stake
            .active_persona()
            .await
            .expect("active query")
            .is_none(),
        "nothing begins serving at the stop"
    );
}

/// **An attempt that read its plan before the persona ended does not bring
/// it back** (SV-Q4, SV-Q5). The plan is still on the row, as it is for an
/// attempt that read it just before a withdrawal or a stop saved its ending,
/// but the persona has ended: the actor refuses to begin it, the attempt is
/// dropped as raced, and nothing serves. The same holds for a plan awaiting
/// another's stop, whose gap is not drawn.
///
/// Red edit: send `PersonaEnded` through `from_serving_turn` like any other
/// refusal, and the attempt reads as a limited assembly wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attempt_for_an_ended_persona_is_raced_and_begins_nothing() {
    use crate::engine::bond_plan::PlanAttempt;
    use crate::engine::pscan::start::pending_post_store_for_engine;
    use crate::engine::test_support::staker_engine;
    use crate::SoloSigner;
    use shekyl_engine_state::pending_post_block::{EntryGap, SealAdmission};
    use shekyl_engine_state::{PendingBondPlan, PlannedPosture};
    use shekyl_types::{BlockCount, ChainCount, GlobalOutputIndex, PSlot};

    for entry_gap in [None, Some(EntryGap::AwaitingDrop)] {
        let (_tmp, engine) = staker_engine(0, 7).await;
        let stake = engine.stake_handle().expect("a staker holds a StakeEngine");
        let slot = PSlot::from_raw(1);
        let persona = stake
            .persona_canonical_id(slot)
            .await
            .expect("the slot is held");
        let arc = std::sync::Arc::new(tokio::sync::RwLock::new(engine));
        let gate = arc.read().await.pending_gate.clone();
        let admitted = pending_post_store_for_engine(arc.clone(), gate)
            .mutate(|block| {
                let g = block.generation();
                let admitted = block.seal_plan(
                    PendingBondPlan {
                        p_slot: slot,
                        persona,
                        posture: PlannedPosture::SupportCompleteTree,
                        draw: BlockCount::from_raw(20),
                        requested_at: ChainCount::from_raw(1_000),
                        funding_tx: shekyl_types::TxHash::from_bytes([0x5A; 32]),
                        funding_gindexes: vec![GlobalOutputIndex::from_raw(9)],
                        funded_through: BlockHeight::from_raw(1_000),
                        wait: None,
                        entry_gap,
                        admission: None,
                    },
                    g,
                );
                (admitted == SealAdmission::Admit, admitted)
            })
            .await
            .expect("seal the plan");
        assert_eq!(admitted, SealAdmission::Admit);

        stake.end_serving(slot).await.expect("the persona ends");
        let attempt = Engine::<SoloSigner>::sign_bond_at_due(
            arc.clone(),
            persona,
            ChainCount::from_raw(2_000),
        )
        .await;
        assert_eq!(attempt, PlanAttempt::Raced, "entry gap {entry_gap:?}");
        assert!(
            stake
                .active_persona()
                .await
                .expect("active query")
                .is_none(),
            "an ended persona began serving (entry gap {entry_gap:?})"
        );
    }
}
