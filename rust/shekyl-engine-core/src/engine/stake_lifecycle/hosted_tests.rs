// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The owner hosted in a stake engine: what the stake engine delivers to
//! it, and what its carry does with the answers. Each test loads an owner
//! from sources and hosts it as the persona scan's feed does
//! ([`owner_test_world`](crate::engine::stake_engine::owner_test_world)).

use std::collections::BTreeMap;

use shekyl_engine_state::pending_post_block::EntryGap;
use shekyl_engine_state::PendingPostBlock;
use shekyl_types::PSlot;

use super::tests::{empty, funded, persona, plan_tick, saved_record, DUE, SLOT};
use super::*;
use crate::engine::stake_engine::owner_test_world::{host, TestSources, TestWorld};
use crate::engine::stake_engine::test_fixtures::spawn_over;
use crate::engine::stake_engine::StakeEngineHandle;

/// The persona serving before [`SLOT`]'s plan comes due.
const PREDECESSOR: PSlot = PSlot::from_raw(2);

/// The plan at [`SLOT`] as its funding's save wrote it, before its due.
fn planned_block() -> PendingPostBlock {
    let mut lifecycle = empty();
    let (_, seq) = funded(&mut lifecycle);
    lifecycle.handle(WorldEvent::Saved {
        seq,
        outcome: SaveOutcome::Confirmed,
    });
    saved_record(&lifecycle.handle(WorldEvent::Tick(Box::new(plan_tick(140)))))
}

/// The entry gap of the plan the owner last wrote.
fn written_gap(stake: &StakeEngineHandle) -> Option<EntryGap> {
    let written = stake.written().expect("the owner wrote the plan");
    let plan = written
        .plans()
        .iter()
        .find(|plan| plan.p_slot == SLOT)
        .expect("the plan is written");
    plan.entry_gap
}

/// Let the tasks the owner's carry spawned run: on this one-thread runtime
/// each is polled once it is its turn.
async fn settle() {
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
}

/// Host an owner whose plan at [`SLOT`] is due while [`PREDECESSOR`]
/// serves, in a stake engine whose serving persona is `serving`. The load's
/// tick finds the plan due with another persona serving, and the plan
/// waits for the drop.
async fn awaiting_the_drop(serving: Option<u32>) -> StakeEngineHandle {
    let stake = spawn_over(&[2, 3], &[2], serving);
    let sources = TestSources {
        pending: Some(planned_block()),
        bonded: vec![PREDECESSOR],
        held: BTreeMap::from([(PREDECESSOR, persona(2)), (SLOT, persona(3))]),
        active: Some(PREDECESSOR),
        snapshot: plan_tick(DUE),
        ..TestSources::default()
    };
    host(&stake, &sources, TestWorld::new(true)).await;
    settle().await;
    assert_eq!(
        written_gap(&stake),
        Some(EntryGap::AwaitingDrop),
        "the due plan waits for the predecessor's drop"
    );
    stake
}

/// The serving lane is down at open, before the persona serving at open
/// has begun its host, so the lane being down is a drop only while no
/// persona serves. While one serves, the plan waiting for the drop is given
/// no gap: a gap drawn then would be spent before the real drop, and the
/// successor would begin with none (`SINGLE_STAKE_ENTRY.md` SV-Q7). Once
/// none serves, the drop gives the plan its gap from the tip.
///
/// Red edit: drop the serving check from `ServingLaneDown`'s handler, and
/// the plan takes a gap while the predecessor serves.
#[tokio::test]
async fn the_lane_down_gives_a_gap_only_once_no_persona_serves() {
    let stake = awaiting_the_drop(Some(2)).await;
    stake.serving_lane_down();
    settle().await;
    assert_eq!(
        written_gap(&stake),
        Some(EntryGap::AwaitingDrop),
        "a persona still serves"
    );

    let stake = awaiting_the_drop(None).await;
    stake.serving_lane_down();
    settle().await;
    let Some(EntryGap::Until(end)) = written_gap(&stake) else {
        panic!("the drop gives the plan its gap: {:?}", written_gap(&stake));
    };
    assert!(
        end.to_raw() >= DUE,
        "the gap counts from the tip the drop was seen at: {end:?}"
    );
}
