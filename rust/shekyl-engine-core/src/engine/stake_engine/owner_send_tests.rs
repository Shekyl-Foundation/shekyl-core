// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What the hosted owner sends to the node, and when it holds a send back:
//! the post's gate at the send (`SINGLE_STAKE_ENTRY.md` SV-Q4). Each test
//! hosts an owner loaded from saved records in a stake engine, gives it the
//! persona scan's ticks, and reads what the world was asked. The post
//! itself is assembled only for a persona whose bond record is saved.

#![cfg(test)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use shekyl_engine_state::pending_post_block::{
    PendingBondPost, PendingPostParts, PendingPostState,
};
use shekyl_engine_state::{PendingPostBlock, PlannedPosture};
use shekyl_types::{BlockHeight, ChainCount, GlobalOutputIndex, PCanonicalId, PSlot, TxHash};

use super::owner_test_world::{host, Asked, TestSources, TestWorld};
use super::test_fixtures::spawn_over;
use crate::engine::pscan::end_date::test_scan::scanned_through;
use crate::engine::stake_lifecycle::{NodeAnswer, Tick};

/// The post's own funding coin.
const FUNDING: u64 = 11;
/// The height the post's proof refers to; its end date is far past every
/// tick here.
const REFERENCE: u64 = 150;
const POST_BYTES: [u8; 4] = [9; 4];

/// A post of `persona` at `slot`, sent once and not answered.
fn sent_post(slot: PSlot, persona: PCanonicalId) -> PendingPostBlock {
    PendingPostBlock::from_parts(PendingPostParts {
        posts: vec![PendingBondPost {
            p_slot: slot,
            persona,
            tx_bytes: POST_BYTES.to_vec(),
            posture: PlannedPosture::SupportCompleteTree,
            due: ChainCount::from_raw(REFERENCE),
            funded_through: BlockHeight::from_raw(90),
            funding_gindexes: vec![GlobalOutputIndex::from_raw(FUNDING)],
            state: PendingPostState::Dispatched {
                at: ChainCount::from_raw(REFERENCE + 10),
                attempts: 1,
            },
            reference_height: BlockHeight::from_raw(REFERENCE),
            terminal: None,
            wait: None,
        }],
        ..PendingPostParts::default()
    })
}

/// The scan's tick at `tip`: the post's funding unspent, its bond not in
/// the chain, and the onion of the persona at `slot` confirmed.
fn onion_up_tick(tip: u64, slot: PSlot) -> Tick {
    Tick {
        tip: ChainCount::from_raw(tip),
        scan: scanned_through(tip - 1)
            .paid(FUNDING, slot, TxHash::from_bytes([0x57; 32]), 120, 138)
            .evidence(),
        onion_up: [slot].into(),
        ..Tick::default()
    }
}

/// Wait (a minute at most) until what the world was asked reads `done`,
/// holding `always` at every look.
async fn until(
    world: &TestWorld,
    what: &str,
    always: impl Fn(&Asked),
    done: impl Fn(&Asked) -> bool,
) {
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            {
                let asked = world.asked.lock().expect("the test world's record");
                always(&asked);
                if done(&asked) {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("within a minute: {what}"));
}

/// A post's gate is asked again at its send. The tick that selects the
/// post reads the onion as up; by the send the onion is down, so nothing is
/// submitted, at the load's tick and at the next. Once the onion is up at
/// the send too, the next tick's offer submits the saved bytes under the
/// post's persona.
///
/// Red edit: send without asking (drop the `onion_confirmed` branch of
/// `Owner::submit`).
#[tokio::test(flavor = "multi_thread")]
async fn a_post_whose_onion_is_down_at_the_send_is_not_sent() {
    let slot = PSlot::from_raw(0);
    let stake = spawn_over(&[0], &[]);
    let persona = stake
        .persona_canonical_id(slot)
        .await
        .expect("the persona is held");
    let world = TestWorld::new(true);
    world.onions_are_up(false);
    world.node_answers([NodeAnswer::Admitted]);
    let sources = TestSources {
        pending: Some(sent_post(slot, persona)),
        held: BTreeMap::from([(slot, persona)]),
        snapshot: onion_up_tick(REFERENCE + 11, slot),
        ..TestSources::default()
    };
    host(&stake, &sources, Arc::clone(&world)).await;

    let nothing_sent = |asked: &Asked| {
        assert!(
            asked.submits.is_empty(),
            "nothing is submitted while the onion is down at the send"
        );
    };
    until(
        &world,
        "the load's offer asks the onion",
        nothing_sent,
        |asked| asked.onion_asks == [slot],
    )
    .await;
    assert!(
        stake
            .owner_tick(Box::new(onion_up_tick(REFERENCE + 12, slot)))
            .await,
        "the hosted owner takes the tick"
    );
    until(
        &world,
        "the next tick's offer asks again",
        nothing_sent,
        |asked| asked.onion_asks == [slot, slot],
    )
    .await;

    world.onions_are_up(true);
    assert!(
        stake
            .owner_tick(Box::new(onion_up_tick(REFERENCE + 13, slot)))
            .await,
        "the hosted owner takes the tick"
    );
    until(
        &world,
        "the post is submitted once the onion is up",
        |_| {},
        |asked| !asked.submits.is_empty(),
    )
    .await;
    let asked = world.asked.lock().expect("the test world's record");
    assert_eq!(asked.submits, [(persona, POST_BYTES.to_vec())]);
    assert_eq!(asked.onion_asks, [slot, slot, slot]);
}

/// A post is built only for a persona whose bond record is saved. Asked as
/// the post's round asks it, the stake engine refuses to assemble the post
/// of a held persona whose record is not saved, before anything is proved,
/// and the refusal names the slot.
///
/// Red edit: borrow the keys with `held_keys` in place of `bonded_keys` in
/// `StakeEngine::bond_half` (`stake_engine/bond.rs`), and the post is built
/// for a persona with no saved record.
#[tokio::test(flavor = "multi_thread")]
async fn a_post_for_a_persona_with_no_saved_bond_record_is_refused() {
    use shekyl_tx_weight::{InputCount, ProofLayers};
    use shekyl_units::AtomicUnits;

    use super::tests::assemble_bond;
    use super::tests::bond_post_weight::{
        bond_funding, cheapest, BOND_FUNDING_DEPTH, BOND_FUNDING_INPUTS,
    };
    use super::{AssembleBond, StakeEngineError};
    use crate::engine::holdings_fill::FilledHoldings;
    use crate::engine::p_lane_fee::{PLaneLeg, PLaneShape, PricedShape};

    let slot = PSlot::from_raw(0);
    // The persona is held, and the ledger holds no bond record for it.
    let stake = spawn_over(&[0], &[]);
    let (funding, tree_ctx) = bond_funding(1_000_000);
    let post = PLaneShape::new(
        PLaneLeg::bond_post(&cheapest()).expect("the cheapest bond posts"),
        InputCount::clamped(BOND_FUNDING_INPUTS),
        ProofLayers::new(BOND_FUNDING_DEPTH).expect("a proof depth"),
    );
    let refused = assemble_bond(
        &stake,
        AssembleBond {
            p_slot: slot,
            holdings: FilledHoldings::__test_only_forge(cheapest()),
            funding,
            tree_ctx,
            post: PricedShape::at_fee(post, AtomicUnits::from_raw(10_000)),
        },
    )
    .await;
    assert!(
        matches!(
            refused.as_ref().err(),
            Some(StakeEngineError::BondNotRecorded { p_slot }) if *p_slot == slot
        ),
        "{:?}",
        refused.as_ref().err()
    );
}
