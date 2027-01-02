// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

#![cfg(test)]

//! What the start of a wallet's staking does before any sweep: the stake
//! lifecycle's owner is loaded from the wallet's own files at the wallet's
//! own height, with no node asked (`STAKE_LIFECYCLE.md` §6.0, "Spawn";
//! `pscan/owner_feed.rs`, `load_at_start`).

use std::sync::Arc;
use std::time::Duration;

use shekyl_types::PSlot;
use tokio::sync::RwLock;

use crate::engine::stake_engine::ServingNow;
use crate::engine::test_support::{ledger_verified_through, staker_engine, start_staking};

/// The height the fixture's wallet has verified through.
const VERIFIED: u64 = 1_000;

/// A stopped persona's serving end is the tip a synchronized node gave once
/// its host was down (Rick, 2026-12-23). The load at the scan's start asks
/// the node nothing and its tip is the wallet's own count, so it records no
/// serving end, though no host is up then; the first sweep does. The wallet
/// here has a bonded persona with a saved stop and no serving end, as a
/// wallet closed right after its unstake has, and no node it can reach.
///
/// Red edit: drop `snapshot.serving_down.clear()` in
/// `OwnerFeed::load_at_start`, and the end is recorded at the wallet's own
/// height.
#[tokio::test(flavor = "multi_thread")]
async fn the_load_at_the_scans_start_records_no_serving_end() {
    let slot = PSlot::from_raw(3);
    let (_tmp, engine) = staker_engine(slot.index(), 72).await;
    engine.persist_stop(slot).await.expect("the stop saves");
    ledger_verified_through(&engine, VERIFIED);
    let stake = engine.stake_handle().expect("a staker has a stake engine");
    let ledger = engine.ledger.clone();
    let wallet = Arc::new(RwLock::new(engine));
    let _scan = start_staking(&wallet).await;

    // The owner is hosted once the stake engine answers who serves.
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            match stake.active_persona().await.expect("the stake engine runs") {
                ServingNow::NotKnown => tokio::time::sleep(Duration::from_millis(5)).await,
                ServingNow::NoPersona => return,
                ServingNow::Persona(identity) => {
                    panic!("a stopped persona serves: {}", identity.p_slot.index())
                }
            }
        }
    })
    .await
    .expect("the start of staking loads the owner of a wallet that has verified a block");

    // The load's effects were carried as the owner was hosted. A record of
    // the serving end would reach the ledger through a task the stake
    // engine started then: give it time to, and find none.
    for _ in 0..50 {
        let ends = ledger.serving_ends().await.expect("the ledger owner runs");
        assert_eq!(
            ends.get(&slot.index()),
            Some(&None),
            "the persona is stopped, and no serving end is recorded at the wallet's own height"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
