// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! How long a read of the stake engine waits while it hosts the stake
//! lifecycle's owner, timed on the machine that runs these tests
//! (`OWNERSHIP_ROUND.md` `OW-R2`; `STAKE_LIFECYCLE.md` `SLO-1`). A read
//! waits behind the engine's queue, a serving persona's receipt among them,
//! so the engine's longest step is how long a read can wait.
//!
//! The owner's step is `step` over its whole state, and a step that saves
//! copies the state into the record the save writes. Proofs, the funding's
//! build, the seal of the file and every submit run outside the step, in
//! tasks. So the step grows with what the wallet has saved: the personas
//! with records in flight, their saved transactions, and the endings kept.
//! Nothing bounds those, so the figure is a cost for a stated state, and
//! the states here are a wallet with one persona, with four, with sixteen,
//! and with sixteen and a thousand kept endings.
//!
//! The heaviest tick is the one at which every saved record changes at
//! once. Each persona is bonded and stopped with its claim and its exit
//! both sent, and the tick comes after every one of them has passed its
//! end date with its coins unspent: the owner ends them one save after
//! another, each a step that copies the state, and keeps an ending for
//! each.
//!
//! Run on the floor device:
//!
//!   cargo test --release -p shekyl-engine-core --lib \
//!       engine::stake_engine::owner_step_time_tests -- --ignored --nocapture

#![cfg(test)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use shekyl_engine_state::pending_post_block::{
    OutcomeKind, PendingEmissionClaim, PendingPostParts, PendingPostState, PendingRelease,
    RecordKind, StakingOutcome,
};
use shekyl_engine_state::PendingPostBlock;
use shekyl_types::{BlockHeight, ChainCount, GlobalOutputIndex, PCanonicalId, PSlot};

use super::owner_host::HostOwner;
use super::owner_test_world::{TestSources, TestWorld};
use super::test_fixtures::spawn_over;
use crate::engine::pscan::end_date::test_scan::scanned_through;
use crate::engine::stake_lifecycle::{spawn, Tick};
use crate::engine::test_support::{edit_pending, non_staker_engine, read_pending};

/// The bytes of one saved transaction here. A claim and an exit each spend
/// a persona's two coins; this stands in for either.
const TX_BYTES: usize = 32 * 1024;
/// The tip the records were sent near, and a tip far past their end dates.
const SENT_AT: u64 = 40_000;
const LONG_AFTER: u64 = 400_000;
const ROUNDS: usize = 100;

/// The saved records of a wallet whose every persona in `held` is bonded
/// and stopped, its claim and its exit sent once near [`SENT_AT`], beside
/// `endings` endings of personas it no longer holds.
fn heavy(held: &BTreeMap<PSlot, PCanonicalId>, endings: u32) -> PendingPostBlock {
    let sent = PendingPostState::Dispatched {
        at: ChainCount::from_raw(SENT_AT - 5),
        attempts: 1,
    };
    let reference = BlockHeight::from_raw(SENT_AT - 10);
    let coin = |slot: &PSlot, nth: u64| vec![GlobalOutputIndex::from_raw(coin_of(*slot, nth))];
    PendingPostBlock::from_parts(PendingPostParts {
        claims: held
            .iter()
            .map(|(slot, persona)| PendingEmissionClaim {
                persona: *persona,
                tx_bytes: vec![0x5a; TX_BYTES],
                spent_gindexes: coin(slot, 0),
                state: sent,
                reference_height: reference,
                terminal: None,
            })
            .collect(),
        releases: held
            .iter()
            .map(|(slot, persona)| PendingRelease {
                persona: *persona,
                tx_bytes: vec![0xa5; TX_BYTES],
                funding_gindexes: coin(slot, 1),
                state: sent,
                reference_height: reference,
                terminal: None,
            })
            .collect(),
        outcomes: (0..endings)
            .map(|nth| {
                let mut id = [0xee; 32];
                id[..4].copy_from_slice(&nth.to_le_bytes());
                StakingOutcome {
                    kind: RecordKind::Release,
                    persona: PCanonicalId::from_bytes(id),
                    outcome: OutcomeKind::Expired,
                    at_height: BlockHeight::from_raw(SENT_AT - 100),
                    sent: true,
                }
            })
            .collect(),
        ..PendingPostParts::default()
    })
}

/// The coin a persona's claim spends (`nth` 0) and the one its exit spends
/// (`nth` 1).
fn coin_of(slot: PSlot, nth: u64) -> u64 {
    u64::from(slot.index()) * 4 + nth
}

/// The scan's tick at `tip`: every persona's bond confirmed, both its
/// coins unspent, and every one stopped in the ledger.
fn tick_at(tip: u64, held: &BTreeMap<PSlot, PCanonicalId>) -> Tick {
    let scan = held
        .iter()
        .fold(scanned_through(tip - 1), |scan, (slot, persona)| {
            scan.confirmed(*persona)
                .own_coins(&[coin_of(*slot, 0), coin_of(*slot, 1)], *slot)
        });
    Tick {
        tip: ChainCount::from_raw(tip),
        scan: scan.evidence(),
        stopped: held.keys().copied().collect::<BTreeSet<_>>(),
        ..Tick::default()
    }
}

fn report(what: &str, state: &str, mut micros: Vec<u128>) {
    micros.sort_unstable();
    println!(
        "{what}, {state}: median {} us, max {} us over {} rounds",
        micros[micros.len() / 2],
        micros[micros.len() - 1],
        micros.len()
    );
}

// Each round hosts a new owner over the same saved state (the load itself
// runs in the persona scan's task, so only the hosting is the engine's
// step), gives it the tick, and waits until a record written since holds
// no claim and no exit and an ending for each. From the tick to that end a
// second task asks the engine who serves, over and over, as a reader
// would: the longest of those waits in a round is the figure. The test
// asserts the end state; the times are read.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a wall-clock measurement for the floor device, read by a person"]
async fn a_reads_wait_behind_the_owners_heaviest_tick_on_this_machine() {
    for (personas, endings) in [(1_u32, 0_u32), (4, 0), (16, 0), (16, 1_000)] {
        let slots: Vec<u32> = (0..personas).collect();
        let stake = spawn_over(&slots, &slots);
        let mut held = BTreeMap::new();
        for slot in slots.iter().copied().map(PSlot::from_raw) {
            let persona = stake
                .persona_canonical_id(slot)
                .await
                .expect("the persona is held");
            held.insert(slot, persona);
        }
        let sources = TestSources {
            pending: Some(heavy(&held, endings)),
            bonded: held.keys().copied().collect(),
            stopped: held.keys().copied().collect(),
            held: held.clone(),
            snapshot: tick_at(SENT_AT, &held),
            ..TestSources::default()
        };
        let ended = held.len() * 2 + endings as usize;
        let (mut hosting, mut ticking, mut waits, mut settling) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let (mut saves, mut asks) = (0, 0_u64);
        for _ in 0..ROUNDS {
            let world = TestWorld::new(true);
            let (host, effects, read) = spawn(&sources).await.expect("the owner loads");
            let hosted = HostOwner {
                host,
                effects,
                world: Arc::clone(&world) as _,
                read,
            };
            let started = Instant::now();
            assert!(stake.host_owner(hosted).await, "the owner is hosted");
            hosting.push(started.elapsed().as_micros());

            // What an earlier round wrote stays published until this one
            // writes.
            let before = stake
                .written()
                .expect("a hosted owner's record is published");
            let done = Arc::new(AtomicBool::new(false));
            let reader = tokio::spawn({
                let (stake, done) = (stake.clone(), Arc::clone(&done));
                async move {
                    let (mut longest, mut asked) = (Duration::ZERO, 0_u64);
                    while !done.load(Ordering::Relaxed) {
                        let at = Instant::now();
                        stake.active_persona().await.expect("the engine answers");
                        longest = longest.max(at.elapsed());
                        asked += 1;
                    }
                    (longest, asked)
                }
            });
            let tick = Box::new(tick_at(LONG_AFTER, &held));
            let started = Instant::now();
            assert!(
                stake.owner_tick(tick).await,
                "the hosted owner takes the tick"
            );
            ticking.push(started.elapsed().as_micros());
            loop {
                let written = stake
                    .written()
                    .expect("a hosted owner's record is published");
                if !Arc::ptr_eq(&written, &before)
                    && written.claims().is_empty()
                    && written.releases().is_empty()
                {
                    assert_eq!(
                        written.outcomes().len(),
                        ended,
                        "every claim and exit ended, beside the endings kept"
                    );
                    break;
                }
                assert!(
                    started.elapsed() < Duration::from_secs(60),
                    "the tick past every end date ends every claim and exit"
                );
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            settling.push(started.elapsed().as_micros());
            done.store(true, Ordering::Relaxed);
            let (longest, asked) = reader.await.expect("the reader ran");
            waits.push(longest.as_micros());
            asks += asked;
            stake.close_owner().await;
            saves += world.asked.lock().expect("the world's record").saves.len();
        }
        let state = format!(
            "{personas} persona(s), {} saved transactions of {TX_BYTES} bytes, {endings} kept \
             ending(s)",
            personas * 2
        );
        println!("{state}: {saves} saves and {asks} reads over {ROUNDS} rounds");
        report("hosting a loaded owner", &state, hosting);
        report("the tick's own step", &state, ticking);
        report("a read's longest wait in a round", &state, waits);
        report("from the tick to every record ended", &state, settling);
    }
}

// The seal of the file is not in the engine's step: the step hands the
// record to a task, and an ask that needs its save confirmed waits for that
// task. This times it through the store the owner writes with, on a real
// wallet's files in this machine's temporary directory: reading the file
// (open, decrypt, decode), and reading it and writing it back (the same,
// then encode, seal and the atomic write). The write is their difference.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a wall-clock measurement for the floor device, read by a person"]
async fn the_pending_files_seal_on_this_machine() {
    for personas in [1_u32, 4, 16] {
        let held: BTreeMap<PSlot, PCanonicalId> = (0..personas)
            .map(|slot| {
                let mut id = [0x11; 32];
                id[..4].copy_from_slice(&slot.to_le_bytes());
                (PSlot::from_raw(slot), PCanonicalId::from_bytes(id))
            })
            .collect();
        let block = heavy(&held, 0);
        let (tmp, engine) = non_staker_engine(7);
        edit_pending(&engine, |sealed| *sealed = block.clone()).await;
        let (mut reading, mut writing) = (Vec::new(), Vec::new());
        for _ in 0..ROUNDS {
            let started = Instant::now();
            let claims = read_pending(&engine, |sealed| sealed.claims().len()).await;
            reading.push(started.elapsed().as_micros());
            assert_eq!(claims, held.len(), "the file holds what was written");

            let started = Instant::now();
            edit_pending(&engine, |sealed| *sealed = block.clone()).await;
            writing.push(started.elapsed().as_micros());
        }
        let state = format!(
            "{personas} persona(s), {} saved transactions of {TX_BYTES} bytes, in {}",
            personas * 2,
            tmp.path().display()
        );
        report("reading the pending file", &state, reading);
        report("reading it and writing it back", &state, writing);
    }
}
