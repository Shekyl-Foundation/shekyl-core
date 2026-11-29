// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A daemon started on Chain L at a named event (`CHAIN_FORGE.md` §8,
//! `CF-4b`): the body-fill walks' starting point.
//!
//! The walks once mined their prefix live, and on hosted CI that was most of
//! their time. Chain L carries the cuts they start from, and its snapshot at
//! each cut is the store a production replay from genesis left there, held to
//! the pinned trace's tables digest. The snapshot is copied in as the
//! daemon's chain store before the daemon starts (Rick, 2026-11-22: no
//! daemon flag, no trusted import). The daemon then opens the store as it
//! opens any of its own, under the levers L was forged with.

#![cfg(test)]

use std::sync::Arc;

use shekyl_chain_ingest::chain_l_snapshot::{self, ChainLEvent};

use super::*;

/// The schedule levers Chain L was forged under, from its manifest.
pub(super) fn schedule_of(at: &ChainLEvent) -> RegtestSchedule {
    RegtestSchedule {
        seb: at.manifest.schedule.settlement_epoch_blocks,
        reorg_cap: at.manifest.schedule.reorg_cap_blocks,
    }
}

/// The height of Chain L's main-branch event `name`: read from the
/// manifest, never written down, since a re-forge moves it.
pub(super) fn event_height(at: &ChainLEvent, name: &str) -> u64 {
    at.manifest
        .events
        .iter()
        .find(|named| named.name == name && named.branch == "main")
        .unwrap_or_else(|| panic!("Chain L's manifest has no main-branch event `{name}`"))
        .height
}

/// A regtest daemon for the harness seed, its chain Chain L's snapshot at
/// `event`, and the event it stands on. The wallet process's schedule
/// levers are set to L's and its epoch latch armed to them, before any
/// wallet-side epoch arithmetic: run the test alone in its process.
///
/// Prints how long the snapshot took to be ready and whether this run
/// replayed it: a warm cache copies, a cold one (an empty cache, or a
/// consensus source change, which moves the key) replays from genesis.
pub(super) async fn start_at(event: &str) -> (RegtestDaemon, Arc<ChainLEvent>) {
    let at = Arc::new(chain_l_snapshot::event(event));
    assert_eq!(
        at.manifest.schedule.fixed_difficulty,
        Some(1),
        "the harness daemon runs difficulty 1"
    );
    let started = Instant::now();
    let ready = at.ensure().await;
    eprintln!(
        "snapshot `{event}`: ready in {:.1} s ({}), {:.1} s of it waiting on the cache's lock",
        started.elapsed().as_secs_f64(),
        if ready.built {
            "replayed from genesis here"
        } else {
            "already in the cache"
        },
        ready.waited.as_secs_f64(),
    );
    let schedule = schedule_of(&at);
    let fill_from = Arc::clone(&at);
    let daemon = RegtestDaemon::start_for_seed_on_store(
        &shekyl_harness_wallet::HARNESS_SEED,
        schedule,
        Box::new(move |store| fill_from.open_copy(&ready.dir, store)),
    )
    .await;
    schedule.set_in_process_env();
    let armed = shekyl_archival_retention::arm_settlement_epoch_override_for_regtest()
        .expect("the schedule levers must arm before any epoch arithmetic latches the schedule");
    assert_eq!(armed, schedule.seb, "the armed schedule is Chain L's");
    assert_eq!(
        daemon.height().await,
        at.height.to_raw() + 1,
        "the daemon's tip is the snapshot's, `{event}`"
    );
    (daemon, at)
}
