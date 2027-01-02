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

use shekyl_chain_ingest::forged_snapshot::{self, ForgedEvent, CHAIN_L};

use super::*;

/// The schedule levers the snapshot was built under. The wallet process
/// arms the same pair the daemon is spawned with.
pub(super) fn schedule_of(at: &ForgedEvent) -> RegtestSchedule {
    RegtestSchedule {
        seb: at.settlement_epoch_blocks(),
        reorg_cap: at.reorg_cap_blocks(),
    }
}

/// A regtest daemon for the harness seed, its chain Chain L's snapshot at
/// `event`, and the event it stands on. The wallet process's schedule
/// levers are set to L's and its epoch latch armed to them, before any
/// wallet-side epoch arithmetic: run the test alone in its process.
///
/// Prints how long the snapshot took to be ready and whether this run
/// replayed it: a warm cache copies, a cold one (an empty cache, or a
/// consensus source change, which moves the key) replays from genesis.
pub(super) async fn start_at(event: &str) -> (RegtestDaemon, Arc<ForgedEvent>) {
    let (at, fill) = snapshot_of(event).await;
    let schedule = schedule_of(&at);
    let daemon = RegtestDaemon::start_for_seed_on_store(
        &shekyl_harness_wallet::HARNESS_SEED,
        schedule,
        fill(),
    )
    .await;
    stands_on(&daemon, &at, schedule, event).await;
    (daemon, at)
}

/// [`start_at`] for a walk whose persona serves: the daemon has a peer, and
/// the peer starts on the same snapshot
/// ([`RegtestDaemon::start_peered`]).
pub(super) async fn start_at_peered(
    event: &str,
) -> (RegtestDaemon, super::tip_gate::Partner, Arc<ForgedEvent>) {
    let (at, fill) = snapshot_of(event).await;
    let schedule = schedule_of(&at);
    let (daemon, partner) = RegtestDaemon::start_peered(
        &shekyl_harness_wallet::HARNESS_SEED,
        Some(schedule),
        Some(super::tip_gate::PeeredFill {
            wallet_daemon: fill(),
            partner: fill(),
        }),
    )
    .await;
    stands_on(&daemon, &at, schedule, event).await;
    (daemon, partner, at)
}

/// Chain L's snapshot at `event`, ready in the cache, and a writer of it
/// into a daemon's store, one for each daemon that starts on it.
async fn snapshot_of(event: &str) -> (Arc<ForgedEvent>, impl Fn() -> ChainStoreFill) {
    let at = Arc::new(forged_snapshot::event(CHAIN_L, event));
    assert_eq!(
        at.fixed_difficulty(),
        Some(1),
        "the harness daemon runs difficulty 1"
    );
    let started = Instant::now();
    let ensured = at.ensure().await;
    eprintln!("{}", ensured.readiness(at.name(), started.elapsed()));
    let cached = ensured.cached().clone();
    let fill_from = Arc::clone(&at);
    let fill = move || -> ChainStoreFill {
        let (from, cached) = (Arc::clone(&fill_from), cached.clone());
        Box::new(move |store| from.open(&cached, store))
    };
    (at, fill)
}

/// Arm the wallet process to the snapshot's schedule and hold `daemon` to
/// the snapshot's tip.
async fn stands_on(
    daemon: &RegtestDaemon,
    at: &ForgedEvent,
    schedule: RegtestSchedule,
    event: &str,
) {
    schedule.arm();
    assert_eq!(
        daemon.height().await,
        at.height().to_raw() + 1,
        "the daemon's tip is the snapshot's, `{event}`"
    );
}

/// SL-D15. A quote reads the wallet process's epoch length. The daemon
/// opens Chain L under the pair from the manifest. Dropping the schedule
/// arguments from WalletServer::spawn_with makes this quote use genesis.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "slow lane: requires SHEKYLD_BIN, SHEKYL_WALLET_RPC_BIN and the fetched Chain L"]
async fn a_wallet_server_quotes_the_chain_l_epoch() {
    use super::wallet_server::WalletServer;
    use serde_json::json;

    let (daemon, at) = start_at("body-fill-market").await;
    let wallets = tempfile::tempdir().expect("wallet directory");
    let logs = tempfile::tempdir().expect("log directory");
    let server = WalletServer::spawn(wallets.path(), &daemon, logs.path(), "schedule");
    drop(server.ok(
        "create_wallet",
        json!({"name": "schedule", "password": "schedule-test"}),
    ));
    super::wallet_server::refresh(&server);
    let quote = server.ok("stake_quote", json!({"shard": [0]}));
    assert_eq!(
        quote["epoch_blocks"].as_u64(),
        Some(at.settlement_epoch_blocks()),
        "the wallet quotes the epoch length of the daemon's Chain L snapshot"
    );
}
