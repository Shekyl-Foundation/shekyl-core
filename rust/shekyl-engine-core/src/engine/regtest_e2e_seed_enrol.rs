// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A Foundation seed's enrolment, end to end, through `shekyl-wallet-rpc`
//! (alpha.13; the release board's seed row, Rick 2026-12-09 and
//! 2026-12-13).
//!
//! A seed node enrols in CompleteTree at its genesis funds' unlock, long
//! before any shard closes, so its bond holds no shard when it is posted.
//! It runs unattended: its wallet server is a user unit that opens the
//! wallet at start (SWR-Q1, #1830) and is restarted by the machine, not by
//! an operator. The walk is that life on the production schedule, which
//! the wallet server never leaves:
//!
//! 1. one `stake` call, posture `support_complete_tree`, at the height its
//!    genesis funds unlock (the mined-money window), while no shard is
//!    final;
//! 2. the server restarted between the funding and the due, opening the
//!    wallet at start, and the stake still in flight;
//! 3. the post, matched, with still no shard final;
//! 4. the server restarted again, the bond still confirmed;
//! 5. shard 0 closed with ordinary sends, and fetched from the persona's
//!    onion by a requester outside;
//! 6. the chain mined past shard 0's discard boundary, two epochs after
//!    its close epoch, where both daemons answer its bodies as archived;
//! 7. the seed still serves shard 0 to a requester outside.
//!
//! Whatever can fail early comes before the tail: the tail is most of the
//! run (about two seconds a block on a build VM, so hours to the boundary).
//!
//! The rig is the single-stake walk's ([`super::sv_walk::Rig`]): the real
//! wallet server on the pinned Tor, its daemon with one peer, and a second
//! Tor the wallet does not own. A wallet server that starts before its
//! daemon's service record is not walked here: the record's place is the
//! machine's (`/run/shekyl`), which a test process neither owns nor names.
//!
//! A `#[path]` child of the regtest harness. The production debug-macro
//! lint treats a file as test code only when the file itself carries this
//! attribute.
#![cfg(test)]

use serde_json::Value;

use super::body_fill::expected_shard_from;
use super::sv_walk::{
    close_shard_over_rpc, from_funding_to_bond, posted_at_due_budget, scan_lag, stake, Rig, WALLET,
};
use super::wallet_server::{send, WalletServer};
use super::*;

/// The seed byte of the walk's wallet: its own, so its personas are not
/// the single-stake walk's.
const SEED_BYTE: u8 = 0x5e;
/// How long a requested stop of the wallet server may take: the wallet's
/// close and its persona host's.
const STOP_BUDGET: Duration = Duration::from_secs(120);
/// Blocks mined in one round of the tail, and how often the tail says how
/// far it is.
const TAIL_BATCH: u64 = 200;
const TAIL_REPORT: u64 = 1_000;
/// How long the partner may take to reach the wallet daemon's tip.
const PARTNER_CATCH_UP: Duration = Duration::from_secs(10 * 60);

/// Blocks mined in one round while the seed's body store catches up with
/// what its bond owes.
const PULL_BATCH: u64 = 4;
/// Blocks allowed beyond a wait's own count before it is a failure.
const BLOCK_MARGIN: u64 = 64;

/// The walk's log directory: the restarted servers' logs. Kept when the
/// walk fails, as the daemons' data directories are, so a red run is read
/// from what it wrote.
struct Logs(Option<tempfile::TempDir>);

impl Logs {
    fn new() -> Self {
        Self(Some(tempfile::tempdir().expect("log dir")))
    }

    fn path(&self) -> &Path {
        self.0.as_ref().expect("the log dir").path()
    }
}

impl Drop for Logs {
    fn drop(&mut self) {
        if std::thread::panicking() {
            if let Some(dir) = self.0.take() {
                eprintln!("keeping the walk's logs {}", dir.keep().display());
            }
        }
    }
}

/// The seed's own report that its body store holds the `owed` shards its
/// bond owes and verifies each (`shard_alarm`, `WSS-Q17`): the last check
/// read that many, and none raised an alarm. A `CompleteTree` bond's newly
/// final shard is pulled on the chain advance after its persona scan sees
/// it final, so blocks are mined until the check says so.
async fn holds_what_it_owes(rig: &Rig, owed: u64, when: &str) -> Value {
    let mut mined = 0u64;
    loop {
        let report = rig.server.ok("shard_alarm", json!({}));
        let alarms = report["alarms"].as_array().expect("alarms is a list");
        if alarms.is_empty() && report["last_check"]["shards"].as_u64() == Some(owed) {
            eprintln!("the seed holds the {owed} shard(s) its bond owes {when}: {report}");
            return report;
        }
        if mined >= scan_lag() + BLOCK_MARGIN {
            rig.fail(&format!(
                "the seed's body store does not hold the {owed} shard(s) its bond owes {when}, \
                 {mined} blocks on: {report}"
            ));
        }
        rig.round(PULL_BATCH).await;
        mined += PULL_BATCH;
    }
}

/// Stop the wallet server as the machine does (a restart, a reboot) and
/// start it again as the seed's unit does: the wallet opened at start,
/// nothing asked of anyone. The reopened server answers for the same
/// wallet.
fn restart(rig: &mut Rig, logs: &Path, tag: &str) {
    rig.server.signal("TERM");
    let status = rig.server.wait_exit(STOP_BUDGET);
    assert!(status.success(), "a requested stop exits 0: {status}");
    rig.server = WalletServer::spawn_serving_opening(
        rig.wallets.path(),
        &rig.daemon,
        &RegtestDaemon::live_tor_binary(),
        logs,
        tag,
        WALLET,
    );
    let address = rig.server.ok("get_primary_address", json!({}))["address"]
        .as_str()
        .expect("the primary address")
        .to_owned();
    assert_eq!(
        address, rig.address,
        "the server opened the seed's wallet at start"
    );
    eprintln!("the wallet server restarted ({tag}) and opened the wallet at start");
}

/// No shard is final on the wallet's daemon: a bond posted now holds none.
async fn no_shard_final(rig: &Rig, when: &str) {
    let coverage = rig.daemon.shard_coverage().await;
    assert!(
        coverage.shard.is_empty(),
        "no shard is final {when}: {:?}",
        coverage.shard
    );
}

/// The stake the walk follows is still in flight.
fn stake_in_flight(rig: &Rig) -> Value {
    let info = rig.staking_info();
    info["in_flight"]
        .as_array()
        .expect("in_flight is a list")
        .iter()
        .find(|entry| entry["kind"] == "stake")
        .cloned()
        .unwrap_or_else(|| rig.fail("the stake is in flight across the restart"))
}

/// `daemon`'s answer for the body of `tx`: `None` while it holds the
/// body, the shard it names once it discarded it.
async fn archived_shard(daemon: &RegtestDaemon, tx: &str) -> Option<u64> {
    let shown = daemon
        .rpc
        .call::<wire::TxShow>(wire::tx::TxQuery {
            id: HashHex::from_hex(tx).expect("a transaction id"),
            prune: false,
        })
        .await
        .expect("tx_show");
    match shown {
        wire::shared::OrArchived::Item(_) => None,
        wire::shared::OrArchived::Archived(wire::shared::ArchivedState::Archived(archived)) => {
            Some(archived.shard.0)
        }
    }
}

/// The partner has the wallet daemon's chain to at least `count` blocks.
async fn partner_reaches(rig: &Rig, count: u64) {
    let deadline = Instant::now() + PARTNER_CATCH_UP;
    while rig.partner.daemon().height().await < count {
        assert!(
            Instant::now() < deadline,
            "the partner did not reach {count} blocks within {PARTNER_CATCH_UP:?}"
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// **A seed enrols with no shard, runs unattended through two restarts,
/// and still serves shard 0 after every daemon has discarded it.**
#[tokio::test(flavor = "multi_thread")]
#[ignore = "acceptance lane (run_live_daemon_gates.sh GATE_LANE=acceptance): requires SHEKYLD_BIN, SHEKYL_WALLET_RPC_BIN and SHEKYL_TEST_TOR_BINARY; past shard 0's discard on the production schedule, many hours"]
async fn a_seed_enrols_unattended_and_serves_past_the_discard() {
    let mut rig = Rig::start(SEED_BYTE).await;
    let logs = Logs::new();

    // (1) One call, at the height a seed enrols: its genesis funds unlock
    // after the mined-money window, and no shard is final yet.
    let unlock = shekyl_chain_rules::RuleSet::GENESIS
        .mined_money_unlock_window()
        .to_raw();
    rig.round(unlock).await;
    no_shard_final(&rig, "when the seed stakes").await;
    let slot = stake(&rig).await;

    // (2) The funding mined, the server restarted before the due: the
    // stake is the reopened wallet's to carry on.
    mine_until_pool_drains(&rig.daemon, "the stake's funding", 1).await;
    restart(&mut rig, logs.path(), "before-due");
    let entry = stake_in_flight(&rig);
    // `staking_info`'s word for a stake planned and not yet sent
    // (`staking.rs`, `InFlightState::Planned`).
    assert_eq!(
        entry["state"], "pending",
        "the reopened wallet carries the stake to its due: {entry}"
    );

    // (3) To the matched bond, still with no shard final.
    let persona = from_funding_to_bond(&rig, slot, None).await;
    no_shard_final(&rig, "when the seed's bond is matched").await;
    assert_eq!(rig.bonds_confirmed(), 1, "{}", rig.staking_info());

    // (4) Restarted again: the bond is the reopened wallet's.
    restart(&mut rig, logs.path(), "after-post");
    assert_eq!(
        rig.bonds_confirmed(),
        1,
        "the bond is confirmed after the restart: {}",
        rig.staking_info()
    );

    // (5) Shard 0, closed by ordinary use; a body of its own to ask the
    // daemons about later. The seed pulls it, says so, and serves it.
    let in_shard_0 = send(&rig.daemon, &rig.server, &rig.address, 1_000_000).await;
    let close = close_shard_over_rpc(&rig).await;
    let expected = expected_shard_from(&rig.chain, ShardId::from_raw(0), close).await;
    holds_what_it_owes(&rig, 1, "once shard 0 is final").await;
    rig.serves_within(
        "the seed",
        &persona.target,
        &expected,
        posted_at_due_budget(),
    )
    .await;
    let tip = rig.daemon.height().await;
    partner_reaches(&rig, tip).await;
    assert_eq!(archived_shard(&rig.daemon, &in_shard_0).await, None);
    assert_eq!(
        archived_shard(rig.partner.daemon(), &in_shard_0).await,
        None
    );

    // (6) Past the boundary: two epochs after the close epoch.
    let epoch = shekyl_archival_retention::effective_settlement_epoch_blocks();
    let boundary = (close / epoch + 2) * epoch;
    eprintln!("shard 0 closed at {close}; its discard boundary is {boundary}");
    let started = Instant::now();
    let mut reported = rig.daemon.height().await;
    while rig.daemon.height().await <= boundary {
        let left = boundary + 1 - rig.daemon.height().await;
        rig.round(left.min(TAIL_BATCH)).await;
        let count = rig.daemon.height().await;
        if count >= reported + TAIL_REPORT {
            eprintln!(
                "tail: {count} blocks of {}, {:?} elapsed",
                boundary + 1,
                started.elapsed()
            );
            reported = count;
        }
    }
    let count = rig.daemon.height().await;
    partner_reaches(&rig, count).await;
    assert_eq!(
        archived_shard(&rig.daemon, &in_shard_0).await,
        Some(0),
        "the wallet's daemon discarded shard 0's bodies at its boundary"
    );
    assert_eq!(
        archived_shard(rig.partner.daemon(), &in_shard_0).await,
        Some(0),
        "the partner discarded shard 0's bodies at its boundary"
    );

    // (7) The seed still holds and serves it, past every daemon's discard,
    // and its bond still stands.
    assert_eq!(rig.bonds_confirmed(), 1, "{}", rig.staking_info());
    holds_what_it_owes(&rig, 1, "past the discard").await;
    rig.serves("the seed, past the discard", &persona.target, &expected)
        .await;
}
