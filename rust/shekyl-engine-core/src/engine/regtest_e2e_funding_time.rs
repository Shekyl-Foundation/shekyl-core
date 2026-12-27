// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The stake engine's longest step, timed on the host that runs this test
//! (`OWNERSHIP_ROUND.md` `OW-R2`; `MARKET_STAKE_ENTRY.md`, "The longest
//! step").
//!
//! One wallet server and its daemon, both the release builds an operator
//! runs. The wallet stakes through the server's contract, and the server's
//! own log says how long the funding took: the proof's build, the two saves
//! that must reach the disk, and the submit. Nothing is timed from here, so
//! the figure is the server's, on the device it ran on.
//!
//! A complete-tree stake owes no shard until one is final, so this walk
//! closes none: the funding is the same step either way, and the chain it
//! needs is the scan's lag and the coinbase maturity, not a shard's fill.
//!
//! A `#[path]` child of the regtest harness. The production debug-macro
//! lint treats a file as test code only when the file itself carries this
//! attribute.
#![cfg(test)]

use serde_json::Value;

use super::wallet_server::{
    amount, create_wallet, fund, open, refresh, tail, wallet_and_daemon, RpcRefusal, WalletServer,
    PASSWORD,
};
use super::*;

/// The walk's wallet, by name.
const WALLET: &str = "funding-time";
/// `STAKE_AMOUNT_CANNOT_BOND` on the wire: the reply's data names what can.
const STAKE_AMOUNT_CANNOT_BOND: i64 = -29546;
/// `WALLET_NOT_SYNCED`, `SPEND_UNAVAILABLE_REBUILDING` and
/// `OUTPUT_NOT_YET_SPENDABLE`: the funding's build asks for blocks.
const FUNDING_NEEDS_BLOCKS: [i64; 3] = [-29110, -29111, -29112];
/// Blocks mined in one round while the stake waits on the chain.
const MINE_BATCH: u64 = 16;
/// Blocks past the scan's lag that the funding may still ask for.
const BLOCK_MARGIN: u64 = 64;
/// How many times the fee may move under the request before the walk gives
/// up: each move costs a round of funding.
const FEE_MOVES: u32 = 8;
/// The pause between two reads of the stake.
const ROUND_PAUSE: Duration = Duration::from_millis(1_500);
/// How long the stake may take to fund once the chain is deep enough.
const FUNDING_BUDGET: Duration = Duration::from_secs(10 * 60);
/// The server's line for the step (`stake_engine/stake_funding.rs` `run_funding`).
const STEP_LINE: &str = "the stake's funding step is done";

/// The blocks the persona scan trails the tip by.
fn scan_lag() -> u64 {
    shekyl_archival_retention::effective_archival_reorg_depth_blocks()
}

/// The one stake in flight, if any.
fn stake_in_flight(server: &WalletServer) -> Option<Value> {
    server.ok("staking_info", json!({}))["in_flight"]
        .as_array()
        .expect("in_flight is a list")
        .iter()
        .find(|entry| entry["kind"] == "stake")
        .cloned()
}

/// The stake request for `amount`, as an operator who has read the
/// foundation posture's terms makes it.
fn request(amount: &str) -> Value {
    json!({
        "amount": amount,
        "password": PASSWORD,
        "posture": "support_complete_tree",
        "acknowledge_non_earning_unbounded": true,
    })
}

/// What a stake needs today, as the entry names it when asked for one
/// atomic unit.
fn required_of(server: &WalletServer) -> u64 {
    match server.call("stake", request("1")) {
        Err(RpcRefusal {
            code: STAKE_AMOUNT_CANNOT_BOND,
            data: Some(data),
            ..
        }) => amount(&data, "required"),
        other => panic!("one atomic unit cannot bond, and the entry says what can: {other:?}"),
    }
}

/// Stake `required` from the open wallet, follow the fee if it moves, wait
/// for the funding, and print and return the server's line for the step.
async fn stake_and_read(
    daemon: &RegtestDaemon,
    server: &WalletServer,
    mut required: u64,
) -> String {
    let mut mined = 0u64;
    let mut fee_moves = 0u32;
    loop {
        match server.call("stake", request(&required.to_string())) {
            Ok(staked) => {
                assert_eq!(staked["state"], "gathering", "{staked}");
                break;
            }
            // The fee moved while the wallet was funded: the entry names the
            // new amount, as it would to an operator, who stakes that.
            Err(RpcRefusal {
                code: STAKE_AMOUNT_CANNOT_BOND,
                data: Some(data),
                ..
            }) => {
                let named = amount(&data, "required");
                assert!(named > required, "a refusal names more: {data}");
                fee_moves += 1;
                assert!(fee_moves <= FEE_MOVES, "the fee moved {fee_moves} times");
                required = named;
                fund(daemon, server, required).await;
            }
            Err(RpcRefusal { code, .. }) if FUNDING_NEEDS_BLOCKS.contains(&code) => {
                assert!(
                    mined < scan_lag() + BLOCK_MARGIN,
                    "the stake still asks for blocks {mined} blocks on"
                );
                daemon.generate_blocks(MINE_BATCH).await;
                refresh(server);
                mined += MINE_BATCH;
            }
            Err(other) => panic!("stake refused: {other:?}\n{}", tail(&server.log_text())),
        }
    }

    // The gather waits for the staking scan to reach the final horizon, a
    // scan lag below the tip, and the stake names that wait as its reason.
    // Blocks are mined only while it names one: once it does not, the
    // funding may be under way, and a chain that moves under its proof would
    // be timed with it.
    let mut deadline = None;
    loop {
        let entry = stake_in_flight(server).unwrap_or_else(|| {
            panic!(
                "the stake ended before it was funded: {}\n{}",
                server.ok("staking_info", json!({}))["outcomes"],
                tail(&server.log_text())
            )
        });
        match entry["state"].as_str() {
            Some("pending") => break,
            Some("gathering") => {}
            _ => panic!("the stake is neither gathering nor funded: {entry}"),
        }
        if !entry["reason"].is_null() && mined < scan_lag() + BLOCK_MARGIN {
            daemon.generate_blocks(MINE_BATCH).await;
            mined += MINE_BATCH;
            deadline = None;
        } else {
            let deadline = *deadline.get_or_insert_with(|| Instant::now() + FUNDING_BUDGET);
            assert!(
                Instant::now() < deadline,
                "the stake did not fund {mined} blocks on: {entry}\n{}",
                tail(&server.log_text())
            );
        }
        refresh(server);
        tokio::time::sleep(ROUND_PAUSE).await;
    }

    // The plan is saved before the submit, and the line is written once the
    // submit returns: a stake can show `pending` before its line is there.
    let deadline = Instant::now() + FUNDING_BUDGET;
    let line = loop {
        let log = server.log_text();
        if let Some(line) = log.lines().find(|line| line.contains(STEP_LINE)) {
            break line.to_owned();
        }
        assert!(
            Instant::now() < deadline,
            "the server logs its funding step:\n{}",
            tail(&log)
        );
        tokio::time::sleep(ROUND_PAUSE).await;
    };
    eprintln!("funding step, {mined} blocks mined after the stake's first ask: {line}");
    line
}

/// A complete-tree stake through the server, funded from the wallet's own
/// coinbases: one input.
///
/// Run on the device being measured, with `SHEKYLD_BIN` and
/// `SHEKYL_WALLET_RPC_BIN` naming release builds. The line is printed; no
/// figure is asserted, because the figure is what the run is for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement, run by hand on the device being measured: needs SHEKYLD_BIN and \
            SHEKYL_WALLET_RPC_BIN (release builds); about the scan's lag in blocks"]
async fn the_funding_step_on_this_host() {
    let (daemon, wallets, logs) = wallet_and_daemon(WALLET, 0x5f).await;
    let server = WalletServer::spawn(wallets.path(), &daemon, logs.path(), "funding-time");
    open(&server, WALLET);
    let required = required_of(&server);
    fund(&daemon, &server, required).await;
    stake_and_read(&daemon, &server, required).await;
}

/// The same stake, from a wallet that holds the money in
/// [`MAX_INPUTS`](crate::MAX_INPUTS) equal outputs, each too small for one
/// fewer to cover it: the funding spends the most inputs a transaction can
/// carry, and its proof is the longest a funding can have.
///
/// A second wallet, the one the daemon mines to, pays them, in sends of
/// fewer than the output cap so each has room for its change.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement, run by hand on the device being measured: needs SHEKYLD_BIN and \
            SHEKYL_WALLET_RPC_BIN (release builds); about the scan's lag in blocks"]
async fn the_funding_step_at_the_most_inputs_on_this_host() {
    const MINER: &str = "funding-time-miner";
    let (daemon, wallets, logs) = wallet_and_daemon(MINER, 0x60).await;
    create_wallet(
        &daemon,
        wallets.path(),
        WALLET,
        &[0x61; shekyl_crypto_pq::account::SEED_BYTES],
    )
    .await;
    let server = WalletServer::spawn(wallets.path(), &daemon, logs.path(), "funding-most");
    open(&server, WALLET);
    let staker = server.ok("get_primary_address", json!({}))["address"]
        .as_str()
        .expect("the staker's address")
        .to_owned();
    let required = required_of(&server);

    // The funding sends the amount, a padding below the bond floor, and its
    // fee, which grows with its inputs. Each share is half the stake's whole
    // requirement, and the stake approves one unit more than one share fewer
    // than the cap holds: one fewer share does not cover the amount, and all
    // of them leave a whole share less one unit for the padding and the fee.
    // That is several times every fee the requirement carries; a shortfall
    // ends the stake `balance-short`, and the walk says so.
    let fewer = u64::try_from(crate::MAX_INPUTS - 1).expect("a small cap");
    let each = required / 2;
    let stake_amount = each * fewer + 1;
    let total = each * (fewer + 1);
    let padding_bound = shekyl_archival_retention::archival_params().bond_floor_atomic;
    assert!(
        stake_amount >= required && each > padding_bound,
        "{each} × {}: amount {stake_amount}, requirement {required}",
        fewer + 1
    );
    eprintln!(
        "most inputs: stake {stake_amount} (needs {required}), {} shares of {each}",
        fewer + 1
    );

    server.ok("close_wallet", json!({}));

    open(&server, MINER);
    fund(&daemon, &server, total + required / 10).await;
    let per_send = crate::MAX_OUTPUTS - 1;
    let shares = [each; crate::MAX_INPUTS];
    for batch in shares.chunks(per_send) {
        let recipients: Vec<Value> = batch
            .iter()
            .map(|amount| json!({"address": staker, "amount": amount.to_string()}))
            .collect();
        send_to(&daemon, &server, &recipients).await;
        mine_until_pool_drains(&daemon, "a share of the staker's outputs", 1).await;
        refresh(&server);
    }
    server.ok("close_wallet", json!({}));

    open(&server, WALLET);
    refresh(&server);
    let balance = amount(&server.ok("get_balance", json!({})), "balance");
    assert_eq!(
        balance, total,
        "the staker holds the shares and nothing else"
    );
    let line = stake_and_read(&daemon, &server, stake_amount).await;
    // The run's subject: a funding at the cap, not one that found fewer.
    let spent = format!("inputs={} ", crate::MAX_INPUTS);
    assert!(line.contains(&spent), "the funding spends the cap: {line}");
}

/// Build and submit one send to `recipients` from the open wallet, mining
/// when the build asks for blocks.
async fn send_to(daemon: &RegtestDaemon, server: &WalletServer, recipients: &[Value]) {
    for _ in 0..20 {
        match server.call(
            "build_pending_tx",
            json!({"recipients": recipients, "priority": "standard"}),
        ) {
            Ok(built) => {
                let submitted = server.ok(
                    "submit_pending_tx",
                    json!({
                        "pending_tx_id": built["pending_tx_id"],
                        "seen_gen": built["content_gen"],
                    }),
                );
                assert_eq!(submitted["verdict"], "accepted", "{submitted}");
                return;
            }
            Err(RpcRefusal { code, .. }) if FUNDING_NEEDS_BLOCKS.contains(&code) => {
                daemon.generate_blocks(2).await;
                refresh(server);
            }
            Err(other) => panic!(
                "build_pending_tx refused: {other:?}\n{}",
                tail(&server.log_text())
            ),
        }
    }
    panic!("the send to the staker was never built");
}
