// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What a sync chunk costs, by stage, on a real daemon and a real wallet
//! service: the measurement the chunk size is set from
//! (`ENGINE_CADENCE_DRIVER.md` §3 leg 7, Rick 2026-12-16). Run on the floor
//! device (rule 176) in a release build; elsewhere it gives a comparison.
//!
//! The daemon mines [`MINED`] blocks to the large wallet, so that wallet
//! owns an output in every block, the shape of a miner's or a staker's
//! wallet over a long chain. The small wallet owns none of them. Each
//! catches up from nothing on its own service, alone on the device, and
//! the service's per-chunk line gives the scan, curve-tree ingest, merge
//! and save times. A save rewrites the whole state file, so the bytes one
//! writes are that file's size, sampled through the catch-up.
//!
//! Prints one `SYNC-FLOOR` line per chunk and one `SYNC-FLOOR-SUMMARY`
//! per wallet. Requires `SHEKYLD_BIN` and `SHEKYL_WALLET_RPC_BIN`.

#![cfg(test)]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::json;

use super::wallet_server::{create_wallet, open, tail, wallet_and_daemon, WalletServer};
use super::RegtestDaemon;

const LARGE: &str = "floor-large";
const LARGE_SEED: u8 = 0x75;
const SMALL: &str = "floor-small";
const SMALL_SEED: u8 = 0x76;

/// Blocks mined to the large wallet: thirty chunks, each block paying it.
const MINED: u64 = 30 * crate::engine::sync::SCAN_CHUNK_BLOCKS.to_raw();

/// How long one wallet's catch-up may take on the floor device.
const CATCH_UP_WITHIN: Duration = Duration::from_secs(4 * 60 * 60);

/// How often the catch-up is read: the wallet's height, and the state
/// file's size.
const SAMPLE_EVERY: Duration = Duration::from_secs(1);

/// The service's line for a saved chunk (`cadence/sync.rs`).
const CHUNK_LINE: &str = "a scanned chunk is saved";

/// One chunk's stage times, in milliseconds, from the service's line.
struct Chunk {
    blocks: u64,
    transfers: u64,
    scan: u64,
    ingest: u64,
    merge: u64,
    save: u64,
}

/// The value of `key=` in `line`.
fn field(line: &str, key: &str) -> Option<u64> {
    let at = line.find(&format!("{key}="))? + key.len() + 1;
    let digits: String = line[at..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

fn chunks(log: &str) -> Vec<Chunk> {
    log.lines()
        .filter(|line| line.contains(CHUNK_LINE))
        .map(|line| {
            let get = |key| {
                field(line, key).unwrap_or_else(|| panic!("the chunk line names {key}: {line}"))
            };
            Chunk {
                blocks: get("blocks"),
                transfers: get("transfers"),
                scan: get("scan_ms"),
                ingest: get("ingest_ms"),
                merge: get("merge_ms"),
                save: get("save_ms"),
            }
        })
        .collect()
}

fn median(mut values: Vec<u64>) -> u64 {
    values.sort_unstable();
    values.get(values.len() / 2).copied().unwrap_or(0)
}

/// The state file a save rewrites: the wallet's own file, beside its keys
/// file.
fn state_file(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}.wallet"))
}

fn size(path: &Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

/// Catch `name` up from nothing to the daemon's `count` on its own service,
/// and print what each chunk cost.
async fn measure(daemon: &RegtestDaemon, dir: &Path, logs: &Path, name: &str, count: u64) {
    let server = WalletServer::spawn(dir, daemon, logs, name);
    let state = state_file(dir, name);
    let started = Instant::now();
    open(&server, name);
    let mut sizes = Vec::new();
    loop {
        sizes.push(size(&state));
        let reply = server.ok("get_height", json!({}));
        let wallet = reply["wallet_height"].as_u64().unwrap_or(0);
        if wallet >= count {
            break;
        }
        assert!(
            started.elapsed() < CATCH_UP_WITHIN,
            "{name} did not catch up to {count} within {CATCH_UP_WITHIN:?} (at {wallet}); \
             log tail:\n{}",
            tail(&server.log_text())
        );
        tokio::time::sleep(SAMPLE_EVERY).await;
    }
    let caught_up_in = started.elapsed();
    let final_size = size(&state);
    let tree_size = size(&dir.join(format!("{name}.wallet.curvetree")));
    let seen = chunks(&server.log_text());
    server.ok("close_wallet", json!({}));

    // Rule 47: the subject is there. A catch-up of `count` blocks saves at
    // least `count / chunk` chunks; none read means the line or its fields
    // moved, not a free save.
    let chunk = crate::engine::sync::SCAN_CHUNK_BLOCKS.to_raw();
    assert!(
        seen.len() as u64 >= count / chunk,
        "{name}: {} chunk lines for a catch-up of {count} blocks",
        seen.len()
    );
    for (i, c) in seen.iter().enumerate() {
        eprintln!(
            "SYNC-FLOOR wallet={name} chunk={i} blocks={} transfers={} scan_ms={} \
             ingest_ms={} merge_ms={} save_ms={}",
            c.blocks, c.transfers, c.scan, c.ingest, c.merge, c.save
        );
    }
    let total = |f: fn(&Chunk) -> u64| seen.iter().map(f).sum::<u64>();
    let med = |f: fn(&Chunk) -> u64| median(seen.iter().map(f).collect());
    let max = |f: fn(&Chunk) -> u64| seen.iter().map(f).max().unwrap_or(0);
    let sampled_max = sizes.iter().copied().max().unwrap_or(0).max(final_size);
    eprintln!(
        "SYNC-FLOOR-SUMMARY wallet={name} blocks={count} chunks={} caught_up_s={:.1} \
         transfers={} scan_ms_total={} ingest_ms_total={} merge_ms_total={} \
         save_ms_total={} scan_ms_median={} ingest_ms_median={} merge_ms_median={} \
         save_ms_median={} save_ms_max={} state_bytes_final={final_size} \
         state_bytes_max_sampled={sampled_max} curvetree_bytes_final={tree_size}",
        seen.len(),
        caught_up_in.as_secs_f64(),
        total(|c| c.transfers),
        total(|c| c.scan),
        total(|c| c.ingest),
        total(|c| c.merge),
        total(|c| c.save),
        med(|c| c.scan),
        med(|c| c.ingest),
        med(|c| c.merge),
        med(|c| c.save),
        max(|c| c.save),
    );
}

/// The chunk costs for a small and a large wallet, each catching up from
/// nothing over the same chain.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a floor measurement; requires SHEKYLD_BIN and SHEKYL_WALLET_RPC_BIN"]
async fn sync_floor_chunk_costs() {
    let (daemon, dir, logs) = wallet_and_daemon(LARGE, LARGE_SEED).await;
    create_wallet(
        &daemon,
        dir.path(),
        SMALL,
        &[SMALL_SEED; shekyl_crypto_pq::account::SEED_BYTES],
    )
    .await;
    let mining = Instant::now();
    daemon.generate_blocks(MINED).await;
    let count = daemon.height().await;
    eprintln!(
        "SYNC-FLOOR-CHAIN blocks={count} mined_in_s={:.1}",
        mining.elapsed().as_secs_f64()
    );
    for name in [SMALL, LARGE] {
        measure(&daemon, dir.path(), logs.path(), name, count).await;
    }
}
