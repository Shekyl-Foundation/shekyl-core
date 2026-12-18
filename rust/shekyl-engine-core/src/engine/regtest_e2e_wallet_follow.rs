// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The sync leg on the real pathway (`ENGINE_CADENCE_DRIVER.md` §3 leg 7,
//! §7): a real `shekyld` on regtest, a real `shekyl-wallet-rpc` service and
//! a real `shekyl-cli` one-shot.
//!
//! A wallet that has not staked follows the chain with no client call, and
//! a one-shot `send` on a wallet left many blocks behind catches up before
//! it builds, then sends. Requires `SHEKYLD_BIN`, `SHEKYL_WALLET_RPC_BIN` and
//! `SHEKYL_CLI_BIN`.

#![cfg(test)]

use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::wallet_server::{fund, open, tail, wallet_and_daemon, WalletServer, PASSWORD};
use super::RegtestDaemon;

const FOLLOWER: &str = "follower";
const FOLLOWER_SEED: u8 = 0x73;
const STALE: &str = "stale";
const STALE_SEED: u8 = 0x74;

/// What the stale wallet sends, atomic units.
const SENT: u64 = 1_000_000_000;

/// How long the service may take to follow a new tip with no client call:
/// the cadence's poll period, then a pass, with margin.
const FOLLOW_WITHIN: Duration = Duration::from_secs(300);

/// How far behind the stale wallet is left: past two scan chunks, so the
/// leg (which starts its first pass when the wallet opens) has merged no
/// more than one chunk when `send` asks to build. The gate then sees a gap
/// far wider than its wait bound, refuses with `-29228`, and the one-shot
/// must catch up and ask again; without that retry the send fails.
const LEFT_BEHIND: u64 = 2 * crate::engine::sync::SCAN_CHUNK_BLOCKS.to_raw() + 50;

/// How many blocks each advance of the follower's chain mines.
const ADVANCE: u64 = 12;

/// The wallet's and the daemon's counts, as `get_height` reports them.
fn heights(server: &WalletServer) -> (u64, Option<u64>) {
    let reply = server.ok("get_height", json!({}));
    let wallet = reply["wallet_height"]
        .as_u64()
        .unwrap_or_else(|| panic!("wallet_height is a count: {reply}"));
    (wallet, reply["daemon_height"].as_u64())
}

/// Wait until the service's wallet has scanned to the daemon's chain
/// count `count`, with no client call but the progress read.
async fn follows_to(server: &WalletServer, count: u64) {
    let deadline = Instant::now() + FOLLOW_WITHIN;
    loop {
        let (wallet, _) = heights(server);
        if wallet >= count {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the service did not follow the daemon to {count} within \
             {FOLLOW_WITHIN:?} (wallet at {wallet}); log tail:\n{}",
            tail(&server.log_text())
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// A wallet that has not staked, open on a service, follows new tips with
/// no client call: the service's sync leg scans each new tip on its own,
/// and the progress read shows the wallet reach the daemon. The chain
/// advances twice after the wallet first reaches the tip, so a leg that
/// scanned only when the wallet opened cannot pass; the target is the
/// daemon's own count, never the wallet's report of it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SHEKYLD_BIN and SHEKYL_WALLET_RPC_BIN; spawns a live daemon"]
async fn a_non_staker_service_follows_new_tips_with_no_client_call() {
    let (daemon, dir, logs) = wallet_and_daemon(FOLLOWER, FOLLOWER_SEED).await;
    let server = WalletServer::spawn(dir.path(), &daemon, logs.path(), FOLLOWER);
    open(&server, FOLLOWER);
    follows_to(&server, daemon.height().await).await;

    for _ in 0..2 {
        daemon.generate_blocks(ADVANCE).await;
        follows_to(&server, daemon.height().await).await;
    }
}

/// Run a `shekyl-cli` one-shot on `wallet` in `dir` against `daemon`.
fn one_shot(daemon: &RegtestDaemon, dir: &Path, wallet: &str, words: &[&str]) -> (bool, String) {
    let bin = std::env::var_os("SHEKYL_CLI_BIN").unwrap_or_else(|| {
        panic!("SHEKYL_CLI_BIN not set. Build shekyl-cli and pass the binary, beside SHEKYLD_BIN")
    });
    let config_dir = shekyl_os_account::test_fixture::tempdir().expect("a fixture directory");
    let config = config_dir.path().join("cli.toml");
    shekyl_os_account::private_file::write_private(&config, b"").expect("the config file");
    let password = config_dir.path().join("password");
    shekyl_os_account::private_file::write_private(&password, PASSWORD.as_bytes())
        .expect("the password file");
    let mut cmd = std::process::Command::new(bin);
    daemon.configure_channel(
        &mut cmd,
        config_dir.path(),
        shekyl_rpc_types::wire::rpc::CeilingWord::Wallet,
    );
    cmd.arg("--config-file")
        .arg(&config)
        .args(["--network", "regtest"])
        .arg("--wallet-file")
        .arg(dir.join(format!("{wallet}.wallet")))
        .arg("--wallet-password-file")
        .arg(&password)
        .args(words)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let child = shekyl_spawn::spawn_lock::spawn(&mut cmd).expect("spawn shekyl-cli");
    let output = child.wait_with_output().expect("wait for shekyl-cli");
    let text = format!(
        "status {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), text)
}

/// A one-shot `send` on a wallet left far behind the chain catches up and
/// succeeds: the build meets `-29228`, the CLI catches up through the sync
/// leg, asks again at the tip, and the send goes out. The verdict is the
/// exit status; the progress lines on standard error are not, since they
/// appear only once a catch-up outlasts the CLI's progress period.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SHEKYLD_BIN, SHEKYL_WALLET_RPC_BIN and SHEKYL_CLI_BIN; spawns a live daemon"]
async fn a_one_shot_send_on_a_stale_wallet_catches_up_and_succeeds() {
    let (daemon, dir, logs) = wallet_and_daemon(STALE, STALE_SEED).await;
    let address = {
        let server = WalletServer::spawn(dir.path(), &daemon, logs.path(), STALE);
        open(&server, STALE);
        fund(&daemon, &server, SENT * 2).await;
        let address: Value = server.ok("get_primary_address", json!({}));
        server.ok("close_wallet", json!({}));
        address["address"]
            .as_str()
            .unwrap_or_else(|| panic!("an address: {address}"))
            .to_owned()
    };

    daemon.generate_blocks(LEFT_BEHIND).await;

    // The CLI reads a send's amount in SKL, so the atomic count goes in as
    // SKL text; the raw count would ask for a billion times as much.
    let amount = shekyl_units::AtomicUnits::from_raw(SENT).to_skl_string();
    let (sent, text) = one_shot(
        &daemon,
        dir.path(),
        STALE,
        &["send", &amount, &address, "--yes"],
    );
    assert!(sent, "the one-shot send failed:\n{text}");
}
