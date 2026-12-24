// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The remedy `-29016` names, walked through the wallet server: a wallet
//! whose `.curvetree` file is not a store is refused with the cause
//! `not_a_store`, and once the file is deleted the wallet opens, rebuilds
//! the store from the chain and spends an output it received before the
//! deletion (shekyl-dev #59).
//!
//! On the way, with the same daemon and server, the owner-only rule for a
//! wallet's files (decision log, 2026-12-23): a store and a wallet file
//! other accounts can read are mode `0600` after an open, and a link at
//! the store's name refuses the open with `-29023` and `data.file`.
//!
//! The payee is a second wallet, funded once by the payer: the daemon mines
//! to the payer, so a spend by the payer could pass on a coinbase the
//! rebuilt store took in after the deletion. The payee has no other coin.
//!
//! A `#[path]` child of the regtest harness. The production debug-macro
//! lint treats a file as test code only when the file itself carries this
//! attribute.
#![cfg(test)]

use serde_json::json;

use super::mine_address_from_seed;
use super::wallet_server::{
    amount, create_wallet, fund, open, refresh, send, wallet_and_daemon, RpcRefusal, WalletServer,
    PASSWORD,
};
use super::*;

const PAYER: &str = "payer";
const PAYEE: &str = "payee";
const PAYER_SEED: u8 = 0x64;
const PAYEE_SEED: u8 = 0x65;
/// What the payer sends the payee, in atomic units.
const PAID: u64 = 4_000_000_000;
/// `CURVE_TREE_STORE_UNUSABLE` on the wire.
const CURVE_TREE_STORE_UNUSABLE: i64 = -29016;
/// `WALLET_FILE_UNUSABLE` on the wire.
#[cfg(unix)]
const WALLET_FILE_UNUSABLE: i64 = -29023;

/// The owner-only rule through the server: the closed payee's store and
/// wallet file are made readable by everyone, and an open leaves both mode
/// `0600`; then the store is put elsewhere and linked back, and the open is
/// refused by the file's kind with the linked file's mode unchanged. The wallet is
/// left closed with its store back in place.
#[cfg(unix)]
fn the_payees_files_are_its_accounts_alone(server: &WalletServer, wallet_dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mode = |path: &Path| {
        std::fs::symlink_metadata(path)
            .expect("the file")
            .permissions()
            .mode()
            & 0o7777
    };
    let loosen = |path: &Path| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o664)).expect("chmod");
    };
    let wallet = wallet_dir.join(format!("{PAYEE}.wallet"));
    let tree = wallet_dir.join(format!("{PAYEE}.wallet.curvetree"));

    loosen(&wallet);
    loosen(&tree);
    open(server, PAYEE);
    assert_eq!(mode(&wallet), 0o600, "the wallet file after an open");
    assert_eq!(mode(&tree), 0o600, "the curve-tree store after an open");
    server.ok("close_wallet", json!({}));

    let moved = wallet_dir.join("moved-elsewhere");
    std::fs::copy(&tree, &moved).expect("copy the store");
    std::fs::remove_file(&tree).expect("remove the store");
    loosen(&moved);
    std::os::unix::fs::symlink(&moved, &tree).expect("link it back");
    match server.call("open_wallet", json!({"name": PAYEE, "password": PASSWORD})) {
        Err(RpcRefusal {
            code: WALLET_FILE_UNUSABLE,
            message,
            data,
        }) => {
            assert_eq!(data, Some(json!({"file": "curvetree"})), "{message}");
            let folder = wallet_dir.to_string_lossy();
            assert!(!message.contains(folder.as_ref()), "{message}");
        }
        other => panic!("a link at the store's name is refused: {other:?}"),
    }
    assert_eq!(mode(&moved), 0o664, "the linked file was changed");
    std::fs::remove_file(&tree).expect("remove the link");
    std::fs::copy(&moved, &tree).expect("put the store back");
    std::fs::remove_file(&moved).expect("remove the copy");
}

/// The state of `txid`'s outgoing row, if the wallet lists one.
fn outgoing_state(server: &WalletServer, txid: &str) -> Option<String> {
    server.ok("get_transfers", json!({}))["transfers"]
        .as_array()
        .expect("get_transfers lists rows")
        .iter()
        .find(|row| row["tx_hash"] == txid && row["direction"] == "OUTGOING")
        .map(|row| row["state"].as_str().expect("state").to_owned())
}

/// Mine and refresh until the open wallet can spend `need`.
async fn spendable(daemon: &RegtestDaemon, server: &WalletServer, need: u64) {
    for _ in 0..40 {
        refresh(server);
        if amount(&server.ok("get_balance", json!({})), "spendable") >= need {
            return;
        }
        daemon.generate_blocks(4).await;
    }
    panic!("the payee never had {need} to spend");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SHEKYLD_BIN and SHEKYL_WALLET_RPC_BIN; spawns a live daemon"]
async fn a_curve_tree_file_that_is_not_a_store_is_refused_and_rebuilt_once_deleted() {
    let (daemon, wallet_dir, logs) = wallet_and_daemon(PAYER, PAYER_SEED).await;
    let payer_address = mine_address_from_seed(
        &[PAYER_SEED; shekyl_crypto_pq::account::SEED_BYTES],
        shekyl_address::Network::Regtest,
    );
    let payee_seed = [PAYEE_SEED; shekyl_crypto_pq::account::SEED_BYTES];
    create_wallet(&daemon, wallet_dir.path(), PAYEE, &payee_seed).await;
    let payee_address = mine_address_from_seed(&payee_seed, shekyl_address::Network::Regtest);
    let server = WalletServer::spawn(wallet_dir.path(), &daemon, logs.path(), "rebuild");

    open(&server, PAYER);
    fund(&daemon, &server, 2 * PAID).await;
    let paid = send(&daemon, &server, &payee_address, PAID).await;
    daemon.generate_blocks(1).await;
    refresh(&server);
    assert_eq!(outgoing_state(&server, &paid).as_deref(), Some("CONFIRMED"));
    server.ok("close_wallet", json!({}));

    open(&server, PAYEE);
    spendable(&daemon, &server, PAID).await;
    server.ok("close_wallet", json!({}));

    #[cfg(unix)]
    the_payees_files_are_its_accounts_alone(&server, wallet_dir.path());

    // What a wallet stopped while it was being created left: zeros, then
    // redb's header without its magic number.
    let tree = wallet_dir.path().join(format!("{PAYEE}.wallet.curvetree"));
    let mut found = vec![0u8; 73_728];
    found[9..16].copy_from_slice(&[0x04, 0, 0, 0, 0x10, 0, 0]);
    std::fs::write(&tree, &found).expect("the half-made store");
    match server.call("open_wallet", json!({"name": PAYEE, "password": PASSWORD})) {
        Err(RpcRefusal {
            code: CURVE_TREE_STORE_UNUSABLE,
            message,
            data,
        }) => {
            assert_eq!(data, Some(json!({"cause": "not_a_store"})), "{message}");
            assert!(message.contains("delete that file"), "{message}");
        }
        other => panic!("the half-made store is not a store: {other:?}"),
    }
    assert_eq!(
        std::fs::read(&tree).expect("left"),
        found,
        "the refused file was written"
    );

    std::fs::remove_file(&tree).expect("the remedy");
    open(&server, PAYEE);
    // The payee's one coin came before the deletion; the rebuilt store must
    // hold its path for this send to prove.
    let back = send(&daemon, &server, &payer_address, PAID / 2).await;
    daemon.generate_blocks(1).await;
    refresh(&server);
    assert_eq!(
        outgoing_state(&server, &back).as_deref(),
        Some("CONFIRMED"),
        "the send from the rebuilt store was mined"
    );
}
