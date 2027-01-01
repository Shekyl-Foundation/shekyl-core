// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A wallet that holds another real node's bundle (RT-W12 acceptance 3): a
//! real `shekyld` closes after message 1 because the message was made for
//! another node, and the wallet server says `-29217 CHANNEL_UNRECOGNISED`
//! with the bundle, network and channel-version advice, once, and does not
//! dial that node again. The wallet server's side of both identity failures,
//! this one and a proof the bundle does not verify, is also held against
//! stand-in responders in `shekyl-wallet-rpc`'s
//! `tests/http_daemon_identity.rs`, which needs no binary; this walk is the
//! real node's.
//!
//! Requires `SHEKYLD_BIN` and `SHEKYL_WALLET_RPC_BIN` (both staged in
//! `build/bin` by `cargo xtask build`).

#![cfg(test)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde_json::json;

use super::wallet_server::{tail, WalletServer, PASSWORD};
use super::{serial_lock, ChannelClient, RegtestDaemon, RegtestSpawn};

/// The advice `-29217` carries: what to check against the node.
const NOT_RECOGNISED: &str = "The node closed before sending its proof. Check \
                              daemon-bundle-file, the network and the channel version against \
                              your node.";

/// A listener in front of `node` that counts the connections it accepts
/// and carries each one to the node unchanged, both ways, a close included.
async fn counted_in_front_of(node: SocketAddr) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the counting listener");
    let at = listener
        .local_addr()
        .expect("the counting listener's address");
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok((mut wallet, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                if let Ok(mut node) = tokio::net::TcpStream::connect(node).await {
                    drop(tokio::io::copy_bidirectional(&mut wallet, &mut node).await);
                }
            });
        }
    });
    (at, accepted)
}

/// A wallet server whose key node A enrolled, dialling A through a
/// counting listener, holding node B's bundle: each refresh is `-29217`
/// with its advice, and once the refusal is said A is not dialled again
/// (the first refresh's overlapping first calls, its readers' and the
/// cadence driver's tip poll, may each reach it; one allowed before the
/// refusal latched may reach it after the refresh returns, so the baseline
/// is read once the handshake deadline, the bound on every open, has
/// passed). The
/// control is the same key and the same listener with A's own bundle: the
/// refresh succeeds through the listener, so the bundle alone made the
/// difference.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SHEKYLD_BIN and SHEKYL_WALLET_RPC_BIN; spawns two live daemons"]
async fn another_nodes_bundle_is_not_recognised_and_is_not_retried() {
    // One serial guard for the pair, held by A: a second `start` would wait
    // on the guard A holds for its lifetime.
    let serial = serial_lock().lock_owned().await;
    let a = RegtestDaemon::spawn(RegtestSpawn::new(Some(serial))).await;
    let b = RegtestDaemon::spawn(RegtestSpawn::new(None)).await;
    let keys = shekyl_os_account::test_fixture::tempdir().expect("a fixture directory");
    let enrolled = a.enrolled_client(
        keys.path(),
        shekyl_rpc_types::wire::rpc::CeilingWord::Wallet,
    );
    let other = shekyl_os_account::test_fixture::tempdir().expect("a fixture directory");
    let (endpoint, accepted) = counted_in_front_of(enrolled.endpoint).await;
    let logs = tempfile::tempdir().expect("log dir");

    let wrong_dir = tempfile::tempdir().expect("wallet dir");
    let wrong = WalletServer::spawn_on(
        wrong_dir.path(),
        &ChannelClient {
            endpoint,
            bundle_file: b.bundle_file(other.path()),
            key_file: enrolled.key_file.clone(),
        },
        a.schedule,
        logs.path(),
        "wrong-bundle",
    );
    // The result carries the wallet's seed, so it is not printed.
    drop(wrong.ok(
        "create_wallet",
        json!({"name": "wrong", "password": PASSWORD}),
    ));
    let mut dialled = Vec::new();
    for attempt in ["first", "second"] {
        let refused = wrong.call("refresh", json!({})).err().unwrap_or_else(|| {
            panic!(
                "the {attempt} refresh with node B's bundle succeeded at node A; log tail:\n{}",
                tail(&wrong.log_text())
            )
        });
        assert_eq!(refused.code, -29217, "{attempt} refresh: {refused:?}");
        assert_eq!(
            refused.message, NOT_RECOGNISED,
            "{attempt} refresh: the advice says what to check"
        );
        assert!(refused.data.is_none(), "{attempt} refresh: {refused:?}");
        if attempt == "first" {
            tokio::time::sleep(shekyl_rpc_channel::deadline::HANDSHAKE_DEADLINE).await;
        }
        dialled.push(accepted.load(Ordering::SeqCst));
    }
    assert!(dialled[0] >= 1, "the first refresh reached node A");
    assert_eq!(
        dialled[1], dialled[0],
        "the wallet dialled the node that did not recognise it again"
    );

    let right_dir = tempfile::tempdir().expect("wallet dir");
    let right = WalletServer::spawn_on(
        right_dir.path(),
        &ChannelClient {
            endpoint,
            bundle_file: enrolled.bundle_file.clone(),
            key_file: enrolled.key_file.clone(),
        },
        a.schedule,
        logs.path(),
        "its-bundle",
    );
    drop(right.ok(
        "create_wallet",
        json!({"name": "right", "password": PASSWORD}),
    ));
    right.ok("refresh", json!({}));
    assert!(
        accepted.load(Ordering::SeqCst) > dialled[1],
        "the control's refresh went through the counting listener"
    );
}
