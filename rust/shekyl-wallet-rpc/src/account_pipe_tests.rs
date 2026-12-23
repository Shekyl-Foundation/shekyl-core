// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `rpc-pipe` on Windows: this account's pipe for the network and the
//! record that names it (`WINDOWS_WALLET_SUPPORT.md` §8.1,
//! `STAKING_WALLET_RESTART.md` §2.3). Each test is an account home in a
//! fresh directory, so its record is its own.

use std::path::Path;

use shekyl_rpc_rendezvous::{Record, RecordKind, WALLET_PIPE_PREFIX};
use shekyl_rpc_transport::pipe_rendezvous::{dial, read_record, DialFault, PipeRendezvous};
use shekyl_win_sec::OwnerOnlyPipeListener;

use super::*;

/// This account's pipe for regtest, in a home under `base`.
fn at(base: &Path) -> AccountPipe {
    AccountPipe::in_home(base, Network::Regtest)
}

/// Bind as the server's start does: the listener and its record, or the
/// refusal's words.
fn bound(at: &AccountPipe) -> Result<(PipeListener, PipeRendezvous), String> {
    match bind_account_pipe(at) {
        Ok(BoundListener::AccountPipe {
            rendezvous,
            listener,
        }) => Ok((listener, rendezvous)),
        Ok(_) => panic!("an account pipe binds as one"),
        Err(e) => Err(e.to_string()),
    }
}

/// The pipe the record at `at` names.
fn recorded_pipe(at: &AccountPipe) -> String {
    read_record(RecordKind::WalletServer, at.record())
        .expect("a wallet server record")
        .pipe
}

/// A second server of this account for the same network is refused while
/// the first answers, and the first's record is left as it was. Red edit:
/// read an answer at the recorded pipe as stale, and the second publishes
/// over the first.
#[tokio::test]
async fn a_second_server_for_the_network_is_refused() {
    let base = tempfile::tempdir().unwrap();
    let at = at(base.path());
    let first = bound(&at).expect("the first server binds");
    let pipe = recorded_pipe(&at);
    let refused = bound(&at).err().expect("the second is refused");
    assert!(
        refused.contains("another shekyl-wallet-rpc of this account serves this network"),
        "{refused}"
    );
    assert_eq!(recorded_pipe(&at), pipe);
    drop(first);
}

/// A record whose pipe nobody answers, left by a server that did not stop
/// cleanly, is replaced by the next start on a new pipe, and a clean exit
/// removes the record. Red edit: refuse a record whose pipe is not found,
/// and the restart after a crash is refused.
#[tokio::test]
async fn a_stale_record_is_replaced() {
    let base = tempfile::tempdir().unwrap();
    let at = at(base.path());
    let (listener, rendezvous) = bound(&at).unwrap();
    let crashed = recorded_pipe(&at);
    // The pipe closes and the record stays: a server that was killed.
    drop(listener);
    std::mem::forget(rendezvous);
    let (_listener, rendezvous) = bound(&at).expect("the stale record is replaced");
    assert_ne!(recorded_pipe(&at), crashed);
    assert_eq!(rendezvous.check(), Ok(()));
    drop(rendezvous);
    assert!(!at.record().exists());
}

/// A pipe made in advance under a name in the wallet server's namespace
/// has no effect: the server draws its own name at random, publishes that
/// one, and a client reaches the server, never the squatter (RT-P8 item
/// 2). Red edit: name the pipe without the random draw, and the bind meets
/// the squatter's pipe and fails.
#[tokio::test]
async fn a_squat_has_no_effect() {
    let base = tempfile::tempdir().unwrap();
    let at = at(base.path());
    let guesses: Vec<String> = ["0", "f"]
        .iter()
        .map(|digit| format!("{WALLET_PIPE_PREFIX}{}", digit.repeat(32)))
        .collect();
    let _squats: Vec<OwnerOnlyPipeListener> = guesses
        .iter()
        .map(|name| OwnerOnlyPipeListener::bind(name.clone()).expect("the squat binds"))
        .collect();
    let (_listener, _rendezvous) = bound(&at).expect("the server starts beside the squat");
    let pipe = recorded_pipe(&at);
    assert!(!guesses.contains(&pipe), "{pipe}");
    let record = at.record().to_path_buf();
    let reached = tokio::task::spawn_blocking(move || {
        dial(RecordKind::WalletServer, &record, None).map(drop)
    })
    .await
    .unwrap();
    assert!(reached.is_ok(), "{reached:?}");
}

/// A record naming a pipe that fails the peer check (a Low integrity
/// label, as a sandboxed process of this account would make) is an
/// impostor: the start refuses and leaves the record, and a client
/// refuses the pipe before writing a byte. Red edit: treat a refused peer
/// check as stale, and the start replaces the impostor's record.
#[tokio::test]
async fn an_impostor_is_refused() {
    let base = tempfile::tempdir().unwrap();
    let at = at(base.path());
    shekyl_win_sec::rendezvous::ensure_data_home(&shekyl_os_account::per_account_root_in(
        base.path(),
    ))
    .unwrap();
    shekyl_win_sec::rendezvous::ensure_rendezvous_dir(at.dir()).unwrap();
    let pipe = format!(
        "{WALLET_PIPE_PREFIX}{:032x}",
        u128::from(std::process::id())
    );
    let mut impostor = OwnerOnlyPipeListener::bind_low_label_for_testing(pipe.clone())
        .expect("the low-label pipe binds");
    // The impostor serves, as one would: each client that opens its pipe
    // is accepted and held, and a fresh instance waits for the next. With
    // one instance and no accept, the start's dial would take it and the
    // client's dial below would find the pipe busy, not the impostor.
    let serving = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok(connected) = impostor.accept().await {
            held.push(connected);
        }
    });
    let session = shekyl_win_sec::current_logon_sid().unwrap();
    let bytes = Record {
        kind: RecordKind::WalletServer,
        pipe,
        session: session.as_str().to_owned(),
    }
    .bytes();
    shekyl_os_account::private_file::write_private(at.record(), &bytes).unwrap();

    let refused = bound(&at).err().expect("the start is refused");
    assert!(
        refused.contains("is not this account's wallet server record"),
        "{refused}"
    );
    assert_eq!(std::fs::read(at.record()).unwrap(), bytes);

    let record = at.record().to_path_buf();
    let dialled = tokio::task::spawn_blocking(move || {
        dial(RecordKind::WalletServer, &record, None).map(drop)
    })
    .await
    .unwrap();
    assert!(matches!(dialled, Err(DialFault::Refused(_))), "{dialled:?}");
    serving.abort();
}

/// A served wallet server is reached through its record and answers, and
/// its stop removes the record before the pipe closes. Red edit: keep the
/// record past the graceful shutdown, and it is still there after the
/// server has stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_reaches_the_server_by_its_record_and_a_stop_removes_it() {
    let base = tempfile::tempdir().unwrap();
    let at = at(base.path());
    let record = at.record().to_path_buf();
    let handle = spawn_in_process_with(private_config(
        ListenAddr::AccountPipe(at),
        base.path().join("wallets"),
        Network::Regtest,
        DaemonTarget::ThisComputer {
            network: Network::Regtest,
            key_file: None,
        },
        TorFile::discover(),
    ))
    .await
    .expect("the server starts");

    let reading = record.clone();
    let answer = tokio::task::spawn_blocking(move || {
        let mut pipe = dial(RecordKind::WalletServer, &reading, None).expect("the dial");
        let body = br#"{"jsonrpc":"2.0","id":1,"method":"get_version","params":{}}"#;
        shekyl_rpc_transport::local::post_over(&mut pipe, body).expect("the call")
    })
    .await
    .unwrap();
    let answer: serde_json::Value = serde_json::from_slice(&answer).unwrap();
    assert!(answer["result"]["api_version"].is_number(), "{answer}");

    handle.shutdown().await.expect("the server stops");
    assert!(!record.exists());
    let after = dial(RecordKind::WalletServer, &record, None).map(drop);
    assert!(matches!(after, Err(DialFault::NotRunning)), "{after:?}");
}
