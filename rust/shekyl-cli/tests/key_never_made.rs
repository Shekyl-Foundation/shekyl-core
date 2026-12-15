// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A status check and an enrollment word read this client's channel key and
//! never make one (RT-W14, Rick 2026-12-12). A fresh account that runs
//! them leaves no key file behind, and is told why its node was not
//! reached. Only a wallet opening its channel makes the key (D2's first
//! remote use), or `rpc key create`.
//!
//! An enrollment word runs before any wallet session, as a service word
//! does: it starts no wallet server, opens no wallet and makes nothing in
//! the account's home, so an installer's elevated `rpc client add` leaves
//! nothing in root's.
//!
//! The node is a loopback channel, so the startup status check runs, and
//! nothing answers there. The red edits:
//! - running the enrollment words in the wallet session again
//!   (`session` in `main.rs`) turns `an_enrollment_word_opens_no_wallet`
//!   red: the session opens the configured wallet first. The account's
//!   home is the passwd entry's, never `HOME` (rule 83), so a test cannot
//!   give the run a fresh home to see the session's per-account root made;
//! - giving the daemon client the creating resolve (`DaemonClient::open`
//!   taking `resolve`) turns `a_status_check_makes_no_key_and_says_why`
//!   red;
//! - making the key in the enrollment word's own leg (`resolve_leg` taking
//!   `account_target`) turns `an_enrollment_word_makes_no_key` red.

use std::path::{Path, PathBuf};
use std::process::Output;

mod common;

/// A fresh account's configuration: a loopback node and its bundle, and a
/// key file this account has never made.
fn fresh_account() -> (common::EmptyConfig, PathBuf) {
    fresh_account_with("")
}

/// [`fresh_account`], with `more` lines of configuration.
fn fresh_account_with(more: &str) -> (common::EmptyConfig, PathBuf) {
    use shekyl_rpc_transport::channel::bundle_text;
    let config = common::empty_config();
    let dir = config.path().parent().unwrap();
    let node = shekyl_rpc_channel::handshake::StaticKeypair::generate().unwrap();
    let mut bytes = node.public().x25519().to_vec();
    bytes.extend_from_slice(node.public().mlkem_ek());
    let bundle = dir.join("bundle");
    std::fs::write(&bundle, bundle_text(&bytes)).unwrap();
    let key_file = dir.join("client.key");
    // JSON strings are valid TOML basic strings, including Windows paths.
    let text = format!(
        "daemon-endpoint = \"127.0.0.1:1\"\ndaemon-bundle-file = {}\nrpc-key-file = {}\n{more}",
        serde_json::json!(bundle),
        serde_json::json!(key_file)
    );
    std::fs::write(config.path(), text).unwrap();
    (config, key_file)
}

fn run(config: &Path, words: &[&str]) -> Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_shekyl-cli"))
        .arg("--config-file")
        .arg(config)
        .args(["--network", "stagenet"])
        .args(words)
        .output()
        .expect("spawn shekyl-cli")
}

/// What the run said, both streams.
fn said(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn an_enrollment_word_makes_no_key() {
    let (config, key_file) = fresh_account();
    let out = run(config.path(), &["rpc", "client", "list"]);
    let said = said(&out);
    assert!(!out.status.success(), "{said}");
    assert!(
        !key_file.exists(),
        "rpc client list made {}: {said}",
        key_file.display()
    );
    assert!(said.contains("has no key at"), "{said}");
    assert!(said.contains("rpc key create"), "{said}");
}

#[test]
fn a_status_check_makes_no_key_and_says_why() {
    let (config, key_file) = fresh_account();
    let out = run(config.path(), &["daemon", "status"]);
    let said = said(&out);
    assert!(!out.status.success(), "{said}");
    assert!(
        !key_file.exists(),
        "daemon status made {}: {said}",
        key_file.display()
    );
    assert!(said.contains("The node was not reached"), "{said}");
    assert!(said.contains("rpc key create"), "{said}");
}

/// A configured `wallet-file` is the session's to open, and a script that
/// gives no password is refused there. An enrollment word starts no
/// session, so it runs and says its own refusal.
#[test]
fn an_enrollment_word_opens_no_wallet() {
    // The wallet's folder is a fixture of its own; nothing is made in it.
    let wallets = common::empty_config();
    let wallet = wallets.path().parent().unwrap().join("w.wallet");
    let (config, key_file) =
        fresh_account_with(&format!("wallet-file = {}\n", serde_json::json!(wallet)));
    let out = run(config.path(), &["rpc", "client", "list"]);
    let said = said(&out);
    assert!(!out.status.success(), "{said}");
    assert!(said.contains("has no key at"), "{said}");
    assert!(!said.contains("wallet-password-file"), "{said}");
    assert!(!key_file.exists(), "{said}");
}
