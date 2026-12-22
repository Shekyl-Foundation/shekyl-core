// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A market stake shows its terms and is agreed to before anything is saved
//! (`docs/design/MARKET_STAKE_ENTRY.md` SL-D10).
//!
//! The shipped binary runs against a stand-in wallet server that answers the
//! quote and the stake and keeps every request in order. `stake_quote`
//! only reads, so the first `stake` request is the first thing that could
//! save anything.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

mod common;

/// What the stand-in quotes: shards and an amount the command never named,
/// so a stake that carries them can only have read the quote.
fn quote() -> Value {
    json!({
        "posture": "market",
        "shard": [3, 8],
        "archival_size": 6_000_000,
        "bond_total": "1500000000",
        "post_fee": "20000000",
        "release_fee": "30000000",
        "collect_fee": "25000000",
        "funding_fee": "15000000",
        "amount": "1600000000",
        "padding_min": "1",
        "padding_max": "749999999",
        "cooldown_blocks": 20_000,
        "epoch_blocks": 10_000,
        "slash_failure_count": 11,
        "slash_epoch_count": 13,
        "profit": null,
        "admissible_height": null,
    })
}

struct WalletServer {
    endpoint: String,
    asked: Arc<Mutex<Vec<(String, Value)>>>,
}

impl WalletServer {
    /// A server with a wallet open. Its thread ends with the test process.
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let endpoint = listener.local_addr().expect("bound").to_string();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&asked);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut reader = BufReader::new(stream.expect("a connection"));
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).expect("a header line") <= 2 {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("content-length") {
                            length = value.trim().parse().expect("a length");
                        }
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).expect("the body");
                let request: Value = serde_json::from_slice(&body).expect("a JSON-RPC request");
                let method = request["method"].as_str().expect("a method").to_owned();
                let mut reply = json!({ "jsonrpc": "2.0", "id": request["id"] });
                match method.as_str() {
                    "stake_quote" => reply["result"] = quote(),
                    "stake" => {
                        reply["error"] = json!({ "code": -29546, "message": "far enough" });
                    }
                    _ => reply["result"] = json!({}),
                }
                kept.lock()
                    .expect("kept")
                    .push((method, request["params"].clone()));
                let reply = reply.to_string();
                write!(
                    reader.get_mut(),
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                )
                .expect("the reply");
            }
        });
        Self { endpoint, asked }
    }

    /// The staking requests so far, in order.
    fn staking(&self) -> Vec<(String, Value)> {
        let asked = self.asked.lock().expect("asked");
        asked
            .iter()
            .filter(|(method, _)| method.contains("stak"))
            .cloned()
            .collect()
    }
}

/// Run one staking command against `server`, and return what it printed.
fn stake(server: &WalletServer, words: &[&str]) -> String {
    let dir = tempfile::tempdir().expect("tempdir");
    let password = dir.path().join("password");
    common::write_secret_file(&password, "script-password\n");
    let config = common::empty_config();
    let output = Command::new(env!("CARGO_BIN_EXE_shekyl-cli"))
        .arg("--config-file")
        .arg(config.path())
        .args(["--wallet-rpc-endpoint", &server.endpoint])
        .arg("--wallet-password-file")
        .arg(&password)
        .args(words)
        .output()
        .expect("spawn shekyl-cli");
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// Without agreement the terms are on the screen and nothing but the quote
/// was asked. With it, the stake is for exactly the shards and the amount
/// that were shown, whichever way the user asked. Red edits: ask for the
/// stake before `confirm_money`; send the user's own choice again in place
/// of the quote's.
#[test]
fn a_stake_shows_its_terms_and_is_agreed_to_before_it_is_asked_for() {
    for words in [
        &["stake", "add", "1.7"][..],
        &["stake", "add", "--archival-size", "6MiB"],
        &["stake", "join", "8", "3"],
        &["stake", "join", "8", "3", "--amount", "1.7"],
    ] {
        let server = WalletServer::start();
        let said = stake(&server, words);
        assert!(said.contains("2 shards: 3 8"), "{words:?}: {said}");
        assert!(said.contains("is locked"), "{words:?}: {said}");
        assert!(said.contains("--yes"), "{words:?}: {said}");
        let asked = server.staking();
        let methods: Vec<&str> = asked.iter().map(|(method, _)| method.as_str()).collect();
        assert_eq!(methods, ["stake_quote"], "{words:?}");
        // The terms are asked for what was typed, a list's amount included.
        let named = words.contains(&"1.7").then(|| json!("1700000000"));
        assert_eq!(asked[0].1.get("amount"), named.as_ref(), "{words:?}");

        let server = WalletServer::start();
        let said = stake(&server, &[words, &["--yes"]].concat());
        assert!(said.contains("2 shards: 3 8"), "{words:?}: {said}");
        let asked = server.staking();
        let methods: Vec<&str> = asked.iter().map(|(method, _)| method.as_str()).collect();
        assert_eq!(methods, ["stake_quote", "stake"], "{words:?}: {said}");
        let sent = &asked[1].1;
        assert_eq!(sent["shard"], json!([3, 8]), "{words:?}");
        assert_eq!(sent["amount"], json!("1600000000"), "{words:?}");
        assert!(sent.get("archival_size").is_none(), "{words:?}: {sent}");
    }
}

/// `stake confirm` shows the terms of the stake that waits, as they are now,
/// and agrees to exactly the amount it showed; `stake cancel` asks nothing
/// and quotes nothing (SL-D11, SL-D19). Red edits: confirm before
/// `confirm_money`; send an amount that is not the quote's.
#[test]
fn a_saved_stakes_terms_are_shown_again_before_it_is_confirmed() {
    let server = WalletServer::start();
    let said = stake(&server, &["stake", "confirm"]);
    assert!(said.contains("2 shards: 3 8"), "{said}");
    assert!(said.contains("--yes"), "{said}");
    assert_eq!(server.staking(), [("stake_quote".to_owned(), json!({}))]);

    let server = WalletServer::start();
    let said = stake(&server, &["stake", "confirm", "--yes"]);
    assert!(said.contains("is locked"), "{said}");
    assert!(said.contains("Confirmed"), "{said}");
    assert_eq!(
        server.staking(),
        [
            ("stake_quote".to_owned(), json!({})),
            (
                "stake_confirm".to_owned(),
                json!({ "amount": "1600000000" })
            ),
        ]
    );

    let server = WalletServer::start();
    let said = stake(&server, &["stake", "cancel"]);
    assert!(said.contains("cancelled"), "{said}");
    assert_eq!(server.staking(), [("stake_cancel".to_owned(), json!({}))]);
}
