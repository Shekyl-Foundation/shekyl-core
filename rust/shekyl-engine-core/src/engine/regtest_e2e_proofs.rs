// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Proofs on the real pathway: a real `shekyld` on regtest, a real
//! `shekyl-wallet-rpc` service and a real `shekyl-cli` one-shot.
//!
//! A reserve proof over many outputs is far longer than the 1023
//! characters a Bech32m string may hold, which is why proofs are armored
//! base64url (`engine::proofs`). These gates carry such a proof over the
//! wallet RPC and through the CLI's proof files, and carry the largest
//! proof the wallet allows, beside the longest message, through the
//! server's request limit. Requires `SHEKYLD_BIN`, `SHEKYL_WALLET_RPC_BIN`
//! and `SHEKYL_CLI_BIN`.

#![cfg(test)]

use serde_json::{json, Value};

use super::super::proofs::{
    MAX_DECODED_PROOF_BYTES, MAX_PROOF_MESSAGE_BYTES, MAX_RESERVE_PROOF_LOCATORS,
    RESERVE_PROOF_ARMOR, RESERVE_PROOF_PREFIX,
};
use super::wallet_server::{one_shot, open, refresh, tail, wallet_and_daemon, WalletServer};
use crate::wallet_rpc_limits::{json_request_len, JSON_ESCAPE_MAX, WALLET_RPC_BODY_LIMIT};

const PROVER: &str = "prover";
const PROVER_SEED: u8 = 0x75;
const EDGE: &str = "edge";
const EDGE_SEED: u8 = 0x76;

/// The outputs the many-output proof discloses at least: enough that its
/// string is several times the 1023 characters Bech32m holds.
const MANY: u64 = 24;

/// The message both proofs are bound to.
const MESSAGE: &str = "audit-2026-12";

/// The wallet's primary address.
fn primary_address(server: &WalletServer) -> String {
    let reply = server.ok("get_primary_address", json!({}));
    reply["address"]
        .as_str()
        .unwrap_or_else(|| panic!("an address: {reply}"))
        .to_owned()
}

/// Mine and refresh until a full-balance reserve proof discloses at least
/// [`MANY`] outputs; returns that proof's reply.
async fn many_output_proof(daemon: &super::RegtestDaemon, server: &WalletServer) -> Value {
    for _ in 0..40 {
        daemon.generate_blocks(10).await;
        refresh(server);
        if let Ok(reply) = server.call("get_reserve_proof", json!({"message": MESSAGE})) {
            if reply["output_count"].as_u64().unwrap_or(0) >= MANY {
                return reply;
            }
        }
    }
    panic!(
        "the wallet never held {MANY} provable outputs; log tail:\n{}",
        tail(&server.log_text())
    );
}

/// A reserve proof over many outputs round-trips over the wallet RPC, and
/// through the CLI's files: `prove reserve` writes it to a new file
/// readable by its owner alone and prints no proof, refuses a path that
/// exists and leaves that file as it was, and `check reserve` reads the
/// file and finds the proof good.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SHEKYLD_BIN, SHEKYL_WALLET_RPC_BIN and SHEKYL_CLI_BIN; spawns a live daemon"]
async fn a_reserve_proof_with_many_outputs_round_trips_over_rpc_and_through_files() {
    let (daemon, dir, logs) = wallet_and_daemon(PROVER, PROVER_SEED).await;
    let address = {
        let server = WalletServer::spawn(dir.path(), &daemon, logs.path(), PROVER);
        open(&server, PROVER);
        let address = primary_address(&server);
        let made = many_output_proof(&daemon, &server).await;
        let proof = made["proof"]
            .as_str()
            .unwrap_or_else(|| panic!("a proof: {made}"));
        let checked = server
            .call(
                "check_reserve_proof",
                json!({"address": address, "proof": proof, "message": MESSAGE}),
            )
            .unwrap_or_else(|e| {
                panic!(
                    "a proof of {} outputs ({} characters) is refused: {e:?}; log tail:\n{}",
                    made["output_count"],
                    proof.len(),
                    tail(&server.log_text())
                )
            });
        assert_eq!(
            checked["valid"],
            json!(true),
            "the proof verifies: {checked}"
        );
        assert_eq!(checked["output_count"], made["output_count"]);
        assert_eq!(checked["total"], made["total"]);
        assert!(
            proof.starts_with(RESERVE_PROOF_PREFIX),
            "the proof is armored: {}",
            &proof[..proof.len().min(64)]
        );
        assert!(
            proof.len() > shekyl_encoding::MAX_BECH32M_LEN,
            "a proof of {} outputs is {} characters, no longer than Bech32m holds",
            made["output_count"],
            proof.len()
        );
        server.ok("close_wallet", json!({}));
        address
    };

    let files = tempfile::tempdir().expect("a directory for the proof file");
    let path = files.path().join("reserve.proof");
    let path_text = path.to_str().expect("a UTF-8 path");

    let (proved, text) = one_shot(
        &daemon,
        dir.path(),
        PROVER,
        &["prove", "reserve", path_text, MESSAGE],
    );
    assert!(proved, "prove reserve failed:\n{text}");
    assert!(
        !text.contains(RESERVE_PROOF_PREFIX),
        "prove reserve printed the proof:\n{text}"
    );
    let written = std::fs::read_to_string(&path).expect("the proof file");
    assert!(
        written.trim().starts_with(RESERVE_PROOF_PREFIX),
        "the file holds the proof"
    );
    assert!(written.trim().len() > shekyl_encoding::MAX_BECH32M_LEN);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&path)
            .expect("its metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "the proof file is its owner's alone");
    }

    let (again, text) = one_shot(
        &daemon,
        dir.path(),
        PROVER,
        &["prove", "reserve", path_text, MESSAGE],
    );
    assert!(!again, "prove reserve overwrote an existing file:\n{text}");
    assert_eq!(
        std::fs::read_to_string(&path).expect("the proof file"),
        written,
        "the refused prove changed the existing file"
    );

    let (checked, text) = one_shot(
        &daemon,
        dir.path(),
        PROVER,
        &["check", "reserve", &address, path_text, MESSAGE],
    );
    assert!(checked, "check reserve failed:\n{text}");
    assert!(
        text.contains("Good proof ("),
        "the file's proof is good:\n{text}"
    );
    assert!(
        !text.contains(RESERVE_PROOF_PREFIX),
        "check reserve printed the proof:\n{text}"
    );
}

/// The largest reserve proof the wallet allows, beside the longest message
/// in its longest written form and an id that makes up the address's
/// shortfall from the longest address, is a request of the budgeted size,
/// and the server reads it: the proof decodes, its locators parse, and the
/// refusal is the daemon's word on the named transaction (`-29303`), never
/// the request limit's. One byte more is the limit's.
///
/// The proof's locators name no real transaction; what is checked is that
/// the request is read, which a real proof of this size would need first.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SHEKYLD_BIN and SHEKYL_WALLET_RPC_BIN; spawns a live daemon"]
async fn the_largest_reserve_proof_with_the_longest_message_is_read_over_http() {
    let (daemon, dir, logs) = wallet_and_daemon(EDGE, EDGE_SEED).await;
    let server = WalletServer::spawn(dir.path(), &daemon, logs.path(), EDGE);
    open(&server, EDGE);
    let address = primary_address(&server);
    server.ok("close_wallet", json!({}));

    let count = u32::try_from(MAX_RESERVE_PROOF_LOCATORS).expect("the cap fits u32");
    let mut payload = count.to_le_bytes().to_vec();
    payload.resize(MAX_DECODED_PROOF_BYTES, 0);
    let proof = RESERVE_PROOF_ARMOR
        .encode(&payload)
        .expect("the largest payload is armored");
    assert_eq!(proof.len(), RESERVE_PROOF_ARMOR.max_armored_len());

    let message = "\\u0001".repeat(MAX_PROOF_MESSAGE_BYTES);
    assert_eq!(message.len(), MAX_PROOF_MESSAGE_BYTES * JSON_ESCAPE_MAX);
    let budget = json_request_len(
        "check_reserve_proof",
        &[
            ("address", shekyl_address::MAX_ADDRESS_LEN),
            ("proof", proof.len()),
            ("message", message.len()),
        ],
    );
    let body = |id_chars: usize| {
        format!(
            r#"{{"jsonrpc":"2.0","id":"{}","method":"check_reserve_proof","params":{{"address":"{address}","proof":"{proof}","message":"{message}"}}}}"#,
            "i".repeat(id_chars)
        )
    };
    // The id's quotes count toward its allowance; the address's shortfall
    // from the longest address goes to the id.
    let id_chars = crate::wallet_rpc_limits::REQUEST_ID_ALLOWANCE - 2
        + (shekyl_address::MAX_ADDRESS_LEN - address.len());
    let largest = body(id_chars);
    assert_eq!(largest.len(), budget, "the request is the budgeted size");
    assert!(budget <= WALLET_RPC_BODY_LIMIT);

    match server.call_body("check_reserve_proof", &largest) {
        Err(refusal) => assert_eq!(
            refusal.code, -29303,
            "the largest request is read and reaches the daemon: {refusal:?}"
        ),
        Ok(reply) => panic!("a proof naming no transaction verified: {reply}"),
    }

    // A body one byte over the limit is the limit's: refused with 413, or
    // the connection closed while the body was still being sent.
    let over = body(id_chars + (WALLET_RPC_BODY_LIMIT - budget) + 1);
    assert_eq!(over.len(), WALLET_RPC_BODY_LIMIT + 1);
    match server.post(&over) {
        Ok((status, payload)) => assert!(
            status.contains(" 413 "),
            "a body over the limit was read: {status}: {payload}"
        ),
        Err(e) => assert!(
            matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ),
            "a body over the limit failed otherwise: {e}"
        ),
    }
}
