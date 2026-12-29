// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Frozen-hex txid KAT (`docs/design/DAEMON_SUBMIT_VERDICT.md` §3.4 / §10
//! item 1, last leg).
//!
//! The submit path has one txid, `shekyl-wire`'s (§3.4). This KAT pins it
//! against the txids the C++ daemon computed over the same blobs (see
//! `vectors/README.md` for the provenance chain): Rust recomputes over the
//! identical bytes and must agree, making "which txid is authoritative"
//! moot by construction.
//!
//! Placed in this crate (not `shekyl-wire`, which carries the same identity
//! inside its block-level KAT) because the *contract* is what needs the
//! pin: PR-2's crate is the freeze surface, and this KAT freezes alongside
//! the wire types it protects.

use shekyl_wire::Transaction;

fn hex32(bytes: impl AsRef<[u8]>) -> String {
    let mut s = String::with_capacity(64);
    for b in bytes.as_ref() {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// (blob, daemon-captured txid) pairs. The txid hex is copied from
/// `shekyl-wire/tests/vectors/regtest_coinbase_hashes.json` — C++
/// `get_transaction_hash` output — never recomputed on the Rust side.
/// Blobs are the miner txs extracted from the matching
/// `regtest_coinbase_h{0,1}.block` vectors (re-extract with
/// `cargo test -p shekyl-wire --test emit_miner_tx -- --ignored --nocapture`
/// after any wire-vector re-capture).
const ORACLE_CORPUS: [(&[u8], &str); 2] = [
    (
        include_bytes!("vectors/regtest_coinbase_h0.tx"),
        // regtest's genesis miner_tx (h0)
        "9b2438d706ee7085f67e2d954d8f87fb27121ffb07c07a19e9363d656cbf1153",
    ),
    (
        include_bytes!("vectors/regtest_coinbase_h1.tx"),
        "549772636e9db414d7a823a985b7ae7eff397ad39d61320d64763bbe8b086a71",
    ),
];

#[test]
fn engine_txid_equals_cpp_get_transaction_hash_over_oracle_blobs() {
    for (i, (blob, cpp_txid)) in ORACLE_CORPUS.iter().enumerate() {
        let tx = Transaction::from_bytes(blob)
            .unwrap_or_else(|e| panic!("oracle blob {i} must parse: {e}"));
        assert_eq!(
            hex32(tx.hash()),
            *cpp_txid,
            "oracle blob {i}: shekyl-wire txid diverged from C++ get_transaction_hash — \
             the §3.4 txid authority equivalence is broken"
        );
    }
}

#[test]
fn oracle_blobs_reserialize_byte_identically() {
    // The runtime leg of §3.4 hashes the *received* blob on both sides; the
    // KAT's validity therefore requires the parse→serialize round-trip to be
    // byte-identical (otherwise the Rust hash would be over different bytes
    // than the pinned C++ hash was).
    for (i, (blob, _)) in ORACLE_CORPUS.iter().enumerate() {
        let tx = Transaction::from_bytes(blob)
            .unwrap_or_else(|e| panic!("oracle blob {i} must parse: {e}"));
        assert_eq!(
            tx.serialize().as_slice(),
            *blob,
            "oracle blob {i}: reserialization must be byte-identical"
        );
    }
}
