// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Known-answer test for the serving socket's file name
//! (`SERVE_TARGET_SOCKET.md` `SH-7`).
//!
//! The vectors in `docs/test_vectors/SERVE_SOCKET_NAME_V1/` come from
//! `generate.py` beside them, which carries its own cSHAKE256 and shares no
//! code with this crate. This test checks the crate against the vectors,
//! never the other way round. The name exists only where the endpoint
//! listens on a Unix socket (`SH-5`: Windows listens on loopback).

#![cfg(unix)]

use serde_json::Value;
use shekyl_network::{NameId, Network};
use shekyl_p_serve::{ServeSocketName, SERVE_SOCKET_FILE_NAME_LEN, SERVE_SOCKET_ONION_KEY_LEN};

const VECTORS: &str = include_str!("../../../docs/test_vectors/SERVE_SOCKET_NAME_V1/vectors.json");

fn text<'a>(case: &'a Value, field: &str) -> &'a str {
    case[field]
        .as_str()
        .unwrap_or_else(|| panic!("{case}: no string field {field}"))
}

fn bytes<const N: usize>(case: &Value, field: &str) -> [u8; N] {
    let raw = hex::decode(text(case, field)).expect("hex field decodes");
    raw.try_into()
        .unwrap_or_else(|_| panic!("{field} is not {N} bytes"))
}

#[test]
fn the_file_name_matches_the_vectors() {
    let root: Value = serde_json::from_str(VECTORS).expect("vectors.json parses");
    // A test that iterates an empty list passes while checking nothing.
    let cases = root["file_name"]
        .as_array()
        .expect("section file_name is present");
    assert!(!cases.is_empty(), "section file_name is empty");
    for case in cases {
        let name_id = NameId::from_bytes(bytes(case, "name_id_hex"));
        // The generator derives each network's name itself; it must be the
        // name the crate frames under.
        let network = match text(case, "network") {
            "mainnet" => Network::Mainnet,
            "testnet" => Network::Testnet,
            "stagenet" => Network::Stagenet,
            "regtest" => Network::Regtest,
            other => panic!("{}: no network {other}", text(case, "id")),
        };
        assert_eq!(network.name_id(), name_id, "{}", text(case, "id"));
        let onion_key: [u8; SERVE_SOCKET_ONION_KEY_LEN] = bytes(case, "onion_key_hex");
        let want = text(&case["expected"], "file_name");
        let got = ServeSocketName::derive(&name_id, &onion_key).file_name();
        assert_eq!(got, want, "{}", text(case, "id"));
        assert_eq!(
            got.len(),
            SERVE_SOCKET_FILE_NAME_LEN,
            "{}",
            text(case, "id")
        );
    }
}
