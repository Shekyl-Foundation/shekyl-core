// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The wallet RPC's request limit, and the size of a request in it.
//!
//! The server (`shekyl-wallet-rpc`) reads at most [`WALLET_RPC_BODY_LIMIT`]
//! bytes of a request. The limit lives here, below the server, because the
//! proof caps (`engine::proofs`) are derived from it: the largest proof
//! this wallet writes or reads must fit the request that carries it to a
//! verifier, with the longest message and the longest address beside it.
//! A cap that did not fit would be a proof the wallet writes and no wallet
//! RPC can check.
//!
//! [`json_request_len`] is the size of a compact JSON-RPC request, the
//! shape `serde_json` writes, with an id of up to [`REQUEST_ID_ALLOWANCE`]
//! characters. Free text is budgeted at [`JSON_ESCAPE_MAX`] bytes per
//! byte, its longest escaped form. A string of base64url, hex or Bech32m
//! needs no escape and is budgeted at its length.

/// The largest request body the wallet RPC server reads, in bytes.
pub const WALLET_RPC_BODY_LIMIT: usize = 1024 * 1024;

/// The characters a request's `id` may take in the budget: a number or
/// a short string.
pub const REQUEST_ID_ALLOWANCE: usize = 64;

/// The most bytes one byte of free text takes in a JSON string: a control
/// character is written `\u00XX`.
pub const JSON_ESCAPE_MAX: usize = "\\u0000".len();

/// The length of a compact JSON-RPC request for `method` whose params are
/// string fields of the given names and value lengths, the value lengths
/// already in their written (escaped) form:
///
/// ```text
/// {"jsonrpc":"2.0","id":<id>,"method":"<method>","params":{"<name>":"<value>",…}}
/// ```
#[must_use]
pub const fn json_request_len(method: &str, fields: &[(&str, usize)]) -> usize {
    let mut len = r#"{"jsonrpc":"2.0","id":"#.len()
        + REQUEST_ID_ALLOWANCE
        + r#","method":""#.len()
        + method.len()
        + r#"","params":{"#.len()
        + "}}".len();
    let mut i = 0;
    while i < fields.len() {
        let (name, value_len) = fields[i];
        // "name":"value", with a comma before every field but the first.
        len += r#""":"""#.len() + name.len() + value_len;
        if i > 0 {
            len += ",".len();
        }
        i += 1;
    }
    len
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The arithmetic is `serde_json`'s compact output, byte for byte,
    /// at the id allowance.
    #[test]
    fn the_length_is_what_serde_json_writes() {
        let id = "i".repeat(REQUEST_ID_ALLOWANCE - 2);
        let request = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "check_reserve_proof",
            "params": {
                "address": "a".repeat(10),
                "message": "\u{1}".repeat(3),
                "proof": "p".repeat(20),
            },
        });
        let written = serde_json::to_vec(&request).unwrap();
        let budget = json_request_len(
            "check_reserve_proof",
            &[
                ("address", 10),
                ("message", 3 * JSON_ESCAPE_MAX),
                ("proof", 20),
            ],
        );
        assert_eq!(written.len(), budget);
    }
}
