// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Transaction- and reserve-proof commands over the WI-RPC-3 surface:
//! `get_tx_proof`, `check_tx_proof`, `get_reserve_proof`,
//! `check_reserve_proof`.
//!
//! The `get_*` pair needs an open wallet (the prover). The `check_*`
//! pair is WALLET-LESS by contract — a verifier checks someone else's
//! proof against the chain — so those commands deliberately skip
//! `require_open` and work in a walletless session.
//!
//! A proof lives in a file, never on the terminal or the command line
//! (Rick, 2026-12-18): a reserve proof runs to a million characters, and
//! a proof is a disclosure no scrollback, shell history or process list
//! should keep. `prove` writes the proof to a new file readable by this
//! account alone and never overwrites one; `check` reads one. The path is
//! absolute (IG-6). The RPC still carries the string.
//!
//! Disclosure warnings mirror the contract's DISCLOSURE SEMANTICS
//! block: an OUTBOUND tx proof carries the raw per-tx key (tx-wide
//! disclosure; any holder can re-sign a fresh proof for the same tx),
//! and a reserve proof publishes the key images of live outputs (a
//! permanent spend-detection beacon for anyone who ever sees the
//! string). The CLI is the last surface before the user shares the
//! artifact, so the warnings print at generation time, through
//! [`Presentation::disclose`](crate::outcome::Presentation::disclose):
//! with the human proof on stdout, and on stderr when stdout is the
//! JSON transcript. They are not narration, so a script still prints them.

use std::io::{BufRead as _, Write as _};
use std::path::Path;

use serde_json::{json, Value};
use shekyl_wallet_rpc::proofs::{ProofKind, ProofText};

use super::{format_amount, format_amount_str, opt_amount, require_open};
use crate::outcome::{failed, CommandResult};
use crate::rpc_client::RpcSession;

/// Generate a proof into `path`. The file is created first, readable by
/// this account alone, so an existing path is refused before anything is
/// generated; a failed generation removes the empty file. The reply keeps
/// every field but the proof, and names the file.
fn prove_into(
    rpc: &RpcSession,
    path: &Path,
    method: &str,
    params: Value,
    failure: &str,
) -> CommandResult {
    let mut file = match super::scripted::open_owner_only_excl(path, "proof file") {
        Ok(file) => file,
        Err(e) => return failed(e.to_string()),
    };
    let reply = match rpc.call(method, params) {
        Ok(reply) => reply,
        Err(e) => {
            drop(file);
            let failure = format!("{failure}{}", discard(path));
            return Err(rpc.report(&failure, &e));
        }
    };
    let mut reply = reply;
    let Some(Value::String(proof)) = reply.as_object_mut().and_then(|o| o.remove("proof")) else {
        drop(file);
        return failed(format!(
            "{failure}: the server's reply carries no proof{}",
            discard(path)
        ));
    };
    let written = file
        .write_all(proof.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all());
    if let Err(e) = written {
        drop(file);
        return failed(format!(
            "{failure}: cannot write the proof to {}: {e}{}",
            path.display(),
            discard(path)
        ));
    }
    if let Some(object) = reply.as_object_mut() {
        object.insert("path".to_owned(), json!(path.display().to_string()));
    }
    Ok(reply)
}

/// Remove a proof file this command created and could not fill. Returns
/// nothing when it is gone, and otherwise a clause for the failure's
/// message naming the file left behind: it is empty, no check reads it
/// as a proof, and the next `prove` to that path is refused until it is
/// removed.
fn discard(path: &Path) -> String {
    match std::fs::remove_file(path) {
        Ok(()) => String::new(),
        Err(e) => format!(
            " (the empty file {} could not be removed: {e})",
            path.display()
        ),
    }
}

/// Read the proof of `kind` in `path` through the one proof reader
/// ([`ProofText`]): its whitespace dropped, its prefix checked, held to
/// the largest proof of the kind. That ceiling is derived so the check
/// request fits the wallet RPC's body limit with the longest address and
/// the longest message beside it, counting the proof as the reader yields
/// it, with no whitespace.
///
/// A proof may arrive hard-wrapped. The file streams through the reader,
/// so what is held is bounded by the characters kept, not by the file's
/// size, and the string sent is the canonical one.
fn read_proof(path: &Path, kind: ProofKind) -> Result<String, crate::outcome::CommandFailed> {
    let refuse = |why: String| {
        crate::outcome::refusal(format!(
            "cannot read the proof file {}: {why}",
            path.display()
        ))
    };
    let file = std::fs::File::open(path).map_err(|e| refuse(e.to_string()))?;
    let mut reader = std::io::BufReader::new(file);
    let mut text = ProofText::new(kind);
    loop {
        let chunk = match reader.fill_buf() {
            Ok(chunk) => chunk,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(refuse(e.to_string())),
        };
        if chunk.is_empty() {
            break;
        }
        let read = chunk.len();
        text.push(chunk).map_err(|e| refuse(e.to_string()))?;
        reader.consume(read);
    }
    text.finish().map_err(|e| refuse(e.to_string()))
}

// ── Generation (open wallet required) ────────────────────────────────

pub fn cmd_get_tx_proof(
    rpc: &RpcSession,
    txid: &str,
    address: &str,
    path: &Path,
    message: Option<&str>,
) -> CommandResult {
    require_open(rpc)?;
    prove_into(
        rpc,
        path,
        "get_tx_proof",
        json!({
            "txid": txid,
            "address": address,
            "message": message.unwrap_or(""),
        }),
        "Failed to generate tx proof",
    )
}

const OUTBOUND_TX_PROOF_DISCLOSURE: &str = "\
Warning: an OUTBOUND proof reveals this transaction's key. Any \
holder of the string can verify every output of the transaction \
and re-sign a proof for it under a new message. Share it only \
with the intended verifier.";

const INBOUND_TX_PROOF_DISCLOSURE: &str = "\
Note: an INBOUND proof reveals the amounts of your received \
outputs in this transaction to whoever holds the string.";

/// The sharing warning for a generated payment proof, when the direction
/// is one the contract defines. The human formatter does not print this:
/// [`crate::outcome::present`] skips formatters in JSON mode, and the
/// warning has to reach that mode too.
pub(crate) fn tx_proof_disclosure(val: &Value) -> Option<&'static str> {
    match val.get("direction").and_then(|v| v.as_str()) {
        Some("OUTBOUND") => Some(OUTBOUND_TX_PROOF_DISCLOSURE),
        Some("INBOUND") => Some(INBOUND_TX_PROOF_DISCLOSURE),
        _ => None,
    }
}

pub(crate) fn show_tx_proof(val: &Value) {
    let direction = val.get("direction").and_then(|v| v.as_str()).unwrap_or("?");
    crate::out_line!("Direction: {direction}");
    show_saved(val);
}

/// The line naming the file a proof was written to.
fn show_saved(val: &Value) {
    let path = val.get("path").and_then(|v| v.as_str()).unwrap_or("?");
    crate::out_line!("The proof is in {path}, readable by this account alone.");
}

pub fn cmd_get_reserve_proof(
    rpc: &RpcSession,
    amount: Option<u64>,
    path: &Path,
    message: Option<&str>,
) -> CommandResult {
    require_open(rpc)?;
    // Echo the parse-time binding before generating anything. The
    // `[amount] [message...]` grammar reads an amount-shaped first token as
    // the proof bound, so `get_reserve_proof 2026 budget review` proves
    // 2026 SKL with message "budget review" — not the full balance with
    // message "2026 budget review". Showing the bound amount and the exact
    // challenge message here makes a misbind visible at generation time; at
    // check time it would only surface as an inexplicable BAD proof
    // (rule 82).
    let binding = describe_reserve_binding(amount, message);
    let mut params = json!({ "message": message.unwrap_or("") });
    if let Some(a) = amount {
        params["amount"] = Value::String(a.to_string());
    }
    let mut val = prove_into(
        rpc,
        path,
        "get_reserve_proof",
        params,
        "Failed to generate reserve proof",
    )?;
    if let Some(object) = val.as_object_mut() {
        object.insert("binding".to_owned(), json!(binding));
    }
    Ok(val)
}

pub(crate) fn show_reserve_proof(val: &Value) {
    if let Some(binding) = val.get("binding").and_then(|v| v.as_str()) {
        crate::out_line!("{binding}");
    }
    let total = opt_amount(val, "total");
    let count = val.get("output_count").and_then(Value::as_u64).unwrap_or(0);
    crate::out_line!("Proved reserve: {total} SKL across {count} output(s)");
    show_saved(val);
}

/// Sharing warning for a generated reserve proof. Same channel as
/// [`tx_proof_disclosure`]: not part of the JSON result, and not skipped
/// when the transcript is a script.
pub(crate) const RESERVE_PROOF_DISCLOSURE: &str = "\
Warning: a reserve proof reveals the amounts AND key images of the \
proven outputs. Anyone who ever sees this string can detect the exact \
moment each proven output is spent, forever. Share it only with the \
intended verifier, and prefer an amount-bounded proof \
(\"prove reserve <amount>\") over proving the full balance.";

// ── Verification (wallet-less) ───────────────────────────────────────

pub fn cmd_check_tx_proof(
    rpc: &RpcSession,
    txid: &str,
    address: &str,
    path: &Path,
    message: Option<&str>,
) -> CommandResult {
    let proof = read_proof(path, ProofKind::Tx)?;
    let result = rpc.call(
        "check_tx_proof",
        json!({
            "txid": txid,
            "address": address,
            "proof": proof,
            "message": message.unwrap_or(""),
        }),
    );
    match result {
        Ok(val) => Ok(val),
        Err(e) => Err(rpc.report("Failed to check tx proof", &e)),
    }
}

pub(crate) fn show_tx_check(val: &Value) {
    let valid = val.get("valid").and_then(Value::as_bool).unwrap_or(false);
    if !valid {
        crate::out_line!("BAD proof: the proof does NOT verify for this txid/address/message.");
        return;
    }
    let direction = val.get("direction").and_then(|v| v.as_str()).unwrap_or("?");
    crate::out_line!("Good proof ({direction}).");
    crate::out_line!(
        "Received by the address: {} SKL",
        opt_amount(val, "received")
    );
    if let Some(outputs) = val.get("outputs").and_then(|v| v.as_array()) {
        for out in outputs {
            let idx = out.get("output_index").and_then(Value::as_u64).unwrap_or(0);
            crate::out_line!("  output {idx}: {} SKL", opt_amount(out, "amount"));
        }
    }
    print_confirmations(val);
}

pub fn cmd_check_reserve_proof(
    rpc: &RpcSession,
    address: &str,
    path: &Path,
    message: Option<&str>,
) -> CommandResult {
    let proof = read_proof(path, ProofKind::Reserve)?;
    let result = rpc.call(
        "check_reserve_proof",
        json!({
            "address": address,
            "proof": proof,
            "message": message.unwrap_or(""),
        }),
    );
    match result {
        Ok(val) => Ok(val),
        Err(e) => Err(rpc.report("Failed to check reserve proof", &e)),
    }
}

pub(crate) fn show_reserve_check(val: &Value) {
    let valid = val.get("valid").and_then(Value::as_bool).unwrap_or(false);
    if !valid {
        crate::out_line!("BAD proof: the proof does NOT verify for this address/message.");
        return;
    }
    let count = val.get("output_count").and_then(Value::as_u64).unwrap_or(0);
    crate::out_line!("Good proof ({count} output(s)).");
    crate::out_line!("Total proven:  {} SKL", opt_amount(val, "total"));
    crate::out_line!("Since spent:   {} SKL", opt_amount(val, "spent"));
    if let (Some(total), Some(spent)) = (raw_amount(val, "total"), raw_amount(val, "spent")) {
        if let Some(live) = total.checked_sub(spent) {
            crate::out_line!(
                "Live reserve:  {} SKL",
                format_amount_str(&live.to_string())
            );
        }
    }
}

// ── Helpers ──────────────────────────────────────────────────────────

/// Render the parse-time binding of a `get_reserve_proof` invocation: the
/// amount bound ("the full balance" when unbounded) and the exact challenge
/// message the verifier must supply ("(none)" when empty — shown explicitly
/// so an accidentally-consumed message word is visible, not invisible).
fn describe_reserve_binding(amount: Option<u64>, message: Option<&str>) -> String {
    let bound = match amount {
        Some(a) => format!("{} SKL", format_amount(a)),
        None => "the full balance".to_owned(),
    };
    let msg = match message {
        Some(m) => format!("{m:?}"),
        None => "(none)".to_owned(),
    };
    format!("Proving: {bound}; challenge message: {msg}")
}

/// Read an `AtomicUnits` decimal-string field back as raw units.
fn raw_amount(v: &Value, key: &str) -> Option<u64> {
    v.get(key)?.as_str()?.parse::<u64>().ok()
}

/// Print the confirmation state of a checked tx proof (contract pin:
/// tip block = 1 confirmation; 0 = pool-only).
fn print_confirmations(val: &Value) {
    let in_pool = val
        .get("in_pool")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if in_pool {
        crate::out_line!("The transaction is in the pool (0 confirmations).");
    } else if let Some(c) = val.get("confirmations").and_then(serde_json::Value::as_u64) {
        crate::out_line!("Confirmations: {c}");
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use shekyl_engine_core::engine::proofs::{RESERVE_PROOF_ARMOR, TX_PROOF_ARMOR};
    use shekyl_wallet_rpc::proofs::{
        ProofKind, ProofText, MAX_RESERVE_PROOF_CHARS, MAX_TX_PROOF_CHARS,
    };

    use super::{describe_reserve_binding, read_proof, tx_proof_disclosure};

    /// A file holding `text`, in a directory the test owns.
    fn proof_file(dir: &tempfile::TempDir, name: &str, text: &str) -> std::path::PathBuf {
        let path = dir.path().join(name);
        std::fs::write(&path, text).expect("the proof file");
        path
    }

    /// `text` hard-wrapped every `line` characters, as a mail client or an
    /// editor would.
    fn wrapped(text: &str, line: usize) -> String {
        let mut out = String::new();
        for part in text.as_bytes().chunks(line) {
            out.push_str(std::str::from_utf8(part).expect("ASCII"));
            out.push_str("\r\n");
        }
        out
    }

    /// The largest reserve proof hard-wrapped. The ceiling is the armor's,
    /// which is under the wallet RPC's body limit, so the unwrapped string
    /// still fits the request. One character more is refused. A payment
    /// proof's ceiling is its own, and smaller.
    #[test]
    fn a_wrapped_proof_at_the_armor_ceiling_is_read_unwrapped() {
        let ceiling = MAX_RESERVE_PROOF_CHARS;
        assert!(
            ceiling < shekyl_wallet_rpc::server::DEFAULT_BODY_LIMIT,
            "the largest proof has to leave room for the request around it"
        );
        assert!(MAX_TX_PROOF_CHARS < ceiling);
        let dir = tempfile::tempdir().expect("a temporary directory");
        let of_length =
            |prefix: &str, chars: usize| format!("{prefix}{}", "A".repeat(chars - prefix.len()));

        let at = of_length(RESERVE_PROOF_ARMOR.prefix(), ceiling);
        let file = wrapped(&at, 76);
        assert!(
            file.len() > ceiling,
            "the wrapped file must exceed the armor ceiling"
        );
        let read = read_proof(&proof_file(&dir, "at", &file), ProofKind::Reserve)
            .expect("a wrapped proof at the ceiling is read");
        assert!(read == at, "the proof is read without its whitespace");

        let over = of_length(RESERVE_PROOF_ARMOR.prefix(), ceiling + 1);
        let refused = read_proof(
            &proof_file(&dir, "over", &wrapped(&over, 76)),
            ProofKind::Reserve,
        )
        .expect_err("one character over is refused");
        assert!(
            refused.message.contains(&format!("{ceiling} characters")),
            "{}",
            refused.message
        );

        let tx_over = of_length(TX_PROOF_ARMOR.prefix(), MAX_TX_PROOF_CHARS + 1);
        assert!(
            read_proof(&proof_file(&dir, "tx", &tx_over), ProofKind::Tx).is_err(),
            "a payment proof is held to its own ceiling"
        );
    }

    /// The CLI's file reader and the server's decode read one whitespace
    /// definition through one function: for every placement of every
    /// space, the file reads as the string decodes, and what the file
    /// yields decodes. A CRLF across the file buffer's edge reads as one
    /// anywhere else does. Red edit: trim the file's text as `str::trim`
    /// does before the reader sees it.
    #[test]
    fn the_file_reader_and_decode_agree_on_every_space() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let proof = TX_PROOF_ARMOR.encode(&[7u8; 200]).expect("a payment proof");
        let at = TX_PROOF_ARMOR.prefix().len() + 50;
        let (head, tail) = proof.split_at(at);
        const MARK: &str = "\u{feff}";
        let spaces = [
            " ", "\t", "\n", "\r\n", "\x0c", "\x0b", "\u{a0}", "\u{2003}", "\u{3000}", MARK,
        ];
        for space in spaces {
            for (n, placed) in [
                format!("{space}{proof}"),
                format!("{proof}{space}"),
                format!("{head}{space}{tail}"),
            ]
            .into_iter()
            .enumerate()
            {
                // What the server does with what the CLI sends, against
                // what it does with the string itself.
                let via_file =
                    read_proof(&proof_file(&dir, &format!("p{n}"), &placed), ProofKind::Tx)
                        .ok()
                        .filter(|sent| TX_PROOF_ARMOR.decode(sent).is_ok());
                let decoded = TX_PROOF_ARMOR.decode(&placed);
                assert_eq!(via_file.is_some(), decoded.is_ok(), "{placed:?}");
                assert_eq!(
                    via_file.is_some(),
                    space.bytes().all(|b| b.is_ascii_whitespace()) || (space == MARK && n == 0),
                    "ASCII whitespace is dropped, and a byte-order mark that opens the file; \
                     any other space is refused: {placed:?}"
                );
                if let Some(sent) = via_file {
                    assert_eq!(sent, proof, "{placed:?}");
                }
            }
        }

        // A reserve proof long enough to cross the reader's buffer, with a
        // CRLF astride the buffer's edge.
        let long = RESERVE_PROOF_ARMOR
            .encode(&vec![9u8; 20_000])
            .expect("a reserve proof");
        let edge = 8 * 1024 - 1;
        let astride = format!("{}\r\n{}", &long[..edge], &long[edge..]);
        let read = read_proof(&proof_file(&dir, "edge", &astride), ProofKind::Reserve)
            .expect("a CRLF across the buffer's edge is whitespace");
        assert_eq!(read, long);
        let mut one = ProofText::new(ProofKind::Reserve);
        one.push(astride.as_bytes()).expect("one chunk");
        assert_eq!(one.finish().expect("the canonical form"), long);
    }

    /// A proof of the other kind is refused by its prefix while the file
    /// streams, with the words the server would give.
    #[test]
    fn a_file_of_the_other_kind_is_refused_by_its_prefix() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let reserve = RESERVE_PROOF_ARMOR
            .encode(&[1, 2, 3])
            .expect("a reserve proof");
        let refused = read_proof(&proof_file(&dir, "r", &reserve), ProofKind::Tx)
            .expect_err("a reserve proof is not a payment proof");
        assert!(
            refused
                .message
                .contains("this is a reserve proof, not a payment proof"),
            "{}",
            refused.message
        );
    }

    #[test]
    fn payment_proof_disclosure_follows_direction() {
        assert!(tx_proof_disclosure(&json!({"direction": "OUTBOUND"}))
            .expect("outbound")
            .contains("transaction's key"));
        assert!(tx_proof_disclosure(&json!({"direction": "INBOUND"}))
            .expect("inbound")
            .contains("amounts"));
        assert!(tx_proof_disclosure(&json!({"direction": "OTHER"})).is_none());
        assert!(tx_proof_disclosure(&json!({})).is_none());
    }

    /// The generation-time echo names both bindings explicitly: an unbounded
    /// proof says "the full balance" (never a blank), and an empty challenge
    /// message says "(none)" — so a first message word silently consumed as
    /// the amount (`get_reserve_proof 2026 budget review`) is visible before
    /// the proof string is ever shared (rule 82).
    #[test]
    fn reserve_binding_echo_names_amount_and_message_explicitly() {
        assert_eq!(
            describe_reserve_binding(None, None),
            "Proving: the full balance; challenge message: (none)"
        );
        assert_eq!(
            describe_reserve_binding(None, Some("quarterly audit")),
            "Proving: the full balance; challenge message: \"quarterly audit\""
        );
        // The numeric-first-token misbind case: the echo shows 2026 SKL as
        // the bound and only "budget review" as the message.
        assert_eq!(
            describe_reserve_binding(Some(2_026_000_000_000), Some("budget review")),
            "Proving: 2026.000000000 SKL; challenge message: \"budget review\""
        );
        assert_eq!(
            describe_reserve_binding(Some(2_500_000_000), None),
            "Proving: 2.500000000 SKL; challenge message: (none)"
        );
    }
}
