// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Transfer commands over the native RPC surface (WI-RPC-2a).
//!
//! The send flow follows the wallet-RPC three-phase contract:
//! `build_pending_tx` (funds reserved) → CLI-side confirmation showing the
//! actual fee → `submit_pending_tx` on an explicit "yes", or
//! `discard_pending_tx` on anything else. Confirmation lives here, not in
//! the server (rewrite-plan pin: the RPC surface is UI-free).

use serde_json::{json, Value};
use shekyl_rpc_types::operator::{Command, TXID};

use crate::reply::Replies;
use shekyl_wallet_rpc::types::{SubmitPendingTxResult, SubmitVerdictView};
use shekyl_wallet_rpc::WalletRpcErrorCode;

use super::{format_amount, format_amount_str, require_open};
use crate::outcome::CommandResult;
use crate::rpc_client::{RpcError, RpcSession};

/// The handle fields of a `build_pending_tx`-shaped success (`transfer`'s
/// contract shape) that the confirm/submit flow needs.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct BuiltPendingTx {
    pub id: String,
    pub seen_gen: i64,
    /// The actual fee, already rendered as SKL for the confirmation print.
    pub fee_skl: String,
}

/// Why a build-phase response could not be used, split by the axis that
/// decides the abort path: whether a live reservation id was recovered.
///
/// Typed rather than folded into a bare `None` so the discard-on-malformed
/// contract is carried by the signature: a malformed response that names a
/// `pending_tx_id` holds a **live server-side reservation**, and the caller
/// cannot reach the id without going through the arm that says so.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MalformedBuild {
    /// No `pending_tx_id` — there is no handle to discard with. The
    /// contract guarantees the field, so its absence is a genuine protocol
    /// error, not an abort-with-cleanup situation.
    NoId,
    /// A reservation id was recovered but a required field is missing. The
    /// reservation is live: it MUST be discarded, or the reserved outputs
    /// stay unspendable until the wallet is closed and reopened.
    Discardable {
        /// The live reservation to release.
        id: String,
        /// Which contractual field was missing (for the operator line).
        missing: &'static str,
    },
}

/// Parse the [`BuiltPendingTx`] fields from a build-phase response — the
/// pure half of [`take_built_pending_tx`], split out so the never-default
/// contract is unit-testable without a live session.
///
/// `content_gen` and `fee` are contractually required. Do NOT default them:
/// a defaulted `seen_gen` guarantees a CONTENT_GEN_MISMATCH on submit
/// (leaving the reservation live), and a missing fee would ask the user to
/// confirm a send without its real cost.
pub(crate) fn parse_built_pending_tx(built: &Value) -> Result<BuiltPendingTx, MalformedBuild> {
    let id = built
        .get("pending_tx_id")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .ok_or(MalformedBuild::NoId)?;
    let Some(seen_gen) = built.get("content_gen").and_then(serde_json::Value::as_i64) else {
        return Err(MalformedBuild::Discardable {
            id,
            missing: "content_gen",
        });
    };
    let Some(fee_skl) = built
        .get("fee")
        .and_then(|v| v.as_str())
        .map(format_amount_str)
    else {
        return Err(MalformedBuild::Discardable { id, missing: "fee" });
    };
    Ok(BuiltPendingTx {
        id,
        seen_gen,
        fee_skl,
    })
}

/// Extract the [`BuiltPendingTx`] fields from a build-phase response,
/// releasing the reservation on the malformed-with-id abort path
/// (see [`MalformedBuild`] — the build succeeded, so the server holds a
/// funds reservation keyed by `pending_tx_id`, and every abort from here
/// must release it).
pub(crate) fn take_built_pending_tx(
    rpc: &RpcSession,
    built: &Value,
) -> Result<BuiltPendingTx, crate::outcome::CommandFailed> {
    match parse_built_pending_tx(built) {
        Ok(built) => Ok(built),
        Err(MalformedBuild::NoId) => Err(crate::outcome::refusal(
            "Malformed build response (missing pending_tx_id).",
        )),
        Err(MalformedBuild::Discardable { id, missing }) => {
            discard_reservation(rpc, &id);
            Err(crate::outcome::refusal(format!(
                "Malformed build response (missing {missing})."
            )))
        }
    }
}

/// Release a reservation the user declined, with a "nothing was sent" line.
/// Release a reservation the operator declined.
///
/// The caller's refusal already says nothing was sent. This does not return
/// a success value: the command's result is that refusal. A discard that
/// itself fails is the result instead, because the funds are still reserved.
pub(crate) fn discard_declined(
    rpc: &RpcSession,
    built: &BuiltPendingTx,
) -> Result<(), crate::outcome::CommandFailed> {
    match rpc.call("discard_pending_tx", json!({ "pending_tx_id": built.id })) {
        Ok(_) => Ok(()),
        Err(e) => Err(rpc.report("Failed to discard pending transaction", &e)),
    }
}

/// Submit a confirmed pending transaction and render the verdict. On a
/// failed submit the reservation is released so the user's spendable
/// balance is not silently tied up.
pub(crate) fn submit_pending(rpc: &RpcSession, built: &BuiltPendingTx) -> CommandResult {
    match rpc.call(
        "submit_pending_tx",
        json!({ "pending_tx_id": built.id, "seen_gen": built.seen_gen }),
    ) {
        // Decoded through the server's own result type, not a second copy of
        // the verdict vocabulary: `SubmitVerdictView` owns the wire strings,
        // and matching it exhaustively means a new verdict arm fails this
        // build instead of silently rendering as a plain submit.
        Ok(val) => Ok(val),
        Err(e) => {
            let reported = report_refusal(rpc, "Failed to submit transaction", &e);
            // The failed submit left the reservation live; release it so the
            // user's spendable balance is not silently tied up.
            discard_reservation(rpc, &built.id);
            Err(reported)
        }
    }
}

pub fn cmd_transfer(
    rpc: &RpcSession,
    presentation: &crate::outcome::Presentation,
    amount: u64,
    dest: &str,
    priority: crate::resolve::FeePriority,
    yes: bool,
) -> CommandResult {
    require_open(rpc)?;

    let response = match rpc.call(
        "build_pending_tx",
        json!({
            "recipients": [{ "address": dest, "amount": amount.to_string() }],
            "priority": priority.name(),
        }),
    ) {
        Ok(v) => v,
        Err(e) => {
            return Err(rpc.report("Failed to build transaction", &e));
        }
    };
    let built = take_built_pending_tx(rpc, &response)?;

    presentation.say("Transaction summary:");
    presentation.say(format!("  To:     {dest}"));
    presentation.say(format!("  Amount: {} SKL", format_amount(amount)));
    presentation.say(format!("  Fee:    {} SKL", built.fee_skl));

    if let Err(error) = super::confirm_money(presentation, "Send this transaction?", "send", yes) {
        discard_declined(rpc, &built)?;
        return Err(error);
    }

    submit_pending(rpc, &built)
}

/// Best-effort release of a `build_pending_tx` reservation on an abort path
/// (malformed response or failed submit). A failure to discard is surfaced,
/// since the reserved funds stay unspendable until the wallet is reopened.
fn discard_reservation(rpc: &RpcSession, pending_tx_id: &str) {
    if let Err(e) = rpc.call(
        "discard_pending_tx",
        json!({ "pending_tx_id": pending_tx_id }),
    ) {
        let reported = rpc.report(
            "Failed to release reserved funds (close and reopen the wallet if a \
             later send reports insufficient funds)",
            &e,
        );
        crate::err_line!("{}", reported.message);
    }
}

pub fn cmd_transfers(
    rpc: &RpcSession,
    incoming: bool,
    outgoing: bool,
    unmatched: bool,
) -> CommandResult {
    require_open(rpc)?;
    let mut params = json!({});
    if incoming || unmatched {
        params["direction"] = json!("INCOMING");
    } else if outgoing {
        params["direction"] = json!("OUTGOING");
    }
    if unmatched {
        params["attribution"] = json!("UNATTRIBUTED");
    }
    match rpc.call("get_transfers", params) {
        Ok(val) => Ok(val),
        Err(e) => Err(rpc.report("Failed to get transfers", &e)),
    }
}

pub(crate) fn show_transfers(val: &Value) {
    let transfers = val.get("transfers").and_then(|v| v.as_array());
    let Some(transfers) = transfers.filter(|a| !a.is_empty()) else {
        crate::out_line!("No transfers.");
        return;
    };
    crate::out_line!(
        "{:<10} {:<12} {:>16} {:>12} {:>8}  Id",
        "Direction",
        "State",
        "Amount",
        "Fee",
        "Block"
    );
    for t in transfers {
        print_transfer_row(t);
    }
}

pub(crate) fn show_submit(val: &Value, replies: &Replies) {
    match serde_json::from_value::<SubmitPendingTxResult>(val.clone()) {
        Ok(result) => {
            let tx_hash = result.tx_hash;
            match result.verdict {
                SubmitVerdictView::Accepted => crate::out_line!("Transaction submitted: {tx_hash}"),
                SubmitVerdictView::AlreadyInPool => crate::out_line!(
                    "Transaction already in the network's pool (an earlier submit went \
                     through): {tx_hash}"
                ),
                SubmitVerdictView::Queued => crate::out_line!(
                    "Transaction delivered; the node will judge it once it has caught up \
                     or has a free verifier, and the wallet collects its verdict: {tx_hash}"
                ),
                SubmitVerdictView::AlreadyInChain => match result.confirmed_height {
                    Some(h) => crate::out_line!(
                        "Transaction already confirmed on chain (at block {h}): \
                         {tx_hash}"
                    ),
                    None => crate::out_line!("Transaction already confirmed on chain: {tx_hash}"),
                },
            }
            if !result.verdict_saved {
                crate::err_line!(
                    "Warning: the send went out and stands, but the wallet could not save \
                     the daemon's answer (see the wallet log). The next save writes it; if \
                     the wallet stops first, `{}` lists this send when it reopens.",
                    replies.command(Command::TxAlarm)
                );
            }
        }
        Err(_) => {
            let tx_hash = val.get("tx_hash").and_then(|v| v.as_str()).unwrap_or("?");
            crate::out_line!("Transaction submitted (verdict not recognized): {tx_hash}");
        }
    }
}

/// The transaction id a row is listed under.
///
/// `tx show`, `tx note` and `tx abandon` take this id. It is the transaction
/// hash, not the wallet's per-output transfer id.
pub(crate) fn listed_tx_id(t: &Value) -> &str {
    t.get("tx_hash").and_then(Value::as_str).unwrap_or("?")
}

/// One history row.
///
/// A single send produces several rows sharing one TxID — the OUTGOING
/// journal row plus the receive-side rows for its change and for the
/// inputs it consumed — so the fee is rendered per row rather than
/// folded into the amount: a user reconciling the table needs the
/// amount and the cost to be separately visible, not summed for them.
/// A row that was never mined has no height, and prints `—` rather than
/// a block number it does not have.
fn print_transfer_row(t: &Value) {
    let s = |name: &str| t.get(name).and_then(|v| v.as_str()).unwrap_or("?");
    let direction = s("direction");
    let state = s("state");
    let amount = format_amount_str(s("amount"));
    let fee = format_amount_str(s("fee"));
    let height = format_height(t);
    let id = listed_tx_id(t);
    crate::out_line!("{direction:<10} {state:<12} {amount:>16} {fee:>12} {height:>8}  {id}");
    // An UNSPENDABLE row (PL-D3 §6.2) carries why; print it beside the row
    // so the user sees the failure where the money is listed (rule 82).
    if let Some(reason) = t.get("unspendable_reason").and_then(|v| v.as_str()) {
        crate::out_line!(
            "{:<10} received but unspendable: {}",
            "",
            unspendable_reason_text(reason)
        );
    }
    // An outgoing send whose state word does not say what the user should
    // do prints that beside the row: a send that ended unpaid, and a send
    // the wallet can no longer judge (rule 82).
    if direction == "OUTGOING" {
        if let Some(text) = outgoing_outcome_text(state) {
            crate::out_line!("{:<10} {text}", "");
        }
    }
}

/// What an outgoing send's state means for its user when the word alone
/// does not say it: a send that is over without reaching the chain, and a
/// send the wallet can no longer judge. The wallet's row is the only place
/// a user learns it; a node keeps no record of a send it dropped
/// (shekyl-dev #46; Rick, 2026-12-23).
///
/// A `DROPPED` send ended one of three ways (the network refused its bytes
/// when they were offered again, another send spent one of its coins, or
/// its end date passed). In each, nothing the wallet held for it is held
/// any more, which is not the same as every coin it named being back: one
/// may have gone in the other send. So the text says none of the user's
/// balance is held for it, and leaves the balance to say what can be spent
/// (a coin the other send took is already gone from it). "Holds" alone
/// could be read as the coins, a reservation or a record.
///
/// An `UNWATCHED` send is not known to have ended. The wallet's ledger
/// holds none of the coins it spent, so the wallet cannot see whether it
/// was mined. The text gives no cause, because there are two (a rescan
/// from above those coins, a reorg that removed them). It never says the
/// recipient was not paid or to send again: a user told that may pay
/// twice.
pub(crate) fn outgoing_outcome_text(state: &str) -> Option<&'static str> {
    match state {
        "DROPPED" => Some(
            "this send never reached the chain and now never will. The recipient was not \
             paid by it, and none of your balance is held for it any more. Send it again if \
             you still mean to pay",
        ),
        "FAILED" => Some(
            "the network refused this send, so it never reached the chain. The recipient was \
             not paid by it, and none of your balance is held for it. Send it again if you \
             still mean to pay",
        ),
        "UNWATCHED" => Some(
            "this wallet can no longer see the coins this send spent, so it cannot tell whether \
             the send reached the chain. It may have paid the recipient. Ask the recipient \
             before you pay again. None of your balance is held for it",
        ),
        _ => None,
    }
}

/// Plain-language rendering of `unspendable_reason` (`PL-D3` §6.2). The
/// user is told what it means for them — the sender's transaction cannot
/// be spent from this wallet — not the protocol mechanism (rule 81).
pub(crate) fn unspendable_reason_text(reason: &str) -> String {
    match reason {
        "PQC_LEAF_MISMATCH" => "the sender's transaction published a leaf entry this wallet \
                                cannot open; this output can never be spent from here — \
                                contact the sender"
            .to_owned(),
        "PQC_LEAF_ENTRY_ABSENT" => "the sender's transaction carries no leaf entry for this \
                                    output; this output can never be spent from here — \
                                    contact the sender"
            .to_owned(),
        "MULTISIG_ENTRY_ABSENT" => "the sender's transaction paid this group without the \
                                    group's record; this output can never be spent from \
                                    here — contact the sender"
            .to_owned(),
        "MULTISIG_GROUP_SIZE" => "the sender's transaction names a different group than \
                                  this wallet; this output can never be spent from here — \
                                  contact the sender"
            .to_owned(),
        "MULTISIG_HASHES_UNDECRYPTABLE" => "the sender's transaction published a group record \
                                            this wallet cannot open; this output can never be \
                                            spent from here — contact the sender"
            .to_owned(),
        "MULTISIG_MEMBER_DECAP" => "this wallet cannot open its part of the sender's \
                                    transaction; this output can never be spent from here — \
                                    contact the sender"
            .to_owned(),
        "MULTISIG_MEMBER_KEY_HASH" => "the sender's transaction records a different key for \
                                       this wallet; this output can never be spent from here — \
                                       contact the sender"
            .to_owned(),
        "MULTISIG_DUPLICATE_KEY_HASH" => "the sender's transaction repeats a member of this \
                                          group; this output can never be spent from here — \
                                          contact the sender"
            .to_owned(),
        "MULTISIG_LEAF_MISMATCH" => "the sender's transaction published a record that does not \
                                     match this group; this output can never be spent from \
                                     here — contact the sender"
            .to_owned(),
        other => format!("unspendable ({other})"),
    }
}

/// Inclusion height, or `—` when the transaction is not on chain.
///
/// `block_height` is absent for a send that was never mined (PENDING /
/// FAILED / DROPPED / ABANDONED) and for one whose block the wallet does
/// not know (UNWATCHED). Printing `0` there would render a plausible block
/// number beside a send the wallet has not seen on chain.
pub(crate) fn format_height(t: &Value) -> String {
    t.get("block_height")
        .and_then(serde_json::Value::as_i64)
        .map_or_else(|| "—".to_owned(), |h| h.to_string())
}

/// `get_tx_note <txid>` — read the local note stored for a transaction
/// (SJ-DQ-7). An absent note is also the answer for a txid the wallet has
/// never seen: the note store carries no existence claim (contract pin), so
/// the copy must not imply "unknown transaction".
pub fn cmd_get_tx_note(rpc: &RpcSession, txid: &str) -> CommandResult {
    require_open(rpc)?;
    match rpc.call("get_tx_note", json!({ "tx_hash": txid })) {
        Ok(val) => Ok(val),
        Err(e) => Err(rpc.report("Failed to get the note", &e)),
    }
}

pub(crate) fn show_note(val: &Value) {
    match val.get("note").and_then(|v| v.as_str()) {
        Some(note) => crate::out_line!("{note}"),
        None => crate::out_line!("No note stored for this transaction."),
    }
}

/// `set_tx_note <txid> <note>` — attach a local note to a transaction
/// (SJ-DQ-7). The result echoes the note as stored, so what is printed is
/// the server's truth, not an assumption that the write took the input
/// verbatim.
pub fn cmd_set_tx_note(rpc: &RpcSession, txid: &str, note: &str) -> CommandResult {
    require_open(rpc)?;
    match rpc.call("set_tx_note", json!({ "tx_hash": txid, "note": note })) {
        Ok(val) => Ok(val),
        Err(e) => Err(rpc.report("Failed to set the note", &e)),
    }
}

pub(crate) fn show_note_stored(val: &Value) {
    match val.get("note").and_then(|v| v.as_str()) {
        Some(stored) => crate::out_line!("Note stored: {stored}"),
        // Unreachable through this CLI (the parser requires a non-empty
        // note), but the wire allows a clearing write — echo it honestly.
        None => crate::out_line!("Note cleared."),
    }
}

/// `abandon <txid>` — give up on a dispatched send (`abandon_tx`, PR-SJ-3 /
/// SJ-DQ-8).
///
/// The copy is careful about what abandoning does NOT do: input locks are
/// not released by intent — an abandoned-but-still-landable send keeps its
/// spent-input locks until confirmed-absent evidence releases them (the
/// self-link defence), and a late confirmation flips the row back to
/// CONFIRMED. Claiming "your funds are free again" here would be a lie the
/// user acts on.
pub fn cmd_abandon(rpc: &RpcSession, txid: &str) -> CommandResult {
    require_open(rpc)?;
    match rpc.call("abandon_tx", json!({ "tx_hash": txid })) {
        Ok(val) => Ok(val),
        Err(e) => Err(rpc.report("Failed to abandon the send", &e)),
    }
}

/// A submit or resend failure. A refusal by the node (`-29106`) says why
/// in the server's own message, and this adds what to do next.
fn report_refusal(rpc: &RpcSession, context: &str, e: &RpcError) -> crate::outcome::CommandFailed {
    let mut reported = rpc.report(context, e);
    if let Some(refused) = refusal_words(e) {
        reported.message = format!("{context}: {refused}");
    }
    reported
}

/// A `-29106`'s reason, as the server words it, and what to do next.
///
/// `ended` is present only on a resend. Absent means a submit: this
/// command discards the reservation, so nothing of the attempt remains.
/// `ended: false` means the resend left the send held, so the remedy must
/// not tell the user to build another payment while this one can still land.
fn refusal_words(e: &RpcError) -> Option<String> {
    let RpcError::Rpc {
        code,
        message,
        data: Some(data),
    } = e
    else {
        return None;
    };
    if *code != i64::from(WalletRpcErrorCode::SubmitRejected.as_i32()) {
        return None;
    }
    let cause = data.get("cause")?.as_str()?;
    let held = data.get("ended").and_then(Value::as_bool) == Some(false);
    Some(format!("{message}. {}", refusal_remedy(cause, held)))
}

/// What the user should do next. A held send is one a resend left in
/// progress (`ended: false`).
fn refusal_remedy(cause: &str, held: bool) -> &'static str {
    if held {
        match cause {
            "reference_too_recent" | "reference_not_found" => {
                "The wallet will offer this same transaction again once the node has caught \
                 up. Do not send this payment again yourself"
            }
            _ => {
                "This send is still in progress and its funds stay locked. Do not send this \
                 payment again"
            }
        }
    } else {
        match cause {
            "reference_too_recent" | "reference_not_found" => {
                "Nothing was sent. Wait until the node has caught up, then build the payment \
                 again"
            }
            "double_spend_conflict" => "Refresh and check your history before sending again",
            _ => "Build the payment again",
        }
    }
}

/// `tx alarm`: the held sends that need your decision (A19).
pub fn cmd_tx_alarm(rpc: &RpcSession) -> CommandResult {
    require_open(rpc)?;
    match rpc.call("tx_alarm", json!({})) {
        Ok(val) => Ok(val),
        Err(e) => Err(rpc.report("Failed to read the held sends", &e)),
    }
}

/// `tx resend <txid>`: resend a held send's saved bytes, by your decision.
pub fn cmd_tx_resend(rpc: &RpcSession, txid: &str) -> CommandResult {
    require_open(rpc)?;
    match rpc.call("tx_resend", json!({ "id": txid })) {
        Ok(val) => Ok(val),
        Err(e) => Err(report_refusal(rpc, "Failed to resend the send", &e)),
    }
}

pub(crate) fn show_tx_alarm(val: &Value, replies: &Replies) {
    let Some(sends) = val.as_array() else {
        crate::out_line!("(the wallet's answer was not a list)");
        return;
    };
    if sends.is_empty() {
        crate::out_line!("No sends need your decision.");
        return;
    }
    crate::out_line!("Sends that need your decision:");
    for send in sends {
        let id = send.get("id").and_then(Value::as_str).unwrap_or("?");
        let height = send
            .get("sent_height")
            .and_then(Value::as_i64)
            .unwrap_or(-1);
        let why = match send.get("alarm").and_then(Value::as_str).unwrap_or("") {
            "earlier-session" => {
                "sent before the wallet last stopped; its result was not seen since"
            }
            "overdue" => "the daemon has held it longer than it should",
            "untracked" => "the daemon has it but no record of publishing it",
            "published-past-lookback" => "published, and still not mined",
            "peerless" => "the daemon has no peers, so it cannot relay",
            "offline" => "the daemon is offline, so it relays nothing",
            "reference-stale" => "it can no longer be offered as built",
            "bytes-missing" => "the wallet has no saved copy to resend",
            _ => "(a reason this version does not know)",
        };
        crate::out_line!("  {id}  sent at height {height}: {why}");
    }
    crate::out_line!(
        "Resend one with `{}` (the same transaction, offered again), or give it up with `{}`.",
        replies.command(Command::TxResend { txid: TXID }),
        replies.command(Command::TxAbandon { txid: TXID })
    );
}

pub(crate) fn show_abandoned(_val: &Value) {
    crate::out_line!("Send abandoned: the wallet has given up on it.");
    crate::out_line!(
        "Its funds stay locked until the network is confirmed to have \
         dropped it — and if the network confirms it after all, the \
         send shows as confirmed again."
    );
}

#[cfg(test)]
mod tests {
    use super::{
        parse_built_pending_tx, refusal_words, MalformedBuild, RpcError, WalletRpcErrorCode,
    };

    /// A `-29106` as the server sends it.
    fn refused(message: &str, data: Value) -> RpcError {
        RpcError::Rpc {
            code: i64::from(WalletRpcErrorCode::SubmitRejected.as_i32()),
            message: message.to_owned(),
            data: Some(data),
        }
    }

    /// A refusal shows the server's reason and then what to do. Another
    /// failure that carries a cause keeps its own message: its remedy is
    /// not a refused payment's.
    #[test]
    fn a_refusal_shows_the_reason_and_what_to_do() {
        assert_eq!(
            refusal_words(&refused(
                "the reason",
                json!({"verdict": "rejected", "cause": "double_spend_conflict"})
            ))
            .as_deref(),
            Some("the reason. Refresh and check your history before sending again")
        );
        assert_eq!(
            refusal_words(&RpcError::Rpc {
                code: i64::from(WalletRpcErrorCode::SubmitLoopBreakerTripped.as_i32()),
                message: "sends are paused".to_owned(),
                data: Some(json!({"cause": "stale_root"})),
            }),
            None
        );
        assert_eq!(refusal_words(&RpcError::Transport("gone".into())), None);
    }

    /// A submit discards the reservation, so every refusal says to build
    /// again (after waiting, when the daemon has not reached the block).
    /// A resend that leaves the send held (`ended: false`) does not: a
    /// stale root stays locked, and a daemon that has not caught up gets
    /// the same transaction offered again by the wallet.
    #[test]
    fn a_held_resend_does_not_ask_for_a_second_payment() {
        let submit_stale = refusal_words(&refused(
            "the reason",
            json!({"verdict": "rejected", "cause": "stale_root"}),
        ))
        .expect("worded");
        assert!(
            submit_stale.contains("Build the payment again"),
            "{submit_stale}"
        );
        let held_stale = refusal_words(&refused(
            "the reason",
            json!({"verdict": "rejected", "cause": "stale_root", "ended": false}),
        ))
        .expect("worded");
        assert!(held_stale.contains("funds stay locked"), "{held_stale}");
        assert!(
            !held_stale.contains("Build the payment again"),
            "{held_stale}"
        );

        let submit_behind = refusal_words(&refused(
            "the reason",
            json!({"verdict": "rejected", "cause": "reference_too_recent"}),
        ))
        .expect("worded");
        assert!(
            submit_behind.contains("build the payment again"),
            "{submit_behind}"
        );
        let held_behind = refusal_words(&refused(
            "the reason",
            json!({"verdict": "rejected", "cause": "reference_too_recent", "ended": false}),
        ))
        .expect("worded");
        assert!(
            held_behind.contains("offer this same transaction again"),
            "{held_behind}"
        );
        assert!(
            !held_behind.contains("Build the payment again"),
            "{held_behind}"
        );
        let held_unknown = refusal_words(&refused(
            "the reason",
            json!({"verdict": "rejected", "cause": "reference_not_found", "ended": false}),
        ))
        .expect("worded");
        assert_eq!(held_behind, held_unknown);
    }
    use crate::resolve::FeePriority;
    use serde_json::{json, Value};

    /// The wire carries the tier's one name, lowercase (IG-Q52); an absent
    /// `--priority` is the tier set's default, `standard`.
    #[test]
    fn priority_flag_sends_the_tiers_name() {
        assert_eq!(FeePriority::Standard.name(), "standard");
        assert_eq!(FeePriority::Economy.name(), "economy");
        assert_eq!(FeePriority::High.name(), "high");
        assert_eq!(FeePriority::default(), FeePriority::Standard);
    }

    /// The never-default contract, whose violation is a fund-lock: a
    /// missing `content_gen` MUST refuse (a defaulted `seen_gen` guarantees
    /// CONTENT_GEN_MISMATCH on submit, leaving the reservation live), and
    /// the refusal MUST carry the reservation id so the abort path can
    /// release it — the `Discardable` arm is the type-level statement that
    /// there is a live reservation to clean up. `transfer` flows through
    /// this parse.
    #[test]
    fn missing_required_fields_refuse_with_the_discardable_id() {
        let missing_gen = json!({ "pending_tx_id": "42", "fee": "700" });
        assert_eq!(
            parse_built_pending_tx(&missing_gen),
            Err(MalformedBuild::Discardable {
                id: "42".into(),
                missing: "content_gen",
            })
        );

        let missing_fee = json!({ "pending_tx_id": "42", "content_gen": 3 });
        assert_eq!(
            parse_built_pending_tx(&missing_fee),
            Err(MalformedBuild::Discardable {
                id: "42".into(),
                missing: "fee",
            })
        );

        // No id ⇒ nothing to discard with — the one malformed arm that is
        // a protocol error rather than an abort-with-cleanup.
        let missing_id = json!({ "content_gen": 3, "fee": "700" });
        assert_eq!(
            parse_built_pending_tx(&missing_id),
            Err(MalformedBuild::NoId)
        );
    }

    /// The well-formed shape parses to exactly the contract fields —
    /// `seen_gen` is the response's `content_gen` verbatim (the value the
    /// submit echo must match) and the fee renders as SKL.
    #[test]
    fn well_formed_build_response_parses_exact_fields() {
        let built = json!({
            "pending_tx_id": "42",
            "content_gen": 7,
            "fee": "700000000",
            "built_at_height": 1234
        });
        let parsed = parse_built_pending_tx(&built).expect("well-formed");
        assert_eq!(parsed.id, "42");
        assert_eq!(parsed.seen_gen, 7);
        assert_eq!(parsed.fee_skl, "0.700000000");
    }

    /// Each persisted reason is told in the user's terms: the output cannot
    /// be spent from this wallet, and the sender is who to contact. The
    /// spelling is the RPC name; an unknown spelling stays visible rather
    /// than being folded into a known reason.
    #[test]
    fn unspendable_reasons_say_the_output_cannot_be_spent() {
        use super::unspendable_reason_text;
        for reason in [
            "PQC_LEAF_MISMATCH",
            "PQC_LEAF_ENTRY_ABSENT",
            "MULTISIG_ENTRY_ABSENT",
            "MULTISIG_GROUP_SIZE",
            "MULTISIG_HASHES_UNDECRYPTABLE",
            "MULTISIG_MEMBER_DECAP",
            "MULTISIG_MEMBER_KEY_HASH",
            "MULTISIG_DUPLICATE_KEY_HASH",
            "MULTISIG_LEAF_MISMATCH",
        ] {
            let text = unspendable_reason_text(reason);
            assert!(
                text.contains("can never be spent"),
                "{reason} should say the output cannot be spent: {text}"
            );
            assert!(
                text.contains("contact the sender"),
                "{reason} should name who to contact: {text}"
            );
        }
        assert_eq!(
            unspendable_reason_text("NOT_A_REASON"),
            "unspendable (NOT_A_REASON)"
        );
    }

    /// A send that ended without reaching the chain says so in the user's
    /// terms: it is over, the recipient was not paid, and sending it again
    /// is the user's to do. Every other state's word says enough on its own.
    /// Red edit: return `None` for `DROPPED`, the bare word the stressnet's
    /// four lost sends showed (shekyl-dev #46).
    #[test]
    fn a_send_that_ended_unmined_says_it_is_over_and_unpaid() {
        use super::outgoing_outcome_text;
        for state in ["DROPPED", "FAILED"] {
            let text =
                outgoing_outcome_text(state).unwrap_or_else(|| panic!("{state} says nothing"));
            for part in [
                "never reached the chain",
                "recipient was not paid",
                "none of your balance is held for it",
                "Send it again",
            ] {
                assert!(text.contains(part), "{state}: {part}: {text}");
            }
        }
        for state in ["PENDING", "CONFIRMED", "SPENT", "UNSPENDABLE", "ABANDONED"] {
            assert_eq!(outgoing_outcome_text(state), None, "{state}");
        }
    }

    /// A send the wallet can no longer judge never tells its user to pay
    /// again: it may have been mined. Red edit: give `UNWATCHED` the
    /// `DROPPED` text, and a user who follows it pays twice.
    #[test]
    fn a_send_out_of_view_says_to_ask_the_recipient_first() {
        use super::outgoing_outcome_text;
        let text = outgoing_outcome_text("UNWATCHED").expect("UNWATCHED says");
        for part in [
            "cannot tell whether the send reached the chain",
            "may have paid the recipient",
            "Ask the recipient before you pay again",
            "None of your balance is held for it",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
        for refuted in ["never reached the chain", "was not paid", "Send it again"] {
            assert!(!text.contains(refuted), "{refuted}: {text}");
        }
    }
}
