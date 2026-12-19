// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The CLI's wait on the wallet's sync leg.
//!
//! A command that the server refuses as behind catches up through `refresh`.
//! While that wait runs, this reads `get_height` on a second connection and
//! says the wallet's progress on standard error, so standard output keeps
//! the one result. A stop during the wait is the user's, and the line says so.

use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::Duration;

use serde_json::{json, Value};
use shekyl_units::AtomicUnits;
use shekyl_wallet_rpc::WalletRpcErrorCode;

use super::{exchange_over, wire, Dial, RpcError, Wait};

/// How often a wait reads the wallet's progress.
pub(super) const PROGRESS_PERIOD: Duration = Duration::from_secs(2);

/// What a wait says when the user's own stop ended it: nothing failed, and
/// nothing the wallet scanned is lost.
pub(super) const STOPPED_AT_REQUEST: &str =
    "Stopped at your request. The wallet is closing and saved; it \
     keeps every block it finished scanning, and the next refresh continues from there.";

/// What the progress lines say when the wallet's progress cannot be read.
/// The wait itself goes on.
const PROGRESS_UNREAD: &str =
    "progress cannot be read from the wallet server; still waiting for the wallet to catch up.";

/// The line a failed call reports: `context` and the server's text, or
/// [`STOPPED_AT_REQUEST`] when the session's own stop ended a wait on the
/// leg (`stopped`, and the server's `-29204`).
pub(super) fn failure_text(stopped: bool, context: &str, err: &RpcError) -> String {
    if stopped && err.code() == Some(wire(WalletRpcErrorCode::RefreshCancelled)) {
        STOPPED_AT_REQUEST.to_owned()
    } else if let Some((required, shortfall)) = funds_short(err) {
        format!(
            "{context}: {err}. It needs {required} SKL in all, {shortfall} SKL more than is \
             available."
        )
    } else {
        format!("{context}: {err}")
    }
}

/// What a `-29101` needs and how far the balance falls short, when it says.
fn funds_short(err: &RpcError) -> Option<(String, String)> {
    let RpcError::Rpc {
        data: Some(data), ..
    } = err
    else {
        return None;
    };
    if err.code() != Some(wire(WalletRpcErrorCode::InsufficientFunds)) {
        return None;
    }
    let skl = |name: &str| {
        let atomic = data.get(name)?.as_str()?.parse().ok()?;
        Some(AtomicUnits::from_raw(atomic).to_skl_string())
    };
    Some((skl("required")?, skl("shortfall")?))
}

/// Say the wallet's progress on standard error until `done` closes: every
/// [`PROGRESS_PERIOD`], `get_height` on a connection of its own, and a line
/// when the wallet's or the node's block moved. The first time progress
/// cannot be read, one line says so; the wait's own answer still says what
/// went wrong.
pub(super) fn show_progress(dial: Dial, doing: &str, done: &Receiver<()>) {
    let Ok(transport) = dial.open() else {
        crate::err_line!("{doing}: {PROGRESS_UNREAD}");
        return;
    };
    let mut shown = None;
    let mut unread_said = false;
    let mut id = 0_u64;
    while let Err(RecvTimeoutError::Timeout) = done.recv_timeout(PROGRESS_PERIOD) {
        id = id.wrapping_add(1);
        let Ok(heights) = exchange_over(&transport, id, "get_height", &json!({}), Wait::Bounded)
        else {
            // Said once: the wait goes on, and its outcome is still the
            // call's, but a user watching for progress learns why none comes.
            if !unread_said {
                unread_said = true;
                crate::err_line!("{doing}: {PROGRESS_UNREAD}");
            }
            continue;
        };
        let wallet = heights.get("wallet_height").and_then(Value::as_u64);
        let node = heights.get("daemon_height").and_then(Value::as_u64);
        if shown == Some((wallet, node)) {
            continue;
        }
        shown = Some((wallet, node));
        crate::err_line!("{}", progress_line(doing, wallet, node));
    }
}

/// The gap a `-29228 WALLET_BEHIND` refusal names, when `outcome` is one.
/// A refusal without its `data` counts as the widest gap, so the catch-up
/// runs once and a second such refusal ends the call.
pub(super) fn blocks_behind(outcome: &Result<Value, RpcError>) -> Option<u64> {
    match outcome {
        Err(RpcError::Rpc { code, data, .. })
            if *code == wire(WalletRpcErrorCode::WalletBehind) =>
        {
            Some(
                data.as_ref()
                    .and_then(|data| data.get("blocks_behind"))
                    .and_then(Value::as_u64)
                    .unwrap_or(u64::MAX),
            )
        }
        _ => None,
    }
}

/// One progress line: the block the wallet has reached, and the daemon's.
fn progress_line(doing: &str, wallet: Option<u64>, node: Option<u64>) -> String {
    let wallet = crate::display::block_of_count_text(wallet.unwrap_or(0), "nothing scanned yet");
    match node {
        Some(node) => format!(
            "{doing}: synced to block {wallet}; the daemon is at block {}.",
            crate::display::block_of_count_text(node, "nothing yet")
        ),
        None => format!("{doing}: synced to block {wallet}."),
    }
}
