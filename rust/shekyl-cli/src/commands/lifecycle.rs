// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Wallet lifecycle commands over the native RPC surface (WI-RPC-2a):
//! create, open, close, restore, refresh, rescan, status, password.

use std::path::Path;

use shekyl_rpc_types::operator::{Command, NAME};

use crate::outcome::{failed, CommandResult, Presentation};
use serde_json::{json, Value};

use super::{read_password, require_closed, require_open};
use crate::reply::Replies;
use crate::rpc_client::{params, RpcError, RpcSession};
use shekyl_wallet_rpc::WalletRpcErrorCode;

/// Why a wallet is not made where its one-time seed backup cannot be
/// shown, and the command that makes one from files, as this run's
/// `replies` name it (IG-Q87).
fn seed_file_hint(replies: &Replies) -> String {
    format!(
        "Refusing to create a wallet whose one-time seed backup cannot be shown here.\n\
         For a script or for JSON output, use:\n  {}",
        replies.command(Command::WalletCreateFromFiles { name: NAME })
    )
}

const SEED_NOT_SHOWN: &str = "\
The output closed before the seed backup could be shown. \
The wallet was created, and its seed is shown only once. \
Delete the wallet and create it again where you can read the output.";

/// Create `filename`. The recovery words go to `mnemonic_file` when it is
/// set, and onto the screen when it is not. The password is
/// `wallet-password-file` when that is set, and otherwise the hidden prompt
/// with a confirmation. One policy for both destinations.
pub fn create_wallet(
    rpc: &RpcSession,
    presentation: &Presentation,
    source: Option<&super::scripted::PasswordSource>,
    filename: &str,
    mnemonic_file: Option<&Path>,
    replies: &Replies,
) -> CommandResult<super::scripted::CreatedWallet> {
    match mnemonic_file {
        Some(path) => super::scripted::run_create(rpc, presentation, source, filename, path),
        None => create_on_screen(rpc, presentation, source, filename, replies),
    }
}

fn create_on_screen(
    rpc: &RpcSession,
    presentation: &Presentation,
    source: Option<&super::scripted::PasswordSource>,
    filename: &str,
    replies: &Replies,
) -> CommandResult<super::scripted::CreatedWallet> {
    require_closed(rpc)?;
    // Gate the one-time seed display BEFORE creating anything. The server never
    // re-exposes the seed, so a wallet created here whose backup we then cannot
    // safely show would be permanently unrecoverable. Refuse and create nothing.
    // The file command is the deliberate path: `--mnemonic-file`.
    if !presentation.shows_seed_on_stdout() {
        return failed(seed_file_hint(replies));
    }
    if let Err(e) = crate::display::preflight_secret_display() {
        return failed(format!("{e}\n{}", seed_file_hint(replies)));
    }
    let password = super::scripted::new_wallet_password(presentation, source)?;

    rpc.make_wallet_dir()?;
    let result = rpc.call(
        "create_wallet",
        params::NamedPassword {
            name: filename,
            password: &password,
        },
    );

    match result {
        Ok(val) => {
            rpc.set_open(filename);
            // Announced here, ahead of the seed, because the seed is shown
            // and wiped before this function returns. The result carries
            // only the name. `present` also strips seed fields.
            crate::out_line!("Created wallet: {filename}");
            let backup = val
                .get(concat!("mne", "monic"))
                .or_else(|| val.get("raw_seed_hex"))
                .and_then(|v| v.as_str());
            let shown = if let Some(backup) = backup {
                let mut secret = backup.to_owned();
                crate::out_line!("Write down your seed backup NOW. It is shown only once.");
                crate::display::show_secret("Seed backup", &mut secret)
            } else if crate::out::output_closed() {
                crate::display::SecretDisplay::NotShown
            } else {
                crate::display::SecretDisplay::Shown
            };
            if shown == crate::display::SecretDisplay::NotShown {
                return failed(SEED_NOT_SHOWN);
            }
            Ok(super::scripted::CreatedWallet {
                name: filename.to_owned(),
                backup_file: None,
            })
        }
        Err(e) => Err(rpc.report("Failed to create wallet", &e)),
    }
}

/// Open `filename` with a password the caller already holds. Startup
/// `--wallet` and the prompt command share this.
pub fn open_with_password(rpc: &RpcSession, filename: &str, password: &str) -> CommandResult {
    require_closed(rpc)?;
    match rpc.call(
        "open_wallet",
        params::NamedPassword {
            name: filename,
            password,
        },
    ) {
        Ok(_) => {
            rpc.set_open(filename);
            Ok(json!({"name": filename}))
        }
        Err(e) => Err(rpc.report("Failed to open wallet", &e)),
    }
}

pub fn cmd_open(
    rpc: &RpcSession,
    presentation: &Presentation,
    source: Option<&super::scripted::PasswordSource>,
    filename: &str,
) -> CommandResult {
    require_closed(rpc)?;
    let password = match source {
        Some(source) => source
            .read()
            .map_err(|fault| super::scripted::secret_refused(&fault))?,
        None if presentation.interactive() => read_password("Wallet password: ")?,
        None => {
            return failed(
                "A script cannot prompt for a wallet password. \
                 Set wallet-password-file to a file or stdin.",
            );
        }
    };
    open_with_password(rpc, filename, &password)
}

pub(crate) fn show_opened(val: &Value) {
    let name = val.get("name").and_then(|v| v.as_str()).unwrap_or("?");
    crate::out_line!("Opened wallet: {name}");
}

pub fn cmd_close(rpc: &RpcSession) -> CommandResult {
    require_open(rpc)?;
    match rpc.call("close_wallet", json!({})) {
        Ok(_) => {
            rpc.set_closed();
            Ok(json!({}))
        }
        Err(e) => Err(rpc.report("Failed to close wallet", &e)),
    }
}

pub(crate) fn show_closed(_val: &Value) {
    crate::out_line!("Wallet closed.");
}

/// Restore `filename`. The recovery words come from `mnemonic_file` when it
/// is set, and from the hidden prompt when it is not. The password is the
/// same policy as [`create_wallet`].
pub fn restore_wallet(
    rpc: &RpcSession,
    presentation: &Presentation,
    source: Option<&super::scripted::PasswordSource>,
    filename: &str,
    mnemonic_file: Option<&Path>,
    restore_height: Option<u64>,
    replies: &Replies,
) -> CommandResult<super::scripted::RestoredWallet> {
    require_closed(rpc)?;
    // The file first: a refused file costs no password prompt. The prompt
    // is refused when the screen cannot hold the words.
    let mnemonic = match mnemonic_file {
        Some(path) => shekyl_daemon_config::secret_text::read_secret_text(path, "--mnemonic-file")
            .map_err(|fault| super::scripted::secret_refused(&fault))?,
        None => {
            if !presentation.shows_seed_on_stdout() {
                return failed(format!(
                    "wallet restore here cannot ask for the seed. Use: {}",
                    replies.command(Command::WalletRestoreFromFiles { name: NAME })
                ));
            }
            // Asked for without echo, so the words reach no line, history or
            // transcript (IG-Q24). `Zeroizing` wipes them on every path out.
            read_password("Seed backup (not shown as you type): ")?
        }
    };
    let password = super::scripted::new_wallet_password(presentation, source)?;
    let restore_height = chosen_restore_height(presentation, restore_height)?;
    let name = filename.to_owned();

    rpc.make_wallet_dir()?;
    let result = rpc.call(
        "restore_wallet",
        params::Restore {
            name: filename,
            password: &password,
            mnemonic: mnemonic.trim(),
            restore_height,
        },
    );
    drop(password);
    drop(mnemonic);

    match result {
        Ok(_) => {
            rpc.set_open(filename);
            Ok(super::scripted::RestoredWallet {
                name,
                restore_height,
            })
        }
        Err(e) => Err(rpc.report("Failed to restore wallet", &e)),
    }
}

/// The block to scan from. A named height is that height. At a terminal
/// with none named, the prompt asks. A script with none named scans from
/// genesis.
fn chosen_restore_height(
    presentation: &Presentation,
    restore_height: Option<u64>,
) -> CommandResult<u64> {
    if let Some(height) = restore_height {
        return Ok(height);
    }
    if !presentation.interactive() {
        return Ok(0);
    }
    crate::err_inline!(
        "Restore from block (the first block to scan; 0 = scan from the genesis block): "
    );
    drop(std::io::Write::flush(&mut std::io::stderr()));
    let mut height_input = String::new();
    if std::io::stdin().read_line(&mut height_input).is_err() {
        return failed("Failed to read the block to restore from.");
    }
    let height_input = height_input.trim();
    if height_input.is_empty() {
        return Ok(0);
    }
    match height_input.parse() {
        Ok(height) => Ok(height),
        Err(_) => failed("Invalid block to restore from: expected a block number."),
    }
}

pub(crate) fn show_restored(restored: &super::scripted::RestoredWallet) {
    crate::out_line!("Restored wallet: {}", restored.name);
    crate::out_line!(
        "The wallet is scanning the chain for your funds; \"status\" shows how far it has got."
    );
}

/// Read an `i64` counter out of a scan result, defaulting to `0`.
fn scan_counter(val: &Value, field: &str) -> i64 {
    val.get(field).and_then(Value::as_i64).unwrap_or(0)
}

/// Print the counters shared by the `refresh` and `rescan_blockchain`
/// results. Both project the same `RefreshSummary`, so the two commands
/// report it identically rather than through two drifting copies.
fn print_scan_result(headline: &str, val: &Value) {
    let blocks = scan_counter(val, "blocks_processed");
    let detected = scan_counter(val, "transfers_detected");
    crate::out_line!("{headline}: {blocks} blocks processed, {detected} transfers detected.");
    // `synced_height` is the contract's count; the line names the block it
    // reaches.
    match val.get("synced_height").and_then(Value::as_u64) {
        Some(count) => crate::out_line!(
            "Synced to block: {}",
            crate::display::block_of_count_text(count, "nothing scanned yet")
        ),
        None => crate::out_line!("Synced to block: ?"),
    }
}

pub fn cmd_refresh(rpc: &RpcSession, presentation: &Presentation) -> CommandResult {
    require_open(rpc)?;
    presentation.say("Refreshing...");
    match rpc.call_on_the_leg("refresh", json!({}), "Refreshing") {
        Ok(val) => Ok(val),
        Err(e) => Err(rpc.report("Refresh failed", &e)),
    }
}

pub(crate) fn show_refresh(val: &Value) {
    print_scan_result("Refreshed", val);
    if let Some(fork) = val.get("reorg_fork_height").and_then(Value::as_i64) {
        crate::out_line!("Note: a chain reorg was detected and rewound (fork at block {fork}).");
    }
}

/// `rescan_blockchain` error codes that are refusals raised **before** the
/// wallet's scan state is reset (`docs/api/wallet_rpc.yaml`): wallet not
/// open, the node unreachable or still synchronizing (the request reads
/// the node's tip before it reaches the sync leg — `-29201` on this method
/// means untouched; a mid-scan daemon failure is `-29203`), and rescan
/// blocked by in-flight transactions. Anything else — including `-29203
/// RESCAN_INCOMPLETE` — arrives after the reset is durable, and the user
/// needs to be told that.
const RESCAN_PRE_RESET_REFUSALS: [WalletRpcErrorCode; 4] = [
    WalletRpcErrorCode::WalletNotOpen,
    WalletRpcErrorCode::DaemonUnreachable,
    WalletRpcErrorCode::RescanBlocked,
    WalletRpcErrorCode::DaemonSyncing,
];

/// Whether a `rescan_blockchain` refusal came before the reset.
fn refused_before_reset(code: i64) -> bool {
    RESCAN_PRE_RESET_REFUSALS
        .iter()
        .any(|refusal| i64::from(refusal.as_i32()) == code)
}

/// Full rescan from the wallet's scan floor (`rescan_blockchain`).
///
/// `hard` is accepted so wallet2-era `rescan_bc hard` muscle memory does not
/// dead-end on "unknown command", but Shekyl has one rescan, not two: it
/// always rebuilds every scan-derived fact from the chain while preserving
/// what the chain cannot re-derive. Saying so out loud beats a modifier that
/// silently does nothing — a user who typed `hard` because the wallet looked
/// wrong would otherwise re-run the identical operation and conclude the
/// wallet is unrecoverable.
pub fn cmd_rescan(rpc: &RpcSession, presentation: &Presentation, hard: bool) -> CommandResult {
    require_open(rpc)?;
    if hard {
        presentation.say(
            "Note: Shekyl has a single rescan — it already rebuilds all scan-derived \
             state. \"hard\" changes nothing.",
        );
    }
    presentation.say("Rebuilding your transaction history from the chain. This can take a while.");
    presentation
        .say("Your transaction keys, notes, payment requests and staking records are kept.");
    match rpc.call_on_the_leg("rescan_blockchain", json!({}), "Rescanning") {
        Ok(val) => Ok(val),
        Err(e) => {
            let mut reported = rpc.report("Rescan failed", &e);
            // Whether history survived is the only thing the user actually
            // needs from a failed rescan, and the three cases genuinely
            // differ — say which one this was rather than averaging them
            // into a hedge.
            let follow = match &e {
                RpcError::Rpc { code, .. } if refused_before_reset(*code) => {
                    "Nothing was changed — your wallet is exactly as it was."
                }
                RpcError::Rpc { .. } => {
                    "Your history was already cleared before this failure, and will stay \
                     empty until a rescan finishes. Run \"wallet rescan\" again once the \
                     problem above is resolved; nothing is lost that the chain cannot rebuild."
                }
                RpcError::Transport(_) => {
                    "The connection dropped, so it is unclear how far the rescan got. Run \
                     \"status\" to see the block the wallet reached, and \"wallet rescan\" again if the \
                     history is incomplete."
                }
            };
            reported.message = format!("{}\n{follow}", reported.message);
            Err(reported)
        }
    }
}

pub(crate) fn show_rescan(val: &Value) {
    print_scan_result("Rescan complete", val);
}

/// `status` — the blocks the wallet and the daemon have reached. `daemon_down_hint` is the F1
/// recovery copy (CLI_USABILITY.md §CU-5): the wallet RPC reports an
/// unreachable daemon as `daemon_height: null`, and this surface owes the
/// same "start shekyld" line as the paths that dial the daemon directly.
pub fn cmd_status(rpc: &RpcSession, daemon_down_hint: Option<&str>) -> CommandResult {
    require_open(rpc)?;
    match rpc.call("get_height", json!({})) {
        Ok(mut val) => {
            attach_daemon_down_hint(&mut val, daemon_down_hint);
            Ok(val)
        }
        Err(e) => Err(rpc.report("Failed to get status", &e)),
    }
}

/// The hint rides the reply only when the daemon did not answer
/// (`daemon_height: null`), as the text form prints it: a JSON consumer is
/// never told to start a daemon that is running.
fn attach_daemon_down_hint(val: &mut Value, daemon_down_hint: Option<&str>) {
    let daemon_down = val.get("daemon_height").is_some_and(Value::is_null);
    if let (true, Some(hint), Some(object)) = (daemon_down, daemon_down_hint, val.as_object_mut()) {
        object.insert("daemon_down_hint".to_owned(), json!(hint));
    }
}

pub(crate) fn show_status(val: &Value) {
    for line in status_lines(val) {
        crate::out_line!("{line}");
    }
}

/// The status lines. `wallet_height` and `daemon_height` are the contract's
/// counts; each line names the block its count reaches, so a synced wallet
/// shows its daemon's block (`HEIGHT_SEMANTICS.md` §1). The sync verdict
/// compares the counts.
fn status_lines(val: &Value) -> Vec<String> {
    let wallet = val
        .get("wallet_height")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let block = |count: i64, none: &str| {
        crate::display::block_of_count_text(u64::try_from(count).unwrap_or(0), none)
    };
    let mut lines = vec![format!(
        "Synced to block: {}",
        block(wallet, "nothing scanned yet")
    )];
    // daemon_height is null when the daemon is unreachable; still show
    // the wallet's block rather than reporting a total failure.
    match val.get("daemon_height").and_then(Value::as_i64) {
        Some(daemon) => {
            lines.push(format!("Daemon block:    {}", block(daemon, "nothing yet")));
            lines.push(match crate::status::classify(true, Some(daemon), wallet) {
                crate::status::SyncView::Behind(n) => {
                    format!(
                        "Behind by {} — the wallet is catching up.",
                        crate::status::blocks(n)
                    )
                }
                _ => "Synced.".to_owned(),
            });
        }
        None => {
            lines.push("Daemon block:    unavailable (daemon unreachable).".to_owned());
            lines.push(match val.get("daemon_down_hint").and_then(|v| v.as_str()) {
                Some(hint) => format!("{hint} The wallet catches up once the node answers."),
                None => "Showing the wallet's block only — start/sync your node; the wallet \
                         catches up once it answers."
                    .to_owned(),
            });
        }
    }
    lines
}

pub fn cmd_password(rpc: &RpcSession, presentation: &Presentation) -> CommandResult {
    require_open(rpc)?;
    if !presentation.interactive() {
        return failed(
            "Changing the password asks three questions. Run \"wallet password\" at the terminal.",
        );
    }
    let old_password = read_password("Current password: ")?;
    let new_password = read_password("New password: ")?;
    let confirm = read_password("Confirm new password: ")?;
    if new_password != confirm {
        return failed("Passwords do not match.");
    }
    drop(confirm);

    let result = rpc.call(
        "change_password",
        params::ChangePassword {
            old_password: &old_password,
            new_password: &new_password,
        },
    );

    match result {
        Ok(_) => Ok(json!({})),
        Err(e) => Err(rpc.report("Failed to change password", &e)),
    }
}

pub(crate) fn show_password(_val: &Value) {
    crate::out_line!("Password changed.");
}

#[cfg(test)]
mod tests {
    use crate::reply::{Replies, RunTarget};
    use shekyl_rpc_types::operator::{Command, NAME};
    use shekyl_wallet_rpc::Network;

    /// The hint names the command as the run's replies do: words in a
    /// session or a script, which run on the session's network, and a
    /// one-shot's whole line on its own network. Red edit: render
    /// `invocation(Mainnet)` here, and a testnet one-shot's hint makes a
    /// mainnet wallet.
    #[test]
    fn the_seed_file_hint_names_the_command_as_the_run_replies() {
        let words = super::seed_file_hint(&Replies::Words);
        assert!(
            words.ends_with(&format!(
                "\n  {}",
                Command::WalletCreateFromFiles { name: NAME }.words()
            )),
            "{words}"
        );
        for network in Network::ALL {
            let one = Replies::for_source(
                &crate::commands::CommandSource::One(vec!["wallet".to_owned()]),
                RunTarget::on(network),
            );
            let hint = super::seed_file_hint(&one);
            assert!(
                hint.ends_with(&Command::WalletCreateFromFiles { name: NAME }.invocation(network)),
                "{hint}"
            );
        }
    }

    /// A synced wallet's block equals its daemon's; an unscanned wallet
    /// names no block. Red edit: print the counts as they arrive (the
    /// "Wallet height: 100" this replaced).
    #[test]
    fn a_synced_wallet_s_block_is_its_daemon_s_and_an_unscanned_one_names_none() {
        let synced = super::status_lines(&serde_json::json!({
            "wallet_height": 1557, "daemon_height": 1557,
        }));
        assert_eq!(
            synced,
            ["Synced to block: 1556", "Daemon block:    1556", "Synced."]
        );
        let unscanned = super::status_lines(&serde_json::json!({
            "wallet_height": 0, "daemon_height": 3,
        }));
        assert_eq!(unscanned[0], "Synced to block: nothing scanned yet");
        assert_eq!(unscanned[1], "Daemon block:    2");
        assert_eq!(
            unscanned[2],
            "Behind by 3 blocks — the wallet is catching up."
        );
    }

    use super::*;

    #[test]
    fn the_daemon_down_hint_rides_only_a_null_daemon_height() {
        let line = format!(
            "Start the testnet daemon with: {}",
            shekyl_daemon_config::command::DaemonCommand::Start
                .line(shekyl_wallet_rpc::Network::Testnet)
        );
        let hint = Some(line.as_str());
        let mut up = json!({ "wallet_height": 1557, "daemon_height": 1557 });
        attach_daemon_down_hint(&mut up, hint);
        assert!(up.get("daemon_down_hint").is_none(), "{up}");

        let mut down = json!({ "wallet_height": 1557, "daemon_height": null });
        attach_daemon_down_hint(&mut down, hint);
        assert_eq!(down["daemon_down_hint"], json!(hint));

        let mut remote = json!({ "wallet_height": 1557, "daemon_height": null });
        attach_daemon_down_hint(&mut remote, None);
        assert!(remote.get("daemon_down_hint").is_none(), "{remote}");
    }
}
