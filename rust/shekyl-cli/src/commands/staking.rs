// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Staking commands over the WI-RPC-1 staking surface (WI-RPC-2b):
//! `stake`, `staked_balance`, `staked_outputs`, `staking_info` — plus
//! `stake add` and `stake join` (the one staking entry,
//! `SINGLE_STAKE_ENTRY.md` SV-Q1, quoted first by `stake_quote`) and
//! the WI-RPC-5 archival principal actions `drain_balance`, `drain`.
//!
//! The user asks to stake; the protocol dance (persona derivation, P-scan,
//! bond assembly, dispatch) stays hidden per rule 81. Read commands surface
//! the never-conflated staked-balance breakdown exactly as the RPC reports
//! it. The WI-RPC-5 actions carry no fee/destination/slot parameters by
//! contract — the parser refuses flag-shaped tokens before anything reaches
//! the wire, and the copy talks about "staking funds" and "this wallet",
//! never personas or slots (rule 81).

use crate::outcome::{failed, nothing_sent, refusal, CommandFailed, CommandResult, Presentation};
use serde_json::{json, Value};
use shekyl_units::{AtomicUnits, AtomicUnitsString};
use shekyl_wallet_rpc::stake_request::{
    StakeChoiceParams, StakeConfirmParams, StakePosture, StakeQuoteResult, STAKE_CANCEL,
    STAKE_CONFIRM, STAKE_QUOTE,
};
use shekyl_wallet_rpc::types::{
    CollectUnstakedResult, DrainResult, DrainVerdictView, StakingOutcomeEntry, UnstakeResult,
};

use super::{format_amount, opt_amount, require_open};
use crate::rpc_client::{params, RpcSession};

#[path = "staking_lines.rs"]
mod staking_lines;
use staking_lines::{kind_word, print_staking_work};

/// The exact phrase a foundation stake requires, typed by the operator.
///
/// **A typed phrase rather than y/n, deliberately** (D-4). The action is
/// capital-locking and its obligation is unbounded and permanent; a
/// keystroke that means "yes" to every prompt is exactly the reflex that
/// should not be able to reach it. Typing a sentence about serving without
/// reward is a different act from dismissing a dialog.
///
/// Compared after trimming surrounding whitespace only — a trailing space
/// or a stray newline from a terminal is not a different intent, while any
/// other difference is.
const FOUNDATION_PHRASE: &str = "serve without reward";

/// The operator has accepted the Foundation terms.
///
/// A terminal run types [`FOUNDATION_PHRASE`] after the warning. A script
/// passes the same phrase as `--archival-acknowledge`. Either way this
/// returns before anything is sent, so a refusal costs nothing.
fn accept_foundation_terms(
    presentation: &Presentation,
    acknowledge: Option<&str>,
) -> Result<(), CommandFailed> {
    // The terms print before either check. A script that already passed
    // `--archival-acknowledge` still has to say them. JSON stdout is the
    // command transcript, so the disclosure is not an envelope line.
    presentation.disclose(shekyl_wallet_rpc::FOUNDATION_POSTURE_WARNING);
    if !presentation.interactive() {
        return if acknowledge.map(str::trim) == Some(FOUNDATION_PHRASE) {
            Ok(())
        } else {
            Err(nothing_sent(format!(
                "A script must end the line with --archival-acknowledge {FOUNDATION_PHRASE} \
                 to stake with --archival-complete-tree. Nothing was sent."
            )))
        };
    }
    crate::err_inline!("Type exactly: {FOUNDATION_PHRASE}\n> ");
    let _flushed = std::io::Write::flush(&mut std::io::stderr());
    let mut typed = String::new();
    if std::io::stdin().read_line(&mut typed).is_err() || typed.trim() != FOUNDATION_PHRASE {
        return Err(nothing_sent(
            "Foundation staking cancelled. Unbounded disk, no reward. Nothing was sent.",
        ));
    }
    Ok(())
}

/// What a stake commits to (`MARKET_STAKE_ENTRY.md` SL-D10).
///
/// `Debug` leaves the shards out: nothing that names a bond's shard set is
/// logged (SL-D12).
#[derive(Clone, PartialEq, Eq)]
pub enum StakeTarget {
    /// `stake add <amount>`: as many drawn shards as the amount covers.
    Amount(u64),
    /// `stake add --archival-size <size>`: as many drawn shards as fit.
    Storage(u64),
    /// `stake join <shard-id>...`: these shards, with this much on them or
    /// what they need.
    Shards {
        shard_ids: Vec<u64>,
        amount: Option<u64>,
    },
    /// `stake add <amount> --archival-complete-tree`, with the phrase a
    /// script passed (`--archival-acknowledge`), if any.
    CompleteTree {
        amount: u64,
        acknowledge: Option<String>,
    },
}

impl std::fmt::Debug for StakeTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Amount(amount) => f.debug_tuple("Amount").field(amount).finish(),
            Self::Storage(bytes) => f.debug_tuple("Storage").field(bytes).finish(),
            Self::Shards { .. } => f.write_str("Shards(<redacted>)"),
            Self::CompleteTree {
                amount,
                acknowledge,
            } => f
                .debug_struct("CompleteTree")
                .field("amount", amount)
                .field("acknowledge", acknowledge)
                .finish(),
        }
    }
}

/// `stake add` and `stake join` — the one staking entry
/// (`SINGLE_STAKE_ENTRY.md` SV-Q1).
///
/// The server saves the stake, gathers its shards and then funds it without
/// asking again, so everything the user decides on is shown and confirmed
/// BEFORE the call. A market stake is quoted first, and what is then sent is
/// the quoted shards at the quoted amount: the user gets what they were
/// shown, or a refusal (SL-D10).
pub fn cmd_stake(
    rpc: &RpcSession,
    presentation: &Presentation,
    source: Option<&super::scripted::PasswordSource>,
    action: &str,
    target: &StakeTarget,
    yes: bool,
) -> CommandResult {
    require_open(rpc)?;
    if matches!(
        target,
        StakeTarget::Amount(0)
            | StakeTarget::CompleteTree { amount: 0, .. }
            | StakeTarget::Shards {
                amount: Some(0),
                ..
            }
    ) {
        return failed("Nothing to stake: the amount must be greater than zero.");
    }
    let (choice, foundation) = match target {
        StakeTarget::Amount(amount) => (amount_choice(*amount), false),
        StakeTarget::Storage(bytes) => (
            StakeChoiceParams {
                archival_size: Some(*bytes),
                ..StakeChoiceParams::default()
            },
            false,
        ),
        StakeTarget::Shards { shard_ids, amount } => (
            StakeChoiceParams {
                shard: Some(shard_ids.clone()),
                amount: amount.map(|amount| AtomicUnits::from_raw(amount).into()),
                archival_size: None,
            },
            false,
        ),
        StakeTarget::CompleteTree {
            amount,
            acknowledge,
        } => {
            accept_foundation_terms(presentation, acknowledge.as_deref())?;
            presentation.say(format!(
                "This stakes {} SKL from this wallet's balance.",
                format_amount(*amount)
            ));
            presentation.say(format!(
                "A randomized privacy amount (less than {} SKL) is sent on top of it.",
                format_amount(shekyl_wallet_rpc::archival_params().bond_floor_atomic)
            ));
            presentation
                .say("It stays yours: it becomes part of your staking balance. It is chosen");
            presentation
                .say("automatically and cannot be shown before sending. The network fee is");
            presentation.say("set automatically and is paid on top of both.");
            (amount_choice(*amount), true)
        }
    };
    let choice = if foundation {
        choice
    } else {
        let quote = quote_stake(rpc, choice)?;
        for line in disclosure(&quote) {
            presentation.disclose(&line);
        }
        // Exactly what was shown: the shards drawn for this quote, at its
        // amount. Asking again by amount or storage would draw others.
        StakeChoiceParams {
            amount: Some(quote.amount),
            shard: Some(quote.shard),
            archival_size: None,
        }
    };
    // The change-co-presence note: the funding carries this wallet's own
    // change next to the staking funds (carrier: bond-funding-separation,
    // `docs/FOLLOWUPS.md`).
    presentation.say("");
    presentation.say("Privacy note: like any send, this transaction also returns change to");
    presentation.say("this wallet. An observer who can already link that change output to");
    presentation.say("you could connect it to the staking funds in the same transaction.");
    presentation.say("");

    super::confirm_money(presentation, "Stake these funds?", action, yes)?;

    let password = match source {
        Some(source) => source
            .read()
            .map_err(|fault| super::scripted::secret_refused(&fault))?,
        None if presentation.interactive() => super::read_password("Wallet password: ")?,
        None => {
            return Err(nothing_sent(
                "A script cannot prompt for a wallet password. Set wallet-password-file \
                 to a file or stdin. Nothing was sent.",
            ));
        }
    };
    let request = params::Stake {
        choice,
        password: &password,
        posture: if foundation {
            "support_complete_tree"
        } else {
            "market"
        },
        acknowledge_non_earning_unbounded: foundation,
    };
    presentation.say("Saving the stake...");
    match rpc.call("stake", request) {
        Ok(val) => Ok(val),
        Err(e) => Err(rpc.report("Failed to stake", &e)),
    }
}

/// `stake confirm`: show the terms of the stake that waits to be funded, as
/// they are now, and agree to them (`MARKET_STAKE_ENTRY.md` SL-D19). What is
/// agreed to is the amount that was shown.
pub fn cmd_stake_confirm(
    rpc: &RpcSession,
    presentation: &Presentation,
    yes: bool,
) -> CommandResult {
    require_open(rpc)?;
    let quote = quote_stake(rpc, StakeChoiceParams::default())?;
    if quote.posture == StakePosture::SupportCompleteTree {
        presentation.disclose(shekyl_wallet_rpc::FOUNDATION_POSTURE_WARNING);
    }
    for line in disclosure(&quote) {
        presentation.disclose(&line);
    }
    super::confirm_money(presentation, "Fund this stake?", "stake confirm", yes)?;
    let agreed = StakeConfirmParams {
        amount: quote.amount,
    };
    rpc.call(STAKE_CONFIRM, agreed)
        .map_err(|e| rpc.report("Failed to confirm the stake", &e))
}

pub(crate) fn show_stake_confirmed(_val: &Value) {
    crate::out_line!("Confirmed. The stake is funded as soon as everything it keeps is here.");
    crate::out_line!("\"stake\" shows its progress.");
}

/// `stake cancel`: end the stake that waits before it is funded (SL-D11).
pub fn cmd_stake_cancel(rpc: &RpcSession) -> CommandResult {
    require_open(rpc)?;
    rpc.call(STAKE_CANCEL, json!({}))
        .map_err(|e| rpc.report("Failed to cancel the stake", &e))
}

pub(crate) fn show_stake_cancelled(_val: &Value) {
    crate::out_line!("The stake is cancelled. Nothing was sent.");
}

fn amount_choice(amount: u64) -> StakeChoiceParams {
    StakeChoiceParams {
        amount: Some(AtomicUnits::from_raw(amount).into()),
        ..StakeChoiceParams::default()
    }
}

fn quote_stake(
    rpc: &RpcSession,
    choice: StakeChoiceParams,
) -> Result<StakeQuoteResult, CommandFailed> {
    let reply = rpc
        .call(STAKE_QUOTE, choice)
        .map_err(|e| rpc.report("Failed to price the stake", &e))?;
    serde_json::from_value(reply)
        .map_err(|_| nothing_sent("The wallet server's quote could not be read. Nothing was sent."))
}

/// How many shards the disclosure names before it counts the rest. The
/// stake's reply names every one.
const SHARDS_SHOWN: usize = 16;

/// What the user is committing to, line by line (SL-D10): the storage, the
/// bond and when it comes back, the fees and the padding, the duty and what
/// breaking it costs, and the expected pay.
fn disclosure(quote: &StakeQuoteResult) -> Vec<String> {
    let money = |amount: &AtomicUnitsString| format_amount(amount.to_atomic_units().to_raw());
    let count = quote.shard.len();
    let named = quote
        .shard
        .iter()
        .take(SHARDS_SHOWN)
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" ");
    let more = match count.saturating_sub(SHARDS_SHOWN) {
        0 => String::new(),
        rest => format!(" and {rest} more"),
    };
    let complete_tree = quote.posture == StakePosture::SupportCompleteTree;
    let mut lines = vec![
        if complete_tree {
            format!(
                "Storage: {} today, every shard there is. It grows for as long as you stake.",
                gigabytes(quote.archival_size)
            )
        } else {
            format!(
                "Storage: {} for as long as you stake, {count} shard{}: {named}{more}.",
                gigabytes(quote.archival_size),
                if count == 1 { "" } else { "s" }
            )
        },
        format!(
            "Bond: {} SKL is locked. It returns only after you release the stake and a \
             cooldown of {} blocks (about {} days) has passed, counted from the start of \
             the last epoch you served.",
            money(&quote.bond_total),
            quote.cooldown_blocks,
            days_of(quote.cooldown_blocks)
        ),
        format!(
            "Fees: {} SKL to post the bond and {} SKL to release it later, at today's rate.",
            money(&quote.post_fee),
            money(&quote.release_fee)
        ),
        format!(
            "Sent: {} SKL once those shards are on this computer, plus a privacy amount between {} and {} SKL and the network \
             fee. The privacy amount is drawn at random. It stays yours, in your staking \
             balance, as does anything the bond and the fees do not use.",
            money(&quote.amount),
            money(&quote.padding_min),
            money(&quote.padding_max)
        ),
        format!(
            "Your duty: stay online and serve these shards over Tor. A shard that misses {} of \
             its last {} checked epochs loses its share of the bond.",
            quote.slash_failure_count, quote.slash_epoch_count
        ),
        match &quote.profit.0 {
            _ if complete_tree => "Expected pay: none. This stake never earns.".to_owned(),
            Some(profit) => format!(
                "Expected pay: about {} SKL an epoch (about {} days), if others' service \
                 stays as it is.",
                money(profit),
                days_of(quote.epoch_blocks)
            ),
            None => "Expected pay: not known yet.".to_owned(),
        },
    ];
    if let Some(height) = quote.admissible_height.0 {
        lines.push(format!(
            "One of these shards has no price yet, so no block before {height} can carry the bond."
        ));
    }
    lines
}

/// A block count as whole days, rounded.
fn days_of(blocks: u64) -> u64 {
    let per_year = shekyl_economics::economic_params().blocks_per_year();
    blocks
        .saturating_mul(365)
        .saturating_add(per_year / 2)
        .checked_div(per_year)
        .unwrap_or(0)
}

/// Bytes as decimal gigabytes, the unit disks are sold in.
fn gigabytes(bytes: u64) -> String {
    const GB: u64 = 1_000_000_000;
    format!("{}.{:03} GB", bytes / GB, bytes % GB / 1_000_000)
}

pub(crate) fn show_stake_saved(val: &Value) {
    crate::out_line!("Stake saved.");
    let shards = val
        .get("shard")
        .and_then(Value::as_array)
        .filter(|ids| !ids.is_empty());
    if let Some(ids) = shards {
        let named = ids
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        crate::out_line!("Shards: {named}");
    }
    crate::out_line!(
        "This wallet now fetches the data the stake must keep. When all of it is here, \
         the stake is funded and its bond is posted, without asking again while this \
         wallet stays open."
    );
    crate::out_line!(
        "\"stake\" shows its progress, and \"stake cancel\" ends it before it is funded."
    );
}

/// `drain_balance` — how much staking money can be moved back to this
/// wallet (WI-RPC-5).
///
/// Two-armed by contract (F-D2 / rule 82): while the wallet cannot yet
/// anchor the drainable set it says so — it NEVER prints a zero, which
/// would read as "nothing to drain" and be indistinguishable from an
/// empty pool.
pub fn cmd_drain_balance(rpc: &RpcSession) -> CommandResult {
    require_open(rpc)?;
    match rpc.call("get_drain_balance", json!({})) {
        Ok(val) => match val.get("status").and_then(Value::as_str) {
            Some("ready" | "syncing") => Ok(val),
            _ => failed("Malformed get_drain_balance response."),
        },
        Err(e) => Err(rpc.report("Failed to read the drainable balance", &e)),
    }
}

pub(crate) fn show_drain_balance(val: &Value) {
    match val.get("status").and_then(Value::as_str) {
        Some("ready") => crate::out_line!(
            "Staking funds available to move back to this wallet: {} SKL",
            opt_amount(val, "spendable")
        ),
        Some("syncing") => {
            crate::out_line!(
                "The drainable amount is not known yet — the wallet is still syncing."
            );
            crate::out_line!("Run \"wallet refresh\" and try again.");
        }
        _ => {}
    }
}

/// `drain <amount>` — move staking funds back to this wallet (WI-RPC-5).
///
/// One shot: unlike `send` there is no build-then-confirm
/// reservation on the server, so the CLI confirms BEFORE firing — a drain
/// cannot be discarded once sent. No fee or destination is shown as a
/// choice because none exists (rule 81 / the anti-fingerprint pin): the fee
/// is set automatically and the funds can only come back to this wallet.
pub fn cmd_drain(
    rpc: &RpcSession,
    presentation: &Presentation,
    amount: u64,
    yes: bool,
) -> CommandResult {
    require_open(rpc)?;
    // Refused locally, before the confirm prompt: a zero drain would
    // otherwise print "This moves 0.000000000 SKL", ask for confirmation,
    // and fire a request the server refuses as malformed (-32602).
    if amount == 0 {
        return failed("Nothing to move: the amount must be greater than zero.");
    }
    presentation.say(format!(
        "This moves {} SKL of your staking funds back to this wallet's balance.",
        format_amount(amount)
    ));
    presentation.say("The network fee is set automatically and is paid from the staking");
    presentation.say("funds on top of this amount.");

    super::confirm_money(presentation, "Move these funds?", "stake return", yes)?;

    presentation.say("Sending (this may take a while)...");
    match rpc.call("drain", json!({ "amount": amount.to_string() })) {
        Ok(val) => Ok(val),
        Err(e) => Err(rpc.report("Failed to return staking funds", &e)),
    }
}

pub(crate) fn show_drain(val: &Value) {
    match serde_json::from_value::<DrainResult>(val.clone()) {
        Ok(result) => match result.verdict {
            DrainVerdictView::Broadcast => {
                crate::out_line!("Return sent: {}", result.tx_hash);
                crate::out_line!(
                    "The funds arrive in this wallet's balance after the network \
                     confirms the transaction."
                );
            }
            DrainVerdictView::AlreadyInChain => match result.confirmed_height {
                Some(h) => crate::out_line!(
                    "An identical earlier return is already confirmed on chain \
                     (at block {h}): {}",
                    result.tx_hash
                ),
                None => crate::out_line!(
                    "An identical earlier return is already confirmed on chain: {}",
                    result.tx_hash
                ),
            },
        },
        Err(_) => {
            let tx_hash = val.get("tx_hash").and_then(|v| v.as_str()).unwrap_or("?");
            crate::out_line!("Return sent (verdict not recognized): {tx_hash}");
        }
    }
}

pub fn cmd_staked_balance(rpc: &RpcSession) -> CommandResult {
    require_open(rpc)?;
    match rpc.call("get_staked_balance", json!({})) {
        Ok(val) => Ok(val),
        Err(e) => Err(rpc.report("Failed to get staked balance", &e)),
    }
}

pub(crate) fn show_staked_balance(val: &Value) {
    print_staked_balance(val, "");
}

fn print_staked_balance(balance: &Value, indent: &str) {
    let field = |name: &str| opt_amount(balance, name);
    crate::out_line!(
        "{indent}Bonded principal (confirmed): {} SKL",
        field("bonded_principal_confirmed")
    );
    crate::out_line!(
        "{indent}Bonded principal (pending):   {} SKL",
        field("bonded_principal_pending")
    );
    crate::out_line!(
        "{indent}Rewards received, unspent:    {} SKL",
        field("rewards_received_unspent")
    );
}

pub fn cmd_staked_outputs(rpc: &RpcSession) -> CommandResult {
    require_open(rpc)?;
    match rpc.call("get_staked_outputs", json!({})) {
        Ok(val) => Ok(val),
        Err(e) => Err(rpc.report("Failed to get staked outputs", &e)),
    }
}

pub(crate) fn show_staked_outputs(val: &Value) {
    let outputs = val.get("staked_outputs").and_then(|v| v.as_array());
    let Some(outputs) = outputs.filter(|a| !a.is_empty()) else {
        crate::out_line!("No staked outputs.");
        return;
    };
    crate::out_line!(
        "{:<14} {:>18} {:>6} {:>16}",
        "Output",
        "Amount (SKL)",
        "Slot",
        "Unlocks at block"
    );
    for o in outputs {
        let gindex = o.get("gindex").and_then(|v| v.as_str()).unwrap_or("?");
        let amount = opt_amount(o, "amount");
        let slot = o.get("p_slot").and_then(Value::as_i64).unwrap_or(-1);
        let unlock = o.get("unlock_height").and_then(Value::as_i64).unwrap_or(0);
        crate::out_line!("{gindex:<14} {amount:>18} {slot:>6} {unlock:>16}");
    }
}

pub fn cmd_staking_info(rpc: &RpcSession) -> CommandResult {
    require_open(rpc)?;
    match rpc.call("staking_info", json!({})) {
        Ok(val) => {
            note_shown_endings(rpc, &val);
            Ok(val)
        }
        Err(e) => Err(rpc.report("Failed to get staking info", &e)),
    }
}

/// Remember the newest ending of each kind this reply shows, so
/// `stake acknowledge <kind>` clears through exactly what the owner saw.
fn note_shown_endings(rpc: &RpcSession, val: &Value) {
    let outcomes: Vec<StakingOutcomeEntry> = val
        .get("outcomes")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    for entry in &outcomes {
        if let Ok(height) = u64::try_from(entry.at_height) {
            rpc.note_shown_ending(&entry.kind, height);
        }
    }
}

pub(crate) fn show_staking_info(val: &Value) {
    let enabled = val
        .get("staking_enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    crate::out_line!("Staking enabled: {}", if enabled { "yes" } else { "no" });
    if !enabled {
        crate::out_line!("Use \"stake\" to make this wallet a staker.");
        print_serving_posture(val);
        print_staking_work(val);
        return;
    }
    if let Some(balance) = val.get("balance") {
        crate::out_line!("Staked balance:");
        print_staked_balance(balance, "  ");
    }
    let count = val
        .get("staked_output_count")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    crate::out_line!("Staked outputs:  {count}");
    // `pscan_synced_height` is the scan's exclusive frontier, the first
    // block it has not covered (`wallet_rpc.yaml`): it has scanned through
    // the block before it.
    match val.get("pscan_synced_height").and_then(Value::as_u64) {
        Some(frontier) => crate::out_line!(
            "Staking scan:    through block {}",
            crate::display::block_of_count_text(frontier, "none (nothing scanned yet)")
        ),
        None => crate::out_line!("Staking scan:    not yet scanned"),
    }
    print_serving_posture(val);
    print_staking_work(val);
}

/// `stake acknowledge <kind>` — clear the endings of that kind that `stake`
/// has shown this session, through the newest one shown (WR-Q2, ruled
/// 2026-10-17). An ending written after that stays until it has been seen.
/// Not a money action, so no confirmation.
pub fn cmd_acknowledge_outcome(rpc: &RpcSession, kind: &str) -> CommandResult {
    require_open(rpc)?;
    let Some(through_height) = rpc.shown_ending_height(kind) else {
        return Err(refusal(format!(
            "No {} ending has been shown yet. Run \"stake\" to see the endings, then \
             acknowledge them.",
            kind_word(kind)
        )));
    };
    match rpc.call(
        "acknowledge_staking_outcome",
        json!({ "kind": kind, "through_height": through_height }),
    ) {
        Ok(val) => Ok(val),
        Err(e) => Err(rpc.report("Failed to clear the endings", &e)),
    }
}

pub(crate) fn show_acknowledged(val: &Value) {
    match val.get("cleared").and_then(Value::as_u64) {
        Some(0) | None => crate::out_line!("Nothing to clear: those endings were already cleared."),
        Some(1) => crate::out_line!("Cleared 1 ending."),
        Some(n) => crate::out_line!("Cleared {n} endings."),
    }
}

/// Wire `posture` → the line an operator reads.
///
/// Isolated so the disabled-wallet early return and the enabled path
/// cannot drift, and so an unknown spelling can be asserted as echoed
/// rather than downgraded to "not serving".
fn serving_posture_display(posture: Option<&str>) -> String {
    match posture {
        Some("support_complete_tree") => "support complete tree (non-earning)".to_owned(),
        Some("market") => "market".to_owned(),
        // An unknown spelling is a newer server talking to an older
        // CLI. Echo it rather than claiming "not serving", which
        // would be a false negative about a node that IS serving.
        Some(other) => other.to_owned(),
        None => "not serving".to_owned(),
    }
}

/// `stake release` — stop the staked bond for good (`SINGLE_STAKE_ENTRY.md`
/// SV-Q5).
///
/// The RPC method is still `unstake`. The word a person types is release.
///
/// **The irreversible step**: a stopped stake is not served again, and the
/// wallet posts its release by itself once consensus admits it, closing the
/// bond for good; staking again means a whole new bond. The CLI confirms
/// BEFORE stopping (prompts are CLI-side, not RPC-side), and the prompt names
/// the irreversibility rather than reading like an ordinary send. No amount,
/// fee, or target is shown as a choice because none exists: the release
/// covers the whole bond, the fee is set automatically, and the wallet picks
/// the bonded stake (rule 81 — no slot vocabulary).
pub fn cmd_unstake(rpc: &RpcSession, presentation: &Presentation, yes: bool) -> CommandResult {
    require_open(rpc)?;
    presentation.say("Release stops this wallet's stake for good: it stops earning now.");
    presentation.say("This cannot be undone: the wallet then posts the release by itself once");
    presentation.say("the stake's waiting period ends, and staking again later means a whole");
    presentation.say("new bond. The released funds return to your staking balance first;");
    presentation.say("collect them to this wallet afterwards with \"stake collect\".");
    presentation.say("If your stake is funded and its bond has not been posted yet, this");
    presentation.say("withdraws it instead: nothing is posted, and its funds come back to this");
    presentation.say("wallet by themselves. \"stake cancel\" ends a stake that is not funded.");

    super::confirm_money(presentation, "Stop the stake?", "stake release", yes)?;

    match rpc.call("unstake", json!({})) {
        Ok(val) => Ok(val),
        Err(e) => Err(rpc.report("Failed to release", &e)),
    }
}

pub(crate) fn show_release(val: &Value) {
    match serde_json::from_value::<UnstakeResult>(val.clone()) {
        Ok(result) => match result {
            UnstakeResult::Stopped { onion_down } => {
                crate::out_line!("Your stake is stopped and earns nothing more.");
                if !onion_down {
                    crate::out_line!("It did not report stopping in time; it is not served again");
                    crate::out_line!("once this wallet is next opened.");
                }
                crate::out_line!("The wallet posts the release by itself when the waiting period");
                crate::out_line!("ends, and \"stake info\" shows it on the way. Once it confirms,");
                crate::out_line!(
                    "run \"stake collect\" to move the released funds into this wallet."
                );
            }
            UnstakeResult::Withdrawn => {
                crate::out_line!("Your stake had not been sent yet, so it was withdrawn.");
                crate::out_line!("Nothing was posted. Its funds come back to this wallet by");
                crate::out_line!("themselves; \"stake info\" shows them on the way.");
            }
        },
        // A newer server's verdict: echo it rather than guess what it did.
        Err(_) => {
            let verdict = val.get("verdict").and_then(|v| v.as_str()).unwrap_or("?");
            crate::out_line!("Release answered (verdict not recognized): {verdict}");
        }
    }
}

/// `stake collect` — move the released exit collateral back to this
/// wallet's balance, one pass at a time (PR-C).
///
/// The amount is not asked for and cannot be shown up front: each pass
/// sweeps everything currently spendable (the engine computes the exact
/// figure so nothing is left stranded), and the reply says what moved and
/// what still remains. **A success is not completion** — the reply's
/// two-part completion fact (this persona's remainder, plus whether
/// another exit's pool remains) is what this command renders explicitly
/// rather than letting "sent" read as "done".
pub fn cmd_collect_unstaked(
    rpc: &RpcSession,
    presentation: &Presentation,
    yes: bool,
) -> CommandResult {
    require_open(rpc)?;
    presentation.say("This collects your released staking funds back into this wallet's");
    presentation.say("balance. The network fee is set automatically and paid from the");
    presentation.say("collected funds; large collections may take more than one pass.");

    super::confirm_money(
        presentation,
        "Collect the released funds?",
        "stake collect",
        yes,
    )?;

    presentation.say("Collecting (this may take a while)...");
    match rpc.call("collect_unstaked", json!({})) {
        Ok(val) => Ok(val),
        Err(e) => Err(rpc.report("Failed to collect", &e)),
    }
}

pub(crate) fn show_collect(val: &Value) {
    match serde_json::from_value::<CollectUnstakedResult>(val.clone()) {
        Ok(result) => match result {
            CollectUnstakedResult::Swept {
                tx_hash,
                swept,
                remainder,
                another_pool_remains,
            } => {
                crate::out_line!(
                    "Collection sent: {} ({} SKL on the way to this wallet).",
                    tx_hash,
                    swept.to_atomic_units().to_skl_string(),
                );
                if remainder.to_atomic_units().is_zero() && another_pool_remains {
                    crate::out_line!(
                        "This collection is complete, but released funds from \
                         another release still remain."
                    );
                    crate::out_line!("Run \"stake collect\" again once this pass confirms.");
                } else if remainder.to_atomic_units().is_zero() {
                    crate::out_line!(
                        "Nothing further remains: once this confirms, the \
                         collection is complete."
                    );
                } else {
                    crate::out_line!(
                        "{} SKL still remains in the staking balance (not yet \
                         spendable, or beyond this pass's size).",
                        remainder.to_atomic_units().to_skl_string()
                    );
                    crate::out_line!("Run \"stake collect\" again once this pass confirms.");
                }
            }
            CollectUnstakedResult::NothingLeft => {
                crate::out_line!("Nothing left to collect: the release's funds are already in");
                crate::out_line!("this wallet (or on their way in a previous pass).");
            }
        },
        Err(_) => {
            let tx_hash = val.get("tx_hash").and_then(|v| v.as_str()).unwrap_or("?");
            crate::out_line!("Collection sent (reply not recognized): {tx_hash}");
        }
    }
}

fn print_serving_posture(val: &Value) {
    let posture = val.get("posture").and_then(Value::as_str);
    crate::out_line!("Serving posture:     {}", serving_posture_display(posture));
    if let Some(line) = serving_priority_line(val.get("serving_priority_not_lowered")) {
        crate::out_line!("{line}");
    }
}

/// The operator line for a serving host that could not lower its priority.
///
/// Absent and zero are the steady readings and print nothing: no lifecycle
/// is parked, or every serving thread that is running was lowered. A
/// thread that has exited is not in the count. A positive count is the
/// failure, and the line says serving is still up and where the cause is
/// written.
fn serving_priority_line(field: Option<&Value>) -> Option<String> {
    let count = field.and_then(Value::as_u64)?;
    if count == 0 {
        return None;
    }
    let threads = if count == 1 { "thread" } else { "threads" };
    Some(format!(
        "Serving could not lower its priority on {count} {threads}. \
         It is still serving. The wallet log names the reason."
    ))
}

/// Bare `stake`: this wallet's posture and the returnable amount.
pub fn cmd_stake_read(rpc: &RpcSession) -> CommandResult {
    let info = cmd_staking_info(rpc)?;
    let drain = if rpc.is_open() {
        cmd_drain_balance(rpc)?
    } else {
        Value::Null
    };
    Ok(json!({"staking_info": info, "drain_balance": drain}))
}

pub(crate) fn show_stake(val: &Value) {
    if let Some(info) = val.get("staking_info") {
        show_staking_info(info);
    }
    if let Some(drain) = val.get("drain_balance") {
        if !drain.is_null() {
            show_drain_balance(drain);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::staking_lines::in_flight_line;
    use super::{
        disclosure, kind_word, serving_posture_display, serving_priority_line, FOUNDATION_PHRASE,
    };
    use shekyl_wallet_rpc::types::InFlightEntry;
    use shekyl_wallet_rpc::FOUNDATION_POSTURE_WARNING;

    /// Every term SL-D10 requires is on the screen before the user agrees.
    /// Red edit: drop a line from [`disclosure`].
    #[test]
    fn the_disclosure_names_every_term_of_the_stake() {
        let quote = |posture: &str, pay: serde_json::Value, height: serde_json::Value| {
            serde_json::from_value(serde_json::json!({
                "posture": posture,
                "shard": [3, 8],
                "archival_size": 6_000_000,
                "bond_total": "1500000000",
                "post_fee": "20000000",
                "release_fee": "30000000",
                "amount": "1600000000",
                "padding_min": "1",
                "padding_max": "749999999",
                "cooldown_blocks": 20_000,
                "epoch_blocks": 10_000,
                "slash_failure_count": 11,
                "slash_epoch_count": 13,
                "profit": pay,
                "admissible_height": height,
            }))
            .expect("a quote")
        };
        let said =
            disclosure(&quote("market", "4000000".into(), serde_json::Value::Null)).join("\n");
        for term in [
            "0.006 GB",
            "2 shards: 3 8",
            "1.500000000 SKL is locked",
            "after you release the stake and a cooldown of 20000 blocks (about 28 days)",
            "0.020000000 SKL to post the bond and 0.030000000 SKL to release it",
            "Storage: 0.006 GB for as long as you stake",
            "1.600000000 SKL once those shards are on this computer, plus a privacy amount \
             between 0.000000001 and 0.749999999 SKL",
            "stay online and serve these shards over Tor",
            "misses 11 of its last 13 checked epochs",
            "about 0.004000000 SKL an epoch (about 14 days)",
        ] {
            assert!(said.contains(term), "{term:?} is missing from:\n{said}");
        }
        assert!(!said.contains("no price yet"), "{said}");

        let said = disclosure(&quote("market", serde_json::Value::Null, 41.into())).join("\n");
        assert!(said.contains("Expected pay: not known yet."), "{said}");
        assert!(
            said.contains("no block before 41 can carry the bond"),
            "{said}"
        );

        // The complete tree earns nothing, and its storage grows with the
        // chain. Red edit: read the profit first.
        let said = disclosure(&quote(
            "support_complete_tree",
            "4000000".into(),
            serde_json::Value::Null,
        ))
        .join("\n");
        for term in [
            "every shard there is. It grows for as long as you stake.",
            "Expected pay: none. This stake never earns.",
        ] {
            assert!(said.contains(term), "{term:?} is missing from:\n{said}");
        }
    }

    /// **The phrase shown and the phrase required are one string.**
    ///
    /// The warning's closing line instructs the operator to type the
    /// phrase, and [`FOUNDATION_PHRASE`] is what the prompt compares
    /// against — two spellings of one fact. The warning is pinned to
    /// `docs/api/wallet_rpc.yaml`, so a contract-side reword lands here
    /// without touching this file: an operator would then be shown one
    /// phrase while being required to type another, which is an
    /// unpassable gate on the one command whose gate is the point.
    ///
    /// Asserted rather than interpolated. Building the warning with a
    /// `format!` would make the served text no longer *verbatim* §5 —
    /// the property the round ratified and the yaml gate enforces — so
    /// the two stay separately readable and a test keeps them equal.
    #[test]
    fn the_required_phrase_is_the_phrase_the_warning_shows() {
        assert!(
            FOUNDATION_POSTURE_WARNING.contains(FOUNDATION_PHRASE),
            "the warning must instruct exactly the phrase the prompt \
             accepts; they have drifted"
        );

        // The gate must be able to fail: a phrase the warning does not
        // contain has to be rejected, or the assertion above would pass
        // over any string at all.
        assert!(!FOUNDATION_POSTURE_WARNING.contains("serve for profit"));
    }

    fn entry(state: &str, sent: Option<i64>, returns: Option<i64>) -> InFlightEntry {
        InFlightEntry {
            kind: "drain".into(),
            state: state.into(),
            dispatched_at_height: sent.into(),
            attempts: u32::from(sent.is_some()),
            funds_return_at: returns.into(),
            reserved: Some(shekyl_units::AtomicUnits::ZERO.into()).into(),
            reason: (state == "refused")
                .then(|| "The node refused its fee as too low.".to_owned())
                .into(),
        }
    }

    /// `stake acknowledge` clears through the newest ending `stake` showed,
    /// per kind; with nothing shown it refuses rather than clear unseen
    /// endings; opening another wallet forgets the heights.
    #[test]
    fn acknowledge_defaults_to_the_newest_ending_shown() {
        let rpc = crate::rpc_client::RpcSession::offline_for_test();
        rpc.set_open("w");
        let reply = serde_json::json!({ "outcomes": [
            {"kind": "drain", "outcome": "expired", "reason": "r", "at_height": 5_100, "funds": "returned"},
            {"kind": "drain", "outcome": "rejected", "reason": "r", "at_height": 5_300, "funds": "returned"},
            {"kind": "stake", "outcome": "expired", "reason": "r", "at_height": 5_200, "funds": "returned"},
        ]});
        super::note_shown_endings(&rpc, &reply);
        assert_eq!(rpc.shown_ending_height("drain"), Some(5_300));
        assert_eq!(rpc.shown_ending_height("stake"), Some(5_200));
        assert_eq!(rpc.shown_ending_height("exit"), None);
        let refused = super::cmd_acknowledge_outcome(&rpc, "exit").unwrap_err();
        assert!(
            refused.message.contains("Run \"stake\""),
            "{}",
            refused.message
        );
        rpc.set_open("other");
        assert_eq!(
            rpc.shown_ending_height("drain"),
            None,
            "another wallet starts fresh"
        );
    }

    /// Each state reads in the user's words, the kind as the command a
    /// person typed, and an unknown state is echoed rather than hidden.
    #[test]
    fn in_flight_lines_name_the_state_and_when_funds_return() {
        assert_eq!(
            in_flight_line(&entry("pending", None, None)),
            "return: waiting to be sent"
        );
        assert_eq!(
            in_flight_line(&entry("dispatched", Some(5_010), None)),
            "return: sent at block 5010, 1 attempt"
        );
        let refused = in_flight_line(&entry("refused", Some(5_010), Some(5_100)));
        assert!(refused.contains("fee as too low"), "{refused}");
        assert!(refused.contains("has passed block 5100"), "{refused}");
        assert!(in_flight_line(&entry("expired", None, Some(5_100))).contains("5100"));
        assert_eq!(
            in_flight_line(&entry("some_later_state", None, None)),
            "return: some_later_state"
        );
        let mut due = entry("pending", None, None);
        due.reason = Some(
            "Your stake is due, but network fees are above what its funds can pay.".to_owned(),
        )
        .into();
        let waiting = in_flight_line(&due);
        assert!(
            waiting.contains("waiting to be sent") && waiting.contains("network fees"),
            "a due stake's reason is shown: {waiting}"
        );
        let mut fetching = entry("gathering", None, None);
        fetching.kind = "stake".to_owned();
        fetching.reason = None.into();
        assert_eq!(
            in_flight_line(&fetching),
            "stake: fetching what it must keep"
        );
        fetching.reason = Some("3 of 7 are here.".to_owned()).into();
        assert!(in_flight_line(&fetching).contains("3 of 7"));
        fetching.state = "ready_to_fund".to_owned();
        let ready = in_flight_line(&fetching);
        assert!(
            ready.contains("stake confirm") && ready.contains("stake cancel"),
            "{ready}"
        );
        assert_eq!(kind_word("exit"), "release");
        assert_eq!(kind_word("stake"), "stake");
    }

    /// WR-Q6: a line says what the entry still holds, says nothing when it
    /// holds nothing, and says the amount is not known yet rather than
    /// imply nothing is held.
    #[test]
    fn an_in_flight_line_says_what_it_holds() {
        let holding = |reserved: Option<u64>| {
            let mut e = entry("pending", None, None);
            e.reserved = reserved
                .map(|n| shekyl_units::AtomicUnits::from_raw(n).into())
                .into();
            in_flight_line(&e)
        };
        assert_eq!(
            holding(Some(2_500_000_000)),
            format!(
                "return: waiting to be sent. It holds {}.",
                super::format_amount(2_500_000_000)
            )
        );
        assert_eq!(holding(Some(0)), "return: waiting to be sent");
        assert_eq!(
            holding(None),
            "return: waiting to be sent. What it holds shows once the staking scan has run."
        );

        // With an end date: only a record that holds something is said to
        // hold funds that return. A zero-fee claim reserves none.
        let refused = |reserved: Option<u64>| {
            let mut e = entry("refused", Some(5_010), Some(5_100));
            e.reserved = reserved
                .map(|n| shekyl_units::AtomicUnits::from_raw(n).into())
                .into();
            in_flight_line(&e)
        };
        assert_eq!(
            refused(Some(2_500_000_000)),
            format!(
                "return: refused. The node refused its fee as too low. It holds {}; if its \
                 transaction was not mined, that returns once the staking scan has passed \
                 block 5100.",
                super::format_amount(2_500_000_000)
            )
        );
        let nothing = refused(Some(0));
        assert_eq!(
            nothing,
            "return: refused. The node refused its fee as too low. It holds nothing. This \
             record stays until the staking scan has passed block 5100."
        );
        let unknown = refused(None);
        assert_eq!(
            unknown,
            "return: refused. The node refused its fee as too low. What it holds shows once \
             the staking scan has run. This record stays until the staking scan has passed \
             block 5100."
        );
        // A zero hold and an unread amount must not promise that passing
        // the end height will show whether the record was mined. A
        // zero-fee claim ends unconfirmed because the scan cannot see it.
        for line in [&nothing, &unknown] {
            for claim in [
                "funds",
                "returns",
                "set aside",
                "whether it was mined",
                "was mined",
                "mined",
            ] {
                assert!(!line.contains(claim), "{claim}: {line}");
            }
        }
    }

    #[test]
    fn serving_posture_renders_the_contract_spellings() {
        assert_eq!(serving_posture_display(None), "not serving");
        assert_eq!(serving_posture_display(Some("market")), "market");
        assert_eq!(
            serving_posture_display(Some("support_complete_tree")),
            "support complete tree (non-earning)"
        );
        assert_eq!(
            serving_posture_display(Some("future_arm")),
            "future_arm",
            "unknown spellings are echoed, never downgraded to not serving"
        );
    }

    #[test]
    fn a_priority_failure_is_said_once_it_happens() {
        use serde_json::json;

        assert_eq!(serving_priority_line(None), None);
        assert_eq!(serving_priority_line(Some(&json!(0))), None);
        assert_eq!(
            serving_priority_line(Some(&json!(1))).as_deref(),
            Some(
                "Serving could not lower its priority on 1 thread. \
                 It is still serving. The wallet log names the reason."
            )
        );
        assert_eq!(
            serving_priority_line(Some(&json!(3))).as_deref(),
            Some(
                "Serving could not lower its priority on 3 threads. \
                 It is still serving. The wallet log names the reason."
            )
        );
    }
}
