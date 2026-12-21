// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Staking commands over the WI-RPC-1 staking surface (WI-RPC-2b):
//! `stake`, `staked_balance`, `staked_outputs`, `staking_info`, and the
//! WI-RPC-5 archival principal actions `drain_balance`, `drain`.
//!
//! `stake add`, `stake join`, `stake confirm` and `stake cancel` — the ask,
//! shown before anything is saved — are `staking_ask`.
//!
//! The user asks to stake; the protocol dance (persona derivation, P-scan,
//! bond assembly, dispatch) stays hidden per rule 81. Read commands surface
//! the never-conflated staked-balance breakdown exactly as the RPC reports
//! it. The WI-RPC-5 actions carry no fee/destination/slot parameters by
//! contract — the parser refuses flag-shaped tokens before anything reaches
//! the wire, and the copy talks about "staking funds" and "this wallet",
//! never personas or slots (rule 81).

use crate::outcome::{failed, refusal, CommandResult, Presentation};
use serde_json::{json, Value};
use shekyl_wallet_rpc::types::{
    CollectUnstakedResult, DrainResult, DrainVerdictView, StakingOutcomeEntry, SweepPassView,
    UnstakeResult, UnstakeStopped,
};

use super::{format_amount, opt_amount, require_open};
use crate::rpc_client::RpcSession;

#[path = "staking_disclosure.rs"]
mod staking_disclosure;
#[path = "staking_lines.rs"]
mod staking_lines;
use staking_lines::{kind_word, print_staking_work};

#[path = "staking_ask.rs"]
mod staking_ask;
pub use staking_ask::{cmd_stake, cmd_stake_cancel, cmd_stake_confirm, StakeTarget};
pub(crate) use staking_ask::{show_stake_cancelled, show_stake_confirmed, show_stake_saved};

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

/// What follows a staking transaction the node has queued. The wallet offers
/// it again only while it is open, so the text promises no more than that.
fn show_queued_follow_up() {
    crate::out_line!(
        "Your node is catching up or busy, and will check it as soon as it can. \
         You do not need to send it again: while this wallet is open it offers \
         the same transaction until the node has checked it. If the network \
         never takes it, the funds become free to move again."
    );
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
            DrainVerdictView::Queued => {
                crate::out_line!("Return queued: {}", result.tx_hash);
                show_queued_follow_up();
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
    presentation.say("new bond. After the release the wallet brings the money back to this");
    presentation.say("balance by itself, while it is open.");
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
            UnstakeResult::Stopped(UnstakeStopped { onion_down }) => {
                crate::out_line!("Your stake is stopped and earns nothing more.");
                if !onion_down {
                    crate::out_line!("It did not report stopping in time; it is not served again");
                    crate::out_line!("once this wallet is next opened.");
                }
                crate::out_line!("The wallet posts the release by itself when the waiting period");
                crate::out_line!("ends, then brings the money back to this balance. Keep it open");
                crate::out_line!("from time to time; \"stake info\" shows how far it is.");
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
    presentation.say("collected funds.");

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
            CollectUnstakedResult::Swept(pass) => {
                crate::out_line!(
                    "Collection sent: {} ({} SKL on the way to this wallet).",
                    pass.tx_hash,
                    pass.swept.to_atomic_units().to_skl_string(),
                );
                show_what_remains(&pass);
            }
            CollectUnstakedResult::Queued(pass) => {
                crate::out_line!(
                    "Collection queued: {} ({} SKL).",
                    pass.tx_hash,
                    pass.swept.to_atomic_units().to_skl_string(),
                );
                show_queued_follow_up();
                show_what_remains(&pass);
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

/// What a collection pass leaves behind, on this release and on others.
fn show_what_remains(pass: &SweepPassView) {
    let remainder = pass.remainder.to_atomic_units();
    if remainder.is_zero() && pass.another_pool_remains {
        crate::out_line!(
            "This collection is complete, but released funds from \
             another release still remain."
        );
        crate::out_line!("Run \"stake collect\" again once this pass confirms.");
    } else if remainder.is_zero() {
        crate::out_line!(
            "Nothing further remains: once this confirms, the \
             collection is complete."
        );
    } else {
        crate::out_line!(
            "{} SKL still remains in the staking balance (not yet \
             spendable, or beyond this pass's size).",
            remainder.to_skl_string()
        );
        crate::out_line!("Run \"stake collect\" again once this pass confirms.");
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
    use super::{kind_word, serving_posture_display, serving_priority_line};
    use shekyl_wallet_rpc::types::InFlightEntry;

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
        let mut offered = entry("dispatched", Some(5_010), None);
        assert_eq!(
            in_flight_line(&offered),
            "return: offered to the node at block 5010, not confirmed. Offered once."
        );
        offered.attempts = 3;
        assert_eq!(
            in_flight_line(&offered),
            "return: first offered to the node at block 5010, not confirmed. Offered 3 times."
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
        fetching.state = "ready".to_owned();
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
