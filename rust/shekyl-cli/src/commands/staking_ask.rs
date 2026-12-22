// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `stake add`, `stake join`, `stake confirm` and `stake cancel`: the ask,
//! shown and agreed before anything is saved
//! (`MARKET_STAKE_ENTRY.md` SL-D10, SL-D19).

use serde_json::{json, Value};
use shekyl_units::AtomicUnits;
use shekyl_wallet_rpc::stake_request::{
    StakeChoiceParams, StakeConfirmParams, StakePosture, StakeQuoteResult, STAKE_CANCEL,
    STAKE_CONFIRM, STAKE_QUOTE,
};

use super::super::scripted;
use super::super::{confirm_money, format_amount, read_password, require_open};
use super::staking_disclosure;
use crate::outcome::{failed, nothing_sent, CommandFailed, CommandResult, Presentation};
use crate::rpc_client::{params, RpcSession};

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
    source: Option<&scripted::PasswordSource>,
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
        for line in staking_disclosure::lines(&quote) {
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

    confirm_money(presentation, "Stake these funds?", action, yes)?;

    let password = match source {
        Some(source) => source
            .read()
            .map_err(|fault| scripted::secret_refused(&fault))?,
        None if presentation.interactive() => read_password("Wallet password: ")?,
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
    for line in staking_disclosure::lines(&quote) {
        presentation.disclose(&line);
    }
    confirm_money(presentation, "Fund this stake?", "stake confirm", yes)?;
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

#[cfg(test)]
mod tests {
    use super::FOUNDATION_PHRASE;
    use shekyl_wallet_rpc::FOUNDATION_POSTURE_WARNING;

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
}
