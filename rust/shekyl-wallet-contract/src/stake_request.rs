// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What a market stake is asked for in, and what it answers it would commit
//! to (`docs/design/MARKET_STAKE_ENTRY.md` SL-D9, SL-D10).
//!
//! `stake_quote` and `stake` read the same three fields, so a request
//! means the same thing to both. They live here so an embedding wallet's
//! adapter and the wallet server cannot read them differently.
//!
//! The types that hold a shard set write their own `Debug`: nothing that
//! names one is logged (SL-D12).

use serde::{Deserialize, Serialize};
use shekyl_engine_core::{ShardChoice, StakeQuote};
use shekyl_rpc_types::Nullable;
use shekyl_types::BlockHeight;
use shekyl_units::AtomicUnitsString;

use crate::wire_names;

use crate::error::WalletRpcError;

/// The quote's name in the contract.
pub const STAKE_QUOTE: &str = "stake_quote";
/// The agreement's name in the contract.
pub const STAKE_CONFIRM: &str = "stake_confirm";
/// The cancellation's name in the contract.
pub const STAKE_CANCEL: &str = "stake_cancel";

/// Which archival obligation a bond takes on (`COMPLETETREE_ACTIVATION.md`
/// D-3, D-4). Spelled here rather than read from the engine's type, so
/// neither can redefine the other unseen.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StakePosture {
    /// Ordinary market staking: the default, and the bounded obligation.
    #[default]
    Market,
    /// The Foundation whole-corpus backstop, reachable only with its
    /// acknowledgment.
    SupportCompleteTree,
}

/// `stake_confirm`'s parameters: the owner agrees to fund the stake that
/// waits (`MARKET_STAKE_ENTRY.md` SL-D19).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StakeConfirmParams {
    /// The `amount` the owner was shown by `stake_quote`.
    pub amount: AtomicUnitsString,
}
wire_names!(["stake"] struct StakeConfirmParams { amount });

/// How a market stake says what to commit to. Exactly one of three: a list
/// of shards, an amount of storage, or an amount of money. A list may carry
/// an amount beside it, the money to put on that list.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StakeChoiceParams {
    /// The stake, as decimal atomic units, before the padding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount: Option<AtomicUnitsString>,
    /// The shards to hold, in any order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shard: Option<Vec<u64>>,
    /// The storage offered, in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archival_size: Option<u64>,
}
wire_names!(["stake"] struct StakeChoiceParams { amount, shard, archival_size });

impl std::fmt::Debug for StakeChoiceParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StakeChoiceParams(<redacted shard set>)")
    }
}

impl StakeChoiceParams {
    /// Whether no way in is named. `stake_quote` then quotes the stake that
    /// waits to be funded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// The market choice these fields name.
    ///
    /// # Errors
    ///
    /// [`WalletRpcError::InvalidParams`] when they name none, or two that
    /// cannot both hold.
    pub fn into_market(self) -> Result<ShardChoice, WalletRpcError> {
        match (self.shard, self.archival_size, self.amount) {
            (Some(shard_ids), None, amount) => Ok(ShardChoice::Named {
                shard_ids,
                amount: amount.map(shekyl_units::AtomicUnitsString::to_atomic_units),
            }),
            (None, Some(bytes), None) => Ok(ShardChoice::Storage { bytes }),
            (None, None, Some(amount)) => Ok(ShardChoice::Amount(amount.to_atomic_units())),
            (None, None, None) => Err(WalletRpcError::InvalidParams(
                "say what to stake: amount, shard or archival_size".into(),
            )),
            (_, Some(_), _) => Err(WalletRpcError::InvalidParams(
                "archival_size is given alone: the storage decides the shards and the amount"
                    .into(),
            )),
        }
    }

    /// The amount alone, for the complete-tree posture, whose set is the
    /// whole tree.
    ///
    /// # Errors
    ///
    /// [`WalletRpcError::InvalidParams`] when the amount is missing, or when
    /// shards or storage are named beside it.
    pub fn into_complete_tree_amount(self) -> Result<shekyl_units::AtomicUnits, WalletRpcError> {
        match (self.amount, self.shard, self.archival_size) {
            (Some(amount), None, None) => Ok(amount.to_atomic_units()),
            _ => Err(WalletRpcError::InvalidParams(
                "a complete-tree stake takes an amount, and neither shard nor archival_size".into(),
            )),
        }
    }
}

/// `stake_quote`'s result: the disclosure shown before anything is saved
/// (SL-D10). Staking these `shard`s at this `amount` commits to exactly
/// this. Amounts are decimal atomic units.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StakeQuoteResult {
    /// Which obligation the bond takes on. A quote of a new choice is always
    /// `market`; a saved stake is quoted as what it is.
    pub posture: StakePosture,
    /// The shards the stake would hold, ascending. Empty for
    /// `support_complete_tree`, which holds every one.
    pub shard: Vec<u64>,
    /// The storage they take, in bytes. For `support_complete_tree`, what the
    /// whole set takes today; it grows with the chain.
    pub archival_size: u64,
    /// The bond locked until the stake is released and its cooldown passes.
    pub bond_total: AtomicUnitsString,
    /// The fee of posting the bond, at today's rate.
    pub post_fee: AtomicUnitsString,
    /// The fee of releasing it, at today's rate, carried so the stake can
    /// end.
    pub release_fee: AtomicUnitsString,
    /// The fee of collecting the released bond, at today's rate, carried so
    /// the bond can come back.
    pub collect_fee: AtomicUnitsString,
    /// The least fee of the send that funds the stake, at today's rate, paid
    /// beside `amount`. It is more when the wallet has to spend several coins.
    pub funding_fee: AtomicUnitsString,
    /// What is sent to fund the stake, before the padding and `funding_fee`.
    pub amount: AtomicUnitsString,
    /// The least privacy padding added on top of `amount`.
    pub padding_min: AtomicUnitsString,
    /// The most privacy padding added on top of it.
    pub padding_max: AtomicUnitsString,
    /// The blocks, counted from the start of the last epoch served, before a
    /// release returns the bond.
    pub cooldown_blocks: u64,
    /// The blocks in one epoch.
    pub epoch_blocks: u64,
    /// How many missed epochs, out of the last `slash_epoch_count` checked,
    /// lose a shard's share of the bond.
    pub slash_failure_count: u32,
    /// How many of a shard's last checked epochs are counted over.
    pub slash_epoch_count: u32,
    /// What the set would earn over one epoch at the last settled epoch's
    /// budget and work. `null`: not known yet.
    pub profit: Nullable<AtomicUnitsString>,
    /// The first block that can carry the bond, when a named shard has no
    /// price yet. `null`: it can be carried now.
    pub admissible_height: Nullable<u64>,
}
wire_names!(["stake quote"] struct StakeQuoteResult {
    posture, shard, archival_size, bond_total, post_fee, release_fee, collect_fee, funding_fee,
    amount, padding_min, padding_max, cooldown_blocks, epoch_blocks, slash_failure_count,
    slash_epoch_count, profit, admissible_height,
});

impl std::fmt::Debug for StakeQuoteResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StakeQuoteResult(<redacted shard set>)")
    }
}

impl From<StakeQuote> for StakeQuoteResult {
    fn from(quote: StakeQuote) -> Self {
        Self {
            posture: if quote.complete_tree {
                StakePosture::SupportCompleteTree
            } else {
                StakePosture::Market
            },
            shard: quote.shard_ids,
            archival_size: quote.archival_size,
            bond_total: quote.bond_total.into(),
            post_fee: quote.post_fee.into(),
            release_fee: quote.release_fee.into(),
            collect_fee: quote.collect_fee.into(),
            funding_fee: quote.funding_fee.into(),
            amount: quote.amount.into(),
            padding_min: quote.padding_min.into(),
            padding_max: quote.padding_max.into(),
            cooldown_blocks: quote.cooldown_blocks,
            epoch_blocks: quote.epoch_blocks,
            slash_failure_count: quote.slash_failure_count,
            slash_epoch_count: quote.slash_epoch_count,
            profit: Nullable::from(quote.profit.map(AtomicUnitsString::from)),
            admissible_height: Nullable::from(quote.admissible_at.map(BlockHeight::to_raw)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use shekyl_units::AtomicUnits;

    fn read(params: serde_json::Value) -> Result<ShardChoice, WalletRpcError> {
        serde_json::from_value::<StakeChoiceParams>(params)
            .expect("the fields parse")
            .into_market()
    }

    /// The three ways in, each read as itself.
    #[test]
    fn each_way_in_is_read_as_itself() {
        assert!(matches!(
            read(json!({ "shard": [4, 1] })),
            Ok(ShardChoice::Named { shard_ids, amount: None }) if shard_ids == [4, 1]
        ));
        assert!(matches!(
            read(json!({ "shard": [4], "amount": "7" })),
            Ok(ShardChoice::Named { amount: Some(a), .. }) if a == AtomicUnits::from_raw(7)
        ));
        assert!(matches!(
            read(json!({ "archival_size": 9 })),
            Ok(ShardChoice::Storage { bytes: 9 })
        ));
        assert!(matches!(
            read(json!({ "amount": "7" })),
            Ok(ShardChoice::Amount(a)) if a == AtomicUnits::from_raw(7)
        ));
    }

    /// A request that names nothing is the one `stake_quote` reads as a
    /// question about the stake that waits (SL-D19); one that names an empty
    /// list is not.
    #[test]
    fn only_a_request_that_names_nothing_is_empty() {
        let empty = |params| {
            serde_json::from_value::<StakeChoiceParams>(params)
                .expect("the fields parse")
                .is_empty()
        };
        assert!(empty(json!({})));
        assert!(!empty(json!({ "shard": [] })));
        assert!(!empty(json!({ "amount": "0" })));
    }

    /// Nothing named, or two things that cannot both hold, is refused: the
    /// wallet never picks between them.
    #[test]
    fn a_request_that_names_none_or_two_is_refused() {
        for params in [
            json!({}),
            json!({ "archival_size": 9, "amount": "7" }),
            json!({ "archival_size": 9, "shard": [1] }),
            json!({ "archival_size": 9, "shard": [1], "amount": "7" }),
        ] {
            assert!(
                matches!(read(params.clone()), Err(WalletRpcError::InvalidParams(_))),
                "{params}"
            );
        }
        for params in [
            json!({}),
            json!({ "amount": "7", "shard": [1] }),
            json!({ "amount": "7", "archival_size": 9 }),
        ] {
            let given: StakeChoiceParams =
                serde_json::from_value(params.clone()).expect("the fields parse");
            assert!(
                matches!(
                    given.into_complete_tree_amount(),
                    Err(WalletRpcError::InvalidParams(_))
                ),
                "{params}"
            );
        }
    }
}
