// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What a market stake is asked for in, and what it answers it would commit
//! to (`docs/design/MARKET_STAKE_ENTRY.md` SL-D9, SL-D10).
//!
//! `get_stake_quote` and `stake` read the same three fields, so a request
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

use crate::error::WalletRpcError;

/// The method's name in the contract.
pub const GET_STAKE_QUOTE: &str = "get_stake_quote";

/// How a market stake says what to commit to. Exactly one of three: a list
/// of shards, an amount of storage, or an amount of money. A list may carry
/// an amount beside it, the money to put on that list.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StakeChoiceParams {
    /// The stake, as decimal atomic units, before the cover.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount: Option<AtomicUnitsString>,
    /// The shards to hold, in any order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shard_ids: Option<Vec<u64>>,
    /// The storage offered, in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_bytes: Option<u64>,
}

impl std::fmt::Debug for StakeChoiceParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StakeChoiceParams(<redacted shard set>)")
    }
}

impl StakeChoiceParams {
    /// The market choice these fields name.
    ///
    /// # Errors
    ///
    /// [`WalletRpcError::InvalidParams`] when they name none, or two that
    /// cannot both hold.
    pub fn into_market(self) -> Result<ShardChoice, WalletRpcError> {
        match (self.shard_ids, self.storage_bytes, self.amount) {
            (Some(shard_ids), None, amount) => Ok(ShardChoice::Named {
                shard_ids,
                amount: amount.map(shekyl_units::AtomicUnitsString::to_atomic_units),
            }),
            (None, Some(bytes), None) => Ok(ShardChoice::Storage { bytes }),
            (None, None, Some(amount)) => Ok(ShardChoice::Amount(amount.to_atomic_units())),
            (None, None, None) => Err(WalletRpcError::InvalidParams(
                "say what to stake: amount, shard_ids or storage_bytes".into(),
            )),
            (_, Some(_), _) => Err(WalletRpcError::InvalidParams(
                "storage_bytes is given alone: the storage decides the shards and the amount"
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
        match (self.amount, self.shard_ids, self.storage_bytes) {
            (Some(amount), None, None) => Ok(amount.to_atomic_units()),
            _ => Err(WalletRpcError::InvalidParams(
                "a complete-tree stake takes an amount, and neither shard_ids nor storage_bytes"
                    .into(),
            )),
        }
    }
}

/// `get_stake_quote`'s result: the disclosure shown before anything is saved
/// (SL-D10). Staking these `shard_ids` at this `amount` commits to exactly
/// this. Amounts are decimal atomic units.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StakeQuoteResult {
    /// The shards the stake would hold, ascending.
    pub shard_ids: Vec<u64>,
    /// The storage they take, in bytes.
    pub storage_bytes: u64,
    /// The bond locked until the stake is released and its cooldown passes.
    pub bond: AtomicUnitsString,
    /// The fee of posting the bond, at today's rate.
    pub post_fee: AtomicUnitsString,
    /// The fee of releasing it, at today's rate, carried so the stake can
    /// end.
    pub release_fee: AtomicUnitsString,
    /// What is sent to fund the stake, before the cover and the network fee
    /// of the send itself.
    pub amount: AtomicUnitsString,
    /// The least privacy cover added on top of `amount`.
    pub cover_min: AtomicUnitsString,
    /// The most privacy cover added on top of it.
    pub cover_max: AtomicUnitsString,
    /// Whole epochs that must pass after the last one served before a
    /// release returns the bond.
    pub cooldown_epochs: u64,
    /// The blocks in one epoch.
    pub epoch_blocks: u64,
    /// How many missed epochs, out of `slash_window_epochs`, lose a shard's
    /// share of the bond.
    pub slash_missed_epochs: u32,
    /// The last epochs a shard's service is judged over.
    pub slash_window_epochs: u32,
    /// What the set would earn over one epoch at the last settled epoch's
    /// budget and work. `null`: not known yet.
    pub expected_pay: Nullable<AtomicUnitsString>,
    /// The first block that can carry the bond, when a named shard has no
    /// price yet. `null`: it can be carried now.
    pub admissible_height: Nullable<u64>,
}

impl std::fmt::Debug for StakeQuoteResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StakeQuoteResult(<redacted shard set>)")
    }
}

impl From<StakeQuote> for StakeQuoteResult {
    fn from(quote: StakeQuote) -> Self {
        Self {
            shard_ids: quote.shard_ids,
            storage_bytes: quote.storage_bytes,
            bond: quote.bond.into(),
            post_fee: quote.post_fee.into(),
            release_fee: quote.release_fee.into(),
            amount: quote.amount.into(),
            cover_min: quote.cover_min.into(),
            cover_max: quote.cover_max.into(),
            cooldown_epochs: quote.cooldown_epochs,
            epoch_blocks: quote.epoch_blocks,
            slash_missed_epochs: quote.slash_missed_epochs,
            slash_window_epochs: quote.slash_window_epochs,
            expected_pay: Nullable::from(quote.expected_pay.map(AtomicUnitsString::from)),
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
            read(json!({ "shard_ids": [4, 1] })),
            Ok(ShardChoice::Named { shard_ids, amount: None }) if shard_ids == [4, 1]
        ));
        assert!(matches!(
            read(json!({ "shard_ids": [4], "amount": "7" })),
            Ok(ShardChoice::Named { amount: Some(a), .. }) if a == AtomicUnits::from_raw(7)
        ));
        assert!(matches!(
            read(json!({ "storage_bytes": 9 })),
            Ok(ShardChoice::Storage { bytes: 9 })
        ));
        assert!(matches!(
            read(json!({ "amount": "7" })),
            Ok(ShardChoice::Amount(a)) if a == AtomicUnits::from_raw(7)
        ));
    }

    /// Nothing named, or two things that cannot both hold, is refused: the
    /// wallet never picks between them.
    #[test]
    fn a_request_that_names_none_or_two_is_refused() {
        for params in [
            json!({}),
            json!({ "storage_bytes": 9, "amount": "7" }),
            json!({ "storage_bytes": 9, "shard_ids": [1] }),
            json!({ "storage_bytes": 9, "shard_ids": [1], "amount": "7" }),
        ] {
            assert!(
                matches!(read(params.clone()), Err(WalletRpcError::InvalidParams(_))),
                "{params}"
            );
        }
        for params in [
            json!({}),
            json!({ "amount": "7", "shard_ids": [1] }),
            json!({ "amount": "7", "storage_bytes": 9 }),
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
