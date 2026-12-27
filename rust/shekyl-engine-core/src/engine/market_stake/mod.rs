// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What a user asks for when they stake, and what that comes to
//! (`docs/design/MARKET_STAKE_ENTRY.md` SL-D9, SL-D10, SL-D16).
//!
//! A [`StakeRequest`] names the obligation. A market request picks its shards
//! one of three ways ([`ShardChoice`]): a list, an amount of storage, or an
//! amount of money. `choose` turns the choice into a set of shards, the money
//! that set needs and the block it can first be bonded at. It is a function of
//! values: the node's coverage, the price and the random source
//! are arguments, so the same body answers a quote and a stake.
//!
//! **Every set leaves here ascending.** The order of a bond's shard list is
//! on the chain, and a list in the order a user typed it would set that bond
//! apart from a drawn one.
//!
//! **Nothing that names a shard set is logged** (SL-D12), so every type here
//! that holds one writes its own `Debug`.

use shekyl_types::{BlockHeight, ShardId};
use shekyl_units::AtomicUnits;

mod choose;
mod quote;

pub(crate) use choose::{choose, AdmissionClock, ChosenStake};
pub use quote::StakeQuote;
pub(crate) use quote::{
    authorize_stake_funding, counted_shards, coverage_ceiling, PreparedStake, StakePricer,
};

/// What a stake asks for: which obligation the bond takes on
/// (`COMPLETETREE_ACTIVATION.md` D-3), and how much of it.
///
/// There is no default. A defaulted parameter makes one posture reachable
/// without anyone naming it (`ARCHIVAL_BOND_CONSTRUCTION.md` §9.1), and the
/// complete tree is a permanent, non-earning obligation of unbounded size.
/// The warning that must precede that choice is the RPC boundary's and the
/// CLI's (D-4): the engine has no user to warn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StakeRequest {
    /// Ordinary market staking: a bond over chosen shards, inside the reward
    /// market.
    Market(ShardChoice),
    /// The Foundation whole-corpus archival backstop: `CompleteTree`
    /// holdings, outside the reward market and fully inside the penalty
    /// economy.
    SupportCompleteTree {
        /// The stake, before the system-drawn padding.
        amount: AtomicUnits,
    },
}

/// The three ways to say what to commit to (SL-D10).
#[derive(Clone, PartialEq, Eq)]
pub enum ShardChoice {
    /// These shards, as given (SL-D9).
    Named {
        /// The shard ids, in any order.
        shard_ids: Vec<u64>,
        /// The stake, or `None` for exactly what the set needs.
        amount: Option<AtomicUnits>,
    },
    /// This much storage, in bytes, filled by the draw.
    Storage {
        /// The storage offered.
        bytes: u64,
    },
    /// As many drawn shards as this amount covers.
    Amount(AtomicUnits),
}

impl std::fmt::Debug for ShardChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Named { .. } => "Named(<redacted shard set>)",
            Self::Storage { .. } => "Storage",
            Self::Amount(_) => "Amount",
        })
    }
}

/// Why no shard can be bonded (SL-D16). Each carries the fact that ends it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NothingToBond {
    /// The chain has not filled its first shard.
    #[error("no shard has closed yet")]
    NoneClosed,
    /// Shards have closed, and the chain can still undo each of them.
    #[error("no closed shard is final yet; the first is final at block {final_at}")]
    NoneFinal {
        /// The first height a closed shard is final as of.
        final_at: BlockHeight,
    },
    /// Shards are final, and no settlement pass has priced one.
    #[error(
        "the final shards are not priced yet; the first can be bonded from block {admissible_at}"
    )]
    NonePriced {
        /// The first height a join onto one of them connects at.
        admissible_at: BlockHeight,
    },
}

/// Why a shard a user named cannot be bonded yet (SL-D9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShardNotReady {
    /// The chain has not filled it.
    NotClosed,
    /// It has closed, and the chain can still undo the block that closed it.
    NotFinal {
        /// The block that closed it.
        closed_at: BlockHeight,
        /// The first height it is final as of.
        final_at: BlockHeight,
        /// The node's tip when it answered.
        as_of: BlockHeight,
    },
}

impl std::fmt::Display for ShardNotReady {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotClosed => f.write_str("has not closed yet"),
            Self::NotFinal { final_at, .. } => {
                write!(f, "is not final until block {final_at}")
            }
        }
    }
}

/// Why a request does not describe a stake at all: the caller's to correct,
/// whatever the chain holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidShardChoice {
    /// The list names no shard.
    #[error("name at least one shard")]
    Empty,
    /// The list repeats a shard.
    #[error("shard {shard} is named more than once")]
    Duplicate {
        /// The repeated shard.
        shard: ShardId,
    },
    /// The list is longer than one bond can hold.
    #[error("{named} shards are named, and one bond holds at most {limit}")]
    TooMany {
        /// How many were named.
        named: usize,
        /// [`MAX_HOLDINGS_SHARDS`](shekyl_archival_retention::MAX_HOLDINGS_SHARDS).
        limit: usize,
    },
    /// The storage offered does not hold one shard.
    #[error("{offered} bytes are offered, and one shard needs {shard_bytes}")]
    StorageBelowOneShard {
        /// The storage offered.
        offered: u64,
        /// One shard's length.
        shard_bytes: u64,
    },
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
