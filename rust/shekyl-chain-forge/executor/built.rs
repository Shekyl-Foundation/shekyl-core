// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The bodies a plan built, recorded so the identity test can re-sign one
//! of each kind. The runner appends them as it lists; the test reads them.
//! A popped reorg branch's body stays here and the test skips it.

use shekyl_chain_ingest::emission_assembly::PersonaPair;
use shekyl_types::BlockHeight;

/// A body the plan built, with what re-signing it takes
/// ([`shekyl_harness_spender::Spender::signed_under`]): the identity test's
/// proof leg re-signs one of each kind under another network's id.
#[derive(Clone, Debug)]
pub struct Built {
    /// The body as listed.
    pub body: shekyl_wire::Transaction,
    /// The height its block connected at.
    pub connecting: BlockHeight,
    /// What it is.
    pub kind: BuiltKind,
}

/// What a [`Built`] body is.
#[derive(Clone, Debug)]
pub enum BuiltKind {
    /// A spend of the miner's coinbases at these heights.
    Spend {
        /// The coinbases spent.
        coinbases: Vec<BlockHeight>,
    },
    /// Persona `slot`'s join of `shards`; none for a complete tree.
    Join {
        /// What the join spends.
        spends: JoinSpend,
        /// The persona.
        slot: u32,
        /// The shards joined.
        shards: Vec<u64>,
    },
    /// A spend of one coinbase paying the miner past the usual two outputs.
    Paying {
        /// The coinbase spent.
        coinbase: BlockHeight,
    },
    /// A coinbase spend paying a persona its plan's one funding output.
    Funding {
        /// The coinbase spent.
        coinbase: BlockHeight,
    },
    /// A post of persona `slot` spending its two coins: a Reinstate or a
    /// Release.
    Post {
        /// The persona.
        slot: u32,
    },
    /// A spend of one output a block paid: the miner's spend of an output
    /// in a discarded shard, or a ballast spend.
    Owned {
        /// The output's key.
        output_key: [u8; 32],
    },
    /// A spend of several outputs blocks paid: a measured block's spend
    /// (`CF-7`), or a persona's exit drain.
    OwnedMany {
        /// The outputs' keys, as sourced.
        output_keys: Vec<[u8; 32]>,
    },
    /// Persona `slot`'s emission claim.
    Claim {
        /// The persona.
        slot: u32,
        /// The block that paid the two coins.
        paid_at: BlockHeight,
        /// The persona's two coins the claim spends.
        pair: PersonaPair,
    },
}

/// What a join spends.
#[derive(Clone, Copy, Debug)]
pub enum JoinSpend {
    /// The one output the persona's funding paid.
    Funding {
        /// The output's key.
        output_key: [u8; 32],
        /// The block that paid it.
        paid_at: BlockHeight,
    },
    /// A kept coinbase of the miner's: `join-all`'s joins (`CF-7`).
    Coinbase(BlockHeight),
}
