// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The archival layer's reads: the claim source, shard coverage and a
//! closed shard's view.

use crate::hash::HashHex;
use crate::kinds::{BoundedList, Bytes, Count, Duration, Height, Integer, Micro, Milli, Size};
use crate::nullable::Nullable;
use shekyl_units::wire::AtomicUnitsString as Amount;

crate::wire_object! {
    /// `archival_claim_show`'s selector.
    ["archival"]
    pub struct PersonaQuery {
        pub persona: HashHex,
    }
}

crate::wire_keywords! {
    /// What a persona holds.
    pub enum Holding {
        Shards = "shards",
        CompleteTree = "complete-tree",
    }
}

crate::wire_object! {
    /// An interval of settlement epochs the bond failed, inclusive.
    ["bond failure"]
    pub struct Failure {
        pub from: Integer,
        pub to: Integer,
    }
}

crate::wire_object! {
    /// A bond in an epoch.
    ["bond"]
    pub struct ClaimBond {
        pub joined_epoch: Integer,
        pub failure: Vec<Failure>,
    }
}

crate::wire_object! {
    /// A shard in an epoch.
    ["shard"]
    pub struct ClaimShard {
        pub id: Integer,
        pub freeze_height: Height,
        pub segment: bool,
    }
}

crate::wire_object! {
    /// A credit pair: indices into the epoch's bonds and shards.
    ["credit"]
    pub struct Credit {
        pub bond: Integer,
        pub shard: Integer,
    }
}

crate::wire_object! {
    /// One settlement epoch.
    ["epoch"]
    pub struct Epoch {
        pub id: Integer,
        pub closing_height: Height,
        pub work: Milli,
        /// The frozen close row's budget; `null` until the claim verify's
        /// citing gate admits the epoch.
        pub budget: Nullable<Amount>,
        pub bond: Vec<ClaimBond>,
        pub shard: Vec<ClaimShard>,
        pub credit: Vec<Credit>,
        /// The claiming bond's index; `null` for none.
        pub claimant: Nullable<Integer>,
    }
}

/// The most epochs a claim source names: the claim window, `W` epochs
/// below the settled one (`shekyl_types`' `MAX_CLAIM_AGE_W_EPOCHS`).
/// Derived; `shekyl-daemon-rpc` pins the two equal.
pub const CLAIM_EPOCH_MAX: usize = 26;

/// The most shards a persona holds, and so the most it is Served on in an
/// epoch (`shekyl_types`' `MAX_HOLDINGS_SHARDS`,
/// `CLAIM_VERIFY_PERSONA_VIEW.md` CVP-D7). Derived; `shekyl-daemon-rpc`
/// pins the two equal.
pub const CLAIM_SHARD_MAX: usize = 4_096;

/// The most claimed epochs a bond record keeps (`shekyl_types`'
/// `MAX_CLAIMED_EPOCH_ENTRIES`). Derived; `shekyl-daemon-rpc` pins the two
/// equal.
pub const CLAIMED_EPOCH_MAX: usize = 32;

crate::wire_object! {
    /// A shard the persona was Served on in an epoch, with the two stored
    /// facts its work reads (`CLAIM_VERIFY_PERSONA_VIEW.md` CVP-D1).
    ["shard"]
    pub struct ServedShard {
        pub id: Integer,
        /// The epoch's member count on the shard, the persona among it
        /// (`archival_r_market`): the count `shard_coverage` names
        /// `served_count`.
        pub served_count: Count,
        /// The height of the block that closed the shard
        /// (`archival_shard_close`), when the shard is below the epoch's
        /// closed-shard count; `null`: the shard is open at the epoch
        /// (CVP-D4). `shard_fetch` and `shard_coverage`'s `unfinal` name the
        /// same height `closing_height`.
        pub closing_height: Nullable<Height>,
    }
}

crate::wire_object! {
    /// One epoch the persona was a market member at and has not claimed:
    /// the persona-sized view a claim reads (CVP-D1, CVP-D7).
    ["epoch"]
    pub struct EpochView {
        pub id: Integer,
        pub closing_height: Height,
        /// The epoch's stored `Σwork(E)`.
        pub work: Milli,
        /// The epoch's stored budget.
        pub budget: Amount,
        /// The shards the persona was Served on, by id, ascending: as many
        /// as its member row counts.
        pub shard: BoundedList<ServedShard, CLAIM_SHARD_MAX>,
    }
}

crate::wire_object! {
    /// A persona's emission claim source.
    ["archival claim"]
    pub struct ClaimSource {
        pub height: Height,
        /// The hash of the block at `height`, in the same snapshot (IG-Q84).
        pub hash: HashHex,
        pub settled_epoch: Integer,
        /// `null`: no bond record.
        pub joined_epoch: Nullable<Integer>,
        pub holding: Holding,
        pub shard: Vec<Integer>,
        pub claimed: Vec<Integer>,
        pub bond_total: Amount,
        pub failure_count: Count,
        /// The last epoch in which the record passed a draw, when that is
        /// inside the release cooldown's window (the last
        /// `RELEASE_COOLDOWN_EPOCHS` epochs through the next block's).
        /// `null`: it never passed one, or its last pass is older than the
        /// window — for a release the two are one fact (CEN-J16).
        pub served_epoch: Nullable<Integer>,
        /// The hash of the release's two outputs the join registered
        /// (`REGISTERED_EXIT_OUTPUTS.md` REO-D2): a release connects only if
        /// its outputs hash to it (CEN-J38). `null`: no bond record.
        pub exit_outputs: Nullable<HashHex>,
        pub epoch: Vec<Epoch>,
    }
}

crate::wire_object! {
    /// One shard's coverage.
    ["shard"]
    pub struct CoverageShard {
        pub id: Integer,
        pub bonded_count: Count,
        /// The holders the last settlement pass counted serving. `null` when
        /// no pass has priced the shard, and no join to it is admitted yet;
        /// `0` is a priced shard nobody served.
        pub served_count: Nullable<Count>,
        pub freeze_height: Height,
        pub scarcity: Micro,
        /// `null` when not estimated.
        pub profit: Nullable<Amount>,
    }
}

crate::wire_object! {
    /// A shard that is closed and not final: the chain can still undo the
    /// block that closed it, so no bond can name it and nobody holds it.
    ["shard"]
    pub struct UnfinalShard {
        pub id: Integer,
        pub closing_height: Height,
        /// The first height the shard is final as of.
        pub final_height: Height,
    }
}

crate::wire_object! {
    /// Holders per shard.
    ["shard coverage"]
    pub struct Coverage {
        pub height: Height,
        pub leaf_count: Count,
        pub frozen_count: Count,
        pub settled_epoch: Integer,
        /// `null` before the first settlement pass.
        pub budget: Nullable<Amount>,
        /// `null` before the first settlement pass.
        pub work: Nullable<Milli>,
        /// Together with `unfinal`, at most the shards the reader counts
        /// to its own tip (the wallet's `coverage_shards`): the chain's
        /// closed shards grow with it, so no figure fixed here holds them.
        pub shard [reader "coverage_shards" with ["unfinal"]]: Vec<CoverageShard>,
        /// The closed shards `shard` leaves out, oldest first. With it the
        /// reply names every closed shard.
        pub unfinal [reader "coverage_shards" with ["shard"]]: Vec<UnfinalShard>,
    }
}

crate::wire_object! {
    /// `shard_fetch`'s and `shard_show`'s argument.
    ["shard"]
    pub struct ShardId {
        pub id: Integer,
    }
}

crate::wire_object! {
    /// A closed shard's view.
    ["shard"]
    pub struct ShardView {
        pub id: Integer,
        pub hash: HashHex,
        pub size: Size,
        pub block_count: Count,
        pub tx_count: Count,
        pub output_count: Count,
        pub coinbase_output_count: Count,
        pub duration: Duration,
        pub closing_height: Height,
    }
}

/// The most bytes a shard's body is: `shekyl_types`' `SHARD_LENGTH`.
/// Derived; `shekyl-daemon-rpc` pins the two equal.
pub const SHARD_BODY_MAX: usize = 3_000_000;

crate::wire_object! {
    /// A closed, final shard's body (`shard_show`, `SL-D18`): its frame
    /// (`shekyl_wire::shard_frame`), every member transaction's `pqc_auths`
    /// and prunable bytes in chain order, as a holder served it and this
    /// daemon verified it against its retained rows. The caller checks it
    /// again against its own scan; it trusts the daemon for nothing
    /// (`WSS-Q9`).
    ["shard"]
    pub struct ShardBody {
        pub id: Integer,
        pub body [bytes SHARD_BODY_MAX]: Bytes,
    }
}
