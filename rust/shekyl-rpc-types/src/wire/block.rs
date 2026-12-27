// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Blocks: headers, bodies, the template, submission, proof of work and
//! the armed levers.

use super::shared::{OrArchived, Selector, Slot};
use crate::hash::HashHex;
use crate::hex128::HexU128;
use crate::kinds::{Bytes, Count, Height, Integer, Size, Time};
use crate::nullable::Nullable;
use shekyl_units::wire::AtomicUnitsString as Amount;

crate::wire_object! {
    /// A block's header.
    ["block header"]
    pub struct BlockHeader {
        pub version_major: Integer,
        pub version_minor: Integer,
        pub time: Time,
        pub parent: HashHex,
        pub nonce: Integer,
        pub orphan: bool,
        pub height: Height,
        /// Blocks above this one.
        pub depth: Count,
        pub hash: HashHex,
        pub difficulty: HexU128,
        pub difficulty_cumulative: HexU128,
        pub reward: Amount,
        pub weight: Size,
        /// `null` for a block off the main chain, which has none.
        pub weight_longterm: Nullable<Size>,
        pub tx_count: Count,
        /// The proof-of-work hash, present exactly when the request asked
        /// for it with `pow` (IG-Q56, RW-Q4); never `null`.
        #[serde(default, skip_serializing_if = "crate::kinds::Asked::is_unasked")]
        pub pow [asked "pow"]: crate::kinds::Asked<HashHex>,
        /// The coinbase transaction's id.
        pub coinbase: HashHex,
        pub curve_root: HashHex,
        /// The root of the block's bundle section (`ARCHIVAL_SERVE_CREDIT_SPEC.md`
        /// §7.5).
        pub section_root: HashHex,
    }
}

/// A one-block read's request: exactly one selector (IG-Q94), and the
/// switches the method takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockSelect {
    /// Which block.
    pub select: Selector,
    /// Fill the header's `pow` (IG-Q56). Off by default.
    pub pow: bool,
    /// Carry each body pruned (IG-Q55). `None` on a method with no such
    /// switch.
    pub prune: Option<bool>,
    /// Carry the block's `section` and `section_body` (IG-Q136). `None`
    /// on a method with no such switch (a header read). `Some(false)`
    /// leaves both keys out of the reply.
    pub section: Option<bool>,
}

impl BlockSelect {
    /// Whether this read asked for the block's section. A header read's
    /// `section` is `None` and does not ask.
    #[must_use]
    pub const fn asks_section(self) -> bool {
        matches!(self.section, Some(true))
    }
}

/// `block_header_show`'s request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderSelect(pub BlockSelect);

/// `block_show`'s request. A newtype of [`BlockSelect`]: `section` is
/// `Some` because a whole block takes the switch, and a header read
/// leaves it `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockShowSelect(pub BlockSelect);

/// The request's keys. A switch the method does not take stays `None`
/// and is omitted.
fn write_select<S: serde::Serializer>(
    select: &BlockSelect,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeMap;
    let mut map = serializer.serialize_map(None)?;
    select.select.write(&mut map)?;
    map.serialize_entry("pow", &select.pow)?;
    if let Some(prune) = select.prune {
        map.serialize_entry("prune", &prune)?;
    }
    if let Some(section) = select.section {
        map.serialize_entry("section", &section)?;
    }
    map.end()
}

impl serde::Serialize for HeaderSelect {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        write_select(&self.0, serializer)
    }
}

crate::wire_exclusive! {
    HeaderSelect ["block"] keys HeaderSelectKeys {
        [height: Height] => Selector::Height(height);
        [hash: HashHex] => Selector::Hash(hash);
        [tip: null] => Selector::Tip;
        switch pow ["block header"];
        build(select, pow) Self(BlockSelect { select, pow, prune: None, section: None })
    }
}

impl serde::Serialize for BlockShowSelect {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        write_select(&self.0, serializer)
    }
}

crate::wire_exclusive! {
    BlockShowSelect ["block"] keys BlockShowSelectKeys {
        [height: Height] => Selector::Height(height);
        [hash: HashHex] => Selector::Hash(hash);
        [tip: null] => Selector::Tip;
        switch pow ["block header"];
        switch prune ["tx"];
        switch section ["block"];
        build(select, pow, prune, section) Self(BlockSelect {
            select,
            pow,
            prune: Some(prune),
            section: Some(section),
        })
    }
}

/// `block_header_list`'s request: an inclusive range of heights, or a
/// list of hashes, never both; and the `pow` switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderRange {
    /// Which headers.
    pub select: HeaderRangeSelect,
    /// Fill each header's `pow`.
    pub pow: bool,
}

/// Which headers `block_header_list` names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderRangeSelect {
    /// The headers from `from` to `to`, inclusive.
    Range {
        /// The first height.
        from: Height,
        /// The last height.
        to: Height,
    },
    /// The headers with these hashes, in this order.
    Hash(Vec<HashHex>),
}

impl serde::Serialize for HeaderRange {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(None)?;
        match &self.select {
            HeaderRangeSelect::Range { from, to } => {
                map.serialize_entry("from", from)?;
                map.serialize_entry("to", to)?;
            }
            HeaderRangeSelect::Hash(hash) => map.serialize_entry("hash", hash)?,
        }
        map.serialize_entry("pow", &self.pow)?;
        map.end()
    }
}

crate::wire_exclusive! {
    HeaderRange ["block"] keys HeaderRangeKeys {
        [from: Height, to: Height] => HeaderRangeSelect::Range { from, to };
        [hash: Vec<HashHex>] => HeaderRangeSelect::Hash(hash);
        switch pow ["block header"];
        build(select, pow) Self { select, pow }
    }
}

/// The most bytes a valid block's body is: its header
/// ([`BLOCK_HEADER_MAX`]), its coinbase, which is a transaction and so at
/// most [`TX_BODY_MAX`](crate::wire::tx::TX_BODY_MAX), the count's varint
/// ([`BLOCK_TX_COUNT_MAX`]) and [`BLOCK_TX_MAX`] hashes of 32 bytes.
/// Derived from those; `shekyl-daemon-rpc` pins each term to its consensus
/// source, so a moved source turns a test red.
pub const BLOCK_BODY_MAX: usize =
    BLOCK_HEADER_MAX + crate::wire::tx::TX_BODY_MAX + BLOCK_TX_COUNT_MAX + BLOCK_TX_MAX * 32;

/// The most bytes a block's header is: `shekyl_wire::block`'s
/// `MAX_BLOCK_HEADER_SIZE`, its fixed fields with varint slack. Derived;
/// `shekyl-daemon-rpc` pins the two equal.
pub const BLOCK_HEADER_MAX: usize = 128;

/// The most bytes a block's transaction count takes: the canonical varint
/// of [`BLOCK_TX_MAX`] (the reader refuses a longer encoding). Derived;
/// `shekyl-daemon-rpc` pins it to `shekyl_wire::varint::varint_len` of
/// `MAX_BLOCK_TXS`.
pub const BLOCK_TX_COUNT_MAX: usize = 2;

/// The most transactions a block lists besides its coinbase:
/// `shekyl_wire`'s `MAX_BLOCK_TXS`, the maximum block weight over the
/// lightest transaction's. Derived; `shekyl-daemon-rpc` pins the two equal.
pub const BLOCK_TX_MAX: usize = 303;

crate::wire_object! {
    /// A transaction of a block. Without `prune` it is `{id, body}`, the
    /// whole transaction. Under `prune` it is the skeleton entry: `body`
    /// is the pruned segment, beside the txid's operands (IG-Q55, `SB-Q2`,
    /// RW-Q4).
    ["tx"]
    pub struct BlockTx {
        pub id: HashHex,
        pub body [bytes crate::wire::tx::TX_BODY_MAX]: Bytes,
        #[serde(default, skip_serializing_if = "crate::kinds::Asked::is_unasked")]
        pub prunable_hash [asked "prune"]: crate::kinds::Asked<HashHex>,
        /// `null` where the identity has no third operand: the coinbase.
        #[serde(default, skip_serializing_if = "crate::kinds::Asked::is_unasked")]
        pub pqc_auth_hash [asked "prune"]: crate::kinds::Asked<Nullable<HashHex>>,
        #[serde(default, skip_serializing_if = "crate::kinds::Asked::is_unasked")]
        pub archival_size [asked "prune"]: crate::kinds::Asked<Size>,
    }
}

crate::wire_object! {
    /// A block.
    ["block"]
    pub struct Block {
        pub header: BlockHeader,
        pub body [bytes BLOCK_BODY_MAX]: Bytes,
        pub tx [entries BLOCK_TX_MAX]: Vec<OrArchived<BlockTx>>,
        /// The global index of the block's first output (RW-Q5).
        pub output_index: Integer,
        /// The block's bundle references, in section order, as its header's
        /// `section_root` commits them. Empty when the block admits no
        /// bundle. Present exactly when the request asked with `section`
        /// (IG-Q136): the list grows with the chain's bundles, not with the
        /// block's weight, so a reader that does not replay sections never
        /// receives it.
        #[serde(default, skip_serializing_if = "crate::kinds::Asked::is_unasked")]
        pub section [asked "section"]: crate::kinds::Asked<Vec<Bytes>>,
        /// The body of each reference this node still holds, in no set
        /// order: a reader matches each to its reference by hash. Present
        /// exactly when the request asked with `section`.
        #[serde(default, skip_serializing_if = "crate::kinds::Asked::is_unasked")]
        pub section_body [asked "section"]: crate::kinds::Asked<Vec<Bytes>>,
        /// The draws the count rule issued at this block, `count(h)`
        /// (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §4.3): public consensus state,
        /// written by every node at connect and carried by the reference of
        /// a bundle filed for the block (`SCS-P39`). Which pairs were drawn
        /// stays secret until the reveal. `null` where this node holds no
        /// row: an alternative block, or a height below the draw rows' floor
        /// (4.5).
        pub draws: Nullable<Count>,
        /// The chain's cumulative archival length through this block, in
        /// bytes: the running total of every transaction's archival length,
        /// the coinbase's included (`SHT-Q2`). Public chain data, the same on
        /// every node; a wallet checks each block's increment against the
        /// txid-bound lengths of its transactions (`WSS-Q16`, IG-Q112).
        /// `null` for an alternative block (4.8).
        pub archival_cumulative: Nullable<Size>,
    }
}

crate::wire_object! {
    /// `block_list`'s request: heights, and the `prune` and `section`
    /// switches.
    ["block"]
    pub struct BlockListQuery {
        pub height: Vec<Height>,
        #[serde(default)]
        pub prune [optional "tx"]: bool,
        /// Carry each block's `section` and `section_body` (IG-Q136); off
        /// by default.
        #[serde(default)]
        pub section [optional "block"]: bool,
    }
}

/// `block_list`'s reply: a block for each height, in order.
pub type BlockList = Vec<Slot<Block>>;

crate::wire_object! {
    /// The posted job (`block_template`).
    ["block template"]
    pub struct BlockTemplate {
        pub difficulty: HexU128,
        /// The height the block connects at.
        pub height: Height,
        /// Where the coinbase's reserved extra-nonce bytes start in `body`.
        pub extra_offset: Integer,
        /// Where the header's nonce bytes start, in both blobs (IG-Q78).
        pub nonce_offset: Integer,
        pub reward: Amount,
        pub parent: HashHex,
        pub seed_height: Height,
        pub body: Bytes,
        pub hashing: Bytes,
        pub seed: HashHex,
        /// The next epoch's seed, once known and different; `null` until.
        pub seed_next: Nullable<HashHex>,
        pub version_major: Integer,
        pub weight_median: Size,
        pub emission: Amount,
    }
}

crate::wire_object! {
    /// A block handed to the daemon.
    ["block"]
    pub struct BlockBody {
        pub body: Bytes,
    }
}

crate::wire_object! {
    /// The accepted block's hash.
    ["block"]
    pub struct BlockId {
        pub hash: HashHex,
    }
}

crate::wire_object! {
    /// `pow`'s input: the hashing bytes and the seed to hash under.
    ["pow"]
    pub struct PowInput {
        pub height: Height,
        pub hashing: Bytes,
        /// The seed; when left out, the seed at `height`.
        pub seed [optional]: Option<HashHex>,
    }
}

crate::wire_object! {
    /// A block's proof-of-work hash.
    ["block"]
    pub struct Pow {
        pub pow: HashHex,
    }
}

crate::wire_object! {
    /// `dev_block_generate`'s request (an armed lever).
    ["block"]
    pub struct GenerateCount {
        pub count: Count,
    }
}

crate::wire_object! {
    /// The blocks a generate mined.
    ["block"]
    pub struct Generated {
        /// The new tip.
        pub height: Height,
        pub hash: Vec<HashHex>,
    }
}

crate::wire_object! {
    /// `dev_chain_pop`'s request (an armed lever).
    ["chain"]
    pub struct PopCount {
        pub count: Count,
    }
}

crate::wire_object! {
    /// The tip after a pop.
    ["chain"]
    pub struct Popped {
        pub height: Height,
    }
}
