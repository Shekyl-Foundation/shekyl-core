// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The caps of the commands that carry a bundle section: 2008, 2014, 2015
//! and 2017 (`ARCHIVAL_SETTLEMENT_WRITER.md` §18.5, `SO-D12u`).
//!
//! A block's bundle section is outside block weight (`SCS-P21`), and its
//! bytes grow with the drawable pairs `D` and the support roster `M`, chain
//! state with no ceiling. So these four caps are not constants. Each is a
//! function of a [`SectionBound`]: the retention crate's byte bound at the
//! sizes the receiver holds (`section_byte_bound`, `bundle_byte_bound`),
//! handed to this crate as numbers. The framing crate does not take the
//! retention stack (`Cargo.toml`).
//!
//! Each cap is the command's encoded size at the largest legal content,
//! counted from the codec's own members: the block and its transactions
//! (bounded by block weight), the section (bounded by the [`SectionBound`]),
//! and the portable-storage framing of every element. The arithmetic is
//! `u128` and checked; a cap past `u64::MAX` is [`CapTooLarge`], never
//! clamped (`SO-D12u` §18.3: a cap must not wrap or saturate).

use shekyl_economics::BLOCK_WEIGHT_MAX_BYTES;
use shekyl_portable_storage::{varint_len, HEADER};
use shekyl_wire::block::MAX_BLOCK_HEADER_SIZE;
use shekyl_wire::transaction::MAX_TX_SIZE;
use shekyl_wire::varint::MAX_VARINT_LEN;

use super::get::HASH_SIZE;
use super::notifies::MAX_BLOCK_TXS;
use super::sync::BODIES_RESPONSE_BYTES;
use crate::ingress::MAX_OBJECT_REQUEST_COUNT;

/// A bundle section's byte bound at the sizes the receiver holds, as the
/// retention crate's `SectionBytes` states it: the most reference bytes,
/// the most body bytes, and the most elements (references, and bodies) one
/// section carries. For one bundle (2015) the same three for one reference
/// and its body, with `elements` one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectionBound {
    /// The most bytes of references.
    pub references: u64,
    /// The most bytes of bodies.
    pub bodies: u64,
    /// The most references, and the most bodies, the section carries.
    pub elements: u64,
}

impl SectionBound {
    /// A section with nothing in it: the bound where no epoch it can name
    /// holds a drawable pair (no recorded tip, or no bond yet).
    pub const EMPTY: Self = Self {
        references: 0,
        bodies: 0,
        elements: 0,
    };
}

/// A cap that does not fit `u64`. The sizes it was computed from are past
/// what any receiver can take; it is refused, never clamped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a section cap does not fit u64")]
pub struct CapTooLarge;

/// The caps that move with this node's tip (§18.5): the compact block
/// (2008) and the bundle relay (2015). The same on every node at the same
/// tip, because both come from chain state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TipCaps {
    /// [`crate::Command::NewCompactBlock`]'s cap.
    pub compact_block: u64,
    /// [`crate::Command::NewBundle`]'s cap.
    pub new_bundle: u64,
}

impl TipCaps {
    /// The caps at a section bound and a bundle bound, both at the sizes of
    /// the epochs a block at the tip's successor can name.
    ///
    /// # Errors
    ///
    /// [`CapTooLarge`] when either cap does not fit `u64`.
    pub fn at(section: SectionBound, bundle: SectionBound) -> Result<Self, CapTooLarge> {
        Ok(Self {
            compact_block: new_compact_block_cap(section)?,
            new_bundle: new_bundle_cap(bundle)?,
        })
    }

    /// The caps of empty sections, for a peer that keeps no chain to read
    /// its caps from (a test rig, the seam host, a regtest peer). A node
    /// reads its own from chain state, at no tip as at any other
    /// (`shekyl_chain_sync_runtime::caps::tip_caps`). The block part alone
    /// is a few megabytes, so these fit `u64`.
    #[must_use]
    pub fn of_empty_sections() -> Self {
        Self::at(SectionBound::EMPTY, SectionBound::EMPTY)
            .expect("the caps of an empty section fit u64")
    }

    /// The caps that admit whatever either `self` or `other` admits: each
    /// command's larger cap. A session reads under its current caps and
    /// those of the tip it last advertised (§18.5), so a peer is never
    /// refused what that advertisement told its relay gate this node takes.
    #[must_use]
    pub const fn covering(self, other: Self) -> Self {
        Self {
            compact_block: if self.compact_block >= other.compact_block {
                self.compact_block
            } else {
                other.compact_block
            },
            new_bundle: if self.new_bundle >= other.new_bundle {
                self.new_bundle
            } else {
                other.new_bundle
            },
        }
    }
}

/// A `u64` as `u128`, for the checked sums below.
const fn wide(n: u64) -> u128 {
    n as u128
}

/// A `usize` count or length as `u128`. Every `usize` this crate builds
/// with is at most 64 bits wide.
const fn wide_usize(n: usize) -> u128 {
    n as u128
}

/// A section key: its length byte and its name (`write_key`).
const fn key(name: &str) -> u128 {
    1 + wide_usize(name.len())
}

/// The byte naming a value's type, after its key.
const TYPE_TAG: u128 = 1;

/// A portable-storage varint as `u128`.
const fn ps_varint(n: u128) -> u128 {
    // A length or count past `u64` is past any cap this module returns; the
    // eight-byte width is the largest the encoding has.
    let bytes = n.to_le_bytes();
    if n > wide(u64::MAX) {
        8
    } else {
        // Its high eight bytes are zero, so the low eight are `n`.
        let low = [
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ];
        wide(varint_len(u64::from_le_bytes(low)))
    }
}

/// A string member: key, tag, length varint, bytes.
const fn string_member(name: &str, len: u128) -> u128 {
    key(name) + TYPE_TAG + ps_varint(len) + len
}

/// A `u64` member: key, tag, eight bytes.
const fn u64_member(name: &str) -> u128 {
    key(name) + TYPE_TAG + 8
}

/// A `u8` or boolean member: key, tag, one byte.
const fn byte_member(name: &str) -> u128 {
    key(name) + TYPE_TAG + 1
}

/// An array member's own bytes before its elements: key, tag (the array
/// flag rides in the tag byte), element-count varint.
const fn array_member(name: &str, count: u128) -> u128 {
    key(name) + TYPE_TAG + ps_varint(count)
}

/// A string array of at most `count` elements whose bytes sum to at most
/// `bytes`: each element's length varint is at most the sum's.
const fn string_array(name: &str, count: u128, bytes: u128) -> u128 {
    array_member(name, count) + count * ps_varint(bytes) + bytes
}

/// The root section's header and member-count varint.
const fn root(members: u128) -> u128 {
    HEADER.len() as u128 + ps_varint(members)
}

/// A block blob and the transactions beside it, in bytes, at most.
///
/// Block weight is the coinbase's weight plus every listed transaction's
/// (`block_weight`), and a transaction's weight is at least its serialized
/// size (`SHT-Q2`). The rest of the blob is the header
/// ([`MAX_BLOCK_HEADER_SIZE`]), the listed-hash count and one hash per
/// listed transaction, at most [`MAX_BLOCK_TXS`].
const BLOCK_AND_TXS_BYTES: u128 = wide_usize(MAX_BLOCK_HEADER_SIZE)
    + wide_usize(MAX_VARINT_LEN)
    + wide_usize(MAX_BLOCK_TXS) * wide_usize(HASH_SIZE)
    + wide(BLOCK_WEIGHT_MAX_BYTES);

/// One transaction's length varint, at most: no transaction is longer than
/// [`MAX_TX_SIZE`].
const TX_LENGTH_VARINT: u128 = ps_varint(wide_usize(MAX_TX_SIZE));

/// A compact block's transaction entry beyond its blob bytes, at most: the
/// pruned form (`TxBlobEntry`), an object of the blob and its prunable
/// hash, which is larger than the unpruned form's length varint alone.
const COMPACT_TX_FRAMING: u128 = ps_varint(2)
    + (key("blob") + TYPE_TAG + TX_LENGTH_VARINT)
    + string_member("prunable_hash", wide_usize(HASH_SIZE));

/// The `b` member of a compact block (`BlockCompleteEntry`), at most, at
/// `refs` reference bytes over `elements` references.
const fn compact_entry(refs: u128, elements: u128) -> u128 {
    // `pruned`, `block`, `block_weight`, `txs`, `bundle_references`.
    ps_varint(5)
        + byte_member("pruned")
        + (key("block") + TYPE_TAG + ps_varint(BLOCK_AND_TXS_BYTES))
        + u64_member("block_weight")
        + array_member("txs", wide_usize(MAX_BLOCK_TXS))
        + wide_usize(MAX_BLOCK_TXS) * COMPACT_TX_FRAMING
        + BLOCK_AND_TXS_BYTES
        + string_array("bundle_references", elements, refs)
}

/// The cap of a compact block (2008) at `section`: the largest block and
/// transactions it may carry, its references (the section's references
/// term, not its bodies), and the framing of each.
///
/// # Errors
///
/// [`CapTooLarge`] past `u64`.
pub fn new_compact_block_cap(section: SectionBound) -> Result<u64, CapTooLarge> {
    let entry = compact_entry(wide(section.references), wide(section.elements));
    narrow(root(2) + key("b") + TYPE_TAG + entry + u64_member("current_blockchain_height"))
}

/// The cap of a bundle relay (2015) at `bundle`, one reference and its
/// body: exactly the encoding at the largest of each, since every length
/// varint grows with its length.
///
/// # Errors
///
/// [`CapTooLarge`] past `u64`.
pub fn new_bundle_cap(bundle: SectionBound) -> Result<u64, CapTooLarge> {
    narrow(
        root(2)
            + string_member("body", wide(bundle.bodies))
            + string_member("reference", wide(bundle.references)),
    )
}

/// A body-response transaction section beyond what its body charges
/// against [`BODIES_RESPONSE_BYTES`], at most: the skeleton form, whose
/// `form`, keys, tags and length varints are uncharged (its two hashes and
/// archival length are charged, `body_budget_bytes`).
const BODIES_TX_FRAMING: u128 = ps_varint(5)
    + byte_member("form")
    + (key("unprunable") + TYPE_TAG + TX_LENGTH_VARINT)
    + (key("prunable_hash") + TYPE_TAG + ps_varint(32))
    + (key("pqc_auth_hash") + TYPE_TAG + ps_varint(32))
    + (key("archival_len") + TYPE_TAG);

/// What a skeleton charges beyond its transaction's own bytes, at most:
/// its two hashes and its archival length, over an unprunable segment no
/// longer than the transaction.
const SKELETON_EXTRA_CHARGE: u128 = 32 + 32 + 8;

/// One block body's charged bytes, at most (`body_budget_bytes`): the
/// block and transactions, each skeleton's extra, and the whole section.
const fn largest_body_charge(section: SectionBound) -> u128 {
    BLOCK_AND_TXS_BYTES
        + wide_usize(MAX_BLOCK_TXS) * SKELETON_EXTRA_CHARGE
        + wide(section.references)
        + wide(section.bodies)
}

/// One block body's framing beyond its charged bytes, at most.
const fn body_framing(section: SectionBound, charged: u128) -> u128 {
    let elements = wide(section.elements);
    // `block`, `txs`, `bundle_references`, `bundle_bodies`.
    ps_varint(4)
        + key("block")
        + TYPE_TAG
        + ps_varint(BLOCK_AND_TXS_BYTES)
        + array_member("txs", wide_usize(MAX_BLOCK_TXS))
        + wide_usize(MAX_BLOCK_TXS) * BODIES_TX_FRAMING
        + array_member("bundle_references", elements)
        + elements * ps_varint(charged)
        + array_member("bundle_bodies", elements)
        + elements * ps_varint(charged)
}

/// The cap of a body response (2014) at `section`, the bound over the
/// epochs the requested span's blocks can name.
///
/// Every body charges its block, transactions and whole section against
/// [`BODIES_RESPONSE_BYTES`] (`body_budget_bytes`): the first is sent
/// whatever its size and later ones only while the sum fits. So the
/// charged bytes are at most the larger of the budget and one largest
/// body, beside the framing of at most [`MAX_OBJECT_REQUEST_COUNT`] bodies
/// and the `deferred` and `missed_ids` hash lists.
///
/// # Errors
///
/// [`CapTooLarge`] past `u64`.
pub fn response_bodies_cap(section: SectionBound) -> Result<u64, CapTooLarge> {
    let one = largest_body_charge(section);
    let charged = if one > wide(BODIES_RESPONSE_BYTES) {
        one
    } else {
        wide(BODIES_RESPONSE_BYTES)
    };
    let bodies = wide(MAX_OBJECT_REQUEST_COUNT);
    let hashes = bodies * wide_usize(HASH_SIZE);
    narrow(
        root(3)
            + array_member("bodies", bodies)
            + bodies * body_framing(section, charged)
            + charged
            + string_member("deferred", hashes)
            + string_member("missed_ids", hashes),
    )
}

/// The encoded size of a bundle body response (2017), counted without
/// building it. The asker sums it over the bodies its references fix
/// (`BundleRef::body_len`) to the cap of the answer it waits for: every
/// legal answer carries a subset of them, and is no larger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResponseBundleBodiesSize {
    count: u128,
    entries: u128,
}

impl ResponseBundleBodiesSize {
    /// An answer with no body.
    pub const EMPTY: Self = Self {
        count: 0,
        entries: 0,
    };

    /// This answer with one more body of `body_len` bytes: its entry, an
    /// object of the body and the 32-byte hash it was asked by.
    #[must_use]
    pub const fn with(self, body_len: u64) -> Self {
        let entry = ps_varint(2)
            + string_member("body", wide(body_len))
            + string_member("hash", wide_usize(HASH_SIZE));
        Self {
            count: self.count + 1,
            entries: self.entries + entry,
        }
    }

    /// The payload bytes [`super::PortableMap::store`] writes: the storage
    /// header, the member count, and the `bodies` member when there is a
    /// body (an empty list omits its key).
    ///
    /// # Errors
    ///
    /// [`CapTooLarge`] past `u64`.
    pub fn encoded_len(self) -> Result<u64, CapTooLarge> {
        if self.count == 0 {
            return narrow(root(0));
        }
        narrow(root(1) + array_member("bodies", self.count) + self.entries)
    }
}

/// A `u128` sum as a cap.
fn narrow(n: u128) -> Result<u64, CapTooLarge> {
    u64::try_from(n).map_err(|_| CapTooLarge)
}

// The block-and-transactions term at the shipped figures: 128 header, 10
// count varint, 303 × 32 listed hashes, 4,000,000 of weight.
const _: () = assert!(BLOCK_AND_TXS_BYTES == 4_009_834);
