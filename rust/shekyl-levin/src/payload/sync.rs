// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Chain-sync commands 2011–2014 (CS-Q3, `P2P_3_CHAIN_SYNC_BRIEF.md`).
//!
//! These are new commands with new ids, arms of [`crate::Command`] like the
//! rest. The ids they replaced (2003, 2004, 2006, 2007) are retired.
//!
//! A body is a [`shekyl_wire::BlockBody`]. This module moves it; it does
//! not judge it. The partition of a body response is judged here, because
//! that judgment needs nothing but the request and the response.

use std::collections::{BTreeMap, BTreeSet};

use shekyl_crypto_hash::keccak256;
use shekyl_link::MAX_ONE_CELL_PAYLOAD;
use shekyl_portable_storage::{load_from_binary, Limits, Section, Value};
use shekyl_types::{ArchivalLength, PqcAuthHash, PrunableHash};
use shekyl_wire::{
    Block, BlockBody, SkeletonTx, TxBody, MIN_BLOCK_BLOB_SIZE, MIN_POW_BLOB_SIZE,
    MIN_PRUNED_SEGMENT,
};

use super::block::{check_references, opt_references, MAX_BUNDLE_REFERENCES};
use super::error::Error;
use super::get::{self, HASH_SIZE};
use super::notifies::{
    hash_list_request_len, NOTIFY_REQUEST_BODIES, NOTIFY_REQUEST_HEADERS, NOTIFY_RESPONSE_BODIES,
    NOTIFY_RESPONSE_HEADERS,
};
use super::PortableMap;

/// A full transaction body (`form` on the wire).
const FORM_FULL: u8 = 1;
/// A skeleton transaction body.
const FORM_SKELETON: u8 = 2;

/// Byte budget of one header response's preimages.
///
/// `Assumption` (Ruling B): written down, not measured. About ten thousand
/// headers at ~200 B, past the tip case (~144 KiB) and short of a whole
/// initial-sync run. Replaced by the CS-Q11 floor-device figures: headers
/// per second and peak memory, after the cutover.
pub const HEADERS_RESPONSE_BYTES: u64 = 2 * 1024 * 1024;

/// Byte budget of the blocks a body response adds after the first held one,
/// counted as they are encoded ([`encoded_body_len`]).
///
/// `Assumption` (Ruling B): written down, not measured. The first held
/// block is sent whatever its size — consensus weight and the packet cap
/// bound it — and this budget bounds the rest. Not derived from the weight
/// limit. Replaced by the CS-Q11 floor-device figures: bodies per second
/// and peak memory, after the cutover.
pub const BODIES_RESPONSE_BYTES: u64 = 8 * 1024 * 1024;

/// Bytes per second assumed for a response's deadline: a chain-sync header
/// or body request, and a pool refill.
///
/// One rate: the deadlines are not different measurements. A full
/// header response is [`HEADERS_RESPONSE_BYTES`] (2 MiB). At 8 KiB/s that
/// response takes 256 seconds, which is slow for a single Tor stream and
/// far below a clearnet rate, so an honest peer on Tor is not declared
/// late and a stalled peer is not waited on for a LAN round trip. A body
/// deadline is [`BODIES_RESPONSE_BYTES`] at this same rate, and a refill's
/// is [`CAP_RESPONSE_TXPOOL_COMPLEMENT`](crate::CAP_RESPONSE_TXPOOL_COMPLEMENT).
/// The request names hashes; the bytes the peer may send are that budget.
///
/// Assumption, replaced by CS-Q11's measurement of bytes per second over
/// Tor on the floor device. Split it only if that measurement shows the
/// header stream and the body stream need different floors.
pub const SYNC_RATE_FLOOR: u64 = 8 * 1024;

const _: () = assert!(HEADERS_RESPONSE_BYTES / SYNC_RATE_FLOOR == 256);
const _: () = assert!(BODIES_RESPONSE_BYTES / SYNC_RATE_FLOOR == 1024);

/// The smallest string whose portable-storage length varint is two bytes.
/// `0..=63` is one byte (`shekyl-portable-storage`'s `write_varint`).
const TWO_BYTE_LENGTH_FROM: u64 = 64;
/// The largest string whose portable-storage length varint is two bytes.
const TWO_BYTE_LENGTH_TO: u64 = 16_383;
/// Bytes of that two-byte length prefix.
const PREIMAGE_LENGTH_PREFIX: u64 = 2;
/// Section keys, the array envelope, and the work fields. Smaller than this.
const RESPONSE_HEADERS_SECTION: u64 = 4_096;

/// Length prefixes a budget of preimages can force, plus the section.
///
/// A preimage of [`TWO_BYTE_LENGTH_FROM`] bytes or more encodes its length
/// in [`PREIMAGE_LENGTH_PREFIX`] bytes. Filling [`HEADERS_RESPONSE_BYTES`]
/// with the shortest such preimage is one prefix per that many bytes. The
/// section is smaller than [`RESPONSE_HEADERS_SECTION`]. A preimage shorter
/// than [`MIN_POW_BLOB_SIZE`] is refused, and that minimum sits in the
/// two-byte band, so this allowance is an upper bound.
const RESPONSE_HEADERS_OVERHEAD: u64 = (HEADERS_RESPONSE_BYTES / TWO_BYTE_LENGTH_FROM)
    * PREIMAGE_LENGTH_PREFIX
    + RESPONSE_HEADERS_SECTION;

/// How many of its newest blocks a locator names one by one, before its
/// step starts to double.
pub const LOCATOR_DENSE: u64 = 10;

/// The first step past the dense prefix. Each later step is twice the last.
pub const LOCATOR_FIRST_STEP: u64 = 2;

/// The most ids a locator names, at the highest tip a height can hold.
///
/// The locator is the [`LOCATOR_DENSE`] newest blocks, then blocks a
/// doubling step apart, then genesis (`shekyl_chain_sync::locator`). Its
/// length grows with the logarithm of the chain, so one count covers every
/// chain a `u64` height can name, and nothing here assumes how long the
/// chain will be. This walks the same steps the locator does.
pub const MAX_LOCATOR_IDS: u64 = {
    let last = u64::MAX - 1;
    let mut ids = LOCATOR_DENSE;
    let mut below = LOCATOR_DENSE;
    let mut step = LOCATOR_FIRST_STEP;
    while below < last {
        ids += 1;
        below = below.saturating_add(step);
        step = step.saturating_mul(2);
    }
    // Genesis.
    ids + 1
};

/// Encoded cap of [`RequestHeaders`]: a request naming
/// [`MAX_LOCATOR_IDS`] blocks. One cell.
pub const CAP_REQUEST_HEADERS: u64 = hash_list_request_len("block_ids", MAX_LOCATOR_IDS);

/// Encoded cap of [`ResponseHeaders`]: the preimage budget plus the section.
pub const CAP_RESPONSE_HEADERS: u64 = HEADERS_RESPONSE_BYTES + RESPONSE_HEADERS_OVERHEAD;

/// What one cell carries, as a cap.
const ONE_CELL: u64 = MAX_ONE_CELL_PAYLOAD as u64;

/// The most blocks one body request may name (2013): as many hashes as fit
/// one cell (Rick, 2026-12-21). One cell because the cell is the protocol's
/// own unit, so the bound moves with nothing a node configures. The
/// request counts in K and in the session's share like every command a
/// peer may start (`WSZ-6`, amended 2026-12-22).
///
/// This is what any peer may ask of a node, the same on every node. It is
/// not how many blocks a node asks for: chain sync names at most the seats
/// its entry reports free at run time, a local figure that moves without a
/// protocol change.
pub const MAX_BODIES_REQUESTED: usize = {
    let mut count: usize = 0;
    while hash_list_request_len("hashes", count as u64 + 1) <= ONE_CELL {
        count += 1;
    }
    count
};

/// Encoded cap of [`RequestBodies`]: a request naming
/// [`MAX_BODIES_REQUESTED`] blocks. One cell.
pub const CAP_REQUEST_BODIES: u64 = hash_list_request_len("hashes", MAX_BODIES_REQUESTED as u64);

// [`ResponseBodies`] (2014) has no constant cap: each body carries its
// bundle section, whose bytes grow with the drawable pairs `D`, so the
// request fixes the cap of its answer (`super::section_caps`).

const _: () = assert!(MAX_LOCATOR_IDS == 74);
const _: () = assert!(CAP_REQUEST_HEADERS == 2_391);
const _: () = assert!(CAP_REQUEST_HEADERS <= ONE_CELL);
// A body request at its count fits one cell, and one more hash does not.
const _: () = assert!(MAX_BODIES_REQUESTED == 2_046);
const _: () = assert!(CAP_REQUEST_BODIES <= ONE_CELL);
const _: () = assert!(hash_list_request_len("hashes", MAX_BODIES_REQUESTED as u64 + 1) > ONE_CELL);
const _: () = assert!(CAP_RESPONSE_HEADERS == HEADERS_RESPONSE_BYTES + RESPONSE_HEADERS_OVERHEAD);
const _: () = assert!(HEADERS_RESPONSE_BYTES == 2 * 1024 * 1024);
const _: () = assert!(BODIES_RESPONSE_BYTES == 8 * 1024 * 1024);
const _: () = assert!(MIN_POW_BLOB_SIZE as u64 >= TWO_BYTE_LENGTH_FROM);
const _: () = assert!(MIN_POW_BLOB_SIZE as u64 <= TWO_BYTE_LENGTH_TO);
/// A cap or a count as `usize`. Each one is at most `u32::MAX`, so the
/// conversion does not truncate on a 32-bit target.
#[allow(clippy::cast_possible_truncation)]
pub(super) const fn cap_usize(n: u64) -> usize {
    assert!(n <= 4_294_967_295);
    n as usize
}

/// Portable-storage varint width. `0..=63` is one byte, then two, four, eight.
const fn ps_varint_len(val: usize) -> usize {
    if val <= 63 {
        1
    } else if val <= 16_383 {
        2
    } else if val <= 1_073_741_823 {
        4
    } else {
        8
    }
}

/// A section key: its length byte and the key.
const fn key_len(chars: usize) -> usize {
    1 + chars
}

/// A `uint8` field: key, type tag, value.
const fn u8_field(chars: usize) -> usize {
    key_len(chars) + 1 + 1
}

/// A `uint64` field: key, type tag, eight value bytes.
const fn u64_field(chars: usize) -> usize {
    key_len(chars) + 1 + 8
}

/// A string with its length varint: an array's element, or a field's value.
const fn blob_len(n: usize) -> usize {
    ps_varint_len(n) + n
}

/// A string field: key, type tag, length varint, bytes.
const fn bytes_field(chars: usize, n: usize) -> usize {
    key_len(chars) + 1 + blob_len(n)
}

/// An array field before its elements: key, type tag, count varint.
const fn array_field(chars: usize, count: usize) -> usize {
    key_len(chars) + 1 + ps_varint_len(count)
}

/// A full transaction section at [`MIN_PRUNED_SEGMENT`]: `form` and `blob`.
const FULL_TX_SECTION_BYTES: usize =
    ps_varint_len(2) + bytes_field(4, MIN_PRUNED_SEGMENT) + u8_field(4);

/// A skeleton section at the same segment: `form`, `unprunable`, the two
/// hashes (`prunable_hash`, `pqc_auth_hash`) and `archival_len`.
const SKELETON_TX_SECTION_BYTES: usize = ps_varint_len(5)
    + u8_field(4)
    + bytes_field(10, MIN_PRUNED_SEGMENT)
    + bytes_field(13, 32)
    + bytes_field(13, 32)
    + u64_field(12);

/// The smaller transaction section an accepted body can contain.
pub const MIN_TX_SECTION_BYTES: usize = if FULL_TX_SECTION_BYTES < SKELETON_TX_SECTION_BYTES {
    FULL_TX_SECTION_BYTES
} else {
    SKELETON_TX_SECTION_BYTES
};

/// Header-section fields: `blobs`, `tip_work`, `tip_work_top64`, `more`.
const RESPONSE_HEADERS_FIELDS: usize = 4;
/// A header section has no string outside the preimage array.
const RESPONSE_HEADERS_OWN_STRINGS: usize = 0;

/// Strings a header response may declare. One preimage is at least
/// [`MIN_POW_BLOB_SIZE`] plus its two-byte length prefix.
pub const RESPONSE_HEADERS_MAX_STRINGS: usize = (cap_usize(CAP_RESPONSE_HEADERS)
    / (MIN_POW_BLOB_SIZE + cap_usize(PREIMAGE_LENGTH_PREFIX)))
    + RESPONSE_HEADERS_OWN_STRINGS;

/// The smallest body section an accepted response can contain: a block at
/// [`MIN_BLOCK_BLOB_SIZE`] and nothing else.
pub const MIN_BODY_SECTION_BYTES: usize =
    ps_varint_len(1) + bytes_field("block".len(), MIN_BLOCK_BLOB_SIZE);

/// The shortest bundle reference: its fixed fields, with no support bitmap.
/// A bundle body is longer. Pinned to the retention crate's
/// `BUNDLE_REF_FIXED_LEN` by test.
pub const MIN_BUNDLE_REFERENCE_LEN: usize = 76;

// How many elements a body response of `payload_len` bytes may declare.
// Each kind is bounded by the payload divided by the least that kind takes
// on the wire, never by how many blocks a request may name: the reader
// admitted the payload under the cap in force, and the decoder allocates
// from a declared count only under these limits, so what it allocates is in
// proportion to the bytes that arrived.

/// Bodies a response of `payload_len` bytes may declare.
#[must_use]
pub const fn response_bodies_max_bodies(payload_len: usize) -> usize {
    payload_len / MIN_BODY_SECTION_BYTES
}

/// Transactions a response of `payload_len` bytes may declare: its bytes
/// divided by the smaller transaction section.
#[must_use]
pub const fn response_bodies_max_txs(payload_len: usize) -> usize {
    payload_len / MIN_TX_SECTION_BYTES
}

/// Bundle references and bundle bodies a response of `payload_len` bytes
/// may declare, together.
const fn response_bodies_max_bundle_strings(payload_len: usize) -> usize {
    payload_len / blob_len(MIN_BUNDLE_REFERENCE_LEN)
}

/// Objects: one per body, plus one per transaction.
#[must_use]
pub const fn response_bodies_max_objects(payload_len: usize) -> usize {
    response_bodies_max_bodies(payload_len) + response_bodies_max_txs(payload_len)
}

/// Strings in the minimum (full) section: the blob. A body adds `block`,
/// beside its bundle strings. The root adds `deferred` and `missed_ids`.
const FULL_TX_STRINGS: usize = 1;
const BODY_STRINGS: usize = 1;
const ROOT_STRINGS: usize = 2;

/// Strings a body response of `payload_len` bytes may declare.
#[must_use]
pub const fn response_bodies_max_strings(payload_len: usize) -> usize {
    ROOT_STRINGS
        + response_bodies_max_bodies(payload_len) * BODY_STRINGS
        + response_bodies_max_txs(payload_len) * FULL_TX_STRINGS
        + response_bodies_max_bundle_strings(payload_len)
}

/// Fields: the root's three, at most four on a body (`block`, `txs`,
/// `bundle_references`, `bundle_bodies`), two on the minimum transaction
/// section (`form`, `blob`).
const ROOT_FIELDS: usize = 3;
const BODY_FIELDS: usize = 4;
const FULL_TX_FIELDS: usize = 2;

/// Fields a body response of `payload_len` bytes may declare.
#[must_use]
pub const fn response_bodies_max_fields(payload_len: usize) -> usize {
    ROOT_FIELDS
        + response_bodies_max_bodies(payload_len) * BODY_FIELDS
        + response_bodies_max_txs(payload_len) * FULL_TX_FIELDS
}

/// The decode limits of a body response of `payload_len` bytes.
const fn response_bodies_limits(payload_len: usize) -> Limits {
    Limits {
        objects: response_bodies_max_objects(payload_len),
        fields: response_bodies_max_fields(payload_len),
        strings: response_bodies_max_strings(payload_len),
    }
}

const RESPONSE_HEADERS_LIMITS: Limits = Limits {
    objects: 0,
    fields: RESPONSE_HEADERS_FIELDS,
    strings: RESPONSE_HEADERS_MAX_STRINGS,
};

/// A request is one hash-list field and no object.
const REQUEST_LIMITS: Limits = Limits {
    objects: 0,
    fields: 1,
    strings: 1,
};

const _: () = assert!(FULL_TX_SECTION_BYTES < SKELETON_TX_SECTION_BYTES);
const _: () = assert!(MIN_TX_SECTION_BYTES == FULL_TX_SECTION_BYTES);
const _: () = assert!(MIN_TX_SECTION_BYTES == 21);
const _: () = assert!(SKELETON_TX_SECTION_BYTES == 145);
const _: () = assert!(MIN_BODY_SECTION_BYTES == 122);
const _: () = assert!(RESPONSE_HEADERS_MAX_STRINGS > 0);
const _: () = assert!(NOTIFY_REQUEST_HEADERS == 2011);
const _: () = assert!(NOTIFY_RESPONSE_HEADERS == 2012);
const _: () = assert!(NOTIFY_REQUEST_BODIES == 2013);
const _: () = assert!(NOTIFY_RESPONSE_BODIES == 2014);

fn capped<T: PortableMap>(bytes: &[u8], cap: u64, limits: Limits) -> Result<T, Error> {
    let max = usize::try_from(cap).expect("an encoded cap fits usize");
    if bytes.len() > max {
        return Err(Error::OverCap {
            got: bytes.len(),
            max,
        });
    }
    // `limits` is derived from the smallest element this payload accepts,
    // not from `cap`. The decoder allocates an array from its declared
    // count once that count is under the limit, so a limit of `cap` lets a
    // payload of one-byte elements allocate hundreds of millions of sections.
    T::from_section(&load_from_binary(bytes, limits)?)
}

pub(super) fn within_count(field: &'static str, got: usize, max: u64) -> Result<(), Error> {
    let max = usize::try_from(max).expect("a count cap fits usize");
    if got > max {
        return Err(Error::OverCount { field, got, max });
    }
    Ok(())
}

/// `NOTIFY_REQUEST_HEADERS` (2011). The locator, as the retired chain request's (2006)
/// `block_ids`. No prune flag: a header request has nothing to prune.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHeaders {
    /// Locator hashes, newest last, `CONTAINER_POD_AS_BLOB`.
    pub block_ids: Vec<[u8; HASH_SIZE]>,
}

impl RequestHeaders {
    /// Decode, refusing a payload one byte over [`CAP_REQUEST_HEADERS`]
    /// before the codec runs.
    ///
    /// # Errors
    ///
    /// [`Error::OverCap`] over the encoded cap, [`Error::OverCount`] over
    /// the locator count, or a schema error.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let value = capped::<Self>(bytes, CAP_REQUEST_HEADERS, REQUEST_LIMITS)?;
        within_count("block_ids", value.block_ids.len(), MAX_LOCATOR_IDS)?;
        Ok(value)
    }
}

impl PortableMap for RequestHeaders {
    fn to_section(&self) -> Result<Section, Error> {
        within_count("block_ids", self.block_ids.len(), MAX_LOCATOR_IDS)?;
        let mut section = Section::new();
        get::insert_pod_hashes(&mut section, "block_ids", &self.block_ids);
        Ok(section)
    }

    fn from_section(section: &Section) -> Result<Self, Error> {
        Ok(Self {
            block_ids: get::pod_hashes(section, "block_ids")?,
        })
    }
}

/// `NOTIFY_RESPONSE_HEADERS` (2012). Preimages starting at the child of
/// the first locator hash the responder holds: the first preimage's
/// parent is that hash. Then the responder's claimed cumulative work,
/// and whether another response follows.
#[derive(Clone, PartialEq, Eq)]
pub struct ResponseHeaders {
    /// Each entry is a [`shekyl_wire::PowBlob`]'s bytes.
    pub blobs: Vec<Vec<u8>>,
    /// The responder's claimed cumulative work.
    pub tip_work: u128,
    /// Whether more headers follow this response. Stored always: an absent
    /// field is a schema error, not a silent end of chain.
    pub more: bool,
}

impl ResponseHeaders {
    /// Decode, refusing a payload over [`CAP_RESPONSE_HEADERS`] before the
    /// codec runs, and a preimage total over [`HEADERS_RESPONSE_BYTES`].
    ///
    /// # Errors
    ///
    /// [`Error::OverCap`], [`Error::OverBudget`], [`Error::PreimageTooShort`],
    /// or a schema error.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let value = capped::<Self>(bytes, CAP_RESPONSE_HEADERS, RESPONSE_HEADERS_LIMITS)?;
        value.check_budget()?;
        Ok(value)
    }

    fn check_budget(&self) -> Result<(), Error> {
        let max = usize::try_from(HEADERS_RESPONSE_BYTES).expect("the budget fits usize");
        let mut got = 0usize;
        for blob in &self.blobs {
            if blob.len() < MIN_POW_BLOB_SIZE {
                return Err(Error::PreimageTooShort {
                    got: blob.len(),
                    min: MIN_POW_BLOB_SIZE,
                });
            }
            got = match got.checked_add(blob.len()) {
                Some(sum) => sum,
                None => {
                    return Err(Error::OverBudget {
                        field: "blobs",
                        got: usize::MAX,
                        max,
                    })
                }
            };
        }
        if got > max {
            return Err(Error::OverBudget {
                field: "blobs",
                got,
                max,
            });
        }
        Ok(())
    }

    fn section(&self) -> Section {
        let mut section = Section::new();
        get::insert_bytes_array(&mut section, "blobs", &self.blobs);
        let low = u64::try_from(self.tip_work & u128::from(u64::MAX)).expect("the low half fits");
        let high = u64::try_from(self.tip_work >> 64).expect("the high half fits");
        section.insert("tip_work", Value::UInt64(low));
        section.insert("tip_work_top64", Value::UInt64(high));
        section.insert("more", Value::Bool(self.more));
        section
    }
}

impl PortableMap for ResponseHeaders {
    fn to_section(&self) -> Result<Section, Error> {
        self.check_budget()?;
        Ok(self.section())
    }

    fn from_section(section: &Section) -> Result<Self, Error> {
        let low = get::u64_val(section, "tip_work")?;
        let high = get::u64_val(section, "tip_work_top64")?;
        Ok(Self {
            blobs: get::bytes_array(section, "blobs")?,
            tip_work: u128::from(low) | (u128::from(high) << 64),
            more: get::bool_val(section, "more")?,
        })
    }
}

impl std::fmt::Debug for ResponseHeaders {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut raw = Vec::new();
        for blob in &self.blobs {
            raw.extend_from_slice(blob);
        }
        let hash = keccak256(&raw);
        f.debug_struct("ResponseHeaders")
            .field(
                "blobs",
                &format_args!(
                    "{} @ {}B#{:02x}{:02x}{:02x}{:02x}",
                    self.blobs.len(),
                    raw.len(),
                    hash[0],
                    hash[1],
                    hash[2],
                    hash[3]
                ),
            )
            .field("tip_work", &self.tip_work)
            .field("more", &self.more)
            .finish()
    }
}

/// `NOTIFY_REQUEST_BODIES` (2013). The block hashes whose bodies are wanted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestBodies {
    /// Block hashes, `CONTAINER_POD_AS_BLOB`, at most
    /// [`MAX_BODIES_REQUESTED`].
    pub hashes: Vec<[u8; HASH_SIZE]>,
}

impl RequestBodies {
    /// Decode, refusing a payload over [`CAP_REQUEST_BODIES`] before the
    /// codec runs.
    ///
    /// # Errors
    ///
    /// [`Error::OverCap`], [`Error::OverCount`], or a schema error.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let value = capped::<Self>(bytes, CAP_REQUEST_BODIES, REQUEST_LIMITS)?;
        within_count("hashes", value.hashes.len(), MAX_BODIES_REQUESTED as u64)?;
        Ok(value)
    }
}

impl PortableMap for RequestBodies {
    fn to_section(&self) -> Result<Section, Error> {
        within_count("hashes", self.hashes.len(), MAX_BODIES_REQUESTED as u64)?;
        let mut section = Section::new();
        get::insert_pod_hashes(&mut section, "hashes", &self.hashes);
        Ok(section)
    }

    fn from_section(section: &Section) -> Result<Self, Error> {
        Ok(Self {
            hashes: get::pod_hashes(section, "hashes")?,
        })
    }
}

/// How a body response fails its form. Checkable from the request and the
/// response: the receiver does not need the responder's holdings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodiesFormFault {
    /// A requested hash is in none of the three lists.
    Unaccounted,
    /// A hash is in more than one list, or twice in one. The response
    /// repeated it. A repeated hash in the request is
    /// [`Self::RequestRepeated`], the caller's own list.
    Repeated,
    /// `requested` names one hash twice. That list is the caller's, so this
    /// is not a fault of the peer's response.
    RequestRepeated,
    /// A listed hash was not requested.
    Unrequested,
    /// In request order, a sent block follows a deferred one.
    SentAfterDeferred,
    /// The first block the responder holds is deferred.
    FirstHeldDeferred,
    /// The sent blocks are not the request's sent hashes, in request order.
    OutOfOrder,
    /// A sent block's bytes are not a block, so they have no identity.
    Unreadable,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    Sent,
    Deferred,
    Missed,
}

/// `NOTIFY_RESPONSE_BODIES` (2014). Every requested block is sent, deferred
/// by the budget, or unavailable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseBodies {
    /// The blocks sent, in request order.
    pub bodies: Vec<BlockBody>,
    /// Held, but past [`BODIES_RESPONSE_BYTES`].
    pub deferred: Vec<[u8; HASH_SIZE]>,
    /// Unavailable. The name and the meaning are the inherited field's.
    pub missed_ids: Vec<[u8; HASH_SIZE]>,
}

impl ResponseBodies {
    /// Decode, refusing a body list over [`BODIES_RESPONSE_BYTES`]. The
    /// first body is exempt, as it is in [`plan_bodies`].
    ///
    /// The payload's size is the reader's to bound: it admitted the answer
    /// under the cap its request registered
    /// ([`crate::CapsInForce::bodies`]). The decode limits are derived from
    /// the payload's own length, so no declared count allocates past it.
    ///
    /// # Errors
    ///
    /// [`Error::OverBudget`], or a schema error.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let value = Self::from_section(&load_from_binary(
            bytes,
            response_bodies_limits(bytes.len()),
        )?)?;
        value.enforce_budget()?;
        Ok(value)
    }

    /// The partition of `requested`.
    ///
    /// Every requested hash is in exactly one of `bodies`, `deferred` and
    /// `missed_ids`, and nothing else is. Deferral is a suffix of what the
    /// responder holds: no sent block follows a deferred one, and the first
    /// held block is sent. A peer that marks a block unavailable is not at
    /// fault; that case is the scheduler's. The byte budget is charged by
    /// [`Self::decode`] and [`PortableMap::to_section`], with the first
    /// body exempt.
    ///
    /// # Errors
    ///
    /// A [`BodiesFormFault`]. The header is not involved.
    pub fn check_form(&self, requested: &[[u8; HASH_SIZE]]) -> Result<(), BodiesFormFault> {
        let mut wanted = BTreeSet::new();
        for hash in requested {
            if !wanted.insert(*hash) {
                return Err(BodiesFormFault::RequestRepeated);
            }
        }
        let body_ids = self.body_ids()?;
        let mut seen: BTreeMap<[u8; HASH_SIZE], Slot> = BTreeMap::new();
        let mut claim = |hash: [u8; HASH_SIZE], slot: Slot| -> Result<(), BodiesFormFault> {
            match seen.insert(hash, slot) {
                None => Ok(()),
                Some(_) => Err(BodiesFormFault::Repeated),
            }
        };
        for id in &body_ids {
            claim(*id, Slot::Sent)?;
        }
        for id in &self.deferred {
            claim(*id, Slot::Deferred)?;
        }
        for id in &self.missed_ids {
            claim(*id, Slot::Missed)?;
        }

        let mut held = false;
        let mut deferred = false;
        let mut sent_in_order = Vec::new();
        for hash in requested {
            match seen.get(hash).copied() {
                None => return Err(BodiesFormFault::Unaccounted),
                Some(Slot::Missed) => {}
                Some(Slot::Deferred) => {
                    if !held {
                        return Err(BodiesFormFault::FirstHeldDeferred);
                    }
                    held = true;
                    deferred = true;
                }
                Some(Slot::Sent) => {
                    if deferred {
                        return Err(BodiesFormFault::SentAfterDeferred);
                    }
                    held = true;
                    sent_in_order.push(*hash);
                }
            }
        }
        if seen.keys().any(|hash| !wanted.contains(hash)) {
            return Err(BodiesFormFault::Unrequested);
        }
        if body_ids != sent_in_order {
            return Err(BodiesFormFault::OutOfOrder);
        }
        Ok(())
    }

    /// The sent bodies, measured by [`encoded_body_len`] and admitted by
    /// [`charge`], the same step [`plan_bodies`] uses. The first body is
    /// exempt. A later body that does not fit is [`Error::OverBudget`].
    fn enforce_budget(&self) -> Result<(), Error> {
        let max = usize::try_from(BODIES_RESPONSE_BYTES).expect("the budget fits usize");
        let mut sent_bytes = 0usize;
        let mut sent_one = false;
        for body in &self.bodies {
            let size = encoded_body_len(body);
            match charge(sent_bytes, size, sent_one) {
                Some(next) => {
                    sent_bytes = next;
                    sent_one = true;
                }
                None => {
                    // The sum that did not fit. Overflow is not a length the
                    // peer sent; `usize::MAX` is the report, the same sentinel
                    // `ResponseHeaders::check_budget` uses.
                    let got = match sent_bytes.checked_add(size) {
                        Some(sum) => sum,
                        None => usize::MAX,
                    };
                    return Err(Error::OverBudget {
                        field: "bodies",
                        got,
                        max,
                    });
                }
            }
        }
        Ok(())
    }

    fn body_ids(&self) -> Result<Vec<[u8; HASH_SIZE]>, BodiesFormFault> {
        self.bodies
            .iter()
            .map(|body| {
                Block::from_bytes(&body.block)
                    .map(|block| block.hash().to_bytes())
                    .map_err(|_| BodiesFormFault::Unreadable)
            })
            .collect()
    }
}

impl PortableMap for ResponseBodies {
    fn to_section(&self) -> Result<Section, Error> {
        self.enforce_budget()?;
        let mut section = Section::new();
        let mut bodies = Vec::with_capacity(self.bodies.len());
        for body in &self.bodies {
            bodies.push(block_body_section(body)?);
        }
        get::insert_object_array(&mut section, "bodies", bodies);
        get::insert_pod_hashes(&mut section, "deferred", &self.deferred);
        get::insert_pod_hashes(&mut section, "missed_ids", &self.missed_ids);
        Ok(section)
    }

    fn from_section(section: &Section) -> Result<Self, Error> {
        let bodies = get::object_array(section, "bodies")?
            .into_iter()
            .map(block_body_from)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            bodies,
            deferred: get::pod_hashes(section, "deferred")?,
            missed_ids: get::pod_hashes(section, "missed_ids")?,
        })
    }
}

/// Which requested hashes a response sends, defers and misses.
///
/// The first held block is sent whatever its size. Later held blocks are
/// sent while the sent bytes fit [`BODIES_RESPONSE_BYTES`] and deferred
/// once they do not. A hash `held_len` does not know is missed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodyPlan {
    /// Sent, in request order.
    pub send: Vec<[u8; HASH_SIZE]>,
    /// Held, past the budget. A suffix of the held hashes.
    pub deferred: Vec<[u8; HASH_SIZE]>,
    /// Not held.
    pub missed: Vec<[u8; HASH_SIZE]>,
}

/// Partition `requested` by what the responder holds.
///
/// `held` is the body the responder has for that hash, or `None` when it
/// does not. The size is [`encoded_body_len`], the measure
/// [`ResponseBodies::decode`] and [`PortableMap::to_section`] charge. A
/// responder reading bodies from a store plans with [`BodyPlanner`]
/// instead, so it never reads a body the budget defers.
pub fn plan_bodies<'a>(
    requested: &[[u8; HASH_SIZE]],
    held: impl Fn(&[u8; HASH_SIZE]) -> Option<&'a BlockBody>,
) -> BodyPlan {
    let mut planner = BodyPlanner::new();
    for hash in requested {
        match held(hash) {
            None => planner.miss(*hash),
            Some(body) => {
                planner.charge(*hash, encoded_body_len(body));
            }
        }
    }
    planner.finish()
}

/// [`plan_bodies`], one requested hash at a time, in request order.
///
/// Once one held body is deferred, every later held hash is deferred
/// whatever its size, and [`deferring`](Self::deferring) says so: from
/// there a responder asks only whether it holds a hash ([`defer`] or
/// [`miss`]) and reads no body. Before that it charges each held body's
/// [`encoded_body_len`], and keeps the body only when [`charge`] sends it.
///
/// [`charge`]: Self::charge
/// [`defer`]: Self::defer
/// [`miss`]: Self::miss
#[derive(Debug)]
pub struct BodyPlanner {
    plan: BodyPlan,
    sent_bytes: usize,
    sent_one: bool,
    // Once a held body does not fit, every later held body is deferred.
    // `charge` alone would send a later small body after a deferred large
    // one, and `check_form` refuses that as `SentAfterDeferred`.
    deferring: bool,
}

impl Default for BodyPlanner {
    fn default() -> Self {
        Self::new()
    }
}

impl BodyPlanner {
    /// A plan with nothing in it yet.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            plan: BodyPlan {
                send: Vec::new(),
                deferred: Vec::new(),
                missed: Vec::new(),
            },
            sent_bytes: 0,
            sent_one: false,
            deferring: false,
        }
    }

    /// Whether every later held hash is deferred. A responder need not
    /// read a body from here on.
    #[must_use]
    pub const fn deferring(&self) -> bool {
        self.deferring
    }

    /// The next requested hash is not held.
    pub fn miss(&mut self, hash: [u8; HASH_SIZE]) {
        self.plan.missed.push(hash);
    }

    /// The next requested hash is held and is deferred, with every held
    /// hash after it.
    pub fn defer(&mut self, hash: [u8; HASH_SIZE]) {
        self.plan.deferred.push(hash);
        self.deferring = true;
    }

    /// The next requested hash is held, and its body charges `bytes`
    /// ([`encoded_body_len`]). `true` when it is sent. The first held
    /// body is sent whatever its size; a later one while the sent bytes
    /// fit [`BODIES_RESPONSE_BYTES`]. One that does not fit is deferred.
    pub fn charge(&mut self, hash: [u8; HASH_SIZE], bytes: usize) -> bool {
        if self.deferring {
            self.defer(hash);
            return false;
        }
        match charge(self.sent_bytes, bytes, self.sent_one) {
            Some(next) => {
                self.plan.send.push(hash);
                self.sent_bytes = next;
                self.sent_one = true;
                true
            }
            None => {
                self.defer(hash);
                false
            }
        }
    }

    /// The plan.
    #[must_use]
    pub fn finish(self) -> BodyPlan {
        self.plan
    }
}

/// The bytes one body takes in a response's `bodies` array, counted without
/// building it: exactly what [`block_body_section`] encodes to, its keys,
/// tags, counts and length varints included. This is what one sent body
/// counts toward [`BODIES_RESPONSE_BYTES`]: [`plan_bodies`] and the body
/// codec ([`ResponseBodies::decode`], [`PortableMap::to_section`]) both
/// charge it and nothing else.
///
/// The sums fit: a decoded body is no longer than the payload it came
/// from, and a served one is a stored block.
#[must_use]
pub fn encoded_body_len(body: &BlockBody) -> usize {
    let mut members = 1;
    let mut n = bytes_field("block".len(), body.block.len());
    if !body.txs.is_empty() {
        members += 1;
        n += array_field("txs".len(), body.txs.len());
        n += body.txs.iter().map(encoded_tx_len).sum::<usize>();
    }
    for (key, blobs) in [
        ("bundle_references", &body.bundle_references),
        ("bundle_bodies", &body.bundle_bodies),
    ] {
        if !blobs.is_empty() {
            members += 1;
            n += array_field(key.len(), blobs.len());
            n += blobs.iter().map(|blob| blob_len(blob.len())).sum::<usize>();
        }
    }
    ps_varint_len(members) + n
}

/// The bytes one transaction takes in a body's `txs` array: what
/// [`tx_section`] encodes to.
fn encoded_tx_len(tx: &TxBody) -> usize {
    match tx {
        TxBody::Full(bytes) => {
            ps_varint_len(2) + u8_field("form".len()) + bytes_field("blob".len(), bytes.len())
        }
        TxBody::Skeleton(skeleton) => {
            let (members, auth) = match skeleton.pqc_auth_hash {
                Some(hash) => (5, bytes_field("pqc_auth_hash".len(), hash.as_bytes().len())),
                None => (4, 0),
            };
            ps_varint_len(members)
                + u8_field("form".len())
                + bytes_field("unprunable".len(), skeleton.unprunable.len())
                + bytes_field(
                    "prunable_hash".len(),
                    skeleton.prunable_hash.as_bytes().len(),
                )
                + auth
                + u64_field("archival_len".len())
        }
    }
}

/// Admit `size` onto `sent_bytes`. The first body is admitted whatever its
/// size; a later body is admitted only while the sum stays within
/// [`BODIES_RESPONSE_BYTES`]. `Some` is the new sum. `None` is a deferral.
fn charge(sent_bytes: usize, size: usize, sent_one: bool) -> Option<usize> {
    let budget = usize::try_from(BODIES_RESPONSE_BYTES).expect("the budget fits usize");
    let fits = sent_bytes.saturating_add(size) <= budget;
    if !sent_one || fits {
        Some(sent_bytes.saturating_add(size))
    } else {
        None
    }
}

/// No more bundle bodies than a section has references.
fn check_bundle_bodies(bodies: &[Vec<u8>]) -> Result<(), Error> {
    if bodies.len() > MAX_BUNDLE_REFERENCES {
        Err(Error::TooManyBundleBodies {
            got: bodies.len(),
            max: MAX_BUNDLE_REFERENCES,
        })
    } else {
        Ok(())
    }
}

fn block_body_section(body: &BlockBody) -> Result<Section, Error> {
    check_references(&body.bundle_references)?;
    check_bundle_bodies(&body.bundle_bodies)?;
    let mut section = Section::new();
    section.insert("block", Value::Bytes(body.block.clone()));
    let mut txs = Vec::with_capacity(body.txs.len());
    for tx in &body.txs {
        txs.push(tx_section(tx));
    }
    get::insert_object_array(&mut section, "txs", txs);
    get::insert_bytes_array(&mut section, "bundle_references", &body.bundle_references);
    get::insert_bytes_array(&mut section, "bundle_bodies", &body.bundle_bodies);
    Ok(section)
}

fn block_body_from(section: &Section) -> Result<BlockBody, Error> {
    let bundle_references = opt_references(section)?;
    let bundle_bodies = get::bytes_array(section, "bundle_bodies")?;
    check_bundle_bodies(&bundle_bodies)?;
    let txs = get::object_array(section, "txs")?
        .into_iter()
        .map(tx_from)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(BlockBody {
        block: get::bytes(section, "block")?.to_vec(),
        txs,
        bundle_references,
        bundle_bodies,
    })
}

fn tx_section(tx: &TxBody) -> Section {
    let mut section = Section::new();
    match tx {
        TxBody::Full(bytes) => {
            section.insert("form", Value::UInt8(FORM_FULL));
            section.insert("blob", Value::Bytes(bytes.clone()));
        }
        TxBody::Skeleton(skeleton) => {
            section.insert("form", Value::UInt8(FORM_SKELETON));
            section.insert("unprunable", Value::Bytes(skeleton.unprunable.clone()));
            section.insert(
                "prunable_hash",
                Value::Bytes(skeleton.prunable_hash.as_bytes().to_vec()),
            );
            if let Some(auth) = skeleton.pqc_auth_hash {
                section.insert("pqc_auth_hash", Value::Bytes(auth.as_bytes().to_vec()));
            }
            section.insert(
                "archival_len",
                Value::UInt64(skeleton.archival_len.to_raw()),
            );
        }
    }
    section
}

fn tx_from(section: &Section) -> Result<TxBody, Error> {
    match get::u8_val(section, "form")? {
        FORM_FULL => Ok(TxBody::Full(get::bytes(section, "blob")?.to_vec())),
        FORM_SKELETON => {
            let pqc_auth_hash = match section.get("pqc_auth_hash") {
                None => None,
                Some(Value::Bytes(bytes)) => {
                    let raw = <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
                        Error::InvalidLength {
                            field: "pqc_auth_hash",
                            expected: 32,
                            got: bytes.len(),
                        }
                    })?;
                    Some(PqcAuthHash::from_bytes(raw))
                }
                Some(_) => {
                    return Err(Error::TypeMismatch {
                        field: "pqc_auth_hash",
                        expected: "string",
                    })
                }
            };
            Ok(TxBody::Skeleton(SkeletonTx {
                unprunable: get::bytes(section, "unprunable")?.to_vec(),
                prunable_hash: PrunableHash::from_bytes(get::blob(section, "prunable_hash")?),
                pqc_auth_hash,
                archival_len: ArchivalLength::from_raw(get::u64_val(section, "archival_len")?),
            }))
        }
        _ => Err(Error::TxForm),
    }
}
