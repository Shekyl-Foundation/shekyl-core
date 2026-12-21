// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Cryptonote notify maps 2002–2004 / 2006–2010 (`cryptonote_protocol_defs.h`).
//!
//! 2011–2014 are the chain-sync commands ([`super::sync`]). They are named
//! here, beside the ids they follow. The C++ ingress does not admit them:
//! the router hands them to chain sync's owner.

use shekyl_portable_storage::{varint_len, Section, Value, HEADER};
use shekyl_wire::transaction::MAX_TX_SIZE;

use super::block::BlockCompleteEntry;
use super::error::Error;
use super::get::{self, HASH_SIZE};
use super::sync::within_count;
use super::PortableMap;

/// `NOTIFY_NEW_TRANSACTIONS`.
pub const NOTIFY_NEW_TRANSACTIONS: u32 = 2002;
/// `NOTIFY_NEW_COMPACT_BLOCK`.
pub const NOTIFY_NEW_COMPACT_BLOCK: u32 = 2008;
/// `NOTIFY_REQUEST_COMPACT_MISSING_TX`.
pub const NOTIFY_REQUEST_COMPACT_MISSING_TX: u32 = 2009;
/// `NOTIFY_GET_TXPOOL_COMPLEMENT`.
pub const NOTIFY_GET_TXPOOL_COMPLEMENT: u32 = 2010;
/// Chain-sync header request. The next free id after 2010, a
/// [`crate::Command`] arm like the rest. 2003, 2004, 2006 and 2007, the
/// inherited block and chain requests, are retired (CS-5): their ids are
/// not commands this protocol defines.
pub const NOTIFY_REQUEST_HEADERS: u32 = 2011;
/// Chain-sync header response.
pub const NOTIFY_RESPONSE_HEADERS: u32 = 2012;
/// Chain-sync body request.
pub const NOTIFY_REQUEST_BODIES: u32 = 2013;
/// Chain-sync body response.
pub const NOTIFY_RESPONSE_BODIES: u32 = 2014;
/// The answer to one [`NOTIFY_GET_TXPOOL_COMPLEMENT`]: a pool refill. The
/// next free id after the bundle commands (2015–2017). It is its own
/// command, not a 2002, so the asker can tell an answer to its request from
/// a peer's stem or broadcast and refuse one it did not ask for. It serves
/// until the link layer's request ids (`WSZ-2`) pair every request with its
/// answer.
pub const NOTIFY_RESPONSE_TXPOOL_COMPLEMENT: u32 = 2018;

/// Body of `NOTIFY_NEW_COMPACT_BLOCK` (2008), the sole block-announce command.
/// Header plus optional tx bodies; omitted txs are fetched via 2009.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCompactBlock {
    /// Block header blob plus any tx bodies the sender included.
    pub b: BlockCompleteEntry,
    /// Advertised chain height.
    pub current_blockchain_height: u64,
}

impl PortableMap for NewCompactBlock {
    fn to_section(&self) -> Result<Section, Error> {
        let mut section = Section::new();
        section.insert("b", Value::Object(self.b.to_section()?));
        section.insert(
            "current_blockchain_height",
            Value::UInt64(self.current_blockchain_height),
        );
        Ok(section)
    }

    fn from_section(section: &Section) -> Result<Self, Error> {
        Ok(Self {
            b: BlockCompleteEntry::from_section(get::object(section, "b")?)?,
            current_blockchain_height: get::u64_val(section, "current_blockchain_height")?,
        })
    }
}

/// The key of [`NewTransactions::txs`].
const KEY_TXS: &str = "txs";
/// The key of [`NewTransactions::padding`].
const KEY_PADDING: &str = "_";
/// The key of [`NewTransactions::dandelionpp_fluff`].
const KEY_FLUFF: &str = "dandelionpp_fluff";
/// What `dandelionpp_fluff` reads as when the key is absent, so the value
/// a notice does not write.
const FLUFF_DEFAULT: bool = true;

/// The length byte a section key opens with.
const KEY_LENGTH_BYTES: u64 = 1;

/// A section key: its length byte and its name
/// (`shekyl-portable-storage`'s `write_key`).
const fn key_bytes(key: &str) -> u64 {
    KEY_LENGTH_BYTES + key.len() as u64
}

/// The byte that names a value's type, written after its key.
const TYPE_TAG_BYTES: u64 = 1;
/// A boolean value's one byte.
const BOOL_BYTES: u64 = 1;

/// The padding member of a notice that carries no padding: its key, its
/// type tag and the varint of a zero length. Always written.
const EMPTY_PADDING_FIELD_BYTES: u64 = key_bytes(KEY_PADDING) + TYPE_TAG_BYTES + varint_len(0);
/// The flag member, written only when the flag is not [`FLUFF_DEFAULT`]:
/// its key, its type tag and the boolean.
const FLUFF_FIELD_BYTES: u64 = key_bytes(KEY_FLUFF) + TYPE_TAG_BYTES + BOOL_BYTES;
/// The `txs` member without its count and entries: its key and its type
/// tag. Written only when there is an entry.
const TXS_FIELD_BYTES: u64 = key_bytes(KEY_TXS) + TYPE_TAG_BYTES;

/// A list of length-prefixed blobs, counted without building it.
///
/// [`NewTransactionsSize`] and [`ResponseTxpoolComplementSize`] each compose
/// one. The envelopes differ; the list does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BlobList {
    /// How many blobs.
    count: u64,
    /// Their bytes, each with its length varint.
    entries: u64,
}

impl BlobList {
    const EMPTY: Self = Self {
        count: 0,
        entries: 0,
    };

    /// This list with one more blob of `blob_len` bytes.
    const fn with(self, blob_len: usize) -> Self {
        let blob_len = blob_len as u64;
        Self {
            count: self.count.saturating_add(1),
            entries: self
                .entries
                .saturating_add(varint_len(blob_len))
                .saturating_add(blob_len),
        }
    }

    /// The `txs` member when the list is written: one section member, and
    /// its field bytes. An empty list omits the key, so both are zero.
    const fn txs_member(self) -> (u64, u64) {
        if self.count == 0 {
            (0, 0)
        } else {
            (
                1,
                TXS_FIELD_BYTES
                    .saturating_add(varint_len(self.count))
                    .saturating_add(self.entries),
            )
        }
    }
}

/// A portable-storage section of `members` whose field bytes are `fields`.
const fn section_len(members: u64, fields: u64) -> u64 {
    (HEADER.len() as u64 + varint_len(members)).saturating_add(fields)
}

/// The encoded size of a [`NewTransactions`] with no padding, counted
/// without building it.
///
/// One accounting for both ends of PWD-B12's release bound: the relay's
/// flush adds whole transactions while [`Self::encoded_len`] stays within
/// [`CAP_NEW_TRANSACTIONS`], and that cap is this count for one
/// transaction of [`MAX_TX_SIZE`] bytes. `tests/new_transactions_bound.rs`
/// holds the count to the encoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewTransactionsSize {
    blobs: BlobList,
}

impl NewTransactionsSize {
    /// A notice with no transaction.
    pub const EMPTY: Self = Self {
        blobs: BlobList::EMPTY,
    };

    /// This notice with one more blob of `blob_len` bytes: the blob and
    /// the varint of its length.
    #[must_use]
    pub const fn with(self, blob_len: usize) -> Self {
        Self {
            blobs: self.blobs.with(blob_len),
        }
    }

    /// The payload bytes [`PortableMap::store`] writes for this notice with
    /// `dandelionpp_fluff` as given and empty padding.
    ///
    /// Line by line: the storage header; the varint of the member count;
    /// the padding member; the `txs` member when there is an entry (its
    /// key and tag, the varint of the entry count, the entries); the flag
    /// member when the notice is a stem.
    #[must_use]
    pub const fn encoded_len(self, dandelionpp_fluff: bool) -> u64 {
        let (tx_members, tx_fields) = self.blobs.txs_member();
        let writes_flag = dandelionpp_fluff != FLUFF_DEFAULT;
        let flag_members = if writes_flag { 1 } else { 0 };
        // The padding member is always there.
        let members = 1 + tx_members + flag_members;
        let mut fields = EMPTY_PADDING_FIELD_BYTES.saturating_add(tx_fields);
        if writes_flag {
            fields = fields.saturating_add(FLUFF_FIELD_BYTES);
        }
        section_len(members, fields)
    }
}

/// Encoded cap of [`NewTransactions`] (PWD-B12's release bound): a notice
/// that carries one transaction of [`MAX_TX_SIZE`] bytes, as a stem, which
/// is the larger of the two forms because a stem writes its flag.
///
/// Derived, not chosen. The receiver refuses a 2002 above it
/// ([`crate::Command::payload_cap`]) and the relay's flush releases whole
/// transactions up to it, so the two ends read one figure. A notice of one
/// transaction always fits: nothing a node may relay is refused for size.
pub const CAP_NEW_TRANSACTIONS: u64 = NewTransactionsSize::EMPTY
    .with(MAX_TX_SIZE)
    .encoded_len(!FLUFF_DEFAULT);

// The figure, so a change to `MAX_TX_SIZE` or to the notice's members is a
// change someone reads: 1 000 000 bytes of transaction, 4 of its length
// varint, and 40 of envelope (9 storage header, 1 member count, 4 padding
// member, 6 `txs` key, tag and count, 20 flag member).
const _: () = assert!(CAP_NEW_TRANSACTIONS == 1_000_044);
const _: () =
    assert!(CAP_NEW_TRANSACTIONS == MAX_TX_SIZE as u64 + varint_len(MAX_TX_SIZE as u64) + 40);
// Tight to the transaction: one more byte of it does not fit.
const _: () = assert!(
    NewTransactionsSize::EMPTY
        .with(MAX_TX_SIZE + 1)
        .encoded_len(!FLUFF_DEFAULT)
        > CAP_NEW_TRANSACTIONS
);
// A fluff of that one transaction is the smaller form.
const _: () = assert!(
    NewTransactionsSize::EMPTY
        .with(MAX_TX_SIZE)
        .encoded_len(FLUFF_DEFAULT)
        + FLUFF_FIELD_BYTES
        == CAP_NEW_TRANSACTIONS
);

/// `NOTIFY_NEW_TRANSACTIONS` body.
///
/// `_` padding is **always stored** (even empty). `dandelionpp_fluff` is
/// `KV_SERIALIZE_OPT` default **true** (omit when fluff). Empty `txs` omit
/// the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTransactions {
    /// Opaque tx blobs.
    pub txs: Vec<Vec<u8>>,
    /// Cover-traffic padding.
    pub padding: Vec<u8>,
    /// Fluff (true, default) vs stem (false).
    pub dandelionpp_fluff: bool,
}

impl PortableMap for NewTransactions {
    fn to_section(&self) -> Result<Section, Error> {
        let mut section = Section::new();
        get::insert_bytes_array(&mut section, KEY_TXS, &self.txs);
        section.insert(KEY_PADDING, Value::Bytes(self.padding.clone()));
        get::insert_opt_bool(
            &mut section,
            KEY_FLUFF,
            self.dandelionpp_fluff,
            FLUFF_DEFAULT,
        );
        Ok(section)
    }

    fn from_section(section: &Section) -> Result<Self, Error> {
        Ok(Self {
            txs: get::bytes_array(section, KEY_TXS)?,
            padding: get::bytes(section, KEY_PADDING)?.to_vec(),
            dandelionpp_fluff: get::opt_bool(section, KEY_FLUFF, FLUFF_DEFAULT)?,
        })
    }
}

pub use shekyl_wire::transaction::weight::{MAX_BLOCK_TXS, MAX_POOL_TXS};

/// The payload bytes [`PortableMap::store`] writes for a request that is one
/// list of `count` hashes under `key`, counted without building it: 2010,
/// 2011, 2013 and 2016.
///
/// The storage header; the varint of the member count; and, when there is a
/// hash, the blob (key, tag, the varint of its length, 32 bytes a hash). An
/// empty list omits its key. `tests/notify_kats.rs` holds the count to the
/// encoder.
#[must_use]
pub const fn hash_list_request_len(key: &str, count: u64) -> u64 {
    let header = HEADER.len() as u64;
    if count == 0 {
        return header + varint_len(0);
    }
    let blob = count.saturating_mul(HASH_SIZE as u64);
    (header + varint_len(1) + key_bytes(key) + TYPE_TAG_BYTES + varint_len(blob))
        .saturating_add(blob)
}

/// The key of [`RequestCompactMissingTx::block_hash`].
const KEY_BLOCK_HASH: &str = "block_hash";
/// The key of [`RequestCompactMissingTx::current_blockchain_height`].
const KEY_HEIGHT: &str = "current_blockchain_height";
/// The key of [`RequestCompactMissingTx::missing_tx_indices`].
const KEY_INDICES: &str = "missing_tx_indices";
/// One index: a little-endian `u64` in the POD blob.
const INDEX_BYTES: u64 = 8;
/// A `u64` value's eight bytes.
const U64_BYTES: u64 = 8;

/// The payload bytes [`PortableMap::store`] writes for a
/// [`RequestCompactMissingTx`] naming `indices` transactions, counted
/// without building it.
///
/// Line by line: the storage header; the varint of the member count; the
/// block hash (key, tag, the varint of 32, the hash); the height (key, tag,
/// eight bytes); and, when there is an index, the index blob (key, tag, the
/// varint of its length, eight bytes per index). `tests/notify_kats.rs`
/// holds the count to the encoder.
#[must_use]
pub const fn missing_tx_request_len(indices: usize) -> u64 {
    let hash = HASH_SIZE as u64;
    let mut members: u64 = 2;
    let mut fields = key_bytes(KEY_BLOCK_HASH)
        + TYPE_TAG_BYTES
        + varint_len(hash)
        + hash
        + key_bytes(KEY_HEIGHT)
        + TYPE_TAG_BYTES
        + U64_BYTES;
    if indices > 0 {
        let blob = (indices as u64).saturating_mul(INDEX_BYTES);
        members += 1;
        fields = fields
            .saturating_add(key_bytes(KEY_INDICES) + TYPE_TAG_BYTES)
            .saturating_add(varint_len(blob))
            .saturating_add(blob);
    }
    (HEADER.len() as u64 + varint_len(members)).saturating_add(fields)
}

/// Encoded cap of [`RequestCompactMissingTx`] (2009): a request naming
/// [`MAX_BLOCK_TXS`] indices. Derived from the maximum block weight and the
/// lightest transaction, not chosen.
pub const CAP_REQUEST_COMPACT_MISSING_TX: u64 = missing_tx_request_len(MAX_BLOCK_TXS);

// 2,536 bytes: 9 storage header, 1 member count, 45 block hash, 35 height,
// 20 index key and tag, 2 of blob length and 2,424 of indices. One cell.
const _: () = assert!(CAP_REQUEST_COMPACT_MISSING_TX == 2_536);

/// Refuse an index list past [`MAX_BLOCK_TXS`]: the codec checks it on both
/// sides, not its callers.
fn check_indices(indices: &[u64]) -> Result<(), Error> {
    if indices.len() > MAX_BLOCK_TXS {
        Err(Error::TooManyIndices {
            got: indices.len(),
            max: MAX_BLOCK_TXS,
        })
    } else {
        Ok(())
    }
}

/// `NOTIFY_REQUEST_COMPACT_MISSING_TX` body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestCompactMissingTx {
    /// Block hash, POD-as-blob.
    pub block_hash: [u8; HASH_SIZE],
    /// Advertised chain height.
    pub current_blockchain_height: u64,
    /// Missing indices, `CONTAINER_POD_AS_BLOB` of `uint64`. At most
    /// [`MAX_BLOCK_TXS`], checked at this codec.
    pub missing_tx_indices: Vec<u64>,
}

impl PortableMap for RequestCompactMissingTx {
    fn to_section(&self) -> Result<Section, Error> {
        check_indices(&self.missing_tx_indices)?;
        let mut section = Section::new();
        section.insert(KEY_BLOCK_HASH, Value::Bytes(self.block_hash.to_vec()));
        section.insert(KEY_HEIGHT, Value::UInt64(self.current_blockchain_height));
        get::insert_pod_u64s(&mut section, KEY_INDICES, &self.missing_tx_indices);
        Ok(section)
    }

    fn from_section(section: &Section) -> Result<Self, Error> {
        let missing_tx_indices = get::pod_u64s(section, KEY_INDICES)?;
        check_indices(&missing_tx_indices)?;
        Ok(Self {
            block_hash: get::blob(section, KEY_BLOCK_HASH)?,
            current_blockchain_height: get::u64_val(section, KEY_HEIGHT)?,
            missing_tx_indices,
        })
    }
}

/// The `more` member's key.
const KEY_MORE: &str = "more";
/// The `more` member: its key, its type tag and the boolean. Always written.
const MORE_FIELD_BYTES: u64 = key_bytes(KEY_MORE) + TYPE_TAG_BYTES + BOOL_BYTES;

/// The encoded size of a [`ResponseTxpoolComplement`], counted without
/// building it: what the answering node fills one batch by, against
/// [`CAP_RESPONSE_TXPOOL_COMPLEMENT`]. `tests/notify_kats.rs` holds the
/// count to the encoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseTxpoolComplementSize {
    blobs: BlobList,
}

impl ResponseTxpoolComplementSize {
    /// An answer with no transaction.
    pub const EMPTY: Self = Self {
        blobs: BlobList::EMPTY,
    };

    /// This answer with one more blob of `blob_len` bytes: the blob and the
    /// varint of its length.
    #[must_use]
    pub const fn with(self, blob_len: usize) -> Self {
        Self {
            blobs: self.blobs.with(blob_len),
        }
    }

    /// The payload bytes [`PortableMap::store`] writes for this answer.
    ///
    /// Line by line: the storage header; the varint of the member count;
    /// the `txs` member when there is an entry (its key and tag, the varint
    /// of the entry count, the entries); the `more` member, always.
    #[must_use]
    pub const fn encoded_len(self) -> u64 {
        let (tx_members, tx_fields) = self.blobs.txs_member();
        // The `more` member is always there.
        section_len(1 + tx_members, MORE_FIELD_BYTES.saturating_add(tx_fields))
    }
}

/// Encoded cap of [`ResponseTxpoolComplement`] (2018): an answer that
/// carries one transaction of [`MAX_TX_SIZE`] bytes.
///
/// Derived from the answer's own encoding, as [`CAP_NEW_TRANSACTIONS`] is
/// from the notice's: nothing a node may relay is refused for size, so an
/// answer of one largest transaction always fits, and the answering node
/// fills its batch by exact encoded size against this figure. It is within
/// one 2002's worth, so one answer is within what one source may hold at
/// the asker's pool, and the asker's next request waits only for its pool,
/// never for room.
pub const CAP_RESPONSE_TXPOOL_COMPLEMENT: u64 = ResponseTxpoolComplementSize::EMPTY
    .with(MAX_TX_SIZE)
    .encoded_len();

// 1,000,000 bytes of transaction, 4 of its length varint and 23 of
// envelope (9 storage header, 1 member count, 6 `txs` key, tag and count,
// 7 `more` member).
const _: () = assert!(CAP_RESPONSE_TXPOOL_COMPLEMENT == 1_000_027);
// Tight to the transaction: one more byte of it does not fit.
const _: () = assert!(
    ResponseTxpoolComplementSize::EMPTY
        .with(MAX_TX_SIZE + 1)
        .encoded_len()
        > CAP_RESPONSE_TXPOOL_COMPLEMENT
);
// Within one 2002's worth.
const _: () = assert!(CAP_RESPONSE_TXPOOL_COMPLEMENT <= CAP_NEW_TRANSACTIONS);

/// `NOTIFY_RESPONSE_TXPOOL_COMPLEMENT` body: one batch of the transactions
/// the asker lacks, from those the answering node shows, and whether more
/// remain. One request gets exactly one answer; the asker asks again, naming
/// what it now holds, for the next batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseTxpoolComplement {
    /// Opaque transaction blobs. Empty `txs` omit the key.
    pub txs: Vec<Vec<u8>>,
    /// Whether the answering node shows more the asker lacks. Always
    /// stored.
    pub more: bool,
}

impl PortableMap for ResponseTxpoolComplement {
    fn to_section(&self) -> Result<Section, Error> {
        let mut section = Section::new();
        get::insert_bytes_array(&mut section, KEY_TXS, &self.txs);
        section.insert(KEY_MORE, Value::Bool(self.more));
        Ok(section)
    }

    fn from_section(section: &Section) -> Result<Self, Error> {
        Ok(Self {
            txs: get::bytes_array(section, KEY_TXS)?,
            more: get::bool_val(section, KEY_MORE)?,
        })
    }
}

/// The key of [`GetTxpoolComplement::hashes`].
const KEY_HASHES: &str = "hashes";

/// Encoded cap of [`GetTxpoolComplement`] (2010): a request naming
/// [`MAX_POOL_TXS`] transactions, the most a pool can hold and so the most
/// an asker can show. Derived from the pool's own limit, not chosen.
pub const CAP_GET_TXPOOL_COMPLEMENT: u64 = hash_list_request_len(KEY_HASHES, MAX_POOL_TXS as u64);

// 30,307 hashes are 969,824 bytes, and 22 of envelope (9 storage header, 1
// member count, 8 key and tag, 4 of blob length).
const _: () = assert!(CAP_GET_TXPOOL_COMPLEMENT == 969_846);

/// `NOTIFY_GET_TXPOOL_COMPLEMENT` body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetTxpoolComplement {
    /// Pool hashes, `CONTAINER_POD_AS_BLOB`. At most [`MAX_POOL_TXS`],
    /// checked at this codec on both sides.
    pub hashes: Vec<[u8; HASH_SIZE]>,
}

impl PortableMap for GetTxpoolComplement {
    fn to_section(&self) -> Result<Section, Error> {
        within_count(KEY_HASHES, self.hashes.len(), MAX_POOL_TXS as u64)?;
        let mut section = Section::new();
        get::insert_pod_hashes(&mut section, KEY_HASHES, &self.hashes);
        Ok(section)
    }

    fn from_section(section: &Section) -> Result<Self, Error> {
        let hashes = get::pod_hashes(section, KEY_HASHES)?;
        within_count(KEY_HASHES, hashes.len(), MAX_POOL_TXS as u64)?;
        Ok(Self { hashes })
    }
}
