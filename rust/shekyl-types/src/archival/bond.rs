// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The persisted bond record and the close-row scalars read beside it
//! (DRS-E1 S-ARCH `SAR-Q3`, DRS-E4 `ARW-Q8`). Shapes only: the `Canonical`
//! codec stays in `shekyl-store-codec`.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use shekyl_units::AtomicUnits;

use crate::{BlockHeight, SettlementEpoch, ShardId};

use super::{
    BadInterval, HoldingsDescriptor, HoldingsKind, ShardSet, ShardSetError, MAX_HOLDINGS_SHARDS,
};

// ---------------------------------------------------------------------------
// The persisted bond record (DRS-E1 S-ARCH `SAR-Q3`; moved here by DRS-E4
// `ARW-Q8`) — shapes only. The `Canonical` codec is `shekyl-store-codec`'s.
// ---------------------------------------------------------------------------

/// Canonical length of a persona's receipt key: the Ed25519 + FN-DSA-1024
/// hybrid public key in its canonical encoding (four-byte header, two
/// length-prefixed halves; `FN_DSA_HYBRID.md` §1). Twin of
/// `shekyl_crypto_pq::fn_dsa_hybrid::FnDsaHybridPublicKey::CANONICAL_LEN`,
/// restated because this crate holds words and depends on no cryptography;
/// `shekyl-wire`'s `archival_arms_roundtrip` test, which sees both, holds
/// the two equal.
pub const RECEIPT_SIGN_PK_LEN: usize = 1837;

/// A persona's receipt key as the chain carries it: exactly
/// [`RECEIPT_SIGN_PK_LEN`] bytes, the canonical encoding of an Ed25519 +
/// FN-DSA-1024 hybrid public key (`FN_DSA_HYBRID.md` §8).
///
/// The JoinMarket bond post commits it and the bond record keeps it, so the
/// wire, the validator and both stores name the same bytes: the type lives
/// here (rule 118, a type both stores need), and the computation over it —
/// parsing it as a key, verifying under it — stays in `shekyl-crypto-pq`.
///
/// **The length is the type's; that the bytes are a key is not.** A value
/// of this type is 1,837 bytes and nothing more is claimed. CEN-J28 is what
/// judges a posted one a key, before it reaches a record.
///
/// The bytes are boxed: the key is larger than everything else in a bond
/// post together, and inline it would make every enum and struct that
/// carries one that much larger to move.
#[derive(Clone, PartialEq, Eq)]
pub struct ReceiptSignPk(Box<[u8; RECEIPT_SIGN_PK_LEN]>);

impl ReceiptSignPk {
    /// Wrap exactly [`RECEIPT_SIGN_PK_LEN`] bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; RECEIPT_SIGN_PK_LEN]) -> Self {
        Self(Box::new(bytes))
    }

    /// The canonical bytes.
    ///
    /// There is no mutable counterpart: a chain-carried key is not edited
    /// in place. A fixture that needs a string one edit away from a key
    /// copies these bytes, edits the copy and wraps it with
    /// [`Self::from_bytes`].
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; RECEIPT_SIGN_PK_LEN] {
        &self.0
    }
}

impl From<[u8; RECEIPT_SIGN_PK_LEN]> for ReceiptSignPk {
    fn from(bytes: [u8; RECEIPT_SIGN_PK_LEN]) -> Self {
        Self::from_bytes(bytes)
    }
}

impl fmt::Debug for ReceiptSignPk {
    /// Eight bytes of each half: the first eight of the Ed25519 key, which
    /// follows the encoding's 8-byte header, and the last eight of the
    /// string, which are the FN-DSA key's. The header is the same in every
    /// valid key, so a prefix would print every key alike; these tell two
    /// keys apart in a failed assertion, whichever half differs, without
    /// printing 1,837 bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const HEADER: usize = 8;
        const SHOWN: usize = 8;
        f.write_str("ReceiptSignPk(")?;
        for byte in &self.0[HEADER..HEADER + SHOWN] {
            write!(f, "{byte:02x}")?;
        }
        f.write_str("…")?;
        for byte in &self.0[RECEIPT_SIGN_PK_LEN - SHOWN..] {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(")")
    }
}

/// Upper bound on the byte length of each of the bond record's two
/// length-prefixed key fields (`hybrid_pubkey`, `bond_spend_pk`) — the C++
/// codec's `kMaxPubkeyLen`. A **codec** cap, not the canonical length: every
/// record is created by JoinMarket connect, whose vin serializer enforces the
/// exact hybrid-key length; a store bounds what an untrusted decode will
/// allocate for.
pub const MAX_BOND_KEY_BYTES: usize = 2048;

/// One held shard and the settlement epoch stored as its add epoch.
///
/// On the production join path since the immutable-bond ruling (2026-09-20)
/// that epoch is the bond's join epoch: a shard joins at `JoinMarket` or
/// never. The type does not enforce the equality. Slash-log reconstruction,
/// the held-at-height bound, and per-shard `E_add + 1` serve-credit counting
/// (P2B-7 Pin 5) still read the stored field. Collapsing the column into the
/// bond's join epoch is enumerated, not ruled, at
/// `PRINCIPAL_STAKE_LIFECYCLE.md` §5.3.2 row 7 — a collapse-to-record-field
/// candidate, not a deletion.
///
/// *Records-was:* a `HoldingsUpdate` add carried its own `E_add`, and the
/// field powered the drop-eligibility gate. That kind is REJECTED 2026-09-20.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeldShard {
    /// Which shard.
    pub shard: ShardId,
    /// The settlement epoch the shard was acquired in.
    pub add_epoch: SettlementEpoch,
}

/// A bond's compact holdings: one [`HeldShard`] per shard.
///
/// The list is private. [`Holdings::shard_set`] is the constructor, and it
/// is the only one: a duplicate or an over-cap list cannot be spelled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldShards {
    pairs: Vec<HeldShard>,
}

impl HeldShards {
    /// The pairs, in insertion order.
    #[must_use]
    pub fn as_slice(&self) -> &[HeldShard] {
        &self.pairs
    }
}

impl core::ops::Deref for HeldShards {
    type Target = [HeldShard];

    fn deref(&self) -> &[HeldShard] {
        &self.pairs
    }
}

/// A bond's holdings as persisted (gate-4 §3.4.1).
///
/// The C++ kept a kind byte plus `held_shard_ids` and `shard_add_epochs`,
/// "index-parallel", coupled by one count in the codec and by call-site
/// discipline in memory, with a FATAL on desync. Here a compact holding is a
/// list of [`HeldShard`] pairs and a complete tree carries nothing: the two
/// lengths cannot disagree because there is one list (**SI-14**). The
/// compact list is a [`HeldShards`], so the duplicate and cap checks in
/// [`Holdings::shard_set`] are the only way to build one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Holdings {
    /// An explicit, bounded, duplicate-free list — insertion order
    /// preserved, as the wire's [`ShardSet`] is.
    ShardSet(HeldShards),
    /// Every shard; a foundation record. Like every record since the
    /// immutable-bond ruling (2026-09-20), its holdings cannot change.
    CompleteTree,
}

/// Why a shard list is not a valid [`Holdings::ShardSet`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HoldingsError {
    /// More than [`MAX_HOLDINGS_SHARDS`] entries.
    CountExceeded {
        /// The length offered.
        got: usize,
    },
    /// A shard appears twice.
    Duplicate {
        /// The repeated shard.
        shard: ShardId,
    },
}

impl fmt::Display for HoldingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CountExceeded { got } => {
                write!(f, "held-shard count {got} exceeds {MAX_HOLDINGS_SHARDS}")
            }
            Self::Duplicate { shard } => {
                write!(f, "shard {} is held twice", shard.to_raw())
            }
        }
    }
}

impl core::error::Error for HoldingsError {}

impl From<ShardSetError> for HoldingsError {
    fn from(err: ShardSetError) -> Self {
        match err {
            ShardSetError::CountExceeded { got } => Self::CountExceeded { got },
            ShardSetError::Duplicate { shard_id } => Self::Duplicate {
                shard: ShardId::from_raw(shard_id),
            },
        }
    }
}

impl Holdings {
    /// A compact holding from its pairs, refusing an over-cap or
    /// duplicate-bearing list. Uniqueness and the cap are [`ShardSet::new`]'s,
    /// the wire form's check, applied to the shard ids of these pairs.
    ///
    /// # Errors
    ///
    /// [`HoldingsError`] naming the bound or the first duplicate.
    pub fn shard_set(held: Vec<HeldShard>) -> Result<Self, HoldingsError> {
        let ids = held.iter().map(|h| h.shard.to_raw()).collect::<Vec<_>>();
        ShardSet::new(ids)?;
        Ok(Self::ShardSet(HeldShards { pairs: held }))
    }

    /// The kind byte the wire and the C++ record both use.
    #[must_use]
    pub const fn kind(&self) -> HoldingsKind {
        match self {
            Self::ShardSet(_) => HoldingsKind::ShardSetCompact,
            Self::CompleteTree => HoldingsKind::CompleteTree,
        }
    }

    /// Whether `shard` is held **at tip** (the record's current state). The
    /// as-of-height question — "was it held at `h`?" — is a fold over this
    /// and the slash log, the retention crate's (`holds_shard_at`, E4).
    #[must_use]
    pub fn holds(&self, shard: ShardId) -> bool {
        match self {
            Self::CompleteTree => true,
            Self::ShardSet(held) => held.iter().any(|h| h.shard == shard),
        }
    }

    /// The stored add epoch of `shard` if the shard is held. `None` for a
    /// complete tree, which has no per-shard epochs. On the production join
    /// path since 2026-09-20 this equals the bond's join epoch; the type
    /// does not enforce it (`PRINCIPAL_STAKE_LIFECYCLE.md` §5.3.2 row 7).
    #[must_use]
    pub fn add_epoch(&self, shard: ShardId) -> Option<SettlementEpoch> {
        match self {
            Self::CompleteTree => None,
            Self::ShardSet(held) => held.iter().find(|h| h.shard == shard).map(|h| h.add_epoch),
        }
    }

    /// The wire-shaped view the retention crate's folds take: the kind and
    /// the id list (empty for a complete tree). Insertion order preserved.
    ///
    /// Infallible: [`HeldShards`] is built only by [`Self::shard_set`], which
    /// has already run [`ShardSet::new`] on these ids.
    #[must_use]
    pub fn descriptor(&self) -> HoldingsDescriptor {
        match self {
            Self::CompleteTree => HoldingsDescriptor {
                kind: HoldingsKind::CompleteTree,
                shard_ids: ShardSet::empty(),
            },
            Self::ShardSet(held) => {
                let ids = held.iter().map(|h| h.shard.to_raw()).collect::<Vec<_>>();
                HoldingsDescriptor {
                    kind: HoldingsKind::ShardSetCompact,
                    shard_ids: ShardSet::new(ids)
                        .expect("HeldShards is built only after ShardSet::new"),
                }
            }
        }
    }
}

/// Height of the emission that first paid a persona.
///
/// The C++ record stored "not yet paid" as height `0`, and documented that
/// `0` cannot be a real payment: no emission pays before the first
/// settlement epoch closes, which is after genesis. Absence on the record
/// is [`Option::None`]. This type is the `Some` arm, so a paid height of
/// zero cannot be constructed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirstPayingHeight(BlockHeight);

impl FirstPayingHeight {
    /// A paying height. `None` when `height` is [`BlockHeight::ZERO`] — that
    /// word is the record's absence, not a payment.
    #[must_use]
    pub const fn new(height: BlockHeight) -> Option<Self> {
        if height.to_raw() == BlockHeight::ZERO.to_raw() {
            None
        } else {
            Some(Self(height))
        }
    }

    /// The height.
    #[must_use]
    pub const fn height(self) -> BlockHeight {
        self.0
    }

    /// The height as a raw chain ordinal.
    #[must_use]
    pub const fn to_raw(self) -> u64 {
        self.0.to_raw()
    }
}

/// `archival_bond[p]` — one persona's bond record, the typed form of the
/// C++ `ArchivalBondValue` v7: every field that record carried,
/// re-specified (`SAR-Q3`: same semantics, not byte-compatible; the codec's
/// layout is documented on its `Canonical` impl in `shekyl-store-codec`).
///
/// What the re-specification buys:
///
/// - [`Holdings`] is one sum type. A held shard and its add-epoch are one
///   [`HeldShard`]; the parallel-vector desync the C++ made FATAL is
///   unrepresentable (**SI-14**).
/// - `first_paying_emission_height` is an [`Option<FirstPayingHeight>`]:
///   the C++ spelled "not yet paid" as height `0`; the type refuses it.
///
/// What it does not buy, deliberately: the interval log keeps
/// [`BadInterval`]'s two entry kinds in one vector (SAR-10 — the fold's
/// input, the retention crate's to re-shape), and the claimed-epoch set is
/// held as the strictly-increasing list the C++ validated, not re-derived.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BondRecord {
    /// The hybrid identity key `P` bonded with; `p_canonical_id` derives from
    /// it (`shekyl-archival-retention::id`).
    pub hybrid_pubkey: Vec<u8>,
    /// GF-1 debit authorizer, committed once at JoinMarket connect and
    /// immutable for the record's life; every later `bond_debit` verifies
    /// against this copy, never the identity key.
    pub bond_spend_pk: Vec<u8>,
    /// The persona's receipt key (`FN_DSA_HYBRID.md` §8): the key every
    /// receipt this persona signs is verified under. Every record has one —
    /// a JoinMarket has one wire form and it commits the key. Set once, at
    /// JoinMarket connect, from the post the identity key signed, and never
    /// changed: Reinstate and Release do not touch it, and no post kind
    /// exists that could (bond records are immutable in this respect, as in
    /// `bond_spend_pk` and the endpoint). That it is a key is CEN-J28's,
    /// judged before connect. Stored fixed-width, with no length prefix.
    pub receipt_sign_pk: ReceiptSignPk,
    /// The 32-byte serving endpoint, written once at JoinMarket connect. Any
    /// 32 bytes — zero is a value the vin carried, not an absence.
    pub endpoint: [u8; 32],
    /// The hash of the release's two outputs the join registered
    /// (`REGISTERED_EXIT_OUTPUTS.md` REO-D2): written once, at JoinMarket
    /// connect, from the post the identity key signed, and never changed.
    /// Release and Reinstate do not name it. The release that returns this
    /// bond must pay outputs that hash to it (CEN-J38).
    pub exit_outputs: crate::ExitOutputsHash,
    /// The settlement epoch the bond joined in.
    pub join_settlement_epoch: SettlementEpoch,
    /// Per-`P` bonded balance (gate-4 §4.1); equals `bond_floor(holdings)`
    /// post-connect.
    pub bonded_total: AtomicUnits,
    /// What the bond holds (SI-14).
    pub holdings: Holdings,
    /// The standing log: bad-standing intervals and clean-close markers, in
    /// write order, at most [`super::MAX_BOND_BAD_INTERVALS`] (genesis-frozen).
    pub bad_intervals: Vec<BadInterval>,
    /// Settlement epochs already claimed by an emission vin, strictly
    /// increasing, at most [`super::MAX_CLAIMED_EPOCH_ENTRIES`] and spanning at most
    /// [`super::MAX_CLAIM_AGE_W_EPOCHS`] (`last − first ≤ W`). The windowed
    /// `check_and_set` that maintains it is consensus and lives in
    /// `shekyl-archival-retention::claimed_epochs`; this is the at-rest
    /// shape.
    pub claimed_settlement_epochs: Vec<SettlementEpoch>,
    /// Height of the first emission that paid this `P`; set once, immutable.
    /// `None` until then. Height zero is not a value of this field.
    pub first_paying_emission_height: Option<FirstPayingHeight>,
}

impl BondRecord {
    /// Whether the record is a foundation complete-tree bond.
    #[must_use]
    pub const fn is_complete_tree(&self) -> bool {
        matches!(self.holdings, Holdings::CompleteTree)
    }
}

/// `archival_r_market[(shard, epoch)]` — the market's co-holder count for a
/// shard at an epoch's close (`ARCHIVAL_CONSENSUS_STATE.md` §3.3). A
/// **written** `RMarket(0)` is a closed epoch with no co-holders; an absent
/// row is an epoch that never closed — the read returns `Option` and does not
/// invent `0` (SAR-8), and the writer writes the zero (DRS-E4 `ARW-Q4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct RMarket(u64);

impl RMarket {
    /// Wrap a raw count.
    #[must_use]
    pub const fn from_raw(n: u64) -> Self {
        Self(n)
    }

    /// The count.
    #[must_use]
    pub const fn to_raw(self) -> u64 {
        self.0
    }
}

/// `archival_sigma_work[epoch]` — the finalized `Σwork(E)` in milli-units,
/// frozen at epoch close and never recomputed by a verifier (the stored
/// denominator; `ARCHIVAL_CONSENSUS_STATE.md` §3.4). `0` is a closed epoch
/// that did no work or was M1-gated; absent is an epoch that never closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SigmaWorkMilli(u64);

impl SigmaWorkMilli {
    /// Wrap a raw milli-work value.
    #[must_use]
    pub const fn from_raw(n: u64) -> Self {
        Self(n)
    }

    /// The milli-work value.
    #[must_use]
    pub const fn to_raw(self) -> u64 {
        self.0
    }
}

/// `archival_market_member[(P, E)]` — how many Served settlement rows a
/// persona the slash pass judged a market member has at the epoch
/// (`CLAIM_VERIFY_PERSONA_VIEW.md` CVP-D2). The row exists for members
/// only, so a count is never zero: the absent row is the non-member, and a
/// stored zero would be a second spelling of it. A persona's Served rows
/// are for shards it holds, so a count is at most [`MAX_HOLDINGS_SHARDS`]
/// (CVP-D7). The stored width is `u16`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServedCount(core::num::NonZeroU16);

// The stored width holds every count the constructor admits.
const _: () = assert!(MAX_HOLDINGS_SHARDS <= u16::MAX as usize);

/// Why a [`ServedCount`] was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServedCountError {
    /// Zero: a persona with no Served row has no member row.
    Zero,
    /// More than [`MAX_HOLDINGS_SHARDS`].
    TooMany {
        /// The count refused.
        got: u64,
    },
}

impl fmt::Display for ServedCountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Zero => f.write_str("a served count of zero"),
            Self::TooMany { got } => {
                write!(f, "a served count of {got} exceeds {MAX_HOLDINGS_SHARDS}")
            }
        }
    }
}

impl ServedCount {
    /// A count of `n` Served rows.
    ///
    /// # Errors
    ///
    /// [`ServedCountError::Zero`] for `0`, [`ServedCountError::TooMany`]
    /// above [`MAX_HOLDINGS_SHARDS`].
    pub fn new(n: u64) -> Result<Self, ServedCountError> {
        let over = ServedCountError::TooMany { got: n };
        if usize::try_from(n).map_or(true, |n| n > MAX_HOLDINGS_SHARDS) {
            return Err(over);
        }
        let narrow = u16::try_from(n).map_err(|_| over)?;
        core::num::NonZeroU16::new(narrow)
            .map(Self)
            .ok_or(ServedCountError::Zero)
    }

    /// The count.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0.get()
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::{
        ReceiptSignPk, ServedCount, ServedCountError, MAX_HOLDINGS_SHARDS, RECEIPT_SIGN_PK_LEN,
    };

    /// A served count is one to [`MAX_HOLDINGS_SHARDS`]: zero is the absent
    /// member row, and a persona is Served on no more shards than it holds.
    /// Red edits: admit zero; admit one past the maximum.
    #[test]
    fn a_served_count_is_one_to_the_holdings_maximum() {
        let max = u64::try_from(MAX_HOLDINGS_SHARDS).expect("the maximum fits u64");
        assert_eq!(ServedCount::new(0), Err(ServedCountError::Zero));
        assert_eq!(ServedCount::new(1).map(ServedCount::get), Ok(1));
        assert_eq!(ServedCount::new(max).map(|c| u64::from(c.get())), Ok(max));
        assert_eq!(
            ServedCount::new(max + 1),
            Err(ServedCountError::TooMany { got: max + 1 })
        );
        assert_eq!(
            ServedCount::new(u64::MAX),
            Err(ServedCountError::TooMany { got: u64::MAX })
        );
    }

    /// Two keys that differ in either half print differently, and two that
    /// share only the encoding's header do not print alike. Red edit: print
    /// the first eight bytes — every valid key then prints the same.
    #[test]
    fn debug_tells_two_keys_apart_by_either_half() {
        let header = [0x01, 0x03, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00];
        let key = |ed: u8, fn_dsa_tail: u8| {
            let mut bytes = [0u8; RECEIPT_SIGN_PK_LEN];
            bytes[..8].copy_from_slice(&header);
            bytes[8] = ed;
            bytes[RECEIPT_SIGN_PK_LEN - 1] = fn_dsa_tail;
            format!("{:?}", ReceiptSignPk::from_bytes(bytes))
        };
        assert_ne!(key(1, 0), key(2, 0), "the Ed25519 halves differ");
        assert_ne!(key(0, 1), key(0, 2), "the FN-DSA halves differ");
        assert_eq!(
            key(0xAB, 0xCD),
            "ReceiptSignPk(ab00000000000000…00000000000000cd)"
        );
    }
}
