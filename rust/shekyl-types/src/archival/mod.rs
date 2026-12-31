// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The archival bond's **shared vocabulary** — the words the daemon store
//! persists and the retention crate folds over (DRS-E1 S-ARCH,
//! `DRS_E1_SARCH.md` §3.4, `SAR-Q2` RULED 2026-09-23).
//!
//! These three shapes were minted in `shekyl-archival-retention`
//! (`bond_wire.rs`, `consensus_state.rs`, `bond_connect.rs`) when that crate
//! was the only Rust reader of a bond. The daemon store now holds the
//! record they describe and cannot take the retention crate's graph
//! (`shekyl-fcmp`, `shekyl-crypto-pq`, …), so they move down here under the
//! crate's placement rule (*What lives here when two stores need it*, crate
//! docs): **the type both crates need lives in `shekyl-types`; the
//! computation lives in the owning crate.** Every fold — `good_through`,
//! `holds_shard_at`, the release cooldown, the shard-set diffs — stays in
//! `shekyl-archival-retention`, which re-exports these at their old paths so
//! its callers do not move. `SAR-Q2` is the fourth instance of the argument
//! ([`KeyImage`](crate::KeyImage), [`CurveTreeRoot`](crate::CurveTreeRoot),
//! [`TreePosition`](crate::TreePosition) / [`TreeLeaf`](crate::TreeLeaf)
//! before it).
//!
//! The persona, shard and epoch words were already here:
//! [`PCanonicalId`](crate::PCanonicalId), [`ShardId`](crate::ShardId),
//! [`SettlementEpoch`](crate::SettlementEpoch). Minting a `PersonaId` twin
//! for the store would have been the CTS-3 error this module exists to
//! avoid.
//!
//! # Shapes and the caps that bound them
//!
//! - [`ShardSet`] — a bounded, duplicate-free, **order-preserving** list of
//!   held shard ids; [`MAX_HOLDINGS_SHARDS`] is its cap. The elements stay
//!   `u64`: every wire struct, FFI marshal and fold in the archival stack
//!   spells a shard id that way at its edge and converts to
//!   [`ShardId`](crate::ShardId) where it reasons; re-typing the element is
//!   that stack's own change, not the move's.
//! - [`HoldingsKind`] / [`HoldingsDescriptor`] — which of the two holdings
//!   shapes a bond declares (gate-4 §3.4.1).
//! - [`BadInterval`] — one entry of a bond's standing log, carrying the
//!   `u64::MAX` open end and the zero-length clean-close marker exactly as
//!   the wire and the fold do (module docs on the type). Its cap is
//!   [`MAX_BOND_BAD_INTERVALS`], **genesis-frozen**.
//! - [`MAX_CLAIMED_EPOCH_ENTRIES`] — the at-rest cap on a bond's
//!   claimed-epoch set, the `W + 6` pin from `REWARD_EMISSION_LEG.md` §6.3.
//!   The retention crate derives the same number from the consensus
//!   constants file and const-asserts equality with this pin, so the
//!   derivation and the frozen value cannot drift apart silently.
//! - [`BundleReferences`] — a block's bundle references beside it,
//!   undecoded, at most [`MAX_SECTION_REFERENCES`]; the retention crate
//!   const-asserts that bound equals `W₂`'s ruled upper edge.
//!
//! The persisted record these words compose into — [`BondRecord`], with
//! [`Holdings`], [`HeldShard`], [`FirstPayingHeight`] and the two close-row
//! scalars [`RMarket`] and [`SigmaWorkMilli`] — **lives here since
//! 2026-09-29** (DRS-E4 `ARW-Q8`). It was the daemon store's own
//! (`shekyl-chain-store::codec::archival`) while the store was its only
//! reader, because its amount field is `AtomicUnits` and this crate did not
//! take `shekyl-units`; E6 slice 8 reads the record through `ChainView`,
//! which is the second reader `SAR-Q2`'s reopening clause named, so the edge
//! is taken (`shekyl-units` is `no_std` + `alloc` as this crate is) and the
//! record moves. Its `Canonical` codec is `shekyl-store-codec`'s, where the
//! orphan rule puts an impl of a store trait for a vocabulary type; the
//! daemon store re-exports the types so its paths did not move.

use alloc::vec::Vec;
use core::fmt;

// ---------------------------------------------------------------------------
// Caps — consensus constants a codec must bound an untrusted decode by
// ---------------------------------------------------------------------------

/// Upper bound on the shard ids one bond's `ShardSetCompact` holdings may
/// list (gate-4 §3.4.1; the C++ codec's `kMaxHoldings`). A decode past it is
/// refused before any allocation is sized from the count.
pub const MAX_HOLDINGS_SHARDS: usize = ARCHIVAL_MAX_HOLDINGS_SHARDS;

scalar_u64! {
    /// An **archival length**: the bytes of archival good a transaction carries —
    /// its prunable region plus its `pqc_auths` segment, exactly the bytes a body
    /// store holds and discards — or the sum of those over a run of transactions
    /// (`SHT-Q2`, RULED 2026-09-29). Stored as a skeleton row, never
    /// declared or signed. A coinbase's is zero.
    ///
    /// **The txid binds it.** The length is a word of the txid's preimage
    /// (`shekyl-wire` `transaction/txid.rs`), so a transaction cannot keep its
    /// id under another length. A full body's is measured from its bytes; a
    /// pruned form, which holds the hash of those bytes but not the bytes, is
    /// handed the length — the store's row, or a daemon reply's field — and
    /// the id recomputed over it is what checks it.
    ///
    /// A distinct type because the partition it drives used to be a
    /// transaction count, and a `u64` would let a count, a storage id and a
    /// length stand in for one another without a word of complaint.
    ArchivalLength
}

impl ArchivalLength {
    /// `self + other`, or `None` on overflow — the fold's only arithmetic.
    #[must_use]
    pub const fn checked_add(self, other: Self) -> Option<Self> {
        match self.0.checked_add(other.0) {
            Some(sum) => Some(Self(sum)),
            None => None,
        }
    }
}

/// `W`: the archival length of a shard (`SHT-Q2`, RULED 2026-09-29;
/// `ARCHIVAL_SHARD_T_DERIVATION.md` §8.6, §9). Shard `k` holds the
/// transactions whose cumulative archival length **before** them lies in
/// `[k·W, (k+1)·W)` — [`shard_of`]. Global multiples: no boundary table,
/// and membership depends on nothing but the cumulative length, which every
/// node derives from the rows it keeps.
///
/// **PROVISIONAL numeric**, `3,000,000` bytes: the §9 selection rule's
/// output (the smallest `W` whose overshoot — one transaction's largest
/// archival length over `W` — is at most 5 %), re-pinned before genesis by
/// the overshoot tolerance and the multi-size W₂ and `U1b` measurements.
/// Sourced from `config/consensus_constants.json`
/// (`archival_shard_length_bytes`, via this crate's `build.rs`); this is its
/// one home. The static relation "one transaction's largest archival length
/// is below `W`", which is what keeps every shard non-empty, is
/// const-asserted in `shekyl-chain-rules` (`rules/tx.rs`, beside CEN-H3's
/// `max_tx_weight`), where both constants are visible.
pub const SHARD_LENGTH: ArchivalLength = ArchivalLength::from_raw(ARCHIVAL_SHARD_LENGTH_BYTES);

/// The shard a transaction belongs to, from the cumulative archival length
/// of every transaction before it: `⌊cum_before / W⌋`. The partition's one
/// boundary function; nothing else places a boundary.
#[must_use]
pub const fn shard_of(cum_before: ArchivalLength) -> crate::ShardId {
    crate::ShardId::from_raw(cum_before.to_raw() / SHARD_LENGTH.to_raw())
}

/// Where shard `k` starts: the cumulative archival length `k·W`, or `None`
/// when it overflows. A transaction is in shard `k` or later iff its
/// cumulative-before is at least this.
#[must_use]
pub const fn shard_start(k: crate::ShardId) -> Option<ArchivalLength> {
    match k.to_raw().checked_mul(SHARD_LENGTH.to_raw()) {
        Some(start) => Some(ArchivalLength::from_raw(start)),
        None => None,
    }
}

/// Where the shard holding offset `at` starts: `⌊at / W⌋·W`, which is
/// `shard_start(shard_of(at))` without the overflow — it is at most `at`.
/// The opening a fold that has reached `at` has certainly crossed.
#[must_use]
pub const fn shard_floor(at: ArchivalLength) -> ArchivalLength {
    ArchivalLength::from_raw(at.to_raw() - at.to_raw() % SHARD_LENGTH.to_raw())
}

/// The shards one block closes: `start..end`, every shard whose end
/// `(k+1)·W` the block's archival fold carried the cumulative length past.
/// Empty when the block closes none (`CLAIM_VERIFY_PERSONA_VIEW.md` CVP-D4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShardsClosed {
    start: crate::ShardId,
    end: crate::ShardId,
}

impl ShardsClosed {
    /// The first shard closed, or where the range would start when empty.
    #[must_use]
    pub const fn start(self) -> crate::ShardId {
        self.start
    }

    /// One past the last shard closed.
    #[must_use]
    pub const fn end(self) -> crate::ShardId {
        self.end
    }

    /// Whether the block closes no shard.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.start.to_raw() >= self.end.to_raw()
    }

    /// The shards closed, ascending.
    pub fn iter(self) -> impl Iterator<Item = crate::ShardId> {
        (self.start.to_raw()..self.end.to_raw()).map(crate::ShardId::from_raw)
    }
}

/// [`shards_closed_by`] was given a length through the block shorter than
/// the length before it: the fold went backwards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FoldShrank {
    /// The cumulative length before the block.
    pub before: ArchivalLength,
    /// The cumulative length through it.
    pub through: ArchivalLength,
}

impl fmt::Display for FoldShrank {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the archival fold went from {} to {}: a block cannot shorten it",
            self.before.to_raw(),
            self.through.to_raw()
        )
    }
}

impl core::error::Error for FoldShrank {}

/// The shards a block closes, from the cumulative archival length before it
/// (its parent's `block_info.cumulative_archival_len`, zero at genesis) and
/// through it: `shard_of(before)..shard_of(through)` (CVP-D4). Shard `k`
/// closes at the first block whose fold reaches `(k+1)·W`, since no later
/// transaction can start below that, so a block closes exactly the shards
/// whose end lies in `(before, through]`. Beside [`shard_of`], the
/// partition's one boundary function, so the close and the membership
/// cannot place a boundary two ways.
///
/// # Errors
///
/// [`FoldShrank`] when `through` is shorter than `before`.
pub const fn shards_closed_by(
    before: ArchivalLength,
    through: ArchivalLength,
) -> Result<ShardsClosed, FoldShrank> {
    if through.to_raw() < before.to_raw() {
        return Err(FoldShrank { before, through });
    }
    Ok(ShardsClosed {
        start: shard_of(before),
        end: shard_of(through),
    })
}

include!(concat!(
    env!("OUT_DIR"),
    "/consensus_constants_generated.rs"
));

const _: () = assert!(
    SHARD_LENGTH.to_raw() > 0,
    "a shard has a positive archival length"
);

// The cap bounds a `Vec` length, so `build.rs` emits it as `usize` rather than
// `u64` like its neighbour: there is no cast to lint, and a value exceeding
// `usize` on a 32-bit target fails to compile at the generated literal instead
// of wrapping into a SMALLER bound — which would make a wire decoder refuse
// holdings the store accepts.
const _: () = assert!(
    MAX_HOLDINGS_SHARDS > 0,
    "a compact holdings set holds at least one shard"
);

/// The archival reorg depth `D_max` in blocks (`PDM-Q11`): how far behind the
/// tip the chain is still treated as reorg-able. A segment freezes, a bond's
/// assembly window closes and a pass anchors only below it, so a segment
/// frozen and served inside a depth the rest of the system re-orgs was the
/// hazard this one value prevents.
///
/// Sourced from `config/consensus_constants.json`
/// (`archival_reorg_depth_blocks`, via this crate's `build.rs`); this is its
/// one Rust home. `shekyl-curve-tree` (`SEGMENT_FREEZE_REORG_MARGIN_BLOCKS`)
/// and `shekyl-archival-retention` (`ARCHIVAL_REORG_DEPTH_BLOCKS`) read it
/// here. Structural, not swept (ESR-16 completion, ruling 3).
pub const ARCHIVAL_REORG_DEPTH_BLOCKS: u64 = GENERATED_ARCHIVAL_REORG_DEPTH_BLOCKS;

const _: () = assert!(
    ARCHIVAL_REORG_DEPTH_BLOCKS > 0,
    "a positive reorg depth: a zero margin freezes the tip"
);

/// Storage ids issued through `height` inclusive.
///
/// `listed` is `cumulative_tx_count` at that height: non-coinbase
/// transactions only. Each block records one miner transaction before its
/// listed transactions (CEN-F), so the ids through `height` are `listed`
/// plus the `height + 1` blocks in `0..=height`. `None` when the sum
/// overflows. `first_tx_id(h)` for `h ≥ 1` is this function at `h − 1`.
#[must_use]
pub const fn storage_ids_through(listed: u64, height: u64) -> Option<u64> {
    let Some(blocks) = height.checked_add(1) else {
        return None;
    };
    listed.checked_add(blocks)
}

/// Upper bound on a bond record's standing-log entries. **Genesis-frozen
/// consensus constant, not a codec tunable:** Release verify rejects a
/// record at this cap (`IntervalLogFull`, the connect's clean interval-close
/// could not append), so transaction validity depends on the value. The C++
/// twin `ArchivalBondValue::kMaxBadIntervals` (`shekyl_types.h`) is pinned
/// against it by `static_assert`; a change is a hard fork and moves both.
pub const MAX_BOND_BAD_INTERVALS: usize = 256;

/// Upper bound on a bond record's at-rest claimed-epoch set: the claim
/// window `W = 26` plus 6 epochs of reorg slack (`REWARD_EMISSION_LEG.md`
/// §6.3 pins 32). Unreachable through the windowed `check_and_set` (a pruned
/// set holds at most `W` entries); it bounds what an untrusted decode
/// accepts. `shekyl-archival-retention::claimed_epochs` derives
/// `MAX_CLAIM_AGE_W + 6` from the consensus constants file and
/// const-asserts it equals this pin.
pub const MAX_CLAIMED_EPOCH_ENTRIES: usize = 32;

/// The claim window `W` in settlement epochs (`config/consensus_constants.json`
/// `max_claim_age_w`, 26): an emission may claim an epoch at most `W` epochs
/// behind the current settled one, so a bond record's at-rest claimed set
/// spans at most `W` — `last − first ≤ W` — and the C++ record refuses a
/// wider one at encode and decode. The store's decode holds the same bound.
/// `shekyl-archival-retention` derives `MAX_CLAIM_AGE_W` from the constants
/// file and const-asserts it equals this pin; [`MAX_CLAIMED_EPOCH_ENTRIES`]
/// is `W + 6`.
pub const MAX_CLAIM_AGE_W_EPOCHS: u64 = 26;

/// The most bundle references one block's section holds: a section names
/// each `h` at most once, every `h` inside the window `h < h_incl ≤ h + W₂`
/// (CEN-J31), and `W₂` is at most `W2_MAX_DEFENSIBLE_BLOCKS` (500) on every
/// rule set `ArchivalParams::validate` admits. `shekyl-archival-retention`
/// const-asserts the two equal.
pub const MAX_SECTION_REFERENCES: usize = 500;

/// A block's bundle references as they travel and are stored beside it
/// (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §7.5): the section the header's
/// `section_root` commits, one reference per admitted bundle, in the order
/// the block gives them.
///
/// **Undecoded.** Each reference is opened by `shekyl-chain-rules`
/// `open_reference`, where one that does not parse is a verdict on the
/// block (CEN-J29), not a transport fault; the root is recomputed there
/// from the opened references. So nothing between the wire and the
/// validator reads inside a reference, and a reference is self-delimiting
/// (it states its counts, `SCS-P39`) wherever it is cut.
///
/// Non-empty by construction and at most [`MAX_SECTION_REFERENCES`]: a
/// block that admits no bundle has **no references** —
/// `Option<BundleReferences>::None` — never an empty list, so the store's
/// rule that an empty section is no row holds by the type, and a reader
/// that finds a row knows it has references to open. Each reference is
/// non-empty too: the shortest one, two empty bitmaps, is 80 bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleReferences(Vec<Vec<u8>>);

/// Why a list of byte strings is not a [`BundleReferences`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BundleReferencesError {
    /// No references: a block that admits no bundle has none.
    Empty,
    /// More references than a section can hold.
    TooMany {
        /// The count offered.
        count: usize,
    },
    /// A reference with no bytes.
    EmptyReference {
        /// Its position in the section.
        position: usize,
    },
}

impl core::fmt::Display for BundleReferencesError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Empty => f.write_str("a section with no references is no section"),
            Self::TooMany { count } => write!(
                f,
                "{count} bundle references exceed MAX_SECTION_REFERENCES \
                 ({MAX_SECTION_REFERENCES})"
            ),
            Self::EmptyReference { position } => {
                write!(f, "bundle reference {position} has no bytes")
            }
        }
    }
}

impl core::error::Error for BundleReferencesError {}

impl BundleReferences {
    /// Take `references` as a section: non-empty, within the bound, and no
    /// reference empty.
    ///
    /// # Errors
    ///
    /// [`BundleReferencesError::Empty`] for no references;
    /// [`BundleReferencesError::TooMany`] past the bound;
    /// [`BundleReferencesError::EmptyReference`] for a reference with no
    /// bytes.
    pub fn new(references: Vec<Vec<u8>>) -> Result<Self, BundleReferencesError> {
        if references.is_empty() {
            return Err(BundleReferencesError::Empty);
        }
        if references.len() > MAX_SECTION_REFERENCES {
            return Err(BundleReferencesError::TooMany {
                count: references.len(),
            });
        }
        if let Some(position) = references.iter().position(Vec::is_empty) {
            return Err(BundleReferencesError::EmptyReference { position });
        }
        Ok(Self(references))
    }

    /// The section as received: no references are `None`, the rest are a
    /// section or a [`BundleReferencesError`].
    ///
    /// # Errors
    ///
    /// [`BundleReferencesError::TooMany`] or
    /// [`BundleReferencesError::EmptyReference`].
    pub fn from_sidecar(references: Vec<Vec<u8>>) -> Result<Option<Self>, BundleReferencesError> {
        if references.is_empty() {
            return Ok(None);
        }
        Self::new(references).map(Some)
    }

    /// The references, in the block's order.
    #[must_use]
    pub fn as_slice(&self) -> &[Vec<u8>] {
        &self.0
    }

    /// The references as owned byte strings.
    #[must_use]
    pub fn into_inner(self) -> Vec<Vec<u8>> {
        self.0
    }

    /// The stored form: `n_le[4]`, then each reference as `len_le[4] ‖
    /// bytes`, in the block's order. Framed by length, so the store cuts
    /// the section without reading inside a reference.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let total = self.0.iter().map(|r| 4 + r.len()).sum::<usize>();
        let mut out = Vec::with_capacity(4 + total);
        out.extend_from_slice(&frame_len(self.0.len()).to_le_bytes());
        for reference in &self.0 {
            out.extend_from_slice(&frame_len(reference.len()).to_le_bytes());
            out.extend_from_slice(reference);
        }
        out
    }

    /// The section [`Self::encode`] wrote.
    ///
    /// # Errors
    ///
    /// [`BundleReferencesDecodeError::Framing`] when the frames do not cut
    /// the bytes exactly; [`BundleReferencesDecodeError::Section`] when
    /// they cut a list [`Self::new`] refuses.
    pub fn decode(bytes: &[u8]) -> Result<Self, BundleReferencesDecodeError> {
        let framing = BundleReferencesDecodeError::Framing;
        let (count, mut rest) = take_len(bytes).ok_or(framing)?;
        if count > MAX_SECTION_REFERENCES {
            return Err(BundleReferencesDecodeError::Section(
                BundleReferencesError::TooMany { count },
            ));
        }
        let mut references = Vec::with_capacity(count);
        for _ in 0..count {
            let (len, after) = take_len(rest).ok_or(framing)?;
            let (reference, after) = after.split_at_checked(len).ok_or(framing)?;
            references.push(reference.to_vec());
            rest = after;
        }
        if !rest.is_empty() {
            return Err(framing);
        }
        Self::new(references).map_err(BundleReferencesDecodeError::Section)
    }
}

/// Why stored bytes are not a [`BundleReferences`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BundleReferencesDecodeError {
    /// The length frames do not cut the bytes exactly.
    Framing,
    /// The frames cut a list that is not a section.
    Section(BundleReferencesError),
}

impl core::fmt::Display for BundleReferencesDecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Framing => f.write_str("stored bundle references are not exactly framed"),
            Self::Section(refused) => refused.fmt(f),
        }
    }
}

impl core::error::Error for BundleReferencesDecodeError {}

/// A length the stored form writes in four bytes. A section holds at most
/// [`MAX_SECTION_REFERENCES`] references, and a reference is never near
/// 4 GiB: its two bitmaps each hold at most `u32::MAX` bits.
fn frame_len(len: usize) -> u32 {
    u32::try_from(len).expect("a section's lengths fit four bytes")
}

/// The four-byte length at the front of `bytes`, and what follows it.
fn take_len(bytes: &[u8]) -> Option<(usize, &[u8])> {
    let (len, rest) = bytes.split_at_checked(4)?;
    let len = u32::from_le_bytes(len.try_into().ok()?);
    Some((usize::try_from(len).ok()?, rest))
}

// ---------------------------------------------------------------------------
// ShardSet
// ---------------------------------------------------------------------------

/// A bounded, duplicate-free list of held shard ids — the validated form of
/// a `ShardSetCompact` holdings' shard list (gate-4 §3.4.1).
///
/// Parse-don't-validate: the two structural invariants that were previously
/// carried by convention — each verify re-guarding, and `bond_floor`
/// signalling an invalid set with an in-band `0` (the same value the
/// legitimate empty exit shape returns) — are enforced once, at construction,
/// so an invalid set is unrepresentable past any decoder:
///
/// - **bounded**: `len <= MAX_HOLDINGS_SHARDS` (the codec cap);
/// - **duplicate-free**: a shard id appears at most once ("a set on the
///   wire" — previously rejected only inside per-kind diffs and silently
///   tolerated by `JoinMarket`, which let `[7, 7]` bond `2·FLOOR` for one
///   shard).
///
/// **Insertion order is preserved** (ratified 2026-07-15): the §3.4.1
/// encoding writes the ids in slice order, so a valid `ShardSet` encodes
/// byte-identically to the pre-newtype `Vec` — this change tightens
/// *validity* (dupe-carrying byte strings now reject at decode) without
/// re-encoding any accepted tx. So `[7, 42]` and `[42, 7]` remain distinct
/// valid encodings of the same set; benign, since holdings feed the
/// signature preimage (only the signer produces either, and only one
/// connects).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ShardSet(Vec<u64>);

/// Why a list of shard ids is not a [`ShardSet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShardSetError {
    /// `len > MAX_HOLDINGS_SHARDS`.
    CountExceeded {
        /// The length that was offered.
        got: usize,
    },
    /// A shard id appears more than once.
    Duplicate {
        /// The repeated id.
        shard_id: u64,
    },
}

impl fmt::Display for ShardSetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CountExceeded { got } => {
                write!(
                    f,
                    "shard count {got} exceeds the bound ({MAX_HOLDINGS_SHARDS})"
                )
            }
            Self::Duplicate { shard_id } => {
                write!(f, "shard id {shard_id} appears more than once")
            }
        }
    }
}

impl core::error::Error for ShardSetError {}

impl ShardSet {
    /// The one fallible constructor — every decoder / FFI marshal / builder
    /// routes through it. Enforces the bound and duplicate-freeness;
    /// preserves insertion order.
    ///
    /// # Errors
    ///
    /// [`ShardSetError::CountExceeded`] past [`MAX_HOLDINGS_SHARDS`];
    /// [`ShardSetError::Duplicate`] naming the first repeated id.
    pub fn new(ids: Vec<u64>) -> Result<Self, ShardSetError> {
        if ids.len() > MAX_HOLDINGS_SHARDS {
            return Err(ShardSetError::CountExceeded { got: ids.len() });
        }
        // Duplicate check on a sorted scratch copy — do NOT perturb the
        // caller's insertion order (that is the wire form). Bounded above,
        // so the sort is at most MAX_HOLDINGS_SHARDS elements.
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        if let Some(pair) = sorted.windows(2).find(|w| w[0] == w[1]) {
            return Err(ShardSetError::Duplicate { shard_id: pair[0] });
        }
        Ok(Self(ids))
    }

    /// The empty set (`CompleteTree` carries none; the `Release` exit shape).
    /// The empty set is trivially bounded and duplicate-free.
    #[must_use]
    pub const fn empty() -> Self {
        Self(Vec::new())
    }

    /// Borrow the ids as a slice (also available through `Deref`).
    #[must_use]
    pub fn as_slice(&self) -> &[u64] {
        &self.0
    }

    /// Consume into the raw id vec — the `shekyl-wire` handoff (an
    /// independent oracle that owns its own bound/dupe checks).
    #[must_use]
    pub fn into_vec(self) -> Vec<u64> {
        self.0
    }
}

impl core::ops::Deref for ShardSet {
    type Target = [u64];
    fn deref(&self) -> &[u64] {
        &self.0
    }
}

impl TryFrom<Vec<u64>> for ShardSet {
    type Error = ShardSetError;
    fn try_from(ids: Vec<u64>) -> Result<Self, ShardSetError> {
        Self::new(ids)
    }
}

// Order-sensitive comparison against raw id lists — matches the wire form,
// for call sites and tests that assert a set equals expected ids.
impl PartialEq<[u64]> for ShardSet {
    fn eq(&self, other: &[u64]) -> bool {
        self.0 == other
    }
}

impl<const N: usize> PartialEq<[u64; N]> for ShardSet {
    fn eq(&self, other: &[u64; N]) -> bool {
        self.0.as_slice() == other.as_slice()
    }
}

impl PartialEq<Vec<u64>> for ShardSet {
    fn eq(&self, other: &Vec<u64>) -> bool {
        &self.0 == other
    }
}

// ---------------------------------------------------------------------------
// Holdings
// ---------------------------------------------------------------------------

/// Which holdings shape a bond declares (gate-4 §3.4.1). The discriminant
/// values are the wire's and the C++ record's (`kHoldingsShardSetCompact`,
/// `kHoldingsCompleteTree`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum HoldingsKind {
    /// An explicit, bounded shard list.
    ShardSetCompact = 0,
    /// Every shard — a foundation record; carries no list.
    CompleteTree = 1,
}

/// A byte that names neither holdings kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HoldingsKindError(pub u8);

impl fmt::Display for HoldingsKindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid holdings kind {}", self.0)
    }
}

impl core::error::Error for HoldingsKindError {}

impl HoldingsKind {
    /// Decode the kind byte.
    ///
    /// # Errors
    ///
    /// [`HoldingsKindError`] carrying the byte for anything but `0` or `1`.
    pub const fn from_u8(v: u8) -> Result<Self, HoldingsKindError> {
        match v {
            0 => Ok(Self::ShardSetCompact),
            1 => Ok(Self::CompleteTree),
            other => Err(HoldingsKindError(other)),
        }
    }

    /// The kind byte.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }
}

/// A bond's declared holdings: the kind and, for `ShardSetCompact`, the
/// validated shard list (empty for `CompleteTree` — the wire forbids a list
/// there, and the retention crate's decoder enforces it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HoldingsDescriptor {
    /// Which shape.
    pub kind: HoldingsKind,
    /// The held shards; empty for a complete tree.
    pub shard_ids: ShardSet,
}

// ---------------------------------------------------------------------------
// BadInterval
// ---------------------------------------------------------------------------

/// One entry of a bond's standing log: a half-open settlement-epoch range
/// `[start_epoch, end_exclusive)`.
///
/// Carries **two entry kinds** — do not assume every entry is a slash. A
/// bad-standing interval has `start < end` (a slash opens it with
/// `end_exclusive = u64::MAX`; `Reinstate` closes it in place), while the
/// `Release` **clean interval-close** is **zero-length** (`start == end`) — a
/// pure exit marker recording the release settlement epoch. Its empty range
/// excludes no epoch from `good_through` by construction, and every
/// codec/marshal path deliberately carries `start == end`; never add a
/// "valid interval is non-empty" assertion on this type. (The C++ header
/// and the retention crate each carried this warning; it is stated once
/// here now. `DRS_E1_SARCH.md` SAR-10 records the typed-entry form as a
/// forward-action for the fold's owner, not this move's.)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadInterval {
    /// First epoch of the range.
    pub start_epoch: u64,
    /// One past the last epoch; `u64::MAX` for open-ended bad standing.
    pub end_exclusive: u64,
}

impl BadInterval {
    /// The open end the wire spells as `u64::MAX`.
    pub const OPEN_END: u64 = u64::MAX;

    /// Whether this is the zero-length clean-close marker.
    #[must_use]
    pub const fn is_clean_close(&self) -> bool {
        self.start_epoch == self.end_exclusive
    }

    /// Whether the bad standing is still open.
    #[must_use]
    pub const fn is_open(&self) -> bool {
        self.end_exclusive == Self::OPEN_END
    }
}

/// Blocks per settlement epoch — the one number the epoch geometry is a
/// function of (`floor(height / SEB)` and its inverses).
///
/// Three readers, one word (moved here at DRS-E4 `ARW-15`; the fifth
/// instance of the module's placement argument): the daemon store **pins**
/// it in its header at create and refuses a session under another value
/// (S-CHAIN-W SCW-2); the rule set **carries** it — the genesis constant on
/// every issued set, the regtest lever's value on a levered set — so the
/// validator derives epochs, closes and slash deadlines from the rules in
/// force and never from a process's environment (rule 171: nettype selects
/// data, never control flow); and `shekyl-archival-retention` **computes**
/// with it (`SettlementSchedule`, the one home of the geometry). The store
/// compares its pin to the in-force set's at every connect, which is what
/// makes the two readers one schedule and not two.
///
/// `0` is not a schedule: the C++ used it as "unpinned", and a file the
/// store writes is never unpinned, so the type cannot spell it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SettlementEpochBlocks(core::num::NonZeroU64);

impl SettlementEpochBlocks {
    /// `blocks` per epoch; `None` for zero, which names no schedule.
    #[must_use]
    pub const fn new(blocks: u64) -> Option<Self> {
        match core::num::NonZeroU64::new(blocks) {
            Some(n) => Some(Self(n)),
            None => None,
        }
    }

    /// The schedule, in blocks.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

impl core::fmt::Display for SettlementEpochBlocks {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} blocks/epoch", self.0)
    }
}

mod bond;
mod release;
mod section_bytes;
mod settlement;
mod slash;
mod view;

pub use bond::{
    BondRecord, FirstPayingHeight, HeldShard, HeldShards, Holdings, HoldingsError, RMarket,
    ReceiptSignPk, ServedCount, ServedCountError, SigmaWorkMilli, MAX_BOND_KEY_BYTES,
    RECEIPT_SIGN_PK_LEN,
};
pub use release::ReleasedRecord;
pub use section_bytes::{SectionBytes, SECTION_BYTES_MAX};
pub use settlement::{
    BlockDraws, DrawCommitment, DrawableDigest, IndexedDraw, IssuedDigest, IssuedDraw,
    SettlementOutcome, SettlementRow, SettlementRowError, SupportCarryAfter, SupportCarryError,
    SupportCount, SupportIssued, SupportRow, SupportSeats, SupportSeatsError, BLOCK_DRAWS_LEN,
    COUNTED_DRAWS, DRAWABLE_DIGEST_LEN, DRAW_COMMITMENT_LEN, ISSUED_DIGEST_LEN,
    SERVE_THRESHOLD_PASSES, SETTLEMENT_ROW_LEN,
};
pub use slash::{LoggedSlash, SlashLogEntry, SlashedHolding};
pub use view::ShardView;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn shard_set_enforces_bound_and_uniqueness_and_keeps_order() {
        assert_eq!(ShardSet::new(vec![42, 7]).unwrap(), [42u64, 7]);
        assert_eq!(
            ShardSet::new(vec![7, 7]),
            Err(ShardSetError::Duplicate { shard_id: 7 })
        );
        let too_many: Vec<u64> = (0..=MAX_HOLDINGS_SHARDS as u64).collect();
        assert_eq!(
            ShardSet::new(too_many),
            Err(ShardSetError::CountExceeded {
                got: MAX_HOLDINGS_SHARDS + 1
            })
        );
        assert!(ShardSet::empty().is_empty());
    }

    /// `SHT-Q2`'s boundary function: a transaction whose cumulative-before is
    /// exactly `k·W` opens shard `k`; one byte less is still shard `k − 1`.
    #[test]
    fn a_transaction_starting_exactly_at_k_w_opens_shard_k() {
        let w = SHARD_LENGTH.to_raw();
        assert_eq!(shard_of(ArchivalLength::ZERO), crate::ShardId::ZERO);
        for k in [1u64, 2, 7, 1_000] {
            let start = shard_start(crate::ShardId::from_raw(k)).expect("fits");
            assert_eq!(start.to_raw(), k * w);
            assert_eq!(shard_of(start).to_raw(), k, "k·W opens shard {k}");
            assert_eq!(
                shard_of(ArchivalLength::from_raw(start.to_raw() - 1)).to_raw(),
                k - 1,
                "one byte before k·W is still shard {}",
                k - 1
            );
        }
        assert_eq!(
            shard_start(crate::ShardId::from_raw(u64::MAX)),
            None,
            "k·W overflows"
        );
        for at in [0, 1, w - 1, w, w + 1, 7 * w - 1, 7 * w, u64::MAX] {
            let at = ArchivalLength::from_raw(at);
            let floor = shard_floor(at);
            assert!(floor <= at, "the floor never passes its offset");
            assert_eq!(shard_of(floor), shard_of(at), "one shard");
            assert_eq!(Some(floor), shard_start(shard_of(at)), "k·W");
        }
        assert_eq!(
            ArchivalLength::from_raw(u64::MAX).checked_add(ArchivalLength::from_raw(1)),
            None
        );
    }

    /// A block closes exactly the shards whose end its fold reached or
    /// passed: none when the fold stays inside a shard, one when it lands on
    /// or crosses `(k+1)·W`, several when one block spans more than `W`.
    /// Placed by the closing block, never the next one. Red edit: close on
    /// `shard_of(before + 1)` — a fold landing exactly on `k·W` closes
    /// shard `k − 1` one block late.
    #[test]
    fn a_block_closes_the_shards_whose_end_its_fold_reached() {
        let w = SHARD_LENGTH.to_raw();
        let len = ArchivalLength::from_raw;
        let ids = |closed: ShardsClosed| {
            closed
                .iter()
                .map(crate::ShardId::to_raw)
                .collect::<Vec<_>>()
        };
        for (before, through, closed) in [
            (0, 0, vec![]),
            (0, w - 1, vec![]),
            (0, w, vec![0]),
            (w - 1, w, vec![0]),
            (w, w, vec![]),
            (w, w + 1, vec![]),
            (w - 1, 3 * w + 5, vec![0, 1, 2]),
            (2 * w + 7, 3 * w - 1, vec![]),
        ] {
            let got = shards_closed_by(len(before), len(through)).expect("the fold grows");
            assert_eq!(ids(got), closed, "{before}..{through}");
            assert_eq!(got.is_empty(), closed.is_empty());
        }
        // Walking a fold block by block closes every shard once, in order,
        // at the block whose fold first reaches its end.
        let mut before = 0u64;
        let mut seen = Vec::new();
        for step in [w / 3, w / 3, w / 2, 2 * w + 1, 0, w - 1, 1] {
            let through = before + step;
            for k in shards_closed_by(len(before), len(through))
                .expect("grows")
                .iter()
            {
                let end = (k.to_raw() + 1) * w;
                assert!(before < end && end <= through, "shard {k:?} closes here");
                seen.push(k.to_raw());
            }
            before = through;
        }
        assert_eq!(seen, (0..before / w).collect::<Vec<_>>());
        assert_eq!(
            shards_closed_by(len(5), len(4)),
            Err(FoldShrank {
                before: len(5),
                through: len(4)
            })
        );
    }

    /// A transaction straddling `k·W` belongs to the shard it starts in,
    /// and the next one opens shard `k`, whatever their lengths: the shard
    /// is read off the running total before a transaction and nothing
    /// else. A run of uneven lengths is placed one by one; each shard's
    /// members are consecutive, a straddler closes the shard it started
    /// in, and a shard overshoots `W` by less than its last member. Red
    /// edit: place a transaction by the total after it.
    #[test]
    fn a_transaction_straddling_k_w_belongs_to_the_shard_it_starts_in() {
        let w = SHARD_LENGTH.to_raw();
        // One byte each side of 2·W, a start exactly on it, and one a
        // byte short of it.
        for (start, len, shard) in [
            (2 * w - 1, 2, 1),
            (2 * w - 1, 1, 1),
            (2 * w - 100_000, 150_000, 1),
            (2 * w, 150_000, 2),
            (w - 1, w, 0),
        ] {
            assert_eq!(
                shard_of(ArchivalLength::from_raw(start)).to_raw(),
                shard,
                "a {len}-byte transaction starting at {start}"
            );
        }
        // Uneven lengths, none a divisor of `W`, so the run straddles
        // every boundary it meets.
        let lengths = [41_113u64, 97_001, 3, 149_999, 60_007, 1, 88_887];
        let mut total = 0u64;
        let mut last: Option<(u64, u64)> = None;
        let mut straddles = 0u32;
        for len in lengths.iter().cycle().take(400) {
            let shard = shard_of(ArchivalLength::from_raw(total)).to_raw();
            assert_eq!(shard, total / w);
            if let Some((before, before_len)) = last {
                assert!(
                    shard == before || shard == before + 1,
                    "members are consecutive: no transaction spans a whole shard"
                );
                if shard == before + 1 {
                    let overshoot = total - shard * w;
                    assert!(
                        overshoot < before_len,
                        "shard {before} overshoots W by less than its last member"
                    );
                    if overshoot > 0 {
                        straddles += 1;
                    }
                }
            }
            last = Some((shard, *len));
            total += len;
        }
        assert!(straddles >= 5, "the run straddled boundaries: {straddles}");
    }

    #[test]
    fn storage_ids_count_one_coinbase_per_block() {
        // Height 0, no listed transactions: the genesis coinbase is id 0,
        // and one id has been issued.
        assert_eq!(storage_ids_through(0, 0), Some(1));
        // The prune fixture: through height 199, one listed spend and 200
        // coinbases — 201 ids issued, so the first id at height 200 is 201.
        assert_eq!(storage_ids_through(1, 199), Some(201));
        assert_eq!(storage_ids_through(u64::MAX, 0), None);
    }

    #[test]
    fn holdings_kind_round_trips_its_byte_and_refuses_others() {
        assert_eq!(HoldingsKind::from_u8(0), Ok(HoldingsKind::ShardSetCompact));
        assert_eq!(HoldingsKind::from_u8(1), Ok(HoldingsKind::CompleteTree));
        assert_eq!(HoldingsKind::from_u8(2), Err(HoldingsKindError(2)));
        assert_eq!(HoldingsKind::CompleteTree.to_u8(), 1);
    }

    #[test]
    fn a_zero_length_interval_is_the_clean_close_marker_not_a_defect() {
        let close = BadInterval {
            start_epoch: 9,
            end_exclusive: 9,
        };
        assert!(close.is_clean_close());
        assert!(!close.is_open());
        let open = BadInterval {
            start_epoch: 3,
            end_exclusive: BadInterval::OPEN_END,
        };
        assert!(open.is_open());
        assert!(!open.is_clean_close());
    }

    /// A section is one to [`MAX_SECTION_REFERENCES`] non-empty references;
    /// the sidecar's empty list is no section. Red edit: drop any one
    /// check in `new` — its row below is admitted.
    #[test]
    fn bundle_references_are_a_bounded_non_empty_section() {
        let one = vec![vec![0xAB; 80]];
        assert_eq!(
            BundleReferences::new(one.clone()).map(BundleReferences::into_inner),
            Ok(one.clone())
        );
        assert_eq!(BundleReferences::from_sidecar(Vec::new()), Ok(None));
        assert_eq!(
            BundleReferences::from_sidecar(one.clone()).map(|r| r.map(|r| r.as_slice().len())),
            Ok(Some(1))
        );
        assert_eq!(
            BundleReferences::new(Vec::new()),
            Err(BundleReferencesError::Empty)
        );
        let full = vec![vec![0xAB]; MAX_SECTION_REFERENCES];
        assert!(BundleReferences::new(full).is_ok());
        assert_eq!(
            BundleReferences::from_sidecar(vec![vec![0xAB]; MAX_SECTION_REFERENCES + 1]),
            Err(BundleReferencesError::TooMany {
                count: MAX_SECTION_REFERENCES + 1
            })
        );
        assert_eq!(
            BundleReferences::new(vec![vec![0xAB], Vec::new()]),
            Err(BundleReferencesError::EmptyReference { position: 1 })
        );
    }

    /// The stored form reads back as written, and anything else is refused:
    /// a short frame, trailing bytes, an empty section, a count past the
    /// bound. Red edit: drop the trailing-bytes check — the padded form
    /// decodes.
    #[test]
    fn bundle_references_stored_form_round_trips_and_is_exact() {
        let section = BundleReferences::new(vec![vec![1, 2, 3], vec![4; 80]]).expect("a section");
        let bytes = section.encode();
        assert_eq!(&bytes[..4], &2u32.to_le_bytes());
        assert_eq!(&bytes[4..8], &3u32.to_le_bytes());
        assert_eq!(BundleReferences::decode(&bytes), Ok(section));
        let mut padded = bytes.clone();
        padded.push(0);
        assert_eq!(
            BundleReferences::decode(&padded),
            Err(BundleReferencesDecodeError::Framing)
        );
        assert_eq!(
            BundleReferences::decode(&bytes[..bytes.len() - 1]),
            Err(BundleReferencesDecodeError::Framing)
        );
        assert_eq!(
            BundleReferences::decode(&0u32.to_le_bytes()),
            Err(BundleReferencesDecodeError::Section(
                BundleReferencesError::Empty
            ))
        );
        let over = u32::try_from(MAX_SECTION_REFERENCES + 1).expect("fits");
        assert_eq!(
            BundleReferences::decode(&over.to_le_bytes()),
            Err(BundleReferencesDecodeError::Section(
                BundleReferencesError::TooMany {
                    count: MAX_SECTION_REFERENCES + 1
                }
            ))
        );
    }
}
