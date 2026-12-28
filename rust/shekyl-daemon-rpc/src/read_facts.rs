// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! [`ChainReadFacts`]: the chain reads behind the eight methods the store
//! flip moves off the C++ table (`DRS_X_STORE_FLIP.md` DX-Q3, PR 3) —
//! `chain_alt`, `chain_coinbase_sum`, `pow`, `curve_show`,
//! `archival_claim_show` and `shard_coverage`.
//!
//! [`StoreFacts`](crate::store_facts::StoreFacts) implements it over the
//! Rust chain store, and the handlers in [`crate::reads`] serve these
//! methods from it.
//!
//! The values are typed chain facts. The handlers own the wire: hex, the
//! 128-bit triples, the status strings and the refusals.

use shekyl_archival_retention::ShardCoverageIn;
use shekyl_chain_rules::EmissionEpochFacts;
use shekyl_types::archival::HoldingsKind;
use shekyl_types::{
    ArchivalLength, BlockHash, BlockHeight, ChainCount, CurveTreeRoot, ExitOutputsHash, KeyImage,
    PCanonicalId, PowHash, SettlementEpoch, ShardId, TxHash,
};
use shekyl_units::AtomicUnits;

use crate::chain_facts::{FactsFault, FilledSection};
use crate::store_facts::PoolBody;

/// One alternative chain: a tip no alt block extends, and every alt block
/// below it, down to the first block that names a parent the alt table does
/// not hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AltChainFacts {
    /// The chain's blocks, tip first. Never empty: the tip is one.
    pub blocks: Vec<BlockHash>,
    /// The tip's height.
    pub tip_height: BlockHeight,
    /// The tip's cumulative difficulty along its chain.
    pub cumulative_difficulty: u128,
    /// The recorded root the store's walk reached — where the chain leaves
    /// the blocks this node holds as alternatives. A stored chain that does
    /// not reach one is not represented here; the read faults
    /// ([`FactsFault::Inconsistent`]).
    pub parent: BlockHash,
}

/// The curve tree after one block: what the store recorded for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CurveTreeFacts {
    /// The block the tree is after.
    pub after: BlockHeight,
    /// The tree's root.
    pub root: CurveTreeRoot,
    /// Layers less one; `0` for an empty tree. A function of `leaf_count`.
    pub depth: u8,
    /// Leaves in the tree.
    pub leaf_count: u64,
}

/// What a block range emitted and what its transactions paid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CoinbaseSum {
    /// Coins the range's blocks generated: the supply accumulator's growth
    /// across the range — each block's paid reward, its miner and its
    /// staker legs.
    pub emission: u128,
    /// Fees the range's listed transactions paid, burned share and staker
    /// share included.
    pub fees: u128,
}

/// A range `chain_coinbase_sum` sums, or the refusal it answers with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoinbaseRange {
    /// The range is inside the chain; here is its sum.
    Summed(CoinbaseSum),
    /// The start is at or past the chain count, or the count exceeds it.
    TooLarge,
}

/// The seed a `pow` hash is computed under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowSeed {
    /// The caller named it.
    Given(BlockHash),
    /// The chain's seed for a block at this height (CEN-D3's schedule).
    AtHeight(BlockHeight),
}

/// Why `pow` will not hash. Neither variant spends a hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowDecline {
    /// The seed height is above the tip: the chain has no block there, so
    /// there is no seed to hash under.
    SeedAboveTip {
        /// The seed height the schedule names.
        seed_height: BlockHeight,
        /// The tip the snapshot holds.
        tip: BlockHeight,
    },
    /// This seed's cache is not warm: not built, not on the node's ranked
    /// list, or lent and then cancelled when the seed left the list.
    /// `pow` hashes only under a warm cache and never builds one (ruled
    /// 2026-10-17): a build is a 256 MiB fill, and an RPC caller names
    /// the seed.
    SeedNotWarm {
        /// The seed asked for, given or named by the height.
        seed: BlockHash,
    },
}

/// What one `pow` request came to ([`ChainReadFacts::pow`]).
#[derive(Debug)]
pub enum PowAnswer {
    /// RandomX ran: the hash.
    Hashed(PowHash),
    /// The chain has no seed there, or its cache is not warm. Nothing was
    /// hashed. A loan cancelled after the caller paid leaves the payment
    /// spent.
    Declined(PowDecline),
    /// The loan was granted and the caller's payment was refused, so
    /// nothing was hashed.
    Unpaid,
}

/// A claimant's bond record, as the claim source reports it: what the
/// wallet's exit and claim checks read of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimantBond {
    pub join_settlement_epoch: SettlementEpoch,
    pub holdings_kind: HoldingsKind,
    /// The held shards, in the record's order; empty for a complete tree.
    pub held_shards: Vec<ShardId>,
    pub claimed_settlement_epochs: Vec<SettlementEpoch>,
    pub bonded_total: AtomicUnits,
    pub bad_interval_count: usize,
    /// The record's last-served epoch, folded over its shards by the
    /// release verify's own fold (`whole_record_last_served`) over the
    /// cooldown's window (`release_last_served`); `None` for a record with
    /// no pass inside it.
    pub last_served: Option<u64>,
    /// The hash of the release's two outputs the join registered
    /// (`REGISTERED_EXIT_OUTPUTS.md` REO-D2): a release connects only if its
    /// outputs hash to it (CEN-J38).
    pub exit_outputs: ExitOutputsHash,
}

/// What a persona's claim is built from: the chain count, the settled
/// epoch, its record, and every epoch of the claim window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimSource {
    pub chain_height: ChainCount,
    /// The hash of the block the record was gathered at, the tip of the
    /// same snapshot (IG-Q84).
    pub tip_hash: BlockHash,
    pub current_settled_epoch: SettlementEpoch,
    pub bond: Option<ClaimantBond>,
    /// Every epoch of the claim window, ascending, as the claim verify's
    /// own gather reads it (`emission_epoch_facts`, CEN-J23): an epoch its
    /// citing gate admits — budget, `Σwork` and close height all present —
    /// carries the snapshot; any other carries none and is unclaimable
    /// (`SO-D11d`, `SO-D11g`).
    pub epochs: Vec<EmissionEpochFacts>,
}

/// The coverage list's operands: the shards a join can hold, unranked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardCoverage {
    /// The tip the list is as of.
    pub as_of: BlockHeight,
    /// Leaves in the curve tree after the tip.
    pub leaf_count: u64,
    /// The slash pass's watermark: the epoch whose gather wrote the
    /// rows behind the profit hint. [`SettlementEpoch::ZERO`] before any
    /// pass, which is also epoch 0 after its pass; `budget` and
    /// `sigma_work_milli` are absent only before a pass.
    pub settled_epoch: SettlementEpoch,
    pub budget: Option<u64>,
    pub sigma_work_milli: Option<u64>,
    /// One row per closed and final shard, in shard order.
    pub shards: Vec<ShardCoverageIn>,
    /// The closed shards that are not final, in shard order.
    pub unfinal: Vec<UnfinalShard>,
}

/// A closed shard the chain can still reopen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnfinalShard {
    pub shard: ShardId,
    pub closed_at: BlockHeight,
    /// The first height the shard is final as of.
    pub final_from: BlockHeight,
}

/// One listed transaction of a block: its hash as the block lists it, and
/// its body as the store holds it. The skeleton is always present. Good the
/// record carries is held or discarded with its shard; a record that
/// carries none has neither.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedTx {
    pub hash: TxHash,
    pub body: crate::core::TxBody,
}

/// One block of `block_list`: its bytes and its listed
/// transactions, in list order. The projection chooses each body's form
/// from the request (`SB-Q2`); a discarded good is a slot state there,
/// never a reason this read fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockRead {
    /// The block, serialized.
    pub block: Vec<u8>,
    /// Each listed transaction.
    pub txs: Vec<ListedTx>,
    /// The block's bundle section when the read asked for it, as
    /// [`crate::chain_facts::BlockFacts::section`]. `None` when the
    /// switch was off.
    pub section: Option<FilledSection>,
    /// `count(h)`, while this node holds the row (as
    /// [`crate::chain_facts::BlockFacts::draws`]).
    pub draws: Option<u32>,
    /// The chain's cumulative archival length through this block
    /// (as [`crate::chain_facts::BlockFacts::archival_cumulative`]); a
    /// main-chain block always has one.
    pub archival_cumulative: ArchivalLength,
}

/// What [`ChainReadFacts::blocks_by_height`] read: the blocks up to the
/// first height above the tip, and that height.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlocksAt {
    /// The blocks read, in request order.
    pub blocks: Vec<BlockRead>,
    /// The first height above the tip; `None` when every height was read.
    /// Nothing else fails a height: a body this node discarded is carried
    /// as its slot's state (`PDM-Q10`).
    pub failed: Option<BlockHeight>,
}

/// What [`ChainReadFacts::transactions`] gathered for `tx_list`:
/// one slot per id asked, and the chain height confirmations count from,
/// both read off one snapshot. A body this node has discarded is a slot
/// like any other — [`crate::core::ArchivalGood::Discarded`] when it carries
/// good, [`crate::core::ArchivalGood::CarriesNone`] when it does not — and
/// the projection decides, per the request's form, whether a discarded good
/// is an entry or an `archived` state (`PDM-Q10`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactionsAt {
    /// One slot per id, in request order.
    pub slots: Vec<crate::core::TxSlot>,
    /// The chain's height: the tip's plus one.
    pub chain_height: u64,
}

/// The bodies [`crate::handles::PoolFacts::bodies`] answered with, one per
/// id, in the order asked. The chain snapshot that takes this begins after
/// the pool has answered: the value does not exist until that answer does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolBodies {
    ids: Vec<TxHash>,
    bodies: Vec<Option<PoolBody>>,
}

impl PoolBodies {
    /// `bodies[i]` is the pool's answer for `ids[i]`.
    ///
    /// # Errors
    ///
    /// [`FactsFault::Inconsistent`] when the two lists differ in length.
    pub fn of(ids: Vec<TxHash>, bodies: Vec<Option<PoolBody>>) -> Result<Self, FactsFault> {
        if ids.len() != bodies.len() {
            return Err(FactsFault::Inconsistent);
        }
        Ok(Self { ids, bodies })
    }

    /// The ids, in the order asked.
    #[must_use]
    pub fn ids(&self) -> &[TxHash] {
        &self.ids
    }

    /// The body at `at`, when `at` is in range.
    #[must_use]
    pub fn body_at(&self, at: usize) -> Option<&Option<PoolBody>> {
        self.bodies.get(at)
    }
}

/// Where the chain read looks for each transaction.
pub enum BodySource<'a> {
    /// The pool answered first. A transaction the chain does not hold is
    /// this answer.
    Pooled(&'a PoolBodies),
    /// A block lists these transactions. The pool is not a source: one the
    /// chain does not hold is the store contradicting the block.
    Chain(&'a [TxHash]),
}

impl BodySource<'_> {
    /// The ids this read asks the chain for, in order.
    #[must_use]
    pub fn ids(&self) -> &[TxHash] {
        match self {
            Self::Pooled(bodies) => bodies.ids(),
            Self::Chain(ids) => ids,
        }
    }
}

/// Whether the pool shows a spend of each asked key image, in order.
/// [`crate::handles::PoolFacts::spends`] is what builds one. The chain
/// snapshot that takes this begins after the pool has answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShownSpends {
    images: Vec<KeyImage>,
    in_pool: Vec<bool>,
}

impl ShownSpends {
    /// `in_pool[i]` is whether the pool shows a spend of `images[i]`.
    ///
    /// # Errors
    ///
    /// [`FactsFault::Inconsistent`] when the two lists differ in length.
    pub fn of(images: Vec<KeyImage>, in_pool: Vec<bool>) -> Result<Self, FactsFault> {
        if images.len() != in_pool.len() {
            return Err(FactsFault::Inconsistent);
        }
        Ok(Self { images, in_pool })
    }

    /// The images, in the order asked.
    #[must_use]
    pub fn images(&self) -> &[KeyImage] {
        &self.images
    }

    /// The pool's answer, in the same order as [`Self::images`].
    #[must_use]
    pub fn in_pool(&self) -> &[bool] {
        &self.in_pool
    }
}

/// Where a key image is spent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpentAt {
    /// Nowhere this node shows.
    Unspent,
    /// By a transaction the chain holds.
    Chain,
    /// By a transaction the pool shows; never one in its stem phase (S6).
    Pool,
}

/// The chain reads behind the store flip's eight native read methods
/// (module docs). Every method reads one committed snapshot.
pub trait ChainReadFacts: Send + Sync {
    /// The blocks at `heights`, each with its listed transactions as the
    /// store holds them (`block_list`). `fill_section` asks for each
    /// block's bundle section; left off, the section is not read.
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] on an empty store; the store's faults;
    /// [`FactsFault::Inconsistent`] when a listed transaction has no
    /// record.
    fn blocks_by_height(
        &self,
        heights: &[BlockHeight],
        fill_section: bool,
    ) -> Result<BlocksAt, FactsFault>;

    /// Each id in `source` from the chain, or else from the pool when
    /// `source` is [`BodySource::Pooled`], or missed. A pooled source is
    /// the pool's answer ([`PoolBodies`]), so this call's snapshot begins
    /// after that answer exists. A transaction mined between the two is
    /// found in the chain.
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] on an empty store; the store's faults.
    fn transactions(&self, source: BodySource<'_>) -> Result<TransactionsAt, FactsFault>;

    /// The global output indices of the transaction `txid`'s outputs, in
    /// `vout` order; `None` when the chain does not hold it
    /// (`get_o_indexes.bin`).
    ///
    /// # Errors
    ///
    /// The store's faults.
    fn output_indices(&self, txid: &TxHash) -> Result<Option<Vec<u64>>, FactsFault>;

    /// Where each image in `spends` is spent, in order (`chain_spent`).
    /// `spends` is the pool's answer ([`ShownSpends`]), so this call's
    /// snapshot begins after that answer exists. Read the other way, a
    /// block that connects between the two leaves the image in neither.
    ///
    /// # Errors
    ///
    /// The store's faults.
    fn key_images_spent(&self, spends: &ShownSpends) -> Result<Vec<SpentAt>, FactsFault>;

    /// Every alt block's identity, in the alt table's key order.
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] on an empty store; the store's faults.
    fn alt_block_hashes(&self) -> Result<Vec<BlockHash>, FactsFault>;

    /// Every alternative chain, by tip, in the alt table's key order of
    /// the tips.
    ///
    /// # Errors
    ///
    /// As [`alt_block_hashes`](Self::alt_block_hashes).
    fn alternate_chains(&self) -> Result<Vec<AltChainFacts>, FactsFault>;

    /// The curve tree after the top block.
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] on an empty store; the store's faults.
    fn curve_tree(&self) -> Result<CurveTreeFacts, FactsFault>;

    /// The curve tree after the block at `height`; `None` above the tip.
    ///
    /// # Errors
    ///
    /// As [`curve_tree`](Self::curve_tree).
    fn curve_tree_after(&self, height: BlockHeight) -> Result<Option<CurveTreeFacts>, FactsFault>;

    /// What `count` blocks from `start` emitted and paid.
    ///
    /// # Errors
    ///
    /// As [`curve_tree`](Self::curve_tree); [`FactsFault::Inconsistent`]
    /// when a listed transaction or a block in range is missing.
    fn coinbase_sum(&self, start: BlockHeight, count: u64) -> Result<CoinbaseRange, FactsFault>;

    /// RandomX over `pow_blob` under `seed`, on a warm loan from the
    /// node's hasher (`Class::CalcPow`).
    ///
    /// The seed is resolved first; a height reads that block. The loan
    /// builds nothing and is declined unless the seed's cache is warm.
    /// **Inside the loan**, `pay` is called once, then the hash runs under
    /// one permit. So a caller pays only for a seed that was granted, and
    /// before the hash; `pay` returning `false` is [`PowAnswer::Unpaid`]
    /// and nothing is hashed. The wait for the permit blocks: the RPC runs
    /// it on its pow lane ([`crate::lane::Lanes::pow`]).
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] when this handle is not open, or the node
    /// is stopping. The store's faults when the seed is a height read off
    /// the chain.
    fn pow(
        &self,
        seed: PowSeed,
        pow_blob: &[u8],
        pay: &mut dyn FnMut() -> bool,
    ) -> Result<PowAnswer, FactsFault>;

    /// What `persona`'s emission claim is built from (`ClaimSource`).
    ///
    /// # Errors
    ///
    /// As [`curve_tree`](Self::curve_tree); [`FactsFault::Inconsistent`]
    /// when a derivation finds the store contradicting itself.
    fn emission_claim_source(&self, persona: &PCanonicalId) -> Result<ClaimSource, FactsFault>;

    /// The shard coverage list's operands (`ShardCoverage`).
    ///
    /// # Errors
    ///
    /// As [`emission_claim_source`](Self::emission_claim_source).
    fn shard_coverage(&self) -> Result<ShardCoverage, FactsFault>;
}
