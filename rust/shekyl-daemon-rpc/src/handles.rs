// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The handles the composition root hands the RPC (`DRS_X_STORE_FLIP.md`
//! DX-Q3, N1). Each is the [`OptionsHandle`](crate::options::OptionsHandle)
//! shape: a trait object, and an absent value that answers
//! [`FactsFault::NotReady`].
//!
//! The handlers and the in-process console read these handles. An absent
//! handle never answers with a zero or an empty list (RK-D23): those are
//! what a live, empty node reports.

use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroUsize;
use std::sync::Arc;

use shekyl_rpc_types::errors::Diagnostic;

use shekyl_types::{BlockHash, BlockHeight, KeyImage, PCanonicalId, TxHash};

use crate::chain_facts::{
    BlockAt, BlockHashAt, BlockHeaderAt, BlockLookup, ChainFacts, ChainTip, DaemonIdentity,
    FactsFault, FeeEstimate, NetStats, P2pFacts,
};
use crate::core::{ConnectionsSnapshot, P2pRead, PeerEntry};
use crate::info_facts::{
    InfoChainFacts, InfoFacts, InfoStatusFacts, PeerFacts, PoolCounts, PoolScope, SessionCounts,
};
use crate::mining_facts::{LocalOutcome, MiningState, Pending, PopOutcome, PostedTemplate};
use crate::read_facts::{
    AltChainFacts, BlocksAt, BodySource, ChainReadFacts, ClaimSource, CoinbaseRange,
    CurveTreeFacts, PoolBodies, PowAnswer, PowSeed, ShardCoverage, ShownSpends, SpentAt,
};
use crate::sync_facts::{SyncViewFacts, SyncViewRead};

/// The chain reads. One object, the four traits the handlers call.
/// The production source is the store.
pub trait ChainRead: ChainFacts + InfoFacts + ChainReadFacts + SyncViewRead {
    /// This object as the chain-facts trait the method functions take.
    fn as_chain_facts(&self) -> &dyn ChainFacts;
    /// This object as the info-facts trait `daemon_status` takes.
    fn as_info_facts(&self) -> &dyn InfoFacts;
    /// This object as the read-facts trait the store methods take.
    fn as_read_facts(&self) -> &dyn ChainReadFacts;
    /// This object as chain sync's view, which `sync_status` and
    /// `peer_connections` take.
    fn as_sync_view(&self) -> &dyn SyncViewRead;
}

impl<T> ChainRead for T
where
    T: ChainFacts + InfoFacts + ChainReadFacts + SyncViewRead,
{
    fn as_chain_facts(&self) -> &dyn ChainFacts {
        self
    }

    fn as_info_facts(&self) -> &dyn InfoFacts {
        self
    }

    fn as_read_facts(&self) -> &dyn ChainReadFacts {
        self
    }

    fn as_sync_view(&self) -> &dyn SyncViewRead {
        self
    }
}

/// A chain-read handle.
pub type ChainReadHandle = Arc<dyn ChainRead>;

/// One pool entry, as a listing reads it: never when it arrived (S7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolEntryFacts {
    /// Its id.
    pub id: TxHash,
    /// The transaction, serialized.
    pub blob: Vec<u8>,
    /// Its weight.
    pub weight: u64,
    /// Its fee, in atomic units.
    pub fee: u64,
    /// Whether the node shows it; `false` is its stem phase.
    pub shown: bool,
    /// The key images it spends.
    pub key_images: Vec<KeyImage>,
}

/// The pool, as the RPC will read it. A live empty pool reports `0`; an
/// absent handle does not.
///
/// Every answer is [`Pending`]: the pool's owner gives it, and a handler
/// awaits it on an async worker. None of these is waited for on the
/// RPC's blocking thread, which every method shares, so an owner slow to
/// answer holds up only the calls that need its answer.
pub trait PoolFacts: Send + Sync {
    /// The entries `scope` may see: the shown ones, or every one for the
    /// host's administrator (`RPC_CHANNEL.md` RT-O9.3).
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] when no pool was supplied, or its owner has
    /// stopped.
    fn entries(&self, scope: PoolScope) -> Pending<'_, Vec<PoolEntryFacts>>;

    /// The pool's population. With [`PoolScope::WithUnbroadcast`] both
    /// counts are of one pool state, read at once; with
    /// [`PoolScope::Broadcast`] the second is not counted at all.
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] when no pool was supplied, or its owner has
    /// stopped.
    fn counts(&self, scope: PoolScope) -> Pending<'_, PoolCounts>;

    /// Whether a transaction the pool shows spends each of `key_images`,
    /// in order. A stem-phase spend answers `false` (S6).
    ///
    /// # Errors
    ///
    /// A pool that cannot be read faults ([`FactsFault::NotReady`]), never
    /// answers: a spend the pool may hold is unknowable, and "unspent" is
    /// what a double spend's first step would be told.
    fn spends(&self, key_images: Vec<KeyImage>) -> Pending<'_, ShownSpends>;

    /// The body of each of `ids` the pool holds and `scope` may see, in
    /// order: any caller sees what the pool shows, the host its stem
    /// entries too (S6).
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] when no pool was supplied, or its owner has
    /// stopped.
    fn bodies(&self, ids: Vec<TxHash>, scope: PoolScope) -> Pending<'_, PoolBodies>;

    /// Remove `ids` from the pool, or every entry when `ids` is empty
    /// (`txpool_flush`); the removed ids, as the pool's owner answers.
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] when no pool was supplied, or its owner has
    /// stopped.
    fn flush(&self, ids: Vec<TxHash>) -> Pending<'_, Vec<TxHash>>;

    /// Offer `ids` to the relay again through the stem entry a fresh
    /// local submission takes (`tx_relay`); the ids the pool held and
    /// offered, in the order asked.
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] when no pool was supplied, or the pool is
    /// retired.
    fn relay(&self, ids: Vec<TxHash>) -> Pending<'_, Vec<TxHash>>;
}

/// A pool handle.
pub type PoolHandle = Arc<dyn PoolFacts>;

/// The ingest door, as the RPC will offer a local block through it.
pub trait DoorFacts: Send + Sync {
    /// Seats the door reports now. This crate does not name the ingest
    /// door: the composition root's implementor does.
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] when no door was supplied. A closed door
    /// is `Ok(0)`: the node is up and is not accepting.
    fn room(&self) -> Result<usize, FactsFault>;

    /// Offer `block` through the node's local-arrival entry (b4): wait for
    /// the local seat, offer it, and await its one reply. Its listed
    /// bodies come from the pool.
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] when no door was supplied.
    fn offer_local(&self, block: Vec<u8>) -> Pending<'_, LocalOutcome>;

    /// Pop `count` blocks from the tip, returning their bodies to the pool
    /// (`dev_chain_pop`, DX-Q3, Q7). A pop below the lowest poppable height is
    /// refused before any pop.
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] when no door was supplied or the node is
    /// stopping.
    fn pop(&self, count: u64) -> Pending<'_, PopOutcome>;

    /// Resolve once the tip is at `height` or above.
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] when no door was supplied, or when the node
    /// stops first.
    fn tip_at_least(&self, height: BlockHeight) -> Pending<'_, ()>;
}

/// A door handle.
pub type DoorHandle = Arc<dyn DoorFacts>;

/// Mining control and the node's posted template (N2). An absent handle
/// is not ready.
pub trait MiningFacts: Send + Sync {
    /// Whether this node is mining.
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] when no mining control was supplied.
    fn running(&self) -> Result<bool, FactsFault>;

    /// The posted template, or why none is posted.
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] when no mining control was supplied.
    fn template(&self) -> Result<Result<PostedTemplate, Diagnostic>, FactsFault>;

    /// Start the built-in miner with `threads` workers, or the host's
    /// parallelism. It searches every posted job. The inner error is the
    /// node's refusal. Joins nothing, but spawns threads: the RPC calls it
    /// on its mining lane ([`crate::lane::Lanes::mining`]).
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] when no mining control was supplied.
    fn start(&self, threads: Option<NonZeroUsize>) -> Result<Result<(), Diagnostic>, FactsFault>;

    /// Start the built-in miner searching no block above `height`. The
    /// thread count is [`Self::start`] with `None`. A miner already
    /// running is a refusal, and that miner is left as it is. When its
    /// search covers `height`, the diagnostic is `mine.running` and the
    /// caller may wait. When it does not, the diagnostic is
    /// `mine.bound_short`: waiting would not reach `height`. This call
    /// does not bound a miner it did not start. Joins nothing, but spawns
    /// threads: the RPC calls it on its mining lane.
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] when no mining control was supplied.
    fn start_until(&self, height: BlockHeight) -> Result<Result<(), Diagnostic>, FactsFault>;

    /// Stop the built-in miner; `false` when it was not running. The node
    /// keeps running. Joins the workers, which can be mid-hash: the RPC
    /// calls it on its mining lane, never on the blocking thread its other
    /// methods share.
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] when no mining control was supplied.
    fn stop(&self) -> Result<bool, FactsFault>;

    /// Wait until every block the miner has delivered has its answer from
    /// the door, connected or refused. After [`Self::stop`] the miner
    /// delivers nothing more, so the chain read after this wait shows
    /// everything that miner found. Blocks while a delivered block is at
    /// the door: the RPC calls it on its mining lane.
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] when no mining control was supplied.
    fn found_answered(&self) -> Result<(), FactsFault>;

    /// The miner, the posted job, and why none is posted.
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] when no mining control was supplied.
    fn status(&self) -> Result<MiningState, FactsFault>;

    /// The refusal [`Self::withdrawn`] waits for, if it is already the
    /// answer. `Ok(None)` while a job is posted or the withdrawal is one
    /// the next pass replaces (the node is starting, or one more build at
    /// this tip is due).
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] when no mining control was supplied.
    fn refusal(&self) -> Result<Option<Diagnostic>, FactsFault>;

    /// Resolves, with why, once [`Self::refusal`] is `Some`: the job is
    /// withdrawn for a reason the next pass does not replace (not synced,
    /// no address, the pool retired, a build that stayed withdrawn, a
    /// fault, a stop). After it, no miner can move the tip.
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] when no mining control was supplied.
    fn withdrawn(&self) -> Pending<'_, Diagnostic>;

    /// Wait for a job built after this call: the first block
    /// `dev_block_generate` mines (Rick 2026-12-29). Asks the node's
    /// follower for a pass. `Ok(())` once a pass begun after the ask has
    /// posted its job, so the job was built on every admission made before
    /// the call. `Err` is the refusal that ended the wait instead, as
    /// [`Self::withdrawn`] reads it, a stop among them.
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] when no mining control was supplied.
    fn fresh_job(&self) -> Pending<'_, Result<(), Diagnostic>>;
}

/// A mining handle.
pub type MiningHandle = Arc<dyn MiningFacts>;

/// What a ban names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BanTargetFacts {
    /// One host.
    Host(IpAddr),
    /// An IPv4 subnet: its network address and prefix length.
    Subnet {
        /// The network address.
        network: Ipv4Addr,
        /// The prefix length, 0 to 32.
        prefix: u8,
    },
}

/// How long a ban has left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BanLeftFacts {
    /// Until it is lifted.
    Permanent,
    /// Whole seconds until its deadline, rounded up.
    Seconds(u64),
}

/// One ban in force.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BanRow {
    /// What it names.
    pub target: BanTargetFacts,
    /// How long it has left.
    pub left: BanLeftFacts,
}

/// The node's ban table: through the bound hub while there is one, which
/// closes the sockets a new ban drops; otherwise the node's socket table
/// (`DRS_X_STORE_FLIP.md` DX-Q3, Q11). Tor inbound is never banned: it has
/// no address to ban (`shekyl-transport-layer`'s admission).
pub trait BansFacts: Send + Sync {
    /// Ban `target` for `seconds`, or until it is lifted when `None`.
    /// `Ok(false)` when the deadline does not fit the clock; nothing is
    /// banned then.
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] when no table was supplied.
    fn ban(&self, target: BanTargetFacts, seconds: Option<u64>) -> Result<bool, FactsFault>;

    /// Whether a ban of `seconds` fits the clock now: what [`Self::ban`]
    /// would refuse, asked before any ban of a request is made.
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] when no table was supplied.
    fn fits(&self, seconds: u64) -> Result<bool, FactsFault>;

    /// Lift `target`'s ban; `Ok(false)` when there was none.
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] when no table was supplied.
    fn lift(&self, target: BanTargetFacts) -> Result<bool, FactsFault>;

    /// How long `host`'s longest ban has left; `None` when it is not
    /// banned.
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] when no table was supplied: no table is not
    /// "this host is allowed".
    fn remaining(&self, host: IpAddr) -> Result<Option<BanLeftFacts>, FactsFault>;

    /// Every ban in force.
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] when no table was supplied.
    fn list(&self) -> Result<Vec<BanRow>, FactsFault>;
}

/// A bans handle.
pub type BansHandle = Arc<dyn BansFacts>;

/// The one stop latch. The handler asks; it does not stop anything itself.
pub trait StopFacts: Send + Sync {
    /// Ask the composition root to stop.
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] when no latch was supplied. The call then
    /// does not request a stop.
    fn request_stop(&self) -> Result<(), FactsFault>;
}

/// A stop handle.
pub type StopHandle = Arc<dyn StopFacts>;

/// A p2p facts handle: the board, the link totals, the peer lists and the
/// stem tallies, which the node reads from `shekyl-p2p`'s `Network`.
pub type P2pHandle = Arc<dyn P2pFacts>;

/// The node's handles, absent unless the composition root supplied a node.
#[derive(Clone)]
pub struct Handles {
    /// Chain reads.
    pub chain: ChainReadHandle,
    /// The pool.
    pub pool: PoolHandle,
    /// The ingest door.
    pub door: DoorHandle,
    /// Mining control.
    pub mining: MiningHandle,
    /// The ban table.
    pub bans: BansHandle,
    /// The stop latch.
    pub stop: StopHandle,
    /// The p2p facts.
    pub p2p: P2pHandle,
    /// The shard view: the node's view desk, or its Tor-off refusal.
    pub shard_view: crate::shard_view::ShardViewHandle,
}

impl Default for Handles {
    fn default() -> Self {
        Self::absent()
    }
}

impl Handles {
    /// Every handle absent: each call is [`FactsFault::NotReady`].
    #[must_use]
    pub fn absent() -> Self {
        Self {
            chain: Arc::new(ChainReadAbsent),
            pool: Arc::new(PoolAbsent),
            door: Arc::new(DoorAbsent),
            mining: Arc::new(MiningAbsent),
            bans: Arc::new(BansAbsent),
            stop: Arc::new(StopAbsent),
            p2p: Arc::new(P2pAbsent),
            shard_view: Arc::new(crate::shard_view::ShardViewAbsent),
        }
    }
}

/// No chain reads were supplied.
pub struct ChainReadAbsent;

impl ChainFacts for ChainReadAbsent {
    fn chain_tip(&self) -> Result<ChainTip, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn identity(&self) -> Result<DaemonIdentity, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn block_hash_at(&self, _height: BlockHeight) -> Result<BlockHashAt, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn block_header_at(
        &self,
        _at: BlockLookup,
        _fill_pow_hash: bool,
    ) -> Result<BlockHeaderAt, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn fee_estimate(&self) -> Result<FeeEstimate, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn block_at(
        &self,
        _at: BlockLookup,
        _fill_pow_hash: bool,
        _fill_section: bool,
    ) -> Result<BlockAt, FactsFault> {
        Err(FactsFault::NotReady)
    }
}

impl SyncViewRead for ChainReadAbsent {
    fn sync_view(&self) -> Result<SyncViewFacts, FactsFault> {
        Err(FactsFault::NotReady)
    }
}

impl InfoFacts for ChainReadAbsent {
    fn chain(&self) -> Result<InfoChainFacts, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn store_size(&self) -> Result<u64, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn status(&self) -> Result<InfoStatusFacts, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn peers(&self) -> Result<PeerFacts, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn sessions(&self) -> Result<SessionCounts, FactsFault> {
        Err(FactsFault::NotReady)
    }
}

impl ChainReadFacts for ChainReadAbsent {
    fn transactions(
        &self,
        _source: BodySource<'_>,
    ) -> Result<crate::read_facts::TransactionsAt, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn blocks_by_height(
        &self,
        _heights: &[BlockHeight],
        _fill_section: bool,
    ) -> Result<BlocksAt, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn output_indices(&self, _txid: &TxHash) -> Result<Option<Vec<u64>>, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn key_images_spent(&self, _spends: &ShownSpends) -> Result<Vec<SpentAt>, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn alt_block_hashes(&self) -> Result<Vec<BlockHash>, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn alternate_chains(&self) -> Result<Vec<AltChainFacts>, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn curve_tree(&self) -> Result<CurveTreeFacts, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn curve_tree_after(&self, _height: BlockHeight) -> Result<Option<CurveTreeFacts>, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn coinbase_sum(&self, _start: BlockHeight, _count: u64) -> Result<CoinbaseRange, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn pow(
        &self,
        _seed: PowSeed,
        _pow_blob: &[u8],
        _pay: &mut dyn FnMut() -> bool,
    ) -> Result<PowAnswer, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn emission_claim_source(&self, _persona: &PCanonicalId) -> Result<ClaimSource, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn shard_coverage(&self) -> Result<ShardCoverage, FactsFault> {
        Err(FactsFault::NotReady)
    }
}

struct PoolAbsent;

impl PoolFacts for PoolAbsent {
    fn entries(&self, _scope: PoolScope) -> Pending<'_, Vec<PoolEntryFacts>> {
        Box::pin(async { Err(FactsFault::NotReady) })
    }

    fn counts(&self, _scope: PoolScope) -> Pending<'_, PoolCounts> {
        Box::pin(async { Err(FactsFault::NotReady) })
    }

    fn spends(&self, _key_images: Vec<KeyImage>) -> Pending<'_, ShownSpends> {
        Box::pin(async { Err(FactsFault::NotReady) })
    }

    fn bodies(&self, _ids: Vec<TxHash>, _scope: PoolScope) -> Pending<'_, PoolBodies> {
        Box::pin(async { Err(FactsFault::NotReady) })
    }

    fn flush(&self, _ids: Vec<TxHash>) -> Pending<'_, Vec<TxHash>> {
        Box::pin(async { Err(FactsFault::NotReady) })
    }

    fn relay(&self, _ids: Vec<TxHash>) -> Pending<'_, Vec<TxHash>> {
        Box::pin(async { Err(FactsFault::NotReady) })
    }
}

struct DoorAbsent;

impl DoorFacts for DoorAbsent {
    fn room(&self) -> Result<usize, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn offer_local(&self, _block: Vec<u8>) -> Pending<'_, LocalOutcome> {
        Box::pin(async { Err(FactsFault::NotReady) })
    }

    fn tip_at_least(&self, _height: BlockHeight) -> Pending<'_, ()> {
        Box::pin(async { Err(FactsFault::NotReady) })
    }

    fn pop(&self, _count: u64) -> Pending<'_, PopOutcome> {
        Box::pin(async { Err(FactsFault::NotReady) })
    }
}

struct MiningAbsent;

impl MiningFacts for MiningAbsent {
    fn running(&self) -> Result<bool, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn template(&self) -> Result<Result<PostedTemplate, Diagnostic>, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn start(&self, _threads: Option<NonZeroUsize>) -> Result<Result<(), Diagnostic>, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn start_until(&self, _height: BlockHeight) -> Result<Result<(), Diagnostic>, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn stop(&self) -> Result<bool, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn found_answered(&self) -> Result<(), FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn status(&self) -> Result<MiningState, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn refusal(&self) -> Result<Option<Diagnostic>, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn withdrawn(&self) -> Pending<'_, Diagnostic> {
        Box::pin(async { Err(FactsFault::NotReady) })
    }

    fn fresh_job(&self) -> Pending<'_, Result<(), Diagnostic>> {
        Box::pin(async { Err(FactsFault::NotReady) })
    }
}

struct BansAbsent;

impl BansFacts for BansAbsent {
    fn ban(&self, _target: BanTargetFacts, _seconds: Option<u64>) -> Result<bool, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn fits(&self, _seconds: u64) -> Result<bool, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn lift(&self, _target: BanTargetFacts) -> Result<bool, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn remaining(&self, _host: IpAddr) -> Result<Option<BanLeftFacts>, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn list(&self) -> Result<Vec<BanRow>, FactsFault> {
        Err(FactsFault::NotReady)
    }
}

struct StopAbsent;

impl StopFacts for StopAbsent {
    fn request_stop(&self) -> Result<(), FactsFault> {
        Err(FactsFault::NotReady)
    }
}

/// No p2p facts were supplied.
pub struct P2pAbsent;

impl P2pFacts for P2pAbsent {
    fn net_stats(&self) -> Result<NetStats, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn connections(&self) -> Result<ConnectionsSnapshot, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn peer_list(&self, _public_only: bool) -> Result<P2pRead<Vec<PeerEntry>>, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn p2p_state(&self) -> Result<P2pRead<()>, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn stem_tallies(&self) -> crate::chain_facts::StemTalliesRead {
        Box::pin(async { Err(FactsFault::NotReady) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_absent_handle_is_not_ready_and_never_a_zero_or_an_empty_list() {
        let handles = Handles::absent();
        assert_eq!(handles.chain.chain_tip(), Err(FactsFault::NotReady));
        assert_eq!(handles.chain.alt_block_hashes(), Err(FactsFault::NotReady));
        assert_eq!(
            handles.chain.store_size(),
            Err(FactsFault::NotReady),
            "a missing store is not a size of 0"
        );
        assert_eq!(
            handles.pool.entries(PoolScope::Broadcast).await,
            Err(FactsFault::NotReady),
            "no pool is not an empty one"
        );
        assert_eq!(handles.door.room(), Err(FactsFault::NotReady));
        assert_eq!(handles.mining.running(), Err(FactsFault::NotReady));
        assert_eq!(
            handles.bans.remaining(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            Err(FactsFault::NotReady),
            "no table is not 'this host is allowed'"
        );
        assert_eq!(handles.bans.list(), Err(FactsFault::NotReady));
        assert_eq!(handles.stop.request_stop(), Err(FactsFault::NotReady));
    }
}
