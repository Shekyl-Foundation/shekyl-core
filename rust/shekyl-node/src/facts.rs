// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The node's handle implementations. Each reads a slot [`crate::Node::stop`]
//! clears, so a handle held past the stop answers not ready instead of a
//! zero.

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use shekyl_chain_ingest::service::{ArrivalTag, Door, Refusal, Reply, Rewinder, ServiceFault};
use shekyl_chain_ingest::{ProductionPow, Rewound, TipChanged};
use shekyl_chain_store::codec::FollowingDegraded;
use shekyl_chain_sync::{SessionMode, SyncState, SyncView};
use shekyl_daemon_rpc::chain_facts::{
    BlockAt, BlockHashAt, BlockHeaderAt, BlockLookup, ChainFacts, ChainTip, DaemonIdentity,
    FactsFault, FeeEstimate,
};
use shekyl_daemon_rpc::handles::{
    BanLeftFacts, BanRow, BanTargetFacts, BansFacts, DoorFacts, PoolEntryFacts, PoolFacts,
    StopFacts,
};
use shekyl_daemon_rpc::info_facts::{
    InfoChainFacts, InfoFacts, InfoStatusFacts, PeerFacts, PoolCounts, PoolScope, SessionCounts,
};
use shekyl_daemon_rpc::mining_facts::{LocalOutcome, Pending, PopOutcome};
use shekyl_daemon_rpc::read_facts::{
    AltChainFacts, BlocksAt, ChainReadFacts, ClaimSource, CoinbaseRange, CurveTreeFacts, PowAnswer,
    PowSeed, ShardCoverage, SpentAt,
};
use shekyl_daemon_rpc::store_facts::{NodeFacts, StoreFacts, SyncFacts};
use shekyl_daemon_rpc::sync_facts::{
    BodySpanFacts, RequestTiming, SyncSessionFacts, SyncViewFacts, SyncViewRead,
};
use shekyl_mempool::owner::{Awaited, OperatorDoor, PoolRead, PoolRow};
use shekyl_p2p::{session_of, BanSpan, BanTarget, Bans, ConnectorCounts, Network};
use shekyl_rpc_types::kinds::Count;
use shekyl_rpc_types::wire::p2p::{SyncMode, SyncState as WireSyncState};
use shekyl_transport_layer::{BanLeft, ConnectorId, Ipv4Subnet, ListedBan, SocketId};
use shekyl_types::{BlockHash, BlockHeight, PCanonicalId, TxHash};

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The pool's operator door, while the node runs: [`crate::Node::stop`]
/// empties it.
pub(crate) type PoolSlot = Arc<Mutex<Option<OperatorDoor>>>;

/// One read at the pool's owner, awaited: the caller holds no thread while
/// the owner answers. The read is sent now, before the first poll. No
/// door, or an owner that has stopped, is [`FactsFault::NotReady`]: the
/// node is not up.
fn read_pool(
    slot: &Mutex<Option<OperatorDoor>>,
    ask: impl FnOnce(&OperatorDoor) -> Option<Awaited<PoolRead>>,
) -> impl std::future::Future<Output = Result<PoolRead, FactsFault>> + Send + 'static {
    let answer = lock(slot).clone().and_then(|door| ask(&door));
    async move {
        answer
            .ok_or(FactsFault::NotReady)?
            .await
            .ok_or(FactsFault::NotReady)
    }
}

/// What the pool shows, or for the host everything it holds (S6).
fn read_scope(
    slot: &Mutex<Option<OperatorDoor>>,
    scope: PoolScope,
) -> impl std::future::Future<Output = Result<PoolRead, FactsFault>> + Send + 'static {
    read_pool(slot, move |door| match scope {
        PoolScope::Broadcast => door.read_shown(),
        PoolScope::WithUnbroadcast => door.read_held(),
    })
}

/// The pool's population read from `rows`, as `scope` was asked.
fn counts_of(rows: &[PoolRow], scope: PoolScope) -> PoolCounts {
    let count = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    let broadcast = count(rows.iter().filter(|row| row.shown).count());
    let unbroadcast = match scope {
        PoolScope::Broadcast => None,
        PoolScope::WithUnbroadcast => Some(count(rows.len()).saturating_sub(broadcast)),
    };
    PoolCounts {
        broadcast,
        unbroadcast,
    }
}

/// What the chain store does not hold. It does not own the facts slot, so
/// dropping the facts drops this and not the other way round.
pub(crate) struct Surroundings {
    pub(crate) data_dir: PathBuf,
    pub(crate) offline: bool,
    /// Chain sync's state: the watch the follower reads.
    pub(crate) sync: tokio::sync::watch::Receiver<SyncState>,
    /// The connector's `following_degraded` latch. `None` is clear.
    /// Chain sync raises it; the connector is the one writer.
    pub(crate) latch: tokio::sync::watch::Receiver<Option<FollowingDegraded>>,
    /// Chain sync's view, as its owner publishes it after every event
    /// (CS-5 §7): what `sync_info` renders.
    pub(crate) view: tokio::sync::watch::Receiver<SyncView<SocketId>>,
    /// How far behind this node's clock appears to be, as chain sync's
    /// owner publishes it.
    pub(crate) clock: tokio::sync::watch::Receiver<Option<std::time::Duration>>,
    /// The network's counts: the board's sessions and the peers owner's
    /// lists.
    pub(crate) network: Arc<dyn NetworkCounts>,
}

/// What `get_info` counts on the network. The node's [`Network`] is the
/// one production reader.
pub(crate) trait NetworkCounts: Send + Sync {
    /// One row per connector the network runs, in declaration order: its
    /// sockets per direction and its list sizes.
    fn peer_counts(&self) -> Vec<ConnectorCounts>;
    /// Handshaken sessions, `(outbound, inbound)`.
    fn session_counts(&self) -> (u64, u64);
}

impl NetworkCounts for Network {
    fn peer_counts(&self) -> Vec<ConnectorCounts> {
        Self::peer_counts(self)
    }

    fn session_counts(&self) -> (u64, u64) {
        Self::session_counts(self)
    }
}

/// Chain sync's published state. A dropped sender is [`SyncState::NoView`]:
/// the watch keeps its last value, and that value is not a chain the node
/// still has. The facts, the shard view and the bundle producer read the
/// watch through this, so a closed publisher means the same thing to each.
pub(crate) fn published_sync(sync: &tokio::sync::watch::Receiver<SyncState>) -> SyncState {
    if sync.has_changed().is_err() {
        SyncState::NoView
    } else {
        *sync.borrow()
    }
}

impl NodeFacts for Surroundings {
    fn sync(&self) -> Result<SyncFacts, FactsFault> {
        // Chain sync's state, the one the follower posts on (DX-Q3, Q13),
        // read by [`published_sync`]. The target is the best verified
        // chain's count, which chain sync publishes with `Behind`. The
        // latch is the store's, published by the connector. A closed watch
        // keeps its last value: the latch is one-way until a resync.
        // `Arriving` reads as `Synced` in every field (Rick 2026-12-31):
        // synchronized, not busy syncing, no chain ahead.
        let state = published_sync(&self.sync);
        let (synchronized, busy_syncing) = synchronized_and_busy(state);
        Ok(SyncFacts {
            target: state.chain_ahead(),
            synchronized,
            busy_syncing,
            offline: self.offline,
            following_degraded: self.latch.borrow().is_some(),
            // An owner that has ended reads no headers, so its last word
            // says nothing about the clock now.
            clock_behind: if self.clock.has_changed().is_err() {
                None
            } else {
                *self.clock.borrow()
            },
        })
    }

    /// The owner's view, read once, with each request's age and time to
    /// its deadline taken at this read. A session is named by the
    /// connection id the board and the C++ use for its socket.
    fn sync_view(&self) -> Result<SyncViewFacts, FactsFault> {
        let view = self.view.borrow().clone();
        let now = std::time::Instant::now();
        let timing = |sent: std::time::Instant, deadline: std::time::Instant| RequestTiming {
            age_ms: millis(now.saturating_duration_since(sent)),
            due_in_ms: millis(deadline.saturating_duration_since(now)),
        };
        Ok(SyncViewFacts {
            state: chain_sync_state(view.state),
            stalled: view.stalled,
            target: view.target.to_raw(),
            sessions: view
                .sessions
                .iter()
                .map(|row| SyncSessionFacts {
                    connection_id: connection_id(row.session),
                    claimed_height: row.claim.map(|claim| claim.count.to_raw()),
                    mode: sync_mode(row.mode),
                    header_request: row
                        .header_request
                        .map(|request| timing(request.sent, request.deadline)),
                    body_requests: row
                        .body_requests
                        .iter()
                        .map(|span| BodySpanFacts {
                            start_height: span.first.to_raw(),
                            count: span.count.to_raw(),
                            planned_bytes: span.planned_bytes,
                            timing: timing(span.sent, span.deadline),
                        })
                        .collect(),
                    rate: row.rate,
                })
                .collect(),
        })
    }

    /// The socket table's sockets and the peers owner's lists, one row per
    /// connector the network runs. An offline node has no peers by
    /// configuration.
    fn peers(&self) -> Result<PeerFacts, FactsFault> {
        if self.offline {
            return Ok(PeerFacts::Offline);
        }
        let mut peers = shekyl_rpc_types::wire::daemon::ConnectorMap::default();
        for counts in self.network.peer_counts() {
            let row = shekyl_rpc_types::wire::daemon::ConnectorCounts {
                inbound_count: Count(counts.incoming),
                outbound_count: Count(counts.outgoing),
                peer_white_count: Count(counts.white),
                peer_gray_count: Count(counts.gray),
            };
            let slot = match counts.connector {
                ConnectorId::Clearnet => &mut peers.clearnet,
                ConnectorId::Tor => &mut peers.tor,
            };
            if slot.replace(row).is_some() {
                tracing::error!("daemon_status: the network reports one connector twice");
                return Err(FactsFault::Internal);
            }
        }
        Ok(PeerFacts::Running(peers))
    }

    /// The board's handshaken sessions. The per-connection sync claims are
    /// chain sync's view (`sync_info`), not read here.
    fn sessions(&self) -> Result<SessionCounts, FactsFault> {
        if self.offline {
            return Ok(SessionCounts::NONE);
        }
        let (outbound, inbound) = self.network.session_counts();
        Ok(SessionCounts { outbound, inbound })
    }

    fn free_space(&self) -> Result<u64, FactsFault> {
        free_bytes(&self.data_dir).map_err(|error| {
            tracing::error!(
                path = %self.data_dir.display(),
                %error,
                "the data directory's free space could not be read"
            );
            FactsFault::Internal
        })
    }

    fn now(&self) -> u64 {
        unix_now()
    }
}

/// The connection id `get_connections` and the peer lists name a session
/// by ([`session_of`]): the socket id, little-endian, in the first eight
/// bytes. `sync_info` names the same session the same way.
fn connection_id(socket: SocketId) -> [u8; 16] {
    session_of(socket).0
}

/// A duration in whole milliseconds, saturating.
fn millis(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// `get_info`'s `synchronized` and `busy_syncing` at `state`.
const fn synchronized_and_busy(state: SyncState) -> (bool, bool) {
    match state {
        SyncState::Synced | SyncState::Arriving => (true, false),
        SyncState::Behind { .. } | SyncState::Following { .. } => (false, true),
        SyncState::NoView => (false, false),
    }
}

/// The wire's name for chain sync's state.
const fn chain_sync_state(state: SyncState) -> WireSyncState {
    match state {
        SyncState::NoView => WireSyncState::Unpeered,
        SyncState::Behind { .. } => WireSyncState::Behind,
        SyncState::Following { .. } => WireSyncState::Following,
        // The wire has no value of its own for it (Rick 2026-12-31).
        SyncState::Arriving | SyncState::Synced => WireSyncState::Synced,
    }
}

/// The wire's name for a session's mode, one to one.
const fn sync_mode(mode: SessionMode) -> SyncMode {
    match mode {
        SessionMode::Idle => SyncMode::Idle,
        SessionMode::InCap => SyncMode::InCap,
        SessionMode::Slot => SyncMode::Slot,
        SessionMode::Challenging => SyncMode::Challenging,
        SessionMode::PastCap => SyncMode::PastCap,
        SessionMode::EvidenceCandidate => SyncMode::EvidenceCandidate,
        SessionMode::Evidence => SyncMode::Evidence,
    }
}

pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// Free space available to this process under `path`, in bytes: `statvfs`'s
/// `f_bavail` on Unix, `GetDiskFreeSpaceExW`'s available-to-caller figure on
/// Windows. An unreadable probe is an error, never a guess. The managed Tor's
/// pre-spawn check reads it too (`TOR_SUPERVISOR.md` §5).
#[cfg(unix)]
pub fn free_bytes(path: &std::path::Path) -> std::io::Result<u64> {
    let stat = rustix::fs::statvfs(path)?;
    Ok(stat.f_bavail.saturating_mul(stat.f_frsize))
}

/// Windows half of [`free_bytes`].
#[cfg(windows)]
pub fn free_bytes(path: &std::path::Path) -> std::io::Result<u64> {
    shekyl_win_sec::free_bytes_available(path)
}

/// Chain reads over the facts slot.
pub(crate) struct ChainBridge {
    facts: Arc<Mutex<Option<Arc<StoreFacts>>>>,
}

impl ChainBridge {
    pub(crate) fn new(facts: Arc<Mutex<Option<Arc<StoreFacts>>>>) -> Self {
        Self { facts }
    }

    /// Clone the facts out of the slot and drop the lock before `read`.
    ///
    /// The guard covers the swap to absent. The read runs after it drops:
    /// `pow` waits for a hasher permit and then hashes, and a read
    /// such as `block_at` or `coinbase_sum` takes its own time. A guard
    /// that spanned any of them would stall every chain read.
    fn with<T>(
        &self,
        read: impl FnOnce(&StoreFacts) -> Result<T, FactsFault>,
    ) -> Result<T, FactsFault> {
        let facts = {
            let slot = lock(&self.facts);
            match slot.as_ref() {
                Some(facts) => Arc::clone(facts),
                None => return Err(FactsFault::NotReady),
            }
        };
        read(&facts)
    }
}

impl ChainFacts for ChainBridge {
    fn chain_tip(&self) -> Result<ChainTip, FactsFault> {
        self.with(ChainFacts::chain_tip)
    }

    fn identity(&self) -> Result<DaemonIdentity, FactsFault> {
        self.with(ChainFacts::identity)
    }

    fn block_hash_at(&self, height: BlockHeight) -> Result<BlockHashAt, FactsFault> {
        self.with(|facts| facts.block_hash_at(height))
    }

    fn block_header_at(
        &self,
        at: BlockLookup,
        fill_pow_hash: bool,
    ) -> Result<BlockHeaderAt, FactsFault> {
        self.with(|facts| facts.block_header_at(at, fill_pow_hash))
    }

    fn fee_estimate(&self) -> Result<FeeEstimate, FactsFault> {
        self.with(ChainFacts::fee_estimate)
    }

    fn block_at(
        &self,
        at: BlockLookup,
        fill_pow_hash: bool,
        fill_section: bool,
    ) -> Result<BlockAt, FactsFault> {
        self.with(|facts| facts.block_at(at, fill_pow_hash, fill_section))
    }
}

impl InfoFacts for ChainBridge {
    fn chain(&self) -> Result<InfoChainFacts, FactsFault> {
        self.with(InfoFacts::chain)
    }

    fn store_size(&self) -> Result<u64, FactsFault> {
        self.with(InfoFacts::store_size)
    }

    fn status(&self) -> Result<InfoStatusFacts, FactsFault> {
        self.with(InfoFacts::status)
    }

    fn peers(&self) -> Result<PeerFacts, FactsFault> {
        self.with(InfoFacts::peers)
    }

    fn sessions(&self) -> Result<SessionCounts, FactsFault> {
        self.with(InfoFacts::sessions)
    }
}

impl SyncViewRead for ChainBridge {
    fn sync_view(&self) -> Result<SyncViewFacts, FactsFault> {
        self.with(SyncViewRead::sync_view)
    }
}

impl ChainReadFacts for ChainBridge {
    fn transactions(
        &self,
        source: shekyl_daemon_rpc::read_facts::BodySource<'_>,
    ) -> Result<shekyl_daemon_rpc::read_facts::TransactionsAt, FactsFault> {
        self.with(|facts| facts.transactions(source))
    }

    fn blocks_by_height(
        &self,
        heights: &[BlockHeight],
        fill_section: bool,
    ) -> Result<BlocksAt, FactsFault> {
        self.with(|facts| facts.blocks_by_height(heights, fill_section))
    }

    fn output_indices(&self, txid: &TxHash) -> Result<Option<Vec<u64>>, FactsFault> {
        self.with(|facts| facts.output_indices(txid))
    }

    fn key_images_spent(
        &self,
        spends: &shekyl_daemon_rpc::read_facts::ShownSpends,
    ) -> Result<Vec<SpentAt>, FactsFault> {
        self.with(|facts| facts.key_images_spent(spends))
    }

    fn alt_block_hashes(&self) -> Result<Vec<BlockHash>, FactsFault> {
        self.with(ChainReadFacts::alt_block_hashes)
    }

    fn alternate_chains(&self) -> Result<Vec<AltChainFacts>, FactsFault> {
        self.with(ChainReadFacts::alternate_chains)
    }

    fn curve_tree(&self) -> Result<CurveTreeFacts, FactsFault> {
        self.with(ChainReadFacts::curve_tree)
    }

    fn curve_tree_after(&self, height: BlockHeight) -> Result<Option<CurveTreeFacts>, FactsFault> {
        self.with(|facts| facts.curve_tree_after(height))
    }

    fn coinbase_sum(&self, start: BlockHeight, count: u64) -> Result<CoinbaseRange, FactsFault> {
        self.with(|facts| facts.coinbase_sum(start, count))
    }

    fn pow(
        &self,
        seed: PowSeed,
        pow_blob: &[u8],
        pay: &mut dyn FnMut() -> bool,
    ) -> Result<PowAnswer, FactsFault> {
        self.with(|facts| facts.pow(seed, pow_blob, pay))
    }

    fn emission_claim_source(&self, persona: &PCanonicalId) -> Result<ClaimSource, FactsFault> {
        self.with(|facts| facts.emission_claim_source(persona))
    }

    fn shard_coverage(&self) -> Result<ShardCoverage, FactsFault> {
        self.with(ChainReadFacts::shard_coverage)
    }
}

pub(crate) struct PoolBridge {
    pool: PoolSlot,
    /// The stem entry a fresh local submission takes; `tx_relay`'s
    /// re-offer enters the relay through it too.
    stem: shekyl_daemon_rpc::submit::RelayNudge,
}

impl PoolBridge {
    pub(crate) fn new(pool: PoolSlot, stem: shekyl_daemon_rpc::submit::RelayNudge) -> Self {
        Self { pool, stem }
    }
}

/// An entry's body as `get_transactions` reads it.
fn body_of(row: &PoolRow) -> shekyl_daemon_rpc::store_facts::PoolBody {
    shekyl_daemon_rpc::store_facts::PoolBody {
        tx: row.tx.serialize(),
        shown: row.shown,
    }
}

/// An entry as the RPC reads it.
fn entry_facts(row: &PoolRow) -> PoolEntryFacts {
    PoolEntryFacts {
        id: row.id,
        blob: row.tx.serialize(),
        weight: row.weight,
        fee: row.fee.to_raw(),
        shown: row.shown,
        key_images: row.key_images.to_vec(),
    }
}

impl PoolFacts for PoolBridge {
    fn entries(&self, scope: PoolScope) -> Pending<'_, Vec<PoolEntryFacts>> {
        let rows = read_scope(&self.pool, scope);
        Box::pin(async move { Ok(rows.await?.iter().map(entry_facts).collect()) })
    }

    fn counts(&self, scope: PoolScope) -> Pending<'_, PoolCounts> {
        // One read: both counts are of the same pool.
        let rows = read_scope(&self.pool, scope);
        Box::pin(async move { Ok(counts_of(&rows.await?, scope)) })
    }

    /// Only entries the pool shows: a stem-phase spend is not this node's
    /// to disclose (S6), so it answers unspent here.
    fn spends(
        &self,
        key_images: Vec<shekyl_types::KeyImage>,
    ) -> Pending<'_, shekyl_daemon_rpc::read_facts::ShownSpends> {
        let rows = read_pool(&self.pool, OperatorDoor::read_shown);
        Box::pin(async move {
            let rows = rows.await?;
            let shown: std::collections::BTreeSet<[u8; 32]> = rows
                .iter()
                .flat_map(|row| row.key_images.iter())
                .map(|image| *image.as_bytes())
                .collect();
            let in_pool = key_images
                .iter()
                .map(|image| shown.contains(image.as_bytes()))
                .collect();
            shekyl_daemon_rpc::read_facts::ShownSpends::of(key_images, in_pool)
        })
    }

    /// One read, in request order: what the pool shows for any caller, its
    /// stem entries too for the host (S6).
    fn bodies(
        &self,
        ids: Vec<TxHash>,
        scope: PoolScope,
    ) -> Pending<'_, shekyl_daemon_rpc::read_facts::PoolBodies> {
        let rows = read_scope(&self.pool, scope);
        Box::pin(async move {
            let rows = rows.await?;
            let held: std::collections::BTreeMap<TxHash, shekyl_daemon_rpc::store_facts::PoolBody> =
                rows.iter().map(|row| (row.id, body_of(row))).collect();
            let bodies = ids.iter().map(|id| held.get(id).cloned()).collect();
            shekyl_daemon_rpc::read_facts::PoolBodies::of(ids, bodies)
        })
    }

    /// No ids is every entry. The owner tells the relay what left.
    fn flush(&self, ids: Vec<TxHash>) -> Pending<'_, Vec<TxHash>> {
        let ids = (!ids.is_empty()).then_some(ids);
        let answer = lock(&self.pool).clone().and_then(|door| door.flush(ids));
        Box::pin(async move {
            answer
                .ok_or(FactsFault::NotReady)?
                .await
                .ok_or(FactsFault::NotReady)
        })
    }

    /// Each id the pool holds is offered through the stem entry, as a
    /// fresh local submission is; the ids offered.
    fn relay(&self, ids: Vec<TxHash>) -> Pending<'_, Vec<TxHash>> {
        let rows = read_pool(&self.pool, OperatorDoor::read_held);
        Box::pin(async move {
            let rows = rows.await?;
            let mut held: std::collections::BTreeMap<TxHash, &shekyl_wire::Transaction> = {
                let asked: std::collections::BTreeSet<TxHash> = ids.iter().copied().collect();
                rows.iter()
                    .filter(|row| asked.contains(&row.id))
                    .map(|row| (row.id, &*row.tx))
                    .collect()
            };
            // In the order asked, each id once.
            let held: Vec<(TxHash, &shekyl_wire::Transaction)> =
                ids.iter().filter_map(|id| held.remove_entry(id)).collect();
            for (id, tx) in &held {
                (self.stem)(id, &tx.serialize(), tx);
            }
            Ok(held.into_iter().map(|(id, _)| id).collect())
        })
    }
}

/// The service's two entries the RPC asks of: the door, and the rewinder
/// `pop_blocks` pops through. Both hold the service's store and pool, so
/// they live in the node's slot, which stop empties; a handle that held
/// either past stop would keep both files open.
#[derive(Clone)]
pub(crate) struct DoorEntry {
    pub(crate) door: Door,
    pub(crate) rewinder: Rewinder<ProductionPow>,
}

pub(crate) struct DoorBridge {
    entry: Arc<Mutex<Option<DoorEntry>>>,
    /// The connector's tip publications.
    tips: tokio::sync::watch::Receiver<TipChanged>,
    /// The tag each local offer carries, one more each time. It can repeat
    /// a tag the miner's sink or genesis gave: a local offer is a span of
    /// one, and a tag only tells apart the arrivals of one span.
    tags: AtomicU64,
}

impl DoorBridge {
    pub(crate) fn new(
        entry: Arc<Mutex<Option<DoorEntry>>>,
        tips: tokio::sync::watch::Receiver<TipChanged>,
    ) -> Self {
        Self {
            entry,
            tips,
            tags: AtomicU64::new(1),
        }
    }
}

/// The door's reply, as the RPC's outcome.
fn local_outcome(reply: Reply) -> LocalOutcome {
    match reply {
        Reply::Connected { height, hash } => LocalOutcome::Connected { height, hash },
        Reply::Switched { promoted, .. } => LocalOutcome::Switched {
            height: promoted
                .last()
                .map_or(BlockHeight::ZERO, |(height, _)| *height),
        },
        Reply::Refused(verdict)
        | Reply::PromotionRefused {
            refused: verdict, ..
        } => LocalOutcome::Refused {
            rule: verdict.rule.to_string(),
        },
        Reply::MissingBodies { indices, .. } => LocalOutcome::MissingBodies { indices },
        Reply::Unlinked { .. } => LocalOutcome::Unlinked,
        Reply::AlreadyHeld => LocalOutcome::AlreadyHeld,
        Reply::Held { .. } => LocalOutcome::Held,
        Reply::BeyondCap(_) => LocalOutcome::BeyondCap,
        Reply::CannotFollow(_) => LocalOutcome::CannotFollow,
        // A span of one arrival has no earlier block to be cancelled by.
        Reply::Cancelled { by } => {
            tracing::error!("a local arrival alone in its span was cancelled by {by:?}");
            LocalOutcome::Stopped
        }
        Reply::Stopped => LocalOutcome::Stopped,
    }
}

impl DoorFacts for DoorBridge {
    fn room(&self) -> Result<usize, FactsFault> {
        lock(&self.entry)
            .as_ref()
            .map(|entry| entry.door.room())
            .ok_or(FactsFault::NotReady)
    }

    fn offer_local(&self, block: Vec<u8>) -> Pending<'_, LocalOutcome> {
        let door = lock(&self.entry).as_ref().map(|entry| entry.door.clone());
        let tag = ArrivalTag(self.tags.fetch_add(1, Ordering::Relaxed));
        Box::pin(async move {
            let Some(door) = door else {
                return Err(FactsFault::NotReady);
            };
            match door.offer_local(tag, block, Vec::new()).await {
                Ok(tagged) => Ok(local_outcome(tagged.reply)),
                Err(Refusal::Oversize) => Ok(LocalOutcome::Oversize),
                // The entry waits out a full window; a closed one is the
                // service stopping.
                Err(Refusal::NoRoom | Refusal::Throttled) => Ok(LocalOutcome::Stopped),
                Err(Refusal::StoreUnreadable) => Err(FactsFault::StoreUnreadable),
            }
        })
    }

    fn pop(&self, count: u64) -> Pending<'_, PopOutcome> {
        let rewinder = lock(&self.entry)
            .as_ref()
            .map(|entry| entry.rewinder.clone());
        Box::pin(async move {
            let Some(rewinder) = rewinder else {
                return Err(FactsFault::NotReady);
            };
            match rewinder.pop_blocks(count).await {
                Ok(Rewound::Popped { tip, .. }) => Ok(PopOutcome::Popped { tip }),
                Ok(Rewound::Refused { tip, floor }) => Ok(PopOutcome::Refused { tip, floor }),
                Err(ServiceFault::Mailbox) => Err(FactsFault::NotReady),
                Err(fault) => {
                    tracing::error!("pop_blocks: {fault}");
                    Err(FactsFault::Internal)
                }
            }
        })
    }

    fn tip_at_least(&self, height: BlockHeight) -> Pending<'_, ()> {
        let mut tips = self.tips.clone();
        Box::pin(async move {
            tips.wait_for(|published| {
                published
                    .tip
                    .is_some_and(|tip| tip.count.tip() >= Some(height))
            })
            .await
            .map(|_| ())
            .map_err(|_| FactsFault::NotReady)
        })
    }
}

/// The node's ban table through the network's ban verbs (DX-Q3, Q11):
/// one socket table, one clock, and the sessions a ban closes.
pub(crate) struct BansBridge {
    path: Bans,
}

impl BansBridge {
    pub(crate) const fn new(path: Bans) -> Self {
        Self { path }
    }
}

/// A target as the ban path names it.
fn ban_target(target: BanTargetFacts) -> Result<BanTarget, FactsFault> {
    match target {
        BanTargetFacts::Host(host) => Ok(BanTarget::Host(host)),
        BanTargetFacts::Subnet { network, prefix } => Ipv4Subnet::new(network, prefix)
            .map(BanTarget::Subnet)
            .ok_or(FactsFault::Internal),
    }
}

/// Time left, as the RPC reads it: whole seconds, rounded up.
fn ban_left(left: BanLeft) -> BanLeftFacts {
    match left {
        BanLeft::Permanent => BanLeftFacts::Permanent,
        BanLeft::Remaining { nanos } => BanLeftFacts::Seconds(nanos.div_ceil(1_000_000_000)),
    }
}

impl BansFacts for BansBridge {
    fn ban(&self, target: BanTargetFacts, seconds: Option<u64>) -> Result<bool, FactsFault> {
        let span = seconds.map_or(BanSpan::Permanent, |seconds| {
            BanSpan::For(std::time::Duration::from_secs(seconds))
        });
        Ok(self.path.ban(ban_target(target)?, span))
    }

    fn fits(&self, seconds: u64) -> Result<bool, FactsFault> {
        Ok(self
            .path
            .fits(BanSpan::For(std::time::Duration::from_secs(seconds))))
    }

    fn lift(&self, target: BanTargetFacts) -> Result<bool, FactsFault> {
        Ok(self.path.lift(ban_target(target)?))
    }

    fn remaining(&self, host: IpAddr) -> Result<Option<BanLeftFacts>, FactsFault> {
        Ok(self.path.remaining(host).map(ban_left))
    }

    fn list(&self) -> Result<Vec<BanRow>, FactsFault> {
        Ok(self
            .path
            .listed()
            .into_iter()
            .map(|row| match row {
                ListedBan::Host { host, left } => BanRow {
                    target: BanTargetFacts::Host(host),
                    left: ban_left(left),
                },
                ListedBan::Subnet { subnet, left } => BanRow {
                    target: BanTargetFacts::Subnet {
                        network: subnet.network(),
                        prefix: subnet.prefix_len(),
                    },
                    left: ban_left(left),
                },
            })
            .collect())
    }
}

pub(crate) struct StopBridge {
    request: Arc<dyn Fn() + Send + Sync>,
}

impl StopBridge {
    pub(crate) fn new(request: Arc<dyn Fn() + Send + Sync>) -> Self {
        Self { request }
    }
}

impl StopFacts for StopBridge {
    fn request_stop(&self) -> Result<(), FactsFault> {
        (self.request)();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No network: the counts these tests do not read.
    struct NoNetwork;

    impl NetworkCounts for NoNetwork {
        fn peer_counts(&self) -> Vec<ConnectorCounts> {
            Vec::new()
        }

        fn session_counts(&self) -> (u64, u64) {
            (0, 0)
        }
    }

    /// The view's rows reach the RPC named by the connection id the board
    /// and `get_connections` use (the socket id, little-endian, in the
    /// first eight bytes), with the
    /// mode and the state mapped one to one and each request's timing
    /// read at the call.
    #[test]
    fn the_view_names_a_session_by_its_connection_id() {
        let dir = tempfile::tempdir().expect("temp");
        let (_sync_tx, sync) = tokio::sync::watch::channel(SyncState::Synced);
        let (_latch_tx, latch) = tokio::sync::watch::channel(None);
        let socket = SocketId::from_ffi(0x0102_0304_0506_0708).expect("a socket id");
        let sent = std::time::Instant::now();
        let view = SyncView {
            state: SyncState::Synced,
            stalled: false,
            target: shekyl_types::ChainCount::from_raw(9),
            sessions: vec![shekyl_chain_sync::SessionView {
                session: socket,
                claim: None,
                mode: SessionMode::PastCap,
                header_request: Some(shekyl_chain_sync::HeaderInFlight {
                    sent,
                    deadline: sent + std::time::Duration::from_secs(60),
                }),
                body_requests: Vec::new(),
                transit: std::time::Duration::ZERO,
                rate: Some(7),
            }],
        };
        let surroundings = Surroundings {
            data_dir: dir.path().to_path_buf(),
            offline: false,
            sync,
            latch,
            view: tokio::sync::watch::channel(view).1,
            clock: tokio::sync::watch::channel(None).1,
            network: Arc::new(NoNetwork),
        };
        let facts = surroundings.sync_view().expect("a view");
        assert_eq!(facts.state, WireSyncState::Synced);
        assert_eq!(facts.target, 9);
        let row = &facts.sessions[0];
        let mut expected = [0u8; 16];
        expected[..8].copy_from_slice(&0x0102_0304_0506_0708_u64.to_le_bytes());
        assert_eq!(row.connection_id, expected);
        assert_eq!(row.mode, SyncMode::PastCap);
        assert_eq!(row.claimed_height, None);
        assert_eq!(row.rate, Some(7));
        let timing = row.header_request.expect("a header request");
        assert!(timing.due_in_ms > 0 && timing.due_in_ms <= 60_000);
    }

    /// A closed sync watch reads `NoView`, as the follower reads it, never
    /// its last value (the review of #1165). Red edit: read the last value.
    #[test]
    fn a_closed_sync_watch_reads_as_no_view() {
        let dir = tempfile::tempdir().expect("temp");
        let (sender, sync) = tokio::sync::watch::channel(SyncState::Synced);
        let (_latch_tx, latch) = tokio::sync::watch::channel(None);
        let surroundings = Surroundings {
            data_dir: dir.path().to_path_buf(),
            offline: false,
            sync,
            latch,
            view: tokio::sync::watch::channel(SyncView::empty()).1,
            clock: tokio::sync::watch::channel(None).1,
            network: Arc::new(NoNetwork),
        };
        assert!(surroundings.sync().expect("open").synchronized);
        drop(sender);
        let closed = surroundings.sync().expect("closed");
        assert!(!closed.synchronized, "a closed watch is not Synced");
        assert!(!closed.busy_syncing);
        assert!(!closed.following_degraded);
    }

    /// The facts read what chain sync says of the clock, beside a state it
    /// does not move; an owner that has ended says nothing of it.
    ///
    /// Red edit: read the closed watch's last value.
    #[test]
    fn the_sync_facts_read_the_clock_and_a_closed_watch_reads_as_none() {
        let dir = tempfile::tempdir().expect("temp");
        let (_sync_tx, sync) = tokio::sync::watch::channel(SyncState::Synced);
        let (_latch_tx, latch) = tokio::sync::watch::channel(None);
        let (clock_tx, clock) = tokio::sync::watch::channel(None);
        let surroundings = Surroundings {
            data_dir: dir.path().to_path_buf(),
            offline: false,
            sync,
            latch,
            view: tokio::sync::watch::channel(SyncView::empty()).1,
            clock,
            network: Arc::new(NoNetwork),
        };
        let behind = Some(std::time::Duration::from_secs(84_518));
        assert_eq!(surroundings.sync().expect("open").clock_behind, None);
        clock_tx.send_replace(behind);
        let slow = surroundings.sync().expect("open");
        assert_eq!(slow.clock_behind, behind);
        assert!(slow.synchronized, "the clock moves no state");
        drop(clock_tx);
        assert_eq!(surroundings.sync().expect("closed").clock_behind, None);
    }

    /// The facts read the connector's latch. A closed watch keeps the
    /// last evidence: the latch is one-way until a resync.
    #[test]
    fn the_sync_facts_read_the_latch() {
        let dir = tempfile::tempdir().expect("temp");
        let (_sync_tx, sync) = tokio::sync::watch::channel(SyncState::Synced);
        let evidence = FollowingDegraded {
            fork_at: BlockHeight::from_raw(3),
            tip: BlockHash::from_bytes([0x11; 32]),
            work: shekyl_difficulty::CumulativeDifficulty::from_raw(9),
        };
        let (latch_tx, latch) = tokio::sync::watch::channel(None);
        let surroundings = Surroundings {
            data_dir: dir.path().to_path_buf(),
            offline: false,
            sync,
            latch,
            view: tokio::sync::watch::channel(SyncView::empty()).1,
            clock: tokio::sync::watch::channel(None).1,
            network: Arc::new(NoNetwork),
        };
        assert!(!surroundings.sync().expect("open").following_degraded);
        latch_tx.send_replace(Some(evidence));
        assert!(surroundings.sync().expect("set").following_degraded);
        drop(latch_tx);
        assert!(
            surroundings.sync().expect("closed").following_degraded,
            "a closed latch watch keeps the evidence"
        );
    }

    /// The node's facts read what chain sync publishes into the node's one
    /// sync sender: `Behind` with its target, then `Synced` with none
    /// (CS-Q2 step 8). Red edit: answer `target: None` always.
    #[test]
    fn the_sync_facts_read_the_published_state_and_its_target() {
        let dir = tempfile::tempdir().expect("temp");
        let (sender, sync) = tokio::sync::watch::channel(SyncState::NoView);
        let (_latch_tx, latch) = tokio::sync::watch::channel(None);
        let surroundings = Surroundings {
            data_dir: dir.path().to_path_buf(),
            offline: false,
            sync,
            latch,
            view: tokio::sync::watch::channel(SyncView::empty()).1,
            clock: tokio::sync::watch::channel(None).1,
            network: Arc::new(NoNetwork),
        };
        let none = surroundings.sync().expect("open");
        assert_eq!(
            (none.target, none.synchronized, none.busy_syncing),
            (None, false, false)
        );
        let target = shekyl_types::ChainCount::from_raw(120);
        sender.send_replace(SyncState::Behind {
            have: shekyl_difficulty::CumulativeDifficulty::from_raw(80),
            best: shekyl_difficulty::CumulativeDifficulty::from_raw(120),
            target,
        });
        let behind = surroundings.sync().expect("open");
        assert_eq!(behind.target, Some(target));
        assert!(behind.busy_syncing && !behind.synchronized);
        sender.send_replace(SyncState::Synced);
        let synced = surroundings.sync().expect("open");
        assert_eq!(
            (synced.target, synced.synchronized, synced.busy_syncing),
            (None, true, false)
        );
        sender.send_replace(SyncState::Behind {
            have: shekyl_difficulty::CumulativeDifficulty::from_raw(80),
            best: shekyl_difficulty::CumulativeDifficulty::from_raw(120),
            target,
        });
        drop(sender);
        let closed = surroundings.sync().expect("open");
        assert_eq!(
            (closed.target, closed.synchronized, closed.busy_syncing),
            (None, false, false),
            "a dropped publisher is no chain"
        );
    }
}

#[cfg(test)]
mod arriving_tests {
    use super::{chain_sync_state, synchronized_and_busy, SyncState};

    /// **A block arriving does not show on the wire** (#2141; Rick
    /// 2026-12-31). A synced node hears of its next block and connects it
    /// (`Synced`, `Arriving`, `Synced`): `synchronized` stays `true`,
    /// `busy_syncing` `false`, the chain-ahead target absent, and the sync
    /// state `synced` throughout, so a wallet reading the daemon is never
    /// told it is syncing between two blocks.
    ///
    /// Red edit: read `Arriving` as `Behind` in `synchronized_and_busy`.
    #[test]
    fn a_block_arriving_reads_as_synced_on_the_wire() {
        for state in [SyncState::Synced, SyncState::Arriving, SyncState::Synced] {
            assert_eq!(synchronized_and_busy(state), (true, false), "{state:?}");
            assert_eq!(
                chain_sync_state(state),
                chain_sync_state(SyncState::Synced),
                "{state:?}"
            );
            assert_eq!(state.chain_ahead(), None, "{state:?}");
        }
    }
}
