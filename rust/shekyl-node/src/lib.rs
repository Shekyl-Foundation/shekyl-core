// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The daemon's one [`Node`] (`DRS_X_STORE_FLIP.md` DX-Q6, N1).
//!
//! The composition root builds it at start. It owns the chain store, the
//! ingest service, the pool, the one hasher and the budget it takes its
//! permits from, the job board, the socket table and the network. Block arrivals enter the ingest
//! door, and transactions enter this pool. An empty store connects the
//! pinned genesis through the service's door.
//!
//! # Stop
//!
//! [`Node::stop`], which [`Drop`] calls, runs in this order. A second call
//! is a no-op. The composition root stops the RPC before it drops the node.
//!
//! 1. Mining is closed, so its workers park before the board is withdrawn.
//! 2. Chain sync is asked to stop, before the network drops the port it reads.
//! 3. The network stops: connectors, the session layer, the relay, the
//!    dialer, the timing engine and the transport runtime.
//! 4. The process submit doors are uninstalled.
//! 5. The sync owner is joined.
//! 6. The ingest service stops, and the fact slots are cleared.
//! 7. The runtime shuts down, then the miner is drained.
//! 8. The hasher stops ([`shekyl_hasher::Owner::stop`]): every job, loan
//!    and form that borrowed a cache has ended with the steps above, so
//!    the stop waits on none of them. It frees every cache and joins the
//!    builder thread.
//!
//! The hasher has no end of its own to report through [`Node::ended`]: it
//! cannot fail and no input of its can close (`shekyl-hasher` crate docs,
//! *This crate has no end of its own*).
//!
//! # Blocking threads
//!
//! Every blocking task the ingest service runs is one of three kinds, and
//! the runtime has a thread for each one that can be outstanding at once:
//!
//! - **A granted form**: a hashing job that holds its cache and its
//!   permit ([`Hasher::run`](shekyl_hasher::Hasher::run)), or a judged
//!   form that holds a `Chain` permit and no cache
//!   ([`Hasher::hold_permit`](shekyl_hasher::Hasher::hold_permit);
//!   `OWNERSHIP_ROUND.md` `OW-R7`). At most the budget's permits.
//! - **A span's one other task**: a form not yet granted (it waits on its
//!   thread for its permit, and a hashed one for its cache), a claim, a
//!   switch's forming, or a pool step. A span sends its next form only
//!   once the previous one was granted, so it has one of these at a time,
//!   and every span holds a seat: at most the arrival window.
//! - **The tip follower's one**: its pool step, or the template build,
//!   which asks for no job.
//!
//! A granted form holds a thread until it has hashed, so the count must
//! not be one that ungranted forms alone can fill: it is the permits, plus
//! the window, plus one. A local arrival waits for its seat without a
//! thread. The ranker reads its snapshot on one more blocking task,
//! briefly, and is not counted: it waits for nothing.
//!
//! Threads are not busy cores. The work that keeps a core busy holds one
//! of the budget's permits, the pool's proofs included, so at most the
//! permits run at once. The connector is the exception: it is the serial
//! stage every form drains through, one message at a time, and it checks bundle
//! witness signatures and receipts as it connects without a permit
//! (`OWNERSHIP_ROUND.md` `OW-R7`). So a sync runs up to the permits plus
//! one busy threads.
//!
//! # The board
//!
//! The tip follower posts the node's one template on the board
//! (`DRS_X_STORE_FLIP.md` DX-Q3, N2), paying the `mine-address` row's
//! keys, while chain sync's state reads `Synced`: from open on regtest,
//! and on every other network once chain sync's cutover publishes. With no
//! address it posts nothing, and [`Node::posting`] says why. The miner
//! ([`MiningControl`]) hashes what is posted. With `mine = on` the daemon's
//! sequence starts it once, after [`Node::open`] returns, with the
//! `mine-threads` count (`start(None)`); it idles until a job is posted.
//! Off, it starts on `start_mining`. Either way `start_mining` and
//! `stop_mining` act on the running node, and a restart returns to the
//! configuration. Stop withdraws the board.

#![deny(unsafe_code)]
// A guard in an `if let` scrutinee lives through the body under edition
// 2021, so a stop or join there would run with its slot locked (`OW-F12`).
#![deny(clippy::significant_drop_in_scrutinee)]

mod ended;
mod facts;
mod genesis;
mod mining;
mod open_network;
mod p2p_facts;
mod pool_door;
mod producer;
mod shard_view;
mod sync_owner;

pub use ended::NodeEnd;
pub use facts::free_bytes;
pub use mining::{MiningControl, MiningRefused, MiningStatus, PostedJob};
pub use producer::descriptors as fetch_descriptors;
pub use shekyl_archival_fetch_sched::{DescriptorAsk, DescriptorFetch, DescriptorFetched};
pub use shekyl_chain_ingest::service::ServiceEnd;
pub use shekyl_chain_sync::Declaration;
pub use shekyl_chain_sync_runtime::owner::EndCause;
pub use shekyl_p2p::{
    BanTarget, ClearnetPlan, LinkLimits, Network, NetworkPlan, PeerPlan, SupervisorFeeds, TorPlan,
};

// The embargo table's input domain is the consensus cap. Its crate cannot see
// the wire and the wire cannot see it, and this crate links both. A cap that
// moves either way fails the build here: a smaller cap would leave the table
// pricing a count consensus refuses, a larger one a legal count the table
// cannot price. Moving the cap owes a floor session for the new cells
// (`ICD-R5`).
const _: () = assert!(
    shekyl_relay::MAX_TABLE_INPUTS == shekyl_wire::transaction::MAX_FCMP_INPUTS,
    "the embargo table's input domain is not the consensus cap",
);

use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use shekyl_block_template::MinerKeys;
use shekyl_chain_ingest::follower::{JobAsks, JobSeat, MinerFeed, NoJob, Posting};
use shekyl_chain_ingest::service::{
    ArrivalTag, Follow, PoolWiring, Reply, Service, ServiceConfig, ServiceFault,
};
use shekyl_chain_ingest::{ChainRules, Metrics, ProductionPow, SubstrateFault};
pub use shekyl_chain_ingest::{ChainTip, TipChanged};
use shekyl_chain_rules::{AdmissionPolicy, CappedEpoch, GenesisPin, RuleSet};
use shekyl_chain_store::apply_policy::ApplyPolicy;
use shekyl_chain_store::store::{ChainStore, Horizons, OpenProgress, OpenStep, SnapshotView};
use shekyl_chain_sync::{Requesting, SyncState};
use shekyl_daemon_config::sections::{DaemonConfig, Dev};
use shekyl_daemon_rpc::handles::Handles;
use shekyl_daemon_rpc::store_facts::{NodeIdentity, RulesAt, StoreFacts};
use shekyl_hasher::Hasher;
use shekyl_mempool::owner::{Capacity, OwnerParts, OwnerThread, PoolEvent};
use shekyl_mempool::Pool;
use shekyl_miner::{JobBoard, MiningAddress};
use shekyl_processor_budget::Budget;
use shekyl_runtime::{RuntimeBudget, ThreadName};
use shekyl_transport_layer::Sockets;
use shekyl_types::{BlockHeight, UnixSeconds};
use tokio::sync::Notify;

use crate::facts::{
    BansBridge, ChainBridge, DoorBridge, DoorEntry, PoolBridge, StopBridge, Surroundings,
};
use crate::genesis::pinned_genesis;
use crate::pool_door::{Departures, NodePoolDoor};

/// The runtime's blocking threads for `permits` hasher permits and an
/// arrival window of `window` (module docs, "Blocking threads").
fn blocking_threads(permits: NonZeroUsize, window: NonZeroUsize) -> NonZeroUsize {
    permits.saturating_add(window.get()).saturating_add(1)
}

/// The operator's declaration of the node's network (CS-Q2 step 8), from
/// the resolved configuration: `Offline` when both connectors are off,
/// `Closed` when the peer list is closed, `Open` otherwise. Configuration,
/// never the network type (rule 171). Public so the daemon's start can say,
/// before the node opens, that an `Open` node's miner waits for a view
/// (`shekyl-daemon`'s mining notice, DC-F41).
#[must_use]
pub fn declaration(config: &DaemonConfig) -> Declaration {
    if config.offline() {
        Declaration::Offline
    } else if !config.p2p.closed_peers.is_empty() {
        Declaration::Closed
    } else {
        Declaration::Open
    }
}

/// After the service has joined, how long a leftover blocking task may run
/// before the runtime detaches it. The connector has already finished; this
/// bound is only the runtime's, and it is not a protocol constant.
const RUNTIME_SHUTDOWN: Duration = Duration::from_secs(5);

/// How long chain sync's blocking work (a proof or a store read) may run
/// after its owner is told to stop. Not a protocol constant.
const SYNC_OWNER_SHUTDOWN: Duration = Duration::from_secs(5);

/// Why [`Node::open`] refused.
#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    /// The network and its levers do not make a rule schedule.
    #[error("the chain rules refuse this configuration: {0}")]
    Rules(String),
    /// The data directory could not be created.
    #[error("the data directory: {0}")]
    Directory(std::io::Error),
    /// The store or a read of it failed.
    #[error("the chain store: {0}")]
    Store(#[from] shekyl_chain_store::store::StoreError),
    /// A layout-mismatched chain file could not be removed.
    #[error("the chain file could not be removed: {0}")]
    Wipe(std::io::Error),
    /// The chain file was written by a newer release than this binary. It
    /// is left as it is: removing it would destroy the newer node's data.
    #[error(
        "the chain file is layout {found}, newer than this binary's {expected}: this \
         binary is older than the store, so the store was left untouched. Run the release \
         that wrote it, or a newer one"
    )]
    NewerChainLayout {
        /// The layout the file was sealed at.
        found: shekyl_chain_store::codec::SchemaVersion,
        /// The layout this binary writes.
        expected: shekyl_chain_store::codec::SchemaVersion,
    },
    /// The pool's limits could not be read at the chain's tip.
    #[error("the pool's limits could not be read at the tip: {0}")]
    Pool(String),
    /// The pool's owner or one of its proof workers did not start.
    #[error("the pool's owner did not start: {0}")]
    PoolThread(std::io::Error),
    /// The node's runtime did not start.
    #[error("the runtime did not start: {0}")]
    Runtime(#[from] std::io::Error),
    /// The hasher's builder thread did not start.
    #[error("the hasher did not start: {0}")]
    Hasher(std::io::Error),
    /// The pinned genesis did not connect.
    #[error("genesis did not connect: {0}")]
    Genesis(String),
    /// The section caps at the tip did not read: no session may start
    /// without the caps its reader applies (`SO-D12u`).
    #[error("the section caps at the tip did not read: {0}")]
    Caps(String),
    /// The ingest service did not answer at open.
    #[error("the ingest service did not answer: {0}")]
    Service(String),
    /// Chain sync's owner did not start.
    #[error("chain sync did not start: {0}")]
    Sync(String),
    /// The network did not start.
    #[error("the network did not start: {0}")]
    Network(String),
}

/// What [`Node::open`] needs from the composition root, which holds `main`.
pub struct OpenArgs<'a> {
    /// The resolved daemon configuration.
    pub config: &'a DaemonConfig,
    /// The build's version string.
    pub version: String,
    /// The p2p protocol version.
    pub protocol_version: u64,
    /// Whether this build is a release. `get_info` reads this flag.
    pub release_build: bool,
    /// The stop latch. `shekyl-daemon` passes `signals::request_stop`,
    /// because this crate cannot depend on the binary.
    pub request_stop: Arc<dyn Fn() + Send + Sync>,
    /// The network as the configuration resolves it: which connectors
    /// listen and dial, the peer lists, the link limits, the operator's
    /// bans. The node builds the [`Network`] from it after the chain is
    /// open, so the handshake's tip is the chain's.
    pub plan: NetworkPlan,
    /// What the managed-Tor supervisor hears from the network, when Tor
    /// is managed. The daemon makes the supervisor's inbox before the node
    /// opens, so the network's producers publish into it from the start
    /// (`TOR_SUPERVISOR.md` §5).
    pub supervisor: Option<SupervisorFeeds>,
    /// The managed Tor's fetch of a holder's descriptor, which a shard
    /// read asks before it redials after a stall (`SF-D14`). The daemon
    /// gives it under every `tor` setting; the node uses it only when Tor
    /// is managed, and an operator's Tor is never asked
    /// (`ARCHIVAL_SHARD_FETCH.md`, `SF-D14`).
    pub descriptor_fetch: Option<DescriptorFetch>,
    /// Called on the opening thread while the chain store opens, at each
    /// read and write of its file and each mark of a repair: the open's
    /// progress, for a start that reports it to a supervisor (the Windows
    /// service manager's checkpoints). A repair of a file the last stop
    /// did not close reads the whole file three times, so no bound set
    /// beforehand fits it. Called often; it keeps its own pace.
    pub progress: Arc<dyn Fn() + Send + Sync>,
}

struct Slots {
    /// The facts, behind `Arc` so a read clones them and drops this lock
    /// before it runs. The guard covers the swap to absent. A read can
    /// wait (`pow_hash` takes a hasher permit, then hashes) or just take
    /// time, and either one stalls every other chain read if the guard
    /// spans it.
    facts: Arc<Mutex<Option<Arc<StoreFacts>>>>,
    /// The pool's operator door, for the RPC's reads and flush.
    pool: facts::PoolSlot,
    door: Arc<Mutex<Option<DoorEntry>>>,
}

/// The daemon's one node (module docs).
pub struct Node {
    slots: Arc<Slots>,
    /// Chain sync's state, as the follower reads it. The owner is its only
    /// publisher: the node hands it the one sender and keeps this receiver.
    sync: tokio::sync::watch::Receiver<SyncState>,
    /// What the board holds, as the follower last left it.
    posting: tokio::sync::watch::Receiver<Posting>,
    /// The chain's tip, as ingest last published it (`DRS_X_STORE_FLIP.md`
    /// DX-Q2 item 5): the one source the handshake and the notify runner read.
    tips: tokio::sync::watch::Receiver<TipChanged>,
    mining: Arc<MiningControl>,
    /// The `dev-rpc` row: whether the armed test levers are served.
    armed: bool,
    sockets: Sockets,
    /// The network (`P2P_3_REMNANT_CUTOVER_BRIEF.md` §2): the connectors,
    /// the session layer and its owners. Stopped by [`Self::stop`], after
    /// chain sync is asked to stop and before it is joined.
    network: Network,
    handles: Handles,
    service: Mutex<Option<Service<ProductionPow>>>,
    /// The stop owner of the node's one hasher (`RANDOMX_CACHE_ACTOR.md`):
    /// the only owner of a RandomX cache in the process. Stopped last
    /// ([`Self::stop`], step 8).
    hasher: Mutex<Option<shekyl_hasher::Owner>>,
    /// The pool's owner: its thread and its proof workers. It holds the
    /// chain store, so it stops before the store closes ([`Self::stop`]).
    pool_owner: Mutex<Option<OwnerThread>>,
    /// Chain sync's owner (CS-5 §2), the node's for its lifetime. It
    /// publishes into [`Self::sync`] and reads the session layer's port.
    sync_owner: Mutex<Option<sync_owner::Held>>,
    /// The first fatal end of a task this node owns ([`Self::ended`]).
    ended: ended::Reporter,
    runtime: Mutex<Option<shekyl_runtime::Pool>>,
    /// The budget the hasher takes its permits from. The facts-lock test
    /// holds its permits; production does not keep a second copy.
    #[cfg(test)]
    budget: Budget,
}

impl Node {
    /// Check both stores this node opens, read-only, before either is
    /// opened writable.
    ///
    /// A writable redb open rewrites the file's header even when nothing
    /// else in it changes, so a start one store refuses after another was
    /// opened would leave that other one changed. [`open`](Self::open) runs
    /// this first. A daemon runs it before anything of its own is written
    /// (its network marker, its RPC channel), so a start a store refuses on
    /// its file writes nothing. A file the engine must repair first and the
    /// older chain layout the pre-genesis wipe replaces are not refusals:
    /// only their open can act on them, and it writes.
    ///
    /// # Errors
    ///
    /// The refusals [`open`](Self::open) makes on the files themselves:
    /// [`OpenError::NewerChainLayout`], the chain store's other header
    /// refusals ([`OpenError::Store`]); [`OpenError::Rules`] when the
    /// configuration makes no rule schedule.
    pub fn preflight(config: &DaemonConfig) -> Result<(), OpenError> {
        StoreSites::of(config)?.check()
    }

    /// Open the store, start ingest, and connect genesis when the store is empty.
    ///
    /// # Errors
    ///
    /// [`OpenError`]. A failure stops anything this call started.
    pub fn open(args: OpenArgs<'_>) -> Result<Self, OpenError> {
        let stores = StoreSites::of(args.config)?;
        stores.check()?;
        let StoreSites {
            rules,
            horizons,
            genesis,
            chain: store_path,
            ..
        } = stores;
        std::fs::create_dir_all(&args.config.data_dir).map_err(OpenError::Directory)?;
        remove_leftover_pool_file(&args.config.data_dir);
        let store = Arc::new(open_chain(
            &store_path,
            horizons,
            &genesis,
            &store_progress(store_path.clone(), Arc::clone(&args.progress)),
        )?);
        tracing::info!("{}", store_durability_line());
        let parallelism = std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN);
        // The one hasher: the only owner of a RandomX cache in the
        // process. Every consumer below is handed a clone of it, or the
        // boundary over it, and none holds a budget of its own.
        let budget = Budget::new(parallelism);
        let (hasher, hasher_owner) = Hasher::start(budget.clone()).map_err(OpenError::Hasher)?;
        let pow = Arc::new(ProductionPow::new(hasher.clone(), Arc::new(Metrics::new())));
        // Chain sync's header frontier, for the ingest's ranked list. The
        // channel exists before either service starts; neither calls the
        // other.
        let (frontier, frontier_seen) = tokio::sync::watch::channel(None);
        let sync_pow = ProductionPow::clone(&pow);
        // Every id that leaves the pool releases its relay state in the
        // relay owner (`DRS_X_STORE_FLIP.md` §2), once the network is up.
        let departures = Arc::new(Departures::default());
        // Q9: fluff at this tip rebuilds the posted job. Same Notify the
        // follower waits on for parked bodies, and the one the bundle
        // queue's admission fires (the service hands it to the connector).
        let shown = Arc::new(Notify::new());
        let pool_owner = start_pool_owner(&store, rules, &departures, &shown, &budget)?;
        let pool_doors = pool_owner.doors();
        let pool_slot: facts::PoolSlot = Arc::new(Mutex::new(Some(pool_doors.operator())));
        let pool_door: Arc<dyn shekyl_relay::owner::PoolDoor> =
            Arc::new(NodePoolDoor::new(pool_doors.clone()));
        let sockets = Sockets::new();
        // The network, once it starts: the bundle producer's managed route
        // reads it at use, and the producer is seated before the chain
        // service the network's tip watch comes from.
        let network_slot: Arc<OnceLock<Network>> = Arc::new(OnceLock::new());
        let board = Arc::new(JobBoard::new());
        let nettype = args.config.network;
        let declared = declaration(args.config);
        // No view until genesis has connected, so the follower never builds
        // a genesis of its own. The owner, started after genesis connects,
        // publishes the declaration's state at open and every state after.
        let (sync_tx, sync) = tokio::sync::watch::channel(SyncState::NoView);
        let (found, found_inbox) = shekyl_miner::found_blocks();
        let (posting_tx, posting) =
            tokio::sync::watch::channel(Posting::Withdrawn(NoJob::Starting));
        // `dev_block_generate` asks the follower for a job built after its
        // call, and reads the answer with the posting.
        let asks = Arc::new(JobAsks::default());
        let mine_address = args.config.mine.address.as_ref();
        let keys = mine_address.map(|address| MinerKeys {
            spend_public: address.spend,
            x25519_pk: address.x25519,
            ml_kem_ek: address.ml_kem.clone(),
            claim_anchor: address.claim_anchor,
        });
        let miner_address = mine_address
            .map(|address| MiningAddress::decode(&address.text, nettype))
            .transpose()
            .map_err(|refused| OpenError::Rules(format!("the mine-address row: {refused}")))?;
        // Every template draws its `0x0C` commitment from this ring, and the
        // bundle producer files from it (`SO-D12` increment 4c).
        let witness = Arc::new(shekyl_bundle_producer::WitnessRing::new(
            rules.trust().network_id(),
        ));
        let scheduler = producer::scheduler(
            args.config,
            &store,
            rules,
            Arc::clone(&network_slot),
            args.descriptor_fetch,
        );
        let producer = producer::seat(args.config, scheduler.as_ref(), &witness, sync.clone());
        let follow = Follow {
            job: Some(JobSeat {
                board: Arc::clone(&board),
                keys,
                miner: MinerFeed {
                    found: found_inbox,
                    sync: sync.clone(),
                },
                posting: posting_tx,
                asks: Arc::clone(&asks),
                witness: Arc::clone(&witness),
            }),
            pool: Some(PoolWiring {
                node: pool_doors.node(),
            }),
            producer,
            shown: Some(shown),
            // The boundary's own sink, which the sync owner's executor
            // shares: every phase of the per-block profile in one place.
            metrics: Some(Arc::clone(pow.metrics())),
            frontier: Some(frontier_seen),
        };
        let service_config = ServiceConfig::default();
        let runtime = shekyl_runtime::runtime(
            // Permits + window + the follower's one (module docs).
            RuntimeBudget {
                workers: parallelism,
                blocking: blocking_threads(parallelism, service_config.room),
            },
            &ThreadName::new("shekyl-node").expect("the name is static"),
        )?;
        let started = runtime.block_on(async {
            let service = Service::start(Arc::clone(&store), rules, pow, service_config, follow)?;
            if let Err(error) = connect_genesis(&service, nettype).await {
                if let Err(stop) = service.stop().await {
                    tracing::error!("genesis did not connect, and the service stopped on {stop}");
                }
                return Err(error);
            }
            Ok(service)
        });
        let service = match started {
            Ok(service) => service,
            Err(error) => {
                abandon_open(runtime, OpenUnwind::ServiceStopped);
                return Err(error);
            }
        };
        let subscribed: Result<_, ServiceFault<SubstrateFault>> = runtime.block_on(async {
            let tips = service.watch_tip().await?;
            let latch = service.watch_latch().await?;
            Ok((tips, latch))
        });
        let (tips, latch) = match subscribed {
            Ok(pair) => pair,
            Err(error) => {
                abandon_open(
                    runtime,
                    OpenUnwind::StillRunning {
                        service,
                        why: "a connector watch did not open",
                    },
                );
                return Err(OpenError::Service(error.to_string()));
            }
        };
        let seated = match open_network::start(open_network::Parts {
            runtime: &runtime,
            tips: tips.clone(),
            sync: sync.clone(),
            plan: args.plan,
            supervisor: args.supervisor,
            sockets: sockets.clone(),
            relay_door: pool_door,
            departures,
            network_slot,
            store: Arc::clone(&store),
            door: service.door(),
            alarm: service.alarm(),
            latch: latch.clone(),
            sync_pow,
            frontier,
            rules,
            requesting: if args.config.dev.sync {
                Requesting::On
            } else {
                Requesting::Off
            },
            declaration: declared,
            sync_state: sync_tx,
            pool_doors,
            offline: args.config.offline(),
        }) {
            Ok(seated) => seated,
            Err(error) => {
                let why = match &error {
                    OpenError::Sync(_) => "chain sync did not start",
                    _ => "the network did not start",
                };
                abandon_open(runtime, OpenUnwind::StillRunning { service, why });
                return Err(error);
            }
        };
        let open_network::Started {
            network,
            sync_owner,
            stem,
        } = seated;
        let rewinder = service.rewinder();
        let at_open = declared.state_at_open();
        tracing::info!(
            "chain sync's state at open: {at_open:?} (declared {declared:?}); the node posts a template only while it reads Synced"
        );
        let door = service.door();
        let surroundings = Arc::new(Surroundings {
            data_dir: args.config.data_dir.clone(),
            offline: args.config.offline(),
            sync: sync.clone(),
            latch,
            view: sync_owner.view(),
            clock: sync_owner.clock_behind(),
            network: Arc::new(network.clone()),
        });
        let mining =
            Arc::new(MiningControl::new(
                Arc::clone(&board),
                hasher.clone(),
                found,
                mining::Configured {
                    address: miner_address,
                    // A u32 count fits a usize on every target the node builds
                    // for; one that did not would be a row's refusal, not a
                    // silent clamp.
                    threads: args.config.mine.threads.map(|count| {
                        NonZeroUsize::try_from(count).expect("a u32 count fits a usize")
                    }),
                },
                mining::Watched {
                    posting: posting.clone(),
                    asks,
                    tips: tips.clone(),
                },
            ));
        let started_at = facts::unix_now();
        #[cfg(test)]
        let test_budget = budget.clone();
        let facts = StoreFacts::new(
            store,
            store_path.clone(),
            Arc::new(RulesOf(rules)),
            surroundings,
            NodeIdentity {
                nettype,
                release_build: args.release_build,
                version: args.version,
                start_time: started_at,
                protocol_version: args.protocol_version,
            },
            hasher,
        );
        let facts_slot = Arc::new(Mutex::new(Some(Arc::new(facts))));
        let door_slot = Arc::new(Mutex::new(Some(DoorEntry { door, rewinder })));
        let handles = Handles {
            chain: Arc::new(ChainBridge::new(Arc::clone(&facts_slot))),
            pool: Arc::new(PoolBridge::new(Arc::clone(&pool_slot), stem)),
            door: Arc::new(DoorBridge::new(Arc::clone(&door_slot), tips.clone())),
            mining: Arc::clone(&mining) as _,
            bans: Arc::new(BansBridge::new(network.bans().clone())),
            stop: Arc::new(StopBridge::new(Arc::clone(&args.request_stop))),
            p2p: Arc::new(p2p_facts::NodeP2pFacts::new(
                network.clone(),
                args.config.offline(),
                started_at,
            )),
            shard_view: producer::shard_view(scheduler.as_ref(), sync.clone()),
        };
        let slots = Arc::new(Slots {
            facts: facts_slot,
            pool: pool_slot,
            door: door_slot,
        });
        let ended = ended::start(runtime.handle(), sync_owner.ended(), service.ended());
        let node = Self {
            slots,
            sync,
            posting,
            tips,
            mining,
            armed: args.config.dev.rpc,
            sockets,
            network,
            handles,
            service: Mutex::new(Some(service)),
            hasher: Mutex::new(Some(hasher_owner)),
            pool_owner: Mutex::new(Some(pool_owner)),
            ended,
            sync_owner: Mutex::new(Some(sync_owner)),
            runtime: Mutex::new(Some(runtime)),
            #[cfg(test)]
            budget: test_budget,
        };
        Ok(node)
    }

    /// The handles the RPC server carries.
    #[must_use]
    pub fn handles(&self) -> Handles {
        self.handles.clone()
    }

    /// The socket table: the one admission every connector goes through.
    #[must_use]
    pub fn sockets(&self) -> Sockets {
        self.sockets.clone()
    }

    /// The network: what the daemon's Tor supervisor and its stop read.
    #[must_use]
    pub fn network(&self) -> &Network {
        &self.network
    }

    /// What the board holds, and why not when it holds nothing.
    #[must_use]
    pub fn posting(&self) -> tokio::sync::watch::Receiver<Posting> {
        self.posting.clone()
    }

    /// The chain's tip as ingest publishes it: `None` until genesis is
    /// connected, then every connect and every switch. The `notify-block`
    /// runner reads it (DC-Q14).
    #[must_use]
    pub fn tips(&self) -> tokio::sync::watch::Receiver<TipChanged> {
        self.tips.clone()
    }

    /// Chain sync's state, which the follower posts a job on only while it
    /// reads `Synced`. The owner is its only publisher; this is a reader.
    #[must_use]
    pub fn sync(&self) -> tokio::sync::watch::Receiver<SyncState> {
        self.sync.clone()
    }

    /// The first fatal end of a task this node owns, with its cause:
    /// `None` while they all run. Chain sync's owner ending on its own and
    /// the ingest service stopping on a fault are its producers. Either
    /// leaves a node that is up and does nothing, so the daemon stops on
    /// it and exits failed. A task stopped by [`Self::stop`] does not
    /// report. The watch outlives the tasks and the node's stop.
    #[must_use]
    pub fn ended(&self) -> tokio::sync::watch::Receiver<Option<NodeEnd>> {
        self.ended.subscribe()
    }

    /// Ask chain sync to stop before the network is.
    ///
    /// [`Self::stop`] joins the owner afterwards. A second call, and a
    /// call after the owner has been taken, do nothing. The network's stop
    /// drops the port the owner reads, so the ask comes first.
    pub fn request_sync_stop(&self) {
        if let Some(owner) = self
            .sync_owner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            owner.request_stop();
        }
    }

    /// Ask chain sync's owner to publish `state`.
    ///
    /// The owner is still the only publisher. The node's tests use this
    /// on a network with no connectors, which is before the owner accepts
    /// any other input. The runtime enables it from this crate's dev edge
    /// (`publish-for-test`); a shipped build has no such ask.
    #[cfg(test)]
    pub fn publish_sync_for_test(&self, state: SyncState) {
        if let Some(owner) = self
            .sync_owner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            owner.publish_for_test(state);
        }
    }

    /// The node's miner.
    #[must_use]
    pub fn mining(&self) -> Arc<MiningControl> {
        Arc::clone(&self.mining)
    }

    /// Whether the node was started with `dev-rpc`: the switch the armed
    /// test levers are admitted under
    /// (`shekyl_rpc_types::methods::admit_armed`).
    #[must_use]
    pub const fn armed_levers(&self) -> bool {
        self.armed
    }

    /// Stop in the order the module documents. A second call does nothing.
    /// [`Drop`] calls this. The follower withdraws the job board on the way
    /// out.
    ///
    /// # Panics
    ///
    /// In an asynchronous context. Stopping waits: the pool runs the service
    /// stop with `block_on`, then [`shekyl_runtime::Pool::shutdown`] with a
    /// non-zero bound. Tokio refuses either wait where blocking is not
    /// allowed: a task, or any thread that has entered a runtime. [`Drop`]
    /// calls this, so the node must not be dropped from that context
    /// either. Mining control stops the miner; it does not stop or drop
    /// the node.
    pub fn stop(&self) {
        debug_assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "Node::stop waits, and must not run inside a tokio runtime"
        );
        // The miner first: its workers hash on the board this stop withdraws,
        // and a handle may keep mining control alive past the node. The
        // close parks them without the join gate, so it returns before the
        // hash; they hold no store handle, and what they finish now is
        // dropped before it becomes a block. A start that has published
        // its stop flag and not yet its threads is signaled here too, so
        // those threads deliver nothing after this returns. The join takes
        // that gate, so a stop already inside it finishes before the hasher,
        // which is stopped last.
        self.mining.close();
        // Before the network: its stop drops the port chain sync reads,
        // and that close is a failure unless the stop is already asked.
        self.request_sync_stop();
        // The network: sessions closed, owners stopped, the engine and the
        // transport runtime down. The relay owner's last pool reads end
        // here, before the store closes with the service.
        self.network.stop();
        // The submit door holds the store (`Door::admission`); leave it
        // up and `chain.db` stays exclusive after this node has stopped.
        uninstall_process_doors();
        // Chain sync after the RPC's last read (the composition root stops
        // the RPC first) and before the service it offers into.
        // Taken out first: the guard ends with this statement, so the
        // stop below runs with the slot's lock free (`OW-F12`).
        let owner = self
            .sync_owner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(owner) = owner {
            owner.stop(SYNC_OWNER_SHUTDOWN);
        }
        let Some(runtime) = self
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        else {
            return;
        };
        let service = self
            .service
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(service) = service {
            if let Err(error) = runtime.block_on(service.stop()) {
                tracing::error!("the ingest service stopped on a fault: {error}");
            }
        }
        *self
            .slots
            .facts
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        *self
            .slots
            .pool
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        *self
            .slots
            .door
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        // The pool's owner after the service, whose follower asks it to
        // the end, and before the runtime: it holds the store, which
        // closes only once it has stopped.
        let owner = self
            .pool_owner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(owner) = owner {
            owner.stop();
        }
        runtime.shutdown(RUNTIME_SHUTDOWN);
        // The store has closed with the service and the slots: only now
        // wait for the stopped miner's last hashes.
        self.mining.join_drained();
        // The hasher last: every job, loan and form that borrowed a cache
        // has ended above, so this waits on none. It blocks while the
        // builder is joined, where this stop already blocks.
        let hasher = self
            .hasher
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(hasher) = hasher {
            hasher.stop();
        }
    }

    /// What makes the pool's doors, while the node runs: the tests plant
    /// through its node door.
    #[cfg(test)]
    fn pool_doors(&self) -> Option<shekyl_mempool::owner::DoorMaker> {
        self.pool_owner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(OwnerThread::doors)
    }

    /// The budget the hasher takes its permits from. The lock test holds
    /// every permit, so `pow`'s hash waits for one inside its loan with the
    /// slot lock already dropped.
    #[cfg(test)]
    fn budget(&self) -> Budget {
        self.budget.clone()
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop();
    }
}

struct RulesOf(ChainRules);

impl RulesAt for RulesOf {
    fn in_force(&self, height: BlockHeight) -> RuleSet {
        self.0.in_force(height)
    }
}

fn wall_now() -> UnixSeconds {
    UnixSeconds::from_raw(facts::unix_now())
}

fn rules_of(config: &DaemonConfig) -> Result<ChainRules, OpenError> {
    let fixed = config
        .dev
        .difficulty
        .map(|n| std::num::NonZeroU128::new(u128::from(n)).expect("zero is refused at parse"));
    let schedule = schedule_of(&config.dev)?;
    ChainRules::new(config.network, fixed, schedule)
        .map_err(|error| OpenError::Rules(error.to_string()))
}

fn schedule_of(dev: &Dev) -> Result<CappedEpoch, OpenError> {
    // Each omitted lever is the production value. `CappedEpoch::new`
    // is the one check, including a single lever against the other side's
    // production value. `new` of the production pair equals `PRODUCTION`.
    let production = CappedEpoch::PRODUCTION;
    let blocks = dev
        .settlement_epoch_blocks
        .unwrap_or_else(|| production.settlement().blocks().get());
    let cap = dev
        .archival_reorg_depth
        .unwrap_or_else(|| production.reorg_cap().to_raw());
    let epoch = shekyl_chain_rules::SettlementEpochBlocks::new(blocks)
        .ok_or_else(|| OpenError::Rules("the settlement epoch length is zero".to_owned()))?;
    CappedEpoch::new(epoch, shekyl_types::BlockCount::from_raw(cap))
        .map_err(|error| OpenError::Rules(error.to_string()))
}

/// Drop the process-wide door that holds the chain store: the submit
/// engine's. `install_production` pairs with this; a stop or a failed open
/// that already installed must call it, or the next open in this process
/// meets `DatabaseAlreadyOpen`.
fn uninstall_process_doors() {
    shekyl_daemon_rpc::submit::clear_production();
}

/// How far [`Node::open`] got when it fails, so the service is stopped
/// once. Genesis connect stops the service itself before it returns.
enum OpenUnwind {
    /// The service already stopped, or its connector never started.
    ServiceStopped,
    /// The service is still running.
    StillRunning {
        service: Service<ProductionPow>,
        /// Named when that stop itself fails.
        why: &'static str,
    },
}

/// Uninstall the process doors, stop a service that is still running, and
/// shut the runtime down. The log line keeps the step that failed.
fn abandon_open(runtime: shekyl_runtime::Pool, unwind: OpenUnwind) {
    uninstall_process_doors();
    if let OpenUnwind::StillRunning { service, why } = unwind {
        if let Err(stop) = runtime.block_on(service.stop()) {
            tracing::error!("{why}, and the service stopped on {stop}");
        }
    }
    runtime.shutdown(RUNTIME_SHUTDOWN);
}

/// The open progress of the chain store at `path`: a repair's marks and a
/// creation not confirmed durable are logged, and every step is handed to
/// `progress` ([`OpenArgs::progress`]).
fn store_progress(path: std::path::PathBuf, progress: Arc<dyn Fn() + Send + Sync>) -> OpenProgress {
    OpenProgress::to(move |step| {
        match step {
            OpenStep::Repair { done } => tracing::warn!(
                "the chain file was not closed by the last stop; repairing it, which reads the \
                 whole file: {:.0}% done",
                done * 100.0
            ),
            OpenStep::CreateUnconfirmed(why) => {
                shekyl_rpc_channel_server::files::warn_unconfirmed(
                    &path,
                    &why,
                    shekyl_rpc_channel_server::Program::DAEMON,
                );
            }
            OpenStep::Io => {}
        }
        progress();
    })
}

fn open_chain(
    path: &std::path::Path,
    horizons: Horizons,
    genesis: &GenesisPin,
    progress: &OpenProgress,
) -> Result<ChainStore, OpenError> {
    let refused =
        match ChainStore::with_genesis(path, ApplyPolicy::Full, horizons, genesis, progress) {
            Ok(store) => return Ok(store),
            Err(error) => error,
        };
    match chain_refusal(refused) {
        ChainRefusal::Refuse(refusal) => Err(refusal),
        // TEMPORARY, pre-genesis only (FOLLOWUPS, trigger: before mainnet
        // genesis): an older layout is removed so an alpha starts on a fresh
        // store. The permanent policy ships each layout bump with its
        // migration and never deletes (`DAEMON_REDB_STORE.md` §11.1, S3).
        ChainRefusal::OlderLayout { found, expected } => {
            tracing::warn!(
                %found,
                %expected,
                "the chain file's layout is older than this release's layout; removing it and opening a fresh store"
            );
            std::fs::remove_file(path).map_err(OpenError::Wipe)?;
            Ok(ChainStore::with_genesis(
                path,
                ApplyPolicy::Full,
                horizons,
                genesis,
                progress,
            )?)
        }
    }
}

/// What a chain-store refusal is to the node: one it refuses on, or the
/// older layout the pre-genesis wipe replaces. The one split
/// [`open_chain`] and [`StoreSites::check`] share.
enum ChainRefusal {
    /// The node refuses to start.
    Refuse(OpenError),
    /// The file is sealed at an older layout than this release writes.
    OlderLayout {
        /// The layout the file was sealed at.
        found: shekyl_chain_store::codec::SchemaVersion,
        /// The layout this binary writes.
        expected: shekyl_chain_store::codec::SchemaVersion,
    },
}

fn chain_refusal(error: shekyl_chain_store::store::StoreError) -> ChainRefusal {
    use shekyl_chain_store::store::{StoreCannot, StoreError};
    match error {
        StoreError::Cannot(StoreCannot::SchemaVersionMismatch { found, expected })
            if found > expected =>
        {
            ChainRefusal::Refuse(OpenError::NewerChainLayout { found, expected })
        }
        StoreError::Cannot(StoreCannot::SchemaVersionMismatch { found, expected })
            if found < expected =>
        {
            ChainRefusal::OlderLayout { found, expected }
        }
        error => ChainRefusal::Refuse(error.into()),
    }
}

/// Where this node's stores are, and what they are judged against: the
/// configuration's rule schedule, its store horizons and its network's
/// genesis.
struct StoreSites {
    rules: ChainRules,
    horizons: Horizons,
    genesis: GenesisPin,
    directory: std::path::PathBuf,
    chain: std::path::PathBuf,
}

impl StoreSites {
    fn of(config: &DaemonConfig) -> Result<Self, OpenError> {
        let rules = rules_of(config)?;
        let horizons = Horizons::under(&rules.in_force(BlockHeight::ZERO))
            .map_err(|error| OpenError::Rules(format!("the store horizons: {error}")))?;
        Ok(Self {
            rules,
            horizons,
            genesis: genesis_pin_of(rules),
            directory: config.data_dir.clone(),
            chain: config
                .data_dir
                .join(shekyl_daemon_config::marker::CHAIN_STORE_FILE),
        })
    }

    /// The chain store's read-only check ([`Node::preflight`]), then the
    /// directory when the store will be created in it: nothing is written
    /// and no lock outlives the check.
    fn check(&self) -> Result<(), OpenError> {
        let chain_creates =
            match ChainStore::check_with_genesis(&self.chain, self.horizons, &self.genesis) {
                Ok(found) => found.creates(),
                Err(error) => match chain_refusal(error) {
                    ChainRefusal::Refuse(refusal) => return Err(refusal),
                    ChainRefusal::OlderLayout { .. } => true,
                },
            };
        if chain_creates {
            shekyl_daemon_config::lock::Lock::files_creatable(&self.directory)
                .map_err(OpenError::Directory)?;
        }
        Ok(())
    }
}

/// A4: the durability the store opened with, said by the node that opened
/// it. The DRS bench reads this line back (`scripts/bench/drs_artifact.py`
/// `STORE_DURABILITY_RE`): the marker is `Store durability: ` and the first
/// word after it is the policy.
fn store_durability_line() -> String {
    let durability = shekyl_chain_store::store::DURABILITY;
    format!(
        "Store durability: {} (an fsync per commit, DRS-D9; redb Durability::{durability:?})",
        format!("{durability:?}").to_lowercase()
    )
}

/// The store is held to the network's table genesis, every network alike
/// (NI-Q8): the pin `validate` holds block 0 to.
fn genesis_pin_of(rules: ChainRules) -> GenesisPin {
    GenesisPin::for_network(rules.network())
}

/// The file an earlier release kept its pool in. The pool has no file
/// (Rick 2026-11-28): a daemon starts with an empty pool and refills it
/// from a peer.
const LEFTOVER_POOL_FILE: &str = "pool.db";

/// Whether `name` is a file an earlier release's pool store left: the pool
/// file, its creation lock, or an unfinished creation it set aside (which
/// holds what that node's pool held).
fn is_leftover_pool_file(name: &std::ffi::OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    name == LEFTOVER_POOL_FILE
        || name
            .strip_prefix(LEFTOVER_POOL_FILE)
            .is_some_and(|rest| rest == ".creation-lock" || rest.starts_with(".unfinished-"))
}

/// Remove the pool files an earlier release left in `data_dir`, unread.
/// The first start after the upgrade logs each; every later start finds
/// nothing. A removal that fails is logged and the start goes on: nothing
/// reads the files, so they are only space.
fn remove_leftover_pool_file(data_dir: &std::path::Path) {
    let entries = match std::fs::read_dir(data_dir) {
        Ok(entries) => entries,
        Err(error) => {
            tracing::warn!(
                target: "txpool",
                %error,
                "the data directory could not be listed for an earlier release's pool files"
            );
            return;
        }
    };
    for entry in entries.flatten() {
        if !is_leftover_pool_file(&entry.file_name()) {
            continue;
        }
        let path = entry.path();
        match std::fs::remove_file(&path) {
            Ok(()) => tracing::info!(
                target: "txpool",
                path = %path.display(),
                "removed a pool file an earlier release left: the pool is held in memory \
                 only, and refills from a peer"
            ),
            Err(error) => tracing::warn!(
                target: "txpool",
                path = %path.display(),
                %error,
                "a pool file an earlier release left could not be removed; nothing reads it"
            ),
        }
    }
}

/// Start the pool's owner over an empty pool, its limits read at the
/// chain's tip. Its departures reach the relay through `departures`; a
/// change in what it shows wakes the tip follower through `shown`.
fn start_pool_owner(
    store: &Arc<ChainStore>,
    rules: ChainRules,
    departures: &Arc<Departures>,
    shown: &Arc<Notify>,
    budget: &Budget,
) -> Result<OwnerThread, OpenError> {
    let pool = {
        let snap = store.begin_read()?;
        let view = SnapshotView::new(&snap);
        Pool::empty(&view, rules.trust().network())
            .map_err(|error| OpenError::Pool(format!("{error:?}")))?
    };
    let events: shekyl_mempool::owner::EventSink = Arc::new({
        let departures = Arc::clone(departures);
        let shown = Arc::clone(shown);
        move |event| match event {
            PoolEvent::Departed(left) => departures.departed(&left),
            PoolEvent::ShownChanged => shown.notify_one(),
            PoolEvent::Admitted { .. } => {}
        }
    });
    shekyl_mempool::owner::spawn(OwnerParts {
        pool,
        store: Arc::clone(store),
        rules: Arc::new(move |height| rules.in_force(height)),
        policy: AdmissionPolicy::GENESIS,
        wall: Arc::new(wall_now),
        events,
        source_budget: usize::try_from(shekyl_levin::CAP_NEW_TRANSACTIONS)
            .expect("one message's cap fits a usize"),
        workers: Capacity::for_budget(budget),
        budget: budget.clone(),
    })
    .map_err(OpenError::PoolThread)
}

async fn connect_genesis(
    service: &Service<ProductionPow>,
    network: shekyl_daemon_config::Network,
) -> Result<(), OpenError> {
    // A restart already holds genesis (or a longer chain). `AlreadyHeld` is
    // that case. An empty store connects it.
    let (block, hash) = pinned_genesis(network)?;
    let tagged = service
        .door()
        .offer_local(ArrivalTag(0), block.serialize(), Vec::new())
        .await
        .map_err(|error| OpenError::Genesis(format!("the door refused genesis: {error:?}")))?;
    match tagged.reply {
        Reply::Connected {
            hash: connected, ..
        } if connected == hash => Ok(()),
        Reply::AlreadyHeld => Ok(()),
        other => Err(OpenError::Genesis(format!("{other:?}"))),
    }
}

#[cfg(test)]
mod tests;
