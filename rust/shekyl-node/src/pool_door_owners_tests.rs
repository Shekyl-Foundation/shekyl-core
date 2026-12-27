// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A submit during a refill, with each owner held in turn: the pool and
//! the relay never wait on each other (`OW-R4`).
//!
//! The composition is the node's: the pool's owner over an empty chain,
//! [`NodePoolDoor`] as the relay's door, the relay owner with one inbound
//! session over the in-memory loopback, and the submit engine reading the
//! relay's origin rows through the node's own origin hold. The relay is
//! held inside its refill step, at its read of what the pool shows; the
//! pool is held inside an offer's first reading, on its owner's thread.
//! While either is held, the other goes on; once it is let go, the submit
//! has its verdict and the refill request leaves.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use shekyl_chain_rules::harness::fixture;
use shekyl_chain_rules::{AdmissionPolicy, RuleSet, HARNESS_NETWORK_ID};
use shekyl_chain_store::store::{ChainStore, SnapshotView};
use shekyl_daemon_rpc::submit::{OriginHold, SubmitCaller, SubmitEngine};
use shekyl_draw_rng::RelayRng;
use shekyl_levin::PeerlistEntry;
use shekyl_mempool::owner::{
    spawn, Answer, Capacity, Carriage, Facts, FirstReading, OfferReply, Outside, OwnerParts,
    OwnerThread,
};
use shekyl_mempool::Pool;
use shekyl_p2p::InboundCeiling;
use shekyl_p2p_session::harness::{self, Loopback, PaceDriver, Wire};
use shekyl_p2p_session::{
    AdvertisedTip, Asks, ClaimCarrier, Command, CoreSyncData, DialEnd, Direction, Endpoint,
    Established, Intervals, Owners, Parts, PeerOwner, PerConnector, ProbeArrival, ProbeSink,
    SessionConfig, SessionFacts, SessionLayer, SocketId, SyncInbound, SyncOwner, SyncPlace,
    SyncPlaces, Taken,
};
use shekyl_relay::owner::{
    start, ComplementAnswer, Intake, PoolDoor, RefillKey, RelayConfig, RelayHandle, RelayParts,
    SessionDoor, ShownAnswer, Started,
};
use shekyl_relay::{ConnectorId, NodeSync, TxId};
use shekyl_rpc_types::wire::tx::{Rejection, Verdict};
use shekyl_timing_engine::{EngineService, ManualClock, OwnerClass, Tick};
use shekyl_transport_layer::Sockets;
use shekyl_types::archival::SettlementEpochBlocks;
use shekyl_types::{TxHash, UnixSeconds};
use tokio::sync::watch;

use super::NodePoolDoor;
use crate::open_network::facts_origin;

/// How long anything the test waits for may take: a loaded host only
/// slows it. Every wait is bounded, so a red edit fails the test rather
/// than hanging it.
const WAIT: Duration = Duration::from_secs(10);
/// A gate's hold lapses after this, past every wait: a test whose own
/// thread is stuck then ends.
const HELD_AT_MOST: Duration = Duration::from_secs(30);
const NETWORK: [u8; 16] = [7; 16];

/// A gate one side blocks behind until the test opens it.
#[derive(Default)]
struct Gate {
    state: Mutex<GateState>,
    changed: Condvar,
}

#[derive(Default)]
struct GateState {
    closed: bool,
    reached: bool,
}

impl Gate {
    fn close(&self) {
        self.state.lock().expect("gate").closed = true;
    }

    fn open(&self) {
        self.state.lock().expect("gate").closed = false;
        self.changed.notify_all();
    }

    /// Mark the gate reached and block while it is closed.
    fn pass(&self) {
        let mut state = self.state.lock().expect("gate");
        state.reached = true;
        self.changed.notify_all();
        let _passed = self
            .changed
            .wait_timeout_while(state, HELD_AT_MOST, |state| state.closed)
            .expect("gate");
    }

    /// Wait until a side has reached the gate, at most [`WAIT`].
    fn reached(&self) -> bool {
        let state = self.state.lock().expect("gate");
        let (state, _) = self
            .changed
            .wait_timeout_while(state, WAIT, |state| !state.reached)
            .expect("gate");
        state.reached
    }
}

/// The node's pool door, with the relay held inside its refill step: the
/// read of what the pool shows blocks the relay's task at `gate`.
struct HeldRelay {
    door: NodePoolDoor,
    gate: Arc<Gate>,
}

impl PoolDoor for HeldRelay {
    fn session(&self, id: SocketId) -> (SessionDoor, Intake) {
        self.door.session(id)
    }

    fn shown(&self, tx: &TxId) {
        self.door.shown(tx);
    }

    fn complement(&self, known: Vec<TxId>, answer: ComplementAnswer) {
        self.door.complement(known, answer);
    }

    fn shown_then(&self, answer: ShownAnswer) {
        self.gate.pass();
        self.door.shown_then(answer);
    }
}

/// An offer whose first reading, on the pool owner's thread, blocks the
/// owner at `gate`.
struct HeldPool {
    gate: Arc<Gate>,
}

impl OfferReply for HeldPool {
    fn first_reading(&mut self, _reading: &FirstReading<'_, '_>) {
        self.gate.pass();
    }

    fn answered(self: Box<Self>, _answer: Answer, _facts: Option<Facts<'_, '_, '_>>) {}
}

struct Keys;

impl Asks for Keys {
    type Sync = ();
    type Relay = RefillKey;
    type RelayIntake = Intake;
}

/// A peers owner with nothing to say, and chain sync holding each
/// session's places for its life: a place dropped unspent closes it.
#[derive(Default)]
struct Others {
    places: Mutex<HashMap<SocketId, SyncPlaces<()>>>,
}

impl PeerOwner for Others {
    fn disclosure(&self, _connector: ConnectorId) -> Vec<PeerlistEntry> {
        Vec::new()
    }
    fn list_received(&self, _session: &Established, _list: Vec<PeerlistEntry>) {}
}

impl SyncOwner for Others {
    type Ask = ();

    fn claim(&self, _: &Established, _: CoreSyncData, _: ClaimCarrier, _: Taken) {}
    fn message(&self, _: &Established, _: SyncInbound<()>, _: Taken) {}
    fn on_established(&self, session: &Established, places: SyncPlaces<()>) {
        self.places
            .lock()
            .expect("places")
            .insert(session.id(), places);
    }
    fn returned(&self, session: &Established, place: SyncPlace) {
        let mut held = self.places.lock().expect("places");
        let Some(places) = held.get_mut(&session.id()) else {
            return;
        };
        match place {
            SyncPlace::CompactBlock(place, _) => places.compact_blocks.push(place),
            SyncPlace::Bundle(place, ..) => places.bundles.push(place),
        }
    }
    fn on_closed(&self, facts: &SessionFacts, _: DialEnd) {
        let gone = self.places.lock().expect("places").remove(&facts.id);
        drop(gone);
    }
}

impl ProbeSink for Others {
    fn probe_arrived(&self, _arrival: ProbeArrival) {}
}

/// One word for ever: the draws are not what these tests read.
struct FixedDraw(u64);

impl RelayRng for FixedDraw {
    fn next_u64(&mut self) -> u64 {
        self.0
    }
}

fn tip() -> CoreSyncData {
    CoreSyncData {
        current_height: 10,
        cumulative_difficulty: 100,
        cumulative_difficulty_top64: 0,
        top_id: [1; 32],
    }
}

/// The node's owners composed, the node behind until the test turns it.
/// Fields drop in order: the session layer and the relay stop before the
/// pool's owner, and the owner before its files go.
struct Composed {
    layer: SessionLayer<ManualClock>,
    /// Moves the clock to each paced cell's instant, so a message leaves
    /// without the test stepping for it.
    _pace: PaceDriver,
    relay: RelayHandle,
    timing: EngineService<ManualClock>,
    submit: SubmitEngine,
    node_sync: watch::Sender<NodeSync>,
    loopback: Arc<Loopback>,
    owner: OwnerThread,
    relay_gate: Arc<Gate>,
    _tip: watch::Sender<AdvertisedTip>,
    runtime: tokio::runtime::Runtime,
    _dir: tempfile::TempDir,
}

impl Drop for Composed {
    fn drop(&mut self) {
        self.relay_gate.open();
        self.relay.stop();
        self.layer.shutdown();
        self.timing.close();
    }
}

impl Composed {
    fn new() -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("the runtime");
        let dir = tempfile::tempdir().expect("temp");
        let epoch = SettlementEpochBlocks::new(10_000).expect("non-zero");
        let store =
            Arc::new(ChainStore::create(dir.path().join("chain"), epoch).expect("an empty chain"));
        let pool = {
            let snap = store.begin_read().expect("read");
            Pool::empty(&SnapshotView::new(&snap), HARNESS_NETWORK_ID).expect("an empty pool")
        };
        let permits = shekyl_processor_budget::testing::floor_budget();
        let owner = spawn(OwnerParts {
            pool,
            store,
            rules: Arc::new(|_| RuleSet::GENESIS),
            policy: AdmissionPolicy::GENESIS,
            wall: Arc::new(|| UnixSeconds::from_raw(7_200)),
            events: Arc::new(|_| {}),
            source_budget: 4 << 20,
            workers: Capacity::for_budget(&permits),
            budget: permits,
        })
        .expect("the owner starts");
        let clock = ManualClock::new(Tick::new(1_000_000));
        let sockets = Sockets::with_clearnet_gate(None);
        let (loopback, _dialed) = Loopback::new(sockets.clone(), InboundCeiling::Bounded(8));
        let timing = EngineService::start(clock.clone());
        let relay_gate = Arc::new(Gate::default());
        let (node_sync, node_sync_rx) = watch::channel(NodeSync::Unsynchronised);
        let Started { port, handle } = start(RelayParts {
            config: RelayConfig::inherited(vec![ConnectorId::Clearnet], false),
            pool: Arc::new(HeldRelay {
                door: NodePoolDoor::new(owner.doors()),
                gate: Arc::clone(&relay_gate),
            }),
            node_sync: node_sync_rx,
            timing: timing.handle(),
            runtime: runtime.handle().clone(),
            rng: Box::new(FixedDraw(0x5eed)),
            verdict: None,
        })
        .expect("the relay owner starts");
        let others = Arc::new(Others::default());
        let (tip_tx, tip_rx) = watch::channel(AdvertisedTip {
            sync: tip(),
            caps: shekyl_levin::TipCaps::of_empty_sections(),
        });
        let layer = SessionLayer::new(Parts {
            sockets,
            config: SessionConfig {
                network_id: NETWORK,
                handshake_within: PerConnector::both(Duration::from_secs(24 * 3600)),
                intervals: Intervals {
                    timed_sync_min: Duration::from_secs(365 * 24 * 3600),
                    timed_sync_jitter: Duration::from_secs(1),
                },
            },
            owners: Owners::<Keys> {
                peers: others.clone(),
                sync: others.clone(),
                relay: port,
                probes: Some(others),
                sessions: None,
                established: None,
                holds: None,
            },
            connectors: loopback.clone(),
            timing: timing.handle(),
            tip: tip_rx,
            runtime: runtime.handle().clone(),
            rng: Box::new(FixedDraw(0x5eed + 1)),
        });
        let pace = PaceDriver::start(
            layer.clone(),
            clock,
            timing
                .handle()
                .register(OwnerClass::Housekeeping)
                .expect("the pace driver registers"),
        );
        let relay = handle.clone();
        let origins: OriginHold = Arc::new(move |txid: TxHash| facts_origin(&relay, txid));
        Self {
            layer,
            _pace: pace,
            relay: handle,
            timing,
            submit: SubmitEngine::new(HARNESS_NETWORK_ID, Some(origins), None),
            node_sync,
            loopback,
            owner,
            relay_gate,
            _tip: tip_tx,
            runtime,
            _dir: dir,
        }
    }

    /// One inbound session, established at the relay.
    fn inbound(&self) -> Wire {
        let endpoint = Endpoint::Clearnet {
            ip: IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1)),
            port: 40_001,
            direction: Direction::Inbound,
        };
        let (mut wire, channel) = self.loopback.accept(endpoint, true);
        self.layer.adopt(channel);
        wire.inject_blocking(harness::handshake_request(NETWORK, [9; 32], tip()));
        let heard = self.read(&mut wire, "the handshake reply");
        assert!(
            heard.reply && heard.command == Command::Handshake,
            "expected the handshake reply, got {heard:?}"
        );
        let id = wire.id;
        let start = std::time::Instant::now();
        while !self
            .layer
            .board()
            .get(id)
            .is_some_and(|row| row.established())
        {
            assert!(start.elapsed() < WAIT, "the session is established");
            std::thread::sleep(Duration::from_millis(5));
        }
        wire
    }

    fn read(&self, wire: &mut Wire, what: &str) -> harness::Heard {
        self.runtime
            .block_on(async { tokio::time::timeout(WAIT, wire.read()).await })
            .unwrap_or_else(|_| panic!("{what} within {WAIT:?}"))
    }

    /// The node turns synchronised: the relay draws the one session for a
    /// refill and reads what the pool shows.
    fn synchronised(&self) {
        self.node_sync
            .send(NodeSync::Synchronised)
            .expect("the relay listens");
    }

    /// A submit's verdict, at most [`WAIT`] after it is asked for.
    fn verdict(
        &self,
        offered: shekyl_daemon_rpc::submit::Offered,
    ) -> Option<Result<Verdict, shekyl_daemon_rpc::submit::NoVerdict>> {
        self.runtime
            .block_on(async { tokio::time::timeout(WAIT, offered.answered()).await })
            .ok()
    }
}

/// A transaction the submit offers. Phase A takes it, so it reaches the
/// pool's owner, which judges it against the empty chain (its reference
/// block is unknown): the verdict is the pool's, never Phase A's.
fn submitted() -> Vec<u8> {
    let bytes = fixture::spend(fixture::multiple_of_g(51), 2).serialize();
    assert!(
        shekyl_daemon_rpc::submit::parse_submission(&bytes).is_ok(),
        "fixture: Phase A takes the submit, so the pool judges it"
    );
    bytes
}

/// **The relay held in its refill: a submit still has its verdict.** The
/// relay's task is held at its read of what the pool shows, inside the
/// refill step; a submit made then is judged by the pool and named on the
/// call's own task, so its verdict comes while the relay is still held.
/// Once the relay is let go, the refill request leaves.
///
/// Red edit: in `SubmitReply::first_reading`, ask the relay for the origin
/// row and wait for it on the owner's thread (block on `origins(txid)`).
/// The pool's owner then waits on the held relay, and the verdict does not
/// come.
#[test]
fn a_submit_during_a_refill_with_the_relay_held_has_its_verdict() {
    let composed = Composed::new();
    let mut wire = composed.inbound();
    composed.relay_gate.close();
    composed.synchronised();
    assert!(
        composed.relay_gate.reached(),
        "the relay reached its read of the pool"
    );
    let door = composed.owner.outside(Outside::Rpc(1));
    let offered = composed
        .submit
        .offer(&submitted(), SubmitCaller::Owner, &door);
    let verdict = composed.verdict(offered);
    assert!(
        matches!(
            verdict,
            Some(Ok(Verdict::Rejected {
                cause: Rejection::ReferenceUnknown
            }))
        ),
        "the pool's verdict comes while the relay is held: {verdict:?}"
    );
    composed.relay_gate.open();
    let heard = composed.read(&mut wire, "the refill request");
    assert_eq!(heard.command, Command::GetTxpoolComplement);
}

/// **The pool held during a refill: the relay goes on, and the submit
/// completes.** The pool's owner is held inside an offer's first reading.
/// A submit made then waits at the pool; the node turns synchronised and
/// the relay reads what the pool shows, which the held owner cannot
/// answer yet. The relay's task does not wait for it: it answers a
/// question while the pool is held. Once the pool is let go, the submit
/// has its verdict and the refill request leaves.
///
/// Red edit: in `NodePoolDoor::shown_then`, wait on the relay's task for
/// the pool's read (send it through a channel and `recv` it before
/// answering). The relay's task then waits on the held pool, and the
/// question is not answered.
#[test]
fn a_submit_during_a_refill_with_the_pool_held_completes_and_the_relay_goes_on() {
    let composed = Composed::new();
    let mut wire = composed.inbound();
    let pool_gate = Arc::new(Gate::default());
    pool_gate.close();
    let holder = composed.owner.outside(Outside::Rpc(2));
    holder.offer(
        fixture::spend(fixture::multiple_of_g(52), 2),
        Carriage::Broadcast,
        Box::new(HeldPool {
            gate: Arc::clone(&pool_gate),
        }),
    );
    assert!(pool_gate.reached(), "the pool's owner is held");
    let door = composed.owner.outside(Outside::Rpc(1));
    let offered = composed
        .submit
        .offer(&submitted(), SubmitCaller::Owner, &door);
    let verdict = composed.runtime.spawn(offered.answered());
    composed.synchronised();
    assert!(
        composed.relay_gate.reached(),
        "the relay reached its read of the pool"
    );
    let snapshot = composed
        .runtime
        .block_on(async { tokio::time::timeout(WAIT, composed.relay.snapshot()).await });
    assert!(
        matches!(snapshot, Ok(Ok(_))),
        "the relay answers while the pool is held"
    );
    assert!(!verdict.is_finished(), "the submit waits at the held pool");
    pool_gate.open();
    let verdict = composed
        .runtime
        .block_on(async { tokio::time::timeout(WAIT, verdict).await });
    assert!(
        matches!(
            verdict,
            Ok(Ok(Ok(Verdict::Rejected {
                cause: Rejection::ReferenceUnknown
            })))
        ),
        "the pool's verdict comes once the pool is let go: {verdict:?}"
    );
    let heard = composed.read(&mut wire, "the refill request");
    assert_eq!(heard.command, Command::GetTxpoolComplement);
}
