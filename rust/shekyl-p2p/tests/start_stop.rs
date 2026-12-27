// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The composition starts and stops: offline, and with a clearnet listener
//! that accepts a connection. Twice in one process, since the link gate
//! and the ban-timer generation are process-wide. And with Tor off, a
//! clearnet handshake reaches the session layer and is answered: each
//! connector adopts on its own accept task.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use shekyl_p2p::{
    Admit, BanSpan, BanTarget, Charged, ClaimCarrier, ClearnetPlan, Complement, ComplementAnswer,
    CoreSyncData, DialEnd, Established, Intake, LinkLimits, LinkTally, Network, NetworkParts,
    NetworkPlan, NodeSync, OriginVerdict, PathFact, PeerPlan, PerConnector, PoolDoor, ProbeArrival,
    ProbeSink, SessionDoor, SessionFacts, SessionIntake, ShownAnswer, SocketId, Sockets,
    SupervisorFeeds, SyncInbound, SyncOwner, SyncPlace, SyncPlaces, Taken, TorPlan, TxId,
};
use shekyl_p2p_session::harness::{handshake_request, Reassembly};
use shekyl_p2p_session::Command;
use shekyl_p2p_transport::Initiator;
use shekyl_transport_layer::spans::CLEARNET_GAP_WITHIN_NANOS;
use tokio::sync::watch;

/// A sync owner that asks nothing and holds its places on each session
/// until it closes: a place dropped on a live session closes it.
#[derive(Default)]
struct NoSync {
    places: Mutex<HashMap<SocketId, SyncPlaces<()>>>,
}

impl SyncOwner for NoSync {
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

/// The node's synchronised watch, held for the process as the node holds
/// it: the relay actor ends when its sender drops, and with it every
/// session it held places on.
static NODE_SYNC: std::sync::LazyLock<watch::Sender<NodeSync>> =
    std::sync::LazyLock::new(|| watch::channel(NodeSync::Unsynchronised).0);

struct EmptyPool;

impl PoolDoor for EmptyPool {
    fn session(&self, _: SocketId) -> (SessionDoor, Intake) {
        (SessionDoor::new(()), Arc::new(EmptyPool))
    }
    fn shown(&self, _: &TxId) {}
    fn complement(&self, _: Vec<TxId>, answer: ComplementAnswer) {
        answer(Box::new(|| -> Complement { Box::new(std::iter::empty()) }));
    }
    fn shown_then(&self, answer: ShownAnswer) {
        answer(Box::new(Vec::new));
    }
}

impl SessionIntake for EmptyPool {
    fn take(&self, _: &[u8]) -> Result<Box<dyn Charged>, Admit> {
        Err(Admit::RefusedForm)
    }
}

fn plan(dir: &std::path::Path, clearnet: Option<ClearnetPlan>) -> NetworkPlan {
    NetworkPlan {
        network_id: [7; 16],
        seeds: None,
        allow_local: true,
        reserved_descriptors: 8,
        limits: LinkLimits {
            upload: None,
            download: None,
        },
        relay_noise: false,
        clearnet,
        tor: TorPlan::None,
        peers: PeerPlan {
            address_file: dir.join("p2pstate.bin"),
            operator: Vec::new(),
            exclusive: Vec::new(),
            disclose_early: false,
        },
        bans: Vec::new(),
    }
}

fn parts(plan: NetworkPlan) -> NetworkParts<()> {
    let node_sync = NODE_SYNC.subscribe();
    let (_, tip) = watch::channel(shekyl_p2p_session::AdvertisedTip {
        sync: CoreSyncData {
            current_height: 1,
            cumulative_difficulty: 1,
            cumulative_difficulty_top64: 0,
            top_id: [1; 32],
        },
        caps: shekyl_levin::TipCaps::of_empty_sections(),
    });
    NetworkParts {
        plan,
        sockets: Sockets::new(),
        sync: Arc::new(NoSync::default()),
        pool: Arc::new(EmptyPool),
        node_sync,
        tip,
        supervisor: None,
    }
}

#[test]
fn offline_starts_and_stops() {
    let dir = tempfile::tempdir().expect("tempdir");
    let network = Network::start(parts(plan(dir.path(), None))).expect("starts");
    assert!(network.listening().clearnet.is_empty());
    assert_eq!(network.listening().tor_forward, None);
    assert!(network.board().is_empty());
    assert_eq!(network.session_counts(), (0, 0));
    network.stop();
    network.stop();
}

/// What the supervisor hears, recorded.
#[derive(Default)]
struct Heard {
    tallies: Mutex<Vec<LinkTally>>,
    facts: Mutex<Vec<PathFact>>,
    verdicts: Mutex<Vec<OriginVerdict>>,
    sessions: Mutex<Vec<PerConnector<u32>>>,
}

impl ProbeSink for Heard {
    fn probe_arrived(&self, _: ProbeArrival) {}
}

/// **The feeds reach the supervisor at start** (`TOR_SUPERVISOR.md` §5).
/// Each producer the network starts publishes its value at start into the
/// feed it was handed: the dial tally, the relay's verdict, the sessions
/// each connector holds. Dropping any one wiring in `Network::start`
/// leaves its list empty.
#[test]
fn the_supervisor_feeds_hear_each_value_at_start() {
    let dir = tempfile::tempdir().expect("tempdir");
    let heard = Arc::new(Heard::default());
    let mut parts = parts(plan(dir.path(), None));
    parts.supervisor = Some(SupervisorFeeds {
        tally: {
            let heard = Arc::clone(&heard);
            Arc::new(move |tally| heard.tallies.lock().expect("tallies").push(tally))
        },
        path: {
            let heard = Arc::clone(&heard);
            Arc::new(move |fact| heard.facts.lock().expect("facts").push(fact))
        },
        reading_wait: Duration::from_secs(60),
        probes: Arc::clone(&heard) as Arc<dyn ProbeSink>,
        verdict: {
            let heard = Arc::clone(&heard);
            Arc::new(move |verdict| heard.verdicts.lock().expect("verdicts").push(verdict))
        },
        sessions: {
            let heard = Arc::clone(&heard);
            Arc::new(move |held| heard.sessions.lock().expect("sessions").push(held))
        },
    });
    let network = Network::start(parts).expect("starts");
    assert_eq!(
        *heard.tallies.lock().expect("tallies"),
        vec![LinkTally::default()]
    );
    assert!(
        heard.facts.lock().expect("facts").is_empty(),
        "no onion-path fact before any Tor session or dial"
    );
    assert_eq!(
        *heard.verdicts.lock().expect("verdicts"),
        vec![OriginVerdict::Absent]
    );
    assert_eq!(
        *heard.sessions.lock().expect("sessions"),
        vec![PerConnector::both(0)]
    );
    network.stop();
}

#[test]
fn clearnet_binds_accepts_and_stops_twice_in_one_process() {
    for round in 0..2 {
        let dir = tempfile::tempdir().expect("tempdir");
        let clearnet = ClearnetPlan {
            listen: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
            proxy: None,
            own: Vec::new(),
        };
        let network = Network::start(parts(plan(dir.path(), Some(clearnet)))).expect("starts");
        let bound = network.listening().clearnet[0];
        assert_ne!(bound.port(), 0, "round {round}: the listener is bound");
        // A connection is accepted; with no handshake it is a socket, not
        // a session.
        let stream = TcpStream::connect_timeout(&bound, Duration::from_secs(5))
            .expect("the listener accepts");
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(network.session_counts(), (0, 0));
        assert!(network
            .bans()
            .ban(BanTarget::Host(bound.ip()), BanSpan::Permanent));
        assert!(network.bans().is_banned(bound.ip()));
        assert!(network.bans().lift(BanTarget::Host(bound.ip())));
        drop(stream);
        network.stop();
        assert!(
            TcpStream::connect_timeout(&bound, Duration::from_millis(500)).is_err(),
            "round {round}: the listener is gone after stop"
        );
    }
}

/// With Tor off there is no Tor accept task. A clearnet handshake must
/// still be adopted and answered: each connector publishes into the session
/// layer on its own task. (Found 2026-11-05 by the black-box walk: one pump
/// retired on the first closed channel, and every clearnet admission on a
/// Tor-off node ended as the node's own failure.)
#[test]
fn a_clearnet_handshake_is_answered_with_tor_off() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clearnet = ClearnetPlan {
        listen: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
        proxy: None,
        own: Vec::new(),
    };
    let network = Network::start(parts(plan(dir.path(), Some(clearnet)))).expect("starts");
    let bound = network.listening().clearnet[0];
    let mut stream =
        TcpStream::connect_timeout(&bound, Duration::from_secs(5)).expect("the listener accepts");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    // The clearnet channel first: a clearnet session is always Noise.
    let id = [7; 16];
    let (mut send, mut recv) = Initiator::open(&mut stream, &id).expect("the channel");
    let request = handshake_request(
        id,
        [0x5c; 32],
        CoreSyncData {
            current_height: 1,
            cumulative_difficulty: 1,
            cumulative_difficulty_top64: 0,
            top_id: [1; 32],
        },
    );
    let sealed = send.seal(&request).expect("the handshake seals");
    stream.write_all(&sealed).expect("the handshake is written");
    let mut reader = Reassembly::default();
    let mut wire = Vec::new();
    let mut buf = vec![0u8; 65536];
    let answered = loop {
        match reader.try_next() {
            Ok(Some(heard)) if heard.command == Command::Handshake && heard.reply => break true,
            Ok(Some(other)) => {
                panic!("the first message back must be the 1001 reply: {other:?}")
            }
            Ok(None) => {}
            Err(e) => panic!("the reply did not frame: {e}"),
        }
        match recv.take_one(&mut wire) {
            Ok(Some(plain)) => {
                reader.feed(&plain);
                continue;
            }
            Ok(None) => {}
            Err(e) => panic!("the record did not open: {e:?}"),
        }
        match stream.read(&mut buf) {
            Ok(0) => break false,
            Ok(n) => wire.extend_from_slice(&buf[..n]),
            Err(e) => panic!("the peer's read ended: {e}"),
        }
    };
    assert!(
        answered,
        "the handshake must be answered: the connection was closed instead"
    );
    // The session layer writes the response before it marks the session
    // established, so no owner's first message can precede it; the board
    // can therefore trail the bytes this peer has just read. Wait for the
    // board, bounded: a session that closed instead never shows.
    let by = Instant::now() + Duration::from_secs(5);
    while network.session_counts() != (0, 1) && Instant::now() < by {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        network.session_counts(),
        (0, 1),
        "one inbound session is established"
    );
    // The connector's handshake gap ended at the peer's whole handshake
    // message, so the session outlives the gap. (Found 2026-12-22 by the
    // live black-box walk: the gap still waited for the frame of the
    // framing before cells, and closed every session at its end.)
    //
    // Red edit: never store the connector's `frame` flag
    // (`shekyl-clearnet/src/drive.rs`, `read_half`). The session is gone.
    std::thread::sleep(
        Duration::from_nanos(CLEARNET_GAP_WITHIN_NANOS) + Duration::from_millis(500),
    );
    assert_eq!(
        network.session_counts(),
        (0, 1),
        "the session must outlive the connector's handshake gap"
    );
    drop(stream);
    network.stop();
}
