// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A simulated peer for the regtest walks: the adversary, or the
//! network around the origin, lives here and not in the daemon (Rick,
//! 2026-10-29: "the adversary belongs in the test; the code under test is
//! the origin"). The link layer's cells over loopback TCP inside the Noise
//! channel, the clearnet every daemon speaks.
//!
//! A peer answers the handshake and every timed sync, records each
//! transaction notice it receives, a fluff (2002) or a stem (2019), and
//! forwards nothing: a stem sent to it is swallowed. A test can also make it send a
//! transaction on its own session. It listens (the daemon dials it, so it
//! can take an outbound stem slot) or dials the daemon. It records each
//! pool refill request (`NOTIFY_GET_TXPOOL_COMPLEMENT`) and answers one
//! only when the test hands it the reply, so a test can read the node
//! between the request and the answer.
//!
//! For the live flood (`regtest_e2e_flood.rs`) a peer can also dial from
//! its own loopback host, claim a chain ahead of the node's (and answer
//! nothing that claim draws, so the node stays behind), time a timed sync
//! it sends, and send one batch again and again as fast as the daemon
//! reads.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use shekyl_levin::{
    BasicNodeData, Command, CoreSyncData, HandshakeRequest, HandshakeResponse, NewTransactions,
    PortableMap, ResponseTxpoolComplement, StemTransaction, TimedSyncRequest, TimedSyncResponse,
};
use shekyl_p2p_session::harness::{notice, reply, Reassembly};
use shekyl_p2p_transport::{Initiator, RecvHalf, Responder, SendHalf};

/// How long the channel's handshake may take on a loaded host.
const CHANNEL_OPEN_WAIT: Duration = Duration::from_secs(10);
/// How long one read waits, so the session loop sees its outbox and stop.
const SESSION_READ_WAIT: Duration = Duration::from_millis(200);
/// How long one read waits on a flooding peer's session, which sends its
/// batch again on every turn of the loop.
const FLOOD_READ_WAIT: Duration = Duration::from_millis(1);
/// How long a write may wait. A session's is the harness's ordinary bound.
const SESSION_WRITE_WAIT: Duration = Duration::from_secs(10);
/// How long a flooding peer's write may wait. Its write blocks by design:
/// the daemon reads one frame per permit, and while synchronised holds the
/// permit until the pool's owner has answered the whole batch, which takes
/// about 16 s on the floor device under the walk's flood (2026-12-03).
/// Far longer, so the rig never gives up the flood the daemon is pacing.
const FLOOD_WRITE_WAIT: Duration = Duration::from_secs(120);

/// One transaction notice the peer received.
#[derive(Debug, Clone)]
pub(super) struct Heard {
    /// When it arrived.
    pub(super) at: Instant,
    /// Whether it was a fluff notice (2002). `false` is a stem notice
    /// (2019).
    pub(super) fluff: bool,
    /// The transaction blobs.
    pub(super) txs: Vec<Vec<u8>>,
}

/// A running simulated peer.
pub(super) struct TestPeer {
    /// Where it listens, for a listening peer.
    pub(super) addr: SocketAddrV4,
    heard: Arc<Mutex<Vec<Heard>>>,
    refill_asks: Arc<Mutex<Vec<Instant>>>,
    live: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    handshake: Arc<Mutex<Option<Duration>>>,
    timed_syncs: Arc<Mutex<Vec<Duration>>>,
    flooded: Arc<AtomicU64>,
    ended: Arc<Mutex<Option<Ended>>>,
    send: Sender<Out>,
    thread: Option<std::thread::JoinHandle<()>>,
}

/// What a test hands a peer's session to send.
enum Out {
    /// A frame, as it is.
    Frame(Vec<u8>),
    /// The answer to the open pool refill request, as its payload.
    Refill(Vec<u8>),
    /// A timed sync, timed from its write to its answer.
    TimedSync,
}

/// What a dialing peer says of its chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Claim {
    /// Regtest's genesis and nothing on it: the daemon never asks it for
    /// blocks and reads itself synchronized.
    Genesis,
    /// A chain far ahead of any the node holds. The node asks for it and
    /// the peer never answers, so the node stays behind while the session
    /// lasts.
    Ahead,
}

/// How a dialing peer behaves (`TestPeer::dial_with`).
pub(super) struct Dial {
    /// The loopback host it dials from: the daemon's accept attributes a
    /// session to its host, so peers that must not share one bind their
    /// own.
    pub(super) from: Ipv4Addr,
    pub(super) claim: Claim,
    /// A fluff notice's payload the session sends again, as a new notice,
    /// on every turn of its loop, as fast as the daemon reads.
    pub(super) flood: Option<Vec<u8>>,
}

impl TestPeer {
    /// Listen on a free port of loopback address `host` and serve the first
    /// connection. The daemon dials no host it already holds a session
    /// with, so two listening peers take two loopback hosts (`127.0.0.1`,
    /// `127.0.0.2`).
    pub(super) fn listen(host: Ipv4Addr) -> Self {
        let listener = TcpListener::bind(SocketAddrV4::new(host, 0)).expect("bind a test peer");
        let port = listener.local_addr().expect("local addr").port();
        let addr = SocketAddrV4::new(host, port);
        let shared = Shared::new();
        let worker = shared.clone();
        let (send, outbox) = channel();
        // Every connection is served in turn, not only the first: the
        // daemon's dialer confirms an address with one session it closes,
        // then dials again to keep one.
        let thread = std::thread::spawn(move || {
            listener
                .set_nonblocking(true)
                .expect("a non-blocking listener");
            while !worker.stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        stream.set_nonblocking(false).expect("a blocking session");
                        serve(stream, &worker, &outbox, false);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    Err(_) => return,
                }
            }
        });
        shared.into_peer(addr, send, thread)
    }

    /// Dial the daemon's P2P port and serve the session.
    pub(super) fn dial(daemon_p2p: u16) -> Self {
        Self::dial_with(
            daemon_p2p,
            Dial {
                from: Ipv4Addr::LOCALHOST,
                claim: Claim::Genesis,
                flood: None,
            },
        )
    }

    /// Dial the daemon's P2P port as `dial` says and serve the session.
    pub(super) fn dial_with(daemon_p2p: u16, dial: Dial) -> Self {
        let shared = Shared::new();
        let worker = shared.clone();
        let (send, outbox) = channel();
        let thread = std::thread::spawn(move || {
            let connected = Instant::now();
            let Ok(stream) = connect_from(dial.from, daemon_p2p) else {
                return;
            };
            let ended = session(
                stream,
                &worker,
                &outbox,
                Session {
                    initiate: true,
                    claim: dial.claim,
                    flood: dial.flood,
                    connected,
                },
            );
            worker.end(ended);
        });
        shared.into_peer(SocketAddrV4::new(dial.from, 0), send, thread)
    }

    /// Whether a session is up now: its handshake was answered and the
    /// daemon has not closed it. A confirming dial the daemon closes at once
    /// leaves this false.
    pub(super) fn live(&self) -> bool {
        self.live.load(Ordering::SeqCst)
    }

    /// From a dialing peer's connect to the daemon's answer to its
    /// handshake, once answered.
    pub(super) fn handshake(&self) -> Option<Duration> {
        *self
            .handshake
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Send a timed sync; its round trip joins [`Self::timed_syncs`] when
    /// the daemon answers.
    pub(super) fn ask_timed_sync(&self) {
        self.send
            .send(Out::TimedSync)
            .expect("the peer's session is running");
    }

    /// Each timed sync's round trip, from its write to its answer.
    pub(super) fn timed_syncs(&self) -> Vec<Duration> {
        self.timed_syncs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// How many times a flooding peer has sent its batch.
    pub(super) fn flooded(&self) -> u64 {
        self.flooded.load(Ordering::Relaxed)
    }

    /// Why the session ended, if it has.
    pub(super) fn ended(&self) -> Option<Ended> {
        *self
            .ended
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Everything heard so far.
    pub(super) fn heard(&self) -> Vec<Heard> {
        self.heard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// When each pool refill request arrived, in order.
    pub(super) fn refill_asks(&self) -> Vec<Instant> {
        self.refill_asks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Answer the open refill request on this peer's session with `txs`,
    /// the last batch.
    pub(super) fn answer_refill(&self, txs: Vec<Vec<u8>>) {
        let body = ResponseTxpoolComplement { txs, more: false }
            .store()
            .expect("encode a refill answer");
        self.send
            .send(Out::Refill(body))
            .expect("the peer's session is running");
    }

    /// Send `blob` to the daemon on this peer's own session, as a fluff.
    pub(super) fn fluff(&self, blob: &[u8]) {
        let body = NewTransactions {
            txs: vec![blob.to_vec()],
            padding: Vec::new(),
        }
        .store()
        .expect("encode a transaction notify");
        self.send
            .send(Out::Frame(notice(Command::NewTransactions, &body)))
            .expect("the peer's session is running");
    }
}

impl Drop for TestPeer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            drop(thread.join());
        }
    }
}

#[derive(Clone)]
struct Shared {
    heard: Arc<Mutex<Vec<Heard>>>,
    refill_asks: Arc<Mutex<Vec<Instant>>>,
    live: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    /// From the socket's connect to the handshake's answer, once answered.
    handshake: Arc<Mutex<Option<Duration>>>,
    /// Each timed sync this peer sent, from its write to its answer.
    timed_syncs: Arc<Mutex<Vec<Duration>>>,
    /// How many times a flooding peer has sent its batch.
    flooded: Arc<AtomicU64>,
    /// Why the session ended, once it has.
    ended: Arc<Mutex<Option<Ended>>>,
}

/// Why a peer's session ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Ended {
    /// The channel's handshake did not complete.
    ChannelNotOpened,
    /// A write failed or waited past its bound: the peer gave up.
    WriteFailed,
    /// The daemon closed the socket.
    ClosedByDaemon,
    /// A read failed.
    ReadFailed,
    /// A channel record did not open: decrypt, length, or state. The bytes
    /// never became a message this peer could refuse as malformed.
    Record,
    /// The daemon sent what this peer could not read.
    Malformed,
    /// The test stopped the peer.
    Stopped,
}

impl Shared {
    fn new() -> Self {
        Self {
            heard: Arc::new(Mutex::new(Vec::new())),
            refill_asks: Arc::new(Mutex::new(Vec::new())),
            live: Arc::new(AtomicBool::new(false)),
            stop: Arc::new(AtomicBool::new(false)),
            handshake: Arc::new(Mutex::new(None)),
            timed_syncs: Arc::new(Mutex::new(Vec::new())),
            flooded: Arc::new(AtomicU64::new(0)),
            ended: Arc::new(Mutex::new(None)),
        }
    }

    /// The session ended for `why`.
    fn end(&self, why: Ended) {
        *self
            .ended
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(why);
        self.live.store(false, Ordering::SeqCst);
    }

    fn into_peer(
        self,
        addr: SocketAddrV4,
        send: Sender<Out>,
        thread: std::thread::JoinHandle<()>,
    ) -> TestPeer {
        TestPeer {
            addr,
            heard: self.heard,
            refill_asks: self.refill_asks,
            live: self.live,
            stop: self.stop,
            handshake: self.handshake,
            timed_syncs: self.timed_syncs,
            flooded: self.flooded,
            ended: self.ended,
            send,
            thread: Some(thread),
        }
    }
}

/// The regtest network id the daemon checks on every handshake.
fn network_id() -> [u8; 16] {
    shekyl_p2p_transport::network_id_from_genesis(&shekyl_rpc_types::genesis_hash_for(
        shekyl_rpc_types::Network::Regtest,
    ))
}

/// What this peer says of its chain (`Claim`).
fn sync_data(claim: Claim) -> CoreSyncData {
    match claim {
        Claim::Genesis => CoreSyncData {
            current_height: 1,
            cumulative_difficulty: 1,
            cumulative_difficulty_top64: 0,
            top_id: shekyl_rpc_types::genesis_hash_for(shekyl_rpc_types::Network::Regtest),
        },
        Claim::Ahead => CoreSyncData {
            current_height: 1 << 20,
            cumulative_difficulty: u64::MAX,
            cumulative_difficulty_top64: 1,
            top_id: [0xa5; 32],
        },
    }
}

/// Connect to `127.0.0.1:port` from `source`. `socket2` binds before it
/// connects, which `std` cannot; the daemon's accept attributes the
/// session to that host.
fn connect_from(source: Ipv4Addr, port: u16) -> std::io::Result<TcpStream> {
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
    socket.bind(&std::net::SocketAddr::from((source, 0)).into())?;
    socket.connect(&std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, port)).into())?;
    Ok(socket.into())
}

/// How a session runs: who opens the handshake, what it claims, what it
/// floods, and when its socket connected.
struct Session {
    initiate: bool,
    claim: Claim,
    flood: Option<Vec<u8>>,
    connected: Instant,
}

fn serve(stream: TcpStream, shared: &Shared, outbox: &Receiver<Out>, initiate: bool) {
    let ended = session(
        stream,
        shared,
        outbox,
        Session {
            initiate,
            claim: Claim::Genesis,
            flood: None,
            connected: Instant::now(),
        },
    );
    shared.end(ended);
}

/// The peer's socket with its open channel.
struct Link {
    sock: TcpStream,
    seal: SendHalf,
    open: RecvHalf,
    /// Ciphertext read and not yet opened.
    pending: Vec<u8>,
}

impl Link {
    /// Run this side's half of the handshake: the dialer initiates.
    fn open(mut sock: TcpStream, initiate: bool) -> Option<Self> {
        let id = network_id();
        let (seal, open) = if initiate {
            Initiator::open(&mut sock, &id).ok()?
        } else {
            Responder::accept(&mut sock, &id).ok()?
        };
        Some(Self {
            sock,
            seal,
            open,
            pending: Vec::new(),
        })
    }

    /// Seal `plain` and write it. `false` ends the session.
    fn send(&mut self, plain: &[u8]) -> bool {
        match self.seal.seal(plain) {
            Ok(wire) => self.sock.write_all(&wire).is_ok(),
            Err(_) => false,
        }
    }

    /// The next whole record's plaintext, `None` when none has arrived.
    fn next_record(&mut self) -> Result<Option<Vec<u8>>, shekyl_p2p_transport::RecordError> {
        self.open.take_one(&mut self.pending)
    }
}

fn session(stream: TcpStream, shared: &Shared, outbox: &Receiver<Out>, how: Session) -> Ended {
    let Session {
        initiate,
        claim,
        flood,
        connected,
    } = how;
    drop(stream.set_read_timeout(Some(CHANNEL_OPEN_WAIT)));
    drop(stream.set_write_timeout(Some(if flood.is_some() {
        FLOOD_WRITE_WAIT
    } else {
        SESSION_WRITE_WAIT
    })));
    drop(stream.set_nodelay(true));
    let Some(mut s) = Link::open(stream, initiate) else {
        return Ended::ChannelNotOpened;
    };
    drop(s.sock.set_read_timeout(Some(if flood.is_some() {
        FLOOD_READ_WAIT
    } else {
        SESSION_READ_WAIT
    })));
    let mut timed_sync_sent: Option<Instant> = None;
    if initiate {
        let request = HandshakeRequest {
            node_data: BasicNodeData {
                network_id: network_id(),
            },
            payload_data: sync_data(claim),
            nonce: [0x5e; 32],
        }
        .store()
        .expect("encode a handshake");
        if !s.send(&notice(Command::Handshake, &request)) {
            return Ended::WriteFailed;
        }
    }
    // The daemon's cells, put back together by id. The peer judges nothing:
    // no cap, no request table, no deadline.
    let mut reader = Reassembly::default();
    // The id of the daemon's pool refill request this peer has not answered.
    let mut refill_open: Option<u32> = None;
    let mut buf = vec![0u8; 65_536];
    while !shared.stop.load(Ordering::Relaxed) {
        while let Ok(out) = outbox.try_recv() {
            let frame = match out {
                Out::Frame(frame) => frame,
                Out::Refill(body) => {
                    let asked = refill_open
                        .take()
                        .expect("a refill answer answers an open refill request");
                    reply(asked, Command::ResponseTxpoolComplement, &body)
                }
                Out::TimedSync => {
                    timed_sync_sent = Some(Instant::now());
                    notice(
                        Command::TimedSync,
                        &TimedSyncRequest {
                            payload_data: sync_data(claim),
                        }
                        .store()
                        .expect("encode a timed sync"),
                    )
                }
            };
            if !s.send(&frame) {
                return Ended::WriteFailed;
            }
        }
        if let Some(body) = &flood {
            if shared.live.load(Ordering::SeqCst) {
                if !s.send(&notice(Command::NewTransactions, body)) {
                    return Ended::WriteFailed;
                }
                shared.flooded.fetch_add(1, Ordering::Relaxed);
            }
        }
        loop {
            let heard = match reader.try_next() {
                Ok(Some(heard)) => heard,
                Ok(None) => break,
                Err(_not_cells) => return Ended::Malformed,
            };
            match (heard.command, heard.reply) {
                (Command::Handshake, false) => {
                    let body = HandshakeResponse {
                        node_data: BasicNodeData {
                            network_id: network_id(),
                        },
                        payload_data: sync_data(claim),
                        local_peerlist_new: Vec::new(),
                    }
                    .store()
                    .expect("encode a handshake response");
                    if !s.send(&reply(heard.id, Command::Handshake, &body)) {
                        return Ended::WriteFailed;
                    }
                    shared.live.store(true, Ordering::SeqCst);
                }
                (Command::TimedSync, false) => {
                    let body = TimedSyncResponse {
                        payload_data: sync_data(claim),
                        local_peerlist_new: Vec::new(),
                    }
                    .store()
                    .expect("encode a timed sync response");
                    if !s.send(&reply(heard.id, Command::TimedSync, &body)) {
                        return Ended::WriteFailed;
                    }
                }
                (Command::Handshake, true) => {
                    *shared
                        .handshake
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                        Some(connected.elapsed());
                    shared.live.store(true, Ordering::SeqCst);
                }
                (Command::TimedSync, true) => {
                    if let Some(sent) = timed_sync_sent.take() {
                        shared
                            .timed_syncs
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push(sent.elapsed());
                    }
                }
                (Command::NewTransactions, false) => {
                    if let Ok(notify) = NewTransactions::load(&heard.payload) {
                        shared
                            .heard
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push(Heard {
                                at: Instant::now(),
                                fluff: true,
                                txs: notify.txs,
                            });
                    }
                }
                (Command::StemTransaction, false) => {
                    if let Ok(stem) = StemTransaction::load(&heard.payload) {
                        shared
                            .heard
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push(Heard {
                                at: Instant::now(),
                                fluff: false,
                                txs: vec![stem.tx],
                            });
                    }
                }
                (Command::GetTxpoolComplement, false) => {
                    refill_open = Some(heard.id);
                    shared
                        .refill_asks
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(Instant::now());
                }
                _ => {}
            }
        }
        match s.next_record() {
            Ok(Some(plain)) => {
                reader.feed(&plain);
                continue;
            }
            Ok(None) => {}
            Err(_) => return Ended::Record,
        }
        match s.sock.read(&mut buf) {
            Ok(0) => return Ended::ClosedByDaemon,
            Ok(n) => s.pending.extend_from_slice(&buf[..n]),
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(_) => return Ended::ReadFailed,
        }
    }
    Ended::Stopped
}
