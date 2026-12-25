// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The p2p remnant cutover's black-box evidence
//! (`P2P_3_REMNANT_CUTOVER_BRIEF.md` §5): a live regtest `shekyld`, a
//! simulated peer over a real socket, and nothing but the wire between
//! them. Each test asks one thing the session layer holds by type
//! (`shekyl-p2p-session`), and asks it of the shipped binary, not the
//! crate.
//!
//! `#[ignore]`d: every test needs `SHEKYLD_BIN`. Armed in
//! `scripts/ci/run_live_daemon_gates.sh` (`ARMED_LEVIN`).

mod live_daemon;

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use live_daemon::cells::{FarSide, Heard};
use live_daemon::sealed_stream::SealedStream;
use live_daemon::{connect_from, regtest_network_id, rpc_body, Daemon, LoopbackHost};
use shekyl_levin::{
    BasicNodeData, Command, CoreSyncData, GetTxpoolComplement, HandshakeRequest, NewTransactions,
    PortableMap, ResponseTxpoolComplement, TimedSyncRequest,
};

/// How long a test waits for the daemon to act on one message. Loopback;
/// the daemon's own timers are seconds to minutes, so a wait this long
/// that ends quiet is the daemon doing nothing, not doing it late.
const SETTLE: Duration = Duration::from_secs(5);

/// How many bytes of messages the flood seals into one record: under the
/// record framer's 65,535-byte body.
const FLOOD_RECORD_BYTES: usize = 60 * 1024;

/// The download cap the link-budget test sets, as the option takes it and
/// in bytes per second: low enough that the flood's pace is the cap's and
/// not the daemon's.
const CAPPED_DOWNLOAD: &str = "64KiB/s";
const CAPPED_DOWNLOAD_BYTES_PER_SEC: u64 = 64 * 1024;

/// The capped flood's wire bytes: about ten seconds at the cap.
const CAPPED_FLOOD_WIRE_BYTES: u64 = 640 * 1024;

/// What the wire did while the peer waited.
#[derive(Debug)]
enum Wire {
    /// A whole message arrived.
    Message(Heard),
    /// The daemon closed the socket.
    Closed,
    /// Nothing arrived and the socket stayed open for the whole wait.
    Quiet,
}

/// A simulated peer on one loopback host.
struct Peer {
    stream: SealedStream,
    far: FarSide,
    /// The claim this peer's handshake made, which its answer to the
    /// daemon's timed sync repeats.
    claim: CoreSyncData,
}

impl Peer {
    fn connect(daemon: &Daemon, host: LoopbackHost) -> Self {
        let stream = connect_from(host.ip(), daemon.p2p_port)
            .unwrap_or_else(|e| panic!("the daemon did not accept the peer: {e}"));
        stream.set_nodelay(true).expect("nodelay");
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .expect("write timeout");
        let stream = SealedStream::open(stream, &regtest_network_id())
            .unwrap_or_else(|e| panic!("the daemon did not open the channel: {e}"));
        Self {
            stream,
            far: FarSide::default(),
            claim: genesis_claim(),
        }
    }

    fn send(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).expect("the peer's write");
    }

    /// Send a message of `command` this peer starts, a notice or a
    /// request, and return its id: a reply carries it.
    fn start(&mut self, command: Command, payload: &[u8]) -> u32 {
        let (id, cells) = self.far.message(command, payload);
        self.send(&cells);
        id
    }

    /// The next message within `within`, or how the wait ended. A request
    /// the daemon makes of every peer is answered on the way
    /// (`FarSide::owed`), and returned like any other message.
    fn next(&mut self, within: Duration) -> Wire {
        let deadline = Instant::now() + within;
        let mut buf = vec![0u8; 65536];
        loop {
            match self.far.next() {
                Ok(Some(message)) => {
                    if let Some(reply) = FarSide::owed(&message, &self.claim) {
                        // A daemon that has closed answers the read below.
                        drop(self.stream.write_all(&reply));
                    }
                    return Wire::Message(message);
                }
                Ok(None) => {}
                Err(e) => panic!("the daemon sent bytes the reader refused: {e}"),
            }
            let now = Instant::now();
            if now >= deadline {
                return Wire::Quiet;
            }
            self.stream
                .set_read_timeout(Some(deadline - now))
                .expect("read timeout");
            match self.stream.read(&mut buf) {
                Ok(0) => return Wire::Closed,
                Ok(n) => self.far.feed(&buf[..n]),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return Wire::Quiet
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::BrokenPipe
                    ) =>
                {
                    return Wire::Closed
                }
                Err(e) => panic!("the peer's read: {e}"),
            }
        }
    }

    /// Read until the daemon has been quiet for half a second, answering
    /// what it asked on the way: a peer about to write for a long while
    /// without reading leaves nothing of the daemon's unanswered.
    fn answer_what_is_owed(&mut self) {
        loop {
            match self.next(Duration::from_millis(500)) {
                Wire::Message(_) => {}
                Wire::Quiet => return,
                Wire::Closed => panic!("the daemon closed a session that owed it nothing"),
            }
        }
    }

    /// Whether the daemon closes the socket within `within`. The daemon's
    /// own traffic on an established session (its 2010 at establishment,
    /// its timed sync) is read past; only the close answers.
    fn is_closed_within(&mut self, within: Duration) -> bool {
        let deadline = Instant::now() + within;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            match self.next(deadline - now) {
                Wire::Closed => return true,
                Wire::Quiet => return false,
                Wire::Message(_) => {}
            }
        }
    }

    /// Send a handshake with `claim` on `network`, and return the wire's
    /// answer.
    fn handshake(&mut self, network: [u8; 16], claim: CoreSyncData) -> Wire {
        let request = HandshakeRequest {
            node_data: BasicNodeData {
                network_id: network,
            },
            payload_data: claim.clone(),
            nonce: [0x5c; 32],
        };
        self.claim = claim;
        let payload = request.store().expect("a handshake encodes");
        self.start(Command::Handshake, &payload);
        self.next(SETTLE)
    }

    /// A handshake on the regtest network that the daemon answers.
    fn established(daemon: &Daemon, host: LoopbackHost, claim: CoreSyncData) -> Self {
        let mut peer = Self::connect(daemon, host);
        match peer.handshake(regtest_network_id(), claim) {
            Wire::Message(heard) if heard.command == Command::Handshake && heard.reply => {}
            other => panic!(
                "the handshake must be answered; the wire did {other:?}\n--- daemon log tail ---\n{}",
                log_tail(daemon)
            ),
        }
        peer
    }

    /// Send a 1002 request carrying `claim` and expect its reply: the
    /// session is alive. The claim is the peer's standing one: a timed
    /// sync replaces the claim the handshake made.
    fn timed_sync_is_answered(&mut self, claim: CoreSyncData) -> bool {
        let request = TimedSyncRequest {
            payload_data: claim,
        };
        let payload = request.store().expect("a timed sync encodes");
        let asked = self.start(Command::TimedSync, &payload);
        loop {
            match self.next(SETTLE) {
                Wire::Message(heard)
                    if heard.command == Command::TimedSync && heard.reply && heard.id == asked =>
                {
                    return true
                }
                // The daemon's own traffic on the session (its timed sync,
                // a chain request) is not the answer and not a refusal.
                Wire::Message(_) => {}
                Wire::Closed | Wire::Quiet => return false,
            }
        }
    }
}

/// A daemon for one test, logging at `debug` so a refusal's reason is in
/// its log when a test fails.
fn start(test: &str) -> Daemon {
    Daemon::start_with(test, None, "debug")
}

/// The daemon's log tail, for a failure message.
fn log_tail(daemon: &Daemon) -> String {
    let text = daemon.log_text();
    let lines: Vec<&str> = text.lines().rev().take(40).collect();
    lines.into_iter().rev().collect::<Vec<_>>().join("\n")
}

/// The claim a regtest node at genesis makes: one block, work 1, the
/// regtest genesis at the top. A node that hears it has a peer whose
/// claim does not exceed its own work, which resolves its opening: it
/// reads `Synced`.
fn genesis_claim() -> CoreSyncData {
    CoreSyncData {
        current_height: 1,
        cumulative_difficulty: 1,
        cumulative_difficulty_top64: 0,
        top_id: shekyl_rpc_types::genesis_hash_for(shekyl_rpc_types::Network::Regtest),
    }
}

/// A claim far ahead of a genesis node under `dev-difficulty 1`: as much
/// work as blocks, so chain sync admits it and asks the peer for headers.
/// A peer that never answers leaves the node's opening unresolved.
fn ahead_claim() -> CoreSyncData {
    CoreSyncData {
        current_height: 100,
        cumulative_difficulty: 100,
        cumulative_difficulty_top64: 0,
        top_id: [0x77u8; 32],
    }
}

/// A 2002's payload.
fn new_transactions(txs: Vec<Vec<u8>>) -> Vec<u8> {
    let batch = NewTransactions {
        txs,
        padding: Vec::new(),
    };
    batch.store().expect("a batch encodes")
}

/// `daemon_status.synchronized`, the node's `SyncState::Synced` as the RPC
/// reports it (`shekyl-node/src/facts.rs`); the relay owner reads the
/// same state.
fn synchronized(daemon: &Daemon) -> Option<bool> {
    let text = rpc_body(&daemon.socket_dir, "daemon_status")?;
    if text.contains("\"synchronized\":true") {
        Some(true)
    } else if text.contains("\"synchronized\":false") {
        Some(false)
    } else {
        None
    }
}

fn wait_until(deadline: Duration, mut done: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + deadline;
    while Instant::now() < end {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    done()
}

/// The daemon's resident set, in KiB (`/proc/<pid>/status`, `VmRSS`).
/// The daemon's resident set once it has stopped moving: unchanged within
/// 1 MiB over five reads 100 ms apart. Ready (the RPC answers and the p2p
/// port accepts) comes before start-up has finished allocating: the ingest
/// service's seed window derives its RandomX caches (256 MiB each) on a
/// blocking thread, and one finished about 300 ms after ready on an idle
/// workstation (RSS 274 MiB until the port accepted at 1.78 s, 542 MiB from
/// 2.1 s). A baseline read in between is not a baseline.
fn settled_resident_kib(daemon: &Daemon) -> u64 {
    const SETTLED_READS: usize = 5;
    const BAND_KIB: u64 = 1024;
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut reads = vec![resident_kib(daemon)];
    loop {
        std::thread::sleep(Duration::from_millis(100));
        reads.push(resident_kib(daemon));
        let last = &reads[reads.len().saturating_sub(SETTLED_READS)..];
        let (low, high) = (
            last.iter().copied().min().unwrap_or(0),
            last.iter().copied().max().unwrap_or(0),
        );
        if last.len() == SETTLED_READS && high - low < BAND_KIB {
            return *last.last().unwrap_or(&high);
        }
        assert!(
            Instant::now() < deadline,
            "the daemon's resident set never settled in 30 s: {reads:?} KiB"
        );
    }
}

fn resident_kib(daemon: &Daemon) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{}/status", daemon.pid()))
        .expect("the daemon's /proc status");
    let line = status
        .lines()
        .find(|l| l.starts_with("VmRSS:"))
        .expect("VmRSS");
    line.split_whitespace()
        .nth(1)
        .and_then(|n| n.parse().ok())
        .expect("VmRSS in KiB")
}

// ------------------------------------------------------------ handshake

#[test]
#[ignore = "p2p remnant cutover evidence: requires SHEKYLD_BIN; spawns a live daemon"]
fn an_other_network_handshake_is_dropped_and_the_host_is_not_banned() {
    let daemon = start("other-network");
    let host = LoopbackHost::peer(0);

    let mut stranger = Peer::connect(&daemon, host);
    match stranger.handshake([0x11; 16], genesis_claim()) {
        Wire::Closed => {}
        other => panic!(
            "an other-network handshake must close the socket unanswered; the wire did {other:?}"
        ),
    }

    // Never banned: the same host's next handshake, on the right network,
    // is answered.
    let mut returning = Peer::established(&daemon, host, genesis_claim());
    assert!(
        returning.timed_sync_is_answered(genesis_claim()),
        "the host that sent an other-network handshake must still be admitted"
    );
}

#[test]
#[ignore = "p2p remnant cutover evidence: requires SHEKYLD_BIN; spawns a live daemon"]
fn nothing_but_a_handshake_is_accepted_before_it() {
    let daemon = start("before-handshake");

    // A 1002 request before the handshake: closed, unanswered.
    let mut early_sync = Peer::connect(&daemon, LoopbackHost::peer(0));
    let request = TimedSyncRequest {
        payload_data: genesis_claim(),
    };
    early_sync.start(Command::TimedSync, &request.store().expect("encodes"));
    match early_sync.next(SETTLE) {
        Wire::Closed => {}
        other => panic!(
            "a timed sync before the handshake must close the socket; the wire did {other:?}"
        ),
    }

    // Transactions before the handshake: refused, the socket closed.
    let mut early_txs = Peer::connect(&daemon, LoopbackHost::peer(1));
    early_txs.start(
        Command::NewTransactions,
        &new_transactions(vec![vec![0xAB; 64]]),
    );
    match early_txs.next(SETTLE) {
        Wire::Closed => {}
        other => panic!(
            "transactions before the handshake must close the socket; the wire did {other:?}"
        ),
    }

    // Every other command, as the message its owner would read: each closes
    // the socket unanswered. The payload is not read before the command is
    // judged, so an empty one stands for any.
    let others = Command::ALL.into_iter().filter(|command| {
        !matches!(
            command,
            Command::Handshake | Command::TimedSync | Command::NewTransactions
        )
    });
    for (n, command) in (2u32..).zip(others) {
        let mut early = Peer::connect(&daemon, LoopbackHost::peer(n));
        early.start(command, &[]);
        match early.next(SETTLE) {
            Wire::Closed => {}
            other => panic!(
                "{command:?} before the handshake must close the socket; the wire did {other:?}"
            ),
        }
    }
}

#[test]
#[ignore = "p2p remnant cutover evidence: requires SHEKYLD_BIN; spawns a live daemon"]
fn a_second_handshake_closes_the_session() {
    let daemon = start("second-handshake");
    let mut peer = Peer::established(&daemon, LoopbackHost::peer(0), genesis_claim());
    let request = HandshakeRequest {
        node_data: BasicNodeData {
            network_id: regtest_network_id(),
        },
        payload_data: genesis_claim(),
        nonce: [0x5c; 32],
    };
    peer.start(
        Command::Handshake,
        &request.store().expect("a handshake encodes"),
    );
    assert!(
        peer.is_closed_within(SETTLE),
        "a second handshake must close the session"
    );
}

// ----------------------------------------------------------- transactions

#[test]
#[ignore = "p2p remnant cutover evidence: requires SHEKYLD_BIN; spawns a live daemon"]
fn a_malformed_transaction_severs_its_session_behind_or_synchronised() {
    let daemon = start("txs-by-sync-state");
    // With no session the node has no view of the chain: `NoView`, and
    // the RPC's `synchronized` is false.
    assert_eq!(
        synchronized(&daemon),
        Some(false),
        "a node with no session has no view\n--- daemon log tail ---\n{}",
        log_tail(&daemon)
    );

    // A peer whose claim exceeds the node's work, and which never answers
    // the header request that claim draws, leaves the opening unresolved:
    // the node stays `NoView`, unsynchronised.
    let mut ahead = Peer::established(&daemon, LoopbackHost::peer(0), ahead_claim());
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(
        synchronized(&daemon),
        Some(false),
        "an unanswered claim ahead of the node's work must leave it without a view"
    );

    // The pool's door parses each blob as it arrives, and the parse reads
    // no chain: a malformed transaction severs its session while the node
    // is behind too (`Admit::RefusedForm`). What waits for the node to be
    // synchronised is the judgement of a well-formed one, in the pool's
    // relayed lane (shekyl-relay's owner tests hold that wait).
    ahead.start(
        Command::NewTransactions,
        &new_transactions(vec![vec![0xAB; 64]]),
    );
    assert!(
        ahead.is_closed_within(SETTLE),
        "a malformed transaction on an unsynchronised node must sever the session"
    );

    // A peer whose claim is the node's own tip answers for it: the opening
    // resolves and the node reads `Synced`.
    let mut level = Peer::established(&daemon, LoopbackHost::peer(1), genesis_claim());
    assert!(
        wait_until(Duration::from_secs(30), || synchronized(&daemon)
            == Some(true)),
        "with a level peer answering, the node must read synced"
    );

    // The same batch on a synced node severs its session the same way.
    level.start(
        Command::NewTransactions,
        &new_transactions(vec![vec![0xAB; 64]]),
    );
    assert!(
        level.is_closed_within(SETTLE),
        "a malformed transaction on a synced node must sever the session"
    );
}

// ----------------------------------------------------------------- 2010

#[test]
#[ignore = "p2p remnant cutover evidence: requires SHEKYLD_BIN; spawns a live daemon"]
fn the_txpool_complement_is_served() {
    let daemon = start("complement");
    let mut peer = Peer::established(&daemon, LoopbackHost::peer(0), genesis_claim());
    let request = GetTxpoolComplement {
        hashes: vec![[0x42; 32]],
    };
    let asked = peer.start(
        Command::GetTxpoolComplement,
        &request.store().expect("encodes"),
    );
    let reply = loop {
        match peer.next(SETTLE) {
            Wire::Message(heard)
                if heard.command == Command::ResponseTxpoolComplement
                    && heard.reply
                    && heard.id == asked =>
            {
                break ResponseTxpoolComplement::load(&heard.payload)
                    .expect("the complement decodes")
            }
            Wire::Message(_) => {}
            other => panic!(
                "the complement must be served as a 2018 reply to its request; the wire did {other:?}"
            ),
        }
    };
    // An empty pool's complement of one unknown hash is empty, and nothing
    // more remains.
    assert!(reply.txs.is_empty(), "an empty pool has no complement");
    assert!(!reply.more, "an empty pool has nothing more to send");
}

// ---------------------------------------------------------- backpressure

#[test]
#[ignore = "p2p remnant cutover evidence: requires SHEKYLD_BIN; spawns a live daemon"]
fn a_flood_of_notifications_is_read_one_at_a_time_without_growing_memory() {
    let daemon = start("flood");
    // Empty batches: each is dispatched to the relay owner, judged, and
    // found to carry nothing. The session reads one message per permit
    // (`SESSION_QUEUE_DEPTH` = 1); what the peer sends faster than that
    // waits in the kernel's buffers and, when they are full, in the peer.
    let mut peer = Peer::established(&daemon, LoopbackHost::peer(0), genesis_claim());
    peer.answer_what_is_owed();
    let before = settled_resident_kib(&daemon);
    // Many messages to a record: this test measures how the daemon reads
    // them, and a record for each 2002 would measure this debug-built peer
    // sealing. The daemon still dispatches one message per permit. Each
    // message goes under its own id, so each record is cut afresh.
    let batch = new_transactions(Vec::new());
    let per_record = {
        let (_, one) = peer.far.message(Command::NewTransactions, &batch);
        let count = FLOOD_RECORD_BYTES / one.len();
        peer.send(&one);
        count
    };
    let target: usize = 32 * 1024 * 1024;
    let mut sent = 0usize;
    let started = Instant::now();
    while sent < target {
        let mut frames = Vec::with_capacity(FLOOD_RECORD_BYTES);
        for _ in 0..per_record {
            frames.extend_from_slice(&peer.far.message(Command::NewTransactions, &batch).1);
        }
        match peer.stream.write(&frames) {
            Ok(n) => sent += n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(e) => panic!(
                "the flood's write failed: {e}\n--- daemon log tail ---\n{}",
                log_tail(&daemon)
            ),
        }
        assert!(
            started.elapsed() < Duration::from_secs(120),
            "the daemon stopped reading the flood: {sent} of {target} bytes in 120 s"
        );
    }
    // Let the daemon drain what the kernel holds, then ask it to answer.
    assert!(
        peer.timed_sync_is_answered(genesis_claim()),
        "the session must still answer after the flood"
    );
    let after = resident_kib(&daemon);
    let grew_kib = after.saturating_sub(before);
    eprintln!(
        "flood: {sent} bytes of 2002 in {:?}; daemon RSS {before} KiB -> {after} KiB (+{grew_kib} KiB)",
        started.elapsed()
    );
    assert!(
        grew_kib < 16 * 1024,
        "the daemon's resident set grew {grew_kib} KiB under a {sent}-byte flood: the reads were buffered, not paced"
    );
}

// ----------------------------------------------------------- link budget

/// The `download` count of the daemon's one connection in
/// `peer_connections`. Regtest has no seeds and Tor is off, so the one
/// connection is the test's peer; `None` while the daemon does not answer
/// or lists another number of connections. While the session is open this
/// includes a read the daemon has been granted and not yet finished (at
/// most one chunk), so it is a progress reading, not the count.
fn connection_download(daemon: &Daemon) -> Option<u64> {
    let body = rpc_body(&daemon.socket_dir, "peer_connections")?;
    if body.matches("\"download\":").count() != 1 {
        return None;
    }
    number_after(&body, "\"download\":")
}

/// The node's `download` and `upload` totals in `p2p_stats`.
fn node_totals(daemon: &Daemon) -> Option<(u64, u64)> {
    let body = rpc_body(&daemon.socket_dir, "p2p_stats")?;
    Some((
        number_after(&body, "\"download\":")?,
        number_after(&body, "\"upload\":")?,
    ))
}

fn number_after(text: &str, key: &str) -> Option<u64> {
    let at = text.find(key)? + key.len();
    let digits: String = text[at..]
        .trim_start()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

/// **The operator's link budget counts the bytes on the wire, the Noise
/// channel's included** (the Noise flip's brief, proof 4). A daemon capped
/// at `CAPPED_DOWNLOAD` is sent one empty 2002 per record, so each record
/// carries the channel's length header and two tags beside a small frame,
/// and the wire bytes exceed the plaintext by more than a third. The flood
/// takes as long as its wire bytes take at the cap, which its plaintext
/// alone would not; and once the session has closed, the node's totals are
/// every byte the peer put on the socket and every byte it read, the
/// handshake included (the readiness probes connect and send nothing).
#[test]
#[ignore = "p2p remnant cutover evidence: requires SHEKYLD_BIN; spawns a live daemon"]
fn the_download_cap_paces_and_counts_the_bytes_on_the_wire() {
    let daemon = Daemon::start_with_options(
        "link-cap",
        None,
        "debug",
        &["--p2p-download-max", CAPPED_DOWNLOAD],
    );
    let mut peer = Peer::established(&daemon, LoopbackHost::peer(0), genesis_claim());
    peer.answer_what_is_owed();
    let batch = new_transactions(Vec::new());
    let rate = CAPPED_DOWNLOAD_BYTES_PER_SEC;
    let first_byte = peer.stream.on_wire_sent();
    let mut plain_sent = 0u64;
    let started = Instant::now();
    while peer.stream.on_wire_sent() - first_byte < CAPPED_FLOOD_WIRE_BYTES {
        // One message, one record: a cell with no padding, so the
        // channel's bytes are a large part of the record's.
        let (_, frame) = peer.far.short_message(Command::NewTransactions, &batch);
        match peer.stream.write(&frame) {
            Ok(n) => plain_sent += n as u64,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(e) => panic!(
                "the capped flood's write failed: {e}\n--- daemon log tail ---\n{}",
                log_tail(&daemon)
            ),
        }
        assert!(
            started.elapsed() < Duration::from_secs(120),
            "the daemon stopped reading the capped flood"
        );
    }
    loop {
        match peer.stream.flush() {
            Ok(()) => break,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(e) => panic!("the capped flood's flush failed: {e}"),
        }
    }
    let wire_sent = peer.stream.on_wire_sent();
    let flood_wire = wire_sent - first_byte;
    let read_all = wait_until(Duration::from_secs(120), || {
        connection_download(&daemon).is_some_and(|down| down >= wire_sent)
    });
    let elapsed = started.elapsed();
    assert!(
        read_all,
        "the daemon's download count never reached the peer's {wire_sent} wire bytes: {:?}\n--- daemon log tail ---\n{}",
        connection_download(&daemon),
        log_tail(&daemon)
    );
    // The bucket starts full, one second of the rate; every later byte
    // waits for the refill. A tenth off for the clocks' disagreement.
    let wire_floor = Duration::from_millis((flood_wire - rate) * 900 / rate);
    let plain_floor = Duration::from_millis(plain_sent.saturating_sub(rate) * 1000 / rate);
    assert!(
        plain_floor < wire_floor,
        "the flood does not tell wire bytes from plaintext: {plain_sent} plaintext, {flood_wire} wire"
    );
    eprintln!(
        "link cap: {flood_wire} wire bytes ({plain_sent} plaintext) read in {elapsed:?} at {CAPPED_DOWNLOAD}; \
         the wire floor is {wire_floor:?}, the plaintext's {plain_floor:?}"
    );
    assert!(
        elapsed >= wire_floor,
        "the capped flood finished in {elapsed:?}, under the {wire_floor:?} its {flood_wire} wire bytes take at \
         {CAPPED_DOWNLOAD}: the budget did not count the channel's bytes"
    );
    assert!(
        peer.timed_sync_is_answered(genesis_claim()),
        "the session must still answer after the capped flood"
    );
    // The peer ends its half; the daemon reads the end, closes, and every
    // read it had been granted is given back.
    peer.answer_what_is_owed();
    peer.stream.shutdown_write().expect("the peer's half-close");
    assert!(
        peer.is_closed_within(Duration::from_secs(30)),
        "the daemon must close the session when the peer's half ends"
    );
    let sent = peer.stream.on_wire_sent();
    let received = peer.stream.on_wire_received();
    let settled = wait_until(Duration::from_secs(10), || {
        node_totals(&daemon) == Some((sent, received))
    });
    let totals = node_totals(&daemon);
    assert!(
        settled,
        "the node's download and upload totals must be every byte the peer put on the wire \
         and every byte it read, ({sent}, {received}); they were {totals:?}"
    );
}
