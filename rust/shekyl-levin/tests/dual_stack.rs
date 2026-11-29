// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Live Rust Levin client ↔ a running `shekyld` (`LV2_PORTABLE_STORAGE.md` §12 step 4).
//!
//! Proves the LV-2b maps round-trip on the real wire. Does **not** rewire
//! daemon emit/recv (that is LV-3). `#[ignore]`d: requires `SHEKYLD_BIN`.
//! Default `cargo test -p shekyl-levin` must not spawn a daemon.
//!
//! ```bash
//! SHEKYLD_BIN=/path/to/build/bin/shekyld \
//!   cargo test -p shekyl-levin --test dual_stack -- --ignored --nocapture
//! ```
//!
//! The daemon is started on the regtest network with a loopback
//! `clearnet-listen` and Tor off; the handshake speaks the id derived from
//! regtest's own genesis pin (NI-Q8). Since 2026-11-05 the daemon's p2p side
//! is the Rust session layer (`shekyl-p2p-session`), so this is a
//! Rust-to-Rust walk over the same wire the C++ host once answered; the wire
//! is unchanged.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use shekyl_levin::{
    invoke, BasicNodeData, BucketReader, CoreSyncData, HandshakeRequest, HandshakeResponse,
    PortableMap, Received, TimedSyncRequest, TimedSyncResponse, COMMAND_HANDSHAKE,
    COMMAND_TIMED_SYNC, DEFAULT_MAX_PACKET_SIZE,
};

#[path = "support/owner_socket_dir.rs"]
mod owner_socket_dir;

#[path = "support/sealed_stream.rs"]
mod sealed_stream;

use sealed_stream::SealedStream;

/// Regtest (`--network regtest`) derives its id from its own genesis pin.
fn regtest_network_id() -> shekyl_p2p_transport::NetworkId {
    shekyl_p2p_transport::network_id_from_genesis(&shekyl_rpc_types::genesis_hash_for(
        shekyl_rpc_types::Network::Regtest,
    ))
}

struct Daemon {
    child: Child,
    data_dir: PathBuf,
    /// Not under `data_dir`: that path is too long for `sun_path` on macOS.
    socket_dir: PathBuf,
    p2p_port: u16,
    rpc_port: u16,
}

impl Daemon {
    fn start() -> Self {
        let bin = match std::env::var_os("SHEKYLD_BIN") {
            Some(p) => PathBuf::from(p),
            None => panic!(
                "SHEKYLD_BIN not set. Build the daemon and run e.g. \
                 SHEKYLD_BIN=/abs/path/build/bin/shekyld cargo test -p shekyl-levin \
                 --test dual_stack -- --ignored"
            ),
        };
        let [rpc_port, p2p_port] = distinct_ports();
        let data_dir = shekyl_os_account::test_fixture::path(&format!("lv2b-dual-{p2p_port}"))
            .expect("a fixture path");
        drop(std::fs::remove_dir_all(&data_dir));
        // Made as the daemon makes a data directory: it refuses an existing
        // one other accounts can enter (`config.data-dir.exposed`).
        shekyl_os_account::create_account_dir_all(&data_dir).expect("create data dir");

        let socket_dir = owner_socket_dir::owner_socket_dir(p2p_port);
        let log = std::fs::File::create(data_dir.join("daemon.log")).expect("daemon log");
        let child = Command::new(&bin)
            .args([
                "--network",
                "regtest",
                // The default file is the machine's (`/etc/shekyl`); a host
                // that runs a regtest node keeps its settings there.
                "--config-file",
                "none",
                "--tor",
                "off",
                "--dev-difficulty",
                "1",
                "--clearnet-listen",
                &format!("127.0.0.1:{p2p_port}"),
                "--rpc-admin-listen",
                &format!("127.0.0.1:{rpc_port}"),
                "--data-dir",
                data_dir.to_str().expect("utf8 data dir"),
                "--log-file",
                &data_dir.join("shekyld.log").display().to_string(),
                "--log-level",
                "warn",
                "--rpc-socket-dir",
                socket_dir.to_str().expect("utf8 socket dir"),
            ])
            .stdout(Stdio::from(log.try_clone().expect("clone log")))
            .stderr(Stdio::from(log))
            .stdin(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {}: {e}", bin.display()));

        let mut daemon = Self {
            child,
            data_dir,
            socket_dir,
            p2p_port,
            rpc_port,
        };
        daemon.await_ready();
        daemon
    }

    fn log_path(&self) -> PathBuf {
        self.data_dir.join("daemon.log")
    }

    fn await_ready(&mut self) {
        let deadline = Instant::now() + shekyl_os_account::test_fixture::DAEMON_START;
        let mut last_err = String::new();
        while Instant::now() < deadline {
            if let Ok(Some(status)) = self.child.try_wait() {
                panic!(
                    "daemon exited early ({status}) before RPC became ready; log tail:\n{}",
                    log_tail(&self.log_path())
                );
            }
            match daemon_status(self.rpc_port) {
                Ok(_) => {
                    wait_tcp(self.p2p_port, deadline);
                    return;
                }
                Err(e) => last_err = e,
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        panic!(
            "daemon RPC never became ready (rpc {}, p2p {}) after {} s: {last_err}; log tail:\n{}",
            self.rpc_port,
            self.p2p_port,
            shekyl_os_account::test_fixture::DAEMON_START.as_secs(),
            log_tail(&self.log_path())
        );
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        drop(self.child.kill());
        drop(self.child.wait());
        drop(std::fs::remove_dir_all(&self.data_dir));
        drop(std::fs::remove_dir_all(&self.socket_dir));
    }
}

/// Probes of port 0 before the test gives up. Same bound as `live_daemon`.
const PORT_PROBES: usize = 64;

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    l.local_addr().expect("local_addr").port()
}

/// A free port that is none of `taken`. Two probes of port 0 can be one
/// port, and the daemon then cannot bind both listeners.
fn free_port_excluding(taken: &[u16]) -> u16 {
    for _ in 0..PORT_PROBES {
        let port = free_port();
        if !taken.contains(&port) {
            return port;
        }
    }
    panic!("could not obtain a port distinct from {taken:?}");
}

/// `N` ports, each different.
fn distinct_ports<const N: usize>() -> [u16; N] {
    let mut ports = [0u16; N];
    for i in 0..N {
        let port = free_port_excluding(&ports[..i]);
        ports[i] = port;
    }
    ports
}

fn wait_tcp(p2p_port: u16, deadline: Instant) {
    let addr = SocketAddr::from(([127, 0, 0, 1], p2p_port));
    while Instant::now() < deadline {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("p2p port {p2p_port} never accepted a TCP connect");
}

fn log_tail(log_path: &Path) -> String {
    std::fs::read_to_string(log_path)
        .map(|s| {
            let lines: Vec<&str> = s.lines().collect();
            let start = lines.len().saturating_sub(20);
            lines[start..].join("\n")
        })
        .unwrap_or_else(|e| format!("(daemon log unreadable: {e})"))
}

/// The daemon's chain as its handshake carries it: the block count (the
/// tip's height plus one) and the tip's hash.
struct ChainTip {
    height: u64,
    top_id: [u8; 32],
}

/// The chain from `daemon_status`, whose `height` is the tip's ordinal.
fn daemon_status(rpc_port: u16) -> Result<ChainTip, String> {
    let mut stream = TcpStream::connect(("127.0.0.1", rpc_port)).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| e.to_string())?;
    let body = r#"{"jsonrpc":"2.0","id":0,"method":"daemon_status"}"#;
    let req = format!(
        "POST /json_rpc HTTP/1.1\r\nHost: 127.0.0.1:{rpc_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf);
    let json = text.split("\r\n\r\n").nth(1).unwrap_or(&text);
    let tip = json_u64(json, "height").ok_or_else(|| format!("no height in {json}"))?;
    let top_id = json_hex32(json, "hash").ok_or_else(|| format!("no hash in {json}"))?;
    Ok(ChainTip {
        height: tip + 1,
        top_id,
    })
}

fn json_u64(body: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\":");
    let rest = body.split(&needle).nth(1)?;
    rest.trim_start()
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

fn json_hex32(body: &str, key: &str) -> Option<[u8; 32]> {
    let needle = format!("\"{key}\":\"");
    let rest = body.split(&needle).nth(1)?;
    let hex = rest.get(..64)?;
    decode_hex32(hex)
}

fn decode_hex32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
        let hi = from_hex(chunk[0])?;
        let lo = from_hex(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

struct Session {
    stream: SealedStream,
    reader: BucketReader,
    log_path: PathBuf,
}

impl Session {
    fn connect(p2p_port: u16, log_path: PathBuf) -> Self {
        let stream = TcpStream::connect(("127.0.0.1", p2p_port)).unwrap_or_else(|e| {
            panic!(
                "connect p2p {p2p_port}: {e}; log tail:\n{}",
                log_tail(&log_path)
            )
        });
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .expect("read timeout");
        stream
            .set_write_timeout(Some(Duration::from_secs(15)))
            .expect("write timeout");
        stream.set_nodelay(true).expect("nodelay");
        let stream = SealedStream::open(stream, &regtest_network_id()).unwrap_or_else(|e| {
            panic!(
                "the clearnet channel to {p2p_port}: {e}; log tail:\n{}",
                log_tail(&log_path)
            )
        });
        Self {
            stream,
            reader: BucketReader::new(),
            log_path,
        }
    }

    fn send(&mut self, bytes: &[u8]) {
        self.stream
            .write_all(bytes)
            .unwrap_or_else(|e| panic!("write: {e}; log tail:\n{}", log_tail(&self.log_path)));
    }

    fn invoke_map<T: PortableMap>(&mut self, command: u32, body: &T) -> Vec<u8> {
        let payload = body.store().expect("store");
        self.send(&invoke(command, &payload));
        self.recv_response(command)
    }

    fn recv_response(&mut self, want: u32) -> Vec<u8> {
        loop {
            match self.next_message() {
                Received::Response { command, payload } if command == want => return payload,
                Received::Notification { command, .. } => {
                    // Fresh regtest may still emit cryptonote notifies; maps
                    // under test here are the invoke/response commands.
                    let _ = command;
                }
                other => panic!(
                    "unexpected {other:?} waiting for response {want}; log tail:\n{}",
                    log_tail(&self.log_path)
                ),
            }
        }
    }

    fn next_message(&mut self) -> Received {
        let mut buf = [0u8; 8192];
        loop {
            match self.reader.next_message() {
                Ok(Some(msg)) => return msg,
                Ok(None) => {}
                Err(e) => panic!(
                    "BucketReader: {e:?}; log tail:\n{}",
                    log_tail(&self.log_path)
                ),
            }
            let n = self
                .stream
                .read(&mut buf)
                .unwrap_or_else(|e| panic!("read: {e}; log tail:\n{}", log_tail(&self.log_path)));
            if n == 0 {
                panic!(
                    "peer closed while waiting for a Levin bucket; log tail:\n{}",
                    log_tail(&self.log_path)
                );
            }
            self.reader
                .feed(&buf[..n])
                .unwrap_or_else(|e| panic!("feed: {e:?}; log tail:\n{}", log_tail(&self.log_path)));
        }
    }
}

/// A fixed client nonce: the daemon must treat it as any other value — it
/// only ever matches a nonce the DAEMON itself put in flight, and this
/// client is not the daemon.
const CLIENT_NONCE: [u8; 32] = [0x42; 32];

#[ignore = "LV-2b dual-stack: requires SHEKYLD_BIN; spawns a live daemon"]
#[test]
fn rust_client_handshakes_with_shekyld() {
    let daemon = Daemon::start();
    let tip = daemon_status(daemon.rpc_port).expect("daemon_status after ready");

    let mut session = Session::connect(daemon.p2p_port, daemon.log_path());
    // The handshake carries no address on any connector (ruled 2026-10-09):
    // there is no advertised host or port for the daemon to record.
    let req = HandshakeRequest {
        node_data: BasicNodeData {
            network_id: regtest_network_id(),
        },
        // The daemon's own chain as a claim: under `dev-difficulty=1` every
        // block's work is 1, so the work is the block count. Chain sync's
        // owner closes a session whose claim has less work than blocks
        // (`PayloadRefused::Work`).
        payload_data: CoreSyncData {
            current_height: tip.height,
            cumulative_difficulty: tip.height,
            cumulative_difficulty_top64: 0,
            top_id: tip.top_id,
        },
        nonce: CLIENT_NONCE,
    };
    let payload = session.invoke_map(COMMAND_HANDSHAKE, &req);
    let hs = HandshakeResponse::load(&payload).expect("decode handshake response");
    assert_eq!(hs.node_data.network_id, regtest_network_id());
    assert_eq!(hs.payload_data.current_height, tip.height);
    assert_eq!(hs.payload_data.top_id, tip.top_id);

    session.reader.complete_handshake(DEFAULT_MAX_PACKET_SIZE);

    let payload = session.invoke_map(
        COMMAND_TIMED_SYNC,
        &TimedSyncRequest {
            payload_data: req.payload_data.clone(),
        },
    );
    let ts = TimedSyncResponse::load(&payload).expect("decode timed-sync");
    assert_eq!(ts.payload_data.top_id, tip.top_id);
    assert_eq!(ts.payload_data.current_height, tip.height);
}
