// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Serve-pace probe, the requester: `REQUESTER_PROGRESS.md` §8 item 1, the
//! pre-flight's Windows record (Rick, 2026-12-26).
//!
//! Ignored by default. A measurement instrument, not a test: it fetches
//! [`full_shard_body`](shekyl_p_loopback::full_shard_body) from the
//! holder (`serve_pace_holder.rs`) and writes one row per fetch. Run by
//! hand, in release:
//!
//! ```text
//! SERVE_PACE_INFO=<the holder's holder-info.txt> SERVE_PACE_SOCKS=127.0.0.1:9050 \
//! SERVE_PACE_RATE=5000 SERVE_PACE_COUNT=12 SERVE_PACE_PARALLEL=3 \
//! SERVE_PACE_LABEL=pace-5000 SERVE_PACE_OUT=<rows file, appended> \
//!   cargo test --release --locked -p shekyl-p-loopback \
//!   --test serve_pace_requester -- --ignored --nocapture
//! ```
//!
//! `SERVE_PACE_RATE` is bytes a second, or `none` for the unthrottled
//! control.
//!
//! The client is production's: `PFetchClient` with [`Timeouts::DEFAULT`],
//! dialling the holder's onion through a real Tor's SOCKS port, verifying
//! every segment against the expectation and the countersignature against
//! the holder's receipt key. The pace is set outside it. Each fetch dials a
//! relay of its own, on loopback, that passes the SOCKS conversation
//! through untouched (the isolation credentials still reach Tor) and hands
//! the client Tor's bytes no faster than the rate, read
//! [`PACE_STEPS_PER_SECOND`] times a second, the read shape of the
//! 2026-12-20 slow-reader run. The relay's socket to Tor asks for a
//! [`RELAY_RECEIVE_BUFFER`]-byte receive buffer, fixed before it connects,
//! so the kernel cannot grow a buffer under it that absorbs the response
//! at Tor's speed. What the requester saw is the relay's count: bytes
//! handed to the client and when, and how the connection ended.
//!
//! One row per fetch, tab-separated:
//!
//! ```text
//! ROW label index rate start_utc_ms outcome dial_ms head_ms body_ms total_ms \
//!     relay_bytes first_byte_ms last_byte_ms end_ms longest_gap_ms relay_end
//! ```
//!
//! The relay's times count from the client's connect to it.

use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use shekyl_archival_retention::PASS_ANCHOR_DEPTH_BLOCKS;
use shekyl_crypto_pq::fn_dsa_hybrid::FnDsaHybridPublicKey;
use shekyl_p_loopback::{
    full_shard_expectation, DiscardTxs, FetchTarget, PFetchClient, RequestHeader, ServingEndpoint,
    Timeouts,
};
use shekyl_types::{BlockHash, BlockHeight};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::time::Instant;

/// Reads a second the relay paces in: each takes at most a tenth of the
/// second's bytes.
const PACE_STEPS_PER_SECOND: u64 = 10;
/// The relay's receive buffer on its socket to Tor, asked before connect.
const RELAY_RECEIVE_BUFFER: u32 = 16_384;
/// The largest read the unthrottled control makes.
const UNPACED_READ: usize = 65_536;
/// The anchor hash the request binds. The holder reads no chain, so any
/// value; it is fixed so every request differs only in its nonce.
const ANCHOR_HASH: [u8; 32] = [0xa5; 32];

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after 1970")
        .as_millis()
}

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd-length hex");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// What the holder wrote in `holder-info.txt`.
struct HolderInfo {
    endpoint: [u8; 32],
    receipt_key: FnDsaHybridPublicKey,
    tip: u64,
}

fn holder_info(path: &str) -> HolderInfo {
    let text = std::fs::read_to_string(path).expect("read holder-info.txt");
    let field = |name: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
            .unwrap_or_else(|| panic!("holder-info.txt has no {name}"))
            .to_owned()
    };
    HolderInfo {
        endpoint: unhex(&field("endpoint"))
            .try_into()
            .expect("a 32-byte endpoint"),
        receipt_key: FnDsaHybridPublicKey::from_canonical_bytes(&unhex(&field("receipt_key")))
            .expect("a canonical receipt key"),
        tip: field("tip").parse().expect("a tip height"),
    }
}

/// What the relay saw of one connection.
#[derive(Clone, Copy, Debug, Default)]
struct Relayed {
    bytes: u64,
    first_byte: Option<Duration>,
    last_byte: Option<Duration>,
    end: Option<Duration>,
    longest_gap: Duration,
    end_kind: &'static str,
}

/// A relay for one fetch: accepts one connection, connects to `socks`,
/// and hands the client Tor's bytes at `rate`.
async fn spawn_relay(socks: SocketAddr, rate: Option<u64>) -> (SocketAddr, Arc<Mutex<Relayed>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind relay");
    let addr = listener.local_addr().expect("relay address");
    let seen = Arc::new(Mutex::new(Relayed::default()));
    let record = Arc::clone(&seen);
    tokio::spawn(async move {
        let Ok((client, _)) = listener.accept().await else {
            return;
        };
        relay(client, socks, rate, &record).await;
    });
    (addr, seen)
}

async fn relay(client: TcpStream, socks: SocketAddr, rate: Option<u64>, seen: &Mutex<Relayed>) {
    let began = Instant::now();
    let socket = TcpSocket::new_v4().expect("relay socket");
    socket
        .set_recv_buffer_size(RELAY_RECEIVE_BUFFER)
        .expect("set the relay's receive buffer");
    let Ok(tor) = socket.connect(socks).await else {
        seen.lock().expect("lock").end_kind = "tor-connect-failed";
        return;
    };
    let (mut tor_read, mut tor_write) = tor.into_split();
    let (mut client_read, mut client_write) = client.into_split();

    // The client's bytes go to Tor as they come: the request is not paced.
    let upstream = tokio::spawn(async move {
        let _copied = tokio::io::copy(&mut client_read, &mut tor_write).await;
        let _shut = tor_write.shutdown().await;
    });

    let step = rate.map(|r| usize::try_from((r / PACE_STEPS_PER_SECOND).max(1)).expect("fits"));
    let mut buf = vec![0u8; step.unwrap_or(UNPACED_READ)];
    let mut sent: u64 = 0;
    let mut last_read = Instant::now();
    let end_kind = loop {
        if let Some(r) = rate {
            // Hand nothing before its time at the rate: byte `sent` is due
            // `sent / r` seconds after the relay began.
            let due_nanos = u128::from(sent) * 1_000_000_000 / u128::from(r);
            let due = began + Duration::from_nanos(u64::try_from(due_nanos).expect("fits"));
            tokio::time::sleep_until(due).await;
        }
        let n = match tor_read.read(&mut buf).await {
            Ok(0) => break "tor-eof",
            Ok(n) => n,
            Err(_) => break "tor-error",
        };
        let at = began.elapsed();
        let gap = last_read.elapsed();
        last_read = Instant::now();
        if client_write.write_all(&buf[..n]).await.is_err() {
            break "client-gone";
        }
        sent += u64::try_from(n).expect("fits");
        let mut s = seen.lock().expect("lock");
        s.bytes = sent;
        s.first_byte.get_or_insert(at);
        s.last_byte = Some(at);
        if gap > s.longest_gap {
            s.longest_gap = gap;
        }
    };
    upstream.abort();
    let mut s = seen.lock().expect("lock");
    s.end = Some(began.elapsed());
    s.end_kind = end_kind;
}

fn ms(d: Option<Duration>) -> String {
    d.map_or_else(|| "-".to_owned(), |d| d.as_millis().to_string())
}

#[test]
#[ignore = "RQP §8 item 1 serve-pace requester: a measurement, run by hand with SERVE_PACE_* set"]
fn serve_pace_requester() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("the probe's runtime");
    runtime.block_on(request());
}

async fn request() {
    let info = holder_info(&env("SERVE_PACE_INFO"));
    let socks: SocketAddr = env("SERVE_PACE_SOCKS").parse().expect("a SOCKS address");
    let rate_text = env("SERVE_PACE_RATE");
    let rate = (rate_text != "none").then(|| rate_text.parse::<u64>().expect("a rate in B/s"));
    let count: usize = env("SERVE_PACE_COUNT").parse().expect("a fetch count");
    let parallel: usize = env("SERVE_PACE_PARALLEL")
        .parse()
        .expect("a parallel count");
    let label = env("SERVE_PACE_LABEL");
    let out_path = env("SERVE_PACE_OUT");
    assert!(count > 0 && parallel > 0, "count and parallel are positive");

    let target = Arc::new(FetchTarget {
        endpoint: ServingEndpoint::from_record_bytes(info.endpoint),
        verifying_key: info.receipt_key,
    });
    let anchor = BlockHeight::from_raw(info.tip - PASS_ANCHOR_DEPTH_BLOCKS.to_raw());
    let expected = Arc::new(full_shard_expectation());
    let out = Arc::new(Mutex::new(
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&out_path)
            .expect("open SERVE_PACE_OUT"),
    ));
    let next = Arc::new(Mutex::new(0usize));

    let workers: Vec<_> = (0..parallel)
        .map(|_| {
            let (target, expected, out, next, label) = (
                Arc::clone(&target),
                Arc::clone(&expected),
                Arc::clone(&out),
                Arc::clone(&next),
                label.clone(),
            );
            tokio::spawn(async move {
                loop {
                    let index = {
                        let mut n = next.lock().expect("lock");
                        if *n >= count {
                            return;
                        }
                        *n += 1;
                        *n - 1
                    };
                    let (relay_addr, seen) = spawn_relay(socks, rate).await;
                    let client = PFetchClient::with_timeouts(relay_addr, Timeouts::DEFAULT);
                    let header = RequestHeader::fresh(anchor, BlockHash::from_bytes(ANCHOR_HASH))
                        .expect("the OS random source");
                    let start = now_ms();
                    let fetched = client
                        .fetch_timed(&target, &header, &expected, Arc::new(DiscardTxs))
                        .await;
                    // The client has dropped its connection; give the relay
                    // a moment to see the end before it is read.
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    let outcome = match &fetched.outcome {
                        Ok(_) => "whole".to_owned(),
                        Err(error) => format!("{error:?}").replace(['\t', '\n'], " "),
                    };
                    let relayed = *seen.lock().expect("lock");
                    let row = format!(
                        "ROW\t{label}\t{index}\t{}\t{start}\t{outcome}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                        rate.map_or_else(|| "none".to_owned(), |r| r.to_string()),
                        ms(fetched.times.dial),
                        ms(fetched.times.head),
                        ms(fetched.times.body),
                        fetched.times.total.as_millis(),
                        relayed.bytes,
                        ms(relayed.first_byte),
                        ms(relayed.last_byte),
                        ms(relayed.end),
                        relayed.longest_gap.as_millis(),
                        relayed.end_kind,
                    );
                    print!("{row}");
                    out.lock()
                        .expect("lock")
                        .write_all(row.as_bytes())
                        .expect("append a row");
                }
            })
        })
        .collect();
    for worker in workers {
        worker.await.expect("a fetch worker");
    }
}
