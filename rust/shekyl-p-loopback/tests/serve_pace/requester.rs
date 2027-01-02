// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Serve-pace probe, the requester: `REQUESTER_PROGRESS.md` §8 item 1.
//!
//! Ignored by default. A measurement instrument, not a test: it fetches
//! [`full_shard_body`](crate::shard::full_shard_body) from the holder
//! ([`crate::holder`]) and writes one row per fetch. Run by hand, in release:
//!
//! ```text
//! SERVE_PACE_INFO=<the holder's holder-info.txt> SERVE_PACE_SOCKS=127.0.0.1:9050 \
//! SERVE_PACE_RATE=5000 SERVE_PACE_COUNT=12 SERVE_PACE_PARALLEL=3 \
//! SERVE_PACE_LABEL=pace-5000 SERVE_PACE_OUT=<rows file, appended> \
//!   cargo test --release --locked -p shekyl-p-loopback \
//!   --test serve_pace serve_pace_requester -- --ignored --nocapture
//! ```
//!
//! `SERVE_PACE_RATE` is bytes a second, dividing evenly into
//! [`PACE_STEPS_PER_SECOND`](crate::relay::PACE_STEPS_PER_SECOND) steps,
//! or `none` for the unthrottled control.
//!
//! The client is production's: `PFetchClient` with [`Timeouts::DEFAULT`],
//! whose gap bound is the holder's pause limit (`SH-15`; `BA-T65` ran with
//! a switch that raised it, which went with the 30 s rule),
//! dialling the holder's onion through a real Tor's SOCKS port, verifying
//! every segment against the expectation and the countersignature against
//! the holder's receipt key. The pace is outside it. Each fetch dials a
//! relay of its own, on loopback, that passes the SOCKS conversation
//! through untouched (the isolation credentials still reach Tor) and,
//! once the response starts, hands the client one step and then waits
//! one step. A silence is not spent later. The relay's socket to Tor asks
//! for a fixed receive buffer before it connects, so the kernel cannot
//! grow a buffer under it that absorbs the response at Tor's speed.
//!
//! The relay's row is its own end: the requester waits for the relay task,
//! and a relay still blocked reading Tor is `still-reading`. `longest_gap`
//! starts at the first response byte, after the SOCKS replies. The wait
//! for that byte is `first_byte`, not a gap.
//!
//! One row per fetch, tab-separated:
//!
//! ```text
//! ROW label index rate start_utc_ms outcome dial_ms head_ms body_ms total_ms \
//!     relay_bytes first_byte_ms last_byte_ms end_ms longest_gap_ms relay_end \
//!     stop_ms drained
//! ```
//!
//! The relay's times count from the client's connect to it.
//!
//! With `SERVE_PACE_STOP_AFTER=<response bytes>` each fetch is a stopped
//! reader (`SH-15`'s acceptance, Rick, 2027-01-01; the arm stops after
//! 262,144, unshaped): the relay reads that many response bytes, then
//! reads nothing and keeps the connection to Tor open for
//! [`STOPPED_HOLD`](crate::relay::STOPPED_HOLD), at least 300 s, then
//! drains what is left ([`crate::relay`]). The client's own gap limit
//! ends the fetch inside the hold; the relay keeps the stream open past
//! it, and the requester waits for the relay's end before the row.
//! `stop_ms` is when the relay stopped and `drained` the bytes its drain
//! read, `-` for a reader that did not stop. The holder's pause cut is
//! read on the holder: its counters, and the socket holder's write log.
//!
//! With `SERVE_PACE_TIMELINE=<a directory>`, each fetch's relay also
//! writes `timeline-<label>-<index>.tsv` there: the response's arrival,
//! read by read ([`crate::relay`]).

use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use shekyl_archival_retention::PASS_ANCHOR_DEPTH_BLOCKS;
use shekyl_crypto_pq::fn_dsa_hybrid::FnDsaHybridPublicKey;
use shekyl_p_loopback::{
    DiscardTxs, FetchTarget, PFetchClient, RequestHeader, ServingEndpoint, Timeouts,
};
use shekyl_types::{BlockHash, BlockHeight};

use crate::relay::{self, Pace, StopAfter};
use crate::shard::full_shard_expectation;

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
    let pace = Pace::from_rate_text(&env("SERVE_PACE_RATE"));
    let count: usize = env("SERVE_PACE_COUNT").parse().expect("a fetch count");
    let parallel: usize = env("SERVE_PACE_PARALLEL")
        .parse()
        .expect("a parallel count");
    let label = env("SERVE_PACE_LABEL");
    let out_path = env("SERVE_PACE_OUT");
    let timeouts = Timeouts::DEFAULT;
    let timeline = std::env::var_os("SERVE_PACE_TIMELINE").map(std::path::PathBuf::from);
    let stop = std::env::var("SERVE_PACE_STOP_AFTER")
        .ok()
        .map(|text| StopAfter::from_text(&text));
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
            let (target, expected, out, next, label, timeline) = (
                Arc::clone(&target),
                Arc::clone(&expected),
                Arc::clone(&out),
                Arc::clone(&next),
                label.clone(),
                timeline.clone(),
            );
            tokio::spawn(async move {
                loop {
                    let index = {
                        let mut n = next.lock().expect("the fetch index");
                        if *n >= count {
                            return;
                        }
                        *n += 1;
                        *n - 1
                    };
                    let path = timeline
                        .as_ref()
                        .map(|dir| dir.join(format!("timeline-{label}-{index}.tsv")));
                    let run = relay::open_relay(socks, pace, stop, path).await;
                    let client = PFetchClient::with_timeouts(run.addr(), timeouts);
                    let header = RequestHeader::fresh(anchor, BlockHash::from_bytes(ANCHOR_HASH))
                        .expect("the OS random source");
                    let start = now_ms();
                    let fetched = client
                        .fetch_timed(&target, &header, &expected, Arc::new(DiscardTxs))
                        .await;
                    drop(client);
                    let outcome = match &fetched.outcome {
                        Ok(_) => "whole".to_owned(),
                        Err(error) => format!("{error:?}").replace(['\t', '\n'], " "),
                    };
                    let relayed = relay::finish(run).await;
                    let row = format!(
                        "ROW\t{label}\t{index}\t{}\t{start}\t{outcome}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                        pace.rate_cell(),
                        ms(fetched.times.dial),
                        ms(fetched.times.head),
                        ms(fetched.times.body),
                        fetched.times.total.as_millis(),
                        relayed.bytes(),
                        ms(relayed.first_byte()),
                        ms(relayed.last_byte()),
                        ms(relayed.end()),
                        relayed.longest_gap().as_millis(),
                        relayed.end_kind().row(),
                        ms(relayed.stopped()),
                        relayed
                            .drained()
                            .map_or_else(|| "-".to_owned(), |bytes| bytes.to_string()),
                    );
                    print!("{row}");
                    out.lock()
                        .expect("the row file")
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
