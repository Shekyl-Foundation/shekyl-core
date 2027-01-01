// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Serve-pace probe, the holder: `REQUESTER_PROGRESS.md` §8 item 1, the
//! pre-flight's Windows record (Rick, 2026-12-26).
//!
//! Ignored by default. It is a measurement instrument, not a test: it
//! serves until told to stop and asserts only that its own subject exists
//! (the onion is confirmed before it says it is ready, and the instance is
//! down when it says it stopped). Run by hand, in release:
//!
//! ```text
//! SERVE_PACE_TOR=<the pinned tor binary> SERVE_PACE_DIR=<an empty directory> \
//!   cargo test --release --locked -p shekyl-p-loopback \
//!   --test serve_pace serve_pace_holder -- --ignored --nocapture
//! ```
//!
//! `SERVE_PACE_DIR` must be a directory no other account can write (on
//! Windows, one under the running account's profile): the persona's Tor
//! refuses a root another account can write, and never tightens it.
//!
//! What runs is production's serving path end to end:
//! `PersonaServingHost::start` binds the endpoint on its own serving
//! runtime and launches the persona's Tor from `SERVE_PACE_TOR`, which is
//! checked against the pin before every launch (`PinSource::Discover`).
//! The served bytes come from a real `BodyStore` holding
//! [`full_shard_body`], a shard the size of a full one. Three things are
//! the probe's and not a wallet's: the receipt key is the ephemeral test
//! signer, the serve-set is one shard pinned in an ephemeral leaf store,
//! and the daemon tip the anchor gate reads is stamped at a fixed height
//! (no node is read).
//!
//! In `SERVE_PACE_DIR` the holder writes `holder-info.txt` once the onion
//! is confirmed: the onion, its key, the receipt key and the anchor a
//! requester must send. A file `want-<label>` there is answered with
//! `counters-<label>.txt`, one reading of the endpoint's nine totals, and
//! removed. A file `stop` shuts the host down; `stopped.txt` says how. Each
//! file the holder writes ends with a line `end`.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::shard::{full_shard_body, FULL_SHARD_ID};
use shekyl_curve_tree::{
    leaves_per_segment, BlockHeight, Gindex, LeafEntry, LeafStore, OutputIdentity, TargetKind,
};
use shekyl_onion_key::OnionKeypair;
use shekyl_p_host::{
    DaemonTipCache, FirstInProcess, OnionIdentity, OnionReading, PersonaLine, PersonaLines,
    PersonaServing, PersonaServingHost, PersonaTor, PinReport, PinSource, Predecessor,
    PriorityFailures, ReportedSet, ServeCounters, ServeSetPinner, ServeSocketPlace, StoreFacts,
    StoreIdentity, TorPosture,
};
use shekyl_p_serve::{HeldShardSource, TestReceiptKeySigner};
use shekyl_p_store::{BodyStore, StoreKey};
use shekyl_timing_engine::{EngineService, MonotonicClock};
use shekyl_types::{PSlot, ShardId};

/// The daemon tip the anchor gate reads. Any height past the anchor depth;
/// the requester anchors at `TIP − PASS_ANCHOR_DEPTH_BLOCKS`.
pub(crate) const TIP: u64 = 10_000;
/// How long a stamp stands before the gate refuses it.
const TIP_AGE_BOUND: Duration = Duration::from_secs(3_600);
/// How often the holder stamps the tip again, well inside the bound.
const TIP_RESTAMP: Duration = Duration::from_secs(60);
/// How long the holder waits for its onion to be confirmed before it
/// gives up. A first bootstrap and publish on a cold Tor directory.
pub(crate) const PUBLISH_WAIT: Duration = Duration::from_secs(20 * 60);
/// How often the holder looks for `want-*` and `stop`.
pub(crate) const POLL: Duration = Duration::from_millis(500);
/// The virtual port the onion publishes, as a wallet's does.
pub(crate) const VIRTUAL_PORT: u16 = 80;
/// Per-circuit stream cap, as the composition tests set it.
pub(crate) const MAX_STREAMS: u16 = 8;

pub(crate) fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after 1970")
        .as_millis()
}

pub(crate) fn say(text: &str) {
    println!("{} {text}", now_ms());
}

/// A full segment of distinct leaves, so segment 0 freezes and can be
/// pinned.
fn segment_entries() -> Vec<LeafEntry> {
    (0..leaves_per_segment())
        .map(|i| {
            let gindex = u64::try_from(i).expect("index fits u64");
            let mut leaf = [1u8; 128];
            leaf[..8].copy_from_slice(&(gindex + 1).to_le_bytes());
            LeafEntry {
                gindex: Gindex::from_raw(gindex),
                maturity: BlockHeight::from_raw(0),
                creation_height: BlockHeight::from_raw(0),
                leaf,
                identity: OutputIdentity {
                    output_key: shekyl_curve_tree::OneTimePubkey::from_bytes([1u8; 32]),
                    commitment: Some(shekyl_curve_tree::CommitmentBytes::from_bytes([2u8; 32])),
                    cm: [3u8; 32],
                    target: TargetKind::TaggedKey,
                },
            }
        })
        .collect()
}

fn identity_of(store: &Arc<LeafStore>) -> StoreIdentity {
    StoreIdentity::new(u64::try_from(Arc::as_ptr(store).addr()).expect("address fits u64"))
}

/// The serve-set: [`FULL_SHARD_ID`] alone, pinned in the leaf store.
struct OneShardPinner {
    store: Arc<LeafStore>,
}

impl ServeSetPinner for OneShardPinner {
    async fn pin_serve_set(&self) -> Result<PinReport, String> {
        let shard_ids = vec![FULL_SHARD_ID];
        let outcomes = self
            .store
            .pin_serve_set(&shard_ids)
            .map_err(|e| format!("{e:?}"))?;
        Ok(PinReport {
            set: ReportedSet::ShardList {
                shard_ids,
                outcomes,
            },
            as_of_height: BlockHeight::from_raw(TIP),
            store: identity_of(&self.store),
        })
    }

    async fn store_facts(&self, claimed: Vec<u64>) -> Result<StoreFacts, String> {
        let read = |e: shekyl_curve_tree::StoreError| format!("{e:?}");
        Ok(StoreFacts {
            store: identity_of(&self.store),
            sync_tip_height: self.store.sync_tip_height().map_err(read)?,
            prune_disabled: self.store.prune_disabled().map_err(read)?,
            next_freeze_seg: self.store.next_freeze_seg().map_err(read)?,
            members_missing_pins: self.store.members_missing_pins(&claimed).map_err(read)?,
        })
    }

    async fn pruned_frozen_segments(&self) -> Result<(StoreIdentity, Vec<u64>), String> {
        let pruned = self
            .store
            .pruned_frozen_segments()
            .map_err(|e| format!("{e:?}"))?;
        Ok((identity_of(&self.store), pruned))
    }
}

/// The instance's lines, on standard output with the time.
struct PrintedLines;

impl PersonaLines for PrintedLines {
    fn line(&self, line: PersonaLine) {
        say(&format!("tor-line {line:?}"));
    }
}

/// The holder's disk is not what is measured.
#[expect(
    clippy::unnecessary_wraps,
    reason = "the shape of the instance's free-space probe"
)]
fn plenty(_path: &Path) -> std::io::Result<u64> {
    Ok(u64::MAX)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        write!(out, "{b:02x}").expect("write to a String");
        out
    })
}

fn counters_text(label: &str, c: &ServeCounters) -> String {
    format!(
        "label {label}\nutc_ms {}\nserved {}\nrefused {}\nnot_held {}\nlookup_failures {}\n\
         sign_failures {}\nlate_sign_failures {}\naccept_errors {}\npause_cuts {}\n\
         slow_cuts {}\nwhole_response_cuts {}\n",
        now_ms(),
        c.served,
        c.refused,
        c.not_held,
        c.lookup_failures,
        c.sign_failures,
        c.late_sign_failures,
        c.accept_errors,
        c.pause_cuts,
        c.slow_cuts,
        c.whole_response_cuts,
    )
}

/// Write `text` to `path`, a name nothing has written before, closed by an
/// `end` line: a reader takes the file only once that line is there.
pub(crate) fn publish(path: &Path, text: &str) {
    std::fs::write(path, format!("{text}end\n")).expect("write the file");
}

pub(crate) fn env_path(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("{name} is not set")))
}

#[test]
#[ignore = "RQP §8 item 1 serve-pace holder: a measurement, run by hand with SERVE_PACE_TOR and SERVE_PACE_DIR set"]
fn serve_pace_holder() {
    let tor_binary = env_path("SERVE_PACE_TOR");
    let dir = env_path("SERVE_PACE_DIR");
    assert!(
        tor_binary.is_file(),
        "SERVE_PACE_TOR names no file: {}",
        tor_binary.display()
    );
    assert!(dir.is_dir(), "SERVE_PACE_DIR is not a directory");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("the probe's runtime");
    runtime.block_on(hold(tor_binary, dir));
}

async fn hold(tor_binary: PathBuf, dir: PathBuf) {
    let engine = EngineService::start(MonotonicClock::new());

    let store = Arc::new(LeafStore::open_ephemeral().expect("open the leaf store"));
    store
        .append_block_deltas(&segment_entries(), &[], &[], BlockHeight::from_raw(TIP))
        .expect("freeze segment 0");
    let pinner = OneShardPinner {
        store: Arc::clone(&store),
    };

    let body = full_shard_body();
    let bodies = BodyStore::open_ephemeral(StoreKey::from_bytes([0x22; 32])).expect("body store");
    bodies
        .put_shard(ShardId::from_raw(FULL_SHARD_ID), &body)
        .expect("hold the full shard");

    let key = Arc::new(TestReceiptKeySigner::ephemeral(BlockHeight::from_raw(0)));
    let receipt_key = key.public_key().to_canonical_bytes();
    let tip = Arc::new(DaemonTipCache::new(TIP_AGE_BOUND));
    tip.stamp_synced(BlockHeight::from_raw(TIP));

    let identity =
        OnionIdentity::from_keypair(OnionKeypair::ephemeral().expect("the OS random source"));
    let tor = PersonaTor {
        root: dir.join("tor"),
        pin: PinSource::Discover(Some(tor_binary)),
        engine: engine.handle(),
        free_space: plenty,
        lines: Arc::new(PrintedLines),
    };
    let host = PersonaServingHost::start(
        tor,
        PersonaServing {
            slot: PSlot::from_raw(0),
            identity,
            virtual_port: VIRTUAL_PORT,
            max_streams: MAX_STREAMS,
            key,
            tip: Arc::clone(&tip),
            bodies: Arc::new(bodies) as Arc<dyn HeldShardSource>,
            // Only the socket's name reads it; the probe serves no chain.
            network_name: shekyl_network::Network::Regtest.name_id(),
            // Where a serving wallet run as a person binds.
            socket_place: ServeSocketPlace::Session,
        },
        pinner,
        &PriorityFailures::new(),
        Predecessor::First(FirstInProcess::for_test()),
    )
    .await
    .unwrap_or_else(|failed| panic!("the host did not start: {:?}", failed.error));
    let onion = host.service_id().hostname();
    say(&format!("started; serving on {:?}", host.serve_target()));

    // Rule 47: the run's subject is an onion a requester can reach. A host
    // whose Tor never came up still returns from `start`, so "ready" waits
    // for the instance's own confirmation that directories hold the
    // descriptor.
    // An instance that ended (a refused root, a binary that fails the pin)
    // ends the run at once, naming why, rather than at the wait's end.
    let readings = host.onion_readings();
    let posture = host.posture();
    let waited = tokio::time::Instant::now();
    let mut last_said = None;
    loop {
        let reading = readings.read();
        let now = posture.borrow().clone();
        if last_said.as_ref() != Some(&(reading, now.clone())) {
            say(&format!("waiting: reading {reading:?}, posture {now:?}"));
            last_said = Some((reading, now.clone()));
        }
        if reading == OnionReading::Confirmed {
            break;
        }
        assert!(
            !matches!(now, TorPosture::Ended { .. } | TorPosture::Stopped),
            "the persona's Tor is down before the onion was confirmed: {now:?}"
        );
        assert!(
            waited.elapsed() < PUBLISH_WAIT,
            "the onion was not confirmed in {PUBLISH_WAIT:?}: last reading {reading:?}, posture {now:?}"
        );
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    let endpoint = shekyl_onion_v3::v3_pubkey(&onion).expect("the host's onion is a v3 hostname");
    publish(
        &dir.join("holder-info.txt"),
        &format!(
            "onion {onion}\nendpoint {}\nreceipt_key {}\ntip {TIP}\nshard {FULL_SHARD_ID}\n\
             body_len {}\nconfirmed_utc_ms {}\n",
            hex(&endpoint),
            hex(&receipt_key),
            body.len(),
            now_ms(),
        ),
    );
    say("ready: onion confirmed, holder-info.txt written");

    let mut restamped = tokio::time::Instant::now();
    let mut last_said = ServeCounters::default();
    loop {
        if restamped.elapsed() >= TIP_RESTAMP {
            tip.stamp_synced(BlockHeight::from_raw(TIP));
            restamped = tokio::time::Instant::now();
        }
        let counters = host.counters();
        if counters != last_said {
            say(&format!("counters {counters:?}"));
            last_said = counters;
        }
        for entry in std::fs::read_dir(&dir).expect("read SERVE_PACE_DIR") {
            let entry = entry.expect("a directory entry");
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(label) = name.strip_prefix("want-") {
                let reading = host.counters();
                publish(
                    &dir.join(format!("counters-{label}.txt")),
                    &counters_text(label, &reading),
                );
                std::fs::remove_file(entry.path()).expect("remove the want file");
                say(&format!("read for {label}: {reading:?}"));
            }
        }
        if dir.join("stop").exists() {
            break;
        }
        tokio::time::sleep(POLL).await;
    }

    let last = host.counters();
    let stopped = host.shutdown().await;
    let verdict = match &stopped {
        Ok(_dropped) => "onion dropped".to_owned(),
        Err(still_up) => format!("STILL UP: {still_up:?}"),
    };
    publish(
        &dir.join("stopped.txt"),
        &format!("{verdict}\n{}", counters_text("final", &last)),
    );
    say(&format!("stopped: {verdict}"));
    assert!(stopped.is_ok(), "the instance was still up at shutdown");
}
