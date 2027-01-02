// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Reading, case 4: with no attacker, how often a stem finds both of its
//! successor's places out. Its own binary, so the process-wide log
//! capture counts only this run's events.

mod support;

use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::Duration;

use shekyl_draw_rng::{RelayRng, SplitMix64};
use shekyl_tx_weight::{predict_size_and_weight, InputCount, OutputCount, ProofLayers};
use shekyl_wire::transaction::TX_WEIGHT_LIMIT;
use support::crowding::{drain, scene};
use support::{id_of, stem_notice, Sink};

/// The line the relay writes when a stem finds both places out.
const PLACES_OUT: &str = "a stem notice found its session's 2019 places out";

/// Transactions an hour through this node: the brief's high step, all of
/// it, which is more than one node of a network relays.
const AN_HOUR: f64 = 716.0;

/// The curve tree's depth the sizes are read at.
const DEPTH: u8 = 4;

/// The harness's input cap: consensus inputs per transaction.
const INPUT_CAP: usize = 22;

/// The harness's chance of each further input (`draw_continue`).
const DRAW_CONTINUE: f64 = 0.85;

fn captured() -> Arc<Mutex<Vec<u8>>> {
    static LOG: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();
    Arc::clone(LOG.get_or_init(|| {
        let log = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&log);
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(move || Sink(Arc::clone(&sink)))
            .finish();
        tracing::subscriber::set_global_default(subscriber).expect("the one subscriber");
        log
    }))
}

fn one_at_a_time() -> MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A uniform draw in `[0, 1)`.
#[allow(clippy::cast_precision_loss)] // 53 bits and 2^53, both exact.
fn unit(rng: &mut SplitMix64) -> f64 {
    let top = (rng.next_u64() >> 11) as f64;
    top / (1u64 << 53) as f64
}

/// One transaction's wire size, drawn as the stressnet harness draws its
/// sends in its second-iteration run (`alpha13_fleet_iter2.yaml`, stakes
/// off, the stake share left out of the mix): payment 0.65, several
/// outputs 0.15, consolidation 0.15. A payment or several-output send's
/// input count is the harness's geometric draw (each further input with
/// chance 0.85, up to the cap of 22); a payment has one recipient and the
/// change, a several-output send 3 to 8 recipients and the change. A
/// consolidation sweeps the cap's worth of inputs to the wallet itself,
/// with change: the harness takes the largest count that funds it, and
/// its wallets hold more outputs than the cap. A shape over the weight
/// limit (`TX_WEIGHT_LIMIT`) is sent with fewer inputs.
fn drawn_size(rng: &mut SplitMix64) -> usize {
    let pick = unit(rng) * 0.95;
    let drawn_inputs = |rng: &mut SplitMix64| {
        let mut inputs = 1;
        while inputs < INPUT_CAP && unit(rng) < DRAW_CONTINUE {
            inputs += 1;
        }
        inputs
    };
    let (inputs, outputs) = if pick < 0.65 {
        (drawn_inputs(rng), 2)
    } else if pick < 0.80 {
        let recipients = 3 + usize::try_from(rng.next_u64() % 6).expect("small");
        (drawn_inputs(rng), recipients + 1)
    } else {
        (INPUT_CAP, 2)
    };
    // No pool admits a transaction heavier than the weight limit, and the
    // wallet builds none: a shape over it is sent with fewer inputs, as
    // the harness tries fewer when the drawn count fits no send.
    let mut inputs = inputs;
    loop {
        let (size, weight) = predict_size_and_weight(
            InputCount::clamped(inputs),
            OutputCount::clamped(outputs),
            ProofLayers::known(DEPTH),
            0,
        );
        if weight <= TX_WEIGHT_LIMIT || inputs == 1 {
            return size;
        }
        inputs -= 1;
    }
}

/// A transaction of `len` bytes whose fake-pool id is `n`'s.
fn numbered(n: u32, len: usize) -> Vec<u8> {
    let [a, b, c, d] = n.to_be_bytes();
    let mut bytes = vec![0x80, a, b, c, d];
    bytes.resize(len, 0x80);
    bytes
}

/// What an hour of load did.
#[derive(Debug, Default)]
struct Load {
    stems_offered: u32,
    places_out_lines: usize,
    own_sent: u32,
    own_late: u32,
    own_worst: Duration,
    /// This node's own that showed first as a fluff: broadcast without
    /// having been stemmed.
    own_fluffed_first: u32,
    /// The peers' transactions' bytes, a second, averaged over the hour.
    offered_bytes_a_second: usize,
    /// The first session the run saw closed, and the second it saw it:
    /// the run ends there.
    closed: Option<(u64, &'static str)>,
}

/// One simulated hour, a second at a time: peers' stems at [`AN_HOUR`],
/// this node's own every 180 s, both outbound far sides reading
/// `pieces` a second.
fn an_hour(tor: bool, pieces: usize) -> Load {
    let log = captured();
    let from = log.lock().expect("the log").len();
    let mut scene = scene(tor);
    scene.successor.stall(true);
    scene.other.stall(true);
    let mut rng = SplitMix64::new(0x10ad);
    let mean_gap = 3_600.0 / AN_HOUR;
    let mut next_arrival = -mean_gap * (1.0 - unit(&mut rng)).ln();
    let mut load = Load::default();
    let mut own: Vec<(Vec<u8>, u64)> = Vec::new();
    let mut n = 0u32;
    let mut offered = 0usize;
    for second in 0..3_600u64 {
        #[allow(clippy::cast_precision_loss)] // Seconds in an hour.
        let now = second as f64;
        while next_arrival <= now {
            let len = drawn_size(&mut rng);
            offered += len;
            let tx = numbered(n, len);
            n += 1;
            let at = usize::try_from(rng.next_u64() % 6).expect("small");
            scene.inbound[at].inject_blocking(stem_notice(tx));
            load.stems_offered += 1;
            next_arrival += -mean_gap * (1.0 - unit(&mut rng)).ln();
        }
        if second % 180 == 0 {
            let tx = numbered(n, drawn_size(&mut rng));
            n += 1;
            assert!(scene.rig.relay.relay_local(
                id_of(&tx),
                tx.clone(),
                shekyl_relay::EmbargoShape::MODAL
            ));
            own.push((tx, second));
            load.own_sent += 1;
        }
        scene.successor.let_through(pieces);
        scene.other.let_through(pieces);
        let board = scene.rig.layer.board();
        let gone = [
            ("successor", &scene.successor),
            ("other outbound", &scene.other),
        ]
        .into_iter()
        .chain(scene.inbound.iter().map(|wire| ("an inbound peer", wire)))
        .find(|(_, wire)| board.get(wire.id).is_none());
        if let Some((name, _)) = gone {
            load.closed = Some((second, name));
            break;
        }
        let mut read: Vec<(Vec<u8>, bool)> = Vec::new();
        let as_read = |batch: support::Batch| {
            let fluff = batch.fluff;
            batch.txs.into_iter().map(move |tx| (tx, fluff))
        };
        for wire in [&mut scene.successor, &mut scene.other] {
            read.extend(drain(&scene.rig, wire).into_iter().flat_map(as_read));
        }
        for wire in &mut scene.inbound {
            read.extend(drain(&scene.rig, wire).into_iter().flat_map(as_read));
        }
        own.retain(|(tx, sent)| {
            if let Some((_, fluff)) = read.iter().find(|(r, _)| r == tx) {
                if *fluff {
                    load.own_fluffed_first += 1;
                }
                let waited = Duration::from_secs(second - sent);
                load.own_worst = load.own_worst.max(waited);
                if waited > Duration::from_secs(60) {
                    load.own_late += 1;
                }
                false
            } else {
                true
            }
        });
        scene.rig.advance(Duration::from_secs(1));
        thread::sleep(Duration::from_millis(2));
    }
    load.own_late += u32::try_from(own.len()).expect("few");
    let text = String::from_utf8_lossy(&log.lock().expect("the log")[from..]).into_owned();
    load.places_out_lines = text.matches(PLACES_OUT).count();
    load.offered_bytes_a_second = offered / 3_600;
    load
}

fn reading(tor: bool, pieces: usize) {
    let _serial = one_at_a_time();
    let load = an_hour(tor, pieces);
    eprintln!(
        "READING case 4, Tor {}, far sides at {pieces} pieces/s: {load:?}",
        if tor { "on" } else { "off" }
    );
}

#[test]
#[ignore = "a measurement, not a gate: an hour of simulated load, minutes of wall clock; run by hand, figures in DAEMON_RELAY_PRIVACY.md 12.12"]
fn reading_case_4_tor_off_at_the_floor() {
    reading(false, 10);
}

#[test]
#[ignore = "a measurement, not a gate: an hour of simulated load, minutes of wall clock; run by hand, figures in DAEMON_RELAY_PRIVACY.md 12.12"]
fn reading_case_4_tor_on_at_the_floor() {
    reading(true, 10);
}

#[test]
#[ignore = "a measurement, not a gate: an hour of simulated load, minutes of wall clock; run by hand, figures in DAEMON_RELAY_PRIVACY.md 12.12"]
fn reading_case_4_tor_off_at_ten_times_the_floor() {
    reading(false, 100);
}

#[test]
#[ignore = "a measurement, not a gate: an hour of simulated load, minutes of wall clock; run by hand, figures in DAEMON_RELAY_PRIVACY.md 12.12"]
fn reading_case_4_tor_on_at_ten_times_the_floor() {
    reading(true, 100);
}
