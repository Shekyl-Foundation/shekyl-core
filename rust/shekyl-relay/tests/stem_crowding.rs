// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Whether a peer can crowd this node's own stems on the ordinary path:
//! the carrier off, as on every normal node (`DAEMON_RELAY_PRIVACY.md`
//! §12.12). A session has two places for stem notices. A stem that finds
//! both out waits, in its successor's queue and under its embargo, and
//! takes the first place that comes back in its source's turn.
//!
//! The gates are the flooding cases, with Tor on and off. The readings
//! beside them print what a run saw and assert nothing; they are run by
//! hand, and their figures are in §12.12.

mod support;

use std::thread;
use std::time::Duration;

use shekyl_link::PLACES_A_NOTICE;
use shekyl_p2p_session::harness::Wire;
use shekyl_relay::{transit_ms, ConnectorId};
use shekyl_relay_privacy::params::DandelionParams;
use shekyl_relay_privacy::schedule::EmbargoTimer;
use support::crowding::{drain, scene, sized, Scene, FIXED_WORD, LINK_PIECES_A_SECOND};
use support::{blob, id_of, stem_notice, Batch, FixedDraw, Rig};

/// The embargo a stem to `connector` draws under the rig's fixed word: the
/// production timer's own draw. Every wait in these runs is this long.
fn embargo(connector: ConnectorId) -> Duration {
    let transit = transit_ms(connector).expect("a stem path");
    let timer = EmbargoTimer::adopted(&DandelionParams::adopted_for_transit_ms(transit));
    Duration::from_millis(timer.deadline(0, &mut FixedDraw(FIXED_WORD)))
}

/// The connector this node's own transaction goes out on first.
fn own_connector(tor: bool) -> ConnectorId {
    if tor {
        ConnectorId::Tor
    } else {
        ConnectorId::Clearnet
    }
}

/// An inbound peer whose stems go to the successor (`to_successor`) or to
/// the other outbound: the scene's inbound peers are tried in turn, each
/// with a one-cell probe stem. The peers tried and not taken stay in the
/// scene.
fn attacker_on(scene: &mut Scene, to_successor: bool, tag: &mut u8) -> Wire {
    for at in 0..scene.inbound.len() {
        let probe = blob(*tag);
        *tag += 1;
        scene.inbound[at].inject_blocking(stem_notice(probe.clone()));
        // A session's next cell waits its turn on the paced clock.
        support::wait_until("the probe was admitted", || {
            scene.rig.pool.admits().contains(&probe)
        });
        thread::sleep(Duration::from_millis(50));
        scene.rig.advance(Duration::from_secs(1));
        let mut read = scene.rig.batches_after_one(
            &mut [&mut scene.successor, &mut scene.other],
            "a peer's probe stem",
        );
        let on_other = read.pop().expect("two");
        let on_successor = read.pop().expect("two");
        let landed_on_successor = on_successor.iter().any(|b| b.txs == vec![probe.clone()]);
        let landed_on_other = on_other.iter().any(|b| b.txs == vec![probe.clone()]);
        assert!(
            landed_on_successor != landed_on_other,
            "the peer's probe was stemmed to one: {on_successor:?} {on_other:?}"
        );
        if landed_on_successor == to_successor {
            return scene.inbound.swap_remove(at);
        }
    }
    panic!("no inbound peer's stems went where they were wanted");
}

/// What one run saw.
#[derive(Debug, Default)]
struct Reading {
    /// When ours first showed, on which wire, and whether as a fluff: a
    /// fluff first is ours broadcast without ever being stemmed.
    ours: Option<(Duration, &'static str, bool)>,
    /// Attacker stems the successor read whole between ours being offered
    /// and ours showing: places that came back while ours waited.
    places_back_while_waiting: usize,
    /// Attacker stems the other outbound read in that time.
    other_took: usize,
    /// When the successor's session left the board, if it did.
    successor_closed: Option<Duration>,
}

/// Offer `ours` as this node's own, then step the clock a second at a time
/// up to `limit`, calling `each_second` before each step, until ours shows
/// on some wire as a fluff, or as a stem.
fn offer_and_watch(
    scene: &mut Scene,
    peers: &mut [&mut Wire],
    ours: &[u8],
    limit: Duration,
    mut each_second: impl FnMut(&Rig, u64),
    mut links: impl FnMut(&Wire, &Wire),
) -> Reading {
    let rig = &scene.rig;
    let successor_id = scene.successor.id;
    assert!(rig.relay.relay_local(
        id_of(ours),
        ours.to_vec(),
        shekyl_relay::EmbargoShape::MODAL
    ));
    let mut reading = Reading::default();
    let mut after = Duration::ZERO;
    let mut second = 0u64;
    loop {
        let look = |name: &'static str, batches: Vec<Batch>, reading: &mut Reading| -> usize {
            let mut others = 0;
            for batch in batches {
                if batch.txs.iter().any(|tx| tx.as_slice() == ours) {
                    reading.ours.get_or_insert((after, name, batch.fluff));
                } else if !batch.fluff {
                    others += 1;
                }
            }
            others
        };
        let on_successor = drain(rig, &mut scene.successor);
        let on_other = drain(rig, &mut scene.other);
        let waiting = reading.ours.is_none();
        let back = look("successor", on_successor, &mut reading);
        let took = look("other outbound", on_other, &mut reading);
        if waiting {
            reading.places_back_while_waiting += back;
            reading.other_took += took;
        }
        for peer in peers.iter_mut() {
            let batches = drain(rig, peer);
            look("an inbound peer", batches, &mut reading);
        }
        if reading.successor_closed.is_none() && rig.layer.board().get(successor_id).is_none() {
            reading.successor_closed = Some(after);
        }
        if reading.ours.is_some() || after >= limit {
            return reading;
        }
        each_second(rig, second);
        links(&scene.successor, &scene.other);
        rig.advance(Duration::from_secs(1));
        after += Duration::from_secs(1);
        second += 1;
        thread::sleep(Duration::from_millis(5));
    }
}

/// A far side that reads at [`LINK_PIECES_A_SECOND`] from now on.
fn slow(wire: &Wire) {
    wire.stall(true);
}

/// The attacker's stems: 64 KiB each, one a second, tags from `first`.
fn flood(peer: &mut Wire, first: u8, second: u64) {
    if let Some(tag) = u8::try_from(second).ok().and_then(|s| first.checked_add(s)) {
        peer.inject_blocking(stem_notice(sized(tag, 64 * 1024)));
    }
}

fn report(case: &str, tor: bool, reading: &Reading) {
    let _ = &reading;
    eprintln!(
        "READING {case}, Tor {}: {reading:?}",
        if tor { "on" } else { "off" }
    );
}

/// **Case 1: one inbound peer keeps sending valid stems to the successor
/// this node's own transaction uses**, faster than that successor's link
/// takes them ([`LINK_PIECES_A_SECOND`]), so its places are out when ours
/// is offered.
fn case_1(tor: bool) -> Reading {
    let mut scene = scene(tor);
    let mut tag = 0x02;
    let mut attacker = attacker_on(&mut scene, true, &mut tag);
    slow(&scene.successor);
    // The flood is under way before ours is offered.
    for s in 0..6 {
        flood(&mut attacker, 0x40, s);
        scene.successor.let_through(LINK_PIECES_A_SECOND);
        scene.rig.advance(Duration::from_secs(1));
        thread::sleep(Duration::from_millis(5));
    }
    let ours = sized(0x30, 4_000);
    let mut idle = std::mem::take(&mut scene.inbound);
    let mut peers: Vec<&mut Wire> = idle.iter_mut().collect();
    let reading = offer_and_watch(
        &mut scene,
        &mut peers,
        &ours,
        Duration::from_secs(900),
        |_, second| flood(&mut attacker, 0x46, second),
        |successor, _| successor.let_through(LINK_PIECES_A_SECOND),
    );
    report("case 1 (successor flooded)", tor, &reading);
    reading
}

/// **Case 2: the same, with the other outbound flooded too** by a second
/// inbound peer, at the same pace.
fn case_2(tor: bool) -> Reading {
    let mut scene = scene(tor);
    let mut tag = 0x02;
    let mut at_successor = attacker_on(&mut scene, true, &mut tag);
    let mut at_other = attacker_on(&mut scene, false, &mut tag);
    slow(&scene.successor);
    slow(&scene.other);
    for s in 0..6 {
        flood(&mut at_successor, 0x40, s);
        flood(&mut at_other, 0xA0, s);
        scene.successor.let_through(LINK_PIECES_A_SECOND);
        scene.other.let_through(LINK_PIECES_A_SECOND);
        scene.rig.advance(Duration::from_secs(1));
        thread::sleep(Duration::from_millis(5));
    }
    let ours = sized(0x30, 4_000);
    let mut idle = std::mem::take(&mut scene.inbound);
    let mut peers: Vec<&mut Wire> = idle.iter_mut().collect();
    let reading = offer_and_watch(
        &mut scene,
        &mut peers,
        &ours,
        Duration::from_secs(900),
        |_, second| {
            flood(&mut at_successor, 0x46, second);
            flood(&mut at_other, 0xA6, second);
        },
        |successor, other| {
            successor.let_through(LINK_PIECES_A_SECOND);
            other.let_through(LINK_PIECES_A_SECOND);
        },
    );
    report("case 2 (successor and other flooded)", tor, &reading);
    reading
}

/// **Reading, case 3: the successor stops reading.** Ours is handed to it
/// and stays out; a second of ours is handed too; a third finds both
/// places out.
fn case_3(tor: bool) {
    let mut scene = scene(tor);
    scene.successor.stall(true);
    let handed = [sized(0x31, 4_000), sized(0x32, 4_000)];
    for tx in &handed {
        assert!(scene.rig.relay.relay_local(
            id_of(tx),
            tx.clone(),
            shekyl_relay::EmbargoShape::MODAL
        ));
        thread::sleep(Duration::from_millis(50));
    }
    let ours = sized(0x33, 4_000);
    let mut idle = std::mem::take(&mut scene.inbound);
    let mut peers: Vec<&mut Wire> = idle.iter_mut().collect();
    let reading = offer_and_watch(
        &mut scene,
        &mut peers,
        &ours,
        Duration::from_secs(900),
        |_, _| {},
        |_, _| {},
    );
    report(
        "case 3 (successor stopped reading), the third of ours",
        tor,
        &reading,
    );
    // The two handed to the stalled successor: when each shows again, on
    // which wire, and whether as a fluff.
    let mut seen: [Option<(u64, &'static str, bool)>; 2] = [None, None];
    for second in 0..900u64 {
        let rig = &scene.rig;
        let mut wires: Vec<(&'static str, &mut Wire)> = vec![
            ("successor", &mut scene.successor),
            ("other outbound", &mut scene.other),
        ];
        for peer in &mut idle {
            wires.push(("an inbound peer", peer));
        }
        for (name, wire) in wires {
            for batch in drain(rig, wire) {
                for (at, tx) in handed.iter().enumerate() {
                    if batch.txs.contains(tx) {
                        seen[at].get_or_insert((second, name, batch.fluff));
                    }
                }
            }
        }
        if seen.iter().all(Option::is_some) {
            break;
        }
        rig.advance(Duration::from_secs(1));
        thread::sleep(Duration::from_millis(5));
    }
    eprintln!(
        "READING case 3, Tor {}, the two handed, seconds after the third showed: {seen:?}",
        if tor { "on" } else { "off" }
    );
}

/// What a flooding case must show: this node's own transaction leaves as a
/// stem, on its successor, before its embargo, behind no more than the
/// stems already out there and one of the flooding peer's turns.
fn taken_in_its_turn(reading: &Reading, tor: bool) {
    let Some((after, on, fluff)) = reading.ours else {
        panic!("ours never left: {reading:?}");
    };
    assert!(
        !fluff,
        "ours was broadcast without being stemmed: {reading:?}"
    );
    assert_eq!(on, "successor", "ours went to its successor: {reading:?}");
    assert!(
        after < embargo(own_connector(tor)),
        "ours left at its turn, not at its timer: {reading:?}"
    );
    assert!(
        reading.places_back_while_waiting <= PLACES_A_NOTICE + 1,
        "ours waited behind the stems already out and one turn of the \
         peer's, not behind its queue: {reading:?}"
    );
}

/// **A peer that floods this node's successor delays this node's own
/// transaction by a turn, not by its embargo** (Tor off). Its valid stems
/// keep the successor's two places out; ours finds none, waits in the
/// successor's queue, and takes a place as one comes back, in its turn.
///
/// Red edits: serve no waiting stem when a place comes back (drop the
/// `serve_waiting` call in `Actor::returned`): ours waits for its timer
/// and is broadcast; queue only for a covered successor (the carrier's
/// `RelayCarrier::Noise` test in `Relay::wait_stem`): the same; let a
/// source keep its turn while it has stems waiting (`LaneQueue::took`):
/// ours waits behind the peer's queue and leaves at its timer.
#[test]
fn a_flooded_successor_takes_this_nodes_stem_in_its_turn() {
    taken_in_its_turn(&case_1(false), false);
}

/// The same with Tor on: this node's own goes to its onion successor.
#[test]
fn a_flooded_onion_successor_takes_this_nodes_stem_in_its_turn() {
    taken_in_its_turn(&case_1(true), true);
}

/// **A peer that floods both stems does not get this node's transaction
/// broadcast** (Tor off). Both outbound sessions' places are kept out by
/// two flooding peers; ours still leaves as a stem, on its successor, in
/// its turn. Red edits: as for
/// `a_flooded_successor_takes_this_nodes_stem_in_its_turn`.
#[test]
fn flooding_both_stems_does_not_broadcast_this_nodes_transaction() {
    taken_in_its_turn(&case_2(false), false);
}

/// The same with Tor on: the onion successor and the clearnet session are
/// flooded. With one onion this node's own has no onion alternate, so the
/// clearnet session is the other stem a relayed transaction uses, not
/// this node's.
#[test]
fn flooding_both_stems_does_not_broadcast_this_nodes_transaction_tor_on() {
    taken_in_its_turn(&case_2(true), true);
}

#[test]
#[ignore = "a reading, not a gate: it asserts nothing; run by hand, figures in DAEMON_RELAY_PRIVACY.md 12.12"]
fn reading_case_3_tor_off() {
    case_3(false);
}

#[test]
#[ignore = "a reading, not a gate: it asserts nothing; run by hand, figures in DAEMON_RELAY_PRIVACY.md 12.12"]
fn reading_case_3_tor_on() {
    case_3(true);
}
