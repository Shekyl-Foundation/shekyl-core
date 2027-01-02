// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A rig for the stem places: two outbound sessions with this node's
//! successor known, inbound peers opened before the clock was frozen, and
//! far sides that read at a link's pace.

use std::thread;
use std::time::Duration;

use shekyl_p2p_session::harness::Wire;
use shekyl_p2p_session::Command;

use super::{batch_of, blob, id_of, outbound_tor, Batch, Build, Draws, Rig, SETTLE};

/// A draw word above the fluff percentage: every epoch is a stem epoch.
pub const FIXED_WORD: u64 = (1 << 62) + 50;

/// One transaction: `len` bytes, its first byte `tag`, which is its id in
/// the fake pool.
pub fn sized(tag: u8, len: usize) -> Vec<u8> {
    let mut bytes = blob(tag);
    bytes.resize(len, tag);
    bytes
}

/// The pieces a second a flooded successor's link takes: about the floor
/// a Tor circuit was measured at, 7,000 to 10,000 B/s (`BA-T62`), in
/// cells of about 1 KiB. The rig's wire otherwise takes everything at
/// once, and a pace that doubles under a backlog then empties any flood.
pub const LINK_PIECES_A_SECOND: usize = 10;

/// A rig with two outbound sessions and this node's successor known.
pub struct Scene {
    pub rig: Rig,
    /// This node's own transactions go here first.
    pub successor: Wire,
    /// The other outbound session.
    pub other: Wire,
    /// Inbound peers, opened before the clock was frozen.
    pub inbound: Vec<Wire>,
}

/// Tor on: one onion session and one clearnet session, and this node's
/// own transactions go to the onion. Tor off: two clearnet sessions, and
/// the first own transaction shows which is the successor.
pub fn scene(tor: bool) -> Scene {
    let rig = Rig::build(Build {
        draws: Draws::Fixed(FIXED_WORD),
        hidden: tor,
        ..Build::default()
    });
    let mut one = if tor {
        rig.outbound_to(outbound_tor(1))
    } else {
        rig.outbound(1)
    };
    let mut two = rig.outbound(2);
    let inbound: Vec<Wire> = (10..16).map(|last| rig.inbound(last)).collect();
    thread::sleep(SETTLE);
    rig.freeze();
    rig.advance(Duration::from_secs(1));
    let probe = blob(0x01);
    assert!(rig.relay.relay_local(
        id_of(&probe),
        probe.clone(),
        shekyl_relay::EmbargoShape::MODAL
    ));
    let mut read = rig.batches_after_one(&mut [&mut one, &mut two], "this node's probe");
    let (on_two, on_one) = (read.pop().expect("two"), read.pop().expect("two"));
    match (on_one.len(), on_two.len()) {
        (1, 0) => Scene {
            rig,
            successor: one,
            other: two,
            inbound,
        },
        (0, 1) => {
            assert!(!tor, "with Tor on, this node's own goes to the onion");
            Scene {
                rig,
                successor: two,
                other: one,
                inbound,
            }
        }
        other => panic!("one stem to one successor, read {other:?}"),
    }
}

/// Every relayed notice `wire` has whole now, without waiting.
pub fn drain(rig: &Rig, wire: &mut Wire) -> Vec<Batch> {
    let mut out = Vec::new();
    while let Some(heard) = rig.read_within(wire, Duration::from_millis(3)) {
        if !heard.reply
            && matches!(
                heard.command,
                Command::StemTransaction | Command::NewTransactions
            )
        {
            out.push(batch_of(&heard));
        }
    }
    out
}
