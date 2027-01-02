// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A shape the verification table did not measure is ordinary traffic: it
//! takes the costliest embargo and logs nothing (Rick, 2027-01-02). Its own
//! binary, so the process-wide subscriber below sees every event the
//! relay's threads emit, and the alarm, raised once a process, has not
//! been spent by another test.

mod support;

use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::Duration;

use shekyl_relay::{costliest, transit_ms, ConnectorId, EmbargoShape, HopCarrier};
use shekyl_relay_privacy::params::DandelionParams;
use shekyl_relay_privacy::schedule::EmbargoTimer;
use shekyl_relay_privacy::verify_cost::GENESIS_TREE_DEPTH;
use support::{blob, id_of, Build, Draws, FixedDraw, Rig, Sink, SETTLE};

/// The word every draw is fixed at: a quarter of the way up the range, and
/// a stem epoch (its remainder by 100 is above the fluff percentage).
const FIXED_WORD: u64 = (1 << 62) + 50;

/// Every event this process emits, as text.
fn captured() -> Arc<Mutex<Vec<u8>>> {
    static LOG: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();
    Arc::clone(LOG.get_or_init(|| {
        let log = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&log);
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || Sink(Arc::clone(&sink)))
            .finish();
        tracing::subscriber::set_global_default(subscriber).expect("the one subscriber");
        log
    }))
}

/// The clearnet embargo a shape draws at [`FIXED_WORD`], carrier off: the
/// production timer's own draw, from time zero.
fn fixed_embargo(inputs: usize, layers: u32) -> Duration {
    let transit = transit_ms(ConnectorId::Clearnet).expect("clearnet is a stem path");
    let params = DandelionParams::for_shape(inputs, layers, transit, HopCarrier::Off)
        .expect("a priced cell");
    let timer = EmbargoTimer::adopted(&params);
    Duration::from_millis(timer.deadline(0, &mut FixedDraw(FIXED_WORD)))
}

/// **A three-output spend takes the costliest embargo and raises nothing.**
/// The table measured two outputs only, so a three-output spend is a kind
/// it did not measure: ordinary traffic, whose log line would put the time
/// of this node's own send on disk. This node sends one through the
/// running owner on a fixed draw; it is held past the modal deadline, held
/// to a millisecond before the costliest one, and re-stemmed to the
/// alternate at it. The capture sees the stem's own event, and no line
/// names the alarm.
///
/// Red edits: raise `relay_embargo_shape_unpriced` for every unpriced
/// shape in `EmbargoShape::timer` (the log assertion); price an unpriced
/// shape at `EmbargoShape::MODAL` (the fire at the modal deadline).
#[test]
fn a_three_output_spend_takes_the_costliest_embargo_and_raises_nothing() {
    let log = captured();
    let EmbargoShape::Spend { inputs, layers, .. } = costliest() else {
        panic!("the costliest shape is a spend");
    };
    let embargo = fixed_embargo(inputs, layers);
    let modal = fixed_embargo(1, GENESIS_TREE_DEPTH);
    assert!(
        modal + Duration::from_secs(1) < embargo,
        "fixture: the modal deadline, {modal:?}, is well before the costliest, {embargo:?}"
    );

    let rig = Rig::build(Build {
        draws: Draws::Fixed(FIXED_WORD),
        ..Build::default()
    });
    let mut one = rig.outbound(1);
    let mut two = rig.outbound(2);
    thread::sleep(SETTLE);
    rig.freeze();
    rig.advance(Duration::from_secs(1));

    let three_outputs = EmbargoShape::Spend {
        inputs: 1,
        layers: GENESIS_TREE_DEPTH,
        outputs: 3,
    };
    assert!(
        rig.relay
            .relay_local(id_of(&blob(7)), blob(7), three_outputs),
        "the owner took it"
    );
    support::wait_until("the stem was recorded", || {
        rig.snapshot().stem_in_flight == 1
    });
    let mut read = rig.batches_after_one(&mut [&mut one, &mut two], "the stem");
    let (second, first) = (read.pop().expect("two"), read.pop().expect("two"));
    let mut alternate = match (first.len(), second.len()) {
        (1, 0) => two,
        (0, 1) => one,
        other => panic!("one stem to one successor, read {other:?}"),
    };

    // Past the modal deadline, and a millisecond short of the costliest:
    // nothing more leaves.
    rig.advance(modal + Duration::from_secs(1));
    assert!(
        rig.quiet(&mut alternate),
        "past the modal deadline, the alternate hears nothing"
    );
    let short_of_it = embargo
        .checked_sub(modal + Duration::from_secs(1) + Duration::from_millis(1))
        .expect("the costliest deadline is over a second past the modal");
    rig.advance(short_of_it);
    assert!(
        rig.quiet(&mut alternate),
        "a millisecond before the costliest deadline, the alternate hears nothing"
    );
    assert!(rig.pool.shown().is_empty(), "and the pool shows nothing");

    // At it: one re-stem to the alternate.
    rig.advance(Duration::from_millis(1));
    let again = rig.read_batch(&mut alternate);
    assert!(!again.fluff, "the first fire re-stems");
    assert_eq!(again.txs, vec![blob(7)]);

    let text = String::from_utf8_lossy(&log.lock().expect("the log")).into_owned();
    assert!(
        text.contains("a stem was sent"),
        "the capture saw the stem's own event, so an empty log cannot pass:\n{text}"
    );
    assert!(
        !text.contains("relay_embargo_shape_unpriced"),
        "a three-output spend is ordinary traffic and raises nothing:\n{text}"
    );
}
