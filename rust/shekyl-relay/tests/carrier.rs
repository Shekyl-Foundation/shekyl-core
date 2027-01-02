// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The relay owner with the covert carrier on (`noise: true`): a stem
//! notice goes one fixed-size window at a time on its successor's lane,
//! never whole, and the owner learns only "sent" or "not sent" from the
//! carrier's verdict (`DAEMON_RELAY_PRIVACY.md` §42, §92.5c; COVER §3.1).
//! A stem that was not sent waits under its embargo, this node's own and
//! a relayed one alike (Rick, 2026-12-23).
//!
//! The cases run through the owner's own surfaces: what the far side of
//! each session reads, what the pool is told (`shown`), and the published
//! stem observations (`stem_in_flight`).
//!
//! The rig's clock is manual. A carrier window goes out only when the
//! clock moves (each channel every 3.3–6.7 s), so "it waits for its lane"
//! is recognised by this: nothing reaches any wire and nothing is shown
//! until the clock moves, and one embargo is armed, the wait's own.

mod support;

use std::cell::{Cell, RefCell};
use std::thread;
use std::time::Duration;

use shekyl_link::PLACES_A_NOTICE;
use shekyl_p2p_session::harness::Wire;
use shekyl_p2p_session::Command;
use shekyl_relay::owner::RelayConfig;
use shekyl_relay::{embargo_fire_wait_secs, transit_ms, ConnectorId, WINDOW};
use shekyl_relay_privacy::params::DandelionParams;
use shekyl_relay_privacy::schedule::EmbargoTimer;
use support::{
    blob, carrier_rig, carrier_rig_from, id_of, new_transactions, Batch, Build, Draws, FixedDraw,
    Rig, SETTLE, STEP,
};

/// Long enough for any one embargo drawn in these tests to have fired.
fn one_embargo() -> Duration {
    Duration::from_secs(u64::from(embargo_fire_wait_secs()))
}

/// Every relayed notice the wires read, in wire order.
fn read_all(rig: &Rig, wires: &mut [&mut Wire]) -> Vec<Batch> {
    wires
        .iter_mut()
        .flat_map(|wire| rig.batches(wire))
        .collect()
}

/// A transaction whose stem notice takes `windows` of the carrier's
/// windows: each carries a little under the window of it.
fn spanning(tag: u8, windows: usize) -> Vec<u8> {
    let blob = vec![tag; (windows - 1) * WINDOW.bytes() + WINDOW.bytes() / 2];
    assert_eq!(
        shekyl_link::windows_for(blob.len() + 16),
        windows,
        "fixture: the notice takes {windows} windows"
    );
    blob
}

/// The batches that carry `blob`.
fn carrying(batches: &[Batch], blob: &[u8]) -> usize {
    batches
        .iter()
        .filter(|batch| batch.txs.iter().any(|tx| tx == blob))
        .count()
}

/// The stems wait for their lanes: no wire read one, the pool was told
/// nothing, and each is under an embargo of its own. A stem sent whole
/// would have been on a successor's wire already; a fluff would have been
/// shown.
fn assert_they_wait_for_a_lane(rig: &Rig, wires: &mut [&mut Wire], stems: usize) {
    thread::sleep(SETTLE);
    let early = read_all(rig, wires);
    assert!(
        early.is_empty(),
        "a stem went out before the clock moved, so it went whole and not \
         by the carrier: {early:?}"
    );
    assert!(
        rig.pool.shown().is_empty(),
        "a stem that waits is not shown: the pool is told nothing yet"
    );
    assert_eq!(
        rig.snapshot().stem_in_flight,
        stems,
        "every stem that waits is under one embargo"
    );
}

/// **A real transaction rides the carrier.**
///
/// Before the clock moves nothing is on any wire: the stem waits for its
/// lane. Once the channel emits, exactly one stem notice (2019) carrying
/// the transaction reaches a successor. The pool is not told: a stem is
/// shown only when its embargo resolves. Everything the two covered
/// sessions were sent is a window: the stem never went whole.
///
/// What edit reds this: send a stem to a covered session whole in
/// `write_stem` (the first assertion sees it before the clock moves, and
/// the last sees a push that is not a window), or send it as a 2002 (the
/// far side reads a fluff notice).
#[test]
fn a_real_transaction_rides_the_carrier_and_is_recorded_when_its_window_goes_out() {
    let rig = carrier_rig();
    let mut first = rig.outbound(1);
    let mut second = rig.outbound(2);
    let sender = rig.inbound(1);
    let sent_before = [first.pushes().len(), second.pushes().len()];
    sender.inject_blocking(new_transactions(vec![blob(3)], false));
    support::wait_until("the blob was admitted", || rig.pool.admits().len() == 1);
    assert_they_wait_for_a_lane(&rig, &mut [&mut first, &mut second], 1);

    let mut carried = Vec::new();
    let arrived = rig.drive(STEP, 30, || {
        carried.extend(read_all(&rig, &mut [&mut first, &mut second]));
        !carried.is_empty()
    });
    assert!(arrived, "no window carrying the stem went out");
    rig.drive(STEP, 10, || false);
    carried.extend(read_all(&rig, &mut [&mut first, &mut second]));
    assert_eq!(
        carrying(&carried, &blob(3)),
        1,
        "exactly one emission carries the transaction: zero means only cover \
         went out, two means it was sent twice: \
         {carried:?}"
    );
    let batch = carried
        .iter()
        .find(|batch| batch.txs == vec![blob(3)])
        .expect("the carried notice is the transaction alone");
    assert!(!batch.fluff, "a carried stem arrives as a stem notice");
    assert!(
        rig.pool.shown().is_empty(),
        "a carried stem is not shown until its embargo resolves"
    );
    let mut emitted = 0;
    for (wire, before) in [&first, &second].into_iter().zip(sent_before) {
        let windows = &wire.pushes()[before..];
        emitted += windows.len();
        assert!(
            windows.iter().all(|len| *len == WINDOW.bytes()),
            "a covered session was sent something that is not a window: {windows:?}"
        );
    }
    assert!(emitted > 0, "fixture: the carrier emitted");
    drop(sender);
}

/// **A held stem that loops back rides the carrier on, as a first
/// receipt's stem does** (Rick, 2027-01-02, item 2). A relayed stem has
/// gone out in its windows and is held under its embargo; another inbound
/// peer sends it back as a stem. The pool verifies it again and answers it
/// as a first receipt. It then waits for its successor's lane as any stem
/// does: nothing is on a wire before the clock moves. Once the clock moves,
/// exactly one more stem notice carrying it arrives, in windows. It is
/// never shown, and the one hold keeps its one embargo.
///
/// What edit reds this: drop a looped stem that cannot be handed now
/// (`forward_stem` not calling `Relay::wait_forward`). A covered successor
/// never takes a stem whole, so no window carries the looped stem, and it
/// stops here until the hold's embargo fires.
#[test]
fn a_looped_stem_rides_the_carrier_on_and_its_hold_stands() {
    let rig = carrier_rig();
    let mut first = rig.outbound(1);
    let mut second = rig.outbound(2);
    let sender = rig.inbound(1);
    let looped = rig.inbound(2);
    sender.inject_blocking(new_transactions(vec![blob(3)], false));
    support::wait_until("the blob was admitted", || rig.pool.admits().len() == 1);
    assert_they_wait_for_a_lane(&rig, &mut [&mut first, &mut second], 1);
    let mut carried = Vec::new();
    let arrived = rig.drive(STEP, 30, || {
        carried.extend(read_all(&rig, &mut [&mut first, &mut second]));
        !carried.is_empty()
    });
    assert!(arrived, "fixture: the first stem rides the carrier");
    rig.drive(STEP, 10, || false);
    carried.extend(read_all(&rig, &mut [&mut first, &mut second]));
    assert_eq!(carrying(&carried, &blob(3)), 1, "fixture: one stem out");

    looped.inject_blocking(new_transactions(vec![blob(3)], false));
    support::wait_until("the looped stem reached the pool", || {
        rig.pool.admits().len() == 2
    });
    assert_they_wait_for_a_lane(&rig, &mut [&mut first, &mut second], 1);
    let mut sent_on = Vec::new();
    let arrived = rig.drive(STEP, 30, || {
        sent_on.extend(read_all(&rig, &mut [&mut first, &mut second]));
        !sent_on.is_empty()
    });
    assert!(arrived, "no window carrying the looped stem went out");
    rig.drive(STEP, 10, || false);
    sent_on.extend(read_all(&rig, &mut [&mut first, &mut second]));
    assert_eq!(
        carrying(&sent_on, &blob(3)),
        1,
        "the looped stem goes on once: {sent_on:?}"
    );
    assert!(
        sent_on.iter().all(|batch| !batch.fluff),
        "it goes on as a stem: {sent_on:?}"
    );
    assert!(rig.pool.shown().is_empty(), "a looped stem shows nothing");
    assert_eq!(
        rig.snapshot().stem_in_flight,
        1,
        "the one hold keeps its one embargo"
    );
    drop((sender, looped));
}

/// **A stem notice stays open across windows while a fluff notice to the
/// same peer goes whole, and nobody is closed** (C.1). The stem notice is
/// its own command, so the session's one unfinished stem does not hold a
/// 2002 back, and the fluff is not a second unfinished message of the
/// stem's command.
///
/// A stem of seven windows is one window in on its successor when another
/// peer's fluff is released to that same successor. The far side reads the
/// fluff notice whole while the stem is still unfinished, the session
/// stays, and the stem notice then finishes whole.
///
/// What edit reds this: encode a stem as a 2002 in `stem_notice` (route a
/// stem as a fluff notice). The far side then reads a fluff notice where
/// the stem notice should be.
#[test]
fn a_stem_notice_stays_open_while_a_fluff_notice_goes_whole() {
    let rig = carrier_rig_from(Build { ..Build::default() });
    let mut first = rig.outbound(1);
    let mut second = rig.outbound(2);
    let stems = rig.inbound(1);
    let fluffs = rig.inbound(2);
    let large = spanning(3, 7);
    stems.inject_blocking(new_transactions(vec![large.clone()], false));
    support::wait_until("the stem was admitted", || rig.pool.admits().len() == 1);

    // Until one successor has the stem open across windows.
    let mut early = [Vec::new(), Vec::new()];
    let opened = rig.drive(STEP, 30, || {
        early[0].extend(rig.settled(&mut first));
        early[1].extend(rig.settled(&mut second));
        !first.unfinished().is_empty() || !second.unfinished().is_empty()
    });
    assert!(opened, "the carrier never opened the stem");
    let [early_first, early_second] = early;
    let (mut successor, mut heard) = if first.unfinished().is_empty() {
        (second, early_second)
    } else {
        (first, early_first)
    };
    assert_eq!(successor.unfinished(), vec![Command::StemTransaction]);
    assert!(heard.is_empty(), "nothing whole reached it yet: {heard:?}");

    // A fluff for the same peer, released while the stem is open.
    fluffs.inject_blocking(new_transactions(vec![blob(9)], true));
    let fluffed = rig.drive(STEP, 12, || {
        heard.extend(rig.settled(&mut successor));
        !heard.is_empty()
    });
    assert!(fluffed, "the fluff never reached the stem's successor");
    assert_eq!(
        heard.len(),
        1,
        "one message is whole, and it is the fluff: {heard:?}"
    );
    let fluff = support::batch_of(&heard.remove(0));
    assert!(fluff.fluff, "it is a fluff notice");
    assert_eq!(fluff.txs, vec![blob(9)]);
    assert_eq!(
        successor.unfinished(),
        vec![Command::StemTransaction],
        "the stem notice is still open: the fluff went whole beside it"
    );

    // The stem finishes on the same session, whole.
    let finished = rig.drive(STEP, 60, || {
        heard.extend(rig.settled(&mut successor));
        !heard.is_empty()
    });
    assert!(finished, "the stem notice never finished");
    let stem = support::batch_of(&heard.remove(0));
    assert!(!stem.fluff);
    assert_eq!(stem.txs, vec![large]);
    assert!(
        rig.layer.board().get(successor.id).is_some(),
        "the session stays"
    );
    drop((stems, fluffs));
}

/// **A stem whose session closes under it waits, and moves to the other
/// stem at its timer.** A stem of five windows is one window in when its
/// successor's session closes. The close is its verdict, not sent: the
/// lane is freed and picks no successor for it, nothing of it reaches
/// another peer, and it is not shown. When its embargo fires it is
/// re-stemmed to the other stem, and reaches that peer whole, as a stem.
///
/// What edit reds this: fluff in `Actor::lost` (it is shown before its
/// timer); or skip `session_ended` at the close (the stem stays committed
/// to the closed session, and its timer moves nothing).
#[test]
fn a_stem_whose_session_closes_waits_and_moves_to_the_other_stem_at_its_timer() {
    let rig = carrier_rig_from(Build { ..Build::default() });
    let mut wires = vec![rig.outbound(1), rig.outbound(2)];
    let sender = rig.inbound(1);
    let large = spanning(4, 5);
    sender.inject_blocking(new_transactions(vec![large.clone()], false));
    support::wait_until("the stem was admitted", || rig.pool.admits().len() == 1);

    let opened = rig.drive(STEP, 30, || {
        wires.iter_mut().any(|wire| {
            drop(rig.settled(wire));
            !wire.unfinished().is_empty()
        })
    });
    assert!(opened, "the carrier never opened the stem");
    let at = wires
        .iter()
        .position(|wire| !wire.unfinished().is_empty())
        .expect("one successor has it open");
    let doors = rig.pool.doors_open();
    let mut gone = wires.remove(at);
    let id = gone.id;
    gone.peer_closes();
    rig.wait_closed(id);
    drop(gone);
    // The owner hears the close after the board does: the door going is
    // the close on its way, and the settle covers the post that follows.
    support::wait_until("the closed session's door was dropped", || {
        rig.pool.doors_open() < doors
    });
    thread::sleep(SETTLE);
    let mut other = wires.remove(0);

    // Well inside the embargo's floor: the lanes tick, and nothing of the
    // stem goes anywhere.
    let mut carried: Vec<Batch> = Vec::new();
    rig.drive(STEP, 20, || {
        carried.extend(rig.settled(&mut other).iter().map(support::batch_of));
        false
    });
    assert!(
        carried.is_empty() && other.unfinished().is_empty(),
        "the lane picked a successor for a stem it had dropped: {carried:?}"
    );
    assert!(
        rig.pool.shown().is_empty(),
        "a stem that waits is not shown"
    );
    assert_eq!(rig.snapshot().stem_in_flight, 1, "it is under its embargo");

    rig.advance(one_embargo());
    let moved = rig.drive(STEP, 150, || {
        carried.extend(rig.settled(&mut other).iter().map(support::batch_of));
        !carried.is_empty()
    });
    assert!(
        moved,
        "the stem never reached the other stem after its timer"
    );
    assert_eq!(carried.len(), 1);
    assert_eq!(carried[0].txs, vec![large], "whole");
    assert!(!carried[0].fluff, "as a stem");
    assert!(rig.pool.shown().is_empty(), "it was not fluffed");
    drop(sender);
}

/// **Stems behind a busy lane wait, none goes whole, and one source's are
/// sent in the order they arrived.** One source's stems all go to one successor,
/// whose session holds one unfinished stem notice. Five arrive before the
/// clock moves. None is on a wire and none is shown: each waits. As the
/// lane's windows go out they reach the successor one at a time, in
/// arrival order, each as a stem notice.
///
/// What edit reds this: send a stem whole in `write_stem` when the peer is
/// covered (the first assertion); fluff in `not_sent` (they are shown); or
/// take a source's newest first in `LaneQueue::next` (the order).
#[test]
fn stems_behind_a_busy_lane_wait_and_are_sent_in_arrival_order() {
    let rig = carrier_rig();
    let mut first = rig.outbound(1);
    let mut second = rig.outbound(2);
    let sender = rig.inbound(1);
    let tags = [11u8, 12, 13, 14, 15];
    for (sent, tag) in tags.iter().enumerate() {
        sender.inject_blocking(new_transactions(vec![blob(*tag)], false));
        support::wait_until("the stem was admitted", || {
            rig.pool.admits().len() == sent + 1
        });
    }
    assert_they_wait_for_a_lane(&rig, &mut [&mut first, &mut second], tags.len());

    let mut carried = Vec::new();
    let all = rig.drive(STEP, 90, || {
        carried.extend(read_all(&rig, &mut [&mut first, &mut second]));
        carried.len() == tags.len()
    });
    assert!(all, "the lane did not carry every stem: {carried:?}");
    let order: Vec<Vec<u8>> = carried.iter().flat_map(|batch| batch.txs.clone()).collect();
    let arrival: Vec<Vec<u8>> = tags.iter().map(|tag| blob(*tag)).collect();
    assert_eq!(order, arrival, "within one source, first in, first out");
    assert!(carried.iter().all(|batch| !batch.fluff), "each as a stem");
    assert!(rig.pool.shown().is_empty(), "none was fluffed");
    drop(sender);
}

/// What an observer of the node can tell of one transaction that was not
/// sent: whether the pool was told and whether a bystander read it as a
/// fluff, before its timers and after them.
#[derive(Debug, PartialEq, Eq)]
struct Told {
    shown_while_it_waits: bool,
    embargoes_while_it_waits: usize,
    shown_after_its_timers: bool,
    fluffed_to_a_bystander: bool,
}

/// One transaction, this node's own or a relayed one, whose two stem
/// successors both go before any window carries it.
fn with_no_stem_left(own: bool) -> Told {
    let rig = carrier_rig();
    let mut first = rig.outbound(1);
    let mut second = rig.outbound(2);
    let sender = rig.inbound(1);
    let mut bystander = rig.inbound(2);
    if own {
        assert!(rig.relay.relay_local(id_of(&blob(6)), blob(6)));
    } else {
        sender.inject_blocking(new_transactions(vec![blob(6)], false));
        support::wait_until("the blob was admitted", || rig.pool.admits().len() == 1);
    }
    assert_they_wait_for_a_lane(&rig, &mut [&mut first, &mut second], 1);

    let doors = rig.pool.doors_open();
    for mut wire in [first, second] {
        let id = wire.id;
        wire.peer_closes();
        rig.wait_closed(id);
    }
    support::wait_until("the closed sessions' doors were dropped", || {
        rig.pool.doors_open() + 2 <= doors
    });
    thread::sleep(SETTLE);
    let shown_while_it_waits = !rig.pool.shown().is_empty();
    let embargoes_while_it_waits = rig.snapshot().stem_in_flight;

    // Its first timer: no stem is left to move to.
    rig.advance(one_embargo());
    thread::sleep(SETTLE);
    rig.advance(one_embargo());
    support::wait_until("the transaction was shown", || {
        rig.pool.shown() == vec![id_of(&blob(6))]
    });
    let batch = rig.read_batch_within(&mut bystander, 30);
    drop(sender);
    Told {
        shown_while_it_waits,
        embargoes_while_it_waits,
        shown_after_its_timers: rig.pool.shown() == vec![id_of(&blob(6))],
        fluffed_to_a_bystander: batch.fluff && batch.txs == vec![blob(6)],
    }
}

/// **This node's own transaction and a relayed one are treated alike when
/// they are not sent** (Rick, 2026-12-23). Each waits for its lane; both
/// stem successors close before a window carries it. Neither is shown
/// while it waits, each is under one embargo, and when its timers have run
/// with no stem left each is shown and fluffed. An observer sees the same
/// thing for both.
///
/// What edit reds this: branch on whose transaction it is on the path.
/// Hold an own transaction unsent in `not_sent` or `wait_stem` (it is
/// never shown and no embargo is armed), or fluff a relayed one at once
/// (it is shown while it waits).
#[test]
fn own_and_relayed_are_treated_alike_when_no_stem_is_left() {
    let expected = Told {
        shown_while_it_waits: false,
        embargoes_while_it_waits: 1,
        shown_after_its_timers: true,
        fluffed_to_a_bystander: true,
    };
    assert_eq!(with_no_stem_left(true), expected, "this node's own");
    assert_eq!(with_no_stem_left(false), expected, "a relayed one");
}

/// **A transaction that already waits is not queued twice.**
///
/// The pool re-offers an origin on its own schedule. A second offer while
/// the first still waits must neither go whole nor ride the carrier a
/// second time: two copies would be two stems for one transaction.
///
/// The carrier is drained for long enough that a second copy queued
/// behind the first would have gone out too, before anything is counted.
///
/// Three things keep the second copy off the wire, and each alone is
/// enough here: `wait_stem` queues an id once, `lane_took` removes every
/// copy, and `record_stem` clears the id from its lane when the first is
/// sent. What edit reds this: undo all three (queue the id twice, take only
/// the front, and leave the lane alone in `record_stem`). The first alone
/// is pinned in the zone by
/// `a_stem_that_already_waits_takes_one_place_in_its_queue`.
#[test]
fn a_transaction_that_already_waits_is_not_queued_twice() {
    let rig = carrier_rig();
    let mut first = rig.outbound(1);
    let mut second = rig.outbound(2);
    let tx = id_of(&blob(5));
    assert!(rig.relay.relay_local(tx, blob(5)));
    assert_they_wait_for_a_lane(&rig, &mut [&mut first, &mut second], 1);

    assert!(
        rig.relay.relay_local(tx, blob(5)),
        "the owner took the re-offer"
    );
    assert_they_wait_for_a_lane(&rig, &mut [&mut first, &mut second], 1);

    rig.drive(STEP, 30, || false);
    let carried = read_all(&rig, &mut [&mut first, &mut second]);
    assert_eq!(
        carrying(&carried, &blob(5)),
        1,
        "the carrier sent the transaction {} time(s): a second copy rode it, \
         which stems one transaction twice",
        carrying(&carried, &blob(5))
    );
    assert_eq!(rig.snapshot().stem_in_flight, 1);
}

/// **A transaction the pool drops while it waits is never sent, and the
/// lane goes on to the next.** A block may take a transaction out of the
/// pool while it waits for its lane. It leaves the queue: no window
/// carries it, no embargo is left for it, and the stem that arrived after
/// it is carried.
///
/// What edit reds this: leave the id in its lane's queue in
/// `Relay::release`. The lane then finds no held row for its oldest
/// entry and takes nothing more.
#[test]
fn a_transaction_the_pool_drops_while_it_waits_is_never_sent() {
    let rig = carrier_rig();
    let mut first = rig.outbound(1);
    let mut second = rig.outbound(2);
    let sender = rig.inbound(1);
    for (sent, tag) in [7u8, 8].iter().enumerate() {
        sender.inject_blocking(new_transactions(vec![blob(*tag)], false));
        support::wait_until("the stem was admitted", || {
            rig.pool.admits().len() == sent + 1
        });
    }
    assert_they_wait_for_a_lane(&rig, &mut [&mut first, &mut second], 2);

    // Mined while it waits.
    rig.relay.departed(vec![id_of(&blob(7))]);

    let mut carried = Vec::new();
    let next = rig.drive(STEP, 30, || {
        carried.extend(read_all(&rig, &mut [&mut first, &mut second]));
        carrying(&carried, &blob(8)) != 0
    });
    assert!(next, "the lane never went on to the next stem");
    rig.drive(STEP, 10, || false);
    carried.extend(read_all(&rig, &mut [&mut first, &mut second]));
    assert_eq!(carrying(&carried, &blob(7)), 0, "the dropped one was sent");
    assert_eq!(
        rig.snapshot().stem_in_flight,
        1,
        "one embargo: the sent stem's. None is left for the dropped one"
    );
    assert!(rig.pool.shown().is_empty());
    drop(sender);
}

/// **A verdict for a transaction the pool dropped while its lane carried
/// it records nothing.**
///
/// A block may take the transaction out of the pool while its windows are
/// going out. Arming an observation for it then charges the successor a
/// silence when no re-arrival comes, which a mined transaction never
/// produces: a wrong tally entry, not a missing one.
///
/// The windows still go out (a message finishes on its session), which is
/// what proves the verdict arrived and was refused.
///
/// What edit reds this: keep a departed transaction's flight
/// (`Cmd::Departed` no longer drops it).
#[test]
fn a_verdict_for_a_transaction_the_pool_dropped_records_nothing() {
    let rig = carrier_rig_from(Build { ..Build::default() });
    let mut first = rig.outbound(1);
    let mut second = rig.outbound(2);
    let sender = rig.inbound(1);
    let large = spanning(7, 4);
    sender.inject_blocking(new_transactions(vec![large.clone()], false));
    support::wait_until("the blob was admitted", || rig.pool.admits().len() == 1);
    let opened = rig.drive(STEP, 30, || {
        drop(rig.settled(&mut first));
        drop(rig.settled(&mut second));
        !first.unfinished().is_empty() || !second.unfinished().is_empty()
    });
    assert!(opened, "the carrier never opened the stem");

    // Mined while its lane carries it.
    rig.relay.departed(vec![id_of(&large)]);

    let mut carried = Vec::new();
    let sent = rig.drive(STEP, 60, || {
        carried.extend(read_all(&rig, &mut [&mut first, &mut second]));
        carrying(&carried, &large) != 0
    });
    assert!(
        sent,
        "the carrier never finished it, so no verdict was reached"
    );
    rig.drive(STEP, 2, || false);
    thread::sleep(SETTLE);
    assert_eq!(
        rig.snapshot().stem_in_flight,
        0,
        "an observation was armed for a transaction the pool no longer \
         holds: it expires as a silence and charges a successor that did \
         nothing wrong"
    );
    assert!(rig.pool.shown().is_empty(), "nothing to show it against");
    drop(sender);
}

/// **A stem its session refuses is unsent: it is not sent elsewhere and is
/// not fluffed, it waits, and it takes the first place its session gives
/// back.** (The carrier is off here.) The successor stops taking bytes.
/// Its session then holds one stem notice in the connector's queue, cut
/// and finished, and two in its scheduler, cut into nothing and not yet
/// sent, which is both of the command's places; the next stem finds no
/// place, and the session stays open. The stem with no place is not shown
/// and no other peer is tried: it waits, under its embargo and in its
/// successor's queue (`DAEMON_RELAY_PRIVACY.md` §12.12, item 5). When the
/// successor reads again a place comes back, and the stem that waited
/// takes it: the successor reads it after the ones that had places, and
/// nothing is shown. A stem whose session gives no place back before its
/// timer takes the timer's path
/// (`a_stem_on_a_session_closed_as_stalled_returns_to_waiting`).
///
/// What edit reds this: fluff in `not_sent` (it is shown); try the
/// refreshed stem map's successor at the door in `dispatch` (the other
/// stem reads it); treat the refusal as the session's end (the
/// successor's row leaves the board); or serve no waiting stem when a
/// place comes back (`Actor::serve_waiting`: the successor never reads it).
#[test]
fn a_stem_its_session_refuses_waits_and_takes_the_first_place_back() {
    let rig = Rig::build(Build::default());
    let mut first = rig.outbound(1);
    let mut second = rig.outbound(2);
    let sender = rig.inbound(1);
    // One stem finds the source's successor.
    sender.inject_blocking(new_transactions(vec![blob(1)], false));
    let mut read = rig.batches_after_one(&mut [&mut first, &mut second], "the first stem");
    let (to_second, to_first) = (read.pop().expect("two"), read.pop().expect("two"));
    let (successor, mut other) = match (to_first.len(), to_second.len()) {
        (1, 0) => (first, second),
        (0, 1) => (second, first),
        other => panic!("one stem to one successor, read {other:?}"),
    };

    // The successor takes no more bytes. One stem is cut into the
    // connector's queue and finishes there; the next two wait in the
    // session's two places, out and not yet sent; the fourth has none.
    successor.stall(true);
    sender.inject_blocking(new_transactions(vec![blob(2)], false));
    support::wait_until("the stem was cut into the queue", || {
        rig.snapshot().stem_in_flight == 2
    });
    let held = u8::try_from(PLACES_A_NOTICE).expect("small") + 1;
    for tag in 3..=1 + held {
        sender.inject_blocking(new_transactions(vec![blob(tag)], false));
    }
    support::wait_until("the blobs were admitted", || {
        rig.pool.admits().len() == usize::from(1 + held)
    });
    thread::sleep(SETTLE);
    assert_eq!(
        rig.snapshot().stem_in_flight,
        2 + PLACES_A_NOTICE,
        "the two in the session's places are out, not yet sent, each \
         watched from its hand-over"
    );
    let refused = blob(2 + held);
    sender.inject_blocking(new_transactions(vec![refused.clone()], false));
    support::wait_until("the blob was admitted", || {
        rig.pool.admits().len() == usize::from(2 + held)
    });
    thread::sleep(SETTLE);
    assert!(rig.pool.shown().is_empty(), "refused is not fluffed");
    assert_eq!(
        rig.snapshot().stem_in_flight,
        3 + PLACES_A_NOTICE,
        "it waits under its embargo"
    );
    assert!(rig.quiet(&mut other), "no other peer was tried at the door");
    assert!(
        rig.layer.board().get(successor.id).is_some(),
        "a refusal is not the session's end"
    );

    // The successor takes bytes again and reads what its session held,
    // the stems that had a place, then the one that waited, at the first
    // place its session gave back.
    successor.stall(false);
    let mut successor = successor;
    let sent: Vec<Vec<u8>> = rig
        .batches(&mut successor)
        .into_iter()
        .flat_map(|batch| batch.txs)
        .collect();
    let mut placed: Vec<Vec<u8>> = (2..=1 + held).map(blob).collect();
    placed.push(refused);
    assert_eq!(
        sent, placed,
        "the session sent what it took, then what waited, in order"
    );
    assert!(rig.pool.shown().is_empty(), "nothing is shown");
    assert!(rig.quiet(&mut other), "no other peer was tried");
    drop((sender, successor, other));
}

/// **A looped stem whose successor has no place waits for it, as a first
/// receipt's stem does** (Rick, 2027-01-02, item 2; the carrier is off).
/// A relayed stem is held under its embargo, its successor pinned for its
/// source. Then another inbound peer, pinned to the other outbound peer
/// (the less used), fills that successor's places with stems of its own
/// while the successor takes no bytes. The same peer then sends the held
/// transaction back as a stem. It finds no place and waits in that
/// successor's queue, under an embargo it does not add: nothing is shown
/// and no other peer is tried. When the successor reads again, it reads
/// the stems that had places, then the looped one.
///
/// What edit reds this: drop a looped stem that cannot be handed now
/// (`forward_stem` not calling `Relay::wait_forward`): the successor
/// never reads it. Or serve no looped stem when a place comes back
/// (`Actor::serve_waiting` leaving a forward's queue entry unserved).
#[test]
fn a_looped_stem_with_no_place_waits_for_its_successor() {
    let rig = Rig::build(Build::default());
    let mut first = rig.outbound(1);
    let mut second = rig.outbound(2);
    let sender = rig.inbound(1);
    let looped = rig.inbound(2);
    sender.inject_blocking(new_transactions(vec![blob(1)], false));
    let mut read = rig.batches_after_one(&mut [&mut first, &mut second], "the first stem");
    let (to_second, to_first) = (read.pop().expect("two"), read.pop().expect("two"));
    // The sender's source is pinned to one peer; the looped peer's, the
    // next source, to the less used other one.
    let (mut held_by, successor) = match (to_first.len(), to_second.len()) {
        (1, 0) => (first, second),
        (0, 1) => (second, first),
        other => panic!("one stem to one successor, read {other:?}"),
    };

    // The successor takes no more bytes. The looped peer's first stem is
    // cut into the connector's queue; the next two take the session's two
    // places.
    successor.stall(true);
    let own = u8::try_from(PLACES_A_NOTICE).expect("small") + 1;
    for tag in 2..=1 + own {
        looped.inject_blocking(new_transactions(vec![blob(tag)], false));
    }
    support::wait_until("the blobs were admitted", || {
        rig.pool.admits().len() == usize::from(1 + own)
    });
    thread::sleep(SETTLE);
    let watched = rig.snapshot().stem_in_flight;
    assert_eq!(
        watched,
        usize::from(1 + own),
        "fixture: the held stem and the looped peer's own are each watched"
    );

    looped.inject_blocking(new_transactions(vec![blob(1)], false));
    support::wait_until("the looped stem reached the pool", || {
        rig.pool.admits().len() == usize::from(2 + own)
    });
    thread::sleep(SETTLE);
    assert!(rig.pool.shown().is_empty(), "a looped stem shows nothing");
    assert_eq!(
        rig.snapshot().stem_in_flight,
        watched,
        "the looped stem adds no embargo"
    );
    assert!(rig.quiet(&mut held_by), "no other peer was tried");

    successor.stall(false);
    let mut successor = successor;
    let sent: Vec<Vec<u8>> = rig
        .batches(&mut successor)
        .into_iter()
        .flat_map(|batch| batch.txs)
        .collect();
    let mut placed: Vec<Vec<u8>> = (2..=1 + own).map(blob).collect();
    placed.push(blob(1));
    assert_eq!(
        sent, placed,
        "the session sent what it took, then the looped stem that waited"
    );
    assert!(rig.pool.shown().is_empty(), "nothing is shown");
    assert!(rig.quiet(&mut held_by), "no other peer was tried");
    drop((sender, looped));
}

/// **A stem in flight on a session that closes as a stalled send returns
/// to waiting** (Rick, 2026-12-24). The successor takes no bytes, so the
/// stem notice is never taken from this node's connector. At the notice's
/// send deadline the session closes as `SendStalled`. The stem is still
/// in flight and still unseen: nothing fluffs it at the close. It takes
/// the timer's path like any stem that was not sent, and the other stem
/// reads it at its timer.
///
/// What edit reds this: fluff a stem whose session closed (it is shown at
/// the close); or drop it with the session (nothing reaches the other
/// stem).
#[test]
fn a_stem_on_a_session_closed_as_stalled_returns_to_waiting() {
    let rig = Rig::build(Build::default());
    let mut first = rig.outbound(1);
    let mut second = rig.outbound(2);
    let sender = rig.inbound(1);
    // One stem finds the source's successor.
    sender.inject_blocking(new_transactions(vec![blob(1)], false));
    let mut read = rig.batches_after_one(&mut [&mut first, &mut second], "the first stem");
    let (to_second, to_first) = (read.pop().expect("two"), read.pop().expect("two"));
    let (successor, mut other) = match (to_first.len(), to_second.len()) {
        (1, 0) => (first, second),
        (0, 1) => (second, first),
        other => panic!("one stem to one successor, read {other:?}"),
    };

    successor.stall(true);
    let stalled = blob(2);
    let tx = id_of(&stalled);
    sender.inject_blocking(new_transactions(vec![stalled.clone()], false));
    support::wait_until("the stem was taken", || rig.snapshot().stem_in_flight == 2);
    // Second by second to the close, so no embargo is stepped over.
    let closed = rig.drive(Duration::from_secs(1), 120, || {
        rig.layer.board().get(successor.id).is_none()
    });
    assert!(closed, "the stalled session never closed");
    let told = rig
        .others
        .told
        .lock()
        .expect("told")
        .iter()
        .find_map(|told| match told {
            support::Told::Closed(id, end) if *id == successor.id => Some(end.cause().kind()),
            _ => None,
        });
    assert_eq!(told, Some(shekyl_p2p_session::CloseKind::SendStalled));
    assert!(
        !rig.pool.shown().contains(&tx),
        "a stem whose session closed is not fluffed at the close"
    );

    // Its timer, if it has not fired on the way, moves it to the other
    // stem, as a stem.
    let mut moved = rig.batches(&mut other);
    if !moved.iter().any(|batch| batch.txs == vec![stalled.clone()]) {
        rig.advance(one_embargo());
        moved.extend(
            rig.batches_after_one(&mut [&mut other], "the stem at its timer")
                .remove(0),
        );
    }
    assert!(
        moved
            .iter()
            .any(|batch| !batch.fluff && batch.txs == vec![stalled.clone()]),
        "the other stem reads it as a stem: {moved:?}"
    );
    drop((sender, successor, other));
}

/// **Width two: two stems to two successors are open at once, one on each
/// session, and both arrive whole** (D.2). Two sources are pinned to the
/// two stems. Each sends a stem of several windows. Both sessions hold an
/// unfinished stem notice at the same time, and each notice finishes on
/// its own session.
///
/// What edit reds this: give the node one lane (have `NoiseQueues::due`
/// open nothing while another channel has a flight). The two are then
/// never open together.
#[test]
fn two_stems_to_two_successors_are_open_at_once_and_both_arrive_whole() {
    let rig = carrier_rig_from(Build { ..Build::default() });
    let mut first = rig.outbound(1);
    let mut second = rig.outbound(2);
    // Sources until both stems have one: a source is pinned by a draw.
    let mut senders = Vec::new();
    let mut large = Vec::new();
    let mut heard: [Vec<Batch>; 2] = [Vec::new(), Vec::new()];
    let mut together = false;
    for (n, last) in (1u8..=8).enumerate() {
        let sender = rig.inbound(last);
        let stem = spanning(0x20 + last, 6);
        sender.inject_blocking(new_transactions(vec![stem.clone()], false));
        support::wait_until("the stem was admitted", || rig.pool.admits().len() == n + 1);
        senders.push(sender);
        large.push(stem);
        together = rig.drive(STEP, 12, || {
            heard[0].extend(rig.settled(&mut first).iter().map(support::batch_of));
            heard[1].extend(rig.settled(&mut second).iter().map(support::batch_of));
            !first.unfinished().is_empty() && !second.unfinished().is_empty()
        });
        if together {
            break;
        }
    }
    assert!(
        together,
        "the two sessions never held an unfinished stem notice at once"
    );
    assert_eq!(first.unfinished(), vec![Command::StemTransaction]);
    assert_eq!(second.unfinished(), vec![Command::StemTransaction]);

    let sent = large.len();
    let all = rig.drive(STEP, 400, || {
        heard[0].extend(rig.settled(&mut first).iter().map(support::batch_of));
        heard[1].extend(rig.settled(&mut second).iter().map(support::batch_of));
        heard[0].len() + heard[1].len() == sent
    });
    assert!(all, "not every stem arrived whole");
    assert!(
        !heard[0].is_empty() && !heard[1].is_empty(),
        "each session carried a stem to its end"
    );
    for stem in &large {
        assert_eq!(
            carrying(&heard[0], stem) + carrying(&heard[1], stem),
            1,
            "each stem arrived whole, once"
        );
    }
    assert!(heard.iter().flatten().all(|batch| !batch.fluff));
    assert!(rig.pool.shown().is_empty(), "none was fluffed");
    drop(senders);
}

/// A notice read off a successor's wire: the test clock's time when it was
/// read, and which successor's wire (0 or 1).
type Read = (Duration, usize, Batch);

/// The word every draw of the owner's is fixed at in the mid-send test: a
/// quarter of the way up the range, and a stem epoch (its remainder by
/// 100 is above the fluff percentage).
const FIXED_WORD: u64 = (1 << 62) + 50;

/// **A timer that comes round while the transaction's notice is going out
/// neither re-stems nor broadcasts it, and its one re-stem is kept for the
/// embargo drawn at that notice's last window** (Rick, 2026-12-23).
///
/// A lane stem's own timer cannot come round mid-send: from the lane's
/// first window its observation is in flight, and no deadline ends one
/// (`StemWatch::expire`). One production path still has a timer running
/// under a notice in flight: this node's own transaction, already sent and
/// under its embargo, offered again (the node's `tx_relay` re-offer enters
/// the stem entry as a local origin). Its embargo keeps running while the
/// second notice goes out, and the zone's `fire` is what reads the notice
/// as in flight there.
///
/// Every draw is fixed, so each embargo is the same known span and the
/// lane's windows come at one interval, measured from two one-window
/// origins sent first. An eight-window origin follows them. It is offered
/// again four windows before its embargo comes round, so that embargo
/// comes round while the second notice is out. Nothing reaches the other
/// successor and nothing is shown. At the embargo drawn at the second
/// notice's last window, the transaction is re-stemmed to the other
/// successor: its one re-stem was not spent mid-send. All times derive from
/// the timer and the measured interval.
///
/// What edit reds this:
/// - the zone's `fire` ignores a notice in flight. The fire mid-send then
///   spends the re-stem on a stem the owner does not send (`send_stem`
///   sends nothing of a transaction in flight), and the next fire
///   broadcasts instead.
/// - the zone's `lane_took` does not mark the notice in flight. No embargo
///   is then drawn at a last window (`commit_stem` acts only on a notice
///   in flight), and no re-stem ever comes.
#[test]
fn a_timer_that_comes_round_mid_send_neither_re_stems_nor_broadcasts() {
    const LONG: usize = 8;
    /// One look at a wire between clock steps. A notice written late is
    /// read at a later step.
    const GLANCE: Duration = Duration::from_millis(10);
    let rig = carrier_rig_from(Build {
        draws: Draws::Fixed(FIXED_WORD),
        ..Build::default()
    });
    let mut first = rig.outbound(1);
    let mut second = rig.outbound(2);
    let transit = transit_ms(ConnectorId::Clearnet).expect("clearnet is a stem path");
    let timer = EmbargoTimer::adopted(&DandelionParams::adopted_for_transit_ms(transit));
    let embargo = Duration::from_millis(timer.deadline(0, &mut FixedDraw(FIXED_WORD)));

    // Just into its eighth window: [`spanning`]'s half window more is
    // past the largest transaction.
    let long = vec![0x77u8; (LONG - 1) * WINDOW.bytes() + 64];
    assert_eq!(
        shekyl_link::windows_for(long.len() + 16),
        LONG,
        "fixture: the notice takes the longest run"
    );
    let fillers: Vec<Vec<u8>> = (1..=2u8).map(|n| vec![n; 16]).collect();
    for one in fillers.iter().chain([&long]) {
        assert!(
            rig.relay.relay_local(id_of(one), one.clone()),
            "the owner took it"
        );
    }

    // The clock as this test moves it, and every notice read, with the
    // time it was read at and the wire it was read on (0 or 1).
    let now = Cell::new(Duration::ZERO);
    let read: RefCell<Vec<Read>> = RefCell::new(Vec::new());
    let mut step = |until: &dyn Fn(&[Read]) -> bool, limit: Duration| {
        let start = now.get();
        while !until(&read.borrow()) && now.get().saturating_sub(start) < limit {
            rig.advance(STEP);
            now.set(now.get() + STEP);
            thread::sleep(Duration::from_millis(25));
            for (at, wire) in [&mut first, &mut second].into_iter().enumerate() {
                while let Some(heard) = rig.read_within(wire, GLANCE) {
                    read.borrow_mut()
                        .push((now.get(), at, support::batch_of(&heard)));
                }
            }
        }
        until(&read.borrow())
    };
    let copies = |read: &[Read]| -> Vec<(Duration, usize, bool)> {
        read.iter()
            .filter(|(_, _, batch)| batch.txs.contains(&long))
            .map(|(at, wire, batch)| (*at, *wire, batch.fluff))
            .collect()
    };

    assert!(
        step(&|read| copies(read).len() == 1, embargo),
        "the long origin did not arrive"
    );
    let (cadence, done, lane) = {
        let read = read.borrow();
        let at = |blob: &Vec<u8>| {
            read.iter()
                .find(|(_, _, batch)| batch.txs.contains(blob))
                .map(|(at, wire, _)| (*at, *wire))
                .expect("every origin ahead of the long one arrived first")
        };
        let ((one, _), (two, _)) = (at(&fillers[0]), at(&fillers[1]));
        let (done, lane) = at(&long);
        (two.saturating_sub(one), done, lane)
    };
    let long_run = cadence * u32::try_from(LONG).expect("fits");
    assert!(
        cadence > Duration::from_secs(3) && embargo > long_run + cadence * 4,
        "fixture: the embargo, {embargo:?}, outlasts a long notice at {cadence:?} a window"
    );
    // Its embargo was drawn at its last window, at `done` or a step before.
    let fires = done + embargo;
    let offer_at = fires.saturating_sub(cadence * 4);
    assert!(!step(&|_| false, offer_at.saturating_sub(now.get())));
    assert!(
        rig.relay.relay_local(id_of(&long), long.clone()),
        "the owner took it again"
    );
    assert!(
        step(&|read| copies(read).len() == 2, long_run + cadence * 2),
        "the re-offered origin did not arrive"
    );
    let again = copies(&read.borrow())[1];
    assert_eq!(again.1, lane, "fixture: the re-offer took the same lane");
    // Its first window went out at `again.0` less seven windows.
    assert!(
        again.0 > fires + cadence * 2
            && again.0 + cadence * 2 < fires + cadence * u32::try_from(LONG - 1).expect("fits"),
        "fixture: the embargo, at {fires:?}, comes round mid-send; the last window went at {:?}, {cadence:?} a window",
        again.0
    );
    assert_eq!(
        copies(&read.borrow()).len(),
        2,
        "mid-send, nothing went down the other stem path"
    );
    assert!(
        !rig.pool.shown().contains(&id_of(&long)),
        "mid-send, it was not broadcast"
    );

    // The embargo drawn at the second notice's last window: the one
    // re-stem goes to the other successor, as a stem.
    let restem = |read: &[Read]| copies(read).len() > 2;
    assert!(
        step(&restem, embargo + long_run + cadence * 4),
        "no re-stem or broadcast came after the embargo drawn at the last window"
    );
    let copies = copies(&read.borrow());
    let third = copies[2];
    assert!(
        third.0 > (again.0 + embargo).saturating_sub(cadence),
        "it left before the embargo drawn at the last window: {copies:?}"
    );
    assert_eq!(
        (third.1, third.2),
        (1 - lane, false),
        "re-stemmed to the other successor, not broadcast: {copies:?}"
    );
    assert!(
        !rig.pool.shown().contains(&id_of(&long)),
        "and it was not broadcast"
    );
    // One stem map throughout: a rollover redraws the successors and the
    // phase. The relay's first epoch ends no earlier than its floor after
    // the clock's origin.
    let floor = RelayConfig::inherited(vec![ConnectorId::Clearnet], true).min_epoch_secs;
    assert!(
        rig.elapsed() < Duration::from_secs(u64::from(floor)),
        "fixture: the test ran {:?}, past the first epoch's floor of {floor} s",
        rig.elapsed()
    );
}
