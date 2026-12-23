// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The relay owner with the covert carrier on (`noise: true`): a stem
//! notice goes one fixed-size window at a time on its stem slot's channel,
//! never whole, and the owner learns what became of it only from the
//! carrier's verdict (`DAEMON_RELAY_PRIVACY.md` §42, §92.5c; COVER §3.1).
//!
//! The cases run through the owner's own surfaces: what the far side of
//! each session reads, what the pool is told (`shown`), and the published
//! stem observations (`stem_in_flight`).
//!
//! The rig's clock is manual. A carrier window goes out only when the
//! clock moves (each channel every 3.3–6.7 s), so "the carrier took it" is
//! recognised by this: nothing reaches any wire, nothing is shown, nothing
//! is observed, until the clock moves.

mod support;

use std::thread;

use shekyl_p2p_session::harness::Wire;
use shekyl_p2p_session::Command;
use shekyl_relay::{REBIND_GRACE, WINDOW};
use shekyl_relay_privacy::params::carrier::noise_windows_in_epoch;
use shekyl_transport_layer::{CloseCause, CloseKind, DialEnd, DialFailure, Reached, Retry};
use support::{
    blob, carrier_rig, carrier_rig_from, discard_the_carrier, id_of, new_transactions, Batch,
    Build, Rig, SETTLE, STEP,
};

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
        WINDOW.windows_for(blob.len() + 16),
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

/// The carrier took the stem: no wire read it, the pool was told nothing,
/// and no stem observation is armed. A stem sent whole would have been on
/// a successor's wire already, armed; a fluff would have been shown.
fn assert_the_carrier_holds_it(rig: &Rig, wires: &mut [&mut Wire]) {
    thread::sleep(SETTLE);
    let early = read_all(rig, wires);
    assert!(
        early.is_empty(),
        "the stem went out before the clock moved, so it went whole and not \
         by the carrier: {early:?}"
    );
    assert!(
        rig.pool.shown().is_empty(),
        "an enqueue is not a send: the pool is told nothing yet"
    );
    assert_eq!(
        rig.relay.snapshot().stem_in_flight,
        0,
        "an enqueue arms no stem observation; the verdict does"
    );
}

/// **A real transaction rides the carrier, and the stem is recorded only
/// when its last window has gone out.**
///
/// Before the clock moves nothing is on any wire and nothing is armed:
/// the enqueue is not a send. Once the channel emits, exactly one stem
/// notice (2019) carrying the transaction reaches a successor, and the
/// verdict's `record_stem` arms the observation. The pool is not told: a
/// stem is shown only when its embargo resolves. Everything the two
/// covered sessions were sent is a window: the stem never went whole.
///
/// What edit reds this: delete the `record_stem` call in `apply_verdict`'s
/// sent arm (nothing is ever observed), send a stem to a covered session
/// whole in `stem` (the first assertion sees it before the clock moves,
/// and the last sees a push that is not a window), or send it as a 2002
/// (the far side reads a fluff notice).
#[test]
fn a_real_transaction_rides_the_carrier_and_is_recorded_when_its_window_goes_out() {
    let rig = carrier_rig();
    let mut first = rig.outbound(1);
    let mut second = rig.outbound(2);
    let sender = rig.inbound(1);
    let sent_before = [first.pushes().len(), second.pushes().len()];
    sender.inject_blocking(new_transactions(vec![blob(3)], false));
    support::wait_until("the blob was admitted", || rig.pool.admits().len() == 1);
    assert_the_carrier_holds_it(&rig, &mut [&mut first, &mut second]);

    let recorded = rig.drive(STEP, 30, || rig.relay.snapshot().stem_in_flight == 1);
    assert!(
        recorded,
        "the carrier never recorded the stem: either no window carrying it \
         went out, or its verdict did not reach `record_stem`"
    );
    let carried = read_all(&rig, &mut [&mut first, &mut second]);
    assert_eq!(
        carrying(&carried, &blob(3)),
        1,
        "exactly one emission carries the transaction: zero means only cover \
         went out while the stem was recorded, two means it was sent twice: \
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
/// What edit reds this: send a stem as a 2002 in `stem` (route a stem as
/// a fluff notice). The session then refuses the fluff while the stem is
/// open, and the far side reads no fluff before the stem finishes.
#[test]
fn a_stem_notice_stays_open_while_a_fluff_notice_goes_whole() {
    let rig = carrier_rig_from(Build {
        send_cap: 1 << 20,
        ..Build::default()
    });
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

/// **A message whose session is gone starts again on the channel's next
/// peer, whole.** A stem of five windows is one window in when its
/// successor's session closes. No grace runs for a session that is not
/// there. The slot keeps the closed peer until the stem map is next
/// refreshed, which the next stem this node plans does; the channel then
/// takes the slot's new peer at its next tick, and the stem notice
/// reaches that peer whole.
///
/// (A channel whose slot still names the closed peer at its next tick has
/// no peer to send to, and what it holds is discarded and takes the failed
/// stem's path: `a_discarded_forwarded_stem_falls_back_to_fluff`.)
///
/// What edit reds this: drop the `queue.closed(id)` call on `Cmd::Closed`.
/// The channel then spends its grace offering windows to the closed
/// session, and the message does not start on the new peer until the
/// grace is over and its flight has been abandoned.
#[test]
fn a_stem_whose_session_closes_starts_again_on_the_next_peer() {
    let rig = carrier_rig_from(Build {
        send_cap: 1 << 20,
        ..Build::default()
    });
    let mut wires = vec![rig.outbound(1), rig.outbound(2), rig.outbound(3)];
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

    // The next stem this source sends is planned for the closed successor,
    // which refreshes the stem map: the slot gets a live peer. The clock
    // has not moved since the close, so no tick fell between.
    sender.inject_blocking(new_transactions(vec![blob(5)], false));
    support::wait_until("the second stem was admitted", || {
        rig.pool.admits().len() == 2
    });
    thread::sleep(SETTLE);

    // The channel takes its slot's new peer at its very next tick, within
    // 6.7 s: the stem is open there before a grace could have run.
    let mut carried = Vec::new();
    let reopened = rig.drive(STEP, 8, || {
        wires.iter_mut().any(|wire| {
            carried.extend(rig.settled(wire).iter().map(support::batch_of));
            wire.unfinished() == vec![Command::StemTransaction]
        })
    });
    assert!(
        reopened,
        "the stem did not start again at the channel's next tick"
    );
    let both = rig.drive(STEP, 120, || {
        for wire in &mut wires {
            carried.extend(rig.settled(wire).iter().map(support::batch_of));
        }
        carrying(&carried, &large) == 1 && carrying(&carried, &blob(5)) == 1
    });
    assert!(
        both,
        "the stem whose session closed never reached another peer whole: {} notice(s) read",
        carried.len()
    );
    assert!(
        carried.iter().all(|batch| !batch.fluff),
        "both went as stems"
    );
    assert!(rig.pool.shown().is_empty(), "neither was fluffed");
    drop(sender);
}

/// **A stem the carrier has no room for is not sent whole: it takes the
/// failed stem's path and fluffs.** A covered session's stems all go by
/// its channel, so a channel at its window budget refuses the next one,
/// and what it refused is shown and fluffed. Nothing whole reaches a
/// covered session.
///
/// What edit reds this: send a stem the queue refused whole on the
/// successor's session in `stem`. A covered session is then sent a stem
/// notice whole, before the clock moves.
#[test]
fn a_stem_the_carrier_has_no_room_for_fluffs_and_never_goes_whole() {
    let rig = carrier_rig();
    let mut first = rig.outbound(1);
    let mut second = rig.outbound(2);
    let sender = rig.inbound(1);
    // What one channel holds: an epoch's windows less a grace. Twice that
    // and a few more is over both channels' budgets, whichever the zone
    // routes this source's stems to.
    let budget = usize::try_from(noise_windows_in_epoch(600)).expect("fits") - REBIND_GRACE;
    let over = 4;
    let count = u8::try_from(2 * budget + over).expect("fixture: a blob has one tag byte");
    for tag in 1..=count {
        sender.inject_blocking(new_transactions(vec![blob(tag)], false));
    }
    support::wait_until("every stem was admitted", || {
        rig.pool.admits().len() == usize::from(count)
    });
    support::wait_until("what the carrier refused was shown", || {
        rig.pool.shown().len() >= over
    });
    thread::sleep(SETTLE);
    let whole = read_all(&rig, &mut [&mut first, &mut second]);
    assert!(
        whole.is_empty(),
        "the clock has not moved, so nothing a covered session read went \
         by the carrier: {whole:?}"
    );
    assert!(
        rig.pool.shown().len() <= usize::from(count) - budget,
        "at least one channel's budget of stems is with the carrier"
    );
    assert_eq!(rig.relay.snapshot().stem_in_flight, 0);
    drop(sender);
}

/// **An originated transaction the carrier discards is held, not shown.**
///
/// An origin the carrier dropped was never sent. Showing or fluffing it
/// would publish this node's own transaction from its own address, and
/// recording it would arm an embargo for a send that never happened
/// (§92.5c). It is held instead, and re-planned: once an outbound session
/// appears it is offered to the carrier again, and leaves as a stem notice
/// when its channel's windows carry it.
///
/// What edit reds this: drop the local arm of `apply_verdict`, so a
/// discarded origin takes the forwarded stem's fluff fallback (it is
/// shown); or drop the `hold_origin` call (the new session never gets it).
#[test]
fn a_discarded_origin_is_held_unshown_and_leaves_on_the_next_outbound_session() {
    // The watch starts synchronised, with no change for the owner to see:
    // the zone's planner of held origins must read it from the start, or
    // the held origin waits at AwaitSync for good.
    let rig = carrier_rig_from(Build::default());
    let mut first = rig.outbound(1);
    let mut second = rig.outbound(2);
    let tx = id_of(&blob(4));
    assert!(rig.relay.relay_local(tx, blob(4)), "the owner took it");
    assert_the_carrier_holds_it(&rig, &mut [&mut first, &mut second]);

    discard_the_carrier(&rig, vec![first, second]);
    assert!(
        rig.pool.shown().is_empty(),
        "an originated transaction the carrier discarded was shown: the \
         discard took the fluff fallback, which publishes this node's own \
         transaction for a send that never happened"
    );
    assert_eq!(rig.relay.snapshot().stem_in_flight, 0);

    let mut fresh = rig.outbound(3);
    let mut carried = Vec::new();
    let left = rig.drive(STEP, 120, || {
        carried.extend(rig.settled(&mut fresh).iter().map(support::batch_of));
        !carried.is_empty()
    });
    assert!(
        left,
        "the discarded origin was not held: a new outbound session should \
         be sent it, and nothing came"
    );
    assert_eq!(
        carried[0].txs,
        vec![blob(4)],
        "the held origin leaves on the first outbound session it gets"
    );
    assert!(!carried[0].fluff, "an origin stems");
    assert!(rig.pool.shown().is_empty(), "a stem is not shown");
}

/// **A forwarded stem the carrier discards falls back to fluff.**
///
/// A relayed transaction is not this node's, and the carrier's discard
/// leaves nobody else to move it on: without the fallback it is stranded
/// in this node's pool. It is shown, and the next fluff release carries it
/// to the peers other than its source.
///
/// What edit reds this: drop `fluff_and_record` from `apply_verdict`'s
/// discard arm (nothing is shown and nothing is fluffed).
#[test]
fn a_discarded_forwarded_stem_falls_back_to_fluff() {
    let rig = carrier_rig();
    let mut first = rig.outbound(1);
    let mut second = rig.outbound(2);
    let sender = rig.inbound(1);
    let mut bystander = rig.inbound(2);
    sender.inject_blocking(new_transactions(vec![blob(6)], false));
    support::wait_until("the blob was admitted", || rig.pool.admits().len() == 1);
    assert_the_carrier_holds_it(&rig, &mut [&mut first, &mut second]);

    discard_the_carrier(&rig, vec![first, second]);
    assert_eq!(
        rig.pool.shown(),
        vec![id_of(&blob(6))],
        "a forwarded stem the carrier discarded must be shown and fluffed; \
         otherwise nothing ever moves it on and it is stranded until it \
         expires from the pool"
    );
    let batch = rig.read_batch_within(&mut bystander, 10);
    assert!(batch.fluff, "the fallback is a fluff");
    assert_eq!(batch.txs, vec![blob(6)]);
    drop(sender);
}

/// **A transaction the carrier already holds is not handed over twice.**
///
/// The pool re-offers an origin on its own schedule, which is shorter
/// than a channel's backlog may take to drain. A second offer while the
/// first is still queued must neither go whole nor ride the carrier a
/// second time: two copies would be two stems, two successors charged,
/// for one transaction.
///
/// The carrier is drained for long enough that a second copy queued
/// behind the first would have gone out too, before anything is counted.
///
/// What edit reds this: drop the `carrier_pending` scan in `stem`.
#[test]
fn a_transaction_already_in_the_carrier_is_not_enqueued_twice() {
    let rig = carrier_rig();
    let mut first = rig.outbound(1);
    let mut second = rig.outbound(2);
    let tx = id_of(&blob(5));
    assert!(rig.relay.relay_local(tx, blob(5)));
    assert_the_carrier_holds_it(&rig, &mut [&mut first, &mut second]);

    assert!(
        rig.relay.relay_local(tx, blob(5)),
        "the owner took the re-offer"
    );
    assert_the_carrier_holds_it(&rig, &mut [&mut first, &mut second]);

    rig.drive(STEP, 40, || false);
    let carried = read_all(&rig, &mut [&mut first, &mut second]);
    assert_eq!(
        carrying(&carried, &blob(5)),
        1,
        "the carrier sent the transaction {} time(s): a second copy rode it, \
         which stems one transaction twice",
        carrying(&carried, &blob(5))
    );
    assert_eq!(rig.relay.snapshot().stem_in_flight, 1);
}

/// **A verdict for a transaction the pool has dropped records nothing.**
///
/// The carrier can send a transaction up to an epoch after it took it,
/// and a block may take the transaction out of the pool meanwhile. Arming
/// an observation for it then charges the successor a silence when no
/// re-arrival comes, which a mined transaction never produces: a wrong
/// tally entry, not a missing one.
///
/// The window still goes out (the carrier cannot be recalled), which is
/// what proves the verdict arrived and was refused.
///
/// What edit reds this: keep a departed transaction's carrier entry
/// (`Cmd::Departed` no longer drops it).
#[test]
fn a_verdict_for_a_transaction_the_pool_dropped_records_nothing() {
    let rig = carrier_rig();
    let mut first = rig.outbound(1);
    let mut second = rig.outbound(2);
    let sender = rig.inbound(1);
    sender.inject_blocking(new_transactions(vec![blob(7)], false));
    support::wait_until("the blob was admitted", || rig.pool.admits().len() == 1);
    assert_the_carrier_holds_it(&rig, &mut [&mut first, &mut second]);

    // Mined while the carrier still holds it.
    rig.relay.departed(vec![id_of(&blob(7))]);

    let mut carried = Vec::new();
    let sent = rig.drive(STEP, 30, || {
        carried.extend(read_all(&rig, &mut [&mut first, &mut second]));
        carrying(&carried, &blob(7)) != 0
    });
    assert!(sent, "the carrier never sent it, so no verdict was reached");
    thread::sleep(SETTLE);
    assert_eq!(
        rig.relay.snapshot().stem_in_flight,
        0,
        "an observation was armed for a transaction the pool no longer \
         holds: it expires as a silence and charges a successor that did \
         nothing wrong"
    );
    assert!(rig.pool.shown().is_empty(), "nothing to show it against");
    drop(sender);
}

/// **A stem whose write fails is not recorded as stemmed; it fluffs.**
/// (The carrier is off here.)
///
/// First a stem goes out and is observed, so the failure below is known
/// to be a stem epoch's, on a routed successor. Then the successor's
/// writer fails: the stem's write is refused, the retry with it, and the
/// transaction takes the fluff fallback. An observation armed for it would
/// charge the successor for a send that never happened.
///
/// What edit reds this: record the stem in `stem_each` whatever `stem`
/// returned.
#[test]
fn a_failed_stem_is_not_recorded_and_falls_back_to_fluff() {
    let rig = Rig::build(Build::default());
    let mut successor = rig.outbound(1);
    let sender = rig.inbound(1);
    sender.inject_blocking(new_transactions(vec![blob(1)], false));
    let batch = rig.read_batch(&mut successor);
    assert_eq!(batch.txs, vec![blob(1)]);
    assert!(!batch.fluff, "fixture: a stem epoch, routed");
    support::wait_until("the stem is observed", || {
        rig.relay.snapshot().stem_in_flight == 1
    });

    successor.writer_fails(DialEnd::new(
        DialFailure::local(Retry::Again, Reached::StreamOpened),
        CloseCause::new(CloseKind::IoError),
    ));
    sender.inject_blocking(new_transactions(vec![blob(2)], false));
    support::wait_until("the fallback showed it", || {
        rig.pool.shown().contains(&id_of(&blob(2)))
    });
    thread::sleep(SETTLE);
    assert_eq!(
        rig.relay.snapshot().stem_in_flight,
        1,
        "a stem that never reached the wire was observed as sent"
    );
    assert_eq!(rig.pool.shown(), vec![id_of(&blob(2))]);
    drop(sender);
}
