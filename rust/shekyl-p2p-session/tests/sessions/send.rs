// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The send side: a notice not taken closes nothing, and a message that
//! does not leave within its deadline closes the session (`WSZ-5`,
//! `WSZ-7`).

use std::time::Duration;

use crate::common::{
    inbound_clearnet, kind, request_headers, second_before, timed_sync_response, Event, Rig,
    Settings,
};
use crate::session_test;
use shekyl_levin::REQUESTS_IN_FLIGHT_HEADERS;
use shekyl_levin::{BlockCompleteEntry, NewCompactBlock, NewTransactions};
use shekyl_link::{cells_for, total_deadline, Declared, PLACES_A_NOTICE};
use shekyl_p2p_session::{
    Asked, CloseKind, Command, CompactBlock, Encoded, Fluff, Handed, Intervals, Reply, SocketId,
};

use crate::common::Inbound;

/// A fluff notice (2002) carrying one transaction of `bytes` bytes.
fn notice(bytes: usize, tag: u8) -> Encoded<Fluff> {
    crate::common::fluff(vec![vec![tag; bytes]])
}

/// Send `notice` in one of session `id`'s fluff places.
fn send<C: shekyl_timing_engine::Clock + Clone + Send + Sync + 'static>(
    rig: &Rig<C>,
    id: SocketId,
    notice: &Encoded<Fluff>,
) {
    rig.take(id, |p| p.fluff.pop()).send(notice);
}

/// Send `block` in one of session `id`'s compact-block places.
fn announce(rig: &Rig, id: SocketId, block: &Encoded<CompactBlock>) {
    rig.take(id, |p| p.compact_blocks.pop()).send(block);
}

/// How long `notice` has to leave, from its hand-over, and its encoded
/// length.
fn send_deadline(notice: &Encoded<Fluff>) -> (Duration, usize) {
    let len = notice.len();
    let turns = shekyl_levin::TipCaps::of_empty_sections().on_link().turns();
    let declared = Declared::new(u32::try_from(len).expect("small"));
    (total_deadline(declared, turns), len)
}

/// No timed sync of this node's own falls due.
fn no_sync() -> Settings {
    Settings {
        intervals: Intervals {
            timed_sync_min: Duration::from_secs(24 * 3_600),
            timed_sync_jitter: Duration::ZERO,
        },
        ..Settings::default()
    }
}

// A notice's places are its room: with every 2002 place out, the owner
// has nothing to send another in, and nothing closes. The far side takes
// no bytes. A notice's place comes back when its last cell is cut, and the
// queue takes a unit its writer has not, so the owner sends while it has a
// place until none comes back. When the far side takes bytes again, the
// notices arrive in order, the places come back "sent", and the next
// notice goes out.
//
// Red edit: in `LinkState::finished`, do not give a notice's place back.
// The places never come back.
session_test!(a_notice_waits_for_a_place_and_nothing_closes, async {
    let mut rig = Rig::new(Settings::default());
    let (mut wire, _gap) = rig.accept(inbound_clearnet(41));
    let session = rig.establish_inbound(&mut wire).await;
    let id = session.id();
    // The handshake reply's cell has left; its interval passes.
    tokio::time::sleep(Duration::from_millis(200)).await;
    wire.stall(true);
    assert_eq!(rig.count(id, |p| p.fluff.len()), PLACES_A_NOTICE);
    let mut sent = 0u8;
    let mut settled = false;
    // The stalled queue fills within a few rounds.
    for _round in 0..8 {
        while rig.count(id, |p| p.fluff.len()) > 0 {
            send(&rig, id, &notice(8, sent));
            sent += 1;
        }
        assert!(rig.no_close().await);
        if rig.count(id, |p| p.fluff.len()) == 0 {
            settled = true;
            break;
        }
    }
    assert!(settled, "places kept coming back with the far side stalled");
    assert!(usize::from(sent) >= PLACES_A_NOTICE);
    assert_eq!(rig.layer.len(), 1, "nothing closes");

    wire.stall(false);
    for tag in 0..sent {
        let heard = wire.read().await;
        let batch =
            <NewTransactions as shekyl_levin::PortableMap>::load(&heard.payload).expect("decodes");
        assert_eq!(batch.txs, vec![vec![tag; 8]], "in the order taken");
    }
    while rig.count(id, |p| p.fluff.len()) < PLACES_A_NOTICE {
        assert_eq!(rig.returned(Command::NewTransactions).await, Handed::Sent);
    }
    send(&rig, id, &notice(8, sent));
    assert_eq!(wire.read().await.command, Command::NewTransactions);
    assert_eq!(rig.layer.len(), 1);
});

// A peer that takes no bytes: the session closes when the message's total
// deadline has passed since its hand-over, and not a second before
// (Rick, 2026-12-24). The message is one cell, which the connector's
// writer holds: it has not left until the transport has taken it.
//
// Red edit: in `Sender::deadlines`, leave out the message whose last cell
// the transport has not taken. Nothing is late and the session stays open.
session_test!(
    a_peer_that_takes_no_bytes_closes_at_the_send_deadline,
    async {
        let mut rig = Rig::manual(no_sync());
        let (mut wire, _gap) = rig.accept(inbound_clearnet(42));
        let session = rig.establish_inbound(&mut wire).await;
        rig.step(Duration::from_secs(1));
        wire.stall(true);
        let notice = notice(8, 1);
        let (deadline, _) = send_deadline(&notice);
        send(&rig, session.id(), &notice);
        // The session took it: its one cell is cut, for the writer.
        assert_eq!(rig.returned(Command::NewTransactions).await, Handed::Sent);
        rig.step(second_before(deadline));
        assert!(rig.no_close().await, "not late yet");
        assert_eq!(rig.layer.len(), 1);
        rig.step(Duration::from_secs(2));
        let (facts, end) = rig.closed(wire.id).await;
        assert!(facts.established);
        assert_eq!(kind(end), CloseKind::SendStalled);
    }
);

// Nothing waits while the socket can take a cell (Rick, 2027-01-01,
// `BA-T58`): on a clock that does not move, a notice of twenty cells
// leaves whole. The session pumps again each time the connector's writer
// reports a cell taken, and no cell waits for an instant.
//
// Red edit: put a pace back. In `Sender::poll`, give `Poll::Untaken` when
// a cell was already given at this same `now` (a field holding the
// instant of the last cell given). Only the first cell leaves, and the
// read gives up.
session_test!(a_message_leaves_whole_while_the_clock_stands_still, async {
    let mut rig = Rig::manual(no_sync());
    let (mut wire, _gap) = rig.accept(inbound_clearnet(45));
    let session = rig.establish_inbound(&mut wire).await;
    rig.step(Duration::from_secs(1));
    let notice = notice(20_000, 5);
    let (_, len) = send_deadline(&notice);
    assert!(wire.read_now().is_empty());
    let before = wire.pushes().len();
    send(&rig, session.id(), &notice);
    let heard = wire.read().await;
    assert_eq!(heard.command, Command::NewTransactions);
    assert_eq!(heard.payload.len(), len);
    assert_eq!(wire.pushes().len() - before, cells_for(len));
    assert_eq!(rig.layer.len(), 1);
});

// A peer that takes bytes more slowly than the floor, and answers every
// timed sync: the session still closes at the message's deadline. The
// far side takes one cell every six seconds, a sixth of what the deadline
// provides for, and answers each 1002 this node sends as it reads it.
//
// Red edit: in `Task::on_wake`, do not expire the sends. The message
// trickles out and the session stays open past its deadline.
session_test!(
    a_trickle_below_the_floor_that_answers_timed_sync_still_closes,
    async {
        const STEP: Duration = Duration::from_secs(6);
        let mut rig = Rig::manual(Settings {
            intervals: Intervals {
                // Several fall inside the deadline, so the peer has
                // answered more than one whichever turn each leaves on.
                timed_sync_min: Duration::from_secs(10),
                timed_sync_jitter: Duration::ZERO,
            },
            ..Settings::default()
        });
        let (mut wire, _gap) = rig.accept(inbound_clearnet(43));
        let session = rig.establish_inbound(&mut wire).await;
        rig.step(Duration::from_secs(1));
        wire.stall(true);
        let notice = notice(20_000, 3);
        let (deadline, len) = send_deadline(&notice);
        send(&rig, session.id(), &notice);
        // The session serves the hand-over before the clock moves.
        assert!(rig.no_close().await);

        let mut elapsed = Duration::ZERO;
        let mut answered = 0;
        let end = loop {
            assert!(
                elapsed <= deadline + STEP,
                "the session outlived the deadline by more than a step"
            );
            rig.step(STEP);
            elapsed += STEP;
            wire.let_through(1);
            let closed = tokio::time::timeout(Duration::from_millis(100), rig.closed(wire.id));
            if let Ok((_, end)) = closed.await {
                break end;
            }
            for heard in wire.read_now() {
                assert_eq!(heard.command, Command::TimedSync, "the notice is not whole");
                wire.inject(timed_sync_response(heard.id, Vec::new())).await;
                answered += 1;
            }
        };
        assert_eq!(kind(end), CloseKind::SendStalled);
        assert!(
            elapsed > deadline,
            "closed {elapsed:?} in, before {deadline:?}"
        );
        assert!(answered >= 2, "the peer answered {answered} timed syncs");
        let cells = wire.pushes().len();
        assert!(
            cells > 4 && cells < cells_for(len),
            "the far side took {cells} cells of a notice of {}",
            cells_for(len)
        );
    }
);

// Bytes held only by this node's own upload limiter are not late: while
// the connector's writer waits on the limiter the deadlines' clock does
// not run, however long that is. From the moment the wait ends the
// message has what it had left, and no less.
//
// Red edit: in `LinkState::pump`, do not pause the scheduler while the
// writer is limited. The session closes during the limiter's wait.
session_test!(bytes_held_by_this_nodes_own_limiter_are_not_late, async {
    let mut rig = Rig::manual(no_sync());
    let (mut wire, _gap) = rig.accept(inbound_clearnet(44));
    let session = rig.establish_inbound(&mut wire).await;
    rig.step(Duration::from_secs(1));
    wire.stall(true);
    wire.limit(true);
    assert!(rig.no_event().await);
    let notice = notice(8, 1);
    let (deadline, _) = send_deadline(&notice);
    send(&rig, session.id(), &notice);
    // The session serves the hand-over before the clock moves.
    assert!(rig.no_close().await);
    rig.step(deadline * 3);
    assert!(rig.no_close().await, "the limiter's wait is not the peer's");
    assert_eq!(rig.layer.len(), 1);

    wire.limit(false);
    assert!(rig.no_close().await);
    rig.step(second_before(deadline));
    assert!(rig.no_close().await, "the whole deadline is still ahead");
    rig.step(Duration::from_secs(2));
    let (_, end) = rig.closed(wire.id).await;
    assert_eq!(kind(end), CloseKind::SendStalled);
});

// Two nodes on cells: a transaction relayed while a block and a reply
// are both part sent arrives without waiting for either to finish
// (`WSZ-7`: open messages take turns, a cell each). The block and the
// reply are 60 kB each, about sixty cells; the transaction is one cell.
// The far side takes a few pieces at a time, so both large messages are
// part sent when the transaction is handed over, and it has the
// transaction whole within a few cells of that, with most of both large
// messages still to come. Both then arrive whole.
//
// Red edit: send whole. In `Sender::poll`, drop
// `self.round.rotate_left(1)`: the message that had the last cell has the
// next until it has ended. The transaction arrives after the block and
// the reply.
session_test!(
    a_transaction_does_not_wait_for_a_block_or_a_reply_to_finish,
    async {
        const LARGE: usize = 60_000;
        let mut rig = Rig::new(Settings::default());
        let (mut wire, _gap) = rig.accept(inbound_clearnet(45));
        let session = rig.establish_inbound(&mut wire).await;
        wire.stall(true);

        announce(&rig, session.id(), &block(LARGE));
        let (id, cells) = request_headers();
        wire.inject(cells).await;
        let Event::Sync(_, _, taken, Inbound::Asked(asked, _)) = rig.delivered().await else {
            panic!("2011 to the sync owner");
        };
        let answer = Reply::Headers(shekyl_levin::ResponseHeaders {
            blobs: vec![vec![9; LARGE]],
            tip_work: 0,
            more: false,
        })
        .encode()
        .expect("encodes");
        asked.reply(&answer).expect("taken");
        drop(taken);
        // Both are open and part sent.
        let start = wire.pushes().len();
        wire.let_through(6);
        assert!(
            pieces(&mut wire, start + 6).await.is_empty(),
            "neither is whole yet"
        );
        let before = wire.pushes().len();

        send(&rig, session.id(), &notice(8, 1));
        wire.let_through(4);
        let heard = pieces(&mut wire, before + 4).await;
        assert_eq!(
            heard.iter().map(|heard| heard.command).collect::<Vec<_>>(),
            [Command::NewTransactions],
            "the transaction is the first whole message"
        );
        let waited = wire.pushes().len() - before;
        assert!(
            waited < cells_for(LARGE) / 2,
            "the transaction waited {waited} cells of {} a large message",
            cells_for(LARGE)
        );
        wire.stall(false);

        let mut rest = [wire.read().await, wire.read().await];
        rest.sort_by_key(|heard| heard.reply);
        assert_eq!(
            (rest[0].command, rest[0].payload.len() >= LARGE),
            (Command::NewCompactBlock, true)
        );
        assert_eq!(
            (
                rest[1].command,
                rest[1].reply,
                rest[1].id,
                rest[1].payload.len() >= LARGE
            ),
            (Command::ResponseHeaders, true, id, true)
        );
        assert_eq!(rig.layer.len(), 1);
    }
);

/// Read what the far side takes until it has taken `count` pieces in all;
/// the messages made whole meanwhile.
async fn pieces(
    wire: &mut crate::common::Wire,
    count: usize,
) -> Vec<shekyl_p2p_session::harness::Heard> {
    let from = std::time::Instant::now();
    let mut heard = Vec::new();
    while wire.pushes().len() < count {
        assert!(from.elapsed() < Duration::from_secs(5), "never taken");
        heard.extend(wire.read_now());
        tokio::task::yield_now().await;
    }
    heard
}

/// A block announcement whose block blob is `bytes` long.
fn block(bytes: usize) -> Encoded<CompactBlock> {
    Encoded::encode(&NewCompactBlock {
        b: BlockCompleteEntry {
            pruned: false,
            block: vec![7; bytes],
            block_weight: 0,
            txs: Vec::new(),
            bundle_references: Vec::new(),
        },
        current_blockchain_height: 1,
    })
    .expect("encodes")
}

/// How long a block announcement of `bytes` takes from its hand-over to
/// the far side holding it whole, on a fresh session. With `busy`, a
/// fluff notice of 900 kB and a header reply of 2 MB were handed over a
/// second earlier and are still leaving.
async fn hop(bytes: usize, busy: bool, port: u8) -> Duration {
    let mut rig = Rig::new(no_sync());
    let (mut wire, _gap) = rig.accept(inbound_clearnet(port));
    let session = rig.establish_inbound(&mut wire).await;
    // The handshake reply's cells have left and the link is idle again.
    tokio::time::sleep(Duration::from_secs(2)).await;
    if busy {
        send(&rig, session.id(), &notice(900_000, 1));
        let (_, cells) = request_headers();
        wire.inject(cells).await;
        let Event::Sync(_, _, taken, Inbound::Asked(asked, _)) = rig.delivered().await else {
            panic!("2011 to the sync owner");
        };
        let answer = Reply::Headers(shekyl_levin::ResponseHeaders {
            blobs: vec![vec![9; 2_000_000]],
            tip_work: 0,
            more: false,
        })
        .encode()
        .expect("encodes");
        asked.reply(&answer).expect("taken");
        drop(taken);
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let block = block(bytes);
    let from = std::time::Instant::now();
    announce(&rig, session.id(), &block);
    loop {
        if wire
            .read_now()
            .iter()
            .any(|heard| heard.command == Command::NewCompactBlock)
        {
            return from.elapsed();
        }
        assert!(from.elapsed() < Duration::from_secs(120), "never arrived");
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// A full block's announcement with no transaction attached: the block's
/// header, the count, and the id of each of the most transactions a block
/// holds (`shekyl-levin`'s `section_caps`: 128, 10, and 32 an id).
fn full_block_ids_only() -> usize {
    const HEADER: usize = 128;
    const COUNT: usize = 10;
    const AN_ID: usize = 32;
    HEADER + COUNT + AN_ID * shekyl_levin::MAX_BLOCK_TXS
}

// One hop of a block announcement, from its hand-over to the next node
// holding it whole (Rick, 2026-12-24: no exemption for blocks, and the
// delay is measured). There is no pace (Rick, 2027-01-01): a cell leaves
// when the socket takes it. A typical compact block is a few kilobytes;
// a full block's announcement names 303 transactions and attaches none;
// the largest is one at the tip's cap. The figures are printed and are a
// reading, not a pass mark. What is asserted is only that the largest
// crosses long before its send deadline.
//
// Red edit: put a pace back. In `Sender::poll`, give `Poll::Untaken` until
// 60 ms have passed since the last cell given. Nothing wakes the pump for
// that instant, so a block's later cells never leave and the wait gives
// up at two minutes.
session_test!(a_block_announcement_crosses_a_hop_in_these_times, async {
    let largest = usize::try_from(shekyl_levin::TipCaps::of_empty_sections().compact_block)
        .expect("fits")
        - 256;
    let mut port = 60;
    for busy in [false, true] {
        for bytes in [4_000, full_block_ids_only(), 100_000, largest] {
            port += 1;
            let took = hop(bytes, busy, port).await;
            println!(
                "hop: block of {bytes} B, {} link: {} ms",
                if busy { "busy" } else { "idle" },
                took.as_millis()
            );
            if bytes == largest {
                assert!(took < Duration::from_secs(30), "{took:?}");
            }
        }
    }
});

/// Load `session` as [`hop`]'s busy link is loaded: a 900 kB fluff notice
/// and a 2 MB header reply handed over, still leaving.
async fn load(
    rig: &mut Rig,
    wire: &mut crate::common::Wire,
    session: &shekyl_p2p_session::Established,
) {
    send(rig, session.id(), &notice(900_000, 1));
    let (asked, _) = asked_for_headers(rig, wire).await;
    asked.reply(&headers_reply(2_000_000)).expect("taken");
}

/// The median, the 99th percentile and the largest of `took`, in
/// microseconds.
fn spread(mut took: Vec<Duration>) -> (u128, u128, u128) {
    took.sort();
    let at = |q: usize| took[(took.len() * q / 100).min(took.len() - 1)].as_micros();
    (at(50), at(99), took.last().expect("a reading").as_micros())
}

/// How long until `seen` holds on what the far side has read, polling.
/// What is heard is kept in `heard`, so a later wait sees what an earlier
/// one read.
async fn until(
    wire: &mut crate::common::Wire,
    heard: &mut Vec<shekyl_p2p_session::harness::Heard>,
    from: std::time::Instant,
    mut seen: impl FnMut(&mut crate::common::Wire, &[shekyl_p2p_session::harness::Heard]) -> bool,
) -> Duration {
    loop {
        heard.extend(wire.read_now());
        if seen(wire, heard) {
            return from.elapsed();
        }
        assert!(from.elapsed() < Duration::from_secs(5), "never arrived");
        tokio::task::yield_now().await;
    }
}

// The session's own delay, read in the in-memory harness before and after
// the session became an owner (`SESSION_OWNER_ROUND.md` §5): from a
// block announcement's hand-over to its first cell on the wire, and from a
// carrier's tick to its window on the wire, on an idle link and on a busy
// one (`hop`'s load). The spread is printed and is a reading, not a pass
// mark; what is asserted is only that each arrives within a second.
//
// Red edit: in `LinkState::window`, cut the window and do not push it (the
// window never arrives), or in `Task::serve_inbox`, take a notice's
// hand-over and drop it (its first cell never arrives).
session_test!(
    a_hand_over_and_a_window_reach_the_wire_in_these_times,
    async {
        const READINGS: usize = 20;
        let mut port = 80;
        for busy in [false, true] {
            port += 1;
            let mut rig = Rig::new(no_sync());
            let (mut wire, _gap) = rig.accept(inbound_clearnet(port));
            let session = rig.establish_inbound(&mut wire).await;
            tokio::time::sleep(Duration::from_secs(2)).await;
            if busy {
                load(&mut rig, &mut wire, &session).await;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            let mut first = Vec::with_capacity(READINGS);
            let mut windows = Vec::with_capacity(READINGS);
            let id = session.id();
            let announcement = block(4_000);
            for _ in 0..READINGS {
                let from = std::time::Instant::now();
                let mut heard = Vec::new();
                announce(&rig, id, &announcement);
                first.push(
                    until(&mut wire, &mut heard, from, |wire, heard| {
                        heard.iter().any(|m| m.command == Command::NewCompactBlock)
                            || wire.unfinished().contains(&Command::NewCompactBlock)
                    })
                    .await,
                );
                until(&mut wire, &mut heard, from, |_, heard| {
                    heard.iter().any(|m| m.command == Command::NewCompactBlock)
                })
                .await;
                assert_eq!(rig.returned(Command::NewCompactBlock).await, Handed::Sent);
                let pushed = wire.pushes().len();
                let token = rig.take(id, |p| p.window.take());
                let from = std::time::Instant::now();
                token.send(None);
                windows.push(
                    until(&mut wire, &mut heard, from, |wire, _| {
                        wire.pushes()[pushed..].contains(&shekyl_link::WINDOW_LEN)
                    })
                    .await,
                );
                assert!(rig.window_back().await, "the window was cut");
            }
            let link = if busy { "busy" } else { "idle" };
            for (what, took) in [
                ("hand-over to first cell", first),
                ("tick to window", windows),
            ] {
                assert!(
                    took.iter().all(|t| *t < Duration::from_secs(1)),
                    "{what}: {took:?}"
                );
                let (median, p99, most) = spread(took);
                println!("delay: {what}, {link} link: median {median} us, p99 {p99} us, most {most} us ({READINGS} readings)");
            }
        }
    }
);

/// A header reply of `bytes` bytes of blob.
fn headers_reply(bytes: usize) -> shekyl_p2p_session::EncodedReply {
    Reply::Headers(shekyl_levin::ResponseHeaders {
        blobs: vec![vec![9; bytes]],
        tip_work: 0,
        more: false,
    })
    .encode()
    .expect("encodes")
}

/// The next header request reaches the sync owner; its `Asked`, and the
/// id it came under. The lease is given back, so the session reads on.
async fn asked_for_headers(rig: &mut Rig, wire: &mut crate::common::Wire) -> (Asked, u32) {
    let (id, cells) = request_headers();
    wire.inject(cells).await;
    let Event::Sync(_, _, taken, Inbound::Asked(asked, _)) = rig.delivered().await else {
        panic!("2011 to the sync owner");
    };
    drop(taken);
    (asked, id)
}

// A request that arrives when this node already owes as many replies of
// its answer as the command table lets a peer have waiting closes the
// session under its own kind (`WSZ-5`; Rick, 2026-12-24). The peer has
// two header requests unanswered, which is the table's capacity, and
// sends a third: it is not delivered, and the session closes.
//
// Red edit: in `CommandTable::rooms`, give a reply's class one place more
// than the table owes. The third request reaches the sync owner and
// nothing closes.
session_test!(a_request_past_the_table_closes_the_session, async {
    let mut rig = Rig::new(no_sync());
    let (mut wire, _gap) = rig.accept(inbound_clearnet(47));
    let _session = rig.establish_inbound(&mut wire).await;
    let mut unanswered = Vec::new();
    for _ in 0..REQUESTS_IN_FLIGHT_HEADERS {
        unanswered.push(asked_for_headers(&mut rig, &mut wire).await);
    }
    assert!(rig.no_event().await, "the table's capacity closes nothing");
    let (_, cells) = request_headers();
    wire.inject(cells).await;
    let (facts, end) = rig.closed(wire.id).await;
    assert!(facts.established);
    assert_eq!(kind(end), CloseKind::RequestPastTable);
    assert!(kind(end).refuses_session(), "the peer broke the form");
});

// An owner that drops a request without answering it closes the session
// as this node's own close: the peer's request can no longer be answered,
// so the session ends here and not at the peer's deadline.
//
// Red edit: in `Asked`'s `Drop`, do nothing. The session stays open
// and no close is told.
session_test!(an_owner_that_drops_a_request_closes_the_session, async {
    let mut rig = Rig::new(no_sync());
    let (mut wire, _gap) = rig.accept(inbound_clearnet(49));
    let _session = rig.establish_inbound(&mut wire).await;
    let (asked, _) = asked_for_headers(&mut rig, &mut wire).await;
    assert!(rig.no_event().await, "a request held closes nothing");
    drop(asked);
    let (facts, end) = rig.closed(wire.id).await;
    assert!(facts.established);
    assert_eq!(kind(end), CloseKind::LocalClose);
    assert!(!kind(end).refuses_session(), "no fault is the peer's");
});

// A peer at exactly the table's capacity is answered in full, however
// often it refills: it keeps two header requests unanswered, and the
// instant a reply is whole in its hands it asks again. This node frees a
// reply's place when the reply's last cell is cut for the transport,
// which is before the peer can hold the reply whole, so the new request
// always finds a place. Each reply is several cells, so the other reply
// is part sent when the new request arrives.
//
// Red edit: in `Sender::poll`, forget the place of the message whose
// last cell was cut (`std::mem::forget`). The first refill closes the
// session as a request past the table.
session_test!(a_peer_at_the_tables_capacity_is_answered_in_full, async {
    const REPLY: usize = 5_000;
    const REFILLS: usize = 12;
    let mut rig = Rig::new(no_sync());
    let (mut wire, _gap) = rig.accept(inbound_clearnet(48));
    let _session = rig.establish_inbound(&mut wire).await;
    let mut ids = Vec::new();
    for _ in 0..REQUESTS_IN_FLIGHT_HEADERS {
        let (asked, id) = asked_for_headers(&mut rig, &mut wire).await;
        asked.reply(&headers_reply(REPLY)).expect("a place");
        ids.push(id);
    }
    let mut answered = 0;
    for _ in 0..REFILLS {
        let heard = wire.read().await;
        assert_eq!(
            (heard.command, heard.reply, heard.payload.len() >= REPLY),
            (Command::ResponseHeaders, true, true)
        );
        let at = ids.iter().position(|id| *id == heard.id).expect("asked");
        ids.swap_remove(at);
        answered += 1;
        // The peer's entry is free: it asks again at once.
        let (asked, id) = asked_for_headers(&mut rig, &mut wire).await;
        asked.reply(&headers_reply(REPLY)).expect("a place");
        ids.push(id);
    }
    assert_eq!(answered, REFILLS);
    assert_eq!(rig.layer.len(), 1, "the session is open");
});

// Every message is held to its cap at hand-over, a command whose cap
// follows the tip at the cap in force: a block announcement a byte over
// this session's compact-block cap is not taken. Its place comes back
// marked "not taken", nothing of it is sent, and the session stays open
// (Rick, 2026-12-26, `LO-2`).
//
// Red edit: in `Task::serve_inbox`, close the session when a notice is not
// taken. The session closes.
session_test!(a_notice_over_its_cap_in_force_comes_back_not_taken, async {
    let mut rig = Rig::new(no_sync());
    let (mut wire, _gap) = rig.accept(inbound_clearnet(49));
    let session = rig.establish_inbound(&mut wire).await;
    let cap =
        usize::try_from(shekyl_levin::TipCaps::of_empty_sections().compact_block).expect("small");
    let over = block(cap);
    assert!(over.len() > cap, "the announcement is over the cap");
    announce(&rig, session.id(), &over);
    assert_eq!(
        rig.returned(Command::NewCompactBlock).await,
        Handed::NotTaken
    );
    assert!(wire.is_quiet().await, "nothing of it was sent");
    assert_eq!(rig.layer.len(), 1, "the session stays open");
    // The place sends again.
    announce(&rig, session.id(), &block(4_000));
    assert_eq!(wire.read().await.command, Command::NewCompactBlock);
});
