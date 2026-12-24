// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The send side: a refusal closes nothing, and a message that does not
//! leave within its deadline closes the session (`WSZ-5`, `WSZ-7`).

use std::time::Duration;

use crate::common::{inbound_clearnet, kind, second_before, timed_sync_response, Rig, Settings};
use crate::session_test;
use shekyl_levin::NewTransactions;
use shekyl_link::{cells_for, total_deadline, Declared, PLACES_A_COMMAND};
use shekyl_p2p_session::{CloseKind, Command, Intervals, Notice, SendRefused};

/// A fluff notice (2002) carrying one transaction of `bytes` bytes.
fn notice(bytes: usize, tag: u8) -> Notice {
    Notice::NewTransactions(NewTransactions {
        txs: vec![vec![tag; bytes]],
        padding: Vec::new(),
    })
}

/// How long `notice` has to leave, from its hand-over, and its encoded
/// length.
fn send_deadline(notice: &Notice) -> (Duration, usize) {
    let len = notice.encode().expect("encodes").len();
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

// A notice past its command's places is refused by name, and nothing
// closes: the far side takes no bytes, one notice is the cell in the
// connector's queue, the scheduler holds one open and one waiting, and the
// fourth has no place. When the far side takes bytes again, the three that
// were taken arrive in order and the next send is taken.
//
// Red edit: in `LinkState::start`, take a message when one of its command
// waits already; or in `SessionHandle::send_encoded`, close on a refusal.
session_test!(
    a_notice_past_its_places_is_refused_and_nothing_closes,
    async {
        let mut rig = Rig::new(Settings::default());
        let (mut wire, _gap) = rig.accept(inbound_clearnet(41));
        let session = rig.establish_inbound(&mut wire).await;
        // The handshake reply's cell has left; its interval passes.
        tokio::time::sleep(Duration::from_millis(200)).await;
        wire.stall(true);
        for tag in 0..=u8::try_from(PLACES_A_COMMAND).expect("small") {
            session.send(&notice(8, tag)).expect("a place");
        }
        let refused = session.send(&notice(8, 9)).expect_err("no place");
        assert!(
            matches!(
                refused,
                SendRefused::Full {
                    command: Command::NewTransactions,
                    held: PLACES_A_COMMAND
                }
            ),
            "{refused:?}"
        );
        assert_eq!(rig.layer.len(), 1, "a refusal closes nobody");

        wire.stall(false);
        for tag in 0..=u8::try_from(PLACES_A_COMMAND).expect("small") {
            let heard = wire.read().await;
            let batch = <NewTransactions as shekyl_levin::PortableMap>::load(&heard.payload)
                .expect("decodes");
            assert_eq!(batch.txs, vec![vec![tag; 8]], "in the order taken");
        }
        session.send(&notice(8, 9)).expect("a place again");
        assert_eq!(wire.read().await.command, Command::NewTransactions);
        assert_eq!(rig.layer.len(), 1);
    }
);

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
        session.send(&notice).expect("taken");
        rig.step(second_before(deadline));
        assert!(rig.no_event().await, "not late yet");
        assert_eq!(rig.layer.len(), 1);
        rig.step(Duration::from_secs(2));
        let (facts, end) = rig.closed(wire.id).await;
        assert!(facts.established);
        assert_eq!(kind(end), CloseKind::SendStalled);
    }
);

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
                timed_sync_min: Duration::from_secs(20),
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
        session.send(&notice).expect("taken");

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
    session.send(&notice).expect("taken");
    rig.step(deadline * 3);
    assert!(rig.no_event().await, "the limiter's wait is not the peer's");
    assert_eq!(rig.layer.len(), 1);

    wire.limit(false);
    assert!(rig.no_event().await);
    rig.step(second_before(deadline));
    assert!(rig.no_event().await, "the whole deadline is still ahead");
    rig.step(Duration::from_secs(2));
    let (_, end) = rig.closed(wire.id).await;
    assert_eq!(kind(end), CloseKind::SendStalled);
});
