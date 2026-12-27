// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The dispatch table: each command reaches its owner, the lease holds
//! the session's reader, and a bad message is refused.

use crate::common::{
    inbound_clearnet, kind, new_transactions, notice, request_headers, timed_sync_request,
    txpool_complement, Event, Inbound, Rig, Settings,
};
use crate::session_test;
use shekyl_levin::{PortableMap, StemTransaction};
use shekyl_p2p_session::{CloseKind, Command};

session_test!(
    the_relay_and_sync_owners_receive_their_commands_in_turn,
    async {
        let mut rig = Rig::new(Settings::default());
        let (mut wire, _gap) = rig.accept(inbound_clearnet(16));
        let _session = rig.establish_inbound(&mut wire).await;

        wire.inject(new_transactions(3)).await;
        let Event::Relay(id, count, taken) = rig.event().await else {
            panic!("2002 to the relay owner");
        };
        assert_eq!((id, count), (wire.id, 3));

        // The next message waits on the lease the relay owner holds.
        wire.inject(request_headers().1).await;
        assert!(rig.no_event().await, "one message in flight per session");
        drop(taken);
        let Event::Sync(id, command, taken, Inbound::Asked(asked, _)) = rig.event().await else {
            panic!("2011 to the sync owner once the lease is back");
        };
        assert_eq!((id, command), (wire.id, Command::RequestHeaders));
        assert_eq!(asked.request(), Command::RequestHeaders);
        drop(taken);

        wire.inject(txpool_complement(2).1).await;
        let Event::Complement(id, count, taken, _asked) = rig.event().await else {
            panic!("2010 to the relay owner");
        };
        assert_eq!((id, count), (wire.id, 2));
        drop(taken);

        // A stem is its own command: the relay owner hears it as a stem
        // because it arrived as 2019, and a 2002 is fluff.
        let stem = StemTransaction { tx: vec![4; 77] }.store().expect("stores");
        wire.inject(notice(Command::StemTransaction, &stem)).await;
        let Event::Stem(id, len, _taken) = rig.event().await else {
            panic!("2019 to the relay owner, as a stem");
        };
        assert_eq!((id, len), (wire.id, 77));
    }
);

// The lease (`WSZ-6`, amended 2026-12-22): the session does not read
// while an owner holds a delivered message, and the session's memory
// figure counts on it. The peer sends a second message and then bytes no
// reader accepts, in one piece, behind a message an owner holds. Neither
// is parsed: the second is not delivered and the bytes do not close the
// session. Each lease given back reads one message more.
//
// Red edit: in `read_loop`, take the permit after `link::read`.
session_test!(nothing_is_parsed_while_an_owner_holds_a_message, async {
    let mut rig = Rig::new(Settings::default());
    let (mut wire, _gap) = rig.accept(inbound_clearnet(34));
    let _session = rig.establish_inbound(&mut wire).await;
    wire.inject(new_transactions(1)).await;
    let Event::Relay(_, 1, first) = rig.event().await else {
        panic!("2002 to the relay owner");
    };

    let not_a_cell = [0xFF; 16];
    wire.inject([new_transactions(2), not_a_cell.to_vec()].concat())
        .await;
    assert!(rig.no_event().await, "the second message waits");
    drop(first);
    let Event::Relay(_, 2, second) = rig.event().await else {
        panic!("the second message once the lease is back");
    };

    assert!(rig.no_event().await, "the bytes after it are not parsed");
    assert_eq!(rig.layer.len(), 1, "the session is open");
    drop(second);
    let (_, end) = rig.closed(wire.id).await;
    assert_eq!(kind(end), CloseKind::SessionRefused);
});

// The time an owner held each message is reported by command, when the
// session hears the lease end. Only the 2002's hold is read: the
// handshake's may be heard at any point of the test.
//
// Red edit: in `Task::serve_inbox`, do not report the hold at a lease's
// end.
session_test!(the_time_a_message_is_held_is_reported_by_command, async {
    let mut rig = Rig::new(Settings::default());
    let (mut wire, _gap) = rig.accept(inbound_clearnet(35));
    let _session = rig.establish_inbound(&mut wire).await;
    let fluff = |rig: &Rig<_>| -> Vec<(Command, std::time::Duration)> {
        rig.holds
            .lock()
            .expect("holds")
            .iter()
            .filter(|(command, _)| *command == Command::NewTransactions)
            .copied()
            .collect()
    };
    wire.inject(new_transactions(1)).await;
    let Event::Relay(_, _, taken) = rig.event().await else {
        panic!("2002 to the relay owner");
    };
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    assert!(fluff(&rig).is_empty(), "still held");
    drop(taken);
    // The session hears the lease end through its inbox.
    let holds = crate::common::within("the hold reported", async {
        loop {
            let holds = fluff(&rig);
            if !holds.is_empty() {
                return holds;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await;
    assert_eq!(holds.len(), 1);
    assert!(
        holds[0].1 >= std::time::Duration::from_millis(100),
        "{holds:?}"
    );
});

// A command that only answers a request cannot be started by a peer: the
// link layer's table refuses it (transition 4), where the old framing let
// the frame's shape say what a command was.
session_test!(a_reply_only_command_a_peer_starts_is_refused, async {
    let mut rig = Rig::new(Settings::default());
    let (mut wire, _gap) = rig.accept(inbound_clearnet(17));
    let _session = rig.establish_inbound(&mut wire).await;
    let payload = crate::common::no_headers().store().expect("stores");
    wire.inject(notice(Command::ResponseHeaders, &payload))
        .await;
    let (_, end) = rig.closed(wire.id).await;
    assert_eq!(kind(end), CloseKind::SessionRefused);
    assert!(rig.no_event().await);
});

session_test!(a_relay_payload_that_does_not_decode_is_refused, async {
    let mut rig = Rig::new(Settings::default());
    let (mut wire, _gap) = rig.accept(inbound_clearnet(18));
    let _session = rig.establish_inbound(&mut wire).await;
    wire.inject(notice(Command::NewTransactions, &[1, 2, 3]))
        .await;
    let (_, end) = rig.closed(wire.id).await;
    assert_eq!(kind(end), CloseKind::SessionRefused);
});

session_test!(
    a_timed_sync_request_waits_for_the_permit_an_owner_holds,
    async {
        let mut rig = Rig::new(Settings::default());
        let (mut wire, _gap) = rig.accept(inbound_clearnet(19));
        let _session = rig.establish_inbound(&mut wire).await;
        wire.inject(new_transactions(1)).await;
        let Event::Relay(_, _, taken) = rig.event().await else {
            panic!("relay");
        };
        // 1002 is the session's own: it is answered while the owner still
        // holds the batch only once the permit is back, since the parse
        // waits on it. The peer's bytes wait in the stream, unread.
        let (id, cells) = timed_sync_request();
        wire.inject(cells).await;
        assert!(wire.is_quiet().await, "the stall is visible to the peer");
        drop(taken);
        let heard = wire.read().await;
        assert_eq!(
            (heard.command, heard.reply, heard.id),
            (Command::TimedSync, true, id),
            "the reply once the lease is back, under the request's id"
        );
    }
);
