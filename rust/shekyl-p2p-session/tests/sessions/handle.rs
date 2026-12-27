// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! An owner's places: it sends in them, gets them back, and closes; a
//! place dropped unspent closes its session (`SESSION_OWNER_ROUND.md`,
//! `LO-1`, `LO-2`).

use crate::common::{
    bodies, fluff, headers, inbound_clearnet, kind, outbound_clearnet, reply, request_headers,
    txpool_complement, Event, Inbound, Rig, Settings, SETTLE,
};
use crate::session_test;
use shekyl_levin::{
    PortableMap, RequestHeaders, ResponseBodies, LINK_COMMANDS, REQUESTS_IN_FLIGHT_BODIES,
    REQUESTS_IN_FLIGHT_HEADERS,
};
use shekyl_p2p_session::{
    Bodies, BundleBodies, CloseCause, CloseKind, Command, Complement, Handed, Headers, MissingTxs,
    Reply, RequestKind, SendRefused,
};
use shekyl_transport_layer::{Evidence, Reached};

session_test!(an_owner_sends_in_its_places, async {
    let mut rig = Rig::new(Settings::default());
    let (session, mut wire) = rig.dial_kept(outbound_clearnet(8)).await;
    let id = session.id();
    let place = rig.take(id, |p| p.headers.pop());
    place.ask(
        &shekyl_p2p_session::Asking::encode(&RequestHeaders {
            block_ids: vec![[5; 32], [6; 32]],
        })
        .expect("encodes"),
        7,
    );
    let heard = wire.read().await;
    assert_eq!(
        (heard.command, heard.reply),
        (Command::RequestHeaders, false)
    );
    let request = RequestHeaders::load(&heard.payload).expect("decodes");
    assert_eq!(request.block_ids.len(), 2);
    let asked = heard.id;

    let notice = fluff(vec![vec![1; 8]]);
    rig.take(id, |p| p.fluff.pop()).send(&notice);
    let heard = wire.read().await;
    assert_eq!(
        (heard.command, heard.reply),
        (Command::NewTransactions, false)
    );
    assert!(heard.id > asked, "ids count up and are not reused");
    // The notice's place comes back at its last cell's cut.
    let Event::Returned(back, Command::NewTransactions, Handed::Sent) = rig.event().await else {
        panic!("the fluff place back");
    };
    assert_eq!(back, id);
});

// Every cell the session writes is one piece on the queue, of the one send
// length, whatever the message: the scheduler hands the connector a cell
// at a time (`LINK_LAYER_LAYOUT.md`, the send side; `WSZ-7`).
//
// Red edit: in `Held::cut`, do not pad the last cell.
session_test!(a_message_of_many_cells_leaves_a_cell_at_a_time, async {
    let mut rig = Rig::new(Settings::default());
    let (session, mut wire) = rig.dial_kept(outbound_clearnet(21)).await;
    let big = vec![7u8; 20_000];
    rig.take(session.id(), |p| p.fluff.pop())
        .send(&fluff(vec![big.clone()]));
    let before = wire.pushes().len();
    let heard = wire.read().await;
    assert_eq!(heard.command, Command::NewTransactions);
    let batch = shekyl_levin::NewTransactions::load(&heard.payload).expect("decodes");
    assert_eq!(batch.txs, vec![big]);
    let pushes = &wire.pushes()[before..];
    assert_eq!(pushes.len(), shekyl_link::cells_for(heard.payload.len()));
    assert!(pushes.len() > 1, "several cells");
    assert!(
        pushes.iter().all(|len| *len == shekyl_link::SEND_CELL_LEN),
        "{pushes:?}"
    );
});

// The reply to a request comes back to the owner with the key it asked
// with and the request's place (`LO-2`). A second reply to one request
// closes the session: the link layer refuses it (transition 10).
//
// Red edit: in `RequestTable::open`, take the table's first entry, not
// the reply's. The first request's key comes back.
session_test!(a_reply_comes_back_with_its_key_and_place, async {
    let mut rig = Rig::new(Settings::default());
    let (session, mut wire) = rig.dial_kept(outbound_clearnet(22)).await;
    let id = session.id();
    rig.take(id, |p| p.headers.pop()).ask(&headers(1), 1);
    rig.take(id, |p| p.headers.pop()).ask(&headers(2), 2);
    let (a, b) = (wire.read().await, wire.read().await);
    assert_ne!(a.id, b.id);
    let free = REQUESTS_IN_FLIGHT_HEADERS - 2;
    assert_eq!(rig.count(id, |p| p.headers.len()), free);
    let answer = crate::common::no_headers().store().expect("stores");
    // The second request is answered first.
    wire.inject(reply(b.id, Command::ResponseHeaders, &answer))
        .await;
    let Event::Sync(_, Command::ResponseHeaders, taken, Inbound::Answered { key, .. }) =
        rig.event().await
    else {
        panic!("the reply to the sync owner");
    };
    assert_eq!(key, 2, "the second request's key");
    assert_eq!(
        rig.count(id, |p| p.headers.len()),
        free + 1,
        "its place came back with it"
    );
    drop(taken);
    // A second reply to it closes.
    wire.inject(reply(b.id, Command::ResponseHeaders, &answer))
        .await;
    let (_, end) = rig.closed(wire.id).await;
    assert_eq!(kind(end), CloseKind::SessionRefused);
});

session_test!(a_reply_to_no_request_closes_the_session, async {
    let mut rig = Rig::new(Settings::default());
    let (_session, wire) = rig.dial_kept(outbound_clearnet(23)).await;
    let answer = crate::common::no_headers().store().expect("stores");
    wire.inject(reply(9_999, Command::ResponseHeaders, &answer))
        .await;
    let (_, end) = rig.closed(wire.id).await;
    assert_eq!(kind(end), CloseKind::SessionRefused);
    assert!(rig.no_event().await, "no owner saw it");
});

// A command's places are its room: with every 2011 place out, the owner
// has nothing to send another in, while 2013 still asks in its own.
// Nobody is closed. An answer gives the place back.
//
// Red edit: in `LinkState::open`, make one place fewer for 2011 than its
// room. The count is short.
session_test!(
    a_command_with_its_places_out_waits_and_another_still_asks,
    async {
        let mut rig = Rig::new(Settings::default());
        let (session, mut wire) = rig.dial_kept(outbound_clearnet(24)).await;
        let id = session.id();
        assert_eq!(
            rig.count(id, |p| p.headers.len()),
            REQUESTS_IN_FLIGHT_HEADERS,
            "one place for each request in flight"
        );
        let mut ids = Vec::new();
        for n in 0..REQUESTS_IN_FLIGHT_HEADERS {
            let n = u8::try_from(n).expect("small");
            rig.take(id, |p| p.headers.pop())
                .ask(&headers(n), u32::from(n));
            let heard = wire.read().await;
            assert_eq!(heard.command, Command::RequestHeaders);
            ids.push(heard.id);
        }
        assert_eq!(rig.count(id, |p| p.headers.len()), 0);
        // Another command still asks.
        rig.take(id, |p| p.bodies.pop()).ask(&bodies(1, 4_096), 99);
        assert_eq!(wire.read().await.command, Command::RequestBodies);
        assert!(wire.is_quiet().await, "nothing else was sent");
        assert_eq!(rig.layer.len(), 1, "nobody is closed");

        // An answer gives the place back.
        let answer = crate::common::no_headers().store().expect("stores");
        wire.inject(reply(ids[0], Command::ResponseHeaders, &answer))
            .await;
        let Event::Sync(_, Command::ResponseHeaders, taken, Inbound::Answered { key: 0, .. }) =
            rig.event().await
        else {
            panic!("the reply");
        };
        drop(taken);
        rig.take(id, |p| p.headers.pop()).ask(&headers(9), 9);
        assert_eq!(wire.read().await.command, Command::RequestHeaders);
    }
);

// A session has one 2013 place (Rick, 2026-12-22: a session has room for
// one 2013). The second body request waits for the first's answer, which
// brings the place back.
//
// Red edit: give 2013 room for two (`REQUESTS_IN_FLIGHT_BODIES`, and the
// sum it is asserted into). The session hands out two places.
session_test!(a_second_body_request_waits_for_the_first_answer, async {
    let mut rig = Rig::new(Settings::default());
    let (session, mut wire) = rig.dial_kept(outbound_clearnet(26)).await;
    let id = session.id();
    assert_eq!(REQUESTS_IN_FLIGHT_BODIES, 1);
    assert_eq!(rig.count(id, |p| p.bodies.len()), 1);
    rig.take(id, |p| p.bodies.pop()).ask(&bodies(1, 4_096), 1);
    let first = wire.read().await;
    assert_eq!(first.command, Command::RequestBodies);
    assert_eq!(rig.count(id, |p| p.bodies.len()), 0, "the one place is out");

    let answer = ResponseBodies {
        bodies: Vec::new(),
        deferred: Vec::new(),
        missed_ids: vec![[1; 32]],
    }
    .store()
    .expect("stores");
    wire.inject(reply(first.id, Command::ResponseBodies, &answer))
        .await;
    let Event::Sync(_, Command::ResponseBodies, taken, Inbound::Answered { key: 1, .. }) =
        rig.event().await
    else {
        panic!("the reply");
    };
    drop(taken);
    rig.take(id, |p| p.bodies.pop()).ask(&bodies(2, 4_096), 2);
    assert_eq!(wire.read().await.command, Command::RequestBodies);
});

// When a session ends, every place and key its owners held on it ends
// with it, and each owner hears it once (`LO-2`): here a request asked on
// a queue the connector has closed, then the connector's end.
//
// Red edit: in `session::run`, do not call `Typed::closed`. The owners
// never hear, and keep their places.
session_test!(a_sessions_places_and_keys_end_with_it, async {
    let mut rig = Rig::new(Settings::default());
    let (mut wire, _gap) = rig.accept(inbound_clearnet(25));
    let session = rig.establish_inbound(&mut wire).await;
    let id = session.id();
    let failed = shekyl_p2p_session::DialEnd::new(
        shekyl_transport_layer::DialFailure::local(
            shekyl_transport_layer::Retry::Again,
            Reached::StreamOpened,
        ),
        CloseCause::new(CloseKind::IoError),
    );
    wire.writer_fails(failed);
    rig.take(id, |p| p.headers.pop()).ask(&headers(1), 1);
    assert!(rig.holds_places(id));
    wire.connector_ends(failed);
    let (_, end) = rig.closed(id).await;
    assert_eq!(kind(end), CloseKind::IoError);
    tokio::time::sleep(SETTLE).await;
    assert!(!rig.holds_places(id), "the places ended with the session");
    assert_eq!(
        rig.recorder
            .closed_told
            .load(std::sync::atomic::Ordering::SeqCst),
        3,
        "each owner heard once"
    );
});

// A place an owner drops unspent on a live session closes it as this
// node's own close (`LO-1`): the count of places is the count of what may
// be in flight, and a place lost is a count gone wrong.
//
// Red edit: in `SessionDoor::dropped`, do nothing. The session stays
// open.
session_test!(a_place_dropped_unspent_closes_its_session, async {
    let mut rig = Rig::new(Settings::default());
    rig.recorder
        .drop_places
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (wire, _gap) = rig.accept(inbound_clearnet(27));
    wire.inject(crate::common::handshake_request(
        crate::common::NETWORK,
        [9; 32],
    ))
    .await;
    let (facts, end) = rig.closed(wire.id).await;
    assert!(facts.established);
    assert_eq!(kind(end), CloseKind::LocalClose);
});

// A reply is sent under the id of the request it answers, with the cell's
// reply flag, and only as the command that answers that request.
//
// Red edit: in `Asked::reply`, drop the answer check.
session_test!(an_owner_answers_a_request_under_its_id, async {
    let mut rig = Rig::new(Settings::default());
    let (mut wire, _gap) = rig.accept(inbound_clearnet(26));
    let _session = rig.establish_inbound(&mut wire).await;
    let (id, cells) = request_headers();
    wire.inject(cells).await;
    let Event::Sync(_, _, taken, Inbound::Asked(asked, _)) = rig.event().await else {
        panic!("2011 to the sync owner");
    };
    assert_eq!(asked.request(), Command::RequestHeaders);
    let answer = Reply::Headers(crate::common::no_headers())
        .encode()
        .expect("encodes");
    asked.reply(&answer).expect("queued");
    drop(taken);
    let heard = wire.read().await;
    assert_eq!(
        (heard.command, heard.reply, heard.id),
        (Command::ResponseHeaders, true, id)
    );

    let (_, cells) = txpool_complement(1);
    wire.inject(cells).await;
    let Event::Complement(_, _, _taken, asked) = rig.event().await else {
        panic!("2010 to the relay owner");
    };
    let refused = asked.reply(&answer).expect_err("not its answer");
    assert!(
        matches!(
            refused,
            SendRefused::NotTheAnswer {
                request: Command::GetTxpoolComplement,
                offered: Command::ResponseHeaders
            }
        ),
        "{refused:?}"
    );
    assert!(wire.is_quiet().await, "nothing was sent");
    // The request is spent and nothing can answer it: the session closes
    // here, not at the peer's deadline. Red edit: in `Asked::reply`,
    // mark the request answered before the answer check.
    let (_, end) = rig.closed(wire.id).await;
    assert_eq!(kind(end), CloseKind::LocalClose);
});

/// Each request kind's command is one the table answers, and its answer
/// is held to the command that answers it.
fn answered_by_the_table<K: RequestKind>() {
    assert!(
        LINK_COMMANDS.answer_to(K::COMMAND.link()).is_some(),
        "{:?}",
        K::COMMAND
    );
}

// Every request an owner can make is one the table answers: a reply is
// matched to its request by the table, never by hand.
//
// Red edit: add a request kind for a notice (2002). The table answers
// nothing for it.
#[test]
fn every_request_kind_is_answered_by_the_table() {
    answered_by_the_table::<MissingTxs>();
    answered_by_the_table::<Complement>();
    answered_by_the_table::<Headers>();
    answered_by_the_table::<Bodies>();
    answered_by_the_table::<BundleBodies>();
}

session_test!(an_owner_closes_through_the_handle_with_its_cause, async {
    let mut rig = Rig::new(Settings::default());
    let (session, wire) = rig.dial_kept(outbound_clearnet(9)).await;
    session.close(CloseCause::new(CloseKind::SessionRefused));
    let (facts, end) = rig.closed(wire.id).await;
    assert!(facts.established);
    assert_eq!(kind(end), CloseKind::SessionRefused);
    assert_eq!(end.failure().reached(), Reached::StreamOpened);
    assert!(matches!(end.failure().evidence(), Evidence::Local));
    // The peers owner's hook sent the event; the other two run after it.
    tokio::time::sleep(SETTLE).await;
    assert_eq!(
        rig.recorder
            .closed_told
            .load(std::sync::atomic::Ordering::SeqCst),
        3
    );
    assert!(!rig.holds_places(wire.id), "its places ended with it");
});
