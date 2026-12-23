// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The established handle: an owner sends and closes, and a full queue ends the session.

use crate::common::{
    handshake_request, inbound_clearnet, kind, outbound_clearnet, reply, request_headers,
    txpool_complement, Event, Rig, Settings, NETWORK, SETTLE,
};
use crate::session_test;
use shekyl_levin::{
    NewTransactions, PortableMap, RequestBodies, RequestHeaders, ResponseBodies,
    REQUESTS_IN_FLIGHT_BODIES, REQUESTS_IN_FLIGHT_HEADERS,
};
use shekyl_p2p_session::{
    CloseCause, CloseKind, Command, Notice, Reply, Request, SendRefused, SyncInbound,
};
use shekyl_transport_layer::{Evidence, Reached};

fn headers(n: u8) -> Request {
    Request::Headers(RequestHeaders {
        block_ids: vec![[n; 32]],
    })
}

session_test!(an_owner_sends_through_the_handle, async {
    let mut rig = Rig::new(Settings::default());
    let (session, mut wire) = rig.dial_kept(outbound_clearnet(8)).await;
    let asked = session
        .request(&Request::Headers(RequestHeaders {
            block_ids: vec![[5; 32], [6; 32]],
        }))
        .expect("queued");
    let heard = wire.read().await;
    assert_eq!(
        (heard.command, heard.reply),
        (Command::RequestHeaders, false)
    );
    assert_eq!(
        heard.id,
        asked.get(),
        "the request's id is the one returned"
    );
    let request = RequestHeaders::load(&heard.payload).expect("decodes");
    assert_eq!(request.block_ids.len(), 2);

    let encoded = Notice::NewTransactions(NewTransactions {
        txs: vec![vec![1; 8]],
        padding: Vec::new(),
    })
    .encode()
    .expect("encodes");
    assert_eq!(encoded.command(), Command::NewTransactions);
    session.send_encoded(&encoded).expect("queued");
    let heard = wire.read().await;
    assert_eq!(
        (heard.command, heard.reply),
        (Command::NewTransactions, false)
    );
    assert!(heard.id > asked.get(), "ids count up and are not reused");
});

// One message is one piece on the queue, whatever its length: its cells
// are queued together, so no other message's fall between them
// (`LINK_LAYER_LAYOUT.md`, the plain sender).
//
// Red edit: in `SessionHandle::send_encoded`, queue each cell on its own.
session_test!(a_message_of_many_cells_is_queued_as_one_piece, async {
    let mut rig = Rig::new(Settings::default());
    let (session, mut wire) = rig.dial_kept(outbound_clearnet(21)).await;
    let big = vec![7u8; 200_000];
    session
        .send(&Notice::NewTransactions(NewTransactions {
            txs: vec![big.clone()],
            padding: Vec::new(),
        }))
        .expect("queued");
    let before = wire.pushes().len();
    let heard = wire.read().await;
    assert_eq!(heard.command, Command::NewTransactions);
    let batch = NewTransactions::load(&heard.payload).expect("decodes");
    assert_eq!(batch.txs, vec![big]);
    let pushes = &wire.pushes()[before..];
    assert_eq!(pushes.len(), 1, "one piece");
    assert!(pushes[0] > 3 * 65_535, "of several cells");
});

// The reply to a request arrives with the request's id, and the owner is
// handed that id. A reply that names no request this node sent closes the
// session, and so does a second reply to one request: the link layer
// refuses both (transition 10).
//
// Red edit: in `Task::established`, hand the owner the id of the peer's
// last message, not the reply's.
session_test!(a_reply_reaches_the_owner_under_its_requests_id, async {
    let mut rig = Rig::new(Settings::default());
    let (session, mut wire) = rig.dial_kept(outbound_clearnet(22)).await;
    let first = session.request(&headers(1)).expect("queued");
    let second = session.request(&headers(2)).expect("queued");
    assert_ne!(first, second);
    let (a, b) = (wire.read().await, wire.read().await);
    assert_eq!((a.id, b.id), (first.get(), second.get()));
    let answer = crate::common::no_headers().store().expect("stores");
    // The second request is answered first.
    wire.inject(reply(second.get(), Command::ResponseHeaders, &answer))
        .await;
    let Event::Sync(_, Command::ResponseHeaders, taken, SyncInbound::ResponseHeaders(id, _)) =
        rig.event().await
    else {
        panic!("the reply to the sync owner");
    };
    assert_eq!(id, second);
    drop(taken);
    // A second reply to it closes.
    wire.inject(reply(second.get(), Command::ResponseHeaders, &answer))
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

// A command at its capacity is refused by name and nothing is sent, while
// another command on the same session still asks. Nobody is closed. An
// answer gives the place back.
//
// Red edit: in `SessionHandle::request`, queue the bytes before
// `request_sent`, or ignore its refusal.
session_test!(
    a_command_at_its_capacity_holds_back_and_another_still_asks,
    async {
        let mut rig = Rig::new(Settings::default());
        let (session, mut wire) = rig.dial_kept(outbound_clearnet(24)).await;
        let mut ids = Vec::new();
        for n in 0..REQUESTS_IN_FLIGHT_HEADERS {
            assert!(session.has_room(Command::RequestHeaders));
            ids.push(
                session
                    .request(&headers(u8::try_from(n).expect("small")))
                    .expect("room"),
            );
            assert_eq!(wire.read().await.command, Command::RequestHeaders);
        }
        assert!(!session.has_room(Command::RequestHeaders));
        let refused = session.request(&headers(9)).expect_err("full");
        assert!(
            matches!(
                refused,
                SendRefused::Full {
                    command: Command::RequestHeaders,
                    in_flight: REQUESTS_IN_FLIGHT_HEADERS
                }
            ),
            "{refused:?}"
        );
        // Another command still asks.
        session
            .request(&Request::Bodies {
                request: RequestBodies {
                    hashes: vec![[1; 32]],
                },
                answer_cap: 4_096,
            })
            .expect("2013 has its own room");
        assert_eq!(wire.read().await.command, Command::RequestBodies);
        assert!(wire.is_quiet().await, "the refused request was not sent");
        assert_eq!(rig.layer.len(), 1, "nobody is closed");

        // An answer gives the place back.
        let answer = crate::common::no_headers().store().expect("stores");
        wire.inject(reply(ids[0].get(), Command::ResponseHeaders, &answer))
            .await;
        let Event::Sync(_, Command::ResponseHeaders, taken, _) = rig.event().await else {
            panic!("the reply");
        };
        drop(taken);
        assert!(session.has_room(Command::RequestHeaders));
        session.request(&headers(9)).expect("room again");
    }
);

// A second body request on one session holds back until the first is
// answered (Rick, 2026-12-22: a session has room for one 2013). The
// second is refused by name with nothing sent and nobody closed, and goes
// out once the first's answer has arrived.
//
// Red edit: give 2013 room for two (`REQUESTS_IN_FLIGHT_BODIES`, and the
// sum it is asserted into). The second request is sent beside the first.
session_test!(
    a_second_body_request_holds_back_until_the_first_is_answered,
    async {
        let bodies = |n: u8| Request::Bodies {
            request: RequestBodies {
                hashes: vec![[n; 32]],
            },
            answer_cap: 4_096,
        };
        let mut rig = Rig::new(Settings::default());
        let (session, mut wire) = rig.dial_kept(outbound_clearnet(26)).await;
        let first = session.request(&bodies(1)).expect("room for one");
        assert_eq!(wire.read().await.command, Command::RequestBodies);
        assert!(!session.has_room(Command::RequestBodies));
        let refused = session.request(&bodies(2)).expect_err("the first is out");
        assert!(
            matches!(
                refused,
                SendRefused::Full {
                    command: Command::RequestBodies,
                    in_flight: REQUESTS_IN_FLIGHT_BODIES
                }
            ),
            "{refused:?}"
        );
        assert!(wire.is_quiet().await, "the second request was not sent");
        assert_eq!(rig.layer.len(), 1, "nobody is closed");

        let answer = ResponseBodies {
            bodies: Vec::new(),
            deferred: Vec::new(),
            missed_ids: vec![[1; 32]],
        }
        .store()
        .expect("stores");
        wire.inject(reply(first.get(), Command::ResponseBodies, &answer))
            .await;
        let Event::Sync(_, Command::ResponseBodies, taken, _) = rig.event().await else {
            panic!("the reply");
        };
        drop(taken);
        assert!(session.has_room(Command::RequestBodies));
        session.request(&bodies(2)).expect("room again");
        assert_eq!(wire.read().await.command, Command::RequestBodies);
    }
);

// A request the queue refuses holds no place: its entitlement is
// withdrawn, so the command's room is not used up by requests that were
// never written.
//
// Red edit: in `SessionHandle::request`, drop the `withdraw` on a refused
// send.
session_test!(a_request_the_queue_refuses_is_withdrawn, async {
    let mut rig = Rig::new(Settings::default());
    let (mut wire, _gap) = rig.accept(inbound_clearnet(25));
    let session = rig.establish_inbound(&mut wire).await;
    let failed = shekyl_p2p_session::DialEnd::new(
        shekyl_transport_layer::DialFailure::local(
            shekyl_transport_layer::Retry::Again,
            Reached::StreamOpened,
        ),
        CloseCause::new(CloseKind::IoError),
    );
    wire.writer_fails(failed);
    for n in 0..=REQUESTS_IN_FLIGHT_HEADERS {
        let refused = session
            .request(&headers(u8::try_from(n).expect("small")))
            .expect_err("the queue is closed");
        assert!(matches!(refused, SendRefused::Closed), "{refused:?}");
        assert!(
            session.has_room(Command::RequestHeaders),
            "a refused request holds no place"
        );
    }
});

// A reply is sent under the id of the request it answers, with the cell's
// reply flag, and only as the command that answers that request.
//
// Red edit: in `SessionHandle::reply`, drop the answer check.
session_test!(an_owner_answers_a_request_under_its_id, async {
    let mut rig = Rig::new(Settings::default());
    let (mut wire, _gap) = rig.accept(inbound_clearnet(26));
    let session = rig.establish_inbound(&mut wire).await;
    let (id, cells) = request_headers();
    wire.inject(cells).await;
    let Event::Sync(_, _, taken, SyncInbound::RequestHeaders(asked, _)) = rig.event().await else {
        panic!("2011 to the sync owner");
    };
    assert_eq!(asked.request(), Command::RequestHeaders);
    let answer = Reply::Headers(crate::common::no_headers())
        .encode()
        .expect("encodes");
    session.reply(asked, &answer).expect("queued");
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
    let refused = session.reply(asked, &answer).expect_err("not its answer");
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
    // here, not at the peer's deadline. Red edit: in `SessionHandle::reply`,
    // return the refusal without closing.
    let (_, end) = rig.closed(wire.id).await;
    assert_eq!(kind(end), CloseKind::LocalClose);
});

session_test!(an_owner_closes_through_the_handle_with_its_cause, async {
    let mut rig = Rig::new(Settings::default());
    let (session, wire) = rig.dial_kept(outbound_clearnet(9)).await;
    session.close(CloseCause::new(CloseKind::SessionRefused));
    let (facts, end) = rig.closed(wire.id).await;
    assert!(facts.established);
    assert_eq!(kind(end), CloseKind::SessionRefused);
    assert_eq!(end.failure().reached(), Reached::StreamOpened);
    assert!(matches!(end.failure().evidence(), Evidence::Local));
    assert!(
        session
            .request(&Request::Headers(RequestHeaders {
                block_ids: Vec::new()
            }))
            .is_err(),
        "a closed session refuses the send"
    );
    // The peers owner's hook sent the event; the other two run after it.
    tokio::time::sleep(SETTLE).await;
    assert_eq!(
        rig.recorder
            .closed_told
            .load(std::sync::atomic::Ordering::SeqCst),
        3
    );
});

session_test!(a_send_the_queue_cannot_take_closes_the_session, async {
    let mut rig = Rig::new(Settings::default());
    // A cap the handshake response does not fit, and no writer draining.
    let (wire, _gap) = rig.accept_with_cap(inbound_clearnet(20), 16, false);
    wire.inject(handshake_request(NETWORK, [2; 32])).await;
    let (facts, end) = rig.closed(wire.id).await;
    assert!(!facts.established);
    assert_eq!(kind(end), CloseKind::SendQueueFull);
});
