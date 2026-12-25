// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The established handle: an owner sends and closes, and a refusal closes nothing.

use crate::common::{
    inbound_clearnet, kind, outbound_clearnet, reply, request_headers, txpool_complement, Event,
    Rig, Settings, SETTLE,
};
use crate::session_test;
use shekyl_levin::{
    GetTxpoolComplement, NewTransactions, PortableMap, RequestBodies, RequestBundleBodies,
    RequestCompactMissingTx, RequestHeaders, ResponseBodies, LINK_COMMANDS,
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

// Every cell the session writes is one piece on the queue, of the one send
// length, whatever the message: the scheduler hands the connector a cell
// at a time (`LINK_LAYER_LAYOUT.md`, the send side; `WSZ-7`).
//
// Red edit: in `Held::cut`, do not pad the last cell.
session_test!(a_message_of_many_cells_leaves_a_cell_at_a_time, async {
    let mut rig = Rig::new(Settings::default());
    let (session, mut wire) = rig.dial_kept(outbound_clearnet(21)).await;
    let big = vec![7u8; 20_000];
    session
        .send(&Notice::NewTransactions(NewTransactions {
            txs: vec![big.clone()],
            padding: Vec::new(),
        }))
        .expect("taken");
    let before = wire.pushes().len();
    let heard = wire.read().await;
    assert_eq!(heard.command, Command::NewTransactions);
    let batch = NewTransactions::load(&heard.payload).expect("decodes");
    assert_eq!(batch.txs, vec![big]);
    let pushes = &wire.pushes()[before..];
    assert_eq!(pushes.len(), shekyl_link::cells_for(heard.payload.len()));
    assert!(pushes.len() > 1, "several cells");
    assert!(
        pushes.iter().all(|len| *len == shekyl_link::SEND_CELL_LEN),
        "{pushes:?}"
    );
});

// The reply to a request arrives with the request's id, and the owner is
// handed that id. A reply that names no request this node sent closes the
// session, and so does a second reply to one request: the link layer
// refuses both (transition 10).
//
// Red edit: in `route::route`, hand the owner the id of the peer's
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
                    held: REQUESTS_IN_FLIGHT_HEADERS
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
                    held: REQUESTS_IN_FLIGHT_BODIES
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

// A request on a session whose connector has closed its queue is refused
// before anything registers: the command's room is not used up by
// requests that can never be written.
//
// Red edit: in `SessionHandle::open`, do not ask whether the queue is
// closed. The request is then taken by the scheduler.
session_test!(a_request_on_a_closed_queue_registers_nothing, async {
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
// Red edit: in `Asked::reply`, drop the answer check.
session_test!(an_owner_answers_a_request_under_its_id, async {
    let mut rig = Rig::new(Settings::default());
    let (mut wire, _gap) = rig.accept(inbound_clearnet(26));
    let _session = rig.establish_inbound(&mut wire).await;
    let (id, cells) = request_headers();
    wire.inject(cells).await;
    let Event::Sync(_, _, taken, SyncInbound::RequestHeaders(asked, _)) = rig.event().await else {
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

// `Request::answer` names, for every request an owner can make, the
// command the table says answers it: the two are written apart, and a
// reply is matched to its request by the table.
//
// Red edit: in `Request::answer`, answer a header request with
// `Command::ResponseBodies`.
#[test]
fn every_requests_answer_is_the_tables() {
    let hashes = vec![[1; 32]];
    let requests = [
        Request::CompactMissingTx(RequestCompactMissingTx {
            block_hash: [1; 32],
            current_blockchain_height: 5,
            missing_tx_indices: vec![0],
        }),
        Request::TxpoolComplement(GetTxpoolComplement {
            hashes: hashes.clone(),
        }),
        headers(1),
        Request::Bodies {
            request: RequestBodies {
                hashes: hashes.clone(),
            },
            answer_cap: 4_096,
        },
        Request::BundleBodies {
            request: RequestBundleBodies { hashes },
            answer_cap: 4_096,
        },
    ];
    for request in requests {
        assert_eq!(
            LINK_COMMANDS.answer_to(request.command().link()),
            Some(request.answer().link()),
            "{:?}",
            request.command()
        );
    }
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
