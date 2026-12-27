// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The harness's probe reaches what the session's fuzz target relies on
//! it to reach: a handshake either way, a delivery under its lease, a
//! reply by its id, and each kind of close.

use std::time::Duration;

use shekyl_levin::{
    BasicNodeData, CoreSyncData, HandshakeRequest, HandshakeResponse, PortableMap,
    RequestBundleBodies, RequestHeaders, TipCaps, CAP_REQUEST_HEADERS, REQUESTS_IN_FLIGHT_HEADERS,
};
use shekyl_link::{MessageId, Outgoing};
use shekyl_p2p_session::harness::new_transactions;
use shekyl_p2p_session::probe::{Probe, Request, Step};
use shekyl_p2p_session::{CloseKind, Command};

const NETWORK: [u8; 16] = [9; 16];

fn caps() -> TipCaps {
    TipCaps {
        compact_block: 3_000,
        new_bundle: 2_000,
    }
}

fn tip() -> CoreSyncData {
    CoreSyncData {
        current_height: 5,
        cumulative_difficulty: 9,
        cumulative_difficulty_top64: 0,
        top_id: [4; 32],
    }
}

fn message(id: u32, reply: bool, command: Command, payload: &[u8]) -> Vec<u8> {
    Outgoing::new(MessageId::new(id), reply, command.link(), payload.into())
        .expect("a message")
        .cells()
}

fn handshake(network_id: [u8; 16]) -> Vec<u8> {
    let payload = HandshakeRequest {
        node_data: BasicNodeData { network_id },
        payload_data: tip(),
        nonce: [3; 32],
    }
    .store()
    .expect("request stores");
    message(900, false, Command::Handshake, &payload)
}

/// An accepted session, past its handshake, with nothing held.
fn established() -> Probe {
    let mut probe = Probe::accepted(NETWORK, caps());
    probe.push(handshake(NETWORK));
    assert!(matches!(
        probe.read(),
        Step::Delivered {
            command: Command::Handshake,
            reply: false,
            ..
        }
    ));
    assert!(probe.is_established());
    probe.release();
    probe
}

fn closed(step: Step) -> CloseKind {
    match step {
        Step::Closed(end) => end.cause().kind(),
        other => panic!("not a close: {other:?}"),
    }
}

#[test]
fn a_delivery_is_held_under_its_bytes_and_the_next_waits_for_the_owner() {
    let mut probe = established();
    let mut two = new_transactions(2);
    two.extend(new_transactions(1));
    probe.push(two);
    let Step::Delivered {
        command,
        reply,
        bytes,
        ..
    } = probe.read()
    else {
        panic!("the first notice is whole");
    };
    assert_eq!((command, reply), (Command::NewTransactions, false));
    assert_eq!(probe.charged().started, bytes);
    assert_eq!(probe.read(), Step::Held);
    probe.release();
    assert_eq!(probe.charged().started, 0);
    assert!(matches!(probe.read(), Step::Delivered { .. }));
    probe.release();
    assert_eq!(probe.read(), Step::More);
}

#[test]
fn a_reply_arrives_by_the_id_its_request_went_under() {
    let mut probe = established();
    let request = Request::Headers(RequestHeaders {
        block_ids: vec![[3; 32]],
    });
    let id = probe.request(&request).expect("an open session has room");
    // The sync owner decodes its own payloads: the session carries them.
    let payload = [1, 2, 3];
    probe.push(message(id, true, Command::ResponseHeaders, &payload));
    let Step::Delivered {
        command,
        id: answered,
        reply,
        ..
    } = probe.read()
    else {
        panic!("the reply is whole");
    };
    assert_eq!(
        (command, answered, reply),
        (Command::ResponseHeaders, id, true)
    );
}

#[test]
fn garbage_in_answer_to_a_dial_is_the_dialed_peers_refusal() {
    let (mut probe, _) = Probe::dialed(NETWORK, caps());
    probe.push(vec![0xff; 64]);
    assert_eq!(closed(probe.read()), CloseKind::LevinHandshakeRejected);
}

#[test]
fn a_dialed_session_opens_on_the_reply_to_its_own_handshake() {
    let (mut probe, id) = Probe::dialed(NETWORK, caps());
    let payload = HandshakeResponse {
        node_data: BasicNodeData {
            network_id: NETWORK,
        },
        payload_data: tip(),
        local_peerlist_new: Vec::new(),
    }
    .store()
    .expect("response stores");
    probe.push(message(id, true, Command::Handshake, &payload));
    assert!(matches!(
        probe.read(),
        Step::Delivered {
            command: Command::Handshake,
            reply: true,
            ..
        }
    ));
    assert!(probe.is_established());
}

#[test]
fn another_network_is_refused_before_the_session_opens() {
    let mut probe = Probe::accepted(NETWORK, caps());
    probe.push(handshake([1; 16]));
    assert_eq!(closed(probe.read()), CloseKind::NetworkMismatch);
    assert!(!probe.is_established());
}

#[test]
fn a_payload_that_does_not_decode_closes_as_a_form_failure() {
    let mut probe = established();
    probe.push(message(901, false, Command::NewTransactions, &[0xff; 9]));
    assert_eq!(closed(probe.read()), CloseKind::SessionRefused);
}

#[test]
fn a_reply_that_never_comes_closes_the_session_and_charges_nothing_after() {
    let mut probe = established();
    let request = Request::Headers(RequestHeaders {
        block_ids: vec![[3; 32]],
    });
    probe.request(&request).expect("an open session has room");
    assert!(probe.charged().requested > 0);
    let deadline = probe.next_deadline().expect("a request has a deadline");
    assert_eq!(probe.advance(Duration::from_secs(1)), None);
    let end = probe.advance(deadline).expect("the deadline passed");
    assert_eq!(end.cause().kind(), CloseKind::InvokeTimeout);
    assert!(probe.link_closed());
    assert_eq!(probe.charged().requested, 0);
}

/// A command's places are its room (`LO-1`): with every 2016 place out,
/// nothing more of it can be asked, nothing more is charged and nobody is
/// closed. The answer brings its place back, and the next request goes.
///
/// Red edit: in `Probe::answered`, drop the place in place of putting it
/// back. The command has no room after it.
#[test]
fn a_request_waits_for_a_place_and_its_answer_brings_it_back() {
    let mut probe = established();
    let request = |n: u8| Request::BundleBodies {
        request: RequestBundleBodies {
            hashes: vec![[n; 32]],
        },
        answer_cap: 4_096,
    };
    let mut ids = Vec::new();
    let mut n = 0u8;
    while probe.has_room(Command::RequestBundleBodies) {
        ids.push(probe.request(&request(n)).expect("a place"));
        n += 1;
    }
    assert!(!ids.is_empty(), "the command has places");
    let charged = probe.charged().requested;
    assert_eq!(probe.request(&request(9)), None, "no place");
    assert_eq!(
        probe.charged().requested,
        charged,
        "nothing more is charged"
    );
    assert!(probe.closed().is_none(), "nobody is closed");

    // The far side answers the first: its place comes back.
    probe.push(message(
        ids[0],
        true,
        Command::ResponseBundleBodies,
        &[1, 2, 3],
    ));
    assert!(matches!(
        probe.read(),
        Step::Delivered {
            command: Command::ResponseBundleBodies,
            reply: true,
            ..
        }
    ));
    probe.release();
    assert!(probe.has_room(Command::RequestBundleBodies));
    probe.request(&request(9)).expect("a place again");
}

/// A reply that arrives before its request's last cell was cut answers
/// nothing this node has asked yet: the session closes as the peer's
/// fault, under its own kind (Rick, 2026-12-26, `LO-Q1`).
///
/// Red edit: in `route::refused_end`, leave out `ReplyBeforeAsked`'s arm.
/// The session closes as the generic refusal.
#[test]
fn a_reply_before_its_request_was_cut_closes_the_session() {
    let mut probe = established();
    probe.stall_wire(true);
    let request = Request::Headers(RequestHeaders {
        block_ids: vec![[3; 32]],
    });
    // The first request's one cell is in the connector's hands; the
    // second's is held by the scheduler, not cut.
    let first = probe.request(&request).expect("a place");
    let second = probe.request(&request).expect("a place");
    assert_ne!(first, second);
    probe.push(message(second, true, Command::ResponseHeaders, &[1, 2, 3]));
    assert_eq!(closed(probe.read()), CloseKind::ReplyBeforeAsked);
    assert!(CloseKind::ReplyBeforeAsked.refuses_session());
}

/// A far side that takes no bytes for as long as the request's deadline:
/// the session closes as a stalled send (`WSZ-5`'s total deadline, read
/// from the hand-over).
///
/// Red edit: in `Sender::deadlines`, leave out the message whose last cell
/// the transport has not taken. Nothing is late and the session stays
/// open.
#[test]
fn a_far_side_that_takes_no_bytes_closes_the_session_at_the_send_deadline() {
    let mut probe = established();
    probe.stall_wire(true);
    let request = Request::Headers(RequestHeaders {
        block_ids: vec![[3; 32]],
    });
    probe.request(&request).expect("a place");
    assert_eq!(probe.advance(Duration::from_secs(29)), None);
    let end = probe
        .advance(Duration::from_secs(600))
        .expect("the deadline passed");
    assert_eq!(end.cause().kind(), CloseKind::SendStalled);
}

/// The bytes a session's scheduler holds are within the caps its messages
/// were taken under, and those within the send bound under the caps in
/// force (`WSZ-7`): two messages of each command this node starts and each
/// owed reply, at their caps. With nothing leaving, a header request is
/// held at its own length under a header request's cap, and the bound is
/// the same whatever is held.
///
/// Red edit: in `LinkState::placed`, take a message under a cap twice its
/// command's. The cap of what is held is then not a header request's.
#[test]
fn what_the_scheduler_holds_is_within_the_bound_under_the_caps_in_force() {
    let mut probe = established();
    let (held, under, bound) = probe.send_bytes();
    assert_eq!((held, under), (0, 0), "nothing is held to send");
    probe.stall_wire(true);
    let request = Request::Headers(RequestHeaders {
        block_ids: vec![[7; 32]],
    });
    let mut sent = 0;
    for _ in 0..REQUESTS_IN_FLIGHT_HEADERS {
        if probe.request(&request).is_some() {
            sent += 1;
        }
    }
    assert_eq!(sent, REQUESTS_IN_FLIGHT_HEADERS);
    let (held, under, again) = probe.send_bytes();
    assert_eq!(again, bound, "the bound is the caps in force's alone");
    assert!(
        held > 0 && held <= under,
        "{held} bytes under caps of {under}"
    );
    // The first request's one cell is in the connector's hands; the
    // second is held, under one header request's cap.
    assert_eq!(under, CAP_REQUEST_HEADERS);
    assert!(under <= bound, "caps of {under} past the bound of {bound}");
    // The bound at this tip: what this node starts, twice over, and the
    // replies whose caps are in force.
    let started = caps().on_link().started_bound();
    assert!(
        bound > started && bound < started + 16 * 1024 * 1024,
        "{bound}"
    );
}
