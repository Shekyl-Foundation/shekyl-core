// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The section caps on an established session (`SO-D12u`): an answer is
//! read at the cap its request set, an answer nobody asked for at the
//! handshake's, and the tip-capped commands at the caps the tip watch
//! carries when their header arrives.

use crate::common::{inbound_clearnet, kind, outbound_clearnet, Event, Rig, Settings};
use crate::session_test;
use shekyl_levin::{
    notify, PortableMap, Received, RequestBodies, RequestBundleBodies, ResponseBodies, TipCaps,
    CAP_BEFORE_SESSION,
};
use shekyl_p2p_session::{CloseKind, Command, Message, SendRefused};

/// A 2014 carrying `missed` hashes: past the handshake's cap from a few
/// dozen on. The session hands the payload to the sync owner undecoded,
/// so its length is all these tests vary.
fn response_bodies(missed: usize) -> Vec<u8> {
    let payload = ResponseBodies {
        bodies: Vec::new(),
        deferred: Vec::new(),
        missed_ids: vec![[7; 32]; missed],
    }
    .store()
    .expect("stores");
    assert!(
        u64::try_from(payload.len()).expect("small") > CAP_BEFORE_SESSION,
        "the answer must be past the handshake's cap"
    );
    notify(Command::ResponseBodies.wire_id(), &payload)
}

fn request_bodies() -> Message {
    Message::RequestBodies(RequestBodies {
        hashes: vec![[5; 32]],
    })
}

// Neither send path takes a request whose answer it caps, encoded or
// not. Red edit: drop the `answer()` check from `SessionHandle::send`, or
// the `AnswerCommand::to` check from `SessionHandle::send_encoded`. The
// request then goes out with no cap registered.
session_test!(a_request_whose_answer_it_caps_is_refused_by_send, async {
    let mut rig = Rig::new(Settings::default());
    let (session, _wire) = rig.dial_kept(outbound_clearnet(40)).await;
    let bundle_bodies = Message::RequestBundleBodies(RequestBundleBodies {
        hashes: vec![[6; 32]],
    });
    for request in [request_bodies(), bundle_bodies] {
        assert!(
            matches!(session.send(&request), Err(SendRefused::NoAnswerCap)),
            "{:?} by send",
            request.command()
        );
        let encoded = request.encode().expect("encodes");
        assert!(
            matches!(
                session.send_encoded(&encoded),
                Err(SendRefused::NoAnswerCap)
            ),
            "{:?} by send_encoded",
            request.command()
        );
    }
});

// Red edit: drop the `await_answer` call from `SessionHandle::request`.
// The answer is then held to the handshake's cap and closes the session.
session_test!(an_answer_is_read_at_the_cap_its_request_set, async {
    let mut rig = Rig::new(Settings::default());
    let (mut wire, _gap) = rig.accept(inbound_clearnet(41));
    let session = rig.establish_inbound(&mut wire).await;
    let answer = response_bodies(100);
    let cap = u64::try_from(answer.len()).expect("small");
    session
        .handle()
        .request(&request_bodies(), cap)
        .expect("queued");
    let Received::Notification { command, .. } = wire.read().await else {
        panic!("the request");
    };
    assert_eq!(command, Command::RequestBodies.wire_id());
    wire.inject(answer).await;
    let Event::Sync(id, command, _taken) = rig.event().await else {
        panic!("the answer reaches the sync owner");
    };
    assert_eq!((id, command), (wire.id, Command::ResponseBodies));
});

// The cap of an answer is spent by the answer: the next 2014, with
// nothing more awaited, is held to the handshake's cap. Red edit: keep
// the cap in `finish_bucket` instead of popping it.
session_test!(an_answer_nobody_awaits_closes_the_session, async {
    let mut rig = Rig::new(Settings::default());
    let (mut wire, _gap) = rig.accept(inbound_clearnet(42));
    let session = rig.establish_inbound(&mut wire).await;
    let answer = response_bodies(100);
    let cap = u64::try_from(answer.len()).expect("small");
    session
        .handle()
        .request(&request_bodies(), cap)
        .expect("queued");
    wire.inject(answer.clone()).await;
    let Event::Sync(_, _, taken) = rig.event().await else {
        panic!("the awaited answer reaches the sync owner");
    };
    drop(taken);
    wire.inject(answer).await;
    let (_, end) = rig.closed(wire.id).await;
    assert_eq!(kind(end), CloseKind::SessionRefused);
    assert!(
        rig.no_event().await,
        "the unawaited answer reached no owner"
    );
});

// The tip watch's caps are the reader's from the next header on. Red
// edit: drop the `set_tip` call before the session feeds its reader; the
// second compact block is then admitted at the caps the session opened
// with.
session_test!(the_tip_caps_follow_the_tip_watch, async {
    let mut rig = Rig::new(Settings::default());
    let (mut wire, _gap) = rig.accept(inbound_clearnet(43));
    let _session = rig.establish_inbound(&mut wire).await;
    let block = notify(Command::NewCompactBlock.wire_id(), &[0x5a; 200]);
    wire.inject(block.clone()).await;
    let Event::Sync(_, command, taken) = rig.event().await else {
        panic!("a compact block within the caps reaches the sync owner");
    };
    assert_eq!(command, Command::NewCompactBlock);
    drop(taken);
    rig.tip.send_modify(|tip| {
        tip.caps = TipCaps {
            compact_block: 100,
            new_bundle: 100,
        };
    });
    wire.inject(block).await;
    let (_, end) = rig.closed(wire.id).await;
    assert_eq!(kind(end), CloseKind::SessionRefused);
    assert!(
        rig.no_event().await,
        "the block over the new cap reached no owner"
    );
});
