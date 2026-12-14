// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The section caps on an established session (`SO-D12u`): an answer is
//! read at the cap its request set, an answer nobody asked for at the
//! handshake's, and the tip-capped commands at the caps the tip watch
//! carries when their header arrives, never below those of the tip the
//! session last advertised.

use std::time::Duration;

use crate::common::{
    inbound_clearnet, kind, outbound_clearnet, timed_sync_request, timed_sync_response, Event, Rig,
    Settings, Wire,
};
use crate::session_test;
use shekyl_levin::{
    notify, PortableMap, Received, RequestBodies, RequestBundleBodies, ResponseBodies, TipCaps,
    CAP_BEFORE_SESSION,
};
use shekyl_p2p_session::{ClaimCarrier, CloseKind, Command, Intervals, Message, SendRefused};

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

/// Caps a 200-byte compact block is over: the tip after a reorg onto a
/// shorter chain, in these tests. The rig opens at the caps of empty
/// sections, which admit it.
const LOWER: TipCaps = TipCaps {
    compact_block: 100,
    new_bundle: 100,
};

/// A 2008 of 200 bytes: within the caps of empty sections, past [`LOWER`].
fn compact_block() -> Vec<u8> {
    notify(Command::NewCompactBlock.wire_id(), &[0x5a; 200])
}

/// `wire`'s session admits [`compact_block`]: it reaches the sync owner.
async fn admitted(rig: &mut Rig, wire: &mut Wire) {
    wire.inject(compact_block()).await;
    let Event::Sync(id, command, taken) = rig.event().await else {
        panic!("a compact block within the caps reaches the sync owner");
    };
    assert_eq!((id, command), (wire.id, Command::NewCompactBlock));
    drop(taken);
}

/// `wire`'s session refuses [`compact_block`]: it closes, and the block
/// reaches no owner.
async fn refused(rig: &mut Rig, wire: &mut Wire) {
    wire.inject(compact_block()).await;
    let (_, end) = rig.closed(wire.id).await;
    assert_eq!(kind(end), CloseKind::SessionRefused);
    assert!(
        rig.no_event().await,
        "the block over the caps reached no owner"
    );
}

/// The peer's 1002, and this node's answer, which advertises its tip.
async fn peers_timed_sync(rig: &mut Rig, wire: &mut Wire) {
    wire.inject(timed_sync_request()).await;
    let Received::Response { command, .. } = wire.read().await else {
        panic!("our answer to the peer's timed sync");
    };
    assert_eq!(command, Command::TimedSync.wire_id());
    let Event::Claim(id, _, ClaimCarrier::TimedSync) = rig.event().await else {
        panic!("the peer's claim to the sync owner");
    };
    assert_eq!(id, wire.id);
}

// A tip that moves forward raises the caps from the next header on. Red
// edit: drop the `set_tip` call in `refresh_tip_caps`; the block is then
// read at the lower caps the session opened with.
session_test!(the_tip_caps_rise_with_the_tip_watch, async {
    let mut rig = Rig::new(Settings::default());
    rig.tip.send_modify(|tip| tip.caps = LOWER);
    let (mut wire, _gap) = rig.accept(inbound_clearnet(43));
    let _session = rig.establish_inbound(&mut wire).await;
    rig.tip
        .send_modify(|tip| tip.caps = TipCaps::of_empty_sections());
    admitted(&mut rig, &mut wire).await;
});

// One delivery carries two messages, and the tip moves while the owner
// holds the first: the second header, already in the reader's cache, is
// read at the caps in force when it is parsed, not those of the delivery.
// Red edit: call `refresh_tip_caps` only where the session feeds its
// reader; the second block is then read at the lower caps the delivery
// arrived under and closes the session.
session_test!(
    a_cached_header_is_read_at_the_caps_when_it_is_parsed,
    async {
        let mut rig = Rig::new(Settings::default());
        rig.tip.send_modify(|tip| tip.caps = LOWER);
        let (mut wire, _gap) = rig.accept(inbound_clearnet(49));
        let _session = rig.establish_inbound(&mut wire).await;
        let mut delivery = notify(Command::NewCompactBlock.wire_id(), &[0x5a; 50]);
        delivery.extend(compact_block());
        wire.inject(delivery).await;
        let Event::Sync(id, command, taken) = rig.event().await else {
            panic!("the block within the lower caps reaches the sync owner");
        };
        assert_eq!((id, command), (wire.id, Command::NewCompactBlock));
        rig.tip
            .send_modify(|tip| tip.caps = TipCaps::of_empty_sections());
        drop(taken);
        let Event::Sync(id, command, taken) = rig.event().await else {
            panic!("the cached block within the raised caps reaches the sync owner");
        };
        assert_eq!((id, command), (wire.id, Command::NewCompactBlock));
        drop(taken);
    }
);

/// Settings whose own 1002 is drawn `after` the session is established.
fn timed_sync_after(after: Duration) -> Settings {
    Settings {
        intervals: Intervals {
            invoke_timeout: Duration::from_secs(30),
            timed_sync_min: after,
            timed_sync_jitter: Duration::from_millis(50),
        },
        ..Settings::default()
    }
}

/// This session's own 1002, read off the wire and left outstanding.
async fn our_timed_sync(wire: &mut Wire) {
    let Received::Request { command, .. } = wire.read().await else {
        panic!("our timed sync");
    };
    assert_eq!(command, Command::TimedSync.wire_id());
}

/// The peer's response to this session's own 1002, through to the owners.
async fn answer_ours(rig: &mut Rig, wire: &mut Wire) {
    wire.inject(timed_sync_response(Vec::new())).await;
    let Event::Claim(id, _, ClaimCarrier::TimedSync) = rig.event().await else {
        panic!("the peer's claim to the sync owner");
    };
    assert_eq!(id, wire.id);
    let Event::ListReceived(id, _) = rig.event().await else {
        panic!("the peer's list to the peers owner");
    };
    assert_eq!(id, wire.id);
}

// A reorg onto a shorter chain drops this node's caps, while the peer's
// relay gate still holds the higher tip the session advertised. Answering
// the peer's 1002 advertises the new tip, but a block the peer sent before
// reading that answer may still be on the wire: the session reads at the
// old tip's caps until the response to its own next 1002, which the peer
// sends only after reading the answer (`ARCHIVAL_SETTLEMENT_WRITER.md`
// §18.5). The peer's own claim raises nothing. Both directions: the
// inbound session advertised its tip in the handshake response, the
// outbound one in the request `connect` built. The sessions' own 1002s
// are drawn a second after they open, after both peers' 1002s are
// answered. Red edits: read at the watch's caps alone in `tip_caps`, and
// the first block closes the session; let the answer to the peer's 1002
// replace the floor in `Advertised::advertise`, and the block after it
// closes the session; leave `Role::Outbound`'s caps out of `Task::start`,
// and the outbound session closes on its first block.
session_test!(
    a_reorg_reads_at_the_advertised_tip_until_our_next_timed_sync_is_answered,
    async {
        let mut rig = Rig::new(timed_sync_after(Duration::from_secs(1)));
        let (mut inbound, _gap) = rig.accept(inbound_clearnet(44));
        let _inbound = rig.establish_inbound(&mut inbound).await;
        let (_outbound, mut outbound) = rig.dial_kept(outbound_clearnet(45)).await;
        rig.tip.send_modify(|tip| tip.caps = LOWER);
        for wire in [&mut inbound, &mut outbound] {
            admitted(&mut rig, wire).await;
            peers_timed_sync(&mut rig, wire).await;
            admitted(&mut rig, wire).await;
        }
        for wire in [&mut inbound, &mut outbound] {
            our_timed_sync(wire).await;
            admitted(&mut rig, wire).await;
            answer_ours(&mut rig, wire).await;
            refused(&mut rig, wire).await;
        }
    }
);

// A 1002 already outstanding when the peer's 1002 is answered does not
// release that answer: the peer may respond to it before reading the
// answer. The session opens at the lower caps, its 1002 goes out, the tip
// rises and the peer's 1002 is answered at the higher tip, then a reorg
// lowers it again. The response to the first 1002 leaves the higher tip's
// caps in force; the response to the next releases them. Red edit: release
// the tips sent after the outstanding 1002 in
// `Advertised::timed_sync_answered` (keep `sent` alone); the block after
// the first response then closes the session.
session_test!(
    a_timed_sync_outstanding_at_an_answer_does_not_release_it,
    async {
        let mut rig = Rig::new(timed_sync_after(Duration::from_millis(150)));
        rig.tip.send_modify(|tip| tip.caps = LOWER);
        let (mut wire, _gap) = rig.accept(inbound_clearnet(48));
        let _session = rig.establish_inbound(&mut wire).await;
        our_timed_sync(&mut wire).await;
        rig.tip
            .send_modify(|tip| tip.caps = TipCaps::of_empty_sections());
        peers_timed_sync(&mut rig, &mut wire).await;
        rig.tip.send_modify(|tip| tip.caps = LOWER);
        admitted(&mut rig, &mut wire).await;
        answer_ours(&mut rig, &mut wire).await;
        admitted(&mut rig, &mut wire).await;
        our_timed_sync(&mut wire).await;
        answer_ours(&mut rig, &mut wire).await;
        refused(&mut rig, &mut wire).await;
    }
);

// This node's own 1002 advertises the new tip, but the peer may not have
// read it yet: until its response, the session reads at the caps of both
// tips. Red edit: release the held tips where `Advertised::timed_sync_sent`
// records the 1002; the block the peer sent before its response then
// closes the session.
session_test!(our_timed_sync_moves_the_floor_at_its_response, async {
    let mut rig = Rig::new(timed_sync_after(Duration::from_millis(150)));
    let (mut wire, _gap) = rig.accept(inbound_clearnet(46));
    let _session = rig.establish_inbound(&mut wire).await;
    rig.tip.send_modify(|tip| tip.caps = LOWER);
    our_timed_sync(&mut wire).await;
    admitted(&mut rig, &mut wire).await;
    answer_ours(&mut rig, &mut wire).await;
    refused(&mut rig, &mut wire).await;
});

// A session that opens after the reorg advertised the shorter chain's tip
// alone, and never reads at the caps of the tip it left. Red edit: record
// the caps of empty sections as the floor where the handshake response is
// sent, in place of the caps of the tip it advertised.
session_test!(
    a_session_opened_after_a_reorg_never_holds_the_old_caps,
    async {
        let mut rig = Rig::new(Settings::default());
        rig.tip.send_modify(|tip| tip.caps = LOWER);
        let (mut wire, _gap) = rig.accept(inbound_clearnet(47));
        let _session = rig.establish_inbound(&mut wire).await;
        refused(&mut rig, &mut wire).await;
    }
);
