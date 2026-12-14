// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The caps an established reader applies to answers and to the tip-capped
//! commands (`ARCHIVAL_SETTLEMENT_WRITER.md` §18.5). A registration stays
//! only for a request that was queued: dropping the hold undoes it.

use shekyl_levin::{
    notify, AnswerCommand, AnswerHold, BucketReader, Error, Flags, Received, CAP_BEFORE_SESSION,
    HEADER_SIZE,
};

#[path = "support/caps.rs"]
mod caps;

fn established() -> BucketReader {
    let mut reader = BucketReader::new();
    reader.complete_handshake(caps::session());
    reader
}

/// The largest payload an established test session admits.
fn largest() -> u64 {
    caps::session().in_force().largest()
}

/// Read `rest` through to one delivered message.
fn read_whole(reader: &mut BucketReader, mut rest: Vec<u8>) -> Received {
    let mut delivered = None;
    while delivered.is_none() {
        reader.feed_pending(&mut rest).unwrap();
        delivered = reader.next_message().unwrap();
    }
    assert!(rest.is_empty());
    delivered.expect("delivered")
}

/// An answer command with no answer awaited takes the handshake's cap: a
/// 2014 or 2017 nobody asked for is refused from its header, one byte over
/// that cap, whatever the session's other caps are.
///
/// Red edit: answer the largest cap in force for an answer nothing awaits
/// (`awaited` in `ingress.rs`). The over-cap header is then admitted.
#[test]
fn an_answer_nothing_awaits_is_held_to_the_handshake_cap() {
    for command in [2014, 2017] {
        let over =
            shekyl_levin::BucketHead::make(command, CAP_BEFORE_SESSION + 1, Flags::REQUEST, false)
                .write();
        let mut reader = established();
        reader.feed(&over).unwrap();
        assert_eq!(
            reader.next_message(),
            Err(Error::OversizePacket {
                claimed: CAP_BEFORE_SESSION + 1,
                limit: CAP_BEFORE_SESSION,
            }),
            "{command} with nothing awaited"
        );
    }
}

/// An awaited answer takes the cap its request registered, and its
/// delivery spends it: answers of one command take the registered caps in
/// request order, and a further answer finds none.
///
/// Red edit: drop `answered` from `finish_bucket`. The third answer then
/// reads the spent cap and is admitted.
#[test]
fn awaited_answers_take_their_caps_in_order_and_spend_them() {
    let small = shekyl_levin::ResponseBundleBodiesSize::EMPTY
        .with(caps::bundle().bodies())
        .encoded_len();
    let small = u64::try_from(small).expect("one bundle's answer fits u64");
    let large = shekyl_levin::response_bodies_cap(caps::section());
    let caps = caps::session();
    let mut reader = BucketReader::new();
    reader.complete_handshake(caps.clone());
    caps.await_answer(AnswerCommand::BundleBodies, small);
    caps.await_answer(AnswerCommand::BundleBodies, large);

    let first = notify(2017, &vec![0u8; usize::try_from(small).unwrap()]);
    reader.feed(&first).unwrap();
    assert!(
        reader.next_message().unwrap().is_some(),
        "the first at its cap"
    );

    let second = notify(2017, &vec![0u8; usize::try_from(large).unwrap()]);
    assert!(
        matches!(
            read_whole(&mut reader, second),
            Received::Notification { command: 2017, .. }
        ),
        "the second at the next cap"
    );

    let third = shekyl_levin::BucketHead::make(2017, small, Flags::REQUEST, false).write();
    reader.feed(&third).unwrap();
    assert_eq!(
        reader.next_message(),
        Err(Error::OversizePacket {
            claimed: small,
            limit: CAP_BEFORE_SESSION,
        }),
        "no cap is left for a third"
    );
}

/// Only a notification is an answer: a 2014 framed as an invoke, or as a
/// response, is delivered for the session to refuse and spends no cap, so
/// the real answer is still read at the cap its request registered.
///
/// Red edit: spend the cap in `finish_bucket` for any bucket whose command
/// is an answer command. The notification after the misframed bucket is
/// then held to the handshake's cap and refused.
#[test]
fn a_misframed_answer_spends_no_cap() {
    let cap = 2 * CAP_BEFORE_SESSION;
    let caps = caps::session();
    let mut reader = BucketReader::new();
    reader.complete_handshake(caps.clone());
    caps.await_answer(AnswerCommand::Bodies, cap);
    let size = usize::try_from(cap).unwrap();

    let mut invoke = shekyl_levin::BucketHead::make(2014, cap, Flags::REQUEST, true)
        .write()
        .to_vec();
    invoke.extend(vec![0u8; size]);
    assert!(matches!(
        read_whole(&mut reader, invoke),
        Received::Request { command: 2014, .. }
    ));
    let mut response = shekyl_levin::BucketHead::make(2014, cap, Flags::RESPONSE, false)
        .write()
        .to_vec();
    response.extend(vec![0u8; size]);
    assert!(matches!(
        read_whole(&mut reader, response),
        Received::Response { command: 2014, .. }
    ));
    assert!(
        matches!(
            read_whole(&mut reader, notify(2014, &vec![0u8; size])),
            Received::Notification { command: 2014, .. }
        ),
        "the answer at its request's cap"
    );
}

/// Bundle body answers take their caps oldest first: with a small cap
/// registered before a large one, an answer at the large size is refused
/// against the small.
///
/// Red edit: read the newest cap in `in_force` (`back()` for `front()`).
/// The large answer is then admitted.
#[test]
fn a_bundle_body_answer_is_read_against_the_oldest_cap() {
    let small = shekyl_levin::ResponseBundleBodiesSize::EMPTY
        .with(caps::bundle().bodies())
        .encoded_len();
    let small = u64::try_from(small).expect("one bundle's answer fits u64");
    let large = shekyl_levin::response_bodies_cap(caps::section());
    assert!(small < large, "the caps differ");
    let caps = caps::session();
    let mut reader = BucketReader::new();
    reader.complete_handshake(caps.clone());
    caps.await_answer(AnswerCommand::BundleBodies, small);
    caps.await_answer(AnswerCommand::BundleBodies, large);

    let head = shekyl_levin::BucketHead::make(2017, large, Flags::REQUEST, false).write();
    reader.feed(&head).unwrap();
    assert_eq!(
        reader.next_message(),
        Err(Error::OversizePacket {
            claimed: large,
            limit: small,
        }),
        "the large answer against the oldest cap"
    );
}

/// A body request that is never answered leaves no cap behind: the next
/// body request replaces it, and that request's answer is read at its own
/// cap. Once delivered, the slot is spent.
///
/// Red edit: keep the body caps in a queue (`await_answer` pushes, `answered`
/// pops the oldest). The second request's answer is then read against the
/// first request's smaller cap and refused.
#[test]
fn a_body_request_never_answered_leaves_no_cap_behind() {
    let unanswered = 2 * CAP_BEFORE_SESSION;
    let answered = shekyl_levin::response_bodies_cap(caps::section());
    assert!(unanswered < answered, "the caps differ");
    let caps = caps::session();
    let mut reader = BucketReader::new();
    reader.complete_handshake(caps.clone());
    caps.await_answer(AnswerCommand::Bodies, unanswered);
    caps.await_answer(AnswerCommand::Bodies, answered);

    assert!(
        matches!(
            read_whole(
                &mut reader,
                notify(2014, &vec![0u8; usize::try_from(answered).unwrap()])
            ),
            Received::Notification { command: 2014, .. }
        ),
        "the answer at its own request's cap"
    );

    let after = shekyl_levin::BucketHead::make(2014, unanswered, Flags::REQUEST, false).write();
    reader.feed(&after).unwrap();
    assert_eq!(
        reader.next_message(),
        Err(Error::OversizePacket {
            claimed: unanswered,
            limit: CAP_BEFORE_SESSION,
        }),
        "no cap is left once the answer is delivered"
    );
}

/// A message admitted under a tip cap completes after the cap falls: the
/// cap is read once, at the header, and the buffer ceiling is the bucket
/// of the message being read while it is read. The next header takes the
/// lower cap.
///
/// Red edit: drop the message being read from `buffer_ceiling`. The rest of
/// the body is then refused as past the ceiling.
#[test]
fn a_message_admitted_under_a_tip_cap_completes_after_the_cap_falls() {
    let caps = caps::session();
    let low = caps.in_force().tip;
    // A cap above every other the session holds, so the ceiling is set by
    // this message alone.
    let high = shekyl_levin::TipCaps {
        compact_block: 2 * largest(),
        new_bundle: low.new_bundle,
    };
    caps.set_tip(high);
    let mut reader = BucketReader::new();
    reader.complete_handshake(caps.clone());

    let message = notify(
        2008,
        &vec![0u8; usize::try_from(high.compact_block).unwrap()],
    );
    let (head, body) = message.split_at(HEADER_SIZE + 1);
    reader.feed(head).unwrap();
    assert_eq!(reader.next_message(), Ok(None), "admitted at its header");
    caps.set_tip(low);
    assert!(matches!(
        read_whole(&mut reader, body.to_vec()),
        Received::Notification { command: 2008, .. }
    ));

    let next =
        shekyl_levin::BucketHead::make(2008, high.compact_block, Flags::REQUEST, false).write();
    reader.feed(&next).unwrap();
    assert_eq!(
        reader.next_message(),
        Err(Error::OversizePacket {
            claimed: high.compact_block,
            limit: low.compact_block,
        }),
        "the next header takes the lower cap"
    );
}

/// A hold that is dropped puts back what it displaced. A body request
/// restores the cap it replaced. A bundle-body cap is popped only while it
/// is still the newest, so an older ask of the same size stays.
///
/// Red edit: leave `hold_answer`'s registration in place on drop. The
/// previous body cap is gone, and the bundle queue has both caps.
#[test]
fn a_dropped_hold_restores_the_caps_it_displaced() {
    let caps = caps::session();
    let previous = 50_000;
    caps.await_answer(AnswerCommand::Bodies, previous);
    drop(caps.hold_answer(AnswerCommand::Bodies, previous + 1));
    assert_eq!(caps.in_force().bodies, Some(previous));

    let one = 80_000;
    caps.await_answer(AnswerCommand::BundleBodies, one);
    drop(caps.hold_answer(AnswerCommand::BundleBodies, one));
    assert_eq!(
        caps.in_force().bundle_bodies,
        Some(one),
        "the older cap of the same size stays"
    );
    drop(caps.hold_answer(AnswerCommand::BundleBodies, one + 1));
    assert_eq!(caps.in_force().bundle_bodies, Some(one));
}

/// A hold that is kept is the registration. Dropping it afterwards changes
/// nothing.
///
/// Red edit: undo from `keep` as well as from drop. The cap is then gone.
#[test]
fn a_kept_hold_is_the_registration() {
    let caps = caps::session();
    let cap = 60_000;
    let hold: AnswerHold = caps.hold_answer(AnswerCommand::Bodies, cap);
    hold.keep();
    assert_eq!(caps.in_force().bodies, Some(cap));
}

/// An answer that spends the slot before the hold is dropped is not put
/// back. The hold replaced an older cap; restoring it would arm a cap for
/// an answer that already arrived.
///
/// Red edit: restore the displaced body cap whenever the hold drops, even
/// after the slot was spent. The next answer is then read at the old cap.
#[test]
fn a_spent_body_slot_is_not_restored() {
    let previous = 2 * CAP_BEFORE_SESSION;
    let installed = shekyl_levin::response_bodies_cap(caps::section());
    assert!(previous < installed);
    let caps = caps::session();
    let mut reader = BucketReader::new();
    reader.complete_handshake(caps.clone());
    caps.await_answer(AnswerCommand::Bodies, previous);
    let hold = caps.hold_answer(AnswerCommand::Bodies, installed);
    assert!(matches!(
        read_whole(
            &mut reader,
            notify(2014, &vec![0u8; usize::try_from(previous).unwrap()])
        ),
        Received::Notification { command: 2014, .. }
    ));
    drop(hold);
    assert_eq!(caps.in_force().bodies, None);
    let again = shekyl_levin::BucketHead::make(2014, previous, Flags::REQUEST, false).write();
    reader.feed(&again).unwrap();
    assert_eq!(
        reader.next_message(),
        Err(Error::OversizePacket {
            claimed: previous,
            limit: CAP_BEFORE_SESSION,
        }),
        "the spent slot was not armed again"
    );
}
