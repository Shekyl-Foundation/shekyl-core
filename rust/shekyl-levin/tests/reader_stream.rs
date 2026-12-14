// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Read-side state-machine properties, mirroring the `handle_recv` behaviors
//! of `contrib/epee/include/net/levin_protocol_handler_async.h`: incremental
//! delivery, noise discard, fragment reassembly, size limits, signature
//! early-reject, and message classification. These do NOT pin emit-side wire
//! bytes (see `oracle_kats.rs`).
//!
//! Tests here drive `feed` / `next_message` directly. There is deliberately
//! no "collect everything into a `Vec`" helper: such a helper reintroduces
//! the batching the pull API exists to prevent, and any test written through
//! it would pass equally against a reader that decodes a whole feed at once.

use shekyl_levin::{
    fragmented_notify, ingress_payload_cap, invoke, noise_notify, notify, response, BucketReader,
    Error, Flags, Received, CAP_BEFORE_SESSION, CAP_NOISE_CLASS, COMMAND_HANDSHAKE, HEADER_SIZE,
    RECEIVE_BUFFER_BEFORE_SESSION,
};

#[path = "support/caps.rs"]
mod caps;

/// The largest payload an established test session admits.
fn largest() -> u64 {
    caps::session().in_force().largest()
}

/// The buffered-bytes ceiling of an established test session with nothing
/// being read: one bucket of [`largest`] beside one transaction notice's
/// bucket ([`CAP_NOISE_CLASS`] is that notice and its header).
fn ceiling() -> u64 {
    u64::try_from(HEADER_SIZE).unwrap() + largest() + CAP_NOISE_CLASS
}

/// A reader on an established session: each bucket takes its command's
/// cap. Before the session every bucket is held to the handshake's cap,
/// so a test of what a session reads starts here.
fn established() -> BucketReader {
    let mut reader = BucketReader::new();
    reader.complete_handshake(caps::session());
    reader
}

/// Feed a whole stream on an established session, then pull exactly one
/// message and assert it is the only one. Used where the point of the test
/// is *what* is delivered.
#[track_caller]
fn only_message(stream: &[u8]) -> Received {
    let mut reader = established();
    reader.feed(stream).expect("stream within limits");
    let message = reader
        .next_message()
        .expect("valid stream must parse")
        .expect("a message must be ready");
    assert_eq!(
        reader.next_message().expect("valid stream must parse"),
        None,
        "exactly one message expected"
    );
    message
}

#[test]
fn one_byte_trickle_reassembles_a_notification() {
    let message = notify(2002, b"payload-bytes");
    let mut reader = BucketReader::new();
    let mut got = None;
    for byte in &message {
        reader.feed(std::slice::from_ref(byte)).unwrap();
        if let Some(message) = reader.next_message().unwrap() {
            assert!(got.replace(message).is_none(), "only one message expected");
        }
    }
    assert_eq!(
        got,
        Some(Received::Notification {
            command: 2002,
            payload: b"payload-bytes".to_vec(),
        })
    );
}

#[test]
fn classification_follows_flags_and_expect_response() {
    let mut stream = Vec::new();
    stream.extend(invoke(1001, b"req"));
    stream.extend(response(1001, b"rsp"));
    stream.extend(notify(2002, b"ntf"));

    let mut reader = BucketReader::new();
    reader.feed(&stream).unwrap();
    assert_eq!(
        reader.next_message().unwrap(),
        Some(Received::Request {
            command: 1001,
            payload: b"req".to_vec(),
        })
    );
    assert_eq!(
        reader.next_message().unwrap(),
        Some(Received::Response {
            command: 1001,
            payload: b"rsp".to_vec(),
        })
    );
    assert_eq!(
        reader.next_message().unwrap(),
        Some(Received::Notification {
            command: 2002,
            payload: b"ntf".to_vec(),
        })
    );
    assert_eq!(reader.next_message().unwrap(), None);
}

/// The core property of the pull API: a feed carrying many messages decodes
/// them one at a time, so at most one payload is ever live. Pinned by
/// watching the reader's own buffer — after one pull, the bytes of the
/// remaining messages are still sitting there, unparsed.
#[test]
fn a_multi_message_feed_decodes_one_message_per_pull() {
    let one = notify(2002, &vec![0xAB; 1024]);
    let mut stream = Vec::new();
    for _ in 0..16 {
        stream.extend_from_slice(&one);
    }

    // Sixteen transaction notices are session traffic. A reader that has
    // not completed the handshake holds one handshake bucket, and this
    // feed is the pull API, not that cap.
    let mut reader = established();
    reader.feed(&stream).unwrap();

    for remaining in (0..16).rev() {
        assert_eq!(
            reader.buffered_bytes(),
            u64::try_from((remaining + 1) * one.len()).unwrap(),
            "the undelivered messages must still be undecoded bytes"
        );
        assert!(reader.next_message().unwrap().is_some());
    }
    assert_eq!(reader.buffered_bytes(), 0);
    assert_eq!(reader.next_message().unwrap(), None);
}

/// A malformed bucket must not destroy messages that were already complete
/// ahead of it. The C++ dispatches each message inside the parse loop and
/// only then returns `false`, so the good notification is relayed and the
/// connection is closed after it.
#[test]
fn a_message_completed_before_a_bad_bucket_is_still_delivered() {
    let mut stream = notify(2002, b"good-one");
    // A second header claiming 400 KiB — over the handshake's cap, which
    // holds every bucket before the session.
    let oversize = notify(2002, b"");
    stream.extend_from_slice(&oversize[..HEADER_SIZE]);
    let claimed = 400 * 1024_u64;
    let head_at = stream.len() - HEADER_SIZE;
    stream[head_at + 8..head_at + 16].copy_from_slice(&claimed.to_le_bytes());

    let mut reader = BucketReader::new();
    reader.feed(&stream).unwrap();
    assert_eq!(
        reader.next_message().unwrap(),
        Some(Received::Notification {
            command: 2002,
            payload: b"good-one".to_vec(),
        }),
        "the well-formed message must survive the bad bucket behind it"
    );
    assert_eq!(
        reader.next_message(),
        Err(Error::OversizePacket {
            claimed,
            limit: CAP_BEFORE_SESSION,
        })
    );
}

/// Every framing error is connection-fatal in the oracle. The reader latches
/// rather than trusting the caller to close: reuse after an error is itself
/// an error, on both entry points.
#[test]
fn a_fatal_error_poisons_the_reader() {
    let mut reader = BucketReader::new();
    assert_eq!(reader.feed(&[0xFF; 8]), Ok(()));
    assert_eq!(reader.next_message(), Err(Error::BadSignature));

    assert_eq!(reader.next_message(), Err(Error::Poisoned));
    assert_eq!(reader.feed(&notify(2002, b"x")), Err(Error::Poisoned));
    assert_eq!(reader.next_message(), Err(Error::Poisoned));
}

/// The two errors raised after the offending bucket has been consumed
/// (`InnerLengthTruncated`, inner-header `BadSignature`) leave
/// the state machine looking clean, so they are the ones a missing latch
/// would let a caller walk straight past.
#[test]
fn an_error_raised_mid_bucket_poisons_too() {
    // Inner header claims 100 payload bytes; the fragment body carries none.
    let inner_head = shekyl_levin::BucketHead::make(2002, 100, shekyl_levin::Flags::REQUEST, false);
    let inner = inner_head.write().to_vec();
    let outer = shekyl_levin::BucketHead::make(
        0,
        u64::try_from(inner.len()).unwrap(),
        shekyl_levin::Flags::END,
        false,
    );
    let mut stream = outer.write().to_vec();
    stream.extend_from_slice(&inner);
    // A perfectly good message behind it, which must never be reached.
    stream.extend(notify(2002, b"never-parsed"));

    let mut reader = BucketReader::new();
    reader.feed(&stream).unwrap();
    assert_eq!(
        reader.next_message(),
        Err(Error::InnerLengthTruncated {
            claimed: 100,
            available: 0,
        })
    );
    assert_eq!(reader.next_message(), Err(Error::Poisoned));
}

#[test]
fn dummy_messages_are_discarded_silently() {
    let mut stream = noise_notify(1024).unwrap();
    stream.extend(notify(2002, b"real"));
    stream.extend(noise_notify(512).unwrap());

    assert_eq!(
        only_message(&stream),
        Received::Notification {
            command: 2002,
            payload: b"real".to_vec(),
        }
    );
}

#[test]
fn fragmented_stream_reassembles_to_the_original_notification() {
    // Payload big enough to force 3 fragments at noise size 1024 (see the
    // make_fragment.multiple KAT); the reassembled message must equal the
    // original, with the fragment zero-padding trimmed away.
    let payload: Vec<u8> = (0u32..2922)
        .map(|i| u8::try_from(i % 256).unwrap())
        .collect();
    let stream = fragmented_notify(1024, 2002, &payload).unwrap();

    assert_eq!(
        only_message(&stream),
        Received::Notification {
            command: 2002,
            payload,
        }
    );
}

#[test]
fn fragment_restart_on_second_begin_mirrors_cpp() {
    // A BEGIN fragment mid-reassembly clears the buffer and restarts (the
    // C++ clears m_fragment_buffer on LEVIN_PACKET_BEGIN).
    let payload: Vec<u8> = (0u32..2922)
        .map(|i| u8::try_from(i % 256).unwrap())
        .collect();
    let stream = fragmented_notify(1024, 2002, &payload).unwrap();

    let mut reader = established();
    // First fragment (BEGIN) fed once...
    reader.feed(&stream[..1024]).unwrap();
    assert_eq!(reader.next_message().unwrap(), None);
    // ...then the whole stream again from the top: the second BEGIN restarts.
    reader.feed(&stream).unwrap();
    assert_eq!(
        reader.next_message().unwrap(),
        Some(Received::Notification {
            command: 2002,
            payload,
        })
    );
    assert_eq!(reader.next_message().unwrap(), None);
}

#[test]
fn wrong_signature_rejected_at_eight_bytes() {
    let mut reader = BucketReader::new();
    reader.feed(&[0xFF; 8]).unwrap();
    assert_eq!(
        reader.next_message(),
        Err(Error::BadSignature),
        "mismatch must be fatal before a full header arrives"
    );
}

/// The cap in force only moves at handshake completion, and there is no
/// way to move it any earlier: a fresh reader holds a peer with no session
/// to the Levin handshake's cap (`PWD-T6`) no matter what the caller does
/// first.
#[test]
fn oversize_header_rejected_pre_handshake_accepted_post() {
    // 300 KiB payload claim: above the handshake's cap, below the
    // transaction notice's.
    let claimed = 300 * 1024_u64;
    assert!(claimed > CAP_BEFORE_SESSION);
    let message = notify(2002, &vec![0u8; usize::try_from(claimed).unwrap()]);

    let mut pre = BucketReader::new();
    // Feed in slices below the buffer cap so the header-length check is what
    // fires, exactly as in the C++ (which checks m_cb after parsing).
    pre.feed(&message[..HEADER_SIZE]).unwrap();
    assert_eq!(
        pre.next_message(),
        Err(Error::OversizePacket {
            claimed,
            limit: CAP_BEFORE_SESSION,
        })
    );

    let mut post = BucketReader::new();
    post.complete_handshake(caps::session());
    post.feed(&message).unwrap();
    assert!(post.next_message().unwrap().is_some());
}

/// Before the session, every bucket is held to the handshake's cap, not to
/// a packet limit: one byte over it is refused from the header whatever
/// the command, and the handshake at its cap is admitted.
///
/// Red edit: give the reader a packet limit before the session again (the
/// inherited 256 KiB). The one-byte-over 2002 is then admitted.
#[test]
fn a_peer_with_no_session_is_held_to_the_handshake_cap() {
    for (command, flags) in [
        (2002, Flags::REQUEST),
        (2014, Flags::REQUEST),
        (COMMAND_HANDSHAKE, Flags::RESPONSE),
        (0, Flags::BEGIN.union(Flags::END)),
    ] {
        let over =
            shekyl_levin::BucketHead::make(command, CAP_BEFORE_SESSION + 1, flags, false).write();
        let mut reader = BucketReader::new();
        reader.feed(&over).unwrap();
        assert_eq!(
            reader.next_message(),
            Err(Error::OversizePacket {
                claimed: CAP_BEFORE_SESSION + 1,
                limit: CAP_BEFORE_SESSION,
            }),
            "{command} {flags:?} one byte over the handshake's cap"
        );
    }
    let at = invoke(
        COMMAND_HANDSHAKE,
        &vec![0u8; usize::try_from(CAP_BEFORE_SESSION).unwrap()],
    );
    let mut reader = BucketReader::new();
    reader.feed(&at).unwrap();
    assert!(reader.next_message().unwrap().is_some());
}

/// The buffered-bytes ceiling follows the cap in force. Before the session
/// it is one handshake bucket; after it, one largest payload beside one
/// transaction notice. A feed one byte past the ceiling in force is
/// refused, and nothing of it is copied. A delivery between the two is
/// refused before the handshake and taken after it.
#[test]
fn buffered_bytes_follow_the_cap_in_force() {
    assert_eq!(
        RECEIVE_BUFFER_BEFORE_SESSION,
        u64::try_from(HEADER_SIZE).unwrap() + CAP_BEFORE_SESSION
    );
    let before = usize::try_from(RECEIVE_BUFFER_BEFORE_SESSION).unwrap();
    let mut pre = BucketReader::new();
    pre.feed(&vec![0u8; before]).unwrap();
    assert_eq!(pre.buffered_bytes(), RECEIVE_BUFFER_BEFORE_SESSION);
    let mut refused = BucketReader::new();
    assert_eq!(
        refused.feed(&vec![0u8; before + 1]),
        Err(Error::BufferLimit {
            limit: RECEIVE_BUFFER_BEFORE_SESSION,
        })
    );
    assert_eq!(refused.buffered_bytes(), 0, "a refused feed copies nothing");
    let between = vec![0u8; before + 1];
    let mut post = BucketReader::new();
    post.complete_handshake(caps::session());
    post.feed(&between).unwrap();
    let oversized = vec![0u8; usize::try_from(ceiling()).unwrap() + 1];
    let mut established = BucketReader::new();
    established.complete_handshake(caps::session());
    assert_eq!(
        established.feed(&oversized),
        Err(Error::BufferLimit { limit: ceiling() })
    );
    assert_eq!(
        established.buffered_bytes(),
        0,
        "a refused feed copies nothing"
    );
}

/// A transport delivery larger than the pre-session ceiling still yields
/// the handshake at its front. `feed` refuses the whole slice; `feed_pending`
/// takes one handshake bucket, the handshake parses, and the suffix stays
/// with the caller until the ceiling lifts.
#[test]
fn a_delivery_past_the_pre_session_ceiling_keeps_its_handshake() {
    let body = vec![0x11u8; 32];
    let handshake = invoke(COMMAND_HANDSHAKE, &body);
    let ceiling = usize::try_from(RECEIVE_BUFFER_BEFORE_SESSION).unwrap();
    assert!(handshake.len() <= ceiling);
    let mut delivery = handshake;
    delivery.resize(ceiling + 64, 0x5A);
    assert_eq!(
        BucketReader::new().feed(&delivery),
        Err(Error::BufferLimit {
            limit: RECEIVE_BUFFER_BEFORE_SESSION,
        })
    );
    let mut pending = delivery;
    let mut reader = BucketReader::new();
    reader.feed_pending(&mut pending).unwrap();
    assert_eq!(
        pending.len(),
        64,
        "the suffix past the ceiling stays with the caller"
    );
    match reader.next_message().unwrap() {
        Some(Received::Request { command, payload }) => {
            assert_eq!(command, COMMAND_HANDSHAKE);
            assert_eq!(payload, vec![0x11u8; 32]);
        }
        other => panic!("the handshake must parse out of the prefix: {other:?}"),
    }
    reader.complete_handshake(caps::session());
    reader.feed_pending(&mut pending).unwrap();
    assert!(
        pending.is_empty(),
        "the suffix fits once the session exists"
    );
}

#[test]
fn truncated_fragment_reassembly_rejected() {
    // A single END fragment whose body is smaller than a Levin header cannot
    // contain the required inner message (C++: "Fragmented data too small").
    let inner_too_small = {
        // Build a fragment header claiming a 10-byte body with END set.
        let head = shekyl_levin::BucketHead::make(0, 10, shekyl_levin::Flags::END, false);
        let mut msg = head.write().to_vec();
        msg.extend_from_slice(&[0u8; 10]);
        msg
    };
    let mut reader = BucketReader::new();
    reader.feed(&inner_too_small).unwrap();
    assert_eq!(reader.next_message(), Err(Error::FragmentTooSmall));
}

/// Divergence "inner-signature verify" pin: a reassembled inner header with a
/// bad signature is connection-fatal (C++ memcpys the bytes unchecked and
/// would proceed).
#[test]
fn reassembled_inner_bad_signature_rejected() {
    let mut bad_inner = notify(2002, b"x");
    bad_inner[0] = 0xFF; // corrupt the signature of the logical message
    let head = shekyl_levin::BucketHead::make(
        0,
        u64::try_from(bad_inner.len()).unwrap(),
        shekyl_levin::Flags::END,
        false,
    );
    let mut stream = head.write().to_vec();
    stream.extend_from_slice(&bad_inner);

    let mut reader = BucketReader::new();
    reader.feed(&stream).unwrap();
    assert_eq!(reader.next_message(), Err(Error::BadSignature));
}

/// Divergence "inner-length trim" pin: inner `length` past the reassembled
/// body is fatal (C++ would forward a short buffer to the handler).
#[test]
fn reassembled_inner_length_past_body_rejected() {
    // Inner header claims 100 payload bytes, but the fragment body only
    // carries the 29-byte header (available = 0 after the inner header).
    let inner_head = shekyl_levin::BucketHead::make(2002, 100, shekyl_levin::Flags::REQUEST, false);
    let inner = inner_head.write().to_vec(); // no payload bytes after it
    let outer = shekyl_levin::BucketHead::make(
        0,
        u64::try_from(inner.len()).unwrap(),
        shekyl_levin::Flags::END,
        false,
    );
    let mut stream = outer.write().to_vec();
    stream.extend_from_slice(&inner);

    let mut reader = BucketReader::new();
    reader.feed(&stream).unwrap();
    assert_eq!(
        reader.next_message(),
        Err(Error::InnerLengthTruncated {
            claimed: 100,
            available: 0,
        })
    );
}

/// Divergence "inner-length trim" pin: when the inner length is short of the
/// fragment body, the delivered payload is trimmed to that length (padding
/// dropped).
#[test]
fn reassembled_inner_payload_trimmed_to_declared_length() {
    let real = b"trimmed";
    let mut inner = notify(2002, real);
    // Append 9 zero-padding bytes the outer fragment will carry, but keep
    // the inner header's length at the real payload size.
    inner.extend_from_slice(&[0u8; 9]);
    // Overwrite the outer framing: END fragment whose body is the padded
    // inner notification. The inner header still claims `real.len()`.
    let outer = shekyl_levin::BucketHead::make(
        0,
        u64::try_from(inner.len()).unwrap(),
        shekyl_levin::Flags::END,
        false,
    );
    let mut stream = outer.write().to_vec();
    stream.extend_from_slice(&inner);

    assert_eq!(
        only_message(&stream),
        Received::Notification {
            command: 2002,
            payload: real.to_vec(),
        }
    );
}

/// Divergence "logical-header classification" pin: after reassembly,
/// classification uses the *inner* protocol version (logical message), not a
/// sticky outer-header field. Outer fragment headers always carry version 1
/// from the builders; a crafted inner with version 0 + RESPONSE is a
/// notification here.
#[test]
fn reassembled_response_classifies_by_inner_protocol_version() {
    // The transaction notice is the one command a train may carry (PWD-B12).
    let mut inner = response(2002, b"rsp");
    // Overwrite the inner protocol-version field (bytes 25..29) with 0.
    inner[25..29].copy_from_slice(&0u32.to_le_bytes());

    let outer = shekyl_levin::BucketHead::make(
        0,
        u64::try_from(inner.len()).unwrap(),
        shekyl_levin::Flags::END,
        false,
    );
    // Outer still carries PROTOCOL_VERSION_1 (BucketHead::make default).
    let mut stream = outer.write().to_vec();
    stream.extend_from_slice(&inner);

    assert_eq!(
        only_message(&stream),
        Received::Notification {
            command: 2002,
            payload: b"rsp".to_vec(),
        },
        "inner ver=0 must not classify as Response even though outer is ver=1"
    );
}

#[test]
fn per_command_limit_caps_below_packet_limit() {
    // The handshake (1001) has a tight derived cap. One byte over it is
    // over the command's own cap on an established session — rejected on
    // the header, as in the C++.
    let cap = ingress_payload_cap(
        COMMAND_HANDSHAKE,
        Flags::REQUEST,
        &caps::session().in_force(),
    )
    .unwrap();
    let over = usize::try_from(cap).unwrap() + 1;
    let message = invoke(COMMAND_HANDSHAKE, &vec![0u8; over]);
    let mut reader = BucketReader::new();
    reader.complete_handshake(caps::session());
    reader.feed(&message[..HEADER_SIZE]).unwrap();
    assert_eq!(
        reader.next_message(),
        Err(Error::OversizePacket {
            claimed: cap + 1,
            limit: cap,
        })
    );

    // The same size on 2002, whose cap is a notice of one largest
    // transaction (PWD-B12), passes.
    let mut reader = BucketReader::new();
    reader.complete_handshake(caps::session());
    reader.feed(&invoke(2002, &vec![0u8; over])).unwrap();
    assert!(reader.next_message().unwrap().is_some());
}

#[test]
fn unknown_dispatch_command_is_rejected_at_ingress() {
    let message = invoke(9999, &[0u8; 8]);
    let mut reader = BucketReader::new();
    reader.feed(&message[..HEADER_SIZE]).unwrap();
    assert_eq!(
        reader.next_message(),
        Err(Error::UnknownCommand { command: 9999 })
    );
}

#[test]
fn deleted_new_block_is_unknown_dispatch() {
    // PWD-B6 deleted 2001; Q-flagged 2001 is unknown input, same class as ping.
    let message = invoke(2001, &[0u8; 8]);
    let mut reader = BucketReader::new();
    reader.feed(&message[..HEADER_SIZE]).unwrap();
    assert_eq!(
        reader.next_message(),
        Err(Error::UnknownCommand { command: 2001 })
    );
}

#[test]
fn q_flagged_command_zero_is_rejected() {
    let message = invoke(0, b"");
    let mut reader = BucketReader::new();
    reader.feed(&message[..HEADER_SIZE]).unwrap();
    assert_eq!(
        reader.next_message(),
        Err(Error::UnknownCommand { command: 0 })
    );
}

#[test]
fn unknown_flag_bit_is_rejected_on_a_defined_command() {
    let mut message = invoke(1001, b"req");
    // flags field is bytes 21..25 (see BucketHead::write).
    let flags = u32::from_le_bytes(message[21..25].try_into().unwrap());
    message[21..25].copy_from_slice(&(flags | 0x20).to_le_bytes());
    let mut reader = BucketReader::new();
    reader.feed(&message[..HEADER_SIZE]).unwrap();
    assert_eq!(
        reader.next_message(),
        Err(Error::UnknownFlags {
            flags: flags | 0x20
        })
    );
}

#[test]
fn noise_dummy_with_command_zero_is_not_an_unknown_command() {
    let stream = noise_notify(1024).unwrap();
    let mut reader = BucketReader::new();
    reader.feed(&stream).unwrap();
    assert_eq!(reader.next_message().unwrap(), None);
}

#[test]
fn end_without_begin_reassembles_from_empty_buffer() {
    // The C++ never requires a BEGIN: an END-flagged fragment appends to
    // whatever the fragment buffer holds (possibly nothing) and completes.
    // A lone END fragment whose body is a complete inner message delivers.
    let inner = notify(2002, b"lone-end");
    let head = shekyl_levin::BucketHead::make(
        0,
        u64::try_from(inner.len()).unwrap(),
        shekyl_levin::Flags::END,
        false,
    );
    let mut stream = head.write().to_vec();
    stream.extend_from_slice(&inner);

    assert_eq!(
        only_message(&stream),
        Received::Notification {
            command: 2002,
            payload: b"lone-end".to_vec(),
        }
    );
}

#[test]
fn response_flag_without_version_one_is_not_a_response() {
    // The C++ classifies as response only when the peer's protocol version
    // is LEVIN_PROTOCOL_VER_1; otherwise expect_response decides.
    let mut message = response(1001, b"rsp");
    // Overwrite the protocol-version field (bytes 25..29) with 0.
    message[25..29].copy_from_slice(&0u32.to_le_bytes());

    assert_eq!(
        only_message(&message),
        Received::Notification {
            command: 1001,
            payload: b"rsp".to_vec(),
        }
    );
}

/// A truthy-but-not-1 `expect_response` byte still classifies as a request,
/// the way the C++ reads `m_have_to_return_data` as a `uint8_t`.
#[test]
fn non_canonical_expect_response_byte_is_a_request() {
    let mut message = notify(2002, b"req");
    message[16] = 0x02;

    assert_eq!(
        only_message(&message),
        Received::Request {
            command: 2002,
            payload: b"req".to_vec(),
        }
    );
}

/// `0x10` was the compressed-payload bit. Compression left the protocol
/// (Rick, 2026-10-19), so a bucket that still carries it is refused at the
/// header, before its body is read as plaintext — on a notification and on
/// a dummy alike.
#[test]
fn a_bucket_with_the_retired_compression_bit_is_refused() {
    let with_bit = |mut bucket: Vec<u8>| {
        let flags = u32::from_le_bytes(bucket[21..25].try_into().unwrap()) | 0x10;
        bucket[21..25].copy_from_slice(&flags.to_le_bytes());
        (bucket, flags)
    };
    for bucket in [notify(2002, &[7u8; 4096]), noise_notify(256).unwrap()] {
        let (bucket, flags) = with_bit(bucket);
        // The 4 096-byte body does not fit in a pre-session buffer. The
        // prefix does, and the flag is refused from that header.
        let mut pending = bucket;
        let mut reader = BucketReader::new();
        reader.feed_pending(&mut pending).unwrap();
        assert_eq!(
            reader.next_message().unwrap_err(),
            Error::UnknownFlags { flags }
        );
    }
}

// ------------------------------------------------- fragment-train bounds

/// One fragment bucket: command 0, the given train flags, `body` as its
/// payload. What `fragmented_notify` writes, with the body in the caller's
/// hands.
fn fragment(flags: Flags, body: &[u8]) -> Vec<u8> {
    let head = shekyl_levin::BucketHead::make(0, u64::try_from(body.len()).unwrap(), flags, false);
    let mut bucket = head.write().to_vec();
    bucket.extend_from_slice(body);
    bucket
}

/// A middle fragment sets neither `B` nor `E`.
const MIDDLE: Flags = Flags::from_bits(0);

/// PWD-B12, fragments: the inner header is judged when its last byte
/// arrives, not when the train ends. The inner header here spans two
/// fragments and claims one byte more than its command's cap; the second
/// fragment completes the header and is refused, and no `END` was ever
/// sent.
///
/// Red edit: judge the inner header only when the train ends (call
/// `judge_inner_header` under `if ends`). The second fragment then returns
/// `Ok(None)` and the train may grow to the largest admitted bucket
/// unjudged.
#[test]
fn an_inner_length_over_its_cap_is_refused_when_the_inner_header_completes() {
    let cap = ingress_payload_cap(2002, Flags::REQUEST, &caps::session().in_force()).unwrap();
    let inner = shekyl_levin::BucketHead::make(2002, cap + 1, Flags::REQUEST, false).write();

    let mut reader = BucketReader::new();
    reader.complete_handshake(caps::session());
    reader.feed(&fragment(Flags::BEGIN, &inner[..20])).unwrap();
    assert_eq!(
        reader.next_message(),
        Ok(None),
        "twenty bytes are not yet a header"
    );
    reader.feed(&fragment(MIDDLE, &inner[20..])).unwrap();
    assert_eq!(
        reader.next_message(),
        Err(Error::InnerOversize {
            claimed: cap + 1,
            limit: cap,
        })
    );
}

/// The same refusal for 2002 on an established session, where the
/// command's cap is what refuses: a train cannot carry a 2002 larger than a
/// bucket can.
///
/// Red edit: as above, or give the inner header the largest admitted
/// payload in place of `limit_for`.
#[test]
fn an_inner_2002_over_its_cap_is_refused_at_the_first_fragment() {
    let cap = ingress_payload_cap(2002, Flags::REQUEST, &caps::session().in_force()).unwrap();
    assert!(cap < largest());
    let inner = shekyl_levin::BucketHead::make(2002, cap + 1, Flags::REQUEST, false).write();

    let mut reader = BucketReader::new();
    reader.complete_handshake(caps::session());
    reader.feed(&fragment(Flags::BEGIN, &inner)).unwrap();
    assert_eq!(
        reader.next_message(),
        Err(Error::InnerOversize {
            claimed: cap + 1,
            limit: cap,
        })
    );
}

/// PWD-B12, fragments: a train's buffer is bounded by its own inner
/// header. A fragment that does not end the train must leave the inner
/// message incomplete, so an unfinished train never holds a whole inner
/// message, let alone more.
///
/// The inner message is 129 bytes. Fragments that bring the buffer to 128
/// are taken; one that would bring it to 129 without ending the train is
/// refused, before its body is copied.
///
/// Red edit: delete the `FragmentOverrun` check in
/// `absorb_noise_or_fragment`. The refused fragment then returns `Ok(None)`,
/// and a peer can append fragments that never end until the buffer reaches
/// its cap.
#[test]
fn a_fragment_that_does_not_end_the_train_may_not_complete_the_inner_message() {
    let inner = notify(2002, &[0x5A; 100]);
    let inner_len = u64::try_from(inner.len()).unwrap();
    assert_eq!(inner_len, 129);

    let mut reader = BucketReader::new();
    reader.feed(&fragment(Flags::BEGIN, &inner[..64])).unwrap();
    assert_eq!(reader.next_message(), Ok(None));
    reader.feed(&fragment(MIDDLE, &inner[64..128])).unwrap();
    assert_eq!(reader.next_message(), Ok(None));
    assert_eq!(
        reader.buffered_bytes(),
        inner_len - 1,
        "an unfinished train holds less than its inner message"
    );
    // An empty fragment adds nothing and is still an unfinished train.
    reader.feed(&fragment(MIDDLE, &[])).unwrap();
    assert_eq!(reader.next_message(), Ok(None));

    reader.feed(&fragment(MIDDLE, &inner[128..])).unwrap();
    assert_eq!(
        reader.next_message(),
        Err(Error::FragmentOverrun {
            inner: inner_len,
            held: inner_len,
        })
    );
    assert_eq!(
        reader.buffered_bytes(),
        inner_len - 1,
        "the refused fragment's body was not copied into the train"
    );
}

/// The same bound when one fragment carries the whole inner message and
/// more: refused at that fragment, whatever follows.
///
/// Red edit: as above.
#[test]
fn a_first_fragment_that_holds_the_whole_inner_message_is_refused() {
    let mut body = notify(2002, b"whole");
    let inner_len = u64::try_from(body.len()).unwrap();
    body.extend_from_slice(&[0u8; 4096]);

    let mut reader = established();
    reader.feed(&fragment(Flags::BEGIN, &body)).unwrap();
    assert_eq!(
        reader.next_message(),
        Err(Error::FragmentOverrun {
            inner: inner_len,
            held: inner_len + 4096,
        })
    );
}

/// The bound admits every train the builder writes, including one whose
/// inner message fills its fragments exactly, so the last fragment carries
/// no padding and the fragment before it stops one body short of the end.
///
/// Red edit: apply the overrun check to the fragment that ends the train
/// as well. This train's last fragment brings the buffer to exactly the
/// inner length and is then refused.
#[test]
fn a_train_that_fills_its_fragments_exactly_is_delivered() {
    let noise_size = 1024;
    let space = noise_size - HEADER_SIZE;
    let payload: Vec<u8> = (0..3 * space - HEADER_SIZE)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let stream = fragmented_notify(noise_size, 2002, &payload).unwrap();
    assert_eq!(stream.len(), 3 * noise_size, "three full fragments");

    assert_eq!(
        only_message(&stream),
        Received::Notification {
            command: 2002,
            payload,
        }
    );
}

/// PWD-B12, fragments: the last fragment's padding is not copied into the
/// reassembly buffer. The buffer becomes the delivered payload, so its
/// capacity is what the train made it hold: here a 100-byte payload behind
/// 64 KiB of padding in the one fragment.
///
/// Red edit: copy the whole body of the fragment that ends the train (drop
/// the `lacking` cut in `absorb_noise_or_fragment`). The payload's
/// allocation is then the padding's size, sixty-four times this bound.
#[test]
fn the_last_fragments_padding_is_not_buffered() {
    let padding = 64 * 1024;
    let mut body = notify(2002, &[0x5A; 100]);
    body.resize(body.len() + padding, 0);

    let Received::Notification { command, payload } = only_message(&fragment(Flags::END, &body))
    else {
        panic!("a notification");
    };
    assert_eq!(command, 2002);
    assert_eq!(payload, vec![0x5A; 100], "trimmed to the inner length");
    assert!(
        payload.capacity() < 1024,
        "the payload's allocation is {} bytes: the padding was buffered",
        payload.capacity()
    );
}

/// PWD-B12, fragments: a train carries a request or a response. An inner
/// header of the noise / fragment class (neither `Q` nor `S`) is refused
/// when its last byte arrives: it would take no command's cap, and a
/// reassembled dummy or fragment has no receiver.
///
/// Red edit: delete the `InnerNotDispatch` check in `judge_inner_header`.
/// The `END` form is then delivered as a notification of command 0, and
/// the `BEGIN` form fails as an overrun, not as this refusal.
#[test]
fn an_inner_message_of_the_noise_class_is_refused_when_its_header_arrives() {
    for inner_flags in [
        Flags::BEGIN.union(Flags::END),
        Flags::BEGIN,
        Flags::END,
        MIDDLE,
    ] {
        let inner = shekyl_levin::BucketHead::make(0, 0, inner_flags, false).write();
        for train_flags in [Flags::BEGIN, Flags::END] {
            let mut reader = BucketReader::new();
            reader.feed(&fragment(train_flags, &inner)).unwrap();
            assert_eq!(
                reader.next_message(),
                Err(Error::InnerNotDispatch {
                    flags: inner_flags.bits(),
                }),
                "inner {inner_flags:?} in a {train_flags:?} fragment"
            );
        }
    }
}

/// PWD-B12, the class cap: one bucket of the noise / fragment class claims
/// at most a transaction notice and its inner header, on an established
/// session, where the largest admitted payload is far larger. A dummy and each kind of fragment are refused
/// one byte over the cap, from the header alone, and admitted at it.
///
/// Red edit: answer the largest admitted payload (or `u64::MAX`, as the
/// inherited code did) for the class in `ingress_payload_cap`. The over-cap headers are
/// then admitted, and each can make the session wait on that payload.
#[test]
fn a_noise_class_bucket_over_the_class_cap_is_refused_from_its_header() {
    assert_eq!(
        CAP_NOISE_CLASS,
        ingress_payload_cap(2002, Flags::REQUEST, &caps::session().in_force()).unwrap()
            + u64::try_from(HEADER_SIZE).unwrap(),
        "one transaction notice and its inner header"
    );
    assert!(CAP_NOISE_CLASS < largest());
    for flags in [
        Flags::BEGIN.union(Flags::END),
        Flags::BEGIN,
        MIDDLE,
        Flags::END,
    ] {
        let over = shekyl_levin::BucketHead::make(0, CAP_NOISE_CLASS + 1, flags, false).write();
        let mut reader = BucketReader::new();
        reader.complete_handshake(caps::session());
        reader.feed(&over).unwrap();
        assert_eq!(
            reader.next_message(),
            Err(Error::OversizePacket {
                claimed: CAP_NOISE_CLASS + 1,
                limit: CAP_NOISE_CLASS,
            }),
            "{flags:?} one byte over the class cap"
        );

        let at = shekyl_levin::BucketHead::make(0, CAP_NOISE_CLASS, flags, false).write();
        let mut reader = BucketReader::new();
        reader.complete_handshake(caps::session());
        reader.feed(&at).unwrap();
        assert_eq!(
            reader.next_message(),
            Ok(None),
            "{flags:?} at the class cap waits for its body"
        );
    }
}

/// PWD-B12, a train carries a transaction notice: an inner header naming
/// any other command is refused when it is read, as a request and as a
/// response, in a train that begins and in one that ends, and the
/// transaction notice in the same position is not. A command the crate
/// does not know (0, the deleted 2001, 9999) gets the same refusal as one
/// it does: the train's rule is judged before any command's cap is looked
/// up.
///
/// Red edit: delete the `InnerNotTransactionNotice` check in
/// `judge_inner_header`. The `END` forms are then delivered as that
/// command, and the `BEGIN` forms fail as an overrun, not as this refusal.
/// Second red edit: look the cap up before the check. The unknown commands
/// then fail as `UnknownCommand`.
#[test]
fn a_train_whose_inner_message_is_not_the_transaction_notice_is_refused() {
    for command in [
        COMMAND_HANDSHAKE,
        1002,
        2008,
        2011,
        2014,
        2015,
        0,
        2001,
        9999,
    ] {
        for (inner_flags, expect_response) in [(Flags::REQUEST, false), (Flags::RESPONSE, false)] {
            let inner =
                shekyl_levin::BucketHead::make(command, 0, inner_flags, expect_response).write();
            for train_flags in [Flags::BEGIN, Flags::END] {
                let mut reader = BucketReader::new();
                reader.complete_handshake(caps::session());
                reader.feed(&fragment(train_flags, &inner)).unwrap();
                assert_eq!(
                    reader.next_message(),
                    Err(Error::InnerNotTransactionNotice { command }),
                    "inner {command} {inner_flags:?} in a {train_flags:?} fragment"
                );
            }
        }
    }
    let inner = notify(2002, &[]);
    let mut reader = BucketReader::new();
    reader.feed(&fragment(Flags::END, &inner)).unwrap();
    assert!(
        matches!(
            reader.next_message(),
            Ok(Some(Received::Notification { command: 2002, .. }))
        ),
        "the transaction notice is what a train carries"
    );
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
    caps.await_answer(shekyl_levin::AnswerCommand::BundleBodies, small);
    caps.await_answer(shekyl_levin::AnswerCommand::BundleBodies, large);

    let first = notify(2017, &vec![0u8; usize::try_from(small).unwrap()]);
    reader.feed(&first).unwrap();
    assert!(
        reader.next_message().unwrap().is_some(),
        "the first at its cap"
    );

    let second = notify(2017, &vec![0u8; usize::try_from(large).unwrap()]);
    let mut rest = second;
    let mut delivered = None;
    while delivered.is_none() {
        reader.feed_pending(&mut rest).unwrap();
        delivered = reader.next_message().unwrap();
    }
    assert!(rest.is_empty(), "the second at the next cap");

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
    caps.await_answer(shekyl_levin::AnswerCommand::Bodies, cap);
    let size = usize::try_from(cap).unwrap();
    let read_whole = |reader: &mut BucketReader, mut rest: Vec<u8>| {
        let mut delivered = None;
        while delivered.is_none() {
            reader.feed_pending(&mut rest).unwrap();
            delivered = reader.next_message().unwrap();
        }
        assert!(rest.is_empty());
        delivered.expect("delivered")
    };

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
    caps.await_answer(shekyl_levin::AnswerCommand::BundleBodies, small);
    caps.await_answer(shekyl_levin::AnswerCommand::BundleBodies, large);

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
    caps.await_answer(shekyl_levin::AnswerCommand::Bodies, unanswered);
    caps.await_answer(shekyl_levin::AnswerCommand::Bodies, answered);

    let mut rest = notify(2014, &vec![0u8; usize::try_from(answered).unwrap()]);
    let mut delivered = None;
    while delivered.is_none() {
        reader.feed_pending(&mut rest).unwrap();
        delivered = reader.next_message().unwrap();
    }
    assert!(rest.is_empty(), "the answer at its own request's cap");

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
    let mut rest = body.to_vec();
    let mut delivered = None;
    while delivered.is_none() {
        reader.feed_pending(&mut rest).unwrap();
        delivered = reader.next_message().unwrap();
    }
    assert!(matches!(
        delivered,
        Some(Received::Notification { command: 2008, .. })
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
