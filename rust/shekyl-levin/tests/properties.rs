// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Round-trip properties (rule 50): whatever the builders emit, the reader
//! must reconstruct — for arbitrary payloads, commands, chunk
//! boundaries, and noise sizes. These bite against builder/reader drift
//! (e.g. an off-by-one in fragment padding or a mis-sliced header field);
//! they do NOT pin C++ byte-identity (that is `oracle_kats.rs`).

use proptest::prelude::*;
use shekyl_levin::{
    fragmented_notify, invoke, noise_notify, notify, response, BucketReader, Received, HEADER_SIZE,
};

#[path = "support/caps.rs"]
mod caps;

/// After PWD-B3a, `notify` / `invoke` / `response` are dispatch (Q or S), so
/// an arbitrary `u32` command is connection-fatal at ingress. Sample from
/// defined commands whose table cap is above the generated payload sizes;
/// the handshake's derived cap would fail 0..8192, and the missing-
/// transactions request's (2009, 2,536 bytes) would fail 0..4096.
const WIDE_CAP_COMMANDS: &[u32] = &[2002, 2008, 2010, 2018];

/// Feed a byte stream to a fresh reader on an established session in
/// chunks of at most `chunk` bytes, pulling messages as they complete.
/// Before the session every bucket is held to the handshake's cap, which
/// these payloads pass.
///
/// The builders under test emit exactly one logical message, so this returns
/// `Option` rather than a `Vec`: collecting into a growable batch is the
/// shape the reader deliberately does not have, and a helper with that shape
/// would keep passing against a reader that decoded a whole feed at once.
/// Any second message is a failure, not an extra element.
fn read_chunked(stream: &[u8], chunk: usize) -> Option<Received> {
    let mut reader = BucketReader::new();
    reader.complete_handshake(caps::session());
    let mut got = None;
    for piece in stream.chunks(chunk) {
        reader.feed(piece).expect("stream within limits");
        while let Some(message) = reader.next_message().expect("valid stream must parse") {
            assert!(
                got.replace(message).is_none(),
                "builders emit exactly one logical message"
            );
        }
    }
    assert_eq!(
        reader.buffered_bytes(),
        0,
        "a complete stream must leave nothing buffered"
    );
    got
}

proptest! {
    #[test]
    fn notify_roundtrips_through_any_chunking(
        command in prop::sample::select(WIDE_CAP_COMMANDS),
        payload in proptest::collection::vec(any::<u8>(), 0..4096),
        chunk in 1usize..512,
    ) {
        let got = read_chunked(&notify(command, &payload), chunk);
        prop_assert_eq!(got, Some(Received::Notification { command, payload }));
    }

    #[test]
    fn invoke_roundtrips_as_request(
        command in prop::sample::select(WIDE_CAP_COMMANDS),
        payload in proptest::collection::vec(any::<u8>(), 0..4096),
        chunk in 1usize..512,
    ) {
        let got = read_chunked(&invoke(command, &payload), chunk);
        prop_assert_eq!(got, Some(Received::Request { command, payload }));
    }

    #[test]
    fn response_roundtrips(
        command in prop::sample::select(WIDE_CAP_COMMANDS),
        payload in proptest::collection::vec(any::<u8>(), 0..4096),
        chunk in 1usize..512,
    ) {
        let got = read_chunked(&response(command, &payload), chunk);
        prop_assert_eq!(
            got,
            Some(Received::Response { command, payload })
        );
    }

    #[test]
    fn noise_of_any_valid_size_is_silently_discarded(
        noise_bytes in HEADER_SIZE..8192usize,
        chunk in 1usize..512,
    ) {
        let got = read_chunked(&noise_notify(noise_bytes).unwrap(), chunk);
        prop_assert!(got.is_none());
    }

    /// The fragmentation contract, for arbitrary payload/noise combinations:
    /// every emitted message is exactly `noise_size` bytes on the wire, and
    /// the reader delivers a single notification. When the message had to be
    /// fragmented the delivered payload is byte-identical; when it fit in one
    /// noise bucket the payload is the original zero-padded to fill the
    /// bucket (`length` covers the padding in that case — C++ parity).
    #[test]
    fn fragmented_notify_roundtrips_at_noise_granularity(
        // A train carries the transaction notice and nothing else (PWD-B12).
        command in Just(2002u32),
        payload in proptest::collection::vec(any::<u8>(), 0..8192),
        noise_size in (HEADER_SIZE * 2)..2048usize,
        chunk in 1usize..512,
    ) {
        let stream = fragmented_notify(noise_size, command, &payload).unwrap();
        prop_assert_eq!(stream.len() % noise_size, 0, "wire is noise-granular");

        let Some(got) = read_chunked(&stream, chunk) else {
            return Err(TestCaseError::fail("expected a message"));
        };
        let Received::Notification { command: got_command, payload: got_payload } = got
        else {
            return Err(TestCaseError::fail("expected a notification"));
        };
        prop_assert_eq!(got_command, command);

        if HEADER_SIZE + payload.len() <= noise_size {
            // Unfragmented pad-to-noise case.
            prop_assert_eq!(got_payload.len(), noise_size - HEADER_SIZE);
            prop_assert_eq!(&got_payload[..payload.len()], &payload[..]);
            prop_assert!(got_payload[payload.len()..].iter().all(|&b| b == 0));
        } else {
            // Fragmented case: exact payload, padding trimmed.
            prop_assert_eq!(got_payload, payload);
        }
    }
}
