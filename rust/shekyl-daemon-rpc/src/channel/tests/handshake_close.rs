// Copyright (c) 2025-2026, The Shekyl Foundation
// SPDX-License-Identifier: BSD-3-Clause

//! Connections the listener closes before the handshake ends.
//!
//! A silent peer, and a plaintext request shorter than message 1, both die
//! at [`MESSAGE1_DEADLINE`]. A plaintext request of message 1's length dies
//! when that message's check fails, inside the deadline. [`Message1Close`]
//! is how a test tells the message-1 timer from the handshake timer.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use shekyl_rpc_channel::deadline::{HANDSHAKE_DEADLINE, MESSAGE1_DEADLINE};
use shekyl_rpc_channel::handshake::MESSAGE1_WIRE_LEN;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::Served;

/// Equal parts of [`MESSAGE1_DEADLINE`] that sit under it and still count
/// as that timer. One part is the slack, shared by the early bound and the
/// handshake give-up.
const MESSAGE1_EARLY_PARTS: u32 = 4;
/// How many message-1 deadlines a close may take and still be that timer.
/// Two stays under the handshake deadline on a loaded runner.
const MESSAGE1_LATE_FACTOR: u32 = 2;
/// Equal parts of [`MESSAGE1_DEADLINE`] that bound a close message 1's
/// check makes. The constructor requires this bound to end before the
/// timer window opens, so the two observations cannot pass on one close.
const MESSAGE1_CHECK_PARTS: u32 = 2;

/// How a test tells a close at [`MESSAGE1_DEADLINE`] from a close at
/// [`HANDSHAKE_DEADLINE`], and from a close message 1's check makes.
///
/// `not_before` is one [`MESSAGE1_EARLY_PARTS`] part of the message-1
/// deadline under it. `not_after` is [`MESSAGE1_LATE_FACTOR`] of that
/// deadline. `give_up` is the same part under the handshake deadline, so
/// the read fails while the handshake timer is still running. `check` is
/// one [`MESSAGE1_CHECK_PARTS`] part of the message-1 deadline. The
/// constructor refuses a window those two deadlines can no longer separate.
struct Message1Close {
    not_before: Duration,
    not_after: Duration,
    give_up: Duration,
    check: Duration,
}

impl Message1Close {
    /// `waited` landed on the message-1 timer.
    fn covers_timer(&self, waited: Duration) -> bool {
        self.not_before <= waited && waited < self.not_after
    }
}

fn message1_close() -> Message1Close {
    let slack = MESSAGE1_DEADLINE / MESSAGE1_EARLY_PARTS;
    let not_before = MESSAGE1_DEADLINE
        .checked_sub(slack)
        .expect("the message-1 deadline is longer than one early part");
    let not_after = MESSAGE1_DEADLINE
        .checked_mul(MESSAGE1_LATE_FACTOR)
        .expect("the late bound fits");
    let give_up = HANDSHAKE_DEADLINE
        .checked_sub(slack)
        .expect("the handshake deadline is longer than one early part");
    let check = MESSAGE1_DEADLINE / MESSAGE1_CHECK_PARTS;
    assert!(
        check < not_before
            && not_before < MESSAGE1_DEADLINE
            && MESSAGE1_DEADLINE < not_after
            && not_after < give_up
            && give_up < HANDSHAKE_DEADLINE,
        "the message-1 window collapsed: check {check:?}, {not_before:?} .. {not_after:?}, give up {give_up:?}"
    );
    Message1Close {
        not_before,
        not_after,
        give_up,
        check,
    }
}

/// The two clocks stay separable. This is the fast pin: the connection
/// tests below measure a real close against the same window.
#[test]
fn the_message1_window_sits_between_the_two_deadlines() {
    let window = message1_close();
    assert!(window.check < window.not_before);
    assert!(window.covers_timer(MESSAGE1_DEADLINE));
    assert!(window.not_after < window.give_up);
}

/// **A silent connection is closed at the message-1 deadline** (§4.3).
/// Red edit: drop the message-1 timeout in `listener::handshake`. The
/// connection then stays open until the handshake deadline, past
/// [`Message1Close::give_up`].
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_connection_is_closed_at_the_message_1_deadline() {
    let window = message1_close();
    let served = Served::start(false).await;
    let mut tcp = TcpStream::connect(served.addr).await.expect("connect");
    let started = Instant::now();
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(window.give_up, tcp.read(&mut byte))
        .await
        .expect("closed before the handshake deadline");
    assert_eq!(read.ok(), Some(0), "closed, nothing sent");
    let waited = started.elapsed();
    assert!(
        window.covers_timer(waited),
        "{waited:?} outside {:?}..{:?}",
        window.not_before,
        window.not_after
    );
}

/// A layer around the node's router that counts every request it is given.
fn counted() -> (Arc<AtomicUsize>, impl FnOnce(axum::Router) -> axum::Router) {
    let seen = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&seen);
    let layer = move |router: axum::Router| {
        router.layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                count.fetch_add(1, Ordering::SeqCst);
                next.run(request)
            },
        ))
    };
    (seen, layer)
}

/// Which plaintext request the retired listener's client is sending.
#[derive(Clone, Copy)]
enum PlaintextRequest {
    /// The JSON body alone. The whole request is shorter than message 1,
    /// so the listener waits out the message-1 deadline.
    ShorterThanMessage1,
    /// Padded until the whole request is [`MESSAGE1_WIRE_LEN`]. The
    /// listener reads it as message 1 and the check fails at once.
    Message1Length,
}

/// The header before the content-length digits, and the blank line after.
const PLAINTEXT_HEAD_BEFORE_LENGTH: &str = "\
POST /json_rpc HTTP/1.1\r\n\
host: localhost\r\n\
content-type: application/json\r\n\
content-length: ";
const PLAINTEXT_HEAD_AFTER_LENGTH: &str = "\r\n\r\n";
const PLAINTEXT_JSON: &str = r#"{"jsonrpc":"2.0","id":1,"method":"get_info"}"#;

/// A plaintext `get_info`, as a client of the retired listener wrote one.
fn plaintext_request(kind: PlaintextRequest) -> Vec<u8> {
    let body = match kind {
        PlaintextRequest::ShorterThanMessage1 => PLAINTEXT_JSON.len(),
        PlaintextRequest::Message1Length => {
            let fixed = PLAINTEXT_HEAD_BEFORE_LENGTH.len() + PLAINTEXT_HEAD_AFTER_LENGTH.len();
            let rest = MESSAGE1_WIRE_LEN
                .checked_sub(fixed)
                .expect("message 1 is longer than the plaintext header");
            (PLAINTEXT_JSON.len()..=rest)
                .rev()
                .find(|len| len + len.to_string().len() == rest)
                .expect("a body length whose decimal width fits message 1")
        }
    };
    let request = format!(
        "{PLAINTEXT_HEAD_BEFORE_LENGTH}{body}{PLAINTEXT_HEAD_AFTER_LENGTH}{PLAINTEXT_JSON:<body$}"
    )
    .into_bytes();
    match kind {
        PlaintextRequest::ShorterThanMessage1 => assert!(
            request.len() < MESSAGE1_WIRE_LEN,
            "the unpadded request grew to message 1's length"
        ),
        PlaintextRequest::Message1Length => {
            assert_eq!(request.len(), MESSAGE1_WIRE_LEN);
        }
    }
    request
}

async fn read_closed(tcp: &mut TcpStream, within: Duration, what: &str) -> Vec<u8> {
    let mut answer = Vec::new();
    let read = tokio::time::timeout(within, tcp.read_to_end(&mut answer))
        .await
        .unwrap_or_else(|_| panic!("{what}: not closed within {within:?}"));
    assert!(read.is_ok(), "{what}: closed, not reset: {read:?}");
    answer
}

/// **A plaintext request to the channel port is closed by the listener,
/// unanswered** (RT-W12 acceptance 7). The port speaks only the handshake.
/// A request shorter than message 1 is closed inside [`message1_close`]'s
/// window. One of message 1's length is closed by the check, inside
/// [`Message1Close::check`]. Neither is answered, and the node's
/// router is given no request.
///
/// Red edits: drop the message-1 timeout in `listener::handshake` (the
/// short request stays open past the window), or answer a message 1 that
/// fails its check with `HTTP/1.1 400 Bad Request` (the full-length
/// request is answered).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plaintext_request_to_the_channel_port_is_closed_unanswered() {
    let (seen, layer) = counted();
    let served = Served::start_with(false, HANDSHAKE_DEADLINE, layer).await;

    let window = message1_close();
    let mut short = TcpStream::connect(served.addr).await.expect("connect");
    short
        .write_all(&plaintext_request(PlaintextRequest::ShorterThanMessage1))
        .await
        .expect("the short request");
    let started = Instant::now();
    let answer = read_closed(
        &mut short,
        window.give_up,
        "a request shorter than message 1",
    )
    .await;
    assert!(
        answer.is_empty(),
        "a request shorter than message 1: answered {}",
        String::from_utf8_lossy(&answer)
    );
    let waited = started.elapsed();
    assert!(
        window.covers_timer(waited),
        "a request shorter than message 1 closed at {waited:?}, outside {:?}..{:?}",
        window.not_before,
        window.not_after
    );

    let mut full = TcpStream::connect(served.addr).await.expect("connect");
    full.write_all(&plaintext_request(PlaintextRequest::Message1Length))
        .await
        .expect("the full request");
    let answer = read_closed(&mut full, window.check, "a request of message 1's length").await;
    assert!(
        answer.is_empty(),
        "a request of message 1's length: answered {}",
        String::from_utf8_lossy(&answer)
    );

    assert_eq!(
        seen.load(Ordering::SeqCst),
        0,
        "a plaintext request reached the node's router"
    );
}
