// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The tunnel's pipe against Windows itself: who may open it, who may
//! serve it, and what a client meets while no place is free
//! (`RPC_CHANNEL_RT_W14_PREFLIGHT.md` D7, acceptance 8).
//!
//! A client is this process's account restricted to one SID
//! (`shekyl_win_sec::restricted`), so each open is judged by the system's
//! own access check on that SID's grant.

#![cfg(all(windows, feature = "test-utils"))]

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::time::Duration;

use shekyl_win_sec::restricted::as_restricted_to;
use shekyl_win_sec::{sid_for_testing, ListedPipeListener, PipeBindError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::ServerOptions;

/// Two services' SIDs no service on the host has.
const LISTED: &str = "S-1-5-80-1-2-3-4-5";
const UNLISTED: &str = "S-1-5-80-5-4-3-2-1";

const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_PIPE_BUSY: i32 = 231;

/// Longer than any step here takes on a working pipe.
const STEP: Duration = Duration::from_secs(10);

fn name(test: &str) -> String {
    format!(r"\\.\pipe\shekyl-test-listed-{test}-{}", std::process::id())
}

fn bind(test: &str) -> ListedPipeListener {
    ListedPipeListener::bind(name(test), &[sid_for_testing(LISTED)]).expect("the pipe")
}

/// The open an ordinary client makes: `GENERIC_READ | GENERIC_WRITE`.
fn open(name: &str) -> std::io::Result<File> {
    OpenOptions::new().read(true).write(true).open(name)
}

/// [`open`], as the account restricted to `sid`.
fn open_as(sid: &str, name: &str) -> std::io::Result<File> {
    as_restricted_to(sid, || open(name)).expect("a token restricted to the SID")
}

fn code<T>(result: std::io::Result<T>) -> Option<i32> {
    result.err().and_then(|error| error.raw_os_error())
}

/// Poll `listener`'s accept once, so its instance is out, and drop the wait.
async fn offer(listener: &mut ListedPipeListener) {
    let waited = tokio::time::timeout(Duration::from_millis(50), listener.accept()).await;
    assert!(waited.is_err(), "no client had opened the pipe");
}

/// **A listed account opens the pipe, an unlisted one is refused at the
/// open, and a listed one cannot serve the name.** The listed client opens
/// for reading and writing, as any program does, and its bytes go both
/// ways. Red edits: grant the unlisted SID too in `listed_pipe`; or grant
/// `GRGW` in place of `PIPE_CLIENT`, and the listed account makes an
/// instance.
#[tokio::test]
async fn a_listed_account_opens_the_pipe_and_no_other_does() {
    let mut listener = bind("accounts");
    let at = listener.name().to_owned();
    offer(&mut listener).await;

    assert_eq!(code(open_as(UNLISTED, &at)), Some(ERROR_ACCESS_DENIED));
    let served = as_restricted_to(LISTED, || {
        ServerOptions::new()
            .first_pipe_instance(false)
            .create(&at)
            .map(drop)
    })
    .expect("a token restricted to the SID");
    assert_eq!(
        code(served),
        Some(ERROR_ACCESS_DENIED),
        "a listed account made an instance of the pipe"
    );

    let mut client = open_as(LISTED, &at).expect("the listed account opens the pipe");
    let mut server = tokio::time::timeout(STEP, listener.accept())
        .await
        .expect("the client is accepted")
        .expect("its instance");
    client.write_all(b"ask").expect("the client writes");
    let mut got = [0_u8; 3];
    server.read_exact(&mut got).await.expect("the server reads");
    assert_eq!(&got, b"ask");
    server
        .write_all(b"answer")
        .await
        .expect("the server writes");
    server.flush().await.expect("flushed");
    drop(server);
    // On a thread of its own: the server's end closes once this runtime has
    // seen its cancelled read end, so a read that blocked the runtime would
    // wait for a close it was itself holding up. A plain thread, since the
    // runtime's end would wait for one of its own.
    let (tell, told) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let mut answer = Vec::new();
        let read = match client.read_to_end(&mut answer) {
            Ok(_) => Ok(answer),
            // A pipe whose server closed ends with this in place of an end
            // of file, once its bytes are read.
            Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(answer),
            Err(error) => Err(error),
        };
        // Nobody listens once the test has failed by its own deadline.
        drop(tell.send(read));
    });
    let answer = tokio::time::timeout(STEP, told)
        .await
        .expect("the server's close ends the client's read")
        .expect("the client's thread")
        .expect("the client's read");
    assert_eq!(answer, b"answer");
}

/// **Nothing can be opened while nobody accepts, and the name stays
/// held.** A bound pipe with no accept, and one whose every instance is
/// closed, answers busy, which a client waits on; a second bind of the name
/// is refused throughout. A client that opened before an accept was dropped
/// is the next accept's. Red edits: drop the holder's `disconnect`, and
/// the first open reaches an instance nobody serves; drop the holder, and
/// the name is free once the last instance closes.
#[tokio::test]
async fn a_client_waits_while_nobody_accepts_and_the_name_stays_held() {
    let mut listener = bind("places");
    let at = listener.name().to_owned();
    let taken = |when: &str| {
        let again = ListedPipeListener::bind(at.clone(), &[]);
        assert!(
            matches!(&again, Err(PipeBindError::Create(error))
                if error.raw_os_error() == Some(ERROR_ACCESS_DENIED)),
            "{when}: the name was free"
        );
    };
    assert_eq!(code(open(&at)), Some(ERROR_PIPE_BUSY), "before an accept");
    taken("before an accept");

    offer(&mut listener).await;
    let client = open(&at).expect("the instance on offer");
    let server = tokio::time::timeout(STEP, listener.accept())
        .await
        .expect("the client the dropped wait had is kept")
        .expect("its instance");
    assert_eq!(
        code(open(&at)),
        Some(ERROR_PIPE_BUSY),
        "while its one client is served"
    );
    drop(server);
    drop(client);
    assert_eq!(code(open(&at)), Some(ERROR_PIPE_BUSY), "with no instance");
    taken("with no instance");
}

/// A client that opens the pipe and leaves is its own end: the accept goes
/// on and serves the next one. Red edit: return `ERROR_NO_DATA` from
/// `accept` as the listener's error.
#[tokio::test]
async fn a_client_that_leaves_early_does_not_end_the_accept() {
    let mut listener = bind("early");
    let at = listener.name().to_owned();
    offer(&mut listener).await;
    drop(open(&at).expect("a client that leaves"));

    let next = tokio::task::spawn_blocking(move || {
        let deadline = std::time::Instant::now() + STEP;
        loop {
            match open(&at) {
                Ok(client) => return client,
                Err(error) => assert!(
                    std::time::Instant::now() < deadline,
                    "the next client never opened the pipe: {error}"
                ),
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    let mut server = tokio::time::timeout(STEP, listener.accept())
        .await
        .expect("the next client is accepted")
        .expect("its instance");
    // Either client's instance may be the one handed out, when the first
    // left after the wait saw it; its read then ends at once.
    let mut byte = [0_u8; 1];
    if matches!(
        tokio::time::timeout(Duration::from_millis(200), server.read(&mut byte)).await,
        Ok(Ok(0) | Err(_))
    ) {
        drop(server);
        drop(
            tokio::time::timeout(STEP, listener.accept())
                .await
                .expect("the next client is accepted")
                .expect("its instance"),
        );
    }
    drop(next.await.expect("the next client's thread"));
}
