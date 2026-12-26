// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A call on "this computer" whose caller stops waiting. The same tests on
//! a Unix socket and on a Windows pipe.

use std::time::Duration;

use shekyl_network::Network;
use shekyl_rpc_client::Rpc;
use shekyl_rpc_rendezvous::Instance;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::oneshot;

use super::{line, LocalFault, LocalRpc, LocalTarget};

/// The call's own bound, past every wait here: what ends a call in these
/// tests is the cancel. A call no cancel ends holds its test this long.
const BOUND: Duration = Duration::from_secs(30);
/// How long a step that is coming may take.
const SOON: Duration = Duration::from_secs(5);

const BODY: &[u8] = b"{}";

#[cfg(unix)]
type Listener = tokio::net::UnixListener;
#[cfg(windows)]
type Listener = shekyl_win_sec::OwnerOnlyPipeListener;

fn target_in(dir: &tempfile::TempDir) -> LocalTarget {
    LocalTarget::test_override(Network::Regtest, &Instance::Default, Some(dir.path()), None)
}

#[cfg(unix)]
fn listen(target: &LocalTarget) -> Listener {
    Listener::bind(target.path().expect("a named directory")).expect("the socket binds")
}

#[cfg(windows)]
fn listen(target: &LocalTarget) -> Listener {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let drawn = (u128::from(std::process::id()) << 32)
        | (0xca_u128 << 24)
        | u128::from(NEXT.fetch_add(1, Ordering::Relaxed));
    let pipe = format!("{}{drawn:032x}", shekyl_rpc_rendezvous::PIPE_PREFIX);
    let session = shekyl_win_sec::current_logon_sid().expect("this session");
    std::fs::write(
        target.path().expect("a named directory"),
        shekyl_rpc_rendezvous::Record {
            kind: shekyl_rpc_rendezvous::RecordKind::Owner,
            pipe: pipe.clone(),
            session: session.as_str().to_owned(),
        }
        .bytes(),
    )
    .expect("the record is written");
    Listener::bind(pipe).expect("the pipe binds")
}

#[cfg(unix)]
async fn accept(listener: &mut Listener) -> impl AsyncRead + Unpin + Send + 'static {
    listener.accept().await.expect("a connection").0
}

#[cfg(windows)]
async fn accept(listener: &mut Listener) -> impl AsyncRead + Unpin + Send + 'static {
    listener.accept().await.expect("a connection")
}

/// A daemon that reads one request whole, says so, never answers, and
/// returns once the caller has let go of the connection.
async fn never_answers(mut listener: Listener, asked: oneshot::Sender<()>) {
    let mut connection = accept(&mut listener).await;
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n{}") {
        let n = connection
            .read_buf(&mut request)
            .await
            .expect("the request");
        assert_ne!(n, 0, "the request ended early");
    }
    asked.send(()).expect("the test waits");
    let mut more = [0u8; 16];
    // A pipe whose client has gone fails the read; a socket ends it.
    let left = connection.read(&mut more).await.unwrap_or(0);
    assert_eq!(left, 0, "nothing follows the request");
}

/// Make `call`, drop it once the daemon has the request, and wait for the
/// daemon to see the connection end.
async fn cancelled<F, C>(call: impl FnOnce(LocalRpc) -> F)
where
    F: std::future::Future<Output = C>,
{
    let dir = tempfile::tempdir().expect("a directory");
    let target = target_in(&dir);
    let (asked, asking) = oneshot::channel();
    let daemon = tokio::spawn(never_answers(listen(&target), asked));
    let call = call(LocalRpc::within(target, BOUND));
    tokio::select! {
        _ended = call => panic!("the daemon never answers"),
        heard = tokio::time::timeout(SOON, asking) => heard.expect("in time").expect("asked"),
    }
    // The call's future was dropped with the select.
    tokio::time::timeout(SOON, daemon)
        .await
        .expect("the cancel ends the connection")
        .expect("the daemon's task");
}

/// **A cancelled call ends its connection at once**, long before its bound:
/// the node reads a hang-up, and stops a call that ends with its caller.
/// Red edit: drop the waiter before `spawn_blocking` in `line::drive`
/// (the call then never starts), or leave `hang_up` empty, and the daemon
/// waits out its time.
#[tokio::test]
async fn a_cancelled_call_ends_its_connection() {
    cancelled(|rpc| async move { rpc.post(BODY.to_vec()).await }).await;
}

/// The same for the door a wallet opens before its service is there.
#[tokio::test]
async fn a_cancelled_call_until_service_ends_its_connection() {
    cancelled(|rpc| async move { rpc.post_until_service(BODY.to_vec()).await }).await;
}

/// A call cancelled before it has a connection sends nothing: not when the
/// cancel comes before the dial, and not when it comes during it.
#[tokio::test]
async fn a_call_cancelled_before_it_is_sent_sends_nothing() {
    let dir = tempfile::tempdir().expect("a directory");
    let target = target_in(&dir);
    let mut listener = listen(&target);
    // One accept for the whole test: a pipe's listener that stops waiting
    // has no pipe left to dial.
    let mut accepting = std::pin::pin!(accept(&mut listener));

    let (waiter, before_the_dial) = line::Line::new();
    drop(waiter);
    let dialling = target.clone();
    let outcome =
        tokio::task::spawn_blocking(move || dialling.post_on(&before_the_dial, BODY, BOUND, None))
            .await
            .expect("the task");
    assert!(
        matches!(outcome, Err(LocalFault::Unreachable(_))),
        "{outcome:?}"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(200), accepting.as_mut())
            .await
            .is_err(),
        "a cancelled call dialled"
    );

    let (waiter, during_the_dial) = line::Line::new();
    let outcome = tokio::task::spawn_blocking(move || {
        let stream = target.dial().expect("the dial");
        drop(waiter);
        let deadline = std::time::Instant::now() + BOUND;
        super::exchange(stream, &during_the_dial, BODY, deadline, BOUND, None)
    })
    .await
    .expect("the task");
    assert!(
        matches!(outcome, Err(LocalFault::Unreachable(_))),
        "{outcome:?}"
    );
    let mut connection = tokio::time::timeout(SOON, accepting)
        .await
        .expect("the dial arrived");
    let mut got = [0u8; 16];
    let read = tokio::time::timeout(SOON, connection.read(&mut got))
        .await
        .expect("the connection ended");
    assert_eq!(read.unwrap_or(0), 0, "a cancelled call sent its request");
}

/// **A call stopped with its connection open and its request not begun sends
/// nothing.** On a pipe the stop finds no I/O to cancel there, so the thread
/// has to ask before it writes. The stop is the cancel, then the deadline.
/// Red edit: drop either check in `Stoppable::write`, and the request
/// arrives.
#[cfg(windows)]
#[tokio::test]
async fn a_call_stopped_before_its_first_write_sends_nothing() {
    use std::time::Instant;

    for cancelled in [true, false] {
        let dir = tempfile::tempdir().expect("a directory");
        let target = target_in(&dir);
        let mut listener = listen(&target);
        let mut accepting = std::pin::pin!(accept(&mut listener));
        let (waiter, line) = line::Line::new();
        let outcome = tokio::task::spawn_blocking(move || {
            let stream = target.dial().expect("the dial");
            let (cut, _cuts) = std::sync::mpsc::channel();
            let under_way = line.open(cut).expect("somebody waits");
            let deadline = if cancelled {
                drop(waiter);
                Instant::now() + BOUND
            } else {
                Instant::now()
            };
            let mut stream = super::Stoppable {
                stream,
                line: line.clone(),
                deadline,
            };
            let sent = super::post_over(&mut stream, BODY);
            drop(under_way);
            sent
        });
        let mut connection = tokio::time::timeout(SOON, accepting.as_mut())
            .await
            .expect("the dial arrived");
        let mut got = [0u8; 16];
        let read = tokio::time::timeout(SOON, connection.read(&mut got))
            .await
            .expect("the connection ended");
        assert_eq!(read.unwrap_or(0), 0, "a stopped call sent its request");
        let outcome = outcome.await.expect("the task");
        assert!(outcome.is_err(), "cancelled: {cancelled}");
    }
}
