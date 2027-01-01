// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The listener's own tests: which socket a stop removes, and a peer that
//! is gone before the accept. Kept out of the HTTP suite.

#[cfg(unix)]
use std::sync::Arc;

use super::{bind, fetch, filler, good_get_shard_0, parse_served, FixtureProvider, Served};
// The socket tests build their own endpoint and read the served bytes.
#[cfg(unix)]
use super::{head_of, payload_tail, BlockHeight, PServeEndpoint, TestReceiptKeySigner, OWN_HEIGHT};

/// On a Unix system the endpoint's socket is the owner's alone: mode 0600,
/// in the directory it was given, and gone when the endpoint stops
/// (`SH-4`, `SH-8`). Red edit: drop `remove_socket` from the endpoint's
/// drop, and the last assertion fails.
#[cfg(unix)]
#[tokio::test]
async fn binds_its_socket_owner_only_and_removes_it_on_stop() {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    let place = crate::test_support::TestPlace::new();
    let signer = Arc::new(TestReceiptKeySigner::ephemeral(BlockHeight::from_raw(
        OWN_HEIGHT,
    )));
    let ep = PServeEndpoint::bind(place.place(), FixtureProvider::new([]), signer)
        .await
        .expect("bind");
    let path = ep.target().path().to_owned();
    let meta = std::fs::symlink_metadata(&path).expect("the socket is there");
    assert!(meta.file_type().is_socket());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    drop(ep);
    assert!(
        std::fs::symlink_metadata(&path).is_err(),
        "the endpoint removes its socket when it stops"
    );
}

/// An endpoint that stops removes only the socket it bound (`SH-8`). The
/// first endpoint's socket is removed under it, and a second endpoint binds
/// the same name in the same place. When the first stops, the second's
/// socket is still there and still serves. Red edit: compare only the name
/// in `shekyl_owner_socket::BoundSocket::remove` (drop its device and inode
/// check), and the second's socket is gone.
#[cfg(unix)]
#[tokio::test]
async fn a_stopping_endpoint_leaves_a_socket_another_endpoint_bound() {
    let shard: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
    let place = crate::test_support::TestPlace::new();
    let signer = || {
        Arc::new(TestReceiptKeySigner::ephemeral(BlockHeight::from_raw(
            OWN_HEIGHT,
        )))
    };
    let first = PServeEndpoint::bind(place.place(), FixtureProvider::new([]), signer())
        .await
        .expect("the first bind");
    let path = first.target().path().to_owned();
    std::fs::remove_file(&path).expect("the first socket is removed under it");
    let second = PServeEndpoint::bind(
        place.place(),
        FixtureProvider::new([(7, shard.clone())]),
        signer(),
    )
    .await
    .expect("the second bind takes the same name");
    assert_eq!(second.target().path(), path);

    drop(first);
    assert!(
        std::fs::symlink_metadata(&path).is_ok(),
        "the second endpoint's socket is still there"
    );
    let served = fetch(second.target(), "/shard/7").await;
    assert!(head_of(&served).starts_with("HTTP/1.1 200 OK"));
    assert_eq!(payload_tail(&served, shard.len()), &shard[..]);

    drop(second);
    assert!(
        std::fs::symlink_metadata(&path).is_err(),
        "the second endpoint removes its own socket when it stops"
    );
}

/// On Windows the endpoint binds loopback only. A wildcard or routable bind
/// would make it reachable without the rendezvous and attributable to the
/// host's IP.
#[cfg(windows)]
#[tokio::test]
async fn binds_loopback_only() {
    let (ep, _) = bind(FixtureProvider::new([])).await;
    assert!(ep.target().addr().ip().is_loopback());
    assert_ne!(
        ep.target().addr().port(),
        0,
        "an ephemeral port was actually bound"
    );
}

/// A requester that opens a connection and drops it before the endpoint
/// accepts is not the listener failing (Rick, 2026-12-29). macOS refuses
/// the send buffer's `setsockopt` on a Unix socket whose peer has closed,
/// and that refusal was counted as an accept error, which raises
/// `serve-listener-failing`. One peer closes at once and one after writing
/// its request, as a Tor stream with optimistic data can. Neither is
/// counted, and the next connection is served. On Linux the install
/// succeeds on such a socket, so the red run of this test is on macOS.
#[tokio::test]
async fn a_peer_gone_before_the_accept_is_not_an_accept_error() {
    use std::io::Write as _;
    let payload = filler(9 * 128, 0x51);
    let (ep, _) = bind(FixtureProvider::new([(0, payload.clone())])).await;
    // Blocking connects, closed with no await between: on this
    // current-thread runtime the accept loop cannot take either connection
    // until both peers have gone.
    #[cfg(unix)]
    let connect = || std::os::unix::net::UnixStream::connect(ep.target().path());
    #[cfg(windows)]
    let connect = || std::net::TcpStream::connect(ep.target().addr());
    drop(connect().expect("connect, then close"));
    let mut wrote = connect().expect("connect, write, then close");
    wrote
        .write_all(good_get_shard_0().as_bytes())
        .expect("write the request");
    drop(wrote);

    let r = fetch(ep.target(), "/shard/0").await;
    let Served { body, .. } = parse_served(&r);
    assert_eq!(body, payload, "the next connection is served");
    assert_eq!(
        ep.accept_error_count(),
        0,
        "a peer that had gone before the accept is not an accept error"
    );
}

/// On Windows the endpoint serves only the Tor its target holds (`SH-14`,
/// `SERVE_TARGET_SOCKET.md` §4.2). Nothing held, a process other than this
/// one held, and a held process that has exited each close the connection
/// with nothing written; holding this process, which dials, serves it.
/// None of the refusals is counted. Red edit: admit every connection in
/// `TorOnlyListener::admit`, and the first fetch is served.
#[cfg(windows)]
#[tokio::test]
async fn serves_only_the_tor_its_target_holds() {
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::{BlockHeight, PServeEndpoint, TestReceiptKeySigner, OWN_HEIGHT};

    /// What a request gets back: the bytes read before the end or a reset.
    async fn answered(ep: &PServeEndpoint) -> Vec<u8> {
        let mut s = crate::test_support::connect(ep.target())
            .await
            .expect("connect");
        // A connection closed unread may refuse the write or reset the read.
        let _wrote = s.write_all(good_get_shard_0().as_bytes()).await;
        let mut out = Vec::new();
        let _read = s.read_to_end(&mut out).await;
        out
    }

    let payload = filler(9 * 128, 0x52);
    let place = crate::test_support::TestPlace::new();
    let signer = Arc::new(TestReceiptKeySigner::ephemeral(BlockHeight::from_raw(
        OWN_HEIGHT,
    )));
    let ep = PServeEndpoint::bind(
        place.place(),
        FixtureProvider::new([(0, payload.clone())]),
        signer,
    )
    .await
    .expect("bind");

    assert!(answered(&ep).await.is_empty(), "no Tor held: closed unread");

    let mut other = std::process::Command::new("ping")
        .args(["-n", "60", "127.0.0.1"])
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("another process");
    let held = ep
        .target()
        .served_tor()
        .hold(other.id())
        .expect("hold the other process");
    assert!(
        answered(&ep).await.is_empty(),
        "another process's Tor held: closed unread"
    );
    other.kill().expect("kill");
    other.wait().expect("reap");
    assert!(
        answered(&ep).await.is_empty(),
        "the held Tor has exited: closed unread"
    );
    drop(held);

    let _this = crate::test_support::hold_this_process(ep.target());
    let Served { body, .. } = parse_served(&answered(&ep).await);
    assert_eq!(body, payload, "the held Tor's connection is served");
    assert_eq!(ep.served_count(), 1);
    assert_eq!(
        ep.accept_error_count(),
        0,
        "a refusal is not an accept error"
    );
}
