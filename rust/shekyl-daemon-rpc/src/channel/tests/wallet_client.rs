use super::{client, code, CeilingWord, Duration, Instant, Served, StaticKeypair, Value, HOST};

/// Drive the actual wallet connection against a responding daemon. The key
/// and bundle come from disk, as they do at the wallet's first remote use.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wallet_enrollment_wrong_bundle_and_revocation() {
    let served = Served::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    // The owner rendezvous and the service record share a file name on
    // Windows (`shekyl-<name>`). They live in different directories, which
    // is also how a machine publishes them.
    let service_dir = tempfile::tempdir().unwrap();
    let key_file = dir.path().join("client.key");
    let bundle_file = dir.path().join("bundle");
    std::fs::write(
        &bundle_file,
        client::bundle_text(&served.channel.bundle_show().bundle.0),
    )
    .unwrap();
    let node = client::RemoteNode {
        leg: client::Leg::ip(served.addr, None),
        bundle_file,
    };
    let open = || {
        client::account_target(
            shekyl_network::Network::Regtest,
            node.leg.clone(),
            node.bundle(super::network()).unwrap(),
            Some(&key_file),
        )
    };
    let first = open().err().expect("first use creates a key and stops");
    let key = client::read_client_key(&key_file).unwrap().unwrap();
    let fingerprint = *key.public().fingerprint().as_bytes();
    assert_eq!(
        first,
        client::ChannelFault::NotEnrolled {
            network: super::network(),
            fingerprint
        }
    );
    let network = shekyl_network::Network::Regtest;
    let instance = shekyl_rpc_rendezvous::Instance::Default;
    let local = shekyl_rpc_transport::local::LocalTarget::test_override(
        network,
        &instance,
        Some(dir.path()),
        Some(service_dir.path()),
    );
    // The service is there: its presence is read before its record
    // (RT-W14 §3.1).
    local
        .service_presence()
        .expect("a service place")
        .stand(Some(shekyl_rpc_rendezvous::StandIn::Serving));
    let service = shekyl_rpc_rendezvous::ServiceRecord {
        channel: Some(shekyl_rpc_rendezvous::ServiceChannel {
            address: served.addr,
            bundle: served.channel.bundle_show().bundle.0,
        }),
        view: None,
    };
    std::fs::write(
        shekyl_rpc_rendezvous::service_record_path(
            service_dir.path(),
            &network.network_id(),
            &instance,
        ),
        service.bytes(),
    )
    .unwrap();
    let local_wallet = || {
        client::WalletChannel::new(
            tokio::runtime::Handle::current(),
            shekyl_rpc_transport::service_channel(&local, network, Some(&key_file))
                .unwrap()
                .expect("the service published a channel"),
            Duration::from_secs(5),
        )
    };
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"version","params":{}}"#;
    let connect = || {
        client::WalletChannel::new(
            tokio::runtime::Handle::current(),
            open().unwrap(),
            Duration::from_secs(5),
        )
    };
    assert_eq!(connect().post(body.to_vec()).await.unwrap_err(), first);
    assert_eq!(local_wallet().post(body.to_vec()).await.unwrap_err(), first);
    served.enroll(&key, &[CeilingWord::Wallet]);
    let wallet = connect();
    let reply = wallet.post(body.to_vec()).await.unwrap();
    assert_eq!(local_wallet().post(body.to_vec()).await.unwrap(), reply);
    // The fixture deliberately has no node handles. Version reaches the handler
    // and returns that application's typed refusal over the admitted channel.
    let version: Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(code(&version), Some("daemon.unready"), "{version}");
    served.channel.client_remove(HOST, fingerprint).unwrap();
    assert_eq!(
        wallet.post(body.to_vec()).await.unwrap_err(),
        client::ChannelFault::Revoked {
            network: super::network(),
            fingerprint
        }
    );
    let other = StaticKeypair::generate().unwrap();
    std::fs::write(
        &node.bundle_file,
        client::bundle_text(&super::super::bundle(&other)),
    )
    .unwrap();
    let wrong = connect();
    for _ in 0..2 {
        assert!(matches!(
            wrong.post(body.to_vec()).await,
            Err(client::ChannelFault::NotRecognised { .. })
        ));
    }
    // A complete, invalid second message is a different failure than a real
    // daemon closing before it sends its proof.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let answer = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut hello = vec![0; shekyl_rpc_channel::handshake::MESSAGE1_LEN];
        stream.read_exact(&mut hello).await.unwrap();
        stream
            .write_all(&vec![0; shekyl_rpc_channel::handshake::MESSAGE2_LEN])
            .await
            .unwrap();
        // Close only after the client has: a close with the client's bytes
        // still unread resets the connection on Windows, and the reset
        // reaches the client before the message it was sent, so the client
        // would report the reset and not this message.
        let mut rest = Vec::new();
        drop(stream.read_to_end(&mut rest).await);
    });
    let target = client::account_target(
        network,
        client::Leg::ip(addr, None),
        node.bundle(super::network()).unwrap(),
        Some(&key_file),
    )
    .unwrap();
    let wallet = client::WalletChannel::new(
        tokio::runtime::Handle::current(),
        target,
        Duration::from_secs(5),
    );
    for _ in 0..2 {
        assert!(matches!(
            wallet.post(body.to_vec()).await,
            Err(client::ChannelFault::NotTheDaemon { .. })
        ));
    }
    answer.await.unwrap();
    served.stop.send_replace(true);
    served.serving.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wallet_and_console_receive_the_grants_enrolled_on_the_daemon() {
    use shekyl_rpc_grants::Preset;
    let served = Served::start(false).await;
    let key = StaticKeypair::generate().unwrap();
    let fingerprint = *key.public().fingerprint().as_bytes();
    served.enroll(&key, &[CeilingWord::Wallet]);
    let target = client::ChannelTarget::new(
        super::network(),
        served.bundle(),
        key,
        client::Leg::ip(served.addr, None),
    );
    let connect_console = || {
        let target = target.clone();
        std::thread::spawn(move || {
            client::ChannelDaemon::connect_enrolled(&target, Duration::from_secs(5))
                .unwrap()
                .granted()
        })
        .join()
        .unwrap()
    };
    assert_eq!(connect_console(), Preset::Wallet.grants());

    let wallet = client::WalletChannel::new(
        tokio::runtime::Handle::current(),
        target.clone(),
        Duration::from_secs(5),
    );
    let mine_stop = br#"{"jsonrpc":"2.0","id":1,"method":"mine_stop","params":{}}"#;
    let reply = wallet.post(mine_stop.to_vec()).await.unwrap();
    assert_eq!(
        code(&serde_json::from_slice(&reply).unwrap()),
        Some("grant.outside")
    );

    served
        .channel
        .client_set(HOST, fingerprint, &[CeilingWord::Admin])
        .unwrap();
    assert_eq!(connect_console(), Preset::Admin.grants());
    let reply = wallet.post(mine_stop.to_vec()).await.unwrap();
    assert_eq!(
        code(&serde_json::from_slice(&reply).unwrap()),
        Some("grant.outside"),
        "a raise applies on the next connection"
    );

    let wallet = client::WalletChannel::new(
        tokio::runtime::Handle::current(),
        target,
        Duration::from_secs(5),
    );
    let reply = wallet.post(mine_stop.to_vec()).await.unwrap();
    assert_eq!(
        code(&serde_json::from_slice(&reply).unwrap()),
        Some("daemon.unready")
    );

    served.stop.send_replace(true);
    served.serving.await.unwrap().unwrap();
}

/// **Connecting again moves every clone of a wallet's channel, and takes up
/// what the operator changed.** A program hands one channel to all its
/// readers by clone, so a revocation stops the pool for every one of them.
/// Connecting again before the operator acts is refused as a revocation
/// still, not as a key never enrolled. Once the operator enrolls the key
/// again with a raised ceiling, a reopen on one clone moves the others: a
/// clone made before it is admitted again and holds the raised grant. A
/// persona read's channel ([`client::WalletChannel::bounded`]) meets the
/// revocation, dials nothing, and after the reopen reads under the raised
/// grant (RT-W12). Red edits: make `reopen` keep the old pool; in
/// `Pool::renew`, forget that a session was held (the second refusal is
/// `NotEnrolled`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reopen_moves_every_clone_and_takes_up_the_operators_change() {
    use shekyl_rpc_grants::Preset;
    let served = Served::start(false).await;
    let key = StaticKeypair::generate().unwrap();
    let fingerprint = *key.public().fingerprint().as_bytes();
    served.enroll(&key, &[CeilingWord::Wallet]);
    let target = client::ChannelTarget::new(
        super::network(),
        served.bundle(),
        key,
        client::Leg::ip(served.addr, None),
    );
    let mine_stop = br#"{"jsonrpc":"2.0","id":1,"method":"mine_stop","params":{}}"#;
    let version = br#"{"jsonrpc":"2.0","id":1,"method":"version","params":{}}"#;

    let wallet = client::WalletChannel::new(
        tokio::runtime::Handle::current(),
        target,
        Duration::from_secs(5),
    );
    let engine = wallet.clone();
    // A persona read's channel, re-bounded from the wallet's (RT-W12).
    let reader = wallet.bounded(Duration::from_secs(10));
    let reply = engine.post(version.to_vec()).await.unwrap();
    assert_eq!(
        code(&serde_json::from_slice(&reply).unwrap()),
        Some("daemon.unready"),
        "the subject: the clone is admitted"
    );
    assert_eq!(
        wallet.granted().map(|(_, g)| g),
        Some(Preset::Wallet.grants())
    );

    served.channel.client_remove(HOST, fingerprint).unwrap();
    let revoked = client::ChannelFault::Revoked {
        network: super::network(),
        fingerprint,
    };
    assert_eq!(engine.post(version.to_vec()).await.unwrap_err(), revoked);
    assert_eq!(
        wallet.post(version.to_vec()).await.unwrap_err(),
        revoked,
        "one pool: the revocation stopped it for every clone"
    );
    assert_eq!(
        reader.post(version.to_vec()).await.unwrap_err(),
        revoked,
        "a persona read meets the wallet's revocation"
    );
    assert_eq!(
        served.channel.server.sessions.open(&fingerprint),
        0,
        "and dials nothing"
    );
    wallet.reopen();
    assert_eq!(
        engine.post(version.to_vec()).await.unwrap_err(),
        revoked,
        "connecting again before the operator acts: still said as revoked"
    );

    served
        .channel
        .client_add(
            HOST,
            super::Enroller::Host,
            fingerprint,
            &[CeilingWord::Admin],
        )
        .expect("enrolled again");
    assert_eq!(
        engine.post(version.to_vec()).await.unwrap_err(),
        revoked,
        "a stopped pool dials no more on its own"
    );

    wallet.reopen();
    let reply = engine.post(mine_stop.to_vec()).await.unwrap();
    assert_eq!(
        code(&serde_json::from_slice(&reply).unwrap()),
        Some("daemon.unready"),
        "the clone made before the reopen is admitted with the raised grant"
    );
    assert_eq!(
        engine.granted().map(|(_, g)| g),
        Some(Preset::Admin.grants())
    );
    let reply = reader.post(mine_stop.to_vec()).await.unwrap();
    assert_eq!(
        code(&serde_json::from_slice(&reply).unwrap()),
        Some("daemon.unready"),
        "a persona read after the reopen reads under the raised grant"
    );

    served.stop.send_replace(true);
    served.serving.await.unwrap().unwrap();
}

/// **A persona read waits on the wallet's pool** (RT-W12). Every session
/// the key may hold is lent from the wallet's channel. A read on a channel
/// re-bounded from it ([`client::WalletChannel::bounded`]) waits for a place
/// rather than dial past the node's cap, and is served once one comes back;
/// the node never counts more than the cap for the key. Red edit: in
/// `WalletChannel::bounded`, build a new pool to the same target, and the
/// read dials a fifth session, which the node refuses.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_persona_read_waits_on_the_wallets_pool() {
    let served = Served::start(false).await;
    let key = StaticKeypair::generate().unwrap();
    let fingerprint = *key.public().fingerprint().as_bytes();
    served.enroll(&key, &[CeilingWord::Wallet]);
    let target = client::ChannelTarget::new(
        super::network(),
        served.bundle(),
        key,
        client::Leg::ip(served.addr, None),
    );
    let version = br#"{"jsonrpc":"2.0","id":1,"method":"version","params":{}}"#;
    let wallet = client::WalletChannel::new(
        tokio::runtime::Handle::current(),
        target,
        Duration::from_secs(5),
    );
    let reader = wallet.bounded(Duration::from_secs(10));

    let mut held = Vec::new();
    for _ in 0..shekyl_rpc_channel::SESSIONS_PER_CLIENT {
        held.push(super::pool::admitted_lend(std::sync::Arc::clone(wallet.pool())).await);
    }
    let cap = shekyl_rpc_channel::SESSIONS_PER_CLIENT;
    assert_eq!(
        served.channel.server.sessions.open(&fingerprint),
        cap,
        "the subject"
    );

    let mut read = Box::pin(reader.post(version.to_vec()));
    assert!(
        tokio::time::timeout(Duration::from_millis(500), &mut read)
            .await
            .is_err(),
        "the read waits for a place"
    );
    assert_eq!(served.channel.server.sessions.open(&fingerprint), cap);
    // A wallet call ends and gives its session back.
    wallet.pool().give_back(held.pop().expect("a held session"));
    let reply = read
        .await
        .expect("served from the wallet's pool, not refused");
    assert_eq!(
        code(&serde_json::from_slice(&reply).unwrap()),
        Some("daemon.unready")
    );
    assert_eq!(
        served.channel.server.sessions.open(&fingerprint),
        cap,
        "the read took the session given back, and dialed none"
    );

    drop(held);
    served.stop.send_replace(true);
    served.serving.await.unwrap().unwrap();
}

/// **A wallet's channel closes its extra sessions once they idle past
/// `EXTRA_SESSION_IDLE`, and keeps one** (`RPC_CHANNEL.md` §8). Its pool
/// is the node's sessions per key for this account, shared with every
/// other program of it, so extras held after a burst would refuse them at
/// the cap until the node's own idle, an hour later. An unused channel
/// dials nothing. Four calls at once open four sessions; after the idle
/// limit the node holds one, and the kept session still answers. After
/// "Connect again" the kept session, of the old grant, is closed too, and
/// the next call opens one under the new grant. Real time: about 35 s. Red
/// edits: in `Pool::new`, do not spawn the upkeep; in `take_expired`, keep
/// a stale kept session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wallet_channel_closes_its_idle_extras_and_keeps_one() {
    use std::time::Instant;
    let served = Served::start(false).await;
    let key = StaticKeypair::generate().unwrap();
    let fingerprint = *key.public().fingerprint().as_bytes();
    served.enroll(&key, &[CeilingWord::Wallet]);
    let target = client::ChannelTarget::new(
        super::network(),
        served.bundle(),
        key,
        client::Leg::ip(served.addr, None),
    );
    let version = br#"{"jsonrpc":"2.0","id":1,"method":"version","params":{}}"#;
    let open_comes_to = |want: usize, within: Duration| {
        let sessions = std::sync::Arc::clone(&served.channel.server.sessions);
        async move {
            let deadline = Instant::now() + within;
            while sessions.open(&fingerprint) != want {
                assert!(
                    Instant::now() < deadline,
                    "the node holds {} sessions, not {want}",
                    sessions.open(&fingerprint)
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    };

    let wallet = client::WalletChannel::new(
        tokio::runtime::Handle::current(),
        target,
        Duration::from_secs(5),
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        served.channel.server.sessions.open(&fingerprint),
        0,
        "an unused channel dials nothing"
    );

    let (a, b, c, d) = tokio::join!(
        wallet.post(version.to_vec()),
        wallet.post(version.to_vec()),
        wallet.post(version.to_vec()),
        wallet.post(version.to_vec()),
    );
    for reply in [a, b, c, d] {
        reply.expect("an answer");
    }
    open_comes_to(
        shekyl_rpc_channel::SESSIONS_PER_CLIENT,
        Duration::from_secs(5),
    )
    .await;

    tokio::time::sleep(client::EXTRA_SESSION_IDLE).await;
    open_comes_to(1, Duration::from_secs(10)).await;
    wallet
        .post(version.to_vec())
        .await
        .expect("the kept session answers");
    open_comes_to(1, Duration::from_secs(1)).await;

    // Connecting again: the kept session is of the old grant, never lent
    // again, so the upkeep closes it rather than keep it beside the new one.
    served
        .channel
        .client_set(HOST, fingerprint, &[CeilingWord::Admin])
        .expect("raised");
    wallet.reopen();
    open_comes_to(0, Duration::from_secs(5)).await;
    wallet
        .post(version.to_vec())
        .await
        .expect("a session under the new grant");
    assert_eq!(
        wallet.granted().map(|(_, granted)| granted),
        Some(shekyl_rpc_grants::Preset::Admin.grants())
    );
    open_comes_to(1, Duration::from_secs(1)).await;

    served.stop.send_replace(true);
    served.serving.await.unwrap().unwrap();
}

/// The wallet's channel to a node whose every reply states `stated`
/// bytes and sends `{}`.
async fn stating_node(stated: usize) -> (Served, shekyl_rpc_transport::DaemonTransport) {
    let served = Served::start_with(
        false,
        shekyl_rpc_channel::deadline::HANDSHAKE_DEADLINE,
        super::stating(stated),
    )
    .await;
    let key = StaticKeypair::generate().unwrap();
    served.enroll(&key, &[CeilingWord::Wallet]);
    let target = client::ChannelTarget::new(
        super::network(),
        served.bundle(),
        key,
        client::Leg::ip(served.addr, None),
    );
    let wallet = client::WalletChannel::new(
        tokio::runtime::Handle::current(),
        target,
        Duration::from_secs(5),
    );
    (
        served,
        shekyl_rpc_transport::DaemonTransport::Channel(wallet),
    )
}

/// A node whose answer to `version`, the session's own first record, is
/// `len` spaces, its true length; every other call is answered as usual.
fn padding_version(len: usize) -> impl FnOnce(axum::Router) -> axum::Router {
    move |router| {
        router.layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| async move {
                let (parts, body) = request.into_parts();
                let body = axum::body::to_bytes(body, 1 << 16)
                    .await
                    .expect("a request");
                let method = serde_json::from_slice::<Value>(&body)
                    .ok()
                    .and_then(|call| call["method"].as_str().map(str::to_owned));
                if method.as_deref() != Some("version") {
                    let request = axum::extract::Request::from_parts(parts, body.into());
                    return next.run(request).await;
                }
                axum::response::Response::builder()
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(" ".repeat(len)))
                    .expect("a response")
            },
        ))
    }
}

/// **The session's own `version` is read under the bound any answer to it
/// has**, its largest refusal included (Rick, 2026-12-26: no read without
/// a bound). A node whose answer runs one byte past it fails the caller's
/// call as a reply past that bound, before the call is sent; the session
/// is dropped. Red edit: in `Session::confirm`, read the answer with
/// `self.post(body, within)`, and the padding is read whole, the session
/// confirmed, and the call answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_session_s_own_version_is_read_under_its_bound() {
    use shekyl_rpc_client::{ReplyBound, Rpc, RpcError};
    let bound = ReplyBound::of::<shekyl_rpc_types::wire::Version>().expect("version's bound");
    let served = Served::start_with(
        false,
        shekyl_rpc_channel::deadline::HANDSHAKE_DEADLINE,
        padding_version(bound.get() + 1),
    )
    .await;
    let key = StaticKeypair::generate().unwrap();
    served.enroll(&key, &[CeilingWord::Wallet]);
    let target = client::ChannelTarget::new(
        super::network(),
        served.bundle(),
        key,
        client::Leg::ip(served.addr, None),
    );
    let wallet = client::WalletChannel::new(
        tokio::runtime::Handle::current(),
        target,
        Duration::from_secs(5),
    );
    let transport = shekyl_rpc_transport::DaemonTransport::Channel(wallet);
    let refused = transport.post(super::cut_call()).await;
    assert!(
        matches!(&refused, Err(RpcError::ReplyPastBound(past)) if *past == bound),
        "{refused:?}"
    );
    served.stop.send_replace(true);
    served.serving.await.unwrap().unwrap();
}

/// The control for the cut reply: the same node, stating the two bytes it
/// sends, is answered with them, so the cut reply's bytes do reach the
/// client and its refusal is the length's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_node_stating_its_true_length_is_answered() {
    use shekyl_rpc_client::{ReplyBound, Rpc};
    let (served, transport) = stating_node(2).await;
    assert_eq!(transport.post(super::cut_call()).await.unwrap(), b"{}");
    let bounded = transport
        .post_bounded(super::cut_call(), ReplyBound::bytes(1024))
        .await;
    assert_eq!(bounded.unwrap(), b"{}");
    served.stop.send_replace(true);
    served.serving.await.unwrap().unwrap();
}

/// **A reply cut short of its `Content-Length` is refused on the
/// channel**, read whole or under a bound, and not as a reply past its
/// bound: the node stated 100 bytes, sent two and ended
/// (`the_same_node_stating_its_true_length_is_answered` is the control).
/// Red edit: in `Session::exchange`, read a body that fails to collect as
/// empty (`unwrap_or_default`) in both arms, and the cut reply is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reply_cut_short_is_refused_on_the_channel() {
    use shekyl_rpc_client::{ReplyBound, Rpc, RpcError};
    let (served, transport) = stating_node(100).await;

    let whole = transport.post(super::cut_call()).await;
    assert!(whole.is_err(), "{whole:?}");
    let bounded = transport
        .post_bounded(super::cut_call(), ReplyBound::bytes(1024))
        .await;
    assert!(
        matches!(&bounded, Err(e) if !matches!(e, RpcError::ReplyPastBound(_))),
        "{bounded:?}"
    );

    served.stop.send_replace(true);
    served.serving.await.unwrap().unwrap();
}

/// **A reply past its bound drops the session that carried it** (rule 44).
/// A call read under a bound shorter than the node's reply is refused as a
/// daemon breaking the protocol. That session may still owe the rest of
/// the body, so the pool drops it rather than park it: every place comes
/// free, and the next call is answered on a session of its own. Red edit:
/// in `Pool::post_within`, give an over-bound session back
/// (`self.give_back(lent)`), and its place stays held.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reply_past_its_bound_drops_its_session() {
    use shekyl_rpc_client::{ReplyBound, Rpc, RpcError};
    let served = Served::start(false).await;
    let key = StaticKeypair::generate().unwrap();
    served.enroll(&key, &[CeilingWord::Wallet]);
    let target = client::ChannelTarget::new(
        super::network(),
        served.bundle(),
        key,
        client::Leg::ip(served.addr, None),
    );
    let version = br#"{"jsonrpc":"2.0","id":1,"method":"version","params":{}}"#;
    let wallet = client::WalletChannel::new(
        tokio::runtime::Handle::current(),
        target,
        Duration::from_secs(5),
    );
    let transport = shekyl_rpc_transport::DaemonTransport::Channel(wallet.clone());

    let refused = transport
        .post_bounded(version.to_vec(), ReplyBound::bytes(8))
        .await
        .unwrap_err();
    assert!(
        matches!(&refused, RpcError::ReplyPastBound(_)),
        "the subject: the reply passed its bound: {refused:?}"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while wallet.pool().free_places() < shekyl_rpc_channel::SESSIONS_PER_CLIENT {
        assert!(
            Instant::now() < deadline,
            "the over-bound session still holds its place"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let reply = transport.post(version.to_vec()).await.unwrap();
    assert_eq!(
        code(&serde_json::from_slice(&reply).unwrap()),
        Some("daemon.unready"),
        "the next call is answered"
    );

    served.stop.send_replace(true);
    served.serving.await.unwrap().unwrap();
}
