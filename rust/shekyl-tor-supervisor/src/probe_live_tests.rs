// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The probe against a real Tor (`TOR_SUPERVISOR.md` §4.5; the probe
//! brief's tests 6 to 8).
//!
//! A stand-in at the onion's forward target plays this node's inbound
//! handshake: the probe's request arriving there is the nonce arriving.
//! The C++ handshake that recognises the nonce is not in a cargo test; the
//! dialer's take and the FFI's code are pinned by their own tests, and §7
//! runs the whole path on the daemon. These tests pin what only a real Tor
//! can: the dial with its own pair reaches the onion on a circuit of its
//! own, a respawn into the kept directory republishes the same onion and
//! is reachable again, and a deleted onion is missed and restored by the
//! republish, which must delete before it adds.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use shekyl_socks::Proxy;
use shekyl_tor_control_client::control::{
    Command, DescriptorKey, EventReceiver, EventSink, RoundMark, ServiceId, TorEvent, UploadRounds,
};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Notify};
use tokio::time::Instant;

use shekyl_tor_control_client::binary::TorBinary;
use shekyl_tor_control_client::control::{AddOnionReplyError, SocksTimeout};

use crate::ephemeral::tests::wait_for_the_network;
use crate::probe::{probe_own_onion, ProbeDial};
use crate::test_support::launch_binary;
use crate::{
    ClaimedRoot, DaemonTorConfig, DaemonTorControl, DaemonTorPublishError, InstanceRoot,
    IsolationPair, OnionPow,
};
use shekyl_tor_control_client::onion_identity::OnionIdentity;

/// The onion's virtual port in these tests.
const VIRTUAL_PORT: u16 = 11021;
/// The probe's bound (`TSR-M2`), as the supervisor's core holds it.
const PROBE_WITHIN: Duration = Duration::from_secs(60);
/// The supervisor's shortest delay after a round's first upload (§10).
const PROBE_AFTER: Duration = Duration::from_secs(15);
/// How long a test waits for a round's first upload. Not a daemon bound.
const ROUND_HANG: Duration = Duration::from_secs(300);
/// The supervisor's wait for a round after its first upload, read from its
/// policy: one number for the daemon and this test.
fn round_wait() -> Duration {
    shekyl_tor_control_client::supervisor::Policy::provisional().round_wait
}

/// The forward target: an accepted stream whose first bytes are the probe's
/// request is the probe arriving. It is reported, then held until the test
/// releases it, so the stream can be seen on its circuit; then it is closed,
/// as this node's handshake drops its own probe. Any other stream is held
/// open (a peer dial's stand-in) until the test ends.
struct StandIn {
    at: SocketAddr,
    arrivals: mpsc::UnboundedReceiver<Instant>,
    release: std::sync::Arc<Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl StandIn {
    async fn bind(request: Vec<u8>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let at = listener.local_addr().expect("addr");
        let (tx, arrivals) = mpsc::unbounded_channel();
        let release = std::sync::Arc::new(Notify::new());
        let held = std::sync::Arc::clone(&release);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let request = request.clone();
                let tx = tx.clone();
                let held = std::sync::Arc::clone(&held);
                tokio::spawn(async move {
                    let mut first = vec![0u8; request.len()];
                    if stream.read_exact(&mut first).await.is_err() {
                        return;
                    }
                    if first == request {
                        let _sent = tx.send(Instant::now());
                        held.notified().await;
                        drop(stream);
                    } else {
                        let mut sink = [0u8; 64];
                        while matches!(stream.read(&mut sink).await, Ok(n) if n > 0) {}
                    }
                });
            }
        });
        Self {
            at,
            arrivals,
            release,
            task,
        }
    }
}

impl Drop for StandIn {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A probe request carrying fresh random bytes, as a nonce does.
fn request() -> Vec<u8> {
    let mut bytes = b"probe ".to_vec();
    let mut nonce = [0u8; 32];
    getrandom::getrandom(&mut nonce).expect("entropy");
    bytes.extend_from_slice(&nonce);
    bytes
}

fn subscribed_config(
    binary: TorBinary,
    root: Arc<ClaimedRoot>,
    events: EventSink,
) -> DaemonTorConfig {
    DaemonTorConfig {
        tor_binary: binary,
        dirs: crate::DataDirs::PerBoot,
        root,
        events,
        reply_deadline: Duration::from_secs(30),
        socks_timeout: SocksTimeout::TorDefault,
        guard_state: None,
        listener: shekyl_tor_control_client::control::ServingListener::none(),
    }
}

/// `dir`, made owner-only and claimed as an instance's root.
fn claimed(dir: &std::path::Path) -> Arc<ClaimedRoot> {
    crate::root::owner_only(dir);
    Arc::new(InstanceRoot::at(dir).claim().expect("the root is claimed"))
}

async fn subscribe(boot: &DaemonTorControl) {
    let reply = boot
        .ask(Command::supervisor_events())
        .await
        .expect("SETEVENTS");
    assert_eq!(reply.status(), 250);
}

/// Wait as the supervisor does for `service`'s next rounds (Rick,
/// 2026-10-29 and 2026-11-15): until every round that began has ended and
/// one had an upload that succeeded, or [`round_wait`] after the first
/// upload, and in either case not before every round still open is
/// [`round_wait`] old. Each of the service's descriptors has its own rounds
/// (`UploadRounds`), and the one that ends first may be the descriptor
/// clients do not ask for: a probe sent then can miss. A round with no
/// first upload in [`ROUND_HANG`] fails the test, naming the round.
async fn round_uploaded(received: &mut EventReceiver, service: &ServiceId, which: &str) {
    let mut rounds = UploadRounds::new(service.clone());
    let hang = Instant::now() + ROUND_HANG;
    let dropped_before = received.dropped();
    let mut wait_until: Option<Instant> = None;
    let mut open: Vec<(DescriptorKey, Instant)> = Vec::new();
    let mut succeeded = false;
    loop {
        // Not before every round still open is `round_wait` old.
        let settled = open.iter().map(|(_, at)| *at + round_wait()).max();
        let until = wait_until.map_or(hang, |at| at.max(settled.unwrap_or(at)).min(hang));
        let Ok(reply) = tokio::time::timeout_at(until, received.recv()).await else {
            assert!(
                wait_until.is_some(),
                "the {which} round's first upload in time (events dropped meanwhile: {})",
                received.dropped() - dropped_before
            );
            return;
        };
        let reply = reply.expect("the sink is open");
        let Some(TorEvent::HsDesc(desc)) = shekyl_tor_control_client::control::parse_event(&reply)
        else {
            continue;
        };
        for mark in rounds.observe(&desc) {
            match mark {
                RoundMark::Started { descriptor } => open.push((descriptor, Instant::now())),
                RoundMark::FirstUploaded { .. } if wait_until.is_none() => {
                    wait_until = Some(Instant::now() + round_wait());
                }
                RoundMark::Ended {
                    descriptor,
                    uploaded,
                    ..
                } => {
                    open.retain(|(key, _)| *key != descriptor);
                    succeeded |= uploaded > 0;
                }
                RoundMark::Forgotten { descriptor } => {
                    open.retain(|(key, _)| *key != descriptor);
                }
                RoundMark::FirstUploaded { .. } => {}
            }
        }
        if succeeded && open.is_empty() {
            return;
        }
    }
}

/// Read every event the sink holds, so a round's `HS_DESC` events find room.
/// The sink keeps 256 and drops what arrives past them; a test that has not
/// read it through a bootstrap would lose the round it then waits for. The
/// driver reads it continuously.
fn drain(received: &mut EventReceiver) {
    while received.try_recv().is_ok() {}
}

/// Probe `service` through `proxy` and wait up to the bound for the
/// stand-in to see the request. `Some(latency)` when it arrived.
async fn probe_once(
    proxy: &Proxy,
    service: &ServiceId,
    stand_in: &mut StandIn,
    request: &[u8],
) -> (Option<Duration>, Option<ProbeDial>) {
    let started = Instant::now();
    let dial = probe_own_onion(proxy, service, VIRTUAL_PORT, request);
    tokio::pin!(dial);
    let bound = started + PROBE_WITHIN;
    tokio::select! {
        arrived = tokio::time::timeout_at(bound, stand_in.arrivals.recv()) => {
            match arrived {
                Ok(Some(at)) => (Some(at.duration_since(started)), None),
                _ => (None, None),
            }
        }
        ended = &mut dial => {
            // The dial ended before an arrival: it can only have failed.
            let late = tokio::time::timeout_at(bound, stand_in.arrivals.recv()).await;
            (late.ok().flatten().map(|at| at.duration_since(started)), Some(ended))
        }
    }
}

/// The republishes a test allows (Rick, 2026-10-29: one or none once the
/// probe waits for the round's end and refetches before its second try;
/// needing more is a finding).
const REMEDY_REPUBLISHES: u32 = 1;

/// Probe `service` as the supervisor does (`TOR_SUPERVISOR.md` §4.5): the
/// probe, and on a miss `HSFETCH` of the onion and one more probe after a
/// fresh delay; two misses in a row republish, and the next round's probe
/// starts again. Returns how many republishes it took and the arriving
/// probe's latency, with the stand-in still holding the probe's stream.
/// Each probe is preceded by the supervisor's shortest delay.
#[allow(clippy::too_many_arguments)]
async fn reachable(
    boot: &DaemonTorControl,
    received: &mut EventReceiver,
    identity: &OnionIdentity,
    service: &ServiceId,
    pair: &IsolationPair,
    stand_in: &mut StandIn,
    request: &[u8],
) -> (u32, Duration) {
    let mut misses = Vec::new();
    for republishes in 0..=REMEDY_REPUBLISHES {
        for second in [false, true] {
            if second {
                let fetched = boot
                    .ask(Command::HsFetch(service.clone()))
                    .await
                    .expect("HSFETCH");
                assert_eq!(fetched.status(), 250, "Tor takes the refetch");
            }
            tokio::time::sleep(PROBE_AFTER).await;
            let (arrived, ended) =
                probe_once(&proxy_for(boot, pair), service, stand_in, request).await;
            if let Some(latency) = arrived {
                return (republishes, latency);
            }
            misses.push((republishes, second, ended));
        }
        if republishes == REMEDY_REPUBLISHES {
            break;
        }
        drain(received);
        let again = boot
            .republish(identity, VIRTUAL_PORT, stand_in.at, 8, OnionPow::Enabled)
            .await
            .expect("the remedy's republish");
        assert_eq!(&again, service, "the held identity is the same onion");
        round_uploaded(received, service, "remedy's republish").await;
    }
    panic!(
        "not reachable within {REMEDY_REPUBLISHES} republish of the remedy \
         (republishes, after the refetch, how the dial ended): {misses:?}"
    );
}

/// The client rendezvous circuits Tor holds to `service`, each with whether
/// it carries a SOCKS username (`GETINFO circuit-status`; Tor names the
/// isolation pair a circuit was built for as `SOCKS_USERNAME=`).
async fn client_rendezvous(boot: &DaemonTorControl, service: &ServiceId) -> Vec<bool> {
    let reply = boot
        .ask(Command::GetInfo(vec!["circuit-status".to_owned()]))
        .await
        .expect("GETINFO circuit-status");
    let query = format!("REND_QUERY={}", service.as_str());
    reply
        .lines()
        .iter()
        .filter(|line| line.contains("PURPOSE=HS_CLIENT_REND") && line.contains(&query))
        .map(|line| line.contains("SOCKS_USERNAME="))
        .collect()
}

fn proxy_for(boot: &DaemonTorControl, pair: &IsolationPair) -> Proxy {
    Proxy::authenticated_shared(boot.socks_addr(), std::sync::Arc::clone(pair.shared()))
}

/// **Test 6.** A cold start publishes, and a probe arrives inside its bound
/// within the remedy ([`reachable`]). The probe's rendezvous circuit carries its
/// SOCKS username: Tor built it for the probe's pair, and a peer dial,
/// which offers no authentication, cannot join it (`IsolateSOCKSAuth`).
#[tokio::test]
#[ignore = "requires a Tor binary via SHEKYL_TEST_TOR_BINARY (bootstraps, publishes, network)"]
async fn a_cold_start_is_reachable_and_the_probe_is_on_its_own_circuit() {
    let binary = launch_binary();
    let parent = tempfile::tempdir().expect("tempdir");
    let root = claimed(parent.path());
    let (events, mut received) = EventSink::bounded();
    let mut boot = DaemonTorControl::launch(subscribed_config(binary, Arc::clone(&root), events))
        .await
        .expect("start");
    subscribe(&boot).await;
    wait_for_the_network(&mut boot).await;

    let probe_request = request();
    let mut stand_in = StandIn::bind(probe_request.clone()).await;
    let identity = DaemonTorControl::mint_identity().expect("identity");
    // A fresh Tor holds no service: the delete's 552 is not a failure.
    drain(&mut received);
    let service = boot
        .republish(&identity, VIRTUAL_PORT, stand_in.at, 8, OnionPow::Enabled)
        .await
        .expect("publish");
    round_uploaded(&mut received, &service, "first publish").await;

    let pair = IsolationPair::mint().expect("pair");
    let (_republishes, latency) = reachable(
        &boot,
        &mut received,
        &identity,
        &service,
        &pair,
        &mut stand_in,
        &probe_request,
    )
    .await;
    // The stand-in still holds the probe's stream: its circuit is up.
    let circuits = client_rendezvous(&boot, &service).await;
    stand_in.release.notify_waiters();
    assert!(
        !circuits.is_empty() && circuits.iter().all(|named| *named),
        "the probe's rendezvous carries its pair, so no unauthenticated peer dial shares it: {circuits:?}"
    );
    assert!(latency < PROBE_WITHIN);
    boot.shutdown().await;
}

/// **Test 7.** A Tor killed and respawned into its kept directory
/// republishes the same onion from the held identity, and is reachable again
/// within the remedy.
#[tokio::test]
#[ignore = "requires a Tor binary via SHEKYL_TEST_TOR_BINARY (bootstraps twice, network)"]
async fn a_respawn_republishes_the_same_onion_and_is_reachable_again() {
    let binary = launch_binary();
    let parent = tempfile::tempdir().expect("tempdir");
    let root = claimed(parent.path());
    let (events, mut received) = EventSink::bounded();
    let mut boot = DaemonTorControl::spawn_keeping(
        subscribed_config(binary.clone(), Arc::clone(&root), events.clone()),
        tokio::time::sleep(Duration::from_secs(30)),
    )
    .await
    .unwrap_or_else(|_| panic!("start"));
    subscribe(&boot).await;
    wait_for_the_network(&mut boot).await;

    let probe_request = request();
    let mut stand_in = StandIn::bind(probe_request.clone()).await;
    let identity = DaemonTorControl::mint_identity().expect("identity");
    let pair = IsolationPair::mint().expect("pair");
    drain(&mut received);
    let first = boot
        .republish(&identity, VIRTUAL_PORT, stand_in.at, 8, OnionPow::Enabled)
        .await
        .expect("publish");
    round_uploaded(&mut received, &first, "first Tor's").await;
    reachable(
        &boot,
        &mut received,
        &identity,
        &first,
        &pair,
        &mut stand_in,
        &probe_request,
    )
    .await;
    stand_in.release.notify_waiters();

    // Kill Tor, as a crash does, and respawn into the kept directory.
    let death = tokio::spawn(boot.death());
    assert!(
        shekyl_tor_control_client::outside_kill::kill_tor_named_by(parent.path()),
        "the tor under this parent was found and killed"
    );
    tokio::time::timeout(Duration::from_secs(30), death)
        .await
        .expect("the death is heard")
        .expect("watcher");
    let kept = boot.stop_for_respawn().await;
    // A crash writes nothing back: the previous cache stays (`TSR-Q8`), and
    // only a clean reap of a Tor that bootstrapped is due.
    assert!(
        matches!(kept.saved.cache, crate::CacheSave::NotDue),
        "a crashed Tor's cache is not written back: {:?}",
        kept.saved.cache
    );
    let mut boot = DaemonTorControl::spawn_into(
        kept.directory,
        crate::ProcessLaunch {
            tor_binary: binary,
            events,
            reply_deadline: Duration::from_secs(30),
            socks_timeout: SocksTimeout::TorDefault,
            guard_state: None,
            listener: shekyl_tor_control_client::control::ServingListener::none(),
        },
        tokio::time::sleep(Duration::from_secs(30)),
    )
    .await
    .unwrap_or_else(|_| panic!("respawn"));
    subscribe(&boot).await;
    wait_for_the_network(&mut boot).await;

    let request_again = request();
    let mut stand_in = StandIn::bind(request_again.clone()).await;
    drain(&mut received);
    let second = boot
        .republish(&identity, VIRTUAL_PORT, stand_in.at, 8, OnionPow::Enabled)
        .await
        .expect("republish after the respawn");
    assert_eq!(second, first, "the held identity is the same onion");
    round_uploaded(&mut received, &second, "respawned Tor's").await;
    reachable(
        &boot,
        &mut received,
        &identity,
        &second,
        &pair,
        &mut stand_in,
        &request_again,
    )
    .await;
    stand_in.release.notify_waiters();
    boot.shutdown().await;
}

/// **Test 8.** An `ADD_ONION` for a service Tor still holds is refused
/// (550): the reason the republish deletes first. An onion deleted from
/// under the supervisor is missed by the next probe; the republish (whose
/// delete now finds nothing) restores it, reachable within the remedy's
/// rounds. The brief named a second control connection for the delete;
/// the managed Tor has none (its one controller is the inherited owning
/// socket), so the delete goes over that connection, which is the same
/// effect on Tor.
#[tokio::test]
#[ignore = "requires a Tor binary via SHEKYL_TEST_TOR_BINARY (bootstraps, publishes three times, network)"]
async fn a_deleted_onion_is_missed_and_the_republish_restores_it() {
    let binary = launch_binary();
    let parent = tempfile::tempdir().expect("tempdir");
    let root = claimed(parent.path());
    let (events, mut received) = EventSink::bounded();
    let mut boot = DaemonTorControl::launch(subscribed_config(binary, Arc::clone(&root), events))
        .await
        .expect("start");
    subscribe(&boot).await;
    wait_for_the_network(&mut boot).await;

    let probe_request = request();
    let mut stand_in = StandIn::bind(probe_request.clone()).await;
    let identity = DaemonTorControl::mint_identity().expect("identity");
    let pair = IsolationPair::mint().expect("pair");
    drain(&mut received);
    let service = boot
        .publish(&identity, VIRTUAL_PORT, stand_in.at, 8, OnionPow::Enabled)
        .await
        .expect("publish");
    match boot
        .publish(&identity, VIRTUAL_PORT, stand_in.at, 8, OnionPow::Enabled)
        .await
    {
        Err(DaemonTorPublishError::Publish(AddOnionReplyError::Rejected { status: 550 })) => {}
        other => panic!("a second ADD_ONION for a held service is a collision, got {other:?}"),
    }
    round_uploaded(&mut received, &service, "first publish").await;

    let deleted = boot
        .ask(Command::DelOnion(service.clone()))
        .await
        .expect("DEL_ONION");
    assert_eq!(deleted.status(), 250);
    tokio::time::sleep(PROBE_AFTER).await;
    let (arrived, ended) = probe_once(
        &proxy_for(&boot, &pair),
        &service,
        &mut stand_in,
        &probe_request,
    )
    .await;
    assert!(
        arrived.is_none(),
        "a deleted onion is not reachable ({ended:?})"
    );

    drain(&mut received);
    let restored = boot
        .republish(&identity, VIRTUAL_PORT, stand_in.at, 8, OnionPow::Enabled)
        .await
        .expect("the republish restores it");
    assert_eq!(restored, service);
    round_uploaded(&mut received, &restored, "restored onion's").await;
    reachable(
        &boot,
        &mut received,
        &identity,
        &restored,
        &pair,
        &mut stand_in,
        &probe_request,
    )
    .await;
    stand_in.release.notify_waiters();
    boot.shutdown().await;
}
