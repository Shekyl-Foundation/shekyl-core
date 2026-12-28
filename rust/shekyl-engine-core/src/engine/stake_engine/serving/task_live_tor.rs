// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The persona's onion on a real Tor.
//!
//! Two runs, both ignored: a daemon and a persona, each on its own Tor,
//! which `tor-pin-verify` runs by its full name on its Unix entries; and
//! the floor-device falsifier that prints the persona's reachability for an
//! outside dialer. A third, a Tor restart that leaves the tip alone, is a
//! function here and a test in the regtest harness. The serving task's
//! in-process lifecycle stays
//! in the parent module, on an unpinnable binary.

#![cfg(test)]

use std::sync::Arc;
use std::time::Duration;

use shekyl_operator_alarm::{AlarmCondition, Arming, OperatorAlarms};

use super::super::spawn_serving_task;
use super::{claim, immediate, pinner, serving_identity, site, store_path};
#[cfg(unix)]
use super::{host_is_up, transport_alarm};

/// How long the persona's onion may take to read confirmed on real Tor: a
/// bootstrap, a publish, the probe's wait and its bound, and the directory
/// check. The daemon's own onion has the same budget in the regtest
/// harness. The two-process run is Unix: it names a Tor by its command line.
#[cfg(unix)]
const PERSONA_CONFIRM_LIMIT: Duration = Duration::from_secs(900);

/// How long each side is watched after the other's Tor is killed, to see
/// that it did not move.
#[cfg(unix)]
const UNDISTURBED_FOR: Duration = Duration::from_secs(60);

/// Whether the onion row is armed with nothing live: the persona's own
/// probe came back through its onion and the directories hold its
/// descriptor.
#[cfg(unix)]
fn onion_is_confirmed(alarms: &OperatorAlarms) -> bool {
    let row = alarms.board().condition(AlarmCondition::OnionReachability);
    row.arming() == Arming::Armed && row.live().is_none()
}

/// Whether the persona's Tor has not reached its network: no route is up,
/// and the instance names nothing but Tor's own word on its network. The
/// guard row is not checking for want of a route, and the transport row
/// is armed with nothing live, or with Tor's statement that it cannot
/// reach its network or a directory. That incident stays open when the
/// instance goes back to starting, so it reads the same then. A ready Tor
/// arms the guard row; any other fault, a cause this build does not know,
/// and an end are not the network, and read false.
#[cfg(unix)]
fn tor_has_not_reached_its_network(alarms: &OperatorAlarms) -> bool {
    use shekyl_operator_alarm::{DegradedCause, DisarmedReason, OperatorAlarm, TransportFault};
    let board = alarms.board();
    let transport = board.condition(AlarmCondition::TransportLiveness);
    let names_only_the_network = match transport_alarm(alarms) {
        None => true,
        Some(OperatorAlarm::TransportDegraded {
            cause: Some(DegradedCause::Named(fault)),
        }) => matches!(
            fault,
            TransportFault::OutboundBlocked | TransportFault::DirectoryUnreachable
        ),
        Some(_) => false,
    };
    transport.arming() == Arming::Armed
        && names_only_the_network
        && board.condition(AlarmCondition::VanguardIntegrity).arming()
            == Arming::Disarmed(DisarmedReason::TransportNotReady)
}

/// **[`tor_has_not_reached_its_network`] reads the board the posture
/// translator writes.** It holds the live runner's retry, so it is checked
/// here, against the translator itself, without a Tor. True while starting,
/// again once a route is lost (as after a kill), while Tor names its
/// network or a directory, and when it starts again with that incident
/// open. False once a route is up, for a launch failure even after it
/// starts again, for a cause this build does not know, and for an end.
/// Fails if the translator stops writing the board as this function reads
/// it, so a bootstrap timeout would not be retried, or if a fault that is
/// not the network would read as one and be retried.
#[cfg(unix)]
#[tokio::test]
async fn the_network_reading_follows_the_posture_translator() {
    use shekyl_operator_alarm::tor_posture::spawn_tor_posture_translator;
    use shekyl_operator_alarm::{InstanceFault, TransportFault};
    use shekyl_p_host::TorPosture;

    /// The translator runs on this test's one thread, so the pause lets it
    /// write the posture before the board is read; the loop then gives a
    /// change up to 5 s.
    async fn reads(alarms: &OperatorAlarms, expected: bool, after: &TorPosture) {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tor_has_not_reached_its_network(alarms) != expected {
            assert!(
                tokio::time::Instant::now() < deadline,
                "after {after:?} the reading should be {expected}: the board reads {:?}",
                alarms.board()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    let degraded = |fault| TorPosture::Degraded { cause: Some(fault) };
    let sequences = [
        vec![
            (TorPosture::Ready { warning: None }, false),
            (TorPosture::Starting, true),
        ],
        vec![
            (degraded(TransportFault::OutboundBlocked), true),
            (TorPosture::Starting, true),
            (TorPosture::Ready { warning: None }, false),
        ],
        vec![(degraded(TransportFault::DirectoryUnreachable), true)],
        vec![
            (degraded(TransportFault::LaunchFailed), false),
            (TorPosture::Starting, false),
        ],
        vec![(TorPosture::Degraded { cause: None }, false)],
        vec![(
            TorPosture::Ended {
                fault: InstanceFault::Internal,
            },
            false,
        )],
    ];
    for sequence in sequences {
        let alarms = Arc::new(OperatorAlarms::new());
        let (posture, watched) = tokio::sync::watch::channel(TorPosture::Starting);
        let translator =
            spawn_tor_posture_translator(watched, Arc::clone(&alarms), std::future::pending());
        reads(&alarms, true, &TorPosture::Starting).await;
        for (next, expected) in sequence {
            posture
                .send(next.clone())
                .expect("the translator is running");
            reads(&alarms, expected, &next).await;
        }
        translator.abort();
    }
}

/// Wait until the onion row reads `confirmed`, or not, within `limit`.
/// A wait for `confirmed` that runs out while the persona's Tor has not
/// reached its network says "did not bootstrap": the live-Tor runner retries a step
/// once when every failure in it says so (`scripts/ci/run_live_tor_tests.sh`).
/// The board decides, not the wait that ran out.
#[cfg(unix)]
async fn await_onion_row(alarms: &OperatorAlarms, confirmed: bool, limit: Duration, what: &str) {
    let deadline = tokio::time::Instant::now() + limit;
    while onion_is_confirmed(alarms) != confirmed {
        if tokio::time::Instant::now() >= deadline {
            if confirmed && tor_has_not_reached_its_network(alarms) {
                panic!(
                    "the persona's Tor did not bootstrap within {limit:?} ({what}): the board reads {:?}",
                    alarms.board()
                );
            }
            panic!(
                "{what}: after {limit:?} the board reads {:?}",
                alarms.board()
            );
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// **A persona and a daemon on one machine each keep their own Tor, and
/// the persona's serving endpoint outlives its Tor.** Two processes on
/// real Tor, as production runs them: a `shekyld` with a managed Tor and
/// its onion, and this process's serving task with a persona's.
///
/// 1. Both onions are published and confirmed by their own instance's
///    probe (rule 47: the subjects exist before anything is killed).
/// 2. The persona's Tor is killed from outside. Its row leaves the clean
///    state, the same serving task brings a new Tor up, and the row reads
///    confirmed again. That second confirmation is a probe arriving at the
///    serving endpoint through the new Tor: the endpoint kept its port
///    across the incarnation, because the instance was told the port once.
///    The daemon's onion reads reachable throughout, and its Tor was not
///    the one killed.
/// 3. The daemon's Tor is killed. The persona's row stays confirmed and
///    its Tor is still there; the daemon's onion comes back.
///
/// Fails if a kill named by one root reaches the other's Tor, if either
/// side's verdict moves when the other's Tor dies, or if the persona's
/// endpoint goes with its Tor (the onion would publish and its probe
/// never arrive).
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "live: requires SHEKYLD_BIN and a pinned Tor via SHEKYL_TEST_TOR_BINARY; two Tors, four bootstraps, network"]
async fn a_persona_and_a_daemon_each_keep_their_own_tor() {
    use crate::engine::regtest_e2e::RegtestDaemon;
    use shekyl_tor_control_client::outside_kill::kill_tor_named_by;

    let tor_binary = RegtestDaemon::live_tor_binary();
    let daemon = RegtestDaemon::start_with_reachable_onion(tor_binary.clone()).await;
    let daemon_root = daemon.tor_root();

    let dir = tempfile::tempdir().expect("tmp");
    let sockets = crate::engine::test_support::TestServing::new();
    let wallet = dir.path().join("wallet");
    let persona_root = dir.path().join("wallet.tor");
    let tor_file =
        crate::engine::stake_engine::serving::tor_config::TorFile::from_option(Some(tor_binary))
            .expect("the pinned Tor is a file");
    let tor =
        crate::engine::stake_engine::serving::tor_config::tor_service_config(&wallet, &tor_file)
            .expect("a private directory");
    assert!(
        !persona_root.starts_with(&daemon_root) && !daemon_root.starts_with(&persona_root),
        "the two roots must not name each other: {persona_root:?}, {daemon_root:?}"
    );

    let alarms = Arc::new(OperatorAlarms::new());
    let handle = spawn_serving_task(
        tor,
        serving_identity(&sockets),
        pinner(false),
        Arc::clone(&alarms),
        immediate(),
        site(store_path(), &alarms),
        claim(),
    );
    assert!(
        host_is_up(&alarms).await,
        "the persona's host did not start"
    );

    // 1. Both published and confirmed.
    await_onion_row(
        &alarms,
        true,
        PERSONA_CONFIRM_LIMIT,
        "the persona's onion was never confirmed",
    )
    .await;
    assert_eq!(daemon.onion_state().await.as_deref(), Some("reachable"));

    // 2. The persona's Tor dies. The endpoint stays and the onion returns.
    assert!(
        kill_tor_named_by(&persona_root),
        "the persona's Tor is found and killed"
    );
    await_onion_row(
        &alarms,
        false,
        Duration::from_secs(120),
        "the persona's row did not notice its Tor dying",
    )
    .await;
    assert_eq!(
        daemon.onion_state().await.as_deref(),
        Some("reachable"),
        "the daemon's onion moved when the persona's Tor died"
    );
    await_onion_row(
        &alarms,
        true,
        PERSONA_CONFIRM_LIMIT,
        "the persona's onion did not come back on its next Tor",
    )
    .await;
    assert_eq!(
        alarms
            .board()
            .condition(AlarmCondition::ServeSetIntegrity)
            .arming(),
        Arming::Armed,
        "the serving host itself went away with its Tor"
    );
    assert_eq!(
        daemon.onion_state().await.as_deref(),
        Some("reachable"),
        "the daemon's onion moved while the persona's Tor came back"
    );

    // 3. The daemon's Tor dies. The persona does not move.
    assert!(
        kill_tor_named_by(&daemon_root),
        "the daemon's Tor is found and killed: it was not the one killed in step 2"
    );
    let watched = tokio::time::Instant::now() + UNDISTURBED_FOR;
    while tokio::time::Instant::now() < watched {
        assert!(
            onion_is_confirmed(&alarms),
            "the persona's onion moved when the daemon's Tor died: {:?}",
            alarms.board()
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    daemon.await_own_onion_reachable().await;
    assert!(
        onion_is_confirmed(&alarms),
        "the persona's onion moved while the daemon's Tor came back"
    );

    handle.shutdown().await;
    assert_eq!(
        transport_alarm(&alarms),
        None,
        "the persona's shutdown left its Tor unproven"
    );
    assert!(
        !kill_tor_named_by(&persona_root),
        "the persona's Tor outlived its host's shutdown"
    );
}

/// **A restart of the persona's Tor does nothing to the tip** (Rick,
/// 2026-12-12). The tip is read over the wallet's own daemon channel,
/// never through the persona's Tor, so that Tor being started again says
/// nothing about the daemon or the chain.
///
/// A persona serves on a real Tor with a fresh stamp in its tip cache and
/// a tip producer the test holds and never reads on. Its onion is
/// confirmed, its Tor is killed from outside, the same serving task brings
/// a new Tor up, and the onion is confirmed again. Across all of it the
/// cache answers with the stamp it had and the producer is never asked to
/// read the daemon.
///
/// The cache answering is the read's answer: a host whose cache has no
/// tip answers 503 and one whose cache has a tip serves
/// (`shekyl-p-host`'s composition tests hold that), so a stamp that stands
/// is a persona that kept serving through the restart.
///
/// No producer answers here, so a cleared cache stays empty and an ask
/// stays unread: either is seen at the end however long the new Tor took.
///
/// Red edit: give `TipWatch` the host's posture again and, in
/// `run_tip_watch`, clear the cache and ask for a read when a Tor that had
/// been ready reads starting. The stamp is gone and the producer was
/// asked.
///
/// The test function is in the regtest harness
/// (`regtest_e2e::tip_gate`), where the `tor` lane lists what it runs.
#[cfg(unix)]
pub(crate) async fn a_tor_restart_leaves_the_tip_alone(tor_binary: std::path::PathBuf) {
    use crate::engine::stake_engine::serving::admission::Admission;
    use crate::engine::stake_engine::serving::tip_gate::tip_channel;
    use shekyl_tor_control_client::outside_kill::kill_tor_named_by;

    /// How long an ask already made would take to be seen: it is kept as
    /// a permit, so any wait finds it.
    const ASK_SEEN: Duration = Duration::from_secs(1);

    let dir = tempfile::tempdir().expect("tmp");
    let sockets = crate::engine::test_support::TestServing::new();
    let wallet = dir.path().join("wallet");
    let persona_root = dir.path().join("wallet.tor");
    let tor_file =
        crate::engine::stake_engine::serving::tor_config::TorFile::from_option(Some(tor_binary))
            .expect("the pinned Tor is a file");
    let tor =
        crate::engine::stake_engine::serving::tor_config::tor_service_config(&wallet, &tor_file)
            .expect("a private directory");

    let alarms = Arc::new(OperatorAlarms::new());
    let (source, feed) = tip_channel();
    let serving = serving_identity(&sockets);
    let tip = Arc::clone(&serving.tip);
    let stamped = tip.height();
    assert!(stamped.is_some(), "the fixture's cache holds a stamp");
    let handle = spawn_serving_task(
        tor,
        serving,
        pinner(false),
        Arc::clone(&alarms),
        immediate(),
        super::site_fed(store_path(), Admission::for_test(), feed, &alarms),
        claim(),
    );
    assert!(
        host_is_up(&alarms).await,
        "the persona's host did not start"
    );
    await_onion_row(
        &alarms,
        true,
        PERSONA_CONFIRM_LIMIT,
        "the persona's onion was never confirmed",
    )
    .await;
    // The subject before the kill (rule 47): a stamp, and nothing asked by
    // the start itself.
    assert_eq!(tip.height(), stamped);
    assert!(
        tokio::time::timeout(ASK_SEEN, source.asked())
            .await
            .is_err(),
        "the start asked for a daemon read before any Tor was killed"
    );

    assert!(
        kill_tor_named_by(&persona_root),
        "the persona's Tor is found and killed"
    );
    await_onion_row(
        &alarms,
        false,
        Duration::from_secs(120),
        "the persona's row did not notice its Tor dying",
    )
    .await;
    assert_eq!(
        tip.height(),
        stamped,
        "the persona's Tor died and its tip went with it"
    );
    await_onion_row(
        &alarms,
        true,
        PERSONA_CONFIRM_LIMIT,
        "the persona's onion did not come back on its next Tor",
    )
    .await;

    assert_eq!(
        tip.height(),
        stamped,
        "a Tor restart cleared the tip: reads answer 503 until the daemon is read again"
    );
    assert!(
        tokio::time::timeout(ASK_SEEN, source.asked())
            .await
            .is_err(),
        "a Tor restart asked for a daemon read"
    );
    handle.shutdown().await;
}

/// The onion row in one word, for the timeline below.
fn onion_row_word(alarms: &OperatorAlarms) -> String {
    let row = alarms.board().condition(AlarmCondition::OnionReachability);
    match (
        row.arming(),
        row.live().map(shekyl_operator_alarm::RaisedAlarm::alarm),
    ) {
        (_, Some(shekyl_operator_alarm::OperatorAlarm::OnionUnreachable { cause, .. })) => {
            format!("alarm:{cause:?}")
        }
        (Arming::Armed, None) => "confirmed".to_owned(),
        (Arming::Disarmed(reason), _) => format!("unchecked-row:{reason:?}"),
        (Arming::Armed, Some(other)) => format!("other:{other:?}"),
    }
}

/// The transport row in one word, for the timeline below: the cause the
/// persona's Tor instance gave for an impaired or waiting Tor is in the
/// alarm it raises.
fn transport_row_word(alarms: &OperatorAlarms) -> String {
    let row = alarms.board().condition(AlarmCondition::TransportLiveness);
    match (
        row.arming(),
        row.live().map(shekyl_operator_alarm::RaisedAlarm::alarm),
    ) {
        (_, Some(alarm)) => format!("alarm:{alarm:?}"),
        (Arming::Armed, None) => "ready".to_owned(),
        (Arming::Disarmed(reason), None) => format!("unchecked-row:{reason:?}"),
    }
}

/// **The persona says what it finds of its own onion, for an outside
/// dialer to be compared with** (the `FOLLOWUPS.md` falsifier for
/// `TSR-W3`: a persona whose own reachability answer agrees with another
/// of our nodes dialing its onion).
///
/// The persona's half of that run. It serves a fresh onion through a real
/// Tor for `SHEKYL_PERSONA_TIMELINE_SECS`, prints the onion's host and
/// port once, and prints the onion row and the transport row each time
/// one changes, stamped in seconds of the wall clock so another machine's
/// dial log lines up with it. The transport row carries the cause the
/// instance gives when Tor says its network is blocked, and the wallet's
/// own log lines go to the same output (`RUST_LOG` sets their level).
/// Killing its Tor, or cutting its link, is the operator's to do from
/// outside. The comparison is made by hand and recorded with the run; this
/// test asserts only that the persona's onion was confirmed at least once,
/// so a run that never published is not read as agreement.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "the TSR-W3 falsifier's persona half, run by hand on the floor device: requires a pinned Tor via SHEKYL_TEST_TOR_BINARY, SHEKYL_PERSONA_TIMELINE_SECS and the network"]
async fn a_persona_prints_its_reachability_for_an_outside_dialer() {
    let seconds: u64 = std::env::var("SHEKYL_PERSONA_TIMELINE_SECS")
        .expect("SHEKYL_PERSONA_TIMELINE_SECS: how long to serve")
        .parse()
        .expect("a number of seconds");
    let tor_binary = crate::engine::regtest_e2e::RegtestDaemon::live_tor_binary();
    let stamp = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs()
    };

    drop(
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| "info".into()),
            )
            .with_test_writer()
            .with_ansi(false)
            .try_init(),
    );
    let dir = tempfile::tempdir().expect("tmp");
    let sockets = crate::engine::test_support::TestServing::new();
    let tor_file =
        crate::engine::stake_engine::serving::tor_config::TorFile::from_option(Some(tor_binary))
            .expect("the pinned Tor is a file");
    let tor = crate::engine::stake_engine::serving::tor_config::tor_service_config(
        &dir.path().join("wallet"),
        &tor_file,
    )
    .expect("a private directory");
    let serving = serving_identity(&sockets);
    // The address is printed because the dialer needs it. It is this run's
    // own: a key minted above for the test and never used again.
    println!(
        "persona {} onion {} port {}",
        stamp(),
        serving.identity.service_id().hostname(),
        serving.virtual_port
    );
    println!(
        "persona {} root {}",
        stamp(),
        dir.path().join("wallet.tor").display()
    );

    let alarms = Arc::new(OperatorAlarms::new());
    let handle = spawn_serving_task(
        tor,
        serving,
        pinner(false),
        Arc::clone(&alarms),
        immediate(),
        site(store_path(), &alarms),
        claim(),
    );
    let ends = tokio::time::Instant::now() + Duration::from_secs(seconds);
    let mut said = String::new();
    let mut said_transport = String::new();
    let mut confirmed_once = false;
    while tokio::time::Instant::now() < ends {
        let word = onion_row_word(&alarms);
        if word != said {
            println!("persona {} row {word}", stamp());
            confirmed_once |= word == "confirmed";
            said = word;
        }
        let word = transport_row_word(&alarms);
        if word != said_transport {
            println!("persona {} transport {word}", stamp());
            said_transport = word;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    println!("persona {} stopping", stamp());
    handle.shutdown().await;
    println!("persona {} stopped", stamp());
    assert!(
        confirmed_once,
        "the persona's onion was never confirmed in {seconds} s: nothing to compare"
    );
}
