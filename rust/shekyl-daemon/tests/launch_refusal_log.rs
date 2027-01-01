// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A managed Tor launch that ends before Tor's first reply is not logged as
//! a panic. A node start refused after its Tor launched logged, beside the
//! refusal, `ERROR ... TorControlClient reason=Panicked { err: Abandoned }`:
//! kameo logs every failed actor start as a panic, and the launch's wait was
//! the actor's start. The launch now ends before the actor exists.
//!
//! Its own test binary: the test sets the process's log subscriber, which
//! tracing caches per call site. A per-thread capture missed kameo's lines
//! whenever another test's thread reached them first.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt as _;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use shekyl_tor_control_client::control::{EventSink, SocksTimeout};
use shekyl_tor_supervisor::stand_in::{alive, launches, quiet_tor, stand_in_if_requested};
use shekyl_tor_supervisor::{
    DaemonTorConfig, DaemonTorControl, DaemonTorStartError, DataDirs, InstanceRoot,
};

/// The process's log, from [`capture`] on.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("capture").extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = Self;
    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}

/// Send everything the process logs to the returned capture, one line per
/// event, without times.
fn capture() -> Captured {
    let captured = Captured::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(captured.clone())
        .with_ansi(false)
        .without_time()
        .with_max_level(tracing::Level::TRACE)
        .finish();
    tracing::subscriber::set_global_default(subscriber)
        .expect("this binary's one test sets the subscriber");
    captured
}

/// The control: an actor whose start fails, which kameo logs as a panic.
struct RefusesToStart;

impl kameo::Actor for RefusesToStart {
    type Args = ();
    type Error = &'static str;

    async fn on_start((): (), _actor: kameo::actor::ActorRef<Self>) -> Result<Self, Self::Error> {
        Err("refused")
    }
}

/// **A launch abandoned before Tor's first reply is not logged as a panic.**
/// A stand-in Tor that never answers is launched with a 2 s reply bound. The
/// launch stops waiting at the bound, kills and reaps that Tor, and fails
/// `Unanswered`. Then an actor whose start fails runs, which shows the
/// capture reads kameo's lines. Red edit: wait for Tor's first reply in the
/// control actor's `on_start` again, and the launch logs `TorControlClient
/// reason=Panicked { err: Abandoned }`.
#[test]
fn an_abandoned_launch_is_not_logged_as_a_panic() {
    stand_in_if_requested();
    let log = capture();
    let bin = tempfile::tempdir().expect("tempdir");
    let tor = quiet_tor(
        bin.path(),
        concat!(
            module_path!(),
            "::an_abandoned_launch_is_not_logged_as_a_panic"
        ),
    );
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("the root's mode");
    let root = InstanceRoot::at(dir.path())
        .claim_for_tests()
        .expect("the root is claimed");
    let config = DaemonTorConfig {
        tor_binary: tor.into(),
        root: Arc::new(root),
        dirs: DataDirs::PerBoot,
        events: EventSink::unsubscribed(),
        reply_deadline: Duration::from_secs(2),
        socks_timeout: SocksTimeout::TorDefault,
        guard_state: None,
        listener: shekyl_tor_control_client::control::ServingListener::none(),
    };

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("the runtime");
    let launched = runtime.block_on(async {
        let launched = DaemonTorControl::launch(config).await;
        let refused = <RefusesToStart as kameo::actor::Spawn>::spawn(());
        refused.wait_for_shutdown().await;
        launched.map(drop)
    });
    drop(runtime);

    assert!(
        matches!(launched, Err(DaemonTorStartError::Unanswered)),
        "the launch is abandoned at its bound: {launched:?}"
    );
    let launches = launches(bin.path());
    let [(tor, _data)] = launches.as_slice() else {
        panic!("one stand-in Tor launched: {launches:?}");
    };
    assert!(!alive(tor), "the abandoned launch's Tor {tor} was reaped");
    let log = String::from_utf8(log.0.lock().expect("capture").clone()).expect("utf-8");
    let panicked: Vec<&str> = log.lines().filter(|l| l.contains("Panicked")).collect();
    assert!(
        panicked.iter().any(|l| l.contains("RefusesToStart")),
        "the capture reads kameo's lines:\n{log}"
    );
    assert!(
        !panicked.iter().any(|l| l.contains("TorControlClient")),
        "a Tor launch's end is not a panic:\n{}",
        panicked.join("\n")
    );
}
