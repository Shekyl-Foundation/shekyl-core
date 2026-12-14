// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A connector start the store refuses comes back to the caller, and is
//! not logged as a panic. kameo 0.20 logs every error an actor's start
//! returns as `ActorStopReason::Panicked` at ERROR, so while the connector
//! read the tip and reconciled the bundle queue in its start, a store fault
//! there logged `ERROR ... Connector reason=Panicked { err: Store(..) }`.
//! Those steps now run in `Connector::launch`, before the actor exists.
//!
//! Its own test binary: the test sets the process's log subscriber, which
//! tracing caches per call site. A per-thread capture misses kameo's lines
//! whenever another test's thread reached them first.

use std::sync::{Arc, Mutex};

use shekyl_chain_ingest::{ChainRules, Connector, ConnectorArgs};
use shekyl_chain_rules::CappedEpoch;
use shekyl_chain_store::store::{ChainStore, Horizons, StoreCannot, StoreError};
use shekyl_network::Network;
use shekyl_types::BlockHeight;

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

/// **A connector start the store refuses is the caller's error, not a
/// logged panic.** The connector is launched over a store opened read-only,
/// which refuses the bundle queue's reconcile at open. The launch returns
/// that refusal. Then an actor whose start fails runs, which shows the
/// capture reads kameo's lines. The log is judged before the result, so
/// the red edit fails on the line it prints. Red edit: run the reconcile in
/// the connector's `on_start` again (its error type the store's), and the
/// start logs `Connector reason=Panicked { err: Cannot(ReadOnly) }`.
#[test]
fn a_refused_connector_start_is_not_logged_as_a_panic() {
    let log = capture();
    let rules = ChainRules::new(Network::Regtest, None, CappedEpoch::PRODUCTION)
        .expect("the production schedule is no lever");
    let in_force = rules.in_force(BlockHeight::ZERO);
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("chain.redb");
    drop(
        ChainStore::create(&path, in_force.settlement_schedule().blocks())
            .expect("the store is created"),
    );
    let horizons = Horizons::under(&in_force).expect("the rules' pair is a store schedule");
    let store = ChainStore::open_read_only(&path, horizons).expect("the store opens read-only");

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("the runtime");
    let launched = runtime.block_on(async {
        let launched = Connector::launch(ConnectorArgs {
            store: Arc::new(store),
            rules,
            bundle_queued: None,
            ranked: None,
            pool: None,
        });
        let refused = <RefusesToStart as kameo::actor::Spawn>::spawn(());
        refused.wait_for_shutdown().await;
        launched.map(drop)
    });
    drop(runtime);

    let log = String::from_utf8(log.0.lock().expect("capture").clone()).expect("utf-8");
    let panicked: Vec<&str> = log.lines().filter(|l| l.contains("Panicked")).collect();
    let control = <RefusesToStart as kameo::Actor>::name();
    let connector = <Connector as kameo::Actor>::name();
    assert!(
        panicked.iter().any(|l| l.contains(control)),
        "the capture reads kameo's lines:\n{log}"
    );
    assert!(
        !panicked.iter().any(|l| l.contains(connector)),
        "a refused connector start is not a panic:\n{}",
        panicked.join("\n")
    );
    assert!(
        matches!(launched, Err(StoreError::Cannot(StoreCannot::ReadOnly))),
        "the read-only store refuses the reconcile's write: {launched:?}"
    );
}
