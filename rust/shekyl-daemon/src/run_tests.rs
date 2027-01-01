// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Tests of the daemon's start sequence.

use super::*;
use std::path::Path;
use std::sync::Mutex;

/// The signal owner's request and the schedule latches are
/// process-global: the tests that drive them run one at a time.
/// [`super::hold_process_table`] is the same lock for a test outside
/// this module.
pub(super) static SERIAL: Mutex<()> = Mutex::new(());

/// A supervisor whose loop runs until its stop and never ends on its own:
/// the wait's other arms are the subject.
fn quiet_supervisor(rt: &tokio::runtime::Runtime) -> tor::Supervisor {
    tor::Supervisor::over_task(rt.spawn(std::future::pending()))
}

/// A logged-in account: its home, and a private session directory
/// for the owner's socket (`RPC_CHANNEL.md` §7.1), one per test.
fn platform(home: &Path) -> Platform {
    Platform {
        home: Some(home.to_path_buf()),
        service_parent: None,
        session_dir: crate::test_session_dir(home),
        service_rendezvous: None,
    }
}

/// The entry point as these tests start it: every step of [`main`], with
/// the host's default configuration file left unread.
fn start(args: &[OsString], platform: &Platform) -> i32 {
    main_loading(
        args,
        platform,
        shekyl_daemon_config::load_default_file_unread,
    )
}

fn args(list: &[&str]) -> Vec<OsString> {
    std::iter::once("shekyld")
        .chain(list.iter().copied())
        .map(OsString::from)
        .collect()
}

#[test]
fn a_refusal_exits_with_two_and_help_and_version_with_zero() {
    let d = shekyl_os_account::test_fixture::tempdir().unwrap();
    assert_eq!(
        start(&args(&["--bogus"]), &platform(d.path())),
        EXIT_REFUSED
    );
    assert_eq!(start(&args(&["--help"]), &platform(d.path())), 0);
    assert_eq!(start(&args(&["--version"]), &platform(d.path())), 0);
    assert_eq!(
        start(
            &args(&["--network", "regtest", "--dev-difficulty", "0"]),
            &platform(d.path())
        ),
        EXIT_REFUSED
    );
    assert!(!d.path().join(".shekyl").exists(), "nothing was created");
}

/// `mine = on` without `mine-address` is the parser's refusal, naming
/// that row; a `mine-threads` count above the host's parallelism is
/// the configuration check's. Both exit 2 before anything starts
/// (Rick, 2026-11-02): no data directory, no lock, no log. Red edit:
/// let either reach the node.
#[test]
fn mine_on_without_an_address_and_too_many_threads_both_exit_two() {
    let d = shekyl_os_account::test_fixture::tempdir().unwrap();
    assert_eq!(
        start(
            &args(&["--network", "regtest", "--mine", "on"]),
            &platform(d.path())
        ),
        EXIT_REFUSED
    );
    let host_threads = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
    let past = (host_threads + 1).to_string();
    assert_eq!(
        start(
            &args(&[
                "--network",
                "regtest",
                "--clearnet",
                "off",
                "--tor",
                "off",
                "--mine-threads",
                &past
            ]),
            &platform(d.path())
        ),
        EXIT_REFUSED
    );
    assert!(!d.path().join(".shekyl").exists(), "nothing started");
}

/// A bare word is refused before the load, the lock, or any socket.
#[test]
fn a_bare_word_is_refused_before_the_daemon_starts() {
    let d = shekyl_os_account::test_fixture::tempdir().unwrap();
    assert_eq!(start(&args(&["status"]), &platform(d.path())), EXIT_REFUSED);
    assert!(!d.path().join(".shekyl").exists(), "nothing was created");
}

/// An offline regtest node in `data`, with no RPC listener, and the
/// configuration it was built from.
fn offline_node(d: &Path, data: &Path, log: &Path) -> (DaemonConfig, shekyl_node::Node) {
    let a = args(&[
        "--network",
        "regtest",
        "--clearnet",
        "off",
        "--tor",
        "off",
        "--data-dir",
        data.to_str().unwrap(),
        "--log-file",
        log.to_str().unwrap(),
    ]);
    let cli = read_cli(&TABLE, a[1..].to_vec()).unwrap();
    let config = shekyl_daemon_config::after_file(cli, &platform(d), None)
        .unwrap()
        .config;
    let node = shekyl_node::Node::open(shekyl_node::OpenArgs {
        config: &config,
        version: "test".to_owned(),
        protocol_version: u64::from(shekyl_version::PROTOCOL_VERSION),
        release_build: false,
        request_stop: Arc::new(crate::stop::request_stop),
        plan: network::plan(&config, [3u8; 16]),
        supervisor: None,
        descriptor_fetch: None,
        progress: std::sync::Arc::new(|| {}),
    })
    .expect("the node opens");
    (config, node)
}

/// The daemon's own request, the RPC's `daemon_stop`, reaches the one
/// owner, and the run ends with 0: one stop path, whatever asked. The
/// RPC that served it is started and stopped by the run.
#[test]
fn a_stop_request_runs_the_one_stop_path() {
    let _serial = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let d = shekyl_os_account::test_fixture::tempdir().unwrap();
    let data = d.path().join("data");
    let log = d.path().join("shekyld.log");
    // The lock before the node, as a run takes it: it makes the data
    // directory owner-only, whatever the umask.
    let lock = Lock::take(&data).expect("the data directory's lock");
    let (config, node) = offline_node(d.path(), &data, &log);
    let budget = RuntimeBudget {
        workers: NonZeroUsize::MIN,
        blocking: NonZeroUsize::MIN,
    };
    let pool = shekyl_runtime::runtime(budget, &ThreadName::new("test-signals").unwrap()).unwrap();
    // Clears a stop an earlier test latched.
    stop::own(pool.handle(), shekyl_process::stop::Inherited::none()).expect("own");
    let requester = std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_millis(100));
        crate::stop::request_stop();
    });
    let (prepared, presence) =
        shekyl_daemon_rpc::run::prepare(None, None).expect("the RPC's runtime");
    let held = HeldToTheEnd { lock, presence };
    let status = supervise(
        &config,
        &pool,
        Arc::new(shekyl_daemon_rpc::options::OptionsAbsent),
        node,
        crate::tor::prepare(None).0,
        prepared,
        held,
        None,
        &crate::service::Starter::console(shekyl_process::stop::Inherited::none()),
    );
    requester.join().unwrap();
    assert_eq!(status, 0, "a requested stop is the exit status 0");
    assert_eq!(
        pool.block_on(stop::stop_requested()),
        stop::StopCause::Requested
    );
    pool.shutdown_background();
}

/// **The run's last step lets the lock go, then the presence** (RT-W14
/// §3.1; Rick, 2026-12-14): once the presence is gone a check finds no
/// service, and a run-as-me daemon that starts then takes the lock. The
/// teardown's release and a run's end by any other path keep that order.
/// The store's close and the record's removal before it are
/// `side_by_side`'s. Red edits: swap the two drops in
/// `HeldToTheEnd::release`, and the release lets the presence go first;
/// swap the fields' order, and the drop does.
#[test]
fn the_lock_goes_before_the_presence() {
    use std::cell::RefCell;
    use std::rc::Rc;

    struct Gone(&'static str, Rc<RefCell<Vec<&'static str>>>);
    impl Drop for Gone {
        fn drop(&mut self) {
            self.1.borrow_mut().push(self.0);
        }
    }
    let held = |order: &Rc<RefCell<Vec<&'static str>>>| HeldToTheEnd {
        lock: Gone("lock", Rc::clone(order)),
        presence: Gone("presence", Rc::clone(order)),
    };
    let released = Rc::default();
    held(&released).release();
    assert_eq!(*released.borrow(), ["lock", "presence"]);
    let dropped = Rc::default();
    drop(held(&dropped));
    assert_eq!(*dropped.borrow(), ["lock", "presence"]);
}

/// The one test that starts a daemon: logging installs once per
/// process, so this is the only test that reaches it. It locks, marks,
/// logs, announces, opens the node and its network, runs until a stop
/// is requested, and releases the lock. Red edit: return success when
/// the node fails to open, or skip the marker.
#[test]
fn a_daemon_start_locks_marks_logs_announces_runs_and_stops_on_request() {
    let _serial = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let d = shekyl_os_account::test_fixture::tempdir().unwrap();
    let data = d.path().join("data");
    let log = d.path().join("logs").join("shekyld-regtest.log");
    // Offline: the subject is the lock, the marker, the log and the
    // announcements, and a managed Tor would look for a binary here.
    let a = args(&[
        "--network",
        "regtest",
        "--clearnet",
        "off",
        "--tor",
        "off",
        "--data-dir",
        data.to_str().unwrap(),
        "--log-file",
        log.to_str().unwrap(),
    ]);
    // The start clears the latch when it installs the signal owner,
    // after the marker and the node; a request made before that is
    // cleared with it. So the requester asks again until the run has
    // returned: the first request after the owner is installed ends it.
    let marker = data.join("shekyld.network");
    let returned = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen = Arc::clone(&returned);
    let requester = std::thread::spawn(move || {
        while !seen.load(std::sync::atomic::Ordering::SeqCst) {
            if marker.is_file() {
                crate::stop::request_stop();
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    });
    let status = start(&a, &platform(d.path()));
    returned.store(true, std::sync::atomic::Ordering::SeqCst);
    requester.join().unwrap();
    assert_eq!(status, 0);
    assert!(data.join("shekyld.lock").is_file());
    let m = std::fs::read_to_string(data.join("shekyld.network")).unwrap();
    assert!(m.contains("network = \"regtest\""), "{m}");
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(text.contains("effective configuration:"), "{text}");
    assert!(text.contains("posture:"), "{text}");
    // The stop was asked for: an announcement, in the log whatever the
    // level, with no level tag (IG-14; alpha.11 bug hunt).
    let stop = text
        .lines()
        .find(|line| line.contains("stop requested by"))
        .unwrap_or_else(|| panic!("no stop announcement: {text}"));
    assert_eq!(stop, "stop requested by the RPC's daemon_stop", "{text}");
    // The lock was released at the end: it can be taken again.
    assert!(Lock::take(&data).is_ok());
}

/// **A node task that ends on its own stops the daemon, and the exit
/// is a failure** (the CS-5 tune-up, and the ingest fault of
/// 2026-11-02). A watch that reports nothing does not end the wait. A
/// reported end does, with its cause: the cause reaches the one stop
/// owner, so every waiter sees it, and the status the teardown returns
/// is a failure. The cases are the node's two producers.
#[test]
fn a_node_task_that_ends_on_its_own_stops_the_daemon_with_its_cause() {
    for end in [
        shekyl_node::NodeEnd::Sync(shekyl_node::EndCause::PortClosed),
        shekyl_node::NodeEnd::Ingest(shekyl_node::ServiceEnd::words("connector unreachable")),
    ] {
        a_reported_end_stops_the_daemon(end);
    }
}

fn a_reported_end_stops_the_daemon(end: shekyl_node::NodeEnd) {
    let _serial = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    // Clears a stop an earlier test latched.
    stop::own(rt.handle(), shekyl_process::stop::Inherited::none()).expect("own");
    let (ended_tx, mut ended) = watch::channel(None);
    let mut supervisor = quiet_supervisor(&rt);
    let waited = rt.block_on(async {
        tokio::time::timeout(
            std::time::Duration::from_millis(50),
            run_or_stop(&mut ended, &mut supervisor),
        )
        .await
    });
    assert!(waited.is_err(), "a watch with no end ended the wait");
    ended_tx.send_replace(Some(end.clone()));
    let wait = rt.block_on(run_or_stop(&mut ended, &mut supervisor));
    assert_eq!(wait, RunWait::NodeEnded(end.clone()));
    let mut preserve_status = true;
    note_run(&mut preserve_status, wait);
    assert!(!preserve_status, "the exit was not made a failure");
    assert_eq!(
        rt.block_on(stop::stop_requested()),
        stop::StopCause::Fatal(end)
    );
}

/// **A Tor supervisor whose start the scheduler refuses stops the daemon,
/// and the exit is a failure.** The node's timing engine is closed before
/// the run, so the supervisor's registration is refused (`tor = off`: the
/// supervisor starts under every setting). The run's wait reads the
/// supervisor's end, the cause reaches the one stop owner, and the status is
/// [`EXIT_FAILED`]. A stop requested 10 s in is the backstop: without the
/// supervisor's arm the run ends on it with 0. Red edit: drop the
/// supervisor's arm from `run_or_stop`, or keep `preserve_status` on it.
#[test]
fn a_tor_supervisor_the_scheduler_refuses_stops_the_daemon_failed() {
    let _serial = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let d = shekyl_os_account::test_fixture::tempdir().unwrap();
    let data = d.path().join("data");
    let log = d.path().join("shekyld.log");
    // The lock before the node, as a run takes it: it makes the data
    // directory owner-only, whatever the umask.
    let lock = Lock::take(&data).expect("the data directory's lock");
    let (config, node) = offline_node(d.path(), &data, &log);
    // Chain sync is asked to stop first, so the network's stop is not its
    // fault; then the network's stop closes the timing engine.
    node.request_sync_stop();
    node.network().stop();
    let budget = RuntimeBudget {
        workers: NonZeroUsize::MIN,
        blocking: NonZeroUsize::MIN,
    };
    let pool = shekyl_runtime::runtime(budget, &ThreadName::new("test-tor-end").unwrap()).unwrap();
    // Clears a stop an earlier test latched.
    stop::own(pool.handle(), shekyl_process::stop::Inherited::none()).expect("own");
    let (finished, backstop) = std::sync::mpsc::channel::<()>();
    let requester = std::thread::spawn(move || {
        if backstop
            .recv_timeout(std::time::Duration::from_secs(10))
            .is_err()
        {
            crate::stop::request_stop();
        }
    });
    let (prepared, presence) =
        shekyl_daemon_rpc::run::prepare(None, None).expect("the RPC's runtime");
    let held = HeldToTheEnd { lock, presence };
    let status = supervise(
        &config,
        &pool,
        Arc::new(shekyl_daemon_rpc::options::OptionsAbsent),
        node,
        crate::tor::prepare(None).0,
        prepared,
        held,
        None,
        &crate::service::Starter::console(shekyl_process::stop::Inherited::none()),
    );
    // A backstop that already fired has gone; the status says so below.
    let _sent = finished.send(());
    requester.join().unwrap();
    assert_eq!(
        pool.block_on(stop::stop_requested()),
        stop::StopCause::TorEnded(tor::SupervisorEnd::NoScheduler(
            shekyl_timing_engine::EngineError::Closed
        ))
    );
    assert_eq!(status, EXIT_FAILED, "the supervisor's end kept the exit");
    pool.shutdown_background();
}

/// **Every way the supervisor's loop ends on its own stops the daemon with
/// its end.** A start that fails returns its end; a loop that returns while
/// its queue is open is [`tor::SupervisorEnd::Returned`]; a panic is
/// [`tor::SupervisorEnd::Panicked`], in the panic's words. Each reaches the
/// one stop owner and fails the exit. Red edit: read a joined `Ok` or a
/// panic as no end, or drop the latch in `note_run`'s arm.
#[test]
fn a_tor_supervisor_that_ends_on_its_own_stops_the_daemon_with_its_end() {
    let _serial = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    type Loop =
        std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), tor::SupervisorEnd>> + Send>>;
    let cases: Vec<(Loop, tor::SupervisorEnd)> = vec![
        (
            Box::pin(async { Err(tor::SupervisorEnd::NoOnionKey) }),
            tor::SupervisorEnd::NoOnionKey,
        ),
        (Box::pin(async { Ok(()) }), tor::SupervisorEnd::Returned),
        (
            Box::pin(async { panic!("the drive loop broke") }),
            tor::SupervisorEnd::Panicked("the drive loop broke".to_owned()),
        ),
    ];
    for (task, end) in cases {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        stop::own(rt.handle(), shekyl_process::stop::Inherited::none()).expect("own");
        let (_ended_tx, mut ended) = watch::channel(None);
        let mut supervisor = tor::Supervisor::over_task(rt.spawn(task));
        let wait = rt
            .block_on(async {
                tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    run_or_stop(&mut ended, &mut supervisor),
                )
                .await
            })
            .unwrap_or_else(|_| panic!("{end:?}: the wait did not read the supervisor's end"));
        assert_eq!(wait, RunWait::TorEnded(end.clone()));
        let mut preserve_status = true;
        note_run(&mut preserve_status, wait);
        assert!(!preserve_status, "{end:?}: the exit was not made a failure");
        assert_eq!(
            rt.block_on(stop::stop_requested()),
            stop::StopCause::TorEnded(end)
        );
    }
}

/// **An asked-for stop is not the supervisor's end.** The supervisor runs;
/// the stop is requested; the wait returns the request and the exit is kept.
/// Red edit: read the supervisor before the stop and report a stop as its
/// end, or poll it so that a running loop resolves.
#[test]
fn an_asked_for_stop_is_not_the_supervisors_end() {
    let _serial = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    stop::own(rt.handle(), shekyl_process::stop::Inherited::none()).expect("own");
    let (_ended_tx, mut ended) = watch::channel(None);
    let mut supervisor = quiet_supervisor(&rt);
    stop::request_stop();
    let wait = rt.block_on(run_or_stop(&mut ended, &mut supervisor));
    assert_eq!(wait, RunWait::StopRequested(stop::StopCause::Requested));
    let mut preserve_status = true;
    note_run(&mut preserve_status, wait);
    assert!(preserve_status, "an asked-for stop failed the exit");
}

/// **A fatal cause on the stop arm fails the exit.** The owner's
/// failed end is the other arm; this is a waiter that sees the cause
/// the latch already holds. Red edit: leave `preserve_status` set.
#[test]
fn a_latched_fatal_cause_fails_the_exit() {
    let _serial = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    stop::own(rt.handle(), shekyl_process::stop::Inherited::none()).expect("own");
    let end = shekyl_node::NodeEnd::Sync(shekyl_node::EndCause::EngineClosed);
    stop::fatal(end.clone());
    let (_ended_tx, mut ended) = watch::channel(None);
    let mut supervisor = quiet_supervisor(&rt);
    let wait = rt.block_on(run_or_stop(&mut ended, &mut supervisor));
    assert_eq!(wait, RunWait::StopRequested(stop::StopCause::Fatal(end)));
    let mut preserve_status = true;
    note_run(&mut preserve_status, wait);
    assert!(!preserve_status, "a fatal cause kept the exit");
}

/// **An asked-for stop is announced, a forced one is the sync error.**
/// The report matches the cause. Red edit: announce a fatal cause,
/// or report an asked-for stop as an error.
#[test]
fn an_asked_for_stop_is_announced_and_a_forced_one_is_an_error() {
    use stop::StopCause;
    assert_eq!(
        stop_report(StopCause::Requested),
        StopReport::Announce("stop requested by the RPC's daemon_stop".to_owned())
    );
    #[cfg(unix)]
    assert_eq!(
        stop_report(StopCause::Signal(shekyl_process::stop::Trigger::Terminate)),
        StopReport::Announce("stop requested by SIGTERM".to_owned())
    );
    #[cfg(windows)]
    assert_eq!(
        stop_report(StopCause::Signal(shekyl_process::stop::Trigger::Shutdown)),
        StopReport::Announce("stop requested by shutdown".to_owned())
    );
    assert_eq!(
        stop_report(StopCause::Fatal(shekyl_node::NodeEnd::Sync(
            shekyl_node::EndCause::PortClosed
        ))),
        StopReport::Error(
            "chain sync stopped: the session layer dropped the sync owner; the daemon stops"
                .to_owned()
        )
    );
    assert_eq!(
        stop_report(StopCause::Fatal(shekyl_node::NodeEnd::Ingest(
            shekyl_node::ServiceEnd::words("connector unreachable")
        ))),
        StopReport::Error(
            "the ingest service stopped: connector unreachable; the daemon stops".to_owned()
        )
    );
    assert_eq!(
        stop_report(StopCause::TorEnded(crate::tor::SupervisorEnd::NoOnionKey)),
        StopReport::Error(
            "the Tor supervisor did not start: the system's random source refused this node's \
             onion key; the daemon stops. Check that the system's random source works, then \
             start the daemon again"
                .to_owned()
        )
    );
}

/// **Each side-by-side stop says its own code and words** (RT-W14 D5;
/// Rick, 2026-12-14): a service that appears is a clean stand-down; the
/// computer shutting down is the normal stop, clean; a fault at the
/// service's place is an error that fails the exit, naming its code. Red
/// edits: report a fault as an announcement, or make the shutdown fail the
/// exit, and this fails.
#[test]
fn each_side_by_side_stop_says_its_own_code_and_words() {
    use shekyl_rpc_rendezvous::PresenceFault;
    use stop::StopCause;

    let started = StopCause::ServiceStarted {
        network: "regtest".to_owned(),
        state: "starting",
    };
    assert!(!started.fails_the_exit());
    assert_eq!(
        stop_report(started),
        StopReport::Announce(
            "a service node for regtest is now starting on this computer; shutting down".to_owned()
        )
    );
    assert!(!StopCause::ComputerShuttingDown.fails_the_exit());
    assert_eq!(
        stop_report(StopCause::ComputerShuttingDown),
        StopReport::Announce(
            "presence.shutting-down: this computer is shutting down; shutting down".to_owned()
        )
    );
    for (fault, code, what) in [
        (
            PresenceFault::AccessDenied("the place: denied".to_owned()),
            "presence.denied",
            "the check for a service node for regtest on this computer was denied",
        ),
        (
            PresenceFault::NotTheService("uid 0 answers".to_owned()),
            "presence.owner",
            "something other than this computer's service node for regtest is at its place",
        ),
        (
            PresenceFault::UnknownState("says state 9".to_owned()),
            "presence.state",
            "this computer's service node for regtest says a state this build does not know",
        ),
    ] {
        let detail = fault.to_string();
        let cause = StopCause::ServiceFault {
            network: "regtest".to_owned(),
            fault,
        };
        assert!(cause.fails_the_exit());
        assert_eq!(
            stop_report(cause),
            StopReport::Error(format!("{code}: {what}: {detail}; the daemon stops"))
        );
    }
}

/// A start fault of the RPC exits with its class's status (IG-11), whether
/// it comes at the RPC's open, before the node, or at its start, after the
/// node and the logger: a held file and a bad rendezvous key are refusals
/// (2), anything else a failure (1). Red edit: log the start's fault and
/// return the teardown's status, and a held record exits 1 (Copilot,
/// #1439).
#[test]
fn a_late_start_fault_keeps_its_refusal_status() {
    use shekyl_daemon_rpc::run::StartFault;
    let dir = Path::new("data");
    let held = shekyl_os_account::private_file::HeldOpen {
        held: dir.join("rpc-channel.bundle"),
        live: dir.join("rpc-channel.bundle"),
    };
    let end = StartEnd::STDERR;
    assert_eq!(
        end.rpc_fault(StartFault::HeldOpen(held), dir, "the RPC did not start"),
        EXIT_REFUSED
    );
    assert_eq!(
        end.rpc_fault(
            StartFault::RendezvousKey {
                key: r"HKEY_LOCAL_MACHINE\SOFTWARE\Shekyl\Rendezvous".to_owned(),
                found: "it does not exist".to_owned(),
            },
            dir,
            "the RPC did not start"
        ),
        EXIT_REFUSED
    );
    assert_eq!(
        end.rpc_fault(
            StartFault::Refused("bind failed".to_owned()),
            dir,
            "the RPC did not start"
        ),
        EXIT_FAILED
    );
}

/// The run's exit is the start refusal's status over the teardown's: a
/// refusal at the RPC's start (2) is not overwritten by the failed run's
/// teardown (1), and with no refusal the teardown decides. Red edit:
/// return the teardown's status, and a held record exits 1 (Copilot,
/// #1439).
#[test]
fn a_start_refusal_s_status_survives_the_teardown() {
    assert_eq!(exit_status(Some(EXIT_REFUSED), EXIT_FAILED), EXIT_REFUSED);
    assert_eq!(exit_status(Some(EXIT_FAILED), 0), EXIT_FAILED);
    assert_eq!(exit_status(None, EXIT_FAILED), EXIT_FAILED);
    assert_eq!(exit_status(None, 0), 0);
}

/// A file the daemon replaced on storage it does not support is written and
/// the start goes on, but the log says so: the path, why its save is not
/// confirmed, and the supported storage (Rick, 2026-11-19). A confirmed
/// save says nothing. Red edit: drop the warning from `warn_unconfirmed`,
/// and the unsupported volume passes unremarked.
#[test]
fn an_unconfirmed_replace_is_logged_with_its_cause() {
    use shekyl_os_account::private_file::{Durability, Unconfirmed};
    use shekyl_rpc_channel_server::files::note_durability;

    let path = Path::new("/data/shekyld.network");
    let fat = shekyl_test_log::logged(tracing::Level::TRACE, || {
        note_durability(
            path,
            &Durability::Unconfirmed(Unconfirmed::FileSystem("FAT32".to_owned())),
            shekyl_rpc_channel_server::Program::DAEMON,
        );
    });
    assert_eq!(fat.lines().count(), 1, "{fat}");
    assert!(fat.contains("WARN"), "{fat}");
    assert!(fat.contains("/data/shekyld.network"), "{fat}");
    assert!(fat.contains("FAT32"), "{fat}");
    assert!(fat.contains("the daemon's supported storage"), "{fat}");
    let local = shekyl_test_log::logged(tracing::Level::TRACE, || {
        note_durability(
            path,
            &Durability::Durable,
            shekyl_rpc_channel_server::Program::DAEMON,
        );
    });
    assert!(local.is_empty(), "{local}");
}
