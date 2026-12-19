// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A run-as-me default daemon beside this computer's service node (RT-16;
//! `RPC_CHANNEL_RT_W14_PREFLIGHT.md` D5, §3.1, §5 item 6): it does not start
//! beside one, whatever its state; it stands down when one appears; a dead
//! service's leftovers block nothing; each other outcome of the check
//! refuses the start with its own code; a full queue never stops a running
//! node. A service binds its presence before its record and releases it
//! last, after its record and its store (Rick, 2026-12-14).
//!
//! Each test re-executes this binary as the daemon child, which runs
//! `shekyl_daemon::run::main_loading` with the test's own platform: the
//! service's rendezvous directory is the test's `run`, owned, as an
//! installer makes it, by the account the service runs as. Most tests stand
//! in for the service by binding its presence socket themselves, which is
//! what a service binds and what the run-as-me daemon's real check reads:
//! a service never runs as root, and these run on a root runner too. The
//! service's own binding is checked against a real service where the
//! runner is not root.

#![cfg(unix)]

use std::fs::File;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use shekyl_daemon_config::{Network, Platform};
use shekyl_rpc_rendezvous::{
    Held, Instance, Presence, PresenceAt, ServiceState, PRESENCE_WATCH_EVERY,
};
use shekyl_rpc_transport::local::LocalTarget;

const CHILD_DIR: &str = "SHEKYL_TEST_SIDE_BY_SIDE_CHILD_DIR";
const CHILD_KIND: &str = "SHEKYL_TEST_SIDE_BY_SIDE_CHILD_KIND";

const READY: Duration = shekyl_os_account::test_fixture::DAEMON_START;
const STOP_ARRIVES: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(50);

fn run_child_if_requested() {
    let (Some(dir), Some(kind)) = (std::env::var_os(CHILD_DIR), std::env::var(CHILD_KIND).ok())
    else {
        return;
    };
    let dir = PathBuf::from(dir);
    let service = kind == "service";
    let log = dir.join(format!("{kind}.log"));
    let data = dir.join("user");
    let socket_dir = dir.join("s");
    let mut args: Vec<&str> = vec![
        "shekyld",
        "--network",
        "regtest",
        "--clearnet",
        "off",
        "--tor",
        "off",
        "--log-file",
        log.to_str().expect("a UTF-8 path"),
    ];
    if service {
        args.extend(["--service", "--rpc-listen", "none"]);
    } else {
        args.extend([
            "--data-dir",
            data.to_str().expect("a UTF-8 path"),
            "--rpc-socket-dir",
            socket_dir.to_str().expect("a UTF-8 path"),
        ]);
    }
    let args: Vec<std::ffi::OsString> = args.iter().map(std::ffi::OsString::from).collect();
    let status = shekyl_daemon::run::main_loading(
        &args,
        &Platform {
            home: Some(dir.clone()),
            service_parent: service.then(|| dir.clone()),
            session_dir: None,
            service_rendezvous: Some(dir.join("run")),
        },
        shekyl_daemon_config::load_default_file_unread,
    );
    std::process::exit(status);
}

/// The test's directory: the run-as-me daemon's data and socket
/// directories (0700), the service's data home (0700) and its rendezvous
/// directory (0755), as an installer lays out a service's.
fn workdir() -> shekyl_os_account::test_fixture::FixtureDir {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let dir = shekyl_os_account::test_fixture::tempdir().expect("a directory");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("the directory's mode");
    for (name, mode) in [
        ("user", 0o700),
        ("s", 0o700),
        ("shekyl", 0o700),
        ("run", 0o755),
    ] {
        std::fs::DirBuilder::new()
            .mode(mode)
            .create(dir.path().join(name))
            .expect("a directory");
    }
    dir
}

/// Where regtest's service shows its presence in `dir`.
fn presence(dir: &Path) -> PresenceAt {
    PresenceAt::service_socket(dir.join("run"), Network::Regtest)
}

fn presence_path(dir: &Path) -> PathBuf {
    shekyl_rpc_rendezvous::service_presence_path(
        &dir.join("run"),
        &Network::Regtest.network_id(),
        &Instance::Default,
    )
}

/// The test standing in for a service: its presence socket, bound where
/// the service binds it, and its live socket beside it.
struct StandInService {
    path: PathBuf,
    /// The live socket, held while the stand-in is.
    live: (std::os::unix::net::UnixDatagram, PathBuf),
    /// A listener that never accepts, held for the test's life.
    _held: Option<Box<dyn Send>>,
}

impl StandInService {
    /// Answering each connection with `byte`, as a service says its state.
    fn answering(dir: &Path, byte: u8) -> Self {
        use std::io::Write;
        let path = presence_path(dir);
        let live = live_socket(&path);
        let listener = UnixListener::bind(&path).expect("the presence socket");
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                drop(stream.write_all(&[byte]));
            }
        });
        Self {
            path,
            live,
            _held: None,
        }
    }

    /// Taking connections into its queue and never answering.
    fn silent(dir: &Path) -> Self {
        let path = presence_path(dir);
        let live = live_socket(&path);
        let listener = UnixListener::bind(&path).expect("the presence socket");
        Self {
            path,
            live,
            _held: Some(Box::new(listener)),
        }
    }

    /// Its queue full: a backlog of one, filled, never accepted. Linux
    /// answers one more connection with `EAGAIN`; FreeBSD and macOS refuse
    /// it, and the live socket says the service is there.
    fn full(dir: &Path) -> Self {
        let path = presence_path(dir);
        let live = live_socket(&path);
        let address = socket2::SockAddr::unix(&path).expect("the address");
        let listener = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)
            .expect("a socket");
        listener.bind(&address).expect("the presence socket");
        listener.listen(1).expect("the listen");
        let mut queued = Vec::new();
        loop {
            let stream = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)
                .expect("a socket");
            stream.set_nonblocking(true).expect("non-blocking");
            match stream.connect(&address) {
                Ok(()) => queued.push(stream),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::ConnectionRefused
                    ) =>
                {
                    break
                }
                Err(e) => panic!("filling the queue: {e}"),
            }
            assert!(queued.len() < 1_000, "the queue never filled");
        }
        Self {
            path,
            live,
            _held: Some(Box::new((listener, queued))),
        }
    }
}

/// The service's live socket beside the presence socket at `path`, bound
/// as the service binds it.
fn live_socket(path: &Path) -> (std::os::unix::net::UnixDatagram, PathBuf) {
    let live = shekyl_rpc_rendezvous::service_live_path(path);
    let socket = std::os::unix::net::UnixDatagram::bind(&live).expect("the live socket");
    (socket, live)
}

impl Drop for StandInService {
    fn drop(&mut self) {
        drop(std::fs::remove_file(&self.path));
        drop(std::fs::remove_file(&self.live.1));
    }
}

struct Daemon {
    child: Child,
    dir: PathBuf,
    kind: &'static str,
}

impl Daemon {
    fn spawn(test: &str, dir: &Path, kind: &'static str) -> Self {
        let stderr = File::create(dir.join(format!("{kind}.stderr"))).expect("the stderr file");
        let mut command = Command::new(std::env::current_exe().expect("this test binary"));
        command
            .args(["--exact", test, "--nocapture"])
            .env(CHILD_DIR, dir)
            .env(CHILD_KIND, kind)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr));
        let child = shekyl_spawn::spawn_lock::with(|| command.spawn()).expect("the daemon child");
        Self {
            child,
            dir: dir.to_path_buf(),
            kind,
        }
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join(format!("{}.log", self.kind))).unwrap_or_default()
    }

    fn stderr(&self) -> String {
        std::fs::read_to_string(self.dir.join(format!("{}.stderr", self.kind))).unwrap_or_default()
    }

    fn evidence(&self) -> String {
        format!("log:\n{}\nstderr:\n{}", self.log(), self.stderr())
    }

    fn ended_within(&mut self, within: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + within;
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait().expect("the child's state") {
                return Some(status);
            }
            std::thread::sleep(POLL);
        }
        None
    }

    /// The run-as-me daemon's owner's leg, once it answers.
    fn wait_for_owner(&mut self) -> LocalTarget {
        let target = LocalTarget::test_override(
            Network::Regtest,
            &Instance::Default,
            Some(&self.dir.join("s")),
            None,
        );
        let deadline = Instant::now() + READY;
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait().expect("the child's state") {
                panic!("the daemon ended: {status}\n{}", self.evidence());
            }
            if call(&target, "version").is_some() {
                return target;
            }
            std::thread::sleep(POLL);
        }
        panic!(
            "the owner's leg did not answer in {} s\n{}",
            READY.as_secs(),
            self.evidence()
        );
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            drop(self.child.kill());
            drop(self.child.wait());
        }
    }
}

fn call(target: &LocalTarget, method: &str) -> Option<String> {
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}"}}"#);
    let reply = target.post(body.as_bytes(), Duration::from_secs(10)).ok()?;
    let reply = String::from_utf8(reply.to_vec()).ok()?;
    reply.contains("\"result\"").then_some(reply)
}

#[allow(unsafe_code)]
fn running_as_root() -> bool {
    // SAFETY: no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// The run-as-me daemon in `dir`, which must refuse to start: its exit 2
/// and its standard error.
fn refused(test: &str, dir: &Path) -> String {
    let mut daemon = Daemon::spawn(test, dir, "user");
    let status = daemon
        .ended_within(READY)
        .unwrap_or_else(|| panic!("the daemon started beside a service\n{}", daemon.evidence()));
    assert_eq!(status.code(), Some(2), "{}", daemon.evidence());
    daemon.stderr()
}

/// **A run-as-me default daemon does not start beside a service**, in
/// whatever state the service says it is (RT-16's words;
/// `config.service.present`, a refusal's exit 2): running, and starting,
/// the service's own word (Rick, 2026-12-14). Red edits: drop the refusal
/// before `prepare` in `run::sequence`, and the daemon starts; read
/// "starting" as absence, and it starts beside a service still opening its
/// store.
#[test]
fn a_run_as_me_daemon_does_not_start_beside_a_service() {
    const NAME: &str = "a_run_as_me_daemon_does_not_start_beside_a_service";
    run_child_if_requested();
    for (state, words) in [
        (ServiceState::Running, "running"),
        (ServiceState::Starting, "starting"),
        (ServiceState::Stopping, "stopping"),
    ] {
        let dir = workdir();
        let _service = StandInService::answering(dir.path(), state.byte());
        let stderr = refused(NAME, dir.path());
        assert!(
            stderr.contains(&format!(
                "a Shekyl node is already running on this computer as a service for regtest \
                 ({words})"
            )) && stderr.contains("config.service.present"),
            "{words}: {stderr}"
        );
    }
}

/// **Every other outcome of the check refuses the start, each with its own
/// code** (Rick, 2026-12-14): a state this build does not know, a service
/// that says no state in time, a denied check, and a full queue (`EAGAIN`
/// on Linux; on FreeBSD and macOS a refusal with the live socket held). Red edit: fold any of them into
/// another code in `side_by_side::refusal`, or read it as absence, and its
/// case fails.
#[test]
fn each_outcome_refuses_the_start_with_its_own_code() {
    const NAME: &str = "each_outcome_refuses_the_start_with_its_own_code";
    run_child_if_requested();

    let dir = workdir();
    let service = StandInService::answering(dir.path(), 9);
    let stderr = refused(NAME, dir.path());
    assert!(
        stderr.contains("config.service.presence.state") && stderr.contains("says state 9"),
        "{stderr}"
    );
    drop(service);

    let dir = workdir();
    let service = StandInService::silent(dir.path());
    let stderr = refused(NAME, dir.path());
    assert!(
        stderr.contains("config.service.presence.no-state"),
        "{stderr}"
    );
    drop(service);

    let dir = workdir();
    let service = StandInService::full(dir.path());
    let stderr = refused(NAME, dir.path());
    assert!(
        stderr.contains("config.service.presence.queue-full"),
        "{stderr}"
    );
    drop(service);

    // Root reads past a directory's mode.
    if !running_as_root() {
        use std::os::unix::fs::PermissionsExt;
        let dir = workdir();
        let run = dir.path().join("run");
        let service = StandInService::answering(dir.path(), ServiceState::Running.byte());
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o000)).unwrap();
        let stderr = refused(NAME, dir.path());
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            stderr.contains("config.service.presence.denied"),
            "{stderr}"
        );
        drop(service);
    }
}

/// **A full queue never stops a running node** (Rick, 2026-12-14): a full
/// queue on the presence connect (`EAGAIN` on Linux; on FreeBSD and macOS
/// a refusal with the live socket held) is presence, never a fault and
/// never absence.
/// The running run-as-me daemon says so once, with its code, and keeps
/// serving through two watch periods; a stop is still its own. Red edits:
/// read an unconfirmed presence as a service that started in
/// `side_by_side::seen`, and the daemon stands down; as a fault, and it
/// stops failing.
#[test]
fn a_full_queue_never_stops_a_running_node() {
    const NAME: &str = "a_full_queue_never_stops_a_running_node";
    run_child_if_requested();
    let dir = workdir();
    let mut daemon = Daemon::spawn(NAME, dir.path(), "user");
    let target = daemon.wait_for_owner();
    let service = StandInService::full(dir.path());
    let deadline = Instant::now() + PRESENCE_WATCH_EVERY * 3;
    while Instant::now() < deadline {
        if let Some(status) = daemon.child.try_wait().expect("the child's state") {
            panic!("the daemon stopped: {status}\n{}", daemon.evidence());
        }
        std::thread::sleep(POLL);
    }
    let said = daemon.log().matches("presence.queue-full").count();
    assert_eq!(said, 1, "said once, while it lasts\n{}", daemon.evidence());
    assert!(call(&target, "version").is_some(), "still serving");
    drop(service);
    assert!(call(&target, "daemon_stop").is_some());
    let status = daemon
        .ended_within(STOP_ARRIVES)
        .unwrap_or_else(|| panic!("the daemon did not stop\n{}", daemon.evidence()));
    assert!(status.success(), "{status}\n{}", daemon.evidence());
}

/// **A running run-as-me daemon stands down when a service appears**,
/// within the watch's period, cleanly (exit 0), in RT-16's words. Red
/// edit: drop the watch's spawn in `run::sequence`, and it keeps running.
#[test]
fn a_run_as_me_daemon_stands_down_when_a_service_appears() {
    const NAME: &str = "a_run_as_me_daemon_stands_down_when_a_service_appears";
    run_child_if_requested();
    let dir = workdir();
    let mut daemon = Daemon::spawn(NAME, dir.path(), "user");
    daemon.wait_for_owner();
    let _service = StandInService::answering(dir.path(), ServiceState::Running.byte());
    let status = daemon
        .ended_within(PRESENCE_WATCH_EVERY * 2 + STOP_ARRIVES)
        .unwrap_or_else(|| panic!("the daemon kept running\n{}", daemon.evidence()));
    assert!(status.success(), "{status}\n{}", daemon.evidence());
    assert!(
        daemon
            .log()
            .contains("a service node for regtest is now running on this computer; shutting down"),
        "{}",
        daemon.evidence()
    );
}

/// **A dead service's leftovers block nothing** (§5 item 6): its presence
/// socket's file, which nothing answers, and its record. The run-as-me
/// daemon starts and serves. Red edit: read a refused connection as a
/// fault in `shekyl-rpc-rendezvous`'s check, and the start is refused.
#[test]
fn a_dead_service_s_leftovers_block_nothing() {
    const NAME: &str = "a_dead_service_s_leftovers_block_nothing";
    run_child_if_requested();
    let dir = workdir();
    drop(UnixListener::bind(presence_path(dir.path())).expect("a socket"));
    std::fs::write(
        shekyl_rpc_rendezvous::service_record_path(
            &dir.path().join("run"),
            &Network::Regtest.network_id(),
            &Instance::Default,
        ),
        b"shekyl-service-rendezvous 2\n",
    )
    .unwrap();
    let mut daemon = Daemon::spawn(NAME, dir.path(), "user");
    let target = daemon.wait_for_owner();
    assert!(call(&target, "daemon_stop").is_some());
    let status = daemon
        .ended_within(STOP_ARRIVES)
        .unwrap_or_else(|| panic!("the daemon did not stop\n{}", daemon.evidence()));
    assert!(status.success(), "{status}\n{}", daemon.evidence());
}

/// **A service binds its presence, and a run-as-me daemon is refused
/// beside it; its clean stop says "stopping", removes its record, closes
/// its store, and releases its presence last** (Rick, 2026-12-14). A
/// record a previous run left is removed before the presence is bound, so
/// a client never reads a crash's record as the service's. When the
/// presence is first seen gone, the record is gone, the chain store is
/// closed (a read-only open, which fails while it is open, succeeds), and
/// the data directory's lock can be taken. A service never runs as root,
/// so on a root runner its refusal is what is checked. Red edits: bind no
/// presence in `run::prepare`, and the run-as-me daemon starts; move
/// `held.release()` above `drop(node)` in `run::finish`, and the presence
/// is gone while the store is open (the lock's order before the presence
/// is `run`'s `the_lock_goes_before_the_presence`); say no "stopping" in `run::finish`, and a
/// stopping service reads as running with no record.
#[test]
fn a_service_binds_its_presence_and_removes_it_after_its_record() {
    const NAME: &str = "a_service_binds_its_presence_and_removes_it_after_its_record";
    run_child_if_requested();
    let dir = workdir();
    let record = shekyl_rpc_rendezvous::service_record_path(
        &dir.path().join("run"),
        &Network::Regtest.network_id(),
        &Instance::Default,
    );
    std::fs::write(&record, b"a crash's record").unwrap();
    let mut service = Daemon::spawn(NAME, dir.path(), "service");
    if running_as_root() {
        let status = service
            .ended_within(READY)
            .unwrap_or_else(|| panic!("a root service started\n{}", service.evidence()));
        assert_eq!(status.code(), Some(2), "{}", service.evidence());
        return;
    }
    let deadline = Instant::now() + READY;
    loop {
        if let Some(status) = service.child.try_wait().expect("the child's state") {
            panic!("the service ended: {status}\n{}", service.evidence());
        }
        if let Ok(Presence::Serving(present)) = presence(dir.path()).open(
            shekyl_rpc_rendezvous::ServiceRecordAt::File(record.clone()),
            shekyl_rpc_rendezvous::PRESENCE_ANSWER_WITHIN,
        ) {
            if let Ok(Some(bytes)) = present.record() {
                if shekyl_rpc_rendezvous::ServiceRecord::parse(&bytes).is_some() {
                    break;
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "no presence and record in {} s\n{}",
            READY.as_secs(),
            service.evidence()
        );
        std::thread::sleep(POLL);
    }
    assert!(
        service
            .log()
            .contains("removed the service rendezvous record"),
        "{}",
        service.evidence()
    );

    let mut user = Daemon::spawn(NAME, dir.path(), "user");
    let status = user
        .ended_within(READY)
        .unwrap_or_else(|| panic!("the run-as-me daemon started\n{}", user.evidence()));
    assert_eq!(status.code(), Some(2), "{}", user.evidence());

    let data = dir.path().join("shekyl").join("regtest");
    assert!(
        data.join(shekyl_daemon_config::lock::LOCK_FILE).exists(),
        "the service's data directory is {}\n{}",
        data.display(),
        service.evidence()
    );
    #[allow(unsafe_code)]
    // SAFETY: signals this test's own child.
    unsafe {
        libc::kill(
            libc::pid_t::try_from(service.child.id()).expect("a pid"),
            libc::SIGTERM,
        );
    }
    let deadline = Instant::now() + STOP_ARRIVES;
    loop {
        // Read before the check: the record goes only after "stopping" is
        // said, so a record gone before the check is never "running".
        let had_record = record.exists();
        match presence(dir.path()).check() {
            Ok(Presence::Absent) => break,
            Ok(Presence::Serving(_)) => assert!(
                had_record,
                "running with its record removed: \"stopping\" is said first"
            ),
            Ok(Presence::Held(Held::Stopping)) => {}
            other => panic!("while stopping: {other:?}\n{}", service.evidence()),
        }
        assert!(
            Instant::now() < deadline,
            "the presence stayed\n{}",
            service.evidence()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(!record.exists(), "the record goes before the presence");
    let store =
        redb::ReadOnlyDatabase::open(data.join(shekyl_daemon_config::marker::CHAIN_STORE_FILE));
    assert!(
        store.is_ok(),
        "the presence went while the store was open: {:?}\n{}",
        store.err(),
        service.evidence()
    );
    drop(store);
    let lock = shekyl_daemon_config::lock::Lock::take(&data);
    assert!(
        lock.is_ok(),
        "the presence went while the data directory was locked: {lock:?}\n{}",
        service.evidence()
    );
    drop(lock);
    let status = service
        .ended_within(STOP_ARRIVES)
        .unwrap_or_else(|| panic!("the service did not stop\n{}", service.evidence()));
    assert!(status.success(), "{status}\n{}", service.evidence());
    assert!(!record.exists(), "a clean stop removes the record");
    assert!(
        !presence_path(dir.path()).exists(),
        "a clean stop removes the presence socket"
    );
    assert_eq!(presence(dir.path()).check(), Ok(Presence::Absent));
}
