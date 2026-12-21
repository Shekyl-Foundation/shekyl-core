// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The owner's leg on a running daemon (`docs/design/RPC_CHANNEL.md` RT-15,
//! RT-16, §7.1): on Unix a socket in a private directory, on Windows a pipe
//! named in a rendezvous file.
//!
//! A daemon run as its user serves that user on its owner's leg, at the
//! host administrator's authority. Its life is the rendezvous's: when the
//! socket or the record goes, the daemon stops cleanly. A clean stop removes
//! it. A second daemon of the same account, network and instance refuses to
//! start while the first answers.
//!
//! Each test re-executes this binary as the daemon child, which runs
//! `shekyl_daemon::run::main`. On Unix it names a private
//! `--rpc-socket-dir`, as every harness does. Windows refuses that row (its
//! rendezvous directory is fixed), so there the child's account root is the
//! test's own directory and the rendezvous goes in `Shekyl\rendezvous` under
//! it, which the daemon creates with its owner, protections and label.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use shekyl_daemon_config::Platform;
use shekyl_network::Network;
use shekyl_rpc_rendezvous::Instance;
use shekyl_rpc_transport::local::LocalTarget;

#[path = "../../shekyl-daemon-rpc/tests/submit_fixtures/mod.rs"]
mod submit_fixtures;

/// The child's working directory. Set only when this binary is a child.
const CHILD_DIR: &str = "SHEKYL_TEST_OWNER_SOCKET_CHILD_DIR";
/// The child's data directory's name under its working directory, so a
/// second daemon can share the socket directory and not the data.
const CHILD_DATA: &str = "SHEKYL_TEST_OWNER_SOCKET_CHILD_DATA";
/// The loopback address the child listens for peers on. Unset, the child
/// has no network.
const CHILD_CLEARNET: &str = "SHEKYL_TEST_OWNER_SOCKET_CHILD_CLEARNET";

/// How long the owner's socket may take to answer: the daemon's start.
const READY: Duration = shekyl_os_account::test_fixture::DAEMON_START;
/// How long a stop may take.
const STOP_ARRIVES: Duration = Duration::from_secs(60);
/// Spacing of the polls.
const POLL: Duration = Duration::from_millis(50);

/// Run the daemon and exit with its status when this process is a child.
fn run_child_if_requested() {
    let (Some(dir), Some(data)) = (std::env::var_os(CHILD_DIR), std::env::var_os(CHILD_DATA))
    else {
        return;
    };
    let dir = PathBuf::from(dir);
    let data_dir = dir.join(data);
    let log_file = data_dir.join("shekyld.log");
    let socket_dir = rendezvous_dir(&dir);
    let clearnet = std::env::var(CHILD_CLEARNET).ok();
    let mut args: Vec<&str> = vec![
        "shekyld",
        "--network",
        "regtest",
        "--clearnet",
        if clearnet.is_some() { "on" } else { "off" },
        "--tor",
        "off",
        "--data-dir",
        data_dir.to_str().expect("a UTF-8 path"),
        "--log-file",
        log_file.to_str().expect("a UTF-8 path"),
    ];
    if let Some(listen) = &clearnet {
        args.extend(["--clearnet-listen", listen]);
    }
    // Unix: a private socket directory, as every harness names. Windows
    // refuses one (its rendezvous directory is fixed); this run's account
    // root is the test's own directory, so the rendezvous is under it.
    if cfg!(unix) {
        args.extend([
            "--rpc-socket-dir",
            socket_dir.to_str().expect("a UTF-8 path"),
        ]);
    }
    let args: Vec<std::ffi::OsString> = args.iter().map(std::ffi::OsString::from).collect();
    let status = shekyl_daemon::run::main_loading(
        &args,
        &Platform {
            home: Some(dir),
            service_parent: None,
            session_dir: None,
            service_rendezvous: None,
        },
        shekyl_daemon_config::load_default_file_unread,
    );
    std::process::exit(status);
}

/// Where the child's rendezvous goes: on Unix the private socket directory
/// the harness names, on Windows `Shekyl\rendezvous` under the account root
/// the child is given, the test's directory (`RPC_CHANNEL.md` §7.1).
#[cfg(unix)]
fn rendezvous_dir(dir: &Path) -> PathBuf {
    dir.join("s")
}

/// Windows: see the Unix arm.
#[cfg(windows)]
fn rendezvous_dir(dir: &Path) -> PathBuf {
    shekyl_rpc_rendezvous::account_dir(dir)
}

/// A daemon child and its directory.
struct Node {
    child: Child,
    dir: PathBuf,
    data: &'static str,
}

/// A working directory with its private socket directory, as a harness
/// makes it. Named `s`: under macOS's per-user temporary directory a
/// longer name leaves the socket's path over the 104-byte limit. On Windows
/// the daemon makes the directory itself, labelled.
fn workdir() -> shekyl_os_account::test_fixture::FixtureDir {
    let dir = shekyl_os_account::test_fixture::tempdir().expect("a directory");
    owner_only(dir.path());
    #[cfg(unix)]
    {
        let socket_dir = dir.path().join("s");
        std::fs::create_dir(&socket_dir).expect("the socket directory");
        owner_only(&socket_dir);
    }
    dir
}

/// Set `dir`'s mode to 0700 (Unix): every directory this test creates is
/// the owner's alone, whatever the box's umask would give it.
fn owner_only(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .expect("the directory's mode");
    }
    #[cfg(not(unix))]
    let _ = dir;
}

impl Node {
    /// Start this test binary again as `test_name`, the daemon child, in
    /// `dir` with the data directory `data`.
    fn spawn(test_name: &str, dir: &Path, data: &'static str) -> Self {
        Self::spawn_listening(test_name, dir, data, None)
    }

    /// [`Self::spawn`], listening for peers on `clearnet`. None come, so
    /// the node has no view of the network and is behind for its whole life.
    fn spawn_listening(
        test_name: &str,
        dir: &Path,
        data: &'static str,
        clearnet: Option<std::net::SocketAddr>,
    ) -> Self {
        std::fs::create_dir_all(dir.join(data)).expect("the data directory");
        owner_only(&dir.join(data));
        let stderr = File::create(dir.join(format!("{data}.stderr"))).expect("the stderr file");
        let mut command = Command::new(std::env::current_exe().expect("this test binary"));
        command
            .args(["--exact", test_name, "--nocapture"])
            .env(CHILD_DIR, dir)
            .env(CHILD_DATA, data)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr));
        if let Some(listen) = clearnet {
            command.env(CHILD_CLEARNET, listen.to_string());
        }
        let child =
            shekyl_spawn::spawn_lock::with(|| command.spawn()).expect("the daemon child starts");
        Self {
            child,
            dir: dir.to_path_buf(),
            data,
        }
    }

    /// The one socket in the socket directory, once the daemon answers on
    /// it with a JSON-RPC reply.
    fn wait_for_owner(&mut self) -> PathBuf {
        let deadline = Instant::now() + READY;
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait().expect("the child's state") {
                panic!(
                    "the daemon ended before its owner's socket answered: {status}\n{}",
                    self.evidence()
                );
            }
            if let Some(path) = self.socket() {
                if let Some(reply) = post(&path, "version") {
                    assert!(reply.contains("\"result\""), "{reply}");
                    return path;
                }
            }
            std::thread::sleep(POLL);
        }
        panic!(
            "the owner's socket did not answer in {} s\n{}",
            READY.as_secs(),
            self.evidence()
        );
    }

    /// The socket (Unix) or the rendezvous record (Windows) the daemon
    /// published, found as a client finds it: by the daemon's own naming
    /// for regtest's default instance, in the harness's directory.
    fn socket(&self) -> Option<PathBuf> {
        let path = target(&self.dir)
            .path()
            .expect("a named directory")
            .to_path_buf();
        path.exists().then_some(path)
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join(self.data).join("shekyld.log")).unwrap_or_default()
    }

    fn stderr(&self) -> String {
        std::fs::read_to_string(self.dir.join(format!("{}.stderr", self.data))).unwrap_or_default()
    }

    fn evidence(&self) -> String {
        format!("log:\n{}\nstderr:\n{}", self.log(), self.stderr())
    }

    /// The exit status, if the daemon ends within `within`.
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

    /// Ask the daemon to stop over its owner's leg: `daemon_stop`, the
    /// host administrator's.
    fn stop(rendezvous: &Path) {
        let reply = post(rendezvous, "daemon_stop").expect("daemon_stop is answered");
        assert!(reply.contains("\"result\""), "{reply}");
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            drop(self.child.kill());
            drop(self.child.wait());
        }
    }
}

/// "This computer"'s client, told the child's rendezvous directory: the
/// rendezvous by the daemon's own naming (`RPC_CHANNEL.md` RT-15, §7.1).
fn target(dir: &Path) -> LocalTarget {
    LocalTarget::test_override(
        Network::Regtest,
        &Instance::Default,
        Some(&rendezvous_dir(dir)),
        None,
    )
}

/// One JSON-RPC call over the owner's leg at `rendezvous`, through the
/// client resolved in the rendezvous's own directory; the reply's body, or
/// `None` while nothing serves it.
fn post(rendezvous: &Path, method: &str) -> Option<String> {
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}"}}"#);
    post_body(rendezvous, &body, Duration::from_secs(10))
}

/// [`post`], of a whole request, its reply waited for at most `within`.
fn post_body(rendezvous: &Path, body: &str, within: Duration) -> Option<String> {
    let target = LocalTarget::test_override(
        Network::Regtest,
        &Instance::Default,
        rendezvous.parent(),
        None,
    );
    let reply = target.post(body.as_bytes(), within).ok()?;
    String::from_utf8(reply.to_vec()).ok()
}

/// **The owner is the host's administrator, and the daemon's life is its
/// rendezvous's.** Over the owner's leg, a host-only read is answered, not
/// refused as host-only. Removing the socket (Unix) or the record (Windows)
/// stops the daemon cleanly (exit 0), and it says why. Red edit: start the
/// RPC with no owner's leg, and nothing answers in the socket directory.
#[test]
fn removing_the_owners_socket_stops_the_daemon_cleanly() {
    const NAME: &str = "removing_the_owners_socket_stops_the_daemon_cleanly";
    run_child_if_requested();
    let dir = workdir();
    let mut node = Node::spawn(NAME, dir.path(), "data");
    let socket = node.wait_for_owner();
    let host_only = post(&socket, "relay_stats").expect("a reply");
    assert!(
        !host_only.contains("grant.host-only"),
        "the owner was refused a host-only read: {host_only}"
    );
    std::fs::remove_file(&socket).expect("remove the socket");
    let status = node
        .ended_within(STOP_ARRIVES)
        .unwrap_or_else(|| panic!("the daemon kept running\n{}", node.evidence()));
    assert!(status.success(), "{status}\n{}", node.evidence());
    assert!(
        node.log()
            .contains("stop requested by the owner's socket going"),
        "{}",
        node.evidence()
    );
}

/// **A clean stop removes the rendezvous, and a second daemon of the same
/// account, network and instance is refused while the first answers.** The
/// second has its own data directory, so it is the rendezvous that refuses
/// it, not the data directory's lock. The first is stopped over its owner's
/// leg (`daemon_stop`). Red edit: keep the rendezvous on stop, and it is
/// still there after the first daemon exits.
#[test]
fn a_second_daemon_is_refused_and_a_clean_stop_removes_the_socket() {
    const NAME: &str = "a_second_daemon_is_refused_and_a_clean_stop_removes_the_socket";
    run_child_if_requested();
    let dir = workdir();
    let mut first = Node::spawn(NAME, dir.path(), "first");
    let socket = first.wait_for_owner();

    let mut second = Node::spawn(NAME, dir.path(), "second");
    let status = second
        .ended_within(STOP_ARRIVES)
        .unwrap_or_else(|| panic!("the second daemon kept running\n{}", second.evidence()));
    assert_eq!(status.code(), Some(2), "{}", second.evidence());
    assert!(
        second.stderr().contains("config.socket.running"),
        "{}",
        second.evidence()
    );
    assert!(socket.exists(), "the first daemon's socket was not touched");

    Node::stop(&socket);
    let status = first
        .ended_within(STOP_ARRIVES)
        .unwrap_or_else(|| panic!("the daemon kept running\n{}", first.evidence()));
    assert!(status.success(), "{status}\n{}", first.evidence());
    assert!(
        !socket.exists(),
        "a clean stop removes the owner's rendezvous"
    );
}

/// **A node without peers queues a submission at once, and stops.** It is
/// behind, so its pool cannot judge the submission: the call answers
/// `queued` well inside a wallet's own time limit, the same bytes offered
/// again answer `queued` (one pending offer per txid), the reads beside
/// them are answered, and the stop ends the queued offer with the pool
/// rather than waiting for it.
///
/// Red edit: let the pool hold a caller's submission while the node is
/// behind, and the submission has no answer in time. A stop with a
/// submission still being judged is `shekyl-daemon-rpc`'s own test
/// (`the_stop_ends_a_submission_still_being_judged`): this daemon is behind,
/// so none is.
#[test]
fn a_node_without_peers_queues_a_submission_at_once_and_stops() {
    const NAME: &str = "a_node_without_peers_queues_a_submission_at_once_and_stops";
    /// Far inside a wallet's 30 s limit for one call.
    const AT_ONCE: Duration = Duration::from_secs(5);
    run_child_if_requested();
    let dir = workdir();
    let listen = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|free| free.local_addr())
        .expect("a free port");
    let mut node = Node::spawn_listening(NAME, dir.path(), "data", Some(listen));
    let socket = node.wait_for_owner();

    let tx = submit_fixtures::tx_bytes(&submit_fixtures::spend_tx(1_000_000));
    let submit = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tx_submit",
        "params": { "body": shekyl_rpc_types::kinds::Bytes(tx) },
    })
    .to_string();
    for offer in ["the first offer", "the same bytes again"] {
        let reply = post_body(&socket, &submit, AT_ONCE);
        assert!(
            reply
                .as_ref()
                .is_some_and(|r| r.contains("\"verdict\":\"queued\"")),
            "{offer}: queued, at once: {reply:?}\n{}",
            node.evidence()
        );
    }
    for read in ["chain_height", "daemon_status"] {
        let reply = post(&socket, read)
            .unwrap_or_else(|| panic!("{read} had no answer\n{}", node.evidence()));
        assert!(reply.contains("\"result\""), "{read}: {reply}");
    }

    Node::stop(&socket);
    let status = node
        .ended_within(STOP_ARRIVES)
        .unwrap_or_else(|| panic!("the daemon kept running\n{}", node.evidence()));
    assert!(status.success(), "{status}\n{}", node.evidence());
}
