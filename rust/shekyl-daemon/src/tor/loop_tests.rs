// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The supervisor's loop while Tor does not answer (Rick, 2026-11-10: the
//! supervisor never awaits Tor).
//!
//! The loop runs as the daemon runs it, on a real [`Network`], launching a
//! stand-in `tor` through the unpinned witness. A stand-in that says
//! nothing keeps the launch's first control reply from coming, so the
//! launch stays in flight for its bound; one that answers the launch and
//! then nothing, and ignores the close of its control connection, holds the
//! reap for Tor's grace. That is when an operator asks what is wrong with
//! Tor. Each stand-in records its process and its data directory, so a
//! test can see that neither outlives what ended it.

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use shekyl_daemon_rpc::tor_facts::TorHandle;
use shekyl_p2p::OriginVerdict as RelayVerdict;
use shekyl_p2p::{
    Admit, Answered, Arrival, ClaimCarrier, CoreSyncData, Established, LinkLimits, Network,
    NetworkParts, NetworkPlan, NodeSync, PeerPlan, PoolDoor, SessionPool, SocketId, Sockets,
    SupervisorFeeds, SyncInbound, SyncOwner, Taken, TorPlan, TxId,
};
use shekyl_tor_control_client::binary::VerifiedTorBinary;
use shekyl_tor_control_client::control::{ReplyFramer, SocksTimeout};
use shekyl_tor_control_client::supervisor::{Action, Input, Produced, Report};
use shekyl_tor_status::{ManagedTor, Origination, TorCause, TorState, TorStatus};
use shekyl_tor_supervisor::{
    DaemonTorConfig, DaemonTorControl, InstanceRoot, OnionPorts, OnionSource, PinSource, Start,
};
use tokio::sync::watch;

use super::host::{ForwardNoted, NetworkDraws, NodeBeside, NodeHost};
use super::node::actor::{Line, NodeArrival, NodeInbox, NodeOwner, NodeWoken};
use super::node::TorSetting;
use super::{
    drive, prepare, Drive, Inboxes, NodeDrive, Prepared, Supervises, Supervisor, SupervisorEnd,
};

struct NoSync;

impl SyncOwner for NoSync {
    fn claim(&self, _: &Established, _: CoreSyncData, _: ClaimCarrier, _: Taken) {}
    fn message(&self, _: &Established, _: SyncInbound, _: Taken) {}
}

struct EmptyPool;

impl PoolDoor for EmptyPool {
    fn session(&self, _: SocketId) -> Arc<dyn SessionPool> {
        Arc::new(EmptyPool)
    }
    fn shown(&self, _: &TxId) {}
    fn complement(&self, _: &[TxId]) -> Vec<Vec<u8>> {
        Vec::new()
    }
    fn shown_ids(&self) -> Vec<TxId> {
        Vec::new()
    }
}

impl SessionPool for EmptyPool {
    fn offer(&self, _: Vec<u8>, _: Arrival, answered: Answered) {
        answered(Admit::RefusedForm);
    }
}

/// An offline network whose Tor link the supervisor feeds.
pub(super) fn network(dir: &std::path::Path, feeds: SupervisorFeeds) -> Network {
    let (_, node_sync) = watch::channel(NodeSync::Unsynchronised);
    let (_, tip) = watch::channel(CoreSyncData {
        current_height: 1,
        cumulative_difficulty: 1,
        cumulative_difficulty_top64: 0,
        top_id: [1; 32],
    });
    Network::start(NetworkParts {
        plan: NetworkPlan {
            network_id: [7; 16],
            seeds: None,
            allow_local: true,
            reserved_descriptors: 8,
            limits: LinkLimits {
                upload: None,
                download: None,
            },
            relay_noise: false,
            clearnet: None,
            tor: TorPlan::None,
            peers: PeerPlan {
                address_file: dir.join("p2pstate.bin"),
                operator: Vec::new(),
                exclusive: Vec::new(),
                disclose_early: false,
            },
            bans: Vec::new(),
        },
        sockets: Sockets::new(),
        sync: Arc::new(NoSync),
        pool: Arc::new(EmptyPool),
        node_sync,
        tip,
        supervisor: Some(feeds),
    })
    .expect("the network starts")
}

/// Set only in a stand-in: the role this test binary plays as `tor`.
const STAND_IN_ROLE: &str = "SHEKYL_TOR_STAND_IN_ROLE";

/// Set only in a stand-in: the inherited control connection's descriptor.
const STAND_IN_FD: &str = "SHEKYL_TOR_STAND_IN_FD";

/// How long a frozen stand-in lives on after its control connection
/// closes: longer than Tor's grace, so the reap has to kill it.
const FROZEN_LIVES: Duration = Duration::from_secs(45);

/// What a stand-in `tor` does on its control connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    /// Says nothing, and exits when the connection closes, as Tor does when
    /// it loses its owning controller.
    Quiet,
    /// Answers its first two control commands (the launch's `GETINFO
    /// version`, then the next) and then nothing, and ignores the close of
    /// its control connection: it lives on for [`FROZEN_LIVES`], until it is
    /// killed. The reap waits Tor's grace for an exit that never comes.
    Frozen,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Self::Quiet => "quiet",
            Self::Frozen => "frozen",
        }
    }
}

/// A stand-in `tor` at `dir/tor`: a POSIX shell script that records its
/// launch, finds the inherited control connection, and `exec`s this test
/// binary (so the recorded process is the stand-in itself) to re-run `test`
/// (its full path, from `module_path!`) in `role`. The test calls
/// [`stand_in_if_requested`] first. Rust, not the shell, reads and writes
/// the connection: dash takes only one-digit descriptor numbers in a
/// redirection, and bash, whose `read -u` takes more, is neither at
/// `/bin/bash` on FreeBSD nor installed everywhere.
fn stand_in(dir: &Path, role: Role, test: &str) -> VerifiedTorBinary {
    let exe = std::env::current_exe().expect("the test binary");
    let exe = sh_quoted(exe.to_str().expect("a UTF-8 test binary path"));
    let name = sh_quoted(
        test.split_once("::")
            .expect("module path has a crate segment")
            .1,
    );
    let script = format!(
        "#!/bin/sh\n{RECORD}{OWNING_FD}export {STAND_IN_ROLE}={}\nexport {STAND_IN_FD}=\"$fd\"\n\
         exec {exe} {name} --exact --nocapture --test-threads=1\n",
        role.name()
    );
    let path = dir.join("tor");
    let mut file = std::fs::File::create(&path).expect("the stand-in");
    file.write_all(script.as_bytes())
        .expect("the stand-in's text");
    drop(file);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
        .expect("the stand-in runs");
    VerifiedTorBinary::unchecked_for_test(path)
}

/// `text` as one POSIX shell word: single-quoted, each `'` closing the quote,
/// escaped, and reopening it, so any path a checkout can have is carried.
fn sh_quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// **A path with an apostrophe is carried to the stand-in whole** (Copilot,
/// #1493): a checkout or build directory may hold one. Red edit: quote
/// without escaping, and the word ends at the apostrophe.
#[test]
fn a_quoted_word_carries_an_apostrophe() {
    assert_eq!(sh_quoted("/srv/build"), "'/srv/build'");
    assert_eq!(sh_quoted("/srv/o'brien/t"), "'/srv/o'\\''brien/t'");
}

/// The stand-in's role, in a re-run of the test that calls it; returns in
/// the test itself. It takes the control connection by its inherited number,
/// which only `unsafe` can (rule 45: allowed on this item alone).
#[allow(unsafe_code)]
fn stand_in_if_requested() {
    use std::io::{BufRead, BufReader};
    use std::os::fd::FromRawFd;

    let Some(role) = std::env::var_os(STAND_IN_ROLE) else {
        return;
    };
    let fd = std::env::var_os(STAND_IN_FD)
        .and_then(|n| n.to_str().and_then(|n| n.parse::<libc::c_int>().ok()))
        .expect("the control connection's descriptor");
    // SAFETY: `fd` is the control connection this process inherited, and
    // nothing else in it owns that descriptor.
    let connection = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut answers = connection.try_clone().expect("the connection's write half");
    let lines = BufReader::new(connection).split(b'\n');
    if role == Role::Quiet.name() {
        for line in lines {
            if line.is_err() {
                break;
            }
        }
        std::process::exit(0);
    }
    assert_eq!(role, Role::Frozen.name(), "a stand-in role");
    let mut answered = 0;
    for line in lines {
        let Ok(line) = line else {
            break;
        };
        if answered < 2 {
            answered += 1;
            let reply: &[u8] = if line.starts_with(b"GETINFO version") {
                b"250-version=0.4.9.14\r\n250 OK\r\n"
            } else {
                b"250 OK\r\n"
            };
            if answers.write_all(reply).is_err() {
                break;
            }
        }
    }
    std::thread::sleep(FROZEN_LIVES);
    std::process::exit(0);
}

/// The line each stand-in writes when it starts: its process id and the
/// data directory it was given (`--DataDirectory`, the first argument).
const RECORD: &str = r#"echo "$$ $2" >> "$(dirname "$0")/launches"
"#;

/// The shell that finds the inherited control connection's descriptor.
const OWNING_FD: &str = r#"fd=
while [ $# -gt 0 ]; do
  if [ "$1" = "--__OwningControllerFD" ]; then fd=$2; fi
  shift
done
"#;

/// A quiet stand-in ([`Role::Quiet`]) for `test`.
fn quiet_tor(dir: &Path, test: &str) -> VerifiedTorBinary {
    stand_in(dir, Role::Quiet, test)
}

/// A frozen stand-in ([`Role::Frozen`]) for `test`.
fn frozen_tor(dir: &Path, test: &str) -> VerifiedTorBinary {
    stand_in(dir, Role::Frozen, test)
}

/// The stand-ins launched so far: each one's process and data directory.
fn launches(dir: &Path) -> Vec<(String, PathBuf)> {
    std::fs::read_to_string(dir.join("launches"))
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            let (pid, data) = line.split_once(' ')?;
            Some((pid.to_owned(), PathBuf::from(data)))
        })
        .collect()
}

/// Whether process `pid` still runs: signal 0, which checks and sends
/// nothing. No process is started for it: this process launches Tor, and a
/// start outside the spawn lock could inherit Tor's control connection.
fn alive(pid: &str) -> bool {
    let pid = pid
        .parse::<i32>()
        .ok()
        .and_then(rustix::process::Pid::from_raw)
        .expect("a recorded process id");
    rustix::process::test_kill_process(pid).is_ok()
}

/// Each stand-in launched has exited and its data directory is gone.
fn nothing_outlives(dir: &Path, after: &str) {
    let launched = launches(dir);
    assert!(!launched.is_empty(), "{after}: no stand-in was launched");
    for (pid, data) in launched {
        assert!(!alive(&pid), "{after}: the stand-in {pid} still runs");
        assert!(
            !data.exists(),
            "{after}: its data directory {} is still there",
            data.display()
        );
    }
}

/// The directory a loop test works in, by path. The directory itself is
/// [`on_the_loops_runtime`]'s, which removes it only once the runtime is gone.
pub(super) struct Dir(PathBuf);

impl Dir {
    pub(super) fn path(&self) -> &Path {
        &self.0
    }
}

/// Run a loop test on the runtime the daemon's loop needs (two workers), in a
/// fresh directory. The runtime is made after the directory, so it is dropped
/// first, a failed test included: the supervisor's task, and the stand-in it
/// launched, end before the directory is removed. Under `#[tokio::test]` the
/// directory was the test's own and went first, while that task still
/// launched into it; the removal could stop part-way and leave the stand-in
/// behind.
pub(super) fn on_the_loops_runtime<F: std::future::Future<Output = ()>>(
    test: impl FnOnce(Dir) -> F,
) {
    let dir = tempfile::tempdir().expect("tempdir");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("the loop's runtime");
    runtime.block_on(test(Dir(dir.path().to_path_buf())));
}

/// The relay's verdict feed, as the network holds it.
type VerdictFeed = Arc<dyn Fn(RelayVerdict) + Send + Sync>;

/// The supervisor over `supervises`, under `policy`, its data directory
/// under `dir`: the node layer, and a managed Tor's loop beside it.
fn supervise_as(dir: &Path, supervises: Supervises, policy: super::Policy) -> Supervisor {
    supervise_fed(dir, supervises, policy).0
}

/// [`supervise_as`], with the RPC's asks and the relay's verdict feed kept
/// for the test: what `daemon_status` reads, and what the network publishes.
fn supervise_fed(
    dir: &Path,
    supervises: Supervises,
    policy: super::Policy,
) -> (Supervisor, TorHandle, VerdictFeed) {
    let data_dir = dir.join("data");
    std::fs::create_dir_all(&data_dir).expect("the data directory");
    let managed = matches!(supervises, Supervises::Managed { .. });
    let (prepared, feeds) = prepare(None);
    let asks = prepared.asks();
    let verdict = Arc::clone(&feeds.verdict);
    let Prepared {
        node_owner,
        node_inbox,
        owner,
        inbox,
        ..
    } = prepared;
    let network = network(dir, feeds);
    let forward = ForwardNoted::default();
    let task = tokio::spawn(drive(
        supervises,
        policy,
        true,
        18_021,
        data_dir,
        Inboxes {
            node: node_inbox,
            instance: inbox,
            forward: forward.clone(),
        },
        network,
    ));
    (
        Supervisor {
            node_owner,
            owner,
            forward,
            task: Some(task),
            managed,
        },
        asks,
        verdict,
    )
}

/// The supervisor's loop over `tor`, under `policy`.
fn supervise(dir: &Path, tor: VerifiedTorBinary, policy: super::Policy) -> Supervisor {
    supervise_as(
        dir,
        Supervises::Managed {
            pin: PinSource::Unchecked(tor),
            onion: OnionSource::PerBoot,
        },
        policy,
    )
}

/// A managed Tor's driver for `pin` and `onion`, its root `dir/data/tor`,
/// beside a node layer's inbox nobody reads: what it reports goes nowhere.
pub(super) fn start_drive(dir: &Path, pin: PinSource, onion: OnionSource) -> NodeDrive {
    start_drive_reporting(dir, pin, onion).0
}

/// [`start_drive`], with the node layer's inbox it reports into kept for the
/// test to read, and that inbox's owner, which keeps it open.
fn start_drive_reporting(
    dir: &Path,
    pin: PinSource,
    onion: OnionSource,
) -> (NodeDrive, NodeInbox, NodeOwner) {
    let data_dir = dir.join("data");
    std::fs::create_dir_all(&data_dir).expect("the data directory");
    let (prepared, feeds) = prepare(None);
    let Prepared {
        node_owner,
        node_inbox,
        inbox,
        ..
    } = prepared;
    let network = network(dir, feeds);
    let drive = Drive::start(
        Start {
            host: NodeHost::new(network.clone(), node_inbox.poster()),
            beside: NodeBeside::new(
                node_inbox.poster(),
                network.clone(),
                18_021,
                ForwardNoted::default(),
            ),
            root: InstanceRoot::at(data_dir.join(super::TOR_ROOT_NAME)),
            onion,
            pin,
            ports: OnionPorts {
                virtual_port: 18_021,
                max_streams: super::MAX_STREAMS,
            },
            socks_timeout: super::SOCKS_TIMEOUT,
            engine: network.engine(),
            draws: Box::new(NetworkDraws::new(network)),
            free_space: shekyl_node::free_bytes,
            policy: super::policy(),
        },
        inbox,
    )
    .expect("the driver");
    (drive, node_inbox, node_owner)
}

/// Ask the status, taken within a second.
async fn status_of(supervisor: &Supervisor, what: &str) -> ManagedTor {
    let status: TorStatus = tokio::time::timeout(Duration::from_secs(1), supervisor.status())
        .await
        .unwrap_or_else(|_| panic!("{what}: the status ask was held"))
        .expect("the loop runs");
    status
        .tor
        .expect("a managed Tor's status carries the managed object")
}

/// **A status ask and the stop are taken while Tor does not answer.** The
/// launch is sent and its reply never comes; twenty status asks, 50 ms
/// apart, are each answered within 250 ms, and the stop ends the loop
/// within 5 s, with the launch's Tor gone and its directory retired.
/// Awaiting the launch on the loop holds every ask and fails this; so does
/// a stop that leaves the launch to run on.
#[test]
fn a_status_ask_and_the_stop_are_taken_while_tor_does_not_answer() {
    stand_in_if_requested();
    on_the_loops_runtime(|dir| async move {
        let tor = quiet_tor(
            dir.path(),
            concat!(
                module_path!(),
                "::a_status_ask_and_the_stop_are_taken_while_tor_does_not_answer"
            ),
        );
        let supervisor = supervise(dir.path(), tor, super::policy());
        // The pin is accepted and the launch sent; its first reply does not come.
        tokio::time::sleep(Duration::from_millis(500)).await;
        for ask in 0..20 {
            let asked = Instant::now();
            let status = status_of(&supervisor, &format!("ask {ask}")).await;
            let took = asked.elapsed();
            assert!(took < Duration::from_millis(250), "ask {ask} took {took:?}");
            // The subject: the launch is in flight. A launch that had failed
            // would read `FailedStart`; one that had answered, `Bootstrapping`.
            assert_eq!(status.state, TorState::Restarting, "ask {ask}: {status:?}");
            assert_eq!(status.cause, None, "ask {ask}: {status:?}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::timeout(Duration::from_secs(5), supervisor.shutdown())
            .await
            .expect("the stop was taken while the launch waited");
        nothing_outlives(dir.path(), "the stop");
    });
}

/// **A launch the core gives up on ends its Tor.** The launch's first reply
/// never comes; one reply bound later (2 s here) the core faults it. The
/// launch has no clock of its own: the driver abandons it, and its task
/// stops that Tor and retires its directory, within a second. The next
/// launch waits 5 s here, so it is the abandon that ends it, not the next
/// launch taking its place. Fails if the launch waits on for a reply after
/// the core has given up (a bound of its own, or none), leaving that Tor
/// running.
#[test]
fn a_launch_the_core_gives_up_on_ends_its_tor() {
    stand_in_if_requested();
    on_the_loops_runtime(|dir| async move {
        let tor = quiet_tor(
            dir.path(),
            concat!(
                module_path!(),
                "::a_launch_the_core_gives_up_on_ends_its_tor"
            ),
        );
        let mut policy = super::policy();
        policy.reply_bound = Duration::from_secs(2);
        policy.base = Duration::from_secs(5);
        let supervisor = supervise(dir.path(), tor, policy);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let status = status_of(&supervisor, "before the fault").await;
            if status.cause == Some(TorCause::Unanswered) {
                break;
            }
            assert!(Instant::now() < deadline, "no fault: {status:?}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let (first, data) = launches(dir.path())
            .into_iter()
            .next()
            .expect("the first launch");
        let ended = Instant::now() + Duration::from_secs(1);
        while alive(&first) || data.exists() {
            assert!(
                Instant::now() < ended,
                "the abandoned launch's Tor {first} or its directory is still there"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::timeout(Duration::from_secs(5), supervisor.shutdown())
            .await
            .expect("the stop");
        nothing_outlives(dir.path(), "the stop");
    });
}

/// **A status ask and the stop are taken while a frozen Tor is reaped.** The
/// stand-in answers the launch and then nothing; one reply bound later (2 s
/// here) the supervisor faults it and reaps it. The stand-in ignores the
/// close of its control connection, so the reap waits Tor's grace (5 s)
/// before the kill. Once the fault is seen, twenty status asks, 50 ms
/// apart, are each answered within 250 ms, all inside that grace. The stop
/// is taken and waits for the reap, so it ends within the grace and a
/// margin, with the frozen Tor killed. Putting the reap back on the loop
/// (the loop waiting while `stop_for_respawn` runs) holds the asks and
/// fails this.
#[test]
fn a_status_ask_and_the_stop_are_taken_while_a_frozen_tor_is_reaped() {
    stand_in_if_requested();
    on_the_loops_runtime(|dir| async move {
        let tor = frozen_tor(
            dir.path(),
            concat!(
                module_path!(),
                "::a_status_ask_and_the_stop_are_taken_while_a_frozen_tor_is_reaped"
            ),
        );
        let mut policy = super::policy();
        policy.reply_bound = Duration::from_secs(2);
        let supervisor = supervise(dir.path(), tor, policy);
        // The launch is answered; a request after it is not, and is late one
        // bound later. Poll until the fault is seen: the reap is then in flight.
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let status = status_of(&supervisor, "the reap starts in the fault's step").await;
            if status.cause == Some(TorCause::Unanswered) {
                break;
            }
            assert!(Instant::now() < deadline, "no fault: {status:?}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let reaping = Instant::now();
        for ask in 0..20 {
            let asked = Instant::now();
            let status = status_of(&supervisor, &format!("ask {ask}")).await;
            let took = asked.elapsed();
            assert!(took < Duration::from_millis(250), "ask {ask} took {took:?}");
            // The subject: Tor is being restarted, not bootstrapping again.
            assert_eq!(status.state, TorState::Restarting, "ask {ask}: {status:?}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            reaping.elapsed() < Duration::from_secs(5),
            "the asks ran past the reap's grace: {:?}",
            reaping.elapsed()
        );
        tokio::time::timeout(Duration::from_secs(8), supervisor.shutdown())
            .await
            .expect("the stop was taken while the reap waited");
        nothing_outlives(dir.path(), "the stop");
    });
}

/// One `650` event line, framed as Tor sends it.
fn event(line: &str) -> shekyl_tor_control_client::control::ControlReply {
    let mut framer = ReplyFramer::default();
    framer.push_bytes(format!("650 {line}\r\n").as_bytes());
    framer
        .next_reply()
        .expect("frames")
        .expect("one complete reply")
}

/// **The onion's events are read from the `ADD_ONION` send.** Tor uploads
/// as soon as it takes the service, and its `HS_DESC` events reach the
/// inbox on their own path, ahead of the reply if the reply's task is slow.
/// Here the reply never comes: an `UPLOAD` for this onion, folded while the
/// add is in flight, starts its upload round. Fails if the service and its
/// rounds are set only when the reply is folded: the event is dropped, and
/// the first upload's probe never comes.
#[test]
fn an_upload_before_the_add_onion_reply_is_read() {
    stand_in_if_requested();
    on_the_loops_runtime(|dir| async move {
        let tor = frozen_tor(
            dir.path(),
            concat!(
                module_path!(),
                "::an_upload_before_the_add_onion_reply_is_read"
            ),
        );
        let mut drive = start_drive(
            dir.path(),
            PinSource::Unchecked(tor.clone()),
            OnionSource::PerBoot,
        );
        let events = drive.events.clone();
        // A Tor that answered its launch, and answers nothing after it.
        let up = DaemonTorControl::spawn_keeping(
            DaemonTorConfig {
                tor_binary: tor,
                root: drive
                    .claimed_root()
                    .expect("the Tor root")
                    .expect("claimed"),
                events,
                reply_deadline: Duration::from_secs(5),
                socks_timeout: SocksTimeout::TorDefault,
                guard_state: None,
            },
            tokio::time::sleep(Duration::from_secs(5)),
        )
        .await
        .unwrap_or_else(|_| panic!("the launch"));
        drive.control = Some(up);
        drive.forward = Some(std::net::SocketAddr::from(([127, 0, 0, 1], 18_022)));
        assert_eq!(drive.send_add(1), Ok(None), "the add is sent off the loop");
        let onion = drive.managed.onion.service_id().as_str().to_owned();
        let upload = event(&format!(
            "HS_DESC UPLOAD {onion} UNKNOWN $9E67E885D46AE284534EBA3B71A2DFE13A0E4783~Torr4Tor GOkbpjFN0/2R6w08BkOWd3Zj62ZDCvu7bVmkseOLvcY"
        ));
        let inputs = drive.event_inputs(&upload);
        assert!(
            inputs
                .iter()
                .any(|input| matches!(input, Input::UploadRoundStarted { .. })),
            "the upload was not read: {inputs:?}"
        );
        if let Some(control) = drive.control.take() {
            drop(control.shutdown().await);
        }
        // The network owns a runtime, which is not dropped on an async thread.
        tokio::task::spawn_blocking(move || drop(drive))
            .await
            .expect("the driver drops");
        nothing_outlives(dir.path(), "the shutdown");
    });
}

/// **A supervisor that runs no Tor holds none of a managed Tor's secrets.**
/// Under `off` and an operator's Tor the node layer runs alone: there is no
/// managed Tor's driver to hold an onion key, a probe isolation or a binary,
/// and the status has no managed Tor's part. Under `managed` the driver
/// holds them from its start. A failed mint is the supervisor's end, so a
/// setting that does not use them must not mint them; the mints are reached
/// only through the managed Tor's start. Red edit: start a managed Tor's
/// driver whatever the setting.
#[test]
fn an_unmanaged_setting_mints_no_secret() {
    on_the_loops_runtime(|dir| async move {
        for tor in [TorSetting::Off, TorSetting::Operator] {
            let supervisor = supervise_as(
                &dir.path().join(format!("{tor:?}")),
                Supervises::Unmanaged(tor),
                super::policy(),
            );
            let status = tokio::time::timeout(Duration::from_secs(1), supervisor.status())
                .await
                .expect("the status ask was held")
                .expect("the loop runs");
            assert!(status.tor.is_none(), "{tor:?}: a managed Tor's part");
            tokio::time::timeout(Duration::from_secs(5), supervisor.shutdown())
                .await
                .expect("the stop was taken");
        }
        let drive = start_drive(
            &dir.path().join("managed"),
            PinSource::Discover(None),
            OnionSource::PerBoot,
        );
        assert!(
            !drive.managed.onion.service_id().as_str().is_empty(),
            "a managed Tor's secrets"
        );
        // The network owns a runtime, which is not dropped on an async thread.
        tokio::task::spawn_blocking(move || drop(drive))
            .await
            .expect("the driver drops");
    });
}

/// **Under `tor = off` the supervisor answers the status and does not end
/// until its stop.** Its status ask is answered; its end does not resolve
/// while it runs; its stop is taken. Red edit: end the loop of a supervisor
/// that runs no Tor, or answer no status without one.
#[test]
fn an_off_supervisor_answers_and_runs_until_its_stop() {
    on_the_loops_runtime(|dir| async move {
        let mut supervisor = supervise_as(
            dir.path(),
            Supervises::Unmanaged(TorSetting::Off),
            super::policy(),
        );
        let status = tokio::time::timeout(Duration::from_secs(1), supervisor.status())
            .await
            .expect("the status ask was held")
            .expect("the loop runs");
        assert!(
            status.tor.is_none(),
            "an off supervisor reported a managed Tor: {status:?}"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(200), supervisor.ended())
                .await
                .is_err(),
            "a running supervisor reported an end"
        );
        tokio::time::timeout(Duration::from_secs(5), supervisor.shutdown())
            .await
            .expect("the stop was taken");
    });
}

/// **The driver tells the node layer what happened, and asks it for its
/// lines** (`TOR_SUPERVISOR_LIFT_ROUND.md` §3.3). A report in the step
/// arrives in the node layer's inbox as it was, ahead of the step's
/// actions; the posture and the progress line arrive as asks, each with the
/// managed Tor's own part of the status as the driver read it. Red edits:
/// drop a report while performing the step, or say a line on the driver
/// instead of asking.
#[test]
fn the_driver_reports_to_the_node_layer_and_asks_it_for_its_lines() {
    on_the_loops_runtime(|dir| async move {
        let (mut drive, mut node, _node_owner) =
            start_drive_reporting(dir.path(), PinSource::Discover(None), OnionSource::PerBoot);
        let running = Report::Running { at: 5 };
        // This step is the report alone. Performing the pin check that the
        // start left queued would move the phase before the line is asked.
        drive.step.items = vec![Produced::Report(running)];
        let _performed = drive.perform();
        let reported = node.wait().await;
        assert!(
            matches!(&reported, NodeWoken::Arrived(NodeArrival::Report(report)) if *report == running),
            "{reported:?}"
        );
        for (action, line) in [
            (Action::Announce, Line::Posture),
            (Action::SayProgress, Line::Progress),
        ] {
            assert!(drive.act(action).is_ok());
            let NodeWoken::Arrived(NodeArrival::Speak { line: asked, tor }) = node.wait().await
            else {
                panic!("an ask for {line:?}");
            };
            assert_eq!(asked, line);
            assert_eq!(tor.state, TorState::Restarting, "the driver's own part");
        }
        // The network owns a runtime, which is not dropped on an async thread.
        tokio::task::spawn_blocking(move || drop(drive))
            .await
            .expect("the driver drops");
    });
}

/// **The network's verdict reaches `hiding` and the status through the node
/// layer**, under a managed Tor and under `off`. The relay's verdict, fed as
/// the network feeds it, makes Health true, and the status the RPC reads
/// says address-hiding: beside the managed Tor's own part under `managed`,
/// with none under `off`. Red edits: route the verdict cell to the managed
/// Tor's inbox, or compose the status without the instance's part.
#[test]
fn the_networks_verdict_reaches_hiding_and_the_status_through_the_node_layer() {
    stand_in_if_requested();
    on_the_loops_runtime(|dir| async move {
        let tor = quiet_tor(
            dir.path(),
            concat!(
                module_path!(),
                "::the_networks_verdict_reaches_hiding_and_the_status_through_the_node_layer"
            ),
        );
        for (name, supervises) in [
            (
                "managed",
                Supervises::Managed {
                    pin: PinSource::Unchecked(tor.clone()),
                    onion: OnionSource::PerBoot,
                },
            ),
            ("off", Supervises::Unmanaged(TorSetting::Off)),
        ] {
            let managed = matches!(supervises, Supervises::Managed { .. });
            let (supervisor, asks, verdict) =
                supervise_fed(&dir.path().join(name), supervises, super::policy());
            // A managed Tor's pin is accepted and its launch sent; its first
            // reply does not come.
            tokio::time::sleep(Duration::from_millis(500)).await;
            verdict(RelayVerdict::Routable);
            let asked = Instant::now();
            while !matches!(asks.hiding().await, Ok(true)) {
                assert!(
                    asked.elapsed() < Duration::from_secs(2),
                    "{name}: the verdict never reached hiding"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let status = tokio::time::timeout(Duration::from_secs(1), supervisor.status())
                .await
                .expect("the status ask was held")
                .expect("the loop runs");
            assert_eq!(status.origination, Origination::AddressHiding, "{name}");
            assert_eq!(status.tor.is_some(), managed, "{name}: {status:?}");
            tokio::time::timeout(Duration::from_secs(5), supervisor.shutdown())
                .await
                .expect("the stop was taken");
        }
        nothing_outlives(dir.path(), "the stop");
    });
}

/// A driver for a persistent onion: its guard manager is loaded from the
/// onion's own guard directory under `dir` when the root is claimed.
pub(super) fn persistent(dir: &Path) -> NodeDrive {
    start_drive(
        dir,
        PinSource::Discover(None),
        OnionSource::Persistent(DaemonTorControl::mint_identity().expect("an onion identity")),
    )
}

/// **Nothing is written in the root until the driver claims it, and it is
/// claimed once**, for a per-boot onion and for a persistent one, whose
/// guards live in the root. A started driver has not made its root; the
/// first claim makes it, private, with its lock, and loads a persistent
/// onion's guard manager; a second hands back the same claim. Red edits:
/// claim at the start, or read the guards at the start (either makes the
/// root before the first launch), or claim on every launch (a second claim
/// of a held root is refused).
#[test]
fn the_root_is_claimed_at_the_first_launch_and_once() {
    on_the_loops_runtime(|dir| async move {
        for (name, keeps_guards) in [("per-boot", false), ("persistent", true)] {
            let dir = dir.path().join(name);
            let mut drive = if keeps_guards {
                persistent(&dir)
            } else {
                start_drive(&dir, PinSource::Discover(None), OnionSource::PerBoot)
            };
            let root = dir.join("data").join(super::TOR_ROOT_NAME);
            assert!(!root.exists(), "{name}: a started driver wrote its root");
            assert!(
                drive.managed.guards.is_none(),
                "{name}: guards read before the claim"
            );
            let first = drive.claimed_root().expect("not refused").expect("claimed");
            assert_eq!(first.path(), root, "{name}");
            let mode = std::fs::metadata(&root)
                .expect("the root")
                .permissions()
                .mode();
            assert_eq!(
                mode & 0o777,
                0o700,
                "{name}: the claim made the root private"
            );
            assert_eq!(
                drive.managed.guards.is_some(),
                keeps_guards,
                "{name}: the guard manager is loaded at the claim"
            );
            let second = drive.claimed_root().expect("not refused").expect("claimed");
            assert!(
                Arc::ptr_eq(&first, &second),
                "{name}: the root is claimed once"
            );
            tokio::task::spawn_blocking(move || drop(drive))
                .await
                .expect("the driver drops");
        }
    });
}

/// **A root another process holds ends the supervisor before any launch.**
/// The root is claimed first by the test; the supervisor's first launch
/// finds it held and ends with `TorRoot`, and no Tor was started. Red edit:
/// treat a held root as unusable (Tor is held and the supervisor runs on).
#[test]
fn a_held_root_ends_the_supervisor_and_launches_nothing() {
    stand_in_if_requested();
    on_the_loops_runtime(|dir| async move {
        let tor = quiet_tor(
            dir.path(),
            concat!(
                module_path!(),
                "::a_held_root_ends_the_supervisor_and_launches_nothing"
            ),
        );
        let root = dir.path().join("data").join(super::TOR_ROOT_NAME);
        let _held = InstanceRoot::at(&root).claim().expect("the test's claim");
        let mut supervisor = supervise(dir.path(), tor, super::policy());
        let end = tokio::time::timeout(Duration::from_secs(5), supervisor.ended())
            .await
            .expect("a held root ends the supervisor");
        assert!(matches!(end, SupervisorEnd::TorRoot(_)), "{end:?}");
        assert!(launches(dir.path()).is_empty(), "a Tor was launched");
    });
}

/// **A root that cannot be made holds Tor, and the node runs on** (§5.2's
/// row). A file stands where the root goes; the first launch's claim cannot
/// make the directory, so Tor is held as an unusable directory, no Tor is
/// started, the supervisor answers, and the file is left as it was. Red
/// edit: end the supervisor on an unusable root.
#[test]
fn an_unusable_root_holds_tor_and_the_supervisor_runs_on() {
    stand_in_if_requested();
    on_the_loops_runtime(|dir| async move {
        let tor = quiet_tor(
            dir.path(),
            concat!(
                module_path!(),
                "::an_unusable_root_holds_tor_and_the_supervisor_runs_on"
            ),
        );
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).expect("the data directory");
        let root = data_dir.join(super::TOR_ROOT_NAME);
        std::fs::write(&root, b"not a directory").expect("the file in the way");
        let supervisor = supervise(dir.path(), tor, super::policy());
        tokio::time::sleep(Duration::from_millis(500)).await;
        let status = status_of(&supervisor, "the held launch").await;
        assert_eq!(status.cause, Some(TorCause::Unusable(None)), "{status:?}");
        assert!(launches(dir.path()).is_empty(), "a Tor was launched");
        assert_eq!(
            std::fs::read(&root).expect("the file"),
            b"not a directory",
            "the file in the way is left as it was"
        );
        tokio::time::timeout(Duration::from_secs(5), supervisor.shutdown())
            .await
            .expect("the stop");
    });
}
