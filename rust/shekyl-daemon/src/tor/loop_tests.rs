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

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use shekyl_daemon_rpc::tor_facts::TorHandle;
use shekyl_p2p::OriginVerdict as RelayVerdict;
use shekyl_p2p::{
    Admit, Charged, ClaimCarrier, Complement, ComplementAnswer, CoreSyncData, DialEnd, Established,
    Intake, LinkLimits, Network, NetworkParts, NetworkPlan, NodeSync, PeerPlan, PoolDoor,
    SessionDoor, SessionFacts, SessionIntake, ShownAnswer, SocketId, Sockets, SupervisorFeeds,
    SyncInbound, SyncOwner, SyncPlace, SyncPlaces, Taken, TorPlan, TxId,
};
use shekyl_tor_control_client::binary::VerifiedTorBinary;
use shekyl_tor_status::{ManagedTor, Origination, TorCause, TorState, TorStatus};
use shekyl_tor_supervisor::stand_in::{
    alive, frozen_tor, launches, nothing_outlives, quiet_tor, stand_in_if_requested,
};
use shekyl_tor_supervisor::{InstanceRoot, OnionSource, PinSource};
use tokio::sync::watch;

use super::host::ForwardNoted;
use super::node::TorSetting;
use super::{drive, prepare, Inboxes, Prepared, Supervises, Supervisor, SupervisorEnd};

/// A sync owner that asks nothing and holds its places on each session
/// until it closes: a place dropped on a live session closes it.
#[derive(Default)]
struct NoSync {
    places: Mutex<HashMap<SocketId, SyncPlaces<()>>>,
}

impl SyncOwner for NoSync {
    type Ask = ();

    fn claim(&self, _: &Established, _: CoreSyncData, _: ClaimCarrier, _: Taken) {}
    fn message(&self, _: &Established, _: SyncInbound<()>, _: Taken) {}
    fn on_established(&self, session: &Established, places: SyncPlaces<()>) {
        self.places
            .lock()
            .expect("places")
            .insert(session.id(), places);
    }
    fn returned(&self, session: &Established, place: SyncPlace) {
        let mut held = self.places.lock().expect("places");
        let Some(places) = held.get_mut(&session.id()) else {
            return;
        };
        match place {
            SyncPlace::CompactBlock(place, _) => places.compact_blocks.push(place),
            SyncPlace::Bundle(place, ..) => places.bundles.push(place),
        }
    }
    fn on_closed(&self, facts: &SessionFacts, _: DialEnd) {
        let gone = self.places.lock().expect("places").remove(&facts.id);
        drop(gone);
    }
}

/// The node's synchronised watch, held for the process as the node holds
/// it: the relay actor ends when its sender drops, and with it every
/// session it held places on.
static NODE_SYNC: std::sync::LazyLock<watch::Sender<NodeSync>> =
    std::sync::LazyLock::new(|| watch::channel(NodeSync::Unsynchronised).0);

struct EmptyPool;

impl PoolDoor for EmptyPool {
    fn session(&self, _: SocketId) -> (SessionDoor, Intake) {
        (SessionDoor::new(()), Arc::new(EmptyPool))
    }
    fn shown(&self, _: &TxId) {}
    fn complement(&self, _: Vec<TxId>, answer: ComplementAnswer) {
        answer(Box::new(|| -> Complement { Box::new(std::iter::empty()) }));
    }
    fn shown_then(&self, answer: ShownAnswer) {
        answer(Box::new(Vec::new));
    }
}

impl SessionIntake for EmptyPool {
    fn take(&self, _: &[u8]) -> Result<Box<dyn Charged>, Admit> {
        Err(Admit::RefusedForm)
    }
}

/// An offline network whose Tor link the supervisor feeds.
pub(super) fn network(dir: &std::path::Path, feeds: SupervisorFeeds) -> Network {
    let node_sync = NODE_SYNC.subscribe();
    let (_, tip) = watch::channel(shekyl_p2p::AdvertisedTip {
        sync: CoreSyncData {
            current_height: 1,
            cumulative_difficulty: 1,
            cumulative_difficulty_top64: 0,
            top_id: [1; 32],
        },
        caps: shekyl_levin::TipCaps::of_empty_sections(),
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
        sync: Arc::new(NoSync::default()),
        pool: Arc::new(EmptyPool),
        node_sync,
        tip,
        supervisor: Some(feeds),
    })
    .expect("the network starts")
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
    // Made before the runtime, so dropped after it, a failed test included.
    let _held = Released;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("the loop's runtime");
    runtime.block_on(test(Dir(dir.path().to_path_buf())));
}

thread_local! {
    /// The networks [`supervise_fed`] handed a supervisor, held as the
    /// daemon's node holds its own (`run.rs` passes the supervisor a clone):
    /// a supervisor that ends by itself then never drops the last one on
    /// its task. A network owns a runtime, which is not dropped on an async
    /// thread.
    static HELD_NETWORKS: std::cell::RefCell<Vec<Network>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Drops the networks a loop test's supervisors were handed, on the test's
/// own thread once its runtime is gone.
struct Released;

impl Drop for Released {
    fn drop(&mut self) {
        let held = HELD_NETWORKS.with(|held| std::mem::take(&mut *held.borrow_mut()));
        drop(held);
    }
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
    HELD_NETWORKS.with(|held| held.borrow_mut().push(network.clone()));
    let forward = ForwardNoted::default();
    let task = tokio::spawn(drive(
        supervises,
        policy,
        true,
        18_021,
        super::root(&data_dir, shekyl_daemon_config::RunMode::User),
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
            pin: PinSource::unchecked(tor),
            onion: OnionSource::PerBoot,
        },
        policy,
    )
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

/// **A supervisor that runs no Tor holds none of a managed Tor's secrets.**
/// Under `off` and an operator's Tor the node layer runs alone: there is no
/// managed Tor's driver to hold an onion key, a probe isolation or a binary,
/// and the status has no managed Tor's part. A managed instance holds them
/// from its start (the crate's `a_managed_instance_holds_its_secrets_from_its_start`).
/// A failed mint is the supervisor's end, so a setting that does not use
/// them must not mint them; the mints are reached only through the managed
/// Tor's start. Red edit: start a managed Tor's driver whatever the setting.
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
                    pin: PinSource::unchecked(tor.clone()),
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
        let _held = InstanceRoot::at(&root)
            .claim_for_tests()
            .expect("the test's claim");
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
