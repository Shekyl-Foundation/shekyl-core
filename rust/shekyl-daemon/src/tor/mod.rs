// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The daemon's Tor supervisor (`TOR_SUPERVISOR.md` §4, increment 3;
//! `TOR_SUPERVISOR_LIFT_ROUND.md` §3.3).
//!
//! Two actors in one task. The node layer (`node`) keeps the node's own
//! facts under every `tor` setting and answers the RPC's asks. Under a
//! managed Tor, beside it, runs the instance: `shekyl-tor-supervisor`'s
//! driver, over the daemon's host (`host`), which publishes its route and
//! facet on the network and renders what it says (`said`). The two reach
//! each other only by messages.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use shekyl_daemon_config::sections::Tor;
use shekyl_daemon_config::RunMode;
use shekyl_daemon_rpc::chain_facts::FactsFault;
use shekyl_daemon_rpc::tor_facts::{TorFacts, TorFuture, TorHandle};
use shekyl_node::{DescriptorFetch, DescriptorFetched, Network};
use shekyl_p2p::{ProbeSink, SupervisorFeeds, TOR_SOCKS_TIMEOUT};
use shekyl_timing_engine::EngineError;
use shekyl_tor_control_client::binary::{
    discover_and_verify, discover_and_verify_at, TorBinaryError,
};
use shekyl_tor_control_client::control::{ServiceId, SocksTimeout};
use shekyl_tor_control_client::onion_identity::OnionIdentity;
use shekyl_tor_control_client::supervisor::{wire_cause, Policy, READING_WAIT};
use shekyl_tor_status::{held_at_start_sentence, install_sentence, TorStatus};
use shekyl_tor_supervisor::{
    classify_pin, instance_inbox, DataDirs, Instance, InstanceEnd, InstanceInbox, InstanceOwner,
    InstancePoster, InstanceRoot, OnionPorts, OnionSource, PinSource, ProbeArrival, RootRefused,
    Start,
};
use tokio::task::JoinHandle;

#[cfg(all(test, unix))]
mod fetch_live_tests;
mod host;
#[cfg(all(test, unix))]
mod loop_tests;
mod node;
pub(crate) mod onion_key;
mod said;
#[cfg(test)]
mod trace_tests;

use self::host::{ForwardNoted, NetworkDraws, NodeBeside, NodeHost};
use self::node::actor::{
    node_inbox, NodeActor, NodeArrival, NodeAsker, NodeInbox, NodeOwner, NodePoster,
};
use self::node::{Connectors, TorSetting};

/// The managed Tor answers a SOCKS request it cannot attach just inside the
/// Tor dial deadline, so the dial's class is Tor's reply, never a race with
/// that deadline (`TOR_SUPERVISOR.md` §4.2).
const SOCKS_TIMEOUT: SocksTimeout = TOR_SOCKS_TIMEOUT;
/// The supervisor's waits.
fn policy() -> Policy {
    Policy::provisional()
}
/// The onion's stream cap.
const MAX_STREAMS: u16 = 8;
/// The managed Tor's root under the daemon's data directory
/// (`TOR_SUPERVISOR_LIFT_ROUND.md` §5.2, Rick's (a)): its per-boot
/// directories, their kept logs, the directory cache and a persistent onion's
/// guards, and nothing else's.
const TOR_ROOT_NAME: &str = "tor";
/// The supervisor's two inboxes, made before the node opens: the network's
/// producers publish into them from their first value (`TOR_SUPERVISOR.md`
/// §5). The node layer's takes the node's facts and the RPC's asks; the
/// managed Tor's takes the probes. [`begin`] starts the supervisor on them,
/// and under `off` or an operator's Tor drops the managed Tor's unused.
pub struct Prepared {
    node_owner: NodeOwner,
    node_inbox: NodeInbox,
    owner: InstanceOwner,
    inbox: InstanceInbox,
    /// The managed Tor's persistent onion, until [`begin`] takes it.
    persistent_onion: Option<OnionIdentity>,
}

impl Prepared {
    /// The RPC's two asks of this supervisor (`daemon_status`'s `hiding`
    /// and Tor status), which the node layer answers. Taken before the RPC
    /// starts: an ask posted before the loop runs is answered by its first
    /// pass, and one after the stop is refused as not ready. Holding it
    /// never holds off the stop.
    #[must_use]
    pub fn asks(&self) -> TorHandle {
        Arc::new(TorAsks(self.node_owner.asker()))
    }

    /// The managed Tor's fetch of a holder's descriptor, which a shard
    /// read asks before it redials after a stall (`SF-D14`). Given to the
    /// node under every `tor` setting; the node asks it only when Tor is
    /// managed. An ask is answered [`DescriptorFetched::NotAsked`] when no
    /// managed Tor runs, when the address is not a v3 onion, and when the
    /// supervisor stops before it answers. The fetch client bounds each
    /// ask (`DESCRIPTOR_FETCH_LIMIT`); nothing here waits longer.
    #[must_use]
    pub fn descriptor_fetch(&self) -> DescriptorFetch {
        let poster = self.inbox.poster();
        Arc::new(move |onion: String| {
            let poster = poster.clone();
            Box::pin(async move { descriptor_fetched(&poster, &onion).await })
        })
    }
}

/// The supervisor's service id for a holder's `<id>.onion` hostname, as the
/// fetch client names it. `None` for anything that is not a v3 onion
/// hostname, a bare id among them.
fn holder_service_id(onion: &str) -> Option<ServiceId> {
    onion.strip_suffix(".onion").and_then(ServiceId::parse)
}

/// One descriptor fetch through the managed Tor's supervisor, as the fetch
/// client reads it. `onion` is the holder's `<id>.onion` hostname; the
/// supervisor takes the bare id.
async fn descriptor_fetched(poster: &InstancePoster, onion: &str) -> DescriptorFetched {
    use shekyl_tor_supervisor::DescriptorFetched as Tor;
    let Some(id) = holder_service_id(onion) else {
        return DescriptorFetched::NotAsked;
    };
    let (done, answer) = tokio::sync::oneshot::channel();
    poster.fetch_descriptor(id, done);
    match answer.await {
        Ok(Tor::Received) => DescriptorFetched::Received,
        Ok(Tor::NotLaunched) => DescriptorFetched::NotLaunched,
        Ok(Tor::Failed) => DescriptorFetched::Failed,
        // The supervisor dropped the ask unanswered: its loop has stopped.
        Ok(Tor::NotAsked) | Err(_) => DescriptorFetched::NotAsked,
    }
}

/// The supervisor's asks, as `daemon_status` reads them.
struct TorAsks(Option<NodeAsker>);

impl TorFacts for TorAsks {
    fn hiding(&self) -> TorFuture<'_, bool> {
        let answer = self.0.as_ref().and_then(NodeAsker::ask_hiding);
        Box::pin(async move { answered(answer).await })
    }

    fn status(&self) -> TorFuture<'_, TorStatus> {
        let answer = self.0.as_ref().and_then(NodeAsker::ask_status);
        Box::pin(async move { answered(answer).await })
    }
}

/// An ask's answer: not ready when the inbox is gone, or the loop ended
/// before it answered.
async fn answered<T>(answer: Option<tokio::sync::oneshot::Receiver<T>>) -> Result<T, FactsFault> {
    answer
        .ok_or(FactsFault::NotReady)?
        .await
        .map_err(|_| FactsFault::NotReady)
}

/// The supervisor's inbox, and the feeds the network publishes into, under
/// every `tor` setting: the supervisor answers the node's status whether
/// or not it runs the Tor (Rick, 2026-11-10). `persistent_onion` is the
/// managed Tor's key the walk loaded (`tor-onion-key-file`), held here
/// until [`begin`] hands it to the supervisor; `None`, the onion is new at
/// that boot.
#[must_use]
pub fn prepare(persistent_onion: Option<OnionIdentity>) -> (Prepared, SupervisorFeeds) {
    let (node_owner, node_inbox) = node_inbox();
    let (owner, inbox) = instance_inbox();
    let feeds = feeds(&node_inbox.poster(), inbox.poster());
    (
        Prepared {
            node_owner,
            node_inbox,
            owner,
            inbox,
            persistent_onion,
        },
        feeds,
    )
}

/// The feeds the network publishes into: the node's facts to the node
/// layer, each probe that arrived to the managed Tor.
fn feeds(node: &NodePoster, instance: InstancePoster) -> SupervisorFeeds {
    let tally = node.clone();
    let path = node.clone();
    let verdict = node.clone();
    let sessions = node.clone();
    SupervisorFeeds {
        tally: Arc::new(move |value| tally.set(|cells| cells.tally = Some(value))),
        path: Arc::new(move |fact| path.post(NodeArrival::Path(fact))),
        reading_wait: READING_WAIT,
        probes: Arc::new(ProbesToInstance(instance)),
        verdict: Arc::new(move |value| verdict.set(|cells| cells.verdict = Some(value))),
        sessions: Arc::new(move |value| sessions.set(|cells| cells.sessions = Some(value))),
    }
}

/// The session layer's probe sink, posting each arrival to the managed
/// Tor's inbox as the instance takes it (§3.4).
struct ProbesToInstance(InstancePoster);

impl ProbeSink for ProbesToInstance {
    fn probe_arrived(&self, arrival: shekyl_p2p::ProbeArrival) {
        self.0.probe_arrived(ProbeArrival {
            minted_at: arrival.minted_at,
            arrived_at: arrival.arrived_at,
            asleep: arrival.asleep,
        });
    }
}

/// The running supervisor. Dropping it stops the loop, as
/// [`Self::shutdown`] does, without waiting for Tor's directory to be torn
/// down.
pub struct Supervisor {
    node_owner: NodeOwner,
    owner: InstanceOwner,
    /// The forward listener as noted, for the node layer's address line.
    forward: ForwardNoted,
    /// The loop's task, until [`Self::ended`] has read its end.
    task: Option<JoinHandle<Result<(), SupervisorEnd>>>,
    /// Whether it runs this node's Tor (`tor = managed`).
    managed: bool,
}

/// Why the supervisor ended while the daemon ran (rule 125: a long-lived task
/// reports its end). The daemon stops on it and exits failed: with `tor =
/// managed` and clearnet off, a node without its supervisor has no network,
/// and under every setting `daemon_status` answers "not ready".
///
/// Its own type, not a `shekyl_node::NodeEnd` variant: the daemon starts
/// the supervisor beside the node, not inside it, and the daemon's wait
/// reads it (`run.rs`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SupervisorEnd {
    /// The node's timing engine refused the supervisor's registration.
    NoScheduler(EngineError),
    /// The managed Tor's root (`<data-dir>/tor/`) was not claimed: another
    /// process holds it, another account can write it, or it cannot be made.
    TorRoot(RootRefusal),
    /// The operating system's random source refused the managed Tor's
    /// per-boot onion key. There is no fallback: a weaker source would mint
    /// a guessable key.
    NoOnionKey,
    /// The operating system's random source refused the isolation pair the
    /// managed Tor's probe dials on.
    NoProbeIsolation,
    /// The operating system's random source refused the draw of a persistent
    /// onion's second-layer guards (`TSR-W1`). There is no fallback: a
    /// predictable draw is one an adversary can steer into.
    NoGuardDraw,
    /// The core asked for a publish of an onion that keeps its guards, and
    /// this Tor holds no confirmed pin: a broken promise between the core
    /// and this driver (`TSR-W1`). Nothing is published.
    UnpinnedPublish,
    /// The core asked for a publish, and this driver holds no route: a
    /// broken promise between the core and this driver, which asks for the
    /// route before the onion (§0.3 item 9). Nothing is published.
    UnroutedPublish,
    /// The core asked for a guard pin, and this driver holds no managed
    /// guard manager: a broken promise between the core and this driver
    /// (`TSR-W1`). A per-boot onion's Tor keeps its own guards, and the
    /// core does not ask. Nothing is pinned.
    NoGuardManager,
    /// The loop returned though no stop was asked. The loop ends only when
    /// its queue closes, and only [`Supervisor::shutdown`] or dropping the
    /// supervisor closes it, so this is a broken promise, not an operating
    /// condition.
    Returned,
    /// The loop panicked, in the panic's own words. A shipped build aborts
    /// the process on a panic, so this arm is reached only where panics
    /// unwind.
    Panicked(String),
    /// The runtime cancelled the loop's task.
    Cancelled,
}

impl SupervisorEnd {
    /// What the operator does about it (rule 82), said after the end.
    #[must_use]
    pub fn remedy(&self) -> &'static str {
        match self {
            Self::TorRoot(refusal) => refusal.remedy,
            Self::NoOnionKey | Self::NoProbeIsolation | Self::NoGuardDraw => {
                "Check that the system's random source works, then start the daemon again"
            }
            Self::NoScheduler(_)
            | Self::UnpinnedPublish
            | Self::UnroutedPublish
            | Self::NoGuardManager
            | Self::Returned
            | Self::Panicked(_)
            | Self::Cancelled => "Start the daemon again; if this repeats, report it with this log",
        }
    }
}

impl std::fmt::Display for SupervisorEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoScheduler(error) => write!(
                f,
                "the Tor supervisor did not start: the node's timing engine refused it ({error:?})"
            ),
            Self::TorRoot(refusal) => {
                write!(f, "the Tor supervisor did not start: {}", refusal.said)
            }
            Self::NoOnionKey => f.write_str(
                "the Tor supervisor did not start: the system's random source refused this node's onion key",
            ),
            Self::NoProbeIsolation => f.write_str(
                "the Tor supervisor did not start: the system's random source refused its probe's isolation",
            ),
            Self::NoGuardDraw => f.write_str(
                "the Tor supervisor stopped: the system's random source refused the draw of this node's onion guards",
            ),
            Self::UnpinnedPublish => f.write_str(
                "the Tor supervisor stopped: it was asked to publish this node's onion before its guards were pinned",
            ),
            Self::UnroutedPublish => f.write_str(
                "the Tor supervisor stopped: it was asked to publish this node's onion before its route was up",
            ),
            Self::NoGuardManager => f.write_str(
                "the Tor supervisor stopped: it was asked to pin this node's onion guards, and it holds no guard manager",
            ),
            Self::Returned => f.write_str("the Tor supervisor stopped though no stop was asked"),
            Self::Panicked(words) => write!(f, "the Tor supervisor panicked: {words}"),
            Self::Cancelled => f.write_str("the Tor supervisor's task was cancelled"),
        }
    }
}

impl From<InstanceEnd> for SupervisorEnd {
    /// The instance's end, in the daemon's words: one variant each.
    fn from(end: InstanceEnd) -> Self {
        match end {
            InstanceEnd::NoScheduler(error) => Self::NoScheduler(error),
            InstanceEnd::TorRoot(refused) => Self::TorRoot(refused.into()),
            InstanceEnd::NoOnionKey => Self::NoOnionKey,
            InstanceEnd::NoProbeIsolation => Self::NoProbeIsolation,
            InstanceEnd::NoGuardDraw => Self::NoGuardDraw,
            InstanceEnd::UnpinnedPublish => Self::UnpinnedPublish,
            InstanceEnd::UnroutedPublish => Self::UnroutedPublish,
            InstanceEnd::NoGuardManager => Self::NoGuardManager,
        }
    }
}

/// A refused claim of the managed Tor's root, as it is said: the end is
/// cloned and compared, and the refusal's I/O error is neither.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootRefusal {
    /// The refusal in words: which directory, and what is wrong with it.
    said: String,
    /// What the operator does about it.
    remedy: &'static str,
}

impl From<RootRefused> for RootRefusal {
    fn from(refused: RootRefused) -> Self {
        Self {
            said: refused.to_string(),
            remedy: refused.remedy(),
        }
    }
}

/// The end a joined loop task reports. Read only while the daemon runs: the
/// supervisor's queue is still open, so an `Ok` is a return nobody asked for.
fn joined_end(joined: Result<Result<(), SupervisorEnd>, tokio::task::JoinError>) -> SupervisorEnd {
    match joined {
        Ok(Err(end)) => end,
        Ok(Ok(())) => SupervisorEnd::Returned,
        Err(error) if error.is_panic() => {
            let payload = error.into_panic();
            let words = payload
                .downcast_ref::<&str>()
                .map(|words| (*words).to_owned())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "a panic with no message".to_owned());
            SupervisorEnd::Panicked(words)
        }
        Err(_) => SupervisorEnd::Cancelled,
    }
}

impl Supervisor {
    /// Whether it runs this node's Tor (`tor = managed`): what its stop
    /// tears down.
    #[must_use]
    pub fn managed(&self) -> bool {
        self.managed
    }

    /// The zone host's forward listener, once step 8 has bound it.
    pub fn note_forward(&self, forward: SocketAddr) {
        // The node layer's copy first: the instance's publish names this
        // listener, and the address line reads the copy.
        self.forward.note(forward);
        self.owner
            .forward(shekyl_tor_supervisor::Forward::Loopback {
                at: forward,
                // The daemon's onion serves whoever reaches the listener.
                listener: shekyl_tor_control_client::control::ServingListener::none(),
            });
    }

    /// The supervisor's status now. The node layer answers it in its next
    /// pass, with the managed Tor's part as that Tor's loop answers it in
    /// its own: neither waits on Tor, so a Tor that does not answer does not
    /// hold this (Rick, 2026-11-10). `None` once the loop has stopped.
    pub async fn status(&self) -> Option<TorStatus> {
        self.node_owner.ask_status()?.await.ok()
    }

    /// Resolves when the loop has ended on its own, with why; never, once
    /// it has. Only the daemon's wait reads it, while the daemon runs: the
    /// stop ([`Self::shutdown`]) is not an end. Cancel-safe: dropped before
    /// the loop ends, it leaves the task to the next call or the stop.
    pub async fn ended(&mut self) -> SupervisorEnd {
        let Some(task) = self.task.as_mut() else {
            return std::future::pending().await;
        };
        let joined = task.await;
        self.task = None;
        joined_end(joined)
    }

    /// A supervisor over `task`, for the daemon's wait tests: the task
    /// stands in for the loop, and its end is the loop's.
    #[cfg(test)]
    pub(crate) fn over_task(task: JoinHandle<Result<(), SupervisorEnd>>) -> Self {
        let (node_owner, _node_inbox) = node_inbox();
        let (owner, _inbox) = instance_inbox();
        Self {
            node_owner,
            owner,
            forward: ForwardNoted::default(),
            task: Some(task),
            managed: false,
        }
    }

    /// Stop Tor and wait for the directory to be torn down.
    pub async fn shutdown(self) {
        let Self {
            mut node_owner,
            mut owner,
            task,
            ..
        } = self;
        node_owner.stop();
        owner.stop();
        if let Some(task) = task {
            let _joined = task.await;
        }
    }
}

/// The pin half of a managed Tor's start, read for the configuration check
/// (`INPUT_GRAMMAR.md` IG-Q59): the binary is discovered and verified, and
/// not started.
///
/// `None` when the pin is accepted. Otherwise one warning. The cause is the
/// class the supervisor's pin takes, spoken with [`install_sentence`]; the
/// parenthetical is the pin error, which for a missed discovery names every
/// path it searched. The last sentence is [`held_at_start_sentence`]: no
/// session exists at a check, so it says what the node will do. Under TB-2
/// a pin that fails is announced and the daemon starts all the same.
#[must_use]
pub fn pin_warning(binary: Option<&Path>, clearnet_on: bool) -> Option<String> {
    let verified = match binary {
        Some(path) => discover_and_verify_at(path),
        None => discover_and_verify(),
    };
    verified
        .err()
        .map(|error| pin_warning_line(&error, clearnet_on))
}

/// A pin error in words: the class's install sentence, then the error,
/// whose display is the detail. A refusal names the file and the reason; a
/// `NotFound` lists `searched`. The status carries neither (Rick,
/// 2026-11-12: the file stays in the daemon's log, IG-F26).
fn pin_refusal_line(error: &TorBinaryError) -> String {
    let class = classify_pin(error);
    let sentence = wire_cause(&class.cause)
        .as_ref()
        .and_then(install_sentence)
        .expect("a pin class is an install cause");
    format!("managed Tor: {sentence} ({error})")
}

/// The warning text for a pin error at a start or a check, with what the
/// node will do.
fn pin_warning_line(error: &TorBinaryError, clearnet_on: bool) -> String {
    let consequence = held_at_start_sentence(clearnet_on);
    format!("warning: {} {consequence}", pin_refusal_line(error))
}

/// The managed Tor's root, `<data_dir>/tor`. Under the service manager what
/// it keeps across boots takes the service's home's access list, which
/// admits the service, SYSTEM and Administrators (D3 of
/// `RPC_CHANNEL_RT_W14_PREFLIGHT.md`), so an administrator's
/// `service daemon remove --data` deletes it; for a node its operator runs it
/// is the account's alone.
#[must_use]
pub fn root(data_dir: &Path, run_mode: RunMode) -> InstanceRoot {
    let dir = data_dir.join(TOR_ROOT_NAME);
    match run_mode {
        RunMode::User => InstanceRoot::at(dir),
        RunMode::Service => InstanceRoot::in_service_home(dir),
    }
}

/// Start the supervisor on its inbox, under every `tor` setting. A managed
/// Tor is launched and supervised; under `off` or an operator's Tor the
/// supervisor runs nothing and answers the status from what the network
/// publishes. `network` is where the route, the onion and the inbound facet
/// are published, and whose timing engine the supervisor's waits are owned
/// by. The managed Tor's onion is the one `prepared` carries, or new at
/// this boot; `root` is where it writes ([`root`]).
#[must_use]
pub fn begin(
    mut prepared: Prepared,
    tor: &Tor,
    clearnet_on: bool,
    virtual_port: u16,
    root: InstanceRoot,
    handle: &tokio::runtime::Handle,
    network: Network,
) -> Supervisor {
    let supervises = match tor {
        Tor::Managed { binary, .. } => Supervises::Managed {
            pin: PinSource::Discover(binary.clone()),
            onion: prepared
                .persistent_onion
                .take()
                .map_or(OnionSource::PerBoot, OnionSource::Persistent),
        },
        Tor::Operator { .. } => Supervises::Unmanaged(TorSetting::Operator),
        Tor::Off => Supervises::Unmanaged(TorSetting::Off),
    };
    let managed = matches!(supervises, Supervises::Managed { .. });
    let Prepared {
        node_owner,
        node_inbox,
        owner,
        inbox,
        ..
    } = prepared;
    let forward = ForwardNoted::default();
    let task = handle.spawn(drive(
        supervises,
        policy(),
        clearnet_on,
        virtual_port,
        root,
        Inboxes {
            node: node_inbox,
            instance: inbox,
            forward: forward.clone(),
        },
        network,
    ));
    Supervisor {
        node_owner,
        owner,
        forward,
        task: Some(task),
        managed,
    }
}

/// What the supervisor supervises.
enum Supervises {
    /// A Tor this daemon launches, from this binary, publishing this onion.
    Managed {
        /// Where the binary comes from.
        pin: PinSource,
        /// Where the onion's key comes from.
        onion: OnionSource,
    },
    /// A Tor this node does not run: `off`, or an operator's.
    Unmanaged(TorSetting),
}

impl Supervises {
    /// The Tor setting this is.
    fn setting(&self) -> TorSetting {
        match self {
            Self::Managed { .. } => TorSetting::Managed,
            Self::Unmanaged(setting) => *setting,
        }
    }
}

/// What the daemon reaches the supervisor's two actors through: the node
/// layer's inbox, the managed Tor's, and the forward listener as the daemon
/// notes it, which the node layer's address line names.
struct Inboxes {
    node: NodeInbox,
    instance: InstanceInbox,
    forward: ForwardNoted,
}

/// The supervisor: the node layer under every setting, and beside it, under
/// a managed Tor, that Tor's loop (`TOR_SUPERVISOR_LIFT_ROUND.md` §3.3). Two
/// actors in one task, each with its own inbox, reaching each other only by
/// messages; the task's end is the supervisor's. A managed Tor's start that
/// cannot be made is that end. At the stop the node layer ends first and
/// the managed Tor's loop tears down; a managed Tor's loop that ends on its
/// own ends the supervisor, the node layer with it.
async fn drive(
    supervises: Supervises,
    policy: Policy,
    clearnet_on: bool,
    virtual_port: u16,
    root: InstanceRoot,
    inboxes: Inboxes,
    network: Network,
) -> Result<(), SupervisorEnd> {
    let connectors = Connectors {
        tor: supervises.setting(),
        clearnet_on,
    };
    let Inboxes {
        node,
        instance,
        forward,
    } = inboxes;
    // The render names Tor's directory: the root a managed Tor writes in.
    let tor_root = root.path().to_path_buf();
    let Supervises::Managed { pin, onion } = supervises else {
        NodeActor::new(connectors, node, network, None, tor_root)?
            .run()
            .await;
        return Ok(());
    };
    let to_node = node.poster();
    let to_instance = instance.poster();
    let start = Start {
        host: NodeHost::new(network.clone(), to_node.clone()),
        beside: NodeBeside::new(to_node, network.clone(), virtual_port, forward),
        // Named, not claimed: the driver claims it before its first launch.
        root,
        // The daemon's onion is per boot unless the operator keeps one, and
        // either way its Tor takes a new directory each boot (§6).
        dirs: DataDirs::PerBoot,
        onion,
        pin,
        ports: OnionPorts {
            virtual_port,
            max_streams: MAX_STREAMS,
        },
        socks_timeout: SOCKS_TIMEOUT,
        engine: network.engine(),
        draws: Box::new(NetworkDraws::new(network.clone())),
        free_space: shekyl_node::free_bytes,
        policy,
    };
    let managed = Instance::start(start, instance)?.run();
    let managed = async move { managed.await.map_err(SupervisorEnd::from) };
    let node = NodeActor::new(connectors, node, network, Some(to_instance), tor_root)?.run();
    tokio::pin!(managed, node);
    tokio::select! {
        ended = &mut managed => ended,
        () = &mut node => managed.await,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use super::*;
    use shekyl_tor_status::TorCause;

    /// A holder's hostname, as the fetch client builds it from the bond's
    /// endpoint (`ServingEndpoint::onion_address`, which is
    /// `v3_onion_hostname`), reaches the supervisor as its bare service
    /// id; anything else is not asked (`SF-D14`).
    ///
    /// Red edit: pass the hostname to `ServiceId::parse` unstripped (the
    /// holder's hostname reads `None`).
    #[test]
    fn a_holders_hostname_is_asked_by_its_bare_service_id() {
        let hostname = shekyl_onion_v3::v3_onion_hostname(&[7; 32]);
        let bare = hostname.strip_suffix(".onion").expect("a v3 hostname");
        assert_eq!(bare.len(), 56);
        let id = holder_service_id(&hostname).expect("the holder's hostname");
        assert_eq!(id.as_str(), bare);
        for refused in [
            bare.to_owned(),
            format!("{bare}.onion."),
            ".onion".to_owned(),
        ] {
            assert!(holder_service_id(&refused).is_none(), "{refused:?}");
        }
        let upper = format!("{}.onion", bare.to_uppercase());
        assert!(
            holder_service_id(&upper).is_none(),
            "an upper-case hostname"
        );
    }

    /// The managed Tor answers inside the Tor dial deadline: a blocked link
    /// is Tor's `0x06`, never a race with the deadline (case A, 2026-10-25:
    /// both were 120 s and the outcomes alternated). Launching with Tor's
    /// default, or setting it from another deadline, fails this.
    #[test]
    fn the_managed_tor_answers_inside_the_dial_deadline() {
        let timeout: u64 = SOCKS_TIMEOUT
            .as_arg()
            .expect("the daemon sets it")
            .parse()
            .expect("whole seconds");
        let deadline = shekyl_p2p::TOR_DIAL_WITHIN.as_secs();
        assert!(timeout < deadline, "{timeout} s inside {deadline} s");
        assert!(timeout >= deadline / 2, "not far inside it");
        // The dialer reads the same window the Tor is launched with: an
        // attempt failing at or after it is final within its test.
        assert_eq!(
            TOR_SOCKS_TIMEOUT.window(),
            Some(Duration::from_secs(timeout)),
            "one window"
        );
        assert_eq!(timeout, 105, "120 s less the 15 s margin");
        assert_eq!(
            TOR_SOCKS_TIMEOUT.earliest_expiry(),
            Some(Duration::from_secs(104)),
            "Tor counts a stream's age in whole seconds"
        );
    }

    /// **A refused pin's warning speaks the posture's words for the class the
    /// instance gives it.** A missed discovery names the paths it searched;
    /// the clearnet sentence is the connector's, not a hedge. The class is
    /// the instance's (`classify_pin`); the words are the posture's, so a
    /// second sentence table fails this.
    #[test]
    fn a_refused_pins_warning_speaks_the_posture() {
        let searched = PathBuf::from("/srv/missing/tor");
        let missing = TorBinaryError::NotFound {
            searched: vec![searched.clone()],
        };
        let line = pin_warning_line(&missing, false);
        let sentence = install_sentence(&TorCause::Missing).expect("an install cause");
        assert!(line.contains(sentence));
        assert!(line.contains(searched.to_str().unwrap()));
        assert!(line.contains(&held_at_start_sentence(false)));
        assert!(!line.contains(&held_at_start_sentence(true)));

        let unavailable = TorBinaryError::Unavailable {
            reason: "no bundle for this target",
        };
        let line = pin_warning_line(&unavailable, true);
        let sentence = install_sentence(&TorCause::Unavailable).expect("an install cause");
        assert!(line.contains(sentence));
        assert!(line.contains("no bundle for this target"));
        assert!(line.contains(&held_at_start_sentence(true)));

        let refused = TorBinaryError::NotAFile(PathBuf::from("/srv/tor-dir"));
        let line = pin_warning_line(&refused, false);
        let sentence = install_sentence(&TorCause::InstallDefect).expect("an install cause");
        assert!(line.contains(sentence));
        assert!(line.contains("was not started"));
        assert!(line.contains("/srv/tor-dir"));
        assert!(line.contains(&held_at_start_sentence(false)));
    }

    /// **A running re-check's refusal names the file and the reason** (Rick,
    /// 2026-11-12): the status carries no path, so the log does. That the
    /// instance says it only for a re-check is the instance's test; this is
    /// the daemon's words for it. Fails if the rendering drops the error.
    #[test]
    fn a_re_checks_refusal_names_the_file_and_the_reason() {
        let refused = TorBinaryError::NotExecutable(PathBuf::from("/srv/tor/tor"));
        let again = said::rendered(shekyl_tor_supervisor::Said::PinRefused(refused));
        assert_eq!(again.lines().count(), 1, "{again}");
        assert!(again.contains("WARN"), "{again}");
        assert!(again.contains("/srv/tor/tor"), "{again}");
        assert!(again.contains("not executable"), "{again}");
        assert!(again.contains("failed its check"), "{again}");
    }
}
