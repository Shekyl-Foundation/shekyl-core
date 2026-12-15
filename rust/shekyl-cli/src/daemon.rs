// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The shell's daemon client.
//!
//! One target (`RPC_CHANNEL.md` RT-15; RT-W10 step 5): "this computer"
//! (a local service's enrolled channel, otherwise the owner's leg) or an
//! enrolled channel. No target is a plaintext address (RT-W12 D1).
//! Connected on the first request, and reused. The daemon supplies the
//! enrolled grants for the channel, including which fields `daemon_status`
//! can show. The down-hint and the timeout are this client's; the bytes are
//! the shared transports'.
//!
//! The client reads the account key and never makes one: a status check
//! leaves nothing behind. Only a wallet opening its channel makes the key
//! (D2), or `rpc key create`.

use serde_json::Value;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use shekyl_rpc_client::{wire, RpcMethod};
use shekyl_rpc_transport::channel::{ChannelDaemon, ChannelFault, Held};
use shekyl_rpc_transport::local::{LocalFault, LocalTarget};
use shekyl_rpc_transport::{DaemonTarget, JsonRpcError, ResolveFault, ResolvedDaemon};
use shekyl_rpc_types::kinds::{Count, NoParams};
use shekyl_rpc_types::wire::daemon::DaemonStatus;
use shekyl_rpc_types::wire::node::{MineStart, MineStatus, Threads};
use shekyl_rpc_types::{core_rpc_version_string, IdentityExpectation, IdentityMismatch, Network};

/// Errors from the daemon RPC client with differentiated failure modes.
#[derive(Clone, Debug)]
pub enum DaemonError {
    NotConfigured,
    ConnectionRefused {
        detail: String,
        /// Recovery copy naming the daemon invocation that would fix it
        /// (the daemon's owner's start line), filled by the client for this
        /// computer's node (CU-1; CLI_USABILITY.md §CU-5 F1). `None` for a
        /// remote daemon, where "start it" would mislead.
        hint: Option<String>,
    },
    MalformedResponse(String),
    /// The identity handshake refused this daemon. The line is
    /// [`identity_line`].
    Identity(String),
    /// A JSON-RPC refusal. The operator line is [`shekyl_rpc_types::errors::RpcError::report`].
    Refusal(shekyl_rpc_types::errors::RpcError),
    /// The daemon serves no method by this name: it is on another RPC
    /// version than this build.
    NoSuchMethod(String),
    /// Something other than this account's node answers at this computer's
    /// rendezvous (RT-15): a security failure, never retried. The text is
    /// the owner's leg's own.
    PeerCheck(String),
    /// This computer's node is a service. The text is the owner's leg's
    /// own, including the view listener to set. Not a refused connection,
    /// and not a hint to start another daemon.
    Service(String),
    /// The node is reached over a channel, and this account holds no key
    /// at this path. The client does not make one; `line` says how to,
    /// as the run's replies name a command.
    NoKey {
        /// Where the key was looked for.
        path: std::path::PathBuf,
        /// The sentence that names the key's absence and its remedy.
        line: String,
    },
    /// The enrolled channel refused. The sentence is the fault's own.
    /// `hint` is the start-the-daemon line when this machine's node did
    /// not answer.
    Channel {
        /// Why the channel did not carry the call.
        fault: ChannelFault,
        /// Recovery copy for a loopback leg that did not answer.
        hint: Option<String>,
    },
    Other(String),
}

impl fmt::Display for DaemonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotConfigured => write!(
                f,
                "Daemon not configured. Set daemon-endpoint to name the daemon endpoint."
            ),
            Self::ConnectionRefused { detail, hint } => {
                write!(
                    f,
                    "Daemon connection refused (is the daemon running?). Detail: {detail}"
                )?;
                if let Some(hint) = hint {
                    write!(f, "\n{hint}")?;
                }
                Ok(())
            }
            Self::MalformedResponse(detail) => {
                write!(f, "Daemon returned a malformed response: {detail}")
            }
            Self::Identity(line) | Self::PeerCheck(line) | Self::Service(line) => {
                write!(f, "{line}")
            }
            Self::Refusal(refusal) => write!(f, "{}", refusal.report()),
            Self::NoSuchMethod(method) => write!(
                f,
                "The daemon has no method {method}: it is on another RPC version than this \
                 build; align the two."
            ),
            Self::NoKey { line, .. } => write!(f, "The node was not reached: {line}"),
            Self::Channel { fault, hint } => {
                write!(f, "{fault}")?;
                if let Some(hint) = hint {
                    write!(f, "\n{hint}")?;
                }
                Ok(())
            }
            Self::Other(detail) => write!(f, "Daemon client error: {detail}"),
        }
    }
}

impl std::error::Error for DaemonError {}

/// How long one daemon request waits. The owner socket and the enrolled
/// channel share this one bound.
const DAEMON_TIMEOUT: Duration = shekyl_rpc_transport::local::CALL_WITHIN;

/// The shell's one daemon client. The connection is opened on the first
/// request, so a run that never asks the daemon does not dial it. The
/// channel pool replaces a session the node closed and does not resend the
/// body that was on it. A deadline is the channel's budget fault.
pub struct DaemonClient {
    /// Where the words go: this computer, or an enrolled channel and its
    /// SOCKS proxy, so every request uses the same circuit.
    target: DaemonTarget,
    /// The target as copy names it: the channel's leg, or "this computer".
    label: String,
    /// See [`DaemonError::ConnectionRefused`]: attached to every refused
    /// connection this client reports.
    down_hint: Option<String>,
    /// The network this shell is on. The handshake requires the daemon to
    /// report the same one.
    network: Network,
    /// How a reply names a command to this run (`crate::reply`).
    replies: crate::reply::Replies,
    connection: Mutex<Option<Arc<Connection>>>,
    /// The handshake, computed once and reused (RK-Q6) until the connection
    /// it was computed on is dropped. `version` does not consult it.
    identity: Mutex<Option<Result<(), DaemonError>>>,
}

/// The connection a client opened on its first request.
enum Connection {
    /// The owner's socket or pipe.
    Owner(LocalTarget),
    /// One enrolled session, holding the target's grants.
    Channel(ChannelDaemon),
}

/// How "this computer" is named in copy that names the endpoint.
pub const THIS_COMPUTER: &str = "this computer";

impl DaemonClient {
    /// Build a new daemon client.
    ///
    /// - `target`: "this computer", or an enrolled channel and its optional
    ///   SOCKS5 proxy.
    /// - `down_hint`: recovery copy attached to refused connections (the
    ///   caller knows whether the endpoint is this machine).
    /// - `network`: this shell's network. One client has one.
    #[must_use]
    pub fn new(target: DaemonTarget, down_hint: Option<String>, network: Network) -> Self {
        let label = match &target {
            DaemonTarget::Channel { node, .. } => node.leg.to_string(),
            DaemonTarget::Owner(_) | DaemonTarget::ThisComputer { .. } => THIS_COMPUTER.to_owned(),
        };
        Self {
            target,
            label,
            down_hint,
            network,
            replies: crate::reply::Replies::Words,
            connection: Mutex::new(None),
            identity: Mutex::new(None),
        }
    }

    /// This client, its replies named as `replies` name a command: a
    /// one-shot's whole line, or words (the default).
    #[must_use]
    pub fn replying(mut self, replies: crate::reply::Replies) -> Self {
        self.replies = replies;
        self
    }

    /// The absence of this client's key at `path`, as a fault.
    fn no_key(&self, path: std::path::PathBuf) -> DaemonError {
        let line = crate::enroll::no_key_line(&path, &self.replies);
        DaemonError::NoKey { path, line }
    }

    /// The network this client handshakes against.
    #[must_use]
    pub fn network(&self) -> Network {
        self.network
    }

    /// The shared connection, opened on the first call. No handshake.
    fn connect(&self) -> Result<Arc<Connection>, DaemonError> {
        if let Some(existing) = lock(&self.connection).clone() {
            return Ok(existing);
        }
        let opened = Arc::new(self.open()?);
        let mut slot = lock(&self.connection);
        if let Some(existing) = slot.clone() {
            return Ok(existing);
        }
        *slot = Some(Arc::clone(&opened));
        Ok(opened)
    }

    /// Dial the target. Not stored: [`Self::connect`] stores the one that
    /// won. Every door opens under [`DAEMON_TIMEOUT`].
    ///
    /// A channel opens with the grants enrolled on the daemon. Later calls
    /// reuse the pool, including the status reads that disclose data by grant.
    fn open(&self) -> Result<Connection, DaemonError> {
        let held = self
            .target
            .resolve_held()
            .map_err(|fault| self.resolve_error(fault))?;
        let resolved = match held {
            Held::Ready(resolved) => resolved,
            Held::NoKey(path) => return Err(self.no_key(path)),
        };
        match resolved {
            ResolvedDaemon::Channel(target) => Ok(Connection::Channel(
                ChannelDaemon::connect_enrolled(&target, DAEMON_TIMEOUT)
                    .map_err(|fault| self.channel_error(fault))?,
            )),
            ResolvedDaemon::Owner(target) => Ok(Connection::Owner(target)),
        }
    }

    /// A target that did not resolve, in the shell's errors.
    fn resolve_error(&self, fault: ResolveFault) -> DaemonError {
        match fault {
            ResolveFault::Channel(fault) => self.channel_error(fault),
            ResolveFault::Service(view) => {
                DaemonError::Service(shekyl_rpc_client::service_refusal(view))
            }
            ResolveFault::Local(fault) => self.owner_fault(fault),
        }
    }

    /// `attempt` on the connection, and on this computer's service when the
    /// owner's leg says the node is one (Rick, 2026-12-14). A shell opened
    /// on the owner's socket before the service's record was there reads the
    /// record again, through the checks a resolve runs, only when a call
    /// meets the service; a record that names a channel replaces the
    /// connection for the rest of the shell, and the call is made again on
    /// it, after the handshake when `recheck`. Nothing else switches: a
    /// failed peer check is never the service, a named owner's rendezvous
    /// stays the owner's, and a channel never reads the record.
    fn on_the_door<T>(
        &self,
        recheck: bool,
        attempt: impl Fn(&Arc<Connection>) -> Result<T, DaemonError>,
    ) -> Result<T, DaemonError> {
        let connection = self.connect()?;
        let first = attempt(&connection);
        let (Err(DaemonError::Service(_)), Connection::Owner(local)) = (&first, &*connection)
        else {
            return first;
        };
        let Some(found) = self.found_service(local)? else {
            return first;
        };
        let found = self.switch_to(&connection, found);
        if recheck {
            self.ensure_identity()?;
        }
        attempt(&found)
    }

    /// This computer's service, when its record names a channel: the
    /// connection to it, opened with this shell's key, never creating one.
    /// `None` when the target is not "this computer" or the record names no
    /// door; the fault when the record or the key cannot be used.
    fn found_service(&self, local: &LocalTarget) -> Result<Option<Connection>, DaemonError> {
        let DaemonTarget::ThisComputer { network, key_file } = &self.target else {
            return Ok(None);
        };
        let held = shekyl_rpc_transport::service_channel_held(local, *network, key_file.as_deref())
            .map_err(|fault| self.resolve_error(fault))?;
        match held {
            None => Ok(None),
            Some(Held::NoKey(path)) => Err(self.no_key(path)),
            Some(Held::Ready(target)) => ChannelDaemon::connect_enrolled(&target, DAEMON_TIMEOUT)
                .map(|channel| Some(Connection::Channel(channel)))
                .map_err(|fault| self.channel_error(fault)),
        }
    }

    /// Keep `found` in place of `replaced`, and drop the handshake's verdict,
    /// which was the owner's. A connection another call kept first wins.
    fn switch_to(&self, replaced: &Arc<Connection>, found: Connection) -> Arc<Connection> {
        let kept = {
            let mut slot = lock(&self.connection);
            match &*slot {
                Some(current) if !Arc::ptr_eq(current, replaced) => return Arc::clone(current),
                _ => {
                    let found = Arc::new(found);
                    *slot = Some(Arc::clone(&found));
                    found
                }
            }
        };
        *lock(&self.identity) = None;
        kept
    }

    /// The handshake, once. A later request reuses the verdict.
    ///
    /// A connection failure is not cached: the daemon may be started
    /// between two commands. An identity refusal is cached, because asking
    /// again cannot succeed against the same daemon.
    fn ensure_identity(&self) -> Result<(), DaemonError> {
        if let Some(cached) = lock(&self.identity).clone() {
            return cached;
        }
        let verdict = match self.handshake() {
            Ok(()) => Ok(()),
            Err(error @ DaemonError::Identity(_)) => Err(error),
            Err(other) => return Err(other),
        };
        let mut slot = lock(&self.identity);
        if let Some(cached) = slot.clone() {
            return cached;
        }
        *slot = Some(verdict.clone());
        verdict
    }

    fn handshake(&self) -> Result<(), DaemonError> {
        self.on_the_door(false, |connection| self.check_identity_on(connection))
    }

    fn check_identity_on(&self, connection: &Arc<Connection>) -> Result<(), DaemonError> {
        let result = match self.read_version(connection) {
            Ok(result) => result,
            // A daemon of another RPC major has no `version` (RW-Q6): the
            // version difference itself, said as one.
            Err(DaemonError::MalformedResponse(detail) | DaemonError::NoSuchMethod(detail)) => {
                return Err(DaemonError::Identity(format!(
                    "{} (evidence: {detail})",
                    identity_line(&IdentityMismatch::unreadable(), self.url())
                )));
            }
            Err(other) => return Err(other),
        };
        IdentityExpectation::exact(self.network)
            .read(&result)
            .map(|_| ())
            .map_err(|refusal| {
                let message = identity_line(&refusal.mismatch, self.url());
                DaemonError::Identity(match refusal.evidence {
                    Some(evidence) => format!("{message} (evidence: {evidence})"),
                    None => message,
                })
            })
    }

    /// The `version` read's `result`, undecoded, with no identity check.
    /// The handshake and the `version` word are the two readers; a daemon
    /// the word is willing to describe is one the handshake would refuse.
    /// Undecoded because reading it is `IdentityExpectation`'s (RK-D25).
    fn read_version(&self, connection: &Arc<Connection>) -> Result<Value, DaemonError> {
        let name = <wire::Version as RpcMethod>::NAME;
        match &**connection {
            Connection::Owner(target) => target
                .json_rpc(name, &NoParams, DAEMON_TIMEOUT)
                .map_err(|error| reply_error(error, |fault| self.owner_fault(fault))),
            Connection::Channel(channel) => channel
                .json_rpc(name, &NoParams)
                .map_err(|error| reply_error(error, |fault| self.channel_error(fault))),
        }
    }

    /// Attach this client's recovery hint to a refused connection. Applied
    /// at the one seam every request passes through, so each caller's error
    /// display carries the copy without knowing about it.
    fn with_down_hint(&self, err: DaemonError) -> DaemonError {
        match err {
            DaemonError::ConnectionRefused { detail, hint: None } => {
                DaemonError::ConnectionRefused {
                    detail,
                    hint: self.down_hint.clone(),
                }
            }
            other => other,
        }
    }

    // CLIPPY: `map_err` and `reply_error` pass the owned fault. The sentence
    // borrows it; the signature is the callback's.
    #[allow(clippy::needless_pass_by_value)]
    /// The channel's own sentence. A node on this computer that did not
    /// answer also carries the start-the-daemon hint, the same hint the
    /// owner socket attaches to "not running". The fault's place is the
    /// leg's display, which drops the proxy, so the hint follows the
    /// configured target.
    fn channel_error(&self, fault: ChannelFault) -> DaemonError {
        let hint = match &fault {
            ChannelFault::Unreachable { .. } if self.target.on_this_computer() => {
                self.down_hint.clone()
            }
            _ => None,
        };
        DaemonError::Channel { fault, hint }
    }

    /// Call method `M` after the handshake.
    pub(crate) fn call<M: RpcMethod>(&self, request: &M::Request) -> Result<M::Reply, DaemonError> {
        self.ensure_identity()?;
        self.on_the_door(true, |connection| self.call_on::<M>(request, connection))
    }

    /// Call method `M` without the handshake. The `version` word reads
    /// `daemon_status` through this: a daemon it is describing is one the
    /// handshake would refuse.
    pub(crate) fn call_unchecked<M: RpcMethod>(
        &self,
        request: &M::Request,
    ) -> Result<M::Reply, DaemonError> {
        self.on_the_door(false, |connection| self.call_on::<M>(request, connection))
    }

    fn call_on<M: RpcMethod>(
        &self,
        request: &M::Request,
        connection: &Arc<Connection>,
    ) -> Result<M::Reply, DaemonError> {
        match &**connection {
            Connection::Owner(target) => target
                .call::<M>(request, DAEMON_TIMEOUT)
                .map_err(|error| reply_error(error, |fault| self.owner_fault(fault))),
            Connection::Channel(channel) => channel
                .call::<M>(request)
                .map_err(|error| reply_error(error, |fault| self.channel_error(fault))),
        }
    }

    /// The daemon's state (`daemon_status`). Used by `chain health` and the
    /// mining gates.
    ///
    /// The reply decodes strictly: a member that is absent means the
    /// contract moved, not a safe zero.
    pub fn daemon_status(&self) -> Result<DaemonStatus, DaemonError> {
        self.call::<wire::DaemonStatus>(&NoParams)
    }

    /// The `version` read's `result`, undecoded, with no identity check.
    ///
    /// Undecoded because reading it is `shekyl_rpc_types`' (`RK-D25`): the
    /// handshake hands it to [`IdentityExpectation::read`], and the `version`
    /// word to [`shekyl_rpc_types::daemon_rpc_version`].
    pub fn get_version_result(&self) -> Result<Value, DaemonError> {
        self.on_the_door(false, |connection| self.read_version(connection))
    }

    /// Operator coverage list (`shard_coverage`); the daemon orders the rows.
    pub fn shard_coverage(&self) -> Result<wire::archival::Coverage, DaemonError> {
        self.call::<wire::ShardCoverage>(&NoParams)
    }

    /// The enrolled channel's leg, or [`THIS_COMPUTER`], for copy that names
    /// the endpoint (CLI_USABILITY.md §CU-5 F4).
    #[must_use]
    pub fn url(&self) -> &str {
        &self.label
    }

    /// The F1 recovery copy this client was built with (`None` for remote
    /// daemons). For surfaces that report daemon-unreachable through a path
    /// that never dials this client — `status` reads `daemon_height: null`
    /// off the wallet RPC — and still owe the "start shekyld" line.
    #[must_use]
    pub fn down_hint(&self) -> Option<&str> {
        self.down_hint.as_deref()
    }

    /// True when the configured endpoint is this machine: the owner's door,
    /// or a channel whose leg is [`shekyl_rpc_transport::channel::Leg::on_this_computer`].
    ///
    /// Mining control does not refuse a remote daemon (F4 is a reminder):
    /// the silent default is this machine, and a named remote daemon is an
    /// advanced configuration the operator is allowed to keep.
    #[must_use]
    pub fn on_this_computer(&self) -> bool {
        self.target.on_this_computer()
    }

    /// Start the daemon's miner (`mine_start`). It mines to the daemon's
    /// `mine-address`; the request is `{ threads }` (N2).
    pub fn start_mining(&self, threads: u64) -> Result<(), DaemonError> {
        if threads == 0 {
            return Err(DaemonError::Other(
                "thread count is not a positive count".into(),
            ));
        }
        self.call::<wire::MineStart>(&MineStart {
            threads: Threads::Count(Count(threads)),
        })
        .map(|_| ())
    }

    /// Stop mining on the daemon (`mine_stop`, CU-3).
    pub fn stop_mining(&self) -> Result<(), DaemonError> {
        self.call::<wire::MineStop>(&NoParams).map(|_| ())
    }

    /// The daemon's mining state (`mine_status`, CU-3).
    pub fn mining_status(&self) -> Result<MineStatus, DaemonError> {
        self.call::<wire::MineStatus>(&NoParams)
    }
}

/// The shell's wording of an identity refusal, one sentence per axis.
///
/// The wallet words the same verdict its own way. The axes are compared
/// once, in [`IdentityExpectation::read`]. `url` is the daemon this shell
/// reached.
pub(crate) fn identity_line(mismatch: &IdentityMismatch, url: &str) -> String {
    match *mismatch {
        IdentityMismatch::Wire { ours, theirs } => {
            let older = if theirs < ours {
                "daemon"
            } else {
                "this build"
            };
            format!(
                "refusing to render: RPC contract mismatch. This build is {}, the daemon at \
                 {url} is {} — the {older} is the older one; update it.",
                core_rpc_version_string(ours),
                core_rpc_version_string(theirs),
            )
        }
        IdentityMismatch::WireUnreadable { ours } => format!(
            "refusing to render: the daemon at {url}'s `version` does not match the RPC \
             contract this build was compiled against, so the two are on different RPC \
             versions. This build is {}. The reply could not be read, so the daemon's \
             version cannot be named here; align the two builds.",
            core_rpc_version_string(ours),
        ),
        IdentityMismatch::Rules { ours, theirs } => format!(
            "refusing to render: consensus-constant mismatch. This build's digest is {ours}, \
             the daemon at {url} reports {theirs}. The RPC contract matches, so neither side \
             is a stale release — one tree's config/ differs from the other, which is a \
             different rule set rather than a version skew. Compare \
             config/consensus_constants.json and config/economics_params.json between the two \
             builds.",
        ),
        IdentityMismatch::Network { ours, theirs } => format!(
            "refusing to render: network mismatch. This CLI is on {ours}, the daemon at {url} \
             reports {theirs}."
        ),
        IdentityMismatch::Genesis {
            ours,
            theirs,
            network,
        } => format!(
            "refusing to render: genesis mismatch. The daemon at {url} starts at {theirs}, \
             this build's {network} genesis is {ours}. Whatever else agrees, that is a \
             different chain."
        ),
    }
}

impl DaemonClient {
    /// The owner's leg's fault, in the shell's errors. A service, serving
    /// or not yet, is not a refused connection: the start-the-daemon hint
    /// would name the wrong remedy. A presence check that could not tell is
    /// a failed peer check's hard stop (RT-W14 D5).
    fn owner_fault(&self, fault: LocalFault) -> DaemonError {
        match fault {
            LocalFault::PeerCheck(_) | LocalFault::ServiceCheck(_) => {
                DaemonError::PeerCheck(fault.to_string())
            }
            LocalFault::Service { .. }
            | LocalFault::ServiceNotServing { .. }
            | LocalFault::ServiceUnconfirmed { .. }
            | LocalFault::ServiceChannelOff { .. } => DaemonError::Service(fault.to_string()),
            other => self.with_down_hint(DaemonError::ConnectionRefused {
                detail: other.to_string(),
                hint: None,
            }),
        }
    }
}

/// A JSON-RPC failure on any leg, its transport fault read by `transport`.
fn reply_error<F>(error: JsonRpcError<F>, transport: impl FnOnce(F) -> DaemonError) -> DaemonError {
    match error {
        JsonRpcError::Transport(fault) => transport(fault),
        JsonRpcError::Refusal(refusal) => DaemonError::Refusal(refusal),
        JsonRpcError::NoSuchMethod(method) => DaemonError::NoSuchMethod(method),
        JsonRpcError::Malformed(detail) => DaemonError::MalformedResponse(detail),
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::DaemonError;

    /// **A shell on "this computer" meets the service only through its
    /// record** (Rick, 2026-12-14). The shell's owner's leg found the
    /// service, so it reads the record, through the checks a resolve runs,
    /// and never makes a key: no record is no door, a record that names no
    /// channel is the service's refusal, a record that names one with no
    /// key here is the missing key, and with the key the shell opens that
    /// channel (here a silent one, so its first dial is the channel's own
    /// fault, not the owner's). A shell on a named owner's rendezvous never
    /// reads the record. Red edit: return `Ok(None)` from `found_service`
    /// for a record that names a channel, and the last two cases fail.
    #[test]
    fn this_computer_finds_the_service_only_through_its_record() {
        use super::{DaemonClient, Network};
        use shekyl_rpc_channel::handshake::StaticKeypair;
        use shekyl_rpc_rendezvous::{service_record_path, Instance, ServiceChannel, ServiceRecord};
        use shekyl_rpc_transport::channel::{self, ChannelFault};
        use shekyl_rpc_transport::local::LocalTarget;
        use shekyl_rpc_transport::DaemonTarget;

        let network = Network::Regtest;
        let home = tempfile::tempdir().expect("the account's directory");
        let services = tempfile::tempdir().expect("the service's directory");
        let key_file = home.path().join("client.key");
        let local = LocalTarget::test_override(
            network,
            &Instance::Default,
            Some(home.path()),
            Some(services.path()),
        );
        let record =
            service_record_path(services.path(), &network.network_id(), &Instance::Default);
        let shell = DaemonClient::new(
            DaemonTarget::ThisComputer {
                network,
                key_file: Some(key_file.clone()),
            },
            None,
            network,
        );
        let publish = |channel: Option<ServiceChannel>| {
            std::fs::write(
                &record,
                ServiceRecord {
                    channel,
                    view: None,
                }
                .bytes(),
            )
            .expect("the record is published");
        };

        assert!(matches!(shell.found_service(&local), Ok(None)));

        // The service is there from here on: its presence is read before
        // its record (RT-W14 §3.1). Serving with no record is its channel
        // off.
        local
            .service_presence()
            .expect("a test account names its service's place")
            .stand(Some(shekyl_rpc_rendezvous::StandIn::Serving));
        let channel_off = shell.found_service(&local).err();
        assert!(
            matches!(channel_off, Some(DaemonError::Service(_))),
            "{channel_off:?}"
        );

        publish(None);
        let off = shell.found_service(&local).err();
        assert!(matches!(off, Some(DaemonError::Service(_))), "{off:?}");

        let silent = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("a free loopback port");
        let daemon = StaticKeypair::generate().expect("a daemon key");
        publish(Some(ServiceChannel {
            address: silent,
            bundle: channel::bundle_bytes(daemon.public()),
        }));
        let no_key = shell.found_service(&local).err();
        assert!(
            matches!(&no_key, Some(DaemonError::NoKey { path, .. }) if *path == key_file),
            "{no_key:?}"
        );
        assert!(!key_file.exists(), "the shell never makes a key");

        drop(channel::account_target(
            network,
            channel::Leg::ip(silent, None),
            daemon.public().clone(),
            Some(&key_file),
        ));
        let dialled = shell.found_service(&local).err();
        assert!(
            matches!(
                &dialled,
                Some(DaemonError::Channel {
                    fault: ChannelFault::Unreachable { .. },
                    ..
                })
            ),
            "{dialled:?}"
        );

        let named = DaemonClient::new(DaemonTarget::Owner(local.clone()), None, network);
        assert!(matches!(named.found_service(&local), Ok(None)));
    }

    /// The mining gates read `synchronized` and the grant list from this
    /// reply. One missing either does not decode: a missing `grant` must
    /// not read as "every grant".
    #[test]
    fn daemon_status_refuses_a_missing_gate_field() {
        for gate in ["grant", "synchronized", "height"] {
            let mut reply = crate::console::daemon_status_reply();
            reply.as_object_mut().expect("object").remove(gate);
            assert!(
                serde_json::from_value::<shekyl_rpc_types::wire::daemon::DaemonStatus>(reply)
                    .is_err(),
                "a reply without `{gate}` must not decode"
            );
        }
        let status: shekyl_rpc_types::wire::daemon::DaemonStatus =
            serde_json::from_value(crate::console::daemon_status_reply())
                .expect("a complete daemon_status");
        assert!(status.synchronized);
    }

    /// A service at this computer is its own error. The start-the-daemon
    /// hint stays on "not running". Red edit: fold `LocalFault::Service`
    /// into `ConnectionRefused`.
    #[test]
    fn a_service_is_not_a_daemon_to_start() {
        use shekyl_rpc_transport::local::LocalFault;
        let client = super::DaemonClient::new(
            shekyl_rpc_transport::DaemonTarget::ThisComputer {
                network: super::Network::Testnet,
                key_file: None,
            },
            Some(format!(
                "Start the testnet daemon with: {}",
                shekyl_daemon_config::command::DaemonCommand::Start.line(super::Network::Testnet)
            )),
            super::Network::Testnet,
        );
        let service = client.owner_fault(LocalFault::Service {
            node: "testnet".into(),
            view: Some("127.0.0.1:12030".parse().unwrap()),
        });
        let DaemonError::Service(line) = service else {
            panic!("a service is not a refused connection: {service:?}")
        };
        assert!(line.contains("channel"), "{line}");
        assert!(!line.contains("daemon-address"), "{line}");
        assert!(!line.contains("Start the testnet daemon"), "{line}");
        let down = client.owner_fault(LocalFault::NotRunning {
            node: "testnet".into(),
        });
        assert!(
            matches!(down, DaemonError::ConnectionRefused { hint: Some(_), .. }),
            "{down:?}"
        );
    }

    /// A channel fault is its own sentence. A loopback miss carries the
    /// start-the-daemon hint. Red edit: map the fault through
    /// `DaemonError::Other`, and the sentence is prefixed "Daemon client
    /// error".
    #[test]
    fn a_channel_fault_keeps_its_sentence() {
        use shekyl_rpc_transport::channel::ChannelFault;
        let client = super::DaemonClient::new(
            shekyl_rpc_transport::DaemonTarget::ThisComputer {
                network: super::Network::Testnet,
                key_file: None,
            },
            Some(format!(
                "Start the testnet daemon with: {}",
                shekyl_daemon_config::command::DaemonCommand::Start.line(super::Network::Testnet)
            )),
            super::Network::Testnet,
        );
        let enrolled = client.channel_error(ChannelFault::NotEnrolled {
            network: super::Network::Testnet,
            fingerprint: [9; 32],
        });
        let shown = enrolled.to_string();
        let command = shekyl_rpc_types::operator::Command::ClientAdd {
            fingerprint: &hex::encode([9; 32]),
        }
        .invocation(super::Network::Testnet);
        assert!(
            shown.contains(&command),
            "the enrollment command is the sentence: {shown}"
        );
        assert!(
            !shown.contains("Daemon client error"),
            "the sentence is not an internal client error: {shown}"
        );
        assert!(
            !shown.contains("Start the testnet daemon"),
            "enrollment is not a hint to start a daemon: {shown}"
        );

        let down = client.channel_error(ChannelFault::Unreachable {
            at: "127.0.0.1:12029".into(),
            cause: "connection refused".into(),
        });
        let shown = down.to_string();
        assert!(
            shown.contains("did not answer"),
            "the channel sentence stays: {shown}"
        );
        assert!(
            shown.contains("Start the testnet daemon"),
            "a loopback miss names how to start the node: {shown}"
        );

        let remote = super::DaemonClient::new(
            shekyl_rpc_transport::DaemonTarget::Channel {
                network: super::Network::Testnet,
                node: shekyl_rpc_transport::channel::RemoteNode {
                    leg: shekyl_rpc_transport::channel::Leg::ip(
                        "203.0.113.5:18081".parse().expect("an address"),
                        None,
                    ),
                    bundle_file: "absent.bundle".into(),
                },
                key_file: None,
            },
            None,
            super::Network::Testnet,
        );
        let remote_down = remote.channel_error(ChannelFault::Unreachable {
            at: "203.0.113.5:18081".into(),
            cause: "timed out".into(),
        });
        assert!(
            matches!(remote_down, DaemonError::Channel { hint: None, .. }),
            "a remote leg gets no start-the-daemon hint: {remote_down:?}"
        );

        let proxied = super::DaemonClient::new(
            shekyl_rpc_transport::DaemonTarget::Channel {
                network: super::Network::Testnet,
                node: shekyl_rpc_transport::channel::RemoteNode {
                    leg: shekyl_rpc_transport::channel::Leg::ip(
                        "127.0.0.1:12029".parse().expect("an address"),
                        Some("127.0.0.1:9050".parse().expect("an address")),
                    ),
                    bundle_file: "absent.bundle".into(),
                },
                key_file: None,
            },
            Some(format!(
                "Start the testnet daemon with: {}",
                shekyl_daemon_config::command::DaemonCommand::Start.line(super::Network::Testnet)
            )),
            super::Network::Testnet,
        );
        let proxied_down = proxied.channel_error(ChannelFault::Unreachable {
            at: "127.0.0.1:12029".into(),
            cause: "connection refused".into(),
        });
        assert!(
            matches!(proxied_down, DaemonError::Channel { hint: None, .. }),
            "a proxied loopback is not this machine, though its display is: {proxied_down:?}"
        );
    }
}
