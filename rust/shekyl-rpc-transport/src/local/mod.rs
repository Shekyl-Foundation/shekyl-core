// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! "This computer": a client's dial of the daemon run as its own account,
//! on the owner's leg (`docs/design/RPC_CHANNEL.md` RT-15, §7.1).
//!
//! The target resolves through the daemon's own naming
//! ([`shekyl_rpc_rendezvous::rendezvous_name`] over the network id and the
//! instance, and [`shekyl_rpc_rendezvous`]'s layout for the file and the
//! directory), never a second copy of it. On Unix it dials the socket; on
//! Windows it reads the rendezvous record and opens the pipe it names through
//! the peer check (`shekyl_win_sec::open_verified`). Each call is one
//! connection, `Connection: close`: a call that fails or times out loses its
//! own connection and nothing else.
//!
//! RT-15's two failures stay apart ([`LocalFault`]). "Nothing there" (no
//! rendezvous, or nothing listening at it) is a plain "the node is not
//! running". "The wrong thing there" (a peer that fails the check: another
//! account's socket, a pipe that is not this user's, a file that is not a
//! rendezvous record) is a security failure: reported as one, never
//! retried, never routed around. That is why this target has its own
//! failure type and no conversion into the HTTP transport's: a fold into a
//! connection error would make the security failure retryable.
//!
//! **"This computer" is the service when one is there** (RT-16; RT-W14
//! §3.4): every dial checks the service's presence first
//! ([`shekyl_rpc_rendezvous::PresenceAt`]), and only then reads the
//! service's record or tries this account's own node. A serving service is
//! said ([`LocalFault::Service`], with the view listener its record names,
//! if any), and its record names nothing this leg dials: a wallet reaches a
//! service over the channel, from RT-W12 (Rick, 2026-11-17). A service that
//! says it serves no client now (starting, stopping) is
//! [`LocalFault::ServiceNotServing`]; one that is there and cannot be
//! confirmed now (a full queue, no state in time) is
//! [`LocalFault::ServiceUnconfirmed`]; one running with no record is
//! [`LocalFault::ServiceChannelOff`]; a check that finds something wrong at
//! the service's place is [`LocalFault::ServiceCheck`], a hard stop as a
//! failed peer check is. [`LocalTarget::resolve`] is that order as a value,
//! so a service whose channel is off is not an error a caller has to
//! unwrap. The presence read waits at most the call's remaining time, and
//! never longer than a second. Only an absent service lets the owner's leg
//! be dialled, so a stale owner's socket never masks a service, and a
//! record a crash left is never read.
//!
//! [`LocalRpc`] is the target behind the async [`Rpc`] trait, for the wallet
//! engine: each call runs on the blocking pool, one connection each, and a
//! call whose future is dropped ends its connection ([`mod@line`]).
//!
//! The account's root (the session directory on Unix, the local
//! application data folder on Windows) and the peer's account on Unix come
//! from `shekyl_os_account`, the leaf the daemon's process crate reads the
//! same root from: one reader, and no network stack under it.

use std::fmt;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use shekyl_network::Network;
use shekyl_rpc_client::{Rpc, RpcError};
use shekyl_rpc_rendezvous::{
    rendezvous_name, Held, Instance, Presence, PresenceAt, PresenceFault, Present, ServiceRecord,
    ServiceRecordAt, Unconfirmed, PRESENCE_ANSWER_WITHIN,
};
use shekyl_rpc_types::endpoint::JSON_RPC_PATH;
use zeroize::Zeroizing;

use crate::reply_bound::Bounded;
use crate::{JsonRpcError, ReplyBound};

#[cfg(test)]
mod cancel_tests;
mod latch;
mod line;

/// The default bound on one daemon call, connect to last byte, when the
/// caller does not name one. The owner socket and the enrolled channel
/// both use it. It is the method table's common limit.
pub use shekyl_rpc_types::method::CALL_WITHIN;

/// Why a call on "this computer" did not reach the daemon. The two classes
/// RT-15 keeps apart: [`Self::is_security_failure`] is the wrong thing at
/// the rendezvous, and is never retried; everything else is the node not
/// running, or not answering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalFault {
    /// This account has no root for a rendezvous (Unix: no session
    /// directory), so no node of this account can be running here.
    NoPlace {
        /// The network and instance looked for.
        node: String,
    },
    /// No rendezvous: no node of this account runs for this network and
    /// instance.
    NotRunning {
        /// The network and instance looked for.
        node: String,
    },
    /// A rendezvous with nothing listening: the node stopped without
    /// cleaning up. Its next start replaces it.
    Stale {
        /// The network and instance looked for.
        node: String,
    },
    /// Windows: this account's node runs in another sign-in session, whose
    /// pipe admits that session alone. Known from the record, before any
    /// dial.
    OtherSession,
    /// Something other than this account's node is at the rendezvous: a
    /// peer that fails the check. A hard stop: never retried.
    PeerCheck(String),
    /// This computer's node is a service, serving: its record says so.
    /// `view` is the service's view listener when it has one. Nothing was
    /// dialled.
    Service {
        /// The network and instance looked for.
        node: String,
        /// The service's view listener, as its record names it.
        view: Option<SocketAddr>,
    },
    /// This computer's node is a service that says it serves no client
    /// now: starting (its store's repair can take minutes), stopping, or
    /// (Windows) another state the service manager names. No other node is
    /// tried.
    ServiceNotServing {
        /// The network looked for.
        node: String,
        /// What the service is doing.
        held: Held,
    },
    /// This computer's node is a service that is there and cannot be
    /// confirmed now: a full queue, no state in time, the computer shutting
    /// down. No other node is tried.
    ServiceUnconfirmed {
        /// The network looked for.
        node: String,
        /// Why it cannot be confirmed.
        why: Unconfirmed,
    },
    /// This computer's node is a service that runs with no record: its
    /// channel is off, and a wallet has no door to it. No other node is
    /// tried.
    ServiceChannelOff {
        /// The network looked for.
        node: String,
    },
    /// The check of this computer's service found something wrong at its
    /// place: a denied access, another account there, or a state this
    /// build does not know. A hard stop, as a failed peer check: never
    /// retried, and no other node is tried.
    ServiceCheck(PresenceFault),
    /// The node did not answer: a timeout, a busy pipe, a broken exchange.
    Unreachable(String),
}

impl LocalFault {
    /// The wrong thing at the rendezvous (RT-15): report it as a security
    /// failure and do not retry, here or on any other leg.
    #[must_use]
    pub fn is_security_failure(&self) -> bool {
        matches!(self, Self::PeerCheck(_) | Self::ServiceCheck(_))
    }
}

impl fmt::Display for LocalFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoPlace { node } => write!(
                f,
                "No Shekyl node is running on this computer for {node}: this account has no \
                 session directory for one to run in."
            ),
            Self::NotRunning { node } => {
                write!(f, "No Shekyl node is running on this computer for {node}.")
            }
            Self::Stale { node } => write!(
                f,
                "The Shekyl node on this computer for {node} is not running (it stopped \
                 unexpectedly). Start it again."
            ),
            Self::OtherSession => f.write_str(
                "Your Shekyl node is running in another sign-in session and can only be \
                 reached from there.",
            ),
            Self::PeerCheck(detail) => write!(
                f,
                "Something other than your Shekyl node is answering at its local address. \
                 Not connecting. ({detail})"
            ),
            Self::Unreachable(detail) => {
                write!(
                    f,
                    "The Shekyl node on this computer did not answer: {detail}"
                )
            }
            Self::Service { view, .. } => f.write_str(&shekyl_rpc_client::service_refusal(*view)),
            Self::ServiceNotServing { node, held } => write!(
                f,
                "The Shekyl node on this computer for {node} runs as a service and is {}. \
                 Try again shortly.",
                held.words()
            ),
            Self::ServiceUnconfirmed { node, why } => write!(
                f,
                "The Shekyl node on this computer for {node} runs as a service, and whether it \
                 is serving cannot be told now: {why}. Try again shortly."
            ),
            Self::ServiceChannelOff { node } => write!(
                f,
                "The Shekyl node on this computer for {node} runs as a service with its channel \
                 off: no wallet can reach it."
            ),
            Self::ServiceCheck(fault) => match fault {
                PresenceFault::AccessDenied(detail) => write!(
                    f,
                    "This computer's Shekyl service node could not be checked: access was \
                     denied. Not connecting. ({detail})"
                ),
                PresenceFault::NotTheService(detail) => write!(
                    f,
                    "Something other than this computer's Shekyl service node is at its place. \
                     Not connecting. ({detail})"
                ),
                PresenceFault::UnknownState(detail) => write!(
                    f,
                    "This computer's Shekyl service node says a state this build does not \
                     know. Not connecting. ({detail})"
                ),
            },
        }
    }
}

impl std::error::Error for LocalFault {}

/// Who holds "this computer" for a [`LocalTarget`].
///
/// The service and the owner's leg are the two doors. A service that is
/// here is not an error of the resolution: each caller decides what it
/// does with [`ServiceNode`]. The owner's dial is the one that turns a
/// service into [`LocalFault`].
#[derive(Debug, PartialEq, Eq)]
pub enum ThisComputer {
    /// No service is there. The owner's leg is the door.
    Owner,
    /// The service holds this computer.
    Service(ServiceNode),
}

/// What a service that holds this computer is doing, and what its record did.
#[derive(Debug, PartialEq, Eq)]
pub enum ServiceNode {
    /// Serving. The record parsed, is absent, or could not be read.
    Serving(ServingRecord),
    /// Serves no client now.
    NotServing(Held),
    /// There, and no more can be told.
    Unconfirmed(Unconfirmed),
    /// The check found something wrong at its place.
    Check(PresenceFault),
}

/// What a serving service's record did.
#[derive(Debug, PartialEq, Eq)]
pub enum ServingRecord {
    /// The record parsed.
    Parsed(ServiceRecord),
    /// Serving, and it has published no record. The channel is off.
    /// The console leg is still the door.
    ChannelOff,
    /// Serving, and the record cannot be read or is not one this build reads.
    /// No other node is tried.
    Unusable(String),
}

impl ServiceNode {
    /// The owner's-leg refusal: the service holds this computer, so that
    /// leg is not dialled. `node` is the network, and the instance when
    /// it is named, as the refusal says it.
    #[must_use]
    pub fn owner_refusal(&self, node: &str) -> LocalFault {
        match self {
            Self::Serving(ServingRecord::Parsed(record)) => LocalFault::Service {
                node: node.to_owned(),
                view: record.view,
            },
            Self::Serving(ServingRecord::ChannelOff) => LocalFault::ServiceChannelOff {
                node: node.to_owned(),
            },
            Self::Serving(ServingRecord::Unusable(why)) => LocalFault::Unreachable(why.clone()),
            Self::NotServing(held) => LocalFault::ServiceNotServing {
                node: node.to_owned(),
                held: *held,
            },
            Self::Unconfirmed(why) => LocalFault::ServiceUnconfirmed {
                node: node.to_owned(),
                why: why.clone(),
            },
            Self::Check(fault) => LocalFault::ServiceCheck(fault.clone()),
        }
    }
}

/// A run-as-me daemon's owner's leg: "this computer" (the default instance
/// in the account's own directory), or an instance or a directory named by
/// the caller; and, when given, this computer's service, checked first.
#[derive(Clone, Debug)]
pub struct LocalTarget {
    node: String,
    /// The owner's rendezvous; `None` when the account has no root for one.
    path: Option<PathBuf>,
    /// This computer's service for the same network.
    service: Option<ServicePlace>,
}

/// Where this computer's service shows its presence, and its record, which
/// is read only once the presence check finds it serving.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ServicePlace {
    presence: PresenceAt,
    record: ServiceRecordAt,
}

/// The stream the owner's leg is.
#[cfg(unix)]
pub type LocalStream = std::os::unix::net::UnixStream;

/// The stream the owner's leg is: the pipe, opened through the peer check.
#[cfg(windows)]
pub type LocalStream = shekyl_win_sec::VerifiedPipe;

impl LocalTarget {
    /// "This computer" for `network`: this computer's service, whose
    /// presence ([`shekyl_rpc_rendezvous::presence_at`]) is checked first
    /// and whose record (`shekyl_rpc_rendezvous::service_record_at`: the
    /// file in the service's fixed rendezvous directory, or on Windows the
    /// registry value) is read only when it serves; otherwise the default
    /// instance in this account's rendezvous directory.
    ///
    /// The one way a client names "this computer" (Rick, 2026-11-18): the
    /// network is all it gives. The directories are this account's and
    /// this platform's, read here, so no client assembles them and none can
    /// leave the service's out.
    #[must_use]
    pub fn this_computer(network: Network) -> Self {
        let service = shekyl_rpc_rendezvous::presence_at(network)
            .zip(shekyl_rpc_rendezvous::service_record_at(
                network,
                &Instance::Default,
            ))
            .map(|(presence, record)| ServicePlace { presence, record });
        Self::at(network, &Instance::Default, None, service)
    }

    /// **A test's override.** `instance` of `network` in the directory
    /// `dir` (a test host's `rpc-socket-dir`), with a service's record
    /// looked for in `service_rendezvous` and its presence a stand-in there
    /// ([`PresenceAt::stand_in`], set through [`Self::service_presence`]),
    /// each `None` for none: a test node lives in directories of its own,
    /// which "this computer" does not name. Behind the `test-override` feature, which
    /// `scripts/ci/check_test_only_features.py` holds to dev-dependency
    /// edges: a production client cannot name a directory, and so cannot
    /// name a wrong one.
    #[cfg(any(test, feature = "test-override"))]
    #[must_use]
    pub fn test_override(
        network: Network,
        instance: &Instance,
        dir: Option<&Path>,
        service_rendezvous: Option<&Path>,
    ) -> Self {
        let network_id = network.network_id();
        let service = service_rendezvous.map(|dir| ServicePlace {
            presence: PresenceAt::stand_in(dir, &network_id, instance),
            record: ServiceRecordAt::file(dir, &network_id, instance),
        });
        Self::at(network, instance, dir, service)
    }

    /// **A test's override.** The stand-in for the service's presence a
    /// [`Self::test_override`] target checks, when it has one.
    #[cfg(any(test, feature = "test-override"))]
    #[must_use]
    pub fn service_presence(&self) -> Option<&PresenceAt> {
        self.service.as_ref().map(|place| &place.presence)
    }

    /// `instance` of `network`, in `dir` when given, otherwise in this
    /// account's rendezvous directory; and this computer's service at
    /// `service`, when given. An account with no root is
    /// [`LocalFault::NoPlace`] at the dial, unless a service is there.
    fn at(
        network: Network,
        instance: &Instance,
        dir: Option<&Path>,
        service: Option<ServicePlace>,
    ) -> Self {
        let node = match instance {
            Instance::Default => network.name().to_owned(),
            Instance::Named(_) => format!("{} (instance {})", network.name(), instance.label()),
        };
        let dir = match dir {
            Some(dir) => Some(dir.to_path_buf()),
            None => shekyl_os_account::account_root()
                .map(|root| shekyl_rpc_rendezvous::account_dir(&root)),
        };
        let network_id = network.network_id();
        let name = rendezvous_name(&network_id, instance);
        Self {
            node,
            path: dir.map(|dir| dir.join(shekyl_rpc_rendezvous::file_name(&name))),
            service,
        }
    }

    /// The rendezvous: the socket (Unix) or the record (Windows); `None`
    /// when the account has no root for one.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// The network, and the instance when it is named, as a refusal says it.
    #[must_use]
    pub fn node_name(&self) -> &str {
        &self.node
    }

    /// Who holds "this computer" (RT-W14 §3.4). The service's presence is
    /// checked first, waiting at most `within` (and never longer than
    /// [`PRESENCE_ANSWER_WITHIN`]) for its state. Its record is read only
    /// through that check's proof, so a record a crash left is not a
    /// service. [`crate::service_channel`], the owner's dial and the CLI's
    /// node words all read it here: one order for every client.
    ///
    /// [`ThisComputer::Owner`] is the owner's leg. [`ThisComputer::Service`]
    /// is the service, including one whose channel is off: that is not an
    /// error of the resolution. A caller that dials the owner's leg turns
    /// it into [`LocalFault`] with [`ServiceNode::owner_refusal`].
    #[must_use]
    pub fn resolve(&self, within: Duration) -> ThisComputer {
        let Some(place) = &self.service else {
            return ThisComputer::Owner;
        };
        let opened = match place.presence.open(place.record.clone(), within) {
            Ok(opened) => opened,
            Err(fault) => return ThisComputer::Service(ServiceNode::Check(fault)),
        };
        match opened {
            Presence::Absent => ThisComputer::Owner,
            Presence::Held(held) => ThisComputer::Service(ServiceNode::NotServing(held)),
            Presence::Unconfirmed(why) => ThisComputer::Service(ServiceNode::Unconfirmed(why)),
            Presence::Serving(present) => {
                ThisComputer::Service(ServiceNode::Serving(serving_record(&present)))
            }
        }
    }

    /// Connect to the owner's leg and check its peer.
    ///
    /// # Errors
    ///
    /// [`LocalFault`]: a service is this computer's node (serving, or not
    /// serving yet), its presence could not be told, or the owner's leg is
    /// not running, stale, in another session, fails the peer check, or
    /// did not answer.
    pub fn dial(&self) -> Result<LocalStream, LocalFault> {
        self.dial_by(None)
    }

    /// The dial, bounded by `deadline` when given: this computer's service
    /// first, and the owner's leg only when no service is there. The
    /// presence read waits at most the time left before `deadline`, so a
    /// short call does not sit out [`PRESENCE_ANSWER_WITHIN`].
    fn dial_by(&self, deadline: Option<Instant>) -> Result<LocalStream, LocalFault> {
        let within = match deadline {
            None => PRESENCE_ANSWER_WITHIN,
            Some(deadline) => {
                let now = Instant::now();
                if now >= deadline {
                    return Err(LocalFault::Unreachable(
                        "the call's time ran out before this computer's service was checked"
                            .to_owned(),
                    ));
                }
                deadline.saturating_duration_since(now)
            }
        };
        match self.resolve(within) {
            ThisComputer::Owner => match &self.path {
                Some(path) => dial(&self.node, path, deadline),
                None => Err(LocalFault::NoPlace {
                    node: self.node.clone(),
                }),
            },
            ThisComputer::Service(service) => Err(service.owner_refusal(&self.node)),
        }
    }

    /// POST `body` to the JSON-RPC path on the owner's leg and return the
    /// reply's body: one connection, closed after the reply. `within` bounds the
    /// whole call, one deadline from before the dial to the reply's last
    /// byte: a daemon that answers slowly, or a byte at a time, cannot hold
    /// the caller past it. On Unix the connect itself returns at once
    /// unless the daemon's accept queue is full, and is the one step the
    /// deadline does not interrupt.
    ///
    /// # Errors
    ///
    /// [`LocalFault`], from the dial or the exchange; a call the deadline
    /// ends is [`LocalFault::Unreachable`].
    pub fn post(&self, body: &[u8], within: Duration) -> Result<Zeroizing<Vec<u8>>, LocalFault> {
        match self.post_on(&line::Line::uncut(), body, within, None)? {
            Bounded::Within(reply) => Ok(reply),
            // No bound was asked, and a reply read with none is never over
            // one; the arm is the type's, not a path.
            Bounded::Over(bound) => Err(LocalFault::Unreachable(bound.exceeded().to_string())),
        }
    }

    /// [`Self::post`] on a line its waiter can cut: nothing is sent once it
    /// is, and an exchange under way ends with it. A reply past `bound` is
    /// read no further.
    fn post_on(
        &self,
        line: &line::Line,
        body: &[u8],
        within: Duration,
        bound: Option<ReplyBound>,
    ) -> Result<Bounded<Zeroizing<Vec<u8>>>, LocalFault> {
        let deadline = Instant::now() + within;
        line.held().map_err(hung_up)?;
        let stream = self.dial_by(Some(deadline))?;
        exchange(stream, line, body, deadline, within, bound)
    }

    /// One call of method `M`, the same envelope and checks a channel call
    /// makes. `within` bounds the whole call, the same bound a channel post
    /// takes.
    ///
    /// # Errors
    ///
    /// The transport ([`LocalFault`]), a body that is not the reply, a
    /// method the daemon does not serve, or the daemon's refusal.
    pub fn call<M: shekyl_rpc_client::RpcMethod>(
        &self,
        request: &M::Request,
        within: Duration,
    ) -> Result<M::Reply, JsonRpcError<LocalFault>> {
        crate::call_via::<M, _>(request, |body| {
            self.post(&body, within).map(|reply| reply.to_vec())
        })
    }

    /// One JSON-RPC call by name, its result decoded as `Reply`. `within`
    /// bounds the whole call.
    ///
    /// # Errors
    ///
    /// As [`Self::call`].
    pub fn json_rpc<Req, Reply>(
        &self,
        method: &str,
        request: &Req,
        within: Duration,
    ) -> Result<Reply, JsonRpcError<LocalFault>>
    where
        Req: serde::Serialize,
        Reply: serde::de::DeserializeOwned,
    {
        crate::json_rpc_via(method, request, |body| {
            self.post(&body, within).map(|reply| reply.to_vec())
        })
    }
}

/// What a serving service's record did. "Starting" is never inferred from
/// a missing record (Rick, 2026-12-14): no record is the channel off.
fn serving_record(present: &Present) -> ServingRecord {
    match present.record() {
        Ok(Some(bytes)) => ServiceRecord::parse(&bytes).map_or_else(
            || {
                ServingRecord::Unusable(format!(
                    "{present} is not a service's rendezvous record this build reads"
                ))
            },
            ServingRecord::Parsed,
        ),
        Ok(None) => ServingRecord::ChannelOff,
        Err(e) => ServingRecord::Unusable(format!(
            "the service's record {present} cannot be read: {e}"
        )),
    }
}

/// Dial the owner's leg at `path`. Unix: the connect to a local socket does
/// not wait on `_deadline` (see [`LocalTarget::post`]).
#[cfg(unix)]
fn dial(node: &str, path: &Path, _deadline: Option<Instant>) -> Result<LocalStream, LocalFault> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let me = shekyl_os_account::effective_uid();
    // What is at the path, before anything is sent to it: a socket of this
    // account, or the wrong thing.
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(LocalFault::NotRunning {
                node: node.to_owned(),
            })
        }
        Err(e) => {
            return Err(LocalFault::Unreachable(format!(
                "{} cannot be read: {e}",
                path.display()
            )))
        }
    };
    if !meta.file_type().is_socket() {
        return Err(LocalFault::PeerCheck(format!(
            "{} is not a socket",
            path.display()
        )));
    }
    if meta.uid() != me {
        return Err(LocalFault::PeerCheck(format!(
            "{} belongs to uid {}, not this account (uid {me})",
            path.display(),
            meta.uid()
        )));
    }
    let stream = match LocalStream::connect(path) {
        Ok(stream) => stream,
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
            return Err(LocalFault::Stale {
                node: node.to_owned(),
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(LocalFault::NotRunning {
                node: node.to_owned(),
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(LocalFault::PeerCheck(format!(
                "{} refuses this account: {e}",
                path.display()
            )))
        }
        Err(e) => return Err(LocalFault::Unreachable(e.to_string())),
    };
    // The peer is the process that answers: it must run as this account.
    let peer = shekyl_os_account::peer_uid(&stream)
        .map_err(|e| LocalFault::PeerCheck(format!("the peer's account cannot be read: {e}")))?;
    if peer != me {
        return Err(LocalFault::PeerCheck(format!(
            "the process answering at {} runs as uid {peer}, not this account (uid {me})",
            path.display()
        )));
    }
    Ok(stream)
}

/// Dial the owner's leg the record at `path` names. A busy pipe is waited
/// for no later than `deadline`. The reading and the dial are the shared
/// ones every Windows record's client uses (`crate::pipe_rendezvous`).
#[cfg(windows)]
fn dial(node: &str, path: &Path, deadline: Option<Instant>) -> Result<LocalStream, LocalFault> {
    use crate::pipe_rendezvous::DialFault;

    crate::pipe_rendezvous::dial(shekyl_rpc_rendezvous::RecordKind::Owner, path, deadline).map_err(
        |fault| match fault {
            DialFault::NotRunning => LocalFault::NotRunning {
                node: node.to_owned(),
            },
            DialFault::Stale => LocalFault::Stale {
                node: node.to_owned(),
            },
            DialFault::NotARecord => {
                LocalFault::PeerCheck(format!("{} is not a rendezvous record", path.display()))
            }
            DialFault::OtherSession => LocalFault::OtherSession,
            DialFault::Refused(why) => LocalFault::PeerCheck(why),
            DialFault::Unreadable(why) | DialFault::Unreachable(why) => {
                LocalFault::Unreachable(why)
            }
        },
    )
}

/// What a call nobody waits for ends as. Nobody reads it: the future that
/// would have is gone.
fn hung_up(line::Gone: line::Gone) -> LocalFault {
    LocalFault::Unreachable("the call was cancelled".to_owned())
}

/// What a call the deadline ended says.
fn no_reply(within: Duration) -> LocalFault {
    LocalFault::Unreachable(format!("no reply within {:.1} s", within.as_secs_f64()))
}

/// One `Connection: close` exchange on `stream`, ending by `deadline`.
///
/// Unix: every read and write waits only for what is left of the deadline,
/// so the exchange as a whole ends by it ([`Deadlined`]). A cut line shuts
/// the socket both ways, which ends the read or write in progress.
#[cfg(unix)]
fn exchange(
    stream: LocalStream,
    line: &line::Line,
    body: &[u8],
    deadline: Instant,
    within: Duration,
    bound: Option<ReplyBound>,
) -> Result<Bounded<Zeroizing<Vec<u8>>>, LocalFault> {
    let cut = stream
        .try_clone()
        .map_err(|e| LocalFault::Unreachable(e.to_string()))?;
    let under_way = line.open(cut).map_err(hung_up)?;
    let mut stream = Deadlined { stream, deadline };
    let reply = post_over_within(&mut stream, body, bound).map_err(|e| {
        if Instant::now() >= deadline {
            no_reply(within)
        } else {
            LocalFault::Unreachable(e)
        }
    });
    drop(under_way);
    reply
}

/// A Unix socket whose every read and write waits only for what is left of
/// one deadline. A per-operation timeout alone would let a peer that sends
/// a byte before each one runs out keep the call going without end.
#[cfg(unix)]
struct Deadlined {
    stream: LocalStream,
    deadline: Instant,
}

#[cfg(unix)]
impl Deadlined {
    /// What is left of the deadline; none left is the call timed out. The
    /// socket refuses a zero timeout, so a spent deadline never reaches it.
    fn left(&self) -> std::io::Result<Duration> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            Err(std::io::ErrorKind::TimedOut.into())
        } else {
            Ok(left)
        }
    }
}

/// A bound the socket refused because its peer has closed: macOS refuses
/// `SO_RCVTIMEO` and `SO_SNDTIMEO` (`EINVAL`) on such a socket. A read there
/// returns at once, with what is buffered or end of stream, and a write
/// fails at once, so the operation needs no bound and goes ahead.
#[cfg(unix)]
fn bounded(set: std::io::Result<()>) -> std::io::Result<()> {
    match set {
        Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => Ok(()),
        other => other,
    }
}

#[cfg(unix)]
impl Read for Deadlined {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.left()?;
        bounded(self.stream.set_read_timeout(Some(left)))?;
        self.stream.read(buf)
    }
}

#[cfg(unix)]
impl Write for Deadlined {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let left = self.left()?;
        bounded(self.stream.set_write_timeout(Some(left)))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

/// One `Connection: close` exchange on `stream`, ending by `deadline`.
///
/// Windows: a pipe has no read or write timeout, so the exchange runs on a
/// thread of its own. At the deadline, or when the line is cut, the call
/// cancels the I/O that thread is blocked in, and again until the thread
/// reports back (a cancel that lands between two calls cancels nothing),
/// then joins it: the thread and its connection end with the call. The
/// thread itself starts no write once the call is stopped ([`Stoppable`]),
/// so a request it had not begun to send stays unsent.
#[cfg(windows)]
fn exchange(
    stream: LocalStream,
    line: &line::Line,
    body: &[u8],
    deadline: Instant,
    within: Duration,
    bound: Option<ReplyBound>,
) -> Result<Bounded<Zeroizing<Vec<u8>>>, LocalFault> {
    use std::sync::mpsc::RecvTimeoutError;

    /// How often a stopped call cancels the thread's I/O again.
    const CANCEL_AGAIN: Duration = Duration::from_millis(20);

    let body = Zeroizing::new(body.to_vec());
    let (send, receive) = std::sync::mpsc::channel();
    let under_way = line.open(send.clone()).map_err(hung_up)?;
    let mut stream = Stoppable {
        stream,
        line: line.clone(),
        deadline,
    };
    let worker = std::thread::Builder::new()
        .name("shekyl-local-call".to_owned())
        .spawn(move || {
            // Said on the way out too, so a thread that panicked is heard:
            // the line's own sender keeps the channel open.
            let ended = Ended(send);
            let reply = post_over_within(&mut stream, &body, bound);
            drop(ended.0.send(Event::Reply(reply)));
        })
        .map_err(|e| LocalFault::Unreachable(e.to_string()))?;
    let left = deadline.saturating_duration_since(Instant::now());
    let outcome = match receive.recv_timeout(left) {
        // The thread can see the deadline pass before this wait does.
        Ok(Event::Reply(Err(_))) if Instant::now() >= deadline => Err(no_reply(within)),
        Ok(Event::Reply(result)) => result.map_err(LocalFault::Unreachable),
        Ok(Event::Ended) | Err(RecvTimeoutError::Disconnected) => Err(LocalFault::Unreachable(
            "the call's thread ended without a reply".to_owned(),
        )),
        stopped @ (Ok(Event::HungUp) | Err(RecvTimeoutError::Timeout)) => {
            loop {
                if let Err(e) = shekyl_win_sec::cancel_synchronous_io(&worker) {
                    // The I/O cannot be cancelled: the thread keeps its one
                    // connection until the daemon answers or closes it.
                    return Err(LocalFault::Unreachable(format!(
                        "no reply within {:.1} s, and the call could not be stopped: {e}",
                        within.as_secs_f64()
                    )));
                }
                match receive.recv_timeout(CANCEL_AGAIN) {
                    Ok(Event::Reply(_) | Event::Ended) | Err(RecvTimeoutError::Disconnected) => {
                        break
                    }
                    Ok(Event::HungUp) | Err(RecvTimeoutError::Timeout) => {}
                }
            }
            Err(match stopped {
                Ok(_) => hung_up(line::Gone),
                Err(_) => no_reply(within),
            })
        }
    };
    // The thread has sent its result or ended; joining releases it.
    // The exchange stays open until then, so a cancel still has its cut.
    drop(worker.join());
    drop(under_way);
    outcome
}

/// A pipe on which no write starts once its call is stopped.
///
/// Cancelling I/O reaches only what is in progress, so a stop that lands
/// before the thread's first write cancels nothing, and the request would go
/// out for a caller that has gone. A cut Unix socket refuses that write by
/// itself; here the writer asks first. A read needs no such check: the stop
/// cancels again until the thread reports back.
#[cfg(windows)]
struct Stoppable {
    stream: LocalStream,
    line: line::Line,
    deadline: Instant,
}

#[cfg(windows)]
impl Read for Stoppable {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.stream.read(buf)
    }
}

#[cfg(windows)]
impl Write for Stoppable {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if Instant::now() >= self.deadline {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        self.line
            .held()
            .map_err(|line::Gone| std::io::ErrorKind::ConnectionAborted)?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

/// What a call on a pipe waits for.
#[cfg(windows)]
#[derive(Debug)]
enum Event {
    /// The exchange ended, with the reply or the failure.
    Reply(Result<Bounded<Zeroizing<Vec<u8>>>, String>),
    /// The thread ended.
    Ended,
    /// The line was cut.
    HungUp,
}

/// Says the thread has ended, however it does.
#[cfg(windows)]
struct Ended(std::sync::mpsc::Sender<Event>);

#[cfg(windows)]
impl Drop for Ended {
    fn drop(&mut self) {
        drop(self.0.send(Event::Ended));
    }
}

/// The `Connection: close` HTTP/1.1 exchange the local legs speak: write
/// the request for the JSON-RPC path, read to the end, and return the body
/// of a 200.
/// The reply can carry secret material (a wallet's seed), so the buffers
/// are wiped on drop.
///
/// # Errors
///
/// The write or read failed, the reply is not HTTP, or its status is not
/// 200; the error says which.
pub fn post_over<S: Read + Write>(
    stream: &mut S,
    payload: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    write_request(stream, payload)?;
    let mut raw = Zeroizing::new(Vec::new());
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("read response: {e}"))?;
    http_body(&raw)
}

/// [`post_over`] under `bound`: the read stops once the reply passes what
/// a body of that bound can come to with its head and framing
/// ([`crate::reply_bound::framed`]), and a decoded body past the bound is
/// [`Bounded::Over`]. With no bound it is [`post_over`].
fn post_over_within<S: Read + Write>(
    stream: &mut S,
    payload: &[u8],
    bound: Option<ReplyBound>,
) -> Result<Bounded<Zeroizing<Vec<u8>>>, String> {
    let Some(bound) = bound else {
        return post_over(stream, payload).map(Bounded::Within);
    };
    write_request(stream, payload)?;
    let framed = crate::reply_bound::framed(bound);
    // One byte past the limit tells a reply that reached it from one that
    // passed it.
    let read_at_most = u64::try_from(framed)
        .ok()
        .and_then(|limit| limit.checked_add(1))
        .unwrap_or(u64::MAX);
    let mut raw = Zeroizing::new(Vec::new());
    Read::by_ref(stream)
        .take(read_at_most)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read response: {e}"))?;
    if raw.len() > framed {
        return Ok(Bounded::Over(bound));
    }
    // A reply that states a length past the bound is past it, however much
    // of it was sent: the channel's reader refuses it the same way, before
    // the body.
    let (head, _) = head_and_body(&raw)?;
    if content_length(head)?.is_some_and(|stated| stated > bound.get()) {
        return Ok(Bounded::Over(bound));
    }
    let body = http_body(&raw)?;
    if body.len() > bound.get() {
        return Ok(Bounded::Over(bound));
    }
    Ok(Bounded::Within(body))
}

/// Write one `Connection: close` request for the JSON-RPC path.
fn write_request<S: Write>(stream: &mut S, payload: &[u8]) -> Result<(), String> {
    let request = format!(
        "POST {JSON_RPC_PATH} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream
        .write_all(request.as_bytes())
        .and_then(|()| stream.write_all(payload))
        .map_err(|e| format!("write request: {e}"))
}

/// The body of an HTTP/1.1 reply read to its end: a 200's body, de-chunked
/// when it is chunked. Bytes until reassembled, so a multibyte character
/// across a chunk boundary survives.
///
/// A body with a `Content-Length` is exactly that long (RFC 9112 §6.3): a
/// shorter one is a reply cut off, and a longer one is not this reply's,
/// and neither is read as the reply. Two lengths that disagree, or a length
/// beside a chunked encoding, are no reply either.
///
/// # Errors
///
/// Not an HTTP reply, a status other than 200, a body whose length is not
/// its `Content-Length`, or a broken chunk.
pub fn http_body(raw: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    let (head, body) = head_and_body(raw)?;
    let status_line = head.lines().next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("bad HTTP status line: {status_line}"))?;
    if status != 200 {
        return Err(format!("the server answered HTTP {status}"));
    }
    let chunked = head.lines().skip(1).any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    let length = content_length(head)?;
    match (chunked, length) {
        (true, Some(_)) => Err("a reply with both a Content-Length and a chunked body".to_owned()),
        (true, None) => decode_chunked(body),
        (false, Some(length)) if body.len() != length => Err(format!(
            "the reply's body is {} bytes, not its Content-Length of {length}",
            body.len()
        )),
        // `Connection: close` with no length: the body runs to the end.
        (false, _) => Ok(Zeroizing::new(body.to_vec())),
    }
}

/// An HTTP reply's head, as text, and the bytes after it.
fn head_and_body(raw: &[u8]) -> Result<(&str, &[u8]), String> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "truncated HTTP response".to_owned())?;
    let head = std::str::from_utf8(&raw[..sep]).map_err(|_| "non-UTF-8 HTTP header".to_owned())?;
    Ok((head, &raw[sep + 4..]))
}

/// The reply's `Content-Length`, if it states one. Repeated, every copy
/// must agree.
fn content_length(head: &str) -> Result<Option<usize>, String> {
    let mut length = None;
    for line in head.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("content-length") {
            continue;
        }
        let value = value.trim();
        let parsed = value
            .parse::<usize>()
            .map_err(|_| format!("bad Content-Length: {value:?}"))?;
        match length {
            Some(seen) if seen != parsed => {
                return Err(format!("two Content-Lengths, {seen} and {parsed}"))
            }
            _ => length = Some(parsed),
        }
    }
    Ok(length)
}

/// Decode a chunked body, byte for byte.
fn decode_chunked(body: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut out = Zeroizing::new(Vec::new());
    let mut rest = body;
    loop {
        let nl = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "truncated chunked body".to_owned())?;
        let size_hex = std::str::from_utf8(&rest[..nl])
            .ok()
            .and_then(|line| line.split(';').next())
            .map(str::trim)
            .ok_or_else(|| "bad chunk size line".to_owned())?;
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("bad chunk size: {size_hex:?}"))?;
        let after = &rest[nl + 2..];
        if size == 0 {
            return Ok(out);
        }
        if after.len() < size + 2 {
            return Err("truncated chunk".to_owned());
        }
        out.extend_from_slice(&after[..size]);
        rest = &after[size + 2..];
    }
}

/// One dial of `target`, with its peer check, nothing sent, bounded by
/// `within`.
async fn dial_once(target: &Arc<LocalTarget>, within: Duration) -> Result<(), LocalFault> {
    let target = Arc::clone(target);
    let deadline = Instant::now() + within;
    tokio::task::spawn_blocking(move || target.dial_by(Some(deadline)).map(drop))
        .await
        .unwrap_or_else(|e| Err(LocalFault::Unreachable(format!("the dial's task: {e}"))))
}

/// Which dial is folding its outcome into the latch. A meeting meets a
/// standing refusal and cannot clear. A re-check is the keeper's dial,
/// and its pass is the one [`latch::Verdict::Pass`].
enum DialKind {
    Meeting,
    Recheck,
}

/// Whether `fault` is a target refusal: a failed peer check, or a service
/// at this computer. The same question [`RpcError::fault`] answers, so the
/// latch and the error a caller reads cannot name different faults.
fn is_target_refusal(fault: &LocalFault) -> bool {
    rpc_error(fault.clone()).fault().is_target_refusal()
}

/// The verdict of a dial that has ended. A refusal is stored. The keeper's
/// pass clears. Every other ending spends its ticket.
fn concluded<T>(kind: DialKind, dialled: &Result<T, LocalFault>) -> latch::Verdict {
    match (kind, dialled) {
        (_, Err(fault)) if is_target_refusal(fault) => latch::Verdict::Refusal(fault.clone()),
        (DialKind::Recheck, Ok(_)) => latch::Verdict::Pass,
        _ => latch::Verdict::Spend,
    }
}

/// "This computer" behind the async [`Rpc`] trait: the wallet engine's
/// daemon when no address is named (RT-W10 step 5). Each call is one
/// connection on the blocking pool, bounded by its deadline. Dropping a
/// call's future ends its connection at once, and the task with it, so a
/// call in flight at shutdown does not wait for the node's answer.
///
/// **One latch per target.** A failed peer check or a service at this
/// computer is latched: every later call on this client and its clones,
/// and every [`Self::dial`], returns it without a dial. Nothing on a
/// `LocalRpc` clears it. Only the [`LatchKeeper`] that [`Self::kept`]
/// returns does, through a passing re-check (Rick, 2026-12-08). A client
/// made with [`Self::new`] or [`Self::within`] has no keeper: its latch
/// stands for its life. Overlapping dials are ordered by [`latch`]: the
/// newest to finish decides, and a dial that ends without a refusal still
/// spends its place. A wallet session's "this computer"
/// ([`crate::OwnerUntilService`]) does not latch a service whose record
/// names a channel: it moves to that channel (Rick, 2026-12-14).
#[derive(Clone, Debug)]
pub struct LocalRpc {
    target: Arc<LocalTarget>,
    within: Duration,
    refused: latch::Latch,
    /// The most a reply may hold ([`Self::reply_bounded`]); `None` reads a
    /// reply to its end.
    reply_bound: Option<ReplyBound>,
}

/// The one clearer of a [`LocalRpc`]'s latch, made with it by
/// [`LocalRpc::kept`]. It is neither `Clone` nor an [`Rpc`], so whoever
/// holds it alone can clear the latch: a program's node manager, never its
/// engine, which is given the `LocalRpc`.
#[derive(Debug)]
pub struct LatchKeeper {
    target: Arc<LocalTarget>,
    within: Duration,
    refused: latch::Latch,
}

impl LatchKeeper {
    /// One fresh dial of the target, with its peer check, and nothing sent.
    /// It is the only dial of a kept target that does not meet the latch.
    ///
    /// The newest dial to finish reports its own outcome. A newer dial that
    /// left a refusal standing is that refusal, even when this look found
    /// no node or would have passed: the keeper reports what a later call
    /// will meet. A stale refusal — this dial's own, after a newer dial has
    /// left the latch clear — is not reported. Any other look that lost the
    /// race reports itself, so "no node there" stays distinguishable from a
    /// pass.
    ///
    /// # Errors
    ///
    /// The dial's [`LocalFault`] when this look is the newest to finish, or
    /// the refusal a newer dial left standing. A stale refusal of this dial
    /// is `Ok`.
    pub async fn recheck(&self) -> Result<(), LocalFault> {
        let ticket = self.refused.begin_recheck();
        let dialled = dial_once(&self.target, self.within).await;
        let verdict = concluded(DialKind::Recheck, &dialled);
        let fold = self.refused.finish(ticket, &verdict);
        fold.keeper_answer(dialled, &verdict)
    }
}

impl LocalRpc {
    /// `target`, each call bounded by [`CALL_WITHIN`].
    #[must_use]
    pub fn new(target: LocalTarget) -> Self {
        Self::within(target, CALL_WITHIN)
    }

    /// `target`, each call bounded by `within`.
    #[must_use]
    pub fn within(target: LocalTarget, within: Duration) -> Self {
        Self {
            target: Arc::new(target),
            within,
            refused: latch::Latch::default(),
            reply_bound: None,
        }
    }

    /// `target`, each call bounded by `within`, and the one keeper of its
    /// latch. The client and its clones share the latch; only the keeper
    /// clears it ([`LatchKeeper::recheck`]).
    #[must_use]
    pub fn kept(target: LocalTarget, within: Duration) -> (Self, LatchKeeper) {
        let rpc = Self::within(target, within);
        let keeper = LatchKeeper {
            target: Arc::clone(&rpc.target),
            within,
            refused: rpc.refused.clone(),
        };
        (rpc, keeper)
    }

    /// The latched refusal, if one stands, read without a dial: what a page
    /// says while every call is refused.
    #[must_use]
    pub fn refused(&self) -> Option<RpcError> {
        self.refused.refusal().map(rpc_error)
    }

    /// One dial of the target, with its peer check, and nothing sent: a
    /// program's own look at whether its node answers, which never clears
    /// the latch. It meets the latch as a call does: while a refusal
    /// stands, it is that refusal, and nothing is dialled. A refusal it
    /// meets is latched when this dial is the newest to finish. A pass
    /// spends its place and clears nothing, which only the keeper's
    /// re-check does ([`LatchKeeper::recheck`]).
    ///
    /// # Errors
    ///
    /// The latched refusal, or the dial's [`LocalFault`].
    pub async fn dial(&self) -> Result<(), LocalFault> {
        let ticket = self.refused.begin_meeting()?;
        let dialled = dial_once(&self.target, self.within).await;
        let verdict = concluded(DialKind::Meeting, &dialled);
        self.refused.finish(ticket, &verdict);
        dialled
    }

    /// This client with each later call bounded by `within`: the same
    /// target and the same latched refusal, so a read that needs another
    /// bound than the wallet's calls still meets a peer check this client
    /// has failed.
    #[must_use]
    pub fn bounded(&self, within: Duration) -> Self {
        Self {
            within,
            ..self.clone()
        }
    }

    /// This client with each later call's reply bounded by `bound`
    /// ([`ReplyBound`]): the same target, deadline and latched refusal.
    #[must_use]
    pub(crate) fn reply_bounded(&self, bound: ReplyBound) -> Self {
        Self {
            reply_bound: Some(bound),
            ..self.clone()
        }
    }

    /// The bound [`Self::within`] stored. Tests pin that a caller's duration
    /// survives resolution.
    #[cfg(any(test, feature = "test-override"))]
    #[must_use]
    pub fn bound(&self) -> Duration {
        self.within
    }
}

impl Rpc for LocalRpc {
    fn post(&self, body: Vec<u8>) -> impl Send + Future<Output = Result<Vec<u8>, RpcError>> {
        let target = Arc::clone(&self.target);
        let within = self.within;
        let bound = self.reply_bound;
        let refused = self.refused.clone();
        async move {
            let ticket = refused.begin_meeting().map_err(rpc_error)?;
            let joined = line::drive(move |line| target.post_on(&line, &body, within, bound)).await;
            let dialled = match joined {
                Ok(dialled) => dialled,
                Err(e) => {
                    // The task never dialled. Spend the ticket so an older
                    // refusal cannot land after a call that already began.
                    refused.finish(ticket, &latch::Verdict::Spend);
                    return Err(RpcError::InternalError(format!(
                        "the local call's task: {e}"
                    )));
                }
            };
            let verdict = concluded(DialKind::Meeting, &dialled);
            refused.finish(ticket, &verdict);
            answered(dialled)
        }
    }

    /// The reply is read no further than `bound`
    /// ([`Self::reply_bounded`]).
    fn post_bounded(
        &self,
        body: Vec<u8>,
        bound: ReplyBound,
    ) -> impl Send + Future<Output = Result<Vec<u8>, RpcError>> {
        let bounded = self.reply_bounded(bound);
        async move { bounded.post(body).await }
    }
}

/// A call on the owner's leg, as the wallet reads it: the reply, the
/// daemon's over-long reply ([`ReplyBound::exceeded`]), or the fault.
fn answered(dialled: Result<Bounded<Zeroizing<Vec<u8>>>, LocalFault>) -> Result<Vec<u8>, RpcError> {
    dialled
        .map_err(rpc_error)?
        .answer()
        .map(|reply| reply.to_vec())
}

/// How a call on the owner's leg ended, for a client whose door is still
/// the owner's and may become this computer's service
/// ([`crate::OwnerUntilService`]).
pub(crate) enum UntilService {
    /// The owner's node answered, or the call failed as any owner's call
    /// does: the reply or the fault, latched as [`LocalRpc`] latches it.
    Owner(Result<Vec<u8>, RpcError>),
    /// No node of this account, and this computer's service publishes a
    /// channel, read through the checks a target's resolve runs. Nothing
    /// was latched, and `body` was not sent.
    Found {
        /// The service's channel leg.
        leg: crate::channel::Leg,
        /// The service's bundle, boxed: it holds the daemon's ML-KEM key.
        bundle: Box<shekyl_rpc_channel::handshake::StaticPublic>,
        /// The call's body, for the channel.
        body: Vec<u8>,
    },
}

impl LocalRpc {
    /// One call, as [`Rpc::post`], that may find this computer's service
    /// (Rick, 2026-12-14). When the owner's leg says the node is a service,
    /// the service's record is read again, on the same blocking task,
    /// through the checks a target's resolve runs (`target::service_leg`):
    ///
    /// - a record that names a channel is [`UntilService::Found`], and the
    ///   service is not latched;
    /// - a record that names no channel is the service's refusal, latched as
    ///   on every owner's client;
    /// - a record that fails a check, or that is gone again, is that fault,
    ///   not latched, so a later call reads the record again.
    ///
    /// A failed peer check is latched and never reads the record.
    pub(crate) async fn post_until_service(&self, body: Vec<u8>) -> UntilService {
        let ticket = match self.refused.begin_meeting() {
            Ok(ticket) => ticket,
            Err(fault) => return UntilService::Owner(Err(rpc_error(fault))),
        };
        let target = Arc::clone(&self.target);
        let within = self.within;
        let bound = self.reply_bound;
        let joined = line::drive(move |line| {
            let dialled = target.post_on(&line, &body, within, bound);
            let found = match &dialled {
                Err(LocalFault::Service { .. }) => Some(crate::target::service_leg(&target)),
                _ => None,
            };
            (dialled, found, body)
        })
        .await;
        let (dialled, found, body) = match joined {
            Ok(ended) => ended,
            Err(e) => {
                self.refused.finish(ticket, &latch::Verdict::Spend);
                return UntilService::Owner(Err(RpcError::InternalError(format!(
                    "the local call's task: {e}"
                ))));
            }
        };
        let Some(found) = found else {
            let verdict = concluded(DialKind::Meeting, &dialled);
            self.refused.finish(ticket, &verdict);
            return UntilService::Owner(answered(dialled));
        };
        match found {
            Ok(Some((leg, bundle))) => {
                self.refused.finish(ticket, &latch::Verdict::Spend);
                UntilService::Found {
                    leg,
                    bundle: Box::new(bundle),
                    body,
                }
            }
            Err(crate::ResolveFault::Service(_)) => {
                let verdict = concluded(DialKind::Meeting, &dialled);
                self.refused.finish(ticket, &verdict);
                UntilService::Owner(answered(dialled))
            }
            Ok(None) => {
                self.refused.finish(ticket, &latch::Verdict::Spend);
                UntilService::Owner(answered(dialled))
            }
            Err(fault) => {
                self.refused.finish(ticket, &latch::Verdict::Spend);
                UntilService::Owner(Err(fault.into()))
            }
        }
    }
}

/// A local fault as the wallet's [`RpcError`]: the failed peer check and a
/// service at "this computer" keep their own variants, so neither reads as
/// a connection to retry; every other fault is the node not running or not
/// answering, in this module's words.
#[must_use]
pub fn rpc_error(fault: LocalFault) -> RpcError {
    match fault {
        LocalFault::PeerCheck(detail) => RpcError::PeerCheck(detail),
        check @ LocalFault::ServiceCheck(_) => RpcError::PeerCheck(check.to_string()),
        LocalFault::Service { view, .. } => RpcError::Service(view),
        // A service with its channel off: one is here, and the wallet has
        // no door to it.
        LocalFault::ServiceChannelOff { .. } => RpcError::Service(None),
        other @ (LocalFault::NoPlace { .. }
        | LocalFault::NotRunning { .. }
        | LocalFault::Stale { .. }
        | LocalFault::OtherSession
        | LocalFault::ServiceNotServing { .. }
        | LocalFault::ServiceUnconfirmed { .. }
        | LocalFault::Unreachable(_)) => RpcError::ConnectionError(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **"This computer" names the service itself** (Rick, 2026-11-18;
    /// RT-W14 §3.1). A client gives its network and nothing else, and the
    /// target it gets checks the service's presence where this platform
    /// shows it (the socket, or on Windows the service manager's entry) and
    /// reads the record where this platform keeps it (the file, or on
    /// Windows the registry value), under this network's name for the
    /// default instance. Pure: nothing is dialled and no host is needed.
    /// Red edit: have `this_computer` pass `None` for the service; every
    /// client then stops seeing a service, silently.
    #[test]
    fn this_computer_names_the_service_itself() {
        let target = LocalTarget::this_computer(Network::Regtest);
        let expected = shekyl_rpc_rendezvous::presence_at(Network::Regtest)
            .zip(shekyl_rpc_rendezvous::service_record_at(
                Network::Regtest,
                &Instance::Default,
            ))
            .map(|(presence, record)| ServicePlace { presence, record });
        assert_eq!(target.service, expected);
        // Every platform with a row, and Windows, is a place, so this is
        // not a comparison of two absences there.
        if cfg!(any(
            target_os = "linux",
            target_os = "freebsd",
            target_os = "macos",
            windows
        )) {
            assert!(target.service.is_some());
        }
    }

    #[test]
    fn a_content_length_reply_is_its_body() {
        let raw =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(http_body(raw).unwrap().as_slice(), b"{}");
    }

    /// **A body shorter than its `Content-Length` is refused** on the
    /// owner's leg, as is one longer, two lengths that disagree, and a
    /// length beside a chunked body. Red edit: in `http_body`, return the
    /// body whatever its `Content-Length`.
    #[test]
    fn a_body_that_is_not_its_content_length_is_refused() {
        let head = |length: &str| {
            format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{length}\r\n\r\n")
        };
        for (what, raw) in [
            ("short", format!("{}{{}}", head("Content-Length: 100"))),
            ("long", format!("{}{{}}{{}}", head("Content-Length: 2"))),
            (
                "two lengths",
                format!("{}{{}}", head("Content-Length: 2\r\nContent-Length: 3")),
            ),
            (
                "length and chunked",
                format!(
                    "{}2\r\n{{}}\r\n0\r\n\r\n",
                    head("Content-Length: 2\r\nTransfer-Encoding: chunked")
                ),
            ),
        ] {
            let refused = http_body(raw.as_bytes());
            assert!(refused.is_err(), "{what}: {refused:?}");
        }
        let agreed = head("Content-Length: 2\r\ncontent-length: 2");
        assert_eq!(
            http_body(format!("{agreed}{{}}").as_bytes())
                .unwrap()
                .as_slice(),
            b"{}"
        );
    }

    #[test]
    fn a_chunked_reply_is_reassembled() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
        assert_eq!(http_body(raw).unwrap().as_slice(), b"{}");
    }

    /// Body `{"m":"—"}` (— is U+2014 = 0xE2 0x80 0x94) split so the em-dash
    /// straddles the chunk boundary: byte-wise reassembly keeps it whole.
    #[test]
    fn a_character_across_a_chunk_boundary_survives() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                    7\r\n{\"m\":\"\xe2\r\n4\r\n\x80\x94\"}\r\n0\r\n\r\n";
        assert_eq!(
            std::str::from_utf8(&http_body(raw).unwrap()).unwrap(),
            "{\"m\":\"\u{2014}\"}"
        );
    }

    #[test]
    fn a_status_other_than_200_is_named() {
        let raw = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n";
        let err = http_body(raw).unwrap_err();
        assert!(err.contains("401"), "{err}");
    }

    /// The target is the daemon's own naming: the directory, then
    /// `shekyl-<name>` with the platform's suffix.
    #[test]
    fn the_target_is_the_daemons_rendezvous() {
        let dir = Path::new("dir");
        let target =
            LocalTarget::test_override(Network::Regtest, &Instance::Default, Some(dir), None);
        let name = rendezvous_name(&Network::Regtest.network_id(), &Instance::Default);
        assert_eq!(
            target.path().expect("a named directory"),
            dir.join(shekyl_rpc_rendezvous::file_name(&name))
        );
    }

    /// No daemon gives "not running", and an empty directory is not a
    /// security failure. Red edit: map a missing path to `PeerCheck`, and
    /// this fails.
    #[test]
    fn nothing_there_is_not_running_and_not_a_security_failure() {
        let dir = tempfile::tempdir().unwrap();
        let target = LocalTarget::test_override(
            Network::Regtest,
            &Instance::Default,
            Some(dir.path()),
            None,
        );
        let Err(fault) = target.dial() else {
            panic!("a dial with nothing there connected")
        };
        assert!(
            matches!(fault, LocalFault::NotRunning { ref node } if node == "regtest"),
            "{fault:?}"
        );
        assert!(!fault.is_security_failure());
        assert_eq!(
            fault.to_string(),
            "No Shekyl node is running on this computer for regtest."
        );
    }

    /// A serving service here (Rick, 2026-11-17): a record with a view
    /// listener names it as the `daemon-address` to set; one without says
    /// the node serves no wallet leg and names `rpc-view-listen`; no
    /// service is "not running"; and a record this build does not read is
    /// not taken for a service. Nothing the record names is dialled. Red
    /// edit: return `ThisComputer::Owner` from `resolve` for a serving service,
    /// and both service cases are "not running".
    #[test]
    fn a_service_here_is_named_by_its_record_and_nothing_is_dialled() {
        let owner = tempfile::tempdir().unwrap();
        let service = tempfile::tempdir().unwrap();
        let target = LocalTarget::test_override(
            Network::Regtest,
            &Instance::Default,
            Some(owner.path()),
            Some(service.path()),
        );
        assert!(
            matches!(target.dial(), Err(LocalFault::NotRunning { .. })),
            "{:?}",
            target.dial().err()
        );
        target
            .service_presence()
            .unwrap()
            .stand(Some(shekyl_rpc_rendezvous::StandIn::Serving));

        // Listeners at the addresses the record names: neither is dialled.
        let view = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let channel = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let view_at = view.local_addr().unwrap();
        let record = shekyl_rpc_rendezvous::service_record_path(
            service.path(),
            &Network::Regtest.network_id(),
            &Instance::Default,
        );
        std::fs::write(
            &record,
            ServiceRecord {
                channel: Some(shekyl_rpc_rendezvous::ServiceChannel {
                    address: channel.local_addr().unwrap(),
                    bundle: vec![1, 2, 3],
                }),
                view: Some(view_at),
            }
            .bytes(),
        )
        .unwrap();
        let Err(fault) = target.dial() else {
            panic!("a node that runs as a service is not dialled");
        };
        assert_eq!(
            fault,
            LocalFault::Service {
                node: "regtest".to_owned(),
                view: Some(view_at),
            }
        );
        assert!(!fault.is_security_failure());
        let text = fault.to_string();
        assert!(
            text.contains("runs as a service") && text.contains("channel"),
            "{text}"
        );
        assert!(!text.contains("daemon-address"), "{text}");
        for listener in [&view, &channel] {
            listener.set_nonblocking(true).unwrap();
            assert!(
                listener.accept().is_err(),
                "the record's address was dialled"
            );
        }

        std::fs::write(
            &record,
            ServiceRecord {
                channel: None,
                view: None,
            }
            .bytes(),
        )
        .unwrap();
        let Err(fault) = target.dial() else {
            panic!("a node that runs as a service is not dialled");
        };
        assert!(
            matches!(fault, LocalFault::Service { view: None, .. }),
            "{fault:?}"
        );
        let text = fault.to_string();
        assert!(text.contains("rpc-listen"), "{text}");
        assert!(!text.contains("daemon-address"), "{text}");

        std::fs::write(&record, b"shekyl-service-rendezvous 1\n").unwrap();
        assert!(
            matches!(target.dial(), Err(LocalFault::Unreachable(_))),
            "{:?}",
            target.dial().err()
        );
    }

    /// A target with its own owner's directory and a stand-in service in
    /// `service`.
    fn with_service(owner: &Path, service: &Path) -> LocalTarget {
        LocalTarget::test_override(
            Network::Regtest,
            &Instance::Default,
            Some(owner),
            Some(service),
        )
    }

    /// A service's record in `service`, naming no listener.
    fn write_record(service: &Path) {
        std::fs::write(
            shekyl_rpc_rendezvous::service_record_path(
                service,
                &Network::Regtest.network_id(),
                &Instance::Default,
            ),
            ServiceRecord {
                channel: None,
                view: None,
            }
            .bytes(),
        )
        .unwrap();
    }

    /// **A record a crash left is not a service** (RT-W14 §3.1): with no
    /// presence the record is not read, and this computer's node is "not
    /// running". Red edit: read the record in `resolve` before the
    /// presence check, and a crash's record reads as a running service.
    #[test]
    fn a_record_without_presence_is_not_a_service() {
        let owner = tempfile::tempdir().unwrap();
        let service = tempfile::tempdir().unwrap();
        let target = with_service(owner.path(), service.path());
        write_record(service.path());
        assert!(
            matches!(target.dial(), Err(LocalFault::NotRunning { .. })),
            "{:?}",
            target.dial().err()
        );
    }

    /// A service that says it serves no client is said as such, and no
    /// other node is tried: starting, stopping, or another state the
    /// service manager names. Not a security failure, and to the wallet a
    /// connection error it may retry. Red edit: return `Ok(None)` for
    /// `Presence::Held` in `resolve`, and this computer's node reads
    /// as "not running" while its service repairs its store.
    #[test]
    fn a_service_that_serves_no_client_now_is_said_and_nothing_else_is_tried() {
        use shekyl_rpc_rendezvous::StandIn;

        let owner = tempfile::tempdir().unwrap();
        let service = tempfile::tempdir().unwrap();
        let target = with_service(owner.path(), service.path());
        write_record(service.path());
        let presence = target.service_presence().unwrap();
        for held in [Held::Starting, Held::Stopping, Held::NotServing] {
            presence.stand(Some(StandIn::Held(held)));
            let Err(fault) = target.dial() else {
                panic!("a service that serves no client is not dialled");
            };
            assert_eq!(
                fault,
                LocalFault::ServiceNotServing {
                    node: "regtest".to_owned(),
                    held
                }
            );
            assert!(!fault.is_security_failure());
            let text = fault.to_string();
            assert!(
                text.contains(&format!("runs as a service and is {}", held.words()))
                    && text.contains("Try again"),
                "{text}"
            );
            assert!(matches!(rpc_error(fault), RpcError::ConnectionError(_)));
        }
    }

    /// A service that is there and cannot be confirmed now (a full queue,
    /// no state in time) is said in its own words, and no other node is
    /// tried: present, never absent, never a security failure (Rick,
    /// 2026-12-14). Red edit: return `Ok(None)` for
    /// `Presence::Unconfirmed` in `resolve`, and a busy service's
    /// computer dials the account's own node.
    #[test]
    fn an_unconfirmed_service_is_said_and_nothing_else_is_tried() {
        use shekyl_rpc_rendezvous::StandIn;

        let owner = tempfile::tempdir().unwrap();
        let service = tempfile::tempdir().unwrap();
        let target = with_service(owner.path(), service.path());
        write_record(service.path());
        target
            .service_presence()
            .unwrap()
            .stand(Some(StandIn::Unconfirmed));
        let Err(fault) = target.dial() else {
            panic!("an unconfirmed service is not dialled past");
        };
        assert!(
            matches!(fault, LocalFault::ServiceUnconfirmed { .. }),
            "{fault:?}"
        );
        assert!(!fault.is_security_failure());
        let text = fault.to_string();
        assert!(
            text.contains("whether it is serving cannot be told now") && text.contains("Try again"),
            "{text}"
        );
        assert!(matches!(rpc_error(fault), RpcError::ConnectionError(_)));
    }

    /// **A service running with no record runs with its channel off**
    /// (Rick, 2026-12-14): its own words, never "starting", which is only
    /// ever the service's own word; to the wallet a service it has no door
    /// to. Red edit: map a missing record to `Held::Starting` in
    /// `resolve`, and a service with its channel off reads as one
    /// that is about to serve.
    #[test]
    fn a_service_running_with_no_record_runs_with_its_channel_off() {
        let owner = tempfile::tempdir().unwrap();
        let service = tempfile::tempdir().unwrap();
        let target = with_service(owner.path(), service.path());
        target
            .service_presence()
            .unwrap()
            .stand(Some(shekyl_rpc_rendezvous::StandIn::Serving));
        let Err(fault) = target.dial() else {
            panic!("a service with no record is not dialled past");
        };
        assert_eq!(
            fault,
            LocalFault::ServiceChannelOff {
                node: "regtest".to_owned()
            }
        );
        assert!(!fault.is_security_failure());
        let text = fault.to_string();
        assert!(
            text.contains("runs as a service with its channel off"),
            "{text}"
        );
        assert!(matches!(rpc_error(fault), RpcError::Service(None)));
    }

    /// **A stale owner's socket does not mask a serving service** (RT-W14
    /// §3.4): this account's socket, left by a node that stopped
    /// unexpectedly, beside a serving service; the service is said. Red
    /// edit: dial the owner's leg before `resolve`, and the client
    /// says the node "stopped unexpectedly".
    #[cfg(unix)]
    #[test]
    fn a_stale_owner_socket_does_not_mask_a_service() {
        let owner = tempfile::tempdir().unwrap();
        let service = tempfile::tempdir().unwrap();
        let target = with_service(owner.path(), service.path());
        drop(std::os::unix::net::UnixListener::bind(target.path().unwrap()).unwrap());
        assert!(
            matches!(target.dial(), Err(LocalFault::Stale { .. })),
            "{:?}",
            target.dial().err()
        );
        write_record(service.path());
        target
            .service_presence()
            .unwrap()
            .stand(Some(shekyl_rpc_rendezvous::StandIn::Serving));
        assert!(
            matches!(target.dial(), Err(LocalFault::Service { view: None, .. })),
            "{:?}",
            target.dial().err()
        );
    }

    /// A presence check that finds something wrong at the service's place
    /// (here, a state this build does not know) is a hard stop: a security
    /// failure the wallet reads as a failed peer check, and no other node
    /// is tried. Red edit: map `ServiceCheck` to a connection error in
    /// `rpc_error`, and the wallet retries past it.
    #[test]
    fn a_failed_presence_check_is_a_hard_stop() {
        let owner = tempfile::tempdir().unwrap();
        let service = tempfile::tempdir().unwrap();
        let target = with_service(owner.path(), service.path());
        std::fs::write(
            shekyl_rpc_rendezvous::service_presence_path(
                service.path(),
                &Network::Regtest.network_id(),
                &Instance::Default,
            ),
            b"impostor",
        )
        .unwrap();
        let Err(fault) = target.dial() else {
            panic!("a failed presence check dials nothing");
        };
        assert!(
            matches!(
                fault,
                LocalFault::ServiceCheck(PresenceFault::UnknownState(_))
            ),
            "{fault:?}"
        );
        assert!(fault.is_security_failure());
        assert!(
            fault
                .to_string()
                .contains("says a state this build does not know")
                && fault.to_string().contains("Not connecting"),
            "{fault}"
        );
        assert!(matches!(rpc_error(fault), RpcError::PeerCheck(_)));
    }

    /// The failed peer check reaches the async client as its own error,
    /// whose fault is never retried, and a client re-bounded from it for a
    /// persona read keeps it. Red edit: fold `LocalFault::PeerCheck`
    /// into a connection error in `rpc_error`, and this fails.
    #[cfg(unix)]
    #[test]
    fn a_failed_peer_check_is_its_own_error_through_the_async_client() {
        let dir = tempfile::tempdir().unwrap();
        let target = LocalTarget::test_override(
            Network::Regtest,
            &Instance::Default,
            Some(dir.path()),
            None,
        );
        let path = target.path().expect("a named directory").to_path_buf();
        std::fs::write(&path, b"not a socket").unwrap();
        let client = LocalRpc::new(target);
        // A persona read's client, taken before the refusal (RT-W12).
        let reader = client.bounded(Duration::from_secs(60));
        assert_eq!(reader.bound(), Duration::from_secs(60));
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let error = rt.block_on(client.post(b"{}".to_vec())).unwrap_err();
        assert!(matches!(error, RpcError::PeerCheck(_)), "{error:?}");
        assert_eq!(error.fault(), shekyl_rpc_client::DaemonFault::PeerCheck);
        assert!(!error.fault().is_retryable());

        // The refusal is kept: replacing the file with this account's
        // socket does not earn a second dial. Red edit: do not store the
        // fault on `LocalRpc`, and the second call connects.
        std::fs::remove_file(&path).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                use std::io::Write;
                drop(stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                ));
            }
        });
        let again = rt.block_on(client.post(b"{}".to_vec())).unwrap_err();
        assert!(
            matches!(again, RpcError::PeerCheck(_)),
            "a kept refusal must not dial again: {again:?}"
        );
        // The reader keeps the same refusal. Red edit: give `bounded` a
        // fresh latch, and the reader dials the socket now listening.
        let read = rt.block_on(reader.post(b"{}".to_vec())).unwrap_err();
        assert!(
            matches!(read, RpcError::PeerCheck(_)),
            "a persona read keeps the wallet's refusal: {read:?}"
        );
    }

    /// A socket left behind with nothing listening is stale, not a security
    /// failure; a file that is not a socket is the wrong thing there.
    /// A call's outcome and how long it took.
    #[cfg(unix)]
    type Timed = (Result<Zeroizing<Vec<u8>>, LocalFault>, Duration);

    /// `post` on a thread: its outcome and how long it took, or `None` if
    /// it is still running at `guard` (a call the bound did not end).
    #[cfg(unix)]
    fn post_guarded(target: LocalTarget, within: Duration, guard: Duration) -> Option<Timed> {
        let (sent, outcome) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let started = Instant::now();
            let result = target.post(b"{}", within);
            drop(sent.send((result, started.elapsed())));
        });
        outcome.recv_timeout(guard).ok()
    }

    /// A daemon at `target`'s socket that runs `serve` on the one
    /// connection it accepts.
    #[cfg(unix)]
    fn serve_once(
        target: &LocalTarget,
        serve: impl FnOnce(std::os::unix::net::UnixStream) + Send + 'static,
    ) -> std::thread::JoinHandle<()> {
        let listener =
            std::os::unix::net::UnixListener::bind(target.path().expect("a named directory"))
                .unwrap();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            serve(stream);
        })
    }

    /// **A daemon that never replies is given up at the bound.** The call
    /// is unreachable, not a security failure, and returns near its bound.
    #[cfg(unix)]
    #[test]
    fn a_daemon_that_never_replies_is_given_up_at_the_bound() {
        let dir = tempfile::tempdir().unwrap();
        let target = LocalTarget::test_override(
            Network::Regtest,
            &Instance::Default,
            Some(dir.path()),
            None,
        );
        let (release, held) = std::sync::mpsc::channel::<()>();
        let daemon = serve_once(&target, move |mut stream| {
            let mut request = [0u8; 1024];
            drop(stream.read(&mut request));
            // The call letting go drops the sender.
            held.recv().unwrap_err();
        });
        let (outcome, took) =
            post_guarded(target, Duration::from_millis(300), Duration::from_secs(10))
                .expect("the call returned");
        assert!(
            matches!(outcome, Err(LocalFault::Unreachable(_))),
            "{outcome:?}"
        );
        assert!(took < Duration::from_secs(3), "{took:?}");
        drop(release);
        daemon.join().unwrap();
    }

    /// **A reply the daemon sends whole and then closes is read whole.**
    /// The call reads on to the end of stream after the daemon has closed,
    /// where macOS refuses a read bound. Red edit (macOS): treat that
    /// refusal as an error, and the call fails after the reply arrived.
    #[cfg(unix)]
    #[test]
    fn a_reply_followed_by_the_close_is_read_whole() {
        let dir = tempfile::tempdir().unwrap();
        let target = LocalTarget::test_override(
            Network::Regtest,
            &Instance::Default,
            Some(dir.path()),
            None,
        );
        let daemon = serve_once(&target, |mut stream| {
            // The whole request, headers and the two-byte body, so the close
            // leaves nothing unread (an unread byte turns the close into a
            // reset).
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            while !request.ends_with(b"\r\n\r\n{}") {
                let n = stream.read(&mut chunk).unwrap();
                assert_ne!(n, 0, "the request ended early");
                request.extend_from_slice(&chunk[..n]);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .unwrap();
        });
        let reply = target.post(b"{}", Duration::from_secs(5));
        daemon.join().unwrap();
        assert_eq!(&reply.expect("the reply")[..], b"{}");
    }

    /// **A daemon that answers a byte at a time is given up at the bound.**
    /// One deadline covers the whole call: a byte before each read's bound
    /// does not extend it. Red edit: give each read and write the whole of
    /// `within` instead of what is left of it, and the call runs past the
    /// guard.
    #[cfg(unix)]
    #[test]
    fn a_daemon_that_answers_a_byte_at_a_time_is_given_up_at_the_bound() {
        let dir = tempfile::tempdir().unwrap();
        let target = LocalTarget::test_override(
            Network::Regtest,
            &Instance::Default,
            Some(dir.path()),
            None,
        );
        let daemon = serve_once(&target, |mut stream| {
            let mut request = [0u8; 1024];
            drop(stream.read(&mut request));
            for byte in b"HTTP/1.1 200 OK\r\n".iter().cycle() {
                if stream.write_all(&[*byte]).is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let (outcome, took) =
            post_guarded(target, Duration::from_millis(400), Duration::from_secs(10))
                .expect("the call returned");
        assert!(
            matches!(outcome, Err(LocalFault::Unreachable(_))),
            "{outcome:?}"
        );
        assert!(took < Duration::from_secs(3), "{took:?}");
        daemon.join().unwrap();
    }

    /// **A call the bound ends releases its connection (Windows).** Three
    /// calls to a daemon that never replies each return at the bound, and
    /// the daemon sees each connection close: the call's thread is stopped
    /// and joined, not left holding the pipe. Red edit: leave the thread
    /// running at the bound (no cancel, no join), and the daemon's wait for
    /// the close runs out.
    #[cfg(windows)]
    #[test]
    fn a_call_the_bound_ends_releases_its_connection() {
        use tokio::io::AsyncReadExt;

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let target = LocalTarget::test_override(
            Network::Regtest,
            &Instance::Default,
            Some(dir.path()),
            None,
        );
        let pipe = format!(
            "{}{:032x}",
            shekyl_rpc_rendezvous::PIPE_PREFIX,
            (u128::from(std::process::id()) << 16) | 0xb0d
        );
        let session = shekyl_win_sec::current_logon_sid().unwrap();
        std::fs::write(
            target.path().expect("a named directory"),
            shekyl_rpc_rendezvous::Record {
                kind: shekyl_rpc_rendezvous::RecordKind::Owner,
                pipe: pipe.clone(),
                session: session.as_str().to_owned(),
            }
            .bytes(),
        )
        .unwrap();
        let mut listener = {
            let _runtime = rt.enter();
            shekyl_win_sec::OwnerOnlyPipeListener::bind(pipe).unwrap()
        };
        const CALLS: usize = 3;
        let daemon = rt.spawn(async move {
            let mut closed = 0;
            for _ in 0..CALLS {
                let mut connection = listener.accept().await.unwrap();
                let mut buffer = vec![0u8; 4096];
                drop(connection.read(&mut buffer).await);
                // Never replies; waits for the caller to let go.
                let gone =
                    tokio::time::timeout(Duration::from_secs(5), connection.read(&mut buffer));
                if gone.await.is_ok() {
                    closed += 1;
                }
            }
            closed
        });
        for _ in 0..CALLS {
            let started = Instant::now();
            let outcome = target.post(b"{}", Duration::from_millis(300));
            assert!(
                matches!(outcome, Err(LocalFault::Unreachable(_))),
                "{outcome:?}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(3),
                "{:?}",
                started.elapsed()
            );
        }
        assert_eq!(
            rt.block_on(daemon).unwrap(),
            CALLS,
            "each call released its connection"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_stale_socket_is_stale_and_a_plain_file_is_the_wrong_thing() {
        let dir = tempfile::tempdir().unwrap();
        let target = LocalTarget::test_override(
            Network::Regtest,
            &Instance::Default,
            Some(dir.path()),
            None,
        );
        let listener =
            std::os::unix::net::UnixListener::bind(target.path().expect("a named directory"))
                .unwrap();
        drop(listener);
        assert!(
            matches!(target.dial(), Err(LocalFault::Stale { .. })),
            "{:?}",
            target.dial().err()
        );
        std::fs::remove_file(target.path().expect("a named directory")).unwrap();
        std::fs::write(target.path().expect("a named directory"), b"not a socket").unwrap();
        let fault = target.dial().unwrap_err();
        assert!(fault.is_security_failure(), "{fault:?}");
    }

    /// **A finished dial is a refusal, a pass, or a spend.** A failed peer
    /// check and a service at this computer are refusals. The keeper's pass
    /// clears. A meeting that got through, and a look that found no node,
    /// spend the ticket: the place is taken, and nothing is stored.
    ///
    /// Red edit: drop the refusal arm in [`concluded`].
    #[test]
    fn a_finished_dial_is_a_refusal_a_pass_or_a_spend() {
        let peer: Result<(), LocalFault> =
            Err(LocalFault::PeerCheck("not this account's".to_owned()));
        let service: Result<(), LocalFault> = Err(LocalFault::Service {
            node: "regtest".to_owned(),
            view: None,
        });
        let absent: Result<(), LocalFault> = Err(LocalFault::NotRunning {
            node: "regtest".to_owned(),
        });
        assert!(matches!(
            concluded(DialKind::Meeting, &peer),
            latch::Verdict::Refusal(_)
        ));
        assert!(matches!(
            concluded(DialKind::Recheck, &service),
            latch::Verdict::Refusal(_)
        ));
        assert!(matches!(
            concluded(DialKind::Recheck, &absent),
            latch::Verdict::Spend
        ));
        assert!(matches!(
            concluded(DialKind::Recheck, &Ok(())),
            latch::Verdict::Pass
        ));
        assert!(matches!(
            concluded(DialKind::Meeting, &Ok(())),
            latch::Verdict::Spend
        ));
    }

    /// **One latch, cleared only by its keeper's passing re-check** (Rick,
    /// 2026-12-08). A file that is not a socket at the rendezvous fails the
    /// peer check, and the client latches it.
    /// - A clone's next call (the engine's, say) returns it without a dial.
    /// - A re-check that meets the same thing keeps the latch, with the
    ///   fresh fault.
    /// - A re-check that meets no node keeps it: that is no passing check.
    /// - While it stands, this account's socket listening there sees no
    ///   call, and no program dial ([`LocalRpc::dial`]).
    /// - A re-check there passes and clears it for every clone, and each
    ///   one's next call and dial dials.
    ///
    /// Red edits, one assertion each:
    /// - clear the latch on any re-check outcome (the failing re-check);
    /// - treat a fault that is no refusal as a pass (the no-node
    ///   re-check);
    /// - in `LocalRpc::dial`, dial without meeting the latch (the latched
    ///   dial);
    /// - leave the latch on a pass (the last calls);
    /// - give `kept`'s keeper a latch of its own (the last calls);
    /// - count a connection when the dial returns, before the listener has
    ///   accepted it (the last count).
    #[cfg(unix)]
    #[test]
    fn only_a_passing_recheck_clears_the_latch_for_every_clone() {
        /// The passing re-check, the engine's call, the client's call, and
        /// the program's dial.
        const DIALS_AFTER_THE_LATCH: usize = 4;

        let dir = tempfile::tempdir().unwrap();
        let target = LocalTarget::test_override(
            Network::Regtest,
            &Instance::Default,
            Some(dir.path()),
            None,
        );
        let path = target.path().expect("a named directory").to_path_buf();
        std::fs::write(&path, b"not a socket").unwrap();
        let within = Duration::from_secs(5);
        let (client, keeper) = LocalRpc::kept(target, within);
        let engine = client.clone();
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let peer_check = |e: Option<RpcError>| matches!(e, Some(RpcError::PeerCheck(_)));

        let first = rt.block_on(client.post(b"{}".to_vec())).unwrap_err();
        assert!(matches!(first, RpcError::PeerCheck(_)), "{first:?}");
        assert!(peer_check(engine.refused()), "a clone shares the latch");

        let failing = rt.block_on(keeper.recheck());
        assert!(
            matches!(failing, Err(LocalFault::PeerCheck(_))),
            "{failing:?}"
        );
        assert!(
            peer_check(engine.refused()),
            "a failing re-check keeps the latch"
        );

        std::fs::remove_file(&path).unwrap();
        let nothing = rt.block_on(keeper.recheck());
        assert!(
            matches!(
                nothing,
                Err(LocalFault::NoPlace { .. } | LocalFault::NotRunning { .. })
            ),
            "{nothing:?}"
        );
        assert!(
            peer_check(engine.refused()),
            "no node there is no passing check"
        );

        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let (accepted_tx, accepted) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else {
                    continue;
                };
                // The dial returns once it has connected. This tick is the
                // accept, which can still be queued behind it.
                if accepted_tx.send(()).is_err() {
                    break;
                }
                use std::io::{Read, Write};
                // A re-check sends nothing and closes; a call sends a
                // request and waits for the reply. The rest of the
                // request is read before the close: a Unix socket
                // closed with bytes unread resets its peer, whose read
                // of the reply would then fail.
                let mut head = [0_u8; 1];
                if stream.read(&mut head).unwrap_or(0) > 0 {
                    drop(stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    ));
                    drop(stream.shutdown(std::net::Shutdown::Write));
                    drop(stream.read_to_end(&mut Vec::new()));
                }
            }
        });
        let latched = rt.block_on(engine.post(b"{}".to_vec())).unwrap_err();
        assert!(matches!(latched, RpcError::PeerCheck(_)), "{latched:?}");
        let dialled = rt.block_on(engine.dial());
        assert!(
            matches!(dialled, Err(LocalFault::PeerCheck(_))),
            "{dialled:?}"
        );
        assert!(
            matches!(
                accepted.recv_timeout(within),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ),
            "a latched call or dial never dials"
        );

        rt.block_on(keeper.recheck())
            .expect("this account's socket passes the check");
        assert_eq!(client.refused(), None, "the pass clears the latch");
        assert_eq!(engine.refused(), None, "for every clone");
        assert_eq!(
            rt.block_on(engine.post(b"{}".to_vec()))
                .expect("the call dials"),
            b"{}"
        );
        assert_eq!(
            rt.block_on(client.post(b"{}".to_vec()))
                .expect("the call dials"),
            b"{}"
        );
        rt.block_on(engine.dial()).expect("the dial passes");
        let deadline = Instant::now() + within;
        for _ in 0..DIALS_AFTER_THE_LATCH {
            let left = deadline.saturating_duration_since(Instant::now());
            accepted
                .recv_timeout(left)
                .expect("each dial is accepted within the call's bound");
        }
        assert!(
            matches!(
                accepted.try_recv(),
                Err(std::sync::mpsc::TryRecvError::Empty)
            ),
            "no connection beyond the re-check, the two calls, and the dial"
        );
    }

    /// A socket of this account answered by a process of this account
    /// passes the peer check.
    #[cfg(unix)]
    #[test]
    fn a_socket_of_this_account_passes_the_peer_check() {
        let dir = tempfile::tempdir().unwrap();
        let target = LocalTarget::test_override(
            Network::Regtest,
            &Instance::Default,
            Some(dir.path()),
            None,
        );
        let _listener =
            std::os::unix::net::UnixListener::bind(target.path().expect("a named directory"))
                .unwrap();
        target.dial().expect("this account's socket");
    }
}
