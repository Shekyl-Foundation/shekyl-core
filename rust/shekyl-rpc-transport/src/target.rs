// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What a wallet is configured to reach, read once and opened under one bound.
//!
//! [`DaemonTarget`] is the configuration. [`DaemonTarget::resolve`] reads the
//! bundle, the account key, and a local service record, and produces a
//! [`ResolvedDaemon`] that no longer carries a clock. A wallet's resolve
//! creates the account key on first use; [`DaemonTarget::resolve_held`], a
//! status check's, never does.
//! [`ResolvedDaemon::open`] is a wallet session's transport, the one
//! connection every read the wallet makes goes through (RT-W12), and dials
//! nothing, so a wallet is created and opened while its node is down, on
//! every transport. It applies the caller's [`std::time::Duration`] to the
//! owner socket and the enrolled channel alike; a read that needs another
//! bound takes [`DaemonTransport::bounded`]. A caller that names no bound uses [`local::CALL_WITHIN`]. There is
//! no plaintext target: no wallet sends plaintext HTTP to a daemon (RT-W12
//! D1); a test's stand-in node is on the owner's leg
//! (`crate::fake_owner`, under `test-override`).

use std::path::PathBuf;
use std::time::Duration;

use shekyl_rpc_channel::handshake::StaticPublic;
use shekyl_rpc_client::RpcError;

use crate::channel::{self, Held, WalletChannel};
use crate::local::{self, LocalRpc};
use crate::{DaemonTransport, ReplyBound};

/// What a wallet is configured to reach (`RPC_CHANNEL.md` RT-15): "this
/// computer" when no `daemon-endpoint` is given, otherwise the enrolled node.
/// [`Self::resolve`] is the one reading of that choice. [`Self::connect`]
/// opens it under one call bound.
#[derive(Clone)]
pub enum DaemonTarget {
    /// An already resolved owner rendezvous. A harness supplies its instance here.
    Owner(local::LocalTarget),
    /// An explicitly named, authenticated node.
    Channel {
        /// The wallet network.
        network: shekyl_network::Network,
        /// The endpoint and operator-provided bundle.
        node: channel::RemoteNode,
        /// Account key file, or the account-wide default when unset.
        key_file: Option<PathBuf>,
    },
    /// The node this account runs on this computer, over its owner's leg
    /// ([`local::LocalTarget::this_computer`]). The network is all a wallet
    /// names: where this account's node and the machine's service keep
    /// their rendezvous is this platform's to say, never the wallet's.
    ThisComputer {
        /// The wallet's network: which node's rendezvous.
        network: shekyl_network::Network,
        /// Account key file used when the local node runs as a service.
        key_file: Option<PathBuf>,
    },
}

/// The target [`DaemonTarget::resolve`] produces. It names a door and carries
/// no call bound: [`Self::open`] takes the bound, so every door uses it.
pub enum ResolvedDaemon {
    /// An enrolled channel. The target is boxed because it holds the daemon's public bundle.
    Channel(Box<channel::ChannelTarget>),
    /// The owner's socket or pipe.
    Owner(local::LocalTarget),
}

impl std::fmt::Debug for DaemonTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Owner(target) => target.fmt(f),
            Self::Channel {
                network,
                node,
                key_file,
            } => f
                .debug_struct("Channel")
                .field("network", network)
                .field("node", node)
                .field("key_file", key_file)
                .finish(),
            Self::ThisComputer { network, key_file } => f
                .debug_struct("ThisComputer")
                .field("network", network)
                .field("key_file", key_file)
                .finish(),
        }
    }
}

/// Why a target did not resolve to a door.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveFault {
    /// The channel's own parts: the account key, the bundle, or a service
    /// record that cannot be used.
    Channel(channel::ChannelFault),
    /// This computer's node runs as a service and publishes no channel, so
    /// a wallet has no door to it: the fact [`local::LocalFault::Service`]
    /// says on the owner's leg, with the record's `view` as it names it.
    Service(Option<std::net::SocketAddr>),
    /// This computer's service could not be resolved: it serves no client
    /// yet, its presence could not be told, or its record cannot be read.
    /// No other door is tried.
    Local(local::LocalFault),
}

impl From<channel::ChannelFault> for ResolveFault {
    fn from(fault: channel::ChannelFault) -> Self {
        Self::Channel(fault)
    }
}

impl From<ResolveFault> for RpcError {
    fn from(fault: ResolveFault) -> Self {
        match fault {
            ResolveFault::Channel(fault) => fault.into(),
            ResolveFault::Service(view) => Self::Service(view),
            ResolveFault::Local(fault) => local::rpc_error(fault),
        }
    }
}

/// The enrolled channel for a local service, or `None` when the owner
/// rendezvous is the door.
///
/// This computer's service comes first (RT-16; RT-W14 §3.4): its presence
/// is checked, and a serving service's record is the door, whatever this
/// account's own rendezvous holds; the owner's rendezvous is the door only
/// when no service is there. The record's channel must be loopback. A
/// service that cannot be resolved is a refusal, so a caller cannot fall
/// through to another transport.
///
/// # Errors
///
/// [`ResolveFault::Service`] for a service that publishes no channel;
/// [`ResolveFault::Local`] for a service that serves no client yet, whose
/// presence could not be told, or whose record cannot be read; otherwise
/// [`ResolveFault::Channel`]: a channel that is not loopback, an unusable
/// bundle, or an account identity that needs enrollment.
pub fn service_channel(
    local: &local::LocalTarget,
    network: shekyl_network::Network,
    key_file: Option<&std::path::Path>,
) -> Result<Option<channel::ChannelTarget>, ResolveFault> {
    let Some((leg, bundle)) = service_leg(local)? else {
        return Ok(None);
    };
    Ok(Some(channel::account_target(
        network, leg, bundle, key_file,
    )?))
}

/// [`service_channel`] for a read that must leave nothing behind: the
/// account key is read, never created ([`channel::held_target`]).
///
/// # Errors
///
/// As [`service_channel`], except that a missing key is
/// [`Held::NoKey`].
pub fn service_channel_held(
    local: &local::LocalTarget,
    network: shekyl_network::Network,
    key_file: Option<&std::path::Path>,
) -> Result<Option<Held<channel::ChannelTarget>>, ResolveFault> {
    let Some((leg, bundle)) = service_leg(local)? else {
        return Ok(None);
    };
    Ok(Some(channel::held_target(network, leg, bundle, key_file)?))
}

/// A local service's channel leg and bundle, read from its record, or
/// `None` when the owner rendezvous is the door ([`service_channel`]). An
/// owner's call that meets the service reads it again through these same
/// checks ([`OwnerUntilService`]).
pub(crate) fn service_leg(
    local: &local::LocalTarget,
) -> Result<Option<(channel::Leg, StaticPublic)>, ResolveFault> {
    let record = match local.resolve(shekyl_rpc_rendezvous::PRESENCE_ANSWER_WITHIN) {
        local::ThisComputer::Owner => return Ok(None),
        local::ThisComputer::Service(local::ServiceNode::Serving(
            local::ServingRecord::Parsed(record),
        )) => record,
        local::ThisComputer::Service(service) => {
            return Err(ResolveFault::Local(
                service.owner_refusal(local.node_name()),
            ))
        }
    };
    let Some(service) = record.channel else {
        return Err(ResolveFault::Service(record.view));
    };
    // The record names an address and no proxy. The leg is what "this
    // computer" means, the same predicate a configured channel uses.
    let leg = channel::Leg::ip(service.address, None);
    if !leg.on_this_computer() {
        return Err(channel::ChannelFault::Local(
            "the service record must name a loopback channel".into(),
        )
        .into());
    }
    let bundle = channel::bundle_from_bytes(&service.bundle).ok_or_else(|| {
        channel::ChannelFault::Local("the local service published an invalid channel bundle".into())
    })?;
    Ok(Some((leg, bundle)))
}

/// A target read up to the account key: the owner's door, or a channel's
/// leg and bundle and the key file it is to use. [`DaemonTarget::resolve`]
/// and [`DaemonTarget::resolve_held`] differ only in how they take the key.
/// The bundle is boxed because it holds the daemon's ML-KEM key.
enum Door<'a> {
    Owner(local::LocalTarget),
    Channel {
        network: shekyl_network::Network,
        leg: channel::Leg,
        bundle: Box<StaticPublic>,
        key_file: Option<&'a std::path::Path>,
    },
}

impl DaemonTarget {
    /// Whether a wallet configured with this target reaches a node on this
    /// computer: the owner's door, or a channel whose
    /// [`channel::Leg::on_this_computer`] is set.
    #[must_use]
    pub fn on_this_computer(&self) -> bool {
        match self {
            Self::Owner(_) | Self::ThisComputer { .. } => true,
            Self::Channel { node, .. } => node.leg.on_this_computer(),
        }
    }

    /// Read this target once. A channel or a local service resolves here,
    /// before any dial. An owner socket does not. A channel's account key is
    /// created on first use: this is a wallet's resolve (D2).
    ///
    /// # Errors
    ///
    /// [`ResolveFault`]: the account key, the bundle, or the local service
    /// record; or a service that publishes no channel.
    pub fn resolve(&self) -> Result<ResolvedDaemon, ResolveFault> {
        Ok(match self.door()? {
            Door::Owner(target) => ResolvedDaemon::Owner(target),
            Door::Channel {
                network,
                leg,
                bundle,
                key_file,
            } => ResolvedDaemon::Channel(Box::new(channel::account_target(
                network, leg, *bundle, key_file,
            )?)),
        })
    }

    /// [`Self::resolve`] for a read that must leave nothing behind, a status
    /// check: a channel's account key is read, never created. No key is
    /// [`Held::NoKey`], with the path a key would be at.
    ///
    /// # Errors
    ///
    /// As [`Self::resolve`], except that a missing key is not one.
    pub fn resolve_held(&self) -> Result<Held<ResolvedDaemon>, ResolveFault> {
        Ok(match self.door()? {
            Door::Owner(target) => Held::Ready(ResolvedDaemon::Owner(target)),
            Door::Channel {
                network,
                leg,
                bundle,
                key_file,
            } => channel::held_target(network, leg, *bundle, key_file)?
                .map(|target| ResolvedDaemon::Channel(Box::new(target))),
        })
    }

    /// This target read up to the account key.
    fn door(&self) -> Result<Door<'_>, ResolveFault> {
        match self {
            Self::Channel {
                network,
                node,
                key_file,
            } => Ok(Door::Channel {
                network: *network,
                leg: node.leg.clone(),
                bundle: Box::new(node.bundle(*network)?),
                key_file: key_file.as_deref(),
            }),
            Self::ThisComputer { network, key_file } => {
                let local = local::LocalTarget::this_computer(*network);
                Ok(match service_leg(&local)? {
                    Some((leg, bundle)) => Door::Channel {
                        network: *network,
                        leg,
                        bundle: Box::new(bundle),
                        key_file: key_file.as_deref(),
                    },
                    None => Door::Owner(local),
                })
            }
            Self::Owner(target) => Ok(Door::Owner(target.clone())),
        }
    }

    /// This target's transport for a wallet session ([`ResolvedDaemon::open`]).
    /// Each call is bounded by `timeout`, or by [`local::CALL_WITHIN`] when
    /// `None`. The same bound reaches the owner socket and the enrolled
    /// channel.
    ///
    /// Nothing dials here. A node that is not running, a failed peer check,
    /// and a key the node has not enrolled are the first call's error, with
    /// that fault's own remedy.
    ///
    /// `runtime` is where a channel's connections live
    /// ([`ResolvedDaemon::open`]).
    ///
    /// # Errors
    ///
    /// A target that does not resolve: an unusable bundle or key, or a
    /// service record that cannot be read.
    pub fn connect(
        &self,
        runtime: &tokio::runtime::Handle,
        timeout: Option<Duration>,
    ) -> Result<DaemonTransport, RpcError> {
        let within = timeout.unwrap_or(local::CALL_WITHIN);
        Ok(match (self, self.resolve()?) {
            (Self::ThisComputer { network, key_file }, ResolvedDaemon::Owner(local)) => {
                DaemonTransport::OwnerUntilService(OwnerUntilService::new(
                    local,
                    *network,
                    key_file.clone(),
                    runtime,
                    within,
                ))
            }
            (_, resolved) => resolved.open(runtime, within),
        })
    }
}

/// "This computer" for a wallet session that opened when no service was
/// there (Rick, 2026-12-14): the owner's socket, until a call on it finds
/// this computer's service publishing a channel; then that channel, for the
/// rest of this transport's life.
///
/// The door is decided again only when the service's record appears, and
/// only by a call: never on a timer, and never after a failed peer check,
/// which stays a hard stop on the owner's leg as on every owner's client.
/// The record is read through the same checks a target's resolve runs
/// (`service_leg`), and a record that names no channel is the service's
/// refusal, latched as today. A record that fails a check, or an account
/// key the switch cannot use, is that call's fault, and a later call reads
/// the record again. Once on the channel, nothing reads the record again: a
/// fault on the channel, including a node that is not the one the record
/// named, is the fault it is on every channel. A node restarted under a
/// running wallet is reached again on the same channel, with no reopen.
///
/// Only [`DaemonTarget::ThisComputer`] opens one ([`DaemonTarget::connect`]).
/// A named owner's rendezvous ([`DaemonTarget::Owner`]) and a program's
/// kept client ([`LocalRpc::kept`]) stay on the owner's leg.
#[derive(Clone, Debug)]
pub struct OwnerUntilService {
    owner: LocalRpc,
    within: Duration,
    /// The longest reply a call reads, on the owner socket and on the
    /// channel alike; `None` reads the whole reply.
    reply_bound: Option<ReplyBound>,
    door: std::sync::Arc<ServiceDoor>,
}

/// The channel an [`OwnerUntilService`] and its clones switch to, once.
#[derive(Debug)]
struct ServiceDoor {
    network: shekyl_network::Network,
    key_file: Option<PathBuf>,
    runtime: tokio::runtime::Handle,
    /// The bound the channel opens under; a clone re-bounds its own posts.
    within: Duration,
    channel: std::sync::Mutex<Option<WalletChannel>>,
}

impl ServiceDoor {
    /// The channel, when the switch has been made.
    fn channel(&self) -> Option<WalletChannel> {
        self.slot().clone()
    }

    /// The service's channel: the one already switched to, or a new one to
    /// `leg` and `bundle`, kept for the transport's life. Two calls that
    /// both find the service build one channel: the slot is held across the
    /// key's read, which creates the key on first use as a wallet's resolve
    /// does. Blocking: the key is a file.
    fn open(
        &self,
        leg: channel::Leg,
        bundle: StaticPublic,
    ) -> Result<WalletChannel, channel::ChannelFault> {
        let mut slot = self.slot();
        if let Some(channel) = &*slot {
            return Ok(channel.clone());
        }
        let target = channel::account_target(self.network, leg, bundle, self.key_file.as_deref())?;
        let channel = WalletChannel::new(self.runtime.clone(), target, self.within);
        *slot = Some(channel.clone());
        Ok(channel)
    }

    fn slot(&self) -> std::sync::MutexGuard<'_, Option<WalletChannel>> {
        self.channel
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl OwnerUntilService {
    fn new(
        local: local::LocalTarget,
        network: shekyl_network::Network,
        key_file: Option<PathBuf>,
        runtime: &tokio::runtime::Handle,
        within: Duration,
    ) -> Self {
        Self {
            owner: LocalRpc::within(local, within),
            within,
            reply_bound: None,
            door: std::sync::Arc::new(ServiceDoor {
                network,
                key_file,
                runtime: runtime.clone(),
                within,
                channel: std::sync::Mutex::new(None),
            }),
        }
    }

    /// **A test's door.** The transport [`DaemonTarget::connect`] opens for
    /// "this computer", on a test's own rendezvous directory and service
    /// record ([`local::LocalTarget::test_override`]).
    #[cfg(any(test, feature = "test-override"))]
    #[must_use]
    pub fn for_test(
        local: local::LocalTarget,
        network: shekyl_network::Network,
        key_file: Option<PathBuf>,
        runtime: &tokio::runtime::Handle,
        within: Duration,
    ) -> DaemonTransport {
        DaemonTransport::OwnerUntilService(Self::new(local, network, key_file, runtime, within))
    }

    /// Whether the switch to the service's channel has been made. Tests pin
    /// that a door, once the channel, stays it.
    #[cfg(any(test, feature = "test-override"))]
    #[must_use]
    pub fn on_the_channel(&self) -> bool {
        self.door.channel().is_some()
    }

    /// This transport with each later call bounded by `within`: the same
    /// owner's latch and the same switch, so a clone switched by another
    /// clone's call is on the channel too.
    #[must_use]
    pub fn bounded(&self, within: Duration) -> Self {
        Self {
            owner: self.owner.bounded(within),
            within,
            reply_bound: self.reply_bound,
            door: std::sync::Arc::clone(&self.door),
        }
    }

    /// This transport with each later call reading no more than `bound` of
    /// the reply, on the owner socket and on the channel: the same latch
    /// and the same switch.
    #[must_use]
    pub(crate) fn reply_bounded(&self, bound: ReplyBound) -> Self {
        Self {
            owner: self.owner.reply_bounded(bound),
            within: self.within,
            reply_bound: Some(bound),
            door: std::sync::Arc::clone(&self.door),
        }
    }

    /// The door's channel under this transport's call and reply bounds.
    fn on(&self, channel: &WalletChannel) -> WalletChannel {
        let channel = channel.bounded(self.within);
        match self.reply_bound {
            Some(bound) => channel.reply_bounded(bound),
            None => channel,
        }
    }

    /// POST `body` on the door as it is now.
    pub(crate) async fn post(&self, body: Vec<u8>) -> Result<Vec<u8>, RpcError> {
        if let Some(channel) = self.door.channel() {
            return self.on(&channel).answer(body).await;
        }
        let (leg, bundle, body) = match self.owner.post_until_service(body).await {
            local::UntilService::Owner(ended) => return ended,
            local::UntilService::Found { leg, bundle, body } => (leg, bundle, body),
        };
        let door = std::sync::Arc::clone(&self.door);
        let channel = tokio::task::spawn_blocking(move || door.open(leg, *bundle))
            .await
            .map_err(|e| RpcError::InternalError(format!("the service's channel task: {e}")))?
            .map_err(RpcError::from)?;
        self.on(&channel).answer(body).await
    }
}

impl ResolvedDaemon {
    /// A wallet session's transport. `within` bounds every call on the owner
    /// socket and the channel.
    ///
    /// Nothing dials, on any transport: an enrolled channel admits its key on
    /// the first call ([`WalletChannel::new`]), as the owner socket dials on
    /// its. So a wallet is created, opened, and restored while its node is
    /// down, and a fault reaches the call that needed the node.
    ///
    /// A channel's connections live on `runtime` for as long as the
    /// transport is held ([`WalletChannel::new`]): the program's own
    /// runtime, never one made for a single call. The owner socket dials
    /// anew at each call and does not use it.
    #[must_use]
    pub fn open(self, runtime: &tokio::runtime::Handle, within: Duration) -> DaemonTransport {
        match self {
            Self::Channel(target) => {
                DaemonTransport::Channel(WalletChannel::new(runtime.clone(), *target, within))
            }
            Self::Owner(target) => Self::owner(target, within),
        }
    }

    /// The owner socket's transport, which holds no connection.
    fn owner(target: local::LocalTarget, within: Duration) -> DaemonTransport {
        DaemonTransport::ThisComputer(LocalRpc::within(target, within))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shekyl_network::Network;
    use shekyl_rpc_rendezvous::Instance;

    /// **A service that publishes no channel is said as the service it is**,
    /// not as an unreadable key or bundle: `service_channel` refuses it as
    /// [`ResolveFault::Service`], which every client says in the service's
    /// own words ([`RpcError::Service`], as the owner's leg says it). Red
    /// edit: refuse it as `ChannelFault::Local` again.
    ///
    /// **The service is the door whatever this account's rendezvous
    /// holds** (RT-W14 §3.4): this account's own rendezvous is there too,
    /// and the service still wins. Red edit: return the owner's door when
    /// its path exists, before `resolve`, as the wallet did.
    #[test]
    fn a_service_with_no_channel_is_the_service_s_refusal() {
        let owner = tempfile::tempdir().unwrap();
        let service = tempfile::tempdir().unwrap();
        let local = local::LocalTarget::test_override(
            Network::Regtest,
            &Instance::Default,
            Some(owner.path()),
            Some(service.path()),
        );
        std::fs::write(local.path().unwrap(), b"this account's rendezvous").unwrap();
        local
            .service_presence()
            .unwrap()
            .stand(Some(shekyl_rpc_rendezvous::StandIn::Serving));
        std::fs::write(
            shekyl_rpc_rendezvous::service_record_path(
                service.path(),
                &Network::Regtest.network_id(),
                &Instance::Default,
            ),
            shekyl_rpc_rendezvous::ServiceRecord {
                channel: None,
                view: None,
            }
            .bytes(),
        )
        .unwrap();
        let Err(fault) = service_channel(&local, Network::Regtest, None) else {
            panic!("a service with no channel is no door");
        };
        assert_eq!(fault, ResolveFault::Service(None));
        assert!(matches!(RpcError::from(fault), RpcError::Service(None)));
    }

    /// **A reply cut short of its `Content-Length` is refused on the
    /// owner's leg, and on the owner's leg of the door that becomes this
    /// computer's service**, read whole or under a bound, and not as a
    /// reply past its bound. Red edit: in `local::http_body`, return the
    /// body whatever its `Content-Length`.
    #[tokio::test]
    async fn a_reply_cut_short_is_refused_on_the_owner_s_leg() {
        use shekyl_rpc_client::Rpc;
        let node = crate::fake_owner::FakeOwner::serve(Network::Regtest, |_| {
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
              Content-Length: 100\r\nConnection: close\r\n\r\n{}"
                .to_vec()
        });
        // The stand-in names no service, so the door stays the owner's.
        let door = OwnerUntilService::for_test(
            node.target(),
            Network::Regtest,
            None,
            &tokio::runtime::Handle::current(),
            Duration::from_secs(5),
        );
        for (way, transport) in [("the owner's leg", node.transport()), ("the door", door)] {
            let whole = transport.post(b"{}".to_vec()).await;
            assert!(whole.is_err(), "{way}: {whole:?}");
            let bounded = transport
                .post_bounded(b"{}".to_vec(), ReplyBound::bytes(1024))
                .await;
            assert!(
                matches!(&bounded, Err(e) if !matches!(e, RpcError::ReplyPastBound(_))),
                "{way}, under a bound: {bounded:?}"
            );
        }
    }

    /// A wallet session opens while its node is down, on the channel as on
    /// the owner socket; the leg that does not answer is the first call's
    /// fault. Red edit: admit in [`ResolvedDaemon::open`], and a wallet with
    /// a channel endpoint can no longer be created or opened while its node
    /// is down.
    #[tokio::test]
    async fn a_session_opens_without_its_node() {
        use shekyl_rpc_channel::handshake::StaticKeypair;
        // A loopback port nothing listens on once the listener is dropped.
        let silent = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("a free loopback port");
        let target = channel::ChannelTarget::new(
            Network::Regtest,
            StaticKeypair::generate()
                .expect("a daemon key")
                .public()
                .clone(),
            StaticKeypair::generate().expect("a client key"),
            channel::Leg::ip(silent, None),
        );
        let within = Duration::from_secs(5);

        let runtime = tokio::runtime::Handle::current();
        let session = ResolvedDaemon::Channel(Box::new(target)).open(&runtime, within);
        let DaemonTransport::Channel(channel) = session else {
            panic!("an enrolled channel opens the channel");
        };
        let call = channel.post(b"{}".to_vec());
        assert!(
            call.await.is_err(),
            "the silent leg is the first call's fault"
        );
    }

    /// The caller's bound is the owner socket's bound. `None` is
    /// [`local::CALL_WITHIN`], the same default the channel uses.
    #[tokio::test]
    async fn the_owner_socket_opens_under_the_callers_bound() {
        let runtime = tokio::runtime::Handle::current();
        let dir = tempfile::tempdir().unwrap();
        let target = DaemonTarget::Owner(local::LocalTarget::test_override(
            Network::Regtest,
            &Instance::Default,
            Some(dir.path()),
            None,
        ));
        let asked = Duration::from_secs(10);
        let rpc = target.connect(&runtime, Some(asked)).expect("no dial");
        let DaemonTransport::ThisComputer(local) = rpc else {
            panic!("an owner target opens the owner socket");
        };
        assert_eq!(local.bound(), asked);

        let rpc = target.connect(&runtime, None).expect("no dial");
        let DaemonTransport::ThisComputer(local) = rpc else {
            panic!("an owner target opens the owner socket");
        };
        assert_eq!(local.bound(), local::CALL_WITHIN);
    }

    /// The owner's door is this computer. A channel is this computer only
    /// when its leg is. Red edit: decide the channel from the leg's display,
    /// and a proxied loopback is this computer.
    #[test]
    fn this_computer_is_the_owner_door_or_an_unproxied_loopback_leg() {
        let here = DaemonTarget::ThisComputer {
            network: Network::Regtest,
            key_file: None,
        };
        assert!(here.on_this_computer());

        let loopback: std::net::SocketAddr = "127.0.0.1:11029".parse().expect("an address");
        let proxy: std::net::SocketAddr = "127.0.0.1:9050".parse().expect("an address");
        let channel = |leg| DaemonTarget::Channel {
            network: Network::Regtest,
            node: channel::RemoteNode {
                leg,
                bundle_file: PathBuf::new(),
            },
            key_file: None,
        };
        assert!(channel(channel::Leg::ip(loopback, None)).on_this_computer());
        assert!(!channel(channel::Leg::ip(loopback, Some(proxy))).on_this_computer());
    }
}
