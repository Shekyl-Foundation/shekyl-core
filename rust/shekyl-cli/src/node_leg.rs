// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! "This computer"'s node, as the shell's daemon words and the enrollment
//! words reach it (`RPC_CHANNEL.md` RT-15; RT-W10 step 5): one resolver.
//!
//! 1. **This computer's service** (RT-16: "this computer" is the service
//!    when one runs; RT-W14 §3.4): the one order every client resolves
//!    "this computer" in, `LocalTarget::resolve`'s, which the wallet's
//!    resolver reads too: the service's presence, then its machine-wide
//!    record (§7.1), read only once the service serves. The service's data
//!    home is private, so nothing inside it says whether one runs. Then the
//!    service's console leg, at its fixed name in the service's data
//!    directory, as the console key beside it (RT-O37). The data home and
//!    the files' names are `shekyl-rpc-rendezvous`'s and
//!    `shekyl-daemon-config`'s, which the daemon uses too; none is restated
//!    here. A service that serves no client yet, a presence that cannot be
//!    told, a record that cannot be read, or a console key that is
//!    missing, unreadable or damaged, is a failure, and no other leg is
//!    tried.
//! 2. **This computer's daemon, run as this account,** only when no
//!    service is there: the owner's leg (`LocalTarget`), whose failed peer
//!    check stays its own error.
//!
//! A node on another host is not this module's: the enrollment words reach
//! one over the channel, and the daemon words over a named address.

use std::path::{Path, PathBuf};

use shekyl_daemon_config::{paths, RunMode};
use shekyl_rpc_client::RpcMethod;
use shekyl_rpc_grants::GrantSet;
use shekyl_rpc_transport::channel::{
    bundle_from_bytes, ChannelDaemon, ChannelFault, ChannelTarget, Leg,
};
use shekyl_rpc_transport::local::{
    LocalFault, LocalTarget, ServiceNode, ServingRecord, ThisComputer, CALL_WITHIN,
};
use shekyl_rpc_transport::JsonRpcError;
use shekyl_wallet_rpc::Network;

/// §4.5's console-key failure, in its words, on `network`: the reset is
/// the daemon's owner's line, with the words that say to stop the service
/// first and which account runs it.
pub(crate) fn console_key_failure(network: Network) -> String {
    format!(
        "This command needs the node's console key, which is missing or cannot be read. Run it \
         as an administrator; if the key is lost, {}.",
        shekyl_daemon_config::command::console_key_reset(network)
    )
}

/// The leg a word runs on.
pub(crate) enum NodeLeg {
    /// The owner's leg of a daemon this account runs.
    Owner(LocalTarget),
    /// The channel: a node on another host, or a service's console leg.
    Channel(ChannelDaemon),
}

/// Why a call on a [`NodeLeg`] did not return its reply, each leg's own
/// failure kept: the owner's leg's failed peer check is a security failure
/// a caller reports as one.
#[derive(Debug)]
pub(crate) enum LegError {
    /// The owner's leg.
    Owner(JsonRpcError<LocalFault>),
    /// The channel.
    Channel(JsonRpcError<ChannelFault>),
}

impl std::fmt::Display for LegError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Owner(error) => error.fmt(f),
            Self::Channel(error) => error.fmt(f),
        }
    }
}

impl LegError {
    /// The method's refusal code, when the node refused the call.
    pub(crate) fn refusal_code(&self) -> Option<&str> {
        match self {
            Self::Owner(JsonRpcError::Refusal(refusal))
            | Self::Channel(JsonRpcError::Refusal(refusal)) => Some(&refusal.diagnostic.code),
            Self::Owner(_) | Self::Channel(_) => None,
        }
    }
}

impl NodeLeg {
    /// This computer's node: its service's console leg when a service runs
    /// here, otherwise the owner's leg of the daemon this account runs.
    ///
    /// # Errors
    ///
    /// §4.5's console-key failure, or the channel to the console leg.
    pub(crate) fn this_computer(network: Network, request: GrantSet) -> Result<Self, String> {
        let owner = LocalTarget::this_computer(network);
        let platform = shekyl_process::platform::current();
        let root = paths::root(&platform, RunMode::Service, "rpc").ok();
        match service_dir(&owner, root, network)? {
            // A service runs here: from now on, no other leg (§4.5).
            Some(dir) => console_leg(&dir, network, request),
            None => Ok(Self::Owner(owner)),
        }
    }

    /// One call of method `M`.
    ///
    /// # Errors
    ///
    /// [`LegError`].
    pub(crate) fn call<M: RpcMethod>(&self, request: &M::Request) -> Result<M::Reply, LegError> {
        match self {
            Self::Owner(target) => target
                .call::<M>(request, CALL_WITHIN)
                .map_err(LegError::Owner),
            Self::Channel(channel) => channel.call::<M>(request).map_err(LegError::Channel),
        }
    }

    /// One call of method `M`, a failure as the text the person reads.
    ///
    /// # Errors
    ///
    /// [`LegError`]'s text.
    pub(crate) fn call_text<M: RpcMethod>(&self, request: &M::Request) -> Result<M::Reply, String> {
        self.call::<M>(request).map_err(|error| error.to_string())
    }
}

/// The data directory of this computer's service for `network`, when one
/// serves here (`LocalTarget::resolve`, the order every client reads):
/// `None` when none is there, so `target`'s owner's leg is the door. The
/// service's data directory is under `root`, the service's data home,
/// which is private: nothing in it is read to learn whether a service
/// runs, so an installed package with no service running leaves the
/// owner's leg.
///
/// # Errors
///
/// The service's own failure in its words (it serves no client now, it
/// cannot be confirmed now, its check found something wrong at its place,
/// or its record cannot be read), or a service
/// with no data home on this platform, which is §4.5's console-key failure.
/// Either way no other leg is tried.
fn service_dir(
    target: &LocalTarget,
    root: Option<PathBuf>,
    network: Network,
) -> Result<Option<PathBuf>, String> {
    match target.resolve(shekyl_rpc_rendezvous::PRESENCE_ANSWER_WITHIN) {
        ThisComputer::Owner => Ok(None),
        // Serving, or running with its channel off: the console leg is in
        // its data directory either way, and needs no record.
        ThisComputer::Service(ServiceNode::Serving(
            ServingRecord::Parsed(_) | ServingRecord::ChannelOff,
        )) => root
            .map(|root| Some(paths::data_dir_default(&root, network)))
            .ok_or_else(|| console_key_failure(network)),
        ThisComputer::Service(service) => {
            Err(service.owner_refusal(target.node_name()).to_string())
        }
    }
}

/// The console leg of the service whose data directory is `dir`, as the
/// console key beside it. No other leg is tried: an install enrolls on the
/// service it has just started, or not at all.
///
/// # Errors
///
/// §4.5's console-key failure, or the channel to the console leg.
pub(crate) fn console_leg(
    dir: &Path,
    network: Network,
    request: GrantSet,
) -> Result<NodeLeg, String> {
    let console = read_console_key(&dir.join(shekyl_rpc_rendezvous::CONSOLE_KEY_FILE), network)?;
    let daemon = read_console_bytes(
        &dir.join(shekyl_rpc_rendezvous::CHANNEL_BUNDLE_FILE),
        network,
    )
    .ok()
    .and_then(|bytes| bundle_from_bytes(&bytes))
    .ok_or_else(|| console_key_failure(network))?;
    let leg = console_leg_of(&shekyl_rpc_rendezvous::console_leg_place(dir), network)?;
    let target = ChannelTarget::new(network, daemon, console, leg);
    ChannelDaemon::connect(&target, request, CALL_WITHIN)
        .map(NodeLeg::Channel)
        .map_err(|fault| fault.to_string())
}

#[cfg(unix)]
#[allow(
    clippy::unnecessary_wraps,
    reason = "one signature with Windows, whose pipe's name is read from a file"
)]
fn console_leg_of(place: &Path, _network: Network) -> Result<Leg, String> {
    Ok(Leg::Socket(place.to_path_buf()))
}

#[cfg(windows)]
fn console_leg_of(place: &Path, network: Network) -> Result<Leg, String> {
    let name = read_console_bytes(place, network)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes.to_vec()).ok())
        .ok_or_else(|| console_key_failure(network))?;
    Ok(Leg::Pipe(name))
}

/// A service's console file: the owning account, or an administrator of
/// this machine. Anything else, including a file another account can read,
/// is the console-key failure. The bytes are wiped on drop.
fn read_console_bytes(
    path: &Path,
    network: Network,
) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    shekyl_os_account::private_file::read_console(path)
        .ok()
        .flatten()
        .ok_or_else(|| console_key_failure(network))
}

/// The console key, read as [`read_console_bytes`].
fn read_console_key(
    path: &Path,
    network: Network,
) -> Result<shekyl_rpc_channel::handshake::StaticKeypair, String> {
    let bytes = read_console_bytes(path, network)?;
    shekyl_rpc_channel::handshake::StaticKeypair::from_key_file(&bytes)
        .map_err(|_| console_key_failure(network))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether a service runs is the shared order's answer (presence, then
    /// the public record), never the private data home's: with no service,
    /// a home this account cannot enter leaves the owner's leg (an
    /// installed package, no service); with a serving one, the home is the
    /// service's and its unreadable key is the console-key failure; a
    /// service that serves no client yet, or whose record this account
    /// cannot read, is a failure, not "no service". Red edit: decide on
    /// the console leg's place under `root` (`symlink_metadata`, not-found
    /// alone meaning no service), and the first case is the console-key
    /// failure.
    #[test]
    fn the_shared_order_says_whether_a_service_runs() {
        use shekyl_rpc_rendezvous::{Held, Instance, StandIn};

        let network = Network::Testnet;
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join("shekyl");
        std::fs::create_dir(&root).unwrap();
        let owner = tempfile::tempdir().unwrap();
        let rendezvous = tempfile::tempdir().unwrap();
        let target = LocalTarget::test_override(
            network,
            &Instance::Default,
            Some(owner.path()),
            Some(rendezvous.path()),
        );
        let presence = target.service_presence().unwrap();
        let record_file = shekyl_rpc_rendezvous::service_record_path(
            rendezvous.path(),
            &network.network_id(),
            &Instance::Default,
        );
        std::fs::write(
            &record_file,
            shekyl_rpc_rendezvous::ServiceRecord {
                channel: None,
                view: None,
            }
            .bytes(),
        )
        .unwrap();

        // A record and no presence: what a crash leaves, not a service.
        assert_eq!(service_dir(&target, Some(root.clone()), network), Ok(None));

        presence.stand(Some(StandIn::Held(Held::Starting)));
        let starting = service_dir(&target, Some(root.clone()), network)
            .expect_err("a starting service is no leg, and no other leg is tried");
        assert!(starting.contains("is starting"), "{starting}");

        presence.stand(Some(StandIn::Serving));
        assert_eq!(
            service_dir(&target, Some(root.clone()), network),
            Ok(Some(paths::data_dir_default(&root, network)))
        );
        assert_eq!(
            service_dir(&target, None, network).err(),
            Some(console_key_failure(network))
        );

        std::fs::remove_file(&record_file).unwrap();
        std::fs::create_dir(&record_file).unwrap();
        let unreadable = service_dir(&target, Some(root.clone()), network)
            .expect_err("a record that cannot be read is not an absent service");
        assert!(unreadable.contains("cannot be read"), "{unreadable}");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if shekyl_os_account::effective_uid() == 0 {
                return;
            }
            presence.stand(None);
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o000)).unwrap();
            let no_service = service_dir(&target, Some(root.clone()), network);
            let key = read_console_key(
                &paths::data_dir_default(&root, network)
                    .join(shekyl_rpc_rendezvous::CONSOLE_KEY_FILE),
                network,
            );
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(no_service, Ok(None));
            assert_eq!(key.err(), Some(console_key_failure(network)));
        }
    }
}
