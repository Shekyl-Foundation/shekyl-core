// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! "This computer"'s node, as the shell's daemon words and the enrollment
//! words reach it (`RPC_CHANNEL.md` RT-15; RT-W10 step 5): one resolver.
//!
//! 1. **This computer's service** (RT-16: "this computer" is the service
//!    when one runs): a service runs here when its machine-wide record is
//!    published (§7.1), which every account can read; the service's data
//!    home is private, so nothing inside it says whether one runs. Then the
//!    service's console leg, at its fixed name in the service's data
//!    directory, as the console key beside it (RT-O37). The record's place,
//!    the data home and the files' names are `shekyl-rpc-rendezvous`'s and
//!    `shekyl-daemon-config`'s, which the daemon uses too; none is restated
//!    here. A record that cannot be read, or a console key that is missing,
//!    unreadable or damaged, is a failure, and no other leg is tried.
//! 2. **This computer's daemon, run as this account:** the owner's leg
//!    (`LocalTarget`), whose failed peer check stays its own error.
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
use shekyl_rpc_transport::local::{LocalFault, LocalTarget, CALL_WITHIN};
use shekyl_rpc_transport::JsonRpcError;
use shekyl_wallet_rpc::Network;

/// §4.5's console-key failure, in its words.
pub(crate) const CONSOLE_KEY_FAILURE: &str =
    "This command needs the node's console key, which is missing \
     or cannot be read. Run it as an administrator; if the key is lost, stop the node and reset it \
     with shekyld --rpc-console-key-reset.";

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

impl NodeLeg {
    /// This computer's node: its service's console leg when a service runs
    /// here, otherwise the owner's leg of the daemon this account runs.
    ///
    /// # Errors
    ///
    /// §4.5's console-key failure, or the channel to the console leg.
    pub(crate) fn this_computer(network: Network, request: GrantSet) -> Result<Self, String> {
        if let Some(leg) = service_console(network, request)? {
            return Ok(leg);
        }
        Ok(Self::Owner(LocalTarget::this_computer(network)))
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
/// runs here: its record, read at `record`, is published. The service's
/// data directory is under `root`, the service's data home, which is
/// private: nothing in it is read to learn whether a service runs, so an
/// installed package with no service running leaves the owner's leg.
///
/// # Errors
///
/// A record that cannot be read (a denied read is not an absent service),
/// or a service with no data home on this platform, which is §4.5's
/// console-key failure. Either way no other leg is tried.
fn service_dir(
    record: Option<&shekyl_rpc_rendezvous::ServiceRecordAt>,
    root: Option<PathBuf>,
    network: Network,
) -> Result<Option<PathBuf>, String> {
    let Some(record) = record else {
        return Ok(None);
    };
    match record.read() {
        Ok(None) => Ok(None),
        Ok(Some(_)) => root
            .map(|root| Some(paths::data_dir_default(&root, network)))
            .ok_or_else(|| CONSOLE_KEY_FAILURE.to_owned()),
        Err(error) => Err(format!("service record {record}: {error}")),
    }
}

/// This computer's service's console leg, when a service runs here.
fn service_console(network: Network, request: GrantSet) -> Result<Option<NodeLeg>, String> {
    let record = shekyl_rpc_rendezvous::service_record_at(
        &network.network_id(),
        &shekyl_rpc_rendezvous::Instance::Default,
    );
    let platform = shekyl_process::platform::current();
    let root = paths::root(&platform, RunMode::Service, "rpc").ok();
    let Some(dir) = service_dir(record.as_ref(), root, network)? else {
        return Ok(None);
    };
    // A service runs here: from now on, no other leg (§4.5).
    console_leg(&dir, network, request).map(Some)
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
    let console = read_console_key(&dir.join(shekyl_rpc_rendezvous::CONSOLE_KEY_FILE))?;
    let daemon = read_console_bytes(&dir.join(shekyl_rpc_rendezvous::CHANNEL_BUNDLE_FILE))
        .ok()
        .and_then(|bytes| bundle_from_bytes(&bytes))
        .ok_or_else(|| CONSOLE_KEY_FAILURE.to_owned())?;
    let leg = console_leg_of(&shekyl_rpc_rendezvous::console_leg_place(dir))?;
    let target = ChannelTarget::new(network.network_id(), daemon, console, leg);
    ChannelDaemon::connect(&target, request, CALL_WITHIN)
        .map(NodeLeg::Channel)
        .map_err(|fault| fault.to_string())
}

#[cfg(unix)]
#[allow(
    clippy::unnecessary_wraps,
    reason = "one signature with Windows, whose pipe's name is read from a file"
)]
fn console_leg_of(place: &Path) -> Result<Leg, String> {
    Ok(Leg::Socket(place.to_path_buf()))
}

#[cfg(windows)]
fn console_leg_of(place: &Path) -> Result<Leg, String> {
    let name = read_console_bytes(place)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes.to_vec()).ok())
        .ok_or_else(|| CONSOLE_KEY_FAILURE.to_owned())?;
    Ok(Leg::Pipe(name))
}

/// A service's console file: the owning account, or an administrator of
/// this machine. Anything else, including a file another account can read,
/// is the console-key failure. The bytes are wiped on drop.
fn read_console_bytes(path: &Path) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    shekyl_os_account::private_file::read_console(path)
        .ok()
        .flatten()
        .ok_or_else(|| CONSOLE_KEY_FAILURE.to_owned())
}

/// The console key, read as [`read_console_bytes`].
fn read_console_key(path: &Path) -> Result<shekyl_rpc_channel::handshake::StaticKeypair, String> {
    let bytes = read_console_bytes(path)?;
    shekyl_rpc_channel::handshake::StaticKeypair::from_key_file(&bytes)
        .map_err(|_| CONSOLE_KEY_FAILURE.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether a service runs is its public record's answer, never the
    /// private data home's: with no record, a home this account cannot
    /// enter leaves the owner's leg (an installed package, no service); with
    /// one, the home is the service's and its unreadable key is the
    /// console-key failure; a record this account cannot read is a failure,
    /// not "no service". Red edit: decide on the console leg's place under
    /// `root` (`symlink_metadata`, not-found alone meaning no service), and
    /// the first case is the console-key failure.
    #[test]
    fn the_public_record_says_whether_a_service_runs() {
        let network = Network::Testnet;
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join("shekyl");
        std::fs::create_dir(&root).unwrap();

        assert_eq!(service_dir(None, Some(root.clone()), network), Ok(None));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if shekyl_os_account::effective_uid() == 0 {
                return;
            }
            use shekyl_rpc_rendezvous::{Instance, ServiceRecordAt};

            let rendezvous = tempfile::tempdir().unwrap();
            let record =
                ServiceRecordAt::file(rendezvous.path(), &network.network_id(), &Instance::Default);
            let ServiceRecordAt::File(record_file) = &record;
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o000)).unwrap();
            let no_service = service_dir(Some(&record), Some(root.clone()), network);
            std::fs::write(record_file, b"record").unwrap();
            let service = service_dir(Some(&record), Some(root.clone()), network);
            let key = read_console_key(
                &paths::data_dir_default(&root, network)
                    .join(shekyl_rpc_rendezvous::CONSOLE_KEY_FILE),
            );
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(no_service, Ok(None));
            assert_eq!(service, Ok(Some(paths::data_dir_default(&root, network))));
            assert_eq!(key.err().as_deref(), Some(CONSOLE_KEY_FAILURE));

            std::fs::set_permissions(rendezvous.path(), std::fs::Permissions::from_mode(0o000))
                .unwrap();
            let unreadable = service_dir(Some(&record), Some(root.clone()), network);
            std::fs::set_permissions(rendezvous.path(), std::fs::Permissions::from_mode(0o755))
                .unwrap();
            let unreadable = unreadable.expect_err("a denied record is not an absent service");
            assert!(unreadable.starts_with("service record "), "{unreadable}");
        }
    }
}
