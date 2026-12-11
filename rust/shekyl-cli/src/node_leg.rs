// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! "This computer"'s node, as the shell's daemon words and the enrollment
//! words reach it (`RPC_CHANNEL.md` RT-15; RT-W10 step 5): one resolver.
//!
//! 1. **This computer's service** (RT-16: "this computer" is the service
//!    when one runs): a service runs here when its machine-wide record is
//!    published (§7.1), which every account can read. The record names the
//!    service's data directory, the default one or the one its `data-dir`
//!    gave, and the service's console leg and console key are there
//!    (RT-O37); the service's data home is private, so nothing inside it is
//!    read to learn whether a service runs, and the CLI derives no path of
//!    its own. The record's place and form and the files' names are
//!    `shekyl-rpc-rendezvous`'s, which the daemon uses too. A record that
//!    cannot be read or is not one, or a console key that is missing,
//!    unreadable or damaged, is a failure, and no other leg is tried.
//! 2. **This computer's daemon, run as this account:** the owner's leg
//!    (`LocalTarget`), whose failed peer check stays its own error.
//!
//! A node on another host is not this module's: the enrollment words reach
//! one over the channel, and the daemon words over a named address.

use std::path::{Path, PathBuf};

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

/// The data directory of this computer's service, when one runs here: the
/// console directory its record, read at `record`, names. Nothing in the
/// service's private data home is read to learn whether a service runs, so
/// an installed package with no service running leaves the owner's leg.
///
/// # Errors
///
/// A record that cannot be read (a denied read is not an absent service),
/// or bytes that are not a service record. Either way no other leg is
/// tried.
fn service_dir(
    record: Option<&shekyl_rpc_rendezvous::ServiceRecordAt>,
) -> Result<Option<PathBuf>, String> {
    let Some(record) = record else {
        return Ok(None);
    };
    match record.read() {
        Ok(None) => Ok(None),
        Ok(Some(bytes)) => shekyl_rpc_rendezvous::ServiceRecord::parse(&bytes)
            .map(|service| Some(service.console_dir))
            .ok_or_else(|| format!("invalid service record at {record}")),
        Err(error) => Err(format!("service record {record}: {error}")),
    }
}

/// This computer's service's console leg, when a service runs here.
fn service_console(network: Network, request: GrantSet) -> Result<Option<NodeLeg>, String> {
    let record = shekyl_rpc_rendezvous::service_record_at(
        &network.network_id(),
        &shekyl_rpc_rendezvous::Instance::Default,
    );
    let Some(dir) = service_dir(record.as_ref())? else {
        return Ok(None);
    };
    // A service runs here: from now on, no other leg (§4.5).
    let console = read_console_key(&dir.join(shekyl_rpc_rendezvous::CONSOLE_KEY_FILE))?;
    let daemon = read_console_bytes(&dir.join(shekyl_rpc_rendezvous::CHANNEL_BUNDLE_FILE))
        .ok()
        .and_then(|bytes| bundle_from_bytes(&bytes))
        .ok_or_else(|| CONSOLE_KEY_FAILURE.to_owned())?;
    let leg = console_leg_of(&shekyl_rpc_rendezvous::console_leg_place(&dir))?;
    let target = ChannelTarget::new(network.network_id(), daemon, console, leg);
    ChannelDaemon::connect(&target, request, CALL_WITHIN)
        .map(|channel| Some(NodeLeg::Channel(channel)))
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

    /// Whether a service runs is its public record's answer, and where its
    /// console is the record's too: with no record, the owner's leg (an
    /// installed package, no service); with one, the directory it names,
    /// wherever `data-dir` put it, and an unreadable key there is the
    /// console-key failure; a record that is not one, or that this account
    /// cannot read, is a failure, not "no service". Red edit: answer the
    /// service root's default data directory instead of the record's, and
    /// the explicit directory below is missed.
    #[test]
    fn the_public_record_says_whether_a_service_runs_and_where() {
        use shekyl_rpc_rendezvous::{Instance, ServiceRecord, ServiceRecordAt};

        assert_eq!(service_dir(None), Ok(None));

        let network = Network::Testnet;
        let rendezvous = tempfile::tempdir().unwrap();
        let record_file = shekyl_rpc_rendezvous::service_record_path(
            rendezvous.path(),
            &network.network_id(),
            &Instance::Default,
        );
        let record = ServiceRecordAt::File(record_file.clone());
        assert_eq!(service_dir(Some(&record)), Ok(None));

        let elsewhere = tempfile::tempdir().unwrap();
        let explicit = elsewhere.path().join("chosen-data-dir");
        std::fs::write(
            &record_file,
            ServiceRecord {
                console_dir: explicit.clone(),
                channel: None,
                view: None,
            }
            .bytes(),
        )
        .unwrap();
        assert_eq!(service_dir(Some(&record)), Ok(Some(explicit.clone())));
        assert_eq!(
            read_console_key(&explicit.join(shekyl_rpc_rendezvous::CONSOLE_KEY_FILE))
                .err()
                .as_deref(),
            Some(CONSOLE_KEY_FAILURE)
        );

        std::fs::write(&record_file, b"shekyl-service-rendezvous 2\n").unwrap();
        let stale = service_dir(Some(&record)).expect_err("an old record is not a service's");
        assert!(stale.starts_with("invalid service record at "), "{stale}");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if shekyl_os_account::effective_uid() == 0 {
                return;
            }
            std::fs::set_permissions(rendezvous.path(), std::fs::Permissions::from_mode(0o000))
                .unwrap();
            let unreadable = service_dir(Some(&record));
            std::fs::set_permissions(rendezvous.path(), std::fs::Permissions::from_mode(0o755))
                .unwrap();
            let unreadable = unreadable.expect_err("a denied record is not an absent service");
            assert!(unreadable.starts_with("service record "), "{unreadable}");
        }
    }
}
