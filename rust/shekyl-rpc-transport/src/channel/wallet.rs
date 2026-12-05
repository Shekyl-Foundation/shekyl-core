// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The wallet's enrolled connection to its operator's node.

use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use shekyl_network::Network;
use shekyl_rpc_channel::handshake::StaticPublic;
use shekyl_rpc_grants::GrantSet;

use super::{
    load_or_create_client_key, read_bundle_file, BundleFileFault, ChannelFault, ChannelTarget,
    KeyOrigin, Leg, Pool,
};

/// The stem of the account key's file name. The network's name follows it,
/// so each network's enrollment is its own key (IG-Q108).
pub const KEY_FILE_STEM: &str = "rpc-client";

/// The account key's file inside the per-account root `root`:
/// `rpc-client-<network>.key`. One key per account per network, shared by
/// `shekyl-cli`, `shekyl-wallet-rpc` and the GUI wallet (Rick, 2026-11-23).
#[must_use]
pub fn key_file_in(root: &Path, network: Network) -> PathBuf {
    root.join(format!("{KEY_FILE_STEM}-{}.key", network.name()))
}

/// The account key used by all wallets and by the CLI's enrollment words
/// on `network`, when `rpc-key-file` is unset.
///
/// # Errors
///
/// The account has no home directory: `rpc-key-file` must be set.
pub fn default_key_file(network: Network) -> Result<PathBuf, String> {
    shekyl_os_account::per_account_root()
        .map(|root| key_file_in(&root, network))
        .ok_or_else(|| "set rpc-key-file: this account has no home directory".to_owned())
}

/// A daemon named by an endpoint and an operator-supplied bundle.
#[derive(Clone, Debug)]
pub struct RemoteNode {
    /// The dial route, independent of the wallet's persona Tor service.
    pub leg: Leg,
    /// The public bundle exported by the node operator.
    pub bundle_file: PathBuf,
}

impl RemoteNode {
    /// Read the pinned bundle without dialing or creating an identity.
    pub fn bundle(&self) -> Result<StaticPublic, ChannelFault> {
        let path = &self.bundle_file;
        read_bundle_file(path).map_err(|fault| match fault {
            BundleFileFault::Unreadable(e) => {
                ChannelFault::Local(format!("daemon-bundle-file {}: {e}", path.display()))
            }
            BundleFileFault::NotABundle => ChannelFault::Local(format!(
                "daemon-bundle-file {} is not a public bundle exported by shekyl-cli rpc bundle show",
                path.display()
            )),
        })
    }
}

/// Load the account identity or create it on first use. A newly created
/// identity stops here, before any network traffic.
pub fn account_target(
    network: Network,
    leg: Leg,
    bundle: StaticPublic,
    key_file: Option<&Path>,
) -> Result<ChannelTarget, ChannelFault> {
    let path = match key_file {
        Some(path) => path.to_owned(),
        None => default_key_file(network).map_err(ChannelFault::Local)?,
    };
    let key = match load_or_create_client_key(&path).map_err(ChannelFault::Local)? {
        (key, KeyOrigin::Read) => key,
        (key, KeyOrigin::Created) => {
            return Err(ChannelFault::NotEnrolled {
                fingerprint: *key.public().fingerprint().as_bytes(),
            })
        }
    };
    Ok(ChannelTarget::new(network.network_id(), bundle, key, leg))
}

/// An engine connection. A cancelled exchange drops its lent session:
/// unacknowledged submissions are never replayed by this transport.
///
/// Every clone shares one pool, which a program hands to all its readers
/// (a wallet's engine, its scanner, its status reads), so they stay inside
/// the node's sessions per key. The pool stops at a refusal of the key and
/// dials no more; [`Self::reopen`], the person's "connect again", moves
/// every clone to a new one.
#[derive(Clone)]
pub struct WalletChannel {
    /// The pool every clone uses now. Replaced whole by [`Self::reopen`]; a
    /// call holds the pool it started on until it ends. A `std` lock: it is
    /// held only to clone the `Arc` or to swap it, never across an await,
    /// so it never holds a runtime thread for longer than that.
    pool: Arc<RwLock<Arc<Pool>>>,
    within: Duration,
}

impl std::fmt::Debug for WalletChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalletChannel")
            .field("within", &self.within)
            .finish_non_exhaustive()
    }
}

impl WalletChannel {
    /// A pool that has not dialed: a wallet session's channel. The first
    /// [`Self::post`] admits the key. [`Self::admit`] admits before it
    /// returns, which is what a chain read uses so an unenrolled key fails
    /// as that read.
    pub fn new(target: ChannelTarget, within: Duration) -> Self {
        Self {
            pool: Arc::new(RwLock::new(Pool::new(target, GrantSet::ALL))),
            within,
        }
    }

    /// The pool every clone uses now. The lock is released at once: a call
    /// keeps the pool it was handed, so a reopen under it never moves a
    /// session lent by the old pool into the new one.
    fn pool(&self) -> Arc<Pool> {
        Arc::clone(&self.pool.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Connect again: every clone of this channel moves to a new pool to the
    /// same node, with the same key and request, which asks the node anew at
    /// its first call. A refusal the old pool met (not enrolled, revoked) is
    /// not carried, so an enrollment or a grant the operator has added since
    /// is taken up, and the grant is read again. Nothing calls this on its
    /// own: a refused key is retried only when the person asks.
    ///
    /// The old pool is asked nothing more. Its idle sessions close now; a
    /// call already on it ends there, and its session closes when the call
    /// does ([`Pool::retire`]). So the key stays inside the node's sessions
    /// per key, which the new pool's dials count against.
    pub fn reopen(&self) {
        let mut pool = self.pool.write().unwrap_or_else(PoisonError::into_inner);
        *pool = pool.retire();
    }

    /// Admit the key, then hold the pool. `within` bounds the admission and
    /// every later post. A deadline is [`ChannelFault::Budget`]. The kept
    /// session is parked for the next post, and the body of that post is
    /// not the admission.
    ///
    /// # Errors
    ///
    /// [`ChannelFault`], from the admission: not enrolled, not this node,
    /// not recognised, or the leg did not answer.
    pub async fn admit(target: ChannelTarget, within: Duration) -> Result<Self, ChannelFault> {
        let channel = Self::new(target, within);
        match tokio::time::timeout(within, channel.pool().open_kept()).await {
            Ok(Ok(_)) => Ok(channel),
            Ok(Err(fault)) => Err(fault),
            Err(_) => Err(ChannelFault::Budget),
        }
    }

    /// One engine POST in a session exclusively lent for this exchange.
    ///
    /// The pool's call bound is this channel's bound. A deadline is
    /// [`ChannelFault::Budget`]. A connection that ends under the call is
    /// rechecked for revocation, and the body is not sent again.
    pub async fn post(&self, route: &str, body: Vec<u8>) -> Result<Vec<u8>, ChannelFault> {
        self.pool().post(route, body, self.within).await
    }

    /// The key's ceiling and the grant the node gave, once a session has
    /// opened; `None` before. A refusal for a grant outside the ceiling
    /// names the grant (`grant`), and [`shekyl_rpc_client::ceiling_command`]
    /// spells the operator's command from this ceiling plus it.
    #[must_use]
    pub fn granted(&self) -> Option<(GrantSet, GrantSet)> {
        self.pool().granted()
    }

    /// The bound this channel was opened under.
    #[cfg(any(test, feature = "test-override"))]
    #[must_use]
    pub fn bound(&self) -> Duration {
        self.within
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each network's key is its own file, named by the network's row, so a
    /// testnet enrollment never stands in for a mainnet one.
    #[test]
    fn each_network_has_its_own_key_file() {
        let root = Path::new("root");
        let names: Vec<PathBuf> = Network::ALL
            .into_iter()
            .map(|network| key_file_in(root, network))
            .collect();
        assert_eq!(
            key_file_in(root, Network::Testnet),
            root.join("rpc-client-testnet.key")
        );
        for (i, a) in names.iter().enumerate() {
            for b in &names[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }
}
