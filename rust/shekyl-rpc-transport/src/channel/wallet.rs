// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The wallet's enrolled connection to its operator's node.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use shekyl_network::Network;
use shekyl_rpc_channel::handshake::StaticPublic;
use shekyl_rpc_grants::GrantSet;
use shekyl_rpc_types::operator::Command;

use crate::{ReplyBound, RpcError};

use super::{
    load_or_create_client_key, read_bundle_file, read_client_key, BundleFileFault, ChannelFault,
    ChannelTarget, KeyOrigin, Leg, Pool,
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
    /// `network` is the node's, named in the command a refusal prints.
    pub fn bundle(&self, network: Network) -> Result<StaticPublic, ChannelFault> {
        let path = &self.bundle_file;
        read_bundle_file(path).map_err(|fault| match fault {
            BundleFileFault::Unreadable(e) => {
                ChannelFault::Local(format!("daemon-bundle-file {}: {e}", path.display()))
            }
            BundleFileFault::NotABundle => ChannelFault::Local(format!(
                "daemon-bundle-file {} is not a public bundle exported by {}",
                path.display(),
                Command::BundleShow.invocation(network)
            )),
        })
    }
}

/// Load the account identity or create it on first use. A newly created
/// identity stops here, before any network traffic.
///
/// Only a wallet's first remote use creates the key (D2). A read that
/// must leave nothing behind, a status check or an enrollment word, takes
/// [`held_target`].
pub fn account_target(
    network: Network,
    leg: Leg,
    bundle: StaticPublic,
    key_file: Option<&Path>,
) -> Result<ChannelTarget, ChannelFault> {
    let path = key_path(network, key_file)?;
    let key = match load_or_create_client_key(&path).map_err(ChannelFault::Local)? {
        (key, KeyOrigin::Read) => key,
        (key, KeyOrigin::Created) => {
            return Err(ChannelFault::NotEnrolled {
                network,
                fingerprint: *key.public().fingerprint().as_bytes(),
            })
        }
    };
    Ok(ChannelTarget::new(network, bundle, key, leg))
}

/// What a read that creates no key finds: the thing it was asked for, or
/// the path where this account holds no key.
#[derive(Debug)]
pub enum Held<T> {
    /// The key is there.
    Ready(T),
    /// No key is at this path, and the read made none.
    NoKey(PathBuf),
}

impl<T> Held<T> {
    /// The ready value through `f`; the missing key's path as it was.
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> Held<U> {
        match self {
            Self::Ready(value) => Held::Ready(f(value)),
            Self::NoKey(path) => Held::NoKey(path),
        }
    }
}

/// The account identity as it is, never created: [`account_target`] for a
/// read that must leave nothing behind.
///
/// # Errors
///
/// A key that cannot be read or is damaged, and an account with no home
/// when `key_file` is unset. No key at the path is [`Held::NoKey`], not an
/// error.
pub fn held_target(
    network: Network,
    leg: Leg,
    bundle: StaticPublic,
    key_file: Option<&Path>,
) -> Result<Held<ChannelTarget>, ChannelFault> {
    let path = key_path(network, key_file)?;
    Ok(match read_client_key(&path).map_err(ChannelFault::Local)? {
        Some(key) => Held::Ready(ChannelTarget::new(network, bundle, key, leg)),
        None => Held::NoKey(path),
    })
}

/// The account key's file: `key_file` as given, or the per-account default.
fn key_path(network: Network, key_file: Option<&Path>) -> Result<PathBuf, ChannelFault> {
    match key_file {
        Some(path) => Ok(path.to_owned()),
        None => default_key_file(network).map_err(ChannelFault::Local),
    }
}

/// An engine connection. A cancelled exchange drops its lent session:
/// unacknowledged submissions are never replayed by this transport.
///
/// Every clone shares one pool, which a program hands to all its readers
/// (a wallet's engine, its scanner, its status reads), so they stay inside
/// the node's sessions per key. The pool stops at a refusal of the key and
/// dials no more; [`Self::reopen`], the person's "connect again", renews it
/// for every clone at once.
#[derive(Clone)]
pub struct WalletChannel {
    /// The pool every clone shares, renewed in place by [`Self::reopen`].
    pool: Arc<Pool>,
    within: Duration,
    /// The longest reply a call on this clone reads ([`Self::reply_bounded`]);
    /// `None` reads the whole reply.
    reply_bound: Option<ReplyBound>,
}

impl std::fmt::Debug for WalletChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalletChannel")
            .field("within", &self.within)
            .field("reply_bound", &self.reply_bound)
            .finish_non_exhaustive()
    }
}

impl WalletChannel {
    /// A pool on `runtime` that has not dialed: a wallet session's
    /// channel. Its connections live on `runtime` ([`Pool::new`]), so the
    /// channel is good for as long as that runtime runs: the program's
    /// own, never one made for a single call. The first [`Self::post`]
    /// admits the key.
    pub fn new(runtime: tokio::runtime::Handle, target: ChannelTarget, within: Duration) -> Self {
        Self {
            pool: Pool::new(runtime, target, GrantSet::ALL),
            within,
            reply_bound: None,
        }
    }

    /// Connect again: the pool every clone shares is renewed
    /// ([`Pool::renew`]), so it asks the node anew at its next call. A
    /// refusal it met (not enrolled, revoked) is not carried, so an
    /// enrollment or a grant the operator has added since is taken up, and
    /// the grant is read again. Nothing calls this on its own: a refused
    /// key is retried only when the person asks.
    ///
    /// No session opened under the old grant is lent again: a call already
    /// on the pool ends on the session it was lent, and each old session is
    /// replaced by the next lend that would take it, which closes it before
    /// dialing. So the pool stays inside the node's sessions per key
    /// throughout.
    pub fn reopen(&self) {
        self.pool.renew();
    }

    /// This channel with each later post bounded by `within`: the same
    /// pool, so a read that needs another bound than the wallet's calls
    /// still shares the key's sessions, its renewals and its stop.
    #[must_use]
    pub fn bounded(&self, within: Duration) -> Self {
        Self {
            within,
            ..self.clone()
        }
    }

    /// This channel with each later call through [`crate::DaemonTransport`]
    /// reading no more than `bound` of the reply: the same pool. A reply
    /// past it is refused before the rest is read, and the session that
    /// carried it is dropped ([`Pool::post_within`]).
    #[must_use]
    pub(crate) fn reply_bounded(&self, bound: ReplyBound) -> Self {
        Self {
            reply_bound: Some(bound),
            ..self.clone()
        }
    }

    /// One engine POST in a session exclusively lent for this exchange.
    ///
    /// The pool's call bound is this channel's bound. A deadline is
    /// [`ChannelFault::Budget`]. A connection that ends under the call is
    /// rechecked for revocation, and the body is not sent again.
    ///
    /// The reply is read whole. A call through [`crate::DaemonTransport`]
    /// reads no more than this clone's [`Self::reply_bounded`].
    pub async fn post(&self, body: Vec<u8>) -> Result<Vec<u8>, ChannelFault> {
        self.pool.post(body, self.within).await
    }

    /// [`Self::post`] read no further than this clone's reply bound, as
    /// the transport's answer: a reply past the bound is
    /// [`ReplyBound::exceeded`].
    pub(crate) async fn answer(&self, body: Vec<u8>) -> Result<Vec<u8>, RpcError> {
        self.pool
            .post_within(body, self.within, self.reply_bound)
            .await
            .map_err(RpcError::from)?
            .answer()
    }

    /// The key's ceiling and the grant the node gave, once a session has
    /// opened; `None` before. A refusal for a grant outside the ceiling
    /// names the grant (`grant`), and the operator's
    /// [`Command::ClientSet`] is this ceiling plus it.
    #[must_use]
    pub fn granted(&self) -> Option<(GrantSet, GrantSet)> {
        self.pool.granted()
    }

    /// The pool every clone shares, for a test that holds its sessions.
    #[cfg(any(test, feature = "test-override"))]
    #[must_use]
    pub fn pool(&self) -> &Arc<Pool> {
        &self.pool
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

    /// A file that holds no bundle is refused with the command that exports
    /// the node's, spelled on the node's network: the CLI's default is
    /// mainnet, so a bare command sends a testnet operator to mainnet's
    /// bundle. Red edit: drop the network from the refusal, and this fails.
    #[test]
    fn a_file_that_is_no_bundle_names_its_networks_export() {
        let dir = tempfile::tempdir().unwrap();
        let bundle_file = dir.path().join("node.bundle");
        std::fs::write(&bundle_file, "not a bundle\n").unwrap();
        let node = RemoteNode {
            leg: Leg::ip(([127, 0, 0, 1], 1).into(), None),
            bundle_file,
        };
        for network in Network::ALL {
            let Err(ChannelFault::Local(text)) = node.bundle(network) else {
                panic!("a file that is no bundle is a local refusal");
            };
            assert!(
                text.ends_with(&Command::BundleShow.invocation(network)),
                "{text}"
            );
        }
    }
}
