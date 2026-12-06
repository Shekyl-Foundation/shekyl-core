// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Read on-chain persona state from the wallet's operator-owned daemon.
//! The wallet's peer onion service and its per-read circuits have separate lifetimes.
//!
//! The reader is the daemon the wallet configured: this computer, or an
//! enrolled channel (RT-W12 D1: there is no plaintext target). A channel
//! failure stays a channel failure.

use shekyl_rpc_client::{DaemonFault, Rpc};
use shekyl_rpc_transport::{DaemonTarget, DaemonTransport, ResolveFault};
use std::time::Duration;

/// A chain reader selected by the wallet for its persona.
pub(crate) trait WalletChainReader: Rpc {}

impl WalletChainReader for DaemonTransport {}

/// Why a persona read could not open its daemon: the enrolled channel
/// refused, or its key, bundle or service record could not be read, or
/// this computer's node is a service that publishes no channel.
#[derive(Debug)]
pub(crate) struct ChainOpen {
    /// The operator sentence: a channel fault, or the service's.
    pub(crate) fault: DaemonFault,
    /// The leg or the local cause, for a log; empty when the sentence
    /// already says everything.
    pub(crate) detail: String,
}

impl std::fmt::Display for ChainOpen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.fault.fmt(f)
    }
}

impl ChainOpen {
    /// The leg or local cause, for a log beside [`Self`]'s sentence.
    #[must_use]
    pub(crate) fn detail(&self) -> &str {
        &self.detail
    }

    fn from_channel(fault: &shekyl_rpc_transport::channel::ChannelFault) -> Self {
        Self {
            fault: DaemonFault::Channel(fault.wallet_fault()),
            detail: fault.place().unwrap_or_default(),
        }
    }

    fn from_resolve(fault: &ResolveFault) -> Self {
        match fault {
            ResolveFault::Channel(fault) => Self::from_channel(fault),
            ResolveFault::Service(view) => Self {
                fault: DaemonFault::Service(*view),
                detail: String::new(),
            },
        }
    }
}

/// Open the daemon a persona read uses.
///
/// This computer opens without a dial. An enrolled channel is admitted
/// here ([`shekyl_rpc_transport::ResolvedDaemon::admit`]), so its fault is
/// this read's. Its connections live on the engine's runtime, the one this
/// is awaited in.
///
/// # Errors
///
/// [`ChainOpen`].
pub(crate) async fn open_chain_reader(
    daemon: &DaemonTarget,
    request_timeout: Duration,
) -> Result<DaemonTransport, ChainOpen> {
    daemon
        .resolve()
        .map_err(|fault| ChainOpen::from_resolve(&fault))?
        .admit(&tokio::runtime::Handle::current(), request_timeout)
        .await
        .map_err(|fault| ChainOpen::from_channel(&fault))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A channel whose bundle cannot be read fails as the channel's local
    /// fault, before any dial, and the sentence does not carry the node's
    /// address.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unreadable_bundle_is_the_channels_fault() {
        let dir = tempfile::tempdir().unwrap();
        let target = DaemonTarget::Channel {
            network: shekyl_network::Network::Regtest,
            node: shekyl_rpc_transport::channel::RemoteNode {
                leg: shekyl_rpc_transport::channel::Leg::ip(
                    "192.0.2.7:11029".parse().unwrap(),
                    None,
                ),
                bundle_file: dir.path().join("absent.bundle"),
            },
            key_file: Some(dir.path().join("rpc-client-regtest.key")),
        };
        let err = open_chain_reader(&target, Duration::from_secs(1))
            .await
            .expect_err("no bundle");
        assert!(!err.to_string().contains("192.0.2.7"), "{err}");
    }

    /// A persona read on the owner socket keeps the bound the caller named.
    /// Fill asks for 60s and a claim for 10s; neither is the transport default.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_owner_reader_keeps_the_call_bound() {
        let dir = tempfile::tempdir().unwrap();
        let target = shekyl_rpc_transport::DaemonTarget::Owner(
            shekyl_rpc_transport::local::LocalTarget::test_override(
                shekyl_network::Network::Regtest,
                &shekyl_rpc_rendezvous::Instance::Default,
                Some(dir.path()),
                None,
            ),
        );
        let rpc = open_chain_reader(&target, Duration::from_secs(60))
            .await
            .expect("opening the owner socket does not dial");
        let shekyl_rpc_transport::DaemonTransport::ThisComputer(local) = rpc else {
            panic!("the owner rendezvous is the owner socket");
        };
        assert_eq!(local.bound(), Duration::from_secs(60));
    }
}
