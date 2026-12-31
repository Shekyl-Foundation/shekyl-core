// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The network, seated once the chain service is running.
//!
//! [`start`] publishes the handshake tip and the relay's sync watch, starts
//! the [`Network`], then seats the two things that exist only because it
//! does: chain sync's owner, on the network's timing engine and the
//! session port, and the submit engine, whose nudge hands a transaction
//! the pool admitted from this node to the relay. Departures attach and the producer's network
//! slot fills before the owner starts, so a departure during that start
//! reaches the relay.
//!
//! A failure leaves nothing of the network running. [`Network::start`]
//! stops what it started. If the owner does not start, [`start`] stops the
//! network before it returns. The bridges keep running until the caller
//! shuts the runtime down; this module does not stop the ingest service.

use std::sync::{Arc, OnceLock};

use shekyl_chain_ingest::service::{Alarm, Door};
use shekyl_chain_ingest::{ChainRules, ProductionPow, TipChanged};
use shekyl_chain_rules::DrawableMemo;
use shekyl_chain_store::store::ChainStore;
use shekyl_chain_sync::{Declaration, Requesting, SyncState};
use shekyl_chain_sync_runtime::caps::{advertised_tip, AdvertisedFault};
use shekyl_chain_sync_runtime::executor::Executor;
use shekyl_daemon_rpc::submit::{RelayNudge, SubmitEngine};
use shekyl_mempool::owner::{DoorMaker, NodeDoor};
use shekyl_p2p::{
    AdvertisedTip, Network, NetworkParts, NetworkPlan, SupervisorFeeds, SyncPosition,
};
use shekyl_relay::owner::{PoolDoor, RelayHandle, RelayStopped};
use shekyl_relay::{OriginPublication as RelayOrigin, TxId};
use shekyl_transport_layer::Sockets;
use shekyl_types::TxHash;

use crate::pool_door::Departures;
use crate::sync_owner;
use crate::OpenError;

/// A started network and the chain-sync owner registered on its engine.
pub(crate) struct Started {
    pub network: Network,
    pub sync_owner: sync_owner::Held,
    /// Where a transaction this node offers enters the relay: the submit
    /// engine's nudge, and `tx_relay`'s re-offer through the pool handle.
    pub stem: RelayNudge,
}

/// What [`start`] needs once the ingest service is running.
pub(crate) struct Parts<'a> {
    pub runtime: &'a shekyl_runtime::Pool,
    /// Cloned into the handshake bridge. The sync owner keeps this receiver.
    pub tips: tokio::sync::watch::Receiver<TipChanged>,
    /// Cloned into the relay's sync bridge. The node keeps its own.
    pub sync: tokio::sync::watch::Receiver<SyncState>,
    pub plan: NetworkPlan,
    pub supervisor: Option<SupervisorFeeds>,
    pub sockets: Sockets,
    /// The relay owner's pool door.
    pub relay_door: Arc<dyn PoolDoor>,
    pub departures: Arc<Departures>,
    /// Filled once, here, before the sync owner starts. The bundle producer
    /// reads it when it builds.
    pub network_slot: Arc<OnceLock<Network>>,
    pub store: Arc<ChainStore>,
    pub door: Door,
    pub alarm: Alarm,
    pub latch: tokio::sync::watch::Receiver<Option<shekyl_chain_store::codec::FollowingDegraded>>,
    /// The boundary over the node's one hasher, for chain sync's executor.
    pub sync_pow: ProductionPow,
    /// Where chain sync's owner publishes its header frontier; the ingest
    /// holds the receiver.
    pub frontier: tokio::sync::watch::Sender<Option<shekyl_chain_ingest::service::Frontier>>,
    pub rules: ChainRules,
    pub requesting: Requesting,
    pub declaration: Declaration,
    /// The owner's sender. It is the only publisher of the node's sync watch.
    pub sync_state: tokio::sync::watch::Sender<SyncState>,
    /// What makes the pool's doors: the submit engine's, one for each RPC
    /// connection.
    pub pool_doors: DoorMaker,
    /// An offline node has no relay to hand a committed transaction to.
    pub offline: bool,
}

/// Publish the watches, start the network, and seat the sync owner and the
/// submit nudge.
///
/// # Errors
///
/// [`OpenError::Network`] when the network refuses to start.
/// [`OpenError::Sync`] when the owner does not: the network is stopped
/// first. Either way the caller still shuts the runtime down.
pub(crate) fn start(parts: Parts<'_>) -> Result<Started, OpenError> {
    let Parts {
        runtime,
        tips,
        sync,
        plan,
        supervisor,
        sockets,
        relay_door,
        departures,
        network_slot,
        store,
        door,
        alarm,
        latch,
        sync_pow,
        frontier,
        rules,
        requesting,
        declaration,
        sync_state,
        pool_doors,
        offline,
    } = parts;
    let (tip, node_sync) = publish_watches(
        runtime,
        Arc::clone(&store),
        rules,
        tips.clone(),
        sync,
        pool_doors.node(),
    )?;
    let (sync_port, inbound) = shekyl_chain_sync_runtime::port::port();
    let network = Network::start(NetworkParts {
        plan,
        sockets,
        sync: Arc::new(sync_port),
        pool: relay_door,
        node_sync,
        tip,
        supervisor,
    })
    .map_err(|error| OpenError::Network(error.to_string()))?;
    departures.attach(network.relay().clone());
    network_slot
        .set(network.clone())
        .unwrap_or_else(|_| unreachable!("the network slot is set once, here"));
    let sync_owner = match sync_owner::spawn(sync_owner::Parts {
        store: Arc::clone(&store),
        door,
        alarm,
        tips,
        latch,
        executor: Arc::new(Executor::new(sync_pow)),
        frontier,
        engine: network.engine(),
        rules,
        requesting,
        declaration,
        inbound,
        state: sync_state,
    }) {
        Ok(owner) => owner,
        Err(error) => {
            // The network is up and the owner is not. Stop it here: the
            // caller's unwind stops the service and the runtime, and does
            // not know a network was started.
            network.stop();
            return Err(error);
        }
    };
    let stem = stem_entry(network.relay().clone(), pool_doors.node(), offline);
    install_submit(
        &pool_doors,
        rules,
        network.relay().clone(),
        Arc::clone(&stem),
    );
    Ok(Started {
        network,
        sync_owner,
        stem,
    })
}

/// The handshake's tip and the relay's reading of chain sync, each kept
/// current on `runtime` for as long as the runtime runs. The pool is told
/// each turn behind and back (A4): while behind, relayed offers wait at the
/// owner and are not judged.
///
/// The advertised tip and the section caps the readers apply are read from
/// one snapshot each time the tip moves ([`advertised_tip`]), so a session never
/// holds a tip with the caps of another. A tip whose caps do not read is
/// not published: the sessions keep the last pair, and the next tip
/// change reads again.
///
/// # Errors
///
/// [`OpenError::Store`] or [`OpenError::Caps`] when the first pair does not
/// read: no session may start without caps.
fn publish_watches(
    runtime: &shekyl_runtime::Pool,
    store: Arc<ChainStore>,
    rules: ChainRules,
    mut tips: tokio::sync::watch::Receiver<TipChanged>,
    mut sync: tokio::sync::watch::Receiver<SyncState>,
    pool: NodeDoor,
) -> Result<
    (
        tokio::sync::watch::Receiver<AdvertisedTip>,
        tokio::sync::watch::Receiver<SyncPosition>,
    ),
    OpenError,
> {
    let mut memo = DrawableMemo::new();
    tips.borrow_and_update();
    let first = advertised_tip(&store, &rules, &mut memo).map_err(OpenError::from)?;
    let (tip_tx, tip) = tokio::sync::watch::channel(first);
    runtime.spawn(async move {
        while tips.changed().await.is_ok() {
            // The published value only wakes this task: the tip read is
            // the snapshot's, the one the caps are read from.
            tips.borrow_and_update();
            match advertised_tip(&store, &rules, &mut memo) {
                Ok(next) => {
                    tip_tx.send_replace(next);
                }
                Err(fault) => {
                    tracing::error!(
                        ?fault,
                        "the tip's section caps did not read: the last tip and caps stay advertised"
                    );
                }
            }
        }
    });
    // One word to both readers: the relay and the pool each name what
    // they do at every position (`keeps_offer_permits`,
    // `judges_relayed`), and the node's test holds the two to one answer.
    let first = sync.borrow_and_update().position();
    pool.set_position(first);
    let (node_sync_tx, node_sync) = tokio::sync::watch::channel(first);
    runtime.spawn(async move {
        while sync.changed().await.is_ok() {
            let state = sync.borrow_and_update().position();
            let changed = node_sync_tx.send_if_modified(|current| {
                let changed = *current != state;
                *current = state;
                changed
            });
            if changed {
                pool.set_position(state);
            }
        }
    });
    Ok((tip, node_sync))
}

impl From<AdvertisedFault> for OpenError {
    fn from(fault: AdvertisedFault) -> Self {
        match fault {
            AdvertisedFault::Store(error) => Self::Store(error),
            AdvertisedFault::Caps(fault) => Self::Caps(format!("{fault:?}")),
        }
    }
}

pub(crate) fn facts_origin(
    relay: &RelayHandle,
    txid: TxHash,
) -> shekyl_daemon_rpc::submit::OriginRead {
    use shekyl_daemon_rpc::submit::{OriginPublication as Facts, RelayStopped as Stopped};
    let relay = relay.clone();
    Box::pin(async move {
        // A relay task that has stopped holds no row to read: that is its
        // own answer, not "no row" (rule 43).
        let origin = relay
            .origin(TxId::from_bytes(txid.to_bytes()))
            .await
            .map_err(|RelayStopped| Stopped)?;
        Ok(origin.map(|origin| match origin {
            RelayOrigin::Held => Facts::Held,
            RelayOrigin::HeldOverdue => Facts::HeldOverdue,
        }))
    })
}

/// The stem entry: a transaction this node offers is handed to the relay
/// owner, which plans it as a local origin.
fn stem_entry(relay: RelayHandle, pool: NodeDoor, offline: bool) -> RelayNudge {
    if offline {
        return offline_stem_entry(pool);
    }
    Arc::new(move |txid: &TxHash, blob: &[u8]| {
        // The relay owner takes it before the zone plans on its strand,
        // so `NoOwnEdge` and `AwaitSync` never reach this branch: the
        // zone holds those (`hold_origin`), neither fluffed nor shown.
        // The owner refuses only once it has stopped. An empty blob is
        // nothing to relay.
        let taken =
            !blob.is_empty() && relay.relay_local(TxId::from_bytes(txid.to_bytes()), blob.to_vec());
        if !taken {
            pool.shown(*txid);
        }
    })
}

/// The stem entry of a node with no network: it has nothing to hide from,
/// so every transaction it offers is shown at once (RX-2, Rick
/// 2026-10-29).
pub(crate) fn offline_stem_entry(pool: NodeDoor) -> RelayNudge {
    Arc::new(move |txid: &TxHash, _: &[u8]| pool.shown(*txid))
}

/// The submit engine, installed for the process: every RPC connection
/// makes its door at the pool from `doors`, and a transaction the pool
/// admitted from this node is nudged into the relay's stem.
fn install_submit(doors: &DoorMaker, rules: ChainRules, relay: RelayHandle, stem: RelayNudge) {
    let origins: shekyl_daemon_rpc::submit::OriginHold =
        Arc::new(move |txid: TxHash| facts_origin(&relay, txid));
    shekyl_daemon_rpc::submit::install_production(
        doors.clone(),
        SubmitEngine::new(rules.trust().network(), Some(origins), Some(stem)),
    );
}

#[cfg(test)]
mod position_tests {
    use shekyl_types::SyncPosition;

    /// **The relay and the pool read one word one way.** The node hands
    /// both the same position; the relay keeps a session's permit exactly
    /// where the pool judges what the session sent. Were they to differ,
    /// a relay keeping permits beside a pool holding its offers would
    /// stall every session behind a batch that is not judged, or a relay
    /// giving permits back beside a judging pool would let one session's
    /// batches run ahead of it.
    ///
    /// Red edit: read `Arriving` as giving permits back in the relay alone.
    #[test]
    fn the_relay_keeps_permits_exactly_where_the_pool_judges() {
        for position in SyncPosition::ALL {
            assert_eq!(
                shekyl_relay::keeps_offer_permits(position),
                shekyl_mempool::owner::judges_relayed(position),
                "{position:?}"
            );
        }
    }
}
