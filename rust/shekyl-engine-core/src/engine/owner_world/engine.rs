// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The wallet engine's world, over which the stake engine hosts the stake
//! lifecycle's owner (`STAKE_LIFECYCLE.md` `SLO-6`).
//!
//! The stake actor carries none of the engine's type parameters, so it
//! holds this as a [`OwnerWorld`] object. The parts are the ones an open
//! stake already uses ([`EngineStakeServices`]); the engine itself is held
//! weakly, for the one act that needs it, a funding send offered again, and
//! a wallet closing meanwhile has nothing to offer.

use std::collections::BTreeMap;
use std::sync::{Arc, Weak};

use kameo::actor::ActorRef;
use shekyl_engine_file::{Durability, WalletFile};
use shekyl_engine_state::pending_post_block::PlannedPosture;
use shekyl_engine_state::PendingPostBlock;
use shekyl_operator_alarm::OperatorAlarms;
use shekyl_types::{BlockHash, BlockHeight, GlobalOutputIndex, PCanonicalId, PSlot, TxHash};
use tokio::sync::RwLock;

use super::super::drain_assembly::DrainDestination;
use super::super::drain_orchestrator::DrainCoins;
use super::super::error::IoError;
use super::super::fee_policy::ValidatedFeeEstimates;
use super::super::fee_snapshot::map_daemon_engine_fee_error;
use super::super::ledger_owner::LedgerStopped;
use super::super::p_lane_fee::p_lane_estimates;
use super::super::pending::PendingTx;
use super::super::pscan::pending_file::WalletFilePendingSealStore;
use super::super::pscan::start::load_pscan_state;
use super::super::signer::EngineSignerKind;
use super::super::stake_engine::serving::lane::ServingLane;
use super::super::stake_engine::StakeEngine;
use super::super::stake_lifecycle::{
    write, FundingFateSeen, LedgerAsk, NodeAnswer, ProofResult, ReferenceBlock, SaveReport, SaveSeq,
};
use super::super::stake_services::{Boxed, EngineStakeServices, FundingSent, StakeServices};
use super::super::traits::{
    DaemonEngine, EconomicsEngine, LedgerEngine, PendingTxEngine, RefreshEngine,
};
use super::super::Engine;
use super::claim::{run_claim_round, ClaimRound, ClaimRoundParts, CLAIM_RPC_TIMEOUT};
use super::drain::{run_drain_round, DrainRoundParts, DrainSubject};
use super::fates::funding_fates;
use super::ledger::{ledger_ask, record_serving_end};
use super::post::{run_post_round, PostRoundParts, PostSubject};
use super::reference::{round_reference, NoReference, ReferenceRule};
use super::release::{run_release_round, ReleaseRound, ReleaseRoundParts, ReleaseSubject};
use super::submit::submit_saved;
use super::{Follow, OwnerWorld};
use crate::engine::pscan::retire_order::order_retirement;
use crate::engine::pscan::task::PScanSlot;

/// The engine a funding send is offered again through, held weakly: the
/// engine holds the stake actor, which holds this.
type WeakEngine<S, D, L, E, R, P> = Weak<RwLock<Engine<S, D, L, E, R, P, WalletFile>>>;

/// The wallet engine's [`OwnerWorld`].
pub(crate) struct EngineOwnerWorld<S, D, L, E, R, P>
where
    S: EngineSignerKind,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
{
    services: Arc<EngineStakeServices<D, P>>,
    alarms: Arc<OperatorAlarms>,
    dest: DrainDestination,
    engine: WeakEngine<S, D, L, E, R, P>,
    scan: PScanSlot,
    /// The session's serving lane, whose holder says whether its onion is
    /// up.
    serving: ServingLane,
}

impl<S, D, L, E, R, P> EngineOwnerWorld<S, D, L, E, R, P>
where
    S: EngineSignerKind,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
{
    /// The world over `services` and the operator's `alarms`, draining to
    /// the wallet's own principal address `dest`, offering funding sends
    /// again through `engine`, ordering retirements through the persona
    /// scan's `scan` slot, and reading a persona's onion from `serving`.
    pub(crate) fn new(
        services: Arc<EngineStakeServices<D, P>>,
        alarms: Arc<OperatorAlarms>,
        dest: DrainDestination,
        engine: WeakEngine<S, D, L, E, R, P>,
        scan: PScanSlot,
        serving: ServingLane,
    ) -> Self {
        Self {
            services,
            alarms,
            dest,
            engine,
            scan,
            serving,
        }
    }
}

impl<S, D, L, E, R, P> OwnerWorld for EngineOwnerWorld<S, D, L, E, R, P>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    Engine<S, D, L, E, R, P, WalletFile>: Send + Sync,
{
    fn services(&self) -> Arc<dyn StakeServices> {
        self.services.clone()
    }

    fn send_funding<'a>(
        &'a self,
        funding: &'a PendingTx,
        funding_tx: TxHash,
        follow: Follow,
    ) -> Boxed<'a, FundingSent> {
        Box::pin(self.services.send_following(funding, funding_tx, follow))
    }

    fn alarms(&self) -> &OperatorAlarms {
        &self.alarms
    }

    fn save(&self, seq: SaveSeq, record: Box<PendingPostBlock>) -> Boxed<'_, SaveReport> {
        Box::pin(async move {
            let store = WalletFilePendingSealStore::new(self.services.files.clone());
            write(&store, seq, &record).await
        })
    }

    fn reference(&self, rule: ReferenceRule) -> Boxed<'_, Result<ReferenceBlock, NoReference>> {
        Box::pin(async move {
            let rpc = self.services.daemon.bounded(CLAIM_RPC_TIMEOUT);
            round_reference(&rpc, &self.services.curve_tree, &self.services.ledger, rule).await
        })
    }

    fn claim_round(
        &self,
        stake: ActorRef<StakeEngine>,
        slot: PSlot,
        persona: PCanonicalId,
        reserved: Vec<GlobalOutputIndex>,
        reference: ReferenceBlock,
    ) -> Boxed<'_, ClaimRound> {
        Box::pin(async move {
            let services = &self.services;
            let scanned = match load_pscan_state(services.files.clone()).await {
                Ok(scanned) => scanned,
                Err(error) => return ClaimRound::failed(error),
            };
            // Every read of the round is bounded: a read that hung would
            // hold the round's coins reserved.
            let rpc = services.daemon.bounded(CLAIM_RPC_TIMEOUT);
            let estimates = match rpc.get_fee_estimates().await {
                Ok(estimates) => estimates,
                Err(error) => return ClaimRound::failed(Into::<IoError>::into(error)),
            };
            let funding_records = scanned.as_ref().map_or(&[][..], |s| s.funding_outputs());
            let parts = ClaimRoundParts {
                rpc: &rpc,
                stake: &stake,
                tree: &services.curve_tree,
                funding_records,
                reorg_depth: services.files.file().effective_max_reorg_depth(),
                estimates,
            };
            let reference = (reference.height, BlockHash::from_bytes(reference.hash));
            run_claim_round(parts, slot, persona, &reserved, reference).await
        })
    }

    fn drain_round(
        &self,
        stake: ActorRef<StakeEngine>,
        slot: PSlot,
        persona: PCanonicalId,
        coins: DrainCoins,
        reserved: Vec<GlobalOutputIndex>,
        reference: ReferenceBlock,
    ) -> Boxed<'_, ProofResult> {
        Box::pin(async move {
            let services = &self.services;
            let waits = |cause: &dyn std::fmt::Display| {
                tracing::info!(
                    %cause,
                    "staking: an ended stake's funds could not be sent back this tick; retrying"
                );
                ProofResult::Failed
            };
            let scanned = match load_pscan_state(services.files.clone()).await {
                Ok(scanned) => scanned,
                Err(error) => return waits(&error),
            };
            // The drain is the wallet's own send: its horizon is the
            // wallet's synced tip, as the dispatch seam's is.
            let tip = match services.ledger.snapshot().await {
                Ok(snapshot) => snapshot.synced_height,
                Err(error) => return waits(&error),
            };
            let Some(tip) = tip else {
                return waits(&"no block is scanned yet");
            };
            // Every read of the round is bounded: a read that hung would
            // hold the round's coins reserved.
            let rpc = services.daemon.bounded(CLAIM_RPC_TIMEOUT);
            let estimates = match rpc.get_fee_estimates().await {
                Ok(estimates) => estimates,
                Err(error) => return waits(&map_daemon_engine_fee_error(error)),
            };
            let estimates = match p_lane_estimates(estimates) {
                Ok(estimates) => estimates,
                Err(error) => return waits(&error),
            };
            let parts = DrainRoundParts {
                stake: &stake,
                tree: &services.curve_tree,
                funding_records: scanned.as_ref().map_or(&[][..], |s| s.funding_outputs()),
                dest: self.dest.clone(),
                estimates,
                tip,
                reorg_depth: services.files.file().effective_max_reorg_depth(),
            };
            let subject = DrainSubject {
                slot,
                persona,
                coins,
                reserved: &reserved,
            };
            run_drain_round(parts, subject, reference).await
        })
    }

    fn release_round(
        &self,
        stake: ActorRef<StakeEngine>,
        slot: PSlot,
        persona: PCanonicalId,
        claims_read_in: u64,
        reserved: Vec<GlobalOutputIndex>,
        reference: ReferenceBlock,
    ) -> Boxed<'_, ReleaseRound> {
        Box::pin(async move {
            let services = &self.services;
            let waits = |cause: &dyn std::fmt::Display| {
                tracing::info!(
                    %cause,
                    "staking: a stopped stake's release could not be built this tick; retrying"
                );
                ReleaseRound::failed()
            };
            let scanned = match load_pscan_state(services.files.clone()).await {
                Ok(scanned) => scanned,
                Err(error) => return waits(&error),
            };
            // The exit anchors off the wallet's own synced tip, like the
            // dispatch seam's.
            let tip = match services.ledger.snapshot().await {
                Ok(snapshot) => snapshot.synced_height,
                Err(error) => return waits(&error),
            };
            let Some(tip) = tip else {
                return waits(&"no block is scanned yet");
            };
            let rpc = services.daemon.bounded(CLAIM_RPC_TIMEOUT);
            let estimates = match rpc.get_fee_estimates().await {
                Ok(estimates) => estimates,
                Err(error) => return waits(&map_daemon_engine_fee_error(error)),
            };
            let estimates = match ValidatedFeeEstimates::try_new(estimates) {
                Ok(estimates) => estimates,
                Err(error) => return waits(&error),
            };
            let parts = ReleaseRoundParts {
                rpc: &rpc,
                stake: &stake,
                tree: &services.curve_tree,
                ledger: &services.ledger,
                funding_records: scanned.as_ref().map_or(&[][..], |s| s.funding_outputs()),
                estimates,
                tip,
                reorg_depth: services.files.file().effective_max_reorg_depth(),
            };
            let subject = ReleaseSubject {
                slot,
                persona,
                claims_read_in,
                reserved: &reserved,
            };
            run_release_round(parts, subject, reference).await
        })
    }

    fn post_round(
        &self,
        stake: ActorRef<StakeEngine>,
        slot: PSlot,
        persona: PCanonicalId,
        posture: PlannedPosture,
        own: Vec<GlobalOutputIndex>,
        reference: ReferenceBlock,
    ) -> Boxed<'_, ProofResult> {
        Box::pin(async move {
            let services = &self.services;
            let parts = PostRoundParts {
                daemon: &services.daemon,
                stake: &stake,
                tree: &services.curve_tree,
                bodies: services.bodies.clone(),
                files: services.files.clone(),
                reorg_depth: services.files.file().effective_max_reorg_depth(),
            };
            let subject = PostSubject {
                slot,
                persona,
                posture: &posture,
                own: &own,
            };
            run_post_round(parts, subject, reference).await
        })
    }

    fn onion_confirmed(&self, slot: PSlot) -> bool {
        self.serving.onion_confirmed(slot)
    }

    fn submit(
        &self,
        persona: PCanonicalId,
        tx_bytes: Vec<u8>,
        durability: Durability,
    ) -> Boxed<'_, NodeAnswer> {
        let daemon = Arc::new(self.services.daemon.clone());
        Box::pin(submit_saved(daemon, persona, tx_bytes, durability))
    }

    fn fates(
        &self,
        sends: Vec<(PSlot, TxHash)>,
    ) -> Boxed<'_, Result<BTreeMap<PSlot, FundingFateSeen>, LedgerStopped>> {
        Box::pin(async move { funding_fates(&self.services.ledger, &sends).await })
    }

    fn resend_funding(&self, tx: TxHash) -> Boxed<'_, ()> {
        let engine = self.engine.clone();
        Box::pin(async move {
            let Some(engine) = engine.upgrade() else {
                return;
            };
            let guard = engine.read().await;
            let Some(host) = guard.pending.watchdog_host() else {
                return;
            };
            // A wallet that closed meanwhile has nothing to resend.
            let Ok(facts) = host.held_send_facts().await else {
                return;
            };
            let carried_over = facts
                .iter()
                .any(|fact| fact.tx_hash == tx && !fact.dispatched_this_session);
            if !carried_over {
                return;
            }
            if let Err(error) = guard.resend_held(host, tx).await {
                tracing::warn!(
                    ?error,
                    "staking: the payment that starts a stake could not be offered to the node again"
                );
            }
        })
    }

    fn ledger(&self, slot: PSlot, ask: LedgerAsk) -> Boxed<'_, bool> {
        Box::pin(async move { ledger_ask(&self.services.ledger, slot, &ask).await })
    }

    fn record_serving_end(&self, slot: PSlot, tip: BlockHeight) -> Boxed<'_, ()> {
        Box::pin(async move { record_serving_end(&self.services.ledger, slot, tip).await })
    }

    fn record_retirement(&self, slot: PSlot, persona: PCanonicalId) -> Boxed<'_, bool> {
        Box::pin(order_retirement(self.scan.orders(), slot, persona))
    }
}
