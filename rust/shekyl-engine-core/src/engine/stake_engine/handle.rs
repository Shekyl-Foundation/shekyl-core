// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `StakeEngineHandle` capability object.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use kameo::actor::{ActorRef, Spawn, WeakActorRef};

use super::body_store_actor::{BodyStoreHandle, WeakBodyStoreHandle};
use kameo::error::SendError;
use shekyl_crypto_pq::archival_p::ArchivalPKeys;
use shekyl_crypto_pq::fn_dsa_hybrid::FnDsaHybridSignature;
use shekyl_p_host::OnionIdentity;
use shekyl_scanner::ScannableBlock;
#[cfg(feature = "gf7-hooks")]
use shekyl_standoff::gf7::NoOpObserver;
#[cfg(test)]
use shekyl_types::ChainCount;
use shekyl_types::PCanonicalId;
use tokio::sync::watch;

#[cfg(test)]
use super::actor::PlannedDelay;
use super::actor::StakeEngine;
#[cfg(test)]
use super::claim::AssembleEmissionClaimKeyed;
#[cfg(test)]
use super::claim::AssembledEmissionClaim;
use super::open_stake::StakeProgress;
use super::owner_host::{
    HostOwner, OwnerAsk, OwnerClose, OwnerEvent, OwnerLoadFailed, OwnerTick, ServingLaneDown,
    Unloaded, Written,
};
use super::persona::{
    ActivePersona, PersonaOnionIdentityOf, SignReceiptTranscript, SubscribeServing,
};
#[cfg(test)]
use super::persona::{NoteBondRecorded, PersonaPaymentDestination, PlanBondPost};
use super::retire::ProjectPersonaCanonicalId;
use super::types::*;
use crate::engine::pscan::scan_step::{BlockRange, FundingOutputMatch, ScanStep, ScanStepResult};
use crate::engine::stake_lifecycle::{
    AskId, PendingAtOpen, Reply, StakeRecordsFault, Tick, WorldEvent,
};
#[cfg(test)]
use shekyl_crypto_pq::archival_p::PersonaDestination;
use shekyl_engine_state::PendingPostBlock;

// ---------------------------------------------------------------------------

/// `Clone` handle the orchestrator holds in place of an inline `StakeEngine`.
///
/// **Capability object.** Holding a `StakeEngineHandle` *is* the authority to
/// drive the staking actor. It is `pub(crate)` and never exported to the RPC
/// tier; that confinement is the control, made a compile-time guarantee by the
/// visibility bound (mirrors [`KeyEngineHandle`](crate::engine::key_actor::KeyEngineHandle)).
#[derive(Clone)]
pub(crate) struct StakeEngineHandle {
    /// Strong reference to the stake actor's mailbox.
    pub(crate) actor: ActorRef<StakeEngine>,
    /// The persona body store's owner (`CURVE_TREE_CLIENT.md` §11.1): its
    /// own actor, so serving reads never queue in front of bond signing.
    /// Spawned and stopped with the stake actor.
    pub(crate) bodies: BodyStoreHandle,
    /// How far the open stake is, as the actor last published it.
    pub(crate) progress: watch::Receiver<Option<StakeProgress>>,
    /// What the pending file holds, as the actor last published it.
    pub(crate) written: watch::Receiver<Written>,
    /// Why no owner is loaded, as the actor last published it.
    pub(crate) unloaded: watch::Receiver<Unloaded>,
}

/// A non-owning [`StakeEngineHandle`]: reaches the actor while the engine
/// holds it, and observes — never prevents — the actor's stop. Minted by
/// [`StakeEngineHandle::downgrade`] for roles whose life must stay inside the
/// secrets' life (the SH-2 resident pass key), so that no role can keep the
/// persona bundles resident past the wallet close that was meant to wipe them.
#[derive(Clone)]
pub(crate) struct WeakStakeEngineHandle {
    actor: WeakActorRef<StakeEngine>,
    bodies: WeakBodyStoreHandle,
    progress: watch::Receiver<Option<StakeProgress>>,
    written: watch::Receiver<Written>,
    unloaded: watch::Receiver<Unloaded>,
}

impl WeakStakeEngineHandle {
    /// Re-acquire a strong handle iff the actor is still alive.
    ///
    /// `is_alive` is checked after the upgrade because a `WeakActorRef` can
    /// upgrade against a mailbox whose task has already stopped (the strong
    /// count and the mailbox close are separate events); the pair is the only
    /// test that means "a message sent now will be handled".
    pub(crate) fn upgrade(&self) -> Option<StakeEngineHandle> {
        let actor = self.actor.upgrade()?;
        let bodies = self.bodies.upgrade()?;
        actor.is_alive().then_some(StakeEngineHandle {
            actor,
            bodies,
            progress: self.progress.clone(),
            written: self.written.clone(),
            unloaded: self.unloaded.clone(),
        })
    }
}

/// Ids the actor gave for a set of slots, and the slots it did not.
///
/// `ids` holds only the slots that were read. `unread` is in ascending slot
/// order, the order of the `BTreeSet` the read walked.
pub(crate) struct CanonicalIdRead {
    /// Slots whose canonical id was read.
    pub(crate) ids: BTreeMap<PSlot, PCanonicalId>,
    /// Slots whose id could not be read, with the actor's error.
    pub(crate) unread: Vec<(PSlot, StakeEngineError)>,
}

impl StakeEngineHandle {
    /// Spawn the StakeEngine over the pre-derived derive-forward set.
    ///
    /// The bundles were derived at `assemble()` while the master seed was
    /// transiently borrowed; the seed is dropped there and never reaches the
    /// actor (Model D). `bonded` tags which held slots carry a live bond
    /// (scanned, and retirable on a witness). No persona serves by the
    /// spawn: the stake lifecycle's owner says who serves once it is hosted.
    ///
    /// `opened` is the open's one read of the pending file
    /// (`stake_lifecycle/opened.rs`): its records are what the engine
    /// publishes from here on, and its fault, if it has one, is why no
    /// owner is loaded.
    ///
    /// **Runtime hosting — require-ambient.** A [`StakeEngine`] is an async
    /// task; spawning one *requires* a Tokio runtime. `spawn` asserts an ambient
    /// runtime is present rather than hosting an engine-owned nested runtime
    /// (the drop-panic / abandoned-task hazard documented for
    /// [`KeyEngineHandle::spawn`](crate::engine::key_actor::KeyEngineHandle::spawn)).
    ///
    /// # Panics
    ///
    /// Panics if called with no ambient Tokio runtime; the message names the fix.
    pub(crate) fn spawn(
        bundles: BTreeMap<PSlot, ArchivalPKeys>,
        bonded: BTreeSet<PSlot>,
        bodies: shekyl_p_store::BodyStore,
        network: shekyl_network::ChainNetwork,
        prover: crate::engine::prover_owner::ProverHandle,
        opened: &PendingAtOpen,
    ) -> Self {
        assert!(
            tokio::runtime::Handle::try_current().is_ok(),
            "StakeEngineHandle::spawn requires an ambient Tokio runtime: the \
             StakeEngine is an async task and must be spawned inside a runtime. \
             Tests must use #[tokio::test] (or wrap the call in one). See \
             ARCHIVAL_BOND_CONSTRUCTION.md §10.1."
        );

        let bodies = BodyStoreHandle::spawn(bodies);
        let (progress, reading) = watch::channel(None);
        let (written, published) = watch::channel(opened.published());
        let (unloaded, fault) = watch::channel(opened.fault().cloned());
        let actor = StakeEngine::spawn(StakeEngineArgs {
            bundles,
            bonded,
            network,
            progress,
            written,
            unloaded,
            prover,
            // GF-7 hooks-spec §6.1: production construction injects the no-op.
            // A recording observer enters only via a direct `StakeEngineArgs`
            // (sim/tests), never through this spawn path.
            #[cfg(feature = "gf7-hooks")]
            observer: Box::new(NoOpObserver),
        });
        Self {
            actor,
            bodies,
            progress: reading,
            written: published,
            unloaded: fault,
        }
    }

    /// Stop the stake actor, then the body-store actor, awaiting each until
    /// its `on_stop` has run: the persona bundles are wiped and the
    /// `.pstore` file is closed when this returns (`CURVE_TREE_CLIENT.md`
    /// §11.1). Two awaits, not a supervision link, because a linked child's
    /// mailbox closes before its own `on_stop` runs.
    pub(crate) async fn shutdown(&self) {
        if let Err(not_running) = self.actor.stop_gracefully().await {
            tracing::debug!(?not_running, "stake actor already stopping");
        }
        if let Err(hook) = self.actor.wait_for_shutdown_result().await {
            tracing::warn!(?hook, "the stake actor's stop hook failed");
        }
        self.bodies.shutdown().await;
    }

    /// Project the public canonical id of held slot `p_slot` (no side
    /// effects — an identity read for the stake entry's W2/confirmed split
    /// and reconcile lookups).
    pub(crate) async fn persona_canonical_id(
        &self,
        p_slot: PSlot,
    ) -> Result<PCanonicalId, StakeEngineError> {
        self.actor
            .ask(ProjectPersonaCanonicalId { p_slot })
            .await
            .map_err(collapse_send_error)
    }

    /// The canonical id of each slot in `slots`, and the slots whose id the
    /// actor did not give.
    ///
    /// An unread slot is absent from [`CanonicalIdRead::ids`]. A caller that
    /// treats absence as "not this persona" refuses when [`CanonicalIdRead::unread`]
    /// is non-empty: the claim round faults, the release round will not go quiet,
    /// and a new stake refuses. The three policies stay at those callers; the
    /// walk lives here because the actor is the only place a slot's id is derived.
    pub(crate) async fn read_canonical_ids(&self, slots: &BTreeSet<u32>) -> CanonicalIdRead {
        let mut ids = BTreeMap::new();
        let mut unread = Vec::new();
        for &raw in slots {
            let slot = PSlot::from_raw(raw);
            match self.persona_canonical_id(slot).await {
                Ok(id) => {
                    ids.insert(slot, id);
                }
                Err(error) => unread.push((slot, error)),
            }
        }
        CanonicalIdRead { ids, unread }
    }

    /// Each change of the slot this wallet serves ([`SubscribeServing`]).
    pub(crate) async fn serving_changes(
        &self,
    ) -> Result<tokio::sync::watch::Receiver<Option<PSlot>>, StakeEngineError> {
        self.actor
            .ask(SubscribeServing)
            .await
            .map_err(collapse_send_error)
    }

    /// Which persona this wallet serves, by the hosted stake lifecycle's
    /// owner ([`ActivePersona`]): its public identity, none, or not known
    /// while no owner is hosted.
    pub(crate) async fn active_persona(&self) -> Result<ServingNow, StakeEngineError> {
        self.actor
            .ask(ActivePersona)
            .await
            .map_err(collapse_send_error)
    }

    /// Test-only: the payment destination of the persona at `p_slot`:
    /// where its stake's funding goes. Public keys only (rule 36).
    #[cfg(test)]
    pub(crate) async fn persona_payment_destination(
        &self,
        p_slot: PSlot,
    ) -> Result<PersonaDestination, StakeEngineError> {
        self.actor
            .ask(PersonaPaymentDestination { p_slot })
            .await
            .map_err(collapse_send_error)
    }

    /// The onion serving credential for the held persona at `p_slot` — the
    /// SH-2b handoff into `PersonaServingHost`.
    ///
    /// Yields an `OnionIdentity` and never the seed: see
    /// [`PersonaOnionIdentityOf`] for the §7.2(iii) custody ruling that decides
    /// which secret is allowed to cross into a serving role.
    pub(crate) async fn persona_onion_identity(
        &self,
        p_slot: PSlot,
    ) -> Result<OnionIdentity, StakeEngineError> {
        self.actor
            .ask(PersonaOnionIdentityOf { p_slot })
            .await
            .map_err(collapse_send_error)
    }

    /// A weak reference to the stake actor, for a role that must be able to
    /// reach the persona's secrets **without keeping them alive** — the
    /// SH-2 resident pass key. Upgrading yields a handle only while some
    /// strong owner (the engine) still holds the actor; once the engine is
    /// gone the secrets went with it and the role observes that, rather than
    /// having prevented it.
    pub(crate) fn downgrade(&self) -> WeakStakeEngineHandle {
        WeakStakeEngineHandle {
            actor: self.actor.downgrade(),
            bodies: self.bodies.downgrade(),
            progress: self.progress.clone(),
            written: self.written.clone(),
            unloaded: self.unloaded.clone(),
        }
    }

    /// Sign one pass transcript with the **receipt key** of the held persona
    /// at `p_slot`, from a **blocking** context — the serving task's
    /// capability calls it (`serving::receipt_key`).
    ///
    /// `PassKey::sign_pass` is synchronous and runs on the blocking pool
    /// (`shekyl-p-serve` wraps both key calls in `spawn_blocking`), so this
    /// parks the calling thread on the actor's reply. It must never be called
    /// from an async executor thread: `oneshot::Receiver::blocking_recv`
    /// panics there by design. The signature is the only thing that crosses
    /// the boundary ([`SignReceiptTranscript`]).
    pub(crate) fn sign_receipt_transcript_blocking(
        &self,
        p_slot: PSlot,
        transcript: shekyl_archival_retention::PassTranscript,
    ) -> Result<FnDsaHybridSignature, StakeEngineError> {
        self.actor
            .ask(SignReceiptTranscript { p_slot, transcript })
            .blocking_send()
            .map_err(collapse_send_error)
    }

    /// Test-only: the draws of the plan for the persona at `p_slot`: the
    /// bond-post delay, once (BD-Q2), and the wait for admission's own when
    /// `admissible_from` names one (SL-D17). Nothing is built or signed; see
    /// [`PlanBondPost`]. The handler refuses a slot that is not held.
    ///
    /// # Errors
    ///
    /// - [`StakeEngineError::StakeActorUnavailable`] — actor stopped (terminal).
    /// - [`StakeEngineError::LookaheadExhausted`] — `p_slot` is not held.
    /// - [`StakeEngineError::RngSourceFailed`] — OS entropy source unavailable.
    /// - [`StakeEngineError::RngDegeneracy`] — the entry-gap run collided; the source is stuck.
    #[cfg(test)]
    pub(crate) async fn plan_bond_post(
        &self,
        p_slot: PSlot,
        admissible_from: Option<ChainCount>,
    ) -> Result<PlannedDelay, StakeEngineError> {
        self.actor
            .ask(PlanBondPost {
                p_slot,
                admissible_from,
            })
            .await
            .map_err(collapse_send_error)
    }

    /// Test-only: tag the persona at `p_slot` bonded ([`NoteBondRecorded`]).
    #[cfg(test)]
    pub(crate) async fn note_bond_recorded_for_test(
        &self,
        p_slot: PSlot,
    ) -> Result<(), StakeEngineError> {
        self.actor
            .ask(NoteBondRecorded { p_slot })
            .await
            .map_err(collapse_send_error)
    }

    /// An emission claim ([`AssembleEmissionClaim`]) built under the test's
    /// key ([`AssembleEmissionClaimKeyed`]).
    #[cfg(test)]
    pub(crate) async fn assemble_keyed_emission_claim(
        &self,
        msg: AssembleEmissionClaimKeyed,
    ) -> Result<AssembledEmissionClaim, StakeEngineError> {
        self.actor.ask(msg).await.map_err(collapse_send_error)
    }

    /// Run one bounded, offloaded P-scan step over `blocks` (SP-3/SP-5).
    ///
    /// The actor dual-extracts with the bonded union's keys — view-key funding
    /// (per-epoch deltas) + cleartext bond-post matches — and returns **only
    /// public** [`ScanStepResult`]; `view_sk` never crosses the boundary. The
    /// driving P-scan task (PR-B) calls this once per bounded batch, advancing the
    /// cursor over the returned range. `blocks[i]` must be the block at
    /// `range.start + i`.
    pub(crate) async fn scan_step(
        &self,
        range: BlockRange,
        blocks: Vec<ScannableBlock>,
        held_funding: Arc<[FundingOutputMatch]>,
    ) -> Result<ScanStepResult, StakeEngineError> {
        self.actor
            .ask(ScanStep {
                range,
                blocks,
                held_funding,
            })
            .await
            .map_err(collapse_send_error)
    }

    /// The staking scan finished a sweep: the owner's gather looks again
    /// (`Poke`). It never waits: the scan's cadence does not depend on what
    /// the stake actor is doing, and a gather that misses this looks again on
    /// its own timer.
    pub(crate) fn scan_swept(&self) {
        self.owner_event(WorldEvent::Poke);
    }

    /// The serving lane is down, its last host proven gone
    /// ([`ServingLaneDown`]); the actor draws the gap. It never waits.
    pub(crate) fn serving_lane_down(&self) {
        if let Err(not_sent) = self.actor.tell(ServingLaneDown).try_send() {
            tracing::debug!(%not_sent, "the serving lane's drop was not delivered; the next tick sees it");
        }
    }

    /// Deliver an event from the world to the owner ([`OwnerEvent`]),
    /// without waiting: an owner not hosted takes none, and the next tick's
    /// load reads the world again.
    pub(crate) fn owner_event(&self, event: WorldEvent) {
        if let Err(not_sent) = self.actor.tell(OwnerEvent(event)).try_send() {
            tracing::debug!(%not_sent, "the stake lifecycle's owner did not take the event");
        }
    }

    /// What the pending file holds, without asking the actor: `None` only
    /// when the open's read of it failed (`owner_host.rs`), which
    /// [`Self::records`] answers with its fault.
    pub(crate) fn written(&self) -> Option<Arc<PendingPostBlock>> {
        self.records().ok()
    }

    /// Why no owner is loaded, without asking the actor: `None` while one
    /// is hosted, and before any load failed.
    pub(crate) fn unloaded(&self) -> Unloaded {
        self.unloaded.borrow().clone()
    }

    /// The staking records, or why the wallet holds none to read.
    ///
    /// # Errors
    /// The fault of the open's read of the pending file.
    pub(crate) fn records(&self) -> Written {
        self.written.borrow().clone()
    }

    /// Why an ask finds no owner: the fault of a load that failed, or that
    /// none has been tried yet.
    fn no_owner(&self) -> OwnerAskError {
        self.unloaded()
            .map_or(OwnerAskError::NotHosted, OwnerAskError::NotLoaded)
    }

    /// Host the owner the persona scan's feed loaded ([`HostOwner`]).
    /// Whether it is now hosted; a stopped actor hosts nothing.
    pub(crate) async fn host_owner(&self, msg: HostOwner) -> bool {
        self.actor.ask(msg).await.unwrap_or(false)
    }

    /// Give the owner the persona scan's tick ([`OwnerTick`]). Whether an
    /// open owner took it; a stopped actor takes none.
    pub(crate) async fn owner_tick(&self, tick: Box<Tick>) -> bool {
        self.actor.ask(OwnerTick(tick)).await.unwrap_or(false)
    }

    /// A user's ask of the owner ([`OwnerAsk`]): its answer, once.
    ///
    /// # Errors
    ///
    /// [`OwnerAskError`]: no open owner is hosted yet, its load failed, or
    /// the wallet closed before the owner answered.
    pub(crate) async fn ask_owner(
        &self,
        ask: impl FnOnce(AskId) -> WorldEvent + Send + 'static,
    ) -> Result<Reply, OwnerAskError> {
        let answer = self
            .actor
            .ask(OwnerAsk(Box::new(ask)))
            .await
            .map_err(|_| OwnerAskError::Closed)?
            .ok_or_else(|| self.no_owner())?;
        answer.await.map_err(|_| OwnerAskError::Closed)
    }

    /// The wallet closes: the owner's rounds end (`L2`, [`OwnerClose`]).
    pub(crate) async fn close_owner(&self) {
        if let Err(not_running) = self.actor.ask(OwnerClose).await {
            tracing::debug!(%not_running, "stake actor already stopped; no owner to close");
        }
    }

    /// A load of the owner failed with `fault` ([`OwnerLoadFailed`]): asks
    /// are refused with it until a load holds.
    pub(crate) async fn owner_load_failed(&self, fault: StakeRecordsFault) {
        if let Err(not_running) = self.actor.ask(OwnerLoadFailed(fault)).await {
            tracing::debug!(%not_running, "stake actor already stopped; no fault to keep");
        }
    }

    /// How far the open stake is, without asking the actor.
    pub(crate) fn stake_progress(&self) -> Option<StakeProgress> {
        *self.progress.borrow()
    }
}

/// Collapse a kameo `ask` [`SendError`] into a [`StakeEngineError`].
///
/// A `HandlerError` carries the real error the handler returned (e.g.
/// [`StakeEngineError::LookaheadExhausted`] / [`StakeEngineError::RoundEnded`])
/// and is surfaced as-is. `ActorNotRunning` / `ActorStopped` are exactly the
/// fail-stop / closed-actor states the terminal
/// [`StakeEngineError::StakeActorUnavailable`] names.
///
/// `MailboxFull` and `Timeout` are present only for match exhaustiveness and are
/// **unreachable on this path**: the actor's mailbox holds kameo's default 64
/// messages, an awaiting `ask` waits for a place in it rather than returning
/// `MailboxFull` (`OW-R4`), and the
/// handle sets no `ask` timeout (so no `Timeout` is produced). Collapsing them
/// to the terminal error is therefore a dead arm, not a misclassification of a
/// live transient. **Reversion clause:** if a caller sends without waiting or
/// an ask-timeout arrives, that arm becomes reachable and must split into its own
/// *retryable* `StakeEngineError` variant rather than collapse here.
pub(crate) fn collapse_send_error<M>(err: SendError<M, StakeEngineError>) -> StakeEngineError {
    match err {
        SendError::HandlerError(e) => e,
        SendError::ActorNotRunning(_)
        | SendError::ActorStopped
        | SendError::MailboxFull(_)
        | SendError::Timeout(_) => StakeEngineError::StakeActorUnavailable,
    }
}

/// Why an ask of the owner has no answer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum OwnerAskError {
    /// The owner is not hosted yet: the persona scan has not started since
    /// the wallet opened, and no load has failed.
    #[error("staking is not ready yet: the wallet has not caught up with the chain")]
    NotHosted,
    /// The owner's load failed: the wallet's staking records are not
    /// loaded, and no ask is answered until they are.
    #[error(transparent)]
    NotLoaded(StakeRecordsFault),
    /// The wallet closed before the owner answered.
    #[error("the wallet is closing")]
    Closed,
}
