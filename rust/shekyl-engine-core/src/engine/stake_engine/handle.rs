// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `StakeEngineHandle` capability object.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use kameo::actor::{ActorRef, Spawn, WeakActorRef};

use super::body_store_actor::{BodyStoreHandle, WeakBodyStoreHandle};
use crate::engine::holdings_fill::FilledHoldings;
use kameo::error::SendError;
use shekyl_crypto_pq::archival_p::ArchivalPKeys;
use shekyl_crypto_pq::fn_dsa_hybrid::FnDsaHybridSignature;
use shekyl_p_host::OnionIdentity;
use shekyl_scanner::ScannableBlock;
#[cfg(feature = "gf7-hooks")]
use shekyl_standoff::gf7::NoOpObserver;
use shekyl_tx_builder::TreeContext;
#[cfg(test)]
use shekyl_types::ChainCount;
use shekyl_types::PCanonicalId;
use tokio::sync::watch;

#[cfg(test)]
use super::actor::PlannedDelay;
use super::actor::StakeEngine;
use super::bond::{AssembleBond, AssembledBondPost};
#[cfg(test)]
use super::claim::AssembleEmissionClaimKeyed;
use super::claim::{AssembleEmissionClaim, AssembledEmissionClaim};
use super::open_stake::{
    CancelStake, ConfirmStake, OpenStakeError, PauseGather, RequestStake, ResumeStake, ScanSwept,
    StakeProgress, StopPersona, WithdrawPlan,
};
use super::persona::{
    ActivePersona, BeginServing, DrawStopGap, EndServing, PersonaOnionIdentityOf,
    SignReceiptTranscript, SubscribeServing,
};
#[cfg(test)]
use super::persona::{NoteBondRecorded, PersonaPaymentDestination, PlanBondPost};
use super::release::{AssembleRelease, AssembledReleasePost, ReleaseOutputsHash};
use super::retire::{ProjectPersonaCanonicalId, RetireBondedPersona};
use super::types::*;
use crate::engine::bond_assembly::FundingInputContext;
use crate::engine::bond_orchestrator::StakeError;
use crate::engine::drain_assembly::{AssembleDrain, AssembledDrain};
use crate::engine::error::PersistenceError;
use crate::engine::pscan::scan_step::{BlockRange, FundingOutputMatch, ScanStep, ScanStepResult};
use crate::engine::stake_services::{StakeServices, WithdrawFailed};
#[cfg(test)]
use shekyl_crypto_pq::archival_p::PersonaDestination;
use shekyl_engine_state::Withdrawal;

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
    /// (scanned, and retirable on a witness); `active` is the slot serving at
    /// open.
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
        active: Option<PSlot>,
        bodies: shekyl_p_store::BodyStore,
        network: shekyl_network::ChainNetwork,
        prover: crate::engine::prover_owner::ProverHandle,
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
        let actor = StakeEngine::spawn(StakeEngineArgs {
            bundles,
            bonded,
            active,
            network,
            progress,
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
    /// is non-empty: the claim leg faults, the release leg will not go quiet,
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

    /// Make the persona at `p_slot` the one this wallet serves
    /// ([`BeginServing`]); refuses while another serves.
    pub(crate) async fn begin_serving(
        &self,
        p_slot: PSlot,
    ) -> Result<PersonaIdentity, StakeEngineError> {
        self.actor
            .ask(BeginServing { p_slot })
            .await
            .map_err(collapse_send_error)
    }

    /// Draw the gap after another persona's stop for the plan at `p_slot`
    /// ([`DrawStopGap`]); refuses while another still serves.
    pub(crate) async fn draw_stop_gap(
        &self,
        p_slot: PSlot,
    ) -> Result<BlockCount, StakeEngineError> {
        self.actor
            .ask(DrawStopGap { p_slot })
            .await
            .map_err(collapse_send_error)
    }

    /// Stop the persona at `p_slot` being the one this wallet serves
    /// ([`EndServing`]).
    pub(crate) async fn end_serving(&self, p_slot: PSlot) -> Result<(), StakeEngineError> {
        self.actor
            .ask(EndServing { p_slot })
            .await
            .map_err(collapse_send_error)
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

    /// The public identity of the persona this wallet serves, or `None` when
    /// none serves.
    pub(crate) async fn active_persona(&self) -> Result<Option<PersonaIdentity>, StakeEngineError> {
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

    /// Test-only: plan the stake for the persona at `p_slot`: draw the
    /// bond-post delay, once (BD-Q2), and the wait for admission's own when
    /// `admissible_from` names one (SL-D17). Nothing is built or signed; see
    /// [`PlanBondPost`]. The handler refuses a slot that is not held or has
    /// no saved bond record.
    ///
    /// # Errors
    ///
    /// - [`StakeEngineError::StakeActorUnavailable`] — actor stopped (terminal).
    /// - [`StakeEngineError::LookaheadExhausted`] — `p_slot` is not held.
    /// - [`StakeEngineError::BondNotRecorded`] — the slot has no saved bond
    ///   record.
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

    /// Ask the actor to assemble the full, broadcast-ready JoinMarket bond
    /// (`AssembleBond`). Engine-side caller is [`Engine::sign_bond_at_due`](crate::engine::Engine::sign_bond_at_due)
    /// (WI-2 §3.3), so this carries no suppression. Go-live still needs
    /// **both** SP-R0 / 2d-1 pruning **and** the RPC stake entry — neither
    /// alone (half (a) landed 2026-07-18 with SP-R0 arm #1; half (b) remains).
    pub(crate) async fn assemble_bond(
        &self,
        p_slot: PSlot,
        holdings: FilledHoldings,
        funding: Vec<FundingInputContext>,
        tree_ctx: TreeContext,
        post: crate::engine::p_lane_fee::PricedShape,
    ) -> Result<AssembledBondPost, StakeEngineError> {
        self.actor
            .ask(AssembleBond {
                p_slot,
                holdings,
                funding,
                tree_ctx,
                post,
            })
            .await
            .map_err(collapse_send_error)
    }

    /// Ask the actor to assemble the full `Release` exit transaction
    /// ([`AssembleRelease`]) — the persona-bound wire bytes, not the vin. It
    /// returned a bare `ReleaseVin` before slice 2b; callers get
    /// [`AssembledReleasePost`] now.
    ///
    /// **`pub(crate)`; user-reachable through the exit lane as of PR-C.**
    /// The reachability gate's history: slice 3's engine walk, PR-B's
    /// dispatch seam ([`Engine::submit_release`]) and its daemon walk each
    /// landed without making anything user-callable; PR-C's
    /// `StakeFacade::unstake` (wallet-RPC + CLI) is what lifted the last
    /// two conditions (no RPC method, no CLI verb). The path's protections
    /// now live on the path itself — the readiness refusal, engine-side
    /// persona resolution, CLI confirmation, funds-safe seal semantics
    /// (`unstake_facade` module docs).
    /// This is also the seam an actor-level test uses to prove the handler's
    /// persona-binding refusal is reachable, which a unit test on
    /// `ReleaseRecordState` cannot do.
    ///
    /// [`Engine::submit_release`]: crate::engine::Engine::submit_release
    pub(crate) async fn assemble_release(
        &self,
        msg: AssembleRelease,
    ) -> Result<AssembledReleasePost, StakeEngineError> {
        self.actor.ask(msg).await.map_err(collapse_send_error)
    }

    /// The hash of the outputs the persona at `p_slot` pays on a release:
    /// its custody keys ([`super::release::release_pays`]). Public. The
    /// dispatch compares it with the bond record. An unheld slot is
    /// [`StakeEngineError::LookaheadExhausted`].
    pub(crate) async fn release_outputs_hash(
        &self,
        p_slot: PSlot,
    ) -> Result<shekyl_types::ExitOutputsHash, StakeEngineError> {
        self.actor
            .ask(ReleaseOutputsHash { p_slot })
            .await
            .map_err(collapse_send_error)
    }

    /// Assemble the full, broadcast-ready emission-claim transaction
    /// ([`AssembleEmissionClaim`]) — the emission sibling of the bond
    /// assembly path. Return-bytes-only: broadcast timing is the cadence
    /// driver's epoch-claim leg (through the `claim_dispatch` seam),
    /// outside this builder.
    pub(crate) async fn assemble_emission_claim(
        &self,
        msg: AssembleEmissionClaim,
    ) -> Result<AssembledEmissionClaim, StakeEngineError> {
        self.actor.ask(msg).await.map_err(collapse_send_error)
    }

    /// [`Self::assemble_emission_claim`] with its key made by the test
    /// ([`AssembleEmissionClaimKeyed`]).
    #[cfg(test)]
    pub(crate) async fn assemble_keyed_emission_claim(
        &self,
        msg: AssembleEmissionClaimKeyed,
    ) -> Result<AssembledEmissionClaim, StakeEngineError> {
        self.actor.ask(msg).await.map_err(collapse_send_error)
    }

    /// Assemble the full, broadcast-ready `P`→principal drain transaction
    /// ([`AssembleDrain`], F-D2 DS-PR-1) — the value-out sibling of the bond
    /// and emission assembly paths. Return-bytes-only: broadcast timing and
    /// the pending-drain record are the orchestrator's (DS-PR-2), outside this
    /// builder.
    ///
    /// The assembly is wired, so this carries no suppression; the Engine
    /// orchestrator entry (DS-PR-2) and the RPC drain entry are the remaining
    /// consumers (rule-21).
    pub(crate) async fn assemble_drain(
        &self,
        msg: AssembleDrain,
    ) -> Result<AssembledDrain, StakeEngineError> {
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

    /// Save a stake its owner has just approved and start gathering its
    /// shards ([`RequestStake`]). Returns once it is saved.
    pub(crate) async fn request_stake(&self, msg: RequestStake) -> Result<(), StakeError> {
        self.actor
            .ask(msg)
            .await
            .map_err(|e| refusal(e, stake_actor_stopped))
    }

    /// Gather a stake an earlier session left unfunded ([`ResumeStake`]).
    pub(crate) async fn resume_stake(
        &self,
        services: Arc<dyn StakeServices>,
    ) -> Result<(), StakeError> {
        self.actor
            .ask(ResumeStake { services })
            .await
            .map_err(|e| refusal(e, stake_actor_stopped))
    }

    /// Stop gathering while the wallet tries to close ([`PauseGather`]).
    pub(crate) async fn pause_gather(&self) {
        if let Err(not_running) = self.actor.ask(PauseGather).await {
            tracing::debug!(%not_running, "stake actor already stopped; nothing gathers");
        }
    }

    /// The staking scan finished a sweep ([`ScanSwept`]). It never waits: the
    /// scan's cadence does not depend on what the stake actor is doing, and a
    /// gather that misses this looks again on its own timer.
    pub(crate) fn scan_swept(&self) {
        if let Err(not_sent) = self.actor.tell(ScanSwept).try_send() {
            tracing::debug!(%not_sent, "the gather was not woken; it looks again on its timer");
        }
    }

    /// The owner agrees to fund the open stake ([`ConfirmStake`]).
    pub(crate) async fn confirm_stake(&self, msg: ConfirmStake) -> Result<(), OpenStakeError> {
        self.actor
            .ask(msg)
            .await
            .map_err(|e| refusal(e, || stake_actor_stopped().into()))
    }

    /// The owner cancels the open stake before it is funded
    /// ([`CancelStake`]).
    pub(crate) async fn cancel_stake(
        &self,
        services: Arc<dyn StakeServices>,
    ) -> Result<(), OpenStakeError> {
        self.actor
            .ask(CancelStake { services })
            .await
            .map_err(|e| refusal(e, || stake_actor_stopped().into()))
    }

    /// The owner withdraws a funded stake before its bond is signed
    /// ([`WithdrawPlan`]).
    pub(crate) async fn withdraw_plan(
        &self,
        msg: WithdrawPlan,
    ) -> Result<Withdrawal, WithdrawFailed> {
        self.actor
            .ask(msg)
            .await
            .map_err(|e| refusal(e, || WithdrawFailed::Stopped))
    }

    /// The owner stops the persona at `slot` for good ([`StopPersona`]). The
    /// outer error is an actor that is not running; the inner one is the
    /// stop's save.
    pub(crate) async fn stop_persona(
        &self,
        services: Arc<dyn StakeServices>,
        slot: PSlot,
    ) -> Result<Result<(), PersistenceError>, StakeEngineError> {
        match self.actor.ask(StopPersona { services, slot }).await {
            Ok(()) => Ok(Ok(())),
            Err(SendError::HandlerError(e)) => Ok(Err(e)),
            Err(_) => Err(StakeEngineError::StakeActorUnavailable),
        }
    }

    /// How far the open stake is, without asking the actor.
    pub(crate) fn stake_progress(&self) -> Option<StakeProgress> {
        *self.progress.borrow()
    }

    /// Retire a now-terminal bonded persona from the scan union (DQ8), wiping its
    /// key. The `witness` proves eligibility (`Release` + `W`-lapse + finality-deep)
    /// — the actor cannot re-verify, so the witness is the guard. `funded_slots`
    /// carries the caller's set of slots still holding unspent funding: the actor
    /// resolves the witness to a slot and, if funded, defers the wipe
    /// ([`RetireOutcome::SkippedFunded`], the funded-gate) rather than strand the
    /// funds. Idempotent: a persona already gone returns [`RetireOutcome::NotHeld`].
    /// The SP-5 task calls this when it confirms a persona is terminal.
    pub(crate) async fn retire_bonded_persona(
        &self,
        witness: RetirementWitness,
        funded_slots: std::sync::Arc<FundedSlots>,
    ) -> Result<RetireOutcome, StakeEngineError> {
        self.actor
            .ask(RetireBondedPersona {
                witness,
                funded_slots,
            })
            .await
            .map_err(collapse_send_error)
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
fn collapse_send_error<M>(err: SendError<M, StakeEngineError>) -> StakeEngineError {
    match err {
        SendError::HandlerError(e) => e,
        SendError::ActorNotRunning(_)
        | SendError::ActorStopped
        | SendError::MailboxFull(_)
        | SendError::Timeout(_) => StakeEngineError::StakeActorUnavailable,
    }
}

/// A handler's own refusal, or `stopped` when the actor did not answer.
fn refusal<M, E>(err: SendError<M, E>, stopped: impl FnOnce() -> E) -> E {
    match err {
        SendError::HandlerError(e) => e,
        _ => stopped(),
    }
}

fn stake_actor_stopped() -> StakeError {
    StakeError::Engine(StakeEngineError::StakeActorUnavailable.to_string())
}
