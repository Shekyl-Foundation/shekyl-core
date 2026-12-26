// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The spends the stake engine assembles are proved on the wallet's prover,
//! never in a handler (`OWNERSHIP_ROUND.md` `OW-R5`, package 3).
//!
//! A drain, a bond post, a release and an emission claim each prove for up
//! to tens of seconds on the floor device, and a serving persona's receipt
//! signatures wait in the same mailbox. So a handler makes the keyed
//! half of the spend (its SAL proofs, and everything else that needs a
//! persona secret), keeps what it still needs here ([`Waiting`]), and hands
//! the proof requests to a task ([`StakeEngine::prove_then`]). The task asks
//! the prover and brings the proofs back as a message ([`Proved`]), whose
//! handler finishes the spend and answers the original ask. Secrets never
//! leave the actor; the requests carry none (`SpendProofRequest`).
//!
//! The owner ends a slot's rounds in the handler that changes the slot
//! ([`StakeEngine::end_rounds_of`]): a retire, a serving change, an ended
//! persona, or the stake engine's stop. It aborts the
//! task, answers the ask with the reason ([`RoundEnd`]) and forgets the
//! round, so nothing is compared when the proofs come back: a [`Proved`] for
//! a round that is no longer there is dropped, and the mailbox's order
//! covers one already queued behind the change. A round asks the prover with
//! a handle for that round, and its record holds the round's token
//! ([`RoundAsking`]): ending the round drops it in the same step, and the
//! prover does not start a request whose round has ended. A proof it has
//! already started runs to its end, and its answer goes to no one.
//!
//! **A bond post's input.** Nothing else selects it while the post is
//! proved. The post spends the one output its plan's funding send paid, and
//! the plan reserves it (`PendingPostBlock::reserved_gindexes`) until the
//! signed post takes the plan's place in one mutation
//! (`PendingPostBlock::sign_plan`); a post signed again keeps its own
//! reservation. Every other spend of a persona's outputs, a drain, a claim
//! and a release, selects only unreserved ones. The owner's withdrawal of
//! the plan frees the output while the post is proved, and the post then
//! finds its plan gone and is dropped unsent.
//!
//! **Withdrawal while proving.** The withdrawal does not end the post's
//! round: the proof runs on, its answer is wasted, and the post is dropped
//! unsent as above. That is safe, since nothing is sent and the freed
//! output is spent by nothing the dropped post holds. It is one cell of the
//! stake lifecycle table (OW-R5 package 12, `STAKE_LIFECYCLE.md`), whose
//! owner decides every event on its own state.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;

use kameo::actor::ActorRef;
use kameo::message::{Context, Message};
use kameo::reply::ReplySender;
use shekyl_tx_builder::{SignedProofs, SpendProofRequest, TxBuilderError};
use tokio::task::JoinHandle;

use super::actor::StakeEngine;
use super::bond_post_assemble::BondPostFinish;
use super::claim::ClaimFinish;
use super::drain::DrainFinish;
use super::types::{PSlot, RoundEnd, StakeEngineError};
use crate::engine::prover_owner::{ProverHandle, RoundAsking};

/// A proof round: the requests, already made, and the prover to ask.
pub(super) type Proving<P> = Pin<Box<dyn Future<Output = Result<P, StakeEngineError>> + Send>>;

/// A proof round and the token of the handle it asks with
/// ([`ProverHandle::for_round`]), which the round's record holds.
pub(super) type AskingRound<P> = (Proving<P>, RoundAsking);

/// What a handler keeps in the actor while its spend is proved, and the ask
/// it answers. Each kind of round has its own proofs, so a finish is only
/// ever handed its own.
pub(super) trait Round: Sized + Send + 'static {
    /// What the round's task brings back.
    type Proofs: Send + 'static;

    /// The rounds of this kind in flight.
    fn waiting(proofs: &mut ProofsInFlight) -> &mut BTreeMap<u64, Waiting<Self>>;

    /// Complete the spend under the bundle of the persona at `slot` and
    /// answer the ask.
    fn finish(
        self,
        engine: &mut StakeEngine,
        slot: PSlot,
        proofs: Result<Self::Proofs, StakeEngineError>,
    );

    /// Answer the ask with why the round ended before its proofs came back.
    fn refuse(self, ended: StakeEngineError);
}

/// A drain's, a bond post's or a release's round: one spend's proofs.
pub(super) enum SpendFinish {
    Drain(DrainFinish),
    BondPost(BondPostFinish),
}

impl Round for SpendFinish {
    type Proofs = SignedProofs;

    fn waiting(proofs: &mut ProofsInFlight) -> &mut BTreeMap<u64, Waiting<Self>> {
        &mut proofs.spends
    }

    fn finish(
        self,
        engine: &mut StakeEngine,
        slot: PSlot,
        proofs: Result<SignedProofs, StakeEngineError>,
    ) {
        match self {
            Self::Drain(finish) => engine.finish_drain(slot, finish, proofs),
            Self::BondPost(finish) => engine.finish_bond_post(slot, finish, proofs),
        }
    }

    fn refuse(self, ended: StakeEngineError) {
        match self {
            Self::Drain(finish) => finish.refuse(ended),
            Self::BondPost(finish) => finish.refuse(ended),
        }
    }
}

impl Round for Box<ClaimFinish> {
    type Proofs = Box<super::claim::ClaimProofs>;

    fn waiting(proofs: &mut ProofsInFlight) -> &mut BTreeMap<u64, Waiting<Self>> {
        &mut proofs.claims
    }

    fn finish(
        self,
        engine: &mut StakeEngine,
        slot: PSlot,
        proofs: Result<Self::Proofs, StakeEngineError>,
    ) {
        engine.finish_claim(slot, *self, proofs);
    }

    fn refuse(self, ended: StakeEngineError) {
        self.refuse_claim(ended);
    }
}

/// The proof rounds in flight, by ticket.
#[derive(Default)]
pub(super) struct ProofsInFlight {
    next: u64,
    spends: BTreeMap<u64, Waiting<SpendFinish>>,
    claims: BTreeMap<u64, Waiting<Box<ClaimFinish>>>,
}

/// One round in flight.
pub(super) struct Waiting<R> {
    /// The persona whose spend it is: a change to the slot ends the round.
    slot: PSlot,
    task: JoinHandle<()>,
    finish: R,
    /// The round's token: its requests to the prover are started only
    /// while this is held, so ending the round stops them in this step.
    _asking: RoundAsking,
}

/// End the rounds in `rounds` that `ends` picks: abort each task, answer its
/// ask with `why`, and forget it. The aborted tasks, for a caller that waits
/// for them to be gone.
fn end_rounds<R: Round>(
    rounds: &mut BTreeMap<u64, Waiting<R>>,
    ends: impl Fn(PSlot) -> bool,
    why: RoundEnd,
) -> Vec<JoinHandle<()>> {
    let ended: Vec<u64> = rounds
        .iter()
        .filter(|(_, waiting)| ends(waiting.slot))
        .map(|(ticket, _)| *ticket)
        .collect();
    ended
        .into_iter()
        .filter_map(|ticket| rounds.remove(&ticket))
        .map(|waiting| {
            waiting.task.abort();
            waiting.finish.refuse(StakeEngineError::RoundEnded {
                slot: waiting.slot,
                why,
            });
            waiting.task
        })
        .collect()
}

/// Ask the prover for one spend's proofs. `refused` names the builder's
/// refusal in the spend's own taxonomy.
pub(super) async fn prove_spend(
    prover: &ProverHandle,
    request: SpendProofRequest,
    refused: impl FnOnce(TxBuilderError) -> StakeEngineError,
) -> Result<SignedProofs, StakeEngineError> {
    match prover.prove_spend(request).await {
        Ok(proved) => proved.map_err(refused),
        Err(_stopped) => Err(StakeEngineError::ProverStopped),
    }
}

/// Answer an ask; a told message has no one to answer.
pub(super) fn answer<R: kameo::Reply>(reply: Option<ReplySender<R>>, value: R) {
    if let Some(reply) = reply {
        reply.send(value);
    }
}

impl StakeEngine {
    /// Run `proving` off the mailbox for the persona at `slot`, and `finish`
    /// when it is done. `asking` is the token of the handle `proving` asks
    /// with ([`ProverHandle::for_round`]); the round's record holds it.
    pub(super) fn prove_then<R: Round>(
        &mut self,
        slot: PSlot,
        (proving, asking): AskingRound<R::Proofs>,
        finish: R,
        actor: &ActorRef<Self>,
    ) where
        Self: Message<Proved<R>>,
    {
        let ticket = self.proofs.next;
        self.proofs.next = self.proofs.next.wrapping_add(1);
        let actor = actor.downgrade();
        let task = tokio::spawn(async move {
            let ended = CatchPanic(proving).await;
            if let Some(owner) = actor.upgrade() {
                let _told = owner
                    .tell(Proved::<R> {
                        ticket,
                        proofs: ended.map_err(|()| TaskPanicked("proof")),
                    })
                    .await;
            }
        });
        R::waiting(&mut self.proofs).insert(
            ticket,
            Waiting {
                slot,
                task,
                finish,
                _asking: asking,
            },
        );
    }

    /// End every round of the persona at `slot` (the module doc): the handler
    /// that changes the slot calls it, in the same step as the change.
    pub(super) fn end_rounds_of(&mut self, slot: PSlot, why: RoundEnd) {
        let ends = |of: PSlot| of == slot;
        drop(end_rounds(&mut self.proofs.spends, ends, why));
        drop(end_rounds(&mut self.proofs.claims, ends, why));
    }

    /// End every round, answering each with the stake engine's stop, and wait
    /// until each task is gone. Only the actor's stop does this.
    pub(super) async fn stop_proofs(&mut self) {
        let why = RoundEnd::EngineStopped;
        let mut tasks = end_rounds(&mut self.proofs.spends, |_| true, why);
        tasks.extend(end_rounds(&mut self.proofs.claims, |_| true, why));
        for task in tasks {
            // Cancelled, or it panicked and the hook has logged it.
            let _ended = task.await;
        }
    }
}

/// Test-only: how many proof rounds are in flight.
#[cfg(test)]
pub(crate) struct ProofRoundsInFlight;

#[cfg(test)]
impl Message<ProofRoundsInFlight> for StakeEngine {
    type Reply = usize;

    async fn handle(
        &mut self,
        _msg: ProofRoundsInFlight,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.proofs.spends.len() + self.proofs.claims.len()
    }
}

/// A proof round is done.
pub(super) struct Proved<R: Round> {
    ticket: u64,
    proofs: Result<Result<R::Proofs, StakeEngineError>, TaskPanicked>,
}

impl<R: Round> Message<Proved<R>> for StakeEngine {
    /// A round whose task panicked stops the stake engine: it is told, so the
    /// error is the fail-stop (`on_panic`) a panic in a handler would have had.
    type Reply = Result<(), TaskPanicked>;

    async fn handle(
        &mut self,
        msg: Proved<R>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        // A panic is a fault of the code, whatever became of its round.
        let proofs = msg.proofs?;
        // Ended by a change to its slot: the ask is answered already.
        if let Some(waiting) = R::waiting(&mut self.proofs).remove(&msg.ticket) {
            waiting.finish.finish(self, waiting.slot, proofs);
        }
        Ok(())
    }
}

/// A task of the stake engine panicked. It is told, so the error stops the
/// stake engine (`on_panic`): the fail-stop a panic in its own handler would
/// have had.
#[derive(Debug, thiserror::Error)]
#[error("the stake engine's {0} task panicked; the stake engine stops")]
pub(super) struct TaskPanicked(pub(super) &'static str);

/// A future that ends with `Err` where the one it runs panics, so a task's
/// end is told to its owner however it ends. Nothing that waits behind the
/// task waits for ever.
pub(super) struct CatchPanic<F: ?Sized>(pub(super) Pin<Box<F>>);

impl<F: Future + ?Sized> Future for CatchPanic<F> {
    type Output = Result<F::Output, ()>;

    fn poll(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let polled =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.0.as_mut().poll(cx)));
        match polled {
            Ok(std::task::Poll::Ready(ended)) => std::task::Poll::Ready(Ok(ended)),
            Ok(std::task::Poll::Pending) => std::task::Poll::Pending,
            Err(_panic) => std::task::Poll::Ready(Err(())),
        }
    }
}
