// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! AssembleDrain: the keyed half in the handler, the proofs on the
//! prover ([`super::proving`]), the finish when they come back.

use kameo::actor::ActorRef;
use kameo::message::{Context, Message};
use kameo::reply::{DelegatedReply, ReplySender};
use shekyl_tx_builder::{SignedProofs, SpendProofRequest};

use crate::engine::drain_assembly::{
    finish_drain_tx, prepare_drain, AssembleDrain, AssembledDrain, DrainAssemblyError, DrainRest,
    PreparedDrain,
};

use super::actor::StakeEngine;
use super::proving::{answer, prove_spend, Proving, SpendFinish};
use super::types::*;
use crate::engine::prover_owner::ProverHandle;

// ---------------------------------------------------------------------------
// F-D2 DS-PR-1 — AssembleDrain: the P→principal value-out message
// ---------------------------------------------------------------------------

/// What a drain keeps in the actor while it is proved.
pub(super) struct DrainFinish {
    rest: DrainRest,
    reply: Option<ReplySender<Result<AssembledDrain, StakeEngineError>>>,
}

/// The drain's proof round: the request, proved on the prover.
fn prove_drain(prover: ProverHandle, request: SpendProofRequest) -> Proving<SignedProofs> {
    Box::pin(async move {
        prove_spend(&prover, request, |e| {
            DrainAssemblyError::build("drain proving", e).into()
        })
        .await
    })
}

impl Message<AssembleDrain> for StakeEngine {
    type Reply = DelegatedReply<Result<AssembledDrain, StakeEngineError>>;

    async fn handle(
        &mut self,
        msg: AssembleDrain,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let (delegated, reply) = ctx.reply_sender();
        self.start_drain(msg, reply, ctx.actor_ref(), prove_drain);
        delegated
    }
}

/// Test-only: a drain whose proof round panics, for the fail-stop of a
/// panic while proving.
#[cfg(test)]
pub(crate) struct DrainPanickingWhileProved(pub(crate) AssembleDrain);

#[cfg(test)]
impl Message<DrainPanickingWhileProved> for StakeEngine {
    type Reply = DelegatedReply<Result<AssembledDrain, StakeEngineError>>;

    async fn handle(
        &mut self,
        msg: DrainPanickingWhileProved,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let (delegated, reply) = ctx.reply_sender();
        self.start_drain(msg.0, reply, ctx.actor_ref(), |_prover, _request| {
            Box::pin(async { panic!("test-injected panic while a drain is proved") })
        });
        delegated
    }
}

impl StakeEngine {
    /// Make the drain's keyed half, then prove it with `prove` in a task of
    /// its own; a refusal is answered at once.
    fn start_drain(
        &mut self,
        msg: AssembleDrain,
        reply: Option<ReplySender<Result<AssembledDrain, StakeEngineError>>>,
        actor: &ActorRef<Self>,
        prove: fn(ProverHandle, SpendProofRequest) -> Proving<SignedProofs>,
    ) {
        // The slot is checked now, as the message arrives (no entry-seam
        // draw), then the held bundle is borrowed for the keyed half
        // (`drain_assembly::prepare_drain`). `keys` never crosses the actor
        // boundary (rule 36); the proofs are made on the prover while the
        // mailbox answers.
        let slot = msg.p_slot;
        let prepared = self.held_keys(slot).and_then(|keys| {
            prepare_drain(
                keys,
                &msg.dest,
                msg.funding,
                &msg.tree_ctx,
                msg.priced,
                self.network.id(),
            )
        });
        match prepared {
            Ok(PreparedDrain { request, rest }) => {
                let finish = DrainFinish { rest, reply };
                let (prover, asking) = self.prover.for_round();
                let proving = prove(prover, request);
                self.prove_then(slot, (proving, asking), SpendFinish::Drain(finish), actor);
            }
            Err(refused) => answer(reply, Err(refused)),
        }
    }
}

impl StakeEngine {
    /// The drain's proofs are back: complete it under the persona's bundle
    /// and answer the ask. A change to the slot ended the round before this
    /// (`super::proving`), so the slot is still the one the drain began with.
    pub(super) fn finish_drain(
        &mut self,
        slot: PSlot,
        finish: DrainFinish,
        proofs: Result<SignedProofs, StakeEngineError>,
    ) {
        let DrainFinish { rest, reply } = finish;
        let finished = proofs.and_then(|signed| {
            let keys = self.held_keys(slot)?;
            finish_drain_tx(keys, rest, signed, self.network.id())
        });
        answer(reply, finished);
    }
}

impl DrainFinish {
    /// Answer the ask with why the round ended.
    pub(super) fn refuse(self, ended: StakeEngineError) {
        answer(self.reply, Err(ended));
    }
}
