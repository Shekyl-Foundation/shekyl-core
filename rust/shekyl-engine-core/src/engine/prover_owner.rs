// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The prover owner: the wallet's membership proofs, one at a time, on a
//! thread of their own (`OWNERSHIP_ROUND.md` package 3).
//!
//! A spend's proof is two steps. The secret step, each input's SAL proof
//! from its spend secrets, runs where the keys are: the key owner for the
//! wallet's own outputs, the stake engine for a persona's. Its output is a
//! request that holds no spend key ([`SpendProofRequest`]). The long step, the range proof and the
//! membership proof, runs here: up to 81 s at the funding input cap on the
//! floor device (`BENCHMARK_ALIGNMENT.md` BA-G13). An owner that needs a
//! proof asks for it and keeps answering its own inbox while the proof runs.
//!
//! **Its own thread (`OW-R3`).** The prover runs on an [`OwnerHome`] of its
//! own, so a proof holds no worker of the runtime the wallet's other tasks
//! share and no other owner's thread.
//!
//! **The inbox (`OW-R4`).** Bounded at [`PROVER_INBOX`]. A sender that finds
//! it full waits for room; the prover waits on no owner.
//!
//! **A request whose asker has gone is not started.** An owner ends a
//! proof round by aborting the task that asked, so its proof would go to no
//! one. Each request carries a token the asking future holds ([`Asker`]);
//! the prover checks it before it starts and drops the request unproved
//! when the asker has gone. A proof already started runs to its end. An
//! owner whose round runs in a task of its own asks with a handle for that
//! round ([`ProverHandle::for_round`]) and keeps the token's strong half in
//! its record of the round ([`RoundAsking`]), so ending the round drops the
//! token in the same step, before the task's abort takes effect.
//!
//! **Secrets.** The requests carry the outputs' openings and the inputs'
//! rerandomizations and leaf blinds, which are privacy secrets. They wipe
//! when a request drops, which is when its proof is made, when it is
//! skipped, or when the prover stops with requests still queued. No long-term key reaches the
//! prover.

use std::sync::{Arc, Weak};

use kameo::actor::ActorRef;
use kameo::error::SendError;
use kameo::message::{Context, Message};
use kameo::reply::{DelegatedReply, ReplySender};
use kameo::Actor;
use shekyl_tx_builder::{
    prove_backing, prove_spend, BackingProofRequest, MembershipOnlyProof, SignedProofs,
    SpendProofRequest, TxBuilderError,
};

use super::owner_home::OwnerHome;

/// OS thread name of the prover's runtime.
const PROVER_THREAD_NAME: &str = "sk-prover";

/// How many proof requests wait in the prover's inbox. Each holds a
/// witness of up to the input cap's paths; past this many a sender waits
/// for room rather than the wallet holding more witnesses. The wallet's
/// senders are its own sends, of which only a few are in flight at once.
pub(crate) const PROVER_INBOX: usize = 8;

/// The prover has stopped, so it proved nothing: the wallet is closing, or
/// the prover fail-stopped. Terminal for the session; reopening the wallet
/// is the remedy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the wallet's prover has stopped")]
pub struct ProverStopped;

impl<M, E> From<SendError<M, E>> for ProverStopped {
    fn from(_: SendError<M, E>) -> Self {
        Self
    }
}

/// The prover. It holds nothing between requests; a test build counts the
/// proofs it started.
#[derive(Actor, Default)]
pub(crate) struct ProverActor {
    #[cfg(test)]
    begun: usize,
}

impl ProverActor {
    /// Make the proof for `reply` with `prove`, unless the asker has gone:
    /// then the request drops unproved, and nothing is answered, since no
    /// one waits. A told request has no asker either.
    #[cfg_attr(
        not(test),
        expect(
            clippy::unused_self,
            reason = "only a test build counts started proofs"
        )
    )]
    fn prove_for<T: Send + 'static>(
        &mut self,
        asker: &Asker,
        reply: Option<ReplySender<Result<T, TxBuilderError>>>,
        prove: impl FnOnce() -> Result<T, TxBuilderError>,
    ) {
        let Some(reply) = reply.filter(|_| asker.waits()) else {
            return;
        };
        #[cfg(test)]
        {
            self.begun += 1;
        }
        reply.send(prove());
    }
}

/// Whether the owner that asked for a proof still waits for it. The strong
/// half is the asking future's ([`ask_proof`]), or the owner's record of a
/// round ([`RoundAsking`]), so the token goes when that does.
pub(crate) struct Asker(Weak<()>);

/// The strong half of a round's [`Asker`] token
/// ([`ProverHandle::for_round`]). The owner keeps it in its record of the
/// round and drops it when it ends the round. Held for its drop, never
/// read.
pub(crate) struct RoundAsking(#[allow(dead_code, reason = "held for its drop")] Arc<()>);

impl Asker {
    /// Whether the asking future still runs.
    fn waits(&self) -> bool {
        self.0.strong_count() > 0
    }
}

/// Make a spend's range proof and membership proof, and check both
/// ([`prove_spend`]).
pub(crate) struct ProveSpend {
    pub(crate) request: SpendProofRequest,
    pub(crate) asker: Asker,
}

impl Message<ProveSpend> for ProverActor {
    type Reply = DelegatedReply<Result<SignedProofs, TxBuilderError>>;

    async fn handle(
        &mut self,
        msg: ProveSpend,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let (delegated, reply) = ctx.reply_sender();
        self.prove_for(&msg.asker, reply, || prove_spend(msg.request));
        delegated
    }
}

/// Make a backing's membership-only proof ([`prove_backing`]).
pub(crate) struct ProveBacking {
    pub(crate) request: BackingProofRequest,
    pub(crate) asker: Asker,
}

impl Message<ProveBacking> for ProverActor {
    type Reply = DelegatedReply<Result<MembershipOnlyProof, TxBuilderError>>;

    async fn handle(
        &mut self,
        msg: ProveBacking,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let (delegated, reply) = ctx.reply_sender();
        self.prove_for(&msg.asker, reply, || prove_backing(msg.request));
        delegated
    }
}

/// How many proofs the prover has started. Tests only: they show a request
/// whose asker has gone is never started.
#[cfg(test)]
pub(crate) struct ProofsBegun;

#[cfg(test)]
impl Message<ProofsBegun> for ProverActor {
    type Reply = usize;

    async fn handle(
        &mut self,
        _: ProofsBegun,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.begun
    }
}

/// Hold the prover until the sender is used or dropped, so the proofs asked
/// after it wait as they would behind a long proof. Tests only: they show an
/// owner answering while its proof waits.
#[cfg(test)]
pub(crate) struct HoldForTest(tokio::sync::oneshot::Receiver<()>);

#[cfg(test)]
impl Message<HoldForTest> for ProverActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: HoldForTest,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        // Released, or the test dropped its sender: either lets it go.
        let _released = msg.0.await;
    }
}

/// A handle to the prover. Cloned to every owner that needs a proof; the
/// prover's runtime lives while any handle does.
#[derive(Clone)]
pub(crate) struct ProverHandle {
    actor: ActorRef<ProverActor>,
    /// The round this handle asks for ([`Self::for_round`]); `None` asks
    /// for the asking future, which then holds the token itself.
    round: Option<Weak<()>>,
    /// Keeps the prover's runtime alive for as long as a handle does: held
    /// for its drop, never read.
    _home: Arc<OwnerHome>,
}

impl ProverHandle {
    /// Start the prover on an [`OwnerHome`] of its own, with an inbox of
    /// [`PROVER_INBOX`]. Needs no runtime of the caller's.
    pub(crate) fn spawn() -> Self {
        let home = OwnerHome::start(PROVER_THREAD_NAME);
        let (started, owner) = std::sync::mpsc::sync_channel(1);
        home.runtime().spawn(async move {
            started
                .send(<ProverActor as kameo::actor::Spawn>::spawn_with_mailbox(
                    ProverActor::default(),
                    kameo::mailbox::bounded(PROVER_INBOX),
                ))
                .expect("the spawning task is still waiting for its owner");
        });
        let actor = owner.recv().expect("the prover runtime accepted its owner");
        Self {
            actor,
            round: None,
            _home: Arc::new(home),
        }
    }

    /// A handle that asks for one round, and the round's token. The owner
    /// keeps the [`RoundAsking`] in its record of the round; a request this
    /// handle sends after the owner dropped it, or still in the inbox when
    /// it does, is never started.
    pub(crate) fn for_round(&self) -> (Self, RoundAsking) {
        let held = Arc::new(());
        let handle = Self {
            round: Some(Arc::downgrade(&held)),
            ..self.clone()
        };
        (handle, RoundAsking(held))
    }

    /// A spend's proofs from the key owner's half. The caller waits; the
    /// prover's thread does the work.
    ///
    /// # Errors
    ///
    /// [`ProverStopped`] when the prover has stopped. The inner error is the
    /// builder's refusal of the proofs or their self-verify.
    pub(crate) async fn prove_spend(
        &self,
        request: SpendProofRequest,
    ) -> Result<Result<SignedProofs, TxBuilderError>, ProverStopped> {
        ask_proof(&self.actor, self.round.as_ref(), |asker| ProveSpend {
            request,
            asker,
        })
        .await
    }

    /// A backing's membership-only proof from the key owner's half.
    ///
    /// # Errors
    ///
    /// As [`Self::prove_spend`].
    pub(crate) async fn prove_backing(
        &self,
        request: BackingProofRequest,
    ) -> Result<Result<MembershipOnlyProof, TxBuilderError>, ProverStopped> {
        ask_proof(&self.actor, self.round.as_ref(), |asker| ProveBacking {
            request,
            asker,
        })
        .await
    }

    /// Hold the prover until the returned sender is used or dropped
    /// ([`HoldForTest`]). The proofs asked after this wait behind it.
    #[cfg(test)]
    pub(crate) async fn hold_for_test(&self) -> tokio::sync::oneshot::Sender<()> {
        let (release, held) = tokio::sync::oneshot::channel();
        self.actor
            .tell(HoldForTest(held))
            .await
            .expect("the prover is running");
        release
    }

    /// How many proofs the prover has started ([`ProofsBegun`]).
    #[cfg(test)]
    pub(crate) async fn proofs_begun(&self) -> usize {
        self.actor
            .ask(ProofsBegun)
            .await
            .expect("the prover is running")
    }

    /// The prover's free inbox places. Read when the inbox is empty, this
    /// is [`PROVER_INBOX`].
    #[cfg(test)]
    pub(crate) fn free_places(&self) -> usize {
        self.actor
            .mailbox_sender()
            .capacity()
            .expect("the prover's inbox is bounded")
    }

    /// Stop the prover after the requests already in its inbox, and wait
    /// for it. A handle used afterwards answers [`ProverStopped`].
    pub(crate) async fn shutdown(&self) {
        if let Err(not_running) = self.actor.stop_gracefully().await {
            tracing::debug!(?not_running, "the prover is already stopping");
        }
        self.actor.wait_for_shutdown().await;
    }
}

/// Ask the prover, keeping the builder's refusal apart from a stopped
/// prover. kameo hands a handler's `Err` to the asker as
/// [`SendError::HandlerError`]; every other send error means the prover is
/// gone. The request made by `msg` carries an [`Asker`] token: `round`'s,
/// or one this future holds, so a caller that drops the future leaves a
/// request the prover will not start.
async fn ask_proof<M, T>(
    actor: &ActorRef<ProverActor>,
    round: Option<&Weak<()>>,
    msg: impl FnOnce(Asker) -> M,
) -> Result<Result<T, TxBuilderError>, ProverStopped>
where
    ProverActor: Message<M, Reply = DelegatedReply<Result<T, TxBuilderError>>>,
    M: Send + 'static,
    T: Send + 'static,
{
    let (asker, waiting) = match round {
        Some(round) => (Asker(round.clone()), None),
        None => {
            let waiting = Arc::new(());
            (Asker(Arc::downgrade(&waiting)), Some(waiting))
        }
    };
    let asked = actor.ask(msg(asker)).await;
    drop(waiting);
    match asked {
        Ok(proved) => Ok(Ok(proved)),
        Err(SendError::HandlerError(refused)) => Ok(Err(refused)),
        Err(stopped) => Err(ProverStopped::from(stopped)),
    }
}
