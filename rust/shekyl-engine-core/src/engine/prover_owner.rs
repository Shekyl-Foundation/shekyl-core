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
//! **The inbox (`OW-R4`).** At most [`PROVER_INBOX`] requests wait unstarted.
//! A sender that finds no place free waits for one; the prover waits on no
//! owner.
//!
//! **The order (`STAKE_LIFECYCLE.md` §6.6, `SLO-C3`).** The prover takes its
//! requests from the inbox as they come and proves one at a time on its
//! runtime's blocking thread. A request in turn starts before any background
//! claim's not yet started; a proof already running is not interrupted.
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

/// The order a waiting proof is taken in (`STAKE_LIFECYCLE.md` §6.6, "The
/// prover's order"; `SLO-C3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProofClass {
    /// Taken in the order asked, ahead of every background claim's.
    InTurn,
    /// A background claim's: taken only when no other proof waits. A proof
    /// already started runs to its end.
    BackgroundClaim,
}

/// A request the prover has taken from its inbox and not yet started.
struct Waiting {
    /// `None` for a hold, which no owner asked for.
    asker: Option<Asker>,
    /// The request's place: returned when the proof starts, so the places
    /// count the requests not yet started, as the inbox did.
    place: tokio::sync::OwnedSemaphorePermit,
    /// The proof, answering its asker.
    work: Box<dyn FnOnce() + Send>,
}

/// The prover. It keeps the requests it has not started, in their order,
/// and proves one at a time on its runtime's blocking thread, so its inbox
/// is read while a proof runs. A test build counts the proofs it started.
#[derive(Actor, Default)]
pub(crate) struct ProverActor {
    /// Requests in turn, oldest first.
    in_turn: std::collections::VecDeque<Waiting>,
    /// Background claims' requests, oldest first.
    background: std::collections::VecDeque<Waiting>,
    /// A proof is running.
    running: bool,
    #[cfg(test)]
    begun: usize,
}

impl ProverActor {
    /// Keep `work` until its turn, unless no one waits for its answer: a
    /// told request has no asker, and its proof would go to no one.
    fn take<T: Send + 'static>(
        &mut self,
        me: ActorRef<Self>,
        class: ProofClass,
        asker: Asker,
        place: tokio::sync::OwnedSemaphorePermit,
        reply: Option<ReplySender<Result<T, TxBuilderError>>>,
        prove: impl FnOnce() -> Result<T, TxBuilderError> + Send + 'static,
    ) {
        let Some(reply) = reply else {
            return;
        };
        self.keep(
            me,
            class,
            Waiting {
                asker: Some(asker),
                place,
                work: Box::new(move || reply.send(prove())),
            },
        );
    }

    fn keep(&mut self, me: ActorRef<Self>, class: ProofClass, waiting: Waiting) {
        match class {
            ProofClass::InTurn => self.in_turn.push_back(waiting),
            ProofClass::BackgroundClaim => self.background.push_back(waiting),
        }
        self.start_next(me);
    }

    /// Start the next request whose asker still waits, in turn before
    /// background, unless a proof is running. A request whose asker has gone
    /// drops unproved, and nothing is answered, since no one waits.
    fn start_next(&mut self, me: ActorRef<Self>) {
        if self.running {
            return;
        }
        let next = loop {
            let Some(waiting) = self
                .in_turn
                .pop_front()
                .or_else(|| self.background.pop_front())
            else {
                return;
            };
            if waiting.asker.as_ref().is_none_or(Asker::waits) {
                break waiting;
            }
        };
        #[cfg(test)]
        if next.asker.is_some() {
            self.begun += 1;
        }
        let Waiting { place, work, .. } = next;
        drop(place);
        self.running = true;
        tokio::spawn(async move {
            // A proof that panicked dropped its answer, so its asker hears
            // the prover stopped; the next request starts all the same.
            let _proved = tokio::task::spawn_blocking(work).await;
            // The prover stopped: nothing is left to start.
            let _told = me.tell(ProofEnded).await;
        });
    }
}

/// The running proof ended: start the next.
struct ProofEnded;

impl Message<ProofEnded> for ProverActor {
    type Reply = ();

    async fn handle(&mut self, _: ProofEnded, ctx: &mut Context<Self, Self::Reply>) -> Self::Reply {
        self.running = false;
        self.start_next(ctx.actor_ref().clone());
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
    pub(crate) class: ProofClass,
    pub(crate) place: tokio::sync::OwnedSemaphorePermit,
}

impl Message<ProveSpend> for ProverActor {
    type Reply = DelegatedReply<Result<SignedProofs, TxBuilderError>>;

    async fn handle(
        &mut self,
        msg: ProveSpend,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let (delegated, reply) = ctx.reply_sender();
        let me = ctx.actor_ref().clone();
        let ProveSpend {
            request,
            asker,
            class,
            place,
        } = msg;
        self.take(me, class, asker, place, reply, move || prove_spend(request));
        delegated
    }
}

/// Make a backing's membership-only proof ([`prove_backing`]).
pub(crate) struct ProveBacking {
    pub(crate) request: BackingProofRequest,
    pub(crate) asker: Asker,
    pub(crate) class: ProofClass,
    pub(crate) place: tokio::sync::OwnedSemaphorePermit,
}

impl Message<ProveBacking> for ProverActor {
    type Reply = DelegatedReply<Result<MembershipOnlyProof, TxBuilderError>>;

    async fn handle(
        &mut self,
        msg: ProveBacking,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let (delegated, reply) = ctx.reply_sender();
        let me = ctx.actor_ref().clone();
        let ProveBacking {
            request,
            asker,
            class,
            place,
        } = msg;
        self.take(me, class, asker, place, reply, move || {
            prove_backing(request)
        });
        delegated
    }
}

/// How many asked-for proofs the prover has started; a test's hold or mark
/// is not one. Tests only: they show a request whose asker has gone is
/// never started.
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
pub(crate) struct HoldForTest {
    held: tokio::sync::oneshot::Receiver<()>,
    place: tokio::sync::OwnedSemaphorePermit,
}

#[cfg(test)]
impl Message<HoldForTest> for ProverActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: HoldForTest,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let HoldForTest { held, place } = msg;
        let me = ctx.actor_ref().clone();
        self.keep(
            me,
            ProofClass::InTurn,
            Waiting {
                asker: None,
                place,
                // Released, or the test dropped its sender: either lets it go.
                work: Box::new(move || {
                    let _released = held.blocking_recv();
                }),
            },
        );
    }
}

/// Note `mark` in `log` when its turn comes, as a proof of `class` would
/// start. Tests only: they show the order the prover takes its requests in.
#[cfg(test)]
pub(crate) struct MarkForTest {
    class: ProofClass,
    mark: u32,
    log: Arc<std::sync::Mutex<Vec<u32>>>,
    place: tokio::sync::OwnedSemaphorePermit,
}

#[cfg(test)]
impl Message<MarkForTest> for ProverActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: MarkForTest,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let MarkForTest {
            class,
            mark,
            log,
            place,
        } = msg;
        let me = ctx.actor_ref().clone();
        self.keep(
            me,
            class,
            Waiting {
                asker: None,
                place,
                work: Box::new(move || log.lock().expect("the log").push(mark)),
            },
        );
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
    /// The order this handle's requests are taken in.
    class: ProofClass,
    /// The places for requests not yet started, [`PROVER_INBOX`] of them,
    /// shared by every handle: a sender that finds none free waits for one.
    places: Arc<tokio::sync::Semaphore>,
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
            class: ProofClass::InTurn,
            places: Arc::new(tokio::sync::Semaphore::new(PROVER_INBOX)),
            _home: Arc::new(home),
        }
    }

    /// A handle that asks for one round, and the round's token. The owner
    /// keeps the [`RoundAsking`] in its record of the round; a request this
    /// handle sends after the owner dropped it, or still in the inbox when
    /// it does, is never started.
    pub(crate) fn for_round(&self) -> (Self, RoundAsking) {
        self.round_of(ProofClass::InTurn)
    }

    /// As [`Self::for_round`], for a background claim's round: its proofs
    /// are taken only when no other proof waits (§6.6, `SLO-C3`).
    pub(crate) fn for_claim_round(&self) -> (Self, RoundAsking) {
        self.round_of(ProofClass::BackgroundClaim)
    }

    fn round_of(&self, class: ProofClass) -> (Self, RoundAsking) {
        let held = Arc::new(());
        let handle = Self {
            round: Some(Arc::downgrade(&held)),
            class,
            ..self.clone()
        };
        (handle, RoundAsking(held))
    }

    /// A place for one request not yet started, waited for when none is
    /// free.
    async fn place(&self) -> Result<tokio::sync::OwnedSemaphorePermit, ProverStopped> {
        self.places
            .clone()
            .acquire_owned()
            .await
            .map_err(|_closed| ProverStopped)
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
        let place = self.place().await?;
        let class = self.class;
        ask_proof(&self.actor, self.round.as_ref(), |asker| ProveSpend {
            request,
            asker,
            class,
            place,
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
        let place = self.place().await?;
        let class = self.class;
        ask_proof(&self.actor, self.round.as_ref(), |asker| ProveBacking {
            request,
            asker,
            class,
            place,
        })
        .await
    }

    /// Hold the prover until the returned sender is used or dropped
    /// ([`HoldForTest`]). The proofs asked after this wait behind it.
    #[cfg(test)]
    pub(crate) async fn hold_for_test(&self) -> tokio::sync::oneshot::Sender<()> {
        let (release, held) = tokio::sync::oneshot::channel();
        let place = self.place().await.expect("the prover is running");
        self.actor
            .tell(HoldForTest { held, place })
            .await
            .expect("the prover is running");
        release
    }

    /// Queue a mark of `class` ([`MarkForTest`]).
    #[cfg(test)]
    pub(crate) async fn mark_for_test(
        &self,
        class: ProofClass,
        mark: u32,
        log: Arc<std::sync::Mutex<Vec<u32>>>,
    ) {
        let place = self.place().await.expect("the prover is running");
        self.actor
            .tell(MarkForTest {
                class,
                mark,
                log,
                place,
            })
            .await
            .expect("the prover is running");
    }

    /// How many proofs the prover has started ([`ProofsBegun`]).
    #[cfg(test)]
    pub(crate) async fn proofs_begun(&self) -> usize {
        self.actor
            .ask(ProofsBegun)
            .await
            .expect("the prover is running")
    }

    /// The prover's free places for requests not yet started. With none
    /// waiting, this is [`PROVER_INBOX`].
    #[cfg(test)]
    pub(crate) fn free_places(&self) -> usize {
        self.places.available_permits()
    }

    /// Stop the prover and wait for it. A proof already running ends; a
    /// request not yet started drops unproved, wiping its secrets, and its
    /// asker hears [`ProverStopped`], as a handle used afterwards does.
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

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::{ProofClass, ProverHandle, PROVER_INBOX};

    /// Wait until `count` requests wait unstarted.
    async fn waiting(prover: &ProverHandle, count: usize) {
        tokio::time::timeout(Duration::from_secs(60), async {
            while prover.free_places() != PROVER_INBOX - count {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the requests reach the prover");
    }

    /// §6.6, "The prover's order" (`SLO-C3`): behind a running proof, every
    /// request in turn is taken before any background claim's, and each
    /// class keeps its own order. Red edit: pop `background` before
    /// `in_turn` in `ProverActor::start_next`.
    #[tokio::test(flavor = "multi_thread")]
    async fn requests_in_turn_go_before_background_claims() {
        let prover = ProverHandle::spawn();
        let release = prover.hold_for_test().await;
        waiting(&prover, 0).await;
        let log = Arc::new(Mutex::new(Vec::new()));
        for (class, mark) in [
            (ProofClass::BackgroundClaim, 1),
            (ProofClass::InTurn, 2),
            (ProofClass::BackgroundClaim, 3),
            (ProofClass::InTurn, 4),
        ] {
            prover.mark_for_test(class, mark, log.clone()).await;
        }
        waiting(&prover, 4).await;
        assert!(log.lock().expect("the log").is_empty(), "behind the hold");
        release.send(()).expect("the hold waits");
        waiting(&prover, 0).await;
        tokio::time::timeout(Duration::from_secs(60), async {
            while log.lock().expect("the log").len() < 4 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("every mark is taken");
        assert_eq!(*log.lock().expect("the log"), vec![2, 4, 1, 3]);
        prover.shutdown().await;
    }
}
