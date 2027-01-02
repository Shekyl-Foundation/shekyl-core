// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The stake lifecycle's owner, hosted by the stake engine
//! (`STAKE_LIFECYCLE.md` §3, `SLO-5`, `SLO-6`).
//!
//! The stake engine holds a [`Host`] and the tasks that carry its effects
//! out. A handler never waits on the world (`OW-R4`): an effect that reads
//! or acts on it runs in a task here, and the task's answer comes back to
//! the actor as an [`OwnerMsg`], which the host takes as its next event.
//!
//! Every task answers. A task that panics answers the failure its effect
//! names (a save that wrote nothing, a round that failed, a park the ledger
//! refused), so no round sits with its coins reserved and no save slot
//! stays full. A task the owner ends (a round's end, the actor's stop)
//! answers nothing.
//!
//! # Its longest step
//!
//! A read of the stake engine waits behind its queue, so the owner's longest
//! step is the longest a read waits (`OW-R2`, `STAKE_LIFECYCLE.md` `SLO-1`).
//! On the floor device (a Raspberry Pi 4, its files on the microSD card;
//! `owner_step_time_tests`, three passes, 2027-01-02), in a wallet of sixteen
//! personas with 32 saved transactions of 32 KiB and 1,000 kept endings, a
//! tick's own step takes a median of 5.1 ms and at most 6.3 ms, and a read
//! waits at most 6.6 ms, at the heaviest tick too, where every saved record
//! ends one save after another; a tick in a hold takes at most 3.5 ms. The
//! pending file's seal runs in a task, outside the step: reading that file
//! and writing it back takes a median of 102 ms, with a tail of 2.6 s on the
//! card, and only an ask that needs its save confirmed waits for it. Against
//! the receipt's 30 s and the inbox's 64, the step is not the limit.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use kameo::actor::{ActorRef, WeakRecipient};
use shekyl_engine_file::Durability;
use shekyl_engine_state::pending_post_block::RecordKind;
use shekyl_types::{BlockHeight, ChainCount, PCanonicalId, PSlot, TxHash};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

use super::super::emission_source::BondReading;
use super::super::owner_world::claim::ClaimRound;
use super::super::owner_world::reference::{NoReference, ReferenceRule};
use super::super::owner_world::OwnerWorld;
use super::super::stake_lifecycle::{
    Effect, FundingId, Host, LedgerAsk, NodeAnswer, ProofResult, ReferenceBlock, RoundId,
    SaveCause, SaveOutcome, SaveReport, WorldEvent,
};
use super::owner_claims::{ClaimAlarms, ClaimRoundRead};
use super::owner_funding::{Funding, FundingAnswer, PlanOrder};
use super::owner_host::Written;
use super::StakeEngine;

/// A task's answer, for the host.
#[derive(Debug)]
pub(crate) enum OwnerMsg {
    /// An event from the world.
    Event(WorldEvent),
    /// A save's report.
    Saved(SaveReport),
    /// A round's answer, and what a claim round read for the
    /// claims-behind alarm.
    Round { round: RoundId, done: RoundDone },
    /// The ledger owner's answer to a park, and the ask it answers: the
    /// stake engine tags a recorded bond and wipes a retired persona's
    /// keys before the host hears it (`D1`, `D2`).
    Ledger {
        slot: PSlot,
        ask: LedgerAsk,
        ok: bool,
    },
    /// A funding round's answer (`owner_funding.rs`).
    Funding {
        funding: FundingId,
        answer: FundingAnswer,
    },
}

/// What a task's answer asks of the stake engine.
pub(super) enum Taken {
    /// The effects the host's next step asks for.
    Effects(Vec<Effect>),
    /// A built funding, whose plan's draws the stake engine takes (`F1`).
    Plan(PlanOrder),
}

/// Where a task's answer goes: the actor that hosts the owner.
pub(crate) type Answers = WeakRecipient<OwnerMsg>;

/// A round the owner runs: its task, and the reference it waits for.
struct Round {
    task: JoinHandle<()>,
    /// `None` once handed.
    reference: Option<oneshot::Sender<ReferenceBlock>>,
}

/// A round's work once it holds its reference.
pub(super) type RoundWork = Box<
    dyn FnOnce(ReferenceBlock) -> std::pin::Pin<Box<dyn Future<Output = RoundDone> + Send>> + Send,
>;

/// What a round came to: its result, a claim round's reading for the
/// claims-behind alarm, and the bond record a claim or a release round
/// read, which the host hands the lifecycle beside the result.
#[derive(Debug)]
pub(crate) struct RoundDone {
    pub(crate) result: ProofResult,
    pub(crate) claim: Option<ClaimRoundRead>,
    pub(crate) reading: Option<BondReading>,
}

impl RoundDone {
    /// A round that read no record: a post's or a drain's, or one that
    /// failed before it read.
    pub(super) fn of(result: ProofResult) -> Self {
        Self {
            result,
            claim: None,
            reading: None,
        }
    }
}

/// A round whose reference could not be read. For a claim round that is a
/// fault the claims-behind alarm counts: the node gave no tip, or the
/// wallet holds no anchor for it, and while that lasts no claim is made.
/// A closing wallet's is not a fault.
fn no_reference(error: &NoReference, claimant: Option<PSlot>) -> RoundDone {
    let claim = claimant
        .filter(|_| !matches!(error, NoReference::LedgerStopped))
        .map(|slot| ClaimRoundRead {
            slot,
            faulted: true,
            epochs: None,
        });
    RoundDone {
        result: ProofResult::Failed,
        claim,
        reading: None,
    }
}

/// The stake lifecycle's owner: the host, the world it acts through, and
/// the tasks it runs.
pub(crate) struct Owner {
    pub(super) host: Host,
    world: Arc<dyn OwnerWorld>,
    rounds: BTreeMap<RoundId, Round>,
    /// A held submit per record: a newer one for the same record replaces
    /// it, and the owner's stop ends it.
    sends: BTreeMap<(PSlot, RecordKind), JoinHandle<()>>,
    /// The saves: one at a time, so writes reach the file in the order
    /// they were asked. The stop awaits them.
    saves: Vec<JoinHandle<()>>,
    /// The other short tasks: parks, fates, resends. The stop ends them.
    pub(super) tasks: Vec<JoinHandle<()>>,
    claims: ClaimAlarms,
    /// The open stake's gather rounds, by opening (`owner_open.rs`).
    pub(super) gathers:
        BTreeMap<super::super::stake_lifecycle::OpeningId, super::owner_open::Gather>,
    /// What the pending file holds: the record each save wrote, published
    /// when its write applied. The staking read, the stake request and the
    /// open stake's gather take it from here, never from the file.
    written: watch::Sender<Written>,
    /// The open stake's funding rounds (`owner_funding.rs`).
    pub(super) fundings: BTreeMap<FundingId, Funding>,
}

impl Owner {
    /// Host `host` over `world`, publishing each record a save writes on
    /// `written`.
    pub(crate) fn new(
        host: Host,
        world: Arc<dyn OwnerWorld>,
        written: watch::Sender<Written>,
    ) -> Self {
        Self {
            host,
            world,
            rounds: BTreeMap::new(),
            sends: BTreeMap::new(),
            saves: Vec::new(),
            tasks: Vec::new(),
            claims: ClaimAlarms::default(),
            gathers: BTreeMap::new(),
            written,
            fundings: BTreeMap::new(),
        }
    }

    /// The world the owner acts through.
    pub(super) fn world(&self) -> &Arc<dyn OwnerWorld> {
        &self.world
    }

    /// A reader of the record the owner last wrote, for a round that asks
    /// about it between the owner's turns.
    pub(super) fn written(&self) -> watch::Receiver<Written> {
        self.written.subscribe()
    }

    /// Run `work` in a task whose answer comes back to `actor`; a task that
    /// panics answers `failed`.
    pub(super) fn run<W>(actor: &Answers, work: W, failed: OwnerMsg) -> JoinHandle<()>
    where
        W: Future<Output = OwnerMsg> + Send + 'static,
    {
        let actor = actor.clone();
        tokio::spawn(async move {
            // The work runs in its own task, so a panic in it is a value
            // here; ending this task ends it too.
            let mut work = EndsWithMe(tokio::spawn(work));
            let answer = match (&mut work.0).await {
                Ok(answer) => answer,
                Err(error) if error.is_cancelled() => return,
                Err(error) => {
                    tracing::error!(%error, "staking: an owner task panicked; its effect answers as failed");
                    failed
                }
            };
            answer_owner(&actor, answer).await;
        })
    }

    /// Keep `task` for the stop, forgetting those that finished.
    pub(super) fn keep(tasks: &mut Vec<JoinHandle<()>>, task: JoinHandle<()>) {
        tasks.retain(|task| !task.is_finished());
        tasks.push(task);
    }

    /// A task's answer: the effects the host's next step asks for. A
    /// round's answer ends the round and, for a claim, counts toward the
    /// claims-behind alarm. An answer from a round the owner already ended
    /// was in the mailbox before the end: it counts toward nothing, and the
    /// host drops it (`SLO-C4`). A built funding is the stake engine's to
    /// draw the plan of.
    pub(super) fn take(&mut self, answer: OwnerMsg) -> Taken {
        let effects = match answer {
            // A gather the owner ended answered before the end.
            OwnerMsg::Event(WorldEvent::Gathered { opening, .. })
                if !self.gather_answered(opening) =>
            {
                Vec::new()
            }
            OwnerMsg::Funding { funding, answer } => return self.funding_answer(funding, answer),
            OwnerMsg::Ledger { slot, ok, .. } => self.host.event(WorldEvent::Ledger { slot, ok }),
            OwnerMsg::Event(event) => self.host.event(event),
            OwnerMsg::Saved(report) => self.host.saved(report),
            OwnerMsg::Round { round, done } => {
                let RoundDone {
                    result,
                    claim,
                    reading,
                } = done;
                if self.round_answered(round) {
                    if let Some(read) = claim {
                        self.claim_read(read);
                    }
                }
                self.host.event(WorldEvent::Proved {
                    round,
                    result,
                    reading,
                })
            }
        };
        Taken::Effects(effects)
    }

    /// `StartRound` for a claim (`C8`, `R1`): the round over `reserved`,
    /// anchored by the two-sided gate, whose reading keeps the
    /// claims-behind alarm.
    pub(super) fn start_claim_round(
        &mut self,
        actor: &Answers,
        stake: ActorRef<StakeEngine>,
        round: RoundId,
        slot: PSlot,
        persona: PCanonicalId,
        reserved: Vec<shekyl_types::GlobalOutputIndex>,
    ) {
        let work = self.claim_work(stake, slot, persona, reserved);
        self.start_round(actor, round, ReferenceRule::TwoSided, work, Some(slot));
    }

    /// `S1`, `S2`: write the owner's record in a task; the report comes
    /// back as [`OwnerMsg::Saved`]. The save slot holds one save at a time,
    /// so writes reach the file in the order they were asked, and a write
    /// that applied is published in that order. A write that failed left
    /// the file as it was, and publishes nothing.
    pub(super) fn save(
        &mut self,
        actor: &Answers,
        seq: super::super::stake_lifecycle::SaveSeq,
        record: Box<shekyl_engine_state::PendingPostBlock>,
    ) {
        let world = Arc::clone(&self.world);
        let written = self.written.clone();
        let failed = OwnerMsg::Saved(SaveReport {
            seq,
            outcome: SaveOutcome::Failed,
            cause: Some(SaveCause::Store("the save task panicked".to_owned())),
        });
        let task = Self::run(
            actor,
            async move {
                let kept = Arc::new((*record).clone());
                let report = world.save(seq, record).await;
                if report.outcome != SaveOutcome::Failed {
                    written.send_modify(|held| *held = Ok(kept));
                }
                OwnerMsg::Saved(report)
            },
            failed,
        );
        Self::keep(&mut self.saves, task);
    }

    /// `D1`, `D2`: ask the ledger owner to save a park.
    pub(super) fn ledger(&mut self, actor: &Answers, slot: PSlot, ask: LedgerAsk) {
        let world = Arc::clone(&self.world);
        let failed = OwnerMsg::Ledger {
            slot,
            ask: ask.clone(),
            ok: false,
        };
        let task = Self::run(
            actor,
            async move {
                let ok = world.ledger(slot, ask.clone()).await;
                OwnerMsg::Ledger { slot, ask, ok }
            },
            failed,
        );
        Self::keep(&mut self.tasks, task);
    }

    /// Have the persona scan record the retirement the owner ordered; its
    /// answer is `D5`.
    pub(super) fn record_retirement(
        &mut self,
        actor: &Answers,
        slot: PSlot,
        persona: PCanonicalId,
    ) {
        let world = Arc::clone(&self.world);
        let failed = OwnerMsg::Event(WorldEvent::ScanRetired {
            slot,
            recorded: false,
        });
        let task = Self::run(
            actor,
            async move {
                let recorded = world.record_retirement(slot, persona).await;
                OwnerMsg::Event(WorldEvent::ScanRetired { slot, recorded })
            },
            failed,
        );
        Self::keep(&mut self.tasks, task);
    }

    /// `C12`: record a stopped persona's serving end. Nothing answers: the
    /// next tick carries the record, or the owner asks again.
    pub(super) fn record_serving_end(&mut self, slot: PSlot, tip: BlockHeight) {
        let world = Arc::clone(&self.world);
        let task = tokio::spawn(async move { world.record_serving_end(slot, tip).await });
        Self::keep(&mut self.tasks, task);
    }

    /// `D3`: the fates of plans' funding sends. A ledger that stopped
    /// answers nothing: the wallet is closing.
    pub(super) fn fates(&mut self, actor: &Answers, sends: Vec<(PSlot, TxHash)>) {
        let world = Arc::clone(&self.world);
        let actor = actor.clone();
        let task = tokio::spawn(async move {
            let Ok(fates) = world.fates(sends).await else {
                return;
            };
            answer_owner(&actor, OwnerMsg::Event(WorldEvent::Fates(fates))).await;
        });
        Self::keep(&mut self.tasks, task);
    }

    /// Offer a saved funding send to the node again (`SINGLE_STAKE_ENTRY.md`
    /// SV-Q2). Nothing answers: the next `fates` reads where it went.
    pub(super) fn resend_funding(&mut self, tx: TxHash) {
        let world = Arc::clone(&self.world);
        let task = tokio::spawn(async move { world.resend_funding(tx).await });
        Self::keep(&mut self.tasks, task);
    }

    /// `D4` and the round (`StartRound`): the round's task asks its
    /// reference, gives it to the host, waits to be handed it
    /// ([`Self::hand_reference`]), then does `work` and answers
    /// [`WorldEvent::Proved`]. A reference that cannot be read fails the
    /// round, and `claimant`, the persona a claim round is for, is told so
    /// ([`no_reference`]).
    pub(super) fn start_round(
        &mut self,
        actor: &Answers,
        round: RoundId,
        rule: ReferenceRule,
        work: RoundWork,
        claimant: Option<PSlot>,
    ) {
        let world = Arc::clone(&self.world);
        let (hand, handed) = oneshot::channel();
        let reporter = actor.clone();
        let failed = OwnerMsg::Round {
            round,
            done: RoundDone::of(ProofResult::Failed),
        };
        let task = Self::run(
            actor,
            async move {
                let block = match world.reference(rule).await {
                    Ok(block) => block,
                    Err(error) => {
                        tracing::warn!(%error, "staking: a proof round's reference could not be read");
                        return OwnerMsg::Round {
                            round,
                            done: no_reference(&error, claimant),
                        };
                    }
                };
                answer_owner(
                    &reporter,
                    OwnerMsg::Event(WorldEvent::Reference { round, block }),
                )
                .await;
                // The host hands the block back unless the round ended
                // meanwhile, and then this task is ended with it.
                let Ok(block) = handed.await else {
                    return OwnerMsg::Round {
                        round,
                        done: RoundDone::of(ProofResult::Failed),
                    };
                };
                let done = work(block).await;
                OwnerMsg::Round { round, done }
            },
            failed,
        );
        if let Some(ended) = self.rounds.insert(
            round,
            Round {
                task,
                reference: Some(hand),
            },
        ) {
            ended.task.abort();
        }
    }

    /// `HandReference`: the round may do its work at `block`.
    pub(super) fn hand_reference(&mut self, round: RoundId, block: ReferenceBlock) {
        if let Some(hand) = self.rounds.get_mut(&round).and_then(|r| r.reference.take()) {
            // A round that ended meanwhile is not waiting for it.
            hand.send(block).ok();
        }
    }

    /// `EndRound`: end the round's task; it answers nothing.
    pub(super) fn end_round(&mut self, round: RoundId) {
        if let Some(ended) = self.rounds.remove(&round) {
            ended.task.abort();
        }
    }

    /// A round answered: it no longer runs. Whether it was still running.
    fn round_answered(&mut self, round: RoundId) -> bool {
        self.rounds.remove(&round).is_some()
    }

    /// The claim round's work (`C8`, `R1`), which also keeps the
    /// claims-behind alarm: a round that failed at a fault counts toward
    /// it, and one that read the chain clears its persona's count.
    pub(super) fn claim_work(
        &self,
        stake: ActorRef<StakeEngine>,
        slot: PSlot,
        persona: PCanonicalId,
        reserved: Vec<shekyl_types::GlobalOutputIndex>,
    ) -> RoundWork {
        let world = Arc::clone(&self.world);
        Box::new(move |block| {
            Box::pin(async move {
                let ClaimRound {
                    result,
                    fault,
                    reading,
                    epochs,
                } = world
                    .claim_round(stake, slot, persona, reserved, block)
                    .await;
                if let Some(fault) = &fault {
                    tracing::warn!(
                        %fault,
                        "emission claim: the round failed; the next tick that owes it starts again"
                    );
                }
                let read = ClaimRoundRead {
                    slot,
                    faulted: fault.is_some(),
                    epochs,
                };
                RoundDone {
                    result,
                    claim: Some(read),
                    reading,
                }
            })
        })
    }

    /// A claim round's reading, for the two claim alarms
    /// (`owner_claims.rs`).
    pub(super) fn claim_read(&mut self, read: ClaimRoundRead) {
        self.claims.round(self.world.alarms(), read);
    }

    /// The tip of the latest tick, at which the claim alarms judge their
    /// epochs, and the tick's sweep of the personas that get no more claim
    /// rounds.
    pub(super) fn note_tip(&mut self, tip: ChainCount) {
        let host = &self.host;
        self.claims
            .tick(self.world.alarms(), tip, |slot| host.claims(slot));
    }

    /// `Submit`: after `delay`, submit the saved record's bytes, whose save
    /// was confirmed; the node's answer comes back as
    /// [`WorldEvent::Answered`]. A newer submit of the same record replaces
    /// a held one.
    ///
    /// A post asks its gate again here (`SINGLE_STAKE_ENTRY.md` SV-Q4): the
    /// tick that selected it read the onion before the delay, and that
    /// reading says nothing about this moment. A post whose onion is not
    /// confirmed now is not sent and answers `N5`, so a later tick that
    /// finds the onion up offers it again.
    #[allow(clippy::too_many_arguments)] // one effect's fields, and the persona it names
    pub(super) fn submit(
        &mut self,
        actor: &Answers,
        slot: PSlot,
        persona: PCanonicalId,
        kind: RecordKind,
        tx_bytes: Vec<u8>,
        delay: Duration,
    ) {
        let world = Arc::clone(&self.world);
        let failed = OwnerMsg::Event(WorldEvent::Answered {
            slot,
            kind,
            answer: NodeAnswer::Unjudged,
        });
        let task = Self::run(
            actor,
            async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let answer = if kind == RecordKind::Post && !world.onion_confirmed(slot) {
                    tracing::debug!(
                        "staking: the persona's onion was not confirmed at the send; the \
                         post waits for a tick that finds it confirmed"
                    );
                    NodeAnswer::NotSent
                } else {
                    // Only a confirmed save's commit submits (`SLO-4`).
                    world.submit(persona, tx_bytes, Durability::Confirmed).await
                };
                OwnerMsg::Event(WorldEvent::Answered { slot, kind, answer })
            },
            failed,
        );
        if let Some(replaced) = self.sends.insert((slot, kind), task) {
            replaced.abort();
        }
    }

    /// End every task, awaiting none but the saves: the close expects the
    /// wallet file free once the actor has stopped, and a save cut short
    /// would leave the owner's last record unwritten. A save's answer
    /// finds the actor's mailbox closed and is dropped.
    pub(super) async fn stop(&mut self) {
        self.end_gathers();
        self.end_fundings();
        for (_, round) in std::mem::take(&mut self.rounds) {
            round.task.abort();
        }
        for (_, send) in std::mem::take(&mut self.sends) {
            send.abort();
        }
        for task in std::mem::take(&mut self.tasks) {
            task.abort();
        }
        for save in std::mem::take(&mut self.saves) {
            // A save that panicked already answered as failed.
            save.await.ok();
        }
    }
}

/// A task that ends when this is dropped: the work an [`Owner::run`] task
/// carries ends with it.
struct EndsWithMe<T>(JoinHandle<T>);

impl<T> Drop for EndsWithMe<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Give `answer` to the owner, unless it has stopped.
pub(super) async fn answer_owner(actor: &Answers, answer: OwnerMsg) {
    let Some(owner) = actor.upgrade() else {
        return;
    };
    // An owner that is stopping takes no more answers.
    owner.tell(answer).await.ok();
}
