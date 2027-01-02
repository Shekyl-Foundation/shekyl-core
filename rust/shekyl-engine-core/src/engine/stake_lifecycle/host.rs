// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The owner's side of the lifecycle: the asks it answers and the saves it
//! hands to a task (`STAKE_LIFECYCLE.md` §3, `SLO-5`).
//!
//! The stake engine holds a [`Host`] and turns each message into one call.
//! A user's ask gets an [`AskId`] here and is answered here, once. A save's
//! write runs in a task ([`write()`]) over the pending file's
//! [`PendingSealStore`], and its [`SaveReport`] comes back as one more call.
//! The save's cause is held only while that call runs: an ask whose save
//! did not hold is answered with it, as a staking call is answered by its
//! save's own cause (Rick, 2026-11-19). Every other effect is returned, for
//! the stake engine to carry out.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::Arc;

use shekyl_engine_file::Durability;
use shekyl_engine_state::pending_post_block::{EntryGap, PendingPostBlock};
use shekyl_types::{BlockCount, PCanonicalId, PSlot};

use crate::engine::drain_orchestrator::DrainCoins;
use crate::engine::error::PersistenceError;
use crate::engine::pscan::pending_store::PendingSealStore;

use super::state::Stage;
use super::{
    AskId, Done, Effect, Lifecycle, LoadError, LoadFacts, Refusal, SaveOutcome, SaveSeq,
    StakeRecordsFault, Tick, WorldEvent,
};

/// The answer a user's ask receives.
#[derive(Debug)]
pub(crate) enum Reply {
    /// The ask was done.
    Done(Done),
    /// The ask was refused, and nothing changed.
    Refused(Refusal),
    /// The ask's save did not hold, for this cause; nothing changed.
    NotSaved(SaveCause),
}

/// Why a save did not hold.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SaveCause {
    /// The file's own cause: the write failed, or applied without its
    /// durability confirmed. Its sentence names the fix.
    #[error(transparent)]
    File(PersistenceError),
    /// The store failed otherwise (the block did not encode).
    #[error("the pending file's store failed: {0}")]
    Store(String),
}

/// A save's write, as its task reports it.
#[derive(Debug)]
pub(crate) struct SaveReport {
    pub(crate) seq: SaveSeq,
    pub(crate) outcome: SaveOutcome,
    /// Why the write was not confirmed; `None` for a confirmed one.
    pub(crate) cause: Option<SaveCause>,
}

/// Write `record` through `store`: the save task's whole work. A write that
/// applied without its durability confirmed is
/// [`SaveOutcome::Unconfirmed`], with the reason as its cause; one that
/// wrote nothing is [`SaveOutcome::Failed`].
pub(crate) async fn write<S: PendingSealStore>(
    store: &S,
    seq: SaveSeq,
    record: &PendingPostBlock,
) -> SaveReport {
    let (outcome, cause) = match store.save(record).await {
        Ok(Durability::Confirmed) => (SaveOutcome::Confirmed, None),
        Ok(Durability::Unconfirmed(why)) => (
            SaveOutcome::Unconfirmed,
            Some(SaveCause::File(PersistenceError::DurabilityUnconfirmed(
                why,
            ))),
        ),
        Err(error) => (
            SaveOutcome::Failed,
            Some(match S::save_cause(error) {
                Ok(file) => SaveCause::File(file),
                Err(other) => SaveCause::Store(other.to_string()),
            }),
        ),
    };
    SaveReport {
        seq,
        outcome,
        cause,
    }
}

/// What the spawn task reads before the owner's first event (§6.0,
/// "Spawn"): each answer goes into `L1`, and the handler asks for none.
/// The persona scan's feed answers from the records the stake engine
/// publishes (the open's read of the pending file, then each save), the
/// ledger owner, the stake engine's held keys and the persona scan.
pub(crate) trait LoadSources {
    /// The wallet's pending records: what the open read of the pending
    /// file (`opened.rs`), or what the owner last wrote since. The file is
    /// not read again.
    fn pending(&self) -> impl Future<Output = Result<Arc<PendingPostBlock>, SpawnError>> + Send;
    /// The ledger's bonded slots, after the open's reconcile.
    fn bonded_slots(&self) -> impl Future<Output = Result<Vec<PSlot>, SpawnError>> + Send;
    /// The ledger's stopped slots.
    fn stopped_slots(&self) -> impl Future<Output = Result<BTreeSet<PSlot>, SpawnError>> + Send;
    /// The persona whose keys the wallet holds at `slot`.
    fn persona_of(&self, slot: PSlot) -> Option<PCanonicalId>;
    /// The personas whose release the persona scan saw confirm.
    fn pending_releases(
        &self,
    ) -> impl Future<Output = Result<BTreeSet<PCanonicalId>, SpawnError>> + Send;
    /// The personas the persona scan holds a retired record for: the
    /// retirements the owner ordered, read back (`C6`).
    fn retired_personas(
        &self,
    ) -> impl Future<Output = Result<BTreeSet<PCanonicalId>, SpawnError>> + Send;
    /// The persona scan's reading of the chain at open, applied as one tick.
    fn snapshot(&self) -> impl Future<Output = Result<Tick, SpawnError>> + Send;
    /// The session's reorg depth.
    fn reorg_depth(&self) -> BlockCount;
}

/// Why the owner did not start.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SpawnError {
    /// The open read no pending records: the file did not read there.
    #[error(transparent)]
    Pending(StakeRecordsFault),
    /// The ledger owner has stopped: the wallet is closing.
    #[error("the ledger owner has stopped")]
    LedgerStopped,
    /// The persona scan did not answer.
    #[error("the persona scan did not answer: {0}")]
    Scan(String),
    /// The ledger holds a bond at a slot whose keys the wallet does not hold.
    #[error("the ledger holds a bond at slot {0:?}, whose keys the wallet does not hold")]
    UnheldSlot(PSlot),
    /// The file and the facts do not make a state.
    #[error(transparent)]
    Load(#[from] LoadError),
}

impl SpawnError {
    /// The fault staking asks are refused with while the owner is not
    /// loaded for this cause. A stopped ledger owner is the wallet closing,
    /// and is no fault of the records.
    pub(crate) fn fault(&self) -> Option<StakeRecordsFault> {
        match self {
            Self::Pending(fault) => Some(fault.clone()),
            Self::Scan(detail) => Some(StakeRecordsFault::Unreadable(format!(
                "the staking scan's saved state: {detail}"
            ))),
            Self::UnheldSlot(_) => Some(StakeRecordsFault::Disagree(self.to_string())),
            Self::Load(error) => Some(StakeRecordsFault::from(*error)),
            Self::LedgerStopped => None,
        }
    }
}

/// The spawn: read every source, then load the lifecycle from them, its
/// first event (`L1`). The effects are those the load returned.
pub(crate) async fn spawn(sources: &impl LoadSources) -> Result<(Host, Vec<Effect>), SpawnError> {
    let block = PendingPostBlock::clone(&*sources.pending().await?);
    let bonded = sources
        .bonded_slots()
        .await?
        .into_iter()
        .map(|slot| {
            sources
                .persona_of(slot)
                .map(|id| (slot, id))
                .ok_or(SpawnError::UnheldSlot(slot))
        })
        .collect::<Result<BTreeMap<_, _>, _>>()?;
    let facts = LoadFacts {
        bonded,
        stopped: sources.stopped_slots().await?,
        released: sources.pending_releases().await?,
        retired: sources.retired_personas().await?,
        reorg_depth: sources.reorg_depth(),
    };
    let snapshot = sources.snapshot().await?;
    let (lifecycle, effects) = Lifecycle::load(block, &facts, snapshot)?;
    Ok(Host::new(lifecycle, effects))
}

/// The lifecycle, and the asks waiting for its answers.
#[derive(Debug)]
pub(crate) struct Host {
    lifecycle: Lifecycle,
    waiting: BTreeMap<AskId, tokio::sync::oneshot::Sender<Reply>>,
    next_ask: u64,
}

impl Host {
    /// Host `lifecycle`; `effects` are those its load returned, carried out
    /// as any call's are.
    pub(crate) fn new(lifecycle: Lifecycle, effects: Vec<Effect>) -> (Self, Vec<Effect>) {
        let mut host = Self {
            lifecycle,
            waiting: BTreeMap::new(),
            next_ask: 0,
        };
        let effects = host.route(effects, None);
        (host, effects)
    }

    /// A user's ask: `ask` makes the event from the id this ask gets. The
    /// receiver is answered once, when the lifecycle answers.
    pub(crate) fn ask(
        &mut self,
        ask: impl FnOnce(AskId) -> WorldEvent,
    ) -> (tokio::sync::oneshot::Receiver<Reply>, Vec<Effect>) {
        let id = AskId(self.next_ask);
        self.next_ask += 1;
        let (answer, answered) = tokio::sync::oneshot::channel();
        self.waiting.insert(id, answer);
        let effects = self.lifecycle.handle(ask(id));
        (answered, self.route(effects, None))
    }

    /// An event from the world that is not a user's ask or a save's report.
    pub(crate) fn event(&mut self, event: WorldEvent) -> Vec<Effect> {
        let effects = self.lifecycle.handle(event);
        self.route(effects, None)
    }

    /// A save's report: the commit or the undo runs, and an ask the undo
    /// refuses `Persist` is answered with the save's cause.
    pub(crate) fn saved(&mut self, report: SaveReport) -> Vec<Effect> {
        let SaveReport {
            seq,
            outcome,
            cause,
        } = report;
        let effects = self.lifecycle.handle(WorldEvent::Saved { seq, outcome });
        // A write that failed is undone. An ask that waited on it is told
        // the cause; a save the owner started itself (a record's seal, an
        // ending) has no one to tell, so the cause is said here, and what
        // still owes the save starts it again.
        if let (SaveOutcome::Failed, Some(why)) = (outcome, &cause) {
            tracing::warn!(
                %why, ?seq,
                "a staking save was not written; what it held is undone and nothing of it was sent"
            );
        }
        // The hold's start is logged once; its probes, one a tick, are not.
        if let (SaveOutcome::Unconfirmed, Some(why)) = (outcome, &cause) {
            if effects.contains(&Effect::HoldRaised) {
                tracing::warn!(
                    %why, ?seq,
                    "a staking save applied without its durability confirmed; staking holds until a write is confirmed"
                );
            } else {
                tracing::debug!(%why, ?seq, "a staking save applied without its durability confirmed");
            }
        }
        self.route(effects, cause)
    }

    /// Whether the owner has closed (`L2`, `L3`): it takes no more events
    /// but its saves' reports.
    pub(crate) fn closed(&self) -> bool {
        self.lifecycle.state.closed
    }

    /// The persona at `slot`, as the owner holds it.
    pub(crate) fn persona_of(&self, slot: PSlot) -> Option<PCanonicalId> {
        self.lifecycle.state.personas.get(&slot).map(|p| p.id)
    }

    /// The persona that serves ([`Lifecycle::serving`]).
    pub(crate) fn serving(&self) -> Option<PSlot> {
        self.lifecycle.serving()
    }

    /// What a drain of the persona at `slot` spends (`C10`): an ended
    /// plan's own funding (`P12`), or the persona's own pair, exited or
    /// slashed (`P13`). `None` for a persona no drain is owed for.
    pub(crate) fn drain_coins(&self, slot: PSlot) -> Option<DrainCoins> {
        match &self.lifecycle.state.personas.get(&slot)?.stage {
            Stage::Ended(ended) => Some(DrainCoins::PlanFunding(ended.funding_gindexes.clone())),
            Stage::Exited | Stage::Slashed(_) => Some(DrainCoins::PersonasOwn),
            _ => None,
        }
    }

    /// Whether a plan waits for the serving lane's drop to be given its
    /// entry gap (`SINGLE_STAKE_ENTRY.md` SV-Q7).
    pub(crate) fn awaits_the_drop(&self) -> bool {
        self.lifecycle.state.personas.values().any(|p| {
            matches!(&p.stage, Stage::Planned(plan) if plan.entry_gap == Some(EntryGap::AwaitingDrop))
        })
    }

    /// Whether the persona at `slot` still gets claim rounds (`C8`): it is
    /// held in a stage a claim can be owed in.
    pub(crate) fn claims(&self, slot: PSlot) -> bool {
        self.lifecycle
            .state
            .personas
            .get(&slot)
            .is_some_and(|p| super::admit::claims_from(&p.stage))
    }

    /// The epoch the claims of the persona at `slot` were read in, which
    /// its release names (`C9`).
    pub(crate) fn claims_read(&self, slot: PSlot) -> Option<u64> {
        self.lifecycle.state.personas.get(&slot)?.claims_read
    }

    /// Answer the asks among `effects` and return the rest. A `Persist`
    /// refusal takes `cause`, the one save outcome in hand; one with none
    /// is a defect, answered as an internal fault.
    fn route(&mut self, effects: Vec<Effect>, mut cause: Option<SaveCause>) -> Vec<Effect> {
        let mut rest = Vec::new();
        for effect in effects {
            let Effect::Answer { ask, answer } = effect else {
                rest.push(effect);
                continue;
            };
            let reply = match answer {
                super::Answer::Done(done) => Reply::Done(done),
                super::Answer::Refused(Refusal::Persist) => match cause.take() {
                    Some(cause) => Reply::NotSaved(cause),
                    None => {
                        rest.push(Effect::Defect {
                            what: "a save refusal with no save outcome in hand",
                        });
                        Reply::Refused(Refusal::InternalFault)
                    }
                },
                super::Answer::Refused(refusal) => Reply::Refused(refusal),
            };
            match self.waiting.remove(&ask) {
                // An asker that stopped waiting hears nothing.
                Some(waiting) => {
                    let _unheard = waiting.send(reply);
                }
                None => rest.push(Effect::Defect {
                    what: "an answer to an ask no one made, or answered twice",
                }),
            }
        }
        rest
    }
}

#[cfg(test)]
#[path = "host_tests.rs"]
mod tests;
