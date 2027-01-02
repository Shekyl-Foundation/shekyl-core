// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The open stake's gather round, as the owner runs it
//! (`STAKE_LIFECYCLE.md` §5.1: `StartGather`, `PokeGather`, `EndGather`,
//! answered by `G1` and `G2`).
//!
//! Each pass brings the owed shards into the
//! body store, prices the stake, reads whether earlier stakes' coins are
//! still returning, and tells the owner what it found. A pass that waits
//! shows why on the open stake's progress and tells nothing. The round
//! looks again at the staking scan's cadence, or at once when poked, until
//! the owner ends it.
//!
//! An answer the round sent before the owner ended it still arrives. The
//! owner drops it: a gather that no longer runs has nothing to say
//! ([`Owner::gather_answered`]).

use std::collections::BTreeMap;
use std::sync::Arc;

use shekyl_engine_state::UnfundedStake;
use shekyl_types::{PCanonicalId, PSlot};
use shekyl_units::AtomicUnits;
use tokio::sync::{watch, Notify};
use tokio::task::JoinHandle;

use super::super::bond_due::DueBlock;
use super::super::bond_orchestrator::{funds_still_returning, StakeError};
use super::super::owner_world::OwnerWorld;
use super::super::pscan::start::DEFAULT_PSCAN_CADENCE;
use super::super::stake_lifecycle::{GatherResult, GatherShows, OpeningId, WorldEvent};
use super::open_stake::{funding_wait, GatherWait, StakeProgress};
use super::owner::{answer_owner, Answers, Owner, OwnerMsg};
use super::owner_host::Written;

/// A gather round the owner runs.
pub(super) struct Gather {
    task: JoinHandle<()>,
    poke: Arc<Notify>,
    /// The stake's saved amount, which an agreement is asked for at least.
    amount: AtomicUnits,
    progress: watch::Sender<Option<StakeProgress>>,
}

impl Owner {
    /// `StartGather`: gather `stake`'s shards for `opening`. `ids` are the
    /// personas the owner holds, for whether a stopped one's coins are still
    /// returning; `progress` is what the staking read shows of the stake.
    pub(super) fn start_gather(
        &mut self,
        actor: &Answers,
        opening: OpeningId,
        stake: UnfundedStake,
        ids: BTreeMap<PSlot, PCanonicalId>,
        progress: watch::Sender<Option<StakeProgress>>,
    ) {
        // A new opening shows from its start; the same opening gathering
        // again keeps what it showed.
        progress.send_if_modified(|published| {
            let same = published
                .as_ref()
                .is_some_and(|p| p.persona == stake.persona && p.opening == opening.0);
            if !same {
                *published = Some(StakeProgress::start(stake.persona, opening.0));
            }
            !same
        });
        let amount = stake.amount;
        let shown = progress.clone();
        let poke = Arc::new(Notify::new());
        let task = tokio::spawn(gather_round(
            actor.clone(),
            Arc::clone(self.world()),
            Round {
                stake,
                opening,
                ids,
                written: self.written(),
            },
            progress,
            Arc::clone(&poke),
        ));
        let gather = Gather {
            task,
            poke,
            amount,
            progress: shown,
        };
        if let Some(ended) = self.gathers.insert(opening, gather) {
            ended.task.abort();
        }
    }

    /// `PokeGather`: the round looks again now.
    pub(super) fn poke_gather(&self, opening: OpeningId) {
        if let Some(gather) = self.gathers.get(&opening) {
            gather.poke.notify_one();
        }
    }

    /// `GatherShows`: what the open stake shows while it is not funded, as
    /// the staking read reads it. An agreement is asked for the saved amount
    /// or the need, whichever is more.
    pub(super) fn show_gather(&self, opening: OpeningId, shows: GatherShows) {
        let Some(gather) = self.gathers.get(&opening) else {
            return;
        };
        gather.progress.send_if_modified(|published| {
            let Some(published) = published.as_mut().filter(|p| p.opening == opening.0) else {
                return false;
            };
            let before = *published;
            match shows {
                GatherShows::NeedsAgreement { need } => {
                    published.note_ready(gather.amount.max(need));
                }
                GatherShows::Agreed => published.note_agreed(),
                GatherShows::FundsReturning => published.note_wait(GatherWait::FundsReturning),
                GatherShows::Waiting(wait) => published.note_wait(GatherWait::from(wait)),
            }
            *published != before
        });
    }

    /// `EndGather`: end the round; it answers nothing more.
    pub(super) fn end_gather(&mut self, opening: OpeningId) {
        if let Some(ended) = self.gathers.remove(&opening) {
            ended.task.abort();
        }
    }

    /// Whether a gather's answer for `opening` comes from a round that
    /// still runs. One the owner ended sent it before the end.
    pub(super) fn gather_answered(&self, opening: OpeningId) -> bool {
        self.gathers.contains_key(&opening)
    }

    /// End every gather round, for the owner's stop.
    pub(super) fn end_gathers(&mut self) {
        for (_, gather) in std::mem::take(&mut self.gathers) {
            gather.task.abort();
        }
    }
}

/// What one gather round is for.
struct Round {
    stake: UnfundedStake,
    opening: OpeningId,
    ids: BTreeMap<PSlot, PCanonicalId>,
    /// The record the owner last wrote, read at each look.
    written: watch::Receiver<Written>,
}

/// The round: a pass, its answer or its wait, then the scan's cadence or a
/// poke, until ended.
async fn gather_round(
    answers: Answers,
    world: Arc<dyn OwnerWorld>,
    round: Round,
    progress: watch::Sender<Option<StakeProgress>>,
    poke: Arc<Notify>,
) {
    let Round {
        stake,
        opening,
        ids,
        written,
    } = round;
    let persona = stake.persona;
    let update = |change: &dyn Fn(&mut StakeProgress)| {
        progress.send_if_modified(|published| {
            let Some(published) = published
                .as_mut()
                .filter(|p| p.persona == persona && p.opening == opening.0)
            else {
                return false;
            };
            let before = *published;
            change(published);
            *published != before
        });
    };
    let blocked = |wait| update(&|p| p.note_wait(wait));
    loop {
        let services = &*world.services();
        let pass = services
            .gather(&stake.posture, &|shards| update(&|p| p.note_shards(shards)))
            .await;
        let result = match pass {
            Err(DueBlock::Unbondable) => Some(GatherResult::Unheld),
            Err(DueBlock::Wait(wait)) => {
                blocked(GatherWait::Blocked(wait));
                None
            }
            Ok(()) => match held(services, &stake, &ids, &written).await {
                Ok(result) => {
                    update(&|p| p.note_held());
                    Some(result)
                }
                Err(error) => {
                    tracing::warn!(%error, "staking: an open stake could not be priced");
                    blocked(GatherWait::from(funding_wait(&error)));
                    None
                }
            },
        };
        if let Some(result) = result {
            answer_owner(
                &answers,
                OwnerMsg::Event(WorldEvent::Gathered { opening, result }),
            )
            .await;
        }
        // Most of what a gather waits on moves with the staking scan, which
        // pokes it after each sweep. The timer covers the rest (the fee, the
        // balance, a shard's holders), and a wallet whose scan is not
        // sweeping.
        tokio::select! {
            () = tokio::time::sleep(DEFAULT_PSCAN_CADENCE) => {}
            () = poke.notified() => {}
        }
    }
}

/// `G1`: the stake's price now, and whether earlier stakes' coins are still
/// returning. A stopped persona the owner does not hold is a refusal, not a
/// drained one: absence is not "drained" (`funds_still_returning`). The
/// slashed exits are read from the record the owner last wrote (`written`),
/// never from the file; records that did not load are a refusal with
/// their fault, not "nothing is returning".
async fn held(
    services: &dyn super::super::stake_services::StakeServices,
    stake: &UnfundedStake,
    ids: &BTreeMap<PSlot, PCanonicalId>,
    written: &watch::Receiver<Written>,
) -> Result<GatherResult, StakeError> {
    let terms = services.terms(&stake.posture).await?;
    let funds_returning = match services.stopped_records().await? {
        None => false,
        Some(records) => {
            let mut stopped = BTreeMap::new();
            let mut unread = None;
            for raw in &records.slots {
                let slot = PSlot::from_raw(*raw);
                match ids.get(&slot) {
                    Some(id) => {
                        stopped.insert(slot, *id);
                    }
                    None => {
                        unread =
                            Some(super::StakeEngineError::LookaheadExhausted { requested: slot });
                        break;
                    }
                }
            }
            // The guard is dropped before anything is awaited.
            let pending = written
                .borrow()
                .clone()
                .map_err(StakeError::RecordsNotLoaded)?;
            funds_still_returning(&stopped, unread.as_ref(), &records.pscan, &pending)?
        }
    };
    Ok(GatherResult::Held {
        need: terms.needed,
        funds_returning,
        claimed: terms.claimed,
    })
}
