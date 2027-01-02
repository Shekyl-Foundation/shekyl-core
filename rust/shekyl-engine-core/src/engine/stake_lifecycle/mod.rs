// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The stake lifecycle (`docs/design/STAKE_LIFECYCLE.md`, its cells in
//! `docs/design/STAKE_LIFECYCLE_TABLES.md`).
//!
//! One owner holds every stake's lifecycle: the stake engine. This module is
//! that lifecycle as a total transition function. A world event is admitted
//! once ([`admit`]) into an ordered list of deliveries, each naming one
//! machine, and `step` runs them one at a time, each against the state the
//! one before it returned. `step` is pure: it draws nothing, waits on
//! nothing, and acts on nothing. It returns the effects the owner carries
//! out, and an effect that acts on the world is emitted only on the saved
//! event of the record that describes it (`SLO-4`).
//!
//! **The boundary** (`SLO-3`). The state, its stages, `step` and the
//! deliveries are private to this module. The owner holds a [`Lifecycle`],
//! sends it [`WorldEvent`]s and carries out the [`Effect`]s it returns; the
//! answers in those effects are owned values describing the state when it
//! answered. Nothing else can name the state, so no second holder of it can
//! exist.

mod admit;
mod deliver;
mod effect;
mod event;
mod host;
mod open;
mod opened;
mod persona;
mod record;
mod records;
mod rules;
mod save;
mod serving;
mod state;
mod wallet;
pub(crate) mod zero;

#[cfg(test)]
mod edge_tests;
#[cfg(test)]
mod ending_tests;
#[cfg(test)]
mod finality_tests;
#[cfg(test)]
mod funding_tests;
#[cfg(test)]
mod gap_rule_tests;
#[cfg(test)]
mod hosted_tests;
#[cfg(test)]
mod judgment_gate_tests;
#[cfg(test)]
mod load_tests;
#[cfg(test)]
mod offer_rule_tests;
#[cfg(test)]
mod open_tests;
#[cfg(test)]
mod payout_rule_tests;
#[cfg(test)]
mod post_tests;
#[cfg(test)]
mod record_tests;
#[cfg(test)]
mod release_wait_tests;
#[cfg(test)]
mod reopen_tests;
#[cfg(test)]
mod retirement_tests;
#[cfg(test)]
mod returning_tests;
#[cfg(test)]
mod save_tests;
#[cfg(test)]
mod send_rule_tests;
#[cfg(test)]
mod serving_end_tests;
#[cfg(test)]
mod stake_ask_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod timing_tests;
#[cfg(test)]
mod zero_step_tests;

use crate::engine::daemon::synced_chain_facts::ChainAnchor;
use std::collections::VecDeque;
use std::sync::Arc;

use shekyl_engine_state::pending_post_block::PendingPostBlock;

use self::admit::{TickStage, Work};
use self::deliver::Delivery;
use self::save::Subject;
use self::state::{SaveSlot, State};

pub(crate) use self::effect::{Answer, Done, Effect, GatherShows, LedgerAsk, Refusal, RoundKind};
pub(crate) use self::event::{
    AskId, FundingBuild, FundingFateSeen, FundingId, FundingSent, FundingWait, GatherResult,
    HeldCause, NodeAnswer, OpeningId, ProofResult, ReferenceBlock, ReleaseWait, RoundId,
    SaveOutcome, SaveSeq, Tick, WorldEvent,
};
pub(crate) use self::host::{
    spawn, write, Host, LoadSources, Reply, SaveCause, SaveReport, SpawnError,
};
pub use self::opened::StakeRecordsFault;
pub(crate) use self::opened::{AnotherVersion, PendingAtOpen};
pub(crate) use self::record::{LoadError, LoadFacts};
pub(crate) use self::serving::ServingAtLoad;
pub(crate) use self::state::Kind;

/// What one delivery did: the effects to carry out now, and the save it
/// starts, if it starts one.
#[derive(Debug, Default)]
struct Step {
    now: Vec<Effect>,
    save: Option<Subject>,
}

impl Step {
    fn none() -> Self {
        Self::default()
    }

    fn effects(now: Vec<Effect>) -> Self {
        Self { now, save: None }
    }

    fn save(now: Vec<Effect>, subject: Subject) -> Self {
        Self {
            now,
            save: Some(subject),
        }
    }

    /// An event `step` treats as a defect: it changes nothing and raises the
    /// internal-fault alarm (TABLES, "How to read a cell").
    fn defect(what: &'static str) -> Self {
        Self::effects(vec![Effect::Defect { what }])
    }
}

/// The lifecycle the stake engine owns.
///
/// Its state is the owner's alone (`STAKE_LIFECYCLE.md` §1, `SLO-Q2`). This
/// module is private to the engine, so another crate cannot name the state:
///
/// ```compile_fail,E0603
/// type Named = shekyl_engine_core::engine::stake_lifecycle::state::State;
/// ```
///
/// Inside this crate the state is visible to this module only, which
/// `scripts/ci/check_pending_post_write_path.sh` pins (its invariant 5): a
/// doctest is another crate and cannot show that.
#[derive(Debug)]
pub(crate) struct Lifecycle {
    state: State,
    /// Work admitted and not yet run, in order. The head waits while it
    /// would start a save and the slot is full.
    queue: VecDeque<Work>,
    /// The hold (§6.0): a save that needs a confirmed write came back
    /// applied and unconfirmed, and no confirmed write has come since.
    /// While it holds, nothing starts a funding or a proof, no tick starts
    /// a save that needs a confirmed write, and each tick writes the state
    /// as it is, which needs neither. It lives for the session only: the
    /// file is not where a storage that does not confirm is recorded.
    hold: Option<Hold>,
    /// The scan frontier the beyond-finality alarm stands for
    /// ([`Effect::BeyondFinality`]): the last one a ready retirement was
    /// refused on as replaced in the wallet's chain. Each tick judges it
    /// again, so it lives for the session only.
    beyond: Option<ChainAnchor>,
}

/// What a hold keeps.
#[derive(Debug, Default)]
struct Hold {
    /// The last tick that ran in the hold, run again when it clears: a tick
    /// is the scan's reading as it stands, so running it again is the
    /// same as its next arrival.
    tick: Option<Arc<Tick>>,
}

impl Lifecycle {
    /// The persona that serves (`SINGLE_STAKE_ENTRY.md` SV-Q4): the one
    /// copy of that answer (Rick, 2027-01-01; `STAKE_LIFECYCLE.md` §5.5).
    /// A save in flight that began a persona's serving has not committed,
    /// and its undo holds who served before it: until the save answers,
    /// that is the answer.
    pub(crate) fn serving(&self) -> Option<shekyl_types::PSlot> {
        self.state
            .save
            .as_ref()
            .and_then(|saving| saving.subject.undo.active)
            .unwrap_or(self.state.wallet.active)
    }

    /// `L1`: decode the pending file and the facts the spawn task gathered,
    /// then apply those facts as one tick through the same admission as
    /// `T1` (§6.0, "Spawn").
    pub(crate) fn load(
        block: PendingPostBlock,
        facts: &LoadFacts,
        snapshot: Tick,
    ) -> Result<(Self, Vec<Effect>), LoadError> {
        let (state, serving) = record::decode(block, facts, &snapshot)?;
        let mut lifecycle = Self {
            state,
            queue: VecDeque::new(),
            hold: None,
            beyond: None,
        };
        // What the load read of who serves, for the serve-persona alarm.
        // The persona that serves by it is the state's (`Self::serving`).
        let mut effects = vec![Effect::ReportServing(serving)];
        lifecycle.enqueue(admit::admit(
            &lifecycle.state,
            WorldEvent::Tick(Box::new(snapshot)),
        ));
        effects.extend(lifecycle.run());
        // The open's unfunded stake gathers once the snapshot is applied.
        lifecycle
            .queue
            .push_back(Work::Deliver(Delivery::Open(deliver::OpenEvent::Load)));
        effects.extend(lifecycle.run());
        Ok((lifecycle, effects))
    }

    /// Admit `event` and run what it admits, and whatever it lets run.
    pub(crate) fn handle(&mut self, event: WorldEvent) -> Vec<Effect> {
        if let WorldEvent::Tick(tick) = &event {
            self.state.wallet.tip = tick.tip;
            self.state.wallet.synced = tick.scan.frontier();
        }
        let closing = matches!(event, WorldEvent::Close | WorldEvent::Shutdown);
        let ticking = matches!(event, WorldEvent::Tick(_));
        if self.state.closed && !matches!(event, WorldEvent::Saved { .. }) {
            return Vec::new();
        }
        let finality = match &event {
            WorldEvent::Tick(tick) => self.finality(tick),
            _ => None,
        };
        match event {
            // A save's outcome is never queued: it is what the queue waits on.
            WorldEvent::Saved { seq, outcome } => {
                let mut effects = self.saved(seq, outcome);
                effects.extend(self.run());
                effects
            }
            event => {
                let work = admit::admit(&self.state, event);
                if closing {
                    // Nothing queued runs after a close: a tick or a
                    // delivery waiting on the save would start a round or
                    // a save the closed owner never carries. The close's
                    // own deliveries run first. An ask still queued is
                    // dropped unanswered, as one that arrives after the
                    // close is.
                    self.queue
                        .retain(|queued| matches!(queued, Work::Deliver(Delivery::Saved { .. })));
                    for close in work.into_iter().rev() {
                        self.queue.push_front(close);
                    }
                } else {
                    self.enqueue(work);
                }
                let mut effects = self.run();
                if closing {
                    self.state.closed = true;
                }
                if ticking {
                    effects.extend(self.probe());
                }
                effects.extend(finality);
                effects
            }
        }
    }

    fn enqueue(&mut self, work: Vec<Work>) {
        self.queue.extend(work);
    }

    /// Run the queue until it is empty, or its head waits on the slot.
    fn run(&mut self) -> Vec<Effect> {
        let mut effects = Vec::new();
        while let Some(work) = self.queue.pop_front() {
            let waits = match work {
                Work::Tick(tick, stage) => {
                    if self.state.save.is_some() {
                        // A stage reads the state to choose what to start.
                        // With a save in flight that state is not yet the
                        // file's, and an undo would leave what it started:
                        // the stage waits for the outcome and reads the
                        // state that outcome leaves.
                        self.queue.push_front(Work::Tick(tick, stage));
                        break;
                    }
                    if let Some(hold) = &mut self.hold {
                        hold.tick = Some(Arc::clone(&tick));
                    }
                    let deliveries = admit::tick_stage(&self.state, &tick, stage);
                    for delivery in deliveries.into_iter().rev() {
                        self.queue.push_front(Work::Staged(delivery));
                    }
                    false
                }
                Work::Deliver(delivery) => self.run_one(delivery, false, &mut effects),
                Work::Staged(delivery) => self.run_one(delivery, true, &mut effects),
            };
            if waits {
                break;
            }
        }
        effects
    }

    /// Run one delivery; `staged` says a tick's stage made it. Returns
    /// whether it waits at the head for the slot.
    fn run_one(&mut self, delivery: Delivery, staged: bool, effects: &mut Vec<Effect>) -> bool {
        if let Delivery::Saved { seq, outcome } = delivery {
            effects.extend(self.saved(seq, outcome));
            return false;
        }
        if !delivery.is_ask()
            && self
                .state
                .save
                .as_ref()
                .is_some_and(|slot| slot.subject.undo.covers(&delivery))
        {
            // The save in flight would put this machine back on its undo,
            // over whatever this changed: the delivery waits for the
            // outcome, and reads the state that outcome leaves. A user's
            // ask does not: it is answered now (§6.0).
            self.queue.push_front(if staged {
                Work::Staged(delivery)
            } else {
                Work::Deliver(delivery)
            });
            return true;
        }
        let mut next = self.state.clone();
        let step = deliver_to(&mut next, delivery.clone());
        if self.hold.is_some() && held_back(&step, staged) {
            // Nothing of it runs: what it would start is made again once
            // the hold clears.
            return false;
        }
        if step.save.is_some() && self.state.save.is_some() {
            // One file save is in flight: the queue waits for it.
            self.queue.push_front(if staged {
                Work::Staged(delivery)
            } else {
                Work::Deliver(delivery)
            });
            return true;
        }
        self.state = next;
        effects.extend(step.now);
        if let Some(subject) = step.save {
            effects.push(self.start_save(subject));
        }
        false
    }

    /// The beyond-finality alarm's change at `tick`, if it changes: raised
    /// for a frontier a ready retirement is refused on, raised again for a
    /// new one, cleared once none is.
    fn finality(&mut self, tick: &Tick) -> Option<Effect> {
        let replaced = admit::retirement_replaced(&self.state, tick);
        if replaced == self.beyond {
            return None;
        }
        self.beyond = replaced;
        Some(match replaced {
            Some(frontier) => Effect::BeyondFinality { frontier },
            None => Effect::BeyondFinalityCleared,
        })
    }

    /// Put `subject` in the empty slot and seal the state as it now is.
    fn start_save(&mut self, subject: Subject) -> Effect {
        let seq = self.state.next.save();
        self.state.save = Some(SaveSlot { seq, subject });
        Effect::Save {
            seq,
            record: Box::new(record::encode(&self.state)),
        }
    }

    /// The hold's probe, after a tick: write the state as it is, when no
    /// save is in flight. Its write needs no confirmed one, and its
    /// outcome is what tells the owner the storage confirms writes again.
    fn probe(&mut self) -> Vec<Effect> {
        if self.hold.is_some() && self.state.save.is_none() && !self.state.closed {
            vec![self.start_save(Subject::write_back())]
        } else {
            Vec::new()
        }
    }

    /// `S1(seq)` or `S2(seq)`: run the slot's commit or undo. A write that
    /// applied with its durability unconfirmed commits a save that does not
    /// need a confirmed one ([`Subject::needs_confirmed`]). One that does is
    /// undone, sending nothing, and the undone state is written back, so the
    /// file holds what the owner does; that write needs nothing, so its own
    /// outcome ends there. The owner then holds, until a write is confirmed.
    fn saved(&mut self, seq: SaveSeq, outcome: SaveOutcome) -> Vec<Effect> {
        match self.state.save.take() {
            Some(slot) if slot.seq == seq => {
                let effects = match outcome {
                    SaveOutcome::Confirmed => {
                        let mut effects = slot.commit();
                        effects.extend(self.clear_hold());
                        effects
                    }
                    SaveOutcome::Unconfirmed if !slot.subject.needs_confirmed() => slot.commit(),
                    SaveOutcome::Unconfirmed => {
                        let mut effects = self.state.undo(slot);
                        if self.hold.is_none() {
                            self.hold = Some(Hold::default());
                            effects.push(Effect::HoldRaised);
                        }
                        // A closed owner writes nothing more (§6.0).
                        if !self.state.closed {
                            effects.push(self.start_save(Subject::write_back()));
                        }
                        effects
                    }
                    SaveOutcome::Failed => self.state.undo(slot),
                };
                if self.state.closed {
                    // A closed owner acts on nothing more: whichever save
                    // completed is what the next `L1` finds (§6.0). Its ask
                    // is still answered.
                    effects
                        .into_iter()
                        .filter(|e| matches!(e, Effect::Answer { .. }))
                        .collect()
                } else {
                    effects
                }
            }
            other => {
                self.state.save = other;
                vec![Effect::Defect {
                    what: "a save answered that is not the one in flight",
                }]
            }
        }
    }

    /// A confirmed write ends a hold: the alarm clears, and the hold's last
    /// tick runs again, then the gather is poked, so what the hold kept
    /// from starting is built again now rather than at the next tick.
    fn clear_hold(&mut self) -> Vec<Effect> {
        let Some(hold) = self.hold.take() else {
            return Vec::new();
        };
        if let Some(tick) = hold.tick {
            self.queue.extend(
                TickStage::ORDER
                    .iter()
                    .map(|stage| Work::Tick(Arc::clone(&tick), *stage)),
            );
        }
        if matches!(self.state.open, state::Open::Gathering(_)) {
            self.queue
                .push_back(Work::Deliver(Delivery::Open(deliver::OpenEvent::Poke)));
        }
        vec![Effect::HoldCleared]
    }
}

/// Whether a hold keeps `step` from running: it starts a funding or a
/// proof, or a tick's stage made it and its save needs a confirmed write.
/// A step that answers a user's ask always runs; its own write is tried,
/// and its outcome answers the user.
fn held_back(step: &Step, staged: bool) -> bool {
    let asks = step.now.iter().any(|e| matches!(e, Effect::Answer { .. }))
        || step.save.as_ref().is_some_and(Subject::answers_an_ask);
    if asks {
        return false;
    }
    step.now.iter().any(Effect::starts_work)
        || (staged && step.save.as_ref().is_some_and(Subject::needs_confirmed))
}

/// One delivery, to the machine it names.
fn deliver_to(state: &mut State, delivery: Delivery) -> Step {
    match delivery {
        Delivery::Open(event) => open::step(state, event),
        Delivery::Persona(slot, event) => persona::step(state, slot, event),
        Delivery::Record(slot, kind, event) => records::step(state, slot, kind, event),
        Delivery::Wallet(event) => wallet::step(state, event),
        Delivery::Saved { .. } => Step::defect("a save's outcome reached a machine"),
    }
}
