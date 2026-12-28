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
mod open;
mod persona;
mod record;
mod records;
mod rules;
mod save;
mod state;
mod wallet;

#[cfg(test)]
mod tests;

use std::collections::VecDeque;

use shekyl_engine_state::pending_post_block::PendingPostBlock;

use self::admit::Work;
use self::deliver::Delivery;
use self::save::Subject;
use self::state::{SaveSlot, State};

pub(crate) use self::effect::{Answer, Done, Effect, GatherShows, LedgerAsk, Refusal, RoundKind};
pub(crate) use self::event::{
    AskId, ClaimStanding, FundingBuild, FundingFateSeen, FundingFound, FundingId, FundingSent,
    GatherResult, NodeAnswer, OpeningId, PlanTime, ProofResult, ReferenceBlock, RoundId, SaveSeq,
    Tick, WorldEvent,
};
pub(crate) use self::record::{LoadError, LoadFacts};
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
#[derive(Debug)]
pub(crate) struct Lifecycle {
    state: State,
    /// Work admitted and not yet run, in order. The head waits while it
    /// would start a save and the slot is full.
    queue: VecDeque<Work>,
}

impl Lifecycle {
    /// `L1`: decode the pending file and the facts the spawn task gathered,
    /// then apply those facts as one tick through the same admission as
    /// `T1` (§6.0, "Spawn").
    pub(crate) fn load(
        block: PendingPostBlock,
        facts: &LoadFacts,
        snapshot: Tick,
    ) -> Result<(Self, Vec<Effect>), LoadError> {
        let state = record::decode(block, facts, &snapshot)?;
        let mut lifecycle = Self {
            state,
            queue: VecDeque::new(),
        };
        let mut effects = Vec::new();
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
            self.state.wallet.synced = tick.scanned_through;
        }
        let closing = matches!(event, WorldEvent::Close | WorldEvent::Shutdown);
        if self.state.closed && !matches!(event, WorldEvent::Saved { .. }) {
            return Vec::new();
        }
        match event {
            // A save's outcome is never queued: it is what the queue waits on.
            WorldEvent::Saved { seq, ok } => {
                let mut effects = self.saved(seq, ok);
                effects.extend(self.run());
                effects
            }
            event => {
                let work = admit::admit(&self.state, event);
                self.enqueue(work);
                let effects = self.run();
                if closing {
                    self.state.closed = true;
                }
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
            match work {
                Work::Tick(tick, stage) => {
                    let deliveries = admit::tick_stage(&self.state, &tick, stage);
                    for delivery in deliveries.into_iter().rev() {
                        self.queue.push_front(Work::Deliver(delivery));
                    }
                }
                Work::Deliver(Delivery::Saved { seq, ok }) => {
                    effects.extend(self.saved(seq, ok));
                }
                Work::Deliver(delivery) => {
                    let mut next = self.state.clone();
                    let step = deliver_to(&mut next, delivery.clone());
                    if step.save.is_some() && self.state.save.is_some() {
                        // One file save is in flight: the queue waits for it.
                        self.queue.push_front(Work::Deliver(delivery));
                        break;
                    }
                    self.state = next;
                    effects.extend(step.now);
                    if let Some(subject) = step.save {
                        let seq = self.state.next.save();
                        self.state.save = Some(SaveSlot { seq, subject });
                        effects.push(Effect::Save {
                            seq,
                            record: Box::new(record::encode(&self.state)),
                        });
                    }
                }
            }
        }
        effects
    }

    /// `S1(seq)` or `S2(seq)`: run the slot's commit or undo.
    fn saved(&mut self, seq: SaveSeq, ok: bool) -> Vec<Effect> {
        match self.state.save.take() {
            Some(slot) if slot.seq == seq => {
                let effects = if ok {
                    slot.commit()
                } else {
                    self.state.undo(slot)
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
