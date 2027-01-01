// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The file-save slot (`STAKE_LIFECYCLE.md` §6.0).
//!
//! One file save is in flight. A cell that saves applies its change to the
//! state at once, so the file holds it, and puts its commit and its undo in
//! the slot. `S1` runs the commit's effects: the acts the change describes,
//! which are emitted only now (`SLO-4`). `S2` puts back what the change
//! replaced, in the one machine it changed, and runs the undo's effects,
//! none of which is an act.

use shekyl_engine_state::pending_post_block::StakingOutcome;
use shekyl_types::PSlot;

use super::effect::{Answer, Effect};
use super::state::{Kind, Open, Persona, Record, SaveSlot, Stage, State};

/// What a save's commit and undo do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Subject {
    /// The persona whose plan this save makes, over the unfunded stake: while
    /// it is in flight `U4` at that persona refuses `Stage` (§6.0). `None`
    /// for every other save.
    pub(super) plan: Option<PSlot>,
    /// The effects `S1` emits.
    pub(super) commit: Vec<Effect>,
    /// What `S2` restores, and the effects it emits.
    pub(super) undo: Undo,
}

/// What a save replaced: the machine it changed (two, for the plan's save,
/// which ends the open stake and makes its persona), and the outcomes when
/// the change wrote an ending.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Undo {
    pub(super) open: Option<Open>,
    pub(super) persona: Option<(PSlot, Option<Persona>)>,
    pub(super) record: Option<((PSlot, Kind), Option<Record>)>,
    pub(super) outcomes: Option<Vec<StakingOutcome>>,
    /// The serving persona before the change, when the change began one.
    pub(super) active: Option<Option<PSlot>>,
    pub(super) effects: Vec<Effect>,
}

impl Undo {
    /// Whether `delivery` reaches a machine this undo would put back: run
    /// while the save is in flight, a change to it would be overwritten
    /// by the undo, and what the change started would be left running.
    pub(super) fn covers(&self, delivery: &super::deliver::Delivery) -> bool {
        use super::deliver::Delivery;
        match delivery {
            Delivery::Open(_) => self.open.is_some(),
            Delivery::Persona(slot, _) => self.persona.as_ref().is_some_and(|(s, _)| s == slot),
            Delivery::Record(slot, kind, _) => self
                .record
                .as_ref()
                .is_some_and(|((s, k), _)| s == slot && k == kind),
            Delivery::Wallet(_) => self.active.is_some() || self.outcomes.is_some(),
            Delivery::Saved { .. } => false,
        }
    }
}

impl Subject {
    /// The write of the state as an undo left it, after a write the undo
    /// took back had applied: it changes nothing, so its commit and its
    /// undo are empty.
    pub(super) fn write_back() -> Self {
        Self {
            plan: None,
            commit: Vec::new(),
            undo: Undo::default(),
        }
    }

    /// Whether only a confirmed write may run the commit (§6.0). A save
    /// needs one exactly when losing it would let something act that
    /// should not, as each field's loss statement in rule 148 says what a
    /// lost write costs:
    ///
    /// - its commit sends (`SLO-4`): a lost write would leave the file
    ///   without the record of what was sent;
    /// - it carries the user's decision, and its undo brings back a state
    ///   that acts by itself at the next open, against that decision: the
    ///   withdrawal of a waiting stake, whose lost write would post the
    ///   plan at its due.
    ///
    /// A decision whose undo brings back nothing that acts (an agreement,
    /// a cancel of an unfunded stake, an acknowledgment) commits on an
    /// applied write.
    pub(super) fn needs_confirmed(&self) -> bool {
        self.commit.iter().any(Effect::is_act)
            || (self.decides_for_the_user() && self.undo.acts_after_a_load())
    }

    /// Whether the save answers a user's ask, done on its commit or
    /// refused on its undo: a hold never keeps it from running (§6.0).
    pub(super) fn answers_an_ask(&self) -> bool {
        self.commit
            .iter()
            .chain(&self.undo.effects)
            .any(|effect| matches!(effect, Effect::Answer { .. }))
    }

    /// Whether the commit answers a user's ask as done: the save is the
    /// user's decision.
    fn decides_for_the_user(&self) -> bool {
        self.commit.iter().any(|effect| {
            matches!(
                effect,
                Effect::Answer {
                    answer: Answer::Done(_),
                    ..
                }
            )
        })
    }
}

impl Undo {
    /// Whether what the undo brings back would act by itself once the
    /// file is loaded again: post, send, or serve, with no one asking.
    fn acts_after_a_load(&self) -> bool {
        let open = self.open.as_ref().is_some_and(Open::acts_after_a_load);
        let persona = self
            .persona
            .as_ref()
            .and_then(|(_, prior)| prior.as_ref())
            .is_some_and(|prior| prior.stage.acts_after_a_load());
        let record = self
            .record
            .as_ref()
            .and_then(|(_, prior)| prior.as_ref())
            .is_some_and(Record::acts_after_a_load);
        open || persona || record
    }
}

impl Open {
    /// An unfunded stake loads needing the user's agreement again, so it
    /// funds nothing by itself (rule 148, `unfunded`).
    fn acts_after_a_load(&self) -> bool {
        match self {
            Self::None | Self::Gathering(_) | Self::Building { .. } => false,
        }
    }
}

impl Stage {
    /// What a persona at this stage does by itself after a load (rule 148,
    /// `plans`, `posts`, `ended_plans`, `slashed_exits`; `staking_block`
    /// `stopped_slots`).
    fn acts_after_a_load(&self) -> bool {
        match self {
            // A plan, or a post not yet sent, posts at its due; a bonded
            // persona serves; a stopped one claims, then releases; an ended
            // or slashed one is drained.
            Self::Unresolved { .. }
            | Self::Planned(_)
            | Self::Proving { .. }
            | Self::Unsent(_)
            | Self::Resigning { .. }
            | Self::Bonded
            | Self::Stopped
            | Self::Ended(_)
            | Self::Slashed(_) => true,
            // A sent post is never offered again; an exited or drained
            // persona only waits for its retirement.
            Self::Sent(_) | Self::Exited | Self::Drained(_) => false,
        }
    }
}

impl Record {
    /// A record is never offered again after a load (rule 148, `claims`,
    /// `drains`, `releases`), and a round in flight is not in the file.
    fn acts_after_a_load(&self) -> bool {
        match self {
            Self::Proving { .. } | Self::Sealed(_) => false,
        }
    }
}

impl SaveSlot {
    /// Run the save's commit: the slot empties, and its acts are emitted.
    pub(super) fn commit(self) -> Vec<Effect> {
        self.subject.commit
    }
}

impl State {
    /// Run the save's undo: the one machine it changed is put back.
    pub(super) fn undo(&mut self, slot: SaveSlot) -> Vec<Effect> {
        let Undo {
            open,
            persona,
            record,
            outcomes,
            active,
            effects,
        } = slot.subject.undo;
        if let Some(open) = open {
            self.open = open;
        }
        if let Some((key, prior)) = persona {
            match prior {
                Some(prior) => {
                    self.personas.insert(key, prior);
                }
                None => {
                    self.personas.remove(&key);
                }
            }
        }
        if let Some((key, prior)) = record {
            match prior {
                Some(prior) => {
                    self.records.insert(key, prior);
                }
                None => {
                    self.records.remove(&key);
                }
            }
        }
        if let Some(outcomes) = outcomes {
            self.wallet.outcomes = outcomes;
        }
        if let Some(active) = active {
            self.wallet.active = active;
        }
        effects
    }
}
