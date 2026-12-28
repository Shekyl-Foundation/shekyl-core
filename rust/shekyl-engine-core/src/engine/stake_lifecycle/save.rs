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

use super::effect::Effect;
use super::state::{Kind, Open, Persona, Record, SaveSlot, State};

/// What a save's commit and undo do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Subject {
    /// The persona whose plan this save makes, over the unfunded stake: while
    /// it is in flight `U4` at that persona refuses `Stage` (§6.0). `None`
    /// for every other save.
    pub(super) plan: Option<PSlot>,
    /// The change keeps a send the prior state would make from happening:
    /// the user's withdrawal of a waiting stake. A lost write would bring
    /// the plan back, and it would post at its due, so only a confirmed
    /// write commits it, as `withdraw_plan`'s `require_confirmed` today.
    pub(super) stops_a_send: bool,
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

impl Subject {
    /// The write of the state as an undo left it, after a write the undo
    /// took back had applied: it changes nothing, so its commit and its
    /// undo are empty.
    pub(super) fn write_back() -> Self {
        Self {
            plan: None,
            stops_a_send: false,
            commit: Vec::new(),
            undo: Undo::default(),
        }
    }

    /// Whether only a confirmed write may run the commit: it acts on the
    /// world (`SLO-4`), or it stops a send ([`Self::stops_a_send`]).
    pub(super) fn needs_confirmed(&self) -> bool {
        self.stops_a_send || self.commit.iter().any(Effect::is_act)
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
