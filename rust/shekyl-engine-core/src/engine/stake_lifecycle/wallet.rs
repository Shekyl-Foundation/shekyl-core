// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The wallet's own facts (`W`, TABLES §6.5): how records ended.

use shekyl_engine_state::pending_post_block::{OutcomeKind, RecordKind, StakingOutcome};
use shekyl_types::{BlockHeight, PCanonicalId};

use super::deliver::WalletEvent;
use super::effect::{Answer, Done, Effect};
use super::save::{Subject, Undo};
use super::state::{State, Wallet};
use super::Step;

impl Wallet {
    /// Write how a record ended, over its persona's last ending of the kind.
    /// `spent_elsewhere` gives way only to itself: it is an integrity signal
    /// and clears only on acknowledgement.
    pub(super) fn write_ending(&mut self, ending: StakingOutcome) {
        self.replace_outcome(ending.kind, &ending.persona);
        if ending.outcome == OutcomeKind::SpentElsewhere {
            self.outcomes
                .retain(|old| !(old.kind == ending.kind && old.persona == ending.persona));
        }
        self.outcomes.push(ending);
    }

    /// A new record or a new ending of `kind` for `persona` replaces its last
    /// outcome, except `spent_elsewhere`.
    pub(super) fn replace_outcome(&mut self, kind: RecordKind, persona: &PCanonicalId) {
        self.outcomes.retain(|outcome| {
            !(outcome.kind == kind && &outcome.persona == persona)
                || outcome.outcome == OutcomeKind::SpentElsewhere
        });
    }

    /// Write an ending of `kind` for `persona` at `at`.
    pub(super) fn end(
        &mut self,
        kind: RecordKind,
        persona: PCanonicalId,
        outcome: OutcomeKind,
        at: BlockHeight,
        sent: bool,
    ) {
        self.write_ending(StakingOutcome {
            kind,
            persona,
            outcome,
            at_height: at,
            sent,
        });
    }
}

/// `U6`: clear the outcomes of that kind through that height, save; on `S1`
/// answer the count. Idempotent; any state.
pub(super) fn step(state: &mut State, event: WalletEvent) -> Step {
    match event {
        WalletEvent::Acknowledge { ask, kind, through } => {
            let prior = state.wallet.outcomes.clone();
            state
                .wallet
                .outcomes
                .retain(|outcome| !(outcome.kind == kind && outcome.at_height <= through));
            let cleared = prior.len() - state.wallet.outcomes.len();
            if cleared == 0 {
                return Step::effects(vec![Effect::Answer {
                    ask,
                    answer: Answer::Done(Done::Acknowledged(0)),
                }]);
            }
            Step::save(
                Vec::new(),
                Subject {
                    plan: None,
                    stops_a_send: false,
                    commit: vec![Effect::Answer {
                        ask,
                        answer: Answer::Done(Done::Acknowledged(cleared)),
                    }],
                    undo: Undo {
                        outcomes: Some(prior),
                        effects: vec![Effect::Answer {
                            ask,
                            answer: Answer::Refused(super::effect::Refusal::Persist),
                        }],
                        ..Undo::default()
                    },
                },
            )
        }
    }
}
