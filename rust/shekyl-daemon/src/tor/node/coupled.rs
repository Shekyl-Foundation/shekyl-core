// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The node layer and a managed Tor's core in one call stack, for tests: each
//! message is delivered at the point it is sent, depth first, as the two
//! actors would deliver it with nothing else in between.
//!
//! An instance's [`Produced::Report`] reaches the node layer where it stands
//! in the instance's step; the node layer's effects follow in place, and an
//! input it sends the instance is folded there, its own step expanded the
//! same way. What comes out is what a host sees: the instance's actions and
//! the node layer's readings, in order.

use shekyl_tor_control_client::binary::CURRENT_DISPOSITION;
use shekyl_tor_control_client::supervisor::{
    Action, Core, Input, PathReading, Policy, Produced, Step,
};
use shekyl_tor_status::TorStatus;

use super::{Connectors, NodeEffect, NodeFact, NodeLayer, TorSetting};

/// What a host sees.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::tor) enum Seen {
    /// An action the instance asks the driver for.
    Act(Action),
    /// A reading the node layer publishes.
    Path(PathReading),
}

/// The two, coupled.
pub(in crate::tor) struct Coupled {
    node: NodeLayer,
    /// The managed Tor's core. `None` under `off` or an operator's Tor.
    core: Option<Core>,
    deadline: Option<u64>,
}

impl Coupled {
    /// Start under `connectors` at `now`: the node layer, and the managed
    /// Tor's core when the node runs its own Tor.
    pub(in crate::tor) fn start(
        policy: Policy,
        connectors: Connectors,
        now: u64,
    ) -> (Self, Vec<Seen>) {
        Self::start_with(
            policy,
            connectors,
            super::TorSource::of(&CURRENT_DISPOSITION),
            now,
        )
    }

    /// [`Self::start`] offering the fixes of `source`, not this build's:
    /// a pinned trace is then the same on every target.
    pub(in crate::tor) fn start_with(
        policy: Policy,
        connectors: Connectors,
        source: super::TorSource,
        now: u64,
    ) -> (Self, Vec<Seen>) {
        let node = NodeLayer::start_with(connectors, source, now);
        let mut this = Self {
            node,
            core: None,
            deadline: None,
        };
        let mut seen = Vec::new();
        if connectors.tor == TorSetting::Managed {
            let (core, step) = Core::start(policy, now);
            this.core = Some(core);
            this.expand_step(step, now, &mut seen);
        }
        (this, seen)
    }

    /// Fold one of Tor's inputs, or one the driver answered. Under `off` or
    /// an operator's Tor the only one is the stop, and it is the node
    /// layer's own end, which the host sees as the supervisor's stop.
    pub(in crate::tor) fn on_tor(&mut self, input: Input, now: u64) -> Vec<Seen> {
        let mut seen = Vec::new();
        let Some(core) = self.core.as_mut() else {
            assert_eq!(input, Input::Shutdown, "a node that runs no Tor heard Tor");
            return vec![Seen::Act(Action::StopChild)];
        };
        let step = core.on(input, now);
        self.expand_step(step, now, &mut seen);
        seen
    }

    /// Fold one fact the node learned.
    pub(in crate::tor) fn on_node(&mut self, fact: NodeFact, now: u64) -> Vec<Seen> {
        let mut seen = Vec::new();
        let effects = self.node.on(fact, now);
        self.expand_effects(effects, now, &mut seen);
        seen
    }

    /// The instance's deadline fired at `now`.
    pub(in crate::tor) fn on_deadline(&mut self, now: u64) -> Vec<Seen> {
        let mut seen = Vec::new();
        if let Some(core) = self.core.as_mut() {
            let step = core.on_deadline(now);
            self.expand_step(step, now, &mut seen);
        }
        seen
    }

    /// When the instance next has work. The node layer has no deadline.
    pub(in crate::tor) fn deadline(&self) -> Option<u64> {
        self.deadline
    }

    /// The node layer.
    pub(in crate::tor) fn node(&self) -> &NodeLayer {
        &self.node
    }

    /// The instance, when the node runs one.
    pub(in crate::tor) fn core(&self) -> Option<&Core> {
        self.core.as_ref()
    }

    /// The instance, to tell it a reply is about to be folded.
    pub(in crate::tor) fn core_mut(&mut self) -> Option<&mut Core> {
        self.core.as_mut()
    }

    /// The status at `now`: the node layer's part and the instance's own.
    pub(in crate::tor) fn view(&self, now: u64) -> TorStatus {
        self.node
            .status(self.core.as_ref().map(|core| core.view(now)), now)
    }

    /// Health's one boolean.
    pub(in crate::tor) fn hiding(&self) -> bool {
        self.node.hiding()
    }

    fn expand_step(&mut self, step: Step, now: u64, seen: &mut Vec<Seen>) {
        self.deadline = step.deadline;
        for item in step.items {
            match item {
                Produced::Report(report) => {
                    let effects = self.node.report(report, now);
                    self.expand_effects(effects, now, seen);
                }
                Produced::Act(action) => seen.push(Seen::Act(action)),
            }
        }
    }

    fn expand_effects(&mut self, effects: Vec<NodeEffect>, now: u64, seen: &mut Vec<Seen>) {
        for effect in effects {
            match effect {
                NodeEffect::Reading(reading) => seen.push(Seen::Path(reading)),
                NodeEffect::Instance(input) => {
                    let Some(core) = self.core.as_mut() else {
                        continue;
                    };
                    let step = core.on(input.into(), now);
                    self.expand_step(step, now, seen);
                }
            }
        }
    }
}
