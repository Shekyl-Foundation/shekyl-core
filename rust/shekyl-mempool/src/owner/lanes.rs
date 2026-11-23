// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Who gets the next proof worker (RV-3, RV-4 as amended by A1).
//!
//! Two lanes. **The chain's** is served first and holds the one worker
//! nothing else may take, so a flood can never make a tip wait a whole proof.
//! **The relayed lane** is everything that will be relayed: a peer session,
//! an RPC connection and the operator are each one [`Source`], and none has
//! priority. The operator's own transaction waits its turn like anyone's: a
//! node whose own stems kept flowing while relayed ones were refused would
//! tell a watcher which stems were its own.
//!
//! Each source has its own bound, one message's worth. A source past it has
//! its newest offer ignored. **No shared figure refuses anyone**, so no
//! source's offer is lost because of what another source sent. Sources take
//! turns, one transaction each, so an attacker's share of the proof work is
//! its share of the sources.
//!
//! An offer stays charged to its source until its proofs have finished: a
//! source cannot hold more memory by having some of it with a worker.
//!
//! This module decides and does nothing else: it holds no thread, reads no
//! clock, and judges no transaction.

use std::collections::{HashMap, VecDeque};

/// The proof workers the owner feeds. **Provisional:** a structural floor
/// (one for the chain alone, one for everything else) until it is measured
/// on the floor device with the block pipeline running (build brief §10).
pub const PROOF_WORKERS: usize = 2;

/// Who asked, for the relayed lane. A local fact, never a claim of the
/// asker's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Source {
    /// A peer's session, by its socket id.
    Peer(u64),
    /// A foreign caller's RPC connection.
    Rpc(u64),
    /// This node's operator.
    Operator,
}

/// One source's offers, waiting and with a worker.
struct SourceQueue<T> {
    waiting: VecDeque<(T, usize)>,
    /// Charged for everything waiting and everything with a worker.
    charge: usize,
    /// How many of this source's offers a worker holds.
    in_flight: usize,
}

impl<T> SourceQueue<T> {
    const fn new() -> Self {
        Self {
            waiting: VecDeque::new(),
            charge: 0,
            in_flight: 0,
        }
    }

    fn is_idle(&self) -> bool {
        self.waiting.is_empty() && self.in_flight == 0
    }
}

/// The charge a source holds once `charge` joins the `held` it has, or
/// `None` when the offer is not taken.
///
/// A source that holds nothing has its one offer taken whatever the charge:
/// it arrived under the message cap, and one message is the bound.
fn charged_with(held: usize, charge: usize, budget: usize) -> Option<usize> {
    if held == 0 {
        return Some(charge);
    }
    held.checked_add(charge).filter(|total| *total <= budget)
}

/// The relayed lane: a queue per source, and whose turn it is.
pub struct RelayedLane<T> {
    budget: usize,
    sources: HashMap<Source, SourceQueue<T>>,
    /// The sources with something waiting, each once, next turn first.
    turns: VecDeque<Source>,
}

impl<T> RelayedLane<T> {
    /// An empty lane whose sources may each hold `budget`.
    #[must_use]
    pub fn new(budget: usize) -> Self {
        Self {
            budget,
            sources: HashMap::new(),
            turns: VecDeque::new(),
        }
    }

    /// Take `item`, charged `charge`, from `source`.
    ///
    /// # Errors
    ///
    /// `item` back when it would take `source` past its own bound: the
    /// newest offer is the one ignored, and nothing else changes.
    pub fn offer(&mut self, source: Source, charge: usize, item: T) -> Result<(), T> {
        let queue = self.sources.entry(source).or_insert_with(SourceQueue::new);
        let Some(total) = charged_with(queue.charge, charge, self.budget) else {
            return Err(item);
        };
        let was_waiting = !queue.waiting.is_empty();
        queue.charge = total;
        queue.waiting.push_back((item, charge));
        if !was_waiting {
            self.turns.push_back(source);
        }
        Ok(())
    }

    /// The next source's oldest offer, with its charge. It stays charged
    /// until [`Self::finished`].
    pub fn take_next(&mut self) -> Option<(Source, T, usize)> {
        let source = self.turns.pop_front()?;
        let queue = self
            .sources
            .get_mut(&source)
            .expect("a source in the turns has a queue");
        let (item, charge) = queue
            .waiting
            .pop_front()
            .expect("a source in the turns has an offer waiting");
        queue.in_flight += 1;
        if !queue.waiting.is_empty() {
            self.turns.push_back(source);
        }
        Some((source, item, charge))
    }

    /// A worker is done with one of `source`'s offers, charged `charge`. A
    /// source that closed meanwhile has nothing left to release.
    pub fn finished(&mut self, source: Source, charge: usize) {
        let Some(queue) = self.sources.get_mut(&source) else {
            return;
        };
        queue.charge = queue.charge.saturating_sub(charge);
        queue.in_flight = queue.in_flight.saturating_sub(1);
        if queue.is_idle() {
            self.sources.remove(&source);
        }
    }

    /// `source` is gone, or refused as malformed: what it has waiting is
    /// dropped and handed back. What a worker already holds finishes on
    /// its own, and its charge goes with the source.
    pub fn close(&mut self, source: Source) -> Vec<T> {
        self.turns.retain(|turn| *turn != source);
        self.sources
            .remove(&source)
            .map(|queue| queue.waiting.into_iter().map(|(item, _)| item).collect())
            .unwrap_or_default()
    }

    /// Whether anything is waiting.
    #[must_use]
    pub fn has_waiting(&self) -> bool {
        !self.turns.is_empty()
    }
}

/// The two kinds of work a proof worker takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkClass {
    /// The chain's.
    Chain,
    /// The relayed lane's.
    Relayed,
}

/// How many workers are busy, and on what. The relayed lane may never hold
/// the last worker: that is the guarantee a flood cannot break.
#[derive(Clone, Copy, Debug)]
pub struct Capacity {
    total: usize,
    chain: usize,
    relayed: usize,
}

impl Capacity {
    /// `total` workers, or `None` for fewer than two: with one, the worker
    /// reserved for the chain would leave the relayed lane nothing.
    #[must_use]
    pub const fn new(total: usize) -> Option<Self> {
        if total < 2 {
            return None;
        }
        Some(Self {
            total,
            chain: 0,
            relayed: 0,
        })
    }

    /// Whether a worker is free for `class`.
    #[must_use]
    pub const fn can_take(&self, class: WorkClass) -> bool {
        if self.chain + self.relayed >= self.total {
            return false;
        }
        match class {
            WorkClass::Chain => true,
            WorkClass::Relayed => self.relayed + 1 < self.total,
        }
    }

    /// Mark one worker busy on `class`. The caller asked [`Self::can_take`].
    pub fn take(&mut self, class: WorkClass) {
        debug_assert!(self.can_take(class));
        match class {
            WorkClass::Chain => self.chain += 1,
            WorkClass::Relayed => self.relayed += 1,
        }
    }

    /// One worker on `class` is free again.
    pub fn free(&mut self, class: WorkClass) {
        match class {
            WorkClass::Chain => self.chain = self.chain.saturating_sub(1),
            WorkClass::Relayed => self.relayed = self.relayed.saturating_sub(1),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Source = Source::Peer(1);
    const B: Source = Source::Peer(2);

    /// Sources take turns, one offer each, whatever each has waiting, and
    /// the operator is one of them: an operator offer made after a flood
    /// from one peer is served second, not first and not last.
    /// Red edit: drain one source before the next, or put the operator
    /// first.
    #[test]
    fn sources_take_turns_and_the_operator_has_no_priority() {
        let mut lane = RelayedLane::new(100);
        for item in [1, 2, 3] {
            lane.offer(A, 1, item).expect("in budget");
        }
        lane.offer(Source::Operator, 1, 9).expect("in budget");
        lane.offer(B, 1, 7).expect("in budget");
        let order: Vec<(Source, i32)> =
            std::iter::from_fn(|| lane.take_next().map(|(source, item, _)| (source, item)))
                .collect();
        assert_eq!(
            order,
            vec![(A, 1), (Source::Operator, 9), (B, 7), (A, 2), (A, 3)]
        );
    }

    /// A source past its own bound has its newest offer ignored, and
    /// another source is not touched by it: there is no shared figure.
    /// Red edit: charge one total across the sources.
    #[test]
    fn a_source_past_its_bound_loses_only_its_own_newest_offer() {
        let mut lane = RelayedLane::new(10);
        lane.offer(A, 6, 1).expect("the first");
        lane.offer(A, 4, 2).expect("the budget itself fits");
        assert_eq!(lane.offer(A, 1, 3), Err(3), "one past it does not");
        lane.offer(B, 10, 4)
            .expect("another source has its own bound");
        lane.offer(Source::Rpc(5), 10, 5).expect("and another");
    }

    /// A source that holds nothing has one message taken whatever its
    /// charge: it came in under the cap.
    #[test]
    fn a_source_holding_nothing_has_one_offer_taken() {
        let mut lane = RelayedLane::new(10);
        lane.offer(A, 11, 1).expect("one message is the bound");
        assert_eq!(lane.offer(A, 1, 2), Err(2));
    }

    /// An offer with a worker stays charged, so a source cannot hold more
    /// by having some of it in flight, and its charge returns when the
    /// worker is done.
    /// Red edit: release the charge in `take_next`.
    #[test]
    fn an_offer_with_a_worker_stays_charged_until_it_finishes() {
        let mut lane = RelayedLane::new(10);
        lane.offer(A, 10, 1).expect("the first");
        let (source, _, charge) = lane.take_next().expect("taken");
        assert_eq!(lane.offer(A, 1, 2), Err(2), "still charged");
        lane.finished(source, charge);
        lane.offer(A, 10, 3).expect("released");
    }

    /// A closed source's waiting offers are handed back and never served;
    /// the others keep their turns; a worker finishing for it afterwards
    /// changes nothing.
    /// Red edit: leave the source in the turns.
    #[test]
    fn a_closed_source_takes_its_waiting_offers() {
        let mut lane = RelayedLane::new(100);
        lane.offer(A, 1, 1).expect("in budget");
        lane.offer(A, 1, 2).expect("in budget");
        lane.offer(B, 1, 3).expect("in budget");
        let (source, item, charge) = lane.take_next().expect("A's first");
        assert_eq!((source, item), (A, 1));
        assert_eq!(lane.close(A), vec![2]);
        lane.finished(source, charge);
        assert_eq!(lane.take_next().map(|(s, i, _)| (s, i)), Some((B, 3)));
        assert!(!lane.has_waiting());
    }

    /// The relayed lane can never hold every worker, and the chain can
    /// always take the one it leaves.
    /// Red edit: let the relayed lane take the last worker.
    #[test]
    fn the_relayed_lane_never_holds_the_last_worker() {
        for total in 2..6 {
            let mut capacity = Capacity::new(total).expect("two or more");
            let mut taken = 0;
            while capacity.can_take(WorkClass::Relayed) {
                capacity.take(WorkClass::Relayed);
                taken += 1;
            }
            assert_eq!(taken, total - 1);
            assert!(capacity.can_take(WorkClass::Chain));
            capacity.take(WorkClass::Chain);
            assert!(!capacity.can_take(WorkClass::Chain));
            capacity.free(WorkClass::Relayed);
            assert!(capacity.can_take(WorkClass::Relayed));
        }
    }

    /// One worker cannot keep the guarantee, so it is refused.
    #[test]
    fn fewer_than_two_workers_is_refused() {
        assert!(Capacity::new(0).is_none());
        assert!(Capacity::new(1).is_none());
        assert!(Capacity::new(PROOF_WORKERS).is_some());
    }
}
