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
//! Each source has its own bound, one message's worth, and it is charged
//! **where the offer is made**, before anything is sent to the owner
//! ([`SourceBound`]). A source past it has its newest offer ignored on its
//! own side, so nothing between a door and the owner is charged to no one,
//! and the owner's inbox holds at most the sum of the sources' bounds. **No
//! shared figure refuses anyone**, so no source's offer is lost because of
//! what another source sent. Sources take turns, one transaction each, so an
//! attacker's share of the proof work is its share of the sources.
//!
//! An offer stays charged to its source until the owner is done with it, its
//! proofs included: the [`Charge`] travels with the offer and is released
//! when it is dropped, on whichever path the offer ends.
//!
//! This module decides and does nothing else: it holds no thread, reads no
//! clock, and judges no transaction.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// The proof workers the owner feeds, one of them the chain's alone (Rick,
/// 2026-12-01, from the floor session `BA-T48`,
/// `docs/benchmarks/pool_owner_floor_pi4_20261130.md`). At the design load
/// three halve the relayed lane's wait against two (2.6 s against 5.2 s on
/// the floor device); a fourth buys 0.7 s more.
///
/// A constant, never scaled by the cores: the embargo is derived from the
/// relayed lane's wait on the floor device (`RV-Q1`), and a count that grew
/// with the machine would leave that derivation true on the floor device
/// alone. The contention with block validation is small: while the node is
/// behind the relayed lane waits and is not judged, so these workers are
/// idle through a sync and compete only at the tip, one block at a time.
pub const PROOF_WORKERS: usize = 3;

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

/// A source from outside this node: what a door for a peer's session or a
/// foreign caller's connection is made for. The operator is not one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Outside {
    /// A peer's session, by its socket id.
    Peer(u64),
    /// A foreign caller's RPC connection.
    Rpc(u64),
}

impl From<Outside> for Source {
    fn from(outside: Outside) -> Self {
        match outside {
            Outside::Peer(id) => Self::Peer(id),
            Outside::Rpc(id) => Self::Rpc(id),
        }
    }
}

/// What a waiting offer's parsed transaction holds in memory, at most, per
/// byte its source is charged for it (its serialized length; Rick,
/// 2026-12-01, `POOL_OWNER_ROUND.md` §5g). An upper bound over every shape
/// the door's parse admits, not an average.
///
/// Derived from the largest shapes the caps allow: an input or an output
/// costs about as much parsed as on the wire, since its PQC key, signature
/// and KEM blobs are held byte for byte, so every spend up to the input cap
/// (22) by the output cap (16) holds at most 1.31 times its bytes (the
/// smallest, where the transaction's own fixed size weighs most). The one
/// list that costs more parsed is a bond post's holdings: a shard id is a
/// varint of one or two bytes and eight parsed, so the worst is a bond post
/// carrying the cap of `MAX_HOLDINGS_SHARDS` (4,096) ids, 17,405 bytes that
/// hold 43,843 (2.52). A JoinMarket post adds byte blobs held one for one,
/// which only lower the ratio. The wire reads that list at exactly its
/// count; grown by pushes it would reach 3.3.
///
/// So a source's waiting offers hold at most this many times its budget in
/// parsed transactions. A peer's offer also keeps its bytes once more, in
/// the relay's reply, to stem or fluff on admission, and a few hundred
/// bytes of bookkeeping against an offer of several kilobytes: every spend
/// carries a hybrid signature, and every output a KEM ciphertext.
pub const PARSED_HELD_PER_CHARGED_BYTE: usize = 3;

/// One source's bound, held where its offers are made. Shared by every
/// handle that offers as that source (the operator's are clones of one).
#[derive(Debug)]
pub struct SourceBound {
    budget: usize,
    held: AtomicUsize,
}

impl SourceBound {
    /// A bound of `budget` bytes, holding nothing.
    #[must_use]
    pub fn new(budget: usize) -> Arc<Self> {
        Arc::new(Self {
            budget,
            held: AtomicUsize::new(0),
        })
    }

    /// Charge `charge` to this source, or `None` when it would take the
    /// source past its bound: the newest offer is the one ignored.
    ///
    /// A source that holds nothing has its one offer taken whatever the
    /// charge: it arrived under the message cap, and one message is the
    /// bound. One atomic step, so handles sharing the bound cannot both
    /// pass a check that only one of them fits.
    #[must_use]
    pub fn charge(self: &Arc<Self>, charge: usize) -> Option<Charge> {
        let mut held = self.held.load(Ordering::Acquire);
        loop {
            let total = charged_with(held, charge, self.budget)?;
            match self
                .held
                .compare_exchange_weak(held, total, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    return Some(Charge {
                        bound: Arc::clone(self),
                        amount: charge,
                    })
                }
                Err(now) => held = now,
            }
        }
    }

    /// What the source holds now.
    #[must_use]
    pub fn held(&self) -> usize {
        self.held.load(Ordering::Acquire)
    }
}

/// What one offer holds of its source's bound, released when dropped.
#[derive(Debug)]
pub struct Charge {
    bound: Arc<SourceBound>,
    amount: usize,
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.bound.held.fetch_sub(self.amount, Ordering::AcqRel);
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

/// The relayed lane: a queue per source, and whose turn it is. What each
/// source may hold is its [`SourceBound`]'s, charged before the offer gets
/// here.
pub struct RelayedLane<T> {
    sources: HashMap<Source, VecDeque<T>>,
    /// The sources with something waiting, each once, next turn first.
    turns: VecDeque<Source>,
}

impl<T> Default for RelayedLane<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> RelayedLane<T> {
    /// An empty lane.
    #[must_use]
    pub fn new() -> Self {
        Self {
            sources: HashMap::new(),
            turns: VecDeque::new(),
        }
    }

    /// Whether no source has anything waiting.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.turns.is_empty()
    }

    /// Queue `item` from `source`.
    pub fn offer(&mut self, source: Source, item: T) {
        let queue = self.sources.entry(source).or_default();
        if queue.is_empty() {
            self.turns.push_back(source);
        }
        queue.push_back(item);
    }

    /// The next source's oldest offer.
    pub fn take_next(&mut self) -> Option<(Source, T)> {
        let source = self.turns.pop_front()?;
        let queue = self
            .sources
            .get_mut(&source)
            .expect("a source in the turns has a queue");
        let item = queue
            .pop_front()
            .expect("a source in the turns has an offer waiting");
        if queue.is_empty() {
            self.sources.remove(&source);
        } else {
            self.turns.push_back(source);
        }
        Some((source, item))
    }

    /// `source` is gone, or refused as malformed: what it has waiting is
    /// dropped and handed back. What a worker already holds finishes on
    /// its own.
    pub fn close(&mut self, source: Source) -> Vec<T> {
        self.turns.retain(|turn| *turn != source);
        self.sources
            .remove(&source)
            .map(Vec::from)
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

    /// How many workers this capacity schedules. The owner starts this many
    /// threads: the scheduler's total and the threads are one number.
    #[must_use]
    pub const fn workers(self) -> usize {
        self.total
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
        let mut lane = RelayedLane::new();
        for item in [1, 2, 3] {
            lane.offer(A, item);
        }
        lane.offer(Source::Operator, 9);
        lane.offer(B, 7);
        let order: Vec<(Source, i32)> = std::iter::from_fn(|| lane.take_next()).collect();
        assert_eq!(
            order,
            vec![(A, 1), (Source::Operator, 9), (B, 7), (A, 2), (A, 3)]
        );
    }

    /// A source past its own bound has its newest offer ignored where it
    /// is made, and another source is not touched by it: there is no
    /// shared figure.
    /// Red edit: give two sources one bound.
    #[test]
    fn a_source_past_its_bound_loses_only_its_own_newest_offer() {
        let (a, b) = (SourceBound::new(10), SourceBound::new(10));
        let _first = a.charge(6).expect("the first");
        let _second = a.charge(4).expect("the budget itself fits");
        assert!(a.charge(1).is_none(), "one past it does not");
        let _other = b.charge(10).expect("another source has its own bound");
        assert_eq!((a.held(), b.held()), (10, 10));
    }

    /// A charge that would wrap the held total is refused, never taken as
    /// a small total. Red edit: `wrapping_add` in `charged_with`; the first
    /// case is taken.
    #[test]
    fn a_charge_that_would_wrap_is_refused() {
        assert_eq!(charged_with(usize::MAX, 1, usize::MAX), None);
        assert_eq!(
            charged_with(usize::MAX - 1, 1, usize::MAX),
            Some(usize::MAX)
        );
    }

    /// A source that holds nothing has one message taken whatever its
    /// charge: it came in under the cap.
    #[test]
    fn a_source_holding_nothing_has_one_offer_taken() {
        let bound = SourceBound::new(10);
        let _one = bound.charge(11).expect("one message is the bound");
        assert!(bound.charge(1).is_none());
    }

    /// An offer stays charged until it is dropped, wherever that is: a
    /// worker's hands, an answer, a closed source. Dropping it releases
    /// exactly its own charge.
    /// Red edit: release nothing on drop, or release the whole bound.
    #[test]
    fn a_charge_is_held_until_it_is_dropped() {
        let bound = SourceBound::new(10);
        let first = bound.charge(4).expect("the first");
        let second = bound.charge(6).expect("the second");
        assert!(bound.charge(1).is_none(), "still charged");
        drop(first);
        assert_eq!(bound.held(), 6);
        let _third = bound.charge(4).expect("released");
        drop(second);
        assert_eq!(bound.held(), 4);
    }

    /// Handles sharing one bound (the operator's) race to charge it: the
    /// held total never passes the bound, whatever the interleaving, and
    /// returns to nothing when every charge is dropped.
    /// Red edit: load, check and store as three steps.
    #[test]
    fn a_shared_bound_holds_under_contention() {
        let bound = SourceBound::new(1_000);
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let bound = Arc::clone(&bound);
                std::thread::spawn(move || {
                    let mut most = 0;
                    for _ in 0..10_000 {
                        if let Some(charge) = bound.charge(7) {
                            most = most.max(bound.held());
                            drop(charge);
                        }
                    }
                    most
                })
            })
            .collect();
        for thread in threads {
            assert!(thread.join().expect("no panic") <= 1_000);
        }
        assert_eq!(bound.held(), 0);
    }

    /// A closed source's waiting offers are handed back and never served;
    /// the others keep their turns.
    /// Red edit: leave the source in the turns.
    #[test]
    fn a_closed_source_takes_its_waiting_offers() {
        let mut lane = RelayedLane::new();
        lane.offer(A, 1);
        lane.offer(A, 2);
        lane.offer(B, 3);
        assert_eq!(lane.take_next(), Some((A, 1)));
        assert_eq!(lane.close(A), vec![2]);
        assert_eq!(lane.take_next(), Some((B, 3)));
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
