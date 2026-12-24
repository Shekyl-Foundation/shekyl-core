// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One successor's waiting stems, served a source at a time.
//!
//! A source is the session a stem arrived on, this node is one source like
//! any other, and the sessions that have closed are one source between
//! them. When the lane is free it takes the oldest stem of the source
//! whose turn it is, and that source goes to the back of the ring. A
//! source that queues many stems therefore delays its own and nobody
//! else's (`DAEMON_RELAY_PRIVACY.md` §12.12).

use std::collections::{HashMap, VecDeque};

use shekyl_relay_privacy::stem_map::ConnectionId;

use crate::stem_watch::TxId;

/// The source a waiting stem is queued under.
///
/// It is a key and nothing branches on which it is: each source has one
/// turn in the round and one bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Source {
    /// This node. It never departs.
    Own,
    /// A session that is open, by its id.
    Session(ConnectionId),
    /// Every session that has closed, together. A peer that reconnects
    /// has a new session, and what its closed ones left waiting is here:
    /// reconnecting gains it no turn and no room (§12.12).
    Departed,
}

/// Whether a stem joined a lane's queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Admit {
    /// It joined the end of its source's stems.
    Queued,
    /// It was already waiting on this lane.
    Already,
    /// Its source is at its bound, or the lane is at its total. The
    /// caller fires it.
    Full,
}

/// The stems waiting for one lane: a queue a source, served in turn.
#[derive(Debug, Default)]
pub(super) struct LaneQueue {
    /// The sources with a stem waiting, in the order their turns come.
    turns: VecDeque<Source>,
    /// Each such source's stems, oldest first. No entry is empty.
    waiting: HashMap<Source, VecDeque<TxId>>,
    /// The source each waiting stem is queued under.
    source_of: HashMap<TxId, Source>,
}

impl LaneQueue {
    /// How many stems wait, over every source.
    pub(super) fn len(&self) -> usize {
        self.source_of.len()
    }

    /// How many of `source`'s stems wait.
    pub(super) fn of(&self, source: Source) -> usize {
        self.waiting.get(&source).map_or(0, VecDeque::len)
    }

    /// The stem the lane takes next: the oldest of the source whose turn
    /// it is.
    pub(super) fn next(&self) -> Option<TxId> {
        let source = self.turns.front()?;
        self.waiting.get(source)?.front().copied()
    }

    /// `tx` joins `source` unless it is already waiting or the lane's
    /// bounds are taken. A source with nothing waiting joins the back of
    /// the ring.
    pub(super) fn admit(
        &mut self,
        source: Source,
        tx: TxId,
        per_source: usize,
        total: usize,
    ) -> Admit {
        if self.source_of.contains_key(&tx) {
            return Admit::Already;
        }
        if self.of(source) >= per_source || self.len() >= total {
            return Admit::Full;
        }
        let queue = self.waiting.entry(source).or_default();
        if queue.is_empty() {
            self.turns.push_back(source);
        }
        queue.push_back(tx);
        self.source_of.insert(tx, source);
        Admit::Queued
    }

    /// The lane took `tx`: it leaves the queue, and its source's turn is
    /// spent.
    pub(super) fn took(&mut self, tx: &TxId) {
        let Some(source) = self.remove(tx) else {
            return;
        };
        if let Some(at) = self.turns.iter().position(|turn| *turn == source) {
            self.turns.remove(at);
            self.turns.push_back(source);
        }
    }

    /// `tx` leaves the queue. Its source keeps its place in the ring
    /// while it has another stem waiting.
    pub(super) fn remove(&mut self, tx: &TxId) -> Option<Source> {
        let source = self.source_of.remove(tx)?;
        let queue = self.waiting.get_mut(&source)?;
        queue.retain(|waiting| waiting != tx);
        if queue.is_empty() {
            self.waiting.remove(&source);
            self.turns.retain(|turn| *turn != source);
        }
        Some(source)
    }

    /// `session` closed: its stems leave their own source, oldest first,
    /// and its turn goes with them. The caller queues each again under
    /// [`Source::Departed`], within that source's bound.
    pub(super) fn close(&mut self, session: ConnectionId) -> VecDeque<TxId> {
        let source = Source::Session(session);
        let Some(stems) = self.waiting.remove(&source) else {
            return VecDeque::new();
        };
        self.turns.retain(|turn| *turn != source);
        for tx in &stems {
            self.source_of.remove(tx);
        }
        stems
    }
}
