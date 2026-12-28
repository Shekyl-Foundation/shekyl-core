// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! An announced block filled from the pool, and one peer asked for the
//! rest (`DRS_X_STORE_FLIP.md` PR2-Q4).
//!
//! A 2008 carries the block and none of its transactions. The model binds
//! what it carries (`bind_announced`) and offers it to the entry, whose
//! assembly fills each listed transaction from the bodies the pool shows.
//! A transaction the pool holds only in its stem phase is not shown, so it
//! is missing like one this node has never seen. The entry answers the
//! indices still missing (`Outcome::MissingBodies`), and one announcer is
//! asked for exactly those (2009). Its reply is bound index by index
//! (`bind_supplied`) and the block is offered again.
//!
//! One 2009 is out for a block at a time, whichever sessions announced it.
//! The others are kept, oldest first. An asked session that closes, whose
//! 2009 passes its deadline, or that the owner could not ask, is passed
//! over for the next, and none of those closes it. When no announcer is
//! left, or the entry finds the block short more than [`MAX_ROUNDS`]
//! times, the fill ends and the body planner fetches the block like any
//! body this node does not hold.

use std::time::Instant;

use shekyl_chain_rules::{bind_supplied, RuleSet};
use shekyl_types::{BlockHash, BlockHeight};
use shekyl_wire::{Block, BlockBody, TxBody};

use crate::model::{body_deadline, CloseCause, Command, Sync};

/// The times the entry may find one block short. The first asks for what
/// the pool did not show; a second covers a shown body the pool dropped
/// between the two reads. A third would be a pool churning under the
/// block, and the body planner fetches it whole instead. A session passed
/// over is not a round: each announcer is asked at most once a round.
pub(crate) const MAX_ROUNDS: u8 = 2;

/// One announced block being filled.
pub(crate) struct Fill<K> {
    /// The block, its carried transactions and its bundle references and
    /// bodies, as announced.
    pub(crate) body: BlockBody,
    /// Transactions a 2009 returned, by listed index.
    pub(crate) supplied: std::collections::BTreeMap<u64, TxBody>,
    /// The sessions that announced the block and may be asked, oldest
    /// first.
    pub(crate) announcers: Vec<K>,
    /// The listed indices the entry found missing, until they are asked.
    pub(crate) missing: Option<Vec<u64>>,
    /// The 2009 out.
    pub(crate) asked: Option<Asked<K>>,
    /// The times the entry found the block short.
    pub(crate) rounds: u8,
}

/// A 2009 out for a block.
pub(crate) struct Asked<K> {
    pub(crate) session: K,
    /// The model's id for its deadline.
    pub(crate) id: u64,
    /// The indices asked, in the order the reply carries them.
    pub(crate) indices: Vec<u64>,
}

impl<K: Copy + Eq> Fill<K> {
    pub(crate) fn new(session: K, body: BlockBody) -> Self {
        Self {
            body,
            supplied: std::collections::BTreeMap::new(),
            announcers: vec![session],
            missing: None,
            asked: None,
            rounds: 0,
        }
    }

    /// `session` announced the block too.
    pub(crate) fn announced_by(&mut self, session: K) {
        if !self.announcers.contains(&session) {
            self.announcers.push(session);
        }
    }

    /// `session` is not asked again: it closed, passed its deadline, or
    /// could not be asked. Its 2009, when it had the one out, ends.
    pub(crate) fn pass_over(&mut self, session: K) {
        self.announcers.retain(|announcer| *announcer != session);
        if self
            .asked
            .as_ref()
            .is_some_and(|asked| asked.session == session)
        {
            if let Some(asked) = self.asked.take() {
                self.missing = Some(asked.indices);
            }
        }
    }

    /// The body to offer: the carried transactions, then those supplied,
    /// in listed order.
    pub(crate) fn offered(&self) -> BlockBody {
        let mut body = self.body.clone();
        body.txs.extend(self.supplied.values().cloned());
        body
    }
}

impl<K, R> Sync<K, R>
where
    K: Copy + Ord + std::hash::Hash + std::fmt::Debug,
    R: Fn(BlockHeight) -> RuleSet,
{
    /// The entry found `indices` of `block` missing from what `session`
    /// offered. A block no fill holds starts one with that session.
    pub(crate) fn fill_missing(
        &mut self,
        session: K,
        block: BlockHash,
        body: BlockBody,
        indices: Vec<u64>,
    ) {
        let fill = self
            .fills
            .entry(block)
            .or_insert_with(|| Fill::new(session, body));
        fill.rounds = fill.rounds.saturating_add(1);
        fill.missing = Some(indices);
    }

    /// Ask one announcer of each block with missing transactions and no
    /// 2009 out. A fill with nobody left to ask, or past [`MAX_ROUNDS`],
    /// ends.
    pub(crate) fn plan_fills(&mut self, now: Instant, out: &mut Vec<Command<K>>) {
        let requests = self.requests();
        let mut ended = Vec::new();
        let blocks: Vec<BlockHash> = self.fills.keys().copied().collect();
        for block in blocks {
            let Some(fill) = self.fills.get_mut(&block) else {
                continue;
            };
            if fill.asked.is_some() {
                continue;
            }
            let Some(indices) = fill.missing.take() else {
                continue;
            };
            if !requests || fill.rounds > MAX_ROUNDS {
                ended.push(block);
                continue;
            }
            fill.announcers
                .retain(|announcer| self.peers.contains_key(announcer));
            let Some(session) = fill.announcers.first().copied() else {
                ended.push(block);
                continue;
            };
            let transit = self
                .peers
                .get(&session)
                .map(|peer| peer.transit)
                .unwrap_or_default();
            let id = self.next_id;
            self.next_id = self.next_id.saturating_add(1);
            fill.asked = Some(Asked {
                session,
                id,
                indices: indices.clone(),
            });
            out.push(Command::RequestMissingTxs {
                session,
                block,
                indices,
                id,
                deadline: body_deadline(now, transit),
            });
        }
        for block in ended {
            self.fills.remove(&block);
        }
    }

    /// `session`'s reply to the 2009 it has out for `block`. One
    /// transaction for each index asked, each the one the block lists
    /// there, is merged and the block offered again; anything else closes
    /// the session, as a body that does not match its header does, and
    /// the next announcer is asked. A reply to a 2009 the fill does not
    /// have out (a late one, after the deadline passed it over) changes
    /// nothing.
    pub(crate) fn on_missing_txs(
        &mut self,
        session: K,
        block: BlockHash,
        txs: Vec<TxBody>,
        now: Instant,
        out: &mut Vec<Command<K>>,
    ) {
        let Some(fill) = self.fills.get_mut(&block) else {
            return;
        };
        if !fill
            .asked
            .as_ref()
            .is_some_and(|asked| asked.session == session)
        {
            return;
        }
        let Some(asked) = fill.asked.take() else {
            return;
        };
        let bound = Block::from_bytes(&fill.body.block)
            .map_err(|_| shekyl_chain_rules::CenRow::B6)
            .and_then(|parsed| {
                bind_supplied(&parsed, &asked.indices, &txs).map_err(|refused| refused.rule)
            });
        if let Err(row) = bound {
            fill.missing = Some(asked.indices);
            self.close(session, CloseCause::Bind(row), out);
            return;
        }
        fill.supplied.extend(asked.indices.into_iter().zip(txs));
        let body = fill.offered();
        self.offer_announced(session, block, &body, now, out);
    }

    /// The owner sent no 2009 for `block` to `session`: the next announcer
    /// is asked.
    pub(crate) fn on_missing_txs_unasked(&mut self, session: K, block: BlockHash) {
        if let Some(fill) = self.fills.get_mut(&block) {
            fill.pass_over(session);
        }
    }

    /// A 2009's deadline: its session is passed over, and not closed.
    /// `true` when `request` was one.
    pub(crate) fn fill_deadline(&mut self, session: K, request: u64) -> bool {
        let Some(fill) = self.fills.values_mut().find(|fill| {
            fill.asked
                .as_ref()
                .is_some_and(|asked| asked.session == session && asked.id == request)
        }) else {
            return false;
        };
        fill.pass_over(session);
        true
    }

    /// `session` is gone: no fill asks it again.
    pub(crate) fn fills_without(&mut self, session: K) {
        for fill in self.fills.values_mut() {
            fill.pass_over(session);
        }
    }

    /// A fill ends once its block is no longer wanted: connected, refused,
    /// or gone from `T`.
    pub(crate) fn prune_fills(&mut self) {
        let tree = &self.tree;
        let accepted = &self.accepted;
        self.fills.retain(|hash, _| {
            tree.contains(*hash) && !tree.remembers(*hash) && !accepted.contains(hash)
        });
    }
}
