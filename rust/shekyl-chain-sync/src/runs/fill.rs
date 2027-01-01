// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! An announced block filled from the pool, and its announcers asked for
//! the rest (`DRS_X_STORE_FLIP.md` PR2-Q4).
//!
//! A 2008 carries the block and none of its transactions. The model binds
//! what it carries (`bind_announced`) and offers it to the entry, whose
//! assembly fills each listed transaction from the bodies the pool shows.
//! A transaction the pool holds only in its stem phase is not shown, so it
//! is missing like one this node has never seen. The entry answers the
//! indices still missing (`Outcome::MissingBodies`), and an announcer is
//! asked for exactly those (2009). The first reply that binds index by
//! index (`bind_supplied`) fills the block, and it is offered again.
//!
//! One 2009 goes out first. When it is unanswered after
//! [`ASK_ANOTHER_AFTER`], another announcer is asked as well, and again
//! after as long, up to [`ASKED_MOST`] for one block. One of those places
//! is kept for an outbound session: inbound sessions take at most
//! [`ASKED_INBOUND_MOST`], so announcers this node did not choose cannot
//! hold every place. Slowness closes nobody: each 2009 ends at its own
//! deadline, which passes its session over. A reply that does not bind
//! closes its sender, as a body that does not match its header does. A
//! reply to a 2009 of a round already filled, or of an earlier round, is
//! dropped without fault, and a session with a 2009 still out for the
//! block is not asked again. When every announcer left has a 2009 of an
//! earlier round out, the round waits for the first of those to end, and
//! that session is then asked for this round's indices.
//!
//! A fill is in one [`Stage`], and each stage names what ends it. While its
//! body is on the entry's side (held, offered, or awaiting its bundle
//! bodies), every path that drops a body from there returns the hashes it
//! dropped to [`Sync::bodies_dropped`], which passes that announcer over
//! and has the block offered again under the next. When no announcer is
//! left, or the entry finds the block short more than [`MAX_ROUNDS`]
//! times, the fill ends and the body planner fetches the block like any
//! body this node does not hold.
//!
//! **A silent announcer does not keep the block from its holders** (#2140's
//! follow-up, Rick 2026-12-29; the rule completed 2026-12-31). While a
//! fill lasts, its block stays out of the batched body span
//! ([`Reach::Announcers`] and [`Reach::Holders`] alike), so the blocks
//! below it are sourced as they were. When the last 2009 has gone
//! unanswered for [`ASK_ANOTHER_AFTER`] and none can be sent now, whether
//! the announcers ran out or the places did, the reach widens to
//! [`Reach::Holders`] for as long as the fill lasts. The planner then
//! fetches that block alone, its own 2013, from a session that holds it
//! and has no 2009 out for it, while the 2009 stays out. One span a call:
//! the batch when it has a source, and otherwise the holder's block.
//!
//! **A whole body that binds always wins**, whatever the reach: it is
//! dropped only when the block is accepted or its body is already on the
//! entry's side. Kept, it ends the fill. A skeleton, a copy the entry's
//! side does not keep, or one that only joins a wait already under way,
//! leaves the fill and its 2009s in place. A 2009 is not sent to a session
//! that did not announce the block: one that does not hold it closes the
//! asker (`MissingTxsRefused::UnknownBlock`), where a 2013 comes back
//! missed.
//!
//! **A short announce starts a fill only for a tip above a block the node
//! has**: the block's parent is connected, or its body is on the entry's
//! side, and no valid header in `T` stands on the block. A fill already
//! started ends once a header comes to stand on its block, and the body
//! planner fetches it. Otherwise the announcer counts as a source
//! (`runs::entry`), so silent announcers can delay only a tip.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use shekyl_chain_rules::{bind_supplied, RuleSet};
use shekyl_types::{BlockHash, BlockHeight};
use shekyl_wire::{Block, BlockBody, TxBody};

use crate::model::{body_deadline, CloseCause, Command, Direction, Sync};
use crate::peer::Peer;

/// The times the entry may find one block short. The first asks for what
/// the pool did not show; a second covers a shown body the pool dropped
/// between the two reads. A third would be a pool churning under the
/// block, and the body planner fetches it whole instead.
pub const MAX_ROUNDS: u8 = 2;

/// How long a 2009 goes unanswered before another announcer is asked as
/// well. An assumption, not a measurement of this path: the slowest body
/// response CS-Q11 saw over managed Tor was 8.2 s, and a 2009's answer is
/// one block's missing transactions at most.
pub const ASK_ANOTHER_AFTER: Duration = Duration::from_secs(10);

/// The most 2009s of one round out for one block at once.
pub const ASKED_MOST: usize = 3;

/// The most of those inbound sessions may hold: one place is kept for an
/// outbound session, and stays empty until one announces the block.
pub const ASKED_INBOUND_MOST: usize = ASKED_MOST - 1;

/// Who may deliver a fill's block. It only widens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reach {
    /// Its announcers, by 2009. The body planner leaves the block alone;
    /// a whole copy a 2013 already out brings is still kept, and ends the
    /// fill.
    Announcers,
    /// Its announcers, and any session that holds it, by its own 2013: the
    /// last 2009 went unanswered for [`ASK_ANOTHER_AFTER`], and no 2009
    /// could be sent then. The block stays out of the batched span. The
    /// fill ends when a whole copy is kept on the entry's side.
    Holders,
}

/// Where a fill is, and what ends it.
pub(crate) enum Stage<K> {
    /// The body is on the entry's side under `session`: held, offered, or
    /// awaiting its bundle bodies. Ends at the entry's answer, or when
    /// that side drops it ([`Sync::bodies_dropped`]).
    WithEntry { session: K },
    /// The entry's side dropped the body. Within the step, the planner
    /// offers it again under the next announcer, or ends the fill.
    Dropped,
    /// The entry found `indices` missing. Within the step, the planner
    /// asks an announcer, or ends the fill.
    Short { indices: Vec<u64> },
    /// `indices` are asked, and a 2009 of this round is out; or every
    /// announcer left has a 2009 of an earlier round out, and the round
    /// waits for one to end, which frees its session to be asked. Ends at
    /// the first reply that binds, or when the last 2009 of this round
    /// ends, or, with none of this round out, when any 2009 ends.
    Asked { indices: Vec<u64>, last: Instant },
}

/// One 2009 out for a block.
pub(crate) struct Request<K> {
    pub(crate) session: K,
    /// The model's id for its deadline.
    pub(crate) id: u64,
    /// The round it was asked in ([`Fill::rounds`]).
    pub(crate) round: u8,
    /// The indices asked, in the order the reply carries them.
    pub(crate) indices: Vec<u64>,
}

/// One announced block being filled.
pub(crate) struct Fill<K> {
    /// The block, its carried transactions and its bundle references and
    /// bodies, as announced.
    pub(crate) body: BlockBody,
    /// Transactions a 2009 returned, by listed index.
    pub(crate) supplied: BTreeMap<u64, TxBody>,
    /// The sessions that announced the block and may be asked, oldest
    /// first.
    pub(crate) announcers: Vec<K>,
    /// Every 2009 out for the block, of this round or an earlier one,
    /// until it is answered, passes its deadline, is not sent, or its
    /// session goes.
    pub(crate) out: Vec<Request<K>>,
    pub(crate) stage: Stage<K>,
    /// Who may deliver the block.
    pub(crate) reach: Reach,
    /// The times the entry found the block short.
    pub(crate) rounds: u8,
}

impl<K: Copy + Ord> Fill<K> {
    /// A fill whose body `session` announced, now going to the entry.
    pub(crate) fn new(session: K, body: BlockBody) -> Self {
        Self {
            body,
            supplied: BTreeMap::new(),
            announcers: vec![session],
            out: Vec::new(),
            stage: Stage::WithEntry { session },
            reach: Reach::Announcers,
            rounds: 0,
        }
    }

    /// Whether the body planner leaves the block to its announcers: no
    /// holder is asked. A whole copy a 2013 already out brings is still
    /// kept, and ends the fill.
    pub(crate) const fn reserves(&self) -> bool {
        matches!(self.reach, Reach::Announcers)
    }

    /// Whether `session` has a 2009 out for the block, of any round.
    pub(crate) fn asks(&self, session: K) -> bool {
        self.out.iter().any(|request| request.session == session)
    }

    /// `session` announced the block too.
    pub(crate) fn announced_by(&mut self, session: K) {
        if !self.announcers.contains(&session) {
            self.announcers.push(session);
        }
    }

    /// `session` is not asked, or offered under, again.
    pub(crate) fn pass_over(&mut self, session: K) {
        self.announcers.retain(|announcer| *announcer != session);
    }

    /// The 2009s of this round still out.
    fn current(&self) -> impl Iterator<Item = &Request<K>> {
        self.out
            .iter()
            .filter(move |request| request.round == self.rounds)
    }

    /// Take `session`'s 2009 out of the record. When it was this round's
    /// last, the round's indices are to be asked again.
    fn take_request(&mut self, session: K) -> Option<Request<K>> {
        let at = self
            .out
            .iter()
            .position(|request| request.session == session)?;
        let request = self.out.remove(at);
        if self.current().next().is_none() {
            if let Stage::Asked { indices, .. } = &mut self.stage {
                let indices = std::mem::take(indices);
                self.stage = Stage::Short { indices };
            }
        }
        Some(request)
    }

    /// `session`'s 2009 ended unanswered: past its deadline, not sent, or
    /// its session gone. One of this round passes the session over.
    fn request_ended(&mut self, session: K) {
        if let Some(request) = self.take_request(session) {
            if request.round == self.rounds {
                self.pass_over(session);
            }
        }
    }

    /// Whether an announcer still has a 2009 out for the block, of any
    /// round: it can be asked again once that one ends.
    fn announcer_has_one_out(&self) -> bool {
        self.out
            .iter()
            .any(|request| self.announcers.contains(&request.session))
    }

    /// The body to offer: the carried transactions, then those supplied,
    /// in listed order.
    pub(crate) fn offered(&self) -> BlockBody {
        let mut body = self.body.clone();
        body.txs.extend(self.supplied.values().cloned());
        body
    }

    /// The oldest live announcer with no 2009 out for the block that a
    /// place is free for: any of [`ASKED_MOST`] for an outbound session,
    /// one of [`ASKED_INBOUND_MOST`] for an inbound one.
    fn next_to_ask(&self, peers: &BTreeMap<K, Peer<K>>) -> Option<K> {
        let direction = |session: &K| peers.get(session).map(|peer| peer.direction);
        if self.current().count() >= ASKED_MOST {
            return None;
        }
        let inbound = self
            .current()
            .filter(|request| direction(&request.session) == Some(Direction::Inbound))
            .count();
        self.announcers.iter().copied().find(|session| {
            !self.out.iter().any(|request| request.session == *session)
                && match direction(session) {
                    Some(Direction::Outbound) => true,
                    Some(Direction::Inbound) => inbound < ASKED_INBOUND_MOST,
                    None => false,
                }
        })
    }
}

impl<K, R> Sync<K, R>
where
    K: Copy + Ord + std::hash::Hash + std::fmt::Debug,
    R: Fn(BlockHeight) -> RuleSet,
{
    /// The entry found `indices` of `block` missing from what `session`
    /// offered. A block no fill holds starts one with that session. A
    /// fill keeps the bundle bodies of the copy the entry was offered: a
    /// wait for them may have completed that copy since the fill began,
    /// and offered again without them, the block would wait and ask for
    /// them again.
    pub(crate) fn fill_missing(
        &mut self,
        session: K,
        block: BlockHash,
        body: BlockBody,
        indices: Vec<u64>,
    ) {
        let fill = match self.fills.entry(block) {
            std::collections::btree_map::Entry::Vacant(vacant) => {
                vacant.insert(Fill::new(session, body))
            }
            std::collections::btree_map::Entry::Occupied(occupied) => {
                let fill = occupied.into_mut();
                fill.body.bundle_bodies = body.bundle_bodies;
                fill
            }
        };
        fill.announced_by(session);
        fill.rounds = fill.rounds.saturating_add(1);
        fill.stage = Stage::Short { indices };
    }

    /// The one place a body dropped from the entry's side is taken.
    /// [`Self::body_with_the_entry`] still holding any copy means this
    /// drop is not the last. A block being filled whose body is no longer
    /// there passes its announcer over, and [`Self::plan_fills`] offers it
    /// again under the next within the same step. A block no fill holds
    /// is the body planner's, as before.
    pub(crate) fn bodies_dropped(&mut self, dropped: impl IntoIterator<Item = BlockHash>) {
        for hash in dropped {
            if self.body_with_the_entry(hash) {
                continue;
            }
            let Some(fill) = self.fills.get_mut(&hash) else {
                continue;
            };
            if let Stage::WithEntry { session } = fill.stage {
                fill.pass_over(session);
                fill.stage = Stage::Dropped;
            }
        }
    }

    /// Move every fill on: one dropped from the entry's side is offered
    /// again, one short is asked, and one asked asks another announcer
    /// once its last 2009 has gone unanswered for [`ASK_ANOTHER_AFTER`]. A
    /// fill with nobody left to ask or offer under, past [`MAX_ROUNDS`],
    /// or while this node is not asking peers, ends. A fill whose block
    /// is accepted, or that a valid header in `T` now stands on, ends
    /// too: the block is the body planner's, and a 2009 still out
    /// expires. Its announcers stay the block's sources. Then the wake for
    /// the next ask is armed.
    pub(crate) fn plan_fills(&mut self, now: Instant, out: &mut Vec<Command<K>>) {
        let blocks: Vec<BlockHash> = self.fills.keys().copied().collect();
        for block in blocks {
            if self.accepted.contains(&block) {
                self.fills.remove(&block);
                continue;
            }
            // No longer a tip: a header proved above the block puts the
            // block back with the planner. `prune_fills` does not run on
            // that insert. Every session that announced the block holds
            // it. The one whose announce proved the header had its
            // frontier raised then; one that announced it again while the
            // fill ran was known to the fill alone, and once the fill
            // ended the planner would find no source in it.
            if !self.tree.is_tip(block) {
                let Some(fill) = self.fills.remove(&block) else {
                    continue;
                };
                if let Some(height) = self.tree.connecting(block) {
                    for announcer in fill.announcers {
                        self.note_frontier(announcer, height, block);
                    }
                }
                continue;
            }
            match self.fills.get(&block).map(|fill| &fill.stage) {
                Some(Stage::Dropped) => self.offer_again(block, now, out),
                Some(Stage::Short { .. } | Stage::Asked { .. }) => self.ask_for(block, now, out),
                Some(Stage::WithEntry { .. }) | None => {}
            }
        }
        self.arm_fill_wake(out);
    }

    /// Offer a dropped fill's body under its next live announcer. A body
    /// the entry's side drops at once passes that one over too.
    fn offer_again(&mut self, block: BlockHash, now: Instant, out: &mut Vec<Command<K>>) {
        while let Some(fill) = self.fills.get_mut(&block) {
            if !matches!(fill.stage, Stage::Dropped) {
                return;
            }
            let peers = &self.peers;
            fill.announcers
                .retain(|announcer| peers.contains_key(announcer));
            let Some(session) = fill.announcers.first().copied() else {
                self.fills.remove(&block);
                return;
            };
            fill.stage = Stage::WithEntry { session };
            let body = fill.offered();
            let dropped = self.offer_announced(session, block, &body, now, out);
            self.bodies_dropped(dropped);
        }
    }

    /// Ask the next announcer of a short fill, or of an asked one whose
    /// last 2009 has gone unanswered for [`ASK_ANOTHER_AFTER`].
    fn ask_for(&mut self, block: BlockHash, now: Instant, out: &mut Vec<Command<K>>) {
        let requests = self.requests();
        let Some(fill) = self.fills.get_mut(&block) else {
            return;
        };
        let peers = &self.peers;
        fill.announcers
            .retain(|announcer| peers.contains_key(announcer));
        let (indices, short) = match &fill.stage {
            Stage::Short { indices } => (indices.clone(), true),
            Stage::Asked { indices, last } => {
                if now < last.checked_add(ASK_ANOTHER_AFTER).unwrap_or(now) {
                    return;
                }
                (indices.clone(), false)
            }
            Stage::WithEntry { .. } | Stage::Dropped => return,
        };
        if short && (!requests || fill.rounds > MAX_ROUNDS) {
            self.fills.remove(&block);
            return;
        }
        let Some(session) = fill.next_to_ask(peers) else {
            if short {
                if fill.announcer_has_one_out() {
                    // Every announcer left has an earlier round's 2009
                    // out. The round waits for the first to end: that
                    // session is then asked for this round's indices.
                    fill.stage = Stage::Asked { indices, last: now };
                } else {
                    self.fills.remove(&block);
                }
            } else if fill.reserves() {
                // The last 2009 has gone unanswered for the stagger and none
                // can be sent now, whether the announcers ran out or the
                // places did: a session that holds the block may deliver
                // it, in a 2013 the planner sends this step.
                fill.reach = Reach::Holders;
            }
            return;
        };
        let transit = peers
            .get(&session)
            .map(|peer| peer.transit)
            .unwrap_or_default();
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        fill.out.push(Request {
            session,
            id,
            round: fill.rounds,
            indices: indices.clone(),
        });
        fill.stage = Stage::Asked {
            indices: indices.clone(),
            last: now,
        };
        out.push(Command::RequestMissingTxs {
            session,
            block,
            indices,
            id,
            deadline: body_deadline(now, transit),
        });
    }

    /// Whether `hash` is a fill a holder may deliver, on its own 2013.
    pub(in crate::runs) fn open_to_holders(&self, hash: BlockHash) -> bool {
        self.fills.get(&hash).is_some_and(|fill| !fill.reserves())
    }

    /// A whole copy of `hash` that binds was stored for the entry, from a
    /// 2013, whatever the fill's reach (Rick, 2026-12-31): the fill ends,
    /// its 2009s are left to expire, and a late reply changes nothing. A
    /// copy that only joined a wait already under way is not this: that
    /// copy was not stored.
    pub(in crate::runs) fn kept_whole(&mut self, hash: BlockHash) {
        self.fills.remove(&hash);
    }

    /// Arm a wake at the earliest time an asked fill may ask another
    /// announcer, when one is there to be asked, or widen its reach, when
    /// none is, and no wake as early is armed. The wake carries the session of a 2009 out for that block;
    /// the owner delivers it whether or not that session is still open.
    fn arm_fill_wake(&mut self, out: &mut Vec<Command<K>>) {
        let peers = &self.peers;
        let next = self
            .fills
            .values()
            .filter_map(|fill| match &fill.stage {
                Stage::Asked { last, .. } => {
                    // Another announcer to ask, or the reach still the
                    // announcers', so this wake is what widens it.
                    if fill.next_to_ask(peers).is_none() && !fill.reserves() {
                        return None;
                    }
                    let session = fill.out.first()?.session;
                    Some((last.checked_add(ASK_ANOTHER_AFTER)?, session))
                }
                Stage::WithEntry { .. } | Stage::Dropped | Stage::Short { .. } => None,
            })
            .min_by_key(|(due, _)| *due);
        let Some((due, session)) = next else {
            return;
        };
        if self.fill_wake.is_some_and(|(_, armed)| armed <= due) {
            return;
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.fill_wake = Some((id, due));
        out.push(Command::ArmFill {
            session,
            id,
            deadline: due,
        });
    }

    /// `session`'s reply to its 2009 for `block`. The first reply of the
    /// round that binds (one transaction for each index asked, each the
    /// one the block lists there) fills the block, and it is offered
    /// again. One that does not bind closes its sender, as a body that
    /// does not match its header does. A reply to a 2009 of a round
    /// already filled or past is dropped without fault, and one to a 2009
    /// this model has no record of changes nothing.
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
        let asked = matches!(fill.stage, Stage::Asked { .. });
        let Some(request) = fill.take_request(session) else {
            return;
        };
        if !asked || request.round != fill.rounds {
            return;
        }
        let bound = Block::from_bytes(&fill.body.block)
            .map_err(|_| shekyl_chain_rules::CenRow::B6)
            .and_then(|parsed| {
                bind_supplied(&parsed, &request.indices, &txs).map_err(|refused| refused.rule)
            });
        if let Err(row) = bound {
            self.close(session, CloseCause::Bind(row), out);
            return;
        }
        fill.supplied.extend(request.indices.into_iter().zip(txs));
        fill.stage = Stage::WithEntry { session };
        let body = fill.offered();
        let dropped = self.offer_announced(session, block, &body, now, out);
        self.bodies_dropped(dropped);
    }

    /// The owner sent no 2009 for `block` to `session`: it is passed over.
    pub(crate) fn on_missing_txs_unasked(&mut self, session: K, block: BlockHash) {
        if let Some(fill) = self.fills.get_mut(&block) {
            fill.request_ended(session);
        }
    }

    /// A deadline: the fills' wake, or a 2009's end, which passes its
    /// session over and closes nobody. `true` when `request` was one.
    pub(crate) fn fill_deadline(&mut self, session: K, request: u64) -> bool {
        if self.fill_wake.is_some_and(|(id, _)| id == request) {
            self.fill_wake = None;
            return true;
        }
        let Some(fill) = self.fills.values_mut().find(|fill| {
            fill.out
                .iter()
                .any(|asked| asked.session == session && asked.id == request)
        }) else {
            return false;
        };
        fill.request_ended(session);
        true
    }

    /// `session` is gone: no fill asks it again, and its 2009s end. A body
    /// it had on the entry's side is dropped there, and `release_session`
    /// hands that to [`Self::bodies_dropped`].
    pub(crate) fn fills_without(&mut self, session: K) {
        for fill in self.fills.values_mut() {
            fill.request_ended(session);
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

    /// After every step: every fill has a 2009 of its round out, or an
    /// announcer's 2009 of an earlier round, each of which ends at its
    /// deadline, or its body is on the entry's side. A fill in
    /// neither would hold its block from the body planner with nothing to
    /// end it.
    #[cfg(test)]
    pub(crate) fn check_fills(&self) {
        for (hash, fill) in &self.fills {
            match &fill.stage {
                Stage::WithEntry { .. } => assert!(
                    self.held.contains(*hash)
                        || self.outstanding.contains(*hash)
                        || self.awaiting.contains_key(hash),
                    "a fill with the entry whose body is not there: {hash:?}"
                ),
                Stage::Asked { .. } => assert!(
                    fill.current().next().is_some() || fill.announcer_has_one_out(),
                    "an asked fill with no 2009 out: {hash:?}"
                ),
                Stage::Dropped | Stage::Short { .. } => {
                    panic!("a fill left between stages at the end of a step: {hash:?}")
                }
            }
        }
    }
}
