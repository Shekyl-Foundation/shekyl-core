// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Blocks waiting for their bundle bodies (the switch's C3;
//! `ARCHIVAL_SERVE_CREDIT_SPEC.md` §7.5, `SCS-P27`).
//!
//! A block's section names bundles, and a body travels beside it only when
//! the sender holds it: 2008 carries references alone, and a 2014 server
//! sends the bodies it holds. A bound body whose section names a body it
//! did not carry is not offered. It waits here while the owner answers what
//! this node's body store holds ([`Event::HeldBundleBodies`](crate::protocol::Event::HeldBundleBodies)) and asks the
//! sender for the rest (2016, [`Command::RequestBundleBodies`]), whose 2017
//! is [`Event::BundleBodies`](crate::protocol::Event::BundleBodies). When every reference has its body the
//! arrival is held and offered like any other.
//!
//! **No verdict while waiting.** A block waiting on its bodies is never
//! marked invalid and never stalls the tip. The wait is bounded:
//!
//! - in count, per session ([`AWAITING_PER_SESSION`]) and in total
//!   ([`AWAITING_TOTAL`]); a block past either bound does not wait: it is
//!   dropped, not refused, and asked for again like any body this node
//!   does not hold;
//! - in age ([`AWAITING_AGE`]); an expired wait is dropped, not refused.
//!   The age is read when the next event arrives, so a wait ends at the
//!   first event at or after it.
//!
//! Each waiting entry pins one bound block body, so the memory the set can
//! hold is [`AWAITING_TOTAL`] block bodies.
//!
//! **A bound holds back the new block; it never evicts a wait.** A session
//! in [`AWAITING_PER_SESSION`] waits is not asked again, so one 2014
//! answer carrying five such blocks costs an honest server nothing. A
//! span's lowest blocks, which connect first, keep their waits. A waiting
//! block is not put in another body span while its bundle bodies are asked
//! for, and a copy that carries them, announced while it waits, is held at
//! once; the wait stays until its ask is answered, and its answer then
//! offers nothing twice.
//!
//! **How many 2016s a session may have unanswered is the link layer's
//! bound, not this model's** (Rick, 2026-12-22). The session's command
//! table gives 2016 its room, and the owner sends no 2016 past it: it
//! reports the command as not asked
//! ([`Event::HeldBundleBodies`](crate::protocol::Event::HeldBundleBodies)
//! with `asked` false), and the session leaves the wait as it does when it
//! is gone. This model counts no asks. It records, on the session's
//! [`crate::peer::Peer`], which blocks a session has a 2016 out for and
//! how the session came to send each, from the 2016 until its 2017,
//! whether or not the block still waits: another sender may have completed
//! it, or the wait may have run out first. A session is asked for a block
//! once while that 2016 is out. When the block waits again in that time
//! the session joins the wait on the 2016 it already has, so one
//! (session, block) names one request and its answer needs no order to be
//! told from another's.
//!
//! **The store's part is not an answer.** What this node's body store held
//! completes a wait like any body, but it marks no sender as having sent
//! one: an announcer whose 2016 the store's part did not cover is still
//! silent until it answers.
//!
//! **Only a proven header waits.** A wait holds a [`BoundArrival`], whose
//! header is a `HeaderJudged`: the validator's token for a header whose
//! proof of work it verified, taken from `T`, which holds nothing else.
//! Both ways in bind a body to a header already in `T` — a 2014 answer for
//! a hash this node asked for, and an announce after its proof came back —
//! so no session can make a block wait with bytes it merely sent. What a
//! session can do without work of its own is send a proven block's body
//! without its bundle bodies, and then not answer.
//!
//! **Every sender is asked.** A wait is the block's, not its first
//! sender's. Each session that sends the block without the bodies is asked
//! for them, up to its own bound, and any of them completes it. A
//! withholder that announces a tip block first therefore delays it by
//! nothing: the honest announcers behind it are asked as they arrive. A
//! sender that closes, or answers with nothing, leaves the wait to the
//! others; the wait ends when none is left.
//!
//! **Withholding.** A relayer serves the bodies of the blocks it relays
//! (`SCS-P27`). A session that announced a block and answers the 2016 for
//! its bodies with nothing is closed
//! ([`CloseCause::BundleBodiesWithheld`]), whenever that answer arrives:
//! the block may have been completed by another sender, or its wait may
//! have run out, and the empty answer withholds all the same. A session
//! asked only because it served the block in a 2014 is not closed: it
//! served what it held. A miner that withholds its own bundle's body
//! therefore never has its block offered here, so its branch is never
//! adopted, and the bounds keep the waiting from growing.
//!
//! **Silence** (Rick, 2026-11-10; amended 2026-12-22). One silent session
//! cannot keep a proven block out of the body planner: the wait ends at
//! [`AWAITING_AGE`] whoever was asked, and the block is planned again.
//! That age closes nobody. The 2026-11-10 rule closed an announcer silent
//! for it; it is amended because the link layer gives the 2017 a deadline
//! sized by what the 2016 asked for, at the share of the link's floor rate
//! one message is owed, and an honest peer on a slow link can need longer
//! than this age for a large answer. The link layer's deadline is the one
//! clock that closes a session for a reply that does not come.
//!
//! **Below `D_max`.** A block deep enough that every node has discarded its
//! bodies is not this path's: §8 rules what a skeleton sync accepts (kept
//! bytes against the header root). Sync has no skeleton offer yet
//! (`OfferedBody::from_full` refuses a skeleton transaction), so such a
//! block waits here and expires; the bootstrap lane builds that offer.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use shekyl_chain_rules::CarriedBodies;
use shekyl_types::BlockHash;

use crate::protocol::{BoundArrival, CloseCause, Command, OfferedBody};

/// Blocks one session may have waiting for bundle bodies at once.
///
/// `Assumption` (written down, not measured): a session relays one block at
/// a time near the tip, and a short run of them during sync; four covers a
/// tip and a brief reorg without one session holding the set.
pub const AWAITING_PER_SESSION: usize = 4;

/// Blocks waiting for bundle bodies at once, over every session.
///
/// `Assumption` (written down, not measured): each entry pins one block
/// body, at most the block weight limit, so this bounds the set at sixteen
/// block bodies.
pub const AWAITING_TOTAL: usize = 16;

/// How long a block waits for its bundle bodies before it is dropped.
///
/// `Assumption` (written down, not measured): one round trip to the
/// sender and a store read, with room for a slow link. A block dropped here
/// is not refused; it is asked for again like any body this node does not
/// hold.
pub const AWAITING_AGE: Duration = Duration::from_secs(30);

/// One block waiting for its bundle bodies.
pub(crate) struct Waiting<K> {
    /// The bound arrival, with the bodies it has so far. Its session is
    /// one of [`Self::asked`].
    pub(crate) arrival: BoundArrival<K>,
    /// When it started waiting.
    pub(crate) since: Instant,
    /// The sessions asked for its bodies, and how each came to send it.
    pub(crate) asked: BTreeMap<K, Sender>,
}

/// How a session came to send a waiting block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sender {
    /// It answered this node's 2014: it served what it held.
    Asked,
    /// It announced the block: a relayer serves the bodies of the blocks
    /// it relays (`SCS-P27`).
    Announced,
}

impl Sender {
    const fn of<K>(arrival: &BoundArrival<K>) -> Self {
        if arrival.solicited {
            Self::Asked
        } else {
            Self::Announced
        }
    }
}

/// The waiting blocks, by hash.
pub(crate) type Awaiting<K> = BTreeMap<BlockHash, Waiting<K>>;

/// The blocks a session has a 2016 out for, and how it came to send each
/// (module docs). Kept on the session's [`crate::peer::Peer`], so it goes
/// when the session does. One entry a block: a session is asked for a
/// block once while its 2016 is out.
pub(crate) type AsksOut = BTreeMap<BlockHash, Sender>;

/// The references of `body`'s section that no carried body answers, in
/// section order and undecoded. A body answers a reference when it hashes
/// to its prunable hash and is the reference's length (§7.5). Each carried
/// body is hashed once ([`CarriedBodies`]), not once per reference. A
/// reference that does not parse has no body to wait for: `bind_body`
/// refused the block before it got here.
pub(crate) fn unanswered(body: &OfferedBody) -> Vec<Vec<u8>> {
    let carried = CarriedBodies::index(body.bundle_bodies.iter().map(Vec::as_slice));
    let mut missing = Vec::new();
    for (position, bytes) in body.bundle_references.iter().enumerate() {
        let Ok(reference) = shekyl_chain_rules::open_reference(position, bytes) else {
            continue;
        };
        let answered = carried
            .named_by(&reference)
            .is_some_and(|named| reference.accept_body(named).is_ok());
        if !answered {
            missing.push(bytes.clone());
        }
    }
    missing
}

/// Where [`Sync::hold_or_await`](crate::model::Sync::hold_or_await) left
/// one arrival. Joining is not keeping: the arrival was not stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hold {
    /// Stored for the entry, in `held` or as a new wait.
    Kept,
    /// An older copy already waits. This arrival was not stored.
    Joined,
    /// Not kept. The hash goes to `bodies_dropped`.
    Dropped(BlockHash),
}

impl Hold {
    /// The hash `bodies_dropped` hears, when this arrival was not kept
    /// and did not join a wait.
    pub(crate) const fn dropped(self) -> Option<BlockHash> {
        match self {
            Self::Dropped(hash) => Some(hash),
            Self::Kept | Self::Joined => None,
        }
    }
}

impl<K, R> crate::model::Sync<K, R>
where
    K: Copy + Ord + std::hash::Hash + std::fmt::Debug,
    R: Fn(shekyl_types::BlockHeight) -> shekyl_chain_rules::RuleSet,
{
    /// Hold `arrival` for the entry, or, when its section names bodies it
    /// did not carry, make it wait for them and ask the owner (module docs).
    /// A session is asked for a block once; a second session that sends a
    /// waiting block without its bodies is asked too. A block past either
    /// bound is dropped without an ask; no wait is evicted for it. The
    /// hash of a block dropped so goes to `bodies_dropped`. Joining a wait
    /// already under way stores nothing: the older copy stays the one the
    /// entry will see.
    #[must_use]
    pub(crate) fn hold_or_await(
        &mut self,
        arrival: BoundArrival<K>,
        now: Instant,
        out: &mut Vec<Command<K>>,
    ) -> Hold {
        let missing = unanswered(&arrival.body);
        if missing.is_empty() {
            self.held.insert(arrival);
            return Hold::Kept;
        }
        let block = arrival.header.hash();
        // As the transaction path asks 2009 only while requesting: a node
        // that is not asking peers has nothing that would complete a wait.
        if !self.requests() {
            return Hold::Dropped(block);
        }
        let session = arrival.session;
        if self.at_wait_bound(session) {
            return Hold::Dropped(block);
        }
        if self.join(session, block, Sender::of(&arrival), out) {
            return Hold::Joined;
        }
        if self.awaiting.len() >= AWAITING_TOTAL {
            return Hold::Dropped(block);
        }
        let out_already = self.bundle_ask_out(session, block);
        let sender = out_already.unwrap_or(Sender::of(&arrival));
        if out_already.is_none() {
            self.ask(session, block, missing, sender, out);
        }
        self.awaiting.insert(
            block,
            Waiting {
                arrival,
                since: now,
                asked: BTreeMap::from([(session, sender)]),
            },
        );
        Hold::Kept
    }

    /// A later announcer of a block being filled joins the block's wait
    /// for its bundle bodies, as a second sender of any waiting block
    /// does, within the session's own bound. Nothing when the block does
    /// not wait or this node is not asking peers.
    pub(crate) fn join_wait(&mut self, session: K, block: BlockHash, out: &mut Vec<Command<K>>) {
        if !self.requests() || self.at_wait_bound(session) {
            return;
        }
        self.join(session, block, Sender::Announced, out);
    }

    /// `session`, which sent `block` as `sender`, joins the block's wait:
    /// it is asked for what the wait still lacks, unless it is in the wait
    /// already. `false` when the block does not wait.
    fn join(
        &mut self,
        session: K,
        block: BlockHash,
        sender: Sender,
        out: &mut Vec<Command<K>>,
    ) -> bool {
        let out_already = self.bundle_ask_out(session, block);
        let Some(waiting) = self.awaiting.get_mut(&block) else {
            return false;
        };
        if waiting.asked.contains_key(&session) {
            return true;
        }
        let sender = out_already.unwrap_or(sender);
        waiting.asked.insert(session, sender);
        if out_already.is_none() {
            // The wait may hold bodies this copy did not carry: ask for
            // what the wait still lacks.
            let references = unanswered(&waiting.arrival.body);
            self.ask(session, block, references, sender, out);
        }
        true
    }

    /// The 2016 `session` already has out for `block`, if any. It is the
    /// session's ask in the block's wait too: its 2017 is still owed, and
    /// a second 2016 would make two requests one (session, block) cannot
    /// tell apart.
    fn bundle_ask_out(&self, session: K, block: BlockHash) -> Option<Sender> {
        self.peers
            .get(&session)
            .and_then(|peer| peer.bundle_asks.get(&block).copied())
    }

    /// Whether `session` may not have another block wait on it now: it is
    /// in [`AWAITING_PER_SESSION`] waits. A session this model does not
    /// hold is never asked.
    fn at_wait_bound(&self, session: K) -> bool {
        if !self.peers.contains_key(&session) {
            return true;
        }
        let waits = self
            .awaiting
            .values()
            .filter(|waiting| waiting.asked.contains_key(&session))
            .count();
        waits >= AWAITING_PER_SESSION
    }

    /// Ask `session` for `block`'s bodies, and record the 2016 as out
    /// until it is answered or the owner reports it not sent.
    fn ask(
        &mut self,
        session: K,
        block: BlockHash,
        references: Vec<Vec<u8>>,
        sender: Sender,
        out: &mut Vec<Command<K>>,
    ) {
        if let Some(peer) = self.peers.get_mut(&session) {
            peer.bundle_asks.insert(block, sender);
        }
        out.push(Command::RequestBundleBodies {
            session,
            block,
            references,
        });
    }

    /// `session`'s 2016 for `block` is out no longer: how the session came
    /// to send the block, or `None` when no 2016 was out.
    fn ask_done(&mut self, session: K, block: BlockHash) -> Option<Sender> {
        self.peers.get_mut(&session)?.bundle_asks.remove(&block)
    }

    /// What this node's body store held of a block's bodies, read when the
    /// owner took the ask (module docs). Not the session's answer: it marks
    /// no sender as having sent a body. When no 2016 went out, the session
    /// was not asked after all, so its ask is settled and it leaves the
    /// wait. A wait with no sender left is dropped, and its hash goes to
    /// `bodies_dropped`.
    #[must_use]
    pub(crate) fn on_held_bundle_bodies(
        &mut self,
        session: K,
        block: BlockHash,
        bodies: Vec<Vec<u8>>,
        asked: bool,
        out: &mut Vec<Command<K>>,
    ) -> Option<BlockHash> {
        if !asked {
            self.ask_done(session, block);
        }
        let mut waiting = self.awaiting.remove(&block)?;
        waiting.arrival.body.bundle_bodies.extend(bodies);
        if unanswered(&waiting.arrival.body).is_empty() {
            self.complete(block, waiting, out);
            return None;
        }
        if !asked {
            waiting.asked.remove(&session);
            if !waiting.pass_to_another_sender(session) {
                return Some(block);
            }
        }
        self.awaiting.insert(block, waiting);
        None
    }

    /// Every reference of a waiting block has its body: hold it for the
    /// entry and offer.
    fn complete(&mut self, block: BlockHash, waiting: Waiting<K>, out: &mut Vec<Command<K>>) {
        // A whole copy announced while this waited is already on its way
        // to the entry, or through it.
        if !self.accepted.contains(&block) && !self.outstanding.contains(block) {
            self.held.insert(waiting.arrival);
        }
        self.flush_offers(out);
    }

    /// A session's 2017, for the 2016 it has out for `block` (module docs).
    /// The owner matched it by the request's id. A 2017 for a 2016 this
    /// model has no record of changes nothing.
    ///
    /// An announcer that answers with nothing is closed, whether or not
    /// the block still waits. Otherwise the bodies complete the block, and
    /// it is held and offered; or they are part of what it waits for, and
    /// it keeps waiting; or the block waits no longer, and they are
    /// dropped. A session that answered with nothing leaves the wait,
    /// which is then the other senders', and is dropped when there is
    /// none; its hash goes to `bodies_dropped`.
    #[must_use]
    pub(crate) fn on_bundle_bodies(
        &mut self,
        session: K,
        block: BlockHash,
        bodies: Vec<Vec<u8>>,
        out: &mut Vec<Command<K>>,
    ) -> Option<BlockHash> {
        let sender = self.ask_done(session, block)?;
        let answered_nothing = bodies.is_empty();
        if answered_nothing && sender == Sender::Announced {
            // Closing takes the session out of every wait it is in, and
            // hands what that drops to `bodies_dropped` itself.
            self.close(session, CloseCause::BundleBodiesWithheld, out);
            return None;
        }
        let mut waiting = self.awaiting.remove(&block)?;
        if !waiting.asked.contains_key(&session) {
            self.awaiting.insert(block, waiting);
            return None;
        }
        waiting.arrival.body.bundle_bodies.extend(bodies);
        if unanswered(&waiting.arrival.body).is_empty() {
            self.complete(block, waiting, out);
            return None;
        }
        if answered_nothing {
            waiting.asked.remove(&session);
            if !waiting.pass_to_another_sender(session) {
                return Some(block);
            }
        }
        self.awaiting.insert(block, waiting);
        None
    }

    /// Drop every block that has waited [`AWAITING_AGE`] or longer. Not a
    /// refusal, and nobody is closed for it (module docs): the block is
    /// asked for again like any body this node does not hold. A 2016 still
    /// out for it stays out, on its session, until its 2017 or the link
    /// layer's deadline. The hashes dropped go to `bodies_dropped`.
    #[must_use]
    pub(crate) fn expire_waiting(&mut self, now: Instant) -> Vec<BlockHash> {
        let mut dropped = Vec::new();
        self.awaiting.retain(|hash, waiting| {
            let keep = now.saturating_duration_since(waiting.since) < AWAITING_AGE;
            if !keep {
                dropped.push(*hash);
            }
            keep
        });
        dropped
    }

    /// The session is gone: a block it sent waits on for its other
    /// senders, and is dropped when it has none. The hashes dropped go to
    /// `bodies_dropped`.
    #[must_use]
    pub(crate) fn drop_waiting_from(&mut self, session: K) -> Vec<BlockHash> {
        let mut dropped = Vec::new();
        self.awaiting.retain(|hash, waiting| {
            waiting.asked.remove(&session);
            let keep = waiting.pass_to_another_sender(session);
            if !keep {
                dropped.push(*hash);
            }
            keep
        });
        dropped
    }
}

impl<K: Copy + Ord> Waiting<K> {
    /// `gone` is no longer asked. When the arrival was its, the arrival
    /// becomes another sender's, so nothing held or offered names a
    /// session that left. `false` when no sender is left.
    fn pass_to_another_sender(&mut self, gone: K) -> bool {
        let Some((&next, &sender)) = self.asked.iter().next() else {
            return false;
        };
        if self.arrival.session == gone {
            self.arrival.session = next;
            self.arrival.solicited = sender == Sender::Asked;
        }
        true
    }
}

#[cfg(test)]
#[path = "awaiting_tests.rs"]
mod tests;
