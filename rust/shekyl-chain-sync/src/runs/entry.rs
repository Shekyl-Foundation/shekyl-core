// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! An offered arrival's outcome, and an unsolicited announce proving
//! beside a header run. The announce is its own job. It does not replace
//! the run.

use std::time::Instant;

use shekyl_chain_rules::{
    target_claim, AtHeight, Fault, FormAttempt, FormedHeader, HeaderView, OpenHeader, RuleSet, Tip,
};
use shekyl_levin::MAX_BLOCK_TXS;
use shekyl_types::{BlockHash, BlockHeight, Timestamp};
use shekyl_wire::{Block, BlockBody, PowBlob, TxBody};

use super::{retry_of, Judged, WallClock};
use crate::branch::{BranchView, Pending};
use crate::model::{
    AheadOfClock, BoundArrival, CloseCause, Command, HashClass, Job, OfferedBody, Outcome,
    ProveItem, Proved, Sync,
};
use crate::peer::Announced;
use crate::runs::fill::Fill;

/// Which outcome the entry gave, kept past the match that consumes it.
enum OutcomeKind {
    MissingBodies,
    NoRoom,
    Other,
}

impl<K, R> Sync<K, R>
where
    K: Copy + Ord + std::hash::Hash + std::fmt::Debug,
    R: Fn(BlockHeight) -> RuleSet,
{
    pub(crate) fn on_entry<'id, H: HeaderView<'id>>(
        &mut self,
        main: &H,
        tag: u64,
        outcome: Outcome,
        out: &mut Vec<Command<K>>,
    ) -> Result<(), H::Fault> {
        // The tag is the arrival. An unknown tag names nothing we offered,
        // so it closes no session.
        let Some(arrival) = self.outstanding.answered(tag) else {
            return Ok(());
        };
        let session = arrival.session;
        let hash = arrival.header.hash();
        let outcome_kind = match outcome {
            Outcome::MissingBodies { .. } => OutcomeKind::MissingBodies,
            Outcome::NoRoom => OutcomeKind::NoRoom,
            _ => OutcomeKind::Other,
        };
        match outcome {
            Outcome::Connected { height } => {
                self.accepted.insert(hash);
                self.judged.insert(hash);
                if self.relays(hash, height, arrival.header.cumulative_difficulty()) {
                    out.push(Command::Relay {
                        hash,
                        from: Some(session),
                    });
                }
            }
            Outcome::Refused { verdict } => {
                self.tree.mark_invalid(hash);
                self.prune_served();
                self.reselect(main)?;
                self.close(session, CloseCause::BlockRefused(verdict), out);
            }
            Outcome::PromotionRefused { verdict, block } => {
                // The switch refused an ancestor, not the arrival.
                self.refuse_stored(main, block, verdict, out)?;
            }
            Outcome::Oversize { invalidate } => {
                if invalidate {
                    self.tree.mark_invalid(hash);
                    self.prune_served();
                    self.reselect(main)?;
                }
                self.close(session, CloseCause::Oversize, out);
            }
            Outcome::Unlinked { at } => {
                if let Some(state) = self.peers.get_mut(&session) {
                    state.draw.on_relocate();
                }
                self.locate(session, at);
            }
            Outcome::BeyondCap => {
                if let Some(state) = self.peers.get_mut(&session) {
                    state.draw.on_relocate();
                }
            }
            Outcome::MissingBodies { indices } => {
                let body = BlockBody {
                    block: arrival.body.block,
                    txs: arrival.body.txs.into_iter().map(TxBody::Full).collect(),
                    bundle_references: arrival.body.bundle_references,
                    bundle_bodies: arrival.body.bundle_bodies,
                };
                self.fill_missing(session, hash, body, indices);
            }
            Outcome::NoRoom => {
                // The allowance that authorized the offer was already spent.
                // Freeze it until the entry reports a new one.
                self.seats = Some(0);
                if let Some(fill) = self.fills.get_mut(&hash) {
                    fill.stage = crate::runs::fill::Stage::WithEntry { session };
                }
                self.held.insert(arrival);
            }
            Outcome::StoreUnreadable => {
                // The seat comes back. Nothing is held, and planning
                // stays stopped, so this body is not asked for again.
                self.seats = self.seats.map(|seats| seats.saturating_add(1));
                self.unreadable = true;
            }
            // The entry already holds this body, so the walk treats it as present.
            // A switch whose new tip is some other block arrives as this too.
            Outcome::Noted => {
                self.accepted.insert(hash);
            }
            // The entry handed the arrival back. The seat the offer spent
            // is free, and the next plan asks for the body again.
            Outcome::Again | Outcome::Throttled => {
                self.seats = self.seats.map(|seats| seats.saturating_add(1));
            }
        }
        // A fill lives while the entry finds its block short, or holds it
        // for room. Any other answer ends it: the block connected, was
        // refused, or is the body planner's again.
        if !matches!(
            outcome_kind,
            OutcomeKind::MissingBodies | OutcomeKind::NoRoom
        ) {
            self.fills.remove(&hash);
        }
        Ok(())
    }

    /// A stored block that consensus refuses: a promotion the entry
    /// refused ([`Outcome::PromotionRefused`]), or a branch block whose
    /// claims no valid block makes ([`crate::Event::ClaimRefused`]). The one
    /// way a stored block becomes invalid: it and its descendants are
    /// marked so, `H*` is selected again, and the session that supplied
    /// it is closed when it is still known.
    pub(crate) fn refuse_stored<'id, H: HeaderView<'id>>(
        &mut self,
        main: &H,
        block: BlockHash,
        verdict: shekyl_chain_rules::InvalidBlock,
        out: &mut Vec<Command<K>>,
    ) -> Result<(), H::Fault> {
        self.tree.mark_invalid(block);
        let supplier = self.served.remove(&block);
        self.prune_served();
        self.reselect(main)?;
        if let Some(supplier) = supplier {
            if self.peers.contains_key(&supplier) {
                self.close(supplier, CloseCause::BlockRefused(verdict), out);
            }
        }
        Ok(())
    }

    pub(crate) fn on_room(&mut self, seats: usize, out: &mut Vec<Command<K>>) {
        self.seats = Some(seats);
        self.flush_offers(out);
    }

    pub(crate) fn on_announce<'id, H: HeaderView<'id>>(
        &mut self,
        main: &H,
        session: K,
        body: &BlockBody,
        now: Instant,
        out: &mut Vec<Command<K>>,
    ) -> Result<(), H::Fault> {
        if !self.peers.contains_key(&session) {
            return Ok(());
        }
        // One unproved announce per session. A second is not stored and
        // does not close: the peer has not failed a universal rule.
        if self
            .peers
            .get(&session)
            .is_some_and(|peer| !peer.announced.is_empty())
        {
            return Ok(());
        }
        let Ok(parsed) = Block::from_bytes(&body.block) else {
            return Ok(());
        };
        let Ok(pow) = PowBlob::read(&parsed.pow_blob()) else {
            return Ok(());
        };
        let parent = pow.header.previous;
        // A header already in `T` was proved once; a second peer's copy
        // is not proved again. Its body is bound if no body is held yet.
        let hash = pow.identity();
        if self.tree.contains(hash) {
            self.announced_again(session, hash, body, now, out);
            return Ok(());
        }
        // The parent is not in `T` and is not the local tip, so this
        // announcement cannot be judged. A header request from our locator
        // is how its ancestors arrive; dropping it waits for timed sync.
        if !self.tree.contains(parent) && self.local.is_none_or(|local| local.hash != parent) {
            self.seek_announced_ancestors(session);
            return Ok(());
        }
        // The parent's height is its place in `T`, or the local tip's own
        // height when the parent is that tip. Neither is a height to
        // assume: a parent whose height is not known is not judged at
        // height zero (rule 43).
        let parent_height = match self.tree.placement(parent) {
            Some(placed) => Some(placed.height),
            None => self
                .local
                .filter(|local| local.hash == parent)
                .and_then(|local| local.height),
        };
        let view = match parent_height {
            Some(height) => self.view_for(main, parent, height, Pending::NONE),
            // The local chain is empty and the block names no parent: it
            // is judged on the empty chain, where no block has a height.
            None if parent == BlockHash::NULL => BranchView::empty_main(main),
            // A parent with no known height: this announcement cannot be
            // judged, and it is dropped. Nothing is judged at a height this
            // node does not hold.
            None => return Ok(()),
        };
        // Zero is the value here and not a stand-in: the view has no tip
        // only when the chain is empty, and the block that connects onto an
        // empty chain is the block at height zero.
        let connecting = Tip::connecting_height(view.tip()?.as_ref());
        let seed = Self::seed_of(&view, connecting)?;
        let rule = (self.rules)(connecting);
        let target = match target_claim(&view, connecting, &rule) {
            Ok(target) => target,
            Err(Fault::View(fault)) => return Err(fault),
            Err(Fault::Stale(_) | Fault::Corrupt(_)) => return Ok(()),
        };
        let open = OpenHeader::from_pow(&pow, seed, target, FormAttempt::FIRST);
        let prospect = match shekyl_chain_rules::judge_header_cheap(
            &open,
            &view,
            &rule,
            &self.trust,
            &WallClock(self.wall),
        ) {
            Ok(Ok(prospect)) => prospect,
            Ok(Err(refused)) => {
                let header = Timestamp::from_raw(pow.header.timestamp);
                let dated = AheadOfClock {
                    header,
                    newest: header,
                    clock: self.wall,
                };
                self.close_refused(session, refused.rule, dated, out);
                return Ok(());
            }
            Err(fault) => match fault {
                shekyl_chain_rules::ProspectFault::Chain(Fault::View(fault)) => return Err(fault),
                _ => return Ok(()),
            },
        };
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let item = ProveItem {
            pow: pow.write(),
            seed,
            target,
            attempt: FormAttempt::FIRST,
            rule_set: rule,
        };
        if let Some(peer) = self.peers.get_mut(&session) {
            peer.announced.push(Announced {
                job: id,
                pow,
                seed,
                target,
                rule,
                attempt: FormAttempt::FIRST,
                body: body.clone(),
                height: prospect.connecting,
            });
        }
        out.push(Command::Prove {
            job: Job::from_raw(id),
            class: HashClass::Unsolicited,
            seed,
            items: vec![item],
        });
        Ok(())
    }

    pub(super) fn announce_for(&self, job: u64) -> Option<K> {
        self.peers.iter().find_map(|(key, peer)| {
            peer.announced
                .iter()
                .any(|item| item.job == job)
                .then_some(*key)
        })
    }

    fn take_announce(&mut self, session: K, job: u64) -> Option<Announced> {
        let peer = self.peers.get_mut(&session)?;
        let index = peer.announced.iter().position(|item| item.job == job)?;
        Some(peer.announced.remove(index))
    }

    pub(super) fn on_announced_proved<'id, H: HeaderView<'id>>(
        &mut self,
        main: &H,
        job: Job,
        results: &[Proved],
        now: Instant,
        out: &mut Vec<Command<K>>,
    ) -> Result<(), H::Fault> {
        let Some(session) = self.announce_for(job.raw()) else {
            return Ok(());
        };
        let Some(mut announced) = self.take_announce(session, job.raw()) else {
            return Ok(());
        };
        let Some(result) = results.first() else {
            return Ok(());
        };
        match result {
            Proved::Refused(refused) => {
                self.close(session, CloseCause::HeaderRefused(refused.rule), out);
                Ok(())
            }
            Proved::Formed(formed) => {
                let parent = formed.previous();
                let hash = formed.hash();
                let height = announced.height;
                // The proof took time. Another peer's copy may have been
                // proved first, or main may have connected the block. A
                // header main holds is judged by nobody: until 2026-11-02
                // it was judged again, against a view of main at height
                // zero, and a copy of the connected block went into `T` as
                // a branch anchored at its parent. Every later announce was
                // judged above the copy, and `H*` never left main's tip
                // (#1237, the three-miner rehearsal).
                if self.tree.contains(hash) {
                    self.announced_again(session, hash, &announced.body, now, out);
                    return Ok(());
                }
                if matches!(main.header_at(height)?, AtHeight::Recorded(record) if record.hash == hash)
                {
                    return Ok(());
                }
                match self.judge_standalone(main, parent, height, formed) {
                    Judged::View(fault) => {
                        if let Some(peer) = self.peers.get_mut(&session) {
                            peer.announced.push(announced);
                        }
                        Err(fault)
                    }
                    Judged::Refused(row) => {
                        let header = Timestamp::from_raw(formed.header().timestamp);
                        let dated = AheadOfClock {
                            header,
                            newest: header,
                            clock: formed.judged_at(),
                        };
                        self.close_refused(session, row, dated, out);
                        Ok(())
                    }
                    Judged::Gone => Ok(()),
                    Judged::Stale(stale) => {
                        if let Some(next) = retry_of(&stale) {
                            announced.attempt = next;
                            let id = self.next_id;
                            self.next_id = self.next_id.saturating_add(1);
                            announced.job = id;
                            let item = ProveItem {
                                pow: announced.pow.write(),
                                seed: announced.seed,
                                target: announced.target,
                                attempt: next,
                                rule_set: announced.rule,
                            };
                            let seed = announced.seed;
                            if let Some(peer) = self.peers.get_mut(&session) {
                                peer.announced.push(announced);
                            }
                            out.push(Command::Prove {
                                job: Job::from_raw(id),
                                class: HashClass::Unsolicited,
                                seed,
                                items: vec![item],
                            });
                        }
                        Ok(())
                    }
                    Judged::Ok(header) => {
                        let header = *header;
                        let hash = header.hash();
                        let height = announced.height;
                        let body = announced.body;
                        self.tree.insert(main, header)?;
                        self.reselect(main)?;
                        self.note_frontier(session, height, hash);
                        self.finish_announced(session, hash, &body, now, out);
                        Ok(())
                    }
                }
            }
        }
    }

    /// A block already in `T` announced by `session`. A block being
    /// filled keeps `session` as one more announcer to ask, and while the
    /// block waits for its bundle bodies `session` joins that wait. A
    /// block whose body is not held, offered or accepted is bound from
    /// this announce: a 2013 out for it does not hold it back, so a peer
    /// that stays silent on a 2013 cannot keep it from being filled.
    fn announced_again(
        &mut self,
        session: K,
        hash: BlockHash,
        body: &BlockBody,
        now: Instant,
        out: &mut Vec<Command<K>>,
    ) {
        if let Some(fill) = self.fills.get_mut(&hash) {
            fill.announced_by(session);
            self.join_wait(session, hash, out);
        } else if !self.body_taken(hash) {
            self.finish_announced(session, hash, body, now, out);
        }
    }

    /// `session` announced `hash`, which is in `T`: it holds the block, and
    /// its frontier rises to it, so the body planner may fetch it there.
    fn announced_source(&mut self, session: K, hash: BlockHash) {
        let Some(height) = self.tree.connecting(hash) else {
            return;
        };
        self.note_frontier(session, height, hash);
    }

    /// Whether `parent` is a block this node has.
    ///
    /// Absent from `T`, the parent is on main: the child was judged
    /// against it, and `T` keeps only headers main does not hold. Still
    /// in `T`, its body is with the entry. A short announce may start a
    /// fill only when this holds and the block is a tip
    /// ([`Self::short_announce_may_fill`]).
    fn parent_is_usable(&self, parent: BlockHash) -> bool {
        !self.tree.contains(parent) || self.body_with_the_entry(parent)
    }

    /// Whether a short announce of `hash` may start a fill.
    ///
    /// `parent` is a block the node has, and no valid header in `T`
    /// stands on `hash`. Otherwise the announce is only a source. A fill
    /// already started ends at the next [`Self::plan_fills`] once a
    /// header stands on its block.
    fn short_announce_may_fill(&self, hash: BlockHash, parent: Option<BlockHash>) -> bool {
        parent.is_some_and(|parent| self.parent_is_usable(parent)) && self.tree.is_tip(hash)
    }

    /// Bind an announced body to the header now in `T` and offer it to the
    /// entry. A body short of what its block lists binds what it carries
    /// (`bind_announced`) and is filled (`runs::fill`). A body that does
    /// not match closes the session and leaves the header.
    fn finish_announced(
        &mut self,
        session: K,
        hash: BlockHash,
        body: &BlockBody,
        now: Instant,
        out: &mut Vec<Command<K>>,
    ) {
        let mut short = false;
        let mut parent = None;
        // A block that does not parse lists nothing: it goes on to the
        // binding, which refuses it.
        if let Ok(block) = Block::from_bytes(&body.block) {
            parent = Some(block.header.previous);
            // More than any valid block lists: filling it would ask for
            // what the server must refuse, and the answer could only be a
            // block that does not bind. The counts are carried as `u32`
            // from here, which every count within that bound fits; one
            // that does not fit is refused the same way.
            let listed = Some(block.transaction_hashes.len())
                .filter(|listed| *listed <= MAX_BLOCK_TXS)
                .and_then(|listed| u32::try_from(listed).ok());
            let carried = u32::try_from(body.txs.len()).ok();
            let (Some(listed), Some(carried)) = (listed, carried) else {
                self.close(session, CloseCause::Oversize, out);
                return;
            };
            short = carried < listed;
        }
        let Some(judged) = self.judged_in_tree(hash) else {
            return;
        };
        if let Err(refused) = shekyl_chain_rules::bind_announced(&judged, body) {
            self.close(session, CloseCause::Bind(refused.rule), out);
            return;
        }
        if short {
            // A fill starts only for a tip above a block the node has
            // (Rick, 2026-12-31). Anything else is a source: below a
            // block the node lacks the entry cannot use it yet, and a
            // block a header already stands on belongs to a catch-up.
            // A silent announcer would otherwise hold it from the
            // planner for `ASK_ANOTHER_AFTER` a block.
            if !self.short_announce_may_fill(hash, parent) {
                self.announced_source(session, hash);
                return;
            }
            if let Some(fill) = self.fills.get_mut(&hash) {
                fill.announced_by(session);
                return;
            }
            self.fills.insert(hash, Fill::new(session, body.clone()));
        }
        let dropped = self.offer_announced(session, hash, body, now, out);
        self.bodies_dropped(dropped);
    }

    /// Offer `body`, bound to the header now in `T` as far as it goes, to
    /// the entry, or make it wait for its bundle bodies. The entry fills
    /// what it does not carry from the bodies the pool shows. A body the
    /// entry's side would not take is returned for `bodies_dropped`; a
    /// block no longer in `T`, or carried as a skeleton, ends its fill.
    #[must_use]
    pub(super) fn offer_announced(
        &mut self,
        session: K,
        hash: BlockHash,
        body: &BlockBody,
        now: Instant,
        out: &mut Vec<Command<K>>,
    ) -> Option<BlockHash> {
        let Some(judged) = self.judged_in_tree(hash) else {
            self.fills.remove(&hash);
            return None;
        };
        let Some(offered) = OfferedBody::from_full(body) else {
            self.fills.remove(&hash);
            if let Some(peer) = self.peers.get_mut(&session) {
                peer.inventory.skeleton.insert(hash);
            }
            return None;
        };
        let tag = self.next_tag;
        self.next_tag = self.next_tag.saturating_add(1);
        let dropped = self
            .hold_or_await(
                BoundArrival {
                    tag,
                    session,
                    header: judged,
                    body: offered,
                    solicited: false,
                },
                now,
                out,
            )
            .dropped();
        self.flush_offers(out);
        dropped
    }

    pub(crate) fn prune_served(&mut self) {
        self.prune_fills();
        let live = |hash: &BlockHash| self.tree.contains(*hash) && !self.tree.remembers(*hash);
        self.served.retain(|hash, _| live(hash));
        self.accepted.retain(live);
        self.judged.retain(live);
    }

    /// Judge an announced header at `height`, the connecting height the
    /// announce was read at. A parent not in `T` is on main at the height
    /// below, whether or not main's tip has moved past it since; a parent
    /// main no longer holds there is gone.
    fn judge_standalone<'id, H: HeaderView<'id>>(
        &self,
        main: &H,
        parent: BlockHash,
        height: BlockHeight,
        formed: &FormedHeader,
    ) -> Judged<H::Fault> {
        let parent_height = match self.tree.placement(parent) {
            Some(placed) => placed.height,
            None if parent == BlockHash::NULL => BlockHeight::ZERO,
            None => {
                let below = BlockHeight::from_raw(height.to_raw().saturating_sub(1));
                match main.header_at(below) {
                    Ok(AtHeight::Recorded(record)) if record.hash == parent => below,
                    Ok(_) => return Judged::Gone,
                    Err(fault) => return Judged::View(fault),
                }
            }
        };
        let view = self.view_for(main, parent, parent_height, Pending::NONE);
        match shekyl_chain_rules::judge_header(formed, &view, &formed.rule_set(), &self.trust) {
            Ok(Ok(judged)) => Judged::Ok(Box::new(judged)),
            Ok(Err(refused)) => Judged::Refused(refused.rule),
            Err(Fault::View(fault)) => Judged::View(fault),
            Err(Fault::Stale(stale)) => Judged::Stale(Box::new(stale)),
            Err(Fault::Corrupt(_)) => Judged::Gone,
        }
    }
}
