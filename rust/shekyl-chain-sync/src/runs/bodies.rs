// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Body spans. The coordinator decides how many are in flight over the
//! node and which headers on `H*` still need a body. How many one session
//! holds is its command table's to say: the planner asks it for room.

use std::collections::BTreeSet;
use std::time::Instant;

use shekyl_chain_rules::IncludingBlocks;
use shekyl_chain_rules::RuleSet;
use shekyl_levin::{BodiesFormFault, RequestBodies, ResponseBodies, MAX_BODIES_REQUESTED};
use shekyl_types::{BlockCount, BlockHash, BlockHeight};
use shekyl_wire::Block;

use crate::model::{
    BoundArrival, CloseCause, Command, CommandTables, OfferedBody, SpanOn, Sync,
    BODY_REQUESTS_IN_FLIGHT,
};
use crate::peer::{rate, BodySpan, BranchState, Dispute, SpanBranch};
use crate::runs::fill::Fill;

impl<K, R> Sync<K, R>
where
    K: Copy + Ord + std::hash::Hash + std::fmt::Debug,
    R: Fn(BlockHeight) -> RuleSet,
{
    pub(crate) fn on_bodies(
        &mut self,
        session: K,
        request: u64,
        bytes: &[u8],
        now: Instant,
        out: &mut Vec<Command<K>>,
    ) {
        if !self.peers.contains_key(&session) {
            return;
        }
        let Ok(response) = ResponseBodies::decode(bytes) else {
            self.close(session, CloseCause::BodiesUndecodable, out);
            return;
        };
        let Some(request) = self
            .peers
            .get_mut(&session)
            .and_then(|peer| peer.spans.take(request))
        else {
            return;
        };
        if let Some(peer) = self.peers.get_mut(&session) {
            peer.rate = Some(rate(bytes.len(), request.sent, now));
        }
        let hashes: Vec<[u8; 32]> = request.hashes.iter().map(|hash| *hash.as_bytes()).collect();
        if let Err(fault) = response.check_form(&hashes) {
            if fault != BodiesFormFault::RequestRepeated {
                self.close(session, CloseCause::BodiesForm(fault), out);
            }
            return;
        }
        if let Some(state) = self.peers.get_mut(&session) {
            for hash in &response.missed_ids {
                state
                    .inventory
                    .unavailable
                    .insert(BlockHash::from_bytes(*hash));
            }
            for hash in &response.deferred {
                state
                    .inventory
                    .deferred
                    .insert(BlockHash::from_bytes(*hash));
            }
        }
        for body in &response.bodies {
            let Ok(block) = Block::from_bytes(&body.block) else {
                self.close(
                    session,
                    CloseCause::BodiesForm(BodiesFormFault::Unreadable),
                    out,
                );
                return;
            };
            let hash = block.hash();
            // A body for a header that is not in `T` — pruned, or never
            // this chain — is not the peer's fault. The span already
            // passed `check_form`. Drop that body and keep the session.
            let Some(judged) = self.judged_in_tree(hash) else {
                continue;
            };
            if let Err(refused) = shekyl_chain_rules::bind_body(&judged, body) {
                self.close(session, CloseCause::Bind(refused.rule), out);
                return;
            }
            // A block whose body is on the entry's side already, or that
            // an announce is filling from its announcers alone, was reached
            // first by another copy: this one, bound, is dropped without
            // fault, and the fill and the body there are left as they are.
            // A fill whose reach has widened to the block's holders ends
            // here: this copy is the first to bind (`runs::fill`).
            if self.body_taken(hash) || self.fills.get(&hash).is_some_and(Fill::reserves) {
                continue;
            }
            self.fills.remove(&hash);
            // Until the discard rule lands, every byte is kept, so a
            // skeleton is wanted again in full. It is not a fault, and it
            // is not an offer.
            let Some(offered) = OfferedBody::from_full(body) else {
                if let Some(state) = self.peers.get_mut(&session) {
                    state.inventory.skeleton.insert(hash);
                }
                continue;
            };
            let tag = self.next_tag;
            self.next_tag = self.next_tag.saturating_add(1);
            let dropped = self.hold_or_await(
                BoundArrival {
                    tag,
                    session,
                    header: judged,
                    body: offered,
                    solicited: true,
                },
                now,
                out,
            );
            self.bodies_dropped(dropped);
        }
        self.flush_offers(out);
    }

    /// Plan one body span, on a session whose command table has room for
    /// it. `tables` is asked at the choice of the session and nowhere
    /// else: a session with no room is not a source now, and is one again
    /// when its table says so.
    pub(crate) fn plan_bodies(
        &mut self,
        tables: &impl CommandTables<K>,
        now: Instant,
        out: &mut Vec<Command<K>>,
    ) {
        if self.unreadable || !self.requests() {
            return;
        }
        let Some(seats) = self.seats else {
            return;
        };
        if seats == 0 || self.spans_in_flight() >= BODY_REQUESTS_IN_FLIGHT {
            return;
        }
        // A chain with no local observation has nothing to extend. The
        // cursor is the branch base, which is `L + 1` when `H*` extends
        // the local tip and the fork's child when `H*` diverges below it.
        let Some(local_hash) = self.local.as_ref().map(|local| local.hash) else {
            return;
        };
        let Some(star_height) = self.tree.connecting(self.star.hash) else {
            return;
        };
        let Some(mut height) = self.tree.branch_base(self.star.hash) else {
            return;
        };
        let base = height;
        let local_next = self
            .local
            .as_ref()
            .and_then(|local| local.height)
            .map_or(BlockHeight::ZERO, |tip| tip + BlockCount::ONE);
        // A span stops where the sizes its cap is set from run out (§18.4).
        // Extending the local tip, an epoch is held once its opening block
        // has connected, so the span stops at the first opening above the
        // tip. On a branch, an epoch the branch opens at `o` is estimated
        // from the joins of the branch blocks below `o`, so it is held once
        // the entry has taken them, `o` itself or not: the span stops at
        // the first opening above the first block not taken.
        let extends = base == local_next;
        let (clip, held) = if extends {
            (self.clip_extending(local_next), None)
        } else {
            let (next, held) = self.branch_taken(base, star_height);
            (self.clip_branch(next), held)
        };
        // A branch whose span's cap did not read is not asked again until
        // the state that cap is read from moves (§18.5): the same read
        // would fail the same way. Any move clears the mark.
        let state = (!extends).then_some(BranchState {
            star: self.star.hash,
            local: local_hash,
            held,
        });
        if let Some(uncapped) = self.uncapped {
            if Some(uncapped.state) == state {
                return;
            }
            self.uncapped = None;
        }
        let mut hashes = Vec::new();
        let mut first = None;
        let mut last = None;
        // At most the free seats, this node's own figure, and at most what
        // the wire lets one request name.
        let most = seats.min(MAX_BODIES_REQUESTED);
        while height.to_raw() <= star_height.to_raw() && hashes.len() < most {
            if self.past_dispute(height) {
                break;
            }
            if height > clip {
                break;
            }
            let Some(hash) = self.tree.ancestor_at(self.star.hash, height) else {
                break;
            };
            // A waiting block's body is here and its bundle bodies are
            // asked for. Asked for again, the same body would come back
            // without them on every plan while the wait lasts.
            let reserved = self.body_accounted(hash) || self.awaiting.contains_key(&hash);
            if !reserved {
                hashes.push(hash);
                if first.is_none() {
                    first = Some(height);
                }
                last = Some(height);
            }
            height = height + BlockCount::ONE;
        }
        let (Some(first), Some(last)) = (first, last) else {
            return;
        };
        // The walk emits heights upward, so the ends are ordered.
        let blocks = IncludingBlocks::new(first, last).expect("a span walks heights upward");
        let end = *hashes.last().expect("the span names a hash");
        let (on, branch) = match state {
            None => (SpanOn::LocalChain { blocks }, None),
            Some(state) => {
                // The tree's placement is the one fork, including a branch
                // whose base is genesis: that fork is height 0, and the
                // bodies are still asked for.
                let placed = self
                    .tree
                    .placement(end)
                    .expect("a hash the span walked is in the header tree");
                (
                    SpanOn::Branch {
                        fork: placed.fork,
                        held,
                        blocks,
                    },
                    Some(SpanBranch {
                        state,
                        fork: placed.fork,
                    }),
                )
            }
        };
        let Some(session) = self.body_source(end, tables) else {
            return;
        };
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let wire: Vec<[u8; 32]> = hashes.iter().map(|hash| *hash.as_bytes()).collect();
        let transit = self
            .peers
            .get(&session)
            .map(|s| s.transit)
            .unwrap_or_default();
        let span = BodySpan::new(id, hashes, now, transit, branch);
        let deadline = span.deadline;
        if let Some(peer) = self.peers.get_mut(&session) {
            peer.spans.push(span);
        }
        out.push(Command::RequestBodies {
            session,
            id,
            deadline,
            request: RequestBodies { hashes: wire },
            on,
        });
    }

    /// The run of `H*`'s branch blocks the entry has taken, from `base`
    /// (the fork's child) upward (`SO-D12u` §18.4): the first height of
    /// the branch it has not taken, and the hash of the highest it has,
    /// `None` when it has taken none. A taken branch block is stored
    /// beside the incumbent, or connected by a switch; the session reader
    /// reads the run back from that hash to the fork.
    fn branch_taken(
        &self,
        base: BlockHeight,
        star_height: BlockHeight,
    ) -> (BlockHeight, Option<BlockHash>) {
        let mut next = base;
        let mut held = None;
        while next <= star_height {
            let Some(hash) = self.tree.ancestor_at(self.star.hash, next) else {
                break;
            };
            if !self.accepted.contains(&hash) {
                break;
            }
            held = Some(hash);
            next = next + BlockCount::ONE;
        }
        (next, held)
    }

    /// The first epoch opening at or above `height`.
    fn opening_at_or_above(&self, height: BlockHeight) -> BlockHeight {
        let schedule = (self.rules)(height).settlement_schedule();
        let opens = height
            .checked_sub_count(BlockCount::ONE)
            .map_or(0, |below| {
                schedule.open_height(schedule.epoch_at(below).to_raw().saturating_add(1))
            });
        BlockHeight::from_raw(opens)
    }

    /// The highest block a span extending the local chain asks for
    /// (`SO-D12u` §18.4): the first opening at or above `local_next`, the
    /// first block not yet connected. An epoch is held once its opening
    /// block has connected, so the span stops on that opening. The opening
    /// itself is asked for; its section names only blocks below it.
    fn clip_extending(&self, local_next: BlockHeight) -> BlockHeight {
        self.opening_at_or_above(local_next)
    }

    /// The highest block a branch span asks for (`SO-D12u` §18.4): the
    /// first opening strictly above `first_untaken`.
    ///
    /// An epoch the branch opens at `o` is estimated from the branch blocks
    /// below `o`, so it is held once those blocks are taken, whether or not
    /// `o` itself is. When `first_untaken` is that opening, the blocks below
    /// it are taken and the span runs on to the opening after. Otherwise
    /// the next opening is still ahead of `first_untaken`, and stopping on
    /// it asks only for epochs opened below the untaken block.
    fn clip_branch(&self, first_untaken: BlockHeight) -> BlockHeight {
        let opening = self.opening_at_or_above(first_untaken);
        if opening == first_untaken {
            self.opening_at_or_above(first_untaken.saturating_add(BlockCount::ONE))
        } else {
            opening
        }
    }

    pub(in crate::runs) fn flush_offers(&mut self, out: &mut Vec<Command<K>>) {
        if self.unreadable {
            return;
        }
        let Some(seats) = self.seats else {
            return;
        };
        if seats == 0 || self.held.is_empty() {
            return;
        }
        let Some(star_height) = self.tree.connecting(self.star.hash) else {
            return;
        };
        let Some(mut height) = self.tree.branch_base(self.star.hash) else {
            return;
        };
        let mut wanted = Vec::new();
        while height.to_raw() <= star_height.to_raw() && wanted.len() < seats {
            if self.past_dispute(height) {
                break;
            }
            let Some(hash) = self.tree.ancestor_at(self.star.hash, height) else {
                break;
            };
            if self.accepted.contains(&hash) {
                height = height + BlockCount::ONE;
                continue;
            }
            // An arrival still with the entry ends the walk. The entry works
            // each offer apart, so a span offered over one still connecting
            // would find its parent unheld and come back unlinked.
            if self.outstanding.contains(hash) {
                break;
            }
            if !self.held.contains(hash) {
                break;
            }
            wanted.push(hash);
            height = height + BlockCount::ONE;
        }
        if wanted.is_empty() {
            return;
        }
        let mut arrivals = Vec::with_capacity(wanted.len());
        for hash in wanted {
            let Some(arrival) = self.held.take(hash) else {
                break;
            };
            self.served.insert(arrival.header.hash(), arrival.session);
            arrivals.push(arrival);
        }
        if arrivals.is_empty() {
            return;
        }
        self.seats = Some(seats.saturating_sub(arrivals.len()));
        for arrival in &arrivals {
            self.outstanding.insert(arrival.clone());
        }
        out.push(Command::Offer { arrivals });
    }

    fn body_source(&self, end: BlockHash, tables: &impl CommandTables<K>) -> Option<K> {
        // Unavailable is asked of another session first. A deferred block
        // is asked of any session that covers it, including the one that
        // deferred it. A skeleton is asked of another session.
        self.find_source(end, true, tables)
            .or_else(|| self.find_source(end, false, tables))
    }

    fn find_source(
        &self,
        end: BlockHash,
        skip_unavailable: bool,
        tables: &impl CommandTables<K>,
    ) -> Option<K> {
        let end_height = self.tree.connecting(end)?;
        // A session with a 2009 out for a block being filled is not asked
        // for it again in a 2013: its silence is why the fill's reach
        // widened (`runs::fill`).
        let asked = self.fills.get(&end);
        self.peers.iter().find_map(|(key, state)| {
            if state.bodies.excluded() || state.inventory.skeleton.contains(&end) {
                return None;
            }
            if asked.is_some_and(|fill| fill.asks(*key)) {
                return None;
            }
            // The session's table is the one bound on its body requests.
            if !tables.has_room_for_bodies(*key) {
                return None;
            }
            // A frontier on another fork is not a source, however tall it
            // is. A frontier that is not in `T` covers only its own hash.
            // The tip a session's claim named is a frontier too (CS-F8), as
            // high as the served one or higher, never lowering it: it is
            // why a peer that never served headers can serve bodies. A
            // named tip this node does not hold in `T` covers nothing it
            // still wants: a block on main is not a body it asks for.
            let names = |hash: BlockHash| {
                hash == end || self.tree.ancestor_at(hash, end_height) == Some(end)
            };
            let covers = state.frontier.is_some_and(|(_, hash)| names(hash))
                || state
                    .claim
                    .is_some_and(|claim| self.tree.contains(claim.top) && names(claim.top));
            let blocked = skip_unavailable && state.inventory.unavailable.contains(&end);
            (covers && !blocked).then_some(*key)
        })
    }

    /// Held, offered, or already accepted by the entry: a copy of the
    /// block from anywhere else is not used. A body span out for it is not
    /// counted, so an announce is filled while a 2013 is out, and the
    /// first copy to reach the entry's side is the one used. A block
    /// waiting for its bundle bodies is not counted either, as in
    /// [`Self::body_accounted`].
    pub(in crate::runs) fn body_taken(&self, hash: BlockHash) -> bool {
        self.accepted.contains(&hash) || self.held.contains(hash) || self.outstanding.contains(hash)
    }

    /// Held, in flight, offered, or already accepted by the entry.
    ///
    /// A block waiting for its bundle bodies is not counted: a copy that
    /// carries them, announced by another session, completes it at once
    /// (`runs::awaiting`). Only the span planner leaves it out as well.
    pub(in crate::runs) fn body_accounted(&self, hash: BlockHash) -> bool {
        self.accepted.contains(&hash)
            || self.span_has(hash)
            || self.held.contains(hash)
            || self.outstanding.contains(hash)
            || self.fills.get(&hash).is_some_and(Fill::reserves)
    }

    fn span_has(&self, hash: BlockHash) -> bool {
        self.peers
            .values()
            .any(|peer| peer.spans.iter().any(|span| span.hashes.contains(&hash)))
    }

    /// `true` when `height` is past the fork a captured dispute still
    /// covers. The first such height, with no snapshot yet, captures the
    /// sessions whose header runs are still open.
    fn past_dispute(&mut self, height: BlockHeight) -> bool {
        self.retire_dispute();
        if let Some(dispute) = self.dispute.as_ref() {
            return height.to_raw() > dispute.fork.to_raw();
        }
        let Some((fork, sessions)) = self.open_dispute() else {
            return false;
        };
        if height.to_raw() <= fork.to_raw() {
            return false;
        }
        self.dispute = Some(Dispute { fork, sessions });
        true
    }

    /// Drop captured sessions whose header run has finished. An empty set
    /// ends the wait. A missed header deadline leaves through
    /// [`Self::release_dispute`], including when the run object remains.
    fn retire_dispute(&mut self) {
        let Some(dispute) = self.dispute.as_ref() else {
            return;
        };
        let finished: Vec<K> = dispute
            .sessions
            .iter()
            .copied()
            .filter(|session| self.header_run_settled(*session))
            .collect();
        let Some(dispute) = self.dispute.as_mut() else {
            return;
        };
        for session in finished {
            dispute.sessions.remove(&session);
        }
        if dispute.sessions.is_empty() {
            self.dispute = None;
        }
    }

    /// The session left the snapshot. Later sessions are not added.
    pub(super) fn release_dispute(&mut self, session: K) {
        let Some(dispute) = self.dispute.as_mut() else {
            return;
        };
        dispute.sessions.remove(&session);
        if dispute.sessions.is_empty() {
            self.dispute = None;
        }
    }

    /// Sessions whose claim exceeds `work(L)` and whose header run has not
    /// finished, with the shallowest fork those runs have named. A session
    /// that has not answered yet is in the set and does not move the fork.
    fn open_dispute(&self) -> Option<(BlockHeight, BTreeSet<K>)> {
        let local = self.local?.work;
        let mut fork: Option<BlockHeight> = None;
        let mut sessions = BTreeSet::new();
        for (session, peer) in &self.peers {
            if peer.claim.is_none_or(|claim| claim.work <= local) {
                continue;
            }
            if self.header_run_settled(*session) {
                continue;
            }
            if let Some(run) = peer.run.as_ref() {
                let at = run.chain.parent_height;
                fork = Some(match fork {
                    Some(have) if have.to_raw() <= at.to_raw() => have,
                    _ => at,
                });
            }
            sessions.insert(*session);
        }
        let fork = fork?;
        Some((fork, sessions))
    }

    /// Step 3 has finished for this session: nothing is fetching headers,
    /// or the run that remains is only proving. A heavy claim that has
    /// never been answered is still open.
    fn header_run_settled(&self, session: K) -> bool {
        let Some(peer) = self.peers.get(&session) else {
            return true;
        };
        // A place the link still holds, whose answer is not judged, is
        // not a run still going.
        if peer
            .follow_up
            .as_ref()
            .is_some_and(|place| place.wanted().is_some())
        {
            return false;
        }
        if peer.run.is_some() {
            // This run has its headers. A later frontier request is a new
            // draw, not this run still going.
            return true;
        }
        if self
            .header_request
            .as_ref()
            .is_some_and(|place| place.wanted().is_some() && place.session() == &session)
        {
            return false;
        }
        peer.draw.headers_finished() || peer.claim.is_none_or(|claim| claim.work <= self.star.work)
    }
}
