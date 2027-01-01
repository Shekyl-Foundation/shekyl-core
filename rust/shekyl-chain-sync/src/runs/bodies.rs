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
use crate::peer::{rate, BodySpan, BranchState, Dispute, Peer, SpanBranch};
use crate::runs::awaiting::Hold;

/// One body span ready to send.
struct SpanToSend<K> {
    session: K,
    /// The blocks the request names.
    hashes: Vec<BlockHash>,
    /// The heights the answer's cap is read from.
    blocks: IncludingBlocks,
}

/// The chain a span lies on. `state` is `None` when the span extends the
/// local tip; `held` is the highest branch block the entry has taken.
#[derive(Clone, Copy)]
struct SpanPlace {
    state: Option<BranchState>,
    held: Option<BlockHash>,
}

/// Which sessions one body request passes over.
///
/// The batched span passes over nobody for a 2009: a block being filled
/// is not in it. A holder's one-block fetch passes over a session that
/// fill already asked.
#[derive(Clone, Copy)]
enum RequestKind {
    /// The blocks the walk gathered, none of them a fill.
    Batch,
    /// One block a fill has widened to holders.
    Holder,
}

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
            // A whole body that binds wins whatever a fill's reach (Rick,
            // 2026-12-31): it is dropped only when the block is accepted or
            // its body is already on the entry's side, where another copy
            // reached it first, without fault. Kept, it ends the block's
            // fill (`Sync::kept_whole`), and the fill's 2009s are left to
            // expire. A skeleton is wanted again in full, and it is not
            // that copy.
            if self.body_taken(hash) {
                continue;
            }
            let Some(offered) = OfferedBody::from_full(body) else {
                if let Some(state) = self.peers.get_mut(&session) {
                    state.inventory.skeleton.insert(hash);
                }
                continue;
            };
            let tag = self.next_tag;
            self.next_tag = self.next_tag.saturating_add(1);
            let place = self.hold_or_await(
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
            // Joining a wait already under way stores nothing: the older
            // copy stays, and so does the fill.
            if matches!(place, Hold::Kept) {
                self.kept_whole(hash);
            }
            self.bodies_dropped(place.dropped());
        }
        self.flush_offers(out);
    }

    /// Plan one body span, on a session whose command table has room for
    /// it. `tables` is asked at the choice of the session and nowhere
    /// else: a session with no room is not a source now, and is one again
    /// when its table says so.
    ///
    /// A block being filled stays out of the batched span for as long as
    /// the fill lasts. One whose reach has widened is its own span, one
    /// block, sent when the batch has nothing to send this call. The
    /// planner sends one span a call either way.
    ///
    /// The batch ends at the highest of its blocks a session can serve
    /// ([`Self::batch_source`]); what is above waits for a source. Sourced
    /// by its last block only, a batch under a proven header whose body no
    /// session holds had no source at all, and the blocks below it that a
    /// connected session holds were asked of nobody.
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
        // The batch's blocks, lowest first, each with its height.
        let mut batch: Vec<(BlockHeight, BlockHash)> = Vec::new();
        // Widened fills the walk passes. Each is one block, asked on its
        // own when the batch has nothing to send.
        let mut holders: Vec<(BlockHeight, BlockHash)> = Vec::new();
        // At most the free seats, this node's own figure, and at most what
        // the wire lets one request name.
        let most = seats.min(MAX_BODIES_REQUESTED);
        while height.to_raw() <= star_height.to_raw() && batch.len() < most {
            if self.past_dispute(height) {
                break;
            }
            if height > clip {
                break;
            }
            let Some(hash) = self.tree.ancestor_at(self.star.hash, height) else {
                break;
            };
            // A widened fill is not a member of the batch: its source is
            // its own, and it cannot hold the blocks below it unsent.
            if self.open_to_holders(hash) {
                if !self.span_has(hash)
                    && !self.body_taken(hash)
                    && !self.awaiting.contains_key(&hash)
                {
                    holders.push((height, hash));
                }
                height = height + BlockCount::ONE;
                continue;
            }
            // A waiting block's body is here and its bundle bodies are
            // asked for. Asked for again, the same body would come back
            // without them on every plan while the wait lasts.
            let reserved = self.body_accounted(hash) || self.awaiting.contains_key(&hash);
            if !reserved {
                batch.push((height, hash));
            }
            height = height + BlockCount::ONE;
        }
        if let Some((session, served)) = self.batch_source(&batch, tables) {
            batch.truncate(served);
            if let (Some(&(first, _)), Some(&(last, _))) = (batch.first(), batch.last()) {
                let hashes = batch.into_iter().map(|(_, hash)| hash).collect();
                let blocks =
                    IncludingBlocks::new(first, last).expect("a span walks heights upward");
                self.send_span(
                    SpanToSend {
                        session,
                        hashes,
                        blocks,
                    },
                    SpanPlace { state, held },
                    now,
                    out,
                );
                return;
            }
        }
        // The batch had nothing to send. One widened block, from a session
        // that holds it and was not already asked a 2009 for it.
        let place = SpanPlace { state, held };
        for (at, hash) in holders {
            let Some(session) = self.holder_source(hash, tables) else {
                continue;
            };
            self.send_span(
                SpanToSend {
                    session,
                    hashes: vec![hash],
                    blocks: IncludingBlocks::one(at),
                },
                place,
                now,
                out,
            );
            return;
        }
    }

    /// Send one body span.
    fn send_span(
        &mut self,
        span: SpanToSend<K>,
        place: SpanPlace,
        now: Instant,
        out: &mut Vec<Command<K>>,
    ) {
        let SpanToSend {
            session,
            hashes,
            blocks,
        } = span;
        let SpanPlace { state, held } = place;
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

    /// The session a batch is asked of, and how many of its blocks, from
    /// the lowest: the span ends at the highest block a session can serve.
    /// Each session's reach is read once: what its frontier or claim
    /// covers along `H*`'s chain is a run from the bottom of the batch, so
    /// the highest block it covers is found by halving. The highest reach
    /// is where the span may end; [`Self::body_source`] chooses the
    /// session there, under the unavailable and skeleton rules, and the
    /// end moves down a block while it finds none. `None` when no block of
    /// the batch has a source.
    fn batch_source(
        &self,
        batch: &[(BlockHeight, BlockHash)],
        tables: &impl CommandTables<K>,
    ) -> Option<(K, usize)> {
        let mut reach = self
            .peers
            .iter()
            .filter(|(key, state)| !state.bodies.excluded() && tables.has_room_for_bodies(**key))
            .map(|(_, state)| {
                batch.partition_point(|&(height, hash)| self.covers(state, height, hash))
            })
            .max()?;
        while let Some(index) = reach.checked_sub(1) {
            let (_, end) = batch.get(index)?;
            if let Some(session) = self.body_source(*end, tables) {
                return Some((session, reach));
            }
            reach = index;
        }
        None
    }

    /// Whether `state`'s frontier or claim covers `hash`, at `height`.
    ///
    /// A frontier on another fork is not a source, however tall it is. A
    /// frontier that is not in `T` covers only its own hash. The tip a
    /// session's claim named is a frontier too (CS-F8), as high as the
    /// served one or higher, never lowering it: it is why a peer that
    /// never served headers can serve bodies. A named tip this node does
    /// not hold in `T` covers nothing it still wants: a block on main is
    /// not a body it asks for.
    fn covers(&self, state: &Peer<K>, height: BlockHeight, hash: BlockHash) -> bool {
        let names =
            |top: BlockHash| top == hash || self.tree.ancestor_at(top, height) == Some(hash);
        state.frontier.is_some_and(|(_, top)| names(top))
            || state
                .claim
                .is_some_and(|claim| self.tree.contains(claim.top) && names(claim.top))
    }

    fn body_source(&self, end: BlockHash, tables: &impl CommandTables<K>) -> Option<K> {
        // Unavailable is asked of another session first. A deferred block
        // is asked of any session that covers it, including the one that
        // deferred it. A skeleton is asked of another session. The batch
        // passes over nobody for a 2009: a block being filled is not in it.
        let kind = RequestKind::Batch;
        self.find_source(end, true, tables, kind)
            .or_else(|| self.find_source(end, false, tables, kind))
    }

    /// A session that holds `hash` and has no 2009 out for it.
    fn holder_source(&self, hash: BlockHash, tables: &impl CommandTables<K>) -> Option<K> {
        if !self.open_to_holders(hash) {
            return None;
        }
        let kind = RequestKind::Holder;
        self.find_source(hash, true, tables, kind)
            .or_else(|| self.find_source(hash, false, tables, kind))
    }

    /// Whether `session` already has a 2009 out for the block this
    /// request is fetching. A batch has no such block.
    fn passes_over(&self, kind: RequestKind, end: BlockHash, session: K) -> bool {
        match kind {
            RequestKind::Batch => false,
            RequestKind::Holder => self.fills.get(&end).is_some_and(|fill| fill.asks(session)),
        }
    }

    fn find_source(
        &self,
        end: BlockHash,
        skip_unavailable: bool,
        tables: &impl CommandTables<K>,
        kind: RequestKind,
    ) -> Option<K> {
        let end_height = self.tree.connecting(end)?;
        self.peers.iter().find_map(|(key, state)| {
            if state.bodies.excluded() || state.inventory.skeleton.contains(&end) {
                return None;
            }
            if self.passes_over(kind, end, *key) {
                return None;
            }
            // The session's table is the one bound on its body requests.
            if !tables.has_room_for_bodies(*key) {
                return None;
            }
            let covers = self.covers(state, end_height, end);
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

    /// Held, offered, accepted, or awaiting its bundle bodies.
    ///
    /// [`Self::body_taken`] is the part another copy must not replace.
    /// Awaiting is the rest of being with the entry: the body is here
    /// and its bundle bodies are not. A child's short announce may still
    /// be filled, and a dropped copy does not pass the fill's announcer
    /// over while any of these holds.
    pub(in crate::runs) fn body_with_the_entry(&self, hash: BlockHash) -> bool {
        self.body_taken(hash) || self.awaiting.contains_key(&hash)
    }

    /// Held, in flight, offered, or already accepted by the entry.
    ///
    /// A block being filled is counted for as long as the fill lasts, so
    /// the batched span leaves it out. A fill whose reach has widened is
    /// fetched by its own span, not by joining this one (`plan_bodies`).
    ///
    /// A block waiting for its bundle bodies is not counted: a copy that
    /// carries them, announced by another session, completes it at once
    /// (`runs::awaiting`). Only the span planner leaves it out as well.
    pub(in crate::runs) fn body_accounted(&self, hash: BlockHash) -> bool {
        self.accepted.contains(&hash)
            || self.span_has(hash)
            || self.held.contains(hash)
            || self.outstanding.contains(hash)
            || self.fills.contains_key(&hash)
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
