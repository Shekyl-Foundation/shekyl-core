// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What the tests read off the coordinator. Production asks the holder
//! methods on [`Sync`](crate::model::Sync) directly.

use shekyl_chain_rules::{HeaderRecord, RuleSet};
use shekyl_types::{BlockHash, BlockHeight};

use std::collections::BTreeMap;
use std::time::Instant;

use shekyl_chain_rules::HeaderView;
use shekyl_draw_rng::RelayRng;
use shekyl_levin::{REQUESTS_IN_FLIGHT_BODIES, REQUESTS_IN_FLIGHT_HEADERS};

use crate::branch::BranchView;
use crate::claim::PeerClaim;
use crate::model::{ClaimError, Command, CommandTables, Event, Sync};
use crate::tree::Star;

/// The command tables of sessions whose every request was sent when the
/// model asked for it, and whose header places the link frees when the
/// model does: the places taken on each, as an event leaves them. A
/// place is taken while a request is out, and is free once its answer
/// has arrived or the owner has said it was never sent. A session has
/// room below its table's figures ([`REQUESTS_IN_FLIGHT_BODIES`],
/// [`REQUESTS_IN_FLIGHT_HEADERS`]).
///
/// For the tests that are not about the table. A test about it passes its
/// own to [`Sync::handle`].
pub(crate) struct SpansOut<K> {
    bodies: BTreeMap<K, usize>,
    headers: BTreeMap<K, usize>,
}

impl<K: Ord> CommandTables<K> for SpansOut<K> {
    fn has_room_for_bodies(&self, session: K) -> bool {
        self.bodies.get(&session).copied().unwrap_or_default() < REQUESTS_IN_FLIGHT_BODIES
    }

    fn header_places(&self, session: K) -> usize {
        REQUESTS_IN_FLIGHT_HEADERS
            .saturating_sub(self.headers.get(&session).copied().unwrap_or_default())
    }
}

impl<K: Copy + Ord + std::hash::Hash + std::fmt::Debug> SpansOut<K> {
    /// `request`'s place on `session` is free, when `sync` has it out.
    fn freed<R: Fn(BlockHeight) -> RuleSet>(
        &mut self,
        session: K,
        request: u64,
        sync: &Sync<K, R>,
    ) {
        let out = sync
            .peers
            .get(&session)
            .is_some_and(|peer| peer.spans.get(request).is_some());
        if let (true, Some(taken)) = (out, self.bodies.get_mut(&session)) {
            *taken = taken.saturating_sub(1);
        }
    }
}

impl<K, R> Sync<K, R>
where
    K: Copy + Ord + std::hash::Hash + std::fmt::Debug,
    R: Fn(BlockHeight) -> RuleSet,
{
    /// [`Self::handle`] under [`SpansOut`].
    ///
    /// # Errors
    ///
    /// As [`Self::handle`].
    pub(crate) fn step<'id, H: HeaderView<'id>>(
        &mut self,
        event: Event<K>,
        main: &H,
        now: Instant,
        rng: &mut impl RelayRng,
        out: &mut Vec<Command<K>>,
    ) -> Result<(), H::Fault> {
        let mut tables = self.spans_out();
        match &event {
            Event::Bodies {
                session, request, ..
            }
            | Event::Unsent {
                session, request, ..
            }
            | Event::ClaimRefused {
                session, request, ..
            } => tables.freed(*session, *request, self),
            _ => {}
        }
        self.handle(event, main, &tables, now, rng, out)
    }

    /// [`Self::claim`] under [`SpansOut`].
    ///
    /// # Errors
    ///
    /// As [`Self::claim`].
    pub(crate) fn step_claim<'id, H: HeaderView<'id>>(
        &mut self,
        session: K,
        claim: PeerClaim,
        main: &H,
        now: Instant,
        rng: &mut impl RelayRng,
        out: &mut Vec<Command<K>>,
    ) -> Result<(), ClaimError<H::Fault>> {
        let tables = self.spans_out();
        self.claim(session, claim, main, &tables, now, rng, out)
    }

    fn spans_out(&self) -> SpansOut<K> {
        let extending = self.header_request.as_ref().map(|place| *place.session());
        SpansOut {
            bodies: self
                .peers
                .iter()
                .map(|(session, peer)| (*session, peer.spans.len()))
                .collect(),
            headers: self
                .peers
                .iter()
                .map(|(session, peer)| {
                    let held = usize::from(peer.follow_up.is_some())
                        + usize::from(extending == Some(*session));
                    (*session, held)
                })
                .collect(),
        }
    }

    /// The id of the one body span out on `session`.
    ///
    /// # Panics
    ///
    /// When none is out, or more than one.
    #[must_use]
    pub(crate) fn span_out(&self, session: K) -> u64 {
        let spans = &self.peers.get(&session).expect("the session is open").spans;
        assert_eq!(spans.len(), 1, "one span is out on the session");
        spans.iter().next().expect("one span").id
    }

    /// `H*`: the hash and the work selection last chose.
    #[must_use]
    pub(crate) fn selected(&self) -> Star {
        self.star
    }

    /// Headers in `T`.
    #[must_use]
    pub(crate) fn header_count(&self) -> usize {
        self.tree.len()
    }

    /// Whether `T` holds `hash`.
    #[must_use]
    pub(crate) fn contains_header(&self, hash: BlockHash) -> bool {
        self.tree.contains(hash)
    }

    /// Whether `hash` was marked invalid, with its descendants.
    #[must_use]
    pub(crate) fn remembers_header(&self, hash: BlockHash) -> bool {
        self.tree.remembers(hash)
    }

    /// Node loads since the tree was built, or since [`Self::reset_visits`].
    #[must_use]
    pub(crate) fn tree_visits(&self) -> u64 {
        self.tree.visits()
    }

    /// Start the node-load count over.
    pub(crate) fn reset_visits(&self) {
        self.tree.reset_visits();
    }

    /// Cheap-checked headers the session's run still holds.
    #[must_use]
    pub(crate) fn run_len(&self, session: K) -> usize {
        self.peers
            .get(&session)
            .and_then(|peer| peer.run.as_ref())
            .map(|run| run.chain.checked.len())
            .unwrap_or(0)
    }

    /// The record `T` holds for `hash`.
    pub(crate) fn header_record(&self, hash: BlockHash) -> Option<HeaderRecord> {
        self.tree.record(hash)
    }

    /// The run's cheap-checked headers, in order. A past-cap run keeps
    /// only its window, so this is that window.
    #[must_use]
    pub(crate) fn run_records(&self, session: K) -> Vec<HeaderRecord> {
        self.peers
            .get(&session)
            .and_then(|peer| peer.run.as_ref())
            .map(|run| {
                run.chain
                    .checked
                    .iter()
                    .map(|checked| HeaderRecord {
                        hash: checked.hash,
                        header: checked.header.clone(),
                        cumulative_difficulty: checked.work,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The branch whose tip is `parent`: `T` when the parent is in the
    /// tree, main when the parent is the local tip. `None` when it is
    /// neither, and the caller judges against `main` and records the result.
    pub(crate) fn branch_of<'a, H>(
        &'a self,
        main: &'a H,
        parent: BlockHash,
    ) -> Option<BranchView<'a, H>> {
        if let Some(placed) = self.tree.placement(parent) {
            return Some(BranchView::above(
                main,
                &self.tree,
                parent,
                placed.height,
                placed.fork,
            ));
        }
        let local = self.local?;
        if local.hash == parent {
            return match local.height {
                Some(height) => Some(BranchView::on_main(main, parent, height)),
                None if parent == BlockHash::NULL => Some(BranchView::empty_main(main)),
                None => None,
            };
        }
        if local.height.is_none() && parent == BlockHash::NULL {
            return Some(BranchView::empty_main(main));
        }
        None
    }
}
