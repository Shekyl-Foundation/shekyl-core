// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The state in the middle of a long sync (CS-Q2 step 8, amended
//! 2026-12-21). A run is proved one job at a time, and its blocks can
//! connect faster than its headers are proved, so the local tip catches up
//! with every proven header while more of the run is being proved. The node
//! is `Behind` there. A run speaks only through headers it has proven: one
//! with nothing proven moves no state.

#![cfg(test)]

use std::time::Instant;

use shekyl_chain_rules::harness::fixture::{candidate_on, chain_of};
use shekyl_chain_rules::{
    AtHeight, CenRow, HeaderRecord, HeaderView, InvalidBlock, Locus, RuleSet, Trust,
};
use shekyl_difficulty::CumulativeDifficulty;
use shekyl_types::{BlockHash, BlockHeight};
use shekyl_wire::{Block, PowBlob};

use crate::model::{Event, Job, Proved, Sync, HEADERS_PER_PROOF_JOB};
use crate::opening_proof_tests::{answer, headers_on, jobs, page, WALL};
use crate::proof::{fixed, open_claim, resolve_opening};
use crate::scenarios::{NoDraw, Prefix};
use crate::{Command, ProveItem, SyncState};

/// A node, its main chain, and a block to build headers from.
pub(crate) struct Node {
    pub(crate) sync: Sync<u8, Box<dyn Fn(BlockHeight) -> RuleSet>>,
    pub(crate) main: Vec<HeaderRecord>,
    pub(crate) block: Block,
}

impl Node {
    /// Main is blocks 0 to 7. Sessions 1 and 2 are open and the opening
    /// has resolved: the node is `Synced`.
    pub(crate) fn synced() -> Self {
        let rules = fixed(1, 64);
        let chain = chain_of(8);
        let block = candidate_on(&chain, Vec::new()).block;
        let main = chain.with_view(|view| {
            (0..8)
                .map(|height| {
                    match view
                        .header_at(BlockHeight::from_raw(height))
                        .expect("main answers")
                    {
                        AtHeight::Recorded(record) => record,
                        AtHeight::AboveTip => panic!("main holds {height}"),
                    }
                })
                .collect()
        });
        let schedule: Box<dyn Fn(BlockHeight) -> RuleSet> = Box::new(move |_| rules);
        let mut sync = Sync::new(Trust::UNPINNED, schedule);
        sync.set_wall(WALL);
        let mut node = Self { sync, main, block };
        node.tip();
        open_claim(&mut node.sync, &Prefix(&node.main), 1);
        open_claim(&mut node.sync, &Prefix(&node.main), 2);
        resolve_opening(&mut node.sync, &Prefix(&node.main));
        assert_eq!(node.sync.state(), SyncState::Synced);
        node
    }

    /// One event, its proof jobs left for the test to answer.
    pub(crate) fn step(&mut self, event: Event<u8>) -> Vec<Command<u8>> {
        let mut out = Vec::new();
        self.sync
            .step(
                event,
                &Prefix(&self.main),
                Instant::now(),
                &mut NoDraw,
                &mut out,
            )
            .expect("the view answers");
        out
    }

    /// The store reports its tip.
    fn tip(&mut self) -> Vec<Command<u8>> {
        let tip = Prefix(&self.main)
            .tip()
            .expect("main answers")
            .expect("a tip");
        self.step(Event::Tip { tip })
    }

    /// `count` headers above main's tip.
    pub(crate) fn headers(&mut self, count: usize) -> Vec<Vec<u8>> {
        let tip = self.main.last().expect("a tip");
        let (hash, when) = (tip.hash, tip.header.timestamp);
        headers_on(&mut self.block, hash, when, count)
    }

    /// Session `session`'s page, and the proof jobs it starts.
    pub(crate) fn serve(
        &mut self,
        session: u8,
        pows: Vec<Vec<u8>>,
        more: bool,
    ) -> Vec<(Job, Vec<ProveItem>)> {
        let bytes = page(pows, more);
        jobs(&self.step(Event::Headers { session, bytes }))
    }

    /// The headers' blocks connect, and the store reports the last.
    pub(crate) fn connect(&mut self, pows: &[Vec<u8>]) -> Vec<Command<u8>> {
        for pow in pows {
            let pow = PowBlob::read(pow).expect("preimage");
            let work = self.main.last().expect("a tip").cumulative_difficulty;
            self.main.push(HeaderRecord {
                hash: pow.identity(),
                header: pow.header.clone(),
                cumulative_difficulty: CumulativeDifficulty::from_raw(work.to_raw() + 1),
            });
        }
        self.tip()
    }

    pub(crate) fn proven(&mut self, job: Job, items: &[ProveItem]) -> Vec<Command<u8>> {
        let results = answer(items);
        self.step(Event::Proven { job, results })
    }

    fn refused(&mut self, job: Job) -> Vec<Command<u8>> {
        let refused = InvalidBlock::new(CenRow::B6, Locus::Block);
        self.step(Event::Proven {
            job,
            results: vec![Proved::Refused(refused)],
        })
    }
}

pub(crate) fn one(jobs: Vec<(Job, Vec<ProveItem>)>) -> (Job, Vec<ProveItem>) {
    let [job] = jobs.try_into().expect("one job");
    job
}

fn relayed(out: &[Command<u8>]) -> Vec<(BlockHash, Option<u8>)> {
    out.iter()
        .filter_map(|command| match command {
            Command::Relay { hash, from } => Some((*hash, *from)),
            _ => None,
        })
        .collect()
}

fn closed(out: &[Command<u8>], who: u8) -> bool {
    out.iter()
        .any(|command| matches!(command, Command::Close { session, .. } if *session == who))
}

/// **A long sync is `Behind` until its last header is proven and its
/// blocks are connected.** Two jobs of headers arrive. The first job's
/// blocks all connect while the second is being proved: the local tip is
/// the best verified header, and the node is still `Behind`, by the work it
/// has, and relays nothing. It is `Synced` once the second job's blocks
/// connect too.
///
/// Red edit: derive the state without the run being proved.
#[test]
fn a_long_sync_is_behind_between_two_proof_jobs() {
    let mut node = Node::synced();
    let full = HEADERS_PER_PROOF_JOB;
    let pows = node.headers(2 * full);
    let (job, items) = one(node.serve(1, pows.clone(), false));
    assert_eq!(items.len(), full);
    let (job, items) = one(jobs(&node.proven(job, &items)));
    assert_eq!(items.len(), full);
    assert!(matches!(node.sync.state(), SyncState::Behind { .. }));

    let out = node.connect(&pows[..full]);
    let SyncState::Behind { have, best, target } = node.sync.state() else {
        panic!("caught up with one job of two: {:?}", node.sync.state());
    };
    assert_eq!(have, best, "every proven header is connected");
    assert_eq!(target.to_raw(), 8 + full as u64, "verified headers only");
    assert!(relayed(&out).is_empty(), "a node behind relayed: {out:?}");

    node.proven(job, &items);
    assert!(matches!(node.sync.state(), SyncState::Behind { .. }));
    node.connect(&pows[full..]);
    assert_eq!(node.sync.state(), SyncState::Synced);
}

/// **A header nobody proved moves no state.** A synced node is sent one
/// header that states more work than its tip. It is hashed, as it must be
/// to be judged, and the node stays `Synced` before and after the hash
/// refuses it. A peer pays nothing for such a header, so if it held the
/// node `Behind`, anyone could stop its mining and its relay by sending
/// them.
///
/// Red edit: let any run being proved hold the node `Behind`.
#[test]
fn a_header_nobody_proved_leaves_a_synced_node_synced() {
    let mut node = Node::synced();
    let pows = node.headers(1);
    let (job, _) = one(node.serve(1, pows, false));
    assert_eq!(node.sync.state(), SyncState::Synced);
    let out = node.refused(job);
    assert!(closed(&out, 1), "{out:?}");
    assert_eq!(node.sync.state(), SyncState::Synced);
}

/// **A proven header lets its session hold the node for one proof job, and
/// no longer.** The session delivers a real block's header and the block
/// connects. Its next page is one header nobody mined: the run did prove
/// the node's tip, so the node is `Behind` while that header is hashed. The
/// hash refuses it, the session closes, and the node is `Synced`. A block
/// that connects meanwhile and outweighs `H*`, as one this node mined does,
/// is relayed: the run does not end there.
///
/// Red edit, for the relay: compare the run with `H*`, not with the tip
/// being judged.
#[test]
fn a_proven_header_holds_the_node_for_one_job() {
    for mined in [false, true] {
        let mut node = Node::synced();
        let mut pows = node.headers(2);
        let unmined = pows.split_off(1);
        let (job, items) = one(node.serve(1, pows.clone(), true));
        node.proven(job, &items);
        node.connect(&pows);
        assert_eq!(node.sync.state(), SyncState::Synced);

        let (job, _) = one(node.serve(1, unmined, false));
        assert!(matches!(node.sync.state(), SyncState::Behind { .. }));
        if mined {
            node.block.header.nonce ^= 1;
            let own = node.headers(1);
            let out = node.connect(&own);
            let hash = node.main.last().expect("a tip").hash;
            assert_eq!(relayed(&out), [(hash, None)], "{out:?}");
            assert_eq!(node.sync.state(), SyncState::Synced);
        }
        let out = node.refused(job);
        assert!(closed(&out, 1), "{out:?}");
        assert_eq!(node.sync.state(), SyncState::Synced);
    }
}
