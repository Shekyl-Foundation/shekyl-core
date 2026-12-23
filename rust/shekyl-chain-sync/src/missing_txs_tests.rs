// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! An announced block that arrives short of its transactions costs one
//! 2009. The reply is merged into what the announce carried and the whole
//! is bound; the reply is never asked about in turn. A 2009 the owner had
//! no room to send drops the announce, and the body planner fetches the
//! block.

#![cfg(test)]

use std::time::{Duration, Instant};

use shekyl_chain_rules::harness::fixture::{candidate_on, chain_of, listed_on, point_at};
use shekyl_chain_rules::harness::MockSubstrate;
use shekyl_chain_rules::{form_header, AtHeight, HeaderRecord, HeaderView, RuleSet, Trust};
use shekyl_difficulty::CumulativeDifficulty;
use shekyl_draw_rng::RelayRng;
use shekyl_types::{BlockHash, BlockHeight, ChainCount, Timestamp};
use shekyl_wire::{BlockBody, PowBlob, TxBody};

use crate::model::{Event, HashClass, Proved, Sync};
use crate::proof::{fixed, serialized};
use crate::scenarios::Prefix;
use crate::{CloseCause, Command, PeerClaim};

struct NoDraw;

impl RelayRng for NoDraw {
    fn next_u64(&mut self) -> u64 {
        0
    }
}

/// Main's eight blocks, one session at main's tip, and a block on main's
/// tip that lists three transactions.
struct World {
    sync: Sync<u8, Box<dyn Fn(BlockHeight) -> RuleSet>>,
    records: Vec<HeaderRecord>,
    substrate: MockSubstrate,
    /// The block's bytes.
    block: Vec<u8>,
    hash: BlockHash,
    /// Its three transactions, in the block's order.
    txs: Vec<TxBody>,
}

impl World {
    fn new() -> Self {
        let rules = fixed(1, 64);
        let fixture = chain_of(8);
        let listed: Vec<_> = (21..24).map(|k| listed_on(&fixture, point_at(k))).collect();
        let txs = listed
            .iter()
            .map(|tx| {
                let mut bytes = Vec::new();
                tx.write(&mut bytes).expect("the transaction encodes");
                TxBody::Full(bytes)
            })
            .collect();
        let mut block = candidate_on(&fixture, listed).block;
        let mut sync: Sync<u8, Box<dyn Fn(BlockHeight) -> RuleSet>> =
            Sync::new(Trust::UNPINNED, Box::new(move |_| rules));
        let wall = Timestamp::from_raw(u64::MAX / 4);
        sync.set_wall(wall);
        let substrate = MockSubstrate {
            clock: wall,
            ..MockSubstrate::default()
        };
        let records: Vec<HeaderRecord> = fixture.with_view(|view| {
            (0..8)
                .map(
                    |height| match view.header_at(BlockHeight::from_raw(height)) {
                        Ok(AtHeight::Recorded(record)) => record,
                        _ => panic!("main has height {height}"),
                    },
                )
                .collect()
        });
        let tip_record = records.last().expect("eight records").clone();
        block.header.previous = tip_record.hash;
        block.header.timestamp = tip_record.header.timestamp.saturating_add(120);
        let hash = PowBlob::read(&block.pow_blob())
            .expect("preimage")
            .identity();
        let mut world = Self {
            sync,
            records,
            substrate,
            block: serialized(&block),
            hash,
            txs,
        };
        let view = Prefix(&world.records);
        let tip = view.tip().expect("answers").expect("a tip");
        world.drive(Event::Tip { tip });
        world.drive(Event::SessionOpened {
            session: 1,
            transit: Duration::from_secs(1),
        });
        // The entry has reported no room yet, so nothing is planned into
        // a body span and nothing is offered until a test says there is.
        world.claim(
            8,
            tip_record.cumulative_difficulty.to_raw(),
            tip_record.hash,
        );
        world
    }

    /// Session 1 claims `count` blocks of `work`, topped by `top`.
    fn claim(&mut self, count: u64, work: u128, top: BlockHash) -> Vec<Command<u8>> {
        let view = Prefix(&self.records);
        let mut out = Vec::new();
        self.sync
            .step_claim(
                1,
                PeerClaim {
                    count: ChainCount::from_raw(count),
                    work: CumulativeDifficulty::from_raw(work),
                    top,
                },
                &view,
                Instant::now(),
                &mut NoDraw,
                &mut out,
            )
            .expect("the claim is a chain");
        out
    }

    fn drive(&mut self, event: Event<u8>) -> Vec<Command<u8>> {
        let view = Prefix(&self.records);
        let mut out = Vec::new();
        self.sync
            .step(event, &view, Instant::now(), &mut NoDraw, &mut out)
            .expect("the view answers");
        out
    }

    /// The block as an announce carrying its first `carried` transactions.
    fn body(&self, carried: usize) -> BlockBody {
        BlockBody {
            block: self.block.clone(),
            txs: self.txs[..carried].to_vec(),
            bundle_references: Vec::new(),
            bundle_bodies: Vec::new(),
        }
    }

    /// Session 1 announces the block with its first `carried`
    /// transactions, and its proof lands: what that emitted.
    fn announce(&mut self, carried: usize) -> Vec<Command<u8>> {
        let out = self.drive(Event::Announce {
            session: 1,
            body: self.body(carried),
        });
        let (job, item) = out
            .iter()
            .find_map(|command| match command {
                Command::Prove {
                    job,
                    class: HashClass::Unsolicited,
                    items,
                    ..
                } => items.first().map(|item| (*job, item.clone())),
                _ => None,
            })
            .expect("the announce is proven");
        let pow = PowBlob::read(&item.pow).expect("preimage");
        let formed = form_header(
            &pow,
            &item.rule_set,
            &self.substrate,
            item.seed,
            item.target,
            item.attempt,
        )
        .expect("the mock answers")
        .expect("the header forms");
        self.drive(Event::Proven {
            job,
            results: vec![Proved::Formed(Box::new(formed))],
        })
    }
}

fn asked(out: &[Command<u8>]) -> Vec<Vec<u64>> {
    out.iter()
        .filter_map(|command| match command {
            Command::RequestMissingTxs {
                session: 1,
                indices,
                ..
            } => Some(indices.clone()),
            _ => None,
        })
        .collect()
}

fn offered(out: &[Command<u8>]) -> Vec<BlockHash> {
    out.iter()
        .flat_map(|command| match command {
            Command::Offer { arrivals } => arrivals
                .iter()
                .map(|arrival| arrival.header.hash())
                .collect(),
            _ => Vec::new(),
        })
        .collect()
}

fn closes(out: &[Command<u8>]) -> Vec<&CloseCause> {
    out.iter()
        .filter_map(|command| match command {
            Command::Close { cause, .. } => Some(cause),
            _ => None,
        })
        .collect()
}

/// The announce carries the first of three transactions. The 2009 names
/// the other two; the reply carries those two alone; the three together
/// bind, and the block is offered. Nothing more is asked.
///
/// Red edit: in `on_missing_txs`, bind the reply's transactions in place
/// of the merged body — two of three do not bind, and an honest sender is
/// closed. Until 2026-12-22 the reply was read as a fresh announce and
/// asked about again from its own count, without end.
#[test]
fn a_partial_announce_is_completed_by_one_reply() {
    let mut world = World::new();
    let out = world.announce(1);
    assert_eq!(asked(&out), vec![vec![1, 2]], "{out:?}");
    assert!(offered(&out).is_empty(), "a short block is not offered");
    let out = world.drive(Event::MissingTxs {
        session: 1,
        block: world.hash,
        txs: world.txs[1..].to_vec(),
    });
    assert!(
        asked(&out).is_empty(),
        "a reply is not asked about: {out:?}"
    );
    assert!(closes(&out).is_empty(), "{out:?}");
    let out = world.drive(Event::Room { seats: 4 });
    assert_eq!(
        offered(&out),
        vec![world.hash],
        "the whole block is offered"
    );
    assert!(asked(&out).is_empty(), "{out:?}");
}

/// A reply that leaves the announce short does not bind: its sender is
/// closed, and nothing is asked again. Red edit: in `on_missing_txs`, ask
/// for what is still missing — a peer that answers each round short keeps
/// this node asking for as long as it likes.
#[test]
fn a_reply_that_leaves_the_announce_short_closes_and_asks_nothing() {
    let mut world = World::new();
    let out = world.announce(0);
    assert_eq!(asked(&out), vec![vec![0, 1, 2]], "{out:?}");
    let out = world.drive(Event::MissingTxs {
        session: 1,
        block: world.hash,
        txs: world.txs[..1].to_vec(),
    });
    assert!(asked(&out).is_empty(), "{out:?}");
    assert!(
        matches!(closes(&out).as_slice(), [CloseCause::Bind(_)]),
        "{out:?}"
    );
    assert!(offered(&out).is_empty());
}

/// The same short announce again, while its 2009 is out, asks nothing: one
/// (session, block) has one 2009. Red edit: drop the `short` check in
/// `ask_missing`.
#[test]
fn a_short_announce_repeated_while_its_request_is_out_asks_once() {
    let mut world = World::new();
    assert_eq!(asked(&world.announce(1)).len(), 1);
    let out = world.drive(Event::Announce {
        session: 1,
        body: world.body(1),
    });
    assert!(asked(&out).is_empty(), "{out:?}");
    assert!(closes(&out).is_empty(), "{out:?}");
}

/// The session's table had no room for the 2009, so the owner did not
/// send it. The announce is dropped, not refused: nobody is closed, a
/// reply that comes anyway changes nothing, and the body planner asks for
/// the block in a 2013 like any body this node does not hold.
#[test]
fn a_2009_the_owner_did_not_send_drops_the_announce_and_a_2013_fetches_the_block() {
    let mut world = World::new();
    assert_eq!(asked(&world.announce(1)).len(), 1);
    let out = world.drive(Event::MissingTxsUnasked {
        session: 1,
        block: world.hash,
    });
    assert!(closes(&out).is_empty(), "{out:?}");
    // Red edit: in `on_missing_txs_unasked`, keep the announce. The
    // session then holds an announce for a request nobody sent, and its
    // next short copy of the block asks nothing.
    assert!(
        world.sync.peers.get(&1).expect("open").short.is_empty(),
        "no 2009 is out, so no announce is kept for one"
    );
    let spans = |out: &[Command<u8>], hash: BlockHash| {
        out.iter().any(|command| {
            matches!(command, Command::RequestBodies { request, .. }
                if request.hashes.contains(hash.as_bytes()))
        })
    };
    let hash = world.hash;
    let planned = world.drive(Event::Room { seats: 4 });
    assert!(
        spans(&planned, hash),
        "the block is fetched by a 2013: {planned:?}"
    );
    let out = world.drive(Event::MissingTxs {
        session: 1,
        block: world.hash,
        txs: world.txs[1..].to_vec(),
    });
    assert!(offered(&out).is_empty(), "nothing was asked: {out:?}");
    assert!(closes(&out).is_empty(), "{out:?}");
}
