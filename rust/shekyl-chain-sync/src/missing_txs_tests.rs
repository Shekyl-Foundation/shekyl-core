// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! An announced block is filled from the bodies the pool shows, and one
//! announcer is asked for the rest (`runs::fill`, PR2-Q4). The entry's
//! assembly is the one resolver: the model offers what the announce
//! carried, and asks a 2009 only for the indices the entry answers missing.
//! The reply is bound index by index, merged and offered again; it is
//! never asked about in turn. One 2009 is out for a block at a time, and a
//! session that closes, goes silent or cannot be asked is passed over for
//! the next announcer, unclosed.

#![cfg(test)]

use std::time::{Duration, Instant};

use shekyl_chain_rules::harness::fixture::{candidate_on, chain_of, listed_on, point_at};
use shekyl_chain_rules::harness::MockSubstrate;
use shekyl_chain_rules::{form_header, AtHeight, HeaderRecord, HeaderView, RuleSet, Trust};
use shekyl_difficulty::CumulativeDifficulty;
use shekyl_draw_rng::RelayRng;
use shekyl_types::{BlockHash, BlockHeight, ChainCount, Timestamp};
use shekyl_wire::{BlockBody, PowBlob, TxBody};

use crate::model::{Event, HashClass, Outcome, Proved, Sync};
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
        self.claim_as(1, count, work, top)
    }

    /// `session` claims `count` blocks of `work`, topped by `top`.
    fn claim_as(
        &mut self,
        session: u8,
        count: u64,
        work: u128,
        top: BlockHash,
    ) -> Vec<Command<u8>> {
        let view = Prefix(&self.records);
        let mut out = Vec::new();
        self.sync
            .step_claim(
                session,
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

    /// A second session at main's tip.
    fn open(&mut self, session: u8) {
        self.drive(Event::SessionOpened {
            session,
            transit: Duration::from_secs(1),
        });
        let tip = self.records.last().expect("eight records").clone();
        self.claim_as(session, 8, tip.cumulative_difficulty.to_raw(), tip.hash);
    }

    /// Session 1 announces the block with its first `carried`
    /// transactions, and its proof lands: what that emitted.
    fn announce(&mut self, carried: usize) -> Vec<Command<u8>> {
        self.announce_as(1, self.body(carried))
    }

    /// `session` announces `body`, and its proof lands: what that emitted.
    /// A header already in `T` is not proven again.
    fn announce_as(&mut self, session: u8, body: BlockBody) -> Vec<Command<u8>> {
        let out = self.drive(Event::Announce { session, body });
        let Some((job, item)) = out.iter().find_map(|command| match command {
            Command::Prove {
                job,
                class: HashClass::Unsolicited,
                items,
                ..
            } => items.first().map(|item| (*job, item.clone())),
            _ => None,
        }) else {
            assert!(
                self.sync.tree.contains(self.hash),
                "the announce is proven: {out:?}"
            );
            return out;
        };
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

    /// The block's arrival in `out`, by tag, with the transactions it
    /// carries.
    fn offer_in(&self, out: &[Command<u8>]) -> Option<(u64, Vec<Vec<u8>>)> {
        out.iter().find_map(|command| match command {
            Command::Offer { arrivals } => arrivals
                .iter()
                .find(|arrival| arrival.header.hash() == self.hash)
                .map(|arrival| (arrival.tag, arrival.body.txs.clone())),
            _ => None,
        })
    }

    /// Room at the entry: the arrival it offers.
    fn offer(&mut self) -> (u64, Vec<Vec<u8>>) {
        let out = self.drive(Event::Room { seats: 4 });
        self.offer_in(&out)
            .unwrap_or_else(|| panic!("the block is offered: {out:?}"))
    }

    /// The entry's answer to the arrival `tag`.
    fn entry(&mut self, tag: u64, outcome: Outcome) -> Vec<Command<u8>> {
        self.drive(Event::Entry { tag, outcome })
    }

    /// The block announced empty by session 1, offered, and found short of
    /// `missing` by the entry: what that answer emitted.
    fn found_short(&mut self, missing: Vec<u64>) -> Vec<Command<u8>> {
        let out = self.announce(0);
        assert!(asked_any(&out).is_empty(), "{out:?}");
        let (tag, _) = self.offer();
        self.entry(tag, Outcome::MissingBodies { indices: missing })
    }

    fn whole(&self, index: usize) -> Vec<u8> {
        match &self.txs[index] {
            TxBody::Full(bytes) => bytes.clone(),
            TxBody::Skeleton(_) => panic!("the fixture is whole"),
        }
    }
}

/// The 2009s in `out` to session 1.
fn asked(out: &[Command<u8>]) -> Vec<Vec<u64>> {
    asked_any(out)
        .into_iter()
        .filter(|(session, _, _)| *session == 1)
        .map(|(_, indices, _)| indices)
        .collect()
}

/// Every 2009 in `out`: its session, indices and deadline id.
fn asked_any(out: &[Command<u8>]) -> Vec<(u8, Vec<u64>, u64)> {
    out.iter()
        .filter_map(|command| match command {
            Command::RequestMissingTxs {
                session,
                indices,
                id,
                ..
            } => Some((*session, indices.clone(), *id)),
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

fn closes(out: &[Command<u8>]) -> Vec<(u8, &CloseCause)> {
    out.iter()
        .filter_map(|command| match command {
            Command::Close { session, cause } => Some((*session, cause)),
            _ => None,
        })
        .collect()
}

fn fetched(out: &[Command<u8>], hash: BlockHash) -> bool {
    out.iter().any(|command| {
        matches!(command, Command::RequestBodies { request, .. }
            if request.hashes.contains(hash.as_bytes()))
    })
}

/// An announce that carries none of its transactions is offered to the
/// entry as it is, and nothing is asked: when the pool shows every body,
/// the entry connects the block and no 2009 is ever sent.
///
/// Red edit: in `finish_announced`, ask the announcer for every index
/// from what it carried to what its block lists before offering, as dev
/// did until PR2-Q4. The announce emits a 2009 for all three.
#[test]
fn an_announce_is_offered_before_anything_is_asked() {
    let mut world = World::new();
    let out = world.announce(0);
    assert!(asked_any(&out).is_empty(), "{out:?}");
    let (tag, carried) = world.offer();
    assert!(carried.is_empty(), "the announce carried nothing");
    let out = world.entry(
        tag,
        Outcome::Connected {
            height: BlockHeight::from_raw(8),
        },
    );
    assert!(asked_any(&out).is_empty(), "{out:?}");
    assert!(closes(&out).is_empty(), "{out:?}");
    assert!(world.sync.fills.is_empty(), "the fill ends at the connect");
}

/// The entry found one listed transaction missing, and exactly that index
/// is asked. The reply is merged and the block offered again with it.
///
/// Red edit: in `plan_fills`, ask for every listed index from what the
/// announce carried. The 2009 names all three.
#[test]
fn exactly_the_index_the_entry_found_missing_is_asked() {
    let mut world = World::new();
    let out = world.found_short(vec![1]);
    assert_eq!(asked(&out), vec![vec![1]], "{out:?}");
    let out = world.drive(Event::MissingTxs {
        session: 1,
        block: world.hash,
        txs: vec![world.txs[1].clone()],
    });
    assert!(asked_any(&out).is_empty(), "a reply is not asked about");
    assert!(closes(&out).is_empty(), "{out:?}");
    let (_, carried) = world.offer_in(&out).expect("offered again at once");
    assert_eq!(
        carried,
        vec![world.whole(1)],
        "the supplied body rides the offer; the entry fills the rest"
    );
}

/// A block being filled is not the body planner's: while its 2009 is out,
/// and while the merged body is offered, no 2013 fetches it again. Dev
/// fetched every announced block a second time this way, right after the
/// 2009's answer, from the same peer.
///
/// Red edit: leave `fills` out of `body_accounted`. The planner fetches
/// the block while its 2009 is out.
#[test]
fn a_block_being_filled_is_not_fetched_by_a_2013() {
    let mut world = World::new();
    let hash = world.hash;
    let out = world.found_short(vec![1]);
    assert_eq!(asked(&out), vec![vec![1]], "{out:?}");
    assert!(!fetched(&out, hash), "{out:?}");
    let planned = world.drive(Event::Room { seats: 4 });
    assert!(!fetched(&planned, hash), "the 2009 is out: {planned:?}");
    let replied = world.drive(Event::MissingTxs {
        session: 1,
        block: hash,
        txs: world.txs[1..2].to_vec(),
    });
    assert!(!fetched(&replied, hash), "{replied:?}");
    assert!(
        world.offer_in(&replied).is_some(),
        "offered again: {replied:?}"
    );
    let planned = world.drive(Event::Room { seats: 4 });
    assert!(!fetched(&planned, hash), "the body is offered: {planned:?}");
}

/// A second session announces the block while the first's 2009 is out,
/// and a third while the block is at the entry: one 2009 in all.
///
/// Red edit: in `announced_again`, bind the announce whenever no body is
/// accounted, without looking for a fill, and leave `fills` out of
/// `body_accounted`. Session 2's announce is bound and offered again.
#[test]
fn announcers_while_a_request_is_out_send_one_2009() {
    let mut world = World::new();
    world.open(2);
    world.open(3);
    let out = world.announce(0);
    assert!(asked_any(&out).is_empty());
    // Session 3 announces while the block is at the entry.
    let body = world.body(0);
    let out = world.announce_as(3, body);
    assert!(asked_any(&out).is_empty(), "{out:?}");
    assert!(offered(&out).is_empty(), "{out:?}");
    let (tag, _) = world.offer();
    let out = world.entry(tag, Outcome::MissingBodies { indices: vec![2] });
    assert_eq!(asked_any(&out).len(), 1, "{out:?}");
    let body = world.body(0);
    let out = world.announce_as(2, body);
    assert!(asked_any(&out).is_empty(), "{out:?}");
    assert!(offered(&out).is_empty(), "{out:?}");
    let announcers = &world
        .sync
        .fills
        .get(&world.hash)
        .expect("a fill")
        .announcers;
    assert_eq!(announcers, &vec![1, 3, 2], "kept, oldest first");
}

/// The asked session goes silent: at its 2009's deadline the next
/// announcer is asked for the same indices, nobody is closed, and its
/// reply is what the block is offered with. A late reply from the first
/// changes nothing.
///
/// Red edit: in `on_deadline`, leave out the `fill_deadline` call. The
/// fill waits on the silent session and asks nobody else.
#[test]
fn a_silent_asked_session_is_passed_over_for_the_next_announcer() {
    let mut world = World::new();
    world.open(2);
    let out = world.found_short(vec![0, 2]);
    let first = asked_any(&out);
    let [(1, indices, id)] = first.as_slice() else {
        panic!("session 1 alone is asked: {out:?}");
    };
    let (indices, id) = (indices.clone(), *id);
    let body = world.body(0);
    world.announce_as(2, body);
    let out = world.drive(Event::Deadline {
        session: 1,
        request: id,
    });
    assert!(closes(&out).is_empty(), "a deadline closes nobody: {out:?}");
    let next = asked_any(&out);
    assert_eq!(next.len(), 1, "{out:?}");
    assert_eq!((next[0].0, &next[0].1), (2, &indices));
    let late = world.drive(Event::MissingTxs {
        session: 1,
        block: world.hash,
        txs: vec![world.txs[0].clone(), world.txs[2].clone()],
    });
    assert!(
        offered(&late).is_empty() && closes(&late).is_empty(),
        "{late:?}"
    );
    let out = world.drive(Event::MissingTxs {
        session: 2,
        block: world.hash,
        txs: vec![world.txs[0].clone(), world.txs[2].clone()],
    });
    let (_, carried) = world.offer_in(&out).expect("offered again at once");
    assert_eq!(carried, vec![world.whole(0), world.whole(2)]);
}

/// The asked session closes: the next announcer is asked.
///
/// Red edit: in `release_session`, leave out `fills_without`. The fill
/// waits on a session that is gone.
#[test]
fn a_closed_asked_session_is_passed_over_for_the_next_announcer() {
    let mut world = World::new();
    world.open(2);
    world.found_short(vec![1]);
    let body = world.body(0);
    world.announce_as(2, body);
    let out = world.drive(Event::SessionClosed { session: 1 });
    let next = asked_any(&out);
    assert_eq!(next.len(), 1, "{out:?}");
    assert_eq!((next[0].0, &next[0].1), (2, &vec![1]));
}

/// A reply whose transaction is not the one the block lists at the index
/// asked closes its sender, as a body that does not match its header does,
/// and the next announcer is asked. The header stays.
///
/// Red edit: in `on_missing_txs`, merge the reply without `bind_supplied`.
/// The wrong transaction rides the offer and nobody is closed.
#[test]
fn a_reply_that_does_not_match_closes_its_sender_and_the_next_is_asked() {
    let mut world = World::new();
    world.open(2);
    world.found_short(vec![1]);
    let body = world.body(0);
    world.announce_as(2, body);
    let out = world.drive(Event::MissingTxs {
        session: 1,
        block: world.hash,
        txs: vec![world.txs[2].clone()],
    });
    assert!(
        matches!(closes(&out).as_slice(), [(1, CloseCause::Bind(_))]),
        "{out:?}"
    );
    assert!(offered(&out).is_empty(), "{out:?}");
    let next = asked_any(&out);
    assert_eq!(next.len(), 1, "{out:?}");
    assert_eq!((next[0].0, &next[0].1), (2, &vec![1]));
    assert!(world.sync.tree.contains(world.hash), "the header stays");
}

/// A reply short of the indices asked closes its sender the same way.
///
/// Red edit: in `G2::listed_at`, leave out the count check. The short
/// reply binds, nobody is closed, and the block is offered again.
#[test]
fn a_reply_short_of_the_indices_asked_closes_its_sender() {
    let mut world = World::new();
    world.found_short(vec![0, 1]);
    let out = world.drive(Event::MissingTxs {
        session: 1,
        block: world.hash,
        txs: vec![world.txs[0].clone()],
    });
    assert!(
        matches!(closes(&out).as_slice(), [(1, CloseCause::Bind(_))]),
        "{out:?}"
    );
}

/// An announce whose carried transaction is not the one its block lists
/// there is refused as today: the sender is closed, nothing is offered,
/// and the header stays.
///
/// Red edit: in `finish_announced`, leave out `bind_announced`. The body
/// reaches the entry, whose assembly appends the unlisted transaction and
/// refuses the block, marking a valid header invalid.
#[test]
fn an_announce_carrying_a_transaction_its_block_does_not_list_there_is_refused() {
    let mut world = World::new();
    let mut body = world.body(0);
    body.txs = vec![world.txs[1].clone()];
    let out = world.announce_as(1, body);
    assert!(
        matches!(closes(&out).as_slice(), [(1, CloseCause::Bind(_))]),
        "{out:?}"
    );
    assert!(world.sync.fills.is_empty());
    let out = world.drive(Event::Room { seats: 4 });
    assert!(offered(&out).is_empty(), "{out:?}");
    assert!(world.sync.tree.contains(world.hash), "the header stays");
}

/// The owner had no room to send the 2009 and nobody else announced: the
/// fill ends, nobody is closed, a reply that comes anyway changes nothing,
/// and the body planner fetches the block in a 2013.
///
/// Red edit: in `on_missing_txs_unasked`, keep the session. The fill waits
/// for a reply nobody asked for, and the block is never fetched.
#[test]
fn a_2009_the_owner_did_not_send_with_no_other_announcer_leaves_the_block_to_a_2013() {
    let mut world = World::new();
    assert_eq!(asked(&world.found_short(vec![1])).len(), 1);
    let out = world.drive(Event::MissingTxsUnasked {
        session: 1,
        block: world.hash,
    });
    assert!(closes(&out).is_empty(), "{out:?}");
    assert!(world.sync.fills.is_empty(), "nobody is left to ask");
    let hash = world.hash;
    let planned = world.drive(Event::Room { seats: 4 });
    assert!(
        fetched(&out, hash) || fetched(&planned, hash),
        "a 2013 fetches it: {out:?} {planned:?}"
    );
    let out = world.drive(Event::MissingTxs {
        session: 1,
        block: world.hash,
        txs: world.txs[1..2].to_vec(),
    });
    assert!(offered(&out).is_empty(), "nothing was asked: {out:?}");
    assert!(closes(&out).is_empty(), "{out:?}");
}

/// The entry finds the block short a third time: the pool is churning
/// under it, and the body planner fetches it whole.
///
/// Red edit: raise `MAX_ROUNDS` past three. A third 2009 is sent.
#[test]
fn a_block_found_short_three_times_is_left_to_a_2013() {
    let mut world = World::new();
    world.found_short(vec![0]);
    for index in [1usize, 2] {
        let replied = world.drive(Event::MissingTxs {
            session: 1,
            block: world.hash,
            txs: vec![world.txs[index - 1].clone()],
        });
        let (tag, _) = world.offer_in(&replied).expect("offered again at once");
        let out = world.entry(
            tag,
            Outcome::MissingBodies {
                indices: vec![u64::try_from(index).expect("small")],
            },
        );
        if index == 1 {
            assert_eq!(asked(&out), vec![vec![1]], "a second round: {out:?}");
        } else {
            assert!(asked_any(&out).is_empty(), "no third 2009: {out:?}");
            assert!(world.sync.fills.is_empty());
        }
    }
}
