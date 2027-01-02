// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! An announced block is filled from the bodies the pool shows, and one
//! announcer is asked for the rest (`runs::fill`, PR2-Q4). The entry's
//! assembly is the one resolver: the model offers what the announce
//! carried, and asks a 2009 only for the indices the entry answers missing.
//! The reply is bound index by index, merged and offered again; it is
//! never asked about in turn. One 2009 goes out first; another announcer
//! is asked as well each [`ASK_ANOTHER_AFTER`] it goes unanswered, up to
//! three, one place kept for an outbound session. A session that closes,
//! passes its 2009's deadline or cannot be asked is passed over, unclosed.
//! A fill whose body the entry's side drops is offered again under the
//! next announcer, or ends and leaves the block to the body planner.
//!
//! The model checks after every step that each fill has a 2009 out or its
//! body on the entry's side (`check_fills`).

#![cfg(test)]

use std::time::{Duration, Instant};

use shekyl_chain_rules::harness::fixture::{candidate_on, chain_of, listed_on, point_at};
use shekyl_chain_rules::harness::MockSubstrate;
use shekyl_chain_rules::{form_header, AtHeight, HeaderRecord, HeaderView, RuleSet, Trust};
use shekyl_difficulty::CumulativeDifficulty;
use shekyl_draw_rng::RelayRng;
use shekyl_types::{BlockHash, BlockHeight, ChainCount, Timestamp};
use shekyl_wire::{BlockBody, PowBlob, SkeletonTx, Transaction, TxBody};

use crate::model::{Event, HashClass, Outcome, Proved, Sync};
use crate::proof::{fixed, serialized};
use crate::runs::fill::{ASKED_MOST, ASK_ANOTHER_AFTER};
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
    /// The model's clock: tests move it with [`World::advance`].
    now: Instant,
}

impl World {
    /// Session 1 dialed by this node.
    fn new() -> Self {
        Self::with_first(crate::Direction::Outbound)
    }

    /// Session 1 opened in `direction`.
    fn with_first(direction: crate::Direction) -> Self {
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
            now: Instant::now(),
        };
        let view = Prefix(&world.records);
        let tip = view.tip().expect("answers").expect("a tip");
        world.drive(Event::Tip { tip });
        world.drive(Event::SessionOpened {
            session: 1,
            transit: Duration::from_secs(1),
            direction,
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
                self.now,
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
            .step(event, &view, self.now, &mut NoDraw, &mut out)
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

    /// Move the model's clock on by `by`, and let it plan: what that
    /// emitted. The step is a deadline nothing armed.
    fn advance(&mut self, by: Duration) -> Vec<Command<u8>> {
        self.now += by;
        self.drive(Event::Deadline {
            session: 1,
            request: u64::MAX,
        })
    }

    /// The block's arrival in `out`: its tag and the session it is under.
    fn offered_under(&self, out: &[Command<u8>]) -> Option<(u64, u8)> {
        out.iter().find_map(|command| match command {
            Command::Offer { arrivals } => arrivals
                .iter()
                .find(|arrival| arrival.header.hash() == self.hash)
                .map(|arrival| (arrival.tag, arrival.session)),
            _ => None,
        })
    }

    /// The block announced empty by session 1 and then by each of
    /// `others`, offered, and found short of `missing`: what the entry's
    /// answer emitted.
    fn announced_by_all_and_short(&mut self, others: &[u8], missing: Vec<u64>) -> Vec<Command<u8>> {
        self.announce(0);
        for &session in others {
            let body = self.body(0);
            self.announce_as(session, body);
        }
        let (tag, _) = self.offer();
        self.entry(tag, Outcome::MissingBodies { indices: missing })
    }

    /// A second session at main's tip, dialed by this node.
    fn open(&mut self, session: u8) {
        self.open_as(session, crate::Direction::Outbound);
    }

    /// A second session at main's tip, opened in `direction`.
    fn open_as(&mut self, session: u8, direction: crate::Direction) {
        self.drive(Event::SessionOpened {
            session,
            transit: Duration::from_secs(1),
            direction,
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

    /// The block's only announcer has been silent for [`ASK_ANOTHER_AFTER`],
    /// and session 2's claim names the block. The id of the 2013 to
    /// session 2.
    fn fetched_from_the_holder(&mut self) -> u64 {
        let hash = self.hash;
        let out = self.found_short(vec![1]);
        assert_eq!(asked(&out), vec![vec![1]], "{out:?}");
        self.open(2);
        let tip = self.records.last().expect("eight records").clone();
        self.claim_as(
            2,
            9,
            tip.cumulative_difficulty.to_raw().saturating_add(64),
            hash,
        );
        self.drive(Event::Room { seats: 4 });
        self.advance(
            ASK_ANOTHER_AFTER
                .checked_sub(Duration::from_secs(1))
                .expect("over a second"),
        );
        let mut out = self.advance(Duration::from_secs(1));
        out.extend(self.drive(Event::Room { seats: 4 }));
        out.iter()
            .find_map(|command| match command {
                Command::RequestBodies {
                    session: 2,
                    id,
                    request,
                    ..
                } if request.hashes.as_slice() == [*hash.as_bytes()] => Some(*id),
                _ => None,
            })
            .unwrap_or_else(|| panic!("one 2013 to the session that holds the block: {out:?}"))
    }

    /// `session`'s answer to body request `id`, carrying `body`.
    fn answer_bodies(&mut self, session: u8, request: u64, body: BlockBody) -> Vec<Command<u8>> {
        use shekyl_levin::PortableMap as _;
        let bytes = shekyl_levin::ResponseBodies {
            bodies: vec![body],
            deferred: Vec::new(),
            missed_ids: Vec::new(),
        }
        .store()
        .expect("the response encodes");
        self.drive(Event::Bodies {
            session,
            request,
            bytes,
        })
    }

    /// The block with each listed transaction carried as a skeleton. It
    /// binds to the header and [`OfferedBody::from_full`] refuses it.
    fn skeleton_body(&self) -> BlockBody {
        let txs = self
            .txs
            .iter()
            .map(|tx| {
                let TxBody::Full(bytes) = tx else {
                    panic!("the fixture is whole");
                };
                let parsed = Transaction::from_bytes(bytes).expect("the transaction parses");
                let segments = parsed.write_segments().expect("the transaction splits");
                let archival_len = segments.archival_len();
                TxBody::Skeleton(SkeletonTx {
                    unprunable: segments.pruned,
                    prunable_hash: parsed.prunable_hash(),
                    pqc_auth_hash: parsed.pqc_auth_hash(),
                    archival_len,
                })
            })
            .collect();
        BlockBody {
            block: self.block.clone(),
            txs,
            bundle_references: Vec::new(),
            bundle_bodies: Vec::new(),
        }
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

/// **A block whose missing transactions are being fetched is not a
/// stall.** The entry found the announced block short and its 2009 is
/// out: the node is `Arriving` (the block is its tip's next), and the
/// fetch moves toward it, so `stalled()` is false. On a measuring node
/// the CS-5 F5 warning fired this way about two seconds a block, while
/// the 2009's reply was on the wire (the Cover lane, BA-T58, 2026-12-31).
///
/// Red edit: leave the fills' 2009s out of `stalled`.
#[test]
fn a_block_whose_missing_transactions_are_asked_is_not_a_stall() {
    let mut world = World::new();
    let out = world.found_short(vec![1]);
    assert_eq!(asked(&out), vec![vec![1]], "{out:?}");
    assert_eq!(world.sync.state(), crate::SyncState::Arriving);
    assert!(!world.sync.stalled(), "a 2009 in flight read as a stall");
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
/// and a third while the block is at the entry: one 2009 in all, before
/// [`ASK_ANOTHER_AFTER`] has passed.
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

/// A 2009 that reaches its deadline before another announcer was asked
/// ends: its session is passed over, nobody is closed, the next announcer
/// is asked for the same indices, and its reply is what the block is
/// offered with. A late reply from the first changes nothing.
///
/// Red edit: in `on_deadline`, leave out the `fill_deadline` call. The
/// fill waits on the silent session and asks nobody else.
#[test]
fn a_2009_past_its_deadline_passes_its_session_over_unclosed() {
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

fn armed_fill(out: &[Command<u8>]) -> Option<Instant> {
    out.iter().find_map(|command| match command {
        Command::ArmFill { deadline, .. } => Some(*deadline),
        _ => None,
    })
}

/// The ordinary case: three announcers, and the first answers within
/// [`ASK_ANOTHER_AFTER`]. Exactly one 2009 goes out, and none after.
///
/// Red edit: set `ASK_ANOTHER_AFTER` to zero. A second 2009 goes out at
/// the next step.
#[test]
fn exactly_one_2009_goes_out_in_the_ordinary_case() {
    let mut world = World::new();
    world.open(2);
    world.open(3);
    let mut sent = asked_any(&world.announced_by_all_and_short(&[2, 3], vec![1]));
    sent.extend(asked_any(&world.advance(ASK_ANOTHER_AFTER / 2)));
    let out = world.drive(Event::MissingTxs {
        session: 1,
        block: world.hash,
        txs: vec![world.txs[1].clone()],
    });
    assert!(world.offered_under(&out).is_some(), "{out:?}");
    sent.extend(asked_any(&out));
    sent.extend(asked_any(&world.advance(ASK_ANOTHER_AFTER * 3)));
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].0, 1);
}

/// The first announcer asked goes silent: the second is asked at
/// [`ASK_ANOTHER_AFTER`], not at the first's deadline, and the wake for
/// it is armed when the first is asked. Slowness closes nobody.
///
/// Red edit: in `ask_for`, ask nothing for a fill already asked. The
/// second announcer is asked only at the first's deadline.
#[test]
fn a_silent_first_announcer_has_the_next_asked_after_ten_seconds() {
    let mut world = World::new();
    world.open(2);
    let out = world.announced_by_all_and_short(&[2], vec![1]);
    let first = asked_any(&out);
    assert!(matches!(first.as_slice(), [(1, _, _)]), "{out:?}");
    assert_eq!(armed_fill(&out), Some(world.now + ASK_ANOTHER_AFTER));
    let out = world.advance(
        ASK_ANOTHER_AFTER
            .checked_sub(Duration::from_secs(1))
            .expect("over a second"),
    );
    assert!(asked_any(&out).is_empty(), "not yet: {out:?}");
    let out = world.advance(Duration::from_secs(1));
    let next = asked_any(&out);
    assert_eq!(next.len(), 1, "{out:?}");
    assert_eq!((next[0].0, &next[0].1), (2, &vec![1]));
    assert!(closes(&out).is_empty(), "{out:?}");
    let out = world.drive(Event::MissingTxs {
        session: 2,
        block: world.hash,
        txs: vec![world.txs[1].clone()],
    });
    assert_eq!(
        world.offered_under(&out).map(|(_, session)| session),
        Some(2)
    );
    assert!(closes(&out).is_empty(), "{out:?}");
}

/// The block's only announcer goes silent on its 2009, and another
/// session's claim names the block as its tip, so that session holds it
/// (CS-F8). At [`ASK_ANOTHER_AFTER`] the block is fetched from that
/// session in a 2013, not at the 2009's deadline about 1,024 s on (#2140's
/// follow-up, Rick 2026-12-29: a silent announcer must not keep a block
/// from peers that would deliver it). That session is not asked a 2009,
/// which closes the asker when its peer does not hold the block
/// (`MissingTxsRefused::UnknownBlock`); nobody is closed; and its answer
/// is the copy offered.
///
/// Red edits, each run red:
/// - send no span for a widened fill (`holders` in `plan_bodies`): nothing
///   is fetched until the 2009's deadline;
/// - arm no wake for a fill with no announcer left to ask: the wake that
///   widens the reach is not armed when the 2009 goes out;
/// - in `RequestKind::Holder`, skip nobody: the 2013 goes to the silent
///   announcer.
#[test]
fn a_silent_lone_announcer_leaves_the_block_to_a_session_that_holds_it() {
    let mut world = World::new();
    let hash = world.hash;
    let out = world.found_short(vec![1]);
    assert_eq!(asked(&out), vec![vec![1]], "{out:?}");
    assert_eq!(
        armed_fill(&out),
        Some(world.now + ASK_ANOTHER_AFTER),
        "the wake that widens the reach: {out:?}"
    );
    world.open(2);
    let tip = world.records.last().expect("eight records").clone();
    let mut out = world.claim_as(
        2,
        9,
        tip.cumulative_difficulty.to_raw().saturating_add(64),
        hash,
    );
    out.extend(world.drive(Event::Room { seats: 4 }));
    assert!(!fetched(&out, hash), "the 2009 is young: {out:?}");
    let mut out = world.advance(
        ASK_ANOTHER_AFTER
            .checked_sub(Duration::from_secs(1))
            .expect("over a second"),
    );
    out.extend(world.drive(Event::Room { seats: 4 }));
    assert!(!fetched(&out, hash), "not yet: {out:?}");
    let mut out = world.advance(Duration::from_secs(1));
    out.extend(world.drive(Event::Room { seats: 4 }));
    let request = out
        .iter()
        .find_map(|command| match command {
            Command::RequestBodies {
                session: 2,
                id,
                request,
                ..
            } if request.hashes.as_slice() == [*hash.as_bytes()] => Some(*id),
            _ => None,
        })
        .unwrap_or_else(|| {
            panic!("one 2013, for this block, to the session that holds it: {out:?}")
        });
    assert!(
        asked_any(&out).is_empty(),
        "no 2009 to a session that did not announce: {out:?}"
    );
    assert!(closes(&out).is_empty(), "{out:?}");
    let bytes = {
        use shekyl_levin::PortableMap as _;
        shekyl_levin::ResponseBodies {
            bodies: vec![world.body(world.txs.len())],
            deferred: Vec::new(),
            missed_ids: Vec::new(),
        }
        .store()
        .expect("the response encodes")
    };
    let out = world.drive(Event::Bodies {
        session: 2,
        request,
        bytes,
    });
    assert!(closes(&out).is_empty(), "{out:?}");
    let offered_now = world.offered_under(&out);
    let offered_later = if offered_now.is_some() {
        None
    } else {
        let room = world.drive(Event::Room { seats: 4 });
        world.offered_under(&room)
    };
    assert_eq!(
        offered_now.or(offered_later).map(|(_, session)| session),
        Some(2),
        "the 2013's copy is offered: {out:?}"
    );
}

/// A holder answers the widened fill's 2013 with a skeleton. The skeleton
/// binds to the header and is not an offer, so the fill stays, and the
/// announcer's 2009 still fills the block.
///
/// Red edit: in `on_bodies`, end the fill before [`OfferedBody::from_full`]
/// accepts the copy. The 2009's reply offers nothing.
#[test]
fn a_skeleton_from_a_holder_leaves_the_fill_to_its_announcer() {
    let mut world = World::new();
    let hash = world.hash;
    let request = world.fetched_from_the_holder();
    let out = world.answer_bodies(2, request, world.skeleton_body());
    assert!(closes(&out).is_empty(), "{out:?}");
    assert!(
        offered(&out).is_empty(),
        "a skeleton is not an offer: {out:?}"
    );
    assert!(
        matches!(
            world.sync.fills.get(&hash).map(|fill| &fill.stage),
            Some(crate::runs::fill::Stage::Asked { .. })
        ),
        "the fill stays asked: {out:?}"
    );
    let out = world.drive(Event::MissingTxs {
        session: 1,
        block: hash,
        txs: vec![world.txs[1].clone()],
    });
    assert_eq!(
        world.offered_under(&out).map(|(_, session)| session),
        Some(1),
        "the 2009 still fills the block: {out:?}"
    );
    assert!(closes(&out).is_empty(), "{out:?}");
}

/// Inbound sessions announce first and go silent: two are asked, ten
/// seconds apart, and the third place stays empty for an outbound
/// session. One that announces later is asked at once.
///
/// Red edit: set `ASKED_INBOUND_MOST` to `ASKED_MOST`: the third inbound
/// announcer is asked at twenty seconds.
#[test]
fn two_silent_inbound_announcers_do_not_take_the_outbound_place() {
    let mut world = World::with_first(crate::Direction::Inbound);
    world.open_as(2, crate::Direction::Inbound);
    world.open_as(3, crate::Direction::Inbound);
    world.open_as(4, crate::Direction::Outbound);
    let mut sent = asked_any(&world.announced_by_all_and_short(&[2, 3], vec![1]));
    for _ in 0..4 {
        sent.extend(asked_any(&world.advance(ASK_ANOTHER_AFTER)));
    }
    let sessions: Vec<u8> = sent.iter().map(|(session, _, _)| *session).collect();
    assert_eq!(sessions, vec![1, 2], "two inbound places only");
    let body = world.body(0);
    let out = world.announce_as(4, body);
    let next = asked_any(&out);
    assert_eq!(next.len(), 1, "{out:?}");
    assert_eq!(next[0].0, 4, "the outbound place is its");
    assert_eq!(ASKED_MOST, 3);
}

/// Rick's case a (2026-12-31): three silent inbound announcers, and an
/// outbound session that holds the block and did not announce it. Two
/// inbound announcers are asked, ten seconds apart; the third waits for a
/// place that never frees. Twenty seconds in no 2009 can be sent, so the
/// reach widens, the block is fetched from the outbound session in a
/// 2013, and its whole copy is offered. No 2009 goes to the third
/// announcer or to the holder, and nobody is closed.
///
/// Red edit: in `ask_for`, set the reach to holders only once every
/// announcer left has a 2009 out. Full places then never widen: no
/// 2013 goes out and nothing is offered.
#[test]
fn full_places_widen_the_reach_to_a_holder_that_did_not_announce() {
    let mut world = World::with_first(crate::Direction::Inbound);
    let hash = world.hash;
    world.open_as(2, crate::Direction::Inbound);
    world.open_as(3, crate::Direction::Inbound);
    world.open_as(4, crate::Direction::Outbound);
    let tip = world.records.last().expect("eight records").clone();
    world.claim_as(
        4,
        9,
        tip.cumulative_difficulty.to_raw().saturating_add(64),
        hash,
    );
    let mut sent = asked_any(&world.announced_by_all_and_short(&[2, 3], vec![1]));
    let mut out = world.advance(ASK_ANOTHER_AFTER);
    out.extend(world.drive(Event::Room { seats: 4 }));
    sent.extend(asked_any(&out));
    assert!(!fetched(&out, hash), "the second 2009 is young: {out:?}");
    let mut out = world.advance(ASK_ANOTHER_AFTER);
    out.extend(world.drive(Event::Room { seats: 4 }));
    sent.extend(asked_any(&out));
    let sessions: Vec<u8> = sent.iter().map(|(session, _, _)| *session).collect();
    assert_eq!(
        sessions,
        vec![1, 2],
        "two inbound places, none to the holder"
    );
    let request = out
        .iter()
        .find_map(|command| match command {
            Command::RequestBodies {
                session: 4,
                id,
                request,
                ..
            } if request.hashes.as_slice() == [*hash.as_bytes()] => Some(*id),
            _ => None,
        })
        .unwrap_or_else(|| panic!("a 2013 to the holder at twenty seconds: {out:?}"));
    let out = world.answer_bodies(4, request, world.body(world.txs.len()));
    assert!(closes(&out).is_empty(), "{out:?}");
    let offered_now = world.offered_under(&out);
    let offered_later = if offered_now.is_some() {
        None
    } else {
        let room = world.drive(Event::Room { seats: 4 });
        world.offered_under(&room)
    };
    assert_eq!(
        offered_now.or(offered_later).map(|(_, session)| session),
        Some(4),
        "the holder's copy is offered: {out:?}"
    );
    assert!(world.sync.fills.is_empty(), "the kept copy ends the fill");
}

/// The first announcer answers after the second was asked: its reply
/// still fills the block, and the second's later reply is dropped without
/// fault.
///
/// Red edit: in `ask_for`, take this round's earlier 2009s out of the
/// record when another announcer is asked, as one-at-a-time did. The
/// first's reply is not recognised and the block is not offered.
#[test]
fn a_late_reply_from_a_peer_already_asked_still_fills_the_block() {
    let mut world = World::new();
    world.open(2);
    world.announced_by_all_and_short(&[2], vec![1]);
    let out = world.advance(ASK_ANOTHER_AFTER);
    assert_eq!(asked_any(&out).len(), 1, "{out:?}");
    world.advance(Duration::from_secs(2));
    let out = world.drive(Event::MissingTxs {
        session: 1,
        block: world.hash,
        txs: vec![world.txs[1].clone()],
    });
    assert_eq!(
        world.offered_under(&out).map(|(_, session)| session),
        Some(1)
    );
    assert!(closes(&out).is_empty(), "{out:?}");
    let out = world.drive(Event::MissingTxs {
        session: 2,
        block: world.hash,
        txs: vec![world.txs[1].clone()],
    });
    assert!(offered(&out).is_empty(), "{out:?}");
    assert!(closes(&out).is_empty(), "{out:?}");
}

/// The entry finds the block short again after the second announcer's
/// reply filled the first round, while the first's 2009 of that round is
/// still out. The first is not asked again: the second is. The first's
/// late reply closes nobody.
///
/// Red edit: in `next_to_ask`, leave out the check for a 2009 already out.
/// The second round asks session 1, the oldest announcer.
#[test]
fn a_session_with_a_2009_out_is_not_asked_again_and_its_late_reply_closes_nobody() {
    let mut world = World::new();
    world.open(2);
    world.announced_by_all_and_short(&[2], vec![1]);
    world.advance(ASK_ANOTHER_AFTER);
    let out = world.drive(Event::MissingTxs {
        session: 2,
        block: world.hash,
        txs: vec![world.txs[1].clone()],
    });
    let (tag, session) = world.offered_under(&out).expect("offered again");
    assert_eq!(session, 2);
    let out = world.entry(tag, Outcome::MissingBodies { indices: vec![2] });
    let next = asked_any(&out);
    assert_eq!(next.len(), 1, "{out:?}");
    assert_eq!((next[0].0, &next[0].1), (2, &vec![2]));
    let out = world.drive(Event::MissingTxs {
        session: 1,
        block: world.hash,
        txs: vec![world.txs[1].clone()],
    });
    assert!(
        closes(&out).is_empty() && offered(&out).is_empty(),
        "{out:?}"
    );
    let out = world.drive(Event::MissingTxs {
        session: 2,
        block: world.hash,
        txs: vec![world.txs[2].clone()],
    });
    assert_eq!(
        world.offered_under(&out).map(|(_, session)| session),
        Some(2)
    );
}

/// The announcer closes while its body is held for the entry's room: the
/// fill ends with nobody to offer under, and a second session that
/// announces and claims the block afterwards has it offered.
///
/// Red edit: in `Held::drop_session`, return no hashes. The fill outlives
/// its body, and the step's fill check fails at the close.
#[test]
fn an_announcer_that_closes_while_its_body_is_held_leaves_the_block_to_the_next() {
    let mut world = World::new();
    world.open(2);
    world.announce(0);
    assert!(world.sync.held.contains(world.hash), "no room yet: held");
    world.drive(Event::SessionClosed { session: 1 });
    assert!(world.sync.fills.is_empty(), "nobody left to offer under");
    let body = world.body(0);
    world.announce_as(2, body);
    let out = world.drive(Event::Room { seats: 4 });
    assert_eq!(
        world.offered_under(&out).map(|(_, session)| session),
        Some(2)
    );
}

/// The announcer closes while its body is with the entry: a second
/// session that announces the block afterwards has it offered again.
///
/// Red edit: in `Offered::drop_session`, return no hashes. The fill
/// outlives its body, and the step's fill check fails at the close.
#[test]
fn an_announcer_that_closes_while_its_body_is_with_the_entry_leaves_the_block_to_the_next() {
    let mut world = World::new();
    world.open(2);
    world.announce(0);
    let (first, _) = world.offer();
    world.drive(Event::SessionClosed { session: 1 });
    assert!(world.sync.fills.is_empty(), "nobody left to offer under");
    let body = world.body(0);
    let out = world.announce_as(2, body);
    let (tag, session) = world.offered_under(&out).expect("offered again");
    assert_eq!(session, 2);
    assert_ne!(tag, first);
}

/// The announcer closes while its body is with the entry, a second
/// announcer is kept, and the entry's answer arrives after the close: the
/// block is offered again under the second at the close, the late answer
/// names a tag no longer known and changes nothing, and the second is
/// asked once the entry finds the new offer short.
///
/// Red edit: in `offer_again`, end the fill instead of offering under the
/// next announcer. The block is not offered again at the close.
#[test]
fn the_entrys_answer_after_its_announcer_closed_changes_nothing_and_the_next_is_offered() {
    let mut world = World::new();
    world.open(2);
    world.announce(0);
    let body = world.body(0);
    world.announce_as(2, body);
    let (first, _) = world.offer();
    let out = world.drive(Event::SessionClosed { session: 1 });
    let (second, session) = world
        .offered_under(&out)
        .expect("offered again at the close");
    assert_eq!(session, 2);
    let out = world.entry(first, Outcome::MissingBodies { indices: vec![1] });
    assert!(
        asked_any(&out).is_empty() && closes(&out).is_empty(),
        "{out:?}"
    );
    let out = world.entry(second, Outcome::MissingBodies { indices: vec![1] });
    let next = asked_any(&out);
    assert_eq!(next.len(), 1, "{out:?}");
    assert_eq!((next[0].0, &next[0].1), (2, &vec![1]));
}

impl World {
    /// The block announced empty by session 1 and found short, the 2009
    /// unsent with nobody else to ask, and the block fetched from session
    /// 1 in a 2013 that goes unanswered: the 2013's id.
    fn fetched_from_a_silent_session(&mut self) -> u64 {
        assert_eq!(asked(&self.found_short(vec![1])).len(), 1);
        let hash = self.hash;
        let mut out = self.drive(Event::MissingTxsUnasked {
            session: 1,
            block: hash,
        });
        out.extend(self.drive(Event::Room { seats: 4 }));
        assert!(self.sync.fills.is_empty(), "the fill ended");
        out.iter()
            .find_map(|command| match command {
                Command::RequestBodies {
                    session: 1,
                    id,
                    request,
                    ..
                } if request.hashes.contains(hash.as_bytes()) => Some(*id),
                _ => None,
            })
            .unwrap_or_else(|| panic!("a 2013 to session 1: {out:?}"))
    }

    /// Session 2, opened after the 2013 went out, announces the block
    /// empty; the entry finds index 1 missing: the 2009's id, to session 2.
    fn announced_while_the_2013_is_out(&mut self) -> u64 {
        self.open(2);
        let body = self.body(0);
        let out = self.announce_as(2, body);
        let (tag, session) = match self.offered_under(&out) {
            Some(offered) => offered,
            None => {
                let room = self.drive(Event::Room { seats: 4 });
                self.offered_under(&room)
                    .unwrap_or_else(|| panic!("the announce is offered: {out:?} {room:?}"))
            }
        };
        assert_eq!(session, 2);
        let out = self.entry(tag, Outcome::MissingBodies { indices: vec![1] });
        let asked = asked_any(&out);
        assert_eq!(asked.len(), 1, "{out:?}");
        assert_eq!((asked[0].0, &asked[0].1), (2, &vec![1]));
        asked[0].2
    }

    /// Session 1's answer to the 2013 `request`: the whole block.
    fn answer_the_2013(&mut self, request: u64) -> Vec<Command<u8>> {
        use shekyl_levin::PortableMap as _;
        let bytes = shekyl_levin::ResponseBodies {
            bodies: vec![self.body(self.txs.len())],
            deferred: Vec::new(),
            missed_ids: Vec::new(),
        }
        .store()
        .expect("the response encodes");
        self.drive(Event::Bodies {
            session: 1,
            request,
            bytes,
        })
    }
}

/// The body planner has a 2013 out for the block to a session that stays
/// silent. Another session's announce is still bound and offered, and the
/// index the entry finds missing is asked of it in a 2009: a peer that
/// does not answer a 2013 cannot hold the block from being filled.
///
/// Red edit: in `announced_again`, skip a block `body_accounted` counts,
/// which counts a body span, in place of `body_taken`. Session 2's announce
/// is dropped: nothing is offered and nothing is asked.
#[test]
fn an_announce_while_a_2013_is_out_to_a_silent_session_is_filled() {
    let mut world = World::new();
    world.fetched_from_a_silent_session();
    world.announced_while_the_2013_is_out();
    assert!(world.sync.fills.contains_key(&world.hash));
}

/// Rick's case b (2026-12-31): the silent session's 2013 answer, a whole
/// copy, arrives while the block is being filled from another announcer,
/// the reach still its announcers. A whole body that binds wins whatever
/// the reach: the copy is kept and offered once, the fill ends, nobody is
/// closed, and nothing is fetched again. The 2009's late reply then
/// closes nobody and offers nothing.
///
/// Red edit: in `on_bodies`, drop a copy whose fill still reserves the
/// block to its announcers (dev before this rule). The copy is dropped,
/// nothing is offered, and the fill stays asked.
#[test]
fn a_whole_2013_copy_while_the_block_is_filled_is_kept_and_ends_the_fill() {
    let mut world = World::new();
    let hash = world.hash;
    let request = world.fetched_from_a_silent_session();
    world.announced_while_the_2013_is_out();
    assert!(
        world
            .sync
            .fills
            .get(&hash)
            .is_some_and(crate::runs::fill::Fill::reserves),
        "the reach is the announcers'"
    );
    let mut out = world.answer_the_2013(request);
    assert!(closes(&out).is_empty(), "{out:?}");
    if world.offered_under(&out).is_none() {
        out.extend(world.drive(Event::Room { seats: 4 }));
    }
    assert_eq!(
        world.offered_under(&out).map(|(_, session)| session),
        Some(1),
        "the 2013's copy is offered: {out:?}"
    );
    assert_eq!(offered(&out).len(), 1, "{out:?}");
    assert!(world.sync.fills.is_empty(), "the kept copy ends the fill");
    let mut out = world.drive(Event::MissingTxs {
        session: 2,
        block: hash,
        txs: vec![world.txs[1].clone()],
    });
    out.extend(world.advance(ASK_ANOTHER_AFTER));
    out.extend(world.drive(Event::Room { seats: 4 }));
    assert!(closes(&out).is_empty(), "{out:?}");
    assert!(offered(&out).is_empty(), "{out:?}");
    assert!(!fetched(&out, hash), "fetched again: {out:?}");
}

impl World {
    /// The block's child, listing the same transactions and carrying
    /// none, and its hash.
    fn child(&self) -> (BlockBody, BlockHash) {
        child_of(&self.block, self.hash)
    }
}

/// The child of the block `parent` (bytes) with hash `parent_hash`,
/// listing the same transactions and carrying none, and its hash.
fn child_of(parent: &[u8], parent_hash: BlockHash) -> (BlockBody, BlockHash) {
    let mut block = shekyl_wire::Block::from_bytes(parent).expect("the block parses");
    block.header.previous = parent_hash;
    block.header.timestamp = block.header.timestamp.saturating_add(120);
    let hash = PowBlob::read(&block.pow_blob())
        .expect("preimage")
        .identity();
    let body = BlockBody {
        block: serialized(&block),
        txs: Vec::new(),
        bundle_references: Vec::new(),
        bundle_bodies: Vec::new(),
    };
    (body, hash)
}

/// The session `out` asks for a span naming `hash`, and the span's hashes.
fn fetch_of(out: &[Command<u8>], hash: BlockHash) -> Option<(u8, Vec<[u8; 32]>)> {
    out.iter().find_map(|command| match command {
        Command::RequestBodies {
            session, request, ..
        } if request.hashes.contains(hash.as_bytes()) => Some((*session, request.hashes.clone())),
        _ => None,
    })
}

/// The block is put in `T` with no fill and no session covering it:
/// session 3's announce does not bind and closes it. Session 4 then
/// announces the block's child and closes, so the child's body is
/// withheld: no session holds it. The child's body and hash.
fn under_a_withheld_child(world: &mut World) -> (BlockBody, BlockHash) {
    world.open(3);
    world.open(4);
    let mut unbound = world.body(0);
    unbound.txs = vec![world.txs[1].clone()];
    let out = world.announce_as(3, unbound);
    assert!(
        matches!(closes(&out).as_slice(), [(3, CloseCause::Bind(_))]),
        "{out:?}"
    );
    assert!(world.sync.tree.contains(world.hash), "the block is in T");
    let (child, child_hash) = world.child();
    world.announce_as(4, child.clone());
    assert!(world.sync.tree.contains(child_hash), "the child is in T");
    world.drive(Event::SessionClosed { session: 4 });
    (child, child_hash)
}

/// Rick's rule 3 (2026-12-31): a short announce starts a fill only when
/// the block's parent is connected or its body is on the entry's side.
/// The block is being filled from session 1, its 2009 out; session 2
/// announces the block's child empty. The child is not filled, offered or
/// asked about: the body planner fetches it whole, from session 2, which
/// counts as a source for it.
///
/// Red edit: in `finish_announced`, start a fill for a short announce
/// whatever its parent (leave out the `parent_is_usable` check). The
/// child's fill starts and its announce is offered.
#[test]
fn a_short_announce_above_a_block_the_node_lacks_is_fetched_whole() {
    let mut world = World::new();
    let out = world.found_short(vec![1]);
    assert_eq!(asked(&out), vec![vec![1]], "{out:?}");
    world.open(2);
    let (child, child_hash) = world.child();
    let mut out = world.announce_as(2, child);
    assert!(
        world.sync.tree.contains(child_hash),
        "the child is in T: {out:?}"
    );
    assert!(
        !world.sync.fills.contains_key(&child_hash),
        "the child is not filled: {out:?}"
    );
    out.extend(world.drive(Event::Room { seats: 4 }));
    assert!(
        !offered(&out).contains(&child_hash),
        "the short child is not offered: {out:?}"
    );
    assert!(
        asked_any(&out).iter().all(|(session, _, _)| *session != 2),
        "no 2009 for the child: {out:?}"
    );
    let fetched_from = out.iter().find_map(|command| match command {
        Command::RequestBodies {
            session, request, ..
        } if request.hashes.contains(child_hash.as_bytes()) => Some(*session),
        _ => None,
    });
    assert_eq!(
        fetched_from,
        Some(2),
        "the child is fetched from its announcer: {out:?}"
    );
}

/// Rick's case c (2026-12-31): a block already in `T`, announced short
/// again by another session, while its parent is still being filled. The
/// child's first announcer has closed, so no session is a source for it.
/// The later announce starts no fill and offers nothing, and it makes its
/// announcer a source: the body planner fetches the child from it.
///
/// Red edit: in `finish_announced`, leave out `announced_source` for a
/// short announce below a block the node has. No session is a source for
/// the child, and it is not fetched.
#[test]
fn a_short_announce_again_below_a_block_the_node_lacks_makes_a_source() {
    let mut world = World::new();
    let out = world.found_short(vec![1]);
    assert_eq!(asked(&out), vec![vec![1]], "{out:?}");
    world.open(2);
    world.open(3);
    let (child, child_hash) = world.child();
    world.announce_as(3, child.clone());
    assert!(world.sync.tree.contains(child_hash), "the child is in T");
    world.drive(Event::SessionClosed { session: 3 });
    let out = world.drive(Event::Room { seats: 4 });
    assert!(
        !fetched(&out, child_hash),
        "no session is a source for the child yet: {out:?}"
    );
    let mut out = world.announce_as(2, child);
    assert!(
        !world.sync.fills.contains_key(&child_hash),
        "the child is not filled: {out:?}"
    );
    out.extend(world.drive(Event::Room { seats: 4 }));
    assert!(
        !offered(&out).contains(&child_hash),
        "the short child is not offered: {out:?}"
    );
    let fetched_from = out.iter().find_map(|command| match command {
        Command::RequestBodies {
            session, request, ..
        } if request.hashes.contains(child_hash.as_bytes()) => Some(*session),
        _ => None,
    });
    assert_eq!(
        fetched_from,
        Some(2),
        "the child is fetched from its later announcer: {out:?}"
    );
}

/// Rick's rule 3, second condition (2026-12-31): a short announce of a
/// block whose parent the node has, but on which a valid header in `T`
/// already stands, belongs to a catch-up. Session 3's announce does not
/// bind, so the block is in `T` with no fill; session 4 announces its
/// child and closes. Session 2 then announces the block short. No fill
/// starts and nothing is offered or asked, and session 2's frontier rises
/// to the block: it counts as a source for it. The body planner fetches
/// the block from session 2, though no session holds the child: the span
/// ends at the highest block a session can serve.
///
/// Red edits: in `short_announce_may_fill`, leave out the `is_tip` check;
/// the block's fill starts from session 2's announce. In
/// `Sync::batch_source`, source the batch by its last block only; the
/// child has no source, and the block is asked of nobody.
#[test]
fn a_short_announce_of_a_block_with_a_proven_child_makes_a_source() {
    let mut world = World::new();
    world.open(2);
    world.open(3);
    world.open(4);
    let mut unbound = world.body(0);
    unbound.txs = vec![world.txs[1].clone()];
    let out = world.announce_as(3, unbound);
    assert!(
        matches!(closes(&out).as_slice(), [(3, CloseCause::Bind(_))]),
        "{out:?}"
    );
    assert!(world.sync.tree.contains(world.hash), "the block is in T");
    let (child, child_hash) = world.child();
    world.announce_as(4, child);
    assert!(world.sync.tree.contains(child_hash), "the child is in T");
    world.drive(Event::SessionClosed { session: 4 });
    let height = world
        .sync
        .tree
        .connecting(world.hash)
        .expect("the block is in T");
    let frontier = |world: &World| world.sync.peers.get(&2).and_then(|peer| peer.frontier);
    assert_ne!(
        frontier(&world),
        Some((height, world.hash)),
        "session 2 is not yet a source for the block"
    );
    let mut out = world.announce_as(2, world.body(0));
    assert!(
        world.sync.fills.is_empty(),
        "the block is not filled: {out:?}"
    );
    out.extend(world.drive(Event::Room { seats: 4 }));
    assert!(offered(&out).is_empty(), "nothing is offered: {out:?}");
    assert!(asked(&out).is_empty(), "no 2009 goes out: {out:?}");
    assert_eq!(
        frontier(&world),
        Some((height, world.hash)),
        "the block's announcer is a source for it: {out:?}"
    );
    let fetched_from = out.iter().find_map(|command| match command {
        Command::RequestBodies {
            session, request, ..
        } if request.hashes.contains(world.hash.as_bytes()) => Some(*session),
        _ => None,
    });
    assert_eq!(
        fetched_from,
        Some(2),
        "the block is fetched from its announcer: {out:?}"
    );
}

/// A session known only by its claim holds the block; the block's child
/// is proven and its body withheld. The body planner asks that session
/// for the block: the span ends at the highest block a session can serve,
/// and a claim that names the block covers it.
///
/// Red edit: in `Sync::batch_source`, source the batch by its last block
/// only. The child has no source, and the block is asked of nobody.
#[test]
fn a_claimed_holder_below_a_withheld_child_is_asked_for_the_block() {
    let mut world = World::new();
    let (_, child_hash) = under_a_withheld_child(&mut world);
    let out = world.drive(Event::Room { seats: 4 });
    assert!(
        !fetched(&out, world.hash),
        "no session is a source for the block yet: {out:?}"
    );
    world.open(2);
    let tip = world.records.last().expect("eight records").clone();
    // The claim's own step plans: the entry has reported its room.
    let mut out = world.claim_as(
        2,
        9,
        tip.cumulative_difficulty.to_raw().saturating_add(64),
        world.hash,
    );
    assert_eq!(
        world.sync.peers.get(&2).and_then(|peer| peer.frontier),
        None,
        "session 2 has no frontier: only its claim names the block"
    );
    out.extend(world.drive(Event::Room { seats: 4 }));
    assert_eq!(
        fetch_of(&out, world.hash),
        Some((2, vec![*world.hash.as_bytes()])),
        "the block alone is asked of its claimed holder: {out:?}"
    );
    assert!(!fetched(&out, child_hash), "{out:?}");
}

/// Three blocks above main are in `T`, their bodies held by nobody. A
/// session's claim names the middle one: the span is cut there, and the
/// two blocks it covers are asked of it. Once a session's claim names the
/// top block, that block is asked for too.
///
/// Red edit: in `Sync::batch_source`, source the batch by its last block
/// only. The top block has no source, and nothing is asked until one
/// appears.
#[test]
fn a_batch_is_cut_at_the_highest_block_a_session_holds() {
    let mut world = World::new();
    let (child, child_hash) = under_a_withheld_child(&mut world);
    let (grandchild, grandchild_hash) = child_of(&child.block, child_hash);
    world.open(6);
    world.announce_as(6, grandchild);
    assert!(
        world.sync.tree.contains(grandchild_hash),
        "the grandchild is in T"
    );
    world.drive(Event::SessionClosed { session: 6 });
    let tip = world.records.last().expect("eight records").clone();
    let work = tip.cumulative_difficulty.to_raw();
    world.open(2);
    let mut out = world.claim_as(2, 10, work.saturating_add(128), child_hash);
    out.extend(world.drive(Event::Room { seats: 4 }));
    assert_eq!(
        fetch_of(&out, world.hash),
        Some((2, vec![*world.hash.as_bytes(), *child_hash.as_bytes()])),
        "the span is cut at the child, the highest block session 2 holds: {out:?}"
    );
    assert!(!fetched(&out, grandchild_hash), "{out:?}");
    world.open(5);
    // The claim's own step plans: the entry has reported its room.
    let mut out = world.claim_as(5, 11, work.saturating_add(192), grandchild_hash);
    out.extend(world.drive(Event::Room { seats: 4 }));
    assert_eq!(
        fetch_of(&out, grandchild_hash),
        Some((5, vec![*grandchild_hash.as_bytes()])),
        "the block above the cut is asked for once a source appears: {out:?}"
    );
}

/// A fill started while the block was the tip ends in the same step a
/// valid header comes to stand on it. The 2009 already out expires, the
/// late reply closes nobody, and the planner fetches the block.
///
/// Red edit: in `plan_fills`, leave out the `is_tip` check. The fill
/// stays asked after the child is proved, and nothing fetches the block.
#[test]
fn a_fill_ends_once_a_header_stands_on_its_block() {
    let mut world = World::new();
    let hash = world.hash;
    let out = world.found_short(vec![1]);
    assert_eq!(asked(&out), vec![vec![1]], "{out:?}");
    assert!(
        world.sync.fills.contains_key(&hash),
        "the tip's short announce starts a fill"
    );
    world.open(2);
    let (child, child_hash) = world.child();
    let out = world.announce_as(2, child);
    assert!(world.sync.tree.contains(child_hash), "the child is in T");
    assert!(
        world.sync.tree.is_tip(child_hash) && !world.sync.tree.is_tip(hash),
        "the child stands on the block"
    );
    assert!(
        world.sync.fills.is_empty(),
        "the fill ended when the child was proved: {out:?}"
    );
    let mut out = out;
    if !fetched(&out, hash) {
        out.extend(world.drive(Event::Room { seats: 4 }));
    }
    assert!(
        fetched(&out, hash),
        "the planner fetches the block: {out:?}"
    );
    let late = world.drive(Event::MissingTxs {
        session: 1,
        block: hash,
        txs: vec![world.txs[1].clone()],
    });
    assert!(
        closes(&late).is_empty() && offered(&late).is_empty(),
        "the 2009's late reply changes nothing: {late:?}"
    );
}

/// A fill's later announcer stays a source for the block once the fill
/// ends under a proven header. Session 1 announces the block short and
/// its fill starts; session 2 announces it again while the fill runs;
/// session 3 proves its child, and the fill ends. Sessions 1 and 3 then
/// close. Session 2 still holds the block, and the body planner asks it.
///
/// Red edit: in `plan_fills`, leave out the announcers' frontiers when a
/// fill ends under a proven header. Session 2 was known to the fill
/// alone, and the block is asked of nobody.
#[test]
fn a_fills_later_announcer_is_a_source_once_the_fill_ends() {
    let mut world = World::new();
    let hash = world.hash;
    let out = world.found_short(vec![1]);
    assert_eq!(asked(&out), vec![vec![1]], "{out:?}");
    world.open(2);
    world.announce_as(2, world.body(0));
    assert!(
        world
            .sync
            .fills
            .get(&hash)
            .is_some_and(|fill| fill.announcers.contains(&2)),
        "session 2 is one more announcer of the fill"
    );
    world.open(3);
    let (child, child_hash) = world.child();
    let mut out = world.announce_as(3, child);
    assert!(world.sync.tree.contains(child_hash), "the child is in T");
    assert!(world.sync.fills.is_empty(), "the fill ended: {out:?}");
    out.extend(world.drive(Event::SessionClosed { session: 1 }));
    out.extend(world.drive(Event::SessionClosed { session: 3 }));
    out.extend(world.drive(Event::Room { seats: 4 }));
    // A span to a session that then closed puts the block back with the
    // planner, so the ask that counts is any one to session 2.
    let asked_of_2 = out.iter().any(|command| {
        matches!(command, Command::RequestBodies { session: 2, request, .. }
            if request.hashes.contains(hash.as_bytes()))
    });
    assert!(
        asked_of_2,
        "the block is asked of its later announcer: {out:?}"
    );
}

/// The silent session's 2013 answer arrives after the filled block has
/// connected: nobody is closed, nothing is offered, and nothing is held.
///
/// Red edit: in `on_bodies`, leave out the check for a fill or a body on
/// the entry's side. The 2013's copy of the connected block is held.
#[test]
fn a_late_2013_answer_after_the_block_is_filled_closes_nobody_and_offers_nothing() {
    let mut world = World::new();
    let request = world.fetched_from_a_silent_session();
    world.announced_while_the_2013_is_out();
    let out = world.drive(Event::MissingTxs {
        session: 2,
        block: world.hash,
        txs: vec![world.txs[1].clone()],
    });
    let (tag, _) = world
        .offered_under(&out)
        .expect("the filled block is offered");
    let out = world.entry(
        tag,
        Outcome::Connected {
            height: BlockHeight::from_raw(8),
        },
    );
    assert!(closes(&out).is_empty(), "{out:?}");
    assert!(world.sync.fills.is_empty(), "the fill ends at the connect");
    let out = world.answer_the_2013(request);
    assert!(closes(&out).is_empty(), "{out:?}");
    assert!(offered(&out).is_empty(), "{out:?}");
    assert!(!world.sync.held.contains(world.hash), "nothing is held");
}

/// The announcer whose reply filled the first round closes while the
/// block is with the entry, so the block is offered again under the
/// second, whose 2009 of that round is still out, and the entry finds it
/// short again. The fill does not end with an announcer left: the round
/// waits, and when the second's late reply to the first round comes, it
/// closes nobody and the second is asked for the new round's index.
///
/// Red edit: in `ask_for`, end a short fill whenever nobody can be asked
/// now (leave out the wait on an earlier round's 2009). The fill ends at
/// the entry's answer, and the second is never asked.
#[test]
fn a_round_whose_announcers_all_have_an_earlier_2009_out_waits_for_one() {
    let mut world = World::new();
    world.open(2);
    world.announced_by_all_and_short(&[2], vec![1]);
    let out = world.advance(ASK_ANOTHER_AFTER);
    assert_eq!(asked_any(&out).len(), 1, "the second is asked too: {out:?}");
    let out = world.drive(Event::MissingTxs {
        session: 1,
        block: world.hash,
        txs: vec![world.txs[1].clone()],
    });
    let (first, session) = world.offered_under(&out).expect("filled");
    assert_eq!(session, 1);
    let out = world.drive(Event::SessionClosed { session: 1 });
    let (second, session) = world
        .offered_under(&out)
        .expect("offered again at the close");
    assert_eq!(session, 2);
    assert_ne!(second, first);
    let out = world.entry(second, Outcome::MissingBodies { indices: vec![2] });
    assert!(asked_any(&out).is_empty(), "{out:?}");
    assert!(
        world.sync.fills.contains_key(&world.hash),
        "the fill ended with an announcer left"
    );
    assert!(!fetched(&out, world.hash), "fetched whole: {out:?}");
    let out = world.drive(Event::MissingTxs {
        session: 2,
        block: world.hash,
        txs: vec![world.txs[1].clone()],
    });
    assert!(closes(&out).is_empty(), "{out:?}");
    let next = asked_any(&out);
    assert_eq!(next.len(), 1, "{out:?}");
    assert_eq!((next[0].0, &next[0].1), (2, &vec![2]));
    let out = world.drive(Event::MissingTxs {
        session: 2,
        block: world.hash,
        txs: vec![world.txs[2].clone()],
    });
    assert_eq!(
        world.offered_under(&out).map(|(_, session)| session),
        Some(2)
    );
}
