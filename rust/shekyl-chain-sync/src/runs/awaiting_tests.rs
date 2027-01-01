// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A block whose section names a bundle body it was not sent waits for it
//! (`runs::awaiting`): it is not offered, the owner is asked, and the
//! answer decides. The block is announced by session 1 on main's tip; its
//! section is one real bundle for the tip, built by the rules crate's
//! fixture, and the body travels only where a test sends it.

use std::time::{Duration, Instant};

use shekyl_archival_retention::{section_root, BundleBody, BundleRef};
use shekyl_chain_rules::harness::bundle::BundleWorld;
use shekyl_chain_rules::harness::fixture::{candidate_on, chain_of, listed_on, point_at};
use shekyl_chain_rules::harness::MockSubstrate;
use shekyl_chain_rules::{form_header, AtHeight, HeaderRecord, HeaderView, Trust};
use shekyl_draw_rng::RelayRng;
use shekyl_types::{BlockHash, BlockHeight, ChainCount, SectionRoot, Timestamp};
use shekyl_wire::{Block, BlockBody, PowBlob, TxBody};

use super::{AWAITING_AGE, AWAITING_PER_SESSION, AWAITING_TOTAL};
use crate::model::{Event, HashClass, Proved, Sync};
use crate::proof::{fixed, serialized};
use crate::protocol::CloseCause;
use crate::protocol::ProveItem;
use crate::scenarios::Prefix;
use crate::{Command, PeerClaim};

struct NoDraw;

impl RelayRng for NoDraw {
    fn next_u64(&mut self) -> u64 {
        0
    }
}

/// Main of eight blocks, one session open with a claim to it, room to
/// offer, and the blocks a test announces on main's tip: each carries a
/// section of one bundle for the tip, and the bundle's body.
struct World {
    sync: Sync<u8, Box<dyn Fn(BlockHeight) -> shekyl_chain_rules::RuleSet>>,
    records: Vec<HeaderRecord>,
    substrate: MockSubstrate,
    start: Instant,
}

/// One announced block: its body as sent (references, no bundle body), its
/// hash, and the body its section names.
struct Announced {
    body: BlockBody,
    hash: BlockHash,
    bundle: BundleBody,
    /// The transactions the block lists, whole, in its order.
    txs: Vec<TxBody>,
}

impl World {
    fn new() -> Self {
        let rules = fixed(1, 64);
        let fixture = chain_of(8);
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
        let schedule: Box<dyn Fn(BlockHeight) -> shekyl_chain_rules::RuleSet> =
            Box::new(move |_| rules);
        let mut sync = Sync::new(Trust::UNPINNED, schedule);
        let wall = Timestamp::from_raw(u64::MAX / 4);
        sync.set_wall(wall);
        let substrate = MockSubstrate {
            clock: wall,
            ..MockSubstrate::default()
        };
        let mut world = Self {
            sync,
            records,
            substrate,
            start: Instant::now(),
        };
        let tip = Prefix(&world.records)
            .tip()
            .expect("answers")
            .expect("a tip");
        world.drive(Event::Tip { tip }, Duration::ZERO);
        let mut out = world.drive(
            Event::SessionOpened {
                session: 1,
                transit: Duration::from_secs(1),
                direction: crate::Direction::Outbound,
            },
            Duration::ZERO,
        );
        let top = world.records.last().expect("eight").clone();
        world
            .sync
            .step_claim(
                1,
                PeerClaim {
                    count: ChainCount::from_raw(8),
                    work: top.cumulative_difficulty,
                    top: tip.hash,
                },
                &Prefix(&world.records),
                world.start,
                &mut NoDraw,
                &mut out,
            )
            .expect("the claim is a chain");
        world.drive(Event::Room { seats: 4 }, Duration::ZERO);
        let _ = fixture;
        world
    }

    fn drive(&mut self, event: Event<u8>, after: Duration) -> Vec<Command<u8>> {
        let mut out = Vec::new();
        self.sync
            .step(
                event,
                &Prefix(&self.records),
                self.start + after,
                &mut NoDraw,
                &mut out,
            )
            .expect("the view answers");
        out
    }

    /// A block on main's tip whose section names one bundle for height 7,
    /// told apart from its siblings by `nonce`.
    fn block_with_section(&self, nonce: u32) -> Announced {
        let fixture = chain_of(8);
        let mut block: Block = candidate_on(&fixture, Vec::new()).block;
        let top = self.records.last().expect("eight");
        block.header.previous = top.hash;
        block.header.timestamp = top.header.timestamp.saturating_add(120);
        block.header.nonce = nonce;
        let world = BundleWorld::with(
            BlockHeight::from_raw(7),
            BundleWorld::SEED,
            0,
            &fixed(1, 64),
        );
        let (reference, bundle): (BundleRef, BundleBody) = world.bundle(&[]);
        let root = section_root(std::slice::from_ref(&reference)).expect("one reference");
        block.header.section_root = SectionRoot::from_bytes(root);
        let hash = PowBlob::read(&block.pow_blob())
            .expect("preimage")
            .identity();
        Announced {
            body: BlockBody {
                block: serialized(&block),
                txs: Vec::new(),
                bundle_references: vec![reference.encode()],
                bundle_bodies: Vec::new(),
            },
            hash,
            bundle,
            txs: Vec::new(),
        }
    }

    /// A block on main's tip that lists three transactions and whose
    /// section names one bundle for height 7, announced with neither: a
    /// block being filled that also waits for its bundle body.
    fn listing_block_with_section(&self, nonce: u32) -> Announced {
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
        let mut block: Block = candidate_on(&fixture, listed).block;
        let top = self.records.last().expect("eight");
        block.header.previous = top.hash;
        block.header.timestamp = top.header.timestamp.saturating_add(120);
        block.header.nonce = nonce;
        let world = BundleWorld::with(
            BlockHeight::from_raw(7),
            BundleWorld::SEED,
            0,
            &fixed(1, 64),
        );
        let (reference, bundle): (BundleRef, BundleBody) = world.bundle(&[]);
        let root = section_root(std::slice::from_ref(&reference)).expect("one reference");
        block.header.section_root = SectionRoot::from_bytes(root);
        let hash = PowBlob::read(&block.pow_blob())
            .expect("preimage")
            .identity();
        Announced {
            body: BlockBody {
                block: serialized(&block),
                txs: Vec::new(),
                bundle_references: vec![reference.encode()],
                bundle_bodies: Vec::new(),
            },
            hash,
            bundle,
            txs,
        }
    }

    /// A block on main's tip whose section names two bundles, for heights
    /// 6 and 7: its body as sent (references only), its hash, and the two
    /// bodies in section order.
    fn block_with_two_bundles(&self, nonce: u32) -> (BlockBody, BlockHash, [BundleBody; 2]) {
        let fixture = chain_of(8);
        let mut block: Block = candidate_on(&fixture, Vec::new()).block;
        let top = self.records.last().expect("eight");
        block.header.previous = top.hash;
        block.header.timestamp = top.header.timestamp.saturating_add(120);
        block.header.nonce = nonce;
        let bundle_at = |h: u64| {
            BundleWorld::with(
                BlockHeight::from_raw(h),
                BundleWorld::SEED,
                0,
                &fixed(1, 64),
            )
            .bundle(&[])
        };
        let (low_ref, low) = bundle_at(6);
        let (high_ref, high) = bundle_at(7);
        let references = [low_ref, high_ref];
        let root = section_root(&references).expect("two references");
        block.header.section_root = SectionRoot::from_bytes(root);
        let hash = PowBlob::read(&block.pow_blob())
            .expect("preimage")
            .identity();
        let body = BlockBody {
            block: serialized(&block),
            txs: Vec::new(),
            bundle_references: references.iter().map(BundleRef::encode).collect(),
            bundle_bodies: Vec::new(),
        };
        (body, hash, [low, high])
    }

    /// Open `session` beside session 1, with the same claim to main.
    fn open(&mut self, session: u8) {
        let mut out = self.drive(
            Event::SessionOpened {
                session,
                transit: Duration::from_secs(1),
                direction: crate::Direction::Outbound,
            },
            Duration::ZERO,
        );
        let top = self.records.last().expect("eight").clone();
        self.sync
            .step_claim(
                session,
                PeerClaim {
                    count: ChainCount::from_raw(8),
                    work: top.cumulative_difficulty,
                    top: top.hash,
                },
                &Prefix(&self.records),
                self.start,
                &mut NoDraw,
                &mut out,
            )
            .expect("the claim is a chain");
    }

    /// Announce `announced` from session 1 and stop at its proof job.
    fn announce_unproven(&mut self, announced: &Announced) -> (crate::model::Job, ProveItem) {
        self.announce_unproven_by(1, announced, Duration::ZERO)
    }

    /// Announce `announced` from `session` at `after` and stop at its
    /// proof job.
    fn announce_unproven_by(
        &mut self,
        session: u8,
        announced: &Announced,
        after: Duration,
    ) -> (crate::model::Job, ProveItem) {
        let out = self.drive(
            Event::Announce {
                session,
                body: announced.body.clone(),
            },
            after,
        );
        assert!(asked(&out).is_empty(), "nothing is asked before the proof");
        out.iter()
            .find_map(|command| match command {
                Command::Prove {
                    job,
                    class: HashClass::Unsolicited,
                    items,
                    ..
                } => items.first().map(|item| (*job, item.clone())),
                _ => None,
            })
            .expect("the announce is proven")
    }

    /// Announce `announced` from session 1 and prove it: the commands the
    /// proof's landing emitted.
    fn announce(&mut self, announced: &Announced) -> Vec<Command<u8>> {
        self.announce_by(1, announced, Duration::ZERO)
    }

    /// Announce `announced` from `session` at `after` and prove it: the
    /// commands the proof's landing emitted.
    fn announce_by(
        &mut self,
        session: u8,
        announced: &Announced,
        after: Duration,
    ) -> Vec<Command<u8>> {
        let (job, item) = self.announce_unproven_by(session, announced, after);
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
        self.drive(
            Event::Proven {
                job,
                results: vec![Proved::Formed(Box::new(formed))],
            },
            after,
        )
    }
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

fn asked(out: &[Command<u8>]) -> Vec<(u8, BlockHash, usize)> {
    out.iter()
        .filter_map(|command| match command {
            Command::RequestBundleBodies {
                session,
                block,
                references,
            } => Some((*session, *block, references.len())),
            _ => None,
        })
        .collect()
}

fn closed(out: &[Command<u8>]) -> Vec<(u8, &CloseCause)> {
    out.iter()
        .filter_map(|command| match command {
            Command::Close { session, cause } => Some((*session, cause)),
            _ => None,
        })
        .collect()
}

/// The wargame (the review's finding 2): a miner announces a block whose
/// section names its own bundle and withholds the body. The block is not
/// offered; the body is asked of the announcer; the announcer answers with
/// nothing and is closed. The block is never offered, so a branch built
/// on it is never adopted, and the honest tip is untouched. Red edit: offer
/// a bound body whatever its section names — the block is offered without
/// its bundle's body.
#[test]
fn an_announcer_that_withholds_its_bundle_body_is_closed_and_its_block_never_offered() {
    let mut world = World::new();
    let block = world.block_with_section(1);
    let out = world.announce(&block);
    assert!(
        offered(&out).is_empty(),
        "a block missing its bundle body is not offered: {out:?}"
    );
    assert_eq!(
        asked(&out),
        vec![(1, block.hash, 1)],
        "the body is asked of the announcer"
    );
    let out = world.drive(
        Event::BundleBodies {
            session: 1,
            block: block.hash,
            bodies: Vec::new(),
        },
        Duration::from_secs(1),
    );
    assert_eq!(
        closed(&out),
        vec![(1, &CloseCause::BundleBodiesWithheld)],
        "the announcer withheld the body it relayed"
    );
    assert!(offered(&out).is_empty(), "the block is never offered");
}

/// The honest case: the body comes back, and the block is offered with it.
#[test]
fn a_block_whose_bundle_body_arrives_is_offered_with_it() {
    let mut world = World::new();
    let block = world.block_with_section(2);
    let out = world.announce(&block);
    assert_eq!(asked(&out).len(), 1);
    let out = world.drive(
        Event::BundleBodies {
            session: 1,
            block: block.hash,
            bodies: vec![block.bundle.as_bytes().to_vec()],
        },
        Duration::from_secs(1),
    );
    assert_eq!(
        offered(&out),
        vec![block.hash],
        "the block is offered: {out:?}"
    );
    let carried = out
        .iter()
        .find_map(|command| match command {
            Command::Offer { arrivals } => Some(arrivals[0].body.bundle_bodies.clone()),
            _ => None,
        })
        .expect("an offer");
    assert_eq!(carried, vec![block.bundle.as_bytes().to_vec()]);
    assert!(closed(&out).is_empty());
}

impl World {
    /// The bound arrival a block waits under.
    fn waiting_arrival(&self, block: BlockHash) -> crate::protocol::BoundArrival<u8> {
        self.sync
            .awaiting
            .get(&block)
            .expect("the block waits")
            .arrival
            .clone()
    }

    /// `arrival` comes again, still without its bundle bodies. A block
    /// whose wait ran out is planned into a body span like any body this
    /// node does not hold, and its 2014 answer binds it again: this is
    /// that binding's result, given to the model where the answer's is.
    fn arrives_again(
        &mut self,
        arrival: crate::protocol::BoundArrival<u8>,
        after: Duration,
    ) -> Vec<Command<u8>> {
        let mut out = Vec::new();
        let dropped = self
            .sync
            .hold_or_await(arrival, self.start + after, &mut out)
            .dropped();
        self.sync.bodies_dropped(dropped);
        out
    }

    /// Make `session`'s ask for `block` a 2014 server's: this node asked
    /// the session for the block, which served what it held. The fixtures
    /// announce, so the fact is set on the wait and on the 2016 that is
    /// out.
    fn asked_as_a_server(&mut self, session: u8, block: BlockHash) {
        if let Some(waiting) = self.sync.awaiting.get_mut(&block) {
            waiting.asked.insert(session, super::Sender::Asked);
        }
        self.sync
            .peers
            .get_mut(&session)
            .expect("the session is open")
            .bundle_asks
            .insert(block, super::Sender::Asked);
    }
}

/// A block whose body never comes from a session this node asked for the
/// block (a 2014 answer) is dropped at [`AWAITING_AGE`], not refused, and
/// a late answer finds nothing waiting and offers nothing. Red edit: drop
/// the expiry — the late answer offers the block.
#[test]
fn a_block_a_server_was_asked_for_expires_and_the_server_stays() {
    let mut world = World::new();
    let block = world.block_with_section(3);
    world.announce(&block);
    world.asked_as_a_server(1, block.hash);
    let late = AWAITING_AGE + Duration::from_secs(1);
    let out = world.drive(
        Event::BundleBodies {
            session: 1,
            block: block.hash,
            bodies: vec![block.bundle.as_bytes().to_vec()],
        },
        late,
    );
    assert!(offered(&out).is_empty(), "the wait expired: {out:?}");
    assert!(closed(&out).is_empty(), "a server that was asked stays");
    assert!(world.sync.awaiting.is_empty());
}

/// A session asked because it served the block in a 2014 served what it
/// held: its empty answer closes nobody, and it leaves the wait. Red edit:
/// close on every empty answer, whoever sent the block.
#[test]
fn a_servers_empty_answer_closes_nobody() {
    let mut world = World::new();
    let block = world.block_with_section(4);
    world.announce(&block);
    world.asked_as_a_server(1, block.hash);
    let out = world.drive(
        Event::BundleBodies {
            session: 1,
            block: block.hash,
            bodies: Vec::new(),
        },
        Duration::from_secs(1),
    );
    assert!(closed(&out).is_empty(), "it served what it held: {out:?}");
    assert!(world.sync.awaiting.is_empty(), "no sender is left");
}

/// The age ends a wait and closes nobody (Rick, 2026-12-22): an announcer
/// that was asked and has sent nothing for [`AWAITING_AGE`] keeps its
/// session, and so does one asked a second before. The link layer's
/// deadline on each 2017, which this model does not see, is the clock that
/// closes for silence. Red edit: in `expire_waiting`, close each announcer
/// the dropped wait had asked.
#[test]
fn the_age_ends_a_silent_announcers_wait_and_closes_nobody() {
    let mut world = World::new();
    world.open(2);
    let block = world.block_with_section(800);
    world.announce(&block);
    let out = world.drive(
        Event::Announce {
            session: 2,
            body: block.body.clone(),
        },
        AWAITING_AGE
            .checked_sub(Duration::from_secs(1))
            .expect("the age is over a second"),
    );
    assert_eq!(asked(&out), vec![(2, block.hash, 1)]);
    let out = world.drive(Event::Room { seats: 4 }, AWAITING_AGE);
    assert!(
        closed(&out).is_empty(),
        "silence closes nobody here: {out:?}"
    );
    assert!(world.sync.awaiting.is_empty(), "the wait is dropped");
    assert!(offered(&out).is_empty());
}

/// An announcer's empty answer closes it whenever it arrives. Silent past
/// the age, its wait has run out; the empty 2017 that follows withholds
/// all the same. Red edit: in `on_bundle_bodies`, return when the block no
/// longer waits before reading who sent it — a peer that waits out the age
/// and then answers with nothing keeps its session.
#[test]
fn an_announcers_empty_answer_closes_it_after_its_wait_ran_out() {
    let mut world = World::new();
    let block = world.block_with_section(810);
    world.announce(&block);
    let out = world.drive(Event::Room { seats: 4 }, AWAITING_AGE);
    assert!(closed(&out).is_empty());
    assert!(world.sync.awaiting.is_empty(), "the wait ran out");
    let out = world.drive(
        Event::BundleBodies {
            session: 1,
            block: block.hash,
            bodies: Vec::new(),
        },
        AWAITING_AGE + Duration::from_secs(1),
    );
    assert_eq!(closed(&out), vec![(1, &CloseCause::BundleBodiesWithheld)]);
}

/// A session is asked for a block once while its 2016 is out. The wait
/// runs out with the 2016 unanswered; the session sends the block
/// again; the block waits again, on the 2016 the session already has, and
/// that 2016's answer completes it. One (session, block) is one request,
/// so its answer is told from every other without an order. Red edit: in
/// `hold_or_await`, ask whenever the session is not in the wait — a second
/// 2016 goes out for the same block.
#[test]
fn a_session_whose_2016_is_out_joins_the_blocks_next_wait_on_it() {
    let mut world = World::new();
    let block = world.block_with_section(820);
    assert_eq!(asked(&world.announce(&block)).len(), 1);
    let arrival = world.waiting_arrival(block.hash);
    world.drive(Event::Room { seats: 4 }, AWAITING_AGE);
    assert!(world.sync.awaiting.is_empty(), "the wait ran out");
    let again = AWAITING_AGE + Duration::from_secs(1);
    let out = world.arrives_again(arrival, again);
    assert!(asked(&out).is_empty(), "its 2016 is still out: {out:?}");
    assert!(
        world.sync.awaiting.contains_key(&block.hash),
        "the block waits again"
    );
    let out = world.drive(
        Event::BundleBodies {
            session: 1,
            block: block.hash,
            bodies: vec![block.bundle.as_bytes().to_vec()],
        },
        again + Duration::from_secs(1),
    );
    assert_eq!(offered(&out), vec![block.hash], "its answer completes it");
    assert!(closed(&out).is_empty());
}

/// One session holds at most [`AWAITING_PER_SESSION`] blocks waiting. The
/// next is held back: not asked for, and no wait is evicted for it
/// (`runs::awaiting` module docs). The oldest wait still completes on its answer. The blocks
/// are siblings on main's tip; the bound is read off the waiting set. Red
/// edit: evict the oldest wait at the bound — the fifth block is asked
/// for, a fifth ask out to a session that has done nothing wrong.
#[test]
fn a_session_at_its_bound_is_not_asked_again_and_no_wait_is_evicted() {
    let mut world = World::new();
    let blocks: Vec<Announced> = (0..=AWAITING_PER_SESSION)
        .map(|n| world.block_with_section(100 + u32::try_from(n).expect("small")))
        .collect();
    let (within, past) = blocks.split_at(AWAITING_PER_SESSION);
    for block in within {
        let out = world.announce(block);
        assert_eq!(asked(&out).len(), 1, "each block's body is asked for");
    }
    let out = world.announce(&past[0]);
    assert!(
        asked(&out).is_empty(),
        "the session is at its bound: {out:?}"
    );
    assert_eq!(world.sync.awaiting.len(), AWAITING_PER_SESSION);
    assert!(
        within
            .iter()
            .all(|block| world.sync.awaiting.contains_key(&block.hash)),
        "no wait was evicted"
    );
    assert!(!world.sync.awaiting.contains_key(&past[0].hash));
    let out = world.drive(
        Event::BundleBodies {
            session: 1,
            block: blocks[0].hash,
            bodies: vec![blocks[0].bundle.as_bytes().to_vec()],
        },
        Duration::from_secs(1),
    );
    assert!(closed(&out).is_empty());
    assert_eq!(world.sync.awaiting.len(), AWAITING_PER_SESSION - 1);
}

/// At [`AWAITING_TOTAL`] over every session, a new block is held back and
/// no other session's wait is evicted: each of those has its ask out.
/// Fifteen waits from sessions 2 to 5 stand in beside session 1's one.
/// Red edit: evict the oldest wait at the total bound — the new block is
/// asked for and another session's wait is gone.
#[test]
fn the_total_bound_holds_back_a_new_block_and_evicts_no_other_wait() {
    let mut world = World::new();
    let first = world.block_with_section(200);
    world.announce(&first);
    let template = world
        .sync
        .awaiting
        .get(&first.hash)
        .expect("the first block waits")
        .arrival
        .clone();
    let since = world.start;
    for n in 1..AWAITING_TOTAL {
        let mut arrival = template.clone();
        arrival.session = 2 + u8::try_from(n % 4).expect("small");
        let key = BlockHash::from_bytes([u8::try_from(n).expect("small"); 32]);
        world.sync.awaiting.insert(
            key,
            super::Waiting {
                asked: std::collections::BTreeMap::from([(
                    arrival.session,
                    super::Sender::Announced,
                )]),
                arrival,
                since,
            },
        );
    }
    assert_eq!(world.sync.awaiting.len(), AWAITING_TOTAL);
    let before: Vec<BlockHash> = world.sync.awaiting.keys().copied().collect();
    let next = world.block_with_section(201);
    let out = world.announce(&next);
    assert!(asked(&out).is_empty(), "the set is full: {out:?}");
    let after: Vec<BlockHash> = world.sync.awaiting.keys().copied().collect();
    assert_eq!(after, before, "no wait was evicted");
}

/// A waiting block is not put in a body span while its bundle bodies are
/// asked for: its body is here, and asked for again it would come back
/// without them on every plan (Copilot on #1327). The plan that follows the
/// announce is the one that would ask, and so is every later one. Red edit:
/// leave the waiting set out of the span planner — the announce's own
/// batch asks for the block in a 2014.
#[test]
fn a_waiting_block_is_not_asked_for_again_in_a_body_span() {
    let mut world = World::new();
    let block = world.block_with_section(300);
    let spans = |out: &[Command<u8>]| {
        out.iter()
            .filter(|command| {
                matches!(command, Command::RequestBodies { request, .. }
                    if request.hashes.contains(block.hash.as_bytes()))
            })
            .count()
    };
    let out = world.announce(&block);
    assert_eq!(asked(&out).len(), 1);
    assert_eq!(spans(&out), 0, "the waiting block was asked for: {out:?}");
    let out = world.drive(Event::Room { seats: 4 }, Duration::from_secs(1));
    assert_eq!(spans(&out), 0, "the waiting block was asked for: {out:?}");
    assert!(world.sync.awaiting.contains_key(&block.hash));
}

/// A 2013 that only joins a wait already under way does not end a fill
/// whose reach has widened. The arrival is not stored, so the older copy
/// keeps waiting and the fill's 2009 stays.
///
/// The reach is set on the fill the announce opened: the entry has not
/// been offered the block yet, and widening waits on that offer. The body
/// path does not know that, and `Hold::Joined` is what stops it ending
/// the fill here.
///
/// Red edit: in `on_bodies`, end the fill on `Hold::Joined` as on
/// `Hold::Kept`. The fill is gone.
#[test]
fn a_holder_copy_that_only_joins_a_wait_leaves_the_fill() {
    let mut world = World::new();
    world.open(2);
    let block = world.listing_block_with_section(510);
    world.announce(&block);
    assert!(
        world.sync.awaiting.contains_key(&block.hash),
        "the announce waits"
    );
    world
        .sync
        .fills
        .get_mut(&block.hash)
        .expect("the short announce is a fill")
        .reach = crate::runs::fill::Reach::Holders;
    let id = world.sync.next_id;
    world.sync.next_id = world.sync.next_id.saturating_add(1);
    world
        .sync
        .peers
        .get_mut(&2)
        .expect("session 2")
        .spans
        .push(crate::peer::BodySpan::new(
            id,
            vec![block.hash],
            world.start,
            Duration::from_secs(1),
            None,
        ));
    use shekyl_levin::PortableMap as _;
    // Whole transactions, so the 2013 binds, and no bundle body, so it
    // joins the wait instead of being stored.
    let mut body = block.body.clone();
    body.txs = block.txs.clone();
    let bytes = shekyl_levin::ResponseBodies {
        bodies: vec![body],
        deferred: Vec::new(),
        missed_ids: Vec::new(),
    }
    .store()
    .expect("the response encodes");
    let out = world.drive(
        Event::Bodies {
            session: 2,
            request: id,
            bytes,
        },
        Duration::ZERO,
    );
    assert!(closed(&out).is_empty(), "{out:?}");
    assert!(
        world.sync.fills.contains_key(&block.hash),
        "joining the wait does not end the fill: {out:?}"
    );
    assert!(
        world.sync.awaiting.contains_key(&block.hash),
        "the older copy still waits"
    );
}

/// A copy that carries the bundle body, announced while the block waits,
/// is offered at once; the wait's own answer then holds nothing a second
/// time. Red edit: hold the completed wait whatever the entry already has
/// — the late answer leaves a second copy held behind the offered one.
#[test]
fn a_whole_copy_offers_a_waiting_block_and_its_late_answer_offers_nothing() {
    let mut world = World::new();
    let block = world.block_with_section(400);
    world.announce(&block);
    let mut whole = block.body.clone();
    whole.bundle_bodies = vec![block.bundle.as_bytes().to_vec()];
    let out = world.drive(
        Event::Announce {
            session: 1,
            body: whole,
        },
        Duration::from_secs(1),
    );
    assert_eq!(
        offered(&out),
        vec![block.hash],
        "the whole copy is offered: {out:?}"
    );
    let out = world.drive(
        Event::BundleBodies {
            session: 1,
            block: block.hash,
            bodies: vec![block.bundle.as_bytes().to_vec()],
        },
        Duration::from_secs(2),
    );
    assert!(offered(&out).is_empty(), "offered once: {out:?}");
    assert!(
        !world.sync.held.contains(block.hash),
        "the late answer holds no second copy"
    );
    assert!(closed(&out).is_empty());
}

/// Only a proven header waits (`runs::awaiting` module docs). An announced
/// block whose section names a body it did not carry is not waiting, and
/// nothing is asked for it, while its proof of work is out; when the proof
/// is refused it never waits, and its sender is closed. A session cannot
/// fill the waiting set with bytes it merely sent. Red edit: make an
/// announced body wait when it arrives, before its header is proven.
#[test]
fn a_block_does_not_wait_until_its_header_is_proven_and_never_when_refused() {
    let mut world = World::new();
    let block = world.block_with_section(500);
    let (job, _item) = world.announce_unproven(&block);
    assert!(
        world.sync.awaiting.is_empty(),
        "an unproven header's block does not wait"
    );
    let out = world.drive(
        Event::Proven {
            job,
            results: vec![Proved::Refused(shekyl_chain_rules::InvalidBlock::new(
                shekyl_chain_rules::CenRow::B6,
                shekyl_chain_rules::Locus::Block,
            ))],
        },
        Duration::ZERO,
    );
    assert!(asked(&out).is_empty(), "a refused proof asks nothing");
    assert!(world.sync.awaiting.is_empty(), "and its block never waits");
    assert_eq!(closed(&out).len(), 1, "the supplier is closed: {out:?}");
}

/// A wait is the block's, not its first sender's. Session 1 announces the
/// block without its bundle body and withholds it; session 2 announces the
/// same block and is asked too; its answer offers the block at once.
/// Red edit: ask only the first sender — session 2 is not asked, and the
/// block waits out the withholder.
#[test]
fn a_second_sender_is_asked_and_completes_a_block_the_first_withholds() {
    let mut world = World::new();
    world.open(2);
    let block = world.block_with_section(600);
    let out = world.announce(&block);
    assert_eq!(asked(&out), vec![(1, block.hash, 1)]);
    let out = world.drive(
        Event::Announce {
            session: 2,
            body: block.body.clone(),
        },
        Duration::from_secs(1),
    );
    assert_eq!(
        asked(&out),
        vec![(2, block.hash, 1)],
        "the second sender is asked too: {out:?}"
    );
    let again = world.drive(
        Event::Announce {
            session: 2,
            body: block.body.clone(),
        },
        Duration::from_secs(1),
    );
    assert!(asked(&again).is_empty(), "a sender is asked once");
    let out = world.drive(
        Event::BundleBodies {
            session: 2,
            block: block.hash,
            bodies: vec![block.bundle.as_bytes().to_vec()],
        },
        Duration::from_secs(2),
    );
    assert_eq!(offered(&out), vec![block.hash], "the block is offered");
    assert!(closed(&out).is_empty());
}

/// The first sender answers with nothing and is closed; the wait is then
/// the second sender's, whose answer still completes it, and the arrival
/// offered names the session that is left. Red edit: drop the wait with
/// the sender that answered nothing — the second answer offers nothing.
#[test]
fn a_withholders_empty_answer_leaves_the_wait_to_the_other_sender() {
    let mut world = World::new();
    world.open(2);
    let block = world.block_with_section(700);
    world.announce(&block);
    world.drive(
        Event::Announce {
            session: 2,
            body: block.body.clone(),
        },
        Duration::from_secs(1),
    );
    let out = world.drive(
        Event::BundleBodies {
            session: 1,
            block: block.hash,
            bodies: Vec::new(),
        },
        Duration::from_secs(2),
    );
    assert_eq!(closed(&out), vec![(1, &CloseCause::BundleBodiesWithheld)]);
    assert!(
        world.sync.awaiting.contains_key(&block.hash),
        "the block still waits on the second sender"
    );
    let out = world.drive(
        Event::BundleBodies {
            session: 2,
            block: block.hash,
            bodies: vec![block.bundle.as_bytes().to_vec()],
        },
        Duration::from_secs(3),
    );
    let sessions: Vec<u8> = out
        .iter()
        .flat_map(|command| match command {
            Command::Offer { arrivals } => arrivals.iter().map(|arrival| arrival.session).collect(),
            _ => Vec::new(),
        })
        .collect();
    assert_eq!(
        sessions,
        vec![2],
        "offered as the remaining sender's: {out:?}"
    );
}

/// How many 2016s a session has unanswered is the link layer's bound, not
/// this model's. Session 1 is in [`AWAITING_PER_SESSION`] waits, and
/// session 2 completes one of those blocks. Session 1's 2016 for it is
/// still out, but the wait is over, so the next block waits on session 1
/// and the owner is told to ask. The session's command table has no room
/// for a fifth 2016, so the owner reports the ask as not sent, and the
/// session leaves that wait with nothing closed. Session 1's late answer
/// for the completed block offers nothing. Red edit: in `at_wait_bound`,
/// count the 2016s a session has out — the next block never waits.
#[test]
fn a_block_another_sender_completed_frees_its_wait_and_the_table_bounds_the_asks() {
    let mut world = World::new();
    world.open(2);
    let blocks: Vec<Announced> = (0..=AWAITING_PER_SESSION)
        .map(|n| world.block_with_section(800 + u32::try_from(n).expect("small")))
        .collect();
    let (within, past) = blocks.split_at(AWAITING_PER_SESSION);
    for block in within {
        assert_eq!(asked(&world.announce(block)).len(), 1);
    }
    let shared = &within[0];
    world.drive(
        Event::Announce {
            session: 2,
            body: shared.body.clone(),
        },
        Duration::from_secs(1),
    );
    let out = world.drive(
        Event::BundleBodies {
            session: 2,
            block: shared.hash,
            bodies: vec![shared.bundle.as_bytes().to_vec()],
        },
        Duration::from_secs(2),
    );
    assert!(closed(&out).is_empty());
    assert!(
        !world.sync.awaiting.contains_key(&shared.hash),
        "session 2 completed the wait"
    );
    let out = world.announce(&past[0]);
    assert_eq!(
        asked(&out),
        vec![(1, past[0].hash, 1)],
        "the wait session 2 ended is session 1's to give: {out:?}"
    );
    let out = world.drive(
        Event::HeldBundleBodies {
            session: 1,
            block: past[0].hash,
            bodies: Vec::new(),
            asked: false,
        },
        Duration::from_secs(2),
    );
    assert!(closed(&out).is_empty(), "nobody is closed for a full table");
    assert!(
        !world.sync.awaiting.contains_key(&past[0].hash),
        "the one sender was not asked, so the block does not wait"
    );
    let out = world.drive(
        Event::BundleBodies {
            session: 1,
            block: shared.hash,
            bodies: vec![shared.bundle.as_bytes().to_vec()],
        },
        Duration::from_secs(3),
    );
    assert!(offered(&out).is_empty(), "the late answer offers nothing");
    assert!(closed(&out).is_empty());
}

/// The store held one of a block's two bodies, and the other went to the
/// announcer as a 2016. The store's part is not the announcer's answer:
/// its 2016 is still out, and its empty 2017 closes it as a withholder.
/// Red edit: take the store's bodies as the asked session's answer (end
/// its ask on every `HeldBundleBodies`), so the empty answer that follows
/// answers nothing on record and the announcer stays.
#[test]
fn bodies_the_store_held_are_not_the_announcers_answer() {
    let mut world = World::new();
    let (body, hash, [low, _high]) = world.block_with_two_bundles(1200);
    let out = world.announce(&Announced {
        body,
        hash,
        bundle: low.clone(),
        txs: Vec::new(),
    });
    assert_eq!(asked(&out), vec![(1, hash, 2)]);
    let out = world.drive(
        Event::HeldBundleBodies {
            session: 1,
            block: hash,
            bodies: vec![low.as_bytes().to_vec()],
            asked: true,
        },
        Duration::from_secs(1),
    );
    assert!(closed(&out).is_empty());
    assert!(
        world.sync.awaiting.contains_key(&hash),
        "one body is still asked for"
    );
    let out = world.drive(
        Event::BundleBodies {
            session: 1,
            block: hash,
            bodies: Vec::new(),
        },
        Duration::from_secs(2),
    );
    assert_eq!(closed(&out), vec![(1, &CloseCause::BundleBodiesWithheld)]);
}

/// A 2016 the owner did not send is not out. The store held nothing and
/// the owner sent no 2016 (the session's table had no room): the session
/// leaves the wait, and when it sends the block again it is asked.
/// Red edit: in `on_held_bundle_bodies`, keep the ask on record when no
/// 2016 went out — the block then waits on a request nobody sent, and the
/// second copy asks for nothing.
#[test]
fn a_2016_the_owner_did_not_send_is_not_out() {
    let mut world = World::new();
    let block = world.block_with_section(1300);
    assert_eq!(asked(&world.announce(&block)).len(), 1);
    let arrival = world.waiting_arrival(block.hash);
    let out = world.drive(
        Event::HeldBundleBodies {
            session: 1,
            block: block.hash,
            bodies: Vec::new(),
            asked: false,
        },
        Duration::ZERO,
    );
    assert!(closed(&out).is_empty());
    assert!(!world.sync.awaiting.contains_key(&block.hash));
    let out = world.arrives_again(arrival, Duration::from_secs(1));
    assert_eq!(
        asked(&out),
        vec![(1, block.hash, 1)],
        "nothing is out for the block, so it is asked for"
    );
}

/// The store held every body a block names, so the owner sent no 2016:
/// the block is complete and offered, and nobody was asked.
#[test]
fn a_block_the_store_completed_is_offered() {
    let mut world = World::new();
    let block = world.block_with_section(1310);
    assert_eq!(asked(&world.announce(&block)).len(), 1);
    let out = world.drive(
        Event::HeldBundleBodies {
            session: 1,
            block: block.hash,
            bodies: vec![block.bundle.as_bytes().to_vec()],
            asked: false,
        },
        Duration::ZERO,
    );
    assert!(closed(&out).is_empty());
    assert_eq!(offered(&out), vec![block.hash]);
    assert!(!world.sync.awaiting.contains_key(&block.hash));
}

/// Whether `out` goes after `hash` again: a body span names it, its bundle
/// body is asked for, or it is offered.
fn pursued(out: &[Command<u8>], hash: BlockHash) -> bool {
    offered(out).contains(&hash)
        || asked(out).iter().any(|(_, block, _)| *block == hash)
        || out.iter().any(|command| {
            matches!(command, Command::RequestBodies { request, .. }
                if request.hashes.contains(hash.as_bytes()))
        })
}

/// A block being filled whose bundle wait runs out: the fill ends with its
/// one announcer passed over, nobody is closed, and the block is the body
/// planner's again within the same step, as a block with the same section
/// and nothing listed is.
///
/// Red edit: in the model's step, leave out handing `expire_waiting`'s
/// hashes to `bodies_dropped`. The fill outlives its wait, and the step's
/// fill check fails.
#[test]
fn a_listing_block_whose_bundle_wait_runs_out_is_left_to_the_body_planner() {
    let mut world = World::new();
    world.open(2);
    let block = world.listing_block_with_section(900);
    let out = world.announce(&block);
    assert_eq!(asked(&out), vec![(1, block.hash, 1)]);
    assert!(world.sync.fills.contains_key(&block.hash));
    let out = world.drive(Event::Room { seats: 4 }, AWAITING_AGE);
    assert!(closed(&out).is_empty(), "{out:?}");
    assert!(world.sync.awaiting.is_empty(), "the wait is dropped");
    assert!(!world.sync.fills.contains_key(&block.hash), "the fill ends");
    assert!(pursued(&out, block.hash), "asked for again: {out:?}");
}

/// A block being filled that its announcer sends at that session's wait
/// bound: it does not wait, the fill ends, and the block is the body
/// planner's. It shares its height with the blocks that fill the bound,
/// and its listed transactions are signed afresh in each test process, so
/// its hash differs from run to run, and so does whether the planner
/// fetches it in this step. Either way nothing else accounts for it.
///
/// Red edit: in `hold_or_await`, return no hash at the per-session bound.
/// The fill outlives a body that never waited, and the step's fill check
/// fails.
#[test]
fn a_listing_block_at_its_announcers_wait_bound_is_left_to_the_body_planner() {
    let mut world = World::new();
    world.open(2);
    for n in 0..AWAITING_PER_SESSION {
        let block = world.block_with_section(300 + u32::try_from(n).expect("small"));
        world.announce(&block);
    }
    let block = world.listing_block_with_section(399);
    let out = world.announce(&block);
    assert!(asked(&out).is_empty(), "at its bound: {out:?}");
    assert!(!world.sync.awaiting.contains_key(&block.hash));
    assert!(!world.sync.fills.contains_key(&block.hash), "the fill ends");
    assert!(
        pursued(&out, block.hash) || !world.sync.body_accounted(block.hash),
        "the block is the body planner's: {out:?}"
    );
}

/// A block being filled that arrives with every wait place taken: it does
/// not wait, the fill ends, and the block is the body planner's. It is a
/// sibling of the first block waiting, and its listed transactions are
/// signed afresh in each test process, so its hash differs from run to
/// run, and so does whether the planner fetches it in this step. Either
/// way nothing else accounts for it.
///
/// Red edit: in `hold_or_await`, return no hash at the total bound. The
/// fill outlives a body that never waited, and the step's fill check
/// fails.
#[test]
fn a_listing_block_at_the_total_wait_bound_is_left_to_the_body_planner() {
    let mut world = World::new();
    let first = world.block_with_section(400);
    world.announce(&first);
    let template = world
        .sync
        .awaiting
        .get(&first.hash)
        .expect("the first block waits")
        .arrival
        .clone();
    let since = world.start;
    for n in 1..AWAITING_TOTAL {
        let mut arrival = template.clone();
        arrival.session = 2 + u8::try_from(n % 4).expect("small");
        let key = BlockHash::from_bytes([u8::try_from(n).expect("small"); 32]);
        world.sync.awaiting.insert(
            key,
            super::Waiting {
                asked: std::collections::BTreeMap::from([(
                    arrival.session,
                    super::Sender::Announced,
                )]),
                arrival,
                since,
            },
        );
    }
    let block = world.listing_block_with_section(401);
    let out = world.announce(&block);
    assert!(asked(&out).is_empty(), "the set is full: {out:?}");
    assert!(!world.sync.awaiting.contains_key(&block.hash));
    assert!(!world.sync.fills.contains_key(&block.hash), "the fill ends");
    assert!(
        pursued(&out, block.hash) || !world.sync.body_accounted(block.hash),
        "the block is the body planner's: {out:?}"
    );
}

/// A block being filled waits for its bundle body, and its first
/// announcer stays silent. Sessions that announce it a second later each
/// join its wait and are asked for the bundle body at once, as the
/// senders of a block that lists nothing are: the wait is not served one
/// announcer at a time, each after the last one's wait runs out. Each is
/// kept as an announcer of the fill too.
///
/// Red edit: in `announced_again`, leave out `join_wait` for a block being
/// filled. Sessions 2 and 3 are only recorded, and no 2016 goes to them.
#[test]
fn a_listing_block_with_a_silent_first_announcer_has_the_next_asked_for_its_bundle_body_at_once() {
    let mut world = World::new();
    world.open(2);
    world.open(3);
    let block = world.listing_block_with_section(920);
    let out = world.announce(&block);
    assert_eq!(asked(&out), vec![(1, block.hash, 1)]);
    for session in [2, 3] {
        let out = world.drive(
            Event::Announce {
                session,
                body: block.body.clone(),
            },
            Duration::from_secs(1),
        );
        assert_eq!(asked(&out), vec![(session, block.hash, 1)], "{out:?}");
        assert!(closed(&out).is_empty(), "{out:?}");
    }
    let waiting = world.sync.awaiting.get(&block.hash).expect("it waits");
    assert_eq!(
        waiting.asked.keys().copied().collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    let fill = world
        .sync
        .fills
        .get(&block.hash)
        .expect("it is being filled");
    assert_eq!(fill.announcers, vec![1, 2, 3]);
}

/// A block being filled that waited for its bundle body is offered with
/// it, found short, and asked for what is missing. Once the reply fills
/// it, it is offered again with the bundle body it already has: it does
/// not wait, and the bundle body is not asked for again.
///
/// Red edit: in `fill_missing`, leave out keeping the offered copy's
/// bundle bodies. The filled block waits again, and a second 2016 goes
/// out.
#[test]
fn a_filled_block_is_offered_again_with_the_bundle_body_it_waited_for() {
    let mut world = World::new();
    let block = world.listing_block_with_section(921);
    let out = world.announce(&block);
    assert_eq!(asked(&out), vec![(1, block.hash, 1)]);
    let bundle = block.bundle.as_bytes().to_vec();
    let out = world.drive(
        Event::BundleBodies {
            session: 1,
            block: block.hash,
            bodies: vec![bundle.clone()],
        },
        Duration::from_secs(1),
    );
    let tag = out
        .iter()
        .find_map(|command| match command {
            Command::Offer { arrivals } => arrivals
                .iter()
                .find(|arrival| arrival.header.hash() == block.hash)
                .map(|arrival| arrival.tag),
            _ => None,
        })
        .unwrap_or_else(|| panic!("offered once its bundle body came: {out:?}"));
    let out = world.drive(
        Event::Entry {
            tag,
            outcome: crate::Outcome::MissingBodies {
                indices: vec![0, 1, 2],
            },
        },
        Duration::from_secs(2),
    );
    assert!(
        out.iter()
            .any(|command| matches!(command, Command::RequestMissingTxs { session: 1, .. })),
        "the announcer is asked: {out:?}"
    );
    let out = world.drive(
        Event::MissingTxs {
            session: 1,
            block: block.hash,
            txs: block.txs.clone(),
        },
        Duration::from_secs(3),
    );
    assert!(
        asked(&out).is_empty(),
        "the bundle body is asked again: {out:?}"
    );
    let carried = out
        .iter()
        .find_map(|command| match command {
            Command::Offer { arrivals } => arrivals
                .iter()
                .find(|arrival| arrival.header.hash() == block.hash)
                .map(|arrival| arrival.body.bundle_bodies.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("offered again once filled: {out:?}"));
    assert_eq!(carried, vec![bundle]);
    assert!(closed(&out).is_empty(), "{out:?}");
}

/// A block waiting for its bundle bodies is movement toward `H*`, not a
/// stall (Rick's review, 2026-12-31). The block is announced on main's
/// tip, so the node is `Arriving` and wants it; its 2016 is out, nothing
/// else is in flight, and the entry has seats. `stalled` is false while
/// the wait lasts.
///
/// Red edit: in `Sync::stalled`, leave out the `awaiting` check. The
/// waiting block is read as a stall.
#[test]
fn a_block_waiting_for_its_bundle_bodies_is_not_a_stall() {
    let mut world = World::new();
    let block = world.block_with_section(900);
    let out = world.announce(&block);
    assert!(
        world.sync.awaiting.contains_key(&block.hash),
        "the block waits for its bundle body: {out:?}"
    );
    assert_eq!(
        world.sync.state(),
        crate::SyncState::Arriving,
        "the node wants the block"
    );
    assert_eq!(world.sync.seats, Some(4), "the entry has room");
    assert!(
        world.sync.held.is_empty() && world.sync.outstanding.is_empty(),
        "the entry holds nothing: only the wait moves"
    );
    assert!(
        !world.sync.stalled(),
        "a block waiting for its bundle bodies is movement: {out:?}"
    );
}
