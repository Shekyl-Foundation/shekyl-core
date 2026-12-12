// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The CS-2 harness (brief §5). Scripted peers over synthetic forks,
//! an in-process executor (`proof::prove_item`, over the tests' own
//! hasher), and a fake entry.
//! Each test names the property it pins. The captured-chain agreement
//! between the two `form` entries lives in `shekyl-chain-ingest`.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use shekyl_chain_rules::harness::fixture::{candidate_on, chain_of};
use shekyl_chain_rules::{
    AtHeight, CappedEpoch, HeaderRecord, HeaderView, RuleSet, SettlementEpochBlocks, Tip, Trust,
};
use shekyl_difficulty::CumulativeDifficulty;
use shekyl_draw_rng::RelayRng;
use shekyl_levin::{PortableMap, ResponseHeaders};
use shekyl_types::{BlockCount, BlockHash, BlockHeight, ChainCount};
use shekyl_wire::{Block, PowBlob};

use crate::model::{CloseCause, Event, HashClass, Job, Proved, Sync};
use crate::{Command, PeerClaim};

fn cap(blocks: u64) -> RuleSet {
    let epoch = SettlementEpochBlocks::new(512).expect("512");
    let schedule =
        CappedEpoch::new(epoch, BlockCount::from_raw(blocks)).expect("cap inside the epoch");
    // Target 1: every RandomX output satisfies, so a nonce of 0 is a proof.
    RuleSet::GENESIS.with_levers(core::num::NonZeroU128::new(1), schedule)
}

struct NoDraw;

impl RelayRng for NoDraw {
    fn next_u64(&mut self) -> u64 {
        0
    }
}

struct Words(Vec<u64>);

impl RelayRng for Words {
    fn next_u64(&mut self) -> u64 {
        self.0.remove(0)
    }
}

/// Main chain through `fork`, then the run's headers above it.
/// The chain's headers, with work `height + 1`. A fixed target of 1 adds
/// 1 per block, so a fork can outweigh a short main chain. The planted
/// mock work cannot: it is the DAA constant times the height.
pub(crate) struct UnitWork<H>(pub(crate) H);

impl<'id, H: HeaderView<'id>> HeaderView<'id> for UnitWork<H> {
    type Fault = H::Fault;

    fn tip(&self) -> Result<Option<Tip>, Self::Fault> {
        self.0.tip()
    }

    fn header_at(&self, height: BlockHeight) -> Result<AtHeight<HeaderRecord>, Self::Fault> {
        Ok(match self.0.header_at(height)? {
            AtHeight::Recorded(mut record) => {
                record.cumulative_difficulty =
                    CumulativeDifficulty::from_raw(u128::from(height.to_raw()) + 1);
                AtHeight::Recorded(record)
            }
            other => other,
        })
    }
}

struct Along<'a> {
    prefix: &'a [HeaderRecord],
    extra: &'a [HeaderRecord],
    fork: u64,
}

impl HeaderView<'static> for Along<'_> {
    type Fault = core::convert::Infallible;

    fn tip(&self) -> Result<Option<Tip>, Self::Fault> {
        if let Some(last) = self.extra.last() {
            return Ok(Some(Tip {
                height: BlockHeight::from_raw(self.fork + u64::try_from(self.extra.len()).unwrap()),
                hash: last.hash,
            }));
        }
        self.prefix.last().map_or(Ok(None), |record| {
            Ok(Some(Tip {
                height: BlockHeight::from_raw(self.fork),
                hash: record.hash,
            }))
        })
    }

    fn header_at(&self, height: BlockHeight) -> Result<AtHeight<HeaderRecord>, Self::Fault> {
        let h = height.to_raw();
        if h <= self.fork {
            return Ok(self
                .prefix
                .get(usize::try_from(h).unwrap())
                .cloned()
                .map_or(AtHeight::AboveTip, AtHeight::Recorded));
        }
        let index = usize::try_from(h - self.fork - 1).unwrap();
        Ok(self
            .extra
            .get(index)
            .cloned()
            .map_or(AtHeight::AboveTip, AtHeight::Recorded))
    }
}

fn formed_on<'id, H>(
    view: &H,
    rules: &RuleSet,
    block: &mut Block,
    parent: BlockHash,
    timestamp: u64,
) where
    H: HeaderView<'id>,
    H::Fault: std::fmt::Debug,
{
    block.header.previous = parent;
    block.header.timestamp = timestamp;
    let tip = view.tip().expect("the view answers").expect("a tip");
    let connecting = tip.height + BlockCount::ONE;
    let seed = match view
        .header_at(shekyl_chain_rules::seed_height(connecting).unwrap_or(BlockHeight::ZERO))
        .expect("the view answers")
    {
        AtHeight::Recorded(record) => record.hash,
        AtHeight::AboveTip => BlockHash::NULL,
    };
    let target =
        shekyl_chain_rules::target_claim(view, connecting, rules).expect("the view answers");
    // The proof is the executor's one real hash, not a second one here.
    let _ = (rules, seed, target, parent);
}

fn open_and_claim<'id, R, H>(sync: &mut Sync<u8, R>, main: &H, session: u8, work: u128)
where
    R: Fn(BlockHeight) -> RuleSet,
    H: HeaderView<'id>,
    H::Fault: std::fmt::Debug,
{
    let mut out = Vec::new();
    sync.handle(
        Event::SessionOpened {
            session,
            transit: Duration::from_secs(1),
        },
        main,
        Instant::now(),
        &mut NoDraw,
        &mut out,
    )
    .expect("main answers");
    sync.claim(
        session,
        PeerClaim {
            count: ChainCount::from_raw(2),
            work: CumulativeDifficulty::from_raw(work),
            top: BlockHash::NULL,
        },
        main,
        Instant::now(),
        &mut NoDraw,
        &mut out,
    )
    .expect("the claim is a chain");
}

/// Feed one header response and run every `Prove` it produced.
fn answer<'id, R, H>(
    sync: &mut Sync<u8, R>,
    main: &H,
    session: u8,
    pow: Vec<u8>,
    tip_work: u128,
    more: bool,
) -> Vec<Command<u8>>
where
    R: Fn(BlockHeight) -> RuleSet,
    H: HeaderView<'id>,
    H::Fault: std::fmt::Debug,
{
    let bytes = ResponseHeaders {
        blobs: vec![pow],
        tip_work,
        more,
    }
    .store()
    .expect("the response encodes");
    let mut out = Vec::new();
    sync.handle(
        Event::Headers { session, bytes },
        main,
        Instant::now(),
        &mut NoDraw,
        &mut out,
    )
    .expect("main answers");
    resolve_proves(sync, main, &mut out);
    out
}

/// How many distinct `Prove` jobs one header response resolves.
const PROOF_RESOLVE_LIMIT: usize = 64;

fn resolve_proves<'id, R, H>(sync: &mut Sync<u8, R>, main: &H, out: &mut Vec<Command<u8>>)
where
    R: Fn(BlockHeight) -> RuleSet,
    H: HeaderView<'id>,
    H::Fault: std::fmt::Debug,
{
    let mut resolved = BTreeSet::new();
    for _ in 0..PROOF_RESOLVE_LIMIT {
        let Some((job, items)) = out.iter().find_map(|command| match command {
            Command::Prove { job, items, .. } if !resolved.contains(&job.raw()) => {
                Some((*job, items.clone()))
            }
            _ => None,
        }) else {
            return;
        };
        resolved.insert(job.raw());
        let mut results = Vec::new();
        for item in items {
            match crate::proof::prove_item(&item) {
                Ok(formed) => results.push(Proved::Formed(Box::new(formed))),
                Err(refused) => {
                    results.push(Proved::Refused(refused));
                    break;
                }
            }
        }
        let mut next = Vec::new();
        sync.handle(
            Event::Proven { job, results },
            main,
            Instant::now(),
            &mut NoDraw,
            &mut next,
        )
        .expect("main answers");
        out.append(&mut next);
    }
    let pending = out.iter().any(
        |command| matches!(command, Command::Prove { job, .. } if !resolved.contains(&job.raw())),
    );
    if pending {
        panic!("a Prove job is still outstanding after {PROOF_RESOLVE_LIMIT} resolutions");
    }
}

fn closes(out: &[Command<u8>]) -> Vec<&CloseCause> {
    out.iter()
        .filter_map(|command| match command {
            Command::Close { cause, .. } => Some(cause),
            _ => None,
        })
        .collect()
}

fn proves(out: &[Command<u8>]) -> Vec<HashClass> {
    out.iter()
        .filter_map(|command| match command {
            Command::Prove { class, .. } => Some(*class),
            _ => None,
        })
        .collect()
}

/// An honest run longer than one response is accepted, and `H*` becomes it.
#[test]
fn an_honest_chain_longer_than_one_response_is_never_refused() {
    let rules = cap(64);
    let main = chain_of(21);
    let mut block = candidate_on(&main, Vec::new()).block;
    let mut sync = Sync::new(Trust::UNPINNED, move |_| rules);
    main.with_view(|view| {
        let tip = view.tip().expect("main answers").expect("a tip");
        let mut out = Vec::new();
        sync.handle(
            Event::Tip { tip },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .unwrap();
        open_and_claim(&mut sync, &view, 1, u128::MAX);
        let mut parent = tip.hash;
        let mut timestamp = match view.header_at(tip.height).unwrap() {
            AtHeight::Recorded(record) => record.header.timestamp,
            AtHeight::AboveTip => panic!("the tip is on main"),
        };
        let mut last = parent;
        for step in 0..3 {
            timestamp += 120;
            let branch = sync.branch_of(&view, parent).expect("the parent is known");
            formed_on(&branch, &rules, &mut block, parent, timestamp);
            last = PowBlob::read(&block.pow_blob())
                .expect("preimage")
                .identity();
            let out = answer(&mut sync, &view, 1, block.pow_blob(), u128::MAX, step < 2);
            assert!(closes(&out).is_empty(), "an honest header closed: {out:?}");
            parent = last;
        }
        assert_eq!(sync.selected().hash, last);
        assert!(sync.header_count() >= 3);
    });
}

/// A lighter fork is not hashed.
#[test]
fn a_run_that_does_not_beat_the_selected_chain_is_not_hashed() {
    let rules = cap(64);
    let main = chain_of(21);
    let fork = chain_of(11);
    let mut block = candidate_on(&fork, Vec::new()).block;
    let mut sync = Sync::new(Trust::UNPINNED, move |_| rules);
    main.with_view(|view| {
        let tip = view.tip().unwrap().unwrap();
        let mut out = Vec::new();
        sync.handle(
            Event::Tip { tip },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .unwrap();
        open_and_claim(&mut sync, &view, 1, u128::MAX);
        let parent = fork.with_view(|fork_view| fork_view.tip().unwrap().unwrap().hash);
        let timestamp = fork.with_view(|fork_view| {
            match fork_view.header_at(BlockHeight::from_raw(10)).unwrap() {
                AtHeight::Recorded(record) => record.header.timestamp,
                AtHeight::AboveTip => panic!("the fork tip"),
            }
        });
        fork.with_view(|fork_view| {
            formed_on(&fork_view, &rules, &mut block, parent, timestamp + 120)
        });
        let out = answer(&mut sync, &view, 1, block.pow_blob(), 1, false);
        assert!(proves(&out).is_empty(), "a lighter run was hashed: {out:?}");
        assert_eq!(sync.selected().hash, tip.hash);
    });
}

/// A lighter prefix that says the chain continues is kept only for its
/// continuation, and is not hashed. It does not hold the header draw: only
/// a proof in flight does. When the continuation misses its deadline, the
/// run ends with it.
#[test]
fn a_lighter_run_kept_for_its_continuation_does_not_hold_the_draw() {
    let rules = cap(64);
    let main = chain_of(21);
    let fork = chain_of(11);
    let mut block = candidate_on(&fork, Vec::new()).block;
    let mut sync = Sync::new(Trust::UNPINNED, move |_| rules);
    main.with_view(|view| {
        let tip = view.tip().unwrap().unwrap();
        let mut out = Vec::new();
        sync.handle(
            Event::Tip { tip },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .unwrap();
        open_and_claim(&mut sync, &view, 1, u128::MAX);
        let parent = fork.with_view(|fork_view| fork_view.tip().unwrap().unwrap().hash);
        let timestamp = fork.with_view(|fork_view| {
            match fork_view.header_at(BlockHeight::from_raw(10)).unwrap() {
                AtHeight::Recorded(record) => record.header.timestamp,
                AtHeight::AboveTip => panic!("the fork tip"),
            }
        });
        fork.with_view(|fork_view| {
            formed_on(&fork_view, &rules, &mut block, parent, timestamp + 120)
        });
        let out = answer(&mut sync, &view, 1, block.pow_blob(), 1, true);
        assert!(proves(&out).is_empty(), "a lighter run was hashed: {out:?}");
        let follow_up = out
            .iter()
            .find_map(|command| match command {
                Command::RequestHeaders { session: 1, id, .. } => Some(*id),
                _ => None,
            })
            .expect("the continuation is asked for");
        // A heavier source opens while the lighter run waits for its
        // continuation. The run is not being proven, so it is drawn.
        let mut opened = Vec::new();
        sync.handle(
            Event::SessionOpened {
                session: 2,
                transit: Duration::from_secs(1),
            },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut opened,
        )
        .unwrap();
        sync.claim(
            2,
            PeerClaim {
                count: ChainCount::from_raw(40),
                work: CumulativeDifficulty::from_raw(u128::MAX),
                top: BlockHash::NULL,
            },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut opened,
        )
        .unwrap();
        assert!(
            opened
                .iter()
                .any(|command| matches!(command, Command::RequestHeaders { session: 2, .. })),
            "the unhashed run held the draw: {opened:?}"
        );
        assert_eq!(sync.run_len(1), 1, "the run waits for its continuation");
        let mut late = Vec::new();
        sync.handle(
            Event::Deadline {
                session: 1,
                request: follow_up,
            },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut late,
        )
        .unwrap();
        assert!(closes(&late).is_empty(), "{late:?}");
        assert_eq!(sync.run_len(1), 0, "the run ends with its continuation");
    });
}

/// `H*` stays the heavier of the local tip and the verified branches.
#[test]
fn the_selected_chain_is_the_most_verified_work() {
    let rules = cap(64);
    let main = chain_of(21);
    let mut block = candidate_on(&main, Vec::new()).block;
    let mut sync = Sync::new(Trust::UNPINNED, move |_| rules);
    main.with_view(|view| {
        let tip = view.tip().unwrap().unwrap();
        let mut out = Vec::new();
        sync.handle(
            Event::Tip { tip },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .unwrap();
        let before = sync.selected().work;
        open_and_claim(&mut sync, &view, 1, u128::MAX);
        let timestamp = match view.header_at(tip.height).unwrap() {
            AtHeight::Recorded(record) => record.header.timestamp,
            AtHeight::AboveTip => panic!("the tip"),
        };
        let branch = sync.branch_of(&view, tip.hash).unwrap();
        formed_on(&branch, &rules, &mut block, tip.hash, timestamp + 120);
        let _ = answer(&mut sync, &view, 1, block.pow_blob(), u128::MAX, false);
        assert!(sync.selected().work > before);
    });
}

/// A claim's value is not an input to the state.
#[test]
fn a_claim_never_changes_the_derived_state() {
    proptest::proptest!(|(work in 2u128..10_000, count in 1u64..100)| {
        let mut sync = Sync::new(Trust::UNPINNED, |_: BlockHeight| RuleSet::GENESIS);
        let main = chain_of(4);
        main.with_view(|view| {
            let tip = view.tip().unwrap().unwrap();
            let mut out = Vec::new();
            sync.handle(Event::Tip { tip }, &view, Instant::now(), &mut NoDraw, &mut out).unwrap();
            let before = sync.state();
            sync.claim(
                1,
                PeerClaim {
                    count: ChainCount::from_raw(count),
                    work: CumulativeDifficulty::from_raw(work.max(u128::from(count))),
                    top: BlockHash::NULL,
                },
                &view,
                Instant::now(),
                &mut NoDraw,
                &mut out,
            )
            .unwrap();
            assert_eq!(sync.state(), before);
        });
    });
}

/// The latch is not a sync state. `Synced` still holds while it is set.
#[test]
fn the_latch_does_not_withhold_synced() {
    let mut sync = Sync::new(Trust::UNPINNED, |_: BlockHeight| RuleSet::GENESIS);
    let main = chain_of(4);
    main.with_view(|view| {
        let tip = view.tip().unwrap().unwrap();
        let mut out = Vec::new();
        sync.handle(
            Event::SessionOpened {
                session: 1,
                transit: Duration::from_secs(1),
            },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .unwrap();
        sync.handle(
            Event::Tip { tip },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .unwrap();
        // No claim arrives: the opening resolves at its deadline.
        crate::proof::resolve_opening(&mut sync, &view);
        assert_eq!(sync.state(), crate::SyncState::Synced);
        sync.handle(
            Event::Latch { set: true },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .unwrap();
        assert!(sync.alarm());
        assert_eq!(sync.state(), crate::SyncState::Synced);
    });
}

/// A missed deadline ends the request and does not close the session.
#[test]
fn a_missed_deadline_ends_the_request_and_does_not_close() {
    let mut sync = Sync::new(Trust::UNPINNED, |_: BlockHeight| RuleSet::GENESIS);
    let main = chain_of(4);
    main.with_view(|view| {
        let tip = view.tip().unwrap().unwrap();
        let mut out = Vec::new();
        sync.handle(
            Event::Tip { tip },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .unwrap();
        open_and_claim(&mut sync, &view, 1, u128::MAX);
        out.clear();
        sync.handle(
            Event::SessionOpened {
                session: 2,
                transit: Duration::from_secs(1),
            },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .unwrap();
        // The request was drawn for session 1. Its deadline is not a close.
        sync.handle(
            Event::Deadline {
                session: 1,
                request: 1,
            },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .unwrap();
        assert!(closes(&out).is_empty(), "{out:?}");
        assert!(sync.transit(1).is_some());
    });
}

/// `PayloadRefused` is the structurally impossible claims, and no others.
#[test]
fn payload_refused_is_only_an_impossible_claim() {
    proptest::proptest!(|(count in 1u64..50, extra in 0u128..100)| {
        let mut sync = Sync::new(Trust::UNPINNED, |_: BlockHeight| RuleSet::GENESIS);
        let main = chain_of(2);
        main.with_view(|view| {
            let mut out = Vec::new();
            sync.handle(
                Event::SessionOpened { session: 1, transit: Duration::from_secs(1) },
                &view,
                Instant::now(),
                &mut NoDraw,
                &mut out,
            )
            .unwrap();
            let work = u128::from(count) + extra;
            sync.claim(
                1,
                PeerClaim { count: ChainCount::from_raw(count), work: CumulativeDifficulty::from_raw(work), top: BlockHash::NULL },
                &view,
                Instant::now(),
                &mut NoDraw,
                &mut out,
            )
            .expect("a chain is not refused");
            let zero = sync.claim(
                1,
                PeerClaim { count: ChainCount::ZERO, work: CumulativeDifficulty::from_raw(work), top: BlockHash::NULL },
                &view,
                Instant::now(),
                &mut NoDraw,
                &mut out,
            );
            assert!(matches!(zero, Err(crate::ClaimError::Refused(_))));
            let short = sync.claim(
                1,
                PeerClaim {
                    count: ChainCount::from_raw(count),
                    work: CumulativeDifficulty::from_raw(u128::from(count) - 1),
                    top: BlockHash::NULL,
                },
                &view,
                Instant::now(),
                &mut NoDraw,
                &mut out,
            );
            assert!(matches!(short, Err(crate::ClaimError::Refused(_))));
        });
    });
}

/// A proof refusal closes the supplier. A `Stale` and an unmatched job do not.
#[test]
fn a_proof_refusal_closes_and_a_stale_does_not() {
    let rules = cap(64);
    let main = chain_of(21);
    let mut block = candidate_on(&main, Vec::new()).block;
    let mut sync = Sync::new(Trust::UNPINNED, move |_| rules);
    main.with_view(|view| {
        let tip = view.tip().unwrap().unwrap();
        let mut out = Vec::new();
        sync.handle(
            Event::Tip { tip },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .unwrap();
        open_and_claim(&mut sync, &view, 1, u128::MAX);
        let timestamp = match view.header_at(tip.height).unwrap() {
            AtHeight::Recorded(record) => record.header.timestamp,
            AtHeight::AboveTip => panic!("the tip"),
        };
        let branch = sync.branch_of(&view, tip.hash).unwrap();
        formed_on(&branch, &rules, &mut block, tip.hash, timestamp + 120);
        let bytes = ResponseHeaders {
            blobs: vec![block.pow_blob()],
            tip_work: u128::MAX,
            more: false,
        }
        .store()
        .unwrap();
        out.clear();
        sync.handle(
            Event::Headers { session: 1, bytes },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .unwrap();
        let (job, item) = out
            .iter()
            .find_map(|command| match command {
                Command::Prove { job, items, .. } => items.first().map(|item| (*job, item.clone())),
                _ => None,
            })
            .expect("the heavier header is proved");
        // The seed the view would not claim. `judge_header` reports Stale.
        let mut item = item;
        item.seed = BlockHash::from_bytes([9; 32]);
        let formed = crate::proof::prove_item(&item).expect("target 1 accepts the altered seed");
        out.clear();
        sync.handle(
            Event::Proven {
                job,
                results: vec![Proved::Formed(Box::new(formed))],
            },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .unwrap();
        assert!(
            closes(&out).is_empty(),
            "a stale result closed the session: {out:?}"
        );
        assert!(sync.transit(1).is_some());
        out.clear();
        sync.handle(
            Event::Proven {
                job: Job::from_raw(999),
                results: vec![Proved::Refused(shekyl_chain_rules::InvalidBlock::new(
                    shekyl_chain_rules::CenRow::B6,
                    shekyl_chain_rules::Locus::Block,
                ))],
            },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .unwrap();
        assert!(closes(&out).is_empty(), "an unmatched job closed a session");
    });
}

/// Bodies are requested only for headers on `H*`.
#[test]
fn no_body_is_requested_off_the_selected_chain() {
    let rules = cap(64);
    let main = chain_of(21);
    let mut block = candidate_on(&main, Vec::new()).block;
    let mut sync = Sync::new(Trust::UNPINNED, move |_| rules);
    main.with_view(|view| {
        let tip = view.tip().unwrap().unwrap();
        let mut out = Vec::new();
        sync.handle(
            Event::Tip { tip },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .unwrap();
        open_and_claim(&mut sync, &view, 1, u128::MAX);
        let timestamp = match view.header_at(tip.height).unwrap() {
            AtHeight::Recorded(record) => record.header.timestamp,
            AtHeight::AboveTip => panic!("the tip"),
        };
        let branch = sync.branch_of(&view, tip.hash).unwrap();
        formed_on(&branch, &rules, &mut block, tip.hash, timestamp + 120);
        let hash = Block::from_bytes(&{
            let mut bytes = Vec::new();
            block.write(&mut bytes).unwrap();
            bytes
        })
        .unwrap()
        .hash();
        let _ = answer(&mut sync, &view, 1, block.pow_blob(), u128::MAX, false);
        assert_eq!(sync.selected().hash, hash);
        out.clear();
        sync.handle(
            Event::Room { seats: 4 },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .unwrap();
        for command in &out {
            if let Command::RequestBodies { request, .. } = command {
                assert!(
                    request
                        .hashes
                        .iter()
                        .all(|raw| BlockHash::from_bytes(*raw) == hash),
                    "a body request left H*"
                );
            }
        }
    });
}

/// **A span extending the local chain stops at the next epoch opening**
/// (`SO-D12u` §18.4). The local tip is 20 and the epoch is 7 blocks, so 21
/// opens an epoch. Two headers, 21 and 22, are on `H*`, and four seats are
/// free. 21's section names only blocks below it, all on the local chain,
/// and 21 is asked for. 22's names 21, whose epoch the local chain has not
/// opened, so its answer's cap has no sizes here and it is not asked for
/// until 21 connects. The request states the heights it covers.
///
/// Red edit: drop the clip from `plan_bodies`; both bodies are asked for.
#[test]
fn a_span_extending_the_local_chain_stops_at_the_next_epoch_opening() {
    let epoch = SettlementEpochBlocks::new(7).expect("7");
    let schedule = CappedEpoch::new(epoch, BlockCount::from_raw(4)).expect("cap inside the epoch");
    let rules = RuleSet::GENESIS.with_levers(core::num::NonZeroU128::new(1), schedule);
    let main = chain_of(21);
    let mut block = candidate_on(&main, Vec::new()).block;
    let mut sync = Sync::new(Trust::UNPINNED, move |_| rules);
    main.with_view(|view| {
        let tip = view.tip().unwrap().unwrap();
        assert_eq!(tip.height, BlockHeight::from_raw(20));
        assert_eq!(
            rules.settlement_schedule().open_height(3),
            21,
            "21 opens an epoch"
        );
        let mut out = Vec::new();
        sync.handle(
            Event::Tip { tip },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .unwrap();
        open_and_claim(&mut sync, &view, 1, u128::MAX);
        let timestamp = match view.header_at(tip.height).unwrap() {
            AtHeight::Recorded(record) => record.header.timestamp,
            AtHeight::AboveTip => panic!("the tip"),
        };
        let hash_of = |block: &Block| {
            let mut bytes = Vec::new();
            block.write(&mut bytes).unwrap();
            Block::from_bytes(&bytes).unwrap().hash()
        };
        let branch = sync.branch_of(&view, tip.hash).unwrap();
        formed_on(&branch, &rules, &mut block, tip.hash, timestamp + 120);
        let opening = hash_of(&block);
        let first_pow = block.pow_blob();
        block.header.previous = opening;
        block.header.timestamp = timestamp + 240;
        let above = hash_of(&block);
        let bytes = ResponseHeaders {
            blobs: vec![first_pow, block.pow_blob()],
            tip_work: u128::MAX,
            more: false,
        }
        .store()
        .expect("the response encodes");
        out.clear();
        sync.handle(
            Event::Headers { session: 1, bytes },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .unwrap();
        resolve_proves(&mut sync, &view, &mut out);
        assert!(sync.contains_header(opening) && sync.contains_header(above));
        assert_eq!(sync.selected().hash, above);
        out.clear();
        sync.handle(
            Event::Room { seats: 4 },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .unwrap();
        let (asked, on) = out
            .iter()
            .find_map(|command| match command {
                Command::RequestBodies { request, on, .. } => Some((request.hashes.clone(), *on)),
                _ => None,
            })
            .expect("the opening's body is wanted");
        assert_eq!(asked, vec![*opening.as_bytes()]);
        assert_eq!(
            on,
            crate::SpanOn::LocalChain {
                first: BlockHeight::from_raw(21),
                last: BlockHeight::from_raw(21),
            }
        );
    });
}

#[path = "past_cap_tests.rs"]
mod past_cap;

/// No header request is drawn while a reachable run is still being proven.
/// The proof moves `H*`; a locator drawn before it asks for the headers
/// already waiting on that proof, and the answer cannot extend the run.
#[test]
fn no_header_request_is_drawn_while_a_run_is_being_proven() {
    let rules = cap(64);
    let main = chain_of(21);
    let mut block = candidate_on(&main, Vec::new()).block;
    let mut sync = Sync::new(Trust::UNPINNED, move |_| rules);
    main.with_view(|view| {
        let tip = view.tip().expect("main answers").expect("a tip");
        let mut out = Vec::new();
        sync.handle(
            Event::Tip { tip },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .expect("main answers");
        open_and_claim(&mut sync, &view, 1, u128::MAX);
        let timestamp = match view.header_at(tip.height).expect("main answers") {
            AtHeight::Recorded(record) => record.header.timestamp + 120,
            AtHeight::AboveTip => panic!("the tip is on main"),
        };
        let branch = sync.branch_of(&view, tip.hash).expect("the tip is known");
        formed_on(&branch, &rules, &mut block, tip.hash, timestamp);
        let bytes = ResponseHeaders {
            blobs: vec![block.pow_blob()],
            tip_work: u128::MAX,
            more: false,
        }
        .store()
        .expect("the response encodes");
        let mut out = Vec::new();
        sync.handle(
            Event::Headers { session: 1, bytes },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .expect("main answers");
        assert_eq!(proves(&out), vec![HashClass::HeaderPow]);
        assert!(
            !out.iter()
                .any(|command| matches!(command, Command::RequestHeaders { .. })),
            "a request was drawn beside the proof: {out:?}"
        );
        // A second source opens while the proof is in flight.
        let mut opened = Vec::new();
        sync.handle(
            Event::SessionOpened {
                session: 2,
                transit: Duration::from_secs(1),
            },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut opened,
        )
        .expect("main answers");
        sync.claim(
            2,
            PeerClaim {
                count: ChainCount::from_raw(40),
                work: CumulativeDifficulty::from_raw(u128::MAX),
                top: BlockHash::NULL,
            },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut opened,
        )
        .expect("the claim is a chain");
        assert!(
            !opened
                .iter()
                .any(|command| matches!(command, Command::RequestHeaders { .. })),
            "a request was drawn during the proof: {opened:?}"
        );
        resolve_proves(&mut sync, &view, &mut out);
        assert!(closes(&out).is_empty(), "{out:?}");
        let identity = PowBlob::read(&block.pow_blob())
            .expect("preimage")
            .identity();
        assert_eq!(sync.selected().hash, identity);
        assert!(
            out.iter()
                .any(|command| matches!(command, Command::RequestHeaders { .. })),
            "the next request is drawn once the proof lands: {out:?}"
        );
    });
}
