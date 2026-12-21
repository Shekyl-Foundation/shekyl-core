// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The opening's bound and the proofs it waits for (CS-Q2 step 8 (b),
//! amended 2026-12-20). The bound limits what the peers deliver, not this
//! node's proving. When it passes, each session's delivered headers still
//! to prove are recorded, and the opening resolves once those are proven,
//! cut from their run, or their session has closed. Headers delivered
//! later, and sessions opened later, never extend it.
//!
//! Found on the testnet (shekyl-dev #65): a new node asked for 3,530
//! headers, had them in 0.3 s, and proved the first 2,112 in one job that
//! outlasted the bound. It reported synced at height 0 for about three
//! minutes.

#![cfg(test)]

use std::time::Instant;

use shekyl_chain_rules::harness::fixture::{candidate_on, chain_of};
use shekyl_chain_rules::harness::MockSubstrate;
use shekyl_chain_rules::{form_header, AtHeight, HeaderView, Tip, Trust};
use shekyl_draw_rng::RelayRng;
use shekyl_levin::PortableMap;
use shekyl_types::{BlockHash, BlockHeight, Timestamp};
use shekyl_wire::{Block, PowBlob};

use crate::model::{Event, Job, Opening, Proved, Sync, HEADERS_PER_PROOF_JOB};
use crate::peer::Run;
use crate::proof::{fixed, open_claim};
use crate::{Command, ProveItem, SyncState};

struct NoDraw;

impl RelayRng for NoDraw {
    fn next_u64(&mut self) -> u64 {
        0
    }
}

/// A far wall clock, so no header is from the future.
pub(crate) const WALL: Timestamp = Timestamp::from_raw(u64::MAX / 4);

/// `count` headers chained on `parent`, each 120 s after the one before.
pub(crate) fn headers_on(
    block: &mut Block,
    parent: BlockHash,
    mut when: u64,
    count: usize,
) -> Vec<Vec<u8>> {
    let mut previous = parent;
    let mut pows = Vec::with_capacity(count);
    for _ in 0..count {
        block.header.previous = previous;
        when = when.saturating_add(120);
        block.header.timestamp = when;
        let pow = block.pow_blob();
        previous = PowBlob::read(&pow).expect("preimage").identity();
        pows.push(pow);
    }
    pows
}

pub(crate) fn page(blobs: Vec<Vec<u8>>, more: bool) -> Vec<u8> {
    shekyl_levin::ResponseHeaders {
        blobs,
        tip_work: u128::MAX,
        more,
    }
    .store()
    .expect("the headers encode")
}

/// Every proof job in `out`, in order.
pub(crate) fn jobs(out: &[Command<u8>]) -> Vec<(Job, Vec<ProveItem>)> {
    out.iter()
        .filter_map(|command| match command {
            Command::Prove { job, items, .. } => Some((*job, items.clone())),
            _ => None,
        })
        .collect()
}

/// The job's headers, formed as the executor forms them.
pub(crate) fn answer(items: &[ProveItem]) -> Vec<Proved> {
    let substrate = MockSubstrate {
        clock: WALL,
        ..MockSubstrate::default()
    };
    items
        .iter()
        .map(|item| {
            let pow = PowBlob::read(&item.pow).expect("preimage");
            Proved::Formed(Box::new(
                form_header(
                    &pow,
                    &item.rule_set,
                    &substrate,
                    item.seed,
                    item.target,
                    item.attempt,
                )
                .expect("the mock answers")
                .expect("the header forms"),
            ))
        })
        .collect()
}

/// The opening's deadline id, while it is open.
fn deadline_of<R>(sync: &Sync<u8, R>) -> u64 {
    let Opening::Open { id } = sync.opening else {
        panic!("the first session starts the opening: {:?}", sync.opening);
    };
    id
}

/// The model these tests drive.
type Model = Sync<u8, Box<dyn Fn(BlockHeight) -> shekyl_chain_rules::RuleSet>>;

/// [`on_chain`] over blocks 0 to 7.
fn on_main(
    test: impl FnOnce(
        &mut Model,
        &dyn Fn(&mut Model, Event<u8>) -> Vec<Command<u8>>,
        &dyn Fn(&mut Model, u8),
        Tip,
        u64,
        Block,
    ),
) {
    on_chain(8, test);
}

/// Main is `blocks` blocks, with the model at its tip. Runs `test` with
/// the model, a step function, main's tip and a block to build headers
/// from.
fn on_chain(
    blocks: u64,
    test: impl FnOnce(
        &mut Model,
        &dyn Fn(&mut Model, Event<u8>) -> Vec<Command<u8>>,
        &dyn Fn(&mut Model, u8),
        Tip,
        u64,
        Block,
    ),
) {
    let rules = fixed(1, 64);
    let main = chain_of(blocks);
    let block = candidate_on(&main, Vec::new()).block;
    let schedule: Box<dyn Fn(BlockHeight) -> shekyl_chain_rules::RuleSet> =
        Box::new(move |_| rules);
    let mut sync = Sync::new(Trust::UNPINNED, schedule);
    sync.set_wall(WALL);
    main.with_view(|view| {
        let tip = view.tip().expect("main answers").expect("a tip");
        let when = match view.header_at(tip.height).expect("main answers") {
            AtHeight::Recorded(record) => record.header.timestamp,
            AtHeight::AboveTip => panic!("the tip is on main"),
        };
        let step = |sync: &mut Sync<u8, _>, event: Event<u8>| {
            let mut out = Vec::new();
            sync.handle(event, &view, Instant::now(), &mut NoDraw, &mut out)
                .expect("the view answers");
            out
        };
        let open = |sync: &mut Sync<u8, _>, session: u8| open_claim(sync, &view, session);
        step(&mut sync, Event::Tip { tip });
        test(&mut sync, &step, &open, tip, when, block);
    });
}

/// **A node whose peer's headers are still being proved when the bound
/// passes does not report synced.** An honest node behind goes
/// `NoView → Behind → Synced`, with no `Synced` before the first verified
/// headers. The headers are here and only this node's own hashing is
/// outstanding, so the bound, which is for a peer that does not deliver,
/// says nothing of them. The proof answers, and the node is `Behind`.
///
/// Red edit: resolve the opening at its deadline whatever is in hand.
#[test]
fn the_opening_waits_for_the_headers_in_hand_when_its_bound_passes() {
    on_main(|sync, step, open, tip, when, mut block| {
        open(sync, 1);
        let id = deadline_of(sync);
        let asked = step(
            sync,
            Event::Headers {
                session: 1,
                bytes: page(headers_on(&mut block, tip.hash, when, 3), false),
            },
        );
        let [(job, items)] = jobs(&asked).try_into().expect("one job");
        assert_eq!(sync.state(), SyncState::NoView);

        let passed = step(
            sync,
            Event::Deadline {
                session: 1,
                request: id,
            },
        );
        assert_eq!(sync.opening, Opening::Proving);
        assert_eq!(sync.state(), SyncState::NoView, "nothing is verified yet");
        assert!(
            !passed
                .iter()
                .any(|command| matches!(command, Command::Publish { .. })),
            "{passed:?}"
        );

        let results = answer(&items);
        step(sync, Event::Proven { job, results });
        assert_eq!(sync.opening, Opening::Resolved);
        assert!(
            matches!(sync.state(), SyncState::Behind { .. }),
            "{:?}",
            sync.state()
        );
    });
}

/// **Headers delivered after the bound do not extend the opening.** The
/// session's first page is being proved when the bound passes; its next
/// page arrives after. The opening resolves when the first page's proof
/// answers, while the second page's is still to run: a peer that keeps
/// sending cannot hold the node in `NoView`.
///
/// Red edit: record what each session owes when the opening settles,
/// not at its bound.
#[test]
fn headers_delivered_after_the_bound_do_not_extend_the_opening() {
    on_main(|sync, step, open, tip, when, mut block| {
        open(sync, 1);
        let id = deadline_of(sync);
        let mut pows = headers_on(&mut block, tip.hash, when, 6);
        let later = pows.split_off(3);
        let first = step(
            sync,
            Event::Headers {
                session: 1,
                bytes: page(pows, true),
            },
        );
        let [(job, items)] = jobs(&first).try_into().expect("one job");
        assert!(
            first
                .iter()
                .any(|command| matches!(command, Command::RequestHeaders { session: 1, .. })),
            "the run is followed: {first:?}"
        );
        step(
            sync,
            Event::Deadline {
                session: 1,
                request: id,
            },
        );
        assert_eq!(sync.opening, Opening::Proving);

        let second = step(
            sync,
            Event::Headers {
                session: 1,
                bytes: page(later, false),
            },
        );
        assert!(jobs(&second).is_empty(), "one proof at a time: {second:?}");
        assert_eq!(sync.opening, Opening::Proving);

        let results = answer(&items);
        let next = step(sync, Event::Proven { job, results });
        assert_eq!(
            sync.opening,
            Opening::Resolved,
            "the later page held the opening"
        );
        let [(_, rest)] = jobs(&next).try_into().expect("the later page is proved");
        assert_eq!(rest.len(), 3);
    });
}

/// **A header delivered after the bound does not share the last owed
/// header's job.** 257 headers are in hand at the bound: a full job in
/// flight and one more. 255 arrive after it. The next job is the one owed
/// header alone, and the opening resolves when it answers; the later 255
/// are the job after. Together they would be one full job, and the opening
/// would wait for all of it.
///
/// Red edit: do not end a job at the owed header.
#[test]
fn a_job_ends_at_the_last_header_the_opening_waits_for() {
    on_main(|sync, step, open, tip, when, mut block| {
        let full = HEADERS_PER_PROOF_JOB;
        open(sync, 1);
        let id = deadline_of(sync);
        let mut pows = headers_on(&mut block, tip.hash, when, 2 * full);
        let later = pows.split_off(full + 1);
        let headers = |pows, more| Event::Headers {
            session: 1,
            bytes: page(pows, more),
        };
        let first = step(sync, headers(pows, true));
        let [(job, items)] = jobs(&first).try_into().expect("one job");
        assert_eq!(items.len(), full);
        step(
            sync,
            Event::Deadline {
                session: 1,
                request: id,
            },
        );
        step(sync, headers(later, false));

        let results = answer(&items);
        let next = step(sync, Event::Proven { job, results });
        let [(job, items)] = jobs(&next).try_into().expect("one job");
        assert_eq!(items.len(), 1, "the owed header is proved alone");
        assert_eq!(sync.opening, Opening::Proving);

        let results = answer(&items);
        let last = step(sync, Event::Proven { job, results });
        assert_eq!(sync.opening, Opening::Resolved);
        let [(_, items)] = jobs(&last).try_into().expect("one job");
        assert_eq!(items.len(), full - 1, "the later page is the job after");
    });
}

/// **A session opened after the bound does not hold the opening.** Its
/// claim states more work and its request is unanswered, but the opening
/// waits only for what the sessions open at its bound had delivered.
///
/// Red edit: settle the opening past its bound as before it, on every
/// session's answer.
#[test]
fn a_session_opened_after_the_bound_does_not_hold_the_opening() {
    on_main(|sync, step, open, tip, when, mut block| {
        open(sync, 1);
        let id = deadline_of(sync);
        let asked = step(
            sync,
            Event::Headers {
                session: 1,
                bytes: page(headers_on(&mut block, tip.hash, when, 3), false),
            },
        );
        let [(job, items)] = jobs(&asked).try_into().expect("one job");
        step(
            sync,
            Event::Deadline {
                session: 1,
                request: id,
            },
        );
        open(sync, 2);
        assert_eq!(sync.opening, Opening::Proving);

        let results = answer(&items);
        step(sync, Event::Proven { job, results });
        assert_eq!(sync.opening, Opening::Resolved);
    });
}

/// **A session that closes owes the opening nothing.** Its headers will
/// not be proved, so the opening stops waiting for them. The other
/// session delivered nothing by the bound, so nothing holds it, and the
/// node, with no verified headers heavier than its tip, is `Synced`: the
/// stalling liar's case, bounded by the deadline as before.
///
/// No red edit: what a session owes is on its own record, which leaves
/// with it. The test holds that design.
#[test]
fn a_session_that_closes_owes_the_opening_nothing() {
    on_main(|sync, step, open, tip, when, mut block| {
        open(sync, 1);
        open(sync, 2);
        let id = deadline_of(sync);
        step(
            sync,
            Event::Headers {
                session: 1,
                bytes: page(headers_on(&mut block, tip.hash, when, 3), false),
            },
        );
        step(
            sync,
            Event::Deadline {
                session: 1,
                request: id,
            },
        );
        assert_eq!(sync.opening, Opening::Proving);
        step(sync, Event::SessionClosed { session: 1 });
        assert_eq!(sync.opening, Opening::Resolved);
        assert_eq!(sync.state(), SyncState::Synced);
    });
}

/// **A header its run no longer holds is not owed.** The slot's handover
/// cuts the old holder's run back while its proof is in flight, and a slot
/// run can give way to another chain at the same heights. Either way the
/// recorded header will not be proved, so the opening stops waiting for
/// it. The run is changed in place here: a peer whose run is being proved
/// toward `H*` is asked only for its continuation, and a page that starts
/// another chain closes it.
///
/// Red edits, one per case: read a header the run does not hold as owed;
/// compare the height and not the hash.
#[test]
fn a_header_its_run_no_longer_holds_is_not_owed() {
    let cut: fn(&mut Run) = |run| run.chain.checked.truncate(2);
    let other: fn(&mut Run) = |run| run.chain.checked[2].hash = BlockHash::NULL;
    for (case, change) in [("cut back", cut), ("another chain", other)] {
        on_main(|sync, step, open, tip, when, mut block| {
            open(sync, 1);
            let id = deadline_of(sync);
            step(
                sync,
                Event::Headers {
                    session: 1,
                    bytes: page(headers_on(&mut block, tip.hash, when, 3), false),
                },
            );
            step(
                sync,
                Event::Deadline {
                    session: 1,
                    request: id,
                },
            );
            assert_eq!(sync.opening, Opening::Proving, "{case}");
            let run = sync
                .peers
                .get_mut(&1)
                .and_then(|peer| peer.run.as_mut())
                .expect("the run is being proved");
            change(run);
            assert!(run.proof().is_some(), "{case}: the proof is in flight");
            step(sync, Event::Tip { tip });
            assert_eq!(sync.opening, Opening::Resolved, "{case}");
        });
    }
}

/// **Header proof jobs hold at most [`HEADERS_PER_PROOF_JOB`] headers**
/// (CS-Q2 step 3, amended 2026-12-20). A job answers all at once, so its
/// size is how long the node waits for its first verified headers. 2,300
/// headers above main's tip at 7 cross one seed change, at 2113. Heights 8
/// to 2112 hash under block 0's seed: eight full jobs, then the 57 left
/// before the change. The branch's own seed, block 2048, is earned by then
/// and proves the last 195.
///
/// Red edit: drop the cap.
#[test]
fn header_proof_jobs_are_capped() {
    const COUNT: usize = 2_300;
    on_main(|sync, step, open, tip, when, mut block| {
        open(sync, 1);
        let pows = headers_on(&mut block, tip.hash, when, COUNT);
        let mut out = step(
            sync,
            Event::Headers {
                session: 1,
                bytes: page(pows, false),
            },
        );
        let mut sizes = Vec::new();
        let mut height = tip.height.to_raw() + 1;
        while let Some((job, items)) = jobs(&out).into_iter().next() {
            sizes.push(items.len());
            height += u64::try_from(items.len()).expect("a count");
            let results = answer(&items);
            out = step(sync, Event::Proven { job, results });
        }
        let full = HEADERS_PER_PROOF_JOB;
        let mut expected = vec![full; 8];
        expected.extend([57, 195]);
        assert_eq!(sizes, expected);
        assert_eq!(
            height,
            tip.height.to_raw() + 1 + COUNT as u64,
            "every header proved"
        );
        assert!(matches!(sync.state(), SyncState::Behind { .. }));
    });
}

/// **A job ends where the seed changes, with both seeds on main.** Main's
/// tip is block 2100, so block 0 and block 2048 are both its own, and both
/// seeds are earned before the run starts. The headers to 2112 name the
/// first and those from 2113 the second. A job is hashed under one seed, so
/// one that ran past the change would hash an honest peer's headers under
/// the wrong one. [`header_proof_jobs_are_capped`] crosses the change too,
/// but there the second seed is not earned yet, which ends the job by
/// itself.
///
/// Red edit: end the job only where a seed is not earned.
#[test]
fn a_job_ends_where_the_seed_changes() {
    on_chain(2_101, |sync, step, open, tip, when, mut block| {
        open(sync, 1);
        let mut out = step(
            sync,
            Event::Headers {
                session: 1,
                bytes: page(headers_on(&mut block, tip.hash, when, 50), false),
            },
        );
        let mut sizes = Vec::new();
        let mut seeds = Vec::new();
        while let Some((job, seed, items)) = out.iter().find_map(|command| match command {
            Command::Prove {
                job, seed, items, ..
            } => Some((*job, *seed, items.clone())),
            _ => None,
        }) {
            assert!(
                items.iter().all(|item| item.seed == seed),
                "a header is hashed under a seed it does not name"
            );
            sizes.push(items.len());
            seeds.push(seed);
            let results = answer(&items);
            out = step(sync, Event::Proven { job, results });
        }
        assert_eq!(sizes, [12, 38], "2101 to 2112, then 2113 to 2150");
        assert_ne!(seeds[0], seeds[1]);
    });
}

/// **A run that is not being hashed owes the opening nothing.** A fork
/// below the tip that does not yet beat `H*` is kept for its continuation
/// and not hashed: no proof of it will answer, only a later page could
/// make it hashed, and a later page never extends the opening. Otherwise
/// a peer that answers each follow-up with one more such header, just
/// inside its deadline, holds the node in `NoView` a header deadline per
/// header.
///
/// Red edit: let a run with no proof in flight owe the opening.
#[test]
fn a_run_not_being_hashed_owes_the_opening_nothing() {
    let rules = fixed(1, 64);
    let main = chain_of(8);
    let mut block = candidate_on(&main, Vec::new()).block;
    let mut sync = Sync::new(Trust::UNPINNED, move |_| rules);
    sync.set_wall(WALL);
    main.with_view(|view| {
        let tip = view.tip().expect("main answers").expect("a tip");
        let step = |sync: &mut Sync<u8, _>, event: Event<u8>| {
            let mut out = Vec::new();
            sync.handle(event, &view, Instant::now(), &mut NoDraw, &mut out)
                .expect("the view answers");
            out
        };
        step(&mut sync, Event::Tip { tip });
        open_claim(&mut sync, &view, 1);
        let id = deadline_of(&sync);
        let AtHeight::Recorded(five) = view
            .header_at(BlockHeight::from_raw(5))
            .expect("main answers")
        else {
            panic!("main holds 5");
        };
        let fork = headers_on(&mut block, five.hash, five.header.timestamp + 1, 1);
        let asked = step(
            &mut sync,
            Event::Headers {
                session: 1,
                bytes: page(fork, true),
            },
        );
        assert!(jobs(&asked).is_empty(), "the fork is not hashed: {asked:?}");
        assert!(
            asked
                .iter()
                .any(|command| matches!(command, Command::RequestHeaders { session: 1, .. })),
            "the fork is followed: {asked:?}"
        );
        step(
            &mut sync,
            Event::Deadline {
                session: 1,
                request: id,
            },
        );
        assert_eq!(sync.opening, Opening::Resolved);
    });
}
