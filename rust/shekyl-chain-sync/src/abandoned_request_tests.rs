// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A new `H*` withdraws the header request in flight: its locator is
//! stale, and its place stays until the link releases it. The peer still
//! owes that request its answer. The answer is to a request this node
//! made, so it is not the peer's fault. It arrives under its request's
//! id, which the model is not judging, and the owner frees the place; the
//! answer to the request built then is judged.

#![cfg(test)]

use std::time::{Duration, Instant};

use shekyl_chain_rules::harness::fixture::{candidate_on, chain_of};
use shekyl_chain_rules::{AtHeight, HeaderRecord, HeaderView, Trust};
use shekyl_difficulty::CumulativeDifficulty;
use shekyl_draw_rng::RelayRng;
use shekyl_levin::PortableMap;
use shekyl_types::{BlockHash, BlockHeight, ChainCount};
use shekyl_wire::{Block, PowBlob};

use crate::model::{CloseCause, Event, Sync};
use crate::proof::fixed;
use crate::scenarios::Prefix;
use crate::{Command, PeerClaim};

struct NoDraw;

impl RelayRng for NoDraw {
    fn next_u64(&mut self) -> u64 {
        0
    }
}

fn response(blobs: &[Vec<u8>], tip_work: u128, more: bool) -> Vec<u8> {
    shekyl_levin::ResponseHeaders {
        blobs: blobs.to_vec(),
        tip_work,
        more,
    }
    .store()
    .expect("the headers encode")
}

fn closes(out: &[Command<u8>]) -> Vec<&CloseCause> {
    out.iter()
        .filter_map(|command| match command {
            Command::Close { cause, .. } => Some(cause),
            _ => None,
        })
        .collect()
}

fn requests(out: &[Command<u8>]) -> Vec<u64> {
    out.iter()
        .filter_map(|command| match command {
            Command::RequestHeaders { session: 1, id, .. } => Some(*id),
            _ => None,
        })
        .collect()
}

/// Main is 8 blocks. Session 1 claims 14 and is asked for headers. Before
/// its answer arrives this node connects its own block `X1` (a miner's
/// case): `H*` moves, and the request is withdrawn. The answer is `X1..X6`
/// from main's block 7, well formed for the locator it was asked with.
///
/// The model awaits that answer no longer, so the owner drops it: no
/// close, nothing judged. The request that replaced it is answered with
/// the same page, and that answer is judged: `X1` is held, `X2..X6` are
/// the run. Red edit: in `Sync::reselect`, keep the request in flight
/// when `H*` moves — the stale request is still awaited, and its page is
/// judged against a locator this node has left.
///
/// Before 2026-11-03 the withdrawn request was forgotten. Its answer
/// matched no request and closed the session at
/// `HeadersForm(ParentUnrequested)`, a fault charged to a peer that did
/// what it was asked. In the three-miner rehearsal (#1237) the node's own
/// blocks connected once a second, and every header request in flight
/// across one of them cost the session.
#[test]
fn a_withdrawn_request_is_awaited_no_longer_and_its_replacement_is_judged() {
    let rules = fixed(1, 64);
    let fixture = chain_of(8);
    let template = candidate_on(&fixture, Vec::new()).block;
    let mut sync = Sync::new(Trust::UNPINNED, move |_| rules);
    let wall = shekyl_types::Timestamp::from_raw(u64::MAX / 4);
    sync.set_wall(wall);
    let base: Vec<HeaderRecord> = fixture.with_view(|view| {
        (0..8)
            .map(
                |height| match view.header_at(BlockHeight::from_raw(height)) {
                    Ok(AtHeight::Recorded(record)) => record,
                    _ => panic!("main has height {height}"),
                },
            )
            .collect()
    });
    let tip_record = base.last().expect("eight records").clone();
    let tip_work = tip_record.cumulative_difficulty.to_raw();
    let above = tip_work + 6;
    let mut block = template;
    let mut when = tip_record.header.timestamp;
    let mut previous = tip_record.hash;
    let mut x_blocks: Vec<Block> = Vec::new();
    let mut x_records = Vec::new();
    for index in 0..6u128 {
        block.header.previous = previous;
        when = when.saturating_add(120);
        block.header.timestamp = when;
        previous = PowBlob::read(&block.pow_blob())
            .expect("preimage")
            .identity();
        x_records.push(HeaderRecord {
            hash: previous,
            header: block.header.clone(),
            cumulative_difficulty: CumulativeDifficulty::from_raw(tip_work + 1 + index),
        });
        x_blocks.push(block.clone());
    }
    let x_pows: Vec<Vec<u8>> = x_blocks.iter().map(Block::pow_blob).collect();

    let drive = |sync: &mut Sync<u8, _>, view: &Prefix<'_>, event: Event<u8>| {
        let mut out = Vec::new();
        sync.step(event, view, Instant::now(), &mut NoDraw, &mut out)
            .expect("the view answers");
        out
    };

    // Session 1 is above this node and is asked.
    let view = Prefix(&base);
    let tip = view.tip().expect("answers").expect("a tip");
    drive(&mut sync, &view, Event::Tip { tip });
    drive(&mut sync, &view, Event::Room { seats: 4 });
    let mut out = drive(
        &mut sync,
        &view,
        Event::SessionOpened {
            session: 1,
            transit: Duration::from_secs(1),
            direction: crate::Direction::Outbound,
        },
    );
    sync.step_claim(
        1,
        PeerClaim {
            count: ChainCount::from_raw(14),
            work: CumulativeDifficulty::from_raw(above),
            top: BlockHash::NULL,
        },
        &view,
        Instant::now(),
        &mut NoDraw,
        &mut out,
    )
    .expect("the claim is a chain");
    let first = requests(&out);
    assert_eq!(first.len(), 1, "session 1 is asked once: {out:?}");

    // This node's own `X1` connects before the answer: `H*` moves.
    let mut records = base.clone();
    records.push(x_records[0].clone());
    let view = Prefix(&records);
    let tip = view.tip().expect("answers").expect("a tip");
    let out = drive(&mut sync, &view, Event::Tip { tip });
    assert!(closes(&out).is_empty(), "a new tip closes nothing: {out:?}");
    assert!(
        requests(&out).is_empty(),
        "the withdrawn request keeps its place: {out:?}"
    );
    assert!(
        !sync.awaits(1, first[0]),
        "the withdrawn request's answer is nobody's"
    );

    // The link delivers that answer and frees the place. The model builds
    // the next locator then, and awaits that one.
    let out = drive(
        &mut sync,
        &view,
        Event::HeaderPlaceFreed {
            session: 1,
            request: first[0],
        },
    );
    let later = requests(&out);
    assert_eq!(
        later.len(),
        1,
        "the place freeing builds one request: {later:?}"
    );
    assert_ne!(later[0], first[0], "the replacement is a new request");
    assert!(
        sync.awaits(1, later[0]),
        "the replacement's answer is awaited"
    );
    assert_eq!(sync.run_len(1), 0, "nothing is judged yet");

    // The answer to the replacement is judged: `X1` is held, `X2..X6` run.
    let out = drive(
        &mut sync,
        &view,
        Event::Headers {
            session: 1,
            bytes: response(&x_pows, above, false),
        },
    );
    assert!(
        closes(&out).is_empty(),
        "the page is well formed for the new locator: {:?}",
        closes(&out)
    );
    assert_eq!(sync.run_len(1), 5, "X2..X6 are the run");
    assert!(
        out.iter()
            .any(|command| matches!(command, Command::Prove { .. })),
        "the run is being proven: {out:?}"
    );
}

/// A session's follow-up is asked from one point, and then from another
/// before the first is answered. The first's place stays until the link
/// releases it, and the second point is asked then: the model awaits the
/// second's answer and no longer the first's, so the owner drops the
/// first's answer when it comes, under its own id, and the session is not
/// judged by a page it was asked for at another point.
///
/// Red edit: in `Sync::awaits`, take any id as the session's follow-up
/// while one is out (an answer told from another by its session alone).
/// The first request's answer is then judged against the second's
/// locator, which closed an honest session at
/// `HeadersForm(ParentUnrequested)`.
#[test]
fn a_follow_up_asked_again_replaces_the_first_and_only_its_answer_is_awaited() {
    let rules = fixed(1, 64);
    let fixture = chain_of(8);
    let mut sync = Sync::new(Trust::UNPINNED, move |_| rules);
    sync.set_wall(shekyl_types::Timestamp::from_raw(u64::MAX / 4));
    let base: Vec<HeaderRecord> = fixture.with_view(|view| {
        (0..8)
            .map(
                |height| match view.header_at(BlockHeight::from_raw(height)) {
                    Ok(AtHeight::Recorded(record)) => record,
                    _ => panic!("main has height {height}"),
                },
            )
            .collect()
    });
    let view = Prefix(&base);
    let now = Instant::now();
    let mut out = Vec::new();
    for event in [
        Event::Tip {
            tip: view.tip().expect("answers").expect("a tip"),
        },
        Event::Room { seats: 4 },
        Event::SessionOpened {
            session: 1,
            transit: Duration::from_secs(1),
            direction: crate::Direction::Outbound,
        },
    ] {
        sync.step(event, &view, now, &mut NoDraw, &mut out)
            .expect("the view answers");
    }

    // Each follow-up is wanted, then planned at the end of the next call.
    out.clear();
    for (height, at) in [(6, 6), (7, 7)] {
        sync.follow_up(1, (BlockHeight::from_raw(height), base[at].hash));
        sync.step(Event::Room { seats: 4 }, &view, now, &mut NoDraw, &mut out)
            .expect("the view answers");
    }
    let asked = requests(&out);
    assert_eq!(
        asked.len(),
        1,
        "the first follow-up keeps the place: {out:?}"
    );
    assert!(closes(&out).is_empty(), "asking again closes nobody");
    assert!(
        !sync.awaits(1, asked[0]),
        "the replaced follow-up's answer is nobody's"
    );
    let mut out = Vec::new();
    sync.step(
        Event::HeaderPlaceFreed {
            session: 1,
            request: asked[0],
        },
        &view,
        now,
        &mut NoDraw,
        &mut out,
    )
    .expect("the view answers");
    let next = requests(&out);
    assert_eq!(
        next.len(),
        1,
        "the freed place asks the second point: {out:?}"
    );
    assert_ne!(next[0], asked[0], "the second goes under its own id");
    assert!(sync.awaits(1, next[0]), "the second's answer is awaited");
}
