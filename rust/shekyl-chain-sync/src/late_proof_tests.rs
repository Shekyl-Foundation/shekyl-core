// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A header's block can connect, from another session, while the header's
//! proof runs. The header is then on main when the proof answers, and `T`
//! holds only what main does not (CS-Q2).

#![cfg(test)]

use std::time::Instant;

use shekyl_chain_rules::harness::fixture::{candidate_on, chain_of};
use shekyl_chain_rules::harness::MockSubstrate;
use shekyl_chain_rules::{
    form_header, AtHeight, HeaderRecord, HeaderView, IncludingBlocks, RuleSet, Trust,
};
use shekyl_difficulty::CumulativeDifficulty;
use shekyl_draw_rng::RelayRng;
use shekyl_levin::PortableMap;
use shekyl_types::{BlockHeight, Timestamp};
use shekyl_wire::PowBlob;

use crate::model::{Event, Proved, Sync};
use crate::proof::{fixed, open_claim};
use crate::scenarios::Prefix;
use crate::{Command, SpanOn};

struct NoDraw;

impl RelayRng for NoDraw {
    fn next_u64(&mut self) -> u64 {
        0
    }
}

fn drive<R: Fn(BlockHeight) -> RuleSet>(
    sync: &mut Sync<u8, R>,
    main: &Prefix<'_>,
    event: Event<u8>,
) -> Vec<Command<u8>> {
    let mut out = Vec::new();
    sync.handle(event, main, Instant::now(), &mut NoDraw, &mut out)
        .expect("the view answers");
    out
}

/// Main is blocks 0 to 7. A session serves headers 8, 9 and 10, and block 8
/// connects while their proofs run. Header 8 does not enter `T`, so 9 is
/// anchored on main's tip and the bodies of 9 and 10 are asked for on the
/// local chain.
///
/// With header 8 in `T`, its branch forks at 7 and the span is that
/// branch's. The store holds block 8 on main and no such branch, so the
/// span's cap never reads, the request is never sent, and only a new tip
/// clears it: a node behind its peers asks for nothing again.
///
/// Red edit: insert without reading main.
#[test]
fn a_header_whose_block_connected_while_it_was_proved_does_not_enter_t() {
    let rules = fixed(1, 64);
    let fixture = chain_of(8);
    let mut block = candidate_on(&fixture, Vec::new()).block;
    let wall = Timestamp::from_raw(u64::MAX / 4);
    let substrate = MockSubstrate {
        clock: wall,
        ..MockSubstrate::default()
    };
    let mut records: Vec<HeaderRecord> = fixture.with_view(|view| {
        (0..8)
            .map(
                |height| match view.header_at(BlockHeight::from_raw(height)) {
                    Ok(AtHeight::Recorded(record)) => record,
                    _ => panic!("main has height {height}"),
                },
            )
            .collect()
    });
    let parent = records.last().expect("eight records").clone();
    let mut previous = parent.hash;
    let mut when = parent.header.timestamp;
    let mut pows = Vec::new();
    let mut served = Vec::new();
    for step in 1..=3u32 {
        block.header.previous = previous;
        when = when.saturating_add(120);
        block.header.timestamp = when;
        let pow = block.pow_blob();
        previous = PowBlob::read(&pow).expect("preimage").identity();
        pows.push(pow);
        served.push(HeaderRecord {
            hash: previous,
            header: block.header.clone(),
            cumulative_difficulty: CumulativeDifficulty::from_raw(
                parent.cumulative_difficulty.to_raw() + u128::from(step),
            ),
        });
    }

    let mut sync = Sync::new(Trust::UNPINNED, move |_| rules);
    sync.set_wall(wall);
    let main = Prefix(&records);
    let tip = main.tip().expect("main answers").expect("a tip");
    drive(&mut sync, &main, Event::Tip { tip });
    open_claim(&mut sync, &main, 1);
    let bytes = shekyl_levin::ResponseHeaders {
        blobs: pows,
        tip_work: u128::MAX,
        more: false,
    }
    .store()
    .expect("the headers encode");
    let out = drive(&mut sync, &main, Event::Headers { session: 1, bytes });
    let (job, items) = out
        .into_iter()
        .find_map(|command| match command {
            Command::Prove { job, items, .. } => Some((job, items)),
            _ => None,
        })
        .expect("the headers are proven");
    assert_eq!(items.len(), 3, "one job proves the three");
    let results = items
        .iter()
        .map(|item| {
            let pow = PowBlob::read(&item.pow).expect("preimage");
            let formed = form_header(
                &pow,
                &item.rule_set,
                &substrate,
                item.seed,
                item.target,
                item.attempt,
            )
            .expect("the mock answers")
            .expect("the header forms");
            Proved::Formed(Box::new(formed))
        })
        .collect();

    // Block 8 connects before the proofs answer.
    records.push(served[0].clone());
    let main = Prefix(&records);
    let tip = main.tip().expect("main answers").expect("a tip");
    assert_eq!(tip.hash, served[0].hash);
    drive(&mut sync, &main, Event::Tip { tip });
    drive(&mut sync, &main, Event::Proven { job, results });

    assert!(!sync.contains_header(served[0].hash), "8 is on main");
    assert!(sync.contains_header(served[1].hash), "9 is not");
    assert_eq!(sync.selected().hash, served[2].hash, "10 is H*");
    let on = drive(&mut sync, &main, Event::Room { seats: 4 })
        .iter()
        .find_map(|command| match command {
            Command::RequestBodies { on, .. } => Some(*on),
            _ => None,
        })
        .expect("the bodies above the tip are wanted");
    assert_eq!(
        on,
        SpanOn::LocalChain {
            blocks: IncludingBlocks::new(BlockHeight::from_raw(9), BlockHeight::from_raw(10))
                .expect("upward"),
        }
    );
}
