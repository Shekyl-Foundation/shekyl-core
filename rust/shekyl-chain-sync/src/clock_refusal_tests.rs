// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Headers past this node's clock (CEN-C1), at the three places the model
//! judges one: a page, a proof that answers after the clock moved back, and
//! an announced block. Each closes the session as any refused header does
//! (CS-Q2 step 3), and each is recorded first with what the clock and the
//! peer's chain said, for the owner to tell the operator.

#![cfg(test)]

use shekyl_chain_rules::harness::MockSubstrate;
use shekyl_chain_rules::{form_header, CenRow};
use shekyl_difficulty::FTL_SECONDS;
use shekyl_types::Timestamp;
use shekyl_wire::{BlockBody, PowBlob};

use crate::mid_sync_tests::{one, Node};
use crate::model::{Event, Proved};
use crate::opening_proof_tests::{jobs, page};
use crate::{AheadOfClock, CloseCause, Command};

/// The headers are this far apart.
const SPACING: u64 = 120;

/// The records and the closes, in the order the model gave them.
#[derive(Debug, PartialEq, Eq)]
enum Told {
    Ahead(u8, AheadOfClock),
    Closed(u8, CloseCause),
}

fn told(out: &[Command<u8>]) -> Vec<Told> {
    out.iter()
        .filter_map(|command| match command {
            Command::AheadOfClock { session, dated } => Some(Told::Ahead(*session, *dated)),
            Command::Close { session, cause } => Some(Told::Closed(*session, cause.clone())),
            _ => None,
        })
        .collect()
}

/// The timestamp of the `nth` header above main's tip.
fn dated(node: &Node, nth: u64) -> u64 {
    node.main.last().expect("a tip").header.timestamp + nth * SPACING
}

/// The clock at which the `nth` header above the tip is exactly at the
/// limit, and the one after it is past it.
fn clock_allowing(node: &Node, nth: u64) -> Timestamp {
    Timestamp::from_raw(dated(node, nth) - FTL_SECONDS)
}

fn refused_at(node: &Node, session: u8, header: u64, newest: u64, clock: Timestamp) -> Vec<Told> {
    vec![
        Told::Ahead(
            session,
            AheadOfClock {
                header: Timestamp::from_raw(dated(node, header)),
                newest: Timestamp::from_raw(dated(node, newest)),
                clock,
            },
        ),
        Told::Closed(session, CloseCause::HeaderRefused(CenRow::C1)),
    ]
}

/// **A page that runs past the clock closes its session, and the record
/// carries the page's newest header.** Ten headers, the clock allows five:
/// the sixth is refused, and the tenth says how far the peer's chain goes.
/// A page the clock allows whole is proved and nothing is recorded.
///
/// Red edits: record the refused header as the newest; drop the record.
#[test]
fn a_page_past_the_clock_records_its_newest_header_and_closes() {
    let mut node = Node::synced();
    let clock = clock_allowing(&node, 5);
    node.sync.set_wall(clock);
    let bytes = page(node.headers(10), false);
    let out = node.step(Event::Headers { session: 1, bytes });
    assert_eq!(told(&out), refused_at(&node, 1, 6, 10, clock));
    assert!(jobs(&out).is_empty());

    let mut node = Node::synced();
    let clock = clock_allowing(&node, 10);
    node.sync.set_wall(clock);
    let bytes = page(node.headers(10), false);
    let out = node.step(Event::Headers { session: 1, bytes });
    assert_eq!(told(&out), []);
    assert_eq!(jobs(&out).len(), 1);
}

/// **A header admitted on a right clock and proved on one set back is
/// refused by the clock the proof read**, and the record carries that
/// clock and the run's newest header.
///
/// Red edit: record the model's clock, which the event before the proof
/// set.
#[test]
fn a_proof_on_a_clock_set_back_records_the_clock_it_read() {
    let mut node = Node::synced();
    let right = clock_allowing(&node, 100);
    node.sync.set_wall(right);
    let bytes = page(node.headers(10), false);
    let (job, items) = one(jobs(&node.step(Event::Headers { session: 1, bytes })));
    let back = clock_allowing(&node, 5);
    let substrate = MockSubstrate {
        clock: back,
        ..Default::default()
    };
    let results = items
        .iter()
        .map(|item| {
            let pow = PowBlob::read(&item.pow).expect("the preimage parses");
            let formed = form_header(
                &pow,
                &item.rule_set,
                &substrate,
                item.seed,
                item.target,
                item.attempt,
            )
            .expect("the substrate answers")
            .expect("the proof meets the target");
            Proved::Formed(Box::new(formed))
        })
        .collect();
    let out = node.step(Event::Proven { job, results });
    assert_eq!(told(&out), refused_at(&node, 1, 6, 10, back));
}

/// **An announced block past the clock closes its session and is
/// recorded; one exactly at the limit is proved.**
#[test]
fn an_announced_block_past_the_clock_is_recorded_and_closes() {
    for past in [0, 1] {
        let mut node = Node::synced();
        let limit = clock_allowing(&node, 1);
        let clock = Timestamp::from_raw(limit.to_raw() - past);
        node.sync.set_wall(clock);
        node.headers(1);
        let body = BlockBody {
            block: crate::proof::serialized(&node.block),
            txs: Vec::new(),
            bundle_references: Vec::new(),
            bundle_bodies: Vec::new(),
        };
        let out = node.step(Event::Announce { session: 1, body });
        if past == 0 {
            assert_eq!(told(&out), []);
            assert_eq!(jobs(&out).len(), 1);
        } else {
            assert_eq!(told(&out), refused_at(&node, 1, 1, 1, clock));
            assert!(jobs(&out).is_empty());
        }
    }
}

/// **A record moves no state.** The states a node passes through as the
/// clock closes its sessions, one after the other, are those it passes
/// through when a page that does not link closes them.
///
/// Red edit: derive a state from the record.
#[test]
fn a_refusal_by_the_clock_moves_no_state() {
    let states = |by_clock: bool| {
        let mut node = Node::synced();
        if by_clock {
            node.sync.set_wall(clock_allowing(&node, 0));
        } else {
            node.sync.set_wall(clock_allowing(&node, 10));
        }
        [1, 2].map(|session| {
            let mut blobs = node.headers(10);
            if !by_clock {
                blobs.remove(5);
            }
            let bytes = page(blobs, false);
            let out = node.step(Event::Headers { session, bytes });
            let closed = match told(&out).as_slice() {
                [Told::Ahead(..), Told::Closed(_, cause)] if by_clock => cause.clone(),
                [Told::Closed(_, cause)] if !by_clock => cause.clone(),
                other => panic!("one close: {other:?}"),
            };
            assert_eq!(closed == CloseCause::HeaderRefused(CenRow::C1), by_clock);
            node.sync.state()
        })
    };
    assert_eq!(states(true), states(false));
    assert_eq!(
        states(true)[0],
        crate::SyncState::Synced,
        "one session left"
    );
}
