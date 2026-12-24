// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The session's command table is the one bound on the body requests a
//! session holds (`shekyl_levin::REQUESTS_IN_FLIGHT_BODIES`; Rick,
//! 2026-12-22 and 2026-12-23). The body planner asks it for room at its
//! choice of a session ([`CommandTables`]) and keeps no count of its own:
//! each test here passes [`Sync::handle`] a table of its own.

#![cfg(test)]

use std::cell::Cell;
use std::time::Instant;

use shekyl_chain_rules::{HeaderView, RuleSet};
use shekyl_types::BlockHeight;

use crate::model::{Command, CommandTables, Event, Sync};
use crate::relay_tests::with_two_headers;
use crate::scenarios::{bodies, coinbase, request_for, NoDraw};

/// The session that served the two headers.
const SESSION: u8 = 1;

/// A table whose answer for every session the test sets.
struct Table(Cell<bool>);

impl CommandTables<u8> for Table {
    fn has_room_for_bodies(&self, _session: u8) -> bool {
        self.0.get()
    }
}

/// [`Sync::handle`] under `table`.
fn drive<'id, H>(
    sync: &mut Sync<u8, fn(BlockHeight) -> RuleSet>,
    view: &H,
    table: &Table,
    event: Event<u8>,
) -> Vec<Command<u8>>
where
    H: HeaderView<'id>,
    H::Fault: std::fmt::Debug,
{
    let mut out = Vec::new();
    sync.handle(event, view, table, Instant::now(), &mut NoDraw, &mut out)
        .expect("the view answers");
    out
}

/// The id of the body request in `out`.
fn request_id(out: &[Command<u8>]) -> u64 {
    out.iter()
        .find_map(|command| match command {
            Command::RequestBodies { id, .. } => Some(*id),
            _ => None,
        })
        .expect("a body request")
}

/// The hold-back, at the planner's call: a session whose table has no room
/// for a body request is not planned a span, though it covers what is
/// wanted and the model has nothing out on it. When the table has room
/// the span is planned on it.
///
/// Red edit: plan without asking the table (drop the
/// `has_room_for_bodies` check in `find_source`, `runs/bodies.rs`); the
/// span is planned on the session whose table is full.
#[test]
fn a_session_whose_table_has_no_room_is_not_planned_a_span() {
    with_two_headers(|sync, view, (_, first), _| {
        let table = Table(Cell::new(false));
        let out = drive(sync, view, &table, Event::Room { seats: 1 });
        assert!(
            request_for(&out).is_none(),
            "a span was planned on a session whose table is full: {out:?}"
        );
        assert_eq!(sync.spans_in_flight(), 0);

        table.0.set(true);
        let out = drive(sync, view, &table, Event::Room { seats: 1 });
        assert_eq!(
            request_for(&out),
            Some((SESSION, vec![*first.as_bytes()])),
            "room returned and the span was not planned: {out:?}"
        );
    });
}

/// The model holds a session to no figure of its own. Under a table with
/// room it plans a second span on a session that has one out, and each
/// answer ends the span it names, in either order. The node's total
/// (`BODY_REQUESTS_IN_FLIGHT`) still counts them both.
///
/// Red edit: skip a session with a span out in `find_source`
/// (`!state.spans.is_empty()`); the second span is not planned.
#[test]
fn the_model_plans_what_the_table_admits_and_matches_answers_by_id() {
    with_two_headers(|sync, view, (first_raw, first), (second_raw, second)| {
        let table = Table(Cell::new(true));
        let out = drive(sync, view, &table, Event::Room { seats: 1 });
        assert_eq!(request_for(&out), Some((SESSION, vec![*first.as_bytes()])));
        let first_id = request_id(&out);

        let out = drive(sync, view, &table, Event::Room { seats: 1 });
        assert_eq!(
            request_for(&out),
            Some((SESSION, vec![*second.as_bytes()])),
            "the table had room and the model held the session back: {out:?}"
        );
        let second_id = request_id(&out);
        assert_eq!(sync.spans_in_flight(), 2);
        assert!(sync.awaits(SESSION, first_id) && sync.awaits(SESSION, second_id));

        // The later request's answer first: it ends that span alone.
        let out = answer(sync, view, &table, second_id, second_raw);
        assert!(closes(&out).is_empty(), "{out:?}");
        assert!(sync.awaits(SESSION, first_id), "the wrong span ended");
        assert!(!sync.awaits(SESSION, second_id));
        let out = answer(sync, view, &table, first_id, first_raw);
        assert!(closes(&out).is_empty(), "{out:?}");
        assert_eq!(sync.spans_in_flight(), 0);
    });
}

fn answer<'id, H>(
    sync: &mut Sync<u8, fn(BlockHeight) -> RuleSet>,
    view: &H,
    table: &Table,
    request: u64,
    raw: Vec<u8>,
) -> Vec<Command<u8>>
where
    H: HeaderView<'id>,
    H::Fault: std::fmt::Debug,
{
    drive(
        sync,
        view,
        table,
        Event::Bodies {
            session: SESSION,
            request,
            bytes: bodies(vec![coinbase(raw)], Vec::new(), Vec::new()),
        },
    )
}

fn closes(out: &[Command<u8>]) -> Vec<&Command<u8>> {
    out.iter()
        .filter(|command| matches!(command, Command::Close { .. }))
        .collect()
}
