// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The session's command table is the one bound on the body requests a
//! session holds (`shekyl_levin::REQUESTS_IN_FLIGHT_BODIES`; Rick,
//! 2026-12-22 and 2026-12-23). The body planner asks it for room at its
//! choice of a session ([`CommandTables`]) and keeps no count of its own:
//! each test here passes [`Sync::handle`] a table of its own. The header
//! planner asks the same table for a 2011 place (Rick, 2026-12-26).

#![cfg(test)]

use std::cell::Cell;
use std::time::{Duration, Instant};

use shekyl_chain_rules::harness::fixture::chain_of;
use shekyl_chain_rules::{HeaderView, RuleSet, Trust};
use shekyl_difficulty::CumulativeDifficulty;
use shekyl_types::{BlockHash, BlockHeight, ChainCount};

use crate::claim::PeerClaim;
use crate::model::{Command, CommandTables, Event, Sync};
use crate::relay_tests::with_two_headers;
use crate::scenarios::{bodies, coinbase, request_for, target_one, NoDraw};

/// The session that served the two headers.
const SESSION: u8 = 1;

/// A table whose answer for every session the test sets: room for a
/// body request, and the header places free.
struct Table(Cell<bool>, Cell<usize>);

impl Table {
    /// Room for bodies as `bodies` says, and every header place free.
    fn bodies(bodies: bool) -> Self {
        Self(
            Cell::new(bodies),
            Cell::new(shekyl_levin::REQUESTS_IN_FLIGHT_HEADERS),
        )
    }

    /// No room for bodies, and `places` header places free.
    fn headers(places: usize) -> Self {
        Self(Cell::new(false), Cell::new(places))
    }
}

impl CommandTables<u8> for Table {
    fn has_room_for_bodies(&self, _session: u8) -> bool {
        self.0.get()
    }

    fn header_places(&self, _session: u8) -> usize {
        self.1.get()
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
        let table = Table::bodies(false);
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
        let table = Table::bodies(true);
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

/// The header requests in `out`, by session.
fn header_requests(out: &[Command<u8>]) -> Vec<u8> {
    out.iter()
        .filter_map(|command| match command {
            Command::RequestHeaders { session, .. } => Some(*session),
            _ => None,
        })
        .collect()
}

/// A fresh model following an eight-block main chain, with `SESSION`
/// open under `table`.
fn opened<'id, H>(view: &H, table: &Table) -> Sync<u8, fn(BlockHeight) -> RuleSet>
where
    H: HeaderView<'id>,
    H::Fault: std::fmt::Debug,
{
    let mut sync = Sync::new(Trust::UNPINNED, target_one as fn(BlockHeight) -> RuleSet);
    let tip = view.tip().expect("main answers").expect("a tip");
    drive(&mut sync, view, table, Event::Tip { tip });
    drive(
        &mut sync,
        view,
        table,
        Event::SessionOpened {
            session: SESSION,
            transit: Duration::from_secs(1),
            direction: crate::Direction::Outbound,
        },
    );
    sync
}

/// The header planner asks for a place, as the body planner does (Rick,
/// 2026-12-26, #2088 review item 3). A claim that beats `H*` on a session
/// whose table has no 2011 place is planned no header request; the next
/// call after the place is back plans it.
///
/// Red edit: in `Sync::plan`, draw the session without asking the room
/// (drop the `room.has` filter); the request is planned on a session
/// with no place.
#[test]
fn a_claim_on_a_session_with_no_header_place_is_planned_no_request() {
    chain_of(8).with_view(|view| {
        let table = Table::headers(0);
        let mut sync = opened(&view, &table);
        let mut out = Vec::new();
        sync.claim(
            SESSION,
            PeerClaim {
                count: ChainCount::from_raw(2),
                work: CumulativeDifficulty::from_raw(u128::MAX),
                top: BlockHash::NULL,
            },
            &view,
            &table,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .expect("the claim is a chain");
        assert!(
            header_requests(&out).is_empty(),
            "a header request was planned with no place: {out:?}"
        );

        table.1.set(1);
        let out = drive(&mut sync, &view, &table, Event::Room { seats: 1 });
        assert_eq!(
            header_requests(&out),
            vec![SESSION],
            "the place is back and the request was not planned: {out:?}"
        );
    });
}

/// A follow-up wanted on a session with no 2011 place waits, and is
/// planned at the next call that finds the place back.
///
/// Red edit: in `Sync::plan_follow_ups`, plan without asking the room
/// (drop the `room.has` check); the follow-up is planned with no place.
#[test]
fn a_follow_up_with_no_header_place_waits_for_one() {
    chain_of(8).with_view(|view| {
        let table = Table::headers(0);
        let mut sync = opened(&view, &table);
        let tip = view.tip().expect("main answers").expect("a tip");
        sync.follow_up(SESSION, (tip.height, tip.hash));
        let out = drive(&mut sync, &view, &table, Event::Room { seats: 1 });
        assert!(
            header_requests(&out).is_empty(),
            "a follow-up was planned with no place: {out:?}"
        );

        table.1.set(1);
        let out = drive(&mut sync, &view, &table, Event::Room { seats: 1 });
        assert_eq!(
            header_requests(&out),
            vec![SESSION],
            "the place is back and the follow-up was not planned: {out:?}"
        );
    });
}

/// A header request this call emits takes one of the places the table
/// gave. Another session's places are its own, and a fresh room does not
/// read a command already in the buffer: that request was an earlier
/// call, and the table moved when it was sent.
///
/// Red edit: in `HeaderRoom::has`, ignore `taken`. A second request in
/// the call is then planned into the same place.
#[test]
fn a_header_request_planned_in_the_call_takes_a_place() {
    let table = Table::headers(1);
    let mut room = crate::model::HeaderRoom::new();
    assert!(room.has(&table, SESSION));
    assert!(room.has(&table, SESSION + 1));
    room_take(&mut room, SESSION);
    assert!(
        !room.has(&table, SESSION),
        "the request this call emitted took the place"
    );
    assert!(room.has(&table, SESSION + 1));
}

/// [`HeaderRoom::commit`] is what records a header request and spends its place.
fn room_take(room: &mut crate::model::HeaderRoom<u8>, session: u8) {
    let mut out = Vec::new();
    room.commit(
        session,
        7,
        Instant::now(),
        shekyl_levin::RequestHeaders {
            block_ids: Vec::new(),
        },
        &mut out,
    );
    assert!(matches!(
        out.as_slice(),
        [Command::RequestHeaders { session: on, .. }] if *on == session
    ));
}
