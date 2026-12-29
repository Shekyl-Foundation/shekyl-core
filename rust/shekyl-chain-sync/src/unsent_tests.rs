// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A body request the owner did not send because its answer's cap did not
//! read (`ARCHIVAL_SETTLEMENT_WRITER.md` §18.5): the session is not
//! blamed, a branch whose cap does not read waits for its state to move
//! and is a stall until then, and a store that does not read stops body
//! planning without one. One the session's table had no place for marks
//! nothing: its span is planned again. A branch block whose claim no valid
//! block makes (§18.4) is invalid: it is refused as a refused promotion's
//! block is.

use std::time::Instant;

use shekyl_chain_rules::harness::fixture::{candidate_on, chain_of};
use shekyl_chain_rules::{AtHeight, CenRow, HeaderView, InvalidBlock, Locus, Trust};
use shekyl_types::{BlockHash, BlockHeight, ChainCount};

use super::{adopt_formed, cap, formed_on, NoDraw};
use crate::model::{Event, Sync};
use crate::{CloseCause, Command, PeerClaim, SpanOn, UnsentCause};

/// The session that serves the branch in [`adopt_formed`].
const PEER: u8 = 9;

/// The session that supplied the branch block whose claim is refused.
const SUPPLIER: u8 = 8;

/// The branch's height whose claim [`Report::Refused`] refuses.
const REFUSED_AT: u64 = 24;

/// What the owner reports of the branch's first span.
#[derive(Clone, Copy)]
enum Report {
    /// It was not sent, for this cause.
    Unread(UnsentCause),
    /// The branch block at [`REFUSED_AT`], supplied by [`SUPPLIER`], claims
    /// what no valid block claims.
    Refused,
}

/// The refusal [`Report::Refused`] carries.
const VERDICT: InvalidBlock = InvalidBlock::new(CenRow::F14, Locus::Block);

/// What one run of [`unsent`] saw.
struct Seen {
    /// The span the model first planned on the branch.
    first: SpanOn,
    /// The session is excluded as a body source after the unsent report.
    excluded: bool,
    /// The session still holds a span after the unsent report.
    bound: bool,
    /// The span it holds then is a new request, not the one reported.
    rebound: bool,
    /// It still holds the request reported unsent.
    holds_reported: bool,
    /// The first span planned again after the report, at once or on the
    /// seat report that follows.
    again: Option<SpanOn>,
    /// A body request was planned in the step that took the report.
    asked_at_once: bool,
    /// After the report, with nothing moved but a seat report.
    stalled: bool,
    /// Body planning stopped for an unreadable store after the report.
    unreadable: bool,
    uncapped: Option<BlockHeight>,
    asked_on_room: bool,
    /// The span planned once the entry has taken the branch's first block.
    asked_once_held: Option<SpanOn>,
    /// The refused block, and its child, are invalid in `T`.
    invalid: (bool, bool),
    /// `H*` after the report is the branch's last block below the refused
    /// one.
    star_below_refused: bool,
    /// The sessions the report closed, with the cause.
    closed: Vec<(u8, CloseCause)>,
}

fn body_request(out: &[Command<u8>]) -> Option<(u64, SpanOn)> {
    out.iter().find_map(|command| match command {
        Command::RequestBodies {
            session, id, on, ..
        } if *session == PEER => Some((*id, *on)),
        _ => None,
    })
}

/// A heavier branch off height 10 of a chain whose tip is 20, running to
/// 25, served by [`PEER`]. The model plans the branch's first span, the
/// owner reports it unsent as `report`, a seat report follows with
/// nothing moved, and then the entry takes the branch's first block.
fn unsent(report: Report) -> Seen {
    let rules = cap(64);
    let main = chain_of(21);
    let fork = chain_of(11);
    let mut block = candidate_on(&fork, Vec::new()).block;
    let mut sync = Sync::new(Trust::UNPINNED, move |_| rules);
    main.with_view(|view| {
        let drive = |sync: &mut Sync<u8, _>, event: Event<u8>| {
            let mut out = Vec::new();
            sync.step(event, &view, Instant::now(), &mut NoDraw, &mut out)
                .expect("main answers");
            out
        };
        let tip = view.tip().expect("main answers").expect("a tip");
        drive(&mut sync, Event::Tip { tip });
        let (mut parent, mut timestamp) = fork.with_view(|fork_view| {
            match fork_view
                .header_at(BlockHeight::from_raw(10))
                .expect("fork answers")
            {
                AtHeight::Recorded(record) => (record.hash, record.header.timestamp),
                AtHeight::AboveTip => panic!("the fork tip"),
            }
        });
        let steps = 15u64;
        for step in 0..steps {
            timestamp += 120;
            let formed = if sync.contains_header(parent) || parent == tip.hash {
                let branch = sync.branch_of(&view, parent).expect("the parent is known");
                formed_on(&branch, &rules, &mut block, parent, timestamp)
            } else {
                fork.with_view(|fork_view| {
                    formed_on(&fork_view, &rules, &mut block, parent, timestamp)
                })
            };
            parent = formed.hash();
            adopt_formed(
                &mut sync,
                &view,
                block.pow_blob(),
                u128::MAX,
                step + 1 < steps,
            );
        }
        assert_eq!(sync.selected().hash, parent, "the branch is H*");
        let base: BlockHash = sync
            .tree
            .ancestor_at(parent, BlockHeight::from_raw(11))
            .expect("the branch is in the tree");
        // The peer now claims the branch's head, and its header request
        // for more resolves: only the bodies are still wanted.
        let mut out = Vec::new();
        sync.step_claim(
            PEER,
            PeerClaim {
                count: ChainCount::from_raw(26),
                work: sync.star.work,
                top: parent,
            },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .expect("the claim is a chain");
        if let Some(request) = sync
            .header_request
            .as_ref()
            .map(crate::peer::HeaderPlace::id)
        {
            drive(
                &mut sync,
                Event::Deadline {
                    session: PEER,
                    request,
                },
            );
        }
        assert!(sync.header_request.is_none(), "no header is wanted");

        let refused = sync
            .tree
            .ancestor_at(parent, BlockHeight::from_raw(REFUSED_AT))
            .expect("the branch is in the tree");
        let below = sync
            .tree
            .ancestor_at(parent, BlockHeight::from_raw(REFUSED_AT - 1))
            .expect("the branch is in the tree");
        // Another session supplied the refused block: the one the request
        // is planned for never served it.
        drive(
            &mut sync,
            Event::SessionOpened {
                session: SUPPLIER,
                transit: std::time::Duration::from_secs(1),
                direction: crate::Direction::Outbound,
            },
        );
        sync.served.insert(refused, SUPPLIER);

        let out = drive(&mut sync, Event::Room { seats: 4 });
        let (id, first) = body_request(&out).expect("the branch's bodies are wanted");
        let event = match report {
            Report::Unread(cause) => Event::Unsent {
                session: PEER,
                request: id,
                cause,
            },
            Report::Refused => Event::ClaimRefused {
                session: PEER,
                request: id,
                block: refused,
                verdict: VERDICT,
            },
        };
        let out = drive(&mut sync, event);
        let closed = out
            .iter()
            .filter_map(|command| match command {
                Command::Close { session, cause } => Some((*session, cause.clone())),
                _ => None,
            })
            .collect();
        let child = sync
            .tree
            .ancestor_at(parent, BlockHeight::from_raw(REFUSED_AT + 1))
            .unwrap_or(parent);
        let invalid = (sync.tree.remembers(refused), sync.tree.remembers(child));
        let star_below_refused = sync.selected().hash == below;
        let asked_at_once = body_request(&out).is_some();
        let peer = sync.peers.get(&PEER).expect("open");
        let excluded = peer.bodies.excluded();
        let bound = !peer.spans.is_empty();
        let rebound = peer.spans.iter().any(|span| span.id != id);
        let holds_reported = peer.spans.iter().any(|span| span.id == id);
        let unreadable = sync.unreadable;
        let on_room = body_request(&drive(&mut sync, Event::Room { seats: 4 }));
        let asked_on_room = on_room.is_some();
        let again = body_request(&out).or(on_room).map(|(_, on)| on);
        let stalled = sync.stalled();
        let uncapped = sync.uncapped();
        sync.accepted.insert(base);
        let asked_once_held =
            body_request(&drive(&mut sync, Event::Room { seats: 3 })).map(|(_, on)| on);
        Seen {
            first,
            excluded,
            bound,
            rebound,
            holds_reported,
            again,
            asked_at_once,
            stalled,
            unreadable,
            uncapped,
            asked_on_room,
            asked_once_held,
            invalid,
            star_below_refused,
            closed,
        }
    })
}

/// A branch span whose cap does not read leaves its session a body
/// source: the span is unbound, and the session is not excluded.
///
/// Red edit: exclude the session in `on_unsent`, as a missed deadline
/// does.
#[test]
fn an_uncapped_branch_span_leaves_its_session_a_body_source() {
    let seen = unsent(Report::Unread(UnsentCause::Branch));
    assert!(matches!(seen.first, SpanOn::Branch { held: None, .. }));
    assert!(!seen.excluded, "a session never asked is blamed");
    assert!(!seen.bound, "the span stays bound to the session");
}

/// The span is not planned again while the branch and the chain stand
/// still: not in the step that took the report, nor on a seat report. A
/// block the entry takes on the branch moves its state, and the span is
/// planned again, capped from that block.
///
/// Red edits: drop the `uncapped` check from `plan_bodies` (the span is
/// asked again at once), or never clear the mark (it is never asked
/// again).
#[test]
fn an_uncapped_branch_waits_until_it_holds_a_block() {
    let seen = unsent(Report::Unread(UnsentCause::Branch));
    assert!(!seen.asked_at_once, "asked again in the same step");
    assert!(!seen.asked_on_room, "asked again with nothing moved");
    assert!(
        matches!(
            seen.asked_once_held,
            Some(SpanOn::Branch { held: Some(_), .. })
        ),
        "{:?}",
        seen.asked_once_held
    );
}

/// With nothing else moving, the uncapped span is a stall, and its cause
/// is the branch, named by its fork.
///
/// Red edit: drop the `uncapped` check from `plan_bodies`; the span is in
/// flight again and sync is not stalled.
#[test]
fn an_uncapped_branch_is_a_stall_naming_its_fork() {
    let seen = unsent(Report::Unread(UnsentCause::Branch));
    assert!(seen.stalled, "nothing moves, and no stall is reported");
    assert_eq!(seen.uncapped, Some(BlockHeight::from_raw(10)));
}

/// A store that does not read takes the unreadable path: body planning
/// stops, as for `Outcome::StoreUnreadable`, and that is not a stall.
///
/// Red edit: mark the span uncapped for `UnsentCause::Store` too; sync is
/// then stalled.
#[test]
fn an_unread_store_stops_body_planning_without_a_stall() {
    let seen = unsent(Report::Unread(UnsentCause::Store));
    assert!(!seen.excluded);
    assert!(!seen.bound);
    assert!(!seen.stalled, "an unread store is a stall");
    assert_eq!(seen.uncapped, None);
    assert!(!seen.asked_on_room);
    assert_eq!(seen.asked_once_held, None, "planning restarted");
}

/// A request the session's table had no place for blames nobody and marks
/// nothing: the span leaves the session, which stays a body source and is
/// not closed; the store is not taken as unreadable, the branch is not
/// uncapped, sync is no stall, and the span is planned again.
///
/// Red edits: take `UnsentCause::NoPlace` as `Store` in `on_unsent` (body
/// planning stops), or return before taking the span (it stays bound to a
/// request that was never sent, and its blocks are never asked again: the
/// planner moves on past them).
#[test]
fn a_request_with_no_place_frees_its_span_and_marks_nothing() {
    let seen = unsent(Report::Unread(UnsentCause::NoPlace));
    assert!(!seen.excluded, "a session never asked is blamed");
    assert!(seen.closed.is_empty(), "closed {:?}", seen.closed);
    assert!(!seen.unreadable, "a missing place is an unread store");
    assert_eq!(seen.uncapped, None, "a missing place uncaps the branch");
    assert!(!seen.stalled, "a missing place is a stall");
    assert!(
        !seen.holds_reported,
        "the span stays with a request never sent"
    );
    assert_eq!(
        seen.again.map(SpanOn::blocks),
        Some(seen.first.blocks()),
        "the span's blocks are not planned again"
    );
}

/// A branch block whose claim no valid block makes is invalid (§18.4): it
/// and its descendants are marked so, `H*` drops to the best valid chain,
/// the branch's last block below it, and body sync goes on there. It is
/// no stall. The session the request was planned for is not blamed.
///
/// Red edit: treat `Event::ClaimRefused` as an unread branch cap in
/// `on_claim_refused` (keep the span uncapped); the block stays valid,
/// `H*` stays on it, and sync stalls.
#[test]
fn a_refused_claim_invalidates_its_block_and_sync_goes_on() {
    let seen = unsent(Report::Refused);
    assert_eq!(seen.invalid, (true, true), "the block and its child");
    assert!(seen.star_below_refused, "H* stays on the invalid block");
    assert!(!seen.excluded, "a session never asked is blamed");
    assert!(
        seen.asked_at_once && seen.rebound,
        "body sync does not go on below the invalid block at once"
    );
    assert!(!seen.stalled, "an invalid block is a stall");
    assert_eq!(seen.uncapped, None);
}

/// The session that supplied the refused block is treated as a refused
/// promotion's supplier is: closed, naming the consensus refusal. The
/// session the request was planned for stays open.
///
/// Red edit: skip the supplier step in `refuse_stored`; nothing is closed.
#[test]
fn a_refused_claim_closes_its_supplier_as_a_refused_promotion_does() {
    let seen = unsent(Report::Refused);
    assert_eq!(
        seen.closed,
        vec![(SUPPLIER, CloseCause::BlockRefused(VERDICT))],
        "the supplier alone is closed"
    );
}
