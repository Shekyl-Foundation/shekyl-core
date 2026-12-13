// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A body request the owner did not send because its answer's cap did not
//! read (`ARCHIVAL_SETTLEMENT_WRITER.md` §18.5): the session is not
//! blamed, a branch whose cap does not read waits for its state to move
//! and is a stall until then, and a store that does not read stops body
//! planning without one.

use std::time::Instant;

use shekyl_chain_rules::harness::fixture::{candidate_on, chain_of};
use shekyl_chain_rules::{AtHeight, HeaderView, Trust};
use shekyl_types::{BlockHash, BlockHeight, ChainCount};

use super::{adopt_formed, cap, formed_on, NoDraw};
use crate::model::{Event, Sync};
use crate::{CapUnread, Command, PeerClaim, SpanOn};

/// The session that serves the branch in [`adopt_formed`].
const PEER: u8 = 9;

/// What one run of [`unsent`] saw.
struct Seen {
    /// The span the model first planned on the branch.
    first: SpanOn,
    /// The session is excluded as a body source after the unsent report.
    excluded: bool,
    /// The session still holds a span after the unsent report.
    bound: bool,
    /// A body request was planned in the step that took the report.
    asked_at_once: bool,
    /// After the report, with nothing moved but a seat report.
    stalled: bool,
    uncapped: Option<BlockHeight>,
    asked_on_room: bool,
    /// The span planned once the entry has taken the branch's first block.
    asked_once_held: Option<SpanOn>,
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
/// owner reports it unsent for `cause`, a seat report follows with
/// nothing moved, and then the entry takes the branch's first block.
fn unsent(cause: CapUnread) -> Seen {
    let rules = cap(64);
    let main = chain_of(21);
    let fork = chain_of(11);
    let mut block = candidate_on(&fork, Vec::new()).block;
    let mut sync = Sync::new(Trust::UNPINNED, move |_| rules);
    main.with_view(|view| {
        let drive = |sync: &mut Sync<u8, _>, event: Event<u8>| {
            let mut out = Vec::new();
            sync.handle(event, &view, Instant::now(), &mut NoDraw, &mut out)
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
        sync.claim(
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
        if let Some(request) = sync.header_request.as_ref().map(|request| request.id) {
            drive(
                &mut sync,
                Event::Deadline {
                    session: PEER,
                    request,
                },
            );
        }
        assert!(sync.header_request.is_none(), "no header is wanted");

        let out = drive(&mut sync, Event::Room { seats: 4 });
        let (id, first) = body_request(&out).expect("the branch's bodies are wanted");
        let out = drive(
            &mut sync,
            Event::Unsent {
                session: PEER,
                request: id,
                cause,
            },
        );
        let asked_at_once = body_request(&out).is_some();
        let peer = sync.peers.get(&PEER).expect("open");
        let excluded = peer.bodies.excluded();
        let bound = peer.span.is_some();
        let asked_on_room = body_request(&drive(&mut sync, Event::Room { seats: 4 })).is_some();
        let stalled = sync.stalled();
        let uncapped = sync.uncapped();
        sync.accepted.insert(base);
        let asked_once_held =
            body_request(&drive(&mut sync, Event::Room { seats: 3 })).map(|(_, on)| on);
        Seen {
            first,
            excluded,
            bound,
            asked_at_once,
            stalled,
            uncapped,
            asked_on_room,
            asked_once_held,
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
    let seen = unsent(CapUnread::Branch);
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
    let seen = unsent(CapUnread::Branch);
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
    let seen = unsent(CapUnread::Branch);
    assert!(seen.stalled, "nothing moves, and no stall is reported");
    assert_eq!(seen.uncapped, Some(BlockHeight::from_raw(10)));
}

/// A store that does not read takes the unreadable path: body planning
/// stops, as for `Outcome::StoreUnreadable`, and that is not a stall.
///
/// Red edit: mark the span uncapped for `CapUnread::Store` too; sync is
/// then stalled.
#[test]
fn an_unread_store_stops_body_planning_without_a_stall() {
    let seen = unsent(CapUnread::Store);
    assert!(!seen.excluded);
    assert!(!seen.bound);
    assert!(!seen.stalled, "an unread store is a stall");
    assert_eq!(seen.uncapped, None);
    assert!(!seen.asked_on_room);
    assert_eq!(seen.asked_once_held, None, "planning restarted");
}
