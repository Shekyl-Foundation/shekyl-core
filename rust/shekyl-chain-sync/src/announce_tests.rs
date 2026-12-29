// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! An unsolicited announce proves beside a header run. It does not replace it.

use std::time::{Duration, Instant};

use shekyl_chain_rules::harness::fixture::{candidate_on, chain_of};
use shekyl_chain_rules::{AtHeight, HeaderView, Trust};
use shekyl_difficulty::CumulativeDifficulty;
use shekyl_draw_rng::RelayRng;
use shekyl_levin::PortableMap;
use shekyl_types::ChainCount;
use shekyl_wire::{BlockBody, PowBlob};

use crate::model::{Event, HashClass, Proved, Sync};
use crate::proof::{drive, fixed, headers_of, prove_item, serialized};
use crate::{Command, PeerClaim};

struct NoDraw;

impl RelayRng for NoDraw {
    fn next_u64(&mut self) -> u64 {
        0
    }
}

/// A header run stays in place while an announce of a sibling block is proved.
#[test]
fn a_header_run_survives_an_announce() {
    let rules = fixed(1, 64);
    let main = chain_of(8);
    let mut block = candidate_on(&main, Vec::new()).block;
    let mut sync = Sync::new(Trust::UNPINNED, move |_| rules);
    main.with_view(|view| {
        let tip = view.tip().expect("main answers").expect("a tip");
        let mut out = Vec::new();
        sync.step(
            Event::Tip { tip },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .expect("main answers");
        sync.step(
            Event::SessionOpened {
                session: 1,
                transit: Duration::from_secs(1),
                direction: crate::Direction::Outbound,
            },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .expect("main answers");
        sync.step_claim(
            1,
            PeerClaim {
                count: ChainCount::from_raw(2),
                work: CumulativeDifficulty::from_raw(u128::MAX),
                top: shekyl_types::BlockHash::NULL,
            },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .expect("the claim is a chain");
        out.clear();
        let timestamp = match view.header_at(tip.height).expect("main answers") {
            AtHeight::Recorded(record) => record.header.timestamp,
            AtHeight::AboveTip => panic!("the tip is on main"),
        };
        block.header.previous = tip.hash;
        block.header.timestamp = timestamp + 120;
        block.header.nonce = 0;
        sync.step(
            Event::Headers {
                session: 1,
                bytes: headers_of(block.pow_blob()),
            },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .expect("main answers");
        assert_eq!(sync.run_len(1), 1);
        let (header_job, header_item) = out
            .iter()
            .find_map(|command| match command {
                Command::Prove {
                    job,
                    class: HashClass::HeaderPow,
                    items,
                    ..
                } => items.first().map(|item| (*job, item.clone())),
                _ => None,
            })
            .expect("the run asks for a header proof");
        let header_hash = PowBlob::read(&block.pow_blob())
            .expect("preimage")
            .identity();
        let mut sibling = block.clone();
        sibling.header.timestamp = timestamp + 240;
        let announce_hash = PowBlob::read(&sibling.pow_blob())
            .expect("preimage")
            .identity();
        out.clear();
        sync.step(
            Event::Announce {
                session: 1,
                body: BlockBody {
                    block: serialized(&sibling),
                    txs: Vec::new(),
                    bundle_references: Vec::new(),
                    bundle_bodies: Vec::new(),
                },
            },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .expect("main answers");
        assert_eq!(sync.run_len(1), 1, "an announce replaced the header run");
        let (announce_job, announce_item) = out
            .iter()
            .find_map(|command| match command {
                Command::Prove {
                    job,
                    class: HashClass::Unsolicited,
                    items,
                    ..
                } => items.first().map(|item| (*job, item.clone())),
                _ => None,
            })
            .expect("the announce asks for its own proof");
        assert_ne!(header_job, announce_job);
        for (job, item) in [(header_job, header_item), (announce_job, announce_item)] {
            let formed = prove_item(&item).expect("target 1 accepts the header");
            out.clear();
            sync.step(
                Event::Proven {
                    job,
                    results: vec![Proved::Formed(Box::new(formed))],
                },
                &view,
                Instant::now(),
                &mut NoDraw,
                &mut out,
            )
            .expect("main answers");
        }
        assert!(sync.contains_header(header_hash));
        assert!(sync.contains_header(announce_hash));
        assert_eq!(sync.run_len(1), 1);
    });
}

/// Block ids of each header request, in the order the commands were emitted.
type HeaderAsks = Vec<Vec<[u8; 32]>>;

fn header_requests(out: &[Command<u8>]) -> HeaderAsks {
    out.iter()
        .filter_map(|command| match command {
            Command::RequestHeaders {
                session: 1,
                request,
                ..
            } => Some(request.block_ids.clone()),
            _ => None,
        })
        .collect()
}

/// Announce a block whose parent is not the local tip, and return the
/// header requests from the claim through that announcement, then from a
/// second announcement. `heavier` is a claim that already beats `H*`;
/// otherwise the claim names this tip at its work.
fn unplaced_announcements(heavier: bool) -> (HeaderAsks, HeaderAsks) {
    let rules = fixed(1, 64);
    let main = chain_of(8);
    let mut sync = Sync::new(Trust::UNPINNED, move |_| rules);
    let mut first = Vec::new();
    let mut second = Vec::new();
    main.with_view(|view| {
        let tip = view.tip().expect("main answers").expect("a tip");
        let tip_work = match view.header_at(tip.height).expect("main answers") {
            AtHeight::Recorded(record) => record.cumulative_difficulty,
            AtHeight::AboveTip => panic!("the tip is on main"),
        };
        let mut out = Vec::new();
        sync.step(
            Event::Tip { tip },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .expect("main answers");
        sync.step(
            Event::SessionOpened {
                session: 1,
                transit: Duration::from_secs(1),
                direction: crate::Direction::Outbound,
            },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .expect("main answers");
        sync.step_claim(
            1,
            PeerClaim {
                count: ChainCount::with_tip(tip.height).expect("a tip"),
                work: if heavier {
                    CumulativeDifficulty::from_raw(u128::MAX)
                } else {
                    tip_work
                },
                top: tip.hash,
            },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .expect("the claim is a chain");
        first = header_requests(&out);
        out.clear();
        let mut block = candidate_on(&main, Vec::new()).block;
        block.header.previous = shekyl_types::BlockHash::from_bytes([0xAB; 32]);
        let body = BlockBody {
            block: serialized(&block),
            txs: Vec::new(),
            bundle_references: Vec::new(),
            bundle_bodies: Vec::new(),
        };
        let announce = |sync: &mut Sync<u8, _>, out: &mut Vec<Command<u8>>| {
            sync.step(
                Event::Announce {
                    session: 1,
                    body: body.clone(),
                },
                &view,
                Instant::now(),
                &mut NoDraw,
                out,
            )
            .expect("main answers");
        };
        announce(&mut sync, &mut out);
        first.extend(header_requests(&out));
        out.clear();
        announce(&mut sync, &mut out);
        second = header_requests(&out);
    });
    (first, second)
}

/// The supplier's claim still names our tip, so nothing else will ask it
/// for headers. The announcement is the only signal that its chain moved,
/// and one follow-up is enough until that request is answered.
#[test]
fn an_unplaced_announcement_from_an_equal_tip_asks_for_headers_once() {
    let (first, second) = unplaced_announcements(false);
    assert_eq!(
        first.len(),
        1,
        "no header request for an unknown parent: {first:?}"
    );
    assert!(
        second.is_empty(),
        "a second announcement asked again while the follow-up was out: {second:?}"
    );
}

/// A claim that already beats `H*` is plan's extending request. The
/// unplaced announcement must not add a second one.
#[test]
fn an_unplaced_announcement_from_a_heavier_claim_asks_once() {
    let (first, second) = unplaced_announcements(true);
    assert_eq!(
        first.len(),
        1,
        "a heavier claim and the announcement asked twice: {first:?}"
    );
    assert!(
        second.is_empty(),
        "a second announcement asked again: {second:?}"
    );
}

/// A node that missed one block catches up through header sync when the
/// announce for the block after it is dropped. The supplier holds two
/// blocks above this node's tip, and its claim still names that tip at its
/// work, so nothing else asks it for headers. It announces the second. The
/// parent of that block is not in `T` and is not the local tip, so the
/// announce is not judged: no proof is asked for and the block does not
/// enter `T`. One header request from this node's locator goes out. The
/// reply carries both headers. Both are proved and enter `T`, `H*` is the
/// announced block, and the bodies of both are asked of the supplier.
///
/// Red edit: in `Sync::on_announce` (`runs/entry.rs`), return `Ok(())` in
/// place of `self.seek_announced_ancestors(...)`. No header request follows
/// the dropped announce and the node stays at its tip.
#[test]
fn a_node_that_missed_a_block_catches_up_after_its_announce_is_dropped() {
    let rules = fixed(1, 64);
    let main = chain_of(8);
    let mut block = candidate_on(&main, Vec::new()).block;
    let mut sync = Sync::new(Trust::UNPINNED, move |_| rules);
    main.with_view(|view| {
        let tip = view.tip().expect("main answers").expect("a tip");
        let (tip_work, timestamp) = match view.header_at(tip.height).expect("main answers") {
            AtHeight::Recorded(record) => (record.cumulative_difficulty, record.header.timestamp),
            AtHeight::AboveTip => panic!("the tip is on main"),
        };
        let mut out = Vec::new();
        sync.step(
            Event::Tip { tip },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .expect("main answers");
        sync.step(
            Event::SessionOpened {
                session: 1,
                transit: Duration::from_secs(1),
                direction: crate::Direction::Outbound,
            },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .expect("main answers");
        sync.step_claim(
            1,
            PeerClaim {
                count: ChainCount::with_tip(tip.height).expect("a tip"),
                work: tip_work,
                top: tip.hash,
            },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .expect("the claim is a chain");
        let before = header_requests(&out);
        assert!(
            before.is_empty(),
            "a claim naming this tip asked for headers: {before:?}"
        );
        assert_eq!(sync.selected().hash, tip.hash, "H* is the local tip");

        // The supplier's two blocks: a child of the local tip, and its child.
        block.header.previous = tip.hash;
        block.header.timestamp = timestamp + 120;
        block.header.nonce = 0;
        let first_pow = block.pow_blob();
        let first = PowBlob::read(&first_pow).expect("preimage").identity();
        block.header.previous = first;
        block.header.timestamp = timestamp + 240;
        let second_raw = serialized(&block);
        let second_pow = block.pow_blob();
        let second = PowBlob::read(&second_pow).expect("preimage").identity();

        out.clear();
        sync.step(
            Event::Announce {
                session: 1,
                body: BlockBody {
                    block: second_raw,
                    txs: Vec::new(),
                    bundle_references: Vec::new(),
                    bundle_bodies: Vec::new(),
                },
            },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .expect("main answers");
        assert!(
            !out.iter()
                .any(|command| matches!(command, Command::Prove { .. })),
            "an announce above an unknown parent was sent to proof: {out:?}"
        );
        assert!(
            !sync.contains_header(second),
            "an announce above an unknown parent entered T"
        );
        let asked = header_requests(&out);
        assert_eq!(
            asked.len(),
            1,
            "no header request follows the dropped announce: {out:?}"
        );
        assert_eq!(
            asked[0].first(),
            Some(tip.hash.as_bytes()),
            "the request does not start at this node's tip: {asked:?}"
        );

        // The supplier answers with its two headers and its work through
        // them. `drive` proves each header it is asked to prove.
        let supplier_work = tip_work.to_raw() + 2;
        let out = drive(
            &mut sync,
            &view,
            Event::Headers {
                session: 1,
                bytes: shekyl_levin::ResponseHeaders {
                    blobs: vec![first_pow, second_pow],
                    tip_work: supplier_work,
                    more: false,
                }
                .store()
                .expect("the headers encode"),
            },
        );
        assert!(
            !out.iter()
                .any(|command| matches!(command, Command::Close { .. })),
            "the header reply closed the session: {out:?}"
        );
        assert!(
            sync.contains_header(first),
            "the announced block's parent did not enter T: {out:?}"
        );
        assert!(
            sync.contains_header(second),
            "the announced block did not enter T: {out:?}"
        );
        let star = sync.selected();
        assert_eq!(star.hash, second, "H* is not the announced block");
        assert_eq!(
            star.work.to_raw(),
            supplier_work,
            "H* does not carry the work of both blocks"
        );
        let out = drive(&mut sync, &view, Event::Room { seats: 2 });
        let bodies: Vec<_> = out
            .iter()
            .filter_map(|command| match command {
                Command::RequestBodies {
                    session, request, ..
                } => Some((*session, request.hashes.clone())),
                _ => None,
            })
            .collect();
        assert_eq!(
            bodies,
            vec![(1, vec![*first.as_bytes(), *second.as_bytes()])],
            "the bodies of both blocks were not asked of the supplier: {out:?}"
        );
    });
}

/// The unsolicited proofs asked for when a child of the local tip is
/// announced. `height_known` is whether the model holds the tip's height
/// beside its hash.
fn proofs_for_a_child_of_the_local_tip(height_known: bool) -> Vec<Command<u8>> {
    let rules = fixed(1, 64);
    let main = chain_of(8);
    let mut block = candidate_on(&main, Vec::new()).block;
    let mut sync = Sync::new(Trust::UNPINNED, move |_| rules);
    let mut out = Vec::new();
    main.with_view(|view| {
        let tip = view.tip().expect("main answers").expect("a tip");
        sync.step(
            Event::Tip { tip },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .expect("main answers");
        sync.step(
            Event::SessionOpened {
                session: 1,
                transit: Duration::from_secs(1),
                direction: crate::Direction::Outbound,
            },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .expect("main answers");
        let local = sync.local.expect("the tip was observed");
        assert_eq!(local.hash, tip.hash, "the local tip is main's tip");
        assert_eq!(local.height, Some(tip.height));
        if !height_known {
            sync.local = Some(crate::model::Local {
                height: None,
                ..local
            });
        }
        let timestamp = match view.header_at(tip.height).expect("main answers") {
            AtHeight::Recorded(record) => record.header.timestamp,
            AtHeight::AboveTip => panic!("the tip is on main"),
        };
        block.header.previous = tip.hash;
        block.header.timestamp = timestamp + 120;
        block.header.nonce = 0;
        out.clear();
        sync.step(
            Event::Announce {
                session: 1,
                body: BlockBody {
                    block: serialized(&block),
                    txs: Vec::new(),
                    bundle_references: Vec::new(),
                    bundle_bodies: Vec::new(),
                },
            },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .expect("main answers");
    });
    out.into_iter()
        .filter(|command| {
            matches!(
                command,
                Command::Prove {
                    class: HashClass::Unsolicited,
                    ..
                }
            )
        })
        .collect()
}

/// A parent whose height the model does not hold is not a parent at height
/// zero (rule 43). The announced block names the local tip, block 7 of 8,
/// as its parent. With the tip's height held it is judged and its proof is
/// asked for. With the height not held it is dropped: no proof is asked
/// for, and so no header is judged as block 1 above a parent placed at
/// genesis.
///
/// The model's own observation pairs a missing height with the null hash
/// only (an empty chain), so the test writes the pairing by hand: the type
/// allows a hash with no height, and the announce path must not give that
/// one a height.
///
/// Red edit: in `Sync::on_announce` (`runs/entry.rs`), replace the
/// `None => return Ok(())` arm of the `parent_height` match with
/// `None => self.view_for(main, parent, BlockHeight::ZERO, Pending::NONE)`.
/// The second assertion fails: the announce asks for a proof.
#[test]
fn an_announce_above_a_parent_of_unknown_height_is_not_judged_at_zero() {
    let judged = proofs_for_a_child_of_the_local_tip(true);
    assert_eq!(
        judged.len(),
        1,
        "a child of the local tip was not sent to proof: {judged:?}"
    );
    let unknown = proofs_for_a_child_of_the_local_tip(false);
    assert!(
        unknown.is_empty(),
        "a parent of unknown height was judged at a height it does not hold: {unknown:?}"
    );
}

/// A block that names no parent, announced to a node whose chain is empty,
/// is judged on the empty chain: it connects at height zero, which is that
/// block's height and not a stand-in for an unknown one, and its proof is
/// asked for.
///
/// Red edit: drop the announcement in the arm for a parent that is
/// `BlockHash::NULL` (`return Ok(())` in place of the empty-chain view).
/// No proof is then asked for the first block.
#[test]
fn a_first_block_announced_to_an_empty_chain_is_judged() {
    let rules = fixed(1, 64);
    let main = chain_of(0);
    let mut block = candidate_on(&main, Vec::new()).block;
    let mut sync = Sync::new(Trust::UNPINNED, move |_| rules);
    let mut out = Vec::new();
    main.with_view(|view| {
        assert!(view.tip().expect("main answers").is_none());
        sync.step(
            Event::SessionOpened {
                session: 1,
                transit: Duration::from_secs(1),
                direction: crate::Direction::Outbound,
            },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .expect("main answers");
        let local = sync.local.expect("the empty chain was observed");
        assert_eq!(local.hash, shekyl_types::BlockHash::NULL);
        assert_eq!(local.height, None);
        block.header.previous = shekyl_types::BlockHash::NULL;
        block.header.nonce = 0;
        out.clear();
        sync.step(
            Event::Announce {
                session: 1,
                body: BlockBody {
                    block: serialized(&block),
                    txs: Vec::new(),
                    bundle_references: Vec::new(),
                    bundle_bodies: Vec::new(),
                },
            },
            &view,
            Instant::now(),
            &mut NoDraw,
            &mut out,
        )
        .expect("main answers");
    });
    assert!(
        out.iter().any(|command| matches!(
            command,
            Command::Prove {
                class: HashClass::Unsolicited,
                ..
            }
        )),
        "the first block was not sent to proof: {out:?}"
    );
}
