// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A compact block resolved from the pool (PR2-Q4, `DRS_X_STORE_FLIP.md`).
//!
//! An announced block carries no transaction. Its listed transactions are
//! filled from the bodies the node's pool shows, and only the indices still
//! missing are asked of a peer that announced it (2009).

use std::sync::{Arc, Mutex};
use std::time::Instant;

use shekyl_chain_store::store::ChainStore;
use shekyl_p2p_harness::sync::{compact_announcement, listed_txs, Bodies, Node, Seen, ServingPeer};
use shekyl_transport_layer::SocketId;

#[allow(dead_code)]
#[path = "chain_sync/support.rs"]
mod support;

use support::{claim, claim_of, logs, rng, session_rng, source, LIMIT};

/// The corpus a full block comes from: a chain whose template filled to
/// its median.
fn full() -> (
    shekyl_p2p_harness::sync::Corpus,
    Vec<shekyl_p2p_harness::sync::Step>,
) {
    let corpus = shekyl_p2p_harness::sync::Corpus::open("median-full");
    let steps = corpus.steps();
    (corpus, steps)
}

/// The height of the last block in `steps` that lists at least two
/// transactions.
fn last_listing(steps: &[shekyl_p2p_harness::sync::Step]) -> u64 {
    let index = steps
        .iter()
        .rposition(|step| step.bodies.len() >= 2)
        .expect("the corpus lists a block of two or more transactions");
    u64::try_from(index).expect("a height fits")
}

/// The bytes and the time to connect a compact block whose transactions
/// the node's pool all shows: the 2008, every 2009 and its answer, and
/// every 2013 and its answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement: bytes and time to connect a compact block whose transactions the pool shows"]
async fn measure_a_full_block_in_the_pool_connects() {
    logs();
    let (corpus, steps) = full();
    let height = last_listing(&steps);
    let through = usize::try_from(height).expect("an index");
    let held = source("fill-src", &corpus, &steps[..=through]).await;
    let mut node = Node::start_pooled(
        "fill",
        corpus.rules(),
        &steps[..through],
        2,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;
    let (count, work, top) = node.chain.tip().expect("a chain");
    assert_eq!(
        count, height,
        "the node holds every block below the one announced"
    );
    let (peer, seen) = ServingPeer::new(Arc::clone(&held.store), Bodies::Honest);
    let id = node
        .connect(Box::new(peer), Some(claim(count, work, top)))
        .await;
    assert!(
        node.wait(LIMIT, |node| node.state()
            == shekyl_chain_sync::SyncState::Synced)
            .await,
        "state {:?}",
        node.state()
    );
    let txs = listed_txs(&held.store, height);
    let listed = txs.len();
    for tx in txs {
        node.pool_shown(tx).await;
    }
    let announce = compact_announcement(&held.store, height);
    let announce_bytes = announce.len();
    let bodies_before = (seen.bodies(), seen.body_reply_bytes());
    let start = Instant::now();
    assert!(node.inject(id, announce).await);
    assert!(
        node.wait(LIMIT, |node| node.count() == height + 1).await,
        "the announced block did not connect"
    );
    let elapsed = start.elapsed();
    // A body request (2013) sent after the block connected still costs
    // its bytes: give the planner its turn before counting.
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let body_requests = seen.bodies() - bodies_before.0;
    let body_bytes = seen.body_reply_bytes() - bodies_before.1;
    let received = announce_bytes + seen.missing_reply_bytes() + body_bytes;
    eprintln!(
        "compact-fill: height {height}, listed {listed}, connected in {} ms; 2008 {announce_bytes} B; \
         2009s {} asking {:?}; 2009 answers {} B; 2013s {body_requests}, answers {body_bytes} B; \
         received {received} B",
        elapsed.as_millis(),
        seen.missing(),
        seen.missing_indices(),
        seen.missing_reply_bytes(),
    );
    node.stop().await;
    held.stop().await;
}

/// Announce the block at `height` from `id`, compact, and wait for it to
/// connect. `true` when it did.
async fn announced(node: &Node, held: &ChainStore, id: SocketId, height: u64) -> bool {
    assert!(node.inject(id, compact_announcement(held, height)).await);
    node.wait(LIMIT, |node| node.count() == height + 1).await
}

/// The 2009s `seen` recorded after the first `before`.
fn asked_since(seen: &Seen, before: usize) -> Vec<Vec<u64>> {
    seen.missing_indices().into_iter().skip(before).collect()
}

/// A compact block is filled from the bodies the pool shows and only the
/// rest is asked for (PR2-Q4), over the three blocks of the corpus that
/// list two or more transactions, each announced compact (2008, no
/// transactions) in turn:
///
/// 1. Every listed transaction is shown: no 2009, and the block connects.
/// 2. One is held only as a stem: exactly its index is asked, as for one
///    never seen.
/// 3. One is not in the pool, and the asked announcer goes silent while a
///    second announces: one 2009 in all until `ASK_ANOTHER_AFTER` has
///    passed, then the second is asked as well, each 2009 asks exactly the
///    missing index, nobody is closed, and the block connects.
///
/// No block is fetched again by 2013 once it is filled.
///
/// Red edit: in `finish_announced`, ask the announcer for every index
/// from what it carried to what its block lists before offering, as dev
/// did. Block 1 sends a 2009 for every index.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_compact_block_is_filled_from_the_pool_and_its_announcers() {
    logs();
    let (corpus, steps) = full();
    // The blocks that list two or more transactions.
    let listing: Vec<u64> = steps
        .iter()
        .enumerate()
        .filter(|(_, step)| step.bodies.len() >= 2)
        .map(|(index, _)| u64::try_from(index).expect("a height fits"))
        .collect();
    let [first, second, third] = listing[..] else {
        panic!("the corpus lists three blocks of two or more transactions: {listing:?}");
    };
    let through = usize::try_from(third).expect("an index");
    let start = usize::try_from(first).expect("an index");
    let held = source("fill-e2e-src", &corpus, &steps[..=through]).await;
    let mut node = Node::start_pooled(
        "fill-e2e",
        corpus.rules(),
        &steps[..start],
        2,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;
    let (count, work, top) = node.chain.tip().expect("a chain");
    assert_eq!(count, first);
    let (peer, seen) = ServingPeer::new(Arc::clone(&held.store), Bodies::Honest);
    let honest = node
        .connect(Box::new(peer), Some(claim(count, work, top)))
        .await;
    let (peer, quiet) = ServingPeer::new(Arc::clone(&held.store), Bodies::Honest);
    let silent = node
        .connect(
            Box::new(peer.silent_on_missing()),
            Some(claim(count, work, top)),
        )
        .await;
    assert!(
        node.wait(LIMIT, |node| node.state()
            == shekyl_chain_sync::SyncState::Synced)
            .await,
        "state {:?}",
        node.state()
    );
    let mut height = first;
    while height <= third {
        let txs = listed_txs(&held.store, height);
        let before = seen.missing();
        let bodies_before = (seen.bodies(), quiet.bodies());
        if height == first {
            for tx in txs {
                node.pool_shown(tx).await;
            }
            assert!(announced(&node, &held.store, honest, height).await);
            assert!(asked_since(&seen, before).is_empty(), "1: nothing asked");
        } else if height == second {
            let mut txs = txs.into_iter();
            let stem = txs.next().expect("two or more");
            let stem_id = stem.txid_parts().hash;
            node.pool_stem(stem).await;
            assert_eq!(
                node.pool_record(&stem_id).await,
                Some(false),
                "held, not shown"
            );
            for tx in txs {
                node.pool_shown(tx).await;
            }
            assert!(announced(&node, &held.store, honest, height).await);
            assert_eq!(asked_since(&seen, before), vec![vec![0]], "2: the stem");
        } else if height == third {
            for tx in txs.into_iter().skip(1) {
                node.pool_shown(tx).await;
            }
            let quiet_before = quiet.missing();
            assert!(
                node.inject(silent, compact_announcement(&held.store, height))
                    .await
            );
            assert!(
                node.wait(LIMIT, |_| quiet.missing() == quiet_before + 1)
                    .await,
                "3: the first announcer is asked"
            );
            assert!(
                node.inject(honest, compact_announcement(&held.store, height))
                    .await
            );
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            assert_eq!(seen.missing(), before, "3: one 2009 while one is out");
            assert_eq!(
                quiet.missing_indices()[quiet_before..],
                [vec![0]],
                "3: exactly index 0"
            );
            assert_eq!(node.count(), height, "not yet connected");
            node.advance(shekyl_chain_sync::ASK_ANOTHER_AFTER);
            assert!(
                node.wait(LIMIT, |node| node.count() == height + 1).await,
                "3: the second announcer fills it"
            );
            assert_eq!(
                asked_since(&seen, before),
                vec![vec![0]],
                "3: exactly index 0"
            );
            assert_eq!(
                node.closed(silent),
                None,
                "a silent announcer is not closed"
            );
        } else {
            assert!(announced(&node, &held.store, honest, height).await);
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        assert_eq!(
            (seen.bodies(), quiet.bodies()),
            bodies_before,
            "{height}: a filled announce is not fetched again by 2013"
        );
        height += 1;
    }
    node.stop().await;
    held.stop().await;
}

/// The fewest blocks listing a transaction the catch-up must cross, so
/// that the silent announcers' short announces are what it measures:
/// `median-full` lists its transactions in three.
const LISTING_FLOOR: usize = 3;

/// How many blocks below the first that lists a transaction the
/// catch-up starts. The block above the node's tip may be filled from
/// its announcers by rule (its parent is connected), so the first short
/// block is not that one.
const LEAD: usize = 4;

/// The order in which the silent sessions announce the blocks of a
/// catch-up.
#[derive(Clone, Copy, Debug)]
enum Order {
    /// The top first: every block's announce reaches the node before its
    /// parent is had.
    TopDown,
    /// The lowest first: a block's announce can reach the node once its
    /// parent is had and before a 2013 is out for it.
    BottomUp,
}

/// Release every body answer `frames` holds to session `id`.
async fn release(node: &Node, id: SocketId, frames: &Mutex<Vec<Vec<u8>>>) {
    let held: Vec<Vec<u8>> = frames.lock().expect("held").drain(..).collect();
    for frame in held {
        assert!(node.inject(id, frame).await, "the session took no answer");
    }
}

/// Tick the node's hand clock at the wall's pace until `count` blocks are
/// connected. The body answers `honest` was asked for are held until the
/// node has verified every header to `count`. Then each of `silent`
/// announces every block, compact, once, in `order`, and only then are
/// the held answers released, and every later one as it comes. A silent
/// session's announce of a block therefore reaches the node before the
/// honest copy of it, as an announce from a peer ahead of a catch-up
/// does. `false` when [`LIMIT`] passed first.
async fn catch_up(
    node: &Node,
    held: &ChainStore,
    honest: (SocketId, &Mutex<Vec<Vec<u8>>>),
    silent: &[SocketId],
    count: u64,
    order: Order,
) -> bool {
    const TICK: std::time::Duration = std::time::Duration::from_millis(50);
    let started = Instant::now();
    let mut told = Instant::now();
    let mut announced = false;
    while node.count() < count {
        if started.elapsed() > LIMIT {
            return false;
        }
        if told.elapsed() >= std::time::Duration::from_secs(10) {
            told = Instant::now();
            eprintln!(
                "catch-up: {:?} in, {} of {count} blocks, {:?}",
                started.elapsed(),
                node.count(),
                node.state()
            );
        }
        if !announced && node.view().target.to_raw() >= count {
            // Every block above the tip is in `T`: an announce of it is
            // not proved again.
            let heights = node.count()..count;
            let heights: Vec<u64> = match order {
                Order::TopDown => heights.rev().collect(),
                Order::BottomUp => heights.collect(),
            };
            for height in heights {
                for &id in silent {
                    assert!(node.inject(id, compact_announcement(held, height)).await);
                }
            }
            announced = true;
        }
        tokio::time::sleep(TICK).await;
        if announced {
            release(node, honest.0, honest.1).await;
        }
        node.advance(TICK);
    }
    true
}

/// The catch-up of [`silent_announcers_do_not_slow_a_catch_up`] beside
/// three silent inbound sessions announcing in `order`: how long it took,
/// and how many 2009s and 2013s the silent sessions were sent.
async fn beside_silent_announcers(
    corpus: &shekyl_p2p_harness::sync::Corpus,
    steps: &[shekyl_p2p_harness::sync::Step],
    start: usize,
    held: &shekyl_p2p_harness::sync::Chain,
    count: u64,
    order: Order,
) -> (std::time::Duration, usize, usize) {
    let mut loud = Node::start_pooled(
        "fill-catch",
        corpus.rules(),
        &steps[..start],
        2,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;
    let mut silent = Vec::new();
    let mut quiets = Vec::new();
    for _ in 0..3 {
        let (peer, seen) = ServingPeer::new(Arc::clone(&held.store), Bodies::Honest);
        silent.push(loud.accept(Box::new(peer.silent_on_missing()), None).await);
        quiets.push(seen);
    }
    let frames = Arc::new(Mutex::new(Vec::new()));
    let (peer, _) = ServingPeer::new(Arc::clone(&held.store), Bodies::Hold(Arc::clone(&frames)));
    let started = Instant::now();
    let honest = loud.connect(Box::new(peer), Some(claim_of(held))).await;
    assert!(
        catch_up(&loud, &held.store, (honest, &frames), &silent, count, order).await,
        "{order:?}: count {} of {count}",
        loud.count()
    );
    let flooded = started.elapsed();
    for &id in &silent {
        assert_eq!(
            loud.closed(id),
            None,
            "{order:?}: a silent announcer is not closed"
        );
    }
    loud.stop().await;
    let asked = quiets.iter().map(|seen| seen.missing()).sum();
    let served = quiets.iter().map(|seen| seen.bodies()).sum();
    (flooded, asked, served)
}

/// Rick's catch-up case (2026-12-31): a node catching up beside one
/// honest peer, from [`LEAD`] blocks below the corpus's first block that
/// lists a transaction to its tip, while three silent inbound sessions
/// announce every block empty and answer no 2009, finishes close to the
/// speed of the same catch-up without them. A short announce starts a
/// fill only when the block's parent is had and no valid header in `T`
/// stands on the block (rule 3). In a catch-up every header is proven
/// before its body comes, so only the newest block may be filled: the
/// body planner fetches the rest, a silent announcer cannot hold a block
/// for [`ASK_ANOTHER_AFTER`]s, and no 2009 reaches a silent session.
///
/// The silent sessions announce in both orders ([`catch_up`]): top down,
/// each announce reaches the node before its block's parent is had;
/// bottom up, once the parent is had and before a 2013 is out for the
/// block. The honest answers are held the same way in every run. The
/// silent sessions answer 2013s, as the session that holds a block in
/// Rick's case a does; the line prints how many they were sent. The hand
/// clock is ticked at the wall's pace, so a fill's wait costs its ten
/// seconds. "Close" is within one [`ASK_ANOTHER_AFTER`]: a short block
/// held by its silent announcers costs two of them before its reach
/// widens.
///
/// Red edit: in `short_announce_may_fill`, leave out the `is_tip`
/// check. Bottom up, the short blocks are filled from their silent
/// announcers, and 2009s go to them.
///
/// [`ASK_ANOTHER_AFTER`]: shekyl_chain_sync::ASK_ANOTHER_AFTER
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silent_announcers_do_not_slow_a_catch_up() {
    logs();
    let (corpus, steps) = full();
    // Only a block that lists a transaction is announced short: the
    // catch-up starts below the first of them.
    let listing: Vec<usize> = steps
        .iter()
        .enumerate()
        .filter(|(_, step)| !step.bodies.is_empty())
        .map(|(index, _)| index)
        .collect();
    eprintln!(
        "catch-up: {} of {} blocks list a transaction, the first at {:?}",
        listing.len(),
        steps.len(),
        listing.first()
    );
    assert!(
        listing.len() >= LISTING_FLOOR,
        "the corpus lists too few blocks with a transaction: {}",
        listing.len()
    );
    let start = listing[0].saturating_sub(LEAD);
    let held = source("fill-catch-src", &corpus, &steps).await;
    let (count, _, _) = held.tip().expect("a chain");

    let mut quiet = Node::start_pooled(
        "fill-catch-quiet",
        corpus.rules(),
        &steps[..start],
        2,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;
    let frames = Arc::new(Mutex::new(Vec::new()));
    let (peer, _) = ServingPeer::new(Arc::clone(&held.store), Bodies::Hold(Arc::clone(&frames)));
    let started = Instant::now();
    let honest = quiet.connect(Box::new(peer), Some(claim_of(&held))).await;
    assert!(
        catch_up(
            &quiet,
            &held.store,
            (honest, &frames),
            &[],
            count,
            Order::TopDown
        )
        .await,
        "the quiet catch-up"
    );
    let unflooded = started.elapsed();
    quiet.stop().await;

    let blocks = count - u64::try_from(start).expect("a height fits");
    let mut failed = Vec::new();
    for order in [Order::TopDown, Order::BottomUp] {
        let (flooded, asked, served) =
            beside_silent_announcers(&corpus, &steps, start, &held, count, order).await;
        eprintln!(
            "catch-up of {blocks} blocks, {order:?}: alone {unflooded:?}, beside three \
             silent announcers {flooded:?}; 2009s to them {asked}, 2013s to them {served}"
        );
        if asked != 0 {
            failed.push(format!("{order:?}: {asked} 2009s to the silent announcers"));
        }
        if flooded > unflooded + shekyl_chain_sync::ASK_ANOTHER_AFTER {
            failed.push(format!(
                "{order:?}: beside silent announcers {flooded:?}, alone {unflooded:?}"
            ));
        }
    }
    held.stop().await;
    assert!(
        failed.is_empty(),
        "a short block in a catch-up is filled from its silent announcers: {failed:?}"
    );
}
