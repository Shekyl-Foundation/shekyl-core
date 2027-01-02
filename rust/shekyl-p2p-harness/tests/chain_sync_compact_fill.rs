// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A compact block resolved from the pool (PR2-Q4, `DRS_X_STORE_FLIP.md`).
//!
//! An announced block carries no transaction. Its listed transactions are
//! filled from the bodies the node's pool shows, and only the indices still
//! missing are asked of a peer that announced it (2009).

use std::sync::Arc;
use std::time::Instant;

use shekyl_chain_store::store::ChainStore;
use shekyl_p2p_harness::sync::{compact_announcement, listed_txs, Bodies, Node, Seen, ServingPeer};
use shekyl_transport_layer::SocketId;

#[allow(dead_code)]
#[path = "chain_sync/support.rs"]
mod support;

use support::{claim, logs, rng, session_rng, source, LIMIT};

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
