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

use shekyl_p2p_harness::sync::{compact_announcement, listed_txs, Bodies, Node, ServingPeer};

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
/// the node's pool all shows: the 2008, and every 2009 and its answer.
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
    let start = Instant::now();
    assert!(node.inject(id, announce).await);
    assert!(
        node.wait(LIMIT, |node| node.count() == height + 1).await,
        "the announced block did not connect"
    );
    let elapsed = start.elapsed();
    eprintln!(
        "compact-fill: height {height}, listed {listed}, connected in {} ms; 2008 {announce_bytes} B; \
         2009s {} asking {:?}; 2009 answers {} B",
        elapsed.as_millis(),
        seen.missing(),
        seen.missing_indices(),
        seen.missing_reply_bytes(),
    );
    node.stop().await;
    held.stop().await;
}
