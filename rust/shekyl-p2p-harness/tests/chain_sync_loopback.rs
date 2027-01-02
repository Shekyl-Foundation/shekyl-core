// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! CS-Q11 end to end (`P2P_3_CHAIN_SYNC_BRIEF.md`, CS-3 §5): the sync
//! model, driven by real cells over the seam, with real RandomX
//! under the hasher budget, syncing a real store through the real ingest
//! entry, against each scripted peer.
//!
//! The model's reason for each close is read off the owner's log line,
//! which carries the node's span: tests run side by side in one process,
//! and the span says which node closed which session. The inbound claim
//! and the relay fan-out are `chain_sync_claim_relay.rs`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use shekyl_chain_ingest::pow::Pow;
use shekyl_chain_rules::{form_header, target_claim, FormAttempt};
use shekyl_chain_store::codec::FollowingDegradedCell;
use shekyl_chain_store::store::SnapshotView;
use shekyl_chain_sync::SyncState;
use shekyl_levin::{
    Command, RequestBodies, ResponseBodies, ResponseHeaders, REQUESTS_IN_FLIGHT_HEADERS,
};
use shekyl_p2p_harness::sync::{
    announcement, fork_headers, frame, own_hasher, request_headers, Bodies, Corpus,
    HeaderChainPeer, Heard, Node, ServingPeer, Silent, Step, SyncPeer,
};
use shekyl_p2p_session::harness::new_transactions;
use shekyl_transport_layer::CloseKind;
use shekyl_types::{BlockHash, BlockHeight};
use shekyl_wire::{Block, PowBlob};
#[path = "chain_sync/support.rs"]
mod support;

use support::{
    claim, claim_of, logs, rng, session_rng, source, spend, wait_synced, CLOSES, LIMIT, UNPLACED,
};

/// Whether a header or body request on node `tag` was planned with no
/// place on its session.
fn unplaced(tag: &str) -> bool {
    UNPLACED
        .lock()
        .expect("unplaced")
        .iter()
        .any(|unplaced| unplaced == tag)
}

/// The model's closes on node `tag`, by session.
fn model_closes(tag: &str) -> HashMap<u64, String> {
    CLOSES
        .lock()
        .expect("closes")
        .iter()
        .filter(|(node, _, _)| node == tag)
        .map(|(_, session, cause)| (*session, cause.clone()))
        .collect()
}

// ---------------------------------------------------------- the honest --

/// A fresh node syncs a captured corpus from two honest peers and reaches
/// `Synced`. Every block connects through `form_judged`: the substrate
/// hashes each header once, and nothing else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fresh_node_syncs_a_corpus_from_two_honest_peers_hashing_headers_only() {
    logs();
    let (corpus, steps) = spend();
    let held = source("honest-src", &corpus, &steps).await;
    let (count, _, _) = held.tip().expect("a chain");
    let mut node = Node::start(
        "honest",
        corpus.rules(),
        &steps[..1],
        2,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;
    let before = node.hashes();
    // Every state the node's handle publishes, in order. With genesis
    // alone and no claim yet, the first session is `Synced`; the claim
    // then makes the node `Behind` until the chain is in.
    let mut handle = node.state.subscribe();
    let published = Arc::new(Mutex::new(vec![*handle.borrow_and_update()]));
    let watcher = {
        let published = Arc::clone(&published);
        tokio::spawn(async move {
            while handle.changed().await.is_ok() {
                let state = *handle.borrow_and_update();
                published.lock().expect("states").push(state);
            }
        })
    };
    let mut seen = Vec::new();
    for _ in 0..2 {
        let (peer, asked) = ServingPeer::new(Arc::clone(&held.store), Bodies::Honest);
        seen.push(asked);
        node.connect(Box::new(peer), Some(claim_of(&held))).await;
    }
    wait_synced(&node, count).await;
    assert_eq!(
        node.hashes() - before,
        count - 1,
        "one hash per header and none in the entry"
    );
    // The handle went NoView, then Behind, then Synced. The recorder
    // takes each `changed` on its own task. Aborting it drops a
    // notification it has not read, so the value on the watch is the
    // end of the history whether or not that task stored it.
    watcher.abort();
    let mut states = published.lock().expect("states").clone();
    let current = *node.state.borrow();
    if states.last() != Some(&current) {
        states.push(current);
    }
    let kinds: Vec<&str> = states
        .iter()
        .map(|state| match state {
            SyncState::NoView => "NoView",
            SyncState::Behind { .. } => "Behind",
            SyncState::Following { .. } => "Following",
            SyncState::Arriving | SyncState::Synced => "Synced",
        })
        .collect();
    let behind = kinds.iter().position(|kind| *kind == "Behind");
    assert!(
        kinds.first() == Some(&"NoView")
            && behind.is_some()
            && kinds.last() == Some(&"Synced")
            && kinds.iter().rposition(|kind| *kind == "Synced") > behind,
        "the handle published {kinds:?}"
    );
    // `Behind` names what sync works towards: the corpus's block count.
    assert!(
        states.iter().any(
            |state| matches!(state, SyncState::Behind { target, .. } if target.to_raw() == count)
        ),
        "the handle published {states:?}"
    );
    // The chain fits one response: one header request, and no span
    // offered over another and fetched again.
    assert_eq!(seen.iter().map(|seen| seen.headers()).sum::<usize>(), 1);
    let bodies: usize = seen.iter().map(|seen| seen.bodies()).sum();
    assert!(
        bodies <= usize::try_from(count).expect("small"),
        "{bodies} body requests for {count} blocks"
    );
    assert!(model_closes("honest").is_empty());
    node.stop().await;
    held.stop().await;
}

// ---------------------------------------------------------- adversaries --

/// A peer whose chain ends below the work it states, and below this
/// node's, closes at `ClaimUnmet`.
///
/// The liar states the inflated work in every response's `tip_work` as well
/// as in its handshake: a response's `tip_work` replaces the claim (CS-Q2
/// step 1), so a peer that reports its real tip work there is not lying.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_liar_closes_at_claim_unmet() {
    logs();
    let (corpus, steps) = spend();
    let short = source("liar-src", &corpus, &steps[..41]).await;
    let node = Node::start(
        "liar",
        corpus.rules(),
        &steps,
        2,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;
    let mut node = node;
    let (_, _, top) = short.tip().expect("a chain");
    let (peer, seen) = ServingPeer::new(Arc::clone(&short.store), Bodies::Honest);
    let id = node
        .connect(Box::new(peer.stating(400)), Some(claim(400, 400, top)))
        .await;
    assert!(
        node.wait(LIMIT, |node| node.closed(id).is_some()).await,
        "the liar was not closed; asked {} times",
        seen.headers()
    );
    assert_eq!(
        model_closes("liar").get(&id.get()).map(String::as_str),
        Some("ClaimUnmet")
    );
    node.stop().await;
    short.stop().await;
}

/// A peer that serves every header and marks every body unavailable keeps
/// its session and serves nothing: the node does not move.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_withholder_keeps_its_session_and_serves_nothing() {
    logs();
    let (corpus, steps) = spend();
    let held = source("withhold-src", &corpus, &steps).await;
    let mut node = Node::start(
        "withhold",
        corpus.rules(),
        &steps[..1],
        2,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;
    let (peer, seen) = ServingPeer::new(Arc::clone(&held.store), Bodies::Withhold);
    let id = node.connect(Box::new(peer), Some(claim_of(&held))).await;
    assert!(
        node.wait(LIMIT, |_| seen.bodies() >= 1).await,
        "no body was asked for"
    );
    // A few more rounds: still open, still at genesis.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(node.closed(id), None);
    assert_eq!(node.count(), 1);
    assert!(matches!(node.state(), SyncState::Behind { .. }));
    node.stop().await;
    held.stop().await;
}

/// The sync owner publishes its header frontier for the ingest's ranked
/// list while a run stands, and takes it back when the run ends
/// (`RANDOMX_CACHE_ACTOR.md` §5.1, HA-F1). A peer that serves every header
/// and withholds every body leaves a proven run standing: the frontier
/// names the seed the run's headers hash under, block 0's id on this
/// corpus, and the hasher keeps that one cache. Closing the session ends
/// the run, and the frontier is withdrawn.
///
/// Red edits: in the owner, drop the `publish_frontier` call after a
/// batch of commands: the watch never names a seed. Have
/// `publish_frontier` send only a frontier that is `Some`: the seed is
/// still published after the session closes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_owner_publishes_a_standing_runs_frontier_and_withdraws_it_when_the_run_ends() {
    logs();
    let (corpus, steps) = spend();
    let held = source("frontier-src", &corpus, &steps).await;
    let mut node = Node::start(
        "frontier",
        corpus.rules(),
        &steps[..1],
        2,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;
    let (_, _, genesis) = node.chain.tip().expect("genesis is connected");
    let frontier = node.chain.frontier.subscribe();
    assert_eq!(*frontier.borrow(), None, "no run, no frontier");
    let (peer, seen) = ServingPeer::new(Arc::clone(&held.store), Bodies::Withhold);
    let id = node.connect(Box::new(peer), Some(claim_of(&held))).await;
    assert!(
        node.wait(LIMIT, |_| seen.bodies() >= 1).await,
        "no body was asked for"
    );
    // A body is asked for once the run's headers are proven, and the
    // frontier is published in the batch that proved them.
    assert!(
        node.wait(LIMIT, |_| frontier.borrow().is_some()).await,
        "a standing run published no frontier"
    );
    assert_eq!(
        frontier.borrow().map(|frontier| frontier.seed),
        Some(genesis),
        "every height on this corpus hashes under block 0's id"
    );
    node.close(id);
    assert!(
        node.wait(LIMIT, |_| frontier.borrow().is_none()).await,
        "the frontier outlived its run"
    );
    node.stop().await;
    held.stop().await;
}

/// A peer slower than the body deadline is excluded as a body source and
/// not closed; its late answer closes nothing; an honest peer that never
/// served a header, and names our tip, finishes the sync (CS-F8). No body
/// request finds its session without a place.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_slow_drip_is_excluded_as_a_body_source_and_not_closed() {
    logs();
    let (corpus, steps) = spend();
    let held = source("drip-src", &corpus, &steps).await;
    let (count, _, _) = held.tip().expect("a chain");
    let mut node = Node::start(
        "drip",
        corpus.rules(),
        &steps[..1],
        2,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;
    let late = Arc::new(Mutex::new(Vec::new()));
    let (peer, seen) = ServingPeer::new(Arc::clone(&held.store), Bodies::Hold(Arc::clone(&late)));
    let drip = node.connect(Box::new(peer), Some(claim_of(&held))).await;
    assert!(
        node.wait(LIMIT, |_| seen.bodies() >= 1).await,
        "no body was asked for"
    );
    let asked = seen.bodies();
    // Past every body deadline: the budget at the rate floor, plus transit.
    node.advance(Duration::from_secs(4_096));
    let (honest, _) = ServingPeer::new(Arc::clone(&held.store), Bodies::Honest);
    node.connect(Box::new(honest), Some(claim_of(&held))).await;
    wait_synced(&node, count).await;
    assert_eq!(seen.bodies(), asked, "an excluded source was asked again");
    // The late answers arrive now.
    let frames: Vec<Vec<u8>> = late.lock().expect("held").drain(..).collect();
    assert!(!frames.is_empty());
    for frame in frames {
        assert!(node.inject(drip, frame).await);
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(node.closed(drip), None);
    assert!(!model_closes("drip").contains_key(&drip.get()));
    // The drip holds its 2013 places, and the planners chose each
    // request's session by its free places (`LO-1`; Rick, 2026-12-26,
    // #2088 review item 3): no request was planned with none. Red edit:
    // the owner reports room for bodies on a session whose places are all
    // out.
    assert!(!unplaced("drip"), "a request was planned with no place");
    node.stop().await;
    held.stop().await;
}

/// Release every body answer `frames` holds to session `id`.
async fn release(node: &Node, id: shekyl_p2p_session::SocketId, frames: &Mutex<Vec<Vec<u8>>>) {
    let held: Vec<Vec<u8>> = frames.lock().expect("held").drain(..).collect();
    for frame in held {
        assert!(node.inject(id, frame).await, "the session took no answer");
    }
}

/// The seats the harness door offers a sync: its 64, less the one kept
/// for a block this node mines.
const SEATS: u64 = 63;

/// **What a batch raises waits for it to drain** (Rick, 2026-12-28). The
/// owner runs a batch of the model's commands in order, and the model
/// planned each against the places the tables showed when it was called.
/// A span's offer samples the door's room; a sample taken there, handed
/// straight back to the model, planned the next span into the place a
/// request later in the same batch was about to use, and that request
/// was never sent: the node waited on it for good, its blocks unasked.
///
/// One peer, whose body answers the test releases by hand, holds
/// `SEATS + 8` blocks. The node asks for the first `SEATS`, which fill
/// the door, then, once they connect, the last seven. The peer's chain
/// then grows to `2 * SEATS + 15` blocks, which it announces, and the
/// node takes the headers. Released now, the seven are offered and the
/// next span is planned in the same step; the offer leaves `SEATS - 7`
/// seats, so a model asked again inside that batch plans another span
/// into the place the first was to take.
///
/// Red edit: `Owner::raise` hands what a batch raises straight to the
/// model, and runs the batch it asks for inside the one draining. The
/// owner logs a body request planned with no place, and the node stands
/// at `SEATS + 8` blocks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_span_offered_in_a_batch_leaves_the_next_request_its_place() {
    logs();
    let corpus = Corpus::open("median-full");
    let steps = corpus.steps();
    let first = usize::try_from(SEATS + 8).expect("small");
    let total = usize::try_from(2 * SEATS + 15).expect("small");
    assert!(
        steps.len() >= total,
        "the corpus is too short: {}",
        steps.len()
    );
    let held = source("batch-src", &corpus, &steps[..first]).await;
    let mut node = Node::start(
        "batch",
        corpus.rules(),
        &steps[..1],
        2,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;
    let frames = Arc::new(Mutex::new(Vec::new()));
    let (peer, seen) = ServingPeer::new(Arc::clone(&held.store), Bodies::Hold(Arc::clone(&frames)));
    let id = node.connect(Box::new(peer), Some(claim_of(&held))).await;
    let held_answers = || frames.lock().expect("held").len();
    assert!(
        node.wait(LIMIT, |_| held_answers() == 1).await,
        "no body was asked for"
    );
    release(&node, id, &frames).await;
    let count = u64::try_from(first).expect("small");
    assert!(
        node.wait(LIMIT, |node| held_answers() == 1 || node.count() == count)
            .await,
        "count {}, asked {}",
        node.count(),
        seen.bodies()
    );
    assert!(
        node.wait(LIMIT, |node| node.count() == SEATS + 1).await,
        "the first span was not the door's seats: count {}, asked {}, held {}",
        node.count(),
        seen.bodies(),
        held_answers()
    );
    assert_eq!(
        (seen.bodies(), held_answers()),
        (2, 1),
        "the last seven are held"
    );

    held.apply(&steps[first..total]).await;
    let top = u64::try_from(total - 1).expect("small");
    assert!(
        node.inject(id, announcement(&held.store, top)).await,
        "the announcement was not taken"
    );
    let total = u64::try_from(total).expect("small");
    assert!(
        node.wait(LIMIT, |node| node.view().target.to_raw() == total)
            .await,
        "view {:?}",
        node.view()
    );
    assert_eq!(
        seen.bodies(),
        2,
        "a body was asked for before its place came back"
    );

    // The last seven are released, then each later answer as it comes.
    let started = Instant::now();
    while !(unplaced("batch") || (node.state() == SyncState::Synced && node.count() == total)) {
        assert!(
            started.elapsed() < LIMIT,
            "count {}, view {:?}",
            node.count(),
            node.view()
        );
        release(&node, id, &frames).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        !unplaced("batch"),
        "a body request was planned with no place"
    );
    wait_synced(&node, total).await;
    assert_eq!(node.closed(id), None);
    node.stop().await;
    held.stop().await;
}

/// A fork with less work than this node's chain is never asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_low_work_fork_is_never_asked_for() {
    logs();
    let (corpus, steps) = spend();
    let mut node = Node::start(
        "lowwork",
        corpus.rules(),
        &steps,
        2,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;
    let mut chain: Vec<(BlockHash, Vec<u8>)> = (0..=60)
        .map(|height| {
            let block = node.chain.block(height);
            (block.hash(), block.pow_blob())
        })
        .collect();
    chain.extend(fork_headers(&node.chain, 60, 5));
    let (_, top_work, _) = node.chain.tip().expect("a chain");
    let top = chain.last().expect("a fork").0;
    let (peer, seen) = HeaderChainPeer::new(chain, 66);
    let id = node.connect(Box::new(peer), Some(claim(66, 66, top))).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(top_work > 66);
    assert_eq!(seen.headers(), 0, "a lighter chain was asked for");
    assert_eq!(node.closed(id), None);
    assert_eq!(node.state(), SyncState::Synced);
    node.stop().await;
}

/// A heavier branch below this node's tip is fetched and switched to
/// (`SO-D12u`, `ARCHIVAL_SETTLEMENT_WRITER.md` §18.4). The node holds the
/// spend corpus (tip 81); the peer holds the bond-post corpus (tip 108).
/// Both leave the same genesis, so the peer's chain is a branch from
/// height 0 that stays lighter than the node's for its first 81 blocks.
/// The door's window seats at most 32 blocks a span, so the node asks for
/// that branch in at least three spans below its own tip, each capped
/// from the fork and the branch blocks its entry already holds, before the
/// branch outweighs its chain and the node switches.
///
/// Red edit: answer `None` for `SpanOn::Branch` in the owner's
/// `bodies_cap`. No body request on the branch is sent and the node never
/// leaves its own chain.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_heavier_branch_below_the_tip_is_fetched_and_switched_to() {
    logs();
    let (corpus, steps) = spend();
    let branch = Corpus::open("bond-post");
    let branch_steps = branch.steps();
    assert_eq!(steps[0].block, branch_steps[0].block, "one genesis");
    assert_ne!(
        steps[1].block, branch_steps[1].block,
        "the chains part above genesis"
    );
    let held = source("branch-src", &branch, &branch_steps).await;
    let (count, _, top) = held.tip().expect("a chain");
    let mut node = Node::start(
        "branch",
        corpus.rules(),
        &steps,
        2,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;
    let (own_count, own_work, _) = node.chain.tip().expect("a chain");
    let (_, branch_work, _) = held.tip().expect("a chain");
    // The branch outweighs the node's chain only once the node holds more
    // of it than the node's own blocks above genesis: more than two spans
    // of 32 at fixed difficulty, so at least three are asked below the tip.
    assert!(
        own_count - 1 > 2 * 32 && count > own_count && own_work < branch_work,
        "the node's own chain is longer than two spans and lighter than the branch"
    );
    let (peer, seen) = ServingPeer::new(Arc::clone(&held.store), Bodies::Honest);
    let id = node.connect(Box::new(peer), Some(claim_of(&held))).await;
    wait_synced(&node, count).await;
    let (_, _, now_top) = node.chain.tip().expect("a chain");
    assert_eq!(now_top, top, "the node switched to the branch");
    assert!(
        seen.bodies() >= 3,
        "{} body requests: the branch below the tip spans at least three",
        seen.bodies()
    );
    assert_eq!(node.closed(id), None);
    assert!(model_closes("branch").is_empty());
    node.stop().await;
    held.stop().await;
}

/// A heavier fork past the reorg cap raises the alarm: the latch is
/// written by the connector and read back set, with its evidence.
///
/// The test supplies one event after the fork's response: the evidence
/// draw waits for the next event (CS-Q2 step 3), and an idle node's next
/// event is the answered request's deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_past_cap_heavier_fork_raises_the_alarm_and_the_latch_reads_back() {
    logs();
    // The shortest corpus under a reorg cap short of its length, through
    // regtest's reorg-depth permit (NI-R6): 82 blocks under a cap of 32.
    // The fork leaves the chain six blocks past the cap.
    const CAP: u64 = 32;
    let (corpus, steps) = spend();
    let rules = corpus.rules_under_reorg_depth(CAP);
    let mut node = Node::start(
        "pastcap",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;
    let (count, work, _) = node.chain.tip().expect("a chain");
    let depth = CAP + 6;
    let fork_at = count - 1 - depth;
    let mut chain: Vec<(BlockHash, Vec<u8>)> = (0..=fork_at)
        .map(|height| {
            let block = node.chain.block(height);
            (block.hash(), block.pow_blob())
        })
        .collect();
    // Heavier: thirty blocks longer than the chain it leaves.
    let fork_len = depth + 30;
    let fork = fork_headers(&node.chain, fork_at, fork_len);
    let top = fork.last().expect("a fork").0;
    chain.extend(fork);
    let fork_work = u128::from(fork_at + 1 + fork_len);
    assert!(fork_work > work, "the fork is heavier");
    let (peer, seen) = HeaderChainPeer::new(chain, fork_work);
    let id = node
        .connect(
            Box::new(peer),
            Some(claim(fork_at + 1 + fork_len, fork_work, top)),
        )
        .await;
    assert!(
        node.wait(LIMIT, |_| seen.headers() >= 1).await,
        "the fork was not asked for"
    );
    // The response makes the fork a candidate; the one evidence draw waits
    // for the next event (CS-Q2 step 3). On an idle node that is the
    // answered request's deadline. The clock moves only once the owner has
    // handled the response (its view records the session's rate): a
    // deadline handled first finds the request still in flight.
    assert!(
        node.wait(LIMIT, |node| node
            .view()
            .sessions
            .iter()
            .any(|row| row.session == id && row.rate.is_some()))
            .await,
        "the fork's response was never handled"
    );
    node.advance(Duration::from_secs(4_096));
    assert!(
        node.wait(LIMIT, Node::alarm).await,
        "the alarm was not raised: {} header requests, state {:?}, closed {:?}, model {:?}",
        seen.headers(),
        node.state(),
        node.closed(id),
        model_closes("pastcap")
    );
    let snap = node.chain.store.begin_read().expect("a read");
    let latch = snap
        .get_property::<FollowingDegradedCell>()
        .expect("a read")
        .expect("the latch is set");
    assert!(latch.fork_at.to_raw() <= fork_at, "{latch:?}");
    assert!(latch.work.to_raw() > work);
    drop(snap);
    assert_eq!(node.count(), count, "nothing past the cap connected");
    node.stop().await;
}

/// A header whose proof fails closes its supplier on that one hash.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_header_closes_on_its_first_real_hash() {
    logs();
    let (corpus, steps) = spend();
    // A target of 2: half of all hashes fail it.
    let rules = corpus.rules_at(2);
    let mut node = Node::start(
        "forged",
        rules,
        &steps[..1],
        2,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;
    let genesis = node.chain.block(0);
    let Step { block, .. } = &steps[1];
    let mut forged = Block::from_bytes(block).expect("a block");
    // The test's own hasher: it searches for a nonce that fails, apart
    // from the node whose close is the subject.
    let prover = own_hasher(2);
    let snap = node.chain.store.begin_read().expect("a read");
    let view = SnapshotView::new(&snap);
    let connecting = BlockHeight::from_raw(1);
    let rule_set = rules.in_force(connecting);
    let target = target_claim(&view, connecting, &rule_set).expect("a read");
    drop(snap);
    static RUNNING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    // Ranked, so the search's hashes share one build.
    prover.hasher.rank(
        shekyl_hasher::Ranked::new(
            shekyl_pow_randomx::Seedhash::from_bytes(*genesis.hash().as_bytes()),
            None,
            None,
        )
        .expect("one seed"),
    );
    let passes = |block: &Block, prover: &shekyl_p2p_harness::sync::OwnHasher| {
        let pow = PowBlob::read(&block.pow_blob()).expect("a preimage");
        let formed = prover
            .pow
            .run(
                shekyl_hasher::Class::HeaderPow,
                genesis.hash(),
                &RUNNING,
                |job| {
                    form_header(
                        &pow,
                        &rule_set,
                        job,
                        genesis.hash(),
                        target,
                        FormAttempt::FIRST,
                    )
                },
            )
            .expect("the test's hasher runs for the test's life");
        matches!(formed, Ok(Ok(_)))
    };
    let failing = (0..64u32)
        .find(|nonce| {
            forged.header.nonce = *nonce;
            !passes(&forged, &prover)
        })
        .expect("a nonce that fails target 2");
    forged.header.nonce = failing;
    let chain = vec![
        (genesis.hash(), genesis.pow_blob()),
        (forged.hash(), forged.pow_blob()),
    ];
    let (peer, _) = HeaderChainPeer::new(chain, 1_000);
    let before = node.hashes();
    let id = node
        .connect(Box::new(peer), Some(claim(2, 1_000, forged.hash())))
        .await;
    assert!(
        node.wait(LIMIT, |node| node.closed(id).is_some()).await,
        "the forger was not closed"
    );
    let cause = model_closes("forged").get(&id.get()).cloned();
    assert!(
        cause
            .as_deref()
            .is_some_and(|cause| cause.starts_with("HeaderRefused")),
        "{cause:?}"
    );
    assert_eq!(node.hashes() - before, 1, "one hash, then the close");
    node.stop().await;
}

/// **Three dialed peers whose blocks are a day ahead of this node's clock
/// name the clock, by a day, and every one of them is closed as before.**
/// Two do not name it. The first header past the limit is minutes ahead
/// and the newest is a day ahead: the figure is the newest's. What the
/// node reports of its sync does not follow the warning, and the warning
/// ends an hour after the last refusal, with no session open and nobody
/// connecting.
///
/// Red edits: publish nothing; arm no wake for the warning; leave the
/// machine's sleep out of the figure. Sending the record after the close
/// is not red here, since the session's endpoint is still held then;
/// `clock_refusal_tests` pins that order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peers_a_day_ahead_name_the_clock_and_are_closed_as_before() {
    const DAY: u64 = 86_400;
    logs();
    let (corpus, steps) = spend();
    let mut node = Node::start(
        "clock",
        corpus.rules(),
        &steps[..1],
        2,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;
    let genesis = node.chain.block(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs();
    let mut first = Block::from_bytes(&steps[1].block).expect("a block");
    first.header.timestamp = now + 1_200;
    let mut newest = Block::from_bytes(&steps[2].block).expect("a block");
    newest.header.previous = first.hash();
    newest.header.timestamp = now + DAY;
    let chain: Vec<_> = [&genesis, &first, &newest]
        .into_iter()
        .map(|block| (block.hash(), block.pow_blob()))
        .collect();
    let before = node.hashes();
    let mut peers = Vec::new();
    for dialed in 1..=3 {
        assert_eq!(node.clock_behind(), None, "{} peers", dialed - 1);
        let (peer, _) = HeaderChainPeer::new(chain.clone(), 1_000);
        let id = node
            .connect(Box::new(peer), Some(claim(3, 1_000, newest.hash())))
            .await;
        assert!(
            node.wait(LIMIT, |node| node.closed(id).is_some()).await,
            "peer {dialed} was not closed"
        );
        peers.push(id);
    }
    let behind = node.clock_behind().expect("three peers name the clock");
    // The test's own seconds pass between its clock and the node's.
    assert!((DAY - 600..=DAY).contains(&behind.as_secs()), "{behind:?}");
    let closes = model_closes("clock");
    for id in &peers {
        assert_eq!(
            closes.get(&id.get()).map(String::as_str),
            Some("HeaderRefused(C1)")
        );
    }
    assert_eq!(node.hashes(), before, "nothing was hashed");
    assert_eq!(node.count(), 1, "nothing connected");
    assert!(
        !matches!(node.state(), SyncState::Behind { .. }),
        "the warning moved the state: {:?}",
        node.state()
    );

    // Half an hour spends every deadline the closed sessions left. The
    // node's timer moved and its wall clock did not, so the figure grows by
    // as much once the owner has weighed it.
    let half = Duration::from_secs(1_800);
    node.advance(half);
    assert!(
        node.wait(LIMIT, |node| {
            node.clock_behind()
                .is_some_and(|now| now > behind + half / 2)
        })
        .await,
        "a standing warning was not weighed again"
    );
    // From here only the warning's own wake weighs it. It counts a sleep,
    // which its refusals do not age by.
    node.sleep_machine(half * 2);
    node.advance(half / 2);
    assert!(
        node.wait(LIMIT, |node| {
            node.clock_behind()
                .is_some_and(|now| now > behind + half * 3)
        })
        .await,
        "the sleep was not counted"
    );
    node.advance(half / 2);
    assert!(
        node.wait(LIMIT, |node| node.clock_behind().is_none()).await,
        "a warning nothing renewed stands"
    );
    node.stop().await;
}

/// A body that is not its header's (a transaction it does not list)
/// closes the supplier at CEN-G2; the header survives, and an honest
/// peer's body connects under it unhashed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_substituted_body_closes_the_supplier_and_the_header_survives() {
    substituted("subst-body", Bodies::SubstituteBody, "Bind(G2)").await;
}

/// References that are not the block's close the supplier at CEN-J29; the
/// header survives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn substituted_references_close_the_supplier_and_the_header_survives() {
    substituted("subst-refs", Bodies::SubstituteReferences, "Bind(J29)").await;
}

async fn substituted(tag: &str, bodies: Bodies, expected: &str) {
    logs();
    let (corpus, steps) = spend();
    let held = source(&format!("{tag}-src"), &corpus, &steps).await;
    let (count, _, _) = held.tip().expect("a chain");
    let mut node = Node::start(
        tag,
        corpus.rules(),
        &steps[..1],
        2,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;
    let before = node.hashes();
    let (peer, _) = ServingPeer::new(Arc::clone(&held.store), bodies);
    let bad = node.connect(Box::new(peer), Some(claim_of(&held))).await;
    assert!(
        node.wait(LIMIT, |node| node.closed(bad).is_some()).await,
        "the substituter was not closed"
    );
    assert_eq!(
        model_closes(tag).get(&bad.get()).map(String::as_str),
        Some(expected)
    );
    // The headers survive. An honest peer that names our tip serves the
    // bodies under them (CS-F8), and nothing is hashed again.
    let (honest, _) = ServingPeer::new(Arc::clone(&held.store), Bodies::Honest);
    node.connect(Box::new(honest), Some(claim_of(&held))).await;
    wait_synced(&node, count).await;
    assert_eq!(
        node.hashes() - before,
        count - 1,
        "each header was hashed once, and none again"
    );
    node.stop().await;
    held.stop().await;
}

/// A server of skeletons only is not at fault: every block whose bodies
/// it serves whole connects, the first skeleton stops the span there, the
/// session stays open, and the skeleton's block is wanted whole from a
/// peer that names our tip (CS-F8).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_skeleton_only_server_is_kept_and_its_skeletons_are_wanted_whole() {
    logs();
    let (corpus, steps) = spend();
    let held = source("skeleton-src", &corpus, &steps).await;
    let (count, _, _) = held.tip().expect("a chain");
    let mut node = Node::start(
        "skeleton",
        corpus.rules(),
        &steps[..1],
        2,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;
    let (peer, seen) = ServingPeer::new(Arc::clone(&held.store), Bodies::Skeleton);
    let skeleton = node.connect(Box::new(peer), Some(claim_of(&held))).await;
    assert!(
        node.wait(LIMIT, |_| seen.bodies() >= 1).await,
        "no body was asked for"
    );
    let stopped = node
        .wait(LIMIT, |node| {
            let at = node.count();
            at > 1 && at < count
        })
        .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(stopped, "count {} of {count}", node.count());
    assert!(node.count() < count, "a skeleton connected");
    let (honest, _) = ServingPeer::new(Arc::clone(&held.store), Bodies::Honest);
    node.connect(Box::new(honest), Some(claim_of(&held))).await;
    wait_synced(&node, count).await;
    assert_eq!(node.closed(skeleton), None);
    assert!(!model_closes("skeleton").contains_key(&skeleton.get()));
    node.stop().await;
    held.stop().await;
}

/// A peer that names our tip and answers every body unavailable is the
/// withholder: kept, asked elsewhere first, and an honest peer finishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_naming_our_tip_and_withholding_every_body_is_the_withholder() {
    logs();
    let (corpus, steps) = spend();
    let held = source("named-src", &corpus, &steps).await;
    let (count, _, _) = held.tip().expect("a chain");
    let mut node = Node::start(
        "named",
        corpus.rules(),
        &steps[..1],
        2,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;
    // The headers come from a peer whose bodies do not bind: it closes, and
    // the headers stay.
    let (bad, _) = ServingPeer::new(Arc::clone(&held.store), Bodies::SubstituteBody);
    let bad = node.connect(Box::new(bad), Some(claim_of(&held))).await;
    assert!(
        node.wait(LIMIT, |node| node.closed(bad).is_some()).await,
        "the substituter was not closed"
    );
    let (withholder, asked) = ServingPeer::new(Arc::clone(&held.store), Bodies::Withhold);
    let withholder = node
        .connect(Box::new(withholder), Some(claim_of(&held)))
        .await;
    assert!(
        node.wait(LIMIT, |_| asked.bodies() >= 1).await,
        "the named tip made no body source"
    );
    assert_eq!(
        asked.headers(),
        0,
        "an equal-work session is not asked for headers"
    );
    assert_eq!(node.count(), 1);
    let (honest, _) = ServingPeer::new(Arc::clone(&held.store), Bodies::Honest);
    node.connect(Box::new(honest), Some(claim_of(&held))).await;
    wait_synced(&node, count).await;
    assert_eq!(node.closed(withholder), None);
    assert!(!model_closes("named").contains_key(&withholder.get()));
    node.stop().await;
    held.stop().await;
}

/// A flood of unsolicited announcements beside a solicited sync does not
/// stall it: the flooded sync finishes within a bound of the unflooded
/// one, and the flooder is not closed.
///
/// Announcements (2008) are the owner's once the router is attached
/// (CS-4), so the flood reaches the model. It is a separate peer sending
/// a well-formed announcement of the chain's last block, which the node
/// cannot place until its parent is in; each costs the owner a decode
/// and the model's parent check, and at most one is proven per session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_announce_flood_does_not_stall_a_solicited_sync() {
    logs();
    let (corpus, steps) = spend();
    let held = source("flood-src", &corpus, &steps).await;
    let (count, _, _) = held.tip().expect("a chain");

    let mut quiet = Node::start(
        "flood-quiet",
        corpus.rules(),
        &steps[..1],
        2,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;
    let started = Instant::now();
    let (peer, _) = ServingPeer::new(Arc::clone(&held.store), Bodies::Honest);
    quiet.connect(Box::new(peer), Some(claim_of(&held))).await;
    wait_synced(&quiet, count).await;
    let unflooded = started.elapsed();
    quiet.stop().await;

    let mut loud = Node::start(
        "flood",
        corpus.rules(),
        &steps[..1],
        2,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;
    let (genesis_count, genesis_work, genesis) = loud.chain.tip().expect("genesis");
    let started = Instant::now();
    let (peer, _) = ServingPeer::new(Arc::clone(&held.store), Bodies::Honest);
    loud.connect(Box::new(peer), Some(claim_of(&held))).await;
    // The flooder states genesis, as a handshake does: a session whose
    // claim never arrives would hold the opening until its deadline
    // (CS-Q2 step 8), which a hand clock does not reach.
    let flooder = loud
        .connect(
            Box::new(Silent),
            Some(claim(genesis_count, genesis_work, genesis)),
        )
        .await;
    let dial = Arc::clone(&loud.dial);
    let announce = announcement(&held.store, count - 1);
    const ANNOUNCES: usize = 2_000;
    let flood = tokio::task::spawn_blocking(move || {
        (0..ANNOUNCES)
            .filter(|_| dial.inject(flooder, announce.clone()))
            .count()
    });
    wait_synced(&loud, count).await;
    let flooded = started.elapsed();
    let sent = flood.await.expect("the flood ends");
    assert_eq!(sent, ANNOUNCES);
    assert_eq!(
        loud.closed(flooder),
        None,
        "an unplaceable announcement is no fault"
    );
    assert!(
        flooded <= unflooded * 3 + Duration::from_secs(10),
        "flooded {flooded:?}, unflooded {unflooded:?}"
    );
    eprintln!(
        "sync of {count} blocks: unflooded {unflooded:?}, beside {ANNOUNCES} announcements {flooded:?}"
    );
    loud.stop().await;
    held.stop().await;
}

/// A cell whose header does not read is the session layer's refusal: its
/// ingress refuses the bytes, and the session closes as refused. The cell
/// here sets a flag bit the layout does not define, in the header's third
/// byte, after the two of its length.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_malformed_cell_is_refused_by_the_ingress() {
    logs();
    let (corpus, steps) = spend();
    let mut node = Node::start(
        "malformed",
        corpus.rules(),
        &steps[..1],
        1,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;
    let (peer, _) = HeaderChainPeer::new(Vec::new(), 0);
    let id = node.connect(Box::new(peer), None).await;
    let mut bad = request_headers(vec![[0; 32]]);
    bad[2] |= 0x80;
    assert!(node.inject(id, bad).await);
    assert!(
        node.wait(LIMIT, |node| node.closed(id).is_some()).await,
        "the session stayed open"
    );
    assert_eq!(node.closed(id), Some(CloseKind::SessionRefused));
    node.stop().await;
}

// --------------------------------------------------------------- serving --

/// What an asking peer got back.
#[derive(Default)]
struct Answers {
    headers: Vec<ResponseHeaders>,
    bodies: Vec<ResponseBodies>,
}

struct Asker(Arc<Mutex<Answers>>);

impl SyncPeer for Asker {
    fn on_message(&mut self, heard: &Heard) -> Vec<Vec<u8>> {
        let mut answers = self.0.lock().expect("answers");
        match (heard.command, heard.reply) {
            (Command::ResponseHeaders, true) => answers.headers.push(
                ResponseHeaders::decode(&heard.payload).expect("the node's response decodes"),
            ),
            (Command::ResponseBodies, true) => answers
                .bodies
                .push(ResponseBodies::decode(&heard.payload).expect("the node's response decodes")),
            _ => {}
        }
        Vec::new()
    }
}

/// The node answers both requests from its store, with responses the
/// requester's own form checks accept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_node_serves_requests_its_own_form_checks_accept() {
    logs();
    let (corpus, steps) = spend();
    let mut node = Node::start(
        "serve",
        corpus.rules(),
        &steps,
        1,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;
    let (count, _, _) = node.chain.tip().expect("a chain");
    let answers = Arc::new(Mutex::new(Answers::default()));
    let id = node
        .connect(Box::new(Asker(Arc::clone(&answers))), None)
        .await;
    assert!(node.inject(id, request_headers(vec![[0; 32]])).await);
    assert!(
        node.wait(LIMIT, |_| !answers
            .lock()
            .expect("answers")
            .headers
            .is_empty())
            .await,
        "no header response"
    );
    let headers = answers.lock().expect("answers").headers[0].clone();
    assert_eq!(
        u64::try_from(headers.blobs.len()).expect("small"),
        count,
        "every header from genesis"
    );
    assert!(!headers.more);
    let hashes: Vec<[u8; 32]> = headers
        .blobs
        .iter()
        .map(|blob| {
            *PowBlob::read(blob)
                .expect("a preimage")
                .identity()
                .as_bytes()
        })
        .collect();
    let request = RequestBodies {
        hashes: hashes[1..].to_vec(),
    };
    assert!(
        node.inject(id, frame(Command::RequestBodies, &request))
            .await
    );
    assert!(
        node.wait(LIMIT, |_| !answers
            .lock()
            .expect("answers")
            .bodies
            .is_empty())
            .await,
        "no body response"
    );
    let bodies = answers.lock().expect("answers").bodies[0].clone();
    bodies
        .check_form(&request.hashes)
        .expect("the response passes the requester's form check");
    assert!(!bodies.bodies.is_empty());
    assert!(bodies.missed_ids.is_empty(), "every block is held");
    assert_eq!(node.closed(id), None);
    node.stop().await;
}

/// A locator hash this store holds only as an alternative block is
/// skipped, and the response starts after the next locator hash on the
/// main chain. The requester accepts a response only when its first
/// header's parent is a hash it named, and an alternative block's fork
/// point is seldom in a sparse locator.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_locator_hash_held_only_as_an_alternative_is_skipped() {
    use shekyl_chain_ingest::service::{Arrival, ArrivalTag, Origin, Reply};
    use shekyl_chain_sync_runtime::serve::serve_headers;
    use shekyl_levin::RequestHeaders;

    let (corpus, steps) = spend();
    let chain = source("serve-alt", &corpus, &steps).await;
    let (count, _, _) = chain.tip().expect("a chain");
    let fork_at = count - 3;
    let main = chain.block(fork_at + 1);
    let bodies = steps
        .iter()
        .find(|step| step.block == main.serialize())
        .map(|step| step.bodies.clone())
        .expect("the corpus holds the block");
    // The main block's sibling: the same parent and transactions, another
    // nonce. It is lighter than the main chain, so it is stored beside it.
    let mut sibling = main.clone();
    sibling.header.nonce ^= 0x5A5A_5A5A;
    let ticket = chain
        .service
        .door()
        .offer(Arrival {
            tag: ArrivalTag(9001),
            origin: Origin::Local,
            block: sibling.serialize(),
            bodies,
            bundle_references: Vec::new(),
            bundle_bodies: Vec::new(),
        })
        .expect("room");
    let reply = ticket.reply().await.reply;
    assert!(matches!(reply, Reply::Held { .. }), "{reply:?}");
    let named = chain.block(fork_at - 2).hash();
    let genesis = chain.block(0).hash();
    let response = serve_headers(
        &chain.store,
        &RequestHeaders {
            block_ids: vec![
                *sibling.hash().as_bytes(),
                *named.as_bytes(),
                *genesis.as_bytes(),
            ],
        },
    )
    .expect("the store answers");
    let first = PowBlob::read(response.blobs.first().expect("headers")).expect("a preimage");
    assert_eq!(
        first.header.previous, named,
        "the response starts after a hash the requester named"
    );
    assert!(!response.more);
    chain.stop().await;
}

/// A chunk that mixes chain-sync requests with a relay is dispatched
/// message by message under the session's one permit (`SESSION_QUEUE_DEPTH`):
/// a request's permit is held until its answer is handed over, so the
/// peer's remaining bytes wait in the stream and nothing queues at the
/// owner. Header requests at the command table's capacity, packed beside a
/// relay, are each answered, the relay reaches its owner in its turn, and
/// the session stays open. A last request for our tip (answered with no
/// headers), sent once both answers are whole, marks the end. A request
/// past the capacity closes the session, which the session's own tests
/// hold with a clock they control (`a_request_past_the_table_closes_the_session`):
/// here the instant a reply leaves is the scheduler's, and a place is
/// free again when it has.
///
/// Red edit: in the sync owner's `serve`, let the lease go when serving
/// starts. The next request is read while one is being served, and the
/// session closes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_at_the_tables_capacity_beside_a_relay_are_served_in_turn() {
    logs();
    let (corpus, steps) = spend();
    let mut node = Node::start(
        "serve-capacity",
        corpus.rules(),
        &steps,
        1,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;
    let (_, _, tip) = node.chain.tip().expect("a chain");
    let answers = Arc::new(Mutex::new(Answers::default()));
    let id = node
        .connect(Box::new(Asker(Arc::clone(&answers))), None)
        .await;
    let mut chunk = Vec::new();
    for index in 0..REQUESTS_IN_FLIGHT_HEADERS {
        chunk.extend_from_slice(&request_headers(vec![[0; 32]]));
        if index == 0 {
            chunk.extend_from_slice(&new_transactions(1));
        }
    }
    assert!(node.inject(id, chunk).await);
    let answered = |answers: &Arc<Mutex<Answers>>| {
        let answers = answers.lock().expect("answers");
        answers
            .headers
            .iter()
            .filter(|response| !response.blobs.is_empty())
            .count()
    };
    assert!(
        node.wait(LIMIT, |node| {
            node.closed(id).is_some()
                || (node.record().transactions.contains(&id)
                    && answered(&answers) == REQUESTS_IN_FLIGHT_HEADERS)
        })
        .await,
        "the requests were not each answered, or the relay did not reach its owner"
    );
    assert_eq!(
        node.closed(id),
        None,
        "a request was read while the one before it was being served"
    );
    assert!(
        node.inject(id, request_headers(vec![*tip.as_bytes()]))
            .await
    );
    assert!(
        node.wait(LIMIT, |_| answers
            .lock()
            .expect("answers")
            .headers
            .iter()
            .any(|response| response.blobs.is_empty()))
            .await,
        "the marker request was not answered"
    );
    assert_eq!(answered(&answers), REQUESTS_IN_FLIGHT_HEADERS);
    assert_eq!(node.closed(id), None);
    node.stop().await;
}

/// **The owner rule for a notice the model handles**: a block announce
/// (2008) is copied into the model's event and its lease dropped at once
/// (the owner's `message`, the `NewCompactBlock` arm), because nothing
/// the owner then waits on is local work for that message. The session's
/// next message is therefore read whatever the model does with the
/// announce. A peer sends, in one write, an announce of the node's own tip
/// and a header request; the request is answered and the session stays
/// open.
///
/// Red edit: in that arm, `std::mem::forget(taken)` in place of
/// `drop(taken)`. The lease is never given back, the header request
/// stays unread in the stream, and the wait for its answer runs out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_announce_does_not_hold_its_sessions_next_message() {
    logs();
    let (corpus, steps) = spend();
    let mut node = Node::start(
        "announce-lease",
        corpus.rules(),
        &steps,
        1,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;
    let (count, _, tip) = node.chain.tip().expect("a chain");
    let answers = Arc::new(Mutex::new(Answers::default()));
    let id = node
        .connect(Box::new(Asker(Arc::clone(&answers))), None)
        .await;
    let mut chunk = announcement(&node.chain.store, count - 1);
    chunk.extend_from_slice(&request_headers(vec![*tip.as_bytes()]));
    assert!(node.inject(id, chunk).await);
    assert!(
        node.wait(LIMIT, |node| {
            node.closed(id).is_some() || !answers.lock().expect("answers").headers.is_empty()
        })
        .await,
        "the request behind an announce was never read: the announce kept its lease"
    );
    assert_eq!(node.closed(id), None, "the announce closed its session");
    let headers = answers.lock().expect("answers").headers.clone();
    assert_eq!(headers.len(), 1, "one request, one answer");
    assert!(
        headers[0].blobs.is_empty(),
        "the tip has no headers after it"
    );
    assert_eq!(node.count(), count, "an announce of the tip moves nothing");
    node.stop().await;
}
