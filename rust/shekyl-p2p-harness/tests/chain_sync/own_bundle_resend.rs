// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A node sends its own open bundles again (`ARCHIVAL_SERVE_CREDIT_SPEC.md`
//! §7.5, "Resend"). The relay tests live beside this module.

use std::sync::Arc;

use shekyl_chain_ingest::connector::BundleOffered;
use shekyl_chain_ingest::ChainRules;
use shekyl_p2p_harness::sync::{Heard, Node, SyncPeer};
use shekyl_transport_layer::SocketId;
use shekyl_types::BlockHeight;

use super::{
    committed_block, connect_local, heights, holds_claim, link, logs, note_bundle, queued, rng,
    session_rng, spend, Bundles, Link, Witness, LIMIT,
};

struct Tap {
    bundles: Bundles,
}

impl SyncPeer for Tap {
    fn on_message(&mut self, heard: &Heard) -> Vec<Vec<u8>> {
        note_bundle(&self.bundles, heard);
        Vec::new()
    }
}

/// Dial a [`Tap`] from `node`. Returns once `node`'s owner holds the tap's
/// claim, which is its own tip: the relay gate lets every bundle reach it.
async fn tap(node: &mut Node) -> (SocketId, Bundles) {
    let bundles = Bundles::default();
    let id = node
        .connect(
            Box::new(Tap {
                bundles: Arc::clone(&bundles),
            }),
            None,
        )
        .await;
    assert!(
        node.wait(LIMIT, |node| holds_claim(node, id)).await,
        "the owner never held the tap's claim"
    );
    (id, bundles)
}

/// One block committed to `witness` after `nodes[0]`'s tip, connected on
/// every node: each holds the same chain.
async fn committed_on_all(nodes: &[&Node], rules: ChainRules, witness: &Witness) -> BlockHeight {
    let block = committed_block(nodes[0], rules, witness).await;
    let mut h = None;
    for node in nodes {
        let connected = connect_local(node, block.clone()).await;
        assert!(
            h.is_none_or(|h| h == connected),
            "every node holds the same chain"
        );
        h = Some(connected);
    }
    h.expect("at least one node")
}

/// File the bundle `witness` signs for `h` on `node`, as its producer
/// files: the queue admits it as this node's own.
async fn file(node: &Node, rules: ChainRules, witness: &Witness, h: BlockHeight) {
    let (reference, body) = witness.bundle(rules, h);
    let filed = node
        .chain
        .service
        .door()
        .file_bundle(reference, body)
        .await
        .expect("the connector answers");
    assert!(
        matches!(filed, BundleOffered::Queued { h: queued, .. } if queued == h),
        "the queue admits the node's own bundle for {h}: {filed:?}"
    );
}

/// A bundle filed while the node has no peer reaches a peer it dials
/// later, and that peer queues it: the dialed session's claim is the send.
/// Red edit: drop the send on a dialed session's claim (`give_own`), and
/// B's queue stays empty, because the wake that filed it found no session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_own_bundle_filed_with_no_peer_reaches_a_peer_dialed_later() {
    logs();
    let (corpus, steps) = spend();
    let rules = corpus.rules();
    let mut a = Node::start(
        "lone-a",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        super::support::pace,
    )
    .await;
    let mut b = Node::start(
        "lone-b",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        super::support::pace,
    )
    .await;
    let witness = Witness::new(0x51);
    let h = committed_on_all(&[&a, &b], rules, &witness).await;

    file(&a, rules, &witness, h).await;
    let Link {
        a_id,
        b_id,
        bundles_from_a,
        ..
    } = link(&mut a, &mut b).await;

    assert!(
        b.wait(LIMIT, |node| queued(node).contains(&h)).await,
        "B never queued the bundle A filed before it dialed B"
    );
    assert_eq!(heights(&bundles_from_a), vec![h], "A sent it once");
    assert_eq!(a.closed(a_id), None);
    assert_eq!(b.closed(b_id), None);
    a.stop().await;
    b.stop().await;
}

/// The send waits for the dialed session's stated height, and then the
/// bundle arrives. The handshake that establishes a dialed session also
/// carries the peer's claim; the owner sees the session open first, with
/// no claim, when the relay gate refuses every bundle. Red edit: send the
/// own bundles when the session opens (`opened`) instead of at its claim,
/// and the gate refuses them there, so the tap never hears the bundle.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_send_to_a_dialed_peer_waits_for_its_stated_height() {
    logs();
    let (corpus, steps) = spend();
    let rules = corpus.rules();
    let mut a = Node::start(
        "stated-a",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        super::support::pace,
    )
    .await;
    let witness = Witness::new(0x52);
    let h = committed_on_all(&[&a], rules, &witness).await;
    file(&a, rules, &witness, h).await;

    let (id, heard) = tap(&mut a).await;
    assert!(
        a.wait(LIMIT, |_| heights(&heard) == vec![h]).await,
        "the dialed tap never heard the bundle after it stated its height: {:?}",
        heights(&heard)
    );
    assert_eq!(a.closed(id), None);
    a.stop().await;
}

/// Two bundles filed back to back both reach a peer, through the wake
/// alone: B dialed A, so A's session to B is one the peer opened and is
/// never sent anything again. The two filings may raise one wake or two;
/// either way the relay reads every own open bundle it has not relayed.
/// Red edit: have a wake relay only the first own open bundle it reads, and
/// the second bundle never reaches B.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_bundles_filed_together_both_reach_a_peer() {
    logs();
    let (corpus, steps) = spend();
    let rules = corpus.rules();
    let mut a = Node::start(
        "two-a",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        super::support::pace,
    )
    .await;
    let mut b = Node::start(
        "two-b",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        super::support::pace,
    )
    .await;
    let first = Witness::new(0x53);
    let second = Witness::new(0x54);
    let h1 = committed_on_all(&[&a, &b], rules, &first).await;
    let h2 = committed_on_all(&[&a, &b], rules, &second).await;

    // B dials A: A holds an inbound session.
    let Link {
        a_id: b_side,
        b_id: a_side,
        ..
    } = link(&mut b, &mut a).await;
    tokio::join!(file(&a, rules, &first, h1), file(&a, rules, &second, h2));

    assert!(
        b.wait(LIMIT, |node| {
            let held = queued(node);
            held.contains(&h1) && held.contains(&h2)
        })
        .await,
        "B queued {:?}, not both of {h1} and {h2}",
        queued(&b)
    );
    assert_eq!(a.closed(a_side), None);
    assert_eq!(b.closed(b_side), None);
    a.stop().await;
    b.stop().await;
}

/// A session holds `PLACES_A_NOTICE` places for 2015s, and each comes back
/// to the owner once its notice is taken (`LO-1`, `LO-2`): three bundles
/// filed one after another each reach a peer, the third in a place the
/// first gave back. B dialed A, so nothing is sent again on a claim; the
/// wake alone relays. Red edit: the owner drops a returned bundle place
/// instead of keeping it, and the third bundle never reaches B.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn more_bundles_than_a_sessions_places_each_reach_a_peer_in_a_returned_place() {
    logs();
    let (corpus, steps) = spend();
    let rules = corpus.rules();
    let mut a = Node::start(
        "places-a",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        super::support::pace,
    )
    .await;
    let mut b = Node::start(
        "places-b",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        super::support::pace,
    )
    .await;
    let witnesses = [Witness::new(0x55), Witness::new(0x56), Witness::new(0x57)];
    let mut hs = Vec::new();
    for witness in &witnesses {
        hs.push(committed_on_all(&[&a, &b], rules, witness).await);
    }

    // B dials A: A holds an inbound session.
    let Link {
        a_id: b_side,
        b_id: a_side,
        ..
    } = link(&mut b, &mut a).await;
    for (witness, h) in witnesses.iter().zip(hs.iter().copied()) {
        file(&a, rules, witness, h).await;
        assert!(
            b.wait(LIMIT, |node| queued(node).contains(&h)).await,
            "B queued {:?}, not {h}",
            queued(&b)
        );
    }
    assert_eq!(a.closed(a_side), None);
    assert_eq!(b.closed(b_side), None);
    a.stop().await;
    b.stop().await;
}

/// A bundle another node filed is never sent again, on either path. B
/// queues A's bundle from A's relay. B then dials a tap, whose claim sends
/// B's own open bundles, and files one of its own, whose wake relays it.
/// The tap and A hear only B's own. The tap's session is dialed before B
/// files, so anything its claim sent arrives ahead of B's own bundle.
/// Red edit: have the store answer every queue entry as this node's own
/// (`own_bundles` returning every queued bundle), and the tap hears A's
/// bundle from the claim, and A hears its own bundle back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bundle_another_node_filed_is_never_sent_again() {
    logs();
    let (corpus, steps) = spend();
    let rules = corpus.rules();
    let mut a = Node::start(
        "foreign-a",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        super::support::pace,
    )
    .await;
    let mut b = Node::start(
        "foreign-b",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        super::support::pace,
    )
    .await;
    let theirs = Witness::new(0x55);
    let ours = Witness::new(0x56);
    let h_a = committed_on_all(&[&a, &b], rules, &theirs).await;
    let h_b = committed_on_all(&[&a, &b], rules, &ours).await;

    let Link {
        a_id,
        b_id,
        bundles_from_b,
        ..
    } = link(&mut a, &mut b).await;
    file(&a, rules, &theirs, h_a).await;
    assert!(
        b.wait(LIMIT, |node| queued(node).contains(&h_a)).await,
        "B never queued A's bundle"
    );

    let (tap_id, tapped) = tap(&mut b).await;
    file(&b, rules, &ours, h_b).await;
    assert!(
        b.wait(LIMIT, |_| heights(&tapped).contains(&h_b)).await,
        "the tap never heard B's own bundle"
    );
    assert!(
        a.wait(LIMIT, |node| queued(node).contains(&h_b)).await,
        "A never queued B's own bundle"
    );
    assert_eq!(heights(&tapped), vec![h_b], "the tap heard only B's own");
    assert_eq!(heights(&bundles_from_b), vec![h_b], "A heard only B's own");
    assert_eq!(a.closed(a_id), None);
    assert_eq!(b.closed(b_id), None);
    assert_eq!(b.closed(tap_id), None);
    a.stop().await;
    b.stop().await;
}

/// Nothing is sent again on a session the peer opened. A files a bundle
/// with no peer, so its wake reaches nobody. B then dials A: A's session
/// is inbound, so B's claim sends nothing. A files a second bundle, whose
/// wake is its first relay and goes to every session, B's included. B
/// takes A's messages in order, so the first bundle, had it been sent, is
/// queued before the second. Red edits: send own bundles on every
/// session's claim whoever opened it, or have a wake relay every own open
/// bundle again; either way B queues the first bundle too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_sent_again_on_a_session_the_peer_opened() {
    logs();
    let (corpus, steps) = spend();
    let rules = corpus.rules();
    let mut a = Node::start(
        "inbound-a",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        super::support::pace,
    )
    .await;
    let mut b = Node::start(
        "inbound-b",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        super::support::pace,
    )
    .await;
    let first = Witness::new(0x57);
    let second = Witness::new(0x58);
    let h1 = committed_on_all(&[&a, &b], rules, &first).await;
    let h2 = committed_on_all(&[&a, &b], rules, &second).await;

    file(&a, rules, &first, h1).await;
    let Link {
        a_id: b_side,
        b_id: a_side,
        bundles_from_b: bundles_from_a,
        ..
    } = link(&mut b, &mut a).await;
    file(&a, rules, &second, h2).await;

    assert!(
        b.wait(LIMIT, |node| queued(node).contains(&h2)).await,
        "B never queued A's second bundle"
    );
    assert_eq!(queued(&b), vec![h2], "B never had the first");
    assert_eq!(
        heights(&bundles_from_a),
        vec![h2],
        "A sent B only its first relay"
    );
    assert_eq!(a.closed(a_side), None);
    assert_eq!(b.closed(b_side), None);
    a.stop().await;
    b.stop().await;
}

/// A peer that already holds the bundle for a height drops the duplicate,
/// keeps the session open, and does not pass it on. A relays its bundle to
/// B, and B passes it to its tap once. A then dials B a second time, and
/// that session's claim sends the bundle again. B already queues it: it
/// drops the copy and passes nothing on. A's second bundle then goes the
/// same way as the first, so the tap hears it after anything B passed on
/// before it. Red edit: have B pass on a relayed bundle its queue already
/// held (fan out on `AlreadyQueued` as on `Queued`), and the tap hears the
/// first bundle twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_that_holds_the_bundle_drops_the_duplicate_and_passes_nothing_on() {
    logs();
    let (corpus, steps) = spend();
    let rules = corpus.rules();
    let mut a = Node::start(
        "dup-a",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        super::support::pace,
    )
    .await;
    let mut b = Node::start(
        "dup-b",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        super::support::pace,
    )
    .await;
    let first = Witness::new(0x59);
    let second = Witness::new(0x5A);
    let h1 = committed_on_all(&[&a, &b], rules, &first).await;
    let h2 = committed_on_all(&[&a, &b], rules, &second).await;

    let (tap_id, tapped) = tap(&mut b).await;
    let once = link(&mut a, &mut b).await;
    file(&a, rules, &first, h1).await;
    assert!(
        b.wait(LIMIT, |_| heights(&tapped) == vec![h1]).await,
        "B never passed A's bundle to its tap"
    );

    let twice = link(&mut a, &mut b).await;
    assert!(
        a.wait(LIMIT, |_| heights(&twice.bundles_from_a) == vec![h1])
            .await,
        "A's second session was never sent its own open bundle"
    );
    file(&a, rules, &second, h2).await;
    assert!(
        b.wait(LIMIT, |_| heights(&tapped).contains(&h2)).await,
        "B never passed A's second bundle to its tap"
    );
    assert_eq!(heights(&tapped), vec![h1, h2], "B passed the duplicate on");
    assert_eq!(queued(&b), vec![h1, h2]);
    for (node, id) in [
        (&a, once.a_id),
        (&a, twice.a_id),
        (&b, once.b_id),
        (&b, twice.b_id),
        (&b, tap_id),
    ] {
        assert_eq!(node.closed(id), None, "the duplicate closed a session");
    }
    a.stop().await;
    b.stop().await;
}

/// After a restart, an own open bundle is sent again, and the peer that
/// holds it keeps the session. The store kept the bundle and its mark;
/// the owner's memory of what it sent did not survive, so the session A
/// dials after the restart is sent the bundle once more. A's next bundle
/// on that session is read by B after the copy, so B queuing it shows B
/// took the copy without closing. Red edit: keep which bundles are this
/// node's own in the owner's memory instead of the store, and the
/// restarted owner knows none: A sends nothing after the restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_restart_an_own_open_bundle_is_sent_again() {
    logs();
    let (corpus, steps) = spend();
    let rules = corpus.rules();
    let mut a = Node::start(
        "restart-a",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        super::support::pace,
    )
    .await;
    let mut b = Node::start(
        "restart-b",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        super::support::pace,
    )
    .await;
    let witness = Witness::new(0x5B);
    let next = Witness::new(0x5C);
    let h = committed_on_all(&[&a, &b], rules, &witness).await;
    let h_next = committed_on_all(&[&a, &b], rules, &next).await;

    let _before = link(&mut a, &mut b).await;
    file(&a, rules, &witness, h).await;
    assert!(
        b.wait(LIMIT, |node| queued(node).contains(&h)).await,
        "B never queued A's bundle"
    );

    let mut a = a
        .restart("restart-a", 2, rng(), session_rng(), super::support::pace)
        .await;
    assert_eq!(queued(&a), vec![h], "the restart kept A's queue");
    let after = link(&mut a, &mut b).await;
    assert!(
        a.wait(LIMIT, |_| heights(&after.bundles_from_a) == vec![h])
            .await,
        "A did not send its own open bundle again after the restart"
    );
    file(&a, rules, &next, h_next).await;
    assert!(
        b.wait(LIMIT, |node| queued(node).contains(&h_next)).await,
        "B never queued A's next bundle after the copy"
    );
    assert_eq!(
        b.closed(after.b_id),
        None,
        "B closed the session for the copy"
    );
    assert_eq!(a.closed(after.a_id), None);
    assert_eq!(queued(&b), vec![h, h_next]);
    a.stop().await;
    b.stop().await;
}
