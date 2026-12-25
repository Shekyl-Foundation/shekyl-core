// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Bundles between two nodes (`SO-D12` 4b-T; `ARCHIVAL_SERVE_CREDIT_SPEC.md`
//! §7.5, `SCS-P25`).
//!
//! Two nodes, each a real store, ingest service, sync owner and session
//! layer, hold the same chain: the spend corpus and one more block whose
//! `0x0C` commits to a witness key and seed this test holds. A bridge
//! carries each node's messages to the other through the session layers, as
//! a link between two daemons does. A bundle filed on A is admitted by A's
//! queue, relayed as 2015, admitted by B's queue against B's own tip, and
//! held there.
//!
//! The bundle is for a block that issued no draws: a valid bundle with
//! empty bitmaps (§7.1), which a producer does not file but the rule
//! admits. The rule that admits it is the rule that admits any.
//!
//! A block whose section names that bundle then travels from A to B as a
//! 2008, which carries the references alone. B's own body store holds
//! the body, so B connects the block without a 2016 (`SCS-P27`).
//!
//! When B never held the bundle, B asks A for the body by 2016, A answers
//! with a 2017, and B connects the block from it. A scripted peer shows
//! the order a session's 2015 and its next message are taken in.
//!
//! The resend (§7.5, "Resend"; ruled 2026-12-24): a node sends its own
//! open bundles again to a session it dialed once that session states its
//! height, and on the wake a filing raises it relays every own open bundle
//! it has not relayed. A bundle another node filed is never sent again,
//! nothing is sent again on a session the peer opened, and a peer that
//! already holds the bundle drops it and keeps the session.

use std::collections::HashMap;
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use shekyl_archival_retention::{
    assemble_bundle, draw_commit, empty_section_root, section_root, sign_bundle_commitment,
    BundleBody, BundleKept, BundleRef, PassBitmap, BUNDLE_WITNESS_KEY_LEN,
};
use shekyl_block_template::{build, EmissionOperands, MinerKeys, TemplateContext};
use shekyl_chain_ingest::connector::{BundleOffered, TemplateFacts};
use shekyl_chain_ingest::service::{ArrivalTag, Reply};
use shekyl_chain_ingest::ChainRules;
use shekyl_crypto_pq::fn_dsa_hybrid::{FnDsaHybridSecretKey, HybridEd25519FnDsa};
use shekyl_levin::{
    Command, HeldBundleBody, NewBundle, PortableMap, RequestBundleBodies, ResponseBundleBodies,
};
use shekyl_miner::Job;
use shekyl_p2p_harness::sync::{frame, reply, request, Heard, Node, PeerDial, SyncPeer};
use shekyl_transport_layer::SocketId;
use shekyl_types::{BlockHeight, SectionRoot, Timestamp};

// The shared support serves every chain-sync binary. This one links two
// nodes at the same tip and uses none of its sync claims or sources.
#[allow(dead_code)]
#[path = "chain_sync/support.rs"]
mod support;

use support::{logs, rng, session_rng, spend, LIMIT};

/// The commands one node sent across the bridge, in order.
type Carried = Arc<Mutex<Vec<Command>>>;

/// The block heights of the bundles one side sent as 2015, in order.
type Bundles = Arc<Mutex<Vec<BlockHeight>>>;

/// The height of the block the bundle a 2015 carries is for.
fn bundle_height(payload: &[u8]) -> BlockHeight {
    let message = NewBundle::load(payload).expect("a 2015 decodes");
    BundleRef::decode(&message.reference)
        .expect("its reference decodes")
        .h()
}

/// Record the 2015s of `heard` in `bundles`.
fn note_bundle(bundles: &Bundles, heard: &Heard) {
    if heard.command == Command::NewBundle {
        bundles
            .lock()
            .expect("bundles")
            .push(bundle_height(&heard.payload));
    }
}

/// The heights `bundles` recorded.
fn heights(bundles: &Bundles) -> Vec<BlockHeight> {
    bundles.lock().expect("bundles").clone()
}

/// The requests one node has open across the bridge: the id each went
/// into the other node's session under, and the id its own node gave it.
/// The other node's reply comes back under the first and is handed to the
/// asker under the second.
type Asked = Arc<Mutex<HashMap<u32, u32>>>;

/// The far side of one node's session: every message the node sends goes
/// to the other node, and its command is recorded.
struct Bridge {
    to: mpsc::Sender<Heard>,
    carried: Carried,
    bundles: Bundles,
}

impl SyncPeer for Bridge {
    fn on_message(&mut self, heard: &Heard) -> Vec<Vec<u8>> {
        self.carried.lock().expect("carried").push(heard.command);
        note_bundle(&self.bundles, heard);
        // The other side gone is the test ending.
        let _gone = self.to.send(heard.clone());
        Vec::new()
    }
}

/// How many of `carried`'s commands are `command`.
fn sent(carried: &Carried, command: Command) -> usize {
    carried
        .lock()
        .expect("carried")
        .iter()
        .filter(|sent| **sent == command)
        .count()
}

/// Carry what one node sent into the other node's session, once that
/// session is established. A message the node started goes in under a new
/// id, kept in `asked`. A reply goes in under the id the other node gave
/// the request it answers, which `answered` holds.
fn pump(
    from: mpsc::Receiver<Heard>,
    into: Arc<PeerDial>,
    session: Arc<OnceLock<SocketId>>,
    asked: Asked,
    answered: Asked,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        for heard in from {
            let id = loop {
                if let Some(id) = session.get() {
                    break *id;
                }
                thread::sleep(Duration::from_millis(5));
            };
            let cells = if heard.reply {
                let theirs = answered
                    .lock()
                    .expect("answered")
                    .remove(&heard.id)
                    .expect("a reply answers a request that crossed the bridge");
                reply(theirs, heard.command, &heard.payload)
            } else {
                let (ours, cells) = request(heard.command, &heard.payload);
                asked.lock().expect("asked").insert(ours, heard.id);
                cells
            };
            let _open = into.inject(id, cells);
        }
    })
}

/// A and B linked through two bridges: A dials, B accepts.
struct Link {
    a_id: SocketId,
    b_id: SocketId,
    /// What A sent B.
    from_a: Carried,
    /// What B sent A.
    from_b: Carried,
    /// The bundles A sent B.
    bundles_from_a: Bundles,
    /// The bundles B sent A.
    bundles_from_b: Bundles,
}

/// Link A and B. Returns once each side's sync owner holds the other's
/// claim, so a relay sent after it is gated on a claim the owner holds.
async fn link(a: &mut Node, b: &mut Node) -> Link {
    let (to_b, from_a) = mpsc::channel();
    let (to_a, from_b) = mpsc::channel();
    let a_session = Arc::new(OnceLock::new());
    let b_session = Arc::new(OnceLock::new());
    let asked_by_a = Asked::default();
    let asked_by_b = Asked::default();
    let _into_b = pump(
        from_a,
        Arc::clone(&b.dial),
        Arc::clone(&b_session),
        Arc::clone(&asked_by_a),
        Arc::clone(&asked_by_b),
    );
    let _into_a = pump(
        from_b,
        Arc::clone(&a.dial),
        Arc::clone(&a_session),
        asked_by_b,
        asked_by_a,
    );
    let carried_a = Carried::default();
    let carried_b = Carried::default();
    let bundles_a = Bundles::default();
    let bundles_b = Bundles::default();
    let a_id = a
        .connect(
            Box::new(Bridge {
                to: to_b,
                carried: Arc::clone(&carried_a),
                bundles: Arc::clone(&bundles_a),
            }),
            None,
        )
        .await;
    a_session.set(a_id).expect("set once");
    let b_id = b
        .accept(
            Box::new(Bridge {
                to: to_a,
                carried: Arc::clone(&carried_b),
                bundles: Arc::clone(&bundles_b),
            }),
            None,
        )
        .await;
    b_session.set(b_id).expect("set once");
    // A relay reaches only a session whose claim the sender's owner holds
    // (`SO-D12u` §18.5). The claim and a filed bundle reach the owner on
    // separate channels, and its select takes a filed bundle first, so a
    // bundle filed while the claim still waits is fanned out without it.
    assert!(
        a.wait(LIMIT, |node| holds_claim(node, a_id)).await,
        "A's owner never held B's claim"
    );
    assert!(
        b.wait(LIMIT, |node| holds_claim(node, b_id)).await,
        "B's owner never held A's claim"
    );
    Link {
        a_id,
        b_id,
        from_a: carried_a,
        from_b: carried_b,
        bundles_from_a: bundles_a,
        bundles_from_b: bundles_b,
    }
}

/// Whether `node`'s sync owner holds a claim from session `id`.
fn holds_claim(node: &Node, id: SocketId) -> bool {
    node.view()
        .sessions
        .iter()
        .any(|row| row.session == id && row.claim.is_some())
}

/// A witness key and seed the test holds.
struct Witness {
    public: [u8; BUNDLE_WITNESS_KEY_LEN],
    secret: FnDsaHybridSecretKey,
    seed: [u8; 32],
}

impl Witness {
    fn new(tag: u8) -> Self {
        let (public, secret) =
            HybridEd25519FnDsa::keypair_from_seeds(&[tag; 32], &[tag ^ 0x5A; 32]).expect("keygen");
        Self {
            public: public
                .to_canonical_bytes()
                .try_into()
                .expect("the canonical key width"),
            secret,
            seed: [tag; 32],
        }
    }

    /// The bundle for `h`, a block that issued no draws.
    fn bundle(&self, rules: ChainRules, h: BlockHeight) -> (BundleRef, BundleBody) {
        let kept = BundleKept {
            h,
            seed: self.seed,
            passes: PassBitmap::none(),
            support: PassBitmap::none(),
        };
        assemble_bundle(
            &rules.trust().network_id(),
            &kept,
            &[],
            &self.public,
            |commitment| sign_bundle_commitment(&self.secret, commitment),
        )
        .expect("the key signs")
    }
}

/// The keys a block here pays.
fn miner_keys() -> MinerKeys {
    let wallet = shekyl_harness_wallet::MinerWallet::from_seed(&[0x6b; 32]);
    let recipient = wallet.recipient();
    MinerKeys {
        spend_public: recipient.spend_public,
        x25519_pk: recipient.x25519_pk,
        ml_kem_ek: recipient.ml_kem_ek.clone(),
    }
}

/// The block after `node`'s tip, its `0x0C` committed to `witness`. The
/// corpus is mined at difficulty 1, so its nonce is any nonce.
async fn committed_block(node: &Node, rules: ChainRules, witness: &Witness) -> Vec<u8> {
    let facts = node
        .chain
        .service
        .connector()
        .ask(TemplateFacts)
        .await
        .expect("the chain's facts");
    let rule_set = rules.in_force(facts.connecting);
    let miner = miner_keys();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs();
    let commitment = draw_commit(&witness.public, &witness.seed);
    let template = build(&TemplateContext {
        height: facts.connecting,
        previous: facts.previous,
        curve_tree_root: facts.curve_tree_root,
        section_root: SectionRoot::from_bytes(empty_section_root()),
        major_version: rule_set.header_major_version(),
        now: Timestamp::from_raw(now),
        median_timestamp: facts.median_timestamp,
        unlock_window: rule_set.mined_money_unlock_window(),
        emission: EmissionOperands {
            already_generated_coins: facts.parent_coins_generated,
            total_burned: facts.total_burned,
            median_weight: facts.medians.effective_median.to_raw(),
            tx_volume: facts.tx_volume,
            closed_shards: facts.closed_shards,
        },
        params: shekyl_economics::economic_params(),
        miner: &miner,
        tx_key: &shekyl_crypto_pq::TxKey::random().expect("the OS draws a key"),
        extra_nonce: [0; shekyl_wire::tx_extra::COINBASE_NONCE_BYTES],
        draw_commitment: shekyl_wire::tx_extra::DrawCommitment::from_bytes(commitment),
        listed: &[],
    })
    .expect("the template builds");
    template.block.serialize()
}

async fn connect_local(node: &Node, block: Vec<u8>) -> BlockHeight {
    let mined = node
        .chain
        .service
        .door()
        .offer_local(ArrivalTag(u64::MAX), block, Vec::new())
        .await
        .expect("the door takes a local block");
    match mined.reply {
        Reply::Connected { height, .. } => height,
        other => panic!("the committed block did not connect: {other:?}"),
    }
}

fn queued(node: &Node) -> Vec<BlockHeight> {
    node.chain
        .store
        .begin_read()
        .expect("snapshot")
        .queued_bundles()
        .expect("the queue reads")
        .into_iter()
        .map(|entry| entry.h)
        .collect()
}

/// A bundle filed on A reaches B's queue (4b-T's done-when): A's queue
/// admits it and A relays it as 2015; B's queue admits it against B's own
/// tip, and B holds the same reference and body. A's link is not closed
/// for it. Red edits: relay a filed bundle to no session, or have the owner
/// drop a 2015 instead of offering it — B's queue stays empty.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bundle_filed_on_one_node_reaches_the_other_nodes_queue() {
    logs();
    let (corpus, steps) = spend();
    let rules = corpus.rules();
    let mut a = Node::start(
        "bundle-a",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;
    let mut b = Node::start(
        "bundle-b",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;

    let witness = Witness::new(0x41);
    let block = committed_block(&a, rules, &witness).await;
    let h = connect_local(&a, block.clone()).await;
    assert_eq!(
        connect_local(&b, block).await,
        h,
        "both hold the same chain"
    );

    let Link { a_id, b_id, .. } = link(&mut a, &mut b).await;

    let (reference, body) = witness.bundle(rules, h);
    let filed = a
        .chain
        .service
        .door()
        .file_bundle(reference.clone(), body.clone())
        .await
        .expect("A's connector answers");
    assert!(
        matches!(filed, BundleOffered::Queued { h: queued_h, .. } if queued_h == h),
        "A's queue admits its own bundle: {filed:?}"
    );

    let arrived = b.wait(LIMIT, |node| queued(node).contains(&h)).await;
    assert!(arrived, "B's queue never held the bundle A filed");
    let held = b
        .chain
        .store
        .begin_read()
        .expect("snapshot")
        .queued_bundles()
        .expect("the queue reads");
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].queued.reference, reference);
    assert_eq!(held[0].body, body);
    assert_eq!(queued(&a), vec![h], "A holds its own, once");
    assert_eq!(a.closed(a_id), None, "the relay closed no session");
    assert_eq!(b.closed(b_id), None, "the relay closed no session");

    a.stop().await;
    b.stop().await;
}

/// The job `node`'s follower posts for the block after `tip`.
async fn job_after(node: &Node, tip: BlockHeight) -> Job {
    let board = &node.miner.as_ref().expect("a mining node").board;
    let next = tip.to_raw() + 1;
    let mut job = None;
    let posted = node
        .wait(LIMIT, |_| {
            job = board
                .posted()
                .map(|(_, posted)| posted)
                .filter(|posted| posted.height.to_raw() == next);
            job.is_some()
        })
        .await;
    assert!(posted, "the follower posted no job at {next}");
    job.expect("the job the wait saw")
}

/// A bundle filed after block `h + 1`'s job is built lands in `h + 1`, and
/// B connects that block without a 2016 (`SCS-P27`; the owner's
/// `ask_bundle_bodies`). A's follower posts the job for `h + 1` with an
/// empty section. A then files the bundle, and the queue's admission wakes
/// the follower (the `Notify` a shown pool transaction fires), which
/// rebuilds the job with the section that names it. B's queue admits the
/// bundle from A's 2015. A mines the rebuilt job: the door attaches the
/// posting's section, and the model relays the block as a 2008,
/// references only. B's store answers the section, B asks A for nothing,
/// and no session is closed. Red edits: remove the queue's notify, and the
/// job for `h + 1` is never rebuilt, so the bundle would land in `h + 2`
/// and the wait for a job at `h + 1` naming it fails; or have the owner
/// ask the session for every reference whatever the store holds, and B
/// sends a 2016.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bundle_filed_after_the_job_is_built_lands_in_the_next_block_without_a_body_request() {
    logs();
    let (corpus, steps) = spend();
    let rules = corpus.rules();
    let mut a = Node::start_mining(
        "held-a",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        support::pace,
        miner_keys(),
    )
    .await;
    let mut b = Node::start(
        "held-b",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;

    let witness = Witness::new(0x43);
    let block = committed_block(&a, rules, &witness).await;
    let h = connect_local(&a, block.clone()).await;
    assert_eq!(
        connect_local(&b, block).await,
        h,
        "both hold the same chain"
    );

    let Link {
        a_id,
        b_id,
        from_a,
        from_b,
        ..
    } = link(&mut a, &mut b).await;

    let empty = SectionRoot::from_bytes(empty_section_root());
    let built = job_after(&a, h).await;
    assert_eq!(
        built.block.header.section_root, empty,
        "the job for h + 1 is built before the bundle is filed"
    );

    let (reference, body) = witness.bundle(rules, h);
    let filed = a
        .chain
        .service
        .door()
        .file_bundle(reference.clone(), body)
        .await
        .expect("A's connector answers");
    assert!(
        matches!(filed, BundleOffered::Queued { h: queued_h, .. } if queued_h == h),
        "A's queue admits its own bundle: {filed:?}"
    );
    let arrived = b.wait(LIMIT, |node| queued(node).contains(&h)).await;
    assert!(arrived, "B's queue never held the bundle A filed");

    let naming = SectionRoot::from_bytes(
        section_root(std::slice::from_ref(&reference)).expect("one reference is a section"),
    );
    let next = h.to_raw() + 1;
    let board = &a.miner.as_ref().expect("a mining node").board;
    let mut rebuilt = None;
    let named = a
        .wait(LIMIT, |_| {
            rebuilt = board.posted().map(|(_, job)| job).filter(|job| {
                job.height.to_raw() == next && job.block.header.section_root == naming
            });
            rebuilt.is_some()
        })
        .await;
    assert!(
        named,
        "the job for h + 1 was never rebuilt to name the bundle"
    );
    let job = rebuilt.expect("the job the wait saw");
    let landed = connect_local(&a, job.block.serialize()).await;
    assert_eq!(landed.to_raw(), next, "the bundle lands in h + 1");
    let followed = b.wait(LIMIT, |node| node.count() == next + 1).await;
    assert!(followed, "B's tip never reached h + 1");

    assert_eq!(b.chain.tip(), a.chain.tip(), "B holds A's chain");
    assert!(
        sent(&from_a, Command::NewCompactBlock) >= 1,
        "A relayed no 2008 for the block it mined"
    );
    assert_eq!(
        sent(&from_b, Command::RequestBundleBodies),
        0,
        "B sent a 2016 for a body its store holds"
    );
    assert!(queued(&b).is_empty(), "the block took B's queued bundle");
    assert_eq!(a.closed(a_id), None, "the relay closed no session");
    assert_eq!(b.closed(b_id), None, "the relay closed no session");

    a.stop().await;
    b.stop().await;
}

/// Whether `node`'s body store holds the body `reference` names.
fn holds_body(node: &Node, reference: &BundleRef) -> bool {
    node.chain
        .store
        .begin_read()
        .expect("snapshot")
        .bundle_body(reference.prunable_hash())
        .expect("the body store reads")
        .is_some()
}

/// A block whose section names a bundle B never heard of is connected by
/// B from a body it fetches: the 2016 and its 2017 between two real nodes
/// (`SCS-P27`; the owner's `ask_bundle_bodies` and
/// `bundle_bodies_answered`). A files the bundle while it has no session,
/// so no 2015 goes out. B then dials A, and A sends its own bundles again
/// only on a session it dialed (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §7.5), so
/// B's queue and body store never hold it. A mines the job that names the
/// bundle. The
/// block reaches B as a 2008, references only. B's store does not answer
/// the section, so B sends A one 2016; A serves it from its own store and
/// replies with a 2017 under the request's id; B's owner matches the
/// reply to its ask, the model takes the body, and B connects the block
/// and holds the body. No session is closed.
///
/// Red edit: in the owner's `message`, the `ResponseBundleBodies` arm,
/// do not call `bundle_bodies_answered` (the 2017 is dropped). The 2016
/// and the 2017 still cross, and B's tip never reaches `h + 1`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_naming_a_bundle_the_receiver_lacks_is_connected_from_a_fetched_body() {
    logs();
    let (corpus, steps) = spend();
    let rules = corpus.rules();
    let mut a = Node::start_mining(
        "fetch-a",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        support::pace,
        miner_keys(),
    )
    .await;
    let mut b = Node::start(
        "fetch-b",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;

    let witness = Witness::new(0x45);
    let block = committed_block(&a, rules, &witness).await;
    let h = connect_local(&a, block.clone()).await;
    assert_eq!(
        connect_local(&b, block).await,
        h,
        "both hold the same chain"
    );

    // Filed before the link: A has no session to relay it to. The
    // follower posts once the node has a peer, so the job is read after.
    let (reference, body) = witness.bundle(rules, h);
    let filed = a
        .chain
        .service
        .door()
        .file_bundle(reference.clone(), body.clone())
        .await
        .expect("A's connector answers");
    assert!(
        matches!(filed, BundleOffered::Queued { h: queued_h, .. } if queued_h == h),
        "A's queue admits its own bundle: {filed:?}"
    );
    // B dials A: A holds an inbound session, on which nothing is sent
    // again.
    let Link {
        a_id: b_id,
        b_id: a_id,
        from_a: from_b,
        from_b: from_a,
        ..
    } = link(&mut b, &mut a).await;

    let naming = SectionRoot::from_bytes(
        section_root(std::slice::from_ref(&reference)).expect("one reference is a section"),
    );
    let next = h.to_raw() + 1;
    let board = &a.miner.as_ref().expect("a mining node").board;
    let mut named = None;
    let posted = a
        .wait(LIMIT, |_| {
            named = board.posted().map(|(_, job)| job).filter(|job| {
                job.height.to_raw() == next && job.block.header.section_root == naming
            });
            named.is_some()
        })
        .await;
    assert!(posted, "A posted no job for h + 1 naming the bundle");
    let job = named.expect("the job the wait saw");

    assert!(queued(&b).is_empty(), "B's queue holds no bundle");
    assert!(!holds_body(&b, &reference), "B's store holds no body");

    let landed = connect_local(&a, job.block.serialize()).await;
    assert_eq!(landed.to_raw(), next, "the bundle lands in h + 1");
    let followed = b.wait(LIMIT, |node| node.count() == next + 1).await;
    eprintln!(
        "A sent {:?}; B sent {:?}",
        from_a.lock().expect("carried"),
        from_b.lock().expect("carried")
    );
    assert!(
        followed,
        "B's tip never reached h + 1: the block's body was not fetched"
    );

    assert_eq!(b.chain.tip(), a.chain.tip(), "B holds A's chain");
    assert_eq!(
        sent(&from_a, Command::NewBundle),
        0,
        "A relayed the bundle: B did not need to ask"
    );
    assert!(
        sent(&from_a, Command::NewCompactBlock) >= 1,
        "A relayed no 2008 for the block it mined"
    );
    assert_eq!(
        sent(&from_b, Command::RequestBundleBodies),
        1,
        "B asks once for the one body its store lacks"
    );
    assert_eq!(
        sent(&from_a, Command::ResponseBundleBodies),
        1,
        "A answers B's 2016 once"
    );
    assert!(
        holds_body(&b, &reference),
        "B holds the body its block's section names"
    );
    assert_eq!(
        b.chain
            .store
            .begin_read()
            .expect("snapshot")
            .bundle_body(reference.prunable_hash())
            .expect("the body store reads")
            .as_ref()
            .map(BundleBody::as_bytes),
        Some(body.as_bytes()),
        "B holds the body A filed"
    );
    assert!(queued(&b).is_empty(), "B queued nothing: the block took it");
    assert_eq!(a.closed(a_id), None, "the fetch closed no session");
    assert_eq!(b.closed(b_id), None, "the fetch closed no session");

    a.stop().await;
    b.stop().await;
}

/// The 2017s a scripted peer was sent.
#[derive(Default)]
struct BodyAnswers(Mutex<Vec<ResponseBundleBodies>>);

/// A peer that keeps each 2017 the node answers it with.
struct BodyAsker(Arc<BodyAnswers>);

impl SyncPeer for BodyAsker {
    fn on_message(&mut self, heard: &Heard) -> Vec<Vec<u8>> {
        if heard.reply && heard.command == Command::ResponseBundleBodies {
            self.0
                 .0
                .lock()
                .expect("answers")
                .push(ResponseBundleBodies::load(&heard.payload).expect("the node's 2017 decodes"));
        }
        Vec::new()
    }
}

/// **The owner rule for a relayed bundle** (the owner's `bundle_relayed`):
/// the lease on a 2015 is held until the queue has answered the offer, so
/// the session's next message is not read while its bundle is being
/// judged. A peer sends, in one write, a 2015 and then a 2016 for the
/// body that 2015 carries. The store holds a body only once the queue has
/// admitted its bundle, so what the 2017 carries tells which came first:
/// the request was read after the verdict, and the answer carries the
/// body. Were the request read while the offer is with the queue, it
/// would be served from a store that does not hold the body yet, and
/// answered with nothing.
///
/// Red edit: in `bundle_relayed`, move `drop(taken)` above the
/// `tokio::spawn`. The 2016 is served while the offer waits its turn, and
/// the 2017 is empty. Under that edit the two race, and the serve won
/// each of three runs; with the lease held the order is fixed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relayed_bundle_is_judged_before_its_sessions_next_message_is_read() {
    logs();
    let (corpus, steps) = spend();
    let rules = corpus.rules();
    let mut node = Node::start(
        "judge",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        support::pace,
    )
    .await;

    let witness = Witness::new(0x47);
    let block = committed_block(&node, rules, &witness).await;
    let h = connect_local(&node, block).await;
    let (reference, body) = witness.bundle(rules, h);

    let answers = Arc::new(BodyAnswers::default());
    let id = node
        .connect(Box::new(BodyAsker(Arc::clone(&answers))), None)
        .await;
    assert!(!holds_body(&node, &reference), "the store holds no body");

    let mut chunk = frame(
        Command::NewBundle,
        &NewBundle {
            reference: reference.encode(),
            body: body.as_bytes().to_vec(),
        },
    );
    chunk.extend_from_slice(&frame(
        Command::RequestBundleBodies,
        &RequestBundleBodies {
            hashes: vec![*reference.prunable_hash()],
        },
    ));
    assert!(node.inject(id, chunk).await);

    let answered = node
        .wait(LIMIT, |node| {
            node.closed(id).is_some() || !answers.0.lock().expect("answers").is_empty()
        })
        .await;
    assert!(answered, "the 2016 was not answered");
    assert_eq!(node.closed(id), None, "the session closed");
    let heard = answers.0.lock().expect("answers").clone();
    assert_eq!(heard.len(), 1, "one 2016, one 2017");
    assert_eq!(
        heard[0].bodies,
        vec![HeldBundleBody {
            hash: *reference.prunable_hash(),
            body: body.as_bytes().to_vec(),
        }],
        "the 2016 was read while the 2015 before it was still being judged"
    );
    assert_eq!(queued(&node), vec![h], "the queue admitted the bundle");

    node.stop().await;
}

// ------------------------------------------------------------- resend --

/// A scripted peer a node dialed: it answers nothing and records the
/// bundles the node sent it.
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
        support::pace,
    )
    .await;
    let mut b = Node::start(
        "lone-b",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        support::pace,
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
        support::pace,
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
        support::pace,
    )
    .await;
    let mut b = Node::start(
        "two-b",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        support::pace,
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

/// A bundle another node filed is never sent again, on either path. B
/// queues A's bundle from A's relay. B then dials a tap, whose claim sends
/// B's own open bundles, and files one of its own, whose wake relays it.
/// The tap and A hear only B's own. The tap's session is dialed before B
/// files, so anything its claim sent arrives ahead of B's own bundle.
/// Red edit: have the store answer every queue entry as this node's own
/// (`own_open_bundles` returning `queued_bundles`), and the tap hears A's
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
        support::pace,
    )
    .await;
    let mut b = Node::start(
        "foreign-b",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        support::pace,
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
        support::pace,
    )
    .await;
    let mut b = Node::start(
        "inbound-b",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        support::pace,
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
        support::pace,
    )
    .await;
    let mut b = Node::start(
        "dup-b",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        support::pace,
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
        support::pace,
    )
    .await;
    let mut b = Node::start(
        "restart-b",
        rules,
        &steps,
        2,
        rng(),
        session_rng(),
        support::pace,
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
        .restart("restart-a", 2, rng(), session_rng(), support::pace)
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
