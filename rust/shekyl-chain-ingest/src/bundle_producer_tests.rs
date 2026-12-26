// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The bundle queue on the connector, and the producer's task's own
//! pieces, on a regtest chain (`SO-D12` increment 4c). The whole path, with
//! draws and reads, is `bundle_producer_gate_tests` in the live lane.
//!
//! The queue's bundles here are for blocks that issued no draws: a valid
//! bundle with empty bitmaps (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §7.1), over a
//! `0x0C` the test committed with a key and seed it holds. The rule that
//! admits one is the rule that admits any.
//!
//! Every test names the edit that turns it red.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rand::SeedableRng;
use shekyl_archival_retention::{
    assemble_bundle, draw_commit, sign_bundle_commitment, BundleBody, BundleKept, BundleRef,
    PassBitmap, PassStream, BUNDLE_WITNESS_KEY_LEN,
};
use shekyl_bundle_producer::read::READS_AT_ONCE;
use shekyl_bundle_producer::{
    DrawTarget, DueRead, Producer, ReadOutcome, Recorded, Targets, TipPublication, Window,
    WitnessRing, READ_START_SPREAD,
};
use shekyl_chain_rules::CenRow;
use shekyl_chain_store::codec::BundleResidence;
use shekyl_chain_store::store::BundleSource;
use shekyl_crypto_pq::fn_dsa_hybrid::{FnDsaHybridSecretKey, HybridEd25519FnDsa};
use shekyl_types::archival::DrawCommitment;
use shekyl_types::{BlockCount, BlockHash, BlockHeight, PCanonicalId, ShardId};
use tokio::sync::mpsc;

use crate::bundle_producer::spawn_read;
use crate::connector::{BundleOffered, LearnDraws, Learned, OfferBundle};
use crate::producer_seat::ReadFn;
use crate::scenario::{FreeHash, Mined, Scenario, RULES};

/// A witness key and seed the test holds, and the commitment they make.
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

    fn commitment(&self) -> DrawCommitment {
        DrawCommitment::from_bytes(draw_commit(&self.public, &self.seed))
    }

    /// The bundle for `h`, a block that issued no draws, revealing `seed`.
    fn bundle(&self, h: BlockHeight, seed: [u8; 32]) -> (BundleRef, BundleBody) {
        let kept = BundleKept {
            h,
            seed,
            passes: PassBitmap::none(),
            support: PassBitmap::none(),
        };
        assemble_bundle(
            &shekyl_network::HARNESS_NETWORK_ID,
            &kept,
            &[],
            &self.public,
            |commitment| sign_bundle_commitment(&self.secret, commitment),
        )
        .expect("the key signs")
    }
}

fn w2() -> BlockCount {
    let window = RULES
        .in_force(BlockHeight::ZERO)
        .settlement_schedule()
        .challenge_response_blocks()
        .expect("the production schedule has a window");
    BlockCount::from_raw(window.get())
}

/// A chain of `before` blocks, then one committed to `witness`, then one
/// more: the block the bundle is for is at `before`.
async fn committed(name: &str, witness: &Witness, before: u64) -> (Scenario<FreeHash>, Mined) {
    let mut scenario = Scenario::open(name);
    scenario.mine(before).await;
    scenario.commit_next(witness.commitment());
    let ours = scenario
        .mine_listing(Vec::new())
        .await
        .unwrap_or_else(|outcome| panic!("the committed block lands: {outcome}"));
    scenario.mine(1).await;
    (scenario, ours)
}

async fn offer(scenario: &Scenario<FreeHash>, bundle: (BundleRef, BundleBody)) -> BundleOffered {
    offer_from(scenario, bundle, BundleSource::ThisNode).await
}

async fn offer_from(
    scenario: &Scenario<FreeHash>,
    bundle: (BundleRef, BundleBody),
    source: BundleSource,
) -> BundleOffered {
    scenario
        .connector()
        .ask(OfferBundle {
            reference: bundle.0,
            body: bundle.1,
            source,
        })
        .await
        .expect("the connector answers")
}

/// The heights of this node's own open bundles, and of its own-bundle
/// marks.
fn own(scenario: &Scenario<FreeHash>) -> (Vec<BlockHeight>, Vec<BlockHeight>) {
    let bundles = scenario
        .store()
        .begin_read()
        .expect("snapshot")
        .own_bundles()
        .expect("the own bundles read");
    let open = bundles
        .open
        .into_iter()
        .map(|bundle| bundle.entry.h)
        .collect();
    let marked = bundles.marks.into_iter().map(|(h, _)| h).collect();
    (open, marked)
}

/// The residence of the mark at `h`, if this node still holds one.
fn residence(scenario: &Scenario<FreeHash>, h: BlockHeight) -> Option<BundleResidence> {
    scenario
        .store()
        .begin_read()
        .expect("snapshot")
        .filed_marks()
        .expect("the marks read")
        .into_iter()
        .find(|(height, _)| *height == h)
        .map(|(_, mark)| mark.residence)
}

fn queued(scenario: &Scenario<FreeHash>) -> Vec<shekyl_chain_store::store::QueueEntry> {
    scenario
        .store()
        .begin_read()
        .expect("snapshot")
        .queued_bundles()
        .expect("the queue reads")
}

/// The queue's admission is the bundle rule against the tip: a valid
/// bundle is queued at the tip it was judged against, and a second for its
/// block is not. Red edit: queue without judging — the J33 test below
/// queues its bundle.
#[tokio::test]
async fn an_offered_bundle_is_queued_once() {
    let witness = Witness::new(0x31);
    let (scenario, ours) = committed("bundle-queue-once", &witness, 3).await;
    let tip = BlockHeight::from_raw(ours.height.to_raw() + 1);
    assert_eq!(
        offer(&scenario, witness.bundle(ours.height, witness.seed)).await,
        BundleOffered::Queued {
            h: ours.height,
            tip_height: tip
        }
    );
    let entries = queued(&scenario);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].h, ours.height);
    assert_eq!(entries[0].queued.tip_height, tip);
    assert_eq!(
        offer(&scenario, witness.bundle(ours.height, witness.seed)).await,
        BundleOffered::AlreadyQueued { h: ours.height }
    );
    scenario.close().await;
}

/// A node that holds `h`'s bundle drops any other for `h` before judging
/// it (§9.1): a second bundle whose seed does not open the commitment is
/// `AlreadyQueued`, not a J33 refusal, and the first stays. Red edit: move
/// the held check after the judgment — the second offer is then `Refused`
/// at J33, a signature check spent on a height already held.
#[tokio::test]
async fn a_second_bundle_for_a_queued_height_is_dropped_before_it_is_judged() {
    let witness = Witness::new(0x36);
    let (scenario, ours) = committed("bundle-queue-held-first", &witness, 3).await;
    let first = witness.bundle(ours.height, witness.seed);
    assert!(matches!(
        offer(&scenario, first.clone()).await,
        BundleOffered::Queued { .. }
    ));
    assert_eq!(
        offer(&scenario, witness.bundle(ours.height, [0x77; 32])).await,
        BundleOffered::AlreadyQueued { h: ours.height }
    );
    let entries = queued(&scenario);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].queued.reference, first.0, "the first one stays");
    scenario.close().await;
}

/// A seed that does not open the block's `0x0C` is refused by the rule at
/// J33, and nothing is queued: the queue's admission is the self-check.
/// Red edit: compare the commitment against the wrong block — the bundle
/// is queued.
#[tokio::test]
async fn a_seed_that_does_not_open_the_commitment_is_refused_at_j33() {
    let witness = Witness::new(0x32);
    let (scenario, ours) = committed("bundle-queue-j33", &witness, 3).await;
    let offered = offer(&scenario, witness.bundle(ours.height, [0x77; 32])).await;
    let BundleOffered::Refused { row, .. } = offered else {
        panic!("expected a refusal, got {offered:?}");
    };
    assert_eq!(row, Some(CenRow::J33));
    assert!(queued(&scenario).is_empty());
    scenario.close().await;
}

/// An entry leaves when its window closes: once the next block could no
/// longer include it. Red edit: keep an entry past `h + W₂` — it is still
/// there after the window.
#[tokio::test]
async fn an_entry_leaves_when_its_window_closes() {
    let witness = Witness::new(0x33);
    let (mut scenario, ours) = committed("bundle-queue-window", &witness, 3).await;
    assert!(matches!(
        offer(&scenario, witness.bundle(ours.height, witness.seed)).await,
        BundleOffered::Queued { .. }
    ));
    // The tip is `h + 1`. At tip `h + W₂ − 1` the next block is `h + W₂`,
    // still inside; at tip `h + W₂` it is outside.
    scenario.mine(w2().to_raw() - 2).await;
    assert_eq!(queued(&scenario).len(), 1, "still inside its window");
    scenario.mine(1).await;
    assert!(queued(&scenario).is_empty(), "its window closed");
    scenario.close().await;
}

/// After a reorg pops the tip an entry was admitted against, the queue
/// judges it again by the same rule and keeps it, at the new tip. A pop of
/// the bundle's own block removes the entry (§7.5). Red edits: skip the
/// re-judge — the entry keeps its old tip; skip `unqueue_bundle` in `pop`
/// — the entry is still queued after its block is gone.
#[tokio::test]
async fn a_reorg_judges_an_entry_again() {
    let witness = Witness::new(0x34);
    let (mut scenario, ours) = committed("bundle-queue-reorg", &witness, 3).await;
    scenario.mine(2).await;
    assert!(matches!(
        offer(&scenario, witness.bundle(ours.height, witness.seed)).await,
        BundleOffered::Queued { .. }
    ));
    let admitted_at = queued(&scenario)[0].queued.tip_height;
    let to = BlockHeight::from_raw(admitted_at.to_raw() - 1);
    scenario.rewind_to(to).await.expect("the rewind lands");
    let entries = queued(&scenario);
    assert_eq!(entries.len(), 1, "judged again and kept");
    assert_eq!(entries[0].queued.tip_height, to);

    // Pop the bundle's own block. The entry leaves with it (§7.5),
    // rather than waiting above the tip for a later block to refuse it.
    scenario
        .rewind_to(BlockHeight::from_raw(ours.height.to_raw() - 1))
        .await
        .expect("the rewind lands");
    assert!(
        queued(&scenario).is_empty(),
        "an entry leaves when its block is popped"
    );
    scenario.close().await;
}

/// The queue is reconciled at open and survives a restart. Red edit: keep
/// the queue in the connector's memory — the reopened connector has none.
#[tokio::test]
async fn a_restart_keeps_the_queue() {
    let witness = Witness::new(0x35);
    let (mut scenario, ours) = committed("bundle-queue-restart", &witness, 3).await;
    assert!(matches!(
        offer(&scenario, witness.bundle(ours.height, witness.seed)).await,
        BundleOffered::Queued { .. }
    ));
    scenario.reopen(|_| {}).await;
    assert_eq!(queued(&scenario).len(), 1);
    assert_eq!(
        own(&scenario),
        (vec![ours.height], vec![ours.height]),
        "the reopened store still knows the bundle is this node's own"
    );
    scenario.close().await;
}

/// Only a bundle this node filed is marked its own: the same bundle a peer
/// relays is queued with no mark. Red edit: write the mark for every
/// queued bundle — the peer's bundle reads as this node's own.
#[tokio::test]
async fn a_peers_bundle_is_queued_with_no_own_mark() {
    let witness = Witness::new(0x37);
    let (scenario, ours) = committed("bundle-own-peer", &witness, 3).await;
    assert!(matches!(
        offer_from(
            &scenario,
            witness.bundle(ours.height, witness.seed),
            BundleSource::Peer
        )
        .await,
        BundleOffered::Queued { .. }
    ));
    assert_eq!(queued(&scenario).len(), 1);
    assert_eq!(own(&scenario), (vec![], vec![]));
    scenario.close().await;
}

/// An own-bundle mark outlives its entry by the reorg cap: a pop that far
/// could reopen the window and return the bundle, and it must still be
/// this node's own. Then it leaves. Red edits: sweep the mark when the
/// window closes — it is gone while a pop could still need it; drop the
/// sweep — it is still there past the cap.
#[tokio::test]
async fn an_own_mark_leaves_once_no_pop_can_reopen_its_window() {
    let witness = Witness::new(0x38);
    let (mut scenario, ours) = committed("bundle-own-window", &witness, 3).await;
    assert!(matches!(
        offer(&scenario, witness.bundle(ours.height, witness.seed)).await,
        BundleOffered::Queued { .. }
    ));
    assert_eq!(own(&scenario), (vec![ours.height], vec![ours.height]));
    assert_eq!(
        residence(&scenario, ours.height),
        Some(BundleResidence::FIRST)
    );
    // The tip is `h + 1`; at tip `h + W₂` the window has closed.
    scenario.mine(w2().to_raw() - 1).await;
    assert_eq!(
        own(&scenario),
        (vec![], vec![ours.height]),
        "the window closed and the entry left; the mark stays"
    );
    let reorg_cap = RULES.in_force(BlockHeight::ZERO).reorg_cap().to_raw();
    scenario.mine(reorg_cap - 1).await;
    assert_eq!(
        own(&scenario).1,
        vec![ours.height],
        "a pop could still reopen it"
    );
    scenario.mine(1).await;
    assert_eq!(own(&scenario), (vec![], vec![]), "no pop can reopen it now");
    scenario.close().await;
}

/// A block that admits the own bundle takes the entry out of the queue and
/// leaves the mark; a pop of that block returns the entry, and it is this
/// node's own again. A pop of the bundle's own block drops the mark. Red
/// edits: keep the mark on the queue row — the returned entry is not own;
/// skip `forget_filed` in `pop` — the mark outlives its block.
#[tokio::test]
async fn an_own_mark_survives_admission_and_return_and_leaves_with_its_block() {
    let witness = Witness::new(0x39);
    let (mut scenario, ours) = committed("bundle-own-pop", &witness, 3).await;
    assert!(matches!(
        offer(&scenario, witness.bundle(ours.height, witness.seed)).await,
        BundleOffered::Queued { .. }
    ));
    // `committed` mined one block past the bundle's: the tip the
    // admitting block is popped back to.
    let tip = BlockHeight::from_raw(ours.height.to_raw() + 1);
    let (_, admitted) = scenario
        .mine_admitting(Vec::new())
        .await
        .unwrap_or_else(|outcome| panic!("the admitting block lands: {outcome}"));
    assert_eq!(admitted.len(), 1, "the block admits the bundle");
    assert_eq!(
        own(&scenario),
        (vec![], vec![ours.height]),
        "admitted: out of the queue, still marked"
    );
    assert_eq!(
        residence(&scenario, ours.height),
        Some(BundleResidence::FIRST),
        "admitted: the residence has not moved"
    );

    scenario.rewind_to(tip).await.expect("the rewind lands");
    assert_eq!(
        own(&scenario),
        (vec![ours.height], vec![ours.height]),
        "returned by the pop, and this node's own again"
    );
    assert_eq!(
        residence(&scenario, ours.height),
        BundleResidence::FIRST.next(),
        "returned: the residence moved, so a dialed session is sent it again"
    );

    scenario
        .rewind_to(BlockHeight::from_raw(ours.height.to_raw() - 1))
        .await
        .expect("the rewind lands");
    assert_eq!(own(&scenario), (vec![], vec![]), "its block was popped");
    scenario.close().await;
}

/// The connector derives a mined block's draws where the memo is, and
/// answers a block that is not the one claimed as not on chain. Red edit:
/// skip the hash check — the wrong hash gets targets.
#[tokio::test]
async fn the_connector_learns_a_blocks_draws_only_for_that_block() {
    let witness = Witness::new(0x36);
    let (scenario, ours) = committed("bundle-learn", &witness, 3).await;
    let learned = scenario
        .connector()
        .ask(LearnDraws {
            h: ours.height,
            hash: ours.hash,
            seed: zeroize::Zeroizing::new(witness.seed),
        })
        .await
        .expect("the connector answers");
    let Learned::Targets(targets) = learned else {
        panic!("expected targets, got {learned:?}");
    };
    assert!(targets.draws.is_empty(), "no draws issued");
    let elsewhere = scenario
        .connector()
        .ask(LearnDraws {
            h: ours.height,
            hash: shekyl_types::BlockHash::from_bytes([0xAB; 32]),
            seed: zeroize::Zeroizing::new(witness.seed),
        })
        .await
        .expect("the connector answers");
    assert!(matches!(elsewhere, Learned::NotOnChain));
    scenario.close().await;
}

/// The producer claims the blocks its ring drew and no other, reading the
/// chain the way its task does. Red edit: read the commitment from the
/// wrong field — nothing is claimed.
#[tokio::test]
async fn the_producer_claims_what_its_ring_drew() {
    let mut scenario = Scenario::open("bundle-claim");
    scenario.mine(2).await;
    let ring = Arc::new(WitnessRing::new(shekyl_network::HARNESS_NETWORK_ID));
    scenario.draw_from(Arc::clone(&ring));
    let ours = scenario.mine(1).await.remove(0);
    let mut producer = Producer::new(
        Arc::clone(&ring),
        Box::new(<rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(1)),
        shekyl_bundle_producer::read::READS_AT_ONCE,
        READ_START_SPREAD,
    );
    let window = Window {
        response: w2(),
        reorg_cap: RULES.in_force(BlockHeight::ZERO).reorg_cap(),
    };
    let store = scenario.store();
    let snap = store.begin_read().expect("snapshot");
    let observed = producer.observe(ours.height, TipPublication::from_seq(1), window, |h| {
        crate::bundle_producer::recorded_at(&snap, h)
    });
    assert_eq!(observed.learn.len(), 1);
    assert_eq!(observed.learn[0].h, ours.height);
    assert_eq!(producer.in_flight(), vec![ours.height]);
    drop(snap);
    drop(store);
    scenario.close().await;
}

/// A producer with one block of ours claimed, its one draw learned, and
/// that draw's first read started: one slot taken.
fn one_started_read() -> (Producer, DueRead) {
    let ring = Arc::new(WitnessRing::new(shekyl_network::HARNESS_NETWORK_ID));
    let ours = BlockHeight::from_raw(100);
    let commitment = ring.draw(ours).expect("the ring draws");
    let mut producer = Producer::new(
        Arc::clone(&ring),
        Box::new(rand::rngs::StdRng::seed_from_u64(3)),
        READS_AT_ONCE,
        READ_START_SPREAD,
    );
    let window = Window {
        response: w2(),
        reorg_cap: RULES.in_force(BlockHeight::ZERO).reorg_cap(),
    };
    let recorded = Recorded {
        hash: BlockHash::from_bytes([0xA0; 32]),
        commitment,
    };
    let observed = producer.observe(ours, TipPublication::from_seq(1), window, |at| {
        (at == ours).then_some(recorded)
    });
    assert_eq!(observed.learn.len(), 1);
    let (receipt_key, _) =
        HybridEd25519FnDsa::keypair_from_seeds(&[7; 32], &[8; 32]).expect("keygen");
    producer.learned(
        ours,
        window,
        Targets {
            draws: vec![DrawTarget {
                stream: PassStream::Economy,
                draw: 0,
                persona: PCanonicalId::from_bytes([7; 32]),
                shard: ShardId::from_raw(0),
                receipt_key,
                endpoint: [9; 32],
            }],
        },
    );
    let due = (101..=600)
        .flat_map(|tip| producer.due(BlockHeight::from_raw(tip)))
        .next()
        .expect("the draw's read starts");
    assert_eq!(producer.reading(), 1);
    (producer, due)
}

fn a_read_that_fails() -> ReadOutcome {
    panic!("the read task fails")
}

/// A read whose task panics reports a stall, and the producer frees its
/// slot when the driver feeds that back. Red edit: run the read in the
/// reporting task itself — the panic takes the report with it, and the
/// slot is held for the life of the process.
#[tokio::test(start_paused = true)]
async fn a_read_that_panics_reports_a_stall_and_frees_its_slot() {
    let (mut producer, due) = one_started_read();
    let fails: ReadFn = Arc::new(|_| Box::pin(async { a_read_that_fails() }));
    let (done, mut ended) = mpsc::unbounded_channel();
    spawn_read(fails, due, done);
    let (key, outcome) = tokio::time::timeout(READ_START_SPREAD * 2, ended.recv())
        .await
        .expect("the read reports within its start spread")
        .expect("the read reports before its sender goes");
    assert_eq!(outcome, ReadOutcome::Stall);
    producer.read_done(key, outcome);
    assert_eq!(producer.reading(), 0, "its slot is freed");
}

/// A read waits its start delay before it runs (§5.3: reads at random
/// times). Red edit: drop the wait — the read runs at once.
#[tokio::test(start_paused = true)]
async fn a_read_waits_its_start_delay() {
    let (_producer, mut due) = one_started_read();
    due.start_after = Duration::from_secs(90);
    let ran_at = Arc::new(Mutex::new(None));
    let recorder = Arc::clone(&ran_at);
    let read: ReadFn = Arc::new(move |_| {
        let recorder = Arc::clone(&recorder);
        Box::pin(async move {
            *recorder.lock().expect("the clock cell") = Some(tokio::time::Instant::now());
            ReadOutcome::Stall
        })
    });
    let started = tokio::time::Instant::now();
    let (done, mut ended) = mpsc::unbounded_channel();
    spawn_read(read, due, done);
    ended.recv().await.expect("the read reports");
    let ran = ran_at
        .lock()
        .expect("the clock cell")
        .expect("the read ran");
    assert!(ran - started >= Duration::from_secs(90));
}
