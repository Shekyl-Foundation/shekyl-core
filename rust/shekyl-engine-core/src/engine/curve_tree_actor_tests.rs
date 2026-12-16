// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! CT-5a commit-1 contract tests for [`CurveTreeActor`] / [`CurveTreeHandle`].
//! These pin the actor scaffold and message protocol; the behavioral
//! ingest / rollback KATs (root-matches-the-CT-2-oracle, reorg, recovery)
//! land in later commits where the real `ScannableBlock → BlockLeaves`
//! decode and fixtures exist.

use super::serving::{PinCompleteTreePrefix, PinServeSet};
use super::*;
use crate::engine::test_support::{test_block_leaves, test_block_link};

use tempfile::TempDir;

// Test-only fixtures on the actor and its handle, kept beside the tests.

/// Test-only message behind [`CurveTreeHandle::poison_for_test`].
struct PoisonForTest;

impl Message<PoisonForTest> for CurveTreeActor {
    type Reply = Result<(), ClientError>;

    async fn handle(
        &mut self,
        _msg: PoisonForTest,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.client().test_tamper_poison();
        match self.publish_readiness() {
            Err(ClientError::Poisoned) => Ok(()),
            other => panic!("a poisoned client reads no readiness, read {other:?}"),
        }
    }
}

impl CurveTreeHandle {
    /// Test-only: stop the underlying actor and wait for its task to end,
    /// simulating a fail-stop (the `on_panic → Break` path) without a real
    /// panic. After this returns the actor is gone and every handle call
    /// collapses to [`CurveTreeHandleError::Unavailable`], for good.
    pub(crate) async fn kill_and_wait_for_test(&self) {
        let actor = self.actor_ref();
        actor.kill();
        actor.wait_for_shutdown().await;
    }

    /// Test-only: poison the actor's client, as a post-commit rollback
    /// failure would, so [`Self::recover`] can be driven.
    pub(crate) async fn poison_for_test(&self) {
        self.actor_ref()
            .ask(PoisonForTest)
            .await
            .map_err(collapse_send_error)
            .expect("the actor is running");
    }
}

/// Open a fresh, empty [`CurveTreeClient`] over a tempdir-backed store.
fn fresh_client() -> (TempDir, CurveTreeClient) {
    let dir = TempDir::new().expect("tempdir");
    let client = CurveTreeClient::open(dir.path().join("curve_tree.redb"))
        .expect("open fresh curve-tree client");
    (dir, client)
}

/// **Lock-ordering clause 1 (§3.1 / E2), enforced mechanically.**
/// `on_start` receives [`CurveTreeActorArgs`] plus a [`WeakActorRef`]. The
/// args are the client and the publication cell, and the destructure names
/// both fields and no others: a new field fails to compile, and so does a
/// change of either field's type. An engine lock would be that new field.
#[test]
fn actor_is_built_from_the_client_and_the_publication_cell() {
    fn assert_args<A: Actor<Args = CurveTreeActorArgs>>() {}
    assert_args::<CurveTreeActor>();

    fn only_these_fields(args: CurveTreeActorArgs) {
        let CurveTreeActorArgs { client, published } = args;
        fn client_is_the_client(_: CurveTreeClient) {}
        fn cell_is_the_cell(_: PublishedReadiness) {}
        client_is_the_client(client);
        cell_is_the_cell(published);
    }
    let _ = only_these_fields;
}

/// kameo requires the actor and its messages to be `Send`. (The replies are
/// `Result<(), ClientError>`; `ClientError: Send` is exercised by the
/// `ask` round-trips in later commits.)
#[test]
fn actor_and_messages_are_send() {
    fn assert_send<T: Send>() {}
    assert_send::<CurveTreeActor>();
    assert_send::<IngestBlock>();
    assert_send::<RollbackToFork>();
    assert_send::<IngestedTipHeight>();
    assert_send::<Recover>();
    assert_send::<VerifyRoot>();
    assert_send::<RootAndDepthAt>();
    assert_send::<AssembleTx>();
    assert_send::<OfferOwned>();
    assert_send::<PinServeSet>();
    assert_send::<PinCompleteTreePrefix>();
    assert_send::<OwnedTxLeaves>();
}

/// Require-ambient spawn contract: with no ambient Tokio runtime,
/// [`CurveTreeHandle::spawn`] panics with the contract message before any
/// actor task is scheduled. A plain `#[test]` precisely because it must run
/// with no ambient runtime.
#[test]
#[should_panic(expected = "requires an ambient Tokio runtime")]
fn spawn_without_ambient_runtime_panics() {
    let (_dir, client) = fresh_client();
    let _handle = CurveTreeHandle::spawn(client);
}

/// The actor spawns over a fresh client and is alive on an ambient runtime.
#[tokio::test]
async fn spawns_and_is_alive() {
    let (_dir, client) = fresh_client();
    let handle = CurveTreeHandle::spawn(client);
    assert!(handle.actor_ref().is_alive(), "actor is alive after spawn");
}

/// Ingest empty blocks `0..=tip` through `handle`. Empty-leaf blocks are
/// accepted by `ingest_block`, which advances the height cursor regardless
/// of leaf count (the shape the merge-path reorg KAT relies on). Behavioral
/// leaf/root correctness is the CT-2-oracle KAT / Tier-B completeness.
async fn ingest_empty_through(handle: &CurveTreeHandle, tip: u64) {
    for h in 0..=tip {
        handle
            .ingest(
                test_block_link(BlockHeight::from_raw(h)),
                Arc::new(Vec::new()),
            )
            .await
            .expect("ingest empty block");
    }
}

/// **A poisoned client recovers in place, for every clone (O3, §3.3).** The
/// actor rebuilds its client over the store it owns ([`Recover`]); no file
/// reopen, no second writer, and no clone needs repointing, because a clone
/// is a mailbox address. A clone taken *before* the poison, modelling the
/// [`LocalPendingTx`](super::super::local_pending_tx) spend-gate clone, sees
/// the recovered client and the persisted cursor.
#[tokio::test]
async fn a_poisoned_client_recovers_in_place_for_every_clone() {
    let (_dir, client) = fresh_client();
    let handle = CurveTreeHandle::spawn(client);
    ingest_empty_through(&handle, 2).await;
    let clone = handle.clone();

    handle.poison_for_test().await;
    assert!(
        matches!(
            clone
                .ingest(
                    test_block_link(BlockHeight::from_raw(3)),
                    Arc::new(Vec::new())
                )
                .await,
            Err(CurveTreeHandleError::Client(ClientError::Poisoned))
        ),
        "a poisoned client refuses the ingest on every clone"
    );

    handle.recover().await.expect("the store resumes in place");

    assert_eq!(
        clone.ingested_tip_height().await.expect("cursor read"),
        Some(BlockHeight::from_raw(2)),
        "the rebuild resumes from the persisted store cursor (no genesis replay)"
    );
    clone
        .ingest(
            test_block_link(BlockHeight::from_raw(3)),
            Arc::new(Vec::new()),
        )
        .await
        .expect("ingest resumes at cursor+1 through the pre-poison clone");
    assert_eq!(
        handle.ingested_tip_height().await.expect("cursor read"),
        Some(BlockHeight::from_raw(3)),
        "every clone reaches the one actor"
    );
}

/// **A stopped actor is terminal.** It is not restarted, so every clone
/// reports [`CurveTreeHandleError::Unavailable`] and recovery cannot revive
/// it; reopening the wallet is the remedy, as for the key and stake actors.
#[tokio::test]
async fn a_stopped_actor_is_unavailable_to_every_clone_for_good() {
    let (_dir, client) = fresh_client();
    let handle = CurveTreeHandle::spawn(client);
    let clone = handle.clone();

    handle.kill_and_wait_for_test().await;

    assert!(matches!(
        clone.ingested_tip_height().await,
        Err(CurveTreeHandleError::Unavailable)
    ));
    assert!(matches!(
        handle.recover().await,
        Err(CurveTreeHandleError::Unavailable)
    ));
}

/// **An awaited shutdown closes the store** (`CURVE_TREE_CLIENT.md` §11):
/// `on_stop` drops the client before `wait_for_shutdown` resolves, so the
/// moment [`CurveTreeHandle::shutdown`] returns, the file opens again, with
/// no retry anywhere and a clone of the handle still alive. Repeated on a
/// multi-thread runtime, where the old drop-with-the-actor-value raced the
/// reopen.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_awaited_shutdown_closes_the_store_for_an_immediate_reopen() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("curve_tree.redb");
    let mut client = CurveTreeClient::open(&path).expect("open fresh client");
    // A store holding only an empty genesis resumes as fresh, so each round
    // persists a block above it and the reopen has a tip to resume.
    client
        .ingest_block(test_block_leaves(BlockHeight::from_raw(0), &[]))
        .expect("ingest genesis");
    for round in 1u64..=25 {
        let handle = CurveTreeHandle::spawn(client);
        handle
            .ingest(
                test_block_link(BlockHeight::from_raw(round)),
                Arc::new(Vec::new()),
            )
            .await
            .expect("ingest the next empty block");
        let clone = handle.clone();

        handle.shutdown().await;

        assert!(
            matches!(
                clone.ingested_tip_height().await,
                Err(CurveTreeHandleError::Unavailable)
            ),
            "round {round}: a stopped actor answers no clone"
        );
        client = CurveTreeClient::open(&path)
            .unwrap_or_else(|e| panic!("round {round}: the file must reopen at once: {e:?}"));
        assert_eq!(
            client.ingested_tip_height(),
            Some(BlockHeight::from_raw(round)),
            "round {round}: the reopen resumes what the actor persisted"
        );
    }
}

/// Cursor-read `ask` round-trip on a fresh client returns `None` — the
/// `BlockHeight::from_raw(0)` resume point for a from-genesis ingest (D2). This pins
/// the transport + reply type + collapse for [`IngestedTipHeight`]; the
/// non-`None` (post-ingest, post-rollback) cursor behavior is proven at the
/// client level (`ingested_tip_height_getter_tracks_cursor`) and exercised
/// end-to-end once the merge-driven ingest fixtures land.
/// `SyncOwned` round-trips through the handle, and a re-offer is held.
#[tokio::test]
async fn sync_owned_registers_through_the_handle_and_a_re_offer_is_held() {
    let (_dir, client) = fresh_client();
    let handle = CurveTreeHandle::spawn(client);
    let pair = (
        shekyl_curve_tree::Gindex::from_raw(7),
        shekyl_curve_tree::OneTimePubkey::from_bytes([0x11u8; 32]),
    );
    let first = handle
        .sync_owned(vec![pair])
        .await
        .expect("sync on a live actor");
    assert_eq!(first.before_drain, 1, "an unseen gindex is a future leaf");
    assert_eq!(first.reconciliation, None, "nothing owed on an empty tree");
    let again = handle
        .sync_owned(vec![pair])
        .await
        .expect("sync on a live actor");
    assert_eq!(again.already_held, 1, "the same pair is held and served");
}

/// `AssembleTx` registers nothing (`CA-7`): an input the wallet never
/// registered is refused by name, and the handler leaves the registry as it
/// found it, so a later offer of the pair registers it for the first time.
///
/// The discriminator: `OutputNotRegistered`, not `OutputNotDrained`. The
/// second would mean the handler registered the pair before assembling.
#[tokio::test]
async fn assemble_tx_registers_nothing_and_refuses_an_unregistered_input() {
    let (_dir, client) = fresh_client();
    let handle = CurveTreeHandle::spawn(client);
    let input = AssembleInput {
        gindex: shekyl_curve_tree::Gindex::from_raw(3),
        output_key: shekyl_curve_tree::OneTimePubkey::from_bytes([0x22u8; 32]),
        commitment: shekyl_curve_tree::CommitmentBytes::from_bytes([0x33u8; 32]),
    };
    // Height 0 on an empty client: `root_and_depth_at` needs an ingested
    // tip, so ingest one empty block first.
    handle
        .ingest(
            test_block_link(shekyl_curve_tree::BlockHeight::ZERO),
            Arc::new(Vec::new()),
        )
        .await
        .expect("an empty genesis ingests");
    let reference = ReferenceBlock {
        height: shekyl_curve_tree::BlockHeight::ZERO,
        curve_tree_root: shekyl_curve_tree::CurveTreeRoot::from_bytes(
            shekyl_fcmp::tree::selene_hash_init(),
        ),
        block_hash: shekyl_curve_tree::BlockHash::NULL,
    };
    let err = handle
        .assemble_tx(reference, vec![input])
        .await
        .expect_err("an unregistered input has no path");
    assert!(
        matches!(
            err,
            CurveTreeHandleError::Client(ClientError::OutputNotRegistered { gindex, .. })
                if gindex == input.gindex
        ),
        "expected OutputNotRegistered: the handler registers nothing; got {err:?}"
    );
    let first = handle
        .sync_owned(vec![(input.gindex, input.output_key)])
        .await
        .expect("sync on a live actor");
    assert_eq!(
        first.before_drain, 1,
        "the offer registers the pair for the first time"
    );
}

/// The ready set is every registered output resolved to a drained position:
/// a pair registered before its drain is not in it. The spawn publishes the
/// client's own readiness, the load step's, before any message; a read
/// publishes what it read.
///
/// Red edit: delete the publication in `CurveTreeHandle::spawn`, and the
/// first read of the published copy is `None`.
#[tokio::test]
async fn the_ready_set_holds_only_resolved_registrations_and_a_read_publishes_it() {
    let (_dir, client) = fresh_client();
    let handle = CurveTreeHandle::spawn(client);
    let at_spawn = handle
        .published_readiness()
        .expect("the spawn publishes the client's readiness");
    assert!(
        at_spawn.ready.is_empty() && at_spawn.anchors.is_none(),
        "a fresh client serves nothing"
    );
    let pair = (
        shekyl_curve_tree::Gindex::from_raw(3),
        shekyl_curve_tree::OneTimePubkey::from_bytes([0x22u8; 32]),
    );
    handle
        .sync_owned(vec![pair])
        .await
        .expect("sync on a live actor");
    let read = handle
        .spend_readiness()
        .await
        .expect("a live actor answers");
    assert!(
        read.ready.is_empty(),
        "registered before its drain, so no path to serve yet"
    );
    assert_eq!(read.anchors, None, "and a fresh tree anchors nothing");
    let published = handle.published_readiness().expect("the read is published");
    assert!(
        Arc::ptr_eq(&read, &published),
        "the read is what was published"
    );
}

/// Every change that can take readiness away publishes what it leaves, in
/// its own handler: a rollback its lowered ring, an ingest its moved ring, a
/// poisoned client nothing, an in-place rebuild its empty registry. A
/// stopped actor serves nothing.
#[tokio::test]
async fn a_change_that_takes_readiness_away_publishes_what_it_leaves() {
    let (_dir, client) = fresh_client();
    let handle = CurveTreeHandle::spawn(client);
    for height in 0..=4 {
        handle
            .ingest(
                test_block_link(BlockHeight::from_raw(height)),
                Arc::new(Vec::new()),
            )
            .await
            .expect("empty-leaf ingest advances the cursor");
    }
    handle
        .spend_readiness()
        .await
        .expect("a live actor answers");
    let covered = |handle: &CurveTreeHandle| {
        handle
            .published_readiness()
            .map(|readiness| readiness.anchors.map(|(_, tip)| tip))
    };
    assert_eq!(covered(&handle), Some(Some(BlockHeight::from_raw(4))));

    handle
        .rollback_to_fork(BlockHeight::from_raw(2))
        .await
        .expect("the rollback lands");
    assert_eq!(
        covered(&handle),
        Some(Some(BlockHeight::from_raw(2))),
        "the rollback published its tip, with no read after it"
    );
    handle
        .ingest(
            test_block_link(BlockHeight::from_raw(3)),
            Arc::new(Vec::new()),
        )
        .await
        .expect("the next block ingests");
    assert_eq!(
        covered(&handle),
        Some(Some(BlockHeight::from_raw(3))),
        "an ingest published the ring's new span"
    );

    handle.poison_for_test().await;
    assert_eq!(covered(&handle), None, "a poisoned client serves nothing");

    handle.recover().await.expect("the store resumes in place");
    let rebuilt = handle
        .published_readiness()
        .expect("the rebuild published what it left");
    assert!(
        rebuilt.ready.is_empty(),
        "a rebuilt client holds no registrations"
    );

    handle.kill_and_wait_for_test().await;
    assert!(
        handle.published_readiness().is_none(),
        "a stopped actor serves nothing"
    );
}

#[tokio::test]
async fn cursor_read_on_fresh_client_is_none() {
    let (_dir, client) = fresh_client();
    let handle = CurveTreeHandle::spawn(client);
    let tip = handle
        .ingested_tip_height()
        .await
        .expect("cursor read on a live actor");
    assert_eq!(tip, None, "a fresh client has no ingested tip");
}

/// A reorg rebinds a gindex, and a caller whose view is still the old chain
/// is told so, refused cleanly, and served again once it has rescanned.
///
/// This is the case `CT6_PROVING_STATE.md` §11.9 hands the registrant. The
/// tree's ingest is acknowledged before the ledger's merge commits, so the
/// tree can be on the new chain while the ledger — and a spend selected
/// from it — still names the old one. What has to hold, in order:
///
/// 1. the old pair is reported stale, alone: the pair below the fork, in
///    the same batch, is still held and served;
/// 2. a spend of the old pair is refused as unregistered, which
///    `transfer::support` classifies as reselect — not assembled over
///    another output's leaf, and not a store fault;
/// 3. the rescan's pair registers, and its reconciliation rebuilds exactly
///    the one leaf chunk the reorg replaced. Had the old chain's capture
///    row for that chunk survived the rollback it would be found present
///    and nothing would be rebuilt, so the equality is the witness that
///    nothing was left behind;
/// 4. both outputs then assemble against the new chain's root.
#[tokio::test]
async fn a_view_behind_a_reorg_is_reported_stale_and_recovers_on_the_rescan() {
    use crate::engine::test_support::{seeded_commitment, seeded_output_key, seeded_tx_leaves};

    /// The chain the wallet scanned, and the one that replaced it.
    const BEFORE: u8 = 1;
    const AFTER: u8 = 2;
    /// One full leaf chunk per carrying block.
    const PER_BLOCK: u64 = 38;
    /// Far enough past block 1 that its outputs have drained.
    const TIP: u64 = 14;

    /// Ingest `from..=TIP`. Block 0 is common to both chains; block 1 is
    /// `fork`'s; the rest are empty.
    async fn ingest_chain(handle: &CurveTreeHandle, from: u64, fork: u8) {
        for height in from..=TIP {
            let txs = match height {
                0 => seeded_tx_leaves(BEFORE, 0, PER_BLOCK),
                1 => seeded_tx_leaves(fork, 1, PER_BLOCK),
                _ => seeded_tx_leaves(fork, height, 0),
            };
            handle
                .ingest(test_block_link(BlockHeight::from_raw(height)), txs)
                .await
                .expect("a seeded block ingests");
        }
    }

    /// The input for output `index` of block `height` as `chain` mined it.
    fn input(chain: u8, height: u64, index: u64) -> AssembleInput {
        AssembleInput {
            gindex: shekyl_curve_tree::Gindex::from_raw(height * PER_BLOCK + index),
            output_key: shekyl_curve_tree::OneTimePubkey::from_bytes(seeded_output_key(
                chain, height, index,
            )),
            commitment: shekyl_curve_tree::CommitmentBytes::from_bytes(seeded_commitment(
                chain, height, index,
            )),
        }
    }
    fn pair(input: &AssembleInput) -> crate::engine::ownership::OwnedOutput {
        (input.gindex, input.output_key)
    }
    async fn reference_at_tip(handle: &CurveTreeHandle) -> ReferenceBlock {
        let height = BlockHeight::from_raw(TIP);
        let (root, _) = handle
            .reference_root_and_depth(height)
            .await
            .expect("the tree answers at its tip");
        ReferenceBlock {
            height,
            curve_tree_root: CurveTreeRoot::from_bytes(root),
            block_hash: shekyl_curve_tree::BlockHash::NULL,
        }
    }

    let (_dir, client) = fresh_client();
    let handle = CurveTreeHandle::spawn(client);

    // Below the fork, and the same output on both chains.
    let below = input(BEFORE, 0, 5);
    // One gindex, two outputs.
    let old = input(BEFORE, 1, 2);
    let new = input(AFTER, 1, 2);
    assert_eq!(old.gindex, new.gindex, "the reorg rebinds this gindex");
    assert_ne!(old.output_key, new.output_key);

    ingest_chain(&handle, 0, BEFORE).await;
    let scanned = handle
        .sync_owned(vec![pair(&below), pair(&old)])
        .await
        .expect("sync on a live actor");
    assert_eq!(scanned.after_drain, 2);
    assert_eq!(
        scanned
            .reconciliation
            .expect("both are owed")
            .leaves_rebuilt,
        2 * PER_BLOCK,
        "each output's own leaf chunk"
    );

    // The reorg, as the refresh's ingest applies it: back to the last
    // common block, then the new chain.
    handle
        .rollback_to_fork(BlockHeight::ZERO)
        .await
        .expect("a rollback inside the window");
    ingest_chain(&handle, 1, AFTER).await;

    // 1. The ledger has not merged the new chain yet. It re-offers what it
    //    holds.
    let lagging = handle
        .sync_owned(vec![pair(&below), pair(&old)])
        .await
        .expect("a stale pair does not fail the batch");
    assert_eq!(lagging.stale, vec![old.gindex], "the rebound gindex, alone");
    assert_eq!(
        (
            lagging.already_held,
            lagging.before_drain,
            lagging.after_drain
        ),
        (1, 0, 0),
        "the pair below the fork is untouched by its neighbour's verdict"
    );
    assert_eq!(lagging.reconciliation, None);

    // 2. A spend selected from that ledger.
    let reference = reference_at_tip(&handle).await;
    let err = handle
        .assemble_tx(reference, vec![old])
        .await
        .expect_err("the tree holds another output at that gindex");
    assert!(
        matches!(
            err,
            CurveTreeHandleError::Client(ClientError::OutputNotRegistered { gindex, output_key })
                if gindex == old.gindex && output_key == old.output_key
        ),
        "expected OutputNotRegistered for the stale pair; got {err:?}"
    );

    // 3. The rescan reaches the new chain and offers what is there now.
    let rescanned = handle
        .sync_owned(vec![pair(&below), pair(&new)])
        .await
        .expect("sync on a live actor");
    assert!(rescanned.stale.is_empty());
    assert_eq!((rescanned.already_held, rescanned.after_drain), (1, 1));
    let report = rescanned
        .reconciliation
        .expect("the new output drained before it was offered");
    assert_eq!(report.positions_resolved, 1);
    assert_eq!(
        report.leaves_rebuilt, PER_BLOCK,
        "the replaced leaf chunk is rebuilt from the new chain; no row of the old one answered for it"
    );

    // 4. And both assemble against the new chain's root.
    let paths = handle
        .assemble_tx(reference, vec![below, new])
        .await
        .expect("held outputs assemble from their captures");
    assert_eq!(paths.len(), 2);

    // The old pair stays stale however often it is offered.
    let again = handle
        .sync_owned(vec![pair(&old)])
        .await
        .expect("sync on a live actor");
    assert_eq!(again.stale, vec![old.gindex]);
}
