// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Leg 7 over a [`TestDaemon`]: the real runner, the real chunked pass, and
//! the requests a client makes (`ENGINE_CADENCE_DRIVER.md` §3 leg 7, §7).
//!
//! A pass in flight is a fetch parked by [`TestDaemon::hold_block_fetch_at`],
//! so "during a pass" is a state the test sees begin, never a race it hopes
//! to win.

use std::sync::Arc;
use std::time::Duration;

use shekyl_crypto_pq::account::SEED_BYTES;
use shekyl_scanner::ScannableBlock;
use shekyl_types::{BlockCount, BlockHash, BlockHeight, ChainCount};
use tempfile::TempDir;
use tokio::sync::RwLock;

use super::{ledger_off_the_top, SyncLeg};
use crate::engine::cadence::{CadenceLeg, ObservedTop};
use crate::engine::lifecycle::EngineCreateParams;
use crate::engine::sync::{
    scanned_count, wait_bound, TipPass, TipPosition, TipRefusal, SCAN_CHUNK_BLOCKS,
};
use crate::engine::test_support::{dummy_daemon, make_synthetic_block, test_creds, TestDaemon};
use crate::engine::{Engine, OpenedEngine, SoloSigner};

type Hybrid = Engine<SoloSigner, TestDaemon>;

/// Every wait here ends well inside this, or the test fails rather than
/// hanging the suite.
const WITHIN: Duration = Duration::from_secs(60);

/// Long enough for a request that would end at once to have ended.
const SETTLE: Duration = Duration::from_millis(200);

const DAEMON_SEED: [u8; 32] = [0x5c; 32];

const WALLET_SEED: [u8; SEED_BYTES] = [0x3d; SEED_BYTES];

/// Blocks at heights `0..n`, each on the one below.
fn linear_chain(n: u64) -> Vec<ScannableBlock> {
    let mut chain = Vec::new();
    let mut parent = BlockHash::NULL;
    for height in 0..n {
        let block = make_synthetic_block(height, parent);
        parent = block.block.hash();
        chain.push(block);
    }
    chain
}

/// A wallet over a daemon serving `served`, and the sync leg following it.
struct Rig {
    engine: Arc<RwLock<Hybrid>>,
    daemon: TestDaemon,
    leg: Option<SyncLeg>,
    dir: TempDir,
}

impl Rig {
    async fn new(served: &[ScannableBlock]) -> Self {
        Self::restored_at(served, 0).await
    }

    /// [`Self::new`] for a wallet restored with its birthday at `floor`.
    async fn restored_at(served: &[ScannableBlock], floor: u32) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let creds = test_creds();
        let base = dir.path().join("wallet");
        let mut params = EngineCreateParams::for_test_full(&base, &creds, &WALLET_SEED);
        params.restore_height_hint = floor;
        let daemon = TestDaemon::with_seed_and_chain(DAEMON_SEED, served.to_vec());
        let engine = Engine::<SoloSigner>::create(params, dummy_daemon())
            .expect("create the wallet")
            .replace_daemon(daemon.clone());
        let engine = Arc::new(RwLock::new(engine));
        let port = engine.read().await.scanner.port().clone();
        let leg = SyncLeg::new(Arc::downgrade(&engine), port);
        Self {
            engine,
            daemon,
            leg: Some(leg),
            dir,
        }
    }

    /// The driver's poll found the daemon holding `count` blocks, its tip
    /// the last of them.
    async fn advance(&mut self, count: u64) {
        let tip = count.checked_sub(1).expect("the daemon holds a block");
        self.leg
            .as_mut()
            .expect("the leg runs")
            .fire(crate::engine::test_support::chain_with_tip(tip))
            .await;
    }

    /// The driver's poll found a synchronized daemon at `top` without its
    /// count rising.
    async fn follow_top(&mut self, top: ObservedTop) {
        self.leg
            .as_mut()
            .expect("the leg runs")
            .follow_top(top)
            .expect("the sync leg follows the top")
            .await;
    }

    /// Wait until no pass holds the scan slot.
    async fn idle(&self) {
        tokio::time::sleep(SETTLE).await;
        within("the pass", async {
            while self.engine.read().await.scanner.is_claimed() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
    }

    async fn wallet_count(&self) -> u64 {
        let synced = self
            .engine
            .read()
            .await
            .synced_height()
            .await
            .expect("the ledger owner runs while the wallet is open");
        scanned_count(synced).to_raw()
    }

    /// Stop the leg as a close does: its pass cancelled, the runner gone.
    async fn stop_leg(&mut self) {
        let leg = self.leg.take().expect("the leg runs");
        Box::new(leg).teardown().await;
    }
}

async fn within<T>(what: &str, wait: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(WITHIN, wait)
        .await
        .unwrap_or_else(|_| panic!("{what} did not end within {WITHIN:?}"))
}

/// A wallet restored with its birthday at the daemon's tip owns nothing
/// below it, so it is at the tip the moment it opens: it answers at once,
/// before any pass has run, not refused as a whole chain behind. Red edit:
/// count only the scanned blocks in `wallet_position`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wallet_restored_at_the_tip_answers_before_any_pass() {
    const COUNT: u32 = 15;
    let rig = Rig::restored_at(&linear_chain(COUNT.into()), COUNT).await;
    assert_eq!(rig.wallet_count().await, 0, "nothing is scanned yet");

    let gate = within("the gate", Engine::answer_at_tip(&rig.engine)).await;
    assert!(gate.is_ok(), "{gate:?}");
    assert_eq!(rig.wallet_count().await, 0, "the gate waited on no pass");
}

/// The gate takes its tip only from a daemon that says it is synchronized
/// (WSS-Q14): a syncing daemon's height is not a tip, so every chain-state
/// call and every refresh refuses as syncing, whatever height it reports.
/// Red edit: take the tip from the daemon's raw reported height.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_syncing_daemon_refuses_every_chain_state_call_as_syncing() {
    let rig = Rig::new(&linear_chain(6)).await;
    rig.daemon.set_daemon_syncing(true);

    let gate = within("the gate", Engine::answer_at_tip(&rig.engine)).await;
    assert!(matches!(gate, Err(TipRefusal::NodeSyncing)), "{gate:?}");
    let refresh = within("the refresh", Engine::refresh_to_tip(&rig.engine)).await;
    assert!(
        matches!(refresh, Err(TipRefusal::NodeSyncing)),
        "{refresh:?}"
    );
    assert_eq!(rig.wallet_count().await, 0, "nothing was scanned");
}

/// Poll [`Engine::tip_position`] until `until` holds of it.
async fn position_until(
    rig: &Rig,
    what: &str,
    until: impl Fn(&TipPosition) -> bool,
) -> TipPosition {
    within(what, async {
        loop {
            let position = Engine::tip_position(&rig.engine)
                .await
                .expect("the daemon names its tip");
            if until(&position) {
                return position;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
}

/// A leg whose passes fail says so to a read that does not wait: the
/// status a GUI polls carries the newest pass's failure while no pass
/// runs, and nothing while one does, so a wallet that is not gaining is
/// told apart from one catching up. A refresh, which waits on the leg,
/// answers the failure itself. Red edit: report the failure whether or not
/// a pass is running.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failing_leg_shows_in_the_status_read_until_a_pass_runs() {
    const COUNT: u64 = 20;
    let mut rig = Rig::new(&linear_chain(COUNT)).await;
    rig.daemon.set_block_returns_malformed(5);
    rig.advance(COUNT).await;

    let failed = position_until(&rig, "the failed pass", |p| p.leg_failure.is_some()).await;
    assert_eq!(failed.node_height, ChainCount::from_raw(COUNT));
    assert!(failed.blocks_behind > wait_bound(), "{failed:?}");
    let refresh = within("the refresh", Engine::refresh_to_tip(&rig.engine)).await;
    assert!(matches!(refresh, Err(TipRefusal::Pass(_))), "{refresh:?}");

    let hold = rig.daemon.hold_block_fetch_at(2);
    rig.advance(COUNT).await;
    within("the next pass reaching the hold", hold.reached()).await;
    let running = Engine::tip_position(&rig.engine)
        .await
        .expect("the daemon names its tip");
    assert!(
        running.leg_failure.is_none(),
        "a pass is running, so the leg is not failing yet: {running:?}"
    );

    hold.release();
    position_until(&rig, "the next pass failing", |p| p.leg_failure.is_some()).await;
    rig.stop_leg().await;
}

/// Past the bound with the leg failing, a chain-state call answers the
/// leg's own failure: "behind" would promise that waiting helps, and a
/// daemon that serves a block the scan refuses on every pass never lets the
/// wallet gain. The answer is the same while a retry runs, so a caller
/// never sees the failure and "behind" take turns. Red edits: answer
/// `Behind` whatever the leg's state; drop a fault with `pass_in_flight` in
/// the gate, which hides the failure while a retry runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failing_leg_past_the_bound_answers_its_failure_through_a_retry() {
    const COUNT: u64 = 20;
    let mut rig = Rig::new(&linear_chain(COUNT)).await;
    rig.daemon.set_block_returns_malformed(5);
    rig.advance(COUNT).await;
    let failed = position_until(&rig, "the failed pass", |p| p.leg_failure.is_some()).await;
    let failure = failed.leg_failure.expect("the failure").to_string();

    let answered = |what: &str, gate: Result<TipPass, TipRefusal>| match gate {
        Err(TipRefusal::Pass(error)) => assert_eq!(error.to_string(), failure, "{what}"),
        other => panic!("{what}: the gate answers the leg's failure: {other:?}"),
    };
    answered(
        "after the failed pass",
        within("the gate", Engine::answer_at_tip(&rig.engine)).await,
    );

    let hold = rig.daemon.hold_block_fetch_at(2);
    rig.advance(COUNT).await;
    within("the retry reaching the hold", hold.reached()).await;
    answered(
        "while the retry runs",
        within("the gate", Engine::answer_at_tip(&rig.engine)).await,
    );

    hold.release();
    position_until(&rig, "the retry failing", |p| p.leg_failure.is_some()).await;
    answered(
        "after the retry",
        within("the gate", Engine::answer_at_tip(&rig.engine)).await,
    );
    rig.stop_leg().await;
}

/// A leg that failed and is now gaining is behind, not failing. A long
/// catch-up is one pass of many chunks, so a daemon that failed one pass
/// and came back would otherwise have every call answer the old failure
/// until the whole catch-up ended, hours later. The first chunk the next
/// pass merges ends the failure. The bad block is served until it is
/// healed, because a pass retries one bad answer itself. Red edit: drop
/// `chunk_merged`, so only a whole pass's success does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leg_that_merges_a_chunk_after_a_failure_is_behind_again() {
    let chunk = SCAN_CHUNK_BLOCKS.to_raw();
    let count = 2 * chunk + 20;
    let mut rig = Rig::new(&linear_chain(count)).await;
    rig.daemon.set_block_returns_malformed(5);
    rig.advance(count).await;
    position_until(&rig, "the failed pass", |p| p.leg_failure.is_some()).await;
    rig.daemon.heal_block(5);

    let hold = rig.daemon.hold_block_fetch_at(chunk + chunk / 2);
    rig.advance(count).await;
    within("the next pass reaching its second chunk", hold.reached()).await;
    let gate = within("the gate", Engine::answer_at_tip(&rig.engine)).await;
    assert!(matches!(gate, Err(TipRefusal::Behind { .. })), "{gate:?}");

    hold.release();
    rig.stop_leg().await;
}

/// The bound, at both edges: four blocks behind, the call waits on the leg,
/// catches up and answers; five behind, it refuses with the wallet's count,
/// the daemon's and the gap. Literal counts, so an off-by-one on either
/// side of the comparison turns this red. Red edit: hard-code the bound off
/// by one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_bound_waits_at_four_behind_and_refuses_at_five() {
    assert_eq!(
        wait_bound(),
        BlockCount::from_raw(4),
        "the counts below are the bound's today; re-derive them with it"
    );
    let chain = linear_chain(15);
    let mut rig = Rig::new(&chain[..6]).await;
    rig.advance(6).await;
    within("the first catch-up", Engine::refresh_to_tip(&rig.engine))
        .await
        .expect("the wallet reaches the daemon's tip");
    assert_eq!(rig.wallet_count().await, 6);

    for block in &chain[6..10] {
        rig.daemon.push_block(block.clone());
    }
    let _pass = within("the gate at the bound", Engine::answer_at_tip(&rig.engine))
        .await
        .expect("four behind: the call catches up and answers");
    assert_eq!(
        rig.wallet_count().await,
        10,
        "the call answered from the caught-up height"
    );

    for block in &chain[10..15] {
        rig.daemon.push_block(block.clone());
    }
    let refused = within(
        "the gate past the bound",
        Engine::answer_at_tip(&rig.engine),
    )
    .await;
    match refused {
        Err(TipRefusal::Behind {
            wallet_height,
            node_height,
            blocks_behind,
        }) => {
            assert_eq!(wallet_height, ChainCount::from_raw(10));
            assert_eq!(node_height, ChainCount::from_raw(15));
            assert_eq!(blocks_behind, BlockCount::from_raw(5));
        }
        other => panic!("five behind must refuse as behind: {other:?}"),
    }
    rig.stop_leg().await;
}

/// One scanner: a client's refresh while the leg's pass is in flight is a
/// request to the leg, and returns at the daemon's tip once the pass gets
/// there. It never meets a second scanner's refusal (the slot the pass
/// holds). Red edit: restore a second refresher (the client's refresh
/// claims the slot itself).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refresh_during_a_pass_returns_at_the_tip() {
    let mut rig = Rig::new(&linear_chain(20)).await;
    let hold = rig.daemon.hold_block_fetch_at(10);
    rig.advance(20).await;
    within("the pass reaching the hold", hold.reached()).await;
    assert!(
        rig.engine.read().await.scanner.is_claimed(),
        "the leg's pass is in flight"
    );

    let client = tokio::spawn({
        let engine = Arc::clone(&rig.engine);
        async move { Engine::refresh_to_tip(&engine).await }
    });
    tokio::time::sleep(SETTLE).await;
    assert!(
        !client.is_finished(),
        "the refresh waits on the leg's pass, not on a scan of its own"
    );

    hold.release();
    // The request came after the pass took its work, so the pass after it
    // answers it; that pass finds the wallet at the tip and scans nothing.
    // What the client is promised is the tip as of its request, and a
    // summary of both passes it waited through.
    let summary = within("the refresh", client)
        .await
        .expect("the client task")
        .expect("the refresh returns at the tip");
    assert_eq!(summary.blocks_processed, 20, "{summary:?}");
    assert_eq!(rig.wallet_count().await, 20);
    rig.stop_leg().await;
}

/// The progress read never waits on the leg: while a pass is in flight the
/// engine still lends the read `get_height` takes, and the wallet's count
/// and the daemon's height both answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_progress_read_answers_during_a_pass() {
    let mut rig = Rig::new(&linear_chain(20)).await;
    let hold = rig.daemon.hold_block_fetch_at(10);
    rig.advance(20).await;
    within("the pass reaching the hold", hold.reached()).await;

    let read = tokio::time::timeout(Duration::from_secs(5), async {
        let engine = rig.engine.read().await;
        let wallet = scanned_count(engine.synced_height().await.expect("the owner runs"));
        let daemon = shekyl_rpc_client::Rpc::get_height(&engine.daemon).await;
        (wallet, daemon)
    })
    .await
    .expect("the progress read does not wait on the pass");
    assert!(read.0 < ChainCount::from_raw(20), "the pass has not ended");
    assert_eq!(read.1.expect("the daemon's height").to_raw(), 20);

    hold.release();
    rig.stop_leg().await;
}

/// A close during a long catch-up keeps every chunk the pass finished: each
/// chunk is merged and saved before the next is fetched, so a wallet ended
/// mid-pass, with nothing saved at its end, reopens at least one chunk in.
/// Red edit: drop the save after each chunk.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_close_mid_pass_keeps_every_finished_chunk() {
    let chunk = SCAN_CHUNK_BLOCKS.to_raw();
    let held_at = chunk + chunk / 2;
    let mut rig = Rig::new(&linear_chain(2 * chunk + 20)).await;
    let hold = rig.daemon.hold_block_fetch_at(held_at);
    rig.advance(2 * chunk + 20).await;
    within("the pass reaching the second chunk", hold.reached()).await;

    // The close's first step: the leg stops, cancelling the pass. The
    // parked fetch is let go so the cancelled pass can wind down.
    let stopping = tokio::spawn(async move {
        rig.stop_leg().await;
        rig
    });
    tokio::time::sleep(SETTLE).await;
    hold.release();
    let rig = within("the leg stopping", stopping)
        .await
        .expect("the stop");

    // End the wallet with nothing saved at its end, as a kill after the
    // chunk's save does, and open it again from its file.
    let Rig { engine, dir, .. } = rig;
    let engine = Arc::try_unwrap(engine)
        .unwrap_or_else(|_| panic!("the stopped leg holds no engine"))
        .into_inner();
    let network = engine.network();
    engine.release().await;
    let opened = Engine::<SoloSigner>::open_full(
        &dir.path().join("wallet"),
        &test_creds(),
        network,
        dummy_daemon(),
        shekyl_engine_file::SafetyOverrides::none(),
    )
    .expect("the wallet reopens");
    let reopened = match opened {
        OpenedEngine::Loaded(engine) => engine,
        OpenedEngine::Restored { wallet, .. } => wallet,
    };
    let kept = scanned_count(reopened.synced_height().await.expect("the owner runs")).to_raw();
    assert!(
        kept >= chunk,
        "the first chunk was saved before the second was fetched: kept {kept} of {chunk}"
    );
    assert!(
        kept <= held_at,
        "nothing past the parked fetch was scanned: kept {kept}"
    );
    reopened.release().await;
}

/// A rescan asked for during a long catch-up does not wait for its end: the
/// pass stops before its next chunk, and the rescan resets and scans. Held
/// in the third chunk, the only scan that can get there is the rescan's
/// own, so the request is no longer waiting. Red edit: never read
/// `rescan_asked` between chunks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rescan_during_a_pass_runs_before_its_next_chunk() {
    let chunk = SCAN_CHUNK_BLOCKS.to_raw();
    let count = 3 * chunk;
    let mut rig = Rig::new(&linear_chain(count)).await;
    let port = rig.engine.read().await.scanner.port().clone();
    let first = rig.daemon.hold_block_fetch_at(chunk / 2);
    rig.advance(count).await;
    within("the pass reaching its first chunk", first.reached()).await;

    let rescan = tokio::spawn({
        let engine = Arc::clone(&rig.engine);
        async move { Engine::rescan_from_floor(&engine).await }
    });
    within("the rescan being asked for", async {
        while !port.rescan_asked() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;

    let third = rig.daemon.hold_block_fetch_at(2 * chunk + chunk / 2);
    first.release();
    within("a scan reaching the third chunk", third.reached()).await;
    assert!(
        !port.rescan_asked(),
        "the pass ran on into its third chunk with a rescan waiting"
    );

    third.release();
    let summary = within("the rescan", rescan)
        .await
        .expect("the rescan task")
        .expect("the rescan ends at the tip");
    assert_eq!(
        summary.blocks_processed, count,
        "the rescan reports its own scan: {summary:?}"
    );
    assert_eq!(rig.wallet_count().await, count);
    rig.stop_leg().await;
}

/// A call that passed the gate and then met a rescan's reset does not
/// answer from the emptied ledger: checked again where it reads, the pass
/// refuses as behind until the rescan is back at the tip it passed at. A
/// pass with no reset since holds. Red edit: answer `Ok` in `TipPass::check`
/// whatever the resets.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rescan_after_the_gate_refuses_the_read_until_it_is_back_at_the_tip() {
    const COUNT: u64 = 20;
    let mut rig = Rig::new(&linear_chain(COUNT)).await;
    rig.advance(COUNT).await;
    within("the wallet reaching the tip", async {
        while rig.wallet_count().await < COUNT {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let pass = within("the gate", Engine::answer_at_tip(&rig.engine))
        .await
        .expect("at the tip, the gate passes");
    assert!(
        pass.check(&*rig.engine.read().await).await.is_ok(),
        "no reset since the gate"
    );

    // Held, so the leg cannot scan back to the tip before the read below:
    // there the pass answers, and rightly.
    let scan_back = rig.daemon.hold_block_fetch_at(COUNT / 2);
    Engine::reset_for_rescan(&rig.engine)
        .await
        .expect("the reset");
    rig.advance(COUNT).await;
    within("the scan back being under way", scan_back.reached()).await;
    match pass.check(&*rig.engine.read().await).await {
        Err(TipRefusal::Behind {
            wallet_height,
            node_height,
            ..
        }) => {
            assert_eq!(
                wallet_height,
                ChainCount::from_raw(0),
                "the reset emptied it"
            );
            assert_eq!(node_height, pass.tip(), "behind the tip the gate passed at");
        }
        other => panic!("a reset after the gate refuses the read: {other:?}"),
    }

    scan_back.release();
    within("the scan back to the tip", async {
        while rig.wallet_count().await < COUNT {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        pass.check(&*rig.engine.read().await).await.is_ok(),
        "back at the tip the gate passed at"
    );
    rig.stop_leg().await;
}

/// Blocks at heights `fork..len` on a branch that leaves `base` at `fork`:
/// each differs from `base`'s block at its height.
fn branch(base: &[ScannableBlock], fork: u64, len: u64) -> Vec<ScannableBlock> {
    let kept = usize::try_from(fork).expect("test height fits in usize");
    let mut parent = base[..kept]
        .last()
        .map_or(BlockHash::NULL, |b| b.block.hash());
    let mut blocks = Vec::new();
    for height in fork..len {
        let mut block = make_synthetic_block(height, parent);
        block.block.header.nonce = 1;
        parent = block.block.hash();
        blocks.push(block);
    }
    blocks
}

impl Rig {
    /// The hash the ledger holds at `height`.
    async fn ledger_hash_at(&self, height: u64) -> Option<BlockHash> {
        let snapshot = self.engine.read().await.ledger.snapshot_now();
        snapshot.block_hash_at(BlockHeight::from_raw(height))
    }

    /// Fire at `count` and wait until the wallet holds `want` at `height`.
    async fn follow_until_hash(&mut self, count: u64, height: u64, want: Option<BlockHash>) {
        self.advance(count).await;
        within("the ledger to follow the daemon", async {
            while self.ledger_hash_at(height).await != want {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
    }
}

/// A daemon whose top block is replaced while its count stays the same is
/// on another chain, and the ledger follows it (rule 48: a view whose stamp
/// no longer matches the chain rewinds). Fork choice is by cumulative
/// work, so this happens on a live network. The ledger keeps nothing above
/// the scan to read a parent from, so only its stamp shows the move. The
/// curve tree follows too. Red edit: return the empty result in the
/// producer without checking the top (`fork_under_the_daemon_top`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_top_replaced_at_the_same_count_moves_the_ledger_to_it() {
    const COUNT: u64 = 12;
    let served = linear_chain(COUNT);
    let mut rig = Rig::new(&served).await;
    let first_top = served.last().map(|b| b.block.hash());
    rig.follow_until_hash(COUNT, COUNT - 1, first_top).await;

    let heavier = branch(&served, COUNT - 1, COUNT);
    let new_top = heavier.last().map(|b| b.block.hash());
    assert_ne!(new_top, first_top, "the branch's top is another block");
    rig.daemon.replace_chain_from(COUNT - 1, heavier);

    rig.follow_until_hash(COUNT, COUNT - 1, new_top).await;
    assert_eq!(rig.wallet_count().await, COUNT);
    assert_eq!(
        rig.ledger_hash_at(COUNT - 2).await,
        Some(
            served[usize::try_from(COUNT - 2).expect("fits")]
                .block
                .hash()
        ),
        "the block below the fork stays"
    );
    let tree = rig.engine.read().await.curve_tree.clone();
    assert_eq!(
        tree.block_hash_at(BlockHeight::from_raw(COUNT - 1))
            .await
            .expect("the tree holds the top"),
        new_top.expect("a top"),
        "the curve tree holds the new top, not the replaced one"
    );
    rig.stop_leg().await;
}

/// A synchronized daemon shorter than the ledger no longer serves the
/// ledger's top blocks, and the ledger drops them: a heavier branch with
/// fewer blocks, or an operator's `pop_blocks` on a node that syncs from no
/// peer. The blocks the
/// daemon still serves are kept, and the curve tree drops the same blocks.
/// Red edits: return the empty result in the producer without checking the
/// top; skip the tree's rollback on a rewind that scanned nothing
/// (`curve_tree_ingest_scan_result`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_daemon_shorter_than_the_ledger_takes_the_ledger_back_to_it() {
    const COUNT: u64 = 12;
    const SHORTER: u64 = 9;
    let served = linear_chain(COUNT);
    let mut rig = Rig::new(&served).await;
    let first_top = served.last().map(|b| b.block.hash());
    rig.follow_until_hash(COUNT, COUNT - 1, first_top).await;

    rig.daemon.replace_chain_from(SHORTER, Vec::new());
    rig.follow_until_hash(SHORTER, COUNT - 1, None).await;
    assert_eq!(rig.wallet_count().await, SHORTER);
    assert_eq!(
        rig.ledger_hash_at(SHORTER - 1).await,
        Some(
            served[usize::try_from(SHORTER - 1).expect("fits")]
                .block
                .hash()
        ),
        "the daemon's own top stays"
    );
    let tree = rig.engine.read().await.curve_tree.clone();
    assert_eq!(
        tree.ingested_tip_height().await.expect("the tree answers"),
        Some(BlockHeight::from_raw(SHORTER - 1)),
        "the curve tree drops the blocks the daemon no longer serves"
    );
    rig.stop_leg().await;
}

/// A block that arrives after a shrink is scanned at that count. The
/// wallet does not wait until the chain has grown back past the count it
/// rewound from. The driver is what fires this leg at the new count: a
/// shorter synchronized poll replaces the accepted length
/// (`a_block_below_the_old_peak_is_an_advance_after_a_shrink`). Red edit:
/// return `None` from `fork_under_the_daemon_top`. The wallet keeps the
/// old top, and the new block's height still holds it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_block_after_a_shrink_is_scanned_before_the_old_peak_returns() {
    const PEAK: u64 = 12;
    const SHORTER: u64 = 9;
    const NEXT: u64 = SHORTER + 1;
    let served = linear_chain(PEAK);
    let mut rig = Rig::new(&served).await;
    let old_top = served.last().map(|block| block.block.hash());
    rig.follow_until_hash(PEAK, PEAK - 1, old_top).await;

    let kept = usize::try_from(SHORTER - 1).expect("fits");
    rig.daemon.replace_chain_from(SHORTER, Vec::new());
    rig.follow_top(ObservedTop {
        count: shekyl_types::ChainCount::from_raw(SHORTER),
        top_hash: served[kept].block.hash(),
    })
    .await;
    within("the ledger to drop the popped blocks", async {
        while rig.wallet_count().await != SHORTER {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;

    let grown = make_synthetic_block(SHORTER, served[kept].block.hash());
    let grown_hash = grown.block.hash();
    rig.daemon.replace_chain_from(SHORTER, vec![grown]);
    rig.advance(NEXT).await;
    within("the ledger to take the block after the shrink", async {
        while rig.ledger_hash_at(SHORTER).await != Some(grown_hash) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert_eq!(rig.wallet_count().await, NEXT);
    assert_eq!(
        rig.ledger_hash_at(PEAK - 1).await,
        None,
        "the block the shrink dropped stays dropped"
    );
    rig.stop_leg().await;
}

/// A daemon that is still syncing sits below the wallet for a reason that
/// is not a fork, so the ledger keeps what it holds: a restarted daemon
/// does not take the wallet back block by block as it catches up. Red
/// edit: read the daemon's top without the synchronized check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_syncing_daemon_below_the_ledger_does_not_take_it_back() {
    const COUNT: u64 = 12;
    const SHORTER: u64 = 9;
    let served = linear_chain(COUNT);
    let mut rig = Rig::new(&served).await;
    let first_top = served.last().map(|b| b.block.hash());
    rig.follow_until_hash(COUNT, COUNT - 1, first_top).await;

    rig.daemon.set_daemon_syncing(true);
    rig.daemon.replace_chain_from(SHORTER, Vec::new());
    rig.advance(SHORTER).await;
    tokio::time::sleep(SETTLE).await;
    within("the pass", async {
        while rig.engine.read().await.scanner.is_claimed() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert_eq!(rig.wallet_count().await, COUNT, "nothing was dropped");
    assert_eq!(rig.ledger_hash_at(COUNT - 1).await, first_top);
    rig.stop_leg().await;
}

/// The leg asks for a pass only while the ledger is off a synchronized
/// daemon's top: ahead of it, or on another block at its count. A ledger on
/// the top costs the poll nothing past the in-memory read; one behind it is
/// the advance's to scan. Red edit: answer `true` for every stamp.
#[test]
fn the_ledger_is_off_the_top_only_ahead_of_it_or_on_another_block_at_its_count() {
    let a = BlockHash::from_bytes([0x01; 32]);
    let b = BlockHash::from_bytes([0x02; 32]);
    let top = |count| ObservedTop {
        count: shekyl_types::ChainCount::from_raw(count),
        top_hash: a,
    };
    let stamp = |count, hash| Some((ChainCount::from_raw(count), hash));
    assert!(
        !ledger_off_the_top(stamp(10, Some(a)), top(10)),
        "on the top"
    );
    assert!(
        ledger_off_the_top(stamp(10, Some(b)), top(10)),
        "another block at the daemon's count"
    );
    assert!(
        ledger_off_the_top(stamp(10, None), top(10)),
        "no hash recorded at the ledger's own tip"
    );
    assert!(ledger_off_the_top(stamp(11, Some(a)), top(10)), "ahead");
    assert!(
        !ledger_off_the_top(stamp(9, Some(b)), top(10)),
        "behind: the advance scans it"
    );
    assert!(!ledger_off_the_top(None, top(10)), "nothing scanned");
    assert!(
        !ledger_off_the_top(stamp(3, Some(a)), top(0)),
        "a daemon with no blocks"
    );
}

/// A top check the pass declined is asked again at the next poll. The
/// daemon replaced its top at the same count, and the pass read it while
/// the daemon said it was not synchronized, so the ledger kept its top.
/// The next poll hands the leg the same top, and the ledger follows it once
/// the daemon is synchronized. Red edit: in `SyncLeg::follow_top`, hand a
/// top over only when it differs from the last one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_declined_top_check_is_asked_again_at_the_next_poll() {
    const COUNT: u64 = 12;
    let served = linear_chain(COUNT);
    let mut rig = Rig::new(&served).await;
    let first_top = served.last().map(|b| b.block.hash());
    rig.follow_until_hash(COUNT, COUNT - 1, first_top).await;

    let heavier = branch(&served, COUNT - 1, COUNT);
    let new_top = heavier.last().map(|b| b.block.hash()).expect("a top");
    rig.daemon.replace_chain_from(COUNT - 1, heavier);
    rig.daemon.set_daemon_syncing(true);
    let top = ObservedTop {
        count: shekyl_types::ChainCount::from_raw(COUNT),
        top_hash: new_top,
    };
    rig.follow_top(top).await;
    rig.idle().await;
    assert_eq!(
        rig.ledger_hash_at(COUNT - 1).await,
        first_top,
        "a daemon that is not synchronized takes nothing back"
    );

    rig.daemon.set_daemon_syncing(false);
    rig.follow_top(top).await;
    within("the ledger to follow the daemon", async {
        while rig.ledger_hash_at(COUNT - 1).await != Some(new_top) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    rig.stop_leg().await;
}
