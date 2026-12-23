// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! No method holds the thread the others share while it waits on another
//! owner (shekyl-dev #41).
//!
//! The RPC's runtime has one blocking thread (`run::daemon_rpc_budget`).
//! Each test runs on a runtime of that budget, holds one owner's answer —
//! the pool's read, the miner's stop, `pow`'s permit — while a call waits
//! on it, and asks `chain_height`, whose store read runs on that blocking
//! thread. It is answered while the held call still waits. A call that
//! waited on the blocking thread would hold `chain_height` behind it until
//! the owner let go.

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use shekyl_rpc_types::errors::Diagnostic;
use shekyl_types::{BlockHash, BlockHeight, KeyImage, PCanonicalId, TxHash};
use tokio::sync::Semaphore;

use super::{call, send, HOST};
use crate::chain_facts::{
    BlockAt, BlockHashAt, BlockHeaderAt, BlockLookup, ChainFacts, ChainTip, DaemonIdentity,
    FactsFault, FeeEstimate,
};
use crate::handles::{Handles, MiningFacts, PoolEntryFacts, PoolFacts};
use crate::info_facts::{
    InfoChainFacts, InfoFacts, InfoStatusFacts, PeerFacts, PoolCounts, PoolScope, SessionCounts,
};
use crate::mining_facts::{MiningState, Pending, PostedTemplate};
use crate::read_facts::{
    AltChainFacts, BlocksAt, ChainReadFacts, ClaimSource, CoinbaseRange, CurveTreeFacts, PowAnswer,
    PowSeed, ShardCoverage, SpentAt, TransactionsAt,
};
use crate::server::AppState;
use crate::store_facts::PoolBody;
use crate::sync_facts::{SyncViewFacts, SyncViewRead};

/// How long `chain_height` has to answer while another call waits. Its
/// read is one store read; on a free thread it answers in milliseconds.
const ANSWERED: Duration = Duration::from_secs(5);

/// How long a held owner holds before it lets go on its own, so a test
/// that fails ends instead of hanging. Longer than [`ANSWERED`].
const HELD: Duration = Duration::from_secs(30);

/// The runtime the RPC server runs on: its workers and its one blocking
/// thread.
fn the_rpc_runtime() -> tokio::runtime::Runtime {
    let budget = crate::run::daemon_rpc_budget();
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(budget.workers.get())
        .max_blocking_threads(budget.blocking.get())
        .enable_all()
        .build()
        .expect("a runtime")
}

/// The test's state, its handles as `edit` makes them.
fn state_with_handles(edit: impl FnOnce(&mut Handles)) -> Arc<AppState> {
    let mut state = Arc::into_inner(super::state()).expect("the state's one owner");
    edit(&mut state.handles);
    Arc::new(state)
}

/// Wait until `count` reaches `want`: the held calls have reached their
/// owner.
async fn reached(count: &AtomicUsize, want: usize) {
    tokio::time::timeout(ANSWERED, async {
        while count.load(Ordering::SeqCst) < want {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "{} calls reached the owner, not {want}",
            count.load(Ordering::SeqCst)
        )
    });
}

/// `chain_height` is answered, result or refusal, within [`ANSWERED`].
async fn chain_height_answers(state: &Arc<AppState>) {
    let reply: Value = tokio::time::timeout(
        ANSWERED,
        send(state, HOST, &call("chain_height", json!({}))),
    )
    .await
    .expect("chain_height is answered while the other call waits");
    assert!(
        reply.get("result").is_some() || reply.get("error").is_some(),
        "{reply}"
    );
}

/// A pool whose owner does not answer until the test lets it.
struct HeldPool {
    asked: AtomicUsize,
    release: Semaphore,
}

impl HeldPool {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            asked: AtomicUsize::new(0),
            release: Semaphore::new(0),
        })
    }

    /// Wait, as the pool's owner does when it is slow to answer, until the
    /// test lets go or [`HELD`] passes.
    async fn hold(&self) {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let _released = tokio::time::timeout(HELD, self.release.acquire()).await;
    }

    fn let_go(&self) {
        self.release.add_permits(Semaphore::MAX_PERMITS);
    }
}

impl PoolFacts for HeldPool {
    fn entries(&self, _scope: PoolScope) -> Pending<'_, Vec<PoolEntryFacts>> {
        Box::pin(async {
            self.hold().await;
            Ok(Vec::new())
        })
    }

    fn counts(&self, _scope: PoolScope) -> Pending<'_, PoolCounts> {
        Box::pin(async {
            self.hold().await;
            Err(FactsFault::NotReady)
        })
    }

    fn spends(&self, key_images: Vec<KeyImage>) -> Pending<'_, Vec<bool>> {
        Box::pin(async move {
            self.hold().await;
            Ok(vec![false; key_images.len()])
        })
    }

    fn bodies(&self, ids: Vec<TxHash>, _scope: PoolScope) -> Pending<'_, Vec<Option<PoolBody>>> {
        Box::pin(async move {
            self.hold().await;
            Ok(vec![None; ids.len()])
        })
    }

    fn flush(&self, _ids: Vec<TxHash>) -> Pending<'_, Vec<TxHash>> {
        Box::pin(async {
            self.hold().await;
            Ok(Vec::new())
        })
    }

    fn relay(&self, _ids: Vec<TxHash>) -> Pending<'_, Vec<TxHash>> {
        Box::pin(async {
            self.hold().await;
            Ok(Vec::new())
        })
    }
}

/// **A pool slow to answer holds up only the calls that read it.** While
/// `txpool_list` and `chain_spent` wait on the pool's owner, `chain_height`
/// is answered. Red edit: run `txpool_list` inside `blocking`, waiting on
/// the pool there (`Handle::block_on`), as every pool read did when the
/// owner's answer was a thread's receiver.
#[test]
fn a_pool_slow_to_answer_holds_up_only_the_calls_that_read_it() {
    the_rpc_runtime().block_on(async {
        let pool = HeldPool::new();
        let state = state_with_handles(|handles| handles.pool = Arc::clone(&pool) as _);
        let listing = tokio::spawn({
            let state = Arc::clone(&state);
            async move { send(&state, HOST, &call("txpool_list", json!({}))).await }
        });
        let spent = tokio::spawn({
            let state = Arc::clone(&state);
            let image = hex::encode([7_u8; 32]);
            async move {
                send(
                    &state,
                    HOST,
                    &call("chain_spent", json!({ "key_image": [image] })),
                )
                .await
            }
        });
        reached(&pool.asked, 2).await;
        chain_height_answers(&state).await;
        pool.let_go();
        let listing = listing.await.expect("the listing's task");
        assert!(listing.get("result").is_some(), "{listing}");
        spent.await.expect("chain_spent's task");
    });
}

/// A miner whose stop does not return until the test lets it: workers
/// mid-hash on the floor device.
struct HeldStop {
    stops: AtomicUsize,
    go: Mutex<mpsc::Receiver<()>>,
}

impl MiningFacts for HeldStop {
    fn running(&self) -> Result<bool, FactsFault> {
        Ok(true)
    }

    fn template(&self) -> Result<Result<PostedTemplate, Diagnostic>, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn start(&self, _threads: Option<NonZeroUsize>) -> Result<Result<(), Diagnostic>, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn start_until(&self, _height: BlockHeight) -> Result<Result<(), Diagnostic>, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn stop(&self) -> Result<bool, FactsFault> {
        self.stops.fetch_add(1, Ordering::SeqCst);
        // A send and a dropped sender both let it go.
        let _released = self.go.lock().expect("not poisoned").recv_timeout(HELD);
        Ok(true)
    }

    fn found_answered(&self) -> Result<(), FactsFault> {
        Ok(())
    }

    fn status(&self) -> Result<MiningState, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn refusal(&self) -> Result<Option<Diagnostic>, FactsFault> {
        Ok(None)
    }

    fn withdrawn(&self) -> Pending<'_, Diagnostic> {
        Box::pin(std::future::pending())
    }
}

/// **A miner slow to stop holds up only the miner's calls.** While
/// `mine_stop` waits for the workers to join, `chain_height` is answered.
/// Red edit: run `on_the_mining_lane`'s job with `spawn_blocking`, as the
/// miner's calls ran before the lanes.
#[test]
fn a_miner_slow_to_stop_holds_up_only_the_miners_calls() {
    the_rpc_runtime().block_on(async {
        let (release, go) = mpsc::channel();
        let miner = Arc::new(HeldStop {
            stops: AtomicUsize::new(0),
            go: Mutex::new(go),
        });
        let state = state_with_handles(|handles| handles.mining = Arc::clone(&miner) as _);
        let stopping = tokio::spawn({
            let state = Arc::clone(&state);
            async move { send(&state, HOST, &call("mine_stop", json!({}))).await }
        });
        reached(&miner.stops, 1).await;
        chain_height_answers(&state).await;
        release.send(()).expect("the stop waits");
        let stopped = stopping.await.expect("mine_stop's task");
        assert!(stopped.get("result").is_some(), "{stopped}");
    });
}

/// A chain whose `pow` waits for its permit until the test lets it go; its
/// every other read is not ready.
struct HeldPow {
    hashes: AtomicUsize,
    go: Mutex<mpsc::Receiver<()>>,
}

impl ChainFacts for HeldPow {
    fn chain_tip(&self) -> Result<ChainTip, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn identity(&self) -> Result<DaemonIdentity, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn block_hash_at(&self, _height: BlockHeight) -> Result<BlockHashAt, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn block_header_at(
        &self,
        _at: BlockLookup,
        _fill_pow_hash: bool,
    ) -> Result<BlockHeaderAt, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn fee_estimate(&self) -> Result<FeeEstimate, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn block_at(&self, _at: BlockLookup, _fill_pow_hash: bool) -> Result<BlockAt, FactsFault> {
        Err(FactsFault::NotReady)
    }
}

impl SyncViewRead for HeldPow {
    fn sync_view(&self) -> Result<SyncViewFacts, FactsFault> {
        Err(FactsFault::NotReady)
    }
}

impl InfoFacts for HeldPow {
    fn chain(&self) -> Result<InfoChainFacts, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn store_size(&self) -> Result<u64, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn status(&self) -> Result<InfoStatusFacts, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn peers(&self) -> Result<PeerFacts, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn sessions(&self) -> Result<SessionCounts, FactsFault> {
        Err(FactsFault::NotReady)
    }
}

impl ChainReadFacts for HeldPow {
    fn transactions(
        &self,
        _ids: &[TxHash],
        _pooled: &[Option<PoolBody>],
    ) -> Result<TransactionsAt, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn blocks_by_height(&self, _heights: &[BlockHeight]) -> Result<BlocksAt, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn output_indices(&self, _txid: &TxHash) -> Result<Option<Vec<u64>>, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn key_images_spent(
        &self,
        _key_images: &[KeyImage],
        _in_pool: &[bool],
    ) -> Result<Vec<SpentAt>, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn alt_block_hashes(&self) -> Result<Vec<BlockHash>, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn alternate_chains(&self) -> Result<Vec<AltChainFacts>, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn curve_tree(&self) -> Result<CurveTreeFacts, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn curve_tree_after(&self, _height: BlockHeight) -> Result<Option<CurveTreeFacts>, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn coinbase_sum(&self, _start: BlockHeight, _count: u64) -> Result<CoinbaseRange, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn pow(
        &self,
        _seed: PowSeed,
        _pow_blob: &[u8],
        _pay: &mut dyn FnMut() -> bool,
    ) -> Result<PowAnswer, FactsFault> {
        self.hashes.fetch_add(1, Ordering::SeqCst);
        let _released = self.go.lock().expect("not poisoned").recv_timeout(HELD);
        Err(FactsFault::NotReady)
    }

    fn emission_claim_source(&self, _persona: &PCanonicalId) -> Result<ClaimSource, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn shard_coverage(&self) -> Result<ShardCoverage, FactsFault> {
        Err(FactsFault::NotReady)
    }
}

/// **A hash waiting for its permit holds up only `pow`.** While `pow`
/// waits for a permit a syncing chain holds, `chain_height` is answered.
/// Red edit: run `pow` through `on_chain`, as it ran before the lanes.
#[test]
fn a_hash_waiting_for_its_permit_holds_up_only_pow() {
    the_rpc_runtime().block_on(async {
        let (release, go) = mpsc::channel();
        let chain = Arc::new(HeldPow {
            hashes: AtomicUsize::new(0),
            go: Mutex::new(go),
        });
        let state = state_with_handles(|handles| handles.chain = Arc::clone(&chain) as _);
        let hashing = tokio::spawn({
            let state = Arc::clone(&state);
            async move {
                send(
                    &state,
                    HOST,
                    &call("pow", json!({ "height": 1, "hashing": "AA==" })),
                )
                .await
            }
        });
        reached(&chain.hashes, 1).await;
        chain_height_answers(&state).await;
        release.send(()).expect("the hash waits");
        hashing.await.expect("pow's task");
    });
}
