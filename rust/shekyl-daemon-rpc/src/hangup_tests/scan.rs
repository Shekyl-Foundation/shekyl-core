// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A caller that hangs up while its `chain_coinbase_sum` is scanning. The
//! call ends with its caller, and its scan, which runs on a blocking thread
//! no drop stops, keeps the bounded callers' one permit until it is done.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use shekyl_types::{BlockHash, BlockHeight, KeyImage, PCanonicalId, TxHash};
use tokio::io::AsyncReadExt;

use super::{ask, connections_come_to, serve_app, SOON};
use crate::authority::Authority;
use crate::chain_facts::{
    BlockAt, BlockHashAt, BlockHeaderAt, BlockLookup, ChainFacts, ChainTip, DaemonIdentity,
    FactsFault, FeeEstimate,
};
use crate::info_facts::{
    InfoChainFacts, InfoFacts, InfoStatusFacts, PeerFacts, PoolCounts, PoolScope, SessionCounts,
};
use crate::read_facts::{
    AltChainFacts, BlocksAt, ChainReadFacts, ClaimSource, CoinbaseRange, CoinbaseSum,
    CurveTreeFacts, PowAnswer, PowSeed, ShardCoverage, SpentAt, TransactionsAt,
};
use crate::sync_facts::{SyncViewFacts, SyncViewRead};

/// A chain whose coinbase scan holds its thread until the test lets it go.
struct HeldScan {
    /// Scans that started.
    scans: AtomicUsize,
    go: Mutex<mpsc::Receiver<()>>,
}

impl ChainFacts for HeldScan {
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

impl SyncViewRead for HeldScan {
    fn sync_view(&self) -> Result<SyncViewFacts, FactsFault> {
        Err(FactsFault::NotReady)
    }
}

impl InfoFacts for HeldScan {
    fn chain(&self) -> Result<InfoChainFacts, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn pool_counts(&self, _scope: PoolScope) -> Result<PoolCounts, FactsFault> {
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

impl ChainReadFacts for HeldScan {
    fn transactions(
        &self,
        _ids: &[TxHash],
        _scope: PoolScope,
    ) -> Result<TransactionsAt, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn blocks_by_height(&self, _heights: &[BlockHeight]) -> Result<BlocksAt, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn output_indices(&self, _txid: &TxHash) -> Result<Option<Vec<u64>>, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn key_images_spent(&self, _key_images: &[KeyImage]) -> Result<Vec<SpentAt>, FactsFault> {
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
        self.scans.fetch_add(1, Ordering::SeqCst);
        self.go
            .lock()
            .expect("not poisoned")
            .recv_timeout(SOON * 4)
            .expect("the test lets the scan finish");
        Ok(CoinbaseRange::Summed(CoinbaseSum::default()))
    }

    fn pow(
        &self,
        _seed: PowSeed,
        _pow_blob: &[u8],
        _pay: &mut dyn FnMut() -> bool,
    ) -> Result<PowAnswer, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn emission_claim_source(&self, _persona: &PCanonicalId) -> Result<ClaimSource, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn shard_coverage(&self) -> Result<ShardCoverage, FactsFault> {
        Err(FactsFault::NotReady)
    }
}

fn a_coinbase_sum() -> (&'static str, Value) {
    ("chain_coinbase_sum", json!({ "from": 1, "to": 2 }))
}

async fn scans_come_to(chain: &HeldScan, want: usize) {
    tokio::time::timeout(SOON, async {
        while chain.scans.load(Ordering::SeqCst) != want {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{} scans, not {want}", chain.scans.load(Ordering::SeqCst)));
}

/// **A hang-up ends a `chain_coinbase_sum` and does not free its permit.**
/// The connection goes at once, and the next bounded caller's scan starts
/// only when the one still on its thread is done, so calling and hanging up
/// in a loop never runs two. Red edit: in `dispatch`, hold the permit beside
/// the scan and not inside it (`let _permit = permit;` before `on_chain`),
/// and the second scan starts under the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hang_up_does_not_free_a_running_scans_permit() {
    let (release, go) = mpsc::channel();
    let chain = Arc::new(HeldScan {
        scans: AtomicUsize::new(0),
        go: Mutex::new(go),
    });
    let node = serve_app(crate::server::build_router(
        crate::handlers::rpc::tests::state_reading(Arc::clone(&chain) as _),
        &[],
        Authority::VIEW_LISTENER,
    ))
    .await;

    let caller = ask(node.addr, a_coinbase_sum()).await;
    scans_come_to(&chain, 1).await;
    drop(caller);
    connections_come_to(&node.tracker, 0).await;

    let mut next = ask(node.addr, a_coinbase_sum()).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        chain.scans.load(Ordering::SeqCst),
        1,
        "a second scan started while the first was on its thread"
    );

    release.send(()).expect("the first scan waits");
    scans_come_to(&chain, 2).await;
    release.send(()).expect("the second scan waits");
    let mut reply = String::new();
    tokio::time::timeout(SOON, next.read_to_string(&mut reply))
        .await
        .expect("the answer")
        .expect("read");
    assert!(reply.contains("\"result\""), "{reply}");
}
