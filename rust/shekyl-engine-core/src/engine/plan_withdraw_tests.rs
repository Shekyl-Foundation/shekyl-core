// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The withdrawal of a planned stake through `unstake`, behind a latched
//! refusal at "this computer" (Unix: the stand-in node is a socket).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc as StdArc;

use crate::engine::test_support::{
    dummy_daemon, fixed_seed, ledger_verified_through, plan_stake, start_staking,
};
use crate::engine::unstake_facade::{UnstakeError, UnstakeOutcome};
use crate::engine::{Credentials, DaemonClient, Engine, EngineCreateParams, SoloSigner};
use crate::StakeFacade;
use shekyl_engine_file::SafetyOverrides;
use shekyl_engine_state::pending_post_block::{PendingBondPlan, PlannedPosture};
use shekyl_rpc_client::{Rpc as _, RpcError};
use shekyl_rpc_rendezvous::Instance;
use shekyl_rpc_transport::local::{LocalRpc, LocalTarget, CALL_WITHIN};
use shekyl_rpc_transport::DaemonTransport;
use shekyl_types::{
    BlockCount, BlockHeight, ChainCount, GlobalOutputIndex, PCanonicalId, PSlot, TxHash,
};
use tokio::sync::RwLock as TokioRwLock;

/// Seal a market plan for `persona` at slot 4, as an earlier session's
/// stake left it. Before the wallet's staking starts: the owner reads the
/// file at its load and is its one writer after.
async fn seal_plan(arc: &StdArc<TokioRwLock<Engine<SoloSigner>>>, persona: PCanonicalId) {
    arc.read()
        .await
        .pending_store()
        .mutate(|block| {
            let planned = plan_stake(
                block,
                PendingBondPlan {
                    p_slot: PSlot::from_raw(4),
                    persona,
                    posture: PlannedPosture::Market {
                        shard_ids: Vec::new(),
                    },
                    draw: BlockCount::from_raw(37),
                    planned_at: ChainCount::from_raw(1_000),
                    funding_tx: TxHash::from_bytes([0x52; 32]),
                    funding_gindexes: vec![GlobalOutputIndex::from_raw(1)],
                    funded_through: BlockHeight::from_raw(1_000),
                    wait: None,
                    entry_gap: None,
                    admission: None,
                },
            );
            (planned, planned)
        })
        .await
        .map(|planned| assert!(planned))
        .expect("the plan is saved");
}

/// A rescan keeps the staking records and clears the tip, and a
/// withdrawal records the height it was written at: a wallet that has
/// verified no block has none, so its staking starts with no owner loaded,
/// and the unstake is refused as not synced and writes nothing. Once the
/// wallet has verified a block, its staking's next start loads the owner
/// and the same unstake withdraws the plan, which the refusal left in
/// place.
///
/// Red edit: load the owner at the empty count (`ChainCount::default()`
/// for the `return` in `OwnerFeed::load_at_start`), and the first unstake
/// withdraws, at height zero.
#[tokio::test(flavor = "multi_thread")]
async fn a_planned_stake_with_nothing_scanned_is_refused_until_the_wallet_syncs() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base_path = tmp.path().join("wallet");
    let creds = Credentials::password_only(b"withdraw with nothing scanned");
    let seed = fixed_seed(4);
    let params = EngineCreateParams::for_test_full(&base_path, &creds, &seed);
    let network = params.network;
    let engine = Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create FULL wallet");
    engine
        .persist_bond_record(PSlot::from_raw(4))
        .await
        .expect("persist bond record");
    engine.close(&creds).await.expect("close");
    // Reopened, the wallet is a staker: it holds a bond record.
    let engine = Engine::<SoloSigner>::open_full(
        &base_path,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect("staker reopen")
    .into_wallet();
    assert_eq!(
        engine.synced_height().await.expect("the owner runs"),
        None,
        "fixture: nothing scanned"
    );
    let arc = StdArc::new(TokioRwLock::new(engine));
    seal_plan(&arc, PCanonicalId::from_bytes([0x61; 32])).await;

    let scan = start_staking(&arc).await;
    let refused = StakeFacade::unstake(arc.clone())
        .await
        .expect_err("nothing scanned, so nothing to record the withdrawal at");
    assert!(matches!(refused, UnstakeError::NotSynced), "{refused:?}");
    scan.shutdown().await;

    ledger_verified_through(&*arc.read().await, 1_000);
    let _scan = start_staking(&arc).await;
    let outcome = StakeFacade::unstake(arc.clone())
        .await
        .expect("the plan the refusal left is withdrawn once the wallet has synced");
    assert_eq!(outcome, UnstakeOutcome::Withdrawn);
}

/// **Withdrawing a planned stake goes ahead while a refusal is latched at
/// "this computer", and dials nothing** (Rick, 2026-12-10, Q3). The stake
/// is only a plan, so its withdrawal is the wallet's own write: the
/// engine's daemon is a connection whose latch holds a failed peer check,
/// with a node of this account now answering behind it, and the withdrawal
/// is `Withdrawn` with no connection made to it. The owner that withdraws
/// it was loaded from the wallet's files at the start of staking, with no
/// sweep. Red edit: load the owner only at the scan's first sweep (drop
/// `load_at_start` from the scan's start), and the unstake is refused as
/// not synced.
#[tokio::test(flavor = "multi_thread")]
async fn a_planned_stake_is_withdrawn_behind_a_latched_refusal_without_a_dial() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base_path = tmp.path().join("wallet");
    let creds = Credentials::password_only(b"q3 withdraw behind a latch");
    let seed = fixed_seed(3);
    let params = EngineCreateParams::for_test_full(&base_path, &creds, &seed);
    let network = params.network;
    let engine = Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create FULL wallet");
    engine
        .persist_bond_record(PSlot::from_raw(4))
        .await
        .expect("persist bond record");
    engine.close(&creds).await.expect("close");

    // "This computer", latched: something that is not a node fails the
    // peer check, then a node of this account that counts every dial
    // stands in its place.
    let place = tempfile::tempdir().expect("the rendezvous directory");
    let target = LocalTarget::test_override(network, &Instance::Default, Some(place.path()), None);
    let socket = target.path().expect("a named directory").to_path_buf();
    std::fs::write(&socket, b"not a node").unwrap();
    let rpc = LocalRpc::within(target, CALL_WITHIN);
    let latched = rpc
        .call::<shekyl_rpc_client::wire::DaemonStatus>(shekyl_rpc_types::kinds::NoParams)
        .await
        .expect_err("a failed peer check");
    assert!(matches!(latched, RpcError::PeerCheck(_)), "{latched:?}");
    std::fs::remove_file(&socket).unwrap();
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let dials = StdArc::new(AtomicUsize::new(0));
    let counted = StdArc::clone(&dials);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            counted.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });

    let opened = Engine::<SoloSigner>::open_full(
        &base_path,
        &creds,
        network,
        DaemonClient::new(DaemonTransport::ThisComputer(rpc.clone())),
        SafetyOverrides::none(),
    )
    .expect("staker reopen")
    .into_wallet();
    ledger_verified_through(&opened, 1_000);
    let arc = StdArc::new(TokioRwLock::new(opened));
    seal_plan(&arc, PCanonicalId::from_bytes([0x51; 32])).await;
    // The start reaches the node no more than the withdrawal does: the
    // owner loads from the wallet's files, and the scan's own reads are
    // refused by the latch.
    let _scan = start_staking(&arc).await;

    let outcome = StakeFacade::unstake(arc.clone())
        .await
        .expect("a planned stake is withdrawn behind the latch");
    assert_eq!(outcome, UnstakeOutcome::Withdrawn);
    assert_eq!(dials.load(Ordering::SeqCst), 0, "nothing was dialled");
    assert!(
        matches!(rpc.refused(), Some(RpcError::PeerCheck(_))),
        "the latch still stands"
    );
}
