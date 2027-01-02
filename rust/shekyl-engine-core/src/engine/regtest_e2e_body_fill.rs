// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The persona body-store fill against a live daemon (`WSS-Q4`, `WSS-Q15`
//! to `WSS-Q18`; `docs/design/WALLET_SIDE_STORE.md` §6.5).
//!
//! A `#[path]` child of the regtest harness. Real daemon data only. The two
//! walks start on Chain L at the cut their steps begin from
//! (`regtest_e2e_chain_l.rs`): the daemon's store is the snapshot a
//! production replay from genesis left there, held to the pinned trace, so
//! every shard here was closed by real spends that the node's own validator
//! connected. Each is filled from the daemon's own full-form read and
//! checked against the rows the persona scan sealed. The one seam is the
//! Q16 test's, and it is named there: a real daemon whose reply is altered
//! in transit.
//!
//! The draw on a filled shard is answered by the production endpoint over
//! the production provider reading the persona body store
//! (`StoreShardProvider`), countersigned by the persona's resident receipt
//! key and verified by the daemon's real fetch client against rows derived
//! from the chain here. The onion leg is the emission walk's; this suite
//! dials the endpoint over loopback.

#![cfg(test)]

use std::collections::BTreeSet;

use super::*;

use shekyl_archival_retention::{HoldingsDescriptor, HoldingsKind, ShardSet};
use shekyl_engine_state::pscan_state::PScanState;
use shekyl_p_loopback::{
    client_through, fetch_target, DiscardTxs, ExpectedShard, FetchError, PFetchClient,
    RequestHeader, Timeouts, VerifiedShard,
};
use shekyl_types::{shard_of, ArchivalLength};
use shekyl_wire::shard_frame::frame_rows_digest;
use shekyl_wire::{carries_archival_good, TxidParts};

use super::super::body_reconcile::{
    ReconcileState, ShardAlarm, ShardAlarmCause, ShardAlarmReport, ShardAlarms, ShardCheck,
    ShardRefill,
};
use super::super::holdings_fill::{CompleteTreeFillError, FillFailure, MarketFillError};
use super::super::stake_engine::body_store_actor::StoredFrame;
use super::super::stake_engine::serving::receipt_key::ResidentReceiptKey;
use super::super::stake_engine::PSlot;
use super::chain_l::{schedule_of, start_at_peered};
use super::shard::{fill_shard, price_shard};

type Shared = Arc<RwLock<super::super::Engine<super::super::SoloSigner>>>;

const SLOT: u32 = 0;

fn shard(n: u64) -> ShardId {
    ShardId::from_raw(n)
}

/// The settlement epoch `height` falls in, under `seb`.
fn epoch_of(height: u64, seb: u64) -> u64 {
    height / seb
}

/// What `shard` holds, from the chain: every listed transaction from
/// genesis through `close_height` placed by the archival partition as the
/// rule is written (`SHT-Q1`, `SHT-Q2`) — the shard of the total before it,
/// for a transaction that carries archival good. Written out here, apart
/// from the fill's walk, so the draw below is checked against a second
/// reading of the chain.
async fn expected_shard(arc: &Shared, target: ShardId, close_height: u64) -> ExpectedShard {
    let client = arc.read().await.daemon().clone();
    expected_shard_from(&client, target, close_height).await
}

/// [`expected_shard`] read through `client`: a walk that holds no engine
/// reads the chain through its daemon's own client.
pub(super) async fn expected_shard_from(
    client: &super::super::DaemonClient,
    target: ShardId,
    close_height: u64,
) -> ExpectedShard {
    let mut cum = ArchivalLength::ZERO;
    let mut first_before = None;
    let mut rows: Vec<TxidParts> = Vec::new();
    for number in 0..=close_height {
        let block = client
            .fetch_scannable_block(usize::try_from(number).expect("fits"))
            .await
            .expect("the chain's block");
        cum = cum
            .checked_add(block.block.miner_transaction.txid_parts().archival_len)
            .expect("fits");
        for tx in &block.transactions {
            let parts = tx.parts();
            if shard_of(cum) == target
                && carries_archival_good(parts.pqc_auth_hash, parts.prunable_hash)
            {
                first_before.get_or_insert(cum);
                rows.push(parts);
            }
            cum = cum.checked_add(parts.archival_len).expect("fits");
        }
    }
    ExpectedShard::new(target, first_before.expect("the shard has members"), rows)
        .expect("the chain's own rows")
}

/// The sealed P-scan state, as the fill reads it.
async fn sealed_state(arc: &Shared) -> PScanState {
    super::super::test_support::sealed_scan(arc.clone())
        .await
        .expect("load the sealed P-scan state")
        .expect("the staker has scanned")
}

/// Whether the persona body store holds `target` whole, with the rows the
/// persona scan sealed for it.
async fn holds_verified(arc: &Shared, target: ShardId) -> bool {
    let sealed = sealed_state(arc)
        .await
        .cursor()
        .archival()
        .close(target)
        .map(|close| close.rows);
    let stake = arc.read().await.stake_handle().expect("a staker");
    match stake.bodies.read_frame(target).await.expect("read") {
        StoredFrame::Frame(frame) => {
            frame_rows_digest(target, &frame).is_ok_and(|digest| Some(digest.rows) == sealed)
        }
        StoredFrame::NotHeld | StoredFrame::Unreadable => false,
    }
}

async fn holds(arc: &Shared, target: ShardId) -> bool {
    let stake = arc.read().await.stake_handle().expect("a staker");
    stake.bodies.holds(target).await.expect("held check")
}

/// Run the P-scan until its frontier reaches the finality horizon at the
/// daemon's tip, so what is final is known. The horizon is the scan's own
/// exclusive end, the block count less the cap (`pscan/task.rs`), which is
/// also the bound the fill checks the scan against.
async fn scan_to_the_horizon(daemon: &RegtestDaemon, arc: &Shared, pscan_seal: &std::path::Path) {
    let needed = daemon.height().await.saturating_sub(PSCAN_TEST_REORG_DEPTH);
    refresh(arc).await;
    pscan_until(arc, pscan_seal, "the finality horizon", |s| {
        s.synced_height().to_raw() >= needed
    })
    .await;
}

/// One reconcile pass on a chain advance, as the body-store leg runs it,
/// at the daemon's height, which it returns.
async fn reconcile(
    daemon: &RegtestDaemon,
    arc: &Shared,
    state: &mut ReconcileState,
    alarms: &ShardAlarms,
) -> u64 {
    reconcile_suspects(daemon, arc, &BTreeSet::new(), state, alarms).await
}

/// One reconcile pass with the shards the serving path reported, as the
/// body-store leg runs it on a serve fault.
async fn reconcile_suspects(
    daemon: &RegtestDaemon,
    arc: &Shared,
    suspects: &BTreeSet<ShardId>,
    state: &mut ReconcileState,
    alarms: &ShardAlarms,
) -> u64 {
    let tip = daemon.height().await;
    super::super::Engine::reconcile_bodies(arc.clone(), tip, suspects, state, alarms)
        .await
        .unwrap_or_else(|e| daemon.panic_with_log("reconcile the persona body store", e));
    tip
}

fn proving_timeouts() -> Timeouts {
    Timeouts {
        dial: Duration::from_secs(2),
        head: Duration::from_secs(10),
        body_stall: Duration::from_secs(20),
        body_total: Duration::from_secs(120),
    }
}

/// A draw on `target`, answered by the production endpoint over the
/// production provider reading this persona's body store and countersigned
/// by its resident receipt key; the daemon's fetch client verifies the
/// body against the chain's rows and the receipt against the persona's
/// receipt key. Then a draw on a shard the store does not hold, which is
/// the 404 and moves the not-held count.
///
/// Each request anchors where a requester does: [`PASS_ANCHOR_DEPTH_BLOCKS`]
/// below the tip, on that block's hash, with a fresh nonce. The depth is
/// the genesis reorg cap, not the regtest lever, and P's pre-sign gate
/// refuses every anchor (400) while its own height is below it, so the
/// chain is first mined past the depth.
///
/// [`PASS_ANCHOR_DEPTH_BLOCKS`]: shekyl_archival_retention::PASS_ANCHOR_DEPTH_BLOCKS
async fn draw_and_check(
    daemon: &RegtestDaemon,
    arc: &Shared,
    seed: &[u8; shekyl_crypto_pq::account::SEED_BYTES],
    target: ShardId,
    close_height: u64,
    unheld: ShardId,
) {
    let expected = expected_shard(arc, target, close_height).await;
    let draws = Draws::open(daemon, arc, seed).await;
    let served = draws
        .fetch(&expected)
        .await
        .unwrap_or_else(|e| panic!("a draw on held shard {target:?} must answer 200: {e}"));
    assert_eq!(served.shard_id(), target);
    assert_eq!(draws.endpoint.served_count(), 1);
    assert_eq!(draws.endpoint.not_held_count(), 0);

    let refused = draws
        .fetch(&shekyl_p_loopback::fixture_expectation(unheld.to_raw()))
        .await
        .expect_err("a shard the store does not hold is not served");
    assert!(matches!(refused, FetchError::Miss), "{refused}");
    assert_eq!(
        draws.endpoint.not_held_count(),
        1,
        "the 404 moves the not-held count (WSS-Q17's backstop)"
    );
}

/// A draw on held `target` after a chunk of it rotted in the store: the
/// serve ends short of its signature, counts a lookup failure, and reports
/// the shard to the body store's reconcile, whose queue this returns.
async fn draw_on_a_damaged_shard(
    daemon: &RegtestDaemon,
    arc: &Shared,
    seed: &[u8; shekyl_crypto_pq::account::SEED_BYTES],
    target: ShardId,
    close_height: u64,
) -> BTreeSet<ShardId> {
    let expected = expected_shard(arc, target, close_height).await;
    let draws = Draws::open(daemon, arc, seed).await;
    let failed = draws
        .fetch(&expected)
        .await
        .expect_err("a body that does not read back is not served whole");
    eprintln!("the draw on the damaged shard failed as it must: {failed}");
    let faults = arc
        .read()
        .await
        .stake_handle()
        .expect("a staker")
        .bodies
        .serve_faults();
    // The endpoint counts and reports after it closes the stream, which
    // is when the requester's fetch returned.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let reported = loop {
        let reported = faults.take().fresh;
        if !reported.is_empty() {
            break reported;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the serve reported no fault in 30 s"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(draws.endpoint.lookup_failure_count(), 1);
    assert_eq!(draws.endpoint.served_count(), 0);
    reported
}

/// The production serving endpoint over this persona's body store, and a
/// requester anchored where one is: [`PASS_ANCHOR_DEPTH_BLOCKS`] below the
/// tip, on that block's hash, with a fresh nonce per request. The depth is
/// the genesis reorg cap, not the regtest lever, and P's pre-sign gate
/// refuses every anchor (400) while its own height is below it, so the
/// chain is first mined past the depth.
///
/// [`PASS_ANCHOR_DEPTH_BLOCKS`]: shekyl_archival_retention::PASS_ANCHOR_DEPTH_BLOCKS
struct Draws {
    endpoint: shekyl_p_serve::test_support::TestEndpoint,
    client: PFetchClient,
    receipt_key: shekyl_crypto_pq::fn_dsa_hybrid::FnDsaHybridPublicKey,
    anchor: shekyl_types::BlockHeight,
    anchor_hash: shekyl_types::BlockHash,
}

impl Draws {
    async fn open(
        daemon: &RegtestDaemon,
        arc: &Shared,
        seed: &[u8; shekyl_crypto_pq::account::SEED_BYTES],
    ) -> Self {
        use shekyl_crypto_pq::account::{normalize_seed, Network};
        use shekyl_crypto_pq::archival_p::{derive_archival_p_keys, derive_exit_keys};

        let stake = arc.read().await.stake_handle().expect("a staker");
        let key: Arc<dyn shekyl_p_host::PassKey> =
            ResidentReceiptKey::new(&stake, PSlot::from_raw(SLOT));
        let depth = shekyl_archival_retention::PASS_ANCHOR_DEPTH_BLOCKS;
        let count = daemon.height().await;
        if count <= depth.to_raw() {
            daemon.generate_blocks(depth.to_raw() + 1 - count).await;
        }
        let top = shekyl_types::BlockHeight::from_raw(daemon.height().await - 1);
        let signer = shekyl_p_host::signer_at_synced_tip(key, top, Duration::from_secs(600));
        let provider = Arc::new(shekyl_p_serve::StoreShardProvider::new(Arc::new(
            stake.bodies.reads(),
        )));
        let endpoint = shekyl_p_serve::test_support::bind(provider, signer).await;
        let client = client_through(endpoint.target().clone(), proving_timeouts()).await;
        let receipt_key = derive_archival_p_keys(
            &normalize_seed(seed),
            &derive_exit_keys(&normalize_seed(seed), Network::Regtest, SLOT)
                .expect("exit keys derive"),
            &shekyl_crypto_pq::archival_p::derive_slot_claim_anchors(
                &normalize_seed(seed),
                Network::Regtest,
                SLOT,
            ),
        )
        .expect("derive persona keys")
        .serving
        .receipt_sign_pk;
        let anchor = top
            .checked_sub_count(depth)
            .expect("the chain was mined past the anchor depth");
        let anchor_hash = arc
            .read()
            .await
            .daemon()
            .clone()
            .fetch_scannable_block(usize::try_from(anchor.to_raw()).expect("fits"))
            .await
            .expect("the anchor block")
            .block
            .hash();
        Self {
            endpoint,
            client,
            receipt_key,
            anchor,
            anchor_hash,
        }
    }

    /// One draw, under a fresh request header.
    async fn fetch(&self, expected: &ExpectedShard) -> Result<VerifiedShard, FetchError> {
        let header =
            RequestHeader::fresh(self.anchor, self.anchor_hash).expect("entropy for the nonce");
        self.client
            .fetch(
                &fetch_target(self.receipt_key.clone()),
                &header,
                expected,
                Arc::new(DiscardTxs),
            )
            .await
    }
}

/// A `CompleteTree` bond, end to end on one chain (`WSS-Q15`, `WSS-Q17`),
/// from Chain L's `body-fill-complete-tree` cut:
///
/// 1. Shard 0 is closed and final at the cut, shard 1 closed and not yet
///    final. The bond's own fill (`first_stake`) puts shard 0, and only it,
///    in the body store before the post, and the post confirms.
/// 2. A draw on shard 0 answers 200 with a body that verifies against the
///    chain; a draw on a shard not held is the 404, and the count moves.
/// 3. Shard 1 goes final after the bond, in its close epoch. The session's
///    reconcile ran a pass before the bond, which found nothing owed, so
///    shard 1 is owed since a pass: the next pass pulls it there, quietly,
///    before its freeze epoch opens: an already-joined tree is drawn on it
///    from that open (§6.5.9).
///    A draw on it once the epoch has opened answers 200.
/// 4. A body that does not verify (shard 1's frame written as shard 0's)
///    raises `corrupt` and is refilled. Then a chunk of it rots on disk: a
///    draw on it ends short and reports the shard, and the pass that report
///    wakes checks that shard between sweeps, raises `corrupt` and refills
///    it, and the next draw answers 200.
/// 5. The store file deleted and the wallet reopened: every owed shard
///    raises `missing` and is refilled inside the window.
/// 6. Past the boundary that discards the shards' bodies, a fill that fails
///    partway posts nothing, returns `Discarded`, and leaves no partial
///    shard; the refusal names the node's recovery fetch, the only way the
///    bodies come back (§6.5.4). The reconcile's alarm says the same.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "tor lane (run_live_daemon_gates.sh ARMED_TOR): requires SHEKYLD_BIN, SHEKYL_TEST_TOR_BINARY and the fetched chain-l; stakes on Chain L's cut, its post sent once its persona's onion is up on the public Tor network, and walks past the discard boundary"]
async fn e2e_complete_tree_bond_fills_serves_pulls_and_reconciles() {
    let (daemon, _partner, at) = start_at_peered("body-fill-complete-tree").await;
    let seed = shekyl_harness_wallet::HARNESS_SEED;
    let schedule = schedule_of(&at);
    let closed = at.closed();
    assert_eq!(
        closed.iter().map(|closed| closed.shard).collect::<Vec<_>>(),
        [shard(0), shard(1)],
        "shards 0 and 1 are closed at the cut: {closed:?}"
    );
    let zero_close = at.close_height(shard(0)).to_raw();
    let one_close = at.close_height(shard(1)).to_raw();
    assert_eq!(
        epoch_of(zero_close, schedule.seb),
        epoch_of(one_close, schedule.seb),
        "both shards close in one epoch (at {zero_close} and {one_close}), so the next is \
         both freeze epochs"
    );
    let freeze_open = (epoch_of(one_close, schedule.seb) + 1) * schedule.seb;
    let wallet = staker_wallet(daemon.wallet_rpc(), &seed, PSlot::from_raw(SLOT)).await;
    let base = wallet.1.path().join("wallet");
    let pscan_seal = shekyl_engine_file::paths::pscan_state_path_from(&base);

    // The session's reconcile runs on every chain advance, the bond or not.
    // Its first pass, before the bond, finds nothing owed; what the bond
    // owes later is then owed since a pass, the routine pull's condition
    // (`body_reconcile.rs`: at a session's first pass nothing is newly owed).
    let alarms = ShardAlarms::default();
    let mut state = ReconcileState::default();
    assert_eq!(alarms.report().last_check, None, "no check before a pass");
    let before = reconcile(&daemon, &wallet.0, &mut state, &alarms).await;
    assert_eq!(
        alarms.report(),
        ShardAlarmReport {
            last_check: Some(ShardCheck {
                height: before,
                shards: 0,
            }),
            alarms: Vec::new(),
        },
        "before the bond nothing is owed"
    );

    // (1) Shard 0: closed and final at the cut, and not filled here. Shard 1
    // closed at the cut and is not final yet. The bond's own fill must put
    // shard 0 in the store, and only shard 0.
    let fixture = stake_persona_to_confirmed_bond(
        &daemon,
        &seed,
        SLOT,
        PersonaFunding::OnChain,
        FixtureStake::Stake,
        Some(wallet),
    )
    .await;
    let arc = fixture.arc.clone();
    assert!(
        holds_verified(&arc, shard(0)).await,
        "the CompleteTree bond's fill put shard 0 in the body store, whole"
    );
    assert!(
        !holds(&arc, shard(1)).await,
        "shard 1 was not final when the bond filled, so the fill left it to the reconcile"
    );

    // (2) A draw on it, and a 404.
    draw_and_check(&daemon, &arc, &seed, shard(0), zero_close, shard(7)).await;

    // (3) Shard 1, final since the cut's cap ran out, pulled by the first
    // reconcile pass before its freeze epoch opens.
    let final_count = one_close + schedule.reorg_cap + 1 + PSCAN_TEST_REORG_DEPTH;
    let count = daemon.height().await;
    if count < final_count {
        daemon.generate_blocks(final_count - count).await;
    }
    scan_to_the_horizon(&daemon, &arc, &pscan_seal).await;
    let pulled = reconcile(&daemon, &arc, &mut state, &alarms).await;
    assert!(
        holds_verified(&arc, shard(1)).await,
        "the pass pulled the shard that went final after the bond's fill"
    );
    assert_eq!(
        alarms.report(),
        ShardAlarmReport {
            last_check: Some(ShardCheck {
                height: pulled,
                shards: 2,
            }),
            alarms: Vec::new(),
        },
        "a routine pull is not an alarm, and the pass that filled checks both owed shards"
    );
    let tip = daemon.height().await - 1;
    assert!(
        tip < freeze_open,
        "the pull ran in shard 1's close epoch, before the freeze epoch's open at \
         {freeze_open} where a support draw first counts it (tip {tip})"
    );
    // Into the freeze epoch: the draw that open makes possible is answered.
    let count = daemon.height().await;
    if count <= freeze_open {
        daemon.generate_blocks(freeze_open + 1 - count).await;
    }
    draw_and_check(&daemon, &arc, &seed, shard(1), one_close, shard(7)).await;

    // (4) A body that does not verify.
    let stake = arc.read().await.stake_handle().expect("a staker");
    let StoredFrame::Frame(frame_one) = stake.bodies.read_frame(shard(1)).await.expect("read")
    else {
        panic!("shard 1 is held");
    };
    stake
        .bodies
        .put(shard(0), frame_one)
        .await
        .expect("write the wrong body");
    assert!(!holds_verified(&arc, shard(0)).await);
    let alarms = ShardAlarms::default();
    let mut swept = ReconcileState::default();
    let sweep = reconcile(&daemon, &arc, &mut swept, &alarms).await;
    assert_eq!(
        alarms.report().alarms,
        [ShardAlarm {
            shard: 0,
            alarm: ShardAlarmCause::Corrupt,
            refill: ShardRefill::Refilled,
        }]
    );
    assert!(
        holds_verified(&arc, shard(0)).await,
        "refilled from the node"
    );

    // (4b) A chunk of shard 0 rots on disk. A draw on it ends short and the
    // serve reports the shard; the pass that report wakes, between sweeps,
    // checks that shard and refills it, and records no full check.
    stake.bodies.tamper_chunk_for_test(shard(0), 0).await;
    let suspects = draw_on_a_damaged_shard(&daemon, &arc, &seed, shard(0), zero_close).await;
    assert_eq!(suspects, [shard(0)].into_iter().collect());
    let alarms = ShardAlarms::default();
    let woke = reconcile_suspects(&daemon, &arc, &suspects, &mut swept, &alarms).await;
    assert_eq!(
        shekyl_archival_retention::settlement_epoch_at_height(woke),
        shekyl_archival_retention::settlement_epoch_at_height(sweep),
        "the fault's pass runs in the epoch the last sweep did, so it is not a sweep"
    );
    assert_eq!(
        alarms.report(),
        ShardAlarmReport {
            last_check: None,
            alarms: vec![ShardAlarm {
                shard: 0,
                alarm: ShardAlarmCause::Corrupt,
                refill: ShardRefill::Refilled,
            }],
        },
        "the reported shard is checked and refilled at once"
    );
    assert!(
        holds_verified(&arc, shard(0)).await,
        "refilled from the node after the serve fault"
    );
    draw_and_check(&daemon, &arc, &seed, shard(0), zero_close, shard(7)).await;

    // (5) The store file deleted, the wallet reopened.
    drop(stake);
    let ConfirmedBondFixture {
        arc: held,
        _tmp,
        principal,
        ..
    } = fixture;
    drop(arc);
    let creds = super::super::lifecycle::Credentials::password_only(b"pr4-staker");
    Arc::try_unwrap(held)
        .unwrap_or_else(|_| panic!("the engine still has co-owners at close"))
        .into_inner()
        .close(&creds)
        .await
        .expect("close the staker");
    std::fs::remove_file(shekyl_engine_file::paths::p_store_path_from(&base))
        .expect("delete the persona body store");
    let rpc = daemon.wallet_rpc();
    let arc: Shared = Arc::new(RwLock::new(
        super::super::Engine::<super::super::SoloSigner>::open_full(
            &base,
            &creds,
            shekyl_address::Network::Regtest,
            super::super::DaemonClient::verifying(rpc, regtest_expectation()),
            shekyl_engine_file::SafetyOverrides::none(),
        )
        .expect("reopen the staker")
        .into_wallet(),
    ));
    let alarms = ShardAlarms::default();
    reconcile(&daemon, &arc, &mut ReconcileState::default(), &alarms).await;
    let missing_refilled = |n| ShardAlarm {
        shard: n,
        alarm: ShardAlarmCause::Missing,
        refill: ShardRefill::Refilled,
    };
    assert_eq!(
        alarms.report().alarms,
        [missing_refilled(0), missing_refilled(1)]
    );
    assert!(holds_verified(&arc, shard(0)).await && holds_verified(&arc, shard(1)).await);

    // (6) Past the boundary: the node has discarded both shards' bodies, two
    // epochs after their close epoch (`WALLET_SIDE_STORE.md` §6.5.1), where
    // the forge recorded it.
    let boundary = at.main("shard-0-discarded").height.to_raw();
    assert_eq!(
        boundary,
        (epoch_of(zero_close, schedule.seb) + 2) * schedule.seb,
        "the discard is two epochs after the close epoch"
    );
    let count = daemon.height().await;
    if count <= boundary {
        daemon.generate_blocks(boundary + 1 - count).await;
    }
    scan_to_the_horizon(&daemon, &arc, &pscan_seal).await;
    let stake = arc.read().await.stake_handle().expect("a staker");
    stake.bodies.erase(vec![1]).await.expect("erase shard 1");
    let complete_tree = HoldingsDescriptor {
        kind: HoldingsKind::CompleteTree,
        shard_ids: ShardSet::empty(),
    };
    // Past its discard the node answers `archived`, and the fill asks the
    // node's handoff (`shard_show`, SL-D18). This daemon runs with Tor off,
    // so the handoff refuses as such: typed, and nothing is written.
    let err = super::fill_complete_tree(&arc, complete_tree)
        .await
        .expect_err("a node without Tor cannot hand a discarded shard over");
    assert!(
        matches!(
            &err,
            CompleteTreeFillError::Fill(FillFailure::Handoff { shard: s, refusal })
                if *s == shard(1)
                    && refusal.diagnostic.code
                        == shekyl_rpc_types::shard_refusal::codes::TOR_OFF
        ),
        "{err}"
    );
    assert!(!holds(&arc, shard(1)).await, "no partial shard was written");
    assert!(
        holds_verified(&arc, shard(0)).await,
        "the held shard is untouched"
    );
    stake.bodies.erase(vec![0]).await.expect("erase shard 0");
    let alarms = ShardAlarms::default();
    reconcile(&daemon, &arc, &mut ReconcileState::default(), &alarms).await;
    let missing_unfetched = |n| ShardAlarm {
        shard: n,
        alarm: ShardAlarmCause::Missing,
        refill: ShardRefill::Failed,
    };
    assert_eq!(
        alarms.report().alarms,
        [missing_unfetched(0), missing_unfetched(1)]
    );
    eprintln!(
        "complete-tree body fill: shards 0 and 1 (closed at {zero_close} and {one_close}) \
         filled, served, pulled, repaired and refused past the boundary; principal {principal}"
    );
    drop(stake);
    drop(_tmp);
}

/// A market bond (`WSS-Q4`), from Chain L's `body-fill-market` cut: a shard
/// set naming a shard that is not final is refused before anything is
/// filled or posted; the final shard, filled while the node holds it, is
/// priced at its first admissible join (§6.5.2), and an amount that covers
/// both priced shards bonds both and serves.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "tor lane (run_live_daemon_gates.sh ARMED_TOR): requires SHEKYLD_BIN, SHEKYL_TEST_TOR_BINARY and the fetched chain-l; stakes a market bond onto a shard closed on Chain L, its post sent once its persona's onion is up on the public Tor network"]
async fn e2e_market_bond_refuses_a_shard_that_is_not_final_then_fills_posts_and_serves() {
    let started = Instant::now();
    let (daemon, _partner, at) = start_at_peered("body-fill-market").await;
    let seed = shekyl_harness_wallet::HARNESS_SEED;
    let schedule = schedule_of(&at);
    let closed = at.closed();
    assert_eq!(
        closed.iter().map(|closed| closed.shard).collect::<Vec<_>>(),
        [shard(0), shard(1)],
        "shards 0 and 1 are closed at the cut, and shard 2 is open: {closed:?}"
    );
    let zero_close = at.close_height(shard(0)).to_raw();
    let wallet = staker_wallet(daemon.wallet_rpc(), &seed, PSlot::from_raw(SLOT)).await;
    let pscan_seal =
        shekyl_engine_file::paths::pscan_state_path_from(&wallet.1.path().join("wallet"));

    // Shard 2 is open. With the scan at the horizon, that is "not final",
    // not "not scanned yet".
    scan_to_the_horizon(&daemon, &wallet.0, &pscan_seal).await;
    let with_open = HoldingsDescriptor {
        kind: HoldingsKind::ShardSetCompact,
        shard_ids: ShardSet::new(vec![0, 2]).expect("two shards"),
    };
    let err = super::fill_market(&wallet.0, with_open)
        .await
        .expect_err("an open shard is refused");
    assert!(
        matches!(err, MarketFillError::NotFinal { shard: s } if s == shard(2)),
        "{err}"
    );
    assert!(
        !holds(&wallet.0, shard(0)).await,
        "the refusal comes before any fill"
    );

    // The final shard, filled while the node holds it, then priced and
    // posted. Its first admissible compact join is the block after the slash
    // pass that prices it (§6.5.2), the one the forge's own compact join took,
    // and the fill has to finish before the node discards its bodies.
    fill_shard(&daemon, &wallet.0, shard(0), started).await;
    let filled_at = daemon.height().await - 1;
    let discard = at.main("shard-0-discarded").height.to_raw();
    assert!(
        filled_at < discard,
        "filled before the discard block {discard} (tip {filled_at})"
    );
    let priced = price_shard(
        &daemon,
        shard(0),
        zero_close,
        schedule.reorg_cap,
        schedule,
        started,
    )
    .await;
    eprintln!(
        "shard 0 priced by epoch {} at {}",
        priced.priced_by_epoch, priced.pass_height
    );
    assert_eq!(
        priced.pass_height + 1,
        at.main("first-compact-join").height.to_raw(),
        "the shard joins where the forge's first compact join did"
    );
    // The same pass priced shard 1, and the fixture's amount covers both: an
    // amount takes as many priced shards as it covers (SL-D10), and here that
    // is every one, so the draw has one answer.
    let market = HoldingsDescriptor {
        kind: HoldingsKind::ShardSetCompact,
        shard_ids: ShardSet::new(vec![0, 1]).expect("two shards"),
    };
    let fixture = stake_persona_to_confirmed_bond(
        &daemon,
        &seed,
        SLOT,
        PersonaFunding::OnChain,
        FixtureStake::Market {
            way: MarketWay::Amount,
            holdings: market,
        },
        Some(wallet),
    )
    .await;
    for held in [shard(0), shard(1)] {
        assert!(holds_verified(&fixture.arc, held).await, "{held:?}");
    }
    draw_and_check(&daemon, &fixture.arc, &seed, shard(0), zero_close, shard(5)).await;
}

/// The one seam (`WSS-Q16`), named: a real daemon whose block reply is
/// altered in transit. The archival step catches a reported running total
/// its block's own bound lengths do not add up to, at the block it was
/// altered at.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "live lane: requires SHEKYLD_BIN"]
async fn e2e_a_running_total_altered_in_transit_fails_the_archival_step() {
    use super::super::block_fetch::default_fetch_scannable_block;
    use super::super::pscan::exhaustiveness::{verify_exhaustive, ExhaustivenessError};
    use shekyl_engine_state::pscan_cursor::ArchivalFold;

    const BLOCKS: u64 = 12;
    const ALTERED: u64 = 7;

    let seed = [0x5Cu8; shekyl_crypto_pq::account::SEED_BYTES];
    let daemon = RegtestDaemon::start_for_seed(&seed).await;
    daemon.generate_blocks(BLOCKS).await;
    let honest = daemon.wallet_rpc();
    let altered = AlterTotal {
        inner: honest.clone(),
        at: ALTERED,
    };

    async fn blocks<R: shekyl_rpc_client::Rpc>(rpc: &R) -> Vec<shekyl_scanner::ScannableBlock> {
        let mut out = Vec::new();
        for number in 0..BLOCKS {
            out.push(
                default_fetch_scannable_block(rpc, usize::try_from(number).expect("fits"))
                    .await
                    .expect("block"),
            );
        }
        out
    }

    let verified = verify_exhaustive(
        shekyl_types::BlockHeight::ZERO,
        shekyl_types::BlockHash::NULL,
        &ArchivalFold::genesis(),
        &blocks(&honest).await,
    )
    .expect("the daemon's own replies add up");
    assert_eq!(verified.fold().total(), ArchivalLength::ZERO);

    let err = verify_exhaustive(
        shekyl_types::BlockHeight::ZERO,
        shekyl_types::BlockHash::NULL,
        &ArchivalFold::genesis(),
        &blocks(&altered).await,
    )
    .expect_err("a total the bodies do not add up to is caught");
    assert_eq!(
        err,
        ExhaustivenessError::ArchivalStepMismatch {
            height: ALTERED,
            reported: ArchivalLength::from_raw(1),
            checked: ArchivalLength::ZERO,
        }
    );
}

/// The Q16 seam: forwards every call to the daemon and adds one byte to the
/// running archival total of the one block it names in a `block_show`
/// reply. Nothing else in the reply changes, so the block, its hash and its
/// bodies are the daemon's own.
#[derive(Clone)]
struct AlterTotal {
    inner: DaemonTransport,
    at: u64,
}

impl shekyl_rpc_client::Rpc for AlterTotal {
    fn post(
        &self,
        body: Vec<u8>,
    ) -> impl Send + std::future::Future<Output = Result<Vec<u8>, shekyl_rpc_client::RpcError>>
    {
        let inner = self.inner.clone();
        let at = self.at;
        async move {
            let asked: serde_json::Value =
                serde_json::from_slice(&body).expect("a JSON-RPC request");
            let reply = inner.post(body).await?;
            if asked["method"] != "block_show" {
                return Ok(reply);
            }
            let mut answer: serde_json::Value =
                serde_json::from_slice(&reply).expect("a JSON-RPC reply");
            let result = &mut answer["result"];
            if result["header"]["height"].as_u64() == Some(at) {
                let total = result["archival_cumulative"]
                    .as_u64()
                    .expect("a main-chain block carries its total");
                result["archival_cumulative"] = serde_json::json!(total + 1);
            }
            Ok(serde_json::to_vec(&answer).expect("re-encode"))
        }
    }
}
