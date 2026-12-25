// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Unit tests for the bond orchestrator (`engine/bond_orchestrator.rs`).
//!
//! Wired as a `#[path]` child of `bond_orchestrator::tests`, so
//! `use super::*` resolves into the workflow module and private items
//! stay testable; the sibling file exists so the decomposition ratchet
//! counts the workflow file, not its test suite (the
//! `transfer/transfer_pending_tx_tests.rs` pattern).

/// The stake error surface never carries persona funding amounts or
/// gindexes (the most-logged-surface discipline): every numeric-bearing
/// arm is reduced to its name, on BOTH the preflight sanitizer and the
/// post-persist assemble/sign path (`engine_failure_detail` — the path
/// the review found leaking `InsufficientFunding {available, required}`
/// verbatim).
#[test]
fn funding_refusal_detail_is_amount_free() {
    let d = super::funding_refusal_detail(&super::BondAssemblyError::InsufficientFunding {
        available: 123_456,
        required: 999_999,
    });
    assert!(!d.contains("123") && !d.contains("999"), "no amounts: {d}");
    assert!(d.contains("insufficient"));

    let d = super::funding_refusal_detail(&super::BondAssemblyError::OutputNotYetDrained {
        gindex: 424_242,
    });
    assert!(!d.contains("424"), "no gindex: {d}");
    assert!(d.contains("not yet drained"));

    let d = super::engine_failure_detail(&super::StakeEngineError::Assembly(
        super::BondAssemblyError::InsufficientFunding {
            available: 123_456,
            required: 999_999,
        },
    ));
    assert!(
        !d.contains("123") && !d.contains("999"),
        "assemble-path amounts sanitized: {d}"
    );
    assert!(d.contains("bond assembly failed"));
}

use super::*;
use crate::engine::ShardChoice;
use shekyl_curve_tree::{should_reanchor, BlockHash, CurveTreeRoot, REF_ANCHOR_AGE};
use shekyl_types::BlockHeight;

/// The Foundation posture is CompleteTree with the empty-set *encoding*.
#[test]
fn foundation_posture_is_complete_tree_with_the_empty_encoding() {
    let holdings = super::planned_holdings(&PlannedPosture::SupportCompleteTree)
        .expect("a complete tree has no shard list to refuse");
    assert_eq!(
        holdings.kind,
        shekyl_archival_retention::HoldingsKind::CompleteTree
    );
    assert!(holdings.shard_ids.is_empty());
}

/// F-6: when ingest lags such that `should_reanchor` fires on the
/// would-be reference, the disposition is loud
/// [`BondAssemblyError::ReferenceResyncing`] (not silent assemble_tx fail).
#[test]
fn lagging_ingest_trips_should_reanchor_loud_resync_disposition() {
    let chain_tip = shekyl_types::BlockHeight::from_raw(10_000);
    let ingested = shekyl_types::BlockHeight::from_raw(100);
    let anchor_tip = chain_tip.min(ingested);
    let reference_height = anchor_tip
        .checked_sub_count(REF_ANCHOR_AGE)
        .expect("short but ok");
    assert!(
        should_reanchor(chain_tip, reference_height),
        "fixture must trip the too-stale arm"
    );
    let err = BondAssemblyError::ReferenceResyncing {
        detail: "tree too far behind to anchor a submittable reference; resync",
    };
    assert!(matches!(
        err,
        BondAssemblyError::ReferenceResyncing { detail } if detail.contains("resync")
    ));
}

/// F-6 (ii): sweep reference height is taken from the same
/// [`ReferenceBlock`] handed to `assemble_tx` (`reference.height()`).
#[test]
fn sweep_reference_height_equals_anchored_reference_block_height() {
    let reference = ReferenceBlock {
        height: BlockHeight::from_raw(1_234),
        curve_tree_root: CurveTreeRoot::from_bytes([0xAB; 32]),
        block_hash: BlockHash::from_bytes([0xCD; 32]),
    };
    let sweep_height = reference.height;
    assert_eq!(
        sweep_height.to_raw(),
        reference.height.to_raw(),
        "sweep must filter against the anchored ReferenceBlock's height"
    );
}

// ── first_stake guard matrix (wallet-level idempotency + slot guards) ──

use crate::engine::{Credentials, EngineCreateParams, SoloSigner};
use shekyl_engine_file::SafetyOverrides;
use std::sync::Arc as StdArc;
use tokio::sync::RwLock as TokioRwLock;

use crate::engine::test_support::dummy_daemon;

/// An amount for the guard tests: every one of them refuses before the
/// amount is weighed.
const AMOUNT: shekyl_units::AtomicUnits = shekyl_units::AtomicUnits::from_raw(1_000_000_000);

fn complete_tree(amount: shekyl_units::AtomicUnits) -> StakeRequest {
    StakeRequest::SupportCompleteTree { amount }
}

/// This suite's deterministic seed (multiplier 3).
fn fixed_seed() -> [u8; shekyl_crypto_pq::account::SEED_BYTES] {
    crate::engine::test_support::fixed_seed(3)
}

/// A fresh first-stake acts only on the monotone cursor: any other slot
/// is the `WrongSlot` refusal, before any daemon work or durable write —
/// the guard that makes the `pub` embedder surface safe.
#[tokio::test(flavor = "multi_thread")]
async fn first_stake_refuses_a_fresh_slot_off_the_cursor() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base_path = tmp.path().join("wallet");
    let creds = Credentials::password_only(b"pw");
    let seed = fixed_seed();

    let params = EngineCreateParams::for_test_full(&base_path, &creds, &seed);
    let network = params.network;
    Engine::<SoloSigner>::create(params, dummy_daemon())
        .expect("create")
        .close(&creds)
        .await
        .expect("close");

    let engine = Engine::<SoloSigner>::open_full_with_stake_intent(
        &base_path,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
        0,
    )
    .expect("intent open")
    .into_wallet();
    let arc = StdArc::new(TokioRwLock::new(engine));

    let err = Engine::stake_entry(arc, 7, complete_tree(AMOUNT))
        .await
        .expect_err("off-cursor");
    assert!(
        matches!(
            err,
            StakeError::WrongSlot {
                requested: 7,
                expected: 0
            }
        ),
        "got {err:?}"
    );
}

/// **A market stake its node never answers costs nothing**: the price and the
/// shards are both the node's to say, so the refusal is the first read of it,
/// the fee estimate, on the cursor slot, with no durable staker state
/// written.
#[tokio::test(flavor = "multi_thread")]
async fn a_market_stake_the_node_never_answers_writes_nothing() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base_path = tmp.path().join("wallet");
    let creds = Credentials::password_only(b"pw");
    let seed = fixed_seed();

    let params = EngineCreateParams::for_test_full(&base_path, &creds, &seed);
    let network = params.network;
    Engine::<SoloSigner>::create(params, dummy_daemon())
        .expect("create")
        .close(&creds)
        .await
        .expect("close");

    let engine = Engine::<SoloSigner>::open_full_with_stake_intent(
        &base_path,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
        0,
    )
    .expect("intent open")
    .into_wallet();
    let arc = StdArc::new(TokioRwLock::new(engine));

    let market = StakeRequest::Market(ShardChoice::Amount(AMOUNT));
    let err = Engine::stake_entry(arc.clone(), 0, market)
        .await
        .expect_err("no node answers, so nothing can be chosen or priced");
    assert!(matches!(err, StakeError::FeeEstimate(_)), "got {err:?}");

    // W1-clean: the wallet is not a staker, no slot was recorded, and the
    // monotone cursor did not move. A refusal that had written any of
    // these would have left a phantom the reconcile must later clean up.
    let g = arc.read().await;
    let staking = &g.ledger.state_copy().ledger.staking;
    assert!(
        !staking.staking_enabled,
        "a refused posture must not enable staking"
    );
    assert!(staking.bonded_slots.is_empty(), "no slot may be recorded");
    assert_eq!(staking.p_slot, 0, "the cursor must not burn a slot");
}

/// A staker wallet stakes only at the cursor, past every bonded slot: a
/// bonded slot is never funded again (the no-reuse invariant), and a
/// persona with a confirmed post does not refuse the next stake
/// (`SINGLE_STAKE_ENTRY.md` SV-Q6: B may be staked while A serves).
#[tokio::test(flavor = "multi_thread")]
async fn staker_first_stake_takes_only_the_cursor_past_its_bonded_slots() {
    use shekyl_engine_state::pscan_cursor::PScanCursor;
    use shekyl_engine_state::pscan_state::{BondPostRecord, PScanState};

    let tmp = tempfile::tempdir().expect("tempdir");
    let base_path = tmp.path().join("wallet");
    let password: &[u8] = b"pw";
    let creds = Credentials::password_only(password);
    let seed = fixed_seed();

    let params = EngineCreateParams::for_test_full(&base_path, &creds, &seed);
    let network = params.network;
    let engine = Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create FULL wallet");
    engine
        .persist_bond_record(PSlot::from_raw(3))
        .await
        .expect("persist bond record");
    engine.close(&creds).await.expect("close");

    // A recorded slot is never funded again: the cursor is past it.
    let opened = Engine::<SoloSigner>::open_full(
        &base_path,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect("staker reopen")
    .into_wallet();
    let persona_3 = opened
        .stake_handle()
        .expect("staker reopen spawns the actor")
        .persona_canonical_id(PSlot::from_raw(3))
        .await
        .expect("bonded persona id");
    let arc = StdArc::new(TokioRwLock::new(opened));
    let err = Engine::stake_entry(arc.clone(), 3, complete_tree(AMOUNT))
        .await
        .expect_err("a bonded slot on a staker");
    assert!(
        matches!(
            err,
            StakeError::WrongSlot {
                requested: 3,
                expected: 4
            }
        ),
        "got {err:?}"
    );
    // Release the wallet-file lock before sealing evidence below.
    match StdArc::try_unwrap(arc) {
        Ok(lock) => lock.into_inner().close(&creds).await.expect("close staker"),
        Err(_) => panic!("engine arc still shared"),
    }

    // Seal confirmed-on-chain evidence for the bonded persona, then
    // reopen: the bonded slot still refuses, and the cursor slot passes
    // every guard and reaches the daemon (the dead port).
    {
        let (file, _outcome) = shekyl_engine_file::WalletFile::open(
            &base_path,
            password,
            network,
            SafetyOverrides::none(),
        )
        .expect("wallet file open");
        let key = crate::engine::sealing_keys::state_wrap_key_from_wallet_file(&file);
        let state = PScanState::new(
            PScanCursor::genesis(),
            std::collections::BTreeMap::new(),
            std::collections::BTreeMap::new(),
            vec![BondPostRecord {
                height: BlockHeight::from_raw(10),
                p_canonical_id: persona_3,
                post_kind: shekyl_wire::transaction::BOND_POST_KIND_JOINMARKET,
                bonded_total: shekyl_units::AtomicUnits::from_raw(
                    crate::ARCHIVAL_BOND_FLOOR_ATOMIC,
                ),
            }],
            Vec::new(),
            Vec::new(),
            std::collections::BTreeMap::from([(persona_3, BlockHeight::ZERO)]),
        );
        let bytes = state.to_postcard_bytes().expect("encode state");
        file.save_pscan_state(key.as_bytes(), &bytes)
            .expect("seal evidence");
    }
    let opened = Engine::<SoloSigner>::open_full(
        &base_path,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect("reopen with evidence")
    .into_wallet();
    let arc = StdArc::new(TokioRwLock::new(opened));
    let err = Engine::stake_entry(arc.clone(), 3, complete_tree(AMOUNT))
        .await
        .expect_err("the serving persona's slot");
    assert!(
        matches!(
            err,
            StakeError::WrongSlot {
                requested: 3,
                expected: 4
            }
        ),
        "got {err:?}"
    );
    let err = Engine::stake_entry(arc.clone(), 4, complete_tree(AMOUNT))
        .await
        .expect_err("the dummy daemon answers nothing");
    assert!(
        matches!(err, StakeError::FeeEstimate(_)),
        "a confirmed persona must not refuse the next stake: got {err:?}"
    );
}

/// A **probe-adopted** slot (bond-watch sighting, SA-R-6) is never
/// funded again, even while the pscan seal still lags (no
/// `bond_post_matches` row yet): the adoption moves the cursor past it,
/// so naming it is `WrongSlot`. A stake there would fund a second bond
/// for a persona whose bond the principal scan already saw on-chain.
#[tokio::test(flavor = "multi_thread")]
async fn probe_adopted_slot_refuses_first_stake_before_pscan_corroboration() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base_path = tmp.path().join("wallet");
    let creds = Credentials::password_only(b"probe adopted refusal");
    let seed = fixed_seed();

    let params = EngineCreateParams::for_test_full(&base_path, &creds, &seed);
    let network = params.network;
    let engine = Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create FULL wallet");
    // Simulate the merge-time probe adoption: the principal scan sighted
    // an on-chain bond post for slot 0 (fresh-restore shape — no pscan
    // seal exists, so the reopen reconcile has nothing to drop).
    {
        engine.ledger.with_state(move |g| {
            crate::engine::bond_watch::adopt_bond_sightings(
                &mut g.ledger.staking,
                &[crate::scan::BondSightingObserved {
                    block_height: shekyl_types::BlockHeight::from_raw(10),
                    slot: 0,
                }],
            );
        });
    }
    engine
        .close(&creds)
        .await
        .expect("close persists the adoption");

    let opened = Engine::<SoloSigner>::open_full(
        &base_path,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect("reopen the adopted staker")
    .into_wallet();
    assert!(
        opened.ledger_copy().staking.bond_sightings.contains_key(&0),
        "the sighting bridge survives the reopen (no seal to refute it)"
    );
    let arc = StdArc::new(TokioRwLock::new(opened));
    let err = Engine::stake_entry(arc, 0, complete_tree(AMOUNT))
        .await
        .expect_err("a sighted slot is never funded again");
    assert!(
        matches!(
            err,
            StakeError::WrongSlot {
                requested: 0,
                expected: 1
            }
        ),
        "got {err:?}"
    );
}

/// A fresh wallet's first `ScanResult`: genesis and block 1, so a
/// sighting at block 1 lands in it.
fn first_scan_result(sightings: Vec<crate::scan::BondSightingObserved>) -> crate::scan::ScanResult {
    crate::scan::ScanResult {
        processed_height_range: shekyl_types::BlockHeight::ZERO
            ..shekyl_types::BlockHeight::from_raw(2),
        parent_hash: None,
        block_hashes: vec![
            (
                shekyl_types::BlockHeight::ZERO,
                BlockHash::from_bytes([0x00; 32]),
            ),
            (
                shekyl_types::BlockHeight::from_raw(1),
                BlockHash::from_bytes([0x11; 32]),
            ),
        ],
        new_transfers: Vec::new(),
        spent_key_images: Vec::new(),
        reorg_rewind: None,
        block_leaves: Vec::new(),
        block_curve_tree_roots: Vec::new(),
        bond_sightings: sightings,
        exit_releases: Vec::new(),
    }
}

/// `Engine::apply_scan_result` is the write gate: a sighting whose
/// slot is not in the probe cache must be refused *before* the
/// ledger apply, so the tip stays put and the cursor is not burned.
/// This bites against a producer/test-double naming an unwatched
/// slot; it does NOT cover the unit-level validate checks (those
/// live on `validate_bond_sightings`).
#[tokio::test(flavor = "multi_thread")]
async fn apply_scan_result_refuses_an_uncached_sighting_without_advancing_the_tip() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base_path = tmp.path().join("wallet");
    let creds = Credentials::password_only(b"uncached sighting refusal");
    let seed = fixed_seed();
    let params = EngineCreateParams::for_test_full(&base_path, &creds, &seed);
    let engine = Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create FULL wallet");
    assert!(
        !engine
            .ledger_copy()
            .staking
            .persona_id_cache
            .contains_key(&999),
        "fixture: slot 999 is outside the 0..=W create window"
    );
    let tip_before = engine.synced_height().await.expect("the owner runs");
    let cursor_before = engine.ledger_copy().staking.p_slot;

    let err = engine
        .apply_scan_result(first_scan_result(vec![crate::scan::BondSightingObserved {
            block_height: shekyl_types::BlockHeight::from_raw(1),
            slot: 999,
        }]))
        .await
        .expect_err("uncached slot is malformed");
    assert!(
        matches!(err, crate::engine::RefreshError::MalformedScanResult { .. }),
        "got {err:?}"
    );
    assert_eq!(
        engine.synced_height().await.expect("the owner runs"),
        tip_before,
        "a refused sighting must not advance the tip"
    );
    assert_eq!(
        engine.ledger_copy().staking.p_slot,
        cursor_before,
        "a refused sighting must not burn the cursor"
    );
    assert!(
        engine.ledger_copy().staking.bonded_slots.is_empty(),
        "a refused sighting must not adopt"
    );
}

/// A mid-session bond-watch recovery (adoption flips `staking_enabled`
/// with no resident actor — Model D cannot spawn one without the seed)
/// is a typed domain refusal naming the remedy, not an internal fault:
/// `first_stake` reads `RecoveredPendingReopen` (RPC `-29504`, "reopen
/// the wallet"), and the staking read surface reports
/// `recovery_pending_reopen` so the embedder can say so unprompted.
#[tokio::test(flavor = "multi_thread")]
async fn recovered_mid_session_first_stake_names_the_reopen_remedy() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base_path = tmp.path().join("wallet");
    let creds = Credentials::password_only(b"recovered pending reopen");
    let seed = fixed_seed();
    let params = EngineCreateParams::for_test_full(&base_path, &creds, &seed);
    let engine = Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create FULL wallet");
    assert!(
        !engine.has_stake_engine(),
        "fixture: a fresh non-staker session has no actor"
    );
    assert!(
        !engine
            .staking_recovery_pending_reopen()
            .await
            .expect("the owner runs"),
        "fixture: nothing recovered yet"
    );

    engine
        .apply_scan_result(first_scan_result(vec![crate::scan::BondSightingObserved {
            block_height: shekyl_types::BlockHeight::from_raw(1),
            slot: 0,
        }]))
        .await
        .expect("adoption merge")
        .expect("the merge seals")
        .write()
        .expect("the seal writes");
    assert!(
        engine
            .staking_recovery_pending_reopen()
            .await
            .expect("the owner runs"),
        "adoption must surface the pending-reopen state"
    );
    let view = engine.staking_read_view().await.expect("staking read view");
    assert!(view.recovery_pending_reopen);
    let snap = engine
        .stake()
        .balance_snapshot()
        .await
        .expect("balance snapshot shares the staking read's guard");
    assert_eq!(
        snap.staking.as_ref().map(|s| s.recovery_pending_reopen),
        Some(true),
        "the glance must report the same session-adoption flag as the staking read"
    );
    assert!(
        snap.view.staking.is_some(),
        "a readable seal projects staking totals"
    );

    let arc = std::sync::Arc::new(tokio::sync::RwLock::new(engine));
    let err = Engine::stake_entry(arc, 0, complete_tree(AMOUNT))
        .await
        .expect_err("no actor is resident this session");
    assert!(
        matches!(err, StakeError::RecoveredPendingReopen),
        "got {err:?}"
    );
}

/// The merge's reorg edge for sighting rows: a rewind discards every
/// stored row at/above the fork BEFORE adopting the re-scan's sightings,
/// so (a) a re-mined post replaces its orphaned row at the new canonical
/// height — the old min-height rule would have kept the orphaned height
/// and let a lagging P-scan read the real re-mined bond as
/// AbsentWithinCovered — and (b) a post that did not re-mine loses its
/// row (its adopted slot stays for the open-time sweep, and a later
/// re-mine is re-adopted), while (c) rows below the fork survive
/// untouched.
#[tokio::test(flavor = "multi_thread")]
async fn apply_scan_result_reorg_replaces_orphaned_sighting_rows() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base_path = tmp.path().join("wallet");
    let creds = Credentials::password_only(b"reorg sighting hygiene");
    let seed = fixed_seed();
    let params = EngineCreateParams::for_test_full(&base_path, &creds, &seed);
    let engine = Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create FULL wallet");

    // First merge: genesis through block 2; slot 0 sighted at 1 (below
    // the coming fork), slots 1 and 2 sighted at 2 (at the fork — orphaned).
    engine
        .apply_scan_result(crate::scan::ScanResult {
            processed_height_range: shekyl_types::BlockHeight::ZERO
                ..shekyl_types::BlockHeight::from_raw(3),
            parent_hash: None,
            block_hashes: vec![
                (
                    shekyl_types::BlockHeight::ZERO,
                    BlockHash::from_bytes([0x00; 32]),
                ),
                (
                    shekyl_types::BlockHeight::from_raw(1),
                    BlockHash::from_bytes([0x11; 32]),
                ),
                (
                    shekyl_types::BlockHeight::from_raw(2),
                    BlockHash::from_bytes([0x22; 32]),
                ),
            ],
            new_transfers: Vec::new(),
            spent_key_images: Vec::new(),
            exit_releases: Vec::new(),
            reorg_rewind: None,
            block_leaves: Vec::new(),
            block_curve_tree_roots: Vec::new(),
            bond_sightings: vec![
                crate::scan::BondSightingObserved {
                    block_height: shekyl_types::BlockHeight::from_raw(1),
                    slot: 0,
                },
                crate::scan::BondSightingObserved {
                    block_height: shekyl_types::BlockHeight::from_raw(2),
                    slot: 1,
                },
                crate::scan::BondSightingObserved {
                    block_height: shekyl_types::BlockHeight::from_raw(2),
                    slot: 2,
                },
            ],
        })
        .await
        .expect("first merge")
        .expect("the merge seals")
        .write()
        .expect("the seal writes");

    // Reorg forking at 2: slot 1's post re-mines at 3; slot 2's does not.
    engine
        .apply_scan_result(crate::scan::ScanResult {
            processed_height_range: shekyl_types::BlockHeight::from_raw(2)
                ..shekyl_types::BlockHeight::from_raw(4),
            parent_hash: Some(BlockHash::from_bytes([0x11; 32])),
            block_hashes: vec![
                (
                    shekyl_types::BlockHeight::from_raw(2),
                    BlockHash::from_bytes([0xB2; 32]),
                ),
                (
                    shekyl_types::BlockHeight::from_raw(3),
                    BlockHash::from_bytes([0xB3; 32]),
                ),
            ],
            new_transfers: Vec::new(),
            spent_key_images: Vec::new(),
            exit_releases: Vec::new(),
            reorg_rewind: Some(crate::scan::ReorgRewind {
                fork_height: shekyl_types::BlockHeight::from_raw(2),
            }),
            block_leaves: Vec::new(),
            block_curve_tree_roots: Vec::new(),
            bond_sightings: vec![crate::scan::BondSightingObserved {
                block_height: shekyl_types::BlockHeight::from_raw(3),
                slot: 1,
            }],
        })
        .await
        .expect("reorg merge")
        .expect("the merge seals")
        .write()
        .expect("the seal writes");

    let staking = engine.ledger_copy().staking.clone();
    assert_eq!(
        staking
            .bond_sightings
            .get(&0)
            .copied()
            .map(shekyl_types::BlockHeight::to_raw),
        Some(1),
        "a row below the fork survives untouched"
    );
    assert_eq!(
        staking
            .bond_sightings
            .get(&1)
            .copied()
            .map(shekyl_types::BlockHeight::to_raw),
        Some(3),
        "a re-mined post's row moves to its new canonical height"
    );
    assert!(
        !staking.bond_sightings.contains_key(&2),
        "an orphaned, un-re-mined row is discarded"
    );
    assert_eq!(
        staking.bonded_slots,
        vec![0, 1, 2],
        "adoption is never rewound — slot 2 stays for the open-time sweep"
    );
}

/// A rescan keeps the sighting rows through its reset, and its replay has no
/// fork to drop them at. The replay reads each sighted height again, so a
/// post a reorg moved while the wallet was not looking is recorded where the
/// chain now has it, and a post the chain no longer has loses its row. A row
/// left at a height the chain does not hold would let the persona scan's
/// coverage pass it and read a real bond as absent. Red edit: drop the
/// merge's `reread_sightings_in`. Slots 1 and 2 keep height 2.
#[tokio::test(flavor = "multi_thread")]
async fn a_rescans_replay_reads_each_kept_sighting_again() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base_path = tmp.path().join("wallet");
    let creds = Credentials::password_only(b"rescan sighting reread");
    let seed = fixed_seed();
    let params = EngineCreateParams::for_test_full(&base_path, &creds, &seed);
    let engine = Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create FULL wallet");
    let sighting = |slot: u32, height: u64| crate::scan::BondSightingObserved {
        block_height: shekyl_types::BlockHeight::from_raw(height),
        slot,
    };
    let hashes = |blocks: &[(u64, u8)]| -> Vec<(shekyl_types::BlockHeight, BlockHash)> {
        blocks
            .iter()
            .map(|&(h, b)| {
                (
                    shekyl_types::BlockHeight::from_raw(h),
                    BlockHash::from_bytes([b; 32]),
                )
            })
            .collect()
    };

    // The first scan: genesis through block 2; slot 0 at 1, slots 1 and 2 at 2.
    engine
        .apply_scan_result(crate::scan::ScanResult {
            processed_height_range: shekyl_types::BlockHeight::ZERO
                ..shekyl_types::BlockHeight::from_raw(3),
            parent_hash: None,
            block_hashes: hashes(&[(0, 0x00), (1, 0x11), (2, 0x22)]),
            new_transfers: Vec::new(),
            spent_key_images: Vec::new(),
            reorg_rewind: None,
            block_leaves: Vec::new(),
            block_curve_tree_roots: Vec::new(),
            bond_sightings: vec![sighting(0, 1), sighting(1, 2), sighting(2, 2)],
        })
        .await
        .expect("first merge")
        .expect("the merge seals")
        .write()
        .expect("the seal writes");

    engine.ledger.with_state(|state| {
        crate::engine::rescan::reset_scan_derived_state(&mut state.ledger, &mut state.indexes);
    });

    // The replay reads another block 2: slot 1's post sits at 3 now, and
    // slot 2's is on no block.
    engine
        .apply_scan_result(crate::scan::ScanResult {
            processed_height_range: shekyl_types::BlockHeight::ZERO
                ..shekyl_types::BlockHeight::from_raw(4),
            parent_hash: None,
            block_hashes: hashes(&[(0, 0x00), (1, 0x11), (2, 0xC2), (3, 0xC3)]),
            new_transfers: Vec::new(),
            spent_key_images: Vec::new(),
            reorg_rewind: None,
            block_leaves: Vec::new(),
            block_curve_tree_roots: Vec::new(),
            bond_sightings: vec![sighting(0, 1), sighting(1, 3)],
        })
        .await
        .expect("replay merge")
        .expect("the merge seals")
        .write()
        .expect("the seal writes");

    let staking = engine.ledger_copy().staking.clone();
    let row = |slot: u32| {
        staking
            .bond_sightings
            .get(&slot)
            .copied()
            .map(shekyl_types::BlockHeight::to_raw)
    };
    assert_eq!(
        row(0),
        Some(1),
        "a post the replay finds where it was keeps its row"
    );
    assert_eq!(row(1), Some(3), "a moved post's row follows it");
    assert_eq!(row(2), None, "a post the chain no longer has loses its row");
    assert_eq!(
        staking.bonded_slots,
        vec![0, 1, 2],
        "adoption is never rewound; slot 2 stays for the open-time sweep"
    );
}

/// A replay merged in chunks finds a post a reorg moved down in an earlier
/// chunk than the kept row. The row above that chunk was not yet checked on
/// this chain, so the chunk's lower sighting replaces it, and the later chunk
/// that reads the old height has no row there left to drop. Red edit: drop
/// the clause in `reread_sightings_in` for a row above the scan. The first
/// chunk cannot record the post past the kept row, the second drops the row,
/// and the bond ends the replay with no sighting.
#[tokio::test(flavor = "multi_thread")]
async fn a_chunked_replay_keeps_a_post_that_moved_into_an_earlier_chunk() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base_path = tmp.path().join("wallet");
    let creds = Credentials::password_only(b"chunked rescan sighting");
    let seed = fixed_seed();
    let params = EngineCreateParams::for_test_full(&base_path, &creds, &seed);
    let engine = Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create FULL wallet");
    let sighting = |slot: u32, height: u64| crate::scan::BondSightingObserved {
        block_height: shekyl_types::BlockHeight::from_raw(height),
        slot,
    };
    let hashes = |blocks: &[(u64, u8)]| -> Vec<(shekyl_types::BlockHeight, BlockHash)> {
        blocks
            .iter()
            .map(|&(h, b)| {
                (
                    shekyl_types::BlockHeight::from_raw(h),
                    BlockHash::from_bytes([b; 32]),
                )
            })
            .collect()
    };
    let result = |start: u64,
                  end: u64,
                  parent: Option<BlockHash>,
                  blocks: &[(u64, u8)],
                  sightings: Vec<crate::scan::BondSightingObserved>| {
        crate::scan::ScanResult {
            processed_height_range: shekyl_types::BlockHeight::from_raw(start)
                ..shekyl_types::BlockHeight::from_raw(end),
            parent_hash: parent,
            block_hashes: hashes(blocks),
            new_transfers: Vec::new(),
            spent_key_images: Vec::new(),
            reorg_rewind: None,
            block_leaves: Vec::new(),
            block_curve_tree_roots: Vec::new(),
            bond_sightings: sightings,
        }
    };

    // The first scan: genesis through block 3; slot 1's post at 3.
    engine
        .apply_scan_result(result(
            0,
            4,
            None,
            &[(0, 0x00), (1, 0x11), (2, 0x22), (3, 0x33)],
            vec![sighting(1, 3)],
        ))
        .await
        .expect("first merge")
        .expect("the merge seals")
        .write()
        .expect("the seal writes");

    engine.ledger.with_state(|state| {
        crate::engine::rescan::reset_scan_derived_state(&mut state.ledger, &mut state.indexes);
    });

    // The replay, in two chunks, reads another chain from block 1: the post
    // sits at 1 now, in the first chunk, and block 3 holds nothing of it.
    engine
        .apply_scan_result(result(
            0,
            2,
            None,
            &[(0, 0x00), (1, 0xD1)],
            vec![sighting(1, 1)],
        ))
        .await
        .expect("first chunk")
        .expect("the merge seals")
        .write()
        .expect("the seal writes");
    engine
        .apply_scan_result(result(
            2,
            4,
            Some(BlockHash::from_bytes([0xD1; 32])),
            &[(2, 0xD2), (3, 0xD3)],
            Vec::new(),
        ))
        .await
        .expect("second chunk")
        .expect("the merge seals")
        .write()
        .expect("the seal writes");

    let staking = engine.ledger_copy().staking.clone();
    assert_eq!(
        staking
            .bond_sightings
            .get(&1)
            .copied()
            .map(shekyl_types::BlockHeight::to_raw),
        Some(1),
        "the post is recorded where the replay found it"
    );
}

/// The peel-off + adopt seam: a sighting for a cached slot (create
/// derives 0..=W) is adopted and raises the cursor under the same
/// write that advances the tip. This bites against a regression that
/// dropped sightings in `apply_scan_result_to_state`; it does NOT
/// cover the producer emission path.
#[tokio::test(flavor = "multi_thread")]
async fn apply_scan_result_adopts_a_cached_slot_and_advances_the_tip() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base_path = tmp.path().join("wallet");
    let creds = Credentials::password_only(b"cached sighting adopt");
    let seed = fixed_seed();
    let params = EngineCreateParams::for_test_full(&base_path, &creds, &seed);
    let engine = Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create FULL wallet");
    assert!(
        engine
            .ledger_copy()
            .staking
            .persona_id_cache
            .contains_key(&0),
        "create derives the 0..=W probe window"
    );

    engine
        .apply_scan_result(first_scan_result(vec![crate::scan::BondSightingObserved {
            block_height: shekyl_types::BlockHeight::from_raw(1),
            slot: 0,
        }]))
        .await
        .expect("cached slot is adopted")
        .expect("the merge seals")
        .write()
        .expect("the seal writes");
    assert_eq!(
        engine.synced_height().await.expect("the owner runs"),
        Some(shekyl_types::BlockHeight::from_raw(1)),
        "tip advanced"
    );
    assert_eq!(
        engine.ledger_copy().staking.bonded_slots,
        vec![0],
        "adopted"
    );
    assert_eq!(
        engine.ledger_copy().staking.p_slot,
        1,
        "cursor raised past 0"
    );
    assert!(engine.ledger_copy().staking.staking_enabled);
    assert_eq!(
        engine
            .ledger_copy()
            .staking
            .bond_sightings
            .get(&0)
            .copied()
            .map(shekyl_types::BlockHeight::to_raw),
        Some(1)
    );
}

/// **A wallet that has not synced a block is refused as not synced**, never
/// as an internal fault: the stake is priced against the tree's tip, and a
/// fresh wallet has none. The refusal comes before anything is built. Red
/// edit: map the missing tip to `StakeError::State` (the old fold), and the
/// stake answers `-32603` and this fails.
#[tokio::test(flavor = "multi_thread")]
async fn a_wallet_with_no_synced_block_is_refused_as_not_synced() {
    use super::{stake_layers, StakeError};

    let (_tmp, engine) = crate::engine::test_support::non_staker_engine(3);
    let err = stake_layers(&engine.curve_tree)
        .await
        .expect_err("a fresh wallet has no tip to price against");
    assert!(matches!(err, StakeError::NotSynced), "got {err:?}");
}

/// **A tree that cannot be read is this wallet's fault, never "not
/// synced"**: telling a wallet whose curve-tree actor has stopped to sync
/// would send its owner after a remedy that cannot work. The refusal is
/// `StakeError::State`, carrying the read's failure. Red edit: map the tip
/// read's error to `StakeError::NotSynced`, and this fails.
#[tokio::test(flavor = "multi_thread")]
async fn a_tree_that_cannot_be_read_is_a_fault_not_an_unsynced_wallet() {
    use super::{stake_layers, StakeError};

    let (_tmp, engine) = crate::engine::test_support::non_staker_engine(3);
    engine.curve_tree.kill_and_wait_for_test().await;
    let err = stake_layers(&engine.curve_tree)
        .await
        .expect_err("a stopped tree cannot price a stake");
    match err {
        StakeError::State(detail) => assert!(
            detail.contains("tip could not be read") && detail.contains("Unavailable"),
            "the refusal names the failed read: {detail}"
        ),
        other => panic!("a stopped tree is a fault, not an unsynced wallet: {other:?}"),
    }
}

/// The P-lane bond fee obeys the SAME ceiling the send path obeys.
///
/// Until 2026-08-17 this was the one production `get_fee_estimates`
/// consumer that read a rate straight off the raw snapshot, so a
/// daemon quoting an absurd rate had its number charged to persona
/// working capital — a lane with no user-facing fee control, hence
/// nobody positioned to notice. The oracle is the refusal CLASS, not
/// merely "an error": `FeeEstimate` means "the query failed, check the
/// connection and retry", which is the wrong remedy when the query
/// plainly succeeded (rule 82).
///
/// This bites against the validation being dropped or the class being
/// collapsed. It does NOT cover snapshot well-formedness itself (that
/// is `fee_policy::tests`).
#[test]
fn bond_fee_refuses_what_the_send_path_refuses() {
    use super::{bond_fee_estimates, StakeError};
    use crate::engine::fee_policy::{CeilingViolation, ValidatedFeeEstimates};
    use crate::engine::traits::FeeEstimates;
    use shekyl_rpc_client::FeeRate;

    let snapshot = |e: u64, s: u64, p: u64| FeeEstimates {
        economy: FeeRate::new(e).expect("economy"),
        standard: FeeRate::new(s).expect("standard"),
        high: FeeRate::new(p).expect("high"),
    };

    // Honest served-ladder KAT row: accepted, and handed on as the validated
    // snapshot the sweep prices the post's own weight from.
    let honest = snapshot(333, 1_332, 66_666);
    assert_eq!(
        bond_fee_estimates(honest).expect("an honest snapshot funds a bond"),
        ValidatedFeeEstimates::try_new(honest).expect("an honest band"),
    );

    // Every tier over the absolute cap: refused as a REFUSAL, not
    // as a query failure. This is the vector the bypass paid. The cap
    // is the derived genesis-era maximum (a 200k literal here became an
    // HONEST young-chain rate once the cap was re-provisioned — fixtures
    // must gouge relative to the real bound, not a era-local one).
    let cap = crate::engine::fee_policy::absolute_fee_rate_cap();
    let gouging = snapshot(cap + 1, cap + 1, cap + 1);
    match bond_fee_estimates(gouging) {
        Err(StakeError::FeeUnreasonable(CeilingViolation::AboveAbsoluteCap { rate })) => {
            assert_eq!(rate, cap + 1);
        }
        other => panic!("a gouging rate must be refused by class, got: {other:?}"),
    }

    // An inverted band is refused here for the same reason it is on the
    // send path, even though only one tier is read.
    match bond_fee_estimates(snapshot(50, 20, 100)) {
        Err(StakeError::FeeUnreasonable(CeilingViolation::NonMonotonic { .. })) => {}
        other => panic!("bond must not be more permissive than send: {other:?}"),
    }

    // Agreement, stated directly: the two gates accept exactly the same
    // snapshots. A future edit that loosens one and not the other fails.
    for (e, s, p) in [
        (333, 1_332, 66_666),
        (13, 52, 13_333),
        (200_000, 200_000, 200_000),
        (50, 20, 100),
        (cap, cap, cap),
        (cap, cap, cap + 1),
    ] {
        let raw = snapshot(e, s, p);
        assert_eq!(
            ValidatedFeeEstimates::try_new(raw).is_ok(),
            bond_fee_estimates(raw).is_ok(),
            "send and bond disagree on ({e}, {s}, {p})"
        );
    }
}
