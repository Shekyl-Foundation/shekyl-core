// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pending file exists only while a stake, claim, drain or release is
//! unfinished (Rick, 2026-12-19). These tests drive that lifetime through
//! the wallet's own files and the dispatch driver.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use shekyl_engine_file::WalletFile;
use shekyl_engine_state::PendingPostBlock;
use shekyl_types::{BlockHeight, PCanonicalId};
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;

use crate::engine::pscan::dispatch::{DispatchConfig, DispatchDriver};
use crate::engine::pscan::offer::SealedBroadcast;
use crate::engine::pscan::pending_file::WalletFilePendingSealStore;
use crate::engine::signer::SoloSigner;
use crate::engine::test_support::dummy_daemon;
use crate::engine::Engine;

/// A signing seam these tests never ask to sign.
struct NoSigner;

impl crate::engine::pscan::dispatch::BondPlanSigner for NoSigner {
    async fn sign_at_due(
        &self,
        _persona: shekyl_types::PCanonicalId,
        _tip: shekyl_types::ChainCount,
    ) -> crate::engine::bond_plan::PlanAttempt {
        crate::engine::bond_plan::PlanAttempt::Raced
    }

    async fn drain_ended(
        &self,
        _p_slot: shekyl_types::PSlot,
        _persona: shekyl_types::PCanonicalId,
    ) {
    }

    async fn persona_ended(&self, _p_slot: shekyl_types::PSlot) {}

    async fn persona_serving(&self, _p_slot: shekyl_types::PSlot) {}

    fn onion_confirmed(&self, _p_slot: shekyl_types::PSlot) -> bool {
        false
    }

    async fn slot_retired(&self, _p_slot: shekyl_types::PSlot) {}

    async fn funding_fates(
        &self,
        _txs: std::collections::BTreeSet<shekyl_types::TxHash>,
    ) -> Result<
        std::collections::BTreeMap<shekyl_types::TxHash, shekyl_engine_state::FundingFate>,
        crate::engine::ledger_owner::LedgerStopped,
    > {
        Ok(std::collections::BTreeMap::new())
    }

    async fn resend_funding(&self, _tx: shekyl_types::TxHash) {}
}

/// Accepts every hand-off. These tests never send.
struct AcceptingBroadcast;

impl SealedBroadcast for Arc<AcceptingBroadcast> {
    async fn submit_bound(
        &self,
        _handoff: crate::engine::transaction_submitter::BoundForSend,
    ) -> Result<
        crate::engine::transaction_submitter::SubmitSuccess,
        crate::engine::transaction_submitter::BroadcastSubmitError,
    > {
        Ok(
            crate::engine::transaction_submitter::SubmitSuccess::Broadcast {
                hash: shekyl_types::TxHash::from_bytes([0u8; 32]),
                kind: crate::engine::transaction_submitter::BroadcastKind::Accepted,
            },
        )
    }
}

/// A persona for a lifetime test.
fn who(byte: u8) -> PCanonicalId {
    PCanonicalId::from_bytes([byte; 32])
}

/// A claim that reserves `spent_gindexes`, referenced at height 1,000.
fn lifetime_claim(byte: u8, spent_gindexes: &[u64]) -> shekyl_engine_state::PendingEmissionClaim {
    shekyl_engine_state::PendingEmissionClaim {
        persona: who(byte),
        tx_bytes: vec![byte; 4],
        spent_gindexes: spent_gindexes
            .iter()
            .copied()
            .map(shekyl_types::GlobalOutputIndex::from_raw)
            .collect(),
        state: shekyl_engine_state::PendingPostState::Pending,
        reference_height: BlockHeight::from_raw(1_000),
        terminal: None,
    }
}

/// The stake of persona 1, sent and reserving output 1, referenced at height
/// 1,000.
fn lifetime_post() -> shekyl_engine_state::PendingBondPost {
    use shekyl_types::{ChainCount, GlobalOutputIndex, PSlot};
    shekyl_engine_state::PendingBondPost {
        wait: None,
        p_slot: PSlot::from_raw(3),
        persona: who(1),
        tx_bytes: vec![1; 4],
        posture: shekyl_engine_state::PlannedPosture::SupportCompleteTree,
        due: ChainCount::from_raw(1_005),
        funded_through: BlockHeight::from_raw(990),
        funding_gindexes: vec![GlobalOutputIndex::from_raw(1)],
        state: shekyl_engine_state::PendingPostState::Dispatched {
            at: ChainCount::from_raw(1_006),
            attempts: 1,
        },
        reference_height: BlockHeight::from_raw(1_000),
        terminal: None,
    }
}

/// The dispatch driver over the wallet's own staking files.
async fn lifetime_driver(
    engine: &RwLock<Engine<SoloSigner>>,
) -> DispatchDriver<WalletFilePendingSealStore, Arc<AcceptingBroadcast>, NoSigner> {
    let engine = engine.read().await;
    DispatchDriver::new(
        WalletFilePendingSealStore::new(engine.sealed_files()),
        Arc::new(AcceptingBroadcast),
        NoSigner,
        DispatchConfig {
            alarm_horizon_blocks: shekyl_types::BlockCount::from_raw(100),
            dispersal_bound: Duration::ZERO,
            reorg_depth: shekyl_types::BlockCount::from_raw(720),
        },
        engine.pending_gate.clone(),
    )
}

/// Rewrite the closed wallet at `base` as another version of it would have
/// left it: whatever staking files are there carry the next format version.
/// Returns whether a pending file was there.
fn write_as_the_next_version(base: &std::path::Path, network: shekyl_address::Network) -> bool {
    let (file, _outcome) = WalletFile::open(
        base,
        b"correct horse battery staple",
        network,
        shekyl_engine_file::SafetyOverrides::none(),
    )
    .expect("the wallet's file opens");
    let key = crate::engine::sealing_keys::state_wrap_key_from_wallet_file(&file);
    let key = key.as_bytes();
    // The version is the first varint of both bodies, and one byte long.
    let bump = |mut body: Vec<u8>| {
        assert!(body[0] < 0x7f);
        body[0] += 1;
        body
    };
    if let Some(body) = file.open_staking_outcomes(key).expect("the endings open") {
        file.save_staking_outcomes(key, &bump(body)) // pending-post-write-allow
            .expect("write the endings");
    }
    let pending = file.open_pending_posts(key).expect("the records open");
    let was_there = pending.is_some();
    if let Some(body) = pending {
        file.save_pending_posts(key, &bump(body)) // pending-post-write-allow
            .expect("write the records");
    }
    was_there
}

/// The pending file exists only while it holds a live entry (Rick,
/// 2026-12-19). A wallet whose stake has posted and whose claims are over,
/// one settled and one that reserved nothing and reached its end date, has
/// none; the endings are still reported; and after the format changes the
/// wallet opens as before.
///
/// Red edit: keep writing the empty block (drop the `has_live_entry` test in
/// `save_pending_records`). The file is then still there, and the reopen
/// refuses it.
#[tokio::test(flavor = "multi_thread")]
async fn a_wallet_with_nothing_in_progress_keeps_no_pending_file_and_opens_after_a_bump() {
    use crate::engine::pscan::dispatch::DispatchTick;
    use crate::engine::test_support::{staker_engine, test_creds};
    use shekyl_engine_state::pending_post_block::{RecordKind, SealAdmission};
    use shekyl_types::ChainCount;

    let (tmp, engine) = staker_engine(3, 41).await;
    let base = tmp.path().join("wallet");
    let network = engine.network();
    let arc = Arc::new(RwLock::new(engine));
    let pending_path = arc.read().await.persistence().pending_path().to_path_buf();
    assert!(!pending_path.exists(), "a staker with nothing in progress");

    let store = arc.read().await.pending_store();
    store
        .mutate(|block| {
            let g = block.generation();
            assert_eq!(block.seal_post(lifetime_post(), g), SealAdmission::Admit);
            for claim in [lifetime_claim(2, &[2]), lifetime_claim(3, &[])] {
                assert_eq!(
                    block.seal_claim(claim, ChainCount::from_raw(1_006), g),
                    SealAdmission::Admit
                );
            }
            (true, ())
        })
        .await
        .expect("the records are saved");
    assert!(pending_path.exists(), "a stake and two claims in progress");

    let mut driver = lifetime_driver(&arc).await;
    driver
        .on_tick(
            ChainCount::from_raw(2_000),
            crate::engine::pscan::dispatch::TickEvidence {
                scan: &crate::engine::pscan::end_date::test_scan::scan_of(
                    1_100,
                    &std::collections::BTreeSet::new(),
                    &[who(1)].into(),
                ),
                funding: &BTreeMap::new(),
                retired: &std::collections::BTreeSet::new(),
                own_coin_slots: &std::collections::BTreeSet::new(),
            },
            &CancellationToken::new(),
        )
        .await
        .expect("the tick that ends all three");
    assert!(
        !pending_path.exists(),
        "nothing is in progress, so there is no pending file"
    );
    let ended: Vec<_> = arc
        .read()
        .await
        .sealed_staking_records()
        .expect("the staking files read")
        .1
        .expect("the claim that did not land is reported")
        .outcomes()
        .iter()
        .map(|o| (o.kind, o.persona))
        .collect();
    assert_eq!(ended, vec![(RecordKind::Claim, who(3))]);

    drop((driver, store));
    let engine = Arc::try_unwrap(arc)
        .unwrap_or_else(|_| panic!("the test holds the only reference to the engine"))
        .into_inner();
    engine.close(&test_creds()).await.expect("close the wallet");

    let pending_was_there = write_as_the_next_version(&base, network);
    let reopened = Engine::<SoloSigner>::open_full(
        &base,
        &test_creds(),
        network,
        dummy_daemon(),
        shekyl_engine_file::SafetyOverrides::none(),
    )
    .expect("a wallet with nothing in progress opens after a format change")
    .into_wallet();
    assert!(!pending_was_there);
    assert!(
        reopened
            .sealed_staking_records()
            .expect("endings of another version never fail a read")
            .1
            .is_none(),
        "endings this version cannot read are reported as none"
    );
    reopened.close(&test_creds()).await.expect("close again");
}

/// A stake that was sent and never landed is the only thing in progress: the
/// pending file outlives the stake, because the drain of its funding is still
/// owed, and goes only once that drain is recorded, with the persona retired.
///
/// Red edit: drop `ended_plans` from `has_live_entry`. The file goes in the
/// tick that ends the stake, and with it the only record of the drain.
#[tokio::test(flavor = "multi_thread")]
async fn a_stake_that_never_landed_keeps_the_pending_file_until_its_drain_is_recorded() {
    use crate::engine::pscan::dispatch::{DispatchTick, TickEvidence};
    use shekyl_engine_state::pending_post_block::{PlanEnding, RecordKind, SealAdmission};
    use shekyl_types::{ChainCount, GlobalOutputIndex};
    use std::collections::BTreeSet;

    let (_tmp, engine) = crate::engine::test_support::staker_engine(3, 45).await;
    let arc = Arc::new(RwLock::new(engine));
    let pending_path = arc.read().await.persistence().pending_path().to_path_buf();
    let store = arc.read().await.pending_store();
    store
        .mutate(|block| {
            let g = block.generation();
            assert_eq!(block.seal_post(lifetime_post(), g), SealAdmission::Admit);
            (true, ())
        })
        .await
        .expect("the stake is saved");
    let mut driver = lifetime_driver(&arc).await;

    // (the stake's coin is unspent, the persona is retired, what is left)
    for (unspent, retired, ended_plans) in [(true, false, 1), (false, false, 1), (false, true, 0)] {
        let live_funding: BTreeSet<_> = unspent
            .then(|| GlobalOutputIndex::from_raw(1))
            .into_iter()
            .collect();
        let retired: BTreeSet<_> = retired.then(|| who(1)).into_iter().collect();
        driver
            .on_tick(
                ChainCount::from_raw(2_000),
                TickEvidence {
                    scan: &crate::engine::pscan::end_date::test_scan::scan_of(
                        1_100,
                        &live_funding,
                        &BTreeSet::new(),
                    ),
                    funding: &BTreeMap::new(),
                    retired: &retired,
                    own_coin_slots: &std::collections::BTreeSet::new(),
                },
                &CancellationToken::new(),
            )
            .await
            .expect("the tick");
        let block = store.read(Clone::clone).await.expect("the records read");
        assert!(block.posts().is_empty(), "past its end date");
        let owed: Vec<_> = block
            .ended_plans()
            .iter()
            .map(|p| (p.persona, p.ending))
            .collect();
        assert_eq!(owed, vec![(who(1), PlanEnding::NeverLanded); ended_plans]);
        assert_eq!(pending_path.exists(), ended_plans > 0);
    }
    let endings = arc
        .read()
        .await
        .sealed_staking_records()
        .expect("the staking files read")
        .1
        .expect("the ending outlives the file");
    assert_eq!(
        endings
            .outcomes()
            .iter()
            .map(|o| (o.kind, o.persona))
            .collect::<Vec<_>>(),
        vec![(RecordKind::Post, who(1))]
    );
}

/// An assembly that read its snapshot before the pending file went is still
/// refused as stale after it: the release counter outlives the file.
///
/// Red edit: drop `raise_generation` in `PendingPostStore::load`. The absent
/// file then reads as a block that never released anything, and the seal over
/// inputs the settled claim spent is admitted.
#[tokio::test(flavor = "multi_thread")]
async fn a_snapshot_from_before_the_pending_file_went_is_stale() {
    use shekyl_engine_state::pending_post_block::SealAdmission;
    use shekyl_types::ChainCount;

    let (_tmp, engine) = crate::engine::test_support::staker_engine(3, 43).await;
    let store = engine.pending_store();
    let at = ChainCount::from_raw(1_006);
    store
        .mutate(|block| {
            let g = block.generation();
            (
                block.seal_claim(lifetime_claim(2, &[2]), at, g) == SealAdmission::Admit,
                (),
            )
        })
        .await
        .expect("the claim is saved");
    let snapshot = store
        .read(PendingPostBlock::generation)
        .await
        .expect("the assembly's snapshot");
    store
        .mutate(|block| (block.remove_claim(&who(2)).is_some(), ()))
        .await
        .expect("the claim settles");
    assert!(!engine.persistence().pending_path().exists());

    let stale = store
        .mutate(|block| {
            let admitted = block.seal_claim(lifetime_claim(4, &[2]), at, snapshot);
            (admitted == SealAdmission::Admit, admitted)
        })
        .await
        .expect("the store reads");
    assert_eq!(stale, SealAdmission::Stale);
}

/// A save that stopped after the endings and before the records leaves both:
/// the record is live, so it is not reported as ended, and when it does end
/// there is one ending. Endings that do not read stop nothing, and the next
/// one to be written replaces them.
///
/// Red edit: drop the filter in `PendingPostBlock::with_endings`.
#[tokio::test(flavor = "multi_thread")]
async fn a_save_that_stopped_between_the_two_files_reports_the_record_once() {
    use shekyl_engine_state::pending_post_block::SealAdmission;
    use shekyl_types::ChainCount;

    let (_tmp, engine) = crate::engine::test_support::staker_engine(3, 44).await;
    let key = *engine.state_wrap_key().as_bytes();
    let store = engine.pending_store();
    let end = |block: &mut PendingPostBlock| {
        block
            .release_ended(
                &crate::engine::pscan::end_date::test_scan::scan_of(
                    1_100,
                    &std::collections::BTreeSet::new(),
                    &std::collections::BTreeSet::new(),
                ),
                BlockHeight::from_raw(1_100),
            )
            .released
            .len()
    };
    let mut ended = store
        .mutate(|block| {
            let g = block.generation();
            assert_eq!(
                block.seal_claim(lifetime_claim(2, &[]), ChainCount::from_raw(1_006), g),
                SealAdmission::Admit
            );
            (true, block.clone())
        })
        .await
        .expect("the claim is saved");
    assert_eq!(end(&mut ended), 1);
    engine
        .persistence()
        .save_staking_outcomes(&key, &ended.endings().to_postcard_bytes().expect("encode")) // pending-post-write-allow
        .expect("the endings alone are saved");

    let (live, reported) = store
        .read(|block| (block.claims().len(), block.outcomes().len()))
        .await
        .expect("read");
    assert_eq!((live, reported), (1, 0), "the claim has not ended");

    let outcomes = engine.persistence().staking_outcomes_path().to_path_buf();
    std::fs::write(outcomes, b"damaged").expect("damage the endings");
    let released = store
        .mutate(|block| (true, end(block)))
        .await
        .expect("unreadable endings stop no save");
    assert_eq!(released, 1);
    assert!(!engine.persistence().pending_path().exists());
    let reported = store
        .read(|block| block.outcomes().len())
        .await
        .expect("read");
    assert_eq!(
        reported, 1,
        "the claim ended once, and the file reads again"
    );
}
