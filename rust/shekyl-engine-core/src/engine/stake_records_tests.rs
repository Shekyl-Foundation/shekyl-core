// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

#![cfg(test)]

//! The wallet's staking records are decoded once, by its open
//! (`stake_lifecycle/opened.rs`; `STAKE_LIFECYCLE.md` `SLO-2`; Rick,
//! 2027-01-02), and records that did not load refuse every staking ask
//! with their own cause.

use std::sync::Arc;

use shekyl_engine_state::pending_post_block::{OutcomeKind, RecordKind, StakingOutcome};
use shekyl_engine_state::{PendingEmissionClaim, PendingPostState};
use shekyl_types::{BlockHeight, ChainCount, PCanonicalId, PSlot};
use shekyl_units::AtomicUnits;
use tokio::sync::RwLock;

use crate::engine::test_support::{
    edit_pending, edit_pending_file, ledger_verified_through, non_staker_engine, read_pending,
    reopen_after, staker_engine, start_staking, PendingFixtureBlock as _,
};
use crate::engine::{
    AcknowledgeOutcomeError, CollectUnstakedError, Engine, OpenStakeError, SoloSigner, StakeError,
    StakeRecordsFault, StakeRequest, StakingReadError, UnstakeError,
};
use crate::StakeFacade;

/// The height the fixtures' wallets have verified through.
const VERIFIED: BlockHeight = BlockHeight::from_raw(1_000);

type Wallet = Arc<RwLock<Engine<SoloSigner>>>;

/// An ended claim, as the stake lifecycle's owner writes one.
fn an_ending() -> StakingOutcome {
    StakingOutcome {
        kind: RecordKind::Claim,
        persona: PCanonicalId::from_bytes([0x71; 32]),
        outcome: OutcomeKind::EndedUnconfirmed(None),
        at_height: VERIFIED,
        sent: true,
    }
}

/// The endings the wallet's owner would clear for the user now.
async fn acknowledge(wallet: &Wallet) -> Result<usize, AcknowledgeOutcomeError> {
    StakeFacade::acknowledge_staking_outcome(Arc::clone(wallet), RecordKind::Claim, VERIFIED).await
}

/// The wallet out of its lock, once its scan has stopped.
fn sole(wallet: Wallet) -> Engine<SoloSigner> {
    Arc::try_unwrap(wallet)
        .unwrap_or_else(|_| panic!("the stopped scan left the wallet to its one holder"))
        .into_inner()
}

/// **A session reads the pending file once, at its open.** A staker opens
/// with no staking records, and an ending reaches its file after the open.
/// The owner's load, at the start of staking, reads what the open read and
/// not the file: it holds no ending to clear, while the file holds one.
/// The next session's open reads the file, and its owner clears the
/// ending.
///
/// Red edit: read the file in the feed's `Sources::read`
/// (`pscan/owner_feed.rs`) in place of the stake engine's records, and the
/// first session clears one.
#[tokio::test(flavor = "multi_thread")]
async fn the_owners_load_reads_what_the_open_read_and_never_the_file_again() {
    let (tmp, engine) = staker_engine(3, 61).await;
    let base = tmp.path().join("wallet");
    ledger_verified_through(&engine, VERIFIED.to_raw());
    edit_pending_file(&engine, |block| block.put_ending(an_ending())).await;

    let wallet = Arc::new(RwLock::new(engine));
    let scan = start_staking(&wallet).await;
    assert_eq!(
        acknowledge(&wallet).await.expect("the owner is loaded"),
        0,
        "the owner loaded the open's records, which held no ending"
    );
    assert_eq!(
        read_pending(&*wallet.read().await, |saved| saved.outcomes().len()).await,
        1,
        "the file holds the ending the session did not read"
    );
    scan.shutdown().await;

    let engine = reopen_after(sole(wallet), &base, |_| {}).await;
    ledger_verified_through(&engine, VERIFIED.to_raw());
    let wallet = Arc::new(RwLock::new(engine));
    let _scan = start_staking(&wallet).await;
    assert_eq!(
        acknowledge(&wallet).await.expect("the owner is loaded"),
        1,
        "the next open read the file, and its owner loaded the ending"
    );
}

/// **A pending file that does not read refuses every staking ask with that
/// cause, and the wallet still opens**, with a stake engine and without
/// one. Stake, the open stake's quote, agreement and cancel, unstake, the
/// acknowledgement and the staking read each answer that the records did
/// not load, as unreadable; none answers that the wallet is not synced,
/// that it is no staker, or that it has nothing staked. The balance is
/// still answered, with its staking fields absent. Collecting from the
/// exit keys reads no record and is not refused by it.
///
/// Red edits: answer `None` from `Engine::staking_unloaded` for a wallet
/// with no stake engine, and that wallet's unstake is `NotStaker`; drop
/// the check from `Engine::stake_entry`, and that wallet's stake is
/// `NoStakeEngine`.
#[tokio::test(flavor = "multi_thread")]
async fn records_that_did_not_read_refuse_every_staking_ask_with_that_cause() {
    for staker in [true, false] {
        let (tmp, engine) = if staker {
            staker_engine(3, 62).await
        } else {
            non_staker_engine(63)
        };
        let base = tmp.path().join("wallet");
        let engine = reopen_after(engine, &base, |pending| {
            std::fs::write(pending, b"not a file this wallet sealed").expect("the file is written");
        })
        .await;
        assert_eq!(
            engine.has_stake_engine(),
            staker,
            "the wallet opens as what its ledger says it is"
        );
        let unreadable =
            |fault: &StakeRecordsFault| matches!(fault, StakeRecordsFault::Unreadable(_));
        assert!(
            engine.staking_unloaded().as_ref().is_some_and(unreadable),
            "staker {staker}: {:?}",
            engine.staking_unloaded()
        );
        ledger_verified_through(&engine, VERIFIED.to_raw());
        let wallet = Arc::new(RwLock::new(engine));
        let _scan = StakeFacade::start_pscan_if_staker(Arc::clone(&wallet))
            .await
            .expect("the wallet's staking starts");

        let request = StakeRequest::SupportCompleteTree {
            amount: AtomicUnits::from_raw(1_000_000_000_000),
        };
        let stake = StakeFacade::stake(Arc::clone(&wallet), 4, request)
            .await
            .expect_err("a stake over unread records");
        assert!(
            matches!(&stake, StakeError::RecordsNotLoaded(fault) if unreadable(fault)),
            "staker {staker}: {stake:?}"
        );
        let open = |refused: OpenStakeError| {
            assert!(
                matches!(
                    &refused,
                    OpenStakeError::Stake(StakeError::RecordsNotLoaded(fault)) if unreadable(fault)
                ),
                "staker {staker}: {refused:?}"
            );
        };
        open(
            StakeFacade::open_stake_quote(Arc::clone(&wallet))
                .await
                .expect_err("the open stake's quote over unread records"),
        );
        open(
            StakeFacade::confirm_stake(Arc::clone(&wallet), AtomicUnits::from_raw(1))
                .await
                .expect_err("an agreement over unread records"),
        );
        open(
            StakeFacade::cancel_stake(Arc::clone(&wallet))
                .await
                .expect_err("a cancel over unread records"),
        );
        let unstake = StakeFacade::unstake(Arc::clone(&wallet))
            .await
            .expect_err("an unstake over unread records");
        assert!(
            matches!(&unstake, UnstakeError::RecordsNotLoaded(fault) if unreadable(fault)),
            "staker {staker}: {unstake:?}"
        );
        let ack = acknowledge(&wallet)
            .await
            .expect_err("an acknowledgement over unread records");
        assert!(
            matches!(&ack, AcknowledgeOutcomeError::RecordsNotLoaded(fault) if unreadable(fault)),
            "staker {staker}: {ack:?}"
        );

        let engine = wallet.read().await;
        let read = engine
            .stake()
            .staking_read_view()
            .await
            .expect_err("a staking read over unread records");
        assert!(
            matches!(&read, StakingReadError::RecordsNotLoaded(fault) if unreadable(fault)),
            "staker {staker}: {read:?}"
        );
        let balance = engine
            .stake()
            .balance_view()
            .await
            .expect("the wallet's other funds are still read");
        assert!(
            balance.staking.is_none(),
            "staker {staker}: the balance's staking fields are absent, not zero"
        );
        drop(engine);

        let collect = StakeFacade::collect_unstaked(Arc::clone(&wallet))
            .await
            .expect_err("nothing is on the exit keys");
        let expected = if staker {
            matches!(collect, CollectUnstakedError::NoExitToCollect)
        } else {
            matches!(collect, CollectUnstakedError::NotStaker)
        };
        assert!(
            expected,
            "staker {staker}: collecting reads no record, and answers as it does over records \
             that read: {collect:?}"
        );
    }
}

/// **A load that fails refuses staking asks with its cause until a load
/// holds.** The file reads, and holds a claim of a persona with no stake
/// in the file and no bond in the ledger. The open keeps the records; the
/// owner's load at the start of staking refuses them, and stake, unstake
/// and the acknowledgement answer that the records did not load, as
/// conflicting, and not that the wallet is not synced. The refusal stands
/// while staking is paused. Once the ledger holds that persona's bond, the
/// next start loads the owner, and the asks are answered.
///
/// Red edits: drop the feed's `owner_load_failed` call
/// (`pscan/owner_feed.rs`), and the unstake is `NotSynced`; drop the
/// clearing of the fault from `HostOwner`'s handler
/// (`stake_engine/owner_host.rs`), and the asks are still refused after
/// the load that holds.
#[tokio::test(flavor = "multi_thread")]
async fn a_load_that_fails_refuses_with_its_cause_until_a_load_holds() {
    let (_tmp, engine) = staker_engine(3, 64).await;
    ledger_verified_through(&engine, VERIFIED.to_raw());
    let unbonded = PSlot::from_raw(4);
    let persona = engine
        .stake_handle()
        .expect("a staker's stake engine")
        .persona_canonical_id(unbonded)
        .await
        .expect("the wallet holds the next persona's keys");
    edit_pending(&engine, |block| {
        block.put_claim(
            PendingEmissionClaim {
                persona,
                tx_bytes: vec![0x7E],
                spent_gindexes: Vec::new(),
                state: PendingPostState::Pending,
                reference_height: BlockHeight::from_raw(900),
                terminal: None,
            },
            ChainCount::from_raw(901),
        );
    })
    .await;
    assert_eq!(
        engine.staking_unloaded(),
        None,
        "the file alone reads: what it names is the load's to judge"
    );

    let wallet = Arc::new(RwLock::new(engine));
    let conflicting = |fault: &StakeRecordsFault| matches!(fault, StakeRecordsFault::Disagree(_));
    let refused = |when: &'static str| {
        let wallet = Arc::clone(&wallet);
        async move {
            let held = wallet.read().await.staking_unloaded();
            assert!(held.as_ref().is_some_and(conflicting), "{when}: {held:?}");
            let unstake = StakeFacade::unstake(Arc::clone(&wallet))
                .await
                .expect_err("an unstake over records that did not load");
            assert!(
                matches!(&unstake, UnstakeError::RecordsNotLoaded(fault) if conflicting(fault)),
                "{when}: {unstake:?}"
            );
            let ack = acknowledge(&wallet)
                .await
                .expect_err("an acknowledgement over records that did not load");
            assert!(
                matches!(&ack, AcknowledgeOutcomeError::RecordsNotLoaded(fault) if conflicting(fault)),
                "{when}: {ack:?}"
            );
            let request = StakeRequest::SupportCompleteTree {
                amount: AtomicUnits::from_raw(1_000_000_000_000),
            };
            let stake = StakeFacade::stake(Arc::clone(&wallet), 4, request)
                .await
                .expect_err("a stake over records that did not load");
            assert!(
                matches!(&stake, StakeError::RecordsNotLoaded(fault) if conflicting(fault)),
                "{when}: {stake:?}"
            );
        }
    };

    let scan = start_staking(&wallet).await;
    refused("after the load that failed").await;
    scan.shutdown().await;
    refused("while staking is paused").await;

    // The ledger learns of the persona's bond, as a confirmed post leaves
    // it: the claim now belongs to a persona the wallet stakes.
    wallet
        .read()
        .await
        .persist_bond_record(unbonded)
        .await
        .expect("the ledger records the bond");
    let _scan = start_staking(&wallet).await;
    assert_eq!(
        wallet.read().await.staking_unloaded(),
        None,
        "a load that holds ends the fault"
    );
    acknowledge(&wallet)
        .await
        .expect("the loaded owner answers the ask");
}
