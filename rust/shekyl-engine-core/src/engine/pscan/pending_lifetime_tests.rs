// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pending file exists only while a stake, claim, drain or release is
//! unfinished (Rick, 2026-12-19). This test drives that lifetime through
//! the wallet's own files, written as the stake lifecycle's owner writes
//! them.

use shekyl_engine_file::{SafetyOverrides, WalletFile};
use shekyl_engine_state::pending_post_block::{OutcomeKind, RecordKind, StakingOutcome};
use shekyl_engine_state::PendingPostBlock;
use shekyl_types::{BlockHeight, ChainCount, PCanonicalId};

use crate::engine::test_support::{
    edit_pending, read_pending, reopen_after, staker_engine, PendingFixtureBlock as _,
};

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

/// The ending the stake lifecycle's owner writes for a claim that reached
/// its end date unconfirmed: the claim leaves and its outcome is written, in
/// one save. The number of claims ended.
fn end_claims(block: &mut PendingPostBlock) -> usize {
    block.parts(|parts| {
        let ended: Vec<_> = parts.claims.drain(..).collect();
        for claim in &ended {
            parts.outcomes.push(StakingOutcome {
                kind: RecordKind::Claim,
                persona: claim.persona,
                outcome: OutcomeKind::EndedUnconfirmed(None),
                at_height: BlockHeight::from_raw(1_100),
                sent: true,
            });
        }
        ended.len()
    })
}

/// A save that stopped after the endings and before the records leaves both:
/// the record is live, so it is not reported as ended, and when it does end
/// there is one ending. Endings that do not read stop nothing, and the next
/// one to be written replaces them.
///
/// Red edit: drop the filter in `PendingPostBlock::with_endings`.
#[tokio::test(flavor = "multi_thread")]
async fn a_save_that_stopped_between_the_two_files_reports_the_record_once() {
    let (_tmp, engine) = staker_engine(3, 44).await;
    let key = *engine.state_wrap_key().as_bytes();
    let mut ended = edit_pending(&engine, |block| {
        block.put_claim(lifetime_claim(2, &[]), ChainCount::from_raw(1_006));
        block.clone()
    })
    .await;
    assert_eq!(end_claims(&mut ended), 1);
    engine
        .persistence()
        .save_staking_outcomes(&key, &ended.endings().to_postcard_bytes().expect("encode")) // pending-post-write-allow
        .expect("the endings alone are saved");

    let (live, reported) = read_pending(&engine, |block| {
        (block.claims().len(), block.outcomes().len())
    })
    .await;
    assert_eq!((live, reported), (1, 0), "the claim has not ended");

    let outcomes = engine.persistence().staking_outcomes_path().to_path_buf();
    std::fs::write(outcomes, b"damaged").expect("damage the endings");
    // Unreadable endings stop no save.
    let released = edit_pending(&engine, end_claims).await;
    assert_eq!(released, 1);
    assert!(!engine.persistence().pending_path().exists());
    let reported = read_pending(&engine, |block| block.outcomes().len()).await;
    assert_eq!(
        reported, 1,
        "the claim ended once, and the file reads again"
    );
}

/// A wallet with nothing in progress has no pending file, so a change of
/// the records' format refuses nothing at its open. The endings it kept
/// were written by the other version: they are reported as none, and they
/// are no fault of the staking records.
///
/// Red edit: in `open_endings`, hand back the decode's error in place of
/// no endings.
#[tokio::test(flavor = "multi_thread")]
async fn a_wallet_with_nothing_in_progress_opens_after_the_format_changes() {
    let (tmp, engine) = staker_engine(3, 45).await;
    let base = tmp.path().join("wallet");
    let (key, network) = (*engine.state_wrap_key().as_bytes(), engine.network());
    edit_pending(&engine, |block| {
        block.put_claim(lifetime_claim(2, &[]), ChainCount::from_raw(1_006));
    })
    .await;
    assert_eq!(edit_pending(&engine, end_claims).await, 1);
    let endings = read_pending(&engine, |block| {
        assert_eq!(block.outcomes().len(), 1, "the claim's ending is kept");
        block.endings().to_postcard_bytes().expect("encode")
    })
    .await;

    let reopened = reopen_after(engine, &base, |pending| {
        assert!(!pending.exists(), "nothing is in progress: no pending file");
        let (file, _) = WalletFile::open(
            &base,
            b"correct horse battery staple",
            network,
            SafetyOverrides::none(),
        )
        .expect("the wallet's file opens");
        let mut endings = endings;
        // The version is the body's first varint, one byte long.
        assert!(endings[0] < 0x7f);
        endings[0] += 1;
        file.save_staking_outcomes(&key, &endings) // pending-post-write-allow
            .expect("the endings are written as the next version's");
    })
    .await;

    assert!(reopened.persistence().staking_outcomes_path().exists());
    let (live, reported) = read_pending(&reopened, |block| {
        (block.has_live_entry(), block.outcomes().len())
    })
    .await;
    assert_eq!(
        (live, reported),
        (false, 0),
        "endings of another version are reported as none"
    );
}
