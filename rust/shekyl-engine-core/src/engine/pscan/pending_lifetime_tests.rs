// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pending file exists only while a stake, claim, drain or release is
//! unfinished (Rick, 2026-12-19). This test drives that lifetime through
//! the wallet's own files, written as the stake lifecycle's owner writes
//! them.

use shekyl_engine_state::PendingPostBlock;
use shekyl_types::{BlockHeight, PCanonicalId};

use crate::engine::test_support::{edit_pending, read_pending};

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

/// A save that stopped after the endings and before the records leaves both:
/// the record is live, so it is not reported as ended, and when it does end
/// there is one ending. Endings that do not read stop nothing, and the next
/// one to be written replaces them.
///
/// Red edit: drop the filter in `PendingPostBlock::with_endings`.
#[tokio::test(flavor = "multi_thread")]
async fn a_save_that_stopped_between_the_two_files_reports_the_record_once() {
    use crate::engine::test_support::PendingFixtureBlock as _;
    use shekyl_engine_state::pending_post_block::{OutcomeKind, RecordKind, StakingOutcome};
    use shekyl_types::ChainCount;

    let (_tmp, engine) = crate::engine::test_support::staker_engine(3, 44).await;
    let key = *engine.state_wrap_key().as_bytes();
    // The ending the stake lifecycle's owner writes for a claim that
    // reached its end date unconfirmed: the claim leaves and its outcome
    // is written, in one save.
    let end = |block: &mut PendingPostBlock| {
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
    };
    let mut ended = edit_pending(&engine, |block| {
        block.put_claim(lifetime_claim(2, &[]), ChainCount::from_raw(1_006));
        block.clone()
    })
    .await;
    assert_eq!(end(&mut ended), 1);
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
    let released = edit_pending(&engine, end).await;
    assert_eq!(released, 1);
    assert!(!engine.persistence().pending_path().exists());
    let reported = read_pending(&engine, |block| block.outcomes().len()).await;
    assert_eq!(
        reported, 1,
        "the claim ended once, and the file reads again"
    );
}
