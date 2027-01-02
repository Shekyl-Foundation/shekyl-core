// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A stake that was sent and never mined, against a live regtest daemon
//! (`ARCHIVAL_BOND_POST_DELAY.md` §3.6, ending 1). The persona is funded and
//! its stake planned through the production entry. The post itself is put in
//! place by the test, already sent once, because no daemon here drops a
//! sound post: its persona's onion is never confirmed, so it is not sent
//! again and nothing can mine it. From there everything is production's: the
//! scan passes the end date, the driver ends the post, drains its funding
//! and retires the persona. The test asks the wallet for nothing but to
//! follow the chain.

#![cfg(test)]

use std::time::Duration;

use shekyl_engine_state::pending_post_block::OutcomeKind;
use shekyl_engine_state::{PendingBondPost, PendingPostState, PlanEnding, PlannedPosture};
use shekyl_types::{BlockHeight, ChainCount};
use shekyl_wire::Transaction;

use super::super::test_support::{sealed_scan, PendingFixtureBlock as _};
use super::{
    pending_block, plan_persona_stake, refresh, start_retiring_pscan, FixtureStake, PersonaFunding,
    PlannedPersonaStake, RegtestDaemon,
};

const SLOT: u32 = 0;
const FUNDING_CUSHION: u64 = 200_000_000;

#[tokio::test(flavor = "multi_thread")]
#[ignore = "acceptance lane (run_live_daemon_gates.sh ACCEPTANCE): requires SHEKYLD_BIN; a sent post that never lands, drained to the principal and retired"]
async fn a_sent_post_that_never_lands_returns_its_coin_to_the_principal() {
    let seed = [0x4Au8; shekyl_crypto_pq::account::SEED_BYTES];
    let daemon = RegtestDaemon::start_for_seed(&seed).await;
    let PlannedPersonaStake {
        arc,
        tmp: _wallet_dir,
        plan_persona: persona,
        ..
    } = plan_persona_stake(
        &daemon,
        &seed,
        SLOT,
        PersonaFunding::Live {
            cushion: FUNDING_CUSHION,
        },
        FixtureStake::Stake,
        None,
    )
    .await;

    // The plan's own funding, as the scan found it.
    let state = sealed_scan(arc.clone())
        .await
        .expect("pscan seal")
        .expect("a scanned wallet");
    let height = daemon.height().await;
    // The post is written as an earlier session's send left it: the owner
    // is closed for the write, and the scan started below loads it from the
    // file.
    let coins = super::edit_pending_closed(&arc, |block| {
        let plan = block
            .plans()
            .iter()
            .find(|plan| plan.persona == persona)
            .cloned()
            .expect("the persona's plan");
        let coins: Vec<_> = state
            .funding_outputs()
            .iter()
            .filter(|coin| coin.p_slot == plan.p_slot && coin.tx_hash == plan.funding_tx)
            .map(|coin| (coin.gindex, coin.amount, coin.height))
            .collect();
        let funded_through = coins
            .iter()
            .map(|(.., at)| *at)
            .max()
            .expect("the plan's funding is found");
        let post = PendingBondPost {
            p_slot: plan.p_slot,
            persona,
            tx_bytes: vec![0xAB; 64],
            posture: PlannedPosture::SupportCompleteTree,
            due: ChainCount::from_raw(height),
            funded_through,
            funding_gindexes: coins.iter().map(|(gindex, ..)| *gindex).collect(),
            state: PendingPostState::Dispatched {
                at: ChainCount::from_raw(height),
                attempts: 1,
            },
            reference_height: BlockHeight::from_raw(height - 7),
            terminal: None,
            wait: None,
        };
        // The signing, as the stake lifecycle's owner writes it: the plan
        // leaves for its signed post.
        let signed = block.parts(|parts| {
            let held = parts.plans.len();
            parts.plans.retain(|plan| plan.persona != persona);
            parts.posts.push(post);
            held - parts.plans.len()
        });
        assert_eq!(signed, 1, "the plan was there to sign");
        coins
    })
    .await;
    let funded: u64 = coins.iter().map(|(_, amount, _)| amount.to_raw()).sum();

    let pscan = start_retiring_pscan(&arc).await;
    let mut ending = None;
    let mut drain_tx = None;
    let mut retired = false;
    for _ in 0..200 {
        let block = pending_block(&arc).await;
        if let Some(ended) = block.ended_plans().iter().find(|e| e.persona == persona) {
            ending = Some(ended.ending);
        }
        if let Some(drain) = block.drains().iter().find(|d| d.persona == persona) {
            let tx = Transaction::read(&mut drain.tx_bytes.as_slice()).expect("the drain parses");
            let fee = tx.fee().expect("a drain pays a fee");
            let previous = drain_tx.replace((tx.hash(), fee));
            assert!(
                previous.is_none_or(|(hash, _)| hash == tx.hash()),
                "one drain, never a second"
            );
        }
        let scanned = sealed_scan(arc.clone()).await.expect("pscan seal");
        if scanned.is_some_and(|s| {
            s.retired_records()
                .iter()
                .any(|r| r.p_canonical_id == persona)
        }) && !super::ended_plan_owed(&block, &persona)
        {
            retired = true;
            break;
        }
        daemon.generate_blocks(2).await;
        refresh(&arc).await;
        tokio::time::sleep(Duration::from_millis(1_000)).await;
    }
    pscan.shutdown().await;

    assert_eq!(ending, Some(PlanEnding::NeverLanded));
    let outcome = pending_block(&arc).await.outcomes()[0];
    assert_eq!(outcome.outcome, OutcomeKind::Expired);
    assert!(outcome.sent);
    assert!(
        retired,
        "the drained persona is retired and its record dropped"
    );
    let (drain_tx, fee) = drain_tx.expect("the owner sent the drain by itself");
    let returned: u64 = arc
        .read()
        .await
        .ledger_copy()
        .ledger
        .transfers()
        .iter()
        .filter(|transfer| transfer.tx_hash == drain_tx)
        .map(|transfer| transfer.amount().to_raw())
        .sum();
    assert_eq!(
        returned,
        funded - fee,
        "the principal holds the stake's whole funding, less the drain's fee"
    );
}
