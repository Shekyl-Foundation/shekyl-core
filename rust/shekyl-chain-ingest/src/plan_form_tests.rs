// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A switch forms each block under one `Chain` permit (`OWNERSHIP_ROUND.md`
//! `OW-R7`; module docs, *One permit per block*), over a one-permit budget
//! the test can hold elsewhere. The plans are a real switch between two
//! free-longhash drivers, formed through the `Gated` fixture, whose
//! `lend_forms` forms and bare permits come from that budget.

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use shekyl_chain_rules::ProvenPow;
use shekyl_hasher::Class;
use shekyl_processor_budget::testing::HeldElsewhere;
use shekyl_processor_budget::Budget;
use shekyl_types::BlockHash;

use super::{form_plan, PlanStop};
use crate::connector::{Offered, SwitchPlan};
use crate::scenario::{FreeHash, Scenario, RULES};
use crate::service::service_tests::Gated;

/// How long the forming may take to reach a permit wait, or to end once
/// stopped. The observation ends at the event; this bounds one that never
/// comes.
const WITHIN: Duration = Duration::from_secs(10);

/// The pause between reads, so a wait does not spin a core until the bound.
const POLL: Duration = Duration::from_millis(5);

/// Two drivers and the switch `x` is due to make onto `y`'s branch. Every
/// block in it carries the hash `x` recorded when it first judged it.
async fn switch(name: &str) -> (SwitchPlan, Scenario<FreeHash>, Scenario<FreeHash>) {
    const PREFIX: u64 = 4;
    let mut x = Scenario::open_with(&format!("{name}-x"), FreeHash);
    let mut y = Scenario::open_with(&format!("{name}-y"), FreeHash);
    x.mine(PREFIX).await;
    y.mine(PREFIX).await;
    x.mine(2).await;
    y.idle();
    let branch = y.mine(3).await;
    let (last, held) = branch.split_last().expect("a branch");
    for mined in held {
        assert!(matches!(
            x.offer(mined).await.expect("offer"),
            Offered::Held { .. }
        ));
    }
    let Offered::SwitchDue(plan) = x.offer(last).await.expect("offer") else {
        panic!("the heavier tip did not name a switch");
    };
    (plan, x, y)
}

/// Whether `budget` counts a `Chain` waiter within [`WITHIN`].
fn a_chain_waiter(budget: &Budget) -> bool {
    let deadline = Instant::now() + WITHIN;
    while budget.waiting(Class::Chain) == 0 {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(POLL);
    }
    true
}

/// A switch whose blocks all carry their recorded hashes asks for no job
/// and hashes nothing, but each block's form still holds a `Chain`
/// permit: with the one permit held elsewhere, the forming waits, and it
/// completes once the permit is free.
///
/// Red edit: in `form_recorded`, call `pow.unlent` without
/// `pow.hold_permit` around it: the forming never waits for a permit.
#[tokio::test(flavor = "multi_thread")]
async fn a_recorded_switch_forms_each_block_under_a_chain_permit() {
    let (plan, x, y) = switch("plan-permit").await;
    let budget = Budget::new(NonZeroUsize::MIN);
    let gate = Gated::on(budget.clone());
    let elsewhere = HeldElsewhere::acquire(&budget, Class::HeaderPow);
    let stop = AtomicBool::new(false);
    let (waited, formed) = std::thread::scope(|scope| {
        let forming = scope.spawn(|| form_plan(&plan, RULES, &gate, &stop));
        let waited = a_chain_waiter(&budget);
        drop(elsewhere);
        (waited, forming.join().expect("forming does not panic"))
    });
    assert!(
        waited,
        "the switch formed without waiting for a Chain permit"
    );
    let formed = formed.expect("the switch forms");
    assert_eq!(
        (formed.demoted.len(), formed.promoted.len()),
        (plan.demoted.len(), plan.promoted.len())
    );
    assert!(gate.jobs().is_empty(), "a recorded switch asks for no job");
    assert_eq!(gate.hashes(), 0, "and hashes nothing");
    assert_eq!(budget.held(Class::Chain), 0, "every permit is back");
    x.close().await;
    y.close().await;
}

/// A run with a block whose hash was recorded under another seed than it
/// claims is one `lend_forms` job on its claimed seed: each block waits for
/// its `Chain` permit like any form, and the planted one hashes inside that
/// job. Planted: the first promoted block's record is moved to a seed
/// nothing claims.
///
/// Red edit: in `form_plan`, take the all-recorded arm for every run: the
/// planted block asks for no job.
#[tokio::test(flavor = "multi_thread")]
async fn a_block_recorded_under_another_seed_makes_its_run_one_job_on_its_claim() {
    let (mut plan, x, y) = switch("plan-miss").await;
    let planted = plan.promoted.first_mut().expect("a promoted block");
    planted.at.recorded =
        ProvenPow::recorded(BlockHash::from_bytes([0x77; 32]), planted.at.recorded.pow());
    let claimed = planted.at.seed;
    let budget = Budget::new(NonZeroUsize::MIN);
    let gate = Gated::on(budget.clone());
    let elsewhere = HeldElsewhere::acquire(&budget, Class::HeaderPow);
    let stop = AtomicBool::new(false);
    let (waited, formed) = std::thread::scope(|scope| {
        let forming = scope.spawn(|| form_plan(&plan, RULES, &gate, &stop));
        let waited = a_chain_waiter(&budget);
        drop(elsewhere);
        (waited, forming.join().expect("forming does not panic"))
    });
    assert!(waited, "the forming never waited for a Chain permit");
    let _formed = formed.expect("the switch forms");
    assert_eq!(
        gate.jobs(),
        vec![(Class::Chain, claimed)],
        "the planted block's run is one job, on the seed it claims"
    );
    assert_eq!(gate.hashes(), 1, "and it alone is hashed");
    assert_eq!(budget.held(Class::Chain), 0, "every permit is back");
    x.close().await;
    y.close().await;
}

/// A stop set while a block waits for its permit ends the forming as
/// stopped, with the permit still held elsewhere.
///
/// Red edit: in `form_recorded`, hand `hold_permit` a stop flag of its own
/// that is never set: the forming is still waiting at the bound.
#[tokio::test(flavor = "multi_thread")]
async fn a_stop_ends_a_switch_waiting_for_its_permit() {
    let (plan, x, y) = switch("plan-stop").await;
    let budget = Budget::new(NonZeroUsize::MIN);
    let gate = Gated::on(budget.clone());
    let elsewhere = HeldElsewhere::acquire(&budget, Class::HeaderPow);
    let stop = AtomicBool::new(false);
    let (waited, ended, formed) = std::thread::scope(|scope| {
        let forming = scope.spawn(|| form_plan(&plan, RULES, &gate, &stop));
        let waited = a_chain_waiter(&budget);
        stop.store(true, Ordering::Release);
        budget.wake();
        let deadline = Instant::now() + WITHIN;
        while !forming.is_finished() && Instant::now() < deadline {
            std::thread::sleep(POLL);
        }
        let ended = forming.is_finished();
        // Free the permit either way, so a forming the stop missed ends
        // and the assertion below reports it instead of a hang.
        drop(elsewhere);
        (
            waited,
            ended,
            forming.join().expect("forming does not panic"),
        )
    });
    assert!(waited, "the forming never waited for a Chain permit");
    assert!(ended, "the stop did not end the permit wait");
    assert!(
        matches!(formed, Err(PlanStop::Stopped)),
        "a stopped switch is Stopped: {formed:?}"
    );
    x.close().await;
    y.close().await;
}

/// A run with several blocks recorded under another seed is still one job:
/// its lease holds the cache for the whole run, so a one-permit budget
/// does not build an unranked seed again for each block. Each block forms
/// under its own permit inside it, and only the planted blocks hash.
/// Planted: every promoted block's record is moved to a seed nothing
/// claims.
///
/// Red edit: in `form_plan`, ask for one `lend_forms` job per block of the
/// run (inside `form_all`'s per-block closure): one job per block.
#[tokio::test(flavor = "multi_thread")]
async fn a_run_of_several_misses_is_one_job() {
    let (mut plan, x, y) = switch("plan-run").await;
    for planted in &mut plan.promoted {
        planted.at.recorded =
            ProvenPow::recorded(BlockHash::from_bytes([0x77; 32]), planted.at.recorded.pow());
    }
    let seeds: Vec<BlockHash> = plan
        .demoted
        .iter()
        .map(|d| d.at.seed)
        .chain(plan.promoted.iter().map(|p| p.at.seed))
        .collect();
    assert!(
        seeds.windows(2).all(|pair| pair[0] == pair[1]),
        "the plan is one seed run"
    );
    assert!(plan.promoted.len() >= 2, "several misses");
    let budget = Budget::new(NonZeroUsize::MIN);
    let gate = Gated::on(budget.clone());
    let stop = AtomicBool::new(false);
    let formed = form_plan(&plan, RULES, &gate, &stop).expect("the switch forms");
    assert_eq!(
        (formed.demoted.len(), formed.promoted.len()),
        (plan.demoted.len(), plan.promoted.len())
    );
    assert_eq!(
        gate.jobs(),
        vec![(Class::Chain, seeds[0])],
        "the run is one job, on the seed it claims"
    );
    assert_eq!(gate.hashes(), plan.promoted.len(), "only the misses hash");
    assert_eq!(budget.held(Class::Chain), 0, "every permit is back");
    x.close().await;
    y.close().await;
}
