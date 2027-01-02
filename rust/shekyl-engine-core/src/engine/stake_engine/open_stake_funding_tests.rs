// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! An open stake from its held shards to its funding's send, through the
//! owner hosted in a stake engine. A `#[path]` child of the open stake's
//! tests, for their wallet fixture.

use std::time::Duration;

use shekyl_engine_state::pending_post_block::OutcomeKind;
use shekyl_types::TxHash;

use super::*;
use crate::engine::pscan::end_date::test_scan::scanned_through;
use crate::engine::stake_engine::owner_test_world::{host, TestSources, TestWorld};
use crate::engine::stake_lifecycle::{Done, LedgerAsk, Reply, Tick, WorldEvent};
use crate::engine::stake_services::FundingSent;
use crate::engine::SubmitError;

/// The longest wait under paused time, where an hour costs nothing.
const HOUR: Duration = Duration::from_secs(3_600);
/// The longest wait in real time.
const MINUTE: Duration = Duration::from_secs(60);

/// The scan's tick at the wallet's tip, synced through the block below it.
fn tick() -> Tick {
    Tick {
        tip: ChainCount::from_raw(TIP),
        scan: scanned_through(TIP - 1).evidence(),
        ..Tick::default()
    }
}

/// A stake engine hosting an owner that gathers and funds through `wallet`,
/// and the world the owner acts through.
async fn hosted(wallet: &Arc<Wallet>) -> (StakeEngineHandle, Arc<TestWorld>) {
    let stake = spawn_over(&[0, 1], &[]);
    let world = TestWorld::gathering(wallet.services());
    let sources = TestSources {
        snapshot: tick(),
        ..TestSources::default()
    };
    host(&stake, &sources, Arc::clone(&world)).await;
    (stake, world)
}

/// Ask the hosted owner for a stake of `AMOUNT` at `SLOT`. The persona it
/// is for.
async fn request(stake: &StakeEngineHandle) -> PCanonicalId {
    let persona = stake.persona_canonical_id(SLOT).await.expect("held");
    let unfunded = UnfundedStake {
        p_slot: SLOT,
        persona,
        posture: PlannedPosture::Market {
            shard_ids: vec![3, 9],
        },
        amount: AtomicUnits::from_raw(AMOUNT),
        admissible_from: None,
    };
    let saved = stake
        .ask_owner(move |ask| WorldEvent::Stake {
            ask,
            stake: unfunded,
        })
        .await
        .expect("the owner is hosted");
    assert!(
        matches!(saved, Reply::Done(Done::Saved { .. })),
        "{saved:?}"
    );
    persona
}

/// Wait, `within` at most, until `seen` holds.
async fn reached(within: Duration, what: &str, seen: impl Fn() -> bool) {
    let waited = tokio::time::timeout(within, async {
        while !seen() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "not reached: {what}");
}

/// Hold the wallet's next build until the returned sender is used.
fn hold_the_build(wallet: &Wallet) -> tokio::sync::oneshot::Sender<()> {
    let (let_go, held) = tokio::sync::oneshot::channel();
    *wallet.build_held.lock().expect("build held") = Some(held);
    let_go
}

/// The ids the world's funding sends were made under.
fn sends(world: &TestWorld) -> Vec<TxHash> {
    world
        .asked
        .lock()
        .expect("the test world's record")
        .funding_sends
        .clone()
}

/// The bond records the ledger was asked for, by slot.
fn bond_records(world: &TestWorld) -> Vec<PSlot> {
    let asked = world.asked.lock().expect("the test world's record");
    asked
        .ledger
        .iter()
        .filter(|(_, ask)| *ask == LedgerAsk::RecordBond)
        .map(|(slot, _)| *slot)
        .collect()
}

/// The record the owner last wrote.
fn written(stake: &StakeEngineHandle) -> Arc<PendingPostBlock> {
    stake.written().expect("the staking records loaded")
}

/// How the stake of `persona` ended, by the record the owner last wrote.
fn outcome(stake: &StakeEngineHandle, persona: PCanonicalId) -> Option<OutcomeKind> {
    written(stake)
        .outcomes()
        .iter()
        .find(|outcome| outcome.persona == persona)
        .map(|outcome| outcome.outcome)
}

/// The plan the owner saves for a built funding is planned at the count the
/// gather priced the stake at and funded through the wallet's synced height
/// when the build began, and the funding is sent under the id that plan
/// names.
///
/// Red edit: plan at the synced height (`planned_at:
/// ChainCount::from_raw(funded_through.to_raw())` in `PlanOrder::event`,
/// `owner_funding.rs`).
#[tokio::test(start_paused = true)]
async fn the_saved_plan_is_planned_at_the_priced_count_and_funded_through_the_synced_height() {
    let wallet = Wallet::new();
    let (stake, world) = hosted(&wallet).await;
    world.funding_answers([FundingSent::Sent]);
    let persona = request(&stake).await;
    reached(HOUR, "the funding is sent", || !sends(&world).is_empty()).await;

    let saved = written(&stake);
    let [plan] = saved.plans() else {
        panic!("one plan is saved: {:?}", saved.plans());
    };
    assert_eq!((plan.p_slot, plan.persona), (SLOT, persona));
    assert_eq!(plan.planned_at, ChainCount::from_raw(TIP + 1));
    assert_eq!(plan.funded_through, BlockHeight::from_raw(TIP));
    assert_eq!(sends(&world), [plan.funding_tx]);
    assert!(saved.unfunded().is_none(), "the plan replaces the stake");
    assert_eq!(wallet.steps(), ["gather", "build"]);
    stake.shutdown().await;
}

/// A pass that waits shows how many of the stake's shards the wallet holds
/// beside its wait, and the count moves when a later pass holds more.
///
/// Red edit: give the pass a progress that writes nothing (`&|_| {}` for
/// the `note_shards` update in `gather_round`, `owner_open.rs`).
#[tokio::test(start_paused = true)]
async fn a_pass_that_waits_shows_how_many_shards_are_held() {
    let wallet = Wallet::with_passes([Pass::Fails(DueBlock::Wait(PlanWait::ShardUnavailable))]);
    // The build waits, so the stake stays open while the test reads it.
    let _let_go = hold_the_build(&wallet);
    let (stake, _world) = hosted(&wallet).await;
    request(&stake).await;
    let waiting = until(&stake, "the pass that waits shows its wait", |p| {
        p.is_some_and(|p| matches!(p.phase, OpenStakePhase::Gathering { wait: Some(_) }))
    })
    .await
    .expect("a stake shows its progress");
    assert_eq!(waiting.shards, Some(ShardProgress { held: 1, owed: 2 }));

    until(&stake, "the next pass holds both shards", |p| {
        p.is_some_and(|p| p.shards == Some(ShardProgress { held: 2, owed: 2 }))
    })
    .await;
    stake.shutdown().await;
}

/// Once a pass holds every shard the stake waits on nothing, so the wait of
/// the pass before it is not shown while the funding is built: a reader
/// that acts while the stake waits would act under the funding's proof.
///
/// Red edit: drop the `note_held` update from `gather_round`
/// (`owner_open.rs`).
#[tokio::test(start_paused = true)]
async fn a_held_pass_shows_no_wait_while_the_funding_is_built() {
    let wallet = Wallet::with_passes([Pass::Fails(DueBlock::Wait(PlanWait::ShardUnavailable))]);
    let _let_go = hold_the_build(&wallet);
    let (stake, _world) = hosted(&wallet).await;
    request(&stake).await;
    until(&stake, "the pass that waits shows its wait", |p| {
        p.is_some_and(|p| {
            p.phase
                == OpenStakePhase::Gathering {
                    wait: Some(GatherWait::Blocked(PlanWait::ShardUnavailable)),
                }
        })
    })
    .await;
    reached(HOUR, "the funding's build starts", || {
        wallet.steps().contains(&"build")
    })
    .await;
    assert_eq!(
        stake.stake_progress().map(|p| p.phase),
        Some(OpenStakePhase::Gathering { wait: None }),
        "while the funding is built"
    );
    stake.shutdown().await;
}

/// A stake that cannot be funded ends with its own cause, and no bond is
/// recorded for it: a shard nobody holds ends it as unheld at the gather,
/// and a balance that no longer covers it ends it as short at the build.
/// Neither is a wait, which would leave the stake open for ever.
///
/// Red edit: show `DueBlock::Unbondable` as a wait in `gather_round`
/// (`owner_open.rs`), or drop the `InsufficientFunds` arm from `build`
/// (`owner_funding.rs`), and that stake never ends.
#[tokio::test(start_paused = true)]
async fn a_stake_that_cannot_be_funded_ends_with_its_cause() {
    let unheld = Wallet::with_passes([Pass::Fails(DueBlock::Unbondable)]);
    let short = Wallet::new();
    short.balance_short.store(true, Ordering::SeqCst);
    for (wallet, ending) in [
        (unheld, OutcomeKind::Unheld),
        (short, OutcomeKind::BalanceShort),
    ] {
        let (stake, world) = hosted(&wallet).await;
        let persona = request(&stake).await;
        reached(HOUR, "the stake ends", || {
            outcome(&stake, persona).is_some()
        })
        .await;
        assert_eq!(outcome(&stake, persona), Some(ending));
        let saved = written(&stake);
        assert!(
            saved.unfunded().is_none() && saved.plans().is_empty(),
            "{ending:?}: nothing of the stake is left but its outcome"
        );
        assert!(
            bond_records(&world).is_empty() && sends(&world).is_empty(),
            "{ending:?}: no bond is recorded and nothing is sent"
        );
        assert!(
            !wallet.steps().contains(&"discard"),
            "{ending:?}: nothing was built to release: {:?}",
            wallet.steps()
        );
        stake.shutdown().await;
    }
}

/// A plan whose save does not hold releases the funding built for it, and
/// nothing is sent. The stake stays open and gathers again, and once the
/// storage confirms a write it is funded again for the same persona.
///
/// Red edit: leave the round in `fundings` in `Owner::end_funding`
/// (`owner_funding.rs`; abort its task and no more), and the built funding
/// keeps its inputs; or drop the `StartGather` from the undo of `plan_save`
/// (`stake_lifecycle/open.rs`), and the stake is never funded.
#[tokio::test(start_paused = true)]
async fn a_funding_whose_plan_is_not_saved_is_released_and_built_again() {
    let builds = |steps: &[&str]| steps.iter().filter(|step| **step == "build").count();
    let wallet = Wallet::new();
    let (stake, world) = hosted(&wallet).await;
    world.funding_answers([FundingSent::Sent]);
    // The storage applies every write and confirms none. The stake's own
    // save sends nothing, so it stands as applied; the plan's commit sends,
    // so the plan's save is undone.
    world.storage_confirms(false);
    let persona = request(&stake).await;
    reached(HOUR, "the built funding is released", || {
        wallet.steps().contains(&"discard")
    })
    .await;
    assert_eq!(wallet.steps()[..3], ["gather", "build", "discard"]);
    reached(HOUR, "the stake is written back unfunded", || {
        let saved = written(&stake);
        saved.unfunded().is_some() && saved.plans().is_empty()
    })
    .await;
    assert!(sends(&world).is_empty(), "nothing is sent for that plan");

    // The owner writes again at the scan's tick, and a confirmed write lets
    // the stake be funded.
    world.storage_confirms(true);
    assert!(
        stake.owner_tick(Box::new(tick())).await,
        "the hosted owner takes the tick"
    );
    reached(HOUR, "the stake is funded again", || {
        !sends(&world).is_empty()
    })
    .await;
    let saved = written(&stake);
    let [plan] = saved.plans() else {
        panic!("one plan is saved: {:?}", saved.plans());
    };
    assert_eq!((plan.p_slot, plan.persona), (SLOT, persona));
    assert_eq!(sends(&world), [plan.funding_tx]);
    assert_eq!(bond_records(&world), [SLOT, SLOT]);
    assert_eq!(builds(&wallet.steps()), 2, "{:?}", wallet.steps());
    stake.shutdown().await;
}

/// A funding whose bond record the ledger refuses is released, and nothing
/// is sent for it: no plan is saved, the stake gathers again, and the next
/// funding, once the ledger records its bond, is saved and sent for the
/// same persona.
///
/// Red edit: in `StakeEngine::ledger_answered` (`owner_carry.rs`), take a
/// `RecordBond` the world refused as recorded (tag the persona and answer
/// `ok: true`), and the first funding is saved and sent.
#[tokio::test(start_paused = true)]
async fn a_funding_whose_bond_record_is_refused_is_released_and_built_again() {
    let wallet = Wallet::new();
    let (stake, world) = hosted(&wallet).await;
    world.ledger_answers([false]);
    world.funding_answers([FundingSent::Sent]);
    let persona = request(&stake).await;
    reached(HOUR, "a funding is sent", || !sends(&world).is_empty()).await;
    let steps = wallet.steps();
    assert!(
        steps.starts_with(&["gather", "build", "discard", "gather", "build"]),
        "the refused funding is released before the next is built: {steps:?}"
    );
    assert_eq!(bond_records(&world), [SLOT, SLOT]);
    let saved = written(&stake);
    let [plan] = saved.plans() else {
        panic!("one plan is saved: {:?}", saved.plans());
    };
    assert_eq!((plan.p_slot, plan.persona), (SLOT, persona));
    assert_eq!(
        sends(&world),
        [plan.funding_tx],
        "only the recorded funding is sent"
    );
    stake.shutdown().await;
}

/// A funding that was not sent ends its plan as unfunded, whether the send
/// was refused or the plan could not follow the funding's new id: the
/// send's answer reaches the owner as "not sent", never as a send that may
/// still land.
///
/// Red edit: answer `FundingSent::InFlight` from the `NotSent` or the
/// `NotFollowed` arm of `submit` (`owner_funding.rs`), and that plan waits
/// for a funding that was never sent.
#[tokio::test(start_paused = true)]
async fn a_funding_that_was_not_sent_ends_its_plan_unfunded() {
    let answers = [
        FundingSent::NotFollowed("the plan could not follow".to_owned()),
        FundingSent::NotSent(SubmitError::ReservationNotFound {
            reservation_id: ReservationId::new(7),
        }),
    ];
    for answer in answers {
        let said = format!("{answer:?}");
        let wallet = Wallet::new();
        let (stake, world) = hosted(&wallet).await;
        world.funding_answers([answer]);
        let persona = request(&stake).await;
        reached(HOUR, &said, || outcome(&stake, persona).is_some()).await;
        assert_eq!(
            outcome(&stake, persona),
            Some(OutcomeKind::Unfunded),
            "{said}"
        );
        assert!(
            written(&stake).plans().is_empty(),
            "{said}: no plan is left"
        );
        assert_eq!(sends(&world).len(), 1, "{said}: one send was tried");
        stake.shutdown().await;
    }
}

/// A cancel while the funding is built ends the stake and the build in the
/// cancel's own step: the cancel is answered while the build still waits,
/// the build is dropped, and nothing is recorded or sent.
///
/// Red edit: drop `ended.task.abort()` from `Owner::end_funding`
/// (`owner_funding.rs`), and the build goes on.
#[tokio::test(start_paused = true)]
async fn a_cancel_while_a_funding_is_built_ends_the_build() {
    let wallet = Wallet::new();
    let let_go = hold_the_build(&wallet);
    let (stake, world) = hosted(&wallet).await;
    let persona = request(&stake).await;
    reached(HOUR, "the funding's build starts", || {
        wallet.steps().contains(&"build")
    })
    .await;

    let cancelled = tokio::time::timeout(MINUTE, stake.ask_owner(|ask| WorldEvent::Cancel { ask }))
        .await
        .expect("a cancel does not wait for the build")
        .expect("the owner is hosted");
    assert!(
        matches!(cancelled, Reply::Done(Done::Cancelled)),
        "{cancelled:?}"
    );
    reached(HOUR, "the build is dropped", || {
        wallet.steps().contains(&"build dropped")
    })
    .await;
    assert_eq!(wallet.steps(), ["gather", "build", "build dropped"]);
    assert!(let_go.send(()).is_err(), "the build is gone");
    assert_eq!(outcome(&stake, persona), Some(OutcomeKind::Cancelled));
    let saved = written(&stake);
    assert!(saved.unfunded().is_none() && saved.plans().is_empty());
    assert!(
        bond_records(&world).is_empty() && sends(&world).is_empty(),
        "nothing is recorded or sent"
    );
    stake.shutdown().await;
}

/// Once the stake engine has stopped, no gather round holds the wallet: the
/// stop ends the round of a stake still gathering, so the wallet's file and
/// stores are free for the close.
///
/// Red edit: drop `self.end_gathers()` from `Owner::stop` (`owner.rs`).
#[tokio::test(start_paused = true)]
async fn a_stopped_stake_engine_leaves_no_gather_behind() {
    let wallet = Wallet::new();
    // The stake needs more than was asked for: it waits for its owner's
    // agreement, and its round goes on looking.
    wallet.needed.store(AMOUNT + 1, Ordering::SeqCst);
    let (stake, world) = hosted(&wallet).await;
    // The world holds the wallet, and from here only the owner holds the
    // world.
    drop(world);
    request(&stake).await;
    until(&stake, "the gather asks for the agreement", |p| {
        p.is_some_and(|p| matches!(p.phase, OpenStakePhase::Ready { .. }))
    })
    .await;
    assert!(
        Arc::strong_count(&wallet) > 1,
        "the owner's world and its round hold the wallet"
    );

    stake.shutdown().await;
    reached(HOUR, "the gather let go of the wallet", || {
        Arc::strong_count(&wallet) == 1
    })
    .await;
}

/// Once the stake engine has stopped, no funding holds the wallet: the stop
/// ends a build in flight, which drops it.
///
/// Red edit: drop `self.end_fundings()` from `Owner::stop` (`owner.rs`).
#[tokio::test(start_paused = true)]
async fn a_stopped_stake_engine_leaves_no_funding_behind() {
    let wallet = Wallet::new();
    // Kept to the end: the build waits on it for as long as it lives.
    let _let_go = hold_the_build(&wallet);
    let (stake, world) = hosted(&wallet).await;
    drop(world);
    request(&stake).await;
    reached(HOUR, "the funding's build starts", || {
        wallet.steps().contains(&"build")
    })
    .await;

    stake.shutdown().await;
    reached(HOUR, "the funding let go of the wallet", || {
        Arc::strong_count(&wallet) == 1
    })
    .await;
    assert_eq!(wallet.steps(), ["gather", "build", "build dropped"]);
}

/// The funding step says how long it took, part by part, and how many
/// inputs it spent, in one line of the log: the owner's longest step is
/// read off a staker's own log, on whatever device it runs.
///
/// Red edit: drop the `tracing::info!` from `submit` (`owner_funding.rs`).
#[tokio::test(start_paused = true)]
async fn the_funding_step_logs_its_time_and_inputs() {
    const LINE: &str = "the stake's funding step is done";
    // This test's runtime has one thread, so the owner's tasks log on the
    // thread that captures.
    let log = shekyl_test_log::capture(tracing::Level::INFO);
    let wallet = Wallet::new();
    let (stake, world) = hosted(&wallet).await;
    world.funding_answers([FundingSent::Sent]);
    request(&stake).await;
    reached(HOUR, "the funding step is logged", || {
        log.text().contains(LINE)
    })
    .await;
    stake.shutdown().await;

    let said = log.text();
    let lines: Vec<&str> = said.lines().filter(|line| line.contains(LINE)).collect();
    let [line] = lines[..] else {
        panic!("one line for the one funding step: {said}");
    };
    for field in ["build_ms=", "saves_ms=", "submit_ms=", "total_ms="] {
        assert!(line.contains(field), "{field} in {line}");
    }
    // The wallet's funding is one coinbase: one input.
    assert!(line.contains("inputs=1"), "{line}");
}

/// How long a request of the stake engine may wait while a funding is
/// built: the requester's wait for a receipt's response head
/// (`shekyl-p-fetch`'s `Timeouts::DEFAULT.head`, 30 s; that crate is not a
/// dependency of this one).
const ANSWER_DEADLINE: Duration = Duration::from_secs(30);

/// The stake engine answers while a funding is built: the build runs in a
/// task of the owner's, never in a handler, so nothing in the mailbox waits
/// behind it. Real time and more than one thread, so a handler that waited
/// for the build would miss the deadline and not stop the test's own
/// thread.
///
/// Red edit: build in the handler that carries `StartFunding`: in
/// `Owner::start_funding` (`owner_funding.rs`) run `build(..)` to its end
/// with `tokio::task::block_in_place` and hand `Self::run` its answer.
#[tokio::test(flavor = "multi_thread")]
async fn the_stake_engine_answers_while_a_funding_is_built() {
    use crate::engine::stake_engine::ServingNow;

    let wallet = Wallet::new();
    let let_go = hold_the_build(&wallet);
    let (stake, world) = hosted(&wallet).await;
    world.funding_answers([FundingSent::Sent]);
    request(&stake).await;
    reached(MINUTE, "the funding's build starts", || {
        wallet.steps().contains(&"build")
    })
    .await;

    let (serving, ticked) = tokio::time::timeout(ANSWER_DEADLINE, async {
        let serving = stake.active_persona().await;
        (serving, stake.owner_tick(Box::new(tick())).await)
    })
    .await
    .expect("answered while the funding is built");
    assert!(matches!(serving, Ok(ServingNow::NoPersona)), "{serving:?}");
    assert!(ticked, "the hosted owner takes the tick");
    assert_eq!(wallet.steps(), ["gather", "build"], "the build still waits");

    let_go.send(()).expect("the build waits");
    reached(MINUTE, "the funding is sent", || !sends(&world).is_empty()).await;
    stake.shutdown().await;
}

/// The stake engine signs a held persona's receipt while a stake's funding
/// is built, within the requester's wait for it. Real time and the blocking
/// pool, where the serve loop asks for receipts.
///
/// Red edit: build in the handler that carries `StartFunding`: in
/// `Owner::start_funding` (`owner_funding.rs`) run `build(..)` to its end
/// with `tokio::task::block_in_place` and hand `Self::run` its answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_receipt_is_signed_while_a_funding_is_built() {
    use crate::engine::stake_engine::receipt_test_fixtures::{sign, slot, transcript};
    use crate::engine::stake_engine::serving::receipt_key::ResidentReceiptKey;

    /// The persona that signs: held, and not the one being funded.
    const SIGNER: u32 = 1;
    let wallet = Wallet::new();
    let let_go = hold_the_build(&wallet);
    let (stake, world) = hosted(&wallet).await;
    world.funding_answers([FundingSent::Sent]);
    request(&stake).await;
    reached(MINUTE, "the funding's build starts", || {
        wallet.steps().contains(&"build")
    })
    .await;

    let receipt = tokio::time::timeout(
        ANSWER_DEADLINE,
        sign(ResidentReceiptKey::new(&stake, slot(SIGNER)), transcript()),
    )
    .await
    .expect("the receipt is answered within the requester's deadline");
    assert!(receipt.is_ok(), "the persona signs its receipt");
    assert_eq!(wallet.steps(), ["gather", "build"], "the build still waits");

    let_go.send(()).expect("the build waits");
    reached(MINUTE, "the funding is sent", || !sends(&world).is_empty()).await;
    stake.shutdown().await;
}

/// A funding build that panics is a failed build, not the end of the stake
/// engine: the panicked task answers as a failed build, and the stake is
/// priced and built again, so the engine goes on and the stake is funded:
/// one plan is saved and one funding sent, the rebuilt one's. (The deleted drivers stopped the stake
/// engine on such a panic.)
///
/// Red edit: in `Owner::run` (`stake_engine/owner.rs`), return without
/// answering when the task panicked, and the stake is never built again.
#[tokio::test(start_paused = true)]
async fn a_funding_build_that_panics_is_built_again() {
    let wallet = Wallet::new();
    let (stake, world) = hosted(&wallet).await;
    // The build waits for a sender the test has already dropped, so it
    // panics before it returns.
    drop(hold_the_build(&wallet));
    let persona = request(&stake).await;
    reached(HOUR, "the stake is built again and sent", || {
        !sends(&world).is_empty()
    })
    .await;
    assert!(
        wallet.steps().contains(&"build dropped"),
        "the first build panicked: {:?}",
        wallet.steps()
    );
    let steps = wallet.steps();
    assert_eq!(
        steps.iter().filter(|step| **step == "build").count(),
        2,
        "built once more after the panic: {steps:?}"
    );
    let saved = written(&stake);
    let [plan] = saved.plans() else {
        panic!("one plan is saved: {:?}", saved.plans());
    };
    assert_eq!((plan.p_slot, plan.persona), (SLOT, persona));
    assert_eq!(sends(&world), [plan.funding_tx]);
    stake.shutdown().await;
}
