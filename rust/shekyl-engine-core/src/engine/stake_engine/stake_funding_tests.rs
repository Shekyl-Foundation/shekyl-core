// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The open stake's funding, made outside the stake engine's mailbox
//! ([`stake_funding`](super::super::super::stake_funding)), driven through the
//! real stake actor over the scripted wallet of the open stake's tests.

use super::*;

/// The funding step says how long it took, part by part, and how many inputs
/// it spent: the stake engine's longest step (`OW-R2`) is read off a staker's
/// own log, on whatever device it runs.
///
/// Red edit: drop the `tracing::info!` from `stake_funding::run_funding`.
#[tokio::test(start_paused = true)]
async fn the_funding_step_logs_its_time_and_inputs() {
    // This test's runtime has one thread, so the funding task logs on the
    // thread that captures.
    let log = crate::engine::test_log::capture(tracing::Level::INFO);

    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    request(&stake, &wallet).await.expect("saved");
    until_closed(&stake).await;
    assert_eq!(wallet.steps(), FUNDED);
    stake.shutdown().await;

    let said = log.text();
    let line = said
        .lines()
        .find(|line| line.contains("the stake's funding step is done"))
        .unwrap_or_else(|| panic!("the funding step is logged: {said}"));
    for field in ["build_ms=", "saves_ms=", "submit_ms=", "total_ms="] {
        assert!(line.contains(field), "{field} in {line}");
    }
    // The fake build's bytes are one coinbase: one input.
    assert!(line.contains("inputs=1"), "{line}");
}

/// Hold the next funding's build until the returned sender is used or
/// dropped, and wait (a minute at most) until the build has started.
async fn hold_the_build(
    wallet: &Arc<Wallet>,
    stake: &StakeEngineHandle,
) -> tokio::sync::oneshot::Sender<()> {
    let (release, held) = tokio::sync::oneshot::channel();
    *wallet.build_held.lock().expect("build held") = Some(held);
    request(stake, wallet).await.expect("saved");
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        while !wallet.steps().contains(&"build") {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the funding's build starts");
    release
}

/// The stake engine answers while a funding is built: the funding's proof
/// runs in a task of its own, never in a handler (`OWNERSHIP_ROUND.md`
/// `OW-R5`, package 3), so nothing in the mailbox waits behind it.
/// Red edit: await `run_funding` in `start_funding` instead of spawning it.
#[tokio::test(start_paused = true)]
async fn the_stake_engine_answers_while_a_funding_is_built() {
    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    let release = hold_the_build(&wallet, &stake).await;
    tokio::time::timeout(
        std::time::Duration::from_secs(60),
        stake.resume_stake(wallet.services()),
    )
    .await
    .expect("answered while the funding is built")
    .expect("the open stake goes on");

    release.send(()).expect("the build waits");
    until_closed(&stake).await;
    assert_eq!(wallet.steps(), FUNDED);
    stake.shutdown().await;
}

/// A serving persona signs its receipt while another stake's funding is
/// built, within the requester's wait for a response head
/// (`shekyl-p-fetch`'s `Timeouts::DEFAULT.head`, 30 s; that crate is not a
/// dependency of this one). Real time and the blocking pool, where the
/// serve loop asks for receipts.
/// Red edit: await `run_funding` in `start_funding` instead of spawning it.
#[tokio::test(flavor = "multi_thread")]
async fn a_receipt_is_signed_while_a_funding_is_built() {
    use crate::engine::stake_engine::receipt_test_fixtures::{sign, slot, transcript};
    use crate::engine::stake_engine::serving::receipt_key::ResidentReceiptKey;

    const RECEIPT_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);
    const SERVING: u32 = 1;
    let wallet = Wallet::new();
    let stake = spawn_over(&[0, SERVING], &[], Some(SERVING));
    let release = hold_the_build(&wallet, &stake).await;
    let receipt = tokio::time::timeout(
        RECEIPT_DEADLINE,
        sign(ResidentReceiptKey::new(&stake, slot(SERVING)), transcript()),
    )
    .await
    .expect("the receipt is answered within the requester's deadline");
    assert!(receipt.is_ok(), "the serving persona signs its receipt");

    release.send(()).expect("the build waits");
    until_closed(&stake).await;
    assert_eq!(wallet.steps(), FUNDED);
    stake.shutdown().await;
}

/// Hold the next funding's send until the returned sender is used or
/// dropped, start a stake, and wait (a minute at most) until the send has
/// started: the funding's plan is saved, and it is being sent.
async fn hold_the_send(
    wallet: &Arc<Wallet>,
    stake: &StakeEngineHandle,
) -> tokio::sync::oneshot::Sender<()> {
    let (release, held) = tokio::sync::oneshot::channel();
    *wallet.send_held.lock().expect("send held") = Some(held);
    request(stake, wallet).await.expect("saved");
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        while !wallet.steps().contains(&"send") {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the funding's send starts");
    release
}

/// A pause while a funding is built ends the funding in the pause's own
/// step, so the close that follows meets no funding half made, and the
/// pause does not wait for it. The open stake and its approval stay.
/// Red edit: drop `end_funding` from `PauseGather`'s handler, and the build
/// is not dropped.
#[tokio::test(start_paused = true)]
async fn a_pause_ends_the_funding_being_built() {
    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    let release = hold_the_build(&wallet, &stake).await;
    tokio::time::timeout(std::time::Duration::from_secs(60), stake.pause_gather())
        .await
        .expect("the pause does not wait for the build");

    assert_eq!(wallet.steps(), ["gather", "build", "build dropped"]);
    assert!(release.send(()).is_err(), "the build is gone");
    assert!(stake.stake_progress().is_some(), "the stake stays open");
    assert!(
        wallet.read(|b| b.unfunded().is_some() && b.plans().is_empty()),
        "the stake is still saved unfunded"
    );
    // The wallet stays open: the stake is gathered and funded again.
    stake
        .resume_stake(wallet.services())
        .await
        .expect("resumed");
    tokio::time::timeout(std::time::Duration::from_secs(600), async {
        while !wallet.steps().contains(&"send") {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the resumed stake is funded");
    assert_eq!(
        wallet.steps(),
        [&["gather", "build", "build dropped"], &FUNDED[..]].concat()
    );
    stake.shutdown().await;
}

/// A pause while a funding is sent ends it too: the send is dropped, which
/// hands a submit already made to the send journal, and the built funding
/// is released. Red edit: drop `end_funding` from `PauseGather`'s handler.
#[tokio::test(start_paused = true)]
async fn a_pause_ends_the_funding_being_sent() {
    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    let release = hold_the_send(&wallet, &stake).await;
    tokio::time::timeout(std::time::Duration::from_secs(60), stake.pause_gather())
        .await
        .expect("the pause does not wait for the send");

    let steps = wallet.steps();
    assert!(steps.starts_with(&FUNDED), "{steps:?}");
    assert!(steps.contains(&"send dropped"), "{steps:?}");
    assert!(steps.contains(&"discard"), "{steps:?}");
    assert!(release.send(()).is_err(), "the send is gone");
    // The stake is funded: its plan is saved, and nothing is open to gather.
    // Red edit: answer the pause `Again` for a funding being sent, and the
    // stake reads open with nothing left to fund.
    assert!(wallet.read(|b| b.unfunded().is_none() && b.plans().len() == 1));
    assert_eq!(stake.stake_progress(), None);
    stake
        .resume_stake(wallet.services())
        .await
        .expect("nothing to resume");
    assert_eq!(stake.stake_progress(), None);
    stake.shutdown().await;
}

/// A cancel while the funding is built ends the stake and the funding in
/// the cancel's own step: the build is dropped, and nothing is recorded or
/// sent. Red edit: drop `end_funding` from `forget_open_stake`, and the
/// build goes on.
#[tokio::test(start_paused = true)]
async fn a_cancel_while_a_funding_is_built_ends_it() {
    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    let release = hold_the_build(&wallet, &stake).await;
    tokio::time::timeout(
        std::time::Duration::from_secs(60),
        stake.cancel_stake(wallet.services()),
    )
    .await
    .expect("a cancel does not wait for the build")
    .expect("cancelled");
    assert_eq!(wallet.outcome(), Some(OutcomeKind::Cancelled));

    assert_eq!(wallet.steps(), ["gather", "build", "build dropped"]);
    assert!(release.send(()).is_err(), "the build is gone");
    assert!(wallet.read(|b| b.plans().is_empty()));
    assert_eq!(stake.stake_progress(), None);
    stake.shutdown().await;
}

/// The actor's stop leaves no funding behind, so the wallet's file and
/// stores are free once it has stopped.
/// Red edit: drop `stop_funding` from `on_stop`.
#[tokio::test(start_paused = true)]
async fn a_stopped_stake_engine_leaves_no_funding_behind() {
    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    let release = hold_the_build(&wallet, &stake).await;
    stake.shutdown().await;
    assert_eq!(
        Arc::strong_count(&wallet),
        1,
        "the funding still holds the wallet"
    );
    drop(release);
}

/// A withdrawal while a funding is sent ends the send first, in the
/// withdrawal's own step, so it never lands between the funding's record
/// and its send; it then withdraws the plan the funding made.
/// Red edit: drop `end_funding` from `StakeEngine::withdraw`, and the send
/// goes on.
#[tokio::test(start_paused = true)]
async fn a_withdrawal_while_a_funding_is_sent_ends_the_send() {
    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    let persona = stake.stake_progress().map(|p| p.persona);
    let release = hold_the_send(&wallet, &stake).await;
    let persona = persona
        .or_else(|| wallet.read(|b| b.plans().first().map(|p| p.persona)))
        .expect("the funding's persona");
    let withdrawn = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        stake.withdraw_plan(WithdrawPlan {
            services: wallet.services(),
            persona,
            at: BlockHeight::from_raw(TIP),
        }),
    )
    .await
    .expect("the withdrawal does not wait for the send")
    .expect("saved");
    assert!(
        matches!(withdrawn, Withdrawal::Withdrawn(_)),
        "{withdrawn:?}"
    );
    assert!(wallet.steps().contains(&"send dropped"));
    assert!(release.send(()).is_err(), "the send is gone");
    stake.shutdown().await;
}

/// A withdrawal while a funding is built has no plan to withdraw: it says
/// so at once, and the funding goes on.
#[tokio::test(start_paused = true)]
async fn a_withdrawal_while_a_funding_is_built_finds_no_plan() {
    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    let release = hold_the_build(&wallet, &stake).await;
    let persona = stake.stake_progress().expect("open").persona;
    let withdrawn = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        stake.withdraw_plan(WithdrawPlan {
            services: wallet.services(),
            persona,
            at: BlockHeight::from_raw(TIP),
        }),
    )
    .await
    .expect("the withdrawal does not wait for the build")
    .expect("read");
    assert!(matches!(withdrawn, Withdrawal::NotFunded), "{withdrawn:?}");

    release.send(()).expect("the build waits");
    until_closed(&stake).await;
    assert_eq!(wallet.steps(), FUNDED);
    stake.shutdown().await;
}

/// A funding task that panics stops the stake engine, as a panic in its own
/// handler would.
/// Red edit: tell `FundingSettled` with `panicked: false` in `start_funding`.
#[tokio::test(start_paused = true)]
async fn a_funding_that_panics_stops_the_stake_engine() {
    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    let release = hold_the_build(&wallet, &stake).await;
    // The held build panics on its dropped release.
    drop(release);
    tokio::time::timeout(
        std::time::Duration::from_secs(60),
        stake.actor.wait_for_shutdown(),
    )
    .await
    .expect("the stake engine stopped");
    assert!(!wallet.steps().contains(&"record plan"));
}

/// An agreement to a new amount while the funding is built ends that
/// funding in the agreement's own step, and the stake is funded again for
/// what the owner agreed to.
/// Red edit: drop `end_funding` from `ConfirmStake`'s handler, and the
/// funding built for the old amount is recorded.
#[tokio::test(start_paused = true)]
async fn a_new_agreement_while_the_funding_is_built_funds_it_again() {
    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    let release = hold_the_build(&wallet, &stake).await;
    tokio::time::timeout(
        std::time::Duration::from_secs(60),
        confirm(&stake, &wallet, AMOUNT + 500),
    )
    .await
    .expect("a confirm does not wait for the build")
    .expect("agreed");
    assert!(release.send(()).is_err(), "the first build is gone");

    until_closed(&stake).await;
    assert_eq!(
        wallet.steps(),
        [&["gather", "build", "build dropped"], &FUNDED[..]].concat()
    );
    stake.shutdown().await;
}

/// A stake opened while another stake's funding is still sent waits for
/// it, and shows why: one funding at a time, so no input is spent twice.
/// Red edit: drop the in-flight check from `StakeEngine::gathered`.
#[tokio::test(start_paused = true)]
async fn a_stake_opened_while_another_funding_is_sent_waits_for_it() {
    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    let release = hold_the_send(&wallet, &stake).await;
    request_slot(&stake, &wallet, PSlot::from_raw(1))
        .await
        .expect("saved");
    until(&stake, "the new stake shows its wait", |p| {
        p.is_some_and(|p| {
            p.phase
                == OpenStakePhase::Gathering {
                    wait: Some(GatherWait::BalanceNotReady),
                }
        })
    })
    .await;
    let builds = |steps: &[&str]| steps.iter().filter(|step| **step == "build").count();
    assert_eq!(builds(&wallet.steps()), 1, "{:?}", wallet.steps());

    release.send(()).expect("the send waits");
    stake.shutdown().await;
}

/// A persona's stop while its funding is built ends the funding in the
/// stop's own step: a stopped persona is not funded.
/// Red edit: drop `end_funding` from `StakeEngine::stop_persona`, and the
/// build goes on.
#[tokio::test(start_paused = true)]
async fn a_stop_of_the_funded_persona_ends_its_funding() {
    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    let release = hold_the_build(&wallet, &stake).await;
    tokio::time::timeout(
        std::time::Duration::from_secs(60),
        stake.stop_persona(wallet.services(), SLOT),
    )
    .await
    .expect("the stop does not wait for the build")
    .expect("running")
    .expect("saved");
    assert_eq!(wallet.steps(), ["gather", "build", "build dropped"]);
    assert!(release.send(()).is_err(), "the build is gone");
    stake.shutdown().await;
}

/// Another persona's stop leaves the funding alone.
#[tokio::test(start_paused = true)]
async fn a_stop_of_another_persona_leaves_the_funding() {
    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    let release = hold_the_build(&wallet, &stake).await;
    stake
        .stop_persona(wallet.services(), PSlot::from_raw(1))
        .await
        .expect("running")
        .expect("saved");
    release.send(()).expect("the build waits");
    until_closed(&stake).await;
    assert_eq!(wallet.steps(), FUNDED);
    stake.shutdown().await;
}
