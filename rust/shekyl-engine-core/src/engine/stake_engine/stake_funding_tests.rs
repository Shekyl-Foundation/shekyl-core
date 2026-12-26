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
    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Log {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("log").extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    // This test's runtime has one thread, so the funding task runs on the
    // thread the subscriber is set on.
    let _subscriber = tracing::subscriber::set_default(subscriber);
    tracing::callsite::rebuild_interest_cache();

    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    request(&stake, &wallet).await.expect("saved");
    until_closed(&stake).await;
    assert_eq!(wallet.steps(), FUNDED);
    stake.shutdown().await;

    let said = String::from_utf8(log.0.lock().expect("log").clone()).expect("text");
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

/// A pause that comes while a funding is built answers once the funding is
/// sent, so the close that follows meets no funding half made.
/// Red edit: answer the pause at once in `PauseGather`'s handler.
#[tokio::test(start_paused = true)]
async fn a_pause_waits_for_the_funding_being_made() {
    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    let release = hold_the_build(&wallet, &stake).await;
    let pause = stake.pause_gather();
    tokio::pin!(pause);
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(60), &mut pause)
            .await
            .is_err(),
        "the pause answered with the funding half made"
    );

    release.send(()).expect("the build waits");
    pause.await;
    assert_eq!(wallet.steps(), FUNDED);
    assert_eq!(stake.stake_progress(), None);
    stake.shutdown().await;
}

/// A cancel while the funding is built ends the stake at once, and the
/// funding is released when it is built: never recorded, never sent.
/// Red edit: drop the release from `record_built`'s opening check.
#[tokio::test(start_paused = true)]
async fn a_stake_cancelled_while_its_funding_is_built_releases_it() {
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

    release.send(()).expect("the build waits");
    // The pause answers once the funding is settled.
    stake.pause_gather().await;
    assert_eq!(wallet.steps(), ["gather", "build", "discard"]);
    assert!(wallet.read(|b| b.plans().is_empty()));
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

/// A withdrawal that comes while a funding is made waits for it, so it never
/// lands between the funding's record and its send: it then withdraws the
/// plan the funding made.
/// Red edit: withdraw at once in `WithdrawPlan`'s handler.
#[tokio::test(start_paused = true)]
async fn a_withdrawal_waits_for_the_funding_being_made() {
    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    let release = hold_the_build(&wallet, &stake).await;
    let persona = stake.stake_progress().expect("open").persona;
    let withdraw = stake.withdraw_plan(WithdrawPlan {
        services: wallet.services(),
        persona,
        at: BlockHeight::from_raw(TIP),
    });
    tokio::pin!(withdraw);
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(60), &mut withdraw)
            .await
            .is_err(),
        "the withdrawal met a funding half made"
    );

    release.send(()).expect("the build waits");
    let withdrawn = withdraw.await.expect("saved");
    assert!(
        matches!(withdrawn, Withdrawal::Withdrawn(_)),
        "{withdrawn:?}"
    );
    assert_eq!(wallet.steps(), FUNDED);
    stake.shutdown().await;
}

/// A funding task that panics stops the stake engine, as a panic in its own
/// handler would, and what waited behind the funding is let go rather than
/// left waiting.
/// Red edit: tell `FundingSettled` with `panicked: false` in `start_funding`.
#[tokio::test(start_paused = true)]
async fn a_funding_that_panics_stops_the_stake_engine() {
    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    let release = hold_the_build(&wallet, &stake).await;
    let pause = stake.pause_gather();
    tokio::pin!(pause);
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(60), &mut pause)
            .await
            .is_err(),
        "the pause waits for the funding"
    );
    // The held build panics on its dropped release.
    drop(release);
    tokio::time::timeout(std::time::Duration::from_secs(60), pause)
        .await
        .expect("the pause is let go");
    tokio::time::timeout(
        std::time::Duration::from_secs(60),
        stake.actor.wait_for_shutdown(),
    )
    .await
    .expect("the stake engine stopped");
    assert!(!wallet.steps().contains(&"record plan"));
}

/// An agreement to a new amount while the funding is built releases that
/// funding and funds the stake again for what the owner agreed to.
/// Red edit: take any unfunded stake of the persona as unchanged in
/// `record_built`.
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

    release.send(()).expect("the build waits");
    until_closed(&stake).await;
    assert_eq!(
        wallet.steps(),
        [&["gather", "build", "discard"], &FUNDED[..]].concat()
    );
    stake.shutdown().await;
}

/// A stake opened while an ended one's funding is still built waits for it,
/// and shows why: one funding at a time, so no input is spent twice.
/// Red edit: drop the in-flight check from `StakeEngine::gathered`.
#[tokio::test(start_paused = true)]
async fn a_stake_opened_while_another_funding_is_built_waits_for_it() {
    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    let release = hold_the_build(&wallet, &stake).await;
    stake
        .cancel_stake(wallet.services())
        .await
        .expect("cancelled");
    request(&stake, &wallet).await.expect("saved again");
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

    release.send(()).expect("the build waits");
    until_closed(&stake).await;
    let steps = wallet.steps();
    assert_eq!(builds(&steps), 2, "{steps:?}");
    assert_eq!(steps.iter().filter(|step| **step == "discard").count(), 1);
    assert!(steps.ends_with(&FUNDED[1..]), "{steps:?}");
    stake.shutdown().await;
}

/// A persona's stop that comes while a funding is made waits for it, so it
/// never lands between the funding's record and its send.
/// Red edit: stop at once in `StopPersona`'s handler.
#[tokio::test(start_paused = true)]
async fn a_stop_waits_for_the_funding_being_made() {
    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    let release = hold_the_build(&wallet, &stake).await;
    let stop = stake.stop_persona(wallet.services(), PSlot::from_raw(1));
    tokio::pin!(stop);
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(60), &mut stop)
            .await
            .is_err(),
        "the stop met a funding half made"
    );

    release.send(()).expect("the build waits");
    stop.await.expect("running").expect("saved");
    assert_eq!(wallet.steps(), FUNDED);
    stake.shutdown().await;
}
