// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A stake signed at its due that this wallet cannot serve: the post waits
//! for its persona's onion (`SINGLE_STAKE_ENTRY.md` SV-Q4), `staking_info`
//! says so, and the wallet's alarms say why it cannot serve.
//!
//! Two walks, one per reason the onion never comes up: a daemon that does
//! not follow the chain, so the persona's host is held before it starts;
//! and a daemon that does, on a machine with no Tor for the wallet to find.
//! Neither needs the public Tor network: no onion is ever published.
//!
//! A `#[path]` child of the regtest harness. The production debug-macro
//! lint treats a file as test code only when the file itself carries this
//! attribute.
#![cfg(test)]

use super::*;

use crate::engine::stake_timing::DEFAULT_SERVING_LAUNCH_WINDOW;
use crate::engine::staking_outcomes::InFlightState;
use shekyl_operator_alarm::{
    AlarmCondition, DegradedCause, OperatorAlarm, RaisedAlarm, TransportFault,
};

/// The slot the walks stake from.
const SLOT: u32 = 0;
/// Above the bond floor and its fee.
const FUNDING_CUSHION: u64 = 200_000_000;
/// Rounds of four blocks allowed to reach the plan's due.
const MINING_ROUNDS: usize = 400;
/// How long the driver may take to sign once the wallet stands at the due,
/// with the chain standing still: the sweep, the fill and the proof.
const SIGNED_WITHIN: Duration = Duration::from_secs(300);
/// How long the signed post is watched not leaving, with the chain still.
const HELD_WATCH: Duration = Duration::from_secs(60);

/// What the walk leaves running once the post is signed and held.
struct Held {
    arc: Arc<RwLock<crate::Engine<crate::SoloSigner>>>,
    cadence: crate::engine::cadence::CadenceHandle,
    pscan: super::super::pscan::start::PScanHandle,
    persona: shekyl_types::PCanonicalId,
    _sockets: super::super::test_support::TestServing,
    _tmp: tempfile::TempDir,
}

/// Stake from `seed` on `daemon`, start the wallet's cadence with Tor found
/// by discovery, as a wallet server given no `tor-file` does, and mine to
/// the plan's due. Then the chain stands still until the driver has signed
/// the post: a post is proved against the tip, and a block mined during the
/// proof refuses it as a race (BD-Q3).
async fn sign_at_due(
    daemon: &RegtestDaemon,
    seed: &[u8; shekyl_crypto_pq::account::SEED_BYTES],
) -> Held {
    let planned = plan_persona_stake(
        daemon,
        seed,
        SLOT,
        PersonaFunding::Live {
            cushion: FUNDING_CUSHION,
        },
        FixtureStake::Stake,
        None,
    )
    .await;
    let arc = planned.arc.clone();
    let persona = planned.plan_persona;
    replay_or_log_plan_draw(&arc, &persona).await;
    let pscan = start_driving_pscan(&arc).await;
    let sockets = super::super::test_support::TestServing::new();
    let cadence = crate::Engine::start_cadence(&arc, &sockets.options()).await;

    let mut due = None;
    let mut rounds = 0usize;
    loop {
        if due.is_none() {
            due = sealed_plan_due(&arc, &persona).await;
        }
        let height = daemon.height().await;
        if due.is_some_and(|due| height >= due) {
            break;
        }
        rounds += 1;
        assert!(
            rounds <= MINING_ROUNDS,
            "the chain did not reach the plan's due in {MINING_ROUNDS} rounds \
             (height {height}, due {due:?})"
        );
        daemon.generate_blocks(4).await;
        refresh_through_the_leg(&arc).await;
    }
    let at_due = Instant::now();
    loop {
        let block = pending_block(&arc).await;
        if block.posts().iter().any(|post| post.persona == persona) {
            break;
        }
        if at_due.elapsed() >= SIGNED_WITHIN {
            daemon.panic_with_log(
                "the wallet stood at its stake's due and the driver did not sign it",
                format!(
                    "{} s at the due; plans: {:?}",
                    SIGNED_WITHIN.as_secs(),
                    block.plans()
                ),
            );
        }
        tokio::time::sleep(Duration::from_millis(1_000)).await;
    }
    eprintln!(
        "the post was signed {} s after the chain reached its due",
        at_due.elapsed().as_secs()
    );
    Held {
        arc,
        cadence,
        pscan,
        persona,
        _sockets: sockets,
        _tmp: planned.tmp,
    }
}

/// The post stays signed and unsent, and `staking_info`'s read says it
/// waits to be served: pending on the wire, the sentence, and what it
/// holds.
async fn assert_held_and_said(daemon: &RegtestDaemon, held: &Held) {
    let watch_ends = Instant::now() + HELD_WATCH;
    loop {
        let block = pending_block(&held.arc).await;
        let post = block
            .posts()
            .iter()
            .find(|post| post.persona == held.persona)
            .expect("the signed post stays sealed");
        assert_eq!(
            post.state,
            shekyl_engine_state::PendingPostState::Pending,
            "the post left while its persona's onion was not up"
        );
        let view = held
            .arc
            .read()
            .await
            .staking_read_view()
            .await
            .expect("the staking read");
        let stake = view
            .in_flight
            .iter()
            .find(|record| record.kind == shekyl_engine_state::pending_post_block::RecordKind::Post)
            .expect("the stake is in flight");
        if stake.state != InFlightState::AwaitingServe {
            daemon.panic_with_log(
                "a signed post held for its onion did not read as waiting to be served",
                format!("{stake:?}"),
            );
        }
        assert_eq!(
            stake.state.reason().as_deref(),
            Some(
                "Your stake is due and signed. It is sent once this wallet can serve it over \
                 Tor, which takes a few minutes after it starts; if it takes longer, the \
                 wallet's alarms say why."
            )
        );
        assert!(
            stake
                .reserved
                .is_some_and(|reserved| reserved > shekyl_units::AtomicUnits::ZERO),
            "the held stake still says what it holds: {stake:?}"
        );
        if Instant::now() >= watch_ends {
            return;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// Every alarm live on the wallet's board: what `get_alarms` answers with.
fn live_alarms(arc_alarms: &shekyl_operator_alarm::OperatorAlarms) -> Vec<OperatorAlarm> {
    arc_alarms
        .board()
        .live()
        .map(|(_, raised)| RaisedAlarm::alarm(raised))
        .collect()
}

/// **A stake signed at its due under a daemon that does not follow the
/// chain waits to be sent, and says so; the start row says why** (the
/// seed-post walk, 2027-01-01: a daemon with no peer and no Tor).
///
/// The wallet's daemon has no peer, so the persona's host is held before it
/// starts and the serving-start row reads held with the daemon's reason
/// (`SINGLE_STAKE_ENTRY.md` §4.4). The post is signed at its due and never
/// sent; `staking_info` reads it as pending with the sentence.
///
/// Red edit: drop the `AwaitingServe` arm in `staking_outcomes::in_flight`:
/// the held post reads pending with no reason, and the walk fails on its
/// state.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "slow lane (run_live_daemon_gates.sh ARMED_SLOW): requires SHEKYLD_BIN; a stake signed at its due under a daemon with no peer, held for its onion"]
async fn e2e_a_post_held_for_its_onion_under_a_peerless_daemon_says_why() {
    let seed = [0x53u8; shekyl_crypto_pq::account::SEED_BYTES];
    let daemon = RegtestDaemon::start_for_seed(&seed).await;
    let held = sign_at_due(&daemon, &seed).await;
    let alarms = held.arc.read().await.operator_alarms();

    // The hold is the serving task's first act once the stake is due.
    let said = Instant::now() + Duration::from_secs(120);
    let start = loop {
        let start = alarms
            .board()
            .condition(AlarmCondition::ServingStart)
            .live()
            .map(RaisedAlarm::alarm);
        if let Some(start) = start {
            break start;
        }
        assert!(
            Instant::now() < said,
            "a due stake under a peerless daemon and nothing on the start row: {:?}",
            live_alarms(&alarms)
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    };
    assert!(
        matches!(start, OperatorAlarm::ServingHeld { .. }),
        "the start row names the hold: {start:?}"
    );
    eprintln!("the start row reads {start:?}");
    assert_held_and_said(&daemon, &held).await;
    assert_eq!(
        alarms
            .board()
            .condition(AlarmCondition::ServingStart)
            .live()
            .map(RaisedAlarm::alarm),
        Some(start),
        "the hold's alarm went away while the daemon still had no peer"
    );
    held.cadence.shutdown().await;
    held.pscan.shutdown().await;
}

/// **A stake signed at its due on a machine with no Tor for the wallet to
/// find waits to be sent, and says so; an alarm says why** (the seed-post
/// walk, 2027-01-01: its wallet server was given no `tor-file` and no Tor
/// was installed).
///
/// The daemon has a peer, so the persona's host is not held. Discovery
/// finds no Tor, so no onion comes up. The post is signed at its due and
/// never sent; `staking_info` reads it as pending with the sentence, and
/// within the launch standoff's bound the transport row names the missing
/// Tor. Discovery's miss is the supervisor's `BundleMissing`, which the
/// posture reads as `TransportFault::Missing`.
///
/// The walk first asserts that discovery finds nothing on this machine: a
/// machine with the bundle installed would serve, and the walk would test
/// nothing (rule 47).
///
/// Red edit: drop the `AwaitingServe` arm in `staking_outcomes::in_flight`,
/// or accept any live alarm: the held post reads pending with no reason, or
/// a peer-loss alarm passes a walk that never saw the missing Tor.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "slow lane (run_live_daemon_gates.sh ARMED_SLOW): requires SHEKYLD_BIN and no Tor where discovery looks; a stake signed at its due with no Tor to serve it, held for its onion"]
async fn e2e_a_post_held_for_its_onion_with_no_tor_found_says_why() {
    /// The launch standoff's bound and the instance's refusal after it.
    const ALARMED_WITHIN: Duration =
        DEFAULT_SERVING_LAUNCH_WINDOW.saturating_add(Duration::from_secs(120));

    if let Ok(found) = shekyl_p_host::PinSource::Discover(None).verify() {
        panic!(
            "this walk needs a machine where discovery finds no Tor, and it found one: \
             {found:?}"
        );
    }
    let seed = [0x54u8; shekyl_crypto_pq::account::SEED_BYTES];
    let (daemon, _partner) = RegtestDaemon::start_for_seed_peered(&seed).await;
    let held = sign_at_due(&daemon, &seed).await;
    let alarms = held.arc.read().await.operator_alarms();
    assert_held_and_said(&daemon, &held).await;

    let missing = OperatorAlarm::TransportDegraded {
        cause: Some(DegradedCause::Named(TransportFault::Missing)),
    };
    let said = Instant::now() + ALARMED_WITHIN;
    let transport = loop {
        let transport = alarms
            .board()
            .condition(AlarmCondition::TransportLiveness)
            .live()
            .map(RaisedAlarm::alarm);
        if transport.as_ref() == Some(&missing) {
            break transport;
        }
        if Instant::now() >= said {
            daemon.panic_with_log(
                "a due stake with no Tor to serve it did not name the missing Tor",
                format!(
                    "transport row: {transport:?}; board: {:?}",
                    live_alarms(&alarms)
                ),
            );
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    };
    eprintln!("the transport row reads {transport:?}");
    assert_held_and_said(&daemon, &held).await;
    held.cadence.shutdown().await;
    held.pscan.shutdown().await;
}
