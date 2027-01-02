// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The tip gate on real hosts: a wallet daemon with one peer it can lose,
//! and the restart of a bonded persona's host while that peer is away
//! (`SINGLE_STAKE_ENTRY.md` §4.4; Rick, 2026-12-11).
//!
//! A `#[path]` child of the regtest harness. The production debug-macro
//! lint treats a file as test code only when the file itself carries this
//! attribute.
#![cfg(test)]

use super::*;

use crate::engine::stake_engine::serving::daemon_tip::{
    tip_reading_from_status, NotFollowing, TipReading,
};
use crate::engine::stake_timing::DEFAULT_SERVING_LAUNCH_WINDOW;
use shekyl_operator_alarm::{AlarmCondition, HoldCause, OperatorAlarm, RaisedAlarm};

/// How long the wallet's daemon is given to see its peer come or go.
const PEER_SEEN: Duration = Duration::from_secs(120);

/// The wallet daemon's one peer: a second daemon that dials it.
///
/// A persona's host starts only while the wallet's daemon follows the
/// chain, and a daemon with no peer does not (`NotFollowing::NoPeers`). So
/// a walk that serves runs its daemon with a peer, and this is the peer.
/// The wallet's daemon listens and dials nothing that answers, so the one
/// session between the two is the partner's dial: the wallet's daemon
/// holds no outbound session, a transaction its wallet submits has no stem
/// successor and is shown at once, and the walk's sends are mined as they
/// are on an offline daemon.
pub(super) struct Partner {
    daemon: Option<RegtestDaemon>,
    p2p_port: u16,
    wallet_daemon_p2p_port: u16,
    /// The wallet daemon's schedule: two daemons on different schedules
    /// refuse each other's blocks.
    schedule: Option<RegtestSchedule>,
    /// The chain the partner first arrives on, when the wallet's daemon
    /// starts on a chain that was built before it ([`PeeredFill`]). Taken by
    /// the first arrival: a partner that comes back starts from an empty
    /// chain and takes the wallet daemon's.
    fill: Option<ChainStoreFill>,
}

/// The chain two peered daemons start on: one write of it for each daemon's
/// store, so the partner does not download the chain from the wallet's
/// daemon while the walk runs.
pub(super) struct PeeredFill {
    pub(super) wallet_daemon: ChainStoreFill,
    pub(super) partner: ChainStoreFill,
}

impl Partner {
    /// The partner goes away. Returns once the wallet's daemon says it has
    /// no peer.
    pub(super) async fn leave(&mut self, wallet_daemon: &RegtestDaemon) {
        drop(self.daemon.take());
        await_reading(wallet_daemon, "its peer gone", |reading| {
            reading == TipReading::NotFollowing(NotFollowing::NoPeers)
        })
        .await;
    }

    /// A partner arrives on the same port and takes the wallet daemon's
    /// chain: from the chain it was handed at the start, the first time,
    /// and from an empty chain after. Returns once the wallet's daemon reads
    /// as following the chain.
    pub(super) async fn arrive(&mut self, wallet_daemon: &RegtestDaemon) {
        assert!(self.daemon.is_none(), "the partner is already there");
        self.daemon = Some(
            spawn_partner(
                self.p2p_port,
                self.wallet_daemon_p2p_port,
                self.schedule,
                self.fill.take(),
            )
            .await,
        );
        await_reading(wallet_daemon, "its peer back", |reading| {
            matches!(reading, TipReading::Synced(_))
        })
        .await;
    }
}

async fn spawn_partner(
    p2p_port: u16,
    wallet_daemon_p2p_port: u16,
    schedule: Option<RegtestSchedule>,
    fill: Option<ChainStoreFill>,
) -> RegtestDaemon {
    let mut spec = RegtestSpawn::new(None)
        .with_schedule(schedule)
        .with_peering(Peering::Linked {
            p2p_port,
            peer_p2p_port: wallet_daemon_p2p_port,
        });
    if let Some(fill) = fill {
        spec = spec.with_chain_store(fill);
    }
    RegtestDaemon::spawn(spec).await
}

/// Wait until the wallet reads `daemon`'s status as `want`: the reading the
/// persona's tip producer takes, from the same reply.
async fn await_reading(daemon: &RegtestDaemon, what: &str, want: impl Fn(TipReading) -> bool) {
    let deadline = Instant::now() + PEER_SEEN;
    loop {
        let reading = tip_reading_from_status(&daemon.status().await);
        if want(reading) {
            return;
        }
        if Instant::now() >= deadline {
            daemon.panic_with_log(
                "the wallet's daemon did not read as expected",
                format!("{what}: still {reading:?} after {} s", PEER_SEEN.as_secs()),
            );
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

impl RegtestDaemon {
    /// [`Self::start_for_seed`] with a peer, so the wallet reads this
    /// daemon as following the chain and a persona's host may start
    /// ([`Partner`]).
    pub(super) async fn start_for_seed_peered(
        seed: &[u8; shekyl_crypto_pq::account::SEED_BYTES],
    ) -> (RegtestDaemon, Partner) {
        Self::start_peered(seed, None, None).await
    }

    /// [`Self::start_for_seed_peered`] with a levered regtest schedule, which
    /// the partner runs too, and on the chain `fill` writes into each
    /// daemon's store before that daemon opens it. With no `fill` both start
    /// from an empty chain.
    pub(super) async fn start_peered(
        seed: &[u8; shekyl_crypto_pq::account::SEED_BYTES],
        schedule: Option<RegtestSchedule>,
        fill: Option<PeeredFill>,
    ) -> (RegtestDaemon, Partner) {
        let serial = serial_lock().lock_owned().await;
        let p2p_port = RegtestDaemon::free_port();
        let partner_p2p_port = RegtestDaemon::free_port_excluding(&[p2p_port]);
        let mine_address = mine_address_from_seed(seed, shekyl_address::Network::Regtest);
        let mut spec = RegtestSpawn::new(Some(serial))
            .with_schedule(schedule)
            .with_mine_address(mine_address)
            .with_ports_taken([partner_p2p_port])
            .with_peering(Peering::Listening {
                p2p_port,
                requests: true,
            });
        let mut partner_fill = None;
        if let Some(fill) = fill {
            spec = spec.with_chain_store(fill.wallet_daemon);
            partner_fill = Some(fill.partner);
        }
        let daemon = RegtestDaemon::spawn(spec).await;
        let mut partner = Partner {
            daemon: None,
            p2p_port: partner_p2p_port,
            wallet_daemon_p2p_port: p2p_port,
            schedule,
            fill: partner_fill,
        };
        partner.arrive(&daemon).await;
        (daemon, partner)
    }
}

/// The alarm live on the serving-start row.
fn start_alarm(alarms: &shekyl_operator_alarm::OperatorAlarms) -> Option<OperatorAlarm> {
    alarms
        .board()
        .condition(AlarmCondition::ServingStart)
        .live()
        .map(RaisedAlarm::alarm)
}

/// **A bonded persona's host restarts while the daemon is not following
/// the chain: the onion stays down and the board says why, and it comes up
/// only once the daemon follows the chain again** (Rick, 2026-12-11).
///
/// The caller hands over a wallet whose persona at `p_slot` is bonded and
/// whose host is down. The daemon's peer leaves, so the daemon is up and
/// answering and reads as having no peers. The cadence is started again,
/// as at an open after a crash. For the whole launch standoff's bound and
/// five minutes more, no host starts and the start row reads held, with the
/// daemon's own reason. Then the peer comes back: the row clears, the host
/// starts, and the persona's onion is confirmed.
///
/// Red edit: make `hold_until_tip` return `Hold::Released` straight after
/// it reports the hold, and drop the tip's re-check after the standoff.
/// The row still reads held and the host starts anyway, inside the watch,
/// with its daemon still peerless: the watch's posture assertion fails.
pub(super) async fn a_restart_is_held_until_the_daemon_follows_the_chain(
    daemon: &RegtestDaemon,
    partner: &mut Partner,
    arc: &Arc<RwLock<crate::Engine<crate::SoloSigner>>>,
    options: &crate::ServingOptions,
    p_slot: shekyl_types::PSlot,
) {
    /// Longer than any launch standoff draw and the persona's Tor reaching
    /// ready after it: a start that was not held has pinned its serve set
    /// inside it.
    const HELD_WATCH: Duration =
        DEFAULT_SERVING_LAUNCH_WINDOW.saturating_add(Duration::from_secs(5 * 60));
    /// The standoff's bound again, and the start itself.
    const STARTS_WITHIN: Duration =
        DEFAULT_SERVING_LAUNCH_WINDOW.saturating_add(Duration::from_secs(120));
    /// The public Tor network's publication of the onion.
    const ONION_BUDGET: Duration = Duration::from_secs(30 * 60);

    partner.leave(daemon).await;
    let alarms = arc.read().await.operator_alarms();
    let cadence = crate::Engine::start_cadence(arc, options).await;
    let held = OperatorAlarm::ServingHeld {
        cause: HoldCause::NoPeers,
    };

    // The cadence's serving leg starts the persona's task on its first
    // poll; the task's first act is the hold.
    let said = Instant::now() + Duration::from_secs(120);
    while start_alarm(&alarms) != Some(held) {
        assert!(
            Instant::now() < said,
            "a restart under a peerless daemon said nothing on the start row: {:?}",
            start_alarm(&alarms)
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let watch_ends = Instant::now() + HELD_WATCH;
    while Instant::now() < watch_ends {
        assert_eq!(
            cadence.serving_posture(),
            None,
            "a host started while its daemon had no peers"
        );
        assert!(
            !arc.read().await.open_slots.serving.onion_confirmed(p_slot),
            "the onion was confirmed while its daemon had no peers"
        );
        assert_eq!(
            start_alarm(&alarms),
            Some(held),
            "the hold's alarm went away while the daemon still had no peers"
        );
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    eprintln!(
        "held for {} s under a peerless daemon: no host, the start row says so",
        HELD_WATCH.as_secs()
    );

    // The daemon follows the chain again. The onion comes up only now.
    partner.arrive(daemon).await;
    let arrived = Instant::now();
    while cadence.serving_posture().is_none() {
        assert!(
            arrived.elapsed() < STARTS_WITHIN,
            "the daemon follows the chain again and no host started in {} s (start row: {:?})",
            STARTS_WITHIN.as_secs(),
            start_alarm(&alarms)
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    assert_eq!(
        start_alarm(&alarms),
        None,
        "the host is up and the start row still reads held"
    );
    let up = Instant::now();
    while !arc.read().await.open_slots.serving.onion_confirmed(p_slot) {
        assert!(
            up.elapsed() < ONION_BUDGET,
            "the host started {} s ago and its onion was never confirmed: the public Tor \
             network did not publish it in time. A rerun, not a regression of the gate",
            ONION_BUDGET.as_secs()
        );
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    eprintln!(
        "the onion is up {} s after the daemon followed the chain again",
        arrived.elapsed().as_secs()
    );
    cadence.shutdown().await;
}

/// **A restart of the persona's Tor does nothing to the tip** (Rick,
/// 2026-12-12): a fresh stamp answers reads through the restart and the
/// daemon is not read for it. The walk, its red edit and why it needs a
/// real Tor are with the serving task's other real-Tor runs
/// ([`a_tor_restart_leaves_the_tip_alone`]); the test is here because the
/// `tor` lane lists this harness's ignored tests.
///
/// [`a_tor_restart_leaves_the_tip_alone`]: crate::engine::stake_engine::serving::task::lifecycle_tests::live_tor::a_tor_restart_leaves_the_tip_alone
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "tor lane (run_live_daemon_gates.sh ARMED_TOR): requires SHEKYL_TEST_TOR_BINARY; a persona's onion published on the public Tor network, its Tor killed, and the onion published again"]
async fn a_tor_restart_under_a_fresh_stamp_keeps_answering_reads() {
    crate::engine::stake_engine::serving::task::lifecycle_tests::live_tor::a_tor_restart_leaves_the_tip_alone(
        RegtestDaemon::live_tor_binary(),
    )
    .await;
}
